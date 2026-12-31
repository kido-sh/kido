use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::irq::{test_util::MockSpiBackend, SpiMux};
use crate::memory::{GuestMemory, RAM_BASE};
use crate::pci::{PCI_DEVICE_VIRTIO_SOUND, VIRTIO_DEVICE_OFF, VIRTIO_NOTIFY_OFF};
use crate::virtio::pci::{
    VirtioPciDevice, COMMON_DEVICE_STATUS, COMMON_DRIVER_FEATURE, COMMON_DRIVER_FEATURE_SELECT,
    COMMON_QUEUE_DESC, COMMON_QUEUE_DEVICE, COMMON_QUEUE_DRIVER, COMMON_QUEUE_ENABLE,
    COMMON_QUEUE_SELECT, COMMON_QUEUE_SIZE,
};
use crate::virtio::queue::{VirtQueue, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};
use crate::virtio::{
    VirtioDevice, VIRTIO_F_VERSION_1, VIRTIO_RING_F_INDIRECT_DESC, VIRTIO_STATUS_ACKNOWLEDGE,
    VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK, VIRTIO_STATUS_FEATURES_OK,
};

use super::*;

struct RecordingOutputStream {
    written: Arc<Mutex<Vec<u8>>>,
    started: Arc<AtomicBool>,
    stopped: Arc<AtomicBool>,
    latency: u32,
}

impl AudioOutputStream for RecordingOutputStream {
    fn start(&mut self) {
        self.started.store(true, Ordering::SeqCst);
    }
    fn stop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
    }
    fn write_pcm(&mut self, data: &[u8]) -> usize {
        self.written.lock().unwrap().extend_from_slice(data);
        data.len()
    }
    fn latency_bytes(&self) -> u32 {
        self.latency
    }
}

struct PatternInputStream {
    fill_byte: u8,
    latency: u32,
}

impl AudioInputStream for PatternInputStream {
    fn start(&mut self) {}
    fn stop(&mut self) {}
    fn read_pcm(&mut self, dst: &mut [u8]) -> usize {
        dst.fill(self.fill_byte);
        dst.len()
    }
    fn latency_bytes(&self) -> u32 {
        self.latency
    }
}

struct MockAudioBackend {
    written: Arc<Mutex<Vec<u8>>>,
    started: Arc<AtomicBool>,
    stopped: Arc<AtomicBool>,
    input_fill: u8,
    open_out_count: AtomicUsize,
}

impl MockAudioBackend {
    fn new(input_fill: u8) -> Arc<Self> {
        Arc::new(Self {
            written: Arc::new(Mutex::new(Vec::new())),
            started: Arc::new(AtomicBool::new(false)),
            stopped: Arc::new(AtomicBool::new(false)),
            input_fill,
            open_out_count: AtomicUsize::new(0),
        })
    }
}

impl AudioBackend for MockAudioBackend {
    fn name(&self) -> &'static str {
        "mock"
    }

    fn open_output(&self, params: PcmParams) -> Result<Box<dyn AudioOutputStream>, String> {
        self.open_out_count.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(RecordingOutputStream {
            written: Arc::clone(&self.written),
            started: Arc::clone(&self.started),
            stopped: Arc::clone(&self.stopped),
            latency: params.period_bytes,
        }))
    }

    fn open_input(&self, params: PcmParams) -> Result<Box<dyn AudioInputStream>, String> {
        Ok(Box::new(PatternInputStream {
            fill_byte: self.input_fill,
            latency: params.period_bytes,
        }))
    }
}

struct QueueRig {
    q: VirtQueue,
    desc_gpa: u64,
    avail_gpa: u64,
    used_gpa: u64,
    avail_idx: u16,
    next_desc: u16,
}

impl QueueRig {
    fn new(mem: &GuestMemory, base_off: u64, max_size: u16) -> Self {
        let desc_gpa = RAM_BASE + base_off;
        let avail_gpa = desc_gpa + 0x1000;
        let used_gpa = desc_gpa + 0x2000;
        let mut q = VirtQueue::new(max_size);
        q.set_size(max_size);
        q.set_desc_table(desc_gpa);
        q.set_avail_ring(avail_gpa);
        q.set_used_ring(used_gpa);
        assert!(q.enable(mem));
        Self {
            q,
            desc_gpa,
            avail_gpa,
            used_gpa,
            avail_idx: 0,
            next_desc: 0,
        }
    }

    fn put_desc(&mut self, mem: &GuestMemory, addr: u64, len: u32, flags: u16, next: u16) -> u16 {
        let idx = self.next_desc;
        self.next_desc = (self.next_desc + 1) % self.q.size();
        let mut raw = [0u8; 16];
        raw[0..8].copy_from_slice(&addr.to_le_bytes());
        raw[8..12].copy_from_slice(&len.to_le_bytes());
        raw[12..14].copy_from_slice(&flags.to_le_bytes());
        raw[14..16].copy_from_slice(&next.to_le_bytes());
        mem.write_slice(self.desc_gpa + (idx as u64) * 16, &raw)
            .unwrap();
        idx
    }

    fn push_chain(&mut self, mem: &GuestMemory, segs: &[(u64, u32, bool)]) -> u16 {
        assert!(!segs.is_empty());
        let head = self.next_desc;
        for (i, &(addr, len, writable)) in segs.iter().enumerate() {
            let is_last = i + 1 == segs.len();
            let mut flags = if writable { VRING_DESC_F_WRITE } else { 0 };
            let next = if is_last {
                0
            } else {
                flags |= VRING_DESC_F_NEXT;
                (self.next_desc + 1) % self.q.size()
            };
            self.put_desc(mem, addr, len, flags, next);
        }
        let ring_slot = (self.avail_idx % self.q.size()) as u64;
        mem.store_u16_le(self.avail_gpa + 4 + ring_slot * 2, head, Ordering::Release)
            .unwrap();
        self.avail_idx = self.avail_idx.wrapping_add(1);
        mem.store_u16_le(self.avail_gpa + 2, self.avail_idx, Ordering::Release)
            .unwrap();
        head
    }

    fn used_idx(&self, mem: &GuestMemory) -> u16 {
        mem.load_u16_le(self.used_gpa + 2, Ordering::Acquire)
            .unwrap()
    }

    fn used_elem(&self, mem: &GuestMemory, idx: u16) -> (u32, u32) {
        let slot = (idx % self.q.size()) as u64;
        let off = self.used_gpa + 4 + slot * 8;
        let mut raw = [0u8; 8];
        mem.read_slice(off, &mut raw).unwrap();
        (
            u32::from_le_bytes(raw[0..4].try_into().unwrap()),
            u32::from_le_bytes(raw[4..8].try_into().unwrap()),
        )
    }
}

fn send_ctrl(
    dev: &VirtioSoundAdapter,
    rig: &mut QueueRig,
    mem: &GuestMemory,
    req_bytes: &[u8],
    resp_len: u32,
) -> (Vec<u8>, u32) {
    let req_gpa = RAM_BASE + 0x40_000;
    let resp_gpa = RAM_BASE + 0x48_000;
    mem.write_slice(req_gpa, req_bytes).unwrap();
    mem.write_slice(resp_gpa, &vec![0xaau8; resp_len as usize])
        .unwrap();
    let before = rig.used_idx(mem);
    rig.push_chain(
        mem,
        &[
            (req_gpa, req_bytes.len() as u32, false),
            (resp_gpa, resp_len, true),
        ],
    );
    let outcome = dev.process_queue(VQ_CONTROL, &mut rig.q, mem);
    assert!(!outcome.needs_reset);
    assert!(outcome.raise_irq);
    assert_eq!(rig.used_idx(mem), before.wrapping_add(1));
    let (_, used_len) = rig.used_elem(mem, before);
    let mut out = vec![0u8; resp_len as usize];
    mem.read_slice(resp_gpa, &mut out).unwrap();
    (out, used_len)
}

fn query_req(code: u32, start_id: u32, count: u32, size: u32) -> [u8; 16] {
    let mut buf = [0u8; 16];
    buf[0..4].copy_from_slice(&code.to_le_bytes());
    buf[4..8].copy_from_slice(&start_id.to_le_bytes());
    buf[8..12].copy_from_slice(&count.to_le_bytes());
    buf[12..16].copy_from_slice(&size.to_le_bytes());
    buf
}

fn pcm_hdr(code: u32, stream_id: u32) -> [u8; 8] {
    let mut buf = [0u8; 8];
    buf[0..4].copy_from_slice(&code.to_le_bytes());
    buf[4..8].copy_from_slice(&stream_id.to_le_bytes());
    buf
}

#[allow(clippy::too_many_arguments)]
fn set_params_req(
    stream_id: u32,
    buffer_bytes: u32,
    period_bytes: u32,
    features: u32,
    channels: u8,
    format: u8,
    rate: u8,
) -> [u8; 24] {
    let mut buf = [0u8; 24];
    buf[0..4].copy_from_slice(&VIRTIO_SND_R_PCM_SET_PARAMS.to_le_bytes());
    buf[4..8].copy_from_slice(&stream_id.to_le_bytes());
    buf[8..12].copy_from_slice(&buffer_bytes.to_le_bytes());
    buf[12..16].copy_from_slice(&period_bytes.to_le_bytes());
    buf[16..20].copy_from_slice(&features.to_le_bytes());
    buf[20] = channels;
    buf[21] = format;
    buf[22] = rate;
    buf[23] = 0;
    buf
}

#[test]
fn pci_metadata_and_config_space_layout() {
    let snd = VirtioSound::new(Arc::new(NullAudioBackend));
    let dev = VirtioSoundAdapter(snd);
    assert_eq!(dev.pci_device_id(), PCI_DEVICE_VIRTIO_SOUND);
    assert_eq!(dev.pci_device_id(), 0x1059);
    assert_eq!(dev.pci_subsystem_id(), 25);
    assert_eq!(dev.pci_class_code(), 0x04_0100);
    assert_eq!(
        dev.features(),
        VIRTIO_F_VERSION_1 | VIRTIO_RING_F_INDIRECT_DESC
    );
    assert_eq!(dev.queue_max_sizes(), &[256, 256, 256, 256]);
    assert!(dev.queue_max_sizes().iter().all(|&sz| sz >= 256));

    let mut cfg = [0u8; 16];
    dev.read_config(0, &mut cfg);
    assert_eq!(u32::from_le_bytes(cfg[0..4].try_into().unwrap()), NUM_JACKS);
    assert_eq!(
        u32::from_le_bytes(cfg[4..8].try_into().unwrap()),
        NUM_STREAMS
    );
    assert_eq!(
        u32::from_le_bytes(cfg[8..12].try_into().unwrap()),
        NUM_CHMAPS
    );
    assert_eq!(&cfg[12..16], &[0, 0, 0, 0]);

    // Unaligned sub-reads and past-end reads never panic.
    let mut sub = [0xffu8; 4];
    dev.read_config(4, &mut sub);
    assert_eq!(u32::from_le_bytes(sub), NUM_STREAMS);
    dev.read_config(u64::MAX - 1, &mut sub);
    assert_eq!(sub, [0, 0, 0, 0]);
}

#[test]
fn control_queries_jack_pcm_and_chmap_info() {
    let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 512 * 1024]);
    let mut ctrl = QueueRig::new(&mem, 0x1000, 64);
    let snd = VirtioSound::new(Arc::new(NullAudioBackend));
    let dev = VirtioSoundAdapter(snd);

    // JACK_INFO (2 jacks x 24 bytes)
    let (resp, used) = send_ctrl(
        &dev,
        &mut ctrl,
        &mem,
        &query_req(
            VIRTIO_SND_R_JACK_INFO,
            0,
            NUM_JACKS,
            VIRTIO_SND_JACK_INFO_SIZE as u32,
        ),
        (4 + NUM_JACKS as usize * VIRTIO_SND_JACK_INFO_SIZE) as u32,
    );
    assert_eq!(used as usize, 4 + 2 * 24);
    assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_OK);
    assert_eq!(read_u32_le(&resp, 4 + 8), HDA_DEFCONF_SPEAKER);
    assert_eq!(resp[4 + 16], 1);
    assert_eq!(read_u32_le(&resp, 4 + 24 + 8), HDA_DEFCONF_MIC);
    assert_eq!(resp[4 + 24 + 16], 1);

    // JACK_REMAP returns NOT_SUPP for valid jack, BAD_MSG for invalid jack.
    let mut remap = [0u8; 16];
    remap[0..4].copy_from_slice(&VIRTIO_SND_R_JACK_REMAP.to_le_bytes());
    remap[4..8].copy_from_slice(&0u32.to_le_bytes());
    let (resp, _) = send_ctrl(&dev, &mut ctrl, &mem, &remap, 4);
    assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_NOT_SUPP);
    remap[4..8].copy_from_slice(&99u32.to_le_bytes());
    let (resp, _) = send_ctrl(&dev, &mut ctrl, &mem, &remap, 4);
    assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_BAD_MSG);

    // PCM_INFO (2 streams x 32 bytes)
    let (resp, used) = send_ctrl(
        &dev,
        &mut ctrl,
        &mem,
        &query_req(
            VIRTIO_SND_R_PCM_INFO,
            0,
            NUM_STREAMS,
            VIRTIO_SND_PCM_INFO_SIZE as u32,
        ),
        (4 + NUM_STREAMS as usize * VIRTIO_SND_PCM_INFO_SIZE) as u32,
    );
    assert_eq!(used as usize, 4 + 2 * 32);
    assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_OK);
    // Stream 0: OUTPUT, stereo (2..=2), S16|S32|FLOAT, 44100|48000
    assert_eq!(
        u64::from_le_bytes(resp[4 + 8..4 + 16].try_into().unwrap()),
        SUPPORTED_PCM_FORMATS
    );
    assert_eq!(
        u64::from_le_bytes(resp[4 + 16..4 + 24].try_into().unwrap()),
        SUPPORTED_PCM_RATES
    );
    assert_eq!(resp[4 + 24], VIRTIO_SND_D_OUTPUT);
    assert_eq!(resp[4 + 25], 2);
    assert_eq!(resp[4 + 26], 2);
    // Stream 1: INPUT, mono..stereo (1..=2)
    assert_eq!(resp[4 + 32 + 24], VIRTIO_SND_D_INPUT);
    assert_eq!(resp[4 + 32 + 25], 1);
    assert_eq!(resp[4 + 32 + 26], 2);

    // CHMAP_INFO (3 maps x 24 bytes)
    let (resp, used) = send_ctrl(
        &dev,
        &mut ctrl,
        &mem,
        &query_req(
            VIRTIO_SND_R_CHMAP_INFO,
            0,
            NUM_CHMAPS,
            VIRTIO_SND_CHMAP_INFO_SIZE as u32,
        ),
        (4 + NUM_CHMAPS as usize * VIRTIO_SND_CHMAP_INFO_SIZE) as u32,
    );
    assert_eq!(used as usize, 4 + 3 * 24);
    assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_OK);
    assert_eq!(resp[4 + 4], VIRTIO_SND_D_OUTPUT);
    assert_eq!(resp[4 + 5], 2);
    assert_eq!(resp[4 + 6], VIRTIO_SND_CHMAP_FL);
    assert_eq!(resp[4 + 7], VIRTIO_SND_CHMAP_FR);
    assert_eq!(resp[4 + 48 + 4], VIRTIO_SND_D_INPUT);
    assert_eq!(resp[4 + 48 + 5], 1);
    assert_eq!(resp[4 + 48 + 6], VIRTIO_SND_CHMAP_MONO);
}

#[test]
fn full_pcm_lifecycle_tx_rx_and_broadcast_tap() {
    let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 512 * 1024]);
    let mut ctrl = QueueRig::new(&mem, 0x1000, 64);
    let mut evt = QueueRig::new(&mem, 0x5000, 16);
    let mut tx = QueueRig::new(&mem, 0x9000, 64);
    let mut rx = QueueRig::new(&mem, 0xd000, 64);

    let mock = MockAudioBackend::new(0x5a);
    let snd = VirtioSound::new(Arc::clone(&mock) as Arc<dyn AudioBackend>);
    let ring = AudioBroadcastRing::new(2);
    snd.set_pcm_tap(Some(Arc::clone(&ring) as Arc<dyn AudioPcmTap>));
    let dev = VirtioSoundAdapter(Arc::clone(&snd));

    // Guest pre-populates eventq buffers; device keeps them queued without error or IRQ.
    evt.push_chain(&mem, &[(RAM_BASE + 0x50_000, 8, true)]);
    let evt_out = dev.process_queue(VQ_EVENT, &mut evt.q, &mem);
    assert!(!evt_out.raise_irq && !evt_out.needs_reset);
    assert_eq!(evt.used_idx(&mem), 0);

    // Output stream 0: SET_PARAMS (stereo Float32 48 kHz, period 3840B = 10ms, buffer 15360B)
    let (resp, _) = send_ctrl(
        &dev,
        &mut ctrl,
        &mem,
        &set_params_req(
            STREAM_ID_OUTPUT,
            15_360,
            3_840,
            0,
            2,
            VIRTIO_SND_PCM_FMT_FLOAT,
            VIRTIO_SND_PCM_RATE_48000,
        ),
        4,
    );
    assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_OK);

    // PREPARE -> START
    let (resp, _) = send_ctrl(
        &dev,
        &mut ctrl,
        &mem,
        &pcm_hdr(VIRTIO_SND_R_PCM_PREPARE, STREAM_ID_OUTPUT),
        4,
    );
    assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_OK);
    let (resp, _) = send_ctrl(
        &dev,
        &mut ctrl,
        &mem,
        &pcm_hdr(VIRTIO_SND_R_PCM_START, STREAM_ID_OUTPUT),
        4,
    );
    assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_OK);
    assert!(mock.started.load(Ordering::SeqCst));

    // TX playback transfer: 4B header + 32B PCM payload -> 8B status
    let xfer_gpa = RAM_BASE + 0x60_000;
    let pcm_gpa = RAM_BASE + 0x61_000;
    let status_gpa = RAM_BASE + 0x62_000;
    let pcm_data: Vec<u8> = (0u8..32).collect();
    mem.write_slice(xfer_gpa, &STREAM_ID_OUTPUT.to_le_bytes())
        .unwrap();
    mem.write_slice(pcm_gpa, &pcm_data).unwrap();
    tx.push_chain(
        &mem,
        &[
            (xfer_gpa, 4, false),
            (pcm_gpa, pcm_data.len() as u32, false),
            (status_gpa, 8, true),
        ],
    );
    let tx_out = dev.process_queue(VQ_TX, &mut tx.q, &mem);
    assert!(tx_out.raise_irq && !tx_out.needs_reset);
    assert_eq!(tx.used_idx(&mem), 1);
    let (_, tx_used_len) = tx.used_elem(&mem, 0);
    assert_eq!(tx_used_len, 8);
    let mut tx_status = [0u8; 8];
    mem.read_slice(status_gpa, &mut tx_status).unwrap();
    assert_eq!(read_u32_le(&tx_status, 0), VIRTIO_SND_S_OK);
    assert_eq!(read_u32_le(&tx_status, 4), 3_840);
    assert_eq!(*mock.written.lock().unwrap(), pcm_data);

    let chunk = ring.pop_chunk().expect("broadcast ring received PCM chunk");
    assert_eq!(chunk.sample_rate, 48_000);
    assert_eq!(chunk.channels, 2);
    assert_eq!(chunk.format, PcmFormat::Float32);
    assert_eq!(chunk.data, pcm_data);

    // Input stream 1: SET_PARAMS (mono S16 44.1 kHz) -> PREPARE -> START -> RX (split writable segs)
    let (resp, _) = send_ctrl(
        &dev,
        &mut ctrl,
        &mem,
        &set_params_req(
            STREAM_ID_INPUT,
            3_528,
            1_764,
            0,
            1,
            VIRTIO_SND_PCM_FMT_S16,
            VIRTIO_SND_PCM_RATE_44100,
        ),
        4,
    );
    assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_OK);
    let (resp, _) = send_ctrl(
        &dev,
        &mut ctrl,
        &mem,
        &pcm_hdr(VIRTIO_SND_R_PCM_PREPARE, STREAM_ID_INPUT),
        4,
    );
    assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_OK);
    let (resp, _) = send_ctrl(
        &dev,
        &mut ctrl,
        &mem,
        &pcm_hdr(VIRTIO_SND_R_PCM_START, STREAM_ID_INPUT),
        4,
    );
    assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_OK);

    let rx_hdr_gpa = RAM_BASE + 0x63_000;
    let rx_buf1_gpa = RAM_BASE + 0x64_000;
    let rx_buf2_gpa = RAM_BASE + 0x65_000;
    let rx_st_gpa = RAM_BASE + 0x66_000;
    mem.write_slice(rx_hdr_gpa, &STREAM_ID_INPUT.to_le_bytes())
        .unwrap();
    rx.push_chain(
        &mem,
        &[
            (rx_hdr_gpa, 4, false),
            (rx_buf1_gpa, 16, true),
            (rx_buf2_gpa, 16, true),
            (rx_st_gpa, 8, true),
        ],
    );
    let rx_out = dev.process_queue(VQ_RX, &mut rx.q, &mem);
    assert!(rx_out.raise_irq && !rx_out.needs_reset);
    let (_, rx_used_len) = rx.used_elem(&mem, 0);
    assert_eq!(rx_used_len, 40);
    let mut cap1 = [0u8; 16];
    let mut cap2 = [0u8; 16];
    let mut rx_st = [0u8; 8];
    mem.read_slice(rx_buf1_gpa, &mut cap1).unwrap();
    mem.read_slice(rx_buf2_gpa, &mut cap2).unwrap();
    mem.read_slice(rx_st_gpa, &mut rx_st).unwrap();
    assert_eq!(cap1, [0x5au8; 16]);
    assert_eq!(cap2, [0x5au8; 16]);
    assert_eq!(read_u32_le(&rx_st, 0), VIRTIO_SND_S_OK);
    assert_eq!(read_u32_le(&rx_st, 4), 1_764);

    // STOP -> RELEASE output stream
    let (resp, _) = send_ctrl(
        &dev,
        &mut ctrl,
        &mem,
        &pcm_hdr(VIRTIO_SND_R_PCM_STOP, STREAM_ID_OUTPUT),
        4,
    );
    assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_OK);
    assert!(mock.stopped.load(Ordering::SeqCst));
    let (resp, _) = send_ctrl(
        &dev,
        &mut ctrl,
        &mem,
        &pcm_hdr(VIRTIO_SND_R_PCM_RELEASE, STREAM_ID_OUTPUT),
        4,
    );
    assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_OK);
}

#[test]
fn rejects_invalid_params_state_transitions_and_truncated_descriptors() {
    let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 512 * 1024]);
    let mut ctrl = QueueRig::new(&mem, 0x1000, 64);
    let mut tx = QueueRig::new(&mem, 0x5000, 64);
    let mut rx = QueueRig::new(&mem, 0x9000, 64);
    let snd = VirtioSound::new(Arc::new(NullAudioBackend));
    let dev = VirtioSoundAdapter(snd);

    // Truncated header (< 4 bytes)
    let (resp, _) = send_ctrl(&dev, &mut ctrl, &mem, &[0x01, 0x00], 4);
    assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_BAD_MSG);

    // Unknown control code -> NOT_SUPP
    let (resp, _) = send_ctrl(&dev, &mut ctrl, &mem, &0xdead_beefu32.to_le_bytes(), 4);
    assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_NOT_SUPP);

    // Oversized / out-of-range queries -> BAD_MSG (no allocation panic)
    let (resp, _) = send_ctrl(
        &dev,
        &mut ctrl,
        &mem,
        &query_req(VIRTIO_SND_R_PCM_INFO, 0, u32::MAX, 32),
        64,
    );
    assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_BAD_MSG);
    let (resp, _) = send_ctrl(
        &dev,
        &mut ctrl,
        &mem,
        &query_req(VIRTIO_SND_R_JACK_INFO, 0, 1, 1024 * 1024),
        64,
    );
    assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_BAD_MSG);
    let (resp, _) = send_ctrl(
        &dev,
        &mut ctrl,
        &mem,
        &query_req(VIRTIO_SND_R_CHMAP_INFO, 2, 2, 24),
        64,
    );
    assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_BAD_MSG);

    // Invalid stream_id, unsupported format, unsupported rate, unsupported channels, unaligned period
    let cases = [
        (
            set_params_req(99, 4096, 1024, 0, 2, VIRTIO_SND_PCM_FMT_S16, VIRTIO_SND_PCM_RATE_48000),
            VIRTIO_SND_S_BAD_MSG,
        ),
        (
            set_params_req(0, 4096, 1024, 0, 2, 0 /* IMA_ADPCM */, VIRTIO_SND_PCM_RATE_48000),
            VIRTIO_SND_S_NOT_SUPP,
        ),
        (
            set_params_req(0, 4096, 1024, 0, 2, VIRTIO_SND_PCM_FMT_S16, 1 /* 8000 Hz */),
            VIRTIO_SND_S_NOT_SUPP,
        ),
        (
            set_params_req(0, 4096, 1024, 0, 1 /* mono on stereo-only output */, VIRTIO_SND_PCM_FMT_S16, VIRTIO_SND_PCM_RATE_48000),
            VIRTIO_SND_S_NOT_SUPP,
        ),
        (
            set_params_req(0, 4096, 1024, 1 /* unsupported feature */, 2, VIRTIO_SND_PCM_FMT_S16, VIRTIO_SND_PCM_RATE_48000),
            VIRTIO_SND_S_NOT_SUPP,
        ),
        (
            set_params_req(0, 4096, 1023 /* not frame aligned */, 0, 2, VIRTIO_SND_PCM_FMT_S16, VIRTIO_SND_PCM_RATE_48000),
            VIRTIO_SND_S_BAD_MSG,
        ),
        (
            set_params_req(0, 512 /* < period */, 1024, 0, 2, VIRTIO_SND_PCM_FMT_S16, VIRTIO_SND_PCM_RATE_48000),
            VIRTIO_SND_S_BAD_MSG,
        ),
    ];
    for (req, expected) in cases {
        let (resp, _) = send_ctrl(&dev, &mut ctrl, &mem, &req, 4);
        assert_eq!(read_u32_le(&resp, 0), expected);
    }

    // Illegal transitions: PREPARE/START/STOP/RELEASE while Idle
    for code in [
        VIRTIO_SND_R_PCM_PREPARE,
        VIRTIO_SND_R_PCM_START,
        VIRTIO_SND_R_PCM_STOP,
        VIRTIO_SND_R_PCM_RELEASE,
    ] {
        let (resp, _) = send_ctrl(&dev, &mut ctrl, &mem, &pcm_hdr(code, 0), 4);
        assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_BAD_MSG);
    }

    // Valid SET_PARAMS -> PREPARE -> START, then illegal SET_PARAMS & RELEASE while Running
    let (resp, _) = send_ctrl(
        &dev,
        &mut ctrl,
        &mem,
        &set_params_req(0, 4096, 1024, 0, 2, VIRTIO_SND_PCM_FMT_S16, VIRTIO_SND_PCM_RATE_48000),
        4,
    );
    assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_OK);
    let (resp, _) = send_ctrl(&dev, &mut ctrl, &mem, &pcm_hdr(VIRTIO_SND_R_PCM_PREPARE, 0), 4);
    assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_OK);
    let (resp, _) = send_ctrl(&dev, &mut ctrl, &mem, &pcm_hdr(VIRTIO_SND_R_PCM_START, 0), 4);
    assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_OK);
    let (resp, _) = send_ctrl(
        &dev,
        &mut ctrl,
        &mem,
        &set_params_req(0, 4096, 1024, 0, 2, VIRTIO_SND_PCM_FMT_S16, VIRTIO_SND_PCM_RATE_48000),
        4,
    );
    assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_BAD_MSG);
    let (resp, _) = send_ctrl(&dev, &mut ctrl, &mem, &pcm_hdr(VIRTIO_SND_R_PCM_RELEASE, 0), 4);
    assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_BAD_MSG);

    // Truncated TX descriptor (2B readable instead of >=4B) -> BAD_MSG in 8B writable status
    let bad_gpa = RAM_BASE + 0x70_000;
    let st_gpa = RAM_BASE + 0x71_000;
    mem.write_slice(bad_gpa, &[0, 0]).unwrap();
    tx.push_chain(&mem, &[(bad_gpa, 2, false), (st_gpa, 8, true)]);
    let out = dev.process_queue(VQ_TX, &mut tx.q, &mem);
    assert!(out.raise_irq && !out.needs_reset);
    let mut st_raw = [0u8; 8];
    mem.read_slice(st_gpa, &mut st_raw).unwrap();
    assert_eq!(read_u32_le(&st_raw, 0), VIRTIO_SND_S_BAD_MSG);

    // RX on Idle stream 1 -> S_IO_ERR written to trailing 8-byte status descriptor
    let rx_hdr_gpa = RAM_BASE + 0x72_000;
    let rx_pay_gpa = RAM_BASE + 0x73_000;
    let rx_st_gpa = RAM_BASE + 0x74_000;
    mem.write_slice(rx_hdr_gpa, &STREAM_ID_INPUT.to_le_bytes())
        .unwrap();
    rx.push_chain(
        &mem,
        &[
            (rx_hdr_gpa, 4, false),
            (rx_pay_gpa, 64, true),
            (rx_st_gpa, 8, true),
        ],
    );
    let out = dev.process_queue(VQ_RX, &mut rx.q, &mem);
    assert!(out.raise_irq && !out.needs_reset);
    let (_, rx_err_used) = rx.used_elem(&mem, 0);
    assert_eq!(
        rx_err_used, 72,
        "rxq error used_len must match writable_total covering trailing status"
    );
    mem.read_slice(rx_st_gpa, &mut st_raw).unwrap();
    assert_eq!(read_u32_le(&st_raw, 0), VIRTIO_SND_S_IO_ERR);
}

#[test]
fn pacing_math_exact_durations_and_catchup_clamp() {
    let stereo_f32_48k = PcmParams {
        sample_rate: 48_000,
        channels: 2,
        format: PcmFormat::Float32,
        buffer_bytes: 15_360,
        period_bytes: 3_840,
    };
    // 480 frames * 8 bytes/frame = 3840 bytes -> exactly 10 ms.
    assert_eq!(pcm_duration_ns(3_840, stereo_f32_48k), 10_000_000);
    assert_eq!(pcm_duration_ns(0, stereo_f32_48k), 0);

    let stereo_s16_441k = PcmParams {
        sample_rate: 44_100,
        channels: 2,
        format: PcmFormat::S16,
        buffer_bytes: 7_056,
        period_bytes: 1_764,
    };
    // 441 frames * 4 bytes/frame = 1764 bytes -> exactly 10 ms.
    assert_eq!(pcm_duration_ns(1_764, stereo_s16_441k), 10_000_000);

    // Steady streaming advances from previous deadline with zero cumulative drift.
    let t0 = Instant::now();
    let d1 = advance_pacing_deadline(None, t0, Duration::from_millis(10), MAX_PACING_CATCHUP);
    assert_eq!(d1, t0 + Duration::from_millis(10));
    let d2 = advance_pacing_deadline(
        Some(d1),
        t0 + Duration::from_millis(12),
        Duration::from_millis(10),
        MAX_PACING_CATCHUP,
    );
    assert_eq!(d2, t0 + Duration::from_millis(20));

    // After a long stall (> MAX_PACING_CATCHUP), resets to `now + duration` (no burst drain).
    let stale_now = t0 + Duration::from_millis(200);
    let d3 = advance_pacing_deadline(
        Some(d1),
        stale_now,
        Duration::from_millis(10),
        MAX_PACING_CATCHUP,
    );
    assert_eq!(d3, stale_now + Duration::from_millis(10));
}

#[test]
fn async_worker_paces_tx_and_drains_io_before_pcm_release() {
    let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 512 * 1024]));
    let backend = MockSpiBackend::new();
    let mux = SpiMux::new(backend.clone());
    let mock_audio = MockAudioBackend::new(0x11);
    let snd = VirtioSound::new(Arc::clone(&mock_audio) as Arc<dyn AudioBackend>);
    let vpci = Arc::new(VirtioPciDevice::new(
        Box::new(VirtioSoundAdapter(Arc::clone(&snd))),
        Arc::clone(&mem),
        mux.line(7, 23),
    ));
    snd.set_vpci(&vpci);
    snd.start_worker().unwrap();

    // Bring VirtIO PCI device to DRIVER_OK with queues 0 (ctrl) and 2 (tx) enabled.
    vpci.bar_write(COMMON_DRIVER_FEATURE_SELECT, &0u32.to_le_bytes());
    vpci.bar_write(
        COMMON_DRIVER_FEATURE,
        &(VIRTIO_RING_F_INDIRECT_DESC as u32).to_le_bytes(),
    );
    vpci.bar_write(COMMON_DRIVER_FEATURE_SELECT, &1u32.to_le_bytes());
    vpci.bar_write(
        COMMON_DRIVER_FEATURE,
        &((VIRTIO_F_VERSION_1 >> 32) as u32).to_le_bytes(),
    );
    vpci.bar_write(
        COMMON_DEVICE_STATUS,
        &[VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK],
    );

    let setup_vq = |q_idx: u16, base_off: u64, size: u16| {
        vpci.bar_write(COMMON_QUEUE_SELECT, &q_idx.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_SIZE, &size.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_DESC, &(RAM_BASE + base_off).to_le_bytes());
        vpci.bar_write(
            COMMON_QUEUE_DRIVER,
            &(RAM_BASE + base_off + 0x1000).to_le_bytes(),
        );
        vpci.bar_write(
            COMMON_QUEUE_DEVICE,
            &(RAM_BASE + base_off + 0x2000).to_le_bytes(),
        );
        vpci.bar_write(COMMON_QUEUE_ENABLE, &1u16.to_le_bytes());
    };
    setup_vq(VQ_CONTROL, 0x1000, 32);
    setup_vq(VQ_TX, 0x5000, 32);

    vpci.bar_write(
        COMMON_DEVICE_STATUS,
        &[VIRTIO_STATUS_ACKNOWLEDGE
            | VIRTIO_STATUS_DRIVER
            | VIRTIO_STATUS_FEATURES_OK
            | VIRTIO_STATUS_DRIVER_OK],
    );

    // Verify BAR0 device config read via VirtioPciDevice.
    let mut cfg = [0u8; 12];
    vpci.bar_read(VIRTIO_DEVICE_OFF as u64, &mut cfg);
    assert_eq!(u32::from_le_bytes(cfg[0..4].try_into().unwrap()), NUM_JACKS);
    assert_eq!(
        u32::from_le_bytes(cfg[4..8].try_into().unwrap()),
        NUM_STREAMS
    );
    assert_eq!(
        u32::from_le_bytes(cfg[8..12].try_into().unwrap()),
        NUM_CHMAPS
    );

    let mut ctrl = QueueRig::new(&mem, 0x1000, 32);
    let mut tx = QueueRig::new(&mem, 0x5000, 32);

    let notify_q = |q_idx: u16| {
        vpci.bar_write(
            (VIRTIO_NOTIFY_OFF as u64) + (q_idx as u64) * 4,
            &q_idx.to_le_bytes(),
        );
    };

    // SET_PARAMS (stereo S16 48 kHz, 1920B = 10ms) + PREPARE (NOT started yet!)
    let req_gpa = RAM_BASE + 0x30_000;
    let resp_gpa = RAM_BASE + 0x31_000;
    mem.write_slice(
        req_gpa,
        &set_params_req(
            STREAM_ID_OUTPUT,
            7_680,
            1_920,
            0,
            2,
            VIRTIO_SND_PCM_FMT_S16,
            VIRTIO_SND_PCM_RATE_48000,
        ),
    )
    .unwrap();
    ctrl.push_chain(&mem, &[(req_gpa, 24, false), (resp_gpa, 4, true)]);
    notify_q(VQ_CONTROL);
    assert_eq!(ctrl.used_idx(&mem), 1);

    mem.write_slice(req_gpa, &pcm_hdr(VIRTIO_SND_R_PCM_PREPARE, 0))
        .unwrap();
    ctrl.push_chain(&mem, &[(req_gpa, 8, false), (resp_gpa, 4, true)]);
    notify_q(VQ_CONTROL);
    assert_eq!(ctrl.used_idx(&mem), 2);

    // Pre-buffer a TX descriptor while Prepared; it must stay pending until START or RELEASE.
    let xfer_gpa = RAM_BASE + 0x32_000;
    let pcm_gpa = RAM_BASE + 0x33_000;
    let st_gpa = RAM_BASE + 0x34_000;
    mem.write_slice(xfer_gpa, &0u32.to_le_bytes()).unwrap();
    mem.write_slice(pcm_gpa, &vec![0x77u8; 1_920]).unwrap();
    tx.push_chain(
        &mem,
        &[
            (xfer_gpa, 4, false),
            (pcm_gpa, 1_920, false),
            (st_gpa, 8, true),
        ],
    );
    notify_q(VQ_TX);
    assert_eq!(tx.used_idx(&mem), 0, "pre-buffered TX must wait for START");

    // START playback -> paced completion arrives after ~10 ms.
    let t_start = Instant::now();
    mem.write_slice(req_gpa, &pcm_hdr(VIRTIO_SND_R_PCM_START, 0))
        .unwrap();
    ctrl.push_chain(&mem, &[(req_gpa, 8, false), (resp_gpa, 4, true)]);
    notify_q(VQ_CONTROL);
    assert_eq!(ctrl.used_idx(&mem), 3);

    let deadline = Instant::now() + Duration::from_secs(2);
    while tx.used_idx(&mem) < 1 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(tx.used_idx(&mem), 1, "paced TX descriptor did not complete");
    assert!(
        t_start.elapsed() >= Duration::from_millis(5),
        "TX completed too quickly ({:?}), pacing inactive",
        t_start.elapsed()
    );
    assert!(backend.level(7));

    // STOP, enqueue another TX buffer while Prepared, then issue PCM_RELEASE:
    // the pending TX buffer MUST complete BEFORE PCM_RELEASE finishes.
    mem.write_slice(req_gpa, &pcm_hdr(VIRTIO_SND_R_PCM_STOP, 0))
        .unwrap();
    ctrl.push_chain(&mem, &[(req_gpa, 8, false), (resp_gpa, 4, true)]);
    notify_q(VQ_CONTROL);
    assert_eq!(ctrl.used_idx(&mem), 4);

    tx.push_chain(
        &mem,
        &[
            (xfer_gpa, 4, false),
            (pcm_gpa, 1_920, false),
            (st_gpa, 8, true),
        ],
    );
    notify_q(VQ_TX);
    assert_eq!(tx.used_idx(&mem), 1);

    mem.write_slice(req_gpa, &pcm_hdr(VIRTIO_SND_R_PCM_RELEASE, 0))
        .unwrap();
    ctrl.push_chain(&mem, &[(req_gpa, 8, false), (resp_gpa, 4, true)]);
    notify_q(VQ_CONTROL);

    let deadline2 = Instant::now() + Duration::from_secs(2);
    while ctrl.used_idx(&mem) < 5 && Instant::now() < deadline2 {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(ctrl.used_idx(&mem), 5, "PCM_RELEASE did not complete");
    assert_eq!(
        tx.used_idx(&mem),
        2,
        "pending TX buffer must be completed before PCM_RELEASE"
    );

    snd.shutdown();
}

#[test]
fn snapshot_and_restore_preserves_stream_state_and_reopens_backend() {
    let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 512 * 1024]);
    let mut ctrl = QueueRig::new(&mem, 0x1000, 64);

    let mock1 = MockAudioBackend::new(0x22);
    let snd1 = VirtioSound::new(Arc::clone(&mock1) as Arc<dyn AudioBackend>);
    let dev1 = VirtioSoundAdapter(Arc::clone(&snd1));

    let _ = send_ctrl(
        &dev1,
        &mut ctrl,
        &mem,
        &set_params_req(
            STREAM_ID_OUTPUT,
            15_360,
            3_840,
            0,
            2,
            VIRTIO_SND_PCM_FMT_FLOAT,
            VIRTIO_SND_PCM_RATE_48000,
        ),
        4,
    );
    let _ = send_ctrl(
        &dev1,
        &mut ctrl,
        &mem,
        &pcm_hdr(VIRTIO_SND_R_PCM_PREPARE, STREAM_ID_OUTPUT),
        4,
    );
    let _ = send_ctrl(
        &dev1,
        &mut ctrl,
        &mem,
        &pcm_hdr(VIRTIO_SND_R_PCM_START, STREAM_ID_OUTPUT),
        4,
    );

    let snap = snd1.snapshot_state(23);
    assert_eq!(snap.dev_num, 23);
    assert_eq!(snap.streams.len(), 2);
    assert_eq!(snap.streams[0].state, PcmStreamState::Running as u8);
    assert_eq!(snap.streams[1].state, PcmStreamState::Idle as u8);

    // Restore into a fresh device with a fresh host audio backend.
    let mock2 = MockAudioBackend::new(0x33);
    let snd2 = VirtioSound::new(Arc::clone(&mock2) as Arc<dyn AudioBackend>);
    snd2.restore_state(&snap).unwrap();
    assert_eq!(mock2.open_out_count.load(Ordering::SeqCst), 1);
    assert!(mock2.started.load(Ordering::SeqCst));
    assert_eq!(snd2.snapshot_state(23), snap);

    // Corrupt stream state rejected cleanly.
    let mut bad = snap.clone();
    bad.streams[0].state = 99;
    assert!(snd2.restore_state(&bad).is_err());
}

#[test]
fn broadcast_ring_bounds_capacity_and_counts_drops() {
    let ring = AudioBroadcastRing::new(2);
    let params = PcmParams {
        sample_rate: 48_000,
        channels: 2,
        format: PcmFormat::S16,
        buffer_bytes: 7_680,
        period_bytes: 1_920,
    };
    ring.on_playback_pcm(params, &[1, 2, 3, 4]);
    ring.on_playback_pcm(params, &[5, 6, 7, 8]);
    ring.on_playback_pcm(params, &[9, 10, 11, 12]);
    assert_eq!(ring.len(), 2);
    assert_eq!(ring.dropped_chunks(), 1);
    assert_eq!(ring.pop_chunk().unwrap().data, vec![5, 6, 7, 8]);
    assert_eq!(ring.pop_chunk().unwrap().data, vec![9, 10, 11, 12]);
    assert!(ring.is_empty());
}

#[test]
fn audio_mode_parser_handles_valid_and_invalid_values() {
    assert_eq!(AudioMode::parse("none").unwrap(), AudioMode::None);
    assert_eq!(AudioMode::parse("off").unwrap(), AudioMode::None);
    assert_eq!(AudioMode::parse("auto").unwrap(), AudioMode::Auto);
    assert_eq!(AudioMode::parse("null").unwrap(), AudioMode::Null);
    assert_eq!(AudioMode::parse("DUMMY").unwrap(), AudioMode::Null);
    assert!(AudioMode::parse("oss").is_err());
}

#[test]
fn msix_pci_bus_exposes_virtio_sound_ids_and_16k_bar0_config() {
    use crate::boot::{PCIE_MMIO32_BASE, PCIE_MMIO32_SIZE};
    use crate::pci::{PciBus, PCI_VENDOR_VIRTIO};
    use crate::pci_msi::{Gicv2mFrame, MsiBackend, PAGE16K_BAR0_DEVICE_OFF};

    struct CountMsi(AtomicUsize);
    impl MsiBackend for CountMsi {
        fn inject_msi_spi(&self, _spi: u32) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 256 * 1024]));
    let spi_backend = MockSpiBackend::new();
    let mux = SpiMux::new(spi_backend);
    let gicv2m = Arc::new(Gicv2mFrame::new(Arc::new(CountMsi(AtomicUsize::new(0)))));
    let mut bus = PciBus::new_with_msix(PCIE_MMIO32_BASE, PCIE_MMIO32_SIZE, gicv2m);

    let snd = VirtioSound::new(Arc::new(NullAudioBackend));
    let vpci = Arc::new(VirtioPciDevice::new(
        Box::new(VirtioSoundAdapter(Arc::clone(&snd))),
        Arc::clone(&mem),
        mux.line(6, 23),
    ));
    snd.set_vpci(&vpci);
    bus.add_virtio_device(23, vpci).unwrap();

    // ECAM read for bus 0, slot 23, func 0.
    let ecam_base = 23u64 << 15;
    let mut id_reg = [0u8; 4];
    bus.ecam_read(ecam_base, &mut id_reg);
    assert_eq!(
        u16::from_le_bytes(id_reg[0..2].try_into().unwrap()),
        PCI_VENDOR_VIRTIO
    );
    assert_eq!(
        u16::from_le_bytes(id_reg[2..4].try_into().unwrap()),
        PCI_DEVICE_VIRTIO_SOUND
    );

    let mut class_reg = [0u8; 4];
    bus.ecam_read(ecam_base + 0x08, &mut class_reg);
    assert_eq!(class_reg[0], 0x01); // Modern VirtIO revision
    assert_eq!(
        u32::from_le_bytes([class_reg[1], class_reg[2], class_reg[3], 0]),
        PCI_CLASS_MULTIMEDIA_AUDIO
    );

    let mut subsys = [0u8; 4];
    bus.ecam_read(ecam_base + 0x2c, &mut subsys);
    assert_eq!(
        u16::from_le_bytes(subsys[0..2].try_into().unwrap()),
        PCI_VENDOR_VIRTIO
    );
    assert_eq!(
        u16::from_le_bytes(subsys[2..4].try_into().unwrap()),
        VIRTIO_ID_SOUND
    );

    // Program BAR0 (64 KiB aligned) and enable Memory Space + Bus Master, then read 12-byte device config.
    let bar0_addr = PCIE_MMIO32_BASE + 0x10_0000;
    bus.ecam_write(ecam_base + 0x10, &(bar0_addr as u32).to_le_bytes());
    bus.ecam_write(ecam_base + 0x04, &0x0006u16.to_le_bytes());

    let mut cfg = [0u8; 12];
    bus.bar_read(bar0_addr + PAGE16K_BAR0_DEVICE_OFF as u64, &mut cfg);
    assert_eq!(u32::from_le_bytes(cfg[0..4].try_into().unwrap()), NUM_JACKS);
    assert_eq!(
        u32::from_le_bytes(cfg[4..8].try_into().unwrap()),
        NUM_STREAMS
    );
    assert_eq!(
        u32::from_le_bytes(cfg[8..12].try_into().unwrap()),
        NUM_CHMAPS
    );
}

#[test]
fn pcm_release_transitions_to_params_set_and_allows_direct_prepare() {
    let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 512 * 1024]);
    let mut ctrl = QueueRig::new(&mem, 0x1000, 64);
    let mock = MockAudioBackend::new(0x44);
    let snd = VirtioSound::new(Arc::clone(&mock) as Arc<dyn AudioBackend>);
    let dev = VirtioSoundAdapter(Arc::clone(&snd));

    let (resp, _) = send_ctrl(
        &dev,
        &mut ctrl,
        &mem,
        &set_params_req(
            STREAM_ID_OUTPUT,
            15_360,
            3_840,
            0,
            2,
            VIRTIO_SND_PCM_FMT_S16,
            VIRTIO_SND_PCM_RATE_48000,
        ),
        4,
    );
    assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_OK);

    for code in [
        VIRTIO_SND_R_PCM_PREPARE,
        VIRTIO_SND_R_PCM_START,
        VIRTIO_SND_R_PCM_STOP,
        VIRTIO_SND_R_PCM_RELEASE,
    ] {
        let (resp, _) = send_ctrl(&dev, &mut ctrl, &mem, &pcm_hdr(code, STREAM_ID_OUTPUT), 4);
        assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_OK);
    }

    // After PCM_RELEASE, state is ParamsSet with retained params: direct PREPARE -> START succeeds.
    let snap = snd.snapshot_state(23);
    assert_eq!(snap.streams[0].state, PcmStreamState::ParamsSet as u8);
    assert_eq!(snap.streams[0].buffer_bytes, 15_360);
    assert_eq!(snap.streams[0].period_bytes, 3_840);

    let (resp, _) = send_ctrl(
        &dev,
        &mut ctrl,
        &mem,
        &pcm_hdr(VIRTIO_SND_R_PCM_PREPARE, STREAM_ID_OUTPUT),
        4,
    );
    assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_OK);
    let (resp, _) = send_ctrl(
        &dev,
        &mut ctrl,
        &mem,
        &pcm_hdr(VIRTIO_SND_R_PCM_START, STREAM_ID_OUTPUT),
        4,
    );
    assert_eq!(read_u32_le(&resp, 0), VIRTIO_SND_S_OK);
    assert_eq!(mock.open_out_count.load(Ordering::SeqCst), 2);
}

fn setup_vpci_for_async(
    mem: &Arc<GuestMemory>,
    snd: &Arc<VirtioSound>,
) -> (Arc<VirtioPciDevice>, QueueRig, QueueRig) {
    let backend = MockSpiBackend::new();
    let mux = SpiMux::new(backend);
    let vpci = Arc::new(VirtioPciDevice::new(
        Box::new(VirtioSoundAdapter(Arc::clone(snd))),
        Arc::clone(mem),
        mux.line(7, 23),
    ));
    snd.set_vpci(&vpci);
    snd.start_worker().unwrap();

    vpci.bar_write(COMMON_DRIVER_FEATURE_SELECT, &0u32.to_le_bytes());
    vpci.bar_write(
        COMMON_DRIVER_FEATURE,
        &(VIRTIO_RING_F_INDIRECT_DESC as u32).to_le_bytes(),
    );
    vpci.bar_write(COMMON_DRIVER_FEATURE_SELECT, &1u32.to_le_bytes());
    vpci.bar_write(
        COMMON_DRIVER_FEATURE,
        &((VIRTIO_F_VERSION_1 >> 32) as u32).to_le_bytes(),
    );
    vpci.bar_write(
        COMMON_DEVICE_STATUS,
        &[VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK],
    );

    let setup_vq = |q_idx: u16, base_off: u64, size: u16| {
        vpci.bar_write(COMMON_QUEUE_SELECT, &q_idx.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_SIZE, &size.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_DESC, &(RAM_BASE + base_off).to_le_bytes());
        vpci.bar_write(
            COMMON_QUEUE_DRIVER,
            &(RAM_BASE + base_off + 0x1000).to_le_bytes(),
        );
        vpci.bar_write(
            COMMON_QUEUE_DEVICE,
            &(RAM_BASE + base_off + 0x2000).to_le_bytes(),
        );
        vpci.bar_write(COMMON_QUEUE_ENABLE, &1u16.to_le_bytes());
    };
    setup_vq(VQ_CONTROL, 0x1000, 32);
    setup_vq(VQ_TX, 0x5000, 32);
    vpci.bar_write(
        COMMON_DEVICE_STATUS,
        &[VIRTIO_STATUS_ACKNOWLEDGE
            | VIRTIO_STATUS_DRIVER
            | VIRTIO_STATUS_FEATURES_OK
            | VIRTIO_STATUS_DRIVER_OK],
    );
    let ctrl = QueueRig::new(mem, 0x1000, 32);
    let tx = QueueRig::new(mem, 0x5000, 32);
    (vpci, ctrl, tx)
}

#[test]
fn inflight_delivery_delays_pcm_release_and_drain_fails_closed_on_timeout() {
    struct GatedOutputStream {
        entered: Arc<(Mutex<bool>, Condvar)>,
        release: Arc<(Mutex<bool>, Condvar)>,
        written: Arc<Mutex<Vec<u8>>>,
        period_bytes: u32,
    }
    impl AudioOutputStream for GatedOutputStream {
        fn start(&mut self) {}
        fn stop(&mut self) {}
        fn write_pcm(&mut self, data: &[u8]) -> usize {
            {
                let (m, cv) = &*self.entered;
                *m.lock().unwrap() = true;
                cv.notify_all();
            }
            {
                let (m, cv) = &*self.release;
                let mut g = m.lock().unwrap();
                while !*g {
                    g = cv.wait(g).unwrap();
                }
            }
            self.written.lock().unwrap().extend_from_slice(data);
            data.len()
        }
        fn latency_bytes(&self) -> u32 {
            self.period_bytes
        }
    }
    struct GatedBackend {
        entered: Arc<(Mutex<bool>, Condvar)>,
        release: Arc<(Mutex<bool>, Condvar)>,
        written: Arc<Mutex<Vec<u8>>>,
    }
    impl AudioBackend for GatedBackend {
        fn name(&self) -> &'static str {
            "gated-mock"
        }
        fn open_output(&self, params: PcmParams) -> Result<Box<dyn AudioOutputStream>, String> {
            Ok(Box::new(GatedOutputStream {
                entered: Arc::clone(&self.entered),
                release: Arc::clone(&self.release),
                written: Arc::clone(&self.written),
                period_bytes: params.period_bytes,
            }))
        }
        fn open_input(&self, params: PcmParams) -> Result<Box<dyn AudioInputStream>, String> {
            Ok(Box::new(NullInputStream::new(params)))
        }
    }

    let entered = Arc::new((Mutex::new(false), Condvar::new()));
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let written = Arc::new(Mutex::new(Vec::new()));
    let backend = Arc::new(GatedBackend {
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
        written: Arc::clone(&written),
    });

    let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 512 * 1024]));
    let snd = VirtioSound::new(backend);
    let (vpci, mut ctrl, mut tx) = setup_vpci_for_async(&mem, &snd);
    let notify_q = |q_idx: u16| {
        vpci.bar_write(
            (VIRTIO_NOTIFY_OFF as u64) + (q_idx as u64) * 4,
            &q_idx.to_le_bytes(),
        );
    };

    let req_gpa = RAM_BASE + 0x30_000;
    let resp_gpa = RAM_BASE + 0x31_000;
    let xfer_gpa = RAM_BASE + 0x32_000;
    let pcm_gpa = RAM_BASE + 0x33_000;
    let st_gpa = RAM_BASE + 0x34_000;

    // SET_PARAMS -> PREPARE -> START
    mem.write_slice(
        req_gpa,
        &set_params_req(
            STREAM_ID_OUTPUT,
            7_680,
            1_920,
            0,
            2,
            VIRTIO_SND_PCM_FMT_S16,
            VIRTIO_SND_PCM_RATE_48000,
        ),
    )
    .unwrap();
    ctrl.push_chain(&mem, &[(req_gpa, 24, false), (resp_gpa, 4, true)]);
    notify_q(VQ_CONTROL);
    mem.write_slice(req_gpa, &pcm_hdr(VIRTIO_SND_R_PCM_PREPARE, 0))
        .unwrap();
    ctrl.push_chain(&mem, &[(req_gpa, 8, false), (resp_gpa, 4, true)]);
    notify_q(VQ_CONTROL);
    mem.write_slice(req_gpa, &pcm_hdr(VIRTIO_SND_R_PCM_START, 0))
        .unwrap();
    ctrl.push_chain(&mem, &[(req_gpa, 8, false), (resp_gpa, 4, true)]);
    notify_q(VQ_CONTROL);
    assert_eq!(ctrl.used_idx(&mem), 3);

    // Enqueue TX #1 and wait until worker enters `write_pcm` (inflight_deliveries == 1).
    mem.write_slice(xfer_gpa, &0u32.to_le_bytes()).unwrap();
    mem.write_slice(pcm_gpa, &vec![0x33u8; 1_920]).unwrap();
    tx.push_chain(
        &mem,
        &[
            (xfer_gpa, 4, false),
            (pcm_gpa, 1_920, false),
            (st_gpa, 8, true),
        ],
    );
    notify_q(VQ_TX);
    {
        let (m, cv) = &*entered;
        let mut g = m.lock().unwrap();
        while !*g {
            g = cv.wait(g).unwrap();
        }
    }

    // While worker is in-flight outside `state`, drain MUST fail closed on short timeout.
    assert!(
        snd.drain_async_io_with_timeout(Duration::from_millis(40))
            .is_err(),
        "drain_async_io must fail closed when inflight_deliveries > 0 exceeds timeout"
    );

    // Issue STOP + PCM_RELEASE while TX #1 is still in-flight: PCM_RELEASE must NOT overtake it!
    mem.write_slice(req_gpa, &pcm_hdr(VIRTIO_SND_R_PCM_STOP, 0))
        .unwrap();
    ctrl.push_chain(&mem, &[(req_gpa, 8, false), (resp_gpa, 4, true)]);
    notify_q(VQ_CONTROL);
    assert_eq!(ctrl.used_idx(&mem), 4);

    mem.write_slice(req_gpa, &pcm_hdr(VIRTIO_SND_R_PCM_RELEASE, 0))
        .unwrap();
    ctrl.push_chain(&mem, &[(req_gpa, 8, false), (resp_gpa, 4, true)]);
    notify_q(VQ_CONTROL);
    assert_eq!(
        ctrl.used_idx(&mem),
        4,
        "PCM_RELEASE must defer while prior TX delivery is still in-flight"
    );

    // Immediately pipeline a new PREPARE -> TX #2 while old PendingRelease is queued:
    // the old PendingRelease MUST NOT wipe TX #2!
    mem.write_slice(req_gpa, &pcm_hdr(VIRTIO_SND_R_PCM_PREPARE, 0))
        .unwrap();
    ctrl.push_chain(&mem, &[(req_gpa, 8, false), (resp_gpa, 4, true)]);
    notify_q(VQ_CONTROL);
    assert_eq!(ctrl.used_idx(&mem), 5);

    let pcm2_gpa = RAM_BASE + 0x36_000;
    let st2_gpa = RAM_BASE + 0x37_000;
    mem.write_slice(pcm2_gpa, &vec![0x99u8; 1_920]).unwrap();
    tx.push_chain(
        &mem,
        &[
            (xfer_gpa, 4, false),
            (pcm2_gpa, 1_920, false),
            (st2_gpa, 8, true),
        ],
    );
    notify_q(VQ_TX);

    // Unblock gated `write_pcm`.
    {
        let (m, cv) = &*release;
        *m.lock().unwrap() = true;
        cv.notify_all();
    }

    let deadline = Instant::now() + Duration::from_secs(2);
    while ctrl.used_idx(&mem) < 6 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(ctrl.used_idx(&mem), 6, "deferred PCM_RELEASE did not complete");
    assert_eq!(
        tx.used_idx(&mem),
        1,
        "only detached TX #1 should complete with old PendingRelease; new TX #2 must remain queued until START/drain"
    );

    // Now drain completes TX #2 cleanly and returns Ok.
    snd.drain_async_io_with_timeout(Duration::from_secs(2))
        .unwrap();
    assert_eq!(tx.used_idx(&mem), 2);
    snd.shutdown();
}

#[test]
fn flush_quiesces_pending_io_and_live_snapshot_keeps_audio_running() {
    let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 512 * 1024]));
    let mock = MockAudioBackend::new(0x55);
    let snd = VirtioSound::new(Arc::clone(&mock) as Arc<dyn AudioBackend>);
    let (vpci, mut ctrl, mut tx) = setup_vpci_for_async(&mem, &snd);
    let notify_q = |q_idx: u16| {
        vpci.bar_write(
            (VIRTIO_NOTIFY_OFF as u64) + (q_idx as u64) * 4,
            &q_idx.to_le_bytes(),
        );
    };

    let req_gpa = RAM_BASE + 0x30_000;
    let resp_gpa = RAM_BASE + 0x31_000;
    let xfer_gpa = RAM_BASE + 0x32_000;
    let pcm_gpa = RAM_BASE + 0x33_000;
    let st_gpa = RAM_BASE + 0x34_000;

    mem.write_slice(
        req_gpa,
        &set_params_req(
            STREAM_ID_OUTPUT,
            7_680,
            1_920,
            0,
            2,
            VIRTIO_SND_PCM_FMT_S16,
            VIRTIO_SND_PCM_RATE_48000,
        ),
    )
    .unwrap();
    ctrl.push_chain(&mem, &[(req_gpa, 24, false), (resp_gpa, 4, true)]);
    notify_q(VQ_CONTROL);
    mem.write_slice(req_gpa, &pcm_hdr(VIRTIO_SND_R_PCM_PREPARE, 0))
        .unwrap();
    ctrl.push_chain(&mem, &[(req_gpa, 8, false), (resp_gpa, 4, true)]);
    notify_q(VQ_CONTROL);
    mem.write_slice(req_gpa, &pcm_hdr(VIRTIO_SND_R_PCM_START, 0))
        .unwrap();
    ctrl.push_chain(&mem, &[(req_gpa, 8, false), (resp_gpa, 4, true)]);
    notify_q(VQ_CONTROL);
    assert!(mock.started.load(Ordering::SeqCst));

    // Enqueue a long (500ms) TX buffer, then pause via `vpci.flush()` before pacing expires.
    mem.write_slice(xfer_gpa, &0u32.to_le_bytes()).unwrap();
    mem.write_slice(pcm_gpa, &vec![0x11u8; 96_000]).unwrap();
    tx.push_chain(
        &mem,
        &[
            (xfer_gpa, 4, false),
            (pcm_gpa, 96_000, false),
            (st_gpa, 8, true),
        ],
    );
    notify_q(VQ_TX);

    // VM pause calls `pci_bus.flush_all()` -> `vpci.flush()` -> must drain immediately.
    vpci.flush();
    assert_eq!(
        tx.used_idx(&mem),
        1,
        "flush() must synchronously quiesce pending TX at VM pause"
    );

    // Live snapshot must NOT stop the running host audio stream.
    let _pci_snap = vpci.snapshot().unwrap();
    assert!(
        !mock.stopped.load(Ordering::SeqCst),
        "live snapshot must not call stop() on a running host audio stream"
    );

    // After resume, new playback PCM continues seamlessly.
    mock.written.lock().unwrap().clear();
    let post_pcm = vec![0x42u8; 1_920];
    mem.write_slice(pcm_gpa, &post_pcm).unwrap();
    tx.push_chain(
        &mem,
        &[
            (xfer_gpa, 4, false),
            (pcm_gpa, post_pcm.len() as u32, false),
            (st_gpa, 8, true),
        ],
    );
    notify_q(VQ_TX);
    let deadline = Instant::now() + Duration::from_secs(2);
    while tx.used_idx(&mem) < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(tx.used_idx(&mem), 2);
    assert_eq!(*mock.written.lock().unwrap(), post_pcm);
    snd.shutdown();
}

#[test]
fn partial_write_preserves_unwritten_tail_across_retries() {
    struct PartialOutputStream {
        chunk_limit: usize,
        received: Arc<Mutex<Vec<u8>>>,
        write_calls: Arc<AtomicUsize>,
        period_bytes: u32,
    }
    impl AudioOutputStream for PartialOutputStream {
        fn start(&mut self) {}
        fn stop(&mut self) {}
        fn write_pcm(&mut self, data: &[u8]) -> usize {
            self.write_calls.fetch_add(1, Ordering::SeqCst);
            let n = data.len().min(self.chunk_limit);
            self.received.lock().unwrap().extend_from_slice(&data[..n]);
            n
        }
        fn latency_bytes(&self) -> u32 {
            self.period_bytes
        }
    }
    struct PartialBackend {
        chunk_limit: usize,
        received: Arc<Mutex<Vec<u8>>>,
        write_calls: Arc<AtomicUsize>,
    }
    impl AudioBackend for PartialBackend {
        fn name(&self) -> &'static str {
            "partial-mock"
        }
        fn open_output(&self, params: PcmParams) -> Result<Box<dyn AudioOutputStream>, String> {
            Ok(Box::new(PartialOutputStream {
                chunk_limit: self.chunk_limit,
                received: Arc::clone(&self.received),
                write_calls: Arc::clone(&self.write_calls),
                period_bytes: params.period_bytes,
            }))
        }
        fn open_input(&self, params: PcmParams) -> Result<Box<dyn AudioInputStream>, String> {
            Ok(Box::new(NullInputStream::new(params)))
        }
    }

    let received = Arc::new(Mutex::new(Vec::new()));
    let write_calls = Arc::new(AtomicUsize::new(0));
    let backend = Arc::new(PartialBackend {
        chunk_limit: 480,
        received: Arc::clone(&received),
        write_calls: Arc::clone(&write_calls),
    });

    let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 512 * 1024]));
    let snd = VirtioSound::new(backend);
    let tap = AudioBroadcastRing::new(16);
    snd.set_pcm_tap(Some(Arc::clone(&tap) as Arc<dyn AudioPcmTap>));
    let (vpci, mut ctrl, mut tx) = setup_vpci_for_async(&mem, &snd);
    let notify_q = |q_idx: u16| {
        vpci.bar_write(
            (VIRTIO_NOTIFY_OFF as u64) + (q_idx as u64) * 4,
            &q_idx.to_le_bytes(),
        );
    };

    let req_gpa = RAM_BASE + 0x30_000;
    let resp_gpa = RAM_BASE + 0x31_000;
    let xfer_gpa = RAM_BASE + 0x32_000;
    let pcm_gpa = RAM_BASE + 0x33_000;
    let st_gpa = RAM_BASE + 0x34_000;

    mem.write_slice(
        req_gpa,
        &set_params_req(
            STREAM_ID_OUTPUT,
            7_680,
            1_920,
            0,
            2,
            VIRTIO_SND_PCM_FMT_S16,
            VIRTIO_SND_PCM_RATE_48000,
        ),
    )
    .unwrap();
    ctrl.push_chain(&mem, &[(req_gpa, 24, false), (resp_gpa, 4, true)]);
    notify_q(VQ_CONTROL);
    mem.write_slice(req_gpa, &pcm_hdr(VIRTIO_SND_R_PCM_PREPARE, 0))
        .unwrap();
    ctrl.push_chain(&mem, &[(req_gpa, 8, false), (resp_gpa, 4, true)]);
    notify_q(VQ_CONTROL);
    mem.write_slice(req_gpa, &pcm_hdr(VIRTIO_SND_R_PCM_START, 0))
        .unwrap();
    ctrl.push_chain(&mem, &[(req_gpa, 8, false), (resp_gpa, 4, true)]);
    notify_q(VQ_CONTROL);

    // 1920 bytes with 480-byte partial writes requires 4 sequential write_pcm calls.
    let expected: Vec<u8> = (0..1_920usize).map(|i| (i.wrapping_mul(7) & 0xff) as u8).collect();
    mem.write_slice(xfer_gpa, &0u32.to_le_bytes()).unwrap();
    mem.write_slice(pcm_gpa, &expected).unwrap();
    tx.push_chain(
        &mem,
        &[
            (xfer_gpa, 4, false),
            (pcm_gpa, expected.len() as u32, false),
            (st_gpa, 8, true),
        ],
    );
    notify_q(VQ_TX);

    let deadline = Instant::now() + Duration::from_secs(2);
    while tx.used_idx(&mem) < 1 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(tx.used_idx(&mem), 1);
    assert_eq!(write_calls.load(Ordering::SeqCst), 4);
    assert_eq!(*received.lock().unwrap(), expected);

    // Broadcast tap also received each accepted slice exactly once without duplication.
    let mut tapped = Vec::new();
    while let Some(c) = tap.pop_chunk() {
        tapped.extend_from_slice(&c.data);
    }
    assert_eq!(tapped, expected);
    snd.shutdown();
}

#[test]
fn pending_byte_cap_and_oversized_or_unaligned_txq_rejected() {
    // 12 MiB guest RAM to construct 4 MiB buffers cleanly.
    let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 12 * 1024 * 1024]));
    let snd = VirtioSound::new(Arc::new(NullAudioBackend));
    let (vpci, mut ctrl, mut tx) = setup_vpci_for_async(&mem, &snd);
    let notify_q = |q_idx: u16| {
        vpci.bar_write(
            (VIRTIO_NOTIFY_OFF as u64) + (q_idx as u64) * 4,
            &q_idx.to_le_bytes(),
        );
    };

    let req_gpa = RAM_BASE + 0x30_000;
    let resp_gpa = RAM_BASE + 0x31_000;
    let xfer_gpa = RAM_BASE + 0x32_000;
    let st_gpa = RAM_BASE + 0x34_000;
    let big_pcm_gpa = RAM_BASE + 0x10_0000;

    // SET_PARAMS (stereo S16 = 4B/frame) -> PREPARE (not started so buffers stay pending).
    mem.write_slice(
        req_gpa,
        &set_params_req(
            STREAM_ID_OUTPUT,
            15_360,
            3_840,
            0,
            2,
            VIRTIO_SND_PCM_FMT_S16,
            VIRTIO_SND_PCM_RATE_48000,
        ),
    )
    .unwrap();
    ctrl.push_chain(&mem, &[(req_gpa, 24, false), (resp_gpa, 4, true)]);
    notify_q(VQ_CONTROL);
    mem.write_slice(req_gpa, &pcm_hdr(VIRTIO_SND_R_PCM_PREPARE, 0))
        .unwrap();
    ctrl.push_chain(&mem, &[(req_gpa, 8, false), (resp_gpa, 4, true)]);
    notify_q(VQ_CONTROL);
    mem.write_slice(xfer_gpa, &0u32.to_le_bytes()).unwrap();

    // Unaligned payload (5 bytes vs 4B/frame) -> immediate BAD_MSG.
    tx.push_chain(
        &mem,
        &[(xfer_gpa, 4, false), (big_pcm_gpa, 5, false), (st_gpa, 8, true)],
    );
    notify_q(VQ_TX);
    assert_eq!(tx.used_idx(&mem), 1);
    let mut st_raw = [0u8; 8];
    mem.read_slice(st_gpa, &mut st_raw).unwrap();
    assert_eq!(read_u32_le(&st_raw, 0), VIRTIO_SND_S_BAD_MSG);

    // Oversized readable chain (> 4 MiB + 4) -> immediate BAD_MSG (no silent truncation).
    tx.push_chain(
        &mem,
        &[
            (xfer_gpa, 4, false),
            (big_pcm_gpa, (MAX_PCM_XFER_BYTES + 8) as u32, false),
            (st_gpa, 8, true),
        ],
    );
    notify_q(VQ_TX);
    assert_eq!(tx.used_idx(&mem), 2);
    mem.read_slice(st_gpa, &mut st_raw).unwrap();
    assert_eq!(read_u32_le(&st_raw, 0), VIRTIO_SND_S_BAD_MSG);

    // Queue 2 x 4 MiB (= 8 MiB == MAX_PENDING_BYTES_PER_STREAM): both accepted as pending.
    for _ in 0..2 {
        tx.push_chain(
            &mem,
            &[
                (xfer_gpa, 4, false),
                (big_pcm_gpa, MAX_PCM_XFER_BYTES as u32, false),
                (st_gpa, 8, true),
            ],
        );
        notify_q(VQ_TX);
    }
    assert_eq!(tx.used_idx(&mem), 2);

    // 3rd buffer exceeds 8 MiB pending byte cap -> immediate S_IO_ERR.
    tx.push_chain(
        &mem,
        &[
            (xfer_gpa, 4, false),
            (big_pcm_gpa, 64, false),
            (st_gpa, 8, true),
        ],
    );
    notify_q(VQ_TX);
    assert_eq!(tx.used_idx(&mem), 3);
    mem.read_slice(st_gpa, &mut st_raw).unwrap();
    assert_eq!(read_u32_le(&st_raw, 0), VIRTIO_SND_S_IO_ERR);

    // Calling SET_PARAMS while Prepared detaches & completes stale pre-buffered TX cleanly.
    mem.write_slice(
        req_gpa,
        &set_params_req(
            STREAM_ID_OUTPUT,
            7_680,
            1_920,
            0,
            2,
            VIRTIO_SND_PCM_FMT_S16,
            VIRTIO_SND_PCM_RATE_48000,
        ),
    )
    .unwrap();
    ctrl.push_chain(&mem, &[(req_gpa, 24, false), (resp_gpa, 4, true)]);
    notify_q(VQ_CONTROL);

    let deadline = Instant::now() + Duration::from_secs(2);
    while tx.used_idx(&mem) < 5 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(
        tx.used_idx(&mem),
        5,
        "SET_PARAMS from Prepared must complete stale pre-buffered TX buffers"
    );
    snd.shutdown();
}

#[test]
fn restore_state_rejects_truncated_and_duplicate_stream_lists() {
    let snd = VirtioSound::new(Arc::new(NullAudioBackend));
    let truncated = VirtioSoundSnapshot {
        dev_num: 23,
        streams: vec![VirtioSoundStreamSnapshot {
            stream_id: 0,
            state: 0,
            buffer_bytes: 0,
            period_bytes: 0,
            features: 0,
            channels: 0,
            format: 0,
            rate: 0,
        }],
    };
    assert!(snd.restore_state(&truncated).is_err());

    let duplicate = VirtioSoundSnapshot {
        dev_num: 23,
        streams: vec![truncated.streams[0], truncated.streams[0]],
    };
    assert!(snd.restore_state(&duplicate).is_err());
}

#[test]
fn drop_stops_running_worker_without_explicit_shutdown() {
    let snd = VirtioSound::new(Arc::new(NullAudioBackend));
    let weak = Arc::downgrade(&snd);
    snd.start_worker().unwrap();
    drop(snd);
    assert!(
        weak.upgrade().is_none(),
        "VirtioSound must not retain a strong Arc self-reference in its worker thread"
    );
}

#[test]
fn linux_alsa_uapi_layout_and_device_node_parsing() {
    assert_eq!(std::mem::size_of::<alsa::SndMask>(), 32);
    assert_eq!(std::mem::size_of::<alsa::SndInterval>(), 12);
    assert_eq!(std::mem::size_of::<alsa::SndPcmHwParams>(), 608);
    assert_eq!(std::mem::size_of::<alsa::SndPcmSwParams>(), 136);
    assert_eq!(std::mem::size_of::<alsa::SndXferi>(), 24);
    assert_eq!(alsa::SNDRV_PCM_IOCTL_HW_PARAMS_RAW, 0xc260_4111);
    assert_eq!(alsa::SNDRV_PCM_IOCTL_SW_PARAMS_RAW, 0xc088_4113);
    assert_eq!(alsa::SNDRV_PCM_IOCTL_WRITEI_FRAMES_RAW, 0x4018_4150);
    assert_eq!(alsa::SNDRV_PCM_IOCTL_READI_FRAMES_RAW, 0x8018_4151);

    assert_eq!(alsa::parse_pcm_node_name("pcmC0D0p", 'p'), Some((0, 0)));
    assert_eq!(alsa::parse_pcm_node_name("pcmC1D2p", 'p'), Some((1, 2)));
    assert_eq!(alsa::parse_pcm_node_name("pcmC0D0c", 'p'), None);
    assert_eq!(alsa::parse_pcm_node_name("controlC0", 'p'), None);

    let hw = alsa::build_base_hw_params(PcmFormat::S16, 2, 48_000);
    assert_eq!(
        hw.masks[alsa::SNDRV_PCM_HW_PARAM_ACCESS].bits[0],
        1u32 << alsa::SNDRV_PCM_ACCESS_RW_INTERLEAVED
    );
    assert_eq!(
        hw.masks[alsa::SNDRV_PCM_HW_PARAM_FORMAT].bits[0],
        1u32 << alsa::SNDRV_PCM_FORMAT_S16_LE
    );
    assert_eq!(hw.interval(alsa::SNDRV_PCM_HW_PARAM_CHANNELS).min, 2);
    assert_eq!(hw.interval(alsa::SNDRV_PCM_HW_PARAM_RATE).min, 48_000);

    let sw_play = alsa::build_sw_params(480, 1_920, true);
    assert_eq!(sw_play.avail_min, 480);
    assert_eq!(sw_play.start_threshold, 480);
    assert_eq!(sw_play.stop_threshold, 1_920);

    let sw_cap = alsa::build_sw_params(480, 1_920, false);
    assert_eq!(sw_cap.start_threshold, 1);
}

#[test]
fn ipc_audio_backend_nonblocking_mmio_snapshot_rebind_and_exact_preroll() {
    use kido_audio_ipc::protocol::{
        AudioIpcMsg, MicPolicy, SampleFormat, StreamDirection, IPC_PACKET_SIZE, MSG_BYE,
        MSG_HELLO_REQ, MSG_HELLO_RESP, MSG_OPEN_STREAM_REQ, MSG_OPEN_STREAM_RESP, MSG_REBIND_REQ,
        MSG_REBIND_RESP, MSG_STREAM_CTRL, MSG_STREAM_CTRL_RESP, STATUS_OK,
    };
    use kido_audio_ipc::ring::{
        create_sealed_capture_ring, create_sealed_playback_ring, RingConfig, RingConsumer,
        RingProducer, WakeupFd,
    };
    use kido_audio_ipc::transport::{default_runtime_dir, AudioIpcListener};
    use std::os::unix::io::AsRawFd;
    use std::sync::atomic::AtomicBool;

    let rt_dir = default_runtime_dir().unwrap();

    // 1. Absent or stalled worker never blocks open/start/stop/drop.
    let missing_sock = rt_dir.join(format!("vmm-missing-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&missing_sock);
    let t0 = Instant::now();
    let offline = IpcAudioBackend::new(IpcAudioConfig {
        socket_path: missing_sock.clone(),
        vm_id: "vm-offline".to_string(),
        mic_policy: MicPolicy::Share,
    })
    .unwrap();
    assert!(!offline.is_started());
    offline.start().unwrap();
    assert!(offline.is_started());
    assert_eq!(offline.name(), "ipc");
    assert!(!offline.uses_host_device_nodes());
    let params = PcmParams {
        sample_rate: 48_000,
        channels: 2,
        format: PcmFormat::S16,
        buffer_bytes: 7_680,
        period_bytes: 1_920,
    };
    let mut out_s = offline.open_output(params).unwrap();
    out_s.start();
    assert_eq!(out_s.write_pcm(&[0x42u8; 64]), 64);
    out_s.stop();
    drop(out_s);
    let mut in_s = offline.open_input(params).unwrap();
    in_s.start();
    let mut cap_buf = [0xAAu8; 64];
    assert_eq!(in_s.read_pcm(&mut cap_buf), 64);
    assert!(cap_buf.iter().all(|&b| b == 0));
    in_s.stop();
    drop(in_s);
    assert!(
        t0.elapsed() < Duration::from_millis(150),
        "IPC audio MMIO ops must never block on absent worker (took {:?})",
        t0.elapsed()
    );
    drop(offline);

    // 2. Live worker handshake, sealed ring transfer, exact multi-period preroll prefix,
    //    and VirtioSound snapshot restore rebind.
    let sock_path = rt_dir.join(format!("vmm-rebind-{}.sock", std::process::id()));
    let listener = AudioIpcListener::bind(&sock_path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let rebind_seen = Arc::new(AtomicUsize::new(0));
    let held_pb: Arc<Mutex<Vec<RingConsumer>>> = Arc::new(Mutex::new(Vec::new()));
    let held_cap: Arc<Mutex<Vec<RingProducer>>> = Arc::new(Mutex::new(Vec::new()));

    let stop_srv = Arc::clone(&stop);
    let rebind_srv = Arc::clone(&rebind_seen);
    let pb_srv = Arc::clone(&held_pb);
    let cap_srv = Arc::clone(&held_cap);
    let srv = std::thread::spawn(move || {
        let mut next_gen = 1u64;
        let mut next_sid = 1u64;
        let mut held_wakes: Vec<WakeupFd> = Vec::new();
        while !stop_srv.load(Ordering::Acquire) {
            let conn = match listener.accept() {
                Ok(c) => c,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                    continue;
                }
                Err(_) => break,
            };
            conn.set_timeouts(
                Some(Duration::from_millis(50)),
                Some(Duration::from_secs(1)),
            );
            let mut buf = [0u8; IPC_PACKET_SIZE];
            while !stop_srv.load(Ordering::Acquire) {
                match conn.recv_packet(&mut buf) {
                    Ok(_) => {}
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        continue;
                    }
                    Err(_) => break,
                }
                let req = AudioIpcMsg::decode(&buf).unwrap();
                match req.msg_type {
                    MSG_HELLO_REQ => {
                        let g = if req.generation == 0 {
                            let cur = next_gen;
                            next_gen += 1;
                            cur
                        } else {
                            next_gen = next_gen.max(req.generation + 1);
                            req.generation
                        };
                        let resp = AudioIpcMsg {
                            msg_type: MSG_HELLO_RESP,
                            status: STATUS_OK,
                            generation: g,
                            vm_id: req.vm_id,
                            ..AudioIpcMsg::default()
                        };
                        conn.send_packet(&resp.encode().unwrap(), &[]).unwrap();
                    }
                    MSG_REBIND_REQ => {
                        assert!(req.generation > req.old_generation);
                        next_gen = next_gen.max(req.generation + 1);
                        rebind_srv.fetch_add(1, Ordering::SeqCst);
                        let resp = AudioIpcMsg {
                            msg_type: MSG_REBIND_RESP,
                            status: STATUS_OK,
                            generation: req.generation,
                            old_generation: req.old_generation,
                            vm_id: req.vm_id,
                            ..AudioIpcMsg::default()
                        };
                        conn.send_packet(&resp.encode().unwrap(), &[]).unwrap();
                    }
                    MSG_OPEN_STREAM_REQ => {
                        let dir = StreamDirection::from_u8(req.direction).unwrap();
                        let fmt = SampleFormat::from_u8(req.format).unwrap();
                        let cap = (req.ring_bytes as usize).max(65_536);
                        let cfg = RingConfig {
                            direction: dir,
                            sample_rate: req.sample_rate,
                            channels: req.channels,
                            format: fmt,
                            period_bytes: req.period_bytes,
                            capacity: cap,
                            generation: req.generation,
                        };
                        let rfd = match dir {
                            StreamDirection::Playback => {
                                let (cons, fd) = create_sealed_playback_ring(cfg).unwrap();
                                pb_srv.lock().unwrap().push(cons);
                                fd
                            }
                            StreamDirection::Capture => {
                                let (mut prod, fd) = create_sealed_capture_ring(cfg).unwrap();
                                let pattern = vec![0x55u8; 3_840];
                                let _ = prod.write_bytes(&pattern, 4);
                                cap_srv.lock().unwrap().push(prod);
                                fd
                            }
                        };
                        let sid = next_sid;
                        next_sid += 1;
                        let (wake_srv, wake_cli) = WakeupFd::new_pair().unwrap();
                        held_wakes.push(wake_srv);
                        let resp = AudioIpcMsg {
                            msg_type: MSG_OPEN_STREAM_RESP,
                            status: STATUS_OK,
                            generation: req.generation,
                            stream_id: sid,
                            ring_bytes: cap as u32,
                            direction: req.direction,
                            vm_id: req.vm_id,
                            ..AudioIpcMsg::default()
                        };
                        conn.send_packet(
                            &resp.encode().unwrap(),
                            &[rfd.as_raw_fd(), wake_cli.as_raw_fd()],
                        )
                        .unwrap();
                    }
                    MSG_STREAM_CTRL => {
                        let resp = AudioIpcMsg {
                            msg_type: MSG_STREAM_CTRL_RESP,
                            status: STATUS_OK,
                            generation: req.generation,
                            stream_id: req.stream_id,
                            ..AudioIpcMsg::default()
                        };
                        conn.send_packet(&resp.encode().unwrap(), &[]).unwrap();
                    }
                    MSG_BYE => break,
                    _ => break,
                }
            }
        }
    });

    let backend = Arc::new(
        IpcAudioBackend::new(IpcAudioConfig {
            socket_path: sock_path.clone(),
            vm_id: "vm-snap-test".to_string(),
            mic_policy: MicPolicy::Share,
        })
        .unwrap(),
    );
    // Deferred thread spawn: backend must stay unstarted until start()/start_worker().
    assert!(!backend.is_started());
    assert!(!backend.is_connected());
    backend.start().unwrap();
    assert!(backend.wait_connected(Duration::from_secs(2)));
    assert_eq!(backend.generation(), 1);

    // Open capture stream and wait briefly for async IPC thread to attach sealed ring.
    let mut cap = backend.open_input(params).unwrap();
    cap.start();
    let wait_dl = Instant::now() + Duration::from_secs(2);
    while held_cap.lock().unwrap().is_empty() && Instant::now() < wait_dl {
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(20));

    // Reading a 2-period (3840-byte) buffer must zero only the first 1920-byte preroll
    // prefix and deliver live 0x55 ring audio in bytes 1920..3840!
    let mut two_periods = vec![0xFFu8; 3_840];
    assert_eq!(cap.read_pcm(&mut two_periods), 3_840);
    assert!(
        two_periods[..1_920].iter().all(|&b| b == 0),
        "first 1920 bytes must pace 1 silence period for AppleVirtIOSound"
    );
    assert!(
        two_periods[1_920..].iter().all(|&b| b == 0x55),
        "tail past silence preroll must deliver live shared-memory mic audio"
    );

    // Setting RING_FLAG_MUTED on the capture ring immediately discards pre-mute backlog.
    {
        let mut guard = held_cap.lock().unwrap();
        let prod = guard.last_mut().unwrap();
        let pre_mute = vec![0x66u8; 1_920];
        assert_eq!(prod.write_bytes(&pre_mute, 4), 1_920);
        prod.set_muted_flag(true);
    }
    let mut muted_read = vec![0xFFu8; 1_920];
    assert_eq!(cap.read_pcm(&mut muted_read), 1_920);
    assert!(
        muted_read.iter().all(|&b| b == 0),
        "RING_FLAG_MUTED must discard pre-mute backlog immediately"
    );
    // After unmute, stale 0x66 audio is already discarded and only fresh 0x77 arrives.
    {
        let mut guard = held_cap.lock().unwrap();
        let prod = guard.last_mut().unwrap();
        prod.set_muted_flag(false);
        let post_unmute = vec![0x77u8; 1_920];
        assert_eq!(prod.write_bytes(&post_unmute, 4), 1_920);
    }
    let mut unmuted_read = vec![0x00u8; 1_920];
    assert_eq!(cap.read_pcm(&mut unmuted_read), 1_920);
    assert!(unmuted_read.iter().all(|&b| b == 0x77));

    // Rapid mute -> unmute between reads (bumping policy_epoch twice before read_pcm runs)
    // must still discard the pre-mute 0x88 backlog instead of leaking it after unmute.
    {
        let mut guard = held_cap.lock().unwrap();
        let prod = guard.last_mut().unwrap();
        let pre_rapid = vec![0x88u8; 1_920];
        assert_eq!(prod.write_bytes(&pre_rapid, 4), 1_920);
        prod.set_muted_flag(true);
        prod.bump_policy_epoch();
        prod.set_muted_flag(false);
        prod.bump_policy_epoch();
    }
    let mut rapid_read = vec![0xFFu8; 1_920];
    assert_eq!(cap.read_pcm(&mut rapid_read), 1_920);
    assert!(
        rapid_read.iter().all(|&b| b == 0),
        "rapid mute->unmute policy_epoch bump must discard pre-mute backlog"
    );

    // Opening a replacement capture stream and dropping the stale handle must NOT wipe
    // out the newly installed replacement ring.
    let mut cap_replacement = backend.open_input(params).unwrap();
    cap_replacement.start();
    let dl_rep = Instant::now() + Duration::from_secs(2);
    while held_cap.lock().unwrap().len() < 2 && Instant::now() < dl_rep {
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(20));
    drop(cap);
    let mut rep_buf = vec![0xFFu8; 3_840];
    assert_eq!(cap_replacement.read_pcm(&mut rep_buf), 3_840);
    assert!(rep_buf[..1_920].iter().all(|&b| b == 0));
    assert!(rep_buf[1_920..].iter().all(|&b| b == 0x55));
    drop(cap_replacement);

    // Full VirtioSound snapshot + restore triggering on_restore_rebind() -> gen 2!
    let snd = VirtioSound::new(Arc::clone(&backend) as Arc<dyn AudioBackend>);
    let snap = VirtioSoundSnapshot {
        dev_num: 23,
        streams: vec![
            VirtioSoundStreamSnapshot {
                stream_id: STREAM_ID_OUTPUT,
                state: PcmStreamState::Running as u8,
                buffer_bytes: 7_680,
                period_bytes: 1_920,
                features: 0,
                channels: 2,
                format: VIRTIO_SND_PCM_FMT_S16,
                rate: VIRTIO_SND_PCM_RATE_48000,
            },
            VirtioSoundStreamSnapshot {
                stream_id: STREAM_ID_INPUT,
                state: PcmStreamState::Running as u8,
                buffer_bytes: 7_680,
                period_bytes: 1_920,
                features: 0,
                channels: 2,
                format: VIRTIO_SND_PCM_FMT_S16,
                rate: VIRTIO_SND_PCM_RATE_48000,
            },
        ],
    };
    snd.restore_state(&snap).unwrap();
    assert_eq!(backend.generation(), 2);
    assert_eq!(rebind_seen.load(Ordering::SeqCst), 1);

    // CoW fork identity rebind gets a fresh connection and monotonic generation!
    assert!(backend.rebind(Some("vm-snap-fork-1".to_string())).unwrap() >= 3);

    drop(snd);
    drop(backend);
    stop.store(true, Ordering::Release);
    srv.join().unwrap();
}

#[test]
fn ipc_audio_backend_full_duplex_crash_recovery_rebinds_both_directions() {
    use kido_audio_ipc::protocol::{
        AudioIpcMsg, MicPolicy, SampleFormat, StreamDirection, IPC_PACKET_SIZE, MSG_BYE,
        MSG_HELLO_REQ, MSG_HELLO_RESP, MSG_OPEN_STREAM_REQ, MSG_OPEN_STREAM_RESP, MSG_STREAM_CTRL,
        MSG_STREAM_CTRL_RESP, STATUS_OK,
    };
    use kido_audio_ipc::ring::{
        create_sealed_capture_ring, create_sealed_playback_ring, RingConfig, RingConsumer,
        RingProducer, WakeupFd,
    };
    use kido_audio_ipc::transport::{default_runtime_dir, AudioIpcListener};
    use std::os::unix::io::AsRawFd;
    use std::sync::atomic::AtomicBool;

    fn spawn_duplex_worker(
        sock_path: std::path::PathBuf,
        fill_byte: u8,
        stop: Arc<AtomicBool>,
        pb_seen: Arc<Mutex<Vec<u8>>>,
    ) -> std::thread::JoinHandle<()> {
        let listener = AudioIpcListener::bind(&sock_path).unwrap();
        listener.set_nonblocking(true).unwrap();
        std::thread::spawn(move || {
            let mut pb_rings: Vec<RingConsumer> = Vec::new();
            let mut cap_rings: Vec<RingProducer> = Vec::new();
            let mut wakes: Vec<WakeupFd> = Vec::new();
            let mut next_sid = 1u64;
            while !stop.load(Ordering::Acquire) {
                let conn = match listener.accept() {
                    Ok(c) => c,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(_) => break,
                };
                conn.set_timeouts(
                    Some(Duration::from_millis(30)),
                    Some(Duration::from_secs(1)),
                );
                let mut buf = [0u8; IPC_PACKET_SIZE];
                while !stop.load(Ordering::Acquire) {
                    // Drain any playback bytes written by the VMM into pb_seen.
                    for r in &mut pb_rings {
                        let mut tmp = [0u8; 256];
                        let n = r.read_bytes(&mut tmp, 4);
                        if n > 0 {
                            pb_seen.lock().unwrap().extend_from_slice(&tmp[..n]);
                        }
                    }
                    match conn.recv_packet(&mut buf) {
                        Ok(_) => {}
                        Err(e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                || e.kind() == std::io::ErrorKind::TimedOut =>
                        {
                            continue;
                        }
                        Err(_) => break,
                    }
                    let req = AudioIpcMsg::decode(&buf).unwrap();
                    match req.msg_type {
                        MSG_HELLO_REQ => {
                            let resp = AudioIpcMsg {
                                msg_type: MSG_HELLO_RESP,
                                status: STATUS_OK,
                                generation: req.generation.max(1),
                                vm_id: req.vm_id,
                                ..AudioIpcMsg::default()
                            };
                            conn.send_packet(&resp.encode().unwrap(), &[]).unwrap();
                        }
                        MSG_OPEN_STREAM_REQ => {
                            let dir = StreamDirection::from_u8(req.direction).unwrap();
                            let fmt = SampleFormat::from_u8(req.format).unwrap();
                            let cap = (req.ring_bytes as usize).max(65_536);
                            let cfg = RingConfig {
                                direction: dir,
                                sample_rate: req.sample_rate,
                                channels: req.channels,
                                format: fmt,
                                period_bytes: req.period_bytes,
                                capacity: cap,
                                generation: req.generation,
                            };
                            let rfd = match dir {
                                StreamDirection::Playback => {
                                    let (cons, fd) = create_sealed_playback_ring(cfg).unwrap();
                                    pb_rings.push(cons);
                                    fd
                                }
                                StreamDirection::Capture => {
                                    let (mut prod, fd) = create_sealed_capture_ring(cfg).unwrap();
                                    let payload = vec![fill_byte; 3_840];
                                    let _ = prod.write_bytes(&payload, 4);
                                    cap_rings.push(prod);
                                    fd
                                }
                            };
                            let sid = next_sid;
                            next_sid += 1;
                            let (wake_srv, wake_cli) = WakeupFd::new_pair().unwrap();
                            wakes.push(wake_srv);
                            let resp = AudioIpcMsg {
                                msg_type: MSG_OPEN_STREAM_RESP,
                                status: STATUS_OK,
                                generation: req.generation,
                                stream_id: sid,
                                ring_bytes: cap as u32,
                                direction: req.direction,
                                vm_id: req.vm_id,
                                ..AudioIpcMsg::default()
                            };
                            conn.send_packet(
                                &resp.encode().unwrap(),
                                &[rfd.as_raw_fd(), wake_cli.as_raw_fd()],
                            )
                            .unwrap();
                        }
                        MSG_STREAM_CTRL => {
                            let resp = AudioIpcMsg {
                                msg_type: MSG_STREAM_CTRL_RESP,
                                status: STATUS_OK,
                                generation: req.generation,
                                stream_id: req.stream_id,
                                ..AudioIpcMsg::default()
                            };
                            conn.send_packet(&resp.encode().unwrap(), &[]).unwrap();
                        }
                        MSG_BYE => break,
                        _ => break,
                    }
                }
            }
            // Simulate abrupt SIGKILL crash: intentionally do NOT set RING_FLAG_PEER_CLOSED!
        })
    }

    let rt_dir = default_runtime_dir().unwrap();
    let sock_path = rt_dir.join(format!("vmm-duplex-crash-{}.sock", std::process::id()));
    let stop1 = Arc::new(AtomicBool::new(false));
    let pb_seen1 = Arc::new(Mutex::new(Vec::<u8>::new()));
    let h1 = spawn_duplex_worker(sock_path.clone(), 0x11, Arc::clone(&stop1), Arc::clone(&pb_seen1));

    let backend = IpcAudioBackend::new(IpcAudioConfig {
        socket_path: sock_path.clone(),
        vm_id: "vm-duplex".to_string(),
        mic_policy: MicPolicy::Share,
    })
    .unwrap();
    backend.start().unwrap();
    assert!(backend.wait_connected(Duration::from_secs(2)));
    let params = PcmParams {
        sample_rate: 48_000,
        channels: 2,
        format: PcmFormat::S16,
        buffer_bytes: 7_680,
        period_bytes: 1_920,
    };
    let mut out = backend.open_output(params).unwrap();
    let mut cap = backend.open_input(params).unwrap();
    out.start();
    cap.start();

    // Wait for both streams on worker #1 to become live.
    let mut cap_buf = vec![0u8; 1_920];
    let dl1 = Instant::now() + Duration::from_secs(2);
    let mut got_11 = false;
    while Instant::now() < dl1 {
        let _ = out.write_pcm(&[0x7Au8; 64]);
        let _ = cap.read_pcm(&mut cap_buf);
        if cap_buf.iter().all(|&b| b == 0x11) && pb_seen1.lock().unwrap().contains(&0x7A) {
            got_11 = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(got_11, "initial full-duplex stream failed to connect");

    // Abruptly crash worker #1 without setting RING_FLAG_PEER_CLOSED to exercise conn_epoch.
    stop1.store(true, Ordering::Release);
    h1.join().unwrap();

    // Restart worker #2 on the same socket and verify BOTH capture (0x22) AND playback (0x8B)
    // recover on worker #2 with neither direction orphaned!
    let stop2 = Arc::new(AtomicBool::new(false));
    let pb_seen2 = Arc::new(Mutex::new(Vec::<u8>::new()));
    let h2 = spawn_duplex_worker(sock_path.clone(), 0x22, Arc::clone(&stop2), Arc::clone(&pb_seen2));

    let dl2 = Instant::now() + Duration::from_secs(3);
    let mut cap_recovered = false;
    let mut pb_recovered = false;
    while Instant::now() < dl2 && (!cap_recovered || !pb_recovered) {
        let _ = out.write_pcm(&[0x8Bu8; 64]);
        let _ = cap.read_pcm(&mut cap_buf);
        if cap_buf.iter().all(|&b| b == 0x22) {
            cap_recovered = true;
        }
        if pb_seen2.lock().unwrap().contains(&0x8B) {
            pb_recovered = true;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(cap_recovered, "capture stream orphaned after worker crash");
    assert!(pb_recovered, "playback stream orphaned after worker crash");

    drop(out);
    drop(cap);
    drop(backend);
    stop2.store(true, Ordering::Release);
    h2.join().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn ipc_audio_backend_rejects_unsealed_memfd_from_untrusted_peer() {
    use kido_audio_ipc::protocol::{
        AudioIpcMsg, MicPolicy, IPC_PACKET_SIZE, MSG_HELLO_REQ, MSG_HELLO_RESP,
        MSG_OPEN_STREAM_REQ, MSG_OPEN_STREAM_RESP, STATUS_OK,
    };
    use kido_audio_ipc::ring::RING_HEADER_SIZE;
    use kido_audio_ipc::transport::{default_runtime_dir, AudioIpcListener};
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

    let sock_path = default_runtime_dir()
        .unwrap()
        .join(format!("vmm-rogue-{}.sock", std::process::id()));
    let listener = AudioIpcListener::bind(&sock_path).unwrap();

    let srv = std::thread::spawn(move || {
        let conn = listener.accept().unwrap();
        let mut buf = [0u8; IPC_PACKET_SIZE];
        let _ = conn.recv_packet(&mut buf).unwrap();
        let req = AudioIpcMsg::decode(&buf).unwrap();
        assert_eq!(req.msg_type, MSG_HELLO_REQ);
        let hresp = AudioIpcMsg {
            msg_type: MSG_HELLO_RESP,
            status: STATUS_OK,
            generation: 1,
            vm_id: req.vm_id,
            ..AudioIpcMsg::default()
        };
        conn.send_packet(&hresp.encode().unwrap(), &[]).unwrap();

        let _ = conn.recv_packet(&mut buf).unwrap();
        let oreq = AudioIpcMsg::decode(&buf).unwrap();
        assert_eq!(oreq.msg_type, MSG_OPEN_STREAM_REQ);

        let name = b"rogue-unsealed\0";
        let raw = unsafe {
            libc::syscall(
                libc::SYS_memfd_create,
                name.as_ptr(),
                (libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) as libc::c_uint,
            ) as libc::c_int
        };
        assert!(raw >= 0);
        let rogue_fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let total = (RING_HEADER_SIZE + 65_536) as libc::off_t;
        assert_eq!(unsafe { libc::ftruncate(rogue_fd.as_raw_fd(), total) }, 0);

        let oresp = AudioIpcMsg {
            msg_type: MSG_OPEN_STREAM_RESP,
            status: STATUS_OK,
            generation: 1,
            stream_id: 1,
            ring_bytes: 65_536,
            direction: oreq.direction,
            vm_id: oreq.vm_id,
            ..AudioIpcMsg::default()
        };
        conn.send_packet(&oresp.encode().unwrap(), &[rogue_fd.as_raw_fd()])
            .unwrap();
    });

    let backend = IpcAudioBackend::new(IpcAudioConfig {
        socket_path: sock_path.clone(),
        vm_id: "vm-rogue-test".to_string(),
        mic_policy: MicPolicy::Share,
    })
    .unwrap();
    backend.start().unwrap();
    let params = PcmParams {
        sample_rate: 48_000,
        channels: 2,
        format: PcmFormat::S16,
        buffer_bytes: 7_680,
        period_bytes: 1_920,
    };
    let mut out = backend.open_output(params).unwrap();
    srv.join().unwrap();
    std::thread::sleep(Duration::from_millis(20));

    // Unsealed memfd must NOT have been mapped; stream degrades cleanly to silence.
    assert_eq!(out.latency_bytes(), params.period_bytes);
    assert_eq!(out.write_pcm(&[0x33u8; 64]), 64);

    drop(out);
    drop(backend);
}

#[test]
fn ipc_audio_backend_queues_pre_start_restore_rebind_until_start_worker() {
    use kido_audio_ipc::protocol::{
        AudioIpcMsg, MicPolicy, IPC_PACKET_SIZE, MSG_BYE, MSG_HELLO_REQ, MSG_HELLO_RESP, STATUS_OK,
    };
    use kido_audio_ipc::transport::{default_runtime_dir, AudioIpcListener};
    use std::sync::atomic::AtomicBool;

    let rt_dir = default_runtime_dir().unwrap();
    let sock_path = rt_dir.join(format!("vmm-prestart-{}.sock", std::process::id()));
    let listener = AudioIpcListener::bind(&sock_path).unwrap();
    listener.set_nonblocking(true).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let seen_vm_id = Arc::new(Mutex::new(String::new()));
    let stop_srv = Arc::clone(&stop);
    let vm_srv = Arc::clone(&seen_vm_id);
    let srv = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Acquire) {
            let conn = match listener.accept() {
                Ok(c) => c,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                    continue;
                }
                Err(_) => break,
            };
            conn.set_timeouts(
                Some(Duration::from_millis(50)),
                Some(Duration::from_secs(1)),
            );
            let mut buf = [0u8; IPC_PACKET_SIZE];
            while !stop_srv.load(Ordering::Acquire) {
                match conn.recv_packet(&mut buf) {
                    Ok(_) => {}
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        continue;
                    }
                    Err(_) => break,
                }
                let req = AudioIpcMsg::decode(&buf).unwrap();
                match req.msg_type {
                    MSG_HELLO_REQ => {
                        *vm_srv.lock().unwrap() = req.vm_id.clone();
                        let resp = AudioIpcMsg {
                            msg_type: MSG_HELLO_RESP,
                            status: STATUS_OK,
                            generation: 7,
                            vm_id: req.vm_id,
                            ..AudioIpcMsg::default()
                        };
                        conn.send_packet(&resp.encode().unwrap(), &[]).unwrap();
                    }
                    MSG_BYE => break,
                    _ => break,
                }
            }
        }
    });

    let backend = Arc::new(
        IpcAudioBackend::new(IpcAudioConfig {
            socket_path: sock_path.clone(),
            vm_id: "vm-initial".to_string(),
            mic_policy: MicPolicy::Share,
        })
        .unwrap(),
    );
    let snd = VirtioSound::new(Arc::clone(&backend) as Arc<dyn AudioBackend>);

    // Pre-confinement restore_state + rebind must return immediately without spawning IPC thread.
    let t0 = Instant::now();
    assert_eq!(backend.rebind(Some("vm-restored-confined".to_string())).unwrap(), 0);
    assert!(t0.elapsed() < Duration::from_millis(50));
    assert!(!backend.is_started());
    assert!(seen_vm_id.lock().unwrap().is_empty());

    // Starting VirtioSound worker (after confinement) spawns the IPC thread and executes the
    // queued pre-start rebind immediately.
    snd.start_worker().unwrap();
    assert!(backend.is_started());
    assert!(backend.wait_connected(Duration::from_secs(2)));
    assert_eq!(backend.generation(), 7);
    assert_eq!(*seen_vm_id.lock().unwrap(), "vm-restored-confined");

    snd.shutdown();
    drop(snd);
    drop(backend);
    stop.store(true, Ordering::Release);
    srv.join().unwrap();
}

#[test]
fn capture_stop_start_race_during_inflight_read_does_not_stop_restarted_stream() {
    use std::sync::atomic::AtomicBool;
    use std::sync::Condvar;

    struct BarrierCaptureState {
        in_read: Mutex<bool>,
        in_read_cv: Condvar,
        release_read: Mutex<bool>,
        release_cv: Condvar,
        running: AtomicBool,
    }

    struct BarrierInputStream {
        st: Arc<BarrierCaptureState>,
        params: PcmParams,
    }

    impl AudioInputStream for BarrierInputStream {
        fn start(&mut self) {
            self.st.running.store(true, Ordering::SeqCst);
        }
        fn stop(&mut self) {
            self.st.running.store(false, Ordering::SeqCst);
        }
        fn read_pcm(&mut self, dst: &mut [u8]) -> usize {
            {
                let mut f = self.st.in_read.lock().unwrap();
                *f = true;
                self.st.in_read_cv.notify_all();
            }
            {
                let mut rel = self.st.release_read.lock().unwrap();
                while !*rel {
                    rel = self.st.release_cv.wait(rel).unwrap();
                }
            }
            dst.fill(0x3C);
            dst.len()
        }
        fn latency_bytes(&self) -> u32 {
            self.params.period_bytes
        }
    }

    struct BarrierBackend {
        st: Arc<BarrierCaptureState>,
    }

    impl AudioBackend for BarrierBackend {
        fn name(&self) -> &'static str {
            "barrier"
        }
        fn open_output(&self, params: PcmParams) -> Result<Box<dyn AudioOutputStream>, String> {
            NullAudioBackend.open_output(params)
        }
        fn open_input(&self, params: PcmParams) -> Result<Box<dyn AudioInputStream>, String> {
            Ok(Box::new(BarrierInputStream {
                st: Arc::clone(&self.st),
                params,
            }))
        }
    }

    let bstate = Arc::new(BarrierCaptureState {
        in_read: Mutex::new(false),
        in_read_cv: Condvar::new(),
        release_read: Mutex::new(false),
        release_cv: Condvar::new(),
        running: AtomicBool::new(false),
    });
    let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 512 * 1024]));
    let snd = VirtioSound::new(Arc::new(BarrierBackend {
        st: Arc::clone(&bstate),
    }));
    let (vpci, mut ctrl, _tx) = setup_vpci_for_async(&mem, &snd);

    // Setup RX queue (VQ_RX = 3) at offset 0x9000.
    vpci.bar_write(COMMON_QUEUE_SELECT, &VQ_RX.to_le_bytes());
    vpci.bar_write(COMMON_QUEUE_SIZE, &32u16.to_le_bytes());
    vpci.bar_write(COMMON_QUEUE_DESC, &(RAM_BASE + 0x9000).to_le_bytes());
    vpci.bar_write(
        COMMON_QUEUE_DRIVER,
        &(RAM_BASE + 0xA000).to_le_bytes(),
    );
    vpci.bar_write(
        COMMON_QUEUE_DEVICE,
        &(RAM_BASE + 0xB000).to_le_bytes(),
    );
    vpci.bar_write(COMMON_QUEUE_ENABLE, &1u16.to_le_bytes());
    let mut rx = QueueRig::new(&mem, 0x9000, 32);

    let notify_q = |q_idx: u16| {
        vpci.bar_write(
            (VIRTIO_NOTIFY_OFF as u64) + (q_idx as u64) * 4,
            &q_idx.to_le_bytes(),
        );
    };

    let req_gpa = RAM_BASE + 0x30_000;
    let resp_gpa = RAM_BASE + 0x31_000;
    mem.write_slice(
        req_gpa,
        &set_params_req(
            STREAM_ID_INPUT,
            7_680,
            1_920,
            0,
            2,
            VIRTIO_SND_PCM_FMT_S16,
            VIRTIO_SND_PCM_RATE_48000,
        ),
    )
    .unwrap();
    ctrl.push_chain(&mem, &[(req_gpa, 24, false), (resp_gpa, 4, true)]);
    notify_q(VQ_CONTROL);

    mem.write_slice(req_gpa, &pcm_hdr(VIRTIO_SND_R_PCM_PREPARE, STREAM_ID_INPUT))
        .unwrap();
    ctrl.push_chain(&mem, &[(req_gpa, 8, false), (resp_gpa, 4, true)]);
    notify_q(VQ_CONTROL);

    mem.write_slice(req_gpa, &pcm_hdr(VIRTIO_SND_R_PCM_START, STREAM_ID_INPUT))
        .unwrap();
    ctrl.push_chain(&mem, &[(req_gpa, 8, false), (resp_gpa, 4, true)]);
    notify_q(VQ_CONTROL);
    assert!(bstate.running.load(Ordering::SeqCst));

    // Queue an RX capture buffer and wait for worker thread to enter read_pcm().
    let xfer_gpa = RAM_BASE + 0x32_000;
    let pcm_gpa = RAM_BASE + 0x33_000;
    let st_gpa = RAM_BASE + 0x34_000;
    mem.write_slice(xfer_gpa, &STREAM_ID_INPUT.to_le_bytes())
        .unwrap();
    rx.push_chain(
        &mem,
        &[
            (xfer_gpa, 4, false),
            (pcm_gpa, 1_920, true),
            (st_gpa, 8, true),
        ],
    );
    notify_q(VQ_RX);

    {
        let mut entered = bstate.in_read.lock().unwrap();
        let dl = Instant::now() + Duration::from_secs(2);
        while !*entered {
            let rem = dl.saturating_duration_since(Instant::now());
            assert!(!rem.is_zero(), "timed out waiting for read_pcm entry");
            let (g, _) = bstate.in_read_cv.wait_timeout(entered, rem).unwrap();
            entered = g;
        }
    }

    // While read_pcm() holds `src` lock, issue PCM_STOP (try_lock misses) immediately followed
    // by PCM_START (runs on a helper thread that waits on `src.lock()`), then release read_pcm.
    mem.write_slice(req_gpa, &pcm_hdr(VIRTIO_SND_R_PCM_STOP, STREAM_ID_INPUT))
        .unwrap();
    ctrl.push_chain(&mem, &[(req_gpa, 8, false), (resp_gpa, 4, true)]);
    notify_q(VQ_CONTROL);

    let vpci_start = Arc::clone(&vpci);
    let mem_start = Arc::clone(&mem);
    let start_thread = std::thread::spawn(move || {
        mem_start
            .write_slice(req_gpa, &pcm_hdr(VIRTIO_SND_R_PCM_START, STREAM_ID_INPUT))
            .unwrap();
        ctrl.push_chain(&mem_start, &[(req_gpa, 8, false), (resp_gpa, 4, true)]);
        vpci_start.bar_write(
            (VIRTIO_NOTIFY_OFF as u64) + (VQ_CONTROL as u64) * 4,
            &VQ_CONTROL.to_le_bytes(),
        );
    });
    std::thread::sleep(Duration::from_millis(15));
    {
        let mut rel = bstate.release_read.lock().unwrap();
        *rel = true;
        bstate.release_cv.notify_all();
    }
    start_thread.join().unwrap();

    // Wait for RX completion and verify restarted stream stayed running (not undone by stale stop).
    let dl = Instant::now() + Duration::from_secs(2);
    while rx.used_idx(&mem) < 1 && Instant::now() < dl {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(rx.used_idx(&mem), 1);
    assert!(
        bstate.running.load(Ordering::SeqCst),
        "PCM_STOP -> PCM_START during in-flight read_pcm must keep capture stream running"
    );
    snd.shutdown();
}
