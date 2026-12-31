//! Modern VirtIO 1.2 Sound device (`VIRTIO_ID_SOUND = 25`, PCI `1af4:1059`).
//!
//! Implements the VirtIO 1.2 Section 5.14 Sound Device specification with 4 virtqueues
//! (`controlq`, `eventq`, `txq`, `rxq`), stereo 48/44.1 kHz `S16`/`S32`/`FLOAT` PCM playback
//! and capture streams, wall-clock paced I/O completion, pluggable host audio backends
//! (macOS `AudioToolbox` `AudioQueue`, Linux pure-Rust ALSA kernel ioctl backend, and `Null`),
//! optional PCM broadcast tap, and snapshot/restore state persistence.

#[cfg(any(target_os = "linux", test))]
pub mod alsa;
pub mod backend;
#[cfg(target_os = "macos")]
pub mod coreaudio;
pub mod ipc_backend;

#[cfg(test)]
mod tests;

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::memory::GuestMemory;
use crate::pci::PCI_DEVICE_VIRTIO_SOUND;
use crate::virtio::pci::VirtioPciDevice;
use crate::virtio::queue::{DescriptorChain, QueueError, VirtQueue};
use crate::virtio::{
    QueueOutcome, VirtioDevice, VIRTIO_F_VERSION_1, VIRTIO_RING_F_INDIRECT_DESC,
};

pub use self::backend::{
    AudioBackend, AudioInputStream, AudioOutputStream, AudioPcmTap, NullInputStream,
    NullOutputStream, PcmFormat, PcmParams,
};
#[allow(unused_imports)]
pub use self::backend::{
    create_audio_backend, create_audio_backend_with_ipc, AudioBroadcastRing, AudioPcmChunk,
    NullAudioBackend,
};
#[allow(unused_imports)]
pub use self::ipc_backend::{IpcAudioBackend, IpcAudioConfig};
#[allow(unused_imports)]
pub use kido_audio_ipc::MicPolicy;

// VirtIO 1.2 Sound subsystem ID and PCI class code (Multimedia / Audio device).
pub const VIRTIO_ID_SOUND: u16 = 25;
pub const PCI_CLASS_MULTIMEDIA_AUDIO: u32 = 0x04_0100;

// Virtqueue indices (VirtIO 1.2 Section 5.14.2).
pub const VQ_CONTROL: u16 = 0;
pub const VQ_EVENT: u16 = 1;
pub const VQ_TX: u16 = 2;
pub const VQ_RX: u16 = 3;
// All queues >= 256 so macOS AppleVirtIOQueue never allocates in the <= 8 KiB kalloc slab
// where used-ring physical address computation aliases onto avail_ring.
const QUEUE_MAX_SIZES: [u16; 4] = [256, 256, 256, 256];

// Device topology exposed in virtio_snd_config (all >= 1 for AppleVirtIOSound compatibility).
pub const NUM_JACKS: u32 = 2;
pub const NUM_STREAMS: u32 = 2;
pub const NUM_CHMAPS: u32 = 3;

pub const STREAM_ID_OUTPUT: u32 = 0;
pub const STREAM_ID_INPUT: u32 = 1;

// Control request codes (VirtIO 1.2 Section 5.14.6.1).
pub const VIRTIO_SND_R_JACK_INFO: u32 = 0x0001;
pub const VIRTIO_SND_R_JACK_REMAP: u32 = 0x0002;
pub const VIRTIO_SND_R_PCM_INFO: u32 = 0x0100;
pub const VIRTIO_SND_R_PCM_SET_PARAMS: u32 = 0x0101;
pub const VIRTIO_SND_R_PCM_PREPARE: u32 = 0x0102;
pub const VIRTIO_SND_R_PCM_RELEASE: u32 = 0x0103;
pub const VIRTIO_SND_R_PCM_START: u32 = 0x0104;
pub const VIRTIO_SND_R_PCM_STOP: u32 = 0x0105;
pub const VIRTIO_SND_R_CHMAP_INFO: u32 = 0x0200;

// Status response codes (VirtIO 1.2 Section 5.14.6.1).
pub const VIRTIO_SND_S_OK: u32 = 0x8000;
pub const VIRTIO_SND_S_BAD_MSG: u32 = 0x8001;
pub const VIRTIO_SND_S_NOT_SUPP: u32 = 0x8002;
pub const VIRTIO_SND_S_IO_ERR: u32 = 0x8003;

// Directions (VirtIO 1.2 Section 5.14.6.3).
pub const VIRTIO_SND_D_OUTPUT: u8 = 0;
pub const VIRTIO_SND_D_INPUT: u8 = 1;

// Supported PCM formats (VirtIO 1.2 Section 5.14.6.6).
pub const VIRTIO_SND_PCM_FMT_S16: u8 = 5;
pub const VIRTIO_SND_PCM_FMT_S32: u8 = 17;
pub const VIRTIO_SND_PCM_FMT_FLOAT: u8 = 19;

pub const SUPPORTED_PCM_FORMATS: u64 = (1u64 << VIRTIO_SND_PCM_FMT_S16)
    | (1u64 << VIRTIO_SND_PCM_FMT_S32)
    | (1u64 << VIRTIO_SND_PCM_FMT_FLOAT);

// Supported PCM sample rates (VirtIO 1.2 Section 5.14.6.6).
pub const VIRTIO_SND_PCM_RATE_44100: u8 = 6;
pub const VIRTIO_SND_PCM_RATE_48000: u8 = 7;

pub const SUPPORTED_PCM_RATES: u64 =
    (1u64 << VIRTIO_SND_PCM_RATE_44100) | (1u64 << VIRTIO_SND_PCM_RATE_48000);

// Channel map positions (VirtIO 1.2 Section 5.14.6.9).
#[allow(dead_code)]
pub const VIRTIO_SND_CHMAP_NONE: u8 = 0;
pub const VIRTIO_SND_CHMAP_MONO: u8 = 2;
pub const VIRTIO_SND_CHMAP_FL: u8 = 3;
pub const VIRTIO_SND_CHMAP_FR: u8 = 4;

// Wire struct sizes (bytes).
pub const VIRTIO_SND_CONFIG_SIZE: usize = 12;
pub const VIRTIO_SND_HDR_SIZE: usize = 4;
pub const VIRTIO_SND_QUERY_INFO_SIZE: usize = 16;
pub const VIRTIO_SND_JACK_INFO_SIZE: usize = 24;
pub const VIRTIO_SND_JACK_REMAP_SIZE: usize = 16;
pub const VIRTIO_SND_PCM_HDR_SIZE: usize = 8;
pub const VIRTIO_SND_PCM_INFO_SIZE: usize = 32;
pub const VIRTIO_SND_PCM_SET_PARAMS_SIZE: usize = 24;
pub const VIRTIO_SND_PCM_XFER_SIZE: usize = 4;
pub const VIRTIO_SND_PCM_STATUS_SIZE: usize = 8;
pub const VIRTIO_SND_CHMAP_INFO_SIZE: usize = 24;

// HDA pin defaults (integrated speaker on jack 0, integrated microphone on jack 1).
const HDA_DEFCONF_SPEAKER: u32 = 0x9017_0110;
const HDA_DEFCONF_MIC: u32 = 0x90a7_0120;
const HDA_PIN_CAP_OUTPUT: u32 = 0x0000_0010;
const HDA_PIN_CAP_INPUT: u32 = 0x0000_0020;

// Hard safety caps on untrusted guest descriptor chains and host memory pinning.
const MAX_CTRL_CHAIN_BYTES: u64 = 64 * 1024;
const MAX_PCM_XFER_BYTES: usize = 4 * 1024 * 1024;
const MAX_PCM_CHAIN_BYTES: u64 = (MAX_PCM_XFER_BYTES as u64) + 64;
const MAX_PCM_BUFFER_BYTES: u32 = 16 * 1024 * 1024;
const MAX_QUERY_ITEM_SIZE: u32 = 256;
const MAX_PENDING_IO_PER_STREAM: usize = 128;
pub(crate) const MAX_PENDING_BYTES_PER_STREAM: usize = 8 * 1024 * 1024;
const MAX_PACING_CATCHUP: Duration = Duration::from_millis(20);
const PARTIAL_WRITE_RETRY_DELAY: Duration = Duration::from_millis(2);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Host audio selection mode (`--audio <none|auto|null|ipc:SOCKET>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioMode {
    None,
    Auto,
    Null,
    Ipc,
}

/// Resolved host audio backend when `VirtioSound` is attached to PCI slot 23.
///
/// Omits `AudioMode::None` at the type level so `--audio none` cannot allocate
/// an audio backend, PCI device, or worker thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioBackendMode {
    Auto,
    Null,
    Ipc,
}

impl AudioMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" | "off" => Ok(Self::None),
            "auto" => Ok(Self::Auto),
            "null" | "dummy" => Ok(Self::Null),
            "ipc" => Ok(Self::Ipc),
            other => Err(format!(
                "invalid --audio value '{other}' (expected none, auto, null, or ipc:SOCKET)"
            )),
        }
    }

    /// Parses `--audio` values including `ipc:<socket_path>`.
    pub fn parse_spec(raw: &str) -> Result<(Self, Option<std::path::PathBuf>), String> {
        let trimmed = raw.trim();
        if let Some(sock) = trimmed
            .strip_prefix("ipc:")
            .or_else(|| trimmed.strip_prefix("IPC:"))
        {
            let sock = sock.trim();
            if sock.is_empty() {
                return Err("invalid --audio ipc: value (missing socket path)".to_string());
            }
            return Ok((Self::Ipc, Some(std::path::PathBuf::from(sock))));
        }
        Ok((Self::parse(trimmed)?, None))
    }

    #[allow(dead_code)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Auto => "auto",
            Self::Null => "null",
            Self::Ipc => "ipc",
        }
    }
}

/// Converts a VirtIO-Sound PCM rate code to Hz.
pub const fn pcm_rate_to_hz(code: u8) -> Option<u32> {
    match code {
        VIRTIO_SND_PCM_RATE_44100 => Some(44_100),
        VIRTIO_SND_PCM_RATE_48000 => Some(48_000),
        _ => None,
    }
}

/// Converts a sample rate in Hz back to its VirtIO-Sound rate code.
pub const fn hz_to_pcm_rate(hz: u32) -> Option<u8> {
    match hz {
        44_100 => Some(VIRTIO_SND_PCM_RATE_44100),
        48_000 => Some(VIRTIO_SND_PCM_RATE_48000),
        _ => None,
    }
}

/// Computes the wall-clock playback/capture duration in nanoseconds for `payload_bytes`.
pub fn pcm_duration_ns(payload_bytes: usize, params: PcmParams) -> u64 {
    let frame_bytes = params.frame_bytes() as u64;
    let rate = params.sample_rate as u64;
    if payload_bytes == 0 || frame_bytes == 0 || rate == 0 {
        return 0;
    }
    let frames = (payload_bytes as u64) / frame_bytes;
    if frames == 0 {
        return 0;
    }
    let ns = ((frames as u128) * 1_000_000_000u128).div_ceil(rate as u128);
    ns.min(u64::MAX as u128) as u64
}

/// Advances a monotonic stream pacing deadline without drift during continuous I/O
/// while preventing zero-delay catch-up bursts after pauses or underruns.
pub fn advance_pacing_deadline(
    next_deadline: Option<Instant>,
    now: Instant,
    duration: Duration,
    max_catchup: Duration,
) -> Instant {
    let floor = now.checked_sub(max_catchup).unwrap_or(now);
    let base = match next_deadline {
        Some(prev) if prev >= floor => prev,
        _ => now,
    };
    base.checked_add(duration).unwrap_or(now)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PcmStreamState {
    Idle = 0,
    ParamsSet = 1,
    Prepared = 2,
    Running = 3,
}

impl PcmStreamState {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Idle),
            1 => Some(Self::ParamsSet),
            2 => Some(Self::Prepared),
            3 => Some(Self::Running),
            _ => None,
        }
    }
}

/// Serializable state of a single VirtIO-Sound PCM stream for snapshot/restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioSoundStreamSnapshot {
    pub stream_id: u32,
    pub state: u8,
    pub buffer_bytes: u32,
    pub period_bytes: u32,
    pub features: u32,
    pub channels: u8,
    pub format: u8,
    pub rate: u8,
}

/// Serializable device state for `VirtioSound` (stored in `SNAP_EXT_TAG_VIRTIO_SOUND`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtioSoundSnapshot {
    pub dev_num: u8,
    pub streams: Vec<VirtioSoundStreamSnapshot>,
}

struct PendingTx {
    head_index: u16,
    expected_gen: u64,
    payload: Vec<u8>,
    out_segs: Vec<(u64, u32)>,
    written_offset: usize,
    first_attempt_at: Option<Instant>,
    retry_at: Option<Instant>,
    submitted: bool,
    complete_at: Option<Instant>,
}

struct PendingRx {
    head_index: u16,
    expected_gen: u64,
    payload_len: usize,
    out_segs: Vec<(u64, u32)>,
    complete_at: Option<Instant>,
}

struct PendingRelease {
    head_index: u16,
    expected_gen: u64,
    out_segs: Vec<(u64, u32)>,
    pending_tx: VecDeque<PendingTx>,
    pending_rx: VecDeque<PendingRx>,
}

struct PcmStream {
    id: u32,
    channels_min: u8,
    channels_max: u8,
    state: PcmStreamState,
    params: Option<PcmParams>,
    features: u32,
    backend_epoch: u64,
    run_gen: u64,
    last_latency_bytes: u32,
    next_deadline: Option<Instant>,
    pending_tx: VecDeque<PendingTx>,
    pending_rx: VecDeque<PendingRx>,
    pending_bytes: usize,
}

impl PcmStream {
    fn new(id: u32, channels_min: u8, channels_max: u8) -> Self {
        Self {
            id,
            channels_min,
            channels_max,
            state: PcmStreamState::Idle,
            params: None,
            features: 0,
            backend_epoch: 0,
            run_gen: 0,
            last_latency_bytes: 0,
            next_deadline: None,
            pending_tx: VecDeque::new(),
            pending_rx: VecDeque::new(),
            pending_bytes: 0,
        }
    }

    fn has_pending_io(&self) -> bool {
        !self.pending_tx.is_empty() || !self.pending_rx.is_empty()
    }

    fn detach_pending(&mut self) -> (VecDeque<PendingTx>, VecDeque<PendingRx>) {
        self.pending_bytes = 0;
        (
            std::mem::take(&mut self.pending_tx),
            std::mem::take(&mut self.pending_rx),
        )
    }

    fn reset_pending_progress(&mut self) {
        for item in &mut self.pending_tx {
            item.written_offset = 0;
            item.first_attempt_at = None;
            item.retry_at = None;
            item.submitted = false;
            item.complete_at = None;
        }
        for item in &mut self.pending_rx {
            item.complete_at = None;
        }
    }

    fn bump_backend_epoch(&mut self) -> u64 {
        self.backend_epoch = self.backend_epoch.wrapping_add(1);
        self.run_gen = self.run_gen.wrapping_add(1);
        self.next_deadline = None;
        self.backend_epoch
    }

    fn reset_state(&mut self) -> u64 {
        let epoch = self.bump_backend_epoch();
        self.state = PcmStreamState::Idle;
        self.params = None;
        self.features = 0;
        self.last_latency_bytes = 0;
        self.pending_tx.clear();
        self.pending_rx.clear();
        self.pending_bytes = 0;
        epoch
    }

    fn snapshot_stream(&self) -> VirtioSoundStreamSnapshot {
        match self.params {
            Some(p) => VirtioSoundStreamSnapshot {
                stream_id: self.id,
                state: self.state as u8,
                buffer_bytes: p.buffer_bytes,
                period_bytes: p.period_bytes,
                features: self.features,
                channels: p.channels,
                format: p.format.virtio_code(),
                rate: hz_to_pcm_rate(p.sample_rate).unwrap_or(VIRTIO_SND_PCM_RATE_48000),
            },
            None => VirtioSoundStreamSnapshot {
                stream_id: self.id,
                state: PcmStreamState::Idle as u8,
                buffer_bytes: 0,
                period_bytes: 0,
                features: 0,
                channels: 0,
                format: 0,
                rate: 0,
            },
        }
    }
}

type SharedOutputStream = Arc<Mutex<Box<dyn AudioOutputStream>>>;
type SharedInputStream = Arc<Mutex<Box<dyn AudioInputStream>>>;

struct OutputStreamIo {
    epoch: u64,
    stream: Option<SharedOutputStream>,
}

struct InputStreamIo {
    epoch: u64,
    stream: Option<SharedInputStream>,
}

struct SoundState {
    vpci: Option<Weak<VirtioPciDevice>>,
    streams: [PcmStream; NUM_STREAMS as usize],
    pending_releases: VecDeque<PendingRelease>,
    orphan_tx: VecDeque<PendingTx>,
    orphan_rx: VecDeque<PendingRx>,
    pcm_tap: Option<Arc<dyn AudioPcmTap>>,
    inflight_deliveries: usize,
    draining: bool,
    shutdown: bool,
    worker_started: bool,
}

impl SoundState {
    fn new() -> Self {
        Self {
            vpci: None,
            streams: [
                PcmStream::new(STREAM_ID_OUTPUT, 2, 2),
                PcmStream::new(STREAM_ID_INPUT, 1, 2),
            ],
            pending_releases: VecDeque::new(),
            orphan_tx: VecDeque::new(),
            orphan_rx: VecDeque::new(),
            pcm_tap: None,
            inflight_deliveries: 0,
            draining: false,
            shutdown: false,
            worker_started: false,
        }
    }

    fn has_any_pending(&self) -> bool {
        !self.pending_releases.is_empty()
            || !self.orphan_tx.is_empty()
            || !self.orphan_rx.is_empty()
            || self.streams.iter().any(PcmStream::has_pending_io)
    }

    fn is_quiesced(&self) -> bool {
        !self.has_any_pending() && self.inflight_deliveries == 0
    }
}

struct CompletedIo<T> {
    head: u16,
    expected_gen: u64,
    segs: Vec<(u64, u32)>,
    payload: T,
}

struct PlaybackWork {
    backend_epoch: u64,
    run_gen: u64,
    params: PcmParams,
    written_offset: usize,
    chunk: Vec<u8>,
    tap: Option<Arc<dyn AudioPcmTap>>,
}

struct CaptureWork {
    backend_epoch: u64,
    params: PcmParams,
    item: PendingRx,
}

/// Shared interior state owned by both `VirtioSound` and its pacing worker thread.
/// Separating `SoundInner` from `VirtioSound` breaks any strong `Arc` reference cycle so
/// `Drop for VirtioSound` deterministically stops and joins the worker thread.
struct SoundInner {
    backend: Arc<dyn AudioBackend>,
    state: Mutex<SoundState>,
    output_io: Mutex<OutputStreamIo>,
    input_io: Mutex<InputStreamIo>,
    cv: Condvar,
    drain_cv: Condvar,
}

impl SoundInner {
    fn close_stream_io(&self, stream_id: u32, epoch: u64, nonblocking: bool) {
        if stream_id == STREAM_ID_OUTPUT {
            let old = {
                let mut io = self.output_io.lock().unwrap();
                if io.epoch <= epoch {
                    io.epoch = epoch;
                    io.stream.take()
                } else {
                    None
                }
            };
            if let Some(s) = old {
                if nonblocking {
                    if let Ok(mut g) = s.try_lock() {
                        g.stop();
                    }
                } else if let Ok(mut g) = s.lock() {
                    g.stop();
                }
                drop(s);
            }
        } else {
            let old = {
                let mut io = self.input_io.lock().unwrap();
                if io.epoch <= epoch {
                    io.epoch = epoch;
                    io.stream.take()
                } else {
                    None
                }
            };
            if let Some(s) = old {
                if nonblocking {
                    if let Ok(mut g) = s.try_lock() {
                        g.stop();
                    }
                } else if let Ok(mut g) = s.lock() {
                    g.stop();
                }
                drop(s);
            }
        }
    }

    fn stop_stream_io(&self, stream_id: u32, epoch: u64, nonblocking: bool) {
        if stream_id == STREAM_ID_OUTPUT {
            let handle = {
                let io = self.output_io.lock().unwrap();
                if io.epoch == epoch {
                    io.stream.clone()
                } else {
                    None
                }
            };
            if let Some(s) = handle {
                if nonblocking {
                    if let Ok(mut g) = s.try_lock() {
                        g.stop();
                    }
                } else if let Ok(mut g) = s.lock() {
                    g.stop();
                }
            }
        } else {
            let handle = {
                let io = self.input_io.lock().unwrap();
                if io.epoch == epoch {
                    io.stream.clone()
                } else {
                    None
                }
            };
            if let Some(s) = handle {
                if nonblocking {
                    if let Ok(mut g) = s.try_lock() {
                        g.stop();
                    }
                } else if let Ok(mut g) = s.lock() {
                    g.stop();
                }
            }
        }
    }

    fn start_stream_io(&self, stream_id: u32, epoch: u64) {
        if stream_id == STREAM_ID_OUTPUT {
            let handle = {
                let io = self.output_io.lock().unwrap();
                if io.epoch == epoch {
                    io.stream.clone()
                } else {
                    None
                }
            };
            if let Some(s) = handle {
                if let Ok(mut g) = s.lock() {
                    g.start();
                }
            }
        } else {
            let handle = {
                let io = self.input_io.lock().unwrap();
                if io.epoch == epoch {
                    io.stream.clone()
                } else {
                    None
                }
            };
            if let Some(s) = handle {
                if let Ok(mut g) = s.lock() {
                    g.start();
                }
            }
        }
    }

    fn prepare_stream_io(&self, stream_id: u32, params: PcmParams, epoch: u64, start_now: bool) {
        if stream_id == STREAM_ID_OUTPUT {
            // Retire and close any prior handle strictly BEFORE opening its replacement so
            // out-of-process backends never observe an overlapping open/close sequence.
            let old = {
                let mut io = self.output_io.lock().unwrap();
                if io.epoch <= epoch {
                    io.epoch = epoch;
                    io.stream.take()
                } else {
                    return;
                }
            };
            if let Some(s) = old {
                if let Ok(mut g) = s.try_lock() {
                    g.stop();
                }
                drop(s);
            }
            let mut fresh = self.backend.open_output(params).unwrap_or_else(|e| {
                eprintln!("kido-vmm: virtio-sound open_output fallback to null: {e}");
                Box::new(NullOutputStream::new(params))
            });
            if start_now {
                fresh.start();
            }
            let fresh_arc = Arc::new(Mutex::new(fresh));
            let stale = {
                let mut io = self.output_io.lock().unwrap();
                if io.epoch == epoch {
                    io.stream.replace(fresh_arc)
                } else {
                    Some(fresh_arc)
                }
            };
            if let Some(s) = stale {
                if let Ok(mut g) = s.try_lock() {
                    g.stop();
                }
                drop(s);
            }
        } else {
            let old = {
                let mut io = self.input_io.lock().unwrap();
                if io.epoch <= epoch {
                    io.epoch = epoch;
                    io.stream.take()
                } else {
                    return;
                }
            };
            if let Some(s) = old {
                if let Ok(mut g) = s.try_lock() {
                    g.stop();
                }
                drop(s);
            }
            let mut fresh = self.backend.open_input(params).unwrap_or_else(|e| {
                eprintln!("kido-vmm: virtio-sound open_input fallback to null: {e}");
                Box::new(NullInputStream::new(params))
            });
            if start_now {
                fresh.start();
            }
            let fresh_arc = Arc::new(Mutex::new(fresh));
            let stale = {
                let mut io = self.input_io.lock().unwrap();
                if io.epoch == epoch {
                    io.stream.replace(fresh_arc)
                } else {
                    Some(fresh_arc)
                }
            };
            if let Some(s) = stale {
                if let Ok(mut g) = s.try_lock() {
                    g.stop();
                }
                drop(s);
            }
        }
    }

    fn worker_loop(self: Arc<Self>) {
        loop {
            let mut tx_completions: Vec<CompletedIo<[u8; VIRTIO_SND_PCM_STATUS_SIZE]>> = Vec::new();
            let mut rx_completions: Vec<CompletedIo<Vec<u8>>> = Vec::new();
            let mut ctrl_completions: Vec<CompletedIo<[u8; VIRTIO_SND_HDR_SIZE]>> = Vec::new();
            let mut playback_work: Option<PlaybackWork> = None;
            let mut capture_work: Vec<CaptureWork> = Vec::new();
            let vpci: Option<Arc<VirtioPciDevice>>;

            {
                let mut st = self.state.lock().unwrap();
                if st.shutdown {
                    return;
                }
                vpci = st.vpci.as_ref().and_then(Weak::upgrade);

                // 1. Handle full drain (VM pause / snapshot quiesce).
                if st.draining {
                    push_drained_tx(st.orphan_tx.drain(..), &mut tx_completions);
                    push_drained_rx(st.orphan_rx.drain(..), &mut rx_completions);
                    for stream in &mut st.streams {
                        let (ptx, prx) = stream.detach_pending();
                        stream.next_deadline = None;
                        push_drained_tx(ptx, &mut tx_completions);
                        push_drained_rx(prx, &mut rx_completions);
                    }
                    for rel in st.pending_releases.drain(..) {
                        push_drained_tx(rel.pending_tx, &mut tx_completions);
                        push_drained_rx(rel.pending_rx, &mut rx_completions);
                        ctrl_completions.push(CompletedIo {
                            head: rel.head_index,
                            expected_gen: rel.expected_gen,
                            segs: rel.out_segs,
                            payload: VIRTIO_SND_S_OK.to_le_bytes(),
                        });
                    }
                } else {
                    // 2. Complete orphaned pre-buffered I/O from SET_PARAMS while Prepared.
                    push_drained_tx(st.orphan_tx.drain(..), &mut tx_completions);
                    push_drained_rx(st.orphan_rx.drain(..), &mut rx_completions);

                    // 3. Complete detached PCM_RELEASE queues strictly BEFORE their control reply.
                    while let Some(rel) = st.pending_releases.pop_front() {
                        push_drained_tx(rel.pending_tx, &mut tx_completions);
                        push_drained_rx(rel.pending_rx, &mut rx_completions);
                        ctrl_completions.push(CompletedIo {
                            head: rel.head_index,
                            expected_gen: rel.expected_gen,
                            segs: rel.out_segs,
                            payload: VIRTIO_SND_S_OK.to_le_bytes(),
                        });
                    }

                    // 4. Process running playback stream (stream 0).
                    let now = Instant::now();
                    let tap = st.pcm_tap.clone();
                    {
                        let out_stream = &mut st.streams[STREAM_ID_OUTPUT as usize];
                        if out_stream.state == PcmStreamState::Running {
                            if let Some(params) = out_stream.params {
                                // Complete any already-submitted TX buffers whose pacing deadline arrived.
                                while let Some(front) = out_stream.pending_tx.front() {
                                    if !front.submitted {
                                        break;
                                    }
                                    let due = front.complete_at.unwrap_or(now);
                                    if now < due {
                                        break;
                                    }
                                    let item = out_stream.pending_tx.pop_front().unwrap();
                                    out_stream.pending_bytes = out_stream
                                        .pending_bytes
                                        .saturating_sub(item.payload.len());
                                    let latency = if out_stream.last_latency_bytes > 0 {
                                        out_stream.last_latency_bytes
                                    } else {
                                        params.period_bytes
                                    };
                                    tx_completions.push(CompletedIo {
                                        head: item.head_index,
                                        expected_gen: item.expected_gen,
                                        segs: item.out_segs,
                                        payload: encode_pcm_status(VIRTIO_SND_S_OK, latency),
                                    });
                                }

                                // Schedule host write outside `self.state` for the front unsubmitted buffer.
                                if let Some(front) = out_stream.pending_tx.front() {
                                    if !front.submitted
                                        && front.retry_at.is_none_or(|t| now >= t)
                                    {
                                        playback_work = Some(PlaybackWork {
                                            backend_epoch: out_stream.backend_epoch,
                                            run_gen: out_stream.run_gen,
                                            params,
                                            written_offset: front.written_offset,
                                            chunk: front.payload[front.written_offset..].to_vec(),
                                            tap,
                                        });
                                    }
                                }
                            }
                        }
                    }

                    // 5. Process running capture stream (stream 1).
                    {
                        let in_stream = &mut st.streams[STREAM_ID_INPUT as usize];
                        if in_stream.state == PcmStreamState::Running {
                            if let Some(params) = in_stream.params {
                                loop {
                                    let Some(front) = in_stream.pending_rx.front_mut() else {
                                        break;
                                    };
                                    if front.complete_at.is_none() {
                                        let dur = Duration::from_nanos(pcm_duration_ns(
                                            front.payload_len,
                                            params,
                                        ));
                                        let due = advance_pacing_deadline(
                                            in_stream.next_deadline,
                                            now,
                                            dur,
                                            MAX_PACING_CATCHUP,
                                        );
                                        in_stream.next_deadline = Some(due);
                                        front.complete_at = Some(due);
                                    }
                                    let due = front.complete_at.unwrap_or(now);
                                    if now < due {
                                        break;
                                    }
                                    let item = in_stream.pending_rx.pop_front().unwrap();
                                    in_stream.pending_bytes = in_stream
                                        .pending_bytes
                                        .saturating_sub(item.payload_len);
                                    capture_work.push(CaptureWork {
                                        backend_epoch: in_stream.backend_epoch,
                                        params,
                                        item,
                                    });
                                }
                            }
                        }
                    }
                }

                let has_work = !tx_completions.is_empty()
                    || !rx_completions.is_empty()
                    || !ctrl_completions.is_empty()
                    || playback_work.is_some()
                    || !capture_work.is_empty();

                if !has_work {
                    if st.draining && st.is_quiesced() {
                        self.drain_cv.notify_all();
                    }
                    let mut earliest: Option<Instant> = None;
                    for stream in &st.streams {
                        if stream.state != PcmStreamState::Running {
                            continue;
                        }
                        if let Some(front) = stream.pending_tx.front() {
                            let wake = if front.submitted {
                                front.complete_at
                            } else {
                                front.retry_at
                            };
                            if let Some(t) = wake {
                                earliest = Some(earliest.map_or(t, |e| e.min(t)));
                            }
                        }
                        if let Some(t) = stream.pending_rx.front().and_then(|i| i.complete_at) {
                            earliest = Some(earliest.map_or(t, |e| e.min(t)));
                        }
                    }
                    match earliest {
                        Some(due) => {
                            let wait = due.saturating_duration_since(Instant::now());
                            if !wait.is_zero() {
                                drop(self.cv.wait_timeout(st, wait).unwrap());
                            }
                        }
                        None => {
                            drop(self.cv.wait(st).unwrap());
                        }
                    }
                    continue;
                }

                // Mark in-flight before releasing `self.state` so `PCM_RELEASE` and `drain_async_io`
                // strictly wait until host I/O and used-ring deliveries finish.
                st.inflight_deliveries = st.inflight_deliveries.saturating_add(1);
            }

            // 6. Execute host playback write strictly OUTSIDE `self.state` lock.
            if let Some(pw) = playback_work {
                let sink_handle = {
                    let io = self.output_io.lock().unwrap();
                    if io.epoch == pw.backend_epoch {
                        io.stream.clone()
                    } else {
                        None
                    }
                };
                // Hold `sink_guard` across the short `self.state` recheck so a concurrent
                // PCM_STOP -> PCM_START cannot interleave between reading state and calling
                // `sink.stop()`. Lock order (`stream handle -> state`) is strictly acyclic.
                let mut sink_guard = sink_handle.as_ref().map(|h| h.lock().unwrap());
                let (wrote, latency) = if let Some(ref mut sink) = sink_guard {
                    let n = if pw.chunk.is_empty() {
                        0
                    } else {
                        sink.write_pcm(&pw.chunk).min(pw.chunk.len())
                    };
                    (n, sink.latency_bytes())
                } else {
                    (0, pw.params.period_bytes)
                };

                let mut need_stop_handle = false;
                {
                    let mut st = self.state.lock().unwrap();
                    let shutdown = st.shutdown;
                    let out_stream = &mut st.streams[STREAM_ID_OUTPUT as usize];
                    if shutdown || out_stream.backend_epoch != pw.backend_epoch {
                        need_stop_handle = true;
                    } else if out_stream.run_gen != pw.run_gen
                        || out_stream.state != PcmStreamState::Running
                    {
                        need_stop_handle = out_stream.state != PcmStreamState::Running;
                    } else {
                        out_stream.last_latency_bytes = latency;
                        if let Some(front) = out_stream.pending_tx.front_mut() {
                            if !front.submitted && front.written_offset == pw.written_offset {
                                let now = Instant::now();
                                let first = *front.first_attempt_at.get_or_insert(now);
                                front.written_offset = front
                                    .written_offset
                                    .saturating_add(wrote)
                                    .min(front.payload.len());
                                let buf_dur = Duration::from_nanos(pcm_duration_ns(
                                    pw.params.buffer_bytes as usize,
                                    pw.params,
                                ));
                                let max_retry_window =
                                    buf_dur.saturating_mul(4).max(Duration::from_millis(200));
                                let timed_out =
                                    now.saturating_duration_since(first) >= max_retry_window;
                                if front.written_offset >= front.payload.len() || timed_out {
                                    let dur = Duration::from_nanos(pcm_duration_ns(
                                        front.payload.len(),
                                        pw.params,
                                    ));
                                    let due = advance_pacing_deadline(
                                        out_stream.next_deadline,
                                        now,
                                        dur,
                                        MAX_PACING_CATCHUP,
                                    );
                                    out_stream.next_deadline = Some(due);
                                    front.complete_at = Some(due);
                                    front.retry_at = None;
                                    front.submitted = true;
                                    if now >= due {
                                        let item = out_stream.pending_tx.pop_front().unwrap();
                                        out_stream.pending_bytes = out_stream
                                            .pending_bytes
                                            .saturating_sub(item.payload.len());
                                        tx_completions.push(CompletedIo {
                                            head: item.head_index,
                                            expected_gen: item.expected_gen,
                                            segs: item.out_segs,
                                            payload: encode_pcm_status(VIRTIO_SND_S_OK, latency),
                                        });
                                    }
                                } else {
                                    // Partial write (-EAGAIN): keep unwritten tail and retry shortly.
                                    front.retry_at = Some(now + PARTIAL_WRITE_RETRY_DELAY);
                                }
                            }
                        }
                    }
                }
                if need_stop_handle {
                    if let Some(ref mut sink) = sink_guard {
                        sink.stop();
                    }
                }
                drop(sink_guard);
                drop(sink_handle);
                if wrote > 0 {
                    if let Some(ref t) = pw.tap {
                        t.on_playback_pcm(pw.params, &pw.chunk[..wrote]);
                    }
                }
            }

            // 7. Execute host capture reads strictly OUTSIDE `self.state` lock.
            for cw in capture_work {
                let mut reply = vec![0u8; cw.item.payload_len + VIRTIO_SND_PCM_STATUS_SIZE];
                let src_handle = {
                    let io = self.input_io.lock().unwrap();
                    if io.epoch == cw.backend_epoch {
                        io.stream.clone()
                    } else {
                        None
                    }
                };
                // Hold `src` lock across the short `self.state` recheck so a concurrent
                // PCM_STOP -> PCM_START cannot interleave between reading state and calling
                // `src.stop()`. Lock order (`stream handle -> state`) is strictly acyclic.
                let latency = if let Some(ref handle) = src_handle {
                    let mut src = handle.lock().unwrap();
                    let _ = src.read_pcm(&mut reply[..cw.item.payload_len]);
                    let lat = src.latency_bytes();
                    let need_stop_handle = {
                        let st = self.state.lock().unwrap();
                        let in_stream = &st.streams[STREAM_ID_INPUT as usize];
                        st.shutdown
                            || in_stream.backend_epoch != cw.backend_epoch
                            || in_stream.state != PcmStreamState::Running
                    };
                    if need_stop_handle {
                        src.stop();
                    }
                    lat
                } else {
                    cw.params.period_bytes
                };
                drop(src_handle);
                reply[cw.item.payload_len..]
                    .copy_from_slice(&encode_pcm_status(VIRTIO_SND_S_OK, latency));
                rx_completions.push(CompletedIo {
                    head: cw.item.head_index,
                    expected_gen: cw.item.expected_gen,
                    segs: cw.item.out_segs,
                    payload: reply,
                });
            }

            // 8. Deliver completions strictly outside ALL sound locks (`tx`/`rx` before `ctrl`).
            if let Some(ref vpci) = vpci {
                for c in tx_completions {
                    vpci.complete_used_with_write(VQ_TX, c.head, c.expected_gen, &c.segs, &c.payload);
                }
                for c in rx_completions {
                    vpci.complete_used_with_write(VQ_RX, c.head, c.expected_gen, &c.segs, &c.payload);
                }
                for c in ctrl_completions {
                    vpci.complete_used_with_write(
                        VQ_CONTROL,
                        c.head,
                        c.expected_gen,
                        &c.segs,
                        &c.payload,
                    );
                }
            }

            // 9. Decrement in-flight counter and wake any drain waiter once fully quiesced.
            let mut st = self.state.lock().unwrap();
            st.inflight_deliveries = st.inflight_deliveries.saturating_sub(1);
            if st.draining && st.is_quiesced() {
                self.drain_cv.notify_all();
            }
        }
    }
}

/// VirtIO 1.2 Sound device core shared between PCI transport adapter and pacing worker.
pub struct VirtioSound {
    inner: Arc<SoundInner>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl VirtioSound {
    pub fn new(backend: Arc<dyn AudioBackend>) -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::new(SoundInner {
                backend,
                state: Mutex::new(SoundState::new()),
                output_io: Mutex::new(OutputStreamIo {
                    epoch: 0,
                    stream: None,
                }),
                input_io: Mutex::new(InputStreamIo {
                    epoch: 0,
                    stream: None,
                }),
                cv: Condvar::new(),
                drain_cv: Condvar::new(),
            }),
            worker: Mutex::new(None),
        })
    }

    #[allow(dead_code)]
    pub fn backend_name(&self) -> &'static str {
        self.inner.backend.name()
    }

    /// Returns true if the active backend accesses host OS audio device nodes (e.g. `/dev/snd`).
    #[allow(dead_code)]
    pub fn uses_host_device_nodes(&self) -> bool {
        self.inner.backend.uses_host_device_nodes()
    }

    /// Attaches the owning `VirtioPciDevice` for asynchronous `txq`/`rxq` and `PCM_RELEASE` completions.
    pub fn set_vpci(&self, vpci: &Arc<VirtioPciDevice>) {
        let mut st = self.inner.state.lock().unwrap();
        st.vpci = Some(Arc::downgrade(vpci));
    }

    /// Registers or clears an optional playback PCM tap (e.g. `AudioBroadcastRing` for web display).
    #[allow(dead_code)]
    pub fn set_pcm_tap(&self, tap: Option<Arc<dyn AudioPcmTap>>) {
        let mut st = self.inner.state.lock().unwrap();
        st.pcm_tap = tap;
    }

    /// Spawns the wall-clock pacing worker thread (call after Linux Landlock/seccomp confinement).
    pub fn start_worker(&self) -> Result<(), String> {
        let mut guard = self.worker.lock().unwrap();
        if guard.is_some() {
            return Ok(());
        }
        self.inner.backend.start_background()?;
        {
            let mut st = self.inner.state.lock().unwrap();
            st.shutdown = false;
            st.worker_started = true;
        }
        let inner = Arc::clone(&self.inner);
        let handle = thread::Builder::new()
            .name("kido-virtio-snd".to_string())
            .spawn(move || inner.worker_loop())
            .map_err(|e| format!("spawn virtio-sound worker: {e}"))?;
        *guard = Some(handle);
        Ok(())
    }

    /// Stops the pacing worker thread cleanly and releases host audio streams.
    pub fn shutdown(&self) {
        let epochs = {
            let mut st = self.inner.state.lock().unwrap();
            st.shutdown = true;
            st.worker_started = false;
            let e0 = st.streams[STREAM_ID_OUTPUT as usize].bump_backend_epoch();
            let e1 = st.streams[STREAM_ID_INPUT as usize].bump_backend_epoch();
            self.inner.cv.notify_all();
            self.inner.drain_cv.notify_all();
            [e0, e1]
        };
        if let Some(handle) = self.worker.lock().unwrap().take() {
            let _ = handle.join();
        }
        self.inner.close_stream_io(STREAM_ID_OUTPUT, epochs[0], false);
        self.inner.close_stream_io(STREAM_ID_INPUT, epochs[1], false);
    }

    /// Captures serializable stream state for snapshot persistence.
    pub fn snapshot_state(&self, dev_num: u8) -> VirtioSoundSnapshot {
        let st = self.inner.state.lock().unwrap();
        VirtioSoundSnapshot {
            dev_num,
            streams: st.streams.iter().map(PcmStream::snapshot_stream).collect(),
        }
    }

    /// Restores stream state from a snapshot and re-attaches fresh host audio streams.
    pub fn restore_state(&self, snap: &VirtioSoundSnapshot) -> Result<(), String> {
        if snap.streams.len() != NUM_STREAMS as usize {
            return Err(format!(
                "virtio-sound snapshot has {} streams (expected {NUM_STREAMS})",
                snap.streams.len()
            ));
        }

        struct ParsedStreamRestore {
            idx: usize,
            target_state: PcmStreamState,
            params: Option<(PcmParams, u32)>,
        }

        let mut open_plan: Vec<(u32, PcmParams, u64, bool)> = Vec::new();
        let reset_epochs: [u64; NUM_STREAMS as usize];
        {
            let mut st = self.inner.state.lock().unwrap();
            let mut seen_mask = 0u32;
            let mut parsed: Vec<ParsedStreamRestore> = Vec::with_capacity(snap.streams.len());

            for ss in &snap.streams {
                let idx = ss.stream_id as usize;
                if idx >= st.streams.len() {
                    return Err(format!(
                        "virtio-sound snapshot contains invalid stream_id {}",
                        ss.stream_id
                    ));
                }
                let bit = 1u32 << idx;
                if (seen_mask & bit) != 0 {
                    return Err(format!(
                        "virtio-sound snapshot contains duplicate stream_id {}",
                        ss.stream_id
                    ));
                }
                seen_mask |= bit;
                let target_state = PcmStreamState::from_u8(ss.state).ok_or_else(|| {
                    format!(
                        "virtio-sound snapshot stream {} has invalid state {}",
                        ss.stream_id, ss.state
                    )
                })?;
                if target_state == PcmStreamState::Idle {
                    parsed.push(ParsedStreamRestore {
                        idx,
                        target_state,
                        params: None,
                    });
                } else {
                    let params = validate_pcm_params(
                        &st.streams[idx],
                        ss.buffer_bytes,
                        ss.period_bytes,
                        ss.features,
                        ss.channels,
                        ss.format,
                        ss.rate,
                    )
                    .map_err(|code| {
                        format!(
                            "virtio-sound snapshot stream {} has invalid PCM params (status {code:#x})",
                            ss.stream_id
                        )
                    })?;
                    parsed.push(ParsedStreamRestore {
                        idx,
                        target_state,
                        params: Some((params, ss.features)),
                    });
                }
            }
            if seen_mask != ((1u32 << NUM_STREAMS) - 1) {
                return Err("virtio-sound snapshot missing required stream entry".to_string());
            }

            let e0 = st.streams[STREAM_ID_OUTPUT as usize].reset_state();
            let e1 = st.streams[STREAM_ID_INPUT as usize].reset_state();
            reset_epochs = [e0, e1];
            st.pending_releases.clear();
            st.orphan_tx.clear();
            st.orphan_rx.clear();

            for entry in parsed {
                let stream = &mut st.streams[entry.idx];
                if let Some((params, features)) = entry.params {
                    stream.params = Some(params);
                    stream.features = features;
                    stream.state = entry.target_state;
                    if matches!(
                        entry.target_state,
                        PcmStreamState::Prepared | PcmStreamState::Running
                    ) {
                        let epoch = stream.bump_backend_epoch();
                        open_plan.push((
                            stream.id,
                            params,
                            epoch,
                            entry.target_state == PcmStreamState::Running,
                        ));
                    }
                }
            }
            self.inner.cv.notify_all();
        }

        // Perform all host audio teardown/open/start strictly outside `self.inner.state`.
        self.inner
            .close_stream_io(STREAM_ID_OUTPUT, reset_epochs[0], false);
        self.inner
            .close_stream_io(STREAM_ID_INPUT, reset_epochs[1], false);
        if let Err(e) = self.inner.backend.on_restore_rebind() {
            eprintln!("kido-vmm: virtio-sound restore rebind warning (continuing silent): {e}");
        }
        for (stream_id, params, epoch, start_now) in open_plan {
            self.inner
                .prepare_stream_io(stream_id, params, epoch, start_now);
        }
        Ok(())
    }

    /// Rebinds the underlying host audio backend (for example after snapshot restore or
    /// CoW fork), draining any pending async I/O first so live virtqueue descriptors are
    /// completed cleanly before reopening streams.
    #[allow(dead_code)]
    pub fn rebind_audio_backend(&self) -> Result<(), String> {
        self.drain_async_io()?;
        let snap = self.snapshot_state(0);
        self.restore_state(&snap)
    }

    pub fn drain_async_io(&self) -> Result<(), String> {
        self.drain_async_io_with_timeout(DRAIN_TIMEOUT)
    }

    pub(crate) fn drain_async_io_with_timeout(&self, timeout: Duration) -> Result<(), String> {
        let mut st = self.inner.state.lock().unwrap();
        if !st.worker_started || st.shutdown {
            let deadline = Instant::now() + timeout;
            while st.inflight_deliveries > 0 {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(format!(
                        "virtio-sound drain timed out waiting for {} in-flight deliveries",
                        st.inflight_deliveries
                    ));
                }
                let (guard, res) = self.inner.drain_cv.wait_timeout(st, rem).unwrap();
                st = guard;
                if res.timed_out() && st.inflight_deliveries > 0 {
                    return Err(format!(
                        "virtio-sound drain timed out waiting for {} in-flight deliveries",
                        st.inflight_deliveries
                    ));
                }
            }
            // No live worker: flush pending buffers cleanly without holding lock across callbacks.
            let vpci = st.vpci.as_ref().and_then(Weak::upgrade);
            let mut tx_done = Vec::new();
            let mut rx_done = Vec::new();
            let mut rel_done = Vec::new();
            tx_done.extend(st.orphan_tx.drain(..));
            rx_done.extend(st.orphan_rx.drain(..));
            for stream in &mut st.streams {
                let (ptx, prx) = stream.detach_pending();
                stream.next_deadline = None;
                tx_done.extend(ptx);
                rx_done.extend(prx);
            }
            for rel in st.pending_releases.drain(..) {
                tx_done.extend(rel.pending_tx);
                rx_done.extend(rel.pending_rx);
                rel_done.push(CompletedIo {
                    head: rel.head_index,
                    expected_gen: rel.expected_gen,
                    segs: rel.out_segs,
                    payload: VIRTIO_SND_S_OK.to_le_bytes(),
                });
            }
            drop(st);
            if let Some(vpci) = vpci {
                complete_drained_items(&vpci, tx_done, rx_done, rel_done);
            }
            return Ok(());
        }

        if st.is_quiesced() {
            for stream in &mut st.streams {
                stream.next_deadline = None;
            }
            return Ok(());
        }
        st.draining = true;
        self.inner.cv.notify_all();
        let deadline = Instant::now() + timeout;
        while !st.is_quiesced() && !st.shutdown {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            let (guard, res) = self.inner.drain_cv.wait_timeout(st, rem).unwrap();
            st = guard;
            if res.timed_out() {
                break;
            }
        }
        st.draining = false;
        if !st.is_quiesced() {
            return Err(format!(
                "virtio-sound async drain timed out after {}ms (pending={}, inflight={})",
                timeout.as_millis(),
                st.has_any_pending(),
                st.inflight_deliveries
            ));
        }
        for stream in &mut st.streams {
            stream.next_deadline = None;
        }
        Ok(())
    }

    fn process_controlq(&self, queue: &mut VirtQueue, mem: &GuestMemory) -> QueueOutcome {
        let mut outcome = QueueOutcome::default();
        let budget = queue.size() as usize;
        for _ in 0..budget {
            let chain = match queue.pop_avail_with_max_bytes(mem, MAX_CTRL_CHAIN_BYTES) {
                Ok(Some(c)) => c,
                Ok(None) | Err(QueueError::NotReady) => break,
                Err(_) => {
                    outcome.needs_reset = true;
                    break;
                }
            };
            let req = match read_chain_readable_strict(mem, &chain, MAX_CTRL_CHAIN_BYTES as usize) {
                Ok(v) => v,
                Err(ReadChainError::TooLarge) => {
                    let written =
                        write_chain_writable(mem, &chain, &VIRTIO_SND_S_BAD_MSG.to_le_bytes());
                    if queue.push_used(mem, chain.head_index, written as u32) {
                        outcome.raise_irq = true;
                    }
                    continue;
                }
                Err(ReadChainError::IoErr) => {
                    let written =
                        write_chain_writable(mem, &chain, &VIRTIO_SND_S_IO_ERR.to_le_bytes());
                    if queue.push_used(mem, chain.head_index, written as u32) {
                        outcome.raise_irq = true;
                    }
                    continue;
                }
            };
            let (out_segs, writable_total) = collect_writable_segs(&chain);
            if req.len() < VIRTIO_SND_HDR_SIZE {
                let written =
                    write_chain_writable(mem, &chain, &VIRTIO_SND_S_BAD_MSG.to_le_bytes());
                if queue.push_used(mem, chain.head_index, written as u32) {
                    outcome.raise_irq = true;
                }
                continue;
            }
            let code = read_u32_le(&req, 0);
            match self.handle_control_request(code, &req, writable_total, chain.head_index, out_segs)
            {
                ControlAction::Complete(reply) => {
                    let written = write_chain_writable(mem, &chain, &reply);
                    if queue.push_used(mem, chain.head_index, written as u32) {
                        outcome.raise_irq = true;
                    }
                }
                ControlAction::DeferredToWorker => {
                    // Worker thread will drain pending stream I/O and complete this descriptor.
                }
            }
        }
        if !outcome.needs_reset && queue.has_pending_avail(mem) {
            outcome.more_pending = true;
        }
        outcome
    }

    fn handle_control_request(
        &self,
        code: u32,
        req: &[u8],
        writable_total: usize,
        head_index: u16,
        out_segs: Vec<(u64, u32)>,
    ) -> ControlAction {
        match code {
            VIRTIO_SND_R_JACK_INFO => {
                ControlAction::Complete(handle_query_info(req, writable_total, QueryKind::Jack))
            }
            VIRTIO_SND_R_JACK_REMAP => {
                if req.len() < VIRTIO_SND_JACK_REMAP_SIZE {
                    return ControlAction::Complete(VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec());
                }
                let jack_id = read_u32_le(req, 4);
                let status = if jack_id >= NUM_JACKS {
                    VIRTIO_SND_S_BAD_MSG
                } else {
                    VIRTIO_SND_S_NOT_SUPP
                };
                ControlAction::Complete(status.to_le_bytes().to_vec())
            }
            VIRTIO_SND_R_PCM_INFO => {
                ControlAction::Complete(handle_query_info(req, writable_total, QueryKind::Pcm))
            }
            VIRTIO_SND_R_CHMAP_INFO => {
                ControlAction::Complete(handle_query_info(req, writable_total, QueryKind::Chmap))
            }
            VIRTIO_SND_R_PCM_SET_PARAMS => {
                if req.len() < VIRTIO_SND_PCM_SET_PARAMS_SIZE {
                    return ControlAction::Complete(VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec());
                }
                let stream_id = read_u32_le(req, 4);
                let buffer_bytes = read_u32_le(req, 8);
                let period_bytes = read_u32_le(req, 12);
                let features = read_u32_le(req, 16);
                let channels = req[20];
                let format = req[21];
                let rate = req[22];

                let close_epoch: u64;
                {
                    let mut st = self.inner.state.lock().unwrap();
                    let Some(stream) = st.streams.get(stream_id as usize) else {
                        return ControlAction::Complete(
                            VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec(),
                        );
                    };
                    if stream.state == PcmStreamState::Running {
                        return ControlAction::Complete(
                            VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec(),
                        );
                    }
                    let params = match validate_pcm_params(
                        stream,
                        buffer_bytes,
                        period_bytes,
                        features,
                        channels,
                        format,
                        rate,
                    ) {
                        Ok(p) => p,
                        Err(err_code) => {
                            return ControlAction::Complete(err_code.to_le_bytes().to_vec());
                        }
                    };
                    let (ptx, prx) = st.streams[stream_id as usize].detach_pending();
                    let has_stale = !ptx.is_empty() || !prx.is_empty();
                    if has_stale && st.worker_started {
                        st.orphan_tx.extend(ptx);
                        st.orphan_rx.extend(prx);
                        self.inner.cv.notify_all();
                    }
                    let stream = &mut st.streams[stream_id as usize];
                    close_epoch = stream.bump_backend_epoch();
                    stream.params = Some(params);
                    stream.features = features;
                    stream.last_latency_bytes = params.period_bytes;
                    stream.state = PcmStreamState::ParamsSet;
                }
                self.inner.close_stream_io(stream_id, close_epoch, true);
                ControlAction::Complete(VIRTIO_SND_S_OK.to_le_bytes().to_vec())
            }
            VIRTIO_SND_R_PCM_PREPARE => {
                if req.len() < VIRTIO_SND_PCM_HDR_SIZE {
                    return ControlAction::Complete(VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec());
                }
                let stream_id = read_u32_le(req, 4);
                let (params, prep_epoch) = {
                    let mut st = self.inner.state.lock().unwrap();
                    let Some(stream) = st.streams.get_mut(stream_id as usize) else {
                        return ControlAction::Complete(
                            VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec(),
                        );
                    };
                    if !matches!(
                        stream.state,
                        PcmStreamState::ParamsSet | PcmStreamState::Prepared
                    ) {
                        return ControlAction::Complete(
                            VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec(),
                        );
                    }
                    let Some(params) = stream.params else {
                        return ControlAction::Complete(
                            VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec(),
                        );
                    };
                    let epoch = stream.bump_backend_epoch();
                    stream.last_latency_bytes = params.period_bytes;
                    stream.state = PcmStreamState::Prepared;
                    (params, epoch)
                };
                self.inner
                    .prepare_stream_io(stream_id, params, prep_epoch, false);
                ControlAction::Complete(VIRTIO_SND_S_OK.to_le_bytes().to_vec())
            }
            VIRTIO_SND_R_PCM_START => {
                if req.len() < VIRTIO_SND_PCM_HDR_SIZE {
                    return ControlAction::Complete(VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec());
                }
                let stream_id = read_u32_le(req, 4);
                let start_epoch = {
                    let mut st = self.inner.state.lock().unwrap();
                    let Some(stream) = st.streams.get_mut(stream_id as usize) else {
                        return ControlAction::Complete(
                            VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec(),
                        );
                    };
                    if stream.state != PcmStreamState::Prepared {
                        return ControlAction::Complete(
                            VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec(),
                        );
                    }
                    stream.next_deadline = None;
                    stream.run_gen = stream.run_gen.wrapping_add(1);
                    stream.state = PcmStreamState::Running;
                    let epoch = stream.backend_epoch;
                    self.inner.cv.notify_all();
                    epoch
                };
                self.inner.start_stream_io(stream_id, start_epoch);
                ControlAction::Complete(VIRTIO_SND_S_OK.to_le_bytes().to_vec())
            }
            VIRTIO_SND_R_PCM_STOP => {
                if req.len() < VIRTIO_SND_PCM_HDR_SIZE {
                    return ControlAction::Complete(VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec());
                }
                let stream_id = read_u32_le(req, 4);
                let stop_epoch = {
                    let mut st = self.inner.state.lock().unwrap();
                    let Some(stream) = st.streams.get_mut(stream_id as usize) else {
                        return ControlAction::Complete(
                            VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec(),
                        );
                    };
                    if stream.state != PcmStreamState::Running {
                        return ControlAction::Complete(
                            VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec(),
                        );
                    }
                    stream.next_deadline = None;
                    stream.run_gen = stream.run_gen.wrapping_add(1);
                    stream.reset_pending_progress();
                    stream.state = PcmStreamState::Prepared;
                    let epoch = stream.backend_epoch;
                    self.inner.cv.notify_all();
                    epoch
                };
                self.inner.stop_stream_io(stream_id, stop_epoch, true);
                ControlAction::Complete(VIRTIO_SND_S_OK.to_le_bytes().to_vec())
            }
            VIRTIO_SND_R_PCM_RELEASE => {
                if req.len() < VIRTIO_SND_PCM_HDR_SIZE {
                    return ControlAction::Complete(VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec());
                }
                let stream_id = read_u32_le(req, 4);
                let (close_epoch, deferred) = {
                    let mut st = self.inner.state.lock().unwrap();
                    let Some(stream) = st.streams.get_mut(stream_id as usize) else {
                        return ControlAction::Complete(
                            VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec(),
                        );
                    };
                    if !matches!(
                        stream.state,
                        PcmStreamState::ParamsSet | PcmStreamState::Prepared
                    ) {
                        return ControlAction::Complete(
                            VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec(),
                        );
                    }
                    let epoch = stream.bump_backend_epoch();
                    // VirtIO 1.2 Sec 5.14.6.6.1: PCM_RELEASE retains negotiated parameters
                    // so a subsequent PCM_PREPARE without SET_PARAMS succeeds cleanly.
                    stream.state = PcmStreamState::ParamsSet;
                    let (pending_tx, pending_rx) = stream.detach_pending();
                    let must_defer = st.worker_started
                        && (!pending_tx.is_empty()
                            || !pending_rx.is_empty()
                            || st.inflight_deliveries > 0
                            || !st.pending_releases.is_empty()
                            || !st.orphan_tx.is_empty()
                            || !st.orphan_rx.is_empty());
                    if must_defer {
                        if let Some(vpci) = st.vpci.as_ref().and_then(Weak::upgrade) {
                            let expected_gen = vpci.reset_generation();
                            st.pending_releases.push_back(PendingRelease {
                                head_index,
                                expected_gen,
                                out_segs,
                                pending_tx,
                                pending_rx,
                            });
                            self.inner.cv.notify_all();
                            (epoch, true)
                        } else {
                            (epoch, false)
                        }
                    } else {
                        (epoch, false)
                    }
                };
                self.inner.close_stream_io(stream_id, close_epoch, true);
                if deferred {
                    ControlAction::DeferredToWorker
                } else {
                    ControlAction::Complete(VIRTIO_SND_S_OK.to_le_bytes().to_vec())
                }
            }
            _ => ControlAction::Complete(VIRTIO_SND_S_NOT_SUPP.to_le_bytes().to_vec()),
        }
    }

    fn process_txq(&self, queue: &mut VirtQueue, mem: &GuestMemory) -> QueueOutcome {
        let mut outcome = QueueOutcome::default();
        let budget = queue.size() as usize;
        for _ in 0..budget {
            let chain = match queue.pop_avail_with_max_bytes(mem, MAX_PCM_CHAIN_BYTES) {
                Ok(Some(c)) => c,
                Ok(None) | Err(QueueError::NotReady) => break,
                Err(_) => {
                    outcome.needs_reset = true;
                    break;
                }
            };
            let (out_segs, writable_total) = collect_writable_segs(&chain);
            let readable = match read_chain_readable_strict(
                mem,
                &chain,
                MAX_PCM_XFER_BYTES + VIRTIO_SND_PCM_XFER_SIZE,
            ) {
                Ok(v) => v,
                Err(ReadChainError::TooLarge) => {
                    let written = if writable_total >= VIRTIO_SND_PCM_STATUS_SIZE {
                        write_chain_writable(
                            mem,
                            &chain,
                            &encode_pcm_status(VIRTIO_SND_S_BAD_MSG, 0),
                        )
                    } else {
                        0
                    };
                    if queue.push_used(mem, chain.head_index, written as u32) {
                        outcome.raise_irq = true;
                    }
                    continue;
                }
                Err(ReadChainError::IoErr) => {
                    let written = if writable_total >= VIRTIO_SND_PCM_STATUS_SIZE {
                        write_chain_writable(
                            mem,
                            &chain,
                            &encode_pcm_status(VIRTIO_SND_S_IO_ERR, 0),
                        )
                    } else {
                        0
                    };
                    if queue.push_used(mem, chain.head_index, written as u32) {
                        outcome.raise_irq = true;
                    }
                    continue;
                }
            };
            if readable.len() < VIRTIO_SND_PCM_XFER_SIZE
                || writable_total < VIRTIO_SND_PCM_STATUS_SIZE
            {
                let status = encode_pcm_status(VIRTIO_SND_S_BAD_MSG, 0);
                let written = if writable_total >= VIRTIO_SND_PCM_STATUS_SIZE {
                    write_chain_writable(mem, &chain, &status)
                } else {
                    0
                };
                if queue.push_used(mem, chain.head_index, written as u32) {
                    outcome.raise_irq = true;
                }
                continue;
            }
            let stream_id = read_u32_le(&readable, 0);
            let payload = readable[VIRTIO_SND_PCM_XFER_SIZE..].to_vec();

            struct SyncTxContext {
                epoch: u64,
                params: PcmParams,
                tap: Option<Arc<dyn AudioPcmTap>>,
                payload: Vec<u8>,
            }
            let sync_ctx: Option<SyncTxContext>;
            {
                let mut st = self.inner.state.lock().unwrap();
                let async_gen = if st.worker_started {
                    st.vpci
                        .as_ref()
                        .and_then(Weak::upgrade)
                        .map(|v| v.reset_generation())
                } else {
                    None
                };
                let tap = st.pcm_tap.clone();
                let stream = &mut st.streams[STREAM_ID_OUTPUT as usize];
                if stream_id != STREAM_ID_OUTPUT
                    || !matches!(
                        stream.state,
                        PcmStreamState::Prepared | PcmStreamState::Running
                    )
                {
                    let status = if stream_id != STREAM_ID_OUTPUT {
                        VIRTIO_SND_S_BAD_MSG
                    } else {
                        VIRTIO_SND_S_IO_ERR
                    };
                    drop(st);
                    let written =
                        write_chain_writable(mem, &chain, &encode_pcm_status(status, 0));
                    if queue.push_used(mem, chain.head_index, written as u32) {
                        outcome.raise_irq = true;
                    }
                    continue;
                }
                let Some(params) = stream.params else {
                    drop(st);
                    let written = write_chain_writable(
                        mem,
                        &chain,
                        &encode_pcm_status(VIRTIO_SND_S_IO_ERR, 0),
                    );
                    if queue.push_used(mem, chain.head_index, written as u32) {
                        outcome.raise_irq = true;
                    }
                    continue;
                };
                let frame_bytes = params.frame_bytes();
                if frame_bytes == 0 || !payload.len().is_multiple_of(frame_bytes) {
                    drop(st);
                    let written = write_chain_writable(
                        mem,
                        &chain,
                        &encode_pcm_status(VIRTIO_SND_S_BAD_MSG, 0),
                    );
                    if queue.push_used(mem, chain.head_index, written as u32) {
                        outcome.raise_irq = true;
                    }
                    continue;
                }

                if let Some(expected_gen) = async_gen {
                    if stream.pending_tx.len() >= MAX_PENDING_IO_PER_STREAM
                        || stream.pending_bytes.saturating_add(payload.len())
                            > MAX_PENDING_BYTES_PER_STREAM
                    {
                        drop(st);
                        let written = write_chain_writable(
                            mem,
                            &chain,
                            &encode_pcm_status(VIRTIO_SND_S_IO_ERR, 0),
                        );
                        if queue.push_used(mem, chain.head_index, written as u32) {
                            outcome.raise_irq = true;
                        }
                        continue;
                    }
                    stream.pending_bytes = stream.pending_bytes.saturating_add(payload.len());
                    stream.pending_tx.push_back(PendingTx {
                        head_index: chain.head_index,
                        expected_gen,
                        payload,
                        out_segs,
                        written_offset: 0,
                        first_attempt_at: None,
                        retry_at: None,
                        submitted: false,
                        complete_at: None,
                    });
                    self.inner.cv.notify_all();
                    sync_ctx = None;
                } else {
                    sync_ctx = Some(SyncTxContext {
                        epoch: stream.backend_epoch,
                        params,
                        tap,
                        payload,
                    });
                }
            }

            if let Some(SyncTxContext {
                epoch,
                params,
                tap,
                payload,
            }) = sync_ctx
            {
                // Synchronous path (direct unit-test mode without attached worker).
                let sink_handle = {
                    let io = self.inner.output_io.lock().unwrap();
                    if io.epoch == epoch {
                        io.stream.clone()
                    } else {
                        None
                    }
                };
                let (wrote, latency) = if let Some(ref handle) = sink_handle {
                    let mut sink = handle.lock().unwrap();
                    let mut off = 0usize;
                    for _ in 0..8 {
                        if off >= payload.len() {
                            break;
                        }
                        let n = sink.write_pcm(&payload[off..]);
                        if n == 0 {
                            break;
                        }
                        off = off.saturating_add(n).min(payload.len());
                    }
                    (off, sink.latency_bytes())
                } else {
                    (payload.len(), params.period_bytes)
                };
                if wrote > 0 {
                    if let Some(ref t) = tap {
                        t.on_playback_pcm(params, &payload[..wrote]);
                    }
                }
                let written = write_chain_writable(
                    mem,
                    &chain,
                    &encode_pcm_status(VIRTIO_SND_S_OK, latency),
                );
                if queue.push_used(mem, chain.head_index, written as u32) {
                    outcome.raise_irq = true;
                }
            }
        }
        if !outcome.needs_reset && queue.has_pending_avail(mem) {
            outcome.more_pending = true;
        }
        outcome
    }

    fn process_rxq(&self, queue: &mut VirtQueue, mem: &GuestMemory) -> QueueOutcome {
        let mut outcome = QueueOutcome::default();
        let budget = queue.size() as usize;
        for _ in 0..budget {
            let chain = match queue.pop_avail_with_max_bytes(mem, MAX_PCM_CHAIN_BYTES) {
                Ok(Some(c)) => c,
                Ok(None) | Err(QueueError::NotReady) => break,
                Err(_) => {
                    outcome.needs_reset = true;
                    break;
                }
            };
            let (out_segs, writable_total) = collect_writable_segs(&chain);
            let readable = match read_chain_readable_capped(mem, &chain, VIRTIO_SND_PCM_XFER_SIZE) {
                Ok(v) => v,
                Err(()) => {
                    let used = write_tail_status(
                        mem,
                        &out_segs,
                        writable_total,
                        VIRTIO_SND_S_IO_ERR,
                        0,
                    );
                    if queue.push_used(mem, chain.head_index, used as u32) {
                        outcome.raise_irq = true;
                    }
                    continue;
                }
            };
            if readable.len() < VIRTIO_SND_PCM_XFER_SIZE
                || writable_total < VIRTIO_SND_PCM_STATUS_SIZE
                || writable_total - VIRTIO_SND_PCM_STATUS_SIZE > MAX_PCM_XFER_BYTES
            {
                let used = write_tail_status(
                    mem,
                    &out_segs,
                    writable_total,
                    VIRTIO_SND_S_BAD_MSG,
                    0,
                );
                if queue.push_used(mem, chain.head_index, used as u32) {
                    outcome.raise_irq = true;
                }
                continue;
            }
            let stream_id = read_u32_le(&readable, 0);
            let payload_len = writable_total - VIRTIO_SND_PCM_STATUS_SIZE;

            let sync_ctx: Option<(u64, PcmParams)>;
            {
                let mut st = self.inner.state.lock().unwrap();
                let async_gen = if st.worker_started {
                    st.vpci
                        .as_ref()
                        .and_then(Weak::upgrade)
                        .map(|v| v.reset_generation())
                } else {
                    None
                };
                let stream = &mut st.streams[STREAM_ID_INPUT as usize];
                if stream_id != STREAM_ID_INPUT
                    || !matches!(
                        stream.state,
                        PcmStreamState::Prepared | PcmStreamState::Running
                    )
                {
                    let status = if stream_id != STREAM_ID_INPUT {
                        VIRTIO_SND_S_BAD_MSG
                    } else {
                        VIRTIO_SND_S_IO_ERR
                    };
                    drop(st);
                    let used = write_tail_status(mem, &out_segs, writable_total, status, 0);
                    if queue.push_used(mem, chain.head_index, used as u32) {
                        outcome.raise_irq = true;
                    }
                    continue;
                }
                let Some(params) = stream.params else {
                    drop(st);
                    let used = write_tail_status(
                        mem,
                        &out_segs,
                        writable_total,
                        VIRTIO_SND_S_IO_ERR,
                        0,
                    );
                    if queue.push_used(mem, chain.head_index, used as u32) {
                        outcome.raise_irq = true;
                    }
                    continue;
                };
                let frame_bytes = params.frame_bytes();
                if frame_bytes == 0 || !payload_len.is_multiple_of(frame_bytes) {
                    drop(st);
                    let used = write_tail_status(
                        mem,
                        &out_segs,
                        writable_total,
                        VIRTIO_SND_S_BAD_MSG,
                        0,
                    );
                    if queue.push_used(mem, chain.head_index, used as u32) {
                        outcome.raise_irq = true;
                    }
                    continue;
                }

                if let Some(expected_gen) = async_gen {
                    if stream.pending_rx.len() >= MAX_PENDING_IO_PER_STREAM
                        || stream.pending_bytes.saturating_add(payload_len)
                            > MAX_PENDING_BYTES_PER_STREAM
                    {
                        drop(st);
                        let used = write_tail_status(
                            mem,
                            &out_segs,
                            writable_total,
                            VIRTIO_SND_S_IO_ERR,
                            0,
                        );
                        if queue.push_used(mem, chain.head_index, used as u32) {
                            outcome.raise_irq = true;
                        }
                        continue;
                    }
                    stream.pending_bytes = stream.pending_bytes.saturating_add(payload_len);
                    stream.pending_rx.push_back(PendingRx {
                        head_index: chain.head_index,
                        expected_gen,
                        payload_len,
                        out_segs,
                        complete_at: None,
                    });
                    self.inner.cv.notify_all();
                    sync_ctx = None;
                } else {
                    sync_ctx = Some((stream.backend_epoch, params));
                }
            }

            if let Some((epoch, params)) = sync_ctx {
                let mut reply = vec![0u8; payload_len + VIRTIO_SND_PCM_STATUS_SIZE];
                let src_handle = {
                    let io = self.inner.input_io.lock().unwrap();
                    if io.epoch == epoch {
                        io.stream.clone()
                    } else {
                        None
                    }
                };
                let latency = if let Some(ref handle) = src_handle {
                    let mut src = handle.lock().unwrap();
                    let _ = src.read_pcm(&mut reply[..payload_len]);
                    src.latency_bytes()
                } else {
                    params.period_bytes
                };
                reply[payload_len..].copy_from_slice(&encode_pcm_status(VIRTIO_SND_S_OK, latency));
                let written = write_chain_writable(mem, &chain, &reply);
                if queue.push_used(mem, chain.head_index, written as u32) {
                    outcome.raise_irq = true;
                }
            }
        }
        if !outcome.needs_reset && queue.has_pending_avail(mem) {
            outcome.more_pending = true;
        }
        outcome
    }
}

impl Drop for VirtioSound {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Thin `VirtioDevice` adapter owning an `Arc<VirtioSound>`.
pub struct VirtioSoundAdapter(pub Arc<VirtioSound>);

impl VirtioDevice for VirtioSoundAdapter {
    fn pci_device_id(&self) -> u16 {
        PCI_DEVICE_VIRTIO_SOUND
    }

    fn pci_subsystem_id(&self) -> u16 {
        VIRTIO_ID_SOUND
    }

    fn pci_class_code(&self) -> u32 {
        PCI_CLASS_MULTIMEDIA_AUDIO
    }

    fn features(&self) -> u64 {
        VIRTIO_F_VERSION_1 | VIRTIO_RING_F_INDIRECT_DESC
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &QUEUE_MAX_SIZES
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let mut cfg = [0u8; VIRTIO_SND_CONFIG_SIZE];
        cfg[0..4].copy_from_slice(&NUM_JACKS.to_le_bytes());
        cfg[4..8].copy_from_slice(&NUM_STREAMS.to_le_bytes());
        cfg[8..12].copy_from_slice(&NUM_CHMAPS.to_le_bytes());
        for (i, byte) in data.iter_mut().enumerate() {
            let pos = offset.saturating_add(i as u64);
            *byte = cfg.get(pos as usize).copied().unwrap_or(0);
        }
    }

    fn process_queue(
        &self,
        queue_index: u16,
        queue: &mut VirtQueue,
        mem: &GuestMemory,
    ) -> QueueOutcome {
        match queue_index {
            VQ_CONTROL => self.0.process_controlq(queue, mem),
            VQ_EVENT => {
                // Keep guest-posted event buffers queued cleanly without spurious completions.
                QueueOutcome::default()
            }
            VQ_TX => self.0.process_txq(queue, mem),
            VQ_RX => self.0.process_rxq(queue, mem),
            _ => QueueOutcome::default(),
        }
    }

    fn drain_async(&self) -> Result<(), String> {
        self.0.drain_async_io()
    }

    fn flush(&self) {
        if let Err(e) = self.0.drain_async_io() {
            eprintln!("kido-vmm: virtio-sound flush drain failed: {e}");
        }
    }

    fn reset(&self) {
        let epochs = {
            let mut st = self.0.inner.state.lock().unwrap();
            let e0 = st.streams[STREAM_ID_OUTPUT as usize].reset_state();
            let e1 = st.streams[STREAM_ID_INPUT as usize].reset_state();
            st.pending_releases.clear();
            st.orphan_tx.clear();
            st.orphan_rx.clear();
            self.0.inner.cv.notify_all();
            self.0.inner.drain_cv.notify_all();
            [e0, e1]
        };
        self.0
            .inner
            .close_stream_io(STREAM_ID_OUTPUT, epochs[0], true);
        self.0
            .inner
            .close_stream_io(STREAM_ID_INPUT, epochs[1], true);
    }
}

enum ControlAction {
    Complete(Vec<u8>),
    DeferredToWorker,
}

#[derive(Clone, Copy)]
enum QueryKind {
    Jack,
    Pcm,
    Chmap,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadChainError {
    TooLarge,
    IoErr,
}

fn push_drained_tx<I>(items: I, out: &mut Vec<CompletedIo<[u8; VIRTIO_SND_PCM_STATUS_SIZE]>>)
where
    I: IntoIterator<Item = PendingTx>,
{
    let ok = encode_pcm_status(VIRTIO_SND_S_OK, 0);
    for item in items {
        out.push(CompletedIo {
            head: item.head_index,
            expected_gen: item.expected_gen,
            segs: item.out_segs,
            payload: ok,
        });
    }
}

fn push_drained_rx<I>(items: I, out: &mut Vec<CompletedIo<Vec<u8>>>)
where
    I: IntoIterator<Item = PendingRx>,
{
    let ok = encode_pcm_status(VIRTIO_SND_S_OK, 0);
    for item in items {
        let mut reply = vec![0u8; item.payload_len + VIRTIO_SND_PCM_STATUS_SIZE];
        reply[item.payload_len..].copy_from_slice(&ok);
        out.push(CompletedIo {
            head: item.head_index,
            expected_gen: item.expected_gen,
            segs: item.out_segs,
            payload: reply,
        });
    }
}

fn handle_query_info(req: &[u8], writable_total: usize, kind: QueryKind) -> Vec<u8> {
    if req.len() < VIRTIO_SND_QUERY_INFO_SIZE {
        return VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec();
    }
    let start_id = read_u32_le(req, 4);
    let count = read_u32_le(req, 8);
    let item_size = read_u32_le(req, 12);

    let (total_items, min_item_size) = match kind {
        QueryKind::Jack => (NUM_JACKS, VIRTIO_SND_JACK_INFO_SIZE),
        QueryKind::Pcm => (NUM_STREAMS, VIRTIO_SND_PCM_INFO_SIZE),
        QueryKind::Chmap => (NUM_CHMAPS, VIRTIO_SND_CHMAP_INFO_SIZE),
    };

    if count == 0
        || start_id.checked_add(count).is_none_or(|end| end > total_items)
        || (item_size as usize) < min_item_size
        || item_size > MAX_QUERY_ITEM_SIZE
    {
        return VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec();
    }
    let Some(payload_bytes) = (count as usize).checked_mul(item_size as usize) else {
        return VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec();
    };
    let Some(total_bytes) = VIRTIO_SND_HDR_SIZE.checked_add(payload_bytes) else {
        return VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec();
    };
    if writable_total < total_bytes {
        return VIRTIO_SND_S_BAD_MSG.to_le_bytes().to_vec();
    }

    let mut out = vec![0u8; total_bytes];
    out[0..4].copy_from_slice(&VIRTIO_SND_S_OK.to_le_bytes());
    for i in 0..count {
        let id = start_id + i;
        let off = VIRTIO_SND_HDR_SIZE + (i as usize) * (item_size as usize);
        match kind {
            QueryKind::Jack => encode_jack_info(id, &mut out[off..off + VIRTIO_SND_JACK_INFO_SIZE]),
            QueryKind::Pcm => encode_pcm_info(id, &mut out[off..off + VIRTIO_SND_PCM_INFO_SIZE]),
            QueryKind::Chmap => {
                encode_chmap_info(id, &mut out[off..off + VIRTIO_SND_CHMAP_INFO_SIZE])
            }
        }
    }
    out
}

fn encode_jack_info(jack_id: u32, dst: &mut [u8]) {
    let (defconf, caps) = match jack_id {
        0 => (HDA_DEFCONF_SPEAKER, HDA_PIN_CAP_OUTPUT),
        _ => (HDA_DEFCONF_MIC, HDA_PIN_CAP_INPUT),
    };
    dst[0..4].copy_from_slice(&0u32.to_le_bytes()); // hda_fn_nid = 0
    dst[4..8].copy_from_slice(&0u32.to_le_bytes()); // features = 0 (no remap)
    dst[8..12].copy_from_slice(&defconf.to_le_bytes());
    dst[12..16].copy_from_slice(&caps.to_le_bytes());
    dst[16] = 1; // connected = true
    dst[17..24].fill(0);
}

fn encode_pcm_info(stream_id: u32, dst: &mut [u8]) {
    let (direction, ch_min, ch_max) = match stream_id {
        STREAM_ID_OUTPUT => (VIRTIO_SND_D_OUTPUT, 2u8, 2u8),
        _ => (VIRTIO_SND_D_INPUT, 1u8, 2u8),
    };
    dst[0..4].copy_from_slice(&0u32.to_le_bytes()); // hda_fn_nid = 0
    dst[4..8].copy_from_slice(&0u32.to_le_bytes()); // features = 0
    dst[8..16].copy_from_slice(&SUPPORTED_PCM_FORMATS.to_le_bytes());
    dst[16..24].copy_from_slice(&SUPPORTED_PCM_RATES.to_le_bytes());
    dst[24] = direction;
    dst[25] = ch_min;
    dst[26] = ch_max;
    dst[27..32].fill(0);
}

fn encode_chmap_info(chmap_id: u32, dst: &mut [u8]) {
    dst.fill(0);
    dst[0..4].copy_from_slice(&0u32.to_le_bytes()); // hda_fn_nid = 0
    match chmap_id {
        0 => {
            dst[4] = VIRTIO_SND_D_OUTPUT;
            dst[5] = 2;
            dst[6] = VIRTIO_SND_CHMAP_FL;
            dst[7] = VIRTIO_SND_CHMAP_FR;
        }
        1 => {
            dst[4] = VIRTIO_SND_D_INPUT;
            dst[5] = 2;
            dst[6] = VIRTIO_SND_CHMAP_FL;
            dst[7] = VIRTIO_SND_CHMAP_FR;
        }
        _ => {
            dst[4] = VIRTIO_SND_D_INPUT;
            dst[5] = 1;
            dst[6] = VIRTIO_SND_CHMAP_MONO;
        }
    }
}

fn validate_pcm_params(
    stream: &PcmStream,
    buffer_bytes: u32,
    period_bytes: u32,
    features: u32,
    channels: u8,
    format: u8,
    rate: u8,
) -> Result<PcmParams, u32> {
    if features != 0 {
        return Err(VIRTIO_SND_S_NOT_SUPP);
    }
    if channels < stream.channels_min || channels > stream.channels_max {
        return Err(VIRTIO_SND_S_NOT_SUPP);
    }
    let Some(pcm_fmt) = PcmFormat::from_virtio_code(format) else {
        return Err(VIRTIO_SND_S_NOT_SUPP);
    };
    let Some(sample_rate) = pcm_rate_to_hz(rate) else {
        return Err(VIRTIO_SND_S_NOT_SUPP);
    };
    let frame_bytes = (channels as u32).saturating_mul(pcm_fmt.sample_bytes() as u32);
    if frame_bytes == 0
        || period_bytes == 0
        || buffer_bytes < period_bytes
        || buffer_bytes > MAX_PCM_BUFFER_BYTES
        || !period_bytes.is_multiple_of(frame_bytes)
        || !buffer_bytes.is_multiple_of(frame_bytes)
    {
        return Err(VIRTIO_SND_S_BAD_MSG);
    }
    Ok(PcmParams {
        sample_rate,
        channels,
        format: pcm_fmt,
        buffer_bytes,
        period_bytes,
    })
}

fn complete_drained_items(
    vpci: &VirtioPciDevice,
    tx_done: Vec<PendingTx>,
    rx_done: Vec<PendingRx>,
    ctrl_done: Vec<CompletedIo<[u8; VIRTIO_SND_HDR_SIZE]>>,
) {
    let mut tx_comp = Vec::with_capacity(tx_done.len());
    let mut rx_comp = Vec::with_capacity(rx_done.len());
    push_drained_tx(tx_done, &mut tx_comp);
    push_drained_rx(rx_done, &mut rx_comp);
    for c in tx_comp {
        vpci.complete_used_with_write(VQ_TX, c.head, c.expected_gen, &c.segs, &c.payload);
    }
    for c in rx_comp {
        vpci.complete_used_with_write(VQ_RX, c.head, c.expected_gen, &c.segs, &c.payload);
    }
    for c in ctrl_done {
        vpci.complete_used_with_write(VQ_CONTROL, c.head, c.expected_gen, &c.segs, &c.payload);
    }
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

#[inline]
pub fn encode_pcm_status(status: u32, latency_bytes: u32) -> [u8; VIRTIO_SND_PCM_STATUS_SIZE] {
    let mut out = [0u8; VIRTIO_SND_PCM_STATUS_SIZE];
    out[0..4].copy_from_slice(&status.to_le_bytes());
    out[4..8].copy_from_slice(&latency_bytes.to_le_bytes());
    out
}

fn read_chain_readable_strict(
    mem: &GuestMemory,
    chain: &DescriptorChain,
    max_bytes: usize,
) -> Result<Vec<u8>, ReadChainError> {
    let mut total = 0usize;
    for d in &chain.descriptors {
        if !d.is_write() {
            total = total.saturating_add(d.len as usize);
        }
    }
    if total > max_bytes {
        return Err(ReadChainError::TooLarge);
    }
    let mut out = vec![0u8; total];
    let mut pos = 0usize;
    for d in &chain.descriptors {
        if d.is_write() || d.len == 0 {
            continue;
        }
        let len = d.len as usize;
        mem.read_slice(d.addr, &mut out[pos..pos + len])
            .map_err(|_| ReadChainError::IoErr)?;
        pos += len;
    }
    out.truncate(pos);
    Ok(out)
}

fn read_chain_readable_capped(
    mem: &GuestMemory,
    chain: &DescriptorChain,
    max_bytes: usize,
) -> Result<Vec<u8>, ()> {
    let mut total = 0usize;
    for d in &chain.descriptors {
        if !d.is_write() {
            total = total.saturating_add(d.len as usize);
        }
    }
    let cap = total.min(max_bytes);
    let mut out = vec![0u8; cap];
    let mut pos = 0usize;
    for d in &chain.descriptors {
        if d.is_write() || d.len == 0 || pos >= cap {
            continue;
        }
        let take = (d.len as usize).min(cap - pos);
        mem.read_slice(d.addr, &mut out[pos..pos + take])
            .map_err(|_| ())?;
        pos += take;
    }
    out.truncate(pos);
    Ok(out)
}

fn collect_writable_segs(chain: &DescriptorChain) -> (Vec<(u64, u32)>, usize) {
    let mut segs = Vec::new();
    let mut total = 0usize;
    for d in &chain.descriptors {
        if d.is_write() && d.len > 0 {
            segs.push((d.addr, d.len));
            total = total.saturating_add(d.len as usize);
        }
    }
    (segs, total)
}

fn write_chain_writable(mem: &GuestMemory, chain: &DescriptorChain, payload: &[u8]) -> usize {
    let mut written = 0usize;
    for d in &chain.descriptors {
        if !d.is_write() || d.len == 0 || written >= payload.len() {
            continue;
        }
        let take = (d.len as usize).min(payload.len() - written);
        if mem
            .write_slice(d.addr, &payload[written..written + take])
            .is_err()
        {
            break;
        }
        written += take;
    }
    written
}

/// Writes the 8-byte `virtio_snd_pcm_status` trailer at the end of an `rxq` writable chain
/// and returns `writable_total` (matching the end offset of the written trailer) on success.
fn write_tail_status(
    mem: &GuestMemory,
    out_segs: &[(u64, u32)],
    writable_total: usize,
    status: u32,
    latency_bytes: u32,
) -> usize {
    if writable_total < VIRTIO_SND_PCM_STATUS_SIZE {
        return 0;
    }
    let status_bytes = encode_pcm_status(status, latency_bytes);
    let target_start = writable_total - VIRTIO_SND_PCM_STATUS_SIZE;
    let mut seg_off = 0usize;
    let mut written = 0usize;
    for &(gpa, len) in out_segs {
        let seg_len = len as usize;
        let seg_end = seg_off.saturating_add(seg_len);
        if seg_end > target_start && written < VIRTIO_SND_PCM_STATUS_SIZE {
            let local_start = target_start.saturating_sub(seg_off);
            let avail = seg_len - local_start;
            let take = avail.min(VIRTIO_SND_PCM_STATUS_SIZE - written);
            if let Some(dst_gpa) = gpa.checked_add(local_start as u64) {
                if mem
                    .write_slice(dst_gpa, &status_bytes[written..written + take])
                    .is_err()
                {
                    break;
                }
                written += take;
            } else {
                break;
            }
        }
        seg_off = seg_end;
    }
    if written == VIRTIO_SND_PCM_STATUS_SIZE {
        writable_total
    } else {
        0
    }
}
