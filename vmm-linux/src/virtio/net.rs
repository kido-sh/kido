use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::memory::GuestMemory;
use crate::pci::PCI_DEVICE_VIRTIO_NET;
use crate::virtio::queue::{DescriptorChain, QueueError, VirtQueue};
use crate::virtio::{
    QueueOutcome, VirtioDevice, VIRTIO_F_VERSION_1, VIRTIO_RING_F_EVENT_IDX,
    VIRTIO_RING_F_INDIRECT_DESC,
};

pub const VIRTIO_NET_F_CSUM: u64 = 1 << 0;
pub const VIRTIO_NET_F_GUEST_CSUM: u64 = 1 << 1;
pub const VIRTIO_NET_F_MTU: u64 = 1 << 3;
pub const VIRTIO_NET_F_MAC: u64 = 1 << 5;
pub const VIRTIO_NET_F_GUEST_TSO4: u64 = 1 << 7;
pub const VIRTIO_NET_F_HOST_TSO4: u64 = 1 << 11;
pub const VIRTIO_NET_F_MRG_RXBUF: u64 = 1 << 15;

pub const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;

pub const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
pub const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
pub const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;

pub const VIRTIO_NET_HDR_LEN: usize = 12;
pub const VIRTIO_NET_MAX_FRAME: usize = 2048;
/// Maximum Ethernet + IPv4 TSO4 superframe (`14`-byte Ethernet header + `65535`-byte IPv4 packet).
pub const VIRTIO_NET_MAX_GSO_FRAME: usize = 65535 + 14;
const DEFAULT_MTU: u16 = 1500;
const LINK_STATUS_UP: u16 = 1;
const QUEUE_MAX_SIZES: [u16; 2] = [1024, 1024];
const MAX_PENDING_FRAMES: usize = 4096;
/// Per-direction byte cap in `NetChannel` so 64 KiB TSO4 superframes cannot amplify host RAM.
pub(crate) const MAX_PENDING_BYTES: usize = 16 * 1024 * 1024;
/// Per-call TX ring drain byte budget so a single burst of 64 KiB TSO4 frames does not
/// self-evict queued packets inside `NetChannel` before `NetEngine` consumes them.
const MAX_TX_BATCH_BYTES: usize = MAX_PENDING_BYTES / 2;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VirtioNetHdr {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
    pub num_buffers: u16,
}

impl VirtioNetHdr {
    #[inline]
    pub fn from_le_bytes(raw: [u8; VIRTIO_NET_HDR_LEN]) -> Self {
        Self {
            flags: raw[0],
            gso_type: raw[1],
            hdr_len: u16::from_le_bytes([raw[2], raw[3]]),
            gso_size: u16::from_le_bytes([raw[4], raw[5]]),
            csum_start: u16::from_le_bytes([raw[6], raw[7]]),
            csum_offset: u16::from_le_bytes([raw[8], raw[9]]),
            num_buffers: u16::from_le_bytes([raw[10], raw[11]]),
        }
    }

    #[inline]
    pub fn to_le_bytes(self) -> [u8; VIRTIO_NET_HDR_LEN] {
        let mut out = [0u8; VIRTIO_NET_HDR_LEN];
        out[0] = self.flags;
        out[1] = self.gso_type;
        out[2..4].copy_from_slice(&self.hdr_len.to_le_bytes());
        out[4..6].copy_from_slice(&self.gso_size.to_le_bytes());
        out[6..8].copy_from_slice(&self.csum_start.to_le_bytes());
        out[8..10].copy_from_slice(&self.csum_offset.to_le_bytes());
        out[10..12].copy_from_slice(&self.num_buffers.to_le_bytes());
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetPacket {
    pub hdr: VirtioNetHdr,
    pub data: Vec<u8>,
}

impl NetPacket {
    #[inline]
    pub fn plain(data: Vec<u8>) -> Self {
        Self {
            hdr: VirtioNetHdr::default(),
            data,
        }
    }
}

type WakeCb = Arc<dyn Fn() + Send + Sync>;

struct PacketRing {
    queue: VecDeque<NetPacket>,
    bytes: usize,
}

impl PacketRing {
    fn with_capacity(cap: usize) -> Self {
        Self {
            queue: VecDeque::with_capacity(cap),
            bytes: 0,
        }
    }

    #[inline]
    fn pkt_bytes(pkt: &NetPacket) -> usize {
        pkt.data.len().saturating_add(VIRTIO_NET_HDR_LEN)
    }

    fn push_bounded(&mut self, pkt: NetPacket) -> bool {
        let sz = Self::pkt_bytes(&pkt);
        if sz > MAX_PENDING_BYTES {
            return false;
        }
        let mut evicted = false;
        while self.queue.len() >= MAX_PENDING_FRAMES
            || self.bytes.saturating_add(sz) > MAX_PENDING_BYTES
        {
            let Some(old) = self.queue.pop_front() else {
                break;
            };
            self.bytes = self.bytes.saturating_sub(Self::pkt_bytes(&old));
            evicted = true;
        }
        self.bytes = self.bytes.saturating_add(sz);
        self.queue.push_back(pkt);
        !evicted
    }

    fn push_front_bounded(&mut self, pkt: NetPacket) {
        let sz = Self::pkt_bytes(&pkt);
        if self.queue.len() < MAX_PENDING_FRAMES && self.bytes.saturating_add(sz) <= MAX_PENDING_BYTES
        {
            self.bytes = self.bytes.saturating_add(sz);
            self.queue.push_front(pkt);
        }
    }

    fn pop_front(&mut self) -> Option<NetPacket> {
        let pkt = self.queue.pop_front()?;
        self.bytes = self.bytes.saturating_sub(Self::pkt_bytes(&pkt));
        Some(pkt)
    }

    fn clear(&mut self) {
        self.queue.clear();
        self.bytes = 0;
    }
}

pub struct NetChannel {
    tx_to_net: Mutex<PacketRing>,
    rx_to_guest: Mutex<PacketRing>,
    guest_features: AtomicU64,
    reset_gen: AtomicU64,
    tx_budget_paused: AtomicBool,
    wake_net: Mutex<Option<WakeCb>>,
    wake_guest_rx: Mutex<Option<WakeCb>>,
    wake_guest_tx: Mutex<Option<WakeCb>>,
}

impl NetChannel {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            tx_to_net: Mutex::new(PacketRing::with_capacity(64)),
            rx_to_guest: Mutex::new(PacketRing::with_capacity(64)),
            guest_features: AtomicU64::new(0),
            reset_gen: AtomicU64::new(0),
            tx_budget_paused: AtomicBool::new(false),
            wake_net: Mutex::new(None),
            wake_guest_rx: Mutex::new(None),
            wake_guest_tx: Mutex::new(None),
        })
    }

    pub fn set_guest_features(&self, features: u64) {
        let _rx_guard = self.rx_to_guest.lock().unwrap();
        self.guest_features.store(features, Ordering::Release);
        self.reset_gen.fetch_add(1, Ordering::AcqRel);
    }

    #[cfg(test)]
    pub fn guest_features(&self) -> u64 {
        self.guest_features.load(Ordering::Acquire)
    }

    /// Returns `(guest_features, reset_gen)` observed consistently so callers can drop
    /// RX batches prepared before a concurrent device reset or feature renegotiation.
    pub fn guest_features_and_gen(&self) -> (u64, u64) {
        let _rx_guard = self.rx_to_guest.lock().unwrap();
        (
            self.guest_features.load(Ordering::Acquire),
            self.reset_gen.load(Ordering::Acquire),
        )
    }

    pub fn tx_pending_bytes(&self) -> usize {
        self.tx_to_net.lock().unwrap().bytes
    }

    pub fn tx_remaining_bytes(&self) -> usize {
        MAX_PENDING_BYTES.saturating_sub(self.tx_to_net.lock().unwrap().bytes)
    }

    #[cfg(test)]
    pub fn rx_pending_bytes(&self) -> usize {
        self.rx_to_guest.lock().unwrap().bytes
    }

    pub fn set_wake_net(&self, cb: WakeCb) {
        *self.wake_net.lock().unwrap() = Some(cb);
    }

    pub fn clear_wake_net(&self) {
        *self.wake_net.lock().unwrap() = None;
    }

    pub fn set_wake_guest_rx(&self, cb: WakeCb) {
        *self.wake_guest_rx.lock().unwrap() = Some(cb);
    }

    pub fn set_wake_guest_tx(&self, cb: WakeCb) {
        *self.wake_guest_tx.lock().unwrap() = Some(cb);
    }

    pub fn has_wake_guest_tx(&self) -> bool {
        self.wake_guest_tx.lock().unwrap().is_some()
    }

    pub fn set_tx_budget_paused(&self) {
        self.tx_budget_paused.store(true, Ordering::Release);
    }

    pub fn is_tx_budget_paused(&self) -> bool {
        self.tx_budget_paused.load(Ordering::Acquire)
    }

    pub fn take_tx_budget_paused(&self) -> bool {
        self.tx_budget_paused.swap(false, Ordering::AcqRel)
    }

    pub fn wake_guest_tx(&self) -> bool {
        let cb = self.wake_guest_tx.lock().unwrap().clone();
        if let Some(cb) = cb {
            cb();
            true
        } else {
            false
        }
    }

    fn wake_net_if_tx_wake_registered(&self) {
        if !self.has_wake_guest_tx() {
            return;
        }
        let cb = self.wake_net.lock().unwrap().clone();
        if let Some(cb) = cb {
            cb();
        }
    }

    #[cfg(test)]
    pub fn push_tx_from_guest(&self, frame: Vec<u8>) {
        self.push_tx_packets_from_guest(std::iter::once(NetPacket::plain(frame)));
    }

    #[cfg(test)]
    pub fn push_tx_batch_from_guest<I: IntoIterator<Item = Vec<u8>>>(&self, frames: I) -> usize {
        self.push_tx_packets_from_guest(frames.into_iter().map(NetPacket::plain))
    }

    pub fn push_tx_packets_from_guest<I: IntoIterator<Item = NetPacket>>(
        &self,
        packets: I,
    ) -> usize {
        let batch: Vec<NetPacket> = packets.into_iter().collect();
        if batch.is_empty() {
            return 0;
        }
        let mut retained = 0usize;
        {
            let mut q = self.tx_to_net.lock().unwrap();
            for pkt in batch {
                if q.push_bounded(pkt) {
                    retained += 1;
                }
            }
        }
        let cb = self.wake_net.lock().unwrap().clone();
        if let Some(cb) = cb {
            cb();
        }
        retained
    }

    #[cfg(test)]
    pub fn drain_tx_to_net(&self, out: &mut Vec<Vec<u8>>) {
        let mut q = self.tx_to_net.lock().unwrap();
        while let Some(pkt) = q.pop_front() {
            out.push(pkt.data);
        }
    }

    pub fn drain_tx_packets_to_net(&self, out: &mut Vec<NetPacket>) {
        let mut q = self.tx_to_net.lock().unwrap();
        while let Some(pkt) = q.pop_front() {
            out.push(pkt);
        }
    }

    #[cfg(test)]
    pub fn push_rx_to_guest(&self, frame: Vec<u8>) {
        self.push_rx_packets_to_guest(std::iter::once(NetPacket::plain(frame)));
    }

    #[cfg(test)]
    pub fn push_rx_batch_to_guest<I: IntoIterator<Item = Vec<u8>>>(&self, frames: I) -> usize {
        self.push_rx_packets_to_guest(frames.into_iter().map(NetPacket::plain))
    }

    #[cfg(test)]
    pub fn push_rx_packets_to_guest<I: IntoIterator<Item = NetPacket>>(
        &self,
        packets: I,
    ) -> usize {
        let (_, gen) = self.guest_features_and_gen();
        self.push_rx_packets_for_gen(gen, packets)
    }

    /// Pushes guest-bound RX packets only if `reset_gen` still matches `expected_gen`,
    /// preventing stale pre-reset offloaded batches from leaking after a device reset.
    pub fn push_rx_packets_for_gen<I: IntoIterator<Item = NetPacket>>(
        &self,
        expected_gen: u64,
        packets: I,
    ) -> usize {
        let batch: Vec<NetPacket> = packets.into_iter().collect();
        if batch.is_empty() {
            return 0;
        }
        let mut retained = 0usize;
        {
            let mut q = self.rx_to_guest.lock().unwrap();
            if self.reset_gen.load(Ordering::Acquire) != expected_gen {
                return 0;
            }
            for pkt in batch {
                if q.push_bounded(pkt) {
                    retained += 1;
                }
            }
        }
        let cb = self.wake_guest_rx.lock().unwrap().clone();
        if let Some(cb) = cb {
            cb();
        }
        retained
    }

    #[cfg(test)]
    pub fn pop_rx_for_guest(&self) -> Option<Vec<u8>> {
        self.rx_to_guest.lock().unwrap().pop_front().map(|p| p.data)
    }

    pub fn pop_rx_packet_for_guest(&self) -> Option<NetPacket> {
        self.rx_to_guest.lock().unwrap().pop_front()
    }

    pub fn push_rx_packet_front(&self, pkt: NetPacket) {
        self.rx_to_guest.lock().unwrap().push_front_bounded(pkt);
    }

    pub fn has_rx_for_guest(&self) -> bool {
        !self.rx_to_guest.lock().unwrap().queue.is_empty()
    }

    pub fn clear(&self) {
        self.tx_to_net.lock().unwrap().clear();
        let mut rx = self.rx_to_guest.lock().unwrap();
        rx.clear();
        self.tx_budget_paused.store(false, Ordering::Release);
        self.reset_gen.fetch_add(1, Ordering::AcqRel);
    }
}

pub struct VirtioNet {
    channel: Arc<NetChannel>,
    negotiated_features: AtomicU64,
    config: [u8; 16],
}

impl VirtioNet {
    pub fn new(mac: [u8; 6], channel: Arc<NetChannel>) -> Self {
        let mut config = [0u8; 16];
        config[0..6].copy_from_slice(&mac);
        config[6..8].copy_from_slice(&LINK_STATUS_UP.to_le_bytes());
        config[8..10].copy_from_slice(&1u16.to_le_bytes());
        config[10..12].copy_from_slice(&DEFAULT_MTU.to_le_bytes());
        Self {
            channel,
            negotiated_features: AtomicU64::new(0),
            config,
        }
    }

    fn write_packet_into_chain(
        chain: &DescriptorChain,
        mem: &GuestMemory,
        hdr_bytes: &[u8; VIRTIO_NET_HDR_LEN],
        data: &[u8],
        start_offset: usize,
        total_needed: usize,
    ) -> Result<usize, ()> {
        let mut written = start_offset;
        let mut chain_written = 0usize;
        for d in &chain.descriptors {
            if !d.is_write() {
                return Err(());
            }
            if written >= total_needed {
                break;
            }
            let mut desc_off = 0usize;
            let desc_len = d.len as usize;

            if written < VIRTIO_NET_HDR_LEN && desc_off < desc_len {
                let hdr_rem = VIRTIO_NET_HDR_LEN - written;
                let chunk = hdr_rem.min(desc_len - desc_off);
                mem.write_slice(d.addr + desc_off as u64, &hdr_bytes[written..written + chunk])
                    .map_err(|_| ())?;
                written += chunk;
                desc_off += chunk;
                chain_written += chunk;
            }

            if written >= VIRTIO_NET_HDR_LEN && written < total_needed && desc_off < desc_len {
                let frame_off = written - VIRTIO_NET_HDR_LEN;
                let frame_rem = data.len() - frame_off;
                let chunk = frame_rem.min(desc_len - desc_off);
                mem.write_slice(
                    d.addr + desc_off as u64,
                    &data[frame_off..frame_off + chunk],
                )
                .map_err(|_| ())?;
                written += chunk;
                chain_written += chunk;
            }
        }
        Ok(chain_written)
    }

    #[inline]
    fn rx_packet_allowed_for_features(hdr: &VirtioNetHdr, feats: u64) -> bool {
        let guest_csum = (feats & VIRTIO_NET_F_GUEST_CSUM) != 0;
        let guest_tso4 = guest_csum && (feats & VIRTIO_NET_F_GUEST_TSO4) != 0;
        if (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0 && !guest_csum {
            return false;
        }
        match hdr.gso_type & !VIRTIO_NET_HDR_GSO_ECN {
            VIRTIO_NET_HDR_GSO_NONE => true,
            VIRTIO_NET_HDR_GSO_TCPV4 => guest_tso4,
            _ => false,
        }
    }

    fn process_rx(&self, queue: &mut VirtQueue, mem: &GuestMemory) -> QueueOutcome {
        self.process_rx_with_budget(queue, mem, queue.size() as usize)
    }

    fn process_rx_with_budget(
        &self,
        queue: &mut VirtQueue,
        mem: &GuestMemory,
        budget: usize,
    ) -> QueueOutcome {
        let mut outcome = QueueOutcome::default();
        let feats = self.negotiated_features.load(Ordering::Acquire);
        let mrg_rxbuf = (feats & VIRTIO_NET_F_MRG_RXBUF) != 0;
        let max_frame = if (feats & VIRTIO_NET_F_GUEST_TSO4) != 0 {
            VIRTIO_NET_MAX_GSO_FRAME
        } else {
            VIRTIO_NET_MAX_FRAME
        };
        let mut used_chains = 0usize;
        let mut mrg_chains: Vec<DescriptorChain> = Vec::new();
        let mut paused_for_rx_buffers = false;

        while used_chains < budget {
            if !self.channel.has_rx_for_guest() {
                break;
            }
            if !mrg_rxbuf {
                let Some(mut pkt) = self.channel.pop_rx_packet_for_guest() else {
                    break;
                };
                if pkt.data.is_empty()
                    || pkt.data.len() > max_frame
                    || !Self::rx_packet_allowed_for_features(&pkt.hdr, feats)
                {
                    continue;
                }
                let chain = match queue.pop_avail(mem) {
                    Ok(Some(c)) => c,
                    Ok(None) | Err(QueueError::NotReady) => {
                        self.channel.push_rx_packet_front(pkt);
                        break;
                    }
                    Err(_) => {
                        self.channel.push_rx_packet_front(pkt);
                        outcome.needs_reset = true;
                        break;
                    }
                };
                used_chains += 1;
                pkt.hdr.num_buffers = 0;
                let hdr_bytes = pkt.hdr.to_le_bytes();
                let total_needed = VIRTIO_NET_HDR_LEN + pkt.data.len();
                let used_len = match Self::write_packet_into_chain(
                    &chain,
                    mem,
                    &hdr_bytes,
                    &pkt.data,
                    0,
                    total_needed,
                ) {
                    Ok(n) if n == total_needed => total_needed as u32,
                    _ => 0,
                };
                if queue.push_used(mem, chain.head_index, used_len) {
                    outcome.raise_irq = true;
                }
                continue;
            }

            // MRG_RXBUF path: merge across as many available RX descriptor chains as needed
            // so a 64 KiB TSO4 packet fits cleanly into standard page-frag/2 KiB guest buffers.
            let Some(mut pkt) = self.channel.pop_rx_packet_for_guest() else {
                break;
            };
            if pkt.data.is_empty()
                || pkt.data.len() > max_frame
                || !Self::rx_packet_allowed_for_features(&pkt.hdr, feats)
            {
                continue;
            }
            let total_needed = VIRTIO_NET_HDR_LEN + pkt.data.len();
            let saved_avail = queue.next_avail();
            mrg_chains.clear();
            let mut total_cap = 0usize;
            let mut invalid_desc = false;
            let max_chains = (queue.size() as usize).min(u16::MAX as usize);

            while total_cap < total_needed && mrg_chains.len() < max_chains {
                match queue.pop_avail_deferred_event(mem, crate::virtio::queue::MAX_CHAIN_BYTES) {
                    Ok(Some(chain)) => {
                        let mut chain_cap = 0usize;
                        for d in &chain.descriptors {
                            if !d.is_write() {
                                invalid_desc = true;
                                break;
                            }
                            chain_cap = chain_cap.saturating_add(d.len as usize);
                        }
                        mrg_chains.push(chain);
                        if invalid_desc {
                            break;
                        }
                        total_cap = total_cap.saturating_add(chain_cap);
                    }
                    Ok(None) | Err(QueueError::NotReady) => break,
                    Err(_) => {
                        outcome.needs_reset = true;
                        break;
                    }
                }
            }

            if outcome.needs_reset {
                self.channel.push_rx_packet_front(pkt);
                break;
            }
            if invalid_desc {
                let bad_entries: Vec<(u16, u32)> =
                    mrg_chains.drain(..).map(|c| (c.head_index, 0)).collect();
                used_chains += bad_entries.len();
                if queue.push_used_batch(mem, &bad_entries) {
                    outcome.raise_irq = true;
                }
                continue;
            }
            if total_cap < total_needed {
                if mrg_chains.len() < max_chains {
                    // Guest hasn't posted enough RX buffers yet; rewind cleanly and wait for refill.
                    queue.rewind_avail(saved_avail);
                    self.channel.push_rx_packet_front(pkt);
                    paused_for_rx_buffers = true;
                    break;
                }
                // Entire ring capacity is smaller than this single frame; drop packet cleanly.
                queue.rewind_avail(saved_avail);
                continue;
            }

            pkt.hdr.num_buffers = mrg_chains.len() as u16;
            let hdr_bytes = pkt.hdr.to_le_bytes();
            let mut offset = 0usize;
            let mut write_failed = false;
            let mut per_chain_len: Vec<(u16, u32)> = Vec::with_capacity(mrg_chains.len());
            for chain in mrg_chains.drain(..) {
                let n = match Self::write_packet_into_chain(
                    &chain,
                    mem,
                    &hdr_bytes,
                    &pkt.data,
                    offset,
                    total_needed,
                ) {
                    Ok(n) => n,
                    Err(()) => {
                        write_failed = true;
                        0
                    }
                };
                offset += n;
                per_chain_len.push((chain.head_index, n as u32));
                used_chains += 1;
            }
            if write_failed || offset != total_needed {
                for (_, len) in &mut per_chain_len {
                    *len = 0;
                }
            }
            if queue.push_used_batch(mem, &per_chain_len) {
                outcome.raise_irq = true;
            }
        }
        if mrg_rxbuf && !paused_for_rx_buffers {
            queue.publish_avail_event(mem);
        }
        if !outcome.needs_reset
            && !paused_for_rx_buffers
            && self.channel.has_rx_for_guest()
            && queue.has_pending_avail(mem)
        {
            outcome.more_pending = true;
        }
        outcome
    }

    fn process_tx(&self, queue: &mut VirtQueue, mem: &GuestMemory) -> QueueOutcome {
        self.process_tx_with_budget(queue, mem, queue.size() as usize)
    }

    fn process_tx_with_budget(
        &self,
        queue: &mut VirtQueue,
        mem: &GuestMemory,
        budget: usize,
    ) -> QueueOutcome {
        let mut outcome = QueueOutcome::default();
        let feats = self.negotiated_features.load(Ordering::Acquire);
        let allow_csum = (feats & VIRTIO_NET_F_CSUM) != 0;
        let allow_tso4 = allow_csum && (feats & VIRTIO_NET_F_HOST_TSO4) != 0;
        let max_frame = if allow_tso4 {
            VIRTIO_NET_MAX_GSO_FRAME
        } else {
            VIRTIO_NET_MAX_FRAME
        };
        let remaining_budget = self.channel.tx_remaining_bytes().min(MAX_TX_BATCH_BYTES);
        let channel_has_queued = self.channel.tx_pending_bytes() > 0;
        let max_chain_bytes = (VIRTIO_NET_HDR_LEN + max_frame) as u64;
        let mut tx_batch: Vec<NetPacket> = Vec::new();
        let mut tx_batch_bytes = 0usize;
        let mut paused_for_tx_budget = false;
        for _ in 0..budget {
            if tx_batch_bytes >= remaining_budget && (channel_has_queued || !tx_batch.is_empty()) {
                if queue.has_pending_avail(mem) {
                    paused_for_tx_budget = true;
                }
                break;
            }
            let saved_avail = queue.next_avail();
            let chain = match queue.pop_avail_deferred_event(mem, max_chain_bytes) {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(QueueError::NotReady) => break,
                Err(_) => {
                    outcome.needs_reset = true;
                    break;
                }
            };

            let mut total_len = 0usize;
            let mut valid = true;
            for d in &chain.descriptors {
                if d.is_write() {
                    valid = false;
                    break;
                }
                match total_len.checked_add(d.len as usize) {
                    Some(n) if n <= VIRTIO_NET_HDR_LEN + max_frame => total_len = n,
                    _ => {
                        valid = false;
                        break;
                    }
                }
            }

            if valid
                && total_len > VIRTIO_NET_HDR_LEN
                && tx_batch_bytes.saturating_add(total_len) > remaining_budget
                && (channel_has_queued || !tx_batch.is_empty())
            {
                queue.rewind_avail(saved_avail);
                paused_for_tx_budget = true;
                break;
            }

            if valid && total_len > VIRTIO_NET_HDR_LEN {
                let payload_len = total_len - VIRTIO_NET_HDR_LEN;
                let mut hdr_raw = [0u8; VIRTIO_NET_HDR_LEN];
                let mut hdr_pos = 0usize;
                let mut frame = vec![0u8; payload_len];
                let mut frame_pos = 0usize;
                for d in &chain.descriptors {
                    let mut desc_off = 0usize;
                    let desc_len = d.len as usize;
                    if hdr_pos < VIRTIO_NET_HDR_LEN && desc_off < desc_len {
                        let take = (VIRTIO_NET_HDR_LEN - hdr_pos).min(desc_len - desc_off);
                        if mem
                            .read_slice(d.addr + desc_off as u64, &mut hdr_raw[hdr_pos..hdr_pos + take])
                            .is_err()
                        {
                            valid = false;
                            break;
                        }
                        hdr_pos += take;
                        desc_off += take;
                    }
                    if hdr_pos == VIRTIO_NET_HDR_LEN && desc_off < desc_len {
                        let take = desc_len - desc_off;
                        if mem
                            .read_slice(
                                d.addr + desc_off as u64,
                                &mut frame[frame_pos..frame_pos + take],
                            )
                            .is_err()
                        {
                            valid = false;
                            break;
                        }
                        frame_pos += take;
                    }
                }
                if valid && hdr_pos == VIRTIO_NET_HDR_LEN && frame_pos == payload_len {
                    let hdr = VirtioNetHdr::from_le_bytes(hdr_raw);
                    let gso_base = hdr.gso_type & !VIRTIO_NET_HDR_GSO_ECN;
                    let needs_csum = (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0;
                    let offload_ok = (!needs_csum || allow_csum)
                        && match gso_base {
                            VIRTIO_NET_HDR_GSO_NONE => payload_len <= VIRTIO_NET_MAX_FRAME,
                            VIRTIO_NET_HDR_GSO_TCPV4 => allow_tso4,
                            _ => false,
                        };
                    if offload_ok {
                        tx_batch_bytes =
                            tx_batch_bytes.saturating_add(frame.len() + VIRTIO_NET_HDR_LEN);
                        tx_batch.push(NetPacket { hdr, data: frame });
                    }
                }
            }

            if queue.push_used(mem, chain.head_index, 0) {
                outcome.raise_irq = true;
            }
        }
        if !paused_for_tx_budget {
            queue.publish_avail_event(mem);
        } else {
            self.channel.set_tx_budget_paused();
        }
        if !tx_batch.is_empty() {
            self.channel.push_tx_packets_from_guest(tx_batch);
        } else if paused_for_tx_budget {
            self.channel.wake_net_if_tx_wake_registered();
        }
        if !outcome.needs_reset && (paused_for_tx_budget || queue.has_pending_avail(mem)) {
            outcome.more_pending = true;
        }
        outcome
    }
}

impl VirtioDevice for VirtioNet {
    fn pci_device_id(&self) -> u16 {
        PCI_DEVICE_VIRTIO_NET
    }

    fn pci_subsystem_id(&self) -> u16 {
        0x0001
    }

    fn pci_class_code(&self) -> u32 {
        0x020000
    }

    fn features(&self) -> u64 {
        VIRTIO_F_VERSION_1
            | VIRTIO_RING_F_INDIRECT_DESC
            | VIRTIO_RING_F_EVENT_IDX
            | VIRTIO_NET_F_CSUM
            | VIRTIO_NET_F_GUEST_CSUM
            | VIRTIO_NET_F_MTU
            | VIRTIO_NET_F_MAC
            | VIRTIO_NET_F_GUEST_TSO4
            | VIRTIO_NET_F_HOST_TSO4
            | VIRTIO_NET_F_MRG_RXBUF
    }

    fn set_negotiated_features(&self, features: u64) {
        self.negotiated_features.store(features, Ordering::Release);
        self.channel.set_guest_features(features);
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &QUEUE_MAX_SIZES
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        for (i, byte) in data.iter_mut().enumerate() {
            let idx = (offset as usize).saturating_add(i);
            *byte = self.config.get(idx).copied().unwrap_or(0);
        }
    }

    fn process_queue(
        &self,
        queue_index: u16,
        queue: &mut VirtQueue,
        mem: &GuestMemory,
    ) -> QueueOutcome {
        match queue_index {
            0 => self.process_rx(queue, mem),
            1 => self.process_tx(queue, mem),
            _ => QueueOutcome::default(),
        }
    }

    fn reset(&self) {
        self.negotiated_features.store(0, Ordering::Release);
        self.channel.set_guest_features(0);
        self.channel.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::RAM_BASE;
    use crate::virtio::queue::{VRING_AVAIL_F_NO_INTERRUPT, VRING_DESC_F_WRITE};
    use std::sync::atomic::Ordering;

    fn make_queue(mem: &GuestMemory, base: u64) -> VirtQueue {
        let mut q = VirtQueue::new(256);
        q.set_size(16);
        q.set_desc_table(base);
        q.set_avail_ring(base + 0x1000);
        q.set_used_ring(base + 0x2000);
        assert!(q.enable(mem));
        q
    }

    fn write_desc(mem: &GuestMemory, q: &VirtQueue, idx: u16, addr: u64, len: u32, flags: u16) {
        let mut raw = [0u8; 16];
        raw[0..8].copy_from_slice(&addr.to_le_bytes());
        raw[8..12].copy_from_slice(&len.to_le_bytes());
        raw[12..14].copy_from_slice(&flags.to_le_bytes());
        mem.write_slice(q.desc_table() + (idx as u64) * 16, &raw)
            .unwrap();
    }

    #[test]
    fn virtio_net_rx_tx_and_no_interrupt_honored() {
        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 256 * 1024]);
        let ch = NetChannel::new();
        let mac = [0x02, 0xdc, 0x72, 0x11, 0x22, 0x33];
        let dev = VirtioNet::new(mac, Arc::clone(&ch));
        assert_eq!(dev.queue_max_sizes(), &[1024, 1024]);
        assert_eq!(MAX_PENDING_FRAMES, 4096);

        let mut cfg = [0u8; 12];
        dev.read_config(0, &mut cfg);
        assert_eq!(&cfg[0..6], &mac);
        assert_eq!(u16::from_le_bytes(cfg[6..8].try_into().unwrap()), 1);
        assert_eq!(u16::from_le_bytes(cfg[10..12].try_into().unwrap()), 1500);

        let mut rxq = make_queue(&mem, RAM_BASE + 0x1000);
        let mut txq = make_queue(&mem, RAM_BASE + 0x5000);

        mem.store_u16_le(txq.avail_ring(), VRING_AVAIL_F_NO_INTERRUPT, Ordering::Release)
            .unwrap();
        let tx_buf = RAM_BASE + 0x10000;
        let mut tx_pkt = vec![0u8; VIRTIO_NET_HDR_LEN];
        tx_pkt.extend_from_slice(b"ethernet-tx-frame");
        mem.write_slice(tx_buf, &tx_pkt).unwrap();
        write_desc(&mem, &txq, 0, tx_buf, tx_pkt.len() as u32, 0);
        mem.store_u16_le(txq.avail_ring() + 4, 0, Ordering::Release)
            .unwrap();
        mem.store_u16_le(txq.avail_ring() + 2, 1, Ordering::Release)
            .unwrap();

        let out = dev.process_queue(1, &mut txq, &mem);
        assert!(!out.raise_irq);
        assert!(!out.needs_reset);
        let mut drained = Vec::new();
        ch.drain_tx_to_net(&mut drained);
        assert_eq!(drained, vec![b"ethernet-tx-frame".to_vec()]);

        let rx_buf = RAM_BASE + 0x12000;
        write_desc(
            &mem,
            &rxq,
            0,
            rx_buf,
            (VIRTIO_NET_HDR_LEN + VIRTIO_NET_MAX_FRAME) as u32,
            VRING_DESC_F_WRITE,
        );
        mem.store_u16_le(rxq.avail_ring() + 4, 0, Ordering::Release)
            .unwrap();
        mem.store_u16_le(rxq.avail_ring() + 2, 1, Ordering::Release)
            .unwrap();

        ch.push_rx_to_guest(b"ethernet-rx-frame".to_vec());
        let out = dev.process_queue(0, &mut rxq, &mem);
        assert!(out.raise_irq);
        assert!(!out.needs_reset);

        let used_len = mem.load_u32_le(rxq.used_ring() + 8, Ordering::Acquire).unwrap();
        assert_eq!(
            used_len as usize,
            VIRTIO_NET_HDR_LEN + b"ethernet-rx-frame".len()
        );
        let mut got = vec![0u8; used_len as usize];
        mem.read_slice(rx_buf, &mut got).unwrap();
        assert_eq!(&got[..VIRTIO_NET_HDR_LEN], &[0u8; VIRTIO_NET_HDR_LEN]);
        assert_eq!(&got[VIRTIO_NET_HDR_LEN..], b"ethernet-rx-frame");
    }

    #[test]
    fn virtio_net_rx_tx_batch_wakes_once_and_advertises_event_idx() {
        use std::sync::atomic::AtomicUsize;

        let ch = NetChannel::new();
        let rx_wakes = Arc::new(AtomicUsize::new(0));
        let tx_wakes = Arc::new(AtomicUsize::new(0));
        let rx_cb = Arc::clone(&rx_wakes);
        let tx_cb = Arc::clone(&tx_wakes);
        ch.set_wake_guest_rx(Arc::new(move || {
            rx_cb.fetch_add(1, Ordering::AcqRel);
        }));
        ch.set_wake_net(Arc::new(move || {
            tx_cb.fetch_add(1, Ordering::AcqRel);
        }));

        let dev = VirtioNet::new([0x02, 0xdc, 0x72, 0x01, 0x02, 0x03], Arc::clone(&ch));
        let feats = dev.features();
        assert_ne!(feats & VIRTIO_RING_F_EVENT_IDX, 0);
        assert_ne!(feats & VIRTIO_RING_F_INDIRECT_DESC, 0);

        let sent = ch.push_rx_batch_to_guest(vec![b"p1".to_vec(), b"p2".to_vec(), b"p3".to_vec()]);
        assert_eq!(sent, 3);
        assert_eq!(rx_wakes.load(Ordering::Acquire), 1);
        assert_eq!(ch.pop_rx_for_guest().as_deref(), Some(b"p1".as_slice()));
        assert_eq!(ch.pop_rx_for_guest().as_deref(), Some(b"p2".as_slice()));
        assert_eq!(ch.pop_rx_for_guest().as_deref(), Some(b"p3".as_slice()));
        assert!(ch.pop_rx_for_guest().is_none());

        assert_eq!(ch.push_rx_batch_to_guest(std::iter::empty()), 0);
        assert_eq!(rx_wakes.load(Ordering::Acquire), 1);

        let tx_sent = ch.push_tx_batch_from_guest(vec![b"t1".to_vec(), b"t2".to_vec()]);
        assert_eq!(tx_sent, 2);
        assert_eq!(tx_wakes.load(Ordering::Acquire), 1);
        let mut drained = Vec::new();
        ch.drain_tx_to_net(&mut drained);
        assert_eq!(drained, vec![b"t1".to_vec(), b"t2".to_vec()]);

        // Evicted frames beyond MAX_PENDING_FRAMES must not inflate the retained count.
        let overflow: Vec<Vec<u8>> = (0..(MAX_PENDING_FRAMES + 5))
            .map(|i| vec![(i & 0xff) as u8])
            .collect();
        let retained = ch.push_rx_batch_to_guest(overflow);
        assert_eq!(retained, MAX_PENDING_FRAMES);
        assert_eq!(rx_wakes.load(Ordering::Acquire), 2);
    }

    #[test]
    fn virtio_net_event_idx_sets_more_pending_when_rx_and_tx_exhaust_budget() {
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 512 * 1024]));
        let ch = NetChannel::new();
        let dev = VirtioNet::new([0x02, 0xdc, 0x72, 0xaa, 0xbb, 0xcc], Arc::clone(&ch));

        // 1. Full-budget TX queue with EVENT_IDX negotiated: a concurrent guest posts entry 16
        // after entries 0..16 are popped and pushed to used (simulated via wake_net callback
        // before process_tx performs its final has_pending_avail check).
        let mut txq = make_queue(&mem, RAM_BASE + 0x1000);
        txq.set_event_idx_allowed(true);
        let tx_qsz = txq.size();
        assert_eq!(tx_qsz, 16);
        for i in 0..tx_qsz {
            let buf = RAM_BASE + 0x20000 + (i as u64) * 64;
            let mut pkt = vec![0u8; VIRTIO_NET_HDR_LEN];
            pkt.extend_from_slice(&[0x55, i as u8]);
            mem.write_slice(buf, &pkt).unwrap();
            write_desc(&mem, &txq, i, buf, pkt.len() as u32, 0);
            mem.store_u16_le(txq.avail_ring() + 4 + (i as u64) * 2, i, Ordering::Release)
                .unwrap();
        }
        mem.store_u16_le(txq.avail_ring() + 2, tx_qsz, Ordering::Release)
            .unwrap();

        let tx_avail_idx_gpa = txq.avail_ring() + 2;
        let mem_for_cb = Arc::clone(&mem);
        let posted_extra = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let posted_flag = Arc::clone(&posted_extra);
        ch.set_wake_net(Arc::new(move || {
            if !posted_flag.swap(true, Ordering::AcqRel) {
                mem_for_cb
                    .store_u16_le(tx_avail_idx_gpa, tx_qsz + 1, Ordering::Release)
                    .unwrap();
            }
        }));

        let tx_out1 = dev.process_queue(1, &mut txq, &mem);
        assert!(!tx_out1.needs_reset);
        assert!(
            tx_out1.more_pending,
            "EVENT_IDX TX queue must report more_pending when descriptors remain past budget"
        );
        let mut drained = Vec::new();
        ch.drain_tx_to_net(&mut drained);
        assert_eq!(drained.len(), tx_qsz as usize);

        let tx_out2 = dev.process_queue(1, &mut txq, &mem);
        assert!(!tx_out2.needs_reset);
        assert!(!tx_out2.more_pending);
        drained.clear();
        ch.drain_tx_to_net(&mut drained);
        assert_eq!(drained.len(), 1);

        // 2. Budget-bounded RX queue with EVENT_IDX negotiated: 6 descriptors posted and 7 frames
        // queued; draining budget=4 must report more_pending=true, and the follow-up pass drains
        // the remaining 2 descriptors and clears more_pending once avail is exhausted.
        let mut rxq = make_queue(&mem, RAM_BASE + 0x5000);
        rxq.set_event_idx_allowed(true);
        for i in 0..6u16 {
            let buf = RAM_BASE + 0x30000 + (i as u64) * 128;
            write_desc(&mem, &rxq, i, buf, 128, VRING_DESC_F_WRITE);
            mem.store_u16_le(rxq.avail_ring() + 4 + (i as u64) * 2, i, Ordering::Release)
                .unwrap();
        }
        mem.store_u16_le(rxq.avail_ring() + 2, 6, Ordering::Release)
            .unwrap();
        let rx_frames: Vec<Vec<u8>> = (0..7).map(|i| vec![0xaa, i as u8]).collect();
        assert_eq!(ch.push_rx_batch_to_guest(rx_frames), 7);

        let rx_out1 = dev.process_rx_with_budget(&mut rxq, &mem, 4);
        assert!(!rx_out1.needs_reset);
        assert!(
            rx_out1.more_pending,
            "EVENT_IDX RX queue must report more_pending when frames and descriptors remain past budget"
        );

        let rx_out2 = dev.process_rx_with_budget(&mut rxq, &mem, 4);
        assert!(!rx_out2.needs_reset);
        assert!(!rx_out2.more_pending);
        assert!(ch.has_rx_for_guest());

        // 3. RX queue with remaining avail descriptors but NO remaining RX frames must NOT set
        // more_pending.
        let mut rxq2 = make_queue(&mem, RAM_BASE + 0x9000);
        rxq2.set_event_idx_allowed(true);
        ch.clear();
        for i in 0..4u16 {
            let buf = RAM_BASE + 0x38000 + (i as u64) * 128;
            write_desc(&mem, &rxq2, i, buf, 128, VRING_DESC_F_WRITE);
            mem.store_u16_le(rxq2.avail_ring() + 4 + (i as u64) * 2, i, Ordering::Release)
                .unwrap();
        }
        mem.store_u16_le(rxq2.avail_ring() + 2, 4, Ordering::Release)
            .unwrap();
        assert_eq!(ch.push_rx_batch_to_guest(vec![vec![0xbb, 1], vec![0xbb, 2]]), 2);
        let rx_out3 = dev.process_rx_with_budget(&mut rxq2, &mem, 2);
        assert!(!rx_out3.needs_reset);
        assert!(!rx_out3.more_pending);
    }

    #[test]
    fn virtio_net_offload_features_tso4_tx_and_mrg_rxbuf_multi_buffer_delivery() {
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 512 * 1024]));
        let ch = NetChannel::new();
        let dev = VirtioNet::new([0x02, 0xdc, 0x72, 0x11, 0x22, 0x33], Arc::clone(&ch));

        let advertised = dev.features();
        let required = VIRTIO_NET_F_CSUM
            | VIRTIO_NET_F_GUEST_CSUM
            | VIRTIO_NET_F_HOST_TSO4
            | VIRTIO_NET_F_GUEST_TSO4
            | VIRTIO_NET_F_MRG_RXBUF;
        assert_eq!(advertised & required, required);
        // IPv6 TSO features must remain unadvertised because the stack is IPv4-only.
        const VIRTIO_NET_F_GUEST_TSO6: u64 = 1 << 8;
        const VIRTIO_NET_F_HOST_TSO6: u64 = 1 << 12;
        assert_eq!(advertised & (VIRTIO_NET_F_GUEST_TSO6 | VIRTIO_NET_F_HOST_TSO6), 0);

        // Build a 32 KiB+ chained TX GSO_TCPV4 + NEEDS_CSUM superframe.
        let mut txq = make_queue(&mem, RAM_BASE + 0x1000);
        let tx_hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 54,
            gso_size: 1460,
            csum_start: 34,
            csum_offset: 16,
            num_buffers: 0,
        };
        let mut hdr_and_l4 = Vec::with_capacity(VIRTIO_NET_HDR_LEN + 54);
        hdr_and_l4.extend_from_slice(&tx_hdr.to_le_bytes());
        hdr_and_l4.extend_from_slice(&[0x42u8; 54]);
        let seg1: Vec<u8> = (0..16384usize).map(|i| (i & 0xff) as u8).collect();
        let seg2: Vec<u8> = (0..16384usize).map(|i| ((i * 7 + 3) & 0xff) as u8).collect();

        let tx_a0 = RAM_BASE + 0x10000;
        let tx_a1 = RAM_BASE + 0x12000;
        let tx_a2 = RAM_BASE + 0x18000;
        mem.write_slice(tx_a0, &hdr_and_l4).unwrap();
        mem.write_slice(tx_a1, &seg1).unwrap();
        mem.write_slice(tx_a2, &seg2).unwrap();

        let write_chained_desc = |q: &VirtQueue, idx: u16, addr: u64, len: u32, flags: u16, next: u16| {
            let gpa = q.desc_table() + (idx as u64) * 16;
            let mut raw = [0u8; 16];
            raw[0..8].copy_from_slice(&addr.to_le_bytes());
            raw[8..12].copy_from_slice(&len.to_le_bytes());
            raw[12..14].copy_from_slice(&flags.to_le_bytes());
            raw[14..16].copy_from_slice(&next.to_le_bytes());
            mem.write_slice(gpa, &raw).unwrap();
        };

        // Unnegotiated NEEDS_CSUM + GSO_TCPV4 packet (within non-TSO MTU) must be dropped cleanly.
        let unneg_gpa = RAM_BASE + 0x0e000;
        let mut unneg_pkt = Vec::with_capacity(VIRTIO_NET_HDR_LEN + 64);
        unneg_pkt.extend_from_slice(&tx_hdr.to_le_bytes());
        unneg_pkt.extend_from_slice(&[0x33u8; 64]);
        mem.write_slice(unneg_gpa, &unneg_pkt).unwrap();
        write_desc(&mem, &txq, 4, unneg_gpa, unneg_pkt.len() as u32, 0);
        mem.store_u16_le(txq.avail_ring() + 4, 4, Ordering::Release)
            .unwrap();
        mem.store_u16_le(txq.avail_ring() + 2, 1, Ordering::Release)
            .unwrap();

        let out_unneg = dev.process_queue(1, &mut txq, &mem);
        assert!(!out_unneg.needs_reset);
        let mut drained = Vec::new();
        ch.drain_tx_packets_to_net(&mut drained);
        assert!(drained.is_empty());

        // Negotiate offload features and submit the 32 KiB+ chained TSO4 superframe.
        let negotiated = VIRTIO_F_VERSION_1 | VIRTIO_RING_F_EVENT_IDX | required;
        dev.set_negotiated_features(negotiated);
        assert_eq!(ch.guest_features(), negotiated);

        write_chained_desc(&txq, 0, tx_a0, hdr_and_l4.len() as u32, 1, 1); // VRING_DESC_F_NEXT
        write_chained_desc(&txq, 1, tx_a1, seg1.len() as u32, 1, 2);
        write_chained_desc(&txq, 2, tx_a2, seg2.len() as u32, 0, 0);
        mem.store_u16_le(txq.avail_ring() + 6, 0, Ordering::Release)
            .unwrap();
        mem.store_u16_le(txq.avail_ring() + 2, 2, Ordering::Release)
            .unwrap();
        let out_neg = dev.process_queue(1, &mut txq, &mem);
        assert!(!out_neg.needs_reset);
        ch.drain_tx_packets_to_net(&mut drained);
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].hdr, tx_hdr);
        assert_eq!(drained[0].data.len(), 54 + 16384 + 16384);
        assert_eq!(&drained[0].data[..54], &[0x42u8; 54]);
        assert_eq!(&drained[0].data[54..54 + 16384], seg1.as_slice());
        assert_eq!(&drained[0].data[54 + 16384..], seg2.as_slice());

        // MRG_RXBUF multi-buffer delivery + clean rewind & avail_event preservation when short.
        let mut rxq = make_queue(&mem, RAM_BASE + 0x5000);
        rxq.set_event_idx_allowed(true);
        let rx_payload: Vec<u8> = (0..10_240usize).map(|i| ((i * 13 + 5) & 0xff) as u8).collect();
        let rx_hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 54,
            gso_size: 1460,
            csum_start: 34,
            csum_offset: 16,
            num_buffers: 0,
        };
        assert_eq!(
            ch.push_rx_packets_to_guest(std::iter::once(NetPacket {
                hdr: rx_hdr,
                data: rx_payload.clone(),
            })),
            1
        );

        // Post only 3 x 2048-byte buffers (6144 B < 10252 B needed).
        for i in 0..3u16 {
            let buf = RAM_BASE + 0x30000 + (i as u64) * 2048;
            write_desc(&mem, &rxq, i, buf, 2048, VRING_DESC_F_WRITE);
            mem.store_u16_le(rxq.avail_ring() + 4 + (i as u64) * 2, i, Ordering::Release)
                .unwrap();
        }
        mem.store_u16_le(rxq.avail_ring() + 2, 3, Ordering::Release)
            .unwrap();

        let short_out = dev.process_queue(0, &mut rxq, &mem);
        assert!(!short_out.needs_reset);
        assert!(!short_out.more_pending);
        assert_eq!(rxq.next_avail(), 0, "short MRG_RXBUF must rewind next_avail");
        assert!(ch.has_rx_for_guest(), "short MRG_RXBUF must requeue packet");
        let avail_event_gpa = rxq.used_ring() + 4 + (rxq.size() as u64) * 8;
        let avail_event = mem.load_u16_le(avail_event_gpa, Ordering::Acquire).unwrap();
        assert_eq!(
            avail_event, 3,
            "avail_event must stay at observed avail idx so guest kicks on next refill"
        );

        // Guest refills 3 more 2048-byte buffers (total 6 x 2048 = 12288 B >= 10252 B).
        for i in 3..6u16 {
            let buf = RAM_BASE + 0x30000 + (i as u64) * 2048;
            write_desc(&mem, &rxq, i, buf, 2048, VRING_DESC_F_WRITE);
            mem.store_u16_le(rxq.avail_ring() + 4 + (i as u64) * 2, i, Ordering::Release)
                .unwrap();
        }
        mem.store_u16_le(rxq.avail_ring() + 2, 6, Ordering::Release)
            .unwrap();

        let full_out = dev.process_queue(0, &mut rxq, &mem);
        assert!(!full_out.needs_reset);
        assert!(full_out.raise_irq);
        assert!(!ch.has_rx_for_guest());
        assert_eq!(rxq.next_avail(), 6);
        let used_idx = mem.load_u16_le(rxq.used_ring() + 2, Ordering::Acquire).unwrap();
        assert_eq!(used_idx, 6);

        let mut reassembled = Vec::new();
        for i in 0..6u16 {
            let elem_gpa = rxq.used_ring() + 4 + (i as u64) * 8;
            let id = mem.load_u32_le(elem_gpa, Ordering::Acquire).unwrap();
            let len = mem.load_u32_le(elem_gpa + 4, Ordering::Acquire).unwrap() as usize;
            assert_eq!(id, u32::from(i));
            let buf_gpa = RAM_BASE + 0x30000 + (i as u64) * 2048;
            let mut chunk = vec![0u8; len];
            mem.read_slice(buf_gpa, &mut chunk).unwrap();
            reassembled.extend_from_slice(&chunk);
        }
        let got_hdr = VirtioNetHdr::from_le_bytes(
            reassembled[..VIRTIO_NET_HDR_LEN].try_into().unwrap(),
        );
        assert_eq!(got_hdr.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
        assert_eq!(got_hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
        assert_eq!(got_hdr.hdr_len, 54);
        assert_eq!(got_hdr.gso_size, 1460);
        assert_eq!(got_hdr.csum_start, 34);
        assert_eq!(got_hdr.csum_offset, 16);
        assert_eq!(got_hdr.num_buffers, 6);
        assert_eq!(&reassembled[VIRTIO_NET_HDR_LEN..], rx_payload.as_slice());
    }

    #[test]
    fn net_channel_enforces_byte_cap_reset_gen_rx_feature_guard_and_tx_restore_drain() {
        // 1. Per-direction byte cap prevents 64 KiB TSO4 frames from exceeding MAX_PENDING_BYTES.
        let ch = NetChannel::new();
        let big = vec![0x7au8; 64 * 1024];
        for _ in 0..300 {
            ch.push_tx_packets_from_guest(std::iter::once(NetPacket::plain(big.clone())));
            ch.push_rx_packets_to_guest(std::iter::once(NetPacket::plain(big.clone())));
        }
        assert!(
            ch.tx_pending_bytes() <= MAX_PENDING_BYTES,
            "tx_pending_bytes {} exceeded cap {}",
            ch.tx_pending_bytes(),
            MAX_PENDING_BYTES
        );
        assert!(
            ch.rx_pending_bytes() <= MAX_PENDING_BYTES,
            "rx_pending_bytes {} exceeded cap {}",
            ch.rx_pending_bytes(),
            MAX_PENDING_BYTES
        );
        ch.clear();
        assert_eq!(ch.tx_pending_bytes(), 0);
        assert_eq!(ch.rx_pending_bytes(), 0);

        // 2. Stale RX batch captured before reset/renegotiation is dropped by reset_gen check.
        ch.set_guest_features(VIRTIO_NET_F_GUEST_CSUM | VIRTIO_NET_F_GUEST_TSO4);
        let (feats, stale_gen) = ch.guest_features_and_gen();
        assert_ne!(feats & VIRTIO_NET_F_GUEST_TSO4, 0);
        ch.clear();
        let stale_pkt = NetPacket {
            hdr: VirtioNetHdr {
                flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
                gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
                hdr_len: 54,
                gso_size: 1460,
                csum_start: 34,
                csum_offset: 16,
                num_buffers: 0,
            },
            data: vec![0x55u8; 64],
        };
        assert_eq!(
            ch.push_rx_packets_for_gen(stale_gen, std::iter::once(stale_pkt.clone())),
            0,
            "stale batch prepared before reset must be dropped"
        );
        assert!(!ch.has_rx_for_guest());

        // 3. Defense-in-depth RX feature guard drops packets carrying unnegotiated offload flags.
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 256 * 1024]));
        let dev = VirtioNet::new([0x02, 0xdc, 0x72, 0x44, 0x55, 0x66], Arc::clone(&ch));
        dev.set_negotiated_features(VIRTIO_F_VERSION_1);
        let mut rxq = make_queue(&mem, RAM_BASE + 0x1000);
        let rx_buf = RAM_BASE + 0x10000;
        write_desc(&mem, &rxq, 0, rx_buf, 2048, VRING_DESC_F_WRITE);
        mem.store_u16_le(rxq.avail_ring() + 4, 0, Ordering::Release)
            .unwrap();
        mem.store_u16_le(rxq.avail_ring() + 2, 1, Ordering::Release)
            .unwrap();
        assert_eq!(ch.push_rx_packets_to_guest(std::iter::once(stale_pkt)), 1);
        let out = dev.process_queue(0, &mut rxq, &mem);
        assert!(!out.needs_reset);
        assert!(!ch.has_rx_for_guest());
        assert_eq!(
            rxq.next_avail(),
            0,
            "dropped offloaded packet must not consume guest RX descriptor"
        );

        // 4. TX restore drain: pending avail descriptors behind EVENT_IDX avail_event are
        //    drained cleanly and avail_event realigns to avail.idx.
        let mut txq = make_queue(&mem, RAM_BASE + 0x5000);
        txq.set_event_idx_allowed(true);
        let tx_buf = RAM_BASE + 0x20000;
        let mut raw_tx = vec![0u8; VIRTIO_NET_HDR_LEN + 60];
        raw_tx[VIRTIO_NET_HDR_LEN..].fill(0xab);
        mem.write_slice(tx_buf, &raw_tx).unwrap();
        write_desc(&mem, &txq, 0, tx_buf, raw_tx.len() as u32, 0);
        mem.store_u16_le(txq.avail_ring() + 4, 0, Ordering::Release)
            .unwrap();
        mem.store_u16_le(txq.avail_ring() + 2, 1, Ordering::Release)
            .unwrap();
        let avail_event_gpa = txq.used_ring() + 4 + (txq.size() as u64) * 8;
        mem.store_u16_le(avail_event_gpa, 0, Ordering::Release)
            .unwrap();
        let tx_out = dev.process_queue(1, &mut txq, &mem);
        assert!(!tx_out.needs_reset);
        assert_eq!(txq.next_avail(), 1);
        assert_eq!(
            mem.load_u16_le(avail_event_gpa, Ordering::Acquire).unwrap(),
            1
        );
        let mut drained = Vec::new();
        ch.drain_tx_packets_to_net(&mut drained);
        assert_eq!(drained.len(), 1);

        // 5. TX backpressure: when NetChannel is already near MAX_PENDING_BYTES, process_tx
        //    rewinds before exceeding remaining byte room and sets more_pending instead of
        //    evicting previously queued guest packets.
        ch.clear();
        let fill_frame = vec![0x33u8; 64 * 1024];
        while ch.tx_remaining_bytes() > 64 * 1024 + VIRTIO_NET_HDR_LEN {
            ch.push_tx_packets_from_guest(std::iter::once(NetPacket::plain(fill_frame.clone())));
        }
        let queued_before = ch.tx_pending_bytes();
        // Post a 1 KiB frame that would exceed the small remaining byte room if pushed twice,
        // or a 64 KiB TSO4 frame that immediately exceeds remaining_bytes.
        dev.set_negotiated_features(
            VIRTIO_F_VERSION_1 | VIRTIO_NET_F_CSUM | VIRTIO_NET_F_HOST_TSO4,
        );
        let big_tx_buf = RAM_BASE + 0x24000;
        let big_hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 54,
            gso_size: 1460,
            csum_start: 34,
            csum_offset: 16,
            num_buffers: 0,
        };
        let mut big_raw = Vec::with_capacity(VIRTIO_NET_HDR_LEN + 65000);
        big_raw.extend_from_slice(&big_hdr.to_le_bytes());
        big_raw.resize(VIRTIO_NET_HDR_LEN + 65000, 0x99);
        mem.write_slice(big_tx_buf, &big_raw).unwrap();
        write_desc(&mem, &txq, 1, big_tx_buf, big_raw.len() as u32, 0);
        mem.store_u16_le(txq.avail_ring() + 6, 1, Ordering::Release)
            .unwrap();
        mem.store_u16_le(txq.avail_ring() + 2, 2, Ordering::Release)
            .unwrap();
        let bp_out = dev.process_queue(1, &mut txq, &mem);
        assert!(!bp_out.needs_reset);
        assert!(
            bp_out.more_pending,
            "saturated TX channel must set more_pending and pause instead of evicting"
        );
        assert_eq!(
            txq.next_avail(),
            1,
            "saturated TX channel must rewind descriptor instead of consuming and dropping"
        );
        assert_eq!(
            ch.tx_pending_bytes(),
            queued_before,
            "saturated TX channel must not evict already-queued packets"
        );
    }
}
