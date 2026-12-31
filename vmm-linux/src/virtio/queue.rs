use std::sync::atomic::{fence, Ordering};

use crate::memory::GuestMemory;

pub const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;
pub const VRING_DESC_F_INDIRECT: u16 = 4;

pub const VRING_AVAIL_F_NO_INTERRUPT: u16 = 1;

const DESC_SIZE: u64 = 16;
const AVAIL_HDR_SIZE: u64 = 4;
const AVAIL_ELEM_SIZE: u64 = 2;
const USED_HDR_SIZE: u64 = 4;
const USED_ELEM_SIZE: u64 = 8;

pub const MAX_CHAIN_BYTES: u64 = 272 * 1024 * 1024;
pub const MAX_INDIRECT_DESCS: u32 = 32_768;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Descriptor {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

impl Descriptor {
    #[inline]
    pub fn is_write(&self) -> bool {
        (self.flags & VRING_DESC_F_WRITE) != 0
    }

    #[inline]
    pub fn has_next(&self) -> bool {
        (self.flags & VRING_DESC_F_NEXT) != 0
    }

    #[inline]
    pub fn is_indirect(&self) -> bool {
        (self.flags & VRING_DESC_F_INDIRECT) != 0
    }
}

const INLINE_DESC_CAP: usize = 8;

/// Small-buffer-optimized descriptor list avoiding heap allocations for chains
/// up to 8 descriptors (covering standard VirtIO-Blk, Net, Rng, Input, and Vsock I/O).
#[derive(Debug, Clone)]
pub enum DescriptorList {
    Inline {
        buf: [Descriptor; INLINE_DESC_CAP],
        len: u8,
    },
    Heap(Vec<Descriptor>),
}

impl DescriptorList {
    #[inline]
    pub fn new() -> Self {
        Self::Inline {
            buf: [Descriptor {
                addr: 0,
                len: 0,
                flags: 0,
                next: 0,
            }; INLINE_DESC_CAP],
            len: 0,
        }
    }

    #[inline]
    pub fn push(&mut self, desc: Descriptor) {
        match self {
            Self::Inline { buf, len } => {
                let idx = *len as usize;
                if idx < INLINE_DESC_CAP {
                    buf[idx] = desc;
                    *len += 1;
                } else {
                    let mut v = Vec::with_capacity(INLINE_DESC_CAP * 2);
                    v.extend_from_slice(&buf[..]);
                    v.push(desc);
                    *self = Self::Heap(v);
                }
            }
            Self::Heap(v) => v.push(desc),
        }
    }

    #[inline]
    pub fn as_slice(&self) -> &[Descriptor] {
        match self {
            Self::Inline { buf, len } => &buf[..(*len as usize)],
            Self::Heap(v) => v.as_slice(),
        }
    }
}

impl Default for DescriptorList {
    fn default() -> Self {
        Self::new()
    }
}

impl std::ops::Deref for DescriptorList {
    type Target = [Descriptor];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl AsRef<[Descriptor]> for DescriptorList {
    #[inline]
    fn as_ref(&self) -> &[Descriptor] {
        self.as_slice()
    }
}

impl<'a> IntoIterator for &'a DescriptorList {
    type Item = &'a Descriptor;
    type IntoIter = std::slice::Iter<'a, Descriptor>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.as_slice().iter()
    }
}

impl PartialEq for DescriptorList {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl From<Vec<Descriptor>> for DescriptorList {
    fn from(v: Vec<Descriptor>) -> Self {
        if v.len() <= INLINE_DESC_CAP {
            let mut list = Self::new();
            for d in v {
                list.push(d);
            }
            list
        } else {
            Self::Heap(v)
        }
    }
}

impl Eq for DescriptorList {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DescriptorChain {
    pub head_index: u16,
    pub descriptors: DescriptorList,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueueError {
    NotReady,
    InvalidAvailIdx,
    InvalidHead(u16),
    CycleDetected,
    ChainTooLong,
    InvalidIndirect,
    OutOfBounds(u64, u32),
    TotalBytesExceeded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtQueueSnapshot {
    pub size: u16,
    pub enabled: bool,
    pub desc_table: u64,
    pub avail_ring: u64,
    pub used_ring: u64,
    pub next_avail: u16,
    pub next_used: u16,
}

pub struct VirtQueue {
    max_size: u16,
    size: u16,
    enabled: bool,
    indirect_desc_allowed: bool,
    event_idx_allowed: bool,
    desc_table: u64,
    avail_ring: u64,
    used_ring: u64,
    next_avail: u16,
    next_used: u16,
}

impl VirtQueue {
    pub fn snapshot(&self) -> VirtQueueSnapshot {
        VirtQueueSnapshot {
            size: self.size,
            enabled: self.enabled,
            desc_table: self.desc_table,
            avail_ring: self.avail_ring,
            used_ring: self.used_ring,
            next_avail: self.next_avail,
            next_used: self.next_used,
        }
    }

    pub fn restore(&mut self, snap: &VirtQueueSnapshot, mem: &GuestMemory) -> Result<(), String> {
        if snap.size == 0 || !snap.size.is_power_of_two() || snap.size > self.max_size {
            return Err(format!(
                "invalid virtqueue size {} (max {})",
                snap.size, self.max_size
            ));
        }
        if snap.enabled {
            if snap.desc_table == 0 || snap.avail_ring == 0 || snap.used_ring == 0 {
                return Err("enabled virtqueue has zero ring GPA".to_string());
            }
            if (snap.desc_table & 0xf) != 0
                || (snap.avail_ring & 0x1) != 0
                || (snap.used_ring & 0x3) != 0
            {
                return Err("enabled virtqueue has misaligned ring GPA".to_string());
            }
            let qsz = snap.size as usize;
            let event_tail = if self.event_idx_allowed { 2usize } else { 0usize };
            let desc_bytes = (DESC_SIZE as usize) * qsz;
            let avail_bytes = (AVAIL_HDR_SIZE as usize) + (AVAIL_ELEM_SIZE as usize) * qsz + event_tail;
            let used_bytes = (USED_HDR_SIZE as usize) + (USED_ELEM_SIZE as usize) * qsz + event_tail;
            if mem.validate_range(snap.desc_table, desc_bytes).is_err()
                || mem.validate_range(snap.avail_ring, avail_bytes).is_err()
                || mem.validate_range(snap.used_ring, used_bytes).is_err()
            {
                return Err("enabled virtqueue ring GPA out of guest RAM bounds".to_string());
            }
        }
        self.size = snap.size;
        self.enabled = snap.enabled;
        self.desc_table = snap.desc_table;
        self.avail_ring = snap.avail_ring;
        self.used_ring = snap.used_ring;
        self.next_avail = snap.next_avail;
        self.next_used = snap.next_used;
        if self.enabled && self.event_idx_allowed {
            self.write_avail_event(mem, self.next_avail);
        }
        Ok(())
    }
    pub fn new(max_size: u16) -> Self {
        Self {
            max_size,
            size: max_size,
            enabled: false,
            indirect_desc_allowed: false,
            event_idx_allowed: false,
            desc_table: 0,
            avail_ring: 0,
            used_ring: 0,
            next_avail: 0,
            next_used: 0,
        }
    }

    pub fn set_indirect_desc_allowed(&mut self, allowed: bool) {
        self.indirect_desc_allowed = allowed;
    }

    pub fn set_event_idx_allowed(&mut self, allowed: bool) {
        self.event_idx_allowed = allowed;
    }

    /// Read-only check that the extra 2-byte `used_event`/`avail_event` ring tails fit in
    /// guest memory when `EVENT_IDX` is negotiated on an already-enabled queue.
    pub fn can_enable_event_idx(&self, mem: &GuestMemory) -> bool {
        if !self.enabled {
            return true;
        }
        let qsz = self.size as usize;
        let avail_bytes = (AVAIL_HDR_SIZE as usize) + (AVAIL_ELEM_SIZE as usize) * qsz + 2;
        let used_bytes = (USED_HDR_SIZE as usize) + (USED_ELEM_SIZE as usize) * qsz + 2;
        mem.validate_range(self.avail_ring, avail_bytes).is_ok()
            && mem.validate_range(self.used_ring, used_bytes).is_ok()
    }

    /// Commits `EVENT_IDX` after every queue passed `can_enable_event_idx` and initializes
    /// `avail_event` for already-enabled queues.
    pub fn commit_event_idx(&mut self, mem: &GuestMemory) {
        self.event_idx_allowed = true;
        if self.enabled {
            self.write_avail_event(mem, self.next_avail);
        }
    }

    #[cfg(test)]
    pub fn indirect_desc_allowed(&self) -> bool {
        self.indirect_desc_allowed
    }

    pub fn reset(&mut self) {
        self.size = self.max_size;
        self.enabled = false;
        self.indirect_desc_allowed = false;
        self.event_idx_allowed = false;
        self.desc_table = 0;
        self.avail_ring = 0;
        self.used_ring = 0;
        self.next_avail = 0;
        self.next_used = 0;
    }

    pub fn size(&self) -> u16 {
        self.size
    }

    pub fn set_size(&mut self, size: u16) {
        if self.enabled {
            return;
        }
        if size > 0 && size <= self.max_size && size.is_power_of_two() {
            self.size = size;
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn desc_table(&self) -> u64 {
        self.desc_table
    }

    pub fn avail_ring(&self) -> u64 {
        self.avail_ring
    }

    pub fn used_ring(&self) -> u64 {
        self.used_ring
    }

    pub fn next_avail(&self) -> u16 {
        self.next_avail
    }

    #[cfg(any(target_os = "linux", test))]
    pub fn next_used(&self) -> u16 {
        self.next_used
    }

    #[cfg(any(target_os = "linux", test))]
    pub fn set_indices(&mut self, next_avail: u16, next_used: u16) {
        self.next_avail = next_avail;
        self.next_used = next_used;
    }

    pub fn set_desc_table(&mut self, addr: u64) {
        if self.enabled {
            return;
        }
        self.desc_table = addr;
    }

    pub fn set_desc_table_low(&mut self, lo: u32) {
        if self.enabled {
            return;
        }
        self.desc_table = (self.desc_table & 0xffff_ffff_0000_0000) | (lo as u64);
    }

    pub fn set_desc_table_high(&mut self, hi: u32) {
        if self.enabled {
            return;
        }
        self.desc_table = (self.desc_table & 0x0000_0000_ffff_ffff) | ((hi as u64) << 32);
    }

    pub fn set_avail_ring(&mut self, addr: u64) {
        if self.enabled {
            return;
        }
        self.avail_ring = addr;
    }

    pub fn set_avail_ring_low(&mut self, lo: u32) {
        if self.enabled {
            return;
        }
        self.avail_ring = (self.avail_ring & 0xffff_ffff_0000_0000) | (lo as u64);
    }

    pub fn set_avail_ring_high(&mut self, hi: u32) {
        if self.enabled {
            return;
        }
        self.avail_ring = (self.avail_ring & 0x0000_0000_ffff_ffff) | ((hi as u64) << 32);
    }

    pub fn set_used_ring(&mut self, addr: u64) {
        if self.enabled {
            return;
        }
        self.used_ring = addr;
    }

    pub fn set_used_ring_low(&mut self, lo: u32) {
        if self.enabled {
            return;
        }
        self.used_ring = (self.used_ring & 0xffff_ffff_0000_0000) | (lo as u64);
    }

    pub fn set_used_ring_high(&mut self, hi: u32) {
        if self.enabled {
            return;
        }
        self.used_ring = (self.used_ring & 0x0000_0000_ffff_ffff) | ((hi as u64) << 32);
    }

    pub fn enable(&mut self, mem: &GuestMemory) -> bool {
        if self.enabled {
            return true;
        }
        if self.size == 0 || !self.size.is_power_of_two() || self.size > self.max_size {
            return false;
        }
        if self.desc_table == 0 || self.avail_ring == 0 || self.used_ring == 0 {
            return false;
        }
        if (self.desc_table & 0xf) != 0 || (self.avail_ring & 0x1) != 0 || (self.used_ring & 0x3) != 0
        {
            return false;
        }
        let qsz = self.size as usize;
        let event_tail = if self.event_idx_allowed { 2usize } else { 0usize };
        let desc_bytes = (DESC_SIZE as usize) * qsz;
        let avail_bytes = (AVAIL_HDR_SIZE as usize) + (AVAIL_ELEM_SIZE as usize) * qsz + event_tail;
        let used_bytes = (USED_HDR_SIZE as usize) + (USED_ELEM_SIZE as usize) * qsz + event_tail;

        if mem.validate_range(self.desc_table, desc_bytes).is_err()
            || mem.validate_range(self.avail_ring, avail_bytes).is_err()
            || mem.validate_range(self.used_ring, used_bytes).is_err()
        {
            return false;
        }
        self.enabled = true;
        if self.event_idx_allowed {
            self.write_avail_event(mem, self.next_avail);
        }
        true
    }

    #[inline]
    fn avail_event_gpa(&self) -> Option<u64> {
        self.used_ring
            .checked_add(USED_HDR_SIZE)?
            .checked_add((self.size as u64).checked_mul(USED_ELEM_SIZE)?)
    }

    #[inline]
    fn used_event_gpa(&self) -> Option<u64> {
        self.avail_ring
            .checked_add(AVAIL_HDR_SIZE)?
            .checked_add((self.size as u64).checked_mul(AVAIL_ELEM_SIZE)?)
    }

    #[inline]
    fn write_avail_event(&self, mem: &GuestMemory, idx: u16) {
        if let Some(gpa) = self.avail_event_gpa() {
            let _ = mem.store_u16_le(gpa, idx, Ordering::Release);
        }
    }

    /// Publishes `avail_event = next_avail` once at the end of a batched pop loop
    /// when `VIRTIO_RING_F_EVENT_IDX` is active.
    #[inline]
    pub fn publish_avail_event(&self, mem: &GuestMemory) {
        if self.enabled && self.event_idx_allowed {
            self.write_avail_event(mem, self.next_avail);
        }
    }

    /// Rewinds `next_avail` to a previously saved index (used by `MRG_RXBUF` when a
    /// multi-buffer receive packet needs more descriptors than are currently posted).
    #[inline]
    pub fn rewind_avail(&mut self, saved_next_avail: u16) {
        self.next_avail = saved_next_avail;
    }

    fn read_desc(mem: &GuestMemory, table_gpa: u64, index: u16) -> Result<Descriptor, QueueError> {
        let gpa = table_gpa
            .checked_add((index as u64) * DESC_SIZE)
            .ok_or(QueueError::OutOfBounds(table_gpa, DESC_SIZE as u32))?;
        let mut raw = [0u8; 16];
        mem.read_slice(gpa, &mut raw)
            .map_err(|_| QueueError::OutOfBounds(gpa, 16))?;
        Ok(Descriptor {
            addr: u64::from_le_bytes(raw[0..8].try_into().unwrap()),
            len: u32::from_le_bytes(raw[8..12].try_into().unwrap()),
            flags: u16::from_le_bytes(raw[12..14].try_into().unwrap()),
            next: u16::from_le_bytes(raw[14..16].try_into().unwrap()),
        })
    }

    pub fn has_pending_avail(&self, mem: &GuestMemory) -> bool {
        if !self.enabled {
            return false;
        }
        if self.event_idx_allowed {
            // Ensure prior `avail_event` store is globally visible before loading `avail.idx`.
            fence(Ordering::SeqCst);
        }
        let Some(avail_idx_gpa) = self.avail_ring.checked_add(2) else {
            return false;
        };
        mem.load_u16_le(avail_idx_gpa, Ordering::Acquire)
            .is_ok_and(|avail_idx| avail_idx != self.next_avail)
    }

    pub fn pop_avail(&mut self, mem: &GuestMemory) -> Result<Option<DescriptorChain>, QueueError> {
        self.pop_avail_with_max_bytes(mem, MAX_CHAIN_BYTES)
    }

    pub fn pop_avail_with_max_bytes(
        &mut self,
        mem: &GuestMemory,
        max_chain_bytes: u64,
    ) -> Result<Option<DescriptorChain>, QueueError> {
        self.pop_avail_inner(mem, max_chain_bytes, true)
    }

    /// Pops the next available descriptor chain without eagerly storing `avail_event` on
    /// every descriptor, allowing callers draining a batch to publish `avail_event` once via
    /// [`Self::publish_avail_event`] and suppress redundant mid-burst guest kicks.
    pub fn pop_avail_deferred_event(
        &mut self,
        mem: &GuestMemory,
        max_chain_bytes: u64,
    ) -> Result<Option<DescriptorChain>, QueueError> {
        self.pop_avail_inner(mem, max_chain_bytes, false)
    }

    fn pop_avail_inner(
        &mut self,
        mem: &GuestMemory,
        max_chain_bytes: u64,
        eager_avail_event: bool,
    ) -> Result<Option<DescriptorChain>, QueueError> {
        let byte_limit = max_chain_bytes.min(MAX_CHAIN_BYTES);
        if !self.enabled {
            return Err(QueueError::NotReady);
        }
        let avail_idx_gpa = self
            .avail_ring
            .checked_add(2)
            .ok_or(QueueError::OutOfBounds(self.avail_ring, 2))?;
        let mut avail_idx = mem
            .load_u16_le(avail_idx_gpa, Ordering::Acquire)
            .map_err(|_| QueueError::OutOfBounds(avail_idx_gpa, 2))?;
        let mut pending = avail_idx.wrapping_sub(self.next_avail);
        if pending == 0 {
            if self.event_idx_allowed {
                self.write_avail_event(mem, self.next_avail);
                fence(Ordering::SeqCst);
                avail_idx = mem
                    .load_u16_le(avail_idx_gpa, Ordering::Acquire)
                    .map_err(|_| QueueError::OutOfBounds(avail_idx_gpa, 2))?;
                pending = avail_idx.wrapping_sub(self.next_avail);
                if pending == 0 {
                    return Ok(None);
                }
            } else {
                return Ok(None);
            }
        }
        if pending > self.size {
            return Err(QueueError::InvalidAvailIdx);
        }

        let ring_slot = (self.next_avail % self.size) as u64;
        let head_gpa = self
            .avail_ring
            .checked_add(AVAIL_HDR_SIZE)
            .and_then(|v| v.checked_add(ring_slot * AVAIL_ELEM_SIZE))
            .ok_or(QueueError::OutOfBounds(self.avail_ring, 2))?;
        let head = mem
            .load_u16_le(head_gpa, Ordering::Acquire)
            .map_err(|_| QueueError::OutOfBounds(head_gpa, 2))?;
        self.next_avail = self.next_avail.wrapping_add(1);
        if eager_avail_event && self.event_idx_allowed {
            self.write_avail_event(mem, self.next_avail);
        }

        if head >= self.size {
            return Err(QueueError::InvalidHead(head));
        }

        let mut descriptors = DescriptorList::new();
        let mut total_bytes: u64 = 0;
        let mut idx = head;
        let mut steps: u16 = 0;

        loop {
            if steps >= self.size {
                return Err(QueueError::CycleDetected);
            }
            if idx >= self.size {
                return Err(QueueError::InvalidHead(idx));
            }
            let desc = Self::read_desc(mem, self.desc_table, idx)?;
            steps += 1;

            if desc.is_indirect() {
                // VirtIO 1.2 Section 2.7.5.3.2: ignore VRING_DESC_F_WRITE on the indirect
                // descriptor itself, and permit chaining a direct descriptor into an indirect
                // table while still forbidding VRING_DESC_F_NEXT on the indirect descriptor.
                if !self.indirect_desc_allowed
                    || desc.has_next()
                    || desc.len == 0
                    || (desc.len % 16) != 0
                {
                    return Err(QueueError::InvalidIndirect);
                }
                let ind_count = desc.len / 16;
                if ind_count > MAX_INDIRECT_DESCS {
                    return Err(QueueError::ChainTooLong);
                }
                if mem.validate_range(desc.addr, desc.len as usize).is_err() {
                    return Err(QueueError::OutOfBounds(desc.addr, desc.len));
                }
                let mut ind_idx: u16 = 0;
                let mut ind_steps: u32 = 0;
                loop {
                    if ind_steps >= ind_count {
                        return Err(QueueError::CycleDetected);
                    }
                    if (ind_idx as u32) >= ind_count {
                        return Err(QueueError::InvalidIndirect);
                    }
                    let idesc = Self::read_desc(mem, desc.addr, ind_idx)?;
                    if idesc.is_indirect() {
                        return Err(QueueError::InvalidIndirect);
                    }
                    if mem.validate_range(idesc.addr, idesc.len as usize).is_err() {
                        return Err(QueueError::OutOfBounds(idesc.addr, idesc.len));
                    }
                    total_bytes = total_bytes
                        .checked_add(idesc.len as u64)
                        .ok_or(QueueError::TotalBytesExceeded)?;
                    if total_bytes > byte_limit {
                        return Err(QueueError::TotalBytesExceeded);
                    }
                    descriptors.push(idesc);
                    ind_steps += 1;
                    if !idesc.has_next() {
                        break;
                    }
                    ind_idx = idesc.next;
                }
                break;
            }

            if mem.validate_range(desc.addr, desc.len as usize).is_err() {
                return Err(QueueError::OutOfBounds(desc.addr, desc.len));
            }
            total_bytes = total_bytes
                .checked_add(desc.len as u64)
                .ok_or(QueueError::TotalBytesExceeded)?;
            if total_bytes > byte_limit {
                return Err(QueueError::TotalBytesExceeded);
            }
            descriptors.push(desc);

            if !desc.has_next() {
                break;
            }
            idx = desc.next;
        }

        Ok(Some(DescriptorChain {
            head_index: head,
            descriptors,
        }))
    }

    pub fn push_used(&mut self, mem: &GuestMemory, head_index: u16, written_len: u32) -> bool {
        self.push_used_batch(mem, &[(head_index, written_len)])
    }

    /// Publishes multiple used descriptors atomically: writes all `used.ring` entries
    /// first, advances and release-stores `used.idx` once, and evaluates the interrupt
    /// suppression rule across the entire advance (required by VirtIO 1.2 section
    /// 5.1.6.4.1 for `VIRTIO_NET_F_MRG_RXBUF`).
    pub fn push_used_batch(&mut self, mem: &GuestMemory, entries: &[(u16, u32)]) -> bool {
        if !self.enabled || entries.is_empty() {
            return false;
        }
        let Some(used_idx_gpa) = self.used_ring.checked_add(2) else {
            return false;
        };
        let old_used = self.next_used;
        let mut cur = old_used;
        for &(head_index, written_len) in entries {
            let slot = (cur % self.size) as u64;
            let Some(elem_gpa) = self
                .used_ring
                .checked_add(USED_HDR_SIZE)
                .and_then(|v| v.checked_add(slot * USED_ELEM_SIZE))
            else {
                return false;
            };
            let Some(len_gpa) = elem_gpa.checked_add(4) else {
                return false;
            };
            let _ = mem.store_u32_le(elem_gpa, head_index as u32, Ordering::Relaxed);
            let _ = mem.store_u32_le(len_gpa, written_len, Ordering::Relaxed);
            cur = cur.wrapping_add(1);
        }
        self.next_used = cur;
        let _ = mem.store_u16_le(used_idx_gpa, self.next_used, Ordering::Release);
        fence(Ordering::SeqCst);
        if self.event_idx_allowed {
            let Some(used_event_gpa) = self.used_event_gpa() else {
                return true;
            };
            let used_event = mem
                .load_u16_le(used_event_gpa, Ordering::Acquire)
                .unwrap_or(old_used);
            return self.next_used.wrapping_sub(used_event).wrapping_sub(1)
                < self.next_used.wrapping_sub(old_used);
        }
        let avail_flags = mem
            .load_u16_le(self.avail_ring, Ordering::Acquire)
            .unwrap_or(0);
        (avail_flags & VRING_AVAIL_F_NO_INTERRUPT) == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::RAM_BASE;

    fn write_desc(
        mem: &GuestMemory,
        table: u64,
        idx: u16,
        addr: u64,
        len: u32,
        flags: u16,
        next: u16,
    ) {
        let mut raw = [0u8; 16];
        raw[0..8].copy_from_slice(&addr.to_le_bytes());
        raw[8..12].copy_from_slice(&len.to_le_bytes());
        raw[12..14].copy_from_slice(&flags.to_le_bytes());
        raw[14..16].copy_from_slice(&next.to_le_bytes());
        mem.write_slice(table + (idx as u64) * 16, &raw).unwrap();
    }

    fn setup_queue(mem: &GuestMemory, size: u16) -> (VirtQueue, u64, u64, u64) {
        let desc = RAM_BASE + 0x1000;
        let avail = RAM_BASE + 0x2000;
        let used = RAM_BASE + 0x3000;
        let mut q = VirtQueue::new(128);
        q.set_size(size);
        q.set_desc_table(desc);
        q.set_avail_ring(avail);
        q.set_used_ring(used);
        assert!(q.enable(mem));
        (q, desc, avail, used)
    }

    #[test]
    fn rejects_cycle_in_descriptor_chain() {
        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]);
        let (mut q, desc, avail, _) = setup_queue(&mem, 8);
        write_desc(&mem, desc, 0, RAM_BASE + 0x4000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(&mem, desc, 1, RAM_BASE + 0x4010, 16, VRING_DESC_F_NEXT, 0);
        mem.store_u16_le(avail + 4, 0, Ordering::Release).unwrap();
        mem.store_u16_le(avail + 2, 1, Ordering::Release).unwrap();

        assert_eq!(q.pop_avail(&mem), Err(QueueError::CycleDetected));
    }

    #[test]
    fn rejects_out_of_bounds_descriptor_gpa() {
        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]);
        let (mut q, desc, avail, _) = setup_queue(&mem, 8);
        write_desc(&mem, desc, 0, RAM_BASE + 0x10000, 16, 0, 0);
        mem.store_u16_le(avail + 4, 0, Ordering::Release).unwrap();
        mem.store_u16_le(avail + 2, 1, Ordering::Release).unwrap();

        assert_eq!(
            q.pop_avail(&mem),
            Err(QueueError::OutOfBounds(RAM_BASE + 0x10000, 16))
        );
    }

    #[test]
    fn rejects_out_of_range_head_and_honors_no_interrupt_flag() {
        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]);
        let (mut q, desc, avail, used) = setup_queue(&mem, 8);

        mem.store_u16_le(avail + 4, 99, Ordering::Release).unwrap();
        mem.store_u16_le(avail + 2, 1, Ordering::Release).unwrap();
        assert_eq!(q.pop_avail(&mem), Err(QueueError::InvalidHead(99)));

        write_desc(&mem, desc, 2, RAM_BASE + 0x4000, 32, VRING_DESC_F_WRITE, 0);
        mem.store_u16_le(avail, VRING_AVAIL_F_NO_INTERRUPT, Ordering::Release)
            .unwrap();
        mem.store_u16_le(avail + 6, 2, Ordering::Release).unwrap();
        mem.store_u16_le(avail + 2, 2, Ordering::Release).unwrap();

        let chain = q.pop_avail(&mem).unwrap().unwrap();
        assert_eq!(chain.head_index, 2);
        assert_eq!(chain.descriptors.len(), 1);
        let should_irq = q.push_used(&mem, 2, 32);
        assert!(!should_irq);
        assert_eq!(mem.load_u16_le(used + 2, Ordering::Acquire).unwrap(), 1);
    }

    #[test]
    fn rejects_non_power_of_two_oob_and_post_enable_mutation() {
        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]);
        let mut q = VirtQueue::new(128);
        q.set_size(12);
        assert_eq!(q.size(), 128);
        q.set_desc_table(RAM_BASE + 0x1000);
        q.set_avail_ring(RAM_BASE + 0x2000);
        q.set_used_ring(RAM_BASE + 0x20000);
        assert!(!q.enable(&mem));

        q.set_size(8);
        q.set_used_ring(RAM_BASE + 0x3000);
        assert!(q.enable(&mem));
        q.set_size(64);
        q.set_desc_table(u64::MAX - 4);
        q.set_avail_ring(u64::MAX - 2);
        q.set_used_ring(u64::MAX - 4);
        assert_eq!(q.size(), 8);
        assert_eq!(q.desc_table(), RAM_BASE + 0x1000);
        assert_eq!(q.avail_ring(), RAM_BASE + 0x2000);
        assert_eq!(q.used_ring(), RAM_BASE + 0x3000);
    }

    #[test]
    fn rejects_avail_idx_overflow_beyond_queue_size() {
        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]);
        let (mut q, _, avail, _) = setup_queue(&mem, 8);
        mem.store_u16_le(avail + 2, 9, Ordering::Release).unwrap();
        assert_eq!(q.pop_avail(&mem), Err(QueueError::InvalidAvailIdx));
    }

    #[test]
    fn indirect_descriptor_table_works_and_rejects_invalid() {
        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]);
        let (mut q, desc, avail, _) = setup_queue(&mem, 8);
        let ind_table = RAM_BASE + 0x5000;

        write_desc(&mem, ind_table, 0, RAM_BASE + 0x6000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(&mem, ind_table, 1, RAM_BASE + 0x6010, 1, VRING_DESC_F_WRITE, 0);
        write_desc(&mem, desc, 0, ind_table, 32, VRING_DESC_F_INDIRECT, 0);
        mem.store_u16_le(avail + 4, 0, Ordering::Release).unwrap();
        mem.store_u16_le(avail + 2, 1, Ordering::Release).unwrap();

        // Rejected when VIRTIO_RING_F_INDIRECT_DESC has not been negotiated.
        assert_eq!(q.pop_avail(&mem), Err(QueueError::InvalidIndirect));

        // Permitted once VIRTIO_RING_F_INDIRECT_DESC is negotiated.
        q.set_indirect_desc_allowed(true);
        q.set_indices(0, 0);
        let chain = q.pop_avail(&mem).unwrap().unwrap();
        assert_eq!(chain.descriptors.len(), 2);

        write_desc(&mem, ind_table, 0, RAM_BASE + 0x6000, 16, VRING_DESC_F_NEXT, 0);
        mem.store_u16_le(avail + 6, 0, Ordering::Release).unwrap();
        mem.store_u16_le(avail + 2, 2, Ordering::Release).unwrap();
        assert_eq!(q.pop_avail(&mem), Err(QueueError::CycleDetected));

        // VirtIO 1.2 Section 2.7.5.3.2: device MUST ignore VRING_DESC_F_WRITE on indirect desc.
        write_desc(&mem, ind_table, 0, RAM_BASE + 0x6000, 16, VRING_DESC_F_NEXT, 1);
        write_desc(&mem, ind_table, 1, RAM_BASE + 0x6010, 1, VRING_DESC_F_WRITE, 0);
        write_desc(
            &mem,
            desc,
            1,
            ind_table,
            32,
            VRING_DESC_F_INDIRECT | VRING_DESC_F_WRITE,
            0,
        );
        mem.store_u16_le(avail + 8, 1, Ordering::Release).unwrap();
        mem.store_u16_le(avail + 2, 3, Ordering::Release).unwrap();
        let chain_wr = q.pop_avail(&mem).unwrap().unwrap();
        assert_eq!(chain_wr.descriptors.len(), 2);

        // Direct descriptor chaining into an indirect table is valid per VirtIO 1.2.
        write_desc(&mem, desc, 2, RAM_BASE + 0x6000, 16, VRING_DESC_F_NEXT, 3);
        write_desc(&mem, desc, 3, ind_table, 32, VRING_DESC_F_INDIRECT, 0);
        mem.store_u16_le(avail + 10, 2, Ordering::Release).unwrap();
        mem.store_u16_le(avail + 2, 4, Ordering::Release).unwrap();
        let chain_chained = q.pop_avail(&mem).unwrap().unwrap();
        assert_eq!(chain_chained.descriptors.len(), 3);

        // VRING_DESC_F_INDIRECT | VRING_DESC_F_NEXT remains strictly invalid.
        write_desc(
            &mem,
            desc,
            4,
            ind_table,
            32,
            VRING_DESC_F_INDIRECT | VRING_DESC_F_NEXT,
            5,
        );
        mem.store_u16_le(avail + 12, 4, Ordering::Release).unwrap();
        mem.store_u16_le(avail + 2, 5, Ordering::Release).unwrap();
        assert_eq!(q.pop_avail(&mem), Err(QueueError::InvalidIndirect));
    }

    #[test]
    fn indirect_table_exceeding_queue_size_succeeds_and_caps_at_max() {
        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 1024 * 1024]);
        let (mut q, desc, avail, _) = setup_queue(&mem, 8);
        assert!(!q.indirect_desc_allowed());
        let ind_table = RAM_BASE + 0x10000;
        let data_base = RAM_BASE + 0x20000;
        let count: u16 = 200;
        for i in 0..count {
            let flags = if i + 1 < count { VRING_DESC_F_NEXT } else { VRING_DESC_F_WRITE };
            let next = if i + 1 < count { i + 1 } else { 0 };
            write_desc(
                &mem,
                ind_table,
                i,
                data_base + (i as u64) * 64,
                64,
                flags,
                next,
            );
        }
        write_desc(
            &mem,
            desc,
            0,
            ind_table,
            (count as u32) * 16,
            VRING_DESC_F_INDIRECT,
            0,
        );
        mem.store_u16_le(avail + 4, 0, Ordering::Release).unwrap();
        mem.store_u16_le(avail + 2, 1, Ordering::Release).unwrap();

        // Rejected when VIRTIO_RING_F_INDIRECT_DESC has not been negotiated.
        assert_eq!(q.pop_avail(&mem), Err(QueueError::InvalidIndirect));

        // Permitted once VIRTIO_RING_F_INDIRECT_DESC is negotiated.
        q.set_indirect_desc_allowed(true);
        q.set_indices(0, 0);
        let chain = q.pop_avail(&mem).unwrap().unwrap();
        assert_eq!(chain.descriptors.len(), count as usize);

        write_desc(
            &mem,
            desc,
            1,
            ind_table,
            (MAX_INDIRECT_DESCS + 1) * 16,
            VRING_DESC_F_INDIRECT,
            0,
        );
        mem.store_u16_le(avail + 6, 1, Ordering::Release).unwrap();
        mem.store_u16_le(avail + 2, 2, Ordering::Release).unwrap();
        assert_eq!(q.pop_avail(&mem), Err(QueueError::ChainTooLong));
    }

    #[test]
    fn event_idx_updates_avail_event_and_filters_used_event_irqs() {
        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]);
        let desc = RAM_BASE + 0x1000;
        let avail = RAM_BASE + 0x2000;
        let used = RAM_BASE + 0x3000;
        let size: u16 = 8;

        let mut q = VirtQueue::new(64);
        q.set_size(size);
        q.set_desc_table(desc);
        q.set_avail_ring(avail);
        q.set_used_ring(used);
        q.set_event_idx_allowed(true);
        assert!(q.enable(&mem));

        // Initial avail_event starts at 0.
        let avail_event_gpa = used + 4 + (size as u64) * 8;
        let used_event_gpa = avail + 4 + (size as u64) * 2;
        assert_eq!(mem.load_u16_le(avail_event_gpa, Ordering::Acquire).unwrap(), 0);

        write_desc(&mem, desc, 0, RAM_BASE + 0x4000, 16, VRING_DESC_F_WRITE, 0);
        mem.store_u16_le(avail + 4, 0, Ordering::Release).unwrap();
        mem.store_u16_le(avail + 2, 1, Ordering::Release).unwrap();
        let chain = q.pop_avail(&mem).unwrap().unwrap();
        assert_eq!(chain.head_index, 0);
        // After popping 1 chain, avail_event advances to 1 so guest notifies on next entry.
        assert_eq!(mem.load_u16_le(avail_event_gpa, Ordering::Acquire).unwrap(), 1);

        // used_event = 0 matches transition 0 -> 1 -> raises IRQ.
        mem.store_u16_le(used_event_gpa, 0, Ordering::Release).unwrap();
        assert!(q.push_used(&mem, 0, 16));

        // used_event = 5 suppresses IRQ on transition 1 -> 2.
        mem.store_u16_le(used_event_gpa, 5, Ordering::Release).unwrap();
        assert!(!q.push_used(&mem, 0, 16));

        // Atomic batch publish writes all used.ring slots before a single used.idx store
        // and evaluates EVENT_IDX across the entire advance (next_used starts at 2 here).
        mem.store_u16_le(used_event_gpa, 4, Ordering::Release).unwrap();
        assert!(q.push_used_batch(&mem, &[(1, 100), (2, 200), (3, 300)]));
        assert_eq!(mem.load_u16_le(used + 2, Ordering::Acquire).unwrap(), 5);
        for (slot_idx, (exp_id, exp_len)) in [(2u64, (1u32, 100u32)), (3, (2, 200)), (4, (3, 300))]
        {
            let elem = used + 4 + slot_idx * 8;
            assert_eq!(mem.load_u32_le(elem, Ordering::Acquire).unwrap(), exp_id);
            assert_eq!(mem.load_u32_le(elem + 4, Ordering::Acquire).unwrap(), exp_len);
        }
        mem.store_u16_le(used_event_gpa, 9, Ordering::Release).unwrap();
        assert!(!q.push_used_batch(&mem, &[(4, 64), (5, 64)]));
        assert_eq!(mem.load_u16_le(used + 2, Ordering::Acquire).unwrap(), 7);
    }

    #[test]
    fn descriptor_list_inline_to_heap_transition_and_deferred_avail_event() {
        let mut list = DescriptorList::new();
        for i in 0..12u16 {
            list.push(Descriptor {
                addr: RAM_BASE + (i as u64) * 512,
                len: 512,
                flags: 0,
                next: i + 1,
            });
            if (i as usize) < INLINE_DESC_CAP {
                assert!(matches!(list, DescriptorList::Inline { .. }));
            } else {
                assert!(matches!(list, DescriptorList::Heap(_)));
            }
        }
        assert_eq!(list.len(), 12);
        assert_eq!(list[0].addr, RAM_BASE);
        assert_eq!(list[11].addr, RAM_BASE + 11 * 512);
        let from_vec: DescriptorList = list.as_slice().to_vec().into();
        assert_eq!(list, from_vec);

        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]);
        let desc = RAM_BASE + 0x1000;
        let avail = RAM_BASE + 0x2000;
        let used = RAM_BASE + 0x3000;
        let size: u16 = 8;
        let mut q = VirtQueue::new(64);
        q.set_size(size);
        q.set_desc_table(desc);
        q.set_avail_ring(avail);
        q.set_used_ring(used);
        q.set_event_idx_allowed(true);
        assert!(q.enable(&mem));

        let avail_event_gpa = used + 4 + (size as u64) * 8;
        for i in 0..3u16 {
            write_desc(&mem, desc, i, RAM_BASE + 0x4000 + (i as u64) * 64, 64, 0, 0);
            mem.store_u16_le(avail + 4 + (i as u64) * 2, i, Ordering::Release)
                .unwrap();
        }
        mem.store_u16_le(avail + 2, 3, Ordering::Release).unwrap();

        // Deferred pops hold avail_event at 0 until the batch publishes once.
        assert!(q.pop_avail_deferred_event(&mem, MAX_CHAIN_BYTES).unwrap().is_some());
        assert_eq!(mem.load_u16_le(avail_event_gpa, Ordering::Acquire).unwrap(), 0);
        assert!(q.pop_avail_deferred_event(&mem, MAX_CHAIN_BYTES).unwrap().is_some());
        assert_eq!(mem.load_u16_le(avail_event_gpa, Ordering::Acquire).unwrap(), 0);
        q.publish_avail_event(&mem);
        assert_eq!(mem.load_u16_le(avail_event_gpa, Ordering::Acquire).unwrap(), 2);
        assert!(q.pop_avail_deferred_event(&mem, MAX_CHAIN_BYTES).unwrap().is_some());
        assert!(q.pop_avail_deferred_event(&mem, MAX_CHAIN_BYTES).unwrap().is_none());
        assert_eq!(mem.load_u16_le(avail_event_gpa, Ordering::Acquire).unwrap(), 3);
    }
}
