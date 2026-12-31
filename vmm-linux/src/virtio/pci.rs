use std::os::unix::io::OwnedFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};

use crate::irq::IrqLine;
use crate::memory::GuestMemory;
use crate::pci::{
    VIRTIO_COMMON_LEN, VIRTIO_COMMON_OFF, VIRTIO_DEVICE_LEN, VIRTIO_DEVICE_OFF, VIRTIO_ISR_LEN,
    VIRTIO_ISR_OFF, VIRTIO_NOTIFY_LEN, VIRTIO_NOTIFY_MULT, VIRTIO_NOTIFY_OFF,
};
use crate::virtio::queue::{VirtQueue, VirtQueueSnapshot};
use crate::virtio::{
    VirtioDevice, VIRTIO_F_VERSION_1, VIRTIO_RING_F_EVENT_IDX, VIRTIO_RING_F_INDIRECT_DESC,
    VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DEVICE_NEEDS_RESET, VIRTIO_STATUS_DRIVER_OK,
    VIRTIO_STATUS_FEATURES_OK,
};
use crate::pci_msi::{
    IrqfdBoundCallback, MsixState, PAGE16K_BAR0_COMMON_OFF, PAGE16K_BAR0_DEVICE_OFF,
    PAGE16K_BAR0_ISR_OFF, PAGE16K_BAR0_NOTIFY_OFF, PAGE16K_BAR0_STRIDE,
};

pub(crate) const COMMON_DEVICE_FEATURE_SELECT: u64 = 0x00;
pub(crate) const COMMON_DEVICE_FEATURE: u64 = 0x04;
pub(crate) const COMMON_DRIVER_FEATURE_SELECT: u64 = 0x08;
pub(crate) const COMMON_DRIVER_FEATURE: u64 = 0x0c;
pub(crate) const COMMON_MSIX_CONFIG: u64 = 0x10;
#[allow(dead_code)]
pub(crate) const COMMON_NUM_QUEUES: u64 = 0x12;
pub(crate) const COMMON_DEVICE_STATUS: u64 = 0x14;
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) const COMMON_CONFIG_GENERATION: u64 = 0x15;
pub(crate) const COMMON_QUEUE_SELECT: u64 = 0x16;
pub(crate) const COMMON_QUEUE_SIZE: u64 = 0x18;
pub(crate) const COMMON_QUEUE_MSIX_VECTOR: u64 = 0x1a;
pub(crate) const COMMON_QUEUE_ENABLE: u64 = 0x1c;
#[allow(dead_code)]
pub(crate) const COMMON_QUEUE_NOTIFY_OFF: u64 = 0x1e;
pub(crate) const COMMON_QUEUE_DESC: u64 = 0x20;
pub(crate) const COMMON_QUEUE_DESC_HI: u64 = 0x24;
pub(crate) const COMMON_QUEUE_DRIVER: u64 = 0x28;
pub(crate) const COMMON_QUEUE_DRIVER_HI: u64 = 0x2c;
pub(crate) const COMMON_QUEUE_DEVICE: u64 = 0x30;
pub(crate) const COMMON_QUEUE_DEVICE_HI: u64 = 0x34;

pub const MSIX_NO_VECTOR: u16 = 0xffff;

struct TransportState {
    device_feature_select: u32,
    driver_feature_select: u32,
    driver_features: u64,
    device_status: u8,
    config_generation: u8,
    queue_select: u16,
    msix_config_vec: u16,
    queue_msix_vectors: Vec<u16>,
    isr_status: u8,
    intx_disabled: bool,
    bus_master: bool,
    reset_active: u32,
    reset_failed: bool,
    queues: Vec<VirtQueue>,
}

impl TransportState {
    fn sync_irq(&self, irq: &IrqLine) {
        irq.set_level(self.isr_status != 0 && !self.intx_disabled);
    }

    fn reset(&mut self, irq: &IrqLine, reset_gen: &AtomicU64, msix: Option<&Arc<MsixState>>) {
        self.device_feature_select = 0;
        self.driver_feature_select = 0;
        self.driver_features = 0;
        self.device_status = 0;
        self.config_generation = 0;
        self.queue_select = 0;
        self.msix_config_vec = MSIX_NO_VECTOR;
        self.queue_msix_vectors.fill(MSIX_NO_VECTOR);
        self.isr_status = 0;
        reset_gen.fetch_add(1, Ordering::AcqRel);
        for q in &mut self.queues {
            q.reset();
        }
        if let Some(m) = msix {
            m.reset_pba();
        }
        self.sync_irq(irq);
    }
}

struct DeferredKickState {
    mask: u64,
    next: u32,
    started: bool,
    active: bool,
    stopped: bool,
}

pub struct VirtioPciDevice {
    device: Box<dyn VirtioDevice>,
    mem: Arc<GuestMemory>,
    irq: IrqLine,
    msix: OnceLock<Arc<MsixState>>,
    self_weak: OnceLock<Weak<VirtioPciDevice>>,
    deferred_kick: Arc<(Mutex<DeferredKickState>, Condvar)>,
    reset_generation: AtomicU64,
    state: Mutex<TransportState>,
}

impl Drop for VirtioPciDevice {
    fn drop(&mut self) {
        let (lock, cv) = &*self.deferred_kick;
        let mut dk = lock.lock().unwrap();
        dk.mask = 0;
        dk.stopped = true;
        cv.notify_all();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtioPciSnapshot {
    pub device_feature_select: u32,
    pub driver_feature_select: u32,
    pub driver_features: u64,
    pub device_status: u8,
    pub config_generation: u8,
    pub queue_select: u16,
    pub msix_config_vec: u16,
    pub queue_msix_vectors: Vec<u16>,
    pub isr_status: u8,
    pub intx_disabled: bool,
    pub bus_master: bool,
    pub queues: Vec<VirtQueueSnapshot>,
}

impl VirtioPciDevice {
    pub fn snapshot(&self) -> Result<VirtioPciSnapshot, String> {
        self.drain_deferred_kicks();
        self.device.drain_async()?;
        let mut s = self.state.lock().unwrap();
        self.device.before_snapshot(&mut s.queues, &self.mem);
        Ok(VirtioPciSnapshot {
            device_feature_select: s.device_feature_select,
            driver_feature_select: s.driver_feature_select,
            driver_features: s.driver_features,
            device_status: s.device_status,
            config_generation: s.config_generation,
            queue_select: s.queue_select,
            msix_config_vec: s.msix_config_vec,
            queue_msix_vectors: s.queue_msix_vectors.clone(),
            isr_status: s.isr_status,
            intx_disabled: s.intx_disabled,
            bus_master: s.bus_master,
            queues: s.queues.iter().map(VirtQueue::snapshot).collect(),
        })
    }

    pub fn restore(&self, snap: &VirtioPciSnapshot) -> Result<(), String> {
        let mut s = self.state.lock().unwrap();
        if snap.queues.len() != s.queues.len() {
            return Err(format!(
                "virtio device {:#x} queue count mismatch: snapshot has {}, device has {}",
                self.device.pci_device_id(),
                snap.queues.len(),
                s.queues.len()
            ));
        }
        if !snap.queue_msix_vectors.is_empty() && snap.queue_msix_vectors.len() != s.queues.len() {
            return Err(format!(
                "virtio device {:#x} MSI-X vector count mismatch: snapshot has {}, device has {}",
                self.device.pci_device_id(),
                snap.queue_msix_vectors.len(),
                s.queues.len()
            ));
        }
        if (snap.device_status & VIRTIO_STATUS_FEATURES_OK) != 0 {
            let offered = self.device.features();
            if (snap.driver_features & !offered) != 0 {
                return Err(format!(
                    "virtio device {:#x} snapshot negotiated unsupported features {:#x} (offered {:#x})",
                    self.device.pci_device_id(),
                    snap.driver_features,
                    offered
                ));
            }
        }
        // Validate every queue before mutating live transport state.
        let allow_indirect = (snap.device_status & VIRTIO_STATUS_FEATURES_OK) != 0
            && (snap.driver_features & VIRTIO_RING_F_INDIRECT_DESC) != 0;
        let allow_event_idx = (snap.device_status & VIRTIO_STATUS_FEATURES_OK) != 0
            && (snap.driver_features & VIRTIO_RING_F_EVENT_IDX) != 0;
        let mut restored_queues = Vec::with_capacity(s.queues.len());
        for (&max, qs) in self.device.queue_max_sizes().iter().zip(snap.queues.iter()) {
            let mut q = VirtQueue::new(max);
            q.set_event_idx_allowed(allow_event_idx);
            q.restore(qs, &self.mem)?;
            q.set_indirect_desc_allowed(allow_indirect);
            restored_queues.push(q);
        }
        let sanitize_vec = |vec: u16| -> u16 {
            self.msix.get().map_or(MSIX_NO_VECTOR, |m| {
                if vec < m.num_vectors() {
                    vec
                } else {
                    MSIX_NO_VECTOR
                }
            })
        };
        let restored_msix_vecs = if snap.queue_msix_vectors.is_empty() {
            vec![MSIX_NO_VECTOR; s.queues.len()]
        } else {
            snap.queue_msix_vectors
                .iter()
                .map(|&v| sanitize_vec(v))
                .collect()
        };
        s.device_feature_select = snap.device_feature_select;
        s.driver_feature_select = snap.driver_feature_select;
        s.driver_features = snap.driver_features;
        s.device_status = snap.device_status;
        s.config_generation = snap.config_generation;
        s.queue_select = snap.queue_select;
        s.msix_config_vec = sanitize_vec(snap.msix_config_vec);
        s.queue_msix_vectors = restored_msix_vecs;
        s.isr_status = snap.isr_status & 0x3;
        s.intx_disabled = snap.intx_disabled;
        s.bus_master = snap.bus_master;
        s.reset_active = 0;
        s.reset_failed = (snap.device_status & VIRTIO_STATUS_DEVICE_NEEDS_RESET) != 0;
        s.queues = restored_queues;
        let driver_ready = Self::is_driver_ready(&s);
        let negotiated = if (s.device_status & VIRTIO_STATUS_FEATURES_OK) != 0 {
            s.driver_features
        } else {
            0
        };
        self.device.set_negotiated_features(negotiated);
        self.device.on_restore(&s.queues, &self.mem, driver_ready)?;
        if let Some(m) = self.msix.get() {
            m.sync_queue_vectors(&s.queue_msix_vectors);
        }
        Ok(())
    }

    fn is_driver_ready(s: &TransportState) -> bool {
        let ready_mask = VIRTIO_STATUS_FEATURES_OK | VIRTIO_STATUS_DRIVER_OK;
        s.reset_active == 0
            && (s.device_status & ready_mask) == ready_mask
            && (s.device_status & VIRTIO_STATUS_DEVICE_NEEDS_RESET) == 0
            && s.bus_master
    }

    fn try_activate_queues_locked(&self, s: &mut TransportState) {
        if !Self::is_driver_ready(s) {
            return;
        }
        if let Err(e) = self.device.activate_queues(&s.queues, &self.mem) {
            eprintln!(
                "kido-vmm: virtio device {:#x} queue activation failed: {e}",
                self.device.pci_device_id()
            );
            s.device_status |= VIRTIO_STATUS_DEVICE_NEEDS_RESET;
        }
    }
    pub fn new(device: Box<dyn VirtioDevice>, mem: Arc<GuestMemory>, irq: IrqLine) -> Self {
        let queues: Vec<VirtQueue> = device
            .queue_max_sizes()
            .iter()
            .map(|&max| VirtQueue::new(max))
            .collect();
        let queue_msix_vectors = vec![MSIX_NO_VECTOR; queues.len()];
        Self {
            device,
            mem,
            irq,
            msix: OnceLock::new(),
            self_weak: OnceLock::new(),
            deferred_kick: Arc::new((
                Mutex::new(DeferredKickState {
                    mask: 0,
                    next: 0,
                    started: false,
                    active: false,
                    stopped: false,
                }),
                Condvar::new(),
            )),
            reset_generation: AtomicU64::new(1),
            state: Mutex::new(TransportState {
                device_feature_select: 0,
                driver_feature_select: 0,
                driver_features: 0,
                device_status: 0,
                config_generation: 0,
                queue_select: 0,
                msix_config_vec: MSIX_NO_VECTOR,
                queue_msix_vectors,
                isr_status: 0,
                intx_disabled: false,
                bus_master: true,
                reset_active: 0,
                reset_failed: false,
                queues,
            }),
        }
    }

    /// Marks the transport with `VIRTIO_STATUS_DEVICE_NEEDS_RESET` (including while a
    /// device reset is in flight so `COMMON_DEVICE_STATUS` remains non-zero when DMA
    /// quiescence cannot be confirmed).
    pub fn mark_device_needs_reset(&self) {
        let mut s = self.state.lock().unwrap();
        s.reset_failed = true;
        s.device_status |= VIRTIO_STATUS_DEVICE_NEEDS_RESET;
    }

    /// Transitions the device to `VIRTIO_STATUS_DEVICE_NEEDS_RESET` and raises a
    /// configuration-change notification (VirtIO 1.2 Section 2.1.2) when `DRIVER_OK` is set
    /// and `expected_gen` still matches the active reset generation.
    pub fn signal_device_needs_reset(&self, expected_gen: u64) {
        if self.reset_generation.load(Ordering::Acquire) != expected_gen {
            return;
        }
        let msix_target = {
            let mut s = self.state.lock().unwrap();
            if self.reset_generation.load(Ordering::Acquire) != expected_gen
                || s.reset_active > 0
            {
                return;
            }
            let was_ready = Self::is_driver_ready(&s);
            if (s.device_status & VIRTIO_STATUS_DEVICE_NEEDS_RESET) != 0 {
                return;
            }
            s.device_status |= VIRTIO_STATUS_DEVICE_NEEDS_RESET;
            s.config_generation = s.config_generation.wrapping_add(1);
            if was_ready {
                self.config_irq_locked(&mut s)
            } else {
                None
            }
        };
        if let Some((msix, vec)) = msix_target {
            let _ = msix.fire(vec);
        }
    }

    pub fn attach_msix(&self, msix: Arc<MsixState>) {
        let _ = self.msix.set(msix);
    }

    #[cfg_attr(
        not(all(target_os = "linux", target_arch = "aarch64")),
        allow(dead_code)
    )]
    pub fn attach_queue_irqfd(
        &self,
        queue_index: u16,
        fd: Arc<OwnedFd>,
        on_bound_change: IrqfdBoundCallback,
    ) {
        let Some(msix) = self.msix.get() else {
            return;
        };
        let s = self.state.lock().unwrap();
        let vector = s
            .queue_msix_vectors
            .get(queue_index as usize)
            .copied()
            .unwrap_or(MSIX_NO_VECTOR);
        msix.attach_queue_irqfd(queue_index, fd, vector, on_bound_change);
    }

    pub fn attach_self(&self, this: &Arc<VirtioPciDevice>) {
        let _ = self.self_weak.set(Arc::downgrade(this));
    }

    fn drain_deferred_kicks(&self) {
        let (lock, cv) = &*self.deferred_kick;
        let mut dk = lock.lock().unwrap();
        while !dk.stopped && (dk.mask != 0 || dk.active) {
            dk = cv.wait(dk).unwrap();
        }
    }

    fn clear_deferred_kicks(&self) {
        let (lock, cv) = &*self.deferred_kick;
        let mut dk = lock.lock().unwrap();
        dk.mask = 0;
        cv.notify_all();
    }

    /// Schedules a host-side continuation to finish draining `queue_index` after
    /// `handle_notify` reaches its per-call slice cap, returning control to the vCPU
    /// without advancing `avail_event` past unconsumed entries.
    fn schedule_deferred_notify(&self, queue_index: u16) -> bool {
        if queue_index >= 64 {
            return false;
        }
        let Some(weak) = self.self_weak.get().cloned() else {
            return false;
        };
        let (lock, cv) = &*self.deferred_kick;
        let mut dk = lock.lock().unwrap();
        if dk.stopped {
            return false;
        }
        if !dk.started {
            let dk_pair = Arc::clone(&self.deferred_kick);
            let spawn_res = std::thread::Builder::new()
                .name(format!("vcont-{:x}", self.device.pci_device_id()))
                .spawn(move || {
                    let (lock, cv) = &*dk_pair;
                    loop {
                        let q_idx = {
                            let mut dk = lock.lock().unwrap();
                            loop {
                                if dk.stopped {
                                    return;
                                }
                                if dk.mask != 0 {
                                    let bit =
                                        (dk.mask.rotate_right(dk.next).trailing_zeros() + dk.next)
                                            % 64;
                                    dk.next = (bit + 1) % 64;
                                    dk.mask &= !(1u64 << bit);
                                    dk.active = true;
                                    break bit as u16;
                                }
                                dk = cv.wait(dk).unwrap();
                            }
                        };
                        if let Some(vpci) = weak.upgrade() {
                            vpci.handle_notify(q_idx);
                        } else {
                            let mut dk = lock.lock().unwrap();
                            dk.active = false;
                            dk.stopped = true;
                            cv.notify_all();
                            return;
                        }
                        let mut dk = lock.lock().unwrap();
                        dk.active = false;
                        if dk.mask == 0 {
                            cv.notify_all();
                        }
                    }
                });
            if spawn_res.is_err() {
                return false;
            }
            dk.started = true;
        }
        dk.mask |= 1u64 << queue_index;
        cv.notify_one();
        true
    }

    fn msix_fire_target(&self, vector: u16) -> Option<(Arc<MsixState>, u16)> {
        let m = self.msix.get()?;
        if m.enabled() {
            Some((Arc::clone(m), vector))
        } else {
            None
        }
    }

    fn queue_irq_locked(
        &self,
        s: &mut TransportState,
        queue_index: u16,
    ) -> Option<(Arc<MsixState>, u16)> {
        let vec = s
            .queue_msix_vectors
            .get(queue_index as usize)
            .copied()
            .unwrap_or(MSIX_NO_VECTOR);
        if let Some(target) = self.msix_fire_target(vec) {
            return Some(target);
        }
        s.isr_status |= 1;
        s.sync_irq(&self.irq);
        None
    }

    fn config_irq_locked(&self, s: &mut TransportState) -> Option<(Arc<MsixState>, u16)> {
        if let Some(target) = self.msix_fire_target(s.msix_config_vec) {
            return Some(target);
        }
        s.isr_status |= 2;
        s.sync_irq(&self.irq);
        None
    }

    pub fn reset_generation(&self) -> u64 {
        self.reset_generation.load(Ordering::Acquire)
    }

    pub fn complete_used_with_write(
        &self,
        queue_index: u16,
        head_index: u16,
        expected_gen: u64,
        out_segs: &[(u64, u32)],
        payload: &[u8],
    ) {
        let msix_target = {
            let mut s = self.state.lock().unwrap();
            if self.reset_generation.load(Ordering::Acquire) != expected_gen {
                return;
            }
            let ready_mask = VIRTIO_STATUS_FEATURES_OK | VIRTIO_STATUS_DRIVER_OK;
            if (s.device_status & ready_mask) != ready_mask
                || (s.device_status & VIRTIO_STATUS_DEVICE_NEEDS_RESET) != 0
                || !s.bus_master
            {
                return;
            }
            let Some(q) = s.queues.get_mut(queue_index as usize) else {
                return;
            };
            if !q.enabled() {
                return;
            }
            let mut written = 0usize;
            for &(gpa, len) in out_segs {
                if written >= payload.len() {
                    break;
                }
                let chunk = (len as usize).min(payload.len() - written);
                if chunk > 0 {
                    if self.mem.write_slice(gpa, &payload[written..written + chunk]).is_err() {
                        break;
                    }
                    written += chunk;
                }
            }
            if q.push_used(&self.mem, head_index, written as u32) {
                self.queue_irq_locked(&mut s, queue_index)
            } else {
                None
            }
        };
        if let Some((msix, vec)) = msix_target {
            let _ = msix.fire(vec);
        }
    }

    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub fn complete_used_status(
        &self,
        queue_index: u16,
        head_index: u16,
        expected_gen: u64,
        status_gpa: Option<u64>,
        status_byte: u8,
        used_len: u32,
    ) {
        if self.reset_generation.load(Ordering::Acquire) != expected_gen {
            return;
        }
        let msix_target = {
            let mut s = self.state.lock().unwrap();
            if self.reset_generation.load(Ordering::Acquire) != expected_gen {
                return;
            }
            let ready_mask = VIRTIO_STATUS_FEATURES_OK | VIRTIO_STATUS_DRIVER_OK;
            if (s.device_status & ready_mask) != ready_mask
                || (s.device_status & VIRTIO_STATUS_DEVICE_NEEDS_RESET) != 0
                || !s.bus_master
            {
                return;
            }
            let Some(q) = s.queues.get_mut(queue_index as usize) else {
                return;
            };
            if !q.enabled() {
                return;
            }
            if let Some(gpa) = status_gpa {
                let _ = self.mem.write_u8(gpa, status_byte);
            }
            if q.push_used(&self.mem, head_index, used_len) {
                self.queue_irq_locked(&mut s, queue_index)
            } else {
                None
            }
        };
        if let Some((msix, vec)) = msix_target {
            let _ = msix.fire(vec);
        }
    }

    pub fn pci_vendor_id(&self) -> u16 {
        self.device.pci_vendor_id()
    }

    pub fn pci_device_id(&self) -> u16 {
        self.device.pci_device_id()
    }

    pub fn pci_subsystem_vendor_id(&self) -> u16 {
        self.device.pci_subsystem_vendor_id()
    }

    pub fn pci_subsystem_id(&self) -> u16 {
        self.device.pci_subsystem_id()
    }

    pub fn pci_class_code(&self) -> u32 {
        self.device.pci_class_code()
    }

    pub fn is_dormant(&self) -> bool {
        self.device.is_dormant()
    }

    /// Increment VirtIO config_generation and inject a standard Config-Change IRQ (ISR bit 1).
    pub fn notify_config_change(&self) {
        let msix_target = {
            let mut s = self.state.lock().unwrap();
            s.config_generation = s.config_generation.wrapping_add(1);
            let ready_mask = VIRTIO_STATUS_FEATURES_OK | VIRTIO_STATUS_DRIVER_OK;
            if (s.device_status & ready_mask) == ready_mask
                && (s.device_status & VIRTIO_STATUS_DEVICE_NEEDS_RESET) == 0
            {
                self.config_irq_locked(&mut s)
            } else {
                None
            }
        };
        if let Some((msix, vec)) = msix_target {
            let _ = msix.fire(vec);
        }
    }

    /// Inject a VirtIO used-buffer notification IRQ (ISR bit 0) when the driver is ready.
    #[allow(dead_code)]
    pub fn raise_used_irq(&self) {
        let msix_target = {
            let mut s = self.state.lock().unwrap();
            let ready_mask = VIRTIO_STATUS_FEATURES_OK | VIRTIO_STATUS_DRIVER_OK;
            if (s.device_status & ready_mask) == ready_mask
                && (s.device_status & VIRTIO_STATUS_DEVICE_NEEDS_RESET) == 0
            {
                let q_idx = s
                    .queue_msix_vectors
                    .iter()
                    .position(|&v| v != MSIX_NO_VECTOR)
                    .unwrap_or(0) as u16;
                self.queue_irq_locked(&mut s, q_idx)
            } else {
                None
            }
        };
        if let Some((msix, vec)) = msix_target {
            let _ = msix.fire(vec);
        }
    }

    /// Inject a VirtIO used-buffer notification IRQ for a specific queue index.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn raise_queue_used_irq(&self, queue_index: u16) {
        let msix_target = {
            let mut s = self.state.lock().unwrap();
            let ready_mask = VIRTIO_STATUS_FEATURES_OK | VIRTIO_STATUS_DRIVER_OK;
            if (s.device_status & ready_mask) == ready_mask
                && (s.device_status & VIRTIO_STATUS_DEVICE_NEEDS_RESET) == 0
            {
                self.queue_irq_locked(&mut s, queue_index)
            } else {
                None
            }
        };
        if let Some((msix, vec)) = msix_target {
            let _ = msix.fire(vec);
        }
    }

    pub fn flush(&self) {
        self.drain_deferred_kicks();
        self.device.flush();
    }

    pub fn inject_queue(&self, queue_index: u16) {
        let _ = self.handle_notify(queue_index);
    }

    /// Processes at most `max_slices` batches on `queue_index` without spawning deferred
    /// continuation workers. Returns `true` if more descriptors remain pending in the queue.
    pub fn inject_queue_bounded(&self, queue_index: u16, max_slices: usize) -> bool {
        self.handle_notify_bounded(queue_index, Some(max_slices.max(1)))
            .1
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn inject_queue_checked(&self, queue_index: u16) -> bool {
        self.handle_notify(queue_index)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn queue_ready(&self, queue_index: u16) -> bool {
        let s = self.state.lock().unwrap();
        Self::is_driver_ready(&s)
            && (s.device_status & VIRTIO_STATUS_DEVICE_NEEDS_RESET) == 0
            && s.queues
                .get(queue_index as usize)
                .is_some_and(VirtQueue::enabled)
    }

    pub fn isr_pending(&self) -> bool {
        self.state.lock().unwrap().isr_status != 0
    }

    pub fn set_intx_disabled(&self, disabled: bool) {
        let mut s = self.state.lock().unwrap();
        if s.intx_disabled != disabled {
            s.intx_disabled = disabled;
            s.sync_irq(&self.irq);
        }
    }

    pub fn set_bus_master(&self, enabled: bool) {
        let should_deactivate = {
            let mut s = self.state.lock().unwrap();
            let was_enabled = s.bus_master;
            s.bus_master = enabled;
            if enabled && !was_enabled {
                self.try_activate_queues_locked(&mut s);
                false
            } else {
                let ready_mask = VIRTIO_STATUS_FEATURES_OK | VIRTIO_STATUS_DRIVER_OK;
                was_enabled && !enabled && (s.device_status & ready_mask) == ready_mask
            }
        };
        if should_deactivate {
            self.device.deactivate_queues();
        }
    }

    #[cfg(test)]
    pub fn raise_irq_for_test(&self) {
        let mut s = self.state.lock().unwrap();
        s.isr_status |= 1;
        s.sync_irq(&self.irq);
    }

    pub fn bar_read(&self, offset: u64, data: &mut [u8]) {
        let Some(end) = offset.checked_add(data.len() as u64) else {
            data.fill(0);
            return;
        };
        if offset >= VIRTIO_COMMON_OFF as u64 && end <= (VIRTIO_COMMON_OFF + VIRTIO_COMMON_LEN) as u64
        {
            self.read_common_cfg(offset - VIRTIO_COMMON_OFF as u64, data);
        } else if offset >= VIRTIO_ISR_OFF as u64 && end <= (VIRTIO_ISR_OFF + VIRTIO_ISR_LEN) as u64
        {
            data.fill(0);
            if offset == VIRTIO_ISR_OFF as u64 && !data.is_empty() {
                let mut s = self.state.lock().unwrap();
                let old = s.isr_status;
                s.isr_status = 0;
                s.sync_irq(&self.irq);
                data[0] = old;
            }
        } else if offset >= VIRTIO_DEVICE_OFF as u64
            && end <= (VIRTIO_DEVICE_OFF + VIRTIO_DEVICE_LEN) as u64
        {
            self.device.read_config(offset - VIRTIO_DEVICE_OFF as u64, data);
        } else {
            data.fill(0);
        }
    }

    pub fn bar_write(&self, offset: u64, data: &[u8]) {
        let Some(end) = offset.checked_add(data.len() as u64) else {
            return;
        };
        if offset >= VIRTIO_COMMON_OFF as u64 && end <= (VIRTIO_COMMON_OFF + VIRTIO_COMMON_LEN) as u64
        {
            self.write_common_cfg(offset - VIRTIO_COMMON_OFF as u64, data);
        } else if offset >= VIRTIO_NOTIFY_OFF as u64
            && end <= (VIRTIO_NOTIFY_OFF + VIRTIO_NOTIFY_LEN) as u64
        {
            let rel = offset - VIRTIO_NOTIFY_OFF as u64;
            let q_idx = (rel / VIRTIO_NOTIFY_MULT as u64) as u16;
            self.handle_notify(q_idx);
        } else if offset >= VIRTIO_DEVICE_OFF as u64
            && end <= (VIRTIO_DEVICE_OFF + VIRTIO_DEVICE_LEN) as u64
        {
            self.device
                .write_config(offset - VIRTIO_DEVICE_OFF as u64, data);
        }
    }

    pub fn bar_read_page16k(&self, offset: u64, data: &mut [u8]) {
        let Some(end) = offset.checked_add(data.len() as u64) else {
            data.fill(0);
            return;
        };
        let stride = PAGE16K_BAR0_STRIDE as u64;
        let common_base = PAGE16K_BAR0_COMMON_OFF as u64;
        let isr_base = PAGE16K_BAR0_ISR_OFF as u64;
        let dev_base = PAGE16K_BAR0_DEVICE_OFF as u64;
        if offset >= common_base && end <= common_base + VIRTIO_COMMON_LEN as u64 {
            self.read_common_cfg(offset - common_base, data);
        } else if offset >= isr_base && end <= isr_base + stride {
            data.fill(0);
            if offset == isr_base && !data.is_empty() {
                let mut s = self.state.lock().unwrap();
                let old = s.isr_status;
                s.isr_status = 0;
                s.sync_irq(&self.irq);
                data[0] = old;
            }
        } else if offset >= dev_base && end <= dev_base + stride {
            self.device.read_config(offset - dev_base, data);
        } else {
            data.fill(0);
        }
    }

    pub fn bar_write_page16k(&self, offset: u64, data: &[u8]) {
        let Some(end) = offset.checked_add(data.len() as u64) else {
            return;
        };
        let stride = PAGE16K_BAR0_STRIDE as u64;
        let common_base = PAGE16K_BAR0_COMMON_OFF as u64;
        let notify_base = PAGE16K_BAR0_NOTIFY_OFF as u64;
        let dev_base = PAGE16K_BAR0_DEVICE_OFF as u64;
        if offset >= common_base && end <= common_base + VIRTIO_COMMON_LEN as u64 {
            self.write_common_cfg(offset - common_base, data);
        } else if offset >= notify_base && end <= notify_base + stride {
            let rel = offset - notify_base;
            let q_idx = (rel / VIRTIO_NOTIFY_MULT as u64) as u16;
            self.handle_notify(q_idx);
        } else if offset >= dev_base && end <= dev_base + stride {
            self.device.write_config(offset - dev_base, data);
        }
    }

    fn read_common_word_locked(&self, s: &TransportState, aligned: u64) -> u32 {
        let q_sel = s.queue_select as usize;
        let q = s.queues.get(q_sel);
        let q_vec = s
            .queue_msix_vectors
            .get(q_sel)
            .copied()
            .unwrap_or(MSIX_NO_VECTOR);
        match aligned {
            COMMON_DEVICE_FEATURE_SELECT => s.device_feature_select,
            COMMON_DEVICE_FEATURE => {
                let feats = self.device.features();
                match s.device_feature_select {
                    0 => feats as u32,
                    1 => (feats >> 32) as u32,
                    _ => 0,
                }
            }
            COMMON_DRIVER_FEATURE_SELECT => s.driver_feature_select,
            COMMON_DRIVER_FEATURE => match s.driver_feature_select {
                0 => s.driver_features as u32,
                1 => (s.driver_features >> 32) as u32,
                _ => 0,
            },
            COMMON_MSIX_CONFIG => ((s.queues.len() as u32) << 16) | (s.msix_config_vec as u32),
            COMMON_DEVICE_STATUS => {
                ((s.queue_select as u32) << 16)
                    | ((s.config_generation as u32) << 8)
                    | (s.device_status as u32)
            }
            COMMON_QUEUE_SIZE => ((q_vec as u32) << 16) | (q.map_or(0u32, |vq| vq.size() as u32)),
            COMMON_QUEUE_ENABLE => {
                let noff = if q.is_some() { s.queue_select as u32 } else { 0 };
                let en = u32::from(q.is_some_and(VirtQueue::enabled));
                (noff << 16) | en
            }
            COMMON_QUEUE_DESC => q.map_or(0u32, |vq| vq.desc_table() as u32),
            COMMON_QUEUE_DESC_HI => q.map_or(0u32, |vq| (vq.desc_table() >> 32) as u32),
            COMMON_QUEUE_DRIVER => q.map_or(0u32, |vq| vq.avail_ring() as u32),
            COMMON_QUEUE_DRIVER_HI => q.map_or(0u32, |vq| (vq.avail_ring() >> 32) as u32),
            COMMON_QUEUE_DEVICE => q.map_or(0u32, |vq| vq.used_ring() as u32),
            COMMON_QUEUE_DEVICE_HI => q.map_or(0u32, |vq| (vq.used_ring() >> 32) as u32),
            _ => 0,
        }
    }

    fn read_common_cfg(&self, off: u64, data: &mut [u8]) {
        let s = self.state.lock().unwrap();
        for (i, byte) in data.iter_mut().enumerate() {
            let a = off + i as u64;
            let word = self.read_common_word_locked(&s, a & !3);
            *byte = (word >> ((a & 3) * 8)) as u8;
        }
    }

    fn write_common_cfg(&self, off: u64, data: &[u8]) {
        let mut s = self.state.lock().unwrap();
        let q_sel = s.queue_select as usize;
        match (off, data.len()) {
            (COMMON_DEVICE_FEATURE_SELECT, 4) => {
                s.device_feature_select = u32::from_le_bytes(data.try_into().unwrap());
            }
            (COMMON_DRIVER_FEATURE_SELECT, 4) => {
                s.driver_feature_select = u32::from_le_bytes(data.try_into().unwrap());
            }
            (COMMON_DRIVER_FEATURE, 4) => {
                if (s.device_status & VIRTIO_STATUS_FEATURES_OK) != 0 {
                    return;
                }
                let val = u32::from_le_bytes(data.try_into().unwrap()) as u64;
                match s.driver_feature_select {
                    0 => {
                        s.driver_features = (s.driver_features & 0xffff_ffff_0000_0000) | val;
                    }
                    1 => {
                        s.driver_features =
                            (s.driver_features & 0x0000_0000_ffff_ffff) | (val << 32);
                    }
                    _ => {}
                }
            }
            (COMMON_MSIX_CONFIG, 2) => {
                let vec = u16::from_le_bytes(data.try_into().unwrap());
                s.msix_config_vec = self.msix.get().map_or(MSIX_NO_VECTOR, |m| {
                    if vec < m.num_vectors() {
                        vec
                    } else {
                        MSIX_NO_VECTOR
                    }
                });
            }
            (COMMON_DEVICE_STATUS, 1) => {
                let mut status = data[0];
                if status == 0 {
                    // Keep device_status non-zero while device.reset() executes so a
                    // concurrent vCPU polling COMMON_DEVICE_STATUS (VirtIO 1.2 4.1.4.3.1)
                    // cannot observe 0 or re-enable queues before DMA quiesce completes.
                    s.reset(&self.irq, &self.reset_generation, self.msix.get());
                    s.reset_active = s.reset_active.saturating_add(1);
                    if s.reset_active == 1 {
                        s.reset_failed = false;
                    }
                    s.device_status = VIRTIO_STATUS_ACKNOWLEDGE;
                    drop(s);
                    self.clear_deferred_kicks();
                    self.device.set_negotiated_features(0);
                    self.device.reset();
                    let mut s = self.state.lock().unwrap();
                    s.reset_active = s.reset_active.saturating_sub(1);
                    if s.reset_active == 0 {
                        s.device_status = if s.reset_failed {
                            VIRTIO_STATUS_DEVICE_NEEDS_RESET
                        } else {
                            0
                        };
                    }
                    return;
                }
                if s.reset_active > 0 {
                    return;
                }
                let needs_reset = s.device_status & VIRTIO_STATUS_DEVICE_NEEDS_RESET;
                let was_features_ok = (s.device_status & VIRTIO_STATUS_FEATURES_OK) != 0;
                if (status & VIRTIO_STATUS_FEATURES_OK) != 0 && !was_features_ok {
                    let offered = self.device.features();
                    let valid = (s.driver_features & !offered) == 0
                        && (s.driver_features & VIRTIO_F_VERSION_1) != 0;
                    if !valid {
                        status &= !VIRTIO_STATUS_FEATURES_OK;
                    } else {
                        let allow_indirect =
                            (s.driver_features & VIRTIO_RING_F_INDIRECT_DESC) != 0;
                        let allow_event_idx = (s.driver_features & VIRTIO_RING_F_EVENT_IDX) != 0;
                        // Validate every queue before writing any guest-memory EVENT_IDX tail
                        // so a failing later queue leaves earlier rings untouched.
                        let tail_ok = !allow_event_idx
                            || s.queues.iter().all(|q| q.can_enable_event_idx(&self.mem));
                        if !tail_ok {
                            status &= !VIRTIO_STATUS_FEATURES_OK;
                        } else {
                            for q in &mut s.queues {
                                if allow_event_idx {
                                    q.commit_event_idx(&self.mem);
                                } else {
                                    q.set_event_idx_allowed(false);
                                }
                                q.set_indirect_desc_allowed(allow_indirect);
                            }
                            self.device.set_negotiated_features(s.driver_features);
                        }
                    }
                }
                if (status & VIRTIO_STATUS_DRIVER_OK) != 0
                    && (status & VIRTIO_STATUS_FEATURES_OK) == 0
                {
                    status &= !VIRTIO_STATUS_DRIVER_OK;
                }
                s.device_status = status | needs_reset;
                self.try_activate_queues_locked(&mut s);
            }
            (COMMON_QUEUE_SELECT, 2) => {
                s.queue_select = u16::from_le_bytes(data.try_into().unwrap());
            }
            (COMMON_QUEUE_SIZE, 2) => {
                let sz = u16::from_le_bytes(data.try_into().unwrap());
                if let Some(q) = s.queues.get_mut(q_sel) {
                    q.set_size(sz);
                }
            }
            (COMMON_QUEUE_MSIX_VECTOR, 2) => {
                let vec = u16::from_le_bytes(data.try_into().unwrap());
                if let Some(slot) = s.queue_msix_vectors.get_mut(q_sel) {
                    let next = self.msix.get().map_or(MSIX_NO_VECTOR, |m| {
                        if vec < m.num_vectors() {
                            vec
                        } else {
                            MSIX_NO_VECTOR
                        }
                    });
                    *slot = next;
                    if let Some(msix) = self.msix.get() {
                        msix.set_queue_vector(q_sel as u16, next);
                    }
                }
            }
            (COMMON_QUEUE_ENABLE, 2) => {
                if s.reset_active > 0 {
                    return;
                }
                let val = u16::from_le_bytes(data.try_into().unwrap());
                if val == 1 {
                    let allow_indirect = (s.device_status & VIRTIO_STATUS_FEATURES_OK) != 0
                        && (s.driver_features & VIRTIO_RING_F_INDIRECT_DESC) != 0;
                    let allow_event_idx = (s.device_status & VIRTIO_STATUS_FEATURES_OK) != 0
                        && (s.driver_features & VIRTIO_RING_F_EVENT_IDX) != 0;
                    let enabled_now = s.queues.get_mut(q_sel).is_some_and(|q| {
                        q.set_event_idx_allowed(allow_event_idx);
                        let ok = q.enable(&self.mem);
                        if ok {
                            q.set_indirect_desc_allowed(allow_indirect);
                        }
                        ok
                    });
                    if enabled_now {
                        self.try_activate_queues_locked(&mut s);
                    }
                }
            }
            (COMMON_QUEUE_DESC, 8) => {
                let addr = u64::from_le_bytes(data.try_into().unwrap());
                if let Some(q) = s.queues.get_mut(q_sel) {
                    q.set_desc_table(addr);
                }
            }
            (COMMON_QUEUE_DESC, 4) => {
                let lo = u32::from_le_bytes(data.try_into().unwrap());
                if let Some(q) = s.queues.get_mut(q_sel) {
                    q.set_desc_table_low(lo);
                }
            }
            (COMMON_QUEUE_DESC_HI, 4) => {
                let hi = u32::from_le_bytes(data.try_into().unwrap());
                if let Some(q) = s.queues.get_mut(q_sel) {
                    q.set_desc_table_high(hi);
                }
            }
            (COMMON_QUEUE_DRIVER, 8) => {
                let addr = u64::from_le_bytes(data.try_into().unwrap());
                if let Some(q) = s.queues.get_mut(q_sel) {
                    q.set_avail_ring(addr);
                }
            }
            (COMMON_QUEUE_DRIVER, 4) => {
                let lo = u32::from_le_bytes(data.try_into().unwrap());
                if let Some(q) = s.queues.get_mut(q_sel) {
                    q.set_avail_ring_low(lo);
                }
            }
            (COMMON_QUEUE_DRIVER_HI, 4) => {
                let hi = u32::from_le_bytes(data.try_into().unwrap());
                if let Some(q) = s.queues.get_mut(q_sel) {
                    q.set_avail_ring_high(hi);
                }
            }
            (COMMON_QUEUE_DEVICE, 8) => {
                let addr = u64::from_le_bytes(data.try_into().unwrap());
                if let Some(q) = s.queues.get_mut(q_sel) {
                    q.set_used_ring(addr);
                }
            }
            (COMMON_QUEUE_DEVICE, 4) => {
                let lo = u32::from_le_bytes(data.try_into().unwrap());
                if let Some(q) = s.queues.get_mut(q_sel) {
                    q.set_used_ring_low(lo);
                }
            }
            (COMMON_QUEUE_DEVICE_HI, 4) => {
                let hi = u32::from_le_bytes(data.try_into().unwrap());
                if let Some(q) = s.queues.get_mut(q_sel) {
                    q.set_used_ring_high(hi);
                }
            }
            _ => {}
        }
    }

    fn handle_notify(&self, queue_index: u16) -> bool {
        self.handle_notify_bounded(queue_index, None).0
    }

    fn handle_notify_bounded(
        &self,
        queue_index: u16,
        explicit_slice_cap: Option<usize>,
    ) -> (bool, bool) {
        // Drain up to one full ring's worth of slices (`q.size().max(64)`), or `explicit_slice_cap`
        // when invoked from an event loop that interleaves queue draining with consumer drainage.
        let mut slice: usize = 0;
        let mut max_slices: usize = explicit_slice_cap.unwrap_or(64);
        let mut any_progressed = false;
        let mut more_remaining = false;
        loop {
            let (more, hit_cap, bounded_more, expected_gen, msix_target, config_msix_target) = {
                let mut s = self.state.lock().unwrap();
                if !Self::is_driver_ready(&s) {
                    return (any_progressed, false);
                }
                if !s
                    .queues
                    .get(queue_index as usize)
                    .is_some_and(VirtQueue::enabled)
                {
                    return (any_progressed, false);
                }
                if slice == 0 {
                    self.try_activate_queues_locked(&mut s);
                }
                if (s.device_status & VIRTIO_STATUS_DEVICE_NEEDS_RESET) != 0 {
                    return (any_progressed, false);
                }
                let expected_gen = self.reset_generation.load(Ordering::Acquire);
                let q = &mut s.queues[queue_index as usize];
                if slice == 0 && explicit_slice_cap.is_none() {
                    max_slices = usize::from(q.size()).max(64);
                }
                let prev_avail = q.next_avail();
                let outcome = self.device.process_queue(queue_index, q, &self.mem);
                let progressed = q.next_avail() != prev_avail;
                any_progressed |= progressed;
                let mut config_msix_target = None;
                if outcome.needs_reset {
                    let was_needs_reset =
                        (s.device_status & VIRTIO_STATUS_DEVICE_NEEDS_RESET) != 0;
                    s.device_status |= VIRTIO_STATUS_DEVICE_NEEDS_RESET;
                    if !was_needs_reset {
                        s.config_generation = s.config_generation.wrapping_add(1);
                        config_msix_target = self.config_irq_locked(&mut s);
                    }
                }
                let msix_target = if outcome.raise_irq {
                    self.queue_irq_locked(&mut s, queue_index)
                } else {
                    None
                };
                let keep_draining = outcome.more_pending && !outcome.needs_reset && progressed;
                let hit_cap = keep_draining && slice + 1 >= max_slices;
                let bounded_more = explicit_slice_cap.is_some()
                    && outcome.more_pending
                    && !outcome.needs_reset;
                (
                    keep_draining,
                    hit_cap,
                    bounded_more,
                    expected_gen,
                    msix_target,
                    config_msix_target,
                )
            };
            if let Some((msix, vec)) = msix_target {
                let _ = msix.fire(vec);
            }
            if let Some((msix, vec)) = config_msix_target {
                let _ = msix.fire(vec);
            }
            if !more {
                if bounded_more {
                    more_remaining = true;
                }
                break;
            }
            if hit_cap {
                if explicit_slice_cap.is_some() {
                    more_remaining = true;
                    break;
                }
                if self.schedule_deferred_notify(queue_index) {
                    break;
                }
                if self.self_weak.get().is_some() {
                    // Continuation worker failed to start (e.g., OS thread exhaustion or
                    // queue >= 64): fail closed with NEEDS_RESET gated by reset generation so a
                    // concurrent guest reset cannot receive a stale fault or spurious config IRQ.
                    self.signal_device_needs_reset(expected_gen);
                    break;
                }
                // Bare test devices constructed without PciSlot/attach_self drain inline.
            }
            slice = slice.saturating_add(1);
            // Drop lock and yield between slices so concurrent control/IRQ paths make progress.
            std::thread::yield_now();
        }
        (any_progressed, more_remaining)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::irq::{test_util::MockSpiBackend, SpiMux};
    use crate::memory::RAM_BASE;
    use crate::pci::PCI_DEVICE_VIRTIO_BLK;
    use crate::virtio::{QueueOutcome, VIRTIO_STATUS_DRIVER};

    struct StubDev {
        fail_queue: bool,
    }
    impl VirtioDevice for StubDev {
        fn pci_device_id(&self) -> u16 {
            PCI_DEVICE_VIRTIO_BLK
        }
        fn pci_subsystem_id(&self) -> u16 {
            0x0002
        }
        fn pci_class_code(&self) -> u32 {
            0x010000
        }
        fn features(&self) -> u64 {
            VIRTIO_F_VERSION_1 | (1 << 6)
        }
        fn queue_max_sizes(&self) -> &[u16] {
            &[128]
        }
        fn read_config(&self, _offset: u64, data: &mut [u8]) {
            data.fill(0);
        }
        fn process_queue(
            &self,
            _q: u16,
            _queue: &mut VirtQueue,
            _mem: &GuestMemory,
        ) -> QueueOutcome {
            QueueOutcome {
                raise_irq: !self.fail_queue,
                needs_reset: self.fail_queue,
                more_pending: false,
            }
        }
    }

    #[test]
    fn common_cfg_accepts_both_64bit_and_32bit_queue_address_writes() {
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 128 * 1024]));
        let backend = MockSpiBackend::new();
        let mux = SpiMux::new(backend);
        let vpci = VirtioPciDevice::new(Box::new(StubDev { fail_queue: false }), mem, mux.line(4, 0));

        let desc_gpa = RAM_BASE + 0x1000;
        let avail_gpa = RAM_BASE + 0x2000;
        let used_gpa = RAM_BASE + 0x3000;
        vpci.bar_write(COMMON_QUEUE_DESC, &desc_gpa.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_DRIVER, &avail_gpa.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_DEVICE, &used_gpa.to_le_bytes());

        let mut readback = [0u8; 8];
        vpci.bar_read(COMMON_QUEUE_DESC, &mut readback);
        assert_eq!(u64::from_le_bytes(readback), desc_gpa);

        let alt = RAM_BASE + 0x4000;
        vpci.bar_write(COMMON_QUEUE_DESC, &(alt as u32).to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_DESC_HI, &((alt >> 32) as u32).to_le_bytes());
        vpci.bar_read(COMMON_QUEUE_DESC, &mut readback);
        assert_eq!(u64::from_le_bytes(readback), alt);

        vpci.bar_write(COMMON_QUEUE_ENABLE, &1u16.to_le_bytes());
        let mut en = [0u8; 2];
        vpci.bar_read(COMMON_QUEUE_ENABLE, &mut en);
        assert_eq!(u16::from_le_bytes(en), 1);

        vpci.bar_write(COMMON_QUEUE_DESC, &0xffff_ffff_ffff_fff0u64.to_le_bytes());
        vpci.bar_read(COMMON_QUEUE_DESC, &mut readback);
        assert_eq!(u64::from_le_bytes(readback), alt);

        vpci.bar_write(COMMON_DEVICE_STATUS, &[0]);
        vpci.bar_read(COMMON_QUEUE_ENABLE, &mut en);
        assert_eq!(u16::from_le_bytes(en), 0);
    }

    #[test]
    fn enforces_features_ok_before_driver_ok_and_isr_suboffset() {
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 128 * 1024]));
        let backend = MockSpiBackend::new();
        let mux = SpiMux::new(backend.clone());
        let vpci = VirtioPciDevice::new(Box::new(StubDev { fail_queue: true }), mem, mux.line(4, 0));

        vpci.bar_write(
            COMMON_DEVICE_STATUS,
            &[VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_DRIVER_OK],
        );
        let mut st = [0u8; 1];
        vpci.bar_read(COMMON_DEVICE_STATUS, &mut st);
        assert_eq!(st[0] & VIRTIO_STATUS_DRIVER_OK, 0);

        vpci.bar_write(COMMON_DRIVER_FEATURE_SELECT, &1u32.to_le_bytes());
        vpci.bar_write(COMMON_DRIVER_FEATURE, &1u32.to_le_bytes());
        vpci.bar_write(
            COMMON_DEVICE_STATUS,
            &[VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK],
        );
        vpci.bar_write(COMMON_QUEUE_DESC, &(RAM_BASE + 0x1000).to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_DRIVER, &(RAM_BASE + 0x2000).to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_DEVICE, &(RAM_BASE + 0x3000).to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_ENABLE, &1u16.to_le_bytes());
        vpci.bar_write(
            COMMON_DEVICE_STATUS,
            &[VIRTIO_STATUS_ACKNOWLEDGE
                | VIRTIO_STATUS_DRIVER
                | VIRTIO_STATUS_FEATURES_OK
                | VIRTIO_STATUS_DRIVER_OK],
        );
        vpci.bar_read(COMMON_DEVICE_STATUS, &mut st);
        assert_ne!(st[0] & VIRTIO_STATUS_DRIVER_OK, 0);

        vpci.bar_write(VIRTIO_NOTIFY_OFF as u64, &0u16.to_le_bytes());
        vpci.bar_read(COMMON_DEVICE_STATUS, &mut st);
        assert_ne!(st[0] & VIRTIO_STATUS_DEVICE_NEEDS_RESET, 0);
        // VirtIO 1.2 section 2.1.2: DEVICE_NEEDS_RESET raises a config-change notification (bit 1).
        let mut cfg_isr = [0u8; 1];
        vpci.bar_read(VIRTIO_ISR_OFF as u64, &mut cfg_isr);
        assert_eq!(cfg_isr[0], 2);
        assert!(!backend.level(4));

        vpci.raise_irq_for_test();
        assert!(backend.level(4));
        let mut sub = [0u8; 1];
        vpci.bar_read(VIRTIO_ISR_OFF as u64 + 1, &mut sub);
        assert_eq!(sub[0], 0);
        assert!(backend.level(4));
        vpci.bar_read(VIRTIO_ISR_OFF as u64, &mut sub);
        assert_eq!(sub[0], 1);
        assert!(!backend.level(4));
    }

    #[test]
    fn config_change_notification_bumps_generation_and_raises_isr_bit1() {
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]));
        let backend = MockSpiBackend::new();
        let mux = SpiMux::new(backend.clone());
        let vpci = VirtioPciDevice::new(Box::new(StubDev { fail_queue: false }), mem, mux.line(5, 0));

        // Before DRIVER_OK: config_generation bumps, IRQ is suppressed per VirtIO spec.
        vpci.notify_config_change();
        let mut gen = [0u8; 1];
        vpci.bar_read(COMMON_CONFIG_GENERATION, &mut gen);
        assert_eq!(gen[0], 1);
        assert!(!backend.level(5));

        // Bring device to FEATURES_OK | DRIVER_OK.
        vpci.bar_write(COMMON_DRIVER_FEATURE_SELECT, &1u32.to_le_bytes());
        vpci.bar_write(COMMON_DRIVER_FEATURE, &1u32.to_le_bytes());
        vpci.bar_write(
            COMMON_DEVICE_STATUS,
            &[VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK],
        );
        vpci.bar_write(
            COMMON_DEVICE_STATUS,
            &[VIRTIO_STATUS_ACKNOWLEDGE
                | VIRTIO_STATUS_DRIVER
                | VIRTIO_STATUS_FEATURES_OK
                | VIRTIO_STATUS_DRIVER_OK],
        );

        vpci.notify_config_change();
        assert!(backend.level(5));
        vpci.bar_read(COMMON_CONFIG_GENERATION, &mut gen);
        assert_eq!(gen[0], 2);

        let mut isr = [0u8; 1];
        vpci.bar_read(VIRTIO_ISR_OFF as u64, &mut isr);
        assert_eq!(isr[0], 2);
        assert!(!backend.level(5));
    }

    #[test]
    fn bounded_notify_drains_all_requests_via_host_continuation_without_stranding() {
        use std::sync::atomic::AtomicUsize;

        struct MultiSliceDev {
            remaining: Arc<AtomicUsize>,
        }
        impl VirtioDevice for MultiSliceDev {
            fn pci_device_id(&self) -> u16 {
                PCI_DEVICE_VIRTIO_BLK
            }
            fn pci_subsystem_id(&self) -> u16 {
                0x0002
            }
            fn pci_class_code(&self) -> u32 {
                0x010000
            }
            fn features(&self) -> u64 {
                VIRTIO_F_VERSION_1 | VIRTIO_RING_F_EVENT_IDX
            }
            fn queue_max_sizes(&self) -> &[u16] {
                &[64]
            }
            fn read_config(&self, _offset: u64, data: &mut [u8]) {
                data.fill(0);
            }
            fn process_queue(
                &self,
                _q: u16,
                queue: &mut VirtQueue,
                mem: &GuestMemory,
            ) -> QueueOutcome {
                if let Ok(Some(chain)) = queue.pop_avail(mem) {
                    let _ = queue.push_used(mem, chain.head_index, 0);
                    let left = self.remaining.fetch_sub(1, Ordering::AcqRel).saturating_sub(1);
                    if left > 0 {
                        // Refill 1 more entry into avail ring to simulate burst > max_slices (64).
                        let avail_idx_gpa = RAM_BASE + 0x2002;
                        let cur = mem.load_u16_le(avail_idx_gpa, Ordering::Acquire).unwrap();
                        let ring_slot = RAM_BASE + 0x2004 + u64::from(cur % 64) * 2;
                        let _ = mem.store_u16_le(ring_slot, 0, Ordering::Release);
                        let _ = mem.store_u16_le(avail_idx_gpa, cur.wrapping_add(1), Ordering::Release);
                    }
                    return QueueOutcome {
                        raise_irq: true,
                        needs_reset: false,
                        more_pending: left > 0,
                    };
                }
                QueueOutcome::default()
            }
        }

        let total = 150usize; // > max_slices (64), forcing host continuation handoff.
        let remaining = Arc::new(AtomicUsize::new(total));
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 128 * 1024]));
        // Write valid single descriptor 0 at RAM_BASE + 0x1000.
        mem.write_slice(RAM_BASE + 0x1000, &(RAM_BASE + 0x8000).to_le_bytes())
            .unwrap();
        mem.write_slice(RAM_BASE + 0x1008, &16u32.to_le_bytes())
            .unwrap();
        mem.write_slice(RAM_BASE + 0x100c, &0u16.to_le_bytes())
            .unwrap();
        // Seed 1 entry in avail ring at RAM_BASE + 0x2000.
        mem.store_u16_le(RAM_BASE + 0x2004, 0, Ordering::Release)
            .unwrap();
        mem.store_u16_le(RAM_BASE + 0x2002, 1, Ordering::Release)
            .unwrap();

        let backend = MockSpiBackend::new();
        let mux = SpiMux::new(backend);
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(MultiSliceDev {
                remaining: Arc::clone(&remaining),
            }),
            mem,
            mux.line(6, 0),
        ));
        vpci.attach_self(&vpci);

        let feats = VIRTIO_F_VERSION_1 | VIRTIO_RING_F_EVENT_IDX;
        vpci.bar_write(COMMON_DRIVER_FEATURE_SELECT, &0u32.to_le_bytes());
        vpci.bar_write(COMMON_DRIVER_FEATURE, &(feats as u32).to_le_bytes());
        vpci.bar_write(COMMON_DRIVER_FEATURE_SELECT, &1u32.to_le_bytes());
        vpci.bar_write(COMMON_DRIVER_FEATURE, &((feats >> 32) as u32).to_le_bytes());
        vpci.bar_write(
            COMMON_DEVICE_STATUS,
            &[VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK],
        );
        vpci.bar_write(COMMON_QUEUE_DESC, &(RAM_BASE + 0x1000).to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_DRIVER, &(RAM_BASE + 0x2000).to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_DEVICE, &(RAM_BASE + 0x3000).to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_ENABLE, &1u16.to_le_bytes());
        vpci.bar_write(
            COMMON_DEVICE_STATUS,
            &[VIRTIO_STATUS_ACKNOWLEDGE
                | VIRTIO_STATUS_DRIVER
                | VIRTIO_STATUS_FEATURES_OK
                | VIRTIO_STATUS_DRIVER_OK],
        );

        // Single guest kick: must drain all 150 requests across the 64-slice bound via continuation.
        vpci.bar_write(VIRTIO_NOTIFY_OFF as u64, &0u16.to_le_bytes());
        vpci.flush();
        assert_eq!(remaining.load(Ordering::Acquire), 0);
    }

    #[test]
    fn continuation_services_multiple_deferred_queues_round_robin() {
        use std::sync::atomic::AtomicUsize;

        struct TwoQueueDev {
            rem0: Arc<AtomicUsize>,
            rem1: Arc<AtomicUsize>,
            rem0_when_q1_done: Arc<AtomicUsize>,
        }
        impl VirtioDevice for TwoQueueDev {
            fn pci_device_id(&self) -> u16 {
                PCI_DEVICE_VIRTIO_BLK
            }
            fn pci_subsystem_id(&self) -> u16 {
                0x0002
            }
            fn pci_class_code(&self) -> u32 {
                0x010000
            }
            fn features(&self) -> u64 {
                VIRTIO_F_VERSION_1 | VIRTIO_RING_F_EVENT_IDX
            }
            fn queue_max_sizes(&self) -> &[u16] {
                &[16, 16]
            }
            fn read_config(&self, _offset: u64, data: &mut [u8]) {
                data.fill(0);
            }
            fn process_queue(
                &self,
                queue_index: u16,
                q: &mut VirtQueue,
                mem: &GuestMemory,
            ) -> QueueOutcome {
                let rem = if queue_index == 0 {
                    &self.rem0
                } else {
                    &self.rem1
                };
                if let Ok(Some(chain)) = q.pop_avail(mem) {
                    let _ = q.push_used(mem, chain.head_index, 0);
                    let left = rem.fetch_sub(1, Ordering::AcqRel).saturating_sub(1);
                    if left > 0 {
                        let base = if queue_index == 0 { 0x2000u64 } else { 0x5000u64 };
                        let next_idx = q.next_avail();
                        let slot = (next_idx % 16) as u64;
                        let _ = mem.store_u16_le(
                            RAM_BASE + base + 4 + slot * 2,
                            0,
                            Ordering::Release,
                        );
                        let _ = mem.store_u16_le(
                            RAM_BASE + base + 2,
                            next_idx.wrapping_add(1),
                            Ordering::Release,
                        );
                        return QueueOutcome {
                            raise_irq: false,
                            needs_reset: false,
                            more_pending: true,
                        };
                    }
                    if queue_index == 1 {
                        self.rem0_when_q1_done
                            .store(self.rem0.load(Ordering::Acquire), Ordering::Release);
                    }
                    return QueueOutcome {
                        raise_irq: true,
                        needs_reset: false,
                        more_pending: false,
                    };
                }
                QueueOutcome::default()
            }
        }

        // Pre-seed both pending queue bits before starting the continuation worker so the worker
        // deterministically picks Queue 0 first (draining 64 of 200 -> 136 remaining and re-setting
        // bit 0) and then round-robins to Queue 1 (draining all 10 items while rem0 == 136).
        let rem0 = Arc::new(AtomicUsize::new(200));
        let rem1 = Arc::new(AtomicUsize::new(10));
        let rem0_when_q1_done = Arc::new(AtomicUsize::new(0));
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 128 * 1024]));
        for &(desc, avail) in &[(0x1000u64, 0x2000u64), (0x4000u64, 0x5000u64)] {
            mem.write_slice(RAM_BASE + desc, &(RAM_BASE + 0x8000).to_le_bytes())
                .unwrap();
            mem.write_slice(RAM_BASE + desc + 8, &16u32.to_le_bytes())
                .unwrap();
            mem.write_slice(RAM_BASE + desc + 12, &0u16.to_le_bytes())
                .unwrap();
            mem.store_u16_le(RAM_BASE + avail + 4, 0, Ordering::Release)
                .unwrap();
            mem.store_u16_le(RAM_BASE + avail + 2, 1, Ordering::Release)
                .unwrap();
        }

        let backend = MockSpiBackend::new();
        let mux = SpiMux::new(backend);
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(TwoQueueDev {
                rem0: Arc::clone(&rem0),
                rem1: Arc::clone(&rem1),
                rem0_when_q1_done: Arc::clone(&rem0_when_q1_done),
            }),
            mem,
            mux.line(7, 0),
        ));
        vpci.attach_self(&vpci);

        let feats = VIRTIO_F_VERSION_1 | VIRTIO_RING_F_EVENT_IDX;
        vpci.bar_write(COMMON_DRIVER_FEATURE_SELECT, &0u32.to_le_bytes());
        vpci.bar_write(COMMON_DRIVER_FEATURE, &(feats as u32).to_le_bytes());
        vpci.bar_write(COMMON_DRIVER_FEATURE_SELECT, &1u32.to_le_bytes());
        vpci.bar_write(COMMON_DRIVER_FEATURE, &((feats >> 32) as u32).to_le_bytes());
        vpci.bar_write(
            COMMON_DEVICE_STATUS,
            &[VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK],
        );
        for (qi, (desc, avail, used)) in [
            (0u16, (0x1000u64, 0x2000u64, 0x3000u64)),
            (1u16, (0x4000u64, 0x5000u64, 0x6000u64)),
        ] {
            vpci.bar_write(COMMON_QUEUE_SELECT, &qi.to_le_bytes());
            vpci.bar_write(COMMON_QUEUE_DESC, &(RAM_BASE + desc).to_le_bytes());
            vpci.bar_write(COMMON_QUEUE_DRIVER, &(RAM_BASE + avail).to_le_bytes());
            vpci.bar_write(COMMON_QUEUE_DEVICE, &(RAM_BASE + used).to_le_bytes());
            vpci.bar_write(COMMON_QUEUE_ENABLE, &1u16.to_le_bytes());
        }
        vpci.bar_write(
            COMMON_DEVICE_STATUS,
            &[VIRTIO_STATUS_ACKNOWLEDGE
                | VIRTIO_STATUS_DRIVER
                | VIRTIO_STATUS_FEATURES_OK
                | VIRTIO_STATUS_DRIVER_OK],
        );

        // Atomically mark both queues pending before launching the worker on bit 0.
        {
            let mut dk = vpci.deferred_kick.0.lock().unwrap();
            dk.mask = (1u64 << 0) | (1u64 << 1);
        }
        assert!(vpci.schedule_deferred_notify(0));
        vpci.flush();
        assert_eq!(rem0.load(Ordering::Acquire), 0);
        assert_eq!(rem1.load(Ordering::Acquire), 0);
        assert_eq!(
            rem0_when_q1_done.load(Ordering::Acquire),
            136,
            "queue 1 must be serviced immediately after queue 0's first 64-slice turn"
        );
    }

    #[test]
    fn queue_msix_vector_write_holds_transport_state_lock_across_msix_reconcile() {
        use crate::pci_msi::{MsiMessageSink, MsixState, PCI_MSIX_ENABLE};
        use std::os::unix::io::{FromRawFd, RawFd};
        use std::sync::atomic::AtomicBool;

        struct BindOnceSink {
            next_tok: AtomicU64,
        }
        impl MsiMessageSink for BindOnceSink {
            fn send_msi(&self, _addr: u64, _data: u32) -> bool {
                true
            }
            fn bind_msi_irqfd(
                &self,
                _fd: RawFd,
                _addr: u64,
                _data: u32,
                _devid: u32,
            ) -> Result<Option<u64>, String> {
                Ok(Some(self.next_tok.fetch_add(1, Ordering::Relaxed) + 1))
            }
            fn msi_count(&self) -> u64 {
                0
            }
        }

        struct NoopDev;
        impl VirtioDevice for NoopDev {
            fn pci_device_id(&self) -> u16 {
                0x1042
            }
            fn pci_subsystem_id(&self) -> u16 {
                2
            }
            fn pci_class_code(&self) -> u32 {
                0x010000
            }
            fn features(&self) -> u64 {
                VIRTIO_F_VERSION_1
            }
            fn queue_max_sizes(&self) -> &[u16] {
                &[16]
            }
            fn read_config(&self, _offset: u64, data: &mut [u8]) {
                data.fill(0);
            }
            fn process_queue(
                &self,
                _queue_index: u16,
                _queue: &mut VirtQueue,
                _mem: &GuestMemory,
            ) -> QueueOutcome {
                QueueOutcome::default()
            }
        }

        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]));
        let mux = SpiMux::new(MockSpiBackend::new());
        let vpci = Arc::new(VirtioPciDevice::new(Box::new(NoopDev), mem, mux.line(5, 1)));
        let sink = Arc::new(BindOnceSink {
            next_tok: AtomicU64::new(0),
        });
        let msix = Arc::new(MsixState::new(sink as Arc<dyn MsiMessageSink>));
        msix.bar_write(0, &0x0809_0040u32.to_le_bytes());
        msix.bar_write(8, &1u32.to_le_bytes());
        msix.bar_write(12, &0u32.to_le_bytes());
        msix.set_control(PCI_MSIX_ENABLE);
        vpci.attach_msix(msix);

        let mut pipes = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(pipes.as_mut_ptr()) }, 0);
        let fd_arc = Arc::new(unsafe { OwnedFd::from_raw_fd(pipes[0]) });
        let _w = unsafe { OwnedFd::from_raw_fd(pipes[1]) };

        let saw_state_locked = Arc::new(AtomicBool::new(false));
        let vpci_weak = Arc::downgrade(&vpci);
        let flag = Arc::clone(&saw_state_locked);
        vpci.attach_queue_irqfd(
            0,
            fd_arc,
            Arc::new(move |bound| {
                if bound {
                    let locked = vpci_weak
                        .upgrade()
                        .is_some_and(|dev| dev.state.try_lock().is_err());
                    flag.store(locked, Ordering::Release);
                }
            }),
        );

        vpci.bar_write_page16k(COMMON_QUEUE_SELECT, &0u16.to_le_bytes());
        vpci.bar_write_page16k(COMMON_QUEUE_MSIX_VECTOR, &0u16.to_le_bytes());
        assert!(
            saw_state_locked.load(Ordering::Acquire),
            "COMMON_QUEUE_MSIX_VECTOR must keep VirtioPciDevice::state held across msix.set_queue_vector"
        );
    }
}
