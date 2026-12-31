//! Generic ARM GICv2m MSI frame, PCIe MSI-X capability/table/PBA state,
//! and 16 KiB-page-aligned VirtIO-PCI BAR0/BAR1 layout constants.

use std::os::unix::io::{AsRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Guest physical address of the ARM GICv2m MSI frame.
/// Placed at a 64 KiB boundary between PL031 (`0x0901_0000`) and `GICR_HIGH_BASE` (`0x0a00_0000`).
pub const GICV2M_BASE: u64 = 0x0902_0000;
pub const GICV2M_SIZE: u64 = 0x0001_0000;

/// First GICv2m SPI INTID (64 = SPI 32).
pub const GICV2M_SPI_BASE_INTID: u32 = 64;
/// Number of SPIs managed by the GICv2m frame (INTIDs 64..128 fit inside `VGIC_NR_IRQS = 128`).
pub const GICV2M_SPI_COUNT: u32 = 64;

pub const GICV2M_REG_TYPER: u64 = 0x008;
pub const GICV2M_REG_SETSPI_NS: u64 = 0x040;
pub const GICV2M_REG_IIDR: u64 = 0xFCC;

/// Bit 31 (`kTypeRegisterValidMask`) alongside standard ARM GICv2m `[25:16]` base INTID
/// and `[9:0]` count in `MSI_TYPER`.
pub const GICV2M_TYPER_VALID: u32 = 1 << 31;

/// ARM Ltd JEP106 implementer ID (`0x43b`) for GICv2m `MSI_IIDR`.
const GICV2M_IIDR_ARM: u32 = 0x0000_043b;

/// 16 KiB-page-aligned VirtIO BAR0 layout for MSI-X PCIe buses (64 KiB total, 16 KiB per cap).
pub const PAGE16K_BAR0_SIZE: u64 = 0x1_0000;
pub const PAGE16K_BAR0_SIZE_MASK: u32 = !(PAGE16K_BAR0_SIZE as u32 - 1);
pub const PAGE16K_BAR0_STRIDE: u32 = 0x4000;
pub const PAGE16K_BAR0_COMMON_OFF: u32 = 0x0000;
pub const PAGE16K_BAR0_NOTIFY_OFF: u32 = 0x4000;
pub const PAGE16K_BAR0_ISR_OFF: u32 = 0x8000;
pub const PAGE16K_BAR0_DEVICE_OFF: u32 = 0xc000;

/// Dedicated 32 KiB BAR1 for PCIe MSI-X Table (`0x0000`) and PBA (`0x4000`).
pub const BAR1_MSIX_SIZE: u64 = 0x8000;
pub const BAR1_MSIX_SIZE_MASK: u32 = !(BAR1_MSIX_SIZE as u32 - 1);
pub const MSIX_PBA_OFFSET: u32 = 0x4000;
pub const MSIX_VECTORS: usize = 8;

pub const PCI_CAP_ID_MSIX: u8 = 0x11;
pub const PCI_MSIX_ENABLE: u16 = 1 << 15;
pub const PCI_MSIX_FUNC_MASK: u16 = 1 << 14;
const PCI_MSIX_TABLE_MASK_BIT: u32 = 1;

/// Backend that injects an edge-triggered GIC SPI (`spi = intid - 32`).
pub trait MsiBackend: Send + Sync {
    fn inject_msi_spi(&self, spi: u32);

    /// Optionally binds a kernel eventfd directly to edge-triggered `spi` via `KVM_IRQFD`.
    /// Returns `Ok(Some(token))` when bound in-kernel, or `Ok(None)` when unsupported.
    fn bind_spi_irqfd(&self, _fd: RawFd, _spi: u32) -> Result<Option<u64>, String> {
        Ok(None)
    }

    /// Unbinds a previously bound SPI irqfd token.
    fn unbind_spi_irqfd(&self, _fd: RawFd, _token: u64) {}
}

/// Outcome of delivering a PCIe MSI/MSI-X message to a target interrupt controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsiDeliveryStatus {
    /// Message was accepted and injected into the guest interrupt controller.
    Delivered,
    /// Message was intentionally ignored or masked by guest interrupt controller state
    /// (for example `KVM_SIGNAL_MSI == 0` for an unmapped ITS LPI or out-of-range GICv2m write).
    Blocked,
    /// Host-side delivery error (for example negative ioctl errno); callers should re-latch
    /// PBA state so the pending interrupt is not silently lost.
    Failed,
}

/// Maps a Linux `KVM_SIGNAL_MSI` return code (`> 0` delivered, `0` blocked, `< 0` host error)
/// to [`MsiDeliveryStatus`].
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[inline]
pub const fn classify_kvm_signal_msi_rc(rc: i32) -> MsiDeliveryStatus {
    if rc > 0 {
        MsiDeliveryStatus::Delivered
    } else if rc == 0 {
        MsiDeliveryStatus::Blocked
    } else {
        MsiDeliveryStatus::Failed
    }
}

/// Generic PCIe MSI/MSI-X message delivery sink (ARM GICv2m, ARM GICv3 ITS, or x86_64 `KVM_SIGNAL_MSI`).
pub trait MsiMessageSink: Send + Sync {
    fn send_msi(&self, addr: u64, data: u32) -> bool;

    /// Delivers a PCIe MSI/MSI-X message carrying the originating PCI Requester/Device ID
    /// (`(bus << 8) | (dev << 3) | func`), required by ARM GICv3 ITS.
    fn send_msi_devid(&self, addr: u64, data: u32, _devid: u32) -> bool {
        self.send_msi(addr, data)
    }

    /// Delivers an MSI/MSI-X message and distinguishes delivered, guest-blocked, and host-error
    /// outcomes.
    fn send_msi_devid_status(&self, addr: u64, data: u32, devid: u32) -> MsiDeliveryStatus {
        if self.send_msi_devid(addr, data, devid) {
            MsiDeliveryStatus::Delivered
        } else {
            MsiDeliveryStatus::Failed
        }
    }

    /// Optionally binds a kernel eventfd directly to `(addr, data, devid)` via `KVM_IRQFD`.
    /// Returns `Ok(Some(token))` when bound in-kernel, or `Ok(None)` when unsupported.
    fn bind_msi_irqfd(
        &self,
        _fd: RawFd,
        _addr: u64,
        _data: u32,
        _devid: u32,
    ) -> Result<Option<u64>, String> {
        Ok(None)
    }

    /// Unbinds a previously bound MSI irqfd token.
    fn unbind_msi_irqfd(&self, _fd: RawFd, _token: u64) {}

    fn msi_count(&self) -> u64;
}

/// Minimal ARM GICv2m MSI frame (`MSI_TYPER`, `MSI_SETSPI_NS`, `MSI_IIDR`).
pub struct Gicv2mFrame {
    base: u64,
    spi_base_intid: u32,
    spi_count: u32,
    backend: Arc<dyn MsiBackend>,
    msi_count: AtomicU64,
}

impl Gicv2mFrame {
    pub fn new(backend: Arc<dyn MsiBackend>) -> Self {
        Self {
            base: GICV2M_BASE,
            spi_base_intid: GICV2M_SPI_BASE_INTID,
            spi_count: GICV2M_SPI_COUNT,
            backend,
            msi_count: AtomicU64::new(0),
        }
    }

    #[inline]
    fn typer_value(&self) -> u32 {
        GICV2M_TYPER_VALID | ((self.spi_base_intid & 0x3ff) << 16) | (self.spi_count & 0x3ff)
    }

    pub fn read(&self, offset: u64, data: &mut [u8]) {
        let aligned = offset & !3;
        let word = match aligned {
            GICV2M_REG_TYPER => self.typer_value(),
            GICV2M_REG_IIDR => GICV2M_IIDR_ARM,
            _ => 0,
        };
        let bytes = word.to_le_bytes();
        let shift = (offset & 3) as usize;
        for (i, out) in data.iter_mut().enumerate() {
            *out = bytes.get(shift + i).copied().unwrap_or(0);
        }
    }

    pub fn write(&self, offset: u64, data: &[u8]) {
        if offset == GICV2M_REG_SETSPI_NS && (data.len() == 4 || data.len() == 2) {
            let mut raw = [0u8; 4];
            raw[..data.len()].copy_from_slice(data);
            let intid = u32::from_le_bytes(raw) & 0x3ff;
            self.trigger_intid(intid);
        }
    }

    /// Delivers a PCIe MSI/MSI-X message targeting this GICv2m frame.
    pub fn send_msi(&self, addr: u64, data: u32) -> bool {
        if addr != self.base + GICV2M_REG_SETSPI_NS {
            return false;
        }
        self.trigger_intid(data & 0x3ff)
    }

    fn trigger_intid(&self, intid: u32) -> bool {
        if intid < self.spi_base_intid || intid >= self.spi_base_intid + self.spi_count {
            return false;
        }
        self.msi_count.fetch_add(1, Ordering::Relaxed);
        self.backend.inject_msi_spi(intid - 32);
        true
    }

    #[allow(dead_code)]
    pub fn msi_count(&self) -> u64 {
        self.msi_count.load(Ordering::Relaxed)
    }
}

impl MsiMessageSink for Gicv2mFrame {
    fn send_msi(&self, addr: u64, data: u32) -> bool {
        Gicv2mFrame::send_msi(self, addr, data)
    }

    fn send_msi_devid_status(&self, addr: u64, data: u32, _devid: u32) -> MsiDeliveryStatus {
        if Gicv2mFrame::send_msi(self, addr, data) {
            MsiDeliveryStatus::Delivered
        } else {
            MsiDeliveryStatus::Blocked
        }
    }

    fn bind_msi_irqfd(
        &self,
        fd: RawFd,
        addr: u64,
        data: u32,
        _devid: u32,
    ) -> Result<Option<u64>, String> {
        if addr != self.base + GICV2M_REG_SETSPI_NS {
            return Ok(None);
        }
        let intid = data & 0x3ff;
        if intid < self.spi_base_intid || intid >= self.spi_base_intid + self.spi_count {
            return Ok(None);
        }
        self.backend.bind_spi_irqfd(fd, intid - 32)
    }

    fn unbind_msi_irqfd(&self, fd: RawFd, token: u64) {
        self.backend.unbind_spi_irqfd(fd, token);
    }

    fn msi_count(&self) -> u64 {
        Gicv2mFrame::msi_count(self)
    }
}

pub type IrqfdBoundCallback = Arc<dyn Fn(bool) + Send + Sync>;

struct QueueIrqfdEntry {
    queue_index: u16,
    fd: Arc<OwnedFd>,
    vector: u16,
    bound: Option<(u64, u64, u32)>,
    on_bound_change: IrqfdBoundCallback,
}

struct MsixInner {
    enabled: bool,
    func_mask: bool,
    irqfds_paused: bool,
    table: [[u32; 4]; MSIX_VECTORS],
    pba: u64,
    queue_irqfds: Vec<QueueIrqfdEntry>,
}

/// Serializable MSI-X capability, vector table, and PBA state for a PCI slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MsixSnapshot {
    pub enabled: bool,
    pub func_mask: bool,
    pub table: [[u32; 4]; MSIX_VECTORS],
    pub pba: u64,
}

/// Per-PCI-slot MSI-X capability, vector table, PBA, and MSI delivery state.
pub struct MsixState {
    enabled_fast: AtomicBool,
    pci_devid: u32,
    inner: Mutex<MsixInner>,
    sink: Arc<dyn MsiMessageSink>,
}

impl Drop for MsixState {
    fn drop(&mut self) {
        if let Ok(mut st) = self.inner.lock() {
            for entry in &mut st.queue_irqfds {
                if let Some((tok, _, _)) = entry.bound.take() {
                    self.sink.unbind_msi_irqfd(entry.fd.as_raw_fd(), tok);
                    (entry.on_bound_change)(false);
                }
            }
        }
    }
}

impl MsixState {
    #[allow(dead_code)]
    pub fn new(sink: Arc<dyn MsiMessageSink>) -> Self {
        Self::new_with_devid(sink, 0)
    }

    pub fn new_with_devid(sink: Arc<dyn MsiMessageSink>, pci_devid: u32) -> Self {
        let mut table = [[0u32; 4]; MSIX_VECTORS];
        for entry in &mut table {
            entry[3] = PCI_MSIX_TABLE_MASK_BIT;
        }
        Self {
            enabled_fast: AtomicBool::new(false),
            pci_devid,
            inner: Mutex::new(MsixInner {
                enabled: false,
                func_mask: false,
                irqfds_paused: false,
                table,
                pba: 0,
                queue_irqfds: Vec::new(),
            }),
            sink,
        }
    }

    #[inline]
    pub fn enabled(&self) -> bool {
        self.enabled_fast.load(Ordering::Acquire)
    }

    #[inline]
    pub fn num_vectors(&self) -> u16 {
        MSIX_VECTORS as u16
    }

    #[cfg(test)]
    pub fn pci_devid(&self) -> u32 {
        self.pci_devid
    }

    pub fn control_word(&self) -> u16 {
        let st = self.inner.lock().unwrap();
        let mut ctrl = (MSIX_VECTORS as u16) - 1;
        if st.enabled {
            ctrl |= PCI_MSIX_ENABLE;
        }
        if st.func_mask {
            ctrl |= PCI_MSIX_FUNC_MASK;
        }
        ctrl
    }

    pub fn set_control(&self, ctrl: u16) {
        let pending = {
            let mut st = self.inner.lock().unwrap();
            st.enabled = (ctrl & PCI_MSIX_ENABLE) != 0;
            st.func_mask = (ctrl & PCI_MSIX_FUNC_MASK) != 0;
            self.enabled_fast.store(st.enabled, Ordering::Release);
            self.reconcile_irqfds_locked(&mut st);
            Self::take_deliverable_pending(&mut st)
        };
        for (vec_idx, addr, data) in pending {
            self.deliver_vector_msg(vec_idx, addr, data);
        }
    }

    pub fn reset_pba(&self) {
        let mut st = self.inner.lock().unwrap();
        st.pba = 0;
        for entry in &mut st.queue_irqfds {
            entry.vector = u16::MAX;
        }
        self.reconcile_irqfds_locked(&mut st);
    }

    /// Synchronously deassigns all active queue `KVM_IRQFD` routes while paused so the
    /// kernel flushes any deferred `irqfd->inject` work items before vGIC snapshot capture,
    /// and blocks rebinding until [`Self::resume_irqfds`] is called.
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub fn pause_irqfds(&self) {
        let mut st = self.inner.lock().unwrap();
        st.irqfds_paused = true;
        self.reconcile_irqfds_locked(&mut st);
    }

    /// Re-enables and rebinds active queue `KVM_IRQFD` routes after VM resume.
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub fn resume_irqfds(&self) {
        let mut st = self.inner.lock().unwrap();
        st.irqfds_paused = false;
        self.reconcile_irqfds_locked(&mut st);
    }

    /// Attaches a kernel eventfd (such as a `vhost-vsock` call eventfd) for direct
    /// in-kernel MSI-X `KVM_IRQFD` delivery on `queue_index`.
    ///
    /// `on_bound_change` is invoked synchronously while holding `MsixState`'s internal lock
    /// so ownership transitions remain strictly ordered across concurrent vCPU updates; the
    /// callback must be non-blocking and must not acquire `VirtioPciDevice` or `MsixState` locks.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn attach_queue_irqfd(
        &self,
        queue_index: u16,
        fd: Arc<OwnedFd>,
        vector: u16,
        on_bound_change: IrqfdBoundCallback,
    ) {
        let mut st = self.inner.lock().unwrap();
        if let Some(pos) = st
            .queue_irqfds
            .iter()
            .position(|e| e.queue_index == queue_index)
        {
            let old = st.queue_irqfds.remove(pos);
            if let Some((tok, _, _)) = old.bound {
                self.sink.unbind_msi_irqfd(old.fd.as_raw_fd(), tok);
                (old.on_bound_change)(false);
            }
        }
        st.queue_irqfds.push(QueueIrqfdEntry {
            queue_index,
            fd,
            vector,
            bound: None,
            on_bound_change,
        });
        self.reconcile_irqfds_locked(&mut st);
    }

    pub fn set_queue_vector(&self, queue_index: u16, vector: u16) {
        let mut st = self.inner.lock().unwrap();
        let mut found = false;
        for entry in &mut st.queue_irqfds {
            if entry.queue_index == queue_index {
                entry.vector = vector;
                found = true;
            }
        }
        if !found {
            return;
        }
        self.reconcile_irqfds_locked(&mut st);
    }

    pub fn sync_queue_vectors(&self, vectors: &[u16]) {
        let mut st = self.inner.lock().unwrap();
        if st.queue_irqfds.is_empty() {
            return;
        }
        for entry in &mut st.queue_irqfds {
            entry.vector = vectors
                .get(entry.queue_index as usize)
                .copied()
                .unwrap_or(u16::MAX);
        }
        self.reconcile_irqfds_locked(&mut st);
    }

    fn reconcile_irqfds_locked(&self, st: &mut MsixInner) {
        for entry in &mut st.queue_irqfds {
            let desired = if !st.irqfds_paused
                && st.enabled
                && !st.func_mask
                && (entry.vector as usize) < MSIX_VECTORS
            {
                let v = entry.vector as usize;
                if (st.table[v][3] & PCI_MSIX_TABLE_MASK_BIT) == 0 {
                    let addr = ((st.table[v][1] as u64) << 32) | (st.table[v][0] as u64);
                    let data = st.table[v][2];
                    if addr != 0 {
                        Some((addr, data))
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let was_bound = entry.bound.is_some();
            if let Some((old_tok, old_addr, old_data)) = entry.bound {
                if desired == Some((old_addr, old_data)) {
                    continue;
                }
                self.sink.unbind_msi_irqfd(entry.fd.as_raw_fd(), old_tok);
                entry.bound = None;
            }

            if let Some((new_addr, new_data)) = desired {
                if let Ok(Some(tok)) = self.sink.bind_msi_irqfd(
                    entry.fd.as_raw_fd(),
                    new_addr,
                    new_data,
                    self.pci_devid,
                ) {
                    entry.bound = Some((tok, new_addr, new_data));
                }
            }

            let now_bound = entry.bound.is_some();
            if now_bound != was_bound {
                (entry.on_bound_change)(now_bound);
            }
        }
    }

    pub fn snapshot(&self) -> MsixSnapshot {
        let st = self.inner.lock().unwrap();
        MsixSnapshot {
            enabled: st.enabled,
            func_mask: st.func_mask,
            table: st.table,
            pba: st.pba,
        }
    }

    pub fn restore(&self, snap: &MsixSnapshot) {
        let mut st = self.inner.lock().unwrap();
        st.enabled = snap.enabled;
        st.func_mask = snap.func_mask;
        st.table = snap.table;
        for entry in &mut st.table {
            entry[3] &= PCI_MSIX_TABLE_MASK_BIT;
        }
        let pba_mask = if MSIX_VECTORS >= 64 {
            u64::MAX
        } else {
            (1u64 << MSIX_VECTORS) - 1
        };
        st.pba = snap.pba & pba_mask;
        self.enabled_fast.store(st.enabled, Ordering::Release);
        self.reconcile_irqfds_locked(&mut st);
    }

    fn deliver_vector_msg(&self, vec_idx: usize, addr: u64, data: u32) {
        if self
            .sink
            .send_msi_devid_status(addr, data, self.pci_devid)
            == MsiDeliveryStatus::Failed
            && vec_idx < MSIX_VECTORS
        {
            let mut st = self.inner.lock().unwrap();
            st.pba |= 1u64 << vec_idx;
        }
    }

    /// Fires MSI-X vector `vector` if MSI-X is enabled.
    /// Returns `true` when MSI-X is enabled (caller must suppress legacy INTx).
    pub fn fire(&self, vector: u16) -> bool {
        let msg = {
            let mut st = self.inner.lock().unwrap();
            if !st.enabled {
                return false;
            }
            let v = vector as usize;
            if v >= MSIX_VECTORS {
                return true;
            }
            if st.func_mask || (st.table[v][3] & PCI_MSIX_TABLE_MASK_BIT) != 0 {
                st.pba |= 1u64 << v;
                return true;
            }
            st.pba &= !(1u64 << v);
            let addr = ((st.table[v][1] as u64) << 32) | (st.table[v][0] as u64);
            let data = st.table[v][2];
            Some((v, addr, data))
        };
        if let Some((v, addr, data)) = msg {
            self.deliver_vector_msg(v, addr, data);
        }
        true
    }

    pub fn bar_read(&self, offset: u64, data: &mut [u8]) {
        let st = self.inner.lock().unwrap();
        let table_bytes = (MSIX_VECTORS * 16) as u64;
        let pba_base = MSIX_PBA_OFFSET as u64;
        if offset < table_bytes {
            for (i, byte) in data.iter_mut().enumerate() {
                let a = offset as usize + i;
                if a < MSIX_VECTORS * 16 {
                    let vec = a >> 4;
                    let word = (a >> 2) & 3;
                    let shift = (a & 3) * 8;
                    *byte = (st.table[vec][word] >> shift) as u8;
                } else {
                    *byte = 0;
                }
            }
        } else if offset >= pba_base && offset < pba_base + 8 {
            let pba_bytes = st.pba.to_le_bytes();
            let rel = (offset - pba_base) as usize;
            for (i, byte) in data.iter_mut().enumerate() {
                *byte = pba_bytes.get(rel + i).copied().unwrap_or(0);
            }
        } else {
            data.fill(0);
        }
    }

    pub fn bar_write(&self, offset: u64, data: &[u8]) {
        let table_bytes = (MSIX_VECTORS * 16) as u64;
        if offset >= table_bytes {
            return;
        }
        let pending = {
            let mut st = self.inner.lock().unwrap();
            for (i, &byte) in data.iter().enumerate() {
                let a = offset as usize + i;
                if a >= MSIX_VECTORS * 16 {
                    break;
                }
                let vec = a >> 4;
                let word = (a >> 2) & 3;
                let shift = (a & 3) * 8;
                if word < 3 {
                    let mask = !(0xffu32 << shift);
                    st.table[vec][word] = (st.table[vec][word] & mask) | ((byte as u32) << shift);
                } else if shift == 0 {
                    st.table[vec][3] = (byte as u32) & PCI_MSIX_TABLE_MASK_BIT;
                }
            }
            self.reconcile_irqfds_locked(&mut st);
            Self::take_deliverable_pending(&mut st)
        };
        for (vec_idx, addr, data) in pending {
            self.deliver_vector_msg(vec_idx, addr, data);
        }
    }

    fn take_deliverable_pending(st: &mut MsixInner) -> Vec<(usize, u64, u32)> {
        let mut out = Vec::new();
        if !st.enabled || st.func_mask || st.pba == 0 {
            return out;
        }
        for v in 0..MSIX_VECTORS {
            let bit = 1u64 << v;
            if (st.pba & bit) != 0 && (st.table[v][3] & PCI_MSIX_TABLE_MASK_BIT) == 0 {
                st.pba &= !bit;
                let addr = ((st.table[v][1] as u64) << 32) | (st.table[v][0] as u64);
                let data = st.table[v][2];
                out.push((v, addr, data));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockMsiBackend {
        spis: Mutex<Vec<u32>>,
    }

    impl MockMsiBackend {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                spis: Mutex::new(Vec::new()),
            })
        }

        fn take(&self) -> Vec<u32> {
            std::mem::take(&mut *self.spis.lock().unwrap())
        }
    }

    impl MsiBackend for MockMsiBackend {
        fn inject_msi_spi(&self, spi: u32) {
            self.spis.lock().unwrap().push(spi);
        }
    }

    #[test]
    fn gicv2m_typer_iidr_and_setspi_injection() {
        let backend = MockMsiBackend::new();
        let gicv2m = Gicv2mFrame::new(backend.clone());

        let mut buf = [0u8; 4];
        gicv2m.read(GICV2M_REG_TYPER, &mut buf);
        assert_eq!(
            u32::from_le_bytes(buf),
            GICV2M_TYPER_VALID | (GICV2M_SPI_BASE_INTID << 16) | GICV2M_SPI_COUNT
        );

        gicv2m.read(GICV2M_REG_IIDR, &mut buf);
        assert_eq!(u32::from_le_bytes(buf), GICV2M_IIDR_ARM);

        // In-range INTIDs inject SPI = intid - 32; out-of-range INTIDs are ignored.
        gicv2m.write(GICV2M_REG_SETSPI_NS, &64u32.to_le_bytes());
        gicv2m.write(GICV2M_REG_SETSPI_NS, &127u32.to_le_bytes());
        gicv2m.write(GICV2M_REG_SETSPI_NS, &63u32.to_le_bytes());
        gicv2m.write(GICV2M_REG_SETSPI_NS, &128u32.to_le_bytes());
        assert_eq!(backend.take(), vec![32, 95]);
        assert_eq!(gicv2m.msi_count(), 2);

        // Wrong target address is rejected by send_msi.
        assert!(!gicv2m.send_msi(GICV2M_BASE, 72));
        assert!(gicv2m.send_msi(GICV2M_BASE + GICV2M_REG_SETSPI_NS, 72));
        assert_eq!(backend.take(), vec![40]);
    }

    #[test]
    fn msix_table_masking_pba_and_flush_on_unmask() {
        let backend = MockMsiBackend::new();
        let gicv2m = Arc::new(Gicv2mFrame::new(backend.clone()));
        let msix = MsixState::new(gicv2m);

        // Initially disabled: fire() returns false so caller can fall back to INTx.
        assert!(!msix.enabled());
        assert!(!msix.fire(0));
        assert!(backend.take().is_empty());

        // Program vector 1 target to GICv2m SETSPI_NS with INTID 70 (SPI 38), keep masked.
        let addr = GICV2M_BASE + GICV2M_REG_SETSPI_NS;
        msix.bar_write(16, &(addr as u32).to_le_bytes());
        msix.bar_write(20, &((addr >> 32) as u32).to_le_bytes());
        msix.bar_write(24, &70u32.to_le_bytes());

        // Enable MSI-X globally while vector 1 is still masked -> PBA bit 1 latches.
        msix.set_control(PCI_MSIX_ENABLE);
        assert!(msix.enabled());
        assert!(msix.fire(1));
        assert!(backend.take().is_empty());

        let mut pba = [0u8; 8];
        msix.bar_read(MSIX_PBA_OFFSET as u64, &mut pba);
        assert_eq!(u64::from_le_bytes(pba), 1 << 1);

        // Unmask vector 1 -> deferred PBA interrupt delivers immediately and clears PBA.
        msix.bar_write(28, &0u32.to_le_bytes());
        assert_eq!(backend.take(), vec![38]);
        msix.bar_read(MSIX_PBA_OFFSET as u64, &mut pba);
        assert_eq!(u64::from_le_bytes(pba), 0);

        // Direct unmasked fire delivers immediately.
        assert!(msix.fire(1));
        assert_eq!(backend.take(), vec![38]);
    }

    #[test]
    fn msix_snapshot_and_restore_roundtrip_sanitizes_reserved_bits() {
        let backend = MockMsiBackend::new();
        let gicv2m = Arc::new(Gicv2mFrame::new(backend.clone()));
        let msix = MsixState::new(gicv2m.clone());

        let addr = GICV2M_BASE + GICV2M_REG_SETSPI_NS;
        msix.bar_write(0, &(addr as u32).to_le_bytes());
        msix.bar_write(4, &((addr >> 32) as u32).to_le_bytes());
        msix.bar_write(8, &68u32.to_le_bytes());
        msix.bar_write(12, &0u32.to_le_bytes());
        msix.set_control(PCI_MSIX_ENABLE | PCI_MSIX_FUNC_MASK);
        assert!(msix.fire(0)); // latched into PBA while func_mask is set

        let mut snap = msix.snapshot();
        assert!(snap.enabled);
        assert!(snap.func_mask);
        assert_eq!(snap.pba, 1);

        // Set reserved high bits on table vector control and PBA to verify sanitization.
        snap.table[0][3] |= 0xffff_fffe;
        snap.pba |= 1u64 << 60;

        let restored = MsixState::new(gicv2m);
        restored.restore(&snap);
        assert!(restored.enabled());
        assert_eq!(
            restored.control_word(),
            ((MSIX_VECTORS as u16) - 1) | PCI_MSIX_ENABLE | PCI_MSIX_FUNC_MASK
        );
        let clean = restored.snapshot();
        assert_eq!(clean.table[0][3], 0);
        assert_eq!(clean.pba, 1);

        // Clearing func_mask delivers the restored PBA-pending vector.
        restored.set_control(PCI_MSIX_ENABLE);
        assert_eq!(backend.take(), vec![36]);
    }

    #[test]
    fn msix_generic_message_sink_delivers_x86_lapic_msi_messages() {
        struct RecordingMessageSink {
            msgs: Mutex<Vec<(u64, u32)>>,
            count: AtomicU64,
        }
        impl MsiMessageSink for RecordingMessageSink {
            fn send_msi(&self, addr: u64, data: u32) -> bool {
                self.msgs.lock().unwrap().push((addr, data));
                self.count.fetch_add(1, Ordering::Relaxed);
                true
            }
            fn msi_count(&self) -> u64 {
                self.count.load(Ordering::Relaxed)
            }
        }

        let sink = Arc::new(RecordingMessageSink {
            msgs: Mutex::new(Vec::new()),
            count: AtomicU64::new(0),
        });
        let msix = MsixState::new(Arc::clone(&sink) as Arc<dyn MsiMessageSink>);
        // Program vector 0 with standard x86_64 LAPIC MSI address (dest APIC ID 2) and vector 0x41.
        let lapic_addr: u64 = 0xfee0_2000;
        let lapic_data: u32 = 0x0000_0041;
        msix.bar_write(0, &(lapic_addr as u32).to_le_bytes());
        msix.bar_write(4, &((lapic_addr >> 32) as u32).to_le_bytes());
        msix.bar_write(8, &lapic_data.to_le_bytes());
        msix.bar_write(12, &0u32.to_le_bytes());
        msix.set_control(PCI_MSIX_ENABLE);

        assert!(msix.fire(0));
        assert_eq!(*sink.msgs.lock().unwrap(), vec![(lapic_addr, lapic_data)]);
        assert_eq!(sink.msi_count(), 1);
    }

    #[test]
    fn msix_devid_and_queue_irqfd_lifecycle() {
        use std::os::unix::io::FromRawFd;

        #[derive(Debug, PartialEq, Eq)]
        struct BindRecord {
            fd: RawFd,
            addr: u64,
            data: u32,
            devid: u32,
            token: u64,
        }

        struct RecordingItsSink {
            msgs: Mutex<Vec<(u64, u32, u32)>>,
            binds: Mutex<Vec<BindRecord>>,
            unbinds: Mutex<Vec<(RawFd, u64)>>,
            next_tok: AtomicU64,
            count: AtomicU64,
        }
        impl MsiMessageSink for RecordingItsSink {
            fn send_msi(&self, addr: u64, data: u32) -> bool {
                self.send_msi_devid(addr, data, 0)
            }
            fn send_msi_devid(&self, addr: u64, data: u32, devid: u32) -> bool {
                self.msgs.lock().unwrap().push((addr, data, devid));
                self.count.fetch_add(1, Ordering::Relaxed);
                true
            }
            fn bind_msi_irqfd(
                &self,
                fd: RawFd,
                addr: u64,
                data: u32,
                devid: u32,
            ) -> Result<Option<u64>, String> {
                let tok = self.next_tok.fetch_add(1, Ordering::Relaxed) + 100;
                self.binds.lock().unwrap().push(BindRecord {
                    fd,
                    addr,
                    data,
                    devid,
                    token: tok,
                });
                Ok(Some(tok))
            }
            fn unbind_msi_irqfd(&self, fd: RawFd, token: u64) {
                self.unbinds.lock().unwrap().push((fd, token));
            }
            fn msi_count(&self) -> u64 {
                self.count.load(Ordering::Relaxed)
            }
        }

        let mut pipes = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(pipes.as_mut_ptr()) }, 0);
        let fd_arc = Arc::new(unsafe { OwnedFd::from_raw_fd(pipes[0]) });
        let _write_end = unsafe { OwnedFd::from_raw_fd(pipes[1]) };
        let raw_fd = fd_arc.as_raw_fd();

        let sink = Arc::new(RecordingItsSink {
            msgs: Mutex::new(Vec::new()),
            binds: Mutex::new(Vec::new()),
            unbinds: Mutex::new(Vec::new()),
            next_tok: AtomicU64::new(0),
            count: AtomicU64::new(0),
        });
        let bound_log = Arc::new(Mutex::new(Vec::<bool>::new()));
        let devid = 30u32 << 3;
        {
            let msix = MsixState::new_with_devid(Arc::clone(&sink) as Arc<dyn MsiMessageSink>, devid);
            assert_eq!(msix.pci_devid(), devid);
            let log_cb = Arc::clone(&bound_log);
            msix.attach_queue_irqfd(
                0,
                Arc::clone(&fd_arc),
                u16::MAX,
                Arc::new(move |b| log_cb.lock().unwrap().push(b)),
            );
            assert!(sink.binds.lock().unwrap().is_empty());

            // Program vector 1 with GICv3 ITS GITS_TRANSLATER address and EventID 2.
            let its_addr: u64 = 0x0809_0040;
            let event_id: u32 = 2;
            msix.bar_write(16, &(its_addr as u32).to_le_bytes());
            msix.bar_write(20, &((its_addr >> 32) as u32).to_le_bytes());
            msix.bar_write(24, &event_id.to_le_bytes());
            msix.bar_write(28, &0u32.to_le_bytes()); // unmask vector 1
            msix.set_control(PCI_MSIX_ENABLE);

            // Firing directly carries pci_devid.
            assert!(msix.fire(1));
            assert_eq!(*sink.msgs.lock().unwrap(), vec![(its_addr, event_id, devid)]);

            // Assigning queue 0 -> vector 1 binds KVM_IRQFD immediately.
            msix.set_queue_vector(0, 1);
            assert_eq!(
                *sink.binds.lock().unwrap(),
                vec![BindRecord {
                    fd: raw_fd,
                    addr: its_addr,
                    data: event_id,
                    devid,
                    token: 100,
                }]
            );
            assert_eq!(*bound_log.lock().unwrap(), vec![true]);

            // Masking vector 1 unbinds KVM_IRQFD and reports bound=false.
            msix.bar_write(28, &1u32.to_le_bytes());
            assert_eq!(*sink.unbinds.lock().unwrap(), vec![(raw_fd, 100)]);
            assert_eq!(*bound_log.lock().unwrap(), vec![true, false]);

            // Unmasking re-binds with a new token; Drop cleanly unbinds it.
            msix.bar_write(28, &0u32.to_le_bytes());
            assert_eq!(sink.binds.lock().unwrap().len(), 2);
            assert_eq!(*bound_log.lock().unwrap(), vec![true, false, true]);

            // Pausing irqfds synchronously unbinds active routes and suppresses rebinds
            // until resume_irqfds() is called.
            msix.pause_irqfds();
            assert_eq!(*sink.unbinds.lock().unwrap(), vec![(raw_fd, 100), (raw_fd, 101)]);
            assert_eq!(*bound_log.lock().unwrap(), vec![true, false, true, false]);
            msix.set_control(PCI_MSIX_ENABLE);
            assert_eq!(sink.binds.lock().unwrap().len(), 2);

            msix.resume_irqfds();
            assert_eq!(sink.binds.lock().unwrap().len(), 3);
            assert_eq!(
                *bound_log.lock().unwrap(),
                vec![true, false, true, false, true]
            );
        }
        assert_eq!(
            *sink.unbinds.lock().unwrap(),
            vec![(raw_fd, 100), (raw_fd, 101), (raw_fd, 102)]
        );
        assert_eq!(
            *bound_log.lock().unwrap(),
            vec![true, false, true, false, true, false]
        );
    }

    #[test]
    fn msix_irqfd_callback_executes_synchronously_under_lock_and_delivery_status_preserves_pba() {
        use std::os::unix::io::FromRawFd;

        struct StatusSink {
            events: Arc<Mutex<Vec<&'static str>>>,
            status: Mutex<MsiDeliveryStatus>,
            delivered_count: AtomicU64,
            next_tok: AtomicU64,
        }
        impl MsiMessageSink for StatusSink {
            fn send_msi(&self, addr: u64, data: u32) -> bool {
                self.send_msi_devid(addr, data, 0)
            }
            fn send_msi_devid(&self, addr: u64, data: u32, devid: u32) -> bool {
                self.send_msi_devid_status(addr, data, devid) == MsiDeliveryStatus::Delivered
            }
            fn send_msi_devid_status(
                &self,
                _addr: u64,
                _data: u32,
                _devid: u32,
            ) -> MsiDeliveryStatus {
                let st = *self.status.lock().unwrap();
                if st == MsiDeliveryStatus::Delivered {
                    self.delivered_count.fetch_add(1, Ordering::Relaxed);
                }
                st
            }
            fn bind_msi_irqfd(
                &self,
                _fd: RawFd,
                _addr: u64,
                _data: u32,
                _devid: u32,
            ) -> Result<Option<u64>, String> {
                let tok = self.next_tok.fetch_add(1, Ordering::Relaxed) + 1;
                self.events.lock().unwrap().push("bind");
                Ok(Some(tok))
            }
            fn unbind_msi_irqfd(&self, _fd: RawFd, _token: u64) {
                self.events.lock().unwrap().push("unbind");
            }
            fn msi_count(&self) -> u64 {
                self.delivered_count.load(Ordering::Relaxed)
            }
        }

        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::new(StatusSink {
            events: Arc::clone(&events),
            status: Mutex::new(MsiDeliveryStatus::Blocked),
            delivered_count: AtomicU64::new(0),
            next_tok: AtomicU64::new(0),
        });
        let msix = Arc::new(MsixState::new_with_devid(
            Arc::clone(&sink) as Arc<dyn MsiMessageSink>,
            8,
        ));

        // Verify on_bound_change runs synchronously before the lock is released: trying to
        // lock msix.inner from the callback must report WouldBlock, and event order must
        // strictly alternate bind -> cb_true -> unbind -> cb_false.
        let mut pipes = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(pipes.as_mut_ptr()) }, 0);
        let fd_arc = Arc::new(unsafe { OwnedFd::from_raw_fd(pipes[0]) });
        let _w = unsafe { OwnedFd::from_raw_fd(pipes[1]) };

        let ev_cb = Arc::clone(&events);
        let msix_cb = Arc::downgrade(&msix);
        msix.attach_queue_irqfd(
            0,
            fd_arc,
            0,
            Arc::new(move |bound| {
                if let Some(m) = msix_cb.upgrade() {
                    assert!(
                        m.inner.try_lock().is_err(),
                        "on_bound_change must run while MsixState::inner is held"
                    );
                }
                ev_cb
                    .lock()
                    .unwrap()
                    .push(if bound { "cb_true" } else { "cb_false" });
            }),
        );

        let its_addr: u64 = 0x0809_0040;
        msix.bar_write(0, &(its_addr as u32).to_le_bytes());
        msix.bar_write(4, &((its_addr >> 32) as u32).to_le_bytes());
        msix.bar_write(8, &1u32.to_le_bytes());
        msix.bar_write(12, &0u32.to_le_bytes());
        msix.set_control(PCI_MSIX_ENABLE);
        msix.set_control(0);
        assert_eq!(
            *events.lock().unwrap(),
            vec!["bind", "cb_true", "unbind", "cb_false"]
        );

        // Verify MsiDeliveryStatus handling on fire() and unmask flush:
        // 1. Blocked (KVM_SIGNAL_MSI == 0): not counted as delivered, does not re-latch PBA.
        msix.set_control(PCI_MSIX_ENABLE);
        assert!(msix.fire(0));
        assert_eq!(sink.msi_count(), 0);
        assert_eq!(msix.snapshot().pba, 0);

        // 2. Failed (KVM_SIGNAL_MSI < 0): re-latches PBA bit 0 so interrupt is not lost.
        *sink.status.lock().unwrap() = MsiDeliveryStatus::Failed;
        assert!(msix.fire(0));
        assert_eq!(sink.msi_count(), 0);
        assert_eq!(msix.snapshot().pba, 1);

        // 3. Subsequent delivery success (Delivered) on control write flushes PBA and increments count.
        *sink.status.lock().unwrap() = MsiDeliveryStatus::Delivered;
        msix.set_control(PCI_MSIX_ENABLE);
        assert_eq!(sink.msi_count(), 1);
        assert_eq!(msix.snapshot().pba, 0);

        // KVM_SIGNAL_MSI return code classification shared by ARM64 ITS and x86_64 LAPIC sinks.
        assert_eq!(classify_kvm_signal_msi_rc(1), MsiDeliveryStatus::Delivered);
        assert_eq!(classify_kvm_signal_msi_rc(0), MsiDeliveryStatus::Blocked);
        assert_eq!(classify_kvm_signal_msi_rc(-1), MsiDeliveryStatus::Failed);
    }
}
