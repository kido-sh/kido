use std::os::unix::io::{AsRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::boot::{PCIE_MMIO32_BASE, PCIE_MMIO32_SIZE, PCIE_MMIO64_BASE, PCIE_MMIO64_SIZE};
use crate::virtio::pci::{VirtioPciDevice, VirtioPciSnapshot};
use crate::pci_msi::{
    MsiMessageSink, MsixSnapshot, MsixState, PCI_CAP_ID_MSIX, PAGE16K_BAR0_COMMON_OFF,
    PAGE16K_BAR0_DEVICE_OFF, PAGE16K_BAR0_ISR_OFF, PAGE16K_BAR0_NOTIFY_OFF, PAGE16K_BAR0_SIZE,
    PAGE16K_BAR0_SIZE_MASK, PAGE16K_BAR0_STRIDE, BAR1_MSIX_SIZE, BAR1_MSIX_SIZE_MASK,
    MSIX_PBA_OFFSET,
};

pub const PCI_VENDOR_VIRTIO: u16 = 0x1af4;
#[cfg_attr(not(all(target_os = "macos", target_arch = "aarch64")), allow(dead_code))]
pub const PCI_VENDOR_APPLE: u16 = 0x106b;
pub const PCI_DEVICE_VIRTIO_NET: u16 = 0x1041;
pub const PCI_DEVICE_VIRTIO_BLK: u16 = 0x1042;
pub const PCI_DEVICE_VIRTIO_RNG: u16 = 0x1044;
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
pub const PCI_DEVICE_VIRTIO_INPUT: u16 = 0x1052;
pub const PCI_DEVICE_VIRTIO_VSOCK: u16 = 0x1053;
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
pub const PCI_DEVICE_VIRTIO_SOUND: u16 = 0x1059;
pub const PCI_DEVICE_VIRTIO_FS: u16 = 0x105a;
pub const PCI_DEVICE_VIRTIO_METAL: u16 = 0x1090;
pub const PCI_DEVICE_VIRTIO_NPU: u16 = 0x1091;

const HOST_BRIDGE_VENDOR: u16 = 0x1b36;
const HOST_BRIDGE_DEVICE: u16 = 0x0008;

pub const BAR0_SIZE: u64 = 0x4000;
pub const BAR0_SIZE_MASK: u32 = !(BAR0_SIZE as u32 - 1);

const PCI_COMMAND_IO: u16 = 1 << 0;
const PCI_COMMAND_MEMORY: u16 = 1 << 1;
const PCI_COMMAND_BUS_MASTER: u16 = 1 << 2;
pub const PCI_COMMAND_INTX_DISABLE: u16 = 1 << 10;
const PCI_COMMAND_WRITABLE: u16 =
    PCI_COMMAND_IO | PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER | PCI_COMMAND_INTX_DISABLE;

const PCI_STATUS_INT_STATUS: u16 = 1 << 3;
const PCI_STATUS_CAP_LIST: u16 = 1 << 4;

const PCI_CAP_ID_VNDR: u8 = 0x09;
const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;
const VIRTIO_PCI_CAP_SHARED_MEMORY_CFG: u8 = 8;

const PCI_BAR_MEM64_PREFETCH: u32 = 0x0c;

pub trait ShmRegionMapper: Send + Sync {
    fn map(&self, gpa: u64) -> Result<(), String>;
    fn unmap(&self);
}

/// Hypervisor MMIO ioeventfd registration backend for VirtIO queue notify doorbells.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub trait QueueNotifyIoevent: Send + Sync {
    fn register_mmio(&self, gpa: u64, fd: RawFd) -> Result<(), String>;
    fn unregister_mmio(&self, gpa: u64, fd: RawFd) -> Result<(), String>;
}

/// Queue notify doorbell offload configuration bound to a VirtIO PCI slot's BAR0.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct SlotNotifyIoevent {
    pub queue_index: u16,
    pub event_fd: Arc<OwnedFd>,
    pub backend: Arc<dyn QueueNotifyIoevent>,
}

pub struct ShmBarConfig {
    pub size: u64,
    pub bar_size: u64,
    pub mmio64_base: u64,
    pub mmio64_size: u64,
    pub mapper: Arc<dyn ShmRegionMapper>,
}

impl ShmBarConfig {
    #[allow(dead_code)]
    pub fn new(size: u64, mapper: Arc<dyn ShmRegionMapper>) -> Result<Self, String> {
        Self::new_in_window(size, PCIE_MMIO64_BASE, PCIE_MMIO64_SIZE, mapper)
    }

    pub fn new_in_window(
        size: u64,
        mmio64_base: u64,
        mmio64_size: u64,
        mapper: Arc<dyn ShmRegionMapper>,
    ) -> Result<Self, String> {
        if size == 0 || (size & 0x3fff) != 0 {
            return Err(format!("SHM size {size:#x} must be non-zero and 16 KiB aligned"));
        }
        let bar_size = size
            .checked_next_power_of_two()
            .ok_or_else(|| format!("SHM size {size:#x} overflows power-of-two BAR"))?
            .max(64 * 1024 * 1024);
        if bar_size > mmio64_size {
            return Err(format!(
                "SHM BAR size {bar_size:#x} exceeds 64-bit PCIe window {mmio64_size:#x}"
            ));
        }
        Ok(Self {
            size,
            bar_size,
            mmio64_base,
            mmio64_size,
            mapper,
        })
    }
}

pub const VIRTIO_COMMON_OFF: u32 = 0x0000;
pub const VIRTIO_COMMON_LEN: u32 = 0x0040;
pub const VIRTIO_ISR_OFF: u32 = 0x1000;
pub const VIRTIO_ISR_LEN: u32 = 0x0004;
pub const VIRTIO_DEVICE_OFF: u32 = 0x2000;
pub const VIRTIO_DEVICE_LEN: u32 = 0x0100;
pub const VIRTIO_NOTIFY_OFF: u32 = 0x3000;
pub const VIRTIO_NOTIFY_LEN: u32 = 0x1000;
pub const VIRTIO_NOTIFY_MULT: u32 = 4;

#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
pub fn pci_intx_spi(dev: u8, pin: u8) -> u32 {
    3 + (((dev as u32) + (pin as u32).saturating_sub(1)) % 4)
}

fn write_le16(buf: &mut [u8; 256], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

fn write_le32(buf: &mut [u8; 256], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

fn read_le16(buf: &[u8; 256], off: usize) -> u16 {
    u16::from_le_bytes(buf[off..off + 2].try_into().unwrap())
}

fn read_le32(buf: &[u8; 256], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

struct HostBridge {
    config: Mutex<[u8; 256]>,
}

impl HostBridge {
    fn new() -> Self {
        let mut cfg = [0u8; 256];
        write_le16(&mut cfg, 0x00, HOST_BRIDGE_VENDOR);
        write_le16(&mut cfg, 0x02, HOST_BRIDGE_DEVICE);
        cfg[0x0b] = 0x06; // Bridge / Host bridge (0x060000)
        cfg[0x0e] = 0x00; // Type 0 header
        Self {
            config: Mutex::new(cfg),
        }
    }

    fn read(&self, reg: usize, data: &mut [u8]) {
        if reg >= 256 {
            data.fill(0);
            return;
        }
        let cfg = self.config.lock().unwrap();
        for (i, byte) in data.iter_mut().enumerate() {
            let idx = reg + i;
            *byte = if idx < 256 { cfg[idx] } else { 0 };
        }
    }

    fn write(&self, reg: usize, data: &[u8]) {
        if reg >= 256 {
            return;
        }
        let mut cfg = self.config.lock().unwrap();
        let mut cmd = read_le16(&cfg, 0x04);
        let mut cmd_bytes = cmd.to_le_bytes();
        let mut cmd_touched = false;
        for (i, &byte) in data.iter().enumerate() {
            let idx = reg + i;
            if idx == 0x04 || idx == 0x05 {
                cmd_bytes[idx - 0x04] = byte;
                cmd_touched = true;
            }
        }
        if cmd_touched {
            cmd = u16::from_le_bytes(cmd_bytes) & PCI_COMMAND_WRITABLE;
            write_le16(&mut cfg, 0x04, cmd);
        }
    }
}

/// Generic MMIO PCIe function interface for non-VirtIO PCI devices (e.g. xHCI).
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
pub trait PciMmioDevice: Send + Sync {
    fn pci_vendor_id(&self) -> u16;
    fn pci_device_id(&self) -> u16;
    fn pci_subsystem_vendor_id(&self) -> u16;
    fn pci_subsystem_id(&self) -> u16;
    fn pci_class_code(&self) -> u32;
    fn pci_revision_id(&self) -> u8;
    fn bar0_size(&self) -> u64;
    fn bar0_read(&self, offset: u64, data: &mut [u8]);
    fn bar0_write(&self, offset: u64, data: &[u8]);
    fn init_extra_config(&self, _cfg: &mut [u8; 256]) {}
    fn write_extra_config(&self, _cfg: &mut [u8; 256], _idx: usize, _byte: u8) -> bool {
        false
    }
    fn attach_msix(&self, msix: Arc<MsixState>);
    fn set_bus_master(&self, enabled: bool);
    fn set_intx_disabled(&self, disabled: bool);
    fn isr_pending(&self) -> bool;
    fn flush(&self) {}
}

enum PciSlotDevice {
    Virtio(Arc<VirtioPciDevice>),
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    Generic(Arc<dyn PciMmioDevice>),
}

impl PciSlotDevice {
    fn pci_device_id(&self) -> u16 {
        match self {
            PciSlotDevice::Virtio(v) => v.pci_device_id(),
            PciSlotDevice::Generic(g) => g.pci_device_id(),
        }
    }

    fn isr_pending(&self) -> bool {
        match self {
            PciSlotDevice::Virtio(v) => v.isr_pending(),
            PciSlotDevice::Generic(g) => g.isr_pending(),
        }
    }

    fn set_intx_disabled(&self, disabled: bool) {
        match self {
            PciSlotDevice::Virtio(v) => v.set_intx_disabled(disabled),
            PciSlotDevice::Generic(g) => g.set_intx_disabled(disabled),
        }
    }

    fn set_bus_master(&self, enabled: bool) {
        match self {
            PciSlotDevice::Virtio(v) => v.set_bus_master(enabled),
            PciSlotDevice::Generic(g) => g.set_bus_master(enabled),
        }
    }

    fn flush(&self) {
        match self {
            PciSlotDevice::Virtio(v) => v.flush(),
            PciSlotDevice::Generic(g) => g.flush(),
        }
    }
}

struct PciSlot {
    dev_num: u8,
    config: Mutex<[u8; 256]>,
    active_bar0: AtomicU64,
    active_bar1: AtomicU64,
    active_bar4: AtomicU64,
    bar4_probing: Mutex<bool>,
    mmio32_base: u64,
    mmio32_size: u64,
    msix: Option<Arc<MsixState>>,
    shm: Option<ShmBarConfig>,
    notify_ioevents: Vec<(SlotNotifyIoevent, Mutex<Option<u64>>)>,
    device: PciSlotDevice,
}

impl Drop for PciSlot {
    fn drop(&mut self) {
        for (ioev, reg_mu) in &self.notify_ioevents {
            if let Ok(mut reg) = reg_mu.lock() {
                if let Some(old_gpa) = reg.take() {
                    let _ = ioev.backend.unregister_mmio(old_gpa, ioev.event_fd.as_raw_fd());
                }
            }
        }
    }
}

impl PciSlot {
    fn new(
        dev_num: u8,
        virtio: Arc<VirtioPciDevice>,
        shm: Option<ShmBarConfig>,
        notify_ioevents: Vec<SlotNotifyIoevent>,
        msix: Option<Arc<MsixState>>,
        mmio32_base: u64,
        mmio32_size: u64,
    ) -> Self {
        let mut cfg = [0u8; 256];
        write_le16(&mut cfg, 0x00, virtio.pci_vendor_id());
        write_le16(&mut cfg, 0x02, virtio.pci_device_id());
        write_le16(&mut cfg, 0x04, 0x0000);
        write_le16(&mut cfg, 0x06, PCI_STATUS_CAP_LIST);
        cfg[0x08] = 0x01; // Revision ID >= 1 for Modern VirtIO 1.0
        let class = virtio.pci_class_code();
        cfg[0x09] = (class & 0xff) as u8;
        cfg[0x0a] = ((class >> 8) & 0xff) as u8;
        cfg[0x0b] = ((class >> 16) & 0xff) as u8;
        cfg[0x0e] = 0x00; // Single-function Type 0
        // BAR0..BAR5 initially 0 (probed & placed by guest PCI configurator); BAR4 marks 64-bit prefetchable when SHM is present.
        if shm.is_some() {
            write_le32(&mut cfg, 0x20, PCI_BAR_MEM64_PREFETCH);
        }
        write_le16(&mut cfg, 0x2c, virtio.pci_subsystem_vendor_id());
        write_le16(&mut cfg, 0x2e, virtio.pci_subsystem_id());
        cfg[0x34] = 0x40; // Capabilities pointer
        cfg[0x3c] = 0x00; // Interrupt line (RW)
        cfg[0x3d] = 0x01; // INTA#

        virtio.attach_self(&virtio);
        if let Some(ref msix_state) = msix {
            virtio.attach_msix(Arc::clone(msix_state));
            // Cap 0 @ 0x40: MSI-X (len 12, next 0x50; Table in BAR1+0x0000, PBA in BAR1+0x4000)
            cfg[0x40] = PCI_CAP_ID_MSIX;
            cfg[0x41] = 0x50;
            write_le16(&mut cfg, 0x42, msix_state.control_word());
            write_le32(&mut cfg, 0x44, 0x0000_0001);
            write_le32(&mut cfg, 0x48, MSIX_PBA_OFFSET | 1);

            // Cap 1..4 @ 0x50..0x90: 16 KiB-aligned VirtIO 1.0 caps in BAR0
            Self::write_virtio_cap(
                &mut cfg,
                0x50,
                0x60,
                16,
                VIRTIO_PCI_CAP_COMMON_CFG,
                0,
                PAGE16K_BAR0_COMMON_OFF,
                PAGE16K_BAR0_STRIDE,
            );
            Self::write_virtio_cap(
                &mut cfg,
                0x60,
                0x74,
                20,
                VIRTIO_PCI_CAP_NOTIFY_CFG,
                0,
                PAGE16K_BAR0_NOTIFY_OFF,
                PAGE16K_BAR0_STRIDE,
            );
            write_le32(&mut cfg, 0x60 + 16, VIRTIO_NOTIFY_MULT);
            Self::write_virtio_cap(
                &mut cfg,
                0x74,
                0x84,
                16,
                VIRTIO_PCI_CAP_ISR_CFG,
                0,
                PAGE16K_BAR0_ISR_OFF,
                PAGE16K_BAR0_STRIDE,
            );
            Self::write_virtio_cap(
                &mut cfg,
                0x84,
                if shm.is_some() { 0x94 } else { 0x00 },
                16,
                VIRTIO_PCI_CAP_DEVICE_CFG,
                0,
                PAGE16K_BAR0_DEVICE_OFF,
                PAGE16K_BAR0_STRIDE,
            );
            if let Some(ref sc) = shm {
                Self::write_virtio_cap(
                    &mut cfg,
                    0x94,
                    0x00,
                    24,
                    VIRTIO_PCI_CAP_SHARED_MEMORY_CFG,
                    4,
                    0,
                    sc.size as u32,
                );
                write_le32(&mut cfg, 0x94 + 16, 0);
                write_le32(&mut cfg, 0x94 + 20, (sc.size >> 32) as u32);
            }
        } else {
            // Cap 1 @ 0x40: COMMON_CFG (len 16, next 0x50)
            Self::write_virtio_cap(
                &mut cfg,
                0x40,
                0x50,
                16,
                VIRTIO_PCI_CAP_COMMON_CFG,
                0,
                VIRTIO_COMMON_OFF,
                VIRTIO_COMMON_LEN,
            );
            // Cap 2 @ 0x50: NOTIFY_CFG (len 20, next 0x64)
            Self::write_virtio_cap(
                &mut cfg,
                0x50,
                0x64,
                20,
                VIRTIO_PCI_CAP_NOTIFY_CFG,
                0,
                VIRTIO_NOTIFY_OFF,
                VIRTIO_NOTIFY_LEN,
            );
            write_le32(&mut cfg, 0x50 + 16, VIRTIO_NOTIFY_MULT);
            // Cap 3 @ 0x64: ISR_CFG (len 16, next 0x74)
            Self::write_virtio_cap(
                &mut cfg,
                0x64,
                0x74,
                16,
                VIRTIO_PCI_CAP_ISR_CFG,
                0,
                VIRTIO_ISR_OFF,
                VIRTIO_ISR_LEN,
            );
            // Cap 4 @ 0x74: DEVICE_CFG (len 16, next 0x84 if SHM else 0x00)
            Self::write_virtio_cap(
                &mut cfg,
                0x74,
                if shm.is_some() { 0x84 } else { 0x00 },
                16,
                VIRTIO_PCI_CAP_DEVICE_CFG,
                0,
                VIRTIO_DEVICE_OFF,
                VIRTIO_DEVICE_LEN,
            );
            if let Some(ref sc) = shm {
                // Cap 5 @ 0x84: SHARED_MEMORY_CFG (virtio_pci_cap64, len 24, bar=4, id=0)
                Self::write_virtio_cap(
                    &mut cfg,
                    0x84,
                    0x00,
                    24,
                    VIRTIO_PCI_CAP_SHARED_MEMORY_CFG,
                    4,
                    0,
                    sc.size as u32,
                );
                write_le32(&mut cfg, 0x84 + 16, 0);
                write_le32(&mut cfg, 0x84 + 20, (sc.size >> 32) as u32);
            }
        }

        virtio.set_bus_master(false);
        Self {
            dev_num,
            config: Mutex::new(cfg),
            active_bar0: AtomicU64::new(0),
            active_bar1: AtomicU64::new(0),
            active_bar4: AtomicU64::new(0),
            bar4_probing: Mutex::new(false),
            mmio32_base,
            mmio32_size,
            msix,
            shm,
            notify_ioevents: notify_ioevents
                .into_iter()
                .map(|ioev| (ioev, Mutex::new(None)))
                .collect(),
            device: PciSlotDevice::Virtio(virtio),
        }
    }

    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    fn new_generic(
        dev_num: u8,
        dev: Arc<dyn PciMmioDevice>,
        msix: Option<Arc<MsixState>>,
        mmio32_base: u64,
        mmio32_size: u64,
    ) -> Self {
        let mut cfg = [0u8; 256];
        write_le16(&mut cfg, 0x00, dev.pci_vendor_id());
        write_le16(&mut cfg, 0x02, dev.pci_device_id());
        write_le16(&mut cfg, 0x04, 0x0000);
        write_le16(
            &mut cfg,
            0x06,
            if msix.is_some() { PCI_STATUS_CAP_LIST } else { 0 },
        );
        cfg[0x08] = dev.pci_revision_id();
        let class = dev.pci_class_code();
        cfg[0x09] = (class & 0xff) as u8;
        cfg[0x0a] = ((class >> 8) & 0xff) as u8;
        cfg[0x0b] = ((class >> 16) & 0xff) as u8;
        cfg[0x0e] = 0x00; // Single-function Type 0
        write_le16(&mut cfg, 0x2c, dev.pci_subsystem_vendor_id());
        write_le16(&mut cfg, 0x2e, dev.pci_subsystem_id());
        cfg[0x3c] = 0x00; // Interrupt line (RW)
        cfg[0x3d] = 0x01; // INTA#
        dev.init_extra_config(&mut cfg);

        if let Some(ref msix_state) = msix {
            dev.attach_msix(Arc::clone(msix_state));
            cfg[0x34] = 0x40;
            // Cap 0 @ 0x40: MSI-X (len 12, next 0x00; Table in BAR1+0x0000, PBA in BAR1+0x4000)
            cfg[0x40] = PCI_CAP_ID_MSIX;
            cfg[0x41] = 0x00;
            write_le16(&mut cfg, 0x42, msix_state.control_word());
            write_le32(&mut cfg, 0x44, 0x0000_0001);
            write_le32(&mut cfg, 0x48, MSIX_PBA_OFFSET | 1);
        }

        dev.set_bus_master(false);
        Self {
            dev_num,
            config: Mutex::new(cfg),
            active_bar0: AtomicU64::new(0),
            active_bar1: AtomicU64::new(0),
            active_bar4: AtomicU64::new(0),
            bar4_probing: Mutex::new(false),
            mmio32_base,
            mmio32_size,
            msix,
            shm: None,
            notify_ioevents: Vec::new(),
            device: PciSlotDevice::Generic(dev),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn write_virtio_cap(
        cfg: &mut [u8; 256],
        off: usize,
        next: u8,
        len: u8,
        cfg_type: u8,
        bar: u8,
        bar_offset: u32,
        bar_len: u32,
    ) {
        cfg[off] = PCI_CAP_ID_VNDR;
        cfg[off + 1] = next;
        cfg[off + 2] = len;
        cfg[off + 3] = cfg_type;
        cfg[off + 4] = bar;
        cfg[off + 5] = 0;
        cfg[off + 6] = 0;
        cfg[off + 7] = 0;
        write_le32(cfg, off + 8, bar_offset);
        write_le32(cfg, off + 12, bar_len);
    }

    fn bar0_size(&self) -> u64 {
        match self.device {
            PciSlotDevice::Virtio(_) => {
                if self.msix.is_some() {
                    PAGE16K_BAR0_SIZE
                } else {
                    BAR0_SIZE
                }
            }
            PciSlotDevice::Generic(ref dev) => dev.bar0_size(),
        }
    }

    fn bar0_mask(&self) -> u32 {
        match self.device {
            PciSlotDevice::Virtio(_) => {
                if self.msix.is_some() {
                    PAGE16K_BAR0_SIZE_MASK
                } else {
                    BAR0_SIZE_MASK
                }
            }
            PciSlotDevice::Generic(ref dev) => !(dev.bar0_size() as u32 - 1),
        }
    }

    fn update_active_bar0(&self, cfg: &[u8; 256]) {
        let cmd = read_le16(cfg, 0x04);
        let mem_enabled = (cmd & PCI_COMMAND_MEMORY) != 0;
        let bus_master = (cmd & PCI_COMMAND_BUS_MASTER) != 0;
        let bar0 = read_le32(cfg, 0x10);
        let bar_u64 = bar0 as u64;
        let bar_size = self.bar0_size();
        let in_window = bar0 != self.bar0_mask()
            && bar_u64 >= self.mmio32_base
            && bar_u64
                .checked_add(bar_size)
                .is_some_and(|end| end <= self.mmio32_base + self.mmio32_size);
        let active = if mem_enabled && in_window { bar_u64 } else { 0 };
        self.active_bar0.store(active, Ordering::Release);
        let notify_base = if self.msix.is_some() {
            PAGE16K_BAR0_NOTIFY_OFF as u64
        } else {
            VIRTIO_NOTIFY_OFF as u64
        };
        let ioevent_active = active != 0 && bus_master;
        for (ioev, reg_mu) in &self.notify_ioevents {
            let desired = if ioevent_active {
                active
                    .checked_add(notify_base)
                    .and_then(|v| v.checked_add((ioev.queue_index as u64) * (VIRTIO_NOTIFY_MULT as u64)))
            } else {
                None
            };
            let mut reg = reg_mu.lock().unwrap();
            if *reg != desired {
                if let Some(old_gpa) = *reg {
                    if let Err(e) = ioev.backend.unregister_mmio(old_gpa, ioev.event_fd.as_raw_fd()) {
                        eprintln!(
                            "kido-vmm: slot {} queue {} ioeventfd deassign failed at {old_gpa:#x} ({e})",
                            self.dev_num, ioev.queue_index
                        );
                        continue;
                    }
                    *reg = None;
                }
                if let Some(new_gpa) = desired {
                    if let Err(e) = ioev.backend.register_mmio(new_gpa, ioev.event_fd.as_raw_fd()) {
                        eprintln!(
                            "kido-vmm: slot {} queue {} ioeventfd unavailable at {new_gpa:#x} ({e}); falling back to MMIO",
                            self.dev_num, ioev.queue_index
                        );
                    } else {
                        *reg = Some(new_gpa);
                    }
                }
            }
        }
    }

    fn update_active_bar1(&self, cfg: &[u8; 256]) {
        if self.msix.is_none() {
            return;
        }
        let cmd = read_le16(cfg, 0x04);
        let mem_enabled = (cmd & PCI_COMMAND_MEMORY) != 0;
        let bar1 = read_le32(cfg, 0x14);
        let bar_u64 = bar1 as u64;
        let in_window = bar1 != BAR1_MSIX_SIZE_MASK
            && bar_u64 >= self.mmio32_base
            && bar_u64
                .checked_add(BAR1_MSIX_SIZE)
                .is_some_and(|end| end <= self.mmio32_base + self.mmio32_size);
        let active = if mem_enabled && in_window { bar_u64 } else { 0 };
        self.active_bar1.store(active, Ordering::Release);
    }

    fn update_active_bar4(&self, cfg: &[u8; 256]) {
        let Some(ref sc) = self.shm else {
            return;
        };
        let cmd = read_le16(cfg, 0x04);
        let mem_enabled = (cmd & PCI_COMMAND_MEMORY) != 0;
        if mem_enabled && *self.bar4_probing.lock().unwrap() {
            return;
        }
        let lo = read_le32(cfg, 0x20);
        let hi = read_le32(cfg, 0x24);
        let mask = !(sc.bar_size - 1);
        let probe_lo = ((mask as u32) & !0x0f) | PCI_BAR_MEM64_PREFETCH;
        let probe_hi = (mask >> 32) as u32;
        let gpa = ((hi as u64) << 32) | ((lo & !0x0f) as u64);
        let not_probe = !(lo == probe_lo && hi == probe_hi);
        let in_window = not_probe
            && gpa >= sc.mmio64_base
            && (gpa & (sc.bar_size - 1)) == 0
            && gpa
                .checked_add(sc.bar_size)
                .is_some_and(|end| end <= sc.mmio64_base + sc.mmio64_size);
        let desired = if mem_enabled && in_window { gpa } else { 0 };
        let prev = self.active_bar4.load(Ordering::Acquire);
        if desired == prev {
            return;
        }
        if desired != 0 {
            match sc.mapper.map(desired) {
                Ok(()) => self.active_bar4.store(desired, Ordering::Release),
                Err(e) => {
                    eprintln!("kido-vmm: failed to map BAR4 SHM at {desired:#x}: {e}");
                    self.active_bar4.store(0, Ordering::Release);
                }
            }
        } else {
            sc.mapper.unmap();
            self.active_bar4.store(0, Ordering::Release);
        }
    }

    fn config_read(&self, reg: usize, data: &mut [u8]) {
        if reg >= 256 {
            data.fill(0);
            return;
        }
        let mut cfg = self.config.lock().unwrap();
        let msix_enabled = self.msix.as_ref().is_some_and(|m| m.enabled());
        let has_cap_list = match self.device {
            PciSlotDevice::Virtio(_) => true,
            PciSlotDevice::Generic(_) => self.msix.is_some(),
        };
        let mut status = if has_cap_list { PCI_STATUS_CAP_LIST } else { 0 };
        if self.device.isr_pending() && !msix_enabled {
            status |= PCI_STATUS_INT_STATUS;
        }
        write_le16(&mut cfg, 0x06, status);
        if let Some(ref msix_state) = self.msix {
            write_le16(&mut cfg, 0x42, msix_state.control_word());
        }
        for (i, byte) in data.iter_mut().enumerate() {
            let idx = reg + i;
            *byte = if idx < 256 { cfg[idx] } else { 0 };
        }
    }

    fn config_write(&self, reg: usize, data: &[u8]) {
        if reg >= 256 {
            return;
        }
        let mut pending_msix_ctrl: Option<u16> = None;
        {
            let mut cfg = self.config.lock().unwrap();
            let mut cmd_bytes = read_le16(&cfg, 0x04).to_le_bytes();
            let mut bar0_bytes = read_le32(&cfg, 0x10).to_le_bytes();
            let mut bar1_bytes = read_le32(&cfg, 0x14).to_le_bytes();
            let mut bar4_bytes = read_le32(&cfg, 0x20).to_le_bytes();
            let mut bar5_bytes = read_le32(&cfg, 0x24).to_le_bytes();
            let mut msix_ctrl_bytes = self
                .msix
                .as_ref()
                .map_or([0u8; 2], |m| m.control_word().to_le_bytes());
            let mut cmd_touched = false;
            let mut bar0_touched = false;
            let mut bar1_touched = false;
            let mut bar4_touched = false;
            let mut bar5_touched = false;
            let mut msix_ctrl_touched = false;

            for (i, &byte) in data.iter().enumerate() {
                let idx = reg + i;
                match idx {
                    0x04 | 0x05 => {
                        cmd_bytes[idx - 0x04] = byte;
                        cmd_touched = true;
                    }
                    0x0c => {
                        // Cache line size (RW)
                        cfg[idx] = byte;
                    }
                    0x10..=0x13 => {
                        bar0_bytes[idx - 0x10] = byte;
                        bar0_touched = true;
                    }
                    0x14..=0x17 if self.msix.is_some() => {
                        bar1_bytes[idx - 0x14] = byte;
                        bar1_touched = true;
                    }
                    0x20..=0x23 if self.shm.is_some() => {
                        bar4_bytes[idx - 0x20] = byte;
                        bar4_touched = true;
                    }
                    0x24..=0x27 if self.shm.is_some() => {
                        bar5_bytes[idx - 0x24] = byte;
                        bar5_touched = true;
                    }
                    0x3c => {
                        // Interrupt line (RW)
                        cfg[idx] = byte;
                    }
                    0x42 | 0x43 if self.msix.is_some() => {
                        msix_ctrl_bytes[idx - 0x42] = byte;
                        msix_ctrl_touched = true;
                    }
                    _ => {
                        if let PciSlotDevice::Generic(ref dev) = self.device {
                            let _ = dev.write_extra_config(&mut cfg, idx, byte);
                        }
                    }
                }
            }

            if cmd_touched {
                let cmd = u16::from_le_bytes(cmd_bytes) & PCI_COMMAND_WRITABLE;
                write_le16(&mut cfg, 0x04, cmd);
                let intx_disabled = (cmd & PCI_COMMAND_INTX_DISABLE) != 0;
                let bus_master = (cmd & PCI_COMMAND_BUS_MASTER) != 0;
                self.device.set_intx_disabled(intx_disabled);
                if bus_master {
                    self.device.set_bus_master(true);
                    self.update_active_bar0(&cfg);
                } else {
                    self.update_active_bar0(&cfg);
                    self.device.set_bus_master(false);
                }
                self.update_active_bar1(&cfg);
                self.update_active_bar4(&cfg);
            }

            if bar0_touched {
                let raw = u32::from_le_bytes(bar0_bytes);
                let masked = raw & self.bar0_mask();
                write_le32(&mut cfg, 0x10, masked);
                self.update_active_bar0(&cfg);
            }

            if bar1_touched && self.msix.is_some() {
                let raw = u32::from_le_bytes(bar1_bytes);
                let masked = raw & BAR1_MSIX_SIZE_MASK;
                write_le32(&mut cfg, 0x14, masked);
                self.update_active_bar1(&cfg);
            }

            if bar4_touched || bar5_touched {
                if let Some(ref sc) = self.shm {
                    let mask = !(sc.bar_size - 1);
                    if bar4_touched {
                        let raw = u32::from_le_bytes(bar4_bytes);
                        *self.bar4_probing.lock().unwrap() = (raw & !0x0f) == 0xffff_fff0;
                        let masked = ((raw & (mask as u32)) & !0x0f) | PCI_BAR_MEM64_PREFETCH;
                        write_le32(&mut cfg, 0x20, masked);
                    }
                    if bar5_touched {
                        let raw = u32::from_le_bytes(bar5_bytes);
                        if raw != 0xffff_ffff {
                            let lo = read_le32(&cfg, 0x20);
                            let probe_lo = ((mask as u32) & !0x0f) | PCI_BAR_MEM64_PREFETCH;
                            if lo != probe_lo {
                                *self.bar4_probing.lock().unwrap() = false;
                            }
                        }
                        let masked = raw & ((mask >> 32) as u32);
                        write_le32(&mut cfg, 0x24, masked);
                    }
                    self.update_active_bar4(&cfg);
                }
            }

            if msix_ctrl_touched {
                pending_msix_ctrl = Some(u16::from_le_bytes(msix_ctrl_bytes));
            }
        }
        if let (Some(ref msix_state), Some(ctrl)) = (&self.msix, pending_msix_ctrl) {
            msix_state.set_control(ctrl);
        }
    }
}

pub struct PciBus {
    host_bridge: HostBridge,
    slots: Vec<PciSlot>,
    mmio32_base: u64,
    mmio32_size: u64,
    msix_sink: Option<Arc<dyn MsiMessageSink>>,
    hide_host_bridge: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PciSlotSnapshot {
    pub dev_num: u8,
    pub pci_device_id: u16,
    pub config: [u8; 256],
    pub virtio: VirtioPciSnapshot,
    pub msix: Option<MsixSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PciBusSnapshot {
    pub host_bridge_config: [u8; 256],
    pub slots: Vec<PciSlotSnapshot>,
}

impl PciBus {
    pub fn snapshot(&self) -> Result<PciBusSnapshot, String> {
        let host_bridge_config = *self.host_bridge.config.lock().unwrap();
        let mut slots = Vec::with_capacity(self.slots.len());
        for slot in &self.slots {
            let PciSlotDevice::Virtio(ref virtio) = slot.device else {
                return Err(format!(
                    "cannot snapshot PCI slot {} with non-VirtIO PCI device {:#06x}",
                    slot.dev_num,
                    slot.device.pci_device_id()
                ));
            };
            if slot.shm.is_some()
                && !virtio.is_dormant()
                && virtio.pci_device_id() != PCI_DEVICE_VIRTIO_METAL
            {
                return Err(format!(
                    "cannot snapshot PCI slot {} with active shared memory BAR",
                    slot.dev_num
                ));
            }
            if virtio.pci_device_id() == PCI_DEVICE_VIRTIO_FS {
                return Err(format!(
                    "cannot snapshot PCI slot {} with live virtio-fs share",
                    slot.dev_num
                ));
            }
            let config = *slot.config.lock().unwrap();
            slots.push(PciSlotSnapshot {
                dev_num: slot.dev_num,
                pci_device_id: virtio.pci_device_id(),
                config,
                virtio: virtio.snapshot()?,
                msix: slot.msix.as_ref().map(|m| m.snapshot()),
            });
        }
        Ok(PciBusSnapshot {
            host_bridge_config,
            slots,
        })
    }

    pub fn restore(&self, snap: &PciBusSnapshot) -> Result<(), String> {
        if snap.slots.len() != self.slots.len() {
            return Err(format!(
                "PCI slot count mismatch: snapshot has {}, VM has {}",
                snap.slots.len(),
                self.slots.len()
            ));
        }
        for (slot, ss) in self.slots.iter().zip(snap.slots.iter()) {
            let PciSlotDevice::Virtio(ref virtio) = slot.device else {
                return Err(format!(
                    "cannot restore PCI slot {} with non-VirtIO PCI device {:#06x}",
                    slot.dev_num,
                    slot.device.pci_device_id()
                ));
            };
            if slot.shm.is_some()
                && !virtio.is_dormant()
                && virtio.pci_device_id() != PCI_DEVICE_VIRTIO_METAL
            {
                return Err(format!(
                    "cannot restore PCI slot {} with active shared memory BAR",
                    slot.dev_num
                ));
            }
            if virtio.pci_device_id() == PCI_DEVICE_VIRTIO_FS {
                return Err(format!(
                    "cannot restore PCI slot {} with live virtio-fs share",
                    slot.dev_num
                ));
            }
            if slot.dev_num != ss.dev_num || virtio.pci_device_id() != ss.pci_device_id {
                return Err(format!(
                    "PCI slot mismatch: snapshot slot {} dev {:#x}, VM slot {} dev {:#x}",
                    ss.dev_num,
                    ss.pci_device_id,
                    slot.dev_num,
                    virtio.pci_device_id()
                ));
            }
            if slot.msix.is_some() && ss.msix.is_none() {
                return Err(format!(
                    "PCI slot {} requires MSI-X state, but snapshot lacks PCI_MSIX TLV",
                    slot.dev_num
                ));
            }
            if slot.msix.is_none() && ss.msix.is_some() {
                return Err(format!(
                    "snapshot contains MSI-X state for PCI slot {}, but VM slot has no MSI-X",
                    slot.dev_num
                ));
            }
        }
        {
            let mut hb = self.host_bridge.config.lock().unwrap();
            let cmd = read_le16(&snap.host_bridge_config, 0x04) & PCI_COMMAND_WRITABLE;
            write_le16(&mut hb, 0x04, cmd);
        }
        for (slot, ss) in self.slots.iter().zip(snap.slots.iter()) {
            let mut cfg = slot.config.lock().unwrap();
            let cmd = read_le16(&ss.config, 0x04) & PCI_COMMAND_WRITABLE;
            write_le16(&mut cfg, 0x04, cmd);
            cfg[0x0c] = ss.config[0x0c];
            let bar0 = read_le32(&ss.config, 0x10) & slot.bar0_mask();
            write_le32(&mut cfg, 0x10, bar0);
            if let (Some(ref msix_state), Some(ref msix_snap)) = (&slot.msix, &ss.msix) {
                let bar1 = read_le32(&ss.config, 0x14) & BAR1_MSIX_SIZE_MASK;
                write_le32(&mut cfg, 0x14, bar1);
                msix_state.restore(msix_snap);
                write_le16(&mut cfg, 0x42, msix_state.control_word());
                slot.update_active_bar1(&cfg);
            }
            if let Some(ref sc) = slot.shm {
                let mask = !(sc.bar_size - 1);
                let lo = ((read_le32(&ss.config, 0x20) & (mask as u32)) & !0x0f)
                    | PCI_BAR_MEM64_PREFETCH;
                let hi = read_le32(&ss.config, 0x24) & ((mask >> 32) as u32);
                write_le32(&mut cfg, 0x20, lo);
                write_le32(&mut cfg, 0x24, hi);
                slot.update_active_bar4(&cfg);
            }
            cfg[0x3c] = ss.config[0x3c];
            slot.update_active_bar0(&cfg);
            let mut v_snap = ss.virtio.clone();
            v_snap.intx_disabled = (cmd & PCI_COMMAND_INTX_DISABLE) != 0;
            v_snap.bus_master = (cmd & PCI_COMMAND_BUS_MASTER) != 0;
            if let PciSlotDevice::Virtio(ref virtio) = slot.device {
                virtio.restore(&v_snap)?;
            }
        }
        Ok(())
    }
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub fn new() -> Self {
        Self::new_with_mmio32(PCIE_MMIO32_BASE, PCIE_MMIO32_SIZE)
    }

    pub fn new_with_mmio32(mmio32_base: u64, mmio32_size: u64) -> Self {
        Self {
            host_bridge: HostBridge::new(),
            slots: Vec::new(),
            mmio32_base,
            mmio32_size,
            msix_sink: None,
            hide_host_bridge: false,
        }
    }

    /// Creates an MSI-X PCIe bus hiding slot `00:00.0` for platforms where the
    /// platform controller acts as the root bridge.
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub fn new_with_msix(
        mmio32_base: u64,
        mmio32_size: u64,
        sink: Arc<dyn MsiMessageSink>,
    ) -> Self {
        Self {
            host_bridge: HostBridge::new(),
            slots: Vec::new(),
            mmio32_base,
            mmio32_size,
            msix_sink: Some(sink),
            hide_host_bridge: true,
        }
    }

    /// Creates an MSI-X PCIe bus while keeping the Type-0 host bridge visible at `00:00.0`
    /// (standard Linux ARM64/x86_64 PCIe enumeration).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn new_with_msix_and_host_bridge(
        mmio32_base: u64,
        mmio32_size: u64,
        sink: Arc<dyn MsiMessageSink>,
    ) -> Self {
        Self {
            host_bridge: HostBridge::new(),
            slots: Vec::new(),
            mmio32_base,
            mmio32_size,
            msix_sink: Some(sink),
            hide_host_bridge: false,
        }
    }

    pub fn add_virtio_device(&mut self, dev_num: u8, virtio: Arc<VirtioPciDevice>) -> Result<(), String> {
        self.add_virtio_device_with_options(dev_num, virtio, None, Vec::new())
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn add_virtio_device_with_ioevent(
        &mut self,
        dev_num: u8,
        virtio: Arc<VirtioPciDevice>,
        ioevent: Option<SlotNotifyIoevent>,
    ) -> Result<(), String> {
        let ioevents = ioevent.into_iter().collect();
        self.add_virtio_device_with_options(dev_num, virtio, None, ioevents)
    }

    #[cfg_attr(
        not(all(target_os = "linux", target_arch = "aarch64")),
        allow(dead_code)
    )]
    pub fn add_virtio_device_with_ioevents(
        &mut self,
        dev_num: u8,
        virtio: Arc<VirtioPciDevice>,
        ioevents: Vec<SlotNotifyIoevent>,
    ) -> Result<(), String> {
        self.add_virtio_device_with_options(dev_num, virtio, None, ioevents)
    }

    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub fn add_virtio_device_with_shm(
        &mut self,
        dev_num: u8,
        virtio: Arc<VirtioPciDevice>,
        shm: Option<ShmBarConfig>,
    ) -> Result<(), String> {
        self.add_virtio_device_with_options(dev_num, virtio, shm, Vec::new())
    }

    fn add_virtio_device_with_options(
        &mut self,
        dev_num: u8,
        virtio: Arc<VirtioPciDevice>,
        shm: Option<ShmBarConfig>,
        ioevents: Vec<SlotNotifyIoevent>,
    ) -> Result<(), String> {
        if dev_num == 0 || dev_num > 31 {
            return Err(format!("invalid PCI slot {dev_num} (must be 1..=31)"));
        }
        if self.slots.iter().any(|s| s.dev_num == dev_num) {
            return Err(format!("PCI slot {dev_num} already occupied"));
        }
        let pci_devid = (dev_num as u32) << 3;
        let msix = self
            .msix_sink
            .as_ref()
            .map(|sink| Arc::new(MsixState::new_with_devid(Arc::clone(sink), pci_devid)));
        self.slots.push(PciSlot::new(
            dev_num,
            virtio,
            shm,
            ioevents,
            msix,
            self.mmio32_base,
            self.mmio32_size,
        ));
        Ok(())
    }

    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub fn add_pci_device(
        &mut self,
        dev_num: u8,
        dev: Arc<dyn PciMmioDevice>,
    ) -> Result<(), String> {
        if dev_num == 0 || dev_num > 31 {
            return Err(format!("invalid PCI slot {dev_num} (must be 1..=31)"));
        }
        if self.slots.iter().any(|s| s.dev_num == dev_num) {
            return Err(format!("PCI slot {dev_num} already occupied"));
        }
        let bar0 = dev.bar0_size();
        if bar0 < 0x1000 || !bar0.is_power_of_two() || bar0 > 0x1000_0000 {
            return Err(format!("invalid PCI BAR0 size {bar0:#x} for slot {dev_num}"));
        }
        let pci_devid = (dev_num as u32) << 3;
        let msix = self
            .msix_sink
            .as_ref()
            .map(|sink| Arc::new(MsixState::new_with_devid(Arc::clone(sink), pci_devid)));
        self.slots.push(PciSlot::new_generic(
            dev_num,
            dev,
            msix,
            self.mmio32_base,
            self.mmio32_size,
        ));
        Ok(())
    }

    pub fn flush_all(&self) {
        for slot in &self.slots {
            slot.device.flush();
        }
    }

    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub fn pause_msix_irqfds(&self) {
        for slot in &self.slots {
            if let Some(ref msix) = slot.msix {
                msix.pause_irqfds();
            }
        }
    }

    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub fn resume_msix_irqfds(&self) {
        for slot in &self.slots {
            if let Some(ref msix) = slot.msix {
                msix.resume_irqfds();
            }
        }
    }

    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub fn msix_bus_summary(&self) -> Option<String> {
        let gicv2m = self.msix_sink.as_ref()?;
        let mut parts = Vec::with_capacity(self.slots.len() + 1);
        parts.push(format!("msi_count={}", gicv2m.msi_count()));
        for slot in &self.slots {
            let bar0 = slot.active_bar0.load(Ordering::Acquire);
            let bar1 = slot.active_bar1.load(Ordering::Acquire);
            let bar4 = slot.active_bar4.load(Ordering::Acquire);
            let msix_en = slot.msix.as_ref().is_some_and(|m| m.enabled());
            parts.push(format!(
                "slot{}({:#06x}):bar0={:#x},bar1={:#x},bar4={:#x},msix={}",
                slot.dev_num,
                slot.device.pci_device_id(),
                bar0,
                bar1,
                bar4,
                if msix_en { "on" } else { "off" }
            ));
        }
        Some(parts.join(" "))
    }

    pub fn ecam_read(&self, offset: u64, data: &mut [u8]) {
        let bus = (offset >> 20) & 0xff;
        let dev = ((offset >> 15) & 0x1f) as u8;
        let func = (offset >> 12) & 0x07;
        let reg = (offset & 0xfff) as usize;
        if bus != 0 || func != 0 || reg + data.len() > 4096 {
            data.fill(0xff);
            return;
        }
        if dev == 0 {
            if self.hide_host_bridge {
                data.fill(0xff);
            } else {
                self.host_bridge.read(reg, data);
            }
            return;
        }
        if let Some(slot) = self.slots.iter().find(|s| s.dev_num == dev) {
            slot.config_read(reg, data);
        } else {
            data.fill(0xff);
        }
    }

    pub fn ecam_write(&self, offset: u64, data: &[u8]) {
        let bus = (offset >> 20) & 0xff;
        let dev = ((offset >> 15) & 0x1f) as u8;
        let func = (offset >> 12) & 0x07;
        let reg = (offset & 0xfff) as usize;
        if bus != 0 || func != 0 || reg + data.len() > 4096 {
            return;
        }
        if dev == 0 {
            if !self.hide_host_bridge {
                self.host_bridge.write(reg, data);
            }
            return;
        }
        if let Some(slot) = self.slots.iter().find(|s| s.dev_num == dev) {
            slot.config_write(reg, data);
        }
    }

    pub fn bar_read(&self, addr: u64, data: &mut [u8]) {
        for slot in &self.slots {
            let base = slot.active_bar0.load(Ordering::Acquire);
            let bar0_size = slot.bar0_size();
            if base != 0 && addr >= base {
                if let Some(end) = addr.checked_add(data.len() as u64) {
                    if end <= base + bar0_size {
                        match slot.device {
                            PciSlotDevice::Virtio(ref virtio) => {
                                if slot.msix.is_some() {
                                    virtio.bar_read_page16k(addr - base, data);
                                } else {
                                    virtio.bar_read(addr - base, data);
                                }
                            }
                            PciSlotDevice::Generic(ref dev) => {
                                dev.bar0_read(addr - base, data);
                            }
                        }
                        return;
                    }
                }
            }
            if let Some(ref msix) = slot.msix {
                let bar1 = slot.active_bar1.load(Ordering::Acquire);
                if bar1 != 0 && addr >= bar1 {
                    if let Some(end) = addr.checked_add(data.len() as u64) {
                        if end <= bar1 + BAR1_MSIX_SIZE {
                            msix.bar_read(addr - bar1, data);
                            return;
                        }
                    }
                }
            }
        }
        data.fill(0);
    }

    pub fn bar_write(&self, addr: u64, data: &[u8]) {
        for slot in &self.slots {
            let base = slot.active_bar0.load(Ordering::Acquire);
            let bar0_size = slot.bar0_size();
            if base != 0 && addr >= base {
                if let Some(end) = addr.checked_add(data.len() as u64) {
                    if end <= base + bar0_size {
                        match slot.device {
                            PciSlotDevice::Virtio(ref virtio) => {
                                if slot.msix.is_some() {
                                    virtio.bar_write_page16k(addr - base, data);
                                } else {
                                    virtio.bar_write(addr - base, data);
                                }
                            }
                            PciSlotDevice::Generic(ref dev) => {
                                dev.bar0_write(addr - base, data);
                            }
                        }
                        return;
                    }
                }
            }
            if let Some(ref msix) = slot.msix {
                let bar1 = slot.active_bar1.load(Ordering::Acquire);
                if bar1 != 0 && addr >= bar1 {
                    if let Some(end) = addr.checked_add(data.len() as u64) {
                        if end <= bar1 + BAR1_MSIX_SIZE {
                            msix.bar_write(addr - bar1, data);
                            return;
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::irq::{test_util::MockSpiBackend, SpiMux};
    use crate::memory::{GuestMemory, RAM_BASE};
    use crate::virtio::{VirtioDevice, VIRTIO_F_VERSION_1};

    struct DummyVirtio;
    impl VirtioDevice for DummyVirtio {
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
            VIRTIO_F_VERSION_1
        }
        fn queue_max_sizes(&self) -> &[u16] {
            &[128]
        }
        fn read_config(&self, _offset: u64, data: &mut [u8]) {
            data.fill(0x5a);
        }
        fn process_queue(
            &self,
            _queue_index: u16,
            _queue: &mut crate::virtio::queue::VirtQueue,
            _mem: &GuestMemory,
        ) -> crate::virtio::QueueOutcome {
            crate::virtio::QueueOutcome {
                raise_irq: true,
                needs_reset: false,
                more_pending: false,
            }
        }
    }

    fn ecam_off(dev: u8, reg: u64) -> u64 {
        ((dev as u64) << 15) | reg
    }

    #[test]
    fn host_bridge_bar_probing_and_intx_disable_gating() {
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]));
        let backend = MockSpiBackend::new();
        let mux = SpiMux::new(backend.clone());
        let spi = pci_intx_spi(1, 1);
        assert_eq!(spi, 4); // INTID 36

        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(DummyVirtio),
            mem,
            mux.line(spi, 1),
        ));
        let mut bus = PciBus::new();
        bus.add_virtio_device(1, vpci.clone()).unwrap();

        // Host bridge at 00:00.0
        let mut id = [0u8; 4];
        bus.ecam_read(ecam_off(0, 0x00), &mut id);
        assert_eq!(u32::from_le_bytes(id), 0x0008_1b36);

        // Unpopulated slot returns 0xFF
        bus.ecam_read(ecam_off(2, 0x00), &mut id);
        assert_eq!(u32::from_le_bytes(id), 0xffff_ffff);

        // VirtIO device at 00:01.0: exact unaligned byte read of Header Type and Interrupt Pin
        let mut b = [0u8; 1];
        bus.ecam_read(ecam_off(1, 0x0e), &mut b);
        assert_eq!(b[0], 0x00);
        bus.ecam_read(ecam_off(1, 0x3d), &mut b);
        assert_eq!(b[0], 0x01);
        bus.ecam_read(ecam_off(1, 0x34), &mut b);
        assert_eq!(b[0], 0x40);

        // BAR0 size probing via 0xFFFF_FFFF write
        bus.ecam_write(ecam_off(1, 0x10), &0xffff_ffffu32.to_le_bytes());
        let mut bar = [0u8; 4];
        bus.ecam_read(ecam_off(1, 0x10), &mut bar);
        assert_eq!(u32::from_le_bytes(bar), BAR0_SIZE_MASK);
        // BAR1..5 hardwired 0
        bus.ecam_write(ecam_off(1, 0x14), &0xffff_ffffu32.to_le_bytes());
        bus.ecam_read(ecam_off(1, 0x14), &mut bar);
        assert_eq!(u32::from_le_bytes(bar), 0);

        // Malicious BAR0 pointing into RAM (0x4000_0000) is NOT mapped into MMIO routing
        bus.ecam_write(ecam_off(1, 0x10), &0x4000_0000u32.to_le_bytes());
        bus.ecam_write(ecam_off(1, 0x04), &PCI_COMMAND_MEMORY.to_le_bytes());
        let mut dev_cfg = [0u8; 4];
        bus.bar_read(0x4000_0000 + VIRTIO_DEVICE_OFF as u64, &mut dev_cfg);
        assert_eq!(dev_cfg, [0, 0, 0, 0]);

        // Valid BAR0 in 0x1000_0000..0x3efe_ffff routes cleanly
        bus.ecam_write(ecam_off(1, 0x10), &0x1000_0000u32.to_le_bytes());
        bus.bar_read(0x1000_0000 + VIRTIO_DEVICE_OFF as u64, &mut dev_cfg);
        assert_eq!(dev_cfg, [0x5a; 4]);

        // InterruptDisable (bit 10) gating INTx assertion & re-assertion!
        vpci.raise_irq_for_test();
        assert!(backend.level(spi));

        // Mask INTx via PCI_COMMAND bit 10 -> line must drop immediately
        bus.ecam_write(
            ecam_off(1, 0x04),
            &(PCI_COMMAND_MEMORY | PCI_COMMAND_INTX_DISABLE).to_le_bytes(),
        );
        assert!(!backend.level(spi));

        // Unmask INTx while ISR is still pending -> line must re-assert immediately
        bus.ecam_write(ecam_off(1, 0x04), &PCI_COMMAND_MEMORY.to_le_bytes());
        assert!(backend.level(spi));

        // Reading ISR_CFG clears ISR and drops INTx
        let mut isr = [0u8; 1];
        bus.bar_read(0x1000_0000 + VIRTIO_ISR_OFF as u64, &mut isr);
        assert_eq!(isr[0], 1);
        assert!(!backend.level(spi));
    }

    #[test]
    fn bar4_64bit_shm_probe_map_and_unmap() {
        struct MockShmMapper {
            mapped: Mutex<Option<u64>>,
        }
        impl ShmRegionMapper for MockShmMapper {
            fn map(&self, gpa: u64) -> Result<(), String> {
                *self.mapped.lock().unwrap() = Some(gpa);
                Ok(())
            }
            fn unmap(&self) {
                *self.mapped.lock().unwrap() = None;
            }
        }

        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]));
        let backend = MockSpiBackend::new();
        let mux = SpiMux::new(backend);
        let vpci = Arc::new(VirtioPciDevice::new(Box::new(DummyVirtio), mem, mux.line(6, 3)));
        let mapper = Arc::new(MockShmMapper {
            mapped: Mutex::new(None),
        });
        let shm_size = 512 * 1024 * 1024u64;
        let shm_cfg = ShmBarConfig::new(shm_size, mapper.clone()).unwrap();

        let mut bus = PciBus::new();
        bus.add_virtio_device_with_shm(3, vpci, Some(shm_cfg)).unwrap();

        // Cap 4 next pointer chains to Cap 5 @ 0x84
        let mut next = [0u8; 1];
        bus.ecam_read(ecam_off(3, 0x75), &mut next);
        assert_eq!(next[0], 0x84);
        let mut cap5 = [0u8; 24];
        bus.ecam_read(ecam_off(3, 0x84), &mut cap5);
        assert_eq!(cap5[0], PCI_CAP_ID_VNDR);
        assert_eq!(cap5[2], 24);
        assert_eq!(cap5[3], VIRTIO_PCI_CAP_SHARED_MEMORY_CFG);
        assert_eq!(cap5[4], 4);
        assert_eq!(cap5[5], 0);
        assert_eq!(u32::from_le_bytes(cap5[12..16].try_into().unwrap()), shm_size as u32);
        assert_eq!(u32::from_le_bytes(cap5[20..24].try_into().unwrap()), 0);

        // Probe BAR4/BAR5 size
        bus.ecam_write(ecam_off(3, 0x20), &0xffff_ffffu32.to_le_bytes());
        bus.ecam_write(ecam_off(3, 0x24), &0xffff_ffffu32.to_le_bytes());
        let mut lo = [0u8; 4];
        let mut hi = [0u8; 4];
        bus.ecam_read(ecam_off(3, 0x20), &mut lo);
        bus.ecam_read(ecam_off(3, 0x24), &mut hi);
        assert_eq!(u32::from_le_bytes(lo), 0xe000_000c);
        assert_eq!(u32::from_le_bytes(hi), 0xffff_ffff);
        assert_eq!(*mapper.mapped.lock().unwrap(), None);

        // Program BAR4/BAR5 to PCIE_MMIO64_BASE and enable memory space
        bus.ecam_write(ecam_off(3, 0x20), &(PCIE_MMIO64_BASE as u32).to_le_bytes());
        bus.ecam_write(ecam_off(3, 0x24), &((PCIE_MMIO64_BASE >> 32) as u32).to_le_bytes());
        assert_eq!(*mapper.mapped.lock().unwrap(), None);
        bus.ecam_write(ecam_off(3, 0x04), &PCI_COMMAND_MEMORY.to_le_bytes());
        assert_eq!(*mapper.mapped.lock().unwrap(), Some(PCIE_MMIO64_BASE));

        // Torn BAR4 size probe while PCI_COMMAND_MEMORY is enabled must NOT spuriously remap
        bus.ecam_write(ecam_off(3, 0x20), &0xffff_ffffu32.to_le_bytes());
        assert_eq!(*mapper.mapped.lock().unwrap(), Some(PCIE_MMIO64_BASE));
        bus.ecam_write(ecam_off(3, 0x24), &0xffff_ffffu32.to_le_bytes());
        assert_eq!(*mapper.mapped.lock().unwrap(), Some(PCIE_MMIO64_BASE));
        // Restore original BAR4/BAR5
        bus.ecam_write(ecam_off(3, 0x20), &(PCIE_MMIO64_BASE as u32).to_le_bytes());
        bus.ecam_write(ecam_off(3, 0x24), &((PCIE_MMIO64_BASE >> 32) as u32).to_le_bytes());
        assert_eq!(*mapper.mapped.lock().unwrap(), Some(PCIE_MMIO64_BASE));

        // Disabling memory space unmaps SHM slot
        bus.ecam_write(ecam_off(3, 0x04), &0u16.to_le_bytes());
        assert_eq!(*mapper.mapped.lock().unwrap(), None);
    }

    #[test]
    fn ipa_40_42_44_48_bar4_maps_cleanly_within_compat_window() {
        use crate::boot::{
            default_gpu_bar_size_for_pa_bits, ecam_layout_for_pa_bits, GPU_BAR_MAX_DARWIN,
            PCIE_MMIO64_BASE, PCIE_MMIO64_COMPAT_END,
        };

        struct RecordingMapper(Mutex<Option<u64>>);
        impl ShmRegionMapper for RecordingMapper {
            fn map(&self, gpa: u64) -> Result<(), String> {
                *self.0.lock().unwrap() = Some(gpa);
                Ok(())
            }
            fn unmap(&self) {
                *self.0.lock().unwrap() = None;
            }
        }

        for pa_bits in [40u32, 42, 44, 48] {
            let ecam = ecam_layout_for_pa_bits(pa_bits);
            let bar_size = default_gpu_bar_size_for_pa_bits(pa_bits);
            assert!(bar_size > 0 && bar_size <= GPU_BAR_MAX_DARWIN);

            let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]));
            let mux = SpiMux::new(MockSpiBackend::new());
            let vpci = Arc::new(VirtioPciDevice::new(Box::new(DummyVirtio), mem, mux.line(7, 3)));
            let mapper = Arc::new(RecordingMapper(Mutex::new(None)));
            let shm_cfg = ShmBarConfig::new_in_window(
                bar_size,
                ecam.mmio64_base,
                ecam.mmio64_size,
                mapper.clone(),
            )
            .unwrap();

            let mut bus = PciBus::new();
            bus.add_virtio_device_with_shm(3, vpci, Some(shm_cfg)).unwrap();

            // Probe 64-bit BAR4 size mask (matches Darwin IOPCIFamily BAR sizing)
            bus.ecam_write(ecam_off(3, 0x20), &0xffff_ffffu32.to_le_bytes());
            bus.ecam_write(ecam_off(3, 0x24), &0xffff_ffffu32.to_le_bytes());
            let mut lo = [0u8; 4];
            let mut hi = [0u8; 4];
            bus.ecam_read(ecam_off(3, 0x20), &mut lo);
            bus.ecam_read(ecam_off(3, 0x24), &mut hi);
            let raw_lo = u32::from_le_bytes(lo);
            let raw_hi = u32::from_le_bytes(hi);
            assert_eq!(raw_lo & 0x0f, PCI_BAR_MEM64_PREFETCH);
            let mask64 = ((raw_hi as u64) << 32) | ((raw_lo & !0x0f) as u64);
            let probed_size = mask64.wrapping_neg();
            assert_eq!(probed_size, bar_size);

            // Program BAR4 at PCIE_MMIO64_BASE and verify it never overflows 0x100_0000_0000
            let gpa = ecam.mmio64_base;
            assert_eq!(gpa, PCIE_MMIO64_BASE);
            assert_eq!(gpa % bar_size, 0);
            assert!(gpa + bar_size <= PCIE_MMIO64_COMPAT_END);
            bus.ecam_write(ecam_off(3, 0x20), &(gpa as u32).to_le_bytes());
            bus.ecam_write(ecam_off(3, 0x24), &((gpa >> 32) as u32).to_le_bytes());
            bus.ecam_write(ecam_off(3, 0x04), &PCI_COMMAND_MEMORY.to_le_bytes());
            assert_eq!(*mapper.0.lock().unwrap(), Some(gpa));

            // Writing an address >= 0x100_0000_0000 (outside compat window) must not map
            let oob = PCIE_MMIO64_COMPAT_END;
            bus.ecam_write(ecam_off(3, 0x04), &0u16.to_le_bytes());
            bus.ecam_write(ecam_off(3, 0x20), &(oob as u32).to_le_bytes());
            bus.ecam_write(ecam_off(3, 0x24), &((oob >> 32) as u32).to_le_bytes());
            bus.ecam_write(ecam_off(3, 0x04), &PCI_COMMAND_MEMORY.to_le_bytes());
            assert_eq!(*mapper.0.lock().unwrap(), None);
        }
    }

    #[test]
    fn metal_shm_slot_allows_active_snapshot_while_unknown_active_shm_rejects() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use crate::virtio::queue::VirtQueue;
        use crate::virtio::QueueOutcome;

        struct ToggleDormantVirtio(u16, Arc<AtomicBool>);
        impl VirtioDevice for ToggleDormantVirtio {
            fn pci_device_id(&self) -> u16 {
                self.0
            }
            fn pci_subsystem_id(&self) -> u16 {
                0x0050
            }
            fn pci_class_code(&self) -> u32 {
                0x030200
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
            fn is_dormant(&self) -> bool {
                self.1.load(Ordering::Acquire)
            }
        }

        struct RecordingMapper(Mutex<Option<u64>>);
        impl ShmRegionMapper for RecordingMapper {
            fn map(&self, gpa: u64) -> Result<(), String> {
                *self.0.lock().unwrap() = Some(gpa);
                Ok(())
            }
            fn unmap(&self) {
                *self.0.lock().unwrap() = None;
            }
        }

        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]));
        let backend = MockSpiBackend::new();
        let mux = SpiMux::new(backend);
        let dormant = Arc::new(AtomicBool::new(false));
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(ToggleDormantVirtio(
                PCI_DEVICE_VIRTIO_METAL,
                Arc::clone(&dormant),
            )),
            Arc::clone(&mem),
            mux.line(7, 3),
        ));
        let mapper = Arc::new(RecordingMapper(Mutex::new(None)));
        let bar_size = 256u64 << 30;
        let shm_cfg = ShmBarConfig::new_in_window(bar_size, 0x80_0000_0000, bar_size, mapper.clone()).unwrap();

        let mut bus = PciBus::new();
        bus.add_virtio_device_with_shm(3, vpci, Some(shm_cfg)).unwrap();
        bus.ecam_write(ecam_off(3, 0x20), &(0x80_0000_0000u64 as u32).to_le_bytes());
        bus.ecam_write(ecam_off(3, 0x24), &((0x80_0000_0000u64 >> 32) as u32).to_le_bytes());
        bus.ecam_write(ecam_off(3, 0x04), &PCI_COMMAND_MEMORY.to_le_bytes());

        // Active virtio-metal allows live GPU snapshot and restore
        let snap = bus.snapshot().unwrap();
        let mapper2 = Arc::new(RecordingMapper(Mutex::new(None)));
        let vpci2 = Arc::new(VirtioPciDevice::new(
            Box::new(ToggleDormantVirtio(
                PCI_DEVICE_VIRTIO_METAL,
                Arc::new(AtomicBool::new(false)),
            )),
            Arc::clone(&mem),
            mux.line(7, 4),
        ));
        let shm_cfg2 = ShmBarConfig::new_in_window(bar_size, 0x80_0000_0000, bar_size, mapper2.clone()).unwrap();
        let mut bus2 = PciBus::new();
        bus2.add_virtio_device_with_shm(3, vpci2, Some(shm_cfg2)).unwrap();
        bus2.restore(&snap).unwrap();
        assert_eq!(*mapper2.0.lock().unwrap(), Some(0x80_0000_0000));

        // Unknown active SHM device still rejects snapshot until dormant
        let unk_dormant = Arc::new(AtomicBool::new(false));
        let vpci_unk = Arc::new(VirtioPciDevice::new(
            Box::new(ToggleDormantVirtio(0x1055, Arc::clone(&unk_dormant))),
            mem,
            mux.line(7, 5),
        ));
        let mapper_unk = Arc::new(RecordingMapper(Mutex::new(None)));
        let shm_cfg_unk = ShmBarConfig::new_in_window(bar_size, 0x80_0000_0000, bar_size, mapper_unk).unwrap();
        let mut bus_unk = PciBus::new();
        bus_unk.add_virtio_device_with_shm(3, vpci_unk, Some(shm_cfg_unk)).unwrap();
        assert!(bus_unk.snapshot().is_err());
        unk_dormant.store(true, Ordering::Release);
        assert!(bus_unk.snapshot().is_ok());
    }

    #[test]
    fn msix_bus_probing_16k_bar0_bar1_and_gicv2m_delivery() {
        use crate::pci_msi::{
            Gicv2mFrame, MsiBackend, GICV2M_BASE, GICV2M_REG_SETSPI_NS, PCI_MSIX_ENABLE,
            PAGE16K_BAR0_COMMON_OFF, PAGE16K_BAR0_DEVICE_OFF, PAGE16K_BAR0_NOTIFY_OFF, PAGE16K_BAR0_SIZE_MASK,
            BAR1_MSIX_SIZE_MASK,
        };
        use crate::virtio::{
            VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK,
            VIRTIO_STATUS_FEATURES_OK,
        };

        struct RecordingMsi(Mutex<Vec<u32>>);
        impl MsiBackend for RecordingMsi {
            fn inject_msi_spi(&self, spi: u32) {
                self.0.lock().unwrap().push(spi);
            }
        }

        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 128 * 1024]));
        let intx_backend = MockSpiBackend::new();
        let mux = SpiMux::new(intx_backend.clone());
        let msi_backend = Arc::new(RecordingMsi(Mutex::new(Vec::new())));
        let gicv2m = Arc::new(Gicv2mFrame::new(msi_backend.clone()));

        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(DummyVirtio),
            Arc::clone(&mem),
            mux.line(pci_intx_spi(1, 1), 1),
        ));
        let mut bus = PciBus::new_with_msix(
            PCIE_MMIO32_BASE,
            PCIE_MMIO32_SIZE,
            Arc::clone(&gicv2m) as Arc<dyn MsiMessageSink>,
        );
        bus.add_virtio_device(1, vpci).unwrap();

        // Slot 00:00.0 is unpopulated when hide_host_bridge is set.
        let mut id0 = [0u8; 4];
        bus.ecam_read(ecam_off(0, 0x00), &mut id0);
        assert_eq!(u32::from_le_bytes(id0), 0xffff_ffff);

        // Cap 0 @ 0x40 is PCI MSI-X (0x11) chained to VirtIO COMMON_CFG @ 0x50.
        let mut cap_hdr = [0u8; 4];
        bus.ecam_read(ecam_off(1, 0x40), &mut cap_hdr);
        assert_eq!(cap_hdr[0], PCI_CAP_ID_MSIX);
        assert_eq!(cap_hdr[1], 0x50);

        // Probe 64 KiB BAR0 and 32 KiB BAR1.
        bus.ecam_write(ecam_off(1, 0x10), &0xffff_ffffu32.to_le_bytes());
        bus.ecam_write(ecam_off(1, 0x14), &0xffff_ffffu32.to_le_bytes());
        let mut mask = [0u8; 4];
        bus.ecam_read(ecam_off(1, 0x10), &mut mask);
        assert_eq!(u32::from_le_bytes(mask), PAGE16K_BAR0_SIZE_MASK);
        bus.ecam_read(ecam_off(1, 0x14), &mut mask);
        assert_eq!(u32::from_le_bytes(mask), BAR1_MSIX_SIZE_MASK);

        // Assign BAR0 @ 0x1000_0000 and BAR1 @ 0x1001_0000 and enable MEM + BUS_MASTER.
        let bar0 = 0x1000_0000u64;
        let bar1 = 0x1001_0000u64;
        bus.ecam_write(ecam_off(1, 0x10), &(bar0 as u32).to_le_bytes());
        bus.ecam_write(ecam_off(1, 0x14), &(bar1 as u32).to_le_bytes());
        bus.ecam_write(
            ecam_off(1, 0x04),
            &(PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER).to_le_bytes(),
        );

        // Device config is reachable at 16 KiB-aligned PAGE16K_BAR0_DEVICE_OFF (0xc000).
        let mut dev_cfg = [0u8; 4];
        bus.bar_read(bar0 + PAGE16K_BAR0_DEVICE_OFF as u64, &mut dev_cfg);
        assert_eq!(dev_cfg, [0x5a; 4]);

        // Program MSI-X vector 0 in BAR1 -> GICv2m SETSPI_NS, INTID 72 (SPI 40), unmasked.
        let msi_addr = GICV2M_BASE + GICV2M_REG_SETSPI_NS;
        bus.bar_write(bar1, &(msi_addr as u32).to_le_bytes());
        bus.bar_write(bar1 + 4, &((msi_addr >> 32) as u32).to_le_bytes());
        bus.bar_write(bar1 + 8, &72u32.to_le_bytes());
        bus.bar_write(bar1 + 12, &0u32.to_le_bytes());
        bus.ecam_write(ecam_off(1, 0x42), &PCI_MSIX_ENABLE.to_le_bytes());

        // Bring VirtIO queue 0 online with queue_msix_vector = 0 and kick NOTIFY_CFG.
        let common = bar0 + PAGE16K_BAR0_COMMON_OFF as u64;
        bus.bar_write(common + 0x08, &1u32.to_le_bytes());
        bus.bar_write(common + 0x0c, &1u32.to_le_bytes()); // VIRTIO_F_VERSION_1
        bus.bar_write(
            common + 0x14,
            &[VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK],
        );
        bus.bar_write(common + 0x16, &0u16.to_le_bytes());
        bus.bar_write(common + 0x1a, &0u16.to_le_bytes()); // queue_msix_vector = 0
        bus.bar_write(common + 0x20, &(RAM_BASE + 0x1000).to_le_bytes());
        bus.bar_write(common + 0x28, &(RAM_BASE + 0x2000).to_le_bytes());
        bus.bar_write(common + 0x30, &(RAM_BASE + 0x3000).to_le_bytes());
        bus.bar_write(common + 0x1c, &1u16.to_le_bytes());
        bus.bar_write(
            common + 0x14,
            &[VIRTIO_STATUS_ACKNOWLEDGE
                | VIRTIO_STATUS_DRIVER
                | VIRTIO_STATUS_FEATURES_OK
                | VIRTIO_STATUS_DRIVER_OK],
        );

        bus.bar_write(bar0 + PAGE16K_BAR0_NOTIFY_OFF as u64, &0u16.to_le_bytes());

        // Delivered via GICv2m SPI 40 (INTID 72) and legacy INTx stays deasserted.
        assert_eq!(*msi_backend.0.lock().unwrap(), vec![40]);
        assert!(!intx_backend.level(pci_intx_spi(1, 1)));
        assert_eq!(gicv2m.msi_count(), 1);

        // Snapshot and restore onto a fresh MSI-X PCI bus: verify 16 KiB BAR0, BAR1,
        // MSI-X table/enable, and queue_msix_vectors all survive restore and deliver MSIs.
        let bus_snap = bus.snapshot().unwrap();
        let mem2 = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 128 * 1024]));
        let intx2 = MockSpiBackend::new();
        let mux2 = SpiMux::new(intx2.clone());
        let msi2 = Arc::new(RecordingMsi(Mutex::new(Vec::new())));
        let gicv2m2 = Arc::new(Gicv2mFrame::new(msi2.clone()));
        let vpci2 = Arc::new(VirtioPciDevice::new(
            Box::new(DummyVirtio),
            Arc::clone(&mem2),
            mux2.line(pci_intx_spi(1, 1), 1),
        ));
        let mut bus2 = PciBus::new_with_msix(
            PCIE_MMIO32_BASE,
            PCIE_MMIO32_SIZE,
            Arc::clone(&gicv2m2) as Arc<dyn MsiMessageSink>,
        );
        bus2.add_virtio_device(1, vpci2).unwrap();
        bus2.restore(&bus_snap).unwrap();

        // BAR0 @ 16 KiB-aligned PAGE16K_BAR0_DEVICE_OFF and BAR1 MSI-X table are active.
        let mut dev_cfg2 = [0u8; 4];
        bus2.bar_read(bar0 + PAGE16K_BAR0_DEVICE_OFF as u64, &mut dev_cfg2);
        assert_eq!(dev_cfg2, [0x5a; 4]);
        let mut bar1_word = [0u8; 4];
        bus2.bar_read(bar1 + 8, &mut bar1_word);
        assert_eq!(u32::from_le_bytes(bar1_word), 72);

        // Kicking NOTIFY_CFG on the restored bus fires MSI-X vector 0 -> GICv2m SPI 40.
        bus2.bar_write(bar0 + PAGE16K_BAR0_NOTIFY_OFF as u64, &0u16.to_le_bytes());
        assert_eq!(*msi2.0.lock().unwrap(), vec![40]);
        assert!(!intx2.level(pci_intx_spi(1, 1)));
        assert_eq!(gicv2m2.msi_count(), 1);

        // Restoring an MSI-X snapshot onto a non-MSI-X bus must fail closed.
        let vpci_plain = Arc::new(VirtioPciDevice::new(
            Box::new(DummyVirtio),
            Arc::clone(&mem2),
            mux2.line(pci_intx_spi(1, 1), 1),
        ));
        let mut bus_plain = PciBus::new();
        bus_plain.add_virtio_device(1, vpci_plain).unwrap();
        assert!(bus_plain.restore(&bus_snap).is_err());

        // Restoring a snapshot lacking MSI-X state onto an MSI-X bus must fail closed.
        let mut missing_msix = bus_snap.clone();
        missing_msix.slots[0].msix = None;
        assert!(bus2.restore(&missing_msix).is_err());
    }

    #[test]
    fn slot_notify_ioevent_tracks_bar0_enable_relocate_disable_and_drop() {
        use std::fs::File;
        use std::os::unix::io::OwnedFd;

        #[derive(Default)]
        struct MockIoevent {
            events: Mutex<Vec<(&'static str, u64)>>,
            fail_register: std::sync::atomic::AtomicBool,
        }
        impl QueueNotifyIoevent for MockIoevent {
            fn register_mmio(&self, gpa: u64, _fd: RawFd) -> Result<(), String> {
                if self.fail_register.load(Ordering::Acquire) {
                    return Err("unsupported".to_string());
                }
                self.events.lock().unwrap().push(("reg", gpa));
                Ok(())
            }
            fn unregister_mmio(&self, gpa: u64, _fd: RawFd) -> Result<(), String> {
                self.events.lock().unwrap().push(("unreg", gpa));
                Ok(())
            }
        }

        let devnull = File::open("/dev/null").unwrap();
        let efd = Arc::new(OwnedFd::from(devnull));
        let backend = Arc::new(MockIoevent::default());
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]));
        let intx = MockSpiBackend::new();
        let mux = SpiMux::new(intx);
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(DummyVirtio),
            mem,
            mux.line(pci_intx_spi(1, 1), 1),
        ));

        {
            let mut bus = PciBus::new();
            bus.add_virtio_device_with_ioevent(
                1,
                vpci,
                Some(SlotNotifyIoevent {
                    queue_index: 0,
                    event_fd: Arc::clone(&efd),
                    backend: Arc::clone(&backend) as Arc<dyn QueueNotifyIoevent>,
                }),
            )
            .unwrap();

            let dev1_ecam = 1u64 << 15;
            let bar0_a = PCIE_MMIO32_BASE as u32;
            let bar0_b = (PCIE_MMIO32_BASE + BAR0_SIZE) as u32;
            let mem_and_bm = PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER;
            bus.ecam_write(dev1_ecam + 0x10, &bar0_a.to_le_bytes());
            // PCI_COMMAND_MEMORY alone without BUS_MASTER keeps direct ioeventfd unregistered.
            bus.ecam_write(dev1_ecam + 0x04, &PCI_COMMAND_MEMORY.to_le_bytes());
            assert!(backend.events.lock().unwrap().is_empty());

            bus.ecam_write(dev1_ecam + 0x04, &mem_and_bm.to_le_bytes());
            assert_eq!(
                *backend.events.lock().unwrap(),
                vec![("reg", bar0_a as u64 + VIRTIO_NOTIFY_OFF as u64)]
            );

            // Relocating BAR0 unregisters the previous GPA before registering the new one.
            bus.ecam_write(dev1_ecam + 0x10, &bar0_b.to_le_bytes());
            assert_eq!(
                *backend.events.lock().unwrap(),
                vec![
                    ("reg", bar0_a as u64 + VIRTIO_NOTIFY_OFF as u64),
                    ("unreg", bar0_a as u64 + VIRTIO_NOTIFY_OFF as u64),
                    ("reg", bar0_b as u64 + VIRTIO_NOTIFY_OFF as u64),
                ]
            );

            // Clearing BUS_MASTER while keeping MEMORY unregisters ioeventfd cleanly.
            bus.ecam_write(dev1_ecam + 0x04, &PCI_COMMAND_MEMORY.to_le_bytes());
            assert_eq!(
                *backend.events.lock().unwrap(),
                vec![
                    ("reg", bar0_a as u64 + VIRTIO_NOTIFY_OFF as u64),
                    ("unreg", bar0_a as u64 + VIRTIO_NOTIFY_OFF as u64),
                    ("reg", bar0_b as u64 + VIRTIO_NOTIFY_OFF as u64),
                    ("unreg", bar0_b as u64 + VIRTIO_NOTIFY_OFF as u64),
                ]
            );

            // Re-enable and verify Drop unregisters automatically.
            bus.ecam_write(dev1_ecam + 0x04, &mem_and_bm.to_le_bytes());
        }
        assert_eq!(
            backend.events.lock().unwrap().last().copied(),
            Some(("unreg", (PCIE_MMIO32_BASE + BAR0_SIZE) + VIRTIO_NOTIFY_OFF as u64))
        );
    }

    #[test]
    fn pci_bar0_ioevent_retains_registered_gpa_when_unregister_fails() {
        use std::os::unix::io::FromRawFd;
        use std::sync::atomic::AtomicBool;

        struct FlakyUnregBackend {
            fail_unreg: AtomicBool,
            events: Mutex<Vec<(&'static str, u64)>>,
        }
        impl QueueNotifyIoevent for FlakyUnregBackend {
            fn register_mmio(&self, gpa: u64, _fd: RawFd) -> Result<(), String> {
                self.events.lock().unwrap().push(("reg", gpa));
                Ok(())
            }
            fn unregister_mmio(&self, gpa: u64, _fd: RawFd) -> Result<(), String> {
                self.events.lock().unwrap().push(("unreg", gpa));
                if self.fail_unreg.load(Ordering::Acquire) {
                    Err("transient ioctl error".to_string())
                } else {
                    Ok(())
                }
            }
        }

        let backend = Arc::new(FlakyUnregBackend {
            fail_unreg: AtomicBool::new(true),
            events: Mutex::new(Vec::new()),
        });
        let fds = unsafe {
            let mut p = [0i32; 2];
            assert_eq!(libc::pipe(p.as_mut_ptr()), 0);
            (OwnedFd::from_raw_fd(p[0]), OwnedFd::from_raw_fd(p[1]))
        };
        let efd = Arc::new(fds.0);
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]));
        let mux = SpiMux::new(MockSpiBackend::new());
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(DummyVirtio),
            mem,
            mux.line(pci_intx_spi(1, 1), 1),
        ));

        let bar0_a = PCIE_MMIO32_BASE as u32;
        let bar0_b = (PCIE_MMIO32_BASE + BAR0_SIZE) as u32;
        let gpa_a = bar0_a as u64 + VIRTIO_NOTIFY_OFF as u64;
        {
            let mut bus = PciBus::new();
            bus.add_virtio_device_with_ioevent(
                1,
                vpci,
                Some(SlotNotifyIoevent {
                    queue_index: 0,
                    event_fd: Arc::clone(&efd),
                    backend: Arc::clone(&backend) as Arc<dyn QueueNotifyIoevent>,
                }),
            )
            .unwrap();
            let dev1_ecam = 1u64 << 15;
            bus.ecam_write(dev1_ecam + 0x10, &bar0_a.to_le_bytes());
            bus.ecam_write(
                dev1_ecam + 0x04,
                &(PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER).to_le_bytes(),
            );

            // Relocate while unregister fails: must NOT register bar0_b and must keep gpa_a
            // tracked so Drop/retry cleans it up once unregister succeeds.
            bus.ecam_write(dev1_ecam + 0x10, &bar0_b.to_le_bytes());
            assert_eq!(
                *backend.events.lock().unwrap(),
                vec![("reg", gpa_a), ("unreg", gpa_a)]
            );
            backend.fail_unreg.store(false, Ordering::Release);
        }
        assert_eq!(
            *backend.events.lock().unwrap(),
            vec![("reg", gpa_a), ("unreg", gpa_a), ("unreg", gpa_a)]
        );
    }

    #[test]
    fn pci_msix_with_host_bridge_exposes_slot0_and_registers_16k_notify_ioevent() {
        use crate::pci_msi::PCI_MSIX_ENABLE;
        use crate::virtio::{
            VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK,
            VIRTIO_STATUS_FEATURES_OK,
        };
        use std::os::unix::io::FromRawFd;
        use std::sync::atomic::AtomicU64;

        struct RecordingMsgSink {
            msgs: Mutex<Vec<(u64, u32)>>,
            count: AtomicU64,
        }
        impl MsiMessageSink for RecordingMsgSink {
            fn send_msi(&self, addr: u64, data: u32) -> bool {
                self.msgs.lock().unwrap().push((addr, data));
                self.count.fetch_add(1, Ordering::Relaxed);
                true
            }
            fn msi_count(&self) -> u64 {
                self.count.load(Ordering::Relaxed)
            }
        }
        struct RecordingIoevent(Mutex<Vec<(&'static str, u64)>>);
        impl QueueNotifyIoevent for RecordingIoevent {
            fn register_mmio(&self, gpa: u64, _fd: RawFd) -> Result<(), String> {
                self.0.lock().unwrap().push(("reg", gpa));
                Ok(())
            }
            fn unregister_mmio(&self, gpa: u64, _fd: RawFd) -> Result<(), String> {
                self.0.lock().unwrap().push(("unreg", gpa));
                Ok(())
            }
        }

        let sink = Arc::new(RecordingMsgSink {
            msgs: Mutex::new(Vec::new()),
            count: AtomicU64::new(0),
        });
        let ioev = Arc::new(RecordingIoevent(Mutex::new(Vec::new())));
        let fds = unsafe {
            let mut p = [0i32; 2];
            assert_eq!(libc::pipe(p.as_mut_ptr()), 0);
            (OwnedFd::from_raw_fd(p[0]), OwnedFd::from_raw_fd(p[1]))
        };
        let efd = Arc::new(fds.0);
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 128 * 1024]));
        let mux = SpiMux::new(MockSpiBackend::new());
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(DummyVirtio),
            Arc::clone(&mem),
            mux.line(pci_intx_spi(1, 1), 1),
        ));

        let bar0: u64 = 0xc000_0000;
        let bar1: u64 = 0xc001_0000;
        let expected_notify_gpa = bar0 + PAGE16K_BAR0_NOTIFY_OFF as u64 + VIRTIO_NOTIFY_MULT as u64;
        {
            let mut bus = PciBus::new_with_msix_and_host_bridge(
                0xc000_0000,
                0x2000_0000,
                Arc::clone(&sink) as Arc<dyn MsiMessageSink>,
            );
            bus.add_virtio_device_with_ioevent(
                1,
                vpci,
                Some(SlotNotifyIoevent {
                    queue_index: 1,
                    event_fd: Arc::clone(&efd),
                    backend: Arc::clone(&ioev) as Arc<dyn QueueNotifyIoevent>,
                }),
            )
            .unwrap();

            // Host bridge at 00:00.0 MUST stay visible for standard x86_64 PCIe enumeration.
            let mut id0 = [0u8; 4];
            bus.ecam_read(0, &mut id0);
            assert_eq!(
                u32::from_le_bytes(id0),
                (u32::from(HOST_BRIDGE_DEVICE) << 16) | u32::from(HOST_BRIDGE_VENDOR)
            );

            let dev1_ecam = 1u64 << 15;
            bus.ecam_write(dev1_ecam + 0x10, &(bar0 as u32).to_le_bytes());
            bus.ecam_write(dev1_ecam + 0x14, &(bar1 as u32).to_le_bytes());
            bus.ecam_write(
                dev1_ecam + 0x04,
                &(PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER).to_le_bytes(),
            );
            assert_eq!(*ioev.0.lock().unwrap(), vec![("reg", expected_notify_gpa)]);

            // Program MSI-X vector 0 with x86 LAPIC address/data and fire through NOTIFY_CFG.
            let lapic_addr: u64 = 0xfee0_0000;
            let lapic_data: u32 = 0x45;
            bus.bar_write(bar1, &(lapic_addr as u32).to_le_bytes());
            bus.bar_write(bar1 + 4, &((lapic_addr >> 32) as u32).to_le_bytes());
            bus.bar_write(bar1 + 8, &lapic_data.to_le_bytes());
            bus.bar_write(bar1 + 12, &0u32.to_le_bytes());
            bus.ecam_write(dev1_ecam + 0x42, &PCI_MSIX_ENABLE.to_le_bytes());

            let common = bar0 + PAGE16K_BAR0_COMMON_OFF as u64;
            bus.bar_write(common + 0x08, &1u32.to_le_bytes());
            bus.bar_write(common + 0x0c, &1u32.to_le_bytes());
            bus.bar_write(
                common + 0x14,
                &[VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK],
            );
            bus.bar_write(common + 0x16, &0u16.to_le_bytes());
            bus.bar_write(common + 0x1a, &0u16.to_le_bytes());
            bus.bar_write(common + 0x20, &(RAM_BASE + 0x1000).to_le_bytes());
            bus.bar_write(common + 0x28, &(RAM_BASE + 0x2000).to_le_bytes());
            bus.bar_write(common + 0x30, &(RAM_BASE + 0x3000).to_le_bytes());
            bus.bar_write(common + 0x1c, &1u16.to_le_bytes());
            bus.bar_write(
                common + 0x14,
                &[VIRTIO_STATUS_ACKNOWLEDGE
                    | VIRTIO_STATUS_DRIVER
                    | VIRTIO_STATUS_FEATURES_OK
                    | VIRTIO_STATUS_DRIVER_OK],
            );
            bus.bar_write(bar0 + PAGE16K_BAR0_NOTIFY_OFF as u64, &0u16.to_le_bytes());
            assert_eq!(*sink.msgs.lock().unwrap(), vec![(lapic_addr, lapic_data)]);
        }
        assert_eq!(
            *ioev.0.lock().unwrap(),
            vec![("reg", expected_notify_gpa), ("unreg", expected_notify_gpa)]
        );
    }

    #[test]
    fn pci_slot_multi_queue_ioeventfd_lifecycle_and_devid() {
        use crate::pci_msi::MsiMessageSink;
        use std::os::unix::io::FromRawFd;
        use std::sync::atomic::AtomicU64;

        struct RecordingIoevent(Mutex<Vec<(&'static str, u64, RawFd)>>);
        impl QueueNotifyIoevent for RecordingIoevent {
            fn register_mmio(&self, gpa: u64, fd: RawFd) -> Result<(), String> {
                self.0.lock().unwrap().push(("reg", gpa, fd));
                Ok(())
            }
            fn unregister_mmio(&self, gpa: u64, fd: RawFd) -> Result<(), String> {
                self.0.lock().unwrap().push(("unreg", gpa, fd));
                Ok(())
            }
        }
        struct RecordingDevidSink {
            devids: Mutex<Vec<u32>>,
            count: AtomicU64,
        }
        impl MsiMessageSink for RecordingDevidSink {
            fn send_msi(&self, _addr: u64, _data: u32) -> bool {
                true
            }
            fn send_msi_devid(&self, _addr: u64, _data: u32, devid: u32) -> bool {
                self.devids.lock().unwrap().push(devid);
                self.count.fetch_add(1, Ordering::Relaxed);
                true
            }
            fn msi_count(&self) -> u64 {
                self.count.load(Ordering::Relaxed)
            }
        }

        let mut pipe_rx = [0i32; 2];
        let mut pipe_tx = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(pipe_rx.as_mut_ptr()) }, 0);
        assert_eq!(unsafe { libc::pipe(pipe_tx.as_mut_ptr()) }, 0);
        let fd0 = Arc::new(unsafe { OwnedFd::from_raw_fd(pipe_rx[0]) });
        let _w0 = unsafe { OwnedFd::from_raw_fd(pipe_rx[1]) };
        let fd1 = Arc::new(unsafe { OwnedFd::from_raw_fd(pipe_tx[0]) });
        let _w1 = unsafe { OwnedFd::from_raw_fd(pipe_tx[1]) };
        let raw0 = fd0.as_raw_fd();
        let raw1 = fd1.as_raw_fd();

        let ioev = Arc::new(RecordingIoevent(Mutex::new(Vec::new())));
        let sink = Arc::new(RecordingDevidSink {
            devids: Mutex::new(Vec::new()),
            count: AtomicU64::new(0),
        });
        let bar0 = PCIE_MMIO32_BASE + 0x10_0000;
        let q0_gpa = bar0 + PAGE16K_BAR0_NOTIFY_OFF as u64;
        let q1_gpa = q0_gpa + VIRTIO_NOTIFY_MULT as u64;
        {
            let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 256 * 1024]));
            let spi_mux = SpiMux::new(MockSpiBackend::new());
            let vpci = Arc::new(VirtioPciDevice::new(
                Box::new(DummyVirtio),
                mem,
                spi_mux.line(5, 30),
            ));
            let mut bus = PciBus::new_with_msix_and_host_bridge(
                PCIE_MMIO32_BASE,
                PCIE_MMIO32_SIZE,
                Arc::clone(&sink) as Arc<dyn MsiMessageSink>,
            );
            bus.add_virtio_device_with_ioevents(
                30,
                vpci,
                vec![
                    SlotNotifyIoevent {
                        queue_index: 0,
                        event_fd: fd0,
                        backend: Arc::clone(&ioev) as Arc<dyn QueueNotifyIoevent>,
                    },
                    SlotNotifyIoevent {
                        queue_index: 1,
                        event_fd: fd1,
                        backend: Arc::clone(&ioev) as Arc<dyn QueueNotifyIoevent>,
                    },
                ],
            )
            .unwrap();

            let dev30_ecam = 30u64 << 15;
            bus.ecam_write(dev30_ecam + 0x10, &(bar0 as u32).to_le_bytes());
            bus.ecam_write(
                dev30_ecam + 0x04,
                &(PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER).to_le_bytes(),
            );
            assert_eq!(
                *ioev.0.lock().unwrap(),
                vec![("reg", q0_gpa, raw0), ("reg", q1_gpa, raw1)]
            );
            assert_eq!(bus.slots[0].msix.as_ref().unwrap().pci_devid(), 30 << 3);
        }
        assert_eq!(
            *ioev.0.lock().unwrap(),
            vec![
                ("reg", q0_gpa, raw0),
                ("reg", q1_gpa, raw1),
                ("unreg", q0_gpa, raw0),
                ("unreg", q1_gpa, raw1),
            ]
        );
    }

    #[test]
    fn pci_bus_pause_resume_msix_irqfds_and_bus_master_deactivate_queues() {
        use crate::pci_msi::{MsiMessageSink, PCI_MSIX_ENABLE};
        use crate::virtio::pci::{COMMON_QUEUE_MSIX_VECTOR, COMMON_QUEUE_SELECT};
        use std::os::unix::io::FromRawFd;
        use std::sync::atomic::{AtomicU64, AtomicUsize};

        struct TrackingSink {
            events: Mutex<Vec<&'static str>>,
            next_tok: AtomicU64,
        }
        impl MsiMessageSink for TrackingSink {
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
                self.events.lock().unwrap().push("bind");
                Ok(Some(self.next_tok.fetch_add(1, Ordering::Relaxed) + 1))
            }
            fn unbind_msi_irqfd(&self, _fd: RawFd, _token: u64) {
                self.events.lock().unwrap().push("unbind");
            }
            fn msi_count(&self) -> u64 {
                0
            }
        }

        struct DeactivateTrackingVirtio(Arc<AtomicUsize>);
        impl VirtioDevice for DeactivateTrackingVirtio {
            fn pci_device_id(&self) -> u16 {
                PCI_DEVICE_VIRTIO_VSOCK
            }
            fn pci_subsystem_id(&self) -> u16 {
                0x0013
            }
            fn pci_class_code(&self) -> u32 {
                0x028000
            }
            fn features(&self) -> u64 {
                VIRTIO_F_VERSION_1
            }
            fn queue_max_sizes(&self) -> &[u16] {
                &[16]
            }
            fn read_config(&self, _offset: u64, data: &mut [u8]) {
                data.fill(0x33);
            }
            fn process_queue(
                &self,
                _queue_index: u16,
                _queue: &mut crate::virtio::queue::VirtQueue,
                _mem: &GuestMemory,
            ) -> crate::virtio::QueueOutcome {
                crate::virtio::QueueOutcome::default()
            }
            fn deactivate_queues(&self) {
                self.0.fetch_add(1, Ordering::AcqRel);
            }
        }

        let deactivated = Arc::new(AtomicUsize::new(0));
        let sink = Arc::new(TrackingSink {
            events: Mutex::new(Vec::new()),
            next_tok: AtomicU64::new(0),
        });
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]));
        let mux = SpiMux::new(MockSpiBackend::new());
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(DeactivateTrackingVirtio(Arc::clone(&deactivated))),
            mem,
            mux.line(5, 30),
        ));

        let mut pipes = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(pipes.as_mut_ptr()) }, 0);
        let fd_arc = Arc::new(unsafe { OwnedFd::from_raw_fd(pipes[0]) });
        let _w = unsafe { OwnedFd::from_raw_fd(pipes[1]) };

        let mut bus = PciBus::new_with_msix_and_host_bridge(
            PCIE_MMIO32_BASE,
            PCIE_MMIO32_SIZE,
            Arc::clone(&sink) as Arc<dyn MsiMessageSink>,
        );
        bus.add_virtio_device(30, Arc::clone(&vpci)).unwrap();

        let bar0 = PCIE_MMIO32_BASE;
        let bar1 = PCIE_MMIO32_BASE + PAGE16K_BAR0_SIZE;
        let dev30 = ecam_off(30, 0);
        bus.ecam_write(dev30 + 0x10, &(bar0 as u32).to_le_bytes());
        bus.ecam_write(dev30 + 0x14, &(bar1 as u32).to_le_bytes());
        bus.ecam_write(
            dev30 + 0x04,
            &(PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER).to_le_bytes(),
        );
        bus.bar_write(bar1, &0x0809_0040u32.to_le_bytes());
        bus.bar_write(bar1 + 8, &1u32.to_le_bytes());
        bus.bar_write(bar1 + 12, &0u32.to_le_bytes());
        bus.ecam_write(dev30 + 0x42, &PCI_MSIX_ENABLE.to_le_bytes());

        vpci.attach_queue_irqfd(0, fd_arc, Arc::new(|_| {}));
        vpci.bar_write_page16k(COMMON_QUEUE_SELECT, &0u16.to_le_bytes());
        vpci.bar_write_page16k(COMMON_QUEUE_MSIX_VECTOR, &0u16.to_le_bytes());
        assert_eq!(*sink.events.lock().unwrap(), vec!["bind"]);

        // Pause unbinds KVM_IRQFD across all MSI-X slots; resume rebinds them.
        bus.pause_msix_irqfds();
        assert_eq!(*sink.events.lock().unwrap(), vec!["bind", "unbind"]);
        bus.resume_msix_irqfds();
        assert_eq!(*sink.events.lock().unwrap(), vec!["bind", "unbind", "bind"]);

        // Bring device to FEATURES_OK | DRIVER_OK, then verify clearing PCI_COMMAND_BUS_MASTER
        // calls deactivate_queues() while keeping BAR0 mapped.
        use crate::virtio::pci::{
            COMMON_DEVICE_STATUS, COMMON_DRIVER_FEATURE, COMMON_DRIVER_FEATURE_SELECT,
        };
        use crate::virtio::{
            VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK,
            VIRTIO_STATUS_FEATURES_OK,
        };
        vpci.bar_write_page16k(COMMON_DRIVER_FEATURE_SELECT, &1u32.to_le_bytes());
        vpci.bar_write_page16k(COMMON_DRIVER_FEATURE, &1u32.to_le_bytes());
        vpci.bar_write_page16k(
            COMMON_DEVICE_STATUS,
            &[VIRTIO_STATUS_ACKNOWLEDGE
                | VIRTIO_STATUS_DRIVER
                | VIRTIO_STATUS_FEATURES_OK
                | VIRTIO_STATUS_DRIVER_OK],
        );
        assert_eq!(deactivated.load(Ordering::Acquire), 0);
        bus.ecam_write(dev30 + 0x04, &PCI_COMMAND_MEMORY.to_le_bytes());
        assert_eq!(deactivated.load(Ordering::Acquire), 1);
        let mut dev_cfg = [0u8; 4];
        bus.bar_read(bar0 + PAGE16K_BAR0_DEVICE_OFF as u64, &mut dev_cfg);
        assert_eq!(dev_cfg, [0x33; 4]);
    }
}
