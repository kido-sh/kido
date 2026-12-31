pub mod blk;
pub mod cow;
#[allow(unused_imports)]
pub use kido_vmm::cow3;
pub mod fs;
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
pub mod input;
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
pub mod metal;
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
pub mod metal_trace;
pub mod net;
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
pub mod npu;
pub mod pci;
pub mod queue;
pub mod rng;
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
pub mod sound;
pub mod vsock;

use crate::memory::GuestMemory;
use crate::virtio::queue::VirtQueue;

#[allow(dead_code)]
pub const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
#[allow(dead_code)]
pub const VIRTIO_STATUS_DRIVER: u8 = 2;
pub const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
pub const VIRTIO_STATUS_FEATURES_OK: u8 = 8;
pub const VIRTIO_STATUS_DEVICE_NEEDS_RESET: u8 = 64;

pub const VIRTIO_RING_F_INDIRECT_DESC: u64 = 1u64 << 28;
pub const VIRTIO_RING_F_EVENT_IDX: u64 = 1u64 << 29;
pub const VIRTIO_F_VERSION_1: u64 = 1u64 << 32;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QueueOutcome {
    pub raise_irq: bool,
    pub needs_reset: bool,
    pub more_pending: bool,
}

pub trait VirtioDevice: Send + Sync {
    fn pci_vendor_id(&self) -> u16 {
        crate::pci::PCI_VENDOR_VIRTIO
    }
    fn pci_device_id(&self) -> u16;
    fn pci_subsystem_vendor_id(&self) -> u16 {
        crate::pci::PCI_VENDOR_VIRTIO
    }
    fn pci_subsystem_id(&self) -> u16;
    fn pci_class_code(&self) -> u32;
    fn features(&self) -> u64;
    fn set_negotiated_features(&self, _features: u64) {}
    fn queue_max_sizes(&self) -> &[u16];
    fn read_config(&self, offset: u64, data: &mut [u8]);
    fn write_config(&self, _offset: u64, _data: &[u8]) {}
    fn process_queue(
        &self,
        queue_index: u16,
        queue: &mut VirtQueue,
        mem: &GuestMemory,
    ) -> QueueOutcome;
    fn activate_queues(&self, _queues: &[VirtQueue], _mem: &GuestMemory) -> Result<(), String> {
        Ok(())
    }
    fn deactivate_queues(&self) {}
    fn drain_async(&self) -> Result<(), String> {
        Ok(())
    }
    fn before_snapshot(&self, _queues: &mut [VirtQueue], _mem: &GuestMemory) {}
    fn on_restore(
        &self,
        _queues: &[VirtQueue],
        _mem: &GuestMemory,
        _driver_ready: bool,
    ) -> Result<(), String> {
        Ok(())
    }
    fn reset(&self) {}
    fn flush(&self) {}
    fn is_dormant(&self) -> bool {
        false
    }
}
