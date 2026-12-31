#[cfg(target_os = "linux")]
use std::fs::OpenOptions;
#[cfg(target_os = "linux")]
use std::io;
#[cfg(target_os = "linux")]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(target_os = "linux")]
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "linux")]
use std::sync::atomic::AtomicU8;
#[cfg(any(target_os = "linux", test))]
use std::sync::atomic::AtomicU64;
#[cfg(any(target_os = "linux", test))]
use std::sync::{Arc, Mutex};
#[cfg(target_os = "linux")]
use std::thread;

use crate::memory::GuestMemory;
use crate::pci::PCI_DEVICE_VIRTIO_VSOCK;
#[cfg(any(target_os = "linux", test))]
use crate::virtio::pci::VirtioPciDevice;
use crate::virtio::queue::{QueueError, VirtQueue};
#[cfg(any(target_os = "linux", test))]
use crate::virtio::{VIRTIO_F_VERSION_1, VIRTIO_RING_F_INDIRECT_DESC};
use crate::virtio::{QueueOutcome, VirtioDevice};

/// Reserved CIDs 0 (hypervisor), 1 (local loopback), and 2 (host) are invalid for guests.
pub const MIN_GUEST_VSOCK_CID: u64 = 3;
/// Maximum valid 32-bit guest CID (`u32::MAX` is `VMADDR_CID_ANY`).
pub const MAX_GUEST_VSOCK_CID: u64 = (u32::MAX as u64) - 1;

pub const VIRTIO_SUBSYSTEM_VSOCK: u16 = 19;
pub const PCI_CLASS_VSOCK: u32 = 0x028000;

/// Event virtqueue index (`q2`) carrying device-to-driver transport events.
pub const VSOCK_EVENT_QUEUE: u16 = 2;
/// VirtIO 1.2 section 5.10.6.5 `VIRTIO_VSOCK_EVENT_TRANSPORT_RESET` (`id = 0`).
pub const VIRTIO_VSOCK_EVENT_TRANSPORT_RESET: u32 = 0;
/// Byte size of `struct virtio_vsock_event { __le32 id; }`.
const VIRTIO_VSOCK_EVENT_LEN: usize = std::mem::size_of::<u32>();

const VSOCK_QUEUE_SIZES: &[u16] = &[256, 256, 256];

/// Validates a guest `AF_VSOCK` Context Identifier (CID).
///
/// Linux `vhost-vsock` requires `3 <= cid <= u32::MAX - 1` (0, 1, 2, and `u32::MAX` are reserved).
pub fn validate_vsock_cid(cid: u64) -> Result<u64, String> {
    if !(MIN_GUEST_VSOCK_CID..=MAX_GUEST_VSOCK_CID).contains(&cid) {
        return Err(format!(
            "invalid vsock CID {cid} (must be in {MIN_GUEST_VSOCK_CID}..={MAX_GUEST_VSOCK_CID})"
        ));
    }
    Ok(cid)
}

/// Parses a CLI or slot-claim guest vsock CID string and validates its bounds.
pub fn parse_vsock_cid(raw: &str) -> Result<u64, String> {
    let cid = raw
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("invalid vsock CID '{raw}'"))?;
    validate_vsock_cid(cid)
}

// ============================================================================
// Linux /dev/vhost-vsock Kernel ABI Definitions & Backend
// ============================================================================

#[cfg(target_os = "linux")]
const VHOST_VSOCK_DEV_PATH: &str = "/dev/vhost-vsock";

#[cfg(target_os = "linux")]
const VHOST_GET_FEATURES: libc::Ioctl = 0x8008_af00u32 as libc::Ioctl;
#[cfg(target_os = "linux")]
const VHOST_SET_FEATURES: libc::Ioctl = 0x4008_af00u32 as libc::Ioctl;
#[cfg(target_os = "linux")]
const VHOST_SET_OWNER: libc::Ioctl = 0x0000_af01u32 as libc::Ioctl;
#[cfg(target_os = "linux")]
const VHOST_RESET_OWNER: libc::Ioctl = 0x0000_af02u32 as libc::Ioctl;
#[cfg(target_os = "linux")]
const VHOST_SET_MEM_TABLE: libc::Ioctl = 0x4008_af03u32 as libc::Ioctl;
#[cfg(target_os = "linux")]
const VHOST_SET_LOG_BASE: libc::Ioctl = 0x4008_af04u32 as libc::Ioctl;
#[cfg(target_os = "linux")]
const VHOST_SET_VRING_NUM: libc::Ioctl = 0x4008_af10u32 as libc::Ioctl;
#[cfg(target_os = "linux")]
const VHOST_SET_VRING_ADDR: libc::Ioctl = 0x4028_af11u32 as libc::Ioctl;
#[cfg(target_os = "linux")]
const VHOST_SET_VRING_BASE: libc::Ioctl = 0x4008_af12u32 as libc::Ioctl;
#[cfg(target_os = "linux")]
const VHOST_GET_VRING_BASE: libc::Ioctl = 0xc008_af12u32 as libc::Ioctl;
#[cfg(target_os = "linux")]
const VHOST_SET_VRING_KICK: libc::Ioctl = 0x4008_af20u32 as libc::Ioctl;
#[cfg(target_os = "linux")]
const VHOST_SET_VRING_CALL: libc::Ioctl = 0x4008_af21u32 as libc::Ioctl;
#[cfg(target_os = "linux")]
const VHOST_VSOCK_SET_GUEST_CID: libc::Ioctl = 0x4008_af60u32 as libc::Ioctl;
#[cfg(target_os = "linux")]
const VHOST_VSOCK_SET_RUNNING: libc::Ioctl = 0x4004_af61u32 as libc::Ioctl;

#[cfg(target_os = "linux")]
const VHOST_MAX_MEM_REGIONS: usize = 4;

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VhostMemoryRegion {
    guest_phys_addr: u64,
    memory_size: u64,
    userspace_addr: u64,
    flags_padding: u64,
}

#[cfg(target_os = "linux")]
const _: () = assert!(std::mem::size_of::<VhostMemoryRegion>() == 32);

#[cfg(target_os = "linux")]
#[repr(C)]
struct VhostMemoryTable {
    nregions: u32,
    padding: u32,
    regions: [VhostMemoryRegion; VHOST_MAX_MEM_REGIONS],
}

#[cfg(target_os = "linux")]
const _: () = assert!(std::mem::size_of::<VhostMemoryTable>() == 8 + 32 * VHOST_MAX_MEM_REGIONS);

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
struct VhostVringState {
    index: u32,
    num: u32,
}

#[cfg(target_os = "linux")]
const _: () = assert!(std::mem::size_of::<VhostVringState>() == 8);

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
struct VhostVringAddr {
    index: u32,
    flags: u32,
    desc_user_addr: u64,
    used_user_addr: u64,
    avail_user_addr: u64,
    log_guest_addr: u64,
}

#[cfg(target_os = "linux")]
const _: () = assert!(std::mem::size_of::<VhostVringAddr>() == 40);

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
struct VhostVringFile {
    index: u32,
    fd: i32,
}

#[cfg(target_os = "linux")]
const _: () = assert!(std::mem::size_of::<VhostVringFile>() == 8);

#[cfg(target_os = "linux")]
fn create_nonblock_eventfd() -> Result<OwnedFd, String> {
    let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if fd < 0 {
        return Err(format!("eventfd: {}", io::Error::last_os_error()));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(target_os = "linux")]
fn signal_eventfd(fd: RawFd) {
    let val: u64 = 1;
    let _ = unsafe { libc::write(fd, (&val as *const u64).cast::<libc::c_void>(), 8) };
}

#[cfg(target_os = "linux")]
fn drain_eventfd(fd: RawFd) -> bool {
    let mut val: u64 = 0;
    let n = unsafe { libc::read(fd, (&mut val as *mut u64).cast::<libc::c_void>(), 8) };
    n == 8 && val > 0
}

#[cfg(target_os = "linux")]
fn ioctl_retry_void(fd: RawFd, req: libc::Ioctl) -> Result<(), io::Error> {
    loop {
        let rc = unsafe { libc::ioctl(fd, req) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

#[cfg(target_os = "linux")]
fn ioctl_retry_ptr<T>(fd: RawFd, req: libc::Ioctl, arg: *mut T) -> Result<(), io::Error> {
    loop {
        let rc = unsafe { libc::ioctl(fd, req, arg) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

/// Linux kernel `uapi/linux/vhost_types.h`: enables dirty-page logging for all
/// DMA writes issued by vhost kernel workers into guest physical memory.
#[cfg(any(target_os = "linux", test))]
pub const VHOST_F_LOG_ALL: u64 = 1u64 << 26;
/// Linux kernel `uapi/linux/vhost_types.h`: bit index in `vhost_vring_addr.flags`
/// enabling dirty logging of used-ring writes at `log_guest_addr`.
#[cfg(any(target_os = "linux", test))]
pub const VHOST_VRING_F_LOG: u32 = 0;
/// Linux kernel `uapi/linux/vhost_types.h`: fixed 4 KiB page granularity of the
/// `VHOST_SET_LOG_BASE` bitmap (even on 16 KiB / 64 KiB host page kernels).
#[cfg(any(target_os = "linux", test))]
pub const VHOST_LOG_PAGE: u64 = 0x1000;
/// Upper bound on anonymous dirty-log mapping (64 MiB covers up to 2 TiB max GPA).
#[cfg(any(target_os = "linux", test))]
const MAX_VHOST_LOG_BYTES: usize = 64 * 1024 * 1024;
/// Explicit fail-closed error prefix when `vhost-vsock` dirty logging cannot be activated.
#[cfg(any(target_os = "linux", test))]
pub const VHOST_DIRTY_LOG_UNAVAILABLE_ERR: &str =
    "vhost-vsock dirty logging unavailable; cannot safely live-precopy";

/// Page-aligned anonymous zeroed bitmap registered via `VHOST_SET_LOG_BASE`.
///
/// Linux `vhost` indexes bits by `gpa / VHOST_LOG_PAGE` (4 KiB units). Using an
/// anonymous `MAP_PRIVATE | MAP_ANONYMOUS` mapping and scanning only guest RAM
/// region ranges ensures MMIO holes (for example below ARM64 `RAM_BASE` or the
/// x86_64 PCI hole) remain demand-zeroed with zero resident pages.
#[cfg(any(target_os = "linux", test))]
pub struct VhostDirtyLog {
    ptr: *mut u8,
    mapped_len: usize,
    max_gpa_end: u64,
}

#[cfg(any(target_os = "linux", test))]
unsafe impl Send for VhostDirtyLog {}
#[cfg(any(target_os = "linux", test))]
unsafe impl Sync for VhostDirtyLog {}

#[cfg(any(target_os = "linux", test))]
impl VhostDirtyLog {
    pub fn allocate_for_regions(regions: &[(u64, usize, usize)]) -> Result<Self, String> {
        if regions.is_empty() {
            return Err("cannot allocate vhost dirty log for empty guest memory".to_string());
        }
        let mut max_gpa_end: u64 = 0;
        for &(gpa, _host_off, byte_len) in regions {
            let end = gpa
                .checked_add(byte_len as u64)
                .ok_or_else(|| "guest memory region GPA overflows u64".to_string())?;
            if end > max_gpa_end {
                max_gpa_end = end;
            }
        }
        if max_gpa_end == 0 {
            return Err("cannot allocate vhost dirty log for zero-sized guest memory".to_string());
        }
        let total_vhost_pages = max_gpa_end.div_ceil(VHOST_LOG_PAGE);
        let raw_bytes_u64 = total_vhost_pages.div_ceil(8);
        let raw_bytes = usize::try_from(raw_bytes_u64)
            .map_err(|_| "vhost dirty log byte size overflows usize".to_string())?;
        let page_align = crate::memory::host_page_size().max(std::mem::size_of::<u64>());
        let mapped_len = raw_bytes
            .checked_next_multiple_of(page_align)
            .ok_or_else(|| "vhost dirty log aligned size overflow".to_string())?;
        if mapped_len == 0 || mapped_len > MAX_VHOST_LOG_BYTES {
            return Err(format!(
                "vhost dirty log size {mapped_len} exceeds limit {MAX_VHOST_LOG_BYTES}"
            ));
        }

        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                mapped_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED || ptr.is_null() {
            return Err(format!(
                "mmap vhost dirty log ({mapped_len} bytes): {}",
                std::io::Error::last_os_error()
            ));
        }
        debug_assert!((ptr as usize).is_multiple_of(std::mem::align_of::<AtomicU64>()));
        Ok(Self {
            ptr: ptr.cast::<u8>(),
            mapped_len,
            max_gpa_end,
        })
    }

    pub fn base_addr(&self) -> u64 {
        self.ptr as u64
    }

    #[cfg(test)]
    pub fn mapped_len(&self) -> usize {
        self.mapped_len
    }

    /// Atomically marks the 4 KiB vhost log bit for `gpa` (test helper simulating kernel DMA).
    #[cfg(test)]
    pub fn mark_gpa_dirty_for_test(&self, gpa: u64) {
        assert!(gpa < self.max_gpa_end, "test GPA {gpa:#x} out of log bounds");
        let page_bit = (gpa / VHOST_LOG_PAGE) as usize;
        let word_idx = page_bit / 64;
        let bit_in_word = page_bit % 64;
        let word_ptr = unsafe { self.ptr.cast::<AtomicU64>().add(word_idx) };
        let mask = (1u64 << bit_in_word).to_le();
        unsafe { &*word_ptr }.fetch_or(mask, Ordering::Release);
    }

    /// Atomically harvests and clears all dirty 4 KiB vhost log bits overlapping `regions`,
    /// translating each dirty GPA into the corresponding `host_page_sz` bit inside `dst`.
    /// Leaves MMIO holes untouched so unmapped zero pages are never faulted into RSS.
    pub fn harvest_into_ram_bitmap(
        &self,
        regions: &[(u64, usize, usize)],
        host_page_sz: usize,
        dst: &mut [u64],
    ) {
        if host_page_sz == 0 || dst.is_empty() {
            return;
        }
        let words_total = self.mapped_len / std::mem::size_of::<u64>();
        let base_words = self.ptr.cast::<AtomicU64>();

        for &(gpa, host_off, byte_len) in regions {
            if byte_len == 0 {
                continue;
            }
            let Some(gpa_end) = gpa.checked_add(byte_len as u64) else {
                continue;
            };
            let clamped_end = gpa_end.min(self.max_gpa_end);
            if clamped_end <= gpa {
                continue;
            }
            let first_bit = (gpa / VHOST_LOG_PAGE) as usize;
            let end_bit = clamped_end.div_ceil(VHOST_LOG_PAGE) as usize;
            let first_word = first_bit / 64;
            let last_word = (end_bit - 1) / 64;

            for word_idx in first_word..=last_word.min(words_total.saturating_sub(1)) {
                let word_start_bit = word_idx * 64;
                let lo = first_bit.saturating_sub(word_start_bit);
                let hi = (end_bit - word_start_bit).min(64);
                let mask_host = if lo == 0 && hi == 64 {
                    u64::MAX
                } else {
                    let width = hi - lo;
                    ((1u64 << width) - 1) << lo
                };
                let mask_le = mask_host.to_le();
                let atom = unsafe { &*base_words.add(word_idx) };
                // Fast read avoids dirtying zeroed shared anonymous pages when idle.
                let peek = u64::from_le(atom.load(Ordering::Acquire)) & mask_host;
                if peek == 0 {
                    continue;
                }
                let prev = u64::from_le(atom.fetch_and(!mask_le, Ordering::AcqRel)) & mask_host;
                let mut bits = prev;
                while bits != 0 {
                    let tz = bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    let vhost_page = (word_start_bit + tz) as u64;
                    let page_gpa = vhost_page * VHOST_LOG_PAGE;
                    let rel = page_gpa.saturating_sub(gpa) as usize;
                    if rel < byte_len {
                        let host_page = (host_off + rel) / host_page_sz;
                        let dst_w = host_page / 64;
                        if dst_w < dst.len() {
                            dst[dst_w] |= 1u64 << (host_page % 64);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(any(target_os = "linux", test))]
impl Drop for VhostDirtyLog {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.mapped_len > 0 {
            unsafe {
                let _ = libc::munmap(self.ptr.cast::<libc::c_void>(), self.mapped_len);
            }
        }
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VhostQueueConfig {
    index: u32,
    size: u16,
    base: u16,
    desc_hva: u64,
    avail_hva: u64,
    used_hva: u64,
    used_gpa: u64,
    log_used: bool,
}

#[cfg(any(target_os = "linux", test))]
trait VhostVsockOps: Send + Sync {
    fn kernel_features(&self) -> u64;
    fn set_features(&self, features: u64) -> Result<(), String>;
    fn set_log_base(&self, base_addr: u64) -> Result<(), String>;
    fn set_vring_addr(&self, cfg: VhostQueueConfig, log_used: bool) -> Result<(), String>;
    fn configure_vring(&self, cfg: VhostQueueConfig) -> Result<(), String>;
    fn get_vring_base(&self, queue_index: u32) -> Result<u16, String>;
    fn set_running(&self, running: bool) -> Result<(), String>;
    fn kick(&self, queue_index: usize);
    fn attach_vpci(&self, vpci: &Arc<VirtioPciDevice>);
    #[cfg(target_os = "linux")]
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    fn kick_eventfds(&self) -> Option<[Arc<OwnedFd>; 2]> {
        None
    }
    #[cfg(target_os = "linux")]
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    fn call_eventfds(&self) -> Option<[Arc<OwnedFd>; 2]> {
        None
    }
    #[cfg_attr(
        not(all(target_os = "linux", target_arch = "aarch64")),
        allow(dead_code)
    )]
    fn set_irqfd_bound(&self, _queue_index: usize, _bound: bool) {}
    #[cfg(test)]
    fn irqfd_bound_mask(&self) -> u8 {
        0
    }
    fn ensure_irq_thread(&self);
    fn quiesce_irq_thread(&self);
    fn quiesce_irq_thread_for_reset(&self) {
        self.quiesce_irq_thread();
    }
    fn drain_eventfds(&self) {}
    fn shutdown_irq_thread(&self);
}

#[cfg(target_os = "linux")]
struct KernelIrqState {
    vpci: Option<std::sync::Weak<VirtioPciDevice>>,
    irq_thread: Option<thread::JoinHandle<()>>,
}

#[cfg(target_os = "linux")]
struct KernelVhostVsock {
    fd: OwnedFd,
    kernel_features: u64,
    kick_fds: [Arc<OwnedFd>; 2],
    call_fds: [Arc<OwnedFd>; 2],
    stop_fd: OwnedFd,
    reconfig_fd: OwnedFd,
    irqfd_bound_mask: Arc<AtomicU8>,
    irq_stop: Arc<AtomicBool>,
    stopped: AtomicBool,
    quiesce_mu: Mutex<()>,
    irq: Mutex<KernelIrqState>,
}

#[cfg(target_os = "linux")]
impl KernelVhostVsock {
    fn open_and_configure(cid: u64, mem: &GuestMemory) -> Result<Self, String> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(VHOST_VSOCK_DEV_PATH)
            .map_err(|e| format!("open {VHOST_VSOCK_DEV_PATH}: {e}"))?;
        let fd: OwnedFd = file.into();

        ioctl_retry_void(fd.as_raw_fd(), VHOST_SET_OWNER)
            .map_err(|e| format!("VHOST_SET_OWNER on {VHOST_VSOCK_DEV_PATH}: {e}"))?;

        let mut kernel_features: u64 = 0;
        ioctl_retry_ptr(fd.as_raw_fd(), VHOST_GET_FEATURES, &mut kernel_features)
            .map_err(|e| format!("VHOST_GET_FEATURES on {VHOST_VSOCK_DEV_PATH}: {e}"))?;

        let regions = mem.regions();
        if regions.is_empty() || regions.len() > VHOST_MAX_MEM_REGIONS {
            return Err(format!(
                "unsupported guest memory region count {} for vhost-vsock",
                regions.len()
            ));
        }
        let mut table = VhostMemoryTable {
            nregions: regions.len() as u32,
            padding: 0,
            regions: [VhostMemoryRegion::default(); VHOST_MAX_MEM_REGIONS],
        };
        for (i, (gpa, host_off, byte_len)) in regions.into_iter().enumerate() {
            table.regions[i] = VhostMemoryRegion {
                guest_phys_addr: gpa,
                memory_size: byte_len as u64,
                userspace_addr: unsafe { mem.host_ptr().add(host_off) } as u64,
                flags_padding: 0,
            };
        }
        ioctl_retry_ptr(fd.as_raw_fd(), VHOST_SET_MEM_TABLE, &mut table)
            .map_err(|e| format!("VHOST_SET_MEM_TABLE on {VHOST_VSOCK_DEV_PATH}: {e}"))?;

        let mut cid_arg = cid;
        ioctl_retry_ptr(fd.as_raw_fd(), VHOST_VSOCK_SET_GUEST_CID, &mut cid_arg).map_err(|e| {
            format!("VHOST_VSOCK_SET_GUEST_CID({cid}) on {VHOST_VSOCK_DEV_PATH}: {e}")
        })?;

        let kick_fds = [
            Arc::new(create_nonblock_eventfd()?),
            Arc::new(create_nonblock_eventfd()?),
        ];
        let call_fds = [
            Arc::new(create_nonblock_eventfd()?),
            Arc::new(create_nonblock_eventfd()?),
        ];
        let stop_fd = create_nonblock_eventfd()?;
        let reconfig_fd = create_nonblock_eventfd()?;

        Ok(Self {
            fd,
            kernel_features,
            kick_fds,
            call_fds,
            stop_fd,
            reconfig_fd,
            irqfd_bound_mask: Arc::new(AtomicU8::new(0)),
            irq_stop: Arc::new(AtomicBool::new(false)),
            stopped: AtomicBool::new(false),
            quiesce_mu: Mutex::new(()),
            irq: Mutex::new(KernelIrqState {
                vpci: None,
                irq_thread: None,
            }),
        })
    }
}

#[cfg(target_os = "linux")]
impl VhostVsockOps for KernelVhostVsock {
    fn kernel_features(&self) -> u64 {
        self.kernel_features
    }

    fn set_features(&self, features: u64) -> Result<(), String> {
        let mut feats = features;
        ioctl_retry_ptr(self.fd.as_raw_fd(), VHOST_SET_FEATURES, &mut feats)
            .map_err(|e| format!("VHOST_SET_FEATURES: {e}"))
    }

    fn set_log_base(&self, base_addr: u64) -> Result<(), String> {
        let mut base = base_addr;
        ioctl_retry_ptr(self.fd.as_raw_fd(), VHOST_SET_LOG_BASE, &mut base)
            .map_err(|e| format!("VHOST_SET_LOG_BASE: {e}"))
    }

    fn set_vring_addr(&self, cfg: VhostQueueConfig, log_used: bool) -> Result<(), String> {
        let q_idx = cfg.index as usize;
        let mut addr = VhostVringAddr {
            index: cfg.index,
            flags: if log_used { 1u32 << VHOST_VRING_F_LOG } else { 0 },
            desc_user_addr: cfg.desc_hva,
            used_user_addr: cfg.used_hva,
            avail_user_addr: cfg.avail_hva,
            log_guest_addr: if log_used { cfg.used_gpa } else { 0 },
        };
        ioctl_retry_ptr(self.fd.as_raw_fd(), VHOST_SET_VRING_ADDR, &mut addr)
            .map_err(|e| format!("VHOST_SET_VRING_ADDR(q={q_idx}): {e}"))
    }

    fn configure_vring(&self, cfg: VhostQueueConfig) -> Result<(), String> {
        let q_idx = cfg.index as usize;
        let mut num_st = VhostVringState {
            index: cfg.index,
            num: u32::from(cfg.size),
        };
        ioctl_retry_ptr(self.fd.as_raw_fd(), VHOST_SET_VRING_NUM, &mut num_st)
            .map_err(|e| format!("VHOST_SET_VRING_NUM(q={q_idx}): {e}"))?;

        let mut base_st = VhostVringState {
            index: cfg.index,
            num: u32::from(cfg.base),
        };
        ioctl_retry_ptr(self.fd.as_raw_fd(), VHOST_SET_VRING_BASE, &mut base_st)
            .map_err(|e| format!("VHOST_SET_VRING_BASE(q={q_idx}): {e}"))?;

        self.set_vring_addr(cfg, cfg.log_used)?;

        let mut kick_file = VhostVringFile {
            index: cfg.index,
            fd: self.kick_fds[q_idx].as_raw_fd(),
        };
        ioctl_retry_ptr(self.fd.as_raw_fd(), VHOST_SET_VRING_KICK, &mut kick_file)
            .map_err(|e| format!("VHOST_SET_VRING_KICK(q={q_idx}): {e}"))?;

        let mut call_file = VhostVringFile {
            index: cfg.index,
            fd: self.call_fds[q_idx].as_raw_fd(),
        };
        ioctl_retry_ptr(self.fd.as_raw_fd(), VHOST_SET_VRING_CALL, &mut call_file)
            .map_err(|e| format!("VHOST_SET_VRING_CALL(q={q_idx}): {e}"))
    }

    fn get_vring_base(&self, queue_index: u32) -> Result<u16, String> {
        let mut st = VhostVringState {
            index: queue_index,
            num: 0,
        };
        ioctl_retry_ptr(self.fd.as_raw_fd(), VHOST_GET_VRING_BASE, &mut st)
            .map_err(|e| format!("VHOST_GET_VRING_BASE(q={queue_index}): {e}"))?;
        Ok(st.num as u16)
    }

    fn set_running(&self, running: bool) -> Result<(), String> {
        let mut flag: libc::c_int = i32::from(running);
        ioctl_retry_ptr(self.fd.as_raw_fd(), VHOST_VSOCK_SET_RUNNING, &mut flag)
            .map_err(|e| format!("VHOST_VSOCK_SET_RUNNING({flag}): {e}"))
    }

    fn kick(&self, queue_index: usize) {
        signal_eventfd(self.kick_fds[queue_index].as_raw_fd());
    }

    fn attach_vpci(&self, vpci: &Arc<VirtioPciDevice>) {
        let mut irq = self.irq.lock().unwrap();
        irq.vpci = Some(Arc::downgrade(vpci));
    }

    fn kick_eventfds(&self) -> Option<[Arc<OwnedFd>; 2]> {
        Some([Arc::clone(&self.kick_fds[0]), Arc::clone(&self.kick_fds[1])])
    }

    fn call_eventfds(&self) -> Option<[Arc<OwnedFd>; 2]> {
        Some([Arc::clone(&self.call_fds[0]), Arc::clone(&self.call_fds[1])])
    }

    fn set_irqfd_bound(&self, queue_index: usize, bound: bool) {
        if queue_index >= 2 {
            return;
        }
        let bit = 1u8 << queue_index;
        let prev = if bound {
            self.irqfd_bound_mask.fetch_or(bit, Ordering::AcqRel)
        } else {
            self.irqfd_bound_mask.fetch_and(!bit, Ordering::AcqRel)
        };
        if ((prev & bit) != 0) != bound {
            signal_eventfd(self.reconfig_fd.as_raw_fd());
        }
    }

    #[cfg(test)]
    fn irqfd_bound_mask(&self) -> u8 {
        self.irqfd_bound_mask.load(Ordering::Acquire)
    }

    fn ensure_irq_thread(&self) {
        if self.stopped.load(Ordering::Acquire) {
            return;
        }
        let _quiesce = self.quiesce_mu.lock().unwrap();
        let mut irq = self.irq.lock().unwrap();
        if self.stopped.load(Ordering::Acquire) || irq.irq_thread.is_some() {
            return;
        }
        let Some(vpci_weak) = irq.vpci.clone() else {
            return;
        };
        let _ = drain_eventfd(self.stop_fd.as_raw_fd());
        let _ = drain_eventfd(self.reconfig_fd.as_raw_fd());
        self.irq_stop.store(false, Ordering::Release);
        let call0 = self.call_fds[0].as_raw_fd();
        let call1 = self.call_fds[1].as_raw_fd();
        let stop = self.stop_fd.as_raw_fd();
        let reconfig = self.reconfig_fd.as_raw_fd();
        let bound_mask = Arc::clone(&self.irqfd_bound_mask);
        let irq_stop = Arc::clone(&self.irq_stop);
        if let Ok(handle) = thread::Builder::new()
            .name("vhost-vsock-irq".to_string())
            .spawn(move || {
                let mut pfds = [
                    libc::pollfd {
                        fd: call0,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: call1,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: stop,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: reconfig,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                while !irq_stop.load(Ordering::Acquire) {
                    let bound = bound_mask.load(Ordering::Acquire);
                    pfds[0].fd = if (bound & 1) != 0 { -1 } else { call0 };
                    pfds[1].fd = if (bound & 2) != 0 { -1 } else { call1 };
                    for p in &mut pfds {
                        p.revents = 0;
                    }
                    let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 4, -1) };
                    if rc < 0 {
                        if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        break;
                    }
                    if (pfds[2].revents & libc::POLLIN) != 0 {
                        let _ = drain_eventfd(stop);
                        break;
                    }
                    if (pfds[3].revents & libc::POLLIN) != 0 {
                        let _ = drain_eventfd(reconfig);
                    }
                    let cur_bound = bound_mask.load(Ordering::Acquire);
                    let q0_hit = (cur_bound & 1) == 0
                        && (pfds[0].revents & libc::POLLIN) != 0
                        && drain_eventfd(call0);
                    let q1_hit = (cur_bound & 2) == 0
                        && (pfds[1].revents & libc::POLLIN) != 0
                        && drain_eventfd(call1);
                    if q0_hit || q1_hit {
                        if let Some(vpci) = vpci_weak.upgrade() {
                            if q0_hit {
                                vpci.raise_queue_used_irq(0);
                            }
                            if q1_hit {
                                vpci.raise_queue_used_irq(1);
                            }
                        } else {
                            break;
                        }
                    }
                }
            })
        {
            irq.irq_thread = Some(handle);
        }
    }

    fn quiesce_irq_thread(&self) {
        self.quiesce_irq_thread_inner(true);
    }

    fn quiesce_irq_thread_for_reset(&self) {
        self.quiesce_irq_thread_inner(false);
    }

    fn drain_eventfds(&self) {
        let _ = drain_eventfd(self.kick_fds[0].as_raw_fd());
        let _ = drain_eventfd(self.kick_fds[1].as_raw_fd());
        let _ = drain_eventfd(self.call_fds[0].as_raw_fd());
        let _ = drain_eventfd(self.call_fds[1].as_raw_fd());
    }

    fn shutdown_irq_thread(&self) {
        let _quiesce = self.quiesce_mu.lock().unwrap();
        let handle = {
            let mut irq = self.irq.lock().unwrap();
            self.stopped.store(true, Ordering::Release);
            self.irq_stop.store(true, Ordering::Release);
            signal_eventfd(self.stop_fd.as_raw_fd());
            irq.irq_thread.take()
        };
        if let Some(h) = handle {
            let _ = h.join();
        }
    }
}

#[cfg(target_os = "linux")]
impl KernelVhostVsock {
    fn quiesce_irq_thread_inner(&self, raise_pending: bool) {
        // Serialize stop -> join -> drain/clear across concurrent callers (for example
        // simultaneous device reset and BUS_MASTER disable on different vCPUs) while
        // keeping `quiesce_mu` outside `VirtioPciDevice::state` / `runtime` and never
        // acquired by the IRQ thread itself.
        let (vpci_weak, q0_hit, q1_hit) = {
            let _quiesce = self.quiesce_mu.lock().unwrap();
            let (handle, vpci_weak) = {
                let mut irq = self.irq.lock().unwrap();
                self.irq_stop.store(true, Ordering::Release);
                signal_eventfd(self.stop_fd.as_raw_fd());
                (irq.irq_thread.take(), irq.vpci.clone())
            };
            if let Some(h) = handle {
                let _ = h.join();
            }
            {
                let _irq = self.irq.lock().unwrap();
                let _ = drain_eventfd(self.stop_fd.as_raw_fd());
                let _ = drain_eventfd(self.reconfig_fd.as_raw_fd());
                if !self.stopped.load(Ordering::Acquire) {
                    self.irq_stop.store(false, Ordering::Release);
                }
            }
            // Flush any completion signaled on unbound call_fds right before VHOST_VSOCK_SET_RUNNING(0)
            // synchronously while paused so vpci.isr_status, SpiMux, and vGIC stay consistent.
            // Bound call_fds already injected directly via KVM_IRQFD; drain their stale counter silently.
            let bound = self.irqfd_bound_mask.load(Ordering::Acquire);
            let q0_hit = drain_eventfd(self.call_fds[0].as_raw_fd()) && (bound & 1) == 0;
            let q1_hit = drain_eventfd(self.call_fds[1].as_raw_fd()) && (bound & 2) == 0;
            (vpci_weak, q0_hit, q1_hit)
        };
        if raise_pending && (q0_hit || q1_hit) {
            if let Some(vpci) = vpci_weak.and_then(|w| w.upgrade()) {
                if q0_hit {
                    vpci.raise_queue_used_irq(0);
                }
                if q1_hit {
                    vpci.raise_queue_used_irq(1);
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for KernelVhostVsock {
    fn drop(&mut self) {
        self.shutdown_irq_thread();
        let _ = ioctl_retry_void(self.fd.as_raw_fd(), VHOST_RESET_OWNER);
    }
}

#[cfg(any(target_os = "linux", test))]
struct VhostRuntime {
    features_set: bool,
    queue_ready: [bool; 2],
    configured_bases: [u16; 2],
    last_queue_cfg: [Option<VhostQueueConfig>; 2],
    /// Mapped dirty-log bitmap. Once registered via `VHOST_SET_LOG_BASE` with any logging
    /// flag enabled, NEVER dropped (`munmap`d) unless both `VHOST_VRING_F_LOG` and
    /// `VHOST_F_LOG_ALL` are confirmed cleared or `/dev/vhost-vsock` itself is closed on drop.
    dirty_log: Option<VhostDirtyLog>,
    /// True only when dirty logging is fully armed across `VHOST_F_LOG_ALL` and all ready queues.
    dirty_log_active: bool,
    dma_deactivated: bool,
    running: bool,
}

/// Linux kernel `/dev/vhost-vsock` device handle and virtqueue wiring.
///
/// Field drop order is load-bearing: `ops` drops BEFORE `runtime`, closing
/// `/dev/vhost-vsock` (`VHOST_RESET_OWNER` + `close(fd)`) before any retained
/// `VhostDirtyLog` mapping is `munmap`d.
#[cfg(any(target_os = "linux", test))]
pub struct VhostVsockBackend {
    guest_cid: u64,
    ops: Box<dyn VhostVsockOps>,
    running_fast: AtomicBool,
    runtime: Mutex<VhostRuntime>,
}

#[cfg(any(target_os = "linux", test))]
impl VhostVsockBackend {
    fn from_ops(cid: u64, ops: Box<dyn VhostVsockOps>) -> Self {
        Self {
            guest_cid: cid,
            ops,
            running_fast: AtomicBool::new(false),
            runtime: Mutex::new(VhostRuntime {
                features_set: false,
                queue_ready: [false, false],
                configured_bases: [0, 0],
                last_queue_cfg: [None, None],
                dirty_log: None,
                dirty_log_active: false,
                dma_deactivated: false,
                running: false,
            }),
        }
    }

    fn base_kernel_features(&self) -> u64 {
        self.ops.kernel_features() & (VIRTIO_F_VERSION_1 | VIRTIO_RING_F_INDIRECT_DESC)
    }

    /// Enables kernel dirty-page logging (`VHOST_SET_LOG_BASE`, `VHOST_F_LOG_ALL`, and
    /// `VHOST_VRING_F_LOG` with `log_guest_addr = used_ring`) for all active queues.
    /// Fails closed with `VHOST_DIRTY_LOG_UNAVAILABLE_ERR` if the kernel lacks support.
    /// Never unmaps `VhostDirtyLog` if a rollback ioctl fails.
    pub fn enable_dirty_log(&self, mem: &GuestMemory) -> Result<(), String> {
        let mut rt = self.runtime.lock().unwrap();
        if rt.dirty_log_active {
            return Ok(());
        }
        if (self.ops.kernel_features() & VHOST_F_LOG_ALL) == 0 {
            return Err(format!(
                "{VHOST_DIRTY_LOG_UNAVAILABLE_ERR}: kernel lacks VHOST_F_LOG_ALL"
            ));
        }
        // Reuse any mapping retained after a prior rollback/disable failure so we never
        // unmap an address the kernel may still hold in `log_base`.
        let was_retained = rt.dirty_log.is_some();
        let log = match rt.dirty_log.take() {
            Some(existing) => existing,
            None => {
                let regions = mem.regions();
                VhostDirtyLog::allocate_for_regions(&regions)
                    .map_err(|e| format!("{VHOST_DIRTY_LOG_UNAVAILABLE_ERR}: {e}"))?
            }
        };

        if let Err(e) = self.ops.set_log_base(log.base_addr()) {
            if was_retained {
                rt.dirty_log = Some(log);
            }
            return Err(format!("{VHOST_DIRTY_LOG_UNAVAILABLE_ERR}: {e}"));
        }
        let base_feats = self.base_kernel_features();
        if let Err(e) = self.ops.set_features(base_feats | VHOST_F_LOG_ALL) {
            if was_retained {
                rt.dirty_log = Some(log);
            }
            return Err(format!("{VHOST_DIRTY_LOG_UNAVAILABLE_ERR}: {e}"));
        }
        rt.features_set = true;

        let mut updated_queues: Vec<VhostQueueConfig> = Vec::with_capacity(2);
        for q_idx in 0..2 {
            if rt.queue_ready[q_idx] {
                if let Some(cfg) = rt.last_queue_cfg[q_idx] {
                    if let Err(e) = self.ops.set_vring_addr(cfg, true) {
                        let mut rollback_ok = true;
                        for prev in updated_queues {
                            if self.ops.set_vring_addr(prev, false).is_ok() {
                                if let Some(ref mut slot) = rt.last_queue_cfg[prev.index as usize] {
                                    slot.log_used = false;
                                }
                            } else {
                                rollback_ok = false;
                            }
                        }
                        if self.ops.set_features(base_feats).is_err() {
                            rollback_ok = false;
                        }
                        if !rollback_ok || was_retained {
                            // Keep mapped until disable succeeds or /dev/vhost-vsock closes on drop.
                            rt.dirty_log = Some(log);
                        }
                        rt.dirty_log_active = false;
                        return Err(format!("{VHOST_DIRTY_LOG_UNAVAILABLE_ERR}: {e}"));
                    }
                    updated_queues.push(cfg);
                    if let Some(ref mut slot) = rt.last_queue_cfg[q_idx] {
                        slot.log_used = true;
                    }
                }
            }
        }
        rt.dirty_log = Some(log);
        rt.dirty_log_active = true;
        Ok(())
    }

    /// Atomically harvests and clears kernel `vhost-vsock` dirty RAM bits into `dst`.
    pub fn harvest_dirty_into_ram_bitmap(
        &self,
        mem: &GuestMemory,
        host_page_sz: usize,
        dst: &mut [u64],
    ) {
        let rt = self.runtime.lock().unwrap();
        if rt.dirty_log_active {
            if let Some(ref log) = rt.dirty_log {
                let regions = mem.regions();
                log.harvest_into_ram_bitmap(&regions, host_page_sz, dst);
            }
        }
    }

    /// Disables kernel dirty logging (`VHOST_VRING_F_LOG` then `VHOST_F_LOG_ALL`) BEFORE
    /// unmapping `VhostDirtyLog` so the kernel worker can never write into an unmapped page.
    /// On ANY error, keeps `VhostDirtyLog` mapped regardless of `rt.running` (since `resume()`
    /// may restart DMA writes) until a later disable succeeds or `/dev/vhost-vsock` is closed.
    pub fn disable_dirty_log(&self) -> Result<(), String> {
        let mut rt = self.runtime.lock().unwrap();
        if rt.dirty_log.is_none() {
            rt.dirty_log_active = false;
            return Ok(());
        }
        let mut first_err: Option<String> = None;
        for q_idx in 0..2 {
            if rt.queue_ready[q_idx] {
                if let Some(cfg) = rt.last_queue_cfg[q_idx] {
                    if let Err(e) = self.ops.set_vring_addr(cfg, false) {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    } else if let Some(ref mut slot) = rt.last_queue_cfg[q_idx] {
                        slot.log_used = false;
                    }
                }
            }
        }
        let base_feats = self.base_kernel_features();
        if let Err(e) = self.ops.set_features(base_feats) {
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
        rt.dirty_log_active = false;
        if first_err.is_none() {
            rt.dirty_log = None;
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    #[cfg(test)]
    fn has_mapped_dirty_log_for_test(&self) -> bool {
        self.runtime.lock().unwrap().dirty_log.is_some()
    }

    #[cfg(test)]
    fn queue_log_used_for_test(&self, q_idx: usize) -> Option<bool> {
        self.runtime.lock().unwrap().last_queue_cfg[q_idx].map(|c| c.log_used)
    }

    #[cfg(test)]
    fn mark_dirty_gpa_for_test(&self, gpa: u64) {
        let rt = self.runtime.lock().unwrap();
        rt.dirty_log
            .as_ref()
            .expect("dirty log active")
            .mark_gpa_dirty_for_test(gpa);
    }

    /// Opens `/dev/vhost-vsock`, acquires ownership (`VHOST_SET_OWNER`), registers
    /// guest RAM regions (`VHOST_SET_MEM_TABLE`), and binds `guest_cid` via
    /// `VHOST_VSOCK_SET_GUEST_CID`.
    #[cfg(target_os = "linux")]
    pub fn open_and_configure(guest_cid: u64, mem: &GuestMemory) -> Result<Self, String> {
        let cid = validate_vsock_cid(guest_cid)?;
        let kernel = KernelVhostVsock::open_and_configure(cid, mem)?;
        Ok(Self::from_ops(cid, Box::new(kernel)))
    }

    pub fn guest_cid(&self) -> u64 {
        self.guest_cid
    }

    pub fn offered_features(&self) -> u64 {
        let supported = VIRTIO_F_VERSION_1 | VIRTIO_RING_F_INDIRECT_DESC;
        (self.ops.kernel_features() & supported) | VIRTIO_F_VERSION_1
    }

    pub fn attach_vpci(&self, vpci: &Arc<VirtioPciDevice>) {
        let rt = self.runtime.lock().unwrap();
        self.ops.attach_vpci(vpci);
        if rt.queue_ready[0] || rt.queue_ready[1] || rt.running {
            self.ops.ensure_irq_thread();
        }
    }

    #[cfg(target_os = "linux")]
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub fn kick_eventfds(&self) -> Option<[Arc<OwnedFd>; 2]> {
        self.ops.kick_eventfds()
    }

    #[cfg(target_os = "linux")]
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub fn call_eventfds(&self) -> Option<[Arc<OwnedFd>; 2]> {
        self.ops.call_eventfds()
    }

    #[cfg_attr(
        not(all(target_os = "linux", target_arch = "aarch64")),
        allow(dead_code)
    )]
    pub fn set_irqfd_bound(&self, queue_index: usize, bound: bool) {
        self.ops.set_irqfd_bound(queue_index, bound);
    }

    #[cfg(test)]
    pub fn irqfd_bound_mask(&self) -> u8 {
        self.ops.irqfd_bound_mask()
    }

    fn configure_queue_locked(
        &self,
        rt: &mut VhostRuntime,
        q_idx: usize,
        queue: &VirtQueue,
        mem: &GuestMemory,
    ) -> Result<(), String> {
        if rt.queue_ready[q_idx] {
            return Ok(());
        }
        if !rt.features_set {
            let mut feats = self.base_kernel_features();
            if rt.dirty_log_active {
                feats |= VHOST_F_LOG_ALL;
            }
            self.ops.set_features(feats)?;
            rt.features_set = true;
        }

        let qsz = queue.size();
        if qsz == 0 {
            return Err(format!("vhost-vsock queue {q_idx} has zero size"));
        }
        let desc_bytes = (qsz as usize) * 16;
        let avail_bytes = 4 + (qsz as usize) * 2;
        let used_bytes = 4 + (qsz as usize) * 8;
        let desc_hva = mem
            .gpa_to_host_addr(queue.desc_table(), desc_bytes)
            .map_err(|e| format!("vhost-vsock queue {q_idx} desc GPA invalid: {e:?}"))?;
        let avail_hva = mem
            .gpa_to_host_addr(queue.avail_ring(), avail_bytes)
            .map_err(|e| format!("vhost-vsock queue {q_idx} avail GPA invalid: {e:?}"))?;
        let used_hva = mem
            .gpa_to_host_addr(queue.used_ring(), used_bytes)
            .map_err(|e| format!("vhost-vsock queue {q_idx} used GPA invalid: {e:?}"))?;

        let used_idx_gpa = queue
            .used_ring()
            .checked_add(2)
            .ok_or_else(|| format!("vhost-vsock queue {q_idx} used_idx GPA overflow"))?;
        let ram_used_idx = mem
            .load_u16_le(used_idx_gpa, Ordering::Acquire)
            .map_err(|e| format!("vhost-vsock queue {q_idx} used_idx read failed: {e:?}"))?;
        let snap_avail = queue.next_avail();
        let snap_used = queue.next_used();
        // Prefer exact VHOST_GET_VRING_BASE captured at snapshot time when queue indices
        // match guest RAM used->idx; fall back to ram_used_idx for legacy snapshots.
        let base = if snap_used == ram_used_idx
            && (snap_avail != 0 || snap_used != 0 || ram_used_idx == 0)
            && snap_avail.wrapping_sub(ram_used_idx) <= qsz
        {
            snap_avail
        } else {
            ram_used_idx
        };

        let log_used = rt.dirty_log_active;
        let qcfg = VhostQueueConfig {
            index: q_idx as u32,
            size: qsz,
            base,
            desc_hva,
            avail_hva,
            used_hva,
            used_gpa: queue.used_ring(),
            log_used,
        };
        self.ops.configure_vring(qcfg)?;

        rt.configured_bases[q_idx] = base;
        rt.last_queue_cfg[q_idx] = Some(qcfg);
        rt.queue_ready[q_idx] = true;
        self.ops.ensure_irq_thread();
        Ok(())
    }

    fn start_if_ready_locked(&self, rt: &mut VhostRuntime) -> Result<(), String> {
        if rt.queue_ready[0] && rt.queue_ready[1] && !rt.running {
            self.ops.ensure_irq_thread();
            self.ops.set_running(true)?;
            rt.running = true;
            self.running_fast.store(true, Ordering::Release);
        }
        Ok(())
    }

    fn activate_queues_locked(
        &self,
        rt: &mut VhostRuntime,
        queues: &[VirtQueue],
        mem: &GuestMemory,
    ) -> Result<(), String> {
        rt.dma_deactivated = false;
        if rt.running {
            return Ok(());
        }
        for (q_idx, queue) in queues.iter().enumerate().take(2) {
            if queue.enabled() && !rt.queue_ready[q_idx] {
                self.configure_queue_locked(rt, q_idx, queue, mem)?;
            }
        }
        self.start_if_ready_locked(rt)
    }

    /// Configures all enabled RX/TX virtqueues (`0` and `1`) and calls
    /// `VHOST_VSOCK_SET_RUNNING(1)` once both are ready, without waiting for
    /// a guest kick on the TX virtqueue.
    pub fn activate_queues(&self, queues: &[VirtQueue], mem: &GuestMemory) -> Result<(), String> {
        if self.running_fast.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut rt = self.runtime.lock().unwrap();
        self.activate_queues_locked(&mut rt, queues, mem)
    }

    /// Captures exact kernel `VHOST_GET_VRING_BASE` and guest `used->idx` for RX/TX
    /// queues into `VirtQueue` before snapshot serialization.
    pub fn sync_snapshot_queues(&self, queues: &mut [VirtQueue], mem: &GuestMemory) {
        let rt = self.runtime.lock().unwrap();
        for (q_idx, queue) in queues.iter_mut().enumerate().take(2) {
            if !queue.enabled() || !rt.queue_ready[q_idx] {
                continue;
            }
            let Some(used_idx_gpa) = queue.used_ring().checked_add(2) else {
                continue;
            };
            let Ok(ram_used_idx) = mem.load_u16_le(used_idx_gpa, Ordering::Acquire) else {
                continue;
            };
            let base = match self.ops.get_vring_base(q_idx as u32) {
                Ok(v) if v.wrapping_sub(ram_used_idx) <= queue.size() => v,
                _ => ram_used_idx,
            };
            queue.set_indices(base, ram_used_idx);
        }
    }

    /// Resets any prior vhost-vsock queue bindings and, if the restored VirtIO
    /// transport is live (`driver_ready`), immediately reconfigures both RX/TX
    /// queues and invokes `VHOST_VSOCK_SET_RUNNING(1)`.
    pub fn restore_queues(
        &self,
        queues: &[VirtQueue],
        mem: &GuestMemory,
        driver_ready: bool,
    ) -> Result<(), String> {
        let mut rt = self.runtime.lock().unwrap();
        if rt.running {
            let _ = self.ops.set_running(false);
            rt.running = false;
            self.running_fast.store(false, Ordering::Release);
        }
        rt.queue_ready = [false, false];
        rt.configured_bases = [0, 0];
        rt.last_queue_cfg = [None, None];
        rt.features_set = false;
        rt.dma_deactivated = false;
        if driver_ready {
            self.activate_queues_locked(&mut rt, queues, mem)?;
            // Drain any guest TX descriptors already posted in avail ring before pause
            // (for example, socket shutdown/RST packets from a closing RPC connection).
            if rt.running && queues.len() >= 2 && queues[1].enabled() {
                if let Some(avail_idx_gpa) = queues[1].avail_ring().checked_add(2) {
                    if let Ok(tx_avail_idx) = mem.load_u16_le(avail_idx_gpa, Ordering::Acquire) {
                        let pending = tx_avail_idx.wrapping_sub(rt.configured_bases[1]);
                        if pending > 0 && pending <= queues[1].size() {
                            self.ops.kick(1);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub fn notify_queue(&self, q_idx: u16, queue: &VirtQueue, mem: &GuestMemory) -> bool {
        let idx = q_idx as usize;
        if idx >= 2 {
            return false;
        }
        if !self.running_fast.load(Ordering::Acquire) {
            let mut rt = self.runtime.lock().unwrap();
            if !rt.queue_ready[idx] {
                if let Err(e) = self.configure_queue_locked(&mut rt, idx, queue, mem) {
                    eprintln!("kido-vmm: vhost-vsock queue {idx} setup failed: {e}");
                    return true;
                }
            }
            if let Err(e) = self.start_if_ready_locked(&mut rt) {
                eprintln!("kido-vmm: vhost-vsock start failed: {e}");
                return true;
            }
        }
        self.ops.kick(idx);
        false
    }

    pub fn reset_device(&self) {
        {
            let mut rt = self.runtime.lock().unwrap();
            if rt.running {
                let _ = self.ops.set_running(false);
                rt.running = false;
                self.running_fast.store(false, Ordering::Release);
            }
            rt.queue_ready = [false, false];
            rt.configured_bases = [0, 0];
            rt.last_queue_cfg = [None, None];
            rt.features_set = false;
            rt.dma_deactivated = false;
        }
        // Quiesce the fallback IRQ thread silently and drain stale kick/call eventfds
        // outside `runtime` lock so post-reset activation starts from clean counters.
        self.ops.quiesce_irq_thread_for_reset();
        self.ops.drain_eventfds();
    }

    pub fn deactivate_queues(&self) {
        let was_running = {
            let mut rt = self.runtime.lock().unwrap();
            rt.dma_deactivated = true;
            if rt.running {
                let _ = self.ops.set_running(false);
                rt.running = false;
                self.running_fast.store(false, Ordering::Release);
                true
            } else {
                false
            }
        };
        if was_running {
            self.quiesce_irq_thread();
        }
    }

    pub fn stop_running(&self) -> bool {
        let mut rt = self.runtime.lock().unwrap();
        if rt.running {
            let _ = self.ops.set_running(false);
            rt.running = false;
            self.running_fast.store(false, Ordering::Release);
            true
        } else {
            false
        }
    }

    pub fn quiesce_irq_thread(&self) {
        self.ops.quiesce_irq_thread();
    }

    pub fn pause(&self) {
        let was_running = self.stop_running();
        // Quiesce the IRQ thread outside `runtime` lock (preserving lock ordering
        // relative to VirtioPciDevice::state) and drain any pending call_fd events.
        if was_running {
            self.quiesce_irq_thread();
        }
    }

    pub fn resume(&self) {
        let mut rt = self.runtime.lock().unwrap();
        if !rt.dma_deactivated && rt.queue_ready[0] && rt.queue_ready[1] && !rt.running {
            self.ops.ensure_irq_thread();
            if self.ops.set_running(true).is_ok() {
                rt.running = true;
                self.running_fast.store(true, Ordering::Release);
            }
        }
    }

    pub fn shutdown(&self) {
        {
            let mut rt = self.runtime.lock().unwrap();
            if rt.running {
                let _ = self.ops.set_running(false);
                rt.running = false;
                self.running_fast.store(false, Ordering::Release);
            }
            rt.queue_ready = [false, false];
            rt.configured_bases = [0, 0];
            rt.last_queue_cfg = [None, None];
            rt.features_set = false;
            rt.dirty_log_active = false;
            rt.dma_deactivated = false;
            // Retain any `rt.dirty_log` mapping until `VhostVsockBackend` drops, where `ops`
            // runs VHOST_RESET_OWNER and closes /dev/vhost-vsock BEFORE `runtime` munmaps it.
        }
        self.ops.shutdown_irq_thread();
    }
}

#[cfg(any(target_os = "linux", test))]
impl Drop for VhostVsockBackend {
    fn drop(&mut self) {
        self.shutdown();
    }
}

// ============================================================================
// VirtIO-vsock PCI Device Wrapper
// ============================================================================

/// VirtIO-vsock PCI device exposing guest CID in device config space and
/// delegating RX/TX rings to Linux `/dev/vhost-vsock` when attached.
pub struct VirtioVsock {
    guest_cid: u64,
    offered_features: u64,
    pending_transport_reset: AtomicBool,
    #[cfg(any(target_os = "linux", test))]
    backend: Option<Arc<VhostVsockBackend>>,
}

impl VirtioVsock {
    /// Opens and configures a Linux `/dev/vhost-vsock` device for `guest_cid`.
    #[cfg(target_os = "linux")]
    pub fn open_linux(guest_cid: u64, mem: &GuestMemory) -> Result<Arc<Self>, String> {
        let backend = Arc::new(VhostVsockBackend::open_and_configure(guest_cid, mem)?);
        let offered_features = backend.offered_features();
        Ok(Arc::new(Self {
            guest_cid: backend.guest_cid(),
            offered_features,
            pending_transport_reset: AtomicBool::new(false),
            backend: Some(backend),
        }))
    }

    #[cfg(any(target_os = "linux", test))]
    pub fn attach_vpci(&self, vpci: &Arc<VirtioPciDevice>) {
        if let Some(ref b) = self.backend {
            b.attach_vpci(vpci);
        }
    }

    #[cfg(target_os = "linux")]
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub fn kick_eventfds(&self) -> Option<[Arc<OwnedFd>; 2]> {
        self.backend.as_ref().and_then(|b| b.kick_eventfds())
    }

    #[cfg(target_os = "linux")]
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub fn call_eventfds(&self) -> Option<[Arc<OwnedFd>; 2]> {
        self.backend.as_ref().and_then(|b| b.call_eventfds())
    }

    #[cfg(any(target_os = "linux", test))]
    #[cfg_attr(
        not(all(target_os = "linux", target_arch = "aarch64")),
        allow(dead_code)
    )]
    pub fn set_irqfd_bound(&self, queue_index: usize, bound: bool) {
        if let Some(ref b) = self.backend {
            b.set_irqfd_bound(queue_index, bound);
        }
    }

    #[cfg(test)]
    pub fn irqfd_bound_mask(&self) -> u8 {
        self.backend.as_ref().map_or(0, |b| b.irqfd_bound_mask())
    }

    #[cfg(any(target_os = "linux", test))]
    pub fn has_pending_transport_reset(&self) -> bool {
        self.pending_transport_reset.load(Ordering::Acquire)
    }

    #[cfg(any(target_os = "linux", test))]
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub fn stop_running(&self) -> bool {
        self.backend.as_ref().is_some_and(|b| b.stop_running())
    }

    #[cfg(any(target_os = "linux", test))]
    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub fn quiesce_irq_thread(&self) {
        if let Some(ref b) = self.backend {
            b.quiesce_irq_thread();
        }
    }

    #[cfg(any(target_os = "linux", test))]
    #[cfg_attr(all(target_os = "linux", target_arch = "aarch64"), allow(dead_code))]
    pub fn pause(&self) {
        if let Some(ref b) = self.backend {
            b.pause();
        }
    }

    #[cfg(any(target_os = "linux", test))]
    pub fn resume(&self) {
        if let Some(ref b) = self.backend {
            b.resume();
        }
    }

    #[cfg(any(target_os = "linux", test))]
    pub fn shutdown(&self) {
        if let Some(ref b) = self.backend {
            b.shutdown();
        }
    }

    #[cfg(any(target_os = "linux", test))]
    pub fn enable_dirty_log(&self, mem: &GuestMemory) -> Result<(), String> {
        match self.backend {
            Some(ref b) => b.enable_dirty_log(mem),
            None => Ok(()),
        }
    }

    #[cfg(any(target_os = "linux", test))]
    pub fn harvest_dirty_into_ram_bitmap(
        &self,
        mem: &GuestMemory,
        host_page_sz: usize,
        dst: &mut [u64],
    ) {
        if let Some(ref b) = self.backend {
            b.harvest_dirty_into_ram_bitmap(mem, host_page_sz, dst);
        }
    }

    #[cfg(any(target_os = "linux", test))]
    pub fn disable_dirty_log(&self) -> Result<(), String> {
        match self.backend {
            Some(ref b) => b.disable_dirty_log(),
            None => Ok(()),
        }
    }

    fn process_event_queue(&self, queue: &mut VirtQueue, mem: &GuestMemory) -> QueueOutcome {
        let mut outcome = QueueOutcome::default();
        if !self.pending_transport_reset.load(Ordering::Acquire) {
            return outcome;
        }
        let payload = VIRTIO_VSOCK_EVENT_TRANSPORT_RESET.to_le_bytes();
        let budget = queue.size() as usize;
        for _ in 0..budget {
            let chain = match queue.pop_avail(mem) {
                Ok(Some(c)) => c,
                Ok(None) | Err(QueueError::NotReady) => break,
                Err(_) => {
                    outcome.needs_reset = true;
                    break;
                }
            };
            let writable_total = chain
                .descriptors
                .iter()
                .filter(|d| d.is_write())
                .fold(0usize, |acc, d| acc.saturating_add(d.len as usize));
            let mut written = 0usize;
            let mut ok = writable_total >= VIRTIO_VSOCK_EVENT_LEN;
            if ok {
                for d in &chain.descriptors {
                    if !d.is_write() || d.len == 0 {
                        continue;
                    }
                    if written >= payload.len() {
                        break;
                    }
                    let chunk = (d.len as usize).min(payload.len() - written);
                    if mem
                        .write_slice(d.addr, &payload[written..written + chunk])
                        .is_err()
                    {
                        ok = false;
                        break;
                    }
                    written += chunk;
                }
            }
            let used_len = if ok && written == payload.len() {
                self.pending_transport_reset.store(false, Ordering::Release);
                payload.len() as u32
            } else {
                0
            };
            if queue.push_used(mem, chain.head_index, used_len) {
                outcome.raise_irq = true;
            }
            if used_len == payload.len() as u32 {
                break;
            }
        }
        outcome
    }

    #[cfg(test)]
    pub fn new_stub_for_test(guest_cid: u64) -> Result<Self, String> {
        let cid = validate_vsock_cid(guest_cid)?;
        Ok(Self {
            guest_cid: cid,
            offered_features: VIRTIO_F_VERSION_1 | VIRTIO_RING_F_INDIRECT_DESC,
            pending_transport_reset: AtomicBool::new(false),
            backend: None,
        })
    }

    #[cfg(test)]
    fn new_with_ops_for_test(
        guest_cid: u64,
        ops: Box<dyn VhostVsockOps>,
    ) -> Result<Arc<Self>, String> {
        let cid = validate_vsock_cid(guest_cid)?;
        let backend = Arc::new(VhostVsockBackend::from_ops(cid, ops));
        let offered_features = backend.offered_features();
        Ok(Arc::new(Self {
            guest_cid: backend.guest_cid(),
            offered_features,
            pending_transport_reset: AtomicBool::new(false),
            backend: Some(backend),
        }))
    }
}

#[cfg(any(target_os = "linux", test))]
pub struct VirtioVsockAdapter(pub Arc<VirtioVsock>);

#[cfg(any(target_os = "linux", test))]
impl VirtioDevice for VirtioVsockAdapter {
    fn pci_device_id(&self) -> u16 {
        self.0.pci_device_id()
    }
    fn pci_subsystem_id(&self) -> u16 {
        self.0.pci_subsystem_id()
    }
    fn pci_class_code(&self) -> u32 {
        self.0.pci_class_code()
    }
    fn features(&self) -> u64 {
        self.0.features()
    }
    fn queue_max_sizes(&self) -> &[u16] {
        self.0.queue_max_sizes()
    }
    fn read_config(&self, offset: u64, data: &mut [u8]) {
        self.0.read_config(offset, data);
    }
    fn process_queue(
        &self,
        queue_index: u16,
        queue: &mut VirtQueue,
        mem: &GuestMemory,
    ) -> QueueOutcome {
        self.0.process_queue(queue_index, queue, mem)
    }
    fn activate_queues(&self, queues: &[VirtQueue], mem: &GuestMemory) -> Result<(), String> {
        self.0.activate_queues(queues, mem)
    }
    fn deactivate_queues(&self) {
        self.0.deactivate_queues();
    }
    fn before_snapshot(&self, queues: &mut [VirtQueue], mem: &GuestMemory) {
        self.0.before_snapshot(queues, mem);
    }
    fn on_restore(
        &self,
        queues: &[VirtQueue],
        mem: &GuestMemory,
        driver_ready: bool,
    ) -> Result<(), String> {
        self.0.on_restore(queues, mem, driver_ready)
    }
    fn reset(&self) {
        self.0.reset();
    }
}

impl VirtioDevice for VirtioVsock {
    fn pci_device_id(&self) -> u16 {
        PCI_DEVICE_VIRTIO_VSOCK
    }

    fn pci_subsystem_id(&self) -> u16 {
        VIRTIO_SUBSYSTEM_VSOCK
    }

    fn pci_class_code(&self) -> u32 {
        PCI_CLASS_VSOCK
    }

    fn features(&self) -> u64 {
        self.offered_features
    }

    fn queue_max_sizes(&self) -> &[u16] {
        VSOCK_QUEUE_SIZES
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let cfg = self.guest_cid.to_le_bytes();
        for (i, dst) in data.iter_mut().enumerate() {
            let idx = offset.saturating_add(i as u64) as usize;
            *dst = if idx < cfg.len() { cfg[idx] } else { 0 };
        }
    }

    fn activate_queues(&self, queues: &[VirtQueue], mem: &GuestMemory) -> Result<(), String> {
        #[cfg(any(target_os = "linux", test))]
        if let Some(ref b) = self.backend {
            return b.activate_queues(queues, mem);
        }
        #[cfg(not(any(target_os = "linux", test)))]
        let _ = (queues, mem);
        Ok(())
    }

    fn deactivate_queues(&self) {
        #[cfg(any(target_os = "linux", test))]
        if let Some(ref b) = self.backend {
            b.deactivate_queues();
        }
    }

    fn before_snapshot(&self, queues: &mut [VirtQueue], mem: &GuestMemory) {
        #[cfg(any(target_os = "linux", test))]
        if let Some(ref b) = self.backend {
            b.sync_snapshot_queues(queues, mem);
        }
        #[cfg(not(any(target_os = "linux", test)))]
        let _ = (queues, mem);
    }

    fn on_restore(
        &self,
        queues: &[VirtQueue],
        mem: &GuestMemory,
        driver_ready: bool,
    ) -> Result<(), String> {
        self.pending_transport_reset.store(false, Ordering::Release);
        #[cfg(any(target_os = "linux", test))]
        if let Some(ref b) = self.backend {
            b.restore_queues(queues, mem, driver_ready)?;
        }
        #[cfg(not(any(target_os = "linux", test)))]
        let _ = (queues, mem);
        if driver_ready {
            // Queue a VirtIO 1.2 section 5.10.6.5 TRANSPORT_RESET event so the restored
            // guest reloads guest_cid from device config and resets stale sockets.
            self.pending_transport_reset.store(true, Ordering::Release);
        }
        Ok(())
    }

    fn process_queue(
        &self,
        queue_index: u16,
        queue: &mut VirtQueue,
        mem: &GuestMemory,
    ) -> QueueOutcome {
        if queue_index == VSOCK_EVENT_QUEUE {
            return self.process_event_queue(queue, mem);
        }
        #[cfg(any(target_os = "linux", test))]
        {
            if let Some(ref b) = self.backend {
                if queue_index < VSOCK_EVENT_QUEUE {
                    let failed = b.notify_queue(queue_index, queue, mem);
                    return QueueOutcome {
                        raise_irq: false,
                        needs_reset: failed,
                        more_pending: false,
                    };
                }
            }
        }
        QueueOutcome::default()
    }

    fn reset(&self) {
        self.pending_transport_reset.store(false, Ordering::Release);
        #[cfg(any(target_os = "linux", test))]
        if let Some(ref b) = self.backend {
            b.reset_device();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::irq::{test_util::MockSpiBackend, SpiMux};
    use crate::memory::RAM_BASE;
    use crate::pci::{VIRTIO_DEVICE_OFF, VIRTIO_ISR_OFF, VIRTIO_NOTIFY_MULT, VIRTIO_NOTIFY_OFF};
    use crate::virtio::pci::{
        COMMON_DEVICE_STATUS, COMMON_DRIVER_FEATURE, COMMON_DRIVER_FEATURE_SELECT,
        COMMON_QUEUE_DESC, COMMON_QUEUE_DEVICE, COMMON_QUEUE_DRIVER, COMMON_QUEUE_ENABLE,
        COMMON_QUEUE_SELECT, COMMON_QUEUE_SIZE,
    };
    use crate::virtio::queue::{VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};
    use crate::virtio::{
        VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK,
        VIRTIO_STATUS_FEATURES_OK,
    };

    #[derive(Default)]
    struct MockVhostState {
        features_set: Vec<u64>,
        configured_vrings: Vec<VhostQueueConfig>,
        log_bases: Vec<u64>,
        vring_addr_updates: Vec<(u32, bool, u64)>,
        fail_set_log_base: bool,
        fail_set_features_with_log: bool,
        fail_set_features_clear_log: bool,
        fail_set_vring_addr_q: Option<u32>,
        fail_clear_vring_addr_q: Option<u32>,
        vring_bases: [Option<u16>; 2],
        get_vring_base_calls: Vec<u32>,
        running_transitions: Vec<bool>,
        kicks: Vec<usize>,
        vpci_attached: usize,
        vpci_weak: Option<std::sync::Weak<VirtioPciDevice>>,
        pending_call_irq_on_quiesce: bool,
        irq_thread_ensured: usize,
        irq_thread_quiesced: usize,
        irq_thread_reset_quiesced: usize,
        eventfds_drained: usize,
        irq_thread_shutdowns: usize,
        irqfd_bound_mask: u8,
    }

    struct MockVhostOps {
        kernel_features: u64,
        state: Arc<Mutex<MockVhostState>>,
    }

    impl MockVhostOps {
        fn new() -> (Self, Arc<Mutex<MockVhostState>>) {
            let state = Arc::new(Mutex::new(MockVhostState::default()));
            (
                Self {
                    kernel_features: VIRTIO_F_VERSION_1 | VIRTIO_RING_F_INDIRECT_DESC,
                    state: Arc::clone(&state),
                },
                state,
            )
        }
    }

    impl VhostVsockOps for MockVhostOps {
        fn kernel_features(&self) -> u64 {
            self.kernel_features
        }

        fn set_features(&self, features: u64) -> Result<(), String> {
            let mut st = self.state.lock().unwrap();
            if st.fail_set_features_with_log && (features & VHOST_F_LOG_ALL) != 0 {
                return Err("VHOST_SET_FEATURES: EINVAL".to_string());
            }
            if st.fail_set_features_clear_log && (features & VHOST_F_LOG_ALL) == 0 {
                return Err("VHOST_SET_FEATURES(clear): EIO".to_string());
            }
            st.features_set.push(features);
            Ok(())
        }

        fn set_log_base(&self, base_addr: u64) -> Result<(), String> {
            let mut st = self.state.lock().unwrap();
            if st.fail_set_log_base {
                return Err("VHOST_SET_LOG_BASE: ENOTTY".to_string());
            }
            st.log_bases.push(base_addr);
            Ok(())
        }

        fn set_vring_addr(&self, cfg: VhostQueueConfig, log_used: bool) -> Result<(), String> {
            let mut st = self.state.lock().unwrap();
            if log_used && st.fail_set_vring_addr_q == Some(cfg.index) {
                return Err(format!("VHOST_SET_VRING_ADDR(q={}): EINVAL", cfg.index));
            }
            if !log_used && st.fail_clear_vring_addr_q == Some(cfg.index) {
                return Err(format!("VHOST_SET_VRING_ADDR(clear q={}): EIO", cfg.index));
            }
            let log_gpa = if log_used { cfg.used_gpa } else { 0 };
            st.vring_addr_updates.push((cfg.index, log_used, log_gpa));
            Ok(())
        }

        fn configure_vring(&self, cfg: VhostQueueConfig) -> Result<(), String> {
            self.state.lock().unwrap().configured_vrings.push(cfg);
            Ok(())
        }

        fn get_vring_base(&self, queue_index: u32) -> Result<u16, String> {
            let mut st = self.state.lock().unwrap();
            st.get_vring_base_calls.push(queue_index);
            st.vring_bases
                .get(queue_index as usize)
                .and_then(|v| *v)
                .ok_or_else(|| format!("mock vring base unset for q={queue_index}"))
        }

        fn set_running(&self, running: bool) -> Result<(), String> {
            self.state.lock().unwrap().running_transitions.push(running);
            Ok(())
        }

        fn kick(&self, queue_index: usize) {
            self.state.lock().unwrap().kicks.push(queue_index);
        }

        fn attach_vpci(&self, vpci: &Arc<VirtioPciDevice>) {
            let mut st = self.state.lock().unwrap();
            st.vpci_attached += 1;
            st.vpci_weak = Some(Arc::downgrade(vpci));
        }

        fn set_irqfd_bound(&self, queue_index: usize, bound: bool) {
            if queue_index >= 2 {
                return;
            }
            let mut st = self.state.lock().unwrap();
            let bit = 1u8 << queue_index;
            if bound {
                st.irqfd_bound_mask |= bit;
            } else {
                st.irqfd_bound_mask &= !bit;
            }
        }

        fn irqfd_bound_mask(&self) -> u8 {
            self.state.lock().unwrap().irqfd_bound_mask
        }

        fn ensure_irq_thread(&self) {
            self.state.lock().unwrap().irq_thread_ensured += 1;
        }

        fn quiesce_irq_thread(&self) {
            let vpci = {
                let mut st = self.state.lock().unwrap();
                st.irq_thread_quiesced += 1;
                if st.pending_call_irq_on_quiesce {
                    st.pending_call_irq_on_quiesce = false;
                    st.vpci_weak.as_ref().and_then(std::sync::Weak::upgrade)
                } else {
                    None
                }
            };
            if let Some(vpci) = vpci {
                vpci.raise_used_irq();
            }
        }

        fn quiesce_irq_thread_for_reset(&self) {
            self.state.lock().unwrap().irq_thread_reset_quiesced += 1;
        }

        fn drain_eventfds(&self) {
            self.state.lock().unwrap().eventfds_drained += 1;
        }

        fn shutdown_irq_thread(&self) {
            self.state.lock().unwrap().irq_thread_shutdowns += 1;
        }
    }

    fn new_test_vsock_vpci_with_irq(
        cid: u64,
        mem: Arc<GuestMemory>,
    ) -> (
        Arc<VirtioVsock>,
        Arc<VirtioPciDevice>,
        Arc<Mutex<MockVhostState>>,
        Arc<MockSpiBackend>,
    ) {
        let (ops, state) = MockVhostOps::new();
        let vsock = VirtioVsock::new_with_ops_for_test(cid, Box::new(ops)).unwrap();
        let irq_backend = MockSpiBackend::new();
        let mux = SpiMux::new(irq_backend.clone());
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioVsockAdapter(Arc::clone(&vsock))),
            mem,
            mux.line(4, 30),
        ));
        vsock.attach_vpci(&vpci);
        (vsock, vpci, state, irq_backend)
    }

    fn new_test_vsock_vpci(
        cid: u64,
        mem: Arc<GuestMemory>,
    ) -> (Arc<VirtioVsock>, Arc<VirtioPciDevice>, Arc<Mutex<MockVhostState>>) {
        let (vsock, vpci, state, _) = new_test_vsock_vpci_with_irq(cid, mem);
        (vsock, vpci, state)
    }

    fn write_test_desc(
        mem: &GuestMemory,
        desc_table: u64,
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
        mem.write_slice(desc_table + u64::from(idx) * 16, &raw)
            .unwrap();
    }

    fn push_avail_head(mem: &GuestMemory, avail_ring: u64, qsize: u16, head: u16) -> u16 {
        let idx = mem.load_u16_le(avail_ring + 2, Ordering::Acquire).unwrap();
        let slot = u64::from(idx % qsize);
        mem.store_u16_le(avail_ring + 4 + slot * 2, head, Ordering::Release)
            .unwrap();
        let next = idx.wrapping_add(1);
        mem.store_u16_le(avail_ring + 2, next, Ordering::Release)
            .unwrap();
        next
    }

    fn read_used_entry(mem: &GuestMemory, used_ring: u64, qsize: u16, pos: u16) -> (u32, u32) {
        let slot = u64::from(pos % qsize);
        let base = used_ring + 4 + slot * 8;
        let mut raw = [0u8; 8];
        mem.read_slice(base, &mut raw).unwrap();
        (
            u32::from_le_bytes(raw[0..4].try_into().unwrap()),
            u32::from_le_bytes(raw[4..8].try_into().unwrap()),
        )
    }

    fn notify_queue(vpci: &VirtioPciDevice, q_idx: u16) {
        let off = u64::from(VIRTIO_NOTIFY_OFF) + u64::from(q_idx) * u64::from(VIRTIO_NOTIFY_MULT);
        vpci.bar_write(off, &q_idx.to_le_bytes());
    }

    fn read_guest_cid_from_bar(vpci: &VirtioPciDevice) -> u64 {
        let mut cfg = [0u8; 8];
        vpci.bar_read(u64::from(VIRTIO_DEVICE_OFF), &mut cfg);
        u64::from_le_bytes(cfg)
    }

    fn negotiate_features_ok(vpci: &VirtioPciDevice) {
        vpci.bar_write(COMMON_DEVICE_STATUS, &[VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER]);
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
    }

    fn enable_vsock_queue(vpci: &VirtioPciDevice, q_idx: u16, size: u16, base_off: u64) {
        let desc = RAM_BASE + base_off;
        let avail = RAM_BASE + base_off + 0x1000;
        let used = RAM_BASE + base_off + 0x2000;
        vpci.bar_write(COMMON_QUEUE_SELECT, &q_idx.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_SIZE, &size.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_DESC, &desc.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_DRIVER, &avail.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_DEVICE, &used.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_ENABLE, &1u16.to_le_bytes());
    }

    fn set_driver_ok(vpci: &VirtioPciDevice) {
        vpci.bar_write(
            COMMON_DEVICE_STATUS,
            &[VIRTIO_STATUS_ACKNOWLEDGE
                | VIRTIO_STATUS_DRIVER
                | VIRTIO_STATUS_FEATURES_OK
                | VIRTIO_STATUS_DRIVER_OK],
        );
    }

    #[test]
    fn vsock_cid_validation_rejects_reserved_and_accepts_valid() {
        for bad in [0u64, 1, 2, u32::MAX as u64, (u32::MAX as u64) + 1, u64::MAX] {
            assert!(
                validate_vsock_cid(bad).is_err(),
                "CID {bad} must be rejected"
            );
        }
        for good in [3u64, 4, 42, 1000, MAX_GUEST_VSOCK_CID] {
            assert_eq!(validate_vsock_cid(good).unwrap(), good);
        }
        assert!(parse_vsock_cid("0").is_err());
        assert!(parse_vsock_cid("2").is_err());
        assert!(parse_vsock_cid("4294967295").is_err());
        assert!(parse_vsock_cid("not-a-number").is_err());
        assert_eq!(parse_vsock_cid("3").unwrap(), 3);
        assert_eq!(parse_vsock_cid(" 1024 ").unwrap(), 1024);
    }

    #[test]
    fn vsock_device_config_and_pci_identity() {
        let cid = 0x1234_5678u64;
        let dev = VirtioVsock::new_stub_for_test(cid).unwrap();
        assert_eq!(dev.pci_device_id(), PCI_DEVICE_VIRTIO_VSOCK);
        assert_eq!(dev.pci_subsystem_id(), 19);
        assert_eq!(dev.queue_max_sizes(), &[256, 256, 256]);
        assert_ne!(dev.features() & VIRTIO_F_VERSION_1, 0);

        let mut cfg = [0u8; 8];
        dev.read_config(0, &mut cfg);
        assert_eq!(u64::from_le_bytes(cfg), cid);

        // Partial unaligned read + out-of-range bytes return zero.
        let mut partial = [0xffu8; 6];
        dev.read_config(4, &mut partial);
        assert_eq!(partial, [0, 0, 0, 0, 0, 0]);
        let mut lo = [0u8; 4];
        dev.read_config(0, &mut lo);
        assert_eq!(u32::from_le_bytes(lo), 0x1234_5678);
    }

    #[test]
    fn vsock_driver_ok_activates_rx_and_tx_queues_without_tx_kick() {
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 256 * 1024]));
        let (_vsock, vpci, state) = new_test_vsock_vpci(42, Arc::clone(&mem));

        negotiate_features_ok(&vpci);
        enable_vsock_queue(&vpci, 0, 128, 0x1000);
        enable_vsock_queue(&vpci, 1, 128, 0x5000);
        enable_vsock_queue(&vpci, 2, 16, 0x9000);

        // Before DRIVER_OK, vhost-vsock must remain idle.
        {
            let st = state.lock().unwrap();
            assert!(st.configured_vrings.is_empty());
            assert!(st.running_transitions.is_empty());
        }

        // Setting DRIVER_OK immediately configures RX (q0) and TX (q1) and calls
        // VHOST_VSOCK_SET_RUNNING(1) without waiting for any TX kick.
        set_driver_ok(&vpci);
        {
            let st = state.lock().unwrap();
            assert_eq!(st.vpci_attached, 1);
            assert_eq!(st.features_set.len(), 1);
            assert_eq!(st.configured_vrings.len(), 2);
            assert_eq!(st.configured_vrings[0].index, 0);
            assert_eq!(st.configured_vrings[0].size, 128);
            assert_eq!(st.configured_vrings[0].base, 0);
            assert_eq!(
                st.configured_vrings[0].desc_hva,
                mem.gpa_to_host_addr(RAM_BASE + 0x1000, 128 * 16).unwrap()
            );
            assert_eq!(st.configured_vrings[1].index, 1);
            assert_eq!(st.configured_vrings[1].size, 128);
            assert_eq!(st.configured_vrings[1].base, 0);
            assert_eq!(
                st.configured_vrings[1].desc_hva,
                mem.gpa_to_host_addr(RAM_BASE + 0x5000, 128 * 16).unwrap()
            );
            assert!(st.irq_thread_ensured >= 1);
            assert_eq!(st.running_transitions, vec![true]);
            assert!(st.kicks.is_empty());
        }

        // A passive listening guest kicks RX (q0) only and never kicks TX (q1).
        // Repeated DRIVER_OK writes and RX kicks must be idempotent.
        set_driver_ok(&vpci);
        vpci.bar_write(VIRTIO_NOTIFY_OFF as u64, &0u16.to_le_bytes());
        vpci.bar_write(VIRTIO_NOTIFY_OFF as u64, &0u16.to_le_bytes());
        {
            let st = state.lock().unwrap();
            assert_eq!(st.configured_vrings.len(), 2);
            assert_eq!(st.running_transitions, vec![true]);
            assert_eq!(st.kicks, vec![0, 0]);
        }
    }

    #[test]
    fn vsock_deferred_queue_enable_and_bus_master_activates_both_without_tx_kick() {
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 256 * 1024]));
        let (_vsock, vpci, state) = new_test_vsock_vpci(77, Arc::clone(&mem));

        // Simulate PCI bus default where bus mastering is initially disabled.
        vpci.set_bus_master(false);
        negotiate_features_ok(&vpci);
        enable_vsock_queue(&vpci, 0, 128, 0x1000);
        set_driver_ok(&vpci);
        assert!(state.lock().unwrap().running_transitions.is_empty());

        // Enabling bus mastering activates q0, but waits until q1 is also enabled.
        vpci.set_bus_master(true);
        {
            let st = state.lock().unwrap();
            assert_eq!(st.configured_vrings.len(), 1);
            assert_eq!(st.configured_vrings[0].index, 0);
            assert!(st.running_transitions.is_empty());
        }

        // Enabling q1 while DRIVER_OK is already set immediately configures q1 and
        // invokes SET_RUNNING(1) without any kick on q1.
        enable_vsock_queue(&vpci, 1, 128, 0x5000);
        vpci.bar_write(VIRTIO_NOTIFY_OFF as u64, &0u16.to_le_bytes());
        {
            let st = state.lock().unwrap();
            assert_eq!(st.configured_vrings.len(), 2);
            assert_eq!(st.configured_vrings[1].index, 1);
            assert_eq!(st.running_transitions, vec![true]);
            assert_eq!(st.kicks, vec![0]);
        }
    }

    #[test]
    fn vsock_reset_pause_resume_and_snapshot_restore_maintain_running_state() {
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 256 * 1024]));
        let (vsock, vpci, state) = new_test_vsock_vpci(100, Arc::clone(&mem));

        negotiate_features_ok(&vpci);
        enable_vsock_queue(&vpci, 0, 128, 0x1000);
        enable_vsock_queue(&vpci, 1, 128, 0x5000);
        set_driver_ok(&vpci);
        assert_eq!(state.lock().unwrap().running_transitions, vec![true]);

        // Pause and resume are idempotent.
        vsock.pause();
        vsock.pause();
        vsock.resume();
        vsock.resume();
        assert_eq!(
            state.lock().unwrap().running_transitions,
            vec![true, false, true]
        );

        // Simulate prior RX/TX ring progress in guest RAM before taking a snapshot.
        mem.store_u16_le(RAM_BASE + 0x3000 + 2, 17, Ordering::Release)
            .unwrap();
        mem.store_u16_le(RAM_BASE + 0x7000 + 2, 5, Ordering::Release)
            .unwrap();
        let live_snap = vpci.snapshot().unwrap();

        // Device reset stops vhost-vsock idempotently and re-init activates cleanly.
        vpci.bar_write(COMMON_DEVICE_STATUS, &[0]);
        vpci.bar_write(COMMON_DEVICE_STATUS, &[0]);
        assert_eq!(
            state.lock().unwrap().running_transitions,
            vec![true, false, true, false]
        );
        let idle_snap = vpci.snapshot().unwrap();

        negotiate_features_ok(&vpci);
        enable_vsock_queue(&vpci, 0, 128, 0x1000);
        enable_vsock_queue(&vpci, 1, 128, 0x5000);
        set_driver_ok(&vpci);
        assert_eq!(
            state.lock().unwrap().running_transitions,
            vec![true, false, true, false, true]
        );
        vsock.shutdown();
        assert_eq!(state.lock().unwrap().irq_thread_shutdowns, 1);

        // Restoring a live snapshot into a fresh VirtioVsock/VirtioPciDevice must
        // immediately configure both queues with guest used->idx bases and call
        // SET_RUNNING(1) without waiting for any guest kick.
        let (restored_vsock, restored_vpci, restored_state) =
            new_test_vsock_vpci(101, Arc::clone(&mem));
        restored_vpci.restore(&live_snap).unwrap();
        {
            let st = restored_state.lock().unwrap();
            assert_eq!(st.configured_vrings.len(), 2);
            assert_eq!(st.configured_vrings[0].index, 0);
            assert_eq!(st.configured_vrings[0].base, 17);
            assert_eq!(st.configured_vrings[1].index, 1);
            assert_eq!(st.configured_vrings[1].base, 5);
            assert_eq!(st.running_transitions, vec![true]);
            assert!(st.kicks.is_empty());
        }

        // Repeating restore is idempotent (clean stop -> reconfigure -> start).
        restored_vpci.restore(&live_snap).unwrap();
        assert_eq!(
            restored_state.lock().unwrap().running_transitions,
            vec![true, false, true]
        );

        // Restoring a pre-DRIVER_OK snapshot stops the backend without starting it.
        restored_vpci.restore(&idle_snap).unwrap();
        assert_eq!(
            restored_state.lock().unwrap().running_transitions,
            vec![true, false, true, false]
        );

        restored_vsock.shutdown();
        assert_eq!(restored_state.lock().unwrap().irq_thread_shutdowns, 1);
    }

    #[test]
    fn vsock_restore_changed_cid_injects_transport_reset_and_preserves_event_ring_indices() {
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 256 * 1024]));
        let (vsock, vpci, _state, irq) = new_test_vsock_vpci_with_irq(9, Arc::clone(&mem));

        negotiate_features_ok(&vpci);
        enable_vsock_queue(&vpci, 0, 128, 0x1000);
        enable_vsock_queue(&vpci, 1, 128, 0x5000);
        enable_vsock_queue(&vpci, VSOCK_EVENT_QUEUE, 16, 0x9000);
        set_driver_ok(&vpci);

        let q2_desc = RAM_BASE + 0x9000;
        let q2_avail = RAM_BASE + 0xa000;
        let q2_used = RAM_BASE + 0xb000;
        let sentinel = 0xdead_beefu32.to_le_bytes();

        // Pre-populate 4 event buffers just like Linux vmw_vsock_virtio_transport probe.
        for i in 0..4u16 {
            let buf_gpa = RAM_BASE + 0xc000 + u64::from(i) * 16;
            mem.write_slice(buf_gpa, &sentinel).unwrap();
            write_test_desc(&mem, q2_desc, i, buf_gpa, 4, VRING_DESC_F_WRITE, 0);
            push_avail_head(&mem, q2_avail, 16, i);
        }
        notify_queue(&vpci, VSOCK_EVENT_QUEUE);

        // Cold boot must not emit a spurious TRANSPORT_RESET event.
        assert!(!vsock.has_pending_transport_reset());
        assert_eq!(mem.load_u16_le(q2_used + 2, Ordering::Acquire).unwrap(), 0);
        assert!(!irq.level(4));
        let mut buf0 = [0u8; 4];
        mem.read_slice(RAM_BASE + 0xc000, &mut buf0).unwrap();
        assert_eq!(buf0, sentinel);

        let snap1 = vpci.snapshot().unwrap();
        vsock.shutdown();

        // Restore with changed CID (9 -> 10): config space exposes 10 immediately,
        // restore arms pending_transport_reset without firing an early IRQ before
        // interrupt controller restore, and inject_queue(2) delivers TRANSPORT_RESET.
        let (restored_vsock, restored_vpci, restored_state, restored_irq) =
            new_test_vsock_vpci_with_irq(10, Arc::clone(&mem));
        assert_eq!(read_guest_cid_from_bar(&restored_vpci), 10);

        restored_vpci.restore(&snap1).unwrap();
        assert_eq!(restored_state.lock().unwrap().running_transitions, vec![true]);
        assert!(restored_vsock.has_pending_transport_reset());
        assert!(!restored_irq.level(4));
        assert_eq!(mem.load_u16_le(q2_used + 2, Ordering::Acquire).unwrap(), 0);

        restored_vpci.inject_queue(VSOCK_EVENT_QUEUE);
        assert!(!restored_vsock.has_pending_transport_reset());
        assert!(restored_irq.level(4));

        mem.read_slice(RAM_BASE + 0xc000, &mut buf0).unwrap();
        assert_eq!(buf0, VIRTIO_VSOCK_EVENT_TRANSPORT_RESET.to_le_bytes());
        assert_eq!(mem.load_u16_le(q2_used + 2, Ordering::Acquire).unwrap(), 1);
        assert_eq!(read_used_entry(&mem, q2_used, 16, 0), (0, 4));

        // Remaining posted event buffers stay untouched.
        let mut buf1 = [0u8; 4];
        mem.read_slice(RAM_BASE + 0xc010, &mut buf1).unwrap();
        assert_eq!(buf1, sentinel);

        // Reading ISR acknowledges and deasserts INTx; subsequent guest q2 refill kicks are no-ops.
        let mut isr = [0u8; 1];
        restored_vpci.bar_read(u64::from(VIRTIO_ISR_OFF), &mut isr);
        assert_eq!(isr[0], 1);
        assert!(!restored_irq.level(4));
        notify_queue(&restored_vpci, VSOCK_EVENT_QUEUE);
        assert_eq!(mem.load_u16_le(q2_used + 2, Ordering::Acquire).unwrap(), 1);
        assert!(!restored_irq.level(4));

        // Second snapshot/restore hop (10 -> 11) must preserve non-zero event ring indices
        // (next_avail=1, next_used=1) and write into slot 1 rather than resetting to slot 0.
        let snap2 = restored_vpci.snapshot().unwrap();
        assert_eq!(snap2.queues[VSOCK_EVENT_QUEUE as usize].next_avail, 1);
        assert_eq!(snap2.queues[VSOCK_EVENT_QUEUE as usize].next_used, 1);
        restored_vsock.shutdown();

        let (hop2_vsock, hop2_vpci, _hop2_state, hop2_irq) =
            new_test_vsock_vpci_with_irq(11, Arc::clone(&mem));
        assert_eq!(read_guest_cid_from_bar(&hop2_vpci), 11);
        hop2_vpci.restore(&snap2).unwrap();
        hop2_vpci.inject_queue(VSOCK_EVENT_QUEUE);

        assert!(!hop2_vsock.has_pending_transport_reset());
        assert!(hop2_irq.level(4));
        mem.read_slice(RAM_BASE + 0xc010, &mut buf1).unwrap();
        assert_eq!(buf1, VIRTIO_VSOCK_EVENT_TRANSPORT_RESET.to_le_bytes());
        assert_eq!(mem.load_u16_le(q2_used + 2, Ordering::Acquire).unwrap(), 2);
        assert_eq!(read_used_entry(&mem, q2_used, 16, 1), (1, 4));
        hop2_vsock.shutdown();
    }

    #[test]
    fn vsock_restore_defers_transport_reset_until_valid_event_buffer_is_posted() {
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 256 * 1024]));
        let (vsock, vpci, _state, _irq) = new_test_vsock_vpci_with_irq(9, Arc::clone(&mem));

        negotiate_features_ok(&vpci);
        enable_vsock_queue(&vpci, 0, 128, 0x1000);
        enable_vsock_queue(&vpci, 1, 128, 0x5000);
        enable_vsock_queue(&vpci, VSOCK_EVENT_QUEUE, 16, 0x9000);
        set_driver_ok(&vpci);

        // Snapshot with q2 enabled but zero buffers posted in avail ring.
        let snap = vpci.snapshot().unwrap();
        vsock.shutdown();

        let q2_desc = RAM_BASE + 0x9000;
        let q2_avail = RAM_BASE + 0xa000;
        let q2_used = RAM_BASE + 0xb000;

        let (restored_vsock, restored_vpci, _restored_state, restored_irq) =
            new_test_vsock_vpci_with_irq(10, Arc::clone(&mem));
        restored_vpci.restore(&snap).unwrap();
        restored_vpci.inject_queue(VSOCK_EVENT_QUEUE);

        // No available buffer at restore time: stays pending cleanly without IRQ or corruption.
        assert!(restored_vsock.has_pending_transport_reset());
        assert_eq!(mem.load_u16_le(q2_used + 2, Ordering::Acquire).unwrap(), 0);
        assert!(!restored_irq.level(4));

        // A too-short (2-byte) writable buffer is completed with len=0 without dropping pending reset.
        let short_gpa = RAM_BASE + 0xc000;
        mem.write_slice(short_gpa, &[0xaa, 0xbb]).unwrap();
        write_test_desc(&mem, q2_desc, 0, short_gpa, 2, VRING_DESC_F_WRITE, 0);
        push_avail_head(&mem, q2_avail, 16, 0);
        notify_queue(&restored_vpci, VSOCK_EVENT_QUEUE);

        assert!(restored_vsock.has_pending_transport_reset());
        assert_eq!(mem.load_u16_le(q2_used + 2, Ordering::Acquire).unwrap(), 1);
        assert_eq!(read_used_entry(&mem, q2_used, 16, 0), (0, 0));
        let mut short_check = [0u8; 2];
        mem.read_slice(short_gpa, &mut short_check).unwrap();
        assert_eq!(short_check, [0xaa, 0xbb]);

        let mut isr = [0u8; 1];
        restored_vpci.bar_read(u64::from(VIRTIO_ISR_OFF), &mut isr);
        assert!(!restored_irq.level(4));

        // Once the guest posts a valid 4-byte writable chain (split 2+2 bytes) and notifies q2,
        // the deferred TRANSPORT_RESET event is delivered immediately.
        let part0_gpa = RAM_BASE + 0xc100;
        let part1_gpa = RAM_BASE + 0xc110;
        mem.write_slice(part0_gpa, &[0xde, 0xad]).unwrap();
        mem.write_slice(part1_gpa, &[0xbe, 0xef]).unwrap();
        write_test_desc(
            &mem,
            q2_desc,
            1,
            part0_gpa,
            2,
            VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
            2,
        );
        write_test_desc(&mem, q2_desc, 2, part1_gpa, 2, VRING_DESC_F_WRITE, 0);
        push_avail_head(&mem, q2_avail, 16, 1);
        notify_queue(&restored_vpci, VSOCK_EVENT_QUEUE);

        assert!(!restored_vsock.has_pending_transport_reset());
        assert!(restored_irq.level(4));
        assert_eq!(mem.load_u16_le(q2_used + 2, Ordering::Acquire).unwrap(), 2);
        assert_eq!(read_used_entry(&mem, q2_used, 16, 1), (1, 4));
        let mut out = [0u8; 4];
        mem.read_slice(part0_gpa, &mut out[0..2]).unwrap();
        mem.read_slice(part1_gpa, &mut out[2..4]).unwrap();
        assert_eq!(out, VIRTIO_VSOCK_EVENT_TRANSPORT_RESET.to_le_bytes());

        // Resetting the device while a transport reset is still pending clears the pending flag.
        restored_vpci.restore(&snap).unwrap();
        assert!(restored_vsock.has_pending_transport_reset());
        restored_vpci.bar_write(COMMON_DEVICE_STATUS, &[0]);
        assert!(!restored_vsock.has_pending_transport_reset());
        restored_vsock.shutdown();
    }

    #[test]
    fn vsock_restore_same_cid_injects_transport_reset_and_pre_driver_ok_skips_it() {
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 256 * 1024]));
        let (vsock, vpci, _state, _irq) = new_test_vsock_vpci_with_irq(9, Arc::clone(&mem));

        negotiate_features_ok(&vpci);
        enable_vsock_queue(&vpci, 0, 128, 0x1000);
        enable_vsock_queue(&vpci, 1, 128, 0x5000);
        enable_vsock_queue(&vpci, VSOCK_EVENT_QUEUE, 16, 0x9000);
        let pre_driver_ok_snap = vpci.snapshot().unwrap();

        set_driver_ok(&vpci);
        let q2_desc = RAM_BASE + 0x9000;
        let q2_avail = RAM_BASE + 0xa000;
        let q2_used = RAM_BASE + 0xb000;
        let buf_gpa = RAM_BASE + 0xc000;
        mem.write_slice(buf_gpa, &0xcafe_babeu32.to_le_bytes())
            .unwrap();
        write_test_desc(&mem, q2_desc, 0, buf_gpa, 4, VRING_DESC_F_WRITE, 0);
        push_avail_head(&mem, q2_avail, 16, 0);
        let live_snap = vpci.snapshot().unwrap();
        vsock.shutdown();

        // Pre-DRIVER_OK snapshot must not arm or inject TRANSPORT_RESET.
        let (idle_vsock, idle_vpci, _idle_state, idle_irq) =
            new_test_vsock_vpci_with_irq(9, Arc::clone(&mem));
        idle_vpci.restore(&pre_driver_ok_snap).unwrap();
        assert!(!idle_vsock.has_pending_transport_reset());
        idle_vpci.inject_queue(VSOCK_EVENT_QUEUE);
        assert!(!idle_irq.level(4));
        assert_eq!(mem.load_u16_le(q2_used + 2, Ordering::Acquire).unwrap(), 0);
        idle_vsock.shutdown();

        // Same-CID restore of a live snapshot must still emit TRANSPORT_RESET per VirtIO 1.2
        // section 5.10.6.5 so the guest tears down stale pre-snapshot connections cleanly.
        let (same_vsock, same_vpci, _same_state, same_irq) =
            new_test_vsock_vpci_with_irq(9, Arc::clone(&mem));
        same_vpci.restore(&live_snap).unwrap();
        assert!(same_vsock.has_pending_transport_reset());
        same_vpci.inject_queue(VSOCK_EVENT_QUEUE);

        assert!(!same_vsock.has_pending_transport_reset());
        assert!(same_irq.level(4));
        assert_eq!(mem.load_u16_le(q2_used + 2, Ordering::Acquire).unwrap(), 1);
        assert_eq!(read_used_entry(&mem, q2_used, 16, 0), (0, 4));
        let mut out = [0u8; 4];
        mem.read_slice(buf_gpa, &mut out).unwrap();
        assert_eq!(out, VIRTIO_VSOCK_EVENT_TRANSPORT_RESET.to_le_bytes());
        same_vsock.shutdown();
    }

    #[test]
    fn vsock_pause_quiesces_irq_thread_and_flushes_pending_completion_before_snapshot() {
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 256 * 1024]));
        let (vsock, vpci, state, irq) = new_test_vsock_vpci_with_irq(12, Arc::clone(&mem));

        negotiate_features_ok(&vpci);
        enable_vsock_queue(&vpci, 0, 128, 0x1000);
        enable_vsock_queue(&vpci, 1, 128, 0x5000);
        enable_vsock_queue(&vpci, VSOCK_EVENT_QUEUE, 16, 0x9000);
        set_driver_ok(&vpci);

        // Simulate a vhost-vsock RX/TX completion signaled right before SET_RUNNING(0).
        state.lock().unwrap().pending_call_irq_on_quiesce = true;
        assert!(!vpci.isr_pending());
        assert!(!irq.level(4));

        let ensured_before = state.lock().unwrap().irq_thread_ensured;
        vsock.pause();
        // Repeated pause is idempotent.
        vsock.pause();
        {
            let st = state.lock().unwrap();
            assert_eq!(st.running_transitions, vec![true, false]);
            assert_eq!(st.irq_thread_quiesced, 1);
            assert!(!st.pending_call_irq_on_quiesce);
        }
        // Pending completion must be raised synchronously before snapshot capture runs.
        assert!(vpci.isr_pending());
        assert!(irq.level(4));

        // Resume restarts the IRQ thread before re-enabling vhost-vsock.
        vsock.resume();
        {
            let st = state.lock().unwrap();
            assert_eq!(st.running_transitions, vec![true, false, true]);
            assert_eq!(st.irq_thread_ensured, ensured_before + 1);
        }
        vsock.shutdown();
    }

    #[test]
    fn vsock_snapshot_captures_vhost_vring_base_and_restores_exact_indices_and_legacy_fallback() {
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 256 * 1024]));
        let (vsock, vpci, state) = new_test_vsock_vpci(20, Arc::clone(&mem));

        negotiate_features_ok(&vpci);
        enable_vsock_queue(&vpci, 0, 128, 0x1000);
        enable_vsock_queue(&vpci, 1, 128, 0x5000);
        set_driver_ok(&vpci);

        // Case 1: in-flight RX descriptor (last_avail_idx = 43, used->idx = 42) and
        // wraparound TX descriptor (last_avail_idx = 0, used->idx = 65535).
        mem.store_u16_le(RAM_BASE + 0x3000 + 2, 42, Ordering::Release)
            .unwrap();
        mem.store_u16_le(RAM_BASE + 0x7000 + 2, u16::MAX, Ordering::Release)
            .unwrap();
        mem.store_u16_le(RAM_BASE + 0x6000 + 2, 0, Ordering::Release)
            .unwrap();
        state.lock().unwrap().vring_bases = [Some(43), Some(0)];

        vsock.pause();
        let snap = vpci.snapshot().unwrap();
        assert_eq!(state.lock().unwrap().get_vring_base_calls, vec![0, 1]);
        assert_eq!(snap.queues[0].next_avail, 43);
        assert_eq!(snap.queues[0].next_used, 42);
        assert_eq!(snap.queues[1].next_avail, 0);
        assert_eq!(snap.queues[1].next_used, u16::MAX);
        vsock.shutdown();

        // Restore must pass exact VHOST_GET_VRING_BASE values rather than ram used->idx.
        let (restored_vsock, restored_vpci, restored_state) =
            new_test_vsock_vpci(21, Arc::clone(&mem));
        restored_vpci.restore(&snap).unwrap();
        {
            let st = restored_state.lock().unwrap();
            assert_eq!(st.configured_vrings.len(), 2);
            assert_eq!(st.configured_vrings[0].base, 43);
            assert_eq!(st.configured_vrings[1].base, 0);
            assert!(st.kicks.is_empty());
        }
        restored_vsock.shutdown();

        // Case 2: legacy snapshot where RX/TX VirtQueue indices were saved as (0, 0)
        // must cleanly fall back to guest RAM used->idx.
        let mut legacy_snap = snap;
        legacy_snap.queues[0].next_avail = 0;
        legacy_snap.queues[0].next_used = 0;
        legacy_snap.queues[1].next_avail = 0;
        legacy_snap.queues[1].next_used = 0;

        let (legacy_vsock, legacy_vpci, legacy_state) =
            new_test_vsock_vpci(22, Arc::clone(&mem));
        legacy_vpci.restore(&legacy_snap).unwrap();
        {
            let st = legacy_state.lock().unwrap();
            assert_eq!(st.configured_vrings[0].base, 42);
            assert_eq!(st.configured_vrings[1].base, u16::MAX);
        }
        legacy_vsock.shutdown();
    }

    #[test]
    fn vsock_restore_kicks_tx_queue_when_unconsumed_tx_descriptors_exist() {
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 256 * 1024]));
        let (vsock, vpci, state) = new_test_vsock_vpci(30, Arc::clone(&mem));

        negotiate_features_ok(&vpci);
        enable_vsock_queue(&vpci, 0, 128, 0x1000);
        enable_vsock_queue(&vpci, 1, 128, 0x5000);
        set_driver_ok(&vpci);

        // Simulate guest closing an RPC connection right before pause: TX avail->idx (11)
        // is 2 entries ahead of vhost last_avail_idx / used->idx (9).
        mem.store_u16_le(RAM_BASE + 0x2000 + 2, 128, Ordering::Release)
            .unwrap();
        mem.store_u16_le(RAM_BASE + 0x3000 + 2, 14, Ordering::Release)
            .unwrap();
        mem.store_u16_le(RAM_BASE + 0x6000 + 2, 11, Ordering::Release)
            .unwrap();
        mem.store_u16_le(RAM_BASE + 0x7000 + 2, 9, Ordering::Release)
            .unwrap();
        state.lock().unwrap().vring_bases = [Some(14), Some(9)];

        vsock.pause();
        let snap = vpci.snapshot().unwrap();
        vsock.shutdown();

        let (restored_vsock, restored_vpci, restored_state) =
            new_test_vsock_vpci(31, Arc::clone(&mem));
        restored_vpci.restore(&snap).unwrap();
        {
            let st = restored_state.lock().unwrap();
            assert_eq!(st.configured_vrings[1].base, 9);
            assert_eq!(st.running_transitions, vec![true]);
            assert_eq!(st.kicks, vec![1]);
        }
        restored_vsock.shutdown();

        // When TX avail->idx == base (no pending guest TX packets), restore must not kick.
        mem.store_u16_le(RAM_BASE + 0x6000 + 2, 9, Ordering::Release)
            .unwrap();
        let (idle_vsock, idle_vpci, idle_state) = new_test_vsock_vpci(32, Arc::clone(&mem));
        idle_vpci.restore(&snap).unwrap();
        assert!(idle_state.lock().unwrap().kicks.is_empty());
        idle_vsock.shutdown();
    }

    #[test]
    fn vsock_restore_sync_active_levels_recovers_spimux_vgic_desync_for_transport_reset() {
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 256 * 1024]));
        let (vsock, vpci, _state, irq) = new_test_vsock_vpci_with_irq(40, Arc::clone(&mem));

        negotiate_features_ok(&vpci);
        enable_vsock_queue(&vpci, 0, 128, 0x1000);
        enable_vsock_queue(&vpci, 1, 128, 0x5000);
        enable_vsock_queue(&vpci, VSOCK_EVENT_QUEUE, 16, 0x9000);
        set_driver_ok(&vpci);

        let q2_desc = RAM_BASE + 0x9000;
        let q2_avail = RAM_BASE + 0xa000;
        let buf_gpa = RAM_BASE + 0xc000;
        mem.write_slice(buf_gpa, &0xdead_beefu32.to_le_bytes())
            .unwrap();
        write_test_desc(&mem, q2_desc, 0, buf_gpa, 4, VRING_DESC_F_WRITE, 0);
        push_avail_head(&mem, q2_avail, 16, 0);

        // Capture snapshot while vsock has a pending ISR bit asserted (isr_status=1, spi source=30).
        vpci.raise_used_irq();
        assert!(irq.level(4));
        let snap = vpci.snapshot().unwrap();
        assert_eq!(snap.isr_status, 1);
        vsock.shutdown();

        // Reproduce the exact GICv3 desync: SpiMux restores bit 30 on SPI 4, while the
        // restored interrupt controller has line level 0. Without sync_active_levels(),
        // injecting TRANSPORT_RESET sees old_mask == new_mask and never asserts SPI 4.
        let mut desync_sources = [0u64; crate::irq::MAX_SPIS];
        desync_sources[4] = 1u64 << 30;

        let (ops1, _) = MockVhostOps::new();
        let vsock1 = VirtioVsock::new_with_ops_for_test(41, Box::new(ops1)).unwrap();
        let backend1 = MockSpiBackend::new();
        let mux1 = SpiMux::new(backend1.clone());
        let vpci1 = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioVsockAdapter(Arc::clone(&vsock1))),
            Arc::clone(&mem),
            mux1.line(4, 30),
        ));
        mux1.restore(desync_sources);
        vpci1.restore(&snap).unwrap();
        vpci1.inject_queue(VSOCK_EVENT_QUEUE);
        assert!(!backend1.level(4), "desynced SpiMux silently drops re-assertion");
        vsock1.shutdown();

        // With unconditional sync_active_levels() after vGIC restore, SPI 4 is asserted
        // cleanly and TRANSPORT_RESET + future RX IRQs are delivered without stalling.
        mem.store_u16_le(RAM_BASE + 0xb000 + 2, 0, Ordering::Release)
            .unwrap();
        let (ops2, _) = MockVhostOps::new();
        let vsock2 = VirtioVsock::new_with_ops_for_test(42, Box::new(ops2)).unwrap();
        let backend2 = MockSpiBackend::new();
        let mux2 = SpiMux::new(backend2.clone());
        let vpci2 = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioVsockAdapter(Arc::clone(&vsock2))),
            Arc::clone(&mem),
            mux2.line(4, 30),
        ));
        mux2.restore(desync_sources);
        vpci2.restore(&snap).unwrap();
        mux2.sync_active_levels();
        vpci2.inject_queue(VSOCK_EVENT_QUEUE);
        assert!(backend2.level(4), "sync_active_levels restores SPI 4 assertion");
        let mut out = [0u8; 4];
        mem.read_slice(buf_gpa, &mut out).unwrap();
        assert_eq!(out, VIRTIO_VSOCK_EVENT_TRANSPORT_RESET.to_le_bytes());
        vsock2.shutdown();
    }

    #[test]
    fn vhost_dirty_log_enables_harvests_clears_and_fails_closed() {
        use crate::memory::RAM_BASE;

        let page = crate::memory::host_page_size();
        let mem_len = 16 * page;
        let mem = Arc::new(GuestMemory::allocate(RAM_BASE, mem_len).unwrap());

        // 1. Missing VHOST_F_LOG_ALL -> fail closed explicitly.
        let (ops_no_log, _) = MockVhostOps::new();
        let backend_no_log = VhostVsockBackend::from_ops(10, Box::new(ops_no_log));
        let err = backend_no_log.enable_dirty_log(&mem).unwrap_err();
        assert!(err.starts_with(VHOST_DIRTY_LOG_UNAVAILABLE_ERR));

        // 2. VHOST_SET_LOG_BASE returning ENOTTY -> fail closed explicitly.
        let (mut ops_enotty, st_enotty) = MockVhostOps::new();
        ops_enotty.kernel_features |= VHOST_F_LOG_ALL;
        st_enotty.lock().unwrap().fail_set_log_base = true;
        let backend_enotty = VhostVsockBackend::from_ops(11, Box::new(ops_enotty));
        let err = backend_enotty.enable_dirty_log(&mem).unwrap_err();
        assert!(err.contains("ENOTTY") && err.starts_with(VHOST_DIRTY_LOG_UNAVAILABLE_ERR));

        // 3. Active RX/TX queues: VHOST_SET_VRING_ADDR failure on q=1 rolls back q=0 + features.
        let (mut ops_rb, st_rb) = MockVhostOps::new();
        ops_rb.kernel_features |= VHOST_F_LOG_ALL;
        let backend_rb = VhostVsockBackend::from_ops(12, Box::new(ops_rb));
        let mut q0 = VirtQueue::new(16);
        let mut q1 = VirtQueue::new(16);
        q0.set_size(16);
        q0.set_desc_table(RAM_BASE + 0x1000);
        q0.set_avail_ring(RAM_BASE + 0x2000);
        q0.set_used_ring(RAM_BASE + 0x3000);
        assert!(q0.enable(&mem));
        q1.set_size(16);
        q1.set_desc_table(RAM_BASE + 0x4000);
        q1.set_avail_ring(RAM_BASE + 0x5000);
        q1.set_used_ring(RAM_BASE + 0x6000);
        assert!(q1.enable(&mem));
        backend_rb.activate_queues(&[q0, q1], &mem).unwrap();
        st_rb.lock().unwrap().fail_set_vring_addr_q = Some(1);
        assert!(backend_rb
            .enable_dirty_log(&mem)
            .unwrap_err()
            .starts_with(VHOST_DIRTY_LOG_UNAVAILABLE_ERR));
        {
            let g = st_rb.lock().unwrap();
            // q=0 enabled then reverted to false, and final features clear VHOST_F_LOG_ALL.
            assert_eq!(
                g.vring_addr_updates,
                vec![(0, true, RAM_BASE + 0x3000), (0, false, 0)]
            );
            assert_eq!(*g.features_set.last().unwrap() & VHOST_F_LOG_ALL, 0);
        }

        // 4. Happy path: enables VHOST_SET_LOG_BASE + VHOST_F_LOG_ALL + VHOST_VRING_F_LOG,
        //    atomically harvests and clears dirty 4 KiB bits into host-page RAM bitmap.
        st_rb.lock().unwrap().fail_set_vring_addr_q = None;
        st_rb.lock().unwrap().vring_addr_updates.clear();
        backend_rb.enable_dirty_log(&mem).unwrap();
        {
            let g = st_rb.lock().unwrap();
            assert_eq!(g.log_bases.len(), 2);
            assert_eq!(g.log_bases[1] % (page as u64), 0);
            assert_ne!(*g.features_set.last().unwrap() & VHOST_F_LOG_ALL, 0);
            assert_eq!(
                g.vring_addr_updates,
                vec![(0, true, RAM_BASE + 0x3000), (1, true, RAM_BASE + 0x6000)]
            );
        }

        backend_rb.mark_dirty_gpa_for_test(RAM_BASE + (page as u64) * 2);
        backend_rb.mark_dirty_gpa_for_test(RAM_BASE + (page as u64) * 11 + 0x100);
        let mut harvested = vec![0u64; 1];
        backend_rb.harvest_dirty_into_ram_bitmap(&mem, page, &mut harvested);
        assert_eq!(harvested[0], (1u64 << 2) | (1u64 << 11));

        // Second harvest returns zero (bits were atomically cleared).
        let mut second = vec![0u64; 1];
        backend_rb.harvest_dirty_into_ram_bitmap(&mem, page, &mut second);
        assert_eq!(second[0], 0);

        backend_rb.disable_dirty_log().unwrap();
        assert_eq!(
            *st_rb.lock().unwrap().features_set.last().unwrap() & VHOST_F_LOG_ALL,
            0
        );

        // 5. Failed rollback keeps VhostDirtyLog mapped and clears log_used only when confirmed.
        let (mut ops_keep, st_keep) = MockVhostOps::new();
        ops_keep.kernel_features |= VHOST_F_LOG_ALL;
        let backend_keep = VhostVsockBackend::from_ops(13, Box::new(ops_keep));
        let mut kq0 = VirtQueue::new(16);
        let mut kq1 = VirtQueue::new(16);
        kq0.set_size(16);
        kq0.set_desc_table(RAM_BASE + 0x1000);
        kq0.set_avail_ring(RAM_BASE + 0x2000);
        kq0.set_used_ring(RAM_BASE + 0x3000);
        assert!(kq0.enable(&mem));
        kq1.set_size(16);
        kq1.set_desc_table(RAM_BASE + 0x4000);
        kq1.set_avail_ring(RAM_BASE + 0x5000);
        kq1.set_used_ring(RAM_BASE + 0x6000);
        assert!(kq1.enable(&mem));
        backend_keep.activate_queues(&[kq0, kq1], &mem).unwrap();
        {
            let mut g = st_keep.lock().unwrap();
            g.fail_set_vring_addr_q = Some(1);
            g.fail_set_features_clear_log = true;
        }
        assert!(backend_keep.enable_dirty_log(&mem).is_err());
        assert!(
            backend_keep.has_mapped_dirty_log_for_test(),
            "dirty_log must remain mapped when rollback set_features fails"
        );
        assert_eq!(backend_keep.queue_log_used_for_test(0), Some(false));

        // 6. Failed disable while paused (!running) MUST also retain dirty_log mapped.
        {
            let mut g = st_keep.lock().unwrap();
            g.fail_set_vring_addr_q = None;
            g.fail_set_features_clear_log = false;
        }
        backend_keep.enable_dirty_log(&mem).unwrap();
        backend_keep.pause();
        st_keep.lock().unwrap().fail_clear_vring_addr_q = Some(0);
        assert!(backend_keep.disable_dirty_log().is_err());
        assert!(
            backend_keep.has_mapped_dirty_log_for_test(),
            "dirty_log must remain mapped on paused disable error"
        );
        assert_eq!(backend_keep.queue_log_used_for_test(0), Some(true));
        st_keep.lock().unwrap().fail_clear_vring_addr_q = None;
        backend_keep.disable_dirty_log().unwrap();
        assert!(!backend_keep.has_mapped_dirty_log_for_test());
        backend_keep.shutdown();

        // 7. Standalone multi-region VhostDirtyLog handles 4 KiB -> 16 KiB scaling & PCI hole.
        let regions = vec![
            (0x0000_0000u64, 0usize, 8 * 4096),
            (0x0010_0000u64, 8 * 4096, 8 * 4096),
        ];
        let dlog = VhostDirtyLog::allocate_for_regions(&regions).unwrap();
        assert!(dlog.mapped_len() >= page);
        dlog.mark_gpa_dirty_for_test(5 * 4096);
        dlog.mark_gpa_dirty_for_test(0x0010_0000 + 3 * 4096);
        let mut dst_16k = vec![0u64; 1];
        dlog.harvest_into_ram_bitmap(&regions, 16 * 1024, &mut dst_16k);
        // 5*4K -> host_off 20K -> 16K page 1; region2 + 3*4K -> host_off 44K -> 16K page 2.
        assert_eq!(dst_16k[0], (1u64 << 1) | (1u64 << 2));
        backend_rb.shutdown();
    }

    #[test]
    fn vsock_irqfd_bound_mask_and_per_queue_msix_fallback() {
        use crate::pci_msi::{MsiMessageSink, MsixState, PCI_MSIX_ENABLE};
        use crate::virtio::pci::COMMON_QUEUE_MSIX_VECTOR;

        struct RecSink {
            msgs: Mutex<Vec<(u64, u32)>>,
            count: AtomicU64,
        }
        impl MsiMessageSink for RecSink {
            fn send_msi(&self, addr: u64, data: u32) -> bool {
                self.msgs.lock().unwrap().push((addr, data));
                self.count.fetch_add(1, Ordering::Relaxed);
                true
            }
            fn msi_count(&self) -> u64 {
                self.count.load(Ordering::Relaxed)
            }
        }

        let (ops, _st) = MockVhostOps::new();
        let vsock = VirtioVsock::new_with_ops_for_test(7, Box::new(ops)).unwrap();
        assert_eq!(vsock.irqfd_bound_mask(), 0);
        vsock.set_irqfd_bound(0, true);
        assert_eq!(vsock.irqfd_bound_mask(), 1);
        vsock.set_irqfd_bound(1, true);
        assert_eq!(vsock.irqfd_bound_mask(), 3);
        vsock.set_irqfd_bound(0, false);
        assert_eq!(vsock.irqfd_bound_mask(), 2);
        vsock.set_irqfd_bound(9, true);
        assert_eq!(vsock.irqfd_bound_mask(), 2);

        // Verify raise_queue_used_irq routes RX (q0) and TX (q1) to distinct MSI-X vectors.
        let sink = Arc::new(RecSink {
            msgs: Mutex::new(Vec::new()),
            count: AtomicU64::new(0),
        });
        let msix = Arc::new(MsixState::new(Arc::clone(&sink) as Arc<dyn MsiMessageSink>));
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 256 * 1024]));
        let spi_mux = SpiMux::new(MockSpiBackend::new());
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioVsockAdapter(Arc::clone(&vsock))),
            Arc::clone(&mem),
            spi_mux.line(5, 30),
        ));
        vpci.attach_msix(Arc::clone(&msix));

        // Program MSI-X vectors 1 and 2 and enable MSI-X.
        msix.bar_write(16, &0x0809_0040u32.to_le_bytes());
        msix.bar_write(24, &11u32.to_le_bytes());
        msix.bar_write(28, &0u32.to_le_bytes());
        msix.bar_write(32, &0x0809_0040u32.to_le_bytes());
        msix.bar_write(40, &22u32.to_le_bytes());
        msix.bar_write(44, &0u32.to_le_bytes());
        msix.set_control(PCI_MSIX_ENABLE);

        // Negotiate features, bind q0 -> vec 1 and q1 -> vec 2, and set DRIVER_OK.
        vpci.bar_write_page16k(COMMON_DRIVER_FEATURE_SELECT, &1u32.to_le_bytes());
        vpci.bar_write_page16k(COMMON_DRIVER_FEATURE, &1u32.to_le_bytes());
        vpci.bar_write_page16k(
            COMMON_DEVICE_STATUS,
            &[VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK],
        );
        vpci.bar_write_page16k(COMMON_QUEUE_SELECT, &0u16.to_le_bytes());
        vpci.bar_write_page16k(COMMON_QUEUE_MSIX_VECTOR, &1u16.to_le_bytes());
        vpci.bar_write_page16k(COMMON_QUEUE_SELECT, &1u16.to_le_bytes());
        vpci.bar_write_page16k(COMMON_QUEUE_MSIX_VECTOR, &2u16.to_le_bytes());
        vpci.bar_write_page16k(
            COMMON_DEVICE_STATUS,
            &[VIRTIO_STATUS_ACKNOWLEDGE
                | VIRTIO_STATUS_DRIVER
                | VIRTIO_STATUS_FEATURES_OK
                | VIRTIO_STATUS_DRIVER_OK],
        );

        vpci.raise_queue_used_irq(0);
        vpci.raise_queue_used_irq(1);
        assert_eq!(
            *sink.msgs.lock().unwrap(),
            vec![(0x0809_0040, 11), (0x0809_0040, 22)]
        );
        vsock.shutdown();
    }

    #[test]
    fn vsock_bus_master_disable_stops_vhost_and_reset_drains_eventfds() {
        let (ops, st) = MockVhostOps::new();
        let vsock = VirtioVsock::new_with_ops_for_test(9, Box::new(ops)).unwrap();
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 256 * 1024]));
        let spi_mux = SpiMux::new(MockSpiBackend::new());
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioVsockAdapter(Arc::clone(&vsock))),
            Arc::clone(&mem),
            spi_mux.line(5, 30),
        ));
        vsock.attach_vpci(&vpci);

        // Negotiate features and enable RX (q0) and TX (q1) + DRIVER_OK.
        vpci.bar_write(COMMON_DRIVER_FEATURE_SELECT, &1u32.to_le_bytes());
        vpci.bar_write(COMMON_DRIVER_FEATURE, &1u32.to_le_bytes());
        vpci.bar_write(
            COMMON_DEVICE_STATUS,
            &[VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK],
        );
        for (qi, (desc, avail, used)) in [
            (0u16, (0x1000u64, 0x2000u64, 0x3000u64)),
            (1u16, (0x4000u64, 0x5000u64, 0x6000u64)),
        ] {
            vpci.bar_write(COMMON_QUEUE_SELECT, &qi.to_le_bytes());
            vpci.bar_write(COMMON_QUEUE_SIZE, &16u16.to_le_bytes());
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
        assert_eq!(st.lock().unwrap().running_transitions, vec![true]);

        // Clearing PCI BUS_MASTER stops vhost-vsock and quiesces the fallback IRQ thread.
        vpci.set_bus_master(false);
        assert_eq!(st.lock().unwrap().running_transitions, vec![true, false]);
        assert_eq!(st.lock().unwrap().irq_thread_quiesced, 1);

        // Host VM pause + resume while BUS_MASTER is cleared must keep vhost-vsock stopped.
        vsock.pause();
        vsock.resume();
        assert_eq!(st.lock().unwrap().running_transitions, vec![true, false]);

        // Re-enabling PCI BUS_MASTER re-activates vhost-vsock cleanly.
        vpci.set_bus_master(true);
        assert_eq!(st.lock().unwrap().running_transitions, vec![true, false, true]);

        // Writing COMMON_DEVICE_STATUS = 0 stops vhost, quiesces IRQ thread silently, and
        // drains stale kick/call eventfds.
        vpci.bar_write(COMMON_DEVICE_STATUS, &[0]);
        {
            let g = st.lock().unwrap();
            assert_eq!(g.running_transitions, vec![true, false, true, false]);
            assert_eq!(g.irq_thread_reset_quiesced, 1);
            assert_eq!(g.eventfds_drained, 1);
        }
        vsock.shutdown();
    }
}
