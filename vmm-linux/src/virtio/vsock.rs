#[cfg(target_os = "linux")]
use std::fs::OpenOptions;
#[cfg(target_os = "linux")]
use std::io;
#[cfg(target_os = "linux")]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(target_os = "linux")]
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "linux")]
use std::sync::{Arc, Mutex};
#[cfg(target_os = "linux")]
use std::thread;

use crate::memory::GuestMemory;
use crate::pci::PCI_DEVICE_VIRTIO_VSOCK;
#[cfg(target_os = "linux")]
use crate::virtio::pci::VirtioPciDevice;
use crate::virtio::queue::VirtQueue;
#[cfg(any(target_os = "linux", test))]
use crate::virtio::{VIRTIO_F_VERSION_1, VIRTIO_RING_F_INDIRECT_DESC};
use crate::virtio::{QueueOutcome, VirtioDevice};

/// Reserved CIDs 0 (hypervisor), 1 (local loopback), and 2 (host) are invalid for guests.
pub const MIN_GUEST_VSOCK_CID: u64 = 3;
/// Maximum valid 32-bit guest CID (`u32::MAX` is `VMADDR_CID_ANY`).
pub const MAX_GUEST_VSOCK_CID: u64 = (u32::MAX as u64) - 1;

pub const VIRTIO_SUBSYSTEM_VSOCK: u16 = 19;
pub const PCI_CLASS_VSOCK: u32 = 0x028000;

const VSOCK_QUEUE_SIZES: &[u16] = &[128, 128, 16];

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
const VHOST_SET_VRING_NUM: libc::Ioctl = 0x4008_af10u32 as libc::Ioctl;
#[cfg(target_os = "linux")]
const VHOST_SET_VRING_ADDR: libc::Ioctl = 0x4028_af11u32 as libc::Ioctl;
#[cfg(target_os = "linux")]
const VHOST_SET_VRING_BASE: libc::Ioctl = 0x4008_af12u32 as libc::Ioctl;
#[cfg(target_os = "linux")]
#[allow(dead_code)]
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

#[cfg(target_os = "linux")]
struct VhostRuntime {
    features_set: bool,
    queue_ready: [bool; 2],
    running: bool,
    vpci: Option<std::sync::Weak<VirtioPciDevice>>,
    irq_thread: Option<thread::JoinHandle<()>>,
}

/// Linux kernel `/dev/vhost-vsock` device handle and virtqueue wiring.
#[cfg(target_os = "linux")]
pub struct VhostVsockBackend {
    fd: OwnedFd,
    guest_cid: u64,
    kernel_features: u64,
    kick_fds: [OwnedFd; 2],
    call_fds: [OwnedFd; 2],
    stop_fd: OwnedFd,
    stopped: Arc<AtomicBool>,
    runtime: Mutex<VhostRuntime>,
}

#[cfg(target_os = "linux")]
impl VhostVsockBackend {
    /// Opens `/dev/vhost-vsock`, acquires ownership (`VHOST_SET_OWNER`), registers
    /// guest RAM regions (`VHOST_SET_MEM_TABLE`), and binds `guest_cid` via
    /// `VHOST_VSOCK_SET_GUEST_CID`.
    pub fn open_and_configure(guest_cid: u64, mem: &GuestMemory) -> Result<Self, String> {
        let cid = validate_vsock_cid(guest_cid)?;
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

        let kick_fds = [create_nonblock_eventfd()?, create_nonblock_eventfd()?];
        let call_fds = [create_nonblock_eventfd()?, create_nonblock_eventfd()?];
        let stop_fd = create_nonblock_eventfd()?;

        Ok(Self {
            fd,
            guest_cid: cid,
            kernel_features,
            kick_fds,
            call_fds,
            stop_fd,
            stopped: Arc::new(AtomicBool::new(false)),
            runtime: Mutex::new(VhostRuntime {
                features_set: false,
                queue_ready: [false, false],
                running: false,
                vpci: None,
                irq_thread: None,
            }),
        })
    }

    pub fn guest_cid(&self) -> u64 {
        self.guest_cid
    }

    pub fn offered_features(&self) -> u64 {
        let supported = VIRTIO_F_VERSION_1 | VIRTIO_RING_F_INDIRECT_DESC;
        (self.kernel_features & supported) | VIRTIO_F_VERSION_1
    }

    pub fn attach_vpci(&self, vpci: &Arc<VirtioPciDevice>) {
        let mut rt = self.runtime.lock().unwrap();
        rt.vpci = Some(Arc::downgrade(vpci));
    }

    fn set_running(&self, running: bool) -> Result<(), String> {
        let mut flag: libc::c_int = i32::from(running);
        ioctl_retry_ptr(self.fd.as_raw_fd(), VHOST_VSOCK_SET_RUNNING, &mut flag)
            .map_err(|e| format!("VHOST_VSOCK_SET_RUNNING({flag}): {e}"))
    }

    fn ensure_irq_thread_locked(&self, rt: &mut VhostRuntime) {
        if rt.irq_thread.is_some() {
            return;
        }
        let Some(vpci_weak) = rt.vpci.clone() else {
            return;
        };
        let call0 = self.call_fds[0].as_raw_fd();
        let call1 = self.call_fds[1].as_raw_fd();
        let stop = self.stop_fd.as_raw_fd();
        let stopped = Arc::clone(&self.stopped);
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
                ];
                while !stopped.load(Ordering::Acquire) {
                    for p in &mut pfds {
                        p.revents = 0;
                    }
                    let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 3, -1) };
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
                    let mut triggered = false;
                    if (pfds[0].revents & libc::POLLIN) != 0 && drain_eventfd(call0) {
                        triggered = true;
                    }
                    if (pfds[1].revents & libc::POLLIN) != 0 && drain_eventfd(call1) {
                        triggered = true;
                    }
                    if triggered {
                        if let Some(vpci) = vpci_weak.upgrade() {
                            vpci.raise_used_irq();
                        } else {
                            break;
                        }
                    }
                }
            })
        {
            rt.irq_thread = Some(handle);
        }
    }

    fn activate_queue_locked(
        &self,
        rt: &mut VhostRuntime,
        q_idx: usize,
        queue: &VirtQueue,
        mem: &GuestMemory,
    ) -> Result<(), String> {
        if !rt.features_set {
            let mut feats = self.kernel_features & (VIRTIO_F_VERSION_1 | VIRTIO_RING_F_INDIRECT_DESC);
            ioctl_retry_ptr(self.fd.as_raw_fd(), VHOST_SET_FEATURES, &mut feats)
                .map_err(|e| format!("VHOST_SET_FEATURES: {e}"))?;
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

        let mut num_st = VhostVringState {
            index: q_idx as u32,
            num: u32::from(qsz),
        };
        ioctl_retry_ptr(self.fd.as_raw_fd(), VHOST_SET_VRING_NUM, &mut num_st)
            .map_err(|e| format!("VHOST_SET_VRING_NUM(q={q_idx}): {e}"))?;

        let mut base_st = VhostVringState {
            index: q_idx as u32,
            num: 0,
        };
        ioctl_retry_ptr(self.fd.as_raw_fd(), VHOST_SET_VRING_BASE, &mut base_st)
            .map_err(|e| format!("VHOST_SET_VRING_BASE(q={q_idx}): {e}"))?;

        let mut addr = VhostVringAddr {
            index: q_idx as u32,
            flags: 0,
            desc_user_addr: desc_hva,
            used_user_addr: used_hva,
            avail_user_addr: avail_hva,
            log_guest_addr: 0,
        };
        ioctl_retry_ptr(self.fd.as_raw_fd(), VHOST_SET_VRING_ADDR, &mut addr)
            .map_err(|e| format!("VHOST_SET_VRING_ADDR(q={q_idx}): {e}"))?;

        let mut kick_file = VhostVringFile {
            index: q_idx as u32,
            fd: self.kick_fds[q_idx].as_raw_fd(),
        };
        ioctl_retry_ptr(self.fd.as_raw_fd(), VHOST_SET_VRING_KICK, &mut kick_file)
            .map_err(|e| format!("VHOST_SET_VRING_KICK(q={q_idx}): {e}"))?;

        let mut call_file = VhostVringFile {
            index: q_idx as u32,
            fd: self.call_fds[q_idx].as_raw_fd(),
        };
        ioctl_retry_ptr(self.fd.as_raw_fd(), VHOST_SET_VRING_CALL, &mut call_file)
            .map_err(|e| format!("VHOST_SET_VRING_CALL(q={q_idx}): {e}"))?;

        rt.queue_ready[q_idx] = true;
        self.ensure_irq_thread_locked(rt);

        if rt.queue_ready[0] && rt.queue_ready[1] && !rt.running {
            self.set_running(true)?;
            rt.running = true;
        }
        Ok(())
    }

    pub fn notify_queue(&self, q_idx: u16, queue: &VirtQueue, mem: &GuestMemory) -> bool {
        let idx = q_idx as usize;
        if idx >= 2 {
            return false;
        }
        let mut rt = self.runtime.lock().unwrap();
        if !rt.queue_ready[idx] {
            if let Err(e) = self.activate_queue_locked(&mut rt, idx, queue, mem) {
                eprintln!("kido-vmm: vhost-vsock queue {idx} setup failed: {e}");
                return true;
            }
        }
        drop(rt);
        signal_eventfd(self.kick_fds[idx].as_raw_fd());
        false
    }

    pub fn reset_device(&self) {
        let mut rt = self.runtime.lock().unwrap();
        if rt.running {
            let _ = self.set_running(false);
            rt.running = false;
        }
        rt.queue_ready = [false, false];
        rt.features_set = false;
    }

    pub fn pause(&self) {
        let mut rt = self.runtime.lock().unwrap();
        if rt.running {
            let _ = self.set_running(false);
            rt.running = false;
        }
    }

    pub fn resume(&self) {
        let mut rt = self.runtime.lock().unwrap();
        if rt.queue_ready[0] && rt.queue_ready[1] && !rt.running && self.set_running(true).is_ok() {
            rt.running = true;
        }
    }

    pub fn shutdown(&self) {
        self.stopped.store(true, Ordering::Release);
        signal_eventfd(self.stop_fd.as_raw_fd());
        let handle = {
            let mut rt = self.runtime.lock().unwrap();
            if rt.running {
                let _ = self.set_running(false);
                rt.running = false;
            }
            rt.queue_ready = [false, false];
            rt.irq_thread.take()
        };
        if let Some(h) = handle {
            let _ = h.join();
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for VhostVsockBackend {
    fn drop(&mut self) {
        self.shutdown();
        let _ = ioctl_retry_void(self.fd.as_raw_fd(), VHOST_RESET_OWNER);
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
    #[cfg(target_os = "linux")]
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
            backend: Some(backend),
        }))
    }

    #[cfg(target_os = "linux")]
    pub fn attach_vpci(&self, vpci: &Arc<VirtioPciDevice>) {
        if let Some(ref b) = self.backend {
            b.attach_vpci(vpci);
        }
    }

    #[cfg(target_os = "linux")]
    pub fn pause(&self) {
        if let Some(ref b) = self.backend {
            b.pause();
        }
    }

    #[cfg(target_os = "linux")]
    pub fn resume(&self) {
        if let Some(ref b) = self.backend {
            b.resume();
        }
    }

    #[cfg(target_os = "linux")]
    pub fn shutdown(&self) {
        if let Some(ref b) = self.backend {
            b.shutdown();
        }
    }

    #[cfg(test)]
    pub fn new_stub_for_test(guest_cid: u64) -> Result<Self, String> {
        let cid = validate_vsock_cid(guest_cid)?;
        Ok(Self {
            guest_cid: cid,
            offered_features: VIRTIO_F_VERSION_1 | VIRTIO_RING_F_INDIRECT_DESC,
            #[cfg(target_os = "linux")]
            backend: None,
        })
    }
}

#[cfg(target_os = "linux")]
pub struct VirtioVsockAdapter(pub Arc<VirtioVsock>);

#[cfg(target_os = "linux")]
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

    fn process_queue(
        &self,
        queue_index: u16,
        queue: &mut VirtQueue,
        mem: &GuestMemory,
    ) -> QueueOutcome {
        #[cfg(target_os = "linux")]
        {
            if let Some(ref b) = self.backend {
                if queue_index < 2 {
                    let failed = b.notify_queue(queue_index, queue, mem);
                    return QueueOutcome {
                        raise_irq: false,
                        needs_reset: failed,
                    };
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (queue_index, queue, mem);
        }
        // Queue 2 is the event virtqueue; host posts transport reset events when needed.
        QueueOutcome::default()
    }

    fn reset(&self) {
        #[cfg(target_os = "linux")]
        if let Some(ref b) = self.backend {
            b.reset_device();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(dev.queue_max_sizes(), &[128, 128, 16]);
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
}
