use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::io::{AsRawFd, RawFd};
#[cfg(target_os = "linux")]
use std::os::unix::io::FromRawFd;
use std::os::unix::net::UnixStream;
#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Child;
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::memory::GuestMemory;
use crate::pci::PCI_DEVICE_VIRTIO_NPU;
use crate::virtio::metal::{ShmBacking, ShmDirtySync};
use crate::virtio::pci::VirtioPciDevice;
use crate::virtio::queue::{QueueError, VirtQueue};
use crate::virtio::{
    QueueOutcome, VirtioDevice, VIRTIO_F_VERSION_1, VIRTIO_RING_F_INDIRECT_DESC,
};

pub const KNPU_VIRTIO_DEVICE_ID: u16 = 0x0051;
pub const KNPU_PCI_CLASS_CODE: u32 = 0x120000;

pub const KNPU_MAGIC: u32 = 0x4B4E_5055;
pub const KNPU_PROTO_VERSION: u32 = 1;

pub const KNPU_DEV_CFG_LEN: usize = 80;
pub const KNPU_REQ_HDR_LEN: usize = 40;
pub const KNPU_RESP_HDR_LEN: usize = 32;
pub const KNPU_CAPS_LEN: usize = 256;
pub const KNPU_TENSOR_DESC_LEN: usize = 96;

pub const KNPU_OP_QUERY_CAPS: u32 = 1;
pub const KNPU_OP_CLIENT_OPEN: u32 = 2;
pub const KNPU_OP_CLIENT_CLOSE: u32 = 3;
pub const KNPU_OP_ALLOC_TENSOR: u32 = 10;
pub const KNPU_OP_LOAD_MODEL: u32 = 20;
pub const KNPU_OP_INFER: u32 = 30;

pub const KNPU_OPEN_ATTACH_SHM: u64 = 1 << 0;
pub const KNPU_TBUF_DMABUF: u32 = 1 << 0;

pub const KNPU_ERR_BUSY: i32 = -16;
pub const KNPU_ERR_INVAL: i32 = -22;
pub const KNPU_ERR_NOSPC: i32 = -28;
pub const KNPU_ERR_DEVICE: i32 = -202;

pub const DEFAULT_NPU_SHM_MIB: usize = 128;
pub const MIN_NPU_SHM_MIB: usize = 64;
pub const MAX_NPU_SHM_MIB: usize = 4096;

const KNPU_VQ_MAX_IN_PAYLOAD: usize = 2 * 1024 * 1024;
const KNPU_VQ_MAX_OUT_PAYLOAD: usize = 64 * 1024;
const KNPU_MAX_INFLIGHT_BYTES: usize = 32 * 1024 * 1024;
const KNPU_QUEUE_MAX_SIZE: u16 = 256;
const KNPU_CHANNEL_CAP: usize = 64;
const KNPU_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

const NPU_WORKER_BIN: &str = "kido-npu-worker";

struct InflightGuard<'a> {
    counter: &'a AtomicUsize,
    bytes: usize,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

enum NpuWorkMsg {
    Rpc {
        head_index: u16,
        expected_gen: u64,
        req_hdr: [u8; KNPU_REQ_HDR_LEN],
        payload: Vec<u8>,
        out_segs: Vec<(u64, u32)>,
        out_cap: usize,
        reserved_bytes: usize,
    },
    Reset,
}

fn make_error_resp(status: i32) -> [u8; KNPU_RESP_HDR_LEN] {
    let mut resp = [0u8; KNPU_RESP_HDR_LEN];
    resp[0..4].copy_from_slice(&status.to_le_bytes());
    resp
}

fn scatter_write(mem: &GuestMemory, segs: &[(u64, u32)], data: &[u8]) -> u32 {
    let mut written = 0usize;
    for &(gpa, len) in segs {
        if written >= data.len() {
            break;
        }
        let chunk = (len as usize).min(data.len() - written);
        if chunk > 0 {
            if mem
                .write_slice(gpa, &data[written..written + chunk])
                .is_err()
            {
                break;
            }
            written += chunk;
        }
    }
    written as u32
}

fn write_all_with_optional_fd(
    sock: &mut UnixStream,
    buf: &[u8],
    attach_fd: Option<RawFd>,
) -> io::Result<()> {
    let mut sent = 0usize;
    let mut pending_fd = attach_fd;
    while sent < buf.len() {
        let mut iov = libc::iovec {
            iov_base: buf[sent..].as_ptr() as *mut libc::c_void,
            iov_len: buf.len() - sent,
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;

        #[repr(C)]
        union CmsgBuf {
            buf: [u8; 64],
            _align: libc::cmsghdr,
        }
        let mut cmsg_buf = CmsgBuf { buf: [0u8; 64] };
        if let Some(fd) = pending_fd {
            let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
            if space > 64 {
                return Err(io::Error::other("SCM_RIGHTS cmsg space overflow"));
            }
            msg.msg_control = unsafe { cmsg_buf.buf.as_mut_ptr() as *mut libc::c_void };
            msg.msg_controllen = space as _;
            unsafe {
                let cm = libc::CMSG_FIRSTHDR(&msg);
                (*cm).cmsg_level = libc::SOL_SOCKET;
                (*cm).cmsg_type = libc::SCM_RIGHTS;
                (*cm).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
                std::ptr::copy_nonoverlapping(
                    &fd as *const RawFd as *const u8,
                    libc::CMSG_DATA(cm),
                    std::mem::size_of::<RawFd>(),
                );
            }
        }

        #[cfg(target_os = "linux")]
        let flags = libc::MSG_NOSIGNAL;
        #[cfg(not(target_os = "linux"))]
        let flags = 0;

        let n = unsafe { libc::sendmsg(sock.as_raw_fd(), &msg, flags) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "npu worker socket closed",
            ));
        }
        sent += n as usize;
        pending_fd = None;
    }
    Ok(())
}

fn ipc_exchange(
    sock: &mut UnixStream,
    req_hdr: &[u8; KNPU_REQ_HDR_LEN],
    payload: &[u8],
    attach_fd: Option<RawFd>,
    max_reply_payload: usize,
) -> io::Result<([u8; KNPU_RESP_HDR_LEN], Vec<u8>)> {
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "payload too large"))?;
    let mut frame = [0u8; 8];
    frame[0..4].copy_from_slice(&(KNPU_REQ_HDR_LEN as u32).to_le_bytes());
    frame[4..8].copy_from_slice(&payload_len.to_le_bytes());

    write_all_with_optional_fd(sock, &frame, attach_fd)?;
    sock.write_all(req_hdr)?;
    if !payload.is_empty() {
        sock.write_all(payload)?;
    }

    let mut rframe = [0u8; 8];
    sock.read_exact(&mut rframe)?;
    let rhdr_len = u32::from_le_bytes(rframe[0..4].try_into().unwrap()) as usize;
    let rpay_len = u32::from_le_bytes(rframe[4..8].try_into().unwrap()) as usize;
    if rhdr_len != KNPU_RESP_HDR_LEN || rpay_len > max_reply_payload {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid worker reply frame (hdr={rhdr_len}, payload={rpay_len})"),
        ));
    }

    let mut resp_hdr = [0u8; KNPU_RESP_HDR_LEN];
    sock.read_exact(&mut resp_hdr)?;
    let mut extra = vec![0u8; rpay_len];
    if rpay_len > 0 {
        sock.read_exact(&mut extra)?;
    }
    Ok((resp_hdr, extra))
}

fn build_dev_cfg_from_caps(caps: &[u8; KNPU_CAPS_LEN], shm_bytes: u64) -> [u8; KNPU_DEV_CFG_LEN] {
    let backend_family = u32::from_le_bytes(caps[160..164].try_into().unwrap());
    let host_page_size = u32::from_le_bytes(caps[164..168].try_into().unwrap());
    let peak_gops_int8 = u32::from_le_bytes(caps[168..172].try_into().unwrap());
    let onboard_mem_bytes = u64::from_le_bytes(caps[176..184].try_into().unwrap());
    let max_model_bytes = u64::from_le_bytes(caps[192..200].try_into().unwrap());
    let features = u64::from_le_bytes(caps[200..208].try_into().unwrap());
    let model_fmt_mask = u64::from_le_bytes(caps[208..216].try_into().unwrap());
    let max_inflight = u32::from_le_bytes(caps[224..228].try_into().unwrap());

    let mut cfg = [0u8; KNPU_DEV_CFG_LEN];
    cfg[0..4].copy_from_slice(&KNPU_MAGIC.to_le_bytes());
    cfg[4..8].copy_from_slice(&KNPU_PROTO_VERSION.to_le_bytes());
    cfg[8..12].copy_from_slice(&host_page_size.to_le_bytes());
    cfg[12..16].copy_from_slice(&backend_family.to_le_bytes());
    cfg[16..24].copy_from_slice(&features.to_le_bytes());
    cfg[24..32].copy_from_slice(&model_fmt_mask.to_le_bytes());
    cfg[32..40].copy_from_slice(&shm_bytes.to_le_bytes());
    cfg[40..48].copy_from_slice(&max_model_bytes.to_le_bytes());
    cfg[48..56].copy_from_slice(&onboard_mem_bytes.to_le_bytes());
    cfg[56..60].copy_from_slice(&peak_gops_int8.to_le_bytes());
    cfg[60..64].copy_from_slice(&max_inflight.to_le_bytes());
    cfg[64..72].copy_from_slice(&1u64.to_le_bytes()); // topology_epoch = 1
    cfg[72..76].copy_from_slice(&1u32.to_le_bytes()); // active_devices = 1
    cfg[76..80].copy_from_slice(&1u32.to_le_bytes()); // max_slots = 1
    cfg
}

fn is_executable_file(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
}

pub fn resolve_npu_worker(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        if is_executable_file(p) {
            return Ok(p.to_path_buf());
        }
        return Err(format!(
            "--npu-worker '{}' does not exist or is not executable",
            p.display()
        ));
    }
    if let Some(env_p) = std::env::var_os("KIDO_NPU_WORKER").filter(|s| !s.is_empty()) {
        let p = PathBuf::from(env_p);
        if is_executable_file(&p) {
            return Ok(p);
        }
        return Err(format!(
            "KIDO_NPU_WORKER '{}' does not exist or is not executable",
            p.display()
        ));
    }
    if let Ok(exe) = std::env::current_exe() {
        let resolved = std::fs::canonicalize(&exe).unwrap_or(exe);
        if let Some(dir) = resolved.parent() {
            for candidate in [
                dir.join(NPU_WORKER_BIN),
                dir.join("..").join("libexec").join("kido").join(NPU_WORKER_BIN),
            ] {
                if is_executable_file(&candidate) {
                    return Ok(candidate);
                }
            }
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(NPU_WORKER_BIN);
            if is_executable_file(&candidate) {
                return Ok(candidate);
            }
        }
    }
    Err(format!(
        "no usable VirtioNPU worker found (install {NPU_WORKER_BIN} or pass --npu-worker PATH)"
    ))
}

#[cfg(target_os = "linux")]
fn create_socketpair() -> Result<(UnixStream, RawFd), String> {
    let mut fds = [-1i32; 2];
    #[cfg(target_os = "linux")]
    let ty = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let ty = libc::SOCK_STREAM;

    let rc = unsafe { libc::socketpair(libc::AF_UNIX, ty, 0, fds.as_mut_ptr()) };
    if rc != 0 {
        return Err(format!(
            "socketpair(AF_UNIX) failed: {}",
            io::Error::last_os_error()
        ));
    }
    #[cfg(not(target_os = "linux"))]
    unsafe {
        let _ = libc::fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC);
        let _ = libc::fcntl(fds[1], libc::F_SETFD, libc::FD_CLOEXEC);
    }
    let parent = unsafe { UnixStream::from_raw_fd(fds[0]) };
    Ok((parent, fds[1]))
}

pub struct VirtioNpu {
    shm: Arc<ShmBacking>,
    dev_config: [u8; KNPU_DEV_CFG_LEN],
    device_name: String,
    vpci: Mutex<Option<Weak<VirtioPciDevice>>>,
    tx: Mutex<Option<SyncSender<NpuWorkMsg>>>,
    inflight_bytes: AtomicUsize,
    worker_dead: AtomicBool,
    sock_shutdown: Mutex<Option<UnixStream>>,
    thread: Mutex<Option<JoinHandle<()>>>,
    child: Mutex<Option<Child>>,
}

impl VirtioNpu {
    #[cfg(target_os = "linux")]
    pub fn spawn_linux(
        shm: Arc<ShmBacking>,
        worker_path: Option<&Path>,
        dirty_sync: Option<Arc<dyn ShmDirtySync>>,
    ) -> Result<Arc<Self>, String> {
        let worker_bin = resolve_npu_worker(worker_path)?;
        let (mut parent_sock, child_fd) = create_socketpair()?;

        let mut cmd = Command::new(&worker_bin);
        cmd.arg("--fd")
            .arg(child_fd.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        unsafe {
            cmd.pre_exec(move || {
                // Clear FD_CLOEXEC only on the worker's socketpair endpoint.
                let flags = libc::fcntl(child_fd, libc::F_GETFD);
                if flags < 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::fcntl(child_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) != 0 {
                    return Err(io::Error::last_os_error());
                }
                let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                Ok(())
            });
        }

        let child = match cmd.spawn() {
            Ok(c) => {
                unsafe { libc::close(child_fd) };
                c
            }
            Err(e) => {
                unsafe { libc::close(child_fd) };
                return Err(format!("spawn '{}' failed: {e}", worker_bin.display()));
            }
        };

        let shm_fd = shm.raw_fd();
        Self::from_connected_stream(
            shm,
            &mut parent_sock,
            Some(shm_fd),
            Some(child),
            dirty_sync,
        )
    }

    pub fn from_connected_stream(
        shm: Arc<ShmBacking>,
        sock: &mut UnixStream,
        attach_shm_fd: Option<RawFd>,
        mut child: Option<Child>,
        dirty_sync: Option<Arc<dyn ShmDirtySync>>,
    ) -> Result<Arc<Self>, String> {
        let shm_bytes = shm.size();
        let _ = sock.set_read_timeout(Some(KNPU_HANDSHAKE_TIMEOUT));
        let _ = sock.set_write_timeout(Some(KNPU_HANDSHAKE_TIMEOUT));

        let cleanup_child = |child: &mut Option<Child>| {
            if let Some(mut c) = child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        };

        // 1. Bootstrap handshake: attach BAR4 memfd (when provided) via SCM_RIGHTS.
        let mut open_req = [0u8; KNPU_REQ_HDR_LEN];
        open_req[0..4].copy_from_slice(&KNPU_MAGIC.to_le_bytes());
        open_req[4..8].copy_from_slice(&KNPU_PROTO_VERSION.to_le_bytes());
        open_req[8..12].copy_from_slice(&KNPU_OP_CLIENT_OPEN.to_le_bytes());
        open_req[24..32].copy_from_slice(&shm_bytes.to_le_bytes());
        if attach_shm_fd.is_some() {
            open_req[32..40].copy_from_slice(&KNPU_OPEN_ATTACH_SHM.to_le_bytes());
        }
        let (open_resp, _) = match ipc_exchange(sock, &open_req, &[], attach_shm_fd, 0) {
            Ok(r) => r,
            Err(e) => {
                cleanup_child(&mut child);
                return Err(format!("npu worker CLIENT_OPEN handshake failed: {e}"));
            }
        };
        let open_status = i32::from_le_bytes(open_resp[0..4].try_into().unwrap());
        if open_status != 0 {
            cleanup_child(&mut child);
            return Err(format!(
                "npu worker CLIENT_OPEN handshake returned status {open_status}"
            ));
        }

        // 2. Query backend capabilities and build 80-byte PCI device config.
        let mut caps_req = [0u8; KNPU_REQ_HDR_LEN];
        caps_req[0..4].copy_from_slice(&KNPU_MAGIC.to_le_bytes());
        caps_req[4..8].copy_from_slice(&KNPU_PROTO_VERSION.to_le_bytes());
        caps_req[8..12].copy_from_slice(&KNPU_OP_QUERY_CAPS.to_le_bytes());
        let (caps_resp, caps_extra) = match ipc_exchange(sock, &caps_req, &[], None, KNPU_CAPS_LEN)
        {
            Ok(r) => r,
            Err(e) => {
                cleanup_child(&mut child);
                return Err(format!("npu worker QUERY_CAPS failed: {e}"));
            }
        };
        let caps_status = i32::from_le_bytes(caps_resp[0..4].try_into().unwrap());
        if caps_status != 0 || caps_extra.len() < KNPU_CAPS_LEN {
            cleanup_child(&mut child);
            return Err(format!(
                "npu worker QUERY_CAPS invalid (status={caps_status}, len={})",
                caps_extra.len()
            ));
        }
        let mut caps = [0u8; KNPU_CAPS_LEN];
        caps.copy_from_slice(&caps_extra[..KNPU_CAPS_LEN]);
        let name_end = caps[..64].iter().position(|&b| b == 0).unwrap_or(64);
        let device_name = String::from_utf8_lossy(&caps[..name_end]).into_owned();
        let dev_config = build_dev_cfg_from_caps(&caps, shm_bytes);

        // Clear bootstrap read timeout for live inference calls.
        let _ = sock.set_read_timeout(None);
        let _ = sock.set_write_timeout(None);

        let sock_clone = sock
            .try_clone()
            .map_err(|e| format!("clone npu worker socket: {e}"))?;
        let sock_for_thread = sock
            .try_clone()
            .map_err(|e| format!("clone npu worker thread socket: {e}"))?;

        let (tx, rx) = mpsc::sync_channel::<NpuWorkMsg>(KNPU_CHANNEL_CAP);
        let dev = Arc::new(Self {
            shm,
            dev_config,
            device_name,
            vpci: Mutex::new(None),
            tx: Mutex::new(Some(tx)),
            inflight_bytes: AtomicUsize::new(0),
            worker_dead: AtomicBool::new(false),
            sock_shutdown: Mutex::new(Some(sock_clone)),
            thread: Mutex::new(None),
            child: Mutex::new(child),
        });

        let weak = Arc::downgrade(&dev);
        let handle = thread::Builder::new()
            .name("kido-npu-vq0".to_string())
            .spawn(move || npu_worker_loop(weak, sock_for_thread, rx, dirty_sync))
            .map_err(|e| format!("spawn kido-npu-vq0 thread: {e}"))?;
        *dev.thread.lock().unwrap() = Some(handle);
        eprintln!(
            "kido-vmm: virtio-npu ready name='{}' bar4={} MiB",
            dev.device_name,
            shm_bytes >> 20
        );
        Ok(dev)
    }

    pub fn set_vpci(&self, vpci: &Arc<VirtioPciDevice>) {
        *self.vpci.lock().unwrap() = Some(Arc::downgrade(vpci));
    }

    #[allow(dead_code)]
    pub fn device_name(&self) -> &str {
        &self.device_name
    }

    #[allow(dead_code)]
    pub fn shm_bytes(&self) -> u64 {
        self.shm.size()
    }
}

impl Drop for VirtioNpu {
    fn drop(&mut self) {
        // Close channel and socket first so the worker thread unblocks immediately.
        let _ = self.tx.lock().unwrap().take();
        if let Some(s) = self.sock_shutdown.lock().unwrap().take() {
            let _ = s.shutdown(Shutdown::Both);
        }
        if let Some(h) = self.thread.lock().unwrap().take() {
            if h.thread().id() != thread::current().id() {
                let _ = h.join();
            }
        }
        if let Some(mut child) = self.child.lock().unwrap().take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.shm.teardown_zero_and_protect();
    }
}

fn npu_worker_loop(
    npu_weak: Weak<VirtioNpu>,
    mut sock: UnixStream,
    rx: Receiver<NpuWorkMsg>,
    dirty_sync: Option<Arc<dyn ShmDirtySync>>,
) {
    while let Ok(msg) = rx.recv() {
        let Some(npu) = npu_weak.upgrade() else {
            break;
        };
        match msg {
            NpuWorkMsg::Reset => {
                if !npu.worker_dead.load(Ordering::Acquire) {
                    let mut close_req = [0u8; KNPU_REQ_HDR_LEN];
                    close_req[0..4].copy_from_slice(&KNPU_MAGIC.to_le_bytes());
                    close_req[4..8].copy_from_slice(&KNPU_PROTO_VERSION.to_le_bytes());
                    close_req[8..12].copy_from_slice(&KNPU_OP_CLIENT_CLOSE.to_le_bytes());
                    if ipc_exchange(&mut sock, &close_req, &[], None, 0).is_err() {
                        npu.worker_dead.store(true, Ordering::Release);
                    }
                }
            }
            NpuWorkMsg::Rpc {
                head_index,
                expected_gen,
                req_hdr,
                payload,
                out_segs,
                out_cap,
                reserved_bytes,
            } => {
                let _guard = InflightGuard {
                    counter: &npu.inflight_bytes,
                    bytes: reserved_bytes,
                };
                let opcode = u32::from_le_bytes(req_hdr[8..12].try_into().unwrap());
                if matches!(opcode, KNPU_OP_INFER | KNPU_OP_LOAD_MODEL) {
                    if let Some(ref sync) = dirty_sync {
                        let _ = sync.sync_dirty_to_poc();
                    }
                }

                let reply: Vec<u8> = if npu.worker_dead.load(Ordering::Acquire) {
                    make_error_resp(KNPU_ERR_DEVICE).to_vec()
                } else {
                    match ipc_exchange(&mut sock, &req_hdr, &payload, None, KNPU_VQ_MAX_OUT_PAYLOAD)
                    {
                        Ok((resp_hdr, extra)) => {
                            if extra.len() > out_cap {
                                make_error_resp(KNPU_ERR_NOSPC).to_vec()
                            } else {
                                let mut buf = Vec::with_capacity(KNPU_RESP_HDR_LEN + extra.len());
                                buf.extend_from_slice(&resp_hdr);
                                buf.extend_from_slice(&extra);
                                buf
                            }
                        }
                        Err(e) => {
                            eprintln!("kido-vmm: virtio-npu worker RPC I/O error: {e}");
                            npu.worker_dead.store(true, Ordering::Release);
                            make_error_resp(KNPU_ERR_DEVICE).to_vec()
                        }
                    }
                };

                let vpci = npu.vpci.lock().unwrap().as_ref().and_then(Weak::upgrade);
                if let Some(vpci) = vpci {
                    vpci.complete_used_with_write(0, head_index, expected_gen, &out_segs, &reply);
                }
            }
        }
    }
}

pub struct VirtioNpuAdapter(pub Arc<VirtioNpu>);

impl VirtioDevice for VirtioNpuAdapter {
    fn pci_device_id(&self) -> u16 {
        PCI_DEVICE_VIRTIO_NPU
    }

    fn pci_subsystem_id(&self) -> u16 {
        KNPU_VIRTIO_DEVICE_ID
    }

    fn pci_class_code(&self) -> u32 {
        KNPU_PCI_CLASS_CODE
    }

    fn features(&self) -> u64 {
        VIRTIO_F_VERSION_1 | VIRTIO_RING_F_INDIRECT_DESC
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &[KNPU_QUEUE_MAX_SIZE]
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        for (i, b) in data.iter_mut().enumerate() {
            let idx = offset as usize + i;
            *b = self.0.dev_config.get(idx).copied().unwrap_or(0);
        }
    }

    fn reset(&self) {
        if let Some(ref tx) = *self.0.tx.lock().unwrap() {
            let _ = tx.try_send(NpuWorkMsg::Reset);
        }
    }

    fn process_queue(
        &self,
        queue_index: u16,
        queue: &mut VirtQueue,
        mem: &GuestMemory,
    ) -> QueueOutcome {
        if queue_index != 0 {
            return QueueOutcome::default();
        }
        let budget = queue.size() as usize;
        let expected_gen = self
            .0
            .vpci
            .lock()
            .unwrap()
            .as_ref()
            .and_then(Weak::upgrade)
            .map_or(0, |v| v.reset_generation());
        let mut raise_irq = false;

        for _ in 0..budget {
            let chain = match queue.pop_avail(mem) {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(QueueError::NotReady) => break,
                Err(e) => {
                    eprintln!("kido-vmm: virtio-npu queue pop error: {e:?}");
                    return QueueOutcome {
                        raise_irq,
                        needs_reset: true,
                        more_pending: false,
                    };
                }
            };

            let mut total_read: usize = 0;
            let mut total_write: usize = 0;
            let mut read_segs = Vec::new();
            let mut out_segs = Vec::new();
            let mut bad_chain = false;

            for d in &chain.descriptors {
                if d.is_write() {
                    out_segs.push((d.addr, d.len));
                    total_write = total_write.saturating_add(d.len as usize);
                } else {
                    if !out_segs.is_empty() {
                        bad_chain = true;
                        break;
                    }
                    total_read = total_read.saturating_add(d.len as usize);
                    if total_read > KNPU_REQ_HDR_LEN + KNPU_VQ_MAX_IN_PAYLOAD {
                        bad_chain = true;
                        break;
                    }
                    read_segs.push((d.addr, d.len));
                }
            }

            if bad_chain || total_read < KNPU_REQ_HDR_LEN || total_write < KNPU_RESP_HDR_LEN {
                let err_resp = make_error_resp(KNPU_ERR_INVAL);
                let written = scatter_write(mem, &out_segs, &err_resp);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
                continue;
            }

            let mut in_bytes = vec![0u8; total_read];
            let mut off = 0usize;
            let mut read_ok = true;
            for &(gpa, len) in &read_segs {
                let n = len as usize;
                if mem.read_slice(gpa, &mut in_bytes[off..off + n]).is_err() {
                    read_ok = false;
                    break;
                }
                off += n;
            }
            if !read_ok {
                let err_resp = make_error_resp(KNPU_ERR_INVAL);
                let written = scatter_write(mem, &out_segs, &err_resp);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
                continue;
            }

            let mut req_hdr = [0u8; KNPU_REQ_HDR_LEN];
            req_hdr.copy_from_slice(&in_bytes[..KNPU_REQ_HDR_LEN]);
            let magic = u32::from_le_bytes(req_hdr[0..4].try_into().unwrap());
            let version = u32::from_le_bytes(req_hdr[4..8].try_into().unwrap());
            let opcode = u32::from_le_bytes(req_hdr[8..12].try_into().unwrap());
            let arg1 = u64::from_le_bytes(req_hdr[32..40].try_into().unwrap());
            let payload = in_bytes[KNPU_REQ_HDR_LEN..].to_vec();

            // Fail-closed guest-side request validation before forwarding to host worker.
            let guest_valid = magic == KNPU_MAGIC
                && version == KNPU_PROTO_VERSION
                && !(opcode == KNPU_OP_CLIENT_OPEN && (arg1 & KNPU_OPEN_ATTACH_SHM) != 0)
                && !(opcode == KNPU_OP_ALLOC_TENSOR
                    && payload.len() == KNPU_TENSOR_DESC_LEN
                    && (u32::from_le_bytes(payload[32..36].try_into().unwrap())
                        & KNPU_TBUF_DMABUF)
                        != 0);
            if !guest_valid {
                let err_resp = make_error_resp(KNPU_ERR_INVAL);
                let written = scatter_write(mem, &out_segs, &err_resp);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
                continue;
            }

            let reserved = payload
                .len()
                .saturating_add(out_segs.len().saturating_mul(16))
                .saturating_add(KNPU_REQ_HDR_LEN + 128);
            let mut budget_ok = false;
            loop {
                let cur = self.0.inflight_bytes.load(Ordering::Acquire);
                let Some(next) = cur.checked_add(reserved) else {
                    break;
                };
                if next > KNPU_MAX_INFLIGHT_BYTES {
                    break;
                }
                if self
                    .0
                    .inflight_bytes
                    .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    budget_ok = true;
                    break;
                }
            }
            if !budget_ok {
                let err_resp = make_error_resp(KNPU_ERR_BUSY);
                let written = scatter_write(mem, &out_segs, &err_resp);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
                continue;
            }

            let out_cap = (total_write - KNPU_RESP_HDR_LEN).min(KNPU_VQ_MAX_OUT_PAYLOAD);
            let msg = NpuWorkMsg::Rpc {
                head_index: chain.head_index,
                expected_gen,
                req_hdr,
                payload,
                out_segs: out_segs.clone(),
                out_cap,
                reserved_bytes: reserved,
            };

            let send_res = self.0.tx.lock().unwrap().as_ref().map(|tx| tx.try_send(msg));
            match send_res {
                Some(Ok(())) => {}
                Some(Err(TrySendError::Full(_))) => {
                    self.0.inflight_bytes.fetch_sub(reserved, Ordering::AcqRel);
                    let err_resp = make_error_resp(KNPU_ERR_BUSY);
                    let written = scatter_write(mem, &out_segs, &err_resp);
                    if queue.push_used(mem, chain.head_index, written) {
                        raise_irq = true;
                    }
                }
                Some(Err(TrySendError::Disconnected(_))) | None => {
                    self.0.inflight_bytes.fetch_sub(reserved, Ordering::AcqRel);
                    let err_resp = make_error_resp(KNPU_ERR_DEVICE);
                    let written = scatter_write(mem, &out_segs, &err_resp);
                    if queue.push_used(mem, chain.head_index, written) {
                        raise_irq = true;
                    }
                }
            }
        }

        QueueOutcome {
            raise_irq,
            needs_reset: false,
            more_pending: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::RAM_BASE;
    use crate::irq::test_util::MockSpiBackend;
    use crate::irq::SpiMux;
    use crate::virtio::pci::{
        COMMON_DEVICE_STATUS, COMMON_DRIVER_FEATURE, COMMON_DRIVER_FEATURE_SELECT,
        COMMON_QUEUE_DESC, COMMON_QUEUE_DEVICE, COMMON_QUEUE_DRIVER, COMMON_QUEUE_ENABLE,
        COMMON_QUEUE_SELECT, COMMON_QUEUE_SIZE,
    };
    use crate::virtio::{
        VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK,
        VIRTIO_STATUS_FEATURES_OK,
    };

    fn spawn_mock_npu_worker(mut sock: UnixStream) -> JoinHandle<()> {
        thread::spawn(move || {
            loop {
                let mut frame = [0u8; 8];
                if sock.read_exact(&mut frame).is_err() {
                    break;
                }
                let hdr_len = u32::from_le_bytes(frame[0..4].try_into().unwrap()) as usize;
                let pay_len = u32::from_le_bytes(frame[4..8].try_into().unwrap()) as usize;
                assert_eq!(hdr_len, KNPU_REQ_HDR_LEN);
                let mut hdr = [0u8; KNPU_REQ_HDR_LEN];
                if sock.read_exact(&mut hdr).is_err() {
                    break;
                }
                let mut payload = vec![0u8; pay_len];
                if pay_len > 0 && sock.read_exact(&mut payload).is_err() {
                    break;
                }
                let opcode = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
                let mut resp = [0u8; KNPU_RESP_HDR_LEN];
                let mut extra = Vec::new();
                match opcode {
                    KNPU_OP_CLIENT_OPEN => {
                        resp[8..16].copy_from_slice(&1u64.to_le_bytes());
                        resp[16..24].copy_from_slice(&(64u64 << 20).to_le_bytes());
                    }
                    KNPU_OP_QUERY_CAPS => {
                        let mut caps = [0u8; KNPU_CAPS_LEN];
                        caps[..10].copy_from_slice(b"MockNPU-8L");
                        caps[160..164].copy_from_slice(&2u32.to_le_bytes()); // HAILO8
                        caps[164..168].copy_from_slice(&16384u32.to_le_bytes());
                        caps[168..172].copy_from_slice(&13000u32.to_le_bytes());
                        caps[192..200].copy_from_slice(&(128u64 << 20).to_le_bytes());
                        caps[200..208].copy_from_slice(&0x31fu64.to_le_bytes());
                        caps[208..216].copy_from_slice(&0x4u64.to_le_bytes());
                        caps[224..228].copy_from_slice(&64u32.to_le_bytes());
                        extra.extend_from_slice(&caps);
                    }
                    KNPU_OP_CLIENT_CLOSE => {}
                    _ => {
                        resp[0..4].copy_from_slice(&(-95i32).to_le_bytes());
                    }
                }
                resp[4..8].copy_from_slice(&(extra.len() as u32).to_le_bytes());
                let mut rframe = [0u8; 8];
                rframe[0..4].copy_from_slice(&(KNPU_RESP_HDR_LEN as u32).to_le_bytes());
                rframe[4..8].copy_from_slice(&(extra.len() as u32).to_le_bytes());
                if sock.write_all(&rframe).is_err()
                    || sock.write_all(&resp).is_err()
                    || sock.write_all(&extra).is_err()
                {
                    break;
                }
            }
        })
    }

    fn init_virtio_vq0(vpci: &VirtioPciDevice, desc_gpa: u64, avail_gpa: u64, used_gpa: u64) {
        vpci.set_bus_master(true);
        vpci.bar_write(COMMON_DEVICE_STATUS, &[VIRTIO_STATUS_ACKNOWLEDGE]);
        vpci.bar_write(
            COMMON_DEVICE_STATUS,
            &[VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER],
        );
        vpci.bar_write(COMMON_DRIVER_FEATURE_SELECT, &1u32.to_le_bytes());
        vpci.bar_write(COMMON_DRIVER_FEATURE, &1u32.to_le_bytes());
        vpci.bar_write(
            COMMON_DEVICE_STATUS,
            &[VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK],
        );
        vpci.bar_write(COMMON_QUEUE_SELECT, &0u16.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_SIZE, &16u16.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_DESC, &desc_gpa.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_DRIVER, &avail_gpa.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_DEVICE, &used_gpa.to_le_bytes());
        vpci.bar_write(COMMON_QUEUE_ENABLE, &1u16.to_le_bytes());
        vpci.bar_write(
            COMMON_DEVICE_STATUS,
            &[VIRTIO_STATUS_ACKNOWLEDGE
                | VIRTIO_STATUS_DRIVER
                | VIRTIO_STATUS_FEATURES_OK
                | VIRTIO_STATUS_DRIVER_OK],
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn push_vq0_rpc(
        vpci: &VirtioPciDevice,
        mem: &GuestMemory,
        desc_gpa: u64,
        avail_gpa: u64,
        used_gpa: u64,
        req_gpa: u64,
        resp_gpa: u64,
        avail_idx: &mut u16,
        req_bytes: &[u8],
        resp_len: u32,
    ) -> Vec<u8> {
        mem.write_slice(req_gpa, req_bytes).unwrap();
        mem.write_slice(resp_gpa, &vec![0u8; resp_len as usize])
            .unwrap();
        // Descriptor 0: read-only request
        let mut d0 = [0u8; 16];
        d0[0..8].copy_from_slice(&req_gpa.to_le_bytes());
        d0[8..12].copy_from_slice(&(req_bytes.len() as u32).to_le_bytes());
        d0[12..14].copy_from_slice(&1u16.to_le_bytes()); // NEXT
        d0[14..16].copy_from_slice(&1u16.to_le_bytes());
        mem.write_slice(desc_gpa, &d0).unwrap();
        // Descriptor 1: write-only response
        let mut d1 = [0u8; 16];
        d1[0..8].copy_from_slice(&resp_gpa.to_le_bytes());
        d1[8..12].copy_from_slice(&resp_len.to_le_bytes());
        d1[12..14].copy_from_slice(&2u16.to_le_bytes()); // WRITE
        mem.write_slice(desc_gpa + 16, &d1).unwrap();

        let slot = (*avail_idx % 16) as u64;
        mem.write_slice(avail_gpa + 4 + slot * 2, &0u16.to_le_bytes())
            .unwrap();
        *avail_idx = avail_idx.wrapping_add(1);
        mem.write_slice(avail_gpa + 2, &avail_idx.to_le_bytes())
            .unwrap();

        vpci.bar_write(crate::pci::VIRTIO_NOTIFY_OFF as u64, &0u16.to_le_bytes());

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            let mut u = [0u8; 2];
            mem.read_slice(used_gpa + 2, &mut u).unwrap();
            if u16::from_le_bytes(u) == *avail_idx {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for VQ0 completion"
            );
            thread::sleep(Duration::from_millis(1));
        }
        let mut out = vec![0u8; resp_len as usize];
        mem.read_slice(resp_gpa, &mut out).unwrap();
        out
    }

    #[test]
    fn virtio_npu_config_rpc_and_security_validation() {
        let (mut parent, child) = UnixStream::pair().unwrap();
        let mock_thr = spawn_mock_npu_worker(child);
        let shm = ShmBacking::new_anonymous(64 << 20).unwrap();
        let npu = VirtioNpu::from_connected_stream(shm, &mut parent, None, None, None).unwrap();

        let mem = Arc::new(GuestMemory::allocate(RAM_BASE, 2 << 20).unwrap());
        let mux = SpiMux::new(MockSpiBackend::new());
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioNpuAdapter(Arc::clone(&npu))),
            Arc::clone(&mem),
            mux.line(4, 29),
        ));
        npu.set_vpci(&vpci);

        // Verify PCI identity and 80-byte device config space.
        assert_eq!(vpci.pci_device_id(), PCI_DEVICE_VIRTIO_NPU);
        assert_eq!(vpci.pci_subsystem_id(), KNPU_VIRTIO_DEVICE_ID);
        assert_eq!(vpci.pci_class_code(), KNPU_PCI_CLASS_CODE);
        assert_eq!(npu.device_name(), "MockNPU-8L");

        let mut cfg = [0u8; KNPU_DEV_CFG_LEN];
        vpci.bar_read(crate::pci::VIRTIO_DEVICE_OFF as u64, &mut cfg);
        assert_eq!(u32::from_le_bytes(cfg[0..4].try_into().unwrap()), KNPU_MAGIC);
        assert_eq!(
            u32::from_le_bytes(cfg[4..8].try_into().unwrap()),
            KNPU_PROTO_VERSION
        );
        assert_eq!(u32::from_le_bytes(cfg[8..12].try_into().unwrap()), 16384);
        assert_eq!(u32::from_le_bytes(cfg[12..16].try_into().unwrap()), 2);
        assert_eq!(
            u64::from_le_bytes(cfg[32..40].try_into().unwrap()),
            64u64 << 20
        );
        assert_eq!(u32::from_le_bytes(cfg[56..60].try_into().unwrap()), 13000);

        let desc_gpa = RAM_BASE + 0x10000;
        let avail_gpa = RAM_BASE + 0x11000;
        let used_gpa = RAM_BASE + 0x12000;
        let req_gpa = RAM_BASE + 0x20000;
        let resp_gpa = RAM_BASE + 0x30000;
        init_virtio_vq0(&vpci, desc_gpa, avail_gpa, used_gpa);
        let mut avail_idx = 0u16;

        // 1. Valid QUERY_CAPS over real VirtQueue descriptors.
        let mut req = [0u8; KNPU_REQ_HDR_LEN];
        req[0..4].copy_from_slice(&KNPU_MAGIC.to_le_bytes());
        req[4..8].copy_from_slice(&KNPU_PROTO_VERSION.to_le_bytes());
        req[8..12].copy_from_slice(&KNPU_OP_QUERY_CAPS.to_le_bytes());
        let out = push_vq0_rpc(
            &vpci,
            &mem,
            desc_gpa,
            avail_gpa,
            used_gpa,
            req_gpa,
            resp_gpa,
            &mut avail_idx,
            &req,
            (KNPU_RESP_HDR_LEN + KNPU_CAPS_LEN) as u32,
        );
        assert_eq!(i32::from_le_bytes(out[0..4].try_into().unwrap()), 0);
        assert_eq!(
            u32::from_le_bytes(out[4..8].try_into().unwrap()) as usize,
            KNPU_CAPS_LEN
        );
        assert_eq!(&out[KNPU_RESP_HDR_LEN..KNPU_RESP_HDR_LEN + 10], b"MockNPU-8L");

        // 2. Guest attempting KNPU_OPEN_ATTACH_SHM must be rejected fail-closed.
        let mut bad_open = [0u8; KNPU_REQ_HDR_LEN];
        bad_open[0..4].copy_from_slice(&KNPU_MAGIC.to_le_bytes());
        bad_open[4..8].copy_from_slice(&KNPU_PROTO_VERSION.to_le_bytes());
        bad_open[8..12].copy_from_slice(&KNPU_OP_CLIENT_OPEN.to_le_bytes());
        bad_open[32..40].copy_from_slice(&KNPU_OPEN_ATTACH_SHM.to_le_bytes());
        let out = push_vq0_rpc(
            &vpci,
            &mem,
            desc_gpa,
            avail_gpa,
            used_gpa,
            req_gpa,
            resp_gpa,
            &mut avail_idx,
            &bad_open,
            KNPU_RESP_HDR_LEN as u32,
        );
        assert_eq!(
            i32::from_le_bytes(out[0..4].try_into().unwrap()),
            KNPU_ERR_INVAL
        );

        // 3. Guest attempting KNPU_TBUF_DMABUF over VQ0 must be rejected fail-closed.
        let mut bad_alloc = vec![0u8; KNPU_REQ_HDR_LEN + KNPU_TENSOR_DESC_LEN];
        bad_alloc[0..4].copy_from_slice(&KNPU_MAGIC.to_le_bytes());
        bad_alloc[4..8].copy_from_slice(&KNPU_PROTO_VERSION.to_le_bytes());
        bad_alloc[8..12].copy_from_slice(&KNPU_OP_ALLOC_TENSOR.to_le_bytes());
        bad_alloc[KNPU_REQ_HDR_LEN + 32..KNPU_REQ_HDR_LEN + 36]
            .copy_from_slice(&KNPU_TBUF_DMABUF.to_le_bytes());
        let out = push_vq0_rpc(
            &vpci,
            &mem,
            desc_gpa,
            avail_gpa,
            used_gpa,
            req_gpa,
            resp_gpa,
            &mut avail_idx,
            &bad_alloc,
            KNPU_RESP_HDR_LEN as u32,
        );
        assert_eq!(
            i32::from_le_bytes(out[0..4].try_into().unwrap()),
            KNPU_ERR_INVAL
        );

        // 4. Invalid magic rejected fail-closed without reaching worker.
        let mut bad_magic = [0u8; KNPU_REQ_HDR_LEN];
        bad_magic[0..4].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        let out = push_vq0_rpc(
            &vpci,
            &mem,
            desc_gpa,
            avail_gpa,
            used_gpa,
            req_gpa,
            resp_gpa,
            &mut avail_idx,
            &bad_magic,
            KNPU_RESP_HDR_LEN as u32,
        );
        assert_eq!(
            i32::from_le_bytes(out[0..4].try_into().unwrap()),
            KNPU_ERR_INVAL
        );

        drop(vpci);
        drop(npu);
        drop(parent);
        mock_thr.join().unwrap();
    }
}
