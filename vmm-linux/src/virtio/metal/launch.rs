use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::bar4::ShmBacking;
use super::proto::{
    exchange_frame, KMTL_DEV_INFO_LEN, KMTL_FRAME_GUEST_RPC, KMTL_MAGIC, KMTL_OP_GET_DEVICE_INFO,
    KMTL_PROTO_VERSION, KMTL_REQ_HDR_LEN,
};
use super::resolve::ProbeOutcome;
use super::VirtioMetal;

/// Private per-VM/per-worker `0700` shader and temp cache directory cleaned on Drop.
#[derive(Debug)]
pub(crate) struct IsolatedShaderCacheDir {
    root: PathBuf,
    mesa_dir: PathBuf,
    xdg_dir: PathBuf,
    gl_dir: PathBuf,
    tmp_dir: PathBuf,
}

impl IsolatedShaderCacheDir {
    pub(crate) fn create(parent: Option<&Path>) -> Result<Self, String> {
        let base_raw = match parent {
            Some(p) => p.to_path_buf(),
            None => std::env::temp_dir(),
        };
        let base = std::fs::canonicalize(&base_raw).map_err(|e| {
            format!(
                "resolve shader cache parent '{}': {e}",
                base_raw.display()
            )
        })?;
        let base_meta = std::fs::symlink_metadata(&base).map_err(|e| {
            format!("stat shader cache parent '{}': {e}", base.display())
        })?;
        if !base_meta.is_dir() || base_meta.file_type().is_symlink() {
            return Err(format!(
                "shader cache parent '{}' is not a real directory",
                base.display()
            ));
        }

        let pid = std::process::id();
        let mut root: Option<PathBuf> = None;
        for _ in 0..16 {
            let seed = crate::boot::read_urandom_seed()?;
            let mut hex = String::with_capacity(16);
            for b in &seed[..8] {
                hex.push_str(&format!("{b:02x}"));
            }
            let cand = base.join(format!("kido-gpu-cache-{pid}-{hex}"));
            match std::fs::DirBuilder::new().mode(0o700).create(&cand) {
                Ok(()) => {
                    root = Some(cand);
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(format!(
                        "create private shader cache dir '{}': {e}",
                        cand.display()
                    ));
                }
            }
        }
        let root = root.ok_or_else(|| {
            "failed to allocate unique private GPU shader cache directory".to_string()
        })?;
        if let Err(e) = std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)) {
            let _ = std::fs::remove_dir_all(&root);
            return Err(format!(
                "chmod 0700 shader cache dir '{}': {e}",
                root.display()
            ));
        }

        let mesa_dir = root.join("mesa");
        let xdg_dir = root.join("xdg");
        let gl_dir = root.join("gl");
        let tmp_dir = root.join("tmp");
        for sub in [&mesa_dir, &xdg_dir, &gl_dir, &tmp_dir] {
            if let Err(e) = std::fs::DirBuilder::new()
                .mode(0o700)
                .create(sub)
                .and_then(|()| {
                    std::fs::set_permissions(sub, std::fs::Permissions::from_mode(0o700))
                })
            {
                let _ = std::fs::remove_dir_all(&root);
                return Err(format!(
                    "create shader cache subdir '{}': {e}",
                    sub.display()
                ));
            }
        }

        Ok(Self {
            root,
            mesa_dir,
            xdg_dir,
            gl_dir,
            tmp_dir,
        })
    }

    #[allow(dead_code)]
    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn env_pairs(&self) -> [(&'static str, String); 9] {
        [
            ("KIDO_ISOLATION", "strict".to_string()),
            (
                "MESA_SHADER_CACHE_DIR",
                self.mesa_dir.to_string_lossy().into_owned(),
            ),
            (
                "MESA_GLSL_CACHE_DIR",
                self.mesa_dir.to_string_lossy().into_owned(),
            ),
            ("XDG_CACHE_HOME", self.xdg_dir.to_string_lossy().into_owned()),
            (
                "KIDO_METAL_CACHE_DIR",
                self.xdg_dir
                    .join("kido")
                    .join("metal")
                    .to_string_lossy()
                    .into_owned(),
            ),
            (
                "__GL_SHADER_DISK_CACHE_PATH",
                self.gl_dir.to_string_lossy().into_owned(),
            ),
            ("NV_CACHE_DIR", self.gl_dir.to_string_lossy().into_owned()),
            (
                "CUDA_CACHE_PATH",
                self.gl_dir.to_string_lossy().into_owned(),
            ),
            ("TMPDIR", self.tmp_dir.to_string_lossy().into_owned()),
        ]
    }

    pub(crate) fn apply_to_command(&self, cmd: &mut Command) {
        // Prevent Mesa or Metal workers from falling back to host-shared caches.
        cmd.env_remove("MESA_DISK_CACHE_READ_ONLY_FOZ_DBS");
        cmd.env_remove("MESA_DISK_CACHE_READ_ONLY_FOZ_DBS_DYNAMIC_LIST");
        cmd.env_remove("MESA_DISK_CACHE_COMBINE_RW_WITH_RO_FOZ");
        cmd.env_remove("MESA_DISK_CACHE_SINGLE_FILE");
        cmd.env_remove("KIDO_METAL_CACHE_DIR");
        cmd.env_remove("KIDO_VK_CACHE_DIR");
        cmd.env_remove("KIDO_AIR_CACHE");
        cmd.env_remove("KIDO_AIR_CACHE_DIR");
        for (k, v) in self.env_pairs() {
            cmd.env(k, v);
        }
    }
}

impl Drop for IsolatedShaderCacheDir {
    fn drop(&mut self) {
        if !self.root.as_os_str().is_empty() && self.root != Path::new("/") {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
}

/// Minimal host environment allowlist forwarded to spawned GPU worker processes
/// (`--probe` and live worker instances). Secrets, credential directory paths,
/// dynamic-linker hijack vars, `KIDO_GPU_SPEC`, and Mesa read-only Fossilize
/// cache overrides are never inherited from the parent environment.
pub(super) const GPU_WORKER_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "TZ",
    "KIDO_ISOLATION",
    "KIDO_VK_COMPUTE_ONLY",
    "KIDO_VK_NO_DMABUF",
    "KIDO_VK_NO_HOST_PTR",
    "KIDO_VK_DMA_COHERENT",
    "KIDO_VK_DEBUG_SHADER",
    "KIDO_VK_NO_PUSH_DESC",
    "KIDO_VK_STATS",
    "KIDO_VK_CACHE_DIR",
    "KIDO_AIR_CACHE",
    "KIDO_AIR_CACHE_DIR",
    "KIDO_VK_IMMEDIATE",
    "KIDO_VK_IMMEDIATE_BYTES",
    "KIDO_VK_ASYNC_COMPILE",
    "KIDO_VK_HEADER_SPEC",
    "KIDO_VK_FORCE_SW_BC",
    "KIDO_VK_NO_RAYTRACING",
    "KIDO_VK_NO_LOCAL_READ",
    "KIDO_AIR2_LIB",
    "AIR2_LIB",
    "AIR2_GLSLANG_PATH",
    "KIDO_METAL_CACHE_DIR",
    "KIDO_METAL_WORKER_VERBOSE",
    "KIDO_DISPLAY_CAPTURE_EVERY",
    "VK_DRIVER_FILES",
    "VK_ICD_FILENAMES",
    #[cfg(debug_assertions)]
    "RUST_BACKTRACE",
];

#[cfg(target_os = "linux")]
pub(super) const GPU_CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
#[cfg(target_os = "linux")]
pub(super) const GPU_DIRENT64_RECLEN_OFF: usize = 16;
#[cfg(target_os = "linux")]
pub(super) const GPU_DIRENT64_NAME_OFF: usize = 19;
pub(super) const GPU_FALLBACK_MAX_FD_SCAN: libc::rlim_t = 65_536;

pub(super) fn apply_gpu_worker_env(cmd: &mut Command) {
    apply_gpu_worker_env_with(cmd, |key| std::env::var_os(key));
}

pub(super) fn apply_gpu_worker_env_with<F>(cmd: &mut Command, mut lookup: F)
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
{
    cmd.env_clear();
    for &key in GPU_WORKER_ENV_ALLOWLIST {
        if let Some(val) = lookup(key) {
            cmd.env(key, val);
        }
    }
}

pub(super) fn apply_kmtl_capture_env(
    cmd: &mut Command,
    strict_isolation: bool,
    capture_val: Option<&std::ffi::OsStr>,
) {
    if strict_isolation {
        cmd.env_remove("KIDO_KMTL_CAPTURE");
        return;
    }
    if let Some(val) = capture_val {
        if !val.is_empty() {
            cmd.env("KIDO_KMTL_CAPTURE", val);
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) fn decode_hex_32(hex: &str) -> Result<[u8; 32], String> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return Err(format!(
            "KIDO_KMST_HMAC_KEY must be 64 hex characters (got {})",
            bytes.len()
        ));
    }
    let nibble = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(10 + (b - b'a')),
            b'A'..=b'F' => Some(10 + (b - b'A')),
            _ => None,
        }
    };
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = nibble(bytes[i * 2])
            .ok_or_else(|| "KIDO_KMST_HMAC_KEY contains non-hex character".to_string())?;
        let lo = nibble(bytes[i * 2 + 1])
            .ok_or_else(|| "KIDO_KMST_HMAC_KEY contains non-hex character".to_string())?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

#[cfg(target_os = "linux")]
pub(super) fn create_kmst_hmac_key_memfd() -> Result<Option<RawFd>, String> {
    let val = match std::env::var("KIDO_KMST_HMAC_KEY") {
        Ok(v) if !v.is_empty() => v,
        _ => return Ok(None),
    };
    let mut key = decode_hex_32(&val)?;
    let fd = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            c"kido-kmst-key".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        ) as RawFd
    };
    if fd < 0 {
        for b in &mut key {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        return Err(format!(
            "memfd_create(kido-kmst-key) failed: {}",
            io::Error::last_os_error()
        ));
    }
    let mut off = 0usize;
    while off < key.len() {
        let n = unsafe {
            libc::pwrite(
                fd,
                key[off..].as_ptr().cast::<libc::c_void>(),
                key.len() - off,
                off as libc::off_t,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            unsafe { libc::close(fd) };
            for b in &mut key {
                unsafe { std::ptr::write_volatile(b, 0) };
            }
            return Err(format!("write kido-kmst-key memfd: {err}"));
        }
        off += n as usize;
    }
    for b in &mut key {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    let _ = unsafe {
        libc::fcntl(
            fd,
            libc::F_ADD_SEALS,
            libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE,
        )
    };
    Ok(Some(fd))
}

#[cfg(target_os = "linux")]
pub(super) fn parse_proc_fd_decimal(bytes: &[u8]) -> Option<libc::c_int> {
    if bytes.is_empty() {
        return None;
    }
    let mut val: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    libc::c_int::try_from(val).ok()
}

#[cfg(target_os = "linux")]
unsafe fn mark_proc_self_fds_cloexec(min_fd: libc::c_int) -> bool {
    #[repr(align(8))]
    struct DirentBuf([u8; 4096]);

    let dir_fd = libc::open(
        c"/proc/self/fd".as_ptr(),
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
    );
    if dir_fd < 0 {
        return false;
    }
    let mut buf = DirentBuf([0u8; 4096]);
    let mut ok = true;
    loop {
        let nread = libc::syscall(
            libc::SYS_getdents64,
            dir_fd,
            buf.0.as_mut_ptr().cast::<libc::c_void>(),
            buf.0.len(),
        );
        if nread < 0 {
            if *libc::__errno_location() == libc::EINTR {
                continue;
            }
            ok = false;
            break;
        }
        if nread == 0 {
            break;
        }
        let total = nread as usize;
        if total > buf.0.len() {
            ok = false;
            break;
        }
        let mut off = 0usize;
        while off + GPU_DIRENT64_NAME_OFF <= total {
            let reclen = u16::from_ne_bytes([
                buf.0[off + GPU_DIRENT64_RECLEN_OFF],
                buf.0[off + GPU_DIRENT64_RECLEN_OFF + 1],
            ]) as usize;
            if reclen <= GPU_DIRENT64_NAME_OFF || off + reclen > total {
                ok = false;
                break;
            }
            let raw_name = &buf.0[off + GPU_DIRENT64_NAME_OFF..off + reclen];
            let Some(nul_pos) = raw_name.iter().position(|&b| b == 0) else {
                ok = false;
                break;
            };
            if let Some(fd) = parse_proc_fd_decimal(&raw_name[..nul_pos]) {
                if fd >= min_fd && fd != dir_fd {
                    let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                }
            }
            off += reclen;
        }
        if off != total {
            ok = false;
        }
        if !ok {
            break;
        }
    }
    libc::close(dir_fd);
    ok
}

/// Async-signal-safe helper marking FDs `>= first_fd` with `FD_CLOEXEC`.
/// Uses `CLOSE_RANGE_CLOEXEC` (never `flags = 0`) so Rust `std::process::Command`'s
/// internal exec-error pipe remains open across `pre_exec`.
pub(super) unsafe fn mark_gpu_worker_fds_cloexec_from(first_fd: libc::c_int) {
    let min_fd = first_fd.max(0);
    #[cfg(target_os = "linux")]
    {
        if libc::syscall(
            libc::SYS_close_range,
            min_fd as libc::c_uint,
            libc::c_uint::MAX,
            GPU_CLOSE_RANGE_CLOEXEC,
        ) == 0
        {
            return;
        }
        if mark_proc_self_fds_cloexec(min_fd) {
            return;
        }
    }
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let limit_u64 = if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) == 0 {
        if rl.rlim_cur == libc::RLIM_INFINITY {
            GPU_FALLBACK_MAX_FD_SCAN
        } else {
            rl.rlim_cur.min(GPU_FALLBACK_MAX_FD_SCAN)
        }
    } else {
        4096
    };
    let limit = limit_u64.min(libc::c_int::MAX as libc::rlim_t) as libc::c_int;
    let mut fd = min_fd;
    while fd < limit {
        let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        fd += 1;
    }
}

pub(super) fn probe_worker_with_timeout(exec: &Path, timeout: Duration) -> ProbeOutcome {
    let mut cmd = Command::new(exec);
    apply_gpu_worker_env(&mut cmd);
    cmd.env_remove("KIDO_VK_CACHE_DIR");
    cmd.env_remove("KIDO_AIR_CACHE");
    cmd.env_remove("KIDO_AIR_CACHE_DIR");
    cmd.arg("--probe")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        cmd.pre_exec(|| {
            let mut empty: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut empty);
            libc::pthread_sigmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            let _ = libc::setpgid(0, 0);
            mark_gpu_worker_fds_cloexec_from(3);
            Ok(())
        });
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return ProbeOutcome::SpawnError(e.to_string()),
    };

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return if status.success() {
                    ProbeOutcome::Ready
                } else {
                    ProbeOutcome::NotAvailable
                };
            }
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let pid = child.id() as libc::pid_t;
                    if pid > 0 {
                        unsafe {
                            libc::kill(-pid, libc::SIGKILL);
                        }
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    return ProbeOutcome::TimedOut;
                }
                let remaining = deadline.saturating_duration_since(now);
                thread::sleep(remaining.min(Duration::from_millis(10)));
            }
            Err(e) => {
                let pid = child.id() as libc::pid_t;
                if pid > 0 {
                    unsafe {
                        libc::kill(-pid, libc::SIGKILL);
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
                return ProbeOutcome::SpawnError(e.to_string());
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct SpawnJob {
    cmd: Command,
    reply: mpsc::SyncSender<io::Result<std::process::Child>>,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct WorkerSpawnerInner {
    tx: Option<mpsc::Sender<SpawnJob>>,
    handle: Option<JoinHandle<()>>,
    closed: bool,
}

/// VM-scoped long-lived spawner thread so Linux `PR_SET_PDEATHSIG(SIGKILL)` on
/// spawned GPU worker processes remains bound to a thread that lives for the
/// entire `VirtioMetal` lifetime rather than a short-lived attach or control thread.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) struct WorkerSpawner {
    inner: Mutex<WorkerSpawnerInner>,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl WorkerSpawner {
    pub(super) fn new() -> Self {
        Self {
            inner: Mutex::new(WorkerSpawnerInner {
                tx: None,
                handle: None,
                closed: false,
            }),
        }
    }

    pub(super) fn spawn(&self, cmd: Command) -> io::Result<std::process::Child> {
        let tx = {
            let mut st = self.inner.lock().unwrap();
            if st.closed {
                return Err(io::Error::other("GPU worker spawner shut down"));
            }
            if st.tx.is_none() {
                let (tx, rx) = mpsc::channel::<SpawnJob>();
                let handle = thread::Builder::new()
                    .name("kido-gpu-spawn".to_string())
                    .spawn(move || {
                        while let Ok(mut job) = rx.recv() {
                            let res = job.cmd.spawn();
                            let _ = job.reply.send(res);
                        }
                    })?;
                st.tx = Some(tx);
                st.handle = Some(handle);
            }
            st.tx.as_ref().unwrap().clone()
        };
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        tx.send(SpawnJob {
            cmd,
            reply: reply_tx,
        })
        .map_err(|_| io::Error::other("GPU worker spawner thread exited"))?;
        reply_rx
            .recv()
            .map_err(|_| io::Error::other("GPU worker spawner thread disconnected"))?
    }

    #[cfg(test)]
    pub(super) fn spawner_thread_id(&self) -> Option<thread::ThreadId> {
        self.inner
            .lock()
            .unwrap()
            .handle
            .as_ref()
            .map(|h| h.thread().id())
    }

    pub(super) fn shutdown(&self) {
        let handle = {
            let mut st = self.inner.lock().unwrap();
            st.closed = true;
            drop(st.tx.take());
            st.handle.take()
        };
        if let Some(h) = handle {
            if h.thread().id() != thread::current().id() {
                let _ = h.join();
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Drop for WorkerSpawner {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(super) struct WorkerSpawner;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
impl WorkerSpawner {
    pub(super) fn new() -> Self {
        Self
    }

    pub(super) fn shutdown(&self) {}
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) struct SpawnedWorker {
    pub(super) sock: UnixStream,
    pub(super) shm: Arc<ShmBacking>,
    pub(super) child: std::process::Child,
    pub(super) dev_info: [u8; KMTL_DEV_INFO_LEN],
    pub(super) device_name: String,
    pub(super) shader_cache: Option<IsolatedShaderCacheDir>,
    pub(super) display_channel: Option<(Arc<crate::web_display::DisplayMailbox>, OwnedFd)>,
}

pub(super) fn handshake_worker_stream(
    sock: &mut UnixStream,
    timeout: Duration,
) -> Result<([u8; KMTL_DEV_INFO_LEN], String), String> {
    let eff = if timeout.is_zero() {
        Duration::from_secs(10)
    } else {
        timeout
    };
    let _ = sock.set_read_timeout(Some(eff));
    let _ = sock.set_write_timeout(Some(eff));

    let mut info_req = [0u8; KMTL_REQ_HDR_LEN];
    info_req[0..4].copy_from_slice(&KMTL_MAGIC.to_le_bytes());
    info_req[4..8].copy_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
    info_req[8..12].copy_from_slice(&KMTL_OP_GET_DEVICE_INFO.to_le_bytes());

    let (resp_hdr, extra) = exchange_frame(
        sock,
        KMTL_FRAME_GUEST_RPC,
        &info_req,
        &[],
        KMTL_DEV_INFO_LEN as u32,
    )
    .map_err(|e| format!("metal worker handshake failed: {e}"))?;
    let status = i32::from_le_bytes(resp_hdr[0..4].try_into().unwrap());
    if status != 0 {
        return Err(format!(
            "metal worker GET_DEVICE_INFO failed (status {status})"
        ));
    }
    if extra.len() < KMTL_DEV_INFO_LEN {
        return Err(format!(
            "metal worker device info too short ({} bytes, expected {KMTL_DEV_INFO_LEN})",
            extra.len()
        ));
    }
    let mut dev_info = [0u8; KMTL_DEV_INFO_LEN];
    dev_info.copy_from_slice(&extra[..KMTL_DEV_INFO_LEN]);
    let name_end = dev_info[..128]
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(128);
    let device_name = String::from_utf8_lossy(&dev_info[..name_end]).into_owned();
    Ok((dev_info, device_name))
}

impl VirtioMetal {
    /// Performs the initial `GET_DEVICE_INFO` worker handshake while registering a
    /// cloned socket handle so `begin_vm_shutdown()` can interrupt a wedged worker
    /// handshake promptly during VM exit.
    pub(super) fn handshake_worker_stream_interruptible(
        &self,
        sock: &mut UnixStream,
        timeout: Duration,
    ) -> Result<([u8; KMTL_DEV_INFO_LEN], String), String> {
        let id = self.handshake_seq.fetch_add(1, Ordering::Relaxed);
        if let Ok(cloned) = sock.try_clone() {
            let mut hs = self.handshake_sockets.lock().unwrap();
            if self.vm_stopping.load(Ordering::Acquire) {
                return Err("EBUSY: VM is shutting down".to_string());
            }
            hs.insert(id, cloned);
        } else if self.vm_stopping.load(Ordering::Acquire) {
            return Err("EBUSY: VM is shutting down".to_string());
        }
        struct HandshakeGuard<'a> {
            metal: &'a VirtioMetal,
            id: u64,
        }
        impl Drop for HandshakeGuard<'_> {
            fn drop(&mut self) {
                self.metal.handshake_sockets.lock().unwrap().remove(&self.id);
            }
        }
        let _guard = HandshakeGuard { metal: self, id };
        handshake_worker_stream(sock, timeout)
    }

    pub(super) fn is_kido_vk_worker(worker_path: &Path) -> bool {
        worker_path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "kido-vk-worker" || n.starts_with("kido-vk-worker-"))
    }

    pub(super) fn is_kido_metal_worker(worker_path: &Path) -> bool {
        worker_path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "kido-metal-worker" || n.starts_with("kido-metal-worker-"))
    }


    pub(super) fn is_kido_null_gpu_worker(worker_path: &Path) -> bool {
        worker_path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "kido-null-gpu-worker" || n.starts_with("kido-null-gpu-worker-"))
    }

    pub(super) fn is_builtin_worker(worker_path: &Path) -> bool {
        Self::is_kido_vk_worker(worker_path)
            || Self::is_kido_metal_worker(worker_path)
            || Self::is_kido_null_gpu_worker(worker_path)
    }

    /// Computes a bounded per-VM `--max-vram-bytes` budget for built-in GPU workers so
    /// concurrent VMs on UMA hosts cannot exhaust host RAM while honoring explicit overrides.
    #[allow(dead_code)]
    pub(crate) fn resolve_worker_max_vram_bytes(
        shm_bytes: u64,
        host_ram_bytes: Option<u64>,
        env_override: Option<&str>,
    ) -> u64 {
        const KMTL_DEF_VRAM_BYTES: u64 = 2u64 << 30;
        const KMTL_CAP_VRAM_BYTES: u64 = 1u64 << 40;
        let max_shm = shm_bytes.clamp(64u64 << 20, KMTL_CAP_VRAM_BYTES);
        if let Some(raw) = env_override.map(str::trim).filter(|s| !s.is_empty()) {
            if let Ok(parsed) = raw.parse::<u64>() {
                if parsed > 0 {
                    return parsed.clamp(max_shm, KMTL_CAP_VRAM_BYTES);
                }
            }
        }
        let target = max_shm
            .saturating_mul(2)
            .clamp(KMTL_DEF_VRAM_BYTES, KMTL_CAP_VRAM_BYTES);
        match host_ram_bytes.filter(|&h| h > 0) {
            Some(host_ram) => {
                let host_cap = (host_ram / 2).clamp(max_shm, KMTL_CAP_VRAM_BYTES);
                target.min(host_cap).max(max_shm)
            }
            None => target.max(max_shm),
        }
    }

    /// Parses optional non-zero `KIDO_GPU_MAX_CHUNK_DISPATCHES` / `KIDO_GPU_MAX_CHUNK_WORKGROUPS`
    /// overrides. When unset or `0`, `kido-vk-worker` uses its GPU profile's auto-detected
    /// chunk limits (`0/0` uncapped on full-size GPUs, bounded splits on small GPUs).
    #[allow(dead_code)]
    pub(crate) fn resolve_worker_chunk_limits(
        env_dispatches: Option<&str>,
        env_workgroups: Option<&str>,
    ) -> (Option<u32>, Option<u64>) {
        let dispatches = env_dispatches
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|&v| v > 0);
        let workgroups = env_workgroups
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&v| v > 0);
        (dispatches, workgroups)
    }

    /// Returns conservative non-zero resource and timeout flags for built-in GPU workers
    /// instead of leaving `0 = unlimited` defaults enabled, while leaving chunk-split caps
    /// to `kido-vk-worker`'s GPU profile unless explicitly overridden.
    #[allow(dead_code)]
    pub(crate) fn worker_resource_limit_args(
        worker_path: &Path,
        shm_bytes: u64,
        drain_timeout: Option<Duration>,
    ) -> Vec<String> {
        let env_chunk_disp = std::env::var("KIDO_GPU_MAX_CHUNK_DISPATCHES").ok();
        let env_chunk_wg = std::env::var("KIDO_GPU_MAX_CHUNK_WORKGROUPS").ok();
        let (max_chunk_dispatches, max_chunk_workgroups) = Self::resolve_worker_chunk_limits(
            env_chunk_disp.as_deref(),
            env_chunk_wg.as_deref(),
        );
        Self::worker_resource_limit_args_with_chunk_overrides(
            worker_path,
            shm_bytes,
            drain_timeout,
            max_chunk_dispatches,
            max_chunk_workgroups,
        )
    }

    #[allow(dead_code)]
    pub(crate) fn worker_resource_limit_args_with_chunk_overrides(
        worker_path: &Path,
        shm_bytes: u64,
        drain_timeout: Option<Duration>,
        max_chunk_dispatches: Option<u32>,
        max_chunk_workgroups: Option<u64>,
    ) -> Vec<String> {
        const KMTL_CAP_TIMEOUT_MS: u64 = 3_600_000;
        if !Self::is_builtin_worker(worker_path) {
            return Vec::new();
        }
        let drain_ms: u64 = match drain_timeout.filter(|d| !d.is_zero()) {
            Some(d) => d.as_millis().clamp(1, KMTL_CAP_TIMEOUT_MS as u128) as u64,
            None => 30_000,
        };
        let max_shm = shm_bytes.max(64u64 << 20);
        let env_vram = std::env::var("KIDO_GPU_MAX_VRAM_BYTES").ok();
        let max_vram = Self::resolve_worker_max_vram_bytes(
            max_shm,
            crate::memory::probe_host_ram_bytes(),
            env_vram.as_deref(),
        );
        let mut args = vec![
            "--max-inflight-cmds".to_string(),
            "256".to_string(),
            "--max-clients".to_string(),
            "64".to_string(),
            "--max-shm-bytes".to_string(),
            max_shm.to_string(),
            "--max-vram-bytes".to_string(),
            max_vram.to_string(),
            "--max-buffers-per-client".to_string(),
            "4096".to_string(),
            "--max-libs-per-client".to_string(),
            "2048".to_string(),
            "--max-fns-per-client".to_string(),
            "4096".to_string(),
            "--max-psos-per-client".to_string(),
            "1024".to_string(),
            "--max-queues-per-client".to_string(),
            "64".to_string(),
            "--max-textures-per-client".to_string(),
            "4096".to_string(),
            "--max-samplers-per-client".to_string(),
            "512".to_string(),
            "--max-ds-per-client".to_string(),
            "256".to_string(),
            "--max-rpsos-per-client".to_string(),
            "1024".to_string(),
            "--gpu-drain-timeout".to_string(),
            drain_ms.to_string(),
            "--gpu-fence-timeout".to_string(),
            "15000".to_string(),
            "--gpu-compile-timeout".to_string(),
            "15000".to_string(),
        ];
        if let Some(dispatches) = max_chunk_dispatches.filter(|&v| v > 0) {
            args.push("--max-chunk-dispatches".to_string());
            args.push(dispatches.to_string());
        }
        if let Some(workgroups) = max_chunk_workgroups.filter(|&v| v > 0) {
            args.push("--max-chunk-workgroups".to_string());
            args.push(workgroups.to_string());
        }
        args
    }

    /// Returns `--seamless-sock <path>` for `kido-vk-worker` when Seamless
    /// seamless window capture is enabled.
    pub(crate) fn worker_seamless_sock_args(
        worker_path: &Path,
        seamless_sock: Option<&str>,
    ) -> Vec<String> {
        let Some(sock_path) = seamless_sock.filter(|s| !s.is_empty()) else {
            return Vec::new();
        };
        if Self::is_kido_vk_worker(worker_path) {
            vec!["--seamless-sock".to_string(), sock_path.to_string()]
        } else {
            eprintln!(
                "kido-vmm: warning: ignoring --seamless-sock '{}' because GPU worker '{}' is not kido-vk-worker",
                sock_path,
                worker_path.display()
            );
            Vec::new()
        }
    }

    /// Returns `--kms-display <spec>` for built-in Linux workers that support
    /// direct DRM/KMS scanout.
    pub(crate) fn worker_kms_display_args(
        worker_path: &Path,
        kms_display: Option<&str>,
    ) -> Vec<String> {
        let Some(kms_spec) = kms_display.filter(|s| !s.is_empty()) else {
            return Vec::new();
        };
        if Self::is_kido_vk_worker(worker_path) {
            vec!["--kms-display".to_string(), kms_spec.to_string()]
        } else {
            Vec::new()
        }
    }


    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn spawn_external_worker(
        &self,
        worker_path: &Path,
        subspec: Option<&str>,
        shm_bytes: u64,
        handshake_timeout: Duration,
        drain_timeout: Option<Duration>,
        strict_isolation: bool,
        shader_cache_root: Option<&Path>,
        display_sink: Option<&Arc<dyn super::display::DisplaySink>>,
        kms_display: Option<&str>,
        gpu_pin_cpus: &[usize],
    ) -> Result<SpawnedWorker, String> {
        let shm = ShmBacking::new_shared(shm_bytes)?;
        self.spawn_external_worker_with_shm(
            worker_path,
            subspec,
            shm,
            handshake_timeout,
            drain_timeout,
            strict_isolation,
            shader_cache_root,
            display_sink,
            kms_display,
            gpu_pin_cpus,
        )
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn spawn_external_worker_with_shm(
        &self,
        worker_path: &Path,
        subspec: Option<&str>,
        shm: Arc<ShmBacking>,
        handshake_timeout: Duration,
        drain_timeout: Option<Duration>,
        strict_isolation: bool,
        shader_cache_root: Option<&Path>,
        display_sink: Option<&Arc<dyn super::display::DisplaySink>>,
        kms_display: Option<&str>,
        gpu_pin_cpus: &[usize],
    ) -> Result<SpawnedWorker, String> {
        use std::os::unix::io::FromRawFd;

        let shader_cache = if strict_isolation {
            Some(IsolatedShaderCacheDir::create(shader_cache_root)?)
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        let kmst_key_fd = if Self::is_kido_vk_worker(worker_path) {
            create_kmst_hmac_key_memfd()?.map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
        } else {
            None
        };
        #[cfg(not(target_os = "linux"))]
        let kmst_key_fd: Option<OwnedFd> = None;
        let child_kmst_key_fd = kmst_key_fd.as_ref().map(|f| f.as_raw_fd());

        let shm_bytes = shm.size();
        let shm_fd = shm.raw_fd();

        let mut sv = [-1i32; 2];
        #[cfg(target_os = "linux")]
        let sock_type = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let sock_type = libc::SOCK_STREAM;
        if unsafe { libc::socketpair(libc::AF_UNIX, sock_type, 0, sv.as_mut_ptr()) } != 0 {
            return Err(format!("socketpair failed: {}", io::Error::last_os_error()));
        }
        #[cfg(not(target_os = "linux"))]
        unsafe {
            let _ = libc::fcntl(sv[0], libc::F_SETFD, libc::FD_CLOEXEC);
            let _ = libc::fcntl(sv[1], libc::F_SETFD, libc::FD_CLOEXEC);
        }
        let parent_sock_fd = unsafe { OwnedFd::from_raw_fd(sv[0]) };
        let mut child_sock_fd = unsafe { OwnedFd::from_raw_fd(sv[1]) };
        if child_sock_fd.as_raw_fd() < 3 {
            let moved = unsafe { libc::fcntl(child_sock_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
            if moved < 0 {
                return Err(format!(
                    "relocate worker socket fd failed: {}",
                    io::Error::last_os_error()
                ));
            }
            child_sock_fd = unsafe { OwnedFd::from_raw_fd(moved) };
        }
        let shm_dup_fd = if shm_fd < 3 {
            let moved = unsafe { libc::fcntl(shm_fd, libc::F_DUPFD_CLOEXEC, 3) };
            if moved < 0 {
                return Err(format!(
                    "relocate worker shm fd failed: {}",
                    io::Error::last_os_error()
                ));
            }
            Some(unsafe { OwnedFd::from_raw_fd(moved) })
        } else {
            None
        };
        let child_sock_raw = child_sock_fd.as_raw_fd();
        let shm_src_fd = shm_dup_fd.as_ref().map(|f| f.as_raw_fd()).unwrap_or(shm_fd);

        #[cfg(target_os = "linux")]
        let parent_pid = unsafe { libc::getpid() };
        let sock_fd_arg = child_sock_raw.to_string();
        let shm_fd_arg = shm_src_fd.to_string();
        let mut cmd = Command::new(worker_path);
        apply_gpu_worker_env(&mut cmd);
        cmd.stdin(Stdio::null());
        cmd.args([
            "--sock-fd",
            &sock_fd_arg,
            "--shm-fd",
            &shm_fd_arg,
            "--shm-bytes",
            &shm_bytes.to_string(),
        ]);
        let mut display_channel: Option<(Arc<crate::web_display::DisplayMailbox>, OwnedFd)> = None;
        let mut child_disp_frame_fd: Option<RawFd> = None;
        let mut child_disp_notify_fd: Option<OwnedFd> = None;
        if let Some(sink) = display_sink {
            if sink.capabilities().supports_shm && Self::is_builtin_worker(worker_path) {
                let mode = sink.mode();
                let (dw, dh) = (mode.width, mode.height);
                let mb = Arc::new(crate::web_display::DisplayMailbox::create(
                    crate::web_display::display_mailbox_slot_bytes(dw, dh),
                    dw,
                    dh,
                )?);
                let (notify_r, notify_w) = crate::web_display::create_notify_pipe()?;
                let notify_r_owned = unsafe { OwnedFd::from_raw_fd(notify_r) };
                let notify_w_owned = unsafe { OwnedFd::from_raw_fd(notify_w) };
                let frame_fd = mb.raw_fd();
                let notify_w_raw = notify_w_owned.as_raw_fd();
                cmd.args([
                    "--headless-display".to_string(),
                    "--display-size".to_string(),
                    format!("{dw}x{dh}"),
                    "--display-frame-fd".to_string(),
                    frame_fd.to_string(),
                    "--display-notify-fd".to_string(),
                    notify_w_raw.to_string(),
                ]);
                child_disp_frame_fd = Some(frame_fd);
                child_disp_notify_fd = Some(notify_w_owned);
                display_channel = Some((mb, notify_r_owned));
            }
        }
        let child_disp_notify_raw = child_disp_notify_fd.as_ref().map(|f| f.as_raw_fd());
        if let Some(kfd) = child_kmst_key_fd {
            cmd.args(["--kmst-hmac-key-fd".to_string(), kfd.to_string()]);
        }
        let effective_kms = kms_display.or_else(|| display_sink.and_then(|s| s.worker_kms_spec()));
        let kms_args = Self::worker_kms_display_args(worker_path, effective_kms);
        if !kms_args.is_empty() {
            cmd.args(&kms_args);
        }
        let seamless_sock = self.seamless_sock.lock().unwrap().clone();
        let coh_args = Self::worker_seamless_sock_args(worker_path, seamless_sock.as_deref());
        if !coh_args.is_empty() {
            cmd.args(&coh_args);
        }
        let limit_args = Self::worker_resource_limit_args(worker_path, shm_bytes, drain_timeout);
        if !limit_args.is_empty() {
            cmd.args(&limit_args);
        }
        if let Some(sub) = subspec.filter(|s| !s.is_empty()) {
            cmd.env("KIDO_GPU_SPEC", sub);
        }
        let capture_val = if !strict_isolation {
            std::env::var_os("KIDO_KMTL_CAPTURE")
        } else {
            None
        };
        apply_kmtl_capture_env(&mut cmd, strict_isolation, capture_val.as_deref());
        if let Some(ref cache) = shader_cache {
            cache.apply_to_command(&mut cmd);
        }
        #[cfg(target_os = "linux")]
        let worker_cpu_set = crate::affinity::build_cpu_set(gpu_pin_cpus);
        #[cfg(not(target_os = "linux"))]
        let _ = gpu_pin_cpus;
        unsafe {
            cmd.pre_exec(move || {
                let mut empty: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut empty);
                libc::pthread_sigmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
                libc::signal(libc::SIGPIPE, libc::SIG_DFL);
                #[cfg(target_os = "linux")]
                {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::getppid() != parent_pid {
                        libc::_exit(1);
                    }
                    if let Some(ref set) = worker_cpu_set {
                        if libc::sched_setaffinity(
                            0,
                            std::mem::size_of::<libc::cpu_set_t>(),
                            set as *const libc::cpu_set_t,
                        ) != 0
                        {
                            return Err(io::Error::last_os_error());
                        }
                    }
                }
                if child_sock_raw < 3 || shm_src_fd < 3 {
                    return Err(io::Error::from_raw_os_error(libc::EBADF));
                }
                // Mark all FDs >= 3 CLOEXEC first, then clear CLOEXEC only on the parent-held
                // socket, shm, and optional display descriptors. Avoiding dup2 onto hardcoded
                // FDs 3/4 guarantees Rust std's internal exec-error pipe cannot be overwritten.
                mark_gpu_worker_fds_cloexec_from(3);
                if libc::fcntl(child_sock_raw, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::fcntl(shm_src_fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if let Some(df) = child_disp_frame_fd {
                    if df < 3 || libc::fcntl(df, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                if let Some(dn) = child_disp_notify_raw {
                    if dn < 3 || libc::fcntl(dn, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                if let Some(kf) = child_kmst_key_fd {
                    if kf < 3 || libc::fcntl(kf, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }

        let child_res = self.worker_spawner.spawn(cmd);
        drop(child_sock_fd);
        drop(shm_dup_fd);
        drop(child_disp_notify_fd);
        drop(kmst_key_fd);
        let mut child = child_res.map_err(|e| format!("spawn '{}': {e}", worker_path.display()))?;

        let mut parent_sock = UnixStream::from(parent_sock_fd);
        match self.handshake_worker_stream_interruptible(&mut parent_sock, handshake_timeout) {
            Ok((dev_info, device_name)) => Ok(SpawnedWorker {
                sock: parent_sock,
                shm,
                child,
                dev_info,
                device_name,
                shader_cache,
                display_channel,
            }),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                drop(display_channel);
                drop(shader_cache);
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::path::Path;
    use std::process::Command;

    use super::{apply_gpu_worker_env_with, GPU_WORKER_ENV_ALLOWLIST};
    use crate::virtio::metal::VirtioMetal;

    #[test]
    fn worker_kms_display_args_forwards_for_supported_workers() {
        let vk_bin = Path::new("/usr/libexec/kido/kido-vk-worker");
        let metal_bin = Path::new("/usr/libexec/kido/kido-metal-worker");
        let null_bin = Path::new("/usr/libexec/kido/kido-null-gpu-worker");
        let custom_bin = Path::new("/usr/local/bin/custom-gpu-worker");

        let spec = "card0:HDMI-A-1:1920x1080@60";
        let expected = vec!["--kms-display".to_string(), spec.to_string()];

        assert_eq!(VirtioMetal::worker_kms_display_args(vk_bin, Some(spec)), expected);
        assert!(VirtioMetal::worker_kms_display_args(vk_bin, None).is_empty());
        assert!(VirtioMetal::worker_kms_display_args(vk_bin, Some("")).is_empty());
        assert!(VirtioMetal::worker_kms_display_args(metal_bin, Some(spec)).is_empty());
        assert!(VirtioMetal::worker_kms_display_args(null_bin, Some(spec)).is_empty());
        assert!(VirtioMetal::worker_kms_display_args(custom_bin, Some(spec)).is_empty());

        let coh = "/run/kido-seamless.sock";
        assert_eq!(
            VirtioMetal::worker_seamless_sock_args(vk_bin, Some(coh)),
            vec!["--seamless-sock".to_string(), coh.to_string()]
        );
        assert!(VirtioMetal::worker_seamless_sock_args(vk_bin, None).is_empty());
        assert!(VirtioMetal::worker_seamless_sock_args(vk_bin, Some("")).is_empty());
        assert!(VirtioMetal::worker_seamless_sock_args(metal_bin, Some(coh)).is_empty());
    }


    #[test]
    fn gpu_worker_env_allowlist_filters_safe_feature_vars_and_drops_unsafe_vars() {
        let allowed_vars: &[(&str, &str)] = &[
            ("KIDO_VK_IMMEDIATE", "1"),
            ("KIDO_VK_IMMEDIATE_BYTES", "128"),
            ("KIDO_VK_ASYNC_COMPILE", "0"),
            ("KIDO_VK_HEADER_SPEC", "1"),
            ("KIDO_VK_FORCE_SW_BC", "1"),
            ("KIDO_VK_NO_RAYTRACING", "1"),
            ("KIDO_VK_NO_LOCAL_READ", "1"),
            ("AIR2_GLSLANG_PATH", "/usr/bin/glslangValidator"),
            ("KIDO_DISPLAY_CAPTURE_EVERY", "60"),
        ];
        let denied_vars: &[(&str, &str)] = &[
            ("KIDO_KMST_HMAC_KEY", "00112233445566778899aabbccddeeff"),
            ("KIDO_KMTL_CAPTURE", "/tmp/capture.kmtl"),
            ("KIDO_GPU_SPEC", "vulkan"),
            ("KIDO_VK_ALLOW_UNSAFE_THP_UDMABUF", "1"),
            ("LD_PRELOAD", "/tmp/evil.so"),
            ("DYLD_INSERT_LIBRARIES", "/tmp/evil.dylib"),
            ("AWS_SECRET_ACCESS_KEY", "secret"),
            ("KIDO_NODE_TOKEN", "token"),
            ("MESA_DISK_CACHE_SINGLE_FILE", "1"),
        ];

        let mut host_env: HashMap<&str, OsString> = HashMap::new();
        for (k, v) in allowed_vars.iter().chain(denied_vars.iter()) {
            host_env.insert(*k, OsString::from(v));
        }

        let mut cmd = Command::new("/bin/true");
        apply_gpu_worker_env_with(&mut cmd, |key| host_env.get(key).cloned());

        let forwarded: HashMap<String, String> = cmd
            .get_envs()
            .filter_map(|(k, v)| {
                v.map(|val| {
                    (
                        k.to_string_lossy().into_owned(),
                        val.to_string_lossy().into_owned(),
                    )
                })
            })
            .collect();

        for &(k, v) in allowed_vars {
            assert!(
                GPU_WORKER_ENV_ALLOWLIST.contains(&k),
                "expected '{k}' in GPU_WORKER_ENV_ALLOWLIST"
            );
            assert_eq!(
                forwarded.get(k).map(String::as_str),
                Some(v),
                "expected allowlisted var '{k}' to be forwarded"
            );
        }
        for &(k, _) in denied_vars {
            assert!(
                !GPU_WORKER_ENV_ALLOWLIST.contains(&k),
                "denied var '{k}' must not be in GPU_WORKER_ENV_ALLOWLIST"
            );
            assert!(
                !forwarded.contains_key(k),
                "denied var '{k}' must not be forwarded to worker command"
            );
        }
    }
}
