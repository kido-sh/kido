//! Private `AF_UNIX` transport with `SCM_RIGHTS` FD passing (`SOCK_SEQPACKET` +
//! `MSG_CMSG_CLOEXEC` on Linux, framed `SOCK_STREAM` on non-Linux hosts), mutual same-UID
//! credential verification, lockfile-guarded socket binding, and inode-verified unlink.

use std::ffi::CString;
use std::io;
use std::mem::size_of;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
#[cfg(not(target_os = "linux"))]
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::protocol::IPC_PACKET_SIZE;

pub const MAX_IPC_FDS: usize = 4;
pub const MAX_IPC_PACKET_BYTES: usize = IPC_PACKET_SIZE;

fn build_sockaddr_un(path: &Path) -> Result<(libc::sockaddr_un, libc::socklen_t), String> {
    let bytes = path.as_os_str().as_bytes();
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let max_len = addr.sun_path.len().saturating_sub(1);
    if bytes.is_empty() || bytes.len() > max_len {
        return Err(format!(
            "Unix socket path '{}' length must be 1..={max_len} bytes",
            path.display()
        ));
    }
    if bytes.contains(&0) {
        return Err("Unix socket path must not contain NUL bytes".to_string());
    }
    for (dst, &src) in addr.sun_path.iter_mut().zip(bytes.iter()) {
        *dst = src as libc::c_char;
    }
    let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
    Ok((addr, len as libc::socklen_t))
}

#[cfg(not(target_os = "linux"))]
fn set_fd_cloexec(fd: RawFd) {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
}

fn duration_to_timeval(opt: Option<Duration>) -> libc::timeval {
    match opt {
        Some(d) => libc::timeval {
            tv_sec: d.as_secs() as _,
            tv_usec: d.subsec_micros() as _,
        },
        None => libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        },
    }
}

fn set_socket_timeouts_raw(fd: RawFd, rcv: Option<Duration>, snd: Option<Duration>) {
    let rtv = duration_to_timeval(rcv);
    let stv = duration_to_timeval(snd);
    unsafe {
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&rtv as *const libc::timeval).cast::<libc::c_void>(),
            size_of::<libc::timeval>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            (&stv as *const libc::timeval).cast::<libc::c_void>(),
            size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
}

fn set_socket_rcv_timeout_raw(fd: RawFd, rcv: Option<Duration>) {
    let tv = duration_to_timeval(rcv);
    unsafe {
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast::<libc::c_void>(),
            size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
}

#[cfg(target_os = "linux")]
const SOCKET_TYPE: libc::c_int = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC;

#[cfg(not(target_os = "linux"))]
const SOCKET_TYPE: libc::c_int = libc::SOCK_STREAM;

fn path_to_cstring(path: &Path) -> Result<CString, String> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("path '{}' contains NUL byte", path.display()))
}

fn lstat_path(path: &Path) -> io::Result<libc::stat> {
    let c = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in path"))?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::lstat(c.as_ptr(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st)
}

/// Returns a dedicated private per-UID `0700` runtime subdirectory for default sockets.
///
/// Uses `$XDG_RUNTIME_DIR/kido-audio` when `$XDG_RUNTIME_DIR` is a verified owner-only
/// `0700` directory, falling back to `<temp_dir>/kido-audio-uid-<uid>`. Never places
/// sockets directly in bare `$XDG_RUNTIME_DIR` or `/tmp` so Landlock rules can scope
/// strictly to the dedicated `kido-audio/ipc` subdirectory.
pub fn default_runtime_dir() -> Result<PathBuf, String> {
    let my_uid = unsafe { libc::geteuid() };
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        if !xdg.is_empty() {
            let root = PathBuf::from(xdg);
            if verify_private_dir(&root, my_uid).is_ok() {
                let sub = root.join("kido-audio");
                return create_and_verify_private_dir(&sub, my_uid);
            }
        }
    }

    let base = std::env::temp_dir().join(format!("kido-audio-uid-{my_uid}"));
    create_and_verify_private_dir(&base, my_uid)
}

/// Returns the default data-plane IPC socket path inside a dedicated `0700` `ipc/`
/// subdirectory (`<runtime_dir>/ipc/kido-audio.sock`), isolated from the control plane.
pub fn default_ipc_socket_path() -> Result<PathBuf, String> {
    let my_uid = unsafe { libc::geteuid() };
    let ipc_dir = create_and_verify_private_dir(&default_runtime_dir()?.join("ipc"), my_uid)?;
    Ok(ipc_dir.join("kido-audio.sock"))
}

/// Returns the default operator control-plane socket path inside a dedicated `0700` `ctl/`
/// sibling subdirectory (`<runtime_dir>/ctl/kido-audio.ctl`), outside VMM Landlock access.
pub fn default_ctl_socket_path() -> Result<PathBuf, String> {
    let my_uid = unsafe { libc::geteuid() };
    let ctl_dir = create_and_verify_private_dir(&default_runtime_dir()?.join("ctl"), my_uid)?;
    Ok(ctl_dir.join("kido-audio.ctl"))
}

/// Creates (if absent) and verifies a dedicated owner-only `0700` directory suitable for
/// pinning with Landlock `LANDLOCK_ACCESS_FS_RESOLVE_UNIX` before a worker has started.
///
/// Refuses relative paths, parent traversal (`..`), symlinks, non-directories, foreign
/// ownership, and group/world permissions.
pub fn ensure_private_socket_dir(dir: &Path) -> Result<PathBuf, String> {
    if !dir.is_absolute()
        || dir
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "socket directory '{}' must be a canonical absolute path",
            dir.display()
        ));
    }
    let my_uid = unsafe { libc::geteuid() };
    if let Some(parent) = dir.parent() {
        if !parent.as_os_str().is_empty() && parent != Path::new("/") && !parent.exists() {
            create_and_verify_private_dir(parent, my_uid)?;
        }
    }
    create_and_verify_private_dir(dir, my_uid)
}

fn create_and_verify_private_dir(path: &Path, expected_uid: libc::uid_t) -> Result<PathBuf, String> {
    let c = path_to_cstring(path)?;
    let rc = unsafe { libc::mkdir(c.as_ptr(), 0o700) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::AlreadyExists {
            return Err(format!(
                "create private runtime dir '{}': {err}",
                path.display()
            ));
        }
    }
    verify_private_dir(path, expected_uid)?;
    Ok(path.to_path_buf())
}

fn verify_private_dir(path: &Path, expected_uid: libc::uid_t) -> Result<(), String> {
    let st = lstat_path(path).map_err(|e| format!("lstat '{}': {e}", path.display()))?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(format!(
            "runtime dir '{}' is not a real directory",
            path.display()
        ));
    }
    if st.st_uid != expected_uid {
        return Err(format!(
            "runtime dir '{}' owned by uid {} (expected {expected_uid})",
            path.display(),
            st.st_uid
        ));
    }
    if (st.st_mode & 0o077) != 0 {
        return Err(format!(
            "runtime dir '{}' has overly permissive mode {:o} (must be 0700)",
            path.display(),
            st.st_mode & 0o777
        ));
    }
    Ok(())
}

/// Exclusive `flock` guard preventing two workers from racing or colliding on the same socket.
pub struct SocketLockGuard {
    _fd: OwnedFd,
    lock_path: PathBuf,
    dev: libc::dev_t,
    ino: libc::ino_t,
}

impl Drop for SocketLockGuard {
    fn drop(&mut self) {
        if let Ok(st) = lstat_path(&self.lock_path) {
            if st.st_dev == self.dev && st.st_ino == self.ino {
                let _ = std::fs::remove_file(&self.lock_path);
            }
        }
    }
}

/// Recorded `(st_dev, st_ino)` of a bound Unix socket for safe inode-verified unlink on drop.
#[derive(Debug, Clone, Copy)]
pub struct BoundSocketIdentity {
    pub dev: libc::dev_t,
    pub ino: libc::ino_t,
}

/// Acquires an exclusive lockfile for `sock_path`, refuses to clobber non-socket files or
/// live listening sockets, and removes only genuinely stale (`ECONNREFUSED`) Unix sockets.
pub fn prepare_secure_socket_path(sock_path: &Path) -> Result<SocketLockGuard, String> {
    if let Some(parent) = sock_path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            use std::os::unix::fs::DirBuilderExt;
            let mut b = std::fs::DirBuilder::new();
            b.recursive(true).mode(0o700);
            b.create(parent)
                .map_err(|e| format!("create socket parent dir '{}': {e}", parent.display()))?;
        }
    }

    let mut lock_os = sock_path.as_os_str().to_os_string();
    lock_os.push(".lock");
    let lock_path = PathBuf::from(lock_os);
    let c_lock = path_to_cstring(&lock_path)?;
    let raw_lock = unsafe {
        libc::open(
            c_lock.as_ptr(),
            libc::O_CREAT | libc::O_RDWR | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            0o600,
        )
    };
    if raw_lock < 0 {
        return Err(format!(
            "open socket lockfile '{}': {}",
            lock_path.display(),
            io::Error::last_os_error()
        ));
    }
    let lock_fd = unsafe { OwnedFd::from_raw_fd(raw_lock) };
    if unsafe { libc::flock(lock_fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(format!(
            "socket '{}' is already locked by an active worker",
            sock_path.display()
        ));
    }
    let mut lock_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(lock_fd.as_raw_fd(), &mut lock_st) } != 0 {
        return Err(format!(
            "fstat socket lockfile '{}': {}",
            lock_path.display(),
            io::Error::last_os_error()
        ));
    }

    // Inspect existing target path via lstat (never follow symlinks).
    match lstat_path(sock_path) {
        Ok(st) => {
            if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
                return Err(format!(
                    "refusing to remove non-socket path '{}'",
                    sock_path.display()
                ));
            }
            if !socket_is_conclusively_stale(sock_path) {
                return Err(format!(
                    "refusing to replace live or non-stale Unix socket '{}'",
                    sock_path.display()
                ));
            }
            std::fs::remove_file(sock_path).map_err(|e| {
                format!(
                    "remove stale socket '{}': {e}",
                    sock_path.display()
                )
            })?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!("lstat '{}': {e}", sock_path.display()));
        }
    }

    Ok(SocketLockGuard {
        _fd: lock_fd,
        lock_path,
        dev: lock_st.st_dev,
        ino: lock_st.st_ino,
    })
}

/// Returns `true` ONLY when probing confirms every relevant Unix socket type fails with
/// `ECONNREFUSED` (conclusively stale socket). Refuses to unlink on live connections,
/// `EPROTOTYPE` (live `SOCK_DGRAM` socket), `EACCES`, `EPERM`, or any ambiguous error.
fn socket_is_conclusively_stale(path: &Path) -> bool {
    let Ok((addr, addr_len)) = build_sockaddr_un(path) else {
        return false;
    };
    #[cfg(target_os = "linux")]
    let probe_types = [
        libc::SOCK_SEQPACKET | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
        libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
        libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
    ];
    #[cfg(not(target_os = "linux"))]
    let probe_types = [libc::SOCK_STREAM, libc::SOCK_DGRAM];

    let mut saw_conn_refused = false;
    for ty in probe_types {
        let fd = unsafe { libc::socket(libc::AF_UNIX, ty, 0) };
        if fd < 0 {
            return false;
        }
        #[cfg(not(target_os = "linux"))]
        unsafe {
            set_fd_cloexec(fd);
            let fl = libc::fcntl(fd, libc::F_GETFL);
            if fl >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
            }
        }
        let rc = unsafe {
            libc::connect(
                fd,
                (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                addr_len,
            )
        };
        let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        unsafe { libc::close(fd) };
        if rc == 0 {
            return false;
        }
        if err == libc::ECONNREFUSED {
            saw_conn_refused = true;
            continue;
        }
        // EPROTOTYPE on one probe type is expected when the stale socket was created with
        // another type, whereas a live socket of the matching type will return rc == 0 or
        // EINPROGRESS/EAGAIN/EISCONN! Any permission or unexpected error refuses unlink.
        if err == libc::EPROTOTYPE {
            continue;
        }
        return false;
    }
    saw_conn_refused
}

/// Records the bound socket `(st_dev, st_ino)` and enforces strict `0600` mode.
pub fn record_socket_inode(path: &Path) -> Result<BoundSocketIdentity, String> {
    let st = lstat_path(path).map_err(|e| format!("lstat bound socket '{}': {e}", path.display()))?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
        return Err(format!("bound path '{}' is not a socket", path.display()));
    }
    if (st.st_mode & 0o077) != 0 {
        let c = path_to_cstring(path)?;
        if unsafe { libc::chmod(c.as_ptr(), 0o600) } != 0 {
            return Err(format!(
                "chmod 0600 on socket '{}': {}",
                path.display(),
                io::Error::last_os_error()
            ));
        }
    }
    Ok(BoundSocketIdentity {
        dev: st.st_dev,
        ino: st.st_ino,
    })
}

/// Unlinks `path` only if `lstat` still matches the originally bound `(st_dev, st_ino)`.
pub fn unlink_if_same_inode(path: &Path, id: BoundSocketIdentity) {
    if let Ok(st) = lstat_path(path) {
        if st.st_dev == id.dev && st.st_ino == id.ino {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Verifies that the peer on a connected `AF_UNIX` socket runs under the same effective UID.
pub fn verify_same_uid(fd: RawFd) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(format!(
                "SO_PEERCRED failed: {}",
                io::Error::last_os_error()
            ));
        }
        let my_uid = unsafe { libc::geteuid() };
        if cred.uid != my_uid {
            return Err(format!(
                "rejected audio IPC peer uid {} (expected {my_uid})",
                cred.uid
            ));
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut euid: libc::uid_t = 0;
        let mut egid: libc::gid_t = 0;
        let rc = unsafe { libc::getpeereid(fd, &mut euid, &mut egid) };
        if rc != 0 {
            return Err(format!("getpeereid failed: {}", io::Error::last_os_error()));
        }
        let my_uid = unsafe { libc::geteuid() };
        if euid != my_uid {
            return Err(format!(
                "rejected audio IPC peer uid {euid} (expected {my_uid})"
            ));
        }
        Ok(())
    }
}

/// Listening `AF_UNIX` socket (`SOCK_SEQPACKET` on Linux) for `kido-audio-worker`.
pub struct AudioIpcListener {
    fd: OwnedFd,
    path: PathBuf,
    inode: BoundSocketIdentity,
    _lock: SocketLockGuard,
}

impl AudioIpcListener {
    pub fn bind(path: &Path) -> Result<Self, String> {
        let lock = prepare_secure_socket_path(path)?;

        let raw = unsafe { libc::socket(libc::AF_UNIX, SOCKET_TYPE, 0) };
        if raw < 0 {
            return Err(format!(
                "socket(AF_UNIX) failed: {}",
                io::Error::last_os_error()
            ));
        }
        #[cfg(not(target_os = "linux"))]
        set_fd_cloexec(raw);
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        // On Linux, pre-bind fchmod(0o600) sets socket mode atomically at bind time.
        #[cfg(target_os = "linux")]
        {
            let _ = unsafe { libc::fchmod(fd.as_raw_fd(), 0o600) };
        }

        let (addr, addr_len) = build_sockaddr_un(path)?;
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                addr_len,
            )
        };
        if rc != 0 {
            return Err(format!(
                "bind({}) failed: {}",
                path.display(),
                io::Error::last_os_error()
            ));
        }

        let inode = match record_socket_inode(path) {
            Ok(id) => id,
            Err(e) => {
                let _ = std::fs::remove_file(path);
                return Err(e);
            }
        };

        if unsafe { libc::listen(fd.as_raw_fd(), 64) } != 0 {
            unlink_if_same_inode(path, inode);
            return Err(format!(
                "listen({}) failed: {}",
                path.display(),
                io::Error::last_os_error()
            ));
        }

        Ok(Self {
            fd,
            path: path.to_path_buf(),
            inode,
            _lock: lock,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> Result<(), String> {
        let raw = self.fd.as_raw_fd();
        let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
        if flags < 0 {
            return Err(format!("F_GETFL failed: {}", io::Error::last_os_error()));
        }
        let next = if nonblocking {
            flags | libc::O_NONBLOCK
        } else {
            flags & !libc::O_NONBLOCK
        };
        if unsafe { libc::fcntl(raw, libc::F_SETFL, next) } != 0 {
            return Err(format!("F_SETFL failed: {}", io::Error::last_os_error()));
        }
        Ok(())
    }

    /// Accepts a pending client connection and enforces same-UID peer credentials.
    pub fn accept(&self) -> io::Result<AudioIpcConn> {
        loop {
            #[cfg(target_os = "linux")]
            let raw = unsafe {
                libc::accept4(
                    self.fd.as_raw_fd(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    libc::SOCK_CLOEXEC,
                )
            };
            #[cfg(not(target_os = "linux"))]
            let raw = unsafe {
                libc::accept(
                    self.fd.as_raw_fd(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if raw < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            #[cfg(not(target_os = "linux"))]
            set_fd_cloexec(raw);
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            if let Err(e) = verify_same_uid(fd.as_raw_fd()) {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, e));
            }
            return Ok(AudioIpcConn::from_fd(fd));
        }
    }
}

impl Drop for AudioIpcListener {
    fn drop(&mut self) {
        unlink_if_same_inode(&self.path, self.inode);
    }
}

#[cfg(not(target_os = "linux"))]
struct PartialRecvState {
    buf: [u8; IPC_PACKET_SIZE],
    filled: usize,
    fds: Vec<OwnedFd>,
}

/// Connected `AF_UNIX` endpoint supporting atomic packet + `SCM_RIGHTS` FD exchange.
pub struct AudioIpcConn {
    fd: OwnedFd,
    #[cfg(not(target_os = "linux"))]
    partial: Mutex<PartialRecvState>,
}

impl AudioIpcConn {
    fn from_fd(fd: OwnedFd) -> Self {
        Self {
            fd,
            #[cfg(not(target_os = "linux"))]
            partial: Mutex::new(PartialRecvState {
                buf: [0u8; IPC_PACKET_SIZE],
                filled: 0,
                fds: Vec::new(),
            }),
        }
    }

    pub fn connect(path: &Path, timeout: Option<Duration>) -> Result<Self, String> {
        let raw = unsafe { libc::socket(libc::AF_UNIX, SOCKET_TYPE, 0) };
        if raw < 0 {
            return Err(format!(
                "socket(AF_UNIX) failed: {}",
                io::Error::last_os_error()
            ));
        }
        #[cfg(not(target_os = "linux"))]
        set_fd_cloexec(raw);
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        set_socket_timeouts_raw(fd.as_raw_fd(), timeout, timeout);

        #[cfg(not(target_os = "linux"))]
        unsafe {
            let one: libc::c_int = 1;
            let _ = libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&one as *const libc::c_int).cast::<libc::c_void>(),
                size_of::<libc::c_int>() as libc::socklen_t,
            );
        }

        let (addr, addr_len) = build_sockaddr_un(path)?;
        let rc = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                addr_len,
            )
        };
        if rc != 0 {
            return Err(format!(
                "connect({}) failed: {}",
                path.display(),
                io::Error::last_os_error()
            ));
        }
        // Mutual credential check: verify the listening worker runs under our own UID.
        verify_same_uid(fd.as_raw_fd())?;
        Ok(Self::from_fd(fd))
    }

    pub fn set_timeouts(&self, rcv: Option<Duration>, snd: Option<Duration>) {
        set_socket_timeouts_raw(self.fd.as_raw_fd(), rcv, snd);
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Non-blocking check for peer disconnect / hangup.
    pub fn is_disconnected(&self) -> bool {
        let mut pfd = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
        if rc < 0 {
            return true;
        }
        if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
            return true;
        }
        if (pfd.revents & libc::POLLIN) != 0 {
            let mut b = [0u8; 1];
            let n = unsafe {
                libc::recv(
                    self.fd.as_raw_fd(),
                    b.as_mut_ptr().cast::<libc::c_void>(),
                    1,
                    libc::MSG_PEEK | libc::MSG_DONTWAIT,
                )
            };
            if n == 0 {
                return true;
            }
        }
        false
    }

    /// Sends a fixed-size control packet with `0..=MAX_IPC_FDS` file descriptors via `SCM_RIGHTS`.
    pub fn send_packet(&self, data: &[u8], fds: &[RawFd]) -> io::Result<()> {
        if data.len() != IPC_PACKET_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("audio IPC packet must be {IPC_PACKET_SIZE} bytes"),
            ));
        }
        if fds.len() > MAX_IPC_FDS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("too many SCM_RIGHTS FDs ({} > {MAX_IPC_FDS})", fds.len()),
            ));
        }

        let mut iov = libc::iovec {
            iov_base: data.as_ptr() as *mut libc::c_void,
            iov_len: data.len(),
        };

        #[repr(C)]
        union CmsgBuf {
            buf: [u8; 128],
            _align: libc::cmsghdr,
        }
        let mut cmsg_buf = CmsgBuf { buf: [0u8; 128] };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;

        if !fds.is_empty() {
            let fd_bytes = std::mem::size_of_val(fds);
            let space = unsafe { libc::CMSG_SPACE(fd_bytes as u32) } as usize;
            if space > 128 {
                return Err(io::Error::other("SCM_RIGHTS cmsg buffer overflow"));
            }
            msg.msg_control = unsafe { cmsg_buf.buf.as_mut_ptr().cast::<libc::c_void>() };
            msg.msg_controllen = space as _;
            unsafe {
                let cm = libc::CMSG_FIRSTHDR(&msg);
                (*cm).cmsg_level = libc::SOL_SOCKET;
                (*cm).cmsg_type = libc::SCM_RIGHTS;
                (*cm).cmsg_len = libc::CMSG_LEN(fd_bytes as u32) as _;
                std::ptr::copy_nonoverlapping(
                    fds.as_ptr().cast::<u8>(),
                    libc::CMSG_DATA(cm),
                    fd_bytes,
                );
            }
        }

        #[cfg(target_os = "linux")]
        let send_flags = libc::MSG_NOSIGNAL;
        #[cfg(not(target_os = "linux"))]
        let send_flags = 0;

        loop {
            let n = unsafe { libc::sendmsg(self.fd.as_raw_fd(), &msg, send_flags) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if (n as usize) != data.len() {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short write on audio IPC packet",
                ));
            }
            return Ok(());
        }
    }

    /// Receives a fixed-size control packet and any attached `SCM_RIGHTS` file descriptors.
    ///
    /// Guarantees every received FD is `FD_CLOEXEC` and closed cleanly on any error path.
    /// On non-Linux `SOCK_STREAM`, preserves partial reads across `WouldBlock`/`TimedOut`
    /// so framing never desynchronizes.
    pub fn recv_packet(&self, dst: &mut [u8; IPC_PACKET_SIZE]) -> io::Result<Vec<OwnedFd>> {
        #[cfg(target_os = "linux")]
        {
            self.recv_seqpacket_linux(dst, None)
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.recv_stream_framed(dst, None)
        }
    }

    /// Receives a fixed-size control packet while enforcing an absolute wall-clock `deadline`
    /// across `EINTR` retries and partial stream reads.
    pub fn recv_packet_with_deadline(
        &self,
        dst: &mut [u8; IPC_PACKET_SIZE],
        deadline: Instant,
    ) -> io::Result<Vec<OwnedFd>> {
        #[cfg(target_os = "linux")]
        {
            self.recv_seqpacket_linux(dst, Some(deadline))
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.recv_stream_framed(dst, Some(deadline))
        }
    }

    #[cfg(target_os = "linux")]
    fn recv_seqpacket_linux(
        &self,
        dst: &mut [u8; IPC_PACKET_SIZE],
        deadline: Option<Instant>,
    ) -> io::Result<Vec<OwnedFd>> {
        let mut iov = libc::iovec {
            iov_base: dst.as_mut_ptr().cast::<libc::c_void>(),
            iov_len: IPC_PACKET_SIZE,
        };
        #[repr(C)]
        union CmsgBuf {
            buf: [u8; 256],
            _align: libc::cmsghdr,
        }
        let mut cmsg_buf = CmsgBuf { buf: [0u8; 256] };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = unsafe { cmsg_buf.buf.as_mut_ptr().cast::<libc::c_void>() };
        msg.msg_controllen = 256 as _;

        loop {
            if let Some(dl) = deadline {
                let Some(rem) = dl.checked_duration_since(Instant::now()) else {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "audio IPC receive deadline exceeded",
                    ));
                };
                set_socket_rcv_timeout_raw(
                    self.fd.as_raw_fd(),
                    Some(rem.max(Duration::from_millis(1))),
                );
            }
            let n = unsafe { libc::recvmsg(self.fd.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            let received_fds = harvest_cmsg_fds(&msg);
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "audio IPC peer closed connection",
                ));
            }
            if (msg.msg_flags & libc::MSG_TRUNC) != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated audio IPC packet",
                ));
            }
            if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated SCM_RIGHTS ancillary data",
                ));
            }
            if (n as usize) != IPC_PACKET_SIZE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "unexpected audio IPC seqpacket size {n} (expected {IPC_PACKET_SIZE})"
                    ),
                ));
            }
            if received_fds.len() > MAX_IPC_FDS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "too many SCM_RIGHTS FDs received ({} > {MAX_IPC_FDS})",
                        received_fds.len()
                    ),
                ));
            }
            return Ok(received_fds);
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn recv_stream_framed(
        &self,
        dst: &mut [u8; IPC_PACKET_SIZE],
        deadline: Option<Instant>,
    ) -> io::Result<Vec<OwnedFd>> {
        let mut st = self.partial.lock().unwrap();
        while st.filled < IPC_PACKET_SIZE {
            if let Some(dl) = deadline {
                let Some(rem) = dl.checked_duration_since(Instant::now()) else {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "audio IPC receive deadline exceeded",
                    ));
                };
                set_socket_rcv_timeout_raw(
                    self.fd.as_raw_fd(),
                    Some(rem.max(Duration::from_millis(1))),
                );
            }
            let filled = st.filled;
            let mut iov = libc::iovec {
                iov_base: unsafe { st.buf.as_mut_ptr().add(filled).cast::<libc::c_void>() },
                iov_len: IPC_PACKET_SIZE - filled,
            };
            #[repr(C)]
            union CmsgBuf {
                buf: [u8; 256],
                _align: libc::cmsghdr,
            }
            let mut cmsg_buf = CmsgBuf { buf: [0u8; 256] };
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = unsafe { cmsg_buf.buf.as_mut_ptr().cast::<libc::c_void>() };
            msg.msg_controllen = 256 as _;

            let n = unsafe { libc::recvmsg(self.fd.as_raw_fd(), &mut msg, 0) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            let mut fds = harvest_cmsg_fds(&msg);
            st.fds.append(&mut fds);
            if st.fds.len() > MAX_IPC_FDS {
                st.filled = 0;
                st.fds.clear();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("too many SCM_RIGHTS FDs received (> {MAX_IPC_FDS})"),
                ));
            }
            if n == 0 {
                st.filled = 0;
                st.fds.clear();
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "audio IPC peer closed connection",
                ));
            }
            if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
                st.filled = 0;
                st.fds.clear();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated SCM_RIGHTS ancillary data",
                ));
            }
            st.filled += n as usize;
        }
        *dst = st.buf;
        st.filled = 0;
        let out_fds = std::mem::take(&mut st.fds);
        if out_fds.len() > MAX_IPC_FDS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "too many SCM_RIGHTS FDs received ({} > {MAX_IPC_FDS})",
                    out_fds.len()
                ),
            ));
        }
        Ok(out_fds)
    }
}

fn harvest_cmsg_fds(msg: &libc::msghdr) -> Vec<OwnedFd> {
    let mut received_fds = Vec::new();
    unsafe {
        let mut cm = libc::CMSG_FIRSTHDR(msg);
        while !cm.is_null() {
            if (*cm).cmsg_level == libc::SOL_SOCKET && (*cm).cmsg_type == libc::SCM_RIGHTS {
                let hdr_len = libc::CMSG_LEN(0) as usize;
                let cm_len = (*cm).cmsg_len as usize;
                if cm_len > hdr_len {
                    let payload_bytes = cm_len - hdr_len;
                    let count = payload_bytes / size_of::<RawFd>();
                    let data_ptr = libc::CMSG_DATA(cm);
                    for i in 0..count {
                        let mut raw_fd: RawFd = -1;
                        std::ptr::copy_nonoverlapping(
                            data_ptr.add(i * size_of::<RawFd>()),
                            (&mut raw_fd as *mut RawFd).cast::<u8>(),
                            size_of::<RawFd>(),
                        );
                        if raw_fd >= 0 {
                            #[cfg(not(target_os = "linux"))]
                            set_fd_cloexec(raw_fd);
                            received_fds.push(OwnedFd::from_raw_fd(raw_fd));
                        }
                    }
                }
            }
            cm = libc::CMSG_NXTHDR(msg, cm);
        }
    }
    received_fds
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{AudioIpcMsg, MicPolicy, SampleFormat, StreamDirection};
    use crate::ring::{
        create_sealed_capture_ring, ExpectedRingMeta, RingConfig, RingConsumer, WakeupFd,
    };

    #[test]
    fn unix_socket_scm_rights_transfers_sealed_ring_and_wakeup() {
        let dir = default_runtime_dir().unwrap();
        let sock_path = dir.join(format!("ipc-test-{}.sock", std::process::id()));
        let listener = AudioIpcListener::bind(&sock_path).unwrap();

        // Second bind on the same live socket MUST fail (lockfile + live-socket protection).
        assert!(AudioIpcListener::bind(&sock_path).is_err());

        let client_path = sock_path.clone();
        let client_handle = std::thread::spawn(move || {
            let conn = AudioIpcConn::connect(&client_path, Some(Duration::from_secs(2))).unwrap();
            let req = AudioIpcMsg::hello_req("vm-test-1", 1, &MicPolicy::Share).unwrap();
            conn.send_packet(&req.encode().unwrap(), &[]).unwrap();

            let mut resp_buf = [0u8; IPC_PACKET_SIZE];
            let fds = conn.recv_packet(&mut resp_buf).unwrap();
            let resp = AudioIpcMsg::decode(&resp_buf).unwrap();
            assert_eq!(resp.generation, 1);
            assert_eq!(fds.len(), 2);

            let mut ring = RingConsumer::from_received_fd(
                &fds[0],
                ExpectedRingMeta {
                    direction: StreamDirection::Capture,
                    sample_rate: 48_000,
                    channels: 2,
                    format: SampleFormat::S16Le,
                    generation: 1,
                    capacity: 8192,
                },
            )
            .unwrap();
            let mut it = fds.into_iter();
            let _ring_fd = it.next().unwrap();
            let _wake = WakeupFd::from_received_fd(it.next().unwrap()).unwrap();
            let mut data = [0u8; 8];
            assert_eq!(ring.read_bytes(&mut data, 4), 8);
            assert_eq!(&data, &[1, 2, 3, 4, 5, 6, 7, 8]);
        });

        let server_conn = listener.accept().unwrap();
        let mut req_buf = [0u8; IPC_PACKET_SIZE];
        let req_fds = server_conn.recv_packet(&mut req_buf).unwrap();
        assert!(req_fds.is_empty());
        let req = AudioIpcMsg::decode(&req_buf).unwrap();
        assert_eq!(req.vm_id, "vm-test-1");

        let (mut prod, ring_fd) = create_sealed_capture_ring(RingConfig {
            direction: StreamDirection::Capture,
            sample_rate: 48_000,
            channels: 2,
            format: SampleFormat::S16Le,
            period_bytes: 1920,
            capacity: 8192,
            generation: 1,
        })
        .unwrap();
        assert_eq!(prod.write_bytes(&[1, 2, 3, 4, 5, 6, 7, 8], 4), 8);
        let (_local_wakeup, peer_wakeup_fd) = WakeupFd::new_pair().unwrap();

        let resp = AudioIpcMsg {
            msg_type: crate::protocol::MSG_OPEN_STREAM_RESP,
            generation: 1,
            ring_bytes: 8192,
            ..AudioIpcMsg::default()
        };
        server_conn
            .send_packet(
                &resp.encode().unwrap(),
                &[ring_fd.as_raw_fd(), peer_wakeup_fd.as_raw_fd()],
            )
            .unwrap();

        client_handle.join().unwrap();
    }

    #[test]
    fn secure_socket_bind_refuses_to_unlink_regular_file_and_live_dgram_socket() {
        let dir = default_runtime_dir().unwrap();
        let reg_path = dir.join(format!("not-a-socket-{}.txt", std::process::id()));
        std::fs::write(&reg_path, b"precious").unwrap();
        assert!(AudioIpcListener::bind(&reg_path).is_err());
        assert_eq!(std::fs::read(&reg_path).unwrap(), b"precious");
        let _ = std::fs::remove_file(&reg_path);

        // A live AF_UNIX SOCK_DGRAM socket must NEVER be unlinked as "stale"!
        let dgram_path = dir.join(format!("live-dgram-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&dgram_path);
        let dgram = std::os::unix::net::UnixDatagram::bind(&dgram_path).unwrap();
        assert!(AudioIpcListener::bind(&dgram_path).is_err());
        assert!(dgram_path.exists());
        drop(dgram);
        let _ = std::fs::remove_file(&dgram_path);
    }

    #[test]
    fn default_ipc_and_ctl_sockets_use_separate_private_sibling_dirs() {
        use std::os::unix::fs::PermissionsExt;

        let ipc = default_ipc_socket_path().unwrap();
        let ctl = default_ctl_socket_path().unwrap();
        let ipc_dir = ipc.parent().unwrap();
        let ctl_dir = ctl.parent().unwrap();
        assert_ne!(ipc_dir, ctl_dir);
        assert_eq!(ipc_dir.file_name().and_then(|s| s.to_str()), Some("ipc"));
        assert_eq!(ctl_dir.file_name().and_then(|s| s.to_str()), Some("ctl"));
        assert_eq!(ipc_dir.parent(), ctl_dir.parent());
        assert_eq!(
            std::fs::symlink_metadata(ipc_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::symlink_metadata(ctl_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
}
