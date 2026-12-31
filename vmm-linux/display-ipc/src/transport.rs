//! Hardened `AF_UNIX` `SOCK_SEQPACKET` + `SCM_RIGHTS` transport, `SO_PEERCRED` peer checks,
//! non-blocking / bounded sends, sealed `memfd` validation, and `CLOCK_MONOTONIC` timestamps.

use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::proto::{DisplayIpcHeader, KDSP_HEADER_LEN, KDSP_MAX_PAYLOAD};

const MAX_SCM_FDS: usize = 2;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Decoded incoming KDSP packet: `(header, payload_bytes, attached_fds)`.
pub type KdspPacket = (DisplayIpcHeader, Vec<u8>, Vec<OwnedFd>);

/// Required Linux memfd seals (`F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`).
#[cfg(target_os = "linux")]
pub const REQUIRED_MEMFD_SEALS: libc::c_int =
    libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
#[cfg(not(target_os = "linux"))]
pub const REQUIRED_MEMFD_SEALS: i32 = 0x0001 | 0x0002 | 0x0004;

/// Validates that an `F_GET_SEALS` bitmask includes shrink, grow, and seal locks.
pub fn validate_memfd_seals_mask(seals: i32) -> Result<(), String> {
    if (seals & REQUIRED_MEMFD_SEALS) != REQUIRED_MEMFD_SEALS {
        return Err(format!(
            "memfd missing required seals (got {seals:#x}, need {REQUIRED_MEMFD_SEALS:#x})"
        ));
    }
    Ok(())
}

/// Validates seals on a live file descriptor via `F_GET_SEALS` (Linux).
pub fn verify_fd_memfd_seals(fd: RawFd) -> Result<(), String> {
    if fd < 0 {
        return Err("invalid negative fd".to_string());
    }
    #[cfg(target_os = "linux")]
    {
        let seals = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
        if seals < 0 {
            return Err(format!(
                "fcntl(F_GET_SEALS) failed on fd {fd}: {}",
                io::Error::last_os_error()
            ));
        }
        validate_memfd_seals_mask(seals)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(())
    }
}

/// Validates that an incoming SHM slot FD is properly size-sealed (on Linux) and at least
/// `expected_size` bytes so mapping it cannot trigger `SIGBUS`.
pub fn verify_memfd_seals_and_size(fd: RawFd, expected_size: u64) -> Result<(), String> {
    if fd < 0 || expected_size == 0 {
        return Err("invalid SHM fd or zero size".to_string());
    }
    verify_fd_memfd_seals(fd)?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(format!("fstat(shm_fd) failed: {}", io::Error::last_os_error()));
    }
    let actual_size = u64::try_from(st.st_size).unwrap_or(0);
    if actual_size < expected_size {
        return Err(format!(
            "SHM fd size {actual_size} smaller than declared {expected_size}"
        ));
    }
    Ok(())
}

/// Returns a monotonic nanosecond timestamp from `CLOCK_MONOTONIC` (never wall-clock time).
pub fn monotonic_time_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
        return 0;
    }
    let sec = u64::try_from(ts.tv_sec).unwrap_or(0);
    let nsec = u64::try_from(ts.tv_nsec).unwrap_or(0);
    sec.saturating_mul(1_000_000_000).saturating_add(nsec)
}

/// Verifies that the connected Unix-socket peer runs under the same effective UID as us
/// (`SO_PEERCRED` on Linux, `getpeereid` on macOS).
pub fn verify_peer_same_uid(sock_fd: RawFd) -> Result<(), String> {
    let my_euid = unsafe { libc::geteuid() };
    #[cfg(target_os = "linux")]
    {
        let mut cred = libc::ucred {
            pid: 0,
            uid: u32::MAX,
            gid: u32::MAX,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                sock_fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc != 0 || len as usize != std::mem::size_of::<libc::ucred>() {
            return Err(format!(
                "getsockopt(SO_PEERCRED) failed: {}",
                io::Error::last_os_error()
            ));
        }
        if cred.uid != my_euid {
            return Err(format!(
                "display IPC peer uid {} does not match local euid {my_euid}",
                cred.uid
            ));
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let mut peer_euid: libc::uid_t = u32::MAX;
        let mut peer_egid: libc::gid_t = u32::MAX;
        let rc = unsafe { libc::getpeereid(sock_fd, &mut peer_euid, &mut peer_egid) };
        if rc != 0 {
            return Err(format!(
                "getpeereid failed: {}",
                io::Error::last_os_error()
            ));
        }
        if peer_euid != my_euid {
            return Err(format!(
                "display IPC peer euid {peer_euid} does not match local euid {my_euid}"
            ));
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (sock_fd, my_euid);
        Ok(())
    }
}

/// Owner-locked, `(st_dev, st_ino)`-verified display IPC Unix socket listener.
/// Holds an exclusive `flock(2)` sidecar lockfile for the lifetime of the listener so
/// concurrent startups never connect-probe or disturb a waiting server, and unlinks the
/// socket on drop only if the filesystem inode still matches the bound listener.
pub struct BoundIpcSocket {
    listener: OwnedFd,
    _lock_fd: OwnedFd,
    sock_path: PathBuf,
    lock_path: PathBuf,
    dev: libc::dev_t,
    ino: libc::ino_t,
    lock_dev: libc::dev_t,
    lock_ino: libc::ino_t,
}

impl BoundIpcSocket {
    pub fn listener_fd(&self) -> RawFd {
        self.listener.as_raw_fd()
    }

    pub fn path(&self) -> &Path {
        &self.sock_path
    }
}

impl AsRawFd for BoundIpcSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.listener.as_raw_fd()
    }
}

impl Drop for BoundIpcSocket {
    fn drop(&mut self) {
        let _ = safe_unlink_owned_socket_inode(&self.sock_path, Some((self.dev, self.ino)));
        let _ = safe_unlink_owned_regular_inode(&self.lock_path, (self.lock_dev, self.lock_ino));
    }
}

const LOCKFILE_MAGIC: &[u8] = b"KDSP_LOCK_V1\n";

fn lock_path_for_socket(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

fn acquire_socket_lockfile(lock_path: &Path) -> Result<(OwnedFd, libc::dev_t, libc::ino_t), String> {
    let cpath = CString::new(lock_path.as_os_str().as_bytes())
        .map_err(|_| format!("invalid lock path '{}'", lock_path.display()))?;
    let my_euid = unsafe { libc::geteuid() };

    for _attempt in 0..8 {
        let prev_umask = unsafe { libc::umask(0o177) };
        let raw = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_CREAT | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        let open_err = io::Error::last_os_error();
        unsafe { libc::umask(prev_umask) };
        if raw < 0 {
            return Err(format!("open lockfile '{}': {open_err}", lock_path.display()));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
            return Err(format!(
                "fstat lockfile '{}': {}",
                lock_path.display(),
                io::Error::last_os_error()
            ));
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(format!(
                "refusing non-regular lockfile '{}'",
                lock_path.display()
            ));
        }
        if st.st_uid != my_euid {
            return Err(format!(
                "refusing lockfile '{}' owned by uid {} (expected {my_euid})",
                lock_path.display(),
                st.st_uid
            ));
        }
        if unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return Err(format!(
                    "display IPC socket lock '{}' is held by an active listener",
                    lock_path.display()
                ));
            }
            return Err(format!("flock('{}'): {err}", lock_path.display()));
        }

        // Re-verify fstat and confirm the path still resolves to the exact locked inode
        // (protects against an exiting holder unlinking the inode before flock succeeded).
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
            return Err(format!(
                "fstat lockfile '{}' after flock: {}",
                lock_path.display(),
                io::Error::last_os_error()
            ));
        }
        let mut lst: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::lstat(cpath.as_ptr(), &mut lst) } != 0
            || lst.st_dev != st.st_dev
            || lst.st_ino != st.st_ino
        {
            drop(fd);
            continue;
        }

        // Verify ownership marker so we never clobber or unlink an unrelated pre-existing .lock.
        if st.st_size > 0 {
            let mut buf = [0u8; 32];
            let n = unsafe {
                libc::pread(
                    fd.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    0,
                )
            };
            if n < 0
                || st.st_size as usize != LOCKFILE_MAGIC.len()
                || n as usize != LOCKFILE_MAGIC.len()
                || &buf[..LOCKFILE_MAGIC.len()] != LOCKFILE_MAGIC
            {
                return Err(format!(
                    "refusing pre-existing non-KDSP lockfile '{}'",
                    lock_path.display()
                ));
            }
        } else {
            let written = unsafe {
                libc::pwrite(
                    fd.as_raw_fd(),
                    LOCKFILE_MAGIC.as_ptr().cast::<libc::c_void>(),
                    LOCKFILE_MAGIC.len(),
                    0,
                )
            };
            if written as usize != LOCKFILE_MAGIC.len() {
                let err = io::Error::last_os_error();
                let _ = safe_unlink_owned_regular_inode(lock_path, (st.st_dev, st.st_ino));
                return Err(format!(
                    "write lockfile marker '{}': {err}",
                    lock_path.display()
                ));
            }
        }

        return Ok((fd, st.st_dev, st.st_ino));
    }

    Err(format!(
        "lockfile '{}' raced with concurrent unlink across retries",
        lock_path.display()
    ))
}

fn safe_unlink_owned_regular_inode(
    path: &Path,
    expected: (libc::dev_t, libc::ino_t),
) -> Result<(), String> {
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("invalid path '{}'", path.display()))?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::lstat(cpath.as_ptr(), &mut st) } != 0 {
        return Ok(());
    }
    let my_euid = unsafe { libc::geteuid() };
    if (st.st_mode & libc::S_IFMT) == libc::S_IFREG
        && st.st_uid == my_euid
        && st.st_dev == expected.0
        && st.st_ino == expected.1
    {
        unsafe {
            let _ = libc::unlink(cpath.as_ptr());
        }
    }
    Ok(())
}

/// Checks via `lstat(2)` whether `path` is an owner-matched Unix socket (optionally verifying
/// exact `(st_dev, st_ino)` identity) and refuses to unlink regular files, symlinks,
/// foreign-owned sockets, or sockets whose inode changed.
pub fn safe_unlink_owned_socket_inode(
    path: &Path,
    expected_dev_ino: Option<(libc::dev_t, libc::ino_t)>,
) -> Result<(), String> {
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("invalid socket path '{}'", path.display()))?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::lstat(cpath.as_ptr(), &mut st) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(format!("lstat('{}'): {err}", path.display()));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
        return Err(format!(
            "refusing to overwrite non-socket path '{}'",
            path.display()
        ));
    }
    let my_euid = unsafe { libc::geteuid() };
    if st.st_uid != my_euid {
        return Err(format!(
            "refusing to unlink socket '{}' owned by uid {} (expected {my_euid})",
            path.display(),
            st.st_uid
        ));
    }
    if let Some((exp_dev, exp_ino)) = expected_dev_ino {
        if st.st_dev != exp_dev || st.st_ino != exp_ino {
            return Err(format!(
                "refusing to unlink socket '{}': inode changed",
                path.display()
            ));
        }
    }
    if unsafe { libc::unlink(cpath.as_ptr()) } != 0 {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::NotFound {
            return Err(format!("unlink('{}'): {err}", path.display()));
        }
    }
    Ok(())
}

/// Unlinks an owner-matched stale Unix socket, refusing non-sockets, foreign sockets, and
/// live listeners (failing closed on `EPROTOTYPE` or any inconclusive connect error).
pub fn safe_unlink_owned_socket(path: &Path, check_live_listener: bool) -> Result<(), String> {
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("invalid socket path '{}'", path.display()))?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::lstat(cpath.as_ptr(), &mut st) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(format!("lstat('{}'): {err}", path.display()));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
        return Err(format!(
            "refusing to overwrite non-socket path '{}'",
            path.display()
        ));
    }
    let my_euid = unsafe { libc::geteuid() };
    if st.st_uid != my_euid {
        return Err(format!(
            "refusing to unlink socket '{}' owned by uid {} (expected {my_euid})",
            path.display(),
            st.st_uid
        ));
    }
    if check_live_listener && !is_confirmed_stale_unix_socket(path) {
        return Err(format!(
            "display IPC socket '{}' already has an active or non-stale listener",
            path.display()
        ));
    }
    safe_unlink_owned_socket_inode(path, Some((st.st_dev, st.st_ino)))
}

/// Returns `true` ONLY when a non-blocking probe receives `ECONNREFUSED` or `ENOENT`.
/// Fails closed (`false`) on `0`, `EINPROGRESS`, `EAGAIN`, `EPROTOTYPE` (live socket of
/// another type such as `SOCK_STREAM`), or any inconclusive error so live unrelated services
/// are never unlinked.
fn is_confirmed_stale_unix_socket(path: &Path) -> bool {
    let Ok(addr) = build_sockaddr_un(path) else {
        return false;
    };
    #[cfg(target_os = "linux")]
    let ty = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    #[cfg(not(target_os = "linux"))]
    let ty = libc::SOCK_STREAM;
    let fd = unsafe { libc::socket(libc::AF_UNIX, ty, 0) };
    if fd < 0 {
        return false;
    }
    #[cfg(not(target_os = "linux"))]
    unsafe {
        let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        let fl = libc::fcntl(fd, libc::F_GETFL);
        if fl >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
        }
    }
    let rc = unsafe {
        libc::connect(
            fd,
            (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    let stale = if rc == 0 {
        false
    } else {
        matches!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ECONNREFUSED | libc::ENOENT)
        )
    };
    unsafe { libc::close(fd) };
    stale
}

fn build_sockaddr_un(path: &Path) -> Result<libc::sockaddr_un, String> {
    let path_str = path
        .to_str()
        .ok_or_else(|| "display IPC socket path is not valid UTF-8".to_string())?;
    let bytes = path_str.as_bytes();
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    if bytes.is_empty() || bytes.len() >= addr.sun_path.len() || bytes.contains(&0) {
        return Err(format!("invalid display IPC socket path '{}'", path.display()));
    }
    for (i, &b) in bytes.iter().enumerate() {
        addr.sun_path[i] = b as libc::c_char;
    }
    Ok(addr)
}

/// Creates a private `AF_UNIX` `SOCK_SEQPACKET` (Linux) or `SOCK_STREAM` (macOS tests)
/// socketpair with `FD_CLOEXEC` enforced on both ends.
pub fn create_ipc_socketpair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut sv = [-1i32; 2];
    #[cfg(target_os = "linux")]
    let sock_type = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let sock_type = libc::SOCK_STREAM;

    if unsafe { libc::socketpair(libc::AF_UNIX, sock_type, 0, sv.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(not(target_os = "linux"))]
    unsafe {
        for fd in sv {
            let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            let one: libc::c_int = 1;
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) })
}

/// Connects to an external display IPC listener socket with a bounded non-blocking
/// connect deadline (`SOCK_NONBLOCK` + `poll(POLLOUT)` + `SO_ERROR`) and enforces
/// same-UID peer credentials.
pub fn connect_ipc_socket_timeout(path: &Path, timeout: Duration) -> Result<OwnedFd, String> {
    let addr = build_sockaddr_un(path)?;

    #[cfg(target_os = "linux")]
    let sock_type = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    #[cfg(not(target_os = "linux"))]
    let sock_type = libc::SOCK_STREAM;

    let fd = unsafe { libc::socket(libc::AF_UNIX, sock_type, 0) };
    if fd < 0 {
        return Err(format!(
            "socket(AF_UNIX) failed: {}",
            io::Error::last_os_error()
        ));
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    #[cfg(not(target_os = "linux"))]
    unsafe {
        let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        let fl = libc::fcntl(fd, libc::F_GETFL);
        if fl >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
        }
        let one: libc::c_int = 1;
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_NOSIGPIPE,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    let deadline = Instant::now() + timeout;
    loop {
        let rc = unsafe {
            libc::connect(
                fd,
                (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            break;
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        // Linux AF_UNIX non-blocking connect() returns EAGAIN when the listen backlog is full;
        // retry connect() with bounded backoff rather than polling POLLOUT.
        if err.kind() == io::ErrorKind::WouldBlock {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(format!(
                    "connect display IPC '{}' timed out after {}ms",
                    path.display(),
                    timeout.as_millis()
                ));
            }
            std::thread::sleep(rem.min(Duration::from_millis(5)));
            continue;
        }
        if !matches!(err.raw_os_error(), Some(libc::EINPROGRESS)) {
            return Err(format!("connect display IPC '{}': {err}", path.display()));
        }
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(format!(
                    "connect display IPC '{}' timed out after {}ms",
                    path.display(),
                    timeout.as_millis()
                ));
            }
            let timeout_ms = rem.as_millis().clamp(1, 50) as libc::c_int;
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            let prc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
            if prc < 0 {
                let perr = io::Error::last_os_error();
                if perr.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(format!("poll connect '{}': {perr}", path.display()));
            }
            if prc > 0 {
                let mut so_err: libc::c_int = 0;
                let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                if unsafe {
                    libc::getsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_ERROR,
                        (&mut so_err as *mut libc::c_int).cast::<libc::c_void>(),
                        &mut len,
                    )
                } != 0
                {
                    return Err(format!(
                        "getsockopt(SO_ERROR) on '{}': {}",
                        path.display(),
                        io::Error::last_os_error()
                    ));
                }
                if so_err != 0 {
                    return Err(format!(
                        "connect display IPC '{}': {}",
                        path.display(),
                        io::Error::from_raw_os_error(so_err)
                    ));
                }
                break;
            }
        }
        break;
    }

    // Restore blocking mode on the connected FD so recv_kdsp_packet blocks cleanly while
    // non-blocking sends continue to pass MSG_DONTWAIT per call.
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        if fl >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, fl & !libc::O_NONBLOCK);
        }
    }
    verify_peer_same_uid(owned.as_raw_fd())?;
    Ok(owned)
}

/// Connects to an external display IPC listener socket using the default 2s connect deadline.
pub fn connect_ipc_socket(path: &Path) -> Result<OwnedFd, String> {
    connect_ipc_socket_timeout(path, DEFAULT_CONNECT_TIMEOUT)
}

/// Binds an owner-locked `0600` `AF_UNIX` `SOCK_SEQPACKET` listener using a sidecar `flock`
/// lockfile so concurrent startups never disturb a waiting server or unlink live services.
pub fn bind_and_listen_ipc_socket(path: &Path) -> Result<BoundIpcSocket, String> {
    let addr = build_sockaddr_un(path)?;
    let lock_path = lock_path_for_socket(path);
    let (lock_fd, lock_dev, lock_ino) = acquire_socket_lockfile(&lock_path)?;

    if let Err(e) = safe_unlink_owned_socket(path, true) {
        let _ = safe_unlink_owned_regular_inode(&lock_path, (lock_dev, lock_ino));
        return Err(e);
    }

    #[cfg(target_os = "linux")]
    let sock_type = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    #[cfg(not(target_os = "linux"))]
    let sock_type = libc::SOCK_STREAM;

    let fd = unsafe { libc::socket(libc::AF_UNIX, sock_type, 0) };
    if fd < 0 {
        let err = io::Error::last_os_error();
        let _ = safe_unlink_owned_regular_inode(&lock_path, (lock_dev, lock_ino));
        return Err(format!("socket(AF_UNIX): {err}"));
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    #[cfg(not(target_os = "linux"))]
    unsafe {
        let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        let fl = libc::fcntl(fd, libc::F_GETFL);
        if fl >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
        }
    }

    let prev_umask = unsafe { libc::umask(0o177) };
    let bind_rc = unsafe {
        libc::bind(
            fd,
            (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    let bind_err = io::Error::last_os_error();
    unsafe { libc::umask(prev_umask) };
    if bind_rc != 0 {
        let _ = safe_unlink_owned_regular_inode(&lock_path, (lock_dev, lock_ino));
        return Err(format!("bind('{}'): {bind_err}", path.display()));
    }

    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("invalid socket path '{}'", path.display()))?;
    if unsafe { libc::chmod(cpath.as_ptr(), 0o600) } != 0 {
        let err = io::Error::last_os_error();
        let _ = safe_unlink_owned_socket(path, false);
        let _ = safe_unlink_owned_regular_inode(&lock_path, (lock_dev, lock_ino));
        return Err(format!("chmod 0600 '{}': {err}", path.display()));
    }

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::lstat(cpath.as_ptr(), &mut st) } != 0 {
        let err = io::Error::last_os_error();
        let _ = safe_unlink_owned_socket(path, false);
        let _ = safe_unlink_owned_regular_inode(&lock_path, (lock_dev, lock_ino));
        return Err(format!("lstat('{}'): {err}", path.display()));
    }

    if unsafe { libc::listen(fd, 4) } != 0 {
        let err = io::Error::last_os_error();
        let _ = safe_unlink_owned_socket_inode(path, Some((st.st_dev, st.st_ino)));
        let _ = safe_unlink_owned_regular_inode(&lock_path, (lock_dev, lock_ino));
        return Err(format!("listen('{}'): {err}", path.display()));
    }

    Ok(BoundIpcSocket {
        listener: owned,
        _lock_fd: lock_fd,
        sock_path: path.to_path_buf(),
        lock_path,
        dev: st.st_dev,
        ino: st.st_ino,
        lock_dev,
        lock_ino,
    })
}

/// Accepts one same-UID IPC client while polling for `stop_flag` (for clean `SIGTERM` exit).
pub fn accept_ipc_client_interruptible(
    listen_fd: RawFd,
    stop_flag: &AtomicBool,
) -> Result<Option<OwnedFd>, String> {
    while !stop_flag.load(Ordering::Acquire) {
        let mut pfd = libc::pollfd {
            fd: listen_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("poll listener socket: {err}"));
        }
        if rc == 0 {
            continue;
        }
        #[cfg(target_os = "linux")]
        let cfd = unsafe {
            libc::accept4(
                listen_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        };
        #[cfg(not(target_os = "linux"))]
        let cfd = unsafe { libc::accept(listen_fd, std::ptr::null_mut(), std::ptr::null_mut()) };
        if cfd < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted || err.kind() == io::ErrorKind::WouldBlock {
                continue;
            }
            return Err(format!("accept IPC client: {err}"));
        }
        let owned = unsafe { OwnedFd::from_raw_fd(cfd) };
        #[cfg(not(target_os = "linux"))]
        unsafe {
            let _ = libc::fcntl(cfd, libc::F_SETFD, libc::FD_CLOEXEC);
            let one: libc::c_int = 1;
            let _ = libc::setsockopt(
                cfd,
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        match verify_peer_same_uid(owned.as_raw_fd()) {
            Ok(()) => return Ok(Some(owned)),
            Err(e) => {
                // Reject unauthorized peer and keep listening.
                eprintln!("kido-display-ipc: rejecting unauthorized peer: {e}");
                drop(owned);
            }
        }
    }
    Ok(None)
}

/// Attempts a single non-blocking (`MSG_DONTWAIT`) KDSP packet send.
/// Returns `Ok(true)` if transmitted, `Ok(false)` on `EAGAIN`/`EWOULDBLOCK`, or `Err` on fatal I/O error.
pub fn send_kdsp_packet_nonblock(
    sock_fd: RawFd,
    hdr: &DisplayIpcHeader,
    payload: &[u8],
    fds: &[RawFd],
) -> io::Result<bool> {
    send_kdsp_packet_inner(sock_fd, hdr, payload, fds, true)
}

/// Sends a KDSP packet with a strict wall-clock `deadline` using `poll(POLLOUT)` + `MSG_DONTWAIT`
/// so a wedged peer can never deadlock the caller.
pub fn send_kdsp_packet_bounded(
    sock_fd: RawFd,
    hdr: &DisplayIpcHeader,
    payload: &[u8],
    fds: &[RawFd],
    deadline: Instant,
) -> io::Result<()> {
    loop {
        if send_kdsp_packet_nonblock(sock_fd, hdr, payload, fds)? {
            return Ok(());
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "KDSP send timed out waiting for peer socket writability",
            ));
        }
        let timeout_ms = rem.as_millis().clamp(1, 50) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd: sock_fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "KDSP peer closed while waiting for POLLOUT",
            ));
        }
    }
}

/// Sends a single framed KDSP packet (used in tests and simple synchronous call sites).
pub fn send_kdsp_packet(
    sock_fd: RawFd,
    hdr: &DisplayIpcHeader,
    payload: &[u8],
    fds: &[RawFd],
) -> io::Result<()> {
    let _ = send_kdsp_packet_inner(sock_fd, hdr, payload, fds, false)?;
    Ok(())
}

fn send_kdsp_packet_inner(
    sock_fd: RawFd,
    hdr: &DisplayIpcHeader,
    payload: &[u8],
    fds: &[RawFd],
    nonblock: bool,
) -> io::Result<bool> {
    if payload.len() > KDSP_MAX_PAYLOAD || hdr.payload_len as usize != payload.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "KDSP payload length mismatch or exceeds max",
        ));
    }
    if fds.len() > MAX_SCM_FDS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "too many SCM_RIGHTS FDs in KDSP packet",
        ));
    }
    let hdr_bytes = hdr.encode();
    let mut iov = [
        libc::iovec {
            iov_base: hdr_bytes.as_ptr() as *mut libc::c_void,
            iov_len: hdr_bytes.len(),
        },
        libc::iovec {
            iov_base: payload.as_ptr() as *mut libc::c_void,
            iov_len: payload.len(),
        },
    ];
    let iov_len = if payload.is_empty() { 1 } else { 2 };

    #[repr(C)]
    union CmsgBuf {
        buf: [u8; 64],
        _align: libc::cmsghdr,
    }
    let mut cmsg_buf = CmsgBuf { buf: [0u8; 64] };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = iov.as_mut_ptr();
    msg.msg_iovlen = iov_len as _;

    if !fds.is_empty() {
        let fd_bytes = std::mem::size_of_val(fds);
        let space = unsafe { libc::CMSG_SPACE(fd_bytes as u32) } as usize;
        if space > 64 {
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
    let mut send_flags = libc::MSG_NOSIGNAL;
    #[cfg(not(target_os = "linux"))]
    let mut send_flags = 0;
    if nonblock {
        send_flags |= libc::MSG_DONTWAIT;
    }

    // XNU ignores per-call MSG_DONTWAIT on AF_UNIX sockets unless O_NONBLOCK is set on the FD.
    #[cfg(not(target_os = "linux"))]
    struct NonblockGuard {
        fd: RawFd,
        prev_flags: libc::c_int,
    }
    #[cfg(not(target_os = "linux"))]
    impl Drop for NonblockGuard {
        fn drop(&mut self) {
            if self.prev_flags >= 0 && (self.prev_flags & libc::O_NONBLOCK) == 0 {
                unsafe {
                    let _ = libc::fcntl(self.fd, libc::F_SETFL, self.prev_flags);
                }
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _nb_guard = if nonblock {
        let prev_flags = unsafe { libc::fcntl(sock_fd, libc::F_GETFL) };
        if prev_flags >= 0 && (prev_flags & libc::O_NONBLOCK) == 0 {
            unsafe {
                let _ = libc::fcntl(sock_fd, libc::F_SETFL, prev_flags | libc::O_NONBLOCK);
            }
        }
        Some(NonblockGuard {
            fd: sock_fd,
            prev_flags,
        })
    } else {
        None
    };

    loop {
        let rc = unsafe { libc::sendmsg(sock_fd, &msg, send_flags) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if nonblock && err.kind() == io::ErrorKind::WouldBlock {
                return Ok(false);
            }
            return Err(err);
        }
        let expected = hdr_bytes.len() + payload.len();
        if (rc as usize) != expected {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                format!("short KDSP sendmsg ({rc} != {expected})"),
            ));
        }
        return Ok(true);
    }
}

/// Receives a single framed KDSP packet plus any attached `SCM_RIGHTS` FDs (with `FD_CLOEXEC`).
/// Returns `Ok(None)` cleanly on peer EOF.
pub fn recv_kdsp_packet(sock_fd: RawFd) -> io::Result<Option<KdspPacket>> {
    #[cfg(target_os = "linux")]
    {
        let mut buf = vec![0u8; KDSP_HEADER_LEN + KDSP_MAX_PAYLOAD];
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
            iov_len: buf.len(),
        };
        #[repr(C)]
        union CmsgBuf {
            buf: [u8; 64],
            _align: libc::cmsghdr,
        }
        let mut cmsg_buf = CmsgBuf { buf: [0u8; 64] };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = unsafe { cmsg_buf.buf.as_mut_ptr().cast::<libc::c_void>() };
        msg.msg_controllen = 64 as _;

        let n = loop {
            let r = unsafe { libc::recvmsg(sock_fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
            if r < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            break r as usize;
        };
        // Adopt SCM_RIGHTS FDs before inspecting error flags so nothing leaks on truncation.
        let fds = extract_scm_rights_fds(&msg);
        if n == 0 {
            return Ok(None);
        }
        if (msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC)) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated KDSP seqpacket or control data",
            ));
        }
        let hdr = DisplayIpcHeader::decode(&buf[..n])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let total = KDSP_HEADER_LEN + hdr.payload_len as usize;
        if n != total {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("KDSP packet size mismatch ({n} != {total})"),
            ));
        }
        Ok(Some((hdr, buf[KDSP_HEADER_LEN..total].to_vec(), fds)))
    }

    #[cfg(not(target_os = "linux"))]
    {
        let mut hdr_buf = [0u8; KDSP_HEADER_LEN];
        let mut fds = Vec::new();
        let mut got = 0usize;
        while got < KDSP_HEADER_LEN {
            let (n, chunk_fds) = recv_stream_chunk(sock_fd, &mut hdr_buf[got..])?;
            fds.extend(chunk_fds);
            if n == 0 {
                if got == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated KDSP header",
                ));
            }
            got += n;
        }
        let hdr = DisplayIpcHeader::decode(&hdr_buf)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let mut payload = vec![0u8; hdr.payload_len as usize];
        let mut pgot = 0usize;
        while pgot < payload.len() {
            let (n, chunk_fds) = recv_stream_chunk(sock_fd, &mut payload[pgot..])?;
            fds.extend(chunk_fds);
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated KDSP payload",
                ));
            }
            pgot += n;
        }
        Ok(Some((hdr, payload, fds)))
    }
}

#[cfg(not(target_os = "linux"))]
fn recv_stream_chunk(sock_fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: buf.len(),
    };
    #[repr(C)]
    union CmsgBuf {
        buf: [u8; 64],
        _align: libc::cmsghdr,
    }
    let mut cmsg_buf = CmsgBuf { buf: [0u8; 64] };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = unsafe { cmsg_buf.buf.as_mut_ptr().cast::<libc::c_void>() };
    msg.msg_controllen = 64 as _;
    loop {
        let r = unsafe { libc::recvmsg(sock_fd, &mut msg, 0) };
        if r < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        let fds = extract_scm_rights_fds(&msg);
        if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated KDSP control data",
            ));
        }
        return Ok((r as usize, fds));
    }
}

fn extract_scm_rights_fds(msg: &libc::msghdr) -> Vec<OwnedFd> {
    let mut out = Vec::new();
    unsafe {
        let mut cm = libc::CMSG_FIRSTHDR(msg);
        while !cm.is_null() {
            if (*cm).cmsg_level == libc::SOL_SOCKET && (*cm).cmsg_type == libc::SCM_RIGHTS {
                let hdr_len = libc::CMSG_LEN(0) as usize;
                let total_len = (*cm).cmsg_len as usize;
                if total_len >= hdr_len {
                    let count = (total_len - hdr_len) / std::mem::size_of::<RawFd>();
                    let data_ptr = libc::CMSG_DATA(cm);
                    for i in 0..count {
                        let mut raw_fd: RawFd = -1;
                        std::ptr::copy_nonoverlapping(
                            data_ptr.add(i * std::mem::size_of::<RawFd>()),
                            (&mut raw_fd as *mut RawFd).cast::<u8>(),
                            std::mem::size_of::<RawFd>(),
                        );
                        if raw_fd >= 0 {
                            let _ = libc::fcntl(raw_fd, libc::F_SETFD, libc::FD_CLOEXEC);
                            out.push(OwnedFd::from_raw_fd(raw_fd));
                        }
                    }
                }
            }
            cm = libc::CMSG_NXTHDR(msg, cm);
        }
    }
    out
}

/// Creates a size-sealed host `memfd` (`F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`) on Linux
/// or an unlinked POSIX SHM object on non-Linux test hosts.
#[cfg(target_os = "linux")]
pub fn create_sealed_staging_fd(size_bytes: usize) -> Result<OwnedFd, String> {
    let raw = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            c"kido-disp-shm".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        ) as RawFd
    };
    if raw < 0 {
        return Err(format!(
            "memfd_create(kido-disp-shm) failed: {}",
            io::Error::last_os_error()
        ));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    if unsafe { libc::ftruncate(fd.as_raw_fd(), size_bytes as libc::off_t) } != 0 {
        return Err(format!(
            "ftruncate(kido-disp-shm, {size_bytes}) failed: {}",
            io::Error::last_os_error()
        ));
    }
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, REQUIRED_MEMFD_SEALS) } != 0 {
        return Err(format!(
            "fcntl(F_ADD_SEALS) failed: {}",
            io::Error::last_os_error()
        ));
    }
    verify_fd_memfd_seals(fd.as_raw_fd())?;
    Ok(fd)
}

#[cfg(not(target_os = "linux"))]
pub fn create_sealed_staging_fd(size_bytes: usize) -> Result<OwnedFd, String> {
    use std::sync::atomic::AtomicU64;
    static SEQ: AtomicU64 = AtomicU64::new(1);

    let pid = unsafe { libc::getpid() };
    for _ in 0..64 {
        let s = SEQ.fetch_add(1, Ordering::Relaxed);
        let name = format!("/kdsp-{pid}-{s}");
        let cname = CString::new(name).map_err(|_| "invalid shm name".to_string())?;
        let raw = unsafe {
            libc::shm_open(
                cname.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
                0o600 as libc::c_uint,
            )
        };
        if raw >= 0 {
            unsafe {
                libc::shm_unlink(cname.as_ptr());
                let _ = libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
            }
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            if unsafe { libc::ftruncate(fd.as_raw_fd(), size_bytes as libc::off_t) } != 0 {
                return Err(format!(
                    "ftruncate staging shm ({size_bytes}) failed: {}",
                    io::Error::last_os_error()
                ));
            }
            return Ok(fd);
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
            return Err(format!(
                "shm_open display staging failed: {}",
                io::Error::last_os_error()
            ));
        }
    }
    Err("exhausted unique staging shm names".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{
        DamageRect, PresentPayload, DRM_FORMAT_ARGB8888, KDSP_MSG_PRESENT,
        KDSP_PRESENT_FLAG_ALPHA, KDSP_PRESENT_FLAG_DMABUF,
    };
    use std::time::Duration;

    #[test]
    fn kdsp_wire_seals_peercred_and_safe_socket_guards() {
        let hdr = DisplayIpcHeader::new(KDSP_MSG_PRESENT, PresentPayload::LEN as u32, 0x1234, 7);
        let dec = DisplayIpcHeader::decode(&hdr.encode()).expect("decode");
        assert_eq!(dec, hdr);

        let pres = PresentPayload {
            slot_id: 1,
            present_flags: KDSP_PRESENT_FLAG_DMABUF | KDSP_PRESENT_FLAG_ALPHA,
            frame_seq: 42,
            width: 1920,
            height: 1080,
            stride: 7680,
            drm_fourcc: DRM_FORMAT_ARGB8888,
            damage: DamageRect {
                x: 64,
                y: 32,
                w: 320,
                h: 240,
            },
            scale_120: 240,
        };
        assert_eq!(PresentPayload::decode(&pres.encode()).unwrap(), pres);

        assert!(validate_memfd_seals_mask(REQUIRED_MEMFD_SEALS).is_ok());
        assert!(validate_memfd_seals_mask(0).is_err());
        assert!(monotonic_time_ns() > 0);

        let (a, b) = create_ipc_socketpair().unwrap();
        verify_peer_same_uid(a.as_raw_fd()).unwrap();
        verify_peer_same_uid(b.as_raw_fd()).unwrap();

        // Refuses to overwrite a regular file!
        let dir = std::env::temp_dir().join(format!("kdsp-guard-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let regular = dir.join("not-a-sock");
        std::fs::write(&regular, b"keep").unwrap();
        assert!(bind_and_listen_ipc_socket(&regular).is_err());
        assert_eq!(std::fs::read(&regular).unwrap(), b"keep");

        // Owner-only 0600 flock-locked socket bind refuses concurrent startup WITHOUT
        // waking up the waiting listener, writes LOCKFILE_MAGIC, and cleans up via inode Drop.
        let sock_path = dir.join("disp.sock");
        let lock_path = lock_path_for_socket(&sock_path);
        let listener = bind_and_listen_ipc_socket(&sock_path).unwrap();
        assert_eq!(std::fs::read(&lock_path).unwrap(), LOCKFILE_MAGIC);
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let cpath = CString::new(sock_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::lstat(cpath.as_ptr(), &mut st) }, 0);
        assert_eq!(st.st_mode & 0o777, 0o600);
        assert!(bind_and_listen_ipc_socket(&sock_path).is_err());

        // Verify the waiting listener had ZERO spurious client connections from the retry!
        let mut pfd = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        assert_eq!(unsafe { libc::poll(&mut pfd, 1, 10) }, 0);

        // Verify connect_ipc_socket_timeout connects cleanly and passes SO_PEERCRED.
        let client_conn = connect_ipc_socket_timeout(&sock_path, Duration::from_secs(1)).unwrap();
        let stop_false = AtomicBool::new(false);
        let server_conn =
            accept_ipc_client_interruptible(listener.as_raw_fd(), &stop_false)
                .unwrap()
                .expect("accepted client");
        drop(client_conn);
        drop(server_conn);

        let stop = AtomicBool::new(true);
        assert!(accept_ipc_client_interruptible(listener.as_raw_fd(), &stop)
            .unwrap()
            .is_none());

        drop(listener);
        assert!(!sock_path.exists());
        assert!(!lock_path.exists());

        // Refuses pre-existing non-KDSP .lock files without modifying or unlinking them!
        let foreign_sock = dir.join("foreign.sock");
        let foreign_lock = lock_path_for_socket(&foreign_sock);
        std::fs::write(&foreign_lock, b"unrelated-service-lock\n").unwrap();
        assert!(bind_and_listen_ipc_socket(&foreign_sock).is_err());
        assert_eq!(
            std::fs::read(&foreign_lock).unwrap(),
            b"unrelated-service-lock\n"
        );

        // Verify unrelated live SOCK_STREAM socket (no lockfile) is NEVER unlinked!
        let stream_path = dir.join("other-service.sock");
        let stream_addr = build_sockaddr_un(&stream_path).unwrap();
        let sfd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
        assert!(sfd >= 0);
        assert_eq!(
            unsafe {
                libc::bind(
                    sfd,
                    (&stream_addr as *const libc::sockaddr_un).cast(),
                    std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
                )
            },
            0
        );
        assert_eq!(unsafe { libc::listen(sfd, 2) }, 0);
        assert!(bind_and_listen_ipc_socket(&stream_path).is_err());
        assert!(stream_path.exists());
        unsafe { libc::close(sfd) };
        let _ = std::fs::remove_dir_all(&dir);

        // Non-blocking send succeeds immediately on healthy socketpair.
        let ok = send_kdsp_packet_nonblock(a.as_raw_fd(), &hdr, &pres.encode(), &[]).unwrap();
        assert!(ok);
        let (rh, rp, _) = recv_kdsp_packet(b.as_raw_fd()).unwrap().unwrap();
        assert_eq!(rh, hdr);
        assert_eq!(PresentPayload::decode(&rp).unwrap(), pres);

        let dl = Instant::now() + Duration::from_secs(1);
        send_kdsp_packet_bounded(a.as_raw_fd(), &hdr, &pres.encode(), &[], dl).unwrap();
    }
}
