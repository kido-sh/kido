use std::io::{self, Read, Write};
use std::mem::{offset_of, size_of};
use std::net::{Shutdown, TcpStream};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "ios", test))]
use std::os::fd::FromRawFd;
use std::time::Duration;

#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", target_os = "ios")),
    allow(dead_code)
)]
pub const AF_VSOCK: libc::c_int = 40;
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", target_os = "ios")),
    allow(dead_code)
)]
pub const VMADDR_CID_HOST: u32 = 2;
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", target_os = "ios")),
    allow(dead_code)
)]
pub const VMADDR_CID_ANY: u32 = 0xFFFF_FFFF;
pub const DEFAULT_VSOCK_PORT: u32 = 1023;
pub const PRIVILEGED_PORT_LIMIT: u32 = 1024;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "ios"))]
const MAX_REJECTED_VSOCK_ACCEPTS_PER_POLL: usize = 64;

/// Returns true ONLY when a guest vsock port is in the privileged range (`1..1024`)
/// requiring `CAP_NET_BIND_SERVICE` inside the guest kernel.
#[must_use]
pub const fn is_privileged_vsock_port(port: u32) -> bool {
    port > 0 && port < PRIVILEGED_PORT_LIMIT
}

/// Returns true ONLY when the accepted `AF_VSOCK` peer is the hypervisor host (`VMADDR_CID_HOST = 2`),
/// rejecting guest-local (`VMADDR_CID_LOCAL = 1`) and sibling guest CIDs (`>= 3`).
#[must_use]
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", target_os = "ios")),
    allow(dead_code)
)]
pub const fn is_allowed_vsock_peer_cid(peer_cid: u32) -> bool {
    peer_cid == VMADDR_CID_HOST
}

/// Linux `struct sockaddr_vm` (`uapi/linux/vm_sockets.h`), 16 bytes in host byte order.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockAddrVmLinux {
    pub svm_family: u16,
    pub svm_reserved1: u16,
    pub svm_port: u32,
    pub svm_cid: u32,
    pub svm_flags: u8,
    pub svm_zero: [u8; 3],
}

/// Darwin `struct sockaddr_vm` (`<sys/vsock.h>`), 12 bytes in host byte order.
///
/// XNU declares this struct with `__attribute__((__packed__))`; every field sits at its
/// natural offset (`0, 1, 2, 4, 8`) with zero internal or trailing padding (`size_of == 12`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockAddrVmDarwin {
    pub svm_len: u8,
    pub svm_family: u8,
    pub svm_reserved1: u16,
    pub svm_port: u32,
    pub svm_cid: u32,
}

const _: () = {
    assert!(size_of::<SockAddrVmLinux>() == 16);
    assert!(size_of::<SockAddrVmLinux>() == size_of::<libc::sockaddr>());
    assert!(offset_of!(SockAddrVmLinux, svm_family) == 0);
    assert!(offset_of!(SockAddrVmLinux, svm_reserved1) == 2);
    assert!(offset_of!(SockAddrVmLinux, svm_port) == 4);
    assert!(offset_of!(SockAddrVmLinux, svm_cid) == 8);
    assert!(offset_of!(SockAddrVmLinux, svm_flags) == 12);
    assert!(offset_of!(SockAddrVmLinux, svm_zero) == 13);

    assert!(size_of::<SockAddrVmDarwin>() == 12);
    assert!(offset_of!(SockAddrVmDarwin, svm_len) == 0);
    assert!(offset_of!(SockAddrVmDarwin, svm_family) == 1);
    assert!(offset_of!(SockAddrVmDarwin, svm_reserved1) == 2);
    assert!(offset_of!(SockAddrVmDarwin, svm_port) == 4);
    assert!(offset_of!(SockAddrVmDarwin, svm_cid) == 8);
};

#[allow(dead_code)]
impl SockAddrVmLinux {
    #[must_use]
    pub const fn new(cid: u32, port: u32) -> Self {
        Self {
            svm_family: AF_VSOCK as u16,
            svm_reserved1: 0,
            svm_port: port,
            svm_cid: cid,
            svm_flags: 0,
            svm_zero: [0; 3],
        }
    }

    #[must_use]
    pub const fn any(port: u32) -> Self {
        Self::new(VMADDR_CID_ANY, port)
    }

    #[must_use]
    pub const fn family(self) -> u16 {
        self.svm_family
    }

    #[must_use]
    pub const fn has_valid_len(self) -> bool {
        true
    }
}

#[allow(dead_code)]
impl SockAddrVmDarwin {
    #[must_use]
    pub const fn new(cid: u32, port: u32) -> Self {
        Self {
            svm_len: size_of::<Self>() as u8,
            svm_family: AF_VSOCK as u8,
            svm_reserved1: 0,
            svm_port: port,
            svm_cid: cid,
        }
    }

    #[must_use]
    pub const fn any(port: u32) -> Self {
        Self::new(VMADDR_CID_ANY, port)
    }

    #[must_use]
    pub const fn family(self) -> u16 {
        self.svm_family as u16
    }

    #[must_use]
    pub const fn has_valid_len(self) -> bool {
        (self.svm_len as usize) >= size_of::<Self>()
    }
}

/// Platform-native `struct sockaddr_vm` matching the target kernel's socket ABI.
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub type SockAddrVm = SockAddrVmDarwin;

/// Platform-native `struct sockaddr_vm` matching the target kernel's socket ABI.
#[cfg(not(any(target_os = "macos", target_os = "ios")))]
pub type SockAddrVm = SockAddrVmLinux;

/// Returns true when the OS error indicates the host/guest kernel or VMM does not expose
/// `AF_VSOCK` / `virtio-vsock`, so the agent should skip vsock and continue with TCP.
#[must_use]
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", target_os = "ios")),
    allow(dead_code)
)]
pub fn is_vsock_unsupported_errno(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(
            libc::EAFNOSUPPORT
                | libc::EPFNOSUPPORT
                | libc::EPROTONOSUPPORT
                | libc::ENODEV
                | libc::ENOENT
                | libc::EOPNOTSUPP
        )
    )
}

fn duration_to_timeval(dur: Option<Duration>) -> libc::timeval {
    match dur {
        None => libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        },
        Some(d) => {
            let secs = d.as_secs().min(i64::MAX as u64);
            let mut usecs = d.subsec_micros();
            if secs == 0 && usecs == 0 {
                usecs = 1;
            }
            libc::timeval {
                tv_sec: secs as _,
                tv_usec: usecs as _,
            }
        }
    }
}

fn set_sock_timeout(fd: RawFd, opt: libc::c_int, dur: Option<Duration>) -> io::Result<()> {
    let tv = duration_to_timeval(dur);
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            opt,
            (&tv as *const libc::timeval).cast::<libc::c_void>(),
            size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub struct VsockStream {
    fd: OwnedFd,
    peer_cid: u32,
    peer_port: u32,
}

impl VsockStream {
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "ios", test))]
    pub(crate) fn from_owned_fd(fd: OwnedFd, peer_cid: u32, peer_port: u32) -> Self {
        Self {
            fd,
            peer_cid,
            peer_port,
        }
    }

    #[must_use]
    pub fn peer_label(&self) -> String {
        format!("vsock:cid={}:port={}", self.peer_cid, self.peer_port)
    }

    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        set_sock_timeout(self.fd.as_raw_fd(), libc::SO_RCVTIMEO, dur)
    }

    pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        set_sock_timeout(self.fd.as_raw_fd(), libc::SO_SNDTIMEO, dur)
    }

    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        let c_how = match how {
            Shutdown::Read => libc::SHUT_RD,
            Shutdown::Write => libc::SHUT_WR,
            Shutdown::Both => libc::SHUT_RDWR,
        };
        let rc = unsafe { libc::shutdown(self.fd.as_raw_fd(), c_how) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

impl AsRawFd for VsockStream {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl Read for &VsockStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = unsafe {
            libc::read(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }
}

impl Read for VsockStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self).read(buf)
    }
}

impl Write for &VsockStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = unsafe {
            libc::write(
                self.fd.as_raw_fd(),
                buf.as_ptr().cast::<libc::c_void>(),
                buf.len(),
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Write for VsockStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Debug)]
pub struct VsockListener {
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "macos", target_os = "ios")),
        allow(dead_code)
    )]
    fd: OwnedFd,
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "macos", target_os = "ios")),
        allow(dead_code)
    )]
    port: u32,
}

impl VsockListener {
    /// Binds a non-blocking `AF_VSOCK` listener on `(VMADDR_CID_ANY, port)`.
    /// Returns `Ok(None)` when `port == 0` or when the platform/kernel lacks vsock support
    /// (`EAFNOSUPPORT`, `EPFNOSUPPORT`, `EPROTONOSUPPORT`, `ENODEV`, `ENOENT`, `EOPNOTSUPP`).
    pub fn bind(port: u32) -> io::Result<Option<Self>> {
        if port == 0 {
            return Ok(None);
        }
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "ios"))]
        {
            #[cfg(target_os = "linux")]
            let raw_fd = unsafe {
                libc::socket(
                    AF_VSOCK,
                    libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                    0,
                )
            };
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            let raw_fd = unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM, 0) };
            if raw_fd < 0 {
                let err = io::Error::last_os_error();
                if is_vsock_unsupported_errno(&err) {
                    return Ok(None);
                }
                return Err(err);
            }
            let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            {
                if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                    return Err(io::Error::last_os_error());
                }
                let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
                if flags < 0
                    || unsafe {
                        libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK)
                    } < 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
            let one: libc::c_int = 1;
            unsafe {
                let _ = libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_REUSEADDR,
                    (&one as *const libc::c_int).cast::<libc::c_void>(),
                    size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
            let sa = SockAddrVm::any(port);
            let rc = unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    (&sa as *const SockAddrVm).cast::<libc::sockaddr>(),
                    size_of::<SockAddrVm>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if is_vsock_unsupported_errno(&err) {
                    return Ok(None);
                }
                return Err(err);
            }
            if unsafe { libc::listen(fd.as_raw_fd(), 128) } < 0 {
                let err = io::Error::last_os_error();
                if is_vsock_unsupported_errno(&err) {
                    return Ok(None);
                }
                return Err(err);
            }
            Ok(Some(Self { fd, port }))
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios")))]
        {
            Ok(None)
        }
    }

    #[must_use]
    pub fn port(&self) -> u32 {
        self.port
    }

    pub fn accept_cloexec(&self) -> io::Result<Option<VsockStream>> {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "ios"))]
        {
            for _ in 0..MAX_REJECTED_VSOCK_ACCEPTS_PER_POLL {
                let _fork_guard = crate::FORK_LOCK.read().unwrap_or_else(|e| e.into_inner());
                let mut peer = SockAddrVm::new(0, 0);
                let mut peer_len = size_of::<SockAddrVm>() as libc::socklen_t;
                let raw_fd = unsafe {
                    libc::accept(
                        self.fd.as_raw_fd(),
                        (&mut peer as *mut SockAddrVm).cast::<libc::sockaddr>(),
                        &mut peer_len,
                    )
                };
                if raw_fd < 0 {
                    let err = io::Error::last_os_error();
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) {
                        return Ok(None);
                    }
                    return Err(err);
                }
                let valid_host_peer = (peer_len as usize) >= size_of::<SockAddrVm>()
                    && peer.has_valid_len()
                    && peer.family() == AF_VSOCK as u16
                    && is_allowed_vsock_peer_cid(peer.svm_cid);
                if !valid_host_peer {
                    unsafe {
                        libc::close(raw_fd);
                    }
                    continue;
                }
                if unsafe { libc::fcntl(raw_fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                    let err = io::Error::last_os_error();
                    unsafe {
                        libc::close(raw_fd);
                    }
                    return Err(err);
                }
                let flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFL) };
                if flags < 0
                    || unsafe { libc::fcntl(raw_fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0
                {
                    let err = io::Error::last_os_error();
                    unsafe {
                        libc::close(raw_fd);
                    }
                    return Err(err);
                }
                let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
                return Ok(Some(VsockStream::from_owned_fd(
                    fd,
                    peer.svm_cid,
                    peer.svm_port,
                )));
            }
            Ok(None)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios")))]
        {
            let _ = &self.fd;
            Ok(None)
        }
    }
}

impl AsRawFd for VsockListener {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

pub enum AgentStream {
    Tcp(TcpStream),
    Vsock(VsockStream),
}

impl From<TcpStream> for AgentStream {
    fn from(s: TcpStream) -> Self {
        Self::Tcp(s)
    }
}

impl From<VsockStream> for AgentStream {
    fn from(s: VsockStream) -> Self {
        Self::Vsock(s)
    }
}

impl AgentStream {
    pub fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.set_nodelay(nodelay),
            Self::Vsock(_) => Ok(()),
        }
    }

    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.set_read_timeout(dur),
            Self::Vsock(s) => s.set_read_timeout(dur),
        }
    }

    pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.set_write_timeout(dur),
            Self::Vsock(s) => s.set_write_timeout(dur),
        }
    }

    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.shutdown(how),
            Self::Vsock(s) => s.shutdown(how),
        }
    }

    #[must_use]
    pub fn peer_label(&self) -> String {
        match self {
            Self::Tcp(s) => s
                .peer_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|_| "unknown".into()),
            Self::Vsock(s) => s.peer_label(),
        }
    }

    #[must_use]
    pub fn is_tcp(&self) -> bool {
        matches!(self, Self::Tcp(_))
    }
}

impl AsRawFd for AgentStream {
    fn as_raw_fd(&self) -> RawFd {
        match self {
            Self::Tcp(s) => s.as_raw_fd(),
            Self::Vsock(s) => s.as_raw_fd(),
        }
    }
}

impl Read for &AgentStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            AgentStream::Tcp(s) => (&*s).read(buf),
            AgentStream::Vsock(s) => (&*s).read(buf),
        }
    }
}

impl Read for AgentStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self).read(buf)
    }
}

impl Write for &AgentStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            AgentStream::Tcp(s) => (&*s).write(buf),
            AgentStream::Vsock(s) => (&*s).write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            AgentStream::Tcp(s) => (&*s).flush(),
            AgentStream::Vsock(s) => (&*s).flush(),
        }
    }
}

impl Write for AgentStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        (&*self).flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sockaddr_vm_abi_layout_and_constants() {
        assert_eq!(AF_VSOCK, 40);
        assert_eq!(VMADDR_CID_HOST, 2);
        assert_eq!(VMADDR_CID_ANY, 0xFFFF_FFFF);
        assert_eq!(DEFAULT_VSOCK_PORT, 1023);
        assert!(is_privileged_vsock_port(DEFAULT_VSOCK_PORT));
        assert!(!is_privileged_vsock_port(0));
        assert!(!is_privileged_vsock_port(1024));
        assert!(is_allowed_vsock_peer_cid(VMADDR_CID_HOST));
        for bad_cid in [0u32, 1, 3, 42, VMADDR_CID_ANY] {
            assert!(
                !is_allowed_vsock_peer_cid(bad_cid),
                "non-host vsock peer CID {bad_cid} must be rejected"
            );
        }

        // Verify Linux uapi/linux/vm_sockets.h 16-byte layout and byte offsets.
        assert_eq!(size_of::<SockAddrVmLinux>(), 16);
        let linux_sa = SockAddrVmLinux::any(DEFAULT_VSOCK_PORT);
        assert_eq!(linux_sa.svm_family, 40);
        assert_eq!(linux_sa.family(), 40);
        assert_eq!(linux_sa.svm_reserved1, 0);
        assert_eq!(linux_sa.svm_port, 1023);
        assert_eq!(linux_sa.svm_cid, 0xFFFF_FFFF);
        assert_eq!(linux_sa.svm_flags, 0);
        assert_eq!(linux_sa.svm_zero, [0; 3]);
        assert!(linux_sa.has_valid_len());
        let linux_bytes: [u8; 16] = unsafe { std::mem::transmute(linux_sa) };
        assert_eq!(&linux_bytes[0..2], &40u16.to_ne_bytes());
        assert_eq!(&linux_bytes[2..4], &0u16.to_ne_bytes());
        assert_eq!(&linux_bytes[4..8], &DEFAULT_VSOCK_PORT.to_ne_bytes());
        assert_eq!(&linux_bytes[8..12], &VMADDR_CID_ANY.to_ne_bytes());
        assert_eq!(&linux_bytes[12..16], &[0, 0, 0, 0]);

        // Verify Darwin <sys/vsock.h> 12-byte layout and byte offsets.
        assert_eq!(size_of::<SockAddrVmDarwin>(), 12);
        let darwin_sa = SockAddrVmDarwin::new(VMADDR_CID_HOST, DEFAULT_VSOCK_PORT);
        assert_eq!(darwin_sa.svm_len, 12);
        assert_eq!(darwin_sa.svm_family, 40);
        assert_eq!(darwin_sa.family(), 40);
        assert_eq!(darwin_sa.svm_reserved1, 0);
        assert_eq!(darwin_sa.svm_port, 1023);
        assert_eq!(darwin_sa.svm_cid, 2);
        assert!(darwin_sa.has_valid_len());
        let darwin_short = SockAddrVmDarwin {
            svm_len: 8,
            ..darwin_sa
        };
        assert!(!darwin_short.has_valid_len());
        let darwin_bytes: [u8; 12] = unsafe { std::mem::transmute(darwin_sa) };
        assert_eq!(darwin_bytes[0], 12);
        assert_eq!(darwin_bytes[1], 40);
        assert_eq!(&darwin_bytes[2..4], &0u16.to_ne_bytes());
        assert_eq!(&darwin_bytes[4..8], &DEFAULT_VSOCK_PORT.to_ne_bytes());
        assert_eq!(&darwin_bytes[8..12], &VMADDR_CID_HOST.to_ne_bytes());

        // Verify the platform alias matches the host target OS ABI.
        let native_sa = SockAddrVm::any(DEFAULT_VSOCK_PORT);
        assert_eq!(native_sa.family(), 40);
        assert_eq!(native_sa.svm_reserved1, 0);
        assert_eq!(native_sa.svm_port, DEFAULT_VSOCK_PORT);
        assert_eq!(native_sa.svm_cid, VMADDR_CID_ANY);
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            assert_eq!(size_of::<SockAddrVm>(), 12);
            assert_eq!(native_sa.svm_len, 12);
            assert_eq!(native_sa.svm_family, 40u8);
        }
        #[cfg(not(any(target_os = "macos", target_os = "ios")))]
        {
            assert_eq!(size_of::<SockAddrVm>(), 16);
            assert_eq!(native_sa.svm_family, 40u16);
            assert_eq!(native_sa.svm_flags, 0);
            assert_eq!(native_sa.svm_zero, [0; 3]);
        }
    }

    #[test]
    fn vsock_unsupported_errno_and_graceful_bind_skip() {
        assert!(is_vsock_unsupported_errno(&io::Error::from_raw_os_error(
            libc::EAFNOSUPPORT
        )));
        assert!(is_vsock_unsupported_errno(&io::Error::from_raw_os_error(
            libc::EPFNOSUPPORT
        )));
        assert!(is_vsock_unsupported_errno(&io::Error::from_raw_os_error(
            libc::EPROTONOSUPPORT
        )));
        assert!(is_vsock_unsupported_errno(&io::Error::from_raw_os_error(
            libc::ENODEV
        )));
        assert!(!is_vsock_unsupported_errno(&io::Error::from_raw_os_error(
            libc::EADDRINUSE
        )));
        assert!(VsockListener::bind(0).unwrap().is_none());
        // On hosts without a kernel vsock transport (e.g. bare-metal macOS or Linux without
        // vsock loaded), bind returns Ok(None); on Linux with vsock loaded as an unprivileged
        // test user, privileged port < 1024 may fail with PermissionDenied.
        match VsockListener::bind(DEFAULT_VSOCK_PORT) {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {}
            Err(err) => panic!("unexpected vsock bind error: {err:?}"),
        }
    }

    #[test]
    fn vsock_stream_io_timeouts_and_shutdown_over_socketpair() {
        let mut fds = [-1 as libc::c_int; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) },
            0
        );
        let a = AgentStream::Vsock(VsockStream::from_owned_fd(
            unsafe { OwnedFd::from_raw_fd(fds[0]) },
            2,
            1024,
        ));
        let b = AgentStream::Vsock(VsockStream::from_owned_fd(
            unsafe { OwnedFd::from_raw_fd(fds[1]) },
            3,
            5555,
        ));
        assert!(!a.is_tcp());
        assert_eq!(a.peer_label(), "vsock:cid=2:port=1024");
        assert!(a.set_nodelay(true).is_ok());

        (&a).write_all(b"hello-vsock").unwrap();
        let mut buf = [0u8; 11];
        (&b).read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"hello-vsock");

        b.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let err = (&b).read(&mut buf).unwrap_err();
        assert!(matches!(
            err.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ));

        a.shutdown(Shutdown::Both).unwrap();
        b.set_read_timeout(None).unwrap();
        assert_eq!((&b).read(&mut buf).unwrap(), 0);
    }
}
