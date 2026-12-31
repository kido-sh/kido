//! Pure-Rust native Wayland binary wire protocol transport (`AF_UNIX` `SOCK_STREAM` + `SCM_RIGHTS`).
//!
//! Speaks the standard Wayland wire format directly with zero C library (`libwayland-client`)
//! linkage: 8-byte native-endian message header (`[object_id: u32, (size << 16) | opcode: u32]`)
//! followed by 4-byte-aligned arguments and out-of-band `SCM_RIGHTS` file descriptors.
//! Outgoing writes are non-blocking and partial-send-safe so a stalled compositor can never
//! deadlock the sink or lose queued bytes/FDs.

use std::collections::VecDeque;
use std::io;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub const WL_DISPLAY_ID: u32 = 1;
const MIN_CLIENT_OBJ_ID: u32 = 2;
const MAX_CLIENT_OBJ_ID: u32 = 0xFEFF_FFFF;
const MAX_WL_MSG_BYTES: usize = 65_536;
const MAX_WL_FDS_PER_MSG: usize = 8;
const DEFAULT_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

/// Converts Wayland 24.8 signed fixed-point wire value into `f64`.
#[inline]
pub fn wl_fixed_to_f64(raw: i32) -> f64 {
    f64::from(raw) / 256.0
}

/// Converts Wayland 24.8 signed fixed-point directly into signed Q16.16 fixed-point.
#[inline]
pub fn wl_fixed_to_q16(raw: i32) -> i32 {
    raw.saturating_mul(256)
}

/// Converts a finite `f64` into Wayland 24.8 signed fixed-point.
#[inline]
pub fn wl_fixed_from_f64(v: f64) -> i32 {
    if !v.is_finite() {
        return 0;
    }
    let scaled = (v * 256.0).round();
    scaled.clamp(f64::from(i32::MIN), f64::from(i32::MAX)) as i32
}

/// Allocates client-side Wayland object IDs (`2..=0xFEFF_FFFF`) and recycles IDs confirmed
/// free by `wl_display.delete_id`.
#[derive(Debug)]
pub struct ObjectIdAllocator {
    next_id: u32,
    recycled: VecDeque<u32>,
}

impl Default for ObjectIdAllocator {
    fn default() -> Self {
        Self::new()
    }
}

impl ObjectIdAllocator {
    pub fn new() -> Self {
        Self {
            next_id: MIN_CLIENT_OBJ_ID,
            recycled: VecDeque::new(),
        }
    }

    pub fn alloc(&mut self) -> Result<u32, String> {
        if let Some(id) = self.recycled.pop_front() {
            return Ok(id);
        }
        if self.next_id > MAX_CLIENT_OBJ_ID {
            return Err("Wayland client object ID space exhausted".to_string());
        }
        let id = self.next_id;
        self.next_id += 1;
        Ok(id)
    }

    pub fn recycle(&mut self, id: u32) {
        if (MIN_CLIENT_OBJ_ID..=MAX_CLIENT_OBJ_ID).contains(&id) {
            self.recycled.push_back(id);
        }
    }
}

/// Builder for a single Wayland wire message (request or mock-compositor event).
#[derive(Debug, Default)]
pub struct WlMsgBuilder {
    buf: Vec<u8>,
    fds: Vec<RawFd>,
}

impl WlMsgBuilder {
    pub fn new(object_id: u32, opcode: u16) -> Self {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(&object_id.to_ne_bytes());
        buf.extend_from_slice(&u32::from(opcode).to_ne_bytes());
        Self {
            buf,
            fds: Vec::new(),
        }
    }

    pub fn u32(mut self, v: u32) -> Self {
        self.buf.extend_from_slice(&v.to_ne_bytes());
        self
    }

    pub fn i32(mut self, v: i32) -> Self {
        self.buf.extend_from_slice(&v.to_ne_bytes());
        self
    }

    pub fn fixed(self, v: f64) -> Self {
        self.i32(wl_fixed_from_f64(v))
    }

    pub fn string(mut self, s: &str) -> Self {
        let raw = s.as_bytes();
        let len_with_nul = (raw.len() + 1) as u32;
        self.buf.extend_from_slice(&len_with_nul.to_ne_bytes());
        self.buf.extend_from_slice(raw);
        self.buf.push(0);
        let pad = (4 - (self.buf.len() & 3)) & 3;
        self.buf.resize(self.buf.len() + pad, 0);
        self
    }

    pub fn array(mut self, bytes: &[u8]) -> Self {
        self.buf.extend_from_slice(&(bytes.len() as u32).to_ne_bytes());
        self.buf.extend_from_slice(bytes);
        let pad = (4 - (self.buf.len() & 3)) & 3;
        self.buf.resize(self.buf.len() + pad, 0);
        self
    }

    pub fn fd(mut self, fd: RawFd) -> Self {
        self.fds.push(fd);
        self
    }

    pub fn finish(mut self) -> (Vec<u8>, Vec<RawFd>) {
        let total = self.buf.len();
        debug_assert!(total <= MAX_WL_MSG_BYTES && (total & 3) == 0);
        let opcode = u32::from_ne_bytes(self.buf[4..8].try_into().unwrap()) & 0xFFFF;
        let word1 = ((total as u32) << 16) | opcode;
        self.buf[4..8].copy_from_slice(&word1.to_ne_bytes());
        (self.buf, self.fds)
    }
}

/// Decoded raw Wayland wire message (without FD consumption until reader pulls them).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WlRawMessage {
    pub object_id: u32,
    pub opcode: u16,
    pub args: Vec<u8>,
}

/// Typed argument reader over a Wayland wire message body and incoming FD queue.
pub struct WlMsgReader<'a> {
    args: &'a [u8],
    pos: usize,
    fd_queue: &'a mut VecDeque<OwnedFd>,
}

impl<'a> WlMsgReader<'a> {
    pub fn new(args: &'a [u8], fd_queue: &'a mut VecDeque<OwnedFd>) -> Self {
        Self {
            args,
            pos: 0,
            fd_queue,
        }
    }

    pub fn u32(&mut self) -> Result<u32, String> {
        if self.pos + 4 > self.args.len() {
            return Err("truncated Wayland u32 arg".to_string());
        }
        let v = u32::from_ne_bytes(self.args[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(v)
    }

    pub fn i32(&mut self) -> Result<i32, String> {
        if self.pos + 4 > self.args.len() {
            return Err("truncated Wayland i32 arg".to_string());
        }
        let v = i32::from_ne_bytes(self.args[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(v)
    }

    pub fn fixed_raw(&mut self) -> Result<i32, String> {
        self.i32()
    }

    pub fn string(&mut self) -> Result<String, String> {
        let len = self.u32()? as usize;
        if len == 0 {
            return Ok(String::new());
        }
        let aligned = (len + 3) & !3;
        if self.pos + aligned > self.args.len() {
            return Err("truncated Wayland string arg".to_string());
        }
        let slice = &self.args[self.pos..self.pos + len];
        self.pos += aligned;
        let trimmed = slice.strip_suffix(&[0]).unwrap_or(slice);
        Ok(String::from_utf8_lossy(trimmed).into_owned())
    }

    pub fn array(&mut self) -> Result<Vec<u8>, String> {
        let len = self.u32()? as usize;
        let aligned = (len + 3) & !3;
        if self.pos + aligned > self.args.len() {
            return Err("truncated Wayland array arg".to_string());
        }
        let out = self.args[self.pos..self.pos + len].to_vec();
        self.pos += aligned;
        Ok(out)
    }

    pub fn fd(&mut self) -> Result<OwnedFd, String> {
        self.fd_queue
            .pop_front()
            .ok_or_else(|| "missing expected Wayland SCM_RIGHTS fd".to_string())
    }
}

/// Resolves the Wayland socket path from explicit display name or `$WAYLAND_DISPLAY` + `$XDG_RUNTIME_DIR`.
pub fn resolve_wayland_socket_path(display_override: Option<&str>) -> Result<PathBuf, String> {
    let display = match display_override {
        Some(d) if !d.trim().is_empty() => d.trim().to_string(),
        _ => std::env::var("WAYLAND_DISPLAY")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "wayland-0".to_string()),
    };
    let disp_path = PathBuf::from(&display);
    if disp_path.is_absolute() {
        return Ok(disp_path);
    }
    let runtime_dir = std::env::var("XDG_RUNTIME_DIR")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| {
            format!(
                "XDG_RUNTIME_DIR is not set and WAYLAND_DISPLAY='{display}' is relative"
            )
        })?;
    Ok(PathBuf::from(runtime_dir).join(display))
}

struct TxChunk {
    bytes: Vec<u8>,
    offset: usize,
    fds: Vec<OwnedFd>,
}

/// Low-level Wayland Unix socket connection handling buffered non-blocking message IO
/// and `SCM_RIGHTS` FDs without partial-send leaks or `MSG_CTRUNC` corruption.
pub struct WlConnection {
    fd: OwnedFd,
    rx_bytes: Vec<u8>,
    rx_fds: VecDeque<OwnedFd>,
    tx_chunks: VecDeque<TxChunk>,
}

impl WlConnection {
    /// Connects to the host Wayland compositor socket.
    pub fn connect(display_override: Option<&str>) -> Result<Self, String> {
        let path = resolve_wayland_socket_path(display_override)?;
        let path_str = path
            .to_str()
            .ok_or_else(|| "Wayland socket path is not valid UTF-8".to_string())?;
        let bytes = path_str.as_bytes();
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        if bytes.is_empty() || bytes.len() >= addr.sun_path.len() || bytes.contains(&0) {
            return Err(format!("invalid Wayland socket path '{}'", path.display()));
        }
        for (i, &b) in bytes.iter().enumerate() {
            addr.sun_path[i] = b as libc::c_char;
        }

        #[cfg(target_os = "linux")]
        let sock_type = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let sock_type = libc::SOCK_STREAM;

        let raw = unsafe { libc::socket(libc::AF_UNIX, sock_type, 0) };
        if raw < 0 {
            return Err(format!("socket(AF_UNIX): {}", io::Error::last_os_error()));
        }
        let owned = unsafe { OwnedFd::from_raw_fd(raw) };
        #[cfg(not(target_os = "linux"))]
        unsafe {
            let _ = libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
            let one: libc::c_int = 1;
            let _ = libc::setsockopt(
                raw,
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        if unsafe {
            libc::connect(
                raw,
                (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
            )
        } != 0
        {
            return Err(format!(
                "connect Wayland compositor '{}': {}",
                path.display(),
                io::Error::last_os_error()
            ));
        }
        Ok(Self::from_fd(owned))
    }

    pub fn from_fd(fd: OwnedFd) -> Self {
        #[cfg(not(target_os = "linux"))]
        unsafe {
            let one: libc::c_int = 1;
            let _ = libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        Self {
            fd,
            rx_bytes: Vec::with_capacity(4096),
            rx_fds: VecDeque::new(),
            tx_chunks: VecDeque::new(),
        }
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    pub fn has_pending_tx(&self) -> bool {
        !self.tx_chunks.is_empty()
    }

    pub fn rx_fd_count(&self) -> usize {
        self.rx_fds.len()
    }

    /// Queues a Wayland message (duplicating any attached FDs with `FD_CLOEXEC`).
    /// Never blocks: FD-bearing messages occupy their own chunk so `SCM_RIGHTS` stays
    /// aligned with the exact message bytes even across `EAGAIN` partial writes.
    pub fn queue(&mut self, msg: WlMsgBuilder) -> Result<(), String> {
        let (bytes, raw_fds) = msg.finish();
        if raw_fds.len() > MAX_WL_FDS_PER_MSG {
            return Err("too many Wayland SCM_RIGHTS FDs in one message".to_string());
        }
        if raw_fds.is_empty() {
            if let Some(back) = self.tx_chunks.back_mut() {
                if back.fds.is_empty() && back.offset == 0 && back.bytes.len() + bytes.len() <= 16384
                {
                    back.bytes.extend_from_slice(&bytes);
                    return Ok(());
                }
            }
            self.tx_chunks.push_back(TxChunk {
                bytes,
                offset: 0,
                fds: Vec::new(),
            });
            return Ok(());
        }

        let mut dup_fds = Vec::with_capacity(raw_fds.len());
        for raw_fd in raw_fds {
            let dup = unsafe { libc::fcntl(raw_fd, libc::F_DUPFD_CLOEXEC, 3) };
            if dup < 0 {
                return Err(format!(
                    "dup Wayland outgoing fd {raw_fd}: {}",
                    io::Error::last_os_error()
                ));
            }
            dup_fds.push(unsafe { OwnedFd::from_raw_fd(dup) });
        }
        self.tx_chunks.push_back(TxChunk {
            bytes,
            offset: 0,
            fds: dup_fds,
        });
        // Opportunistic non-blocking drain so FD-bearing requests go out immediately when writable.
        let _ = self.flush_nonblock()?;
        Ok(())
    }

    /// Drains queued Wayland messages using `MSG_DONTWAIT`.
    /// Returns `Ok(true)` when completely drained, `Ok(false)` on `WouldBlock` (preserving
    /// every unsent byte and unsent FD for the next `POLLOUT`), or `Err` on fatal error.
    pub fn flush_nonblock(&mut self) -> Result<bool, String> {
        #[cfg(target_os = "linux")]
        let send_flags = libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT;
        #[cfg(not(target_os = "linux"))]
        let send_flags = libc::MSG_DONTWAIT;

        while let Some(front) = self.tx_chunks.front_mut() {
            if front.offset >= front.bytes.len() {
                self.tx_chunks.pop_front();
                continue;
            }
            let raw_fds: Vec<RawFd> = front.fds.iter().map(AsRawFd::as_raw_fd).collect();
            let mut iov = libc::iovec {
                iov_base: front.bytes[front.offset..].as_ptr() as *mut libc::c_void,
                iov_len: front.bytes.len() - front.offset,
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

            if !raw_fds.is_empty() {
                let fd_bytes = std::mem::size_of_val(raw_fds.as_slice());
                let space = unsafe { libc::CMSG_SPACE(fd_bytes as u32) } as usize;
                if space > 128 {
                    return Err("Wayland SCM_RIGHTS cmsg buffer overflow".to_string());
                }
                msg.msg_control = unsafe { cmsg_buf.buf.as_mut_ptr().cast::<libc::c_void>() };
                msg.msg_controllen = space as _;
                unsafe {
                    let cm = libc::CMSG_FIRSTHDR(&msg);
                    (*cm).cmsg_level = libc::SOL_SOCKET;
                    (*cm).cmsg_type = libc::SCM_RIGHTS;
                    (*cm).cmsg_len = libc::CMSG_LEN(fd_bytes as u32) as _;
                    std::ptr::copy_nonoverlapping(
                        raw_fds.as_ptr().cast::<u8>(),
                        libc::CMSG_DATA(cm),
                        fd_bytes,
                    );
                }
            }

            let rc = unsafe { libc::sendmsg(self.fd.as_raw_fd(), &msg, send_flags) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    return Ok(false);
                }
                return Err(format!("Wayland sendmsg failed: {err}"));
            }
            if rc == 0 {
                return Err("Wayland socket closed during sendmsg".to_string());
            }
            // Kernel accepted at least one byte along with any attached SCM_RIGHTS FDs.
            front.fds.clear();
            front.offset += rc as usize;
            if front.offset >= front.bytes.len() {
                self.tx_chunks.pop_front();
            }
        }
        Ok(true)
    }

    /// Flushes all queued outgoing messages with a strict `deadline` using `poll(POLLOUT)`.
    pub fn flush_bounded(&mut self, deadline: Instant) -> Result<(), String> {
        loop {
            if self.flush_nonblock()? {
                return Ok(());
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err("Wayland socket flush timed out".to_string());
            }
            let timeout_ms = rem.as_millis().clamp(1, 50) as libc::c_int;
            let mut pfd = libc::pollfd {
                fd: self.fd.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(format!("poll Wayland POLLOUT failed: {err}"));
            }
            if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                return Err("Wayland socket closed while flushing".to_string());
            }
        }
    }

    /// Bounded synchronous flush convenience wrapper (used by setup/roundtrip and tests).
    pub fn flush(&mut self) -> Result<(), String> {
        self.flush_bounded(Instant::now() + DEFAULT_FLUSH_TIMEOUT)
    }

    /// Reads available bytes and `SCM_RIGHTS` FDs from the Wayland socket into internal buffers.
    /// Adopts incoming FDs before inspecting `MSG_CTRUNC` so nothing leaks on truncation.
    /// Returns `Ok(false)` on clean compositor EOF.
    pub fn read_available(&mut self, nonblocking: bool) -> Result<bool, String> {
        let mut tmp = [0u8; 4096];
        let mut iov = libc::iovec {
            iov_base: tmp.as_mut_ptr().cast::<libc::c_void>(),
            iov_len: tmp.len(),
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

        #[cfg(target_os = "linux")]
        let base_flags = libc::MSG_CMSG_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let base_flags = 0;

        let flags = if nonblocking {
            base_flags | libc::MSG_DONTWAIT
        } else {
            base_flags
        };

        loop {
            let n = unsafe { libc::recvmsg(self.fd.as_raw_fd(), &mut msg, flags) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if nonblocking && err.kind() == io::ErrorKind::WouldBlock {
                    return Ok(true);
                }
                return Err(format!("Wayland recvmsg failed: {err}"));
            }
            // Always adopt SCM_RIGHTS FDs before checking MSG_CTRUNC or n == 0.
            extract_wl_fds(&msg, &mut self.rx_fds);
            if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
                return Err(
                    "Wayland recvmsg ancillary control data truncated (MSG_CTRUNC)".to_string(),
                );
            }
            if n == 0 {
                return Ok(false);
            }
            self.rx_bytes.extend_from_slice(&tmp[..n as usize]);
            return Ok(true);
        }
    }

    /// Peeks the `(object_id, opcode)` of the next complete buffered message without consuming it.
    pub fn peek_next_header(&self) -> Result<Option<(u32, u16)>, String> {
        if self.rx_bytes.len() < 8 {
            return Ok(None);
        }
        let object_id = u32::from_ne_bytes(self.rx_bytes[0..4].try_into().unwrap());
        let word1 = u32::from_ne_bytes(self.rx_bytes[4..8].try_into().unwrap());
        let size = (word1 >> 16) as usize;
        let opcode = (word1 & 0xFFFF) as u16;
        if size < 8 || (size & 3) != 0 || size > MAX_WL_MSG_BYTES {
            return Err(format!(
                "corrupt Wayland wire message header (obj={object_id}, opcode={opcode}, size={size})"
            ));
        }
        if self.rx_bytes.len() < size {
            return Ok(None);
        }
        Ok(Some((object_id, opcode)))
    }

    /// Pops the next complete Wayland wire message if buffered.
    pub fn next_message(&mut self) -> Result<Option<WlRawMessage>, String> {
        if self.rx_bytes.len() < 8 {
            return Ok(None);
        }
        let object_id = u32::from_ne_bytes(self.rx_bytes[0..4].try_into().unwrap());
        let word1 = u32::from_ne_bytes(self.rx_bytes[4..8].try_into().unwrap());
        let size = (word1 >> 16) as usize;
        let opcode = (word1 & 0xFFFF) as u16;
        if size < 8 || (size & 3) != 0 || size > MAX_WL_MSG_BYTES {
            return Err(format!(
                "corrupt Wayland wire message header (obj={object_id}, opcode={opcode}, size={size})"
            ));
        }
        if self.rx_bytes.len() < size {
            return Ok(None);
        }
        let args = self.rx_bytes[8..size].to_vec();
        self.rx_bytes.drain(..size);
        Ok(Some(WlRawMessage {
            object_id,
            opcode,
            args,
        }))
    }

    pub fn rx_fds_mut(&mut self) -> &mut VecDeque<OwnedFd> {
        &mut self.rx_fds
    }

    pub fn pop_rx_fd(&mut self) -> Option<OwnedFd> {
        self.rx_fds.pop_front()
    }
}

fn extract_wl_fds(msg: &libc::msghdr, out: &mut VecDeque<OwnedFd>) {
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
                            out.push_back(OwnedFd::from_raw_fd(raw_fd));
                        }
                    }
                }
            }
            cm = libc::CMSG_NXTHDR(msg, cm);
        }
    }
}
