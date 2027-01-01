//! Framed stream transport to guest `kido-seamless-agent` over `AF_VSOCK`, TCP,
//! or `AF_UNIX` stream sockets.

use std::collections::VecDeque;
use std::io;
use std::net::TcpStream;
use std::os::unix::io::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use crate::protocol::{
    AgentFrameHeader, FrameAckPayload, HelloMessage, InputEventPayload,
    SetWallpaperBackdropPayload, WindowPosSyncPayload, AGENT_HDR_SIZE, AGENT_MSG_FRAME_ACK,
    AGENT_MSG_HELLO, AGENT_MSG_INPUT_EVENT, AGENT_MSG_SET_WALLPAPER_BACKDROP,
    AGENT_MSG_WINDOW_POS_SYNC, INPUT_KIND_PTR_MOVE, MAX_AGENT_PAYLOAD_BYTES,
};

pub const MAX_AGENT_RX_BUF_BYTES: usize = MAX_AGENT_PAYLOAD_BYTES + AGENT_HDR_SIZE + 4096;
pub const MAX_AGENT_READ_PER_CALL: usize = 256 * 1024;
pub const MAX_AGENT_TX_FRAMES: usize = 2048;
pub const MAX_AGENT_TX_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentEndpoint {
    Vsock { cid: u32, port: u32 },
    Tcp(String),
    Unix(PathBuf),
}

impl AgentEndpoint {
    /// Parses `<cid>:<port>` for `--agent-vsock`.
    pub fn parse_vsock(spec: &str) -> Result<Self, String> {
        let (cid_s, port_s) = spec
            .split_once(':')
            .ok_or_else(|| format!("invalid vsock address '{spec}' (expected <cid>:<port>)"))?;
        let cid: u32 = cid_s
            .parse()
            .map_err(|_| format!("invalid vsock CID '{cid_s}'"))?;
        let port: u32 = port_s
            .parse()
            .map_err(|_| format!("invalid vsock port '{port_s}'"))?;
        if port == 0 {
            return Err("vsock port must be non-zero".to_string());
        }
        Ok(Self::Vsock { cid, port })
    }
}

/// Non-blocking framed byte-stream connection to guest `kido-seamless-agent`.
pub struct AgentConnection {
    fd: OwnedFd,
    rx_buf: Vec<u8>,
    tx_queue: VecDeque<(Vec<u8>, usize)>,
    tx_queued_bytes: usize,
}

impl AgentConnection {
    pub fn connect(endpoint: &AgentEndpoint) -> Result<Self, String> {
        let fd = match endpoint {
            AgentEndpoint::Vsock { cid, port } => connect_vsock(*cid, *port)?,
            AgentEndpoint::Tcp(addr) => {
                let stream = TcpStream::connect(addr)
                    .map_err(|e| format!("connect agent TCP '{addr}': {e}"))?;
                let _ = stream.set_nodelay(true);
                unsafe { OwnedFd::from_raw_fd(stream.into_raw_fd()) }
            }
            AgentEndpoint::Unix(path) => connect_unix(path)?,
        };
        Ok(Self::from_fd(fd))
    }

    pub fn from_fd(fd: OwnedFd) -> Self {
        unsafe {
            let _ = libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
            let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
            #[cfg(not(target_os = "linux"))]
            {
                let one: libc::c_int = 1;
                let _ = libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_NOSIGPIPE,
                    (&one as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
        Self {
            fd,
            rx_buf: Vec::with_capacity(8192),
            tx_queue: VecDeque::new(),
            tx_queued_bytes: 0,
        }
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    pub fn has_pending_tx(&self) -> bool {
        !self.tx_queue.is_empty()
    }

    pub fn tx_queue_len(&self) -> usize {
        self.tx_queue.len()
    }

    pub fn queue_frame(&mut self, msg_type: u16, flags: u16, payload: &[u8]) -> Result<(), String> {
        let len_u32 = u32::try_from(payload.len())
            .map_err(|_| "agent outgoing payload exceeds u32".to_string())?;
        let total = AGENT_HDR_SIZE.saturating_add(payload.len());
        if self.tx_queue.len() >= MAX_AGENT_TX_FRAMES
            || self.tx_queued_bytes.saturating_add(total) > MAX_AGENT_TX_BYTES
        {
            return Err("agent outgoing transmit queue limit exceeded".to_string());
        }
        let hdr = AgentFrameHeader::new(msg_type, flags, len_u32).encode();
        let mut frame = Vec::with_capacity(total);
        frame.extend_from_slice(&hdr);
        frame.extend_from_slice(payload);
        self.tx_queued_bytes = self.tx_queued_bytes.saturating_add(frame.len());
        self.tx_queue.push_back((frame, 0));
        Ok(())
    }

    pub fn queue_hello(&mut self, hello: &HelloMessage) -> Result<(), String> {
        let bytes = hello.encode_json();
        self.queue_frame(AGENT_MSG_HELLO, 0, &bytes)
    }

    pub fn queue_frame_ack(&mut self, ack: FrameAckPayload) -> Result<(), String> {
        self.queue_frame(AGENT_MSG_FRAME_ACK, 0, &ack.encode())
    }

    pub fn queue_input_event(&mut self, ev: InputEventPayload) -> Result<(), String> {
        if ev.kind == INPUT_KIND_PTR_MOVE && self.tx_queue.len() >= MAX_AGENT_TX_FRAMES / 2 {
            // Coalesce high-rate pointer motion under backpressure without starving discrete events.
            if let Some((last_buf, off)) = self.tx_queue.back_mut() {
                if *off == 0
                    && last_buf.len() == AGENT_HDR_SIZE + 32
                    && u16::from_le_bytes(last_buf[4..6].try_into().unwrap())
                        == AGENT_MSG_INPUT_EVENT
                    && u16::from_le_bytes(last_buf[AGENT_HDR_SIZE + 4..AGENT_HDR_SIZE + 6].try_into().unwrap())
                        == INPUT_KIND_PTR_MOVE
                {
                    last_buf[AGENT_HDR_SIZE..].copy_from_slice(&ev.encode());
                    return Ok(());
                }
            }
            if self.tx_queue.len() >= MAX_AGENT_TX_FRAMES {
                return Ok(());
            }
        }
        self.queue_frame(AGENT_MSG_INPUT_EVENT, 0, &ev.encode())
    }

    pub fn queue_wallpaper(&mut self, format: u8, image_bytes: &[u8]) -> Result<(), String> {
        let payload = SetWallpaperBackdropPayload {
            enable: true,
            format,
            reserved: 0,
            width: 0,
            height: 0,
            image_bytes: image_bytes.to_vec(),
        }
        .encode();
        self.queue_frame(AGENT_MSG_SET_WALLPAPER_BACKDROP, 0, &payload)
    }

    pub fn queue_window_pos_sync(&mut self, pos: WindowPosSyncPayload) -> Result<(), String> {
        self.queue_frame(AGENT_MSG_WINDOW_POS_SYNC, 0, &pos.encode())
    }

    /// Drains queued outgoing bytes without blocking. Returns `Ok(true)` when empty.
    pub fn flush_nonblock(&mut self) -> Result<bool, String> {
        #[cfg(target_os = "linux")]
        let flags = libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT;
        #[cfg(not(target_os = "linux"))]
        let flags = libc::MSG_DONTWAIT;

        while let Some((buf, off)) = self.tx_queue.front_mut() {
            if *off >= buf.len() {
                self.tx_queue.pop_front();
                continue;
            }
            let n = unsafe {
                libc::send(
                    self.fd.as_raw_fd(),
                    buf[*off..].as_ptr().cast::<libc::c_void>(),
                    buf.len() - *off,
                    flags,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    return Ok(false);
                }
                return Err(format!("agent send failed: {err}"));
            }
            if n == 0 {
                return Err("agent socket closed during send".to_string());
            }
            *off += n as usize;
            self.tx_queued_bytes = self.tx_queued_bytes.saturating_sub(n as usize);
            if *off >= buf.len() {
                self.tx_queue.pop_front();
            }
        }
        Ok(true)
    }

    /// Reads currently available bytes into internal receive buffer (bounded per
    /// pass and overall so a flooding peer cannot starve Wayland or OOM the host).
    /// Returns `Ok(false)` on clean EOF.
    pub fn read_available(&mut self) -> Result<bool, String> {
        let mut tmp = [0u8; 8192];
        let mut read_this_call = 0usize;
        while read_this_call < MAX_AGENT_READ_PER_CALL {
            let room = MAX_AGENT_RX_BUF_BYTES.saturating_sub(self.rx_buf.len());
            if room == 0 {
                return Err(format!(
                    "agent receive buffer exceeded limit ({MAX_AGENT_RX_BUF_BYTES} bytes)"
                ));
            }
            let chunk_len = tmp
                .len()
                .min(room)
                .min(MAX_AGENT_READ_PER_CALL - read_this_call);
            let n = unsafe {
                libc::recv(
                    self.fd.as_raw_fd(),
                    tmp.as_mut_ptr().cast::<libc::c_void>(),
                    chunk_len,
                    libc::MSG_DONTWAIT,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    return Ok(true);
                }
                return Err(format!("agent recv failed: {err}"));
            }
            if n == 0 {
                return Ok(false);
            }
            let got = n as usize;
            self.rx_buf.extend_from_slice(&tmp[..got]);
            read_this_call += got;
            if got < chunk_len {
                return Ok(true);
            }
        }
        Ok(true)
    }

    /// Pops the next complete `(AgentFrameHeader, payload)` from the receive buffer.
    pub fn next_frame(&mut self) -> Result<Option<(AgentFrameHeader, Vec<u8>)>, String> {
        if self.rx_buf.len() < AGENT_HDR_SIZE {
            return Ok(None);
        }
        let hdr = AgentFrameHeader::decode(&self.rx_buf[..AGENT_HDR_SIZE])?;
        let total = AGENT_HDR_SIZE + (hdr.payload_len as usize);
        if self.rx_buf.len() < total {
            return Ok(None);
        }
        let payload = self.rx_buf[AGENT_HDR_SIZE..total].to_vec();
        self.rx_buf.drain(..total);
        Ok(Some((hdr, payload)))
    }
}

fn connect_unix(path: &Path) -> Result<OwnedFd, String> {
    let stream = UnixStream::connect(path)
        .map_err(|e| format!("connect agent Unix socket '{}': {e}", path.display()))?;
    Ok(unsafe { OwnedFd::from_raw_fd(stream.into_raw_fd()) })
}

#[cfg(target_os = "linux")]
fn connect_vsock(cid: u32, port: u32) -> Result<OwnedFd, String> {
    const AF_VSOCK: libc::c_int = 40;
    #[repr(C)]
    struct SockAddrVm {
        svm_family: libc::sa_family_t,
        svm_reserved1: u16,
        svm_port: u32,
        svm_cid: u32,
        svm_flags: u8,
        svm_zero: [u8; 3],
    }

    let raw = unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(format!(
            "socket(AF_VSOCK): {}",
            io::Error::last_os_error()
        ));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let addr = SockAddrVm {
        svm_family: AF_VSOCK as libc::sa_family_t,
        svm_reserved1: 0,
        svm_port: port,
        svm_cid: cid,
        svm_flags: 0,
        svm_zero: [0; 3],
    };
    if unsafe {
        libc::connect(
            raw,
            (&addr as *const SockAddrVm).cast::<libc::sockaddr>(),
            std::mem::size_of::<SockAddrVm>() as libc::socklen_t,
        )
    } != 0
    {
        return Err(format!(
            "connect AF_VSOCK {cid}:{port}: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(fd)
}

#[cfg(not(target_os = "linux"))]
fn connect_vsock(cid: u32, port: u32) -> Result<OwnedFd, String> {
    Err(format!(
        "AF_VSOCK ({cid}:{port}) is only supported on Linux hosts; use --agent-tcp or --agent-unix"
    ))
}
