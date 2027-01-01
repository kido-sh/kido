//! `AF_UNIX` `SOCK_SEQPACKET` + `SCM_RIGHTS` client for `kido-vk-worker --seamless-sock`.
//!
//! Sends 72-byte little-endian `VkSeamlessRequest` packets (passing the target
//! linear `AR24` DMA-BUF FD via `SCM_RIGHTS` on first use of a `dmabuf_cookie`,
//! and 0 FDs on cached frames, `EVICT_DMABUF`, and `PING`) and receives 32-byte
//! `VkSeamlessResponse` packets with an optional `sync_fd` acquire fence.

use std::io;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::protocol::{
    VkSeamlessMatteRequest, VkSeamlessRequest, VkSeamlessResponse, VK_SEAMLESS_RESP_SIZE,
};

pub const DEFAULT_VK_IO_TIMEOUT: Duration = Duration::from_secs(2);

pub struct VkSeamlessClient {
    fd: OwnedFd,
    next_seq: u32,
    io_timeout: Duration,
    stop_flag: Option<&'static AtomicBool>,
}

impl VkSeamlessClient {
    /// Connects to `kido-vk-worker --seamless-sock <path>` via `AF_UNIX` `SOCK_SEQPACKET`.
    pub fn connect(path: &Path) -> Result<Self, String> {
        let path_str = path
            .to_str()
            .ok_or_else(|| "seamless socket path is not valid UTF-8".to_string())?;
        let bytes = path_str.as_bytes();
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        if bytes.is_empty() || bytes.len() >= addr.sun_path.len() || bytes.contains(&0) {
            return Err(format!(
                "invalid seamless socket path '{}'",
                path.display()
            ));
        }
        for (i, &b) in bytes.iter().enumerate() {
            addr.sun_path[i] = b as libc::c_char;
        }

        #[cfg(target_os = "linux")]
        let sock_type = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let sock_type = libc::SOCK_SEQPACKET;

        let raw = unsafe { libc::socket(libc::AF_UNIX, sock_type, 0) };
        if raw < 0 {
            return Err(format!(
                "socket(AF_UNIX, SOCK_SEQPACKET): {}",
                io::Error::last_os_error()
            ));
        }
        let owned = unsafe { OwnedFd::from_raw_fd(raw) };
        #[cfg(not(target_os = "linux"))]
        unsafe {
            let _ = libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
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
                "connect seamless socket '{}': {}",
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
        let client = Self {
            fd,
            next_seq: 1,
            io_timeout: DEFAULT_VK_IO_TIMEOUT,
            stop_flag: None,
        };
        client.apply_socket_timeouts(DEFAULT_VK_IO_TIMEOUT);
        client
    }

    pub fn set_io_timeout(&mut self, timeout: Duration) {
        self.io_timeout = timeout;
        self.apply_socket_timeouts(timeout);
    }

    pub fn set_stop_flag(&mut self, flag: &'static AtomicBool) {
        self.stop_flag = Some(flag);
    }

    fn apply_socket_timeouts(&self, timeout: Duration) {
        let tv = libc::timeval {
            tv_sec: timeout.as_secs() as _,
            tv_usec: timeout.subsec_micros() as _,
        };
        unsafe {
            let _ = libc::setsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDTIMEO,
                (&tv as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    pub fn alloc_seq(&mut self) -> u32 {
        let s = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        s
    }

    pub fn ping(&mut self) -> Result<VkSeamlessResponse, String> {
        let seq = self.alloc_seq();
        let req = VkSeamlessRequest::ping(seq);
        let (resp, sync_fd) = self.transact(&req, None)?;
        drop(sync_fd);
        Ok(resp)
    }

    pub fn poll_display(&mut self) -> Result<VkSeamlessResponse, String> {
        let seq = self.alloc_seq();
        let req = VkSeamlessRequest::poll_display(seq);
        let (resp, sync_fd) = self.transact(&req, None)?;
        drop(sync_fd);
        Ok(resp)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn blit_display_crop(
        &mut self,
        dmabuf_cookie: u64,
        dst_width: u32,
        dst_height: u32,
        dst_stride: u32,
        drm_fourcc: u32,
        drm_modifier: u64,
        crop: (u16, u16, u16, u16),
        corner_radius_px: u16,
        dmabuf_fd: Option<RawFd>,
    ) -> Result<(VkSeamlessResponse, Option<OwnedFd>), String> {
        let seq = self.alloc_seq();
        let req = VkSeamlessRequest::blit_display_crop(
            seq,
            dmabuf_cookie,
            dst_width,
            dst_height,
            dst_stride,
            drm_fourcc,
            drm_modifier,
            crop,
            corner_radius_px,
        );
        self.transact(&req, dmabuf_fd)
    }

    /// Blits a cropped rounded-corner region from `WindowServer`'s latest
    /// display scanout into a cached or newly registered DMA-BUF cookie,
    /// retrying once with `dmabuf_fd` on worker LRU cache eviction.
    #[allow(clippy::too_many_arguments)]
    pub fn blit_display_crop_with_retry(
        &mut self,
        dmabuf_cookie: u64,
        dst_width: u32,
        dst_height: u32,
        dst_stride: u32,
        drm_fourcc: u32,
        drm_modifier: u64,
        crop: (u16, u16, u16, u16),
        corner_radius_px: u16,
        dmabuf_fd: RawFd,
        vk_registered: &mut bool,
    ) -> Result<(VkSeamlessResponse, Option<OwnedFd>), String> {
        let send_fd = if *vk_registered { None } else { Some(dmabuf_fd) };
        let res = self.blit_display_crop(
            dmabuf_cookie,
            dst_width,
            dst_height,
            dst_stride,
            drm_fourcc,
            drm_modifier,
            crop,
            corner_radius_px,
            send_fd,
        )?;
        if send_fd.is_none() && res.0.status == -libc::ENOENT && res.0.src_width > 0 {
            *vk_registered = false;
            let retry = self.blit_display_crop(
                dmabuf_cookie,
                dst_width,
                dst_height,
                dst_stride,
                drm_fourcc,
                drm_modifier,
                crop,
                corner_radius_px,
                Some(dmabuf_fd),
            )?;
            if retry.0.status == 0 {
                *vk_registered = true;
            }
            return Ok(retry);
        }
        if res.0.status == 0 {
            *vk_registered = true;
        }
        Ok(res)
    }

    pub fn evict_dmabuf(&mut self, dmabuf_cookie: u64) -> Result<VkSeamlessResponse, String> {
        let seq = self.alloc_seq();
        let req = VkSeamlessRequest::evict_dmabuf(seq, dmabuf_cookie);
        let (resp, sync_fd) = self.transact(&req, None)?;
        drop(sync_fd);
        Ok(resp)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_dmabuf(
        &mut self,
        dmabuf_cookie: u64,
        alloc_width: u32,
        alloc_height: u32,
        dst_stride: u32,
        drm_fourcc: u32,
        drm_modifier: u64,
        dmabuf_fd: RawFd,
    ) -> Result<VkSeamlessResponse, String> {
        let seq = self.alloc_seq();
        let req = VkSeamlessRequest::register_dmabuf(
            seq,
            dmabuf_cookie,
            alloc_width,
            alloc_height,
            dst_stride,
            drm_fourcc,
            drm_modifier,
        );
        let (resp, sync_fd) = self.transact(&req, Some(dmabuf_fd))?;
        drop(sync_fd);
        Ok(resp)
    }

    pub fn blit_matte(
        &mut self,
        mut req: VkSeamlessMatteRequest,
        dmabuf_fd: Option<RawFd>,
    ) -> Result<(VkSeamlessResponse, Option<OwnedFd>), String> {
        req.base.seq = self.alloc_seq();
        let encoded = req.encode();
        self.transact_raw(&encoded, req.base.seq, dmabuf_fd)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn blit_iosurface(
        &mut self,
        iosurface_token: [u8; 16],
        dmabuf_cookie: u64,
        dst_width: u32,
        dst_height: u32,
        dst_stride: u32,
        drm_fourcc: u32,
        drm_modifier: u64,
        crop: Option<(u16, u16, u16, u16)>,
        dmabuf_fd: Option<RawFd>,
    ) -> Result<(VkSeamlessResponse, Option<OwnedFd>), String> {
        let seq = self.alloc_seq();
        let req = VkSeamlessRequest::blit_iosurface(
            seq,
            iosurface_token,
            dmabuf_cookie,
            dst_width,
            dst_height,
            dst_stride,
            drm_fourcc,
            drm_modifier,
            crop,
        );
        self.transact(&req, dmabuf_fd)
    }

    /// Blits into a cached or newly registered DMA-BUF cookie. If a cached
    /// (`*vk_registered == true`) request returns `-ENOENT` with `src_width > 0`
    /// (indicating worker LRU eviction of `dmabuf_cookie`), clears
    /// `*vk_registered` and retries once with `dmabuf_fd`.
    #[allow(clippy::too_many_arguments)]
    pub fn blit_iosurface_with_retry(
        &mut self,
        iosurface_token: [u8; 16],
        dmabuf_cookie: u64,
        dst_width: u32,
        dst_height: u32,
        dst_stride: u32,
        drm_fourcc: u32,
        drm_modifier: u64,
        crop: Option<(u16, u16, u16, u16)>,
        dmabuf_fd: RawFd,
        vk_registered: &mut bool,
    ) -> Result<(VkSeamlessResponse, Option<OwnedFd>), String> {
        let send_fd = if *vk_registered { None } else { Some(dmabuf_fd) };
        let res = self.blit_iosurface(
            iosurface_token,
            dmabuf_cookie,
            dst_width,
            dst_height,
            dst_stride,
            drm_fourcc,
            drm_modifier,
            crop,
            send_fd,
        )?;
        if send_fd.is_none() && res.0.status == -libc::ENOENT && res.0.src_width > 0 {
            *vk_registered = false;
            let retry = self.blit_iosurface(
                iosurface_token,
                dmabuf_cookie,
                dst_width,
                dst_height,
                dst_stride,
                drm_fourcc,
                drm_modifier,
                crop,
                Some(dmabuf_fd),
            )?;
            if retry.0.status == 0 {
                *vk_registered = true;
            }
            return Ok(retry);
        }
        if res.0.status == 0 {
            *vk_registered = true;
        }
        Ok(res)
    }

    /// Blits into a cached or newly registered bucketed DMA-BUF cookie.
    ///
    /// When `(dst_width, dst_height) != (alloc_width, alloc_height)` on an
    /// unregistered bucketed slot, registers the DMA-BUF once at full bucket
    /// extent via `REGISTER_DMABUF` so subsequent resize frames never re-import
    /// `VkImage`/`VkDeviceMemory` and non-drm-mod linear strides stay valid.
    #[allow(clippy::too_many_arguments)]
    pub fn blit_iosurface_bucketed_with_retry(
        &mut self,
        iosurface_token: [u8; 16],
        dmabuf_cookie: u64,
        alloc_width: u32,
        alloc_height: u32,
        dst_width: u32,
        dst_height: u32,
        dst_stride: u32,
        drm_fourcc: u32,
        drm_modifier: u64,
        crop: Option<(u16, u16, u16, u16)>,
        dmabuf_fd: RawFd,
        vk_registered: &mut bool,
        vk_ever_registered: &mut bool,
    ) -> Result<(VkSeamlessResponse, Option<OwnedFd>), String> {
        let is_subrect = dst_width != alloc_width || dst_height != alloc_height;
        if !*vk_registered && is_subrect {
            let reg = self.register_dmabuf(
                dmabuf_cookie,
                alloc_width,
                alloc_height,
                dst_stride,
                drm_fourcc,
                drm_modifier,
                dmabuf_fd,
            )?;
            if reg.status != 0 {
                return Ok((reg, None));
            }
            *vk_registered = true;
            *vk_ever_registered = true;
        }

        let send_fd = if *vk_registered { None } else { Some(dmabuf_fd) };
        let res = self.blit_iosurface(
            iosurface_token,
            dmabuf_cookie,
            dst_width,
            dst_height,
            dst_stride,
            drm_fourcc,
            drm_modifier,
            crop,
            send_fd,
        )?;
        if send_fd.is_none() && res.0.status == -libc::ENOENT && res.0.src_width > 0 {
            *vk_registered = false;
            if is_subrect {
                let reg = self.register_dmabuf(
                    dmabuf_cookie,
                    alloc_width,
                    alloc_height,
                    dst_stride,
                    drm_fourcc,
                    drm_modifier,
                    dmabuf_fd,
                )?;
                if reg.status != 0 {
                    return Ok((reg, None));
                }
                *vk_registered = true;
                *vk_ever_registered = true;
                return self.blit_iosurface(
                    iosurface_token,
                    dmabuf_cookie,
                    dst_width,
                    dst_height,
                    dst_stride,
                    drm_fourcc,
                    drm_modifier,
                    crop,
                    None,
                );
            }
            let retry = self.blit_iosurface(
                iosurface_token,
                dmabuf_cookie,
                dst_width,
                dst_height,
                dst_stride,
                drm_fourcc,
                drm_modifier,
                crop,
                Some(dmabuf_fd),
            )?;
            if retry.0.status == 0 {
                *vk_registered = true;
                *vk_ever_registered = true;
            }
            return Ok(retry);
        }
        if res.0.status == 0 {
            *vk_registered = true;
            *vk_ever_registered = true;
        }
        Ok(res)
    }

    pub fn transact(
        &mut self,
        req: &VkSeamlessRequest,
        send_fd: Option<RawFd>,
    ) -> Result<(VkSeamlessResponse, Option<OwnedFd>), String> {
        let encoded = req.encode();
        self.transact_raw(&encoded, req.seq, send_fd)
    }

    fn transact_raw(
        &mut self,
        encoded: &[u8],
        expected_seq: u32,
        send_fd: Option<RawFd>,
    ) -> Result<(VkSeamlessResponse, Option<OwnedFd>), String> {
        send_packet_with_fd(
            self.fd.as_raw_fd(),
            encoded,
            send_fd,
            self.io_timeout,
            self.stop_flag,
        )?;
        let (buf, rx_fd) =
            recv_packet_with_fd(self.fd.as_raw_fd(), self.io_timeout, self.stop_flag)?;
        let resp = VkSeamlessResponse::decode(&buf)?;
        if resp.seq != expected_seq {
            return Err(format!(
                "vk seamless response seq mismatch: got {}, expected {}",
                resp.seq, expected_seq
            ));
        }
        if resp.has_sync_fd() && rx_fd.is_none() {
            return Err(
                "vk seamless response set HAS_SYNC_FD without SCM_RIGHTS fd".to_string()
            );
        }
        Ok((resp, rx_fd))
    }
}

fn wait_socket_ready(
    sock_fd: RawFd,
    events: libc::c_short,
    timeout: Duration,
    stop_flag: Option<&AtomicBool>,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        if stop_flag
            .map(|f| f.load(Ordering::Relaxed))
            .unwrap_or(false)
        {
            return Err("vk seamless socket interrupted by shutdown signal".to_string());
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err("vk seamless socket I/O timed out".to_string());
        }
        let wait_ms = rem.as_millis().clamp(1, 50) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd: sock_fd,
            events,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("poll vk seamless socket failed: {err}"));
        }
        if rc > 0 {
            if (pfd.revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                return Err("vk seamless socket error".to_string());
            }
            if (pfd.revents & events) != 0 || (pfd.revents & libc::POLLHUP) != 0 {
                return Ok(());
            }
        }
    }
}

pub fn send_packet_with_fd(
    sock_fd: RawFd,
    payload: &[u8],
    attach_fd: Option<RawFd>,
    timeout: Duration,
    stop_flag: Option<&AtomicBool>,
) -> Result<(), String> {
    wait_socket_ready(sock_fd, libc::POLLOUT, timeout, stop_flag)?;
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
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

    if let Some(fd) = attach_fd {
        let fd_bytes = std::mem::size_of::<RawFd>();
        let space = unsafe { libc::CMSG_SPACE(fd_bytes as u32) } as usize;
        msg.msg_control = unsafe { cmsg_buf.buf.as_mut_ptr().cast::<libc::c_void>() };
        msg.msg_controllen = space as _;
        unsafe {
            let cm = libc::CMSG_FIRSTHDR(&msg);
            (*cm).cmsg_level = libc::SOL_SOCKET;
            (*cm).cmsg_type = libc::SCM_RIGHTS;
            (*cm).cmsg_len = libc::CMSG_LEN(fd_bytes as u32) as _;
            std::ptr::copy_nonoverlapping(
                (&fd as *const RawFd).cast::<u8>(),
                libc::CMSG_DATA(cm),
                fd_bytes,
            );
        }
    }

    #[cfg(target_os = "linux")]
    let flags = libc::MSG_NOSIGNAL;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;

    loop {
        let n = unsafe { libc::sendmsg(sock_fd, &msg, flags) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                if stop_flag
                    .map(|f| f.load(Ordering::Relaxed))
                    .unwrap_or(false)
                {
                    return Err("vk seamless sendmsg interrupted by shutdown".to_string());
                }
                continue;
            }
            return Err(format!("vk seamless sendmsg failed: {err}"));
        }
        if (n as usize) != payload.len() {
            return Err(format!(
                "short vk seamless sendmsg: wrote {n} of {} bytes",
                payload.len()
            ));
        }
        return Ok(());
    }
}

pub fn recv_packet_with_fd(
    sock_fd: RawFd,
    timeout: Duration,
    stop_flag: Option<&AtomicBool>,
) -> Result<([u8; VK_SEAMLESS_RESP_SIZE], Option<OwnedFd>), String> {
    wait_socket_ready(sock_fd, libc::POLLIN, timeout, stop_flag)?;
    let mut buf = [0u8; VK_SEAMLESS_RESP_SIZE];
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

    #[cfg(target_os = "linux")]
    let flags = libc::MSG_CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;

    loop {
        let n = unsafe { libc::recvmsg(sock_fd, &mut msg, flags) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                if stop_flag
                    .map(|f| f.load(Ordering::Relaxed))
                    .unwrap_or(false)
                {
                    return Err("vk seamless recvmsg interrupted by shutdown".to_string());
                }
                continue;
            }
            return Err(format!("vk seamless recvmsg failed: {err}"));
        }
        // Always adopt received SCM_RIGHTS FDs before inspecting MSG_CTRUNC/MSG_TRUNC/n.
        let mut adopted: Vec<OwnedFd> = Vec::new();
        unsafe {
            let mut cm = libc::CMSG_FIRSTHDR(&msg);
            while !cm.is_null() {
                if (*cm).cmsg_level == libc::SOL_SOCKET && (*cm).cmsg_type == libc::SCM_RIGHTS {
                    let hdr_len = libc::CMSG_LEN(0) as usize;
                    let total_len = (*cm).cmsg_len as usize;
                    if total_len >= hdr_len {
                        let count = (total_len - hdr_len) / std::mem::size_of::<RawFd>();
                        let data_ptr = libc::CMSG_DATA(cm);
                        for i in 0..count {
                            let mut rfd: RawFd = -1;
                            std::ptr::copy_nonoverlapping(
                                data_ptr.add(i * std::mem::size_of::<RawFd>()),
                                (&mut rfd as *mut RawFd).cast::<u8>(),
                                std::mem::size_of::<RawFd>(),
                            );
                            if rfd >= 0 {
                                let _ = libc::fcntl(rfd, libc::F_SETFD, libc::FD_CLOEXEC);
                                adopted.push(OwnedFd::from_raw_fd(rfd));
                            }
                        }
                    }
                }
                cm = libc::CMSG_NXTHDR(&msg, cm);
            }
        }
        if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
            return Err("vk seamless recvmsg control data truncated (MSG_CTRUNC)".to_string());
        }
        if (msg.msg_flags & libc::MSG_TRUNC) != 0 {
            return Err("vk seamless recvmsg payload truncated (MSG_TRUNC)".to_string());
        }
        if n == 0 {
            return Err("vk seamless socket closed by peer".to_string());
        }
        if (n as usize) != VK_SEAMLESS_RESP_SIZE {
            return Err(format!(
                "unexpected vk seamless response packet size {n} (expected {VK_SEAMLESS_RESP_SIZE})"
            ));
        }
        let first_fd = adopted.into_iter().next();
        return Ok((buf, first_fd));
    }
}
