//! Shared-memory double-buffered seqlock (`KDMB` v1) frame mailbox reader and watcher thread.

use std::io;
use std::os::unix::io::RawFd;
#[cfg(test)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
#[cfg(test)]
use std::sync::Arc;
#[cfg(test)]
use std::thread::{self, JoinHandle};

use super::encode::{
    convert_row_to_rgba8, validate_frame_layout, MTL_PF_RGBA8_UNORM, MTL_PF_RGBA8_UNORM_SRGB,
};
use super::create_cloexec_nonblock_pipe;
#[cfg(test)]
use super::{monotonic_time_ns, WebDisplayServer};

/// Shared memory frame mailbox constants matching `vk_display.h`.
pub const DISP_MAILBOX_MAGIC: u32 = 0x4B44_4D42; // "KDMB"
pub const DISP_MAILBOX_VERSION: u32 = 1;
pub const DISP_MAILBOX_HEADER_LEN: usize = 64;
pub const DISP_SLOT_HEADER_LEN: usize = 64;
pub const DISP_MAILBOX_SLOTS: usize = 2;
/// Feature flag in mailbox header offset 20 enabling viewer-driven readback and on-demand snapshots.
pub const DISP_MAILBOX_FLAG_DEMAND_AWARE: u32 = 1 << 0;
/// Default per-slot pixel payload capacity (64 MiB supports padded 4K BGRA8 and 4K RGBA16F/XR10).
pub const DISP_MAILBOX_DEFAULT_SLOT_BYTES: usize = 64 * 1024 * 1024;
/// Upper bound for dynamic per-slot pixel payload sizing (256 MiB).
pub const DISP_MAILBOX_MAX_SLOT_BYTES: usize = 256 * 1024 * 1024;

/// Computes the per-slot mailbox byte capacity needed for `width x height` at up to
/// 8 bytes/pixel (`RGBA16Float` / `BGRA10_XR`) plus 4 KiB row-stride alignment slack,
/// floored at `DISP_MAILBOX_DEFAULT_SLOT_BYTES` (64 MiB).
pub fn display_mailbox_slot_bytes(width: u32, height: u32) -> usize {
    let row_padded = (width as usize).saturating_mul(8).saturating_add(4095) & !4095;
    let needed = row_padded.saturating_mul(height as usize);
    let aligned = needed.saturating_add(4095) & !4095;
    aligned.clamp(DISP_MAILBOX_DEFAULT_SLOT_BYTES, DISP_MAILBOX_MAX_SLOT_BYTES)
}

/// Double-buffered seqlock shared memory mailbox shared between `kido-vk-worker` (writer)
/// and `kido-vmm` (reader). Layout matches `vmm-linux/vk-worker/vk_display.h` byte-for-byte.
pub struct DisplayMailbox {
    fd: RawFd,
    ptr: *mut u8,
    size: usize,
    slot_bytes: usize,
}

unsafe impl Send for DisplayMailbox {}
unsafe impl Sync for DisplayMailbox {}

impl DisplayMailbox {
    /// Creates an anonymous shared memory mailbox (`memfd` on Linux, unlinked temp file on macOS).
    pub fn create(
        slot_bytes: usize,
        default_width: u32,
        default_height: u32,
    ) -> Result<Self, String> {
        let aligned_slot = (slot_bytes.max(65536) + 4095) & !4095;
        let slot_stride = DISP_SLOT_HEADER_LEN + aligned_slot;
        let total = DISP_MAILBOX_HEADER_LEN + DISP_MAILBOX_SLOTS * slot_stride;
        let total_aligned = (total + 4095) & !4095;

        let fd = create_anon_shm_fd(total_aligned)?;
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total_aligned,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(format!("mmap display mailbox failed: {err}"));
        }

        let base = ptr.cast::<u8>();
        unsafe {
            std::ptr::write_bytes(base, 0, DISP_MAILBOX_HEADER_LEN);
            write_u32_ptr(base, 0, DISP_MAILBOX_MAGIC);
            write_u32_ptr(base, 4, DISP_MAILBOX_VERSION);
            write_u32_ptr(base, 8, aligned_slot as u32);
            write_u32_ptr(base, 12, default_width);
            write_u32_ptr(base, 16, default_height);
            write_u32_ptr(base, 20, DISP_MAILBOX_FLAG_DEMAND_AWARE);
            let off0 = DISP_MAILBOX_HEADER_LEN as u64;
            let off1 = (DISP_MAILBOX_HEADER_LEN + slot_stride) as u64;
            write_u64_ptr(base, 32, off0);
            write_u64_ptr(base, 40, off1);
        }

        Ok(Self {
            fd,
            ptr: base,
            size: total_aligned,
            slot_bytes: aligned_slot,
        })
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd
    }

    #[allow(dead_code)]
    pub fn slot_bytes(&self) -> usize {
        self.slot_bytes
    }

    /// Updates the shared active video viewer count (`offset 48`) read by `kido-vk-worker`.
    /// When zero, `kido-vk-worker` skips continuous GPU->CPU frame readback completely.
    pub fn set_video_viewers(&self, count: u32) {
        unsafe {
            let a = &*(self.ptr.add(48) as *const AtomicU32);
            a.store(count, Ordering::Release);
        }
    }

    /// Returns the shared active video viewer count currently advertised in the mailbox header.
    #[allow(dead_code)]
    pub fn video_viewers(&self) -> u32 {
        unsafe {
            let a = &*(self.ptr.add(48) as *const AtomicU32);
            a.load(Ordering::Acquire)
        }
    }

    /// Bumps the one-shot snapshot request counter (`offset 52`) so `kido-vk-worker` captures
    /// the next presented frame even while `video_viewers == 0` (input-only mode).
    pub fn request_snapshot(&self) -> u32 {
        unsafe {
            let a = &*(self.ptr.add(52) as *const AtomicU32);
            let prev = a.fetch_add(1, Ordering::AcqRel);
            let next = prev.wrapping_add(1);
            if next == 0 {
                a.fetch_add(1, Ordering::AcqRel).wrapping_add(1)
            } else {
                next
            }
        }
    }

    /// Returns the latest completed snapshot request ID (`offset 56`) written by `kido-vk-worker`.
    #[allow(dead_code)]
    pub fn snapshot_done(&self) -> u64 {
        unsafe {
            let a = &*(self.ptr.add(56) as *const AtomicU64);
            a.load(Ordering::Acquire)
        }
    }

    /// Shared seqlock reader loop: validates the active slot header and invokes `read_payload`
    /// with the slot metadata and payload base pointer, retrying up to 3 times on writer races.
    fn read_consistent_slot<T>(
        &self,
        last_seq: u64,
        mut read_payload: impl FnMut(u64, u32, u32, u32, usize, usize, *const u8) -> Option<T>,
    ) -> Result<Option<T>, String> {
        let latest_seq = unsafe {
            let a = &*(self.ptr.add(24) as *const AtomicU64);
            a.load(Ordering::Acquire)
        };
        if latest_seq == 0 || latest_seq <= last_seq {
            return Ok(None);
        }

        for _attempt in 0..3 {
            let cur_seq = unsafe {
                let a = &*(self.ptr.add(24) as *const AtomicU64);
                a.load(Ordering::Acquire)
            };
            if cur_seq == 0 || cur_seq <= last_seq {
                return Ok(None);
            }
            let slot_idx = (cur_seq as usize) & 1;
            let slot_off = unsafe { read_u64_ptr(self.ptr, 32 + slot_idx * 8) } as usize;
            if slot_off < DISP_MAILBOX_HEADER_LEN
                || slot_off
                    .checked_add(DISP_SLOT_HEADER_LEN)
                    .is_none_or(|end| end > self.size)
            {
                return Err("corrupt display mailbox slot offset".to_string());
            }

            let sp = unsafe { self.ptr.add(slot_off) };
            let seq_begin = unsafe {
                let a = &*(sp as *const AtomicU64);
                a.load(Ordering::Acquire)
            };
            if (seq_begin & 1) != 0 || (seq_begin >> 1) != cur_seq {
                continue;
            }
            let width = unsafe { read_u32_ptr(sp, 8) };
            let height = unsafe { read_u32_ptr(sp, 12) };
            let mtl_pf = unsafe { read_u32_ptr(sp, 16) };
            let bpr = unsafe { read_u32_ptr(sp, 20) } as usize;
            let data_len = unsafe { read_u32_ptr(sp, 24) } as usize;
            if data_len == 0
                || data_len > self.slot_bytes
                || slot_off
                    .checked_add(DISP_SLOT_HEADER_LEN)
                    .and_then(|v| v.checked_add(data_len))
                    .is_none_or(|end| end > self.size)
            {
                continue;
            }

            let src_base = unsafe { sp.add(DISP_SLOT_HEADER_LEN) as *const u8 };
            let Some(val) = read_payload(cur_seq, width, height, mtl_pf, bpr, data_len, src_base)
            else {
                continue;
            };

            std::sync::atomic::fence(Ordering::Acquire);
            let seq_end = unsafe {
                let a = &*(sp.add(40) as *const AtomicU64);
                a.load(Ordering::Acquire)
            };
            let seq_begin_after = unsafe {
                let a = &*(sp as *const AtomicU64);
                a.load(Ordering::Acquire)
            };
            if seq_begin == seq_end && seq_begin == seq_begin_after {
                return Ok(Some(val));
            }
        }
        Ok(None)
    }

    /// Reads the latest consistent frame with `seq > last_seq` from the double-buffered
    /// seqlock mailbox, converting directly into `rgba_out` (reusing its allocation and a
    /// small L1-resident `row_scratch` buffer) so steady-state 1080p/4K streaming performs
    /// zero heap allocations and only one DRAM pass over the framebuffer.
    #[allow(clippy::type_complexity)]
    pub fn read_latest_rgba8_into(
        &self,
        last_seq: u64,
        row_scratch: &mut Vec<u8>,
        rgba_out: &mut Vec<u8>,
    ) -> Result<Option<(u64, u32, u32, u32)>, String> {
        self.read_consistent_slot(
            last_seq,
            |cur_seq, width, height, mtl_pf, bpr, data_len, src_base| {
                let (min_row, stride, out_len) =
                    validate_frame_layout(width, height, mtl_pf, data_len, bpr).ok()?;
                if rgba_out.len() != out_len {
                    rgba_out.resize(out_len, 0);
                }
                if matches!(mtl_pf, MTL_PF_RGBA8_UNORM | MTL_PF_RGBA8_UNORM_SRGB)
                    && stride == min_row
                {
                    unsafe {
                        std::ptr::copy_nonoverlapping(src_base, rgba_out.as_mut_ptr(), out_len);
                    }
                } else {
                    if row_scratch.len() != min_row {
                        row_scratch.resize(min_row, 0);
                    }
                    let w_bytes = (width as usize) * 4;
                    for y in 0..(height as usize) {
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                src_base.add(y * stride),
                                row_scratch.as_mut_ptr(),
                                min_row,
                            );
                        }
                        let drow = &mut rgba_out[y * w_bytes..(y + 1) * w_bytes];
                        convert_row_to_rgba8(mtl_pf, row_scratch, drow);
                    }
                }
                Some((cur_seq, width, height, mtl_pf))
            },
        )
    }

    /// Reads the latest consistent frame with `seq > last_seq` into `pixels_out` (reusing
    /// its existing allocation across frames).
    #[allow(clippy::type_complexity)]
    pub fn read_latest_into(
        &self,
        last_seq: u64,
        pixels_out: &mut Vec<u8>,
    ) -> Result<Option<(u64, u32, u32, u32, usize)>, String> {
        self.read_consistent_slot(
            last_seq,
            |cur_seq, width, height, mtl_pf, bpr, data_len, src_base| {
                if pixels_out.len() != data_len {
                    pixels_out.resize(data_len, 0);
                }
                unsafe {
                    std::ptr::copy_nonoverlapping(src_base, pixels_out.as_mut_ptr(), data_len);
                }
                Some((cur_seq, width, height, mtl_pf, bpr))
            },
        )
    }

    /// Reads the latest consistent frame with `seq > last_seq` from the double-buffered
    /// seqlock mailbox. Returns `Ok(Some((seq, w, h, pf, bpr, pixels)))` when a new untorn
    /// frame is available, or `Ok(None)` if no newer frame exists yet.
    #[cfg(test)]
    #[allow(clippy::type_complexity)]
    pub fn read_latest(
        &self,
        last_seq: u64,
    ) -> Result<Option<(u64, u32, u32, u32, usize, Vec<u8>)>, String> {
        let mut pixels = Vec::new();
        match self.read_latest_into(last_seq, &mut pixels)? {
            Some((seq, w, h, pf, bpr)) => Ok(Some((seq, w, h, pf, bpr, pixels))),
            None => Ok(None),
        }
    }

    /// Writes a frame into the mailbox using the exact seqlock protocol used by `vk_display.c`.
    /// Exposed for cross-language and loopback unit tests.
    #[cfg(test)]
    pub fn write_frame_seqlock(
        &self,
        width: u32,
        height: u32,
        mtl_pixel_format: u32,
        bytes_per_row: u32,
        pixels: &[u8],
    ) -> Result<u64, String> {
        if pixels.is_empty() || pixels.len() > self.slot_bytes {
            return Err("frame payload exceeds mailbox slot size".to_string());
        }
        let next_seq = unsafe {
            let a = &*(self.ptr.add(24) as *const AtomicU64);
            a.load(Ordering::Acquire) + 1
        };
        let slot_idx = (next_seq as usize) & 1;
        let slot_off = unsafe { read_u64_ptr(self.ptr, 32 + slot_idx * 8) } as usize;
        let sp = unsafe { self.ptr.add(slot_off) };

        let odd_tag = (next_seq << 1) | 1;
        let even_tag = next_seq << 1;
        unsafe {
            let sb = &*(sp as *const AtomicU64);
            let se = &*(sp.add(40) as *const AtomicU64);
            sb.store(odd_tag, Ordering::Release);
            std::sync::atomic::fence(Ordering::SeqCst);
            write_u32_ptr(sp, 8, width);
            write_u32_ptr(sp, 12, height);
            write_u32_ptr(sp, 16, mtl_pixel_format);
            write_u32_ptr(sp, 20, bytes_per_row);
            write_u32_ptr(sp, 24, pixels.len() as u32);
            write_u32_ptr(sp, 28, 0);
            write_u64_ptr(sp, 32, monotonic_time_ns() / 1000);
            std::ptr::copy_nonoverlapping(
                pixels.as_ptr(),
                sp.add(DISP_SLOT_HEADER_LEN),
                pixels.len(),
            );
            se.store(even_tag, Ordering::Release);
            sb.store(even_tag, Ordering::Release);
            let latest = &*(self.ptr.add(24) as *const AtomicU64);
            latest.store(next_seq, Ordering::Release);
        }
        Ok(next_seq)
    }
}

impl Drop for DisplayMailbox {
    fn drop(&mut self) {
        unsafe {
            if !self.ptr.is_null() {
                libc::munmap(self.ptr.cast(), self.size);
            }
            if self.fd >= 0 {
                libc::close(self.fd);
            }
        }
    }
}

/// Spawns a lightweight background watcher thread that wakes on `notify_read_fd` and publishes
/// completed frames from `mailbox` into `web_display` until `shutdown` is set or EOF occurs.
#[cfg(test)]
pub fn spawn_mailbox_watcher(
    mailbox: Arc<DisplayMailbox>,
    notify_read_fd: RawFd,
    web_display: Arc<WebDisplayServer>,
    shutdown: Arc<AtomicBool>,
) -> Result<JoinHandle<()>, String> {
    web_display.attach_mailbox(Arc::clone(&mailbox));
    thread::Builder::new()
        .name("kido-disp-watch".to_string())
        .spawn(move || {
            let mut last_seq = 0u64;
            let mut drain_buf = [0u8; 64];
            let mut row_scratch: Vec<u8> = Vec::new();
            let mut pfd = libc::pollfd {
                fd: notify_read_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            while !shutdown.load(Ordering::Acquire) {
                pfd.revents = 0;
                let rc = unsafe { libc::poll(&mut pfd, 1, 100) };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if (pfd.revents & libc::POLLIN) != 0 {
                    loop {
                        let r = unsafe {
                            libc::read(
                                notify_read_fd,
                                drain_buf.as_mut_ptr().cast(),
                                drain_buf.len(),
                            )
                        };
                        if r <= 0 {
                            break;
                        }
                    }
                    if let Ok(Some((seq, _, _))) =
                        web_display.publish_from_mailbox(&mailbox, last_seq, &mut row_scratch)
                    {
                        last_seq = seq;
                    }
                }
                if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
                    let _ = web_display.publish_from_mailbox(&mailbox, last_seq, &mut row_scratch);
                    break;
                }
            }
            unsafe {
                libc::close(notify_read_fd);
            }
        })
        .map_err(|e| format!("spawn display mailbox watcher: {e}"))
}

/// Creates a CLOEXEC pipe pair for frame publish notifications (`(read_fd, write_fd)`).
/// Both ends are non-blocking so the Vulkan worker never stalls when waking the watcher.
pub fn create_notify_pipe() -> Result<(RawFd, RawFd), String> {
    create_cloexec_nonblock_pipe()
}

#[cfg(target_os = "linux")]
fn create_anon_shm_fd(size: usize) -> Result<RawFd, String> {
    let name = b"kido-web-display\0";
    let fd = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            name.as_ptr(),
            libc::MFD_CLOEXEC as libc::c_uint,
        ) as RawFd
    };
    if fd < 0 {
        return Err(format!(
            "memfd_create display mailbox failed: {}",
            io::Error::last_os_error()
        ));
    }
    if unsafe { libc::ftruncate(fd, size as libc::off_t) } != 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(format!("ftruncate display mailbox failed: {err}"));
    }
    Ok(fd)
}

#[cfg(not(target_os = "linux"))]
fn create_anon_shm_fd(size: usize) -> Result<RawFd, String> {
    use std::ffi::CString;
    let tmpl = std::env::temp_dir().join("kido-web-display-XXXXXX");
    let cstr = CString::new(tmpl.to_string_lossy().as_bytes())
        .map_err(|_| "invalid temp path".to_string())?;
    let mut buf = cstr.into_bytes_with_nul();
    let fd = unsafe { libc::mkstemp(buf.as_mut_ptr().cast()) };
    if fd < 0 {
        return Err(format!(
            "mkstemp display mailbox failed: {}",
            io::Error::last_os_error()
        ));
    }
    unsafe {
        libc::unlink(buf.as_ptr().cast());
        let fl = libc::fcntl(fd, libc::F_GETFD);
        if fl >= 0 {
            libc::fcntl(fd, libc::F_SETFD, fl | libc::FD_CLOEXEC);
        }
    }
    if unsafe { libc::ftruncate(fd, size as libc::off_t) } != 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(format!("ftruncate display mailbox failed: {err}"));
    }
    Ok(fd)
}

#[inline]
unsafe fn write_u32_ptr(base: *mut u8, off: usize, v: u32) {
    let bytes = v.to_le_bytes();
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), base.add(off), 4);
    }
}

#[inline]
unsafe fn write_u64_ptr(base: *mut u8, off: usize, v: u64) {
    let bytes = v.to_le_bytes();
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), base.add(off), 8);
    }
}

#[inline]
unsafe fn read_u32_ptr(base: *const u8, off: usize) -> u32 {
    let mut bytes = [0u8; 4];
    unsafe {
        std::ptr::copy_nonoverlapping(base.add(off), bytes.as_mut_ptr(), 4);
    }
    u32::from_le_bytes(bytes)
}

#[inline]
unsafe fn read_u64_ptr(base: *const u8, off: usize) -> u64 {
    let mut bytes = [0u8; 8];
    unsafe {
        std::ptr::copy_nonoverlapping(base.add(off), bytes.as_mut_ptr(), 8);
    }
    u64::from_le_bytes(bytes)
}
