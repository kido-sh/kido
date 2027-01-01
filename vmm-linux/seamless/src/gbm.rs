//! Dynamic `libgbm.so.1` linear `AR24` DMA-BUF allocator, `wl_shm` fallback,
//! and `DMA_BUF_IOCTL_IMPORT_SYNC_FILE` synchronization.
//!
//! Uses `dlopen("libgbm.so.1")` so `kido-seamless` has zero compile-time C
//! library dependency on `libgbm-dev`, compiles cleanly on macOS and static
//! musl targets, and discovers the first unprivileged `/dev/dri/renderD*` node
//! that successfully allocates `GBM_FORMAT_ARGB8888` with
//! `GBM_BO_USE_RENDERING | GBM_BO_USE_LINEAR`.

use std::ffi::{c_void, CString};
use std::io;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use crate::protocol::{
    DRM_FORMAT_ARGB8888, DRM_FORMAT_MOD_INVALID, DRM_FORMAT_MOD_LINEAR, MAX_FRAME_DIM,
    MAX_FRAME_IMAGE_BYTES,
};

/// Granularity in pixels for bucketed DMA-BUF allocations during interactive resize.
pub const GBM_BUCKET_PX: u32 = 64;

/// Rounds `dim` up to the next multiple of 64 px, clamped to `1..=MAX_FRAME_DIM`.
pub const fn align_bucket_64(dim: u32) -> u32 {
    if dim == 0 {
        return GBM_BUCKET_PX;
    }
    let aligned = dim.saturating_add(GBM_BUCKET_PX - 1) & !(GBM_BUCKET_PX - 1);
    if aligned > MAX_FRAME_DIM {
        MAX_FRAME_DIM
    } else {
        aligned
    }
}

/// Returns `true` when an idle allocation can shrink without thrashing (> 2x area
/// or > 256 px slack on either axis).
pub const fn bucket_should_shrink(frame_w: u32, frame_h: u32, alloc_w: u32, alloc_h: u32) -> bool {
    let target_w = align_bucket_64(frame_w);
    let target_h = align_bucket_64(frame_h);
    if alloc_w <= target_w && alloc_h <= target_h {
        return false;
    }
    let slack_w = alloc_w.saturating_sub(target_w);
    let slack_h = alloc_h.saturating_sub(target_h);
    let cur_area = (alloc_w as u64).saturating_mul(alloc_h as u64);
    let target_area = (target_w as u64).saturating_mul(target_h as u64);
    slack_w >= 256 || slack_h >= 256 || cur_area >= target_area.saturating_mul(2)
}

/// Computes target 64 px bucket dimensions while preserving headroom on the
/// non-growing axis during diagonal interactive resizes.
pub fn bucket_alloc_dims(
    frame_w: u32,
    frame_h: u32,
    current_alloc: Option<(u32, u32)>,
    is_resizing: bool,
) -> (u32, u32) {
    if let Some((cur_w, cur_h)) = current_alloc {
        if frame_w <= cur_w
            && frame_h <= cur_h
            && (is_resizing || !bucket_should_shrink(frame_w, frame_h, cur_w, cur_h))
        {
            return (cur_w, cur_h);
        }
    }
    let mut target_w = align_bucket_64(frame_w);
    let mut target_h = align_bucket_64(frame_h);
    if is_resizing {
        if let Some((cur_w, cur_h)) = current_alloc {
            let grown_w = target_w.max(cur_w).min(MAX_FRAME_DIM);
            let grown_h = target_h.max(cur_h).min(MAX_FRAME_DIM);
            let bytes = u64::from(grown_w)
                .saturating_mul(u64::from(grown_h))
                .saturating_mul(4);
            if bytes <= MAX_FRAME_IMAGE_BYTES {
                target_w = grown_w;
                target_h = grown_h;
            }
        }
    }
    let bytes = u64::from(target_w)
        .saturating_mul(u64::from(target_h))
        .saturating_mul(4);
    if bytes > MAX_FRAME_IMAGE_BYTES {
        (frame_w.min(MAX_FRAME_DIM), frame_h.min(MAX_FRAME_DIM))
    } else {
        (target_w, target_h)
    }
}

fn validate_subrect_rows(
    buf_w: u32,
    buf_h: u32,
    width: u32,
    height: u32,
    src_bgra: &[u8],
    src_stride: usize,
) -> Result<usize, String> {
    if width == 0 || height == 0 || width > buf_w || height > buf_h {
        return Err(format!(
            "subrect {width}x{height} out of bounds for buffer {buf_w}x{buf_h}"
        ));
    }
    let row_bytes = (width as usize) * 4;
    let expected_src = src_stride.saturating_mul(height as usize);
    if src_stride < row_bytes || src_bgra.len() < expected_src {
        return Err("source BGRA slice smaller than buffer geometry".to_string());
    }
    Ok(row_bytes)
}

/// Validates a GBM row stride against minimum `width * 4` and the worker's 256 MiB image cap.
pub fn validate_gbm_stride_bytes(width: u32, height: u32, stride: u32) -> Result<(), String> {
    let min_stride = width.saturating_mul(4);
    if stride < min_stride {
        return Err(format!(
            "gbm_bo_get_stride {stride} smaller than minimum {min_stride}"
        ));
    }
    let total_bytes = u64::from(stride).saturating_mul(u64::from(height));
    if total_bytes > MAX_FRAME_IMAGE_BYTES {
        return Err(format!(
            "gbm buffer stride*height ({total_bytes} bytes) exceeds 256 MiB limit"
        ));
    }
    Ok(())
}

// GBM format & usage constants from upstream gbm.h.
pub const GBM_FORMAT_ARGB8888: u32 = DRM_FORMAT_ARGB8888; // 0x34325241 ('A','R','2','4')
pub const GBM_BO_USE_SCANOUT: u32 = 1 << 0;
pub const GBM_BO_USE_CURSOR: u32 = 1 << 1;
pub const GBM_BO_USE_RENDERING: u32 = 1 << 2;
pub const GBM_BO_USE_WRITE: u32 = 1 << 3;
pub const GBM_BO_USE_LINEAR: u32 = 1 << 4;
pub const GBM_BO_TRANSFER_WRITE: u32 = 1 << 1;

// Linux UAPI <linux/dma-buf.h> ioctl constants.
// _IOW('b', 0, struct dma_buf_sync)            = 0x40086200
// _IOW('b', 3, struct dma_buf_import_sync_file) = 0x40086203
pub const DMA_BUF_IOCTL_SYNC: u64 = 0x4008_6200;
pub const DMA_BUF_IOCTL_IMPORT_SYNC_FILE: u64 = 0x4008_6203;
pub const DMA_BUF_SYNC_READ: u32 = 1 << 0;
pub const DMA_BUF_SYNC_WRITE: u32 = 1 << 1;
pub const DMA_BUF_SYNC_START: u32 = 0 << 2;
pub const DMA_BUF_SYNC_END: u32 = 1 << 2;

const SYNC_FALLBACK_POLL_TIMEOUT: Duration = Duration::from_millis(50);

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmaBufSync {
    pub flags: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmaBufImportSyncFile {
    pub flags: u32,
    pub fd: i32,
}

/// Imports an acquire `sync_file` into the target DMA-BUF as an exclusive write
/// fence (`DMA_BUF_SYNC_WRITE = 2`) via `DMA_BUF_IOCTL_IMPORT_SYNC_FILE` so the
/// Wayland compositor waits for GPU blit completion without CPU stalling.
///
/// Falls back to bounded `poll(POLLIN)` when running on older kernels or
/// non-Linux hosts. Returns `Ok(true)` if synchronized cleanly, `Ok(false)` on
/// timeout or fence error.
pub fn sync_acquire_fence(dmabuf_fd: Option<RawFd>, acquire_fd: OwnedFd) -> Result<bool, String> {
    #[cfg(target_os = "linux")]
    {
        if let Some(target_fd) = dmabuf_fd {
            let req = DmaBufImportSyncFile {
                flags: DMA_BUF_SYNC_WRITE,
                fd: acquire_fd.as_raw_fd(),
            };
            let rc = unsafe {
                libc::ioctl(
                    target_fd,
                    DMA_BUF_IOCTL_IMPORT_SYNC_FILE as _,
                    &req as *const DmaBufImportSyncFile,
                )
            };
            if rc == 0 {
                drop(acquire_fd);
                return Ok(true);
            }
            let err = io::Error::last_os_error();
            if !matches!(
                err.raw_os_error(),
                Some(libc::ENOTTY | libc::EINVAL | libc::ENOSYS)
            ) {
                return Ok(false);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = dmabuf_fd;

    let deadline = Instant::now() + SYNC_FALLBACK_POLL_TIMEOUT;
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        let timeout_ms = rem.as_millis().min(50) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd: acquire_fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Ok(false);
        }
        if rc > 0 {
            if (pfd.revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                return Ok(false);
            }
            return Ok(true);
        }
        if rem.is_zero() {
            return Ok(false);
        }
    }
}

type FnGbmCreateDevice = unsafe extern "C" fn(libc::c_int) -> *mut c_void;
type FnGbmDeviceDestroy = unsafe extern "C" fn(*mut c_void);
type FnGbmBoCreate = unsafe extern "C" fn(*mut c_void, u32, u32, u32, u32) -> *mut c_void;
type FnGbmBoDestroy = unsafe extern "C" fn(*mut c_void);
type FnGbmBoGetFd = unsafe extern "C" fn(*mut c_void) -> libc::c_int;
type FnGbmBoGetStride = unsafe extern "C" fn(*mut c_void) -> u32;
type FnGbmBoGetOffset = unsafe extern "C" fn(*mut c_void, libc::c_int) -> u32;
type FnGbmBoGetModifier = unsafe extern "C" fn(*mut c_void) -> u64;
type FnGbmBoMap = unsafe extern "C" fn(
    *mut c_void,
    u32,
    u32,
    u32,
    u32,
    u32,
    *mut u32,
    *mut *mut c_void,
) -> *mut c_void;
type FnGbmBoUnmap = unsafe extern "C" fn(*mut c_void, *mut c_void);

struct GbmSymbols {
    handle: *mut c_void,
    create_device: FnGbmCreateDevice,
    device_destroy: FnGbmDeviceDestroy,
    bo_create: FnGbmBoCreate,
    bo_destroy: FnGbmBoDestroy,
    bo_get_fd: FnGbmBoGetFd,
    bo_get_stride: FnGbmBoGetStride,
    bo_get_offset: Option<FnGbmBoGetOffset>,
    bo_get_modifier: Option<FnGbmBoGetModifier>,
    bo_map: Option<FnGbmBoMap>,
    bo_unmap: Option<FnGbmBoUnmap>,
}

impl Drop for GbmSymbols {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                libc::dlclose(self.handle);
            }
        }
    }
}

unsafe fn load_sym(handle: *mut c_void, name: &[u8]) -> Result<*mut c_void, String> {
    let ptr = libc::dlsym(handle, name.as_ptr().cast::<libc::c_char>());
    if ptr.is_null() {
        let sym_str = std::str::from_utf8(&name[..name.len().saturating_sub(1)]).unwrap_or("?");
        Err(format!("libgbm.so.1 missing symbol '{sym_str}'"))
    } else {
        Ok(ptr)
    }
}

unsafe fn load_opt_sym(handle: *mut c_void, name: &[u8]) -> Option<*mut c_void> {
    let ptr = libc::dlsym(handle, name.as_ptr().cast::<libc::c_char>());
    if ptr.is_null() {
        None
    } else {
        Some(ptr)
    }
}

impl GbmSymbols {
    fn load() -> Result<Rc<Self>, String> {
        let candidates: &[&[u8]] = &[b"libgbm.so.1\0", b"libgbm.so\0"];
        let mut handle: *mut c_void = std::ptr::null_mut();
        for lib in candidates {
            let h = unsafe {
                libc::dlopen(
                    lib.as_ptr().cast::<libc::c_char>(),
                    libc::RTLD_LAZY | libc::RTLD_LOCAL,
                )
            };
            if !h.is_null() {
                handle = h;
                break;
            }
        }
        if handle.is_null() {
            return Err("unable to dlopen libgbm.so.1".to_string());
        }

        let res = unsafe {
            Ok(Self {
                handle,
                create_device: std::mem::transmute::<*mut c_void, FnGbmCreateDevice>(load_sym(
                    handle,
                    b"gbm_create_device\0",
                )?),
                device_destroy: std::mem::transmute::<*mut c_void, FnGbmDeviceDestroy>(load_sym(
                    handle,
                    b"gbm_device_destroy\0",
                )?),
                bo_create: std::mem::transmute::<*mut c_void, FnGbmBoCreate>(load_sym(
                    handle,
                    b"gbm_bo_create\0",
                )?),
                bo_destroy: std::mem::transmute::<*mut c_void, FnGbmBoDestroy>(load_sym(
                    handle,
                    b"gbm_bo_destroy\0",
                )?),
                bo_get_fd: std::mem::transmute::<*mut c_void, FnGbmBoGetFd>(load_sym(
                    handle,
                    b"gbm_bo_get_fd\0",
                )?),
                bo_get_stride: std::mem::transmute::<*mut c_void, FnGbmBoGetStride>(load_sym(
                    handle,
                    b"gbm_bo_get_stride\0",
                )?),
                bo_get_offset: load_opt_sym(handle, b"gbm_bo_get_offset\0")
                    .map(|p| std::mem::transmute::<*mut c_void, FnGbmBoGetOffset>(p)),
                bo_get_modifier: load_opt_sym(handle, b"gbm_bo_get_modifier\0")
                    .map(|p| std::mem::transmute::<*mut c_void, FnGbmBoGetModifier>(p)),
                bo_map: load_opt_sym(handle, b"gbm_bo_map\0")
                    .map(|p| std::mem::transmute::<*mut c_void, FnGbmBoMap>(p)),
                bo_unmap: load_opt_sym(handle, b"gbm_bo_unmap\0")
                    .map(|p| std::mem::transmute::<*mut c_void, FnGbmBoUnmap>(p)),
            })
        };
        if res.is_err() {
            unsafe {
                libc::dlclose(handle);
            }
        }
        res.map(Rc::new)
    }
}

struct GbmDeviceInner {
    syms: Rc<GbmSymbols>,
    drm_fd: OwnedFd,
    device: *mut c_void,
    render_node: PathBuf,
}

impl Drop for GbmDeviceInner {
    fn drop(&mut self) {
        if !self.device.is_null() {
            unsafe {
                (self.syms.device_destroy)(self.device);
            }
        }
        // drm_fd drops next, then syms (dlclose) drops last.
        let _ = &self.drm_fd;
    }
}

/// Handle to an opened `/dev/dri/renderD*` `gbm_device`.
#[derive(Clone)]
pub struct GbmAllocator {
    inner: Rc<GbmDeviceInner>,
}

impl GbmAllocator {
    /// Opens an explicit render node (if provided) or probes `/dev/dri/renderD128..143`
    /// to find the first unprivileged GPU render node capable of allocating linear
    /// `AR24` (`GBM_BO_USE_RENDERING | GBM_BO_USE_LINEAR`) DMA-BUFs.
    pub fn open(preferred_node: Option<&Path>) -> Result<Self, String> {
        let syms = GbmSymbols::load()?;
        let mut candidates = Vec::new();
        if let Some(p) = preferred_node {
            candidates.push(p.to_path_buf());
        } else {
            for idx in 128..=143 {
                let p = PathBuf::from(format!("/dev/dri/renderD{idx}"));
                if p.exists() {
                    candidates.push(p);
                }
            }
        }
        if candidates.is_empty() {
            return Err("no /dev/dri/renderD* nodes available".to_string());
        }

        let mut last_err = String::from("no render node supported linear AR24 GBM allocation");
        for path in candidates {
            match Self::try_open_node(Rc::clone(&syms), &path) {
                Ok(alloc) => return Ok(alloc),
                Err(e) => last_err = format!("{}: {e}", path.display()),
            }
        }
        Err(last_err)
    }

    fn try_open_node(syms: Rc<GbmSymbols>, path: &Path) -> Result<Self, String> {
        let cpath = CString::new(path.to_string_lossy().as_bytes())
            .map_err(|_| "render node path contains NUL".to_string())?;
        #[cfg(target_os = "linux")]
        let flags = libc::O_RDWR | libc::O_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let flags = libc::O_RDWR;
        let raw = unsafe { libc::open(cpath.as_ptr(), flags) };
        if raw < 0 {
            return Err(format!("open failed: {}", io::Error::last_os_error()));
        }
        #[cfg(not(target_os = "linux"))]
        unsafe {
            let _ = libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        let drm_fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let device = unsafe { (syms.create_device)(drm_fd.as_raw_fd()) };
        if device.is_null() {
            return Err("gbm_create_device returned NULL".to_string());
        }
        let alloc = Self {
            inner: Rc::new(GbmDeviceInner {
                syms,
                drm_fd,
                device,
                render_node: path.to_path_buf(),
            }),
        };
        // Verify this node can actually allocate linear AR24 + export PRIME FD.
        let probe = alloc.alloc_ar24_linear(64, 64)?;
        if probe.modifier != DRM_FORMAT_MOD_LINEAR {
            return Err(format!(
                "render node returned non-linear modifier 0x{:016x}",
                probe.modifier
            ));
        }
        drop(probe);
        Ok(alloc)
    }

    pub fn render_node(&self) -> &Path {
        &self.inner.render_node
    }

    /// Allocates a single linear `AR24` (`GBM_FORMAT_ARGB8888`) buffer with
    /// `GBM_BO_USE_RENDERING | GBM_BO_USE_LINEAR` and exports its PRIME DMA-BUF FD.
    pub fn alloc_ar24_linear(&self, width: u32, height: u32) -> Result<GbmBuffer, String> {
        if width == 0 || height == 0 || width > 16384 || height > 16384 {
            return Err(format!("invalid GBM buffer dimensions {width}x{height}"));
        }
        let usage = GBM_BO_USE_RENDERING | GBM_BO_USE_LINEAR;
        let bo = unsafe {
            (self.inner.syms.bo_create)(
                self.inner.device,
                width,
                height,
                GBM_FORMAT_ARGB8888,
                usage,
            )
        };
        if bo.is_null() {
            return Err(format!(
                "gbm_bo_create({width}x{height}, AR24, RENDERING|LINEAR) returned NULL"
            ));
        }

        let raw_fd = unsafe { (self.inner.syms.bo_get_fd)(bo) };
        if raw_fd < 0 {
            unsafe {
                (self.inner.syms.bo_destroy)(bo);
            }
            return Err(format!(
                "gbm_bo_get_fd failed: {}",
                io::Error::last_os_error()
            ));
        }
        unsafe {
            let _ = libc::fcntl(raw_fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        let dmabuf_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let stride = unsafe { (self.inner.syms.bo_get_stride)(bo) };
        let offset = match self.inner.syms.bo_get_offset {
            Some(f) => unsafe { f(bo, 0) },
            None => 0,
        };
        let raw_mod = match self.inner.syms.bo_get_modifier {
            Some(f) => unsafe { f(bo) },
            None => DRM_FORMAT_MOD_LINEAR,
        };
        let modifier = if raw_mod == DRM_FORMAT_MOD_INVALID {
            DRM_FORMAT_MOD_LINEAR
        } else {
            raw_mod
        };
        if let Err(err) = validate_gbm_stride_bytes(width, height, stride) {
            unsafe {
                (self.inner.syms.bo_destroy)(bo);
            }
            return Err(err);
        }

        Ok(GbmBuffer {
            device: Rc::clone(&self.inner),
            bo,
            dmabuf_fd,
            width,
            height,
            stride,
            offset,
            drm_fourcc: DRM_FORMAT_ARGB8888,
            modifier,
        })
    }
}

/// Owned `libgbm` linear `AR24` buffer with exported PRIME DMA-BUF FD.
pub struct GbmBuffer {
    device: Rc<GbmDeviceInner>,
    bo: *mut c_void,
    dmabuf_fd: OwnedFd,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub offset: u32,
    pub drm_fourcc: u32,
    pub modifier: u64,
}

impl GbmBuffer {
    pub fn dmabuf_fd(&self) -> RawFd {
        self.dmabuf_fd.as_raw_fd()
    }

    /// Writes BGRA8888 premultiplied pixel rows (`width * 4` bytes per row) into
    /// this linear DMA-BUF using PRIME `mmap` + `DMA_BUF_IOCTL_SYNC`, falling
    /// back to `gbm_bo_map`/`gbm_bo_unmap` if PRIME `mmap` is unsupported.
    pub fn write_bgra_rows(&self, src_bgra: &[u8], src_stride: usize) -> Result<(), String> {
        self.write_bgra_subrect(self.width, self.height, src_bgra, src_stride)
    }

    /// Writes a top-left `(width, height)` BGRA8888 subrect into a bucketed DMA-BUF.
    pub fn write_bgra_subrect(
        &self,
        width: u32,
        height: u32,
        src_bgra: &[u8],
        src_stride: usize,
    ) -> Result<(), String> {
        let row_bytes =
            validate_subrect_rows(self.width, self.height, width, height, src_bgra, src_stride)?;
        let map_len = (self.offset as usize)
            .checked_add((self.stride as usize).saturating_mul(self.height as usize))
            .ok_or_else(|| "GBM mmap size overflow".to_string())?;

        // Path 1: PRIME dmabuf mmap + DMA_BUF_IOCTL_SYNC (works on libmali & Mesa).
        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                map_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                self.dmabuf_fd.as_raw_fd(),
                0,
            )
        };
        if mapped != libc::MAP_FAILED {
            #[cfg(target_os = "linux")]
            unsafe {
                let start = DmaBufSync {
                    flags: u64::from(DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE),
                };
                let _ = libc::ioctl(
                    self.dmabuf_fd.as_raw_fd(),
                    DMA_BUF_IOCTL_SYNC as _,
                    &start as *const DmaBufSync,
                );
            }
            unsafe {
                let dst_base = mapped.cast::<u8>().add(self.offset as usize);
                for y in 0..(height as usize) {
                    let src_row = src_bgra.as_ptr().add(y * src_stride);
                    let dst_row = dst_base.add(y * (self.stride as usize));
                    std::ptr::copy_nonoverlapping(src_row, dst_row, row_bytes);
                }
            }
            #[cfg(target_os = "linux")]
            unsafe {
                let end = DmaBufSync {
                    flags: u64::from(DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE),
                };
                let _ = libc::ioctl(
                    self.dmabuf_fd.as_raw_fd(),
                    DMA_BUF_IOCTL_SYNC as _,
                    &end as *const DmaBufSync,
                );
            }
            unsafe {
                libc::munmap(mapped, map_len);
            }
            return Ok(());
        }

        // Path 2: fallback to gbm_bo_map / gbm_bo_unmap.
        if let (Some(bo_map), Some(bo_unmap)) = (self.device.syms.bo_map, self.device.syms.bo_unmap)
        {
            let mut map_stride: u32 = 0;
            let mut map_data: *mut c_void = std::ptr::null_mut();
            let ptr = unsafe {
                bo_map(
                    self.bo,
                    0,
                    0,
                    width,
                    height,
                    GBM_BO_TRANSFER_WRITE,
                    &mut map_stride,
                    &mut map_data,
                )
            };
            if ptr.is_null() {
                return Err("gbm_bo_map returned NULL".to_string());
            }
            if (map_stride as usize) < row_bytes {
                unsafe {
                    bo_unmap(self.bo, map_data);
                }
                return Err(format!("gbm_bo_map stride {map_stride} too small"));
            }
            unsafe {
                let dst_base = ptr.cast::<u8>();
                for y in 0..(height as usize) {
                    let src_row = src_bgra.as_ptr().add(y * src_stride);
                    let dst_row = dst_base.add(y * (map_stride as usize));
                    std::ptr::copy_nonoverlapping(src_row, dst_row, row_bytes);
                }
                bo_unmap(self.bo, map_data);
            }
            return Ok(());
        }

        Err(format!(
            "cannot CPU-map GBM buffer (mmap: {}, no gbm_bo_map)",
            io::Error::last_os_error()
        ))
    }
}

impl Drop for GbmBuffer {
    fn drop(&mut self) {
        if !self.bo.is_null() {
            unsafe {
                (self.device.syms.bo_destroy)(self.bo);
            }
        }
    }
}

/// CPU-mapped `wl_shm` fallback buffer backed by `memfd_create` (Linux) or an
/// unlinked temporary file (portable fallback).
pub struct ShmBuffer {
    fd: OwnedFd,
    ptr: *mut u8,
    pub size_bytes: usize,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
}

impl ShmBuffer {
    pub fn alloc_ar24(width: u32, height: u32) -> Result<Self, String> {
        if width == 0 || height == 0 || width > 16384 || height > 16384 {
            return Err(format!("invalid SHM buffer dimensions {width}x{height}"));
        }
        let stride = width
            .checked_mul(4)
            .ok_or_else(|| "SHM stride overflow".to_string())?;
        let size_bytes = (stride as usize)
            .checked_mul(height as usize)
            .ok_or_else(|| "SHM byte size overflow".to_string())?;
        let fd = create_shm_fd(size_bytes)?;
        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size_bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err(format!(
                "mmap wl_shm buffer ({size_bytes}B): {}",
                io::Error::last_os_error()
            ));
        }
        Ok(Self {
            fd,
            ptr: mapped.cast::<u8>(),
            size_bytes,
            width,
            height,
            stride,
        })
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    pub fn write_bgra_rows(&mut self, src_bgra: &[u8], src_stride: usize) -> Result<(), String> {
        self.write_bgra_subrect(self.width, self.height, src_bgra, src_stride)
    }

    pub fn write_bgra_subrect(
        &mut self,
        width: u32,
        height: u32,
        src_bgra: &[u8],
        src_stride: usize,
    ) -> Result<(), String> {
        let row_bytes =
            validate_subrect_rows(self.width, self.height, width, height, src_bgra, src_stride)?;
        unsafe {
            for y in 0..(height as usize) {
                let src_row = src_bgra.as_ptr().add(y * src_stride);
                let dst_row = self.ptr.add(y * (self.stride as usize));
                std::ptr::copy_nonoverlapping(src_row, dst_row, row_bytes);
            }
        }
        Ok(())
    }
}

impl Drop for ShmBuffer {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.size_bytes > 0 {
            unsafe {
                libc::munmap(self.ptr.cast::<c_void>(), self.size_bytes);
            }
        }
    }
}

fn create_shm_fd(size_bytes: usize) -> Result<OwnedFd, String> {
    #[cfg(target_os = "linux")]
    {
        let name = b"kido-seamless-shm\0";
        let raw = unsafe {
            libc::syscall(
                libc::SYS_memfd_create,
                name.as_ptr().cast::<libc::c_char>(),
                libc::MFD_CLOEXEC,
            )
        };
        if raw >= 0 {
            let fd = unsafe { OwnedFd::from_raw_fd(raw as RawFd) };
            if unsafe { libc::ftruncate(fd.as_raw_fd(), size_bytes as libc::off_t) } == 0 {
                return Ok(fd);
            }
            return Err(format!(
                "ftruncate memfd({size_bytes}): {}",
                io::Error::last_os_error()
            ));
        }
    }

    let tmp_dir = std::env::var("XDG_RUNTIME_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("TMPDIR").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "/tmp".to_string());
    let mut tmpl = format!("{tmp_dir}/kido-seamless-shm-XXXXXX\0").into_bytes();
    let raw = unsafe { libc::mkstemp(tmpl.as_mut_ptr().cast::<libc::c_char>()) };
    if raw < 0 {
        return Err(format!(
            "mkstemp wl_shm fallback failed: {}",
            io::Error::last_os_error()
        ));
    }
    unsafe {
        let _ = libc::unlink(tmpl.as_ptr().cast::<libc::c_char>());
        let _ = libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    if unsafe { libc::ftruncate(fd.as_raw_fd(), size_bytes as libc::off_t) } != 0 {
        return Err(format!(
            "ftruncate wl_shm fallback({size_bytes}): {}",
            io::Error::last_os_error()
        ));
    }
    Ok(fd)
}
