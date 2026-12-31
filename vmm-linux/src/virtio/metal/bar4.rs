use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "macos")]
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, RwLock, RwLockReadGuard};

use super::proto::{
    read_u32_le, read_u64_le, KMTL_CREATE_GUEST_PAGES_HDR_LEN, KMTL_ERR_INVAL, KMTL_ERR_NOMEM,
    KMTL_GPA_EXTENT_LEN, KMTL_MAX_GUEST_DMABUF_EXTENTS, KMTL_RESOURCE_STORAGE_MODE_MASK,
    KMTL_RESOURCE_STORAGE_MODE_SHIFT, KMTL_STORAGE_MODE_MEMORYLESS, KMTL_STORAGE_MODE_PRIVATE,
    MAX_GPU_BAR_BYTES, MIN_GPU_BAR_BYTES, SHM_PAGE_MASK,
};

pub trait ShmDirtySync: Send + Sync {
    /// Clean and invalidate all guest-dirtied BAR4 SHM pages to the ARM64 Point
    /// of Coherency and re-arm dirty tracking. Returns true iff dirty tracking
    /// is active and every guest write to SHM is now coherent at PoC.
    fn sync_dirty_to_poc(&self) -> bool;
}

pub trait Bar4SliceMapper: Send + Sync {
    fn map_slice(
        &self,
        slice_id: u32,
        bar4_offset: u64,
        backing: Arc<ShmBacking>,
        dma_coherent: bool,
    ) -> Result<Option<Arc<dyn ShmDirtySync>>, String>;
    fn unmap_slice(&self, slice_id: u32) -> Result<(), String>;
    #[allow(dead_code)]
    fn bar4_gpa(&self) -> Option<u64>;
}

pub struct ShmBacking {
    ptr: usize,
    size: u64,
    protected: AtomicBool,
    quarantined: AtomicBool,
    access_lock: RwLock<()>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fd: i32,
}

/// Shared read guard over host BAR4 SHM bytes that prevents concurrent
/// `teardown_zero_and_protect()` (`PROT_NONE`) while the slice is read.
pub struct ShmReadGuard<'a> {
    _guard: RwLockReadGuard<'a, ()>,
    ptr: *const u8,
    len: usize,
}

impl ShmReadGuard<'_> {
    pub fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl ShmBacking {
    #[cfg(target_os = "linux")]
    pub fn new_memfd(shm_bytes: u64) -> Result<Arc<Self>, String> {
        if shm_bytes == 0 || (shm_bytes & SHM_PAGE_MASK) != 0 {
            return Err(format!("invalid GPU SHM size {shm_bytes:#x}"));
        }
        let shm_fd = unsafe {
            libc::syscall(
                libc::SYS_memfd_create,
                c"kido-gpu-shm".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            ) as i32
        };
        if shm_fd < 0 {
            return Err(format!(
                "memfd_create(kido-gpu-shm) failed: {}",
                io::Error::last_os_error()
            ));
        }
        if unsafe { libc::ftruncate(shm_fd, shm_bytes as libc::off_t) } != 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(shm_fd) };
            return Err(format!("ftruncate GPU SHM ({shm_bytes} B) failed: {err}"));
        }
        let _ = unsafe { libc::fcntl(shm_fd, libc::F_ADD_SEALS, libc::F_SEAL_SHRINK) };
        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                shm_bytes as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                shm_fd,
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            let err = io::Error::last_os_error();
            unsafe { libc::close(shm_fd) };
            return Err(format!("mmap GPU SHM ({shm_bytes} B) failed: {err}"));
        }
        Ok(Arc::new(Self {
            ptr: mapped as usize,
            size: shm_bytes,
            protected: AtomicBool::new(false),
            quarantined: AtomicBool::new(false),
            access_lock: RwLock::new(()),
            fd: shm_fd,
        }))
    }

    #[cfg(target_os = "linux")]
    pub fn new_shared(shm_bytes: u64) -> Result<Arc<Self>, String> {
        Self::new_memfd(shm_bytes)
    }

    #[cfg(target_os = "macos")]
    pub fn new_shared(shm_bytes: u64) -> Result<Arc<Self>, String> {
        use std::ffi::CString;
        static SHM_SEQ: AtomicU64 = AtomicU64::new(1);

        if shm_bytes == 0 || (shm_bytes & SHM_PAGE_MASK) != 0 {
            return Err(format!("invalid GPU SHM size {shm_bytes:#x}"));
        }
        let pid = unsafe { libc::getpid() };
        let mut shm_fd = -1;
        for _ in 0..64 {
            let seq = SHM_SEQ.fetch_add(1, Ordering::Relaxed);
            // macOS PSHMNAMLEN is 31 bytes including leading '/'.
            let name = format!("/kgpu-{pid}-{seq}");
            let cname = CString::new(name)
                .map_err(|_| "invalid GPU SHM name".to_string())?;
            let fd = unsafe {
                libc::shm_open(
                    cname.as_ptr(),
                    libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
                    0o600 as libc::c_uint,
                )
            };
            if fd >= 0 {
                unsafe {
                    libc::shm_unlink(cname.as_ptr());
                    let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                }
                shm_fd = fd;
                break;
            }
            if io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
                return Err(format!(
                    "shm_open(kido-gpu-shm) failed: {}",
                    io::Error::last_os_error()
                ));
            }
        }
        if shm_fd < 0 {
            return Err("shm_open(kido-gpu-shm) exhausted unique names".to_string());
        }
        if unsafe { libc::ftruncate(shm_fd, shm_bytes as libc::off_t) } != 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(shm_fd) };
            return Err(format!("ftruncate GPU SHM ({shm_bytes} B) failed: {err}"));
        }
        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                shm_bytes as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                shm_fd,
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            let err = io::Error::last_os_error();
            unsafe { libc::close(shm_fd) };
            return Err(format!("mmap GPU SHM ({shm_bytes} B) failed: {err}"));
        }
        Ok(Arc::new(Self {
            ptr: mapped as usize,
            size: shm_bytes,
            protected: AtomicBool::new(false),
            quarantined: AtomicBool::new(false),
            access_lock: RwLock::new(()),
            fd: shm_fd,
        }))
    }

    #[allow(dead_code)]
    pub fn new_anonymous(shm_bytes: u64) -> Result<Arc<Self>, String> {
        if shm_bytes == 0 || (shm_bytes & SHM_PAGE_MASK) != 0 {
            return Err(format!("invalid GPU SHM size {shm_bytes:#x}"));
        }
        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                shm_bytes as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err(format!(
                "anonymous mmap GPU SHM ({shm_bytes} B) failed: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(Arc::new(Self {
            ptr: mapped as usize,
            size: shm_bytes,
            protected: AtomicBool::new(false),
            quarantined: AtomicBool::new(false),
            access_lock: RwLock::new(()),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            fd: -1,
        }))
    }

    pub fn host_ptr(&self) -> *mut u8 {
        self.ptr as *mut u8
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn raw_fd(&self) -> i32 {
        self.fd
    }

    /// Returns true if this SHM backing is backed by a shareable memfd/shm fd
    /// that can be passed to an external worker process for udmabuf/DMA imports.
    pub fn has_shared_fd(&self) -> bool {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            self.fd >= 0
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            false
        }
    }

    #[cfg(test)]
    pub fn is_quarantined(&self) -> bool {
        self.quarantined.load(Ordering::Acquire)
    }

    /// Quarantines this SHM backing when external GPU/KMS DMA quiescence could
    /// not be confirmed. Forbids zeroing, MADV_DONTNEED, hole punching, host
    /// read/write access, and allocator/prewarm reuse while keeping pages pinned.
    pub fn quarantine(&self) {
        let _write = self.access_lock.write().unwrap();
        self.quarantined.store(true, Ordering::Release);
        self.protected.store(true, Ordering::Release);
    }

    /// Acquires a read-only view of host SHM bytes while holding the shared access lock
    /// so concurrent `teardown_zero_and_protect()` (`PROT_NONE`) blocks until reading completes.
    /// Returns `None` if the backing is empty, protected, or quarantined.
    pub fn try_read_slice(&self) -> Option<ShmReadGuard<'_>> {
        let guard = self.access_lock.read().unwrap();
        if self.ptr == 0
            || self.size == 0
            || self.protected.load(Ordering::Acquire)
            || self.quarantined.load(Ordering::Acquire)
        {
            return None;
        }
        Some(ShmReadGuard {
            _guard: guard,
            ptr: self.ptr as *const u8,
            len: self.size as usize,
        })
    }

    /// Runs `f` with exclusive host access while blocking concurrent `try_read_slice()`
    /// readers and `PROT_NONE` teardown. Returns `None` if empty, protected, or quarantined.
    pub fn with_rw_access<R>(&self, f: impl FnOnce(*mut u8, u64) -> R) -> Option<R> {
        let _guard = self.access_lock.write().unwrap();
        if self.ptr == 0
            || self.size == 0
            || self.protected.load(Ordering::Acquire)
            || self.quarantined.load(Ordering::Acquire)
        {
            return None;
        }
        Some(f(self.ptr as *mut u8, self.size))
    }

    /// Zeroes host SHM bytes, advises pages away with MADV_DONTNEED, and locks PROT_NONE.
    /// No-op when quarantined (active hardware DMA may still reference these pages).
    pub fn teardown_zero_and_protect(&self) {
        if self.ptr == 0 || self.size == 0 {
            return;
        }
        let _write = self.access_lock.write().unwrap();
        if self.quarantined.load(Ordering::Acquire) || self.protected.swap(true, Ordering::AcqRel) {
            return;
        }
        let len = self.size as usize;
        unsafe {
            std::ptr::write_bytes(self.ptr as *mut u8, 0, len);
            std::sync::atomic::compiler_fence(Ordering::SeqCst);
            let _ = libc::madvise(self.ptr as *mut libc::c_void, len, libc::MADV_DONTNEED);
            let _ = libc::mprotect(self.ptr as *mut libc::c_void, len, libc::PROT_NONE);
        }
    }

    /// Re-enables RW access for a scrubbed pre-warmed backing (forbidden when quarantined).
    pub fn restore_rw(&self) -> bool {
        if self.ptr == 0 || self.size == 0 {
            return false;
        }
        let _write = self.access_lock.write().unwrap();
        if self.quarantined.load(Ordering::Acquire) {
            return false;
        }
        let ok = unsafe {
            libc::mprotect(
                self.ptr as *mut libc::c_void,
                self.size as usize,
                libc::PROT_READ | libc::PROT_WRITE,
            ) == 0
        };
        if ok {
            self.protected.store(false, Ordering::Release);
        }
        ok
    }
}

impl Drop for ShmBacking {
    fn drop(&mut self) {
        if self.ptr != 0 && self.size > 0 {
            unsafe {
                libc::munmap(self.ptr as *mut libc::c_void, self.size as usize);
            }
            self.ptr = 0;
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if self.fd >= 0 {
            unsafe {
                libc::close(self.fd);
            }
            self.fd = -1;
        }
    }
}

/// Manages the IPA-adaptive virtual BAR4 hole (PROT_NONE when dormant, 0 bytes RSS)
/// and tracks dynamically allocated shared memory slices for MTLStorageModeShared buffers.
pub struct Bar4Aperture {
    bar_size: u64,
    hole_ptr: usize,
    hole_len: usize,
    free_spans: Vec<(u64, u64)>,
}

impl Bar4Aperture {
    pub fn new(bar_size: u64) -> Result<Self, String> {
        if bar_size < MIN_GPU_BAR_BYTES || !bar_size.is_power_of_two() || bar_size > MAX_GPU_BAR_BYTES
        {
            return Err(format!(
                "BAR4 size {bar_size:#x} must be a power of two in [{MIN_GPU_BAR_BYTES:#x}, {MAX_GPU_BAR_BYTES:#x}]"
            ));
        }
        // Reserve a PROT_NONE virtual hole when host address space allows (0 bytes physical RSS).
        let (hole_ptr, hole_len) = Self::try_reserve_prot_none(bar_size);
        Ok(Self {
            bar_size,
            hole_ptr,
            hole_len,
            free_spans: vec![(0, bar_size)],
        })
    }

    pub(super) fn try_reserve_prot_none(size: u64) -> (usize, usize) {
        let Ok(len) = usize::try_from(size) else {
            return (0, 0);
        };
        #[cfg(target_os = "linux")]
        let flags = libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_NORESERVE;
        #[cfg(not(target_os = "linux"))]
        let flags = libc::MAP_PRIVATE | libc::MAP_ANON;
        let p = unsafe { libc::mmap(std::ptr::null_mut(), len, libc::PROT_NONE, flags, -1, 0) };
        if p == libc::MAP_FAILED {
            (0, 0)
        } else {
            (p as usize, len)
        }
    }

    pub fn bar_size(&self) -> u64 {
        self.bar_size
    }

    #[allow(dead_code)]
    pub fn has_prot_none_hole(&self) -> bool {
        self.hole_ptr != 0 && self.hole_len as u64 == self.bar_size
    }

    pub fn alloc(&mut self, len: u64) -> Option<u64> {
        if len == 0 || (len & SHM_PAGE_MASK) != 0 {
            return None;
        }
        for i in 0..self.free_spans.len() {
            let (off, span_len) = self.free_spans[i];
            if span_len >= len {
                if span_len == len {
                    self.free_spans.remove(i);
                } else {
                    self.free_spans[i] = (off + len, span_len - len);
                }
                return Some(off);
            }
        }
        None
    }

    pub fn reserve(&mut self, offset: u64, len: u64) -> bool {
        if len == 0
            || (offset & SHM_PAGE_MASK) != 0
            || (len & SHM_PAGE_MASK) != 0
            || offset > self.bar_size
            || len > self.bar_size - offset
        {
            return false;
        }
        let end = offset + len;
        for i in 0..self.free_spans.len() {
            let (s_off, s_len) = self.free_spans[i];
            let s_end = s_off + s_len;
            if offset >= s_off && end <= s_end {
                let left = offset - s_off;
                let right = s_end - end;
                match (left > 0, right > 0) {
                    (false, false) => {
                        self.free_spans.remove(i);
                    }
                    (true, false) => {
                        self.free_spans[i] = (s_off, left);
                    }
                    (false, true) => {
                        self.free_spans[i] = (end, right);
                    }
                    (true, true) => {
                        self.free_spans[i] = (s_off, left);
                        self.free_spans.insert(i + 1, (end, right));
                    }
                }
                return true;
            }
        }
        false
    }

    pub fn free(&mut self, offset: u64, len: u64) -> bool {
        if len == 0 || offset > self.bar_size || len > self.bar_size - offset {
            return false;
        }
        let end = offset + len;
        let mut pos = 0usize;
        while pos < self.free_spans.len() && self.free_spans[pos].0 < offset {
            pos += 1;
        }
        if pos > 0 && self.free_spans[pos - 1].0 + self.free_spans[pos - 1].1 > offset {
            return false;
        }
        if pos < self.free_spans.len() && end > self.free_spans[pos].0 {
            return false;
        }
        if self.hole_ptr != 0 && end <= self.hole_len as u64 {
            unsafe {
                let slice_ptr = (self.hole_ptr + offset as usize) as *mut libc::c_void;
                let _ = libc::madvise(slice_ptr, len as usize, libc::MADV_DONTNEED);
                let _ = libc::mprotect(slice_ptr, len as usize, libc::PROT_NONE);
            }
        }
        let merge_prev = pos > 0 && self.free_spans[pos - 1].0 + self.free_spans[pos - 1].1 == offset;
        let merge_next = pos < self.free_spans.len() && end == self.free_spans[pos].0;
        match (merge_prev, merge_next) {
            (true, true) => {
                let next_len = self.free_spans[pos].1;
                self.free_spans[pos - 1].1 += len + next_len;
                self.free_spans.remove(pos);
            }
            (true, false) => {
                self.free_spans[pos - 1].1 += len;
            }
            (false, true) => {
                self.free_spans[pos].0 = offset;
                self.free_spans[pos].1 += len;
            }
            (false, false) => {
                self.free_spans.insert(pos, (offset, len));
            }
        }
        true
    }
}

impl Drop for Bar4Aperture {
    fn drop(&mut self) {
        if self.hole_ptr != 0 && self.hole_len > 0 {
            unsafe {
                libc::munmap(self.hole_ptr as *mut libc::c_void, self.hole_len);
            }
            self.hole_ptr = 0;
            self.hole_len = 0;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(super) struct ValidatedGuestDmabufReq {
    pub(super) logical_length: u64,
    pub(super) options: u64,
    pub(super) page_size: u32,
    pub(super) page_offset: u32,
    pub(super) total_mapped_bytes: u64,
    pub(super) gpa_extents: Vec<(u64, u64)>,
    pub(super) memfd_slices: Vec<(u64, u64)>,
}

/// Validates a `KMTL_OP_CREATE_BUFFER_GUEST_PAGES` request payload and translates
/// every `(gpa, len)` extent via `gpa_to_off` into sealed-memfd offsets.
pub(super) fn validate_guest_dmabuf_request<F>(
    in_payload: &[u8],
    host_page_size: u64,
    max_buffer_length: u64,
    mut gpa_to_off: F,
) -> Result<ValidatedGuestDmabufReq, i32>
where
    F: FnMut(u64, usize) -> Option<usize>,
{
    if host_page_size < 4096 || !host_page_size.is_power_of_two() {
        return Err(KMTL_ERR_INVAL);
    }
    if in_payload.len() < KMTL_CREATE_GUEST_PAGES_HDR_LEN {
        return Err(KMTL_ERR_INVAL);
    }
    let length = read_u64_le(in_payload, 0);
    let options = read_u64_le(in_payload, 8);
    let page_size = read_u32_le(in_payload, 16);
    let extent_count = read_u32_le(in_payload, 20);
    let page_offset = read_u32_le(in_payload, 24);
    let reserved = read_u32_le(in_payload, 28);

    if reserved != 0 || length == 0 {
        return Err(KMTL_ERR_INVAL);
    }
    let storage_mode = (options & KMTL_RESOURCE_STORAGE_MODE_MASK) >> KMTL_RESOURCE_STORAGE_MODE_SHIFT;
    if storage_mode == KMTL_STORAGE_MODE_PRIVATE || storage_mode == KMTL_STORAGE_MODE_MEMORYLESS {
        return Err(KMTL_ERR_INVAL);
    }
    if page_size != 4096 && page_size != 16384 {
        return Err(KMTL_ERR_INVAL);
    }
    if page_offset >= page_size {
        return Err(KMTL_ERR_INVAL);
    }
    if extent_count == 0 || extent_count > KMTL_MAX_GUEST_DMABUF_EXTENTS {
        return Err(KMTL_ERR_INVAL);
    }
    let expected_len = KMTL_CREATE_GUEST_PAGES_HDR_LEN
        .checked_add((extent_count as usize).checked_mul(KMTL_GPA_EXTENT_LEN).ok_or(KMTL_ERR_INVAL)?)
        .ok_or(KMTL_ERR_INVAL)?;
    if in_payload.len() != expected_len {
        return Err(KMTL_ERR_INVAL);
    }

    let req_span = (page_offset as u64).checked_add(length).ok_or(KMTL_ERR_INVAL)?;
    let align_unit = (page_size as u64).max(host_page_size);
    let align_mask = align_unit - 1;
    let max_mapped_span = req_span
        .checked_add(align_mask)
        .map(|v| v & !align_mask)
        .ok_or(KMTL_ERR_NOMEM)?;
    if max_buffer_length > 0 && (length > max_buffer_length || max_mapped_span > max_buffer_length) {
        return Err(KMTL_ERR_NOMEM);
    }

    let host_page_mask = host_page_size - 1;
    let mut gpa_extents = Vec::with_capacity(extent_count as usize);
    let mut memfd_slices = Vec::with_capacity(extent_count as usize);
    let mut total_mapped_bytes = 0u64;

    for i in 0..(extent_count as usize) {
        let base_off = KMTL_CREATE_GUEST_PAGES_HDR_LEN + i * KMTL_GPA_EXTENT_LEN;
        let gpa = read_u64_le(in_payload, base_off);
        let len = read_u64_le(in_payload, base_off + 8);
        if len == 0 || (gpa & host_page_mask) != 0 || (len & host_page_mask) != 0 {
            return Err(KMTL_ERR_INVAL);
        }
        if gpa.checked_add(len).is_none() {
            return Err(KMTL_ERR_INVAL);
        }
        let len_usize = usize::try_from(len).map_err(|_| KMTL_ERR_INVAL)?;
        let Some(memfd_off) = gpa_to_off(gpa, len_usize) else {
            return Err(KMTL_ERR_INVAL);
        };
        total_mapped_bytes = total_mapped_bytes.checked_add(len).ok_or(KMTL_ERR_INVAL)?;
        if total_mapped_bytes > max_mapped_span {
            return Err(KMTL_ERR_INVAL);
        }
        gpa_extents.push((gpa, len));
        memfd_slices.push((memfd_off as u64, len));
    }

    if total_mapped_bytes < req_span {
        return Err(KMTL_ERR_INVAL);
    }

    Ok(ValidatedGuestDmabufReq {
        logical_length: length,
        options,
        page_size,
        page_offset,
        total_mapped_bytes,
        gpa_extents,
        memfd_slices,
    })
}

/// Host `/dev/udmabuf` + reusable sealed zero guard memfd for minting per-buffer
/// zero-copy DMA-BUF FDs over `GuestMemory` (`RamBackingKind::SharedMemfd`).
#[cfg(target_os = "linux")]
pub(super) struct GuestUdmabufContext {
    udmabuf_fd: std::os::unix::io::OwnedFd,
    zero_guard_fd: std::os::unix::io::OwnedFd,
    host_page_size: u64,
}

#[cfg(target_os = "linux")]
impl GuestUdmabufContext {
    const UDMABUF_FLAGS_CLOEXEC: u32 = 0x01;
    // _IOW('u', 0x43, struct udmabuf_create_list) where sizeof(udmabuf_create_list) == 8.
    const UDMABUF_CREATE_LIST: libc::c_ulong = 0x4008_7543;

    pub(super) fn try_open() -> Option<Arc<Self>> {
        use std::os::unix::io::{FromRawFd, OwnedFd};

        if std::env::var_os("KIDO_NO_GUEST_DMABUF").is_some() {
            return None;
        }
        if Self::shmem_thp_bug_active() {
            eprintln!(
                "kido-vmm: disabling guest-GPA udmabuf: Linux shmem THP mode risks udmabuf folio scatterlist corruption"
            );
            return None;
        }

        let host_page_size = crate::memory::host_page_size() as u64;
        if host_page_size < 4096 || !host_page_size.is_power_of_two() {
            return None;
        }

        let raw_udma = unsafe {
            libc::open(
                c"/dev/udmabuf".as_ptr(),
                libc::O_RDWR | libc::O_CLOEXEC,
            )
        };
        if raw_udma < 0 {
            return None;
        }
        let udmabuf_fd = unsafe { OwnedFd::from_raw_fd(raw_udma) };

        let raw_guard = unsafe {
            libc::syscall(
                libc::SYS_memfd_create,
                c"kido-dmabuf-guard".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            ) as i32
        };
        if raw_guard < 0 {
            return None;
        }
        let zero_guard_fd = unsafe { OwnedFd::from_raw_fd(raw_guard) };
        if unsafe { libc::ftruncate(raw_guard, host_page_size as libc::off_t) } != 0 {
            return None;
        }
        if unsafe { libc::fcntl(raw_guard, libc::F_ADD_SEALS, libc::F_SEAL_SHRINK) } != 0 {
            return None;
        }

        Self::warn_small_sysfs_limits();

        Some(Arc::new(Self {
            udmabuf_fd,
            zero_guard_fd,
            host_page_size,
        }))
    }

    fn shmem_thp_bug_active() -> bool {
        let Ok(mode) = std::fs::read_to_string("/sys/kernel/mm/transparent_hugepage/shmem_enabled")
        else {
            return false;
        };
        if !is_shmem_thp_enabled_mode(&mode) {
            return false;
        }
        let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
        if unsafe { libc::uname(&mut uts) } != 0 {
            return false;
        }
        let rel = unsafe { std::ffi::CStr::from_ptr(uts.release.as_ptr()) }.to_string_lossy();
        is_shmem_thp_udmabuf_bug_kernel(&rel)
    }

    fn warn_small_sysfs_limits() {
        let size_mb = std::fs::read_to_string("/sys/module/udmabuf/parameters/size_limit_mb")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        let list_lim = std::fs::read_to_string("/sys/module/udmabuf/parameters/list_limit")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        if size_mb.is_some_and(|v| v < 1024) || list_lim.is_some_and(|v| v < 8192) {
            eprintln!(
                "kido-vmm: note: /sys/module/udmabuf/parameters size_limit_mb={} list_limit={} (recommend >=1024 and >=8192 for large guest-GPA zero-copy buffers)",
                size_mb.map_or_else(|| "?".to_string(), |v| v.to_string()),
                list_lim.map_or_else(|| "?".to_string(), |v| v.to_string()),
            );
        }
    }

    pub(super) fn host_page_size(&self) -> u64 {
        self.host_page_size
    }

    pub(super) fn create_dmabuf(
        &self,
        guest_memfd: std::os::unix::io::RawFd,
        slices: &[(u64, u64)],
        guard_bytes: u64,
    ) -> Result<std::os::unix::io::OwnedFd, i32> {
        use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

        if slices.is_empty() || slices.len() > KMTL_MAX_GUEST_DMABUF_EXTENTS as usize {
            return Err(libc::EINVAL);
        }
        let guard_pages = if guard_bytes > 0 {
            guard_bytes.div_ceil(self.host_page_size) as usize
        } else {
            0
        };
        let total_items = slices.len().checked_add(guard_pages).ok_or(libc::EINVAL)?;
        if total_items > (KMTL_MAX_GUEST_DMABUF_EXTENTS as usize) + 16 {
            return Err(libc::EINVAL);
        }

        #[repr(C)]
        struct UdmabufCreateItem {
            memfd: u32,
            pad: u32,
            offset: u64,
            size: u64,
        }

        // Pack udmabuf_create_list (8B header) + total_items * 24B into an 8B-aligned Vec<u64>.
        let total_bytes = 8usize
            .checked_add(
                total_items
                    .checked_mul(std::mem::size_of::<UdmabufCreateItem>())
                    .ok_or(libc::EINVAL)?,
            )
            .ok_or(libc::EINVAL)?;
        let mut raw_buf = vec![0u64; total_bytes / 8];
        let hdr_ptr = raw_buf.as_mut_ptr().cast::<u32>();
        unsafe {
            *hdr_ptr = Self::UDMABUF_FLAGS_CLOEXEC;
            *hdr_ptr.add(1) = total_items as u32;
            let items_ptr = raw_buf
                .as_mut_ptr()
                .cast::<u8>()
                .add(8)
                .cast::<UdmabufCreateItem>();
            for (i, &(off, len)) in slices.iter().enumerate() {
                std::ptr::write(
                    items_ptr.add(i),
                    UdmabufCreateItem {
                        memfd: guest_memfd as u32,
                        pad: 0,
                        offset: off,
                        size: len,
                    },
                );
            }
            let guard_fd = self.zero_guard_fd.as_raw_fd() as u32;
            for g in 0..guard_pages {
                std::ptr::write(
                    items_ptr.add(slices.len() + g),
                    UdmabufCreateItem {
                        memfd: guard_fd,
                        pad: 0,
                        offset: 0,
                        size: self.host_page_size,
                    },
                );
            }
        }

        let dfd = unsafe {
            libc::ioctl(
                self.udmabuf_fd.as_raw_fd(),
                Self::UDMABUF_CREATE_LIST as _,
                raw_buf.as_ptr(),
            )
        };
        if dfd < 0 {
            let errno = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EINVAL);
            return Err(errno);
        }
        Ok(unsafe { OwnedFd::from_raw_fd(dfd) })
    }
}

/// Returns true when `/sys/kernel/mm/transparent_hugepage/shmem_enabled` permits
/// implicit shmem huge-folio allocation on unpopulated memfd ranges (`[always]`,
/// `[within_size]`, or `[force]`).
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(super) fn is_shmem_thp_enabled_mode(mode: &str) -> bool {
    mode.contains("[always]") || mode.contains("[within_size]") || mode.contains("[force]")
}

/// Returns true for Linux kernel releases affected by the `udmabuf` 2 MiB shmem
/// THP folio scatterlist bug (`6.11..=7.1`, fixed in 7.2 commit `5bf888673e0d`).
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(super) fn is_shmem_thp_udmabuf_bug_kernel(release: &str) -> bool {
    let mut parts = release.split('.');
    let Some(major) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let Some(minor) = parts.next().and_then(|s| {
        s.split(|c: char| !c.is_ascii_digit())
            .next()
            .and_then(|d| d.parse::<u32>().ok())
    }) else {
        return false;
    };
    (major == 6 && minor >= 11) || (major == 7 && minor <= 1)
}

#[cfg(not(target_os = "linux"))]
pub(super) struct GuestUdmabufContext;

#[cfg(not(target_os = "linux"))]
impl GuestUdmabufContext {
    pub(super) fn try_open() -> Option<Arc<Self>> {
        None
    }
}
