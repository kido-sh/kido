use std::fmt;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::Path;
use std::ptr::{self, NonNull};
#[cfg(test)]
use std::sync::atomic::AtomicU64 as TestAtomicU64;
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering};

use crate::snapshot::HotPageExtent;
use crate::virtio::cow::IsolationProfile;

pub const RAM_BASE: u64 = 0x4000_0000;
pub const MIN_RAM_SIZE: usize = 256 * 1024 * 1024;
pub const MAX_RAM_SIZE: usize = (crate::boot::PCIE_ECAM_HIGH_BASE - RAM_BASE) as usize;
pub const DEFAULT_SLOT_MAX_RAM_MIB: usize = 8192;
pub const MIN_HOST_PAGE_SIZE: usize = 4096;
pub const MAX_HOST_PAGE_SIZE: usize = 65536;

/// Returns the active host OS page size (`sysconf(_SC_PAGESIZE)`), falling back
/// to 4 KiB if the query fails or returns an invalid value.
#[inline]
pub fn host_page_size() -> usize {
    crate::snapshot::current_host_page_size() as usize
}

/// Validates that a guest RAM `(base, size)` region is aligned to `page_size`
/// and does not overflow `u64`.
pub fn validate_ram_region(base: u64, size: usize, page_size: usize) -> Result<(), MemError> {
    if page_size < MIN_HOST_PAGE_SIZE || !page_size.is_power_of_two() {
        return Err(MemError::Misaligned {
            gpa: base,
            align: MIN_HOST_PAGE_SIZE,
        });
    }
    let mask = (page_size - 1) as u64;
    if (base & mask) != 0 {
        return Err(MemError::Misaligned {
            gpa: base,
            align: page_size,
        });
    }
    if size == 0 || (size & (page_size - 1)) != 0 || base.checked_add(size as u64).is_none() {
        return Err(MemError::OutOfBounds { gpa: base, len: size });
    }
    Ok(())
}

#[cfg(target_os = "linux")]
const LINUX_MADV_POPULATE_READ: libc::c_int = 22;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryMappingOptions {
    pub hugepages: bool,
    pub isolation: IsolationProfile,
}

impl MemoryMappingOptions {
    pub fn cold_boot(isolation: IsolationProfile) -> Self {
        Self {
            hugepages: true,
            isolation,
        }
    }

    pub fn fork_restore(hugepages: bool, isolation: IsolationProfile) -> Self {
        Self {
            hugepages,
            isolation,
        }
    }
}

fn apply_memory_madvise(raw: *mut libc::c_void, size: usize, opts: MemoryMappingOptions) {
    #[cfg(target_os = "linux")]
    unsafe {
        if opts.hugepages {
            libc::madvise(raw, size, libc::MADV_HUGEPAGE);
        } else {
            libc::madvise(raw, size, libc::MADV_NOHUGEPAGE);
        }
        if opts.isolation == IsolationProfile::Strict {
            libc::madvise(raw, size, libc::MADV_UNMERGEABLE);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (raw, size, opts);
    }
}

/// Pre-reserved `PROT_NONE` virtual address hole (0 bytes RSS) used by `kido-vmm --slot-wait`.
/// Atomically overwritten via `MAP_FIXED | MAP_PRIVATE` on snapshot claim.
pub struct ReservedMemory {
    base: u64,
    ptr: NonNull<u8>,
    len: usize,
}

unsafe impl Send for ReservedMemory {}
unsafe impl Sync for ReservedMemory {}

impl ReservedMemory {
    pub fn reserve(base: u64, size: usize) -> Result<Self, MemError> {
        validate_ram_region(base, size, host_page_size())?;
        #[cfg(target_os = "linux")]
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE;
        #[cfg(not(target_os = "linux"))]
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;

        let raw = unsafe { libc::mmap(ptr::null_mut(), size, libc::PROT_NONE, flags, -1, 0) };
        if raw == libc::MAP_FAILED {
            let errno = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::ENOMEM);
            return Err(MemError::AllocFailed(errno));
        }
        let ptr = NonNull::new(raw.cast::<u8>()).ok_or(MemError::AllocFailed(libc::ENOMEM))?;
        Ok(Self {
            base,
            ptr,
            len: size,
        })
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Atomically maps `ram_fd` into the reserved hole with `MAP_FIXED | MAP_PRIVATE`
    /// and releases any unused trailing virtual address space.
    pub fn map_private_fixed(
        self,
        ram_fd: RawFd,
        ram_size: usize,
        opts: MemoryMappingOptions,
    ) -> Result<GuestMemory, String> {
        let page = host_page_size();
        if ram_size == 0 || (ram_size & (page - 1)) != 0 {
            return Err(format!(
                "invalid snapshot RAM size {ram_size:#x} (must be {page}-byte aligned)"
            ));
        }
        if ram_size > self.len {
            return Err(format!(
                "snapshot RAM size {ram_size:#x} exceeds reserved slot VA hole {:#x}",
                self.len
            ));
        }
        let target = self.ptr.as_ptr().cast::<libc::c_void>();
        let raw = unsafe {
            libc::mmap(
                target,
                ram_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_FIXED,
                ram_fd,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            let err = io::Error::last_os_error();
            return Err(format!(
                "mmap(MAP_FIXED|MAP_PRIVATE) snapshot RAM ({ram_size} bytes): {err}"
            ));
        }
        apply_memory_madvise(raw, ram_size, opts);

        let base = self.base;
        let ptr = self.ptr;
        let total_len = self.len;
        // Disarm ReservedMemory Drop before unmapping the unused tail.
        std::mem::forget(self);
        if total_len > ram_size {
            unsafe {
                libc::munmap(
                    ptr.as_ptr().add(ram_size).cast::<libc::c_void>(),
                    total_len - ram_size,
                );
            }
        }
        Ok(GuestMemory {
            base,
            ptr,
            len: ram_size,
            hole: None,
        })
    }
}

impl Drop for ReservedMemory {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.ptr.as_ptr().cast::<libc::c_void>(), self.len);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemError {
    OutOfBounds { gpa: u64, len: usize },
    Misaligned { gpa: u64, align: usize },
    AllocFailed(i32),
    Io(i32),
}

impl fmt::Display for MemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MemError::OutOfBounds { gpa, len } => {
                write!(f, "guest memory out of bounds: gpa={gpa:#x} len={len:#x}")
            }
            MemError::Misaligned { gpa, align } => {
                write!(f, "guest memory misaligned: gpa={gpa:#x} align={align}")
            }
            MemError::AllocFailed(errno) => {
                write!(f, "guest memory mmap failed: errno={errno}")
            }
            MemError::Io(errno) => {
                write!(f, "guest memory I/O failed: errno={errno}")
            }
        }
    }
}

impl std::error::Error for MemError {}

pub struct GuestMemory {
    base: u64,
    ptr: NonNull<u8>,
    len: usize,
    hole: Option<(u64, u64)>,
}

unsafe impl Send for GuestMemory {}
unsafe impl Sync for GuestMemory {}

impl GuestMemory {
    #[cfg(test)]
    pub fn allocate(base: u64, size: usize) -> Result<Self, MemError> {
        Self::allocate_with_options(
            base,
            size,
            MemoryMappingOptions::cold_boot(IsolationProfile::Standard),
        )
    }

    pub fn allocate_with_options(
        base: u64,
        size: usize,
        opts: MemoryMappingOptions,
    ) -> Result<Self, MemError> {
        validate_ram_region(base, size, host_page_size())?;

        #[cfg(target_os = "linux")]
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE;
        #[cfg(not(target_os = "linux"))]
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;

        let raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                flags,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            let errno = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::ENOMEM);
            return Err(MemError::AllocFailed(errno));
        }

        apply_memory_madvise(raw, size, opts);

        let ptr = NonNull::new(raw.cast::<u8>()).ok_or(MemError::AllocFailed(libc::ENOMEM))?;
        Ok(Self {
            base,
            ptr,
            len: size,
            hole: None,
        })
    }

    /// Maps an existing snapshot RAM file with `MAP_PRIVATE` so unmodified
    /// guest RAM pages are shared with hardware Copy-on-Write across forks.
    #[cfg(test)]
    pub fn map_private_file(base: u64, path: &Path, expected_size: usize) -> Result<Self, String> {
        Self::map_private_file_with_options(
            base,
            path,
            expected_size,
            MemoryMappingOptions::fork_restore(false, IsolationProfile::Standard),
        )
    }

    #[cfg(test)]
    pub fn map_private_file_with_options(
        base: u64,
        path: &Path,
        expected_size: usize,
        opts: MemoryMappingOptions,
    ) -> Result<Self, String> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|e| format!("open snapshot RAM '{}': {e}", path.display()))?;
        Self::map_private_opened_file(base, &file, expected_size, opts)
    }

    pub fn map_private_opened_file(
        base: u64,
        file: &File,
        expected_size: usize,
        opts: MemoryMappingOptions,
    ) -> Result<Self, String> {
        let page = host_page_size();
        if let Err(err) = validate_ram_region(base, expected_size, page) {
            return Err(match err {
                MemError::Misaligned { gpa, align } => {
                    format!("guest memory base {gpa:#x} is not {align}-byte aligned")
                }
                _ => format!("guest memory size {expected_size:#x} at {base:#x} is invalid"),
            });
        }
        let meta = file
            .metadata()
            .map_err(|e| format!("stat snapshot RAM: {e}"))?;
        if !meta.is_file() {
            return Err("snapshot RAM is not a regular file".to_string());
        }
        if meta.len() != expected_size as u64 {
            return Err(format!(
                "snapshot RAM length {} does not match expected {expected_size}",
                meta.len()
            ));
        }

        let raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                expected_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            let err = io::Error::last_os_error();
            return Err(format!("mmap snapshot RAM ({expected_size} bytes): {err}"));
        }
        apply_memory_madvise(raw, expected_size, opts);
        let ptr = NonNull::new(raw.cast::<u8>())
            .ok_or_else(|| "mmap snapshot RAM returned null".to_string())?;
        Ok(Self {
            base,
            ptr,
            len: expected_size,
            hole: None,
        })
    }

    /// Prefetches hot working-set extents into host page tables via `MADV_POPULATE_READ`
    /// (Linux 5.14+). Silently ignores `EINVAL` on older kernels.
    pub fn prefetch_hot_extents(&self, extents: &[HotPageExtent]) {
        #[cfg(target_os = "linux")]
        {
            let host_ps = host_page_size();
            for ext in extents {
                let Ok(off) = usize::try_from(ext.offset) else {
                    continue;
                };
                let Ok(len) = usize::try_from(ext.len) else {
                    continue;
                };
                if let Some(end) = off.checked_add(len).filter(|&e| e <= self.len) {
                    let aligned_off = off & !(host_ps - 1);
                    let aligned_len = end - aligned_off;
                    if aligned_len == 0 {
                        continue;
                    }
                    unsafe {
                        let rc = libc::madvise(
                            self.ptr.as_ptr().add(aligned_off).cast::<libc::c_void>(),
                            aligned_len,
                            LINUX_MADV_POPULATE_READ,
                        );
                        if rc != 0 {
                            let err = io::Error::last_os_error().raw_os_error();
                            if err == Some(libc::EINVAL) {
                                // Kernel does not support MADV_POPULATE_READ; stop trying.
                                break;
                            }
                        }
                    }
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = extents;
        }
    }

    /// Collects resident / active working-set extents up to `max_bytes` (e.g. 16 MiB)
    /// for writing `hotset.bin` during snapshot creation.
    pub fn collect_hot_extents(&self, max_bytes: usize, max_extents: usize) -> Vec<HotPageExtent> {
        let host_ps = host_page_size();
        if self.len < host_ps || max_bytes < host_ps || max_extents == 0 {
            return Vec::new();
        }
        let total_pages = self.len / host_ps;
        let max_pages = max_bytes / host_ps;
        let mut extents: Vec<HotPageExtent> = Vec::new();
        let mut budget_pages = 0usize;

        #[cfg(target_os = "linux")]
        {
            let mut vec = vec![0u8; total_pages];
            let rc = unsafe {
                libc::mincore(
                    self.ptr.as_ptr().cast::<libc::c_void>(),
                    total_pages * host_ps,
                    vec.as_mut_ptr(),
                )
            };
            if rc == 0 {
                let mut run_start: Option<usize> = None;
                for (i, &resident) in vec.iter().enumerate() {
                    if (resident & 1) != 0 && budget_pages < max_pages {
                        if run_start.is_none() {
                            run_start = Some(i * host_ps);
                        }
                        budget_pages += 1;
                    } else if let Some(s) = run_start.take() {
                        let end = (i * host_ps).min(self.len);
                        if end > s {
                            extents.push(HotPageExtent {
                                offset: s as u64,
                                len: (end - s) as u64,
                            });
                            if extents.len() >= max_extents || budget_pages >= max_pages {
                                return extents;
                            }
                        }
                    }
                }
                if let Some(s) = run_start {
                    let max_end = s.saturating_add(max_bytes);
                    let end = (total_pages * host_ps).min(self.len).min(max_end);
                    if end > s && extents.len() < max_extents {
                        extents.push(HotPageExtent {
                            offset: s as u64,
                            len: (end - s) as u64,
                        });
                    }
                }
                return extents;
            }
        }

        // Portable fallback: scan non-zero host pages.
        let base_ptr = self.ptr.as_ptr();
        let mut run_start: Option<usize> = None;
        for page_idx in 0..total_pages {
            let off = page_idx * host_ps;
            let words = unsafe {
                std::slice::from_raw_parts(base_ptr.add(off).cast::<u64>(), host_ps / 8)
            };
            let is_nonzero = words.iter().any(|&w| w != 0);
            if is_nonzero && budget_pages < max_pages {
                if run_start.is_none() {
                    run_start = Some(off);
                }
                budget_pages += 1;
            } else if let Some(s) = run_start.take() {
                extents.push(HotPageExtent {
                    offset: s as u64,
                    len: (off - s) as u64,
                });
                if extents.len() >= max_extents || budget_pages >= max_pages {
                    return extents;
                }
            }
        }
        if let Some(s) = run_start {
            let end = total_pages * host_ps;
            if end > s && extents.len() < max_extents {
                extents.push(HotPageExtent {
                    offset: s as u64,
                    len: (end - s) as u64,
                });
            }
        }
        extents
    }

    /// Saves guest RAM as a sparse file, skipping all-zero host pages.
    /// Caller must ensure all vCPUs and DMA writers are paused.
    /// Returns the number of non-zero host pages written.
    pub fn save_sparse(&self, path: &Path) -> Result<u64, String> {
        let page = host_page_size();
        const MAX_BATCH: usize = 2 * 1024 * 1024;

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("create snapshot RAM '{}': {e}", path.display()))?;

        let cleanup = |err: String| -> String {
            let _ = std::fs::remove_file(path);
            err
        };

        if let Err(e) = file.set_len(self.len as u64) {
            return Err(cleanup(format!(
                "truncate snapshot RAM '{}' to {}: {e}",
                path.display(),
                self.len
            )));
        }

        let total_pages = self.len / page;
        let base_ptr = self.ptr.as_ptr();
        let mut nonzero_pages = 0u64;
        let mut run_start: Option<usize> = None;
        let mut page_idx = 0usize;

        let write_run = |start_page: usize, end_page: usize| -> Result<(), String> {
            let mut off = start_page * page;
            let end = end_page * page;
            while off < end {
                let chunk = (end - off).min(MAX_BATCH);
                let slice = unsafe { std::slice::from_raw_parts(base_ptr.add(off), chunk) };
                let mut written = 0usize;
                while written < slice.len() {
                    match file.write_at(&slice[written..], (off + written) as u64) {
                        Ok(0) => {
                            return Err(format!(
                                "short write to snapshot RAM '{}' at offset {:#x}",
                                path.display(),
                                off + written
                            ));
                        }
                        Ok(n) => written += n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => {
                            return Err(format!(
                                "write snapshot RAM '{}' at offset {:#x}: {e}",
                                path.display(),
                                off + written
                            ));
                        }
                    }
                }
                off += chunk;
            }
            Ok(())
        };

        while page_idx < total_pages {
            let off = page_idx * page;
            let words = unsafe {
                std::slice::from_raw_parts(base_ptr.add(off).cast::<u64>(), page / 8)
            };
            let is_zero = words.iter().all(|&w| w == 0);
            if !is_zero {
                nonzero_pages += 1;
                if run_start.is_none() {
                    run_start = Some(page_idx);
                } else if let Some(s) = run_start {
                    if (page_idx - s) * page >= MAX_BATCH {
                        if let Err(e) = write_run(s, page_idx) {
                            return Err(cleanup(e));
                        }
                        run_start = Some(page_idx);
                    }
                }
            } else if let Some(s) = run_start.take() {
                if let Err(e) = write_run(s, page_idx) {
                    return Err(cleanup(e));
                }
            }
            page_idx += 1;
        }
        if let Some(s) = run_start {
            if let Err(e) = write_run(s, total_pages) {
                return Err(cleanup(e));
            }
        }
        if let Err(e) = file.sync_all() {
            return Err(cleanup(format!(
                "sync snapshot RAM '{}': {e}",
                path.display()
            )));
        }
        Ok(nonzero_pages)
    }

    #[cfg(test)]
    pub fn from_vec(base: u64, buf: Vec<u8>) -> Self {
        let page = host_page_size();
        let alloc_len = buf.len().max(page).next_multiple_of(page);
        let mem = Self::allocate(base, alloc_len).expect("allocate test GuestMemory");
        mem.write_slice(base, &buf).unwrap();
        mem
    }

    /// Configures a guest physical MMIO hole (e.g. x86_64 PCI hole at 3..4 GiB).
    /// Backing RAM remains one contiguous buffer; bytes past `hole_start` map at `hole_start + hole_size`.
    #[cfg_attr(not(all(target_os = "linux", target_arch = "x86_64")), allow(dead_code))]
    pub fn with_hole(mut self, hole_start: u64, hole_size: u64) -> Self {
        if hole_size > 0 && hole_start > self.base && hole_start.checked_add(hole_size).is_some() {
            self.hole = Some((hole_start, hole_size));
        }
        self
    }

    /// Returns `(gpa, host_offset, byte_len)` segments for KVM memslot registration.
    #[cfg_attr(not(all(target_os = "linux", target_arch = "x86_64")), allow(dead_code))]
    pub fn regions(&self) -> Vec<(u64, usize, usize)> {
        if let Some((hs, hsz)) = self.hole {
            let low_cap = (hs - self.base) as usize;
            if self.len > low_cap {
                return vec![
                    (self.base, 0, low_cap),
                    (hs + hsz, low_cap, self.len - low_cap),
                ];
            }
        }
        vec![(self.base, 0, self.len)]
    }

    /// Translates a contiguous backing-file offset (e.g. from `hotset.bin`) to guest physical address.
    #[cfg_attr(not(all(target_os = "linux", target_arch = "x86_64")), allow(dead_code))]
    pub fn file_offset_to_gpa(&self, offset: u64) -> Option<u64> {
        if offset >= self.len as u64 {
            return None;
        }
        if let Some((hs, hsz)) = self.hole {
            let low_cap = hs - self.base;
            if offset >= low_cap {
                return (hs + hsz).checked_add(offset - low_cap);
            }
        }
        self.base.checked_add(offset)
    }

    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    #[inline]
    pub fn base(&self) -> u64 {
        self.base
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn end(&self) -> u64 {
        if let Some((hs, hsz)) = self.hole {
            let low_cap = hs - self.base;
            if (self.len as u64) > low_cap {
                return hs + hsz + ((self.len as u64) - low_cap);
            }
        }
        self.base + self.len as u64
    }

    #[inline]
    pub fn host_ptr(&self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    #[inline]
    fn offset_of(&self, gpa: u64, len: usize) -> Result<usize, MemError> {
        let gpa_end = gpa
            .checked_add(len as u64)
            .ok_or(MemError::OutOfBounds { gpa, len })?;
        if let Some((hs, hsz)) = self.hole {
            let low_cap = (hs - self.base).min(self.len as u64);
            let low_end = self.base + low_cap;
            let hole_end = hs + hsz;
            if gpa < hs {
                if gpa < self.base || gpa_end > low_end {
                    return Err(MemError::OutOfBounds { gpa, len });
                }
                return usize::try_from(gpa - self.base)
                    .map_err(|_| MemError::OutOfBounds { gpa, len });
            }
            if gpa >= hole_end && (self.len as u64) > low_cap {
                let high_off = gpa - hole_end;
                let off_u64 = low_cap
                    .checked_add(high_off)
                    .ok_or(MemError::OutOfBounds { gpa, len })?;
                let off =
                    usize::try_from(off_u64).map_err(|_| MemError::OutOfBounds { gpa, len })?;
                let end = off
                    .checked_add(len)
                    .ok_or(MemError::OutOfBounds { gpa, len })?;
                if end > self.len {
                    return Err(MemError::OutOfBounds { gpa, len });
                }
                return Ok(off);
            }
            return Err(MemError::OutOfBounds { gpa, len });
        }
        let off_u64 = gpa
            .checked_sub(self.base)
            .ok_or(MemError::OutOfBounds { gpa, len })?;
        let off = usize::try_from(off_u64).map_err(|_| MemError::OutOfBounds { gpa, len })?;
        let end = off
            .checked_add(len)
            .ok_or(MemError::OutOfBounds { gpa, len })?;
        if end > self.len {
            return Err(MemError::OutOfBounds { gpa, len });
        }
        Ok(off)
    }

    #[inline]
    pub fn validate_range(&self, gpa: u64, len: usize) -> Result<(), MemError> {
        self.offset_of(gpa, len).map(|_| ())
    }

    #[inline]
    fn ptr_at(&self, gpa: u64, len: usize) -> Result<*mut u8, MemError> {
        let off = self.offset_of(gpa, len)?;
        Ok(unsafe { self.ptr.as_ptr().add(off) })
    }

    pub fn write_slice(&self, gpa: u64, src: &[u8]) -> Result<(), MemError> {
        let dst = self.ptr_at(gpa, src.len())?;
        let mut i = 0usize;
        let len = src.len();
        while i < len && (((dst as usize) + i) & 7) != 0 {
            unsafe {
                (*(dst.add(i) as *const AtomicU8)).store(src[i], Ordering::Relaxed);
            }
            i += 1;
        }
        while i + 8 <= len {
            let word = u64::from_ne_bytes(src[i..i + 8].try_into().unwrap());
            unsafe {
                (*(dst.add(i) as *const AtomicU64)).store(word, Ordering::Relaxed);
            }
            i += 8;
        }
        while i < len {
            unsafe {
                (*(dst.add(i) as *const AtomicU8)).store(src[i], Ordering::Relaxed);
            }
            i += 1;
        }
        Ok(())
    }

    pub fn read_slice(&self, gpa: u64, dst: &mut [u8]) -> Result<(), MemError> {
        let src = self.ptr_at(gpa, dst.len())?;
        let mut i = 0usize;
        let len = dst.len();
        while i < len && (((src as usize) + i) & 7) != 0 {
            dst[i] = unsafe { (*(src.add(i) as *const AtomicU8)).load(Ordering::Relaxed) };
            i += 1;
        }
        while i + 8 <= len {
            let word = unsafe { (*(src.add(i) as *const AtomicU64)).load(Ordering::Relaxed) };
            dst[i..i + 8].copy_from_slice(&word.to_ne_bytes());
            i += 8;
        }
        while i < len {
            dst[i] = unsafe { (*(src.add(i) as *const AtomicU8)).load(Ordering::Relaxed) };
            i += 1;
        }
        Ok(())
    }

    pub fn zero_range(&self, gpa: u64, len: usize) -> Result<(), MemError> {
        let dst = self.ptr_at(gpa, len)?;
        let mut i = 0usize;
        while i < len && (((dst as usize) + i) & 7) != 0 {
            unsafe {
                (*(dst.add(i) as *const AtomicU8)).store(0, Ordering::Relaxed);
            }
            i += 1;
        }
        while i + 8 <= len {
            unsafe {
                (*(dst.add(i) as *const AtomicU64)).store(0, Ordering::Relaxed);
            }
            i += 8;
        }
        while i < len {
            unsafe {
                (*(dst.add(i) as *const AtomicU8)).store(0, Ordering::Relaxed);
            }
            i += 1;
        }
        Ok(())
    }

    #[cfg(test)]
    #[inline]
    pub fn read_u8(&self, gpa: u64) -> Result<u8, MemError> {
        let p = self.ptr_at(gpa, 1)? as *const AtomicU8;
        Ok(unsafe { (*p).load(Ordering::Relaxed) })
    }

    #[inline]
    pub fn write_u8(&self, gpa: u64, val: u8) -> Result<(), MemError> {
        let p = self.ptr_at(gpa, 1)? as *const AtomicU8;
        unsafe { (*p).store(val, Ordering::Relaxed) };
        Ok(())
    }

    #[inline]
    pub fn load_u16_le(&self, gpa: u64, order: Ordering) -> Result<u16, MemError> {
        if (gpa & 1) != 0 {
            return Err(MemError::Misaligned { gpa, align: 2 });
        }
        let raw = self.ptr_at(gpa, 2)?;
        if ((raw as usize) & 1) != 0 {
            return Err(MemError::Misaligned { gpa, align: 2 });
        }
        let p = raw as *const AtomicU16;
        Ok(u16::from_le(unsafe { (*p).load(order) }))
    }

    #[inline]
    pub fn store_u16_le(&self, gpa: u64, val: u16, order: Ordering) -> Result<(), MemError> {
        if (gpa & 1) != 0 {
            return Err(MemError::Misaligned { gpa, align: 2 });
        }
        let raw = self.ptr_at(gpa, 2)?;
        if ((raw as usize) & 1) != 0 {
            return Err(MemError::Misaligned { gpa, align: 2 });
        }
        let p = raw as *const AtomicU16;
        unsafe { (*p).store(val.to_le(), order) };
        Ok(())
    }

    #[cfg(test)]
    #[inline]
    pub fn load_u32_le(&self, gpa: u64, order: Ordering) -> Result<u32, MemError> {
        if (gpa & 3) != 0 {
            return Err(MemError::Misaligned { gpa, align: 4 });
        }
        let raw = self.ptr_at(gpa, 4)?;
        if ((raw as usize) & 3) != 0 {
            return Err(MemError::Misaligned { gpa, align: 4 });
        }
        let p = raw as *const AtomicU32;
        Ok(u32::from_le(unsafe { (*p).load(order) }))
    }

    #[inline]
    pub fn store_u32_le(&self, gpa: u64, val: u32, order: Ordering) -> Result<(), MemError> {
        if (gpa & 3) != 0 {
            return Err(MemError::Misaligned { gpa, align: 4 });
        }
        let raw = self.ptr_at(gpa, 4)?;
        if ((raw as usize) & 3) != 0 {
            return Err(MemError::Misaligned { gpa, align: 4 });
        }
        let p = raw as *const AtomicU32;
        unsafe { (*p).store(val.to_le(), order) };
        Ok(())
    }

    #[cfg(test)]
    #[inline]
    pub fn load_u64_le(&self, gpa: u64, order: Ordering) -> Result<u64, MemError> {
        if (gpa & 7) != 0 {
            return Err(MemError::Misaligned { gpa, align: 8 });
        }
        let raw = self.ptr_at(gpa, 8)?;
        if ((raw as usize) & 7) != 0 {
            return Err(MemError::Misaligned { gpa, align: 8 });
        }
        let p = raw as *const TestAtomicU64;
        Ok(u64::from_le(unsafe { (*p).load(order) }))
    }

    pub fn pread_into_guest(
        &self,
        file: &File,
        file_offset: u64,
        gpa: u64,
        len: usize,
    ) -> Result<usize, MemError> {
        let dst = self.ptr_at(gpa, len)?;
        if len == 0 {
            return Ok(0);
        }
        let fd = file.as_raw_fd();
        let mut done = 0usize;
        while done < len {
            let off = file_offset
                .checked_add(done as u64)
                .and_then(|v| libc::off_t::try_from(v).ok())
                .ok_or(MemError::OutOfBounds { gpa, len })?;
            let n = unsafe {
                libc::pread(
                    fd,
                    dst.add(done).cast::<libc::c_void>(),
                    len - done,
                    off,
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO);
                if err == libc::EINTR {
                    continue;
                }
                return Err(MemError::Io(err));
            }
            if n == 0 {
                return Err(MemError::Io(libc::EIO));
            }
            done += n as usize;
        }
        Ok(done)
    }

    pub fn pwrite_from_guest(
        &self,
        file: &File,
        file_offset: u64,
        gpa: u64,
        len: usize,
    ) -> Result<usize, MemError> {
        let src = self.ptr_at(gpa, len)?;
        if len == 0 {
            return Ok(0);
        }
        let fd = file.as_raw_fd();
        let mut done = 0usize;
        while done < len {
            let off = file_offset
                .checked_add(done as u64)
                .and_then(|v| libc::off_t::try_from(v).ok())
                .ok_or(MemError::OutOfBounds { gpa, len })?;
            let n = unsafe {
                libc::pwrite(
                    fd,
                    src.add(done).cast::<libc::c_void>(),
                    len - done,
                    off,
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO);
                if err == libc::EINTR {
                    continue;
                }
                return Err(MemError::Io(err));
            }
            if n == 0 {
                return Err(MemError::Io(libc::EIO));
            }
            done += n as usize;
        }
        Ok(done)
    }
}

impl Drop for GuestMemory {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.ptr.as_ptr().cast::<libc::c_void>(), self.len);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_and_overflow_rejected() {
        let page = host_page_size();
        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; page]);
        assert!(mem.validate_range(RAM_BASE, page).is_ok());
        assert!(mem.validate_range(RAM_BASE - 1, 1).is_err());
        assert!(mem.validate_range(RAM_BASE + page as u64, 1).is_err());
        assert!(mem.validate_range(RAM_BASE + page as u64 - 96, 100).is_err());
        assert!(mem.validate_range(u64::MAX, 16).is_err());
        assert!(GuestMemory::allocate(RAM_BASE + 1, page).is_err());
        assert!(RAM_BASE + MAX_RAM_SIZE as u64 <= crate::boot::PCIE_ECAM_HIGH_BASE);
    }

    #[test]
    fn page_size_alignment_math_for_4k_16k_and_64k_hosts() {
        for page in [4096usize, 16384, 65536] {
            let p64 = page as u64;
            assert!(validate_ram_region(RAM_BASE, page, page).is_ok());
            assert!(validate_ram_region(RAM_BASE + p64, page * 2, page).is_ok());
            assert_eq!(
                validate_ram_region(RAM_BASE + (p64 / 2), page, page),
                Err(MemError::Misaligned {
                    gpa: RAM_BASE + (p64 / 2),
                    align: page,
                })
            );
            assert_eq!(
                validate_ram_region(RAM_BASE, page / 2, page),
                Err(MemError::OutOfBounds {
                    gpa: RAM_BASE,
                    len: page / 2,
                })
            );
            assert!(validate_ram_region(RAM_BASE, 0, page).is_err());
            assert!(validate_ram_region(u64::MAX - p64 + 1, page * 2, page).is_err());
        }

        // 4 KiB-only alignment must be rejected on 16 KiB and 64 KiB hosts.
        assert_eq!(
            validate_ram_region(RAM_BASE + 4096, 16384, 16384),
            Err(MemError::Misaligned {
                gpa: RAM_BASE + 4096,
                align: 16384,
            })
        );
        assert!(validate_ram_region(RAM_BASE, 4096, 16384).is_err());
        assert_eq!(
            validate_ram_region(RAM_BASE + 16384, 65536, 65536),
            Err(MemError::Misaligned {
                gpa: RAM_BASE + 16384,
                align: 65536,
            })
        );
        assert!(validate_ram_region(RAM_BASE, 16384, 65536).is_err());

        // Host runtime page size itself must be a valid power of two >= 4 KiB.
        let cur = host_page_size();
        assert!(cur >= MIN_HOST_PAGE_SIZE && cur.is_power_of_two());
    }

    #[test]
    fn alignment_and_rw_roundtrip() {
        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 4096]);
        assert!(mem.load_u16_le(RAM_BASE + 1, Ordering::Acquire).is_err());
        assert!(mem.load_u32_le(RAM_BASE + 2, Ordering::Acquire).is_err());
        assert!(mem.load_u64_le(RAM_BASE + 4, Ordering::Acquire).is_err());

        mem.store_u16_le(RAM_BASE + 8, 0x1234, Ordering::Release)
            .unwrap();
        assert_eq!(
            mem.load_u16_le(RAM_BASE + 8, Ordering::Acquire).unwrap(),
            0x1234
        );

        mem.store_u32_le(RAM_BASE + 16, 0xdead_beef, Ordering::Release)
            .unwrap();
        assert_eq!(
            mem.load_u32_le(RAM_BASE + 16, Ordering::Acquire).unwrap(),
            0xdead_beef
        );

        let payload: Vec<u8> = (0u8..37).collect();
        mem.write_slice(RAM_BASE + 3, &payload).unwrap();
        let mut out = vec![0u8; 37];
        mem.read_slice(RAM_BASE + 3, &mut out).unwrap();
        assert_eq!(out, payload);
        mem.zero_range(RAM_BASE + 3, 37).unwrap();
        mem.read_slice(RAM_BASE + 3, &mut out).unwrap();
        assert!(out.iter().all(|&b| b == 0));
    }

    #[test]
    fn reserved_va_hole_map_private_fixed_isolates_forks_and_hot_extents_roundtrip() {
        use std::os::unix::io::AsRawFd;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let ram_path = std::env::temp_dir().join(format!(
            "kido-mem-reserved-{}-{nanos}.bin",
            std::process::id()
        ));

        let src = GuestMemory::allocate_with_options(
            RAM_BASE,
            512 * 1024,
            MemoryMappingOptions::cold_boot(IsolationProfile::Strict),
        )
        .unwrap();
        src.write_slice(RAM_BASE + 0x1000, b"PAGE_ONE_DATA").unwrap();
        src.write_slice(RAM_BASE + 0x4000, b"PAGE_FOUR_DATA").unwrap();
        let hot = src.collect_hot_extents(16 * 1024 * 1024, 4096);
        assert!(!hot.is_empty(), "expected non-empty hot extents");
        src.save_sparse(&ram_path).unwrap();

        let file_a = File::open(&ram_path).unwrap();
        let file_b = File::open(&ram_path).unwrap();
        let hole_a = ReservedMemory::reserve(RAM_BASE, 1024 * 1024).unwrap();
        assert_eq!(hole_a.len(), 1024 * 1024);
        let hole_b = ReservedMemory::reserve(RAM_BASE, 1024 * 1024).unwrap();

        let opts_std = MemoryMappingOptions::fork_restore(false, IsolationProfile::Standard);
        assert!(!opts_std.hugepages);
        let opts_strict = MemoryMappingOptions::fork_restore(true, IsolationProfile::Strict);
        assert!(opts_strict.hugepages);

        let fork_a = hole_a
            .map_private_fixed(file_a.as_raw_fd(), 512 * 1024, opts_std)
            .unwrap();
        let fork_b = hole_b
            .map_private_fixed(file_b.as_raw_fd(), 512 * 1024, opts_strict)
            .unwrap();

        fork_a.prefetch_hot_extents(&hot);

        let mut buf = [0u8; 13];
        fork_a.read_slice(RAM_BASE + 0x1000, &mut buf).unwrap();
        assert_eq!(&buf, b"PAGE_ONE_DATA");
        fork_a.write_slice(RAM_BASE + 0x1000, b"FORK_A_MUTATE").unwrap();

        // Sibling fork B and on-disk ram.bin must never observe fork A's writes.
        fork_b.read_slice(RAM_BASE + 0x1000, &mut buf).unwrap();
        assert_eq!(&buf, b"PAGE_ONE_DATA");

        let disk_bytes = std::fs::read(&ram_path).unwrap();
        assert_eq!(&disk_bytes[0x1000..0x100d], b"PAGE_ONE_DATA");

        // Oversized RAM request exceeding reserved hole must fail cleanly.
        let small_hole = ReservedMemory::reserve(RAM_BASE, 256 * 1024).unwrap();
        assert!(small_hole
            .map_private_fixed(file_b.as_raw_fd(), 512 * 1024, opts_std)
            .is_err());

        let _ = std::fs::remove_file(&ram_path);
    }

    #[test]
    fn guest_memory_with_hole_splits_regions_and_rejects_hole_access() {
        let mem = GuestMemory::allocate(0, 256 * 1024)
            .unwrap()
            .with_hole(128 * 1024, 64 * 1024);
        assert_eq!(
            mem.regions(),
            vec![(0, 0, 128 * 1024), (192 * 1024, 128 * 1024, 128 * 1024)]
        );
        assert_eq!(mem.end(), 320 * 1024);
        assert_eq!(mem.file_offset_to_gpa(0), Some(0));
        assert_eq!(mem.file_offset_to_gpa(128 * 1024), Some(192 * 1024));

        mem.write_slice(0x1000, b"LOW!").unwrap();
        mem.write_slice(192 * 1024 + 0x1000, b"HIGH").unwrap();
        let mut out = [0u8; 4];
        mem.read_slice(0x1000, &mut out).unwrap();
        assert_eq!(&out, b"LOW!");
        mem.read_slice(192 * 1024 + 0x1000, &mut out).unwrap();
        assert_eq!(&out, b"HIGH");

        // Access inside or straddling the hole must fail cleanly.
        assert!(mem.read_slice(128 * 1024, &mut out).is_err());
        assert!(mem.read_slice(128 * 1024 - 2, &mut out).is_err());
        assert!(mem.read_slice(192 * 1024 - 2, &mut out).is_err());
    }
}
