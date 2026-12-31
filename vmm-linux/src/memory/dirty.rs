#[cfg(target_os = "linux")]
use std::io;
#[cfg(target_os = "linux")]
use std::fs::OpenOptions;
#[cfg(target_os = "linux")]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
#[cfg(target_os = "macos")]
use std::os::unix::io::RawFd;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use crate::snapshot::HotPageExtent;

#[cfg(target_os = "linux")]
use super::pread_exact_fd;
use super::{host_page_size, GuestMemory, MIN_HOST_PAGE_SIZE};

pub const SYNC_HOTSET_PREFAULT_MAX_BYTES: usize = 1024 * 1024;

#[cfg(target_os = "linux")]
const LINUX_MADV_POPULATE_READ: libc::c_int = 22;
#[cfg(target_os = "linux")]
const PM_PRESENT: u64 = 1u64 << 63;
#[cfg(target_os = "linux")]
const PM_SWAPPED: u64 = 1u64 << 62;
#[cfg(target_os = "linux")]
const PM_FILE_SHARED: u64 = 1u64 << 61;

#[cfg(target_os = "macos")]
const MAC_F_RDADVISE: libc::c_int = 44;
#[cfg(target_os = "macos")]
const VM_PAGE_PRESENT: i32 = 0x0001;
#[cfg(target_os = "macos")]
const VM_PAGE_DIRTY: i32 = 0x0008;
#[cfg(target_os = "macos")]
const VM_PAGE_PAGED_OUT: i32 = 0x0010;
#[cfg(target_os = "macos")]
const VM_PAGE_EXTERNAL: i32 = 0x0080;
#[cfg(target_os = "macos")]
const VM_QUERY_BATCH: usize = 4096;

/// Lock-free host-DMA dirty page bitmap attached to `GuestMemory`.
///
/// KVM's `KVM_MEM_LOG_DIRTY_PAGES` only tracks guest vCPU EPT/Stage-2 writes and
/// does not observe host-side VirtIO DMA writes into guest RAM. When tracking is
/// disabled (the default), every write incurs only a single relaxed `AtomicBool`
/// load with zero heap allocation. When enabled for live pre-copy migration,
/// writes atomically set page bits with `Release` ordering after writing RAM, and
/// `take_bitmap` atomically swaps words to zero with `AcqRel` ordering strictly
/// before the caller reads guest RAM.
pub struct DmaDirtyTracker {
    enabled: AtomicBool,
    ram_len: usize,
    page_size: usize,
    page_shift: u32,
    num_pages: usize,
    bits: OnceLock<Box<[AtomicU64]>>,
    control_mu: Mutex<()>,
}

impl DmaDirtyTracker {
    pub fn new(ram_len: usize, page_size: usize) -> Self {
        let eff_page = if page_size >= MIN_HOST_PAGE_SIZE && page_size.is_power_of_two() {
            page_size
        } else {
            host_page_size()
        };
        let num_pages = ram_len.div_ceil(eff_page);
        Self {
            enabled: AtomicBool::new(false),
            ram_len,
            page_size: eff_page,
            page_shift: eff_page.trailing_zeros(),
            num_pages,
            bits: OnceLock::new(),
            control_mu: Mutex::new(()),
        }
    }

    #[inline]
    #[allow(dead_code)]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    #[inline]
    #[allow(dead_code)]
    pub fn page_size(&self) -> usize {
        self.page_size
    }

    #[inline]
    #[allow(dead_code)]
    pub fn num_pages(&self) -> usize {
        self.num_pages
    }

    #[inline]
    #[allow(dead_code)]
    pub fn word_count(&self) -> usize {
        self.num_pages.div_ceil(64)
    }

    #[cfg(test)]
    pub fn is_allocated(&self) -> bool {
        self.bits.get().is_some()
    }

    /// Enables host-DMA dirty page tracking. Lazily allocates the atomic bitmap on
    /// first activation and clears any stale bits from prior disabled sessions.
    /// Calling `enable()` while already enabled is an idempotent no-op.
    #[allow(dead_code)]
    pub fn enable(&self) {
        let _guard = self.control_mu.lock().unwrap_or_else(|e| e.into_inner());
        if self.enabled.load(Ordering::Acquire) {
            return;
        }
        let words = self.word_count();
        let bits = self.bits.get_or_init(|| {
            (0..words)
                .map(|_| AtomicU64::new(0))
                .collect::<Vec<_>>()
                .into_boxed_slice()
        });
        for word in bits.iter() {
            word.store(0, Ordering::Relaxed);
        }
        self.enabled.store(true, Ordering::Release);
    }

    /// Disables host-DMA dirty page tracking. Any already-recorded bits remain
    /// drainable via `take_bitmap()` and are wiped on the next `enable()`.
    #[allow(dead_code)]
    pub fn disable(&self) {
        let _guard = self.control_mu.lock().unwrap_or_else(|e| e.into_inner());
        self.enabled.store(false, Ordering::Release);
    }

    /// Atomically swaps every bitmap word to zero (`AcqRel`) and returns the
    /// snapshot of dirty page bits recorded since the previous call. Callers
    /// must invoke this strictly BEFORE reading guest RAM pages.
    #[allow(dead_code)]
    pub fn take_bitmap(&self) -> Vec<u64> {
        let words = self.word_count();
        let Some(bits) = self.bits.get() else {
            return vec![0u64; words];
        };
        let mut out = Vec::with_capacity(bits.len());
        for word in bits.iter() {
            out.push(word.swap(0, Ordering::AcqRel));
        }
        out
    }

    /// Alias for `take_bitmap` used by iterative pre-copy dirty harvest paths.
    #[allow(dead_code)]
    pub fn swap_dirty_pages(&self) -> Vec<u64> {
        self.take_bitmap()
    }

    /// Marks the backing-RAM byte range `[offset, offset + len)` dirty when
    /// tracking is enabled. Must be called AFTER the guest RAM write completes.
    #[inline]
    pub fn mark_range(&self, offset: usize, len: usize) {
        if !self.enabled.load(Ordering::Relaxed) || len == 0 {
            return;
        }
        self.mark_range_slow(offset, len);
    }

    #[cold]
    #[inline(never)]
    fn mark_range_slow(&self, offset: usize, len: usize) {
        let Some(bits) = self.bits.get() else {
            return;
        };
        if offset >= self.ram_len || self.num_pages == 0 {
            return;
        }
        let end = offset.saturating_add(len).min(self.ram_len);
        if end <= offset {
            return;
        }
        let first_page = offset >> self.page_shift;
        let last_page = (end - 1) >> self.page_shift;
        let first_word = first_page >> 6;
        let last_word = last_page >> 6;
        if first_word == last_word {
            let count = (last_page - first_page) + 1;
            let mask = if count == 64 {
                u64::MAX
            } else {
                ((1u64 << count) - 1) << (first_page & 63)
            };
            bits[first_word].fetch_or(mask, Ordering::Release);
        } else {
            let head_mask = u64::MAX << (first_page & 63);
            bits[first_word].fetch_or(head_mask, Ordering::Release);
            for word in &bits[(first_word + 1)..last_word] {
                word.fetch_or(u64::MAX, Ordering::Release);
            }
            let tail_bits = (last_page & 63) + 1;
            let tail_mask = if tail_bits == 64 {
                u64::MAX
            } else {
                (1u64 << tail_bits) - 1
            };
            bits[last_word].fetch_or(tail_mask, Ordering::Release);
        }
    }
}


impl GuestMemory {
    /// Prefetches hot working-set extents into host page tables via `MADV_POPULATE_READ`
    /// (Linux 5.14+). Skipped in `Strict` mode (non-zero pages are already privately
    /// populated) and silently ignores `EINVAL` on older kernels.
    #[allow(dead_code)]
    pub fn prefetch_hot_extents(&self, extents: &[HotPageExtent]) {
        if self.strict {
            return;
        }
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

    /// Synchronously prefaults at most `max_bytes` (typically `SYNC_HOTSET_PREFAULT_MAX_BYTES`,
    /// 1 MiB) of `KIDOHOT1` extents into host page tables, while issuing non-blocking
    /// `MADV_WILLNEED` hints for any remaining tail extents so early post-resume faults stay
    /// minimized without stalling wake latency on multi-megabyte working sets.
    ///
    /// Skipped under `Strict` isolation (anonymous non-zero pages are already populated).
    /// Returns the total number of bytes synchronously prefaulted (`<= max_bytes`).
    pub fn prefault_hotset_sync_bounded(&self, extents: &[HotPageExtent], max_bytes: usize) -> usize {
        if self.strict || extents.is_empty() || max_bytes == 0 {
            return 0;
        }
        let page = host_page_size();
        let (sync_extents, tail_extents) =
            clamp_hot_extents(extents, max_bytes, self.len, page);

        // Warm any tail beyond the synchronous budget asynchronously via MADV_WILLNEED.
        for ext in &tail_extents {
            let off = ext.offset as usize;
            let len = ext.len as usize;
            if len > 0 && off.checked_add(len).is_some_and(|e| e <= self.len) {
                unsafe {
                    let _ = libc::madvise(
                        self.ptr.as_ptr().add(off).cast::<libc::c_void>(),
                        len,
                        libc::MADV_WILLNEED,
                    );
                }
            }
        }

        let mut prefaulted = 0usize;
        #[cfg(target_os = "linux")]
        let mut populate_read_supported = true;

        for ext in &sync_extents {
            let off = ext.offset as usize;
            let len = ext.len as usize;
            if len == 0 || off.checked_add(len).is_none_or(|e| e > self.len) {
                continue;
            }
            let base = unsafe { self.ptr.as_ptr().add(off) };

            #[cfg(target_os = "linux")]
            let mut populated = false;
            #[cfg(target_os = "linux")]
            if populate_read_supported {
                let rc = unsafe {
                    libc::madvise(base.cast::<libc::c_void>(), len, LINUX_MADV_POPULATE_READ)
                };
                if rc == 0 {
                    populated = true;
                } else {
                    let err = io::Error::last_os_error().raw_os_error();
                    if matches!(err, Some(libc::EINVAL | libc::ENOSYS)) {
                        populate_read_supported = false;
                    }
                }
            }

            #[cfg(target_os = "linux")]
            let need_touch = !populated;
            #[cfg(not(target_os = "linux"))]
            let need_touch = true;

            if need_touch {
                unsafe {
                    let _ = libc::madvise(base.cast::<libc::c_void>(), len, libc::MADV_WILLNEED);
                }
                let mut cur = 0usize;
                while cur < len {
                    unsafe {
                        let _ = ptr::read_volatile(base.add(cur));
                    }
                    cur += page;
                }
            }
            prefaulted = prefaulted.saturating_add(len);
        }
        prefaulted
    }

    /// Issues macOS `fcntl(F_RDADVISE)` async clustered read-ahead hints for `hotset.bin`
    /// extents on `ram_fd` before guest execution resumes.
    ///
    /// On APFS, `fclonefileat` creates a fresh vnode whose Unified Buffer Cache starts cold
    /// even when the parent snapshot is resident; `F_RDADVISE` warms the hot working set
    /// asynchronously in ~0.5 ms cold / ~0.02 ms warm instead of stalling on synchronous
    /// 16 KiB demand page faults. Always skipped in `Strict` mode.
    #[cfg(target_os = "macos")]
    pub fn advise_hot_extents_fd(&self, ram_fd: RawFd, extents: &[HotPageExtent]) {
        if self.strict || extents.is_empty() {
            return;
        }
        #[repr(C)]
        struct Radvisory {
            ra_offset: libc::off_t,
            ra_count: libc::c_int,
        }
        let host_ps = host_page_size();
        for ext in extents {
            let Ok(off) = usize::try_from(ext.offset) else {
                continue;
            };
            let Ok(len) = usize::try_from(ext.len) else {
                continue;
            };
            let Some(end) = off.checked_add(len).filter(|&e| e <= self.len) else {
                continue;
            };
            let aligned_off = off & !(host_ps - 1);
            let mut cur = aligned_off;
            while cur < end {
                let chunk = (end - cur).min(i32::MAX as usize);
                let Ok(ra_offset) = libc::off_t::try_from(cur) else {
                    break;
                };
                let mut ra = Radvisory {
                    ra_offset,
                    ra_count: chunk as libc::c_int,
                };
                unsafe {
                    let _ = libc::fcntl(ram_fd, MAC_F_RDADVISE, &mut ra);
                }
                cur += chunk;
            }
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
}

/// Splits `extents` into a page-aligned synchronous prefix strictly bounded by `max_bytes`
/// and any remaining asynchronous tail extents, clamping against `ram_len`.
pub fn clamp_hot_extents(
    extents: &[HotPageExtent],
    max_bytes: usize,
    ram_len: usize,
    page_size: usize,
) -> (Vec<HotPageExtent>, Vec<HotPageExtent>) {
    if page_size < MIN_HOST_PAGE_SIZE || !page_size.is_power_of_two() || ram_len < page_size {
        return (Vec::new(), Vec::new());
    }
    let mask = page_size - 1;
    let budget_aligned = max_bytes & !mask;
    let mut rem_budget = budget_aligned;
    let mut sync_out = Vec::new();
    let mut tail_out = Vec::new();

    for ext in extents {
        let Ok(raw_off) = usize::try_from(ext.offset) else {
            continue;
        };
        let Ok(raw_len) = usize::try_from(ext.len) else {
            continue;
        };
        if raw_len == 0 {
            continue;
        }
        let Some(raw_end) = raw_off.checked_add(raw_len) else {
            continue;
        };
        let aligned_off = raw_off & !mask;
        let aligned_end = (raw_end.saturating_add(mask) & !mask).min(ram_len & !mask);
        if aligned_end <= aligned_off {
            continue;
        }
        let span = aligned_end - aligned_off;
        if rem_budget == 0 {
            tail_out.push(HotPageExtent {
                offset: aligned_off as u64,
                len: span as u64,
            });
            continue;
        }
        let take = span.min(rem_budget);
        if take > 0 {
            sync_out.push(HotPageExtent {
                offset: aligned_off as u64,
                len: take as u64,
            });
            rem_budget -= take;
        }
        if take < span {
            tail_out.push(HotPageExtent {
                offset: (aligned_off + take) as u64,
                len: (span - take) as u64,
            });
        }
    }
    (sync_out, tail_out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PageState {
    Untouched,
    CleanExternal,
    PrivateOrDirty,
}

pub(super) fn query_page_states(ptr: *const u8, total_pages: usize, page: usize) -> Option<Vec<PageState>> {
    if total_pages == 0 {
        return Some(Vec::new());
    }
    #[cfg(target_os = "linux")]
    {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC)
            .open("/proc/self/pagemap")
            .ok()?;
        let base_vpn = (ptr as usize as u64) / (page as u64);
        let mut states = Vec::with_capacity(total_pages);
        let mut buf = vec![0u8; 64 * 1024];
        let mut done_pages = 0usize;
        while done_pages < total_pages {
            let batch_pages = (total_pages - done_pages).min(buf.len() / 8);
            let want_bytes = batch_pages * 8;
            let file_off = base_vpn.checked_add(done_pages as u64)?.checked_mul(8)?;
            pread_exact_fd(file.as_raw_fd(), &mut buf[..want_bytes], file_off).ok()?;
            for chunk in buf[..want_bytes].chunks_exact(8) {
                let entry = u64::from_ne_bytes(chunk.try_into().unwrap());
                let present = (entry & PM_PRESENT) != 0;
                let swapped = (entry & PM_SWAPPED) != 0;
                let file_shared = (entry & PM_FILE_SHARED) != 0;
                let st = if !present && !swapped {
                    PageState::Untouched
                } else if present && !swapped && file_shared {
                    PageState::CleanExternal
                } else {
                    PageState::PrivateOrDirty
                };
                states.push(st);
            }
            done_pages += batch_pages;
        }
        Some(states)
    }

    #[cfg(target_os = "macos")]
    {
        extern "C" {
            static mach_task_self_: u32;
            fn mach_vm_page_range_query(
                target_map: u32,
                address: u64,
                size: u64,
                dispositions: u64,
                dispositions_count: *mut u64,
            ) -> libc::c_int;
        }
        let task = unsafe { mach_task_self_ };
        let mut states = Vec::with_capacity(total_pages);
        let mut disps = vec![0i32; VM_QUERY_BATCH];
        let mut done_pages = 0usize;
        while done_pages < total_pages {
            let batch = (total_pages - done_pages).min(VM_QUERY_BATCH);
            let cur_addr = (ptr as usize as u64).checked_add((done_pages * page) as u64)?;
            let cur_size = (batch * page) as u64;
            let mut count = batch as u64;
            let rc = unsafe {
                mach_vm_page_range_query(
                    task,
                    cur_addr,
                    cur_size,
                    disps.as_mut_ptr() as u64,
                    &mut count,
                )
            };
            if rc != 0 || count == 0 || (count as usize) > batch {
                return None;
            }
            for &d in &disps[..count as usize] {
                let st = if d == 0 {
                    PageState::Untouched
                } else if (d & VM_PAGE_EXTERNAL) != 0
                    && (d & (VM_PAGE_DIRTY | VM_PAGE_PAGED_OUT)) == 0
                {
                    PageState::CleanExternal
                } else if (d & (VM_PAGE_PRESENT | VM_PAGE_PAGED_OUT | VM_PAGE_DIRTY)) == 0 {
                    PageState::Untouched
                } else {
                    PageState::PrivateOrDirty
                };
                states.push(st);
            }
            done_pages += count as usize;
        }
        Some(states)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (ptr, total_pages, page);
        None
    }
}
