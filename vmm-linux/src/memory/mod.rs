use std::fmt;
use std::fs::File;
#[cfg(test)]
use std::fs::OpenOptions;
use std::io;
#[cfg(test)]
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::{AsRawFd, RawFd};
#[cfg(test)]
use std::path::Path;
use std::ptr::{self, NonNull};
#[cfg(test)]
use std::sync::atomic::AtomicU64 as TestAtomicU64;
use std::sync::atomic::{compiler_fence, AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering};

use crate::virtio::cow::IsolationProfile;

mod dirty;
mod snapshot;
mod weave;

#[cfg(test)]
mod tests;

#[allow(unused_imports)]
pub use dirty::{clamp_hot_extents, DmaDirtyTracker, SYNC_HOTSET_PREFAULT_MAX_BYTES};
#[allow(unused_imports)]
pub use snapshot::SaveRamStats;
#[allow(unused_imports)]
pub use weave::{
    build_ram_weave_manifest, RamWeaveAncestor, RamWeaveExtent, RamWeaveManifest,
    RAM_WEAVE_FILE_NAME, RAM_WEAVE_MAGIC, RAM_WEAVE_MAX_ANCESTORS, RAM_WEAVE_MAX_VMAS,
    RAM_WEAVE_MIN_EXTENT_BYTES, RAM_WEAVE_VERSION,
};

pub const RAM_BASE: u64 = 0x4000_0000;
pub const MIN_RAM_SIZE: usize = 256 * 1024 * 1024;
pub const ARM64_40B_MAX_RAM: usize = (crate::boot::PCIE_ECAM_HIGH_BASE - RAM_BASE) as usize;
pub const DEFAULT_SLOT_MAX_RAM_MIB: usize = 65_536;
pub const MAX_HOST_PAGE_SIZE: usize = 65536;
pub const ENV_THP_POLICY: &str = "KIDO_THP";
#[allow(unused_imports)]
pub use kido_vmm::thp_policy::{
    is_udmabuf_shmem_thp_bug_kernel, parse_linux_kernel_release, parse_shmem_enabled_sysfs,
    ShmemThpMode, MIN_HOST_PAGE_SIZE, MIN_UDMABUF_SHMEM_THP_KERNEL,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThpPolicy {
    #[default]
    Auto,
    Always,
    Never,
}

impl ThpPolicy {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "always" => Ok(Self::Always),
            "never" => Ok(Self::Never),
            _ => Err(format!(
                "invalid THP policy '{raw}' (expected auto|always|never)"
            )),
        }
    }

    pub fn resolve(cli: Option<Self>, env_val: Option<&str>) -> Result<Self, String> {
        if let Some(policy) = cli {
            return Ok(policy);
        }
        if let Some(raw) = env_val {
            if !raw.trim().is_empty() {
                return Self::parse(raw);
            }
        }
        Ok(Self::Auto)
    }

    #[allow(dead_code)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Always => "always",
            Self::Never => "never",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostThpEnv {
    pub host_page_size: usize,
    pub kernel_version: Option<(u32, u32)>,
    pub shmem_enabled: ShmemThpMode,
}

impl HostThpEnv {
    #[cfg(target_os = "linux")]
    pub fn probe() -> Self {
        let kernel_version = kido_vmm::thp_policy::probe_host_kernel_version();
        let shmem_enabled =
            std::fs::read_to_string("/sys/kernel/mm/transparent_hugepage/shmem_enabled")
                .ok()
                .map(|s| parse_shmem_enabled_sysfs(&s))
                .unwrap_or(ShmemThpMode::Unavailable);
        Self {
            host_page_size: host_page_size(),
            kernel_version,
            shmem_enabled,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SharedMemfdThpReason {
    HardenedIsolation,
    PolicyNever,
    Non4kHostPageSize,
    UnsupportedKernel,
    UdmabufShmemThpBugKernel,
    ShmemThpUnavailable,
    ShmemThpDenied,
    ShmemThpDisabled,
}

impl SharedMemfdThpReason {
    #[allow(dead_code)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HardenedIsolation => "hardened isolation disables THP",
            Self::PolicyNever => "policy set to never",
            Self::Non4kHostPageSize => "host page size is not 4 KiB",
            Self::UnsupportedKernel => "Linux kernel is older than 6.6 or unknown",
            Self::UdmabufShmemThpBugKernel => {
                "Linux 6.11..=7.1 risks udmabuf 2 MiB shmem THP folio scatterlist corruption"
            }
            Self::ShmemThpUnavailable => "host shmem THP sysfs is unavailable",
            Self::ShmemThpDenied => "host shmem_enabled is deny",
            Self::ShmemThpDisabled => "host shmem_enabled is never",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SharedMemfdThpDecision {
    Hugepage { host_shmem_never: bool },
    NoHugepage(SharedMemfdThpReason),
}

/// Evaluates whether a `SharedMemfd` guest RAM mapping (used for zero-copy
/// `udmabuf` DMA-BUF exports) may safely opt into `MADV_HUGEPAGE`.
pub fn decide_shared_memfd_thp(
    opts: MemoryMappingOptions,
    env: &HostThpEnv,
) -> SharedMemfdThpDecision {
    if opts.isolation.is_hardened() {
        return SharedMemfdThpDecision::NoHugepage(SharedMemfdThpReason::HardenedIsolation);
    }
    if opts.thp == ThpPolicy::Never {
        return SharedMemfdThpDecision::NoHugepage(SharedMemfdThpReason::PolicyNever);
    }
    if env.host_page_size != MIN_HOST_PAGE_SIZE {
        return SharedMemfdThpDecision::NoHugepage(SharedMemfdThpReason::Non4kHostPageSize);
    }
    let Some(kernel_version) = env.kernel_version else {
        return SharedMemfdThpDecision::NoHugepage(SharedMemfdThpReason::UnsupportedKernel);
    };
    if kernel_version < MIN_UDMABUF_SHMEM_THP_KERNEL {
        return SharedMemfdThpDecision::NoHugepage(SharedMemfdThpReason::UnsupportedKernel);
    }
    if is_udmabuf_shmem_thp_bug_kernel(kernel_version) {
        return SharedMemfdThpDecision::NoHugepage(SharedMemfdThpReason::UdmabufShmemThpBugKernel);
    }
    match env.shmem_enabled {
        ShmemThpMode::Unavailable => {
            SharedMemfdThpDecision::NoHugepage(SharedMemfdThpReason::ShmemThpUnavailable)
        }
        ShmemThpMode::Deny => {
            SharedMemfdThpDecision::NoHugepage(SharedMemfdThpReason::ShmemThpDenied)
        }
        ShmemThpMode::Never => match opts.thp {
            ThpPolicy::Always => SharedMemfdThpDecision::Hugepage {
                host_shmem_never: true,
            },
            ThpPolicy::Auto | ThpPolicy::Never => {
                SharedMemfdThpDecision::NoHugepage(SharedMemfdThpReason::ShmemThpDisabled)
            }
        },
        ShmemThpMode::Always
        | ShmemThpMode::WithinSize
        | ShmemThpMode::Advise
        | ShmemThpMode::Force => SharedMemfdThpDecision::Hugepage {
            host_shmem_never: false,
        },
    }
}

#[cfg(target_arch = "x86_64")]
const X86_DEF_PHYS_BITS: u32 = 39;
const X86_PCI_HOLE_START: u64 = 0xc000_0000;
const X86_PCI_HOLE_SIZE: u64 = 0x4000_0000;
const X86_HIGH_RAM_BASE: u64 = X86_PCI_HOLE_START + X86_PCI_HOLE_SIZE;

/// Computes the maximum ARM64 guest RAM size in bytes for a given IPA width.
/// Preserves the legacy 255.25 GiB ceiling on 40-bit IPA hosts and expands
/// up to full IPA headroom (minus ECAM + 512 GiB MMIO64 + low 1 GiB MMIO) on 42..=48-bit hosts.
pub fn arm64_max_ram_for_ipa_bits(ipa_bits: u32) -> usize {
    if ipa_bits < 32 {
        return 0;
    }
    if ipa_bits < 40 {
        let ipa_limit = 1u64 << ipa_bits;
        return usize::try_from(ipa_limit.saturating_sub(RAM_BASE)).unwrap_or(usize::MAX);
    }
    if ipa_bits < 42 {
        return ARM64_40B_MAX_RAM;
    }
    let eff = ipa_bits.min(48);
    let ipa_limit = 1u64 << eff;
    let reserved = crate::boot::PCIE_MMIO64_FULL + crate::boot::PCIE_ECAM_HIGH_SIZE + RAM_BASE;
    usize::try_from(ipa_limit.saturating_sub(reserved)).unwrap_or(usize::MAX)
}

/// Computes the maximum x86_64 guest RAM size in bytes for a given physical address width,
/// accounting for the 1 GiB PCI/MMIO hole at 3 GiB..4 GiB.
pub fn x86_max_ram_for_phys_bits(phys_bits: u32) -> usize {
    if phys_bits < 32 {
        return 0;
    }
    let bits = phys_bits.min(52);
    let max_gpa = 1u64.checked_shl(bits).unwrap_or(u64::MAX);
    let max_bytes = if max_gpa <= X86_PCI_HOLE_START {
        max_gpa
    } else if max_gpa <= X86_HIGH_RAM_BASE {
        X86_PCI_HOLE_START
    } else {
        max_gpa - X86_PCI_HOLE_SIZE
    };
    usize::try_from(max_bytes).unwrap_or(usize::MAX)
}

#[cfg(target_arch = "x86_64")]
#[allow(unused_unsafe)]
pub fn probe_x86_phys_bits() -> u32 {
    let max_ext = unsafe { std::arch::x86_64::__cpuid(0x8000_0000) }.eax;
    if max_ext >= 0x8000_0008 {
        let bits = unsafe { std::arch::x86_64::__cpuid(0x8000_0008) }.eax & 0xff;
        if (36..=52).contains(&bits) {
            return bits;
        }
    }
    X86_DEF_PHYS_BITS
}

/// Probes total physical RAM on the host OS in bytes.
pub fn probe_host_ram_bytes() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        let mut mem: u64 = 0;
        let mut len = std::mem::size_of::<u64>();
        let rc = unsafe {
            libc::sysctlbyname(
                c"hw.memsize".as_ptr(),
                (&mut mem as *mut u64).cast::<libc::c_void>(),
                &mut len,
                ptr::null_mut(),
                0,
            )
        };
        if rc == 0 && mem > 0 {
            Some(mem)
        } else {
            None
        }
    }
    #[cfg(target_os = "linux")]
    {
        let pages = unsafe { libc::sysconf(libc::_SC_PHYS_PAGES) };
        let psize = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if pages > 0 && psize > 0 {
            (pages as u64).checked_mul(psize as u64)
        } else {
            None
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

/// Returns the architecture- and hardware-probed maximum guest RAM size in bytes.
pub fn probe_max_ram_bytes() -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        x86_max_ram_for_phys_bits(probe_x86_phys_bits())
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        arm64_max_ram_for_ipa_bits(crate::hvf::max_ipa_bits())
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        arm64_max_ram_for_ipa_bits(crate::kvm::max_ipa_bits())
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "aarch64"),
    )))]
    {
        ARM64_40B_MAX_RAM
    }
}

/// Computes the default zero-RSS `PROT_NONE` VA reservation ceiling for `--slot-wait`.
pub fn default_slot_max_ram_mib_for(
    host_ram_bytes: Option<u64>,
    arch_max_ram_bytes: usize,
) -> usize {
    let min_mib = MIN_RAM_SIZE >> 20;
    let arch_max_mib = (arch_max_ram_bytes >> 20).max(min_mib);
    let host_mib = host_ram_bytes
        .map(|b| usize::try_from(b >> 20).unwrap_or(usize::MAX))
        .unwrap_or(0);
    DEFAULT_SLOT_MAX_RAM_MIB
        .max(host_mib)
        .clamp(min_mib, arch_max_mib)
}

pub fn default_slot_max_ram_mib() -> usize {
    default_slot_max_ram_mib_for(probe_host_ram_bytes(), probe_max_ram_bytes())
}

const SPARSE_IO_BUF_BYTES: usize = 256 * 1024;

#[cfg(target_os = "linux")]
const LINUX_MADV_WIPEONFORK: libc::c_int = 18;
#[cfg(target_os = "macos")]
const MAC_F_NOCACHE: libc::c_int = 48;

/// Stable inode identity for a regular file descriptor, used to verify backing
/// snapshot immutability before and after incremental delta RAM snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileIdentity {
    pub dev: u64,
    pub ino: u64,
    pub len: u64,
    pub mtime: i64,
    pub mtime_nsec: i64,
}


fn zeroize_volatile(buf: &mut [u8]) {
    let mut ptr = buf.as_mut_ptr();
    let mut rem = buf.len();
    while rem > 0 && (ptr as usize) & 7 != 0 {
        unsafe { ptr::write_volatile(ptr, 0) };
        ptr = unsafe { ptr.add(1) };
        rem -= 1;
    }
    let mut wptr = ptr.cast::<u64>();
    let words = rem / 8;
    for _ in 0..words {
        unsafe { ptr::write_volatile(wptr, 0u64) };
        wptr = unsafe { wptr.add(1) };
    }
    ptr = wptr.cast::<u8>();
    rem &= 7;
    while rem > 0 {
        unsafe { ptr::write_volatile(ptr, 0) };
        ptr = unsafe { ptr.add(1) };
        rem -= 1;
    }
    compiler_fence(Ordering::SeqCst);
}

pub(super) struct ZeroizeBuf(pub(super) Vec<u8>);

impl ZeroizeBuf {
    pub(super) fn new(len: usize) -> Self {
        Self(vec![0u8; len])
    }
}

impl Drop for ZeroizeBuf {
    fn drop(&mut self) {
        zeroize_volatile(&mut self.0);
    }
}

pub(super) struct FdStat {
    pub(super) id: FileIdentity,
    pub(super) uid: u32,
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
    pub(super) nlink: u64,
    pub(super) is_regular: bool,
}

#[allow(clippy::unnecessary_cast)]
pub(super) fn stat_raw_fd(fd: RawFd) -> Result<FdStat, String> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        let err = io::Error::last_os_error();
        return Err(format!("fstat fd {fd}: {err}"));
    }
    let is_regular = (st.st_mode & libc::S_IFMT) == libc::S_IFREG;
    let len = u64::try_from(st.st_size).map_err(|_| "negative file length".to_string())?;
    let id = FileIdentity {
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        len,
        mtime: st.st_mtime as i64,
        mtime_nsec: st.st_mtime_nsec as i64,
    };
    Ok(FdStat {
        id,
        uid: st.st_uid as u32,
        nlink: st.st_nlink as u64,
        is_regular,
    })
}

pub fn file_identity_of_file(file: &File) -> Option<FileIdentity> {
    stat_raw_fd(file.as_raw_fd()).ok().map(|s| s.id)
}

#[inline]
pub(super) fn advise_file_nocache(fd: RawFd) {
    #[cfg(target_os = "macos")]
    unsafe {
        let _ = libc::fcntl(fd, MAC_F_NOCACHE, 1);
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = fd;
    }
}

#[inline]
pub(super) fn advise_file_dontneed(fd: RawFd) {
    #[cfg(target_os = "linux")]
    unsafe {
        let _ = libc::posix_fadvise(fd, 0, 0, libc::POSIX_FADV_DONTNEED);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = fd;
    }
}

pub(super) fn pread_exact_fd(fd: RawFd, mut dst: &mut [u8], mut off: u64) -> Result<(), String> {
    while !dst.is_empty() {
        let off_t = libc::off_t::try_from(off)
            .map_err(|_| format!("snapshot RAM offset {off:#x} overflows off_t"))?;
        let n = unsafe { libc::pread(fd, dst.as_mut_ptr().cast::<libc::c_void>(), dst.len(), off_t) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("pread snapshot RAM at {off:#x}: {err}"));
        }
        if n == 0 {
            return Err(format!(
                "unexpected EOF reading snapshot RAM at offset {off:#x}"
            ));
        }
        let n = n as usize;
        dst = &mut dst[n..];
        off += n as u64;
    }
    Ok(())
}

fn copy_nonzero_pages_from_scratch(
    scratch: &[u8],
    dst_base: *mut u8,
    base_off: usize,
    page: usize,
) {
    let mut rel = 0usize;
    while rel + page <= scratch.len() {
        let chunk = &scratch[rel..rel + page];
        if !page_is_all_zero(chunk) {
            unsafe {
                ptr::copy_nonoverlapping(chunk.as_ptr(), dst_base.add(base_off + rel), page);
            }
        }
        rel += page;
    }
}

fn pread_skip_zeros(
    fd: RawFd,
    dst: *mut u8,
    len: usize,
    start_off: usize,
    page: usize,
    scratch: &mut [u8],
) -> Result<(), String> {
    let mut off = start_off & !(page - 1);
    let step = (scratch.len() / page).max(1) * page;
    while off < len {
        let chunk = (len - off).min(step);
        pread_exact_fd(fd, &mut scratch[..chunk], off as u64)?;
        copy_nonzero_pages_from_scratch(&scratch[..chunk], dst, off, page);
        off += chunk;
    }
    Ok(())
}

struct AdviseDontNeedGuard(RawFd);

impl Drop for AdviseDontNeedGuard {
    fn drop(&mut self) {
        advise_file_dontneed(self.0);
    }
}

/// Copies only allocated non-zero host pages from `fd` into freshly mapped
/// anonymous private memory at `dst..dst+len`, skipping sparse holes via
/// `SEEK_DATA`/`SEEK_HOLE` and skipping zero pages inside data extents so
/// untouched RAM pages never fault into RSS.
fn load_sparse_fd_into_anon(fd: RawFd, dst: *mut u8, len: usize) -> Result<(), String> {
    let page = host_page_size();
    let st = stat_raw_fd(fd)?;
    if !st.is_regular {
        return Err("snapshot RAM is not a regular file".to_string());
    }
    if st.id.len != len as u64 {
        return Err(format!(
            "snapshot RAM length {} does not match expected {len}",
            st.id.len
        ));
    }

    advise_file_nocache(fd);
    let _dontneed_guard = AdviseDontNeedGuard(fd);

    let buf_len = SPARSE_IO_BUF_BYTES.max(page).next_multiple_of(page);
    let mut scratch = ZeroizeBuf::new(buf_len);
    let total = len as u64;
    let mut pos = 0u64;

    while pos < total {
        let pos_off = libc::off_t::try_from(pos)
            .map_err(|_| format!("snapshot RAM offset {pos:#x} overflows off_t"))?;
        let data_start = unsafe { libc::lseek(fd, pos_off, libc::SEEK_DATA) };
        if data_start < 0 {
            let err = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            if err == libc::ENXIO {
                break;
            }
            if matches!(err, libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS) {
                pread_skip_zeros(fd, dst, len, pos as usize, page, &mut scratch.0)?;
                break;
            }
            return Err(format!("lseek(SEEK_DATA) snapshot RAM at {pos:#x}: errno={err}"));
        }
        let data_start = data_start as u64;
        if data_start >= total {
            break;
        }
        let hole_start = unsafe { libc::lseek(fd, data_start as libc::off_t, libc::SEEK_HOLE) };
        let data_end = if hole_start < 0 {
            let err = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            if err == libc::ENXIO {
                total
            } else if matches!(err, libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS) {
                pread_skip_zeros(fd, dst, len, data_start as usize, page, &mut scratch.0)?;
                break;
            } else {
                return Err(format!(
                    "lseek(SEEK_HOLE) snapshot RAM at {data_start:#x}: errno={err}"
                ));
            }
        } else {
            (hole_start as u64).min(total)
        };
        if data_end <= data_start {
            pread_skip_zeros(fd, dst, len, data_start as usize, page, &mut scratch.0)?;
            break;
        }

        // Align [data_start, data_end) outward to host page boundaries so 4 KiB
        // filesystem clusters work cleanly on 16 KiB / 64 KiB host page sizes.
        let copy_start = (data_start as usize) & !(page - 1);
        let copy_end = ((data_end as usize)
            .saturating_add(page - 1)
            & !(page - 1))
            .min(len);
        let mut off = copy_start;
        while off < copy_end {
            let chunk = (copy_end - off).min(scratch.0.len());
            pread_exact_fd(fd, &mut scratch.0[..chunk], off as u64)?;
            copy_nonzero_pages_from_scratch(&scratch.0[..chunk], dst, off, page);
            off += chunk;
        }
        pos = copy_end as u64;
    }

    Ok(())
}

/// Scrubs only resident pages of a strict guest RAM mapping via `mincore` before
/// releasing the pages back to the host OS, avoiding faulting untouched pages.
unsafe fn zeroize_resident_pages(ptr: *mut u8, len: usize) {
    let page = host_page_size();
    if len < page {
        return;
    }
    let total_pages = len / page;
    let mut res = vec![0u8; total_pages];
    let rc = libc::mincore(
        ptr.cast::<libc::c_void>(),
        total_pages * page,
        res.as_mut_ptr().cast(),
    );
    if rc == 0 {
        for (i, &state) in res.iter().enumerate() {
            if (state & 1) != 0 {
                let slice = std::slice::from_raw_parts_mut(ptr.add(i * page), page);
                zeroize_volatile(slice);
            }
        }
    }
    let _ = libc::madvise(ptr.cast::<libc::c_void>(), len, libc::MADV_DONTNEED);
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryMappingOptions {
    pub hugepages: bool,
    pub isolation: IsolationProfile,
    pub shared_memfd: bool,
    pub thp: ThpPolicy,
}

impl MemoryMappingOptions {
    pub fn cold_boot(isolation: IsolationProfile) -> Self {
        Self {
            hugepages: !isolation.is_hardened(),
            isolation,
            shared_memfd: false,
            thp: ThpPolicy::Auto,
        }
    }

    #[allow(dead_code)]
    pub fn with_shared_memfd(mut self, enabled: bool) -> Self {
        self.shared_memfd = enabled;
        self
    }

    #[allow(dead_code)]
    pub fn with_thp(mut self, thp: ThpPolicy) -> Self {
        self.thp = thp;
        match thp {
            ThpPolicy::Always => self.hugepages = !self.isolation.is_hardened(),
            ThpPolicy::Never => self.hugepages = false,
            ThpPolicy::Auto => {}
        }
        self
    }

    pub fn fork_restore(hugepages: bool, isolation: IsolationProfile) -> Self {
        Self {
            hugepages,
            isolation,
            shared_memfd: false,
            thp: if hugepages {
                ThpPolicy::Always
            } else {
                ThpPolicy::Auto
            },
        }
    }
}

const HUGE_PAGE_ALIGN_2M: usize = 2 * 1024 * 1024;

/// Maps guest RAM with a 2 MiB-aligned host virtual address whenever `base` is 2 MiB-aligned
/// and `size >= 2 MiB`. KVM ARM64/x86_64 requires `(hva & (PMD_SIZE - 1)) == (gpa & (PMD_SIZE - 1))`
/// to install 2 MiB Stage-2/EPT block descriptors; an unaligned `mmap` base silently forces
/// KVM to split host 2 MiB THP pages down to 4 KiB Stage-2 PTEs.
fn mmap_guest_ram_aligned_prot(
    base: u64,
    size: usize,
    prot: libc::c_int,
    flags: libc::c_int,
    fd: libc::c_int,
) -> Result<*mut libc::c_void, MemError> {
    let want_2m_align = size >= HUGE_PAGE_ALIGN_2M
        && (base & ((HUGE_PAGE_ALIGN_2M as u64) - 1)) == 0
        && size.checked_add(HUGE_PAGE_ALIGN_2M).is_some();

    if want_2m_align {
        let total = size + HUGE_PAGE_ALIGN_2M;
        let is_anon = fd < 0 && (flags & libc::MAP_ANONYMOUS) != 0;
        if is_anon {
            let raw = unsafe { libc::mmap(ptr::null_mut(), total, prot, flags, -1, 0) };
            if raw != libc::MAP_FAILED {
                let start = raw as usize;
                let aligned = (start + HUGE_PAGE_ALIGN_2M - 1) & !(HUGE_PAGE_ALIGN_2M - 1);
                let lead = aligned - start;
                let trail = (start + total) - (aligned + size);
                unsafe {
                    if lead > 0 {
                        libc::munmap(raw, lead);
                    }
                    if trail > 0 {
                        libc::munmap((aligned + size) as *mut libc::c_void, trail);
                    }
                }
                return Ok(aligned as *mut libc::c_void);
            }
        } else {
            #[cfg(target_os = "linux")]
            let reserve_flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE;
            #[cfg(not(target_os = "linux"))]
            let reserve_flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
            let reserve = unsafe {
                libc::mmap(
                    ptr::null_mut(),
                    total,
                    libc::PROT_NONE,
                    reserve_flags,
                    -1,
                    0,
                )
            };
            if reserve != libc::MAP_FAILED {
                let start = reserve as usize;
                let aligned = (start + HUGE_PAGE_ALIGN_2M - 1) & !(HUGE_PAGE_ALIGN_2M - 1);
                let lead = aligned - start;
                let trail = (start + total) - (aligned + size);
                let mapped = unsafe {
                    libc::mmap(
                        aligned as *mut libc::c_void,
                        size,
                        prot,
                        flags | libc::MAP_FIXED,
                        fd,
                        0,
                    )
                };
                if mapped != libc::MAP_FAILED {
                    unsafe {
                        if lead > 0 {
                            libc::munmap(reserve, lead);
                        }
                        if trail > 0 {
                            libc::munmap((aligned + size) as *mut libc::c_void, trail);
                        }
                    }
                    return Ok(mapped);
                }
                unsafe {
                    libc::munmap(reserve, total);
                }
            }
        }
    }

    let raw = unsafe { libc::mmap(ptr::null_mut(), size, prot, flags, fd, 0) };
    if raw == libc::MAP_FAILED {
        let errno = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::ENOMEM);
        return Err(MemError::AllocFailed(errno));
    }
    Ok(raw)
}

fn mmap_guest_ram_aligned(
    base: u64,
    size: usize,
    flags: libc::c_int,
    fd: libc::c_int,
) -> Result<*mut libc::c_void, MemError> {
    mmap_guest_ram_aligned_prot(base, size, libc::PROT_READ | libc::PROT_WRITE, flags, fd)
}

pub(super) fn apply_memory_madvise(raw: *mut libc::c_void, size: usize, opts: MemoryMappingOptions) {
    #[cfg(target_os = "linux")]
    unsafe {
        if opts.isolation.is_hardened() {
            libc::madvise(raw, size, libc::MADV_NOHUGEPAGE);
            libc::madvise(raw, size, libc::MADV_UNMERGEABLE);
            libc::madvise(raw, size, libc::MADV_DONTDUMP);
            libc::madvise(raw, size, LINUX_MADV_WIPEONFORK);
        } else if opts.thp == ThpPolicy::Never {
            libc::madvise(raw, size, libc::MADV_NOHUGEPAGE);
        } else if opts.hugepages || opts.thp == ThpPolicy::Always {
            libc::madvise(raw, size, libc::MADV_HUGEPAGE);
        } else {
            libc::madvise(raw, size, libc::MADV_NOHUGEPAGE);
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

        let raw = mmap_guest_ram_aligned_prot(base, size, libc::PROT_NONE, flags, -1)?;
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
    /// (or anonymous private memory + sparse `SEEK_DATA` copy in `IsolationProfile::Strict`)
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
        let st = stat_raw_fd(ram_fd)?;
        let file_id = st.id;
        if !st.is_regular {
            return Err("snapshot RAM is not a regular file".to_string());
        }
        if file_id.len != ram_size as u64 {
            return Err(format!(
                "snapshot RAM length {} does not match expected {ram_size}",
                file_id.len
            ));
        }

        let target = self.ptr.as_ptr().cast::<libc::c_void>();
        let strict = opts.isolation.forces_anonymous_ram();
        let backing_file = if strict {
            #[cfg(target_os = "linux")]
            let flags = libc::MAP_PRIVATE
                | libc::MAP_ANONYMOUS
                | libc::MAP_FIXED
                | libc::MAP_NORESERVE;
            #[cfg(not(target_os = "linux"))]
            let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED;

            let raw = unsafe {
                libc::mmap(
                    target,
                    ram_size,
                    libc::PROT_READ | libc::PROT_WRITE,
                    flags,
                    -1,
                    0,
                )
            };
            if raw == libc::MAP_FAILED {
                let err = io::Error::last_os_error();
                return Err(format!(
                    "mmap(MAP_FIXED|MAP_ANONYMOUS) strict snapshot RAM ({ram_size} bytes): {err}"
                ));
            }
            apply_memory_madvise(raw, ram_size, opts);
            // If loading fails, scrub any partially loaded strict pages before Drop unmaps.
            if let Err(e) = load_sparse_fd_into_anon(ram_fd, raw.cast::<u8>(), ram_size) {
                unsafe {
                    zeroize_resident_pages(raw.cast::<u8>(), ram_size);
                }
                return Err(e);
            }
            None
        } else {
            #[cfg(target_os = "linux")]
            let flags = libc::MAP_PRIVATE | libc::MAP_FIXED | libc::MAP_NORESERVE;
            #[cfg(not(target_os = "linux"))]
            let flags = libc::MAP_PRIVATE | libc::MAP_FIXED;

            let raw = unsafe {
                libc::mmap(
                    target,
                    ram_size,
                    libc::PROT_READ | libc::PROT_WRITE,
                    flags,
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
            Some(file_id)
        };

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
            strict,
            backing_kind: if backing_file.is_some() {
                RamBackingKind::FileBacked
            } else {
                RamBackingKind::Anonymous
            },
            backing_file,
            #[cfg(target_os = "linux")]
            shared_memfd: None,
            dma_dirty: DmaDirtyTracker::new(ram_size, page),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum RamBackingKind {
    Anonymous,
    FileBacked,
    SharedMemfd,
}

pub struct GuestMemory {
    pub(super) base: u64,
    pub(super) ptr: NonNull<u8>,
    pub(super) len: usize,
    pub(super) hole: Option<(u64, u64)>,
    pub(super) strict: bool,
    pub(super) backing_kind: RamBackingKind,
    pub(super) backing_file: Option<FileIdentity>,
    #[cfg(target_os = "linux")]
    pub(super) shared_memfd: Option<File>,
    pub(super) dma_dirty: DmaDirtyTracker,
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

        let raw = mmap_guest_ram_aligned(base, size, flags, -1)?;

        apply_memory_madvise(raw, size, opts);

        let ptr = NonNull::new(raw.cast::<u8>()).ok_or(MemError::AllocFailed(libc::ENOMEM))?;
        Ok(Self {
            base,
            ptr,
            len: size,
            hole: None,
            strict: opts.isolation.forces_anonymous_ram(),
            backing_kind: RamBackingKind::Anonymous,
            backing_file: None,
            #[cfg(target_os = "linux")]
            shared_memfd: None,
            dma_dirty: DmaDirtyTracker::new(size, host_page_size()),
        })
    }

    /// Allocates guest RAM for cold boot. On Linux KVM (non-strict) when GPU
    /// zero-copy is enabled via `opts.shared_memfd`, prefers a `MAP_SHARED`
    /// shrink-sealed `memfd` (`RamBackingKind::SharedMemfd`) so host `udmabuf`
    /// can mint zero-copy per-buffer DMA-BUFs directly over guest GPAs,
    /// gracefully falling back to anonymous private RAM if sealing/memfd fails.
    #[allow(dead_code)]
    pub fn allocate_cold_boot(
        base: u64,
        size: usize,
        opts: MemoryMappingOptions,
    ) -> Result<Self, MemError> {
        #[cfg(target_os = "linux")]
        {
            if opts.shared_memfd
                && !opts.isolation.forces_anonymous_ram()
                && std::env::var_os("KIDO_NO_GUEST_MEMFD").is_none()
            {
                if let Ok(mem) = Self::try_allocate_shared_memfd(base, size, opts) {
                    return Ok(mem);
                }
            }
        }
        Self::allocate_with_options(base, size, opts)
    }

    #[cfg(target_os = "linux")]
    pub fn try_allocate_shared_memfd(
        base: u64,
        size: usize,
        opts: MemoryMappingOptions,
    ) -> Result<Self, MemError> {
        use std::os::unix::io::FromRawFd;

        validate_ram_region(base, size, host_page_size())?;
        let off_size = libc::off_t::try_from(size)
            .map_err(|_| MemError::OutOfBounds { gpa: base, len: size })?;

        let fd = unsafe {
            libc::syscall(
                libc::SYS_memfd_create,
                c"kido-guest-ram".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            ) as i32
        };
        if fd < 0 {
            let errno = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::ENOSYS);
            return Err(MemError::AllocFailed(errno));
        }
        if unsafe { libc::ftruncate(fd, off_size) } != 0 {
            let errno = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::ENOMEM);
            unsafe { libc::close(fd) };
            return Err(MemError::AllocFailed(errno));
        }
        if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, libc::F_SEAL_SHRINK) } != 0 {
            let errno = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EINVAL);
            unsafe { libc::close(fd) };
            return Err(MemError::AllocFailed(errno));
        }
        let raw = match mmap_guest_ram_aligned(base, size, libc::MAP_SHARED, fd) {
            Ok(ptr) => ptr,
            Err(e) => {
                unsafe { libc::close(fd) };
                return Err(e);
            }
        };
        let thp_env = HostThpEnv::probe();
        let thp_decision = decide_shared_memfd_thp(opts, &thp_env);
        unsafe {
            match thp_decision {
                SharedMemfdThpDecision::Hugepage { host_shmem_never } => {
                    libc::madvise(raw, size, libc::MADV_HUGEPAGE);
                    if host_shmem_never {
                        eprintln!(
                            "[kido-vmm] guest SharedMemfd THP: MADV_HUGEPAGE requested (--thp always), but host shmem_enabled=never; 2 MiB folios require shmem_enabled=advise|always"
                        );
                    } else {
                        eprintln!(
                            "[kido-vmm] guest SharedMemfd THP: MADV_HUGEPAGE enabled (policy={}, shmem_enabled={}, kernel={})",
                            opts.thp.as_str(),
                            thp_env.shmem_enabled.as_str(),
                            thp_env
                                .kernel_version
                                .map(|(maj, min)| format!("{maj}.{min}"))
                                .unwrap_or_else(|| "unknown".to_string()),
                        );
                    }
                }
                SharedMemfdThpDecision::NoHugepage(reason) => {
                    libc::madvise(raw, size, libc::MADV_NOHUGEPAGE);
                    if opts.thp == ThpPolicy::Always {
                        eprintln!(
                            "[kido-vmm] guest SharedMemfd THP: falling back to MADV_NOHUGEPAGE despite --thp always ({}, page_size={}, shmem_enabled={})",
                            reason.as_str(),
                            thp_env.host_page_size,
                            thp_env.shmem_enabled.as_str(),
                        );
                    } else if reason == SharedMemfdThpReason::ShmemThpDisabled {
                        eprintln!(
                            "[kido-vmm] guest SharedMemfd THP disabled (host shmem_enabled=never; 4 KiB Stage-2 pages active; use --power-profile performance or set shmem_enabled=advise for 2 MiB Stage-2 hugepages)"
                        );
                    }
                }
            }
            if opts.isolation.is_hardened() {
                libc::madvise(raw, size, libc::MADV_UNMERGEABLE);
                libc::madvise(raw, size, libc::MADV_DONTDUMP);
            }
        }
        let ptr = NonNull::new(raw.cast::<u8>()).ok_or_else(|| {
            unsafe {
                libc::munmap(raw, size);
                libc::close(fd);
            }
            MemError::AllocFailed(libc::ENOMEM)
        })?;
        let memfd_file = unsafe { File::from_raw_fd(fd) };
        Ok(Self {
            base,
            ptr,
            len: size,
            hole: None,
            strict: false,
            backing_kind: RamBackingKind::SharedMemfd,
            backing_file: None,
            shared_memfd: Some(memfd_file),
            dma_dirty: DmaDirtyTracker::new(size, host_page_size()),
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
        let st = stat_raw_fd(file.as_raw_fd())?;
        let file_id = st.id;
        if !st.is_regular {
            return Err("snapshot RAM is not a regular file".to_string());
        }
        if file_id.len != expected_size as u64 {
            return Err(format!(
                "snapshot RAM length {} does not match expected {expected_size}",
                file_id.len
            ));
        }

        if opts.isolation.forces_anonymous_ram() {
            #[cfg(target_os = "linux")]
            let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE;
            #[cfg(not(target_os = "linux"))]
            let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;

            let raw = mmap_guest_ram_aligned(base, expected_size, flags, -1).map_err(|e| {
                format!("mmap(MAP_ANONYMOUS) strict snapshot RAM ({expected_size} bytes): {e}")
            })?;
            apply_memory_madvise(raw, expected_size, opts);
            let ptr = NonNull::new(raw.cast::<u8>())
                .ok_or_else(|| "mmap strict snapshot RAM returned null".to_string())?;
            // Wrap in GuestMemory before copying so Drop cleans up cleanly on I/O failure.
            let mem = Self {
                base,
                ptr,
                len: expected_size,
                hole: None,
                strict: true,
                backing_kind: RamBackingKind::Anonymous,
                backing_file: None,
                #[cfg(target_os = "linux")]
                shared_memfd: None,
                dma_dirty: DmaDirtyTracker::new(expected_size, page),
            };
            load_sparse_fd_into_anon(file.as_raw_fd(), mem.ptr.as_ptr(), expected_size)?;
            return Ok(mem);
        }

        #[cfg(target_os = "linux")]
        let flags = libc::MAP_PRIVATE | libc::MAP_NORESERVE;
        #[cfg(not(target_os = "linux"))]
        let flags = libc::MAP_PRIVATE;

        let raw = mmap_guest_ram_aligned(base, expected_size, flags, file.as_raw_fd())
            .map_err(|e| format!("mmap snapshot RAM ({expected_size} bytes): {e}"))?;
        apply_memory_madvise(raw, expected_size, opts);
        let ptr = NonNull::new(raw.cast::<u8>())
            .ok_or_else(|| "mmap snapshot RAM returned null".to_string())?;
        Ok(Self {
            base,
            ptr,
            len: expected_size,
            hole: None,
            strict: false,
            backing_kind: RamBackingKind::FileBacked,
            backing_file: Some(file_id),
            #[cfg(target_os = "linux")]
            shared_memfd: None,
            dma_dirty: DmaDirtyTracker::new(expected_size, page),
        })
    }

    #[inline]
    #[allow(dead_code)]
    pub fn backing_kind(&self) -> RamBackingKind {
        self.backing_kind
    }

    #[cfg(target_os = "linux")]
    #[inline]
    #[allow(dead_code)]
    pub fn shared_memfd_raw_fd(&self) -> Option<RawFd> {
        self.shared_memfd.as_ref().map(|f| f.as_raw_fd())
    }

    #[inline]
    #[allow(dead_code)]
    pub fn gpa_to_backing_offset(&self, gpa: u64, len: usize) -> Result<usize, MemError> {
        self.offset_of(gpa, len)
    }

    #[inline]
    #[allow(dead_code)]
    pub fn mark_dma_dirty_gpa(&self, gpa: u64, len: usize) {
        if let Ok(off) = self.offset_of(gpa, len) {
            self.mark_dma_dirty_range(off, len);
        }
    }

    #[cfg(test)]
    pub fn is_strict(&self) -> bool {
        self.strict
    }

    #[cfg(test)]
    pub fn backing_file_id(&self) -> Option<FileIdentity> {
        self.backing_file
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
    #[allow(dead_code)]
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

    /// Returns the raw base host virtual address of the guest RAM mapping.
    ///
    /// Intended for hypervisor memory-slot registration (`hv_vm_map`,
    /// `KVM_SET_USER_MEMORY_REGION`) and read-only host inspection. Direct writes
    /// through this pointer bypass `DmaDirtyTracker`; any host-side DMA writer
    /// mutating guest RAM via a raw pointer MUST call `mark_dma_dirty_range(offset, len)`
    /// after completing the write.
    #[inline]
    pub fn host_ptr(&self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    #[allow(dead_code)]
    pub fn enable_dma_dirty_tracking(&self) {
        self.dma_dirty.enable();
    }

    #[allow(dead_code)]
    pub fn disable_dma_dirty_tracking(&self) {
        self.dma_dirty.disable();
    }

    #[inline]
    #[allow(dead_code)]
    pub fn is_dma_dirty_tracking_enabled(&self) -> bool {
        self.dma_dirty.is_enabled()
    }

    #[inline]
    #[allow(dead_code)]
    pub fn dma_dirty_page_size(&self) -> usize {
        self.dma_dirty.page_size()
    }

    /// Atomically swaps every host-DMA dirty bitmap word to zero (`AcqRel`) and
    /// returns the dirty page bitmap indexed by backing-RAM host page offset.
    /// Callers must invoke this strictly BEFORE reading RAM pages.
    #[allow(dead_code)]
    pub fn take_dma_dirty_bitmap(&self) -> Vec<u64> {
        self.dma_dirty.take_bitmap()
    }

    /// Alias for `take_dma_dirty_bitmap` matching `DmaDirtyTracker::swap_dirty_pages`.
    #[allow(dead_code)]
    pub fn swap_dma_dirty_pages(&self) -> Vec<u64> {
        self.dma_dirty.swap_dirty_pages()
    }

    /// Marks the backing-RAM byte range `[offset, offset + len)` dirty when
    /// host-DMA dirty tracking is enabled. Must be called AFTER writing RAM.
    #[inline]
    pub fn mark_dma_dirty_range(&self, offset: usize, len: usize) {
        self.dma_dirty.mark_range(offset, len);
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
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn gpa_to_host_addr(&self, gpa: u64, len: usize) -> Result<u64, MemError> {
        self.ptr_at(gpa, len).map(|p| p as u64)
    }

    #[inline]
    fn ptr_at(&self, gpa: u64, len: usize) -> Result<*mut u8, MemError> {
        let off = self.offset_of(gpa, len)?;
        Ok(unsafe { self.ptr.as_ptr().add(off) })
    }

    pub fn write_slice(&self, gpa: u64, src: &[u8]) -> Result<(), MemError> {
        let off = self.offset_of(gpa, src.len())?;
        let dst = unsafe { self.ptr.as_ptr().add(off) };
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
        self.mark_dma_dirty_range(off, len);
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
        let off = self.offset_of(gpa, len)?;
        let dst = unsafe { self.ptr.as_ptr().add(off) };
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
        self.mark_dma_dirty_range(off, len);
        Ok(())
    }

    #[allow(dead_code)]
    pub fn crc32c_range(&self, gpa: u64, len: usize) -> Result<u32, MemError> {
        let _ = self.offset_of(gpa, len)?;
        let mut crc = 0u32;
        let mut buf = [0u8; 16 * 1024];
        let mut done = 0usize;
        while done < len {
            let chunk = (len - done).min(buf.len());
            self.read_slice(gpa + done as u64, &mut buf[..chunk])?;
            crc = kido_vmm::crypto::crc32c_update(crc, &buf[..chunk]);
            done += chunk;
        }
        Ok(crc)
    }

    #[cfg(test)]
    #[inline]
    pub fn read_u8(&self, gpa: u64) -> Result<u8, MemError> {
        let p = self.ptr_at(gpa, 1)? as *const AtomicU8;
        Ok(unsafe { (*p).load(Ordering::Relaxed) })
    }

    #[inline]
    pub fn write_u8(&self, gpa: u64, val: u8) -> Result<(), MemError> {
        let off = self.offset_of(gpa, 1)?;
        let p = unsafe { self.ptr.as_ptr().add(off) } as *const AtomicU8;
        unsafe { (*p).store(val, Ordering::Relaxed) };
        self.mark_dma_dirty_range(off, 1);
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
        let off = self.offset_of(gpa, 2)?;
        let raw = unsafe { self.ptr.as_ptr().add(off) };
        if ((raw as usize) & 1) != 0 {
            return Err(MemError::Misaligned { gpa, align: 2 });
        }
        let p = raw as *const AtomicU16;
        unsafe { (*p).store(val.to_le(), order) };
        self.mark_dma_dirty_range(off, 2);
        Ok(())
    }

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
        let off = self.offset_of(gpa, 4)?;
        let raw = unsafe { self.ptr.as_ptr().add(off) };
        if ((raw as usize) & 3) != 0 {
            return Err(MemError::Misaligned { gpa, align: 4 });
        }
        let p = raw as *const AtomicU32;
        unsafe { (*p).store(val.to_le(), order) };
        self.mark_dma_dirty_range(off, 4);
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
        let mem_off = self.offset_of(gpa, len)?;
        if len == 0 {
            return Ok(0);
        }
        let dst = unsafe { self.ptr.as_ptr().add(mem_off) };
        let fd = file.as_raw_fd();
        let mut done = 0usize;
        let mut err_out: Option<MemError> = None;
        while done < len {
            let Some(off) = file_offset
                .checked_add(done as u64)
                .and_then(|v| libc::off_t::try_from(v).ok())
            else {
                err_out = Some(MemError::OutOfBounds { gpa, len });
                break;
            };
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
                err_out = Some(MemError::Io(err));
                break;
            }
            if n == 0 {
                err_out = Some(MemError::Io(libc::EIO));
                break;
            }
            done += n as usize;
        }
        if done > 0 {
            self.mark_dma_dirty_range(mem_off, done);
        }
        if let Some(err) = err_out {
            return Err(err);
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

    fn pread_runs_batch(
        &self,
        fd: RawFd,
        mut cur_file_off: u64,
        runs: &[(usize, usize)],
    ) -> Result<usize, MemError> {
        const MAX_STACK_IOVS: usize = 128;
        if runs.is_empty() {
            return Ok(0);
        }
        let base_ptr = self.ptr.as_ptr();
        if runs.len() == 1 {
            let (mem_off, len) = runs[0];
            let dst = unsafe { base_ptr.add(mem_off) };
            let mut done = 0usize;
            let mut err_out: Option<MemError> = None;
            while done < len {
                let Some(off) = cur_file_off
                    .checked_add(done as u64)
                    .and_then(|v| libc::off_t::try_from(v).ok())
                else {
                    err_out = Some(MemError::OutOfBounds {
                        gpa: self.base,
                        len,
                    });
                    break;
                };
                let n = unsafe {
                    libc::pread(fd, dst.add(done).cast::<libc::c_void>(), len - done, off)
                };
                if n < 0 {
                    let err = std::io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(libc::EIO);
                    if err == libc::EINTR {
                        continue;
                    }
                    err_out = Some(MemError::Io(err));
                    break;
                }
                if n == 0 {
                    err_out = Some(MemError::Io(libc::EIO));
                    break;
                }
                done += n as usize;
            }
            if done > 0 {
                self.mark_dma_dirty_range(mem_off, done);
            }
            if let Some(err) = err_out {
                return Err(err);
            }
            return Ok(done);
        }

        debug_assert!(runs.len() <= MAX_STACK_IOVS);
        let mut iovs = [libc::iovec {
            iov_base: ptr::null_mut(),
            iov_len: 0,
        }; MAX_STACK_IOVS];
        for (slot, &(mem_off, len)) in iovs.iter_mut().zip(runs.iter()) {
            slot.iov_base = unsafe { base_ptr.add(mem_off).cast::<libc::c_void>() };
            slot.iov_len = len;
        }

        let run_count = runs.len();
        let mut iov_idx = 0usize;
        let mut total_done = 0usize;
        while iov_idx < run_count {
            let off = libc::off_t::try_from(cur_file_off).map_err(|_| MemError::OutOfBounds {
                gpa: self.base,
                len: total_done,
            })?;
            let n = unsafe {
                libc::preadv(
                    fd,
                    iovs.as_ptr().add(iov_idx),
                    (run_count - iov_idx) as libc::c_int,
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
            let transferred = n as usize;
            total_done += transferred;
            cur_file_off = cur_file_off
                .checked_add(transferred as u64)
                .ok_or(MemError::OutOfBounds {
                    gpa: self.base,
                    len: total_done,
                })?;
            let mut adv = transferred;
            while adv > 0 && iov_idx < run_count {
                let rem = iovs[iov_idx].iov_len;
                let take = adv.min(rem);
                let seg_off = (iovs[iov_idx].iov_base as usize) - (base_ptr as usize);
                self.mark_dma_dirty_range(seg_off, take);
                if take == rem {
                    iov_idx += 1;
                } else {
                    iovs[iov_idx].iov_base =
                        unsafe { (iovs[iov_idx].iov_base as *mut u8).add(take).cast() };
                    iovs[iov_idx].iov_len = rem - take;
                }
                adv -= take;
            }
        }
        Ok(total_done)
    }

    fn pwrite_runs_batch(
        &self,
        fd: RawFd,
        mut cur_file_off: u64,
        runs: &[(usize, usize)],
    ) -> Result<usize, MemError> {
        const MAX_STACK_IOVS: usize = 128;
        if runs.is_empty() {
            return Ok(0);
        }
        let base_ptr = self.ptr.as_ptr();
        if runs.len() == 1 {
            let (mem_off, len) = runs[0];
            let src = unsafe { base_ptr.add(mem_off) };
            let mut done = 0usize;
            while done < len {
                let off = cur_file_off
                    .checked_add(done as u64)
                    .and_then(|v| libc::off_t::try_from(v).ok())
                    .ok_or(MemError::OutOfBounds {
                        gpa: self.base,
                        len,
                    })?;
                let n = unsafe {
                    libc::pwrite(fd, src.add(done).cast::<libc::c_void>(), len - done, off)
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
            return Ok(done);
        }

        debug_assert!(runs.len() <= MAX_STACK_IOVS);
        let mut iovs = [libc::iovec {
            iov_base: ptr::null_mut(),
            iov_len: 0,
        }; MAX_STACK_IOVS];
        for (slot, &(mem_off, len)) in iovs.iter_mut().zip(runs.iter()) {
            slot.iov_base = unsafe { base_ptr.add(mem_off).cast::<libc::c_void>() };
            slot.iov_len = len;
        }

        let run_count = runs.len();
        let mut iov_idx = 0usize;
        let mut total_done = 0usize;
        while iov_idx < run_count {
            let off = libc::off_t::try_from(cur_file_off).map_err(|_| MemError::OutOfBounds {
                gpa: self.base,
                len: total_done,
            })?;
            let n = unsafe {
                libc::pwritev(
                    fd,
                    iovs.as_ptr().add(iov_idx),
                    (run_count - iov_idx) as libc::c_int,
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
            let transferred = n as usize;
            total_done += transferred;
            cur_file_off = cur_file_off
                .checked_add(transferred as u64)
                .ok_or(MemError::OutOfBounds {
                    gpa: self.base,
                    len: total_done,
                })?;
            let mut adv = transferred;
            while adv > 0 && iov_idx < run_count {
                let rem = iovs[iov_idx].iov_len;
                let take = adv.min(rem);
                if take == rem {
                    iov_idx += 1;
                } else {
                    iovs[iov_idx].iov_base =
                        unsafe { (iovs[iov_idx].iov_base as *mut u8).add(take).cast() };
                    iovs[iov_idx].iov_len = rem - take;
                }
                adv -= take;
            }
        }
        Ok(total_done)
    }

    /// Reads file data starting at `file_offset` into one or more guest GPA
    /// segments using `preadv(2)` with backing-contiguous coalescing and zero
    /// heap allocations.
    pub fn preadv_into_guest(
        &self,
        file: &File,
        file_offset: u64,
        segs: &[(u64, usize)],
    ) -> Result<usize, MemError> {
        const MAX_STACK_IOVS: usize = 128;
        let mut total_expected = 0usize;
        for &(gpa, len) in segs {
            let _ = self.offset_of(gpa, len)?;
            total_expected = total_expected
                .checked_add(len)
                .ok_or(MemError::OutOfBounds { gpa, len })?;
        }
        if total_expected == 0 {
            return Ok(0);
        }
        let end_file_off = file_offset
            .checked_add(total_expected as u64)
            .ok_or(MemError::OutOfBounds {
                gpa: segs[0].0,
                len: total_expected,
            })?;
        if libc::off_t::try_from(end_file_off).is_err() {
            return Err(MemError::OutOfBounds {
                gpa: segs[0].0,
                len: total_expected,
            });
        }

        let fd = file.as_raw_fd();
        let mut runs = [(0usize, 0usize); MAX_STACK_IOVS];
        let mut run_count = 0usize;
        let mut cur_file_off = file_offset;
        let mut total_done = 0usize;

        for &(gpa, len) in segs {
            if len == 0 {
                continue;
            }
            let off = self.offset_of(gpa, len)?;
            if run_count > 0 {
                let (prev_off, prev_len) = runs[run_count - 1];
                if prev_off.checked_add(prev_len) == Some(off)
                    && prev_len
                        .checked_add(len)
                        .is_some_and(|sum| sum <= isize::MAX as usize)
                {
                    runs[run_count - 1].1 = prev_len + len;
                    continue;
                }
            }
            if run_count == MAX_STACK_IOVS {
                let batch_done = self.pread_runs_batch(fd, cur_file_off, &runs[..run_count])?;
                cur_file_off += batch_done as u64;
                total_done += batch_done;
                run_count = 0;
            }
            runs[run_count] = (off, len);
            run_count += 1;
        }
        if run_count > 0 {
            let batch_done = self.pread_runs_batch(fd, cur_file_off, &runs[..run_count])?;
            total_done += batch_done;
        }
        Ok(total_done)
    }

    /// Writes one or more guest GPA segments to `file` starting at `file_offset`
    /// using `pwritev(2)` with backing-contiguous coalescing and zero heap
    /// allocations.
    pub fn pwritev_from_guest(
        &self,
        file: &File,
        file_offset: u64,
        segs: &[(u64, usize)],
    ) -> Result<usize, MemError> {
        const MAX_STACK_IOVS: usize = 128;
        let mut total_expected = 0usize;
        for &(gpa, len) in segs {
            let _ = self.offset_of(gpa, len)?;
            total_expected = total_expected
                .checked_add(len)
                .ok_or(MemError::OutOfBounds { gpa, len })?;
        }
        if total_expected == 0 {
            return Ok(0);
        }
        let end_file_off = file_offset
            .checked_add(total_expected as u64)
            .ok_or(MemError::OutOfBounds {
                gpa: segs[0].0,
                len: total_expected,
            })?;
        if libc::off_t::try_from(end_file_off).is_err() {
            return Err(MemError::OutOfBounds {
                gpa: segs[0].0,
                len: total_expected,
            });
        }

        let fd = file.as_raw_fd();
        let mut runs = [(0usize, 0usize); MAX_STACK_IOVS];
        let mut run_count = 0usize;
        let mut cur_file_off = file_offset;
        let mut total_done = 0usize;

        for &(gpa, len) in segs {
            if len == 0 {
                continue;
            }
            let off = self.offset_of(gpa, len)?;
            if run_count > 0 {
                let (prev_off, prev_len) = runs[run_count - 1];
                if prev_off.checked_add(prev_len) == Some(off)
                    && prev_len
                        .checked_add(len)
                        .is_some_and(|sum| sum <= isize::MAX as usize)
                {
                    runs[run_count - 1].1 = prev_len + len;
                    continue;
                }
            }
            if run_count == MAX_STACK_IOVS {
                let batch_done = self.pwrite_runs_batch(fd, cur_file_off, &runs[..run_count])?;
                cur_file_off += batch_done as u64;
                total_done += batch_done;
                run_count = 0;
            }
            runs[run_count] = (off, len);
            run_count += 1;
        }
        if run_count > 0 {
            let batch_done = self.pwrite_runs_batch(fd, cur_file_off, &runs[..run_count])?;
            total_done += batch_done;
        }
        Ok(total_done)
    }
}

impl Drop for GuestMemory {
    fn drop(&mut self) {
        unsafe {
            if self.strict {
                zeroize_resident_pages(self.ptr.as_ptr(), self.len);
            }
            libc::munmap(self.ptr.as_ptr().cast::<libc::c_void>(), self.len);
        }
    }
}

#[inline]
pub(crate) fn page_is_all_zero(slice: &[u8]) -> bool {
    kido_vmm::snapshot_codec::zero_scan::is_all_zero(slice)
}

