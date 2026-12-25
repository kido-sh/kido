use std::ffi::CString;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Component, Path, PathBuf};
use std::ptr::{self, NonNull};
#[cfg(test)]
use std::sync::atomic::AtomicU64 as TestAtomicU64;
use std::sync::atomic::{
    compiler_fence, AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering,
};
use std::sync::{Mutex, OnceLock};

use crate::snapshot::HotPageExtent;
use crate::virtio::cow::IsolationProfile;

pub const RAM_BASE: u64 = 0x4000_0000;
pub const MIN_RAM_SIZE: usize = 256 * 1024 * 1024;
pub const ARM64_40B_MAX_RAM: usize = (crate::boot::PCIE_ECAM_HIGH_BASE - RAM_BASE) as usize;
pub const DEFAULT_SLOT_MAX_RAM_MIB: usize = 65_536;
pub const MIN_HOST_PAGE_SIZE: usize = 4096;
pub const MAX_HOST_PAGE_SIZE: usize = 65536;
pub const SYNC_HOTSET_PREFAULT_MAX_BYTES: usize = 1024 * 1024;
pub const RAM_WEAVE_FILE_NAME: &str = "ram.weave";
pub const RAM_WEAVE_MAGIC: [u8; 8] = *b"KIDOWEV1";
pub const RAM_WEAVE_VERSION: u32 = 1;
pub const RAM_WEAVE_MIN_EXTENT_BYTES: u64 = 2 * 1024 * 1024;
pub const RAM_WEAVE_MAX_VMAS: usize = 128;
pub const RAM_WEAVE_MAX_ANCESTORS: usize = 32;
const RAM_WEAVE_HEADER_BYTES: usize = 28;
const RAM_WEAVE_MAX_PATH_BYTES: usize = 4096;
const RAM_WEAVE_MAX_FILE_BYTES: u64 = 256 * 1024;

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
const MAX_WRITE_BATCH: usize = 2 * 1024 * 1024;

#[cfg(target_os = "linux")]
const LINUX_MADV_POPULATE_READ: libc::c_int = 22;
#[cfg(target_os = "linux")]
const LINUX_MADV_WIPEONFORK: libc::c_int = 18;
#[cfg(target_os = "linux")]
const LINUX_FICLONE: libc::c_ulong = 0x4004_9409;
#[cfg(target_os = "linux")]
const RENAME_NOREPLACE: libc::c_uint = 1;
#[cfg(target_os = "linux")]
const PM_PRESENT: u64 = 1u64 << 63;
#[cfg(target_os = "linux")]
const PM_SWAPPED: u64 = 1u64 << 62;
#[cfg(target_os = "linux")]
const PM_FILE_SHARED: u64 = 1u64 << 61;

#[cfg(target_os = "macos")]
const MAC_F_RDADVISE: libc::c_int = 44;
#[cfg(target_os = "macos")]
const MAC_F_NOCACHE: libc::c_int = 48;
#[cfg(target_os = "macos")]
const MAC_F_PUNCHHOLE: libc::c_int = 99;
#[cfg(target_os = "macos")]
const MAC_RENAME_EXCL: libc::c_uint = 0x0000_0004;
#[cfg(target_os = "macos")]
const CLONE_NOFOLLOW_OWNER: u32 = 0x0001 | 0x0002;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaveRamStats {
    pub nonzero_pages: u64,
    pub used_reflink: bool,
    pub pages_written: u64,
    pub pages_punched: u64,
}

/// Canonical ancestor `ram.bin` descriptor pinned by `(dev, ino, len)` for SnapWeave-lite
/// cross-snapshot page-cache deduplication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RamWeaveAncestor {
    pub path: PathBuf,
    pub dev: u64,
    pub ino: u64,
    pub len: u64,
}

/// Contiguous unmodified guest RAM extent (`>= 2 MiB`) mapped from `ancestors[ancestor_idx]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RamWeaveExtent {
    pub ancestor_idx: u16,
    pub offset: u64,
    pub len: u64,
}

/// SnapWeave-lite multi-level snapshot extent manifest (`ram.weave`, magic `KIDOWEV1`).
///
/// Records up to `RAM_WEAVE_MAX_VMAS` (128) coarse unmodified extents (`>= 2 MiB`) inherited
/// across multi-level reflink chains (`S0 -> S1 -> S2 -> ...`) so restored VMs overlay those
/// regions `MAP_PRIVATE | MAP_FIXED` onto the canonical ancestor `ram.bin` inode and share
/// Linux page-cache physical pages across sibling and descendant branches.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RamWeaveManifest {
    pub ram_size: u64,
    pub ancestors: Vec<RamWeaveAncestor>,
    pub extents: Vec<RamWeaveExtent>,
}

fn is_valid_weave_ancestor_path(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.len() > RAM_WEAVE_MAX_PATH_BYTES || bytes.contains(&0) {
        return false;
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return false;
        }
    }
    true
}

impl RamWeaveManifest {
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        if self.ancestors.len() > RAM_WEAVE_MAX_ANCESTORS {
            return Err(format!(
                "ram weave ancestor count {} exceeds max {RAM_WEAVE_MAX_ANCESTORS}",
                self.ancestors.len()
            ));
        }
        if self.extents.len() > RAM_WEAVE_MAX_VMAS {
            return Err(format!(
                "ram weave extent count {} exceeds max {RAM_WEAVE_MAX_VMAS}",
                self.extents.len()
            ));
        }
        let mut payload = Vec::with_capacity(self.ancestors.len() * 64 + self.extents.len() * 20);
        for anc in &self.ancestors {
            if !is_valid_weave_ancestor_path(&anc.path) {
                return Err(format!(
                    "invalid ram weave ancestor path '{}'",
                    anc.path.display()
                ));
            }
            let pbytes = anc.path.as_os_str().as_bytes();
            let plen = u16::try_from(pbytes.len())
                .map_err(|_| "ram weave ancestor path length overflows u16".to_string())?;
            payload.extend_from_slice(&anc.dev.to_le_bytes());
            payload.extend_from_slice(&anc.ino.to_le_bytes());
            payload.extend_from_slice(&anc.len.to_le_bytes());
            payload.extend_from_slice(&plen.to_le_bytes());
            payload.extend_from_slice(pbytes);
        }
        for ext in &self.extents {
            payload.extend_from_slice(&ext.ancestor_idx.to_le_bytes());
            payload.extend_from_slice(&0u16.to_le_bytes());
            payload.extend_from_slice(&ext.offset.to_le_bytes());
            payload.extend_from_slice(&ext.len.to_le_bytes());
        }
        let crc = crate::snapshot::crc32c(&payload);
        let mut out = Vec::with_capacity(RAM_WEAVE_HEADER_BYTES + payload.len());
        out.extend_from_slice(&RAM_WEAVE_MAGIC);
        out.extend_from_slice(&RAM_WEAVE_VERSION.to_le_bytes());
        out.extend_from_slice(&self.ram_size.to_le_bytes());
        out.extend_from_slice(&(self.ancestors.len() as u16).to_le_bytes());
        out.extend_from_slice(&(self.extents.len() as u16).to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&payload);
        Ok(out)
    }

    pub fn decode(raw: &[u8], expected_ram_size: u64) -> Result<Self, String> {
        if raw.len() < RAM_WEAVE_HEADER_BYTES {
            return Err(format!(
                "ram weave too small ({} bytes, need >= {RAM_WEAVE_HEADER_BYTES})",
                raw.len()
            ));
        }
        if raw[0..8] != RAM_WEAVE_MAGIC {
            return Err("invalid ram weave magic (expected KIDOWEV1)".to_string());
        }
        let version = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        if version != RAM_WEAVE_VERSION {
            return Err(format!(
                "unsupported ram weave version {version} (expected {RAM_WEAVE_VERSION})"
            ));
        }
        let ram_size = u64::from_le_bytes(raw[12..20].try_into().unwrap());
        if ram_size != expected_ram_size {
            return Err(format!(
                "ram weave ram_size {ram_size:#x} != expected {expected_ram_size:#x}"
            ));
        }
        let anc_count = u16::from_le_bytes(raw[20..22].try_into().unwrap()) as usize;
        let ext_count = u16::from_le_bytes(raw[22..24].try_into().unwrap()) as usize;
        if anc_count > RAM_WEAVE_MAX_ANCESTORS {
            return Err(format!(
                "ram weave ancestor count {anc_count} exceeds max {RAM_WEAVE_MAX_ANCESTORS}"
            ));
        }
        if ext_count > RAM_WEAVE_MAX_VMAS {
            return Err(format!(
                "ram weave extent count {ext_count} exceeds max {RAM_WEAVE_MAX_VMAS}"
            ));
        }
        let expected_crc = u32::from_le_bytes(raw[24..28].try_into().unwrap());
        let payload = &raw[RAM_WEAVE_HEADER_BYTES..];
        let actual_crc = crate::snapshot::crc32c(payload);
        if actual_crc != expected_crc {
            return Err(format!(
                "ram weave checksum mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"
            ));
        }

        let mut pos = 0usize;
        let mut ancestors = Vec::with_capacity(anc_count);
        for _ in 0..anc_count {
            if payload.len() - pos < 26 {
                return Err("truncated ram weave ancestor entry".to_string());
            }
            let dev = u64::from_le_bytes(payload[pos..pos + 8].try_into().unwrap());
            let ino = u64::from_le_bytes(payload[pos + 8..pos + 16].try_into().unwrap());
            let len = u64::from_le_bytes(payload[pos + 16..pos + 24].try_into().unwrap());
            let plen = u16::from_le_bytes(payload[pos + 24..pos + 26].try_into().unwrap()) as usize;
            pos += 26;
            if plen == 0 || plen > RAM_WEAVE_MAX_PATH_BYTES || payload.len() - pos < plen {
                return Err("invalid ram weave ancestor path length".to_string());
            }
            let pbytes = &payload[pos..pos + plen];
            pos += plen;
            let path = PathBuf::from(std::ffi::OsStr::from_bytes(pbytes));
            if !is_valid_weave_ancestor_path(&path) || len != ram_size {
                return Err("invalid ram weave ancestor path or length".to_string());
            }
            ancestors.push(RamWeaveAncestor {
                path,
                dev,
                ino,
                len,
            });
        }

        let remaining = payload.len() - pos;
        let expected_ext_bytes = ext_count
            .checked_mul(20)
            .ok_or_else(|| "ram weave extent table overflow".to_string())?;
        if remaining != expected_ext_bytes {
            return Err(format!(
                "ram weave extent payload size {remaining} != expected {expected_ext_bytes}"
            ));
        }

        let page_mask = (MIN_HOST_PAGE_SIZE as u64) - 1;
        let mut extents = Vec::with_capacity(ext_count);
        let mut prev_end = 0u64;
        for i in 0..ext_count {
            let base = pos + i * 20;
            let ancestor_idx = u16::from_le_bytes(payload[base..base + 2].try_into().unwrap());
            let reserved = u16::from_le_bytes(payload[base + 2..base + 4].try_into().unwrap());
            let offset = u64::from_le_bytes(payload[base + 4..base + 12].try_into().unwrap());
            let len = u64::from_le_bytes(payload[base + 12..base + 20].try_into().unwrap());
            if reserved != 0 || (ancestor_idx as usize) >= ancestors.len() {
                return Err(format!("ram weave extent {i} has invalid header"));
            }
            if len < RAM_WEAVE_MIN_EXTENT_BYTES
                || (offset & page_mask) != 0
                || (len & page_mask) != 0
            {
                return Err(format!(
                    "ram weave extent {i} ({offset:#x}+{len:#x}) misaligned or below minimum"
                ));
            }
            let end = offset
                .checked_add(len)
                .ok_or_else(|| "ram weave extent overflow".to_string())?;
            if end > ram_size || offset < prev_end {
                return Err(format!(
                    "ram weave extent {i} ({offset:#x}..{end:#x}) out of bounds or overlapping"
                ));
            }
            prev_end = end;
            extents.push(RamWeaveExtent {
                ancestor_idx,
                offset,
                len,
            });
        }

        Ok(Self {
            ram_size,
            ancestors,
            extents,
        })
    }

    pub fn write_to_file(&self, path: &Path) -> Result<(), String> {
        let bytes = self.encode()?;
        let (dst_dir, c_dst_name, c_tmp_name, tmp_path) = split_dst_and_tmp(path)?;
        let dir_fd = open_dir_nofollow(dst_dir)?;
        let fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_tmp_name.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            let err = io::Error::last_os_error();
            return Err(format!(
                "create ram weave '{}': {err}",
                tmp_path.display()
            ));
        }
        let mut tmp_guard = TmpFileGuard::new(dir_fd.as_raw_fd(), c_tmp_name.clone());
        let mut file = unsafe { File::from_raw_fd(fd) };
        use std::io::Write;
        file.write_all(&bytes)
            .map_err(|e| format!("write ram weave '{}': {e}", tmp_path.display()))?;
        file.sync_all()
            .map_err(|e| format!("sync ram weave '{}': {e}", tmp_path.display()))?;
        drop(file);
        rename_noreplace_at(dir_fd.as_raw_fd(), &c_tmp_name, &c_dst_name, path)?;
        tmp_guard.disarm();
        Ok(())
    }

    pub fn read_from_file(path: &Path, expected_ram_size: u64) -> Result<Option<Self>, String> {
        let mut f = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("open ram weave '{}': {e}", path.display())),
        };
        let st = stat_raw_fd(f.as_raw_fd())?;
        if !st.is_regular || st.id.len > RAM_WEAVE_MAX_FILE_BYTES {
            return Err(format!(
                "ram weave '{}' is invalid or exceeds size limit",
                path.display()
            ));
        }
        use std::io::Read;
        let mut raw = Vec::with_capacity(st.id.len as usize);
        f.read_to_end(&mut raw)
            .map_err(|e| format!("read ram weave '{}': {e}", path.display()))?;
        Self::decode(&raw, expected_ram_size).map(Some)
    }
}

/// Coalesces contiguous unmodified `>= 2 MiB` ancestor extents across a multi-level
/// snapshot lineage (`S0 -> S1 -> S2 -> ...`), resolving inherited ranges back to their
/// canonical root ancestor and enforcing the `<= RAM_WEAVE_MAX_VMAS` (128) VMA cap by
/// retaining the largest shared extents.
pub fn build_ram_weave_manifest(
    ram_size: u64,
    page_size: usize,
    modified_pages: &[u8],
    parent: RamWeaveAncestor,
    parent_manifest: Option<&RamWeaveManifest>,
) -> RamWeaveManifest {
    if ram_size < RAM_WEAVE_MIN_EXTENT_BYTES
        || page_size < MIN_HOST_PAGE_SIZE
        || !page_size.is_power_of_two()
        || !is_valid_weave_ancestor_path(&parent.path)
        || parent.len != ram_size
    {
        return RamWeaveManifest {
            ram_size,
            ancestors: Vec::new(),
            extents: Vec::new(),
        };
    }

    let page_u64 = page_size as u64;
    let total_pages = (ram_size / page_u64) as usize;
    let mut ancestors: Vec<RamWeaveAncestor> = Vec::new();
    let mut anc_map: Vec<Option<u16>> = Vec::new();
    let valid_parent_manifest = parent_manifest.filter(|pm| pm.ram_size == ram_size);
    if let Some(pm) = valid_parent_manifest {
        for anc in &pm.ancestors {
            if is_valid_weave_ancestor_path(&anc.path) && anc.len == ram_size {
                if let Some(existing) = ancestors
                    .iter()
                    .position(|a| a.dev == anc.dev && a.ino == anc.ino && a.path == anc.path)
                {
                    anc_map.push(Some(existing as u16));
                } else if ancestors.len() < RAM_WEAVE_MAX_ANCESTORS {
                    let idx = ancestors.len() as u16;
                    ancestors.push(anc.clone());
                    anc_map.push(Some(idx));
                } else {
                    anc_map.push(None);
                }
            } else {
                anc_map.push(None);
            }
        }
    }

    let parent_idx: u16 = if let Some(existing) = ancestors
        .iter()
        .position(|a| a.dev == parent.dev && a.ino == parent.ino && a.path == parent.path)
    {
        existing as u16
    } else if ancestors.len() < RAM_WEAVE_MAX_ANCESTORS {
        let idx = ancestors.len() as u16;
        ancestors.push(parent);
        idx
    } else {
        return RamWeaveManifest {
            ram_size,
            ancestors: Vec::new(),
            extents: Vec::new(),
        };
    };

    let parent_extents: &[RamWeaveExtent] = valid_parent_manifest
        .map(|pm| pm.extents.as_slice())
        .unwrap_or(&[]);
    let mut p_cursor = 0usize;
    let mut raw_extents: Vec<RamWeaveExtent> = Vec::new();

    let push_coalesced = |out: &mut Vec<RamWeaveExtent>, anc_idx: u16, start: u64, end: u64| {
        if end <= start {
            return;
        }
        let len = end - start;
        if let Some(last) = out.last_mut() {
            if last.ancestor_idx == anc_idx && last.offset.saturating_add(last.len) == start {
                last.len = last.len.saturating_add(len);
                return;
            }
        }
        out.push(RamWeaveExtent {
            ancestor_idx: anc_idx,
            offset: start,
            len,
        });
    };

    let mut page_idx = 0usize;
    while page_idx < total_pages {
        if bitmap_get(modified_pages, page_idx) {
            page_idx += 1;
            continue;
        }
        let run_start_page = page_idx;
        while page_idx < total_pages && !bitmap_get(modified_pages, page_idx) {
            page_idx += 1;
        }
        let mut cur = (run_start_page as u64) * page_u64;
        let run_end = (page_idx as u64) * page_u64;

        while p_cursor < parent_extents.len() {
            let pe = parent_extents[p_cursor];
            let pe_end = pe.offset.saturating_add(pe.len);
            if pe_end <= cur {
                p_cursor += 1;
            } else {
                break;
            }
        }

        while cur < run_end {
            if p_cursor < parent_extents.len() {
                let pe = parent_extents[p_cursor];
                let pe_start = pe.offset;
                let pe_end = pe.offset.saturating_add(pe.len);
                if pe_start >= run_end {
                    push_coalesced(&mut raw_extents, parent_idx, cur, run_end);
                    break;
                }
                if cur < pe_start {
                    let gap_end = pe_start.min(run_end);
                    push_coalesced(&mut raw_extents, parent_idx, cur, gap_end);
                    cur = gap_end;
                    continue;
                }
                let overlap_end = pe_end.min(run_end);
                let resolved_idx = anc_map
                    .get(pe.ancestor_idx as usize)
                    .copied()
                    .flatten()
                    .unwrap_or(parent_idx);
                push_coalesced(&mut raw_extents, resolved_idx, cur, overlap_end);
                cur = overlap_end;
                if overlap_end == pe_end {
                    p_cursor += 1;
                }
            } else {
                push_coalesced(&mut raw_extents, parent_idx, cur, run_end);
                break;
            }
        }
    }

    // Keep only coarse extents >= RAM_WEAVE_MIN_EXTENT_BYTES (2 MiB).
    let mut extents: Vec<RamWeaveExtent> = raw_extents
        .into_iter()
        .filter(|e| e.len >= RAM_WEAVE_MIN_EXTENT_BYTES)
        .collect();

    // Enforce the <= 128 VMA cap by retaining the largest shared extents, then sort by offset.
    if extents.len() > RAM_WEAVE_MAX_VMAS {
        extents.sort_by(|a, b| b.len.cmp(&a.len).then_with(|| a.offset.cmp(&b.offset)));
        extents.truncate(RAM_WEAVE_MAX_VMAS);
        extents.sort_by_key(|e| e.offset);
    }

    // Compact the ancestor table to only referenced ancestors.
    let mut used_map: Vec<Option<u16>> = vec![None; ancestors.len()];
    let mut compact_ancestors: Vec<RamWeaveAncestor> = Vec::new();
    for ext in &mut extents {
        let old = ext.ancestor_idx as usize;
        let new_idx = if let Some(idx) = used_map[old] {
            idx
        } else {
            let idx = compact_ancestors.len() as u16;
            compact_ancestors.push(ancestors[old].clone());
            used_map[old] = Some(idx);
            idx
        };
        ext.ancestor_idx = new_idx;
    }

    RamWeaveManifest {
        ram_size,
        ancestors: compact_ancestors,
        extents,
    }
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

struct ZeroizeBuf(Vec<u8>);

impl ZeroizeBuf {
    fn new(len: usize) -> Self {
        Self(vec![0u8; len])
    }
}

impl Drop for ZeroizeBuf {
    fn drop(&mut self) {
        zeroize_volatile(&mut self.0);
    }
}

struct FdStat {
    id: FileIdentity,
    uid: u32,
    nlink: u64,
    is_regular: bool,
}

#[allow(clippy::unnecessary_cast)]
fn stat_raw_fd(fd: RawFd) -> Result<FdStat, String> {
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
fn advise_file_nocache(fd: RawFd) {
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
fn advise_file_dontneed(fd: RawFd) {
    #[cfg(target_os = "linux")]
    unsafe {
        let _ = libc::posix_fadvise(fd, 0, 0, libc::POSIX_FADV_DONTNEED);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = fd;
    }
}

fn pread_exact_fd(fd: RawFd, mut dst: &mut [u8], mut off: u64) -> Result<(), String> {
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
}

impl MemoryMappingOptions {
    pub fn cold_boot(isolation: IsolationProfile) -> Self {
        Self {
            hugepages: !isolation.is_hardened(),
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
        if opts.isolation.is_hardened() {
            libc::madvise(raw, size, libc::MADV_NOHUGEPAGE);
            libc::madvise(raw, size, libc::MADV_UNMERGEABLE);
            libc::madvise(raw, size, libc::MADV_DONTDUMP);
            libc::madvise(raw, size, LINUX_MADV_WIPEONFORK);
        } else if opts.hugepages {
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
            backing_file,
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
    strict: bool,
    backing_file: Option<FileIdentity>,
    dma_dirty: DmaDirtyTracker,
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
            strict: opts.isolation.forces_anonymous_ram(),
            backing_file: None,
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

            let raw = unsafe {
                libc::mmap(
                    ptr::null_mut(),
                    expected_size,
                    libc::PROT_READ | libc::PROT_WRITE,
                    flags,
                    -1,
                    0,
                )
            };
            if raw == libc::MAP_FAILED {
                let err = io::Error::last_os_error();
                return Err(format!(
                    "mmap(MAP_ANONYMOUS) strict snapshot RAM ({expected_size} bytes): {err}"
                ));
            }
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
                backing_file: None,
                dma_dirty: DmaDirtyTracker::new(expected_size, page),
            };
            load_sparse_fd_into_anon(file.as_raw_fd(), mem.ptr.as_ptr(), expected_size)?;
            return Ok(mem);
        }

        #[cfg(target_os = "linux")]
        let flags = libc::MAP_PRIVATE | libc::MAP_NORESERVE;
        #[cfg(not(target_os = "linux"))]
        let flags = libc::MAP_PRIVATE;

        let raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                expected_size,
                libc::PROT_READ | libc::PROT_WRITE,
                flags,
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
            strict: false,
            backing_file: Some(file_id),
            dma_dirty: DmaDirtyTracker::new(expected_size, page),
        })
    }

    #[cfg(test)]
    pub fn is_strict(&self) -> bool {
        self.strict
    }

    #[cfg(test)]
    pub fn backing_file_id(&self) -> Option<FileIdentity> {
        self.backing_file
    }

    /// Overlays coarse unmodified ancestor extents (`>= 2 MiB`, `<= 128` VMAs) onto their
    /// canonical ancestor `ram.bin` FDs via `MAP_PRIVATE | MAP_FIXED` so concurrent VMs
    /// restored across multi-level reflink snapshot lineages share physical page-cache frames.
    ///
    /// Strictly bypassed under `--isolation=strict` (`self.strict || opts.isolation.forces_anonymous_ram()`)
    /// so strict VMs retain 100% private anonymous zero-shared RAM.
    /// Must only be called before registering KVM/HVF memory slots.
    pub fn apply_ram_weave_manifest(
        &self,
        manifest: &RamWeaveManifest,
        opts: MemoryMappingOptions,
    ) -> Result<usize, String> {
        if self.strict || opts.isolation.forces_anonymous_ram() {
            return Ok(0);
        }
        if manifest.extents.is_empty()
            || manifest.ram_size != self.len as u64
            || manifest.extents.len() > RAM_WEAVE_MAX_VMAS
        {
            return Ok(0);
        }

        let page = host_page_size();
        let page_mask = (page as u64) - 1;
        let my_uid = unsafe { libc::geteuid() } as u32;

        // Open and strictly verify each referenced ancestor ram.bin before remapping any VMA.
        let mut opened: Vec<Option<File>> = Vec::with_capacity(manifest.ancestors.len());
        for anc in &manifest.ancestors {
            if !is_valid_weave_ancestor_path(&anc.path) || anc.len != self.len as u64 {
                opened.push(None);
                continue;
            }
            let file = match OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(&anc.path)
            {
                Ok(f) => f,
                Err(_) => {
                    opened.push(None);
                    continue;
                }
            };
            let ok = stat_raw_fd(file.as_raw_fd()).is_ok_and(|st| {
                st.is_regular
                    && st.uid == my_uid
                    && st.id.dev == anc.dev
                    && st.id.ino == anc.ino
                    && st.id.len == anc.len
            });
            opened.push(if ok { Some(file) } else { None });
        }

        #[cfg(target_os = "linux")]
        let flags = libc::MAP_PRIVATE | libc::MAP_FIXED | libc::MAP_NORESERVE;
        #[cfg(not(target_os = "linux"))]
        let flags = libc::MAP_PRIVATE | libc::MAP_FIXED;

        let mut applied = 0usize;
        for ext in &manifest.extents {
            if ext.len < RAM_WEAVE_MIN_EXTENT_BYTES
                || (ext.offset & page_mask) != 0
                || (ext.len & page_mask) != 0
            {
                continue;
            }
            let Some(Some(anc_file)) = opened.get(ext.ancestor_idx as usize) else {
                continue;
            };
            let Ok(off) = usize::try_from(ext.offset) else {
                continue;
            };
            let Ok(len) = usize::try_from(ext.len) else {
                continue;
            };
            if off.checked_add(len).is_none_or(|end| end > self.len) {
                continue;
            }
            let Ok(file_off) = libc::off_t::try_from(ext.offset) else {
                continue;
            };
            let target = unsafe { self.ptr.as_ptr().add(off).cast::<libc::c_void>() };
            let raw = unsafe {
                libc::mmap(
                    target,
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    flags,
                    anc_file.as_raw_fd(),
                    file_off,
                )
            };
            if raw == libc::MAP_FAILED {
                let err = io::Error::last_os_error();
                return Err(format!(
                    "ram weave mmap(MAP_FIXED|MAP_PRIVATE) at {off:#x}+{len:#x} failed: {err}"
                ));
            }
            apply_memory_madvise(raw, len, opts);
            applied += 1;
        }
        Ok(applied)
    }

    /// Best-effort loader for a sibling `ram.weave` manifest next to `ram_path`.
    /// Strictly bypassed in `Strict` isolation. Missing or malformed manifests degrade
    /// gracefully to `Ok(0)`, while an `mmap(MAP_FIXED)` failure returns `Err`.
    #[allow(dead_code)]
    pub fn apply_ram_weave_for_ram_path(
        &self,
        ram_path: &Path,
        opts: MemoryMappingOptions,
    ) -> Result<usize, String> {
        if self.strict || opts.isolation.forces_anonymous_ram() {
            return Ok(0);
        }
        let Some(dir) = ram_path.parent() else {
            return Ok(0);
        };
        let weave_path = dir.join(RAM_WEAVE_FILE_NAME);
        let Ok(Some(manifest)) = RamWeaveManifest::read_from_file(&weave_path, self.len as u64)
        else {
            return Ok(0);
        };
        self.apply_ram_weave_manifest(&manifest, opts)
    }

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
            unsafe {
                let _ = libc::madvise(base.cast::<libc::c_void>(), len, libc::MADV_WILLNEED);
            }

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

    /// Saves guest RAM as a sparse file, skipping all-zero host pages.
    /// Writes to a sibling `.tmp` file anchored to `dir_fd`, `fsync`s, and
    /// atomically renames into `path` without overwriting existing files.
    /// Caller must ensure all vCPUs and DMA writers are paused.
    /// Returns the number of non-zero host pages written.
    pub fn save_sparse(&self, path: &Path) -> Result<u64, String> {
        let page = host_page_size();
        let (dst_dir, c_dst_name, c_tmp_name, tmp_path) = split_dst_and_tmp(path)?;
        let dir_fd = open_dir_nofollow(dst_dir)?;

        let fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_tmp_name.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            let err = io::Error::last_os_error();
            return Err(format!("create snapshot RAM '{}': {err}", tmp_path.display()));
        }
        let mut tmp_guard = TmpFileGuard::new(dir_fd.as_raw_fd(), c_tmp_name.clone());
        let file = unsafe { File::from_raw_fd(fd) };
        if self.strict {
            advise_file_nocache(file.as_raw_fd());
        }

        file.set_len(self.len as u64).map_err(|e| {
            format!(
                "truncate snapshot RAM '{}' to {}: {e}",
                tmp_path.display(),
                self.len
            )
        })?;

        let total_pages = self.len / page;
        let base_ptr = self.ptr.as_ptr();
        let mut nonzero_pages = 0u64;
        let mut run_start: Option<usize> = None;
        let mut page_idx = 0usize;

        while page_idx < total_pages {
            let off = page_idx * page;
            let slice = unsafe { std::slice::from_raw_parts(base_ptr.add(off), page) };
            if !page_is_all_zero(slice) {
                nonzero_pages += 1;
                if run_start.is_none() {
                    run_start = Some(page_idx);
                } else if let Some(s) = run_start {
                    if (page_idx - s) * page >= MAX_WRITE_BATCH {
                        write_mem_run(&file, base_ptr, s, page_idx, page, &tmp_path)?;
                        run_start = Some(page_idx);
                    }
                }
            } else if let Some(s) = run_start.take() {
                write_mem_run(&file, base_ptr, s, page_idx, page, &tmp_path)?;
            }
            page_idx += 1;
        }
        if let Some(s) = run_start {
            write_mem_run(&file, base_ptr, s, total_pages, page, &tmp_path)?;
        }
        file.sync_all()
            .map_err(|e| format!("sync snapshot RAM '{}': {e}", tmp_path.display()))?;
        if self.strict {
            advise_file_dontneed(file.as_raw_fd());
        }
        drop(file);
        rename_noreplace_at(dir_fd.as_raw_fd(), &c_tmp_name, &c_dst_name, path)?;
        tmp_guard.disarm();
        Ok(nonzero_pages)
    }

    /// Saves guest RAM to `dst_path`, using zero-copy reflink (`fclonefileat` on
    /// macOS APFS / `FICLONE` on Linux XFS/Btrfs) + dirty-page delta overwrite
    /// when `parent_ram` is a valid immutable parent snapshot on a reflink
    /// filesystem, and falling back transparently to `save_sparse` otherwise.
    /// Under `--isolation=strict`, reflinking is disabled to break all physical
    /// storage extent sharing with parent snapshots.
    pub fn save_snapshot_ram(
        &self,
        dst_path: &Path,
        parent_ram: Option<(&Path, Option<FileIdentity>)>,
    ) -> Result<u64, String> {
        Ok(self
            .save_snapshot_ram_stats(dst_path, parent_ram)?
            .nonzero_pages)
    }

    pub fn save_snapshot_ram_stats(
        &self,
        dst_path: &Path,
        parent_ram: Option<(&Path, Option<FileIdentity>)>,
    ) -> Result<SaveRamStats, String> {
        if !self.strict {
            if let Some((parent_path, expected_id)) = parent_ram {
                if let Some(stats) =
                    self.try_save_incremental(dst_path, parent_path, expected_id)?
                {
                    return Ok(stats);
                }
            }
        }
        let nonzero_pages = self.save_sparse(dst_path)?;
        Ok(SaveRamStats {
            nonzero_pages,
            used_reflink: false,
            pages_written: nonzero_pages,
            pages_punched: 0,
        })
    }

    fn try_save_incremental(
        &self,
        dst_path: &Path,
        parent_path: &Path,
        expected_id: Option<FileIdentity>,
    ) -> Result<Option<SaveRamStats>, String> {
        if self.strict || !is_valid_parent_ram_path(parent_path) {
            return Ok(None);
        }

        let parent_file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(parent_path)
        {
            Ok(f) => f,
            Err(_) => return Ok(None),
        };
        let parent_st = match stat_raw_fd(parent_file.as_raw_fd()) {
            Ok(v) => v,
            Err(_) => return Ok(None),
        };
        let parent_id = parent_st.id;
        let my_uid = unsafe { libc::geteuid() } as u32;
        if !parent_st.is_regular || parent_st.uid != my_uid || parent_id.len != self.len as u64 {
            return Ok(None);
        }
        if let Some(exp) = expected_id {
            if parent_id.dev != exp.dev || parent_id.ino != exp.ino {
                return Ok(None);
            }
        }

        let Some((dir_fd, tmp_file, c_dst_name, c_tmp_name, tmp_path)) =
            reflink_clone_to_tmp(&parent_file, dst_path, parent_id, my_uid)?
        else {
            return Ok(None);
        };
        let mut tmp_guard = TmpFileGuard::new(dir_fd.as_raw_fd(), c_tmp_name.clone());

        let page = host_page_size();
        let total_pages = self.len / page;
        let (parent_bitmap, parent_data_pages) =
            build_data_page_bitmap(parent_file.as_raw_fd(), self.len, page);
        let page_states = query_page_states(self.ptr.as_ptr(), total_pages, page);

        let same_backing = self.backing_file == Some(parent_id);
        let is_anon = self.backing_file.is_none();

        let base_ptr = self.ptr.as_ptr();
        let mut parent_page_buf = ZeroizeBuf::new(page);
        let mut modified_bitmap = vec![0u8; total_pages.div_ceil(8)];
        let mut run_start: Option<usize> = None;
        let mut pages_written = 0u64;
        let mut pages_punched = 0u64;
        let mut delta_nonzero = 0i64;

        for page_idx in 0..total_pages {
            let state = page_states
                .as_ref()
                .map(|v| v[page_idx])
                .unwrap_or(PageState::PrivateOrDirty);
            let parent_has_data = bitmap_get(&parent_bitmap, page_idx);

            if same_backing
                && matches!(state, PageState::Untouched | PageState::CleanExternal)
            {
                if let Some(s) = run_start.take() {
                    write_mem_run(&tmp_file, base_ptr, s, page_idx, page, &tmp_path)?;
                }
                continue;
            }
            if is_anon && state == PageState::Untouched && !parent_has_data {
                if let Some(s) = run_start.take() {
                    write_mem_run(&tmp_file, base_ptr, s, page_idx, page, &tmp_path)?;
                }
                continue;
            }

            let off = page_idx * page;
            if is_anon && state == PageState::Untouched && parent_has_data {
                // Untouched anonymous page is guaranteed all-zero; avoid faulting a PTE.
                pread_exact_fd(parent_file.as_raw_fd(), &mut parent_page_buf.0, off as u64)?;
                if !page_is_all_zero(&parent_page_buf.0) {
                    if let Some(s) = run_start.take() {
                        write_mem_run(&tmp_file, base_ptr, s, page_idx, page, &tmp_path)?;
                    }
                    punch_or_zero_page(&tmp_file, off as u64, page, &tmp_path)?;
                    bitmap_set(&mut modified_bitmap, page_idx);
                    pages_punched += 1;
                    delta_nonzero -= 1;
                } else if let Some(s) = run_start.take() {
                    write_mem_run(&tmp_file, base_ptr, s, page_idx, page, &tmp_path)?;
                }
                continue;
            }

            let mem_slice = unsafe { std::slice::from_raw_parts(base_ptr.add(off), page) };
            let mem_is_zero = page_is_all_zero(mem_slice);

            if !parent_has_data {
                if !mem_is_zero {
                    bitmap_set(&mut modified_bitmap, page_idx);
                    pages_written += 1;
                    delta_nonzero += 1;
                    if run_start.is_none() {
                        run_start = Some(page_idx);
                    } else if let Some(s) = run_start {
                        if (page_idx - s) * page >= MAX_WRITE_BATCH {
                            write_mem_run(&tmp_file, base_ptr, s, page_idx, page, &tmp_path)?;
                            run_start = Some(page_idx);
                        }
                    }
                } else if let Some(s) = run_start.take() {
                    write_mem_run(&tmp_file, base_ptr, s, page_idx, page, &tmp_path)?;
                }
            } else {
                pread_exact_fd(parent_file.as_raw_fd(), &mut parent_page_buf.0, off as u64)?;
                if mem_slice == parent_page_buf.0.as_slice() {
                    if let Some(s) = run_start.take() {
                        write_mem_run(&tmp_file, base_ptr, s, page_idx, page, &tmp_path)?;
                    }
                } else if mem_is_zero {
                    if let Some(s) = run_start.take() {
                        write_mem_run(&tmp_file, base_ptr, s, page_idx, page, &tmp_path)?;
                    }
                    punch_or_zero_page(&tmp_file, off as u64, page, &tmp_path)?;
                    bitmap_set(&mut modified_bitmap, page_idx);
                    pages_punched += 1;
                    delta_nonzero -= 1;
                } else {
                    if page_is_all_zero(&parent_page_buf.0) {
                        delta_nonzero += 1;
                    }
                    bitmap_set(&mut modified_bitmap, page_idx);
                    pages_written += 1;
                    if run_start.is_none() {
                        run_start = Some(page_idx);
                    } else if let Some(s) = run_start {
                        if (page_idx - s) * page >= MAX_WRITE_BATCH {
                            write_mem_run(&tmp_file, base_ptr, s, page_idx, page, &tmp_path)?;
                            run_start = Some(page_idx);
                        }
                    }
                }
            }
        }
        if let Some(s) = run_start {
            write_mem_run(&tmp_file, base_ptr, s, total_pages, page, &tmp_path)?;
        }

        // Re-verify parent snapshot immutability before committing the delta file.
        let after_st = match stat_raw_fd(parent_file.as_raw_fd()) {
            Ok(v) => v,
            Err(_) => return Ok(None),
        };
        if !after_st.is_regular || after_st.id != parent_id {
            return Ok(None);
        }

        tmp_file
            .sync_all()
            .map_err(|e| format!("sync snapshot RAM '{}': {e}", tmp_path.display()))?;
        drop(tmp_file);
        rename_noreplace_at(dir_fd.as_raw_fd(), &c_tmp_name, &c_dst_name, dst_path)?;
        tmp_guard.disarm();

        // Persist SnapWeave-lite ancestor extent manifest alongside non-strict incremental snapshots
        // so descendant/sibling forks share canonical ancestor page-cache frames (>= 2 MiB, <= 128 VMAs).
        if !self.strict {
            let abs_parent = if parent_path.is_absolute() {
                parent_path.to_path_buf()
            } else if let Ok(cwd) = std::env::current_dir() {
                cwd.join(parent_path)
            } else {
                parent_path.to_path_buf()
            };
            if is_valid_weave_ancestor_path(&abs_parent) {
                let parent_weave = abs_parent
                    .parent()
                    .and_then(|d| {
                        RamWeaveManifest::read_from_file(
                            &d.join(RAM_WEAVE_FILE_NAME),
                            self.len as u64,
                        )
                        .ok()
                        .flatten()
                    });
                let manifest = build_ram_weave_manifest(
                    self.len as u64,
                    page,
                    &modified_bitmap,
                    RamWeaveAncestor {
                        path: abs_parent,
                        dev: parent_id.dev,
                        ino: parent_id.ino,
                        len: parent_id.len,
                    },
                    parent_weave.as_ref(),
                );
                if !manifest.extents.is_empty() {
                    if let Some(dst_dir) = dst_path.parent() {
                        let _ = manifest.write_to_file(&dst_dir.join(RAM_WEAVE_FILE_NAME));
                    }
                }
            }
        }

        let nonzero_pages = ((parent_data_pages as i64).saturating_add(delta_nonzero))
            .clamp(0, total_pages as i64) as u64;
        Ok(Some(SaveRamStats {
            nonzero_pages,
            used_reflink: true,
            pages_written,
            pages_punched,
        }))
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

struct TmpFileGuard {
    dir_fd: RawFd,
    c_name: Option<CString>,
}

impl TmpFileGuard {
    fn new(dir_fd: RawFd, c_name: CString) -> Self {
        Self {
            dir_fd,
            c_name: Some(c_name),
        }
    }

    fn disarm(&mut self) {
        self.c_name = None;
    }
}

impl Drop for TmpFileGuard {
    fn drop(&mut self) {
        if let Some(c) = self.c_name.take() {
            unsafe {
                let _ = libc::unlinkat(self.dir_fd, c.as_ptr(), 0);
            }
        }
    }
}

fn split_dst_and_tmp(dst_path: &Path) -> Result<(&Path, CString, CString, PathBuf), String> {
    let fname = dst_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("invalid snapshot RAM path '{}'", dst_path.display()))?;
    if fname.is_empty() || fname == "." || fname == ".." || fname.contains('/') {
        return Err(format!("invalid snapshot RAM path '{}'", dst_path.display()));
    }
    let parent = dst_path.parent().unwrap_or_else(|| Path::new("."));
    let dir = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let tmp_name = format!("{fname}.tmp");
    let c_dst = CString::new(fname.as_bytes())
        .map_err(|_| format!("invalid snapshot RAM name '{}'", dst_path.display()))?;
    let c_tmp = CString::new(tmp_name.as_bytes())
        .map_err(|_| format!("invalid tmp RAM name '{}'", dst_path.display()))?;
    Ok((dir, c_dst, c_tmp, dir.join(tmp_name)))
}

fn rename_noreplace_at(
    dir_fd: RawFd,
    c_tmp: &CString,
    c_dst: &CString,
    dst_path: &Path,
) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn renameatx_np(
                fromfd: libc::c_int,
                from: *const libc::c_char,
                tofd: libc::c_int,
                to: *const libc::c_char,
                flags: libc::c_uint,
            ) -> libc::c_int;
        }
        let rc = unsafe {
            renameatx_np(
                dir_fd,
                c_tmp.as_ptr(),
                dir_fd,
                c_dst.as_ptr(),
                MAC_RENAME_EXCL,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EEXIST) {
            return Err(format!(
                "snapshot RAM '{}' already exists",
                dst_path.display()
            ));
        }
        Err(format!("rename snapshot RAM '{}': {err}", dst_path.display()))
    }
    #[cfg(target_os = "linux")]
    {
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                dir_fd,
                c_tmp.as_ptr(),
                dir_fd,
                c_dst.as_ptr(),
                RENAME_NOREPLACE,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EEXIST) {
            return Err(format!(
                "snapshot RAM '{}' already exists",
                dst_path.display()
            ));
        }
        if matches!(err.raw_os_error(), Some(libc::ENOSYS | libc::EINVAL)) {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstatat(dir_fd, c_dst.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }
                == 0
            {
                return Err(format!(
                    "snapshot RAM '{}' already exists",
                    dst_path.display()
                ));
            }
            if unsafe { libc::renameat(dir_fd, c_tmp.as_ptr(), dir_fd, c_dst.as_ptr()) } == 0 {
                return Ok(());
            }
            let err2 = io::Error::last_os_error();
            return Err(format!(
                "rename snapshot RAM '{}': {err2}",
                dst_path.display()
            ));
        }
        Err(format!("rename snapshot RAM '{}': {err}", dst_path.display()))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (dir_fd, c_tmp, c_dst, dst_path);
        Err("rename_noreplace_at unsupported on this OS".to_string())
    }
}

fn is_valid_parent_ram_path(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty()
        || bytes
            .iter()
            .any(|&b| matches!(b, 0 | b'\r' | b'\n' | b'\t'))
    {
        return false;
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return false;
        }
    }
    true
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

#[inline]
pub(crate) fn page_is_all_zero(slice: &[u8]) -> bool {
    let mut chunks = slice.chunks_exact(8);
    if chunks.any(|c| u64::from_ne_bytes(c.try_into().unwrap()) != 0) {
        return false;
    }
    chunks.remainder().iter().all(|&b| b == 0)
}

fn write_all_at_file(file: &File, slice: &[u8], off: u64, path: &Path) -> Result<(), String> {
    let mut written = 0usize;
    while written < slice.len() {
        match file.write_at(&slice[written..], off + written as u64) {
            Ok(0) => {
                return Err(format!(
                    "short write to snapshot RAM '{}' at offset {:#x}",
                    path.display(),
                    off + written as u64
                ));
            }
            Ok(n) => written += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(format!(
                    "write snapshot RAM '{}' at offset {:#x}: {e}",
                    path.display(),
                    off + written as u64
                ));
            }
        }
    }
    Ok(())
}

fn write_mem_run(
    file: &File,
    base_ptr: *const u8,
    start_page: usize,
    end_page: usize,
    page: usize,
    path: &Path,
) -> Result<(), String> {
    let mut off = start_page * page;
    let end = end_page * page;
    while off < end {
        let chunk = (end - off).min(MAX_WRITE_BATCH);
        let slice = unsafe { std::slice::from_raw_parts(base_ptr.add(off), chunk) };
        write_all_at_file(file, slice, off as u64, path)?;
        off += chunk;
    }
    Ok(())
}

fn punch_or_zero_page(file: &File, off: u64, page: usize, path: &Path) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        if let (Ok(off_t), Ok(len_t)) = (libc::off_t::try_from(off), libc::off_t::try_from(page)) {
            loop {
                let rc = unsafe {
                    libc::fallocate(
                        file.as_raw_fd(),
                        libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                        off_t,
                        len_t,
                    )
                };
                if rc == 0 {
                    return Ok(());
                }
                if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        #[repr(C)]
        struct Fpunchhole {
            fp_flags: libc::c_uint,
            reserved: libc::c_uint,
            fp_offset: libc::off_t,
            fp_length: libc::off_t,
        }
        if let (Ok(off_t), Ok(len_t)) = (libc::off_t::try_from(off), libc::off_t::try_from(page)) {
            let mut ph = Fpunchhole {
                fp_flags: 0,
                reserved: 0,
                fp_offset: off_t,
                fp_length: len_t,
            };
            let rc = unsafe { libc::fcntl(file.as_raw_fd(), MAC_F_PUNCHHOLE, &mut ph) };
            if rc == 0 {
                return Ok(());
            }
        }
    }
    let zeros = vec![0u8; page];
    write_all_at_file(file, &zeros, off, path)
}

fn open_dir_nofollow(dir: &Path) -> Result<OwnedFd, String> {
    let c_dir = CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| format!("invalid snapshot directory '{}'", dir.display()))?;
    let fd = unsafe {
        libc::open(
            c_dir.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = io::Error::last_os_error();
        return Err(format!("open snapshot directory '{}': {err}", dir.display()));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

type ReflinkTmpResult = (OwnedFd, File, CString, CString, PathBuf);

fn reflink_clone_to_tmp(
    parent_file: &File,
    dst_path: &Path,
    parent_id: FileIdentity,
    my_uid: u32,
) -> Result<Option<ReflinkTmpResult>, String> {
    let (dst_dir, c_dst_name, c_tmp_name, tmp_path) = split_dst_and_tmp(dst_path)?;
    let dir_fd = open_dir_nofollow(dst_dir)?;

    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn fclonefileat(
                srcfd: libc::c_int,
                dst_dirfd: libc::c_int,
                dst: *const libc::c_char,
                flags: u32,
            ) -> libc::c_int;
        }
        let rc = unsafe {
            fclonefileat(
                parent_file.as_raw_fd(),
                dir_fd.as_raw_fd(),
                c_tmp_name.as_ptr(),
                CLONE_NOFOLLOW_OWNER,
            )
        };
        if rc != 0 {
            let errno = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            if matches!(
                errno,
                libc::ENOTSUP
                    | libc::EOPNOTSUPP
                    | libc::EXDEV
                    | libc::EINVAL
                    | libc::ENOSYS
                    | libc::EPERM
                    | libc::EACCES
                    | libc::ENOTTY
            ) {
                return Ok(None);
            }
            return Err(format!(
                "fclonefileat snapshot RAM '{}': errno={errno}",
                tmp_path.display()
            ));
        }
        let mut guard = TmpFileGuard::new(dir_fd.as_raw_fd(), c_tmp_name.clone());
        let fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_tmp_name.as_ptr(),
                libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = io::Error::last_os_error();
            return Err(format!(
                "open cloned snapshot RAM '{}': {err}",
                tmp_path.display()
            ));
        }
        let tmp_file = unsafe { File::from_raw_fd(fd) };
        // Stat BEFORE fchmod to prevent mutating a raced hardlink's permissions.
        let tmp_st = stat_raw_fd(tmp_file.as_raw_fd())?;
        if !tmp_st.is_regular
            || tmp_st.uid != my_uid
            || tmp_st.nlink != 1
            || tmp_st.id.len != parent_id.len
            || (tmp_st.id.dev == parent_id.dev && tmp_st.id.ino == parent_id.ino)
        {
            return Ok(None);
        }
        if unsafe { libc::fchmod(tmp_file.as_raw_fd(), 0o600) } != 0 {
            let err = io::Error::last_os_error();
            return Err(format!(
                "fchmod cloned snapshot RAM '{}': {err}",
                tmp_path.display()
            ));
        }
        guard.disarm();
        Ok(Some((dir_fd, tmp_file, c_dst_name, c_tmp_name, tmp_path)))
    }

    #[cfg(target_os = "linux")]
    {
        let fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_tmp_name.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            let err = io::Error::last_os_error();
            return Err(format!(
                "create snapshot RAM '{}': {err}",
                tmp_path.display()
            ));
        }
        let mut guard = TmpFileGuard::new(dir_fd.as_raw_fd(), c_tmp_name.clone());
        let tmp_file = unsafe { File::from_raw_fd(fd) };
        let rc = unsafe {
            libc::ioctl(
                tmp_file.as_raw_fd(),
                LINUX_FICLONE as _,
                parent_file.as_raw_fd(),
            )
        };
        if rc != 0 {
            let errno = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            if matches!(
                errno,
                libc::EOPNOTSUPP
                    | libc::EINVAL
                    | libc::ENOSYS
                    | libc::ENOTTY
                    | libc::EXDEV
                    | libc::EPERM
                    | libc::EACCES
            ) {
                return Ok(None);
            }
            return Err(format!(
                "ioctl(FICLONE) snapshot RAM '{}': errno={errno}",
                tmp_path.display()
            ));
        }
        let tmp_st = stat_raw_fd(tmp_file.as_raw_fd())?;
        if !tmp_st.is_regular
            || tmp_st.uid != my_uid
            || tmp_st.nlink != 1
            || tmp_st.id.len != parent_id.len
            || (tmp_st.id.dev == parent_id.dev && tmp_st.id.ino == parent_id.ino)
        {
            return Ok(None);
        }
        guard.disarm();
        Ok(Some((dir_fd, tmp_file, c_dst_name, c_tmp_name, tmp_path)))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (parent_file, dir_fd, c_dst_name, c_tmp_name, parent_id, my_uid, tmp_path);
        Ok(None)
    }
}

#[inline]
fn bitmap_get(bitmap: &[u8], idx: usize) -> bool {
    (bitmap[idx / 8] & (1u8 << (idx & 7))) != 0
}

#[inline]
fn bitmap_set(bitmap: &mut [u8], idx: usize) {
    bitmap[idx / 8] |= 1u8 << (idx & 7);
}

fn mark_bitmap_range(bitmap: &mut [u8], start_page: usize, end_page: usize, count: &mut u64) {
    for p in start_page..end_page {
        if !bitmap_get(bitmap, p) {
            bitmap_set(bitmap, p);
            *count += 1;
        }
    }
}

fn build_data_page_bitmap(fd: RawFd, len: usize, page: usize) -> (Vec<u8>, u64) {
    let total_pages = len / page;
    let mut bitmap = vec![0u8; total_pages.div_ceil(8)];
    let mut set_pages = 0u64;
    let total = len as u64;
    let mut pos = 0u64;

    while pos < total {
        let Ok(pos_off) = libc::off_t::try_from(pos) else {
            mark_bitmap_range(&mut bitmap, (pos as usize) / page, total_pages, &mut set_pages);
            break;
        };
        let data_start = unsafe { libc::lseek(fd, pos_off, libc::SEEK_DATA) };
        if data_start < 0 {
            let err = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            if err == libc::ENXIO {
                break;
            }
            mark_bitmap_range(&mut bitmap, (pos as usize) / page, total_pages, &mut set_pages);
            break;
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
            } else {
                mark_bitmap_range(
                    &mut bitmap,
                    (data_start as usize) / page,
                    total_pages,
                    &mut set_pages,
                );
                break;
            }
        } else {
            (hole_start as u64).min(total)
        };
        if data_end <= data_start {
            mark_bitmap_range(
                &mut bitmap,
                (data_start as usize) / page,
                total_pages,
                &mut set_pages,
            );
            break;
        }
        let p_start = (data_start as usize) / page;
        let p_end = ((data_end as usize).saturating_add(page - 1) / page).min(total_pages);
        mark_bitmap_range(&mut bitmap, p_start, p_end, &mut set_pages);
        pos = (p_end * page) as u64;
    }

    (bitmap, set_pages)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PageState {
    Untouched,
    CleanExternal,
    PrivateOrDirty,
}

fn query_page_states(ptr: *const u8, total_pages: usize, page: usize) -> Option<Vec<PageState>> {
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
        assert!(RAM_BASE + ARM64_40B_MAX_RAM as u64 <= crate::boot::PCIE_ECAM_HIGH_BASE);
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

    #[test]
    fn strict_map_private_and_reserved_fixed_use_anonymous_ram_and_preserve_hole() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let page = host_page_size();
        let ram_len = page * 32;
        let hole_start = (page * 16) as u64;
        let hole_size = (page * 8) as u64;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let ram_path = std::env::temp_dir().join(format!(
            "kido-mem-strict-{}-{nanos}.bin",
            std::process::id()
        ));

        let src = GuestMemory::allocate_with_options(
            0,
            ram_len,
            MemoryMappingOptions::cold_boot(IsolationProfile::Strict),
        )
        .unwrap()
        .with_hole(hole_start, hole_size);
        src.write_slice(page as u64, b"STRICT_LOW_PAGE").unwrap();
        src.write_slice(hole_start + hole_size + (page as u64) * 2, b"STRICT_HIGH_PG")
            .unwrap();
        src.save_sparse(&ram_path).unwrap();

        let f_direct = File::open(&ram_path).unwrap();
        let f_fixed = File::open(&ram_path).unwrap();
        let f_std = File::open(&ram_path).unwrap();

        let direct_strict = GuestMemory::map_private_opened_file(
            0,
            &f_direct,
            ram_len,
            MemoryMappingOptions::fork_restore(true, IsolationProfile::Strict),
        )
        .unwrap()
        .with_hole(hole_start, hole_size);

        let hole = ReservedMemory::reserve(0, ram_len * 2).unwrap();
        let fixed_strict = hole
            .map_private_fixed(
                f_fixed.as_raw_fd(),
                ram_len,
                MemoryMappingOptions::fork_restore(true, IsolationProfile::Strict),
            )
            .unwrap()
            .with_hole(hole_start, hole_size);

        let std_mem = GuestMemory::map_private_opened_file(
            0,
            &f_std,
            ram_len,
            MemoryMappingOptions::fork_restore(false, IsolationProfile::Standard),
        )
        .unwrap()
        .with_hole(hole_start, hole_size);

        assert!(direct_strict.is_strict());
        assert!(direct_strict.backing_file_id().is_none());
        assert!(fixed_strict.is_strict());
        assert!(fixed_strict.backing_file_id().is_none());
        assert!(!std_mem.is_strict());
        assert!(std_mem.backing_file_id().is_some());

        // Bit-for-bit identical across low and high RAM around the MMIO hole.
        for mem in [&direct_strict, &fixed_strict] {
            let mut low = [0u8; 15];
            let mut high = [0u8; 14];
            mem.read_slice(page as u64, &mut low).unwrap();
            mem.read_slice(hole_start + hole_size + (page as u64) * 2, &mut high)
                .unwrap();
            assert_eq!(&low, b"STRICT_LOW_PAGE");
            assert_eq!(&high, b"STRICT_HIGH_PG");
            let mut zero_chk = [0xffu8; 16];
            mem.read_slice((page * 5) as u64, &mut zero_chk).unwrap();
            assert!(zero_chk.iter().all(|&b| b == 0));
            assert!(mem.read_slice(hole_start, &mut low).is_err());
        }

        // Empirical kernel-level proof that strict mappings have zero file backing.
        #[cfg(target_os = "linux")]
        {
            let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
            for mem in [&direct_strict, &fixed_strict] {
                let target_addr = mem.host_ptr() as usize;
                let mut found = false;
                let mut header = String::new();
                let mut vm_flags = String::new();
                for line in smaps.lines() {
                    if let Some((range, _rest)) = line.split_once(' ') {
                        if let Some((s, e)) = range.split_once('-') {
                            if let (Ok(sa), Ok(ea)) =
                                (usize::from_str_radix(s, 16), usize::from_str_radix(e, 16))
                            {
                                if found {
                                    break;
                                }
                                if target_addr >= sa && target_addr < ea {
                                    found = true;
                                    header = line.to_string();
                                }
                                continue;
                            }
                        }
                    }
                    if found && line.starts_with("VmFlags:") {
                        vm_flags = line.to_string();
                    }
                }
                assert!(found, "failed to locate strict GuestMemory VMA in /proc/self/smaps");
                assert!(
                    !header.contains("kido-mem-strict-"),
                    "strict VMA must be anonymous, not file-backed: {header}"
                );
                let flags: Vec<&str> = vm_flags.split_whitespace().collect();
                assert!(
                    !flags.contains(&"mg"),
                    "strict VMA must not enable KSM (mg): {vm_flags}"
                );
                assert!(
                    !flags.contains(&"hg"),
                    "strict VMA must not enable THP (hg): {vm_flags}"
                );
                if Path::new("/sys/kernel/mm/transparent_hugepage/enabled").exists() {
                    assert!(
                        flags.contains(&"nh"),
                        "strict VMA must force MADV_NOHUGEPAGE (nh) when kernel supports THP: {vm_flags}"
                    );
                }
                assert!(
                    flags.contains(&"dd"),
                    "strict VMA must set MADV_DONTDUMP (dd): {vm_flags}"
                );
                assert!(
                    flags.contains(&"wf"),
                    "strict VMA must set MADV_WIPEONFORK (wf): {vm_flags}"
                );
            }
        }

        #[cfg(target_os = "macos")]
        {
            // Touch page 1 in std_mem read-only so it faults in as an external file page.
            let mut tmp = [0u8; 4];
            std_mem.read_slice(page as u64, &mut tmp).unwrap();
            let std_states = query_page_states(std_mem.host_ptr(), 32, page).unwrap();
            assert_eq!(
                std_states[1],
                PageState::CleanExternal,
                "standard mode read-only page should stay clean external"
            );
            for mem in [&direct_strict, &fixed_strict] {
                let st = query_page_states(mem.host_ptr(), 32, page).unwrap();
                assert_eq!(
                    st[1],
                    PageState::PrivateOrDirty,
                    "strict mode loaded page must be private anonymous, not external"
                );
                assert_eq!(
                    st[18],
                    PageState::PrivateOrDirty,
                    "strict mode high RAM page must be private anonymous"
                );
                assert_eq!(
                    st[10],
                    PageState::Untouched,
                    "strict mode sparse hole must stay untouched (0 RSS)"
                );
            }
        }

        // Verify mutations never leak across strict forks.
        direct_strict
            .write_slice(page as u64, b"MUTATED_STRICT1")
            .unwrap();
        let mut check = [0u8; 15];
        fixed_strict.read_slice(page as u64, &mut check).unwrap();
        assert_eq!(&check, b"STRICT_LOW_PAGE");

        let _ = std::fs::remove_file(&ram_path);
    }

    #[test]
    fn incremental_ram_snapshot_10_deep_chain_and_punch_hole_and_fallback() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let page = host_page_size();
        let num_pages = 48usize;
        let ram_len = page * num_pages;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "kido-mem-chain-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // Seed generation 0 with 16 non-zero pages (pages 0..16).
        let s0_path = dir.join("s0.bin");
        let base_mem = GuestMemory::allocate(RAM_BASE, ram_len).unwrap();
        for p in 0..16usize {
            let tag = format!("GEN0_PAGE_{p:02}");
            base_mem
                .write_slice(RAM_BASE + (p * page) as u64, tag.as_bytes())
                .unwrap();
        }
        let s0_nz = base_mem.save_sparse(&s0_path).unwrap();
        assert_eq!(s0_nz, 16);
        let mut expected_images: Vec<(PathBuf, Vec<u8>)> =
            vec![(s0_path.clone(), std::fs::read(&s0_path).unwrap())];

        // Build a 10-deep nested chain: each step maps parent MAP_PRIVATE, mutates 2 pages,
        // zeroes 1 previously non-zero page (testing hole punch), and saves incrementally.
        let mut prev_path = s0_path.clone();
        let mut saw_reflink = false;
        for gen in 1..=10usize {
            let parent_file = File::open(&prev_path).unwrap();
            let parent_id = file_identity_of_file(&parent_file).unwrap();
            let mem = GuestMemory::map_private_opened_file(
                RAM_BASE,
                &parent_file,
                ram_len,
                MemoryMappingOptions::fork_restore(false, IsolationProfile::Standard),
            )
            .unwrap();
            drop(parent_file);

            // Dirty one existing page (page 2) and one previously sparse page (16 + gen).
            let p_mod = 2usize;
            let p_new = 16 + gen;
            let p_zero = 4 + gen; // previously non-zero in gen 0 (4..15)
            let tag_mod = format!("GEN{gen:02}_MOD_PAGE2");
            let tag_new = format!("GEN{gen:02}_NEW_PAGE{p_new:02}");
            mem.write_slice(RAM_BASE + (p_mod * page) as u64, tag_mod.as_bytes())
                .unwrap();
            mem.write_slice(RAM_BASE + (p_new * page) as u64, tag_new.as_bytes())
                .unwrap();
            mem.zero_range(RAM_BASE + (p_zero * page) as u64, page)
                .unwrap();

            let mut expected = vec![0u8; ram_len];
            mem.read_slice(RAM_BASE, &mut expected).unwrap();

            let dst_path = dir.join(format!("s{gen}.bin"));
            let stats = mem
                .save_snapshot_ram_stats(&dst_path, Some((&prev_path, Some(parent_id))))
                .unwrap();
            if stats.used_reflink {
                saw_reflink = true;
                assert_eq!(
                    stats.pages_written, 2,
                    "gen {gen}: expected exactly 2 dirty pages written"
                );
                assert_eq!(
                    stats.pages_punched, 1,
                    "gen {gen}: expected exactly 1 zeroed page punched"
                );
            }
            let actual = std::fs::read(&dst_path).unwrap();
            assert_eq!(
                actual, expected,
                "gen {gen}: incremental RAM snapshot must be bit-for-bit identical"
            );
            expected_images.push((dst_path.clone(), expected));
            prev_path = dst_path;
        }

        // Verify ALL 11 generations (s0..s10) remain completely immutable and byte-exact.
        for (idx, (path, want)) in expected_images.iter().enumerate() {
            let got = std::fs::read(path).unwrap();
            assert_eq!(
                &got, want,
                "ancestor snapshot s{idx} was mutated or corrupted"
            );
        }

        // On macOS APFS, verify physical extent sharing via F_LOG2PHYS_EXT!
        #[cfg(target_os = "macos")]
        {
            assert!(saw_reflink, "expected APFS fclonefileat reflink on macOS");
            #[repr(C, packed(4))]
            struct Log2Phys {
                l2p_flags: u32,
                l2p_contigbytes: libc::off_t,
                l2p_devoffset: libc::off_t,
            }
            const F_LOG2PHYS_EXT: libc::c_int = 65;
            let phys_off = |p: &Path, file_off: usize| -> i64 {
                let f = File::open(p).unwrap();
                let mut l2p = Log2Phys {
                    l2p_flags: 0,
                    l2p_contigbytes: page as libc::off_t,
                    l2p_devoffset: file_off as libc::off_t,
                };
                let rc = unsafe { libc::fcntl(f.as_raw_fd(), F_LOG2PHYS_EXT, &mut l2p) };
                assert_eq!(rc, 0, "F_LOG2PHYS_EXT failed on {}", p.display());
                l2p.l2p_devoffset
            };
            // Page 0 was never modified across all 10 generations: must share physical block!
            assert_eq!(
                phys_off(&s0_path, 0),
                phys_off(&prev_path, 0),
                "unmodified page 0 in s10 must share physical APFS extent with s0"
            );
            // Page 2 was modified in s10: must occupy a distinct physical block from s0!
            assert_ne!(
                phys_off(&s0_path, 2 * page),
                phys_off(&prev_path, 2 * page),
                "modified page 2 in s10 must allocate a distinct APFS extent from s0"
            );
        }
        let _ = saw_reflink;

        // Verify strict anonymous VM NEVER reflinks from parent (breaks all physical extent sharing).
        let strict_f = File::open(&prev_path).unwrap();
        let strict_mem = GuestMemory::map_private_opened_file(
            RAM_BASE,
            &strict_f,
            ram_len,
            MemoryMappingOptions::fork_restore(false, IsolationProfile::Strict),
        )
        .unwrap();
        drop(strict_f);
        strict_mem
            .write_slice(RAM_BASE + (3 * page) as u64, b"STRICT_INC_DELTA")
            .unwrap();
        let mut strict_want = vec![0u8; ram_len];
        strict_mem.read_slice(RAM_BASE, &mut strict_want).unwrap();
        let strict_dst = dir.join("s_strict.bin");
        let strict_stats = strict_mem
            .save_snapshot_ram_stats(&strict_dst, Some((&prev_path, None)))
            .unwrap();
        assert!(
            !strict_stats.used_reflink,
            "strict VM snapshot must not reflink physical extents from parent"
        );
        assert_eq!(std::fs::read(&strict_dst).unwrap(), strict_want);

        // Verify atomic non-overwriting rename rejects existing dst_path.
        let dup_err = strict_mem
            .save_snapshot_ram_stats(&strict_dst, None)
            .unwrap_err();
        assert!(
            dup_err.contains("already exists"),
            "expected already-exists error, got: {dup_err}"
        );

        // Verify pre-existing .tmp file is NOT unlinked when save_sparse fails with EEXIST.
        let eexist_dst = dir.join("s_eexist.bin");
        let eexist_tmp = dir.join("s_eexist.bin.tmp");
        std::fs::write(&eexist_tmp, b"KEEP_ME_INTACT").unwrap();
        assert!(strict_mem.save_sparse(&eexist_dst).is_err());
        assert_eq!(
            std::fs::read(&eexist_tmp).unwrap(),
            b"KEEP_ME_INTACT",
            "save_sparse must not unlink a pre-existing .tmp file it did not create"
        );

        // Verify fallback when expected inode does not match on standard GuestMemory.
        let std_f2 = File::open(&prev_path).unwrap();
        let std_mem2 = GuestMemory::map_private_opened_file(
            RAM_BASE,
            &std_f2,
            ram_len,
            MemoryMappingOptions::fork_restore(false, IsolationProfile::Standard),
        )
        .unwrap();
        drop(std_f2);
        let mut std2_want = vec![0u8; ram_len];
        std_mem2.read_slice(RAM_BASE, &mut std2_want).unwrap();
        let bad_id = FileIdentity {
            dev: 0,
            ino: u64::MAX,
            len: ram_len as u64,
            mtime: 0,
            mtime_nsec: 0,
        };
        let fb_dst = dir.join("s_fallback.bin");
        let fb_stats = std_mem2
            .save_snapshot_ram_stats(&fb_dst, Some((&prev_path, Some(bad_id))))
            .unwrap();
        assert!(!fb_stats.used_reflink);
        assert_eq!(std::fs::read(&fb_dst).unwrap(), std2_want);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn arch_split_max_ram_and_dynamic_slot_va_defaults() {
        // ARM64 IPA RAM limits: 36-bit -> 63 GiB, 40-bit -> 255.25 GiB, 42/44/48-bit expand cleanly.
        assert_eq!(arm64_max_ram_for_ipa_bits(31), 0);
        assert_eq!(arm64_max_ram_for_ipa_bits(36), 63usize << 30);
        assert_eq!(arm64_max_ram_for_ipa_bits(40), ARM64_40B_MAX_RAM);
        assert_eq!(
            arm64_max_ram_for_ipa_bits(42),
            (4096usize << 30) - (512usize << 30) - (256usize << 20) - (1usize << 30)
        );
        assert_eq!(
            arm64_max_ram_for_ipa_bits(44),
            (16384usize << 30) - (512usize << 30) - (256usize << 20) - (1usize << 30)
        );
        assert_eq!(
            arm64_max_ram_for_ipa_bits(48),
            (262144usize << 30) - (512usize << 30) - (256usize << 20) - (1usize << 30)
        );

        // x86_64 phys_bits RAM limits account for the 1 GiB PCI hole (3..4 GiB), independent of ARM64 ECAM!
        assert_eq!(x86_max_ram_for_phys_bits(31), 0);
        assert_eq!(x86_max_ram_for_phys_bits(32), 3usize << 30);
        assert_eq!(x86_max_ram_for_phys_bits(36), 63usize << 30);
        assert_eq!(x86_max_ram_for_phys_bits(39), 511usize << 30);
        assert_eq!(x86_max_ram_for_phys_bits(46), 65535usize << 30);
        assert_eq!(x86_max_ram_for_phys_bits(48), 262143usize << 30);
        assert!(x86_max_ram_for_phys_bits(39) > ARM64_40B_MAX_RAM);

        // Zero-RSS slot VA hole reservation scales with host RAM and clamps to arch max.
        assert_eq!(
            default_slot_max_ram_mib_for(Some(16u64 << 30), ARM64_40B_MAX_RAM),
            65_536
        );
        assert_eq!(
            default_slot_max_ram_mib_for(Some(48u64 << 30), ARM64_40B_MAX_RAM),
            65_536
        );
        assert_eq!(
            default_slot_max_ram_mib_for(Some(128u64 << 30), ARM64_40B_MAX_RAM),
            131_072
        );
        assert_eq!(
            default_slot_max_ram_mib_for(Some(512u64 << 30), ARM64_40B_MAX_RAM),
            ARM64_40B_MAX_RAM >> 20
        );
        assert_eq!(
            default_slot_max_ram_mib_for(Some(512u64 << 30), x86_max_ram_for_phys_bits(46)),
            524_288
        );
        assert_eq!(
            default_slot_max_ram_mib_for(Some(4u64 << 30), arm64_max_ram_for_ipa_bits(36)),
            64_512
        );
        assert_eq!(
            default_slot_max_ram_mib_for(None, ARM64_40B_MAX_RAM),
            DEFAULT_SLOT_MAX_RAM_MIB
        );
        assert!(probe_host_ram_bytes().is_some());
    }

    #[test]
    fn tenant_isolation_preserves_cow_ram_mapping_while_strict_forces_anonymous() {
        let page = host_page_size();
        let ram_len = page * 4;
        let dir = std::env::temp_dir().join(format!(
            "kido-mem-tenant-cow-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ram_path = dir.join("ram.bin");
        let mut init = vec![0x3Cu8; ram_len];
        init[0..12].copy_from_slice(b"TENANT_BASE!");
        std::fs::write(&ram_path, &init).unwrap();

        // Cold boot disables THP under both Tenant and Strict, while keeping it for Standard.
        assert!(MemoryMappingOptions::cold_boot(IsolationProfile::Standard).hugepages);
        assert!(!MemoryMappingOptions::cold_boot(IsolationProfile::Tenant).hugepages);
        assert!(!MemoryMappingOptions::cold_boot(IsolationProfile::Strict).hugepages);

        // Two sibling Tenant mappings share file-backed MAP_PRIVATE CoW without leaking writes.
        let f1 = File::open(&ram_path).unwrap();
        let f2 = File::open(&ram_path).unwrap();
        let t1 = GuestMemory::map_private_opened_file(
            RAM_BASE,
            &f1,
            ram_len,
            MemoryMappingOptions::fork_restore(false, IsolationProfile::Tenant),
        )
        .unwrap();
        let t2 = ReservedMemory::reserve(RAM_BASE, ram_len * 2)
            .unwrap()
            .map_private_fixed(
                f2.as_raw_fd(),
                ram_len,
                MemoryMappingOptions::fork_restore(false, IsolationProfile::Tenant),
            )
            .unwrap();
        assert!(!t1.is_strict(), "tenant mode must preserve MAP_PRIVATE CoW");
        assert!(
            t1.backing_file_id().is_some(),
            "tenant MAP_PRIVATE mapping must retain backing file identity"
        );
        assert!(!t2.is_strict(), "tenant slot claim must preserve MAP_PRIVATE CoW");

        t1.write_slice(RAM_BASE, b"SIBLING_1_WR").unwrap();
        let mut buf2 = [0u8; 12];
        t2.read_slice(RAM_BASE, &mut buf2).unwrap();
        assert_eq!(&buf2, b"TENANT_BASE!", "CoW write must not leak to sibling");
        assert_eq!(&std::fs::read(&ram_path).unwrap()[..12], b"TENANT_BASE!");

        // Strict mode forces anonymous private copy (no backing file identity).
        let f3 = File::open(&ram_path).unwrap();
        let strict_mem = ReservedMemory::reserve(RAM_BASE, ram_len)
            .unwrap()
            .map_private_fixed(
                f3.as_raw_fd(),
                ram_len,
                MemoryMappingOptions::fork_restore(false, IsolationProfile::Strict),
            )
            .unwrap();
        assert!(strict_mem.is_strict());
        assert!(strict_mem.backing_file_id().is_none());

        drop(t1);
        drop(t2);
        drop(strict_mem);
        drop(f1);
        drop(f2);
        drop(f3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn advise_hot_extents_fd_handles_valid_oob_and_strict_profiles() {
        let page = host_page_size();
        let ram_len = page * 16;
        let dir = std::env::temp_dir().join(format!(
            "kido-mem-rdadvise-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ram_path = dir.join("ram.bin");
        std::fs::write(&ram_path, vec![0x5Au8; ram_len]).unwrap();

        let extents = vec![
            HotPageExtent {
                offset: 0,
                len: (page * 4) as u64,
            },
            // Out-of-bounds extent must be safely ignored.
            HotPageExtent {
                offset: (ram_len as u64) + (page as u64),
                len: page as u64,
            },
        ];

        let f_tenant = File::open(&ram_path).unwrap();
        let tenant_mem = GuestMemory::map_private_opened_file(
            RAM_BASE,
            &f_tenant,
            ram_len,
            MemoryMappingOptions::fork_restore(false, IsolationProfile::Tenant),
        )
        .unwrap();
        tenant_mem.advise_hot_extents_fd(f_tenant.as_raw_fd(), &extents);
        let mut buf = [0u8; 8];
        tenant_mem.read_slice(RAM_BASE, &mut buf).unwrap();
        assert_eq!(buf, [0x5Au8; 8]);

        let f_strict = File::open(&ram_path).unwrap();
        let strict_mem = GuestMemory::map_private_opened_file(
            RAM_BASE,
            &f_strict,
            ram_len,
            MemoryMappingOptions::fork_restore(false, IsolationProfile::Strict),
        )
        .unwrap();
        // Must no-op cleanly without touching host page cache under Strict mode.
        strict_mem.advise_hot_extents_fd(f_strict.as_raw_fd(), &extents);

        drop(tenant_mem);
        drop(strict_mem);
        drop(f_tenant);
        drop(f_strict);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn bitmap_bit(bitmap: &[u64], page_idx: usize) -> bool {
        (bitmap[page_idx >> 6] & (1u64 << (page_idx & 63))) != 0
    }

    fn dirty_page_indices(bitmap: &[u64]) -> Vec<usize> {
        let mut out = Vec::new();
        for (w_idx, &word) in bitmap.iter().enumerate() {
            let mut rem = word;
            while rem != 0 {
                let bit = rem.trailing_zeros() as usize;
                out.push((w_idx << 6) + bit);
                rem &= rem - 1;
            }
        }
        out
    }

    #[test]
    fn dma_dirty_tracker_disabled_fast_path_non_4k_pages_multi_word_and_oob() {
        for page_size in [4096usize, 16384, 65536] {
            let total_pages = 192usize; // 3 full u64 words
            let ram_len = total_pages * page_size;
            let tracker = DmaDirtyTracker::new(ram_len, page_size);

            assert!(!tracker.is_enabled());
            assert!(!tracker.is_allocated());
            assert_eq!(tracker.page_size(), page_size);
            assert_eq!(tracker.num_pages(), total_pages);
            assert_eq!(tracker.word_count(), 3);

            // Disabled fast path: writes do not allocate or mark any bits.
            tracker.mark_range(0, page_size * 10);
            tracker.mark_range(ram_len - 1, 1);
            assert!(!tracker.is_allocated());
            assert_eq!(tracker.take_bitmap(), vec![0u64; 3]);
            assert!(!tracker.is_allocated());

            // Enable allocates bitmap lazily and starts clean.
            tracker.enable();
            assert!(tracker.is_enabled());
            assert!(tracker.is_allocated());
            assert_eq!(tracker.take_bitmap(), vec![0u64; 3]);

            // Zero-length and out-of-bounds / overflowing ranges are safely ignored.
            tracker.mark_range(0, 0);
            tracker.mark_range(ram_len, 16);
            tracker.mark_range(ram_len + page_size, page_size);
            tracker.mark_range(usize::MAX, 4096);
            assert_eq!(tracker.take_bitmap(), vec![0u64; 3]);

            // Exact single-page boundary write marks only page 0 (never spills into page 1).
            tracker.mark_range(0, page_size);
            assert_eq!(dirty_page_indices(&tracker.take_bitmap()), vec![0]);

            // Cross-page write straddling page 1 and page 2.
            tracker.mark_range(page_size * 2 - 1, 2);
            assert_eq!(dirty_page_indices(&tracker.take_bitmap()), vec![1, 2]);

            // Multi-word range spanning words 0, 1, and 2 (pages 62..=130).
            tracker.mark_range(62 * page_size + 7, (130 - 62) * page_size + 1);
            let expected: Vec<usize> = (62..=130).collect();
            assert_eq!(dirty_page_indices(&tracker.take_bitmap()), expected);

            // Clamped tail write with saturating length marks up to the final page without panic.
            tracker.mark_range((total_pages - 2) * page_size + 3, usize::MAX);
            assert_eq!(
                dirty_page_indices(&tracker.take_bitmap()),
                vec![total_pages - 2, total_pages - 1]
            );

            // Idempotent enable preserves already-dirty pages; disable + re-enable clears stale bits.
            tracker.mark_range(5 * page_size, 16);
            tracker.enable();
            assert_eq!(dirty_page_indices(&tracker.take_bitmap()), vec![5]);

            tracker.mark_range(7 * page_size, 16);
            tracker.disable();
            assert!(!tracker.is_enabled());
            // New writes while disabled are ignored.
            tracker.mark_range(9 * page_size, 16);
            // Re-enable wipes undrained stale bits from previous disabled session.
            tracker.enable();
            assert_eq!(tracker.take_bitmap(), vec![0u64; 3]);
        }
    }

    #[test]
    fn guest_memory_dma_dirty_tracking_hooks_all_writes_hole_and_atomic_swap() {
        use std::sync::Arc;
        use std::thread;
        use std::time::{SystemTime, UNIX_EPOCH};

        let page = host_page_size();
        let num_pages = 80usize; // > 64 pages so word 0 and word 1 are both exercised
        let ram_len = num_pages * page;
        let hole_start = (40 * page) as u64;
        let hole_size = (16 * page) as u64;

        let mem = GuestMemory::allocate(0, ram_len)
            .unwrap()
            .with_hole(hole_start, hole_size);
        assert!(!mem.is_dma_dirty_tracking_enabled());
        assert_eq!(mem.dma_dirty_page_size(), page);

        // Disabled by default: writes leave bitmap completely clean.
        mem.write_slice(0, b"PRE_ENABLE").unwrap();
        mem.write_u8(page as u64, 0xAB).unwrap();
        assert!(mem.take_dma_dirty_bitmap().iter().all(|&w| w == 0));

        // Prepare backing file for pread_into_guest testing (including partial-read EOF).
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp_path = std::env::temp_dir().join(format!(
            "kido-dma-dirty-pread-{}-{nanos}.bin",
            std::process::id()
        ));
        std::fs::write(&tmp_path, vec![0x5Cu8; page + 64]).unwrap();
        let src_file = File::open(&tmp_path).unwrap();

        mem.enable_dma_dirty_tracking();
        assert!(mem.is_dma_dirty_tracking_enabled());

        // 1. write_slice (cross-page straddle across pages 2 and 3)
        mem.write_slice((3 * page - 4) as u64, b"STRADDLE").unwrap();
        // 2. zero_range (page 5)
        mem.zero_range((5 * page + 16) as u64, 32).unwrap();
        // 3. write_u8 (page 7)
        mem.write_u8((7 * page + 3) as u64, 0x42).unwrap();
        // 4. store_u16_le (page 9)
        mem.store_u16_le((9 * page + 8) as u64, 0x1234, Ordering::Release)
            .unwrap();
        // 5. store_u32_le (page 11)
        mem.store_u32_le((11 * page + 16) as u64, 0xdead_beef, Ordering::Release)
            .unwrap();
        // 6. pread_into_guest spanning pages 14 and 15
        let n = mem
            .pread_into_guest(&src_file, 0, (14 * page + 32) as u64, page + 32)
            .unwrap();
        assert_eq!(n, page + 32);
        // 7. High-RAM write above PCI hole (backing offset page 66 -> word 1, bit 2)
        let high_gpa = hole_start + hole_size + (26 * page) as u64;
        mem.write_slice(high_gpa, b"ABOVE_HOLE").unwrap();
        // 8. Reads must NOT mark pages dirty (page 20 remains clean)
        let mut rbuf = [0u8; 16];
        mem.read_slice((20 * page) as u64, &mut rbuf).unwrap();
        let _ = mem.read_u8((21 * page) as u64).unwrap();
        let _ = mem.load_u16_le((22 * page) as u64, Ordering::Acquire).unwrap();
        let _ = mem.load_u32_le((23 * page) as u64, Ordering::Acquire).unwrap();

        let bm = mem.take_dma_dirty_bitmap();
        assert_eq!(bm.len(), num_pages.div_ceil(64));
        assert_eq!(
            dirty_page_indices(&bm),
            vec![2, 3, 5, 7, 9, 11, 14, 15, 66]
        );
        assert!(!bitmap_bit(&bm, 20));
        assert!(!bitmap_bit(&bm, 21));

        // Second immediate take must be all zero (atomic swap cleared every word).
        assert!(mem.take_dma_dirty_bitmap().iter().all(|&w| w == 0));

        // Partial pread error after reading some bytes still marks written pages dirty.
        let partial_err = mem.pread_into_guest(&src_file, 0, (30 * page) as u64, page * 3);
        assert!(partial_err.is_err());
        assert_eq!(
            dirty_page_indices(&mem.take_dma_dirty_bitmap()),
            vec![30, 31]
        );

        let _ = std::fs::remove_file(&tmp_path);

        // Concurrent clear-before-read stress test: writers mutate distinct pages while a
        // reader atomically swaps dirty bitmaps and snapshots those pages. After joining all
        // writers and performing one final drain, the shadow copy MUST match guest RAM byte-for-byte.
        let shared = Arc::new(GuestMemory::allocate(RAM_BASE, 64 * page).unwrap());
        shared.enable_dma_dirty_tracking();
        let mut shadow = vec![0u8; 64 * page];
        let stop = Arc::new(AtomicBool::new(false));

        let mut writers = Vec::new();
        for tid in 0..4usize {
            let m = Arc::clone(&shared);
            writers.push(thread::spawn(move || {
                for iter in 1u64..=200 {
                    let p = (tid * 16) + ((iter as usize) % 16);
                    let val = ((tid as u64) << 48) | iter;
                    m.write_slice(RAM_BASE + (p * page) as u64, &val.to_le_bytes())
                        .unwrap();
                }
            }));
        }

        let reader_mem = Arc::clone(&shared);
        let reader_stop = Arc::clone(&stop);
        let reader = thread::spawn(move || {
            let mut local = vec![0u8; 64 * page];
            let mut page_buf = vec![0u8; page];
            while !reader_stop.load(Ordering::Acquire) {
                // Strictly clear bitmap BEFORE reading RAM pages.
                let dirty = reader_mem.take_dma_dirty_bitmap();
                for p in dirty_page_indices(&dirty) {
                    reader_mem
                        .read_slice(RAM_BASE + (p * page) as u64, &mut page_buf)
                        .unwrap();
                    local[p * page..(p + 1) * page].copy_from_slice(&page_buf);
                }
                thread::yield_now();
            }
            // Final post-pause drain guarantees convergence.
            let final_dirty = reader_mem.take_dma_dirty_bitmap();
            for p in dirty_page_indices(&final_dirty) {
                reader_mem
                    .read_slice(RAM_BASE + (p * page) as u64, &mut page_buf)
                    .unwrap();
                local[p * page..(p + 1) * page].copy_from_slice(&page_buf);
            }
            local
        });

        for w in writers {
            w.join().unwrap();
        }
        stop.store(true, Ordering::Release);
        shadow.copy_from_slice(&reader.join().unwrap());

        let mut actual = vec![0u8; 64 * page];
        shared.read_slice(RAM_BASE, &mut actual).unwrap();
        assert_eq!(
            shadow, actual,
            "clear-before-read DMA dirty tracking missed a concurrent write"
        );
    }

    #[test]
    fn hotset_prefault_bounds_clamp_and_strict_mode_skip() {
        let page = host_page_size();
        let ram_size = 4 * 1024 * 1024usize;
        let max_sync = SYNC_HOTSET_PREFAULT_MAX_BYTES; // 1 MiB

        // Extents totaling 2.5 MiB + out-of-bounds/unaligned entries.
        let extents = vec![
            HotPageExtent {
                offset: 0,
                len: 512 * 1024,
            },
            // Straddles the 1 MiB synchronous cap (512 KiB sync + 512 KiB async tail).
            HotPageExtent {
                offset: 1024 * 1024,
                len: 1024 * 1024,
            },
            // Entirely in async tail.
            HotPageExtent {
                offset: 2 * 1024 * 1024,
                len: 1024 * 1024,
            },
            // Unaligned extent safely aligns outward to page boundaries in tail (2 pages).
            HotPageExtent {
                offset: 123,
                len: page as u64,
            },
            // Zero-length unaligned extent and out-of-bounds extent must be skipped.
            HotPageExtent {
                offset: 123,
                len: 0,
            },
            HotPageExtent {
                offset: ram_size as u64,
                len: page as u64,
            },
        ];

        let (sync_part, tail_part) = clamp_hot_extents(&extents, max_sync, ram_size, page);
        let sync_bytes: u64 = sync_part.iter().map(|e| e.len).sum();
        let tail_bytes: u64 = tail_part.iter().map(|e| e.len).sum();
        assert_eq!(sync_bytes, max_sync as u64);
        assert_eq!(sync_part.len(), 2);
        assert_eq!(sync_part[1].offset, 1024 * 1024);
        assert_eq!(sync_part[1].len, 512 * 1024);
        assert_eq!(tail_bytes, 1536 * 1024 + (2 * page) as u64);
        assert_eq!(tail_part.len(), 3);
        assert_eq!(tail_part[0].offset, 1536 * 1024);
        assert_eq!(tail_part[0].len, 512 * 1024);
        assert_eq!(tail_part[2].offset, 0);
        assert_eq!(tail_part[2].len, (2 * page) as u64);

        // Standard mapping prefaults strictly <= 1 MiB synchronously.
        let std_mem = GuestMemory::allocate(RAM_BASE, ram_size).unwrap();
        let touched = std_mem.prefault_hotset_sync_bounded(&extents, max_sync);
        assert_eq!(touched, max_sync);
        assert_eq!(std_mem.prefault_hotset_sync_bounded(&extents, 0), 0);

        // Strict isolation mapping skips prefaulting (anonymous RAM already populated).
        let strict_mem = GuestMemory::allocate_with_options(
            RAM_BASE,
            ram_size,
            MemoryMappingOptions::cold_boot(IsolationProfile::Strict),
        )
        .unwrap();
        assert_eq!(strict_mem.prefault_hotset_sync_bounded(&extents, max_sync), 0);
    }

    #[test]
    fn dma_dirty_tracker_swap_dirty_pages_alias_clears_atomically() {
        let page = host_page_size();
        let mem = GuestMemory::allocate(RAM_BASE, 8 * page).unwrap();
        mem.enable_dma_dirty_tracking();
        mem.write_slice(RAM_BASE + (3 * page) as u64, &[0x5Au8; 16])
            .unwrap();
        let first = mem.swap_dma_dirty_pages();
        assert_eq!(dirty_page_indices(&first), vec![3]);
        let second = mem.swap_dma_dirty_pages();
        assert!(dirty_page_indices(&second).is_empty());
    }

    #[test]
    fn ram_weave_coalescing_vma_cap_strict_bypass_and_byte_exact_chain() {
        let page = host_page_size();
        let mib = 1024 * 1024usize;

        // 1. Verify >= 2 MiB coalescing and <= 128 VMA cap on synthetic 512 MiB layout.
        let big_ram = 512 * mib as u64;
        let big_pages = (big_ram as usize) / page;
        let mut mod_bits = vec![0u8; big_pages.div_ceil(8)];
        // Dirty 1 page every 3 MiB -> creates ~170 unmodified ~3 MiB runs (> 128 VMA cap).
        let stride_pages = (3 * mib) / page;
        let mut p = stride_pages - 1;
        while p < big_pages {
            bitmap_set(&mut mod_bits, p);
            p += stride_pages;
        }
        // Also create one small 1 MiB run at the end that must be filtered out (< 2 MiB).
        let anc_s0 = RamWeaveAncestor {
            path: PathBuf::from("/tmp/kido-weave-synth/s0/ram.bin"),
            dev: 1,
            ino: 100,
            len: big_ram,
        };
        let m_cap = build_ram_weave_manifest(big_ram, page, &mod_bits, anc_s0.clone(), None);
        assert_eq!(m_cap.extents.len(), RAM_WEAVE_MAX_VMAS);
        assert_eq!(m_cap.ancestors.len(), 1);
        for w in m_cap.extents.windows(2) {
            assert!(w[0].offset + w[0].len <= w[1].offset);
        }
        for ext in &m_cap.extents {
            assert!(ext.len >= RAM_WEAVE_MIN_EXTENT_BYTES);
        }
        // Encode/decode roundtrip + CRC verification.
        let encoded = m_cap.encode().unwrap();
        let decoded = RamWeaveManifest::decode(&encoded, big_ram).unwrap();
        assert_eq!(decoded, m_cap);
        let mut bad = encoded.clone();
        *bad.last_mut().unwrap() ^= 0xff;
        assert!(RamWeaveManifest::decode(&bad, big_ram).is_err());

        // 2. End-to-end 3-level lineage S0 -> S1 -> S2 with real files (10 MiB RAM).
        let dir = std::env::temp_dir().join(format!(
            "kido-ram-weave-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let s0_dir = dir.join("s0");
        let s1_dir = dir.join("s1");
        let s2_dir = dir.join("s2");
        let strict_dir = dir.join("strict");
        std::fs::create_dir_all(&s0_dir).unwrap();
        std::fs::create_dir_all(&s1_dir).unwrap();
        std::fs::create_dir_all(&s2_dir).unwrap();
        std::fs::create_dir_all(&strict_dir).unwrap();

        let ram_size = 10 * mib;
        let opts_std = MemoryMappingOptions::fork_restore(false, IsolationProfile::Standard);
        let opts_tenant = MemoryMappingOptions::fork_restore(false, IsolationProfile::Tenant);
        let opts_strict = MemoryMappingOptions::fork_restore(false, IsolationProfile::Strict);

        // Build S0 with deterministic per-page signatures across 10 MiB.
        let mem0 = GuestMemory::allocate(RAM_BASE, ram_size).unwrap();
        for pg in 0..(ram_size / page) {
            let off = (pg * page) as u64;
            let tag = [
                0xA0u8,
                (pg & 0xff) as u8,
                ((pg >> 8) & 0xff) as u8,
                0x5Au8,
            ];
            mem0.write_slice(RAM_BASE + off, &tag).unwrap();
        }
        let s0_ram = s0_dir.join("ram.bin");
        mem0.save_sparse(&s0_ram).unwrap();
        let s0_id = file_identity_of_file(&File::open(&s0_ram).unwrap()).unwrap();

        // S1 restores from S0, dirties 1 page at 4 MiB, saves incrementally from S0.
        let mem1 =
            GuestMemory::map_private_file_with_options(RAM_BASE, &s0_ram, ram_size, opts_std)
                .unwrap();
        mem1.write_slice(RAM_BASE + (4 * mib) as u64, b"S1-DIRTY-4M!!")
            .unwrap();
        let s1_ram = s1_dir.join("ram.bin");
        let s1_stats = mem1
            .save_snapshot_ram_stats(&s1_ram, Some((&s0_ram, Some(s0_id))))
            .unwrap();
        let s1_id = file_identity_of_file(&File::open(&s1_ram).unwrap()).unwrap();

        // S2 restores from S1, applies S1 weave (if generated), dirties 1 page at 7 MiB, saves from S1.
        let mem2 =
            GuestMemory::map_private_file_with_options(RAM_BASE, &s1_ram, ram_size, opts_std)
                .unwrap();
        let _ = mem2.apply_ram_weave_for_ram_path(&s1_ram, opts_std).unwrap();
        mem2.write_slice(RAM_BASE + (7 * mib) as u64, b"S2-DIRTY-7M!!")
            .unwrap();
        let s2_ram = s2_dir.join("ram.bin");
        let s2_stats = mem2
            .save_snapshot_ram_stats(&s2_ram, Some((&s1_ram, Some(s1_id))))
            .unwrap();

        // Verify multi-level manifest resolution directly (independent of host filesystem reflink support)
        // AND verify real file manifest when reflink is supported (macOS APFS / Linux XFS/Btrfs).
        let mut s1_mod = vec![0u8; (ram_size / page).div_ceil(8)];
        bitmap_set(&mut s1_mod, (4 * mib) / page);
        let s1_manifest = build_ram_weave_manifest(
            ram_size as u64,
            page,
            &s1_mod,
            RamWeaveAncestor {
                path: s0_ram.clone(),
                dev: s0_id.dev,
                ino: s0_id.ino,
                len: s0_id.len,
            },
            None,
        );
        // [0..4MiB) = 4MiB and [4MiB+page..10MiB) ~= 6MiB both point to S0.
        assert_eq!(s1_manifest.ancestors.len(), 1);
        assert_eq!(s1_manifest.ancestors[0].path, s0_ram);
        assert_eq!(s1_manifest.extents.len(), 2);

        let mut s2_mod = vec![0u8; (ram_size / page).div_ceil(8)];
        bitmap_set(&mut s2_mod, (7 * mib) / page);
        let s2_manifest = build_ram_weave_manifest(
            ram_size as u64,
            page,
            &s2_mod,
            RamWeaveAncestor {
                path: s1_ram.clone(),
                dev: s1_id.dev,
                ino: s1_id.ino,
                len: s1_id.len,
            },
            Some(&s1_manifest),
        );
        // All three unmodified >= 2 MiB ranges ([0..4MiB), [4MiB+page..7MiB), [7MiB+page..10MiB))
        // resolve canonically back to S0 (never duplicating on S1).
        assert_eq!(s2_manifest.ancestors.len(), 1);
        assert_eq!(s2_manifest.ancestors[0].path, s0_ram);
        assert_eq!(s2_manifest.extents.len(), 3);

        if s1_stats.used_reflink && s2_stats.used_reflink {
            let disk_s2 = RamWeaveManifest::read_from_file(
                &s2_dir.join(RAM_WEAVE_FILE_NAME),
                ram_size as u64,
            )
            .unwrap()
            .expect("reflink S2 must write ram.weave");
            assert_eq!(disk_s2.ancestors.len(), 1);
            assert_eq!(disk_s2.ancestors[0].ino, s0_id.ino);
            assert!(!disk_s2.extents.is_empty());
        }

        // Apply s2_manifest onto Standard and Tenant restored VMs and verify byte-exact RAM equivalence
        // + CoW isolation (writing to overlaid extent must not mutate S0 or S2 files).
        let s2_expected = std::fs::read(&s2_ram).unwrap();
        let s0_before = std::fs::read(&s0_ram).unwrap();
        for opts in [opts_std, opts_tenant] {
            let restored =
                GuestMemory::map_private_file_with_options(RAM_BASE, &s2_ram, ram_size, opts)
                    .unwrap();
            let applied = restored
                .apply_ram_weave_manifest(&s2_manifest, opts)
                .unwrap();
            assert_eq!(applied, 3);
            let mut got = vec![0u8; ram_size];
            restored.read_slice(RAM_BASE, &mut got).unwrap();
            assert_eq!(got, s2_expected, "SnapWeave-lite RAM must be byte-exact");
            // Mutate an overlaid extent (offset 0) and confirm MAP_PRIVATE CoW isolation.
            restored.write_slice(RAM_BASE, b"FORK-PRIVATE-WR!").unwrap();
        }
        assert_eq!(std::fs::read(&s0_ram).unwrap(), s0_before);
        assert_eq!(std::fs::read(&s2_ram).unwrap(), s2_expected);

        // CRITICAL SECURITY INVARIANT: Strict mode MUST bypass SnapWeave-lite completely
        // (0 overlaid VMAs, 100% MAP_ANONYMOUS RAM, and never writes ram.weave on save).
        let strict_restored =
            GuestMemory::map_private_file_with_options(RAM_BASE, &s2_ram, ram_size, opts_strict)
                .unwrap();
        assert!(strict_restored.is_strict());
        assert_eq!(
            strict_restored
                .apply_ram_weave_manifest(&s2_manifest, opts_strict)
                .unwrap(),
            0,
            "strict isolation must strictly bypass SnapWeave-lite ancestor overlays"
        );
        let strict_dst = strict_dir.join("ram.bin");
        let strict_stats = strict_restored
            .save_snapshot_ram_stats(&strict_dst, Some((&s2_ram, None)))
            .unwrap();
        assert!(!strict_stats.used_reflink);
        assert!(
            !strict_dir.join(RAM_WEAVE_FILE_NAME).exists(),
            "strict snapshot must never emit ram.weave"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
