use std::ffi::{CString, OsStr};
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Component, Path, PathBuf};

use crate::snapshot::RAM_FILE_NAME;
use crate::virtio::cow::IsolationProfile;

use super::snapshot::{
    bitmap_get, open_dir_nofollow, rename_noreplace_at, split_dst_and_tmp, TmpFileGuard,
};
use super::{
    apply_memory_madvise, host_page_size, stat_raw_fd, GuestMemory, MemoryMappingOptions,
    MIN_HOST_PAGE_SIZE,
};

pub const RAM_WEAVE_FILE_NAME: &str = "ram.weave";
pub const RAM_WEAVE_MAGIC: [u8; 8] = *b"KIDOWEV1";
pub const RAM_WEAVE_VERSION: u32 = 2;
pub const RAM_WEAVE_MIN_EXTENT_BYTES: u64 = 2 * 1024 * 1024;
pub const RAM_WEAVE_MAX_VMAS: usize = 128;
pub const RAM_WEAVE_MAX_ANCESTORS: usize = 32;
const RAM_WEAVE_HEADER_BYTES: usize = 28;
const RAM_WEAVE_ANCESTOR_FIXED_BYTES: usize = 42;
const RAM_WEAVE_MAX_PATH_BYTES: usize = 4096;
const RAM_WEAVE_MAX_FILE_BYTES: u64 = 256 * 1024;
const RAM_WEAVE_MAX_REL_DEPTH: usize = 2;
const NANOS_PER_SEC: i64 = 1_000_000_000;

/// Canonical ancestor `ram.bin` descriptor pinned by `(dev, ino, len, mtime, mtime_nsec)`
/// for cross-snapshot page-cache deduplication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RamWeaveAncestor {
    pub path: PathBuf,
    pub dev: u64,
    pub ino: u64,
    pub len: u64,
    pub mtime: i64,
    pub mtime_nsec: i64,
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

pub(super) fn is_valid_weave_ancestor_path(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.len() > RAM_WEAVE_MAX_PATH_BYTES || bytes.contains(&0) {
        return false;
    }
    if path.file_name() != Some(OsStr::new(RAM_FILE_NAME)) {
        return false;
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir | Component::CurDir) {
            return false;
        }
    }
    true
}

fn is_safe_weave_root(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.len() > RAM_WEAVE_MAX_PATH_BYTES || bytes.contains(&0) {
        return false;
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return false;
    }
    const BROAD_ROOTS: &[&str] = &[
        "/",
        "/tmp",
        "/private",
        "/private/tmp",
        "/var",
        "/private/var",
        "/var/tmp",
        "/private/var/tmp",
        "/var/lib",
        "/var/folders",
        "/private/var/folders",
        "/etc",
        "/private/etc",
        "/run",
        "/home",
        "/Users",
        "/root",
        "/dev",
        "/proc",
        "/sys",
        "/usr",
        "/bin",
        "/sbin",
        "/opt",
        "/srv",
        "/mnt",
    ];
    let norm = path.to_string_lossy();
    let trimmed = norm.trim_end_matches('/');
    let key = if trimmed.is_empty() { "/" } else { trimmed };
    if BROAD_ROOTS.contains(&key) {
        return false;
    }
    let tmp = std::env::temp_dir();
    if path == tmp {
        return false;
    }
    if let Ok(canon_tmp) = std::fs::canonicalize(&tmp) {
        if path == canon_tmp {
            return false;
        }
    }
    true
}

fn open_trusted_weave_root(trusted_root: &Path) -> Option<(PathBuf, OwnedFd)> {
    let bytes = trusted_root.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.len() > RAM_WEAVE_MAX_PATH_BYTES || bytes.contains(&0) {
        return None;
    }
    if trusted_root
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return None;
    }
    // Reject if the final trusted_root component itself is a symlink.
    let lmeta = std::fs::symlink_metadata(trusted_root).ok()?;
    if lmeta.file_type().is_symlink() || !lmeta.is_dir() {
        return None;
    }
    let canon_root = std::fs::canonicalize(trusted_root).ok()?;
    if !is_safe_weave_root(&canon_root) {
        return None;
    }
    let root_fd = open_dir_nofollow(&canon_root).ok()?;
    Some((canon_root, root_fd))
}

fn validate_normal_rel_components(rel: &Path, max_depth: usize) -> Option<Vec<&OsStr>> {
    let mut comps = Vec::with_capacity(max_depth);
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                let b = seg.as_bytes();
                if b.is_empty() || b.contains(&0) || b.contains(&b'/') {
                    return None;
                }
                comps.push(seg);
                if comps.len() > max_depth {
                    return None;
                }
            }
            _ => return None,
        }
    }
    if comps.is_empty() {
        return None;
    }
    Some(comps)
}

#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")))]
fn try_openat2_beneath_nofollow(root_fd: RawFd, rel: &Path) -> Result<Option<File>, ()> {
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    const SYS_OPENAT2: libc::c_long = 437;
    const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_BENEATH: u64 = 0x08;

    let Ok(c_rel) = CString::new(rel.as_os_str().as_bytes()) else {
        return Err(());
    };
    let how = OpenHow {
        flags: (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW) as u64,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };
    let fd = unsafe {
        libc::syscall(
            SYS_OPENAT2,
            root_fd,
            c_rel.as_ptr(),
            (&how as *const OpenHow).cast::<libc::c_void>(),
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd >= 0 {
        return Ok(Some(unsafe { File::from_raw_fd(fd as RawFd) }));
    }
    let errno = io::Error::last_os_error().raw_os_error();
    if errno == Some(libc::ENOSYS) {
        return Ok(None);
    }
    Err(())
}

/// Opens `rel` strictly beneath `root_fd`, rejecting any symlink or traversal at any
/// intermediate or leaf component without TOCTOU races.
fn open_relative_beneath_nofollow(
    root_fd: RawFd,
    rel: &Path,
    max_depth: usize,
) -> Option<File> {
    let comps = validate_normal_rel_components(rel, max_depth)?;

    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        match try_openat2_beneath_nofollow(root_fd, rel) {
            Ok(Some(file)) => return Some(file),
            Ok(None) => {}
            Err(()) => return None,
        }
    }

    let mut owned_dir: Option<OwnedFd> = None;
    let mut cur_fd = root_fd;
    let (leaf, dirs) = comps.split_last()?;
    for seg in dirs {
        let c_seg = CString::new(seg.as_bytes()).ok()?;
        let next_fd = unsafe {
            libc::openat(
                cur_fd,
                c_seg.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            return None;
        }
        let next_owned = unsafe { OwnedFd::from_raw_fd(next_fd) };
        cur_fd = next_owned.as_raw_fd();
        owned_dir = Some(next_owned);
    }
    let c_leaf = CString::new(leaf.as_bytes()).ok()?;
    let file_fd = unsafe {
        libc::openat(
            cur_fd,
            c_leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    drop(owned_dir);
    if file_fd < 0 {
        return None;
    }
    Some(unsafe { File::from_raw_fd(file_fd) })
}

fn resolve_contained_rel_path<'a>(
    candidate: &'a Path,
    trusted_root: &Path,
    canon_root: &Path,
) -> Option<&'a Path> {
    if !candidate.is_absolute() {
        return None;
    }
    if candidate
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return None;
    }
    let rel = candidate
        .strip_prefix(canon_root)
        .or_else(|_| candidate.strip_prefix(trusted_root))
        .ok()?;
    validate_normal_rel_components(rel, RAM_WEAVE_MAX_REL_DEPTH)?;
    Some(rel)
}

/// Resolves the implicit trusted containment root for a snapshot `ram.bin` path.
///
/// - `Strict`: always returns `None` (weave disabled).
/// - `Tenant`: locks containment strictly to the snapshot's own directory (`ram_path.parent()`),
///   disabling cross-directory / cross-snapshot ancestor mappings unless the caller explicitly
///   verifies a tenant snapshot root.
/// - `Standard`: allows the parent snapshot store directory only if it passes `is_safe_weave_root`,
///   falling back to the snapshot's own directory otherwise.
pub(crate) fn resolve_weave_trusted_root(
    ram_path: &Path,
    isolation: IsolationProfile,
) -> Option<PathBuf> {
    if isolation.forces_anonymous_ram() {
        return None;
    }
    let snap_dir = ram_path.parent()?;
    if isolation.is_hardened() {
        return Some(snap_dir.to_path_buf());
    }
    if let Some(store_dir) = snap_dir.parent() {
        if let Ok(lmeta) = std::fs::symlink_metadata(store_dir) {
            if !lmeta.file_type().is_symlink() && lmeta.is_dir() {
                if let Ok(canon_store) = std::fs::canonicalize(store_dir) {
                    if is_safe_weave_root(&canon_store) {
                        return Some(store_dir.to_path_buf());
                    }
                }
            }
        }
    }
    Some(snap_dir.to_path_buf())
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
            if !(0..NANOS_PER_SEC).contains(&anc.mtime_nsec) {
                return Err(format!(
                    "invalid ram weave ancestor mtime_nsec {}",
                    anc.mtime_nsec
                ));
            }
            let pbytes = anc.path.as_os_str().as_bytes();
            let plen = u16::try_from(pbytes.len())
                .map_err(|_| "ram weave ancestor path length overflows u16".to_string())?;
            payload.extend_from_slice(&anc.dev.to_le_bytes());
            payload.extend_from_slice(&anc.ino.to_le_bytes());
            payload.extend_from_slice(&anc.len.to_le_bytes());
            payload.extend_from_slice(&anc.mtime.to_le_bytes());
            payload.extend_from_slice(&anc.mtime_nsec.to_le_bytes());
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
            if payload.len() - pos < RAM_WEAVE_ANCESTOR_FIXED_BYTES {
                return Err("truncated ram weave ancestor entry".to_string());
            }
            let dev = u64::from_le_bytes(payload[pos..pos + 8].try_into().unwrap());
            let ino = u64::from_le_bytes(payload[pos + 8..pos + 16].try_into().unwrap());
            let len = u64::from_le_bytes(payload[pos + 16..pos + 24].try_into().unwrap());
            let mtime = i64::from_le_bytes(payload[pos + 24..pos + 32].try_into().unwrap());
            let mtime_nsec = i64::from_le_bytes(payload[pos + 32..pos + 40].try_into().unwrap());
            let plen =
                u16::from_le_bytes(payload[pos + 40..pos + 42].try_into().unwrap()) as usize;
            pos += RAM_WEAVE_ANCESTOR_FIXED_BYTES;
            if !(0..NANOS_PER_SEC).contains(&mtime_nsec) {
                return Err("invalid ram weave ancestor mtime_nsec".to_string());
            }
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
                mtime,
                mtime_nsec,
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

    #[allow(dead_code)]
    pub fn write_to_file(&self, path: &Path) -> Result<(), String> {
        self.write_to_file_with_sync(path, true)
    }

    pub fn write_to_file_with_sync(&self, path: &Path, sync: bool) -> Result<(), String> {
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
        if sync {
            file.sync_data()
                .map_err(|e| format!("sync ram weave '{}': {e}", tmp_path.display()))?;
        }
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
                if let Some(existing) = ancestors.iter().position(|a| {
                    a.dev == anc.dev
                        && a.ino == anc.ino
                        && a.len == anc.len
                        && a.mtime == anc.mtime
                        && a.mtime_nsec == anc.mtime_nsec
                        && a.path == anc.path
                }) {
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

    let parent_idx: u16 = if let Some(existing) = ancestors.iter().position(|a| {
        a.dev == parent.dev
            && a.ino == parent.ino
            && a.len == parent.len
            && a.mtime == parent.mtime
            && a.mtime_nsec == parent.mtime_nsec
            && a.path == parent.path
    }) {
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

impl GuestMemory {
    /// Overlays coarse unmodified ancestor extents (`>= 2 MiB`, `<= 128` VMAs) onto their
    /// canonical ancestor `ram.bin` FDs via `MAP_PRIVATE | MAP_FIXED` so concurrent VMs
    /// restored across multi-level reflink snapshot lineages share physical page-cache frames.
    ///
    /// Security invariants:
    /// - Strictly bypassed under `--isolation=strict` (`self.strict || opts.isolation.forces_anonymous_ram()`).
    /// - Every ancestor path MUST resolve strictly inside `trusted_root` (canonicalized, non-broad
    ///   directory) via `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` on Linux or component-wise
    ///   `openat(O_NOFOLLOW)` on macOS/fallback.
    /// - Opened ancestor FDs MUST be regular `ram.bin` files owned by `geteuid()` matching exact
    ///   `(dev, ino, len, mtime, mtime_nsec)`.
    ///
    /// Must only be called before registering KVM/HVF memory slots.
    pub fn apply_ram_weave_manifest(
        &self,
        manifest: &RamWeaveManifest,
        trusted_root: &Path,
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
        let Some((canon_root, root_fd)) = open_trusted_weave_root(trusted_root) else {
            return Ok(0);
        };

        let page = host_page_size();
        let page_mask = (page as u64) - 1;
        let my_uid = unsafe { libc::geteuid() } as u32;

        // Open and strictly verify each referenced ancestor ram.bin beneath trusted_root
        // before remapping any VMA.
        let mut opened: Vec<Option<File>> = Vec::with_capacity(manifest.ancestors.len());
        for anc in &manifest.ancestors {
            if !is_valid_weave_ancestor_path(&anc.path)
                || anc.len != self.len as u64
                || !(0..NANOS_PER_SEC).contains(&anc.mtime_nsec)
            {
                opened.push(None);
                continue;
            }
            let Some(rel) = resolve_contained_rel_path(&anc.path, trusted_root, &canon_root) else {
                opened.push(None);
                continue;
            };
            let Some(file) =
                open_relative_beneath_nofollow(root_fd.as_raw_fd(), rel, RAM_WEAVE_MAX_REL_DEPTH)
            else {
                opened.push(None);
                continue;
            };
            let ok = stat_raw_fd(file.as_raw_fd()).is_ok_and(|st| {
                st.is_regular
                    && st.uid == my_uid
                    && st.id.dev == anc.dev
                    && st.id.ino == anc.ino
                    && st.id.len == anc.len
                    && st.id.mtime == anc.mtime
                    && st.id.mtime_nsec == anc.mtime_nsec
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

    /// Loads a sibling `ram.weave` manifest next to `ram_path` and applies it strictly within
    /// `trusted_root` using symlink-free containment for both `ram.weave` and every ancestor.
    #[allow(dead_code)]
    pub fn apply_ram_weave_for_ram_path_in_root(
        &self,
        ram_path: &Path,
        trusted_root: &Path,
        opts: MemoryMappingOptions,
    ) -> Result<usize, String> {
        if self.strict || opts.isolation.forces_anonymous_ram() {
            return Ok(0);
        }
        let Some(dir) = ram_path.parent() else {
            return Ok(0);
        };
        let Some((canon_root, root_fd)) = open_trusted_weave_root(trusted_root) else {
            return Ok(0);
        };
        let weave_path = dir.join(RAM_WEAVE_FILE_NAME);
        let Some(weave_rel) = resolve_contained_rel_path(&weave_path, trusted_root, &canon_root)
        else {
            return Ok(0);
        };
        let Some(mut f) =
            open_relative_beneath_nofollow(root_fd.as_raw_fd(), weave_rel, RAM_WEAVE_MAX_REL_DEPTH)
        else {
            return Ok(0);
        };
        let my_uid = unsafe { libc::geteuid() } as u32;
        let Ok(st) = stat_raw_fd(f.as_raw_fd()) else {
            return Ok(0);
        };
        if !st.is_regular || st.uid != my_uid || st.id.len > RAM_WEAVE_MAX_FILE_BYTES {
            return Ok(0);
        }
        let mut raw = Vec::with_capacity(st.id.len as usize);
        if f.read_to_end(&mut raw).is_err() {
            return Ok(0);
        }
        let Ok(manifest) = RamWeaveManifest::decode(&raw, self.len as u64) else {
            return Ok(0);
        };
        drop(f);
        drop(root_fd);
        self.apply_ram_weave_manifest(&manifest, trusted_root, opts)
    }

    /// Best-effort loader for a sibling `ram.weave` manifest next to `ram_path`.
    /// Strictly bypassed in `Strict` isolation. Under `Tenant` isolation, containment is locked
    /// strictly to the snapshot's own directory (`ram_path.parent()`), disabling cross-snapshot
    /// ancestor overlays unless a verified tenant root is explicitly supplied via
    /// [`Self::apply_ram_weave_for_ram_path_in_root`]. Missing, out-of-root, symlinked, or
    /// malformed manifests degrade gracefully to `Ok(0)`, while an `mmap(MAP_FIXED)` failure
    /// returns `Err`.
    #[allow(dead_code)]
    pub fn apply_ram_weave_for_ram_path(
        &self,
        ram_path: &Path,
        opts: MemoryMappingOptions,
    ) -> Result<usize, String> {
        let Some(trusted_root) = resolve_weave_trusted_root(ram_path, opts.isolation) else {
            return Ok(0);
        };
        self.apply_ram_weave_for_ram_path_in_root(ram_path, &trusted_root, opts)
    }
}
