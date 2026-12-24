use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::CString;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use crate::cow_io::{
    acquire_exclusive_flock, clear_nonblock, dup_fd_cloexec, open_dir_nofollow,
    open_file_in_dir_nofollow, open_regular_nofollow, open_rel_dir_nofollow, open_subdir_nofollow,
    read_exact_at_retry, sync_all_retry, sync_dir_fd, write_all_at_retry, BaseDiskReader,
    CowError, IsolationProfile, SpillStore, COW_BLOCK_SIZE, COW_BLOCK_SIZE_USIZE,
};
use crate::cow3::config::{Cow3Config, Cow3ConfigPatch};
use crate::cow3::format::{
    compute_key_check, constant_time_eq32, Cow3Descriptor, Cow3VolumeHeader, PhysAddr,
    COW3_HDR_BYTES, COW3_KIND_DESC, COW3_KIND_VOL, COW3_MAGIC, HDR_FLAG_DEDUP, HDR_FLAG_ENC,
    PHYS_TOMBSTONE, PHYS_UNALLOC, SEG_HDR_BYTES,
};
use crate::cow3::gc::{compute_snap_merkle, load_radix_node, run_gc_pass, GcStats};
use crate::cow3::manifest::{ManifestLog, SnapRecord};
use crate::cow3::radix::{Leaf16Entry, NodeKind, RadixCache, RadixGeometry, RadixNode};
use crate::cow3::segment::SegmentStore;
use crate::crypto::{
    read_urandom_seed, zeroize_bytes, Aes256Xts, ZeroizingBuf, ZeroizingBytes, ZeroizingKey,
};

static LEASE_SEQ: AtomicU64 = AtomicU64::new(1);
static DESC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static TIP_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static HDR_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static FLATTEN_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub(super) fn parent_dir_or_dot(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

pub(super) fn validate_single_filename<'a>(path: &'a Path, label: &str) -> Result<&'a str, String> {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("invalid {label} filename '{}'", path.display()))?;
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\0')
    {
        return Err(format!("invalid {label} filename '{name}'"));
    }
    Ok(name)
}

pub const HEADER_FILE_NAME: &str = "header.kc3";
pub const MANIFEST_FILE_NAME: &str = "manifest.log";
pub const SEGS_DIR_NAME: &str = "segs";
pub const LEASES_DIR_NAME: &str = "leases";
const MAX_PENDING_TOMBSTONES: usize = 262_144;
const MAX_EPHEMERAL_TOMBSTONES: usize = MAX_PENDING_TOMBSTONES * 4;
const MIN_PENDING_TOMBSTONES: usize = 4096;
const FLATTEN_CHUNK_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cow3SnapSummary {
    pub snap_id: u64,
    pub parent_id: u64,
    pub epoch: u64,
    pub delta_bytes_written: u64,
    pub merkle_root: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cow3InspectInfo {
    pub arena_dir: PathBuf,
    pub arena_uuid: [u8; 16],
    pub version: u32,
    pub profile: crate::cow3::config::Cow3Profile,
    pub isolation: IsolationProfile,
    pub encrypted: bool,
    pub dedup_offline: bool,
    pub block_bytes: u32,
    pub subcluster_bits: u8,
    pub segment_max_bytes: u64,
    pub disk_bytes: u64,
    pub base_sha256: [u8; 32],
    pub base_sparse_hash: bool,
    pub epoch: u64,
    pub latest_snap_id: u64,
    pub snapshot_count: usize,
    pub snapshots: Vec<Cow3SnapSummary>,
    pub segment_count: usize,
    pub segment_bytes: u64,
    pub allocated_bytes: u64,
    pub quarantined_segments: usize,
    pub manifest_bytes: u64,
    pub active_leases: usize,
    pub fd_lru_cap: u32,
    pub read_coalesce_bytes: u32,
    pub radix_cache_entries: u32,
    pub gc_live_ratio_pct: u8,
    pub gc_geometric_ratio: u8,
    pub gc_grace_epochs: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompactStats {
    pub gc: GcStats,
    pub segment_bytes_before: u64,
    pub segment_bytes_after: u64,
    pub manifest_bytes_before: u64,
    pub manifest_bytes_after: u64,
}

fn verify_locked_header_inode(
    arena_dir_fd: RawFd,
    hdr_file: &File,
    arena_dir: &Path,
) -> Result<(), String> {
    let fmeta = hdr_file
        .metadata()
        .map_err(|e| format!("stat locked KIDOCOW3 header in '{}': {e}", arena_dir.display()))?;
    let c_hdr = CString::new(HEADER_FILE_NAME.as_bytes())
        .map_err(|_| "invalid NUL in header filename".to_string())?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::fstatat(
            arena_dir_fd,
            c_hdr.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(format!(
            "KIDOCOW3 header '{}' was removed while waiting for lock: {}",
            arena_dir.join(HEADER_FILE_NAME).display(),
            io::Error::last_os_error()
        ));
    }
    #[allow(clippy::unnecessary_cast)]
    let same = (st.st_mode & libc::S_IFMT) == libc::S_IFREG
        && (st.st_dev as u64) == fmeta.dev()
        && (st.st_ino as u64) == fmeta.ino();
    if !same {
        return Err(format!(
            "KIDOCOW3 header '{}' was replaced while waiting for lock",
            arena_dir.join(HEADER_FILE_NAME).display()
        ));
    }
    Ok(())
}

/// Acquires a blocking exclusive advisory `flock` (retried on `EINTR`) on `file`.
pub(crate) fn acquire_exclusive_flock_blocking(
    file: &File,
    path: &Path,
    label: &str,
) -> Result<(), String> {
    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(format!("lock {label} '{}': {err}", path.display()));
    }
}

/// Reads a 32-byte `0600` strict master key file without following symlinks.
pub fn read_strict_key_file(path: &Path) -> Result<ZeroizingKey, String> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("open KIDOCOW3 key file '{}': {e}", path.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("stat KIDOCOW3 key file '{}': {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "KIDOCOW3 key file '{}' is not a regular file",
            path.display()
        ));
    }
    if (meta.permissions().mode() & 0o077) != 0 {
        return Err(format!(
            "KIDOCOW3 key file '{}' has overly permissive mode {:o} (require 0600)",
            path.display(),
            meta.permissions().mode() & 0o777
        ));
    }
    if meta.len() != 32 {
        return Err(format!(
            "KIDOCOW3 key file '{}' must be exactly 32 bytes (got {})",
            path.display(),
            meta.len()
        ));
    }
    clear_nonblock(f.as_raw_fd());
    let mut key = ZeroizingKey([0u8; 32]);
    read_exact_at_retry(&f, 0, &mut key.0)
        .map_err(|e| format!("read KIDOCOW3 key file '{}': {e}", path.display()))?;
    if key.0 == [0u8; 32] {
        return Err(format!(
            "KIDOCOW3 key file '{}' contains all-zero key",
            path.display()
        ));
    }
    Ok(key)
}

/// Generates a fresh 32-byte CSPRNG strict master key and writes it exclusively (`O_EXCL`, `0600`)
/// anchored to an `O_NOFOLLOW` parent directory FD.
pub fn generate_strict_key_file(path: &Path) -> Result<ZeroizingKey, String> {
    let parent = parent_dir_or_dot(path);
    let file_name = validate_single_filename(path, "KIDOCOW3 key")?;
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)
        .map_err(|e| format!("create key parent '{}': {e}", parent.display()))?;
    let parent_fd = open_dir_nofollow(parent, "KIDOCOW3 key parent")?;
    let c_name =
        CString::new(file_name.as_bytes()).map_err(|_| "invalid NUL in key filename".to_string())?;
    let mut key = ZeroizingKey(read_urandom_seed()?);
    if key.0 == [0u8; 32] {
        key.0[0] = 1;
    }
    let f = open_file_in_dir_nofollow(parent_fd.as_raw_fd(), file_name, true, true, false, 0o600)
        .map_err(|e| format!("create KIDOCOW3 key file '{}': {e}", path.display()))?;
    let res = (|| -> Result<(), String> {
        write_all_at_retry(&f, &key.0, 0)
            .map_err(|e| format!("write KIDOCOW3 key file '{}': {e}", path.display()))?;
        sync_all_retry(&f)
            .map_err(|e| format!("sync KIDOCOW3 key file '{}': {e}", path.display()))?;
        sync_dir_fd(parent_fd.as_raw_fd())
            .map_err(|e| format!("sync KIDOCOW3 key dir '{}': {e}", parent.display()))?;
        Ok(())
    })();
    if let Err(e) = res {
        drop(f);
        unsafe {
            libc::unlinkat(parent_fd.as_raw_fd(), c_name.as_ptr(), 0);
        }
        return Err(e);
    }
    Ok(key)
}

/// Best-effort zeroizes and unlinks a strict master key file using an `O_NOFOLLOW`-anchored parent FD.
pub fn zeroize_and_unlink_key_file(path: &Path) {
    let parent = parent_dir_or_dot(path);
    let Ok(file_name) = validate_single_filename(path, "KIDOCOW3 key") else {
        return;
    };
    let Ok(parent_fd) = open_dir_nofollow(parent, "KIDOCOW3 key parent") else {
        return;
    };
    if let Ok(f) =
        open_file_in_dir_nofollow(parent_fd.as_raw_fd(), file_name, true, false, false, 0o600)
    {
        if let Ok(meta) = f.metadata() {
            if meta.is_file() && meta.len() == 32 {
                let _ = write_all_at_retry(&f, &[0u8; 32], 0);
                let _ = sync_all_retry(&f);
            }
        }
    }
    if let Ok(c_name) = CString::new(file_name.as_bytes()) {
        unsafe {
            libc::unlinkat(parent_fd.as_raw_fd(), c_name.as_ptr(), 0);
        }
        let _ = sync_dir_fd(parent_fd.as_raw_fd());
    }
}

/// Atomically persists a container's owned `KIDOCOW3` tip `snap_id` to `path`.
pub fn write_tip_file_atomic(path: &Path, snap_id: u64) -> Result<(), String> {
    let parent = parent_dir_or_dot(path);
    let parent_fd = open_dir_nofollow(parent, "KIDOCOW3 tip parent")?;
    let dst_name = validate_single_filename(path, "KIDOCOW3 tip")?;
    let seq = TIP_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".tip.tmp.{}.{seq}", std::process::id());
    let c_tmp = CString::new(tmp_name.as_bytes()).map_err(|_| "invalid NUL in tip temp".to_string())?;
    let c_dst = CString::new(dst_name.as_bytes()).map_err(|_| "invalid NUL in tip name".to_string())?;
    let f = open_file_in_dir_nofollow(parent_fd.as_raw_fd(), &tmp_name, true, true, false, 0o600)
        .map_err(|e| format!("create KIDOCOW3 tip temp '{}': {e}", tmp_name))?;
    let body = format!("{snap_id}\n");
    let res = (|| -> Result<(), String> {
        write_all_at_retry(&f, body.as_bytes(), 0)
            .map_err(|e| format!("write KIDOCOW3 tip: {e}"))?;
        sync_all_retry(&f).map_err(|e| format!("sync KIDOCOW3 tip: {e}"))?;
        let rc = unsafe {
            libc::renameat(
                parent_fd.as_raw_fd(),
                c_tmp.as_ptr(),
                parent_fd.as_raw_fd(),
                c_dst.as_ptr(),
            )
        };
        if rc != 0 {
            return Err(format!(
                "rename KIDOCOW3 tip '{}': {}",
                path.display(),
                io::Error::last_os_error()
            ));
        }
        sync_dir_fd(parent_fd.as_raw_fd()).map_err(|e| format!("sync KIDOCOW3 tip dir: {e}"))?;
        Ok(())
    })();
    if res.is_err() {
        drop(f);
        unsafe {
            libc::unlinkat(parent_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
        }
    }
    res
}

/// Counts active flocked leases in `leases/` strictly read-only (never unlinks stale files).
fn count_active_leases_ro(leases_dir: &Path, leases_dir_fd: RawFd) -> Result<usize, CowError> {
    let rd = match std::fs::read_dir(leases_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(CowError::Io(e.raw_os_error().unwrap_or(libc::EIO))),
    };
    let mut active = 0usize;
    for entry in rd {
        let entry = entry.map_err(|e| CowError::Io(e.raw_os_error().unwrap_or(libc::EIO)))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.starts_with("lease-") || !name.ends_with(".lock") {
            continue;
        }
        let file = match open_file_in_dir_nofollow(leases_dir_fd, &name, false, false, false, 0o600)
        {
            Ok(f) => f,
            Err(CowError::Io(libc::ENOENT)) => continue,
            Err(_) => {
                active += 1;
                continue;
            }
        };
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            // Stale lease from an exited process; do not unlink during read-only inspect.
            let _ = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
        } else {
            active += 1;
        }
    }
    Ok(active)
}

/// Holds a process-scoped flock-backed epoch lease preventing GC from unlinking
/// any segment reachable at or after `epoch`. Published atomically (create temp,
/// acquire flock, write fixed-width epoch, rename) so scanners never observe an
/// unlocked or 0-byte lease file.
pub struct EpochLease {
    leases_dir_fd: OwnedFd,
    name: String,
    path: PathBuf,
    file: File,
    epoch: u64,
}

impl EpochLease {
    pub fn acquire(leases_dir: &Path, epoch: u64) -> Result<Self, String> {
        let _ = DirBuilder::new().recursive(true).mode(0o700).create(leases_dir);
        let dir_fd = open_dir_nofollow(leases_dir, "KIDOCOW3 leases")?;
        Self::acquire_in_dir(dir_fd, leases_dir, epoch)
    }

    pub(crate) fn acquire_in_dir(
        leases_dir_fd: OwnedFd,
        leases_dir: &Path,
        epoch: u64,
    ) -> Result<Self, String> {
        Self::acquire_in_dir_raw(leases_dir_fd, leases_dir, epoch).map_err(|(_, msg)| msg)
    }

    pub(crate) fn acquire_in_dir_raw(
        leases_dir_fd: OwnedFd,
        leases_dir: &Path,
        epoch: u64,
    ) -> Result<Self, (i32, String)> {
        let seq = LEASE_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let tmp_name = format!(".tmp-lease-{pid}-{seq}");
        let final_name = format!("lease-{pid}-{seq}.lock");

        let file = open_file_in_dir_nofollow(
            leases_dir_fd.as_raw_fd(),
            &tmp_name,
            true,
            true,
            false,
            0o600,
        )
        .map_err(|e| {
            let errno = match e {
                CowError::Io(code) => code,
                CowError::NoSpace => libc::ENOSPC,
                CowError::ReadOnly => libc::EROFS,
                _ => libc::EIO,
            };
            (errno, format!("create lease temp '{tmp_name}': {e}"))
        })?;

        let c_tmp = CString::new(tmp_name.as_bytes()).unwrap();
        let c_final = CString::new(final_name.as_bytes()).unwrap();

        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            let errno = err.raw_os_error().unwrap_or(libc::EIO);
            drop(file);
            unsafe {
                libc::unlinkat(leases_dir_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
            }
            return Err((errno, format!("lock lease '{tmp_name}': {err}")));
        }

        let body = format!("{epoch:020}\n");
        if let Err(e) = write_all_at_retry(&file, body.as_bytes(), 0) {
            let errno = match e {
                CowError::Io(code) => code,
                CowError::NoSpace => libc::ENOSPC,
                _ => libc::EIO,
            };
            drop(file);
            unsafe {
                libc::unlinkat(leases_dir_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
            }
            return Err((errno, format!("write lease epoch: {e}")));
        }

        let rrc = unsafe {
            libc::renameat(
                leases_dir_fd.as_raw_fd(),
                c_tmp.as_ptr(),
                leases_dir_fd.as_raw_fd(),
                c_final.as_ptr(),
            )
        };
        if rrc != 0 {
            let err = io::Error::last_os_error();
            let errno = err.raw_os_error().unwrap_or(libc::EIO);
            drop(file);
            unsafe {
                libc::unlinkat(leases_dir_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
            }
            return Err((errno, format!("publish lease '{final_name}': {err}")));
        }

        let path = leases_dir.join(&final_name);
        Ok(Self {
            leases_dir_fd,
            name: final_name,
            path,
            file,
            epoch,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Overwrites the fixed-width 21-byte epoch in place (never truncates to 0 bytes).
    pub fn update_epoch(&mut self, epoch: u64) -> Result<(), CowError> {
        self.epoch = epoch;
        let body = format!("{epoch:020}\n");
        write_all_at_retry(&self.file, body.as_bytes(), 0)
    }
}

impl Drop for EpochLease {
    fn drop(&mut self) {
        if let Ok(c_name) = CString::new(self.name.as_bytes()) {
            // Unlink while still holding flock so a concurrent scanner cannot race.
            unsafe {
                libc::unlinkat(self.leases_dir_fd.as_raw_fd(), c_name.as_ptr(), 0);
            }
        }
    }
}

fn scan_min_lease_epoch(
    leases_dir: &Path,
    leases_dir_fd: RawFd,
    exclude_name: Option<&str>,
) -> Result<Option<u64>, CowError> {
    let rd = match std::fs::read_dir(leases_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(CowError::Io(e.raw_os_error().unwrap_or(libc::EIO))),
    };
    let mut min_epoch: Option<u64> = None;
    for entry in rd {
        let entry = entry.map_err(|e| CowError::Io(e.raw_os_error().unwrap_or(libc::EIO)))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.starts_with("lease-") || !name.ends_with(".lock") {
            continue;
        }
        if exclude_name == Some(name.as_str()) {
            continue;
        }
        let file = match open_file_in_dir_nofollow(leases_dir_fd, &name, true, false, false, 0o600)
        {
            Ok(f) => f,
            Err(CowError::Io(libc::ENOENT)) => continue,
            Err(_) => {
                // Fail-safe: unreadable lease entry pins floor at epoch 0.
                return Ok(Some(0));
            }
        };
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            // Stale lease from an exited process: verify (dev, ino) matches before unlinking
            // while still holding flock.
            if let Ok(fd_meta) = file.metadata() {
                if let Ok(c_name) = CString::new(name.as_bytes()) {
                    let mut st: libc::stat = unsafe { std::mem::zeroed() };
                    let s_rc = unsafe {
                        libc::fstatat(leases_dir_fd, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
                    };
                    #[allow(clippy::unnecessary_cast)]
                    let same_inode = s_rc == 0
                        && (st.st_dev as u64) == fd_meta.dev()
                        && (st.st_ino as u64) == fd_meta.ino();
                    if same_inode {
                        unsafe {
                            libc::unlinkat(leases_dir_fd, c_name.as_ptr(), 0);
                        }
                    }
                }
            }
            drop(file);
            continue;
        }
        let mut raw = [0u8; 64];
        let parsed = file
            .read_at(&mut raw, 0)
            .ok()
            .and_then(|n| std::str::from_utf8(&raw[..n]).ok())
            .and_then(|s| s.trim().parse::<u64>().ok());
        // If an active flock holder exists but epoch text cannot be parsed, fail safe at epoch 0.
        let ep = parsed.unwrap_or(0);
        min_epoch = Some(match min_epoch {
            Some(cur) => cur.min(ep),
            None => ep,
        });
    }
    Ok(min_epoch)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockSource {
    Base,
    Zero,
    Seg { seg_id: u32, byte_off: u64 },
}

pub enum DirtyBlock {
    Data(Box<[u8; COW_BLOCK_SIZE_USIZE]>),
    Tombstone,
}

impl Drop for DirtyBlock {
    fn drop(&mut self) {
        if let Self::Data(ref mut d) = self {
            zeroize_bytes(d.as_mut_slice());
        }
    }
}

pub struct Cow3Arena {
    arena_dir: PathBuf,
    arena_dir_fd: OwnedFd,
    leases_dir_fd: OwnedFd,
    /// Immutable exclusive writer lock held on `header.kc3` (never renamed).
    _writer_lock: Option<File>,
    /// Epoch lease acquired BEFORE reading `manifest.log` so concurrent GC never
    /// unlinks segments needed by this open arena (RO or RW).
    arena_lease: Option<EpochLease>,
    pub(super) hdr: Cow3VolumeHeader,
    cfg: Cow3Config,
    pub(super) geom: RadixGeometry,
    pub(super) base: Option<BaseDiskReader>,
    pub(super) segments: SegmentStore,
    pub(super) manifest: ManifestLog,
    pub(super) radix_cache: RadixCache,
    pub(super) read_only: bool,
    pinned_roots: Vec<Vec<u64>>,
}

impl Cow3Arena {
    /// Creates a new `KIDOCOW3` arena directory backed by `base_path`.
    /// Under `--isolation=strict`, `strict_key` MUST be provided (32-byte per-tenant CSPRNG key).
    pub fn create(
        arena_dir: &Path,
        base_path: &Path,
        cfg: Cow3Config,
        strict_key: Option<[u8; 32]>,
    ) -> Result<Self, String> {
        let key_guard = strict_key.map(ZeroizingKey);
        Self::create_with_key(arena_dir, base_path, cfg, key_guard.as_ref())
    }

    /// Creates a new `KIDOCOW3` arena directory backed by `base_path`, borrowing `strict_key`
    /// without duplicating raw key bytes across stack frames.
    pub fn create_with_key(
        arena_dir: &Path,
        base_path: &Path,
        cfg: Cow3Config,
        strict_key: Option<&ZeroizingKey>,
    ) -> Result<Self, String> {
        cfg.validate()?;
        let mut base = BaseDiskReader::open_lazy(base_path, cfg.isolation)?;
        let disk_bytes = (base.len() / 512) * 512;
        if disk_bytes == 0 {
            return Err(format!("base disk '{}' too small", base_path.display()));
        }
        let base_sha256 = base.sparse_sha256()?;

        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(arena_dir)
            .map_err(|e| format!("create KIDOCOW3 arena '{}': {e}", arena_dir.display()))?;
        let arena_dir_fd = open_dir_nofollow(arena_dir, "KIDOCOW3 arena")?;

        let segs_dir = arena_dir.join(SEGS_DIR_NAME);
        DirBuilder::new()
            .mode(0o700)
            .create(&segs_dir)
            .or_else(|e| {
                if e.kind() == io::ErrorKind::AlreadyExists {
                    Ok(())
                } else {
                    Err(e)
                }
            })
            .map_err(|e| format!("create KIDOCOW3 segs dir '{}': {e}", segs_dir.display()))?;
        let leases_dir = arena_dir.join(LEASES_DIR_NAME);
        DirBuilder::new()
            .mode(0o700)
            .create(&leases_dir)
            .or_else(|e| {
                if e.kind() == io::ErrorKind::AlreadyExists {
                    Ok(())
                } else {
                    Err(e)
                }
            })
            .map_err(|e| format!("create KIDOCOW3 leases dir '{}': {e}", leases_dir.display()))?;
        let leases_dir_fd = open_subdir_nofollow(arena_dir_fd.as_raw_fd(), LEASES_DIR_NAME, "KIDOCOW3 leases")?;

        let mut seed = ZeroizingKey(read_urandom_seed()?);
        let mut arena_uuid = [0u8; 16];
        arena_uuid.copy_from_slice(&seed.0[..16]);
        if arena_uuid == [0u8; 16] {
            arena_uuid[0] = 1;
        }
        zeroize_bytes(&mut seed.0);

        let (key_check, cipher) = match cfg.isolation {
            IsolationProfile::Standard => {
                if strict_key.is_some() {
                    return Err(
                        "master key is only valid under --isolation=tenant or --isolation=strict"
                            .to_string(),
                    );
                }
                ([0u8; 32], None)
            }
            IsolationProfile::Tenant | IsolationProfile::Strict => {
                let key = strict_key.ok_or_else(|| {
                    format!(
                        "{} KIDOCOW3 arena requires a 32-byte per-tenant master key",
                        cfg.isolation.as_str()
                    )
                })?;
                if key.0 == [0u8; 32] {
                    return Err("KIDOCOW3 master key must be non-zero".to_string());
                }
                let kc = compute_key_check(&key.0, &arena_uuid);
                let xts = Aes256Xts::from_ephemeral_master_key(key.0);
                (kc, Some(xts))
            }
        };

        let hdr = Cow3VolumeHeader::from_config(&cfg, disk_bytes, arena_uuid, base_sha256, key_check)?;
        let geom = RadixGeometry::new(hdr.disk_bytes, hdr.block_bytes, hdr.subcluster_bits)?;

        // Write `header.kc3` atomically via temp + fsync + renameat while holding flock so
        // concurrent `inspect --all` callers never observe a 0-byte header file.
        let hdr_seq = HDR_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let hdr_tmp_name = format!(".{HEADER_FILE_NAME}.tmp.{}.{hdr_seq}", std::process::id());
        let c_hdr_tmp = CString::new(hdr_tmp_name.as_bytes())
            .map_err(|_| "invalid NUL in header temp".to_string())?;
        let c_hdr_dst = CString::new(HEADER_FILE_NAME.as_bytes())
            .map_err(|_| "invalid NUL in header name".to_string())?;
        let hdr_file = open_file_in_dir_nofollow(
            arena_dir_fd.as_raw_fd(),
            &hdr_tmp_name,
            true,
            true,
            false,
            0o600,
        )
        .map_err(|e| format!("create KIDOCOW3 header temp: {e}"))?;
        let hdr_pub = (|| -> Result<(), String> {
            acquire_exclusive_flock(&hdr_file, &arena_dir.join(HEADER_FILE_NAME), "KIDOCOW3 arena")?;
            write_all_at_retry(&hdr_file, &hdr.encode(), 0)
                .map_err(|e| format!("write KIDOCOW3 header: {e}"))?;
            sync_all_retry(&hdr_file).map_err(|e| format!("sync KIDOCOW3 header: {e}"))?;
            // Publish atomically without replacement via linkat(2): if another creator raced to
            // create header.kc3, linkat fails atomically with EEXIST instead of clobbering it.
            let rc = unsafe {
                libc::linkat(
                    arena_dir_fd.as_raw_fd(),
                    c_hdr_tmp.as_ptr(),
                    arena_dir_fd.as_raw_fd(),
                    c_hdr_dst.as_ptr(),
                    0,
                )
            };
            if rc != 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EEXIST) {
                    return Err(format!(
                        "KIDOCOW3 header '{}' already exists",
                        arena_dir.join(HEADER_FILE_NAME).display()
                    ));
                }
                return Err(format!("publish KIDOCOW3 header: {err}"));
            }
            unsafe {
                libc::unlinkat(arena_dir_fd.as_raw_fd(), c_hdr_tmp.as_ptr(), 0);
            }
            sync_dir_fd(arena_dir_fd.as_raw_fd())
                .map_err(|e| format!("sync KIDOCOW3 arena dir: {e}"))?;
            Ok(())
        })();
        if let Err(e) = hdr_pub {
            drop(hdr_file);
            unsafe {
                libc::unlinkat(arena_dir_fd.as_raw_fd(), c_hdr_tmp.as_ptr(), 0);
            }
            return Err(e);
        }

        let lease_fd_dup = open_subdir_nofollow(arena_dir_fd.as_raw_fd(), LEASES_DIR_NAME, "KIDOCOW3 leases")?;
        let arena_lease = Some(EpochLease::acquire_in_dir(lease_fd_dup, &leases_dir, 0)?);

        let manifest = ManifestLog::open(
            arena_dir_fd.as_raw_fd(),
            MANIFEST_FILE_NAME,
            geom.l0_slots,
            hdr.disk_bytes,
            hdr.block_bytes,
            hdr.subcluster_bits,
            false,
        )?;
        let _ = sync_dir_fd(arena_dir_fd.as_raw_fd());

        let segments = SegmentStore::open(
            arena_dir_fd.as_raw_fd(),
            segs_dir,
            SEGS_DIR_NAME,
            hdr.arena_uuid,
            hdr.segment_max_bytes,
            cfg.fd_lru_cap,
            cfg.isolation,
            false,
            cipher,
            manifest.state.next_seg_id,
            manifest.state.active_seg_id,
            manifest.state.active_seg_tail,
        )?;
        let radix_cache = RadixCache::new(cfg.radix_cache_entries);

        Ok(Self {
            arena_dir: arena_dir.to_path_buf(),
            arena_dir_fd,
            leases_dir_fd,
            _writer_lock: Some(hdr_file),
            arena_lease,
            hdr,
            cfg,
            geom,
            base: Some(base),
            segments,
            manifest,
            radix_cache,
            read_only: false,
            pinned_roots: Vec::new(),
        })
    }

    pub fn open(
        arena_dir: &Path,
        base_path: &Path,
        runtime_override: Option<&Cow3Config>,
        read_only: bool,
        strict_key: Option<[u8; 32]>,
    ) -> Result<Self, String> {
        let key_guard = strict_key.map(ZeroizingKey);
        let patch = runtime_override.map(Cow3ConfigPatch::from_config);
        Self::open_with_patch(
            arena_dir,
            base_path,
            patch.as_ref(),
            read_only,
            key_guard.as_ref(),
        )
    }

    pub fn open_with_patch(
        arena_dir: &Path,
        base_path: &Path,
        runtime_patch: Option<&Cow3ConfigPatch>,
        read_only: bool,
        strict_key: Option<&ZeroizingKey>,
    ) -> Result<Self, String> {
        let arena_dir_fd = open_dir_nofollow(arena_dir, "KIDOCOW3 arena")?;
        Self::open_anchored_inner(
            arena_dir_fd,
            arena_dir,
            Some(base_path),
            runtime_patch,
            read_only,
            false,
            false,
            strict_key,
        )
    }

    /// Opens an existing arena read-write using a blocking exclusive `flock` on `header.kc3`,
    /// verifying `base_path` SHA-256 (for `cow3 snapshot` / `cow3 flatten`).
    pub fn open_rw_blocking(
        arena_dir: &Path,
        base_path: &Path,
        runtime_patch: Option<&Cow3ConfigPatch>,
        strict_key: Option<&ZeroizingKey>,
    ) -> Result<Self, String> {
        let arena_dir_fd = open_dir_nofollow(arena_dir, "KIDOCOW3 arena")?;
        Self::open_anchored_inner(
            arena_dir_fd,
            arena_dir,
            Some(base_path),
            runtime_patch,
            false,
            true,
            false,
            strict_key,
        )
    }

    /// Opens an existing arena read-write with a blocking exclusive `flock` without opening or
    /// hashing `base.img` (for O(1) metadata/GC/compact/branch/delete operations that never read
    /// base blocks). Always verifies strict `key_check` when the arena is encrypted.
    pub fn open_meta_rw_blocking(
        arena_dir: &Path,
        runtime_patch: Option<&Cow3ConfigPatch>,
        strict_key: Option<&ZeroizingKey>,
    ) -> Result<Self, String> {
        let arena_dir_fd = open_dir_nofollow(arena_dir, "KIDOCOW3 arena")?;
        Self::open_anchored_inner(
            arena_dir_fd,
            arena_dir,
            None,
            runtime_patch,
            false,
            true,
            false,
            strict_key,
        )
    }

    /// Opens an existing arena read-only with an active `EpochLease` without opening or hashing
    /// `base.img` (for lockstep `KC3DLT01` delta export of committed snapshots).
    pub fn open_meta_ro(
        arena_dir: &Path,
        runtime_patch: Option<&Cow3ConfigPatch>,
        strict_key: Option<&ZeroizingKey>,
    ) -> Result<Self, String> {
        let arena_dir_fd = open_dir_nofollow(arena_dir, "KIDOCOW3 arena")?;
        Self::open_anchored_inner(
            arena_dir_fd,
            arena_dir,
            None,
            runtime_patch,
            true,
            false,
            false,
            strict_key,
        )
    }

    /// Opens an existing arena read-only for a shared-arena `Cow3Disk`, optionally allowing
    /// strict `O_DIRECT`/`F_NOCACHE` isolation over an unencrypted standard parent arena.
    pub(crate) fn open_ro_shared(
        arena_dir: &Path,
        base_path: &Path,
        runtime_patch: Option<&Cow3ConfigPatch>,
        allow_strict_ro_standard: bool,
        strict_key: Option<&ZeroizingKey>,
    ) -> Result<Self, String> {
        let arena_dir_fd = open_dir_nofollow(arena_dir, "KIDOCOW3 arena")?;
        Self::open_anchored_inner(
            arena_dir_fd,
            arena_dir,
            Some(base_path),
            runtime_patch,
            true,
            false,
            allow_strict_ro_standard,
            strict_key,
        )
    }

    /// Inspects a `KIDOCOW3` arena read-only without acquiring the writer lock or hashing `base.img`
    /// (unless `verify_base` is explicitly supplied).
    pub fn inspect(
        arena_dir: &Path,
        verify_base: Option<&Path>,
        strict_key: Option<&ZeroizingKey>,
    ) -> Result<Cow3InspectInfo, String> {
        let arena_dir_fd = open_dir_nofollow(arena_dir, "KIDOCOW3 arena")?;
        let hdr_file = open_file_in_dir_nofollow(
            arena_dir_fd.as_raw_fd(),
            HEADER_FILE_NAME,
            false,
            false,
            false,
            0o600,
        )
        .map_err(|e| format!("open KIDOCOW3 header in '{}': {e}", arena_dir.display()))?;
        let hdr_len = hdr_file
            .metadata()
            .map_err(|e| format!("stat KIDOCOW3 header: {e}"))?
            .len();
        if hdr_len != COW3_HDR_BYTES as u64 {
            return Err(format!(
                "invalid KIDOCOW3 header length {hdr_len} in '{}'",
                arena_dir.display()
            ));
        }
        let mut raw_hdr = [0u8; COW3_HDR_BYTES];
        read_exact_at_retry(&hdr_file, 0, &mut raw_hdr)
            .map_err(|e| format!("read KIDOCOW3 header: {e}"))?;
        drop(hdr_file);

        let hdr = Cow3VolumeHeader::decode(&raw_hdr)?;
        if let Some(key) = strict_key {
            if !hdr.isolation.is_hardened() {
                return Err("strict key supplied for non-encrypted KIDOCOW3 arena".to_string());
            }
            let actual_check = compute_key_check(&key.0, &hdr.arena_uuid);
            if !constant_time_eq32(&actual_check, &hdr.key_check) {
                return Err("KIDOCOW3 master key authentication failed".to_string());
            }
        }
        if let Some(bp) = verify_base {
            let mut base = BaseDiskReader::open_lazy(bp, hdr.isolation)?;
            if base.len() < hdr.disk_bytes {
                return Err(format!(
                    "base disk ({} B) smaller than KIDOCOW3 volume ({} B)",
                    base.len(),
                    hdr.disk_bytes
                ));
            }
            let base_sha = if hdr.has_sparse_base_hash() {
                base.sparse_sha256()?
            } else {
                base.sha256()?
            };
            if !constant_time_eq32(&base_sha, &hdr.base_sha256) {
                return Err("KIDOCOW3 base disk SHA-256 does not match volume header".to_string());
            }
        }

        let geom = RadixGeometry::new(hdr.disk_bytes, hdr.block_bytes, hdr.subcluster_bits)?;
        let manifest = ManifestLog::open(
            arena_dir_fd.as_raw_fd(),
            MANIFEST_FILE_NAME,
            geom.l0_slots,
            hdr.disk_bytes,
            hdr.block_bytes,
            hdr.subcluster_bits,
            true,
        )?;
        let manifest_bytes = manifest.file_len();

        let segs_dir = arena_dir.join(SEGS_DIR_NAME);
        let mut segment_count = 0usize;
        let mut segment_bytes = 0u64;
        let mut allocated_bytes = 0u64;
        if let Ok(segs_fd) =
            open_subdir_nofollow(arena_dir_fd.as_raw_fd(), SEGS_DIR_NAME, "KIDOCOW3 segs")
        {
            if let Ok(rd) = std::fs::read_dir(&segs_dir) {
                for entry in rd.flatten() {
                    let name = entry.file_name();
                    let Some(s) = name.to_str() else {
                        continue;
                    };
                    if s.starts_with("seg-") && s.ends_with(".kc3") {
                        if let Ok(c_name) = CString::new(s.as_bytes()) {
                            let mut st: libc::stat = unsafe { std::mem::zeroed() };
                            let rc = unsafe {
                                libc::fstatat(
                                    segs_fd.as_raw_fd(),
                                    c_name.as_ptr(),
                                    &mut st,
                                    libc::AT_SYMLINK_NOFOLLOW,
                                )
                            };
                            #[allow(clippy::unnecessary_cast)]
                            if rc == 0 && (st.st_mode as u32 & libc::S_IFMT as u32) == libc::S_IFREG as u32 {
                                segment_count += 1;
                                segment_bytes = segment_bytes.saturating_add(st.st_size.max(0) as u64);
                                allocated_bytes = allocated_bytes
                                    .saturating_add((st.st_blocks.max(0) as u64).saturating_mul(512));
                            }
                        }
                    }
                }
            }
        }

        let leases_dir = arena_dir.join(LEASES_DIR_NAME);
        let active_leases =
            match open_subdir_nofollow(arena_dir_fd.as_raw_fd(), LEASES_DIR_NAME, "KIDOCOW3 leases")
            {
                Ok(lfd) => count_active_leases_ro(&leases_dir, lfd.as_raw_fd())
                    .map_err(|e| format!("scan KIDOCOW3 leases: {e}"))?,
                Err(_) => 0,
            };

        let snapshots: Vec<Cow3SnapSummary> = manifest
            .state
            .snapshots
            .values()
            .map(|r| Cow3SnapSummary {
                snap_id: r.snap_id,
                parent_id: r.parent_id,
                epoch: r.epoch,
                delta_bytes_written: r.delta_bytes_written,
                merkle_root: r.merkle_root,
            })
            .collect();

        Ok(Cow3InspectInfo {
            arena_dir: arena_dir.to_path_buf(),
            arena_uuid: hdr.arena_uuid,
            version: crate::cow3::format::COW3_VERSION,
            profile: hdr.profile,
            isolation: hdr.isolation,
            encrypted: (hdr.flags & HDR_FLAG_ENC) != 0,
            dedup_offline: (hdr.flags & HDR_FLAG_DEDUP) != 0,
            block_bytes: hdr.block_bytes,
            subcluster_bits: hdr.subcluster_bits,
            segment_max_bytes: hdr.segment_max_bytes,
            disk_bytes: hdr.disk_bytes,
            base_sha256: hdr.base_sha256,
            base_sparse_hash: hdr.has_sparse_base_hash(),
            epoch: manifest.state.epoch,
            latest_snap_id: manifest.state.latest_snap_id,
            snapshot_count: snapshots.len(),
            snapshots,
            segment_count,
            segment_bytes,
            allocated_bytes,
            quarantined_segments: manifest.state.quarantined.len(),
            manifest_bytes,
            active_leases,
            fd_lru_cap: hdr.fd_lru_cap,
            read_coalesce_bytes: hdr.read_coalesce_bytes,
            radix_cache_entries: hdr.radix_cache_entries,
            gc_live_ratio_pct: hdr.gc_live_ratio_pct,
            gc_geometric_ratio: hdr.gc_geometric_ratio,
            gc_grace_epochs: hdr.gc_grace_epochs,
        })
    }

    pub(crate) fn open_anchored(
        arena_dir_fd: OwnedFd,
        arena_dir: &Path,
        base_path: &Path,
        runtime_patch: Option<&Cow3ConfigPatch>,
        read_only: bool,
        strict_key: Option<&ZeroizingKey>,
    ) -> Result<Self, String> {
        Self::open_anchored_inner(
            arena_dir_fd,
            arena_dir,
            Some(base_path),
            runtime_patch,
            read_only,
            false,
            false,
            strict_key,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn open_anchored_inner(
        arena_dir_fd: OwnedFd,
        arena_dir: &Path,
        base_path: Option<&Path>,
        runtime_patch: Option<&Cow3ConfigPatch>,
        read_only: bool,
        blocking_lock: bool,
        allow_strict_ro_standard: bool,
        strict_key: Option<&ZeroizingKey>,
    ) -> Result<Self, String> {
        let hdr_file = open_file_in_dir_nofollow(
            arena_dir_fd.as_raw_fd(),
            HEADER_FILE_NAME,
            false,
            false,
            false,
            0o600,
        )
        .map_err(|e| format!("open KIDOCOW3 header in '{}': {e}", arena_dir.display()))?;
        let hdr_len = hdr_file
            .metadata()
            .map_err(|e| format!("stat KIDOCOW3 header: {e}"))?
            .len();
        if hdr_len != COW3_HDR_BYTES as u64 {
            return Err(format!(
                "invalid KIDOCOW3 header length {hdr_len} in '{}'",
                arena_dir.display()
            ));
        }
        let mut raw_hdr = [0u8; COW3_HDR_BYTES];
        read_exact_at_retry(&hdr_file, 0, &mut raw_hdr)
            .map_err(|e| format!("read KIDOCOW3 header: {e}"))?;
        let writer_lock = if !read_only {
            if blocking_lock {
                acquire_exclusive_flock_blocking(
                    &hdr_file,
                    &arena_dir.join(HEADER_FILE_NAME),
                    "KIDOCOW3 arena",
                )?;
            } else {
                acquire_exclusive_flock(
                    &hdr_file,
                    &arena_dir.join(HEADER_FILE_NAME),
                    "KIDOCOW3 arena",
                )?;
            }
            verify_locked_header_inode(arena_dir_fd.as_raw_fd(), &hdr_file, arena_dir)?;
            Some(hdr_file)
        } else {
            drop(hdr_file);
            None
        };
        Self::finish_open(
            arena_dir_fd,
            arena_dir,
            writer_lock,
            raw_hdr,
            base_path,
            runtime_patch,
            read_only,
            allow_strict_ro_standard,
            strict_key,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_open(
        arena_dir_fd: OwnedFd,
        arena_dir: &Path,
        writer_lock: Option<File>,
        raw_hdr: [u8; COW3_HDR_BYTES],
        base_path: Option<&Path>,
        runtime_patch: Option<&Cow3ConfigPatch>,
        read_only: bool,
        allow_strict_ro_standard: bool,
        strict_key: Option<&ZeroizingKey>,
    ) -> Result<Self, String> {
        let hdr = Cow3VolumeHeader::decode(&raw_hdr)?;
        let mut cfg = hdr.to_config()?;
        let mut strict_ro_over_std = false;
        if let Some(patch) = runtime_patch {
            if let Some(req_iso) = patch.isolation {
                if req_iso.is_hardened() && !cfg.isolation.is_hardened() {
                    if read_only && allow_strict_ro_standard {
                        strict_ro_over_std = true;
                    } else {
                        return Err(format!(
                            "refusing to open standard KIDOCOW3 arena under --isolation={}",
                            req_iso.as_str()
                        ));
                    }
                }
            }
            patch.apply_to_runtime(&mut cfg)?;
        }

        let cipher = match hdr.isolation {
            IsolationProfile::Standard => {
                if strict_key.is_some() {
                    return Err("strict key supplied for non-encrypted KIDOCOW3 arena".to_string());
                }
                None
            }
            IsolationProfile::Tenant | IsolationProfile::Strict => {
                let key = strict_key.ok_or_else(|| {
                    format!(
                        "{} KIDOCOW3 arena requires its 32-byte master key",
                        hdr.isolation.as_str()
                    )
                })?;
                let actual_check = compute_key_check(&key.0, &hdr.arena_uuid);
                if !constant_time_eq32(&actual_check, &hdr.key_check) {
                    return Err("KIDOCOW3 master key authentication failed".to_string());
                }
                Some(Aes256Xts::from_ephemeral_master_key(key.0))
            }
        };

        let base = if let Some(bp) = base_path {
            let mut b = BaseDiskReader::open_lazy(bp, cfg.isolation)?;
            if b.len() < hdr.disk_bytes {
                return Err(format!(
                    "base disk ({} B) smaller than KIDOCOW3 volume ({} B)",
                    b.len(),
                    hdr.disk_bytes
                ));
            }
            let base_sha = if hdr.has_sparse_base_hash() {
                b.sparse_sha256()?
            } else {
                b.sha256()?
            };
            if !constant_time_eq32(&base_sha, &hdr.base_sha256) {
                return Err("KIDOCOW3 base disk SHA-256 does not match volume header".to_string());
            }
            Some(b)
        } else {
            None
        };

        let geom = RadixGeometry::new(hdr.disk_bytes, hdr.block_bytes, hdr.subcluster_bits)?;

        // Anchor `leases/` directory without following symlinks and acquire an EpochLease
        // at epoch 0 BEFORE reading `manifest.log` so concurrent GC cannot unlink segments
        // needed by this reader (both RO and RW).
        let leases_dir = arena_dir.join(LEASES_DIR_NAME);
        if !read_only {
            let _ = DirBuilder::new().mode(0o700).create(&leases_dir);
        }
        let leases_dir_fd =
            open_subdir_nofollow(arena_dir_fd.as_raw_fd(), LEASES_DIR_NAME, "KIDOCOW3 leases")?;
        let lease_dup_fd = dup_fd_cloexec(leases_dir_fd.as_raw_fd())?;
        let mut arena_lease = match EpochLease::acquire_in_dir_raw(lease_dup_fd, &leases_dir, 0) {
            Ok(l) => Some(l),
            Err((libc::EROFS, _)) if read_only => {
                // Only on a genuinely read-only filesystem mount can no writer run GC.
                None
            }
            Err((_, e)) => return Err(e),
        };

        let manifest = ManifestLog::open(
            arena_dir_fd.as_raw_fd(),
            MANIFEST_FILE_NAME,
            geom.l0_slots,
            hdr.disk_bytes,
            hdr.block_bytes,
            hdr.subcluster_bits,
            read_only,
        )?;
        if let Some(ref mut l) = arena_lease {
            let _ = l.update_epoch(manifest.state.epoch);
        }

        let segments = if strict_ro_over_std {
            SegmentStore::open_ro_strict_over_standard(
                arena_dir_fd.as_raw_fd(),
                arena_dir.join(SEGS_DIR_NAME),
                SEGS_DIR_NAME,
                hdr.arena_uuid,
                hdr.segment_max_bytes,
                cfg.fd_lru_cap,
                cfg.isolation,
                manifest.state.next_seg_id,
                manifest.state.active_seg_id,
                manifest.state.active_seg_tail,
            )?
        } else {
            SegmentStore::open(
                arena_dir_fd.as_raw_fd(),
                arena_dir.join(SEGS_DIR_NAME),
                SEGS_DIR_NAME,
                hdr.arena_uuid,
                hdr.segment_max_bytes,
                cfg.fd_lru_cap,
                cfg.isolation,
                read_only,
                cipher,
                manifest.state.next_seg_id,
                manifest.state.active_seg_id,
                manifest.state.active_seg_tail,
            )?
        };
        let radix_cache = RadixCache::new(cfg.radix_cache_entries);

        Ok(Self {
            arena_dir: arena_dir.to_path_buf(),
            arena_dir_fd,
            leases_dir_fd,
            _writer_lock: writer_lock,
            arena_lease,
            hdr,
            cfg,
            geom,
            base,
            segments,
            manifest,
            radix_cache,
            read_only,
            pinned_roots: Vec::new(),
        })
    }

    /// Writes a `Cow3Descriptor` handle file atomically (temp + fsync + `renameat` + dir fsync)
    /// anchored to an `O_NOFOLLOW` parent directory FD.
    pub fn write_descriptor(
        &self,
        desc_path: &Path,
        snap_id: u64,
        arena_rel: &str,
    ) -> Result<(), String> {
        let desc = Cow3Descriptor {
            snap_id,
            arena_rel: arena_rel.to_string(),
        };
        let encoded = desc.encode()?;
        let parent = parent_dir_or_dot(desc_path);
        let dst_name = validate_single_filename(desc_path, "KIDOCOW3 descriptor")?;
        let parent_fd = open_dir_nofollow(parent, "KIDOCOW3 descriptor parent")?;
        let seq = DESC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".desc.tmp.{}.{seq}", std::process::id());
        let c_tmp =
            CString::new(tmp_name.as_bytes()).map_err(|_| "invalid NUL in descriptor temp".to_string())?;
        let c_dst =
            CString::new(dst_name.as_bytes()).map_err(|_| "invalid NUL in descriptor name".to_string())?;
        let f = open_file_in_dir_nofollow(parent_fd.as_raw_fd(), &tmp_name, true, true, false, 0o600)
            .map_err(|e| format!("create KIDOCOW3 descriptor temp '{}': {e}", tmp_name))?;
        let res = (|| -> Result<(), String> {
            write_all_at_retry(&f, &encoded, 0)
                .map_err(|e| format!("write KIDOCOW3 descriptor: {e}"))?;
            sync_all_retry(&f).map_err(|e| format!("sync KIDOCOW3 descriptor: {e}"))?;
            let rc = unsafe {
                libc::renameat(
                    parent_fd.as_raw_fd(),
                    c_tmp.as_ptr(),
                    parent_fd.as_raw_fd(),
                    c_dst.as_ptr(),
                )
            };
            if rc != 0 {
                return Err(format!(
                    "rename KIDOCOW3 descriptor '{}': {}",
                    desc_path.display(),
                    io::Error::last_os_error()
                ));
            }
            sync_dir_fd(parent_fd.as_raw_fd()).map_err(|e| format!("sync descriptor dir: {e}"))?;
            Ok(())
        })();
        if res.is_err() {
            drop(f);
            unsafe {
                libc::unlinkat(parent_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
            }
        }
        res
    }

    pub fn sync_durable(&self) -> Result<(), CowError> {
        self.segments.sync_active()?;
        self.manifest.sync_file()?;
        Ok(())
    }

    pub fn arena_dir(&self) -> &Path {
        &self.arena_dir
    }

    pub fn arena_dir_fd(&self) -> RawFd {
        self.arena_dir_fd.as_raw_fd()
    }

    pub fn leases_dir(&self) -> PathBuf {
        self.arena_dir.join(LEASES_DIR_NAME)
    }

    pub fn header(&self) -> &Cow3VolumeHeader {
        &self.hdr
    }

    pub fn config(&self) -> &Cow3Config {
        &self.cfg
    }

    pub fn geometry(&self) -> &RadixGeometry {
        &self.geom
    }

    pub fn disk_bytes(&self) -> u64 {
        self.hdr.disk_bytes
    }

    pub fn base(&self) -> Option<&BaseDiskReader> {
        self.base.as_ref()
    }

    pub fn latest_snap_id(&self) -> u64 {
        self.manifest.state.latest_snap_id
    }

    pub fn epoch(&self) -> u64 {
        self.manifest.state.epoch
    }

    pub fn snapshot_count(&self) -> usize {
        self.manifest.state.snapshots.len()
    }

    pub fn snapshot_record(&self, snap_id: u64) -> Option<&SnapRecord> {
        self.manifest.state.snapshots.get(&snap_id)
    }

    pub fn recovered_torn_tail(&self) -> bool {
        self.manifest.state.recovered_torn_tail
    }

    pub fn open_ro_fd_count(&self) -> usize {
        self.segments.open_ro_fd_count()
    }

    pub fn open_total_fd_count(&self) -> usize {
        self.segments.open_total_fd_count()
    }

    pub fn phys_bytes_written(&self) -> u64 {
        self.segments.phys_bytes_written()
    }

    pub fn phys_bytes_read(&self) -> u64 {
        self.segments.phys_bytes_read()
    }

    pub fn reset_io_counters(&self) {
        self.segments.reset_counters();
    }

    pub fn radix_cache_ram_bytes(&self) -> usize {
        self.radix_cache.approx_ram_bytes()
    }

    pub fn radix_cache_len(&self) -> usize {
        self.radix_cache.len()
    }

    pub fn clear_radix_cache(&mut self) {
        self.radix_cache.clear();
    }

    pub fn total_segment_bytes(&self) -> Result<u64, CowError> {
        self.segments.total_segment_bytes()
    }

    pub fn total_allocated_disk_bytes(&self) -> Result<u64, CowError> {
        self.segments.total_allocated_disk_blocks_bytes()
    }

    pub fn set_base_cache_blocks(&mut self, blocks: usize) {
        if let Some(ref mut base) = self.base {
            base.set_base_cache_blocks(blocks);
        }
    }

    pub fn pin_snapshot_root(&mut self, snap_id: u64) -> Result<(), String> {
        if snap_id == 0 {
            return Ok(());
        }
        let rec = self
            .manifest
            .state
            .snapshots
            .get(&snap_id)
            .ok_or_else(|| format!("KIDOCOW3 snapshot {snap_id} not found"))?;
        self.pinned_roots.push(rec.l0_ptrs.clone());
        Ok(())
    }

    pub fn clear_pinned_roots(&mut self) {
        self.pinned_roots.clear();
    }

    pub(super) fn l0_for_snap(&self, snap_id: u64) -> Result<Vec<u64>, CowError> {
        if snap_id == 0 {
            return Ok(vec![PHYS_UNALLOC; self.geom.l0_slots]);
        }
        self.manifest
            .state
            .snapshots
            .get(&snap_id)
            .map(|r| r.l0_ptrs.clone())
            .ok_or(CowError::Io(libc::ENOENT))
    }

    fn resolve_block_in_l0(&mut self, l0: &[u64], blk_4k: u64) -> Result<BlockSource, CowError> {
        let unit_idx = blk_4k / self.geom.blocks_per_unit;
        let sub_idx = (blk_4k % self.geom.blocks_per_unit) as usize;
        let (l0_idx, l1_idx, leaf_idx) = self.geom.locate_unit(unit_idx);
        let l1_ptr = *l0.get(l0_idx).ok_or(CowError::InvalidFormat)?;
        if l1_ptr == PHYS_UNALLOC {
            return Ok(BlockSource::Base);
        }
        let l1 = load_radix_node(&mut self.segments, &mut self.radix_cache, l1_ptr, NodeKind::L1)?;
        let RadixNode::L1(ref l1_arr) = *l1 else {
            return Err(CowError::InvalidFormat);
        };
        let leaf_ptr = l1_arr[l1_idx];
        if leaf_ptr == PHYS_UNALLOC {
            return Ok(BlockSource::Base);
        }
        let leaf = load_radix_node(
            &mut self.segments,
            &mut self.radix_cache,
            leaf_ptr,
            self.geom.leaf_kind(),
        )?;
        match *leaf {
            RadixNode::Leaf8(ref entries) => {
                let raw = entries[leaf_idx];
                match PhysAddr::decode(raw)? {
                    PhysAddr::Unalloc => Ok(BlockSource::Base),
                    PhysAddr::Tombstone => Ok(BlockSource::Zero),
                    PhysAddr::Alloc { seg_id, byte_off } => Ok(BlockSource::Seg {
                        seg_id,
                        byte_off: byte_off + (sub_idx as u64) * COW_BLOCK_SIZE,
                    }),
                }
            }
            RadixNode::Leaf16(ref entries) => {
                let entry = entries[leaf_idx];
                let bit = 1u16 << sub_idx;
                if (entry.tomb_mask & bit) != 0 {
                    return Ok(BlockSource::Zero);
                }
                if (entry.alloc_mask & bit) != 0 {
                    let PhysAddr::Alloc { seg_id, byte_off } = PhysAddr::decode(entry.phys)? else {
                        return Err(CowError::InvalidFormat);
                    };
                    let rank = Leaf16Entry::sub_rank(entry.alloc_mask, sub_idx) as u64;
                    return Ok(BlockSource::Seg {
                        seg_id,
                        byte_off: byte_off + rank * COW_BLOCK_SIZE,
                    });
                }
                Ok(BlockSource::Base)
            }
            RadixNode::L1(_) => Err(CowError::InvalidFormat),
        }
    }

    fn read_leaf16_entry_in_l0(
        &mut self,
        l0: &[u64],
        unit_idx: u64,
    ) -> Result<Leaf16Entry, CowError> {
        let (l0_idx, l1_idx, leaf_idx) = self.geom.locate_unit(unit_idx);
        let l1_ptr = *l0.get(l0_idx).ok_or(CowError::InvalidFormat)?;
        if l1_ptr == PHYS_UNALLOC {
            return Ok(Leaf16Entry::default());
        }
        let l1 = load_radix_node(&mut self.segments, &mut self.radix_cache, l1_ptr, NodeKind::L1)?;
        let RadixNode::L1(ref l1_arr) = *l1 else {
            return Err(CowError::InvalidFormat);
        };
        let leaf_ptr = l1_arr[l1_idx];
        if leaf_ptr == PHYS_UNALLOC {
            return Ok(Leaf16Entry::default());
        }
        let leaf = load_radix_node(
            &mut self.segments,
            &mut self.radix_cache,
            leaf_ptr,
            NodeKind::Leaf16,
        )?;
        let RadixNode::Leaf16(ref entries) = *leaf else {
            return Err(CowError::InvalidFormat);
        };
        Ok(entries[leaf_idx])
    }

    pub fn read_snapshot_range(
        &mut self,
        snap_id: u64,
        offset: u64,
        dst: &mut [u8],
    ) -> Result<(), CowError> {
        if dst.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(dst.len() as u64)
            .ok_or(CowError::Io(libc::EINVAL))?;
        if end > self.hdr.disk_bytes {
            return Err(CowError::Io(libc::EINVAL));
        }
        let l0 = self.l0_for_snap(snap_id)?;
        self.read_range_from_l0(&l0, offset, dst)
    }

    fn read_range_from_l0(
        &mut self,
        l0: &[u64],
        mut offset: u64,
        dst: &mut [u8],
    ) -> Result<(), CowError> {
        let coalesce_max = self.cfg.read_coalesce_bytes.max(COW_BLOCK_SIZE_USIZE);
        let mut pos = 0usize;
        let mut blk_scratch = ZeroizingBuf::<COW_BLOCK_SIZE_USIZE>::zeroed();

        while pos < dst.len() {
            let blk = offset / COW_BLOCK_SIZE;
            let in_blk = (offset % COW_BLOCK_SIZE) as usize;
            let remain = dst.len() - pos;
            let src0 = self.resolve_block_in_l0(l0, blk)?;

            if in_blk == 0 && remain >= COW_BLOCK_SIZE_USIZE {
                let max_blocks = (remain.min(coalesce_max)) / COW_BLOCK_SIZE_USIZE;
                let mut run_blocks = 1usize;
                match src0 {
                    BlockSource::Base => {
                        while run_blocks < max_blocks {
                            if self.resolve_block_in_l0(l0, blk + run_blocks as u64)?
                                != BlockSource::Base
                            {
                                break;
                            }
                            run_blocks += 1;
                        }
                        let span = run_blocks * COW_BLOCK_SIZE_USIZE;
                        self.base
                            .as_mut()
                            .ok_or(CowError::Io(libc::EINVAL))?
                            .read_range(offset, &mut dst[pos..pos + span])?;
                        offset += span as u64;
                        pos += span;
                    }
                    BlockSource::Zero => {
                        while run_blocks < max_blocks {
                            if self.resolve_block_in_l0(l0, blk + run_blocks as u64)?
                                != BlockSource::Zero
                            {
                                break;
                            }
                            run_blocks += 1;
                        }
                        let span = run_blocks * COW_BLOCK_SIZE_USIZE;
                        dst[pos..pos + span].fill(0);
                        offset += span as u64;
                        pos += span;
                    }
                    BlockSource::Seg { seg_id, byte_off } => {
                        while run_blocks < max_blocks {
                            let expected = BlockSource::Seg {
                                seg_id,
                                byte_off: byte_off + (run_blocks as u64) * COW_BLOCK_SIZE,
                            };
                            if self.resolve_block_in_l0(l0, blk + run_blocks as u64)? != expected {
                                break;
                            }
                            run_blocks += 1;
                        }
                        let span = run_blocks * COW_BLOCK_SIZE_USIZE;
                        self.segments
                            .read_seg_pages(seg_id, byte_off, &mut dst[pos..pos + span])?;
                        offset += span as u64;
                        pos += span;
                    }
                }
                continue;
            }

            let chunk = remain.min(COW_BLOCK_SIZE_USIZE - in_blk);
            match src0 {
                BlockSource::Base => {
                    self.base
                        .as_mut()
                        .ok_or(CowError::Io(libc::EINVAL))?
                        .read_block(blk, &mut blk_scratch.0)?;
                    dst[pos..pos + chunk].copy_from_slice(&blk_scratch.0[in_blk..in_blk + chunk]);
                }
                BlockSource::Zero => {
                    dst[pos..pos + chunk].fill(0);
                }
                BlockSource::Seg { seg_id, byte_off } => {
                    self.segments
                        .read_seg_pages(seg_id, byte_off, &mut blk_scratch.0)?;
                    dst[pos..pos + chunk].copy_from_slice(&blk_scratch.0[in_blk..in_blk + chunk]);
                }
            }
            offset += chunk as u64;
            pos += chunk;
        }
        Ok(())
    }

    pub fn commit_dirty_blocks(
        &mut self,
        parent_snap_id: u64,
        dirty: &BTreeMap<u64, DirtyBlock>,
    ) -> Result<u64, String> {
        let keys: Vec<(u64, bool)> = dirty
            .iter()
            .map(|(&blk, entry)| (blk, matches!(entry, DirtyBlock::Tombstone)))
            .collect();
        self.commit_streaming(parent_snap_id, &keys, |blk, dst| {
            match dirty.get(&blk) {
                Some(DirtyBlock::Data(d)) => {
                    dst.copy_from_slice(d.as_slice());
                    Ok(())
                }
                _ => Err(CowError::InvalidFormat),
            }
        })
    }

    /// Streams sorted `(blk, is_tombstone)` updates into segments in bounded `read_coalesce_bytes`
    /// chunks without buffering the entire dirty/spilled set in RAM simultaneously.
    pub fn commit_streaming<F>(
        &mut self,
        parent_snap_id: u64,
        sorted_entries: &[(u64, bool)],
        load_block: F,
    ) -> Result<u64, String>
    where
        F: FnMut(u64, &mut [u8; COW_BLOCK_SIZE_USIZE]) -> Result<(), CowError>,
    {
        self.commit_streaming_inner(parent_snap_id, sorted_entries, load_block, false)
    }

    /// Streams sorted `(blk, is_tombstone)` updates into segments with mandatory durable sync
    /// (`sync_active` before manifest append and manifest `fsync`), regardless of `sync_on_commit`.
    pub fn commit_streaming_sync<F>(
        &mut self,
        parent_snap_id: u64,
        sorted_entries: &[(u64, bool)],
        load_block: F,
    ) -> Result<u64, String>
    where
        F: FnMut(u64, &mut [u8; COW_BLOCK_SIZE_USIZE]) -> Result<(), CowError>,
    {
        self.commit_streaming_inner(parent_snap_id, sorted_entries, load_block, true)
    }

    fn commit_streaming_inner<F>(
        &mut self,
        parent_snap_id: u64,
        sorted_entries: &[(u64, bool)],
        load_block: F,
        force_sync: bool,
    ) -> Result<u64, String>
    where
        F: FnMut(u64, &mut [u8; COW_BLOCK_SIZE_USIZE]) -> Result<(), CowError>,
    {
        if self.read_only {
            return Err("cannot commit snapshot on read-only KIDOCOW3 arena".to_string());
        }
        let parent_l0 = self
            .l0_for_snap(parent_snap_id)
            .map_err(|e| format!("resolve parent snapshot {parent_snap_id}: {e}"))?;
        let (snap_id, _) = self.commit_streaming_with_l0(
            parent_snap_id,
            parent_l0,
            sorted_entries,
            load_block,
            force_sync,
        )?;
        Ok(snap_id)
    }

    fn commit_streaming_with_l0<F>(
        &mut self,
        parent_snap_id: u64,
        parent_l0: Vec<u64>,
        sorted_entries: &[(u64, bool)],
        mut load_block: F,
        force_sync: bool,
    ) -> Result<(u64, Vec<u64>), String>
    where
        F: FnMut(u64, &mut [u8; COW_BLOCK_SIZE_USIZE]) -> Result<(), CowError>,
    {
        if self.read_only {
            return Err("cannot commit snapshot on read-only KIDOCOW3 arena".to_string());
        }
        let seg_written_before = self.segments.phys_bytes_written();
        let new_l0 = if sorted_entries.is_empty() {
            parent_l0
        } else if self.geom.is_subcluster() {
            self.commit_subcluster_mode(&parent_l0, sorted_entries, &mut load_block)
                .map_err(|e| format!("commit subcluster snapshot: {e}"))?
        } else if self.geom.block_bytes == COW_BLOCK_SIZE as u32 {
            self.commit_4k_mode(&parent_l0, sorted_entries, &mut load_block)
                .map_err(|e| format!("commit 4K snapshot: {e}"))?
        } else {
            self.commit_cluster_rmw_mode(&parent_l0, sorted_entries, &mut load_block)
                .map_err(|e| format!("commit cluster snapshot: {e}"))?
        };
        let delta_bytes_written = self
            .segments
            .phys_bytes_written()
            .saturating_sub(seg_written_before);

        let effective_sync = force_sync || self.cfg.sync_on_commit;
        if effective_sync {
            self.segments
                .sync_active()
                .map_err(|e| format!("sync KIDOCOW3 segment data: {e}"))?;
        }

        let snap_id = self.manifest.state.next_snap_id;
        let epoch = self
            .manifest
            .state
            .epoch
            .checked_add(1)
            .ok_or_else(|| "KIDOCOW3 manifest epoch overflow".to_string())?;
        let merkle_root = compute_snap_merkle(
            self.hdr.disk_bytes,
            self.hdr.block_bytes,
            self.hdr.subcluster_bits,
            &new_l0,
        );
        let rec = SnapRecord {
            snap_id,
            parent_id: parent_snap_id,
            epoch,
            disk_bytes: self.hdr.disk_bytes,
            delta_bytes_written,
            merkle_root,
            l0_ptrs: new_l0.clone(),
        };
        self.manifest
            .append_create_snap(
                rec,
                self.segments.next_seg_id(),
                self.segments.active_seg_id(),
                self.segments.active_tail(),
                effective_sync,
            )
            .map_err(|e| format!("append KIDOCOW3 CreateSnap manifest record: {e}"))?;
        if let Some(ref mut l) = self.arena_lease {
            let _ = l.update_epoch(self.manifest.state.epoch);
        }
        Ok((snap_id, new_l0))
    }

    fn commit_4k_mode<F>(
        &mut self,
        parent_l0: &[u64],
        sorted_entries: &[(u64, bool)],
        load_block: &mut F,
    ) -> Result<Vec<u64>, CowError>
    where
        F: FnMut(u64, &mut [u8; COW_BLOCK_SIZE_USIZE]) -> Result<(), CowError>,
    {
        let max_batch_bytes = self
            .cfg
            .read_coalesce_bytes
            .min((self.hdr.segment_max_bytes - SEG_HDR_BYTES as u64) as usize)
            .max(COW_BLOCK_SIZE_USIZE);
        let max_batch_blks = max_batch_bytes / COW_BLOCK_SIZE_USIZE;

        let mut updates: Vec<(u64, u64)> = Vec::with_capacity(sorted_entries.len());
        let mut batch_blks: Vec<u64> = Vec::with_capacity(max_batch_blks);
        let mut batch_buf = ZeroizingBytes::with_capacity(max_batch_blks * COW_BLOCK_SIZE_USIZE);
        let mut page_tmp = ZeroizingBuf::<COW_BLOCK_SIZE_USIZE>::zeroed();

        let flush_batch = |segments: &mut SegmentStore,
                           batch_blks: &mut Vec<u64>,
                           batch_buf: &mut ZeroizingBytes,
                           updates: &mut Vec<(u64, u64)>|
         -> Result<(), CowError> {
            if batch_blks.is_empty() {
                return Ok(());
            }
            let base_phys = segments.append_pages(&batch_buf.0)?;
            let PhysAddr::Alloc { seg_id, byte_off } = PhysAddr::decode(base_phys)? else {
                return Err(CowError::InvalidFormat);
            };
            for (i, &blk) in batch_blks.iter().enumerate() {
                let ptr = PhysAddr::encode_alloc(seg_id, byte_off + (i as u64) * COW_BLOCK_SIZE)?;
                updates.push((blk, ptr));
            }
            batch_blks.clear();
            batch_buf.clear_zeroized();
            Ok(())
        };

        for &(blk, is_tomb) in sorted_entries {
            if blk >= self.geom.num_4k_blocks {
                return Err(CowError::Io(libc::EINVAL));
            }
            if is_tomb {
                updates.push((blk, PHYS_TOMBSTONE));
            } else {
                if batch_blks.len() >= max_batch_blks {
                    flush_batch(&mut self.segments, &mut batch_blks, &mut batch_buf, &mut updates)?;
                }
                load_block(blk, &mut page_tmp.0)?;
                batch_blks.push(blk);
                batch_buf.0.extend_from_slice(&page_tmp.0);
            }
        }
        flush_batch(&mut self.segments, &mut batch_blks, &mut batch_buf, &mut updates)?;
        self.apply_leaf8_updates(parent_l0, &updates)
    }

    fn commit_subcluster_mode<F>(
        &mut self,
        parent_l0: &[u64],
        sorted_entries: &[(u64, bool)],
        load_block: &mut F,
    ) -> Result<Vec<u64>, CowError>
    where
        F: FnMut(u64, &mut [u8; COW_BLOCK_SIZE_USIZE]) -> Result<(), CowError>,
    {
        let mut by_cluster: BTreeMap<u64, Vec<(usize, u64, bool)>> = BTreeMap::new();
        for &(blk, is_tomb) in sorted_entries {
            if blk >= self.geom.num_4k_blocks {
                return Err(CowError::Io(libc::EINVAL));
            }
            let cluster = blk / 16;
            let sub = (blk % 16) as usize;
            by_cluster.entry(cluster).or_default().push((sub, blk, is_tomb));
        }

        let max_batch_bytes = self
            .cfg
            .read_coalesce_bytes
            .min((self.hdr.segment_max_bytes - SEG_HDR_BYTES as u64) as usize)
            .max(65_536);

        let mut updates: Vec<(u64, Leaf16Entry)> = Vec::with_capacity(by_cluster.len());
        let mut pending: Vec<(u64, u16, u16, usize)> = Vec::new();
        let mut batch_buf = ZeroizingBytes::with_capacity(max_batch_bytes);
        let mut sub_tmp = ZeroizingBuf::<COW_BLOCK_SIZE_USIZE>::zeroed();

        let flush_batch = |segments: &mut SegmentStore,
                           pending: &mut Vec<(u64, u16, u16, usize)>,
                           batch_buf: &mut ZeroizingBytes,
                           updates: &mut Vec<(u64, Leaf16Entry)>|
         -> Result<(), CowError> {
            if pending.is_empty() {
                return Ok(());
            }
            let base_phys = segments.append_pages(&batch_buf.0)?;
            let PhysAddr::Alloc { seg_id, byte_off } = PhysAddr::decode(base_phys)? else {
                return Err(CowError::InvalidFormat);
            };
            for &(cluster, alloc_mask, tomb_mask, rel_off) in pending.iter() {
                let ptr = PhysAddr::encode_alloc(seg_id, byte_off + rel_off as u64)?;
                updates.push((
                    cluster,
                    Leaf16Entry {
                        phys: ptr,
                        alloc_mask,
                        tomb_mask,
                    },
                ));
            }
            pending.clear();
            batch_buf.clear_zeroized();
            Ok(())
        };

        for (cluster, subs) in by_cluster {
            let parent_entry = self.read_leaf16_entry_in_l0(parent_l0, cluster)?;
            let mut dirty_blk_id: [Option<u64>; 16] = [None; 16];
            let mut new_alloc = parent_entry.alloc_mask;
            let mut new_tomb = parent_entry.tomb_mask;

            for (sub, blk, is_tomb) in subs {
                let bit = 1u16 << sub;
                if is_tomb {
                    new_alloc &= !bit;
                    new_tomb |= bit;
                    dirty_blk_id[sub] = None;
                } else {
                    new_alloc |= bit;
                    new_tomb &= !bit;
                    dirty_blk_id[sub] = Some(blk);
                }
            }

            if new_alloc == 0 {
                updates.push((
                    cluster,
                    Leaf16Entry {
                        phys: PHYS_UNALLOC,
                        alloc_mask: 0,
                        tomb_mask: new_tomb,
                    },
                ));
                continue;
            }

            let packed_bytes = (new_alloc.count_ones() as usize) * COW_BLOCK_SIZE_USIZE;
            if !batch_buf.0.is_empty() && batch_buf.0.len() + packed_bytes > max_batch_bytes {
                flush_batch(&mut self.segments, &mut pending, &mut batch_buf, &mut updates)?;
            }

            let parent_phys = if (parent_entry.alloc_mask & new_alloc) != 0 {
                match PhysAddr::decode(parent_entry.phys)? {
                    PhysAddr::Alloc { seg_id, byte_off } => Some((seg_id, byte_off)),
                    _ => return Err(CowError::InvalidFormat),
                }
            } else {
                None
            };

            let rel_off = batch_buf.0.len();
            for (sub, maybe_blk) in dirty_blk_id.iter().enumerate() {
                let bit = 1u16 << sub;
                if (new_alloc & bit) == 0 {
                    continue;
                }
                if let Some(blk) = *maybe_blk {
                    load_block(blk, &mut sub_tmp.0)?;
                    batch_buf.0.extend_from_slice(&sub_tmp.0);
                } else {
                    let (p_seg, p_off) = parent_phys.ok_or(CowError::InvalidFormat)?;
                    let rank = Leaf16Entry::sub_rank(parent_entry.alloc_mask, sub) as u64;
                    self.segments.read_seg_pages(
                        p_seg,
                        p_off + rank * COW_BLOCK_SIZE,
                        &mut sub_tmp.0,
                    )?;
                    batch_buf.0.extend_from_slice(&sub_tmp.0);
                }
            }
            pending.push((cluster, new_alloc, new_tomb, rel_off));
        }

        flush_batch(&mut self.segments, &mut pending, &mut batch_buf, &mut updates)?;
        self.apply_leaf16_updates(parent_l0, &updates)
    }

    fn commit_cluster_rmw_mode<F>(
        &mut self,
        parent_l0: &[u64],
        sorted_entries: &[(u64, bool)],
        load_block: &mut F,
    ) -> Result<Vec<u64>, CowError>
    where
        F: FnMut(u64, &mut [u8; COW_BLOCK_SIZE_USIZE]) -> Result<(), CowError>,
    {
        let cluster_bytes = self.geom.block_bytes as usize;
        let bpu = self.geom.blocks_per_unit;
        let mut by_cluster: BTreeMap<u64, Vec<(usize, u64, bool)>> = BTreeMap::new();
        for &(blk, is_tomb) in sorted_entries {
            if blk >= self.geom.num_4k_blocks {
                return Err(CowError::Io(libc::EINVAL));
            }
            let cluster = blk / bpu;
            let sub = (blk % bpu) as usize;
            by_cluster.entry(cluster).or_default().push((sub, blk, is_tomb));
        }

        let max_batch_bytes = self
            .cfg
            .read_coalesce_bytes
            .min((self.hdr.segment_max_bytes - SEG_HDR_BYTES as u64) as usize)
            .max(cluster_bytes);

        let mut updates: Vec<(u64, u64)> = Vec::with_capacity(by_cluster.len());
        let mut pending_clusters: Vec<(u64, usize)> = Vec::new();
        let mut batch_buf = ZeroizingBytes::with_capacity(max_batch_bytes);
        let mut cluster_buf = ZeroizingBytes::with_len(cluster_bytes);
        let mut page_tmp = ZeroizingBuf::<COW_BLOCK_SIZE_USIZE>::zeroed();

        let flush_batch = |segments: &mut SegmentStore,
                           pending_clusters: &mut Vec<(u64, usize)>,
                           batch_buf: &mut ZeroizingBytes,
                           updates: &mut Vec<(u64, u64)>|
         -> Result<(), CowError> {
            if pending_clusters.is_empty() {
                return Ok(());
            }
            let base_phys = segments.append_pages(&batch_buf.0)?;
            let PhysAddr::Alloc { seg_id, byte_off } = PhysAddr::decode(base_phys)? else {
                return Err(CowError::InvalidFormat);
            };
            for &(cluster, rel_off) in pending_clusters.iter() {
                let ptr = PhysAddr::encode_alloc(seg_id, byte_off + rel_off as u64)?;
                updates.push((cluster, ptr));
            }
            pending_clusters.clear();
            batch_buf.clear_zeroized();
            Ok(())
        };

        for (cluster, subs) in by_cluster {
            let cluster_off = cluster * (cluster_bytes as u64);
            let valid_bytes = (self.hdr.disk_bytes - cluster_off).min(cluster_bytes as u64) as usize;
            let valid_blks = valid_bytes.div_ceil(COW_BLOCK_SIZE_USIZE);

            let all_tomb = subs.len() == valid_blks && subs.iter().all(|&(_, _, t)| t);
            if all_tomb {
                updates.push((cluster, PHYS_TOMBSTONE));
                continue;
            }

            let full_overwrite = subs.len() == valid_blks;
            cluster_buf.0.fill(0);
            if !full_overwrite {
                self.read_range_from_l0(parent_l0, cluster_off, &mut cluster_buf.0[..valid_bytes])?;
            }
            for (sub, blk, is_tomb) in subs {
                let off = sub * COW_BLOCK_SIZE_USIZE;
                if is_tomb {
                    cluster_buf.0[off..off + COW_BLOCK_SIZE_USIZE].fill(0);
                } else {
                    load_block(blk, &mut page_tmp.0)?;
                    cluster_buf.0[off..off + COW_BLOCK_SIZE_USIZE].copy_from_slice(&page_tmp.0);
                }
            }

            if !batch_buf.0.is_empty() && batch_buf.0.len() + cluster_bytes > max_batch_bytes {
                flush_batch(
                    &mut self.segments,
                    &mut pending_clusters,
                    &mut batch_buf,
                    &mut updates,
                )?;
            }
            let rel_off = batch_buf.0.len();
            batch_buf.0.extend_from_slice(&cluster_buf.0);
            pending_clusters.push((cluster, rel_off));
        }

        flush_batch(
            &mut self.segments,
            &mut pending_clusters,
            &mut batch_buf,
            &mut updates,
        )?;
        self.apply_leaf8_updates(parent_l0, &updates)
    }

    fn apply_leaf8_updates(
        &mut self,
        parent_l0: &[u64],
        updates: &[(u64, u64)],
    ) -> Result<Vec<u64>, CowError> {
        let mut by_l0: BTreeMap<usize, BTreeMap<usize, Vec<(usize, u64)>>> = BTreeMap::new();
        for &(unit_idx, ptr) in updates {
            let (l0_idx, l1_idx, leaf_idx) = self.geom.locate_unit(unit_idx);
            by_l0
                .entry(l0_idx)
                .or_default()
                .entry(l1_idx)
                .or_default()
                .push((leaf_idx, ptr));
        }

        let mut new_l0 = parent_l0.to_vec();
        for (l0_idx, l1_groups) in by_l0 {
            let mut l1_node = if new_l0[l0_idx] != PHYS_UNALLOC {
                (*load_radix_node(
                    &mut self.segments,
                    &mut self.radix_cache,
                    new_l0[l0_idx],
                    NodeKind::L1,
                )?)
                .clone()
            } else {
                RadixNode::new_l1()
            };
            let RadixNode::L1(ref mut l1_arr) = l1_node else {
                return Err(CowError::InvalidFormat);
            };

            for (l1_idx, leaf_updates) in l1_groups {
                let mut leaf_node = if l1_arr[l1_idx] != PHYS_UNALLOC {
                    (*load_radix_node(
                        &mut self.segments,
                        &mut self.radix_cache,
                        l1_arr[l1_idx],
                        NodeKind::Leaf8,
                    )?)
                    .clone()
                } else {
                    RadixNode::new_leaf8()
                };
                let RadixNode::Leaf8(ref mut leaf_arr) = leaf_node else {
                    return Err(CowError::InvalidFormat);
                };
                for (leaf_idx, ptr) in leaf_updates {
                    leaf_arr[leaf_idx] = ptr;
                }
                let encoded = leaf_node.encode();
                let new_leaf_ptr = self.segments.append_pages(&encoded)?;
                self.radix_cache.insert(new_leaf_ptr, Arc::new(leaf_node));
                l1_arr[l1_idx] = new_leaf_ptr;
            }

            let encoded = l1_node.encode();
            let new_l1_ptr = self.segments.append_pages(&encoded)?;
            self.radix_cache.insert(new_l1_ptr, Arc::new(l1_node));
            new_l0[l0_idx] = new_l1_ptr;
        }
        Ok(new_l0)
    }

    fn apply_leaf16_updates(
        &mut self,
        parent_l0: &[u64],
        updates: &[(u64, Leaf16Entry)],
    ) -> Result<Vec<u64>, CowError> {
        let mut by_l0: BTreeMap<usize, BTreeMap<usize, Vec<(usize, Leaf16Entry)>>> =
            BTreeMap::new();
        for &(unit_idx, entry) in updates {
            let (l0_idx, l1_idx, leaf_idx) = self.geom.locate_unit(unit_idx);
            by_l0
                .entry(l0_idx)
                .or_default()
                .entry(l1_idx)
                .or_default()
                .push((leaf_idx, entry));
        }

        let mut new_l0 = parent_l0.to_vec();
        for (l0_idx, l1_groups) in by_l0 {
            let mut l1_node = if new_l0[l0_idx] != PHYS_UNALLOC {
                (*load_radix_node(
                    &mut self.segments,
                    &mut self.radix_cache,
                    new_l0[l0_idx],
                    NodeKind::L1,
                )?)
                .clone()
            } else {
                RadixNode::new_l1()
            };
            let RadixNode::L1(ref mut l1_arr) = l1_node else {
                return Err(CowError::InvalidFormat);
            };

            for (l1_idx, leaf_updates) in l1_groups {
                let mut leaf_node = if l1_arr[l1_idx] != PHYS_UNALLOC {
                    (*load_radix_node(
                        &mut self.segments,
                        &mut self.radix_cache,
                        l1_arr[l1_idx],
                        NodeKind::Leaf16,
                    )?)
                    .clone()
                } else {
                    RadixNode::new_leaf16()
                };
                let RadixNode::Leaf16(ref mut leaf_arr) = leaf_node else {
                    return Err(CowError::InvalidFormat);
                };
                for (leaf_idx, entry) in leaf_updates {
                    leaf_arr[leaf_idx] = entry;
                }
                let encoded = leaf_node.encode();
                let new_leaf_ptr = self.segments.append_pages(&encoded)?;
                self.radix_cache.insert(new_leaf_ptr, Arc::new(leaf_node));
                l1_arr[l1_idx] = new_leaf_ptr;
            }

            let encoded = l1_node.encode();
            let new_l1_ptr = self.segments.append_pages(&encoded)?;
            self.radix_cache.insert(new_l1_ptr, Arc::new(l1_node));
            new_l0[l0_idx] = new_l1_ptr;
        }
        Ok(new_l0)
    }

    pub fn delete_snapshot(&mut self, snap_id: u64) -> Result<(), String> {
        self.delete_snapshot_with_sync(snap_id, false)
    }

    fn delete_snapshot_with_sync(&mut self, snap_id: u64, force_sync: bool) -> Result<(), String> {
        if self.read_only {
            return Err("cannot delete snapshot on read-only KIDOCOW3 arena".to_string());
        }
        self.manifest
            .append_delete_snap(snap_id, force_sync || self.cfg.sync_on_commit)
            .map_err(|e| match e {
                CowError::Io(libc::ENOENT) => format!("KIDOCOW3 snapshot {snap_id} not found"),
                other => format!("delete KIDOCOW3 snapshot {snap_id}: {other}"),
            })?;
        if let Some(ref mut l) = self.arena_lease {
            let _ = l.update_epoch(self.manifest.state.epoch);
        }
        Ok(())
    }

    pub fn manifest_file_len(&self) -> u64 {
        self.manifest.file_len()
    }

    #[cfg(test)]
    pub fn set_manifest_auto_ckpt_bytes(&mut self, bytes: u64) {
        self.manifest.set_auto_ckpt_bytes(bytes);
    }

    pub fn run_gc(&mut self) -> Result<GcStats, String> {
        if self.read_only {
            return Err("cannot run GC on read-only KIDOCOW3 arena".to_string());
        }
        let own_name = self.arena_lease.as_ref().map(|l| l.name().to_string());
        let min_lease = scan_min_lease_epoch(
            &self.leases_dir(),
            self.leases_dir_fd.as_raw_fd(),
            own_name.as_deref(),
        )
        .map_err(|e| format!("scan KIDOCOW3 leases: {e}"))?;
        let stats = run_gc_pass(
            &self.cfg,
            &self.geom,
            &mut self.segments,
            &mut self.manifest,
            &mut self.radix_cache,
            &self.pinned_roots,
            min_lease,
        )
        .map_err(|e| format!("KIDOCOW3 GC failed: {e}"))?;
        if let Some(ref mut l) = self.arena_lease {
            let _ = l.update_epoch(self.manifest.state.epoch);
        }
        Ok(stats)
    }

    pub fn checkpoint_manifest(&mut self) -> Result<(), String> {
        self.manifest
            .write_checkpoint()
            .map_err(|e| format!("checkpoint KIDOCOW3 manifest: {e}"))
    }

    /// Runs an explicit compaction pass (rewriting sparse segments, optionally enabling
    /// offline same-tenant dedup under `standard` isolation, and checkpointing `manifest.log`).
    pub fn compact(
        &mut self,
        live_ratio_pct: Option<u8>,
        dedup_offline: bool,
        grace_epochs: Option<u64>,
    ) -> Result<CompactStats, String> {
        if self.read_only {
            return Err("cannot compact a read-only KIDOCOW3 arena".to_string());
        }
        if dedup_offline && self.cfg.isolation == IsolationProfile::Strict {
            return Err("dedup_offline is forbidden under --isolation=strict".to_string());
        }
        let seg_before = self
            .total_segment_bytes()
            .map_err(|e| format!("stat segments before compact: {e}"))?;
        let man_before = self.manifest_file_len();

        let prev_cfg = self.cfg.clone();
        if let Some(pct) = live_ratio_pct {
            self.cfg.gc_live_ratio_pct = pct;
        }
        if dedup_offline {
            self.cfg.dedup_offline = true;
        }
        if let Some(gr) = grace_epochs {
            self.cfg.gc_grace_epochs = gr;
        }
        let res = (|| -> Result<GcStats, String> {
            self.cfg.validate()?;
            let gc = self.run_gc()?;
            self.checkpoint_manifest()?;
            Ok(gc)
        })();
        self.cfg = prev_cfg;
        let gc = res?;

        let seg_after = self
            .total_segment_bytes()
            .map_err(|e| format!("stat segments after compact: {e}"))?;
        let man_after = self.manifest_file_len();
        Ok(CompactStats {
            gc,
            segment_bytes_before: seg_before,
            segment_bytes_after: seg_after,
            manifest_bytes_before: man_before,
            manifest_bytes_after: man_after,
        })
    }

    /// Atomically invalidates an empty, unleased arena while holding the exclusive `header.kc3`
    /// flock, zeroizing and unlinking any local strict key file (`key_file_name`) and unlinking
    /// `header.kc3`. Returns `Ok(true)` when pruned so the caller can remove the directory.
    pub fn prune_if_empty(&mut self, key_file_name: Option<&str>) -> Result<bool, String> {
        if self.read_only {
            return Err("cannot prune read-only KIDOCOW3 arena".to_string());
        }
        if !self.manifest.state.snapshots.is_empty() {
            return Ok(false);
        }
        let own_name = self.arena_lease.as_ref().map(|l| l.name().to_string());
        let min_lease = scan_min_lease_epoch(
            &self.leases_dir(),
            self.leases_dir_fd.as_raw_fd(),
            own_name.as_deref(),
        )
        .map_err(|e| format!("scan KIDOCOW3 leases for prune: {e}"))?;
        if min_lease.is_some() {
            return Ok(false);
        }
        if let Some(kname) = key_file_name {
            if !kname.is_empty() && !kname.contains('/') && !kname.contains('\0') {
                if let Ok(kf) = open_file_in_dir_nofollow(
                    self.arena_dir_fd.as_raw_fd(),
                    kname,
                    true,
                    false,
                    false,
                    0o600,
                ) {
                    if let Ok(meta) = kf.metadata() {
                        if meta.is_file() && meta.len() == 32 {
                            let zeros = [0u8; 32];
                            let _ = write_all_at_retry(&kf, &zeros, 0);
                            let _ = sync_all_retry(&kf);
                        }
                    }
                    drop(kf);
                }
                if let Ok(c_kname) = CString::new(kname.as_bytes()) {
                    unsafe {
                        libc::unlinkat(self.arena_dir_fd.as_raw_fd(), c_kname.as_ptr(), 0);
                    }
                }
            }
        }
        let c_hdr = CString::new(HEADER_FILE_NAME.as_bytes())
            .map_err(|_| "invalid NUL in header name".to_string())?;
        unsafe {
            libc::unlinkat(self.arena_dir_fd.as_raw_fd(), c_hdr.as_ptr(), 0);
        }
        let _ = sync_dir_fd(self.arena_dir_fd.as_raw_fd());
        Ok(true)
    }

    /// Streams snapshot `snap_id` (0 = clean base image) into a sparse raw disk image at `dst_path`.
    pub fn flatten_snapshot(&mut self, snap_id: u64, dst_path: &Path) -> Result<u64, String> {
        let l0 = self
            .l0_for_snap(snap_id)
            .map_err(|e| format!("resolve KIDOCOW3 snapshot {snap_id}: {e}"))?;
        let parent = parent_dir_or_dot(dst_path);
        let parent_fd = open_dir_nofollow(parent, "flatten destination parent")?;
        let dst_name = validate_single_filename(dst_path, "flatten destination")?;
        let seq = FLATTEN_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".flatten.tmp.{}.{seq}", std::process::id());
        let c_tmp =
            CString::new(tmp_name.as_bytes()).map_err(|_| "invalid NUL in flatten temp".to_string())?;
        let c_dst =
            CString::new(dst_name.as_bytes()).map_err(|_| "invalid NUL in flatten dst".to_string())?;
        let out_file =
            open_file_in_dir_nofollow(parent_fd.as_raw_fd(), &tmp_name, true, true, false, 0o600)
                .map_err(|e| format!("create flatten temp '{}': {e}", tmp_name))?;
        let total = self.hdr.disk_bytes;
        let res = (|| -> Result<u64, String> {
            out_file
                .set_len(total)
                .map_err(|e| format!("truncate flatten output to {total} bytes: {e}"))?;
            let mut buf = ZeroizingBytes::with_len(FLATTEN_CHUNK_BYTES);
            let mut off = 0u64;
            let mut written_nonzero = 0u64;
            while off < total {
                let chunk = (total - off).min(FLATTEN_CHUNK_BYTES as u64) as usize;
                self.read_range_from_l0(&l0, off, &mut buf.0[..chunk])
                    .map_err(|e| format!("read KIDOCOW3 snapshot {snap_id} at {off}: {e}"))?;
                if buf.0[..chunk].iter().any(|&b| b != 0) {
                    write_all_at_retry(&out_file, &buf.0[..chunk], off)
                        .map_err(|e| format!("write flatten output at {off}: {e}"))?;
                    written_nonzero = written_nonzero.saturating_add(chunk as u64);
                }
                off += chunk as u64;
            }
            sync_all_retry(&out_file).map_err(|e| format!("sync flatten output: {e}"))?;
            let rc = unsafe {
                libc::renameat(
                    parent_fd.as_raw_fd(),
                    c_tmp.as_ptr(),
                    parent_fd.as_raw_fd(),
                    c_dst.as_ptr(),
                )
            };
            if rc != 0 {
                return Err(format!(
                    "rename flatten output '{}': {}",
                    dst_path.display(),
                    io::Error::last_os_error()
                ));
            }
            sync_dir_fd(parent_fd.as_raw_fd())
                .map_err(|e| format!("sync flatten output dir: {e}"))?;
            Ok(written_nonzero)
        })();
        if res.is_err() {
            drop(out_file);
            unsafe {
                libc::unlinkat(parent_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
            }
        }
        res
    }

    fn l0_references_quarantined(&mut self, l0: &[u64]) -> Result<bool, CowError> {
        if self.manifest.state.quarantined.is_empty() {
            return Ok(false);
        }
        let quar = self.manifest.state.quarantined.clone();
        let mut visited: HashSet<u64> = HashSet::new();
        for &l1_ptr in l0 {
            if l1_ptr == PHYS_UNALLOC || !visited.insert(l1_ptr) {
                continue;
            }
            let PhysAddr::Alloc { seg_id: l1_seg, .. } = PhysAddr::decode(l1_ptr)? else {
                return Err(CowError::InvalidFormat);
            };
            if quar.contains_key(&l1_seg) {
                return Ok(true);
            }
            let l1 = load_radix_node(&mut self.segments, &mut self.radix_cache, l1_ptr, NodeKind::L1)?;
            let RadixNode::L1(ref l1_arr) = *l1 else {
                return Err(CowError::InvalidFormat);
            };
            for &leaf_ptr in l1_arr.iter() {
                if leaf_ptr == PHYS_UNALLOC || !visited.insert(leaf_ptr) {
                    continue;
                }
                let PhysAddr::Alloc {
                    seg_id: leaf_seg, ..
                } = PhysAddr::decode(leaf_ptr)?
                else {
                    return Err(CowError::InvalidFormat);
                };
                if quar.contains_key(&leaf_seg) {
                    return Ok(true);
                }
                let leaf = load_radix_node(
                    &mut self.segments,
                    &mut self.radix_cache,
                    leaf_ptr,
                    self.geom.leaf_kind(),
                )?;
                match *leaf {
                    RadixNode::Leaf8(ref entries) => {
                        for &raw in entries.iter() {
                            if let PhysAddr::Alloc { seg_id, .. } = PhysAddr::decode(raw)? {
                                if quar.contains_key(&seg_id) {
                                    return Ok(true);
                                }
                            }
                        }
                    }
                    RadixNode::Leaf16(ref entries) => {
                        for entry in entries.iter() {
                            if entry.alloc_mask != 0 {
                                if let PhysAddr::Alloc { seg_id, .. } = PhysAddr::decode(entry.phys)? {
                                    if quar.contains_key(&seg_id) {
                                        return Ok(true);
                                    }
                                }
                            }
                        }
                    }
                    RadixNode::L1(_) => return Err(CowError::InvalidFormat),
                }
            }
        }
        Ok(false)
    }

    /// Briefly upgrades a shared read-only `Cow3Arena` to exclusive blocking RW access on
    /// `header.kc3`, reloads the latest `manifest.log` and `SegmentStore`, runs `f`, copies the
    /// refreshed manifest state back onto the RO arena, and restores read-only mode.
    ///
    /// Suspends `self.arena_lease` while `f` executes so inner arena operations can NEVER advance
    /// the VM's lease ahead of its pinned `active_l0`; callers explicitly call
    /// `advance_arena_lease` ONLY after atomically replacing `active_l0` from the new epoch.
    fn with_shared_writer_lock<T, F>(
        &mut self,
        strict_key: Option<&ZeroizingKey>,
        f: F,
    ) -> Result<(T, u64), String>
    where
        F: FnOnce(&mut Self) -> Result<T, String>,
    {
        let hdr_file = open_file_in_dir_nofollow(
            self.arena_dir_fd.as_raw_fd(),
            HEADER_FILE_NAME,
            false,
            false,
            false,
            0o600,
        )
        .map_err(|e| format!("open KIDOCOW3 header for commit: {e}"))?;
        acquire_exclusive_flock_blocking(
            &hdr_file,
            &self.arena_dir.join(HEADER_FILE_NAME),
            "KIDOCOW3 arena",
        )?;
        verify_locked_header_inode(self.arena_dir_fd.as_raw_fd(), &hdr_file, &self.arena_dir)?;
        let mut raw_hdr = [0u8; COW3_HDR_BYTES];
        read_exact_at_retry(&hdr_file, 0, &mut raw_hdr)
            .map_err(|e| format!("verify KIDOCOW3 header on commit: {e}"))?;
        if raw_hdr != self.hdr.encode() {
            return Err("KIDOCOW3 volume header changed unexpectedly on disk".to_string());
        }

        let rw_manifest = ManifestLog::open(
            self.arena_dir_fd.as_raw_fd(),
            MANIFEST_FILE_NAME,
            self.geom.l0_slots,
            self.hdr.disk_bytes,
            self.hdr.block_bytes,
            self.hdr.subcluster_bits,
            false,
        )?;
        let cipher = match self.hdr.isolation {
            IsolationProfile::Standard => None,
            IsolationProfile::Tenant | IsolationProfile::Strict => {
                let key = strict_key.ok_or_else(|| {
                    format!(
                        "{} KIDOCOW3 commit requires verified 32-byte master key",
                        self.hdr.isolation.as_str()
                    )
                })?;
                Some(Aes256Xts::from_ephemeral_master_key(key.0))
            }
        };
        let rw_segments = SegmentStore::open(
            self.arena_dir_fd.as_raw_fd(),
            self.arena_dir.join(SEGS_DIR_NAME),
            SEGS_DIR_NAME,
            self.hdr.arena_uuid,
            self.hdr.segment_max_bytes,
            self.cfg.fd_lru_cap,
            self.cfg.isolation,
            false,
            cipher,
            rw_manifest.state.next_seg_id,
            rw_manifest.state.active_seg_id,
            rw_manifest.state.active_seg_tail,
        )?;

        let mut saved_manifest = std::mem::replace(&mut self.manifest, rw_manifest);
        let mut saved_segments = std::mem::replace(&mut self.segments, rw_segments);
        let saved_lease = self.arena_lease.take();
        let prev_ro = self.read_only;
        self.read_only = false;

        let res = f(self);

        let committed_epoch = self.manifest.state.epoch;
        let seal_res = self.segments.seal_active();
        // Keep in-memory RO manifest state in sync with disk after releasing the writer lock.
        saved_manifest.state = self.manifest.state.clone();
        std::mem::swap(&mut self.manifest, &mut saved_manifest);
        std::mem::swap(&mut self.segments, &mut saved_segments);
        self.arena_lease = saved_lease;
        self.read_only = prev_ro;
        drop(saved_segments);
        drop(saved_manifest);
        drop(hdr_file);
        match res {
            Ok(v) => {
                seal_res.map_err(|e| format!("seal KIDOCOW3 active segment: {e}"))?;
                Ok((v, committed_epoch))
            }
            Err(e) => Err(e),
        }
    }

    fn advance_arena_lease(&mut self, epoch: u64) {
        if let Some(ref mut lease) = self.arena_lease {
            let _ = lease.update_epoch(epoch);
        }
    }
}

// ============================================================================
// Active Read/Write `Cow3Disk` (RAM-First Write Buffer + AES-256-XTS Spill + Arena)
// ============================================================================

enum ActiveEntry {
    InRam {
        data: Box<[u8; COW_BLOCK_SIZE_USIZE]>,
        gen: u64,
    },
    Spilled {
        slot: u64,
    },
    Tombstone,
}

impl Drop for ActiveEntry {
    fn drop(&mut self) {
        if let Self::InRam { data, .. } = self {
            zeroize_bytes(data.as_mut_slice());
        }
    }
}

pub struct Cow3Disk {
    arena: Cow3Arena,
    active_snap_id: u64,
    /// Pinned L0 radix pointers for `active_snap_id` so reads are lock-free, fast, and
    /// immune to concurrent manifest changes while our `EpochLease` is active.
    active_l0: Vec<u64>,
    /// Tracks an internal snapshot owned exclusively by this disk instance (flush tip or
    /// container branch tip) so subsequent flushes replace it without leaking manifest entries.
    ephemeral_flush_tip: Option<u64>,
    read_only: bool,
    shared_writer: bool,
    ephemeral_overlay: bool,
    strict_ephemeral_over_standard: bool,
    strict_key: Option<ZeroizingKey>,
    tip_file: Option<PathBuf>,
    auto_commit_on_flush: bool,
    needs_durable_sync: bool,
    ram_budget: u64,
    disk_quota: u64,
    max_pending_tombstones: usize,
    spill_dir: PathBuf,
    dirty: HashMap<u64, ActiveEntry>,
    tombstone_count: usize,
    lru: VecDeque<(u64, u64)>,
    lru_clock: u64,
    ram_used_bytes: u64,
    allocated_bytes: u64,
    /// Bytes committed to arena segments by internal flush/discard tips (not freed until GC).
    flush_committed_bytes: u64,
    /// Bytes committed to arena segments by explicit user snapshots (still charged to disk_quota).
    snapshot_committed_bytes: u64,
    /// Per-snapshot quota charge recorded on commit and reclaimed on delete_snapshot.
    snapshot_charges: HashMap<u64, u64>,
    spill: Option<SpillStore>,
}

impl Cow3Disk {
    pub fn from_arena(
        arena: Cow3Arena,
        snap_id: Option<u64>,
        read_only: bool,
    ) -> Result<Self, String> {
        let active_snap_id = match snap_id {
            Some(0) => 0,
            Some(id) => {
                if arena.snapshot_record(id).is_none() {
                    return Err(format!("KIDOCOW3 snapshot {id} does not exist"));
                }
                id
            }
            None => arena.latest_snap_id(),
        };
        let active_l0 = arena
            .l0_for_snap(active_snap_id)
            .map_err(|e| format!("resolve KIDOCOW3 snapshot {active_snap_id}: {e}"))?;
        let ram_budget = arena.config().ram_budget;
        let disk_quota = arena.config().disk_quota;
        let max_pending_tombstones = ((ram_budget / 64) as usize)
            .clamp(MIN_PENDING_TOMBSTONES, MAX_PENDING_TOMBSTONES);
        let spill_dir = arena.arena_dir().to_path_buf();
        Ok(Self {
            arena,
            active_snap_id,
            active_l0,
            ephemeral_flush_tip: None,
            read_only,
            shared_writer: false,
            ephemeral_overlay: false,
            strict_ephemeral_over_standard: false,
            strict_key: None,
            tip_file: None,
            auto_commit_on_flush: true,
            needs_durable_sync: false,
            ram_budget,
            disk_quota,
            max_pending_tombstones,
            spill_dir,
            dirty: HashMap::new(),
            tombstone_count: 0,
            lru: VecDeque::new(),
            lru_clock: 0,
            ram_used_bytes: 0,
            allocated_bytes: 0,
            flush_committed_bytes: 0,
            snapshot_committed_bytes: 0,
            snapshot_charges: HashMap::new(),
            spill: None,
        })
    }

    /// Attaches a live VM disk to a shared `KIDOCOW3` arena at `snap_id` without holding a
    /// long-lived exclusive writer lock. Concurrent VMs run lock-free with per-VM `EpochLease`s
    /// and private `spill_dir`s, acquiring blocking `LOCK_EX` on `header.kc3` only briefly
    /// during persistent flush or live `SNAPSHOT` commits.
    #[allow(clippy::too_many_arguments)]
    pub fn open_shared_arena(
        arena_dir: &Path,
        base_path: &Path,
        snap_id: u64,
        runtime_patch: Option<&Cow3ConfigPatch>,
        read_only: bool,
        ephemeral_overlay: bool,
        strict_key: Option<ZeroizingKey>,
        spill_dir: PathBuf,
        tip_file: Option<PathBuf>,
    ) -> Result<Self, String> {
        let allow_strict_ro_std = ephemeral_overlay;
        let arena = Cow3Arena::open_ro_shared(
            arena_dir,
            base_path,
            runtime_patch,
            allow_strict_ro_std,
            strict_key.as_ref(),
        )?;
        let strict_ephemeral_over_standard = ephemeral_overlay
            && arena.config().isolation.is_hardened()
            && !arena.header().isolation.is_hardened();
        if snap_id != 0 && arena.snapshot_record(snap_id).is_none() {
            return Err(format!("KIDOCOW3 snapshot {snap_id} does not exist"));
        }
        let active_l0 = arena
            .l0_for_snap(snap_id)
            .map_err(|e| format!("resolve KIDOCOW3 snapshot {snap_id}: {e}"))?;
        let ram_budget = arena.config().ram_budget;
        let disk_quota = arena.config().disk_quota;
        let max_pending_tombstones = ((ram_budget / 64) as usize)
            .clamp(MIN_PENDING_TOMBSTONES, MAX_PENDING_TOMBSTONES);
        let owned_tip = if !ephemeral_overlay && !read_only && tip_file.is_some() && snap_id > 0 {
            Some(snap_id)
        } else {
            None
        };
        Ok(Self {
            arena,
            active_snap_id: snap_id,
            active_l0,
            ephemeral_flush_tip: owned_tip,
            read_only,
            shared_writer: true,
            ephemeral_overlay,
            strict_ephemeral_over_standard,
            strict_key,
            tip_file,
            auto_commit_on_flush: !ephemeral_overlay,
            needs_durable_sync: false,
            ram_budget,
            disk_quota,
            max_pending_tombstones,
            spill_dir,
            dirty: HashMap::new(),
            tombstone_count: 0,
            lru: VecDeque::new(),
            lru_clock: 0,
            ram_used_bytes: 0,
            allocated_bytes: 0,
            flush_committed_bytes: 0,
            snapshot_committed_bytes: 0,
            snapshot_charges: HashMap::new(),
            spill: None,
        })
    }

    /// Auto-dispatches either an arena `header.kc3` file or a `Cow3Descriptor` handle file.
    /// Pinned snapshot descriptors (`snap_id > 0`) are strictly read-only.
    pub fn open_from_path(
        handle_path: &Path,
        base_path: &Path,
        runtime_override: Option<&Cow3Config>,
        read_only: bool,
        strict_key: Option<[u8; 32]>,
    ) -> Result<Self, String> {
        let key_guard = strict_key.map(ZeroizingKey);
        let patch = runtime_override.map(Cow3ConfigPatch::from_config);
        Self::open_from_path_with_patch(
            handle_path,
            base_path,
            patch.as_ref(),
            read_only,
            key_guard.as_ref(),
        )
    }

    /// Auto-dispatches either an arena `header.kc3` file or a `Cow3Descriptor` handle file,
    /// applying a sparse `Cow3ConfigPatch` so unspecified arena header tunables are preserved.
    pub fn open_from_path_with_patch(
        handle_path: &Path,
        base_path: &Path,
        runtime_patch: Option<&Cow3ConfigPatch>,
        read_only: bool,
        strict_key: Option<&ZeroizingKey>,
    ) -> Result<Self, String> {
        let (file, len) = open_regular_nofollow(handle_path, false, false, "KIDOCOW3 disk")?;
        if !(16..=4096).contains(&len) {
            return Err(format!(
                "invalid KIDOCOW3 handle '{}' length {len}",
                handle_path.display()
            ));
        }
        let mut raw = vec![0u8; len as usize];
        read_exact_at_retry(&file, 0, &mut raw)
            .map_err(|e| format!("read KIDOCOW3 handle '{}': {e}", handle_path.display()))?;
        drop(file);
        if raw[0..8] != COW3_MAGIC {
            return Err(format!("invalid KIDOCOW3 magic in '{}'", handle_path.display()));
        }
        let kind = raw[12];
        match kind {
            COW3_KIND_VOL => {
                let arena_dir = parent_dir_or_dot(handle_path);
                let dir_fd = open_dir_nofollow(arena_dir, "KIDOCOW3 arena")?;
                let arena = Cow3Arena::open_anchored(
                    dir_fd,
                    arena_dir,
                    base_path,
                    runtime_patch,
                    read_only,
                    strict_key,
                )?;
                Self::from_arena(arena, None, read_only)
            }
            COW3_KIND_DESC => {
                let desc = Cow3Descriptor::decode(&raw)?;
                if desc.snap_id > 0 && !read_only {
                    return Err(format!(
                        "pinned KIDOCOW3 snapshot descriptor '{}' (snap_id={}) must be opened read-only",
                        handle_path.display(),
                        desc.snap_id
                    ));
                }
                let parent = parent_dir_or_dot(handle_path);
                // Walk every component of `desc.arena_rel` with O_DIRECTORY | O_NOFOLLOW
                // to prevent intermediate symlink escapes.
                let (arena_dir_fd, arena_dir) =
                    open_rel_dir_nofollow(parent, &desc.arena_rel, "KIDOCOW3 arena")?;
                let arena = Cow3Arena::open_anchored(
                    arena_dir_fd,
                    &arena_dir,
                    base_path,
                    runtime_patch,
                    read_only,
                    strict_key,
                )?;
                let target_snap = if desc.snap_id == 0 {
                    None
                } else {
                    Some(desc.snap_id)
                };
                Self::from_arena(arena, target_snap, read_only)
            }
            other => Err(format!("unknown KIDOCOW3 handle kind {other}")),
        }
    }

    pub fn set_auto_commit_on_flush(&mut self, enable: bool) {
        self.auto_commit_on_flush = enable;
    }

    pub fn is_ephemeral_overlay(&self) -> bool {
        self.ephemeral_overlay
    }

    pub fn is_shared_writer(&self) -> bool {
        self.shared_writer
    }

    pub fn arena_info(&self) -> (PathBuf, [u8; 16], IsolationProfile) {
        (
            self.arena.arena_dir().to_path_buf(),
            self.arena.header().arena_uuid,
            self.arena.header().isolation,
        )
    }

    pub fn disk_bytes(&self) -> u64 {
        self.arena.disk_bytes()
    }

    pub fn active_snap_id(&self) -> u64 {
        self.active_snap_id
    }

    pub fn arena(&self) -> &Cow3Arena {
        &self.arena
    }

    pub fn arena_mut(&mut self) -> &mut Cow3Arena {
        &mut self.arena
    }

    pub fn dirty_block_count(&self) -> usize {
        self.dirty.len()
    }

    pub fn ram_used_bytes(&self) -> u64 {
        self.ram_used_bytes
    }

    pub fn allocated_bytes(&self) -> u64 {
        self.flush_committed_bytes
            .saturating_add(self.allocated_bytes)
    }

    pub fn quota_used_bytes(&self) -> u64 {
        self.snapshot_committed_bytes
            .saturating_add(self.flush_committed_bytes)
            .saturating_add(self.allocated_bytes)
    }

    pub fn disk_quota(&self) -> u64 {
        self.disk_quota
    }

    pub fn lru_len(&self) -> usize {
        self.lru.len()
    }

    fn ensure_spill(&mut self) -> Result<&mut SpillStore, CowError> {
        if self.spill.is_none() {
            self.spill = Some(SpillStore::create(
                &self.spill_dir,
                self.arena.config().isolation,
            )?);
        }
        Ok(self.spill.as_mut().unwrap())
    }

    fn compact_lru_if_needed(&mut self) {
        let cap_entries = (self.ram_budget / COW_BLOCK_SIZE).max(64) as usize;
        if self.lru.len() > cap_entries.saturating_mul(4) {
            let mut active: Vec<(u64, u64)> = self
                .dirty
                .iter()
                .filter_map(|(&blk, e)| match e {
                    ActiveEntry::InRam { gen, .. } => Some((blk, *gen)),
                    _ => None,
                })
                .collect();
            active.sort_unstable_by_key(|&(_, g)| g);
            self.lru.clear();
            self.lru.extend(active);
        }
    }

    fn evict_cold_until(&mut self, target_ram_bytes: u64) -> Result<(), CowError> {
        while self.ram_used_bytes > target_ram_bytes {
            let Some((blk, gen)) = self.lru.pop_front() else {
                break;
            };
            let live = matches!(
                self.dirty.get(&blk),
                Some(ActiveEntry::InRam { gen: g, .. }) if *g == gen
            );
            if !live {
                continue;
            }
            let old = self.dirty.remove(&blk).unwrap();
            if let ActiveEntry::InRam { ref data, .. } = old {
                let spill_res = (|| -> Result<u64, CowError> {
                    let store = self.ensure_spill()?;
                    let slot = store.alloc_slot();
                    if let Err(e) = store.write_slot(slot, blk, data) {
                        store.release_slot(slot);
                        return Err(e);
                    }
                    Ok(slot)
                })();
                match spill_res {
                    Ok(slot) => {
                        drop(old);
                        self.ram_used_bytes = self.ram_used_bytes.saturating_sub(COW_BLOCK_SIZE);
                        self.dirty.insert(blk, ActiveEntry::Spilled { slot });
                    }
                    Err(e) => {
                        // Restore BOTH dirty map entry and LRU queue entry so block is never stranded.
                        self.dirty.insert(blk, old);
                        self.lru.push_front((blk, gen));
                        return Err(e);
                    }
                }
            }
        }
        Ok(())
    }

    fn read_single_block(
        &mut self,
        blk: u64,
        dst: &mut [u8; COW_BLOCK_SIZE_USIZE],
    ) -> Result<(), CowError> {
        match self.dirty.get(&blk) {
            Some(ActiveEntry::InRam { data, .. }) => {
                dst.copy_from_slice(data.as_slice());
                Ok(())
            }
            Some(ActiveEntry::Spilled { slot }) => {
                let slot = *slot;
                let store = self.spill.as_ref().ok_or(CowError::Io(libc::EIO))?;
                store.read_slot(slot, blk, dst)
            }
            Some(ActiveEntry::Tombstone) => {
                dst.fill(0);
                Ok(())
            }
            None => {
                let off = blk * COW_BLOCK_SIZE;
                let blen = (self.disk_bytes() - off).min(COW_BLOCK_SIZE) as usize;
                self.arena
                    .read_range_from_l0(&self.active_l0, off, &mut dst[..blen])?;
                dst[blen..].fill(0);
                Ok(())
            }
        }
    }

    fn put_dirty_block(
        &mut self,
        blk: u64,
        mut data: Box<[u8; COW_BLOCK_SIZE_USIZE]>,
    ) -> Result<(), CowError> {
        let already_alloc = matches!(
            self.dirty.get(&blk),
            Some(ActiveEntry::InRam { .. } | ActiveEntry::Spilled { .. })
        );
        if !already_alloc {
            let Some(next_alloc) = self.quota_used_bytes().checked_add(COW_BLOCK_SIZE) else {
                zeroize_bytes(data.as_mut_slice());
                return Err(CowError::NoSpace);
            };
            if self.disk_quota > 0 && next_alloc > self.disk_quota {
                zeroize_bytes(data.as_mut_slice());
                return Err(CowError::NoSpace);
            }
        }

        // Direct spill path when ram_budget < 4 KiB: always zeroize `data` after spill.
        if self.ram_budget < COW_BLOCK_SIZE {
            let existing_slot = match self.dirty.get(&blk) {
                Some(ActiveEntry::Spilled { slot }) => Some(*slot),
                _ => None,
            };
            let res = (|| -> Result<u64, CowError> {
                let store = self.ensure_spill()?;
                let slot = existing_slot.unwrap_or_else(|| store.alloc_slot());
                if let Err(e) = store.write_slot(slot, blk, &data) {
                    if existing_slot.is_none() {
                        store.release_slot(slot);
                    }
                    return Err(e);
                }
                Ok(slot)
            })();
            zeroize_bytes(data.as_mut_slice());
            let slot = res?;
            match self.dirty.insert(blk, ActiveEntry::Spilled { slot }) {
                Some(ActiveEntry::InRam { .. }) => {
                    self.ram_used_bytes = self.ram_used_bytes.saturating_sub(COW_BLOCK_SIZE);
                }
                Some(ActiveEntry::Tombstone) => {
                    self.tombstone_count = self.tombstone_count.saturating_sub(1);
                }
                _ => {}
            }
            if !already_alloc {
                self.allocated_bytes += COW_BLOCK_SIZE;
            }
            return Ok(());
        }

        let was_in_ram = matches!(self.dirty.get(&blk), Some(ActiveEntry::InRam { .. }));
        // Evict BEFORE mutating self.dirty or releasing an existing spill slot so an ENOSPC
        // spill failure never leaves dirty state above ram_budget or destroys prior spilled data.
        if !was_in_ram && self.ram_used_bytes + COW_BLOCK_SIZE > self.ram_budget {
            let target = self.ram_budget.saturating_sub(COW_BLOCK_SIZE);
            if let Err(e) = self.evict_cold_until(target) {
                zeroize_bytes(data.as_mut_slice());
                return Err(e);
            }
        }

        if let Some(ActiveEntry::Spilled { slot }) = self.dirty.get(&blk) {
            let slot = *slot;
            if let Some(ref mut store) = self.spill {
                store.release_slot(slot);
            }
        }
        self.lru_clock = self.lru_clock.wrapping_add(1);
        let gen = self.lru_clock;
        if let Some(ActiveEntry::Tombstone) = self.dirty.insert(blk, ActiveEntry::InRam { data, gen })
        {
            self.tombstone_count = self.tombstone_count.saturating_sub(1);
        }
        self.lru.push_back((blk, gen));
        if !was_in_ram {
            self.ram_used_bytes += COW_BLOCK_SIZE;
        }
        if !already_alloc {
            self.allocated_bytes += COW_BLOCK_SIZE;
        }
        self.compact_lru_if_needed();
        Ok(())
    }

    pub fn read_at(&mut self, offset: u64, dst: &mut [u8]) -> Result<(), CowError> {
        if dst.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(dst.len() as u64)
            .ok_or(CowError::Io(libc::EINVAL))?;
        if end > self.disk_bytes() {
            return Err(CowError::Io(libc::EINVAL));
        }

        if self.dirty.is_empty() {
            return self.arena.read_range_from_l0(&self.active_l0, offset, dst);
        }

        let mut cur_off = offset;
        let mut pos = 0usize;
        let mut blk_buf = ZeroizingBuf::<COW_BLOCK_SIZE_USIZE>::zeroed();
        while pos < dst.len() {
            let blk = cur_off / COW_BLOCK_SIZE;
            if !self.dirty.contains_key(&blk) {
                let mut clean_end = ((blk + 1) * COW_BLOCK_SIZE).min(end);
                while clean_end < end {
                    let next_blk = clean_end / COW_BLOCK_SIZE;
                    if self.dirty.contains_key(&next_blk) {
                        break;
                    }
                    clean_end = ((next_blk + 1) * COW_BLOCK_SIZE).min(end);
                }
                let span = (clean_end - cur_off) as usize;
                self.arena
                    .read_range_from_l0(&self.active_l0, cur_off, &mut dst[pos..pos + span])?;
                cur_off = clean_end;
                pos += span;
                continue;
            }
            let in_blk = (cur_off % COW_BLOCK_SIZE) as usize;
            let chunk = (dst.len() - pos).min(COW_BLOCK_SIZE_USIZE - in_blk);
            self.read_single_block(blk, &mut blk_buf.0)?;
            dst[pos..pos + chunk].copy_from_slice(&blk_buf.0[in_blk..in_blk + chunk]);
            cur_off += chunk as u64;
            pos += chunk;
        }
        Ok(())
    }

    pub fn write_at(&mut self, offset: u64, src: &[u8]) -> Result<(), CowError> {
        if self.read_only {
            return Err(CowError::ReadOnly);
        }
        if src.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(src.len() as u64)
            .ok_or(CowError::Io(libc::EINVAL))?;
        if end > self.disk_bytes() {
            return Err(CowError::Io(libc::EINVAL));
        }
        let mut cur_off = offset;
        let mut pos = 0usize;
        while pos < src.len() {
            let blk = cur_off / COW_BLOCK_SIZE;
            let blk_off = blk * COW_BLOCK_SIZE;
            let blk_len = (self.disk_bytes() - blk_off).min(COW_BLOCK_SIZE) as usize;
            let in_blk = (cur_off - blk_off) as usize;
            let chunk = (src.len() - pos).min(blk_len - in_blk);

            let mut block_buf = Box::new([0u8; COW_BLOCK_SIZE_USIZE]);
            if in_blk != 0 || chunk != blk_len {
                if let Err(e) = self.read_single_block(blk, &mut block_buf) {
                    zeroize_bytes(block_buf.as_mut_slice());
                    return Err(e);
                }
            }
            block_buf[in_blk..in_blk + chunk].copy_from_slice(&src[pos..pos + chunk]);
            self.put_dirty_block(blk, block_buf)?;

            cur_off += chunk as u64;
            pos += chunk;
        }
        Ok(())
    }

    pub fn discard_range(&mut self, mut off: u64, mut remain: u64) -> Result<(), CowError> {
        if self.read_only {
            return Err(CowError::ReadOnly);
        }
        let end = off.checked_add(remain).ok_or(CowError::Io(libc::EINVAL))?;
        if end > self.disk_bytes() {
            return Err(CowError::Io(libc::EINVAL));
        }
        while remain > 0 {
            let blk = off / COW_BLOCK_SIZE;
            let blk_off = blk * COW_BLOCK_SIZE;
            let blk_len = (self.disk_bytes() - blk_off).min(COW_BLOCK_SIZE);
            let in_blk = off - blk_off;

            if in_blk == 0 && remain >= blk_len {
                let was_tomb = matches!(self.dirty.get(&blk), Some(ActiveEntry::Tombstone));
                if !was_tomb {
                    if self.ephemeral_overlay {
                        if self.tombstone_count >= MAX_EPHEMERAL_TOMBSTONES {
                            return Err(CowError::NoSpace);
                        }
                    } else if self.tombstone_count >= self.max_pending_tombstones {
                        if self.disk_quota > 0
                            && self.quota_used_bytes()
                                >= self.disk_quota.saturating_add(COW_BLOCK_SIZE * 16)
                        {
                            return Err(CowError::NoSpace);
                        }
                        // Flush internal tip to keep pending tombstone RAM strictly bounded.
                        self.commit_internal_flush_tip(false)
                            .map_err(|_| CowError::Io(libc::EIO))?;
                    }
                }
                if let Some(old) = self.dirty.insert(blk, ActiveEntry::Tombstone) {
                    match old {
                        ActiveEntry::InRam { .. } => {
                            self.ram_used_bytes =
                                self.ram_used_bytes.saturating_sub(COW_BLOCK_SIZE);
                            self.allocated_bytes =
                                self.allocated_bytes.saturating_sub(COW_BLOCK_SIZE);
                            self.tombstone_count += 1;
                        }
                        ActiveEntry::Spilled { slot } => {
                            if let Some(ref mut store) = self.spill {
                                store.release_slot(slot);
                            }
                            self.allocated_bytes =
                                self.allocated_bytes.saturating_sub(COW_BLOCK_SIZE);
                            self.tombstone_count += 1;
                        }
                        ActiveEntry::Tombstone => {}
                    }
                } else {
                    self.tombstone_count += 1;
                }
                off += blk_len;
                remain -= blk_len;
            } else {
                let chunk = remain.min(blk_len - in_blk) as usize;
                let ioff = in_blk as usize;
                let mut block_buf = Box::new([0u8; COW_BLOCK_SIZE_USIZE]);
                if let Err(e) = self.read_single_block(blk, &mut block_buf) {
                    zeroize_bytes(block_buf.as_mut_slice());
                    return Err(e);
                }
                block_buf[ioff..ioff + chunk].fill(0);
                self.put_dirty_block(blk, block_buf)?;
                off += chunk as u64;
                remain -= chunk as u64;
            }
        }
        Ok(())
    }

    fn pending_committed_delta_bytes(&self) -> u64 {
        let tomb_meta = if self.tombstone_count > 0 {
            ((self.tombstone_count as u64).saturating_mul(16))
                .div_ceil(COW_BLOCK_SIZE)
                .saturating_mul(COW_BLOCK_SIZE)
        } else {
            0
        };
        self.allocated_bytes.saturating_add(tomb_meta)
    }

    fn clear_dirty_state(&mut self, committed_user_snap: Option<u64>, retain_committed: bool) {
        if retain_committed {
            let committed_delta = self.pending_committed_delta_bytes();
            if let Some(snap_id) = committed_user_snap {
                let charged = self.flush_committed_bytes.saturating_add(committed_delta);
                self.snapshot_committed_bytes =
                    self.snapshot_committed_bytes.saturating_add(charged);
                if charged > 0 && snap_id != 0 {
                    let entry = self.snapshot_charges.entry(snap_id).or_insert(0);
                    *entry = entry.saturating_add(charged);
                }
                self.flush_committed_bytes = 0;
            } else {
                self.flush_committed_bytes = self
                    .flush_committed_bytes
                    .saturating_add(committed_delta);
            }
        }
        self.dirty.clear();
        self.tombstone_count = 0;
        self.lru.clear();
        self.ram_used_bytes = 0;
        self.allocated_bytes = 0;
        self.spill = None;
    }

    fn sorted_dirty_entries(&self) -> Vec<(u64, bool)> {
        let mut sorted: Vec<(u64, bool)> = self
            .dirty
            .iter()
            .map(|(&blk, entry)| (blk, matches!(entry, ActiveEntry::Tombstone)))
            .collect();
        sorted.sort_unstable_by_key(|&(blk, _)| blk);
        sorted
    }

    fn commit_overlay_inner(
        &mut self,
        force_sync: bool,
        is_user_snapshot: bool,
    ) -> Result<u64, String> {
        if self.read_only {
            return Err("cannot commit snapshot on read-only KIDOCOW3 disk".to_string());
        }
        let sorted = self.sorted_dirty_entries();
        let dirty_ref = &self.dirty;
        let spill_ref = &self.spill;
        let parent_l0 = self
            .arena
            .l0_for_snap(self.active_snap_id)
            .map_err(|e| format!("resolve parent snapshot {}: {e}", self.active_snap_id))?;
        let (new_snap, new_l0) = self.arena.commit_streaming_with_l0(
            self.active_snap_id,
            parent_l0,
            &sorted,
            |blk, dst| match dirty_ref.get(&blk) {
                Some(ActiveEntry::InRam { data, .. }) => {
                    dst.copy_from_slice(data.as_slice());
                    Ok(())
                }
                Some(ActiveEntry::Spilled { slot }) => {
                    let store = spill_ref.as_ref().ok_or(CowError::Io(libc::EIO))?;
                    store.read_slot(*slot, blk, dst)
                }
                _ => Err(CowError::InvalidFormat),
            },
            force_sync,
        )?;
        self.active_snap_id = new_snap;
        self.active_l0 = new_l0;
        self.clear_dirty_state(is_user_snapshot.then_some(new_snap), true);
        Ok(new_snap)
    }

    fn commit_shared_inner(
        &mut self,
        force_sync: bool,
        is_user_snapshot: bool,
    ) -> Result<u64, String> {
        if self.read_only {
            return Err("cannot commit snapshot on read-only KIDOCOW3 disk".to_string());
        }
        if self.strict_ephemeral_over_standard {
            return Err(
                "cannot commit strict ephemeral overlay into a standard KIDOCOW3 arena".to_string(),
            );
        }
        let sorted = self.sorted_dirty_entries();
        let dirty_ref = &self.dirty;
        let spill_ref = &self.spill;
        let active_snap_id = self.active_snap_id;
        let fallback_l0 = &self.active_l0;
        let prev_owned_tip = self.ephemeral_flush_tip;
        let ephemeral_overlay = self.ephemeral_overlay;
        let tip_file = self.tip_file.as_deref();
        let strict_key = self.strict_key.as_ref();

        let effective_sync = force_sync
            || is_user_snapshot
            || (!ephemeral_overlay && tip_file.is_some());

        let ((ret_snap, next_active, next_owned, next_l0, replace_active), committed_epoch) =
            self.arena.with_shared_writer_lock(strict_key, |arena| {
                let parent_l0 = if active_snap_id == 0 {
                    vec![PHYS_UNALLOC; arena.geom.l0_slots]
                } else if let Some(rec) = arena.snapshot_record(active_snap_id) {
                    rec.l0_ptrs.clone()
                } else if ephemeral_overlay {
                    let has_quar = arena
                        .l0_references_quarantined(fallback_l0)
                        .map_err(|e| format!("verify orphaned snapshot {active_snap_id}: {e}"))?;
                    if has_quar {
                        return Err(format!(
                            "parent KIDOCOW3 snapshot {active_snap_id} was deleted and its segments were quarantined"
                        ));
                    }
                    fallback_l0.clone()
                } else {
                    return Err(format!(
                        "KIDOCOW3 container tip snapshot {active_snap_id} missing from manifest"
                    ));
                };

                let (committed_id, committed_l0) = arena.commit_streaming_with_l0(
                    active_snap_id,
                    parent_l0,
                    &sorted,
                    |blk, dst| match dirty_ref.get(&blk) {
                        Some(ActiveEntry::InRam { data, .. }) => {
                            dst.copy_from_slice(data.as_slice());
                            Ok(())
                        }
                        Some(ActiveEntry::Spilled { slot }) => {
                            let store = spill_ref.as_ref().ok_or(CowError::Io(libc::EIO))?;
                            store.read_slot(*slot, blk, dst)
                        }
                        _ => Err(CowError::InvalidFormat),
                    },
                    effective_sync,
                )?;

                if ephemeral_overlay {
                    // Detached snapshot for ephemeral VM (`SNAPSHOT` / `PROMOTE_DISK`):
                    // keep the running VM's `active_snap_id`, `active_l0`, `arena_lease`, and
                    // `dirty` overlay completely untouched so deleting the promoted snapshot
                    // (e.g. on `kido commit`, strict upgrade, `snapshot rm`, or error rollback)
                    // never impacts the live VM.
                    return Ok((committed_id, active_snap_id, prev_owned_tip, Vec::new(), false));
                }

                if is_user_snapshot {
                    // Preserve strict 1-owner-per-snap_id separation: user snapshot owns
                    // `committed_id`, while the running persistent container gets its own
                    // distinct child tip `next_tip_id`.
                    let (next_tip_id, next_tip_l0) = match arena.commit_streaming_with_l0(
                        committed_id,
                        committed_l0,
                        &[],
                        |_, _| Err(CowError::InvalidFormat),
                        true,
                    ) {
                        Ok(v) => v,
                        Err(e) => {
                            let _ = arena.delete_snapshot_with_sync(committed_id, true);
                            return Err(e);
                        }
                    };
                    if let Some(tf) = tip_file {
                        if let Err(e) = write_tip_file_atomic(tf, next_tip_id) {
                            let _ = arena.delete_snapshot_with_sync(next_tip_id, true);
                            let _ = arena.delete_snapshot_with_sync(committed_id, true);
                            return Err(e);
                        }
                    }
                    if let Some(old_tip) = prev_owned_tip {
                        if old_tip != committed_id && old_tip != next_tip_id {
                            let _ = arena.delete_snapshot_with_sync(old_tip, true);
                        }
                    }
                    let owned_after = tip_file.map(|_| next_tip_id);
                    Ok((committed_id, next_tip_id, owned_after, next_tip_l0, true))
                } else {
                    if let Some(tf) = tip_file {
                        if let Err(e) = write_tip_file_atomic(tf, committed_id) {
                            let _ = arena.delete_snapshot_with_sync(committed_id, true);
                            return Err(e);
                        }
                    }
                    if let Some(old_tip) = prev_owned_tip {
                        if old_tip == active_snap_id && old_tip != committed_id {
                            let _ = arena.delete_snapshot_with_sync(old_tip, effective_sync);
                        }
                    }
                    let owned_after = tip_file.map(|_| committed_id);
                    Ok((committed_id, committed_id, owned_after, committed_l0, true))
                }
            })?;

        if replace_active {
            self.active_snap_id = next_active;
            self.ephemeral_flush_tip = next_owned;
            self.active_l0 = next_l0;
            self.clear_dirty_state(is_user_snapshot.then_some(ret_snap), true);
            self.needs_durable_sync = !effective_sync && !self.arena.cfg.sync_on_commit;
            // Safe to advance `EpochLease` ONLY after `self.active_l0` has been atomically
            // refreshed from the newly committed live snapshot.
            self.arena.advance_arena_lease(committed_epoch);
        } else {
            // Detached ephemeral snapshot committed a permanent snapshot in the arena while
            // preserving the live dirty overlay; account its delta against disk_quota and
            // record the per-snapshot charge so delete_snapshot reclaims it cleanly.
            let committed_delta = self.pending_committed_delta_bytes();
            self.snapshot_committed_bytes = self
                .snapshot_committed_bytes
                .saturating_add(committed_delta);
            if committed_delta > 0 && ret_snap != 0 {
                let entry = self.snapshot_charges.entry(ret_snap).or_insert(0);
                *entry = entry.saturating_add(committed_delta);
            }
        }
        Ok(ret_snap)
    }

    /// Commits a permanent user snapshot in the arena, streaming dirty/spilled blocks
    /// in bounded chunks without violating `ram_budget`.
    pub fn commit_snapshot(&mut self) -> Result<u64, String> {
        if self.shared_writer {
            return self.commit_shared_inner(true, true);
        }
        let new_snap = self.commit_overlay_inner(false, true)?;
        // Explicit user snapshot becomes permanent (not auto-deleted by later flushes).
        self.ephemeral_flush_tip = None;
        Ok(new_snap)
    }

    fn commit_internal_flush_tip(&mut self, force_sync: bool) -> Result<u64, String> {
        if self.shared_writer {
            if self.ephemeral_overlay {
                return Ok(self.active_snap_id);
            }
            return self.commit_shared_inner(force_sync, false);
        }
        let prev_ephemeral = self.ephemeral_flush_tip;
        let prev_active = self.active_snap_id;
        let new_snap = self.commit_overlay_inner(force_sync, false)?;
        if let Some(old_tip) = prev_ephemeral {
            if old_tip == prev_active && old_tip != new_snap {
                let _ = self.arena.delete_snapshot_with_sync(old_tip, force_sync);
            }
        }
        self.ephemeral_flush_tip = Some(new_snap);
        Ok(new_snap)
    }

    pub fn checkout_snapshot(&mut self, snap_id: u64) -> Result<(), String> {
        if snap_id != 0 && self.arena.snapshot_record(snap_id).is_none() {
            return Err(format!("KIDOCOW3 snapshot {snap_id} does not exist"));
        }
        let l0 = self
            .arena
            .l0_for_snap(snap_id)
            .map_err(|e| format!("resolve KIDOCOW3 snapshot {snap_id}: {e}"))?;
        self.active_snap_id = snap_id;
        self.active_l0 = l0;
        self.ephemeral_flush_tip = None;
        self.clear_dirty_state(None, false);
        Ok(())
    }

    pub fn delete_snapshot(&mut self, snap_id: u64) -> Result<(), String> {
        if snap_id == self.active_snap_id && snap_id != 0 {
            return Err("cannot delete currently active snapshot".to_string());
        }
        if self.ephemeral_flush_tip == Some(snap_id) {
            self.ephemeral_flush_tip = None;
        }
        if self.shared_writer {
            let strict_key = self.strict_key.as_ref();
            let ((), _) = self
                .arena
                .with_shared_writer_lock(strict_key, |arena| {
                    arena.delete_snapshot_with_sync(snap_id, true)
                })?;
        } else {
            self.arena.delete_snapshot(snap_id)?;
        }
        if let Some(charged) = self.snapshot_charges.remove(&snap_id) {
            self.snapshot_committed_bytes = self.snapshot_committed_bytes.saturating_sub(charged);
        }
        Ok(())
    }

    pub fn run_gc(&mut self) -> Result<GcStats, String> {
        if self.shared_writer {
            let strict_key = self.strict_key.as_ref();
            let (stats, _) = self
                .arena
                .with_shared_writer_lock(strict_key, |arena| arena.run_gc())?;
            return Ok(stats);
        }
        self.arena.run_gc()
    }

    /// Exports a portable logical `KC3DLT01` delta representing the current disk state
    /// (`active_l0` overlaid with any uncommitted in-RAM or spilled dirty blocks) relative
    /// to `parent_snap_id` (0 = base image), without modifying the local arena.
    pub fn export_delta_live(
        &mut self,
        parent_snap_id: u64,
        dst_path: &Path,
    ) -> Result<crate::cow3::delta::DeltaExportStats, String> {
        let parent_l0 = self
            .arena
            .l0_for_snap(parent_snap_id)
            .map_err(|e| format!("resolve parent snapshot {parent_snap_id}: {e}"))?;
        let overlay: BTreeMap<u64, bool> = self
            .dirty
            .iter()
            .map(|(&blk, entry)| (blk, matches!(entry, ActiveEntry::Tombstone)))
            .collect();
        let dirty_ref = &self.dirty;
        let spill_ref = &self.spill;
        let overlay_opt = (!overlay.is_empty()).then_some(&overlay);
        self.arena.export_delta_from_l0(
            &self.active_l0,
            self.active_snap_id,
            &parent_l0,
            parent_snap_id,
            overlay_opt,
            |blk, dst| match dirty_ref.get(&blk) {
                Some(ActiveEntry::InRam { data, .. }) => {
                    dst.copy_from_slice(data.as_slice());
                    Ok(())
                }
                Some(ActiveEntry::Spilled { slot }) => {
                    let store = spill_ref.as_ref().ok_or(CowError::Io(libc::EIO))?;
                    store.read_slot(*slot, blk, dst)
                }
                _ => Err(CowError::InvalidFormat),
            },
            dst_path,
        )
    }

    /// Exports a portable logical `KC3DLT01` delta between two already-committed snapshots
    /// (`target_snap_id` relative to `parent_snap_id`, where `0` = base image).
    pub fn export_delta_snapshot(
        &mut self,
        target_snap_id: u64,
        parent_snap_id: u64,
        dst_path: &Path,
    ) -> Result<crate::cow3::delta::DeltaExportStats, String> {
        self.arena
            .export_delta(target_snap_id, parent_snap_id, dst_path)
    }

    pub fn flush(&mut self, sync: bool) -> Result<(), CowError> {
        if self.read_only || self.ephemeral_overlay {
            return Ok(());
        }
        if !self.dirty.is_empty() && (sync || self.auto_commit_on_flush) {
            self.commit_internal_flush_tip(sync)
                .map_err(|_| CowError::Io(libc::EIO))?;
        } else if sync && self.shared_writer && self.needs_durable_sync {
            let strict_key = self.strict_key.as_ref();
            self.arena
                .with_shared_writer_lock(strict_key, |arena| {
                    arena.sync_durable().map_err(|e| format!("sync KIDOCOW3: {e}"))
                })
                .map_err(|_| CowError::Io(libc::EIO))?;
            self.needs_durable_sync = false;
        }
        if sync && !self.shared_writer {
            self.arena.sync_durable()?;
        }
        Ok(())
    }
}

impl Drop for Cow3Disk {
    fn drop(&mut self) {
        if !self.read_only
            && !self.ephemeral_overlay
            && !self.dirty.is_empty()
            && self.auto_commit_on_flush
        {
            let _ = self.commit_internal_flush_tip(self.shared_writer);
        }
        self.dirty.clear();
        self.spill.take();
    }
}

#[cfg(test)]
mod quota_tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn cow3_flush_retains_allocated_bytes_and_enforces_disk_quota() {
        let dir = std::env::temp_dir().join(format!(
            "kido-cow3-flush-quota-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let base_path = dir.join("base.img");
        let arena_dir = dir.join("arena");
        std::fs::write(&base_path, vec![0x11u8; 64 * 4096]).unwrap();

        let mut cfg = Cow3Config::layout_4k();
        cfg.sync_on_commit = false;
        cfg.disk_quota = 2 * 4096;
        let arena = Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap();
        let mut disk = Cow3Disk::from_arena(arena, None, false).unwrap();

        // Fill the 2-block disk quota (8 KiB).
        disk.write_at(0, &[0xA1u8; 4096]).unwrap();
        disk.write_at(4096, &[0xB2u8; 4096]).unwrap();
        assert_eq!(disk.allocated_bytes(), 2 * 4096);
        assert_eq!(
            disk.write_at(2 * 4096, &[0xC3u8; 4096]),
            Err(CowError::NoSpace)
        );

        // Flush commits an internal tip without freeing arena disk usage; quota must NOT reset.
        disk.flush(true).unwrap();
        assert!(
            disk.allocated_bytes() >= 2 * 4096,
            "flush must retain committed allocated_bytes, got {}",
            disk.allocated_bytes()
        );
        assert_eq!(
            disk.write_at(2 * 4096, &[0xD4u8; 4096]),
            Err(CowError::NoSpace)
        );

        // Explicit snapshot commit also retains quota accounting so new blocks stay blocked.
        let _ = disk.commit_snapshot().unwrap();
        assert_eq!(
            disk.write_at(3 * 4096, &[0xE5u8; 4096]),
            Err(CowError::NoSpace)
        );

        drop(disk);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cow3_detached_ephemeral_snapshot_charges_disk_quota() {
        let dir = std::env::temp_dir().join(format!(
            "kido-cow3-detached-quota-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let base_path = dir.join("base.img");
        let arena_dir = dir.join("arena");
        std::fs::write(&base_path, vec![0x22u8; 64 * 4096]).unwrap();

        let mut cfg = Cow3Config::layout_4k();
        cfg.sync_on_commit = false;
        cfg.disk_quota = 2 * 4096;
        let arena = Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap();
        drop(arena);
        let patch = Cow3ConfigPatch {
            disk_quota: Some(2 * 4096),
            ..Default::default()
        };
        let mut disk = Cow3Disk::open_shared_arena(
            &arena_dir,
            &base_path,
            0,
            Some(&patch),
            false,
            true,
            None,
            dir.clone(),
            None,
        )
        .unwrap();

        // Write 1 dirty block (4 KiB of 8 KiB quota).
        disk.write_at(0, &[0x7Au8; 4096]).unwrap();
        assert_eq!(disk.allocated_bytes(), 4096);
        assert_eq!(disk.quota_used_bytes(), 4096);

        // Committing a detached ephemeral snapshot persists 4 KiB permanently while keeping
        // the live dirty overlay intact (4 KiB live + 4 KiB committed == 8 KiB quota).
        let _snap = disk.commit_snapshot().unwrap();
        assert_eq!(disk.allocated_bytes(), 4096);
        assert_eq!(disk.quota_used_bytes(), 8192);
        assert_eq!(
            disk.write_at(4096, &[0x8Bu8; 4096]),
            Err(CowError::NoSpace)
        );

        drop(disk);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cow3_repeated_snapshot_commit_and_delete_keeps_quota_bounded() {
        let dir = std::env::temp_dir().join(format!(
            "kido-cow3-quota-rot-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let base_path = dir.join("base.img");
        std::fs::write(&base_path, vec![0u8; 64 * 1024]).unwrap();

        // 1. Detached ephemeral shared_writer: 64 commit+delete cycles stay bounded at 8 KiB.
        let shared_dir = dir.join("arena-shared");
        let cfg = Cow3Config {
            disk_quota: 3 * 4096,
            ..Cow3Config::default()
        };
        let created = Cow3Arena::create(&shared_dir, &base_path, cfg.clone(), None).unwrap();
        drop(created);
        let patch = Cow3ConfigPatch {
            disk_quota: Some(3 * 4096),
            ..Default::default()
        };
        let mut sdisk = Cow3Disk::open_shared_arena(
            &shared_dir,
            &base_path,
            0,
            Some(&patch),
            false,
            true,
            None,
            dir.join("spill-s"),
            None,
        )
        .unwrap();
        sdisk.write_at(0, &[0x11u8; 4096]).unwrap();
        let mut retained: VecDeque<u64> = VecDeque::new();
        for i in 0..64u8 {
            sdisk.write_at(0, &[i; 4096]).unwrap();
            let sid = sdisk.commit_snapshot().unwrap();
            retained.push_back(sid);
            while retained.len() > 2 {
                let old = retained.pop_front().unwrap();
                sdisk.delete_snapshot(old).unwrap();
            }
            assert!(
                sdisk.quota_used_bytes() <= 3 * 4096,
                "detached quota grew unbounded at iter {i}: {}",
                sdisk.quota_used_bytes()
            );
        }
        while let Some(old) = retained.pop_front() {
            sdisk.delete_snapshot(old).unwrap();
        }
        assert_eq!(sdisk.quota_used_bytes(), 4096);
        let _ = sdisk.run_gc().unwrap();
        drop(sdisk);

        // 2. Exclusive Cow3Disk (replace_active = true): 64 rotating epochs stay bounded + GC.
        let excl_dir = dir.join("arena-excl");
        let arena = Cow3Arena::create(&excl_dir, &base_path, cfg, None).unwrap();
        let mut edisk = Cow3Disk::from_arena(arena, None, false).unwrap();
        let mut prev_id: Option<u64> = None;
        for i in 0..64u8 {
            edisk.write_at(0, &[i; 4096]).unwrap();
            let sid = edisk.commit_snapshot().unwrap();
            if let Some(old) = prev_id.replace(sid) {
                edisk.delete_snapshot(old).unwrap();
            }
            assert_eq!(edisk.quota_used_bytes(), 4096);
        }
        let _ = edisk.run_gc().unwrap();
        drop(edisk);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
