use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ffi::CString;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt};
use std::os::unix::io::{AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use crate::cow_io::{
    acquire_exclusive_flock, open_dir_nofollow, open_file_in_dir_nofollow, open_regular_nofollow,
    open_rel_dir_nofollow, open_subdir_nofollow, read_exact_at_retry, sync_all_retry, sync_dir,
    sync_dir_fd, write_all_at_retry, BaseDiskReader, CowError, IsolationProfile, SpillStore,
    COW_BLOCK_SIZE, COW_BLOCK_SIZE_USIZE,
};
use crate::cow3::config::Cow3Config;
use crate::cow3::format::{
    compute_key_check, constant_time_eq32, Cow3Descriptor, Cow3VolumeHeader, PhysAddr,
    COW3_HDR_BYTES, COW3_KIND_DESC, COW3_KIND_VOL, COW3_MAGIC, PHYS_TOMBSTONE, PHYS_UNALLOC,
    SEG_HDR_BYTES,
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

pub const HEADER_FILE_NAME: &str = "header.kc3";
pub const MANIFEST_FILE_NAME: &str = "manifest.log";
pub const SEGS_DIR_NAME: &str = "segs";
pub const LEASES_DIR_NAME: &str = "leases";
const MAX_PENDING_TOMBSTONES: usize = 262_144;
const MIN_PENDING_TOMBSTONES: usize = 4096;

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
    hdr: Cow3VolumeHeader,
    cfg: Cow3Config,
    geom: RadixGeometry,
    base: BaseDiskReader,
    segments: SegmentStore,
    manifest: ManifestLog,
    radix_cache: RadixCache,
    read_only: bool,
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
        let mut key_guard = strict_key.map(ZeroizingKey);
        cfg.validate()?;
        let mut base = BaseDiskReader::open_lazy(base_path, cfg.isolation)?;
        let disk_bytes = (base.len() / 512) * 512;
        if disk_bytes == 0 {
            return Err(format!("base disk '{}' too small", base_path.display()));
        }
        let base_sha256 = base.sha256()?;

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
                if key_guard.is_some() {
                    return Err("strict_key is only valid under --isolation=strict".to_string());
                }
                ([0u8; 32], None)
            }
            IsolationProfile::Strict => {
                let key = key_guard.take().ok_or_else(|| {
                    "strict KIDOCOW3 arena requires a 32-byte per-tenant master key".to_string()
                })?;
                if key.0 == [0u8; 32] {
                    return Err("strict KIDOCOW3 master key must be non-zero".to_string());
                }
                let kc = compute_key_check(&key.0, &arena_uuid);
                let xts = Aes256Xts::from_ephemeral_master_key(key.0);
                drop(key);
                (kc, Some(xts))
            }
        };

        let hdr = Cow3VolumeHeader::from_config(&cfg, disk_bytes, arena_uuid, base_sha256, key_check)?;
        let geom = RadixGeometry::new(hdr.disk_bytes, hdr.block_bytes, hdr.subcluster_bits)?;

        let hdr_file = open_file_in_dir_nofollow(
            arena_dir_fd.as_raw_fd(),
            HEADER_FILE_NAME,
            true,
            true,
            false,
            0o600,
        )
        .map_err(|e| format!("create KIDOCOW3 header: {e}"))?;
        acquire_exclusive_flock(&hdr_file, &arena_dir.join(HEADER_FILE_NAME), "KIDOCOW3 arena")?;
        write_all_at_retry(&hdr_file, &hdr.encode(), 0)
            .map_err(|e| format!("write KIDOCOW3 header: {e}"))?;
        sync_all_retry(&hdr_file).map_err(|e| format!("sync KIDOCOW3 header: {e}"))?;
        let _ = sync_dir_fd(arena_dir_fd.as_raw_fd());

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
            base,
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
        let arena_dir_fd = open_dir_nofollow(arena_dir, "KIDOCOW3 arena")?;
        Self::open_anchored(
            arena_dir_fd,
            arena_dir,
            base_path,
            runtime_override,
            read_only,
            key_guard,
        )
    }

    pub(crate) fn open_anchored(
        arena_dir_fd: OwnedFd,
        arena_dir: &Path,
        base_path: &Path,
        runtime_override: Option<&Cow3Config>,
        read_only: bool,
        mut key_guard: Option<ZeroizingKey>,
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
            acquire_exclusive_flock(&hdr_file, &arena_dir.join(HEADER_FILE_NAME), "KIDOCOW3 arena")?;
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
            runtime_override,
            read_only,
            key_guard.take(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_open(
        arena_dir_fd: OwnedFd,
        arena_dir: &Path,
        writer_lock: Option<File>,
        raw_hdr: [u8; COW3_HDR_BYTES],
        base_path: &Path,
        runtime_override: Option<&Cow3Config>,
        read_only: bool,
        mut key_guard: Option<ZeroizingKey>,
    ) -> Result<Self, String> {
        let hdr = Cow3VolumeHeader::decode(&raw_hdr)?;
        let mut cfg = hdr.to_config()?;
        if let Some(ov) = runtime_override {
            if ov.isolation == IsolationProfile::Strict && cfg.isolation != IsolationProfile::Strict
            {
                return Err(
                    "refusing to open standard KIDOCOW3 arena under --isolation=strict".to_string(),
                );
            }
            cfg.fd_lru_cap = ov.fd_lru_cap;
            cfg.radix_cache_entries = ov.radix_cache_entries;
            cfg.read_coalesce_bytes = ov.read_coalesce_bytes;
            cfg.gc_live_ratio_pct = ov.gc_live_ratio_pct;
            cfg.gc_geometric_ratio = ov.gc_geometric_ratio;
            cfg.gc_grace_epochs = ov.gc_grace_epochs;
            cfg.ram_budget = ov.ram_budget;
            cfg.disk_quota = ov.disk_quota;
            cfg.sync_on_commit = ov.sync_on_commit;
            if cfg.isolation == IsolationProfile::Standard {
                cfg.dedup_offline = ov.dedup_offline;
            }
            cfg.validate()?;
        }

        let cipher = match hdr.isolation {
            IsolationProfile::Standard => None,
            IsolationProfile::Strict => {
                let key = key_guard.take().ok_or_else(|| {
                    "strict KIDOCOW3 arena requires its 32-byte master key".to_string()
                })?;
                let actual_check = compute_key_check(&key.0, &hdr.arena_uuid);
                if !constant_time_eq32(&actual_check, &hdr.key_check) {
                    return Err("strict KIDOCOW3 master key authentication failed".to_string());
                }
                Some(Aes256Xts::from_ephemeral_master_key(key.0))
            }
        };

        let mut base = BaseDiskReader::open(base_path, cfg.isolation)?;
        let base_sha = base.sha256()?;
        if base_sha != hdr.base_sha256 {
            return Err("KIDOCOW3 base disk SHA-256 does not match volume header".to_string());
        }
        if base.len() < hdr.disk_bytes {
            return Err(format!(
                "base disk ({} B) smaller than KIDOCOW3 volume ({} B)",
                base.len(),
                hdr.disk_bytes
            ));
        }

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
        let lease_dup_fd =
            open_subdir_nofollow(arena_dir_fd.as_raw_fd(), LEASES_DIR_NAME, "KIDOCOW3 leases")?;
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

        let segments = SegmentStore::open(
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
        )?;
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

    /// Writes a `Cow3Descriptor` handle file atomically (temp + fsync + rename + dir fsync).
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
        let parent = desc_path
            .parent()
            .ok_or_else(|| "descriptor path has no parent directory".to_string())?;
        let seq = DESC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".desc.tmp.{}.{seq}", std::process::id()));
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("create KIDOCOW3 descriptor temp '{}': {e}", tmp.display()))?;
        let res = (|| -> Result<(), String> {
            write_all_at_retry(&f, &encoded, 0)
                .map_err(|e| format!("write KIDOCOW3 descriptor: {e}"))?;
            sync_all_retry(&f).map_err(|e| format!("sync KIDOCOW3 descriptor: {e}"))?;
            std::fs::rename(&tmp, desc_path)
                .map_err(|e| format!("rename KIDOCOW3 descriptor: {e}"))?;
            sync_dir(parent).map_err(|e| format!("sync descriptor dir: {e}"))?;
            Ok(())
        })();
        if res.is_err() {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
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
        self.base.set_base_cache_blocks(blocks);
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

    fn l0_for_snap(&self, snap_id: u64) -> Result<Vec<u64>, CowError> {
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
                        self.base.read_range(offset, &mut dst[pos..pos + span])?;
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
                    self.base.read_block(blk, &mut blk_scratch.0)?;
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

    fn commit_streaming_inner<F>(
        &mut self,
        parent_snap_id: u64,
        sorted_entries: &[(u64, bool)],
        mut load_block: F,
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
            merkle_root,
            l0_ptrs: new_l0,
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
        Ok(snap_id)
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
            .map_err(|e| format!("delete KIDOCOW3 snapshot {snap_id}: {e}"))?;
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
    /// Tracks an internal snapshot created solely by `flush()` so subsequent flushes
    /// delete the superseded internal tip instead of leaking unbounded manifest snapshots.
    ephemeral_flush_tip: Option<u64>,
    read_only: bool,
    auto_commit_on_flush: bool,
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
        let ram_budget = arena.config().ram_budget;
        let disk_quota = arena.config().disk_quota;
        let max_pending_tombstones = ((ram_budget / 64) as usize)
            .clamp(MIN_PENDING_TOMBSTONES, MAX_PENDING_TOMBSTONES);
        let spill_dir = arena.arena_dir().to_path_buf();
        Ok(Self {
            arena,
            active_snap_id,
            ephemeral_flush_tip: None,
            read_only,
            auto_commit_on_flush: true,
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
                let arena_dir = handle_path
                    .parent()
                    .ok_or_else(|| "KIDOCOW3 header has no parent directory".to_string())?;
                let dir_fd = open_dir_nofollow(arena_dir, "KIDOCOW3 arena")?;
                let arena = Cow3Arena::open_anchored(
                    dir_fd,
                    arena_dir,
                    base_path,
                    runtime_override,
                    read_only,
                    key_guard,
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
                let parent = handle_path
                    .parent()
                    .ok_or_else(|| "KIDOCOW3 descriptor has no parent directory".to_string())?;
                // Walk every component of `desc.arena_rel` with O_DIRECTORY | O_NOFOLLOW
                // to prevent intermediate symlink escapes.
                let (arena_dir_fd, arena_dir) =
                    open_rel_dir_nofollow(parent, &desc.arena_rel, "KIDOCOW3 arena")?;
                let arena = Cow3Arena::open_anchored(
                    arena_dir_fd,
                    &arena_dir,
                    base_path,
                    runtime_override,
                    read_only,
                    key_guard,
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
        self.allocated_bytes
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
                    .read_snapshot_range(self.active_snap_id, off, &mut dst[..blen])?;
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
            let Some(next_alloc) = self.allocated_bytes.checked_add(COW_BLOCK_SIZE) else {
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
            return self
                .arena
                .read_snapshot_range(self.active_snap_id, offset, dst);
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
                    .read_snapshot_range(self.active_snap_id, cur_off, &mut dst[pos..pos + span])?;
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
                if !was_tomb && self.tombstone_count >= self.max_pending_tombstones {
                    // Flush internal tip to keep pending tombstone RAM strictly bounded.
                    self.commit_internal_flush_tip(false)
                        .map_err(|_| CowError::Io(libc::EIO))?;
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

    fn commit_overlay_inner(&mut self, force_sync: bool) -> Result<u64, String> {
        if self.read_only {
            return Err("cannot commit snapshot on read-only KIDOCOW3 disk".to_string());
        }
        let mut sorted: Vec<(u64, bool)> = self
            .dirty
            .iter()
            .map(|(&blk, entry)| (blk, matches!(entry, ActiveEntry::Tombstone)))
            .collect();
        sorted.sort_unstable_by_key(|&(blk, _)| blk);

        let dirty_ref = &self.dirty;
        let spill_ref = &self.spill;
        let new_snap = self.arena.commit_streaming_inner(
            self.active_snap_id,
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
        self.dirty.clear();
        self.tombstone_count = 0;
        self.lru.clear();
        self.ram_used_bytes = 0;
        self.allocated_bytes = 0;
        self.spill = None;
        Ok(new_snap)
    }

    /// Commits a permanent user snapshot in the arena, streaming dirty/spilled blocks
    /// in bounded chunks without violating `ram_budget`.
    pub fn commit_snapshot(&mut self) -> Result<u64, String> {
        let new_snap = self.commit_overlay_inner(false)?;
        // Explicit user snapshot becomes permanent (not auto-deleted by later flushes).
        self.ephemeral_flush_tip = None;
        Ok(new_snap)
    }

    fn commit_internal_flush_tip(&mut self, force_sync: bool) -> Result<u64, String> {
        let prev_ephemeral = self.ephemeral_flush_tip;
        let prev_active = self.active_snap_id;
        let new_snap = self.commit_overlay_inner(force_sync)?;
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
        self.active_snap_id = snap_id;
        self.ephemeral_flush_tip = None;
        self.dirty.clear();
        self.tombstone_count = 0;
        self.lru.clear();
        self.ram_used_bytes = 0;
        self.allocated_bytes = 0;
        self.spill = None;
        Ok(())
    }

    pub fn delete_snapshot(&mut self, snap_id: u64) -> Result<(), String> {
        if snap_id == self.active_snap_id && snap_id != 0 {
            return Err("cannot delete currently active snapshot".to_string());
        }
        if self.ephemeral_flush_tip == Some(snap_id) {
            self.ephemeral_flush_tip = None;
        }
        self.arena.delete_snapshot(snap_id)
    }

    pub fn run_gc(&mut self) -> Result<GcStats, String> {
        self.arena.run_gc()
    }

    pub fn flush(&mut self, sync: bool) -> Result<(), CowError> {
        if self.read_only {
            return Ok(());
        }
        if !self.dirty.is_empty() && (sync || self.auto_commit_on_flush) {
            self.commit_internal_flush_tip(sync)
                .map_err(|_| CowError::Io(libc::EIO))?;
        }
        if sync {
            self.arena.sync_durable()?;
        }
        Ok(())
    }
}

impl Drop for Cow3Disk {
    fn drop(&mut self) {
        if !self.read_only && !self.dirty.is_empty() && self.auto_commit_on_flush {
            let _ = self.commit_internal_flush_tip(false);
        }
        self.dirty.clear();
        self.spill.take();
    }
}
