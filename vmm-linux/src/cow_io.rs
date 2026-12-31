use std::collections::{HashMap, VecDeque};
use std::ffi::CString;
use std::fmt;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use crate::crypto::{
    parse_sha256_hex, sha256_hex, zeroize_bytes, Aes256Xts, Sha256, ZeroizingBuf,
};

pub const COW_BLOCK_SIZE: u64 = 4096;
pub const COW_BLOCK_SIZE_USIZE: usize = 4096;
pub const SECTOR_SIZE: u64 = 512;
pub const MAX_COW_DISK_BYTES: u64 = 1u64 << 40;
pub const DEFAULT_DISK_RAM_BUDGET: u64 = 128 * 1024 * 1024;
pub const DEFAULT_DISK_QUOTA: u64 = 0; // 0 = unlimited (OSS default)

pub const DEF_BASE_CACHE_BLKS: usize = 4096; // 16 MiB default per-VM read cache under strict isolation
pub const MAX_BASE_CACHE_BLKS: usize = 262_144; // 1 GiB anti-OOM ceiling per VM
const SHA256_IO_CHUNK: usize = 256 * 1024;

pub const SPARSE_ROOT_LEAF_BYTES: usize = 64 * 1024;
pub const SPARSE_ROOT_GROUP_LEAVES: usize = 64;
pub const SPARSE_ROOT_GROUP_BYTES: u64 =
    (SPARSE_ROOT_LEAF_BYTES as u64) * (SPARSE_ROOT_GROUP_LEAVES as u64);
const SPARSE_ROOT_BATCH_LEAVES: usize = 16; // 1 MiB aligned O_DIRECT I/O batch
const SPARSE_ROOT_PARALLEL_MIN_BYTES: u64 = 16 * 1024 * 1024;
const SPARSE_ROOT_PARALLEL_MIN_GROUPS: usize = 4;
const SPARSE_ROOT_MAX_WORKERS: usize = 8;
const SPARSE_ROOT_MAX_PARALLEL_EXTENTS: usize = 262_144;
const SPARSE_ROOT_LEAF_DOMAIN: &[u8; 16] = b"KIDOBLK-LEAF0001";
const SPARSE_ROOT_GROUP_DOMAIN: &[u8; 16] = b"KIDOBLK-GRP00001";
const SPARSE_ROOT_DOMAIN: &[u8; 16] = b"KIDOBLK-SPARSE01";

pub static SPILL_COUNTER: AtomicU64 = AtomicU64::new(1);

pub fn parse_base_cache_blocks(raw: Option<&str>) -> usize {
    raw.and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(MAX_BASE_CACHE_BLKS))
        .unwrap_or(DEF_BASE_CACHE_BLKS)
}

pub fn default_base_cache_blocks() -> usize {
    parse_base_cache_blocks(std::env::var("KIDO_BASE_CACHE_BLOCKS").ok().as_deref())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskMode {
    Auto,
    Ephemeral,
    Persistent,
}

impl DiskMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "auto" => Ok(Self::Auto),
            "ephemeral" => Ok(Self::Ephemeral),
            "persistent" => Ok(Self::Persistent),
            _ => Err(format!(
                "invalid --disk-mode '{s}' (expected auto|ephemeral|persistent)"
            )),
        }
    }

    /// Resolves `auto` deterministically: `--rm` -> `Ephemeral`, otherwise `Persistent`.
    pub fn resolve(self, auto_remove: bool) -> Self {
        match self {
            Self::Auto => {
                if auto_remove {
                    Self::Ephemeral
                } else {
                    Self::Persistent
                }
            }
            other => other,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IsolationProfile {
    Standard = 0,
    Tenant = 1,
    Strict = 2,
}

impl IsolationProfile {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "standard" => Ok(Self::Standard),
            "tenant" => Ok(Self::Tenant),
            "strict" => Ok(Self::Strict),
            _ => Err(format!(
                "invalid --isolation '{s}' (expected standard|tenant|strict)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Tenant => "tenant",
            Self::Strict => "strict",
        }
    }

    /// True when cross-tenant hardware, crypto, process, and egress hardening is active
    /// (`tenant` and `strict`).
    pub fn is_hardened(self) -> bool {
        self != Self::Standard
    }

    /// True only under zero-trust `--isolation=strict`, which disables all host digest/page
    /// caches and shared file-backed RAM mappings.
    pub fn is_strict(self) -> bool {
        self == Self::Strict
    }

    /// True when guest RAM must use anonymous private copies instead of file-backed CoW
    /// (`strict` only).
    pub fn forces_anonymous_ram(self) -> bool {
        self == Self::Strict
    }

    /// True when disk I/O must bypass the host page cache (`O_DIRECT`/`F_NOCACHE`).
    pub fn uses_direct_io(self) -> bool {
        self == Self::Strict
    }
}

pub fn parse_byte_size(s: &str) -> Result<u64, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("empty byte size".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    let (num_part, mult) = if let Some(p) = lower.strip_suffix("kib") {
        (p, 1024u64)
    } else if let Some(p) = lower.strip_suffix("mib") {
        (p, 1024u64 * 1024)
    } else if let Some(p) = lower.strip_suffix("gib") {
        (p, 1024u64 * 1024 * 1024)
    } else if let Some(p) = lower.strip_suffix("tib") {
        (p, 1024u64 * 1024 * 1024 * 1024)
    } else if let Some(p) = lower.strip_suffix("kb") {
        (p, 1024u64)
    } else if let Some(p) = lower.strip_suffix("mb") {
        (p, 1024u64 * 1024)
    } else if let Some(p) = lower.strip_suffix("gb") {
        (p, 1024u64 * 1024 * 1024)
    } else if let Some(p) = lower.strip_suffix("tb") {
        (p, 1024u64 * 1024 * 1024 * 1024)
    } else if let Some(p) = lower.strip_suffix('k') {
        (p, 1024u64)
    } else if let Some(p) = lower.strip_suffix('m') {
        (p, 1024u64 * 1024)
    } else if let Some(p) = lower.strip_suffix('g') {
        (p, 1024u64 * 1024 * 1024)
    } else if let Some(p) = lower.strip_suffix('t') {
        (p, 1024u64 * 1024 * 1024 * 1024)
    } else if let Some(p) = lower.strip_suffix('b') {
        (p, 1u64)
    } else {
        (lower.as_str(), 1u64)
    };
    let val = num_part
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("invalid byte size '{s}'"))?;
    val.checked_mul(mult)
        .ok_or_else(|| format!("byte size '{s}' overflows u64"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockState {
    /// 00: read from parent layer
    Unallocated = 0b00,
    /// 01: read from this overlay
    Allocated = 0b01,
    /// 10: discarded tombstone (reads as all zeros; never falls through to parent)
    Tombstone = 0b10,
}

impl BlockState {
    #[inline]
    pub fn from_bits(bits: u8) -> Result<Self, CowError> {
        match bits & 0b11 {
            0b00 => Ok(Self::Unallocated),
            0b01 => Ok(Self::Allocated),
            0b10 => Ok(Self::Tombstone),
            _ => Err(CowError::InvalidBlockState),
        }
    }

    #[inline]
    pub fn to_bits(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CowError {
    Io(i32),
    NoSpace,
    Unsupported,
    InvalidBlockState,
    InvalidFormat,
    ReadOnly,
}

impl CowError {
    pub fn raw_errno(self) -> i32 {
        match self {
            Self::Io(e) => e,
            Self::NoSpace => libc::ENOSPC,
            Self::Unsupported => libc::EOPNOTSUPP,
            Self::InvalidBlockState | Self::InvalidFormat => libc::EINVAL,
            Self::ReadOnly => libc::EROFS,
        }
    }
}

impl fmt::Display for CowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "disk I/O error (errno={e})"),
            Self::NoSpace => write!(f, "disk write quota exceeded (ENOSPC)"),
            Self::Unsupported => write!(f, "operation unsupported"),
            Self::InvalidBlockState => write!(f, "corrupt block state"),
            Self::InvalidFormat => write!(f, "invalid CoW disk format"),
            Self::ReadOnly => write!(f, "disk is read-only"),
        }
    }
}

// ============================================================================
// File SHA-256 & Cache Helpers
// ============================================================================

fn sha256_feed_zeros(h: &mut Sha256, mut remain: u64, zeros: &[u8]) {
    while remain > 0 {
        let chunk = (remain as usize).min(zeros.len());
        h.update(&zeros[..chunk]);
        remain -= chunk as u64;
    }
}

fn sha256_file_seq(
    file: &File,
    mut h: Sha256,
    mut off: u64,
    buf: &mut [u8],
) -> Result<[u8; 32], String> {
    loop {
        match file.read_at(buf, off) {
            Ok(0) => break,
            Ok(n) => {
                h.update(&buf[..n]);
                off += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("hash file at offset {off}: {e}")),
        }
    }
    Ok(h.finalize())
}

pub fn sha256_file(file: &File) -> Result<[u8; 32], String> {
    let file_len = file
        .metadata()
        .map_err(|e| format!("stat file for hash: {e}"))?
        .len();
    if file_len == 0 {
        return Ok(Sha256::new().finalize());
    }
    let mut h = Sha256::new();
    let mut buf = vec![0u8; SHA256_IO_CHUNK];

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let zeros = vec![0u8; SHA256_IO_CHUNK];
        let fd = file.as_raw_fd();
        let mut off = 0u64;
        while off < file_len {
            let data_off = unsafe { libc::lseek(fd, off as libc::off_t, libc::SEEK_DATA) };
            if data_off < 0 {
                let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if errno == libc::ENXIO {
                    sha256_feed_zeros(&mut h, file_len - off, &zeros);
                    return Ok(h.finalize());
                }
                return sha256_file_seq(file, h, off, &mut buf);
            }
            let data_off = (data_off as u64).min(file_len);
            if data_off > off {
                sha256_feed_zeros(&mut h, data_off - off, &zeros);
            }
            if data_off >= file_len {
                break;
            }
            let hole_off = unsafe { libc::lseek(fd, data_off as libc::off_t, libc::SEEK_HOLE) };
            let seg_end = if hole_off < 0 {
                file_len
            } else {
                (hole_off as u64).min(file_len)
            };
            let mut cur = data_off;
            let mut hit_eof = false;
            while cur < seg_end {
                let want = ((seg_end - cur) as usize).min(buf.len());
                match file.read_at(&mut buf[..want], cur) {
                    Ok(0) => {
                        hit_eof = true;
                        break;
                    }
                    Ok(n) => {
                        h.update(&buf[..n]);
                        cur += n as u64;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(format!("hash file at offset {cur}: {e}")),
                }
            }
            if hit_eof {
                break;
            }
            off = cur.max(seg_end);
        }
        Ok(h.finalize())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        sha256_file_seq(file, h, 0, &mut buf)
    }
}

fn parse_safe_abs_env_dir(val: &std::ffi::OsStr) -> Option<PathBuf> {
    if val.is_empty() {
        return None;
    }
    let p = PathBuf::from(val);
    if !p.is_absolute()
        || p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    Some(p)
}

pub fn sha256_cache_dir() -> Option<PathBuf> {
    if let Some(kh) = std::env::var_os("KIDO_HOME") {
        if let Some(base) = parse_safe_abs_env_dir(&kh) {
            return Some(base.join("cache").join("sha256"));
        }
    }
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME") {
        if let Some(base) = parse_safe_abs_env_dir(&xdg) {
            return Some(base.join("kido").join("sha256"));
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        if let Some(base) = parse_safe_abs_env_dir(&home) {
            return Some(base.join(".cache").join("kido").join("sha256"));
        }
    }
    if let Some(rt) = std::env::var_os("XDG_RUNTIME_DIR") {
        if let Some(base) = parse_safe_abs_env_dir(&rt) {
            return Some(base.join("kido").join("sha256"));
        }
    }
    // Never fall back to a predictable world-writable /tmp directory name.
    None
}

fn open_verified_cache_dir(dir: &Path) -> Option<File> {
    let df = File::from(open_dir_nofollow(dir, "sha256 cache dir").ok()?);
    let meta = df.metadata().ok()?;
    if !meta.is_dir() {
        return None;
    }
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid || (meta.mode() & 0o022) != 0 {
        return None;
    }
    Some(df)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Sha256CacheKey {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime: i64,
    pub mtime_ns: i64,
}

pub fn sha256_cache_read_tag(dir: &Path, tag: &str, key: Sha256CacheKey) -> Option<[u8; 32]> {
    let dir_file = open_verified_cache_dir(dir)?;
    let fname = format!("{tag}-{:016x}-{:016x}.sha256", key.dev, key.ino);
    let c_name = CString::new(fname.as_bytes()).ok()?;
    let raw_fd = unsafe {
        libc::openat(
            dir_file.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if raw_fd < 0 {
        return None;
    }
    let f = unsafe { File::from_raw_fd(raw_fd) };
    let meta = f.metadata().ok()?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || (meta.mode() & 0o022) != 0
    {
        return None;
    }
    let mut raw = [0u8; 256];
    let n = f.read_at(&mut raw, 0).ok()?;
    let text = std::str::from_utf8(&raw[..n]).ok()?.trim();
    let mut parts = text.split_ascii_whitespace();
    if parts.next()? != tag {
        return None;
    }
    if parts.next()?.parse::<u64>().ok()? != key.size {
        return None;
    }
    if parts.next()?.parse::<i64>().ok()? != key.mtime {
        return None;
    }
    if parts.next()?.parse::<i64>().ok()? != key.mtime_ns {
        return None;
    }
    let digest = parse_sha256_hex(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some(digest)
}

pub fn sha256_cache_write_tag(dir: &Path, tag: &str, key: Sha256CacheKey, digest: &[u8; 32]) {
    if !dir.is_absolute()
        || dir
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return;
    }
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return;
        }
    } else if DirBuilder::new().recursive(true).mode(0o700).create(dir).is_err() {
        return;
    }
    let Some(dir_file) = open_verified_cache_dir(dir) else {
        return;
    };
    let final_name = format!("{tag}-{:016x}-{:016x}.sha256", key.dev, key.ino);
    let seq = SPILL_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".tmp-{tag}-{:016x}-{:016x}-{}-{seq}",
        key.dev,
        key.ino,
        std::process::id()
    );
    let (Ok(c_final), Ok(c_tmp)) = (
        CString::new(final_name.as_bytes()),
        CString::new(tmp_name.as_bytes()),
    ) else {
        return;
    };
    let raw_fd = unsafe {
        libc::openat(
            dir_file.as_raw_fd(),
            c_tmp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if raw_fd < 0 {
        return;
    }
    let f = unsafe { File::from_raw_fd(raw_fd) };
    let line = format!(
        "{tag} {} {} {} {}\n",
        key.size,
        key.mtime,
        key.mtime_ns,
        sha256_hex(digest)
    );
    let wrote = write_all_at_retry(&f, line.as_bytes(), 0).is_ok();
    drop(f);
    if wrote {
        let rc = unsafe {
            libc::renameat(
                dir_file.as_raw_fd(),
                c_tmp.as_ptr(),
                dir_file.as_raw_fd(),
                c_final.as_ptr(),
            )
        };
        if rc != 0 {
            unsafe {
                libc::unlinkat(dir_file.as_raw_fd(), c_tmp.as_ptr(), 0);
            }
        }
    } else {
        unsafe {
            libc::unlinkat(dir_file.as_raw_fd(), c_tmp.as_ptr(), 0);
        }
    }
}

#[allow(clippy::unnecessary_cast)]
fn dir_fd_is_private_owned(dir_fd: RawFd) -> bool {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(dir_fd, &mut st) } != 0 {
        return false;
    }
    let mode = st.st_mode as u32;
    let euid = unsafe { libc::geteuid() };
    (mode & (libc::S_IFMT as u32)) == (libc::S_IFDIR as u32)
        && st.st_uid == euid
        && (mode & 0o022) == 0
}

pub fn sha256_sidecar_read_in_dir_fd(
    dir_fd: RawFd,
    fname: &str,
    tag: &str,
    key: Sha256CacheKey,
) -> Option<[u8; 32]> {
    if !dir_fd_is_private_owned(dir_fd) {
        return None;
    }
    let c_name = CString::new(fname.as_bytes()).ok()?;
    let raw_fd = unsafe {
        libc::openat(
            dir_fd,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if raw_fd < 0 {
        return None;
    }
    let f = unsafe { File::from_raw_fd(raw_fd) };
    let meta = f.metadata().ok()?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || (meta.mode() & 0o022) != 0
    {
        return None;
    }
    let mut raw = [0u8; 256];
    let n = f.read_at(&mut raw, 0).ok()?;
    let text = std::str::from_utf8(&raw[..n]).ok()?.trim();
    let mut parts = text.split_ascii_whitespace();
    if parts.next()? != tag {
        return None;
    }
    if parts.next()?.parse::<u64>().ok()? != key.dev {
        return None;
    }
    if parts.next()?.parse::<u64>().ok()? != key.ino {
        return None;
    }
    if parts.next()?.parse::<u64>().ok()? != key.size {
        return None;
    }
    if parts.next()?.parse::<i64>().ok()? != key.mtime {
        return None;
    }
    if parts.next()?.parse::<i64>().ok()? != key.mtime_ns {
        return None;
    }
    let digest = parse_sha256_hex(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some(digest)
}

pub fn sha256_sidecar_write_in_dir_fd(
    dir_fd: RawFd,
    fname: &str,
    tag: &str,
    key: Sha256CacheKey,
    digest: &[u8; 32],
) {
    if !dir_fd_is_private_owned(dir_fd) {
        return;
    }
    let seq = SPILL_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{fname}.tmp.{}.{seq}", std::process::id());
    let (Ok(c_final), Ok(c_tmp)) = (
        CString::new(fname.as_bytes()),
        CString::new(tmp_name.as_bytes()),
    ) else {
        return;
    };
    let raw_fd = unsafe {
        libc::openat(
            dir_fd,
            c_tmp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if raw_fd < 0 {
        return;
    }
    let f = unsafe { File::from_raw_fd(raw_fd) };
    let line = format!(
        "{tag} {} {} {} {} {} {}\n",
        key.dev,
        key.ino,
        key.size,
        key.mtime,
        key.mtime_ns,
        sha256_hex(digest)
    );
    let wrote = write_all_at_retry(&f, line.as_bytes(), 0).is_ok();
    drop(f);
    if wrote {
        let rc = unsafe { libc::renameat(dir_fd, c_tmp.as_ptr(), dir_fd, c_final.as_ptr()) };
        if rc != 0 {
            unsafe {
                libc::unlinkat(dir_fd, c_tmp.as_ptr(), 0);
            }
        }
    } else {
        unsafe {
            libc::unlinkat(dir_fd, c_tmp.as_ptr(), 0);
        }
    }
}

pub fn sha256_cache_key(file: &File) -> Result<Sha256CacheKey, String> {
    let meta = file
        .metadata()
        .map_err(|e| format!("stat file for hash cache: {e}"))?;
    Ok(Sha256CacheKey {
        dev: meta.dev(),
        ino: meta.ino(),
        size: meta.len(),
        mtime: meta.mtime(),
        mtime_ns: meta.mtime_nsec(),
    })
}

#[cfg(target_os = "macos")]
const MAC_F_NOCACHE: libc::c_int = 48;

#[inline]
pub fn advise_nocache_strict(file: &File) {
    #[cfg(target_os = "macos")]
    unsafe {
        let _ = libc::fcntl(file.as_raw_fd(), MAC_F_NOCACHE, 1);
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = file;
    }
}

#[inline]
pub fn advise_dontneed_strict(file: &File) {
    #[cfg(target_os = "linux")]
    unsafe {
        let _ = libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
    }
}

struct StrictDontNeedGuard<'a>(&'a File);

impl Drop for StrictDontNeedGuard<'_> {
    fn drop(&mut self) {
        advise_dontneed_strict(self.0);
    }
}

pub fn sha256_file_cached(file: &File, use_cache: bool) -> Result<[u8; 32], String> {
    if !use_cache {
        advise_nocache_strict(file);
        let _guard = StrictDontNeedGuard(file);
        return sha256_file(file);
    }
    let key = sha256_cache_key(file)?;
    let cache_dir = sha256_cache_dir();
    if let Some(ref dir) = cache_dir {
        if let Some(hit) = sha256_cache_read_tag(dir, "v1", key) {
            return Ok(hit);
        }
    }
    let digest = sha256_file(file)?;
    if let Some(ref dir) = cache_dir {
        if sha256_cache_key(file).ok() == Some(key) {
            sha256_cache_write_tag(dir, "v1", key, &digest);
        }
    }
    Ok(digest)
}

/// Precomputed digest for a full 64 KiB all-zero leaf under `KIDOBLK-SPARSE01`.
pub fn zero_sparse_leaf_digest() -> [u8; 32] {
    static DIGEST: OnceLock<[u8; 32]> = OnceLock::new();
    *DIGEST.get_or_init(|| {
        let zeros = [0u8; COW_BLOCK_SIZE_USIZE];
        let mut h = Sha256::new();
        h.update(SPARSE_ROOT_LEAF_DOMAIN);
        h.update(&(SPARSE_ROOT_LEAF_BYTES as u32).to_le_bytes());
        for _ in 0..(SPARSE_ROOT_LEAF_BYTES / zeros.len()) {
            h.update(&zeros);
        }
        h.finalize()
    })
}

/// Precomputed digest for a full 4 MiB (64 x 64 KiB) all-zero group under `KIDOBLK-SPARSE01`.
pub fn zero_sparse_group_digest() -> [u8; 32] {
    static DIGEST: OnceLock<[u8; 32]> = OnceLock::new();
    *DIGEST.get_or_init(|| {
        let zleaf = zero_sparse_leaf_digest();
        let mut h = Sha256::new();
        h.update(SPARSE_ROOT_GROUP_DOMAIN);
        h.update(&(SPARSE_ROOT_GROUP_LEAVES as u32).to_le_bytes());
        for _ in 0..SPARSE_ROOT_GROUP_LEAVES {
            h.update(&zleaf);
        }
        h.finalize()
    })
}

#[inline]
fn hash_sparse_leaf(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(SPARSE_ROOT_LEAF_DOMAIN);
    h.update(&(data.len() as u32).to_le_bytes());
    h.update(data);
    h.finalize()
}

fn hash_sparse_zero_partial_leaf(len: usize) -> [u8; 32] {
    debug_assert!(len > 0 && len < SPARSE_ROOT_LEAF_BYTES);
    let zeros = [0u8; COW_BLOCK_SIZE_USIZE];
    let mut h = Sha256::new();
    h.update(SPARSE_ROOT_LEAF_DOMAIN);
    h.update(&(len as u32).to_le_bytes());
    let mut remain = len;
    while remain > 0 {
        let step = remain.min(zeros.len());
        h.update(&zeros[..step]);
        remain -= step;
    }
    h.finalize()
}

fn init_sparse_root_hasher(file_len: u64) -> Sha256 {
    let mut h = Sha256::new();
    h.update(SPARSE_ROOT_DOMAIN);
    h.update(&file_len.to_le_bytes());
    h.update(&(SPARSE_ROOT_LEAF_BYTES as u32).to_le_bytes());
    h.update(&(SPARSE_ROOT_GROUP_LEAVES as u32).to_le_bytes());
    h
}

/// Canonical in-memory reference computation of the 2-level `KIDOBLK-SPARSE01` root digest.
/// Produces the exact same digest as `sha256_file_sparse_root` regardless of physical file holes.
pub fn sha256_bytes_sparse_root(data: &[u8]) -> [u8; 32] {
    let file_len = data.len() as u64;
    let mut root = init_sparse_root_hasher(file_len);
    for group_bytes in data.chunks(SPARSE_ROOT_GROUP_BYTES as usize) {
        let leaf_count = group_bytes.len().div_ceil(SPARSE_ROOT_LEAF_BYTES);
        let mut gh = Sha256::new();
        gh.update(SPARSE_ROOT_GROUP_DOMAIN);
        gh.update(&(leaf_count as u32).to_le_bytes());
        for leaf in group_bytes.chunks(SPARSE_ROOT_LEAF_BYTES) {
            let lh = hash_sparse_leaf(leaf);
            gh.update(&lh);
        }
        root.update(&gh.finalize());
    }
    root.finalize()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn lseek_retry(fd: RawFd, offset: libc::off_t, whence: libc::c_int) -> Result<libc::off_t, i32> {
    loop {
        let rc = unsafe { libc::lseek(fd, offset, whence) };
        if rc >= 0 {
            return Ok(rc);
        }
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
        if errno == libc::EINTR {
            continue;
        }
        return Err(errno);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[inline]
fn is_seek_unsupported_errno(errno: i32) -> bool {
    errno == libc::EINVAL
        || errno == libc::EOPNOTSUPP
        || errno == libc::ENOTSUP
        || errno == libc::ENOSYS
        || errno == libc::ENOTTY
}

struct SparseExtentCursor {
    fd: RawFd,
    file_len: u64,
    seek_supported: bool,
    saved_offset: Option<libc::off_t>,
    cur_ext: Option<(u64, u64)>,
}

impl SparseExtentCursor {
    fn new(fd: RawFd, file_len: u64, allow_seek: bool) -> Result<Self, String> {
        let seek_supported = allow_seek && cfg!(any(target_os = "linux", target_os = "macos"));
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let saved_offset = if seek_supported {
            lseek_retry(fd, 0, libc::SEEK_CUR).ok()
        } else {
            None
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let saved_offset = None;

        let mut c = Self {
            fd,
            file_len,
            seek_supported,
            saved_offset,
            cur_ext: None,
        };
        if file_len > 0 {
            c.cur_ext = c.query_next(0)?;
        }
        Ok(c)
    }

    fn query_next(&mut self, from: u64) -> Result<Option<(u64, u64)>, String> {
        if from >= self.file_len {
            return Ok(None);
        }
        if !self.seek_supported {
            return Ok(Some((from, self.file_len)));
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let from_off = libc::off_t::try_from(from)
                .map_err(|_| format!("base disk offset {from} overflows off_t"))?;
            let data_raw = match lseek_retry(self.fd, from_off, libc::SEEK_DATA) {
                Ok(v) => v,
                Err(errno) if errno == libc::ENXIO => return Ok(None),
                Err(errno) if is_seek_unsupported_errno(errno) => {
                    self.seek_supported = false;
                    return Ok(Some((from, self.file_len)));
                }
                Err(errno) => {
                    return Err(format!("lseek(SEEK_DATA) base disk at {from}: errno={errno}"));
                }
            };
            let data_start = (data_raw as u64).max(from);
            if data_start >= self.file_len {
                return Ok(None);
            }
            let data_off = libc::off_t::try_from(data_start)
                .map_err(|_| format!("base disk offset {data_start} overflows off_t"))?;
            let hole_raw = match lseek_retry(self.fd, data_off, libc::SEEK_HOLE) {
                Ok(v) => v,
                Err(errno) if errno == libc::ENXIO => {
                    return Ok(Some((data_start, self.file_len)));
                }
                Err(errno) if is_seek_unsupported_errno(errno) => {
                    self.seek_supported = false;
                    return Ok(Some((data_start, self.file_len)));
                }
                Err(errno) => {
                    return Err(format!(
                        "lseek(SEEK_HOLE) base disk at {data_start}: errno={errno}"
                    ));
                }
            };
            let data_end = (hole_raw as u64).min(self.file_len);
            if data_end <= data_start {
                self.seek_supported = false;
                return Ok(Some((data_start, self.file_len)));
            }
            Ok(Some((data_start, data_end)))
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            Ok(Some((from, self.file_len)))
        }
    }

    /// Advances the cursor to the first data extent `[s, e)` with `e > pos`, or `None`
    /// if `[pos .. file_len)` consists exclusively of sparse zero holes.
    fn advance_to(&mut self, pos: u64) -> Result<Option<(u64, u64)>, String> {
        while let Some((s, e)) = self.cur_ext {
            if e > pos {
                return Ok(Some((s, e)));
            }
            self.cur_ext = self.query_next(e.max(pos))?;
        }
        Ok(None)
    }
}

impl Drop for SparseExtentCursor {
    fn drop(&mut self) {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(off) = self.saved_offset {
            let _ = lseek_retry(self.fd, off, libc::SEEK_SET);
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = self.saved_offset;
    }
}

/// Reads `want` bytes starting at 4 KiB-aligned `offset` into 4 KiB-aligned `buf` using
/// 4 KiB-aligned `O_DIRECT`-compatible `pread` requests. Fails closed on EOF before `want`.
fn read_aligned_exact(file: &File, offset: u64, buf: &mut [u8], want: usize) -> Result<(), String> {
    debug_assert_eq!(offset % COW_BLOCK_SIZE, 0);
    debug_assert_eq!(buf.len() % COW_BLOCK_SIZE_USIZE, 0);
    debug_assert!(want <= buf.len());

    let mut done = 0usize;
    let mut bounce: Option<Box<AlignedBlock>> = None;
    while done < want {
        let remain = want - done;
        if done.is_multiple_of(COW_BLOCK_SIZE_USIZE) {
            let req_len = remain.div_ceil(COW_BLOCK_SIZE_USIZE) * COW_BLOCK_SIZE_USIZE;
            let req_len = req_len.min(buf.len() - done);
            match file.read_at(&mut buf[done..done + req_len], offset + done as u64) {
                Ok(0) => {
                    return Err(format!(
                        "unexpected EOF hashing base disk at offset {}",
                        offset + done as u64
                    ));
                }
                Ok(n) => {
                    done += n.min(remain);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(format!(
                        "hash base disk at offset {}: {e}",
                        offset + done as u64
                    ));
                }
            }
        } else {
            // Preserve 4 KiB alignment for O_DIRECT even after a hypothetical unaligned short read.
            let abs_off = offset + done as u64;
            let aligned_off = abs_off & !(COW_BLOCK_SIZE - 1);
            let in_blk = (abs_off - aligned_off) as usize;
            let blk = bounce.get_or_insert_with(AlignedBlock::new_zeroed);
            match file.read_at(&mut blk.0, aligned_off) {
                Ok(0) => {
                    return Err(format!("unexpected EOF hashing base disk at offset {abs_off}"));
                }
                Ok(n) => {
                    if n <= in_blk {
                        return Err(format!("unexpected EOF hashing base disk at offset {abs_off}"));
                    }
                    let take = (n - in_blk).min(remain);
                    buf[done..done + take].copy_from_slice(&blk.0[in_blk..in_blk + take]);
                    done += take;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("hash base disk at offset {abs_off}: {e}")),
            }
        }
    }
    Ok(())
}

fn hash_partial_zero_group(group_byte_start: u64, expected_len: u64, zleaf: &[u8; 32]) -> [u8; 32] {
    let leaf_bytes_u64 = SPARSE_ROOT_LEAF_BYTES as u64;
    let group_len = expected_len.saturating_sub(group_byte_start).min(SPARSE_ROOT_GROUP_BYTES);
    let group_leaf_count = group_len.div_ceil(leaf_bytes_u64) as usize;
    let mut gh = Sha256::new();
    gh.update(SPARSE_ROOT_GROUP_DOMAIN);
    gh.update(&(group_leaf_count as u32).to_le_bytes());
    for li in 0..group_leaf_count {
        let lstart = group_byte_start + (li as u64) * leaf_bytes_u64;
        let llen = (expected_len - lstart).min(leaf_bytes_u64) as usize;
        if llen == SPARSE_ROOT_LEAF_BYTES {
            gh.update(zleaf);
        } else {
            gh.update(&hash_sparse_zero_partial_leaf(llen));
        }
    }
    gh.finalize()
}

fn hash_sparse_group_from_extents(
    file: &File,
    expected_len: u64,
    extents: &[(u64, u64)],
    first_ext_idx: usize,
    g: u64,
    zleaf: &[u8; 32],
    pages: &mut [AlignedBlock],
) -> Result<[u8; 32], String> {
    let leaf_bytes_u64 = SPARSE_ROOT_LEAF_BYTES as u64;
    let total_leaves = expected_len.div_ceil(leaf_bytes_u64);
    let group_byte_start = g * SPARSE_ROOT_GROUP_BYTES;
    let group_byte_end = (group_byte_start + SPARSE_ROOT_GROUP_BYTES).min(expected_len);
    let group_leaf_start = g * (SPARSE_ROOT_GROUP_LEAVES as u64);
    let group_leaf_count =
        (total_leaves - group_leaf_start).min(SPARSE_ROOT_GROUP_LEAVES as u64) as usize;
    let io_buf_len = pages.len() * COW_BLOCK_SIZE_USIZE;

    let mut gh = Sha256::new();
    gh.update(SPARSE_ROOT_GROUP_DOMAIN);
    gh.update(&(group_leaf_count as u32).to_le_bytes());

    let mut ei = first_ext_idx;
    let mut li = 0usize;
    while li < group_leaf_count {
        let leaf_byte_start = group_byte_start + (li as u64) * leaf_bytes_u64;
        let leaf_byte_end = (leaf_byte_start + leaf_bytes_u64).min(expected_len);
        while ei < extents.len() && extents[ei].1 <= leaf_byte_start {
            ei += 1;
        }
        if ei >= extents.len() || extents[ei].0 >= leaf_byte_end {
            let llen = (leaf_byte_end - leaf_byte_start) as usize;
            if llen == SPARSE_ROOT_LEAF_BYTES {
                gh.update(zleaf);
            } else {
                gh.update(&hash_sparse_zero_partial_leaf(llen));
            }
            li += 1;
            continue;
        }

        let covered_end = extents[ei].1.min(group_byte_end);
        let max_batch = SPARSE_ROOT_BATCH_LEAVES.min(group_leaf_count - li);
        let batch_leaves = ((covered_end - leaf_byte_start).div_ceil(leaf_bytes_u64) as usize)
            .clamp(1, max_batch);
        let batch_end = (leaf_byte_start + (batch_leaves as u64) * leaf_bytes_u64).min(expected_len);
        let batch_bytes = (batch_end - leaf_byte_start) as usize;
        let io_buf: &mut [u8] = unsafe {
            std::slice::from_raw_parts_mut(pages.as_mut_ptr().cast::<u8>(), io_buf_len)
        };
        read_aligned_exact(file, leaf_byte_start, io_buf, batch_bytes)?;
        for k in 0..batch_leaves {
            let off = k * SPARSE_ROOT_LEAF_BYTES;
            let end = (off + SPARSE_ROOT_LEAF_BYTES).min(batch_bytes);
            let lh = hash_sparse_leaf(&io_buf[off..end]);
            gh.update(&lh);
        }
        li += batch_leaves;
    }
    Ok(gh.finalize())
}

fn sha256_file_sparse_root_parallel(
    file: &File,
    expected_len: u64,
    extents: &[(u64, u64)],
    worker_count: usize,
) -> Result<[u8; 32], String> {
    let zleaf = zero_sparse_leaf_digest();
    let zgroup = zero_sparse_group_digest();
    let leaf_bytes_u64 = SPARSE_ROOT_LEAF_BYTES as u64;
    let total_leaves = expected_len.div_ceil(leaf_bytes_u64);
    let total_groups = total_leaves.div_ceil(SPARSE_ROOT_GROUP_LEAVES as u64);

    let mut non_hole_groups: Vec<(u64, usize)> = Vec::new();
    let mut next_g = 0u64;
    for (idx, &(s, e)) in extents.iter().enumerate() {
        if e <= s {
            continue;
        }
        let g_start = (s / SPARSE_ROOT_GROUP_BYTES).max(next_g);
        let g_end = ((e - 1) / SPARSE_ROOT_GROUP_BYTES).min(total_groups - 1);
        if g_start <= g_end {
            for g in g_start..=g_end {
                non_hole_groups.push((g, idx));
            }
            next_g = g_end.saturating_add(1);
        }
    }

    let mut group_digests = vec![[0u8; 32]; non_hole_groups.len()];
    let batch_pages = (SPARSE_ROOT_BATCH_LEAVES * SPARSE_ROOT_LEAF_BYTES) / COW_BLOCK_SIZE_USIZE;

    if worker_count <= 1 || non_hole_groups.len() < SPARSE_ROOT_PARALLEL_MIN_GROUPS {
        let mut pages = vec![AlignedBlock([0u8; COW_BLOCK_SIZE_USIZE]); batch_pages];
        for (slot, &(g, first_ext)) in non_hole_groups.iter().enumerate() {
            group_digests[slot] = hash_sparse_group_from_extents(
                file,
                expected_len,
                extents,
                first_ext,
                g,
                &zleaf,
                &mut pages,
            )?;
        }
    } else {
        let next_idx = AtomicUsize::new(0);
        let aborted = AtomicBool::new(false);
        let threads = worker_count.min(non_hole_groups.len());
        let nh_slice = &non_hole_groups[..];

        type GroupDigestBatch = Vec<(usize, [u8; 32])>;
        let thread_results: Vec<Result<GroupDigestBatch, String>> =
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(threads);
                for _ in 0..threads {
                    handles.push(scope.spawn(|| {
                        let mut pages =
                            vec![AlignedBlock([0u8; COW_BLOCK_SIZE_USIZE]); batch_pages];
                        let mut local = Vec::new();
                        loop {
                            if aborted.load(Ordering::Relaxed) {
                                break;
                            }
                            let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                            if idx >= nh_slice.len() {
                                break;
                            }
                            let (g, first_ext) = nh_slice[idx];
                            match hash_sparse_group_from_extents(
                                file,
                                expected_len,
                                extents,
                                first_ext,
                                g,
                                &zleaf,
                                &mut pages,
                            ) {
                                Ok(digest) => local.push((idx, digest)),
                                Err(e) => {
                                    aborted.store(true, Ordering::Relaxed);
                                    return Err(e);
                                }
                            }
                        }
                        Ok(local)
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| {
                        h.join()
                            .unwrap_or_else(|_| Err("sparse hash worker panicked".to_string()))
                    })
                    .collect()
            });

        for res in thread_results {
            for (idx, digest) in res? {
                group_digests[idx] = digest;
            }
        }
    }

    let mut root = init_sparse_root_hasher(expected_len);
    let full_group_count = expected_len / SPARSE_ROOT_GROUP_BYTES;
    let mut g = 0u64;
    for (slot, &(nh_g, _)) in non_hole_groups.iter().enumerate() {
        while g < nh_g {
            if g < full_group_count {
                root.update(&zgroup);
            } else {
                let partial = hash_partial_zero_group(g * SPARSE_ROOT_GROUP_BYTES, expected_len, &zleaf);
                root.update(&partial);
            }
            g += 1;
        }
        root.update(&group_digests[slot]);
        g += 1;
    }
    while g < total_groups {
        if g < full_group_count {
            root.update(&zgroup);
        } else {
            let partial = hash_partial_zero_group(g * SPARSE_ROOT_GROUP_BYTES, expected_len, &zleaf);
            root.update(&partial);
        }
        g += 1;
    }
    Ok(root.finalize())
}

fn sha256_file_sparse_root_inner(
    file: &File,
    expected_len: u64,
    allow_seek: bool,
) -> Result<[u8; 32], String> {
    if expected_len > i64::MAX as u64 {
        return Err(format!("base disk length {expected_len} exceeds off_t limit"));
    }
    let before_key = sha256_cache_key(file)?;
    if before_key.size != expected_len {
        return Err(format!(
            "base disk length changed during integrity check (expected {expected_len}, got {})",
            before_key.size
        ));
    }
    if expected_len == 0 {
        let root = init_sparse_root_hasher(0);
        if sha256_cache_key(file)? != before_key {
            return Err("base disk was modified concurrently during integrity verification".to_string());
        }
        return Ok(root.finalize());
    }

    let worker_count = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .clamp(1, SPARSE_ROOT_MAX_WORKERS);

    if worker_count > 1 && expected_len >= SPARSE_ROOT_PARALLEL_MIN_BYTES {
        let mut extents: Vec<(u64, u64)> = Vec::new();
        let mut total_data_bytes = 0u64;
        let mut overflowed = false;
        {
            let mut cursor = SparseExtentCursor::new(file.as_raw_fd(), expected_len, allow_seek)?;
            let mut pos = 0u64;
            while let Some((s, e)) = cursor.advance_to(pos)? {
                if extents.len() >= SPARSE_ROOT_MAX_PARALLEL_EXTENTS {
                    overflowed = true;
                    break;
                }
                extents.push((s, e));
                total_data_bytes = total_data_bytes.saturating_add(e.saturating_sub(s));
                pos = e;
            }
        }
        if !overflowed && total_data_bytes >= SPARSE_ROOT_PARALLEL_MIN_BYTES {
            let digest = sha256_file_sparse_root_parallel(file, expected_len, &extents, worker_count)?;
            if sha256_cache_key(file)? != before_key {
                return Err(
                    "base disk was modified concurrently during integrity verification".to_string(),
                );
            }
            return Ok(digest);
        }
    }

    let mut root = init_sparse_root_hasher(expected_len);
    let zleaf = zero_sparse_leaf_digest();
    let zgroup = zero_sparse_group_digest();
    let leaf_bytes_u64 = SPARSE_ROOT_LEAF_BYTES as u64;
    let total_leaves = expected_len.div_ceil(leaf_bytes_u64);
    let total_groups = total_leaves.div_ceil(SPARSE_ROOT_GROUP_LEAVES as u64);

    let batch_pages = (SPARSE_ROOT_BATCH_LEAVES * SPARSE_ROOT_LEAF_BYTES) / COW_BLOCK_SIZE_USIZE;
    let mut pages = vec![AlignedBlock([0u8; COW_BLOCK_SIZE_USIZE]); batch_pages];
    let io_buf_len = batch_pages * COW_BLOCK_SIZE_USIZE;
    let mut cursor = SparseExtentCursor::new(file.as_raw_fd(), expected_len, allow_seek)?;

    let mut g = 0u64;
    while g < total_groups {
        let group_byte_start = g * SPARSE_ROOT_GROUP_BYTES;
        let group_byte_end = (group_byte_start + SPARSE_ROOT_GROUP_BYTES).min(expected_len);
        let group_leaf_start = g * (SPARSE_ROOT_GROUP_LEAVES as u64);
        let group_leaf_count = (total_leaves - group_leaf_start).min(SPARSE_ROOT_GROUP_LEAVES as u64) as usize;

        let ext = cursor.advance_to(group_byte_start)?;
        let group_is_hole = match ext {
            None => true,
            Some((s, _)) => s >= group_byte_end,
        };
        if group_is_hole {
            let hole_until = match ext {
                Some((s, _)) => s,
                None => expected_len,
            };
            let full_groups_end = (hole_until / SPARSE_ROOT_GROUP_BYTES).min(total_groups);
            if g < full_groups_end {
                while g < full_groups_end {
                    root.update(&zgroup);
                    g += 1;
                }
                continue;
            }
            // Final partial group consists exclusively of holes.
            let mut gh = Sha256::new();
            gh.update(SPARSE_ROOT_GROUP_DOMAIN);
            gh.update(&(group_leaf_count as u32).to_le_bytes());
            for li in 0..group_leaf_count {
                let lstart = group_byte_start + (li as u64) * leaf_bytes_u64;
                let llen = (expected_len - lstart).min(leaf_bytes_u64) as usize;
                if llen == SPARSE_ROOT_LEAF_BYTES {
                    gh.update(&zleaf);
                } else {
                    gh.update(&hash_sparse_zero_partial_leaf(llen));
                }
            }
            root.update(&gh.finalize());
            g += 1;
            continue;
        }

        let mut gh = Sha256::new();
        gh.update(SPARSE_ROOT_GROUP_DOMAIN);
        gh.update(&(group_leaf_count as u32).to_le_bytes());

        let mut li = 0usize;
        while li < group_leaf_count {
            let leaf_byte_start = group_byte_start + (li as u64) * leaf_bytes_u64;
            let leaf_byte_end = (leaf_byte_start + leaf_bytes_u64).min(expected_len);
            let leaf_ext = cursor.advance_to(leaf_byte_start)?;
            match leaf_ext {
                None => {
                    let llen = (leaf_byte_end - leaf_byte_start) as usize;
                    if llen == SPARSE_ROOT_LEAF_BYTES {
                        gh.update(&zleaf);
                    } else {
                        gh.update(&hash_sparse_zero_partial_leaf(llen));
                    }
                    li += 1;
                }
                Some((s, _)) if s >= leaf_byte_end => {
                    let llen = (leaf_byte_end - leaf_byte_start) as usize;
                    if llen == SPARSE_ROOT_LEAF_BYTES {
                        gh.update(&zleaf);
                    } else {
                        gh.update(&hash_sparse_zero_partial_leaf(llen));
                    }
                    li += 1;
                }
                Some((_, e)) => {
                    let covered_end = e.min(group_byte_end);
                    let max_batch = SPARSE_ROOT_BATCH_LEAVES.min(group_leaf_count - li);
                    let batch_leaves = ((covered_end - leaf_byte_start).div_ceil(leaf_bytes_u64) as usize)
                        .clamp(1, max_batch);
                    let batch_end = (leaf_byte_start + (batch_leaves as u64) * leaf_bytes_u64)
                        .min(expected_len);
                    let batch_bytes = (batch_end - leaf_byte_start) as usize;
                    let io_buf: &mut [u8] = unsafe {
                        std::slice::from_raw_parts_mut(pages.as_mut_ptr().cast::<u8>(), io_buf_len)
                    };
                    read_aligned_exact(file, leaf_byte_start, io_buf, batch_bytes)?;
                    for k in 0..batch_leaves {
                        let off = k * SPARSE_ROOT_LEAF_BYTES;
                        let end = (off + SPARSE_ROOT_LEAF_BYTES).min(batch_bytes);
                        let lh = hash_sparse_leaf(&io_buf[off..end]);
                        gh.update(&lh);
                    }
                    li += batch_leaves;
                }
            }
        }
        root.update(&gh.finalize());
        g += 1;
    }

    let digest = root.finalize();
    if sha256_cache_key(file)? != before_key {
        return Err("base disk was modified concurrently during integrity verification".to_string());
    }
    Ok(digest)
}

/// Computes the canonical 2-level `KIDOBLK-SPARSE01` root digest over `file` (`expected_len` bytes),
/// using `SEEK_DATA`/`SEEK_HOLE` to skip full zero chunks with precomputed SHA-256 constants while
/// reading allocated extents via 4 KiB-aligned `O_DIRECT`-compatible `pread` batches.
pub fn sha256_file_sparse_root(file: &File, expected_len: u64) -> Result<[u8; 32], String> {
    sha256_file_sparse_root_inner(file, expected_len, true)
}

pub fn sha256_file_sparse_root_cached(
    file: &File,
    expected_len: u64,
    use_cache: bool,
) -> Result<[u8; 32], String> {
    if !use_cache {
        advise_nocache_strict(file);
        let _guard = StrictDontNeedGuard(file);
        return sha256_file_sparse_root(file, expected_len);
    }
    let key = sha256_cache_key(file)?;
    if key.size != expected_len {
        return Err(format!(
            "base disk length changed during integrity check (expected {expected_len}, got {})",
            key.size
        ));
    }
    let cache_dir = sha256_cache_dir();
    if let Some(ref dir) = cache_dir {
        if let Some(hit) = sha256_cache_read_tag(dir, "v3", key) {
            return Ok(hit);
        }
    }
    let digest = sha256_file_sparse_root(file, expected_len)?;
    if let Some(ref dir) = cache_dir {
        if sha256_cache_key(file).ok() == Some(key) {
            sha256_cache_write_tag(dir, "v3", key, &digest);
        }
    }
    Ok(digest)
}

// ============================================================================
// Low-level File I/O Helpers
// ============================================================================

pub fn clear_nonblock(fd: RawFd) {
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        if fl >= 0 && (fl & libc::O_NONBLOCK) != 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, fl & !libc::O_NONBLOCK);
        }
    }
}

pub fn open_dir_nofollow(path: &Path, label: &str) -> Result<OwnedFd, String> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("invalid NUL in {label} path '{}'", path.display()))?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = io::Error::last_os_error();
        return Err(format!("open dir {label} '{}': {err}", path.display()));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub fn open_subdir_nofollow(parent_fd: RawFd, name: &str, label: &str) -> Result<OwnedFd, String> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(format!("invalid {label} directory component '{name}'"));
    }
    let c_name = CString::new(name.as_bytes())
        .map_err(|_| format!("invalid NUL in {label} component '{name}'"))?;
    let fd = unsafe {
        libc::openat(
            parent_fd,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = io::Error::last_os_error();
        return Err(format!("open {label} subdir '{name}': {err}"));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Walks every component of a validated relative path `rel` from `base_dir`
/// using `openat(..., O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` so no intermediate
/// symlink component can escape containment.
pub fn open_rel_dir_nofollow(
    base_dir: &Path,
    rel: &str,
    label: &str,
) -> Result<(OwnedFd, PathBuf), String> {
    let mut cur_fd = open_dir_nofollow(base_dir, label)?;
    let mut cur_path = base_dir.to_path_buf();
    if rel.is_empty() {
        return Ok((cur_fd, cur_path));
    }
    for comp in rel.split('/') {
        let next_fd = open_subdir_nofollow(cur_fd.as_raw_fd(), comp, label)?;
        cur_fd = next_fd;
        cur_path.push(comp);
    }
    Ok((cur_fd, cur_path))
}

/// Opens a regular file inside an anchored directory FD via `openat` with
/// `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`, rejecting FIFOs and non-regular files.
pub fn open_file_in_dir_nofollow(
    dir_fd: RawFd,
    name: &str,
    writable: bool,
    create_new: bool,
    direct: bool,
    mode: u32,
) -> Result<File, CowError> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(CowError::InvalidFormat);
    }
    let c_name = CString::new(name.as_bytes()).map_err(|_| CowError::InvalidFormat)?;
    let mut flags = libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    flags |= if writable {
        libc::O_RDWR
    } else {
        libc::O_RDONLY
    };
    if create_new {
        flags |= libc::O_CREAT | libc::O_EXCL;
    }
    #[cfg(target_os = "linux")]
    let (open_flags, try_direct) = if direct {
        (flags | libc::O_DIRECT, true)
    } else {
        (flags, false)
    };
    #[cfg(not(target_os = "linux"))]
    let (open_flags, try_direct) = {
        let _ = direct;
        (flags, false)
    };

    let mut fd = unsafe { libc::openat(dir_fd, c_name.as_ptr(), open_flags, mode as libc::c_uint) };
    if fd < 0 && try_direct {
        let err = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
        if matches!(err, libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS) {
            if create_new {
                // On filesystems without O_DIRECT (e.g. older tmpfs), openat(O_CREAT|O_EXCL|O_DIRECT)
                // can create the dentry before failing EINVAL; unlink so the retry does not hit EEXIST.
                unsafe {
                    libc::unlinkat(dir_fd, c_name.as_ptr(), 0);
                }
            }
            fd = unsafe { libc::openat(dir_fd, c_name.as_ptr(), flags, mode as libc::c_uint) };
        }
    }
    if fd < 0 {
        let err = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
        if err == libc::ENOSPC {
            return Err(CowError::NoSpace);
        }
        return Err(CowError::Io(err));
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file
        .metadata()
        .map_err(|e| CowError::Io(e.raw_os_error().unwrap_or(libc::EIO)))?;
    if !meta.is_file() {
        return Err(CowError::InvalidFormat);
    }
    clear_nonblock(file.as_raw_fd());
    if direct {
        advise_nocache_strict(&file);
    }
    Ok(file)
}

pub fn open_regular_nofollow(
    path: &Path,
    writable: bool,
    direct: bool,
    label: &str,
) -> Result<(File, u64), String> {
    #[cfg(target_os = "linux")]
    let flags = {
        let mut f = libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
        if direct {
            f |= libc::O_DIRECT;
        }
        f
    };
    #[cfg(not(target_os = "linux"))]
    let flags = {
        let _ = direct;
        libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK
    };

    let file = match OpenOptions::new()
        .read(true)
        .write(writable)
        .custom_flags(flags)
        .open(path)
    {
        Ok(f) => f,
        #[cfg(target_os = "linux")]
        Err(e)
            if direct
                && matches!(
                    e.raw_os_error(),
                    Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS)
                ) =>
        {
            OpenOptions::new()
                .read(true)
                .write(writable)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(path)
                .map_err(|e2| format!("open {label} '{}': {e2}", path.display()))?
        }
        Err(e) => return Err(format!("open {label} '{}': {e}", path.display())),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("stat {label} '{}': {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{label} '{}' is not a regular file", path.display()));
    }
    clear_nonblock(file.as_raw_fd());
    let len = meta.len();
    if len > i64::MAX as u64 {
        return Err(format!(
            "{label} '{}' size exceeds off_t limit",
            path.display()
        ));
    }
    if writable {
        acquire_exclusive_flock(&file, path, label)?;
    }
    if direct {
        advise_nocache_strict(&file);
    }
    Ok((file, len))
}

pub fn acquire_exclusive_flock(file: &File, path: &Path, label: &str) -> Result<(), String> {
    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(format!("lock {label} '{}': {err}", path.display()));
    }
}

pub fn sync_data_retry(file: &File) -> Result<(), CowError> {
    loop {
        match file.sync_data() {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(CowError::Io(e.raw_os_error().unwrap_or(libc::EIO))),
        }
    }
}

pub fn sync_all_retry(file: &File) -> Result<(), CowError> {
    loop {
        match file.sync_all() {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(CowError::Io(e.raw_os_error().unwrap_or(libc::EIO))),
        }
    }
}

pub fn dup_fd_cloexec(fd: RawFd) -> Result<OwnedFd, String> {
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(format!("dup fd: {}", io::Error::last_os_error()));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(dup) })
}

pub fn sync_dir_fd(dir_fd: RawFd) -> Result<(), CowError> {
    loop {
        let rc = unsafe { libc::fsync(dir_fd) };
        if rc == 0 {
            return Ok(());
        }
        let errno = io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        if errno == libc::EINTR {
            continue;
        }
        if errno == libc::EINVAL || errno == libc::EROFS {
            return Ok(());
        }
        return Err(CowError::Io(errno));
    }
}

pub fn sync_dir(dir: &Path) -> Result<(), CowError> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)
        .map_err(|e| CowError::Io(e.raw_os_error().unwrap_or(libc::EIO)))?;
    loop {
        match f.sync_all() {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                let errno = e.raw_os_error().unwrap_or(libc::EIO);
                if errno == libc::EINVAL || errno == libc::EROFS {
                    return Ok(());
                }
                return Err(CowError::Io(errno));
            }
        }
    }
}

pub fn write_all_at_retry(file: &File, mut buf: &[u8], mut offset: u64) -> Result<(), CowError> {
    while !buf.is_empty() {
        match file.write_at(buf, offset) {
            Ok(0) => return Err(CowError::Io(libc::EIO)),
            Ok(n) => {
                buf = &buf[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                let errno = e.raw_os_error().unwrap_or(libc::EIO);
                if errno == libc::ENOSPC {
                    return Err(CowError::NoSpace);
                }
                return Err(CowError::Io(errno));
            }
        }
    }
    Ok(())
}

pub fn read_exact_at_retry(file: &File, offset: u64, dst: &mut [u8]) -> Result<(), CowError> {
    let mut done = 0usize;
    while done < dst.len() {
        match file.read_at(&mut dst[done..], offset + done as u64) {
            Ok(0) => return Err(CowError::Io(libc::EIO)),
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(CowError::Io(e.raw_os_error().unwrap_or(libc::EIO))),
        }
    }
    Ok(())
}

pub fn punch_hole_range(file: &File, offset: u64, len: u64) -> Result<(), CowError> {
    if len == 0 {
        return Ok(());
    }
    let off_i64 = libc::off_t::try_from(offset).map_err(|_| CowError::Io(libc::EINVAL))?;
    let len_i64 = libc::off_t::try_from(len).map_err(|_| CowError::Io(libc::EINVAL))?;
    #[cfg(target_os = "linux")]
    {
        loop {
            let rc = unsafe {
                libc::fallocate(
                    file.as_raw_fd(),
                    libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                    off_i64,
                    len_i64,
                )
            };
            if rc == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            if err == libc::EINTR {
                continue;
            }
            if err == libc::EOPNOTSUPP || err == libc::ENOSYS || err == libc::ENOTTY {
                return Err(CowError::Unsupported);
            }
            return Err(CowError::Io(err));
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (off_i64, len_i64);
        let zeros = [0u8; COW_BLOCK_SIZE_USIZE];
        let mut done = 0u64;
        while done < len {
            let chunk = ((len - done) as usize).min(zeros.len());
            write_all_at_retry(file, &zeros[..chunk], offset + done)?;
            done += chunk as u64;
        }
        Ok(())
    }
}

// ============================================================================
// Aligned Scratch & BaseDiskReader
// ============================================================================

#[repr(C, align(4096))]
#[derive(Clone)]
pub struct AlignedBlock(pub [u8; COW_BLOCK_SIZE_USIZE]);

impl AlignedBlock {
    pub fn new_zeroed() -> Box<Self> {
        Box::new(Self([0u8; COW_BLOCK_SIZE_USIZE]))
    }
}

impl Drop for AlignedBlock {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

/// Read-only raw base disk reader with optional `--isolation=strict` O_DIRECT + small per-VM userspace LRU cache.
pub struct BaseDiskReader {
    file: Arc<File>,
    len: u64,
    open_key: Sha256CacheKey,
    sha256: Option<[u8; 32]>,
    sparse_sha256: Option<[u8; 32]>,
    isolation: IsolationProfile,
    base_cache_blocks: usize,
    cache: HashMap<u64, Box<[u8; COW_BLOCK_SIZE_USIZE]>>,
    cache_order: VecDeque<u64>,
    aligned_scratch: Box<AlignedBlock>,
}

impl BaseDiskReader {
    fn open_inner(
        path: &Path,
        isolation: IsolationProfile,
        eager_hash: bool,
    ) -> Result<Self, String> {
        let direct = isolation.uses_direct_io();
        let (file, len) = open_regular_nofollow(path, false, direct, "disk base")?;
        if len < SECTOR_SIZE {
            return Err(format!("disk base '{}' too small ({len} bytes)", path.display()));
        }
        let open_key = sha256_cache_key(&file)?;
        if open_key.size != len {
            return Err(format!(
                "disk base '{}' was modified while opening",
                path.display()
            ));
        }
        let mut reader = Self {
            file: Arc::new(file),
            len,
            open_key,
            sha256: None,
            sparse_sha256: None,
            isolation,
            base_cache_blocks: default_base_cache_blocks(),
            cache: HashMap::new(),
            cache_order: VecDeque::new(),
            aligned_scratch: AlignedBlock::new_zeroed(),
        };
        if eager_hash {
            let _ = reader.sha256()?;
        }
        Ok(reader)
    }

    pub fn open(path: &Path, isolation: IsolationProfile) -> Result<Self, String> {
        Self::open_inner(path, isolation, true)
    }

    pub fn open_lazy(path: &Path, isolation: IsolationProfile) -> Result<Self, String> {
        Self::open_inner(path, isolation, false)
    }

    pub fn file(&self) -> &File {
        &self.file
    }

    pub fn file_arc(&self) -> Arc<File> {
        Arc::clone(&self.file)
    }

    pub fn uses_direct_io(&self) -> bool {
        self.isolation.uses_direct_io()
    }

    pub fn open_key(&self) -> Sha256CacheKey {
        self.open_key
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn cached_sha256(&self) -> Option<[u8; 32]> {
        self.sha256
    }

    pub fn cached_sparse_sha256(&self) -> Option<[u8; 32]> {
        self.sparse_sha256
    }

    pub fn base_cache_blocks(&self) -> usize {
        self.base_cache_blocks
    }

    pub fn cache_len(&self) -> usize {
        self.cache.len()
    }

    pub fn set_base_cache_blocks(&mut self, blocks: usize) {
        self.base_cache_blocks = if blocks == 0 {
            DEF_BASE_CACHE_BLKS
        } else {
            blocks.min(MAX_BASE_CACHE_BLKS)
        };
        while self.cache.len() > self.base_cache_blocks {
            if let Some(evict) = self.cache_order.pop_front() {
                if let Some(mut old) = self.cache.remove(&evict) {
                    zeroize_bytes(old.as_mut_slice());
                }
            } else {
                break;
            }
        }
    }

    pub fn sha256(&mut self) -> Result<[u8; 32], String> {
        self.sha256_with_sidecar(None, "")
    }

    pub fn sha256_with_sidecar(
        &mut self,
        sidecar_dir_fd: Option<RawFd>,
        sidecar_name: &str,
    ) -> Result<[u8; 32], String> {
        if let Some(cached) = self.sha256 {
            return Ok(cached);
        }
        if sha256_cache_key(&self.file)? != self.open_key {
            return Err("base disk was modified after open".to_string());
        }
        let use_cache = !self.isolation.is_strict();
        if use_cache {
            if let Some(dir) = sha256_cache_dir() {
                if let Some(hit) = sha256_cache_read_tag(&dir, "v1", self.open_key) {
                    if let Some(dfd) = sidecar_dir_fd {
                        sha256_sidecar_write_in_dir_fd(dfd, sidecar_name, "v1", self.open_key, &hit);
                    }
                    self.sha256 = Some(hit);
                    return Ok(hit);
                }
            }
            if let Some(dfd) = sidecar_dir_fd {
                if let Some(hit) = sha256_sidecar_read_in_dir_fd(dfd, sidecar_name, "v1", self.open_key)
                {
                    if let Some(dir) = sha256_cache_dir() {
                        sha256_cache_write_tag(&dir, "v1", self.open_key, &hit);
                    }
                    self.sha256 = Some(hit);
                    return Ok(hit);
                }
            }
        }
        let digest = if self.isolation.uses_direct_io() {
            // Hash the already-opened FD directly with 4 KiB-aligned reads (zero path-reopen TOCTOU
            // and full O_DIRECT compatibility on Linux + F_NOCACHE on macOS).
            advise_nocache_strict(&self.file);
            let _guard = StrictDontNeedGuard(&self.file);
            sha256_file_aligned_direct(&self.file, self.len)?
        } else {
            sha256_file_cached(&self.file, use_cache)?
        };
        if sha256_cache_key(&self.file)? != self.open_key {
            return Err("base disk was modified after open".to_string());
        }
        if use_cache {
            if let Some(dfd) = sidecar_dir_fd {
                sha256_sidecar_write_in_dir_fd(dfd, sidecar_name, "v1", self.open_key, &digest);
            }
        }
        self.sha256 = Some(digest);
        Ok(digest)
    }

    /// Computes the canonical `KIDOBLK-SPARSE01` chunked Merkle root digest of the pinned base FD.
    /// Under `--isolation=strict`, bypasses all host digest caches, reads allocated extents via
    /// `O_DIRECT`/`F_NOCACHE`, and re-verifies `fstat` invariance before and after hashing.
    pub fn sparse_sha256(&mut self) -> Result<[u8; 32], String> {
        self.sparse_sha256_with_sidecar(None, "")
    }

    /// Computes or loads the canonical `KIDOBLK-SPARSE01` root digest, additionally checking and
    /// populating a verified per-arena sidecar cache file when `!isolation.is_strict()`.
    pub fn sparse_sha256_with_sidecar(
        &mut self,
        sidecar_dir_fd: Option<RawFd>,
        sidecar_name: &str,
    ) -> Result<[u8; 32], String> {
        if let Some(cached) = self.sparse_sha256 {
            return Ok(cached);
        }
        if sha256_cache_key(&self.file)? != self.open_key {
            return Err("base disk was modified after open".to_string());
        }
        let use_cache = !self.isolation.is_strict();
        if use_cache {
            if let Some(dir) = sha256_cache_dir() {
                if let Some(hit) = sha256_cache_read_tag(&dir, "v3", self.open_key) {
                    if let Some(dfd) = sidecar_dir_fd {
                        sha256_sidecar_write_in_dir_fd(dfd, sidecar_name, "v3", self.open_key, &hit);
                    }
                    self.sparse_sha256 = Some(hit);
                    return Ok(hit);
                }
            }
            if let Some(dfd) = sidecar_dir_fd {
                if let Some(hit) = sha256_sidecar_read_in_dir_fd(dfd, sidecar_name, "v3", self.open_key)
                {
                    if let Some(dir) = sha256_cache_dir() {
                        sha256_cache_write_tag(&dir, "v3", self.open_key, &hit);
                    }
                    self.sparse_sha256 = Some(hit);
                    return Ok(hit);
                }
            }
        }
        let digest = sha256_file_sparse_root_cached(&self.file, self.len, use_cache)?;
        if sha256_cache_key(&self.file)? != self.open_key {
            return Err("base disk was modified after open".to_string());
        }
        if use_cache {
            if let Some(dfd) = sidecar_dir_fd {
                sha256_sidecar_write_in_dir_fd(dfd, sidecar_name, "v3", self.open_key, &digest);
            }
        }
        self.sparse_sha256 = Some(digest);
        Ok(digest)
    }

    pub fn read_block(&mut self, block: u64, dst: &mut [u8]) -> Result<(), CowError> {
        let blk_off = block
            .checked_mul(COW_BLOCK_SIZE)
            .ok_or(CowError::Io(libc::EINVAL))?;
        if blk_off >= self.len {
            dst.fill(0);
            return Ok(());
        }
        let valid_len = ((self.len - blk_off).min(COW_BLOCK_SIZE) as usize).min(dst.len());
        if self.isolation.uses_direct_io() {
            if let Some(cached) = self.cache.get(&block) {
                dst[..valid_len].copy_from_slice(&cached[..valid_len]);
                dst[valid_len..].fill(0);
                return Ok(());
            }
            self.aligned_scratch.0.fill(0);
            let mut done = 0usize;
            while done < valid_len {
                // Always request 4 KiB-aligned size for O_DIRECT; short reads at EOF are valid
                // once `done >= valid_len`.
                let to_read = COW_BLOCK_SIZE_USIZE - done;
                match self.file.read_at(
                    &mut self.aligned_scratch.0[done..done + to_read],
                    blk_off + done as u64,
                ) {
                    Ok(0) => break,
                    Ok(n) => done += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(CowError::Io(e.raw_os_error().unwrap_or(libc::EIO))),
                }
            }
            if done < valid_len {
                return Err(CowError::Io(libc::EIO));
            }
            dst[..valid_len].copy_from_slice(&self.aligned_scratch.0[..valid_len]);
            dst[valid_len..].fill(0);

            while self.cache.len() >= self.base_cache_blocks {
                if let Some(evict) = self.cache_order.pop_front() {
                    if let Some(mut old) = self.cache.remove(&evict) {
                        zeroize_bytes(old.as_mut_slice());
                    }
                } else {
                    break;
                }
            }
            let mut copy = Box::new([0u8; COW_BLOCK_SIZE_USIZE]);
            copy.copy_from_slice(&self.aligned_scratch.0);
            self.cache.insert(block, copy);
            self.cache_order.push_back(block);
            return Ok(());
        }

        read_exact_at_retry(&self.file, blk_off, &mut dst[..valid_len])?;
        dst[valid_len..].fill(0);
        Ok(())
    }

    /// Reads an arbitrary byte range `[offset .. offset + dst.len())` with extent coalescing
    /// in standard mode and strict O_DIRECT + per-VM block caching in strict mode.
    pub fn read_range(&mut self, offset: u64, dst: &mut [u8]) -> Result<(), CowError> {
        if dst.is_empty() {
            return Ok(());
        }
        if offset >= self.len {
            dst.fill(0);
            return Ok(());
        }
        if !self.isolation.uses_direct_io() {
            let valid = ((self.len - offset) as usize).min(dst.len());
            read_exact_at_retry(&self.file, offset, &mut dst[..valid])?;
            dst[valid..].fill(0);
            return Ok(());
        }
        let mut cur_off = offset;
        let mut pos = 0usize;
        let mut blk_buf = ZeroizingBuf::<COW_BLOCK_SIZE_USIZE>::zeroed();
        while pos < dst.len() {
            let blk = cur_off / COW_BLOCK_SIZE;
            let in_blk = (cur_off % COW_BLOCK_SIZE) as usize;
            let chunk = (dst.len() - pos).min(COW_BLOCK_SIZE_USIZE - in_blk);
            if in_blk == 0 && chunk == COW_BLOCK_SIZE_USIZE {
                self.read_block(blk, &mut dst[pos..pos + COW_BLOCK_SIZE_USIZE])?;
            } else {
                self.read_block(blk, &mut blk_buf.0)?;
                dst[pos..pos + chunk].copy_from_slice(&blk_buf.0[in_blk..in_blk + chunk]);
            }
            cur_off += chunk as u64;
            pos += chunk;
        }
        Ok(())
    }
}

fn sha256_file_aligned_direct(file: &File, file_len: u64) -> Result<[u8; 32], String> {
    if file_len > i64::MAX as u64 {
        return Err(format!("base disk length {file_len} exceeds off_t limit"));
    }
    let before_key = sha256_cache_key(file)?;
    if before_key.size != file_len {
        return Err(format!(
            "base disk length changed during integrity check (expected {file_len}, got {})",
            before_key.size
        ));
    }
    if file_len == 0 {
        if sha256_cache_key(file)? != before_key {
            return Err("base disk was modified concurrently during integrity verification".to_string());
        }
        return Ok(Sha256::new().finalize());
    }
    let mut h = Sha256::new();
    let num_pages = SHA256_IO_CHUNK / COW_BLOCK_SIZE_USIZE;
    let mut pages = vec![AlignedBlock([0u8; COW_BLOCK_SIZE_USIZE]); num_pages];
    let zeros = vec![0u8; SHA256_IO_CHUNK];
    let mut cursor = SparseExtentCursor::new(file.as_raw_fd(), file_len, true)?;

    let mut off = 0u64;
    while off < file_len {
        let Some((ext_start, ext_end)) = cursor.advance_to(off)? else {
            sha256_feed_zeros(&mut h, file_len - off, &zeros);
            break;
        };
        // Align data reads outward to 4 KiB boundaries for O_DIRECT while never skipping data.
        let aligned_start = (ext_start & !(COW_BLOCK_SIZE - 1)).max(off);
        if aligned_start > off {
            sha256_feed_zeros(&mut h, aligned_start - off, &zeros);
            off = aligned_start;
        }
        let aligned_end = ext_end
            .saturating_add(COW_BLOCK_SIZE - 1)
            .checked_div(COW_BLOCK_SIZE)
            .map(|b| b.saturating_mul(COW_BLOCK_SIZE))
            .unwrap_or(file_len)
            .min(file_len);
        while off < aligned_end {
            let want = (aligned_end - off).min(SHA256_IO_CHUNK as u64) as usize;
            let buf: &mut [u8] = unsafe {
                std::slice::from_raw_parts_mut(pages.as_mut_ptr().cast::<u8>(), SHA256_IO_CHUNK)
            };
            read_aligned_exact(file, off, buf, want)?;
            h.update(&buf[..want]);
            off += want as u64;
        }
    }
    let digest = h.finalize();
    if sha256_cache_key(file)? != before_key {
        return Err("base disk was modified concurrently during integrity verification".to_string());
    }
    Ok(digest)
}

impl Drop for BaseDiskReader {
    fn drop(&mut self) {
        for (_, mut blk) in self.cache.drain() {
            zeroize_bytes(blk.as_mut_slice());
        }
    }
}

// ============================================================================
// Unlinked SpillStore (O_TMPFILE + AES-256-XTS under strict isolation)
// ============================================================================

pub struct SpillStore {
    file: File,
    cipher: Option<Aes256Xts>,
    next_slot: u64,
    free_slots: Vec<u64>,
    next_tweak: u64,
    #[cfg(test)]
    fail_batch_after_bytes: Option<usize>,
}

impl SpillStore {
    fn from_file(file: File, isolation: IsolationProfile) -> Result<Self, CowError> {
        let cipher = if isolation.is_hardened() {
            Some(Aes256Xts::generate_ephemeral().map_err(|_| CowError::Io(libc::EIO))?)
        } else {
            None
        };
        Ok(Self {
            file,
            cipher,
            next_slot: 0,
            free_slots: Vec::new(),
            next_tweak: 1,
            #[cfg(test)]
            fail_batch_after_bytes: None,
        })
    }

    #[cfg(test)]
    pub fn set_fail_batch_after_bytes_for_test(&mut self, limit: Option<usize>) {
        self.fail_batch_after_bytes = limit;
    }

    pub fn create(spill_dir: &Path, isolation: IsolationProfile) -> Result<Self, CowError> {
        let file = open_unlinked_spill_file(spill_dir)?;
        Self::from_file(file, isolation)
    }

    pub fn create_in_dir_fd(dir_fd: RawFd, isolation: IsolationProfile) -> Result<Self, CowError> {
        let file = open_unlinked_spill_in_dir_fd(dir_fd)?;
        Self::from_file(file, isolation)
    }

    pub fn raw_file(&self) -> &File {
        &self.file
    }

    pub fn alloc_slot(&mut self) -> u64 {
        self.free_slots.pop().unwrap_or_else(|| {
            let s = self.next_slot;
            self.next_slot += 1;
            s
        })
    }

    pub fn alloc_tweak(&mut self) -> Result<u64, CowError> {
        let t = self.next_tweak;
        self.next_tweak = t.checked_add(1).ok_or(CowError::NoSpace)?;
        Ok(t)
    }

    pub fn release_slot(&mut self, slot: u64) {
        // Under hardened isolation (encrypted spill), reclaim freed ciphertext
        // slots immediately via hole punching. Under standard isolation, recycle
        // slots inside the unlinked temporary file to avoid ext4 extent-tree churn.
        if self.cipher.is_some() {
            if let Some(off) = slot.checked_mul(COW_BLOCK_SIZE) {
                let _ = punch_hole_range(&self.file, off, COW_BLOCK_SIZE);
            }
        }
        self.free_slots.push(slot);
    }

    /// Allocates and writes a contiguous run of 4 KiB blocks in a single `pwrite`
    /// syscall when `free_slots` is empty, returning `(slot, tweak)` per block.
    /// Falls back cleanly to per-slot allocation when recycling free slots.
    pub fn write_batch_blocks(
        &mut self,
        blocks: &[&[u8; COW_BLOCK_SIZE_USIZE]],
    ) -> Result<Vec<(u64, u64)>, CowError> {
        if blocks.is_empty() {
            return Ok(Vec::new());
        }
        let count = blocks.len();
        if count == 1 || !self.free_slots.is_empty() {
            let mut out = Vec::with_capacity(count);
            for &plain in blocks {
                let slot = self.alloc_slot();
                let tweak = match self.alloc_tweak() {
                    Ok(t) => t,
                    Err(e) => {
                        self.release_slot(slot);
                        for &(s, _) in &out {
                            self.release_slot(s);
                        }
                        return Err(e);
                    }
                };
                if let Err(e) = self.write_slot(slot, tweak, plain) {
                    self.release_slot(slot);
                    for &(s, _) in &out {
                        self.release_slot(s);
                    }
                    return Err(e);
                }
                out.push((slot, tweak));
            }
            return Ok(out);
        }

        let count_u64 = count as u64;
        let start_slot = self.next_slot;
        let end_slot = start_slot.checked_add(count_u64).ok_or(CowError::NoSpace)?;
        let start_off = start_slot
            .checked_mul(COW_BLOCK_SIZE)
            .ok_or(CowError::Io(libc::EINVAL))?;
        let first_tweak = self.next_tweak;
        let end_tweak = first_tweak.checked_add(count_u64).ok_or(CowError::NoSpace)?;

        let total_bytes = count
            .checked_mul(COW_BLOCK_SIZE_USIZE)
            .ok_or(CowError::Io(libc::EINVAL))?;
        start_off
            .checked_add(total_bytes as u64)
            .ok_or(CowError::Io(libc::EINVAL))?;

        // Reserve tweaks monotonically BEFORE encryption and I/O so a partial write
        // failure can never cause AES-256-XTS key+tweak reuse on subsequent spills.
        self.next_tweak = end_tweak;

        let mut buf = vec![0u8; total_bytes];
        for (i, &plain) in blocks.iter().enumerate() {
            let off = i * COW_BLOCK_SIZE_USIZE;
            buf[off..off + COW_BLOCK_SIZE_USIZE].copy_from_slice(plain);
            if let Some(ref cipher) = self.cipher {
                cipher.encrypt_unit(first_tweak + i as u64, &mut buf[off..off + COW_BLOCK_SIZE_USIZE]);
            }
        }
        #[cfg(test)]
        let write_res = if let Some(limit) = self.fail_batch_after_bytes {
            let partial = limit.min(buf.len());
            if partial > 0 {
                let _ = write_all_at_retry(&self.file, &buf[..partial], start_off);
            }
            Err(CowError::NoSpace)
        } else {
            write_all_at_retry(&self.file, &buf, start_off)
        };
        #[cfg(not(test))]
        let write_res = write_all_at_retry(&self.file, &buf, start_off);
        if self.cipher.is_some() {
            zeroize_bytes(&mut buf);
        }
        if let Err(e) = write_res {
            if self.cipher.is_some() {
                let _ = punch_hole_range(&self.file, start_off, total_bytes as u64);
            }
            return Err(e);
        }

        self.next_slot = end_slot;
        let mut out = Vec::with_capacity(count);
        for i in 0..count_u64 {
            out.push((start_slot + i, first_tweak + i));
        }
        Ok(out)
    }

    pub fn write_slot(
        &self,
        slot: u64,
        tweak: u64,
        plain: &[u8; COW_BLOCK_SIZE_USIZE],
    ) -> Result<(), CowError> {
        let off = slot
            .checked_mul(COW_BLOCK_SIZE)
            .ok_or(CowError::Io(libc::EINVAL))?;
        if let Some(ref cipher) = self.cipher {
            let mut enc = *plain;
            cipher.encrypt_unit(tweak, &mut enc);
            let res = write_all_at_retry(&self.file, &enc, off);
            zeroize_bytes(&mut enc);
            res
        } else {
            write_all_at_retry(&self.file, plain, off)
        }
    }

    pub fn read_slot(
        &self,
        slot: u64,
        tweak: u64,
        dst: &mut [u8; COW_BLOCK_SIZE_USIZE],
    ) -> Result<(), CowError> {
        let off = slot
            .checked_mul(COW_BLOCK_SIZE)
            .ok_or(CowError::Io(libc::EINVAL))?;
        read_exact_at_retry(&self.file, off, dst)?;
        if let Some(ref cipher) = self.cipher {
            cipher.decrypt_unit(tweak, dst);
        }
        Ok(())
    }
}

fn map_spill_open_errno(errno: i32) -> CowError {
    match errno {
        libc::ENOSPC => CowError::NoSpace,
        libc::EROFS => CowError::ReadOnly,
        other => CowError::Io(other),
    }
}

/// Creates an unlinked temporary spill file anchored to an already-opened directory FD
/// (`O_TMPFILE` on Linux, falling back to `openat(O_CREAT|O_EXCL|O_NOFOLLOW)` + `unlinkat`).
pub fn open_unlinked_spill_in_dir_fd(dir_fd: RawFd) -> Result<File, CowError> {
    #[cfg(target_os = "linux")]
    {
        let dot = c".";
        let fd = unsafe {
            libc::openat(
                dir_fd,
                dot.as_ptr(),
                libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd >= 0 {
            return Ok(unsafe { File::from_raw_fd(fd) });
        }
    }
    let seq = SPILL_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    for attempt in 0..16u64 {
        let name = format!(".kido-spill-{pid}-{seq}-{attempt}");
        let c_name = CString::new(name.as_bytes()).map_err(|_| CowError::InvalidFormat)?;
        let fd = unsafe {
            libc::openat(
                dir_fd,
                c_name.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd >= 0 {
            let file = unsafe { File::from_raw_fd(fd) };
            let unlink_rc = unsafe { libc::unlinkat(dir_fd, c_name.as_ptr(), 0) };
            if unlink_rc != 0 {
                let err = io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO);
                if err != libc::ENOENT {
                    drop(file);
                    return Err(map_spill_open_errno(err));
                }
            }
            return Ok(file);
        }
        let errno = io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        if errno == libc::EEXIST {
            continue;
        }
        return Err(map_spill_open_errno(errno));
    }
    Err(CowError::Io(libc::EIO))
}

pub fn open_unlinked_spill_file(dir: &Path) -> Result<File, CowError> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(c_dir) = CString::new(dir.as_os_str().as_bytes()) {
            let fd = unsafe {
                libc::open(
                    c_dir.as_ptr(),
                    libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if fd >= 0 {
                return Ok(unsafe { File::from_raw_fd(fd) });
            }
        }
    }
    let seq = SPILL_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    for attempt in 0..16u64 {
        let cand = dir.join(format!(".kido-spill-{pid}-{seq}-{attempt}"));
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o600)
            .open(&cand)
        {
            Ok(file) => {
                if let Err(e) = std::fs::remove_file(&cand) {
                    drop(file);
                    return Err(map_spill_open_errno(e.raw_os_error().unwrap_or(libc::EIO)));
                }
                return Ok(file);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(map_spill_open_errno(e.raw_os_error().unwrap_or(libc::EIO))),
        }
    }
    Err(CowError::Io(libc::EIO))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    fn test_tmp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = SPILL_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kido-cowio-{tag}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn sparse_root_digest_matches_reference_across_boundary_sizes() {
        let dir = test_tmp_dir("sparse-bounds");
        let sizes: &[usize] = &[
            0,
            1,
            512,
            4095,
            4096,
            4097,
            SPARSE_ROOT_LEAF_BYTES - 1,
            SPARSE_ROOT_LEAF_BYTES,
            SPARSE_ROOT_LEAF_BYTES + 1,
            SPARSE_ROOT_LEAF_BYTES * 2 + 513,
            (SPARSE_ROOT_GROUP_BYTES as usize) - 1,
            SPARSE_ROOT_GROUP_BYTES as usize,
            (SPARSE_ROOT_GROUP_BYTES as usize) + 1,
            (SPARSE_ROOT_GROUP_BYTES as usize) + SPARSE_ROOT_LEAF_BYTES * 3 + 512,
            (SPARSE_ROOT_GROUP_BYTES as usize) * 2 + 4096,
        ];
        for &sz in sizes {
            let mut data = vec![0u8; sz];
            // Populate deterministic non-zero ranges while leaving zero regions across leaf/group edges.
            for (i, b) in data.iter_mut().enumerate() {
                if i < 5000
                    || (i >= SPARSE_ROOT_LEAF_BYTES.saturating_sub(17)
                        && i < SPARSE_ROOT_LEAF_BYTES + 33)
                    || (i >= (SPARSE_ROOT_GROUP_BYTES as usize).saturating_sub(11)
                        && i < (SPARSE_ROOT_GROUP_BYTES as usize) + 29)
                    || i + 64 >= sz
                {
                    *b = ((i.wrapping_mul(131) ^ (sz >> 3)) & 0xff) as u8;
                    if *b == 0 {
                        *b = 0xa5;
                    }
                }
            }
            let expected = sha256_bytes_sparse_root(&data);

            // 1. Dense file (all bytes written).
            let dense_path = dir.join(format!("dense-{sz}.img"));
            std::fs::write(&dense_path, &data).unwrap();
            let dense_f = File::open(&dense_path).unwrap();
            let got_dense = sha256_file_sparse_root(&dense_f, sz as u64).unwrap();
            assert_eq!(got_dense, expected, "dense mismatch for size {sz}");

            // 2. Forced non-SEEK_DATA fallback path must match identically.
            let got_noseek = sha256_file_sparse_root_inner(&dense_f, sz as u64, false).unwrap();
            assert_eq!(got_noseek, expected, "no-seek mismatch for size {sz}");

            // 3. Sparse file containing only non-zero 4 KiB slices (true filesystem holes elsewhere).
            let sparse_path = dir.join(format!("sparse-{sz}.img"));
            let sparse_f = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&sparse_path)
                .unwrap();
            sparse_f.set_len(sz as u64).unwrap();
            let mut off = 0usize;
            while off < sz {
                let end = (off + COW_BLOCK_SIZE_USIZE).min(sz);
                if data[off..end].iter().any(|&b| b != 0) {
                    write_all_at_retry(&sparse_f, &data[off..end], off as u64).unwrap();
                }
                off = end;
            }
            let got_sparse = sha256_file_sparse_root(&sparse_f, sz as u64).unwrap();
            assert_eq!(got_sparse, expected, "sparse mismatch for size {sz}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sparse_root_digest_handles_all_zero_holes_and_partial_chunk_extents() {
        let dir = test_tmp_dir("sparse-holes");

        // Pure-hole files at full group, partial group, and unaligned tail boundaries.
        for &sz in &[
            SPARSE_ROOT_LEAF_BYTES as u64,
            SPARSE_ROOT_GROUP_BYTES,
            SPARSE_ROOT_GROUP_BYTES + 512,
            SPARSE_ROOT_GROUP_BYTES + (SPARSE_ROOT_LEAF_BYTES as u64) * 3 + 777,
            SPARSE_ROOT_GROUP_BYTES * 3,
        ] {
            let p = dir.join(format!("holes-{sz}.img"));
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&p)
                .unwrap();
            f.set_len(sz).unwrap();
            let expected = sha256_bytes_sparse_root(&vec![0u8; sz as usize]);
            let got_seek = sha256_file_sparse_root(&f, sz).unwrap();
            let got_noseek = sha256_file_sparse_root_inner(&f, sz, false).unwrap();
            assert_eq!(got_seek, expected, "all-hole seek mismatch at {sz}");
            assert_eq!(got_noseek, expected, "all-hole noseek mismatch at {sz}");
        }

        // Partial-chunk holes: two tiny non-adjacent extents inside the same 64 KiB leaf,
        // plus one extent straddling a leaf boundary and one straddling a 4 MiB group boundary.
        let total = (SPARSE_ROOT_GROUP_BYTES as usize) * 2 + 128 * 1024 + 512;
        let mut mem = vec![0u8; total];
        let p = dir.join("partial-extents.img");
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&p)
            .unwrap();
        f.set_len(total as u64).unwrap();

        let patches: &[(usize, &[u8])] = &[
            (4096, &[0x11; 4096]),
            (32768, &[0x22; 4096]),
            (SPARSE_ROOT_LEAF_BYTES - 2048, &[0x33; 4096]),
            ((SPARSE_ROOT_GROUP_BYTES as usize) - 4096, &[0x44; 8192]),
            (total - 512, &[0x55; 512]),
        ];
        for &(off, bytes) in patches {
            mem[off..off + bytes.len()].copy_from_slice(bytes);
            write_all_at_retry(&f, bytes, off as u64).unwrap();
        }
        let expected = sha256_bytes_sparse_root(&mem);
        let got_seek = sha256_file_sparse_root(&f, total as u64).unwrap();
        let got_noseek = sha256_file_sparse_root_inner(&f, total as u64, false).unwrap();
        assert_eq!(got_seek, expected);
        assert_eq!(got_noseek, expected);

        // Domain separation: sparse-root digest must differ from flat SHA-256.
        let flat = sha256_file(&f).unwrap();
        assert_ne!(got_seek, flat);

        // Tamper sensitivity: flipping 1 bit in allocated data, flipping 1 bit inside a hole,
        // truncating 1 byte, or extending 1 zero byte must each change the digest.
        let mut mem_data_flip = mem.clone();
        mem_data_flip[4096] ^= 0x01;
        assert_ne!(sha256_bytes_sparse_root(&mem_data_flip), expected);

        let mut mem_hole_flip = mem.clone();
        mem_hole_flip[SPARSE_ROOT_GROUP_BYTES as usize + 512 * 1024] ^= 0x80;
        assert_ne!(sha256_bytes_sparse_root(&mem_hole_flip), expected);

        assert_ne!(sha256_bytes_sparse_root(&mem[..total - 1]), expected);

        let mut mem_extended = mem;
        mem_extended.push(0);
        assert_ne!(sha256_bytes_sparse_root(&mem_extended), expected);

        // Length mismatch must fail closed.
        assert!(sha256_file_sparse_root(&f, total as u64 - 1).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sparse_root_digest_strict_2gib_fast_tamper_proof_and_zero_cache_io() {
        let dir = test_tmp_dir("strict-2gib");
        let base_path = dir.join("base.img");
        let total_len: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB sparse ext4-shaped image

        {
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&base_path)
                .unwrap();
            f.set_len(total_len).unwrap();
            // Simulate ~12 MiB rootfs at offset 0 + 15 backup superblock extents every 128 MiB.
            let chunk = vec![0x6bu8; 1024 * 1024];
            for mb in 0..12u64 {
                write_all_at_retry(&f, &chunk, mb * 1024 * 1024).unwrap();
            }
            let sb = [0x9du8; 16 * 1024];
            for grp in 1..16u64 {
                write_all_at_retry(&f, &sb, grp * 128 * 1024 * 1024).unwrap();
            }
        }

        // Strict BaseDiskReader::sparse_sha256 opens with O_DIRECT/F_NOCACHE and bypasses host cache.
        let t0 = Instant::now();
        let mut reader = BaseDiskReader::open_lazy(&base_path, IsolationProfile::Strict).unwrap();
        let d1 = reader.sparse_sha256().unwrap();
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(reader.cached_sparse_sha256(), Some(d1));
        assert!(reader.cached_sha256().is_none());
        let max_ms = if cfg!(debug_assertions) { 5000.0 } else { 500.0 };
        assert!(
            elapsed_ms < max_ms,
            "2 GiB sparse strict verification took {elapsed_ms:.1} ms (expected under {max_ms:.0} ms)"
        );

        // Verify v3 cache tag is isolated from v1 and never written when use_cache == false.
        let key = sha256_cache_key(reader.file()).unwrap();
        let fake_cache_dir = dir.join("cache");
        sha256_cache_write_tag(&fake_cache_dir, "v1", key, &[0x11u8; 32]);
        assert_eq!(sha256_cache_read_tag(&fake_cache_dir, "v3", key), None);
        drop(reader);

        // Flip 1 single byte deep inside a sparse hole (offset 1.5 GiB + 12345) -> digest MUST change.
        {
            let f = OpenOptions::new().write(true).open(&base_path).unwrap();
            write_all_at_retry(&f, &[0x01u8], 1536 * 1024 * 1024 + 12345).unwrap();
        }
        let mut reader2 = BaseDiskReader::open_lazy(&base_path, IsolationProfile::Strict).unwrap();
        let d2 = reader2.sparse_sha256().unwrap();
        assert_ne!(d1, d2, "1-byte tamper inside sparse zero hole must change digest");

        // Also confirm zero-leaf and zero-group precomputed digests are non-zero and distinct.
        let zl = zero_sparse_leaf_digest();
        let zg = zero_sparse_group_digest();
        assert_ne!(zl, [0u8; 32]);
        assert_ne!(zg, [0u8; 32]);
        assert_ne!(zl, zg);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn aligned_direct_flat_sha256_matches_standard_across_sparse_extents() {
        let dir = test_tmp_dir("flat-direct");
        let p = dir.join("sparse-flat.img");
        let total = 6 * 1024 * 1024 + 512;
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&p)
            .unwrap();
        f.set_len(total as u64).unwrap();
        write_all_at_retry(&f, &[0x2au8; 8192], 0).unwrap();
        write_all_at_retry(&f, &[0x7bu8; 4096], 2 * 1024 * 1024 + 4096).unwrap();
        write_all_at_retry(&f, &[0xe3u8; 512], (total - 512) as u64).unwrap();

        let std_digest = sha256_file(&f).unwrap();
        let mut strict_reader = BaseDiskReader::open(&p, IsolationProfile::Strict).unwrap();
        let strict_digest = strict_reader.sha256().unwrap();
        assert_eq!(strict_digest, std_digest);

        // Verify SparseExtentCursor restores the caller's SEEK_CUR offset across both hash paths.
        let cursor_pos: u64 = 12345;
        let rc = unsafe { libc::lseek(f.as_raw_fd(), cursor_pos as libc::off_t, libc::SEEK_SET) };
        assert_eq!(rc, cursor_pos as libc::off_t);
        let _ = sha256_file_sparse_root(&f, total as u64).unwrap();
        let after_sparse = unsafe { libc::lseek(f.as_raw_fd(), 0, libc::SEEK_CUR) };
        assert_eq!(after_sparse, cursor_pos as libc::off_t);
        let _ = sha256_file_aligned_direct(&f, total as u64).unwrap();
        let after_flat = unsafe { libc::lseek(f.as_raw_fd(), 0, libc::SEEK_CUR) };
        assert_eq!(after_flat, cursor_pos as libc::off_t);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn base_disk_digest_cache_allows_standard_and_tenant_and_bypasses_strict() {
        use std::time::Duration;

        // Verify IsolationProfile lattice predicates.
        assert!(!IsolationProfile::Standard.is_hardened());
        assert!(!IsolationProfile::Standard.is_strict());
        assert!(!IsolationProfile::Standard.forces_anonymous_ram());
        assert!(!IsolationProfile::Standard.uses_direct_io());

        assert!(IsolationProfile::Tenant.is_hardened());
        assert!(!IsolationProfile::Tenant.is_strict());
        assert!(!IsolationProfile::Tenant.forces_anonymous_ram());
        assert!(!IsolationProfile::Tenant.uses_direct_io());

        assert!(IsolationProfile::Strict.is_hardened());
        assert!(IsolationProfile::Strict.is_strict());
        assert!(IsolationProfile::Strict.forces_anonymous_ram());
        assert!(IsolationProfile::Strict.uses_direct_io());

        let dir = test_tmp_dir("digest-cache-policy");
        let cache_dir = sha256_cache_dir().expect("sha256_cache_dir");
        let mut cache_files_to_clean: Vec<PathBuf> = Vec::new();

        let cache_path = |tag: &str, key: Sha256CacheKey| {
            cache_dir.join(format!("{tag}-{:016x}-{:016x}.sha256", key.dev, key.ino))
        };

        // 1. Standard and Tenant populate and hit the verified (dev, ino, size, mtime, mtime_ns)
        //    v1 and v3 caches, and miss + recompute when content/mtime, size, or inode changes.
        for profile in [IsolationProfile::Standard, IsolationProfile::Tenant] {
            let p = dir.join(format!("base-{}.img", profile.as_str()));
            let initial = vec![0x42u8; 128 * 1024];
            std::fs::write(&p, &initial).unwrap();
            let orig_key = sha256_cache_key(&File::open(&p).unwrap()).unwrap();
            let v1_file = cache_path("v1", orig_key);
            let v3_file = cache_path("v3", orig_key);
            let _ = std::fs::remove_file(&v1_file);
            let _ = std::fs::remove_file(&v3_file);
            cache_files_to_clean.push(v1_file.clone());
            cache_files_to_clean.push(v3_file.clone());

            let expected_v3 = sha256_bytes_sparse_root(&initial);
            let expected_v1 = Sha256::digest(&initial);

            let mut reader = BaseDiskReader::open_lazy(&p, profile).unwrap();
            assert_eq!(reader.sparse_sha256().unwrap(), expected_v3);
            assert!(
                v3_file.exists(),
                "{} sparse_sha256 must write v3 cache entry",
                profile.as_str()
            );
            assert_eq!(reader.sha256().unwrap(), expected_v1);
            assert!(
                v1_file.exists(),
                "{} sha256 must write v1 cache entry",
                profile.as_str()
            );
            drop(reader);

            // Prove cache hit: writing a distinguishable digest for the exact unchanged key is read back.
            let sentinel_v3 = [0xA1u8; 32];
            let sentinel_v1 = [0xB2u8; 32];
            sha256_cache_write_tag(&cache_dir, "v3", orig_key, &sentinel_v3);
            sha256_cache_write_tag(&cache_dir, "v1", orig_key, &sentinel_v1);
            let mut hit_reader = BaseDiskReader::open_lazy(&p, profile).unwrap();
            assert_eq!(hit_reader.sparse_sha256().unwrap(), sentinel_v3);
            assert_eq!(hit_reader.sha256().unwrap(), sentinel_v1);
            drop(hit_reader);

            // Mutation A: same size, modified byte + bumped mtime -> must miss stale cache and recompute.
            let mut mutated = initial.clone();
            mutated[4096] ^= 0xFF;
            {
                let f = OpenOptions::new().read(true).write(true).open(&p).unwrap();
                write_all_at_retry(&f, &mutated[4096..8192], 4096).unwrap();
                let bumped = SystemTime::now() + Duration::from_secs(5);
                f.set_modified(bumped).unwrap();
            }
            let expected_mut_v3 = sha256_bytes_sparse_root(&mutated);
            let expected_mut_v1 = Sha256::digest(&mutated);
            let mut mut_reader = BaseDiskReader::open_lazy(&p, profile).unwrap();
            assert_eq!(mut_reader.sparse_sha256().unwrap(), expected_mut_v3);
            assert_eq!(mut_reader.sha256().unwrap(), expected_mut_v1);
            drop(mut_reader);

            // Mutation B: size change -> must miss stale cache and recompute.
            let mut grown = mutated.clone();
            grown.extend_from_slice(&[0x55u8; 4096]);
            {
                let f = OpenOptions::new().read(true).write(true).open(&p).unwrap();
                write_all_at_retry(&f, &[0x55u8; 4096], mutated.len() as u64).unwrap();
            }
            let expected_grown_v3 = sha256_bytes_sparse_root(&grown);
            let mut grown_reader = BaseDiskReader::open_lazy(&p, profile).unwrap();
            assert_eq!(grown_reader.sparse_sha256().unwrap(), expected_grown_v3);
            drop(grown_reader);

            // Mutation C: atomic inode replacement at same path -> must miss stale cache and recompute.
            let repl_path = dir.join(format!("repl-{}.img", profile.as_str()));
            let repl_data = vec![0x77u8; grown.len()];
            std::fs::write(&repl_path, &repl_data).unwrap();
            std::fs::rename(&repl_path, &p).unwrap();
            let repl_key = sha256_cache_key(&File::open(&p).unwrap()).unwrap();
            cache_files_to_clean.push(cache_path("v1", repl_key));
            cache_files_to_clean.push(cache_path("v3", repl_key));
            let expected_repl_v3 = sha256_bytes_sparse_root(&repl_data);
            let mut repl_reader = BaseDiskReader::open_lazy(&p, profile).unwrap();
            assert_eq!(repl_reader.sparse_sha256().unwrap(), expected_repl_v3);
        }

        // 2. Strict mode MUST write 0 cache entries and MUST ignore poisoned v1/v3 cache entries.
        let strict_path = dir.join("base-strict.img");
        let strict_data = vec![0x39u8; 128 * 1024];
        std::fs::write(&strict_path, &strict_data).unwrap();
        let strict_key = sha256_cache_key(&File::open(&strict_path).unwrap()).unwrap();
        let strict_v1 = cache_path("v1", strict_key);
        let strict_v3 = cache_path("v3", strict_key);
        let _ = std::fs::remove_file(&strict_v1);
        let _ = std::fs::remove_file(&strict_v3);
        cache_files_to_clean.push(strict_v1.clone());
        cache_files_to_clean.push(strict_v3.clone());

        let expected_strict_v3 = sha256_bytes_sparse_root(&strict_data);
        let expected_strict_v1 = Sha256::digest(&strict_data);

        let mut strict_reader =
            BaseDiskReader::open_lazy(&strict_path, IsolationProfile::Strict).unwrap();
        assert_eq!(strict_reader.sparse_sha256().unwrap(), expected_strict_v3);
        assert_eq!(strict_reader.sha256().unwrap(), expected_strict_v1);
        assert!(!strict_v3.exists(), "strict sparse_sha256 must not write v3 cache");
        assert!(!strict_v1.exists(), "strict sha256 must not write v1 cache");
        drop(strict_reader);

        // Poison both v1 and v3 for strict_key and confirm Strict bypasses both completely.
        sha256_cache_write_tag(&cache_dir, "v3", strict_key, &[0xEEu8; 32]);
        sha256_cache_write_tag(&cache_dir, "v1", strict_key, &[0xDDu8; 32]);
        let mut strict_reader2 =
            BaseDiskReader::open_lazy(&strict_path, IsolationProfile::Strict).unwrap();
        assert_eq!(strict_reader2.sparse_sha256().unwrap(), expected_strict_v3);
        assert_eq!(strict_reader2.sha256().unwrap(), expected_strict_v1);
        drop(strict_reader2);

        for cf in cache_files_to_clean {
            let _ = std::fs::remove_file(&cf);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sha256_cache_rejects_symlink_and_world_writable_dirs() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let root = std::env::temp_dir().join(format!(
            "kido-sha256-dir-sec-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let key = Sha256CacheKey {
            dev: 1,
            ino: 2,
            size: 4096,
            mtime: 100,
            mtime_ns: 0,
        };
        let digest = [0x42u8; 32];

        // 1. Private 0700 directory owned by current euid works.
        let good = root.join("good");
        std::fs::create_dir(&good).unwrap();
        std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o700)).unwrap();
        sha256_cache_write_tag(&good, "v3", key, &digest);
        assert_eq!(sha256_cache_read_tag(&good, "v3", key), Some(digest));

        // 2. Symlink directory is rejected for both read and write.
        let sym = root.join("sym");
        symlink(&good, &sym).unwrap();
        assert_eq!(sha256_cache_read_tag(&sym, "v3", key), None);
        let key2 = Sha256CacheKey { ino: 3, ..key };
        sha256_cache_write_tag(&sym, "v3", key2, &digest);
        assert_eq!(sha256_cache_read_tag(&good, "v3", key2), None);

        // 3. World-writable (0777) and group-writable (0770) directories are rejected.
        for bad_mode in [0o777u32, 0o770u32] {
            std::fs::set_permissions(&good, std::fs::Permissions::from_mode(bad_mode)).unwrap();
            assert_eq!(sha256_cache_read_tag(&good, "v3", key), None);
            let k = Sha256CacheKey { ino: 10 + bad_mode as u64, ..key };
            sha256_cache_write_tag(&good, "v3", k, &digest);
            std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(sha256_cache_read_tag(&good, "v3", k), None);
        }

        // 4. Relative paths and parent traversal segments are rejected in env helpers and writes.
        assert_eq!(parse_safe_abs_env_dir(std::ffi::OsStr::new("")), None);
        assert_eq!(parse_safe_abs_env_dir(std::ffi::OsStr::new("relative/cache")), None);
        assert_eq!(parse_safe_abs_env_dir(std::ffi::OsStr::new("/tmp/../etc")), None);
        assert_eq!(
            parse_safe_abs_env_dir(std::ffi::OsStr::new("/var/cache/kido")),
            Some(PathBuf::from("/var/cache/kido"))
        );
        sha256_cache_write_tag(Path::new("rel-sha256-cache"), "v3", key, &digest);
        assert!(!Path::new("rel-sha256-cache").exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn parallel_sparse_root_matches_reference_and_sidecar_roundtrip() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "kido-vmm-parallel-sparse-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

        // 24 MiB + 12 KiB (6 full 4 MiB groups + partial tail group) with both dense regions and
        // multi-group sparse holes so parallel worker scheduling exercises every path.
        let total_len: usize = 24 * 1024 * 1024 + 12 * 1024;
        let mut expected_bytes = vec![0u8; total_len];
        let p = root.join("sparse24m.img");
        {
            let f = OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(&p)
                .unwrap();
            f.set_len(total_len as u64).unwrap();
            // Group 0: full 4 MiB dense
            for (i, b) in expected_bytes[0..4 * 1024 * 1024].iter_mut().enumerate() {
                *b = ((i.wrapping_mul(17)) ^ 0x5a) as u8;
            }
            write_all_at_retry(&f, &expected_bytes[0..4 * 1024 * 1024], 0).unwrap();
            // Group 1: pure hole (all zeros)
            // Groups 2..5: 16 MiB dense (crosses SPARSE_ROOT_PARALLEL_MIN_BYTES)
            let mid_start = 8 * 1024 * 1024;
            let mid_end = 24 * 1024 * 1024;
            for (i, b) in expected_bytes[mid_start..mid_end].iter_mut().enumerate() {
                *b = ((i.wrapping_mul(31)) ^ 0xa3) as u8;
            }
            write_all_at_retry(&f, &expected_bytes[mid_start..mid_end], mid_start as u64).unwrap();
            // Tail partial group 6: write only final 4 KiB
            let tail_off = total_len - 4096;
            for (i, b) in expected_bytes[tail_off..].iter_mut().enumerate() {
                *b = (i as u8).wrapping_add(7);
            }
            write_all_at_retry(&f, &expected_bytes[tail_off..], tail_off as u64).unwrap();
        }

        let reference = sha256_bytes_sparse_root(&expected_bytes);
        let f = File::open(&p).unwrap();
        let parallel_seek = sha256_file_sparse_root_inner(&f, total_len as u64, true).unwrap();
        let parallel_noseek = sha256_file_sparse_root_inner(&f, total_len as u64, false).unwrap();
        let forced_4w = sha256_file_sparse_root_parallel(
            &f,
            total_len as u64,
            &[(0, total_len as u64)],
            4,
        )
        .unwrap();
        let forced_1w = sha256_file_sparse_root_parallel(
            &f,
            total_len as u64,
            &[(0, total_len as u64)],
            1,
        )
        .unwrap();
        assert_eq!(parallel_seek, reference);
        assert_eq!(parallel_noseek, reference);
        assert_eq!(forced_4w, reference);
        assert_eq!(forced_1w, reference);

        // Verify per-dir sidecar read/write checks dev, ino, size, mtime, and tag strictly.
        let dir_fd = open_dir_nofollow(&root, "sidecar test dir").unwrap();
        let key = sha256_cache_key(&f).unwrap();
        sha256_sidecar_write_in_dir_fd(dir_fd.as_raw_fd(), "base.sha256.cache", "v3", key, &reference);
        assert_eq!(
            sha256_sidecar_read_in_dir_fd(dir_fd.as_raw_fd(), "base.sha256.cache", "v3", key),
            Some(reference)
        );
        assert_eq!(
            sha256_sidecar_read_in_dir_fd(dir_fd.as_raw_fd(), "base.sha256.cache", "v1", key),
            None
        );
        assert_eq!(
            sha256_sidecar_read_in_dir_fd(
                dir_fd.as_raw_fd(),
                "base.sha256.cache",
                "v3",
                Sha256CacheKey { ino: key.ino ^ 1, ..key }
            ),
            None
        );
        assert_eq!(
            sha256_sidecar_read_in_dir_fd(
                dir_fd.as_raw_fd(),
                "base.sha256.cache",
                "v3",
                Sha256CacheKey { mtime: key.mtime + 1, ..key }
            ),
            None
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn spill_write_batch_advances_tweak_and_punches_ciphertext_on_partial_error() {
        let root = std::env::temp_dir().join(format!(
            "kido-spill-batch-xts-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let mut spill = SpillStore::create(&root, IsolationProfile::Strict).unwrap();
        let blk_a = [0xA5u8; COW_BLOCK_SIZE_USIZE];
        let blk_b = [0x5Au8; COW_BLOCK_SIZE_USIZE];

        // Simulate a partial 4 KiB ciphertext write followed by ENOSPC on the second block.
        spill.set_fail_batch_after_bytes_for_test(Some(COW_BLOCK_SIZE_USIZE));
        let err = spill.write_batch_blocks(&[&blk_a, &blk_b]).unwrap_err();
        assert_eq!(err, CowError::NoSpace);

        // Partial ciphertext written before failure must be punched/zeroed on disk.
        let mut on_disk = [0xFFu8; COW_BLOCK_SIZE_USIZE * 2];
        let n = spill.raw_file().read_at(&mut on_disk, 0).unwrap_or(0);
        assert!(
            on_disk[..n].iter().all(|&b| b == 0),
            "failed encrypted batch write leaked non-zero ciphertext on disk"
        );

        // Next successful batch must NOT reuse tweaks 1..=2 consumed by the failed attempt.
        spill.set_fail_batch_after_bytes_for_test(None);
        let slots = spill.write_batch_blocks(&[&blk_a, &blk_b]).unwrap();
        assert_eq!(slots, vec![(0, 3), (1, 4)]);

        let mut out_a = [0u8; COW_BLOCK_SIZE_USIZE];
        let mut out_b = [0u8; COW_BLOCK_SIZE_USIZE];
        spill.read_slot(slots[0].0, slots[0].1, &mut out_a).unwrap();
        spill.read_slot(slots[1].0, slots[1].1, &mut out_b).unwrap();
        assert_eq!(out_a, blk_a);
        assert_eq!(out_b, blk_b);

        let _ = std::fs::remove_dir_all(&root);
    }
}
