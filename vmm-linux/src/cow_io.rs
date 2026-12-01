use std::collections::{HashMap, VecDeque};
use std::ffi::CString;
use std::fmt;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsolationProfile {
    Standard,
    Strict,
}

impl IsolationProfile {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "standard" => Ok(Self::Standard),
            "strict" => Ok(Self::Strict),
            _ => Err(format!(
                "invalid --isolation '{s}' (expected standard|strict)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Strict => "strict",
        }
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

pub fn sha256_cache_dir() -> Option<PathBuf> {
    if let Some(kh) = std::env::var_os("KIDO_HOME") {
        if !kh.is_empty() {
            return Some(PathBuf::from(kh).join("cache").join("sha256"));
        }
    }
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME") {
        if !xdg.is_empty() {
            return Some(PathBuf::from(xdg).join("kido").join("sha256"));
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        if !home.is_empty() {
            return Some(PathBuf::from(home).join(".cache").join("kido").join("sha256"));
        }
    }
    Some(
        std::env::temp_dir().join(format!("kido-sha256-{}", unsafe { libc::geteuid() })),
    )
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
    let path = dir.join(format!("{tag}-{:016x}-{:016x}.sha256", key.dev, key.ino));
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    if !f.metadata().ok()?.is_file() {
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
    if DirBuilder::new().recursive(true).mode(0o700).create(dir).is_err() {
        return;
    }
    let final_path = dir.join(format!("{tag}-{:016x}-{:016x}.sha256", key.dev, key.ino));
    let seq = SPILL_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!(
        ".tmp-{tag}-{:016x}-{:016x}-{}-{seq}",
        key.dev,
        key.ino,
        std::process::id()
    ));
    let Ok(f) = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(&tmp_path)
    else {
        return;
    };
    let line = format!(
        "{tag} {} {} {} {}\n",
        key.size,
        key.mtime,
        key.mtime_ns,
        sha256_hex(digest)
    );
    if write_all_at_retry(&f, line.as_bytes(), 0).is_ok() {
        drop(f);
        if std::fs::rename(&tmp_path, &final_path).is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
    } else {
        drop(f);
        let _ = std::fs::remove_file(&tmp_path);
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

pub fn sha256_file_cached(file: &File, use_cache: bool) -> Result<[u8; 32], String> {
    if !use_cache {
        advise_nocache_strict(file);
        let res = sha256_file(file);
        advise_dontneed_strict(file);
        return res;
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
    file: File,
    len: u64,
    sha256: Option<[u8; 32]>,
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
        let direct = isolation == IsolationProfile::Strict;
        let (file, len) = open_regular_nofollow(path, false, direct, "disk base")?;
        if len < SECTOR_SIZE {
            return Err(format!("disk base '{}' too small ({len} bytes)", path.display()));
        }
        let mut reader = Self {
            file,
            len,
            sha256: None,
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

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn cached_sha256(&self) -> Option<[u8; 32]> {
        self.sha256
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
        if let Some(cached) = self.sha256 {
            return Ok(cached);
        }
        let use_cache = self.isolation != IsolationProfile::Strict;
        let digest = if self.isolation == IsolationProfile::Strict {
            // Hash the already-opened FD directly with 4 KiB-aligned reads (zero path-reopen TOCTOU
            // and full O_DIRECT compatibility on Linux + F_NOCACHE on macOS).
            advise_nocache_strict(&self.file);
            let res = sha256_file_aligned_direct(&self.file, self.len);
            advise_dontneed_strict(&self.file);
            res?
        } else {
            sha256_file_cached(&self.file, use_cache)?
        };
        self.sha256 = Some(digest);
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
        if self.isolation == IsolationProfile::Strict {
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
        if self.isolation == IsolationProfile::Standard {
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
    if file_len == 0 {
        return Ok(Sha256::new().finalize());
    }
    let mut h = Sha256::new();
    let num_pages = SHA256_IO_CHUNK / COW_BLOCK_SIZE_USIZE;
    let mut pages = vec![AlignedBlock([0u8; COW_BLOCK_SIZE_USIZE]); num_pages];
    let buf: &mut [u8] = unsafe {
        std::slice::from_raw_parts_mut(pages.as_mut_ptr().cast::<u8>(), SHA256_IO_CHUNK)
    };
    let mut off = 0u64;
    while off < file_len {
        let remain = (file_len - off) as usize;
        let req_len = remain.min(buf.len()).div_ceil(COW_BLOCK_SIZE_USIZE) * COW_BLOCK_SIZE_USIZE;
        match file.read_at(&mut buf[..req_len], off) {
            Ok(0) => {
                return Err(format!("unexpected EOF hashing base disk at offset {off}"));
            }
            Ok(n) => {
                let take = n.min(remain);
                h.update(&buf[..take]);
                off += take as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("hash base disk at offset {off}: {e}")),
        }
    }
    Ok(h.finalize())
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
}

impl SpillStore {
    pub fn create(spill_dir: &Path, isolation: IsolationProfile) -> Result<Self, CowError> {
        let cipher = if isolation == IsolationProfile::Strict {
            Some(Aes256Xts::generate_ephemeral().map_err(|_| CowError::Io(libc::EIO))?)
        } else {
            None
        };
        let file = open_unlinked_spill_file(spill_dir)?;
        Ok(Self {
            file,
            cipher,
            next_slot: 0,
            free_slots: Vec::new(),
        })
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

    pub fn release_slot(&mut self, slot: u64) {
        let _ = punch_hole_range(&self.file, slot * COW_BLOCK_SIZE, COW_BLOCK_SIZE);
        self.free_slots.push(slot);
    }

    pub fn write_slot(
        &self,
        slot: u64,
        block_idx: u64,
        plain: &[u8; COW_BLOCK_SIZE_USIZE],
    ) -> Result<(), CowError> {
        if let Some(ref cipher) = self.cipher {
            let mut enc = *plain;
            cipher.encrypt_unit(block_idx, &mut enc);
            let res = write_all_at_retry(&self.file, &enc, slot * COW_BLOCK_SIZE);
            zeroize_bytes(&mut enc);
            res
        } else {
            write_all_at_retry(&self.file, plain, slot * COW_BLOCK_SIZE)
        }
    }

    pub fn read_slot(
        &self,
        slot: u64,
        block_idx: u64,
        dst: &mut [u8; COW_BLOCK_SIZE_USIZE],
    ) -> Result<(), CowError> {
        read_exact_at_retry(&self.file, slot * COW_BLOCK_SIZE, dst)?;
        if let Some(ref cipher) = self.cipher {
            cipher.decrypt_unit(block_idx, dst);
        }
        Ok(())
    }
}

pub fn open_unlinked_spill_file(dir: &Path) -> Result<File, CowError> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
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
                let _ = std::fs::remove_file(&cand);
                return Ok(file);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(CowError::Io(e.raw_os_error().unwrap_or(libc::EIO))),
        }
    }
    Err(CowError::Io(libc::EIO))
}
