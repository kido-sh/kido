//! Shared RAII atomic file publication and path-aliasing protection.
//!
//! Guarantees that temporary sibling files (`0o600`, `O_NOFOLLOW | O_EXCL | O_CLOEXEC`)
//! are zeroed and unlinked on any error or unwind BEFORE `renameat`, while NEVER
//! truncating or unlinking a committed destination inode after `renameat` succeeds
//! (even if a post-rename `sync_dir_fd` fails).

#![allow(clippy::unnecessary_cast)]

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::unix::io::{AsRawFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::cow_io::{
    open_dir_nofollow, open_file_in_dir_nofollow, sync_all_retry, sync_dir_fd,
};

const MAX_PLAIN_FILENAME_BYTES: usize = 255;
static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Snapshot of a regular file's size and modification timestamp for concurrent-mutation checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileSnapshotStamp {
    pub dev: u64,
    pub ino: u64,
    pub len: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
}

/// Canonical parent-directory + filename + optional inode key for alias detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilePathKey {
    pub dir_dev: u64,
    pub dir_ino: u64,
    pub file_name: String,
    pub file_id: Option<(u64, u64)>,
}

fn validate_plain_name(name: &str, label: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > MAX_PLAIN_FILENAME_BYTES
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(format!("invalid {label} filename '{name}'"));
    }
    Ok(())
}

fn split_parent_and_name<'a>(path: &'a Path, label: &str) -> Result<(&'a Path, String), String> {
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("invalid {label} path '{}'", path.display()))?;
    validate_plain_name(fname, label)?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    Ok((parent, fname.to_string()))
}

fn fstat_fd(fd: libc::c_int, label: &str) -> Result<libc::stat, String> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `st` is a valid out-pointer to `libc::stat`.
    let rc = unsafe { libc::fstat(fd, &mut st) };
    if rc != 0 {
        return Err(format!("fstat {label}: {}", io::Error::last_os_error()));
    }
    Ok(st)
}

fn fstatat_optional(dir_fd: libc::c_int, c_name: &CString) -> Result<Option<(u64, u64)>, String> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `c_name` is NUL-terminated and `st` is a valid out-pointer.
    let rc = unsafe { libc::fstatat(dir_fd, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if rc == 0 {
        Ok(Some((st.st_dev as u64, st.st_ino as u64)))
    } else {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            Ok(None)
        } else {
            Err(format!("fstatat destination: {err}"))
        }
    }
}

/// Captures `(dev, ino, len, mtime_sec, mtime_nsec)` from an already-open file descriptor.
pub fn stat_open_file_stamp(file: &File, label: &str) -> Result<FileSnapshotStamp, String> {
    let st = fstat_fd(file.as_raw_fd(), label)?;
    Ok(FileSnapshotStamp {
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        len: st.st_size.max(0) as u64,
        mtime_sec: st.st_mtime as i64,
        mtime_nsec: st.st_mtime_nsec as i64,
    })
}

/// Resolves an input file's parent-directory identity, basename, and open-FD inode
/// for fail-closed input/output alias detection.
pub fn probe_input_key(path: &Path, open_file: &File, label: &str) -> Result<FilePathKey, String> {
    let (parent, file_name) = split_parent_and_name(path, label)?;
    let parent_fd = open_dir_nofollow(parent, label)?;
    let dir_st = fstat_fd(parent_fd.as_raw_fd(), label)?;
    let file_st = fstat_fd(open_file.as_raw_fd(), label)?;
    Ok(FilePathKey {
        dir_dev: dir_st.st_dev as u64,
        dir_ino: dir_st.st_ino as u64,
        file_name,
        file_id: Some((file_st.st_dev as u64, file_st.st_ino as u64)),
    })
}

/// Validated destination directory FD + filename ready for alias checking and temp-file staging.
pub struct AtomicTarget {
    parent_fd: OwnedFd,
    parent_dev: u64,
    parent_ino: u64,
    dst_name: String,
    c_dst: CString,
    dst_display: String,
    label: String,
    existing_file_id: Option<(u64, u64)>,
}

impl AtomicTarget {
    /// Opens the destination parent directory without following symlinks and records its
    /// `(st_dev, st_ino, filename)` identity plus any existing target inode.
    pub fn open(dst_path: &Path, label: &str) -> Result<Self, String> {
        let (parent, dst_name) = split_parent_and_name(dst_path, label)?;
        let parent_fd = open_dir_nofollow(parent, label)?;
        let dir_st = fstat_fd(parent_fd.as_raw_fd(), label)?;
        let c_dst =
            CString::new(dst_name.as_bytes()).map_err(|_| format!("invalid NUL in {label} name"))?;
        let existing_file_id = fstatat_optional(parent_fd.as_raw_fd(), &c_dst)?;
        Ok(Self {
            parent_fd,
            parent_dev: dir_st.st_dev as u64,
            parent_ino: dir_st.st_ino as u64,
            dst_name,
            c_dst,
            dst_display: dst_path.display().to_string(),
            label: label.to_string(),
            existing_file_id,
        })
    }

    /// Returns `true` if committing this target would overwrite `input` (same directory entry
    /// or hardlink to the same existing inode).
    pub fn aliases_input(&self, input: &FilePathKey) -> bool {
        if self.parent_dev == input.dir_dev
            && self.parent_ino == input.dir_ino
            && self.dst_name == input.file_name
        {
            return true;
        }
        matches!((self.existing_file_id, input.file_id), (Some(a), Some(b)) if a == b)
    }

    /// Returns `true` if two output targets resolve to the same directory entry or existing inode.
    pub fn aliases_target(&self, other: &Self) -> bool {
        if self.parent_dev == other.parent_dev
            && self.parent_ino == other.parent_ino
            && self.dst_name == other.dst_name
        {
            return true;
        }
        matches!((self.existing_file_id, other.existing_file_id), (Some(a), Some(b)) if a == b)
    }

    /// Creates an armed RAII sibling temporary file (`0o600`, `O_NOFOLLOW | O_EXCL | O_CLOEXEC`).
    pub fn create_temp(self, tmp_prefix: &str) -> Result<AtomicTempFile, String> {
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".kido-{tmp_prefix}.tmp.{}.{seq}", std::process::id());
        let c_tmp = CString::new(tmp_name.as_bytes())
            .map_err(|_| format!("invalid NUL in {} temp", self.label))?;
        let file = open_file_in_dir_nofollow(
            self.parent_fd.as_raw_fd(),
            &tmp_name,
            true,
            true,
            false,
            0o600,
        )
        .map_err(|e| format!("create {} temp '{tmp_name}': {e}", self.label))?;
        Ok(AtomicTempFile {
            parent_fd: self.parent_fd,
            c_tmp,
            c_dst: self.c_dst,
            dst_display: self.dst_display,
            label: self.label,
            file: Some(file),
            committed: false,
        })
    }
}

/// Armed RAII sibling temporary file that truncates and unlinks itself on drop
/// unless `renameat` has already succeeded.
pub struct AtomicTempFile {
    parent_fd: OwnedFd,
    c_tmp: CString,
    c_dst: CString,
    dst_display: String,
    label: String,
    file: Option<File>,
    committed: bool,
}

impl AtomicTempFile {
    #[inline]
    pub fn file(&self) -> &File {
        self.file
            .as_ref()
            .expect("AtomicTempFile FD accessed after commit")
    }

    /// Flushes data and metadata for the staged temporary file before commit.
    pub fn sync_file(&self) -> Result<(), String> {
        sync_all_retry(self.file()).map_err(|e| format!("sync {}: {e}", self.label))
    }

    /// Atomically publishes the temporary file via `renameat`, immediately disarming
    /// cleanup upon `renameat == 0` so a subsequent `sync_dir_fd` failure can never
    /// truncate or unlink the committed destination file.
    pub fn commit(self, sync_dir: bool) -> Result<(), String> {
        self.commit_with_dir_sync(|fd| {
            if sync_dir {
                sync_dir_fd(fd).map_err(|e| e.to_string())
            } else {
                Ok(())
            }
        })
    }

    pub(crate) fn commit_with_dir_sync<S>(mut self, sync_dir_fn: S) -> Result<(), String>
    where
        S: FnOnce(libc::c_int) -> Result<(), String>,
    {
        // SAFETY: `parent_fd` is a valid directory FD and both CStrings are NUL-terminated.
        let rc = unsafe {
            libc::renameat(
                self.parent_fd.as_raw_fd(),
                self.c_tmp.as_ptr(),
                self.parent_fd.as_raw_fd(),
                self.c_dst.as_ptr(),
            )
        };
        if rc != 0 {
            return Err(format!(
                "rename {} '{}': {}",
                self.label,
                self.dst_display,
                io::Error::last_os_error()
            ));
        }
        // Disarm immediately on rename success and release the open FD before directory fsync.
        self.committed = true;
        drop(self.file.take());
        sync_dir_fn(self.parent_fd.as_raw_fd())
            .map_err(|e| format!("sync {} dir: {e}", self.label))
    }
}

impl Drop for AtomicTempFile {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        if let Some(f) = self.file.take() {
            let _ = f.set_len(0);
            drop(f);
        }
        // SAFETY: `parent_fd` is open and `c_tmp` is NUL-terminated.
        unsafe {
            libc::unlinkat(self.parent_fd.as_raw_fd(), self.c_tmp.as_ptr(), 0);
        }
    }
}

/// Runs `f` against an armed RAII sibling temp file (`0o600`, `O_NOFOLLOW | O_EXCL`) and
/// atomically publishes it via `renameat` + `sync_dir_fd`, cleaning up on error or unwind
/// without ever touching the destination inode after a successful rename.
pub fn with_atomic_output_file<T, F>(
    dst_path: &Path,
    label: &str,
    tmp_prefix: &str,
    f: F,
) -> Result<T, String>
where
    F: FnOnce(&File) -> Result<T, String>,
{
    let target = AtomicTarget::open(dst_path, label)?;
    let tmp = target.create_temp(tmp_prefix)?;
    let val = f(tmp.file())?;
    tmp.commit(true)?;
    Ok(val)
}
