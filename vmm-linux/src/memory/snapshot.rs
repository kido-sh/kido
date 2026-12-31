use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Component, Path, PathBuf};

use super::dirty::{query_page_states, PageState};
use super::weave::{
    build_ram_weave_manifest, is_valid_weave_ancestor_path, RamWeaveAncestor, RamWeaveManifest,
    RAM_WEAVE_FILE_NAME,
};
use kido_vmm::snapshot_codec::zero_scan::is_all_zero;

use super::{
    advise_file_dontneed, advise_file_nocache, host_page_size, pread_exact_fd,
    stat_raw_fd, FileIdentity, GuestMemory, RamBackingKind, ZeroizeBuf,
};

const MAX_WRITE_BATCH: usize = 2 * 1024 * 1024;

#[cfg(target_os = "linux")]
const LINUX_FICLONE: libc::c_ulong = 0x4004_9409;
#[cfg(target_os = "linux")]
const RENAME_NOREPLACE: libc::c_uint = 1;

#[cfg(target_os = "macos")]
const MAC_F_PUNCHHOLE: libc::c_int = 99;
#[cfg(target_os = "macos")]
const MAC_RENAME_EXCL: libc::c_uint = 0x0000_0004;
#[cfg(target_os = "macos")]
const CLONE_NOFOLLOW_OWNER: u32 = 0x0001 | 0x0002;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaveRamStats {
    pub nonzero_pages: u64,
    pub used_reflink: bool,
    pub pages_written: u64,
    pub pages_punched: u64,
}


impl GuestMemory {
    /// Saves guest RAM as a sparse file, skipping all-zero host pages.
    /// Writes to a sibling `.tmp` file anchored to `dir_fd`, `fsync`s, and
    /// atomically renames into `path` without overwriting existing files.
    /// Caller must ensure all vCPUs and DMA writers are paused.
    /// Returns the number of non-zero host pages written.
    #[allow(dead_code)]
    pub fn save_sparse(&self, path: &Path) -> Result<u64, String> {
        self.save_sparse_with_sync(path, true)
    }

    pub fn save_sparse_with_sync(&self, path: &Path, sync: bool) -> Result<u64, String> {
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
        #[cfg(target_os = "linux")]
        let memfd_data_bitmap: Option<Vec<u8>> = if self.backing_kind == RamBackingKind::SharedMemfd
        {
            self.shared_memfd_raw_fd()
                .map(|fd| build_data_page_bitmap(fd, self.len, page).0)
        } else {
            None
        };
        #[cfg(not(target_os = "linux"))]
        let memfd_data_bitmap: Option<Vec<u8>> = None;
        let base_ptr = self.ptr.as_ptr();
        let mut nonzero_pages = 0u64;
        let mut run_start: Option<usize> = None;
        let mut page_idx = 0usize;

        while page_idx < total_pages {
            if memfd_data_bitmap
                .as_ref()
                .is_some_and(|bm| !bitmap_get(bm, page_idx))
            {
                if let Some(s) = run_start.take() {
                    write_mem_run(&file, base_ptr, s, page_idx, page, &tmp_path)?;
                }
                page_idx += 1;
                continue;
            }
            let off = page_idx * page;
            let slice = unsafe { std::slice::from_raw_parts(base_ptr.add(off), page) };
            if !is_all_zero(slice) {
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
        if sync {
            file.sync_data()
                .map_err(|e| format!("sync snapshot RAM '{}': {e}", tmp_path.display()))?;
        }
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
    #[allow(dead_code)]
    pub fn save_snapshot_ram(
        &self,
        dst_path: &Path,
        parent_ram: Option<(&Path, Option<FileIdentity>)>,
    ) -> Result<u64, String> {
        self.save_snapshot_ram_with_sync(dst_path, parent_ram, true)
    }

    pub fn save_snapshot_ram_with_sync(
        &self,
        dst_path: &Path,
        parent_ram: Option<(&Path, Option<FileIdentity>)>,
        sync: bool,
    ) -> Result<u64, String> {
        Ok(self
            .save_snapshot_ram_stats_with_sync(dst_path, parent_ram, sync)?
            .nonzero_pages)
    }

    #[allow(dead_code)]
    pub fn save_snapshot_ram_stats(
        &self,
        dst_path: &Path,
        parent_ram: Option<(&Path, Option<FileIdentity>)>,
    ) -> Result<SaveRamStats, String> {
        self.save_snapshot_ram_stats_with_sync(dst_path, parent_ram, true)
    }

    pub fn save_snapshot_ram_stats_with_sync(
        &self,
        dst_path: &Path,
        parent_ram: Option<(&Path, Option<FileIdentity>)>,
        sync: bool,
    ) -> Result<SaveRamStats, String> {
        if !self.strict {
            if let Some((parent_path, expected_id)) = parent_ram {
                if let Some(stats) =
                    self.try_save_incremental(dst_path, parent_path, expected_id, sync)?
                {
                    return Ok(stats);
                }
            }
        }
        let nonzero_pages = self.save_sparse_with_sync(dst_path, sync)?;
        if let Some(dst_dir) = dst_path.parent() {
            let _ = std::fs::remove_file(dst_dir.join(RAM_WEAVE_FILE_NAME));
        }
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
        sync: bool,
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
            if parent_id != exp {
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
        // Never assume unmapped PTEs in SharedMemfd are zero: GPU udmabuf writes or
        // host page reclaim can leave non-zero data in the memfd page cache without a
        // present VMM PTE. Instead, query SEEK_DATA/SEEK_HOLE on the memfd so untouched
        // holes are skipped without faulting shmem pages into the page cache.
        #[cfg(target_os = "linux")]
        let memfd_data_bitmap: Option<Vec<u8>> = if self.backing_kind == RamBackingKind::SharedMemfd
        {
            self.shared_memfd_raw_fd()
                .map(|fd| build_data_page_bitmap(fd, self.len, page).0)
        } else {
            None
        };
        #[cfg(not(target_os = "linux"))]
        let memfd_data_bitmap: Option<Vec<u8>> = None;
        let page_states = if self.backing_kind == RamBackingKind::SharedMemfd {
            None
        } else {
            query_page_states(self.ptr.as_ptr(), total_pages, page)
        };

        let same_backing = self.backing_kind == RamBackingKind::FileBacked
            && self.backing_file == Some(parent_id);
        let is_anon = self.backing_kind == RamBackingKind::Anonymous;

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
            let is_memfd_hole = memfd_data_bitmap
                .as_ref()
                .is_some_and(|bm| !bitmap_get(bm, page_idx));

            if same_backing
                && matches!(state, PageState::Untouched | PageState::CleanExternal)
            {
                if let Some(s) = run_start.take() {
                    write_mem_run(&tmp_file, base_ptr, s, page_idx, page, &tmp_path)?;
                }
                continue;
            }
            if ((is_anon && state == PageState::Untouched) || is_memfd_hole) && !parent_has_data {
                if let Some(s) = run_start.take() {
                    write_mem_run(&tmp_file, base_ptr, s, page_idx, page, &tmp_path)?;
                }
                continue;
            }

            let off = page_idx * page;
            if ((is_anon && state == PageState::Untouched) || is_memfd_hole) && parent_has_data {
                // Untouched anonymous page or shmem hole is guaranteed all-zero; avoid faulting.
                pread_exact_fd(parent_file.as_raw_fd(), &mut parent_page_buf.0, off as u64)?;
                if !is_all_zero(&parent_page_buf.0) {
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
            let mem_is_zero = is_all_zero(mem_slice);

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
                    if is_all_zero(&parent_page_buf.0) {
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

        if sync {
            tmp_file
                .sync_data()
                .map_err(|e| format!("sync snapshot RAM '{}': {e}", tmp_path.display()))?;
        }
        drop(tmp_file);
        rename_noreplace_at(dir_fd.as_raw_fd(), &c_tmp_name, &c_dst_name, dst_path)?;
        tmp_guard.disarm();

        // Persist ancestor extent manifest alongside non-strict incremental snapshots so
        // descendant/sibling forks share canonical ancestor page-cache frames (>= 2 MiB, <= 128 VMAs).
        let mut wrote_weave = false;
        if !self.strict {
            let abs_parent = if parent_path.is_absolute() {
                parent_path.to_path_buf()
            } else if let Ok(cwd) = std::env::current_dir() {
                cwd.join(parent_path)
            } else {
                parent_path.to_path_buf()
            };
            let canonical_parent = abs_parent
                .parent()
                .and_then(|d| {
                    std::fs::symlink_metadata(d)
                        .ok()
                        .filter(|m| !m.file_type().is_symlink() && m.is_dir())
                        .and_then(|_| std::fs::canonicalize(d).ok())
                })
                .and_then(|canon_d| abs_parent.file_name().map(|n| canon_d.join(n)))
                .unwrap_or(abs_parent);
            if is_valid_weave_ancestor_path(&canonical_parent) {
                let parent_weave = canonical_parent.parent().and_then(|d| {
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
                        path: canonical_parent,
                        dev: parent_id.dev,
                        ino: parent_id.ino,
                        len: parent_id.len,
                        mtime: parent_id.mtime,
                        mtime_nsec: parent_id.mtime_nsec,
                    },
                    parent_weave.as_ref(),
                );
                if !manifest.extents.is_empty() {
                    if let Some(dst_dir) = dst_path.parent() {
                        let weave_path = dst_dir.join(RAM_WEAVE_FILE_NAME);
                        let _ = std::fs::remove_file(&weave_path);
                        if let Err(e) = manifest.write_to_file_with_sync(&weave_path, sync) {
                            let _ = std::fs::remove_file(dst_path);
                            let _ = std::fs::remove_file(&weave_path);
                            return Err(e);
                        }
                        wrote_weave = true;
                    }
                }
            }
        }
        if !wrote_weave {
            if let Some(dst_dir) = dst_path.parent() {
                let _ = std::fs::remove_file(dst_dir.join(RAM_WEAVE_FILE_NAME));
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
}

pub(super) struct TmpFileGuard {
    dir_fd: RawFd,
    c_name: Option<CString>,
}

impl TmpFileGuard {
    pub(super) fn new(dir_fd: RawFd, c_name: CString) -> Self {
        Self {
            dir_fd,
            c_name: Some(c_name),
        }
    }

    pub(super) fn disarm(&mut self) {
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

pub(super) fn split_dst_and_tmp(dst_path: &Path) -> Result<(&Path, CString, CString, PathBuf), String> {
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

pub(super) fn rename_noreplace_at(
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

pub(super) fn open_dir_nofollow(dir: &Path) -> Result<OwnedFd, String> {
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
pub(super) fn bitmap_get(bitmap: &[u8], idx: usize) -> bool {
    (bitmap[idx / 8] & (1u8 << (idx & 7))) != 0
}

#[inline]
pub(super) fn bitmap_set(bitmap: &mut [u8], idx: usize) {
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
