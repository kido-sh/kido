use std::collections::{HashMap, VecDeque};
use std::ffi::CString;
use std::fs::{DirBuilder, File};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt};
use std::os::unix::io::{AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::cow_io::{
    advise_dontneed_strict, open_file_in_dir_nofollow, open_subdir_nofollow, read_exact_at_retry,
    sync_data_retry, write_all_at_retry, CowError, IsolationProfile, COW_BLOCK_SIZE,
    COW_BLOCK_SIZE_USIZE,
};
use crate::cow3::format::{
    PhysAddr, SegmentHeader, MAX_SEG_ID, SEG_FLAG_ENC, SEG_HDR_BYTES,
};
use crate::crypto::{zeroize_bytes, Aes256Xts};

#[repr(C, align(4096))]
#[derive(Clone, Copy)]
struct AlignedPage([u8; COW_BLOCK_SIZE_USIZE]);

struct AlignedPageBuf {
    pages: Vec<AlignedPage>,
    zeroize_on_drop: bool,
}

impl AlignedPageBuf {
    fn new(num_pages: usize, zeroize_on_drop: bool) -> Self {
        Self {
            pages: vec![AlignedPage([0u8; COW_BLOCK_SIZE_USIZE]); num_pages],
            zeroize_on_drop,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        let len = self.pages.len() * COW_BLOCK_SIZE_USIZE;
        unsafe { std::slice::from_raw_parts(self.pages.as_ptr().cast::<u8>(), len) }
    }

    fn as_bytes_mut(&mut self) -> &mut [u8] {
        let len = self.pages.len() * COW_BLOCK_SIZE_USIZE;
        unsafe { std::slice::from_raw_parts_mut(self.pages.as_mut_ptr().cast::<u8>(), len) }
    }
}

impl Drop for AlignedPageBuf {
    fn drop(&mut self) {
        if self.zeroize_on_drop {
            for p in &mut self.pages {
                zeroize_bytes(&mut p.0);
            }
        }
    }
}

#[derive(Debug, Default)]
pub struct SegmentIoCounters {
    pub phys_bytes_written: AtomicU64,
    pub phys_bytes_read: AtomicU64,
    pub seg_opens: AtomicU64,
    pub seg_evictions: AtomicU64,
}

pub struct SegmentStore {
    segs_dir: PathBuf,
    segs_dir_fd: OwnedFd,
    arena_uuid: [u8; 16],
    segment_max_bytes: u64,
    fd_lru_cap: usize,
    isolation: IsolationProfile,
    read_only: bool,
    cipher: Option<Aes256Xts>,
    open_ro: HashMap<u32, (File, u64)>,
    ro_lru: VecDeque<(u32, u64)>,
    lru_tick: u64,
    active_seg_id: u32,
    active_file: Option<File>,
    active_tail: u64,
    next_seg_id: u32,
    counters: SegmentIoCounters,
}

impl SegmentStore {
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        arena_dir_fd: RawFd,
        segs_dir: PathBuf,
        segs_subdir_name: &str,
        arena_uuid: [u8; 16],
        segment_max_bytes: u64,
        fd_lru_cap: usize,
        isolation: IsolationProfile,
        read_only: bool,
        cipher: Option<Aes256Xts>,
        manifest_next_seg_id: u32,
        manifest_active_seg_id: u32,
        manifest_active_tail: u64,
    ) -> Result<Self, String> {
        Self::open_inner(
            arena_dir_fd,
            segs_dir,
            segs_subdir_name,
            arena_uuid,
            segment_max_bytes,
            fd_lru_cap,
            isolation,
            read_only,
            false,
            cipher,
            manifest_next_seg_id,
            manifest_active_seg_id,
            manifest_active_tail,
        )
    }

    /// Opens a read-only segment store with strict `O_DIRECT`/`F_NOCACHE`/`FADV_DONTNEED`
    /// isolation over an unencrypted standard parent arena (never writable).
    #[allow(clippy::too_many_arguments)]
    pub fn open_ro_strict_over_standard(
        arena_dir_fd: RawFd,
        segs_dir: PathBuf,
        segs_subdir_name: &str,
        arena_uuid: [u8; 16],
        segment_max_bytes: u64,
        fd_lru_cap: usize,
        isolation: IsolationProfile,
        manifest_next_seg_id: u32,
        manifest_active_seg_id: u32,
        manifest_active_tail: u64,
    ) -> Result<Self, String> {
        Self::open_inner(
            arena_dir_fd,
            segs_dir,
            segs_subdir_name,
            arena_uuid,
            segment_max_bytes,
            fd_lru_cap,
            isolation,
            true,
            true,
            None,
            manifest_next_seg_id,
            manifest_active_seg_id,
            manifest_active_tail,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn open_inner(
        arena_dir_fd: RawFd,
        segs_dir: PathBuf,
        segs_subdir_name: &str,
        arena_uuid: [u8; 16],
        segment_max_bytes: u64,
        fd_lru_cap: usize,
        isolation: IsolationProfile,
        read_only: bool,
        allow_unencrypted_ro_strict: bool,
        cipher: Option<Aes256Xts>,
        manifest_next_seg_id: u32,
        manifest_active_seg_id: u32,
        manifest_active_tail: u64,
    ) -> Result<Self, String> {
        let valid_cipher =
            if allow_unencrypted_ro_strict && read_only && isolation.is_hardened() {
                cipher.is_none()
            } else {
                isolation.is_hardened() == cipher.is_some()
            };
        if !valid_cipher {
            return Err("KIDOCOW3 segment store cipher/isolation invariant mismatch".to_string());
        }
        if !read_only {
            let _ = DirBuilder::new().mode(0o700).create(&segs_dir);
        }
        let segs_dir_fd = open_subdir_nofollow(arena_dir_fd, segs_subdir_name, "KIDOCOW3 segs")?;

        let mut store = Self {
            segs_dir,
            segs_dir_fd,
            arena_uuid,
            segment_max_bytes,
            fd_lru_cap: fd_lru_cap.max(1),
            isolation,
            read_only,
            cipher,
            open_ro: HashMap::new(),
            ro_lru: VecDeque::new(),
            lru_tick: 0,
            active_seg_id: 0,
            active_file: None,
            active_tail: 0,
            next_seg_id: manifest_next_seg_id.max(1),
            counters: SegmentIoCounters::default(),
        };

        // Read-only opens (e.g., shared-arena ephemeral forks) never allocate new segment IDs
        // or append to an active segment, so skip the O(N) directory scan of segs/ and open
        // only manifest-referenced segments lazily via get_or_open_ro (which validates headers).
        if !read_only {
            let existing = store
                .scan_existing_segments()
                .map_err(|e| format!("scan segments dir: {e}"))?;
            let mut max_on_disk: u32 = 0;
            let mut active_on_disk_len: Option<u64> = None;
            for (sid, len) in existing {
                if sid > max_on_disk {
                    max_on_disk = sid;
                }
                if sid == manifest_active_seg_id {
                    active_on_disk_len = Some(len);
                }
            }
            if max_on_disk >= store.next_seg_id {
                let next = max_on_disk
                    .checked_add(1)
                    .filter(|&v| v <= MAX_SEG_ID)
                    .ok_or_else(|| "KIDOCOW3 segment ID space exhausted".to_string())?;
                store.next_seg_id = next;
            }

            // Under hardened isolation, always rotate to a fresh segment ID on reopen so
            // no power-loss pre-allocated data page can ever reuse an AES-256-XTS tweak.
            if isolation == IsolationProfile::Standard && manifest_active_seg_id > 0 {
                if let Some(len) = active_on_disk_len {
                    if len == manifest_active_tail
                        && len >= SEG_HDR_BYTES as u64
                        && len.is_multiple_of(COW_BLOCK_SIZE)
                        && len < segment_max_bytes
                    {
                        let name = Self::segment_name(manifest_active_seg_id);
                        let file = open_file_in_dir_nofollow(
                            store.segs_dir_fd.as_raw_fd(),
                            &name,
                            true,
                            false,
                            false,
                            0o600,
                        )
                        .map_err(|e| format!("open active segment {manifest_active_seg_id}: {e}"))?;
                        store
                            .verify_segment_header(&file, manifest_active_seg_id)
                            .map_err(|e| {
                                format!("verify active segment {manifest_active_seg_id}: {e}")
                            })?;
                        store.active_seg_id = manifest_active_seg_id;
                        store.active_file = Some(file);
                        store.active_tail = len;
                    }
                }
            }
        }
        Ok(store)
    }

    pub fn segs_dir(&self) -> &Path {
        &self.segs_dir
    }

    pub fn segment_name(seg_id: u32) -> String {
        format!("seg-{seg_id:08x}.kc3")
    }

    pub fn segment_path(&self, seg_id: u32) -> PathBuf {
        self.segs_dir.join(Self::segment_name(seg_id))
    }

    pub fn next_seg_id(&self) -> u32 {
        self.next_seg_id
    }

    pub fn active_seg_id(&self) -> u32 {
        self.active_seg_id
    }

    pub fn active_tail(&self) -> u64 {
        self.active_tail
    }

    pub fn fd_lru_cap(&self) -> usize {
        self.fd_lru_cap
    }

    pub fn open_ro_fd_count(&self) -> usize {
        self.open_ro.len()
    }

    pub fn open_total_fd_count(&self) -> usize {
        self.open_ro.len() + usize::from(self.active_file.is_some())
    }

    pub fn phys_bytes_written(&self) -> u64 {
        self.counters.phys_bytes_written.load(Ordering::Relaxed)
    }

    pub fn phys_bytes_read(&self) -> u64 {
        self.counters.phys_bytes_read.load(Ordering::Relaxed)
    }

    pub fn seg_opens(&self) -> u64 {
        self.counters.seg_opens.load(Ordering::Relaxed)
    }

    pub fn seg_evictions(&self) -> u64 {
        self.counters.seg_evictions.load(Ordering::Relaxed)
    }

    pub fn reset_counters(&self) {
        self.counters.phys_bytes_written.store(0, Ordering::Relaxed);
        self.counters.phys_bytes_read.store(0, Ordering::Relaxed);
        self.counters.seg_opens.store(0, Ordering::Relaxed);
        self.counters.seg_evictions.store(0, Ordering::Relaxed);
    }

    #[inline]
    fn xts_tweak(seg_id: u32, byte_off: u64) -> u64 {
        let page_idx = byte_off / COW_BLOCK_SIZE;
        ((seg_id as u64) << 32) | (page_idx & 0xffff_ffff)
    }

    fn sync_segs_dir_fd(&self) -> Result<(), CowError> {
        loop {
            let rc = unsafe { libc::fsync(self.segs_dir_fd.as_raw_fd()) };
            if rc == 0 {
                return Ok(());
            }
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
            if errno == libc::EINTR {
                continue;
            }
            if errno == libc::EINVAL || errno == libc::EROFS {
                return Ok(());
            }
            return Err(CowError::Io(errno));
        }
    }

    fn unlink_in_segs_dir(&self, name: &str) -> Result<(), CowError> {
        let c_name = CString::new(name.as_bytes()).map_err(|_| CowError::InvalidFormat)?;
        let rc = unsafe { libc::unlinkat(self.segs_dir_fd.as_raw_fd(), c_name.as_ptr(), 0) };
        if rc == 0 {
            return Ok(());
        }
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
        if errno == libc::ENOENT {
            return Ok(());
        }
        Err(CowError::Io(errno))
    }

    fn verify_segment_header(&self, file: &File, expected_seg_id: u32) -> Result<SegmentHeader, CowError> {
        let mut raw = AlignedPageBuf::new(1, false);
        read_exact_aligned(file, 0, raw.as_bytes_mut())?;
        let hdr_arr: &[u8; SEG_HDR_BYTES] = raw.as_bytes().try_into().unwrap();
        let hdr = SegmentHeader::decode(hdr_arr)?;
        if hdr.seg_id != expected_seg_id || hdr.arena_uuid != self.arena_uuid {
            return Err(CowError::InvalidFormat);
        }
        let want_enc = self.cipher.is_some();
        let got_enc = (hdr.flags & SEG_FLAG_ENC) != 0;
        if want_enc != got_enc {
            return Err(CowError::InvalidFormat);
        }
        Ok(hdr)
    }

    fn rotate_active_segment(&mut self) -> Result<(), CowError> {
        if self.read_only {
            return Err(CowError::ReadOnly);
        }
        if let Some(prev) = self.active_file.take() {
            sync_data_retry(&prev)?;
            if self.isolation.uses_direct_io() {
                advise_dontneed_strict(&prev);
            }
        }
        let seg_id = self.next_seg_id;
        if seg_id == 0 || seg_id > MAX_SEG_ID {
            return Err(CowError::NoSpace);
        }
        self.next_seg_id = seg_id.checked_add(1).ok_or(CowError::NoSpace)?;

        let name = Self::segment_name(seg_id);
        let direct = self.isolation.uses_direct_io();
        let file = open_file_in_dir_nofollow(
            self.segs_dir_fd.as_raw_fd(),
            &name,
            true,
            true,
            direct,
            0o600,
        )?;
        let flags = if self.cipher.is_some() {
            SEG_FLAG_ENC
        } else {
            0
        };
        let hdr = SegmentHeader {
            seg_id,
            arena_uuid: self.arena_uuid,
            flags,
        };
        // Write from 4 KiB-aligned buffer for O_DIRECT compatibility on Linux.
        let mut hdr_buf = AlignedPageBuf::new(1, false);
        hdr_buf.as_bytes_mut().copy_from_slice(&hdr.encode());
        if let Err(e) = write_all_at_retry(&file, hdr_buf.as_bytes(), 0) {
            drop(file);
            let _ = self.unlink_in_segs_dir(&name);
            return Err(e);
        }
        if let Err(e) = sync_data_retry(&file) {
            drop(file);
            let _ = self.unlink_in_segs_dir(&name);
            return Err(e);
        }
        self.sync_segs_dir_fd()?;
        self.counters
            .phys_bytes_written
            .fetch_add(SEG_HDR_BYTES as u64, Ordering::Relaxed);
        self.active_seg_id = seg_id;
        self.active_file = Some(file);
        self.active_tail = SEG_HDR_BYTES as u64;
        Ok(())
    }

    pub fn seal_active(&mut self) -> Result<(), CowError> {
        if let Some(prev) = self.active_file.take() {
            sync_data_retry(&prev)?;
            if self.isolation.uses_direct_io() {
                advise_dontneed_strict(&prev);
            }
        }
        self.active_seg_id = 0;
        self.active_tail = 0;
        Ok(())
    }

    /// Appends a 4 KiB-aligned payload (`plain_pages`) to the active segment,
    /// rotating cleanly if it would exceed `segment_max_bytes`.
    pub fn append_pages(&mut self, plain_pages: &[u8]) -> Result<u64, CowError> {
        if self.read_only {
            return Err(CowError::ReadOnly);
        }
        if plain_pages.is_empty() || !(plain_pages.len() as u64).is_multiple_of(COW_BLOCK_SIZE) {
            return Err(CowError::InvalidFormat);
        }
        let len = plain_pages.len() as u64;
        let max_payload = self
            .segment_max_bytes
            .saturating_sub(SEG_HDR_BYTES as u64);
        if len > max_payload {
            return Err(CowError::InvalidFormat);
        }
        if self.active_file.is_none()
            || self
                .active_tail
                .checked_add(len)
                .is_none_or(|end| end > self.segment_max_bytes)
        {
            self.rotate_active_segment()?;
        }

        let seg_id = self.active_seg_id;
        let write_off = self.active_tail;
        let write_res = {
            let file = self.active_file.as_ref().ok_or(CowError::Io(libc::EIO))?;
            if let Some(ref cipher) = self.cipher {
                let num_pages = plain_pages.len() / COW_BLOCK_SIZE_USIZE;
                let mut enc = AlignedPageBuf::new(num_pages, true);
                enc.as_bytes_mut().copy_from_slice(plain_pages);
                for (i, page) in enc.pages.iter_mut().enumerate() {
                    let page_off = write_off + (i as u64) * COW_BLOCK_SIZE;
                    cipher.encrypt_unit(Self::xts_tweak(seg_id, page_off), &mut page.0);
                }
                write_all_at_retry(file, enc.as_bytes(), write_off)
            } else {
                write_all_at_retry(file, plain_pages, write_off)
            }
        };
        if let Err(e) = write_res {
            // Abandon this active segment immediately on partial/failed write so no
            // offset or AES-256-XTS tweak in this segment can ever be reused.
            if let Some(prev) = self.active_file.take() {
                if self.isolation.uses_direct_io() {
                    advise_dontneed_strict(&prev);
                }
            }
            self.active_seg_id = 0;
            self.active_tail = 0;
            return Err(e);
        }
        self.active_tail += len;
        self.counters
            .phys_bytes_written
            .fetch_add(len, Ordering::Relaxed);
        PhysAddr::encode_alloc(seg_id, write_off)
    }

    pub fn sync_active(&self) -> Result<(), CowError> {
        if let Some(ref file) = self.active_file {
            sync_data_retry(file)?;
        }
        Ok(())
    }

    fn get_or_open_ro(&mut self, seg_id: u32) -> Result<&File, CowError> {
        if let Some((_, gen)) = self.open_ro.get_mut(&seg_id) {
            self.lru_tick = self.lru_tick.wrapping_add(1);
            *gen = self.lru_tick;
            self.ro_lru.push_back((seg_id, self.lru_tick));
            self.compact_ro_lru();
            return Ok(&self.open_ro.get(&seg_id).unwrap().0);
        }

        while self.open_ro.len() >= self.fd_lru_cap {
            if let Some((evict_id, evict_gen)) = self.ro_lru.pop_front() {
                let is_live =
                    matches!(self.open_ro.get(&evict_id), Some((_, g)) if *g == evict_gen);
                if is_live {
                    if let Some((f, _)) = self.open_ro.remove(&evict_id) {
                        if self.isolation.uses_direct_io() {
                            advise_dontneed_strict(&f);
                        }
                        self.counters.seg_evictions.fetch_add(1, Ordering::Relaxed);
                    }
                }
            } else {
                break;
            }
        }

        let name = Self::segment_name(seg_id);
        let direct = self.isolation.uses_direct_io();
        let file = open_file_in_dir_nofollow(
            self.segs_dir_fd.as_raw_fd(),
            &name,
            false,
            false,
            direct,
            0o600,
        )?;
        self.verify_segment_header(&file, seg_id)?;
        self.counters.seg_opens.fetch_add(1, Ordering::Relaxed);

        self.lru_tick = self.lru_tick.wrapping_add(1);
        let gen = self.lru_tick;
        self.open_ro.insert(seg_id, (file, gen));
        self.ro_lru.push_back((seg_id, gen));
        self.compact_ro_lru();
        Ok(&self.open_ro.get(&seg_id).unwrap().0)
    }

    fn compact_ro_lru(&mut self) {
        if self.ro_lru.len() > self.fd_lru_cap.saturating_mul(4).max(32) {
            let mut active: Vec<(u32, u64)> = self
                .open_ro
                .iter()
                .map(|(&k, &(_, g))| (k, g))
                .collect();
            active.sort_unstable_by_key(|&(_, g)| g);
            self.ro_lru.clear();
            self.ro_lru.extend(active);
        }
    }

    pub fn read_pages(&mut self, phys: u64, dst: &mut [u8]) -> Result<(), CowError> {
        let PhysAddr::Alloc { seg_id, byte_off } = PhysAddr::decode(phys)? else {
            return Err(CowError::InvalidFormat);
        };
        self.read_seg_pages(seg_id, byte_off, dst)
    }

    pub fn read_seg_pages(
        &mut self,
        seg_id: u32,
        byte_off: u64,
        dst: &mut [u8],
    ) -> Result<(), CowError> {
        if dst.is_empty()
            || !(dst.len() as u64).is_multiple_of(COW_BLOCK_SIZE)
            || !byte_off.is_multiple_of(COW_BLOCK_SIZE)
            || byte_off < SEG_HDR_BYTES as u64
            || byte_off
                .checked_add(dst.len() as u64)
                .is_none_or(|end| end > self.segment_max_bytes)
        {
            return Err(CowError::InvalidFormat);
        }
        let direct = self.isolation.uses_direct_io();
        let use_active = self.active_seg_id == seg_id && self.active_file.is_some();

        if direct {
            let num_pages = dst.len() / COW_BLOCK_SIZE_USIZE;
            let mut aligned = AlignedPageBuf::new(num_pages, true);
            if use_active {
                let file = self.active_file.as_ref().unwrap();
                read_exact_aligned(file, byte_off, aligned.as_bytes_mut())?;
            } else {
                let file = self.get_or_open_ro(seg_id)?;
                read_exact_aligned(file, byte_off, aligned.as_bytes_mut())?;
            }
            if let Some(ref cipher) = self.cipher {
                for (i, page) in aligned.pages.iter_mut().enumerate() {
                    let page_off = byte_off + (i as u64) * COW_BLOCK_SIZE;
                    cipher.decrypt_unit(Self::xts_tweak(seg_id, page_off), &mut page.0);
                }
            }
            dst.copy_from_slice(aligned.as_bytes());
        } else {
            if use_active {
                let file = self.active_file.as_ref().unwrap();
                read_exact_at_retry(file, byte_off, dst)?;
            } else {
                let file = self.get_or_open_ro(seg_id)?;
                read_exact_at_retry(file, byte_off, dst)?;
            }
            if let Some(ref cipher) = self.cipher {
                for (i, page) in dst.chunks_exact_mut(COW_BLOCK_SIZE_USIZE).enumerate() {
                    let page_off = byte_off + (i as u64) * COW_BLOCK_SIZE;
                    cipher.decrypt_unit(Self::xts_tweak(seg_id, page_off), page);
                }
            }
        }

        self.counters
            .phys_bytes_read
            .fetch_add(dst.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    pub fn scan_existing_segments(&self) -> Result<Vec<(u32, u64)>, CowError> {
        let mut out = Vec::new();
        let rd = match std::fs::read_dir(&self.segs_dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(CowError::Io(e.raw_os_error().unwrap_or(libc::EIO))),
        };
        for entry in rd {
            let entry = entry.map_err(|e| CowError::Io(e.raw_os_error().unwrap_or(libc::EIO)))?;
            let name = entry.file_name();
            let Some(s) = name.to_str() else {
                continue;
            };
            if let Some(hex) = s.strip_prefix("seg-").and_then(|r| r.strip_suffix(".kc3")) {
                if hex.len() == 8
                    && hex
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    if let Ok(seg_id) = u32::from_str_radix(hex, 16) {
                        if seg_id == 0 || seg_id > MAX_SEG_ID {
                            return Err(CowError::InvalidFormat);
                        }
                        if let Ok(meta) = std::fs::symlink_metadata(entry.path()) {
                            if meta.is_file() {
                                out.push((seg_id, meta.len()));
                            }
                        }
                    }
                }
            }
        }
        out.sort_unstable_by_key(|&(sid, _)| sid);
        Ok(out)
    }

    pub fn evict_ro(&mut self, seg_id: u32) {
        if let Some((f, _)) = self.open_ro.remove(&seg_id) {
            if self.isolation.uses_direct_io() {
                advise_dontneed_strict(&f);
            }
        }
    }

    pub fn unlink_segment(&mut self, seg_id: u32) -> Result<u64, CowError> {
        if self.read_only {
            return Err(CowError::ReadOnly);
        }
        if seg_id == 0 || seg_id > MAX_SEG_ID {
            return Err(CowError::InvalidFormat);
        }
        if seg_id == self.active_seg_id {
            return Err(CowError::Io(libc::EBUSY));
        }
        self.evict_ro(seg_id);
        let name = Self::segment_name(seg_id);
        let c_name = CString::new(name.as_bytes()).map_err(|_| CowError::InvalidFormat)?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::fstatat(
                self.segs_dir_fd.as_raw_fd(),
                c_name.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
            if errno == libc::ENOENT {
                return Ok(0);
            }
            return Err(CowError::Io(errno));
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(CowError::InvalidFormat);
        }
        let len = st.st_size.max(0) as u64;
        self.unlink_in_segs_dir(&name)?;
        let _ = self.sync_segs_dir_fd();
        Ok(len)
    }

    pub fn total_segment_bytes(&self) -> Result<u64, CowError> {
        let mut total = 0u64;
        for (_, len) in self.scan_existing_segments()? {
            total = total.saturating_add(len);
        }
        Ok(total)
    }

    pub fn total_allocated_disk_blocks_bytes(&self) -> Result<u64, CowError> {
        let mut total = 0u64;
        let rd = match std::fs::read_dir(&self.segs_dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(CowError::Io(e.raw_os_error().unwrap_or(libc::EIO))),
        };
        for entry in rd.flatten() {
            if let Ok(m) = std::fs::symlink_metadata(entry.path()) {
                if m.is_file() {
                    total = total.saturating_add(m.blocks().saturating_mul(512));
                }
            }
        }
        Ok(total)
    }
}

impl Drop for SegmentStore {
    fn drop(&mut self) {
        if self.isolation.uses_direct_io() {
            if let Some(ref f) = self.active_file {
                advise_dontneed_strict(f);
            }
            for (_, (ref f, _)) in self.open_ro.iter() {
                advise_dontneed_strict(f);
            }
        }
    }
}

fn read_exact_aligned(file: &File, offset: u64, dst: &mut [u8]) -> Result<(), CowError> {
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
