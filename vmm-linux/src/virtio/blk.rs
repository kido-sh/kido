use std::collections::VecDeque;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
#[cfg(target_os = "linux")]
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock, Weak};
use std::thread::{self, JoinHandle};

use crate::memory::GuestMemory;
use crate::pci::PCI_DEVICE_VIRTIO_BLK;
use crate::virtio::cow::{
    open_regular_nofollow, BackingChain, BaseDiskReader, Cow2Disk, CowError, IsolationProfile,
    MemCowConfig, MemCowDisk, COW2_MAGIC,
};
use crate::virtio::cow3::{
    constant_time_eq32, generate_strict_key_file, resolve_cow3_cli_patch, write_tip_file_atomic,
    zeroize_and_unlink_key_file, Cow3Arena, Cow3Config, Cow3ConfigPatch, Cow3Disk, Cow3Profile,
    Cow3ReadSink, DirectReadExtent, ZeroizingKey, COW3_MAGIC,
};
use crate::virtio::pci::VirtioPciDevice;
use crate::virtio::queue::{DescriptorChain, QueueError, VirtQueue};
use crate::virtio::{
    QueueOutcome, VirtioDevice, VIRTIO_F_VERSION_1, VIRTIO_RING_F_EVENT_IDX,
    VIRTIO_RING_F_INDIRECT_DESC,
};

const VIRTIO_BLK_F_SIZE_MAX: u64 = 1 << 1;
const VIRTIO_BLK_F_SEG_MAX: u64 = 1 << 2;
const VIRTIO_BLK_F_RO: u64 = 1 << 5;
const VIRTIO_BLK_F_BLK_SIZE: u64 = 1 << 6;
const VIRTIO_BLK_F_FLUSH: u64 = 1 << 9;
const VIRTIO_BLK_F_DISCARD: u64 = 1 << 13;

const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;
const VIRTIO_BLK_T_FLUSH: u32 = 4;
const VIRTIO_BLK_T_GET_ID: u32 = 8;
const VIRTIO_BLK_T_DISCARD: u32 = 11;

const VIRTIO_BLK_S_OK: u8 = 0;
const VIRTIO_BLK_S_IOERR: u8 = 1;
const VIRTIO_BLK_S_UNSUPP: u8 = 2;

const SECTOR_SIZE: u64 = 512;
const DEFAULT_BLK_SIZE: u32 = 512;
const DEFAULT_SIZE_MAX: u32 = 1024 * 1024; // 1 MiB per segment (total request capped at MAX_BLK_IO_BYTES)
const DEFAULT_SEG_MAX: u32 = 126;
const QUEUE_MAX_SIZE: u16 = 1024;

const MAX_DISCARD_SECTORS: u32 = 131_072; // 64 MiB per discard op
const MAX_DISCARD_SEGS: usize = 256;
const DISCARD_SECTOR_ALIGN: u32 = 8;
const MAX_BLK_IO_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB per read/write chain
const MAX_BLK_CHAIN_BYTES: u64 = MAX_BLK_IO_BYTES + 64; // header + data + status
const MAX_BLK_KICK_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB total I/O per slice

const _: () = assert!(DEFAULT_SIZE_MAX as u64 <= MAX_BLK_IO_BYTES);

pub const COW_MAGIC: [u8; 8] = *b"KIDOCOW1";
pub const COW_VERSION: u32 = 1;
pub const COW_BLOCK_SIZE: u64 = 4096;
pub const COW_HEADER_SIZE: u64 = 32;
pub const MAX_COW_DISK_BYTES: u64 = 1u64 << 40;
const BITMAP_PAGE_SIZE: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskSyncMode {
    Full,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiscardErr {
    Unsupported,
    Io,
}

fn sync_data_retry(file: &File) -> Result<(), ()> {
    loop {
        match file.sync_data() {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(()),
        }
    }
}

fn write_all_at_retry(file: &File, mut buf: &[u8], mut offset: u64) -> Result<(), ()> {
    while !buf.is_empty() {
        match file.write_at(buf, offset) {
            Ok(0) => return Err(()),
            Ok(n) => {
                buf = &buf[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(()),
        }
    }
    Ok(())
}

fn read_exact_at_retry(file: &File, offset: u64, dst: &mut [u8]) -> Result<(), ()> {
    let mut done = 0usize;
    while done < dst.len() {
        match file.read_at(&mut dst[done..], offset + done as u64) {
            Ok(0) => return Err(()),
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(()),
        }
    }
    Ok(())
}

fn punch_hole_range(file: &File, offset: u64, len: u64) -> Result<(), DiscardErr> {
    if len == 0 {
        return Ok(());
    }
    let off_i64 = libc::off_t::try_from(offset).map_err(|_| DiscardErr::Io)?;
    let len_i64 = libc::off_t::try_from(len).map_err(|_| DiscardErr::Io)?;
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
                return Err(DiscardErr::Unsupported);
            }
            return Err(DiscardErr::Io);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (off_i64, len_i64);
        let zeros = [0u8; COW_BLOCK_SIZE as usize];
        let mut done = 0u64;
        while done < len {
            let chunk = ((len - done) as usize).min(zeros.len());
            write_all_at_retry(file, &zeros[..chunk], offset + done).map_err(|_| DiscardErr::Io)?;
            done += chunk as u64;
        }
        Ok(())
    }
}

struct CowDisk {
    base: File,
    overlay: File,
    disk_bytes: u64,
    num_blocks: u64,
    data_offset: u64,
    bitmap: Vec<u8>,
    pending_bitmap_pages: Vec<bool>,
}

impl CowDisk {
    fn open(base_path: &Path, overlay_path: &Path, read_only: bool) -> Result<Self, String> {
        let (base, base_len) = open_regular_nofollow(base_path, false, false, "disk base")?;
        let (overlay, overlay_len) =
            open_regular_nofollow(overlay_path, !read_only, false, "disk overlay")?;

        if overlay_len < COW_HEADER_SIZE {
            return Err(format!(
                "disk overlay '{}' too small ({overlay_len} bytes)",
                overlay_path.display()
            ));
        }

        let mut hdr = [0u8; COW_HEADER_SIZE as usize];
        read_exact_at_retry(&overlay, 0, &mut hdr)
            .map_err(|_| format!("read CoW header '{}'", overlay_path.display()))?;

        if hdr[0..8] != COW_MAGIC {
            return Err(format!("invalid CoW magic in '{}'", overlay_path.display()));
        }
        let version = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
        let block_size = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as u64;
        let disk_bytes = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
        let data_offset = u64::from_le_bytes(hdr[24..32].try_into().unwrap());

        if version != COW_VERSION {
            return Err(format!("unsupported CoW version {version}"));
        }
        if block_size != COW_BLOCK_SIZE {
            return Err(format!(
                "unsupported CoW block size {block_size} (expected {COW_BLOCK_SIZE})"
            ));
        }
        if disk_bytes < SECTOR_SIZE || (disk_bytes % SECTOR_SIZE) != 0 || disk_bytes > MAX_COW_DISK_BYTES
        {
            return Err(format!("invalid CoW disk_size {disk_bytes}"));
        }
        if base_len < disk_bytes {
            return Err(format!(
                "base disk '{}' ({base_len} B) smaller than CoW disk_size ({disk_bytes} B)",
                base_path.display()
            ));
        }

        let num_blocks = disk_bytes.div_ceil(COW_BLOCK_SIZE);
        let bitmap_bytes = num_blocks.div_ceil(8);
        let min_data_off = COW_HEADER_SIZE
            .checked_add(bitmap_bytes)
            .and_then(|v| v.checked_add(COW_BLOCK_SIZE - 1))
            .map(|v| v & !(COW_BLOCK_SIZE - 1))
            .ok_or_else(|| "CoW data_offset overflow".to_string())?;
        if data_offset < min_data_off || (data_offset % COW_BLOCK_SIZE) != 0 {
            return Err(format!(
                "invalid CoW data_offset {data_offset:#x} (min {min_data_off:#x})"
            ));
        }
        let min_overlay_len = data_offset
            .checked_add(disk_bytes)
            .ok_or_else(|| "CoW overlay length overflow".to_string())?;
        if min_overlay_len > i64::MAX as u64 {
            return Err("CoW overlay length exceeds off_t limit".to_string());
        }
        if overlay_len < min_overlay_len {
            return Err(format!(
                "disk overlay '{}' truncated ({overlay_len} < {min_overlay_len})",
                overlay_path.display()
            ));
        }

        let bitmap_len =
            usize::try_from(bitmap_bytes).map_err(|_| "CoW bitmap size overflow".to_string())?;
        let mut bitmap = vec![0u8; bitmap_len];
        read_exact_at_retry(&overlay, COW_HEADER_SIZE, &mut bitmap)
            .map_err(|_| format!("read CoW bitmap '{}'", overlay_path.display()))?;

        let num_pages = bitmap_len.div_ceil(BITMAP_PAGE_SIZE);
        Ok(Self {
            base,
            overlay,
            disk_bytes,
            num_blocks,
            data_offset,
            bitmap,
            pending_bitmap_pages: vec![false; num_pages],
        })
    }

    #[inline]
    fn is_dirty(&self, block: u64) -> bool {
        let byte_idx = (block / 8) as usize;
        let bit = (block % 8) as u8;
        (self.bitmap[byte_idx] & (1u8 << bit)) != 0
    }

    fn mark_dirty_range(&mut self, start_blk: u64, count: u64) {
        for blk in start_blk..(start_blk + count) {
            let byte_idx = (blk / 8) as usize;
            let mask = 1u8 << ((blk % 8) as u8);
            if (self.bitmap[byte_idx] & mask) == 0 {
                self.bitmap[byte_idx] |= mask;
                self.pending_bitmap_pages[byte_idx / BITMAP_PAGE_SIZE] = true;
            }
        }
    }

    fn has_pending_bitmap(&self) -> bool {
        self.pending_bitmap_pages.iter().any(|&d| d)
    }

    fn persist_bitmap(&mut self) -> Result<(), ()> {
        for page_idx in 0..self.pending_bitmap_pages.len() {
            if !self.pending_bitmap_pages[page_idx] {
                continue;
            }
            let start = page_idx * BITMAP_PAGE_SIZE;
            let end = (start + BITMAP_PAGE_SIZE).min(self.bitmap.len());
            write_all_at_retry(
                &self.overlay,
                &self.bitmap[start..end],
                COW_HEADER_SIZE + start as u64,
            )?;
            self.pending_bitmap_pages[page_idx] = false;
        }
        Ok(())
    }

    fn read_into_guest_sg(
        &self,
        mut file_off: u64,
        segs: &[(u64, usize)],
        mut remain: usize,
        mem: &GuestMemory,
    ) -> Result<(), ()> {
        let mut cursor = SgCursor::new(segs);
        let mut sub = [(0u64, 0usize); DEFAULT_SEG_MAX as usize];
        while remain > 0 {
            let blk = file_off / COW_BLOCK_SIZE;
            let dirty = self.is_dirty(blk);
            let mut run_end = ((blk + 1) * COW_BLOCK_SIZE).min(self.disk_bytes);
            let target_end = file_off + remain as u64;
            while run_end < target_end {
                let next_blk = run_end / COW_BLOCK_SIZE;
                if next_blk >= self.num_blocks || self.is_dirty(next_blk) != dirty {
                    break;
                }
                run_end = ((next_blk + 1) * COW_BLOCK_SIZE).min(self.disk_bytes);
            }
            let chunk = (run_end.min(target_end) - file_off) as usize;
            let n = cursor.take_subsegs(chunk, &mut sub).ok_or(())?;
            let res = if dirty {
                mem.preadv_into_guest(&self.overlay, self.data_offset + file_off, &sub[..n])
            } else {
                mem.preadv_into_guest(&self.base, file_off, &sub[..n])
            };
            if res.is_err() {
                return Err(());
            }
            file_off += chunk as u64;
            remain -= chunk;
        }
        Ok(())
    }

    fn write_from_guest_sg(
        &mut self,
        mut file_off: u64,
        segs: &[(u64, usize)],
        mut remain: usize,
        mem: &GuestMemory,
    ) -> Result<(), ()> {
        let mut cursor = SgCursor::new(segs);
        let mut sub = [(0u64, 0usize); DEFAULT_SEG_MAX as usize];
        let mut blk_buf = [0u8; COW_BLOCK_SIZE as usize];
        while remain > 0 {
            let blk = file_off / COW_BLOCK_SIZE;
            let blk_off = blk * COW_BLOCK_SIZE;
            let blk_len = (self.disk_bytes - blk_off).min(COW_BLOCK_SIZE) as usize;
            let in_blk = (file_off - blk_off) as usize;

            if in_blk == 0 && remain >= COW_BLOCK_SIZE as usize {
                let full_blocks = (remain as u64) / COW_BLOCK_SIZE;
                let chunk = (full_blocks * COW_BLOCK_SIZE) as usize;
                let n = cursor.take_subsegs(chunk, &mut sub).ok_or(())?;
                if mem
                    .pwritev_from_guest(&self.overlay, self.data_offset + file_off, &sub[..n])
                    .is_err()
                {
                    return Err(());
                }
                self.mark_dirty_range(blk, full_blocks);
                file_off += chunk as u64;
                remain -= chunk;
            } else {
                let chunk = remain.min(blk_len - in_blk);
                if self.is_dirty(blk) || (in_blk == 0 && chunk == blk_len) {
                    let n = cursor.take_subsegs(chunk, &mut sub).ok_or(())?;
                    if mem
                        .pwritev_from_guest(&self.overlay, self.data_offset + file_off, &sub[..n])
                        .is_err()
                    {
                        return Err(());
                    }
                    self.mark_dirty_range(blk, 1);
                } else {
                    read_exact_at_retry(&self.base, blk_off, &mut blk_buf[..blk_len])?;
                    cursor.read_slice(mem, &mut blk_buf[in_blk..in_blk + chunk])?;
                    write_all_at_retry(
                        &self.overlay,
                        &blk_buf[..blk_len],
                        self.data_offset + blk_off,
                    )?;
                    self.mark_dirty_range(blk, 1);
                }
                file_off += chunk as u64;
                remain -= chunk;
            }
        }
        Ok(())
    }

    fn discard_range(&mut self, mut off: u64, mut remain: u64) -> Result<(), DiscardErr> {
        let mut blk_buf = [0u8; COW_BLOCK_SIZE as usize];
        while remain > 0 {
            let blk = off / COW_BLOCK_SIZE;
            let blk_off = blk * COW_BLOCK_SIZE;
            let blk_len = (self.disk_bytes - blk_off).min(COW_BLOCK_SIZE);
            let in_blk = off - blk_off;

            if in_blk == 0 && remain >= blk_len {
                let full_blocks = if remain >= COW_BLOCK_SIZE {
                    let max_full = (self.disk_bytes - off) / COW_BLOCK_SIZE;
                    (remain / COW_BLOCK_SIZE).min(max_full)
                } else {
                    0
                };
                if full_blocks > 0 {
                    let span = full_blocks * COW_BLOCK_SIZE;
                    punch_hole_range(&self.overlay, self.data_offset + off, span)?;
                    self.mark_dirty_range(blk, full_blocks);
                    off += span;
                    remain -= span;
                    continue;
                }
                punch_hole_range(&self.overlay, self.data_offset + blk_off, blk_len)?;
                self.mark_dirty_range(blk, 1);
                off += blk_len;
                remain -= blk_len;
            } else {
                let chunk = remain.min(blk_len - in_blk) as usize;
                let blen = blk_len as usize;
                let ioff = in_blk as usize;
                if self.is_dirty(blk) {
                    read_exact_at_retry(
                        &self.overlay,
                        self.data_offset + blk_off,
                        &mut blk_buf[..blen],
                    )
                    .map_err(|_| DiscardErr::Io)?;
                } else {
                    read_exact_at_retry(&self.base, blk_off, &mut blk_buf[..blen])
                        .map_err(|_| DiscardErr::Io)?;
                }
                blk_buf[ioff..ioff + chunk].fill(0);
                write_all_at_retry(
                    &self.overlay,
                    &blk_buf[..blen],
                    self.data_offset + blk_off,
                )
                .map_err(|_| DiscardErr::Io)?;
                self.mark_dirty_range(blk, 1);
                off += chunk as u64;
                remain -= chunk as u64;
            }
        }
        Ok(())
    }

    fn flush(&mut self, sync: bool) -> Result<(), ()> {
        if self.has_pending_bitmap() {
            if sync {
                sync_data_retry(&self.overlay)?;
            }
            self.persist_bitmap()?;
            if sync {
                sync_data_retry(&self.overlay)?;
            }
        } else if sync {
            sync_data_retry(&self.overlay)?;
        }
        Ok(())
    }
}

impl Drop for CowDisk {
    fn drop(&mut self) {
        if self.has_pending_bitmap() {
            let _ = self.flush(true);
        }
    }
}

enum DiskBackend {
    Raw(File),
    Cow(Mutex<CowDisk>),
    Cow2(Box<Mutex<Cow2Disk>>),
    Cow3(Box<Mutex<Cow3Disk>>),
    MemCow(Box<Mutex<MemCowDisk>>),
}

#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
const DEFAULT_BLK_WORKERS: usize = 4;
pub const MAX_BLK_WORKERS: usize = 16;
pub const ENV_BLK_WORKERS: &str = "KIDO_BLK_WORKERS";
const MAX_BLK_QUEUE_DEPTH: usize = QUEUE_MAX_SIZE as usize;
const INLINE_JOB_BATCH_CAP: usize = 32;

/// Controls the number of asynchronous I/O worker threads spawned per `VirtioBlk`.
/// `Fixed(0)` executes requests synchronously on the queue-kick path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BlkWorkerCount {
    #[default]
    Auto,
    Fixed(usize),
}

/// Configuration for `VirtioBlk` asynchronous I/O worker threads and post-I/O adaptive spinning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BlkWorkerConfig {
    pub count: BlkWorkerCount,
    /// Explicit post-I/O adaptive spin iterations before sleeping (`None` selects the backend
    /// default: `BLK_IDLE_SPIN_ITERS` when Linux `ioeventfd` is attached, `0` otherwise;
    /// `Some(0)` disables adaptive spinning even with `ioeventfd`).
    pub idle_spin_iters: Option<usize>,
}

impl BlkWorkerConfig {
    pub const AUTO: Self = Self {
        count: BlkWorkerCount::Auto,
        idle_spin_iters: None,
    };

    #[cfg_attr(not(test), allow(dead_code))]
    pub const fn fixed(n: usize) -> Self {
        Self {
            count: BlkWorkerCount::Fixed(n),
            idle_spin_iters: None,
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub const fn with_idle_spin_iters(mut self, iters: usize) -> Self {
        self.idle_spin_iters = Some(iters);
        self
    }

    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub const fn with_default_idle_spin_iters(mut self, iters: usize) -> Self {
        if self.idle_spin_iters.is_none() {
            self.idle_spin_iters = Some(iters);
        }
        self
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("auto") {
            return Ok(Self::AUTO);
        }
        let n = trimmed.parse::<usize>().map_err(|_| {
            format!("invalid --blk-workers '{raw}' (expected auto or 0..={MAX_BLK_WORKERS})")
        })?;
        if n > MAX_BLK_WORKERS {
            return Err(format!(
                "invalid --blk-workers '{raw}' (expected auto or 0..={MAX_BLK_WORKERS})"
            ));
        }
        Ok(Self {
            count: BlkWorkerCount::Fixed(n),
            idle_spin_iters: None,
        })
    }

    pub fn resolve(cli: Option<Self>, env_val: Option<&str>) -> Result<Self, String> {
        if let Some(cfg) = cli {
            return Ok(cfg);
        }
        if let Some(raw) = env_val {
            if !raw.trim().is_empty() {
                return Self::parse(raw);
            }
        }
        Ok(Self::AUTO)
    }

    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub fn effective_count(self) -> usize {
        match self.count {
            BlkWorkerCount::Auto => std::thread::available_parallelism()
                .map(usize::from)
                .unwrap_or(DEFAULT_BLK_WORKERS)
                .clamp(1, DEFAULT_BLK_WORKERS),
            BlkWorkerCount::Fixed(n) => n.min(MAX_BLK_WORKERS),
        }
    }

    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub fn effective_idle_spin_iters(self, has_ioevent: bool) -> usize {
        match self.idle_spin_iters {
            Some(explicit) => explicit,
            None => {
                if has_ioevent {
                    BLK_IDLE_SPIN_ITERS
                } else {
                    0
                }
            }
        }
    }
}

/// Zero-allocation cursor walking a slice of `(gpa, len)` scatter-gather segments.
struct SgCursor<'a> {
    segs: &'a [(u64, usize)],
    idx: usize,
    off: usize,
}

impl<'a> SgCursor<'a> {
    #[inline]
    fn new(segs: &'a [(u64, usize)]) -> Self {
        Self {
            segs,
            idx: 0,
            off: 0,
        }
    }

    fn take_subsegs(&mut self, mut len: usize, out: &mut [(u64, usize)]) -> Option<usize> {
        let mut count = 0usize;
        while len > 0 {
            let &(gpa, seg_len) = self.segs.get(self.idx)?;
            let avail = seg_len - self.off;
            if avail == 0 {
                self.idx += 1;
                self.off = 0;
                continue;
            }
            let take = len.min(avail);
            if count >= out.len() {
                return None;
            }
            out[count] = (gpa.checked_add(self.off as u64)?, take);
            count += 1;
            self.off += take;
            if self.off == seg_len {
                self.idx += 1;
                self.off = 0;
            }
            len -= take;
        }
        Some(count)
    }

    fn read_slice(&mut self, mem: &GuestMemory, mut dst: &mut [u8]) -> Result<(), ()> {
        while !dst.is_empty() {
            let &(gpa, seg_len) = self.segs.get(self.idx).ok_or(())?;
            let avail = seg_len - self.off;
            if avail == 0 {
                self.idx += 1;
                self.off = 0;
                continue;
            }
            let take = dst.len().min(avail);
            let cur_gpa = gpa.checked_add(self.off as u64).ok_or(())?;
            mem.read_slice(cur_gpa, &mut dst[..take]).map_err(|_| ())?;
            dst = &mut dst[take..];
            self.off += take;
            if self.off == seg_len {
                self.idx += 1;
                self.off = 0;
            }
        }
        Ok(())
    }

    fn write_slice(&mut self, mem: &GuestMemory, mut data: &[u8]) -> Result<(), ()> {
        while !data.is_empty() {
            let &(gpa, seg_len) = self.segs.get(self.idx).ok_or(())?;
            let avail = seg_len - self.off;
            if avail == 0 {
                self.idx += 1;
                self.off = 0;
                continue;
            }
            let take = data.len().min(avail);
            let cur_gpa = gpa.checked_add(self.off as u64).ok_or(())?;
            mem.write_slice(cur_gpa, &data[..take]).map_err(|_| ())?;
            data = &data[take..];
            self.off += take;
            if self.off == seg_len {
                self.idx += 1;
                self.off = 0;
            }
        }
        Ok(())
    }

    fn zero_range(&mut self, mem: &GuestMemory, mut len: usize) -> Result<(), ()> {
        while len > 0 {
            let &(gpa, seg_len) = self.segs.get(self.idx).ok_or(())?;
            let avail = seg_len - self.off;
            if avail == 0 {
                self.idx += 1;
                self.off = 0;
                continue;
            }
            let take = len.min(avail);
            let cur_gpa = gpa.checked_add(self.off as u64).ok_or(())?;
            mem.zero_range(cur_gpa, take).map_err(|_| ())?;
            len -= take;
            self.off += take;
            if self.off == seg_len {
                self.idx += 1;
                self.off = 0;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct ParsedBlkHeader {
    req_type: u32,
    sector: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BlkJobKind {
    Read,
    Flush,
    Write,
}

#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
struct BlkJob {
    queue_index: u16,
    head_index: u16,
    expected_gen: u64,
    kind: BlkJobKind,
    oversized: bool,
    header: Option<ParsedBlkHeader>,
    chain: DescriptorChain,
}

#[cfg(target_os = "linux")]
const BLK_EPOLL_TAG_IOEVENT: u64 = 1;
#[cfg(target_os = "linux")]
const BLK_EPOLL_TAG_JOB: u64 = 2;
#[cfg(target_os = "linux")]
const BLK_EPOLL_TAG_STOP: u64 = 3;

pub const BLK_IDLE_SPIN_ITERS: usize = 256;

#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub(crate) fn create_nonblock_eventfd() -> Result<OwnedFd, String> {
    let raw = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
    if raw < 0 {
        return Err(format!(
            "eventfd(EFD_CLOEXEC|EFD_NONBLOCK) failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

#[cfg(target_os = "linux")]
fn signal_eventfd(fd: RawFd) {
    let val: u64 = 1;
    loop {
        let rc = unsafe {
            libc::write(
                fd,
                (&val as *const u64).cast::<libc::c_void>(),
                std::mem::size_of::<u64>(),
            )
        };
        if rc >= 0 {
            return;
        }
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if errno == libc::EINTR {
            continue;
        }
        return;
    }
}

#[cfg(target_os = "linux")]
fn drain_eventfd(fd: RawFd) -> bool {
    let mut val: u64 = 0;
    loop {
        let rc = unsafe {
            libc::read(
                fd,
                (&mut val as *mut u64).cast::<libc::c_void>(),
                std::mem::size_of::<u64>(),
            )
        };
        if rc == std::mem::size_of::<u64>() as isize {
            return val > 0;
        }
        if rc < 0 {
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if errno == libc::EINTR {
                continue;
            }
        }
        return false;
    }
}

#[cfg(target_os = "linux")]
fn epoll_add_fd(epfd: RawFd, fd: RawFd, events: u32, tag: u64) -> Result<(), String> {
    let mut ev = libc::epoll_event {
        events,
        u64: tag,
    };
    let rc = unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, &mut ev) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if (events & (libc::EPOLLEXCLUSIVE as u32)) != 0 && err.raw_os_error() == Some(libc::EINVAL) {
        let mut fallback = libc::epoll_event {
            events: events & !(libc::EPOLLEXCLUSIVE as u32),
            u64: tag,
        };
        let rc2 = unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, &mut fallback) };
        if rc2 == 0 {
            return Ok(());
        }
        return Err(format!(
            "epoll_ctl(ADD) fallback failed: {}",
            io::Error::last_os_error()
        ));
    }
    Err(format!("epoll_ctl(ADD) failed: {err}"))
}

#[cfg(target_os = "linux")]
struct BlkEpollWaiter {
    epfd: OwnedFd,
    ioevent_fd: Arc<OwnedFd>,
    job_efd: OwnedFd,
    stop_efd: OwnedFd,
}

#[cfg(target_os = "linux")]
impl BlkEpollWaiter {
    fn new(ioevent_fd: Arc<OwnedFd>) -> Result<Self, String> {
        let ep_raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if ep_raw < 0 {
            return Err(format!(
                "epoll_create1(EPOLL_CLOEXEC) failed: {}",
                io::Error::last_os_error()
            ));
        }
        let epfd = unsafe { OwnedFd::from_raw_fd(ep_raw) };
        let job_efd = create_nonblock_eventfd()?;
        let stop_efd = create_nonblock_eventfd()?;
        let excl = (libc::EPOLLIN | libc::EPOLLEXCLUSIVE) as u32;
        epoll_add_fd(epfd.as_raw_fd(), ioevent_fd.as_raw_fd(), excl, BLK_EPOLL_TAG_IOEVENT)?;
        epoll_add_fd(epfd.as_raw_fd(), job_efd.as_raw_fd(), excl, BLK_EPOLL_TAG_JOB)?;
        epoll_add_fd(
            epfd.as_raw_fd(),
            stop_efd.as_raw_fd(),
            libc::EPOLLIN as u32,
            BLK_EPOLL_TAG_STOP,
        )?;
        Ok(Self {
            epfd,
            ioevent_fd,
            job_efd,
            stop_efd,
        })
    }
}

#[derive(Default)]
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
struct BlkSchedulerState {
    queue: VecDeque<BlkJob>,
    active_reads: usize,
    active_write: bool,
    active_flush: bool,
    inflight_total: usize,
    /// Number of workers currently consuming a drained `ioeventfd` kick (or polling
    /// `ioeventfd` in the adaptive spin window) before pushing decoded chains into `queue`.
    /// `drain()` waits for `kick_consumers == 0` so pause/snapshot/migration quiescence
    /// can never miss a kick already popped from `ioeventfd`.
    kick_consumers: usize,
    /// Non-zero while `VirtioBlk::reset()` is draining pre-reset jobs; suppresses new
    /// `ioeventfd` queue-drain handoffs so concurrent vCPU BAR0 kicks cannot livelock reset.
    reset_in_progress: usize,
    sleeping_workers: usize,
    drain_waiters: usize,
    /// Non-zero while a control-plane operation holds a starvation-free quiesce gate;
    /// prevents workers from popping newly queued jobs or consuming new `ioeventfd` kicks
    /// while waiting only for already-in-flight jobs to finish.
    quiesce_waiters: usize,
    #[cfg(target_os = "linux")]
    job_efd_armed: bool,
    closed: bool,
}

#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
impl BlkSchedulerState {
    #[inline]
    fn is_quiescent(&self) -> bool {
        self.queue.is_empty() && self.inflight_total == 0 && self.kick_consumers == 0
    }

    #[inline]
    fn is_inflight_quiescent(&self) -> bool {
        self.inflight_total == 0 && self.kick_consumers == 0
    }
}

struct KickConsumerGuard<'a>(&'a BlkJobQueue);

impl Drop for KickConsumerGuard<'_> {
    fn drop(&mut self) {
        let mut st = self.0.mu.lock().unwrap();
        st.kick_consumers = st.kick_consumers.saturating_sub(1);
        if (st.drain_waiters > 0 && st.is_quiescent())
            || (st.quiesce_waiters > 0 && st.is_inflight_quiescent())
        {
            self.0.drain_cv.notify_all();
        }
    }
}

struct BlkQuiesceGuard<'a>(&'a BlkJobQueue);

impl Drop for BlkQuiesceGuard<'_> {
    fn drop(&mut self) {
        let notify = {
            let mut st = self.0.mu.lock().unwrap();
            st.quiesce_waiters = st.quiesce_waiters.saturating_sub(1);
            let done = st.quiesce_waiters == 0;
            #[cfg(target_os = "linux")]
            if done && !st.queue.is_empty() {
                if let Some(ep) = self.0.epoll.get() {
                    if !st.job_efd_armed {
                        signal_eventfd(ep.job_efd.as_raw_fd());
                        st.job_efd_armed = true;
                    }
                }
            }
            done
        };
        if notify {
            self.0.work_cv.notify_all();
        }
    }
}

enum WorkerWake {
    Job(BlkJob),
    IdleRetireTick,
    Closed,
}

struct ResetInProgressGuard<'a>(&'a BlkJobQueue);

impl Drop for ResetInProgressGuard<'_> {
    fn drop(&mut self) {
        let mut st = self.0.mu.lock().unwrap();
        st.reset_in_progress = st.reset_in_progress.saturating_sub(1);
    }
}

struct BlkJobQueue {
    mu: Mutex<BlkSchedulerState>,
    work_cv: Condvar,
    drain_cv: Condvar,
    work_seq: AtomicU64,
    idle_spin_iters: AtomicUsize,
    spinner_active: AtomicBool,
    retire_timer_armed: AtomicBool,
    worker_drainers: AtomicUsize,
    #[cfg(target_os = "linux")]
    epoll: OnceLock<BlkEpollWaiter>,
}

#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
impl BlkJobQueue {
    fn new() -> Self {
        Self {
            mu: Mutex::new(BlkSchedulerState::default()),
            work_cv: Condvar::new(),
            drain_cv: Condvar::new(),
            work_seq: AtomicU64::new(0),
            idle_spin_iters: AtomicUsize::new(0),
            spinner_active: AtomicBool::new(false),
            retire_timer_armed: AtomicBool::new(false),
            worker_drainers: AtomicUsize::new(0),
            #[cfg(target_os = "linux")]
            epoll: OnceLock::new(),
        }
    }

    fn has_ioevent(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.epoll.get().is_some()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    #[cfg(target_os = "linux")]
    fn attach_ioevent(&self, ioevent_fd: Arc<OwnedFd>) -> Result<(), String> {
        if self.epoll.get().is_some() {
            return Err("virtio-blk ioeventfd epoll waiter already attached".to_string());
        }
        let waiter = BlkEpollWaiter::new(ioevent_fd)?;
        self.epoll
            .set(waiter)
            .map_err(|_| "virtio-blk ioeventfd epoll waiter already attached".to_string())?;
        Ok(())
    }

    fn set_idle_spin_iters(&self, iters: usize) {
        self.idle_spin_iters.store(iters, Ordering::Release);
    }

    fn push_batch_inline(&self, inline: &mut [Option<BlkJob>], overflow: &mut Vec<BlkJob>) {
        if inline.is_empty() && overflow.is_empty() {
            return;
        }
        let wake_mode: u8 = {
            let mut st = self.mu.lock().unwrap();
            if st.closed {
                for slot in inline.iter_mut() {
                    *slot = None;
                }
                overflow.clear();
                return;
            }
            for slot in inline.iter_mut() {
                if let Some(job) = slot.take() {
                    st.queue.push_back(job);
                }
            }
            for job in overflow.drain(..) {
                st.queue.push_back(job);
            }
            self.work_seq.fetch_add(1, Ordering::Release);
            if st.sleeping_workers == 0 || st.active_write || st.quiesce_waiters > 0 {
                0
            } else {
                let awake_drainers = self.worker_drainers.load(Ordering::Acquire);
                let scan_cap = awake_drainers
                    .saturating_add(st.sleeping_workers)
                    .saturating_add(2);
                let runnable_need = match st.queue.front().map(|j| j.kind) {
                    Some(BlkJobKind::Write) => {
                        usize::from(!st.active_flush && st.active_reads == 0)
                    }
                    Some(BlkJobKind::Flush) => {
                        if st.active_flush {
                            0
                        } else {
                            // Flush plus any immediately trailing Read jobs can run concurrently.
                            1 + st
                                .queue
                                .iter()
                                .skip(1)
                                .take(scan_cap)
                                .take_while(|j| j.kind == BlkJobKind::Read)
                                .count()
                        }
                    }
                    Some(BlkJobKind::Read) => {
                        let reads = st
                            .queue
                            .iter()
                            .take(scan_cap)
                            .take_while(|j| j.kind == BlkJobKind::Read)
                            .count();
                        let trailing_flush = usize::from(
                            !st.active_flush
                                && st
                                    .queue
                                    .get(reads)
                                    .is_some_and(|j| j.kind == BlkJobKind::Flush),
                        );
                        reads + trailing_flush
                    }
                    None => 0,
                };
                if runnable_need <= awake_drainers {
                    0
                } else {
                    #[cfg(target_os = "linux")]
                    if let Some(ep) = self.epoll.get() {
                        if !st.job_efd_armed {
                            signal_eventfd(ep.job_efd.as_raw_fd());
                            st.job_efd_armed = true;
                        }
                        0
                    } else if st.sleeping_workers > 1
                        && runnable_need.saturating_sub(awake_drainers) > 1
                    {
                        2
                    } else {
                        1
                    }
                    #[cfg(not(target_os = "linux"))]
                    if st.sleeping_workers > 1
                        && runnable_need.saturating_sub(awake_drainers) > 1
                    {
                        2
                    } else {
                        1
                    }
                }
            }
        };
        if wake_mode == 2 {
            self.work_cv.notify_all();
        } else if wake_mode == 1 {
            self.work_cv.notify_one();
        }
    }

    #[cfg(test)]
    fn finish_and_pop_next(
        &self,
        prev_kind: Option<BlkJobKind>,
        vpci_weak: &Weak<VirtioPciDevice>,
    ) -> Option<BlkJob> {
        match self.finish_and_pop_next_or_retire(prev_kind, vpci_weak, None) {
            WorkerWake::Job(j) => Some(j),
            WorkerWake::IdleRetireTick | WorkerWake::Closed => None,
        }
    }

    /// Atomically accounts for completion of the previous job (if any) and pops
    /// the next runnable job under a single mutex acquisition, using a brief
    /// single-worker adaptive spin, a starvation-free quiesce gate, optional
    /// 100 ms idle deferred-retire ticks, and Linux `epoll_wait` (`EPOLLEXCLUSIVE`).
    fn finish_and_pop_next_or_retire(
        &self,
        prev_kind: Option<BlkJobKind>,
        #[cfg_attr(not(target_os = "linux"), allow(unused_variables))] vpci_weak: &Weak<
            VirtioPciDevice,
        >,
        idle_retire_pending: Option<&AtomicBool>,
    ) -> WorkerWake {
        const IDLE_RETIRE_TIMEOUT_MS: i32 = 100;

        let mut st = self.mu.lock().unwrap();
        if let Some(kind) = prev_kind {
            match kind {
                BlkJobKind::Write => st.active_write = false,
                BlkJobKind::Flush => st.active_flush = false,
                BlkJobKind::Read => st.active_reads = st.active_reads.saturating_sub(1),
            }
            st.inflight_total = st.inflight_total.saturating_sub(1);
            if (st.drain_waiters > 0 && st.is_quiescent())
                || (st.quiesce_waiters > 0 && st.is_inflight_quiescent())
            {
                self.drain_cv.notify_all();
            }
            if kind != BlkJobKind::Read && !st.queue.is_empty() {
                self.work_seq.fetch_add(1, Ordering::Release);
            }
        }
        let mut allow_spin = prev_kind.is_some();
        loop {
            if st.quiesce_waiters > 0 {
                if st.closed && st.queue.is_empty() {
                    return WorkerWake::Closed;
                }
                st.sleeping_workers += 1;
                st = self.work_cv.wait(st).unwrap();
                st.sleeping_workers = st.sleeping_workers.saturating_sub(1);
                continue;
            }
            if let Some(front) = st.queue.front() {
                let can_run = match front.kind {
                    BlkJobKind::Read => !st.active_write,
                    BlkJobKind::Flush => !st.active_write && !st.active_flush,
                    BlkJobKind::Write => !st.active_write && !st.active_flush && st.active_reads == 0,
                };
                if can_run {
                    let job = st.queue.pop_front().unwrap();
                    match job.kind {
                        BlkJobKind::Write => st.active_write = true,
                        BlkJobKind::Flush => st.active_flush = true,
                        BlkJobKind::Read => st.active_reads += 1,
                    }
                    st.inflight_total += 1;
                    let next_runnable = st.queue.front().is_some_and(|next| match next.kind {
                        BlkJobKind::Read => !st.active_write,
                        BlkJobKind::Flush => !st.active_write && !st.active_flush,
                        BlkJobKind::Write => {
                            !st.active_write && !st.active_flush && st.active_reads == 0
                        }
                    });
                    let more_parallel_runnable = st.sleeping_workers > 0 && next_runnable;
                    let wake_mode: u8 = if !more_parallel_runnable {
                        0
                    } else {
                        #[cfg(target_os = "linux")]
                        if let Some(ep) = self.epoll.get() {
                            if !st.job_efd_armed {
                                signal_eventfd(ep.job_efd.as_raw_fd());
                                st.job_efd_armed = true;
                            }
                            0
                        } else if st.sleeping_workers > 1 && st.queue.len() > 1 {
                            2
                        } else {
                            1
                        }
                        #[cfg(not(target_os = "linux"))]
                        if st.sleeping_workers > 1 && st.queue.len() > 1 {
                            2
                        } else {
                            1
                        }
                    };
                    drop(st);
                    if wake_mode == 2 {
                        self.work_cv.notify_all();
                    } else if wake_mode == 1 {
                        self.work_cv.notify_one();
                    }
                    return WorkerWake::Job(job);
                }
            } else if st.closed {
                return WorkerWake::Closed;
            }

            // Brief single-worker adaptive spin right after finishing an I/O to
            // catch back-to-back QD1 submissions before paying a kernel sleep/wake.
            let spin_iters = self.idle_spin_iters.load(Ordering::Acquire);
            if spin_iters > 0
                && allow_spin
                && !st.closed
                && st.reset_in_progress == 0
                && st.quiesce_waiters == 0
                && !st.active_write
                && !st.active_flush
                && !self.spinner_active.swap(true, Ordering::AcqRel)
            {
                allow_spin = false;
                let seen_seq = self.work_seq.load(Ordering::Acquire);
                st.kick_consumers += 1;
                drop(st);
                let _kick_guard = KickConsumerGuard(self);
                #[cfg(target_os = "linux")]
                let mut kicked_io = false;
                for iter in 0..spin_iters {
                    if self.work_seq.load(Ordering::Acquire) != seen_seq {
                        break;
                    }
                    #[cfg(target_os = "linux")]
                    if (iter & 15) == 0 {
                        if let Some(ep) = self.epoll.get() {
                            if drain_eventfd(ep.ioevent_fd.as_raw_fd()) {
                                kicked_io = true;
                                break;
                            }
                        }
                    }
                    #[cfg(not(target_os = "linux"))]
                    let _ = iter;
                    std::hint::spin_loop();
                }
                self.spinner_active.store(false, Ordering::Release);
                #[cfg(target_os = "linux")]
                if kicked_io {
                    self.drain_ioevent_into_queue(vpci_weak);
                }
                drop(_kick_guard);
                st = self.mu.lock().unwrap();
                continue;
            }

            let armed_retire_timer = idle_retire_pending
                .is_some_and(|flag| flag.load(Ordering::Acquire))
                && st.queue.is_empty()
                && st.inflight_total == 0
                && !st.closed
                && !self.retire_timer_armed.swap(true, Ordering::AcqRel);

            #[cfg(target_os = "linux")]
            if let Some(ep) = self.epoll.get() {
                if st.job_efd_armed {
                    drain_eventfd(ep.job_efd.as_raw_fd());
                    st.job_efd_armed = false;
                }
                st.sleeping_workers += 1;
                drop(st);

                let timeout_ms = if armed_retire_timer {
                    IDLE_RETIRE_TIMEOUT_MS
                } else {
                    -1
                };
                let mut events = [libc::epoll_event { events: 0, u64: 0 }; 4];
                let n = loop {
                    let rc = unsafe {
                        libc::epoll_wait(
                            ep.epfd.as_raw_fd(),
                            events.as_mut_ptr(),
                            events.len() as libc::c_int,
                            timeout_ms,
                        )
                    };
                    if rc >= 0 {
                        break rc as usize;
                    }
                    let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    if errno == libc::EINTR {
                        continue;
                    }
                    break 0;
                };
                if armed_retire_timer {
                    self.retire_timer_armed.store(false, Ordering::Release);
                }

                let mut got_ioevent = false;
                let mut got_job = false;
                for ev in &events[..n] {
                    match ev.u64 {
                        BLK_EPOLL_TAG_IOEVENT => got_ioevent = true,
                        BLK_EPOLL_TAG_JOB => got_job = true,
                        _ => {}
                    }
                }
                st = self.mu.lock().unwrap();
                st.sleeping_workers = st.sleeping_workers.saturating_sub(1);
                if got_job && st.job_efd_armed {
                    drain_eventfd(ep.job_efd.as_raw_fd());
                    st.job_efd_armed = false;
                }
                if armed_retire_timer
                    && n == 0
                    && st.queue.is_empty()
                    && st.inflight_total == 0
                    && st.quiesce_waiters == 0
                    && !st.closed
                    && idle_retire_pending.is_some_and(|flag| flag.load(Ordering::Acquire))
                {
                    return WorkerWake::IdleRetireTick;
                }
                if got_ioevent && !st.closed {
                    if st.reset_in_progress > 0 {
                        let _ = drain_eventfd(ep.ioevent_fd.as_raw_fd());
                    } else if st.quiesce_waiters == 0 && drain_eventfd(ep.ioevent_fd.as_raw_fd()) {
                        st.kick_consumers += 1;
                        drop(st);
                        let _kick_guard = KickConsumerGuard(self);
                        self.drain_ioevent_into_queue(vpci_weak);
                        drop(_kick_guard);
                        st = self.mu.lock().unwrap();
                    }
                }
                continue;
            }

            st.sleeping_workers += 1;
            if armed_retire_timer {
                let (guard, wait_res) = self
                    .work_cv
                    .wait_timeout(
                        st,
                        std::time::Duration::from_millis(IDLE_RETIRE_TIMEOUT_MS as u64),
                    )
                    .unwrap();
                st = guard;
                st.sleeping_workers = st.sleeping_workers.saturating_sub(1);
                self.retire_timer_armed.store(false, Ordering::Release);
                if wait_res.timed_out()
                    && st.queue.is_empty()
                    && st.inflight_total == 0
                    && st.quiesce_waiters == 0
                    && !st.closed
                    && idle_retire_pending.is_some_and(|flag| flag.load(Ordering::Acquire))
                {
                    return WorkerWake::IdleRetireTick;
                }
            } else {
                st = self.work_cv.wait(st).unwrap();
                st.sleeping_workers = st.sleeping_workers.saturating_sub(1);
            }
        }
    }

    /// Acquires a starvation-free quiesce gate: stops workers from starting newly queued
    /// jobs and waits only for already-in-flight jobs and active kick consumers to finish.
    fn acquire_quiesce(&self) -> BlkQuiesceGuard<'_> {
        let mut st = self.mu.lock().unwrap();
        st.quiesce_waiters = st.quiesce_waiters.saturating_add(1);
        while !st.is_inflight_quiescent() {
            st = self.drain_cv.wait(st).unwrap();
        }
        BlkQuiesceGuard(self)
    }

    fn drain_ioevent_into_queue(&self, vpci_weak: &Weak<VirtioPciDevice>) {
        struct DrainerGuard<'a>(&'a AtomicUsize);
        impl Drop for DrainerGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }
        self.worker_drainers.fetch_add(1, Ordering::AcqRel);
        let _guard = DrainerGuard(&self.worker_drainers);
        if let Some(vpci) = vpci_weak.upgrade() {
            vpci.inject_queue(0);
        }
    }

    /// Waits under a SINGLE `mu` acquisition until the scheduler is quiescent
    /// (`queue.is_empty() && inflight_total == 0 && kick_consumers == 0`). When
    /// `claim_ioevent` is true on Linux with an attached `ioeventfd`, atomically checks
    /// `drain_eventfd` BEFORE unlocking `mu`:
    /// - Returns `false` ONLY when BOTH `st.is_quiescent()` AND empty `ioeventfd` hold
    ///   simultaneously under the same lock (closing the worker-handoff race).
    /// - Returns `true` with `st.kick_consumers` already incremented by 1 if a pending
    ///   kick was claimed (caller MUST wrap in `KickConsumerGuard`).
    fn drain_quiescent_or_claim_ioevent(
        &self,
        #[cfg_attr(not(target_os = "linux"), allow(unused_variables))] claim_ioevent: bool,
    ) -> bool {
        let mut st = self.mu.lock().unwrap();
        if !st.is_quiescent() {
            st.drain_waiters += 1;
            while !st.is_quiescent() {
                st = self.drain_cv.wait(st).unwrap();
            }
            st.drain_waiters = st.drain_waiters.saturating_sub(1);
        }
        #[cfg(target_os = "linux")]
        if claim_ioevent {
            if let Some(ep) = self.epoll.get() {
                if !st.closed
                    && st.reset_in_progress == 0
                    && drain_eventfd(ep.ioevent_fd.as_raw_fd())
                {
                    st.kick_consumers += 1;
                    return true;
                }
            }
        }
        false
    }

    fn drain_for_reset(&self) {
        {
            let mut st = self.mu.lock().unwrap();
            st.reset_in_progress = st.reset_in_progress.saturating_add(1);
            #[cfg(target_os = "linux")]
            if let Some(ep) = self.epoll.get() {
                let _ = drain_eventfd(ep.ioevent_fd.as_raw_fd());
            }
        }
        let _reset_guard = ResetInProgressGuard(self);
        let mut st = self.mu.lock().unwrap();
        if !st.is_quiescent() {
            st.drain_waiters += 1;
            while !st.is_quiescent() {
                st = self.drain_cv.wait(st).unwrap();
            }
            st.drain_waiters = st.drain_waiters.saturating_sub(1);
        }
    }

    fn drain(&self) {
        let _ = self.drain_quiescent_or_claim_ioevent(false);
    }

    fn close(&self) {
        let mut st = self.mu.lock().unwrap();
        st.closed = true;
        self.work_seq.fetch_add(1, Ordering::Release);
        #[cfg(target_os = "linux")]
        if let Some(ep) = self.epoll.get() {
            signal_eventfd(ep.stop_efd.as_raw_fd());
        }
        drop(st);
        self.work_cv.notify_all();
    }

    fn pending_len(&self) -> usize {
        self.mu.lock().unwrap().queue.len()
    }
}

struct ScatterGatherReadSink<'a> {
    mem: &'a GuestMemory,
    cursor: SgCursor<'a>,
}

impl Cow3ReadSink for ScatterGatherReadSink<'_> {
    fn pread_from_file(
        &mut self,
        file: &File,
        file_offset: u64,
        len: usize,
    ) -> Result<(), CowError> {
        let mut sub = [(0u64, 0usize); DEFAULT_SEG_MAX as usize];
        let n = self
            .cursor
            .take_subsegs(len, &mut sub)
            .ok_or(CowError::Io(libc::EIO))?;
        self.mem
            .preadv_into_guest(file, file_offset, &sub[..n])
            .map_err(|_| CowError::Io(libc::EIO))?;
        Ok(())
    }

    fn write_bytes(&mut self, data: &[u8]) -> Result<(), CowError> {
        self.cursor
            .write_slice(self.mem, data)
            .map_err(|_| CowError::Io(libc::EIO))
    }

    fn write_zeros(&mut self, len: usize) -> Result<(), CowError> {
        self.cursor
            .zero_range(self.mem, len)
            .map_err(|_| CowError::Io(libc::EIO))
    }
}

fn cow3_read_into_guest_sg(
    cow3: &mut Cow3Disk,
    file_off: u64,
    segs: &[(u64, usize)],
    remain: usize,
    mem: &GuestMemory,
) -> Result<(), CowError> {
    let mut sink = ScatterGatherReadSink {
        mem,
        cursor: SgCursor::new(segs),
    };
    cow3.read_into_sink(file_off, remain, &mut sink)
}

fn read_range_from_guest_sg(
    segs: &[(u64, usize)],
    mem: &GuestMemory,
    mut skip: usize,
    mut dst: &mut [u8],
) -> Result<(), CowError> {
    for &(gpa, seg_len) in segs {
        if dst.is_empty() {
            return Ok(());
        }
        if skip >= seg_len {
            skip -= seg_len;
            continue;
        }
        let take = dst.len().min(seg_len - skip);
        let addr = gpa
            .checked_add(skip as u64)
            .ok_or(CowError::Io(libc::EIO))?;
        mem.read_slice(addr, &mut dst[..take])
            .map_err(|_| CowError::Io(libc::EIO))?;
        dst = &mut dst[take..];
        skip = 0;
    }
    if dst.is_empty() {
        Ok(())
    } else {
        Err(CowError::Io(libc::EIO))
    }
}

fn cow3_write_from_guest_sg(
    cow3: &mut Cow3Disk,
    file_off: u64,
    segs: &[(u64, usize)],
    remain: usize,
    mem: &GuestMemory,
) -> Result<(), CowError> {
    let mut cursor = SgCursor::new(segs);
    let mut cursor_off: usize = 0;
    cow3.write_at_from_fn(file_off, remain, |src_off, dst| {
        if src_off == cursor_off {
            cursor
                .read_slice(mem, dst)
                .map_err(|()| CowError::Io(libc::EIO))?;
            cursor_off = cursor_off.saturating_add(dst.len());
            Ok(())
        } else {
            read_range_from_guest_sg(segs, mem, src_off, dst)
        }
    })
}

fn validate_abs_control_path<'a>(raw: &'a str, label: &str) -> Result<&'a Path, String> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\n') || raw.contains('\r') {
        return Err(format!("invalid {label} path"));
    }
    let p = Path::new(raw);
    if !p.is_absolute() {
        return Err(format!("{label} must be absolute"));
    }
    for comp in p.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(format!("{label} must not contain '..'"));
        }
    }
    Ok(p)
}

pub struct VirtioBlkAdapter(pub Arc<VirtioBlk>);

impl VirtioDevice for VirtioBlkAdapter {
    fn pci_device_id(&self) -> u16 {
        self.0.pci_device_id()
    }

    fn pci_subsystem_id(&self) -> u16 {
        self.0.pci_subsystem_id()
    }

    fn pci_class_code(&self) -> u32 {
        self.0.pci_class_code()
    }

    fn features(&self) -> u64 {
        self.0.features()
    }

    fn queue_max_sizes(&self) -> &[u16] {
        self.0.queue_max_sizes()
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        self.0.read_config(offset, data);
    }

    fn process_queue(
        &self,
        queue_index: u16,
        queue: &mut VirtQueue,
        mem: &GuestMemory,
    ) -> QueueOutcome {
        self.0.process_queue(queue_index, queue, mem)
    }

    fn drain_async(&self) -> Result<(), String> {
        self.0.drain_async()
    }

    fn reset(&self) {
        self.0.reset();
    }

    fn flush(&self) {
        self.0.flush();
    }
}

/// Lock-free, cache-line-aligned block I/O and KIDOCOW3 telemetry counters.
#[repr(C, align(64))]
#[derive(Debug, Default)]
pub struct BlkMetrics {
    pub read_bytes: AtomicU64,
    pub write_bytes: AtomicU64,
    pub cow3_allocated_bytes: AtomicU64,
    pub cow3_ram_bytes: AtomicU64,
    pub cow3_dirty_blocks: AtomicU64,
    pub cow3_disk_quota: AtomicU64,
}

/// Point-in-time non-blocking snapshot of [`BlkMetrics`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlkMetricsSnapshot {
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub cow3_allocated_bytes: u64,
    pub cow3_ram_bytes: u64,
    pub cow3_dirty_blocks: u64,
    pub cow3_disk_quota: u64,
}

impl BlkMetrics {
    pub fn snapshot(&self) -> BlkMetricsSnapshot {
        BlkMetricsSnapshot {
            read_bytes: self.read_bytes.load(Ordering::Relaxed),
            write_bytes: self.write_bytes.load(Ordering::Relaxed),
            cow3_allocated_bytes: self.cow3_allocated_bytes.load(Ordering::Relaxed),
            cow3_ram_bytes: self.cow3_ram_bytes.load(Ordering::Relaxed),
            cow3_dirty_blocks: self.cow3_dirty_blocks.load(Ordering::Relaxed),
            cow3_disk_quota: self.cow3_disk_quota.load(Ordering::Relaxed),
        }
    }

    #[inline]
    fn sync_cow3(&self, cow3: &Cow3Disk) {
        self.cow3_allocated_bytes
            .store(cow3.allocated_bytes(), Ordering::Relaxed);
        self.cow3_ram_bytes
            .store(cow3.ram_used_bytes(), Ordering::Relaxed);
        self.cow3_dirty_blocks
            .store(cow3.dirty_block_count() as u64, Ordering::Relaxed);
        self.cow3_disk_quota
            .store(cow3.disk_quota(), Ordering::Relaxed);
    }
}

pub struct VirtioBlk {
    backend: RwLock<DiskBackend>,
    /// Serializes all COW3 metadata/tip mutators (`handle_flush`, `commit_cow3_snapshot`,
    /// `delete_cow3_snapshot`, `run_cow3_gc`, `VirtioBlk::flush`, idle retire drain) while
    /// leaving concurrent `Read`s unblocked across unlocked `publish_shared_flush_tip`.
    cow3_commit_mu: Mutex<()>,
    cow3_deferred_retire_pending: Arc<AtomicBool>,
    disk_bytes: u64,
    read_only: bool,
    sync_mode: DiskSyncMode,
    disk_id: [u8; 20],
    config: [u8; 64],
    metrics: Arc<BlkMetrics>,
    dirty_write_seq: AtomicU64,
    flushed_write_seq: AtomicU64,
    flush_executed: AtomicU64,
    flush_coalesced: AtomicU64,
    vpci: OnceLock<Weak<VirtioPciDevice>>,
    jobs: Arc<BlkJobQueue>,
    deferred_notify: AtomicBool,
    workers_started: AtomicBool,
    workers: Mutex<Vec<JoinHandle<()>>>,
    worker_pin_cpus: Mutex<Vec<usize>>,
}

impl VirtioBlk {
    pub fn open(
        path: &Path,
        read_only: bool,
        sync_mode: DiskSyncMode,
        index: usize,
    ) -> Result<Self, String> {
        let (file, disk_bytes) = open_regular_nofollow(path, !read_only, false, "disk")?;
        if disk_bytes >= 8 {
            let mut magic = [0u8; 8];
            read_exact_at_retry(&file, 0, &mut magic)
                .map_err(|_| format!("read disk magic '{}'", path.display()))?;
            if magic == COW3_MAGIC {
                return Err(format!(
                    "disk '{}' is KIDOCOW3 format; pass --disk-base",
                    path.display()
                ));
            }
        }
        let capacity_sectors = disk_bytes / SECTOR_SIZE;
        if capacity_sectors == 0 {
            return Err(format!(
                "disk '{}' is too small ({disk_bytes} bytes, need >= 512)",
                path.display()
            ));
        }

        Ok(Self::from_backend(
            DiskBackend::Raw(file),
            capacity_sectors * SECTOR_SIZE,
            read_only,
            sync_mode,
            index,
        ))
    }

    #[cfg(test)]
    pub fn open_cow(
        base_path: &Path,
        overlay_path: &Path,
        read_only: bool,
        sync_mode: DiskSyncMode,
        index: usize,
    ) -> Result<Self, String> {
        Self::open_cow_with_options(
            Some(base_path),
            overlay_path,
            &[],
            None,
            read_only,
            sync_mode,
            IsolationProfile::Standard,
            index,
        )
    }

    #[allow(dead_code, clippy::too_many_arguments)]
    pub fn open_cow_with_options(
        base_path: Option<&Path>,
        overlay_path: &Path,
        ro_layers: &[PathBuf],
        cow_store: Option<&Path>,
        read_only: bool,
        sync_mode: DiskSyncMode,
        isolation: IsolationProfile,
        index: usize,
    ) -> Result<Self, String> {
        Self::open_cow_with_cow3_options(
            base_path,
            overlay_path,
            ro_layers,
            cow_store,
            None,
            read_only,
            sync_mode,
            true,
            isolation,
            index,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_cow_with_cow3_options(
        base_path: Option<&Path>,
        overlay_path: &Path,
        ro_layers: &[PathBuf],
        cow_store: Option<&Path>,
        cow3_patch: Option<&Cow3ConfigPatch>,
        read_only: bool,
        sync_mode: DiskSyncMode,
        sync_explicit: bool,
        isolation: IsolationProfile,
        index: usize,
    ) -> Result<Self, String> {
        Self::open_cow_with_cow3_options_and_key(
            base_path,
            overlay_path,
            ro_layers,
            cow_store,
            cow3_patch,
            None,
            read_only,
            sync_mode,
            sync_explicit,
            isolation,
            index,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_cow_with_cow3_options_and_key(
        base_path: Option<&Path>,
        overlay_path: &Path,
        ro_layers: &[PathBuf],
        cow_store: Option<&Path>,
        cow3_patch: Option<&Cow3ConfigPatch>,
        strict_key: Option<&ZeroizingKey>,
        read_only: bool,
        sync_mode: DiskSyncMode,
        sync_explicit: bool,
        isolation: IsolationProfile,
        index: usize,
    ) -> Result<Self, String> {
        // Peek magic safely without following symlinks to dispatch KIDOCOW3, KIDOCOW2, or KIDOCOW1.
        let (probe, probe_len) =
            open_regular_nofollow(overlay_path, false, false, "disk overlay")?;
        if probe_len < 8 {
            return Err(format!(
                "disk overlay '{}' too small ({probe_len} bytes)",
                overlay_path.display()
            ));
        }
        let mut magic = [0u8; 8];
        read_exact_at_retry(&probe, 0, &mut magic)
            .map_err(|_| format!("read CoW magic '{}'", overlay_path.display()))?;
        drop(probe);

        if magic == COW3_MAGIC {
            if !ro_layers.is_empty() || cow_store.is_some() {
                return Err(format!(
                    "KIDOCOW3 volume '{}' cannot be combined with --disk-layer or --cow-store",
                    overlay_path.display()
                ));
            }
            let base = base_path.ok_or_else(|| {
                "KIDOCOW3 disk requires --disk-base".to_string()
            })?;
            let mut runtime_patch = cow3_patch.cloned().unwrap_or_default();
            if isolation.is_hardened() {
                let eff = match runtime_patch.isolation {
                    Some(cur) if cur > isolation => cur,
                    _ => isolation,
                };
                runtime_patch.isolation = Some(eff);
            }
            if sync_explicit {
                runtime_patch.sync_on_commit = Some(sync_mode != DiskSyncMode::None);
            }
            let patch_opt = (!runtime_patch.is_empty()).then_some(&runtime_patch);
            let cow3 = Cow3Disk::open_from_path_with_patch(
                overlay_path,
                base,
                patch_opt,
                read_only,
                strict_key,
            )?;
            let eff_sync = if cow3.arena().config().sync_on_commit {
                DiskSyncMode::Full
            } else {
                DiskSyncMode::None
            };
            let disk_bytes = cow3.disk_bytes();
            return Ok(Self::from_backend(
                DiskBackend::Cow3(Box::new(Mutex::new(cow3))),
                disk_bytes,
                read_only,
                eff_sync,
                index,
            ));
        }

        if magic == COW2_MAGIC {
            let cow2 = if let Some(store_dir) = cow_store {
                Cow2Disk::open_from_store(overlay_path, store_dir, read_only, isolation)?
            } else {
                let base = base_path.ok_or_else(|| {
                    "KIDOCOW2 overlay requires --disk-base or --cow-store".to_string()
                })?;
                let chain = BackingChain::open_explicit(base, ro_layers, isolation, 1)?;
                Cow2Disk::open_with_chain(overlay_path, chain, read_only)?
            };
            let disk_bytes = cow2.disk_bytes();
            return Ok(Self::from_backend(
                DiskBackend::Cow2(Box::new(Mutex::new(cow2))),
                disk_bytes,
                read_only,
                sync_mode,
                index,
            ));
        }

        if !ro_layers.is_empty() || cow_store.is_some() {
            return Err(format!(
                "disk overlay '{}' is not KIDOCOW2 (multi-layer chains require KIDOCOW2)",
                overlay_path.display()
            ));
        }
        let base = base_path.ok_or_else(|| "KIDOCOW1 overlay requires --disk-base".to_string())?;
        let cow = CowDisk::open(base, overlay_path, read_only)?;
        let disk_bytes = cow.disk_bytes;
        Ok(Self::from_backend(
            DiskBackend::Cow(Mutex::new(cow)),
            disk_bytes,
            read_only,
            sync_mode,
            index,
        ))
    }

    #[allow(dead_code)]
    pub fn open_cow3(
        handle_path: &Path,
        base_path: &Path,
        cfg_override: Option<&Cow3Config>,
        read_only: bool,
        sync_mode: DiskSyncMode,
        strict_key: Option<[u8; 32]>,
        index: usize,
    ) -> Result<Self, String> {
        let cow3 = Cow3Disk::open_from_path(
            handle_path,
            base_path,
            cfg_override,
            read_only,
            strict_key,
        )?;
        let disk_bytes = cow3.disk_bytes();
        Ok(Self::from_backend(
            DiskBackend::Cow3(Box::new(Mutex::new(cow3))),
            disk_bytes,
            read_only,
            sync_mode,
            index,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_cow3_shared(
        arena_dir: &Path,
        base_path: &Path,
        snap_id: u64,
        cfg_patch: Option<&Cow3ConfigPatch>,
        read_only: bool,
        ephemeral_overlay: bool,
        sync_mode: DiskSyncMode,
        sync_explicit: bool,
        isolation: IsolationProfile,
        strict_key: Option<ZeroizingKey>,
        spill_dir: PathBuf,
        tip_file: Option<PathBuf>,
        index: usize,
    ) -> Result<Self, String> {
        let mut runtime_patch = cfg_patch.cloned().unwrap_or_default();
        if isolation.is_hardened() {
            let eff = match runtime_patch.isolation {
                Some(cur) if cur > isolation => cur,
                _ => isolation,
            };
            runtime_patch.isolation = Some(eff);
        }
        if sync_explicit {
            runtime_patch.sync_on_commit = Some(sync_mode != DiskSyncMode::None);
        }
        let patch_opt = (!runtime_patch.is_empty()).then_some(&runtime_patch);
        let cow3 = Cow3Disk::open_shared_arena(
            arena_dir,
            base_path,
            snap_id,
            patch_opt,
            read_only,
            ephemeral_overlay,
            strict_key,
            spill_dir,
            tip_file,
        )?;
        let eff_sync = if cow3.arena().config().sync_on_commit {
            DiskSyncMode::Full
        } else {
            DiskSyncMode::None
        };
        let disk_bytes = cow3.disk_bytes();
        Ok(Self::from_backend(
            DiskBackend::Cow3(Box::new(Mutex::new(cow3))),
            disk_bytes,
            read_only,
            eff_sync,
            index,
        ))
    }

    pub fn is_cow3(&self) -> bool {
        self.backend
            .read()
            .map(|g| matches!(*g, DiskBackend::Cow3(_)))
            .unwrap_or(false)
    }

    #[allow(dead_code)]
    pub fn is_cow3_ephemeral_overlay(&self) -> bool {
        self.backend
            .read()
            .ok()
            .is_some_and(|g| match &*g {
                DiskBackend::Cow3(cow3) => cow3.lock().is_ok_and(|c| c.is_ephemeral_overlay()),
                _ => false,
            })
    }

    pub fn commit_cow3_snapshot(&self) -> Result<u64, String> {
        let _quiesce = self.jobs.acquire_quiesce();
        let guard = self
            .backend
            .read()
            .map_err(|_| "disk backend lock poisoned".to_string())?;
        let _commit_guard = self
            .cow3_commit_mu
            .lock()
            .map_err(|_| "KIDOCOW3 commit lock poisoned".to_string())?;
        match &*guard {
            DiskBackend::Cow3(cow3) => {
                let mut g = cow3
                    .lock()
                    .map_err(|_| "KIDOCOW3 backend lock poisoned".to_string())?;
                let res = g.commit_snapshot();
                self.cow3_deferred_retire_pending
                    .store(g.has_deferred_retire_tips(), Ordering::Release);
                self.metrics.sync_cow3(&g);
                res
            }
            _ => Err("KIDOCOW3 snapshot commit requires a KIDOCOW3 disk backend".to_string()),
        }
    }

    pub fn delete_cow3_snapshot(&self, snap_id: u64) -> Result<(), String> {
        let _quiesce = self.jobs.acquire_quiesce();
        let guard = self
            .backend
            .read()
            .map_err(|_| "disk backend lock poisoned".to_string())?;
        let _commit_guard = self
            .cow3_commit_mu
            .lock()
            .map_err(|_| "KIDOCOW3 commit lock poisoned".to_string())?;
        match &*guard {
            DiskBackend::Cow3(cow3) => {
                let mut g = cow3
                    .lock()
                    .map_err(|_| "KIDOCOW3 backend lock poisoned".to_string())?;
                let res = g.delete_snapshot(snap_id);
                self.cow3_deferred_retire_pending
                    .store(g.has_deferred_retire_tips(), Ordering::Release);
                res
            }
            _ => Err("KIDOCOW3 snapshot delete requires a KIDOCOW3 disk backend".to_string()),
        }
    }

    #[allow(dead_code)]
    pub fn run_cow3_gc(&self) -> Result<(), String> {
        let _quiesce = self.jobs.acquire_quiesce();
        let guard = self
            .backend
            .read()
            .map_err(|_| "disk backend lock poisoned".to_string())?;
        let _commit_guard = self
            .cow3_commit_mu
            .lock()
            .map_err(|_| "KIDOCOW3 commit lock poisoned".to_string())?;
        match &*guard {
            DiskBackend::Cow3(cow3) => {
                let mut g = cow3
                    .lock()
                    .map_err(|_| "KIDOCOW3 backend lock poisoned".to_string())?;
                let _ = g.run_gc()?;
                self.cow3_deferred_retire_pending
                    .store(g.has_deferred_retire_tips(), Ordering::Release);
                self.metrics.sync_cow3(&g);
                Ok(())
            }
            _ => Err("KIDOCOW3 GC requires a KIDOCOW3 disk backend".to_string()),
        }
    }

    fn drain_cow3_deferred_retire_tips(&self) {
        let Ok(guard) = self.backend.read() else {
            return;
        };
        let Ok(_commit_guard) = self.cow3_commit_mu.lock() else {
            return;
        };
        if let DiskBackend::Cow3(cow3) = &*guard {
            if let Ok(mut g) = cow3.lock() {
                g.drain_deferred_retire_tips();
                self.cow3_deferred_retire_pending
                    .store(g.has_deferred_retire_tips(), Ordering::Release);
            }
        }
    }

    /// Commits a `KIDOCOW3` snapshot and records `<snap_id>\n` atomically at `dst_path`.
    /// Only rolls back `snap_id` on pre-rename errors; once `renameat` may have published
    /// `dst_path`, preserves `snap_id` so the promoted tip never references a deleted snapshot.
    pub fn commit_cow3_snapshot_to_file(&self, dst_path: &Path) -> Result<u64, String> {
        self.commit_cow3_snapshot_to_file_with(
            dst_path,
            crate::virtio::cow3::write_tip_file_atomic_typed,
        )
    }

    fn commit_cow3_snapshot_to_file_with<F>(
        &self,
        dst_path: &Path,
        write_tip: F,
    ) -> Result<u64, String>
    where
        F: FnOnce(&Path, u64) -> Result<(), crate::virtio::cow3::TipWriteError>,
    {
        let snap_id = self.commit_cow3_snapshot()?;
        if let Err(e) = write_tip(dst_path, snap_id) {
            if matches!(e, crate::virtio::cow3::TipWriteError::PreRename(_)) {
                let _ = self.delete_cow3_snapshot(snap_id);
            }
            return Err(format!(
                "write KIDOCOW3 snapshot metadata '{}': {}",
                dst_path.display(),
                e.into_message()
            ));
        }
        Ok(snap_id)
    }

    /// Exports a portable logical `KC3DLT01` delta of a `KIDOCOW3` disk relative to
    /// `parent_snap_id` (0 = base image) without modifying the local arena.
    pub fn export_cow3_delta(
        &self,
        parent_snap_id: u64,
        dst_path: &Path,
    ) -> Result<crate::virtio::cow3::DeltaExportStats, String> {
        let _quiesce = self.jobs.acquire_quiesce();
        let guard = self
            .backend
            .read()
            .map_err(|_| "disk backend lock poisoned".to_string())?;
        let _commit_guard = self
            .cow3_commit_mu
            .lock()
            .map_err(|_| "KIDOCOW3 commit lock poisoned".to_string())?;
        match &*guard {
            DiskBackend::Cow3(cow3) => cow3
                .lock()
                .map_err(|_| "KIDOCOW3 backend lock poisoned".to_string())?
                .export_delta_live(parent_snap_id, dst_path),
            _ => Err("KC3DLT01 delta export requires a KIDOCOW3 disk backend".to_string()),
        }
    }

    #[allow(dead_code)]
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    #[allow(dead_code)]
    pub fn cow3_active_snap_id(&self) -> Option<u64> {
        let guard = self.backend.read().ok()?;
        match &*guard {
            DiskBackend::Cow3(cow3) => cow3.lock().ok().map(|g| g.active_snap_id()),
            _ => None,
        }
    }

    /// Exports a portable logical `KC3DLT01` delta between two already-committed snapshots
    /// (`target_snap_id` relative to `parent_snap_id`, `0` = base image).
    #[allow(dead_code)]
    pub fn export_cow3_snapshot_delta(
        &self,
        target_snap_id: u64,
        parent_snap_id: u64,
        dst_path: &Path,
    ) -> Result<crate::virtio::cow3::DeltaExportStats, String> {
        let _quiesce = self.jobs.acquire_quiesce();
        let guard = self
            .backend
            .read()
            .map_err(|_| "disk backend lock poisoned".to_string())?;
        let _commit_guard = self
            .cow3_commit_mu
            .lock()
            .map_err(|_| "KIDOCOW3 commit lock poisoned".to_string())?;
        match &*guard {
            DiskBackend::Cow3(cow3) => cow3
                .lock()
                .map_err(|_| "KIDOCOW3 backend lock poisoned".to_string())?
                .export_delta_snapshot(target_snap_id, parent_snap_id, dst_path),
            _ => Err("KC3DLT01 delta export requires a KIDOCOW3 disk backend".to_string()),
        }
    }

    /// Exports an immutable committed `KIDOCOW3` snapshot delta during a live VM pre-copy
    /// round. On shared arenas, opens an independent read-only arena handle after releasing
    /// `Mutex<Cow3Disk>` so live guest disk I/O proceeds concurrently without stalling.
    #[allow(dead_code)]
    pub fn export_cow3_snapshot_delta_live(
        &self,
        target_snap_id: u64,
        parent_snap_id: u64,
        dst_path: &Path,
    ) -> Result<crate::virtio::cow3::DeltaExportStats, String> {
        let ro_handle = {
            let guard = self
                .backend
                .read()
                .map_err(|_| "disk backend lock poisoned".to_string())?;
            match &*guard {
                DiskBackend::Cow3(cow3) => cow3
                    .lock()
                    .map_err(|_| "KIDOCOW3 backend lock poisoned".to_string())?
                    .ro_export_handle(),
                _ => {
                    return Err(
                        "KC3DLT01 delta export requires a KIDOCOW3 disk backend".to_string()
                    );
                }
            }
        };
        if let Some(handle) = ro_handle {
            handle.export_delta_snapshot(target_snap_id, parent_snap_id, dst_path)
        } else {
            self.export_cow3_snapshot_delta(target_snap_id, parent_snap_id, dst_path)
        }
    }

    /// Handles control-socket `COW3_EXPORT_DELTA <out_path>[\t<parent_snap_id>]` commands.
    #[allow(dead_code)]
    pub fn handle_export_delta_cmd(
        &self,
        arg: &str,
    ) -> Result<crate::virtio::cow3::DeltaExportStats, String> {
        let (path_str, parent_snap_id) = if let Some((p, parent_s)) = arg.split_once('\t') {
            if parent_s.contains('\t') {
                return Err("invalid COW3_EXPORT_DELTA arguments".to_string());
            }
            let pid = parent_s
                .parse::<u64>()
                .map_err(|_| format!("invalid COW3_EXPORT_DELTA parent_snap_id '{parent_s}'"))?;
            (p, pid)
        } else {
            (arg, 0)
        };
        let dst = validate_abs_control_path(path_str, "COW3_EXPORT_DELTA destination")?;
        self.export_cow3_delta(parent_snap_id, dst)
    }

    pub fn open_ephemeral(
        base_path: &Path,
        ro_layers: &[PathBuf],
        read_only: bool,
        sync_mode: DiskSyncMode,
        mem_cfg: MemCowConfig,
        index: usize,
    ) -> Result<Self, String> {
        let chain = BackingChain::open_explicit(base_path, ro_layers, mem_cfg.isolation, 0)?;
        let mem_cow = MemCowDisk::new(chain, read_only, mem_cfg);
        let disk_bytes = mem_cow.disk_bytes();
        Ok(Self::from_backend(
            DiskBackend::MemCow(Box::new(Mutex::new(mem_cow))),
            disk_bytes,
            read_only,
            sync_mode,
            index,
        ))
    }

    pub fn is_ephemeral(&self) -> bool {
        self.backend
            .read()
            .map(|g| matches!(*g, DiskBackend::MemCow(_)))
            .unwrap_or(false)
    }

    /// Promotes an ephemeral `MemCowDisk` overlay into an immutable `KIDOCOW2` layer file.
    pub fn promote_to_cow2(&self, dst_path: &Path) -> Result<u64, String> {
        self.drain_inflight();
        let guard = self
            .backend
            .read()
            .map_err(|_| "disk backend lock poisoned".to_string())?;
        match &*guard {
            DiskBackend::MemCow(mem_cow) => mem_cow
                .lock()
                .map_err(|_| "ephemeral disk backend lock poisoned".to_string())?
                .promote_to_cow2(dst_path),
            _ => Err("disk promotion is only applicable to ephemeral in-memory disks".to_string()),
        }
    }

    /// Promotes a live ephemeral `MemCowDisk` directly into a fresh `KIDOCOW3` arena backed by
    /// `base_path` (with `KIDOBLK-SPARSE01` Merkle base digest and optional AES-256-XTS
    /// encryption), commits all live dirty blocks and tombstones into an initial durable
    /// `KIDOCOW3` snapshot, optionally writes `<snap_id>\n` atomically to `tip_file`, and
    /// switches this `VirtioBlk` cleanly onto a shared-arena `Cow3Disk` overlay.
    ///
    /// On any error before the final swap, the live `MemCowDisk` remains untouched.
    pub fn promote_ephemeral_to_cow3(
        &self,
        arena_dir: &Path,
        base_path: &Path,
        cfg: Cow3Config,
        live_patch: Option<&Cow3ConfigPatch>,
        strict_key: Option<ZeroizingKey>,
        tip_file: Option<&Path>,
    ) -> Result<u64, String> {
        cfg.validate()?;
        self.drain_inflight();
        let mut backend_guard = self
            .backend
            .write()
            .map_err(|_| "disk backend lock poisoned".to_string())?;
        let mem_mutex = match &*backend_guard {
            DiskBackend::MemCow(m) => m,
            DiskBackend::Cow3(_) => {
                return Err("disk is already KIDOCOW3; cannot promote ephemeral disk".to_string());
            }
            _ => {
                return Err(
                    "KIDOCOW3 disk promotion is only applicable to ephemeral in-memory disks"
                        .to_string(),
                );
            }
        };
        let mut mem_cow = mem_mutex
            .lock()
            .map_err(|_| "ephemeral disk backend lock poisoned".to_string())?;

        if cfg.isolation < mem_cow.isolation() {
            return Err(format!(
                "cannot downgrade {} ephemeral disk to {} KIDOCOW3 arena",
                mem_cow.isolation().as_str(),
                cfg.isolation.as_str()
            ));
        }
        match cfg.isolation {
            IsolationProfile::Standard => {
                if strict_key.is_some() {
                    return Err(
                        "strict_key is only valid under --isolation=tenant or --isolation=strict"
                            .to_string(),
                    );
                }
            }
            IsolationProfile::Tenant | IsolationProfile::Strict => {
                let Some(ref k) = strict_key else {
                    return Err(format!(
                        "{} KIDOCOW3 promotion requires a 32-byte per-tenant master key",
                        cfg.isolation.as_str()
                    ));
                };
                if k.0 == [0u8; 32] {
                    return Err(format!(
                        "{} KIDOCOW3 master key must be non-zero",
                        cfg.isolation.as_str()
                    ));
                }
            }
        }

        // Verify candidate base_path matches the live ephemeral disk's backing base BEFORE
        // creating any arena files (fast O(1) open_key check for hardlinks; KIDOBLK-SPARSE01
        // constant-time digest match for cross-device clones).
        mem_cow.verify_base_file_unchanged()?;
        let expected_disk_bytes = mem_cow.disk_bytes();
        let orig_open_key = mem_cow.base_open_key();
        let mut expected_sparse_sha: Option<[u8; 32]> = None;
        {
            let mut cand = BaseDiskReader::open_lazy(base_path, cfg.isolation)?;
            let cand_disk_bytes = (cand.len() / SECTOR_SIZE) * SECTOR_SIZE;
            if cand_disk_bytes != expected_disk_bytes {
                return Err(format!(
                    "promoted KIDOCOW3 base '{}' disk size ({cand_disk_bytes} B) does not match live ephemeral disk ({expected_disk_bytes} B)",
                    base_path.display()
                ));
            }
            if cand.open_key() != orig_open_key {
                let orig_sha = mem_cow.base_sparse_sha256()?;
                let cand_sha = cand.sparse_sha256()?;
                if !constant_time_eq32(&orig_sha, &cand_sha) {
                    return Err(format!(
                        "promoted KIDOCOW3 base '{}' does not match live ephemeral base image",
                        base_path.display()
                    ));
                }
                expected_sparse_sha = Some(orig_sha);
            }
        }

        let mut arena =
            Cow3Arena::create_with_key(arena_dir, base_path, cfg.clone(), strict_key.as_ref())?;
        if arena.disk_bytes() != expected_disk_bytes {
            return Err(format!(
                "created KIDOCOW3 arena disk_bytes ({}) does not match live ephemeral disk ({expected_disk_bytes})",
                arena.disk_bytes()
            ));
        }
        let arena_base_key = arena
            .base()
            .ok_or_else(|| "newly created KIDOCOW3 arena missing base reader".to_string())?
            .open_key();
        if arena_base_key != orig_open_key {
            let orig_sha = match expected_sparse_sha {
                Some(s) => s,
                None => mem_cow.base_sparse_sha256()?,
            };
            if !constant_time_eq32(&orig_sha, &arena.header().base_sha256) {
                return Err(format!(
                    "promoted KIDOCOW3 base '{}' changed during arena initialization",
                    base_path.display()
                ));
            }
        }

        let sorted_entries = mem_cow.sorted_promoted_entries()?;
        let snap_id = arena.commit_streaming_sync(0, &sorted_entries, |blk, dst| {
            mem_cow.read_promoted_block(blk, dst)
        })?;

        let mut runtime_patch = live_patch.cloned().unwrap_or_default();
        if runtime_patch.ram_budget.is_none() {
            runtime_patch.ram_budget = Some(mem_cow.ram_budget());
        }
        // Preserve any non-zero live write quota so promotion never relaxes a container's quota.
        let live_quota = match (mem_cow.disk_quota(), runtime_patch.disk_quota.unwrap_or(0)) {
            (0, q) => q,
            (q, 0) => q,
            (a, b) => a.min(b),
        };
        runtime_patch.disk_quota = Some(live_quota);
        if cfg.isolation.is_hardened() {
            let eff = match runtime_patch.isolation {
                Some(cur) if cur > cfg.isolation => cur,
                _ => cfg.isolation,
            };
            runtime_patch.isolation = Some(eff);
        }
        let spill_dir = mem_cow.spill_dir().to_path_buf();
        // Release the exclusive arena writer lock so shared open and concurrent forks/inspects
        // can access the arena immediately.
        drop(arena);

        let cow3 = Cow3Disk::open_shared_arena(
            arena_dir,
            base_path,
            snap_id,
            Some(&runtime_patch),
            self.read_only,
            true,
            strict_key,
            spill_dir,
            None,
        )?;

        if let Some(tf) = tip_file {
            write_tip_file_atomic(tf, snap_id)?;
        }

        drop(mem_cow);
        self.metrics.sync_cow3(&cow3);
        *backend_guard = DiskBackend::Cow3(Box::new(Mutex::new(cow3)));
        self.dirty_write_seq.fetch_add(1, Ordering::AcqRel);
        Ok(snap_id)
    }

    /// Executes a `PROMOTE_DISK <arg>` control socket command for a paused VM.
    ///
    /// Supports both:
    /// - `COW3\tarena=<abs>\tbase=<abs>\ttip=<abs>[\tisolation=...][\tkey=<abs>][\tpreset=...][\tconf=<abs>][\topt=K=V]...`
    ///   to promote a live ephemeral `MemCowDisk` directly into a `KIDOCOW3` arena.
    /// - `<abs_path>` (legacy single-path form): commits a `KIDOCOW3` snapshot metadata file when
    ///   already on `KIDOCOW3`, or promotes to legacy `KIDOCOW2` otherwise.
    pub fn handle_promote_disk_cmd(&self, arg: &str) -> Result<(), String> {
        if let Some(rest) = arg.strip_prefix("COW3\t") {
            return self.handle_promote_disk_cow3_cmd(rest);
        }
        let p = validate_abs_control_path(arg, "promote disk destination")?;
        if self.is_cow3() {
            self.commit_cow3_snapshot_to_file(p)?;
        } else {
            self.promote_to_cow2(p)?;
        }
        Ok(())
    }

    fn handle_promote_disk_cow3_cmd(&self, rest: &str) -> Result<(), String> {
        const MAX_DISK_OPTS: usize = 64;
        let mut arena_dir: Option<&Path> = None;
        let mut base_path: Option<&Path> = None;
        let mut tip_path: Option<&Path> = None;
        let mut key_path: Option<&Path> = None;
        let mut conf_path: Option<&Path> = None;
        let mut preset: Option<Cow3Profile> = None;
        let mut req_iso: Option<IsolationProfile> = None;
        let mut disk_opts: Vec<String> = Vec::new();
        let mut explicit_ram_budget = false;

        for part in rest.split('\t') {
            if part.is_empty() {
                return Err("PROMOTE_DISK COW3: empty argument token".to_string());
            }
            let Some((k, v)) = part.split_once('=') else {
                return Err(format!("PROMOTE_DISK COW3: invalid argument '{part}'"));
            };
            match k {
                "arena" => {
                    if arena_dir.is_some() {
                        return Err("PROMOTE_DISK COW3: duplicate arena".to_string());
                    }
                    arena_dir = Some(validate_abs_control_path(v, "PROMOTE_DISK COW3 arena")?);
                }
                "base" => {
                    if base_path.is_some() {
                        return Err("PROMOTE_DISK COW3: duplicate base".to_string());
                    }
                    base_path = Some(validate_abs_control_path(v, "PROMOTE_DISK COW3 base")?);
                }
                "tip" => {
                    if tip_path.is_some() {
                        return Err("PROMOTE_DISK COW3: duplicate tip".to_string());
                    }
                    tip_path = Some(validate_abs_control_path(v, "PROMOTE_DISK COW3 tip")?);
                }
                "key" => {
                    if key_path.is_some() {
                        return Err("PROMOTE_DISK COW3: duplicate key".to_string());
                    }
                    key_path = Some(validate_abs_control_path(v, "PROMOTE_DISK COW3 key")?);
                }
                "conf" => {
                    if conf_path.is_some() {
                        return Err("PROMOTE_DISK COW3: duplicate conf".to_string());
                    }
                    conf_path = Some(validate_abs_control_path(v, "PROMOTE_DISK COW3 conf")?);
                }
                "preset" => {
                    if preset.is_some() {
                        return Err("PROMOTE_DISK COW3: duplicate preset".to_string());
                    }
                    preset = Some(Cow3Profile::parse(v)?);
                }
                "isolation" => {
                    if req_iso.is_some() {
                        return Err("PROMOTE_DISK COW3: duplicate isolation".to_string());
                    }
                    req_iso = Some(IsolationProfile::parse(v)?);
                }
                "opt" => {
                    if disk_opts.len() >= MAX_DISK_OPTS {
                        return Err(format!(
                            "PROMOTE_DISK COW3: too many opt entries (max {MAX_DISK_OPTS})"
                        ));
                    }
                    if let Some((ok, _)) = v.split_once('=') {
                        if ok.trim().eq_ignore_ascii_case("ram_budget") {
                            explicit_ram_budget = true;
                        }
                    }
                    disk_opts.push(v.to_string());
                }
                other => {
                    return Err(format!("PROMOTE_DISK COW3: unknown field '{other}'"));
                }
            }
        }

        let arena_dir =
            arena_dir.ok_or_else(|| "PROMOTE_DISK COW3: arena is required".to_string())?;
        let base_path =
            base_path.ok_or_else(|| "PROMOTE_DISK COW3: base is required".to_string())?;
        let tip_path =
            tip_path.ok_or_else(|| "PROMOTE_DISK COW3: tip is required".to_string())?;

        let (live_iso, live_ram_budget) = {
            let guard = self
                .backend
                .read()
                .map_err(|_| "disk backend lock poisoned".to_string())?;
            match &*guard {
                DiskBackend::MemCow(m) => {
                    let g = m
                        .lock()
                        .map_err(|_| "ephemeral disk backend lock poisoned".to_string())?;
                    (g.isolation(), g.ram_budget())
                }
                DiskBackend::Cow3(_) => {
                    return Err(
                        "PROMOTE_DISK COW3: disk is already KIDOCOW3".to_string(),
                    );
                }
                _ => {
                    return Err(
                        "PROMOTE_DISK COW3 requires an ephemeral in-memory disk".to_string(),
                    );
                }
            }
        };

        if let Some(ri) = req_iso {
            if ri < live_iso {
                return Err(format!(
                    "PROMOTE_DISK COW3: cannot downgrade isolation from {} to {}",
                    live_iso.as_str(),
                    ri.as_str()
                ));
            }
        }
        let base_iso = match req_iso {
            Some(ri) => Some(ri.max(live_iso)),
            None if live_iso != IsolationProfile::Standard => Some(live_iso),
            None => None,
        };
        let (mut patch, eff_iso) =
            resolve_cow3_cli_patch(preset, conf_path, &disk_opts, base_iso)?;
        let cfg = patch.to_full_config()?;
        if !explicit_ram_budget {
            patch.ram_budget = Some(live_ram_budget);
        }

        let mut generated_key: Option<&Path> = None;
        let strict_key = match eff_iso {
            IsolationProfile::Standard => {
                if key_path.is_some() {
                    return Err(
                        "PROMOTE_DISK COW3: key is only valid under --isolation=tenant or --isolation=strict"
                            .to_string(),
                    );
                }
                None
            }
            IsolationProfile::Tenant | IsolationProfile::Strict => {
                let kp = key_path.ok_or_else(|| {
                    format!(
                        "PROMOTE_DISK COW3: --isolation={} requires key path",
                        eff_iso.as_str()
                    )
                })?;
                let key = generate_strict_key_file(kp)?;
                generated_key = Some(kp);
                Some(key)
            }
        };

        let res = self.promote_ephemeral_to_cow3(
            arena_dir,
            base_path,
            cfg,
            Some(&patch),
            strict_key,
            Some(tip_path),
        );
        if let Err(e) = res {
            if let Some(kp) = generated_key {
                zeroize_and_unlink_key_file(kp);
            }
            return Err(e);
        }
        Ok(())
    }

    fn from_backend(
        backend: DiskBackend,
        disk_bytes: u64,
        read_only: bool,
        sync_mode: DiskSyncMode,
        index: usize,
    ) -> Self {
        let capacity_sectors = disk_bytes / SECTOR_SIZE;
        let mut disk_id = [0u8; 20];
        let label = format!("kido-blk{index}");
        let copy_len = label.len().min(disk_id.len());
        disk_id[..copy_len].copy_from_slice(&label.as_bytes()[..copy_len]);

        let mut config = [0u8; 64];
        config[0..8].copy_from_slice(&capacity_sectors.to_le_bytes());
        config[8..12].copy_from_slice(&DEFAULT_SIZE_MAX.to_le_bytes());
        config[12..16].copy_from_slice(&DEFAULT_SEG_MAX.to_le_bytes());
        config[20..24].copy_from_slice(&DEFAULT_BLK_SIZE.to_le_bytes());
        config[36..40].copy_from_slice(&MAX_DISCARD_SECTORS.to_le_bytes());
        config[40..44].copy_from_slice(&(MAX_DISCARD_SEGS as u32).to_le_bytes());
        config[44..48].copy_from_slice(&DISCARD_SECTOR_ALIGN.to_le_bytes());

        let metrics = Arc::new(BlkMetrics::default());
        if let DiskBackend::Cow3(ref cow3) = backend {
            if let Ok(g) = cow3.lock() {
                metrics.sync_cow3(&g);
            }
        }

        Self {
            backend: RwLock::new(backend),
            cow3_commit_mu: Mutex::new(()),
            cow3_deferred_retire_pending: Arc::new(AtomicBool::new(false)),
            disk_bytes,
            read_only,
            sync_mode,
            disk_id,
            config,
            metrics,
            dirty_write_seq: AtomicU64::new(0),
            flushed_write_seq: AtomicU64::new(0),
            flush_executed: AtomicU64::new(0),
            flush_coalesced: AtomicU64::new(0),
            vpci: OnceLock::new(),
            jobs: Arc::new(BlkJobQueue::new()),
            deferred_notify: AtomicBool::new(false),
            workers_started: AtomicBool::new(false),
            workers: Mutex::new(Vec::new()),
            worker_pin_cpus: Mutex::new(Vec::new()),
        }
    }

    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub fn set_worker_pin_cpus(&self, cpus: Vec<usize>) {
        *self.worker_pin_cpus.lock().unwrap() = cpus;
    }

    #[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
    pub fn is_encrypted(&self) -> bool {
        let Ok(guard) = self.backend.read() else {
            return false;
        };
        match &*guard {
            DiskBackend::Raw(_) | DiskBackend::Cow(_) | DiskBackend::Cow2(_) => false,
            DiskBackend::Cow3(cow3) => cow3.lock().is_ok_and(|g| g.is_encrypted()),
            DiskBackend::MemCow(mem) => mem.lock().is_ok_and(|g| g.is_encrypted()),
        }
    }

    #[allow(dead_code)]
    pub fn start_workers(
        self: &Arc<Self>,
        vpci: Arc<VirtioPciDevice>,
        mem: Arc<GuestMemory>,
    ) -> Result<(), String> {
        self.start_workers_with_config(vpci, mem, BlkWorkerConfig::AUTO)
    }

    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub fn start_workers_with_config(
        self: &Arc<Self>,
        vpci: Arc<VirtioPciDevice>,
        mem: Arc<GuestMemory>,
        worker_cfg: BlkWorkerConfig,
    ) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        {
            self.start_workers_with_config_and_ioevent(vpci, mem, worker_cfg, None)
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.start_workers_inner(vpci, mem, worker_cfg)
        }
    }

    /// Creates and attaches the Linux `epoll` waiter + `ioeventfd` BEFORE any `KVM_IOEVENTFD`
    /// is registered with `PciBus`/KVM, so initialization failure cleanly falls back to MMIO +
    /// condvar without ever arming an unread kernel `ioeventfd`.
    #[cfg(target_os = "linux")]
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub fn prepare_ioevent(&self) -> Result<Arc<OwnedFd>, String> {
        let efd = Arc::new(create_nonblock_eventfd()?);
        self.jobs.attach_ioevent(Arc::clone(&efd))?;
        Ok(efd)
    }

    #[cfg(test)]
    pub fn set_idle_spin_iters(&self, iters: usize) {
        self.jobs.set_idle_spin_iters(iters);
    }

    #[cfg(target_os = "linux")]
    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub fn start_workers_with_config_and_ioevent(
        self: &Arc<Self>,
        vpci: Arc<VirtioPciDevice>,
        mem: Arc<GuestMemory>,
        worker_cfg: BlkWorkerConfig,
        ioevent_fd: Option<Arc<OwnedFd>>,
    ) -> Result<(), String> {
        let worker_count = worker_cfg.effective_count();
        if worker_count == 0 {
            return Ok(());
        }
        if let Some(efd) = ioevent_fd {
            self.jobs.attach_ioevent(efd)?;
        }
        self.start_workers_inner(vpci, mem, worker_cfg)
    }

    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    fn start_workers_inner(
        self: &Arc<Self>,
        vpci: Arc<VirtioPciDevice>,
        mem: Arc<GuestMemory>,
        worker_cfg: BlkWorkerConfig,
    ) -> Result<(), String> {
        let worker_count = worker_cfg.effective_count();
        if worker_count == 0 {
            return Ok(());
        }
        let mut workers = self.workers.lock().unwrap();
        if !workers.is_empty() {
            return Err("VirtioBlk workers already started".to_string());
        }
        let _ = self.vpci.set(Arc::downgrade(&vpci));
        self.jobs
            .set_idle_spin_iters(worker_cfg.effective_idle_spin_iters(self.jobs.has_ioevent()));
        let pin_cpus: Arc<[usize]> = Arc::from(self.worker_pin_cpus.lock().unwrap().as_slice());
        let mut spawn_err: Option<String> = None;
        for idx in 0..worker_count {
            let blk_weak = Arc::downgrade(self);
            let jobs = Arc::clone(&self.jobs);
            let vpci_weak = Arc::downgrade(&vpci);
            let mem_arc = Arc::clone(&mem);
            let t_pin = Arc::clone(&pin_cpus);
            let retire_pending = Arc::clone(&self.cow3_deferred_retire_pending);
            match thread::Builder::new()
                .name(format!("virtioblk-{idx}"))
                .spawn(move || {
                    Self::worker_loop(blk_weak, jobs, vpci_weak, mem_arc, t_pin, retire_pending)
                })
            {
                Ok(handle) => workers.push(handle),
                Err(e) => {
                    spawn_err = Some(format!("spawn virtioblk worker {idx}: {e}"));
                    break;
                }
            }
        }
        if let Some(err) = spawn_err {
            drop(workers);
            self.shutdown();
            return Err(err);
        }
        self.workers_started.store(true, Ordering::Release);
        Ok(())
    }

    pub fn drain_inflight(&self) {
        if self.workers_started.load(Ordering::Acquire) || !self.workers.lock().unwrap().is_empty()
        {
            #[cfg(target_os = "linux")]
            if self.jobs.has_ioevent() {
                const MAX_DRAIN_ROUNDS: usize = MAX_BLK_QUEUE_DEPTH * 4;
                for _ in 0..MAX_DRAIN_ROUNDS {
                    if !self.jobs.drain_quiescent_or_claim_ioevent(true) {
                        return;
                    }
                    let kick_guard = KickConsumerGuard(&self.jobs);
                    let progressed = self
                        .vpci
                        .get()
                        .and_then(Weak::upgrade)
                        .is_some_and(|vpci| vpci.queue_ready(0) && vpci.inject_queue_checked(0));
                    drop(kick_guard);
                    if !progressed {
                        self.jobs.drain();
                        return;
                    }
                }
                self.jobs.drain();
                return;
            }
            self.jobs.drain();
        }
    }

    fn drain_for_reset(&self) {
        if self.workers_started.load(Ordering::Acquire) || !self.workers.lock().unwrap().is_empty()
        {
            self.jobs.drain_for_reset();
        }
    }

    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub fn shutdown(&self) {
        self.workers_started.store(false, Ordering::Release);
        self.jobs.drain();
        self.jobs.close();
        let handles: Vec<JoinHandle<()>> = std::mem::take(&mut *self.workers.lock().unwrap());
        let me = thread::current().id();
        for h in handles {
            if h.thread().id() != me {
                let _ = h.join();
            }
        }
    }

    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    fn worker_loop(
        blk_weak: Weak<Self>,
        jobs: Arc<BlkJobQueue>,
        vpci_weak: Weak<VirtioPciDevice>,
        mem: Arc<GuestMemory>,
        pin_cpus: Arc<[usize]>,
        retire_pending: Arc<AtomicBool>,
    ) {
        #[cfg(target_os = "linux")]
        if !pin_cpus.is_empty() {
            let _ = crate::affinity::pin_current_thread(&pin_cpus);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = pin_cpus;
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        crate::hvf_qos::apply_role(crate::hvf_qos::QosRole::IoFast);
        let mut prev_kind: Option<BlkJobKind> = None;
        loop {
            match jobs.finish_and_pop_next_or_retire(prev_kind, &vpci_weak, Some(&retire_pending)) {
                WorkerWake::Closed => break,
                WorkerWake::IdleRetireTick => {
                    if let Some(blk) = blk_weak.upgrade() {
                        blk.drain_cow3_deferred_retire_tips();
                    }
                    prev_kind = None;
                }
                WorkerWake::Job(job) => {
                    let kind = job.kind;
                    if let (Some(blk), Some(vpci)) = (blk_weak.upgrade(), vpci_weak.upgrade()) {
                        if vpci.reset_generation() == job.expected_gen {
                            let (status_gpa, status, used_len) = if job.oversized {
                                let status_gpa = job
                                    .chain
                                    .descriptors
                                    .last()
                                    .filter(|d| d.is_write() && d.len >= 1)
                                    .map(|d| d.addr);
                                let used_len = u32::from(status_gpa.is_some());
                                (status_gpa, VIRTIO_BLK_S_IOERR, used_len)
                            } else {
                                blk.execute_chain_deferred_status(&job.chain, job.header, &mem)
                            };
                            vpci.complete_used_status(
                                job.queue_index,
                                job.head_index,
                                job.expected_gen,
                                status_gpa,
                                status,
                                used_len,
                            );
                            if vpci.reset_generation() == job.expected_gen
                                && blk.deferred_notify.swap(false, Ordering::AcqRel)
                            {
                                vpci.inject_queue(job.queue_index);
                            }
                        }
                    }
                    prev_kind = Some(kind);
                }
            }
        }
    }

    #[cfg(test)]
    pub fn flush_counts(&self) -> (u64, u64) {
        (
            self.flush_executed.load(Ordering::Relaxed),
            self.flush_coalesced.load(Ordering::Relaxed),
        )
    }

    #[allow(dead_code)]
    pub fn metrics(&self) -> Arc<BlkMetrics> {
        Arc::clone(&self.metrics)
    }

    pub fn metrics_snapshot(&self) -> BlkMetricsSnapshot {
        self.metrics.snapshot()
    }

    pub fn disk_bytes(&self) -> u64 {
        self.disk_bytes
    }

    #[cfg(test)]
    pub fn capacity_sectors(&self) -> u64 {
        self.disk_bytes / SECTOR_SIZE
    }

    #[inline]
    fn parse_chain_header(chain: &DescriptorChain, mem: &GuestMemory) -> Option<ParsedBlkHeader> {
        if chain.descriptors.len() < 2 {
            return None;
        }
        let hdr_desc = chain.descriptors[0];
        if hdr_desc.is_write() || hdr_desc.len < 16 {
            return None;
        }
        let mut hdr = [0u8; 16];
        if mem.read_slice(hdr_desc.addr, &mut hdr).is_err() {
            return None;
        }
        Some(ParsedBlkHeader {
            req_type: u32::from_le_bytes(hdr[0..4].try_into().unwrap()),
            sector: u64::from_le_bytes(hdr[8..16].try_into().unwrap()),
        })
    }

    #[inline]
    fn header_job_kind(header: Option<ParsedBlkHeader>) -> BlkJobKind {
        match header.map(|h| h.req_type) {
            Some(VIRTIO_BLK_T_OUT | VIRTIO_BLK_T_DISCARD) => BlkJobKind::Write,
            Some(VIRTIO_BLK_T_FLUSH) => BlkJobKind::Flush,
            _ => BlkJobKind::Read,
        }
    }

    #[cfg(test)]
    #[inline]
    fn header_is_exclusive(header: Option<ParsedBlkHeader>) -> bool {
        Self::header_job_kind(header) != BlkJobKind::Read
    }

    fn execute_chain_deferred_status(
        &self,
        chain: &DescriptorChain,
        header: Option<ParsedBlkHeader>,
        mem: &GuestMemory,
    ) -> (Option<u64>, u8, u32) {
        if chain.descriptors.len() < 2 {
            return (None, VIRTIO_BLK_S_IOERR, 0);
        }
        let hdr_desc = chain.descriptors[0];
        let status_desc = *chain.descriptors.last().unwrap();
        if hdr_desc.is_write() || hdr_desc.len < 16 {
            return (None, VIRTIO_BLK_S_IOERR, 0);
        }
        if !status_desc.is_write() || status_desc.len < 1 {
            return (None, VIRTIO_BLK_S_IOERR, 0);
        }

        let Some(ParsedBlkHeader { req_type, sector }) = header else {
            return (None, VIRTIO_BLK_S_IOERR, 0);
        };
        let data_descs = &chain.descriptors[1..chain.descriptors.len() - 1];

        let (status, data_written) = match req_type {
            VIRTIO_BLK_T_IN => self.handle_read(sector, data_descs, mem),
            VIRTIO_BLK_T_OUT => self.handle_write(sector, data_descs, mem),
            VIRTIO_BLK_T_FLUSH => self.handle_flush(),
            VIRTIO_BLK_T_GET_ID => self.handle_get_id(data_descs, mem),
            VIRTIO_BLK_T_DISCARD => self.handle_discard(data_descs, mem),
            _ => (VIRTIO_BLK_S_UNSUPP, 0),
        };

        (Some(status_desc.addr), status, data_written.saturating_add(1))
    }

    fn execute_chain(&self, chain: &DescriptorChain, mem: &GuestMemory) -> (u8, u32) {
        let header = Self::parse_chain_header(chain, mem);
        let (status_gpa, status, used_len) =
            self.execute_chain_deferred_status(chain, header, mem);
        if let Some(gpa) = status_gpa {
            let _ = mem.write_u8(gpa, status);
        }
        (status, used_len)
    }

    fn handle_read(
        &self,
        sector: u64,
        descs: &[crate::virtio::queue::Descriptor],
        mem: &GuestMemory,
    ) -> (u8, u32) {
        if descs.len() > DEFAULT_SEG_MAX as usize {
            return (VIRTIO_BLK_S_IOERR, 0);
        }
        let mut segs = [(0u64, 0usize); DEFAULT_SEG_MAX as usize];
        let mut seg_count = 0usize;
        let mut total_req_bytes: u64 = 0;
        for d in descs {
            if !d.is_write()
                || d.len > DEFAULT_SIZE_MAX
                || !(d.len as u64).is_multiple_of(SECTOR_SIZE)
            {
                return (VIRTIO_BLK_S_IOERR, 0);
            }
            total_req_bytes = match total_req_bytes.checked_add(d.len as u64) {
                Some(t) if t <= MAX_BLK_IO_BYTES => t,
                _ => return (VIRTIO_BLK_S_IOERR, 0),
            };
            if d.len > 0 {
                segs[seg_count] = (d.addr, d.len as usize);
                seg_count += 1;
            }
        }
        let Some(file_off) = sector.checked_mul(SECTOR_SIZE) else {
            return (VIRTIO_BLK_S_IOERR, 0);
        };
        let Some(end_off) = file_off.checked_add(total_req_bytes) else {
            return (VIRTIO_BLK_S_IOERR, 0);
        };
        if end_off > self.disk_bytes {
            return (VIRTIO_BLK_S_IOERR, 0);
        }
        if total_req_bytes == 0 {
            return (VIRTIO_BLK_S_OK, 0);
        }
        let active_segs = &segs[..seg_count];
        let total_len = total_req_bytes as usize;
        let Ok(backend) = self.backend.read() else {
            return (VIRTIO_BLK_S_IOERR, 0);
        };
        let ok = match &*backend {
            DiskBackend::Raw(file) => mem.preadv_into_guest(file, file_off, active_segs).is_ok(),
            DiskBackend::Cow(cow) => cow
                .lock()
                .map(|g| g.read_into_guest_sg(file_off, active_segs, total_len, mem).is_ok())
                .unwrap_or(false),
            DiskBackend::Cow2(cow2) => cow2
                .lock()
                .map(|mut g| {
                    let mut cur_off = file_off;
                    for &(gpa, len) in active_segs {
                        if g.read_into_guest(cur_off, gpa, len, mem).is_err() {
                            return false;
                        }
                        cur_off += len as u64;
                    }
                    true
                })
                .unwrap_or(false),
            DiskBackend::Cow3(cow3) => {
                let direct_plan = {
                    let Ok(mut g) = cow3.lock() else {
                        return (VIRTIO_BLK_S_IOERR, 0);
                    };
                    match g.plan_direct_read(file_off, total_len) {
                        Ok(Some(plan)) => Ok(Some(plan)),
                        Ok(None) => cow3_read_into_guest_sg(
                            &mut g,
                            file_off,
                            active_segs,
                            total_len,
                            mem,
                        )
                        .map(|()| None),
                        Err(e) => Err(e),
                    }
                };
                match direct_plan {
                    Ok(None) => true,
                    Ok(Some(plan)) => {
                        let mut cursor = SgCursor::new(active_segs);
                        let mut sub = [(0u64, 0usize); DEFAULT_SEG_MAX as usize];
                        let mut all_ok = true;
                        for ext in &plan.extents {
                            let step_ok = match ext {
                                DirectReadExtent::Base {
                                    file_off: ext_off,
                                    len: ext_len,
                                } => cursor
                                    .take_subsegs(*ext_len, &mut sub)
                                    .is_some_and(|n| {
                                        mem.preadv_into_guest(
                                            &plan.base_file,
                                            *ext_off,
                                            &sub[..n],
                                        )
                                        .is_ok()
                                    }),
                                DirectReadExtent::Seg {
                                    file,
                                    file_off: ext_off,
                                    len: ext_len,
                                } => cursor
                                    .take_subsegs(*ext_len, &mut sub)
                                    .is_some_and(|n| {
                                        let ok = mem
                                            .preadv_into_guest(file, *ext_off, &sub[..n])
                                            .is_ok();
                                        if ok {
                                            plan.record_seg_bytes_read(*ext_len as u64);
                                        }
                                        ok
                                    }),
                                DirectReadExtent::Zero { len: ext_len } => {
                                    cursor.zero_range(mem, *ext_len).is_ok()
                                }
                            };
                            if !step_ok {
                                all_ok = false;
                                break;
                            }
                        }
                        all_ok
                    }
                    Err(_) => false,
                }
            }
            DiskBackend::MemCow(mcow) => mcow
                .lock()
                .map(|mut g| {
                    let mut cur_off = file_off;
                    for &(gpa, len) in active_segs {
                        if g.read_into_guest(cur_off, gpa, len, mem).is_err() {
                            return false;
                        }
                        cur_off += len as u64;
                    }
                    true
                })
                .unwrap_or(false),
        };
        if !ok {
            return (VIRTIO_BLK_S_IOERR, 0);
        }
        self.metrics
            .read_bytes
            .fetch_add(total_req_bytes, Ordering::Relaxed);
        (VIRTIO_BLK_S_OK, total_req_bytes as u32)
    }

    fn handle_write(
        &self,
        sector: u64,
        descs: &[crate::virtio::queue::Descriptor],
        mem: &GuestMemory,
    ) -> (u8, u32) {
        if self.read_only {
            return (VIRTIO_BLK_S_IOERR, 0);
        }
        if descs.len() > DEFAULT_SEG_MAX as usize {
            return (VIRTIO_BLK_S_IOERR, 0);
        }
        let mut segs = [(0u64, 0usize); DEFAULT_SEG_MAX as usize];
        let mut seg_count = 0usize;
        let mut total_req_bytes: u64 = 0;
        for d in descs {
            if d.is_write()
                || d.len > DEFAULT_SIZE_MAX
                || !(d.len as u64).is_multiple_of(SECTOR_SIZE)
            {
                return (VIRTIO_BLK_S_IOERR, 0);
            }
            total_req_bytes = match total_req_bytes.checked_add(d.len as u64) {
                Some(t) if t <= MAX_BLK_IO_BYTES => t,
                _ => return (VIRTIO_BLK_S_IOERR, 0),
            };
            if d.len > 0 {
                segs[seg_count] = (d.addr, d.len as usize);
                seg_count += 1;
            }
        }
        let Some(file_off) = sector.checked_mul(SECTOR_SIZE) else {
            return (VIRTIO_BLK_S_IOERR, 0);
        };
        let Some(end_off) = file_off.checked_add(total_req_bytes) else {
            return (VIRTIO_BLK_S_IOERR, 0);
        };
        if end_off > self.disk_bytes {
            return (VIRTIO_BLK_S_IOERR, 0);
        }
        if total_req_bytes == 0 {
            return (VIRTIO_BLK_S_OK, 0);
        }
        let active_segs = &segs[..seg_count];
        let total_len = total_req_bytes as usize;
        let Ok(backend) = self.backend.read() else {
            return (VIRTIO_BLK_S_IOERR, 0);
        };
        self.dirty_write_seq.fetch_add(1, Ordering::AcqRel);
        let ok = match &*backend {
            DiskBackend::Raw(file) => mem.pwritev_from_guest(file, file_off, active_segs).is_ok(),
            DiskBackend::Cow(cow) => cow
                .lock()
                .map(|mut g| {
                    g.write_from_guest_sg(file_off, active_segs, total_len, mem)
                        .is_ok()
                })
                .unwrap_or(false),
            DiskBackend::Cow2(cow2) => cow2
                .lock()
                .map(|mut g| {
                    let mut cur_off = file_off;
                    for &(gpa, len) in active_segs {
                        if g.write_from_guest(cur_off, gpa, len, mem).is_err() {
                            return false;
                        }
                        cur_off += len as u64;
                    }
                    true
                })
                .unwrap_or(false),
            DiskBackend::Cow3(cow3) => cow3
                .lock()
                .map(|mut g| {
                    let res =
                        cow3_write_from_guest_sg(&mut g, file_off, active_segs, total_len, mem)
                            .is_ok();
                    self.metrics.sync_cow3(&g);
                    res
                })
                .unwrap_or(false),
            DiskBackend::MemCow(mcow) => mcow
                .lock()
                .map(|mut g| {
                    let mut cur_off = file_off;
                    for &(gpa, len) in active_segs {
                        if g.write_from_guest(cur_off, gpa, len, mem).is_err() {
                            return false;
                        }
                        cur_off += len as u64;
                    }
                    true
                })
                .unwrap_or(false),
        };
        if !ok {
            return (VIRTIO_BLK_S_IOERR, 0);
        }
        self.metrics
            .write_bytes
            .fetch_add(total_req_bytes, Ordering::Relaxed);
        (VIRTIO_BLK_S_OK, 0)
    }

    fn handle_flush(&self) -> (u8, u32) {
        if self.read_only {
            return (VIRTIO_BLK_S_OK, 0);
        }
        let target_seq = self.dirty_write_seq.load(Ordering::Acquire);
        if target_seq == self.flushed_write_seq.load(Ordering::Acquire) {
            self.flush_coalesced.fetch_add(1, Ordering::Relaxed);
            return (VIRTIO_BLK_S_OK, 0);
        }
        let Ok(backend) = self.backend.read() else {
            return (VIRTIO_BLK_S_IOERR, 0);
        };
        let sync = self.sync_mode != DiskSyncMode::None;
        let ok = match &*backend {
            DiskBackend::Raw(file) => !sync || sync_data_retry(file).is_ok(),
            DiskBackend::Cow(cow) => cow.lock().map(|mut g| g.flush(sync).is_ok()).unwrap_or(false),
            DiskBackend::Cow2(cow2) => {
                cow2.lock().map(|mut g| g.flush(sync).is_ok()).unwrap_or(false)
            }
            DiskBackend::Cow3(cow3) => {
                // Serialize all COW3 tip/snapshot mutators via `cow3_commit_mu` while still
                // releasing `Mutex<Cow3Disk>` across `publish_shared_flush_tip` so concurrent
                // guest `Read`s proceed without blocking on rename/fsync.
                let Ok(_commit_guard) = self.cow3_commit_mu.lock() else {
                    return (VIRTIO_BLK_S_IOERR, 0);
                };
                let prepared = match cow3.lock() {
                    Ok(mut g) => {
                        let res = g.prepare_shared_flush(sync);
                        if res.as_ref().is_ok_and(Option::is_none) {
                            self.cow3_deferred_retire_pending
                                .store(g.has_deferred_retire_tips(), Ordering::Release);
                            self.metrics.sync_cow3(&g);
                        }
                        res
                    }
                    Err(_) => return (VIRTIO_BLK_S_IOERR, 0),
                };
                match prepared {
                    Ok(None) => true,
                    Ok(Some(prep)) => {
                        // Publish cow3.tip unlocked so concurrent reads on this VM and sibling
                        // VMs sharing the arena proceed without blocking on rename/fsync.
                        let pub_res = Cow3Disk::publish_shared_flush_tip(&prep);
                        // Re-acquire the cow3 lock to advance active_l0 / clear dirty or roll back.
                        cow3.lock()
                            .map(|mut g| {
                                let res = g.finish_shared_flush(prep, pub_res).is_ok();
                                self.cow3_deferred_retire_pending
                                    .store(g.has_deferred_retire_tips(), Ordering::Release);
                                self.metrics.sync_cow3(&g);
                                res
                            })
                            .unwrap_or(false)
                    }
                    Err(_) => false,
                }
            }
            DiskBackend::MemCow(_) => true,
        };
        if ok {
            self.flushed_write_seq.fetch_max(target_seq, Ordering::AcqRel);
            self.flush_executed.fetch_add(1, Ordering::Relaxed);
            (VIRTIO_BLK_S_OK, 0)
        } else {
            (VIRTIO_BLK_S_IOERR, 0)
        }
    }

    fn handle_get_id(
        &self,
        descs: &[crate::virtio::queue::Descriptor],
        mem: &GuestMemory,
    ) -> (u8, u32) {
        let mut offset = 0usize;
        for d in descs {
            if !d.is_write() {
                return (VIRTIO_BLK_S_IOERR, offset as u32);
            }
            let remain = self.disk_id.len().saturating_sub(offset);
            let n = (d.len as usize).min(remain);
            if n > 0 {
                if mem
                    .write_slice(d.addr, &self.disk_id[offset..offset + n])
                    .is_err()
                {
                    return (VIRTIO_BLK_S_IOERR, offset as u32);
                }
                offset += n;
            }
        }
        (VIRTIO_BLK_S_OK, offset as u32)
    }

    fn handle_discard(
        &self,
        descs: &[crate::virtio::queue::Descriptor],
        mem: &GuestMemory,
    ) -> (u8, u32) {
        if self.read_only {
            return (VIRTIO_BLK_S_IOERR, 0);
        }
        const INLINE_DISCARD_RANGES: usize = 16;
        let mut inline_ranges = [(0u64, 0u64); INLINE_DISCARD_RANGES];
        let mut inline_len = 0usize;
        let mut overflow_ranges: Vec<(u64, u64)> = Vec::new();
        let mut total_ranges = 0usize;
        let mut total_sectors = 0u64;
        for d in descs {
            if d.is_write() || d.len == 0 || (d.len % 16) != 0 {
                return (VIRTIO_BLK_S_IOERR, 0);
            }
            let mut pos = 0u64;
            while pos < d.len as u64 {
                if total_ranges >= MAX_DISCARD_SEGS {
                    return (VIRTIO_BLK_S_IOERR, 0);
                }
                let Some(seg_gpa) = d.addr.checked_add(pos) else {
                    return (VIRTIO_BLK_S_IOERR, 0);
                };
                let mut seg = [0u8; 16];
                if mem.read_slice(seg_gpa, &mut seg).is_err() {
                    return (VIRTIO_BLK_S_IOERR, 0);
                }
                let sector = u64::from_le_bytes(seg[0..8].try_into().unwrap());
                let num_sectors = u32::from_le_bytes(seg[8..12].try_into().unwrap());
                let seg_flags = u32::from_le_bytes(seg[12..16].try_into().unwrap());
                if seg_flags != 0 {
                    // VirtIO 1.2 Section 5.2.6.2: reject UNMAP or unknown flags on DISCARD.
                    return (VIRTIO_BLK_S_UNSUPP, 0);
                }
                if num_sectors > MAX_DISCARD_SECTORS {
                    return (VIRTIO_BLK_S_IOERR, 0);
                }
                total_sectors = match total_sectors.checked_add(num_sectors as u64) {
                    Some(t) if t <= MAX_DISCARD_SECTORS as u64 => t,
                    _ => return (VIRTIO_BLK_S_IOERR, 0),
                };
                let Some(off) = sector.checked_mul(SECTOR_SIZE) else {
                    return (VIRTIO_BLK_S_IOERR, 0);
                };
                let Some(bytes) = (num_sectors as u64).checked_mul(SECTOR_SIZE) else {
                    return (VIRTIO_BLK_S_IOERR, 0);
                };
                let Some(end) = off.checked_add(bytes) else {
                    return (VIRTIO_BLK_S_IOERR, 0);
                };
                if end > self.disk_bytes {
                    return (VIRTIO_BLK_S_IOERR, 0);
                }
                if inline_len < INLINE_DISCARD_RANGES {
                    inline_ranges[inline_len] = (off, bytes);
                    inline_len += 1;
                } else {
                    overflow_ranges.push((off, bytes));
                }
                total_ranges += 1;
                pos += 16;
            }
        }
        let Ok(backend) = self.backend.read() else {
            return (VIRTIO_BLK_S_IOERR, 0);
        };
        let iter_ranges = || {
            inline_ranges[..inline_len]
                .iter()
                .chain(overflow_ranges.iter())
                .copied()
                .filter(|&(_, bytes)| bytes > 0)
        };
        if iter_ranges().next().is_none() {
            return (VIRTIO_BLK_S_OK, 0);
        }
        self.dirty_write_seq.fetch_add(1, Ordering::AcqRel);
        let res: Result<(), DiscardErr> = match &*backend {
            DiskBackend::Raw(file) => {
                let mut r = Ok(());
                for (off, bytes) in iter_ranges() {
                    if let Err(e) = punch_hole_range(file, off, bytes) {
                        r = Err(e);
                        break;
                    }
                }
                r
            }
            DiskBackend::Cow(cow) => cow.lock().map_err(|_| DiscardErr::Io).and_then(|mut g| {
                for (off, bytes) in iter_ranges() {
                    g.discard_range(off, bytes)?;
                }
                Ok(())
            }),
            DiskBackend::Cow2(cow2) => cow2.lock().map_err(|_| DiscardErr::Io).and_then(|mut g| {
                for (off, bytes) in iter_ranges() {
                    g.discard_range(off, bytes).map_err(|e| match e {
                        CowError::Unsupported => DiscardErr::Unsupported,
                        _ => DiscardErr::Io,
                    })?;
                }
                Ok(())
            }),
            DiskBackend::Cow3(cow3) => cow3.lock().map_err(|_| DiscardErr::Io).and_then(|mut g| {
                let mut r = Ok(());
                for (off, bytes) in iter_ranges() {
                    if let Err(e) = g.discard_range(off, bytes) {
                        r = Err(match e {
                            CowError::Unsupported => DiscardErr::Unsupported,
                            _ => DiscardErr::Io,
                        });
                        break;
                    }
                }
                self.metrics.sync_cow3(&g);
                r
            }),
            DiskBackend::MemCow(mcow) => mcow.lock().map_err(|_| DiscardErr::Io).and_then(|mut g| {
                for (off, bytes) in iter_ranges() {
                    g.discard_range(off, bytes).map_err(|e| match e {
                        CowError::Unsupported => DiscardErr::Unsupported,
                        _ => DiscardErr::Io,
                    })?;
                }
                Ok(())
            }),
        };
        match res {
            Ok(()) => (VIRTIO_BLK_S_OK, 0),
            Err(DiscardErr::Unsupported) => (VIRTIO_BLK_S_UNSUPP, 0),
            Err(DiscardErr::Io) => (VIRTIO_BLK_S_IOERR, 0),
        }
    }
}

impl VirtioDevice for VirtioBlk {
    fn pci_device_id(&self) -> u16 {
        PCI_DEVICE_VIRTIO_BLK
    }

    fn pci_subsystem_id(&self) -> u16 {
        0x0002
    }

    fn pci_class_code(&self) -> u32 {
        0x010000
    }

    fn features(&self) -> u64 {
        let mut feats = VIRTIO_F_VERSION_1
            | VIRTIO_RING_F_INDIRECT_DESC
            | VIRTIO_RING_F_EVENT_IDX
            | VIRTIO_BLK_F_SIZE_MAX
            | VIRTIO_BLK_F_SEG_MAX
            | VIRTIO_BLK_F_BLK_SIZE
            | VIRTIO_BLK_F_FLUSH
            | VIRTIO_BLK_F_DISCARD;
        if self.read_only {
            feats |= VIRTIO_BLK_F_RO;
        }
        feats
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &[QUEUE_MAX_SIZE]
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        for (i, byte) in data.iter_mut().enumerate() {
            let idx = (offset as usize).saturating_add(i);
            *byte = self.config.get(idx).copied().unwrap_or(0);
        }
    }

    fn process_queue(
        &self,
        queue_index: u16,
        queue: &mut VirtQueue,
        mem: &GuestMemory,
    ) -> QueueOutcome {
        let mut outcome = QueueOutcome::default();
        if queue_index != 0 {
            return outcome;
        }
        let budget = queue.size() as usize;
        let async_gen = if self.workers_started.load(Ordering::Acquire) {
            self.vpci
                .get()
                .and_then(Weak::upgrade)
                .map(|v| v.reset_generation())
        } else {
            None
        };
        if let Some(expected_gen) = async_gen {
            for attempt in 0..2 {
                let mut inline: [Option<BlkJob>; INLINE_JOB_BATCH_CAP] =
                    std::array::from_fn(|_| None);
                let mut inline_len = 0usize;
                let mut overflow: Vec<BlkJob> = Vec::new();
                let mut kick_bytes: u64 = 0;
                let pending_start = self.jobs.pending_len();
                let mut hit_backpressure = false;
                for _ in 0..budget {
                    let queued_now = inline_len + overflow.len();
                    if kick_bytes >= MAX_BLK_KICK_BYTES
                        || pending_start.saturating_add(queued_now) >= MAX_BLK_QUEUE_DEPTH
                    {
                        if queue.has_pending_avail(mem) {
                            hit_backpressure = true;
                        }
                        break;
                    }
                    match queue.pop_avail_deferred_event(mem, crate::virtio::queue::MAX_CHAIN_BYTES)
                    {
                        Ok(Some(chain)) => {
                            let chain_bytes: u64 = chain
                                .descriptors
                                .iter()
                                .fold(0u64, |acc, d| acc.saturating_add(d.len as u64));
                            kick_bytes = kick_bytes
                                .saturating_add(chain_bytes.clamp(SECTOR_SIZE, MAX_BLK_CHAIN_BYTES));
                            let oversized = chain_bytes > MAX_BLK_CHAIN_BYTES;
                            let header = if oversized {
                                None
                            } else {
                                Self::parse_chain_header(&chain, mem)
                            };
                            let kind = Self::header_job_kind(header);
                            let head_index = chain.head_index;
                            let job = BlkJob {
                                queue_index,
                                head_index,
                                expected_gen,
                                kind,
                                oversized,
                                header,
                                chain,
                            };
                            if inline_len < INLINE_JOB_BATCH_CAP {
                                inline[inline_len] = Some(job);
                                inline_len += 1;
                            } else {
                                overflow.push(job);
                            }
                        }
                        Ok(None) | Err(QueueError::NotReady) => break,
                        Err(_) => {
                            outcome.needs_reset = true;
                            break;
                        }
                    }
                }
                queue.publish_avail_event(mem);
                if !outcome.needs_reset && !hit_backpressure && queue.has_pending_avail(mem) {
                    hit_backpressure = true;
                }
                let pushed_any = inline_len > 0 || !overflow.is_empty();
                if hit_backpressure {
                    self.deferred_notify.store(true, Ordering::SeqCst);
                }
                self.jobs
                    .push_batch_inline(&mut inline[..inline_len], &mut overflow);
                if hit_backpressure
                    && !pushed_any
                    && attempt == 0
                    && self.jobs.pending_len() < MAX_BLK_QUEUE_DEPTH
                {
                    // Workers drained below queue depth while we were arming deferred_notify;
                    // retry popping directly inside process_queue so zero-progress return
                    // never strands the ring.
                    self.deferred_notify.store(false, Ordering::Release);
                    continue;
                }
                break;
            }
            return outcome;
        }

        let mut kick_bytes: u64 = 0;
        for _ in 0..budget {
            if kick_bytes >= MAX_BLK_KICK_BYTES {
                outcome.more_pending = queue.has_pending_avail(mem);
                break;
            }
            match queue.pop_avail_deferred_event(mem, crate::virtio::queue::MAX_CHAIN_BYTES) {
                Ok(Some(chain)) => {
                    let chain_bytes: u64 = chain
                        .descriptors
                        .iter()
                        .fold(0u64, |acc, d| acc.saturating_add(d.len as u64));
                    kick_bytes = kick_bytes
                        .saturating_add(chain_bytes.clamp(SECTOR_SIZE, MAX_BLK_CHAIN_BYTES));
                    // Return VIRTIO_BLK_S_IOERR cleanly on oversized chains instead of locking
                    // the device into permanent NEEDS_RESET.
                    let (_, written_len) = if chain_bytes > MAX_BLK_CHAIN_BYTES {
                        let status_written = chain
                            .descriptors
                            .last()
                            .filter(|d| d.is_write() && d.len >= 1)
                            .and_then(|d| mem.write_slice(d.addr, &[VIRTIO_BLK_S_IOERR]).ok())
                            .map_or(0, |()| 1);
                        (VIRTIO_BLK_S_IOERR, status_written)
                    } else {
                        self.execute_chain(&chain, mem)
                    };
                    if queue.push_used(mem, chain.head_index, written_len) {
                        outcome.raise_irq = true;
                    }
                }
                Ok(None) | Err(QueueError::NotReady) => break,
                Err(_) => {
                    outcome.needs_reset = true;
                    break;
                }
            }
        }
        queue.publish_avail_event(mem);
        if !outcome.needs_reset && !outcome.more_pending && queue.has_pending_avail(mem) {
            outcome.more_pending = true;
        }
        outcome
    }

    fn drain_async(&self) -> Result<(), String> {
        self.drain_inflight();
        Ok(())
    }

    fn reset(&self) {
        self.drain_for_reset();
        self.deferred_notify.store(false, Ordering::Release);
    }

    fn flush(&self) {
        self.drain_inflight();
        if self.read_only {
            return;
        }
        let target_seq = self.dirty_write_seq.load(Ordering::Acquire);
        let Ok(backend) = self.backend.read() else {
            return;
        };
        let sync = self.sync_mode != DiskSyncMode::None;
        let ok = match &*backend {
            DiskBackend::Raw(file) => !sync || sync_data_retry(file).is_ok(),
            DiskBackend::Cow(cow) => cow.lock().map(|mut g| g.flush(sync).is_ok()).unwrap_or(false),
            DiskBackend::Cow2(cow2) => {
                cow2.lock().map(|mut g| g.flush(sync).is_ok()).unwrap_or(false)
            }
            DiskBackend::Cow3(cow3) => {
                let Ok(_commit_guard) = self.cow3_commit_mu.lock() else {
                    return;
                };
                cow3.lock()
                    .map(|mut g| {
                        let res = g.flush(sync);
                        if let Err(ref e) = res {
                            eprintln!("kido-vmm: KIDOCOW3 disk flush failed: {e}");
                        }
                        g.drain_deferred_retire_tips();
                        self.cow3_deferred_retire_pending
                            .store(g.has_deferred_retire_tips(), Ordering::Release);
                        self.metrics.sync_cow3(&g);
                        res.is_ok()
                    })
                    .unwrap_or(false)
            }
            DiskBackend::MemCow(_) => true,
        };
        if ok {
            self.flushed_write_seq.fetch_max(target_seq, Ordering::AcqRel);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::RAM_BASE;
    use crate::virtio::queue::{VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};
    use std::io::Write;
    use std::sync::atomic::Ordering;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("kido-vmm-{name}-{}-{nanos}.img", std::process::id()))
    }

    fn write_desc(
        mem: &GuestMemory,
        table: u64,
        idx: u16,
        addr: u64,
        len: u32,
        flags: u16,
        next: u16,
    ) {
        let mut raw = [0u8; 16];
        raw[0..8].copy_from_slice(&addr.to_le_bytes());
        raw[8..12].copy_from_slice(&len.to_le_bytes());
        raw[12..14].copy_from_slice(&flags.to_le_bytes());
        raw[14..16].copy_from_slice(&next.to_le_bytes());
        mem.write_slice(table + (idx as u64) * 16, &raw).unwrap();
    }

    fn create_test_cow(path: &Path, disk_bytes: u64) {
        let num_blocks = disk_bytes.div_ceil(COW_BLOCK_SIZE);
        let bitmap_bytes = num_blocks.div_ceil(8);
        let data_offset = (COW_HEADER_SIZE + bitmap_bytes + COW_BLOCK_SIZE - 1) & !(COW_BLOCK_SIZE - 1);
        let mut f = File::create(path).unwrap();
        let mut hdr = [0u8; COW_HEADER_SIZE as usize];
        hdr[0..8].copy_from_slice(&COW_MAGIC);
        hdr[8..12].copy_from_slice(&COW_VERSION.to_le_bytes());
        hdr[12..16].copy_from_slice(&(COW_BLOCK_SIZE as u32).to_le_bytes());
        hdr[16..24].copy_from_slice(&disk_bytes.to_le_bytes());
        hdr[24..32].copy_from_slice(&data_offset.to_le_bytes());
        f.write_all(&hdr).unwrap();
        f.set_len(data_offset + disk_bytes).unwrap();
    }

    fn make_chain(
        mem: &GuestMemory,
        req_type: u32,
        sector: u64,
        data_gpa: u64,
        data_len: u32,
        data_write: bool,
        status_gpa: u64,
    ) -> DescriptorChain {
        let hdr_gpa = RAM_BASE + 0x1000;
        let mut hdr = [0u8; 16];
        hdr[0..4].copy_from_slice(&req_type.to_le_bytes());
        hdr[8..16].copy_from_slice(&sector.to_le_bytes());
        mem.write_slice(hdr_gpa, &hdr).unwrap();
        mem.write_u8(status_gpa, 0xff).unwrap();
        DescriptorChain {
            head_index: 0,
            descriptors: vec![
                crate::virtio::queue::Descriptor {
                    addr: hdr_gpa,
                    len: 16,
                    flags: VRING_DESC_F_NEXT,
                    next: 1,
                },
                crate::virtio::queue::Descriptor {
                    addr: data_gpa,
                    len: data_len,
                    flags: if data_write {
                        VRING_DESC_F_NEXT | VRING_DESC_F_WRITE
                    } else {
                        VRING_DESC_F_NEXT
                    },
                    next: 2,
                },
                crate::virtio::queue::Descriptor {
                    addr: status_gpa,
                    len: 1,
                    flags: VRING_DESC_F_WRITE,
                    next: 0,
                },
            ]
            .into(),
        }
    }

    #[test]
    fn rw_flush_get_id_and_readonly_enforcement() {
        let path = unique_tmp("blk");
        {
            let mut f = File::create(&path).unwrap();
            let mut data = vec![0u8; 8192];
            data[512..524].copy_from_slice(b"HELLO_SECTOR");
            f.write_all(&data).unwrap();
        }

        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 128 * 1024]);
        let blk = VirtioBlk::open(&path, false, DiskSyncMode::None, 0).unwrap();
        assert_eq!(blk.capacity_sectors(), 16);

        assert!(VirtioBlk::open(&path, false, DiskSyncMode::None, 0).is_err());

        let desc_gpa = RAM_BASE + 0x1000;
        let avail_gpa = RAM_BASE + 0x2000;
        let used_gpa = RAM_BASE + 0x3000;
        let mut q = VirtQueue::new(128);
        q.set_size(16);
        q.set_desc_table(desc_gpa);
        q.set_avail_ring(avail_gpa);
        q.set_used_ring(used_gpa);
        assert!(q.enable(&mem));

        let hdr_gpa = RAM_BASE + 0x4000;
        let data_gpa = RAM_BASE + 0x5000;
        let status_gpa = RAM_BASE + 0x6000;

        let mut hdr = [0u8; 16];
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_IN.to_le_bytes());
        hdr[8..16].copy_from_slice(&1u64.to_le_bytes());
        mem.write_slice(hdr_gpa, &hdr).unwrap();
        mem.write_u8(status_gpa, 0xff).unwrap();

        write_desc(&mem, desc_gpa, 0, hdr_gpa, 16, VRING_DESC_F_NEXT, 1);
        write_desc(
            &mem,
            desc_gpa,
            1,
            data_gpa,
            512,
            VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
            2,
        );
        write_desc(&mem, desc_gpa, 2, status_gpa, 1, VRING_DESC_F_WRITE, 0);
        mem.store_u16_le(avail_gpa + 4, 0, Ordering::Release).unwrap();
        mem.store_u16_le(avail_gpa + 2, 1, Ordering::Release).unwrap();

        let out = blk.process_queue(0, &mut q, &mem);
        assert!(out.raise_irq && !out.needs_reset);
        assert_eq!(mem.read_u8(status_gpa).unwrap(), VIRTIO_BLK_S_OK);
        let mut readback = [0u8; 12];
        mem.read_slice(data_gpa, &mut readback).unwrap();
        assert_eq!(&readback, b"HELLO_SECTOR");

        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_OUT.to_le_bytes());
        hdr[8..16].copy_from_slice(&2u64.to_le_bytes());
        mem.write_slice(hdr_gpa, &hdr).unwrap();
        mem.write_slice(data_gpa, b"WRITTEN_BLK!").unwrap();
        write_desc(&mem, desc_gpa, 1, data_gpa, 512, VRING_DESC_F_NEXT, 2);
        mem.store_u16_le(avail_gpa + 6, 0, Ordering::Release).unwrap();
        mem.store_u16_le(avail_gpa + 2, 2, Ordering::Release).unwrap();
        assert!(blk.process_queue(0, &mut q, &mem).raise_irq);
        assert_eq!(mem.read_u8(status_gpa).unwrap(), VIRTIO_BLK_S_OK);

        let mut verify = vec![0u8; 12];
        let f = File::open(&path).unwrap();
        f.read_exact_at(&mut verify, 1024).unwrap();
        assert_eq!(&verify, b"WRITTEN_BLK!");

        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_GET_ID.to_le_bytes());
        mem.write_slice(hdr_gpa, &hdr).unwrap();
        write_desc(
            &mem,
            desc_gpa,
            1,
            data_gpa,
            20,
            VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
            2,
        );
        mem.store_u16_le(avail_gpa + 8, 0, Ordering::Release).unwrap();
        mem.store_u16_le(avail_gpa + 2, 3, Ordering::Release).unwrap();
        assert!(blk.process_queue(0, &mut q, &mem).raise_irq);
        let mut id = [0u8; 9];
        mem.read_slice(data_gpa, &mut id).unwrap();
        assert_eq!(&id, b"kido-blk0");

        drop(blk);

        let ro = VirtioBlk::open(&path, true, DiskSyncMode::None, 1).unwrap();
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_OUT.to_le_bytes());
        mem.write_slice(hdr_gpa, &hdr).unwrap();
        write_desc(&mem, desc_gpa, 1, data_gpa, 512, VRING_DESC_F_NEXT, 2);
        mem.store_u16_le(avail_gpa + 10, 0, Ordering::Release).unwrap();
        mem.store_u16_le(avail_gpa + 2, 4, Ordering::Release).unwrap();
        assert!(ro.process_queue(0, &mut q, &mem).raise_irq);
        assert_eq!(mem.read_u8(status_gpa).unwrap(), VIRTIO_BLK_S_IOERR);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn cow_overlay_reads_base_copy_up_partial_writes_persists_and_discards() {
        let base_path = unique_tmp("cow-base");
        let cow_path = unique_tmp("cow-ovl");
        let link_path = unique_tmp("cow-link");
        let disk_size = 16 * 1024usize;
        let mut base_data = vec![0u8; disk_size];
        for (i, b) in base_data.iter_mut().enumerate() {
            *b = ((i / 512) as u8).wrapping_add(1);
        }
        std::fs::write(&base_path, &base_data).unwrap();
        create_test_cow(&cow_path, disk_size as u64);
        std::os::unix::fs::symlink(&cow_path, &link_path).unwrap();

        assert!(VirtioBlk::open_cow(&base_path, &link_path, false, DiskSyncMode::None, 0).is_err());

        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 128 * 1024]);
        let data_gpa = RAM_BASE + 0x4000;
        let status_gpa = RAM_BASE + 0x10000;

        {
            let blk = VirtioBlk::open_cow(&base_path, &cow_path, false, DiskSyncMode::None, 0).unwrap();
            assert_eq!(blk.capacity_sectors(), 32);

            let chain = make_chain(&mem, VIRTIO_BLK_T_IN, 0, data_gpa, disk_size as u32, true, status_gpa);
            let (status, written) = blk.execute_chain(&chain, &mem);
            assert_eq!(status, VIRTIO_BLK_S_OK);
            assert_eq!(written as usize, disk_size + 1);
            let mut got = vec![0u8; disk_size];
            mem.read_slice(data_gpa, &mut got).unwrap();
            assert_eq!(got, base_data);

            let patch = vec![0xAAu8; 512];
            mem.write_slice(data_gpa, &patch).unwrap();
            let chain = make_chain(&mem, VIRTIO_BLK_T_OUT, 1, data_gpa, 512, false, status_gpa);
            assert_eq!(blk.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_OK);

            let block2 = vec![0x55u8; 4096];
            mem.write_slice(data_gpa, &block2).unwrap();
            let chain = make_chain(&mem, VIRTIO_BLK_T_OUT, 16, data_gpa, 4096, false, status_gpa);
            assert_eq!(blk.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_OK);

            let mut seg = [0u8; 16];
            seg[0..8].copy_from_slice(&24u64.to_le_bytes());
            seg[8..12].copy_from_slice(&8u32.to_le_bytes());
            mem.write_slice(data_gpa, &seg).unwrap();
            let chain = make_chain(&mem, VIRTIO_BLK_T_DISCARD, 0, data_gpa, 16, false, status_gpa);
            assert_eq!(blk.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_OK);

            let mut big_seg = [0u8; 16];
            big_seg[8..12].copy_from_slice(&(MAX_DISCARD_SECTORS + 1).to_le_bytes());
            mem.write_slice(data_gpa, &big_seg).unwrap();
            let chain = make_chain(&mem, VIRTIO_BLK_T_DISCARD, 0, data_gpa, 16, false, status_gpa);
            assert_eq!(blk.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_IOERR);

            blk.flush();
        }

        assert_eq!(std::fs::read(&base_path).unwrap(), base_data);

        {
            let blk = VirtioBlk::open_cow(&base_path, &cow_path, false, DiskSyncMode::None, 0).unwrap();
            let chain = make_chain(&mem, VIRTIO_BLK_T_IN, 0, data_gpa, disk_size as u32, true, status_gpa);
            assert_eq!(blk.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_OK);
            let mut got = vec![0u8; disk_size];
            mem.read_slice(data_gpa, &mut got).unwrap();

            let mut expected = base_data.clone();
            expected[512..1024].fill(0xAA);
            expected[8192..12288].fill(0x55);
            expected[12288..16384].fill(0x00);
            assert_eq!(got, expected);

            let chain = make_chain(&mem, VIRTIO_BLK_T_IN, 32, data_gpa, 512, true, status_gpa);
            assert_eq!(blk.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_IOERR);
        }

        let ro = VirtioBlk::open_cow(&base_path, &cow_path, true, DiskSyncMode::None, 0).unwrap();
        let chain = make_chain(&mem, VIRTIO_BLK_T_OUT, 0, data_gpa, 512, false, status_gpa);
        assert_eq!(ro.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_IOERR);

        let _ = std::fs::remove_file(&link_path);
        let _ = std::fs::remove_file(&base_path);
        let _ = std::fs::remove_file(&cow_path);
    }

    #[test]
    fn cow_pending_bitmap_preserved_on_persist_error() {
        let base_path = unique_tmp("cow-err-base");
        let cow_path = unique_tmp("cow-err-ovl");
        let disk_size = 8192u64;
        std::fs::write(&base_path, vec![0x11u8; disk_size as usize]).unwrap();
        create_test_cow(&cow_path, disk_size);

        let mut cow = CowDisk::open(&base_path, &cow_path, true).unwrap();
        cow.mark_dirty_range(0, 1);
        assert!(cow.has_pending_bitmap());
        assert!(cow.persist_bitmap().is_err());
        assert!(cow.has_pending_bitmap());

        let _ = std::fs::remove_file(&base_path);
        let _ = std::fs::remove_file(&cow_path);
    }

    #[test]
    fn queue_size_1024_and_high_discard_limits_work() {
        let path = unique_tmp("blk-discard-256");
        let disk_size = 64 * 4096usize;
        std::fs::write(&path, vec![0x77u8; disk_size]).unwrap();
        let blk = VirtioBlk::open(&path, false, DiskSyncMode::None, 0).unwrap();

        assert_eq!(blk.queue_max_sizes(), &[1024]);
        let mut cfg = [0u8; 48];
        blk.read_config(0, &mut cfg);
        assert_eq!(u32::from_le_bytes(cfg[36..40].try_into().unwrap()), 131_072);
        assert_eq!(u32::from_le_bytes(cfg[40..44].try_into().unwrap()), 256);

        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 128 * 1024]);
        let data_gpa = RAM_BASE + 0x4000;
        let status_gpa = RAM_BASE + 0x10000;

        // 32 discard segments (> legacy 16 cap) succeed.
        let mut segs32 = Vec::with_capacity(32 * 16);
        for i in 0..32u64 {
            segs32.extend_from_slice(&(i * 8).to_le_bytes());
            segs32.extend_from_slice(&8u32.to_le_bytes());
            segs32.extend_from_slice(&0u32.to_le_bytes());
        }
        mem.write_slice(data_gpa, &segs32).unwrap();
        let chain = make_chain(
            &mem,
            VIRTIO_BLK_T_DISCARD,
            0,
            data_gpa,
            segs32.len() as u32,
            false,
            status_gpa,
        );
        assert_eq!(blk.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_OK);

        // 257 discard segments (> 256 cap) fail with IOERR.
        let mut segs257 = Vec::with_capacity(257 * 16);
        for _ in 0..257 {
            segs257.extend_from_slice(&0u64.to_le_bytes());
            segs257.extend_from_slice(&8u32.to_le_bytes());
            segs257.extend_from_slice(&0u32.to_le_bytes());
        }
        mem.write_slice(data_gpa, &segs257).unwrap();
        let chain_bad = make_chain(
            &mem,
            VIRTIO_BLK_T_DISCARD,
            0,
            data_gpa,
            segs257.len() as u32,
            false,
            status_gpa,
        );
        assert_eq!(blk.execute_chain(&chain_bad, &mem).0, VIRTIO_BLK_S_IOERR);

        // 256 x 1 GiB cumulative discard (> 1 GiB total cap) fails atomically with IOERR.
        let sparse_path = unique_tmp("blk-discard-256g");
        {
            let f = File::create(&sparse_path).unwrap();
            f.set_len(2u64 << 30).unwrap(); // 2 GiB sparse file
        }
        let big_blk = VirtioBlk::open(&sparse_path, false, DiskSyncMode::None, 0).unwrap();
        let mut segs_256x1g = Vec::with_capacity(256 * 16);
        for _ in 0..256 {
            segs_256x1g.extend_from_slice(&0u64.to_le_bytes());
            segs_256x1g.extend_from_slice(&MAX_DISCARD_SECTORS.to_le_bytes());
            segs_256x1g.extend_from_slice(&0u32.to_le_bytes());
        }
        mem.write_slice(data_gpa, &segs_256x1g).unwrap();
        let chain_cum = make_chain(
            &mem,
            VIRTIO_BLK_T_DISCARD,
            0,
            data_gpa,
            segs_256x1g.len() as u32,
            false,
            status_gpa,
        );
        assert_eq!(big_blk.execute_chain(&chain_cum, &mem).0, VIRTIO_BLK_S_IOERR);

        // Descriptor GPA overflow (`u64::MAX - 8` + 16) fails cleanly with IOERR.
        let chain_ovf = make_chain(
            &mem,
            VIRTIO_BLK_T_DISCARD,
            0,
            u64::MAX - 8,
            32,
            false,
            status_gpa,
        );
        assert_eq!(big_blk.execute_chain(&chain_ovf, &mem).0, VIRTIO_BLK_S_IOERR);

        drop(big_blk);
        let _ = std::fs::remove_file(&sparse_path);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn cow3_autodispatch_unlimited_depth_rw_discard_and_reopen() {
        use crate::virtio::cow3::{Cow3Arena, Cow3Config, HEADER_FILE_NAME};

        let dir = unique_tmp("cow3-blk");
        std::fs::create_dir_all(&dir).unwrap();
        let base_path = dir.join("base.img");
        let arena_dir = dir.join("arena");
        let disk_size = 256 * 1024usize;
        let mut base_data = vec![0u8; disk_size];
        for (i, b) in base_data.iter_mut().enumerate() {
            *b = ((i / 512) as u8).wrapping_add(7);
        }
        std::fs::write(&base_path, &base_data).unwrap();

        let mut cfg = Cow3Config::layout_64k_sub4k();
        cfg.sync_on_commit = false;
        let arena = Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap();
        drop(arena);

        let hdr_path = arena_dir.join(HEADER_FILE_NAME);
        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 512 * 1024]);
        let data_gpa = RAM_BASE + 0x4000;
        let status_gpa = RAM_BASE + 0x60000;

        {
            let blk = VirtioBlk::open_cow_with_options(
                Some(&base_path),
                &hdr_path,
                &[],
                None,
                false,
                DiskSyncMode::None,
                IsolationProfile::Standard,
                0,
            )
            .unwrap();
            assert_eq!(blk.disk_bytes(), disk_size as u64);

            // Commit 24 consecutive snapshots (> legacy MAX_COW_CHAIN_DEPTH = 8).
            for depth in 0..24u64 {
                let page = vec![(0x30 + depth) as u8; 4096];
                mem.write_slice(data_gpa, &page).unwrap();
                let sector = depth * 8;
                let chain = make_chain(&mem, VIRTIO_BLK_T_OUT, sector, data_gpa, 4096, false, status_gpa);
                assert_eq!(blk.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_OK);
                let sid = blk.commit_cow3_snapshot().unwrap();
                assert_eq!(sid, depth + 1);
            }

            // Discard block 2 and commit.
            let mut seg = [0u8; 16];
            seg[0..8].copy_from_slice(&16u64.to_le_bytes());
            seg[8..12].copy_from_slice(&8u32.to_le_bytes());
            mem.write_slice(data_gpa, &seg).unwrap();
            let chain = make_chain(&mem, VIRTIO_BLK_T_DISCARD, 0, data_gpa, 16, false, status_gpa);
            assert_eq!(blk.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_OK);
            blk.flush();
        }

        // Reopen via VirtioBlk auto-dispatch and verify every block.
        let blk = VirtioBlk::open_cow_with_options(
            Some(&base_path),
            &hdr_path,
            &[],
            None,
            true,
            DiskSyncMode::None,
            IsolationProfile::Standard,
            0,
        )
        .unwrap();
        let chain = make_chain(&mem, VIRTIO_BLK_T_IN, 0, data_gpa, disk_size as u32, true, status_gpa);
        assert_eq!(blk.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_OK);
        let mut got = vec![0u8; disk_size];
        mem.read_slice(data_gpa, &mut got).unwrap();

        let mut expected = base_data.clone();
        for depth in 0..24usize {
            let off = depth * 4096;
            if depth == 2 {
                expected[off..off + 4096].fill(0x00);
            } else {
                expected[off..off + 4096].fill((0x30 + depth) as u8);
            }
        }
        assert_eq!(got, expected);

        // Raw VirtioBlk::open must reject KIDOCOW3 header files cleanly.
        assert!(VirtioBlk::open(&hdr_path, true, DiskSyncMode::None, 0).is_err());

        // Incompatible --disk-layer / --cow-store flags must be rejected for KIDOCOW3.
        assert!(VirtioBlk::open_cow_with_cow3_options(
            Some(&base_path),
            &hdr_path,
            std::slice::from_ref(&base_path),
            None,
            None,
            true,
            DiskSyncMode::None,
            true,
            IsolationProfile::Standard,
            0,
        )
        .is_err());
        assert!(VirtioBlk::open_cow_with_cow3_options(
            Some(&base_path),
            &hdr_path,
            &[],
            Some(&dir),
            None,
            true,
            DiskSyncMode::None,
            true,
            IsolationProfile::Standard,
            0,
        )
        .is_err());

        // When sync_explicit is false, Cow3ConfigPatch::sync_on_commit is preserved onto VirtioBlk.
        let unsync_patch = Cow3ConfigPatch {
            sync_on_commit: Some(false),
            ..Default::default()
        };
        let blk_unsync = VirtioBlk::open_cow_with_cow3_options(
            Some(&base_path),
            &hdr_path,
            &[],
            None,
            Some(&unsync_patch),
            true,
            DiskSyncMode::Full,
            false,
            IsolationProfile::Standard,
            0,
        )
        .unwrap();
        assert_eq!(blk_unsync.sync_mode, DiskSyncMode::None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn virtio_blk_lock_free_metrics_track_raw_and_cow3_io_and_dirty_state() {
        let dir = unique_tmp("blk-metrics");
        std::fs::create_dir_all(&dir).unwrap();
        let raw_path = dir.join("raw.img");
        let base_path = dir.join("base.img");
        let arena_dir = dir.join("arena");
        let disk_size = 64 * 1024usize;
        std::fs::write(&raw_path, vec![0x11u8; disk_size]).unwrap();
        std::fs::write(&base_path, vec![0x22u8; disk_size]).unwrap();

        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 128 * 1024]);
        let data_gpa = RAM_BASE + 0x4000;
        let status_gpa = RAM_BASE + 0x14000;

        // 1. Raw disk read/write metrics (cow3_* fields stay 0).
        let raw_blk = VirtioBlk::open(&raw_path, false, DiskSyncMode::None, 0).unwrap();
        let read_chain = make_chain(&mem, VIRTIO_BLK_T_IN, 0, data_gpa, 4096, true, status_gpa);
        assert_eq!(raw_blk.execute_chain(&read_chain, &mem).0, VIRTIO_BLK_S_OK);
        mem.write_slice(data_gpa, &[0x5au8; 2048]).unwrap();
        let write_chain = make_chain(&mem, VIRTIO_BLK_T_OUT, 2, data_gpa, 2048, false, status_gpa);
        assert_eq!(raw_blk.execute_chain(&write_chain, &mem).0, VIRTIO_BLK_S_OK);
        let raw_m = raw_blk.metrics_snapshot();
        assert_eq!(raw_m.read_bytes, 4096);
        assert_eq!(raw_m.write_bytes, 2048);
        assert_eq!(raw_m.cow3_allocated_bytes, 0);
        assert_eq!(raw_m.cow3_ram_bytes, 0);
        assert_eq!(raw_m.cow3_dirty_blocks, 0);
        assert_eq!(raw_m.cow3_disk_quota, 0);
        drop(raw_blk);

        // 2. KIDOCOW3 disk metrics track read/write bytes, dirty blocks, RAM/allocated bytes, and quota.
        let mut cfg = Cow3Config::layout_4k();
        cfg.sync_on_commit = false;
        cfg.disk_quota = 32 * 1024;
        cfg.ram_budget = 64 * 1024;
        {
            let _arena = crate::virtio::cow3::Cow3Arena::create(&arena_dir, &base_path, cfg.clone(), None)
                .unwrap();
        }
        let hdr_path = arena_dir.join(crate::virtio::cow3::HEADER_FILE_NAME);
        let cow3_blk = VirtioBlk::open_cow3(
            &hdr_path,
            &base_path,
            Some(&cfg),
            false,
            DiskSyncMode::None,
            None,
            0,
        )
        .unwrap();
        let init_m = cow3_blk.metrics_snapshot();
        assert_eq!(init_m.cow3_disk_quota, 32 * 1024);
        assert_eq!(init_m.cow3_dirty_blocks, 0);
        assert_eq!(init_m.cow3_allocated_bytes, 0);

        let rchain = make_chain(&mem, VIRTIO_BLK_T_IN, 0, data_gpa, 4096, true, status_gpa);
        assert_eq!(cow3_blk.execute_chain(&rchain, &mem).0, VIRTIO_BLK_S_OK);
        mem.write_slice(data_gpa, &[0x7bu8; 8192]).unwrap();
        let wchain = make_chain(&mem, VIRTIO_BLK_T_OUT, 0, data_gpa, 8192, false, status_gpa);
        assert_eq!(cow3_blk.execute_chain(&wchain, &mem).0, VIRTIO_BLK_S_OK);

        let dirty_m = cow3_blk.metrics_snapshot();
        assert_eq!(dirty_m.read_bytes, 4096);
        assert_eq!(dirty_m.write_bytes, 8192);
        assert_eq!(dirty_m.cow3_dirty_blocks, 2);
        assert_eq!(dirty_m.cow3_allocated_bytes, 8192);
        assert_eq!(dirty_m.cow3_ram_bytes, 8192);
        assert_eq!(dirty_m.cow3_disk_quota, 32 * 1024);

        // Committing clears in-RAM dirty blocks while preserving cumulative read/write counters & quota.
        let snap_id = cow3_blk.commit_cow3_snapshot().unwrap();
        assert_eq!(snap_id, 1);
        let post_m = cow3_blk.metrics_snapshot();
        assert_eq!(post_m.read_bytes, 4096);
        assert_eq!(post_m.write_bytes, 8192);
        assert_eq!(post_m.cow3_dirty_blocks, 0);
        assert_eq!(post_m.cow3_allocated_bytes, 0);
        assert_eq!(post_m.cow3_ram_bytes, 0);
        assert_eq!(post_m.cow3_disk_quota, 32 * 1024);

        drop(cow3_blk);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ephemeral_promote_to_cow3_standard_preserves_dirty_spilled_tombstones_and_isolates_branch() {
        use crate::virtio::cow3::{Cow3Arena, Cow3Config, Cow3Disk};

        let dir = unique_tmp("eph-cow3-std");
        std::fs::create_dir_all(&dir).unwrap();
        let base_path = dir.join("base.img");
        let arena_dir = dir.join("arena");
        let arena_base = arena_dir.join("base.img");
        let tip_path = dir.join("cow3.tip");
        std::fs::create_dir_all(&arena_dir).unwrap();

        let disk_size = 64 * 1024usize;
        let mut base_data = vec![0u8; disk_size];
        for (i, b) in base_data.iter_mut().enumerate() {
            *b = ((i / 512) as u8).wrapping_add(0x11);
        }
        std::fs::write(&base_path, &base_data).unwrap();
        std::fs::hard_link(&base_path, &arena_base).unwrap();

        let expected_sparse_sha = BaseDiskReader::open_lazy(&base_path, IsolationProfile::Standard)
            .unwrap()
            .sparse_sha256()
            .unwrap();

        let blk = VirtioBlk::open_ephemeral(
            &base_path,
            &[],
            false,
            DiskSyncMode::Full,
            MemCowConfig {
                ram_budget: 8 * 1024, // force spilling to SpillStore after 2 dirty 4K blocks
                disk_quota: 32 * 1024,
                isolation: IsolationProfile::Standard,
                spill_dir: dir.clone(),
            },
            0,
        )
        .unwrap();
        assert!(blk.is_ephemeral());
        assert!(!blk.is_cow3());

        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 256 * 1024]);
        let data_gpa = RAM_BASE + 0x4000;
        let status_gpa = RAM_BASE + 0x30000;

        let mut expected_pre = base_data.clone();
        // Write 4 full 4 KiB blocks (blocks 0, 2, 4, 6) so blocks 0 and 2 spill to SpillStore.
        for &(blk_idx, fill) in &[(0usize, 0xA1u8), (2, 0xB2), (4, 0xC3), (6, 0xD4)] {
            let page = vec![fill; 4096];
            mem.write_slice(data_gpa, &page).unwrap();
            let chain = make_chain(
                &mem,
                VIRTIO_BLK_T_OUT,
                (blk_idx * 8) as u64,
                data_gpa,
                4096,
                false,
                status_gpa,
            );
            assert_eq!(blk.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_OK);
            expected_pre[blk_idx * 4096..(blk_idx + 1) * 4096].fill(fill);
        }
        // Partial 512B sector write inside block 8 (sector 65).
        let partial = vec![0xE5u8; 512];
        mem.write_slice(data_gpa, &partial).unwrap();
        let chain = make_chain(&mem, VIRTIO_BLK_T_OUT, 8 * 8 + 1, data_gpa, 512, false, status_gpa);
        assert_eq!(blk.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_OK);
        expected_pre[8 * 4096 + 512..8 * 4096 + 1024].fill(0xE5);

        // Discard block 10 (tombstone -> reads back as zeros even though base was non-zero).
        let mut disc = [0u8; 16];
        disc[0..8].copy_from_slice(&(10u64 * 8).to_le_bytes());
        disc[8..12].copy_from_slice(&8u32.to_le_bytes());
        mem.write_slice(data_gpa, &disc).unwrap();
        let chain = make_chain(&mem, VIRTIO_BLK_T_DISCARD, 0, data_gpa, 16, false, status_gpa);
        assert_eq!(blk.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_OK);
        expected_pre[10 * 4096..11 * 4096].fill(0);

        // Promote directly into KIDOCOW3 arena.
        let snap1 = blk
            .promote_ephemeral_to_cow3(
                &arena_dir,
                &arena_base,
                Cow3Config::layout_4k(),
                None,
                None,
                Some(&tip_path),
            )
            .unwrap();
        assert_eq!(snap1, 1);
        assert!(blk.is_cow3());
        assert!(!blk.is_ephemeral());
        assert_eq!(std::fs::read_to_string(&tip_path).unwrap().trim(), "1");

        // Verify live VirtioBlk reads match pre-promotion state byte-for-byte.
        let chain = make_chain(&mem, VIRTIO_BLK_T_IN, 0, data_gpa, disk_size as u32, true, status_gpa);
        assert_eq!(blk.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_OK);
        let mut live_after = vec![0u8; disk_size];
        mem.read_slice(data_gpa, &mut live_after).unwrap();
        assert_eq!(live_after, expected_pre);

        // Perform subsequent writes on the live promoted Cow3Disk branch (overwrite block 0 and
        // modify untouched block 12) without mutating snap1 or base.img.
        let mut expected_post = expected_pre.clone();
        for &(blk_idx, fill) in &[(0usize, 0x5Au8), (12, 0x6B)] {
            let page = vec![fill; 4096];
            mem.write_slice(data_gpa, &page).unwrap();
            let chain = make_chain(
                &mem,
                VIRTIO_BLK_T_OUT,
                (blk_idx * 8) as u64,
                data_gpa,
                4096,
                false,
                status_gpa,
            );
            assert_eq!(blk.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_OK);
            expected_post[blk_idx * 4096..(blk_idx + 1) * 4096].fill(fill);
        }
        let chain = make_chain(&mem, VIRTIO_BLK_T_IN, 0, data_gpa, disk_size as u32, true, status_gpa);
        assert_eq!(blk.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_OK);
        let mut live_post = vec![0u8; disk_size];
        mem.read_slice(data_gpa, &mut live_post).unwrap();
        assert_eq!(live_post, expected_post);

        let snap2 = blk.commit_cow3_snapshot().unwrap();
        assert_eq!(snap2, 2);

        // Resulting arena passes Cow3Arena::inspect with KIDOBLK-SPARSE01 digest.
        let info = Cow3Arena::inspect(&arena_dir, Some(&arena_base), None).unwrap();
        assert!(info.base_sparse_hash);
        assert_eq!(info.base_sha256, expected_sparse_sha);
        assert!(!info.encrypted);
        assert_eq!(info.snapshot_count, 2);

        // Verify snap1 is unmutated, snap2 has post-promotion writes, and base.img is untouched.
        let ro_arena = Cow3Arena::open(&arena_dir, &arena_base, None, true, None).unwrap();
        assert_eq!(ro_arena.snapshot_record(snap2).unwrap().parent_id, snap1);
        let mut d1 = Cow3Disk::from_arena(ro_arena, Some(snap1), true).unwrap();
        let mut snap1_bytes = vec![0u8; disk_size];
        d1.read_at(0, &mut snap1_bytes).unwrap();
        assert_eq!(snap1_bytes, expected_pre);
        d1.checkout_snapshot(snap2).unwrap();
        let mut snap2_bytes = vec![0u8; disk_size];
        d1.read_at(0, &mut snap2_bytes).unwrap();
        assert_eq!(snap2_bytes, expected_post);
        assert_eq!(std::fs::read(&base_path).unwrap(), base_data);

        // Verify preserved disk_quota (32 KiB = 8 blocks) is still enforced after promotion.
        let mut quota_hit = false;
        for blk_idx in 1..15usize {
            let page = vec![0x99u8; 4096];
            mem.write_slice(data_gpa, &page).unwrap();
            let chain = make_chain(
                &mem,
                VIRTIO_BLK_T_OUT,
                (blk_idx * 8) as u64,
                data_gpa,
                4096,
                false,
                status_gpa,
            );
            if blk.execute_chain(&chain, &mem).0 == VIRTIO_BLK_S_IOERR {
                quota_hit = true;
                break;
            }
        }
        assert!(quota_hit, "preserved disk_quota must still enforce write ceiling after promotion");

        drop(d1);
        drop(blk);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ephemeral_promote_to_cow3_strict_aes256_xts_encrypts_and_fails_closed() {
        use crate::virtio::cow3::{read_strict_key_file, Cow3Arena, Cow3Config, Cow3Disk};
        use std::os::unix::fs::PermissionsExt;

        let dir = unique_tmp("eph-cow3-strict");
        std::fs::create_dir_all(&dir).unwrap();
        let base_path = dir.join("base.img");
        let tampered_base = dir.join("tampered.img");
        let arena_dir = dir.join("strict-arena");
        let arena_base = arena_dir.join("base.img");
        let key_path = arena_dir.join("master.key");
        let tip_path = dir.join("cow3.tip");
        std::fs::create_dir_all(&arena_dir).unwrap();

        let disk_size = 64 * 1024usize;
        let mut base_data = vec![0u8; disk_size];
        for (i, b) in base_data.iter_mut().enumerate() {
            *b = ((i / 512) as u8).wrapping_add(0x21);
        }
        std::fs::write(&base_path, &base_data).unwrap();
        // Cross-device clone case (different inode, identical bytes) exercises sparse digest match.
        std::fs::write(&arena_base, &base_data).unwrap();
        let mut bad_data = base_data.clone();
        bad_data[4096] ^= 0xFF;
        std::fs::write(&tampered_base, &bad_data).unwrap();

        let blk = VirtioBlk::open_ephemeral(
            &base_path,
            &[],
            false,
            DiskSyncMode::Full,
            MemCowConfig {
                ram_budget: 4 * 1024, // force encrypted spill after 1 block
                disk_quota: 0,
                isolation: IsolationProfile::Strict,
                spill_dir: dir.clone(),
            },
            0,
        )
        .unwrap();

        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 256 * 1024]);
        let data_gpa = RAM_BASE + 0x4000;
        let status_gpa = RAM_BASE + 0x30000;

        let secret1 = b"STRICT_SECRET_PAYLOAD_BLOCK_0123456789";
        let secret2 = b"STRICT_SPILLED_PAYLOAD_BLOCK_987654321";
        let mut expected_pre = base_data.clone();
        let mut page_one = vec![0x41u8; 4096];
        page_one[..secret1.len()].copy_from_slice(secret1);
        mem.write_slice(data_gpa, &page_one).unwrap();
        let chain = make_chain(&mem, VIRTIO_BLK_T_OUT, 8, data_gpa, 4096, false, status_gpa);
        assert_eq!(blk.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_OK);
        expected_pre[4096..8192].copy_from_slice(&page_one);

        let mut page_three = vec![0x42u8; 4096];
        page_three[..secret2.len()].copy_from_slice(secret2);
        mem.write_slice(data_gpa, &page_three).unwrap();
        let chain = make_chain(&mem, VIRTIO_BLK_T_OUT, 24, data_gpa, 4096, false, status_gpa);
        assert_eq!(blk.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_OK);
        expected_pre[3 * 4096..4 * 4096].copy_from_slice(&page_three);

        // Fail-closed checks BEFORE promotion must all fail without damaging live MemCowDisk.
        assert!(blk
            .promote_ephemeral_to_cow3(&arena_dir, &arena_base, Cow3Config::layout_4k(), None, None, None)
            .unwrap_err()
            .contains("downgrade"));

        let mut strict_cfg = Cow3Config::layout_4k();
        strict_cfg.isolation = IsolationProfile::Strict;
        assert!(blk
            .promote_ephemeral_to_cow3(&arena_dir, &arena_base, strict_cfg.clone(), None, None, None)
            .is_err());
        assert!(blk
            .promote_ephemeral_to_cow3(
                &arena_dir,
                &arena_base,
                strict_cfg.clone(),
                None,
                Some(ZeroizingKey([0u8; 32])),
                None,
            )
            .is_err());
        assert!(blk
            .promote_ephemeral_to_cow3(
                &arena_dir,
                &tampered_base,
                strict_cfg,
                None,
                Some(ZeroizingKey([0x77u8; 32])),
                None,
            )
            .unwrap_err()
            .contains("does not match"));
        // Control command rejecting missing key, downgrade, and cleaning up key on bad base.
        let bad_key = dir.join("ephem-orphan.key");
        let cmd_bad_base = format!(
            "COW3\tarena={}\tbase={}\ttip={}\tisolation=strict\tkey={}",
            arena_dir.display(),
            tampered_base.display(),
            tip_path.display(),
            bad_key.display()
        );
        assert!(blk.handle_promote_disk_cmd(&cmd_bad_base).is_err());
        assert!(!bad_key.exists(), "failed strict promotion must unlink generated key file");
        assert!(blk.is_ephemeral(), "failed promotion must leave live MemCowDisk intact");

        // Valid strict promotion via control command.
        let cmd_ok = format!(
            "COW3\tarena={}\tbase={}\ttip={}\tisolation=strict\tkey={}",
            arena_dir.display(),
            arena_base.display(),
            tip_path.display(),
            key_path.display()
        );
        blk.handle_promote_disk_cmd(&cmd_ok).unwrap();
        assert!(blk.is_cow3());
        assert!(!blk.is_ephemeral());
        let key_meta = std::fs::metadata(&key_path).unwrap();
        assert_eq!(key_meta.len(), 32);
        assert_eq!(key_meta.permissions().mode() & 0o777, 0o600);
        let key = read_strict_key_file(&key_path).unwrap();

        // Live reads after strict promotion match pre-promotion plaintext byte-for-byte.
        let chain = make_chain(&mem, VIRTIO_BLK_T_IN, 0, data_gpa, disk_size as u32, true, status_gpa);
        assert_eq!(blk.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_OK);
        let mut live_pre = vec![0u8; disk_size];
        mem.read_slice(data_gpa, &mut live_pre).unwrap();
        assert_eq!(live_pre, expected_pre);

        // Verify AES-256-XTS encryption at rest: raw segment files must not contain plaintext.
        let mut seg_bytes = Vec::new();
        for ent in std::fs::read_dir(arena_dir.join("segs")).unwrap() {
            let p = ent.unwrap().path();
            if p.is_file() {
                seg_bytes.extend_from_slice(&std::fs::read(&p).unwrap());
            }
        }
        assert!(!seg_bytes.is_empty());
        assert!(
            !seg_bytes.windows(secret1.len()).any(|w| w == secret1),
            "plaintext secret1 leaked into encrypted KIDOCOW3 segment"
        );
        assert!(
            !seg_bytes.windows(secret2.len()).any(|w| w == secret2),
            "plaintext secret2 leaked into encrypted KIDOCOW3 segment"
        );

        // Write post-promotion secret and commit snap2 via control command.
        let secret_post = b"POST_PROMOTE_STRICT_SECRET_XYZ";
        let mut p_post = vec![0x55u8; 4096];
        p_post[..secret_post.len()].copy_from_slice(secret_post);
        mem.write_slice(data_gpa, &p_post).unwrap();
        let chain = make_chain(&mem, VIRTIO_BLK_T_OUT, 8, data_gpa, 4096, false, status_gpa);
        assert_eq!(blk.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_OK);
        let mut expected_post = expected_pre.clone();
        expected_post[4096..8192].copy_from_slice(&p_post);

        let snap2_meta = dir.join("snap2.cow3");
        blk.handle_promote_disk_cmd(snap2_meta.to_str().unwrap()).unwrap();
        assert_eq!(std::fs::read_to_string(&snap2_meta).unwrap().trim(), "2");
        // Calling COW3 promotion a second time on an already-Cow3 disk must fail cleanly.
        assert!(blk.handle_promote_disk_cmd(&cmd_ok).is_err());

        // Inspect passes with valid key and reports encrypted + KIDOBLK-SPARSE01; wrong key fails
        // inspect, and opening without a key or with a wrong key fails closed.
        let info = Cow3Arena::inspect(&arena_dir, Some(&arena_base), Some(&key)).unwrap();
        assert!(info.encrypted);
        assert!(info.base_sparse_hash);
        assert_eq!(info.snapshot_count, 2);
        let wrong_key = ZeroizingKey([key.0[0] ^ 0xFF; 32]);
        assert!(Cow3Arena::inspect(&arena_dir, Some(&arena_base), Some(&wrong_key)).is_err());
        assert!(Cow3Arena::open(&arena_dir, &arena_base, None, true, None).is_err());
        assert!(Cow3Arena::open(&arena_dir, &arena_base, None, true, Some(wrong_key.0)).is_err());

        // Verify snap1 and snap2 decrypt independently with zero cross-mutation.
        let ro_arena = Cow3Arena::open(&arena_dir, &arena_base, None, true, Some(key.0)).unwrap();
        let mut d = Cow3Disk::from_arena(ro_arena, Some(1), true).unwrap();
        let mut b1 = vec![0u8; disk_size];
        d.read_at(0, &mut b1).unwrap();
        assert_eq!(b1, expected_pre);
        d.checkout_snapshot(2).unwrap();
        let mut b2 = vec![0u8; disk_size];
        d.read_at(0, &mut b2).unwrap();
        assert_eq!(b2, expected_post);

        drop(d);
        drop(blk);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ephemeral_promote_disk_cmd_rejects_invalid_args_and_handles_cow2_layers() {
        use crate::virtio::cow3::{Cow3Arena, Cow3Config, Cow3Disk};

        let dir = unique_tmp("eph-cow3-cmd");
        std::fs::create_dir_all(&dir).unwrap();
        let base_path = dir.join("base.img");
        let layer1_path = dir.join("layer1.cow");
        let arena_dir = dir.join("arena");
        let arena_base = arena_dir.join("base.img");
        let tip_path = dir.join("cow3.tip");
        std::fs::create_dir_all(&arena_dir).unwrap();

        let disk_size = 32 * 1024usize;
        let base_data = vec![0x33u8; disk_size];
        std::fs::write(&base_path, &base_data).unwrap();
        std::fs::hard_link(&base_path, &arena_base).unwrap();

        // Create a legacy KIDOCOW2 RO layer by promoting an ephemeral disk once via legacy path.
        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 128 * 1024]);
        let data_gpa = RAM_BASE + 0x4000;
        let status_gpa = RAM_BASE + 0x10000;
        {
            let first = VirtioBlk::open_ephemeral(
                &base_path,
                &[],
                false,
                DiskSyncMode::None,
                MemCowConfig {
                    ram_budget: 64 * 1024,
                    disk_quota: 0,
                    isolation: IsolationProfile::Standard,
                    spill_dir: dir.clone(),
                },
                0,
            )
            .unwrap();
            mem.write_slice(data_gpa, &vec![0x77u8; 4096]).unwrap();
            let chain = make_chain(&mem, VIRTIO_BLK_T_OUT, 0, data_gpa, 4096, false, status_gpa);
            assert_eq!(first.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_OK);
            first.handle_promote_disk_cmd(layer1_path.to_str().unwrap()).unwrap();
        }

        // Open a second ephemeral VM layered over [base_path, layer1_path], write block 2, then
        // validate control-command rejections and promote directly to KIDOCOW3.
        let blk = VirtioBlk::open_ephemeral(
            &base_path,
            std::slice::from_ref(&layer1_path),
            false,
            DiskSyncMode::None,
            MemCowConfig {
                ram_budget: 64 * 1024,
                disk_quota: 0,
                isolation: IsolationProfile::Standard,
                spill_dir: dir.clone(),
            },
            0,
        )
        .unwrap();
        mem.write_slice(data_gpa, &vec![0x88u8; 4096]).unwrap();
        let chain = make_chain(&mem, VIRTIO_BLK_T_OUT, 16, data_gpa, 4096, false, status_gpa);
        assert_eq!(blk.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_OK);

        // Reject malformed control commands.
        for bad in [
            "relative/path.cow",
            "/tmp/../escape.cow",
            "COW3\tarena=rel\tbase=/abs\ttip=/abs",
            "COW3\tarena=/tmp/a\tbase=/tmp/b\ttip=/tmp/c\tunknown=1",
            "COW3\tarena=/tmp/a\tbase=/tmp/b\ttip=/tmp/c\tisolation=standard\tkey=/tmp/k",
            "COW3\tarena=/tmp/a\tbase=/tmp/b\ttip=/tmp/c\tisolation=strict",
        ] {
            assert!(
                blk.handle_promote_disk_cmd(bad).is_err(),
                "expected invalid PROMOTE_DISK arg '{bad}' to be rejected"
            );
        }

        let snap1 = blk
            .promote_ephemeral_to_cow3(
                &arena_dir,
                &arena_base,
                Cow3Config::layout_4k(),
                None,
                None,
                Some(&tip_path),
            )
            .unwrap();
        let mut expected = base_data.clone();
        expected[0..4096].fill(0x77);
        expected[2 * 4096..3 * 4096].fill(0x88);

        let ro_arena = Cow3Arena::open(&arena_dir, &arena_base, None, true, None).unwrap();
        let mut d = Cow3Disk::from_arena(ro_arena, Some(snap1), true).unwrap();
        let mut got = vec![0u8; disk_size];
        d.read_at(0, &mut got).unwrap();
        assert_eq!(got, expected);

        drop(d);
        drop(blk);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ephemeral_promote_to_cow3_tenant_aes256_xts_encrypts_and_syncs_metrics() {
        use crate::virtio::cow3::{
            read_strict_key_file, Cow3Arena, Cow3Config, Cow3Disk, HEADER_FILE_NAME,
        };
        use std::os::unix::fs::PermissionsExt;

        let dir = unique_tmp("eph-cow3-tenant");
        std::fs::create_dir_all(&dir).unwrap();
        let base_path = dir.join("base.img");
        let arena_dir = dir.join("tenant-arena");
        let arena_base = arena_dir.join("base.img");
        let key_path = arena_dir.join("master.key");
        let tip_path = dir.join("cow3.tip");
        std::fs::create_dir_all(&arena_dir).unwrap();

        let disk_size = 64 * 1024usize;
        let mut base_data = vec![0u8; disk_size];
        for (i, b) in base_data.iter_mut().enumerate() {
            *b = ((i / 512) as u8).wrapping_add(0x31);
        }
        std::fs::write(&base_path, &base_data).unwrap();
        std::fs::hard_link(&base_path, &arena_base).unwrap();

        let quota_bytes = 32 * 1024u64;
        let blk = VirtioBlk::open_ephemeral(
            &base_path,
            &[],
            false,
            DiskSyncMode::Full,
            MemCowConfig {
                ram_budget: 4 * 1024, // force encrypted spill after 1 block
                disk_quota: quota_bytes,
                isolation: IsolationProfile::Tenant,
                spill_dir: dir.clone(),
            },
            0,
        )
        .unwrap();

        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 256 * 1024]);
        let data_gpa = RAM_BASE + 0x4000;
        let status_gpa = RAM_BASE + 0x30000;

        let secret1 = b"TENANT_SECRET_BLOCK_ALPHA_0123456789";
        let secret2 = b"TENANT_SPILLED_BLOCK_OMEGA_987654321";
        let mut expected_pre = base_data.clone();
        let mut page1 = vec![0x51u8; 4096];
        page1[..secret1.len()].copy_from_slice(secret1);
        mem.write_slice(data_gpa, &page1).unwrap();
        let chain = make_chain(&mem, VIRTIO_BLK_T_OUT, 8, data_gpa, 4096, false, status_gpa);
        assert_eq!(blk.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_OK);
        expected_pre[4096..8192].copy_from_slice(&page1);

        let mut page2 = vec![0x52u8; 4096];
        page2[..secret2.len()].copy_from_slice(secret2);
        mem.write_slice(data_gpa, &page2).unwrap();
        let chain = make_chain(&mem, VIRTIO_BLK_T_OUT, 24, data_gpa, 4096, false, status_gpa);
        assert_eq!(blk.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_OK);
        expected_pre[3 * 4096..4 * 4096].copy_from_slice(&page2);

        // Before promotion, MemCow does not populate cow3_* metrics (quota is 0).
        let pre_m = blk.metrics_snapshot();
        assert_eq!(pre_m.write_bytes, 8192);
        assert_eq!(pre_m.cow3_disk_quota, 0);

        // Fail-closed checks: cannot downgrade tenant -> standard, missing/zero key rejected.
        assert!(blk
            .promote_ephemeral_to_cow3(&arena_dir, &arena_base, Cow3Config::layout_4k(), None, None, None)
            .unwrap_err()
            .contains("downgrade"));
        let mut tenant_cfg = Cow3Config::layout_4k();
        tenant_cfg.isolation = IsolationProfile::Tenant;
        assert!(blk
            .promote_ephemeral_to_cow3(&arena_dir, &arena_base, tenant_cfg.clone(), None, None, None)
            .is_err());
        assert!(blk
            .promote_ephemeral_to_cow3(
                &arena_dir,
                &arena_base,
                tenant_cfg,
                None,
                Some(ZeroizingKey([0u8; 32])),
                None,
            )
            .is_err());
        let cmd_missing_key = format!(
            "COW3\tarena={}\tbase={}\ttip={}\tisolation=tenant",
            arena_dir.display(),
            arena_base.display(),
            tip_path.display(),
        );
        assert!(blk.handle_promote_disk_cmd(&cmd_missing_key).is_err());
        let cmd_downgrade = format!(
            "COW3\tarena={}\tbase={}\ttip={}\tisolation=standard",
            arena_dir.display(),
            arena_base.display(),
            tip_path.display(),
        );
        assert!(blk.handle_promote_disk_cmd(&cmd_downgrade).unwrap_err().contains("downgrade"));
        assert!(blk.is_ephemeral(), "failed tenant promotion must leave MemCowDisk intact");

        // Promote ephemeral tenant disk via control command with AES-256-XTS key generation.
        let cmd_ok = format!(
            "COW3\tarena={}\tbase={}\ttip={}\tisolation=tenant\tkey={}",
            arena_dir.display(),
            arena_base.display(),
            tip_path.display(),
            key_path.display(),
        );
        blk.handle_promote_disk_cmd(&cmd_ok).unwrap();
        assert!(blk.is_cow3());
        assert!(!blk.is_ephemeral());
        let key_meta = std::fs::metadata(&key_path).unwrap();
        assert_eq!(key_meta.len(), 32);
        assert_eq!(key_meta.permissions().mode() & 0o777, 0o600);
        let key = read_strict_key_file(&key_path).unwrap();

        // BlkMetrics must reflect promoted Cow3Disk quota/dirty state immediately without a write.
        let promoted_m = blk.metrics_snapshot();
        assert_eq!(promoted_m.write_bytes, 8192);
        assert_eq!(promoted_m.cow3_disk_quota, quota_bytes);
        assert_eq!(promoted_m.cow3_dirty_blocks, 0);
        assert_eq!(promoted_m.cow3_allocated_bytes, 0);
        assert_eq!(promoted_m.cow3_ram_bytes, 0);

        // Verify header byte 15 encodes IsolationProfile::Tenant (2) and segments are ciphertext.
        let hdr_raw = std::fs::read(arena_dir.join(HEADER_FILE_NAME)).unwrap();
        assert_eq!(hdr_raw[15], 2);
        let mut seg_bytes = Vec::new();
        for ent in std::fs::read_dir(arena_dir.join("segs")).unwrap() {
            let p = ent.unwrap().path();
            if p.is_file() {
                seg_bytes.extend_from_slice(&std::fs::read(&p).unwrap());
            }
        }
        assert!(!seg_bytes.is_empty());
        assert!(
            !seg_bytes.windows(secret1.len()).any(|w| w == secret1),
            "plaintext secret1 leaked into tenant encrypted KIDOCOW3 segment"
        );
        assert!(
            !seg_bytes.windows(secret2.len()).any(|w| w == secret2),
            "plaintext secret2 leaked into tenant encrypted KIDOCOW3 segment"
        );

        // Live buffered reads after tenant promotion decrypt accurately.
        let chain = make_chain(&mem, VIRTIO_BLK_T_IN, 0, data_gpa, disk_size as u32, true, status_gpa);
        assert_eq!(blk.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_OK);
        let mut live_pre = vec![0u8; disk_size];
        mem.read_slice(data_gpa, &mut live_pre).unwrap();
        assert_eq!(live_pre, expected_pre);

        // Post-promotion write updates BlkMetrics lock-free, and commit resets dirty counters.
        let secret_post = b"TENANT_POST_PROMOTE_SECRET_XYZ";
        let mut p_post = vec![0x63u8; 4096];
        p_post[..secret_post.len()].copy_from_slice(secret_post);
        mem.write_slice(data_gpa, &p_post).unwrap();
        let chain = make_chain(&mem, VIRTIO_BLK_T_OUT, 16, data_gpa, 4096, false, status_gpa);
        assert_eq!(blk.execute_chain(&chain, &mem).0, VIRTIO_BLK_S_OK);
        let dirty_m = blk.metrics_snapshot();
        assert_eq!(dirty_m.write_bytes, 12288);
        assert_eq!(dirty_m.cow3_dirty_blocks, 1);
        assert_eq!(dirty_m.cow3_allocated_bytes, 4096);
        assert_eq!(dirty_m.cow3_ram_bytes, 4096);
        assert_eq!(dirty_m.cow3_disk_quota, quota_bytes);

        // Detached ephemeral_overlay snapshot keeps live dirty overlay intact while persisting snap2.
        let snap2 = blk.commit_cow3_snapshot().unwrap();
        assert_eq!(snap2, 2);
        let post_commit_m = blk.metrics_snapshot();
        assert_eq!(post_commit_m.cow3_dirty_blocks, 1);
        assert_eq!(post_commit_m.cow3_allocated_bytes, 4096);
        assert_eq!(post_commit_m.cow3_ram_bytes, 4096);
        assert_eq!(post_commit_m.cow3_disk_quota, quota_bytes);

        // Inspect and reopen require valid AES-256-XTS key (fail closed on missing or wrong key).
        let info = Cow3Arena::inspect(&arena_dir, Some(&arena_base), Some(&key)).unwrap();
        assert!(info.encrypted);
        assert!(info.base_sparse_hash);
        assert_eq!(info.snapshot_count, 2);
        let snap2_delta = info
            .snapshots
            .iter()
            .find(|s| s.snap_id == snap2)
            .expect("snap2 present")
            .delta_bytes_written;
        assert!(snap2_delta >= 4096, "snap2 delta_bytes_written={snap2_delta} < 4096");
        let wrong_key = ZeroizingKey([key.0[0] ^ 0xFF; 32]);
        assert!(Cow3Arena::open(&arena_dir, &arena_base, None, true, None).is_err());
        assert!(Cow3Arena::open(&arena_dir, &arena_base, None, true, Some(wrong_key.0)).is_err());

        let mut expected_post = expected_pre.clone();
        expected_post[2 * 4096..3 * 4096].copy_from_slice(&p_post);
        let ro_arena = Cow3Arena::open(&arena_dir, &arena_base, None, true, Some(key.0)).unwrap();
        let mut d = Cow3Disk::from_arena(ro_arena, Some(1), true).unwrap();
        let mut b1 = vec![0u8; disk_size];
        d.read_at(0, &mut b1).unwrap();
        assert_eq!(b1, expected_pre);
        d.checkout_snapshot(2).unwrap();
        let mut b2 = vec![0u8; disk_size];
        d.read_at(0, &mut b2).unwrap();
        assert_eq!(b2, expected_post);

        drop(d);
        drop(blk);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn blk_chain_size_segment_alignment_and_discard_caps_fail_closed() {
        use crate::virtio::queue::{Descriptor, DescriptorChain, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};

        let path = unique_tmp("blk-chain-caps");
        let disk_size = 8 * 1024 * 1024usize;
        let f = std::fs::File::create(&path).unwrap();
        f.set_len(disk_size as u64).unwrap();
        drop(f);

        let blk = VirtioBlk::open(&path, false, DiskSyncMode::None, 0).unwrap();
        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 6 * 1024 * 1024]);
        let hdr_gpa = RAM_BASE + 0x1000;
        let data_gpa = RAM_BASE + 0x10_000;
        let status_gpa = RAM_BASE + 0x580_000;

        let write_hdr = |req_type: u32, sector: u64| {
            let mut hdr = [0u8; 16];
            hdr[0..4].copy_from_slice(&req_type.to_le_bytes());
            hdr[8..16].copy_from_slice(&sector.to_le_bytes());
            mem.write_slice(hdr_gpa, &hdr).unwrap();
        };

        // 1. Single descriptor exceeding DEFAULT_SIZE_MAX fails with IOERR.
        write_hdr(VIRTIO_BLK_T_IN, 0);
        let oversize_seg = DescriptorChain {
            head_index: 0,
            descriptors: vec![
                Descriptor { addr: hdr_gpa, len: 16, flags: VRING_DESC_F_NEXT, next: 1 },
                Descriptor {
                    addr: data_gpa,
                    len: DEFAULT_SIZE_MAX + 512,
                    flags: VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
                    next: 2,
                },
                Descriptor { addr: status_gpa, len: 1, flags: VRING_DESC_F_WRITE, next: 0 },
            ]
            .into(),
        };
        assert_eq!(blk.execute_chain(&oversize_seg, &mem).0, VIRTIO_BLK_S_IOERR);

        // 2. Multi-segment read exceeding MAX_BLK_IO_BYTES (4 MiB) fails with IOERR.
        write_hdr(VIRTIO_BLK_T_IN, 0);
        let mut over_4m = vec![Descriptor {
            addr: hdr_gpa,
            len: 16,
            flags: VRING_DESC_F_NEXT,
            next: 1,
        }];
        for i in 0..5u64 {
            over_4m.push(Descriptor {
                addr: data_gpa + i * (DEFAULT_SIZE_MAX as u64),
                len: DEFAULT_SIZE_MAX,
                flags: VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
                next: (i + 2) as u16,
            });
        }
        over_4m.push(Descriptor {
            addr: status_gpa,
            len: 1,
            flags: VRING_DESC_F_WRITE,
            next: 0,
        });
        assert_eq!(
            blk.execute_chain(
                &DescriptorChain {
                    head_index: 0,
                    descriptors: over_4m.into()
                },
                &mem
            )
            .0,
            VIRTIO_BLK_S_IOERR
        );

        // 2b. Multi-segment 32 x 16 KiB (512 KiB) scatter-gather read succeeds within caps.
        write_hdr(VIRTIO_BLK_T_IN, 0);
        let mut sg32 = vec![Descriptor {
            addr: hdr_gpa,
            len: 16,
            flags: VRING_DESC_F_NEXT,
            next: 1,
        }];
        for i in 0..32u64 {
            sg32.push(Descriptor {
                addr: data_gpa + i * 16384,
                len: 16384,
                flags: VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
                next: (i + 2) as u16,
            });
        }
        sg32.push(Descriptor {
            addr: status_gpa,
            len: 1,
            flags: VRING_DESC_F_WRITE,
            next: 0,
        });
        assert_eq!(
            blk.execute_chain(
                &DescriptorChain {
                    head_index: 0,
                    descriptors: sg32.into()
                },
                &mem
            )
            .0,
            VIRTIO_BLK_S_OK
        );

        // Advertised size_max and seg_max match device constants and fit within MAX_BLK_IO_BYTES.
        let mut cfg_bytes = [0u8; 48];
        blk.read_config(0, &mut cfg_bytes);
        let adv_size_max = u32::from_le_bytes(cfg_bytes[8..12].try_into().unwrap());
        let adv_seg_max = u32::from_le_bytes(cfg_bytes[12..16].try_into().unwrap());
        assert_eq!(adv_size_max, DEFAULT_SIZE_MAX);
        assert_eq!(adv_seg_max, DEFAULT_SEG_MAX);
        assert!((adv_size_max as u64) <= MAX_BLK_IO_BYTES);

        // 3. Data segment count exceeding DEFAULT_SEG_MAX fails with IOERR.
        write_hdr(VIRTIO_BLK_T_OUT, 0);
        let mut too_many_segs = vec![Descriptor {
            addr: hdr_gpa,
            len: 16,
            flags: VRING_DESC_F_NEXT,
            next: 1,
        }];
        for i in 0..(DEFAULT_SEG_MAX as u64 + 1) {
            too_many_segs.push(Descriptor {
                addr: data_gpa + i * 512,
                len: 512,
                flags: VRING_DESC_F_NEXT,
                next: (i + 2) as u16,
            });
        }
        too_many_segs.push(Descriptor {
            addr: status_gpa,
            len: 1,
            flags: VRING_DESC_F_WRITE,
            next: 0,
        });
        assert_eq!(
            blk.execute_chain(
                &DescriptorChain {
                    head_index: 0,
                    descriptors: too_many_segs.into()
                },
                &mem
            )
            .0,
            VIRTIO_BLK_S_IOERR
        );

        // 4. Non-512B-aligned descriptor fails with IOERR.
        let unaligned = make_chain(&mem, VIRTIO_BLK_T_IN, 0, data_gpa, 513, true, status_gpa);
        assert_eq!(blk.execute_chain(&unaligned, &mem).0, VIRTIO_BLK_S_IOERR);

        // 5. Discard segment exceeding MAX_DISCARD_SECTORS (131_072 = 64 MiB) fails with IOERR.
        let mut bad_disc = [0u8; 16];
        bad_disc[0..8].copy_from_slice(&0u64.to_le_bytes());
        bad_disc[8..12].copy_from_slice(&(MAX_DISCARD_SECTORS + 8).to_le_bytes());
        mem.write_slice(data_gpa, &bad_disc).unwrap();
        let disc_chain = make_chain(&mem, VIRTIO_BLK_T_DISCARD, 0, data_gpa, 16, false, status_gpa);
        assert_eq!(blk.execute_chain(&disc_chain, &mem).0, VIRTIO_BLK_S_IOERR);

        // 6. Oversized chain (> MAX_BLK_CHAIN_BYTES) completes with VIRTIO_BLK_S_IOERR cleanly
        //    instead of permanently setting VIRTIO_STATUS_DEVICE_NEEDS_RESET.
        let mut q = VirtQueue::new(64);
        q.set_size(16);
        let desc_gpa = RAM_BASE + 0x2000;
        let avail_gpa = RAM_BASE + 0x3000;
        let used_gpa = RAM_BASE + 0x4000;
        q.set_desc_table(desc_gpa);
        q.set_avail_ring(avail_gpa);
        q.set_used_ring(used_gpa);
        assert!(q.enable(&mem));

        let put_desc = |idx: u16, addr: u64, len: u32, flags: u16, next: u16| {
            let mut raw = [0u8; 16];
            raw[0..8].copy_from_slice(&addr.to_le_bytes());
            raw[8..12].copy_from_slice(&len.to_le_bytes());
            raw[12..14].copy_from_slice(&flags.to_le_bytes());
            raw[14..16].copy_from_slice(&next.to_le_bytes());
            mem.write_slice(desc_gpa + (idx as u64) * 16, &raw).unwrap();
        };
        mem.write_slice(status_gpa, &[0xFF]).unwrap();
        put_desc(0, hdr_gpa, 16, VRING_DESC_F_NEXT, 1);
        put_desc(1, data_gpa, (MAX_BLK_CHAIN_BYTES as u32) + 4096, VRING_DESC_F_WRITE | VRING_DESC_F_NEXT, 2);
        put_desc(2, status_gpa, 1, VRING_DESC_F_WRITE, 0);
        mem.store_u16_le(avail_gpa + 4, 0, std::sync::atomic::Ordering::Release).unwrap();
        mem.store_u16_le(avail_gpa + 2, 1, std::sync::atomic::Ordering::Release).unwrap();
        let out = blk.process_queue(0, &mut q, &mem);
        assert!(!out.needs_reset);
        assert!(out.raise_irq);
        let mut st = [0u8; 1];
        mem.read_slice(status_gpa, &mut st).unwrap();
        assert_eq!(st[0], VIRTIO_BLK_S_IOERR);

        // 7. Stopping mid-kick at MAX_BLK_KICK_BYTES signals more_pending so PCI re-drains cleanly.
        let mut q_big = VirtQueue::new(64);
        q_big.set_size(64);
        q_big.set_desc_table(desc_gpa);
        q_big.set_avail_ring(avail_gpa);
        q_big.set_used_ring(used_gpa);
        mem.store_u16_le(used_gpa + 2, 0, std::sync::atomic::Ordering::Release).unwrap();
        assert!(q_big.enable(&mem));
        // Chain of 4 * 1 MiB = 4 MiB; queueing 18 references = 72 MiB (> 64 MiB slice cap).
        write_hdr(VIRTIO_BLK_T_IN, 0);
        put_desc(0, hdr_gpa, 16, VRING_DESC_F_NEXT, 1);
        for seg in 0..4u16 {
            put_desc(
                1 + seg,
                data_gpa + (seg as u64) * (DEFAULT_SIZE_MAX as u64),
                DEFAULT_SIZE_MAX,
                VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
                2 + seg,
            );
        }
        put_desc(5, status_gpa, 1, VRING_DESC_F_WRITE, 0);
        for slot in 0..18u16 {
            mem.store_u16_le(avail_gpa + 4 + (slot as u64) * 2, 0, std::sync::atomic::Ordering::Release)
                .unwrap();
        }
        mem.store_u16_le(avail_gpa + 2, 18, std::sync::atomic::Ordering::Release).unwrap();
        let slice1 = blk.process_queue(0, &mut q_big, &mem);
        assert!(!slice1.needs_reset && slice1.raise_irq && slice1.more_pending);
        let used1 = mem.load_u16_le(used_gpa + 2, std::sync::atomic::Ordering::Acquire).unwrap();
        assert!(used1 > 0 && used1 < 18, "expected partial slice drain, got {used1}");
        let slice2 = blk.process_queue(0, &mut q_big, &mem);
        assert!(!slice2.needs_reset && slice2.raise_irq && !slice2.more_pending);
        assert_eq!(mem.load_u16_le(used_gpa + 2, std::sync::atomic::Ordering::Acquire).unwrap(), 18);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn async_worker_pool_cow3_parallel_reads_write_flush_ordering_and_reset() {
        use crate::irq::{test_util::MockSpiBackend, SpiMux};
        use crate::pci::{
            VIRTIO_COMMON_OFF, VIRTIO_NOTIFY_OFF,
        };
        use crate::virtio::{
            VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK,
            VIRTIO_STATUS_FEATURES_OK,
        };

        let root = unique_tmp("async-cow3");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let base_path = root.join("base.img");
        let arena_dir = root.join("arena");

        // 256 KiB base image with deterministic block patterns (block b filled with (b ^ 0x5A)).
        let num_blocks = 64usize;
        let mut base_bytes = vec![0u8; num_blocks * 4096];
        for blk in 0..num_blocks {
            base_bytes[blk * 4096..(blk + 1) * 4096].fill(((blk as u8) ^ 0x5A).wrapping_add(1));
        }
        std::fs::write(&base_path, &base_bytes).unwrap();
        drop(Cow3Arena::create(&arena_dir, &base_path, Cow3Config::layout_4k(), None).unwrap());

        let blk = Arc::new(
            VirtioBlk::open_cow3_shared(
                &arena_dir,
                &base_path,
                0,
                None,
                false,
                false,
                DiskSyncMode::Full,
                true,
                IsolationProfile::Standard,
                None,
                root.clone(),
                None,
                0,
            )
            .unwrap(),
        );
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 2 * 1024 * 1024]));
        let irq_backend = MockSpiBackend::new();
        let spi_mux = SpiMux::new(irq_backend);
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioBlkAdapter(Arc::clone(&blk))),
            Arc::clone(&mem),
            spi_mux.line(33, 1),
        ));
        blk.start_workers(Arc::clone(&vpci), Arc::clone(&mem))
            .unwrap();

        // Standard VirtIO 1.1 device setup via BAR0.
        let desc_gpa = RAM_BASE + 0x1_0000;
        let avail_gpa = RAM_BASE + 0x2_0000;
        let used_gpa = RAM_BASE + 0x3_0000;
        let common = VIRTIO_COMMON_OFF as u64;
        vpci.bar_write(common + 0x14, &[VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER]);
        vpci.bar_write(common + 0x08, &0u32.to_le_bytes());
        vpci.bar_write(common + 0x0c, &((1u32 << 6) | (1u32 << 9)).to_le_bytes());
        vpci.bar_write(common + 0x08, &1u32.to_le_bytes());
        vpci.bar_write(common + 0x0c, &1u32.to_le_bytes());
        vpci.bar_write(
            common + 0x14,
            &[VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK],
        );
        vpci.bar_write(common + 0x16, &0u16.to_le_bytes());
        vpci.bar_write(common + 0x18, &256u16.to_le_bytes());
        vpci.bar_write(common + 0x20, &desc_gpa.to_le_bytes());
        vpci.bar_write(common + 0x28, &avail_gpa.to_le_bytes());
        vpci.bar_write(common + 0x30, &used_gpa.to_le_bytes());
        vpci.bar_write(common + 0x1c, &1u16.to_le_bytes());
        vpci.bar_write(
            common + 0x14,
            &[VIRTIO_STATUS_ACKNOWLEDGE
                | VIRTIO_STATUS_DRIVER
                | VIRTIO_STATUS_FEATURES_OK
                | VIRTIO_STATUS_DRIVER_OK],
        );

        let put_desc = |idx: u16, addr: u64, len: u32, flags: u16, next: u16| {
            let mut raw = [0u8; 16];
            raw[0..8].copy_from_slice(&addr.to_le_bytes());
            raw[8..12].copy_from_slice(&len.to_le_bytes());
            raw[12..14].copy_from_slice(&flags.to_le_bytes());
            raw[14..16].copy_from_slice(&next.to_le_bytes());
            mem.write_slice(desc_gpa + (idx as u64) * 16, &raw).unwrap();
        };

        // Submit 16 concurrent reads (blocks 0..16), then a WRITE to block 5, then a FLUSH,
        // then a READ of block 5 -- all in one single batch! Ordering MUST guarantee:
        // - The first read of block 5 sees the OLD base pattern.
        // - The write + flush persist the NEW pattern (0xEE).
        // - The final read of block 5 sees the NEW pattern (0xEE).
        let hdr_base = RAM_BASE + 0x4_0000;
        let status_base = RAM_BASE + 0x5_0000;
        let data_base = RAM_BASE + 0x6_0000;
        let write_src = RAM_BASE + 0x10_0000;
        mem.write_slice(write_src, &[0xEEu8; 4096]).unwrap();

        let mut next_desc = 0u16;
        let mut avail_idx = 0u16;
        let mut push_req = |req_type: u32, sector: u64, data_gpa: Option<(u64, u32, bool)>| -> u64 {
            let id = avail_idx as u64;
            let hdr_gpa = hdr_base + id * 16;
            let st_gpa = status_base + id * 4;
            let mut hdr = [0u8; 16];
            hdr[0..4].copy_from_slice(&req_type.to_le_bytes());
            hdr[8..16].copy_from_slice(&sector.to_le_bytes());
            mem.write_slice(hdr_gpa, &hdr).unwrap();
            mem.write_u8(st_gpa, 0xFF).unwrap();

            let head = next_desc;
            if let Some((dgpa, dlen, is_write)) = data_gpa {
                let dflags = if is_write {
                    VRING_DESC_F_WRITE | VRING_DESC_F_NEXT
                } else {
                    VRING_DESC_F_NEXT
                };
                put_desc(next_desc, hdr_gpa, 16, VRING_DESC_F_NEXT, next_desc + 1);
                put_desc(next_desc + 1, dgpa, dlen, dflags, next_desc + 2);
                put_desc(next_desc + 2, st_gpa, 1, VRING_DESC_F_WRITE, 0);
                next_desc += 3;
            } else {
                put_desc(next_desc, hdr_gpa, 16, VRING_DESC_F_NEXT, next_desc + 1);
                put_desc(next_desc + 1, st_gpa, 1, VRING_DESC_F_WRITE, 0);
                next_desc += 2;
            }
            mem.store_u16_le(avail_gpa + 4 + id * 2, head, Ordering::Release)
                .unwrap();
            avail_idx += 1;
            st_gpa
        };

        let mut status_gpas = Vec::new();
        for blk_i in 0..16u64 {
            status_gpas.push(push_req(
                VIRTIO_BLK_T_IN,
                blk_i * 8,
                Some((data_base + blk_i * 4096, 4096, true)),
            ));
        }
        status_gpas.push(push_req(VIRTIO_BLK_T_OUT, 5 * 8, Some((write_src, 4096, false))));
        status_gpas.push(push_req(VIRTIO_BLK_T_FLUSH, 0, None));
        let post_read_gpa = data_base + 16 * 4096;
        status_gpas.push(push_req(
            VIRTIO_BLK_T_IN,
            5 * 8,
            Some((post_read_gpa, 4096, true)),
        ));
        mem.store_u16_le(avail_gpa + 2, avail_idx, Ordering::Release)
            .unwrap();

        // Kick notify and wait for all 19 requests to drain cleanly.
        vpci.bar_write(VIRTIO_NOTIFY_OFF as u64, &0u16.to_le_bytes());
        blk.drain_inflight();

        assert_eq!(
            mem.load_u16_le(used_gpa + 2, Ordering::Acquire).unwrap(),
            avail_idx
        );
        for st_gpa in status_gpas {
            assert_eq!(mem.read_u8(st_gpa).unwrap(), VIRTIO_BLK_S_OK);
        }
        for blk_i in 0..16usize {
            let mut got = [0u8; 4096];
            mem.read_slice(data_base + (blk_i as u64) * 4096, &mut got)
                .unwrap();
            let expected = ((blk_i as u8) ^ 0x5A).wrapping_add(1);
            assert!(
                got.iter().all(|&b| b == expected),
                "pre-write read of block {blk_i} mismatch"
            );
        }
        let mut post_got = [0u8; 4096];
        mem.read_slice(post_read_gpa, &mut post_got).unwrap();
        assert!(
            post_got.iter().all(|&b| b == 0xEE),
            "post-write read of block 5 must observe 0xEE"
        );

        // Snapshot + device reset must drain cleanly with zero deadlock.
        let _snap = vpci.snapshot().unwrap();
        vpci.bar_write(common + 0x14, &[0]);

        blk.shutdown();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn captured_header_prevents_post_enqueue_req_type_mutation() {
        use crate::virtio::queue::{Descriptor, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};

        let path = std::env::temp_dir().join(format!(
            "kido-vmm-blk-hdr-snapshot-{}.raw",
            std::process::id()
        ));
        let initial = vec![0xA5u8; 4096];
        std::fs::write(&path, &initial).unwrap();
        let blk = VirtioBlk::open(&path, false, DiskSyncMode::None, 0).unwrap();

        let mem = GuestMemory::from_vec(0x4000_0000, vec![0u8; 64 * 1024]);
        let hdr_gpa = 0x4000_1000u64;
        let data_gpa = 0x4000_2000u64;
        let status_gpa = 0x4000_3000u64;

        let mut hdr = [0u8; 16];
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_IN.to_le_bytes());
        hdr[8..16].copy_from_slice(&0u64.to_le_bytes());
        mem.write_slice(hdr_gpa, &hdr).unwrap();
        mem.write_slice(data_gpa, &[0x11u8; 512]).unwrap();

        let chain = DescriptorChain {
            head_index: 0,
            descriptors: vec![
                Descriptor {
                    addr: hdr_gpa,
                    len: 16,
                    flags: VRING_DESC_F_NEXT,
                    next: 1,
                },
                Descriptor {
                    addr: data_gpa,
                    len: 512,
                    flags: VRING_DESC_F_WRITE | VRING_DESC_F_NEXT,
                    next: 2,
                },
                Descriptor {
                    addr: status_gpa,
                    len: 1,
                    flags: VRING_DESC_F_WRITE,
                    next: 0,
                },
            ]
            .into(),
        };

        let captured = VirtioBlk::parse_chain_header(&chain, &mem);
        assert!(!VirtioBlk::header_is_exclusive(captured));

        // Mutate the guest request header in place to WRITE after enqueue classification.
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_OUT.to_le_bytes());
        mem.write_slice(hdr_gpa, &hdr).unwrap();

        let (got_st_gpa, status, used_len) =
            blk.execute_chain_deferred_status(&chain, captured, &mem);
        assert_eq!(got_st_gpa, Some(status_gpa));
        assert_eq!(status, VIRTIO_BLK_S_OK);
        assert_eq!(used_len, 513);

        // Must have executed as READ (filled guest buffer with 0xA5, left disk intact).
        let mut got = [0u8; 512];
        mem.read_slice(data_gpa, &mut got).unwrap();
        assert!(got.iter().all(|&b| b == 0xA5));
        let on_disk = std::fs::read(&path).unwrap();
        assert!(on_disk.iter().all(|&b| b == 0xA5));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn virtio_blk_scatter_gather_raw_cow_and_cow3_roundtrip() {
        use crate::virtio::queue::Descriptor;

        let dir = std::env::temp_dir().join(format!(
            "kido-vmm-blk-sg-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let disk_bytes = 256 * 1024usize;
        let base_path = dir.join("base.raw");
        let mut base_data = vec![0u8; disk_bytes];
        for (idx, chunk) in base_data.chunks_exact_mut(4096).enumerate() {
            chunk.fill(((idx as u8).wrapping_mul(7)) ^ 0x3C);
        }
        std::fs::write(&base_path, &base_data).unwrap();

        let raw_path = dir.join("raw.img");
        std::fs::write(&raw_path, &base_data).unwrap();
        let cow_path = dir.join("overlay.cow");
        create_test_cow(&cow_path, disk_bytes as u64);
        let arena_dir = dir.join("arena");
        let cfg = Cow3Config::for_profile(Cow3Profile::Balanced);
        let arena = Cow3Arena::create_with_key(&arena_dir, &base_path, cfg, None).unwrap();
        drop(arena);

        let raw_blk = VirtioBlk::open(&raw_path, false, DiskSyncMode::None, 0).unwrap();
        let cow_blk = VirtioBlk::open_cow(&base_path, &cow_path, false, DiskSyncMode::None, 1).unwrap();
        let cow3_blk = VirtioBlk::open_cow3_shared(
            &arena_dir,
            &base_path,
            0,
            None,
            false,
            true,
            DiskSyncMode::None,
            true,
            IsolationProfile::Standard,
            None,
            dir.join("spill"),
            None,
            2,
        )
        .unwrap();

        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 512 * 1024]);
        let hdr_gpa = RAM_BASE + 0x1000;
        let status_gpa = RAM_BASE + 0x1100;

        let build_sg = |req_type: u32, sector: u64, segs: &[(u64, u32)], write_to_guest: bool| {
            let mut hdr = [0u8; 16];
            hdr[0..4].copy_from_slice(&req_type.to_le_bytes());
            hdr[8..16].copy_from_slice(&sector.to_le_bytes());
            mem.write_slice(hdr_gpa, &hdr).unwrap();
            mem.write_u8(status_gpa, 0xff).unwrap();
            let mut descs = Vec::with_capacity(segs.len() + 2);
            descs.push(Descriptor {
                addr: hdr_gpa,
                len: 16,
                flags: VRING_DESC_F_NEXT,
                next: 1,
            });
            let data_flags = if write_to_guest {
                VRING_DESC_F_WRITE | VRING_DESC_F_NEXT
            } else {
                VRING_DESC_F_NEXT
            };
            for (i, &(addr, len)) in segs.iter().enumerate() {
                descs.push(Descriptor {
                    addr,
                    len,
                    flags: data_flags,
                    next: (i + 2) as u16,
                });
            }
            descs.push(Descriptor {
                addr: status_gpa,
                len: 1,
                flags: VRING_DESC_F_WRITE,
                next: 0,
            });
            DescriptorChain {
                head_index: 0,
                descriptors: descs.into(),
            }
        };

        // 5 scatter-gather segments (16 KiB total: 4K + 4K contiguous + 2K + 2K + 4K disjoint).
        let wr_segs = [
            (RAM_BASE + 0x10000, 4096),
            (RAM_BASE + 0x11000, 4096),
            (RAM_BASE + 0x15000, 2048),
            (RAM_BASE + 0x19000, 2048),
            (RAM_BASE + 0x1d000, 4096),
        ];
        let rd_segs = [
            (RAM_BASE + 0x30000, 2048),
            (RAM_BASE + 0x34000, 6144),
            (RAM_BASE + 0x38000, 4096),
            (RAM_BASE + 0x3c000, 4096),
        ];
        let mut expected = Vec::with_capacity(16384);
        for (idx, &(gpa, len)) in wr_segs.iter().enumerate() {
            let pattern: Vec<u8> = (0..len as usize)
                .map(|j| ((idx as u8).wrapping_mul(31)).wrapping_add((j & 0xff) as u8))
                .collect();
            mem.write_slice(gpa, &pattern).unwrap();
            expected.extend_from_slice(&pattern);
        }

        for (label, blk) in [("raw", &raw_blk), ("cow", &cow_blk), ("cow3", &cow3_blk)] {
            // 1. Clean scatter-gather read from base (exercises Cow3 direct-read preadv path).
            let clean_rd = build_sg(VIRTIO_BLK_T_IN, 16, &rd_segs, true);
            let (st, used) = blk.execute_chain(&clean_rd, &mem);
            assert_eq!(st, VIRTIO_BLK_S_OK, "{label} clean sg read failed");
            assert_eq!(used, 16385);
            let mut got_clean = Vec::with_capacity(16384);
            for &(gpa, len) in &rd_segs {
                let mut tmp = vec![0u8; len as usize];
                mem.read_slice(gpa, &mut tmp).unwrap();
                got_clean.extend_from_slice(&tmp);
            }
            assert_eq!(
                got_clean,
                base_data[8192..8192 + 16384],
                "{label} clean sg read mismatch"
            );

            // 2. Scatter-gather write spanning 4 blocks starting at sector 24 (12 KiB).
            let sg_wr = build_sg(VIRTIO_BLK_T_OUT, 24, &wr_segs, false);
            let (st, used) = blk.execute_chain(&sg_wr, &mem);
            assert_eq!(st, VIRTIO_BLK_S_OK, "{label} sg write failed");
            assert_eq!(used, 1);

            // 3. Mixed dirty + clean scatter-gather read across sector 16..48 (starts in clean
            //    block 2, crosses dirty blocks 3..6) to exercise locked sink and CoW run splitting.
            let mixed_segs = [
                (RAM_BASE + 0x40000, 4096),
                (RAM_BASE + 0x44000, 8192),
                (RAM_BASE + 0x48000, 8192),
            ];
            let sg_rd = build_sg(VIRTIO_BLK_T_IN, 16, &mixed_segs, true);
            let (st, used) = blk.execute_chain(&sg_rd, &mem);
            assert_eq!(st, VIRTIO_BLK_S_OK, "{label} mixed sg read failed");
            assert_eq!(used, 20481);

            let mut got_mixed = Vec::with_capacity(20480);
            for &(gpa, len) in &mixed_segs {
                let mut tmp = vec![0u8; len as usize];
                mem.read_slice(gpa, &mut tmp).unwrap();
                got_mixed.extend_from_slice(&tmp);
            }
            assert_eq!(
                &got_mixed[..4096],
                &base_data[8192..12288],
                "{label} leading clean block mismatch"
            );
            assert_eq!(
                &got_mixed[4096..],
                &expected[..],
                "{label} written scatter-gather payload mismatch"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn virtio_blk_offers_indirect_desc_and_event_idx_and_executes_indirect_chain() {
        use crate::irq::test_util::MockSpiBackend;
        use crate::irq::SpiMux;
        use crate::pci::{VIRTIO_COMMON_OFF, VIRTIO_NOTIFY_OFF};
        use crate::virtio::queue::VRING_DESC_F_INDIRECT;
        use crate::virtio::{
            VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK,
            VIRTIO_STATUS_FEATURES_OK,
        };

        let path = unique_tmp("blk-indirect-event-idx");
        std::fs::write(&path, vec![0x5Au8; 64 * 1024]).unwrap();
        let blk = Arc::new(VirtioBlk::open(&path, false, DiskSyncMode::None, 0).unwrap());

        let feats = blk.features();
        assert_ne!(feats & VIRTIO_RING_F_INDIRECT_DESC, 0);
        assert_ne!(feats & VIRTIO_RING_F_EVENT_IDX, 0);

        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 256 * 1024]));
        let spi_mux = SpiMux::new(MockSpiBackend::new());
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioBlkAdapter(Arc::clone(&blk))),
            Arc::clone(&mem),
            spi_mux.line(33, 1),
        ));
        blk.start_workers_with_config(
            Arc::clone(&vpci),
            Arc::clone(&mem),
            BlkWorkerConfig::fixed(2),
        )
        .unwrap();

        let common = VIRTIO_COMMON_OFF as u64;
        vpci.bar_write(common + 0x14, &[VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER]);
        let negotiated = VIRTIO_F_VERSION_1 | VIRTIO_RING_F_INDIRECT_DESC | VIRTIO_RING_F_EVENT_IDX;
        vpci.bar_write(common + 0x08, &0u32.to_le_bytes());
        vpci.bar_write(common + 0x0c, &(negotiated as u32).to_le_bytes());
        vpci.bar_write(common + 0x08, &1u32.to_le_bytes());
        vpci.bar_write(common + 0x0c, &((negotiated >> 32) as u32).to_le_bytes());
        vpci.bar_write(
            common + 0x14,
            &[VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK],
        );

        let desc_gpa = RAM_BASE + 0x2000;
        let avail_gpa = RAM_BASE + 0x4000;
        let used_gpa = RAM_BASE + 0x6000;
        let qsize: u16 = 16;
        vpci.bar_write(common + 0x16, &0u16.to_le_bytes());
        vpci.bar_write(common + 0x18, &qsize.to_le_bytes());
        vpci.bar_write(common + 0x20, &desc_gpa.to_le_bytes());
        vpci.bar_write(common + 0x28, &avail_gpa.to_le_bytes());
        vpci.bar_write(common + 0x30, &used_gpa.to_le_bytes());
        vpci.bar_write(common + 0x1c, &1u16.to_le_bytes());
        vpci.bar_write(
            common + 0x14,
            &[VIRTIO_STATUS_ACKNOWLEDGE
                | VIRTIO_STATUS_DRIVER
                | VIRTIO_STATUS_FEATURES_OK
                | VIRTIO_STATUS_DRIVER_OK],
        );

        // Build an indirect 4-descriptor write chain (header + 2 data segs + status).
        let ind_table = RAM_BASE + 0x10000;
        let hdr_gpa = RAM_BASE + 0x12000;
        let seg0_gpa = RAM_BASE + 0x14000;
        let seg1_gpa = RAM_BASE + 0x16000;
        let st_gpa = RAM_BASE + 0x18000;
        let mut hdr = [0u8; 16];
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_OUT.to_le_bytes());
        hdr[8..16].copy_from_slice(&8u64.to_le_bytes());
        mem.write_slice(hdr_gpa, &hdr).unwrap();
        mem.write_slice(seg0_gpa, &[0xC1u8; 2048]).unwrap();
        mem.write_slice(seg1_gpa, &[0xD2u8; 2048]).unwrap();
        mem.write_u8(st_gpa, 0xff).unwrap();

        write_desc(&mem, ind_table, 0, hdr_gpa, 16, VRING_DESC_F_NEXT, 1);
        write_desc(&mem, ind_table, 1, seg0_gpa, 2048, VRING_DESC_F_NEXT, 2);
        write_desc(&mem, ind_table, 2, seg1_gpa, 2048, VRING_DESC_F_NEXT, 3);
        write_desc(&mem, ind_table, 3, st_gpa, 1, VRING_DESC_F_WRITE, 0);
        // Single main-ring entry pointing to the indirect table.
        write_desc(&mem, desc_gpa, 0, ind_table, 4 * 16, VRING_DESC_F_INDIRECT, 0);
        mem.store_u16_le(avail_gpa + 4, 0, Ordering::Release).unwrap();
        mem.store_u16_le(avail_gpa + 2, 1, Ordering::Release).unwrap();

        vpci.bar_write(VIRTIO_NOTIFY_OFF as u64, &0u16.to_le_bytes());
        blk.drain_inflight();

        assert_eq!(mem.load_u16_le(used_gpa + 2, Ordering::Acquire).unwrap(), 1);
        assert_eq!(mem.read_u8(st_gpa).unwrap(), VIRTIO_BLK_S_OK);
        // EVENT_IDX avail_event at used_gpa + 4 + qsize * 8 must advance to 1.
        let avail_event_gpa = used_gpa + 4 + (qsize as u64) * 8;
        assert_eq!(
            mem.load_u16_le(avail_event_gpa, Ordering::Acquire).unwrap(),
            1
        );

        let disk = std::fs::read(&path).unwrap();
        assert!(disk[4096..6144].iter().all(|&b| b == 0xC1));
        assert!(disk[6144..8192].iter().all(|&b| b == 0xD2));

        blk.shutdown();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn virtio_blk_coalesces_redundant_flushes_until_next_mutation() {
        let path = unique_tmp("blk-flush-coalesce");
        std::fs::write(&path, vec![0u8; 32 * 1024]).unwrap();
        let blk = VirtioBlk::open(&path, false, DiskSyncMode::Full, 0).unwrap();
        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]);
        let data_gpa = RAM_BASE + 0x4000;
        let status_gpa = RAM_BASE + 0x8000;

        let flush_chain = |mem: &GuestMemory| {
            let hdr_gpa = RAM_BASE + 0x1000;
            let mut hdr = [0u8; 16];
            hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_FLUSH.to_le_bytes());
            mem.write_slice(hdr_gpa, &hdr).unwrap();
            mem.write_u8(status_gpa, 0xff).unwrap();
            DescriptorChain {
                head_index: 0,
                descriptors: vec![
                    crate::virtio::queue::Descriptor {
                        addr: hdr_gpa,
                        len: 16,
                        flags: VRING_DESC_F_NEXT,
                        next: 1,
                    },
                    crate::virtio::queue::Descriptor {
                        addr: status_gpa,
                        len: 1,
                        flags: VRING_DESC_F_WRITE,
                        next: 0,
                    },
                ]
                .into(),
            }
        };

        // 1. Clean disk flush coalesces with zero fdatasync syscalls.
        assert_eq!(blk.execute_chain(&flush_chain(&mem), &mem).0, VIRTIO_BLK_S_OK);
        assert_eq!(blk.flush_counts(), (0, 1));

        // 2. Write marks disk dirty -> next flush executes, following flush coalesces.
        mem.write_slice(data_gpa, &[0xABu8; 4096]).unwrap();
        let wr = make_chain(&mem, VIRTIO_BLK_T_OUT, 0, data_gpa, 4096, false, status_gpa);
        assert_eq!(blk.execute_chain(&wr, &mem).0, VIRTIO_BLK_S_OK);
        assert_eq!(blk.execute_chain(&flush_chain(&mem), &mem).0, VIRTIO_BLK_S_OK);
        assert_eq!(blk.flush_counts(), (1, 1));
        assert_eq!(blk.execute_chain(&flush_chain(&mem), &mem).0, VIRTIO_BLK_S_OK);
        assert_eq!(blk.flush_counts(), (1, 2));

        // 3. Discard also marks disk dirty -> subsequent flush executes again.
        let mut disc = [0u8; 16];
        disc[0..8].copy_from_slice(&0u64.to_le_bytes());
        disc[8..12].copy_from_slice(&8u32.to_le_bytes());
        mem.write_slice(data_gpa, &disc).unwrap();
        let dc = make_chain(&mem, VIRTIO_BLK_T_DISCARD, 0, data_gpa, 16, false, status_gpa);
        let disc_st = blk.execute_chain(&dc, &mem).0;
        assert!(disc_st == VIRTIO_BLK_S_OK || disc_st == VIRTIO_BLK_S_UNSUPP);
        assert_eq!(blk.execute_chain(&flush_chain(&mem), &mem).0, VIRTIO_BLK_S_OK);
        assert_eq!(blk.flush_counts(), (2, 2));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn blk_worker_config_parsing_and_sync_zero_mode() {
        assert_eq!(BlkWorkerConfig::parse("auto").unwrap(), BlkWorkerConfig::AUTO);
        assert_eq!(BlkWorkerConfig::parse(" AUTO ").unwrap(), BlkWorkerConfig::AUTO);
        assert_eq!(BlkWorkerConfig::parse("0").unwrap(), BlkWorkerConfig::fixed(0));
        assert_eq!(BlkWorkerConfig::parse("4").unwrap(), BlkWorkerConfig::fixed(4));
        assert_eq!(
            BlkWorkerConfig::parse("16").unwrap(),
            BlkWorkerConfig::fixed(16)
        );
        assert!(BlkWorkerConfig::parse("17").is_err());
        assert!(BlkWorkerConfig::parse("-1").is_err());
        assert!(BlkWorkerConfig::parse("fast").is_err());
        assert_eq!(BlkWorkerConfig::fixed(0).effective_count(), 0);
        assert_eq!(BlkWorkerConfig::fixed(8).effective_count(), 8);
        assert!((1..=DEFAULT_BLK_WORKERS).contains(&BlkWorkerConfig::AUTO.effective_count()));
        assert_eq!(BlkWorkerConfig::AUTO.effective_idle_spin_iters(false), 0);
        assert_eq!(
            BlkWorkerConfig::AUTO.effective_idle_spin_iters(true),
            BLK_IDLE_SPIN_ITERS
        );
        assert_eq!(
            BlkWorkerConfig::AUTO
                .with_idle_spin_iters(0)
                .effective_idle_spin_iters(true),
            0
        );

        let path = unique_tmp("blk-sync-zero-workers");
        std::fs::write(&path, vec![0x33u8; 16 * 1024]).unwrap();
        let blk = Arc::new(VirtioBlk::open(&path, false, DiskSyncMode::None, 0).unwrap());
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]));
        let spi_mux = crate::irq::SpiMux::new(crate::irq::test_util::MockSpiBackend::new());
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioBlkAdapter(Arc::clone(&blk))),
            Arc::clone(&mem),
            spi_mux.line(33, 1),
        ));
        blk.start_workers_with_config(
            Arc::clone(&vpci),
            Arc::clone(&mem),
            BlkWorkerConfig::fixed(0),
        )
        .unwrap();
        assert!(!blk.workers_started.load(Ordering::Acquire));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn blk_job_queue_drain_waits_for_active_kick_consumers_before_returning() {
        use std::sync::mpsc;
        use std::time::Duration;

        let queue = Arc::new(BlkJobQueue::new());
        {
            let mut st = queue.mu.lock().unwrap();
            st.kick_consumers = 1;
        }
        let guard = KickConsumerGuard(&queue);

        let (done_tx, done_rx) = mpsc::channel();
        let q_bg = Arc::clone(&queue);
        let handle = thread::spawn(move || {
            q_bg.drain();
            let _ = done_tx.send(());
        });

        // While kick_consumers > 0 (even with empty queue and zero inflight_total),
        // drain() must NOT return prematurely.
        assert!(
            done_rx.recv_timeout(Duration::from_millis(40)).is_err(),
            "drain() returned while a kick consumer was still active"
        );

        drop(guard);
        done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("drain() must unblock immediately once kick_consumers drops to 0");
        handle.join().unwrap();
    }

    #[test]
    fn blk_drain_inflight_single_lock_waits_for_worker_kick_handoff() {
        use std::sync::mpsc;
        use std::time::Duration;

        let path = unique_tmp("blk-drain-single-lock-handoff");
        std::fs::write(&path, vec![0x55u8; 32 * 1024]).unwrap();
        let blk = Arc::new(VirtioBlk::open(&path, false, DiskSyncMode::None, 0).unwrap());
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]));
        let spi_mux = crate::irq::SpiMux::new(crate::irq::test_util::MockSpiBackend::new());
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioBlkAdapter(Arc::clone(&blk))),
            Arc::clone(&mem),
            spi_mux.line(33, 1),
        ));
        #[cfg(target_os = "linux")]
        let efd = blk.prepare_ioevent().expect("prepare_ioevent");
        blk.start_workers_with_config(
            Arc::clone(&vpci),
            Arc::clone(&mem),
            BlkWorkerConfig::fixed(1).with_idle_spin_iters(0),
        )
        .unwrap();

        // Simulate a worker that has already popped ioeventfd under `mu` and holds
        // `kick_consumers == 1` while decoding descriptors (ioeventfd itself is empty).
        // `drain_inflight()` MUST NOT return until that consumer drops its guard.
        {
            let mut st = blk.jobs.mu.lock().unwrap();
            #[cfg(target_os = "linux")]
            let _ = drain_eventfd(efd.as_raw_fd());
            st.kick_consumers += 1;
        }
        let guard = KickConsumerGuard(&blk.jobs);

        let (done_tx, done_rx) = mpsc::channel();
        let blk_bg = Arc::clone(&blk);
        let handle = thread::spawn(move || {
            blk_bg.drain_inflight();
            let _ = done_tx.send(());
        });

        assert!(
            done_rx.recv_timeout(Duration::from_millis(50)).is_err(),
            "drain_inflight() returned prematurely during active kick_consumers handoff"
        );

        // On Linux, also verify that a kick arriving before the consumer drops is drained
        // cleanly under the same single-lock quiescence pass.
        #[cfg(target_os = "linux")]
        signal_eventfd(efd.as_raw_fd());
        drop(guard);

        done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("drain_inflight() must complete promptly once kick consumer finishes");
        handle.join().unwrap();
        blk.shutdown();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn blk_reset_terminates_promptly_under_concurrent_bar0_kick_storm() {
        use std::sync::mpsc;
        use std::time::Duration;

        let path = unique_tmp("blk-reset-kick-storm");
        std::fs::write(&path, vec![0x66u8; 32 * 1024]).unwrap();
        let blk = Arc::new(VirtioBlk::open(&path, false, DiskSyncMode::None, 0).unwrap());
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]));
        let spi_mux = crate::irq::SpiMux::new(crate::irq::test_util::MockSpiBackend::new());
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioBlkAdapter(Arc::clone(&blk))),
            Arc::clone(&mem),
            spi_mux.line(33, 1),
        ));
        #[cfg(target_os = "linux")]
        let efd = blk.prepare_ioevent().expect("prepare_ioevent");
        blk.start_workers_with_config(
            Arc::clone(&vpci),
            Arc::clone(&mem),
            BlkWorkerConfig::fixed(2).with_idle_spin_iters(0),
        )
        .unwrap();

        // Spawn an adversarial vCPU thread continuously hammering BAR0 kicks while another
        // vCPU writes device_status = 0 (VirtioPciDevice -> VirtioBlk::reset()).
        let stop_storm = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop_storm);
        let vpci_storm = Arc::clone(&vpci);
        #[cfg(target_os = "linux")]
        let efd_storm = Arc::clone(&efd);
        let storm = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                #[cfg(target_os = "linux")]
                signal_eventfd(efd_storm.as_raw_fd());
                vpci_storm.inject_queue(0);
                std::hint::spin_loop();
            }
        });

        let (done_tx, done_rx) = mpsc::channel();
        let vpci_reset = Arc::clone(&vpci);
        let reset_thr = thread::spawn(move || {
            // Write COMMON_DEVICE_STATUS = 0 to trigger full VirtioPciDevice::reset() ->
            // VirtioBlk::reset() while the kick storm runs concurrently.
            let common = crate::pci::VIRTIO_COMMON_OFF as u64;
            vpci_reset.bar_write(common + 0x14, &[0u8]);
            let _ = done_tx.send(());
        });

        let res = done_rx.recv_timeout(Duration::from_secs(2));
        stop_storm.store(true, Ordering::Release);
        storm.join().unwrap();
        res.expect("VirtioBlk::reset() livelocked under concurrent BAR0 kick storm");
        reset_thr.join().unwrap();
        blk.shutdown();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn blk_commit_cow3_snapshot_to_file_preserves_snapshot_on_post_rename_sync_error() {
        let dir = unique_tmp("blk-commit-cow3-tip-err");
        std::fs::create_dir_all(&dir).unwrap();
        let base_path = dir.join("base.img");
        let arena_dir = dir.join("arena");
        std::fs::write(&base_path, vec![0x10u8; 256 * 1024]).unwrap();

        let mut cfg = crate::virtio::cow3::Cow3Config::layout_4k();
        cfg.sync_on_commit = true;
        drop(
            crate::virtio::cow3::Cow3Arena::create(&arena_dir, &base_path, cfg, None)
                .unwrap(),
        );
        let blk = VirtioBlk::open_cow3_shared(
            &arena_dir,
            &base_path,
            0,
            None,
            false,
            true,
            DiskSyncMode::Full,
            true,
            IsolationProfile::Standard,
            None,
            dir.join("spill"),
            None,
            0,
        )
        .unwrap();

        // 1. Pre-rename error (non-existent parent directory) MUST delete the uncommitted snapshot.
        let before_snaps =
            crate::virtio::cow3::Cow3Arena::open(&arena_dir, &base_path, None, true, None)
                .unwrap()
                .snapshot_count();
        let bad_dst = dir.join("no-such-dir").join("snap.tip");
        assert!(blk.commit_cow3_snapshot_to_file(&bad_dst).is_err());
        let after_pre_err =
            crate::virtio::cow3::Cow3Arena::open(&arena_dir, &base_path, None, true, None)
                .unwrap()
                .snapshot_count();
        assert_eq!(
            after_pre_err, before_snaps,
            "pre-rename tip write error must roll back the newly committed snapshot"
        );

        // 2. Post-rename dir sync error MUST preserve the published snapshot in the arena
        //    so `dst_path` never points to a deleted snapshot ID.
        let good_dst = dir.join("promoted.tip");
        assert!(blk
            .commit_cow3_snapshot_to_file_with(&good_dst, |path, id| {
                crate::virtio::cow3::write_tip_file_atomic_typed(path, id)?;
                Err(crate::virtio::cow3::TipWriteError::PostRenameSync(
                    "injected post-rename dir sync error".to_string(),
                ))
            })
            .is_err());
        let published_id = std::fs::read_to_string(&good_dst)
            .expect("renameat already published promoted.tip")
            .trim()
            .parse::<u64>()
            .unwrap();
        let verify =
            crate::virtio::cow3::Cow3Arena::open(&arena_dir, &base_path, None, true, None)
                .unwrap();
        assert!(
            verify.snapshot_record(published_id).is_some(),
            "post-rename dir sync error must NOT delete published snapshot {published_id}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn blk_is_encrypted_detects_encrypted_cow3_and_respects_explicit_zero_spin() {
        let dir = unique_tmp("blk-enc-spin");
        std::fs::create_dir_all(&dir).unwrap();
        let base_path = dir.join("base.img");
        let std_arena = dir.join("arena-std");
        let enc_arena = dir.join("arena-tenant");
        std::fs::write(&base_path, vec![0x20u8; 256 * 1024]).unwrap();

        let std_cfg = crate::virtio::cow3::Cow3Config::layout_4k();
        drop(
            crate::virtio::cow3::Cow3Arena::create(&std_arena, &base_path, std_cfg, None).unwrap(),
        );
        let std_blk = VirtioBlk::open_cow3_shared(
            &std_arena,
            &base_path,
            0,
            None,
            false,
            true,
            DiskSyncMode::None,
            false,
            IsolationProfile::Standard,
            None,
            dir.join("spill-std"),
            None,
            0,
        )
        .unwrap();
        assert!(!std_blk.is_encrypted());

        let mut enc_cfg = crate::virtio::cow3::Cow3Config::layout_4k();
        enc_cfg.isolation = IsolationProfile::Tenant;
        let key = [0xA5u8; 32];
        drop(
            crate::virtio::cow3::Cow3Arena::create(&enc_arena, &base_path, enc_cfg, Some(key))
                .unwrap(),
        );
        // Even with `--isolation=standard` opening an existing Tenant arena with its master
        // key, `is_encrypted()` must return true so multi-core I/O pinning is preserved.
        let enc_blk = VirtioBlk::open_cow3_shared(
            &enc_arena,
            &base_path,
            0,
            None,
            false,
            true,
            DiskSyncMode::None,
            false,
            IsolationProfile::Standard,
            Some(crate::virtio::cow3::ZeroizingKey(key)),
            dir.join("spill-enc"),
            None,
            0,
        )
        .unwrap();
        assert!(enc_blk.is_encrypted());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn blk_ioevent_prepare_rejects_duplicate_attach_and_propagates_startup_error() {
        let path = unique_tmp("blk-ioevent-prepare");
        std::fs::write(&path, vec![0x44u8; 16 * 1024]).unwrap();
        let blk = Arc::new(VirtioBlk::open(&path, false, DiskSyncMode::None, 0).unwrap());

        // Non-ioevent workers default to zero post-I/O adaptive spinning.
        assert_eq!(blk.jobs.idle_spin_iters.load(Ordering::Acquire), 0);
        blk.set_idle_spin_iters(32);
        assert_eq!(blk.jobs.idle_spin_iters.load(Ordering::Acquire), 32);

        #[cfg(target_os = "linux")]
        {
            blk.set_idle_spin_iters(0);
            let efd = blk.prepare_ioevent().expect("first prepare_ioevent must succeed");
            // attach_ioevent must NOT overwrite an explicit 0 spin setting.
            assert_eq!(blk.jobs.idle_spin_iters.load(Ordering::Acquire), 0);
            // Duplicate attach must fail closed rather than silently falling back to condvar.
            assert!(blk.prepare_ioevent().is_err());

            let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]));
            let spi_mux = crate::irq::SpiMux::new(crate::irq::test_util::MockSpiBackend::new());
            let vpci = Arc::new(VirtioPciDevice::new(
                Box::new(VirtioBlkAdapter(Arc::clone(&blk))),
                Arc::clone(&mem),
                spi_mux.line(33, 1),
            ));
            let err = blk
                .start_workers_with_config_and_ioevent(
                    Arc::clone(&vpci),
                    Arc::clone(&mem),
                    BlkWorkerConfig::fixed(1).with_idle_spin_iters(0),
                    Some(efd),
                )
                .unwrap_err();
            assert!(err.contains("already attached"));
            assert!(!blk.workers_started.load(Ordering::Acquire));

            // Starting with explicit `Some(0)` spin budget keeps idle_spin_iters == 0.
            blk.start_workers_with_config(
                Arc::clone(&vpci),
                Arc::clone(&mem),
                BlkWorkerConfig::fixed(1).with_idle_spin_iters(0),
            )
            .unwrap();
            assert_eq!(blk.jobs.idle_spin_iters.load(Ordering::Acquire), 0);
            blk.shutdown();
        }

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn blk_job_queue_allows_reads_concurrent_with_flush_and_serializes_writes() {
        use std::time::Duration;
        let queue = Arc::new(BlkJobQueue::new());
        let dummy_vpci = Weak::<VirtioPciDevice>::new();
        let make_job = |head: u16, kind: BlkJobKind| BlkJob {
            queue_index: 0,
            head_index: head,
            expected_gen: 0,
            kind,
            oversized: false,
            header: None,
            chain: DescriptorChain {
                head_index: head,
                descriptors: crate::virtio::queue::DescriptorList::Heap(Vec::new()),
            },
        };

        // Enqueue Flush -> Read -> Write.
        let mut inline = [
            Some(make_job(1, BlkJobKind::Flush)),
            Some(make_job(2, BlkJobKind::Read)),
            Some(make_job(3, BlkJobKind::Write)),
        ];
        let mut overflow = Vec::new();
        queue.push_batch_inline(&mut inline, &mut overflow);

        // Worker 1 pops Flush.
        let j1 = queue.finish_and_pop_next(None, &dummy_vpci).unwrap();
        assert_eq!(j1.head_index, 1);
        assert!(j1.kind == BlkJobKind::Flush);

        // Worker 2 pops Read immediately while Flush is still active.
        let j2 = queue.finish_and_pop_next(None, &dummy_vpci).unwrap();
        assert_eq!(j2.head_index, 2);
        assert!(j2.kind == BlkJobKind::Read);

        // Worker 3 must block on Write until both Flush and Read complete.
        let q_w3 = Arc::clone(&queue);
        let w3_started = Arc::new(AtomicBool::new(false));
        let w3_flag = Arc::clone(&w3_started);
        let w3 = thread::spawn(move || {
            let vpci = Weak::<VirtioPciDevice>::new();
            let job = q_w3.finish_and_pop_next(None, &vpci).unwrap();
            w3_flag.store(true, Ordering::Release);
            assert_eq!(job.head_index, 3);
            assert!(job.kind == BlkJobKind::Write);
            // Finish Write and observe close.
            assert!(q_w3.finish_and_pop_next(Some(job.kind), &vpci).is_none());
        });

        thread::sleep(Duration::from_millis(10));
        assert!(
            !w3_started.load(Ordering::Acquire),
            "Write must wait while Flush and Read are active"
        );

        // Finishing Flush alone still keeps Write blocked while Read is active.
        {
            let mut st = queue.mu.lock().unwrap();
            st.active_flush = false;
            st.inflight_total -= 1;
        }
        queue.work_cv.notify_all();
        thread::sleep(Duration::from_millis(10));
        assert!(
            !w3_started.load(Ordering::Acquire),
            "Write must wait while Read is still active"
        );

        // Finishing Read unblocks Write.
        {
            let mut st = queue.mu.lock().unwrap();
            st.active_reads -= 1;
            st.inflight_total -= 1;
        }
        queue.work_cv.notify_all();
        queue.close();
        w3.join().unwrap();
        assert!(w3_started.load(Ordering::Acquire));

        // Verify Read -> Flush starts Flush immediately without waiting for Read.
        let q2 = Arc::new(BlkJobQueue::new());
        let mut inline2 = [
            Some(make_job(10, BlkJobKind::Read)),
            Some(make_job(11, BlkJobKind::Flush)),
        ];
        q2.push_batch_inline(&mut inline2, &mut overflow);
        let r_job = q2.finish_and_pop_next(None, &dummy_vpci).unwrap();
        assert_eq!(r_job.head_index, 10);
        let f_job = q2.finish_and_pop_next(None, &dummy_vpci).unwrap();
        assert_eq!(f_job.head_index, 11);
        q2.close();
    }

    #[test]
    fn blk_job_queue_quiesce_gate_is_starvation_free_and_ephemeral_flag_matches() {
        use crate::pci::pci_intx_spi;
        use crate::virtio::queue::DescriptorList;
        use std::time::Duration;

        let queue = Arc::new(BlkJobQueue::new());
        let dummy_vpci = Weak::<VirtioPciDevice>::new();
        let make_job = |head: u16, kind: BlkJobKind| BlkJob {
            queue_index: 0,
            head_index: head,
            expected_gen: 1,
            chain: DescriptorChain {
                head_index: head,
                descriptors: DescriptorList::Heap(Vec::new()),
            },
            header: None,
            kind,
            oversized: false,
        };

        // Enqueue 1 in-flight Read and 20 queued Reads.
        let mut overflow = Vec::new();
        let mut first = [Some(make_job(0, BlkJobKind::Read))];
        queue.push_batch_inline(&mut first, &mut overflow);
        let inflight = queue.finish_and_pop_next(None, &dummy_vpci).unwrap();
        assert_eq!(inflight.head_index, 0);

        for i in 1..=20u16 {
            let mut batch = [Some(make_job(i, BlkJobKind::Read))];
            queue.push_batch_inline(&mut batch, &mut overflow);
        }

        // Acquire quiesce on a background thread while continuous new jobs are pushed;
        // once the single already-in-flight job finishes, acquire_quiesce MUST return
        // promptly even though 20+ queued jobs remain pending.
        let q_bg = Arc::clone(&queue);
        let (tx, rx) = std::sync::mpsc::channel();
        let quiesce_thr = thread::spawn(move || {
            let guard = q_bg.acquire_quiesce();
            tx.send(()).unwrap();
            thread::sleep(Duration::from_millis(20));
            drop(guard);
        });

        // Wait briefly for acquire_quiesce to register quiesce_waiters > 0, then complete inflight.
        for _ in 0..100 {
            if queue.mu.lock().unwrap().quiesce_waiters > 0 {
                break;
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert!(queue.mu.lock().unwrap().quiesce_waiters > 0);
        // Push more jobs while quiesce is waiting; they must NOT starve acquire_quiesce.
        for i in 21..=40u16 {
            let mut batch = [Some(make_job(i, BlkJobKind::Read))];
            queue.push_batch_inline(&mut batch, &mut overflow);
        }
        {
            let mut st = queue.mu.lock().unwrap();
            st.active_reads = 0;
            st.inflight_total = 0;
        }
        queue.drain_cv.notify_all();
        rx.recv_timeout(Duration::from_secs(1))
            .expect("acquire_quiesce must return promptly without waiting for queued jobs");
        assert!(
            queue.pending_len() >= 40,
            "queued jobs must stay deferred while quiesce gate is held"
        );
        quiesce_thr.join().unwrap();

        // After quiesce guard drops, queued jobs resume cleanly.
        let next = queue.finish_and_pop_next(None, &dummy_vpci).unwrap();
        assert_eq!(next.head_index, 1);
        queue.close();

        // Verify `is_cow3_ephemeral_overlay` distinguishes ephemeral vs persistent shared COW3
        // and verify idle worker timer drains deferred_retire_tips after shared flushes.
        let dir = std::env::temp_dir().join(format!(
            "kido-blk-quiesce-retire-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let base_path = dir.join("base.img");
        let arena_dir = dir.join("arena");
        let tip_path = dir.join("cow3.tip");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&base_path, vec![0x11u8; 128 * 1024]).unwrap();
        let mut cfg = crate::virtio::cow3::Cow3Config::layout_4k();
        cfg.sync_on_commit = true;
        drop(crate::virtio::cow3::Cow3Arena::create(&arena_dir, &base_path, cfg, None).unwrap());

        let spill_a = dir.join("spill-a");
        let spill_b = dir.join("spill-b");
        std::fs::create_dir_all(&spill_a).unwrap();
        std::fs::create_dir_all(&spill_b).unwrap();
        let persistent = VirtioBlk::open_cow3_shared(
            &arena_dir,
            &base_path,
            0,
            None,
            false,
            false,
            DiskSyncMode::Full,
            true,
            crate::virtio::cow::IsolationProfile::Standard,
            None,
            spill_a,
            Some(tip_path.clone()),
            0,
        )
        .unwrap();
        assert!(!persistent.is_cow3_ephemeral_overlay());

        let ephemeral = VirtioBlk::open_cow3_shared(
            &arena_dir,
            &base_path,
            0,
            None,
            false,
            true,
            DiskSyncMode::Full,
            true,
            crate::virtio::cow::IsolationProfile::Standard,
            None,
            spill_b,
            None,
            1,
        )
        .unwrap();
        assert!(ephemeral.is_cow3_ephemeral_overlay());
        drop(ephemeral);

        // Start 1 async worker on `persistent`, trigger 2 shared flushes so a superseded tip
        // sits in deferred_retire_tips, then wait ~300 ms idle and verify it is retired.
        let blk = Arc::new(persistent);
        let mem = Arc::new(GuestMemory::from_vec(RAM_BASE, vec![0u8; 128 * 1024]));
        let mux = crate::irq::SpiMux::new(crate::irq::test_util::MockSpiBackend::new());
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioBlkAdapter(Arc::clone(&blk))),
            Arc::clone(&mem),
            mux.line(pci_intx_spi(1, 1), 1),
        ));
        blk.start_workers_with_config(
            Arc::clone(&vpci),
            Arc::clone(&mem),
            BlkWorkerConfig {
                count: BlkWorkerCount::Fixed(1),
                idle_spin_iters: Some(0),
            },
        )
        .unwrap();

        // Write + flush twice via Cow3 handle_flush path by dirtying via backend and triggering flush.
        for round in 1u8..=2 {
            {
                let bg = blk.backend.read().unwrap();
                if let DiskBackend::Cow3(ref c3) = *bg {
                    c3.lock().unwrap().write_at(0, &[round; 4096]).unwrap();
                }
            }
            blk.dirty_write_seq.fetch_add(1, Ordering::AcqRel);
            let (status, _) = blk.handle_flush();
            assert_eq!(status, VIRTIO_BLK_S_OK);
        }
        assert!(
            blk.cow3_deferred_retire_pending.load(Ordering::Acquire),
            "second shared flush should leave superseded tip queued for idle retirement"
        );
        // Kick worker so it enters the idle 100 ms retire wait after flush completion.
        blk.jobs.work_cv.notify_all();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while blk.cow3_deferred_retire_pending.load(Ordering::Acquire)
            && std::time::Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            !blk.cow3_deferred_retire_pending.load(Ordering::Acquire),
            "idle worker must drain deferred_retire_tips within timeout"
        );
        blk.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
