use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::cow_io::{
    open_dir_nofollow, open_file_in_dir_nofollow, open_regular_nofollow, read_exact_at_retry,
    sync_all_retry, sync_dir_fd, write_all_at_retry, CowError, COW_BLOCK_SIZE,
    COW_BLOCK_SIZE_USIZE, MAX_COW_DISK_BYTES, SECTOR_SIZE,
};
use crate::cow3::disk::{parent_dir_or_dot, validate_single_filename, Cow3Arena};
use crate::cow3::format::{constant_time_eq32, PhysAddr, L1_FANOUT, PHYS_UNALLOC};
use crate::cow3::gc::load_radix_node;
use crate::cow3::radix::{Leaf16Entry, NodeKind, RadixNode};
use crate::crypto::{crc32c, Sha256, ZeroizingBuf, ZeroizingBytes};

pub const DELTA_MAGIC: [u8; 8] = *b"KC3DLT01";
pub const DELTA_TRAILER_MAGIC: [u8; 8] = *b"KC3DEND1";
pub const DELTA_VERSION: u32 = 1;
pub const DELTA_HDR_BYTES: usize = 160;
pub const DELTA_EXT_HDR_BYTES: usize = 20;
pub const DELTA_TRAILER_BYTES: usize = 40;

pub const DELTA_KIND_DATA: u8 = 1;
pub const DELTA_KIND_TOMBSTONE: u8 = 2;

pub const DELTA_FLAG_BASE_SPARSE_HASH: u32 = 1 << 0;
pub const DELTA_FLAG_INCREMENTAL: u32 = 1 << 1;
const DELTA_FLAGS_MASK: u32 = DELTA_FLAG_BASE_SPARSE_HASH | DELTA_FLAG_INCREMENTAL;

const MAX_DATA_EXTENT_BLOCKS: u64 = 256; // 1 MiB bounded data extent
const MAX_TOMB_EXTENT_BLOCKS: u64 = 65_536; // 256 MiB bounded tombstone extent (0 payload bytes)
const MAX_DELTA_EXTENTS: u64 = 16 * 1024 * 1024;
/// Upper bound on total expanded block entries (`data + tombstone`) loaded into memory during
/// `KC3DLT01` delta verification/import (1M entries = 16 MiB index, 4 GiB logical delta).
pub const MAX_DELTA_IMPORT_ENTRIES: u64 = 1_048_576;
/// Maximum KC3DLT01 body size buffered in memory to compute the raw file SHA-256 in a single
/// pass without re-reading the exported delta from disk (covers paused finalize increments).
const SMALL_DELTA_HASH_MEM_CAP: usize = 4 * 1024 * 1024;
const DELTA_BODY_DOMAIN: &[u8; 16] = b"KC3DLT01-BODY001";
const DELTA_STREAM_DOMAIN: &[u8; 16] = b"KC3DLT01-FULL001";

static DELTA_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaHeader {
    pub flags: u32,
    pub block_bytes: u32,
    pub disk_bytes: u64,
    pub source_snap_id: u64,
    pub parent_snap_id: u64,
    pub extent_count: u64,
    pub data_block_count: u64,
    pub tombstone_block_count: u64,
    pub base_sha256: [u8; 32],
    pub body_sha256: [u8; 32],
}

impl DeltaHeader {
    pub fn has_sparse_base_hash(&self) -> bool {
        (self.flags & DELTA_FLAG_BASE_SPARSE_HASH) != 0
    }

    pub fn is_incremental(&self) -> bool {
        (self.flags & DELTA_FLAG_INCREMENTAL) != 0
    }

    pub fn encode(&self) -> [u8; DELTA_HDR_BYTES] {
        let mut raw = [0u8; DELTA_HDR_BYTES];
        raw[0..8].copy_from_slice(&DELTA_MAGIC);
        raw[8..12].copy_from_slice(&DELTA_VERSION.to_le_bytes());
        raw[12..16].copy_from_slice(&self.flags.to_le_bytes());
        raw[16..20].copy_from_slice(&self.block_bytes.to_le_bytes());
        // Bytes 20..24 reserved zero.
        raw[24..32].copy_from_slice(&self.disk_bytes.to_le_bytes());
        raw[32..40].copy_from_slice(&self.source_snap_id.to_le_bytes());
        raw[40..48].copy_from_slice(&self.parent_snap_id.to_le_bytes());
        raw[48..56].copy_from_slice(&self.extent_count.to_le_bytes());
        raw[56..64].copy_from_slice(&self.data_block_count.to_le_bytes());
        raw[64..72].copy_from_slice(&self.tombstone_block_count.to_le_bytes());
        raw[72..104].copy_from_slice(&self.base_sha256);
        raw[104..136].copy_from_slice(&self.body_sha256);
        // Bytes 136..156 reserved zero.
        let crc = crc32c(&raw[0..156]);
        raw[156..160].copy_from_slice(&crc.to_le_bytes());
        raw
    }

    pub fn decode(raw: &[u8; DELTA_HDR_BYTES]) -> Result<Self, String> {
        if raw[0..8] != DELTA_MAGIC {
            return Err("invalid KC3DLT01 delta magic".to_string());
        }
        let version = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        if version != DELTA_VERSION {
            return Err(format!("unsupported KC3DLT01 delta version {version}"));
        }
        let expected_crc = u32::from_le_bytes(raw[156..160].try_into().unwrap());
        let actual_crc = crc32c(&raw[0..156]);
        if actual_crc != expected_crc {
            return Err(format!(
                "KC3DLT01 delta header CRC mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"
            ));
        }
        if raw[20..24] != [0u8; 4] || raw[136..156].iter().any(|&b| b != 0) {
            return Err("non-zero reserved bytes in KC3DLT01 delta header".to_string());
        }
        let flags = u32::from_le_bytes(raw[12..16].try_into().unwrap());
        if (flags & !DELTA_FLAGS_MASK) != 0 {
            return Err(format!("unsupported KC3DLT01 delta flags {flags:#x}"));
        }
        let block_bytes = u32::from_le_bytes(raw[16..20].try_into().unwrap());
        if block_bytes != COW_BLOCK_SIZE as u32 {
            return Err(format!(
                "unsupported KC3DLT01 logical block_bytes {block_bytes} (expected {COW_BLOCK_SIZE})"
            ));
        }
        let disk_bytes = u64::from_le_bytes(raw[24..32].try_into().unwrap());
        if disk_bytes < SECTOR_SIZE
            || !disk_bytes.is_multiple_of(SECTOR_SIZE)
            || disk_bytes > MAX_COW_DISK_BYTES
        {
            return Err(format!("invalid KC3DLT01 disk_bytes {disk_bytes}"));
        }
        let source_snap_id = u64::from_le_bytes(raw[32..40].try_into().unwrap());
        let parent_snap_id = u64::from_le_bytes(raw[40..48].try_into().unwrap());
        let is_inc = (flags & DELTA_FLAG_INCREMENTAL) != 0;
        if is_inc != (parent_snap_id != 0) {
            return Err(
                "KC3DLT01 incremental flag disagrees with parent_snap_id".to_string(),
            );
        }
        let extent_count = u64::from_le_bytes(raw[48..56].try_into().unwrap());
        if extent_count > MAX_DELTA_EXTENTS {
            return Err(format!(
                "KC3DLT01 extent_count {extent_count} exceeds limit {MAX_DELTA_EXTENTS}"
            ));
        }
        let data_block_count = u64::from_le_bytes(raw[56..64].try_into().unwrap());
        let tombstone_block_count = u64::from_le_bytes(raw[64..72].try_into().unwrap());
        let max_blocks = disk_bytes.div_ceil(COW_BLOCK_SIZE);
        let total_blocks = data_block_count
            .checked_add(tombstone_block_count)
            .ok_or_else(|| "KC3DLT01 block counts overflow u64".to_string())?;
        if total_blocks > max_blocks {
            return Err("KC3DLT01 block counts exceed disk capacity".to_string());
        }
        if total_blocks > MAX_DELTA_IMPORT_ENTRIES {
            return Err(format!(
                "KC3DLT01 total block entries {total_blocks} exceeds safety limit {MAX_DELTA_IMPORT_ENTRIES}"
            ));
        }
        if extent_count > MAX_DELTA_IMPORT_ENTRIES {
            return Err(format!(
                "KC3DLT01 extent_count {extent_count} exceeds safety limit {MAX_DELTA_IMPORT_ENTRIES}"
            ));
        }
        if extent_count > total_blocks {
            return Err(format!(
                "KC3DLT01 extent_count {extent_count} exceeds total_blocks {total_blocks}"
            ));
        }
        let mut base_sha256 = [0u8; 32];
        base_sha256.copy_from_slice(&raw[72..104]);
        if base_sha256 == [0u8; 32] {
            return Err("KC3DLT01 delta header has zero base_sha256".to_string());
        }
        let mut body_sha256 = [0u8; 32];
        body_sha256.copy_from_slice(&raw[104..136]);

        Ok(Self {
            flags,
            block_bytes,
            disk_bytes,
            source_snap_id,
            parent_snap_id,
            extent_count,
            data_block_count,
            tombstone_block_count,
            base_sha256,
            body_sha256,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaExportStats {
    pub source_snap_id: u64,
    pub parent_snap_id: u64,
    pub disk_bytes: u64,
    pub extent_count: u64,
    pub data_blocks: u64,
    pub tombstone_blocks: u64,
    pub bytes_written: u64,
    pub subtrees_skipped_l0: u64,
    pub subtrees_skipped_l1: u64,
    pub units_skipped: u64,
    pub base_sha256: [u8; 32],
    pub stream_sha256: [u8; 32],
    /// Raw SHA-256 of the complete on-disk `KC3DLT01` file bytes when computed in-memory
    /// during export (`body <= 4 MiB`), eliminating a full post-export disk re-read.
    pub file_sha256: Option<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaImportStats {
    pub snap_id: u64,
    pub parent_snap_id: u64,
    pub disk_bytes: u64,
    pub extent_count: u64,
    pub data_blocks: u64,
    pub tombstone_blocks: u64,
    pub base_sha256: [u8; 32],
    pub stream_sha256: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DeltaRunIndex {
    kind: u8,
    start_block: u64,
    block_count: u64,
    payload_file_off: u64,
}

fn encode_extent_hdr(kind: u8, start_block: u64, block_count: u64) -> [u8; DELTA_EXT_HDR_BYTES] {
    let mut raw = [0u8; DELTA_EXT_HDR_BYTES];
    raw[0] = kind;
    // Bytes 1..4 reserved zero.
    raw[4..12].copy_from_slice(&start_block.to_le_bytes());
    raw[12..20].copy_from_slice(&block_count.to_le_bytes());
    raw
}

fn compute_stream_sha256(hdr_raw: &[u8; DELTA_HDR_BYTES], body_sha256: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DELTA_STREAM_DOMAIN);
    h.update(hdr_raw);
    h.update(body_sha256);
    h.finalize()
}

struct DeltaWriteSummary {
    extent_count: u64,
    data_blocks: u64,
    tombstone_blocks: u64,
    bytes_written: u64,
    stream_sha256: [u8; 32],
    file_sha256: Option<[u8; 32]>,
}

struct DeltaStreamWriter<'a> {
    file: &'a File,
    write_pos: u64,
    body_hasher: Sha256,
    extent_count: u64,
    data_blocks: u64,
    tombstone_blocks: u64,
    pending_kind: u8,
    pending_start: u64,
    pending_count: u64,
    pending_buf: ZeroizingBytes,
    /// Optional zeroizing raw body accumulator capped at `SMALL_DELTA_HASH_MEM_CAP` so
    /// small deltas return the exact raw file SHA-256 without re-reading from disk or
    /// leaving decrypted XTS plaintext in unzeroized heap memory.
    raw_body_mem: Option<ZeroizingBytes>,
}

impl<'a> DeltaStreamWriter<'a> {
    fn new(file: &'a File) -> Result<Self, String> {
        let placeholder = [0u8; DELTA_HDR_BYTES];
        write_all_at_retry(file, &placeholder, 0)
            .map_err(|e| format!("write KC3DLT01 placeholder header: {e}"))?;
        let mut body_hasher = Sha256::new();
        body_hasher.update(DELTA_BODY_DOMAIN);
        Ok(Self {
            file,
            write_pos: DELTA_HDR_BYTES as u64,
            body_hasher,
            extent_count: 0,
            data_blocks: 0,
            tombstone_blocks: 0,
            pending_kind: 0,
            pending_start: 0,
            pending_count: 0,
            pending_buf: ZeroizingBytes::with_capacity(
                (MAX_DATA_EXTENT_BLOCKS as usize) * COW_BLOCK_SIZE_USIZE,
            ),
            raw_body_mem: Some(ZeroizingBytes::with_capacity(0)),
        })
    }

    fn record_raw_body_chunk(&mut self, bytes: &[u8]) {
        if let Some(ref mut mem) = self.raw_body_mem {
            if mem.0.len().saturating_add(bytes.len()) <= SMALL_DELTA_HASH_MEM_CAP {
                mem.0.extend_from_slice(bytes);
            } else {
                self.raw_body_mem = None;
            }
        }
    }

    fn flush_pending(&mut self) -> Result<(), String> {
        if self.pending_count == 0 {
            return Ok(());
        }
        let ext_hdr = encode_extent_hdr(self.pending_kind, self.pending_start, self.pending_count);
        write_all_at_retry(self.file, &ext_hdr, self.write_pos)
            .map_err(|e| format!("write KC3DLT01 extent header: {e}"))?;
        self.write_pos += DELTA_EXT_HDR_BYTES as u64;
        self.body_hasher.update(&ext_hdr);
        self.record_raw_body_chunk(&ext_hdr);

        if self.pending_kind == DELTA_KIND_DATA {
            write_all_at_retry(self.file, &self.pending_buf.0, self.write_pos)
                .map_err(|e| format!("write KC3DLT01 extent payload: {e}"))?;
            self.write_pos += self.pending_buf.0.len() as u64;
            self.body_hasher.update(&self.pending_buf.0);
            if let Some(ref mut mem) = self.raw_body_mem {
                if mem.0.len().saturating_add(self.pending_buf.0.len()) <= SMALL_DELTA_HASH_MEM_CAP
                {
                    mem.0.extend_from_slice(&self.pending_buf.0);
                } else {
                    self.raw_body_mem = None;
                }
            }
            self.data_blocks += self.pending_count;
            self.pending_buf.clear_zeroized();
        } else {
            self.tombstone_blocks += self.pending_count;
        }
        self.extent_count += 1;
        self.pending_kind = 0;
        self.pending_start = 0;
        self.pending_count = 0;
        Ok(())
    }

    fn push_data_block(&mut self, blk: u64, data: &[u8; COW_BLOCK_SIZE_USIZE]) -> Result<(), String> {
        let contiguous = self.pending_kind == DELTA_KIND_DATA
            && self.pending_start + self.pending_count == blk
            && self.pending_count < MAX_DATA_EXTENT_BLOCKS;
        if !contiguous {
            self.flush_pending()?;
            self.pending_kind = DELTA_KIND_DATA;
            self.pending_start = blk;
            self.pending_count = 0;
        }
        self.pending_buf.0.extend_from_slice(data);
        self.pending_count += 1;
        Ok(())
    }

    fn push_tombstone_block(&mut self, blk: u64) -> Result<(), String> {
        let contiguous = self.pending_kind == DELTA_KIND_TOMBSTONE
            && self.pending_start + self.pending_count == blk
            && self.pending_count < MAX_TOMB_EXTENT_BLOCKS;
        if !contiguous {
            self.flush_pending()?;
            self.pending_kind = DELTA_KIND_TOMBSTONE;
            self.pending_start = blk;
            self.pending_count = 0;
        }
        self.pending_count += 1;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn finish(
        mut self,
        flags: u32,
        disk_bytes: u64,
        source_snap_id: u64,
        parent_snap_id: u64,
        base_sha256: [u8; 32],
    ) -> Result<DeltaWriteSummary, String> {
        self.flush_pending()?;
        let body_sha256 = self.body_hasher.finalize();
        let hdr = DeltaHeader {
            flags,
            block_bytes: COW_BLOCK_SIZE as u32,
            disk_bytes,
            source_snap_id,
            parent_snap_id,
            extent_count: self.extent_count,
            data_block_count: self.data_blocks,
            tombstone_block_count: self.tombstone_blocks,
            base_sha256,
            body_sha256,
        };
        let hdr_raw = hdr.encode();
        let stream_sha256 = compute_stream_sha256(&hdr_raw, &body_sha256);

        let mut trailer = [0u8; DELTA_TRAILER_BYTES];
        trailer[0..8].copy_from_slice(&DELTA_TRAILER_MAGIC);
        trailer[8..40].copy_from_slice(&stream_sha256);

        let file_sha256 = self.raw_body_mem.take().map(|body_mem| {
            let mut fh = Sha256::new();
            fh.update(&hdr_raw);
            fh.update(&body_mem.0);
            fh.update(&trailer);
            fh.finalize()
        });

        write_all_at_retry(self.file, &trailer, self.write_pos)
            .map_err(|e| format!("write KC3DLT01 trailer: {e}"))?;
        let total_bytes = self.write_pos + DELTA_TRAILER_BYTES as u64;
        write_all_at_retry(self.file, &hdr_raw, 0)
            .map_err(|e| format!("write KC3DLT01 header: {e}"))?;
        sync_all_retry(self.file).map_err(|e| format!("sync KC3DLT01 delta: {e}"))?;
        Ok(DeltaWriteSummary {
            extent_count: self.extent_count,
            data_blocks: self.data_blocks,
            tombstone_blocks: self.tombstone_blocks,
            bytes_written: total_bytes,
            stream_sha256,
            file_sha256,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SubBlockRef {
    Unalloc,
    Tombstone,
    Seg { seg_id: u32, byte_off: u64 },
}

fn leaf16_sub_ref(entry: Leaf16Entry, sub: usize) -> Result<SubBlockRef, CowError> {
    let bit = 1u16 << sub;
    if (entry.tomb_mask & bit) != 0 {
        return Ok(SubBlockRef::Tombstone);
    }
    if (entry.alloc_mask & bit) != 0 {
        let PhysAddr::Alloc { seg_id, byte_off } = PhysAddr::decode(entry.phys)? else {
            return Err(CowError::InvalidFormat);
        };
        let rank = Leaf16Entry::sub_rank(entry.alloc_mask, sub) as u64;
        return Ok(SubBlockRef::Seg {
            seg_id,
            byte_off: byte_off + rank * COW_BLOCK_SIZE,
        });
    }
    Ok(SubBlockRef::Unalloc)
}

fn overlay_has_range(overlay: Option<&BTreeMap<u64, bool>>, start_blk: u64, end_blk: u64) -> bool {
    let Some(map) = overlay else {
        return false;
    };
    if start_blk >= end_blk {
        return false;
    }
    map.range(start_blk..end_blk).next().is_some()
}

struct VerifiedDelta {
    hdr: DeltaHeader,
    runs: Vec<DeltaRunIndex>,
    stream_sha256: [u8; 32],
    blk_commit: [u8; 32],
}

/// Validates a `KC3DLT01` file on disk and returns its parsed header and verified stream SHA-256.
pub fn inspect_delta_file(path: &Path) -> Result<(DeltaHeader, [u8; 32], u64), String> {
    let (file, file_len) = open_regular_nofollow(path, false, false, "KC3DLT01 delta")?;
    let verified = verify_and_index_delta(&file, file_len)?;
    Ok((verified.hdr, verified.stream_sha256, file_len))
}

fn verify_and_index_delta(file: &File, file_len: u64) -> Result<VerifiedDelta, String> {
    let min_len = (DELTA_HDR_BYTES + DELTA_TRAILER_BYTES) as u64;
    if file_len < min_len {
        return Err(format!(
            "KC3DLT01 delta too small ({file_len} bytes, need >= {min_len})"
        ));
    }
    let mut raw_hdr = [0u8; DELTA_HDR_BYTES];
    read_exact_at_retry(file, 0, &mut raw_hdr)
        .map_err(|e| format!("read KC3DLT01 header: {e}"))?;
    let hdr = DeltaHeader::decode(&raw_hdr)?;
    let max_blocks = hdr.disk_bytes.div_ceil(COW_BLOCK_SIZE);

    let mut body_hasher = Sha256::new();
    body_hasher.update(DELTA_BODY_DOMAIN);
    let mut blk_commit_hasher = Sha256::new();
    let mut pos = DELTA_HDR_BYTES as u64;
    let body_limit = file_len
        .checked_sub(DELTA_TRAILER_BYTES as u64)
        .ok_or_else(|| "KC3DLT01 delta truncated before trailer".to_string())?;

    let body_bytes = body_limit
        .checked_sub(DELTA_HDR_BYTES as u64)
        .ok_or_else(|| "KC3DLT01 delta body length underflow".to_string())?;
    let max_file_extents = body_bytes / (DELTA_EXT_HDR_BYTES as u64);
    if hdr.extent_count > max_file_extents {
        return Err(format!(
            "KC3DLT01 extent_count {} exceeds physical file capacity ({max_file_extents})",
            hdr.extent_count
        ));
    }

    let cap = usize::try_from(hdr.extent_count.min(65_536)).unwrap_or(65_536);
    let mut runs = Vec::with_capacity(cap);
    let mut prev_end = 0u64;
    let mut seen_data = 0u64;
    let mut seen_tomb = 0u64;
    let total_blocks = hdr
        .data_block_count
        .checked_add(hdr.tombstone_block_count)
        .ok_or_else(|| "KC3DLT01 block counts overflow u64".to_string())?;
    let mut io_scratch = ZeroizingBytes::with_len(256 * 1024);

    for idx in 0..hdr.extent_count {
        if pos
            .checked_add(DELTA_EXT_HDR_BYTES as u64)
            .is_none_or(|e| e > body_limit)
        {
            return Err(format!(
                "KC3DLT01 delta truncated at extent {idx} header (offset {pos:#x})"
            ));
        }
        let mut ext_raw = [0u8; DELTA_EXT_HDR_BYTES];
        read_exact_at_retry(file, pos, &mut ext_raw)
            .map_err(|e| format!("read KC3DLT01 extent {idx} header: {e}"))?;
        pos += DELTA_EXT_HDR_BYTES as u64;
        body_hasher.update(&ext_raw);

        let kind = ext_raw[0];
        if ext_raw[1..4] != [0u8; 3] {
            return Err(format!(
                "non-zero reserved bytes in KC3DLT01 extent {idx}"
            ));
        }
        let start_block = u64::from_le_bytes(ext_raw[4..12].try_into().unwrap());
        let block_count = u64::from_le_bytes(ext_raw[12..20].try_into().unwrap());
        if block_count == 0 {
            return Err(format!("KC3DLT01 extent {idx} has zero block_count"));
        }
        let end_block = start_block
            .checked_add(block_count)
            .ok_or_else(|| format!("KC3DLT01 extent {idx} block range overflow"))?;
        if end_block > max_blocks {
            return Err(format!(
                "KC3DLT01 extent {idx} ({start_block}..{end_block}) exceeds disk blocks {max_blocks}"
            ));
        }
        if idx > 0 && start_block < prev_end {
            return Err(format!(
                "KC3DLT01 extent {idx} ({start_block}) is unsorted or overlaps previous end {prev_end}"
            ));
        }
        prev_end = end_block;

        let payload_off = pos;
        match kind {
            DELTA_KIND_DATA => {
                if block_count > MAX_DATA_EXTENT_BLOCKS {
                    return Err(format!(
                        "KC3DLT01 data extent {idx} block_count {block_count} exceeds limit {MAX_DATA_EXTENT_BLOCKS}"
                    ));
                }
                let payload_bytes = block_count
                    .checked_mul(COW_BLOCK_SIZE)
                    .ok_or_else(|| "KC3DLT01 payload byte length overflow".to_string())?;
                if pos
                    .checked_add(payload_bytes)
                    .is_none_or(|e| e > body_limit)
                {
                    return Err(format!(
                        "KC3DLT01 data extent {idx} truncated (need {payload_bytes} bytes at {pos:#x})"
                    ));
                }
                let mut cur_blk = start_block;
                let mut rem = payload_bytes;
                while rem > 0 {
                    let chunk = (rem as usize).min(io_scratch.0.len());
                    read_exact_at_retry(file, pos, &mut io_scratch.0[..chunk])
                        .map_err(|e| format!("read KC3DLT01 data extent {idx}: {e}"))?;
                    body_hasher.update(&io_scratch.0[..chunk]);
                    for page in io_scratch.0[..chunk].chunks_exact(COW_BLOCK_SIZE_USIZE) {
                        blk_commit_hasher.update(&cur_blk.to_le_bytes());
                        blk_commit_hasher.update(&Sha256::digest(page));
                        cur_blk += 1;
                    }
                    pos += chunk as u64;
                    rem -= chunk as u64;
                }
                seen_data = seen_data
                    .checked_add(block_count)
                    .ok_or_else(|| "KC3DLT01 data block count overflow".to_string())?;
                if seen_data > hdr.data_block_count {
                    return Err(format!(
                        "KC3DLT01 data block count exceeded header limit {} at extent {idx}",
                        hdr.data_block_count
                    ));
                }
            }
            DELTA_KIND_TOMBSTONE => {
                if block_count > MAX_TOMB_EXTENT_BLOCKS {
                    return Err(format!(
                        "KC3DLT01 tombstone extent {idx} block_count {block_count} exceeds limit {MAX_TOMB_EXTENT_BLOCKS}"
                    ));
                }
                seen_tomb = seen_tomb
                    .checked_add(block_count)
                    .ok_or_else(|| "KC3DLT01 tombstone block count overflow".to_string())?;
                if seen_tomb > hdr.tombstone_block_count {
                    return Err(format!(
                        "KC3DLT01 tombstone block count exceeded header limit {} at extent {idx}",
                        hdr.tombstone_block_count
                    ));
                }
            }
            other => {
                return Err(format!(
                    "unknown KC3DLT01 extent kind {other} at extent {idx}"
                ));
            }
        }
        if seen_data
            .checked_add(seen_tomb)
            .is_none_or(|t| t > total_blocks)
        {
            return Err(format!(
                "KC3DLT01 cumulative block count exceeded header total {total_blocks} at extent {idx}"
            ));
        }
        runs.push(DeltaRunIndex {
            kind,
            start_block,
            block_count,
            payload_file_off: payload_off,
        });
    }

    if pos != body_limit {
        return Err(format!(
            "KC3DLT01 delta has {} trailing unparsed bytes before trailer",
            body_limit.saturating_sub(pos)
        ));
    }
    if seen_data != hdr.data_block_count {
        return Err(format!(
            "KC3DLT01 data block count mismatch: header {}, stream {seen_data}",
            hdr.data_block_count
        ));
    }
    if seen_tomb != hdr.tombstone_block_count {
        return Err(format!(
            "KC3DLT01 tombstone block count mismatch: header {}, stream {seen_tomb}",
            hdr.tombstone_block_count
        ));
    }

    let actual_body_sha = body_hasher.finalize();
    if !constant_time_eq32(&actual_body_sha, &hdr.body_sha256) {
        return Err("KC3DLT01 body SHA-256 digest mismatch".to_string());
    }

    let mut trailer = [0u8; DELTA_TRAILER_BYTES];
    read_exact_at_retry(file, pos, &mut trailer)
        .map_err(|e| format!("read KC3DLT01 trailer: {e}"))?;
    if trailer[0..8] != DELTA_TRAILER_MAGIC {
        return Err("invalid KC3DLT01 trailer magic".to_string());
    }
    let mut got_stream_sha = [0u8; 32];
    got_stream_sha.copy_from_slice(&trailer[8..40]);
    let expected_stream_sha = compute_stream_sha256(&raw_hdr, &hdr.body_sha256);
    if !constant_time_eq32(&got_stream_sha, &expected_stream_sha) {
        return Err("KC3DLT01 stream SHA-256 integrity check failed".to_string());
    }

    Ok(VerifiedDelta {
        hdr,
        runs,
        stream_sha256: got_stream_sha,
        blk_commit: blk_commit_hasher.finalize(),
    })
}

impl Cow3Arena {
    /// Exports a portable logical `KC3DLT01` delta between `parent_snap_id` (0 = base image)
    /// and `target_snap_id` using O(1) lockstep radix subtree diffing.
    ///
    /// Source XTS-encrypted segment pages are decrypted into zeroizing buffers on the fly so
    /// the emitted delta contains portable logical blocks with zero node-local arena UUIDs,
    /// segment IDs, or encryption keys.
    pub fn export_delta(
        &mut self,
        target_snap_id: u64,
        parent_snap_id: u64,
        dst_path: &Path,
    ) -> Result<DeltaExportStats, String> {
        let target_l0 = self
            .l0_for_snap(target_snap_id)
            .map_err(|e| format!("resolve target snapshot {target_snap_id}: {e}"))?;
        let parent_l0 = self
            .l0_for_snap(parent_snap_id)
            .map_err(|e| format!("resolve parent snapshot {parent_snap_id}: {e}"))?;
        self.export_delta_from_l0(
            &target_l0,
            target_snap_id,
            &parent_l0,
            parent_snap_id,
            None,
            |_, _| Err(CowError::InvalidFormat),
            dst_path,
        )
    }

    /// Exports a portable logical `KC3DLT01` delta from a pinned `target_l0` plus an optional
    /// in-memory/spilled dirty block overlay against `parent_l0` (for zero-write live/ephemeral
    /// delta export).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn export_delta_from_l0<F>(
        &mut self,
        target_l0: &[u64],
        source_snap_id: u64,
        parent_l0: &[u64],
        parent_snap_id: u64,
        overlay: Option<&BTreeMap<u64, bool>>,
        mut load_overlay: F,
        dst_path: &Path,
    ) -> Result<DeltaExportStats, String>
    where
        F: FnMut(u64, &mut [u8; COW_BLOCK_SIZE_USIZE]) -> Result<(), CowError>,
    {
        if target_l0.len() != self.geom.l0_slots || parent_l0.len() != self.geom.l0_slots {
            return Err("KIDOCOW3 L0 slot count mismatch during delta export".to_string());
        }

        let parent_dir = parent_dir_or_dot(dst_path);
        let parent_fd = open_dir_nofollow(parent_dir, "KC3DLT01 export parent")?;
        let dst_name = validate_single_filename(dst_path, "KC3DLT01 export")?;
        let seq = DELTA_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".kc3d.tmp.{}.{seq}", std::process::id());
        let c_tmp =
            CString::new(tmp_name.as_bytes()).map_err(|_| "invalid NUL in delta temp".to_string())?;
        let c_dst =
            CString::new(dst_name.as_bytes()).map_err(|_| "invalid NUL in delta dst".to_string())?;
        let out_file = open_file_in_dir_nofollow(
            parent_fd.as_raw_fd(),
            &tmp_name,
            true,
            true,
            false,
            0o600,
        )
        .map_err(|e| format!("create KC3DLT01 delta temp '{tmp_name}': {e}"))?;

        let mut flags = 0u32;
        if self.hdr.has_sparse_base_hash() {
            flags |= DELTA_FLAG_BASE_SPARSE_HASH;
        }
        if parent_snap_id != 0 {
            flags |= DELTA_FLAG_INCREMENTAL;
        }

        let res = (|| -> Result<DeltaExportStats, String> {
            let mut writer = DeltaStreamWriter::new(&out_file)?;
            let mut blk_buf = ZeroizingBuf::<COW_BLOCK_SIZE_USIZE>::zeroed();
            let mut skipped_l0 = 0u64;
            let mut skipped_l1 = 0u64;
            let mut skipped_units = 0u64;

            let blocks_per_unit = self.geom.blocks_per_unit;
            let num_4k_blocks = self.geom.num_4k_blocks;
            let units_per_l1 = self.geom.units_per_l1;
            let leaf_fanout = self.geom.leaf_fanout;
            let num_units = self.geom.num_units;
            let leaf_kind = self.geom.leaf_kind();
            let l0_slots = self.geom.l0_slots;

            let empty_l1 = [PHYS_UNALLOC; L1_FANOUT];

            for l0_idx in 0..l0_slots {
                let l0_unit_start = (l0_idx as u64) * units_per_l1;
                if l0_unit_start >= num_units {
                    break;
                }
                let l0_unit_end = (l0_unit_start + units_per_l1).min(num_units);
                let l0_blk_start = l0_unit_start * blocks_per_unit;
                let l0_blk_end = (l0_unit_end * blocks_per_unit).min(num_4k_blocks);

                let t_l1_ptr = target_l0[l0_idx];
                let p_l1_ptr = parent_l0[l0_idx];
                let has_ov_l0 = overlay_has_range(overlay, l0_blk_start, l0_blk_end);

                // O(1) lockstep L0 subtree skip when both roots point to the same L1 node
                // (or both are unallocated) and no live overlay touches this range.
                if t_l1_ptr == p_l1_ptr {
                    if !has_ov_l0 {
                        skipped_l0 += 1;
                        continue;
                    }
                    // Only emit the sparse live overlay blocks in this subtree.
                    if let Some(ov_map) = overlay {
                        for (&blk, &is_tomb) in ov_map.range(l0_blk_start..l0_blk_end) {
                            if is_tomb {
                                writer.push_tombstone_block(blk)?;
                            } else {
                                load_overlay(blk, &mut blk_buf.0)
                                    .map_err(|e| format!("load overlay block {blk}: {e}"))?;
                                writer.push_data_block(blk, &blk_buf.0)?;
                            }
                        }
                    }
                    continue;
                }

                let t_l1_node = if t_l1_ptr != PHYS_UNALLOC {
                    Some(
                        load_radix_node(
                            &mut self.segments,
                            &mut self.radix_cache,
                            t_l1_ptr,
                            NodeKind::L1,
                        )
                        .map_err(|e| format!("load target L1 node {t_l1_ptr:#x}: {e}"))?,
                    )
                } else {
                    None
                };
                let p_l1_node = if p_l1_ptr != PHYS_UNALLOC {
                    Some(
                        load_radix_node(
                            &mut self.segments,
                            &mut self.radix_cache,
                            p_l1_ptr,
                            NodeKind::L1,
                        )
                        .map_err(|e| format!("load parent L1 node {p_l1_ptr:#x}: {e}"))?,
                    )
                } else {
                    None
                };
                let t_l1_arr: &[u64; L1_FANOUT] = match t_l1_node.as_deref() {
                    Some(RadixNode::L1(arr)) => arr,
                    None => &empty_l1,
                    _ => return Err("corrupt target L1 node kind".to_string()),
                };
                let p_l1_arr: &[u64; L1_FANOUT] = match p_l1_node.as_deref() {
                    Some(RadixNode::L1(arr)) => arr,
                    None => &empty_l1,
                    _ => return Err("corrupt parent L1 node kind".to_string()),
                };

                for l1_idx in 0..L1_FANOUT {
                    let l1_unit_start = l0_unit_start + (l1_idx as u64) * leaf_fanout;
                    if l1_unit_start >= num_units {
                        break;
                    }
                    let l1_unit_end = (l1_unit_start + leaf_fanout).min(num_units);
                    let l1_blk_start = l1_unit_start * blocks_per_unit;
                    let l1_blk_end = (l1_unit_end * blocks_per_unit).min(num_4k_blocks);

                    let t_leaf_ptr = t_l1_arr[l1_idx];
                    let p_leaf_ptr = p_l1_arr[l1_idx];
                    let has_ov_l1 = has_ov_l0 && overlay_has_range(overlay, l1_blk_start, l1_blk_end);

                    // O(1) lockstep L1 subtree skip when both L1 slots share the same Leaf node.
                    if t_leaf_ptr == p_leaf_ptr {
                        if !has_ov_l1 {
                            skipped_l1 += 1;
                            continue;
                        }
                        if let Some(ov_map) = overlay {
                            for (&blk, &is_tomb) in ov_map.range(l1_blk_start..l1_blk_end) {
                                if is_tomb {
                                    writer.push_tombstone_block(blk)?;
                                } else {
                                    load_overlay(blk, &mut blk_buf.0)
                                        .map_err(|e| format!("load overlay block {blk}: {e}"))?;
                                    writer.push_data_block(blk, &blk_buf.0)?;
                                }
                            }
                        }
                        continue;
                    }

                    let t_leaf = if t_leaf_ptr != PHYS_UNALLOC {
                        Some(
                            load_radix_node(
                                &mut self.segments,
                                &mut self.radix_cache,
                                t_leaf_ptr,
                                leaf_kind,
                            )
                            .map_err(|e| format!("load target leaf {t_leaf_ptr:#x}: {e}"))?,
                        )
                    } else {
                        None
                    };
                    let p_leaf = if p_leaf_ptr != PHYS_UNALLOC {
                        Some(
                            load_radix_node(
                                &mut self.segments,
                                &mut self.radix_cache,
                                p_leaf_ptr,
                                leaf_kind,
                            )
                            .map_err(|e| format!("load parent leaf {p_leaf_ptr:#x}: {e}"))?,
                        )
                    } else {
                        None
                    };

                    for leaf_idx in 0..(leaf_fanout as usize) {
                        let unit_idx = l1_unit_start + (leaf_idx as u64);
                        if unit_idx >= num_units {
                            break;
                        }
                        let unit_blk_start = unit_idx * blocks_per_unit;
                        let unit_blk_end = (unit_blk_start + blocks_per_unit).min(num_4k_blocks);
                        let has_ov_unit =
                            has_ov_l1 && overlay_has_range(overlay, unit_blk_start, unit_blk_end);

                        match leaf_kind {
                            NodeKind::Leaf8 => {
                                let t_raw = match t_leaf.as_deref() {
                                    Some(RadixNode::Leaf8(a)) => a[leaf_idx],
                                    None => PHYS_UNALLOC,
                                    _ => return Err("corrupt target Leaf8 node".to_string()),
                                };
                                let p_raw = match p_leaf.as_deref() {
                                    Some(RadixNode::Leaf8(a)) => a[leaf_idx],
                                    None => PHYS_UNALLOC,
                                    _ => return Err("corrupt parent Leaf8 node".to_string()),
                                };
                                if t_raw == p_raw && !has_ov_unit {
                                    skipped_units += 1;
                                    continue;
                                }
                                let t_addr = PhysAddr::decode(t_raw)
                                    .map_err(|e| format!("decode target phys {t_raw:#x}: {e}"))?;
                                for sub in 0..(unit_blk_end - unit_blk_start) {
                                    let blk = unit_blk_start + sub;
                                    if let Some(&is_tomb) = overlay.and_then(|m| m.get(&blk)) {
                                        if is_tomb {
                                            writer.push_tombstone_block(blk)?;
                                        } else {
                                            load_overlay(blk, &mut blk_buf.0)
                                                .map_err(|e| format!("load overlay block {blk}: {e}"))?;
                                            writer.push_data_block(blk, &blk_buf.0)?;
                                        }
                                        continue;
                                    }
                                    if t_raw == p_raw {
                                        continue;
                                    }
                                    match t_addr {
                                        PhysAddr::Alloc { seg_id, byte_off } => {
                                            self.segments
                                                .read_seg_pages(
                                                    seg_id,
                                                    byte_off + sub * COW_BLOCK_SIZE,
                                                    &mut blk_buf.0,
                                                )
                                                .map_err(|e| {
                                                    format!("read segment {seg_id} block {blk}: {e}")
                                                })?;
                                            writer.push_data_block(blk, &blk_buf.0)?;
                                        }
                                        PhysAddr::Tombstone => {
                                            writer.push_tombstone_block(blk)?;
                                        }
                                        PhysAddr::Unalloc => {
                                            let base = self.base.as_mut().ok_or_else(|| {
                                                format!(
                                                    "non-ancestor diff at block {blk} requires --base image"
                                                )
                                            })?;
                                            base.read_block(blk, &mut blk_buf.0).map_err(|e| {
                                                format!("read base block {blk}: {e}")
                                            })?;
                                            writer.push_data_block(blk, &blk_buf.0)?;
                                        }
                                    }
                                }
                            }
                            NodeKind::Leaf16 => {
                                let t_ent = match t_leaf.as_deref() {
                                    Some(RadixNode::Leaf16(a)) => a[leaf_idx],
                                    None => Leaf16Entry::default(),
                                    _ => return Err("corrupt target Leaf16 node".to_string()),
                                };
                                let p_ent = match p_leaf.as_deref() {
                                    Some(RadixNode::Leaf16(a)) => a[leaf_idx],
                                    None => Leaf16Entry::default(),
                                    _ => return Err("corrupt parent Leaf16 node".to_string()),
                                };
                                if t_ent == p_ent && !has_ov_unit {
                                    skipped_units += 1;
                                    continue;
                                }
                                for sub in 0..(unit_blk_end - unit_blk_start) as usize {
                                    let blk = unit_blk_start + (sub as u64);
                                    if let Some(&is_tomb) = overlay.and_then(|m| m.get(&blk)) {
                                        if is_tomb {
                                            writer.push_tombstone_block(blk)?;
                                        } else {
                                            load_overlay(blk, &mut blk_buf.0)
                                                .map_err(|e| format!("load overlay block {blk}: {e}"))?;
                                            writer.push_data_block(blk, &blk_buf.0)?;
                                        }
                                        continue;
                                    }
                                    let t_ref = leaf16_sub_ref(t_ent, sub).map_err(|e| {
                                        format!("decode target leaf16 block {blk}: {e}")
                                    })?;
                                    let p_ref = leaf16_sub_ref(p_ent, sub).map_err(|e| {
                                        format!("decode parent leaf16 block {blk}: {e}")
                                    })?;
                                    if t_ref == p_ref {
                                        continue;
                                    }
                                    match t_ref {
                                        SubBlockRef::Seg { seg_id, byte_off } => {
                                            self.segments
                                                .read_seg_pages(seg_id, byte_off, &mut blk_buf.0)
                                                .map_err(|e| {
                                                    format!("read segment {seg_id} block {blk}: {e}")
                                                })?;
                                            writer.push_data_block(blk, &blk_buf.0)?;
                                        }
                                        SubBlockRef::Tombstone => {
                                            writer.push_tombstone_block(blk)?;
                                        }
                                        SubBlockRef::Unalloc => {
                                            let base = self.base.as_mut().ok_or_else(|| {
                                                format!(
                                                    "non-ancestor diff at block {blk} requires --base image"
                                                )
                                            })?;
                                            base.read_block(blk, &mut blk_buf.0).map_err(|e| {
                                                format!("read base block {blk}: {e}")
                                            })?;
                                            writer.push_data_block(blk, &blk_buf.0)?;
                                        }
                                    }
                                }
                            }
                            NodeKind::L1 => return Err("unexpected L1 kind as leaf".to_string()),
                        }
                    }
                }
            }

            let summary = writer.finish(
                flags,
                self.hdr.disk_bytes,
                source_snap_id,
                parent_snap_id,
                self.hdr.base_sha256,
            )?;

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
                    "rename KC3DLT01 delta '{}': {}",
                    dst_path.display(),
                    io::Error::last_os_error()
                ));
            }
            sync_dir_fd(parent_fd.as_raw_fd())
                .map_err(|e| format!("sync KC3DLT01 export dir: {e}"))?;

            Ok(DeltaExportStats {
                source_snap_id,
                parent_snap_id,
                disk_bytes: self.hdr.disk_bytes,
                extent_count: summary.extent_count,
                data_blocks: summary.data_blocks,
                tombstone_blocks: summary.tombstone_blocks,
                bytes_written: summary.bytes_written,
                subtrees_skipped_l0: skipped_l0,
                subtrees_skipped_l1: skipped_l1,
                units_skipped: skipped_units,
                base_sha256: self.hdr.base_sha256,
                stream_sha256: summary.stream_sha256,
                file_sha256: summary.file_sha256,
            })
        })();

        if res.is_err() {
            drop(out_file);
            unsafe {
                libc::unlinkat(parent_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
            }
        }
        res
    }

    /// Imports a verified `KC3DLT01` logical delta onto `parent_snap_id` in this destination
    /// arena, failing closed on any base-image digest mismatch or SHA-256 integrity error.
    ///
    /// When this arena is encrypted (`tenant` or `strict`), every logical block is freshly
    /// encrypted under this arena's own AES-256-XTS key and local segment/page tweaks.
    pub fn import_delta(
        &mut self,
        delta_path: &Path,
        parent_snap_id: u64,
    ) -> Result<DeltaImportStats, String> {
        if self.read_only {
            return Err("cannot import KC3DLT01 delta into read-only KIDOCOW3 arena".to_string());
        }
        let _ = self
            .l0_for_snap(parent_snap_id)
            .map_err(|e| format!("resolve destination parent snapshot {parent_snap_id}: {e}"))?;

        let (file, file_len) = open_regular_nofollow(delta_path, false, false, "KC3DLT01 delta")?;
        let VerifiedDelta {
            hdr,
            runs,
            stream_sha256,
            blk_commit: expected_blk_commit,
        } = verify_and_index_delta(&file, file_len)?;

        if hdr.disk_bytes != self.hdr.disk_bytes {
            return Err(format!(
                "KC3DLT01 disk_bytes {} does not match destination arena {}",
                hdr.disk_bytes, self.hdr.disk_bytes
            ));
        }
        if hdr.has_sparse_base_hash() != self.hdr.has_sparse_base_hash() {
            return Err(
                "KC3DLT01 base digest mode disagrees with destination arena header".to_string(),
            );
        }
        if !constant_time_eq32(&hdr.base_sha256, &self.hdr.base_sha256) {
            return Err(
                "KC3DLT01 base_sha256 does not match destination arena base image".to_string(),
            );
        }
        if hdr.parent_snap_id != 0 && parent_snap_id == 0 {
            return Err(format!(
                "KC3DLT01 incremental delta requires non-zero destination parent snapshot (delta parent_snap_id={})",
                hdr.parent_snap_id
            ));
        }

        let total_entries_u64 = hdr
            .data_block_count
            .checked_add(hdr.tombstone_block_count)
            .ok_or_else(|| "KC3DLT01 entry count overflows u64".to_string())?;
        if total_entries_u64 > MAX_DELTA_IMPORT_ENTRIES {
            return Err(format!(
                "KC3DLT01 entry count {total_entries_u64} exceeds safety limit {MAX_DELTA_IMPORT_ENTRIES}"
            ));
        }
        let runs_entries = runs
            .iter()
            .try_fold(0u64, |acc, r| acc.checked_add(r.block_count))
            .ok_or_else(|| "KC3DLT01 run block count overflow".to_string())?;
        if runs_entries != total_entries_u64 {
            return Err(format!(
                "KC3DLT01 run entry sum {runs_entries} does not match header count {total_entries_u64}"
            ));
        }
        let total_entries = usize::try_from(total_entries_u64)
            .map_err(|_| "KC3DLT01 entry count overflows usize".to_string())?;
        let mut sorted_entries: Vec<(u64, bool)> = Vec::with_capacity(total_entries);
        for run in &runs {
            let is_tomb = run.kind == DELTA_KIND_TOMBSTONE;
            for i in 0..run.block_count {
                sorted_entries.push((run.start_block + i, is_tomb));
            }
        }

        // Re-hash every block loaded during Pass 2 and compare against Pass 1's commitment
        // so concurrent TOCTOU edits (including ABA flips) cannot commit corrupt data.
        let mut block_map: BTreeMap<u64, u64> = BTreeMap::new();
        for run in &runs {
            if run.kind == DELTA_KIND_DATA {
                for i in 0..run.block_count {
                    block_map.insert(
                        run.start_block + i,
                        run.payload_file_off + i * COW_BLOCK_SIZE,
                    );
                }
            }
        }

        let mut verify_blocks: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
        let snap_id = self.commit_streaming_sync(parent_snap_id, &sorted_entries, |blk, dst| {
            let Some(&off) = block_map.get(&blk) else {
                return Err(CowError::InvalidFormat);
            };
            read_exact_at_retry(&file, off, dst)?;
            verify_blocks.insert(blk, Sha256::digest(dst));
            Ok(())
        })?;

        let mut pass2_commit = Sha256::new();
        for (&blk, digest) in &verify_blocks {
            pass2_commit.update(&blk.to_le_bytes());
            pass2_commit.update(digest);
        }
        let actual_blk_commit = pass2_commit.finalize();
        if verify_blocks.len() as u64 != hdr.data_block_count
            || !constant_time_eq32(&actual_blk_commit, &expected_blk_commit)
        {
            let _ = self.delete_snapshot(snap_id);
            return Err("KC3DLT01 delta changed concurrently during import".to_string());
        }

        Ok(DeltaImportStats {
            snap_id,
            parent_snap_id,
            disk_bytes: hdr.disk_bytes,
            extent_count: hdr.extent_count,
            data_blocks: hdr.data_block_count,
            tombstone_blocks: hdr.tombstone_block_count,
            base_sha256: hdr.base_sha256,
            stream_sha256,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::cow_io::IsolationProfile;
    use crate::cow3::cli::run_cow3_cli;
    use crate::cow3::config::Cow3Config;
    use crate::cow3::disk::{generate_strict_key_file, Cow3Disk};

    fn unique_delta_tmp(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "kido-cow3-delta-{tag}-{}-{nanos}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_base(path: &Path, size: usize) -> Vec<u8> {
        let mut data = vec![0u8; size];
        for (i, b) in data.iter_mut().enumerate() {
            *b = ((i / 4096) as u8).wrapping_mul(29).wrapping_add((i % 241) as u8);
        }
        std::fs::write(path, &data).unwrap();
        data
    }

    #[test]
    fn kc3dlt01_encrypted_cross_node_xts_rekey_and_incremental_skip() {
        let dir = unique_delta_tmp("xts-rekey");
        let base_path = dir.join("base.img");
        // 8 MiB spans multiple L1 subtrees in 4 KiB layout (1 L1 = 256 leaves * 256 * 4K? wait:
        // 256 leaves * 8 entries = 2048 blocks = 8 MiB; use 12 MiB to span >1 L1 subtree!).
        let disk_size = 12 * 1024 * 1024usize;
        let base_data = write_base(&base_path, disk_size);

        let key_a = [0x11u8; 32];
        let key_b = [0x99u8; 32];

        let mut cfg_src = Cow3Config::layout_4k();
        cfg_src.isolation = IsolationProfile::Strict;
        cfg_src.sync_on_commit = false;
        let mut cfg_dst = cfg_src.clone();
        cfg_dst.isolation = IsolationProfile::Strict;

        let src_dir = dir.join("node-a-arena");
        let dst_dir = dir.join("node-b-arena");
        let src_arena = Cow3Arena::create(&src_dir, &base_path, cfg_src, Some(key_a)).unwrap();
        let mut src_disk = Cow3Disk::from_arena(src_arena, None, false).unwrap();

        // Snapshot 1: write across multiple regions in L0/L1.
        let mut expected_s1 = base_data.clone();
        let writes_s1: &[(usize, u8)] = &[
            (0, 0xA1),
            (4096, 0xA2),
            (4 * 1024 * 1024, 0xA3),
            (9 * 1024 * 1024, 0xA4),
        ];
        for &(off, fill) in writes_s1 {
            let buf = vec![fill; 4096];
            src_disk.write_at(off as u64, &buf).unwrap();
            expected_s1[off..off + 4096].fill(fill);
        }
        let s1 = src_disk.commit_snapshot().unwrap();

        // Snapshot 2: small incremental change + tombstone (zeroing non-zero base block).
        let mut expected_s2 = expected_s1.clone();
        let inc_off = 9 * 1024 * 1024 + 8192;
        let inc_buf = vec![0xB7u8; 4096];
        src_disk.write_at(inc_off as u64, &inc_buf).unwrap();
        expected_s2[inc_off..inc_off + 4096].fill(0xB7);

        let tomb_off = 4 * 1024 * 1024;
        src_disk.discard_range(tomb_off as u64, 4096).unwrap();
        expected_s2[tomb_off..tomb_off + 4096].fill(0x00);
        let s2 = src_disk.commit_snapshot().unwrap();

        // Export delta 1 (base 0 -> s1) and incremental delta 2 (s1 -> s2).
        let delta1_path = dir.join("d1.kc3d");
        let delta2_path = dir.join("d2.kc3d");
        let st1 = src_disk.arena_mut().export_delta(s1, 0, &delta1_path).unwrap();
        assert_eq!(st1.data_blocks, 4);
        assert_eq!(st1.tombstone_blocks, 0);

        let st2 = src_disk.arena_mut().export_delta(s2, s1, &delta2_path).unwrap();
        assert_eq!(st2.data_blocks, 1);
        assert_eq!(st2.tombstone_blocks, 1);
        // Unchanged L1 subtrees (e.g. offset 0 subtree) MUST be skipped in O(1).
        assert!(
            st2.subtrees_skipped_l0 > 0 || st2.subtrees_skipped_l1 > 0,
            "expected O(1) radix subtree skips, got l0={} l1={} units={}",
            st2.subtrees_skipped_l0,
            st2.subtrees_skipped_l1,
            st2.units_skipped
        );

        let (inspected, inspected_sha, _) = inspect_delta_file(&delta2_path).unwrap();
        assert_eq!(inspected.data_block_count, 1);
        assert_eq!(inspected.tombstone_block_count, 1);
        assert_eq!(inspected.disk_bytes, disk_size as u64);
        assert_eq!(inspected_sha, st2.stream_sha256);

        // Import onto destination node encrypted with completely distinct XTS key B.
        let mut dst_arena =
            Cow3Arena::create(&dst_dir, &base_path, cfg_dst, Some(key_b)).unwrap();
        let imp1 = dst_arena.import_delta(&delta1_path, 0).unwrap();
        assert_eq!(imp1.data_blocks, 4);
        assert_eq!(imp1.tombstone_blocks, 0);

        let imp2 = dst_arena.import_delta(&delta2_path, imp1.snap_id).unwrap();
        assert_eq!(imp2.data_blocks, 1);
        assert_eq!(imp2.tombstone_blocks, 1);

        // Verify decrypted logical contents match bit-for-bit at both snapshots.
        let mut got_s1 = vec![0u8; disk_size];
        dst_arena.read_snapshot_range(imp1.snap_id, 0, &mut got_s1).unwrap();
        assert_eq!(got_s1, expected_s1);

        let mut got_s2 = vec![0u8; disk_size];
        dst_arena.read_snapshot_range(imp2.snap_id, 0, &mut got_s2).unwrap();
        assert_eq!(got_s2, expected_s2);

        // Verify raw encrypted segment bytes on node A and node B differ (distinct XTS keys).
        let read_first_seg = |arena_dir: &Path| -> Vec<u8> {
            let mut entries: Vec<_> = std::fs::read_dir(arena_dir.join("segs"))
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| p.is_file())
                .collect();
            entries.sort();
            assert!(!entries.is_empty(), "expected at least one segment file");
            std::fs::read(&entries[0]).unwrap()
        };
        let src_seg = read_first_seg(&src_dir);
        let dst_seg = read_first_seg(&dst_dir);
        assert_ne!(src_seg, dst_seg);

        // Verify destination arena cannot be decrypted with source key A.
        assert!(Cow3Arena::open(&dst_dir, &base_path, None, false, Some(key_a)).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kc3dlt01_leaf16_subcluster_and_live_overlay_export() {
        let dir = unique_delta_tmp("leaf16-live");
        let base_path = dir.join("base.img");
        let disk_size = 2 * 1024 * 1024usize;
        let base_data = write_base(&base_path, disk_size);

        let mut cfg = Cow3Config::layout_64k_sub4k();
        cfg.sync_on_commit = false;
        let src_arena = Cow3Arena::create(&dir.join("src"), &base_path, cfg.clone(), None).unwrap();
        let mut src_disk = Cow3Disk::from_arena(src_arena, None, false).unwrap();

        let off_a = 65_536 + 3 * 4096;
        let off_b = 65_536 + 12 * 4096;
        let off_tomb = 2 * 65_536 + 5 * 4096;

        src_disk.write_at(off_a as u64, &vec![0x5Au8; 4096]).unwrap();
        let s1 = src_disk.commit_snapshot().unwrap();

        // Uncommitted live overlay writes + discard (not yet committed to arena).
        src_disk.write_at(off_b as u64, &vec![0xC3u8; 4096]).unwrap();
        src_disk.discard_range(off_tomb as u64, 4096).unwrap();

        let live_delta = dir.join("live.kc3d");
        let stats = src_disk.export_delta_live(0, &live_delta).unwrap();
        assert_eq!(stats.data_blocks, 2);
        assert_eq!(stats.tombstone_blocks, 1);

        // Exporting live delta must not commit a new snapshot into source arena.
        assert_eq!(src_disk.arena().latest_snap_id(), s1);

        // Import into a 4 KiB-layout destination arena (cross-geometry logical portability!).
        let mut dst_cfg = Cow3Config::layout_4k();
        dst_cfg.sync_on_commit = false;
        let mut dst_arena =
            Cow3Arena::create(&dir.join("dst"), &base_path, dst_cfg, None).unwrap();
        let imp = dst_arena.import_delta(&live_delta, 0).unwrap();
        assert_eq!(imp.data_blocks, 2);
        assert_eq!(imp.tombstone_blocks, 1);

        let mut expected = base_data;
        expected[off_a..off_a + 4096].fill(0x5A);
        expected[off_b..off_b + 4096].fill(0xC3);
        expected[off_tomb..off_tomb + 4096].fill(0x00);

        let mut got = vec![0u8; disk_size];
        dst_arena.read_snapshot_range(imp.snap_id, 0, &mut got).unwrap();
        assert_eq!(got, expected);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kc3dlt01_corruption_and_base_mismatch_rejected() {
        let dir = unique_delta_tmp("corrupt");
        let base_path = dir.join("base.img");
        let other_base = dir.join("other-base.img");
        let disk_size = 512 * 1024usize;
        let _ = write_base(&base_path, disk_size);
        std::fs::write(&other_base, vec![0x77u8; disk_size]).unwrap();

        let mut cfg = Cow3Config::layout_4k();
        cfg.sync_on_commit = false;
        let src_arena = Cow3Arena::create(&dir.join("src"), &base_path, cfg.clone(), None).unwrap();
        let mut src_disk = Cow3Disk::from_arena(src_arena, None, false).unwrap();
        src_disk.write_at(4096, &vec![0xE5u8; 4096]).unwrap();
        let s1 = src_disk.commit_snapshot().unwrap();

        let good_delta = dir.join("good.kc3d");
        src_disk.arena_mut().export_delta(s1, 0, &good_delta).unwrap();
        let good_bytes = std::fs::read(&good_delta).unwrap();

        let mut dst_arena =
            Cow3Arena::create(&dir.join("dst"), &base_path, cfg.clone(), None).unwrap();

        // 1. Flipped byte in header -> CRC32C rejection.
        let mut bad_hdr = good_bytes.clone();
        bad_hdr[24] ^= 0x01;
        let p_hdr = dir.join("bad-hdr.kc3d");
        std::fs::write(&p_hdr, &bad_hdr).unwrap();
        assert!(dst_arena.import_delta(&p_hdr, 0).is_err());

        // 2. Flipped byte in payload -> extent CRC / body SHA-256 rejection.
        let mut bad_pay = good_bytes.clone();
        let mid = DELTA_HDR_BYTES + DELTA_EXT_HDR_BYTES + 128;
        bad_pay[mid] ^= 0x80;
        let p_pay = dir.join("bad-pay.kc3d");
        std::fs::write(&p_pay, &bad_pay).unwrap();
        assert!(dst_arena.import_delta(&p_pay, 0).is_err());

        // 3. Flipped byte in trailer -> trailer magic / stream SHA-256 rejection.
        let mut bad_trl = good_bytes.clone();
        let last = bad_trl.len() - 1;
        bad_trl[last] ^= 0x01;
        let p_trl = dir.join("bad-trl.kc3d");
        std::fs::write(&p_trl, &bad_trl).unwrap();
        assert!(dst_arena.import_delta(&p_trl, 0).is_err());

        // 4. Truncated delta file rejected.
        let p_trunc = dir.join("trunc.kc3d");
        std::fs::write(&p_trunc, &good_bytes[..good_bytes.len() - 16]).unwrap();
        assert!(dst_arena.import_delta(&p_trunc, 0).is_err());

        // 5. Trailing garbage bytes rejected.
        let mut with_trail = good_bytes.clone();
        with_trail.extend_from_slice(&[0u8; 8]);
        let p_trail = dir.join("trail.kc3d");
        std::fs::write(&p_trail, &with_trail).unwrap();
        assert!(dst_arena.import_delta(&p_trail, 0).is_err());

        // 6. Wrong base_sha256 rejected fail-closed.
        let mut wrong_base_arena =
            Cow3Arena::create(&dir.join("wrong-base"), &other_base, cfg, None).unwrap();
        let err = wrong_base_arena.import_delta(&good_delta, 0).unwrap_err();
        assert!(err.contains("base_sha256"), "unexpected err: {err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kc3dlt01_cli_export_and_import_roundtrip() {
        let dir = unique_delta_tmp("cli");
        let base_path = dir.join("base.img");
        let disk_size = 256 * 1024usize;
        let mut expected = write_base(&base_path, disk_size);

        let key_a_path = dir.join("key-a.bin");
        let key_b_path = dir.join("key-b.bin");
        let key_a = generate_strict_key_file(&key_a_path).unwrap();
        let key_b = generate_strict_key_file(&key_b_path).unwrap();

        let mut cfg = Cow3Config::layout_4k();
        cfg.isolation = IsolationProfile::Strict;
        cfg.sync_on_commit = false;

        let src_dir = dir.join("src-arena");
        let dst_dir = dir.join("dst-arena");
        let src_arena =
            Cow3Arena::create(&src_dir, &base_path, cfg.clone(), Some(key_a.0)).unwrap();
        let mut src_disk = Cow3Disk::from_arena(src_arena, None, false).unwrap();
        src_disk.write_at(8192, &vec![0x42u8; 4096]).unwrap();
        expected[8192..12288].fill(0x42);
        let s1 = src_disk.commit_snapshot().unwrap();
        drop(src_disk);

        let _ = Cow3Arena::create(&dst_dir, &base_path, cfg, Some(key_b.0)).unwrap();

        let delta_path = dir.join("cli.kc3d");
        let desc_path = dir.join("imported.cow3");

        run_cow3_cli(&[
            "export-delta".to_string(),
            "--arena".to_string(),
            src_dir.to_string_lossy().to_string(),
            "--base".to_string(),
            base_path.to_string_lossy().to_string(),
            "--snap-id".to_string(),
            s1.to_string(),
            "--out".to_string(),
            delta_path.to_string_lossy().to_string(),
            "--key-file".to_string(),
            key_a_path.to_string_lossy().to_string(),
            "--json".to_string(),
        ])
        .unwrap();

        run_cow3_cli(&[
            "import-delta".to_string(),
            "--arena".to_string(),
            dst_dir.to_string_lossy().to_string(),
            "--base".to_string(),
            base_path.to_string_lossy().to_string(),
            "--delta".to_string(),
            delta_path.to_string_lossy().to_string(),
            "--key-file".to_string(),
            key_b_path.to_string_lossy().to_string(),
            "--desc-out".to_string(),
            desc_path.to_string_lossy().to_string(),
            "--json".to_string(),
        ])
        .unwrap();

        assert!(desc_path.is_file());
        let mut reopened = Cow3Arena::open(&dst_dir, &base_path, None, false, Some(key_b.0)).unwrap();
        let tip = reopened.latest_snap_id();
        let mut got = vec![0u8; disk_size];
        reopened.read_snapshot_range(tip, 0, &mut got).unwrap();
        assert_eq!(got, expected);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kc3dlt01_rejects_excessive_tombstone_and_extent_counts_before_allocation() {
        let dir = unique_delta_tmp("cap");
        let base_path = dir.join("base.img");
        let disk_size = 64 * 1024usize;
        let base_data = write_base(&base_path, disk_size);
        let base_sha = Sha256::digest(&base_data);

        // 1. Header declaring more than MAX_DELTA_IMPORT_ENTRIES fails decode immediately.
        let huge_hdr = DeltaHeader {
            flags: 0,
            block_bytes: COW_BLOCK_SIZE as u32,
            disk_bytes: (MAX_DELTA_IMPORT_ENTRIES + 8) * COW_BLOCK_SIZE,
            source_snap_id: 1,
            parent_snap_id: 0,
            extent_count: 1,
            data_block_count: 0,
            tombstone_block_count: MAX_DELTA_IMPORT_ENTRIES + 1,
            base_sha256: base_sha,
            body_sha256: [0u8; 32],
        };
        let encoded = huge_hdr.encode();
        let err = DeltaHeader::decode(&encoded).expect_err("oversized tombstone count must fail");
        assert!(err.contains("exceeds safety limit"), "unexpected error: {err}");

        // 2. Overflowing data_block_count + tombstone_block_count fails decode.
        let ovf_hdr = DeltaHeader {
            data_block_count: u64::MAX,
            tombstone_block_count: 1,
            ..huge_hdr
        };
        assert!(DeltaHeader::decode(&ovf_hdr.encode()).is_err());

        // 3. extent_count > total_blocks fails decode immediately (since each extent >= 1 block).
        let excess_ext_hdr = DeltaHeader {
            flags: 0,
            block_bytes: COW_BLOCK_SIZE as u32,
            disk_bytes: disk_size as u64,
            source_snap_id: 1,
            parent_snap_id: 0,
            extent_count: 5,
            data_block_count: 1,
            tombstone_block_count: 1,
            base_sha256: base_sha,
            body_sha256: [0u8; 32],
        };
        let ext_err = DeltaHeader::decode(&excess_ext_hdr.encode())
            .expect_err("extent_count > total_blocks must fail decode");
        assert!(
            ext_err.contains("exceeds total_blocks"),
            "unexpected decode error: {ext_err}"
        );

        // 4. File with valid non-zero base_sha256 and trailer whose extent_count <= total_blocks
        //    but > physical body capacity hits the max_file_extents check before Vec allocation.
        let mut cfg = Cow3Config::layout_4k();
        cfg.sync_on_commit = false;
        let dst_dir = dir.join("dst");
        let mut dst_arena = Cow3Arena::create(&dst_dir, &base_path, cfg, None).unwrap();
        let bad_delta = dir.join("inflated-extents.kc3d");
        let empty_body_hash = Sha256::digest(DELTA_BODY_DOMAIN);
        let inflated = DeltaHeader {
            flags: 0,
            block_bytes: COW_BLOCK_SIZE as u32,
            disk_bytes: disk_size as u64,
            source_snap_id: 1,
            parent_snap_id: 0,
            extent_count: 10,
            data_block_count: 0,
            tombstone_block_count: 10,
            base_sha256: base_sha,
            body_sha256: empty_body_hash,
        };
        let mut raw_bytes = Vec::with_capacity(DELTA_HDR_BYTES + DELTA_TRAILER_BYTES);
        let hdr_raw = inflated.encode();
        raw_bytes.extend_from_slice(&hdr_raw);
        let stream_sha = compute_stream_sha256(&hdr_raw, &empty_body_hash);
        raw_bytes.extend_from_slice(&stream_sha);
        raw_bytes.resize(DELTA_HDR_BYTES + DELTA_TRAILER_BYTES, 0);
        std::fs::write(&bad_delta, &raw_bytes).unwrap();
        let imp_err = dst_arena
            .import_delta(&bad_delta, 0)
            .expect_err("inflated extent_count must fail closed");
        assert!(
            imp_err.contains("exceeds physical file capacity"),
            "unexpected import_delta error: {imp_err}"
        );

        // 5. In-flight extent loop rejects seen_tomb exceeding hdr.tombstone_block_count before EOF.
        let inflight_delta = dir.join("inflight-overflow.kc3d");
        let mut body = Vec::new();
        body.extend_from_slice(&encode_extent_hdr(DELTA_KIND_TOMBSTONE, 0, 2));
        body.extend_from_slice(&encode_extent_hdr(DELTA_KIND_TOMBSTONE, 2, 2));
        let mut bh = Sha256::new();
        bh.update(DELTA_BODY_DOMAIN);
        bh.update(&body);
        let bsha = bh.finalize();
        let inflight_hdr = DeltaHeader {
            flags: 0,
            block_bytes: COW_BLOCK_SIZE as u32,
            disk_bytes: disk_size as u64,
            source_snap_id: 1,
            parent_snap_id: 0,
            extent_count: 2,
            data_block_count: 0,
            tombstone_block_count: 2,
            base_sha256: base_sha,
            body_sha256: bsha,
        };
        let ih_raw = inflight_hdr.encode();
        let mut i_bytes = Vec::new();
        i_bytes.extend_from_slice(&ih_raw);
        i_bytes.extend_from_slice(&body);
        i_bytes.extend_from_slice(&compute_stream_sha256(&ih_raw, &bsha));
        i_bytes.resize(DELTA_HDR_BYTES + body.len() + DELTA_TRAILER_BYTES, 0);
        std::fs::write(&inflight_delta, &i_bytes).unwrap();
        let if_err = dst_arena
            .import_delta(&inflight_delta, 0)
            .expect_err("in-flight tombstone overrun must fail inside extent loop");
        assert!(
            if_err.contains("exceeded header limit"),
            "unexpected in-flight error: {if_err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kc3dlt01_import_rejects_incremental_delta_onto_parent_zero() {
        let dir = std::env::temp_dir().join(format!(
            "kido-cow3-delta-reject-inc-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let base_path = dir.join("base.img");
        std::fs::write(&base_path, vec![0x22u8; 64 * 1024]).unwrap();

        let src_dir = dir.join("src");
        let dst_dir = dir.join("dst");
        let cfg = Cow3Config::layout_4k();
        let src_arena = Cow3Arena::create(&src_dir, &base_path, cfg.clone(), None).unwrap();
        let mut src_disk = Cow3Disk::from_arena(src_arena, None, false).unwrap();
        src_disk.write_at(0, &[0xAAu8; 4096]).unwrap();
        let s1 = src_disk.commit_snapshot().unwrap();
        src_disk.write_at(4096, &[0xBBu8; 4096]).unwrap();
        let s2 = src_disk.commit_snapshot().unwrap();

        let inc_path = dir.join("inc.kc3d");
        let stats = src_disk.export_delta_snapshot(s2, s1, &inc_path).unwrap();
        assert_eq!(stats.parent_snap_id, s1);

        let mut dst_arena = Cow3Arena::create(&dst_dir, &base_path, cfg, None).unwrap();
        let err = dst_arena
            .import_delta(&inc_path, 0)
            .expect_err("importing incremental delta onto parent 0 must fail closed");
        assert!(
            err.contains("requires non-zero destination parent snapshot"),
            "unexpected error: {err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
