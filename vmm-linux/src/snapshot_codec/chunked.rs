//! Self-describing, fail-closed `KLSN0001` chunked sparse-LZ4 RAM archive format.
//!
//! Binary layout:
//! 1. `KlsnHeader` (72 bytes, magic `"KLSN0001"`, version `1`, self-checked via `header_crc32c`).
//! 2. Contiguous `KlsnDirEntry` array (`num_chunks * 24` bytes; no untrusted file-offset pointers).
//! 3. Optional state blob (`state_stored_len` bytes, Raw or LZ4 block).
//! 4. Contiguous RAM chunk records (`0..num_chunks` in ascending chunk index order).
//!
//! Each non-zero chunk record stores `[page_bitmap | payload]` where `payload` is either
//! raw packed non-zero pages (`CHUNK_CODEC_RAW`) or an LZ4 block of those pages (`CHUNK_CODEC_LZ4`).
//! Full-archive `raw_data_crc32c` and `payload_crc32c` are exact Castagnoli CRC32C checksums
//! combined across parallel workers via GF(2) `crc32c_combine`.

use crate::snapshot_codec::crc32c_combine::{crc32c, crc32c_combine, crc32c_update};
use crate::snapshot_codec::lz4_block::{
    compress_if_smaller_with_scratch, decompress_into, max_compressed_len, Lz4Scratch,
};
use crate::snapshot_codec::policy::{MAX_CHUNK_BYTES, MIN_CHUNK_BYTES};
use crate::snapshot_codec::zero_scan::is_all_zero;

/// Archive magic bytes (`"KLSN0001"`).
pub const KLSN_MAGIC: [u8; 8] = *b"KLSN0001";
/// Archive format version.
pub const KLSN_VERSION: u32 = 1;
/// Fixed header byte size.
pub const KLSN_HEADER_BYTES: usize = 72;
/// Fixed directory entry byte size.
pub const KLSN_DIR_ENTRY_BYTES: usize = 24;

/// Flag indicating an embedded state blob (`state.bin` / `KIDOSNP1`) is present.
pub const KLSN_FLAG_HAS_STATE: u32 = 1 << 0;
const KLSN_KNOWN_FLAGS_MASK: u32 = KLSN_FLAG_HAS_STATE;

/// Minimum supported guest/host page size (`4 KiB`).
pub const MIN_PAGE_SIZE: usize = 4096;
/// Maximum supported guest/host page size (`64 KiB`).
pub const MAX_PAGE_SIZE: usize = 65_536;
/// Maximum pages per chunk (`16 MiB / 4 KiB = 4096`, always fits in `u16`).
pub const MAX_CHUNK_PAGES: usize = MAX_CHUNK_BYTES / MIN_PAGE_SIZE;
/// Hard anti-OOM ceiling on chunk count (`262,144` chunks -> `512 GiB` @ 2 MiB, `1 TiB` @ 4 MiB).
pub const MAX_CHUNKS: u32 = 262_144;
/// Hard ceiling on logical guest RAM size (`1 TiB`).
pub const MAX_ARCHIVE_RAM_BYTES: u64 = 1u64 << 40;
/// Hard ceiling on embedded state blob (`16 MiB + 20`, matching `snapshot.rs` header + payload).
pub const MAX_STATE_BYTES: usize = 16 * 1024 * 1024 + 20;

/// Chunk codec: all pages in chunk are zero (zero bytes stored).
pub const CHUNK_CODEC_ZERO: u8 = 0;
/// Chunk codec: `[bitmap | raw non-zero pages]`.
pub const CHUNK_CODEC_RAW: u8 = 1;
/// Chunk codec: `[bitmap | LZ4-compressed non-zero pages]`.
pub const CHUNK_CODEC_LZ4: u8 = 2;

/// State blob codec: uncompressed raw bytes.
pub const STATE_CODEC_RAW: u32 = 0;
/// State blob codec: LZ4 raw block.
pub const STATE_CODEC_LZ4: u32 = 1;

/// Parsed 72-byte `KLSN0001` archive header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KlsnHeader {
    pub flags: u32,
    pub page_size: u32,
    pub chunk_pages: u32,
    pub num_chunks: u32,
    pub state_codec: u32,
    pub ram_size: u64,
    pub state_uncompressed_len: u32,
    pub state_stored_len: u32,
    pub state_uncompressed_crc32c: u32,
    pub raw_data_crc32c: u32,
    pub payload_crc32c: u32,
}

impl KlsnHeader {
    #[inline]
    pub fn has_state(&self) -> bool {
        (self.flags & KLSN_FLAG_HAS_STATE) != 0
    }

    #[inline]
    pub fn chunk_bytes(&self) -> usize {
        (self.chunk_pages as usize) * (self.page_size as usize)
    }

    #[inline]
    pub fn dir_bytes(&self) -> usize {
        (self.num_chunks as usize) * KLSN_DIR_ENTRY_BYTES
    }

    #[inline]
    pub fn state_offset(&self) -> u64 {
        (KLSN_HEADER_BYTES as u64) + (self.dir_bytes() as u64)
    }

    #[inline]
    pub fn chunks_offset(&self) -> u64 {
        self.state_offset() + u64::from(self.state_stored_len)
    }

    /// Validates all header invariants with checked arithmetic.
    pub fn validate(&self) -> Result<(), String> {
        if (self.flags & !KLSN_KNOWN_FLAGS_MASK) != 0 {
            return Err(format!("unknown KLSN0001 flags {:#x}", self.flags));
        }
        let page = self.page_size as usize;
        if !(MIN_PAGE_SIZE..=MAX_PAGE_SIZE).contains(&page) || !page.is_power_of_two() {
            return Err(format!("invalid KLSN0001 page_size {}", self.page_size));
        }
        if self.ram_size == 0
            || self.ram_size > MAX_ARCHIVE_RAM_BYTES
            || !self.ram_size.is_multiple_of(u64::from(self.page_size))
        {
            return Err(format!(
                "invalid KLSN0001 ram_size {:#x} for page_size {}",
                self.ram_size, self.page_size
            ));
        }
        let cp = self.chunk_pages as usize;
        if cp == 0 || cp > MAX_CHUNK_PAGES || !cp.is_power_of_two() {
            return Err(format!("invalid KLSN0001 chunk_pages {}", self.chunk_pages));
        }
        let chunk_bytes = cp
            .checked_mul(page)
            .ok_or_else(|| "KLSN0001 chunk_bytes overflow".to_string())?;
        if !(MIN_CHUNK_BYTES..=MAX_CHUNK_BYTES).contains(&chunk_bytes) {
            return Err(format!(
                "KLSN0001 chunk_bytes {chunk_bytes} out of range ({MIN_CHUNK_BYTES}..={MAX_CHUNK_BYTES})"
            ));
        }
        let total_pages = self.ram_size / u64::from(self.page_size);
        let expected_chunks = total_pages.div_ceil(u64::from(self.chunk_pages));
        if expected_chunks == 0
            || expected_chunks > u64::from(MAX_CHUNKS)
            || u64::from(self.num_chunks) != expected_chunks
        {
            return Err(format!(
                "KLSN0001 num_chunks {} disagrees with expected {expected_chunks}",
                self.num_chunks
            ));
        }

        if self.has_state() {
            let uncomp = self.state_uncompressed_len as usize;
            let stored = self.state_stored_len as usize;
            if uncomp == 0 || uncomp > MAX_STATE_BYTES {
                return Err(format!(
                    "KLSN0001 state_uncompressed_len {uncomp} out of bounds (1..={MAX_STATE_BYTES})"
                ));
            }
            match self.state_codec {
                STATE_CODEC_RAW => {
                    if stored != uncomp {
                        return Err("KLSN0001 raw state stored_len mismatch".to_string());
                    }
                }
                STATE_CODEC_LZ4 => {
                    let max_comp = max_compressed_len(uncomp)
                        .ok_or_else(|| "KLSN0001 state max_compressed_len overflow".to_string())?;
                    if stored == 0 || stored > max_comp {
                        return Err(format!(
                            "KLSN0001 LZ4 state stored_len {stored} out of bounds (1..={max_comp})"
                        ));
                    }
                }
                other => {
                    return Err(format!("unsupported KLSN0001 state_codec {other}"));
                }
            }
        } else if self.state_codec != STATE_CODEC_RAW
            || self.state_uncompressed_len != 0
            || self.state_stored_len != 0
            || self.state_uncompressed_crc32c != 0
        {
            return Err("KLSN0001 non-zero state metadata without HAS_STATE flag".to_string());
        }

        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; KLSN_HEADER_BYTES], String> {
        self.validate()?;
        let mut raw = [0u8; KLSN_HEADER_BYTES];
        raw[0..8].copy_from_slice(&KLSN_MAGIC);
        raw[8..12].copy_from_slice(&KLSN_VERSION.to_le_bytes());
        raw[12..16].copy_from_slice(&self.flags.to_le_bytes());
        raw[16..20].copy_from_slice(&self.page_size.to_le_bytes());
        raw[20..24].copy_from_slice(&self.chunk_pages.to_le_bytes());
        raw[24..28].copy_from_slice(&self.num_chunks.to_le_bytes());
        raw[28..32].copy_from_slice(&self.state_codec.to_le_bytes());
        raw[32..40].copy_from_slice(&self.ram_size.to_le_bytes());
        raw[40..44].copy_from_slice(&self.state_uncompressed_len.to_le_bytes());
        raw[44..48].copy_from_slice(&self.state_stored_len.to_le_bytes());
        raw[48..52].copy_from_slice(&self.state_uncompressed_crc32c.to_le_bytes());
        raw[52..56].copy_from_slice(&self.raw_data_crc32c.to_le_bytes());
        raw[56..60].copy_from_slice(&self.payload_crc32c.to_le_bytes());
        // Bytes 60..68 reserved zero.
        let hdr_crc = crc32c(&raw[0..68]);
        raw[68..72].copy_from_slice(&hdr_crc.to_le_bytes());
        Ok(raw)
    }

    pub fn decode(raw: &[u8; KLSN_HEADER_BYTES]) -> Result<Self, String> {
        if raw[0..8] != KLSN_MAGIC {
            return Err("invalid KLSN0001 archive magic".to_string());
        }
        let version = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        if version != KLSN_VERSION {
            return Err(format!("unsupported KLSN0001 version {version}"));
        }
        let expected_crc = u32::from_le_bytes(raw[68..72].try_into().unwrap());
        let actual_crc = crc32c(&raw[0..68]);
        if actual_crc != expected_crc {
            return Err(format!(
                "KLSN0001 header CRC32C mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"
            ));
        }
        if raw[60..68].iter().any(|&b| b != 0) {
            return Err("non-zero reserved bytes in KLSN0001 header".to_string());
        }

        let hdr = Self {
            flags: u32::from_le_bytes(raw[12..16].try_into().unwrap()),
            page_size: u32::from_le_bytes(raw[16..20].try_into().unwrap()),
            chunk_pages: u32::from_le_bytes(raw[20..24].try_into().unwrap()),
            num_chunks: u32::from_le_bytes(raw[24..28].try_into().unwrap()),
            state_codec: u32::from_le_bytes(raw[28..32].try_into().unwrap()),
            ram_size: u64::from_le_bytes(raw[32..40].try_into().unwrap()),
            state_uncompressed_len: u32::from_le_bytes(raw[40..44].try_into().unwrap()),
            state_stored_len: u32::from_le_bytes(raw[44..48].try_into().unwrap()),
            state_uncompressed_crc32c: u32::from_le_bytes(raw[48..52].try_into().unwrap()),
            raw_data_crc32c: u32::from_le_bytes(raw[52..56].try_into().unwrap()),
            payload_crc32c: u32::from_le_bytes(raw[56..60].try_into().unwrap()),
        };
        hdr.validate()?;
        Ok(hdr)
    }
}

/// Per-chunk 24-byte directory entry (strictly contiguous; carries no file offset).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KlsnDirEntry {
    pub codec: u8,
    pub present_pages: u16,
    pub bitmap_len: u32,
    pub stored_len: u32,
    pub raw_crc32c: u32,
    pub stored_crc32c: u32,
}

impl KlsnDirEntry {
    #[inline]
    pub const fn zero_chunk() -> Self {
        Self {
            codec: CHUNK_CODEC_ZERO,
            present_pages: 0,
            bitmap_len: 0,
            stored_len: 0,
            raw_crc32c: 0,
            stored_crc32c: 0,
        }
    }

    pub fn encode(&self) -> [u8; KLSN_DIR_ENTRY_BYTES] {
        let mut out = [0u8; KLSN_DIR_ENTRY_BYTES];
        out[0] = self.codec;
        out[1] = 0; // reserved flags
        out[2..4].copy_from_slice(&self.present_pages.to_le_bytes());
        out[4..8].copy_from_slice(&self.bitmap_len.to_le_bytes());
        out[8..12].copy_from_slice(&self.stored_len.to_le_bytes());
        out[12..16].copy_from_slice(&self.raw_crc32c.to_le_bytes());
        out[16..20].copy_from_slice(&self.stored_crc32c.to_le_bytes());
        // Bytes 20..24 reserved zero.
        out
    }
}

/// Validated contiguous chunk descriptor computed from `KlsnDirEntry` prefix sums.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedChunkPlan {
    pub entry: KlsnDirEntry,
    pub file_offset: u64,
    pub pages_in_chunk: usize,
}

/// Summary metrics returned by archive encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KlsnArchiveStats {
    pub ram_size: u64,
    pub page_size: u32,
    pub chunk_pages: u32,
    pub num_chunks: u32,
    pub nonzero_pages: u64,
    pub zero_chunks: u32,
    pub raw_chunks: u32,
    pub lz4_chunks: u32,
    pub archive_bytes: u64,
    pub raw_data_crc32c: u32,
    pub payload_crc32c: u32,
}

/// Resolves validated `(chunk_pages, num_chunks)` for `(ram_size, page_size, requested_chunk_bytes)`.
pub fn resolve_chunk_geometry(
    ram_size: u64,
    page_size: usize,
    requested_chunk_bytes: usize,
) -> Result<(u32, u32), String> {
    if !(MIN_PAGE_SIZE..=MAX_PAGE_SIZE).contains(&page_size) || !page_size.is_power_of_two() {
        return Err(format!("invalid page_size {page_size}"));
    }
    if ram_size == 0
        || ram_size > MAX_ARCHIVE_RAM_BYTES
        || !ram_size.is_multiple_of(page_size as u64)
    {
        return Err(format!(
            "ram_size {ram_size:#x} is not a valid non-zero multiple of page_size {page_size}"
        ));
    }
    let mut chunk_bytes = requested_chunk_bytes.clamp(MIN_CHUNK_BYTES.max(page_size), MAX_CHUNK_BYTES);
    if !chunk_bytes.is_power_of_two() {
        chunk_bytes = chunk_bytes
            .next_power_of_two()
            .clamp(MIN_CHUNK_BYTES.max(page_size), MAX_CHUNK_BYTES);
    }
    let total_pages = ram_size / (page_size as u64);
    while total_pages.div_ceil((chunk_bytes / page_size) as u64) > u64::from(MAX_CHUNKS) {
        if chunk_bytes >= MAX_CHUNK_BYTES {
            return Err(format!(
                "ram_size {ram_size:#x} exceeds maximum KLSN0001 chunk capacity"
            ));
        }
        chunk_bytes *= 2;
    }
    let chunk_pages = (chunk_bytes / page_size) as u32;
    let num_chunks = total_pages.div_ceil(u64::from(chunk_pages));
    let num_chunks_u32 =
        u32::try_from(num_chunks).map_err(|_| "KLSN0001 num_chunks overflow".to_string())?;
    Ok((chunk_pages, num_chunks_u32))
}

/// Computes the exact number of pages in chunk `chunk_idx`.
#[inline]
pub fn pages_in_chunk_at(ram_size: u64, page_size: usize, chunk_pages: usize, chunk_idx: usize) -> usize {
    let total_pages = (ram_size / page_size as u64) as usize;
    let start_page = chunk_idx * chunk_pages;
    total_pages.saturating_sub(start_page).min(chunk_pages)
}

/// Maximum possible encoded size of one chunk record (`[bitmap | payload]`).
#[inline]
pub fn max_encoded_chunk_len(chunk_pages: usize, page_size: usize) -> Option<usize> {
    let bitmap_len = chunk_pages.div_ceil(8);
    let raw_bytes = chunk_pages.checked_mul(page_size)?;
    let max_lz4 = max_compressed_len(raw_bytes)?;
    bitmap_len.checked_add(max_lz4.max(raw_bytes))
}

/// Encodes an optional state blob using LZ4 when it shrinks, or Raw otherwise.
pub fn encode_state_blob(raw_state: &[u8]) -> Result<(u32, Vec<u8>, u32), String> {
    if raw_state.is_empty() {
        return Ok((STATE_CODEC_RAW, Vec::new(), 0));
    }
    if raw_state.len() > MAX_STATE_BYTES {
        return Err(format!(
            "state blob length {} exceeds limit {MAX_STATE_BYTES}",
            raw_state.len()
        ));
    }
    let raw_crc = crc32c(raw_state);
    let mut comp = vec![0u8; raw_state.len()];
    let mut scratch = Lz4Scratch::new();
    if let Some(comp_len) = compress_if_smaller_with_scratch(raw_state, &mut comp, &mut scratch) {
        comp.truncate(comp_len);
        Ok((STATE_CODEC_LZ4, comp, raw_crc))
    } else {
        Ok((STATE_CODEC_RAW, raw_state.to_vec(), raw_crc))
    }
}

/// Decodes and CRC32C-verifies an embedded state blob according to `hdr`.
/// Validates `hdr` bounds before allocating so direct callers cannot trigger OOM.
pub fn decode_state_blob(stored: &[u8], hdr: &KlsnHeader) -> Result<Option<Vec<u8>>, String> {
    hdr.validate()?;
    if !hdr.has_state() {
        if !stored.is_empty() {
            return Err("unexpected state bytes when HAS_STATE is clear".to_string());
        }
        return Ok(None);
    }
    if stored.len() != hdr.state_stored_len as usize {
        return Err(format!(
            "KLSN0001 state byte length {} != header {}",
            stored.len(),
            hdr.state_stored_len
        ));
    }
    let raw = match hdr.state_codec {
        STATE_CODEC_RAW => stored.to_vec(),
        STATE_CODEC_LZ4 => {
            let expected = hdr.state_uncompressed_len as usize;
            let mut out = vec![0u8; expected];
            let n = decompress_into(stored, &mut out)
                .map_err(|e| format!("KLSN0001 state LZ4 decode failed: {e}"))?;
            if n != expected {
                return Err(format!(
                    "KLSN0001 state decoded length {n} != expected {expected}"
                ));
            }
            out
        }
        other => return Err(format!("unsupported KLSN0001 state_codec {other}")),
    };
    let actual_crc = crc32c(&raw);
    if actual_crc != hdr.state_uncompressed_crc32c {
        return Err(format!(
            "KLSN0001 state CRC32C mismatch: expected {:#010x}, got {actual_crc:#010x}",
            hdr.state_uncompressed_crc32c
        ));
    }
    Ok(Some(raw))
}

/// Encodes one page-aligned RAM chunk into `out_buf` (`[bitmap | lz4_or_raw]`)
/// using SIMD zero-page skipping and zero per-chunk allocations.
pub fn encode_chunk_into(
    raw_chunk: &[u8],
    page_size: usize,
    incompressible_bailout: bool,
    pack_scratch: &mut [u8],
    out_buf: &mut [u8],
    lz4_scratch: &mut Lz4Scratch,
) -> Result<KlsnDirEntry, String> {
    if raw_chunk.is_empty() || !raw_chunk.len().is_multiple_of(page_size) {
        return Err("RAM chunk length must be a non-zero multiple of page_size".to_string());
    }
    let pages_in_chunk = raw_chunk.len() / page_size;
    if pages_in_chunk > MAX_CHUNK_PAGES {
        return Err("RAM chunk exceeds MAX_CHUNK_PAGES".to_string());
    }
    let bitmap_len = pages_in_chunk.div_ceil(8);
    if pack_scratch.len() < raw_chunk.len() {
        return Err("chunk pack scratch buffer too small".to_string());
    }
    if out_buf.len() < bitmap_len {
        return Err("chunk output buffer smaller than bitmap".to_string());
    }

    out_buf[..bitmap_len].fill(0);
    let mut present_pages = 0usize;
    for (p, page) in raw_chunk.chunks_exact(page_size).enumerate() {
        if !is_all_zero(page) {
            out_buf[p / 8] |= 1u8 << (p % 8);
            let dst_off = present_pages * page_size;
            pack_scratch[dst_off..dst_off + page_size].copy_from_slice(page);
            present_pages += 1;
        }
    }

    if present_pages == 0 {
        return Ok(KlsnDirEntry::zero_chunk());
    }

    let raw_len = present_pages
        .checked_mul(page_size)
        .ok_or_else(|| "chunk raw_len overflow".to_string())?;
    let packed = &pack_scratch[..raw_len];
    let min_out = bitmap_len
        .checked_add(raw_len)
        .ok_or_else(|| "chunk output capacity overflow".to_string())?;
    if out_buf.len() < min_out {
        return Err("chunk output buffer too small for raw fallback".to_string());
    }

    let raw_crc32c = crc32c(packed);
    let (codec, payload_len) = if incompressible_bailout {
        if let Some(comp_len) =
            compress_if_smaller_with_scratch(packed, &mut out_buf[bitmap_len..], lz4_scratch)
        {
            (CHUNK_CODEC_LZ4, comp_len)
        } else {
            out_buf[bitmap_len..bitmap_len + raw_len].copy_from_slice(packed);
            (CHUNK_CODEC_RAW, raw_len)
        }
    } else {
        match crate::snapshot_codec::lz4_block::compress_into_with_scratch(
            packed,
            &mut out_buf[bitmap_len..],
            lz4_scratch,
        ) {
            Ok(comp_len) if comp_len < raw_len => (CHUNK_CODEC_LZ4, comp_len),
            _ => {
                out_buf[bitmap_len..bitmap_len + raw_len].copy_from_slice(packed);
                (CHUNK_CODEC_RAW, raw_len)
            }
        }
    };

    let stored_len = bitmap_len + payload_len;
    let stored_crc32c = crc32c(&out_buf[..stored_len]);
    Ok(KlsnDirEntry {
        codec,
        present_pages: present_pages as u16,
        bitmap_len: bitmap_len as u32,
        stored_len: stored_len as u32,
        raw_crc32c,
        stored_crc32c,
    })
}

/// Decodes and verifies a single stored chunk record into packed non-zero pages
/// (`packed_out[..present * page_size]`) and copies the verified bitmap into `bitmap_out`.
pub fn decode_chunk_packed(
    stored: &[u8],
    pages_in_chunk: usize,
    page_size: usize,
    entry: &KlsnDirEntry,
    bitmap_out: &mut [u8],
    packed_out: &mut [u8],
) -> Result<(usize, usize), String> {
    if pages_in_chunk == 0 || pages_in_chunk > MAX_CHUNK_PAGES {
        return Err("chunk pages_in_chunk out of range".to_string());
    }
    let present = entry.present_pages as usize;
    if present > pages_in_chunk {
        return Err("chunk present_pages exceeds pages_in_chunk".to_string());
    }

    if entry.codec == CHUNK_CODEC_ZERO {
        if present != 0
            || !stored.is_empty()
            || entry.bitmap_len != 0
            || entry.stored_len != 0
            || entry.raw_crc32c != 0
            || entry.stored_crc32c != 0
        {
            return Err("invalid zero-chunk metadata".to_string());
        }
        return Ok((0, 0));
    }

    if entry.codec != CHUNK_CODEC_RAW && entry.codec != CHUNK_CODEC_LZ4 {
        return Err(format!("unsupported chunk codec {}", entry.codec));
    }
    if present == 0 {
        return Err("non-zero chunk codec has zero present pages".to_string());
    }
    if stored.len() != entry.stored_len as usize {
        return Err("stored chunk slice length disagrees with directory".to_string());
    }

    let bitmap_len = pages_in_chunk.div_ceil(8);
    if entry.bitmap_len as usize != bitmap_len || stored.len() < bitmap_len {
        return Err("chunk bitmap length mismatch or truncated".to_string());
    }
    if bitmap_out.len() < bitmap_len {
        return Err("bitmap output buffer too small".to_string());
    }

    let actual_stored_crc = crc32c(stored);
    if actual_stored_crc != entry.stored_crc32c {
        return Err(format!(
            "chunk stored CRC32C mismatch: expected {:#010x}, got {actual_stored_crc:#010x}",
            entry.stored_crc32c
        ));
    }

    let bitmap = &stored[..bitmap_len];
    let rem_bits = pages_in_chunk % 8;
    if rem_bits != 0 {
        let pad_mask = !((1u8 << rem_bits) - 1);
        if (bitmap[bitmap_len - 1] & pad_mask) != 0 {
            return Err("chunk bitmap has non-zero padding bits".to_string());
        }
    }
    let popcount: usize = bitmap.iter().map(|b| b.count_ones() as usize).sum();
    if popcount != present {
        return Err(format!(
            "chunk bitmap popcount {popcount} disagrees with present_pages {present}"
        ));
    }

    let raw_len = present
        .checked_mul(page_size)
        .ok_or_else(|| "chunk raw length overflow".to_string())?;
    if packed_out.len() < raw_len {
        return Err("chunk unpack scratch buffer too small".to_string());
    }

    let payload = &stored[bitmap_len..];
    if entry.codec == CHUNK_CODEC_RAW {
        if payload.len() != raw_len {
            return Err("raw chunk payload length mismatch".to_string());
        }
        packed_out[..raw_len].copy_from_slice(payload);
    } else {
        if payload.is_empty() {
            return Err("empty LZ4 chunk payload".to_string());
        }
        let max_comp = max_compressed_len(raw_len)
            .ok_or_else(|| "chunk LZ4 max_compressed_len overflow".to_string())?;
        if payload.len() > max_comp {
            return Err("LZ4 chunk payload exceeds maximum bound".to_string());
        }
        let decoded = decompress_into(payload, &mut packed_out[..raw_len])
            .map_err(|e| format!("chunk LZ4 decompress failed: {e}"))?;
        if decoded != raw_len {
            return Err(format!(
                "chunk LZ4 decoded length {decoded} != expected {raw_len}"
            ));
        }
    }

    let actual_raw_crc = crc32c(&packed_out[..raw_len]);
    if actual_raw_crc != entry.raw_crc32c {
        return Err(format!(
            "chunk raw CRC32C mismatch: expected {:#010x}, got {actual_raw_crc:#010x}",
            entry.raw_crc32c
        ));
    }

    bitmap_out[..bitmap_len].copy_from_slice(bitmap);
    Ok((bitmap_len, raw_len))
}

/// Decodes and verifies a single stored chunk record directly into `dst_chunk`
/// (`pages_in_chunk * page_size`). Skips touching zero pages when `dst_is_zeroed == true`.
#[allow(clippy::too_many_arguments)]
pub fn decode_chunk_into(
    stored: &[u8],
    page_size: usize,
    entry: &KlsnDirEntry,
    dst_is_zeroed: bool,
    dst_chunk: &mut [u8],
    unpack_scratch: &mut [u8],
) -> Result<(), String> {
    if dst_chunk.is_empty() || !dst_chunk.len().is_multiple_of(page_size) {
        return Err("destination chunk length must be a non-zero multiple of page_size".to_string());
    }
    let pages_in_chunk = dst_chunk.len() / page_size;
    if pages_in_chunk > MAX_CHUNK_PAGES {
        return Err("destination chunk exceeds MAX_CHUNK_PAGES".to_string());
    }

    if entry.codec == CHUNK_CODEC_ZERO {
        if entry.present_pages != 0
            || !stored.is_empty()
            || entry.bitmap_len != 0
            || entry.stored_len != 0
            || entry.raw_crc32c != 0
            || entry.stored_crc32c != 0
        {
            return Err("invalid zero-chunk metadata".to_string());
        }
        if !dst_is_zeroed {
            for page in dst_chunk.chunks_exact_mut(page_size) {
                if !is_all_zero(page) {
                    page.fill(0);
                }
            }
        }
        return Ok(());
    }

    let mut bitmap_buf = [0u8; MAX_CHUNK_PAGES / 8];
    let (bitmap_len, raw_len) = decode_chunk_packed(
        stored,
        pages_in_chunk,
        page_size,
        entry,
        &mut bitmap_buf,
        unpack_scratch,
    )?;

    let bitmap = &bitmap_buf[..bitmap_len];
    let packed = &unpack_scratch[..raw_len];
    let mut src_idx = 0usize;

    if dst_is_zeroed {
        for (byte_idx, &bits) in bitmap.iter().enumerate() {
            let mut m = bits;
            while m != 0 {
                let bit = m.trailing_zeros() as usize;
                let p = byte_idx * 8 + bit;
                let dst_off = p * page_size;
                let src_off = src_idx * page_size;
                dst_chunk[dst_off..dst_off + page_size]
                    .copy_from_slice(&packed[src_off..src_off + page_size]);
                src_idx += 1;
                m &= m - 1;
            }
        }
    } else {
        for (p, page) in dst_chunk.chunks_exact_mut(page_size).enumerate() {
            if (bitmap[p / 8] & (1u8 << (p % 8))) != 0 {
                let src_off = src_idx * page_size;
                page.copy_from_slice(&packed[src_off..src_off + page_size]);
                src_idx += 1;
            } else if !is_all_zero(page) {
                page.fill(0);
            }
        }
    }

    Ok(())
}

/// Parses and validates the contiguous chunk directory, verifying exact archive length
/// and full GF(2)-combined `raw_data_crc32c` and `payload_crc32c` before chunk decoding.
pub fn parse_and_validate_directory(
    hdr: &KlsnHeader,
    dir_bytes: &[u8],
    state_stored: &[u8],
    total_archive_len: u64,
) -> Result<Vec<ValidatedChunkPlan>, String> {
    hdr.validate()?;
    let expected_dir_len = (hdr.num_chunks as usize)
        .checked_mul(KLSN_DIR_ENTRY_BYTES)
        .ok_or_else(|| "KLSN0001 directory size overflow".to_string())?;
    if dir_bytes.len() != expected_dir_len {
        return Err(format!(
            "KLSN0001 directory length {} != expected {expected_dir_len}",
            dir_bytes.len()
        ));
    }
    if state_stored.len() != hdr.state_stored_len as usize {
        return Err("KLSN0001 state slice length disagrees with header".to_string());
    }

    let page_size = hdr.page_size as usize;
    let chunk_pages = hdr.chunk_pages as usize;
    let mut plans = Vec::with_capacity(hdr.num_chunks as usize);

    let mut cur_offset = hdr.chunks_offset();
    let mut combined_raw_crc = if hdr.has_state() {
        hdr.state_uncompressed_crc32c
    } else {
        0
    };
    let mut combined_payload_crc = crc32c(dir_bytes);
    if !state_stored.is_empty() {
        combined_payload_crc = crc32c_update(combined_payload_crc, state_stored);
    }

    for idx in 0..(hdr.num_chunks as usize) {
        let off = idx * KLSN_DIR_ENTRY_BYTES;
        let rec = &dir_bytes[off..off + KLSN_DIR_ENTRY_BYTES];
        let codec = rec[0];
        let reserved_flags = rec[1];
        if reserved_flags != 0 {
            return Err(format!("non-zero flags byte in KLSN0001 chunk {idx}"));
        }
        let present_pages = u16::from_le_bytes(rec[2..4].try_into().unwrap());
        let bitmap_len = u32::from_le_bytes(rec[4..8].try_into().unwrap());
        let stored_len = u32::from_le_bytes(rec[8..12].try_into().unwrap());
        let raw_crc32c = u32::from_le_bytes(rec[12..16].try_into().unwrap());
        let stored_crc32c = u32::from_le_bytes(rec[16..20].try_into().unwrap());
        let reserved = u32::from_le_bytes(rec[20..24].try_into().unwrap());
        if reserved != 0 {
            return Err(format!("non-zero reserved field in KLSN0001 chunk {idx}"));
        }

        let pages_in_chunk = pages_in_chunk_at(hdr.ram_size, page_size, chunk_pages, idx);
        let expected_bmp = pages_in_chunk.div_ceil(8) as u32;
        if (present_pages as usize) > pages_in_chunk {
            return Err(format!(
                "KLSN0001 chunk {idx} present_pages {present_pages} exceeds {pages_in_chunk}"
            ));
        }

        match codec {
            CHUNK_CODEC_ZERO => {
                if present_pages != 0
                    || bitmap_len != 0
                    || stored_len != 0
                    || raw_crc32c != 0
                    || stored_crc32c != 0
                {
                    return Err(format!("invalid zero metadata in KLSN0001 chunk {idx}"));
                }
            }
            CHUNK_CODEC_RAW => {
                if present_pages == 0 || bitmap_len != expected_bmp {
                    return Err(format!("invalid raw bitmap metadata in KLSN0001 chunk {idx}"));
                }
                let raw_bytes = (present_pages as u32)
                    .checked_mul(hdr.page_size)
                    .ok_or_else(|| "KLSN0001 raw chunk size overflow".to_string())?;
                let expected_stored = bitmap_len
                    .checked_add(raw_bytes)
                    .ok_or_else(|| "KLSN0001 raw chunk stored_len overflow".to_string())?;
                if stored_len != expected_stored {
                    return Err(format!(
                        "KLSN0001 raw chunk {idx} stored_len {stored_len} != {expected_stored}"
                    ));
                }
            }
            CHUNK_CODEC_LZ4 => {
                if present_pages == 0 || bitmap_len != expected_bmp {
                    return Err(format!("invalid LZ4 bitmap metadata in KLSN0001 chunk {idx}"));
                }
                let raw_bytes = (present_pages as usize)
                    .checked_mul(page_size)
                    .ok_or_else(|| "KLSN0001 LZ4 chunk raw size overflow".to_string())?;
                let max_comp = max_compressed_len(raw_bytes)
                    .ok_or_else(|| "KLSN0001 LZ4 chunk max_compressed_len overflow".to_string())?;
                if stored_len <= bitmap_len || ((stored_len - bitmap_len) as usize) > max_comp {
                    return Err(format!(
                        "KLSN0001 LZ4 chunk {idx} stored_len {stored_len} out of bounds"
                    ));
                }
            }
            other => {
                return Err(format!(
                    "unsupported codec {other} in KLSN0001 chunk {idx}"
                ));
            }
        }

        let next_offset = cur_offset
            .checked_add(u64::from(stored_len))
            .ok_or_else(|| "KLSN0001 archive offset overflow".to_string())?;
        if next_offset > total_archive_len {
            return Err(format!(
                "KLSN0001 archive truncated at chunk {idx}: need {next_offset} bytes, file has {total_archive_len}"
            ));
        }

        let raw_chunk_bytes = u64::from(present_pages) * u64::from(hdr.page_size);
        if raw_chunk_bytes > 0 {
            combined_raw_crc = crc32c_combine(combined_raw_crc, raw_crc32c, raw_chunk_bytes);
        }
        if stored_len > 0 {
            combined_payload_crc =
                crc32c_combine(combined_payload_crc, stored_crc32c, u64::from(stored_len));
        }

        plans.push(ValidatedChunkPlan {
            entry: KlsnDirEntry {
                codec,
                present_pages,
                bitmap_len,
                stored_len,
                raw_crc32c,
                stored_crc32c,
            },
            file_offset: cur_offset,
            pages_in_chunk,
        });
        cur_offset = next_offset;
    }

    if cur_offset != total_archive_len {
        return Err(format!(
            "KLSN0001 archive length mismatch: directory sums to {cur_offset}, file is {total_archive_len}"
        ));
    }
    if combined_raw_crc != hdr.raw_data_crc32c {
        return Err(format!(
            "KLSN0001 combined raw_data_crc32c mismatch: directory {combined_raw_crc:#010x} != header {:#010x}",
            hdr.raw_data_crc32c
        ));
    }
    if combined_payload_crc != hdr.payload_crc32c {
        return Err(format!(
            "KLSN0001 combined payload_crc32c mismatch: directory {combined_payload_crc:#010x} != header {:#010x}",
            hdr.payload_crc32c
        ));
    }

    Ok(plans)
}

/// Pre-encoded optional state blob metadata passed to `finalize_header_and_directory`.
#[derive(Debug, Clone, Copy)]
pub struct EncodedStateRef<'a> {
    pub codec: u32,
    pub uncompressed_len: u32,
    pub uncompressed_crc32c: u32,
    pub stored: &'a [u8],
}

impl<'a> EncodedStateRef<'a> {
    pub const fn empty() -> Self {
        Self {
            codec: STATE_CODEC_RAW,
            uncompressed_len: 0,
            uncompressed_crc32c: 0,
            stored: &[],
        }
    }
}

/// Computes finalized `KlsnHeader` and encoded directory bytes from completed per-chunk entries.
pub fn finalize_header_and_directory(
    ram_size: u64,
    page_size: u32,
    chunk_pages: u32,
    state: EncodedStateRef<'_>,
    entries: &[KlsnDirEntry],
) -> Result<(KlsnHeader, [u8; KLSN_HEADER_BYTES], Vec<u8>, KlsnArchiveStats), String> {
    let num_chunks = u32::try_from(entries.len())
        .map_err(|_| "KLSN0001 entries length overflows u32".to_string())?;
    let mut dir_bytes = Vec::with_capacity(entries.len() * KLSN_DIR_ENTRY_BYTES);
    for e in entries {
        dir_bytes.extend_from_slice(&e.encode());
    }

    let mut combined_raw_crc = if state.uncompressed_len > 0 {
        state.uncompressed_crc32c
    } else {
        0
    };
    let mut combined_payload_crc = crc32c(&dir_bytes);
    if !state.stored.is_empty() {
        combined_payload_crc = crc32c_update(combined_payload_crc, state.stored);
    }

    let mut nonzero_pages = 0u64;
    let mut zero_chunks = 0u32;
    let mut raw_chunks = 0u32;
    let mut lz4_chunks = 0u32;
    let mut archive_bytes = (KLSN_HEADER_BYTES as u64)
        .checked_add(dir_bytes.len() as u64)
        .and_then(|v| v.checked_add(state.stored.len() as u64))
        .ok_or_else(|| "KLSN0001 archive size overflow".to_string())?;

    for e in entries {
        match e.codec {
            CHUNK_CODEC_ZERO => zero_chunks += 1,
            CHUNK_CODEC_RAW => raw_chunks += 1,
            CHUNK_CODEC_LZ4 => lz4_chunks += 1,
            other => return Err(format!("unexpected chunk codec {other}")),
        }
        let raw_chunk_bytes = u64::from(e.present_pages) * u64::from(page_size);
        nonzero_pages += u64::from(e.present_pages);
        if raw_chunk_bytes > 0 {
            combined_raw_crc = crc32c_combine(combined_raw_crc, e.raw_crc32c, raw_chunk_bytes);
        }
        if e.stored_len > 0 {
            combined_payload_crc =
                crc32c_combine(combined_payload_crc, e.stored_crc32c, u64::from(e.stored_len));
            archive_bytes = archive_bytes
                .checked_add(u64::from(e.stored_len))
                .ok_or_else(|| "KLSN0001 archive size overflow".to_string())?;
        }
    }

    let flags = if state.uncompressed_len > 0 {
        KLSN_FLAG_HAS_STATE
    } else {
        0
    };
    let hdr = KlsnHeader {
        flags,
        page_size,
        chunk_pages,
        num_chunks,
        state_codec: state.codec,
        ram_size,
        state_uncompressed_len: state.uncompressed_len,
        state_stored_len: u32::try_from(state.stored.len())
            .map_err(|_| "KLSN0001 state_stored_len overflows u32".to_string())?,
        state_uncompressed_crc32c: state.uncompressed_crc32c,
        raw_data_crc32c: combined_raw_crc,
        payload_crc32c: combined_payload_crc,
    };
    let raw_hdr = hdr.encode()?;
    let stats = KlsnArchiveStats {
        ram_size,
        page_size,
        chunk_pages,
        num_chunks,
        nonzero_pages,
        zero_chunks,
        raw_chunks,
        lz4_chunks,
        archive_bytes,
        raw_data_crc32c: combined_raw_crc,
        payload_crc32c: combined_payload_crc,
    };
    Ok((hdr, raw_hdr, dir_bytes, stats))
}
