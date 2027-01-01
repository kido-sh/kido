//! Clean-room Apple UDIF (`koly` + `mish`) streaming extractor, APFS `NXSB`
//! superblock inspector, and optional GPT partition-table wrapper.

use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

use crate::ipsw::inflate::{crc32, decompress_zlib_bounded};
use crate::ipsw::plist::{parse_xml_plist, PlistValue};
use crate::ipsw::range_io::RangeReader;
use crate::lzfse;

pub const KOLY_TRAILER_SIZE: usize = 512;
const KOLY_MAGIC: &[u8; 4] = b"koly";
const MISH_MAGIC: &[u8; 4] = b"mish";
const MISH_HEADER_SIZE: usize = 204;
const MISH_BLOCK_ENTRY_SIZE: usize = 40;
const SECTOR_SIZE: u64 = 512;
const MAX_UDIF_XML_BYTES: usize = 32 * 1024 * 1024;
const MAX_CHUNK_DECOMPRESS_BYTES: usize = 64 * 1024 * 1024;
const MAX_CHUNK_COMPRESSED_BYTES: u64 = (MAX_CHUNK_DECOMPRESS_BYTES as u64) + 65536;

// UDIF mish chunk types
pub const BLOCK_ZERO_FILL: u32 = 0x0000_0000;
pub const BLOCK_RAW: u32 = 0x0000_0001;
pub const BLOCK_IGNORE: u32 = 0x0000_0002;
pub const BLOCK_ZLIB: u32 = 0x8000_0005;
pub const BLOCK_LZFSE: u32 = 0x8000_0007;
pub const BLOCK_COMMENT: u32 = 0x7fff_ffff;
pub const BLOCK_TERMINATOR: u32 = 0xffff_ffff;

/// Apple APFS container superblock (`NXSB`) metadata parsed from block 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApfsSuperblockInfo {
    pub block_size: u32,
    pub block_count: u64,
    pub total_bytes: u64,
    pub container_uuid: String,
}

impl ApfsSuperblockInfo {
    /// Inspects a raw block-0 buffer for an APFS container superblock (`NXSB` at +32)
    /// and validates APFS block geometry (`block_size` power-of-two in 4 KiB..=64 KiB,
    /// `block_count > 0`, and non-overflowing `total_bytes`).
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < 88 || &buf[32..36] != b"NXSB" {
            return None;
        }
        let block_size = u32::from_le_bytes(buf[36..40].try_into().unwrap());
        if !(4096..=65536).contains(&block_size) || !block_size.is_power_of_two() {
            return None;
        }
        let block_count = u64::from_le_bytes(buf[40..48].try_into().unwrap());
        if block_count == 0 {
            return None;
        }
        let total_bytes = block_count.checked_mul(block_size as u64)?;
        let u = &buf[72..88];
        let container_uuid = format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
            u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
        );
        Some(Self {
            block_size,
            block_count,
            total_bytes,
            container_uuid,
        })
    }
}

/// Parsed 512-byte Apple UDIF `koly` trailer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KolyHeader {
    pub version: u32,
    pub data_fork_offset: u64,
    pub data_fork_length: u64,
    pub xml_offset: u64,
    pub xml_length: u64,
    pub sector_count: u64,
}

impl KolyHeader {
    pub fn parse(buf: &[u8]) -> Result<Self, String> {
        if buf.len() < KOLY_TRAILER_SIZE || &buf[0..4] != KOLY_MAGIC {
            return Err("udif: missing 'koly' trailer signature".to_string());
        }
        let version = u32::from_be_bytes(buf[4..8].try_into().unwrap());
        let data_fork_offset = u64::from_be_bytes(buf[24..32].try_into().unwrap());
        let data_fork_length = u64::from_be_bytes(buf[32..40].try_into().unwrap());
        let xml_offset = u64::from_be_bytes(buf[216..224].try_into().unwrap());
        let xml_length = u64::from_be_bytes(buf[224..232].try_into().unwrap());
        let sector_count = u64::from_be_bytes(buf[492..500].try_into().unwrap());
        if xml_length > MAX_UDIF_XML_BYTES as u64 {
            return Err(format!("udif: XML plist length {xml_length} exceeds limit"));
        }
        Ok(Self {
            version,
            data_fork_offset,
            data_fork_length,
            xml_offset,
            xml_length,
            sector_count,
        })
    }
}

/// Single chunk entry inside a UDIF `mish` block table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MishChunk {
    pub entry_type: u32,
    pub sector_number: u64,
    pub sector_count: u64,
    pub compressed_offset: u64,
    pub compressed_length: u64,
}

/// Parsed UDIF `mish` partition descriptor.
#[derive(Debug, Clone)]
pub struct MishTable {
    pub name: String,
    pub first_sector: u64,
    pub sector_count: u64,
    pub data_offset: u64,
    pub chunks: Vec<MishChunk>,
}

/// Summary of a UDIF streaming sparse extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdifExtractSummary {
    pub output_bytes: u64,
    pub chunks_processed: usize,
    pub written_bytes: u64,
    pub sparse_zero_bytes: u64,
}

fn parse_mish(name: String, data: &[u8]) -> Result<MishTable, String> {
    if data.len() < MISH_HEADER_SIZE || &data[0..4] != MISH_MAGIC {
        return Err(format!("udif: invalid 'mish' table for {name:?}"));
    }
    let first_sector = u64::from_be_bytes(data[8..16].try_into().unwrap());
    let sector_count = u64::from_be_bytes(data[16..24].try_into().unwrap());
    let data_offset = u64::from_be_bytes(data[24..32].try_into().unwrap());
    let block_count = u32::from_be_bytes(data[200..204].try_into().unwrap()) as usize;

    let mut chunks = Vec::with_capacity(block_count.min(4096));
    for i in 0..block_count {
        let off = MISH_HEADER_SIZE + i * MISH_BLOCK_ENTRY_SIZE;
        if off + MISH_BLOCK_ENTRY_SIZE > data.len() {
            return Err(format!("udif: truncated mish chunk {i} in {name:?}"));
        }
        let entry_type = u32::from_be_bytes(data[off..off + 4].try_into().unwrap());
        let sector_number = u64::from_be_bytes(data[off + 8..off + 16].try_into().unwrap());
        let chunk_sectors = u64::from_be_bytes(data[off + 16..off + 24].try_into().unwrap());
        let compressed_offset = u64::from_be_bytes(data[off + 24..off + 32].try_into().unwrap());
        let compressed_length = u64::from_be_bytes(data[off + 32..off + 40].try_into().unwrap());
        chunks.push(MishChunk {
            entry_type,
            sector_number,
            sector_count: chunk_sectors,
            compressed_offset,
            compressed_length,
        });
    }

    Ok(MishTable {
        name,
        first_sector,
        sector_count,
        data_offset,
        chunks,
    })
}

/// Parses the `koly` trailer and all `blkx`/`mish` tables from a UDIF image.
pub fn parse_udif_from_range(
    reader: &dyn RangeReader,
    base_offset: u64,
    total_len: u64,
) -> Result<(KolyHeader, Vec<MishTable>), String> {
    if total_len < KOLY_TRAILER_SIZE as u64 {
        return Err("udif: image smaller than 512-byte koly trailer".to_string());
    }
    let trailer_off = base_offset
        .checked_add(total_len - KOLY_TRAILER_SIZE as u64)
        .ok_or_else(|| "udif: trailer offset overflow".to_string())?;
    let trailer = reader.read_range(trailer_off, KOLY_TRAILER_SIZE)?;
    let koly = KolyHeader::parse(&trailer)?;
    let xml_end = koly
        .xml_offset
        .checked_add(koly.xml_length)
        .ok_or_else(|| "udif: XML plist range overflow".to_string())?;
    if xml_end > total_len {
        return Err(format!(
            "udif: XML plist range {}..{xml_end} exceeds image length {total_len}",
            koly.xml_offset
        ));
    }
    let xml_off = base_offset
        .checked_add(koly.xml_offset)
        .ok_or_else(|| "udif: XML plist offset overflow".to_string())?;
    let xml_bytes = reader.read_range(xml_off, koly.xml_length as usize)?;
    let plist = parse_xml_plist(&xml_bytes)?;

    let blkx = plist
        .get("resource-fork")
        .and_then(|rf| rf.get("blkx"))
        .and_then(PlistValue::as_array)
        .ok_or_else(|| "udif: XML plist missing resource-fork/blkx array".to_string())?;

    let mut tables = Vec::with_capacity(blkx.len());
    for entry in blkx {
        let name = entry
            .get("Name")
            .and_then(PlistValue::as_str)
            .unwrap_or("unnamed")
            .to_string();
        let data = entry
            .get("Data")
            .and_then(PlistValue::as_data)
            .ok_or_else(|| format!("udif: blkx entry {name:?} missing Data"))?;
        tables.push(parse_mish(name, data)?);
    }
    Ok((koly, tables))
}

/// Streams a UDIF image (`koly`/`mish`) into a sparse raw disk image file.
///
/// When `max_output_bytes` is `Some(cap)`, rejects any image whose declared
/// `koly.sector_count * 512` exceeds `cap` before creating or resizing `output_path`.
pub fn extract_udif_to_sparse(
    reader: &dyn RangeReader,
    base_offset: u64,
    total_len: u64,
    output_path: &Path,
    max_output_bytes: Option<u64>,
) -> Result<UdifExtractSummary, String> {
    extract_udif_to_sparse_with_progress(
        reader,
        base_offset,
        total_len,
        output_path,
        max_output_bytes,
        |_, _| {},
    )
}

/// Streams a UDIF image (`koly`/`mish`) into a sparse raw disk image file,
/// reporting `(done_bytes, total_bytes)` progress as chunks are processed.
pub fn extract_udif_to_sparse_with_progress<P>(
    reader: &dyn RangeReader,
    base_offset: u64,
    total_len: u64,
    output_path: &Path,
    max_output_bytes: Option<u64>,
    mut on_progress: P,
) -> Result<UdifExtractSummary, String>
where
    P: FnMut(u64, u64),
{
    let (koly, tables) = parse_udif_from_range(reader, base_offset, total_len)?;
    let output_bytes = koly
        .sector_count
        .checked_mul(SECTOR_SIZE)
        .ok_or_else(|| "udif: output byte size overflow".to_string())?;
    if let Some(cap) = max_output_bytes {
        if output_bytes > cap {
            return Err(format!(
                "udif: declared output size {output_bytes} exceeds cap {cap}"
            ));
        }
    }

    let mut out = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(output_path)
        .map_err(|e| format!("udif: create {}: {e}", output_path.display()))?;

    let result = (|| -> Result<UdifExtractSummary, String> {
        out.set_len(output_bytes)
            .map_err(|e| format!("udif: set_len({output_bytes}): {e}"))?;

        let mut chunks_processed = 0usize;
        let mut written_bytes = 0u64;
        let mut sparse_zero_bytes = 0u64;
        on_progress(0, output_bytes);

        for table in &tables {
            for chunk in &table.chunks {
                match chunk.entry_type {
                    BLOCK_TERMINATOR => break,
                    BLOCK_COMMENT => continue,
                    BLOCK_ZERO_FILL | BLOCK_IGNORE => {
                        let zero_bytes = chunk
                            .sector_count
                            .checked_mul(SECTOR_SIZE)
                            .ok_or_else(|| "udif: zero-fill chunk size overflow".to_string())?;
                        sparse_zero_bytes = sparse_zero_bytes
                            .checked_add(zero_bytes)
                            .ok_or_else(|| "udif: sparse zero byte counter overflow".to_string())?;
                        chunks_processed += 1;
                        on_progress(written_bytes.saturating_add(sparse_zero_bytes), output_bytes);
                    }
                    BLOCK_RAW | BLOCK_ZLIB | BLOCK_LZFSE => {
                        let out_off = table
                            .first_sector
                            .checked_add(chunk.sector_number)
                            .and_then(|s| s.checked_mul(SECTOR_SIZE))
                            .ok_or_else(|| "udif: output sector offset overflow".to_string())?;
                        let expected_bytes_u64 = chunk
                            .sector_count
                            .checked_mul(SECTOR_SIZE)
                            .ok_or_else(|| "udif: chunk byte size overflow".to_string())?;
                        if expected_bytes_u64 > MAX_CHUNK_DECOMPRESS_BYTES as u64 {
                            return Err(format!(
                                "udif: chunk size {expected_bytes_u64} exceeds cap {MAX_CHUNK_DECOMPRESS_BYTES}"
                            ));
                        }
                        let expected_bytes = expected_bytes_u64 as usize;
                        let out_end = out_off
                            .checked_add(expected_bytes_u64)
                            .ok_or_else(|| "udif: output end offset overflow".to_string())?;
                        if out_end > output_bytes {
                            return Err(format!(
                                "udif: chunk output range {out_off}..{out_end} exceeds output size {output_bytes}"
                            ));
                        }
                        if chunk.compressed_length > MAX_CHUNK_COMPRESSED_BYTES {
                            return Err(format!(
                                "udif: chunk compressed length {} exceeds cap {MAX_CHUNK_COMPRESSED_BYTES}",
                                chunk.compressed_length
                            ));
                        }
                        if chunk.entry_type == BLOCK_RAW
                            && chunk.compressed_length != expected_bytes_u64
                        {
                            return Err(format!(
                                "udif: raw chunk compressed length {} != expected {expected_bytes_u64}",
                                chunk.compressed_length
                            ));
                        }
                        let rel_off = koly
                            .data_fork_offset
                            .checked_add(table.data_offset)
                            .and_then(|v| v.checked_add(chunk.compressed_offset))
                            .ok_or_else(|| "udif: compressed chunk offset overflow".to_string())?;
                        let rel_end = rel_off
                            .checked_add(chunk.compressed_length)
                            .ok_or_else(|| "udif: compressed chunk end overflow".to_string())?;
                        if rel_end > total_len {
                            return Err(format!(
                                "udif: chunk data range {rel_off}..{rel_end} exceeds image length {total_len}"
                            ));
                        }
                        let src_off = base_offset
                            .checked_add(rel_off)
                            .ok_or_else(|| "udif: source read offset overflow".to_string())?;
                        let comp = reader.read_range(src_off, chunk.compressed_length as usize)?;
                        let decoded = match chunk.entry_type {
                            BLOCK_RAW => comp,
                            BLOCK_ZLIB => {
                                decompress_zlib_bounded(&comp, expected_bytes, expected_bytes)?
                            }
                            BLOCK_LZFSE => lzfse::decompress(&comp, expected_bytes)?,
                            _ => unreachable!(),
                        };
                        if decoded.len() != expected_bytes {
                            return Err(format!(
                                "udif: chunk decoded to {} bytes, expected {expected_bytes}",
                                decoded.len()
                            ));
                        }
                        if decoded.iter().all(|&b| b == 0) {
                            sparse_zero_bytes = sparse_zero_bytes
                                .checked_add(expected_bytes_u64)
                                .ok_or_else(|| {
                                    "udif: sparse zero byte counter overflow".to_string()
                                })?;
                        } else {
                            out.seek(SeekFrom::Start(out_off))
                                .map_err(|e| format!("udif: seek {out_off}: {e}"))?;
                            out.write_all(&decoded)
                                .map_err(|e| format!("udif: write at {out_off}: {e}"))?;
                            written_bytes = written_bytes
                                .checked_add(expected_bytes_u64)
                                .ok_or_else(|| "udif: written byte counter overflow".to_string())?;
                        }
                        chunks_processed += 1;
                        on_progress(written_bytes.saturating_add(sparse_zero_bytes), output_bytes);
                    }
                    other => {
                        return Err(format!("udif: unsupported mish chunk type {other:#010x}"));
                    }
                }
            }
        }

        out.flush()
            .map_err(|e| format!("udif: flush {}: {e}", output_path.display()))?;
        Ok(UdifExtractSummary {
            output_bytes,
            chunks_processed,
            written_bytes,
            sparse_zero_bytes,
        })
    })();

    drop(out);
    if result.is_err() {
        let _ = std::fs::remove_file(output_path);
    }
    result
}

/// Builds a protective MBR + primary/backup GPT header & partition entry table
/// wrapping a single Apple APFS partition of `apfs_bytes` starting at LBA 40 (20 KiB).
pub fn build_gpt_apfs_headers(
    apfs_bytes: u64,
    disk_guid: [u8; 16],
    part_guid: [u8; 16],
) -> Result<(Vec<u8>, Vec<u8>, u64), String> {
    const FIRST_USABLE_LBA: u64 = 40; // 20 KiB (4 KiB-aligned for APFS)
    const ENTRY_SECTORS: u64 = 32; // 128 entries * 128B = 16 KiB
    const APPLE_APFS_TYPE_GUID: [u8; 16] = [
        // 7C3457EF-0000-11AA-AA11-00306543ECAC in GPT mixed-endian layout
        0xef, 0x57, 0x34, 0x7c, 0x00, 0x00, 0xaa, 0x11, 0xaa, 0x11, 0x00, 0x30, 0x65, 0x43, 0xec,
        0xac,
    ];
    let apfs_sectors = apfs_bytes.div_ceil(SECTOR_SIZE);
    let last_usable_lba = FIRST_USABLE_LBA
        .checked_add(apfs_sectors)
        .and_then(|v| v.checked_sub(1))
        .ok_or_else(|| "gpt: partition size overflow".to_string())?;
    let backup_entries_lba = last_usable_lba + 1;
    let backup_hdr_lba = backup_entries_lba + ENTRY_SECTORS;
    let total_sectors = backup_hdr_lba + 1;

    // 128-entry partition array (16 KiB)
    let mut entries = vec![0u8; (ENTRY_SECTORS * SECTOR_SIZE) as usize];
    entries[0..16].copy_from_slice(&APPLE_APFS_TYPE_GUID);
    entries[16..32].copy_from_slice(&part_guid);
    entries[32..40].copy_from_slice(&FIRST_USABLE_LBA.to_le_bytes());
    entries[40..48].copy_from_slice(&last_usable_lba.to_le_bytes());
    let name_utf16: [u16; 9] = [
        b'A' as u16, b'p' as u16, b'p' as u16, b'l' as u16, b'e' as u16, b'A' as u16, b'P' as u16,
        b'F' as u16, b'S' as u16,
    ];
    for (i, ch) in name_utf16.iter().enumerate() {
        entries[56 + i * 2..58 + i * 2].copy_from_slice(&ch.to_le_bytes());
    }
    let entries_crc = crc32(&entries);

    let make_gpt_hdr = |my_lba: u64, alt_lba: u64, part_lba: u64| -> [u8; 512] {
        let mut h = [0u8; 512];
        h[0..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&my_lba.to_le_bytes());
        h[32..40].copy_from_slice(&alt_lba.to_le_bytes());
        h[40..48].copy_from_slice(&FIRST_USABLE_LBA.to_le_bytes());
        h[48..56].copy_from_slice(&last_usable_lba.to_le_bytes());
        h[56..72].copy_from_slice(&disk_guid);
        h[72..80].copy_from_slice(&part_lba.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let hcrc = crc32(&h[0..92]);
        h[16..20].copy_from_slice(&hcrc.to_le_bytes());
        h
    };

    // Protective MBR (LBA 0) + Primary GPT Header (LBA 1) + Primary Entries (LBA 2..34) + pad to LBA 40
    let mut prefix = vec![0u8; (FIRST_USABLE_LBA * SECTOR_SIZE) as usize];
    prefix[450] = 0xee; // GPT protective partition type
    prefix[454..458].copy_from_slice(&1u32.to_le_bytes());
    let mbr_len = total_sectors.saturating_sub(1).min(0xffff_ffff) as u32;
    prefix[458..462].copy_from_slice(&mbr_len.to_le_bytes());
    prefix[510] = 0x55;
    prefix[511] = 0xaa;
    prefix[512..1024].copy_from_slice(&make_gpt_hdr(1, backup_hdr_lba, 2));
    prefix[1024..1024 + entries.len()].copy_from_slice(&entries);

    let mut suffix = Vec::with_capacity(entries.len() + 512);
    suffix.extend_from_slice(&entries);
    suffix.extend_from_slice(&make_gpt_hdr(backup_hdr_lba, 1, backup_entries_lba));

    Ok((prefix, suffix, total_sectors * SECTOR_SIZE))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipsw::range_io::RangeStats;
    use std::io::{Cursor, Read};

    struct SliceReader(Vec<u8>);
    impl RangeReader for SliceReader {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>, String> {
            Ok(self.0[offset as usize..offset as usize + len].to_vec())
        }
        fn open_stream(&self, offset: u64, len: u64) -> Result<Box<dyn Read>, String> {
            Ok(Box::new(Cursor::new(
                self.0[offset as usize..(offset + len) as usize].to_vec(),
            )))
        }
        fn stats(&self) -> RangeStats {
            RangeStats::default()
        }
    }

    fn base64_encode(data: &[u8]) -> String {
        const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TBL[((n >> 18) & 63) as usize] as char);
            out.push(TBL[((n >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 { TBL[((n >> 6) & 63) as usize] as char } else { '=' });
            out.push(if chunk.len() > 2 { TBL[(n & 63) as usize] as char } else { '=' });
        }
        out
    }

    #[test]
    fn parses_apfs_nxsb_superblock() {
        let mut blk = vec![0u8; 4096];
        blk[32..36].copy_from_slice(b"NXSB");
        blk[36..40].copy_from_slice(&4096u32.to_le_bytes());
        blk[40..48].copy_from_slice(&3_513_856u64.to_le_bytes());
        blk[72..88].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
        let info = ApfsSuperblockInfo::parse(&blk).unwrap();
        assert_eq!(info.block_size, 4096);
        assert_eq!(info.block_count, 3_513_856);
        assert_eq!(info.total_bytes, 14_392_754_176);
        assert_eq!(info.container_uuid, "01020304-0506-0708-090a-0b0c0d0e0f10");

        // Reject invalid APFS block geometry (zero, non-power-of-two, < 4096, zero block_count).
        for (bs, bc) in [(0u32, 10u64), (512, 10), (6000, 10), (131072, 10), (4096, 0)] {
            let mut bad = blk.clone();
            bad[36..40].copy_from_slice(&bs.to_le_bytes());
            bad[40..48].copy_from_slice(&bc.to_le_bytes());
            assert!(
                ApfsSuperblockInfo::parse(&bad).is_none(),
                "expected rejection for block_size={bs} block_count={bc}"
            );
        }
    }

    #[test]
    fn extracts_synthetic_udif_raw_zero_and_lzfse_chunks() {
        // Build a synthetic UDIF image with 3 sectors: sector 0 = raw 'A', sector 1 = zero,
        // sector 2 = LZFSE raw block (bvx-) 'B'.
        let mut data_fork = Vec::new();
        let raw_sec_off = data_fork.len() as u64;
        data_fork.extend_from_slice(&[b'A'; 512]);
        let lzfse_sec_off = data_fork.len() as u64;
        // LZFSE uncompressed block: b"bvx-" + u32_le(512) + 512*'B' + b"bvx$"
        data_fork.extend_from_slice(b"bvx-");
        data_fork.extend_from_slice(&512u32.to_le_bytes());
        data_fork.extend_from_slice(&[b'B'; 512]);
        data_fork.extend_from_slice(b"bvx$");
        let lzfse_len = (data_fork.len() as u64) - lzfse_sec_off;

        let mut mish = vec![0u8; MISH_HEADER_SIZE];
        mish[0..4].copy_from_slice(MISH_MAGIC);
        mish[16..24].copy_from_slice(&3u64.to_be_bytes());
        mish[200..204].copy_from_slice(&4u32.to_be_bytes());
        let push_chunk = |buf: &mut Vec<u8>, ty: u32, sec: u64, cnt: u64, off: u64, len: u64| {
            buf.extend_from_slice(&ty.to_be_bytes());
            buf.extend_from_slice(&0u32.to_be_bytes());
            buf.extend_from_slice(&sec.to_be_bytes());
            buf.extend_from_slice(&cnt.to_be_bytes());
            buf.extend_from_slice(&off.to_be_bytes());
            buf.extend_from_slice(&len.to_be_bytes());
        };
        push_chunk(&mut mish, BLOCK_RAW, 0, 1, raw_sec_off, 512);
        push_chunk(&mut mish, BLOCK_ZERO_FILL, 1, 1, 0, 0);
        push_chunk(&mut mish, BLOCK_LZFSE, 2, 1, lzfse_sec_off, lzfse_len);
        push_chunk(&mut mish, BLOCK_TERMINATOR, 3, 0, 0, 0);

        let xml = format!(
            "<plist version=\"1.0\"><dict><key>resource-fork</key><dict><key>blkx</key><array><dict><key>Name</key><string>APFS</string><key>Data</key><data>{}</data></dict></array></dict></dict></plist>",
            base64_encode(&mish)
        );
        let xml_off = data_fork.len() as u64;
        let mut dmg = data_fork;
        dmg.extend_from_slice(xml.as_bytes());
        let mut koly = [0u8; KOLY_TRAILER_SIZE];
        koly[0..4].copy_from_slice(KOLY_MAGIC);
        koly[4..8].copy_from_slice(&4u32.to_be_bytes());
        koly[32..40].copy_from_slice(&xml_off.to_be_bytes());
        koly[216..224].copy_from_slice(&xml_off.to_be_bytes());
        koly[224..232].copy_from_slice(&(xml.len() as u64).to_be_bytes());
        koly[492..500].copy_from_slice(&3u64.to_be_bytes());
        dmg.extend_from_slice(&koly);

        let total_len = dmg.len() as u64;
        let reader = SliceReader(dmg);
        let out_path = std::env::temp_dir().join(format!(
            "kido_udif_unit_{}.img",
            std::process::id()
        ));
        let summary = extract_udif_to_sparse(&reader, 0, total_len, &out_path, None).unwrap();
        assert_eq!(summary.output_bytes, 1536);
        assert_eq!(summary.written_bytes, 1024);
        assert_eq!(summary.sparse_zero_bytes, 512);
        let out = std::fs::read(&out_path).unwrap();
        let _ = std::fs::remove_file(&out_path);
        assert_eq!(&out[0..512], &[b'A'; 512]);
        assert_eq!(&out[512..1024], &[0u8; 512]);
        assert_eq!(&out[1024..1536], &[b'B'; 512]);
    }

    #[test]
    fn builds_valid_gpt_apfs_headers_with_matching_crc32() {
        let (prefix, suffix, total) = build_gpt_apfs_headers(4096 * 1024, [0x11; 16], [0x22; 16]).unwrap();
        assert_eq!(prefix.len(), 40 * 512);
        assert_eq!(suffix.len(), 33 * 512);
        assert_eq!(total, (40 + 8192 + 33) * 512);
        assert_eq!(&prefix[512..520], b"EFI PART");
        let hdr_crc = u32::from_le_bytes(prefix[528..532].try_into().unwrap());
        let mut hcopy = [0u8; 92];
        hcopy.copy_from_slice(&prefix[512..604]);
        hcopy[16..20].fill(0);
        assert_eq!(hdr_crc, crc32(&hcopy));
    }

    #[test]
    fn udif_rejects_out_of_bounds_xml_oversized_chunk_and_cleans_up_output() {
        // 1. Out-of-bounds XML plist length/offset in koly trailer.
        let mut bad_xml_dmg = vec![0u8; KOLY_TRAILER_SIZE];
        bad_xml_dmg[0..4].copy_from_slice(KOLY_MAGIC);
        bad_xml_dmg[4..8].copy_from_slice(&4u32.to_be_bytes());
        bad_xml_dmg[216..224].copy_from_slice(&400u64.to_be_bytes());
        bad_xml_dmg[224..232].copy_from_slice(&200u64.to_be_bytes());
        let r = SliceReader(bad_xml_dmg);
        let err = parse_udif_from_range(&r, 0, KOLY_TRAILER_SIZE as u64).unwrap_err();
        assert!(err.contains("exceeds image length"), "unexpected error: {err}");

        // 2. Chunk writing past declared output_bytes must fail and remove partial output file.
        let build_single_chunk_dmg = |sector_count_total: u64, chunk_type: u32, sec_num: u64, sec_cnt: u64, comp_len: u64| -> Vec<u8> {
            let mut mish = vec![0u8; MISH_HEADER_SIZE];
            mish[0..4].copy_from_slice(MISH_MAGIC);
            mish[16..24].copy_from_slice(&sector_count_total.to_be_bytes());
            mish[200..204].copy_from_slice(&2u32.to_be_bytes());
            mish.extend_from_slice(&chunk_type.to_be_bytes());
            mish.extend_from_slice(&0u32.to_be_bytes());
            mish.extend_from_slice(&sec_num.to_be_bytes());
            mish.extend_from_slice(&sec_cnt.to_be_bytes());
            mish.extend_from_slice(&0u64.to_be_bytes());
            mish.extend_from_slice(&comp_len.to_be_bytes());
            mish.extend_from_slice(&BLOCK_TERMINATOR.to_be_bytes());
            mish.extend_from_slice(&[0u8; 36]);

            let xml = format!(
                "<plist version=\"1.0\"><dict><key>resource-fork</key><dict><key>blkx</key><array><dict><key>Name</key><string>APFS</string><key>Data</key><data>{}</data></dict></array></dict></dict></plist>",
                base64_encode(&mish)
            );
            let mut dmg = vec![0u8; 512];
            let xml_off = dmg.len() as u64;
            dmg.extend_from_slice(xml.as_bytes());
            let mut koly = [0u8; KOLY_TRAILER_SIZE];
            koly[0..4].copy_from_slice(KOLY_MAGIC);
            koly[4..8].copy_from_slice(&4u32.to_be_bytes());
            koly[216..224].copy_from_slice(&xml_off.to_be_bytes());
            koly[224..232].copy_from_slice(&(xml.len() as u64).to_be_bytes());
            koly[492..500].copy_from_slice(&sector_count_total.to_be_bytes());
            dmg.extend_from_slice(&koly);
            dmg
        };

        let oob_write_dmg = build_single_chunk_dmg(1, BLOCK_RAW, 1, 1, 512);
        let oob_len = oob_write_dmg.len() as u64;
        let oob_reader = SliceReader(oob_write_dmg);
        let out_path = std::env::temp_dir().join(format!(
            "kido_udif_cleanup_{}.img",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&out_path);
        let err = extract_udif_to_sparse(&oob_reader, 0, oob_len, &out_path, None).unwrap_err();
        assert!(err.contains("exceeds output size"), "unexpected error: {err}");
        assert!(!out_path.exists(), "partial UDIF output must be removed on error");

        // 3. Oversized compressed_length rejected before read_range.
        let huge_comp_dmg = build_single_chunk_dmg(1, BLOCK_ZLIB, 0, 1, 10 * 1024 * 1024 * 1024);
        let huge_len = huge_comp_dmg.len() as u64;
        let huge_reader = SliceReader(huge_comp_dmg);
        let err = extract_udif_to_sparse(&huge_reader, 0, huge_len, &out_path, None).unwrap_err();
        assert!(err.contains("compressed length"), "unexpected error: {err}");
        assert!(!out_path.exists(), "partial UDIF output must be removed on error");

        // 4. Declared koly output_bytes exceeding max_output_bytes must fail before creating output.
        let capped_dmg = build_single_chunk_dmg(16, BLOCK_ZERO_FILL, 0, 16, 0);
        let capped_len = capped_dmg.len() as u64;
        let capped_reader = SliceReader(capped_dmg);
        let err =
            extract_udif_to_sparse(&capped_reader, 0, capped_len, &out_path, Some(4096))
                .unwrap_err();
        assert!(err.contains("exceeds cap"), "unexpected cap error: {err}");
        assert!(
            !out_path.exists(),
            "output file must not be created when UDIF output exceeds cap"
        );
    }
}
