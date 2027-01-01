//! Selective ZIP & ZIP64 Central-Directory reader over any [`RangeReader`].
//!
//! Fetches only the archive tail (<= 64 KiB) and the Central Directory so multi-GB
//! Apple `.ipsw` archives can be inspected and partially extracted with minimal I/O.

use crate::ipsw::inflate::{crc32, decompress_deflate_bounded};
use crate::ipsw::range_io::RangeReader;

const SIG_LOCAL_FILE_HDR: u32 = 0x0403_4b50;
const SIG_CENTRAL_DIR_HDR: u32 = 0x0201_4b50;
const SIG_EOCD: u32 = 0x0605_4b50;
const SIG_ZIP64_EOCD: u32 = 0x0606_4b50;
const SIG_ZIP64_LOCATOR: u32 = 0x0706_4b50;

const EOCD_MIN_LEN: usize = 22;
const EOCD_TAIL_SEARCH_MAX: usize = 65535 + EOCD_MIN_LEN;
const ZIP64_LOCATOR_LEN: usize = 20;
const ZIP64_EOCD_MIN_LEN: usize = 56;
const CD_FIXED_LEN: usize = 46;
const LFH_FIXED_LEN: usize = 30;
const MAX_CD_BYTES: u64 = 64 * 1024 * 1024;
const ZIP64_EXTRA_ID: u16 = 0x0001;

pub const METHOD_STORE: u16 = 0;
pub const METHOD_DEFLATE: u16 = 8;

/// Single entry parsed from a ZIP/ZIP64 Central Directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntry {
    pub name: String,
    pub compression_method: u16,
    pub crc32: u32,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub local_header_offset: u64,
}

/// Parsed ZIP/ZIP64 directory index.
#[derive(Debug, Clone)]
pub struct ZipArchiveIndex {
    pub total_size: u64,
    pub cd_offset: u64,
    pub cd_size: u64,
    pub entries: Vec<ZipEntry>,
}

#[inline]
fn u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(buf[off..off + 2].try_into().unwrap())
}

#[inline]
fn u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

#[inline]
fn u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}

fn find_sig_backwards(buf: &[u8], sig: u32) -> Option<usize> {
    let needle = sig.to_le_bytes();
    if buf.len() < 4 {
        return None;
    }
    (0..=buf.len() - 4).rev().find(|&i| buf[i..i + 4] == needle)
}

impl ZipArchiveIndex {
    /// Reads only the EOCD, optional ZIP64 EOCD, and Central Directory from `reader`.
    pub fn open(reader: &dyn RangeReader) -> Result<Self, String> {
        let total_size = reader.len();
        if total_size < EOCD_MIN_LEN as u64 {
            return Err(format!(
                "zip64: archive too small ({total_size} bytes, need >= {EOCD_MIN_LEN})"
            ));
        }

        let tail_len = (total_size.min(EOCD_TAIL_SEARCH_MAX as u64)) as usize;
        let tail_off = total_size - tail_len as u64;
        let tail = reader.read_range(tail_off, tail_len)?;

        let eocd_rel = find_sig_backwards(&tail, SIG_EOCD)
            .ok_or_else(|| "zip64: End of Central Directory (PK\\x05\\x06) not found".to_string())?;
        if eocd_rel + EOCD_MIN_LEN > tail.len() {
            return Err("zip64: truncated EOCD record".to_string());
        }

        let mut cd_entries = u16_le(&tail, eocd_rel + 10) as u64;
        let mut cd_size = u32_le(&tail, eocd_rel + 12) as u64;
        let mut cd_offset = u32_le(&tail, eocd_rel + 16) as u64;

        // Check for ZIP64 EOCD Locator immediately before EOCD.
        if eocd_rel >= ZIP64_LOCATOR_LEN
            && u32_le(&tail, eocd_rel - ZIP64_LOCATOR_LEN) == SIG_ZIP64_LOCATOR
        {
            let loc = eocd_rel - ZIP64_LOCATOR_LEN;
            let z64_eocd_off = u64_le(&tail, loc + 8);
            let z64_len = (total_size.saturating_sub(z64_eocd_off)).min(128) as usize;
            if z64_len < ZIP64_EOCD_MIN_LEN {
                return Err("zip64: ZIP64 EOCD offset out of bounds".to_string());
            }
            let z64 = if z64_eocd_off >= tail_off
                && (z64_eocd_off - tail_off) as usize + ZIP64_EOCD_MIN_LEN <= tail.len()
            {
                let rel = (z64_eocd_off - tail_off) as usize;
                tail[rel..rel + ZIP64_EOCD_MIN_LEN].to_vec()
            } else {
                reader.read_range(z64_eocd_off, ZIP64_EOCD_MIN_LEN)?
            };
            if u32_le(&z64, 0) != SIG_ZIP64_EOCD {
                return Err("zip64: invalid ZIP64 EOCD signature".to_string());
            }
            cd_entries = u64_le(&z64, 32);
            cd_size = u64_le(&z64, 40);
            cd_offset = u64_le(&z64, 48);
        } else if cd_entries == 0xffff || cd_size == 0xffff_ffff || cd_offset == 0xffff_ffff {
            return Err("zip64: archive requires ZIP64 EOCD locator, but none found".to_string());
        }

        if cd_size > MAX_CD_BYTES {
            return Err(format!(
                "zip64: Central Directory size {cd_size} exceeds limit {MAX_CD_BYTES}"
            ));
        }
        if cd_offset
            .checked_add(cd_size)
            .is_none_or(|end| end > total_size)
        {
            return Err(format!(
                "zip64: Central Directory {cd_offset}..+{cd_size} exceeds archive size {total_size}"
            ));
        }

        let cd_buf = reader.read_range(cd_offset, cd_size as usize)?;
        let entries = parse_central_directory(&cd_buf, cd_entries as usize)?;

        Ok(Self {
            total_size,
            cd_offset,
            cd_size,
            entries,
        })
    }

    pub fn find(&self, name: &str) -> Option<&ZipEntry> {
        self.entries.iter().find(|e| e.name == name)
    }

    /// Resolves the exact byte offset of the entry's raw payload inside the archive.
    pub fn entry_data_offset(
        &self,
        reader: &dyn RangeReader,
        entry: &ZipEntry,
    ) -> Result<u64, String> {
        let lfh = reader.read_range(entry.local_header_offset, LFH_FIXED_LEN)?;
        if u32_le(&lfh, 0) != SIG_LOCAL_FILE_HDR {
            return Err(format!(
                "zip64: invalid local file header signature for {}",
                entry.name
            ));
        }
        let name_len = u16_le(&lfh, 26) as u64;
        let extra_len = u16_le(&lfh, 28) as u64;
        let data_off = entry
            .local_header_offset
            .checked_add(LFH_FIXED_LEN as u64)
            .and_then(|v| v.checked_add(name_len))
            .and_then(|v| v.checked_add(extra_len))
            .ok_or_else(|| format!("zip64: data offset overflow for {}", entry.name))?;
        if data_off
            .checked_add(entry.compressed_size)
            .is_none_or(|end| end > self.total_size)
        {
            return Err(format!(
                "zip64: payload range exceeds archive length for {}",
                entry.name
            ));
        }
        Ok(data_off)
    }

    /// Selectively fetches, decompresses, and CRC-32-verifies a single entry.
    pub fn extract_entry(
        &self,
        reader: &dyn RangeReader,
        entry: &ZipEntry,
        max_uncompressed_bytes: usize,
    ) -> Result<Vec<u8>, String> {
        if entry.uncompressed_size > max_uncompressed_bytes as u64 {
            return Err(format!(
                "zip64: entry {} uncompressed size {} exceeds cap {max_uncompressed_bytes}",
                entry.name, entry.uncompressed_size
            ));
        }
        let max_compressed_bytes = match entry.compression_method {
            METHOD_STORE => entry.uncompressed_size,
            _ => entry
                .uncompressed_size
                .saturating_add(entry.uncompressed_size / 16)
                .saturating_add(65536),
        };
        if entry.compressed_size > max_compressed_bytes {
            return Err(format!(
                "zip64: entry {} compressed size {} exceeds cap {max_compressed_bytes}",
                entry.name, entry.compressed_size
            ));
        }
        if entry.compression_method == METHOD_STORE
            && entry.compressed_size != entry.uncompressed_size
        {
            return Err(format!(
                "zip64: stored entry {} compressed size {} != uncompressed size {}",
                entry.name, entry.compressed_size, entry.uncompressed_size
            ));
        }
        let csz = usize::try_from(entry.compressed_size).map_err(|_| {
            format!(
                "zip64: entry {} compressed size {} does not fit in memory",
                entry.name, entry.compressed_size
            )
        })?;
        let data_off = self.entry_data_offset(reader, entry)?;
        let raw = reader.read_range(data_off, csz)?;
        let unpacked = match entry.compression_method {
            METHOD_STORE => raw,
            METHOD_DEFLATE => decompress_deflate_bounded(
                &raw,
                max_uncompressed_bytes,
                entry.uncompressed_size as usize,
            )
            .map_err(|e| format!("zip64: deflate failed for {}: {e}", entry.name))?,
            m => {
                return Err(format!(
                    "zip64: unsupported compression method {m} for {}",
                    entry.name
                ));
            }
        };

        if unpacked.len() as u64 != entry.uncompressed_size {
            return Err(format!(
                "zip64: size mismatch for {} (expected {}, got {})",
                entry.name,
                entry.uncompressed_size,
                unpacked.len()
            ));
        }
        let actual_crc = crc32(&unpacked);
        if actual_crc != entry.crc32 {
            return Err(format!(
                "zip64: CRC-32 mismatch for {} (expected {:#010x}, got {:#010x})",
                entry.name, entry.crc32, actual_crc
            ));
        }
        Ok(unpacked)
    }
}

fn parse_central_directory(cd: &[u8], expected_hint: usize) -> Result<Vec<ZipEntry>, String> {
    let mut entries = Vec::with_capacity(expected_hint.min(16384));
    let mut p = 0usize;
    while p < cd.len() {
        if p + CD_FIXED_LEN > cd.len() {
            return Err(format!("zip64: truncated central directory entry at {p}"));
        }
        if u32_le(cd, p) != SIG_CENTRAL_DIR_HDR {
            return Err(format!(
                "zip64: invalid central directory signature at offset {p}"
            ));
        }
        let method = u16_le(cd, p + 10);
        let entry_crc = u32_le(cd, p + 16);
        let mut csz = u32_le(cd, p + 20) as u64;
        let mut usz = u32_le(cd, p + 24) as u64;
        let name_len = u16_le(cd, p + 28) as usize;
        let extra_len = u16_le(cd, p + 30) as usize;
        let comment_len = u16_le(cd, p + 32) as usize;
        let mut lhoff = u32_le(cd, p + 42) as u64;

        let name_start = p + CD_FIXED_LEN;
        let extra_start = name_start + name_len;
        let next_p = extra_start + extra_len + comment_len;
        if next_p > cd.len() {
            return Err(format!(
                "zip64: central directory variable fields exceed buffer at {p}"
            ));
        }

        let name = String::from_utf8_lossy(&cd[name_start..extra_start]).into_owned();
        let extra = &cd[extra_start..extra_start + extra_len];
        parse_zip64_extra(extra, &mut usz, &mut csz, &mut lhoff)?;

        entries.push(ZipEntry {
            name,
            compression_method: method,
            crc32: entry_crc,
            compressed_size: csz,
            uncompressed_size: usz,
            local_header_offset: lhoff,
        });
        p = next_p;
    }
    Ok(entries)
}

fn parse_zip64_extra(
    extra: &[u8],
    usz: &mut u64,
    csz: &mut u64,
    lhoff: &mut u64,
) -> Result<(), String> {
    let mut ep = 0usize;
    while ep + 4 <= extra.len() {
        let eid = u16_le(extra, ep);
        let esz = u16_le(extra, ep + 2) as usize;
        let data_start = ep + 4;
        let data_end = data_start + esz;
        if data_end > extra.len() {
            break;
        }
        if eid == ZIP64_EXTRA_ID {
            let mut idx = data_start;
            if *usz == 0xffff_ffff {
                if idx + 8 > data_end {
                    return Err("zip64: truncated uncompressed size in extra field".to_string());
                }
                *usz = u64_le(extra, idx);
                idx += 8;
            }
            if *csz == 0xffff_ffff {
                if idx + 8 > data_end {
                    return Err("zip64: truncated compressed size in extra field".to_string());
                }
                *csz = u64_le(extra, idx);
                idx += 8;
            }
            if *lhoff == 0xffff_ffff {
                if idx + 8 > data_end {
                    return Err("zip64: truncated local header offset in extra field".to_string());
                }
                *lhoff = u64_le(extra, idx);
            }
            break;
        }
        ep = data_end;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipsw::range_io::RangeStats;
    use std::io::{Cursor, Read};
    use std::sync::atomic::{AtomicU64, Ordering};

    struct MemRangeReader {
        data: Vec<u8>,
        requests: AtomicU64,
        bytes_read: AtomicU64,
    }

    impl MemRangeReader {
        fn new(data: Vec<u8>) -> Self {
            Self {
                data,
                requests: AtomicU64::new(0),
                bytes_read: AtomicU64::new(0),
            }
        }
    }

    impl RangeReader for MemRangeReader {
        fn len(&self) -> u64 {
            self.data.len() as u64
        }
        fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>, String> {
            let s = offset as usize;
            let e = s + len;
            self.requests.fetch_add(1, Ordering::Relaxed);
            self.bytes_read.fetch_add(len as u64, Ordering::Relaxed);
            Ok(self.data[s..e].to_vec())
        }
        fn open_stream(&self, offset: u64, len: u64) -> Result<Box<dyn Read>, String> {
            let s = offset as usize;
            let e = s + len as usize;
            Ok(Box::new(Cursor::new(self.data[s..e].to_vec())))
        }
        fn stats(&self) -> RangeStats {
            RangeStats {
                requests: self.requests.load(Ordering::Relaxed),
                bytes_read: self.bytes_read.load(Ordering::Relaxed),
            }
        }
    }

    fn build_synthetic_zip64(entries: &[(&str, u16, &[u8], &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, method, compressed, uncompressed) in entries {
            let lhoff = out.len() as u64;
            let c = crc32(uncompressed);
            // Local file header
            out.extend_from_slice(&SIG_LOCAL_FILE_HDR.to_le_bytes());
            out.extend_from_slice(&45u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&c.to_le_bytes());
            out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            out.extend_from_slice(&(uncompressed.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(compressed);

            // Central directory header using ZIP64 extra field for all 64-bit fields
            let mut extra = Vec::new();
            extra.extend_from_slice(&ZIP64_EXTRA_ID.to_le_bytes());
            extra.extend_from_slice(&24u16.to_le_bytes());
            extra.extend_from_slice(&(uncompressed.len() as u64).to_le_bytes());
            extra.extend_from_slice(&(compressed.len() as u64).to_le_bytes());
            extra.extend_from_slice(&lhoff.to_le_bytes());

            cd.extend_from_slice(&SIG_CENTRAL_DIR_HDR.to_le_bytes());
            cd.extend_from_slice(&45u16.to_le_bytes());
            cd.extend_from_slice(&45u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&c.to_le_bytes());
            cd.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
            cd.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&(extra.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
            cd.extend_from_slice(&extra);
        }

        let cd_off = out.len() as u64;
        let cd_size = cd.len() as u64;
        out.extend_from_slice(&cd);

        let z64_off = out.len() as u64;
        out.extend_from_slice(&SIG_ZIP64_EOCD.to_le_bytes());
        out.extend_from_slice(&44u64.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u64).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u64).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());

        out.extend_from_slice(&SIG_ZIP64_LOCATOR.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&z64_off.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());

        out.extend_from_slice(&SIG_EOCD.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0xffffu16.to_le_bytes());
        out.extend_from_slice(&0xffffu16.to_le_bytes());
        out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn selective_zip64_extracts_store_and_deflate_entries() {
        let deflate_payload = [0x01, 0x05, 0x00, 0xfa, 0xff, b'h', b'e', b'l', b'l', b'o'];
        let big_dummy = vec![0xab; 128 * 1024];
        let zip = build_synthetic_zip64(&[
            ("big.dmg", METHOD_STORE, &big_dummy, &big_dummy),
            ("BuildManifest.plist", METHOD_DEFLATE, &deflate_payload, b"hello"),
        ]);
        let reader = MemRangeReader::new(zip);
        let index = ZipArchiveIndex::open(&reader).unwrap();
        assert_eq!(index.entries.len(), 2);

        let bm = index.find("BuildManifest.plist").unwrap();
        let extracted = index.extract_entry(&reader, bm, 1024).unwrap();
        assert_eq!(extracted, b"hello");

        // Verify we never read the 128 KiB big.dmg entry!
        assert!(reader.stats().bytes_read < 70 * 1024);
    }

    #[test]
    fn zip64_extract_entry_rejects_oversized_compressed_size_before_read() {
        let zip = build_synthetic_zip64(&[("ok.txt", METHOD_STORE, b"hi", b"hi")]);
        let reader = MemRangeReader::new(zip);
        let index = ZipArchiveIndex::open(&reader).unwrap();
        let reqs_before = reader.stats().requests;

        let crafted = ZipEntry {
            name: "crafted.bin".to_string(),
            compression_method: METHOD_DEFLATE,
            crc32: 0,
            compressed_size: 10 * 1024 * 1024 * 1024,
            uncompressed_size: 100,
            local_header_offset: 0,
        };
        let err = index.extract_entry(&reader, &crafted, 1024 * 1024).unwrap_err();
        assert!(
            err.contains("compressed size"),
            "unexpected error: {err}"
        );
        assert_eq!(
            reader.stats().requests,
            reqs_before,
            "oversized compressed entry must fail before any range read"
        );
    }
}
