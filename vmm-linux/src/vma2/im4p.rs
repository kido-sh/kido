//! Apple `IMG4`/`IM4P` DER container unwrapper and `complzss` LZSS decompressor.

use crate::lzfse;

const DER_TAG_INTEGER: u8 = 0x02;
const DER_TAG_OCTET_STRING: u8 = 0x04;
const DER_TAG_IA5_STRING: u8 = 0x16;
const DER_TAG_SEQUENCE: u8 = 0x30;
const DER_TAG_SET: u8 = 0x31;
const DER_HIGH_TAG_MASK: u8 = 0x1f;
const DER_MAX_HIGH_TAG_BYTES: usize = 8;
const DER_LONG_LEN_FLAG: u8 = 0x80;
const DER_MAX_LEN_BYTES: usize = 4;

const COMPLZSS_MAGIC: &[u8; 8] = b"complzss";
const COMPLZSS_HEADER_SIZE: usize = 0x180;
const COMPLZSS_UNCOMPRESSED_LEN_OFF: usize = 12;
const COMPLZSS_COMPRESSED_LEN_OFF: usize = 16;
const COMPLZSS_DEFAULT_CAP: usize = 64 * 1024 * 1024;

const LZSS_RING_SIZE: usize = 4096;
const LZSS_LOOKAHEAD: usize = 18;
const LZSS_MATCH_THRESHOLD: usize = 2;

/// Hard upper bound for decompressed IM4P payloads to prevent decompression bombs.
pub const MAX_UNPACKED_PAYLOAD_BYTES: usize = 256 * 1024 * 1024;

/// Maximum length of `/chosen/manifest-properties/love` (`MANP` `vnum`/`pave` OS version).
pub const VMA2_OS_VERSION_MAX_LEN: usize = 47;

/// Validates a canonical 36-character non-nil UUID string and returns its
/// uppercase representation.
pub fn validate_uuid_str(s: &str) -> Result<String, String> {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return Err(format!(
            "invalid vma2 UUID '{s}' (expected 36-character canonical UUID)"
        ));
    }
    let mut all_zero = true;
    for (i, &b) in bytes.iter().enumerate() {
        let expected_dash = matches!(i, 8 | 13 | 18 | 23);
        if expected_dash {
            if b != b'-' {
                return Err(format!("invalid vma2 UUID '{s}'"));
            }
        } else if !b.is_ascii_hexdigit() {
            return Err(format!("invalid vma2 UUID '{s}'"));
        } else if b != b'0' {
            all_zero = false;
        }
    }
    if all_zero {
        return Err(format!(
            "invalid vma2 UUID '{s}' (all-zero nil UUID is not allowed)"
        ));
    }
    Ok(s.to_ascii_uppercase())
}

/// Validates a `vma2` OS version string (`1..=47` printable non-whitespace ASCII
/// bytes without NUL, e.g. `26.3.91.0.0,0`).
pub fn validate_os_version_str(s: &str) -> Result<&str, String> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > VMA2_OS_VERSION_MAX_LEN {
        return Err(format!(
            "invalid vma2 OS version '{s}' (expected 1..={VMA2_OS_VERSION_MAX_LEN} ASCII bytes)"
        ));
    }
    if !bytes.iter().all(u8::is_ascii_graphic) {
        return Err(format!(
            "invalid vma2 OS version '{s}' (expected printable non-whitespace ASCII without NUL)"
        ));
    }
    Ok(s)
}

#[derive(Clone, Copy)]
struct DerTlv {
    tag: u8,
    hdr_off: usize,
    val_off: usize,
    val_len: usize,
    end_off: usize,
}

fn parse_der_tlv(buf: &[u8], limit: usize, off: usize) -> Option<DerTlv> {
    if limit > buf.len() || off.checked_add(2)? > limit {
        return None;
    }
    let tag = buf[off];
    let mut len_off = off + 1;
    if (tag & DER_HIGH_TAG_MASK) == DER_HIGH_TAG_MASK {
        let mut consumed = 0usize;
        let mut tag_num = 0u64;
        loop {
            if len_off >= limit || consumed >= DER_MAX_HIGH_TAG_BYTES {
                return None;
            }
            let b = buf[len_off];
            // Canonical DER base-128 high-tag encoding forbids a leading 0x80 octet.
            if consumed == 0 && b == 0x80 {
                return None;
            }
            tag_num = (tag_num << 7) | u64::from(b & 0x7f);
            len_off += 1;
            consumed += 1;
            if (b & 0x80) == 0 {
                break;
            }
        }
        // Tag numbers 0..=30 MUST use the single-octet low-tag form in DER.
        if tag_num < 31 || len_off >= limit {
            return None;
        }
    }
    let l0 = buf[len_off];
    let (val_off, val_len) = if (l0 & DER_LONG_LEN_FLAG) != 0 {
        let nb = (l0 & !DER_LONG_LEN_FLAG) as usize;
        if nb == 0 || nb > DER_MAX_LEN_BYTES || len_off.checked_add(1 + nb)? > limit {
            return None;
        }
        // Canonical DER forbids leading 0x00 length bytes and long-form lengths < 0x80.
        if buf[len_off + 1] == 0 {
            return None;
        }
        let mut v = 0usize;
        for i in 0..nb {
            v = (v << 8) | (buf[len_off + 1 + i] as usize);
        }
        if v < 0x80 {
            return None;
        }
        (len_off + 1 + nb, v)
    } else {
        (len_off + 1, l0 as usize)
    };
    let end_off = val_off.checked_add(val_len)?;
    if end_off > limit {
        return None;
    }
    Some(DerTlv {
        tag,
        hdr_off: off,
        val_off,
        val_len,
        end_off,
    })
}

/// Decompresses an Apple `complzss` LZSS stream (4 KiB sliding window).
pub fn decompress_lzss(src: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    let cap = expected_len.min(MAX_UNPACKED_PAYLOAD_BYTES);
    let mut ring = [b' '; LZSS_RING_SIZE + LZSS_LOOKAHEAD - 1];
    let mut r = LZSS_RING_SIZE - LZSS_LOOKAHEAD;
    let mut out = Vec::with_capacity(cap.min(16 * 1024 * 1024));
    let mut si = 0usize;
    let mut flags: u32 = 0;

    loop {
        flags >>= 1;
        if (flags & 0x100) == 0 {
            if si >= src.len() {
                break;
            }
            flags = (src[si] as u32) | 0xff00;
            si += 1;
        }
        if (flags & 1) != 0 {
            if si >= src.len() || out.len() >= cap {
                break;
            }
            let c = src[si];
            si += 1;
            out.push(c);
            ring[r] = c;
            r = (r + 1) & (LZSS_RING_SIZE - 1);
        } else {
            if si + 1 >= src.len() {
                break;
            }
            let mut idx = src[si] as usize;
            let j_raw = src[si + 1] as usize;
            si += 2;
            idx |= (j_raw & 0xf0) << 4;
            let count = (j_raw & 0x0f) + LZSS_MATCH_THRESHOLD;
            for k in 0..=count {
                if out.len() >= cap {
                    break;
                }
                let c = ring[(idx + k) & (LZSS_RING_SIZE - 1)];
                out.push(c);
                ring[r] = c;
                r = (r + 1) & (LZSS_RING_SIZE - 1);
            }
        }
    }
    Ok(out)
}

fn is_lzfse_payload(pay: &[u8]) -> bool {
    pay.len() >= 4
        && (pay.starts_with(b"bvx2")
            || pay.starts_with(b"bvx1")
            || pay.starts_with(b"bvxn")
            || pay.starts_with(b"bvx-"))
}

/// Unwraps an Apple `IMG4` or `IM4P` container and decompresses LZFSE or `complzss`
/// payloads with a caller-specified upper bound `max_output_bytes` (clamped to
/// [`MAX_UNPACKED_PAYLOAD_BYTES`]), or returns `raw` unchanged if it is not
/// wrapped in an IMG4/IM4P envelope.
pub fn unwrap_im4p_or_raw_bounded(
    raw: &[u8],
    max_output_bytes: usize,
) -> Result<Vec<u8>, String> {
    let cap = max_output_bytes.min(MAX_UNPACKED_PAYLOAD_BYTES);
    let passthrough = || {
        if raw.len() > cap {
            return Err(format!(
                "raw payload length {} exceeds limit {cap}",
                raw.len()
            ));
        }
        Ok(raw.to_vec())
    };
    if raw.len() < 16 || raw[0] != DER_TAG_SEQUENCE {
        return passthrough();
    }
    let Some(top) = parse_der_tlv(raw, raw.len(), 0) else {
        return passthrough();
    };
    let Some(t0) = parse_der_tlv(raw, top.end_off, top.val_off) else {
        return passthrough();
    };
    if t0.tag != DER_TAG_IA5_STRING || t0.val_len != 4 {
        return passthrough();
    }
    let magic = &raw[t0.val_off..t0.end_off];
    let im4p = if magic == b"IMG4" {
        let Some(seq) = parse_der_tlv(raw, top.end_off, t0.end_off) else {
            return passthrough();
        };
        if seq.tag != DER_TAG_SEQUENCE {
            return passthrough();
        }
        &raw[seq.hdr_off..seq.end_off]
    } else if magic == b"IM4P" {
        &raw[..top.end_off]
    } else {
        return passthrough();
    };

    let s = parse_der_tlv(im4p, im4p.len(), 0)
        .ok_or_else(|| "invalid IM4P outer DER sequence".to_string())?;
    let mg = parse_der_tlv(im4p, s.end_off, s.val_off)
        .ok_or_else(|| "invalid IM4P magic field".to_string())?;
    let ty = parse_der_tlv(im4p, s.end_off, mg.end_off)
        .ok_or_else(|| "invalid IM4P type field".to_string())?;
    let ds = parse_der_tlv(im4p, s.end_off, ty.end_off)
        .ok_or_else(|| "invalid IM4P description field".to_string())?;
    let dt = parse_der_tlv(im4p, s.end_off, ds.end_off)
        .ok_or_else(|| "invalid IM4P payload field".to_string())?;
    if dt.tag != DER_TAG_OCTET_STRING {
        return Err(format!(
            "expected IM4P OCTET STRING ({DER_TAG_OCTET_STRING:#x}), got {:#x}",
            dt.tag
        ));
    }

    let pay = &im4p[dt.val_off..dt.end_off];
    if is_lzfse_payload(pay) {
        return lzfse::decompress(pay, cap);
    }
    if pay.len() >= COMPLZSS_HEADER_SIZE && pay.starts_with(COMPLZSS_MAGIC) {
        let usz = u32::from_be_bytes(
            pay[COMPLZSS_UNCOMPRESSED_LEN_OFF..COMPLZSS_UNCOMPRESSED_LEN_OFF + 4]
                .try_into()
                .unwrap(),
        ) as usize;
        let csz = u32::from_be_bytes(
            pay[COMPLZSS_COMPRESSED_LEN_OFF..COMPLZSS_COMPRESSED_LEN_OFF + 4]
                .try_into()
                .unwrap(),
        ) as usize;
        if usz > cap {
            return Err(format!(
                "complzss uncompressed length {usz} exceeds limit {cap}"
            ));
        }
        let expected = if usz == 0 {
            COMPLZSS_DEFAULT_CAP.min(cap)
        } else {
            usz
        };
        let end = COMPLZSS_HEADER_SIZE.saturating_add(csz).min(pay.len());
        return decompress_lzss(&pay[COMPLZSS_HEADER_SIZE..end], expected);
    }
    if pay.len() > cap {
        return Err(format!(
            "IM4P payload length {} exceeds limit {cap}",
            pay.len()
        ));
    }
    Ok(pay.to_vec())
}

/// Unwraps an Apple `IMG4` or `IM4P` container and decompresses LZFSE or `complzss`
/// payloads, or returns `raw` unchanged if it is not wrapped in an IMG4/IM4P envelope.
pub fn unwrap_im4p_or_raw(raw: &[u8]) -> Result<Vec<u8>, String> {
    unwrap_im4p_or_raw_bounded(raw, MAX_UNPACKED_PAYLOAD_BYTES)
}

/// Strictly parses a DER `IM4P` container and returns its 4-byte payload type tag
/// (for example `b"cssy"`, `b"casy"`, `b"trcs"`, `b"trca"`).
#[allow(dead_code)]
pub fn inspect_im4p_type(raw: &[u8]) -> Result<[u8; 4], String> {
    if raw.len() < 16 || raw[0] != DER_TAG_SEQUENCE {
        return Err("IM4P: missing outer DER SEQUENCE".to_string());
    }
    let top = parse_der_tlv(raw, raw.len(), 0)
        .ok_or_else(|| "IM4P: malformed outer DER SEQUENCE".to_string())?;
    if top.end_off != raw.len() {
        return Err(format!(
            "IM4P: trailing {} bytes after outer DER SEQUENCE",
            raw.len() - top.end_off
        ));
    }
    let mg = parse_der_tlv(raw, top.end_off, top.val_off)
        .ok_or_else(|| "IM4P: missing magic field".to_string())?;
    if mg.tag != DER_TAG_IA5_STRING || &raw[mg.val_off..mg.end_off] != b"IM4P" {
        return Err("IM4P: magic field is not IA5String 'IM4P'".to_string());
    }
    let ty = parse_der_tlv(raw, top.end_off, mg.end_off)
        .ok_or_else(|| "IM4P: missing type tag field".to_string())?;
    if ty.tag != DER_TAG_IA5_STRING || ty.val_len != 4 {
        return Err("IM4P: type tag must be a 4-byte IA5String".to_string());
    }
    let ds = parse_der_tlv(raw, top.end_off, ty.end_off)
        .ok_or_else(|| "IM4P: missing description field".to_string())?;
    if ds.tag != DER_TAG_IA5_STRING {
        return Err("IM4P: description field is not IA5String".to_string());
    }
    let dt = parse_der_tlv(raw, top.end_off, ds.end_off)
        .ok_or_else(|| "IM4P: missing payload field".to_string())?;
    if dt.tag != DER_TAG_OCTET_STRING {
        return Err(format!(
            "IM4P: expected payload OCTET STRING ({DER_TAG_OCTET_STRING:#x}), got {:#x}",
            dt.tag
        ));
    }
    if dt.val_len == 0 {
        return Err("IM4P: payload OCTET STRING is empty".to_string());
    }
    if dt.end_off != top.end_off {
        return Err(format!(
            "IM4P: unexpected {} trailing bytes inside outer SEQUENCE",
            top.end_off - dt.end_off
        ));
    }
    let mut tag = [0u8; 4];
    tag.copy_from_slice(&raw[ty.val_off..ty.end_off]);
    Ok(tag)
}

/// Metadata extracted from a validated Apple Image4 manifest (`IM4M`).
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Im4mSummary {
    pub raw_bytes: usize,
    pub os_version: Option<String>,
    pub sdom: Option<u64>,
    pub board_id: Option<u64>,
    pub chip_id: Option<u64>,
    pub has_ecid: bool,
}

fn decode_der_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || (bytes[0] & 0x80) != 0 {
        return None;
    }
    // Canonical DER INTEGER encoding forbids redundant leading 0x00 bytes.
    if bytes.len() > 1 && bytes[0] == 0 && (bytes[1] & 0x80) == 0 {
        return None;
    }
    let trimmed = if bytes[0] == 0 && bytes.len() > 1 {
        &bytes[1..]
    } else {
        bytes
    };
    if trimmed.len() > 8 {
        return None;
    }
    let mut val = 0u64;
    for &b in trimmed {
        val = (val << 8) | u64::from(b);
    }
    Some(val)
}

fn parse_manp_set(
    buf: &[u8],
    start: usize,
    end: usize,
    summary: &mut Im4mSummary,
) -> Result<(), String> {
    const MAX_MANP_ITEMS: usize = 256;
    let mut pos = start;
    let mut items = 0usize;
    while pos < end {
        if items >= MAX_MANP_ITEMS {
            return Err(format!(
                "IM4M: MANP exceeds maximum entry count ({MAX_MANP_ITEMS})"
            ));
        }
        items += 1;
        let wrapper = parse_der_tlv(buf, end, pos)
            .ok_or_else(|| "IM4M: malformed DER TLV inside MANP set".to_string())?;
        pos = wrapper.end_off;
        let seq = parse_der_tlv(buf, wrapper.end_off, wrapper.val_off)
            .ok_or_else(|| "IM4M: malformed DER inside MANP property wrapper".to_string())?;
        if seq.tag != DER_TAG_SEQUENCE || seq.end_off != wrapper.end_off {
            return Err("IM4M: MANP property wrapper must contain a single SEQUENCE".to_string());
        }
        let key_tlv = parse_der_tlv(buf, seq.end_off, seq.val_off)
            .ok_or_else(|| "IM4M: missing key inside MANP property".to_string())?;
        if key_tlv.tag != DER_TAG_IA5_STRING || key_tlv.val_len != 4 {
            return Err("IM4M: MANP property key must be a 4-byte IA5String".to_string());
        }
        let val_tlv = parse_der_tlv(buf, seq.end_off, key_tlv.end_off)
            .ok_or_else(|| "IM4M: missing value inside MANP property".to_string())?;
        if val_tlv.end_off != seq.end_off {
            return Err("IM4M: trailing fields inside MANP property SEQUENCE".to_string());
        }
        let key = &buf[key_tlv.val_off..key_tlv.end_off];
        let val = &buf[val_tlv.val_off..val_tlv.end_off];
        match key {
            b"vnum" | b"pave" => {
                if val_tlv.tag != DER_TAG_IA5_STRING && val_tlv.tag != DER_TAG_OCTET_STRING {
                    return Err("IM4M: MANP vnum/pave value must be string/octet bytes".to_string());
                }
                let s = std::str::from_utf8(val)
                    .map_err(|_| "IM4M: MANP vnum/pave value is not valid UTF-8".to_string())?;
                validate_os_version_str(s)
                    .map_err(|e| format!("IM4M: invalid MANP vnum/pave value: {e}"))?;
                if let Some(ref existing) = summary.os_version {
                    if existing != s {
                        return Err(format!(
                            "IM4M: conflicting MANP vnum/pave values ({existing:?} vs {s:?})"
                        ));
                    }
                } else {
                    summary.os_version = Some(s.to_string());
                }
            }
            b"SDOM" => {
                if val_tlv.tag != DER_TAG_INTEGER {
                    return Err("IM4M: MANP SDOM must be INTEGER".to_string());
                }
                let n = decode_der_u64(val)
                    .ok_or_else(|| "IM4M: invalid DER INTEGER for MANP SDOM".to_string())?;
                if let Some(prev) = summary.sdom {
                    if prev != n {
                        return Err(format!("IM4M: conflicting MANP SDOM ({prev} vs {n})"));
                    }
                }
                summary.sdom = Some(n);
            }
            b"BORD" => {
                if val_tlv.tag != DER_TAG_INTEGER {
                    return Err("IM4M: MANP BORD must be INTEGER".to_string());
                }
                let n = decode_der_u64(val)
                    .ok_or_else(|| "IM4M: invalid DER INTEGER for MANP BORD".to_string())?;
                if let Some(prev) = summary.board_id {
                    if prev != n {
                        return Err(format!("IM4M: conflicting MANP BORD ({prev:#x} vs {n:#x})"));
                    }
                }
                summary.board_id = Some(n);
            }
            b"CHIP" => {
                if val_tlv.tag != DER_TAG_INTEGER {
                    return Err("IM4M: MANP CHIP must be INTEGER".to_string());
                }
                let n = decode_der_u64(val)
                    .ok_or_else(|| "IM4M: invalid DER INTEGER for MANP CHIP".to_string())?;
                if let Some(prev) = summary.chip_id {
                    if prev != n {
                        return Err(format!("IM4M: conflicting MANP CHIP ({prev:#x} vs {n:#x})"));
                    }
                }
                summary.chip_id = Some(n);
            }
            b"ECID" => {
                summary.has_ecid = true;
            }
            _ => {}
        }
    }
    Ok(())
}

/// Validates a DER Apple Image4 manifest (`IM4M`) and extracts `MANP` metadata
/// (`vnum`/`pave` OS version, `SDOM`, `BORD`, `CHIP`, and `ECID` presence).
#[allow(dead_code)]
pub fn inspect_im4m(raw: &[u8]) -> Result<Im4mSummary, String> {
    const MAX_BODY_ITEMS: usize = 64;
    const MAX_MANB_ITEMS: usize = 128;

    if raw.len() < 32 || raw[0] != DER_TAG_SEQUENCE {
        return Err("IM4M: missing outer DER SEQUENCE".to_string());
    }
    let top = parse_der_tlv(raw, raw.len(), 0)
        .ok_or_else(|| "IM4M: malformed outer DER SEQUENCE".to_string())?;
    if top.end_off != raw.len() {
        return Err(format!(
            "IM4M: trailing {} bytes after outer DER SEQUENCE",
            raw.len() - top.end_off
        ));
    }
    let mg = parse_der_tlv(raw, top.end_off, top.val_off)
        .ok_or_else(|| "IM4M: missing magic field".to_string())?;
    if mg.tag != DER_TAG_IA5_STRING || &raw[mg.val_off..mg.end_off] != b"IM4M" {
        return Err("IM4M: magic field is not IA5String 'IM4M'".to_string());
    }
    let ver = parse_der_tlv(raw, top.end_off, mg.end_off)
        .ok_or_else(|| "IM4M: missing version INTEGER".to_string())?;
    if ver.tag != DER_TAG_INTEGER || decode_der_u64(&raw[ver.val_off..ver.end_off]).is_none() {
        return Err("IM4M: version field is not a valid non-negative DER INTEGER".to_string());
    }
    let body_set = parse_der_tlv(raw, top.end_off, ver.end_off)
        .ok_or_else(|| "IM4M: missing manifest body SET".to_string())?;
    if body_set.tag != DER_TAG_SET || body_set.val_len == 0 {
        return Err("IM4M: manifest body must be a non-empty SET".to_string());
    }
    let sig = parse_der_tlv(raw, top.end_off, body_set.end_off)
        .ok_or_else(|| "IM4M: missing signature OCTET STRING".to_string())?;
    if sig.tag != DER_TAG_OCTET_STRING || sig.val_len == 0 {
        return Err("IM4M: signature field must be a non-empty OCTET STRING".to_string());
    }
    let certs = parse_der_tlv(raw, top.end_off, sig.end_off)
        .ok_or_else(|| "IM4M: missing certificate chain SEQUENCE".to_string())?;
    if certs.tag != DER_TAG_SEQUENCE || certs.val_len == 0 {
        return Err("IM4M: certificate chain must be a non-empty SEQUENCE".to_string());
    }
    if certs.end_off != top.end_off {
        return Err(format!(
            "IM4M: unexpected {} trailing bytes after certificate chain",
            top.end_off - certs.end_off
        ));
    }
    // Verify certificate chain contains well-formed DER TLV(s).
    let mut cert_pos = certs.val_off;
    while cert_pos < certs.end_off {
        let cert_tlv = parse_der_tlv(raw, certs.end_off, cert_pos)
            .ok_or_else(|| "IM4M: malformed DER inside certificate chain".to_string())?;
        cert_pos = cert_tlv.end_off;
    }

    let mut summary = Im4mSummary {
        raw_bytes: raw.len(),
        os_version: None,
        sdom: None,
        board_id: None,
        chip_id: None,
        has_ecid: false,
    };

    // Walk MANB -> MANP inside body_set (fail-closed on any malformed DER).
    let mut found_manb = false;
    let mut found_manp = false;
    let mut outer_pos = body_set.val_off;
    let mut outer_items = 0usize;
    while outer_pos < body_set.end_off {
        if outer_items >= MAX_BODY_ITEMS {
            return Err(format!(
                "IM4M: manifest body exceeds maximum entry count ({MAX_BODY_ITEMS})"
            ));
        }
        outer_items += 1;
        let manb_wrap = parse_der_tlv(raw, body_set.end_off, outer_pos)
            .ok_or_else(|| "IM4M: malformed DER TLV inside manifest body SET".to_string())?;
        outer_pos = manb_wrap.end_off;
        let manb_seq = parse_der_tlv(raw, manb_wrap.end_off, manb_wrap.val_off)
            .ok_or_else(|| "IM4M: malformed DER inside body wrapper".to_string())?;
        if manb_seq.tag != DER_TAG_SEQUENCE || manb_seq.end_off != manb_wrap.end_off {
            return Err("IM4M: body wrapper must contain a single SEQUENCE".to_string());
        }
        let manb_tag = parse_der_tlv(raw, manb_seq.end_off, manb_seq.val_off)
            .ok_or_else(|| "IM4M: missing tag inside body SEQUENCE".to_string())?;
        if manb_tag.tag != DER_TAG_IA5_STRING || manb_tag.val_len != 4 {
            return Err("IM4M: body tag must be a 4-byte IA5String".to_string());
        }
        let manb_val = parse_der_tlv(raw, manb_seq.end_off, manb_tag.end_off)
            .ok_or_else(|| "IM4M: missing value inside body SEQUENCE".to_string())?;
        if manb_val.end_off != manb_seq.end_off {
            return Err("IM4M: trailing fields inside body SEQUENCE".to_string());
        }
        if &raw[manb_tag.val_off..manb_tag.end_off] != b"MANB" {
            continue;
        }
        if found_manb {
            return Err("IM4M: duplicate MANB section".to_string());
        }
        if manb_val.tag != DER_TAG_SET || manb_val.val_len == 0 {
            return Err("IM4M: MANB payload must be a non-empty SET".to_string());
        }
        found_manb = true;

        let mut inner_pos = manb_val.val_off;
        let mut inner_items = 0usize;
        while inner_pos < manb_val.end_off {
            if inner_items >= MAX_MANB_ITEMS {
                return Err(format!(
                    "IM4M: MANB exceeds maximum entry count ({MAX_MANB_ITEMS})"
                ));
            }
            inner_items += 1;
            let prop_wrap = parse_der_tlv(raw, manb_val.end_off, inner_pos)
                .ok_or_else(|| "IM4M: malformed DER TLV inside MANB SET".to_string())?;
            inner_pos = prop_wrap.end_off;
            let prop_seq = parse_der_tlv(raw, prop_wrap.end_off, prop_wrap.val_off)
                .ok_or_else(|| "IM4M: malformed DER inside MANB entry".to_string())?;
            if prop_seq.tag != DER_TAG_SEQUENCE || prop_seq.end_off != prop_wrap.end_off {
                return Err("IM4M: MANB entry wrapper must contain a single SEQUENCE".to_string());
            }
            let prop_tag = parse_der_tlv(raw, prop_seq.end_off, prop_seq.val_off)
                .ok_or_else(|| "IM4M: missing tag inside MANB entry".to_string())?;
            if prop_tag.tag != DER_TAG_IA5_STRING || prop_tag.val_len != 4 {
                return Err("IM4M: MANB entry tag must be a 4-byte IA5String".to_string());
            }
            let prop_val = parse_der_tlv(raw, prop_seq.end_off, prop_tag.end_off)
                .ok_or_else(|| "IM4M: missing value inside MANB entry".to_string())?;
            if prop_val.end_off != prop_seq.end_off {
                return Err("IM4M: trailing fields inside MANB entry SEQUENCE".to_string());
            }
            if &raw[prop_tag.val_off..prop_tag.end_off] == b"MANP" {
                if found_manp {
                    return Err("IM4M: duplicate MANP section".to_string());
                }
                if prop_val.tag != DER_TAG_SET || prop_val.val_len == 0 {
                    return Err("IM4M: MANP payload must be a non-empty SET".to_string());
                }
                found_manp = true;
                parse_manp_set(raw, prop_val.val_off, prop_val.end_off, &mut summary)?;
            }
        }
    }

    if !found_manb {
        return Err("IM4M: missing required MANB section".to_string());
    }
    if !found_manp {
        return Err("IM4M: missing required MANP section".to_string());
    }

    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unwrap_im4p_der_raw_payload() {
        let body = [
            DER_TAG_IA5_STRING,
            4,
            b'I',
            b'M',
            b'4',
            b'P',
            DER_TAG_IA5_STRING,
            4,
            b't',
            b'e',
            b's',
            b't',
            DER_TAG_IA5_STRING,
            4,
            b'd',
            b'e',
            b's',
            b'c',
            DER_TAG_OCTET_STRING,
            5,
            b'h',
            b'e',
            b'l',
            b'l',
            b'o',
        ];
        let mut der = vec![DER_TAG_SEQUENCE, body.len() as u8];
        der.extend_from_slice(&body);
        assert_eq!(unwrap_im4p_or_raw(&der).unwrap(), b"hello");
    }

    #[test]
    fn non_im4p_bytes_pass_through_unchanged() {
        let raw = b"raw-kernel-or-dt-payload-bytes";
        assert_eq!(unwrap_im4p_or_raw(raw).unwrap(), raw);
    }

    fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if val.len() < 0x80 {
            out.push(val.len() as u8);
        } else if val.len() <= 0xff {
            out.push(0x81);
            out.push(val.len() as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(val.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(val);
        out
    }

    fn der_private_4cc(fourcc: &[u8; 4], inner: &[u8]) -> Vec<u8> {
        let n = u32::from_be_bytes(*fourcc);
        let mut vlq = Vec::new();
        for shift in [28, 21, 14, 7, 0] {
            let chunk = ((n >> shift) & 0x7f) as u8;
            if !vlq.is_empty() || chunk != 0 || shift == 0 {
                vlq.push(if shift > 0 { chunk | 0x80 } else { chunk });
            }
        }
        let mut out = vec![0xff];
        out.extend_from_slice(&vlq);
        if inner.len() < 0x80 {
            out.push(inner.len() as u8);
        } else if inner.len() <= 0xff {
            out.push(0x81);
            out.push(inner.len() as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(inner.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(inner);
        out
    }

    #[test]
    fn inspect_im4p_type_validates_tag_and_rejects_empty_payload_or_trailing_bytes() {
        let mut inner = Vec::new();
        inner.extend_from_slice(&der_tlv(DER_TAG_IA5_STRING, b"IM4P"));
        inner.extend_from_slice(&der_tlv(DER_TAG_IA5_STRING, b"cssy"));
        inner.extend_from_slice(&der_tlv(DER_TAG_IA5_STRING, b"root_hash"));
        inner.extend_from_slice(&der_tlv(DER_TAG_OCTET_STRING, &[0xaa; 48]));
        let mut der = der_tlv(DER_TAG_SEQUENCE, &inner);

        assert_eq!(inspect_im4p_type(&der).unwrap(), *b"cssy");

        // Trailing bytes after outer SEQUENCE.
        der.push(0x00);
        assert!(inspect_im4p_type(&der).is_err());
        assert!(inspect_im4p_type(b"not-an-im4p").is_err());

        // Empty payload OCTET STRING.
        let mut empty_pay = Vec::new();
        empty_pay.extend_from_slice(&der_tlv(DER_TAG_IA5_STRING, b"IM4P"));
        empty_pay.extend_from_slice(&der_tlv(DER_TAG_IA5_STRING, b"cssy"));
        empty_pay.extend_from_slice(&der_tlv(DER_TAG_IA5_STRING, b"root_hash"));
        empty_pay.extend_from_slice(&der_tlv(DER_TAG_OCTET_STRING, &[]));
        assert!(inspect_im4p_type(&der_tlv(DER_TAG_SEQUENCE, &empty_pay)).is_err());

        // Unexpected trailing element inside outer SEQUENCE.
        let mut inner_tail = inner.clone();
        inner_tail.extend_from_slice(&der_tlv(DER_TAG_INTEGER, &[1]));
        assert!(inspect_im4p_type(&der_tlv(DER_TAG_SEQUENCE, &inner_tail)).is_err());
    }

    #[test]
    fn der_parser_rejects_non_canonical_tags_lengths_and_integers() {
        // High-tag with leading 0x80 continuation byte.
        assert!(parse_der_tlv(&[0xff, 0x80, 0x20, 0x01, 0x00], 5, 0).is_none());
        // High-tag encoding tag number < 31 (30 = 0x1e).
        assert!(parse_der_tlv(&[0xff, 0x1e, 0x01, 0x00], 4, 0).is_none());
        // Long-form length for value < 0x80 (0x81 0x05).
        assert!(parse_der_tlv(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5], 8, 0).is_none());
        // Overlong length with leading 0x00 (0x82 0x00 0x80 ...).
        let mut overlong_len = vec![0x04, 0x82, 0x00, 0x80];
        overlong_len.extend_from_slice(&[0u8; 0x80]);
        assert!(parse_der_tlv(&overlong_len, overlong_len.len(), 0).is_none());
        // Non-minimal DER INTEGER ([0x00, 0x01]) rejected; minimal ([0x00], [0x01], [0x00, 0x80]) accepted.
        assert_eq!(decode_der_u64(&[0x00]), Some(0));
        assert_eq!(decode_der_u64(&[0x01]), Some(1));
        assert_eq!(decode_der_u64(&[0x00, 0x80]), Some(0x80));
        assert_eq!(decode_der_u64(&[0x00, 0x01]), None);
        assert_eq!(decode_der_u64(&[0x00, 0x00]), None);
        assert_eq!(decode_der_u64(&[0x80]), None);
    }

    #[test]
    fn unwrap_im4p_or_raw_bounded_enforces_limit_on_lzfse_payload() {
        let mut lzfse_raw = Vec::new();
        lzfse_raw.extend_from_slice(b"bvx-");
        lzfse_raw.extend_from_slice(&256u32.to_le_bytes());
        lzfse_raw.extend_from_slice(&[0x5au8; 256]);
        lzfse_raw.extend_from_slice(b"bvx$");

        let mut inner = Vec::new();
        inner.extend_from_slice(&der_tlv(DER_TAG_IA5_STRING, b"IM4P"));
        inner.extend_from_slice(&der_tlv(DER_TAG_IA5_STRING, b"trcs"));
        inner.extend_from_slice(&der_tlv(DER_TAG_IA5_STRING, b"tc"));
        inner.extend_from_slice(&der_tlv(DER_TAG_OCTET_STRING, &lzfse_raw));
        let im4p = der_tlv(DER_TAG_SEQUENCE, &inner);

        assert_eq!(unwrap_im4p_or_raw_bounded(&im4p, 256).unwrap().len(), 256);
        assert!(unwrap_im4p_or_raw_bounded(&im4p, 128).is_err());
    }

    fn build_im4m_from_manp(
        manp_entries: &[u8],
        sig: &[u8],
        certs: &[u8],
        extra_top: &[u8],
    ) -> Vec<u8> {
        let mut manp_body = der_tlv(DER_TAG_IA5_STRING, b"MANP");
        manp_body.extend_from_slice(&der_tlv(DER_TAG_SET, manp_entries));
        let manp_wrapped = der_private_4cc(b"MANP", &der_tlv(DER_TAG_SEQUENCE, &manp_body));

        let mut manb_body = der_tlv(DER_TAG_IA5_STRING, b"MANB");
        manb_body.extend_from_slice(&der_tlv(DER_TAG_SET, &manp_wrapped));
        let manb_wrapped = der_private_4cc(b"MANB", &der_tlv(DER_TAG_SEQUENCE, &manb_body));

        let mut im4m_body = Vec::new();
        im4m_body.extend_from_slice(&der_tlv(DER_TAG_IA5_STRING, b"IM4M"));
        im4m_body.extend_from_slice(&der_tlv(DER_TAG_INTEGER, &[0]));
        im4m_body.extend_from_slice(&der_tlv(DER_TAG_SET, &manb_wrapped));
        im4m_body.extend_from_slice(&der_tlv(DER_TAG_OCTET_STRING, sig));
        im4m_body.extend_from_slice(&der_tlv(DER_TAG_SEQUENCE, certs));
        im4m_body.extend_from_slice(extra_top);
        der_tlv(DER_TAG_SEQUENCE, &im4m_body)
    }

    #[test]
    fn inspect_im4m_parses_global_ticket_manp_and_fails_closed_on_malformed() {
        let mut manp_entries = Vec::new();
        for (k, v) in [
            (b"vnum", der_tlv(DER_TAG_IA5_STRING, b"26.3.91.0.0,0")),
            (b"SDOM", der_tlv(DER_TAG_INTEGER, &[1])),
            (b"BORD", der_tlv(DER_TAG_INTEGER, &[0x20])),
            (b"CHIP", der_tlv(DER_TAG_INTEGER, &[0x00, 0xfe, 0x00])),
        ] {
            let mut kv = der_tlv(DER_TAG_IA5_STRING, k);
            kv.extend_from_slice(&v);
            let seq = der_tlv(DER_TAG_SEQUENCE, &kv);
            manp_entries.extend_from_slice(&der_private_4cc(k, &seq));
        }
        let dummy_cert = der_tlv(DER_TAG_SEQUENCE, &[DER_TAG_INTEGER, 1, 1]);
        let im4m = build_im4m_from_manp(&manp_entries, &[0x55; 16], &dummy_cert, &[]);

        let summary = inspect_im4m(&im4m).unwrap();
        assert_eq!(summary.os_version.as_deref(), Some("26.3.91.0.0,0"));
        assert_eq!(summary.sdom, Some(1));
        assert_eq!(summary.board_id, Some(0x20));
        assert_eq!(summary.chip_id, Some(0xfe00));
        assert!(!summary.has_ecid);

        // Truncation, outer trailing byte, empty sig, empty certs, and extra top-level field.
        assert!(inspect_im4m(&im4m[..im4m.len() - 4]).is_err());
        let mut with_tail = im4m.clone();
        with_tail.push(0);
        assert!(inspect_im4m(&with_tail).is_err());
        assert!(inspect_im4m(&build_im4m_from_manp(&manp_entries, &[], &dummy_cert, &[])).is_err());
        assert!(inspect_im4m(&build_im4m_from_manp(&manp_entries, &[0x55; 16], &[], &[])).is_err());
        assert!(inspect_im4m(&build_im4m_from_manp(
            &manp_entries,
            &[0x55; 16],
            &dummy_cert,
            &der_tlv(DER_TAG_INTEGER, &[7]),
        ))
        .is_err());

        // Conflicting vnum vs pave fails closed.
        let mut conflicting = manp_entries.clone();
        let mut kv_pave = der_tlv(DER_TAG_IA5_STRING, b"pave");
        kv_pave.extend_from_slice(&der_tlv(DER_TAG_IA5_STRING, b"26.3.92.0.0,0"));
        conflicting.extend_from_slice(&der_private_4cc(b"pave", &der_tlv(DER_TAG_SEQUENCE, &kv_pave)));
        let err = inspect_im4m(&build_im4m_from_manp(
            &conflicting,
            &[0x55; 16],
            &dummy_cert,
            &[],
        ))
        .unwrap_err();
        assert!(err.contains("conflicting"), "unexpected conflict error: {err}");

        // Malformed DER inside MANB fails closed instead of silently breaking.
        let mut bad_manb_body = der_tlv(DER_TAG_IA5_STRING, b"MANB");
        bad_manb_body.extend_from_slice(&der_tlv(DER_TAG_SET, &[0xff, 0x80, 0x01]));
        let bad_manb_wrap = der_private_4cc(b"MANB", &der_tlv(DER_TAG_SEQUENCE, &bad_manb_body));
        let mut bad_im4m_body = Vec::new();
        bad_im4m_body.extend_from_slice(&der_tlv(DER_TAG_IA5_STRING, b"IM4M"));
        bad_im4m_body.extend_from_slice(&der_tlv(DER_TAG_INTEGER, &[0]));
        bad_im4m_body.extend_from_slice(&der_tlv(DER_TAG_SET, &bad_manb_wrap));
        bad_im4m_body.extend_from_slice(&der_tlv(DER_TAG_OCTET_STRING, &[0x55; 16]));
        bad_im4m_body.extend_from_slice(&der_tlv(DER_TAG_SEQUENCE, &dummy_cert));
        assert!(inspect_im4m(&der_tlv(DER_TAG_SEQUENCE, &bad_im4m_body)).is_err());

        // Missing MANB fails closed.
        let mut other_body = der_tlv(DER_TAG_IA5_STRING, b"OTHR");
        other_body.extend_from_slice(&der_tlv(DER_TAG_INTEGER, &[1]));
        let other_wrap = der_private_4cc(b"OTHR", &der_tlv(DER_TAG_SEQUENCE, &other_body));
        let mut no_manb = Vec::new();
        no_manb.extend_from_slice(&der_tlv(DER_TAG_IA5_STRING, b"IM4M"));
        no_manb.extend_from_slice(&der_tlv(DER_TAG_INTEGER, &[0]));
        no_manb.extend_from_slice(&der_tlv(DER_TAG_SET, &other_wrap));
        no_manb.extend_from_slice(&der_tlv(DER_TAG_OCTET_STRING, &[0x55; 16]));
        no_manb.extend_from_slice(&der_tlv(DER_TAG_SEQUENCE, &dummy_cert));
        let err = inspect_im4m(&der_tlv(DER_TAG_SEQUENCE, &no_manb)).unwrap_err();
        assert!(err.contains("missing required MANB"), "unexpected err: {err}");
    }
}
