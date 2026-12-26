//! Pixel format conversions, 32-bit RGBA8 RLE codec, PNG/BMP snapshot encoders, and `KDF1` framing.

use super::config::{MAX_FRAME_BYTES, MAX_FRAME_DIM};

/// Binary WebSocket frame header magic (`KDF1`) and encoding tags.
pub const FRAME_WIRE_MAGIC: [u8; 4] = *b"KDF1";
pub const FRAME_WIRE_VERSION: u8 = 1;
pub const FRAME_WIRE_HEADER_LEN: usize = 32;
pub const FRAME_ENC_RAW_RGBA8: u8 = 0;
pub const FRAME_ENC_RLE_RGBA8: u8 = 1;

/// Metal pixel format raw constants (`MTLPixelFormat`).
pub const MTL_PF_RGBA8_UNORM: u32 = 70;
pub const MTL_PF_RGBA8_UNORM_SRGB: u32 = 71;
pub const MTL_PF_BGRA8_UNORM: u32 = 80;
pub const MTL_PF_BGRA8_UNORM_SRGB: u32 = 81;
pub const MTL_PF_RGB10A2_UNORM: u32 = 90;
pub const MTL_PF_BGR10A2_UNORM: u32 = 94;
pub const MTL_PF_RGBA16_FLOAT: u32 = 115;
pub const MTL_PF_BGRA10_XR: u32 = 552;
pub const MTL_PF_BGRA10_XR_SRGB: u32 = 553;
pub const MTL_PF_BGR10_XR: u32 = 554;
pub const MTL_PF_BGR10_XR_SRGB: u32 = 555;

/// Converts a single IEEE-754 binary16 half-float to `f32`.
#[inline]
pub fn f16_to_f32(bits: u16) -> f32 {
    let sign = u32::from(bits >> 15) << 31;
    let exp = u32::from((bits >> 10) & 0x1F);
    let mant = u32::from(bits & 0x03FF);
    if exp == 0 {
        if mant == 0 {
            f32::from_bits(sign)
        } else {
            let mut m = mant;
            let mut e = 127i32 - 14;
            while (m & 0x0400) == 0 {
                m <<= 1;
                e -= 1;
            }
            m &= 0x03FF;
            f32::from_bits(sign | ((e as u32) << 23) | (m << 13))
        }
    } else if exp == 31 {
        f32::from_bits(sign | 0x7F80_0000 | (mant << 13))
    } else {
        f32::from_bits(sign | ((exp + 112) << 23) | (mant << 13))
    }
}

#[inline]
fn f32_to_u8_clamped(v: f32) -> u8 {
    if !v.is_finite() || v <= 0.0 {
        0
    } else if v >= 1.0 {
        255
    } else {
        (v * 255.0 + 0.5) as u8
    }
}

#[inline]
fn xr10_channel_to_u8(raw10: u32) -> u8 {
    // Apple XR10 encoding: float = (raw10 - 384) / 510.0, covering [-0.752941, 1.25098].
    let f = (raw10 as i32 - 384) as f32 / 510.0;
    f32_to_u8_clamped(f)
}

/// Returns expected bytes per pixel for supported Metal display surface formats.
pub fn mtl_pixel_format_bpp(mtl_pf: u32) -> Option<usize> {
    match mtl_pf {
        MTL_PF_RGBA8_UNORM
        | MTL_PF_RGBA8_UNORM_SRGB
        | MTL_PF_BGRA8_UNORM
        | MTL_PF_BGRA8_UNORM_SRGB
        | MTL_PF_RGB10A2_UNORM
        | MTL_PF_BGR10A2_UNORM
        | MTL_PF_BGR10_XR
        | MTL_PF_BGR10_XR_SRGB => Some(4),
        MTL_PF_RGBA16_FLOAT | MTL_PF_BGRA10_XR | MTL_PF_BGRA10_XR_SRGB => Some(8),
        _ => None,
    }
}

/// Converts a Metal surface framebuffer in `mtl_pixel_format` into tightly packed RGBA8.
pub fn convert_to_rgba8(
    width: u32,
    height: u32,
    mtl_pixel_format: u32,
    src: &[u8],
    bytes_per_row: usize,
) -> Result<Vec<u8>, String> {
    if width == 0 || height == 0 || width > MAX_FRAME_DIM || height > MAX_FRAME_DIM {
        return Err(format!("invalid frame dimensions {width}x{height}"));
    }
    let bpp = mtl_pixel_format_bpp(mtl_pixel_format)
        .ok_or_else(|| format!("unsupported pixel format {mtl_pixel_format}"))?;
    let w = width as usize;
    let h = height as usize;
    let min_row = w
        .checked_mul(bpp)
        .ok_or_else(|| "frame row byte overflow".to_string())?;
    let stride = if bytes_per_row == 0 {
        min_row
    } else {
        bytes_per_row
    };
    if stride < min_row {
        return Err("bytes_per_row smaller than width * bpp".to_string());
    }
    let need_src = (h - 1)
        .checked_mul(stride)
        .and_then(|v| v.checked_add(min_row))
        .ok_or_else(|| "source frame size overflow".to_string())?;
    if src.len() < need_src {
        return Err(format!(
            "truncated frame payload: got {}, need {need_src}",
            src.len()
        ));
    }
    let out_len = w
        .checked_mul(h)
        .and_then(|v| v.checked_mul(4))
        .ok_or_else(|| "RGBA8 frame size overflow".to_string())?;
    if out_len > MAX_FRAME_BYTES {
        return Err(format!("frame exceeds {MAX_FRAME_BYTES} bytes"));
    }

    let mut dst = vec![0u8; out_len];
    for y in 0..h {
        let srow = &src[y * stride..y * stride + min_row];
        let drow = &mut dst[y * w * 4..(y + 1) * w * 4];
        match mtl_pixel_format {
            MTL_PF_RGBA8_UNORM | MTL_PF_RGBA8_UNORM_SRGB => {
                drow.copy_from_slice(srow);
            }
            MTL_PF_BGRA8_UNORM | MTL_PF_BGRA8_UNORM_SRGB => {
                for (sp, dp) in srow.chunks_exact(4).zip(drow.chunks_exact_mut(4)) {
                    dp[0] = sp[2];
                    dp[1] = sp[1];
                    dp[2] = sp[0];
                    dp[3] = sp[3];
                }
            }
            MTL_PF_RGB10A2_UNORM => {
                for (sp, dp) in srow.chunks_exact(4).zip(drow.chunks_exact_mut(4)) {
                    let px = u32::from_le_bytes([sp[0], sp[1], sp[2], sp[3]]);
                    let r = (((px & 0x3FF) * 255 + 511) / 1023) as u8;
                    let g = ((((px >> 10) & 0x3FF) * 255 + 511) / 1023) as u8;
                    let b = ((((px >> 20) & 0x3FF) * 255 + 511) / 1023) as u8;
                    let a = (((px >> 30) & 0x3) * 85) as u8;
                    dp[0] = r;
                    dp[1] = g;
                    dp[2] = b;
                    dp[3] = a;
                }
            }
            MTL_PF_BGR10A2_UNORM => {
                for (sp, dp) in srow.chunks_exact(4).zip(drow.chunks_exact_mut(4)) {
                    let px = u32::from_le_bytes([sp[0], sp[1], sp[2], sp[3]]);
                    let b = (((px & 0x3FF) * 255 + 511) / 1023) as u8;
                    let g = ((((px >> 10) & 0x3FF) * 255 + 511) / 1023) as u8;
                    let r = ((((px >> 20) & 0x3FF) * 255 + 511) / 1023) as u8;
                    let a = (((px >> 30) & 0x3) * 85) as u8;
                    dp[0] = r;
                    dp[1] = g;
                    dp[2] = b;
                    dp[3] = a;
                }
            }
            MTL_PF_BGR10_XR | MTL_PF_BGR10_XR_SRGB => {
                for (sp, dp) in srow.chunks_exact(4).zip(drow.chunks_exact_mut(4)) {
                    let px = u32::from_le_bytes([sp[0], sp[1], sp[2], sp[3]]);
                    dp[2] = xr10_channel_to_u8(px & 0x3FF);
                    dp[1] = xr10_channel_to_u8((px >> 10) & 0x3FF);
                    dp[0] = xr10_channel_to_u8((px >> 20) & 0x3FF);
                    dp[3] = 255;
                }
            }
            MTL_PF_BGRA10_XR | MTL_PF_BGRA10_XR_SRGB => {
                // 64-bit layout: 4 x 16-bit channels where bits [15:6] carry the 10-bit XR value
                // in B, G, R, A order.
                for (sp, dp) in srow.chunks_exact(8).zip(drow.chunks_exact_mut(4)) {
                    let b16 = u16::from_le_bytes([sp[0], sp[1]]);
                    let g16 = u16::from_le_bytes([sp[2], sp[3]]);
                    let r16 = u16::from_le_bytes([sp[4], sp[5]]);
                    let a16 = u16::from_le_bytes([sp[6], sp[7]]);
                    dp[2] = xr10_channel_to_u8(u32::from(b16 >> 6));
                    dp[1] = xr10_channel_to_u8(u32::from(g16 >> 6));
                    dp[0] = xr10_channel_to_u8(u32::from(r16 >> 6));
                    dp[3] = xr10_channel_to_u8(u32::from(a16 >> 6));
                }
            }
            MTL_PF_RGBA16_FLOAT => {
                for (sp, dp) in srow.chunks_exact(8).zip(drow.chunks_exact_mut(4)) {
                    let r = f16_to_f32(u16::from_le_bytes([sp[0], sp[1]]));
                    let g = f16_to_f32(u16::from_le_bytes([sp[2], sp[3]]));
                    let b = f16_to_f32(u16::from_le_bytes([sp[4], sp[5]]));
                    let a = f16_to_f32(u16::from_le_bytes([sp[6], sp[7]]));
                    dp[0] = f32_to_u8_clamped(r);
                    dp[1] = f32_to_u8_clamped(g);
                    dp[2] = f32_to_u8_clamped(b);
                    dp[3] = f32_to_u8_clamped(a);
                }
            }
            _ => unreachable!(),
        }
    }
    Ok(dst)
}

/// Fast 32-bit RGBA pixel RLE encoder.
///
/// Control byte `tag`:
/// - `tag & 0x80 != 0`: repeat next 4-byte pixel `(tag & 0x7F) + 1` times (1..=128).
/// - `tag & 0x80 == 0`: copy `(tag & 0x7F) + 1` literal 4-byte pixels (1..=128).
pub fn encode_rle_rgba8(rgba: &[u8]) -> Vec<u8> {
    if !rgba.len().is_multiple_of(4) || rgba.is_empty() {
        return Vec::new();
    }
    let n_px = rgba.len() / 4;
    let mut out = Vec::with_capacity(rgba.len() / 2 + 16);
    let mut i = 0usize;
    while i < n_px {
        let px = &rgba[i * 4..i * 4 + 4];
        let mut run = 1usize;
        while i + run < n_px && run < 128 && &rgba[(i + run) * 4..(i + run) * 4 + 4] == px {
            run += 1;
        }
        if run >= 2 {
            out.push(0x80 | ((run - 1) as u8));
            out.extend_from_slice(px);
            i += run;
        } else {
            let lit_start = i;
            i += 1;
            while i < n_px && (i - lit_start) < 128 {
                if i + 1 < n_px && rgba[i * 4..i * 4 + 4] == rgba[(i + 1) * 4..(i + 1) * 4 + 4] {
                    break;
                }
                i += 1;
            }
            let lit_len = i - lit_start;
            out.push((lit_len - 1) as u8);
            out.extend_from_slice(&rgba[lit_start * 4..i * 4]);
        }
    }
    out
}

/// Decodes an RLE RGBA8 payload into `expected_bytes` RGBA8 bytes.
#[allow(dead_code)]
pub fn decode_rle_rgba8(encoded: &[u8], expected_bytes: usize) -> Result<Vec<u8>, &'static str> {
    if !expected_bytes.is_multiple_of(4) {
        return Err("expected RGBA8 size not multiple of 4");
    }
    let mut out = Vec::with_capacity(expected_bytes);
    let mut pos = 0usize;
    while pos < encoded.len() {
        let tag = encoded[pos];
        pos += 1;
        let count = usize::from(tag & 0x7F) + 1;
        let need_out = count.checked_mul(4).ok_or("RLE size overflow")?;
        if out.len().saturating_add(need_out) > expected_bytes {
            return Err("RLE output exceeds expected frame size");
        }
        if (tag & 0x80) != 0 {
            if pos + 4 > encoded.len() {
                return Err("truncated RLE run pixel");
            }
            let px = &encoded[pos..pos + 4];
            pos += 4;
            for _ in 0..count {
                out.extend_from_slice(px);
            }
        } else {
            if pos + need_out > encoded.len() {
                return Err("truncated RLE literal pixels");
            }
            out.extend_from_slice(&encoded[pos..pos + need_out]);
            pos += need_out;
        }
    }
    if out.len() != expected_bytes {
        return Err("RLE decoded length mismatch");
    }
    Ok(out)
}

/// Encodes an RGBA8 image into a 32-bit BGRA top-down BMP file (zero external deps).
pub fn encode_bmp_rgba8(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, String> {
    let pixel_bytes = (width as usize)
        .checked_mul(height as usize)
        .and_then(|v| v.checked_mul(4))
        .ok_or_else(|| "BMP dimensions overflow".to_string())?;
    if width == 0 || height == 0 || rgba.len() != pixel_bytes {
        return Err("BMP input buffer size mismatch".to_string());
    }
    let total_size = 54usize
        .checked_add(pixel_bytes)
        .ok_or_else(|| "BMP file size overflow".to_string())?;
    let total_u32 = u32::try_from(total_size).map_err(|_| "BMP exceeds 4 GiB".to_string())?;
    let pix_u32 = u32::try_from(pixel_bytes).map_err(|_| "BMP payload exceeds 4 GiB".to_string())?;

    let mut out = Vec::with_capacity(total_size);
    // BITMAPFILEHEADER (14 bytes)
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&total_u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&54u32.to_le_bytes());
    // BITMAPINFOHEADER (40 bytes), negative height = top-down scanline order
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(width as i32).to_le_bytes());
    out.extend_from_slice(&(-(height as i32)).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    out.extend_from_slice(&pix_u32.to_le_bytes());
    out.extend_from_slice(&2835i32.to_le_bytes());
    out.extend_from_slice(&2835i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    for px in rgba.chunks_exact(4) {
        out.extend_from_slice(&[px[2], px[1], px[0], px[3]]);
    }
    Ok(out)
}

/// Encodes an RGBA8 image into a standards-compliant PNG using stored zlib blocks
/// (pure Rust, zero external dependencies, valid IEEE CRC-32 and Adler-32).
pub fn encode_png_rgba8(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, String> {
    let w = width as usize;
    let h = height as usize;
    let row_bytes = w
        .checked_mul(4)
        .ok_or_else(|| "PNG width overflow".to_string())?;
    let expected = row_bytes
        .checked_mul(h)
        .ok_or_else(|| "PNG size overflow".to_string())?;
    if width == 0 || height == 0 || rgba.len() != expected {
        return Err("PNG input buffer size mismatch".to_string());
    }

    // Build filtered scanlines (filter byte 0 = None per row).
    let raw_len = (row_bytes + 1)
        .checked_mul(h)
        .ok_or_else(|| "PNG raw length overflow".to_string())?;
    let mut raw = Vec::with_capacity(raw_len);
    for y in 0..h {
        raw.push(0u8);
        raw.extend_from_slice(&rgba[y * row_bytes..(y + 1) * row_bytes]);
    }

    // Wrap raw scanlines in an RFC 1950 zlib stream of uncompressed RFC 1951 stored blocks.
    let n_blocks = raw.len().div_ceil(65535).max(1);
    let mut zlib = Vec::with_capacity(2 + raw.len() + n_blocks * 5 + 4);
    zlib.push(0x78); // CMF: deflate, 32K window
    zlib.push(0x01); // FLG: no dict, check bits (0x7801 % 31 == 0)

    let mut offset = 0usize;
    while offset < raw.len() {
        let chunk_len = (raw.len() - offset).min(65535);
        let is_final = offset + chunk_len == raw.len();
        zlib.push(u8::from(is_final));
        let len16 = chunk_len as u16;
        zlib.extend_from_slice(&len16.to_le_bytes());
        zlib.extend_from_slice(&(!len16).to_le_bytes());
        zlib.extend_from_slice(&raw[offset..offset + chunk_len]);
        offset += chunk_len;
    }
    let adler = adler32(&raw);
    zlib.extend_from_slice(&adler.to_be_bytes());

    let mut out = Vec::with_capacity(8 + 25 + 12 + zlib.len() + 12);
    out.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 6; // color type RGBA
    ihdr[10] = 0; // compression
    ihdr[11] = 0; // filter
    ihdr[12] = 0; // interlace
    png_push_chunk(&mut out, *b"IHDR", &ihdr);
    png_push_chunk(&mut out, *b"IDAT", &zlib);
    png_push_chunk(&mut out, *b"IEND", &[]);
    Ok(out)
}

/// Builds a binary `KDF1` wire packet, choosing RLE when it saves >= 15% over raw RGBA8.
pub fn build_frame_wire_packet(
    seq: u64,
    width: u32,
    height: u32,
    timestamp_ms: u32,
    rgba: &[u8],
) -> Vec<u8> {
    let rle = encode_rle_rgba8(rgba);
    let use_rle = !rle.is_empty() && rle.len() * 100 <= rgba.len() * 85;
    let (enc, payload): (u8, &[u8]) = if use_rle {
        (FRAME_ENC_RLE_RGBA8, &rle)
    } else {
        (FRAME_ENC_RAW_RGBA8, rgba)
    };
    let mut pkt = Vec::with_capacity(FRAME_WIRE_HEADER_LEN + payload.len());
    pkt.extend_from_slice(&FRAME_WIRE_MAGIC);
    pkt.push(FRAME_WIRE_VERSION);
    pkt.push(enc);
    pkt.extend_from_slice(&0u16.to_le_bytes());
    pkt.extend_from_slice(&seq.to_le_bytes());
    pkt.extend_from_slice(&width.to_le_bytes());
    pkt.extend_from_slice(&height.to_le_bytes());
    pkt.extend_from_slice(&timestamp_ms.to_le_bytes());
    pkt.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

fn png_push_chunk(out: &mut Vec<u8>, kind: [u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(&kind);
    out.extend_from_slice(data);
    let mut crc = !0u32;
    crc = crc32_update(crc, &kind);
    crc = crc32_update(crc, data);
    out.extend_from_slice(&(!crc).to_be_bytes());
}

fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    crc
}

fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + u32::from(byte)) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    (b << 16) | a
}
