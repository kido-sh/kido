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

#[inline]
fn swizzle_bgra8_row(srow: &[u8], drow: &mut [u8]) {
    assert_eq!(srow.len(), drow.len());
    assert!(srow.len().is_multiple_of(4));
    let mut i = 0usize;
    let len = srow.len();

    #[cfg(target_arch = "aarch64")]
    {
        use std::arch::aarch64::{vld1q_u8, vqtbl1q_u8, vst1q_u8};
        const SHUF: [u8; 16] = [2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15];
        unsafe {
            let tbl = vld1q_u8(SHUF.as_ptr());
            let sp = srow.as_ptr();
            let dp = drow.as_mut_ptr();
            while i + 64 <= len {
                let v0 = vld1q_u8(sp.add(i));
                let v1 = vld1q_u8(sp.add(i + 16));
                let v2 = vld1q_u8(sp.add(i + 32));
                let v3 = vld1q_u8(sp.add(i + 48));
                vst1q_u8(dp.add(i), vqtbl1q_u8(v0, tbl));
                vst1q_u8(dp.add(i + 16), vqtbl1q_u8(v1, tbl));
                vst1q_u8(dp.add(i + 32), vqtbl1q_u8(v2, tbl));
                vst1q_u8(dp.add(i + 48), vqtbl1q_u8(v3, tbl));
                i += 64;
            }
            while i + 16 <= len {
                let v = vld1q_u8(sp.add(i));
                vst1q_u8(dp.add(i), vqtbl1q_u8(v, tbl));
                i += 16;
            }
        }
    }

    #[cfg(all(not(target_arch = "aarch64"), target_endian = "little"))]
    {
        while i + 8 <= len {
            let x = u64::from_ne_bytes(srow[i..i + 8].try_into().unwrap());
            let sw = (x & 0xFF00_FF00_FF00_FF00)
                | ((x & 0x00FF_0000_00FF_0000) >> 16)
                | ((x & 0x0000_00FF_0000_00FF) << 16);
            drow[i..i + 8].copy_from_slice(&sw.to_ne_bytes());
            i += 8;
        }
    }

    while i + 4 <= len {
        drow[i] = srow[i + 2];
        drow[i + 1] = srow[i + 1];
        drow[i + 2] = srow[i];
        drow[i + 3] = srow[i + 3];
        i += 4;
    }
}

/// Converts a single row of `mtl_pixel_format` pixels into tightly packed RGBA8.
#[inline]
pub fn convert_row_to_rgba8(mtl_pixel_format: u32, srow: &[u8], drow: &mut [u8]) {
    match mtl_pixel_format {
        MTL_PF_RGBA8_UNORM | MTL_PF_RGBA8_UNORM_SRGB => {
            drow.copy_from_slice(srow);
        }
        MTL_PF_BGRA8_UNORM | MTL_PF_BGRA8_UNORM_SRGB => {
            swizzle_bgra8_row(srow, drow);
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

/// Validates framebuffer geometry and stride, returning `(min_row, stride, out_len)`.
pub fn validate_frame_layout(
    width: u32,
    height: u32,
    mtl_pixel_format: u32,
    src_len: usize,
    bytes_per_row: usize,
) -> Result<(usize, usize, usize), String> {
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
    if src_len < need_src {
        return Err(format!(
            "truncated frame payload: got {src_len}, need {need_src}"
        ));
    }
    let out_len = w
        .checked_mul(h)
        .and_then(|v| v.checked_mul(4))
        .ok_or_else(|| "RGBA8 frame size overflow".to_string())?;
    if out_len > MAX_FRAME_BYTES {
        return Err(format!("frame exceeds {MAX_FRAME_BYTES} bytes"));
    }
    Ok((min_row, stride, out_len))
}

/// Converts a Metal surface framebuffer in `mtl_pixel_format` into tightly packed RGBA8,
/// reusing `dst`'s existing allocation when already sized to `width * height * 4`.
pub fn convert_to_rgba8_into(
    width: u32,
    height: u32,
    mtl_pixel_format: u32,
    src: &[u8],
    bytes_per_row: usize,
    dst: &mut Vec<u8>,
) -> Result<(), String> {
    let (min_row, stride, out_len) =
        validate_frame_layout(width, height, mtl_pixel_format, src.len(), bytes_per_row)?;
    let w = width as usize;
    let h = height as usize;
    if dst.len() != out_len {
        dst.resize(out_len, 0);
    }
    if matches!(
        mtl_pixel_format,
        MTL_PF_RGBA8_UNORM | MTL_PF_RGBA8_UNORM_SRGB
    ) && stride == min_row
    {
        dst.copy_from_slice(&src[..out_len]);
        return Ok(());
    }
    for y in 0..h {
        let srow = &src[y * stride..y * stride + min_row];
        let drow = &mut dst[y * w * 4..(y + 1) * w * 4];
        convert_row_to_rgba8(mtl_pixel_format, srow, drow);
    }
    Ok(())
}

/// Converts a Metal surface framebuffer in `mtl_pixel_format` into tightly packed RGBA8.
#[cfg(test)]
pub fn convert_to_rgba8(
    width: u32,
    height: u32,
    mtl_pixel_format: u32,
    src: &[u8],
    bytes_per_row: usize,
) -> Result<Vec<u8>, String> {
    let mut dst = Vec::new();
    convert_to_rgba8_into(width, height, mtl_pixel_format, src, bytes_per_row, &mut dst)?;
    Ok(dst)
}

/// Appends a 32-bit RGBA pixel RLE payload into `out`, aborting early and returning `false`
/// if the encoded payload cannot fit within `max_payload_bytes`.
pub(super) fn encode_rle_rgba8_into(
    rgba: &[u8],
    out: &mut Vec<u8>,
    max_payload_bytes: usize,
) -> bool {
    if !rgba.len().is_multiple_of(4) || rgba.is_empty() {
        return false;
    }
    let px_chunks: &[[u8; 4]] = rgba.as_chunks::<4>().0;
    let n_px = px_chunks.len();
    let start_len = out.len();
    // Each loop iteration emits at most 1 + 128*4 = 513 bytes, and starts only while
    // `written <= max_payload_bytes`. Pre-reserving `max_payload_bytes + 516` makes
    // raw pointer writes strictly in-bounds with zero per-chunk capacity checks.
    let reserve_need = max_payload_bytes.saturating_add(516);
    if out.capacity().saturating_sub(start_len) < reserve_need {
        out.reserve(reserve_need);
    }

    let base_ptr = out.as_mut_ptr();
    let src_ptr = rgba.as_ptr();
    let mut dst = unsafe { base_ptr.add(start_len) };
    let start_ptr = dst;

    #[cfg(target_arch = "aarch64")]
    let px_u32_aligned = (src_ptr as usize).is_multiple_of(4);

    let mut i = 0usize;
    while i < n_px {
        let px_bytes = px_chunks[i];
        let px = u32::from_ne_bytes(px_bytes);
        let mut run = 1usize;
        let max_run = (n_px - i).min(128);

        #[cfg(target_arch = "aarch64")]
        if px_u32_aligned && max_run >= 5 {
            use std::arch::aarch64::{vceqq_u32, vdupq_n_u32, vld1q_u32, vminvq_u32};
            unsafe {
                let p32 = (src_ptr as *const u32).add(i);
                let vpx = vdupq_n_u32(px);
                while run + 4 <= max_run {
                    let v = vld1q_u32(p32.add(run));
                    if vminvq_u32(vceqq_u32(v, vpx)) != u32::MAX {
                        break;
                    }
                    run += 4;
                }
            }
        }
        while run < max_run && u32::from_ne_bytes(px_chunks[i + run]) == px {
            run += 1;
        }

        if run >= 2 {
            unsafe {
                *dst = 0x80 | ((run - 1) as u8);
                std::ptr::copy_nonoverlapping(px_bytes.as_ptr(), dst.add(1), 4);
                dst = dst.add(5);
            }
            i += run;
        } else {
            let lit_start = i;
            i += 1;
            let lit_limit = (lit_start + 128).min(n_px);

            #[cfg(target_arch = "aarch64")]
            if px_u32_aligned {
                use std::arch::aarch64::{vceqq_u32, vld1q_u32, vmaxvq_u32};
                unsafe {
                    let p32 = src_ptr as *const u32;
                    // Check 4 adjacent pairs (p[i..i+4] vs p[i+1..i+5]) per NEON step.
                    while i + 5 <= lit_limit {
                        let a = vld1q_u32(p32.add(i));
                        let b = vld1q_u32(p32.add(i + 1));
                        if vmaxvq_u32(vceqq_u32(a, b)) != 0 {
                            break;
                        }
                        i += 4;
                    }
                }
            }

            let mut prev = u32::from_ne_bytes(px_chunks[i - 1]);
            while i < lit_limit {
                let cur = u32::from_ne_bytes(px_chunks[i]);
                if cur == prev {
                    i -= 1;
                    break;
                }
                prev = cur;
                i += 1;
            }
            if i == lit_start {
                i = lit_start + 1;
            }
            let lit_len = i - lit_start;
            let byte_len = lit_len * 4;
            unsafe {
                *dst = (lit_len - 1) as u8;
                std::ptr::copy_nonoverlapping(src_ptr.add(lit_start * 4), dst.add(1), byte_len);
                dst = dst.add(1 + byte_len);
            }
        }

        let written = unsafe { dst.offset_from(start_ptr) as usize };
        let rem_px = n_px - i;
        let min_rem_bytes = rem_px.div_ceil(128) * 5;
        if written.saturating_add(min_rem_bytes) > max_payload_bytes {
            out.truncate(start_len);
            return false;
        }
    }

    let final_len = unsafe { dst.offset_from(base_ptr) as usize };
    unsafe {
        out.set_len(final_len);
    }
    true
}

/// Fast 32-bit RGBA pixel RLE encoder.
///
/// Control byte `tag`:
/// - `tag & 0x80 != 0`: repeat next 4-byte pixel `(tag & 0x7F) + 1` times (1..=128).
/// - `tag & 0x80 == 0`: copy `(tag & 0x7F) + 1` literal 4-byte pixels (1..=128).
#[cfg(test)]
pub fn encode_rle_rgba8(rgba: &[u8]) -> Vec<u8> {
    if !rgba.len().is_multiple_of(4) || rgba.is_empty() {
        return Vec::new();
    }
    let worst = rgba.len() + rgba.len().div_ceil(512) + 16;
    let mut out = Vec::with_capacity(rgba.len() / 2 + 16);
    let _ = encode_rle_rgba8_into(rgba, &mut out, worst);
    out
}

/// Decodes an RLE RGBA8 payload into `expected_bytes` RGBA8 bytes.
#[cfg(test)]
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

/// Writes a 32-byte `KDF1` wire header.
#[inline]
pub(super) fn build_frame_wire_header(
    seq: u64,
    width: u32,
    height: u32,
    timestamp_ms: u32,
    enc: u8,
    payload_len: usize,
) -> [u8; FRAME_WIRE_HEADER_LEN] {
    let mut hdr = [0u8; FRAME_WIRE_HEADER_LEN];
    hdr[0..4].copy_from_slice(&FRAME_WIRE_MAGIC);
    hdr[4] = FRAME_WIRE_VERSION;
    hdr[5] = enc;
    hdr[8..16].copy_from_slice(&seq.to_le_bytes());
    hdr[16..20].copy_from_slice(&width.to_le_bytes());
    hdr[20..24].copy_from_slice(&height.to_le_bytes());
    hdr[24..28].copy_from_slice(&timestamp_ms.to_le_bytes());
    hdr[28..32].copy_from_slice(&(payload_len as u32).to_le_bytes());
    hdr
}

/// Encodes `rgba` into a `KDF1` wire header and optional RLE packet written into `rle_pkt`.
/// Returns `(header, true)` when RLE saved >= 15% over raw RGBA8 (with `rle_pkt` containing
/// the complete `header + rle_payload`), or `(header, false)` when raw RGBA8 should be sent.
pub(super) fn encode_frame_wire_into(
    seq: u64,
    width: u32,
    height: u32,
    timestamp_ms: u32,
    rgba: &[u8],
    rle_pkt: &mut Vec<u8>,
) -> ([u8; FRAME_WIRE_HEADER_LEN], bool) {
    let max_rle = (rgba.len().saturating_mul(85)) / 100;
    rle_pkt.clear();
    rle_pkt.extend_from_slice(&[0u8; FRAME_WIRE_HEADER_LEN]);
    if !rgba.is_empty() && encode_rle_rgba8_into(rgba, rle_pkt, max_rle) {
        let payload_len = rle_pkt.len() - FRAME_WIRE_HEADER_LEN;
        let hdr = build_frame_wire_header(
            seq,
            width,
            height,
            timestamp_ms,
            FRAME_ENC_RLE_RGBA8,
            payload_len,
        );
        rle_pkt[..FRAME_WIRE_HEADER_LEN].copy_from_slice(&hdr);
        (hdr, true)
    } else {
        rle_pkt.clear();
        let hdr = build_frame_wire_header(
            seq,
            width,
            height,
            timestamp_ms,
            FRAME_ENC_RAW_RGBA8,
            rgba.len(),
        );
        (hdr, false)
    }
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
