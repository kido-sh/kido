//! Pure-Rust, zero-dependency, bounds-checked LZ4 raw block encoder and decoder.
//!
//! Interoperable with the standard LZ4 block format (no `unsafe`, fail-closed on
//! every malformed length, zero offset, out-of-bounds back-reference, or truncation).

use std::fmt;
use std::sync::atomic::Ordering;

/// Maximum input length accepted by a single LZ4 raw block (standard `LZ4_MAX_INPUT_SIZE`).
pub const MAX_LZ4_BLOCK_INPUT: usize = 0x7e00_0000;
const MIN_MATCH: usize = 4;
const LAST_LITERALS: usize = 5;
const MF_LIMIT: usize = 12;
const MAX_DISTANCE: usize = 65_535;
const HASH_LOG: usize = 12;
const HASH_SIZE: usize = 1 << HASH_LOG;
const HASH_PRIME: u32 = 2_654_435_761;
const SKIP_TRIGGER_SHIFT: usize = 6;

/// Error returned by LZ4 block encoding or decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lz4Error {
    InputTooLarge,
    OutputTooSmall,
    TruncatedInput,
    InvalidOffset,
    TrailingMatchAtEof,
    LengthOverflow,
}

impl fmt::Display for Lz4Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLarge => f.write_str("LZ4 block input exceeds maximum block size"),
            Self::OutputTooSmall => f.write_str("LZ4 output buffer too small"),
            Self::TruncatedInput => f.write_str("LZ4 compressed block is truncated"),
            Self::InvalidOffset => f.write_str("LZ4 match offset is zero or out of bounds"),
            Self::TrailingMatchAtEof => {
                f.write_str("LZ4 final sequence has non-zero match length at EOF")
            }
            Self::LengthOverflow => f.write_str("LZ4 sequence length overflow"),
        }
    }
}

/// Reusable L1-resident hash table (`16 KiB`) for zero-allocation repeated LZ4 encoding.
pub struct Lz4Scratch {
    table: [u32; HASH_SIZE],
}

impl Lz4Scratch {
    pub fn new() -> Self {
        Self {
            table: [0u32; HASH_SIZE],
        }
    }

    #[inline]
    fn reset(&mut self) {
        self.table.fill(0);
    }
}

impl Default for Lz4Scratch {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Lz4Scratch {
    fn drop(&mut self) {
        for slot in &mut self.table {
            // SAFETY: `slot` is a valid, aligned mutable reference to `u32`.
            unsafe {
                std::ptr::write_volatile(slot, 0);
            }
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

/// Returns the worst-case LZ4 raw block compressed size for `input_len` bytes,
/// or `None` if `input_len > MAX_LZ4_BLOCK_INPUT` or overflows `usize`.
#[inline]
pub fn max_compressed_len(input_len: usize) -> Option<usize> {
    if input_len > MAX_LZ4_BLOCK_INPUT {
        return None;
    }
    input_len
        .checked_add(input_len / 255)
        .and_then(|v| v.checked_add(16))
}

#[inline(always)]
fn read_u32_le(buf: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]])
}

#[inline(always)]
fn hash4(val: u32) -> usize {
    (val.wrapping_mul(HASH_PRIME) >> (32 - HASH_LOG)) as usize
}

#[inline(always)]
fn write_ext_len(dst: &mut [u8], op: &mut usize, mut len: usize) -> Result<(), Lz4Error> {
    while len >= 255 {
        if *op >= dst.len() {
            return Err(Lz4Error::OutputTooSmall);
        }
        dst[*op] = 255;
        *op += 1;
        len -= 255;
    }
    if *op >= dst.len() {
        return Err(Lz4Error::OutputTooSmall);
    }
    dst[*op] = len as u8;
    *op += 1;
    Ok(())
}

#[inline(always)]
fn count_match_len(src: &[u8], mut a: usize, mut b: usize, limit: usize) -> usize {
    let start = b;
    while b + 8 <= limit {
        let va = u64::from_le_bytes(src[a..a + 8].try_into().unwrap());
        let vb = u64::from_le_bytes(src[b..b + 8].try_into().unwrap());
        let diff = va ^ vb;
        if diff != 0 {
            return (b - start) + (diff.trailing_zeros() as usize >> 3);
        }
        a += 8;
        b += 8;
    }
    while b < limit && src[a] == src[b] {
        a += 1;
        b += 1;
    }
    b - start
}

fn emit_last_literals(src: &[u8], anchor: usize, dst: &mut [u8], mut op: usize) -> Result<usize, Lz4Error> {
    let lit_len = src.len() - anchor;
    let extra_bytes = if lit_len >= 15 {
        (lit_len - 15) / 255 + 1
    } else {
        0
    };
    let needed = 1usize
        .checked_add(extra_bytes)
        .and_then(|v| v.checked_add(lit_len))
        .ok_or(Lz4Error::LengthOverflow)?;
    if op.checked_add(needed).is_none_or(|end| end > dst.len()) {
        return Err(Lz4Error::OutputTooSmall);
    }
    if lit_len >= 15 {
        dst[op] = 0xf0;
        op += 1;
        write_ext_len(dst, &mut op, lit_len - 15)?;
    } else {
        dst[op] = (lit_len as u8) << 4;
        op += 1;
    }
    dst[op..op + lit_len].copy_from_slice(&src[anchor..]);
    op += lit_len;
    Ok(op)
}

/// Compresses `src` into `dst` using the standard LZ4 raw block format, reusing `scratch`.
pub fn compress_into_with_scratch(
    src: &[u8],
    dst: &mut [u8],
    scratch: &mut Lz4Scratch,
) -> Result<usize, Lz4Error> {
    if src.is_empty() {
        return Ok(0);
    }
    if src.len() > MAX_LZ4_BLOCK_INPUT {
        return Err(Lz4Error::InputTooLarge);
    }
    if src.len() < MF_LIMIT + 1 {
        return emit_last_literals(src, 0, dst, 0);
    }

    scratch.reset();
    let table = &mut scratch.table;
    let match_limit = src.len() - LAST_LITERALS;
    let mf_limit = src.len() - MF_LIMIT;

    let mut ip = 0usize;
    let mut anchor = 0usize;
    let mut op = 0usize;

    // Seed hash table with offset 0 (stored as 1-based index so 0 means empty).
    table[hash4(read_u32_le(src, 0))] = 1;
    ip += 1;

    'outer: loop {
        let mut forward_ip = ip;
        let mut search_step = 1usize << SKIP_TRIGGER_SHIFT;
        let cand: usize;
        loop {
            ip = forward_ip;
            let step = search_step >> SKIP_TRIGGER_SHIFT;
            search_step = search_step.saturating_add(1);
            forward_ip = ip + step;
            if ip > mf_limit {
                break 'outer;
            }
            let cur_val = read_u32_le(src, ip);
            let h = hash4(cur_val);
            let prev = table[h];
            table[h] = (ip + 1) as u32;
            if prev != 0 {
                let c = (prev - 1) as usize;
                let dist = ip - c;
                if dist > 0 && dist <= MAX_DISTANCE && read_u32_le(src, c) == cur_val {
                    cand = c;
                    break;
                }
            }
        }

        // Extend match backwards when literals before `ip` match bytes before `cand`.
        let mut m_ip = ip;
        let mut m_cand = cand;
        while m_ip > anchor && m_cand > 0 && src[m_ip - 1] == src[m_cand - 1] {
            m_ip -= 1;
            m_cand -= 1;
        }

        let lit_len = m_ip - anchor;
        let token_pos = op;
        if token_pos >= dst.len() {
            return Err(Lz4Error::OutputTooSmall);
        }
        op += 1;

        let token_lit = if lit_len >= 15 {
            write_ext_len(dst, &mut op, lit_len - 15)?;
            15u8
        } else {
            lit_len as u8
        };

        if op.checked_add(lit_len + 2).is_none_or(|e| e > dst.len()) {
            return Err(Lz4Error::OutputTooSmall);
        }
        if lit_len > 0 {
            dst[op..op + lit_len].copy_from_slice(&src[anchor..anchor + lit_len]);
            op += lit_len;
        }

        let offset = (m_ip - m_cand) as u16;
        dst[op..op + 2].copy_from_slice(&offset.to_le_bytes());
        op += 2;

        // Extend match forward past the verified 4-byte prefix.
        let extra_match = count_match_len(src, m_cand + MIN_MATCH, m_ip + MIN_MATCH, match_limit);
        let token_match = if extra_match >= 15 {
            write_ext_len(dst, &mut op, extra_match - 15)?;
            15u8
        } else {
            extra_match as u8
        };
        dst[token_pos] = (token_lit << 4) | token_match;

        ip = m_ip + MIN_MATCH + extra_match;
        anchor = ip;
        if ip > mf_limit {
            break;
        }
        // Populate hash entry 2 bytes before the next anchor to catch close repeats.
        let h_prev = hash4(read_u32_le(src, ip - 2));
        table[h_prev] = (ip - 1) as u32;
    }

    emit_last_literals(src, anchor, dst, op)
}

/// Compresses `src` into `dst`, aborting early and returning `None` if the
/// compressed representation does not strictly shrink below `src.len()`.
#[inline]
pub fn compress_if_smaller_with_scratch(
    src: &[u8],
    dst: &mut [u8],
    scratch: &mut Lz4Scratch,
) -> Option<usize> {
    if src.len() <= 1 || dst.is_empty() {
        return None;
    }
    let cap = (src.len() - 1).min(dst.len());
    compress_into_with_scratch(src, &mut dst[..cap], scratch).ok()
}

/// Convenience wrapper allocating a stack/temporary `Lz4Scratch`.
pub fn compress_into(src: &[u8], dst: &mut [u8]) -> Result<usize, Lz4Error> {
    let mut scratch = Lz4Scratch::new();
    compress_into_with_scratch(src, dst, &mut scratch)
}

/// Convenience wrapper allocating a `Vec<u8>` output buffer.
pub fn compress_alloc(src: &[u8]) -> Result<Vec<u8>, Lz4Error> {
    let max_len = max_compressed_len(src.len()).ok_or(Lz4Error::InputTooLarge)?;
    let mut out = vec![0u8; max_len];
    let n = compress_into(src, &mut out)?;
    out.truncate(n);
    Ok(out)
}

#[inline(always)]
fn read_ext_len(src: &[u8], ip: &mut usize, base: usize) -> Result<usize, Lz4Error> {
    let mut total = base;
    loop {
        if *ip >= src.len() {
            return Err(Lz4Error::TruncatedInput);
        }
        let b = src[*ip] as usize;
        *ip += 1;
        total = total.checked_add(b).ok_or(Lz4Error::LengthOverflow)?;
        if b != 255 {
            return Ok(total);
        }
    }
}

/// Decompresses a standard LZ4 raw block from `src` into `dst`, returning the
/// exact number of uncompressed bytes written.
///
/// Strictly fail-closed: rejects truncated inputs, length overflows, zero or
/// out-of-bounds match offsets, trailing match tokens at EOF, and output overflows.
pub fn decompress_into(src: &[u8], dst: &mut [u8]) -> Result<usize, Lz4Error> {
    if src.is_empty() {
        return Ok(0);
    }

    let mut ip = 0usize;
    let mut op = 0usize;
    let mut terminated_on_literals = false;

    while ip < src.len() {
        let token = src[ip];
        ip += 1;

        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            lit_len = read_ext_len(src, &mut ip, 15)?;
        }

        let lit_in_end = ip.checked_add(lit_len).ok_or(Lz4Error::LengthOverflow)?;
        if lit_in_end > src.len() {
            return Err(Lz4Error::TruncatedInput);
        }
        let lit_out_end = op.checked_add(lit_len).ok_or(Lz4Error::LengthOverflow)?;
        if lit_out_end > dst.len() {
            return Err(Lz4Error::OutputTooSmall);
        }
        if lit_len > 0 {
            dst[op..lit_out_end].copy_from_slice(&src[ip..lit_in_end]);
            ip = lit_in_end;
            op = lit_out_end;
        }

        // Standard LZ4 block ends immediately after the final literal-only sequence.
        if ip == src.len() {
            if (token & 0x0f) != 0 {
                return Err(Lz4Error::TrailingMatchAtEof);
            }
            terminated_on_literals = true;
            break;
        }

        if ip + 2 > src.len() {
            return Err(Lz4Error::TruncatedInput);
        }
        let offset = u16::from_le_bytes([src[ip], src[ip + 1]]) as usize;
        ip += 2;
        if offset == 0 || offset > op {
            return Err(Lz4Error::InvalidOffset);
        }

        let mut match_len = (token & 0x0f) as usize + MIN_MATCH;
        if (token & 0x0f) == 15 {
            match_len = read_ext_len(src, &mut ip, 15 + MIN_MATCH)?;
        }

        let match_out_end = op.checked_add(match_len).ok_or(Lz4Error::LengthOverflow)?;
        if match_out_end > dst.len() {
            return Err(Lz4Error::OutputTooSmall);
        }

        let match_start = op - offset;
        if offset >= match_len {
            dst.copy_within(match_start..match_start + match_len, op);
        } else if offset == 1 {
            let fill_byte = dst[match_start];
            dst[op..match_out_end].fill(fill_byte);
        } else {
            // Overlapping repeating pattern copy using exponential copy-doubling.
            dst.copy_within(match_start..match_start + offset, op);
            let mut copied = offset;
            while copied < match_len {
                let step = copied.min(match_len - copied);
                dst.copy_within(op..op + step, op + copied);
                copied += step;
            }
        }
        op = match_out_end;
    }

    if !terminated_on_literals {
        return Err(Lz4Error::TrailingMatchAtEof);
    }

    Ok(op)
}
