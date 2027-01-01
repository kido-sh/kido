//! Pure-Rust LZFSE and LZVN decompressor for Apple IM4P boot payloads.
//!
//! Supports all standard LZFSE block types:
//! - `bvx$` (end of stream)
//! - `bvx-` (uncompressed block)
//! - `bvxn` (LZVN block)
//! - `bvx1` (LZFSE block with uncompressed FSE frequency tables)
//! - `bvx2` (LZFSE block with compressed FSE frequency tables)

const MAGIC_EOS: u32 = u32::from_le_bytes(*b"bvx$");
const MAGIC_RAW: u32 = u32::from_le_bytes(*b"bvx-");
const MAGIC_LZVN: u32 = u32::from_le_bytes(*b"bvxn");
const MAGIC_V1: u32 = u32::from_le_bytes(*b"bvx1");
const MAGIC_V2: u32 = u32::from_le_bytes(*b"bvx2");

const ENCODE_L_SYMBOLS: usize = 20;
const ENCODE_M_SYMBOLS: usize = 20;
const ENCODE_D_SYMBOLS: usize = 64;
const ENCODE_LITERAL_SYMBOLS: usize = 256;
const TOTAL_FREQ_SYMBOLS: usize =
    ENCODE_L_SYMBOLS + ENCODE_M_SYMBOLS + ENCODE_D_SYMBOLS + ENCODE_LITERAL_SYMBOLS;

const ENCODE_L_STATES: usize = 64;
const ENCODE_M_STATES: usize = 64;
const ENCODE_D_STATES: usize = 256;
const ENCODE_LITERAL_STATES: usize = 1024;

const L_EXTRA_BITS: [u8; ENCODE_L_SYMBOLS] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8,
];
const L_BASE_VALUE: [i32; ENCODE_L_SYMBOLS] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 28, 60,
];

const M_EXTRA_BITS: [u8; ENCODE_M_SYMBOLS] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11,
];
const M_BASE_VALUE: [i32; ENCODE_M_SYMBOLS] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 24, 56, 312,
];

const D_EXTRA_BITS: [u8; ENCODE_D_SYMBOLS] = [
    0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7,
    7, 8, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10, 11, 11, 11, 11, 12, 12, 12, 12, 13, 13, 13, 13, 14,
    14, 14, 14, 15, 15, 15, 15,
];
const D_BASE_VALUE: [i32; ENCODE_D_SYMBOLS] = [
    0, 1, 2, 3, 4, 6, 8, 10, 12, 16, 20, 24, 28, 36, 44, 52, 60, 76, 92, 108, 124, 156, 188, 220,
    252, 316, 380, 444, 508, 636, 764, 892, 1020, 1276, 1532, 1788, 2044, 2556, 3068, 3580, 4092,
    5116, 6140, 7164, 8188, 10236, 12284, 14332, 16380, 20476, 24572, 28668, 32764, 40956, 49148,
    57340, 65532, 81916, 98300, 114684, 131068, 163836, 196604, 229372,
];

const FREQ_NBITS_TABLE: [u8; 32] = [
    2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14, 2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2,
    14,
];
const FREQ_VALUE_TABLE: [u8; 32] = [
    0, 2, 1, 4, 0, 3, 1, 255, 0, 2, 1, 5, 0, 3, 1, 255, 0, 2, 1, 6, 0, 3, 1, 255, 0, 2, 1, 7, 0, 3,
    1, 255,
];

#[inline]
fn read_u16_le(src: &[u8], off: usize) -> Result<u16, String> {
    let bytes: [u8; 2] = src
        .get(off..off + 2)
        .ok_or_else(|| "truncated LZFSE stream (u16)".to_string())?
        .try_into()
        .unwrap();
    Ok(u16::from_le_bytes(bytes))
}

#[inline]
fn read_u32_le(src: &[u8], off: usize) -> Result<u32, String> {
    let bytes: [u8; 4] = src
        .get(off..off + 4)
        .ok_or_else(|| "truncated LZFSE stream (u32)".to_string())?
        .try_into()
        .unwrap();
    Ok(u32::from_le_bytes(bytes))
}

#[inline]
fn read_u64_le(src: &[u8], off: usize) -> Result<u64, String> {
    let bytes: [u8; 8] = src
        .get(off..off + 8)
        .ok_or_else(|| "truncated LZFSE stream (u64)".to_string())?
        .try_into()
        .unwrap();
    Ok(u64::from_le_bytes(bytes))
}

#[derive(Clone, Copy, Default)]
struct DecoderEntry {
    k: i8,
    symbol: u8,
    delta: i16,
}

#[derive(Clone, Copy, Default)]
struct ValueDecoderEntry {
    total_bits: u8,
    value_bits: u8,
    delta: i16,
    vbase: i32,
}

fn init_decoder_table(
    nstates: usize,
    nsymbols: usize,
    freq: &[u16],
    table: &mut [DecoderEntry],
) -> Result<(), String> {
    let n_clz = (nstates as u32).leading_zeros();
    let mut sum = 0usize;
    let mut idx = 0usize;
    for (sym, &f_u16) in freq.iter().take(nsymbols).enumerate() {
        let f = f_u16 as usize;
        if f == 0 {
            continue;
        }
        sum += f;
        if sum > nstates {
            return Err("LZFSE frequency table sum exceeds state count".to_string());
        }
        let k = ((f as u32).leading_zeros() - n_clz) as usize;
        let j0 = ((2 * nstates) >> k) - f;
        for j in 0..f {
            let e = if j < j0 {
                DecoderEntry {
                    k: k as i8,
                    symbol: sym as u8,
                    delta: (((f + j) << k) as i32 - nstates as i32) as i16,
                }
            } else {
                DecoderEntry {
                    k: (k - 1) as i8,
                    symbol: sym as u8,
                    delta: ((j - j0) << (k - 1)) as i16,
                }
            };
            table[idx] = e;
            idx += 1;
        }
    }
    if sum != nstates {
        return Err(format!(
            "LZFSE frequency table sum {sum} != expected {nstates}"
        ));
    }
    Ok(())
}

fn init_value_decoder_table(
    nstates: usize,
    nsymbols: usize,
    freq: &[u16],
    symbol_vbits: &[u8],
    symbol_vbase: &[i32],
    table: &mut [ValueDecoderEntry],
) -> Result<(), String> {
    let n_clz = (nstates as u32).leading_zeros();
    let mut sum = 0usize;
    let mut idx = 0usize;
    for sym in 0..nsymbols {
        let f = freq[sym] as usize;
        if f == 0 {
            continue;
        }
        sum += f;
        if sum > nstates {
            return Err("LZFSE value frequency table sum exceeds state count".to_string());
        }
        let k = ((f as u32).leading_zeros() - n_clz) as usize;
        let j0 = ((2 * nstates) >> k) - f;
        let vbits = symbol_vbits[sym];
        let vbase = symbol_vbase[sym];
        for j in 0..f {
            let e = if j < j0 {
                ValueDecoderEntry {
                    total_bits: (k as u8) + vbits,
                    value_bits: vbits,
                    delta: (((f + j) << k) as i32 - nstates as i32) as i16,
                    vbase,
                }
            } else {
                ValueDecoderEntry {
                    total_bits: ((k - 1) as u8) + vbits,
                    value_bits: vbits,
                    delta: ((j - j0) << (k - 1)) as i16,
                    vbase,
                }
            };
            table[idx] = e;
            idx += 1;
        }
    }
    if sum != nstates {
        return Err(format!(
            "LZFSE value frequency table sum {sum} != expected {nstates}"
        ));
    }
    Ok(())
}

/// Backward FSE bitstream reader matching LZFSE's 64-bit `fse_in_stream`.
struct FseBitStream<'a> {
    buf: &'a [u8],
    /// Signed offset into `buf` (may go up to -8 at the end of stream when flushed to zero).
    pos: isize,
    accum: u64,
    accum_nbits: i32,
    real_bits_left: i64,
}

impl<'a> FseBitStream<'a> {
    fn new(buf: &'a [u8], nbits: i32) -> Result<Self, String> {
        if !(-7..=0).contains(&nbits) {
            return Err(format!("invalid LZFSE initial bit count {nbits}"));
        }
        let real_bits_left = (buf.len() as i64)
            .checked_mul(8)
            .and_then(|b| b.checked_add(nbits as i64))
            .ok_or_else(|| "LZFSE FSE bitstream length overflow".to_string())?;
        if real_bits_left < 0 {
            return Err("LZFSE FSE bitstream underflow".to_string());
        }
        let mut s = Self {
            buf,
            pos: buf.len() as isize,
            accum: 0,
            accum_nbits: 0,
            real_bits_left,
        };
        if nbits != 0 {
            s.pos -= 8;
            s.accum = s.load_u64_at(s.pos)?;
            s.accum_nbits = nbits + 64;
        } else {
            s.pos -= 7;
            let mut bytes = [0u8; 8];
            for (i, slot) in bytes.iter_mut().take(7).enumerate() {
                let idx = s.pos + i as isize;
                if idx >= 0 && (idx as usize) < s.buf.len() {
                    *slot = s.buf[idx as usize];
                }
            }
            s.accum = u64::from_le_bytes(bytes);
            s.accum_nbits = 56;
        }
        if s.accum_nbits < 56 || s.accum_nbits >= 64 || (s.accum >> (s.accum_nbits as u32)) != 0 {
            return Err("corrupt LZFSE FSE bitstream header".to_string());
        }
        Ok(s)
    }

    #[inline]
    fn load_u64_at(&self, pos: isize) -> Result<u64, String> {
        // Backward FSE buffers in LZFSE have 8 bytes of zero-safe slack before the start
        // once all real bits are consumed.
        if pos >= 0 && (pos as usize) + 8 <= self.buf.len() {
            let p = pos as usize;
            return Ok(u64::from_le_bytes(
                self.buf[p..p + 8].try_into().unwrap(),
            ));
        }
        let mut bytes = [0u8; 8];
        for (i, slot) in bytes.iter_mut().enumerate() {
            let idx = pos + i as isize;
            if idx >= 0 && (idx as usize) < self.buf.len() {
                *slot = self.buf[idx as usize];
            } else if idx >= self.buf.len() as isize {
                return Err("LZFSE FSE bitstream read past buffer end".to_string());
            }
        }
        Ok(u64::from_le_bytes(bytes))
    }

    #[inline]
    fn flush(&mut self) -> Result<(), String> {
        let nbits = (63 - self.accum_nbits) & !7;
        if nbits > 0 {
            let nbytes = (nbits >> 3) as isize;
            self.pos -= nbytes;
            if self.pos < -8 {
                return Err("LZFSE FSE bitstream underflow".to_string());
            }
            let incoming = self.load_u64_at(self.pos)?;
            let mask = (1u64 << (nbits as u32)) - 1;
            self.accum = (self.accum << (nbits as u32)) | (incoming & mask);
            self.accum_nbits += nbits;
        }
        Ok(())
    }

    #[inline]
    fn pull(&mut self, n: u8) -> Result<u64, String> {
        if n == 0 {
            return Ok(0);
        }
        if (n as i32) > self.accum_nbits || (n as i64) > self.real_bits_left {
            return Err("LZFSE FSE bitstream bit underflow".to_string());
        }
        self.accum_nbits -= n as i32;
        self.real_bits_left -= n as i64;
        let shift = self.accum_nbits as u32;
        let val = self.accum >> shift;
        self.accum &= (1u64 << shift) - 1;
        Ok(val)
    }
}

#[inline]
fn fse_decode_symbol(
    state: &mut u16,
    table: &[DecoderEntry],
    stream: &mut FseBitStream<'_>,
) -> Result<u8, String> {
    let e = table[*state as usize];
    let bits = stream.pull(e.k as u8)? as i32;
    *state = (e.delta as i32 + bits) as u16;
    Ok(e.symbol)
}

#[inline]
fn fse_decode_value(
    state: &mut u16,
    table: &[ValueDecoderEntry],
    stream: &mut FseBitStream<'_>,
) -> Result<i32, String> {
    let e = table[*state as usize];
    let total = stream.pull(e.total_bits)?;
    let state_bits = e.total_bits - e.value_bits;
    let state_add = if state_bits == 0 {
        0
    } else {
        (total >> (e.value_bits as u32)) as i32
    };
    *state = (e.delta as i32 + state_add) as u16;
    let val_add = if e.value_bits == 0 {
        0
    } else {
        (total & ((1u64 << (e.value_bits as u32)) - 1)) as i32
    };
    Ok(e.vbase + val_add)
}

fn decode_v2_freq_table(src: &[u8]) -> Result<[u16; TOTAL_FREQ_SYMBOLS], String> {
    let mut freq = [0u16; TOTAL_FREQ_SYMBOLS];
    let mut accum: u32 = 0;
    let mut accum_nbits: u32 = 0;
    let mut pos: usize = 0;

    for slot in &mut freq {
        while accum_nbits < 16 && pos < src.len() {
            accum |= (src[pos] as u32) << accum_nbits;
            accum_nbits += 8;
            pos += 1;
        }
        let low5 = (accum & 0x1f) as usize;
        let nbits = FREQ_NBITS_TABLE[low5] as u32;
        if accum_nbits < nbits {
            return Err("truncated LZFSE v2 frequency table".to_string());
        }
        let val = FREQ_VALUE_TABLE[low5];
        *slot = if val != 255 {
            val as u16
        } else if nbits == 8 {
            (((accum >> 4) & 0x0f) + 8) as u16
        } else {
            (((accum >> 4) & 0x3ff) + 24) as u16
        };
        accum >>= nbits;
        accum_nbits -= nbits;
    }
    Ok(freq)
}

struct V1BlockHeader {
    n_raw_bytes: usize,
    n_literals: usize,
    n_matches: usize,
    n_literal_payload_bytes: usize,
    n_lmd_payload_bytes: usize,
    literal_bits: i32,
    literal_state: [u16; 4],
    lmd_bits: i32,
    l_state: u16,
    m_state: u16,
    d_state: u16,
    freq: [u16; TOTAL_FREQ_SYMBOLS],
}

fn parse_v1_header(src: &[u8], off: usize) -> Result<(V1BlockHeader, usize), String> {
    // Apple lzfse_compressed_block_header_v1 is 4-byte aligned (50 + 360*2 + 2 pad = 772 bytes).
    const V1_HDR_SIZE: usize = 50 + TOTAL_FREQ_SYMBOLS * 2 + 2;
    if off + V1_HDR_SIZE > src.len() {
        return Err("truncated LZFSE bvx1 header".to_string());
    }
    let mut h = V1BlockHeader {
        n_raw_bytes: read_u32_le(src, off + 4)? as usize,
        n_literals: read_u32_le(src, off + 12)? as usize,
        n_matches: read_u32_le(src, off + 16)? as usize,
        n_literal_payload_bytes: read_u32_le(src, off + 20)? as usize,
        n_lmd_payload_bytes: read_u32_le(src, off + 24)? as usize,
        literal_bits: read_u32_le(src, off + 28)? as i32,
        literal_state: [
            read_u16_le(src, off + 32)?,
            read_u16_le(src, off + 34)?,
            read_u16_le(src, off + 36)?,
            read_u16_le(src, off + 38)?,
        ],
        lmd_bits: read_u32_le(src, off + 40)? as i32,
        l_state: read_u16_le(src, off + 44)?,
        m_state: read_u16_le(src, off + 46)?,
        d_state: read_u16_le(src, off + 48)?,
        freq: [0u16; TOTAL_FREQ_SYMBOLS],
    };
    for (i, freq) in h.freq.iter_mut().enumerate() {
        *freq = read_u16_le(src, off + 50 + i * 2)?;
    }
    Ok((h, V1_HDR_SIZE))
}

fn parse_v2_header(src: &[u8], off: usize) -> Result<(V1BlockHeader, usize), String> {
    if off + 32 > src.len() {
        return Err("truncated LZFSE bvx2 header".to_string());
    }
    let n_raw_bytes = read_u32_le(src, off + 4)? as usize;
    let p0 = read_u64_le(src, off + 8)?;
    let p1 = read_u64_le(src, off + 16)?;
    let p2 = read_u64_le(src, off + 24)?;

    let header_size = (p2 & 0xffff_ffff) as usize;
    if header_size < 32 || off + header_size > src.len() {
        return Err(format!("invalid LZFSE bvx2 header_size {header_size}"));
    }
    let freq = decode_v2_freq_table(&src[off + 32..off + header_size])?;
    let h = V1BlockHeader {
        n_raw_bytes,
        n_literals: (p0 & 0xfffff) as usize,
        n_literal_payload_bytes: ((p0 >> 20) & 0xfffff) as usize,
        n_matches: ((p0 >> 40) & 0xfffff) as usize,
        literal_bits: ((p0 >> 60) & 0x7) as i32 - 7,
        literal_state: [
            (p1 & 0x3ff) as u16,
            ((p1 >> 10) & 0x3ff) as u16,
            ((p1 >> 20) & 0x3ff) as u16,
            ((p1 >> 30) & 0x3ff) as u16,
        ],
        n_lmd_payload_bytes: ((p1 >> 40) & 0xfffff) as usize,
        lmd_bits: ((p1 >> 60) & 0x7) as i32 - 7,
        l_state: ((p2 >> 32) & 0x3ff) as u16,
        m_state: ((p2 >> 42) & 0x3ff) as u16,
        d_state: ((p2 >> 52) & 0x3ff) as u16,
        freq,
    };
    Ok((h, header_size))
}

fn decode_fse_block(
    hdr: &V1BlockHeader,
    lit_payload: &[u8],
    lmd_payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if (hdr.n_literals & 3) != 0 {
        return Err("LZFSE n_literals must be a multiple of 4".to_string());
    }
    let max_padded_literals = hdr.n_raw_bytes.saturating_add(3) & !3;
    if hdr.n_literals > max_padded_literals {
        return Err(format!(
            "LZFSE n_literals {} exceeds padded n_raw_bytes {}",
            hdr.n_literals, max_padded_literals
        ));
    }
    if hdr.n_matches > hdr.n_raw_bytes.saturating_add(1) {
        return Err(format!(
            "LZFSE n_matches {} exceeds n_raw_bytes + 1 ({})",
            hdr.n_matches,
            hdr.n_raw_bytes.saturating_add(1)
        ));
    }
    let l_freq = &hdr.freq[0..ENCODE_L_SYMBOLS];
    let m_freq = &hdr.freq[ENCODE_L_SYMBOLS..ENCODE_L_SYMBOLS + ENCODE_M_SYMBOLS];
    let d_freq = &hdr.freq[ENCODE_L_SYMBOLS + ENCODE_M_SYMBOLS
        ..ENCODE_L_SYMBOLS + ENCODE_M_SYMBOLS + ENCODE_D_SYMBOLS];
    let lit_freq = &hdr.freq[ENCODE_L_SYMBOLS + ENCODE_M_SYMBOLS + ENCODE_D_SYMBOLS..];

    let mut lit_table = [DecoderEntry::default(); ENCODE_LITERAL_STATES];
    let mut l_table = [ValueDecoderEntry::default(); ENCODE_L_STATES];
    let mut m_table = [ValueDecoderEntry::default(); ENCODE_M_STATES];
    let mut d_table = [ValueDecoderEntry::default(); ENCODE_D_STATES];

    init_decoder_table(
        ENCODE_LITERAL_STATES,
        ENCODE_LITERAL_SYMBOLS,
        lit_freq,
        &mut lit_table,
    )?;
    init_value_decoder_table(
        ENCODE_L_STATES,
        ENCODE_L_SYMBOLS,
        l_freq,
        &L_EXTRA_BITS,
        &L_BASE_VALUE,
        &mut l_table,
    )?;
    init_value_decoder_table(
        ENCODE_M_STATES,
        ENCODE_M_SYMBOLS,
        m_freq,
        &M_EXTRA_BITS,
        &M_BASE_VALUE,
        &mut m_table,
    )?;
    init_value_decoder_table(
        ENCODE_D_STATES,
        ENCODE_D_SYMBOLS,
        d_freq,
        &D_EXTRA_BITS,
        &D_BASE_VALUE,
        &mut d_table,
    )?;

    // Decode all literals into a temporary buffer.
    let mut literals = Vec::with_capacity(hdr.n_literals);
    let mut lit_stream = FseBitStream::new(lit_payload, hdr.literal_bits)?;
    let mut s0 = hdr.literal_state[0];
    let mut s1 = hdr.literal_state[1];
    let mut s2 = hdr.literal_state[2];
    let mut s3 = hdr.literal_state[3];
    if (s0 as usize) >= ENCODE_LITERAL_STATES
        || (s1 as usize) >= ENCODE_LITERAL_STATES
        || (s2 as usize) >= ENCODE_LITERAL_STATES
        || (s3 as usize) >= ENCODE_LITERAL_STATES
    {
        return Err("LZFSE literal FSE state out of range".to_string());
    }
    for _ in (0..hdr.n_literals).step_by(4) {
        lit_stream.flush()?;
        literals.push(fse_decode_symbol(&mut s0, &lit_table, &mut lit_stream)?);
        literals.push(fse_decode_symbol(&mut s1, &lit_table, &mut lit_stream)?);
        literals.push(fse_decode_symbol(&mut s2, &lit_table, &mut lit_stream)?);
        literals.push(fse_decode_symbol(&mut s3, &lit_table, &mut lit_stream)?);
    }

    // Decode L, M, D sequence and replay matches onto `out`.
    let mut lmd_stream = FseBitStream::new(lmd_payload, hdr.lmd_bits)?;
    let mut l_state = hdr.l_state;
    let mut m_state = hdr.m_state;
    let mut d_state = hdr.d_state;
    if (l_state as usize) >= ENCODE_L_STATES
        || (m_state as usize) >= ENCODE_M_STATES
        || (d_state as usize) >= ENCODE_D_STATES
    {
        return Err("LZFSE LMD FSE state out of range".to_string());
    }

    let start_out = out.len();
    let max_out = start_out
        .checked_add(hdr.n_raw_bytes)
        .ok_or_else(|| "LZFSE output length overflow".to_string())?;
    out.reserve(hdr.n_raw_bytes);
    let mut lit_pos = 0usize;
    let mut prev_d: usize = 0;

    for _ in 0..hdr.n_matches {
        lmd_stream.flush()?;
        let l = fse_decode_value(&mut l_state, &l_table, &mut lmd_stream)? as usize;
        let m = fse_decode_value(&mut m_state, &m_table, &mut lmd_stream)? as usize;
        let d_raw = fse_decode_value(&mut d_state, &d_table, &mut lmd_stream)? as usize;
        let d = if d_raw == 0 { prev_d } else { d_raw };
        prev_d = d;

        if l > max_out - out.len() {
            return Err("LZFSE literal output exceeds block n_raw_bytes".to_string());
        }
        if lit_pos.checked_add(l).is_none_or(|e| e > literals.len()) {
            return Err("LZFSE literal overrun".to_string());
        }
        out.extend_from_slice(&literals[lit_pos..lit_pos + l]);
        lit_pos += l;

        if m > 0 {
            if m > max_out - out.len() {
                return Err("LZFSE match output exceeds block n_raw_bytes".to_string());
            }
            if d == 0 || d > out.len() {
                return Err(format!(
                    "LZFSE invalid match distance {d} at output len {}",
                    out.len()
                ));
            }
            for _ in 0..m {
                let b = out[out.len() - d];
                out.push(b);
            }
        }
    }

    // Any remaining literals at end of block? LZFSE trailing literals are carried by the final match (with M=0).
    let produced = out.len() - start_out;
    if produced != hdr.n_raw_bytes {
        return Err(format!(
            "LZFSE block produced {produced} bytes, expected {}",
            hdr.n_raw_bytes
        ));
    }
    Ok(())
}

/// Decodes an LZVN stream (`bvxn` payload) into `out`.
pub fn decode_lzvn(src: &[u8], expected_raw: usize, out: &mut Vec<u8>) -> Result<(), String> {
    let start_out = out.len();
    let max_out = start_out
        .checked_add(expected_raw)
        .ok_or_else(|| "LZVN output length overflow".to_string())?;
    out.reserve(expected_raw);
    let mut pos = 0usize;
    let mut prev_d: usize = 0;

    while pos < src.len() {
        let opc = src[pos];
        // EOS (0x06)
        if opc == 0x06 {
            break;
        }
        // NOP (0x0e, 0x16)
        if opc == 0x0e || opc == 0x16 {
            pos += 1;
            continue;
        }
        // UDEF opcodes
        if matches!(opc, 0x1e | 0x26 | 0x2e | 0x36 | 0x3e | 0x70..=0x7f | 0xd0..=0xdf) {
            return Err(format!("invalid LZVN opcode {opc:#04x}"));
        }

        let (l, m, d): (usize, usize, usize) = if (opc & 0xf0) == 0xe0 {
            // Small or large literal
            if opc == 0xe0 {
                if pos + 2 > src.len() {
                    return Err("truncated LZVN lrg_l".to_string());
                }
                let l = src[pos + 1] as usize + 16;
                pos += 2;
                (l, 0, 0)
            } else {
                let l = (opc & 0x0f) as usize;
                pos += 1;
                (l, 0, 0)
            }
        } else if (opc & 0xf0) == 0xf0 {
            // Small or large match using previous distance
            if opc == 0xf0 {
                if pos + 2 > src.len() {
                    return Err("truncated LZVN lrg_m".to_string());
                }
                let m = src[pos + 1] as usize + 16;
                pos += 2;
                (0, m, prev_d)
            } else {
                let m = (opc & 0x0f) as usize;
                pos += 1;
                (0, m, prev_d)
            }
        } else if (opc & 0xe0) == 0xa0 {
            // med_d (0xa0..=0xbf): 3-byte instruction; must precede prev_d (0x06) and lrg_d (0x07).
            if pos + 3 > src.len() {
                return Err("truncated LZVN med_d".to_string());
            }
            let l = ((opc >> 3) & 3) as usize;
            let b1 = src[pos + 1] as usize;
            let b2 = src[pos + 2] as usize;
            let m = ((((opc & 7) as usize) << 2) | (b1 & 3)) + 3;
            let d = (b1 >> 2) | (b2 << 6);
            pos += 3;
            (l, m, d)
        } else if (opc & 0x07) == 0x06 {
            // prev_d: (opc & 0xc0) >> 6 = L, ((opc & 0x38) >> 3) + 3 = M
            let l = ((opc >> 6) & 3) as usize;
            let m = (((opc >> 3) & 7) + 3) as usize;
            pos += 1;
            (l, m, prev_d)
        } else if (opc & 0x07) == 0x07 {
            // lrg_d: 3-byte instruction
            if pos + 3 > src.len() {
                return Err("truncated LZVN lrg_d".to_string());
            }
            let l = ((opc >> 6) & 3) as usize;
            let m = (((opc >> 3) & 7) + 3) as usize;
            let d = (src[pos + 1] as usize) | ((src[pos + 2] as usize) << 8);
            pos += 3;
            (l, m, d)
        } else {
            // sml_d: 2-byte instruction
            if pos + 2 > src.len() {
                return Err("truncated LZVN sml_d".to_string());
            }
            let l = ((opc >> 6) & 3) as usize;
            let m = (((opc >> 3) & 7) + 3) as usize;
            let d = (((opc & 7) as usize) << 8) | (src[pos + 1] as usize);
            pos += 2;
            (l, m, d)
        };

        if l > max_out - out.len() {
            return Err("LZVN literal output exceeds block expected_raw".to_string());
        }
        if pos.checked_add(l).is_none_or(|e| e > src.len()) {
            return Err("LZVN literal read past end".to_string());
        }
        out.extend_from_slice(&src[pos..pos + l]);
        pos += l;

        if m > 0 {
            if m > max_out - out.len() {
                return Err("LZVN match output exceeds block expected_raw".to_string());
            }
            if d == 0 || d > out.len() {
                return Err(format!("LZVN invalid match distance {d}"));
            }
            prev_d = d;
            for _ in 0..m {
                let b = out[out.len() - d];
                out.push(b);
            }
        }
    }

    let produced = out.len() - start_out;
    if produced != expected_raw {
        return Err(format!(
            "LZVN block produced {produced} bytes, expected {expected_raw}"
        ));
    }
    Ok(())
}

/// Decompresses a complete LZFSE stream (`bvx2`/`bvx1`/`bvxn`/`bvx-` ending with `bvx$`).
pub fn decompress(src: &[u8], max_output_bytes: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;

    loop {
        if pos + 4 > src.len() {
            return Err("truncated LZFSE stream before bvx$".to_string());
        }
        let magic = read_u32_le(src, pos)?;
        match magic {
            MAGIC_EOS => return Ok(out),
            MAGIC_RAW => {
                let n_raw = read_u32_le(src, pos + 4)? as usize;
                pos += 8;
                if out.len().saturating_add(n_raw) > max_output_bytes {
                    return Err("LZFSE output exceeds maximum size limit".to_string());
                }
                if pos + n_raw > src.len() {
                    return Err("truncated LZFSE uncompressed block".to_string());
                }
                out.extend_from_slice(&src[pos..pos + n_raw]);
                pos += n_raw;
            }
            MAGIC_LZVN => {
                let n_raw = read_u32_le(src, pos + 4)? as usize;
                let n_pay = read_u32_le(src, pos + 8)? as usize;
                pos += 12;
                if out.len().saturating_add(n_raw) > max_output_bytes {
                    return Err("LZFSE output exceeds maximum size limit".to_string());
                }
                if pos + n_pay > src.len() {
                    return Err("truncated LZFSE LZVN block".to_string());
                }
                decode_lzvn(&src[pos..pos + n_pay], n_raw, &mut out)?;
                pos += n_pay;
            }
            MAGIC_V1 | MAGIC_V2 => {
                let (hdr, hdr_sz) = if magic == MAGIC_V1 {
                    parse_v1_header(src, pos)?
                } else {
                    parse_v2_header(src, pos)?
                };
                if out.len().saturating_add(hdr.n_raw_bytes) > max_output_bytes {
                    return Err("LZFSE output exceeds maximum size limit".to_string());
                }
                let lit_start = pos + hdr_sz;
                let lmd_start = lit_start
                    .checked_add(hdr.n_literal_payload_bytes)
                    .ok_or_else(|| "LZFSE literal payload overflow".to_string())?;
                let next_pos = lmd_start
                    .checked_add(hdr.n_lmd_payload_bytes)
                    .ok_or_else(|| "LZFSE LMD payload overflow".to_string())?;
                if next_pos > src.len() {
                    return Err("truncated LZFSE FSE block payload".to_string());
                }
                decode_fse_block(
                    &hdr,
                    &src[lit_start..lmd_start],
                    &src[lmd_start..next_pos],
                    &mut out,
                )?;
                pos = next_pos;
            }
            other => {
                return Err(format!("unknown LZFSE block magic {other:#010x} at {pos}"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_block_and_eos() {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"bvx-");
        buf.extend_from_slice(&5u32.to_le_bytes());
        buf.extend_from_slice(b"hello");
        buf.extend_from_slice(b"bvx$");
        assert_eq!(decompress(&buf, 1024).unwrap(), b"hello");
    }

    #[test]
    fn lzvn_literal_and_repeat() {
        // Emit "abc" (sml_l=3: 0xe3, 'a','b','c'), then prev/sml_d match m=6, d=3:
        // sml_d: L=0, M=6 -> (M-3)=3 -> (3<<3)|0 = 0x18, d_lo=3; then EOS (0x06)
        let pay = [0xe3, b'a', b'b', b'c', 0x18, 0x03, 0x06];
        let mut buf = Vec::new();
        buf.extend_from_slice(b"bvxn");
        buf.extend_from_slice(&9u32.to_le_bytes());
        buf.extend_from_slice(&(pay.len() as u32).to_le_bytes());
        buf.extend_from_slice(&pay);
        buf.extend_from_slice(b"bvx$");
        assert_eq!(decompress(&buf, 1024).unwrap(), b"abcabcabc");
    }

    #[test]
    fn reject_oversized_output() {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"bvx-");
        buf.extend_from_slice(&100u32.to_le_bytes());
        buf.extend_from_slice(&[0u8; 100]);
        buf.extend_from_slice(b"bvx$");
        assert!(decompress(&buf, 50).is_err());
    }

    #[test]
    fn reject_fse_huge_n_literals_and_match_bombs() {
        // 1. bvx1 header with n_literals > n_raw_bytes must be rejected before allocation.
        let mut v1 = Vec::new();
        v1.extend_from_slice(b"bvx1");
        v1.extend_from_slice(&16u32.to_le_bytes()); // n_raw_bytes = 16
        v1.extend_from_slice(&0u32.to_le_bytes()); // n_payload_bytes
        v1.extend_from_slice(&(1_048_576u32).to_le_bytes()); // n_literals = 1 MiB >> 16
        v1.extend_from_slice(&1u32.to_le_bytes()); // n_matches
        v1.extend_from_slice(&0u32.to_le_bytes()); // n_literal_payload_bytes
        v1.extend_from_slice(&0u32.to_le_bytes()); // n_lmd_payload_bytes
        v1.extend_from_slice(&0u32.to_le_bytes()); // literal_bits
        v1.extend_from_slice(&[0u8; 8]); // literal_state[4]
        v1.extend_from_slice(&0u32.to_le_bytes()); // lmd_bits
        v1.extend_from_slice(&[0u8; 6]); // l_state, m_state, d_state
        v1.extend_from_slice(&vec![0u8; TOTAL_FREQ_SYMBOLS * 2]);
        v1.extend_from_slice(b"bvx$");
        let err = decompress(&v1, 1024).unwrap_err();
        assert!(err.contains("n_literals"), "unexpected error: {err}");

        // 2. bvx1 block whose match loop tries to emit more bytes than n_raw_bytes must fail
        //    immediately without growing `out` past n_raw_bytes.
        let mut freq = [0u16; TOTAL_FREQ_SYMBOLS];
        // L symbol 1 (L=1) has all 64 states, M symbol 19 (base=312, 11 extra bits) has all 64,
        // D symbol 1 (D=1) has all 256 states, literal 'A' (65) has all 1024 states.
        freq[1] = ENCODE_L_STATES as u16;
        freq[ENCODE_L_SYMBOLS + 19] = ENCODE_M_STATES as u16;
        freq[ENCODE_L_SYMBOLS + ENCODE_M_SYMBOLS + 1] = ENCODE_D_STATES as u16;
        freq[ENCODE_L_SYMBOLS + ENCODE_M_SYMBOLS + ENCODE_D_SYMBOLS + 65] =
            ENCODE_LITERAL_STATES as u16;

        let lit_pay = [0u8; 16];
        let lmd_pay = [0u8; 16];
        let mut bomb_v1 = Vec::new();
        bomb_v1.extend_from_slice(b"bvx1");
        bomb_v1.extend_from_slice(&8u32.to_le_bytes()); // n_raw_bytes = 8
        bomb_v1.extend_from_slice(&0u32.to_le_bytes());
        bomb_v1.extend_from_slice(&4u32.to_le_bytes()); // n_literals = 4 <= 8
        bomb_v1.extend_from_slice(&4u32.to_le_bytes()); // n_matches = 4 (each tries M >= 312!)
        bomb_v1.extend_from_slice(&(lit_pay.len() as u32).to_le_bytes());
        bomb_v1.extend_from_slice(&(lmd_pay.len() as u32).to_le_bytes());
        bomb_v1.extend_from_slice(&0u32.to_le_bytes()); // literal_bits = 0
        bomb_v1.extend_from_slice(&[0u8; 8]);
        bomb_v1.extend_from_slice(&0u32.to_le_bytes()); // lmd_bits = 0
        bomb_v1.extend_from_slice(&[0u8; 6]);
        for f in freq {
            bomb_v1.extend_from_slice(&f.to_le_bytes());
        }
        bomb_v1.extend_from_slice(&lit_pay);
        bomb_v1.extend_from_slice(&lmd_pay);
        bomb_v1.extend_from_slice(b"bvx$");
        let err = decompress(&bomb_v1, 1024).unwrap_err();
        assert!(
            err.contains("match output exceeds block n_raw_bytes"),
            "unexpected FSE match bomb error: {err}"
        );

        // 3. LZVN match bomb claiming expected_raw=8 while replaying huge lrg_m repeats must fail
        //    immediately before expanding output.
        let mut lzvn_pay = vec![0xe1, b'A']; // L=1 ('A')
        lzvn_pay.extend_from_slice(&[0x00, 0x01]); // sml_d: L=0, M=3, D=1 (sets prev_d=1)
        for _ in 0..32 {
            lzvn_pay.extend_from_slice(&[0xf0, 0xff]); // lrg_m: M=271 using prev_d=1
        }
        lzvn_pay.push(0x06); // EOS
        let mut lzvn_stream = Vec::new();
        lzvn_stream.extend_from_slice(b"bvxn");
        lzvn_stream.extend_from_slice(&8u32.to_le_bytes());
        lzvn_stream.extend_from_slice(&(lzvn_pay.len() as u32).to_le_bytes());
        lzvn_stream.extend_from_slice(&lzvn_pay);
        lzvn_stream.extend_from_slice(b"bvx$");
        let err = decompress(&lzvn_stream, 1024).unwrap_err();
        assert!(
            err.contains("match output exceeds block expected_raw"),
            "unexpected LZVN match bomb error: {err}"
        );

        // 4. 4-stream FSE blocks pad n_literals up to a multiple of 4 (<= (n_raw_bytes + 3) & !3).
        let mut pad_freq = [0u16; TOTAL_FREQ_SYMBOLS];
        pad_freq[5] = ENCODE_L_STATES as u16; // L=5
        pad_freq[ENCODE_L_SYMBOLS] = ENCODE_M_STATES as u16; // M=0
        pad_freq[ENCODE_L_SYMBOLS + ENCODE_M_SYMBOLS + 1] = ENCODE_D_STATES as u16; // D=1
        pad_freq[ENCODE_L_SYMBOLS + ENCODE_M_SYMBOLS + ENCODE_D_SYMBOLS + 65] =
            ENCODE_LITERAL_STATES as u16; // literal 'A'

        let build_padded_v1 = |n_raw: u32, n_lits: u32| -> Vec<u8> {
            let mut b = Vec::new();
            b.extend_from_slice(b"bvx1");
            b.extend_from_slice(&n_raw.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&n_lits.to_le_bytes());
            b.extend_from_slice(&1u32.to_le_bytes()); // n_matches = 1 (L=5, M=0)
            b.extend_from_slice(&(lit_pay.len() as u32).to_le_bytes());
            b.extend_from_slice(&(lmd_pay.len() as u32).to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&[0u8; 8]);
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&[0u8; 6]);
            for f in pad_freq {
                b.extend_from_slice(&f.to_le_bytes());
            }
            b.extend_from_slice(&[0u8; 2]); // 2-byte trailing pad in 772-byte v1 header
            b.extend_from_slice(&lit_pay);
            b.extend_from_slice(&lmd_pay);
            b.extend_from_slice(b"bvx$");
            b
        };
        let ok_padded = decompress(&build_padded_v1(5, 8), 64).unwrap();
        assert_eq!(ok_padded, b"AAAAA");
        let err_overpad = decompress(&build_padded_v1(5, 12), 64).unwrap_err();
        assert!(
            err_overpad.contains("n_literals"),
            "unexpected over-padded error: {err_overpad}"
        );
    }

    #[test]
    fn lzvn_med_d_opcodes_with_low_bits_6_and_7() {
        // Seed 80 distinct bytes so med_d can reference both small (d < 64) and medium (d >= 64)
        // distances across all 8 opcodes whose low 3 bits are 0b110 or 0b111:
        // 0xa6, 0xa7, 0xae, 0xaf, 0xb6, 0xb7, 0xbe, 0xbf.
        let mut pay = vec![0xe0, 80 - 16]; // lrg_l: 80 literals
        let seed: Vec<u8> = (0u8..80u8).map(|i| b'!' + (i % 90)).collect();
        pay.extend_from_slice(&seed);
        let mut expected = seed.clone();

        // Exercise each of the 8 opcodes with varying m_lo (0..=3), literal bytes, and d values.
        let cases: [(u8, &[u8], usize, usize); 8] = [
            (0xa6, b"", 1, 40),       // L=0, m_hi=6, m_lo=1 -> M=28, d=40
            (0xa7, b"", 0, 10),       // L=0, m_hi=7, m_lo=0 -> M=31, d=10 (overlapping copy)
            (0xae, b"x", 2, 72),      // L=1, m_hi=6, m_lo=2 -> M=29, d=72 (d_hi=1)
            (0xaf, b"y", 3, 19),      // L=1, m_hi=7, m_lo=3 -> M=34, d=19
            (0xb6, b"pq", 0, 105),    // L=2, m_hi=6, m_lo=0 -> M=27, d=105
            (0xb7, b"rs", 1, 64),     // L=2, m_hi=7, m_lo=1 -> M=32, d=64
            (0xbe, b"uvw", 3, 140),   // L=3, m_hi=6, m_lo=3 -> M=30, d=140
            (0xbf, b"123", 2, 13),    // L=3, m_hi=7, m_lo=2 -> M=33, d=13
        ];

        for &(opc, lits, m_lo, d) in &cases {
            assert_eq!(((opc >> 3) & 3) as usize, lits.len());
            let m_hi = (opc & 7) as usize;
            let m = ((m_hi << 2) | m_lo) + 3;
            let b1 = (((d & 0x3f) as u8) << 2) | (m_lo as u8);
            let b2 = ((d >> 6) & 0xff) as u8;
            pay.push(opc);
            pay.push(b1);
            pay.push(b2);
            pay.extend_from_slice(lits);

            expected.extend_from_slice(lits);
            for _ in 0..m {
                let b = expected[expected.len() - d];
                expected.push(b);
            }
        }
        pay.push(0x06); // EOS

        let mut buf = Vec::new();
        buf.extend_from_slice(b"bvxn");
        buf.extend_from_slice(&(expected.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(pay.len() as u32).to_le_bytes());
        buf.extend_from_slice(&pay);
        buf.extend_from_slice(b"bvx$");

        let decoded = decompress(&buf, 4096).expect("all 8 med_d 0xa6..0xbf opcodes must decode");
        assert_eq!(decoded, expected);
    }

    #[test]
    fn fse_padded_n_literals_all_mod4_boundaries_and_bvx2() {
        // Encode an LMD stream where every match emits a fixed literal count L and M=0,
        // exercising all 4 modulo-4 padding boundaries for 4-stream FSE literals:
        // n_raw % 4 == 0 (+0), 1 (+3), 2 (+2), and 3 (+1, including 2703 -> 2704 and 14805 -> 14808).
        let build_constant_lit_v1 =
            |n_raw: u32, n_lits: u32, n_matches: u32, l_sym: usize| -> Vec<u8> {
                let mut freq = [0u16; TOTAL_FREQ_SYMBOLS];
                freq[l_sym] = ENCODE_L_STATES as u16;
                freq[ENCODE_L_SYMBOLS] = ENCODE_M_STATES as u16; // M=0
                freq[ENCODE_L_SYMBOLS + ENCODE_M_SYMBOLS + 1] = ENCODE_D_STATES as u16; // D=1
                freq[ENCODE_L_SYMBOLS + ENCODE_M_SYMBOLS + ENCODE_D_SYMBOLS + b'Z' as usize] =
                    ENCODE_LITERAL_STATES as u16;

                let lit_pay = [0u8; 16];
                let lmd_pay = [0u8; 16];
                let mut b = Vec::new();
                b.extend_from_slice(b"bvx1");
                b.extend_from_slice(&n_raw.to_le_bytes());
                b.extend_from_slice(&0u32.to_le_bytes());
                b.extend_from_slice(&n_lits.to_le_bytes());
                b.extend_from_slice(&n_matches.to_le_bytes());
                b.extend_from_slice(&(lit_pay.len() as u32).to_le_bytes());
                b.extend_from_slice(&(lmd_pay.len() as u32).to_le_bytes());
                b.extend_from_slice(&0u32.to_le_bytes());
                b.extend_from_slice(&[0u8; 8]);
                b.extend_from_slice(&0u32.to_le_bytes());
                b.extend_from_slice(&[0u8; 6]);
                for f in freq {
                    b.extend_from_slice(&f.to_le_bytes());
                }
                b.extend_from_slice(&[0u8; 2]); // 4-byte struct alignment pad (772-byte V1 header)
                b.extend_from_slice(&lit_pay);
                b.extend_from_slice(&lmd_pay);
                b.extend_from_slice(b"bvx$");
                b
            };

        // 1. Exact +1 padding boundary: n_raw=2703 (3 * 901), n_lits=2704.
        let out_2703 = decompress(&build_constant_lit_v1(2703, 2704, 901, 3), 4096).unwrap();
        assert_eq!(out_2703.len(), 2703);
        assert!(out_2703.iter().all(|&b| b == b'Z'));

        // 2. Exact +2 padding boundary: n_raw=2702 (2 * 1351), n_lits=2704.
        let out_2702 = decompress(&build_constant_lit_v1(2702, 2704, 1351, 2), 4096).unwrap();
        assert_eq!(out_2702.len(), 2702);
        assert!(out_2702.iter().all(|&b| b == b'Z'));

        // 3. Exact +3 padding boundary: n_raw=14805 (5 * 2961), n_lits=14808.
        let out_14805 = decompress(&build_constant_lit_v1(14805, 14808, 2961, 5), 16384).unwrap();
        assert_eq!(out_14805.len(), 14805);
        assert!(out_14805.iter().all(|&b| b == b'Z'));

        // 4. Exact +0 multiple-of-4 boundary: n_raw=2704 (4 * 676), n_lits=2704.
        let out_2704 = decompress(&build_constant_lit_v1(2704, 2704, 676, 4), 4096).unwrap();
        assert_eq!(out_2704.len(), 2704);
        assert!(out_2704.iter().all(|&b| b == b'Z'));

        // 5. Reject over-padded (+4 past rounded ceiling) and non-multiple-of-4 n_literals.
        for &(n_raw, bad_lits, n_matches, l_sym) in &[
            (2703u32, 2708u32, 901u32, 3usize),
            (2703u32, 2703u32, 901u32, 3usize),
            (2704u32, 2708u32, 676u32, 4usize),
            (14805u32, 14812u32, 2961u32, 5usize),
            (0u32, 4u32, 0u32, 1usize),
        ] {
            let err =
                decompress(&build_constant_lit_v1(n_raw, bad_lits, n_matches, l_sym), 16384)
                    .unwrap_err();
            assert!(
                err.contains("n_literals"),
                "case ({n_raw}, {bad_lits}): unexpected err {err}"
            );
        }

        // 6. Compressed bvx2 header at exact +1 padding boundary (n_raw=2703, n_lits=2704).
        let encode_v2_freq = |freq: &[u16; TOTAL_FREQ_SYMBOLS]| -> Vec<u8> {
            let mut out = Vec::new();
            let mut accum: u64 = 0;
            let mut nbits: u32 = 0;
            for &v in freq {
                let (code, bits) = match v {
                    0 => (0b00u64, 2u32),
                    1 => (0b10u64, 2u32),
                    2 => (0b001u64, 3u32),
                    3 => (0b101u64, 3u32),
                    4..=7 => (((((v - 4) as u64) << 3) | 0b011), 5u32),
                    8..=23 => (((((v - 8) as u64) << 4) | 0b0111), 8u32),
                    _ => (((((v - 24) as u64) << 4) | 0b1111), 14u32),
                };
                accum |= code << nbits;
                nbits += bits;
                while nbits >= 8 {
                    out.push((accum & 0xff) as u8);
                    accum >>= 8;
                    nbits -= 8;
                }
            }
            if nbits > 0 {
                out.push((accum & 0xff) as u8);
            }
            out
        };
        let mut v2_freq = [0u16; TOTAL_FREQ_SYMBOLS];
        v2_freq[3] = ENCODE_L_STATES as u16;
        v2_freq[ENCODE_L_SYMBOLS] = ENCODE_M_STATES as u16;
        v2_freq[ENCODE_L_SYMBOLS + ENCODE_M_SYMBOLS + 1] = ENCODE_D_STATES as u16;
        v2_freq[ENCODE_L_SYMBOLS + ENCODE_M_SYMBOLS + ENCODE_D_SYMBOLS + b'Q' as usize] =
            ENCODE_LITERAL_STATES as u16;
        let freq_packed = encode_v2_freq(&v2_freq);
        let header_size = 32 + freq_packed.len();
        let lit_pay = [0u8; 16];
        let lmd_pay = [0u8; 16];
        let p0: u64 = 2704u64
            | ((lit_pay.len() as u64) << 20)
            | (901u64 << 40)
            | (7u64 << 60); // literal_bits = 7 - 7 = 0
        let p1: u64 = ((lmd_pay.len() as u64) << 40) | (7u64 << 60); // lmd_bits = 0
        let p2: u64 = header_size as u64;
        let mut bvx2 = Vec::new();
        bvx2.extend_from_slice(b"bvx2");
        bvx2.extend_from_slice(&2703u32.to_le_bytes());
        bvx2.extend_from_slice(&p0.to_le_bytes());
        bvx2.extend_from_slice(&p1.to_le_bytes());
        bvx2.extend_from_slice(&p2.to_le_bytes());
        bvx2.extend_from_slice(&freq_packed);
        bvx2.extend_from_slice(&lit_pay);
        bvx2.extend_from_slice(&lmd_pay);
        bvx2.extend_from_slice(b"bvx$");
        let out_v2 = decompress(&bvx2, 4096).unwrap();
        assert_eq!(out_v2.len(), 2703);
        assert!(out_v2.iter().all(|&b| b == b'Q'));
    }

    #[test]
    fn reject_fse_n_matches_dos_and_bitstream_underflow() {
        // 1. bvx1 header with n_matches >> n_raw_bytes + 1 must fail immediately without spinning.
        let mut freq = [0u16; TOTAL_FREQ_SYMBOLS];
        freq[0] = ENCODE_L_STATES as u16; // L=0 (0 bits)
        freq[ENCODE_L_SYMBOLS] = ENCODE_M_STATES as u16; // M=0 (0 bits)
        freq[ENCODE_L_SYMBOLS + ENCODE_M_SYMBOLS + 1] = ENCODE_D_STATES as u16; // D=1 (0 bits)
        freq[ENCODE_L_SYMBOLS + ENCODE_M_SYMBOLS + ENCODE_D_SYMBOLS] =
            ENCODE_LITERAL_STATES as u16;
        let mut dos_v1 = Vec::new();
        dos_v1.extend_from_slice(b"bvx1");
        dos_v1.extend_from_slice(&8u32.to_le_bytes()); // n_raw_bytes = 8
        dos_v1.extend_from_slice(&0u32.to_le_bytes());
        dos_v1.extend_from_slice(&0u32.to_le_bytes()); // n_literals = 0
        dos_v1.extend_from_slice(&1_000_000u32.to_le_bytes()); // n_matches = 1_000_000
        dos_v1.extend_from_slice(&16u32.to_le_bytes());
        dos_v1.extend_from_slice(&16u32.to_le_bytes());
        dos_v1.extend_from_slice(&0u32.to_le_bytes());
        dos_v1.extend_from_slice(&[0u8; 8]);
        dos_v1.extend_from_slice(&0u32.to_le_bytes());
        dos_v1.extend_from_slice(&[0u8; 6]);
        for f in freq {
            dos_v1.extend_from_slice(&f.to_le_bytes());
        }
        dos_v1.extend_from_slice(&[0u8; 2]); // 4-byte struct alignment pad (772-byte V1 header)
        dos_v1.extend_from_slice(&[0u8; 32]);
        dos_v1.extend_from_slice(b"bvx$");
        let err = decompress(&dos_v1, 1024).unwrap_err();
        assert!(err.contains("n_matches"), "unexpected DoS error: {err}");

        // 2. Empty payload with nbits=0 must not supply synthesized zero bits.
        let mut empty = FseBitStream::new(&[], 0).unwrap();
        assert!(empty.pull(0).is_ok());
        assert!(empty.pull(1).unwrap_err().contains("bit underflow"));

        // 3. Direct FseBitStream::pull underflow returns Err instead of panicking.
        let mut stream = FseBitStream::new(&[0u8; 16], 0).unwrap();
        assert!(stream.pull(56).is_ok());
        let underflow = stream.pull(1).unwrap_err();
        assert!(
            underflow.contains("bit underflow"),
            "unexpected underflow error: {underflow}"
        );
    }
}
