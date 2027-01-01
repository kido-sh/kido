//! Clean-room RFC 1951 Deflate, RFC 1950 Zlib, and IEEE 802.3 CRC-32 decoder.

const MAX_HUFFMAN_BITS: usize = 15;
const NUM_LITLEN_CODES: usize = 286;
const NUM_DIST_CODES: usize = 30;
const NUM_CLEN_CODES: usize = 19;

const CLEN_ORDER: [usize; NUM_CLEN_CODES] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];

const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];

const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

const CRC32_POLY: u32 = 0xedb8_8320;

const fn make_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            if (c & 1) != 0 {
                c = CRC32_POLY ^ (c >> 1);
            } else {
                c >>= 1;
            }
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static CRC32_TABLE: [u32; 256] = make_crc32_table();

/// Incrementally updates an IEEE 802.3 CRC-32 checksum.
pub fn crc32_update(prev: u32, data: &[u8]) -> u32 {
    let mut c = !prev;
    for &b in data {
        c = CRC32_TABLE[((c ^ (b as u32)) & 0xff) as usize] ^ (c >> 8);
    }
    !c
}

/// Computes the IEEE 802.3 CRC-32 checksum of `data`.
pub fn crc32(data: &[u8]) -> u32 {
    crc32_update(0, data)
}

/// Computes the RFC 1950 Adler-32 checksum of `data`.
pub fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for chunk in data.chunks(5552) {
        for &b in chunk {
            s1 += b as u32;
            s2 += s1;
        }
        s1 %= MOD_ADLER;
        s2 %= MOD_ADLER;
    }
    (s2 << 16) | s1
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u64,
    bit_cnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    #[inline]
    fn refill(&mut self) {
        while self.bit_cnt <= 56 && self.pos < self.data.len() {
            self.bit_buf |= (self.data[self.pos] as u64) << self.bit_cnt;
            self.pos += 1;
            self.bit_cnt += 8;
        }
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> Result<u32, String> {
        if n == 0 {
            return Ok(0);
        }
        if self.bit_cnt < n {
            self.refill();
            if self.bit_cnt < n {
                return Err("deflate: unexpected end of bitstream".to_string());
            }
        }
        let mask = (1u64 << n) - 1;
        let val = (self.bit_buf & mask) as u32;
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Ok(val)
    }

    fn align_byte(&mut self) {
        let drop_bits = self.bit_cnt & 7;
        self.bit_buf >>= drop_bits;
        self.bit_cnt -= drop_bits;
    }

    fn read_aligned_bytes(&mut self, count: usize) -> Result<Vec<u8>, String> {
        self.align_byte();
        let mut out = Vec::with_capacity(count);
        while out.len() < count && self.bit_cnt >= 8 {
            out.push((self.bit_buf & 0xff) as u8);
            self.bit_buf >>= 8;
            self.bit_cnt -= 8;
        }
        let rem = count - out.len();
        if rem > 0 {
            let end = self
                .pos
                .checked_add(rem)
                .ok_or_else(|| "deflate: stored block length overflow".to_string())?;
            if end > self.data.len() {
                return Err("deflate: truncated stored block".to_string());
            }
            out.extend_from_slice(&self.data[self.pos..end]);
            self.pos = end;
        }
        Ok(out)
    }

    fn read_aligned_u16_le(&mut self) -> Result<u16, String> {
        let b = self.read_aligned_bytes(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
}

struct HuffmanTable {
    counts: [u16; MAX_HUFFMAN_BITS + 1],
    symbols: Vec<u16>,
    max_bits: u32,
}

impl HuffmanTable {
    fn build(lengths: &[u8]) -> Result<Self, String> {
        let mut counts = [0u16; MAX_HUFFMAN_BITS + 1];
        let mut max_bits = 0u32;
        for &len in lengths {
            let l = len as usize;
            if l > MAX_HUFFMAN_BITS {
                return Err(format!("deflate: Huffman code length {l} exceeds 15"));
            }
            if l > 0 {
                counts[l] += 1;
                if (l as u32) > max_bits {
                    max_bits = l as u32;
                }
            }
        }
        if max_bits == 0 {
            return Ok(Self {
                counts,
                symbols: Vec::new(),
                max_bits: 0,
            });
        }

        // Check for oversubscribed canonical tree.
        let mut left = 1i32;
        for &c in counts.iter().skip(1) {
            left = (left << 1) - (c as i32);
            if left < 0 {
                return Err("deflate: oversubscribed Huffman code table".to_string());
            }
        }

        let mut offsets = [0usize; MAX_HUFFMAN_BITS + 1];
        let mut total = 0usize;
        for bits in 1..=MAX_HUFFMAN_BITS {
            offsets[bits] = total;
            total += counts[bits] as usize;
        }

        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            let l = len as usize;
            if l > 0 {
                symbols[offsets[l]] = sym as u16;
                offsets[l] += 1;
            }
        }

        Ok(Self {
            counts,
            symbols,
            max_bits,
        })
    }

    #[inline]
    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, String> {
        if self.max_bits == 0 {
            return Err("deflate: empty Huffman table".to_string());
        }
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0usize;
        for bits in 1..=(self.max_bits as usize) {
            code |= reader.read_bits(1)? as i32;
            let count = self.counts[bits] as i32;
            if code - count < first {
                return Ok(self.symbols[index + (code - first) as usize]);
            }
            index += count as usize;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err("deflate: invalid Huffman code".to_string())
    }
}

fn fixed_tables() -> (HuffmanTable, HuffmanTable) {
    let mut litlen = [0u8; 288];
    for b in &mut litlen[0..=143] {
        *b = 8;
    }
    for b in &mut litlen[144..=255] {
        *b = 9;
    }
    for b in &mut litlen[256..=279] {
        *b = 7;
    }
    for b in &mut litlen[280..=287] {
        *b = 8;
    }
    let dist = [5u8; 32];
    (
        HuffmanTable::build(&litlen).expect("valid RFC 1951 fixed litlen table"),
        HuffmanTable::build(&dist).expect("valid RFC 1951 fixed dist table"),
    )
}

fn decode_dynamic_tables(reader: &mut BitReader<'_>) -> Result<(HuffmanTable, HuffmanTable), String> {
    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;
    if hlit > NUM_LITLEN_CODES || hdist > NUM_DIST_CODES {
        return Err(format!(
            "deflate: invalid dynamic table sizes hlit={hlit} hdist={hdist}"
        ));
    }

    let mut clen_lengths = [0u8; NUM_CLEN_CODES];
    for i in 0..hclen {
        clen_lengths[CLEN_ORDER[i]] = reader.read_bits(3)? as u8;
    }
    let clen_table = HuffmanTable::build(&clen_lengths)?;

    let total_codes = hlit + hdist;
    let mut lengths = Vec::with_capacity(total_codes);
    while lengths.len() < total_codes {
        let sym = clen_table.decode(reader)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let prev = *lengths
                    .last()
                    .ok_or_else(|| "deflate: repeat-previous with empty history".to_string())?;
                let repeat = reader.read_bits(2)? as usize + 3;
                if lengths.len() + repeat > total_codes {
                    return Err("deflate: code-length repeat overflow".to_string());
                }
                lengths.resize(lengths.len() + repeat, prev);
            }
            17 => {
                let repeat = reader.read_bits(3)? as usize + 3;
                if lengths.len() + repeat > total_codes {
                    return Err("deflate: zero-repeat(17) overflow".to_string());
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            18 => {
                let repeat = reader.read_bits(7)? as usize + 11;
                if lengths.len() + repeat > total_codes {
                    return Err("deflate: zero-repeat(18) overflow".to_string());
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            _ => return Err(format!("deflate: invalid code-length symbol {sym}")),
        }
    }

    let litlen = HuffmanTable::build(&lengths[..hlit])?;
    let dist = HuffmanTable::build(&lengths[hlit..])?;
    Ok((litlen, dist))
}

fn inflate_block(
    reader: &mut BitReader<'_>,
    litlen: &HuffmanTable,
    dist: &HuffmanTable,
    out: &mut Vec<u8>,
    max_output_bytes: usize,
) -> Result<(), String> {
    loop {
        let sym = litlen.decode(reader)?;
        if sym < 256 {
            if out.len() >= max_output_bytes {
                return Err(format!(
                    "deflate: decompressed output exceeds cap ({max_output_bytes} bytes)"
                ));
            }
            out.push(sym as u8);
        } else if sym == 256 {
            return Ok(());
        } else {
            let len_idx = (sym - 257) as usize;
            if len_idx >= LEN_BASE.len() {
                return Err(format!("deflate: invalid length symbol {sym}"));
            }
            let length = LEN_BASE[len_idx] as usize + reader.read_bits(LEN_EXTRA[len_idx] as u32)? as usize;
            let dist_sym = dist.decode(reader)? as usize;
            if dist_sym >= DIST_BASE.len() {
                return Err(format!("deflate: invalid distance symbol {dist_sym}"));
            }
            let distance =
                DIST_BASE[dist_sym] as usize + reader.read_bits(DIST_EXTRA[dist_sym] as u32)? as usize;
            if distance == 0 || distance > out.len() {
                return Err(format!(
                    "deflate: invalid back-reference distance {distance} at output offset {}",
                    out.len()
                ));
            }
            if out.len().saturating_add(length) > max_output_bytes {
                return Err(format!(
                    "deflate: decompressed output exceeds cap ({max_output_bytes} bytes)"
                ));
            }
            let start = out.len() - distance;
            for i in 0..length {
                let b = out[start + (i % distance)];
                out.push(b);
            }
        }
    }
}

/// Decompresses a raw RFC 1951 Deflate stream with a hard upper output bound.
pub fn decompress_deflate_bounded(
    src: &[u8],
    max_output_bytes: usize,
    hint_capacity: usize,
) -> Result<Vec<u8>, String> {
    let mut reader = BitReader::new(src);
    let mut out = Vec::with_capacity(hint_capacity.min(max_output_bytes).min(16 * 1024 * 1024));

    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                let len = reader.read_aligned_u16_le()?;
                let nlen = reader.read_aligned_u16_le()?;
                if len != !nlen {
                    return Err(format!(
                        "deflate: stored block length complement mismatch ({len:#x} vs {nlen:#x})"
                    ));
                }
                let len_usize = len as usize;
                if out.len().saturating_add(len_usize) > max_output_bytes {
                    return Err(format!(
                        "deflate: decompressed output exceeds cap ({max_output_bytes} bytes)"
                    ));
                }
                let raw = reader.read_aligned_bytes(len_usize)?;
                out.extend_from_slice(&raw);
            }
            1 => {
                let (litlen, dist) = fixed_tables();
                inflate_block(&mut reader, &litlen, &dist, &mut out, max_output_bytes)?;
            }
            2 => {
                let (litlen, dist) = decode_dynamic_tables(&mut reader)?;
                inflate_block(&mut reader, &litlen, &dist, &mut out, max_output_bytes)?;
            }
            _ => return Err("deflate: reserved block type 3".to_string()),
        }
        if bfinal != 0 {
            break;
        }
    }
    Ok(out)
}

/// Decompresses an RFC 1950 Zlib stream (2-byte header + Deflate + Adler-32 trailer).
pub fn decompress_zlib_bounded(
    src: &[u8],
    max_output_bytes: usize,
    hint_capacity: usize,
) -> Result<Vec<u8>, String> {
    if src.len() < 6 {
        return Err("zlib: input shorter than 6 bytes".to_string());
    }
    let cmf = src[0];
    let flg = src[1];
    if (cmf & 0x0f) != 8 {
        return Err(format!("zlib: unsupported compression method {}", cmf & 0x0f));
    }
    if !(((cmf as u16) << 8) | (flg as u16)).is_multiple_of(31) {
        return Err("zlib: invalid FCHECK header".to_string());
    }
    if (flg & 0x20) != 0 {
        return Err("zlib: preset dictionary not supported".to_string());
    }
    let out = decompress_deflate_bounded(&src[2..src.len() - 4], max_output_bytes, hint_capacity)?;
    let expected = u32::from_be_bytes(src[src.len() - 4..].try_into().unwrap());
    let actual = adler32(&out);
    if actual != expected {
        return Err(format!(
            "zlib: Adler-32 mismatch (expected {expected:#010x}, got {actual:#010x})"
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_standard_vector() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn adler32_matches_standard_vector() {
        assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
    }

    #[test]
    fn decompress_stored_deflate_block() {
        // BFINAL=1, BTYPE=00 (0x01), LEN=5, NLEN=!5, "hello"
        let stream = [0x01, 0x05, 0x00, 0xfa, 0xff, b'h', b'e', b'l', b'l', b'o'];
        let out = decompress_deflate_bounded(&stream, 64, 5).unwrap();
        assert_eq!(out, b"hello");
    }

    #[test]
    fn decompress_fixed_huffman_and_rle_backref() {
        // zlib.compress(b"A" * 64) = 78 9c 73 74 a4 0c 00 00 10 7e 10 41
        let zlib_stream = [
            0x78, 0x9c, 0x73, 0x74, 0xa4, 0x0c, 0x00, 0x00, 0x10, 0x7e, 0x10, 0x41,
        ];
        let out = decompress_zlib_bounded(&zlib_stream, 1024, 64).unwrap();
        assert_eq!(out, vec![b'A'; 64]);
    }

    #[test]
    fn decompress_rejects_output_cap_overflow() {
        let zlib_stream = [
            0x78, 0x9c, 0x73, 0x74, 0xa4, 0x0c, 0x00, 0x00, 0x10, 0x7e, 0x10, 0x41,
        ];
        let err = decompress_zlib_bounded(&zlib_stream, 32, 32).unwrap_err();
        assert!(err.contains("exceeds cap"), "unexpected err: {err}");
    }
}
