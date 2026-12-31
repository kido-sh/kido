//! Pure-Rust PCM WAV decoder and resampler to canonical 48 kHz stereo `f32`.
//!
//! Enforces strict bounded reads (`O_NONBLOCK` + `fstat` + `Read::take`) and pre-allocation
//! decoded-frame caps to prevent FIFO hangs, `stat`-to-`read` TOCTOU races, and OOM
//! amplification from low-rate 8-bit mono WAV files.

use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;

use crate::mixer::CANONICAL_SAMPLE_RATE;

/// Maximum raw WAV file size accepted for injection (64 MiB).
pub const MAX_WAV_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum decoded 48 kHz output frames allowed per WAV (~120 seconds, ~44 MiB stereo `f32`).
pub const MAX_WAV_DECODED_FRAMES: usize = (CANONICAL_SAMPLE_RATE as usize) * 120;
/// Maximum raw source frames allowed before downsampling (120 s at 192 kHz).
pub const MAX_WAV_SOURCE_FRAMES: usize = (MAX_WAV_RATE as usize) * 120;
const MIN_WAV_RATE: u32 = 8_000;
const MAX_WAV_RATE: u32 = 192_000;

const WAVE_FORMAT_PCM: u16 = 0x0001;
const WAVE_FORMAT_IEEE_FLOAT: u16 = 0x0003;
const WAVE_FORMAT_EXTENSIBLE: u16 = 0xFFFE;

const KSDATAFORMAT_SUBTYPE_TAIL: [u8; 14] = [
    0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];

/// Decoded WAV audio resampled to canonical 48 kHz interleaved stereo `f32`.
#[derive(Debug, Clone)]
pub struct DecodedWav {
    pub source_sample_rate: u32,
    pub source_channels: u16,
    pub source_bits_per_sample: u16,
    /// Interleaved stereo `f32` samples at 48 kHz (`len == frames * 2`).
    pub stereo_48k: Vec<f32>,
}

impl DecodedWav {
    pub fn frames_48k(&self) -> usize {
        self.stereo_48k.len() / 2
    }

    pub fn duration_ms(&self) -> u64 {
        ((self.frames_48k() as u64) * 1000) / (CANONICAL_SAMPLE_RATE as u64)
    }
}

#[derive(Debug, Clone, Copy)]
enum WavEncoding {
    Pcm,
    IeeeFloat,
}

#[derive(Debug, Clone, Copy)]
struct WavFmt {
    encoding: WavEncoding,
    channels: u16,
    sample_rate: u32,
    bits_per_sample: u16,
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

/// Reads and decodes a WAV file from disk into canonical 48 kHz stereo `f32`.
///
/// Opens once with `O_NONBLOCK | O_CLOEXEC`, validates `fstat` `S_ISREG`, and reads with
/// a strict `MAX_WAV_FILE_BYTES + 1` cap so FIFOs and TOCTOU file swaps cannot hang or OOM.
pub fn decode_wav_file_to_stereo_48k(path: &Path) -> Result<DecodedWav, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("open WAV '{}': {e}", path.display()))?;

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0 {
        return Err(format!(
            "fstat WAV '{}': {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(format!("WAV path '{}' is not a regular file", path.display()));
    }
    let st_size = u64::try_from(st.st_size).unwrap_or(u64::MAX);
    if st_size > MAX_WAV_FILE_BYTES {
        return Err(format!(
            "WAV file '{}' ({st_size} bytes) exceeds limit ({MAX_WAV_FILE_BYTES} bytes)",
            path.display()
        ));
    }

    let mut raw = Vec::with_capacity((st_size as usize).min(1024 * 1024));
    file.take(MAX_WAV_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read WAV '{}': {e}", path.display()))?;
    if (raw.len() as u64) > MAX_WAV_FILE_BYTES {
        return Err(format!(
            "WAV file '{}' grew past limit ({MAX_WAV_FILE_BYTES} bytes)",
            path.display()
        ));
    }

    decode_wav_bytes_to_stereo_48k(&raw)
}

/// Decodes an in-memory RIFF/WAVE buffer into canonical 48 kHz stereo `f32`.
pub fn decode_wav_bytes_to_stereo_48k(raw: &[u8]) -> Result<DecodedWav, String> {
    if raw.len() < 44 {
        return Err("WAV buffer too small (must be >= 44 bytes)".to_string());
    }
    if raw.len() as u64 > MAX_WAV_FILE_BYTES {
        return Err(format!(
            "WAV buffer ({} bytes) exceeds limit ({MAX_WAV_FILE_BYTES} bytes)",
            raw.len()
        ));
    }
    if &raw[0..4] != b"RIFF" || &raw[8..12] != b"WAVE" {
        return Err("invalid WAV header (missing RIFF/WAVE signature)".to_string());
    }

    let mut fmt_opt: Option<WavFmt> = None;
    let mut data_slice: Option<&[u8]> = None;

    let mut pos = 12usize;
    while pos + 8 <= raw.len() {
        let chunk_id = &raw[pos..pos + 4];
        let chunk_size = read_u32_le(raw, pos + 4) as usize;
        pos += 8;
        let available = raw.len().saturating_sub(pos);
        if chunk_size > available {
            return Err(format!(
                "truncated WAV chunk '{:?}' (declared {chunk_size} bytes, only {available} left)",
                String::from_utf8_lossy(chunk_id)
            ));
        }
        let body = &raw[pos..pos + chunk_size];
        if chunk_id == b"fmt " {
            fmt_opt = Some(parse_fmt_chunk(body)?);
        } else if chunk_id == b"data" {
            data_slice = Some(body);
        }
        pos += chunk_size;
        if chunk_size % 2 == 1 && pos < raw.len() {
            pos += 1;
        }
    }

    let fmt = fmt_opt.ok_or_else(|| "WAV missing required 'fmt ' chunk".to_string())?;
    let data = data_slice.ok_or_else(|| "WAV missing required 'data' chunk".to_string())?;

    // Check decoded and resampled frame counts BEFORE allocating any large buffer.
    let frame_bytes = ((fmt.bits_per_sample / 8) as usize) * (fmt.channels as usize);
    if frame_bytes == 0 {
        return Err("invalid zero-byte WAV frame".to_string());
    }
    let src_frames = data.len() / frame_bytes;
    let est_out_frames = ((src_frames as u128) * (CANONICAL_SAMPLE_RATE as u128))
        .div_ceil(fmt.sample_rate as u128);
    if src_frames > MAX_WAV_SOURCE_FRAMES || est_out_frames > (MAX_WAV_DECODED_FRAMES as u128) {
        return Err(format!(
            "WAV decoded length ({est_out_frames} frames at 48 kHz, {src_frames} src frames) exceeds limit ({MAX_WAV_DECODED_FRAMES} frames / 120s)"
        ));
    }

    let stereo_src = decode_pcm_to_stereo_f32(data, fmt)?;
    let stereo_48k = resample_stereo_linear(&stereo_src, fmt.sample_rate, CANONICAL_SAMPLE_RATE);

    Ok(DecodedWav {
        source_sample_rate: fmt.sample_rate,
        source_channels: fmt.channels,
        source_bits_per_sample: fmt.bits_per_sample,
        stereo_48k,
    })
}

fn parse_fmt_chunk(body: &[u8]) -> Result<WavFmt, String> {
    if body.len() < 16 {
        return Err("WAV 'fmt ' chunk too short (< 16 bytes)".to_string());
    }
    let format_tag = read_u16_le(body, 0);
    let channels = read_u16_le(body, 2);
    let sample_rate = read_u32_le(body, 4);
    let bits_per_sample = read_u16_le(body, 14);

    if channels == 0 || channels > 8 {
        return Err(format!(
            "unsupported WAV channel count {channels} (expected 1..=8)"
        ));
    }
    if !(MIN_WAV_RATE..=MAX_WAV_RATE).contains(&sample_rate) {
        return Err(format!(
            "unsupported WAV sample rate {sample_rate} Hz (expected {MIN_WAV_RATE}..={MAX_WAV_RATE})"
        ));
    }

    let encoding = match format_tag {
        WAVE_FORMAT_PCM => WavEncoding::Pcm,
        WAVE_FORMAT_IEEE_FLOAT => WavEncoding::IeeeFloat,
        WAVE_FORMAT_EXTENSIBLE => {
            if body.len() < 40 {
                return Err("WAV WAVE_FORMAT_EXTENSIBLE 'fmt ' chunk < 40 bytes".to_string());
            }
            let sub_tag = read_u16_le(body, 24);
            let sub_tail = &body[26..40];
            if sub_tail != KSDATAFORMAT_SUBTYPE_TAIL {
                return Err("unsupported WAVE_FORMAT_EXTENSIBLE subformat GUID".to_string());
            }
            match sub_tag {
                WAVE_FORMAT_PCM => WavEncoding::Pcm,
                WAVE_FORMAT_IEEE_FLOAT => WavEncoding::IeeeFloat,
                other => {
                    return Err(format!(
                        "unsupported WAVE_FORMAT_EXTENSIBLE format tag {other:#06x}"
                    ))
                }
            }
        }
        other => {
            return Err(format!(
                "unsupported WAV format tag {other:#06x} (only PCM and IEEE float supported)"
            ));
        }
    };

    match (encoding, bits_per_sample) {
        (WavEncoding::Pcm, 8 | 16 | 24 | 32) | (WavEncoding::IeeeFloat, 32) => {}
        _ => {
            return Err(format!(
                "unsupported WAV sample depth {bits_per_sample} bits for {encoding:?}"
            ));
        }
    }

    Ok(WavFmt {
        encoding,
        channels,
        sample_rate,
        bits_per_sample,
    })
}

fn decode_sample(bytes: &[u8], fmt: WavFmt) -> f32 {
    match (fmt.encoding, fmt.bits_per_sample) {
        (WavEncoding::Pcm, 8) => ((bytes[0] as f32) - 128.0) / 128.0,
        (WavEncoding::Pcm, 16) => {
            let v = i16::from_le_bytes([bytes[0], bytes[1]]);
            (v as f32) / 32768.0
        }
        (WavEncoding::Pcm, 24) => {
            let sign = if (bytes[2] & 0x80) != 0 { 0xFF } else { 0x00 };
            let v = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], sign]);
            (v as f32) / 8_388_608.0
        }
        (WavEncoding::Pcm, 32) => {
            let v = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            ((v as f64) / 2_147_483_648.0) as f32
        }
        (WavEncoding::IeeeFloat, 32) => {
            let v = f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            if v.is_finite() {
                v.clamp(-1.0, 1.0)
            } else {
                0.0
            }
        }
        _ => 0.0,
    }
}

fn decode_pcm_to_stereo_f32(data: &[u8], fmt: WavFmt) -> Result<Vec<f32>, String> {
    let bps = (fmt.bits_per_sample / 8) as usize;
    let ch = fmt.channels as usize;
    let frame_bytes = bps * ch;
    if frame_bytes == 0 {
        return Err("invalid zero-byte WAV frame".to_string());
    }
    let frames = data.len() / frame_bytes;
    let mut out = Vec::with_capacity(frames * 2);
    for frame in data.chunks_exact(frame_bytes) {
        let left = decode_sample(&frame[0..bps], fmt);
        let right = if ch == 1 {
            left
        } else {
            decode_sample(&frame[bps..2 * bps], fmt)
        };
        out.push(left);
        out.push(right);
    }
    Ok(out)
}

/// Linearly resamples a self-contained interleaved stereo `f32` buffer from `src_rate` to `dst_rate`.
pub fn resample_stereo_linear(src: &[f32], src_rate: u32, dst_rate: u32) -> Vec<f32> {
    let src_frames = src.len() / 2;
    if src_frames == 0 || src_rate == 0 || dst_rate == 0 {
        return Vec::new();
    }
    if src_rate == dst_rate {
        return src[..src_frames * 2].to_vec();
    }
    let dst_frames =
        (((src_frames as u128) * (dst_rate as u128)) / (src_rate as u128)).max(1) as usize;
    let mut out = Vec::with_capacity(dst_frames * 2);
    let step = (src_rate as f64) / (dst_rate as f64);
    for i in 0..dst_frames {
        let pos = (i as f64) * step;
        let idx = (pos.floor() as usize).min(src_frames - 1);
        let next = (idx + 1).min(src_frames - 1);
        let frac = (pos - (idx as f64)) as f32;
        let l0 = src[idx * 2];
        let r0 = src[idx * 2 + 1];
        let l1 = src[next * 2];
        let r1 = src[next * 2 + 1];
        out.push(l0 + (l1 - l0) * frac);
        out.push(r0 + (r1 - r0) * frac);
    }
    out
}

/// Encodes interleaved `i16` samples into a valid PCM WAV buffer.
pub fn encode_s16_wav(sample_rate: u32, channels: u16, samples: &[i16]) -> Vec<u8> {
    let data_bytes = (samples.len() * 2) as u32;
    let riff_size = 36 + data_bytes;
    let byte_rate = sample_rate * (channels as u32) * 2;
    let block_align = channels * 2;
    let mut out = Vec::with_capacity((44 + data_bytes) as usize);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_size.to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&WAVE_FORMAT_PCM.to_le_bytes());
    out.extend_from_slice(&channels.to_le_bytes());
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&block_align.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_bytes.to_le_bytes());
    for &s in samples {
        out.extend_from_slice(&s.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_mono_16k_wav_resamples_to_48k_stereo() {
        let mono_samples: Vec<i16> = (0..160).map(|_| 16_384i16).collect();
        let wav = encode_s16_wav(16_000, 1, &mono_samples);
        let decoded = decode_wav_bytes_to_stereo_48k(&wav).unwrap();
        assert_eq!(decoded.source_sample_rate, 16_000);
        assert_eq!(decoded.source_channels, 1);
        assert_eq!(decoded.frames_48k(), 480);
        assert_eq!(decoded.duration_ms(), 10);
        for &s in &decoded.stereo_48k {
            assert!((s - 0.5).abs() < 1e-3, "expected ~0.5, got {s}");
        }
    }

    #[test]
    fn decode_rejects_oversized_resampled_duration_before_allocation() {
        // 8-bit 8 kHz mono WAV with 1,000,000 bytes (125 seconds -> 6,000,000 frames @ 48 kHz > 120s cap).
        let data_bytes: u32 = 1_000_000;
        let riff_size: u32 = 36 + data_bytes;
        let mut raw = Vec::with_capacity((44 + data_bytes) as usize);
        raw.extend_from_slice(b"RIFF");
        raw.extend_from_slice(&riff_size.to_le_bytes());
        raw.extend_from_slice(b"WAVE");
        raw.extend_from_slice(b"fmt ");
        raw.extend_from_slice(&16u32.to_le_bytes());
        raw.extend_from_slice(&WAVE_FORMAT_PCM.to_le_bytes());
        raw.extend_from_slice(&1u16.to_le_bytes()); // mono
        raw.extend_from_slice(&8_000u32.to_le_bytes()); // 8 kHz
        raw.extend_from_slice(&8_000u32.to_le_bytes()); // byte_rate
        raw.extend_from_slice(&1u16.to_le_bytes()); // block_align
        raw.extend_from_slice(&8u16.to_le_bytes()); // 8-bit
        raw.extend_from_slice(b"data");
        raw.extend_from_slice(&data_bytes.to_le_bytes());
        raw.resize(raw.len() + data_bytes as usize, 128);

        let err = decode_wav_bytes_to_stereo_48k(&raw).unwrap_err();
        assert!(err.contains("exceeds limit"), "unexpected err: {err}");
    }

    #[test]
    fn decode_rejects_corrupt_and_unsupported_wav() {
        assert!(decode_wav_bytes_to_stereo_48k(b"not a wav").is_err());
        let mut bad = encode_s16_wav(48_000, 2, &[0, 0, 0, 0]);
        bad[20] = 2;
        bad[21] = 0;
        assert!(decode_wav_bytes_to_stereo_48k(&bad).is_err());
    }
}
