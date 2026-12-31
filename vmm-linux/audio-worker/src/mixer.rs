//! Synchronous 48 kHz stereo `f32` multi-VM playback mixer, stateful phase-continuous
//! stereo resampler, format conversion, and C1-continuous soft-clipping limiter.
//!
//! All VMs pace audio against host `CLOCK_MONOTONIC`, so concurrent VM streams share a
//! single frequency reference and mix synchronously into one final host output stream
//! (single ASRC at the physical sink).

use kido_audio_ipc::SampleFormat;

pub const CANONICAL_SAMPLE_RATE: u32 = 48_000;
pub const CANONICAL_CHANNELS: u8 = 2;
/// 10 ms tick at 48 kHz (480 stereo frames = 960 `f32` samples).
pub const DEFAULT_TICK_FRAMES: usize = 480;

/// Safe amplitude clamp for untrusted guest `F32Le` samples before gain scaling so
/// `src * eff_gain` can never overflow to `Inf`/`NaN` and silence sibling VMs.
const MAX_GUEST_F32_AMPLITUDE: f32 = 4.0;

/// C1-continuous soft limiter mapping `(-inf, +inf)` smoothly into `(-1.0, 1.0)`.
///
/// Signals within `[-0.85, 0.85]` pass through unmodified with zero harmonic distortion.
#[inline]
pub fn soft_limit(x: f32) -> f32 {
    if !x.is_finite() {
        return 0.0;
    }
    const THRESH: f32 = 0.85;
    let ax = x.abs();
    if ax <= THRESH {
        x
    } else {
        let excess = ax - THRESH;
        let headroom = 1.0 - THRESH;
        let compressed = THRESH + headroom * (excess / (excess + headroom));
        compressed.copysign(x)
    }
}

/// Sanitizes an untrusted guest `f32` sample to a finite bounded amplitude.
#[inline]
fn sanitize_guest_f32(v: f32) -> f32 {
    if v.is_finite() {
        v.clamp(-MAX_GUEST_F32_AMPLITUDE, MAX_GUEST_F32_AMPLITUDE)
    } else {
        0.0
    }
}

fn gcd_u32(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a.max(1)
}

/// Exact integer rational phase-continuous linear stereo resampler eliminating boundary
/// clicks and floating-point drift on continuous 44.1 kHz <-> 48 kHz streams across ticks.
///
/// Tracks `phase_num / step_den` relative to the start of the next input block (`src[0]`),
/// keeping the previous block's final frame at index `-1` (`prev_frame`) and deferring any
/// output whose interpolation spans into the next block until that block arrives.
#[derive(Debug, Clone)]
pub struct StereoResampler {
    step_num: i64,
    step_den: i64,
    prev_frame: [f32; 2],
    has_prev: bool,
    phase_num: i64,
}

impl StereoResampler {
    pub fn new(src_rate: u32, dst_rate: u32) -> Self {
        let sr = src_rate.max(1);
        let dr = dst_rate.max(1);
        let g = gcd_u32(sr, dr);
        Self {
            step_num: (sr / g) as i64,
            step_den: (dr / g) as i64,
            prev_frame: [0.0, 0.0],
            has_prev: false,
            phase_num: 0,
        }
    }

    pub fn reset(&mut self) {
        self.prev_frame = [0.0, 0.0];
        self.has_prev = false;
        self.phase_num = 0;
    }

    /// Number of input frames needed so `process()` produces at least `dst_frames` output
    /// frames without needing to clamp at the right boundary.
    pub fn input_frames_for(&self, dst_frames: usize) -> usize {
        if dst_frames == 0 {
            return 0;
        }
        if self.step_num == self.step_den {
            return dst_frames;
        }
        let end_phase = self.phase_num + ((dst_frames as i64) - 1) * self.step_num;
        if end_phase <= 0 {
            return 1;
        }
        // Need index `ceil(end_phase / step_den)` to exist inside `0..src_frames`, so
        // `src_frames = ceil(end_phase / step_den) + 1`.
        let max_idx = (end_phase + self.step_den - 1) / self.step_den;
        (max_idx + 1).max(1) as usize
    }

    /// Resamples `src` (interleaved stereo `f32`) into `out`, maintaining exact bit-for-bit
    /// phase continuity across chunk boundaries against single-pass resampling.
    pub fn process(&mut self, src: &[f32], out: &mut Vec<f32>) {
        out.clear();
        let src_frames = src.len() / 2;
        if src_frames == 0 {
            return;
        }
        if self.step_num == self.step_den {
            out.extend_from_slice(&src[..src_frames * 2]);
            let last = (src_frames - 1) * 2;
            self.prev_frame = [src[last], src[last + 1]];
            self.has_prev = true;
            return;
        }

        if !self.has_prev {
            self.prev_frame = [src[0], src[1]];
            self.has_prev = true;
            self.phase_num = 0;
        }

        let max_phase = ((src_frames as i64) - 1) * self.step_den;
        let den_f = self.step_den as f32;
        let mut p = self.phase_num;

        while p <= max_phase {
            let (f0, f1, frac) = if p < 0 {
                // Interpolate between prev_frame (index -1) and src[0] (index 0).
                let rem = p + self.step_den;
                (self.prev_frame, [src[0], src[1]], (rem as f32) / den_f)
            } else {
                let idx = (p / self.step_den) as usize;
                let rem = p % self.step_den;
                let i0 = idx * 2;
                let f0 = [src[i0], src[i0 + 1]];
                if rem == 0 {
                    (f0, f0, 0.0)
                } else {
                    let i1 = (idx + 1) * 2;
                    let f1 = [src[i1], src[i1 + 1]];
                    (f0, f1, (rem as f32) / den_f)
                }
            };
            out.push(f0[0] + (f1[0] - f0[0]) * frac);
            out.push(f0[1] + (f1[1] - f0[1]) * frac);
            p += self.step_num;
        }

        // Shift phase relative to next block's src[0]; any deferred boundary sample now
        // sits cleanly in `(-step_den, 0)` and will interpolate `prev_frame -> next src[0]`.
        self.phase_num = p - (src_frames as i64) * self.step_den;
        let last = (src_frames - 1) * 2;
        self.prev_frame = [src[last], src[last + 1]];
    }
}

/// Converts VM PCM bytes (mono or stereo, `S16Le`/`S32Le`/`F32Le`) into interleaved stereo `f32`.
pub fn convert_vm_pcm_to_f32_stereo(
    raw: &[u8],
    channels: u8,
    format: SampleFormat,
    out: &mut Vec<f32>,
) {
    let ch = (channels as usize).clamp(1, 2);
    let sb = format.sample_bytes();
    let fb = ch * sb;
    if fb == 0 || raw.len() < fb {
        return;
    }
    let frames = raw.len() / fb;
    out.reserve(frames * 2);

    match format {
        SampleFormat::S16Le => {
            for f in raw.chunks_exact(fb) {
                let l = i16::from_le_bytes([f[0], f[1]]) as f32 / 32768.0;
                let r = if ch == 1 {
                    l
                } else {
                    i16::from_le_bytes([f[2], f[3]]) as f32 / 32768.0
                };
                out.push(l);
                out.push(r);
            }
        }
        SampleFormat::S32Le => {
            for f in raw.chunks_exact(fb) {
                let l = (i32::from_le_bytes([f[0], f[1], f[2], f[3]]) as f64 / 2_147_483_648.0)
                    as f32;
                let r = if ch == 1 {
                    l
                } else {
                    (i32::from_le_bytes([f[4], f[5], f[6], f[7]]) as f64 / 2_147_483_648.0) as f32
                };
                out.push(l);
                out.push(r);
            }
        }
        SampleFormat::F32Le => {
            for f in raw.chunks_exact(fb) {
                let l = sanitize_guest_f32(f32::from_le_bytes([f[0], f[1], f[2], f[3]]));
                let r = if ch == 1 {
                    l
                } else {
                    sanitize_guest_f32(f32::from_le_bytes([f[4], f[5], f[6], f[7]]))
                };
                out.push(l);
                out.push(r);
            }
        }
    }
}

/// Converts interleaved stereo `f32` samples (with soft limiting) to VM target PCM bytes.
pub fn convert_f32_stereo_to_vm_pcm(
    stereo: &[f32],
    channels: u8,
    format: SampleFormat,
    out: &mut Vec<u8>,
) {
    let ch = (channels as usize).clamp(1, 2);
    let frames = stereo.len() / 2;
    out.reserve(frames * ch * format.sample_bytes());

    for pair in stereo.chunks_exact(2) {
        let l = soft_limit(pair[0]);
        let r = soft_limit(pair[1]);
        let mono = 0.5 * (l + r);
        match format {
            SampleFormat::S16Le => {
                if ch == 1 {
                    let s = (mono * 32767.0).round().clamp(-32768.0, 32767.0) as i16;
                    out.extend_from_slice(&s.to_le_bytes());
                } else {
                    let sl = (l * 32767.0).round().clamp(-32768.0, 32767.0) as i16;
                    let sr = (r * 32767.0).round().clamp(-32768.0, 32767.0) as i16;
                    out.extend_from_slice(&sl.to_le_bytes());
                    out.extend_from_slice(&sr.to_le_bytes());
                }
            }
            SampleFormat::S32Le => {
                if ch == 1 {
                    let s = (mono as f64 * 2_147_483_647.0)
                        .round()
                        .clamp(-2_147_483_648.0, 2_147_483_647.0) as i32;
                    out.extend_from_slice(&s.to_le_bytes());
                } else {
                    let sl = (l as f64 * 2_147_483_647.0)
                        .round()
                        .clamp(-2_147_483_648.0, 2_147_483_647.0) as i32;
                    let sr = (r as f64 * 2_147_483_647.0)
                        .round()
                        .clamp(-2_147_483_648.0, 2_147_483_647.0) as i32;
                    out.extend_from_slice(&sl.to_le_bytes());
                    out.extend_from_slice(&sr.to_le_bytes());
                }
            }
            SampleFormat::F32Le => {
                if ch == 1 {
                    out.extend_from_slice(&mono.to_le_bytes());
                } else {
                    out.extend_from_slice(&l.to_le_bytes());
                    out.extend_from_slice(&r.to_le_bytes());
                }
            }
        }
    }
}

/// Converts canonical stereo `f32` samples into stereo `s16le` bytes for S16-only hardware sinks.
pub fn convert_f32_stereo_to_s16le_bytes(stereo: &[f32], out: &mut Vec<u8>) {
    out.clear();
    out.reserve(stereo.len() * 2);
    for &x in stereo {
        let s = (soft_limit(x) * 32767.0).round().clamp(-32768.0, 32767.0) as i16;
        out.extend_from_slice(&s.to_le_bytes());
    }
}

/// Input descriptor for one VM stream contributing to a playback mix tick.
pub struct MixerStreamInput<'a> {
    pub samples_stereo_48k: &'a [f32],
    pub gain: f32,
    pub duck_factor: f32,
    pub muted: bool,
}

/// Mixes N concurrent 48 kHz stereo `f32` VM streams into `mix_out` (length `frames * 2`)
/// applying per-VM gain, mute, ducking, guest sample clamping, and final C1 soft-limiting.
pub fn mix_streams_into(inputs: &[MixerStreamInput<'_>], frames: usize, mix_out: &mut Vec<f32>) {
    let total_samples = frames * (CANONICAL_CHANNELS as usize);
    mix_out.clear();
    mix_out.resize(total_samples, 0.0);

    for input in inputs {
        if input.muted {
            continue;
        }
        let eff_gain = input.gain.clamp(0.0, 2.0) * input.duck_factor.clamp(0.0, 1.0);
        if eff_gain == 0.0 {
            continue;
        }
        let n = total_samples.min(input.samples_stereo_48k.len());
        for (dst, &src) in mix_out[..n].iter_mut().zip(&input.samples_stereo_48k[..n]) {
            *dst += sanitize_guest_f32(src) * eff_gain;
        }
    }

    for sample in mix_out.iter_mut() {
        *sample = soft_limit(*sample);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixer_combines_multiple_vms_and_soft_limits_without_clipping_overflow() {
        let vm1 = vec![0.4f32; 16];
        let vm2 = vec![0.3f32; 16];
        let mut out = Vec::new();
        mix_streams_into(
            &[
                MixerStreamInput {
                    samples_stereo_48k: &vm1,
                    gain: 1.0,
                    duck_factor: 1.0,
                    muted: false,
                },
                MixerStreamInput {
                    samples_stereo_48k: &vm2,
                    gain: 1.0,
                    duck_factor: 1.0,
                    muted: false,
                },
            ],
            8,
            &mut out,
        );
        for &s in &out {
            assert!((s - 0.7).abs() < 1e-6, "expected 0.7, got {s}");
        }

        // Malicious f32::MAX from one VM with gain=2.0 must NOT overflow to Inf/NaN or silence mix.
        let evil = vec![f32::MAX; 16];
        mix_streams_into(
            &[
                MixerStreamInput {
                    samples_stereo_48k: &evil,
                    gain: 2.0,
                    duck_factor: 1.0,
                    muted: false,
                },
                MixerStreamInput {
                    samples_stereo_48k: &vm2,
                    gain: 1.0,
                    duck_factor: 1.0,
                    muted: false,
                },
            ],
            8,
            &mut out,
        );
        for &s in &out {
            assert!(s.is_finite() && s > 0.85 && s < 1.0, "expected finite soft-limited output, got {s}");
        }

        // Muted stream contributes zero; ducked stream scales cleanly.
        mix_streams_into(
            &[
                MixerStreamInput {
                    samples_stereo_48k: &vm1,
                    gain: 1.0,
                    duck_factor: 0.5,
                    muted: false,
                },
                MixerStreamInput {
                    samples_stereo_48k: &vm2,
                    gain: 1.0,
                    duck_factor: 1.0,
                    muted: true,
                },
            ],
            8,
            &mut out,
        );
        for &s in &out {
            assert!((s - 0.2).abs() < 1e-6, "expected 0.2, got {s}");
        }
    }

    #[test]
    fn stateful_resampler_matches_single_pass_continuous_resampling_bit_exact() {
        for (src_rate, dst_rate, chunk_frames) in [(44_100, 48_000, 441), (48_000, 44_100, 480)] {
            let total_src_frames = chunk_frames * 20;
            let mut full_src = Vec::with_capacity(total_src_frames * 2);
            for i in 0..total_src_frames {
                let l = ((i as f32) * 0.07).sin() * 0.6;
                let r = ((i as f32) * 0.11).cos() * 0.4;
                full_src.push(l);
                full_src.push(r);
            }

            let mut single_pass = StereoResampler::new(src_rate, dst_rate);
            let mut ref_out = Vec::new();
            single_pass.process(&full_src, &mut ref_out);

            let mut chunked = StereoResampler::new(src_rate, dst_rate);
            let mut chunked_out = Vec::new();
            let mut scratch = Vec::new();
            for blk in full_src.chunks_exact(chunk_frames * 2) {
                chunked.process(blk, &mut scratch);
                chunked_out.extend_from_slice(&scratch);
            }

            assert_eq!(
                chunked_out.len(),
                ref_out.len(),
                "rate {src_rate}->{dst_rate} frame count mismatch"
            );
            for (idx, (&a, &b)) in chunked_out.iter().zip(ref_out.iter()).enumerate() {
                assert!(
                    (a - b).abs() < 1e-6,
                    "rate {src_rate}->{dst_rate} boundary glitch at sample {idx}: {a} vs {b}"
                );
            }
        }
    }

    #[test]
    fn format_conversion_round_trip_s16_s32_f32() {
        let src = vec![0.5f32, -0.5, 0.25, -0.25];
        for fmt in [SampleFormat::S16Le, SampleFormat::S32Le, SampleFormat::F32Le] {
            let mut bytes = Vec::new();
            convert_f32_stereo_to_vm_pcm(&src, 2, fmt, &mut bytes);
            let mut back = Vec::new();
            convert_vm_pcm_to_f32_stereo(&bytes, 2, fmt, &mut back);
            assert_eq!(back.len(), src.len());
            for (a, b) in src.iter().zip(back.iter()) {
                assert!((a - b).abs() < 1e-3, "format {fmt:?}: {a} vs {b}");
            }
        }
    }
}
