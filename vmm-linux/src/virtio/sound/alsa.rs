//! Pure-Rust Linux ALSA kernel PCM ioctl backend (`/dev/snd/pcmC*D*p` and `pcmC*D*c`).
//!
//! Zero external shared-library dependencies: works identically in statically linked
//! `aarch64-unknown-linux-musl` and `x86_64-unknown-linux-musl` binaries and under Linux
//! Landlock ABI v5+ (`LANDLOCK_ACCESS_FS_IOCTL_DEV`) + seccomp-bpf confinement. Falls back
//! gracefully to `NullAudioBackend` when no ALSA PCM character device is openable.

use std::ffi::c_void;
use std::mem::{offset_of, size_of};

use super::backend::PcmFormat;
#[cfg(target_os = "linux")]
use super::backend::{
    AudioBackend, AudioInputStream, AudioOutputStream, NullInputStream, PcmParams,
};
#[cfg(target_os = "linux")]
use std::ffi::CString;
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
#[cfg(target_os = "linux")]
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};

// Linux <asm-generic/ioctl.h> encoding (identical on aarch64 and x86_64 Linux).
const IOC_NONE: u32 = 0;
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

const fn ioc(dir: u32, ty: u8, nr: u8, size: usize) -> u32 {
    (dir << 30) | ((size as u32) << 16) | ((ty as u32) << 8) | (nr as u32)
}

const fn io(ty: u8, nr: u8) -> u32 {
    ioc(IOC_NONE, ty, nr, 0)
}

const fn ior(ty: u8, nr: u8, size: usize) -> u32 {
    ioc(IOC_READ, ty, nr, size)
}

const fn iow(ty: u8, nr: u8, size: usize) -> u32 {
    ioc(IOC_WRITE, ty, nr, size)
}

const fn iowr(ty: u8, nr: u8, size: usize) -> u32 {
    ioc(IOC_READ | IOC_WRITE, ty, nr, size)
}

// Linux <uapi/sound/asound.h> PCM access, format, and subformat codes.
pub(crate) const SNDRV_PCM_ACCESS_RW_INTERLEAVED: u32 = 3;
pub(crate) const SNDRV_PCM_FORMAT_S16_LE: u32 = 2;
pub(crate) const SNDRV_PCM_FORMAT_S32_LE: u32 = 10;
pub(crate) const SNDRV_PCM_FORMAT_FLOAT_LE: u32 = 14;
pub(crate) const SNDRV_PCM_SUBFORMAT_STD: u32 = 0;

// Hardware parameter indices (<uapi/sound/asound.h>).
pub(crate) const SNDRV_PCM_HW_PARAM_ACCESS: usize = 0;
pub(crate) const SNDRV_PCM_HW_PARAM_FORMAT: usize = 1;
pub(crate) const SNDRV_PCM_HW_PARAM_SUBFORMAT: usize = 2;
pub(crate) const SNDRV_PCM_HW_PARAM_FIRST_INTERVAL: usize = 8;
pub(crate) const SNDRV_PCM_HW_PARAM_CHANNELS: usize = 10;
pub(crate) const SNDRV_PCM_HW_PARAM_RATE: usize = 11;
pub(crate) const SNDRV_PCM_HW_PARAM_PERIOD_SIZE: usize = 13;
pub(crate) const SNDRV_PCM_HW_PARAM_BUFFER_SIZE: usize = 17;

const SNDRV_INTERVAL_FLAG_INTEGER: u32 = 1 << 2;

/// Linux `struct snd_mask` (`SNDRV_MASK_MAX = 256`, 32 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct SndMask {
    pub bits: [u32; 8],
}

impl SndMask {
    const fn all() -> Self {
        Self {
            bits: [u32::MAX; 8],
        }
    }

    const fn single(bit: u32) -> Self {
        let mut bits = [0u32; 8];
        let idx = (bit / 32) as usize;
        if idx < 8 {
            bits[idx] = 1u32 << (bit % 32);
        }
        Self { bits }
    }
}

/// Linux `struct snd_interval` (12 bytes on LP64 little-endian aarch64/x86_64).
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct SndInterval {
    pub min: u32,
    pub max: u32,
    pub flags: u32,
}

impl SndInterval {
    const fn any() -> Self {
        Self {
            min: 0,
            max: u32::MAX,
            flags: 0,
        }
    }

    const fn exact(val: u32) -> Self {
        Self {
            min: val,
            max: val,
            flags: SNDRV_INTERVAL_FLAG_INTEGER,
        }
    }

    #[cfg(target_os = "linux")]
    const fn range(min: u32, max: u32) -> Self {
        Self {
            min,
            max,
            flags: SNDRV_INTERVAL_FLAG_INTEGER,
        }
    }
}

/// Linux LP64 `struct snd_pcm_hw_params` (608 bytes on aarch64 and x86_64 Linux).
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct SndPcmHwParams {
    pub flags: u32,
    pub masks: [SndMask; 3],
    pub mres: [SndMask; 5],
    pub intervals: [SndInterval; 12],
    pub ires: [SndInterval; 9],
    pub rmask: u32,
    pub cmask: u32,
    pub info: u32,
    pub msbits: u32,
    pub rate_num: u32,
    pub rate_den: u32,
    pub fifo_size: u64,
    pub sync: [u8; 16],
    pub reserved: [u8; 48],
}

impl SndPcmHwParams {
    pub(crate) const fn any() -> Self {
        Self {
            flags: 0,
            masks: [SndMask::all(); 3],
            mres: [SndMask { bits: [0; 8] }; 5],
            intervals: [SndInterval::any(); 12],
            ires: [SndInterval {
                min: 0,
                max: 0,
                flags: 0,
            }; 9],
            rmask: u32::MAX,
            cmask: 0,
            info: 0,
            msbits: 0,
            rate_num: 0,
            rate_den: 0,
            fifo_size: 0,
            sync: [0; 16],
            reserved: [0; 48],
        }
    }

    pub(crate) fn set_mask_single(&mut self, param: usize, bit: u32) {
        if param < self.masks.len() {
            self.masks[param] = SndMask::single(bit);
        }
    }

    pub(crate) fn set_interval_exact(&mut self, param: usize, val: u32) {
        if let Some(idx) = param.checked_sub(SNDRV_PCM_HW_PARAM_FIRST_INTERVAL) {
            if idx < self.intervals.len() {
                self.intervals[idx] = SndInterval::exact(val);
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn set_interval_range(&mut self, param: usize, min: u32, max: u32) {
        if let Some(idx) = param.checked_sub(SNDRV_PCM_HW_PARAM_FIRST_INTERVAL) {
            if idx < self.intervals.len() {
                self.intervals[idx] = SndInterval::range(min, max);
            }
        }
    }

    pub(crate) fn interval(&self, param: usize) -> SndInterval {
        let idx = param.saturating_sub(SNDRV_PCM_HW_PARAM_FIRST_INTERVAL);
        self.intervals
            .get(idx)
            .copied()
            .unwrap_or(SndInterval::any())
    }
}

/// Linux LP64 `struct snd_pcm_sw_params` (136 bytes on aarch64 and x86_64 Linux).
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct SndPcmSwParams {
    pub tstamp_mode: i32,
    pub period_step: u32,
    pub sleep_min: u32,
    pub avail_min: u64,
    pub xfer_align: u64,
    pub start_threshold: u64,
    pub stop_threshold: u64,
    pub silence_threshold: u64,
    pub silence_size: u64,
    pub boundary: u64,
    pub proto: u32,
    pub tstamp_type: u32,
    pub reserved: [u8; 56],
}

/// Linux LP64 `struct snd_xferi` (24 bytes on aarch64 and x86_64 Linux).
#[repr(C)]
pub(crate) struct SndXferi {
    pub result: i64,
    pub buf: *mut c_void,
    pub frames: u64,
}

// Compile-time Linux LP64 (aarch64 & x86_64) ALSA UAPI ABI layout assertions.
const _: () = {
    assert!(size_of::<SndMask>() == 32);
    assert!(size_of::<SndInterval>() == 12);
    assert!(size_of::<SndPcmHwParams>() == 608);
    assert!(offset_of!(SndPcmHwParams, masks) == 4);
    assert!(offset_of!(SndPcmHwParams, mres) == 100);
    assert!(offset_of!(SndPcmHwParams, intervals) == 260);
    assert!(offset_of!(SndPcmHwParams, ires) == 404);
    assert!(offset_of!(SndPcmHwParams, rmask) == 512);
    assert!(offset_of!(SndPcmHwParams, fifo_size) == 536);
    assert!(offset_of!(SndPcmHwParams, sync) == 544);
    assert!(offset_of!(SndPcmHwParams, reserved) == 560);
    assert!(size_of::<SndPcmSwParams>() == 136);
    assert!(offset_of!(SndPcmSwParams, avail_min) == 16);
    assert!(offset_of!(SndPcmSwParams, start_threshold) == 32);
    assert!(offset_of!(SndPcmSwParams, stop_threshold) == 40);
    assert!(offset_of!(SndPcmSwParams, boundary) == 64);
    assert!(offset_of!(SndPcmSwParams, proto) == 72);
    assert!(offset_of!(SndPcmSwParams, reserved) == 80);
    assert!(size_of::<SndXferi>() == 24);
    assert!(offset_of!(SndXferi, buf) == 8);
    assert!(offset_of!(SndXferi, frames) == 16);
};

// Linux ALSA PCM ioctl request codes (<uapi/sound/asound.h> on LP64 aarch64/x86_64).
pub(crate) const SNDRV_PCM_IOCTL_PVERSION_RAW: u32 = ior(b'A', 0x00, size_of::<i32>());
pub(crate) const SNDRV_PCM_IOCTL_HW_REFINE_RAW: u32 =
    iowr(b'A', 0x10, size_of::<SndPcmHwParams>());
pub(crate) const SNDRV_PCM_IOCTL_HW_PARAMS_RAW: u32 =
    iowr(b'A', 0x11, size_of::<SndPcmHwParams>());
pub(crate) const SNDRV_PCM_IOCTL_HW_FREE_RAW: u32 = io(b'A', 0x12);
pub(crate) const SNDRV_PCM_IOCTL_SW_PARAMS_RAW: u32 =
    iowr(b'A', 0x13, size_of::<SndPcmSwParams>());
pub(crate) const SNDRV_PCM_IOCTL_DELAY_RAW: u32 = ior(b'A', 0x21, size_of::<i64>());
pub(crate) const SNDRV_PCM_IOCTL_PREPARE_RAW: u32 = io(b'A', 0x40);
pub(crate) const SNDRV_PCM_IOCTL_START_RAW: u32 = io(b'A', 0x42);
pub(crate) const SNDRV_PCM_IOCTL_DROP_RAW: u32 = io(b'A', 0x43);
pub(crate) const SNDRV_PCM_IOCTL_RESUME_RAW: u32 = io(b'A', 0x47);
pub(crate) const SNDRV_PCM_IOCTL_WRITEI_FRAMES_RAW: u32 = iow(b'A', 0x50, size_of::<SndXferi>());
pub(crate) const SNDRV_PCM_IOCTL_READI_FRAMES_RAW: u32 = ior(b'A', 0x51, size_of::<SndXferi>());

const _: () = {
    assert!(SNDRV_PCM_IOCTL_PVERSION_RAW == 0x8004_4100);
    assert!(SNDRV_PCM_IOCTL_HW_REFINE_RAW == 0xc260_4110);
    assert!(SNDRV_PCM_IOCTL_HW_PARAMS_RAW == 0xc260_4111);
    assert!(SNDRV_PCM_IOCTL_HW_FREE_RAW == 0x0000_4112);
    assert!(SNDRV_PCM_IOCTL_SW_PARAMS_RAW == 0xc088_4113);
    assert!(SNDRV_PCM_IOCTL_DELAY_RAW == 0x8008_4121);
    assert!(SNDRV_PCM_IOCTL_PREPARE_RAW == 0x0000_4140);
    assert!(SNDRV_PCM_IOCTL_START_RAW == 0x0000_4142);
    assert!(SNDRV_PCM_IOCTL_DROP_RAW == 0x0000_4143);
    assert!(SNDRV_PCM_IOCTL_RESUME_RAW == 0x0000_4147);
    assert!(SNDRV_PCM_IOCTL_WRITEI_FRAMES_RAW == 0x4018_4150);
    assert!(SNDRV_PCM_IOCTL_READI_FRAMES_RAW == 0x8018_4151);
};

pub(crate) const fn pcm_format_to_alsa(fmt: PcmFormat) -> u32 {
    match fmt {
        PcmFormat::S16 => SNDRV_PCM_FORMAT_S16_LE,
        PcmFormat::S32 => SNDRV_PCM_FORMAT_S32_LE,
        PcmFormat::Float32 => SNDRV_PCM_FORMAT_FLOAT_LE,
    }
}

/// Parses a `/dev/snd/pcmC<card>D<dev><p|c>` filename into `(card, device)` for sorting.
pub(crate) fn parse_pcm_node_name(name: &str, suffix: char) -> Option<(u32, u32)> {
    let rest = name.strip_prefix("pcmC")?;
    let rest = rest.strip_suffix(suffix)?;
    let (card_s, dev_s) = rest.split_once('D')?;
    if card_s.is_empty() || dev_s.is_empty() {
        return None;
    }
    let card = card_s.parse::<u32>().ok()?;
    let dev = dev_s.parse::<u32>().ok()?;
    Some((card, dev))
}

pub(crate) fn build_base_hw_params(
    format: PcmFormat,
    channels: u8,
    sample_rate: u32,
) -> SndPcmHwParams {
    let mut hw = SndPcmHwParams::any();
    hw.set_mask_single(SNDRV_PCM_HW_PARAM_ACCESS, SNDRV_PCM_ACCESS_RW_INTERLEAVED);
    hw.set_mask_single(SNDRV_PCM_HW_PARAM_FORMAT, pcm_format_to_alsa(format));
    hw.set_mask_single(SNDRV_PCM_HW_PARAM_SUBFORMAT, SNDRV_PCM_SUBFORMAT_STD);
    hw.set_interval_exact(SNDRV_PCM_HW_PARAM_CHANNELS, channels as u32);
    hw.set_interval_exact(SNDRV_PCM_HW_PARAM_RATE, sample_rate);
    hw
}

pub(crate) fn build_sw_params(
    period_frames: u64,
    buffer_frames: u64,
    is_playback: bool,
) -> SndPcmSwParams {
    let period = period_frames.max(1);
    let buffer = buffer_frames.max(period);
    SndPcmSwParams {
        tstamp_mode: 0,
        period_step: 1,
        sleep_min: 0,
        avail_min: period,
        xfer_align: 1,
        start_threshold: if is_playback { period } else { 1 },
        stop_threshold: buffer,
        silence_threshold: 0,
        silence_size: 0,
        boundary: 0,
        proto: 0,
        tstamp_type: 0,
        reserved: [0; 56],
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::*;

    const MAX_IO_RECOVERY_RETRIES: u8 = 2;

    const SNDRV_PCM_IOCTL_PVERSION: libc::Ioctl = SNDRV_PCM_IOCTL_PVERSION_RAW as libc::Ioctl;
    const SNDRV_PCM_IOCTL_HW_REFINE: libc::Ioctl = SNDRV_PCM_IOCTL_HW_REFINE_RAW as libc::Ioctl;
    const SNDRV_PCM_IOCTL_HW_PARAMS: libc::Ioctl = SNDRV_PCM_IOCTL_HW_PARAMS_RAW as libc::Ioctl;
    const SNDRV_PCM_IOCTL_HW_FREE: libc::Ioctl = SNDRV_PCM_IOCTL_HW_FREE_RAW as libc::Ioctl;
    const SNDRV_PCM_IOCTL_SW_PARAMS: libc::Ioctl = SNDRV_PCM_IOCTL_SW_PARAMS_RAW as libc::Ioctl;
    const SNDRV_PCM_IOCTL_DELAY: libc::Ioctl = SNDRV_PCM_IOCTL_DELAY_RAW as libc::Ioctl;
    const SNDRV_PCM_IOCTL_PREPARE: libc::Ioctl = SNDRV_PCM_IOCTL_PREPARE_RAW as libc::Ioctl;
    const SNDRV_PCM_IOCTL_START: libc::Ioctl = SNDRV_PCM_IOCTL_START_RAW as libc::Ioctl;
    const SNDRV_PCM_IOCTL_DROP: libc::Ioctl = SNDRV_PCM_IOCTL_DROP_RAW as libc::Ioctl;
    const SNDRV_PCM_IOCTL_RESUME: libc::Ioctl = SNDRV_PCM_IOCTL_RESUME_RAW as libc::Ioctl;
    const SNDRV_PCM_IOCTL_WRITEI_FRAMES: libc::Ioctl =
        SNDRV_PCM_IOCTL_WRITEI_FRAMES_RAW as libc::Ioctl;
    const SNDRV_PCM_IOCTL_READI_FRAMES: libc::Ioctl =
        SNDRV_PCM_IOCTL_READI_FRAMES_RAW as libc::Ioctl;

    fn discover_pcm_nodes(suffix: char) -> Vec<PathBuf> {
        let dir = Path::new("/dev/snd");
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut found: Vec<((u32, u32), PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if let Some(key) = parse_pcm_node_name(name_str, suffix) {
                found.push((key, entry.path()));
            }
        }
        found.sort_by_key(|(k, _)| *k);
        found.into_iter().map(|(_, p)| p).collect()
    }

    fn open_pcm_fd(path: &Path) -> Result<OwnedFd, i32> {
        let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
        let raw = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut ver: i32 = 0;
        let rc = unsafe { libc::ioctl(fd.as_raw_fd(), SNDRV_PCM_IOCTL_PVERSION, &mut ver) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::ENOTTY));
        }
        Ok(fd)
    }

    fn configure_pcm_fd(fd: RawFd, params: PcmParams, is_playback: bool) -> Result<(), String> {
        let frame_bytes = params.frame_bytes().max(1);
        let desired_period = ((params.period_bytes as usize) / frame_bytes).max(1) as u32;
        let desired_buffer = ((params.buffer_bytes as usize) / frame_bytes)
            .max((desired_period as usize).saturating_mul(2)) as u32;

        let base = build_base_hw_params(params.format, params.channels, params.sample_rate);
        let mut refined = base;
        if unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_HW_REFINE, &mut refined) } != 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("SNDRV_PCM_IOCTL_HW_REFINE failed: {err}"));
        }

        let p_iv = refined.interval(SNDRV_PCM_HW_PARAM_PERIOD_SIZE);
        let b_iv = refined.interval(SNDRV_PCM_HW_PARAM_BUFFER_SIZE);
        let chosen_period = desired_period.clamp(p_iv.min.max(1), p_iv.max.max(1));
        let chosen_buffer = desired_buffer.clamp(
            b_iv.min.max(chosen_period),
            b_iv.max.max(chosen_period),
        );

        let mut hw = base;
        hw.set_interval_exact(SNDRV_PCM_HW_PARAM_PERIOD_SIZE, chosen_period);
        hw.set_interval_exact(SNDRV_PCM_HW_PARAM_BUFFER_SIZE, chosen_buffer);
        if unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_HW_PARAMS, &mut hw) } != 0 {
            // Fall back to letting the driver pick valid period/buffer within its refined range.
            hw = base;
            hw.set_interval_range(
                SNDRV_PCM_HW_PARAM_PERIOD_SIZE,
                p_iv.min.max(1),
                p_iv.max.max(1),
            );
            hw.set_interval_range(
                SNDRV_PCM_HW_PARAM_BUFFER_SIZE,
                b_iv.min.max(p_iv.min.max(1)),
                b_iv.max.max(p_iv.min.max(1)),
            );
            if unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_HW_PARAMS, &mut hw) } != 0 {
                let err = std::io::Error::last_os_error();
                return Err(format!("SNDRV_PCM_IOCTL_HW_PARAMS failed: {err}"));
            }
        }

        let actual_period = hw.interval(SNDRV_PCM_HW_PARAM_PERIOD_SIZE).min.max(1) as u64;
        let actual_buffer = hw
            .interval(SNDRV_PCM_HW_PARAM_BUFFER_SIZE)
            .min
            .max(actual_period as u32) as u64;
        let mut sw = build_sw_params(actual_period, actual_buffer, is_playback);
        if unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_SW_PARAMS, &mut sw) } != 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("SNDRV_PCM_IOCTL_SW_PARAMS failed: {err}"));
        }
        if unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_PREPARE) } != 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("SNDRV_PCM_IOCTL_PREPARE failed: {err}"));
        }
        Ok(())
    }

    fn recover_pcm_nonblocking(fd: RawFd, errno: i32, restart_capture: bool) -> bool {
        let prepared = match errno {
            libc::EPIPE | libc::EBADFD => unsafe {
                libc::ioctl(fd, SNDRV_PCM_IOCTL_PREPARE) == 0
            },
            libc::ESTRPIPE => {
                // Single non-blocking resume attempt; never spin or sleep waiting for suspend exit.
                let rc = unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_RESUME) };
                if rc == 0 {
                    true
                } else {
                    let rerr = std::io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(libc::EAGAIN);
                    if rerr == libc::EAGAIN {
                        false
                    } else {
                        unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_PREPARE) == 0 }
                    }
                }
            }
            _ => false,
        };
        if prepared && restart_capture {
            let _ = unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_START) };
        }
        prepared
    }

    pub struct AlsaAudioBackend {
        playback_nodes: Vec<PathBuf>,
        capture_nodes: Vec<PathBuf>,
    }

    impl AlsaAudioBackend {
        pub fn try_new() -> Option<Self> {
            let playback_nodes = discover_pcm_nodes('p');
            let mut openable_playback = Vec::new();
            for p in playback_nodes {
                if open_pcm_fd(&p).is_ok() {
                    openable_playback.push(p);
                }
            }
            if openable_playback.is_empty() {
                return None;
            }
            let capture_nodes = discover_pcm_nodes('c')
                .into_iter()
                .filter(|p| open_pcm_fd(p).is_ok())
                .collect();
            Some(Self {
                playback_nodes: openable_playback,
                capture_nodes,
            })
        }

        fn open_first_configured(
            nodes: &[PathBuf],
            suffix: char,
            params: PcmParams,
            is_playback: bool,
        ) -> Result<OwnedFd, String> {
            let mut last_err = format!("no ALSA PCM ({suffix}) device available");
            let candidates: Vec<PathBuf> = if nodes.is_empty() {
                discover_pcm_nodes(suffix)
            } else {
                nodes.to_vec()
            };
            for path in candidates {
                match open_pcm_fd(&path) {
                    Ok(fd) => match configure_pcm_fd(fd.as_raw_fd(), params, is_playback) {
                        Ok(()) => return Ok(fd),
                        Err(e) => last_err = format!("{}: {e}", path.display()),
                    },
                    Err(errno) => {
                        last_err = format!("open {} failed: errno={errno}", path.display());
                    }
                }
            }
            Err(last_err)
        }
    }

    impl AudioBackend for AlsaAudioBackend {
        fn name(&self) -> &'static str {
            "alsa-ioctl"
        }

        fn uses_host_device_nodes(&self) -> bool {
            true
        }

        fn open_output(&self, params: PcmParams) -> Result<Box<dyn AudioOutputStream>, String> {
            let fd = Self::open_first_configured(&self.playback_nodes, 'p', params, true)?;
            Ok(Box::new(AlsaOutputStream { fd, params }))
        }

        fn open_input(&self, params: PcmParams) -> Result<Box<dyn AudioInputStream>, String> {
            match Self::open_first_configured(&self.capture_nodes, 'c', params, false) {
                Ok(fd) => Ok(Box::new(AlsaInputStream { fd, params })),
                Err(_) => Ok(Box::new(NullInputStream::new(params))),
            }
        }
    }

    struct AlsaOutputStream {
        fd: OwnedFd,
        params: PcmParams,
    }

    impl AudioOutputStream for AlsaOutputStream {
        fn start(&mut self) {
            let _ = unsafe { libc::ioctl(self.fd.as_raw_fd(), SNDRV_PCM_IOCTL_PREPARE) };
        }

        fn stop(&mut self) {
            let _ = unsafe { libc::ioctl(self.fd.as_raw_fd(), SNDRV_PCM_IOCTL_DROP) };
        }

        fn write_pcm(&mut self, data: &[u8]) -> usize {
            let frame_bytes = self.params.frame_bytes();
            if frame_bytes == 0 || data.len() < frame_bytes {
                return data.len();
            }
            let total_frames = data.len() / frame_bytes;
            let mut written_frames = 0usize;
            let mut retries = 0u8;

            while written_frames < total_frames && retries <= MAX_IO_RECOVERY_RETRIES {
                let rem_frames = (total_frames - written_frames) as u64;
                let mut xferi = SndXferi {
                    result: 0,
                    buf: unsafe { data.as_ptr().add(written_frames * frame_bytes) } as *mut c_void,
                    frames: rem_frames,
                };
                let rc = unsafe {
                    libc::ioctl(
                        self.fd.as_raw_fd(),
                        SNDRV_PCM_IOCTL_WRITEI_FRAMES,
                        &mut xferi,
                    )
                };
                if rc == 0 {
                    let wrote = usize::try_from(xferi.result).unwrap_or(0);
                    if wrote == 0 {
                        break;
                    }
                    written_frames = written_frames.saturating_add(wrote).min(total_frames);
                } else {
                    let errno = std::io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(libc::EIO);
                    if errno == libc::EAGAIN || errno == libc::EWOULDBLOCK {
                        // Return partial progress so caller retries unwritten tail frames.
                        break;
                    }
                    if errno == libc::EINTR {
                        retries = retries.saturating_add(1);
                        continue;
                    }
                    if retries >= MAX_IO_RECOVERY_RETRIES
                        || !recover_pcm_nonblocking(self.fd.as_raw_fd(), errno, false)
                    {
                        break;
                    }
                    retries = retries.saturating_add(1);
                }
            }
            written_frames.saturating_mul(frame_bytes)
        }

        fn latency_bytes(&self) -> u32 {
            let mut delay: i64 = 0;
            let rc = unsafe {
                libc::ioctl(self.fd.as_raw_fd(), SNDRV_PCM_IOCTL_DELAY, &mut delay)
            };
            if rc == 0 && delay > 0 {
                let bytes = (delay as u64).saturating_mul(self.params.frame_bytes() as u64);
                bytes.min(u32::MAX as u64) as u32
            } else {
                self.params.period_bytes
            }
        }
    }

    impl Drop for AlsaOutputStream {
        fn drop(&mut self) {
            unsafe {
                let _ = libc::ioctl(self.fd.as_raw_fd(), SNDRV_PCM_IOCTL_DROP);
                let _ = libc::ioctl(self.fd.as_raw_fd(), SNDRV_PCM_IOCTL_HW_FREE);
            }
        }
    }

    struct AlsaInputStream {
        fd: OwnedFd,
        params: PcmParams,
    }

    impl AudioInputStream for AlsaInputStream {
        fn start(&mut self) {
            unsafe {
                let _ = libc::ioctl(self.fd.as_raw_fd(), SNDRV_PCM_IOCTL_PREPARE);
                let _ = libc::ioctl(self.fd.as_raw_fd(), SNDRV_PCM_IOCTL_START);
            }
        }

        fn stop(&mut self) {
            let _ = unsafe { libc::ioctl(self.fd.as_raw_fd(), SNDRV_PCM_IOCTL_DROP) };
        }

        fn read_pcm(&mut self, dst: &mut [u8]) -> usize {
            dst.fill(0);
            let frame_bytes = self.params.frame_bytes();
            if frame_bytes == 0 || dst.len() < frame_bytes {
                return dst.len();
            }
            let want_frames = (dst.len() / frame_bytes) as u64;
            for attempt in 0..=MAX_IO_RECOVERY_RETRIES {
                let mut xferi = SndXferi {
                    result: 0,
                    buf: dst.as_mut_ptr() as *mut c_void,
                    frames: want_frames,
                };
                let rc = unsafe {
                    libc::ioctl(
                        self.fd.as_raw_fd(),
                        SNDRV_PCM_IOCTL_READI_FRAMES,
                        &mut xferi,
                    )
                };
                if rc == 0 {
                    break;
                }
                let errno = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO);
                if errno == libc::EAGAIN || errno == libc::EWOULDBLOCK {
                    break;
                }
                if errno == libc::EINTR {
                    continue;
                }
                if attempt >= MAX_IO_RECOVERY_RETRIES
                    || !recover_pcm_nonblocking(self.fd.as_raw_fd(), errno, true)
                {
                    break;
                }
            }
            dst.len()
        }

        fn latency_bytes(&self) -> u32 {
            let mut delay: i64 = 0;
            let rc = unsafe {
                libc::ioctl(self.fd.as_raw_fd(), SNDRV_PCM_IOCTL_DELAY, &mut delay)
            };
            if rc == 0 && delay > 0 {
                let bytes = (delay as u64).saturating_mul(self.params.frame_bytes() as u64);
                bytes.min(u32::MAX as u64) as u32
            } else {
                self.params.period_bytes
            }
        }
    }

    impl Drop for AlsaInputStream {
        fn drop(&mut self) {
            unsafe {
                let _ = libc::ioctl(self.fd.as_raw_fd(), SNDRV_PCM_IOCTL_DROP);
                let _ = libc::ioctl(self.fd.as_raw_fd(), SNDRV_PCM_IOCTL_HW_FREE);
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub use self::linux_impl::AlsaAudioBackend;
