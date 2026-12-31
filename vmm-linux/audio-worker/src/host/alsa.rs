//! Pure-Rust Linux ALSA kernel PCM ioctl backend for headless Linux SBCs without PipeWire.
//!
//! Refuses to open raw `/dev/snd/pcm*` exclusively when PipeWire or PulseAudio is active
//! so it NEVER deadlocks audio on a desktop Linux host. Zero `libasound` linkage.
//!
//! Handles short `xfer.result` writes, `EPIPE`/`ESTRPIPE` recovery with immediate retry,
//! fatal error (`ENODEV`/`EIO`) propagation, `HW_FREE` between format retries, mono USB
//! capture microphones (upmixed to stereo), and canonical target exclusion for `Share`.

use super::pipewire::detect_active_sound_server;
use super::{HostAudioBackend, HostAudioSourceInfo, HostInputSource, HostOutputSink};

/// Pure-Rust Linux ALSA backend for headless SBCs.
pub struct AlsaHostBackend {
    #[cfg(target_os = "linux")]
    playback_nodes: Vec<linux_alsa::AlsaNodeInfo>,
    #[cfg(target_os = "linux")]
    capture_nodes: Vec<linux_alsa::AlsaNodeInfo>,
}

impl AlsaHostBackend {
    /// Initializes the ALSA backend.
    ///
    /// Unless `allow_with_sound_server` is true, refuses to open raw ALSA hardware when
    /// PipeWire or PulseAudio is actively running on the host.
    pub fn try_new(allow_with_sound_server: bool) -> Result<Self, String> {
        if !allow_with_sound_server {
            if let Some(srv) = detect_active_sound_server() {
                return Err(format!(
                    "{srv} sound server is active; refusing raw ALSA exclusive open to avoid desktop deadlock"
                ));
            }
        }
        #[cfg(target_os = "linux")]
        {
            let playback_nodes = linux_alsa::discover_nodes('p');
            let capture_nodes = linux_alsa::discover_nodes('c');
            if playback_nodes.is_empty() && capture_nodes.is_empty() {
                return Err("no Linux /dev/snd/pcm* devices discovered".to_string());
            }
            Ok(Self {
                playback_nodes,
                capture_nodes,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err("ALSA kernel PCM backend is only available on Linux".to_string())
        }
    }
}

impl HostAudioBackend for AlsaHostBackend {
    fn name(&self) -> &'static str {
        "alsa-ioctl"
    }

    fn canonicalize_source_id(&self, target: &str) -> Result<String, String> {
        #[cfg(target_os = "linux")]
        {
            if let Some(n) = self
                .capture_nodes
                .iter()
                .find(|n| n.id == target || n.path.to_string_lossy() == target)
            {
                return Ok(n.id.clone());
            }
        }
        Ok(target.to_string())
    }

    fn list_sources(&self) -> Vec<HostAudioSourceInfo> {
        #[cfg(target_os = "linux")]
        {
            self.capture_nodes
                .iter()
                .enumerate()
                .map(|(idx, n)| HostAudioSourceInfo {
                    id: n.id.clone(),
                    name: n.label.clone(),
                    backend: "alsa-ioctl".to_string(),
                    is_default: idx == 0,
                })
                .collect()
        }
        #[cfg(not(target_os = "linux"))]
        {
            Vec::new()
        }
    }

    fn open_output(&self) -> Result<Box<dyn HostOutputSink>, String> {
        #[cfg(target_os = "linux")]
        {
            linux_alsa::open_playback_sink(&self.playback_nodes)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err("ALSA output unavailable on non-Linux host".to_string())
        }
    }

    fn open_exclusive_input(&self, target: &str) -> Result<Box<dyn HostInputSource>, String> {
        #[cfg(target_os = "linux")]
        {
            linux_alsa::open_exclusive_capture(&self.capture_nodes, target)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = target;
            Err("ALSA capture unavailable on non-Linux host".to_string())
        }
    }

    fn open_shared_input(
        &self,
        excluded_targets: &[String],
    ) -> Result<Box<dyn HostInputSource>, String> {
        #[cfg(target_os = "linux")]
        {
            linux_alsa::open_shared_capture(&self.capture_nodes, excluded_targets)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = excluded_targets;
            Err("ALSA capture unavailable on non-Linux host".to_string())
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_alsa {
    use std::ffi::{c_void, CString};
    use std::mem::{offset_of, size_of};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::path::{Path, PathBuf};

    use crate::host::{HostInputSource, HostOutputSink};
    use crate::mixer::{
        convert_f32_stereo_to_s16le_bytes, CANONICAL_CHANNELS, CANONICAL_SAMPLE_RATE,
        DEFAULT_TICK_FRAMES,
    };

    const IOC_NONE: u32 = 0;
    const IOC_WRITE: u32 = 1;
    const IOC_READ: u32 = 2;

    const fn ioc(dir: u32, ty: u8, nr: u8, size: usize) -> u32 {
        (dir << 30) | ((size as u32) << 16) | ((ty as u32) << 8) | (nr as u32)
    }
    const fn io(ty: u8, nr: u8) -> u32 {
        ioc(IOC_NONE, ty, nr, 0)
    }
    const fn iow(ty: u8, nr: u8, size: usize) -> u32 {
        ioc(IOC_WRITE, ty, nr, size)
    }
    const fn ior(ty: u8, nr: u8, size: usize) -> u32 {
        ioc(IOC_READ, ty, nr, size)
    }
    const fn iowr(ty: u8, nr: u8, size: usize) -> u32 {
        ioc(IOC_READ | IOC_WRITE, ty, nr, size)
    }

    const SNDRV_PCM_ACCESS_RW_INTERLEAVED: u32 = 3;
    const SNDRV_PCM_FORMAT_S16_LE: u32 = 2;
    const SNDRV_PCM_FORMAT_FLOAT_LE: u32 = 14;
    const SNDRV_PCM_SUBFORMAT_STD: u32 = 0;

    const SNDRV_PCM_HW_PARAM_ACCESS: usize = 0;
    const SNDRV_PCM_HW_PARAM_FORMAT: usize = 1;
    const SNDRV_PCM_HW_PARAM_SUBFORMAT: usize = 2;
    const SNDRV_PCM_HW_PARAM_FIRST_INTERVAL: usize = 8;
    const SNDRV_PCM_HW_PARAM_CHANNELS: usize = 10;
    const SNDRV_PCM_HW_PARAM_RATE: usize = 11;
    const SNDRV_PCM_HW_PARAM_PERIOD_SIZE: usize = 13;
    const SNDRV_PCM_HW_PARAM_BUFFER_SIZE: usize = 17;
    const SNDRV_INTERVAL_FLAG_INTEGER: u32 = 1 << 2;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SndMask {
        bits: [u32; 8],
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

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SndInterval {
        min: u32,
        max: u32,
        flags: u32,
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
        const fn range(min: u32, max: u32) -> Self {
            Self {
                min,
                max,
                flags: SNDRV_INTERVAL_FLAG_INTEGER,
            }
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SndPcmHwParams {
        flags: u32,
        masks: [SndMask; 3],
        mres: [SndMask; 5],
        intervals: [SndInterval; 12],
        ires: [SndInterval; 9],
        rmask: u32,
        cmask: u32,
        info: u32,
        msbits: u32,
        rate_num: u32,
        rate_den: u32,
        fifo_size: u64,
        reserved: [u8; 64],
    }

    const _: () = assert!(size_of::<SndPcmHwParams>() == 608);
    const _: () = assert!(offset_of!(SndPcmHwParams, fifo_size) == 536);

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SndPcmSwParams {
        tstamp_mode: i32,
        period_step: u32,
        sleep_min: u32,
        avail_min: u64,
        xfer_align: u64,
        start_threshold: u64,
        stop_threshold: u64,
        silence_threshold: u64,
        silence_size: u64,
        boundary: u64,
        proto: u32,
        tstamp_type: u32,
        reserved: [u8; 56],
    }

    const _: () = assert!(size_of::<SndPcmSwParams>() == 136);

    #[repr(C)]
    struct SndXferi {
        result: i64,
        buf: *mut c_void,
        frames: u64,
    }

    const _: () = assert!(size_of::<SndXferi>() == 24);

    const SNDRV_PCM_IOCTL_HW_PARAMS: libc::Ioctl =
        iowr(b'A', 0x11, size_of::<SndPcmHwParams>()) as libc::Ioctl;
    const SNDRV_PCM_IOCTL_HW_FREE: libc::Ioctl = io(b'A', 0x12) as libc::Ioctl;
    const SNDRV_PCM_IOCTL_SW_PARAMS: libc::Ioctl =
        iowr(b'A', 0x13, size_of::<SndPcmSwParams>()) as libc::Ioctl;
    const SNDRV_PCM_IOCTL_PREPARE: libc::Ioctl = io(b'A', 0x40) as libc::Ioctl;
    const SNDRV_PCM_IOCTL_START: libc::Ioctl = io(b'A', 0x42) as libc::Ioctl;
    const SNDRV_PCM_IOCTL_DROP: libc::Ioctl = io(b'A', 0x43) as libc::Ioctl;
    const SNDRV_PCM_IOCTL_RESUME: libc::Ioctl = io(b'A', 0x47) as libc::Ioctl;
    const SNDRV_PCM_IOCTL_WRITEI_FRAMES: libc::Ioctl =
        iow(b'A', 0x50, size_of::<SndXferi>()) as libc::Ioctl;
    const SNDRV_PCM_IOCTL_READI_FRAMES: libc::Ioctl =
        ior(b'A', 0x51, size_of::<SndXferi>()) as libc::Ioctl;

    #[derive(Debug, Clone)]
    pub(super) struct AlsaNodeInfo {
        pub id: String,
        pub label: String,
        pub path: PathBuf,
    }

    pub(super) fn discover_nodes(suffix: char) -> Vec<AlsaNodeInfo> {
        let mut nodes: Vec<(u32, u32, PathBuf)> = Vec::new();
        let Ok(entries) = std::fs::read_dir("/dev/snd") else {
            return Vec::new();
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(s) = name.to_str() else { continue };
            let Some(rest) = s.strip_prefix("pcmC") else {
                continue;
            };
            let Some(rest) = rest.strip_suffix(suffix) else {
                continue;
            };
            let Some((c_str, d_str)) = rest.split_once('D') else {
                continue;
            };
            let (Ok(card), Ok(dev)) = (c_str.parse::<u32>(), d_str.parse::<u32>()) else {
                continue;
            };
            nodes.push((card, dev, entry.path()));
        }
        nodes.sort_by_key(|&(c, d, _)| (c, d));

        nodes
            .into_iter()
            .map(|(card, dev, path)| {
                let card_id = std::fs::read_to_string(format!("/sys/class/sound/card{card}/id"))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("card{card}"));
                let id = format!("alsa:{card_id}:dev{dev}");
                let label = format!("ALSA {card_id} (pcmC{card}D{dev}{suffix})");
                AlsaNodeInfo { id, label, path }
            })
            .collect()
    }

    fn open_pcm_fd(path: &Path) -> Result<OwnedFd, String> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| format!("invalid ALSA path '{}'", path.display()))?;
        let raw = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(format!(
                "open({}) failed: {}",
                path.display(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }

    #[derive(Clone, Copy)]
    enum NegotiatedAlsaFmt {
        F32,
        S16,
    }

    fn configure_pcm_fd(
        fd: RawFd,
        is_playback: bool,
    ) -> Result<(NegotiatedAlsaFmt, u8), String> {
        // For playback: stereo only. For capture: prefer stereo, fall back to mono USB mics!
        let channel_candidates: &[u8] = if is_playback {
            &[CANONICAL_CHANNELS]
        } else {
            &[CANONICAL_CHANNELS, 1]
        };

        for &ch in channel_candidates {
            for (alsa_fmt, tag) in [
                (SNDRV_PCM_FORMAT_FLOAT_LE, NegotiatedAlsaFmt::F32),
                (SNDRV_PCM_FORMAT_S16_LE, NegotiatedAlsaFmt::S16),
            ] {
                let mut hw = SndPcmHwParams {
                    flags: 0,
                    masks: [SndMask::all(); 3],
                    mres: [SndMask::all(); 5],
                    intervals: [SndInterval::any(); 12],
                    ires: [SndInterval::any(); 9],
                    rmask: u32::MAX,
                    cmask: 0,
                    info: 0,
                    msbits: 0,
                    rate_num: 0,
                    rate_den: 0,
                    fifo_size: 0,
                    reserved: [0u8; 64],
                };
                hw.masks[SNDRV_PCM_HW_PARAM_ACCESS] =
                    SndMask::single(SNDRV_PCM_ACCESS_RW_INTERLEAVED);
                hw.masks[SNDRV_PCM_HW_PARAM_FORMAT] = SndMask::single(alsa_fmt);
                hw.masks[SNDRV_PCM_HW_PARAM_SUBFORMAT] = SndMask::single(SNDRV_PCM_SUBFORMAT_STD);
                hw.intervals[SNDRV_PCM_HW_PARAM_CHANNELS - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL] =
                    SndInterval::exact(ch as u32);
                hw.intervals[SNDRV_PCM_HW_PARAM_RATE - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL] =
                    SndInterval::exact(CANONICAL_SAMPLE_RATE);
                hw.intervals[SNDRV_PCM_HW_PARAM_PERIOD_SIZE - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL] =
                    SndInterval::range(DEFAULT_TICK_FRAMES as u32, 4096);
                hw.intervals[SNDRV_PCM_HW_PARAM_BUFFER_SIZE - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL] =
                    SndInterval::range((DEFAULT_TICK_FRAMES as u32) * 4, 16384);

                if unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_HW_PARAMS, &mut hw) } != 0 {
                    let _ = unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_HW_FREE) };
                    continue;
                }
                let period = hw.intervals
                    [SNDRV_PCM_HW_PARAM_PERIOD_SIZE - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL]
                    .min
                    .max(1) as u64;
                let buffer = hw.intervals
                    [SNDRV_PCM_HW_PARAM_BUFFER_SIZE - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL]
                    .min
                    .max(period as u32 * 2) as u64;
                let mut sw = SndPcmSwParams {
                    tstamp_mode: 0,
                    period_step: 1,
                    sleep_min: 0,
                    avail_min: period,
                    xfer_align: 1,
                    // Prefill 2 periods on playback so minor host jitter does not underrun.
                    start_threshold: if is_playback {
                        (period * 2).min(buffer)
                    } else {
                        1
                    },
                    stop_threshold: buffer,
                    silence_threshold: 0,
                    silence_size: 0,
                    boundary: 0,
                    proto: 0,
                    tstamp_type: 0,
                    reserved: [0u8; 56],
                };
                if unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_SW_PARAMS, &mut sw) } != 0 {
                    let _ = unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_HW_FREE) };
                    continue;
                }
                if unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_PREPARE) } != 0 {
                    let _ = unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_HW_FREE) };
                    continue;
                }
                if !is_playback {
                    let _ = unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_START) };
                }
                return Ok((tag, ch));
            }
        }
        Err("ALSA device rejected 48 kHz F32/S16 hw_params".to_string())
    }

    fn recover_pcm(fd: RawFd, errno: i32, restart_capture: bool) -> Result<(), String> {
        let mut did_prepare = false;
        let ok = match errno {
            libc::EPIPE => {
                did_prepare = true;
                unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_PREPARE) == 0 }
            }
            libc::ESTRPIPE => {
                let rc = unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_RESUME) };
                if rc == 0 {
                    // Successful SNDRV_PCM_IOCTL_RESUME already returns stream to RUNNING.
                    true
                } else {
                    let rerr = std::io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(libc::EIO);
                    if rerr == libc::EAGAIN {
                        return Ok(());
                    }
                    did_prepare = true;
                    unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_PREPARE) == 0 }
                }
            }
            _ => {
                return Err(format!("fatal ALSA PCM ioctl error errno={errno}"));
            }
        };
        if !ok {
            return Err(format!(
                "ALSA PCM recovery PREPARE failed after errno={errno}"
            ));
        }
        if restart_capture && did_prepare && unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_START) } != 0
        {
            return Err("ALSA capture START failed after recovery".to_string());
        }
        Ok(())
    }

    struct AlsaSink {
        fd: OwnedFd,
        fmt: NegotiatedAlsaFmt,
        s16_scratch: Vec<u8>,
    }

    impl HostOutputSink for AlsaSink {
        fn write_stereo_f32_48k(&mut self, samples: &[f32]) -> Result<(), String> {
            let total_frames = samples.len() / 2;
            if total_frames == 0 {
                return Ok(());
            }
            let (base_ptr, frame_bytes) = match self.fmt {
                NegotiatedAlsaFmt::F32 => (samples.as_ptr() as *const u8, 8usize),
                NegotiatedAlsaFmt::S16 => {
                    convert_f32_stereo_to_s16le_bytes(samples, &mut self.s16_scratch);
                    (self.s16_scratch.as_ptr(), 4usize)
                }
            };

            let mut written_frames = 0usize;
            let mut recoveries = 0u8;
            while written_frames < total_frames {
                let rem = (total_frames - written_frames) as u64;
                let ptr = unsafe { base_ptr.add(written_frames * frame_bytes) } as *mut c_void;
                let mut xfer = SndXferi {
                    result: 0,
                    buf: ptr,
                    frames: rem,
                };
                let rc = unsafe {
                    libc::ioctl(self.fd.as_raw_fd(), SNDRV_PCM_IOCTL_WRITEI_FRAMES, &mut xfer)
                };
                if rc == 0 {
                    let wrote = usize::try_from(xfer.result).unwrap_or(0);
                    if wrote == 0 {
                        break;
                    }
                    written_frames = written_frames.saturating_add(wrote).min(total_frames);
                    continue;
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
                if recoveries >= 2 {
                    return Err(format!("ALSA playback failed after recovery (errno={errno})"));
                }
                recover_pcm(self.fd.as_raw_fd(), errno, false)?;
                recoveries += 1;
            }
            Ok(())
        }
    }

    impl Drop for AlsaSink {
        fn drop(&mut self) {
            unsafe {
                let _ = libc::ioctl(self.fd.as_raw_fd(), SNDRV_PCM_IOCTL_DROP);
                let _ = libc::ioctl(self.fd.as_raw_fd(), SNDRV_PCM_IOCTL_HW_FREE);
            }
        }
    }

    struct AlsaSource {
        fd: OwnedFd,
        fmt: NegotiatedAlsaFmt,
        channels: u8,
        f32_mono_scratch: Vec<f32>,
        s16_scratch: Vec<i16>,
    }

    impl HostInputSource for AlsaSource {
        fn read_stereo_f32_48k(&mut self, dst: &mut [f32]) -> Result<usize, String> {
            dst.fill(0.0);
            let want_frames = dst.len() / 2;
            if want_frames == 0 {
                return Ok(0);
            }
            let ch = self.channels as usize;
            let raw_samples_needed = want_frames * ch;

            let mut recoveries = 0u8;
            loop {
                let buf_ptr = match (self.fmt, ch) {
                    (NegotiatedAlsaFmt::F32, 2) => dst.as_mut_ptr() as *mut c_void,
                    (NegotiatedAlsaFmt::F32, 1) => {
                        if self.f32_mono_scratch.len() < raw_samples_needed {
                            self.f32_mono_scratch.resize(raw_samples_needed, 0.0);
                        }
                        self.f32_mono_scratch.as_mut_ptr() as *mut c_void
                    }
                    (NegotiatedAlsaFmt::S16, _) => {
                        if self.s16_scratch.len() < raw_samples_needed {
                            self.s16_scratch.resize(raw_samples_needed, 0);
                        }
                        self.s16_scratch.as_mut_ptr() as *mut c_void
                    }
                    _ => return Err(format!("unsupported ALSA capture channels {ch}")),
                };

                let mut xfer = SndXferi {
                    result: 0,
                    buf: buf_ptr,
                    frames: want_frames as u64,
                };
                let rc = unsafe {
                    libc::ioctl(self.fd.as_raw_fd(), SNDRV_PCM_IOCTL_READI_FRAMES, &mut xfer)
                };
                if rc == 0 {
                    let got_frames = usize::try_from(xfer.result).unwrap_or(0).min(want_frames);
                    match (self.fmt, ch) {
                        (NegotiatedAlsaFmt::F32, 2) => {}
                        (NegotiatedAlsaFmt::F32, 1) => {
                            for (i, &s) in self.f32_mono_scratch[..got_frames].iter().enumerate() {
                                let v = if s.is_finite() { s } else { 0.0 };
                                dst[i * 2] = v;
                                dst[i * 2 + 1] = v;
                            }
                        }
                        (NegotiatedAlsaFmt::S16, 2) => {
                            let n = got_frames * 2;
                            for (slot, &sample) in
                                dst[..n].iter_mut().zip(&self.s16_scratch[..n])
                            {
                                *slot = (sample as f32) / 32768.0;
                            }
                        }
                        (NegotiatedAlsaFmt::S16, 1) => {
                            for (i, &sample) in self.s16_scratch[..got_frames].iter().enumerate() {
                                let v = (sample as f32) / 32768.0;
                                dst[i * 2] = v;
                                dst[i * 2 + 1] = v;
                            }
                        }
                        _ => {}
                    }
                    return Ok(got_frames * 2);
                }

                let errno = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO);
                if errno == libc::EAGAIN || errno == libc::EWOULDBLOCK {
                    return Ok(0);
                }
                if errno == libc::EINTR {
                    continue;
                }
                if recoveries >= 2 {
                    return Err(format!("ALSA capture failed after recovery (errno={errno})"));
                }
                recover_pcm(self.fd.as_raw_fd(), errno, true)?;
                recoveries += 1;
            }
        }
    }

    impl Drop for AlsaSource {
        fn drop(&mut self) {
            unsafe {
                let _ = libc::ioctl(self.fd.as_raw_fd(), SNDRV_PCM_IOCTL_DROP);
                let _ = libc::ioctl(self.fd.as_raw_fd(), SNDRV_PCM_IOCTL_HW_FREE);
            }
        }
    }

    pub(super) fn open_playback_sink(
        nodes: &[AlsaNodeInfo],
    ) -> Result<Box<dyn HostOutputSink>, String> {
        let mut last_err = "no ALSA playback node available".to_string();
        for node in nodes {
            match open_pcm_fd(&node.path).and_then(|fd| {
                let (fmt, _ch) = configure_pcm_fd(fd.as_raw_fd(), true)?;
                Ok((fd, fmt))
            }) {
                Ok((fd, fmt)) => {
                    return Ok(Box::new(AlsaSink {
                        fd,
                        fmt,
                        s16_scratch: Vec::new(),
                    }));
                }
                Err(e) => last_err = format!("{}: {e}", node.id),
            }
        }
        Err(last_err)
    }

    pub(super) fn open_exclusive_capture(
        nodes: &[AlsaNodeInfo],
        target: &str,
    ) -> Result<Box<dyn HostInputSource>, String> {
        // Strict exclusive pinning: match ONLY the requested target, never fall back.
        let node = nodes
            .iter()
            .find(|n| n.id == target || n.path.to_string_lossy() == target)
            .ok_or_else(|| format!("exclusive ALSA capture target '{target}' not found"))?;
        let fd = open_pcm_fd(&node.path)?;
        let (fmt, channels) = configure_pcm_fd(fd.as_raw_fd(), false)?;
        Ok(Box::new(AlsaSource {
            fd,
            fmt,
            channels,
            f32_mono_scratch: Vec::new(),
            s16_scratch: Vec::new(),
        }))
    }

    pub(super) fn open_shared_capture(
        nodes: &[AlsaNodeInfo],
        excluded_targets: &[String],
    ) -> Result<Box<dyn HostInputSource>, String> {
        let mut last_err = "no unclaimed ALSA capture node available".to_string();
        for node in nodes {
            if excluded_targets.iter().any(|ex| ex == &node.id) {
                continue;
            }
            match open_pcm_fd(&node.path).and_then(|fd| {
                let (fmt, channels) = configure_pcm_fd(fd.as_raw_fd(), false)?;
                Ok((fd, fmt, channels))
            }) {
                Ok((fd, fmt, channels)) => {
                    return Ok(Box::new(AlsaSource {
                        fd,
                        fmt,
                        channels,
                        f32_mono_scratch: Vec::new(),
                        s16_scratch: Vec::new(),
                    }));
                }
                Err(e) => last_err = format!("{}: {e}", node.id),
            }
        }
        Err(last_err)
    }
}
