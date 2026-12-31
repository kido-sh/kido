//! Host audio backend abstractions, null wall-clock sink/source, and optional PCM broadcast tap.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

/// Supported VirtIO-Sound PCM sample formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PcmFormat {
    S16,
    S32,
    Float32,
}

impl PcmFormat {
    pub const fn sample_bytes(self) -> usize {
        match self {
            Self::S16 => 2,
            Self::S32 | Self::Float32 => 4,
        }
    }

    pub const fn virtio_code(self) -> u8 {
        match self {
            Self::S16 => super::VIRTIO_SND_PCM_FMT_S16,
            Self::S32 => super::VIRTIO_SND_PCM_FMT_S32,
            Self::Float32 => super::VIRTIO_SND_PCM_FMT_FLOAT,
        }
    }

    pub const fn from_virtio_code(code: u8) -> Option<Self> {
        match code {
            super::VIRTIO_SND_PCM_FMT_S16 => Some(Self::S16),
            super::VIRTIO_SND_PCM_FMT_S32 => Some(Self::S32),
            super::VIRTIO_SND_PCM_FMT_FLOAT => Some(Self::Float32),
            _ => None,
        }
    }
}

/// Validated PCM stream parameters negotiated via `VIRTIO_SND_R_PCM_SET_PARAMS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcmParams {
    pub sample_rate: u32,
    pub channels: u8,
    pub format: PcmFormat,
    pub buffer_bytes: u32,
    pub period_bytes: u32,
}

impl PcmParams {
    pub const fn frame_bytes(self) -> usize {
        (self.channels as usize) * self.format.sample_bytes()
    }
}

/// Active host audio playback stream.
pub trait AudioOutputStream: Send {
    fn start(&mut self);
    fn stop(&mut self);
    /// Writes interleaved PCM bytes to the host audio sink and returns the number of
    /// bytes accepted (may be `< data.len()` on non-blocking `-EAGAIN`).
    fn write_pcm(&mut self, data: &[u8]) -> usize;
    fn latency_bytes(&self) -> u32;
}

/// Active host audio capture stream.
pub trait AudioInputStream: Send {
    fn start(&mut self);
    fn stop(&mut self);
    fn read_pcm(&mut self, dst: &mut [u8]) -> usize;
    fn latency_bytes(&self) -> u32;
}

/// Pluggable host audio backend factory.
pub trait AudioBackend: Send + Sync {
    #[allow(dead_code)]
    fn name(&self) -> &'static str;
    /// Returns true if this backend opens host device nodes (e.g. Linux `/dev/snd/*`).
    #[allow(dead_code)]
    fn uses_host_device_nodes(&self) -> bool {
        false
    }
    fn open_output(&self, params: PcmParams) -> Result<Box<dyn AudioOutputStream>, String>;
    fn open_input(&self, params: PcmParams) -> Result<Box<dyn AudioInputStream>, String>;
    /// Notifies the backend that the VM restored from a snapshot or forked into a new
    /// generation so out-of-process workers can fence stale rings and rebind cleanly.
    fn on_restore_rebind(&self) -> Result<(), String> {
        Ok(())
    }
    /// Spawns any background threads owned by this backend.
    ///
    /// Called by `VirtioSound::start_worker()` strictly after Linux Landlock and seccomp
    /// confinement are active so every backend thread inherits the full sandbox ruleset.
    fn start_background(&self) -> Result<(), String> {
        Ok(())
    }
}

/// Optional observer hook for playback PCM chunks (e.g. web display WebAudio streaming or tests).
pub trait AudioPcmTap: Send + Sync {
    fn on_playback_pcm(&self, params: PcmParams, data: &[u8]);
}

/// Timestamped PCM chunk stored inside `AudioBroadcastRing`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub struct AudioPcmChunk {
    pub seq: u64,
    pub sample_rate: u32,
    pub channels: u8,
    pub format: PcmFormat,
    pub data: Vec<u8>,
}

const DEFAULT_BROADCAST_RING_CHUNKS: usize = 32;
const MAX_BROADCAST_CHUNK_BYTES: usize = 256 * 1024;

struct BroadcastRingInner {
    next_seq: u64,
    dropped: u64,
    chunks: VecDeque<AudioPcmChunk>,
}

/// Bounded PCM broadcast ring ready for headless `--web-display` WebAudio streaming.
pub struct AudioBroadcastRing {
    max_chunks: usize,
    inner: Mutex<BroadcastRingInner>,
}

#[allow(dead_code)]
impl AudioBroadcastRing {
    pub fn new(max_chunks: usize) -> Arc<Self> {
        Arc::new(Self {
            max_chunks: max_chunks.max(1),
            inner: Mutex::new(BroadcastRingInner {
                next_seq: 1,
                dropped: 0,
                chunks: VecDeque::new(),
            }),
        })
    }

    pub fn with_default_capacity() -> Arc<Self> {
        Self::new(DEFAULT_BROADCAST_RING_CHUNKS)
    }

    pub fn pop_chunk(&self) -> Option<AudioPcmChunk> {
        self.inner.lock().unwrap().chunks.pop_front()
    }

    pub fn dropped_chunks(&self) -> u64 {
        self.inner.lock().unwrap().dropped
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().chunks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl AudioPcmTap for AudioBroadcastRing {
    fn on_playback_pcm(&self, params: PcmParams, data: &[u8]) {
        if data.is_empty() || data.len() > MAX_BROADCAST_CHUNK_BYTES {
            return;
        }
        let mut st = self.inner.lock().unwrap();
        while st.chunks.len() >= self.max_chunks {
            st.chunks.pop_front();
            st.dropped = st.dropped.saturating_add(1);
        }
        let seq = st.next_seq;
        st.next_seq = st.next_seq.saturating_add(1);
        st.chunks.push_back(AudioPcmChunk {
            seq,
            sample_rate: params.sample_rate,
            channels: params.channels,
            format: params.format,
            data: data.to_vec(),
        });
    }
}

/// Silence sink used by `NullAudioBackend` and as a graceful fallback when host audio fails.
pub struct NullOutputStream {
    period_bytes: u32,
}

impl NullOutputStream {
    pub fn new(params: PcmParams) -> Self {
        Self {
            period_bytes: params.period_bytes,
        }
    }
}

impl AudioOutputStream for NullOutputStream {
    fn start(&mut self) {}

    fn stop(&mut self) {}

    fn write_pcm(&mut self, data: &[u8]) -> usize {
        data.len()
    }

    fn latency_bytes(&self) -> u32 {
        self.period_bytes
    }
}

/// Silence capture source used by `NullAudioBackend` and when host capture is unavailable.
pub struct NullInputStream {
    period_bytes: u32,
}

impl NullInputStream {
    pub fn new(params: PcmParams) -> Self {
        Self {
            period_bytes: params.period_bytes,
        }
    }
}

impl AudioInputStream for NullInputStream {
    fn start(&mut self) {}

    fn stop(&mut self) {}

    fn read_pcm(&mut self, dst: &mut [u8]) -> usize {
        dst.fill(0);
        dst.len()
    }

    fn latency_bytes(&self) -> u32 {
        self.period_bytes
    }
}

/// Headless / CI / fallback audio backend with zero host hardware dependencies.
/// Stream pacing is driven by the `VirtioSound` wall-clock pacing worker.
#[derive(Default)]
pub struct NullAudioBackend;

impl AudioBackend for NullAudioBackend {
    fn name(&self) -> &'static str {
        "null"
    }

    fn open_output(&self, params: PcmParams) -> Result<Box<dyn AudioOutputStream>, String> {
        Ok(Box::new(NullOutputStream::new(params)))
    }

    fn open_input(&self, params: PcmParams) -> Result<Box<dyn AudioInputStream>, String> {
        Ok(Box::new(NullInputStream::new(params)))
    }
}

/// Selects the best available host audio backend for the resolved attachment mode.
#[allow(dead_code)]
pub fn create_audio_backend(mode: super::AudioBackendMode) -> Arc<dyn AudioBackend> {
    create_audio_backend_with_ipc(mode, None)
}

/// Selects the host audio backend for `mode`, using `ipc_cfg` when `mode == AudioBackendMode::Ipc`.
pub fn create_audio_backend_with_ipc(
    mode: super::AudioBackendMode,
    ipc_cfg: Option<&super::ipc_backend::IpcAudioConfig>,
) -> Arc<dyn AudioBackend> {
    match mode {
        super::AudioBackendMode::Null => Arc::new(NullAudioBackend),
        super::AudioBackendMode::Ipc => {
            if let Some(cfg) = ipc_cfg {
                match super::ipc_backend::IpcAudioBackend::new(cfg.clone()) {
                    Ok(ipc) => return Arc::new(ipc),
                    Err(e) => {
                        eprintln!(
                            "kido-vmm: virtio-sound IPC backend init failed ({e}); falling back to null backend"
                        );
                    }
                }
            } else {
                eprintln!(
                    "kido-vmm: virtio-sound IPC mode requested without socket path; falling back to null backend"
                );
            }
            Arc::new(NullAudioBackend)
        }
        super::AudioBackendMode::Auto => {
            #[cfg(target_os = "macos")]
            {
                if let Some(ca) = super::coreaudio::CoreAudioBackend::try_new() {
                    return Arc::new(ca);
                }
                eprintln!(
                    "kido-vmm: virtio-sound CoreAudio unavailable; falling back to null backend"
                );
            }
            #[cfg(target_os = "linux")]
            {
                if let Some(alsa) = super::alsa::AlsaAudioBackend::try_new() {
                    return Arc::new(alsa);
                }
                eprintln!(
                    "kido-vmm: virtio-sound Linux ALSA PCM unavailable; falling back to null backend"
                );
            }
            Arc::new(NullAudioBackend)
        }
    }
}
