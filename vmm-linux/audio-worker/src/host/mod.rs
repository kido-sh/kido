//! Pluggable host audio sink/source backends (PipeWire, Linux ALSA ioctl, Null).

pub mod alsa;
pub mod null;
pub mod pipewire;

use std::sync::Arc;

/// Metadata for a host audio capture source (microphone).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostAudioSourceInfo {
    pub id: String,
    pub name: String,
    pub backend: String,
    pub is_default: bool,
}

/// Host playback sink accepting canonical 48 kHz interleaved stereo `f32` samples.
pub trait HostOutputSink: Send {
    fn write_stereo_f32_48k(&mut self, samples: &[f32]) -> Result<(), String>;
}

/// Host capture source supplying canonical 48 kHz interleaved stereo `f32` samples.
pub trait HostInputSource: Send {
    /// Non-blocking / bounded read into `dst`.
    ///
    /// Returns `Ok(samples_filled)` on live streams (remaining samples zero-filled on
    /// transient underrun), or `Err(reason)` on EOF / unplugged device / fatal error so
    /// the router can drop, reap, and retry with exponential backoff.
    fn read_stereo_f32_48k(&mut self, dst: &mut [f32]) -> Result<usize, String>;
}

/// Pluggable host audio backend factory used exclusively by `kido-audio-worker`.
pub trait HostAudioBackend: Send + Sync {
    fn name(&self) -> &'static str;

    /// Canonicalizes an alias (such as `/dev/snd/pcmC0D0c` vs `alsa:card0:dev0` or a
    /// PipeWire numeric `object.serial` vs `node.name`) so exclusive claim maps cannot be
    /// bypassed via duplicate aliases. Returns `Err` if a backend-specific alias cannot be
    /// resolved safely.
    fn canonicalize_source_id(&self, target: &str) -> Result<String, String> {
        Ok(target.to_string())
    }

    fn list_sources(&self) -> Vec<HostAudioSourceInfo>;

    fn open_output(&self) -> Result<Box<dyn HostOutputSink>, String>;

    /// Opens an exclusively pinned hardware capture source (`target.object` +
    /// `node.dont-fallback=true` on PipeWire, or exact ALSA node). MUST NEVER fall back
    /// to a different microphone.
    fn open_exclusive_input(&self, target: &str) -> Result<Box<dyn HostInputSource>, String>;

    /// Opens a shared capture source for `MicPolicy::Share` VMs while strictly avoiding
    /// any hardware sources listed in `excluded_targets` (currently exclusively claimed).
    fn open_shared_input(
        &self,
        excluded_targets: &[String],
    ) -> Result<Box<dyn HostInputSource>, String>;
}

/// CLI host backend selection mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BackendChoice {
    #[default]
    Auto,
    PipeWire,
    Alsa,
    Null,
}

impl BackendChoice {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "pipewire" | "pw" => Ok(Self::PipeWire),
            "alsa" => Ok(Self::Alsa),
            "null" | "headless" | "dummy" => Ok(Self::Null),
            other => Err(format!(
                "invalid --backend '{other}' (expected auto, pipewire, alsa, or null)"
            )),
        }
    }
}

/// Selects and initializes the requested host audio backend.
///
/// In `Auto` mode:
/// 1. Prefers PipeWire when a PipeWire daemon is actively running.
/// 2. Falls back to pure-Rust Linux ALSA ioctl ONLY when no PipeWire/PulseAudio sound
///    server is active (preventing exclusive-open desktop deadlocks).
/// 3. Falls back cleanly to `NullHostBackend` on headless hosts with no audio hardware.
pub fn select_host_backend(choice: BackendChoice) -> Result<Arc<dyn HostAudioBackend>, String> {
    match choice {
        BackendChoice::Null => Ok(Arc::new(null::NullHostBackend::default())),
        BackendChoice::PipeWire => Ok(Arc::new(pipewire::PipeWireHostBackend::try_new()?)),
        BackendChoice::Alsa => Ok(Arc::new(alsa::AlsaHostBackend::try_new(false)?)),
        BackendChoice::Auto => {
            if let Ok(pw) = pipewire::PipeWireHostBackend::try_new() {
                return Ok(Arc::new(pw));
            }
            if let Ok(al) = alsa::AlsaHostBackend::try_new(false) {
                return Ok(Arc::new(al));
            }
            Ok(Arc::new(null::NullHostBackend::default()))
        }
    }
}
