#![allow(unknown_lints, clippy::chunks_exact_to_as_chunks)]

//! Standalone out-of-process multi-VM audio mixer and microphone router for Kido.
//!
//! Keeps all host audio backend integration (PipeWire, Linux ALSA ioctl, or headless
//! Null / WAV injection) completely outside `kido-vmm`.

pub mod control;
pub mod host;
pub mod mixer;
pub mod router;
pub mod server;
pub mod wav;

pub use host::{BackendChoice, HostAudioBackend, HostAudioSourceInfo, HostInputSource, HostOutputSink};
pub use mixer::{
    convert_f32_stereo_to_vm_pcm, convert_vm_pcm_to_f32_stereo, soft_limit, MixerStreamInput,
    StereoResampler, CANONICAL_CHANNELS, CANONICAL_SAMPLE_RATE, DEFAULT_TICK_FRAMES,
};
pub use router::{AudioRouter, HostIoPlan, HostIoState, InjectionTarget, VmAudioSnapshot, MAX_ACTIVE_VMS};
pub use server::{AudioWorkerConfig, AudioWorkerServer};
pub use wav::{decode_wav_bytes_to_stereo_48k, decode_wav_file_to_stereo_48k, DecodedWav};
