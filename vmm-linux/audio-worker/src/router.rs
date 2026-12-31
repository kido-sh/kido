//! Multi-VM audio routing engine: synchronous playback mixing, lock-free 1-to-N
//! microphone fan-out, exclusive microphone pinning, generation & stream-ID fencing,
//! off-lock host I/O orchestration with exponential backoff, and WAV injection.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::os::unix::io::OwnedFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kido_audio_ipc::{
    create_sealed_capture_ring, create_sealed_playback_ring, validate_ring_capacity, MicPolicy,
    RingConfig, RingConsumer, RingProducer, SampleFormat, StreamCtrlOp, StreamDirection, WakeupFd,
    DEFAULT_RING_BYTES, STATUS_BAD_MSG, STATUS_INTERNAL, STATUS_LIMIT_EXCEEDED, STATUS_MIC_BUSY,
    STATUS_NO_STREAM, STATUS_OK, STATUS_STALE_GENERATION, STATUS_UNSUPPORTED,
};

use crate::host::{HostAudioBackend, HostInputSource, HostOutputSink};
use crate::mixer::{
    convert_f32_stereo_to_vm_pcm, convert_vm_pcm_to_f32_stereo, mix_streams_into,
    MixerStreamInput, StereoResampler, CANONICAL_CHANNELS, CANONICAL_SAMPLE_RATE,
};

/// Hard cap on simultaneous VMs served by one `kido-audio-worker` instance.
pub const MAX_ACTIVE_VMS: usize = 64;
/// Maximum buffered injected PCM frames per target (~120 seconds at 48 kHz).
const MAX_INJECTED_FRAMES: usize = (CANONICAL_SAMPLE_RATE as usize) * 120;

const INITIAL_HOST_BACKOFF: Duration = Duration::from_millis(200);
const MAX_HOST_BACKOFF: Duration = Duration::from_secs(5);

/// Target for `inject` commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InjectionTarget {
    Vm(String),
    All,
}

/// Read-only status snapshot of a connected VM session (returned by `list-vms`).
#[derive(Debug, Clone, PartialEq)]
pub struct VmAudioSnapshot {
    pub vm_id: String,
    pub generation: u64,
    pub playback_open: bool,
    pub playback_started: bool,
    pub capture_open: bool,
    pub capture_started: bool,
    pub mic_policy: MicPolicy,
    pub gain: f32,
    pub duck_factor: f32,
    pub output_muted: bool,
    pub capture_drops: u64,
    pub playback_underruns: u64,
    pub injected_frames_remaining: usize,
}

/// Result of opening a stream (FDs + unique stream incarnation ID ready for `SCM_RIGHTS`).
pub struct OpenedStreamFds {
    pub ring_fd: OwnedFd,
    pub wakeup_fd: OwnedFd,
    pub ring_bytes: u32,
    pub stream_id: u64,
}

/// Desired host I/O streams planned under `router.lock()` and executed off-lock on the
/// persistent audio tick thread.
#[derive(Debug, Clone, Default)]
pub struct HostIoPlan {
    pub routing_epoch: u64,
    pub need_output: bool,
    pub need_shared_input: bool,
    pub excluded_targets: Vec<String>,
    pub desired_exclusive_targets: Vec<String>,
}

/// Per-target exponential backoff preventing fork/exec or open storms on missing/unplugged
/// host audio hardware.
#[derive(Debug, Clone, Default)]
struct BackoffState {
    failures: u32,
    next_retry_at: Option<Instant>,
}

impl BackoffState {
    fn can_attempt(&self, now: Instant) -> bool {
        self.next_retry_at.is_none_or(|t| now >= t)
    }

    fn record_success(&mut self) {
        self.failures = 0;
        self.next_retry_at = None;
    }

    fn record_failure(&mut self, now: Instant) {
        let shift = self.failures.min(5);
        let delay = INITIAL_HOST_BACKOFF
            .saturating_mul(1u32 << shift)
            .min(MAX_HOST_BACKOFF);
        self.failures = self.failures.saturating_add(1);
        self.next_retry_at = Some(now + delay);
    }
}

/// Host audio stream handles owned exclusively by the persistent audio tick thread.
///
/// Never accessed under `router.lock()` and never spawned from transient peer threads so
/// Linux `PR_SET_PDEATHSIG` stays anchored to the persistent daemon thread and slow spawns
/// or reaps never block IPC or control requests.
pub struct HostIoState {
    backend: Arc<dyn HostAudioBackend>,
    output_sink: Option<Box<dyn HostOutputSink>>,
    output_backoff: BackoffState,
    shared_input: Option<Box<dyn HostInputSource>>,
    shared_excluded_sig: Vec<String>,
    shared_backoff: BackoffState,
    exclusive_inputs: HashMap<String, Box<dyn HostInputSource>>,
    exclusive_backoffs: HashMap<String, BackoffState>,
    shared_capture_buf: Vec<f32>,
    exclusive_capture_bufs: HashMap<String, Vec<f32>>,
}

impl HostIoState {
    pub fn new(backend: Arc<dyn HostAudioBackend>) -> Self {
        Self {
            backend,
            output_sink: None,
            output_backoff: BackoffState::default(),
            shared_input: None,
            shared_excluded_sig: Vec::new(),
            shared_backoff: BackoffState::default(),
            exclusive_inputs: HashMap::new(),
            exclusive_backoffs: HashMap::new(),
            shared_capture_buf: Vec::new(),
            exclusive_capture_bufs: HashMap::new(),
        }
    }

    /// Reconciles open host audio streams against `plan`, releasing idle handles and
    /// opening needed handles with exponential backoff strictly outside `router.lock()`.
    pub fn reconcile(&mut self, plan: &HostIoPlan) {
        let now = Instant::now();

        // Release idle output sink when no VM is playing.
        if !plan.need_output {
            self.output_sink = None;
            self.output_backoff.record_success();
        } else if self.output_sink.is_none() && self.output_backoff.can_attempt(now) {
            match self.backend.open_output() {
                Ok(sink) => {
                    self.output_sink = Some(sink);
                    self.output_backoff.record_success();
                }
                Err(_) => {
                    self.output_backoff.record_failure(now);
                }
            }
        }

        // Release idle shared input or reopen if exclusive-claim exclusion set changed.
        if !plan.need_shared_input {
            self.shared_input = None;
            self.shared_excluded_sig.clear();
            self.shared_backoff.record_success();
        } else {
            if self.shared_excluded_sig != plan.excluded_targets {
                self.shared_input = None;
                self.shared_excluded_sig = plan.excluded_targets.clone();
                self.shared_backoff.record_success();
            }
            if self.shared_input.is_none() && self.shared_backoff.can_attempt(now) {
                match self.backend.open_shared_input(&plan.excluded_targets) {
                    Ok(src) => {
                        self.shared_input = Some(src);
                        self.shared_backoff.record_success();
                    }
                    Err(_) => {
                        self.shared_backoff.record_failure(now);
                    }
                }
            }
        }

        // Release exclusive inputs no longer actively capturing.
        self.exclusive_inputs
            .retain(|k, _| plan.desired_exclusive_targets.iter().any(|d| d == k));
        self.exclusive_backoffs
            .retain(|k, _| plan.desired_exclusive_targets.iter().any(|d| d == k));

        // Open newly needed exclusive inputs respecting per-target backoff.
        for target in &plan.desired_exclusive_targets {
            if self.exclusive_inputs.contains_key(target) {
                continue;
            }
            let bo = self.exclusive_backoffs.entry(target.clone()).or_default();
            if !bo.can_attempt(now) {
                continue;
            }
            match self.backend.open_exclusive_input(target) {
                Ok(src) => {
                    self.exclusive_inputs.insert(target.clone(), src);
                    bo.record_success();
                }
                Err(_) => {
                    bo.record_failure(now);
                }
            }
        }
    }

    /// Reads active host capture sources strictly outside `router.lock()`, reaping any
    /// source that returns EOF / unplugged device error and arming exponential backoff.
    pub fn capture_inputs(&mut self, frames: usize, plan: &HostIoPlan) {
        let total_samples = frames * (CANONICAL_CHANNELS as usize);
        self.shared_capture_buf.clear();
        self.shared_capture_buf.resize(total_samples, 0.0);

        if plan.need_shared_input {
            if let Some(ref mut src) = self.shared_input {
                if src.read_stereo_f32_48k(&mut self.shared_capture_buf).is_err() {
                    self.shared_input = None;
                    self.shared_backoff.record_failure(Instant::now());
                    self.shared_capture_buf.fill(0.0);
                }
            }
        }

        self.exclusive_capture_bufs
            .retain(|k, _| plan.desired_exclusive_targets.iter().any(|d| d == k));
        let mut failed_targets = Vec::new();
        for target in &plan.desired_exclusive_targets {
            let buf = self
                .exclusive_capture_bufs
                .entry(target.clone())
                .or_default();
            buf.clear();
            buf.resize(total_samples, 0.0);
            if let Some(src) = self.exclusive_inputs.get_mut(target) {
                if src.read_stereo_f32_48k(buf).is_err() {
                    failed_targets.push(target.clone());
                    buf.fill(0.0);
                }
            }
        }
        if !failed_targets.is_empty() {
            let now = Instant::now();
            for target in failed_targets {
                self.exclusive_inputs.remove(&target);
                self.exclusive_backoffs
                    .entry(target)
                    .or_default()
                    .record_failure(now);
            }
        }
    }

    /// Writes mixed playback output strictly outside `router.lock()`, reaping dead sinks.
    pub fn write_output(&mut self, mixed: &[f32]) {
        if let Some(ref mut sink) = self.output_sink {
            if sink.write_stereo_f32_48k(mixed).is_err() {
                self.output_sink = None;
                self.output_backoff.record_failure(Instant::now());
            }
        }
    }

    pub fn shared_capture(&self) -> &[f32] {
        &self.shared_capture_buf
    }

    pub fn exclusive_captures(&self) -> &HashMap<String, Vec<f32>> {
        &self.exclusive_capture_bufs
    }
}

/// Persisted operator runtime overrides preserved across VM reconnect/rebind.
#[derive(Debug, Clone)]
struct OperatorOverrides {
    gain: f32,
    duck_factor: f32,
    output_muted: bool,
    mic_policy_override: Option<MicPolicy>,
}

impl Default for OperatorOverrides {
    fn default() -> Self {
        Self {
            gain: 1.0,
            duck_factor: 1.0,
            output_muted: false,
            mic_policy_override: None,
        }
    }
}

struct VmPlaybackStream {
    stream_id: u64,
    ring: RingConsumer,
    wakeup: WakeupFd,
    channels: u8,
    format: SampleFormat,
    started: bool,
    resampler: StereoResampler,
    raw_scratch: Vec<u8>,
    decoded_scratch: Vec<f32>,
    f32_48k_scratch: Vec<f32>,
}

impl VmPlaybackStream {
    fn frame_bytes(&self) -> usize {
        (self.channels as usize) * self.format.sample_bytes()
    }
}

struct VmCaptureStream {
    stream_id: u64,
    ring: RingProducer,
    wakeup: WakeupFd,
    sample_rate: u32,
    channels: u8,
    format: SampleFormat,
    started: bool,
    resampler: StereoResampler,
    resampled_scratch: Vec<f32>,
    raw_scratch: Vec<u8>,
}

impl VmCaptureStream {
    fn frame_bytes(&self) -> usize {
        (self.channels as usize) * self.format.sample_bytes()
    }
}

struct VmSession {
    vm_id: String,
    generation: u64,
    mic_policy: MicPolicy,
    gain: f32,
    duck_factor: f32,
    output_muted: bool,
    playback: Option<VmPlaybackStream>,
    capture: Option<VmCaptureStream>,
    injected_pcm: VecDeque<f32>,
}

impl VmSession {
    fn close_all_rings(&mut self) {
        if let Some(p) = self.playback.take() {
            p.ring.mark_peer_closed();
            p.wakeup.signal();
        }
        if let Some(c) = self.capture.take() {
            c.ring.mark_peer_closed();
            c.wakeup.signal();
        }
    }

    fn snapshot(&self) -> VmAudioSnapshot {
        VmAudioSnapshot {
            vm_id: self.vm_id.clone(),
            generation: self.generation,
            playback_open: self.playback.is_some(),
            playback_started: self.playback.as_ref().is_some_and(|s| s.started),
            capture_open: self.capture.is_some(),
            capture_started: self.capture.as_ref().is_some_and(|s| s.started),
            mic_policy: self.mic_policy.clone(),
            gain: self.gain,
            duck_factor: self.duck_factor,
            output_muted: self.output_muted,
            capture_drops: self.capture.as_ref().map_or(0, |s| s.ring.drop_count()),
            playback_underruns: self
                .playback
                .as_ref()
                .map_or(0, |s| s.ring.underrun_count()),
            injected_frames_remaining: self.injected_pcm.len() / 2,
        }
    }
}

/// Core multi-VM audio router and mixer state machine.
pub struct AudioRouter {
    backend: Arc<dyn HostAudioBackend>,
    sessions: BTreeMap<String, VmSession>,
    /// Strictly monotonic highest generation ever assigned per `vm_id`.
    high_water_gen: HashMap<String, u64>,
    /// Runtime operator overrides preserved across VM reconnects/rebinds.
    overrides: HashMap<String, OperatorOverrides>,
    /// Monotonic unique per-open stream incarnation identifier.
    next_stream_id: u64,
    /// Monotonic routing epoch bumped on microphone policy, exclusive claim, or session
    /// transitions so off-lock hardware capture reads cannot leak across a routing change.
    routing_epoch: u64,
    /// `canonical_target_id -> owner_vm_id` for strict exclusive microphone enforcement.
    exclusive_claims: HashMap<String, String>,
    broadcast_injected_pcm: VecDeque<f32>,
    tick_count: u64,
    mix_buf: Vec<f32>,
    effective_shared_buf: Vec<f32>,
    vm_capture_buf: Vec<f32>,
    /// Internal host I/O state used only by single-threaded `tick_once()` callers/tests.
    inline_host_io: Option<HostIoState>,
}

impl AudioRouter {
    pub fn new(backend: Arc<dyn HostAudioBackend>) -> Self {
        Self {
            backend,
            sessions: BTreeMap::new(),
            high_water_gen: HashMap::new(),
            overrides: HashMap::new(),
            next_stream_id: 1,
            routing_epoch: 1,
            exclusive_claims: HashMap::new(),
            broadcast_injected_pcm: VecDeque::new(),
            tick_count: 0,
            mix_buf: Vec::new(),
            effective_shared_buf: Vec::new(),
            vm_capture_buf: Vec::new(),
            inline_host_io: None,
        }
    }

    pub fn backend(&self) -> Arc<dyn HostAudioBackend> {
        Arc::clone(&self.backend)
    }

    pub fn backend_name(&self) -> &'static str {
        self.backend.name()
    }

    pub fn tick_count(&self) -> u64 {
        self.tick_count
    }

    pub fn vm_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn list_vms(&self) -> Vec<VmAudioSnapshot> {
        self.sessions.values().map(VmSession::snapshot).collect()
    }

    pub fn exclusive_claims_snapshot(&self) -> HashMap<String, String> {
        self.exclusive_claims.clone()
    }

    fn bump_routing_epoch(&mut self) {
        self.routing_epoch = self.routing_epoch.wrapping_add(1).max(1);
    }

    fn canonicalize_policy(&self, policy: MicPolicy) -> Result<MicPolicy, String> {
        match policy {
            MicPolicy::Exclusive(t) => Ok(MicPolicy::Exclusive(
                self.backend.canonicalize_source_id(&t)?,
            )),
            other => Ok(other),
        }
    }

    /// Registers a VM or supersedes an older generation on handshake (`MSG_HELLO_REQ`).
    ///
    /// - If `requested_generation == 0`, the server assigns a fresh monotonic generation
    ///   (`high_water + 1`) and returns it.
    /// - If `requested_generation > 0`, it must strictly exceed the highest generation ever
    ///   seen for `vm_id`, otherwise returns `STATUS_STALE_GENERATION`.
    pub fn register_vm(
        &mut self,
        vm_id: &str,
        requested_generation: u64,
        requested_policy: MicPolicy,
    ) -> Result<u64, (i32, String)> {
        let prev_hw = self.high_water_gen.get(vm_id).copied().unwrap_or(0);
        let active_gen = self.sessions.get(vm_id).map(|s| s.generation).unwrap_or(0);
        let floor = prev_hw.max(active_gen);

        let assigned_gen = if requested_generation == 0 {
            let next = floor.checked_add(1).ok_or_else(|| {
                (
                    STATUS_STALE_GENERATION,
                    format!("generation space exhausted for vm '{vm_id}'"),
                )
            })?;
            if next == u64::MAX {
                return Err((
                    STATUS_STALE_GENERATION,
                    format!("generation space exhausted for vm '{vm_id}'"),
                ));
            }
            next
        } else if requested_generation == u64::MAX || requested_generation <= floor {
            return Err((
                STATUS_STALE_GENERATION,
                format!(
                    "stale or reserved generation {requested_generation} for vm '{vm_id}' (floor {floor})"
                ),
            ));
        } else {
            requested_generation
        };

        if !self.sessions.contains_key(vm_id) && self.sessions.len() >= MAX_ACTIVE_VMS {
            return Err((
                STATUS_LIMIT_EXCEEDED,
                format!("max active VMs ({MAX_ACTIVE_VMS}) reached"),
            ));
        }

        // Preserve any operator runtime mic/gain overrides across reconnects.
        let saved = self.overrides.get(vm_id).cloned().unwrap_or_default();
        let effective_policy = self
            .canonicalize_policy(
                saved
                    .mic_policy_override
                    .clone()
                    .unwrap_or(requested_policy),
            )
            .map_err(|e| (STATUS_BAD_MSG, e))?;

        // Enforce exclusive mic ownership before mutating existing state.
        if let MicPolicy::Exclusive(ref target) = effective_policy {
            if let Some(owner) = self.exclusive_claims.get(target) {
                if owner != vm_id {
                    return Err((
                        STATUS_MIC_BUSY,
                        format!(
                            "microphone target '{target}' is exclusively pinned to VM '{owner}'"
                        ),
                    ));
                }
            }
        }

        if let Some(mut old) = self.sessions.remove(vm_id) {
            self.release_claim_for_vm(vm_id, &old.mic_policy);
            old.close_all_rings();
        }

        if let MicPolicy::Exclusive(ref target) = effective_policy {
            self.exclusive_claims
                .insert(target.clone(), vm_id.to_string());
        }

        self.high_water_gen.insert(vm_id.to_string(), assigned_gen);
        self.sessions.insert(
            vm_id.to_string(),
            VmSession {
                vm_id: vm_id.to_string(),
                generation: assigned_gen,
                mic_policy: effective_policy,
                gain: saved.gain,
                duck_factor: saved.duck_factor,
                output_muted: saved.output_muted,
                playback: None,
                capture: None,
                injected_pcm: VecDeque::new(),
            },
        );
        self.bump_routing_epoch();
        Ok(assigned_gen)
    }

    /// Rebinds a VM to a strictly newer generation (snapshot restore / CoW fork).
    ///
    /// Strictly verifies `old_generation` matches the VM's currently active generation so
    /// stale or replayed peers cannot rebind an active session.
    pub fn rebind_vm(
        &mut self,
        vm_id: &str,
        old_generation: u64,
        new_generation: u64,
        policy: MicPolicy,
    ) -> Result<u64, (i32, String)> {
        if old_generation == u64::MAX || new_generation == u64::MAX {
            return Err((
                STATUS_STALE_GENERATION,
                format!("reserved u64::MAX generation rejected on rebind for vm '{vm_id}'"),
            ));
        }
        let Some(existing) = self.sessions.get(vm_id) else {
            return Err((
                STATUS_STALE_GENERATION,
                format!("cannot rebind unknown vm '{vm_id}'"),
            ));
        };
        if existing.generation != old_generation {
            return Err((
                STATUS_STALE_GENERATION,
                format!(
                    "rebind old_generation {old_generation} does not match active generation {}",
                    existing.generation
                ),
            ));
        }
        if new_generation != 0 && new_generation <= old_generation {
            return Err((
                STATUS_STALE_GENERATION,
                format!(
                    "rebind requires new_generation ({new_generation}) > old_generation ({old_generation})"
                ),
            ));
        }
        self.register_vm(vm_id, new_generation, policy)
    }

    /// Removes a VM session only if its active generation still matches `generation`.
    pub fn disconnect_vm(&mut self, vm_id: &str, generation: u64) {
        let should_remove = self
            .sessions
            .get(vm_id)
            .is_some_and(|s| s.generation == generation);
        if !should_remove {
            return;
        }
        if let Some(mut sess) = self.sessions.remove(vm_id) {
            self.release_claim_for_vm(vm_id, &sess.mic_policy);
            sess.close_all_rings();
            self.bump_routing_epoch();
        }
    }

    /// Allocates a size-sealed `memfd` ring, wakeup FD, and unique `stream_id` for a VM stream.
    #[allow(clippy::too_many_arguments)]
    pub fn open_stream(
        &mut self,
        vm_id: &str,
        generation: u64,
        direction: StreamDirection,
        sample_rate: u32,
        channels: u8,
        format: SampleFormat,
        requested_ring_bytes: u32,
        period_bytes: u32,
    ) -> Result<OpenedStreamFds, (i32, String)> {
        if sample_rate != 44_100 && sample_rate != 48_000 {
            return Err((
                STATUS_UNSUPPORTED,
                format!("unsupported sample rate {sample_rate} Hz (expected 44100 or 48000)"),
            ));
        }
        if channels != 1 && channels != 2 {
            return Err((
                STATUS_UNSUPPORTED,
                format!("unsupported channel count {channels} (expected 1 or 2)"),
            ));
        }
        let ring_bytes = if requested_ring_bytes == 0 {
            DEFAULT_RING_BYTES
        } else {
            validate_ring_capacity(requested_ring_bytes as usize)
                .map_err(|e| (STATUS_BAD_MSG, e))?
        };

        let sess = self.sessions.get_mut(vm_id).ok_or_else(|| {
            (
                STATUS_BAD_MSG,
                format!("unknown vm '{vm_id}' (send HELLO first)"),
            )
        })?;
        if sess.generation != generation {
            return Err((
                STATUS_STALE_GENERATION,
                format!(
                    "stale generation {generation} on open_stream (active {})",
                    sess.generation
                ),
            ));
        }

        let stream_id = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.wrapping_add(1).max(1);

        let cfg = RingConfig {
            direction,
            sample_rate,
            channels,
            format,
            period_bytes,
            capacity: ring_bytes,
            generation,
        };
        let (wakeup, peer_wakeup_fd) =
            WakeupFd::new_pair().map_err(|e| (STATUS_INTERNAL, e))?;

        let ring_fd = match direction {
            StreamDirection::Playback => {
                let (ring, rfd) =
                    create_sealed_playback_ring(cfg).map_err(|e| (STATUS_INTERNAL, e))?;
                if sess.output_muted {
                    ring.set_muted_flag(true);
                }
                let stream = VmPlaybackStream {
                    stream_id,
                    ring,
                    wakeup,
                    channels,
                    format,
                    started: false,
                    resampler: StereoResampler::new(sample_rate, CANONICAL_SAMPLE_RATE),
                    raw_scratch: Vec::new(),
                    decoded_scratch: Vec::new(),
                    f32_48k_scratch: Vec::new(),
                };
                if let Some(old) = sess.playback.replace(stream) {
                    old.ring.mark_peer_closed();
                    old.wakeup.signal();
                }
                rfd
            }
            StreamDirection::Capture => {
                let (ring, rfd) =
                    create_sealed_capture_ring(cfg).map_err(|e| (STATUS_INTERNAL, e))?;
                if matches!(sess.mic_policy, MicPolicy::Mute) {
                    ring.set_muted_flag(true);
                }
                let stream = VmCaptureStream {
                    stream_id,
                    ring,
                    wakeup,
                    sample_rate,
                    channels,
                    format,
                    started: false,
                    resampler: StereoResampler::new(CANONICAL_SAMPLE_RATE, sample_rate),
                    resampled_scratch: Vec::new(),
                    raw_scratch: Vec::new(),
                };
                if let Some(old) = sess.capture.replace(stream) {
                    old.ring.mark_peer_closed();
                    old.wakeup.signal();
                }
                self.bump_routing_epoch();
                rfd
            }
        };

        Ok(OpenedStreamFds {
            ring_fd,
            wakeup_fd: peer_wakeup_fd,
            ring_bytes: ring_bytes as u32,
            stream_id,
        })
    }

    /// Applies `Start` / `Stop` / `Close` to an open VM stream with strict generation AND
    /// per-open `stream_id` incarnation verification.
    pub fn stream_ctrl(
        &mut self,
        vm_id: &str,
        generation: u64,
        stream_id: u64,
        direction: StreamDirection,
        op: StreamCtrlOp,
    ) -> Result<(), (i32, String)> {
        let sess = self
            .sessions
            .get_mut(vm_id)
            .ok_or_else(|| (STATUS_BAD_MSG, format!("unknown vm '{vm_id}'")))?;
        if sess.generation != generation {
            return Err((
                STATUS_STALE_GENERATION,
                format!(
                    "stale generation {generation} on stream_ctrl (active {})",
                    sess.generation
                ),
            ));
        }

        match direction {
            StreamDirection::Playback => match sess.playback.as_mut() {
                None => match op {
                    StreamCtrlOp::Start => Err((
                        STATUS_NO_STREAM,
                        format!("cannot start playback for '{vm_id}': no open stream"),
                    )),
                    StreamCtrlOp::Stop | StreamCtrlOp::Close => Ok(()),
                },
                Some(s) if s.stream_id != stream_id => Err((
                    STATUS_STALE_GENERATION,
                    format!(
                        "stale playback stream_id {stream_id} (active {})",
                        s.stream_id
                    ),
                )),
                Some(s) => {
                    match op {
                        StreamCtrlOp::Start => s.started = true,
                        StreamCtrlOp::Stop => {
                            s.started = false;
                            s.resampler.reset();
                        }
                        StreamCtrlOp::Close => {
                            if let Some(old) = sess.playback.take() {
                                old.ring.mark_peer_closed();
                                old.wakeup.signal();
                            }
                        }
                    }
                    Ok(())
                }
            },
            StreamDirection::Capture => match sess.capture.as_mut() {
                None => match op {
                    StreamCtrlOp::Start => Err((
                        STATUS_NO_STREAM,
                        format!("cannot start capture for '{vm_id}': no open stream"),
                    )),
                    StreamCtrlOp::Stop | StreamCtrlOp::Close => Ok(()),
                },
                Some(s) if s.stream_id != stream_id => Err((
                    STATUS_STALE_GENERATION,
                    format!(
                        "stale capture stream_id {stream_id} (active {})",
                        s.stream_id
                    ),
                )),
                Some(s) => {
                    match op {
                        StreamCtrlOp::Start => s.started = true,
                        StreamCtrlOp::Stop => {
                            s.started = false;
                            s.resampler.reset();
                        }
                        StreamCtrlOp::Close => {
                            if let Some(old) = sess.capture.take() {
                                old.ring.mark_peer_closed();
                                old.wakeup.signal();
                            }
                        }
                    }
                    self.bump_routing_epoch();
                    Ok(())
                }
            },
        }
    }

    /// Updates microphone routing policy for `vm_id` at runtime (`set-mic`), recording an
    /// operator override so reconnects/rebinds preserve the operator's policy.
    pub fn set_mic_policy(&mut self, vm_id: &str, policy: MicPolicy) -> Result<(), String> {
        if !self.sessions.contains_key(vm_id) {
            return Err(format!("unknown vm '{vm_id}'"));
        }
        let canon_policy = self.canonicalize_policy(policy)?;
        if let MicPolicy::Exclusive(ref target) = canon_policy {
            if let Some(owner) = self.exclusive_claims.get(target) {
                if owner != vm_id {
                    return Err(format!(
                        "microphone target '{target}' is already exclusively pinned to VM '{owner}'"
                    ));
                }
            }
        }

        let old_policy = self.sessions[vm_id].mic_policy.clone();
        self.overrides
            .entry(vm_id.to_string())
            .or_default()
            .mic_policy_override = Some(canon_policy.clone());

        if old_policy == canon_policy {
            return Ok(());
        }

        self.release_claim_for_vm(vm_id, &old_policy);
        if let MicPolicy::Exclusive(ref target) = canon_policy {
            self.exclusive_claims
                .insert(target.clone(), vm_id.to_string());
        }

        if let Some(sess) = self.sessions.get_mut(vm_id) {
            sess.mic_policy = canon_policy.clone();
            // Clear stale buffered injection when switching to Mute and reset resampler phase.
            if matches!(canon_policy, MicPolicy::Mute) {
                sess.injected_pcm.clear();
            }
            if let Some(ref mut c) = sess.capture {
                c.ring.set_muted_flag(matches!(canon_policy, MicPolicy::Mute));
                c.ring.bump_policy_epoch();
                c.resampler.reset();
            }
        }
        self.bump_routing_epoch();
        Ok(())
    }

    /// Sets per-VM playback gain in `[0.0, 2.0]` (`set-gain`).
    pub fn set_gain(&mut self, vm_id: &str, gain: f32) -> Result<(), String> {
        if !gain.is_finite() || !(0.0..=2.0).contains(&gain) {
            return Err(format!("gain must be within 0.0..=2.0 (got {gain})"));
        }
        let sess = self
            .sessions
            .get_mut(vm_id)
            .ok_or_else(|| format!("unknown vm '{vm_id}'"))?;
        sess.gain = gain;
        self.overrides.entry(vm_id.to_string()).or_default().gain = gain;
        Ok(())
    }

    /// Sets per-VM playback ducking factor in `[0.0, 1.0]` (`duck`).
    pub fn set_duck(&mut self, vm_id: &str, factor: f32) -> Result<(), String> {
        if !factor.is_finite() || !(0.0..=1.0).contains(&factor) {
            return Err(format!(
                "duck factor must be within 0.0..=1.0 (got {factor})"
            ));
        }
        let sess = self
            .sessions
            .get_mut(vm_id)
            .ok_or_else(|| format!("unknown vm '{vm_id}'"))?;
        sess.duck_factor = factor;
        self.overrides
            .entry(vm_id.to_string())
            .or_default()
            .duck_factor = factor;
        Ok(())
    }

    /// Mutes or unmutes a VM's playback output (`mute-out`).
    pub fn set_output_muted(&mut self, vm_id: &str, muted: bool) -> Result<(), String> {
        let sess = self
            .sessions
            .get_mut(vm_id)
            .ok_or_else(|| format!("unknown vm '{vm_id}'"))?;
        sess.output_muted = muted;
        self.overrides
            .entry(vm_id.to_string())
            .or_default()
            .output_muted = muted;
        if let Some(ref p) = sess.playback {
            p.ring.set_muted_flag(muted);
        }
        Ok(())
    }

    /// Enqueues canonical 48 kHz stereo `f32` PCM samples into a target VM or broadcast `all`.
    pub fn inject_pcm(
        &mut self,
        target: InjectionTarget,
        stereo_48k: &[f32],
    ) -> Result<usize, String> {
        let frames = stereo_48k.len() / 2;
        if frames == 0 {
            return Err("injected PCM buffer contains 0 frames".to_string());
        }
        let aligned_len = frames * 2;
        match target {
            InjectionTarget::All => {
                let current_frames = self.broadcast_injected_pcm.len() / 2;
                if current_frames + frames > MAX_INJECTED_FRAMES {
                    return Err("broadcast injection buffer capacity exceeded".to_string());
                }
                self.broadcast_injected_pcm
                    .extend(&stereo_48k[..aligned_len]);
                Ok(frames)
            }
            InjectionTarget::Vm(vm_id) => {
                let sess = self
                    .sessions
                    .get_mut(&vm_id)
                    .ok_or_else(|| format!("unknown vm '{vm_id}'"))?;
                let current_frames = sess.injected_pcm.len() / 2;
                if current_frames + frames > MAX_INJECTED_FRAMES {
                    return Err(format!(
                        "injection buffer capacity exceeded for vm '{vm_id}'"
                    ));
                }
                sess.injected_pcm.extend(&stereo_48k[..aligned_len]);
                Ok(frames)
            }
        }
    }

    /// Plans which host audio sinks and capture sources should be open for the next tick.
    pub fn plan_host_io(&self) -> HostIoPlan {
        let need_output = self
            .sessions
            .values()
            .any(|s| s.playback.as_ref().is_some_and(|p| p.started));
        let need_shared_input = self.broadcast_injected_pcm.is_empty()
            && self.sessions.values().any(|s| {
                matches!(s.mic_policy, MicPolicy::Share)
                    && s.capture.as_ref().is_some_and(|c| c.started)
            });

        let mut excluded_targets: Vec<String> = self.exclusive_claims.keys().cloned().collect();
        excluded_targets.sort();

        let mut desired_exclusive_targets: Vec<String> = self
            .sessions
            .values()
            .filter_map(|s| {
                if !s.capture.as_ref().is_some_and(|c| c.started) {
                    return None;
                }
                match &s.mic_policy {
                    MicPolicy::Exclusive(t) => Some(t.clone()),
                    _ => None,
                }
            })
            .collect();
        desired_exclusive_targets.sort();
        desired_exclusive_targets.dedup();

        HostIoPlan {
            routing_epoch: self.routing_epoch,
            need_output,
            need_shared_input,
            excluded_targets,
            desired_exclusive_targets,
        }
    }

    /// Runs the pure lock-free shared-memory mixing and capture fan-out step using
    /// pre-captured host PCM buffers. If `captured_routing_epoch` no longer matches the
    /// router's current `routing_epoch`, hardware capture buffers read off-lock under the
    /// stale routing plan are discarded to prevent mid-tick leakage across policy changes.
    pub fn mix_and_fanout_tick(
        &mut self,
        frames: usize,
        captured_routing_epoch: u64,
        host_shared_capture: &[f32],
        host_exclusive_captures: &HashMap<String, Vec<f32>>,
    ) -> Option<Vec<f32>> {
        if frames == 0 {
            return None;
        }
        self.tick_count = self.tick_count.saturating_add(1);
        let mixed = self.tick_playback(frames);
        if captured_routing_epoch == self.routing_epoch {
            self.tick_capture(frames, host_shared_capture, host_exclusive_captures);
        } else {
            let empty_excl = HashMap::new();
            self.tick_capture(frames, &[], &empty_excl);
        }
        mixed
    }

    /// Convenience single-threaded tick combining `plan_host_io`, host I/O, and SHM mixing
    /// (for deterministic unit tests).
    pub fn tick_once(&mut self, frames: usize) {
        let mut io = self
            .inline_host_io
            .take()
            .unwrap_or_else(|| HostIoState::new(Arc::clone(&self.backend)));
        let plan = self.plan_host_io();
        io.reconcile(&plan);
        io.capture_inputs(frames, &plan);
        let mixed = self.mix_and_fanout_tick(
            frames,
            plan.routing_epoch,
            io.shared_capture(),
            io.exclusive_captures(),
        );
        if let Some(ref samples) = mixed {
            io.write_output(samples);
        }
        self.inline_host_io = Some(io);
    }

    fn tick_playback(&mut self, frames: usize) -> Option<Vec<f32>> {
        let mut any_playback_started = false;

        for sess in self.sessions.values_mut() {
            let Some(ref mut pb) = sess.playback else {
                continue;
            };
            if !pb.started {
                pb.f32_48k_scratch.clear();
                continue;
            }
            any_playback_started = true;
            pb.wakeup.drain();

            let src_frames = pb.resampler.input_frames_for(frames);
            let fb = pb.frame_bytes();
            let want_bytes = src_frames * fb;
            pb.raw_scratch.resize(want_bytes, 0);
            let got = pb.ring.read_bytes(&mut pb.raw_scratch[..want_bytes], fb);
            pb.decoded_scratch.clear();
            pb.f32_48k_scratch.clear();
            if got > 0 {
                convert_vm_pcm_to_f32_stereo(
                    &pb.raw_scratch[..got],
                    pb.channels,
                    pb.format,
                    &mut pb.decoded_scratch,
                );
                pb.resampler
                    .process(&pb.decoded_scratch, &mut pb.f32_48k_scratch);
            }
        }

        if !any_playback_started {
            return None;
        }

        let inputs: Vec<MixerStreamInput<'_>> = self
            .sessions
            .values()
            .filter_map(|sess| {
                let pb = sess.playback.as_ref()?;
                if !pb.started || pb.f32_48k_scratch.is_empty() {
                    return None;
                }
                Some(MixerStreamInput {
                    samples_stereo_48k: &pb.f32_48k_scratch,
                    gain: sess.gain,
                    duck_factor: sess.duck_factor,
                    muted: sess.output_muted,
                })
            })
            .collect();

        mix_streams_into(&inputs, frames, &mut self.mix_buf);
        Some(self.mix_buf.clone())
    }

    fn tick_capture(
        &mut self,
        frames: usize,
        host_shared_capture: &[f32],
        host_exclusive_captures: &HashMap<String, Vec<f32>>,
    ) {
        let total_samples = frames * (CANONICAL_CHANNELS as usize);

        self.effective_shared_buf.clear();
        self.effective_shared_buf.resize(total_samples, 0.0);
        if !self.broadcast_injected_pcm.is_empty() {
            for slot in self.effective_shared_buf.iter_mut() {
                if let Some(v) = self.broadcast_injected_pcm.pop_front() {
                    *slot = v;
                } else {
                    break;
                }
            }
        } else {
            let n = total_samples.min(host_shared_capture.len());
            self.effective_shared_buf[..n].copy_from_slice(&host_shared_capture[..n]);
        }

        for sess in self.sessions.values_mut() {
            let Some(ref mut cap) = sess.capture else {
                continue;
            };
            if !cap.started {
                continue;
            }

            // Enforce MicPolicy::Mute strictly BEFORE injected_pcm or any hardware feed!
            let canonical_slice: &[f32] = if matches!(sess.mic_policy, MicPolicy::Mute) {
                self.vm_capture_buf.clear();
                self.vm_capture_buf.resize(total_samples, 0.0);
                &self.vm_capture_buf
            } else if !sess.injected_pcm.is_empty() {
                self.vm_capture_buf.clear();
                self.vm_capture_buf.resize(total_samples, 0.0);
                for slot in self.vm_capture_buf.iter_mut() {
                    if let Some(v) = sess.injected_pcm.pop_front() {
                        *slot = v;
                    } else {
                        break;
                    }
                }
                &self.vm_capture_buf
            } else {
                match sess.mic_policy {
                    MicPolicy::Mute => unreachable!(),
                    MicPolicy::Share => &self.effective_shared_buf,
                    MicPolicy::Exclusive(ref target) => {
                        self.vm_capture_buf.clear();
                        self.vm_capture_buf.resize(total_samples, 0.0);
                        if let Some(src_buf) = host_exclusive_captures.get(target) {
                            let n = total_samples.min(src_buf.len());
                            self.vm_capture_buf[..n].copy_from_slice(&src_buf[..n]);
                        }
                        &self.vm_capture_buf
                    }
                }
            };

            cap.raw_scratch.clear();
            if cap.sample_rate == CANONICAL_SAMPLE_RATE {
                convert_f32_stereo_to_vm_pcm(
                    canonical_slice,
                    cap.channels,
                    cap.format,
                    &mut cap.raw_scratch,
                );
            } else {
                cap.resampler
                    .process(canonical_slice, &mut cap.resampled_scratch);
                convert_f32_stereo_to_vm_pcm(
                    &cap.resampled_scratch,
                    cap.channels,
                    cap.format,
                    &mut cap.raw_scratch,
                );
            }

            let fb = cap.frame_bytes();
            let (wrote, _dropped) = cap.ring.write_frames_or_drop(&cap.raw_scratch, fb);
            if wrote > 0 {
                cap.wakeup.signal();
            }
        }
    }

    fn release_claim_for_vm(&mut self, vm_id: &str, policy: &MicPolicy) {
        if let MicPolicy::Exclusive(ref target) = policy {
            if self.exclusive_claims.get(target).map(String::as_str) == Some(vm_id) {
                self.exclusive_claims.remove(target);
            }
        }
    }
}

pub fn status_ok() -> i32 {
    STATUS_OK
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::null::NullHostBackend;
    use crate::host::HostAudioSourceInfo;
    use crate::wav::{decode_wav_bytes_to_stereo_48k, encode_s16_wav};
    use kido_audio_ipc::ExpectedRingMeta;
    use std::sync::Mutex;

    struct TestRouterRig {
        router: AudioRouter,
        rec: Arc<Mutex<Vec<f32>>>,
        shared: Arc<Mutex<VecDeque<f32>>>,
        excl: Arc<Mutex<HashMap<String, VecDeque<f32>>>>,
    }

    fn make_test_router() -> TestRouterRig {
        let rec = Arc::new(Mutex::new(Vec::new()));
        let shared = Arc::new(Mutex::new(VecDeque::new()));
        let excl = Arc::new(Mutex::new(HashMap::new()));
        let sources = vec![
            HostAudioSourceInfo {
                id: "usb-mic-a".to_string(),
                name: "USB Mic A".to_string(),
                backend: "null".to_string(),
                is_default: true,
            },
            HostAudioSourceInfo {
                id: "usb-mic-b".to_string(),
                name: "USB Mic B".to_string(),
                backend: "null".to_string(),
                is_default: false,
            },
        ];
        let backend = Arc::new(NullHostBackend::with_test_hooks(
            Arc::clone(&rec),
            Arc::clone(&shared),
            sources,
            Arc::clone(&excl),
        ));
        TestRouterRig {
            router: AudioRouter::new(backend),
            rec,
            shared,
            excl,
        }
    }

    #[test]
    fn multi_vm_playback_mixing_without_clipping() {
        let TestRouterRig {
            mut router, rec, ..
        } = make_test_router();
        router.register_vm("vm-1", 1, MicPolicy::Share).unwrap();
        router.register_vm("vm-2", 1, MicPolicy::Share).unwrap();

        let p1 = router
            .open_stream(
                "vm-1",
                1,
                StreamDirection::Playback,
                48_000,
                2,
                SampleFormat::F32Le,
                16384,
                1920,
            )
            .unwrap();
        let p2 = router
            .open_stream(
                "vm-2",
                1,
                StreamDirection::Playback,
                48_000,
                2,
                SampleFormat::F32Le,
                16384,
                1920,
            )
            .unwrap();
        let mut ring1 = RingProducer::from_received_fd(
            &p1.ring_fd,
            ExpectedRingMeta {
                direction: StreamDirection::Playback,
                sample_rate: 48_000,
                channels: 2,
                format: SampleFormat::F32Le,
                generation: 1,
                capacity: 16384,
            },
        )
        .unwrap();
        let mut ring2 = RingProducer::from_received_fd(
            &p2.ring_fd,
            ExpectedRingMeta {
                direction: StreamDirection::Playback,
                sample_rate: 48_000,
                channels: 2,
                format: SampleFormat::F32Le,
                generation: 1,
                capacity: 16384,
            },
        )
        .unwrap();

        router
            .stream_ctrl(
                "vm-1",
                1,
                p1.stream_id,
                StreamDirection::Playback,
                StreamCtrlOp::Start,
            )
            .unwrap();
        router
            .stream_ctrl(
                "vm-2",
                1,
                p2.stream_id,
                StreamDirection::Playback,
                StreamCtrlOp::Start,
            )
            .unwrap();

        let buf1: Vec<u8> = (0..128).flat_map(|_| 0.35f32.to_le_bytes()).collect();
        let buf2: Vec<u8> = (0..128).flat_map(|_| 0.40f32.to_le_bytes()).collect();
        assert_eq!(ring1.write_bytes(&buf1, 8), 512);
        assert_eq!(ring2.write_bytes(&buf2, 8), 512);

        router.tick_once(64);

        let mixed = rec.lock().unwrap().clone();
        assert_eq!(mixed.len(), 128);
        for &s in &mixed {
            assert!((s - 0.75).abs() < 1e-5, "expected 0.75, got {s}");
        }

        rec.lock().unwrap().clear();
        let loud: Vec<u8> = (0..128).flat_map(|_| 0.9f32.to_le_bytes()).collect();
        ring1.write_bytes(&loud, 8);
        ring2.write_bytes(&loud, 8);
        router.tick_once(64);
        let limited = rec.lock().unwrap().clone();
        assert_eq!(limited.len(), 128);
        for &s in &limited {
            assert!(
                s > 0.85 && s < 1.0,
                "soft limiter expected in (0.85, 1.0), got {s}"
            );
        }
    }

    #[test]
    fn stream_incarnation_id_prevents_stale_close_from_killing_fresh_stream() {
        let TestRouterRig { mut router, .. } = make_test_router();
        router.register_vm("vm-prep", 1, MicPolicy::Share).unwrap();

        // Start before opening any stream MUST fail with STATUS_NO_STREAM.
        assert_eq!(
            router
                .stream_ctrl(
                    "vm-prep",
                    1,
                    1,
                    StreamDirection::Playback,
                    StreamCtrlOp::Start
                )
                .unwrap_err()
                .0,
            STATUS_NO_STREAM
        );

        let first = router
            .open_stream(
                "vm-prep",
                1,
                StreamDirection::Playback,
                48_000,
                2,
                SampleFormat::S16Le,
                8192,
                1920,
            )
            .unwrap();
        let second = router
            .open_stream(
                "vm-prep",
                1,
                StreamDirection::Playback,
                48_000,
                2,
                SampleFormat::S16Le,
                8192,
                1920,
            )
            .unwrap();
        assert_ne!(first.stream_id, second.stream_id);

        // Stale Close/Stop carrying first.stream_id MUST NOT touch `second`!
        assert_eq!(
            router
                .stream_ctrl(
                    "vm-prep",
                    1,
                    first.stream_id,
                    StreamDirection::Playback,
                    StreamCtrlOp::Close
                )
                .unwrap_err()
                .0,
            STATUS_STALE_GENERATION
        );
        // `second` starts cleanly.
        router
            .stream_ctrl(
                "vm-prep",
                1,
                second.stream_id,
                StreamDirection::Playback,
                StreamCtrlOp::Start,
            )
            .unwrap();
        assert!(router.list_vms()[0].playback_started);
    }

    #[test]
    fn fanout_delivers_100pct_to_fast_vm_while_slow_vm_drops_cleanly() {
        let TestRouterRig {
            mut router,
            shared: shared_mic,
            ..
        } = make_test_router();
        router.register_vm("fast-vm", 1, MicPolicy::Share).unwrap();
        router.register_vm("slow-vm", 1, MicPolicy::Share).unwrap();

        let f_fast = router
            .open_stream(
                "fast-vm",
                1,
                StreamDirection::Capture,
                48_000,
                2,
                SampleFormat::S16Le,
                4096,
                1024,
            )
            .unwrap();
        let f_slow = router
            .open_stream(
                "slow-vm",
                1,
                StreamDirection::Capture,
                48_000,
                2,
                SampleFormat::S16Le,
                4096,
                1024,
            )
            .unwrap();
        let mut ring_fast = RingConsumer::from_received_fd(
            &f_fast.ring_fd,
            ExpectedRingMeta {
                direction: StreamDirection::Capture,
                sample_rate: 48_000,
                channels: 2,
                format: SampleFormat::S16Le,
                generation: 1,
                capacity: 4096,
            },
        )
        .unwrap();
        let ring_slow = RingConsumer::from_received_fd(
            &f_slow.ring_fd,
            ExpectedRingMeta {
                direction: StreamDirection::Capture,
                sample_rate: 48_000,
                channels: 2,
                format: SampleFormat::S16Le,
                generation: 1,
                capacity: 4096,
            },
        )
        .unwrap();

        router
            .stream_ctrl(
                "fast-vm",
                1,
                f_fast.stream_id,
                StreamDirection::Capture,
                StreamCtrlOp::Start,
            )
            .unwrap();
        router
            .stream_ctrl(
                "slow-vm",
                1,
                f_slow.stream_id,
                StreamDirection::Capture,
                StreamCtrlOp::Start,
            )
            .unwrap();

        let mut fast_received = Vec::new();
        for tick in 0..6u16 {
            let val = ((tick as f32) + 1.0) * 0.1;
            shared_mic
                .lock()
                .unwrap()
                .extend(std::iter::repeat_n(val, 480 * 2));
            router.tick_once(480);

            let mut tmp = vec![0u8; 480 * 4];
            let got = ring_fast.read_bytes(&mut tmp, 4);
            assert_eq!(got, 480 * 4);
            fast_received.extend_from_slice(&tmp);
        }

        assert_eq!(fast_received.len(), 6 * 480 * 4);
        assert_eq!(ring_fast.drop_count(), 0);
        assert_eq!(ring_slow.available_read(), 4096);
        assert_eq!(ring_slow.drop_count(), (6 * 480 - 1024) as u64);
    }

    #[test]
    fn exclusive_mic_conflict_enforcement_mute_precedence_and_override_preservation() {
        let TestRouterRig {
            mut router,
            excl: excl_mics,
            ..
        } = make_test_router();
        router
            .register_vm("vm-a", 1, MicPolicy::Exclusive("usb-mic-a".to_string()))
            .unwrap();

        let err = router
            .register_vm("vm-b", 1, MicPolicy::Exclusive("usb-mic-a".to_string()))
            .unwrap_err();
        assert_eq!(err.0, STATUS_MIC_BUSY);

        router.register_vm("vm-b", 1, MicPolicy::Share).unwrap();
        assert!(router
            .set_mic_policy("vm-b", MicPolicy::Exclusive("usb-mic-a".to_string()))
            .is_err());

        // Switching VM A to Mute releases usb-mic-a AND silences even per-VM injected PCM!
        router.set_mic_policy("vm-a", MicPolicy::Mute).unwrap();
        router
            .inject_pcm(InjectionTarget::Vm("vm-a".to_string()), &[0.8f32; 128])
            .unwrap();
        router
            .set_mic_policy("vm-b", MicPolicy::Exclusive("usb-mic-a".to_string()))
            .unwrap();

        let fa = router
            .open_stream(
                "vm-a",
                1,
                StreamDirection::Capture,
                48_000,
                2,
                SampleFormat::F32Le,
                8192,
                1024,
            )
            .unwrap();
        let fb = router
            .open_stream(
                "vm-b",
                1,
                StreamDirection::Capture,
                48_000,
                2,
                SampleFormat::F32Le,
                8192,
                1024,
            )
            .unwrap();
        let mut ra = RingConsumer::from_received_fd(
            &fa.ring_fd,
            ExpectedRingMeta {
                direction: StreamDirection::Capture,
                sample_rate: 48_000,
                channels: 2,
                format: SampleFormat::F32Le,
                generation: 1,
                capacity: 8192,
            },
        )
        .unwrap();
        let mut rb = RingConsumer::from_received_fd(
            &fb.ring_fd,
            ExpectedRingMeta {
                direction: StreamDirection::Capture,
                sample_rate: 48_000,
                channels: 2,
                format: SampleFormat::F32Le,
                generation: 1,
                capacity: 8192,
            },
        )
        .unwrap();
        router
            .stream_ctrl(
                "vm-a",
                1,
                fa.stream_id,
                StreamDirection::Capture,
                StreamCtrlOp::Start,
            )
            .unwrap();
        router
            .stream_ctrl(
                "vm-b",
                1,
                fb.stream_id,
                StreamDirection::Capture,
                StreamCtrlOp::Start,
            )
            .unwrap();

        excl_mics.lock().unwrap().insert(
            "usb-mic-a".to_string(),
            std::iter::repeat_n(0.6f32, 128).collect(),
        );
        router.tick_once(64);

        let mut ba = vec![0u8; 512];
        let mut bb = vec![0u8; 512];
        assert_eq!(ra.read_bytes(&mut ba, 8), 512);
        assert_eq!(rb.read_bytes(&mut bb, 8), 512);
        assert!(
            ba.iter().all(|&b| b == 0),
            "Mute policy must silence even injected PCM"
        );
        let first_b = f32::from_le_bytes(bb[0..4].try_into().unwrap());
        assert!((first_b - 0.6).abs() < 1e-5);

        // Operator override on vm-a (Mute) is preserved across rebind even if VM asks for Share!
        router.set_gain("vm-a", 0.75).unwrap();
        router.rebind_vm("vm-a", 1, 2, MicPolicy::Share).unwrap();
        let snap_a = router
            .list_vms()
            .into_iter()
            .find(|v| v.vm_id == "vm-a")
            .unwrap();
        assert_eq!(snap_a.mic_policy, MicPolicy::Mute);
        assert!((snap_a.gain - 0.75).abs() < 1e-5);
    }

    #[test]
    fn wav_injection_and_strict_generation_fencing() {
        let TestRouterRig { mut router, .. } = make_test_router();
        let g1 = router.register_vm("agent-1", 0, MicPolicy::Share).unwrap();
        assert_eq!(g1, 1);
        let f1 = router
            .open_stream(
                "agent-1",
                g1,
                StreamDirection::Capture,
                48_000,
                2,
                SampleFormat::S16Le,
                16384,
                1920,
            )
            .unwrap();
        let mut r1 = RingConsumer::from_received_fd(
            &f1.ring_fd,
            ExpectedRingMeta {
                direction: StreamDirection::Capture,
                sample_rate: 48_000,
                channels: 2,
                format: SampleFormat::S16Le,
                generation: g1,
                capacity: 16384,
            },
        )
        .unwrap();
        router
            .stream_ctrl(
                "agent-1",
                g1,
                f1.stream_id,
                StreamDirection::Capture,
                StreamCtrlOp::Start,
            )
            .unwrap();

        let samples: Vec<i16> = (0..128).map(|_| 16_384i16).collect();
        let wav_bytes = encode_s16_wav(48_000, 2, &samples);
        let decoded = decode_wav_bytes_to_stereo_48k(&wav_bytes).unwrap();
        let injected = router
            .inject_pcm(InjectionTarget::Vm("agent-1".to_string()), &decoded.stereo_48k)
            .unwrap();
        assert_eq!(injected, 64);

        router.tick_once(64);
        let mut out = vec![0u8; 64 * 4];
        assert_eq!(r1.read_bytes(&mut out, 4), 256);
        let s0 = i16::from_le_bytes([out[0], out[1]]);
        assert!((s0 - 16_384).abs() <= 2, "expected ~16384, got {s0}");

        // Wrong old_generation rejected on rebind.
        assert_eq!(
            router
                .rebind_vm("agent-1", 99, 100, MicPolicy::Share)
                .unwrap_err()
                .0,
            STATUS_STALE_GENERATION
        );
        // Same generation rejected.
        assert_eq!(
            router
                .rebind_vm("agent-1", 1, 1, MicPolicy::Share)
                .unwrap_err()
                .0,
            STATUS_STALE_GENERATION
        );

        let g2 = router.rebind_vm("agent-1", 1, 2, MicPolicy::Share).unwrap();
        assert_eq!(g2, 2);
        assert!(r1.is_peer_closed());
        assert_eq!(
            router
                .stream_ctrl(
                    "agent-1",
                    1,
                    f1.stream_id,
                    StreamDirection::Capture,
                    StreamCtrlOp::Stop
                )
                .unwrap_err()
                .0,
            STATUS_STALE_GENERATION
        );

        // Disconnecting and reconnecting with server-assigned gen=0 gets gen=3 (> high-water 2).
        router.disconnect_vm("agent-1", 2);
        let g3 = router.register_vm("agent-1", 0, MicPolicy::Share).unwrap();
        assert_eq!(g3, 3);
    }

    #[test]
    fn generation_u64_max_rejected_and_overflow_fails_closed() {
        let TestRouterRig { mut router, .. } = make_test_router();
        assert_eq!(
            router
                .register_vm("vm-max", u64::MAX, MicPolicy::Share)
                .unwrap_err()
                .0,
            STATUS_STALE_GENERATION
        );
        let g = router
            .register_vm("vm-max", u64::MAX - 1, MicPolicy::Share)
            .unwrap();
        assert_eq!(g, u64::MAX - 1);
        assert_eq!(
            router
                .rebind_vm("vm-max", u64::MAX - 1, 0, MicPolicy::Share)
                .unwrap_err()
                .0,
            STATUS_STALE_GENERATION
        );
        assert_eq!(
            router
                .rebind_vm("vm-max", u64::MAX - 1, u64::MAX, MicPolicy::Share)
                .unwrap_err()
                .0,
            STATUS_STALE_GENERATION
        );
        router.disconnect_vm("vm-max", u64::MAX - 1);
        assert_eq!(
            router.register_vm("vm-max", 0, MicPolicy::Share).unwrap_err().0,
            STATUS_STALE_GENERATION
        );
    }

    #[test]
    fn routing_epoch_discards_stale_off_lock_capture_after_policy_change() {
        let TestRouterRig { mut router, .. } = make_test_router();
        router.register_vm("vm-a", 1, MicPolicy::Share).unwrap();
        let cap = router
            .open_stream(
                "vm-a",
                1,
                StreamDirection::Capture,
                48_000,
                2,
                SampleFormat::F32Le,
                8192,
                1024,
            )
            .unwrap();
        let mut ring = RingConsumer::from_received_fd(
            &cap.ring_fd,
            ExpectedRingMeta {
                direction: StreamDirection::Capture,
                sample_rate: 48_000,
                channels: 2,
                format: SampleFormat::F32Le,
                generation: 1,
                capacity: 8192,
            },
        )
        .unwrap();
        router
            .stream_ctrl(
                "vm-a",
                1,
                cap.stream_id,
                StreamDirection::Capture,
                StreamCtrlOp::Start,
            )
            .unwrap();

        // Snapshot plan before a mid-tick routing change (e.g. another VM claims an exclusive mic).
        let stale_plan = router.plan_host_io();
        router
            .register_vm("vm-b", 1, MicPolicy::Exclusive("usb-mic-a".to_string()))
            .unwrap();
        let fresh_plan = router.plan_host_io();
        assert_ne!(stale_plan.routing_epoch, fresh_plan.routing_epoch);

        // Stale shared capture captured off-lock before the exclusive claim MUST be zeroed.
        let hot_shared = vec![0.75f32; 128];
        let excl = HashMap::new();
        router.mix_and_fanout_tick(64, stale_plan.routing_epoch, &hot_shared, &excl);

        let mut got = vec![0xFFu8; 512];
        assert_eq!(ring.read_bytes(&mut got, 8), 512);
        assert!(
            got.iter().all(|&b| b == 0),
            "stale off-lock capture leaked across routing_epoch change"
        );

        // Capture matching current routing_epoch delivers normally.
        router.mix_and_fanout_tick(64, fresh_plan.routing_epoch, &hot_shared, &excl);
        assert_eq!(ring.read_bytes(&mut got, 8), 512);
        let s0 = f32::from_le_bytes(got[0..4].try_into().unwrap());
        assert!((s0 - 0.75).abs() < 1e-5);
    }
}
