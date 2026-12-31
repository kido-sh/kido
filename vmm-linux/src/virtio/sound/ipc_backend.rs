//! Zero-dependency asynchronous IPC audio backend for `VirtioSound`.
//!
//! Architecture invariants:
//! - ALL socket connect, `HELLO`, `OPEN_STREAM`, `STREAM_CTRL`, `REBIND`, and `BYE` RPCs
//!   run exclusively on a dedicated background thread (`kido-audio-ipc`). vCPU MMIO exit
//!   handlers (`PCM_PREPARE`/`START`/`STOP`/`RELEASE`/`reset`) only update desired state
//!   under a nanosecond non-I/O lock and signal a `Condvar` - NEVER blocking vCPU threads.
//! - Uses split owned SPSC `RingProducer` (playback) and `RingConsumer` (capture) validated
//!   against negotiated `ExpectedRingMeta` and size-sealed Linux `memfd`s + validated
//!   non-blocking `WakeupFd`s.
//! - Monotonic `conn_epoch` tears down BOTH playback and capture rings whenever a worker
//!   crashes or reconnects, preventing full-duplex orphan rings.
//! - Unique server-assigned `stream_id` incarnation IDs prevent stale closes from closing
//!   freshly opened replacement streams.
//! - Stalled worker playback degrades cleanly to paced discard instead of causing >=200ms
//!   retry stalls per TX buffer.

use std::os::unix::io::OwnedFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use kido_audio_ipc::protocol::{
    AudioIpcMsg, MicPolicy, SampleFormat, StreamCtrlOp, StreamDirection, IPC_PACKET_SIZE, MSG_BYE,
    MSG_HELLO_RESP, MSG_OPEN_STREAM_RESP, MSG_REBIND_RESP, MSG_STREAM_CTRL_RESP, STATUS_OK,
};
use kido_audio_ipc::ring::{
    ExpectedRingMeta, RingConsumer, RingProducer, WakeupFd, DEFAULT_RING_BYTES, MAX_RING_BYTES,
    MIN_RING_BYTES,
};
use kido_audio_ipc::transport::AudioIpcConn;

use super::backend::{AudioBackend, AudioInputStream, AudioOutputStream, PcmFormat, PcmParams};

const CONNECT_TIMEOUT: Duration = Duration::from_millis(250);
const RPC_TIMEOUT: Duration = Duration::from_millis(500);
const RECONNECT_BACKOFF: Duration = Duration::from_millis(500);
const IPC_POLL_INTERVAL: Duration = Duration::from_millis(50);
const STALL_DEGRADE_WINDOW: Duration = Duration::from_millis(100);
const REBIND_WAIT_TIMEOUT: Duration = Duration::from_millis(750);

static VM_ID_SEQ: AtomicU64 = AtomicU64::new(1);

/// Configuration for [`IpcAudioBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcAudioConfig {
    pub socket_path: PathBuf,
    pub vm_id: String,
    pub mic_policy: MicPolicy,
}

impl IpcAudioConfig {
    pub fn default_vm_id() -> String {
        let seq = VM_ID_SEQ.fetch_add(1, Ordering::Relaxed);
        format!("vm-{}-{seq}", std::process::id())
    }
}

fn pcm_format_to_wire(fmt: PcmFormat) -> SampleFormat {
    match fmt {
        PcmFormat::S16 => SampleFormat::S16Le,
        PcmFormat::S32 => SampleFormat::S32Le,
        PcmFormat::Float32 => SampleFormat::F32Le,
    }
}

fn choose_ring_bytes(params: PcmParams) -> u32 {
    // Size ring >= 4 periods so 1 full silence period always fits cleanly on rebind.
    let want = (params.buffer_bytes as usize)
        .saturating_mul(2)
        .max((params.period_bytes as usize).saturating_mul(4))
        .max(DEFAULT_RING_BYTES);
    let pow2 = want.next_power_of_two();
    pow2.clamp(MIN_RING_BYTES, MAX_RING_BYTES) as u32
}

#[derive(Clone, Copy, Default)]
struct DesiredSlot {
    slot_epoch: u64,
    params: Option<PcmParams>,
    want_started: bool,
}

struct PendingRebind {
    seq: u64,
    new_vm_id: Option<String>,
}

struct CompletedRebind {
    seq: u64,
    result: Result<u64, String>,
}

struct ControlShared {
    config: IpcAudioConfig,
    playback: DesiredSlot,
    capture: DesiredSlot,
    pending_rebind: Option<PendingRebind>,
    completed_rebind: Option<CompletedRebind>,
    rebind_seq: u64,
    reconnect_requested: bool,
    started: bool,
    shutdown: bool,
}

struct LivePlaybackRing {
    prod: RingProducer,
    wakeup: Option<WakeupFd>,
    slot_epoch: u64,
    conn_epoch: u64,
    last_peer_read_pos: u64,
    stalled_since: Option<Instant>,
}

struct LiveCaptureRing {
    cons: RingConsumer,
    wakeup: Option<WakeupFd>,
    slot_epoch: u64,
    conn_epoch: u64,
    silence_preroll_remaining: usize,
    last_policy_epoch: u32,
}

struct IpcHub {
    generation: AtomicU64,
    conn_epoch: AtomicU64,
    connected: AtomicBool,
    ctrl: Mutex<ControlShared>,
    ctrl_cv: Condvar,
    reply_cv: Condvar,
    playback_ring: Mutex<Option<LivePlaybackRing>>,
    capture_ring: Mutex<Option<LiveCaptureRing>>,
}

#[derive(Clone, Copy)]
struct RemoteStreamState {
    slot_epoch: u64,
    conn_epoch: u64,
    stream_id: u64,
    started: bool,
}

struct WorkerConn {
    conn: AudioIpcConn,
    conn_epoch: u64,
    vm_id: String,
    generation: u64,
    playback: Option<RemoteStreamState>,
    capture: Option<RemoteStreamState>,
}

impl IpcHub {
    fn wake_worker(&self) {
        self.ctrl_cv.notify_all();
    }

    fn request_reconnect_if_epoch(&self, expected_conn_epoch: u64) {
        let mut st = self.ctrl.lock().unwrap();
        if self.conn_epoch.load(Ordering::Acquire) == expected_conn_epoch {
            st.reconnect_requested = true;
            self.ctrl_cv.notify_all();
        }
    }

    fn clear_all_live_rings(&self) {
        *self.playback_ring.lock().unwrap() = None;
        *self.capture_ring.lock().unwrap() = None;
    }

    fn run_ipc_thread(self: Arc<Self>) {
        let mut live: Option<WorkerConn> = None;
        let mut last_connect_try: Option<Instant> = None;
        let mut logged_offline = false;

        loop {
            let (cfg_snap, pb_des, cap_des, pending_rebind, reconnect_req, shutdown) = {
                let mut st = self.ctrl.lock().unwrap();
                let reconnect_req = std::mem::replace(&mut st.reconnect_requested, false);
                (
                    st.config.clone(),
                    st.playback,
                    st.capture,
                    st.pending_rebind.take(),
                    reconnect_req,
                    st.shutdown,
                )
            };

            if shutdown {
                if let Some(wc) = live.take() {
                    send_bye_best_effort(&wc);
                }
                self.connected.store(false, Ordering::Release);
                self.clear_all_live_rings();
                return;
            }

            // 1. Check existing connection health / forced reconnect / closed peer rings.
            let mut drop_conn = reconnect_req;
            if let Some(ref wc) = live {
                if wc.conn.is_disconnected() {
                    drop_conn = true;
                }
                if !drop_conn {
                    if let Some(ref r) = *self.playback_ring.lock().unwrap() {
                        if r.prod.is_peer_closed() {
                            drop_conn = true;
                        }
                    }
                }
                if !drop_conn {
                    if let Some(ref r) = *self.capture_ring.lock().unwrap() {
                        if r.cons.is_peer_closed() {
                            drop_conn = true;
                        }
                    }
                }
            }
            if drop_conn {
                if live.take().is_some() && !logged_offline {
                    eprintln!(
                        "kido-vmm: audio worker disconnected ({}); degrading to silence",
                        cfg_snap.socket_path.display()
                    );
                    logged_offline = true;
                }
                self.connected.store(false, Ordering::Release);
                self.conn_epoch.fetch_add(1, Ordering::AcqRel);
                self.clear_all_live_rings();
            }

            // 2. Process explicit rebind request (snapshot restore / CoW fork).
            if let Some(req) = pending_rebind {
                let res = self.handle_rebind(&mut live, &req, &mut last_connect_try);
                if res.is_ok() {
                    logged_offline = false;
                }
                let mut st = self.ctrl.lock().unwrap();
                st.completed_rebind = Some(CompletedRebind {
                    seq: req.seq,
                    result: res,
                });
                self.reply_cv.notify_all();
                continue;
            }

            // 3. Establish initial or recovered connection with backoff.
            if live.is_none() {
                let now = Instant::now();
                let allowed = last_connect_try
                    .is_none_or(|prev| now.saturating_duration_since(prev) >= RECONNECT_BACKOFF);
                if allowed {
                    last_connect_try = Some(now);
                    match self.connect_fresh(&cfg_snap, 0) {
                        Ok(wc) => {
                            live = Some(wc);
                            logged_offline = false;
                        }
                        Err(e) => {
                            if !logged_offline {
                                eprintln!(
                                    "kido-vmm: audio worker unavailable ({e}); running silent until connected"
                                );
                                logged_offline = true;
                            }
                        }
                    }
                }
            }

            // 4. Reconcile playback and capture streams against desired state.
            let mut did_work = false;
            let mut conn_failed = false;
            if let Some(ref mut wc) = live {
                match self.reconcile_direction(wc, StreamDirection::Playback, pb_des) {
                    Ok(worked) => did_work |= worked,
                    Err(_) => conn_failed = true,
                }
                if !conn_failed {
                    match self.reconcile_direction(wc, StreamDirection::Capture, cap_des) {
                        Ok(worked) => did_work |= worked,
                        Err(_) => conn_failed = true,
                    }
                }
            }
            if conn_failed {
                live = None;
                self.connected.store(false, Ordering::Release);
                self.conn_epoch.fetch_add(1, Ordering::AcqRel);
                self.clear_all_live_rings();
                continue;
            }

            if did_work {
                self.reply_cv.notify_all();
                continue;
            }

            // 5. Park until state changes or periodic liveness/reconnect check arrives.
            let st = self.ctrl.lock().unwrap();
            if st.shutdown || st.pending_rebind.is_some() || st.reconnect_requested {
                continue;
            }
            let _ = self.ctrl_cv.wait_timeout(st, IPC_POLL_INTERVAL).unwrap();
        }
    }

    fn connect_fresh(
        &self,
        cfg: &IpcAudioConfig,
        requested_gen: u64,
    ) -> Result<WorkerConn, String> {
        let conn = AudioIpcConn::connect(&cfg.socket_path, Some(CONNECT_TIMEOUT))?;
        conn.set_timeouts(Some(RPC_TIMEOUT), Some(RPC_TIMEOUT));

        let hello = AudioIpcMsg::hello_req(&cfg.vm_id, requested_gen, &cfg.mic_policy)?;
        let (resp, _) = rpc_exchange(&conn, &hello)?;
        if resp.msg_type != MSG_HELLO_RESP || resp.status != STATUS_OK || resp.generation == 0 {
            return Err(format!(
                "audio worker rejected HELLO (type={}, status={}, gen={})",
                resp.msg_type, resp.status, resp.generation
            ));
        }

        let new_epoch = self.conn_epoch.fetch_add(1, Ordering::AcqRel) + 1;
        self.generation.store(resp.generation, Ordering::Release);
        self.connected.store(true, Ordering::Release);
        self.clear_all_live_rings();

        Ok(WorkerConn {
            conn,
            conn_epoch: new_epoch,
            vm_id: cfg.vm_id.clone(),
            generation: resp.generation,
            playback: None,
            capture: None,
        })
    }

    fn handle_rebind(
        &self,
        live: &mut Option<WorkerConn>,
        req: &PendingRebind,
        last_connect_try: &mut Option<Instant>,
    ) -> Result<u64, String> {
        let (cfg, id_changed) = {
            let mut st = self.ctrl.lock().unwrap();
            let changed = if let Some(ref new_id) = req.new_vm_id {
                kido_audio_ipc::protocol::validate_vm_id(new_id)?;
                let c = new_id != &st.config.vm_id;
                st.config.vm_id = new_id.clone();
                c
            } else {
                false
            };
            (st.config.clone(), changed)
        };

        // Invalidate both old rings immediately and advance conn_epoch so neither direction
        // can read or write a pre-rebind ring.
        self.conn_epoch.fetch_add(1, Ordering::AcqRel);
        self.clear_all_live_rings();
        *last_connect_try = Some(Instant::now());

        if id_changed {
            // Identity change (CoW fork): drop old handle without closing parent streams
            // on the server and establish a fresh connection for the child VM ID.
            *live = None;
            let wc = self.connect_fresh(&cfg, 0)?;
            let assigned = wc.generation;
            *live = Some(wc);
            return Ok(assigned);
        }

        if let Some(ref mut wc) = live {
            let old_gen = wc.generation;
            let want_gen = old_gen
                .checked_add(1)
                .filter(|&g| g < u64::MAX)
                .ok_or_else(|| "audio IPC generation space exhausted".to_string())?;
            let rebind_msg =
                AudioIpcMsg::rebind_req(&cfg.vm_id, old_gen, want_gen, &cfg.mic_policy)?;
            if let Ok((resp, _)) = rpc_exchange(&wc.conn, &rebind_msg) {
                if resp.msg_type == MSG_REBIND_RESP
                    && resp.status == STATUS_OK
                    && resp.generation > old_gen
                {
                    let new_epoch = self.conn_epoch.fetch_add(1, Ordering::AcqRel) + 1;
                    wc.conn_epoch = new_epoch;
                    wc.generation = resp.generation;
                    wc.playback = None;
                    wc.capture = None;
                    self.generation.store(resp.generation, Ordering::Release);
                    self.connected.store(true, Ordering::Release);
                    return Ok(resp.generation);
                }
            }
            *live = None;
        }

        let wc = self.connect_fresh(&cfg, 0)?;
        let assigned = wc.generation;
        *live = Some(wc);
        Ok(assigned)
    }

    fn reconcile_direction(
        &self,
        wc: &mut WorkerConn,
        dir: StreamDirection,
        desired: DesiredSlot,
    ) -> Result<bool, String> {
        let mut did_work = false;
        let remote_slot = match dir {
            StreamDirection::Playback => &mut wc.playback,
            StreamDirection::Capture => &mut wc.capture,
        };

        // 1. Close old stream FIRST if desired was cleared, replaced (new slot_epoch),
        //    belonged to an older connection epoch, or its local shared-memory ring is absent.
        let local_ring_present = match dir {
            StreamDirection::Playback => self
                .playback_ring
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|r| r.slot_epoch == desired.slot_epoch && r.conn_epoch == wc.conn_epoch),
            StreamDirection::Capture => self
                .capture_ring
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|r| r.slot_epoch == desired.slot_epoch && r.conn_epoch == wc.conn_epoch),
        };
        if let Some(cur) = *remote_slot {
            let needs_close = desired.params.is_none()
                || cur.slot_epoch != desired.slot_epoch
                || cur.conn_epoch != wc.conn_epoch
                || !local_ring_present;
            if needs_close {
                match dir {
                    StreamDirection::Playback => *self.playback_ring.lock().unwrap() = None,
                    StreamDirection::Capture => *self.capture_ring.lock().unwrap() = None,
                }
                let close_msg = AudioIpcMsg::stream_ctrl(
                    &wc.vm_id,
                    wc.generation,
                    cur.stream_id,
                    dir,
                    StreamCtrlOp::Close,
                )?;
                let _ = rpc_exchange(&wc.conn, &close_msg)?;
                *remote_slot = None;
                did_work = true;
            }
        }

        // 2. Open fresh stream if desired has params and no live remote stream exists.
        if remote_slot.is_none() {
            if let Some(params) = desired.params {
                let ring_bytes = choose_ring_bytes(params);
                let wire_fmt = pcm_format_to_wire(params.format);
                let open_req = AudioIpcMsg::open_stream_req(
                    &wc.vm_id,
                    wc.generation,
                    dir,
                    params.sample_rate,
                    params.channels,
                    wire_fmt,
                    ring_bytes,
                    params.period_bytes,
                    0,
                )?;
                let (resp, mut fds) = rpc_exchange(&wc.conn, &open_req)?;
                if resp.msg_type != MSG_OPEN_STREAM_RESP || resp.status != STATUS_OK {
                    return Ok(did_work);
                }
                if fds.is_empty() || resp.stream_id == 0 {
                    return Ok(did_work);
                }
                let ring_fd: OwnedFd = fds.remove(0);
                let wakeup = if !fds.is_empty() {
                    match WakeupFd::from_received_fd(fds.remove(0)) {
                        Ok(w) => Some(w),
                        Err(_) => return Ok(did_work),
                    }
                } else {
                    None
                };

                let expected = ExpectedRingMeta {
                    direction: dir,
                    sample_rate: params.sample_rate,
                    channels: params.channels,
                    format: wire_fmt,
                    generation: wc.generation,
                    capacity: resp.ring_bytes as usize,
                };

                match dir {
                    StreamDirection::Playback => {
                        let Ok(mut prod) = RingProducer::from_received_fd(&ring_fd, expected)
                        else {
                            return Ok(did_work);
                        };
                        if wc.conn_epoch > 1 {
                            prime_output_silence(&mut prod, params);
                        }
                        let initial_r = prod.read_pos();
                        *self.playback_ring.lock().unwrap() = Some(LivePlaybackRing {
                            prod,
                            wakeup,
                            slot_epoch: desired.slot_epoch,
                            conn_epoch: wc.conn_epoch,
                            last_peer_read_pos: initial_r,
                            stalled_since: None,
                        });
                    }
                    StreamDirection::Capture => {
                        let Ok(cons) = RingConsumer::from_received_fd(&ring_fd, expected) else {
                            return Ok(did_work);
                        };
                        let fb = params.frame_bytes().max(1);
                        let raw_preroll = (params.period_bytes as usize).min(cons.capacity() / 2);
                        let silence_preroll_remaining = raw_preroll - (raw_preroll % fb);
                        let initial_policy_epoch = cons.policy_epoch();
                        *self.capture_ring.lock().unwrap() = Some(LiveCaptureRing {
                            cons,
                            wakeup,
                            slot_epoch: desired.slot_epoch,
                            conn_epoch: wc.conn_epoch,
                            silence_preroll_remaining,
                            last_policy_epoch: initial_policy_epoch,
                        });
                    }
                }

                *remote_slot = Some(RemoteStreamState {
                    slot_epoch: desired.slot_epoch,
                    conn_epoch: wc.conn_epoch,
                    stream_id: resp.stream_id,
                    started: false,
                });
                did_work = true;
            }
        }

        // 3. Reconcile Start / Stop state using the exact `stream_id`.
        if let Some(ref mut cur) = remote_slot {
            if cur.started != desired.want_started {
                let op = if desired.want_started {
                    StreamCtrlOp::Start
                } else {
                    StreamCtrlOp::Stop
                };
                let ctrl_msg = AudioIpcMsg::stream_ctrl(
                    &wc.vm_id,
                    wc.generation,
                    cur.stream_id,
                    dir,
                    op,
                )?;
                let (resp, _) = rpc_exchange(&wc.conn, &ctrl_msg)?;
                if resp.msg_type == MSG_STREAM_CTRL_RESP && resp.status == STATUS_OK {
                    cur.started = desired.want_started;
                    did_work = true;
                }
            }
        }

        Ok(did_work)
    }
}

fn prime_output_silence(ring: &mut RingProducer, params: PcmParams) {
    let fb = params.frame_bytes().max(1);
    let max_prime = ring.capacity() / 2;
    let bytes = (params.period_bytes as usize).min(max_prime);
    let aligned = bytes - (bytes % fb);
    if aligned > 0 {
        let zeros = vec![0u8; aligned];
        let _ = ring.write_bytes(&zeros, fb);
    }
}

fn send_bye_best_effort(wc: &WorkerConn) {
    let bye = AudioIpcMsg {
        msg_type: MSG_BYE,
        generation: wc.generation,
        vm_id: wc.vm_id.clone(),
        ..AudioIpcMsg::default()
    };
    if let Ok(enc) = bye.encode() {
        let _ = wc.conn.send_packet(&enc, &[]);
    }
}

fn rpc_exchange(
    conn: &AudioIpcConn,
    req: &AudioIpcMsg,
) -> Result<(AudioIpcMsg, Vec<OwnedFd>), String> {
    let encoded = req.encode()?;
    conn.send_packet(&encoded, &[])
        .map_err(|e| format!("audio IPC send failed: {e}"))?;
    let mut buf = [0u8; IPC_PACKET_SIZE];
    let fds = conn
        .recv_packet(&mut buf)
        .map_err(|e| format!("audio IPC recv failed: {e}"))?;
    let resp = AudioIpcMsg::decode(&buf)?;
    Ok((resp, fds))
}

/// Zero-dependency asynchronous IPC audio backend connecting `VirtioSound` to `kido-audio-worker`.
pub struct IpcAudioBackend {
    hub: Arc<IpcHub>,
    ipc_thread: Mutex<Option<JoinHandle<()>>>,
}

impl IpcAudioBackend {
    /// Creates an IPC audio backend without spawning background threads yet.
    ///
    /// Call [`Self::start`] (invoked automatically by `VirtioSound::start_worker()` strictly
    /// after Linux Landlock and seccomp confinement) to spawn `"kido-audio-ipc"` inside the
    /// sandbox. Never blocks the caller or vCPU threads if `kido-audio-worker` is absent.
    pub fn new(config: IpcAudioConfig) -> Result<Self, String> {
        kido_audio_ipc::protocol::validate_vm_id(&config.vm_id)?;
        let hub = Arc::new(IpcHub {
            generation: AtomicU64::new(0),
            conn_epoch: AtomicU64::new(0),
            connected: AtomicBool::new(false),
            ctrl: Mutex::new(ControlShared {
                config,
                playback: DesiredSlot::default(),
                capture: DesiredSlot::default(),
                pending_rebind: None,
                completed_rebind: None,
                rebind_seq: 0,
                reconnect_requested: false,
                started: false,
                shutdown: false,
            }),
            ctrl_cv: Condvar::new(),
            reply_cv: Condvar::new(),
            playback_ring: Mutex::new(None),
            capture_ring: Mutex::new(None),
        });

        Ok(Self {
            hub,
            ipc_thread: Mutex::new(None),
        })
    }

    /// Spawns the confined `"kido-audio-ipc"` background thread (idempotent).
    ///
    /// Any `open_output`, `open_input`, or `rebind` calls queued before startup execute
    /// immediately once this thread starts.
    pub fn start(&self) -> Result<(), String> {
        let mut guard = self.ipc_thread.lock().unwrap();
        if guard.is_some() {
            return Ok(());
        }
        {
            let st = self.hub.ctrl.lock().unwrap();
            if st.shutdown {
                return Err("audio IPC backend already shut down".to_string());
            }
        }
        let thread_hub = Arc::clone(&self.hub);
        let handle = thread::Builder::new()
            .name("kido-audio-ipc".to_string())
            .spawn(move || thread_hub.run_ipc_thread())
            .map_err(|e| format!("spawn kido-audio-ipc thread: {e}"))?;
        *guard = Some(handle);
        {
            let mut st = self.hub.ctrl.lock().unwrap();
            st.started = true;
            self.hub.ctrl_cv.notify_all();
        }
        Ok(())
    }

    #[allow(dead_code)]
    pub fn is_started(&self) -> bool {
        self.hub.ctrl.lock().unwrap().started
    }

    #[allow(dead_code)]
    pub fn generation(&self) -> u64 {
        self.hub.generation.load(Ordering::Acquire)
    }

    #[allow(dead_code)]
    pub fn conn_epoch(&self) -> u64 {
        self.hub.conn_epoch.load(Ordering::Acquire)
    }

    #[allow(dead_code)]
    pub fn is_connected(&self) -> bool {
        self.hub.connected.load(Ordering::Acquire)
    }

    /// Waits up to `timeout` for the background IPC thread to complete initial handshake
    /// and any pending stream open (helper for deterministic tests).
    #[allow(dead_code)]
    pub fn wait_connected(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.hub.connected.load(Ordering::Acquire) {
                return true;
            }
            thread::sleep(Duration::from_millis(2));
        }
        self.hub.connected.load(Ordering::Acquire)
    }

    /// Bumps generation epoch and rebinds this VM cleanly after snapshot restore or CoW fork.
    ///
    /// Executed on the background IPC thread with a bounded wait so snapshot restore completes
    /// deterministically while newly opened streams pace 1 silence period for `AppleVirtIOSound`.
    #[allow(dead_code)]
    pub fn rebind(&self, new_vm_id: Option<String>) -> Result<u64, String> {
        if let Some(ref id) = new_vm_id {
            kido_audio_ipc::protocol::validate_vm_id(id)?;
        }
        let seq = {
            let mut st = self.hub.ctrl.lock().unwrap();
            st.rebind_seq = st.rebind_seq.wrapping_add(1).max(1);
            let seq = st.rebind_seq;
            st.pending_rebind = Some(PendingRebind { seq, new_vm_id });
            if !st.started {
                // Pre-confinement startup/restore: defer execution until `start()` runs
                // inside Linux Landlock + seccomp confinement.
                return Ok(0);
            }
            self.hub.ctrl_cv.notify_all();
            seq
        };

        let deadline = Instant::now() + REBIND_WAIT_TIMEOUT;
        let mut st = self.hub.ctrl.lock().unwrap();
        loop {
            if let Some(done) = st.completed_rebind.as_ref() {
                if done.seq == seq {
                    let res = st.completed_rebind.take().unwrap().result;
                    return res;
                }
            }
            if st.shutdown {
                return Err("audio IPC backend shutting down".to_string());
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err("audio IPC rebind timed out".to_string());
            };
            let (guard, res) = self.hub.reply_cv.wait_timeout(st, rem).unwrap();
            st = guard;
            if res.timed_out() {
                if let Some(done) = st.completed_rebind.as_ref() {
                    if done.seq == seq {
                        return st.completed_rebind.take().unwrap().result;
                    }
                }
                return Err("audio IPC rebind timed out".to_string());
            }
        }
    }
}

impl Drop for IpcAudioBackend {
    fn drop(&mut self) {
        {
            let mut st = self.hub.ctrl.lock().unwrap();
            st.shutdown = true;
            self.hub.ctrl_cv.notify_all();
            self.hub.reply_cv.notify_all();
        }
        if let Some(h) = self.ipc_thread.lock().unwrap().take() {
            let _ = h.join();
        }
    }
}

impl AudioBackend for IpcAudioBackend {
    fn name(&self) -> &'static str {
        "ipc"
    }

    fn uses_host_device_nodes(&self) -> bool {
        false
    }

    fn on_restore_rebind(&self) -> Result<(), String> {
        self.rebind(None).map(|_| ())
    }

    fn start_background(&self) -> Result<(), String> {
        self.start()
    }

    fn open_output(&self, params: PcmParams) -> Result<Box<dyn AudioOutputStream>, String> {
        let slot_epoch = {
            let mut st = self.hub.ctrl.lock().unwrap();
            st.playback.slot_epoch = st.playback.slot_epoch.wrapping_add(1).max(1);
            st.playback.params = Some(params);
            st.playback.want_started = false;
            st.playback.slot_epoch
        };
        self.hub.wake_worker();
        Ok(Box::new(IpcOutputStream {
            hub: Arc::clone(&self.hub),
            params,
            slot_epoch,
        }))
    }

    fn open_input(&self, params: PcmParams) -> Result<Box<dyn AudioInputStream>, String> {
        let slot_epoch = {
            let mut st = self.hub.ctrl.lock().unwrap();
            st.capture.slot_epoch = st.capture.slot_epoch.wrapping_add(1).max(1);
            st.capture.params = Some(params);
            st.capture.want_started = false;
            st.capture.slot_epoch
        };
        self.hub.wake_worker();
        Ok(Box::new(IpcInputStream {
            hub: Arc::clone(&self.hub),
            params,
            slot_epoch,
        }))
    }
}

struct IpcOutputStream {
    hub: Arc<IpcHub>,
    params: PcmParams,
    slot_epoch: u64,
}

impl AudioOutputStream for IpcOutputStream {
    fn start(&mut self) {
        let mut st = self.hub.ctrl.lock().unwrap();
        if st.playback.slot_epoch == self.slot_epoch {
            st.playback.want_started = true;
            self.hub.ctrl_cv.notify_all();
        }
    }

    fn stop(&mut self) {
        let mut st = self.hub.ctrl.lock().unwrap();
        if st.playback.slot_epoch == self.slot_epoch {
            st.playback.want_started = false;
            self.hub.ctrl_cv.notify_all();
        }
    }

    fn write_pcm(&mut self, data: &[u8]) -> usize {
        if data.is_empty() {
            return 0;
        }
        let cur_conn_epoch = self.hub.conn_epoch.load(Ordering::Acquire);
        let mut guard = self.hub.playback_ring.lock().unwrap();
        let Some(ref mut live) = *guard else {
            return data.len();
        };
        if live.slot_epoch != self.slot_epoch || live.conn_epoch != cur_conn_epoch {
            return data.len();
        }
        if live.prod.is_peer_closed() {
            drop(guard);
            self.hub.request_reconnect_if_epoch(cur_conn_epoch);
            return data.len();
        }

        let fb = self.params.frame_bytes().max(1);
        let cur_r = live.prod.read_pos();
        if cur_r != live.last_peer_read_pos {
            live.last_peer_read_pos = cur_r;
            live.stalled_since = None;
        }

        let wrote = live.prod.write_bytes(data, fb);
        if wrote > 0 {
            if let Some(ref wake) = live.wakeup {
                wake.signal();
            }
            return wrote;
        }

        // Ring is full: if the worker's read_pos has not advanced past STALL_DEGRADE_WINDOW,
        // degrade cleanly to paced discard instead of forcing 200ms+ VirtioSound retry stalls.
        let now = Instant::now();
        let first_stall = *live.stalled_since.get_or_insert(now);
        if now.saturating_duration_since(first_stall) >= STALL_DEGRADE_WINDOW {
            drop(guard);
            self.hub.wake_worker();
            return data.len();
        }
        0
    }

    fn latency_bytes(&self) -> u32 {
        let cur_conn_epoch = self.hub.conn_epoch.load(Ordering::Acquire);
        let guard = self.hub.playback_ring.lock().unwrap();
        match *guard {
            Some(ref live)
                if live.slot_epoch == self.slot_epoch && live.conn_epoch == cur_conn_epoch =>
            {
                (live.prod.available_read() as u32).max(self.params.period_bytes)
            }
            _ => self.params.period_bytes,
        }
    }
}

impl Drop for IpcOutputStream {
    fn drop(&mut self) {
        let mut st = self.hub.ctrl.lock().unwrap();
        if st.playback.slot_epoch == self.slot_epoch {
            st.playback.params = None;
            st.playback.want_started = false;
            self.hub.ctrl_cv.notify_all();
        }
    }
}

struct IpcInputStream {
    hub: Arc<IpcHub>,
    params: PcmParams,
    slot_epoch: u64,
}

impl AudioInputStream for IpcInputStream {
    fn start(&mut self) {
        let mut st = self.hub.ctrl.lock().unwrap();
        if st.capture.slot_epoch == self.slot_epoch {
            st.capture.want_started = true;
            self.hub.ctrl_cv.notify_all();
        }
    }

    fn stop(&mut self) {
        let mut st = self.hub.ctrl.lock().unwrap();
        if st.capture.slot_epoch == self.slot_epoch {
            st.capture.want_started = false;
            self.hub.ctrl_cv.notify_all();
        }
    }

    fn read_pcm(&mut self, dst: &mut [u8]) -> usize {
        dst.fill(0);
        if dst.is_empty() {
            return 0;
        }
        let cur_conn_epoch = self.hub.conn_epoch.load(Ordering::Acquire);
        let mut guard = self.hub.capture_ring.lock().unwrap();
        let Some(ref mut live) = *guard else {
            return dst.len();
        };
        if live.slot_epoch != self.slot_epoch || live.conn_epoch != cur_conn_epoch {
            return dst.len();
        }
        if live.cons.is_peer_closed() {
            drop(guard);
            self.hub.request_reconnect_if_epoch(cur_conn_epoch);
            return dst.len();
        }
        let cur_policy_epoch = live.cons.policy_epoch();
        if cur_policy_epoch != live.last_policy_epoch {
            live.cons.discard_pending();
            if let Some(ref wake) = live.wakeup {
                wake.drain();
            }
            live.last_policy_epoch = cur_policy_epoch;
        }
        if live.cons.is_muted() {
            live.cons.discard_pending();
            if let Some(ref wake) = live.wakeup {
                wake.drain();
            }
            live.silence_preroll_remaining = live
                .silence_preroll_remaining
                .saturating_sub(dst.len());
            return dst.len();
        }

        // Zero only the exact remaining silence preroll prefix (preserving live audio in
        // the tail of multi-period buffers).
        let zero_prefix = dst.len().min(live.silence_preroll_remaining);
        live.silence_preroll_remaining -= zero_prefix;
        if zero_prefix < dst.len() {
            if let Some(ref wake) = live.wakeup {
                wake.drain();
            }
            let fb = self.params.frame_bytes().max(1);
            let _ = live.cons.read_bytes(&mut dst[zero_prefix..], fb);
        }
        dst.len()
    }

    fn latency_bytes(&self) -> u32 {
        let cur_conn_epoch = self.hub.conn_epoch.load(Ordering::Acquire);
        let guard = self.hub.capture_ring.lock().unwrap();
        match *guard {
            Some(ref live)
                if live.slot_epoch == self.slot_epoch && live.conn_epoch == cur_conn_epoch =>
            {
                (live.cons.available_read() as u32).max(self.params.period_bytes)
            }
            _ => self.params.period_bytes,
        }
    }
}

impl Drop for IpcInputStream {
    fn drop(&mut self) {
        let mut st = self.hub.ctrl.lock().unwrap();
        if st.capture.slot_epoch == self.slot_epoch {
            st.capture.params = None;
            st.capture.want_started = false;
            self.hub.ctrl_cv.notify_all();
        }
    }
}
