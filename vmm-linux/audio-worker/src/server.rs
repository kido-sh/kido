//! Live multi-VM `kido-audio-worker` runtime coordinating:
//! - Persistent `kido-audio-tick` thread owning all host PipeWire/ALSA I/O off-lock
//! - Capped concurrent IPC peer threads with `HELLO` handshake timeout and strict
//!   per-connection `(vm_id, generation)` session binding
//! - Bounded concurrent control socket handlers with clean teardown on partial init failure

use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use kido_audio_ipc::protocol::{
    AudioIpcMsg, MicPolicy, SampleFormat, StreamCtrlOp, StreamDirection, IPC_PACKET_SIZE, MSG_BYE,
    MSG_HELLO_REQ, MSG_HELLO_RESP, MSG_OPEN_STREAM_REQ, MSG_OPEN_STREAM_RESP, MSG_PING, MSG_PONG,
    MSG_REBIND_REQ, MSG_REBIND_RESP, MSG_STREAM_CTRL, MSG_STREAM_CTRL_RESP, STATUS_BAD_MSG,
    STATUS_OK, STATUS_STALE_GENERATION, STREAM_FLAG_HAS_EVENTFD,
};
use kido_audio_ipc::transport::{AudioIpcConn, AudioIpcListener};

use crate::control::{handle_control_client, BoundControlListener};
use crate::host::{select_host_backend, BackendChoice, HostAudioBackend};
use crate::mixer::DEFAULT_TICK_FRAMES;
use crate::router::{AudioRouter, HostIoState};

const TICK_INTERVAL: Duration = Duration::from_millis(10);
const CLIENT_IO_TIMEOUT: Duration = Duration::from_millis(250);
const HELLO_HANDSHAKE_DEADLINE: Duration = Duration::from_secs(2);
const MAX_IPC_CLIENTS: usize = 128;
const MAX_CTL_CLIENTS: usize = 8;

/// Configuration for [`AudioWorkerServer`].
#[derive(Debug, Clone)]
pub struct AudioWorkerConfig {
    pub ipc_socket: PathBuf,
    pub ctl_socket: PathBuf,
    pub backend: BackendChoice,
}

impl AudioWorkerConfig {
    /// Derives a control-plane socket path inside a sibling `0700` directory isolated from
    /// the data-plane `ipc/` directory so VMM Landlock `ResolveUnix` grants never reach `.ctl`.
    pub fn default_ctl_for_ipc(ipc: &Path) -> PathBuf {
        let stem = ipc
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("kido-audio");
        if let Some(parent) = ipc.parent() {
            if parent.file_name().and_then(|n| n.to_str()) == Some("ipc") {
                if let Some(base) = parent.parent() {
                    if !base.as_os_str().is_empty() {
                        return base.join("ctl").join(format!("{stem}.ctl"));
                    }
                }
            }
            if let (Some(base), Some(pname)) = (
                parent
                    .parent()
                    .filter(|b| !b.as_os_str().is_empty() && *b != Path::new("/")),
                parent
                    .file_name()
                    .and_then(|n| n.to_str())
                    .filter(|s| !s.is_empty()),
            ) {
                return base.join(format!("{pname}-ctl")).join(format!("{stem}.ctl"));
            }
        }
        let mut s = ipc.as_os_str().to_os_string();
        s.push(".ctl");
        PathBuf::from(s)
    }
}

/// Ensures any already-spawned server threads are cleanly signaled and joined if a
/// subsequent thread spawn fails during startup.
struct StartupThreadGuard {
    shutdown: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl StartupThreadGuard {
    fn new(shutdown: Arc<AtomicBool>) -> Self {
        Self {
            shutdown,
            threads: Vec::new(),
        }
    }

    fn push(&mut self, h: JoinHandle<()>) {
        self.threads.push(h);
    }

    fn into_threads(mut self) -> Vec<JoinHandle<()>> {
        std::mem::take(&mut self.threads)
    }
}

impl Drop for StartupThreadGuard {
    fn drop(&mut self) {
        if !self.threads.is_empty() {
            self.shutdown.store(true, Ordering::Release);
            for h in self.threads.drain(..) {
                let _ = h.join();
            }
        }
    }
}

/// Decrements a concurrency counter automatically when a handler thread exits.
struct ActiveSlotGuard(Arc<AtomicUsize>);

impl Drop for ActiveSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_slot(counter: &Arc<AtomicUsize>, max: usize) -> Option<ActiveSlotGuard> {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        if cur >= max {
            return None;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(ActiveSlotGuard(Arc::clone(counter))),
            Err(actual) => cur = actual,
        }
    }
}

/// Running multi-VM audio worker instance with clean shutdown on drop or signal.
pub struct AudioWorkerServer {
    ipc_socket: PathBuf,
    ctl_socket: PathBuf,
    router: Arc<Mutex<AudioRouter>>,
    shutdown: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl AudioWorkerServer {
    pub fn start(cfg: AudioWorkerConfig) -> Result<Self, String> {
        let backend = select_host_backend(cfg.backend)?;
        Self::start_with_backend(cfg.ipc_socket, cfg.ctl_socket, backend)
    }

    pub fn start_with_backend(
        ipc_socket: PathBuf,
        ctl_socket: PathBuf,
        backend: Arc<dyn HostAudioBackend>,
    ) -> Result<Self, String> {
        let ipc_listener = AudioIpcListener::bind(&ipc_socket)?;
        ipc_listener.set_nonblocking(true)?;
        let ctl_listener = BoundControlListener::bind(&ctl_socket)?;

        let router = Arc::new(Mutex::new(AudioRouter::new(Arc::clone(&backend))));
        let shutdown = Arc::new(AtomicBool::new(false));
        let mut guard = StartupThreadGuard::new(Arc::clone(&shutdown));

        // 1. Persistent CLOCK_MONOTONIC 10ms audio tick thread owning ALL host audio I/O
        //    strictly outside `router.lock()`.
        {
            let r = Arc::clone(&router);
            let sd = Arc::clone(&shutdown);
            let host_backend = Arc::clone(&backend);
            let h = thread::Builder::new()
                .name("kido-audio-tick".to_string())
                .spawn(move || {
                    let mut host_io = HostIoState::new(host_backend);
                    let mut next_tick = Instant::now() + TICK_INTERVAL;
                    while !sd.load(Ordering::Acquire) {
                        let plan = r.lock().unwrap().plan_host_io();
                        host_io.reconcile(&plan);
                        host_io.capture_inputs(DEFAULT_TICK_FRAMES, &plan);
                        let mixed = r.lock().unwrap().mix_and_fanout_tick(
                            DEFAULT_TICK_FRAMES,
                            plan.routing_epoch,
                            host_io.shared_capture(),
                            host_io.exclusive_captures(),
                        );
                        if let Some(ref samples) = mixed {
                            host_io.write_output(samples);
                        }

                        let now = Instant::now();
                        if next_tick > now {
                            thread::sleep(next_tick.duration_since(now));
                            next_tick += TICK_INTERVAL;
                        } else {
                            next_tick = now + TICK_INTERVAL;
                        }
                    }
                    // Explicitly drop host audio streams before tick thread exits.
                    drop(host_io);
                })
                .map_err(|e| format!("spawn audio tick thread: {e}"))?;
            guard.push(h);
        }

        // 2. Data IPC accept loop (`AF_UNIX SOCK_SEQPACKET` on Linux) with client cap.
        {
            let r = Arc::clone(&router);
            let sd = Arc::clone(&shutdown);
            let active_clients = Arc::new(AtomicUsize::new(0));
            let h = thread::Builder::new()
                .name("kido-audio-ipc".to_string())
                .spawn(move || {
                    let mut client_handles: Vec<JoinHandle<()>> = Vec::new();
                    while !sd.load(Ordering::Acquire) {
                        match ipc_listener.accept() {
                            Ok(conn) => {
                                client_handles.retain(|h| !h.is_finished());
                                let Some(slot) = try_acquire_slot(&active_clients, MAX_IPC_CLIENTS)
                                else {
                                    drop(conn);
                                    continue;
                                };
                                let cr = Arc::clone(&r);
                                let csd = Arc::clone(&sd);
                                if let Ok(ch) = thread::Builder::new()
                                    .name("kido-audio-peer".to_string())
                                    .spawn(move || {
                                        let _slot = slot;
                                        run_ipc_client_loop(conn, cr, csd);
                                    })
                                {
                                    client_handles.push(ch);
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(5));
                            }
                            Err(_) => {
                                thread::sleep(Duration::from_millis(10));
                            }
                        }
                    }
                    for ch in client_handles {
                        let _ = ch.join();
                    }
                })
                .map_err(|e| format!("spawn audio IPC accept thread: {e}"))?;
            guard.push(h);
        }

        // 3. Control socket accept loop dispatching bounded concurrent handlers.
        {
            let r = Arc::clone(&router);
            let sd = Arc::clone(&shutdown);
            let active_ctl = Arc::new(AtomicUsize::new(0));
            let h = thread::Builder::new()
                .name("kido-audio-ctl".to_string())
                .spawn(move || {
                    let mut ctl_handles: Vec<JoinHandle<()>> = Vec::new();
                    while !sd.load(Ordering::Acquire) {
                        match ctl_listener.accept() {
                            Ok((stream, _)) => {
                                ctl_handles.retain(|h| !h.is_finished());
                                let Some(slot) = try_acquire_slot(&active_ctl, MAX_CTL_CLIENTS)
                                else {
                                    drop(stream);
                                    continue;
                                };
                                let cr = Arc::clone(&r);
                                let csd = Arc::clone(&sd);
                                if let Ok(ch) = thread::Builder::new()
                                    .name("kido-audio-ctl-req".to_string())
                                    .spawn(move || {
                                        let _slot = slot;
                                        handle_control_client(stream, &cr, &csd);
                                    })
                                {
                                    ctl_handles.push(ch);
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(5));
                            }
                            Err(_) => {
                                thread::sleep(Duration::from_millis(10));
                            }
                        }
                    }
                    for ch in ctl_handles {
                        let _ = ch.join();
                    }
                    // `ctl_listener` drops here and unlinks only its own verified inode.
                })
                .map_err(|e| format!("spawn audio control thread: {e}"))?;
            guard.push(h);
        }

        Ok(Self {
            ipc_socket,
            ctl_socket,
            router,
            shutdown,
            threads: guard.into_threads(),
        })
    }

    pub fn ipc_socket(&self) -> &Path {
        &self.ipc_socket
    }

    pub fn ctl_socket(&self) -> &Path {
        &self.ctl_socket
    }

    pub fn router(&self) -> &Arc<Mutex<AudioRouter>> {
        &self.router
    }

    pub fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
    }

    pub fn request_shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
    }

    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        for h in self.threads.drain(..) {
            let _ = h.join();
        }
    }
}

impl Drop for AudioWorkerServer {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn run_ipc_client_loop(
    conn: AudioIpcConn,
    router: Arc<Mutex<AudioRouter>>,
    shutdown: Arc<AtomicBool>,
) {
    conn.set_timeouts(Some(CLIENT_IO_TIMEOUT), Some(Duration::from_secs(2)));
    let hello_deadline = Instant::now() + HELLO_HANDSHAKE_DEADLINE;
    let mut active_vm: Option<(String, u64)> = None;
    let mut buf = [0u8; IPC_PACKET_SIZE];

    while !shutdown.load(Ordering::Acquire) {
        let now = Instant::now();
        let recv_deadline = if active_vm.is_none() {
            if now >= hello_deadline {
                // Unauthenticated idle or slow-dribble peer exceeded HELLO deadline.
                break;
            }
            (now + CLIENT_IO_TIMEOUT).min(hello_deadline)
        } else {
            now + CLIENT_IO_TIMEOUT
        };
        let _fds = match conn.recv_packet_with_deadline(&mut buf, recv_deadline) {
            Ok(fds) => fds,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => break,
        };

        let req = match AudioIpcMsg::decode(&buf) {
            Ok(m) => m,
            Err(_) => {
                let err_resp = AudioIpcMsg {
                    msg_type: MSG_HELLO_RESP,
                    status: STATUS_BAD_MSG,
                    ..AudioIpcMsg::default()
                };
                let _ = send_msg(&conn, &err_resp, &[]);
                break;
            }
        };

        match req.msg_type {
            MSG_HELLO_REQ => {
                // Reject duplicate HELLO on an already-authenticated connection to prevent
                // leaking the prior session or hijacking another VM.
                if active_vm.is_some() || req.vm_id.is_empty() {
                    let resp = AudioIpcMsg {
                        msg_type: MSG_HELLO_RESP,
                        status: STATUS_BAD_MSG,
                        generation: req.generation,
                        vm_id: req.vm_id,
                        ..AudioIpcMsg::default()
                    };
                    let _ = send_msg(&conn, &resp, &[]);
                    break;
                }
                let res = req.mic_policy().map_err(|e| (STATUS_BAD_MSG, e)).and_then(|pol| {
                    if matches!(pol, MicPolicy::Exclusive(_)) {
                        let backend = router.lock().unwrap().backend();
                        let _ = backend.list_sources();
                    }
                    router
                        .lock()
                        .unwrap()
                        .register_vm(&req.vm_id, req.generation, pol)
                });
                let (status, assigned_gen) = match res {
                    Ok(gen) => {
                        active_vm = Some((req.vm_id.clone(), gen));
                        (STATUS_OK, gen)
                    }
                    Err((code, _)) => (code, req.generation),
                };
                let resp = AudioIpcMsg {
                    msg_type: MSG_HELLO_RESP,
                    status,
                    generation: assigned_gen,
                    vm_id: req.vm_id,
                    mic_mode: req.mic_mode,
                    mic_target: req.mic_target,
                    ..AudioIpcMsg::default()
                };
                if send_msg(&conn, &resp, &[]).is_err() {
                    break;
                }
            }
            MSG_REBIND_REQ => {
                let Some((ref bound_id, bound_gen)) = active_vm else {
                    let resp = AudioIpcMsg {
                        msg_type: MSG_REBIND_RESP,
                        status: STATUS_BAD_MSG,
                        ..AudioIpcMsg::default()
                    };
                    let _ = send_msg(&conn, &resp, &[]);
                    break;
                };
                if &req.vm_id != bound_id || req.old_generation != bound_gen {
                    let resp = AudioIpcMsg {
                        msg_type: MSG_REBIND_RESP,
                        status: STATUS_STALE_GENERATION,
                        generation: req.generation,
                        old_generation: req.old_generation,
                        vm_id: req.vm_id,
                        ..AudioIpcMsg::default()
                    };
                    if send_msg(&conn, &resp, &[]).is_err() {
                        break;
                    }
                    continue;
                }
                let res = req.mic_policy().map_err(|e| (STATUS_BAD_MSG, e)).and_then(|pol| {
                    if matches!(pol, MicPolicy::Exclusive(_)) {
                        let backend = router.lock().unwrap().backend();
                        let _ = backend.list_sources();
                    }
                    router.lock().unwrap().rebind_vm(
                        &req.vm_id,
                        req.old_generation,
                        req.generation,
                        pol,
                    )
                });
                let (status, assigned_gen) = match res {
                    Ok(new_gen) => {
                        active_vm = Some((req.vm_id.clone(), new_gen));
                        (STATUS_OK, new_gen)
                    }
                    Err((code, _)) => (code, req.generation),
                };
                let resp = AudioIpcMsg {
                    msg_type: MSG_REBIND_RESP,
                    status,
                    generation: assigned_gen,
                    old_generation: req.old_generation,
                    vm_id: req.vm_id,
                    ..AudioIpcMsg::default()
                };
                if send_msg(&conn, &resp, &[]).is_err() {
                    break;
                }
            }
            MSG_OPEN_STREAM_REQ => {
                let Some((ref bound_id, bound_gen)) = active_vm else {
                    let resp = AudioIpcMsg {
                        msg_type: MSG_OPEN_STREAM_RESP,
                        status: STATUS_BAD_MSG,
                        ..AudioIpcMsg::default()
                    };
                    let _ = send_msg(&conn, &resp, &[]);
                    break;
                };
                if &req.vm_id != bound_id || req.generation != bound_gen {
                    let resp = AudioIpcMsg {
                        msg_type: MSG_OPEN_STREAM_RESP,
                        status: STATUS_STALE_GENERATION,
                        generation: req.generation,
                        direction: req.direction,
                        vm_id: req.vm_id,
                        ..AudioIpcMsg::default()
                    };
                    if send_msg(&conn, &resp, &[]).is_err() {
                        break;
                    }
                    continue;
                }
                let parsed = (
                    StreamDirection::from_u8(req.direction),
                    SampleFormat::from_u8(req.format),
                );
                let res = match parsed {
                    (Some(dir), Some(fmt)) => router.lock().unwrap().open_stream(
                        bound_id,
                        bound_gen,
                        dir,
                        req.sample_rate,
                        req.channels,
                        fmt,
                        req.ring_bytes,
                        req.period_bytes,
                    ),
                    _ => Err((STATUS_BAD_MSG, "invalid direction or sample format".to_string())),
                };
                match res {
                    Ok(opened) => {
                        let resp = AudioIpcMsg {
                            msg_type: MSG_OPEN_STREAM_RESP,
                            status: STATUS_OK,
                            flags: STREAM_FLAG_HAS_EVENTFD,
                            generation: bound_gen,
                            stream_id: opened.stream_id,
                            sample_rate: req.sample_rate,
                            ring_bytes: opened.ring_bytes,
                            period_bytes: req.period_bytes,
                            direction: req.direction,
                            channels: req.channels,
                            format: req.format,
                            vm_id: req.vm_id,
                            ..AudioIpcMsg::default()
                        };
                        let send_fds = [opened.ring_fd.as_raw_fd(), opened.wakeup_fd.as_raw_fd()];
                        if send_msg(&conn, &resp, &send_fds).is_err() {
                            break;
                        }
                    }
                    Err((code, _)) => {
                        let resp = AudioIpcMsg {
                            msg_type: MSG_OPEN_STREAM_RESP,
                            status: code,
                            generation: bound_gen,
                            direction: req.direction,
                            vm_id: req.vm_id,
                            ..AudioIpcMsg::default()
                        };
                        if send_msg(&conn, &resp, &[]).is_err() {
                            break;
                        }
                    }
                }
            }
            MSG_STREAM_CTRL => {
                let Some((ref bound_id, bound_gen)) = active_vm else {
                    let resp = AudioIpcMsg {
                        msg_type: MSG_STREAM_CTRL_RESP,
                        status: STATUS_BAD_MSG,
                        ..AudioIpcMsg::default()
                    };
                    let _ = send_msg(&conn, &resp, &[]);
                    break;
                };
                if &req.vm_id != bound_id || req.generation != bound_gen {
                    let resp = AudioIpcMsg {
                        msg_type: MSG_STREAM_CTRL_RESP,
                        status: STATUS_STALE_GENERATION,
                        generation: req.generation,
                        stream_id: req.stream_id,
                        direction: req.direction,
                        ctrl_op: req.ctrl_op,
                        vm_id: req.vm_id,
                        ..AudioIpcMsg::default()
                    };
                    if send_msg(&conn, &resp, &[]).is_err() {
                        break;
                    }
                    continue;
                }
                let res = match (
                    StreamDirection::from_u8(req.direction),
                    StreamCtrlOp::from_u8(req.ctrl_op),
                ) {
                    (Some(dir), Some(op)) => router.lock().unwrap().stream_ctrl(
                        bound_id,
                        bound_gen,
                        req.stream_id,
                        dir,
                        op,
                    ),
                    _ => Err((STATUS_BAD_MSG, "invalid stream ctrl args".to_string())),
                };
                let status = match res {
                    Ok(()) => STATUS_OK,
                    Err((code, _)) => code,
                };
                let resp = AudioIpcMsg {
                    msg_type: MSG_STREAM_CTRL_RESP,
                    status,
                    generation: bound_gen,
                    stream_id: req.stream_id,
                    direction: req.direction,
                    ctrl_op: req.ctrl_op,
                    vm_id: req.vm_id,
                    ..AudioIpcMsg::default()
                };
                if send_msg(&conn, &resp, &[]).is_err() {
                    break;
                }
            }
            MSG_PING => {
                let Some((ref bound_id, bound_gen)) = active_vm else {
                    break;
                };
                if &req.vm_id != bound_id || req.generation != bound_gen {
                    continue;
                }
                let resp = AudioIpcMsg {
                    msg_type: MSG_PONG,
                    status: STATUS_OK,
                    generation: bound_gen,
                    vm_id: req.vm_id,
                    ..AudioIpcMsg::default()
                };
                if send_msg(&conn, &resp, &[]).is_err() {
                    break;
                }
            }
            MSG_BYE => break,
            _ => {
                let resp = AudioIpcMsg {
                    msg_type: MSG_HELLO_RESP,
                    status: STATUS_BAD_MSG,
                    ..AudioIpcMsg::default()
                };
                let _ = send_msg(&conn, &resp, &[]);
                break;
            }
        }
    }

    if let Some((vm_id, generation)) = active_vm {
        router.lock().unwrap().disconnect_vm(&vm_id, generation);
    }
}

fn send_msg(conn: &AudioIpcConn, msg: &AudioIpcMsg, fds: &[libc::c_int]) -> Result<(), ()> {
    let encoded = msg.encode().map_err(|_| ())?;
    conn.send_packet(&encoded, fds).map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_ctl_for_ipc_isolates_control_socket_in_sibling_directory() {
        assert_eq!(
            AudioWorkerConfig::default_ctl_for_ipc(Path::new(
                "/run/user/1000/kido-audio/ipc/kido-audio.sock"
            )),
            PathBuf::from("/run/user/1000/kido-audio/ctl/kido-audio.ctl")
        );
        assert_eq!(
            AudioWorkerConfig::default_ctl_for_ipc(Path::new("/tmp/custom-audio/vm.sock")),
            PathBuf::from("/tmp/custom-audio-ctl/vm.ctl")
        );
    }
}
