//! Zero-desktop-dependency out-of-process display sink (`IpcDisplaySink`) for `kido-vmm`.
//!
//! Communicates with an external presentation process (such as `kido-wl-sink`) over a
//! private `AF_UNIX` `SOCK_SEQPACKET` + `SCM_RIGHTS` channel using the shared `kido-display-ipc`
//! (`KDSP` v1) wire protocol. Enforces non-blocking/bounded sends, triple-buffered sealed SHM
//! staging, host-owned DMA-BUF swapchain fencing, snapshot quiescence input & FD barriers, and
//! fork-safe epoch rebind on `--restore`.

mod input_bridge;
mod staging;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::io;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[allow(unused_imports)]
pub use input_bridge::{GestureCallback, IpcInputBridge, ResizeCallback, ResizeDebouncer};
#[allow(unused_imports)]
pub use kido_display_ipc::{
    connect_ipc_socket, create_ipc_socketpair, recv_kdsp_packet, send_kdsp_packet,
    send_kdsp_packet_bounded, send_kdsp_packet_nonblock, DamageRect, DisplayInputPayload,
    DisplayIpcHeader, FrameReleasePayload, HelloAckPayload, HelloPayload, ModePayload,
    OutputInfoPayload, PresentPayload, QuiesceAckPayload, QuiesceReqPayload, RebindEpochPayload,
    RegisterDmabufSlotPayload, RegisterShmSlotPayload, DMABUF_SLOT_BASE, DRM_FORMAT_ARGB8888,
    DRM_FORMAT_MOD_INVALID, DRM_FORMAT_MOD_LINEAR, DRM_FORMAT_XRGB8888, KDSP_ABI_VERSION,
    KDSP_CAP_DMABUF_ARGB8888, KDSP_CAP_DMABUF_XRGB8888, KDSP_CAP_DRM_LEASE,
    KDSP_CAP_FRACTIONAL_SCALE, KDSP_CAP_POINTER_CONSTRAINTS, KDSP_CAP_POINTER_GESTURES,
    KDSP_CAP_RELATIVE_POINTER, KDSP_CAP_SHM, KDSP_CAP_SHORTCUTS_INHIBIT,
    KDSP_HELLO_FLAG_COHERENCE_ALPHA, KDSP_HELLO_FLAG_DMABUF_CAP, KDSP_HELLO_FLAG_FULLSCREEN,
    KDSP_HELLO_FLAG_SHM_CAP, KDSP_INPUT_FLAG_PRECISE, KDSP_INPUT_FLAG_RELATIVE,
    KDSP_INPUT_FLAG_REPEAT, KDSP_INPUT_FOCUS, KDSP_INPUT_GESTURE_PINCH, KDSP_INPUT_GESTURE_SWIPE,
    KDSP_INPUT_KEY, KDSP_INPUT_POINTER_ABS, KDSP_INPUT_POINTER_BTN, KDSP_INPUT_POINTER_REL,
    KDSP_INPUT_SCROLL, KDSP_MSG_FRAME_RELEASE, KDSP_MSG_HELLO, KDSP_MSG_HELLO_ACK,
    KDSP_MSG_INPUT_EVENT, KDSP_MSG_OUTPUT_INFO, KDSP_MSG_PRESENT, KDSP_MSG_QUIESCE_ACK,
    KDSP_MSG_QUIESCE_REQ, KDSP_MSG_REBIND_EPOCH, KDSP_MSG_REGISTER_DMABUF_SLOT,
    KDSP_MSG_REGISTER_SHM_SLOT, KDSP_MSG_RESIZE_REQUEST, KDSP_MSG_SET_MODE, KDSP_MSG_SHUTDOWN,
    KDSP_PRESENT_FLAG_ALPHA, KDSP_PRESENT_FLAG_DMABUF, KDSP_PRESENT_FLAG_HAS_ACQUIRE_FENCE,
    KDSP_PRESENT_FLAG_OPAQUE, KDSP_PRESENT_FLAG_SHM, KDSP_RELEASE_FLAG_FALLBACK, MAX_DISPLAY_DIM,
    MAX_DMABUF_SLOTS, MIN_DISPLAY_DIM, SHM_STAGING_SLOTS,
};
pub use staging::DirtyRectTracker;

use staging::{copy_frame_as_bgrx8, SealedStagingSlot};

use crate::virtio::input::VirtioInput;
use crate::virtio::metal::display::{
    DisplayCapabilities, DisplayMode, DisplaySink, DmabufFrame, ShmFrame,
    DEFAULT_DISPLAY_REFRESH_HZ,
};
use crate::web_display::{DisplayMailbox, WebInputQueue};

const DEFAULT_QUIESCE_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_RESIZE_DEBOUNCE: Duration = Duration::from_millis(80);
const SLOT_WAIT_TIMEOUT: Duration = Duration::from_millis(8);
const SHUTDOWN_SEND_TIMEOUT: Duration = Duration::from_millis(50);

/// Launch configuration when `kido-vmm` spawns `kido-wl-sink` as a child process.
#[derive(Debug, Clone)]
pub struct WaylandSinkLaunchConfig {
    pub sink_binary: Option<PathBuf>,
    pub output_name: Option<String>,
    pub fullscreen: bool,
    pub title: String,
    pub mode: DisplayMode,
    pub coherence_alpha: bool,
    pub escape_chord: Option<String>,
}

impl Default for WaylandSinkLaunchConfig {
    fn default() -> Self {
        Self {
            sink_binary: None,
            output_name: None,
            fullscreen: false,
            title: "Kido macOS".to_string(),
            mode: DisplayMode::standard(1280, 720),
            coherence_alpha: false,
            escape_chord: None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct DmabufSlotState {
    width: u32,
    height: u32,
    stride: u32,
    drm_fourcc: u32,
    registered_gen: u64,
    in_flight: bool,
    last_seq: u64,
}

struct QuiesceWaitState {
    last_acked_seq: u64,
    last_status: i32,
    last_released_slots: u32,
    disconnected: bool,
}

struct HandshakeWaitState {
    acked: bool,
    abi_mismatch: Option<u32>,
    disconnected: bool,
}

struct SinkRuntimeState {
    sock: Option<Arc<OwnedFd>>,
    child: Option<Child>,
    vm_id: u64,
    generation: u64,
    quiesced: bool,
    connected: bool,
    unconfirmed_dmabuf_release: bool,
    sink_caps: u32,
    dmabuf_formats_mask: u32,
    /// Guest-active display mode updated by `set_mode()` / initial config.
    mode: DisplayMode,
    /// Actual committed guest framebuffer dimensions used for pointer normalization.
    committed_fb_size: (u32, u32),
    /// Latest debounced window resize request from `kido-wl-sink`.
    requested_mode: Option<DisplayMode>,
    active_output: Option<OutputInfoPayload>,
    shm_slots: [Option<SealedStagingSlot>; SHM_STAGING_SLOTS],
    next_shm_slot: usize,
    dmabuf_slots: HashMap<u32, DmabufSlotState>,
    dirty_tracker: DirtyRectTracker,
    row_scratch: Vec<u8>,
}

/// Zero-dependency out-of-process `DisplaySink` speaking `KDSP` v1 over
/// `AF_UNIX` `SOCK_SEQPACKET` + `SCM_RIGHTS`.
///
/// Lock order (strictly acyclic):
/// `tx_mu` -> `inner` -> (`quiesce_state` | `handshake_state`).
/// `rx_thread` NEVER acquires `tx_mu`; `inner` is NEVER held across blocking I/O.
pub struct IpcDisplaySink {
    tx_mu: Mutex<()>,
    inner: Mutex<SinkRuntimeState>,
    slot_cv: Condvar,
    quiesce_state: (Mutex<QuiesceWaitState>, Condvar),
    handshake_state: (Mutex<HandshakeWaitState>, Condvar),
    input_fenced: AtomicBool,
    input_dispatch_mu: Mutex<()>,
    mailbox: Mutex<Option<Arc<DisplayMailbox>>>,
    input_queue: Arc<WebInputQueue>,
    input_bridge: Mutex<Option<Arc<IpcInputBridge>>>,
    resize_cb: Mutex<Option<ResizeCallback>>,
    resize_debounce: Duration,
    frame_seq: AtomicU64,
    quiesce_seq: AtomicU64,
    stale_epoch_drops: AtomicU64,
    released_frames: AtomicU64,
    coalesced_frames: AtomicU64,
    dmabuf_fallbacks: AtomicU64,
    shutdown: AtomicBool,
    rx_wake_write: Mutex<Option<OwnedFd>>,
    rx_thread: Mutex<Option<JoinHandle<()>>>,
}

impl IpcDisplaySink {
    /// Attaches `IpcDisplaySink` to an already-connected `SOCK_SEQPACKET` FD, sends `MSG_HELLO`,
    /// spawns the RX pump, and waits up to `handshake_timeout` (when `Some`) for `HELLO_ACK`.
    #[allow(clippy::too_many_arguments)]
    pub fn from_connected_fd_with_timeout(
        sock: OwnedFd,
        child: Option<Child>,
        vm_id: u64,
        generation: u64,
        mode: DisplayMode,
        hello_flags: u32,
        resize_debounce: Duration,
        handshake_timeout: Option<Duration>,
    ) -> Result<Arc<Self>, String> {
        let validated =
            DisplayMode::new(mode.width, mode.height, mode.scale_factor, mode.refresh_hz)?;
        let input_queue = Arc::new(WebInputQueue::new(2048));
        let sink = Arc::new(Self {
            tx_mu: Mutex::new(()),
            inner: Mutex::new(SinkRuntimeState {
                sock: Some(Arc::new(sock)),
                child,
                vm_id,
                generation,
                quiesced: false,
                connected: handshake_timeout.is_none(),
                unconfirmed_dmabuf_release: false,
                sink_caps: KDSP_CAP_SHM,
                dmabuf_formats_mask: 0,
                mode: validated,
                committed_fb_size: (validated.width, validated.height),
                requested_mode: None,
                active_output: None,
                shm_slots: [None, None, None],
                next_shm_slot: 0,
                dmabuf_slots: HashMap::new(),
                dirty_tracker: DirtyRectTracker::default(),
                row_scratch: Vec::new(),
            }),
            slot_cv: Condvar::new(),
            quiesce_state: (
                Mutex::new(QuiesceWaitState {
                    last_acked_seq: 0,
                    last_status: 0,
                    last_released_slots: 0,
                    disconnected: false,
                }),
                Condvar::new(),
            ),
            handshake_state: (
                Mutex::new(HandshakeWaitState {
                    acked: handshake_timeout.is_none(),
                    abi_mismatch: None,
                    disconnected: false,
                }),
                Condvar::new(),
            ),
            input_fenced: AtomicBool::new(false),
            input_dispatch_mu: Mutex::new(()),
            mailbox: Mutex::new(None),
            input_queue,
            input_bridge: Mutex::new(None),
            resize_cb: Mutex::new(None),
            resize_debounce,
            frame_seq: AtomicU64::new(0),
            quiesce_seq: AtomicU64::new(0),
            stale_epoch_drops: AtomicU64::new(0),
            released_frames: AtomicU64::new(0),
            coalesced_frames: AtomicU64::new(0),
            dmabuf_fallbacks: AtomicU64::new(0),
            shutdown: AtomicBool::new(false),
            rx_wake_write: Mutex::new(None),
            rx_thread: Mutex::new(None),
        });

        let send_deadline = Instant::now() + handshake_timeout.unwrap_or(DEFAULT_HANDSHAKE_TIMEOUT);
        if let Err(e) = sink.send_hello(hello_flags, send_deadline) {
            sink.shutdown();
            return Err(e);
        }
        if let Err(e) = sink.start_rx_thread() {
            sink.shutdown();
            return Err(e);
        }
        if let Some(timeout) = handshake_timeout {
            if let Err(e) = sink.wait_for_hello_ack(timeout) {
                sink.shutdown();
                return Err(e);
            }
        }
        Ok(sink)
    }

    /// Attaches `IpcDisplaySink` to an already-connected FD and awaits `HELLO_ACK`.
    #[allow(dead_code)]
    pub fn from_connected_fd(
        sock: OwnedFd,
        child: Option<Child>,
        vm_id: u64,
        generation: u64,
        mode: DisplayMode,
        hello_flags: u32,
        resize_debounce: Duration,
    ) -> Result<Arc<Self>, String> {
        Self::from_connected_fd_with_timeout(
            sock,
            child,
            vm_id,
            generation,
            mode,
            hello_flags,
            resize_debounce,
            Some(DEFAULT_HANDSHAKE_TIMEOUT),
        )
    }

    /// Connects to an external pre-launched display sink listening on `path` (`--display-ipc`),
    /// verifying same-UID peer credentials and awaiting `HELLO_ACK`.
    #[allow(dead_code)]
    pub fn connect_unix(
        path: &Path,
        vm_id: u64,
        generation: u64,
        mode: DisplayMode,
        hello_flags: u32,
    ) -> Result<Arc<Self>, String> {
        let sock = connect_ipc_socket(path)?;
        Self::from_connected_fd_with_timeout(
            sock,
            None,
            vm_id,
            generation,
            mode,
            hello_flags | KDSP_HELLO_FLAG_SHM_CAP | KDSP_HELLO_FLAG_DMABUF_CAP,
            DEFAULT_RESIZE_DEBOUNCE,
            Some(DEFAULT_HANDSHAKE_TIMEOUT),
        )
    }

    /// Spawns `kido-wl-sink` over a private `AF_UNIX SOCK_SEQPACKET` socketpair with
    /// strict env allowlisting, clean signal mask reset, `PR_SET_PDEATHSIG(SIGKILL)`,
    /// and synchronous `HELLO_ACK` verification.
    #[allow(dead_code)]
    pub fn spawn_wayland_sink(
        cfg: &WaylandSinkLaunchConfig,
        vm_id: u64,
        generation: u64,
    ) -> Result<Arc<Self>, String> {
        let bin = resolve_wl_sink_binary(cfg.sink_binary.as_deref())?;
        let (parent_fd, child_fd) =
            create_ipc_socketpair().map_err(|e| format!("create display IPC socketpair: {e}"))?;
        let mut child_fd = child_fd;
        if child_fd.as_raw_fd() < 3 {
            let moved = unsafe { libc::fcntl(child_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
            if moved < 0 {
                return Err(format!(
                    "relocate kido-wl-sink ipc fd: {}",
                    io::Error::last_os_error()
                ));
            }
            child_fd = unsafe { OwnedFd::from_raw_fd(moved) };
        }
        let child_fd_raw = child_fd.as_raw_fd();

        let mut cmd = Command::new(&bin);
        apply_wl_sink_env(&mut cmd);
        cmd.stdin(Stdio::null());
        cmd.args(["--ipc-fd", &child_fd_raw.to_string()]);
        cmd.args(["--title", &cfg.title]);
        cmd.args(["--size", &format!("{}x{}", cfg.mode.width, cfg.mode.height)]);
        if let Some(ref output) = cfg.output_name {
            cmd.args(["--output", output]);
        }
        if cfg.fullscreen {
            cmd.arg("--fullscreen");
        }
        if cfg.coherence_alpha {
            cmd.arg("--coherence-alpha");
        }
        if let Some(ref chord) = cfg.escape_chord {
            cmd.args(["--escape-chord", chord]);
        }

        #[cfg(target_os = "linux")]
        let parent_pid = unsafe { libc::getpid() };

        unsafe {
            cmd.pre_exec(move || {
                // Unblock all signals inherited from VMM signalfd mask and reset SIGPIPE
                // so SIGINT/SIGTERM cleanly reach kido-wl-sink.
                let mut empty: libc::sigset_t = std::mem::zeroed();
                if libc::sigemptyset(&mut empty) == 0 {
                    let _ = libc::pthread_sigmask(
                        libc::SIG_SETMASK,
                        &empty,
                        std::ptr::null_mut(),
                    );
                }
                libc::signal(libc::SIGPIPE, libc::SIG_DFL);

                #[cfg(target_os = "linux")]
                {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::getppid() != parent_pid {
                        libc::_exit(127);
                    }
                }
                let flags = libc::fcntl(child_fd_raw, libc::F_GETFD);
                if flags < 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::fcntl(child_fd_raw, libc::F_SETFD, flags & !libc::FD_CLOEXEC) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let child = cmd
            .spawn()
            .map_err(|e| format!("spawn '{}': {e}", bin.display()))?;
        drop(child_fd);

        let mut hello_flags = KDSP_HELLO_FLAG_SHM_CAP | KDSP_HELLO_FLAG_DMABUF_CAP;
        if cfg.fullscreen {
            hello_flags |= KDSP_HELLO_FLAG_FULLSCREEN;
        }
        if cfg.coherence_alpha {
            hello_flags |= KDSP_HELLO_FLAG_COHERENCE_ALPHA;
        }

        Self::from_connected_fd_with_timeout(
            parent_fd,
            Some(child),
            vm_id,
            generation,
            cfg.mode,
            hello_flags,
            DEFAULT_RESIZE_DEBOUNCE,
            Some(DEFAULT_HANDSHAKE_TIMEOUT),
        )
    }

    #[allow(dead_code)]
    pub fn bind_virtio_inputs(
        &self,
        keyboard: Option<Arc<VirtioInput>>,
        tablet: Option<Arc<VirtioInput>>,
        mouse: Option<Arc<VirtioInput>>,
    ) {
        let bridge = IpcInputBridge::new(keyboard, tablet, mouse, Arc::clone(&self.input_queue));
        *self.input_bridge.lock().unwrap() = Some(bridge);
    }

    #[allow(dead_code)]
    pub fn set_resize_callback(&self, cb: ResizeCallback) {
        *self.resize_cb.lock().unwrap() = Some(cb);
    }

    #[allow(dead_code)]
    pub fn epoch(&self) -> (u64, u64) {
        let st = self.inner.lock().unwrap();
        (st.vm_id, st.generation)
    }

    #[allow(dead_code)]
    pub fn is_connected(&self) -> bool {
        self.inner.lock().unwrap().connected
    }

    #[allow(dead_code)]
    pub fn is_quiesced(&self) -> bool {
        self.inner.lock().unwrap().quiesced
    }

    #[allow(dead_code)]
    pub fn sink_caps(&self) -> u32 {
        self.inner.lock().unwrap().sink_caps
    }

    #[allow(dead_code)]
    pub fn committed_fb_size(&self) -> (u32, u32) {
        self.inner.lock().unwrap().committed_fb_size
    }

    #[allow(dead_code)]
    pub fn requested_mode(&self) -> Option<DisplayMode> {
        self.inner.lock().unwrap().requested_mode
    }

    #[allow(dead_code)]
    pub fn stale_epoch_drops(&self) -> u64 {
        self.stale_epoch_drops.load(Ordering::Acquire)
    }

    #[allow(dead_code)]
    pub fn released_frames(&self) -> u64 {
        self.released_frames.load(Ordering::Acquire)
    }

    #[allow(dead_code)]
    pub fn coalesced_frames(&self) -> u64 {
        self.coalesced_frames.load(Ordering::Acquire)
    }

    #[allow(dead_code)]
    pub fn dmabuf_fallbacks(&self) -> u64 {
        self.dmabuf_fallbacks.load(Ordering::Acquire)
    }

    #[allow(dead_code)]
    pub fn active_output(&self) -> Option<OutputInfoPayload> {
        self.inner.lock().unwrap().active_output.clone()
    }

    /// Registers a host-owned exportable DMA-BUF slot (`DRM_FORMAT_XRGB8888` or
    /// `DRM_FORMAT_ARGB8888`) with the external sink via `SCM_RIGHTS`.
    #[allow(clippy::too_many_arguments, dead_code)]
    pub fn register_host_dmabuf_slot(
        &self,
        slot_id: u32,
        fd: RawFd,
        width: u32,
        height: u32,
        stride: u32,
        offset: u32,
        drm_fourcc: u32,
        modifier: u64,
        flags: u32,
    ) -> Result<(), String> {
        if fd < 0 {
            return Err("invalid negative DMA-BUF fd".to_string());
        }
        if drm_fourcc != DRM_FORMAT_XRGB8888 && drm_fourcc != DRM_FORMAT_ARGB8888 {
            return Err(format!(
                "unsupported DMA-BUF fourcc {drm_fourcc:#010x} (expected XR24 or AR24)"
            ));
        }
        if !(MIN_DISPLAY_DIM..=MAX_DISPLAY_DIM).contains(&width)
            || !(MIN_DISPLAY_DIM..=MAX_DISPLAY_DIM).contains(&height)
        {
            return Err(format!("invalid DMA-BUF dimensions {width}x{height}"));
        }
        if stride < width.saturating_mul(4) {
            return Err(format!(
                "invalid DMA-BUF stride {stride} for width {width}"
            ));
        }

        let _tx = self.tx_mu.lock().unwrap();
        self.register_host_dmabuf_slot_locked(
            slot_id, fd, width, height, stride, offset, drm_fourcc, modifier, flags,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn register_host_dmabuf_slot_locked(
        &self,
        slot_id: u32,
        fd: RawFd,
        width: u32,
        height: u32,
        stride: u32,
        offset: u32,
        drm_fourcc: u32,
        modifier: u64,
        flags: u32,
    ) -> Result<(), String> {
        let (sock, vm_id, cur_gen) = {
            let st = self.inner.lock().unwrap();
            if st.quiesced {
                return Err("EBUSY: display sink is quiesced for snapshot".to_string());
            }
            let sock = st
                .sock
                .as_ref()
                .filter(|_| st.connected)
                .cloned()
                .ok_or_else(|| "display sink is disconnected".to_string())?;
            if let Some(existing) = st.dmabuf_slots.get(&slot_id) {
                if existing.in_flight {
                    return Err(format!(
                        "EBUSY: DMA-BUF slot {slot_id} is still in flight with compositor"
                    ));
                }
            } else if st.dmabuf_slots.len() >= MAX_DMABUF_SLOTS {
                return Err(format!(
                    "DMA-BUF swapchain slot limit ({MAX_DMABUF_SLOTS}) reached"
                ));
            }
            (sock, st.vm_id, st.generation)
        };

        let payload = RegisterDmabufSlotPayload {
            slot_id,
            width,
            height,
            stride,
            offset,
            drm_fourcc,
            modifier,
            dmabuf_flags: flags,
        };
        let bytes = payload.encode();
        let hdr = DisplayIpcHeader::new(
            KDSP_MSG_REGISTER_DMABUF_SLOT,
            bytes.len() as u32,
            vm_id,
            cur_gen,
        );
        let sent = send_kdsp_packet_nonblock(sock.as_raw_fd(), &hdr, &bytes, &[fd])
            .map_err(|e| format!("send REGISTER_DMABUF_SLOT: {e}"))?;
        if !sent {
            return Err("EBUSY: display IPC socket full registering DMA-BUF slot".to_string());
        }

        let mut st = self.inner.lock().unwrap();
        if st.quiesced || st.generation != cur_gen {
            return Err("EBUSY: display sink quiesced during DMA-BUF registration".to_string());
        }
        st.dmabuf_slots.insert(
            slot_id,
            DmabufSlotState {
                width,
                height,
                stride,
                drm_fourcc,
                registered_gen: cur_gen,
                in_flight: false,
                last_seq: 0,
            },
        );
        Ok(())
    }

    /// Presents a previously registered host-owned DMA-BUF swapchain slot with optional
    /// acquire `sync_file` FD (`SCM_RIGHTS`). Refuses to overwrite an `in_flight` slot.
    #[allow(dead_code)]
    pub fn present_dmabuf_slot(
        &self,
        slot_id: u32,
        damage: DamageRect,
        acquire_fence_fd: Option<RawFd>,
    ) -> Result<u64, String> {
        if let Some(afd) = acquire_fence_fd {
            if afd < 0 {
                return Err("invalid negative acquire fence fd".to_string());
            }
        }

        let _tx = self.tx_mu.lock().unwrap();
        self.present_dmabuf_slot_locked(slot_id, damage, acquire_fence_fd)
    }

    fn present_dmabuf_slot_locked(
        &self,
        slot_id: u32,
        damage: DamageRect,
        acquire_fence_fd: Option<RawFd>,
    ) -> Result<u64, String> {
        let seq = self.frame_seq.fetch_add(1, Ordering::AcqRel) + 1;
        let (sock, vm_id, cur_gen, payload) = {
            let mut st = self.inner.lock().unwrap();
            if st.quiesced {
                return Err("EBUSY: display sink is quiesced for snapshot".to_string());
            }
            let sock = st
                .sock
                .as_ref()
                .filter(|_| st.connected)
                .cloned()
                .ok_or_else(|| "display sink is disconnected".to_string())?;
            let cur_gen = st.generation;
            let vm_id = st.vm_id;
            let scale_120 = st.mode.scale_120();

            let slot = st
                .dmabuf_slots
                .get_mut(&slot_id)
                .filter(|s| s.registered_gen == cur_gen)
                .ok_or_else(|| format!("unregistered DMA-BUF slot {slot_id}"))?;
            if slot.in_flight {
                return Err(format!(
                    "EBUSY: DMA-BUF slot {slot_id} is still in flight with compositor"
                ));
            }
            let mut flags = KDSP_PRESENT_FLAG_DMABUF;
            if slot.drm_fourcc == DRM_FORMAT_ARGB8888 {
                flags |= KDSP_PRESENT_FLAG_ALPHA;
            } else {
                flags |= KDSP_PRESENT_FLAG_OPAQUE;
            }
            if acquire_fence_fd.is_some() {
                flags |= KDSP_PRESENT_FLAG_HAS_ACQUIRE_FENCE;
            }
            let payload = PresentPayload {
                slot_id,
                present_flags: flags,
                frame_seq: seq,
                width: slot.width,
                height: slot.height,
                stride: slot.stride,
                drm_fourcc: slot.drm_fourcc,
                damage,
                scale_120,
            };
            slot.in_flight = true;
            slot.last_seq = seq;
            (sock, vm_id, cur_gen, payload)
        };

        let bytes = payload.encode();
        let hdr = DisplayIpcHeader::new(KDSP_MSG_PRESENT, bytes.len() as u32, vm_id, cur_gen);
        let fds_arr: [RawFd; 1];
        let fds: &[RawFd] = if let Some(afd) = acquire_fence_fd {
            fds_arr = [afd];
            &fds_arr
        } else {
            &[]
        };

        match send_kdsp_packet_nonblock(sock.as_raw_fd(), &hdr, &bytes, fds) {
            Ok(true) => {
                let mut st = self.inner.lock().unwrap();
                st.committed_fb_size = (payload.width, payload.height);
                Ok(seq)
            }
            Ok(false) => {
                let mut st = self.inner.lock().unwrap();
                if let Some(slot) = st.dmabuf_slots.get_mut(&slot_id) {
                    if slot.last_seq == seq {
                        slot.in_flight = false;
                    }
                }
                Err("EBUSY: display IPC socket full sending DMA-BUF present".to_string())
            }
            Err(e) => {
                let mut st = self.inner.lock().unwrap();
                if let Some(slot) = st.dmabuf_slots.get_mut(&slot_id) {
                    if slot.last_seq == seq {
                        slot.in_flight = false;
                    }
                }
                Err(format!("send PRESENT(dmabuf): {e}"))
            }
        }
    }

    /// Rebinds this sink on `--restore` / fork: bumps `(new_vm_id, new_generation)`,
    /// drops the stale parent connection locally WITHOUT transmitting anything onto the
    /// inherited parent socket (so the parent VM's sink is untouched), clears queued input,
    /// releases held keys/buttons, and optionally connects to a fresh sink FD.
    #[allow(dead_code)]
    pub fn rebind_connection(
        self: &Arc<Self>,
        new_vm_id: u64,
        new_generation: u64,
        new_sock: Option<OwnedFd>,
        hello_flags: u32,
        handshake_timeout: Option<Duration>,
    ) -> Result<(), String> {
        self.stop_rx_thread();
        self.input_fenced.store(false, Ordering::Release);
        self.input_queue.clear();
        if let Some(ref bridge) = *self.input_bridge.lock().unwrap() {
            bridge.release_all_held();
        }
        {
            let _tx = self.tx_mu.lock().unwrap();
            let mut st = self.inner.lock().unwrap();
            st.sock = new_sock.map(Arc::new);
            st.child = None;
            st.vm_id = new_vm_id;
            st.generation = new_generation;
            st.quiesced = false;
            st.connected = st.sock.is_some() && handshake_timeout.is_none();
            st.unconfirmed_dmabuf_release = false;
            st.sink_caps = KDSP_CAP_SHM;
            st.dmabuf_formats_mask = 0;
            st.shm_slots = [None, None, None];
            st.dmabuf_slots.clear();
            st.dirty_tracker.reset();
            st.active_output = None;
        }
        let has_sock = self.inner.lock().unwrap().sock.is_some();
        {
            let (lock, cv) = &self.quiesce_state;
            let mut qs = lock.lock().unwrap();
            qs.disconnected = !has_sock;
            cv.notify_all();
        }
        {
            let (lock, cv) = &self.handshake_state;
            let mut hs = lock.lock().unwrap();
            hs.acked = !has_sock || handshake_timeout.is_none();
            hs.abi_mismatch = None;
            hs.disconnected = !has_sock;
            cv.notify_all();
        }
        if let Some(ref mb) = *self.mailbox.lock().unwrap() {
            mb.set_video_viewers(u32::from(self.is_connected()));
        }
        if has_sock {
            let send_deadline =
                Instant::now() + handshake_timeout.unwrap_or(DEFAULT_HANDSHAKE_TIMEOUT);
            self.send_hello(hello_flags, send_deadline)?;
            self.start_rx_thread()?;
            if let Some(timeout) = handshake_timeout {
                self.wait_for_hello_ack(timeout)?;
            }
        }
        Ok(())
    }

    /// Cleanly shuts down the display sink and reaps any spawned `kido-wl-sink` child process.
    pub fn shutdown(&self) {
        if self.shutdown.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(ref mb) = *self.mailbox.lock().unwrap() {
            mb.set_video_viewers(0);
        }
        let shutdown_send = {
            let st = self.inner.lock().unwrap();
            st.sock
                .clone()
                .map(|s| (s, st.vm_id, st.generation))
        };
        if let Some((sock, vm_id, generation)) = shutdown_send {
            if let Ok(_tx) = self.tx_mu.try_lock() {
                let payload = [0u8; 8];
                let hdr = DisplayIpcHeader::new(
                    KDSP_MSG_SHUTDOWN,
                    payload.len() as u32,
                    vm_id,
                    generation,
                );
                let _ = send_kdsp_packet_bounded(
                    sock.as_raw_fd(),
                    &hdr,
                    &payload,
                    &[],
                    Instant::now() + SHUTDOWN_SEND_TIMEOUT,
                );
            }
        }
        self.stop_rx_thread();
        let child = {
            let mut st = self.inner.lock().unwrap();
            st.connected = false;
            st.sock = None;
            st.shm_slots = [None, None, None];
            st.dmabuf_slots.clear();
            st.child.take()
        };
        if let Some(mut c) = child {
            let deadline = Instant::now() + Duration::from_millis(300);
            loop {
                match c.try_wait() {
                    Ok(Some(_)) | Err(_) => break,
                    Ok(None) if Instant::now() >= deadline => {
                        let _ = c.kill();
                        let _ = c.wait();
                        break;
                    }
                    Ok(None) => thread::sleep(Duration::from_millis(5)),
                }
            }
        }
        if !self.input_fenced.load(Ordering::Acquire) {
            if let Some(ref bridge) = *self.input_bridge.lock().unwrap() {
                bridge.release_all_held();
            }
        }
    }

    fn send_hello(&self, hello_flags: u32, deadline: Instant) -> Result<(), String> {
        let _tx = self.tx_mu.lock().unwrap();
        let (sock, vm_id, generation, mode) = {
            let st = self.inner.lock().unwrap();
            let sock = st
                .sock
                .clone()
                .ok_or_else(|| "display sink socket missing".to_string())?;
            (sock, st.vm_id, st.generation, st.mode)
        };
        let payload = HelloPayload {
            width: mode.width,
            height: mode.height,
            scale_120: mode.scale_120(),
            refresh_hz: mode.refresh_hz,
            hello_flags,
        };
        let bytes = payload.encode();
        let hdr = DisplayIpcHeader::new(KDSP_MSG_HELLO, bytes.len() as u32, vm_id, generation);
        send_kdsp_packet_bounded(sock.as_raw_fd(), &hdr, &bytes, &[], deadline)
            .map_err(|e| format!("send HELLO: {e}"))
    }

    fn wait_for_hello_ack(&self, timeout: Duration) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        let (lock, cv) = &self.handshake_state;
        let mut hs = lock.lock().unwrap();
        while !hs.acked && hs.abi_mismatch.is_none() && !hs.disconnected {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(format!(
                    "display sink timed out waiting for HELLO_ACK after {}ms",
                    timeout.as_millis()
                ));
            }
            let step = rem.min(Duration::from_millis(50));
            let (guard, _) = cv.wait_timeout(hs, step).unwrap();
            hs = guard;
            if !hs.acked && !hs.disconnected {
                // Detect early child crash (e.g. missing WAYLAND_DISPLAY) immediately.
                drop(hs);
                let exited = {
                    let mut st = self.inner.lock().unwrap();
                    match st.child.as_mut().map(Child::try_wait) {
                        Some(Ok(Some(status))) => Some(status),
                        _ => None,
                    }
                };
                if let Some(status) = exited {
                    return Err(format!(
                        "display sink process exited before HELLO_ACK ({status})"
                    ));
                }
                hs = lock.lock().unwrap();
            }
        }
        if let Some(ver) = hs.abi_mismatch {
            return Err(format!(
                "display sink ABI version mismatch (got {ver}, expected {KDSP_ABI_VERSION})"
            ));
        }
        if !hs.acked || hs.disconnected {
            drop(hs);
            let status_note = {
                let mut st = self.inner.lock().unwrap();
                match st.child.as_mut().map(Child::try_wait) {
                    Some(Ok(Some(status))) => format!(" ({status})"),
                    _ => String::new(),
                }
            };
            return Err(format!(
                "display sink disconnected before HELLO_ACK{status_note}"
            ));
        }
        drop(hs);

        let (connected, active) = {
            let st = self.inner.lock().unwrap();
            (st.connected, st.connected && !st.quiesced)
        };
        if !connected {
            return Err("display sink disconnected immediately after HELLO_ACK".to_string());
        }
        if let Some(ref mb) = *self.mailbox.lock().unwrap() {
            mb.set_video_viewers(u32::from(active));
        }
        Ok(())
    }

    fn start_rx_thread(self: &Arc<Self>) -> Result<(), String> {
        let (wake_r, wake_w) = create_wake_pipe()?;
        let sock = {
            let st = self.inner.lock().unwrap();
            st.sock
                .clone()
                .ok_or_else(|| "display sink socket missing".to_string())?
        };
        *self.rx_wake_write.lock().unwrap() = Some(wake_w);
        // Hold Weak<Self> so dropping the last strong Arc runs Drop::drop cleanly.
        let sink_weak = Arc::downgrade(self);
        let handle = thread::Builder::new()
            .name("kido-disp-ipc-rx".to_string())
            .spawn(move || {
                rx_loop(sink_weak, sock, wake_r);
            })
            .map_err(|e| format!("spawn display IPC rx thread: {e}"))?;
        *self.rx_thread.lock().unwrap() = Some(handle);
        Ok(())
    }

    fn stop_rx_thread(&self) {
        if let Some(wake_w) = self.rx_wake_write.lock().unwrap().take() {
            let b = [1u8];
            unsafe {
                let _ = libc::write(wake_w.as_raw_fd(), b.as_ptr().cast(), 1);
            }
            drop(wake_w);
        }
        if let Some(h) = self.rx_thread.lock().unwrap().take() {
            if h.thread().id() != thread::current().id() {
                let _ = h.join();
            }
        }
    }

    fn mark_disconnected(&self) {
        {
            let mut st = self.inner.lock().unwrap();
            st.connected = false;
            if !st.dmabuf_slots.is_empty() {
                st.unconfirmed_dmabuf_release = true;
            }
            for s in st.shm_slots.iter_mut().flatten() {
                s.in_flight = false;
            }
            for s in st.dmabuf_slots.values_mut() {
                s.in_flight = false;
            }
            // Reap already-exited child promptly so no zombie lingers until VM exit.
            if let Some(ref mut c) = st.child {
                if let Ok(Some(_)) = c.try_wait() {
                    st.child = None;
                }
            }
            self.slot_cv.notify_all();
        }
        {
            let (lock, cv) = &self.quiesce_state;
            let mut qs = lock.lock().unwrap();
            qs.disconnected = true;
            cv.notify_all();
        }
        {
            let (lock, cv) = &self.handshake_state;
            let mut hs = lock.lock().unwrap();
            hs.disconnected = true;
            cv.notify_all();
        }
        if let Some(ref mb) = *self.mailbox.lock().unwrap() {
            mb.set_video_viewers(0);
        }
        // Respect snapshot input fence so a disconnect mid-snapshot never mutates guest RAM.
        let _guard = self.input_dispatch_mu.lock().unwrap();
        if !self.input_fenced.load(Ordering::Acquire) {
            if let Some(ref bridge) = *self.input_bridge.lock().unwrap() {
                bridge.release_all_held();
            }
        }
    }

    fn handle_rx_packet(
        &self,
        hdr: &DisplayIpcHeader,
        payload: &[u8],
        debouncer: &mut ResizeDebouncer,
    ) {
        let (expected_vm_id, expected_gen, fb_w, fb_h) = {
            let st = self.inner.lock().unwrap();
            (
                st.vm_id,
                st.generation,
                st.committed_fb_size.0,
                st.committed_fb_size.1,
            )
        };
        if hdr.vm_id != expected_vm_id || hdr.generation != expected_gen {
            self.stale_epoch_drops.fetch_add(1, Ordering::Relaxed);
            return;
        }

        match hdr.msg_type {
            KDSP_MSG_HELLO_ACK => {
                if let Ok(ack) = HelloAckPayload::decode(payload) {
                    if ack.abi_version == KDSP_ABI_VERSION {
                        {
                            let mut st = self.inner.lock().unwrap();
                            st.sink_caps = ack.cap_flags;
                            st.dmabuf_formats_mask = ack.dmabuf_formats_mask;
                            st.connected = true;
                            if ack.width >= MIN_DISPLAY_DIM && ack.height >= MIN_DISPLAY_DIM {
                                let scale = (ack.scale_120.max(30) as f32) / 120.0;
                                let hz = if ack.refresh_hz == 0 {
                                    DEFAULT_DISPLAY_REFRESH_HZ
                                } else {
                                    ack.refresh_hz
                                };
                                if let Ok(m) = DisplayMode::new(ack.width, ack.height, scale, hz) {
                                    if m != st.mode {
                                        st.requested_mode = Some(m);
                                    }
                                }
                            }
                        }
                        let (lock, cv) = &self.handshake_state;
                        let mut hs = lock.lock().unwrap();
                        hs.acked = true;
                        cv.notify_all();
                    } else {
                        let (lock, cv) = &self.handshake_state;
                        let mut hs = lock.lock().unwrap();
                        hs.abi_mismatch = Some(ack.abi_version);
                        cv.notify_all();
                    }
                }
            }
            KDSP_MSG_FRAME_RELEASE => {
                if let Ok(rel) = FrameReleasePayload::decode(payload) {
                    let mut st = self.inner.lock().unwrap();
                    if (rel.slot_id as usize) < SHM_STAGING_SLOTS {
                        if let Some(ref mut s) = st.shm_slots[rel.slot_id as usize] {
                            if rel.frame_seq != 0 && rel.frame_seq == s.last_seq {
                                s.in_flight = false;
                            }
                        }
                    } else if let Some(ds) = st.dmabuf_slots.get_mut(&rel.slot_id) {
                        let fourcc = ds.drm_fourcc;
                        if rel.frame_seq != 0 && rel.frame_seq == ds.last_seq {
                            ds.in_flight = false;
                            if (rel.release_flags & KDSP_RELEASE_FLAG_FALLBACK) != 0 {
                                if fourcc == DRM_FORMAT_ARGB8888 {
                                    st.sink_caps &= !KDSP_CAP_DMABUF_ARGB8888;
                                } else if fourcc == DRM_FORMAT_XRGB8888 {
                                    st.sink_caps &= !KDSP_CAP_DMABUF_XRGB8888;
                                }
                                self.dmabuf_fallbacks.fetch_add(1, Ordering::AcqRel);
                            }
                        }
                    }
                    self.released_frames.fetch_add(1, Ordering::AcqRel);
                    self.slot_cv.notify_all();
                }
            }
            KDSP_MSG_QUIESCE_ACK => {
                if let Ok(ack) = QuiesceAckPayload::decode(payload) {
                    let (lock, cv) = &self.quiesce_state;
                    let mut qs = lock.lock().unwrap();
                    if ack.quiesce_seq >= qs.last_acked_seq {
                        qs.last_acked_seq = ack.quiesce_seq;
                        qs.last_status = ack.status;
                        qs.last_released_slots = ack.released_slots;
                    }
                    cv.notify_all();
                }
            }
            KDSP_MSG_RESIZE_REQUEST => {
                if let Ok(req) = ModePayload::decode(payload) {
                    let scale = if req.scale_120 == 0 {
                        1.0
                    } else {
                        (req.scale_120 as f32) / 120.0
                    };
                    if let Ok(mode) = DisplayMode::new(req.width, req.height, scale, req.refresh_hz)
                    {
                        debouncer.record(mode, Instant::now());
                    }
                }
            }
            KDSP_MSG_INPUT_EVENT => {
                if let Ok(ev) = DisplayInputPayload::decode(payload) {
                    let _guard = self.input_dispatch_mu.lock().unwrap();
                    if self.input_fenced.load(Ordering::Acquire) {
                        return;
                    }
                    if let Some(bridge) = self.input_bridge.lock().unwrap().clone() {
                        bridge.dispatch(ev, fb_w, fb_h);
                    } else {
                        let fallback =
                            IpcInputBridge::new(None, None, None, Arc::clone(&self.input_queue));
                        fallback.dispatch(ev, fb_w, fb_h);
                    }
                }
            }
            KDSP_MSG_OUTPUT_INFO => {
                if let Ok(info) = OutputInfoPayload::decode(payload) {
                    self.inner.lock().unwrap().active_output = Some(info);
                }
            }
            _ => {}
        }
    }

    fn apply_debounced_resize(&self, mode: DisplayMode) {
        {
            let mut st = self.inner.lock().unwrap();
            // Record requested viewport mode separately from committed_fb_size so pointer
            // coordinate normalization stays exact until the guest accepts the new mode.
            st.requested_mode = Some(mode);
        }
        if let Some(cb) = self.resize_cb.lock().unwrap().clone() {
            cb(mode);
        }
    }
}

fn rx_loop(sink_weak: Weak<IpcDisplaySink>, sock: Arc<OwnedFd>, wake_r: OwnedFd) {
    let debounce = match sink_weak.upgrade() {
        Some(s) => s.resize_debounce,
        None => return,
    };
    let mut debouncer = ResizeDebouncer::new(debounce);
    let sock_fd = sock.as_raw_fd();
    let mut pfds = [
        libc::pollfd {
            fd: sock_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: wake_r.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];

    loop {
        let Some(sink) = sink_weak.upgrade() else {
            break;
        };
        let now = Instant::now();
        if let Some(mode) = debouncer.poll_ready(now) {
            sink.apply_debounced_resize(mode);
        }
        let timeout_ms = match debouncer.time_until_ready(Instant::now()) {
            Some(rem) => rem.as_millis().clamp(1, 50) as libc::c_int,
            None => 50,
        };
        drop(sink);

        pfds[0].revents = 0;
        pfds[1].revents = 0;
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if (pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
            break;
        }
        let Some(sink) = sink_weak.upgrade() else {
            break;
        };
        if (pfds[0].revents & libc::POLLIN) != 0 {
            match recv_kdsp_packet(sock_fd) {
                Ok(Some((hdr, payload, _fds))) => {
                    sink.handle_rx_packet(&hdr, &payload, &mut debouncer);
                }
                Ok(None) | Err(_) => {
                    sink.mark_disconnected();
                    break;
                }
            }
        } else if (pfds[0].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
            sink.mark_disconnected();
            break;
        }
    }
    drop(wake_r);
}

impl Drop for IpcDisplaySink {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn find_free_shm_slot(st: &SinkRuntimeState) -> Option<usize> {
    let start = st.next_shm_slot % SHM_STAGING_SLOTS;
    for offset in 0..SHM_STAGING_SLOTS {
        let idx = (start + offset) % SHM_STAGING_SLOTS;
        let busy = st.shm_slots[idx].as_ref().is_some_and(|s| s.in_flight);
        if !busy {
            return Some(idx);
        }
    }
    None
}

impl DisplaySink for IpcDisplaySink {
    fn capabilities(&self) -> DisplayCapabilities {
        let caps = self.inner.lock().unwrap().sink_caps;
        let supports_dmabuf =
            (caps & (KDSP_CAP_DMABUF_XRGB8888 | KDSP_CAP_DMABUF_ARGB8888)) != 0;
        DisplayCapabilities {
            supports_shm: true,
            supports_dmabuf,
            supports_iosurface: false,
            supports_input: true,
            supports_mode_switch: true,
            max_width: MAX_DISPLAY_DIM,
            max_height: MAX_DISPLAY_DIM,
        }
    }

    fn mode(&self) -> DisplayMode {
        self.inner.lock().unwrap().mode
    }

    fn set_mode(&self, mode: DisplayMode) -> Result<(), String> {
        let validated =
            DisplayMode::new(mode.width, mode.height, mode.scale_factor, mode.refresh_hz)?;
        let _tx = self.tx_mu.lock().unwrap();
        let send_info = {
            let mut guard = self.inner.lock().unwrap();
            guard.mode = validated;
            guard.committed_fb_size = (validated.width, validated.height);
            guard
                .sock
                .as_ref()
                .filter(|_| guard.connected && !guard.quiesced)
                .map(|s| (Arc::clone(s), guard.vm_id, guard.generation))
        };
        if let Some((sock, vm_id, generation)) = send_info {
            let payload = ModePayload {
                width: validated.width,
                height: validated.height,
                scale_120: validated.scale_120(),
                refresh_hz: validated.refresh_hz,
                flags: 0,
            };
            let bytes = payload.encode();
            let hdr =
                DisplayIpcHeader::new(KDSP_MSG_SET_MODE, bytes.len() as u32, vm_id, generation);
            let _ = send_kdsp_packet_nonblock(sock.as_raw_fd(), &hdr, &bytes, &[]);
        }
        Ok(())
    }

    fn attach_mailbox(&self, mailbox: Arc<DisplayMailbox>) {
        let active = {
            let st = self.inner.lock().unwrap();
            st.connected && !st.quiesced
        };
        mailbox.set_video_viewers(u32::from(active));
        *self.mailbox.lock().unwrap() = Some(mailbox);
    }

    fn present_shm(&self, frame: ShmFrame<'_>) -> Result<u64, String> {
        if frame.pixels.is_empty() {
            return Err("empty SHM frame payload".to_string());
        }
        if !(MIN_DISPLAY_DIM..=MAX_DISPLAY_DIM).contains(&frame.width)
            || !(MIN_DISPLAY_DIM..=MAX_DISPLAY_DIM).contains(&frame.height)
        {
            return Err(format!(
                "invalid SHM frame dimensions {}x{}",
                frame.width, frame.height
            ));
        }

        // Wait up to SLOT_WAIT_TIMEOUT in a loop for a free triple-buffered SHM slot.
        // Never overwrite a compositor-owned in-flight buffer: if all slots remain busy,
        // coalesce/drop the incoming frame without mutating any slot or dirty_tracker.
        let wait_deadline = Instant::now() + SLOT_WAIT_TIMEOUT;
        let chosen = {
            let mut st = self.inner.lock().unwrap();
            loop {
                if st.quiesced {
                    return Err("EBUSY: display sink is quiesced for snapshot".to_string());
                }
                if !st.connected || st.sock.is_none() {
                    return Err("display sink is disconnected".to_string());
                }
                if let Some(idx) = find_free_shm_slot(&st) {
                    break idx;
                }
                let rem = wait_deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    self.coalesced_frames.fetch_add(1, Ordering::AcqRel);
                    return Ok(self.frame_seq.load(Ordering::Acquire));
                }
                let (guard, _) = self.slot_cv.wait_timeout(st, rem).unwrap();
                st = guard;
            }
        };

        let _tx = self.tx_mu.lock().unwrap();
        let fourcc = DRM_FORMAT_XRGB8888;
        let prepared = {
            let mut st = self.inner.lock().unwrap();
            if st.quiesced {
                return Err("EBUSY: display sink is quiesced for snapshot".to_string());
            }
            let Some(sock) = st.sock.as_ref().filter(|_| st.connected).cloned() else {
                return Err("display sink is disconnected".to_string());
            };
            // Re-verify slot is still free after acquiring tx_mu.
            let idx = if st.shm_slots[chosen]
                .as_ref()
                .is_some_and(|s| s.in_flight)
            {
                match find_free_shm_slot(&st) {
                    Some(alt) => alt,
                    None => {
                        self.coalesced_frames.fetch_add(1, Ordering::AcqRel);
                        return Ok(self.frame_seq.load(Ordering::Acquire));
                    }
                }
            } else {
                chosen
            };

            let cur_gen = st.generation;
            let vm_id = st.vm_id;
            let need_alloc = st.shm_slots[idx]
                .as_ref()
                .is_none_or(|s| !s.matches(frame.width, frame.height, fourcc));
            let need_register = if need_alloc {
                let new_slot =
                    SealedStagingSlot::create(idx as u32, frame.width, frame.height, fourcc)?;
                st.shm_slots[idx] = Some(new_slot);
                true
            } else {
                st.shm_slots[idx]
                    .as_ref()
                    .is_some_and(|s| s.registered_gen != cur_gen)
            };

            // Copy pixels into sealed host memfd and compute tight dirty rect.
            let mut row_scratch = std::mem::take(&mut st.row_scratch);
            let mut dirty_tracker = std::mem::take(&mut st.dirty_tracker);
            let copy_out = {
                let slot = st.shm_slots[idx].as_mut().unwrap();
                let stride = slot.stride as usize;
                let dst = slot.as_mut_slice();
                let copy_res = copy_frame_as_bgrx8(frame, dst, stride, &mut row_scratch);
                match copy_res {
                    Ok(()) => {
                        let dmg = dirty_tracker.diff_and_update(
                            frame.width,
                            frame.height,
                            stride,
                            dst,
                        );
                        Ok((
                            slot.slot_id,
                            slot.capacity_bytes as u64,
                            slot.stride,
                            Arc::clone(&slot.fd),
                            dmg,
                        ))
                    }
                    Err(e) => Err(e),
                }
            };
            st.row_scratch = row_scratch;
            st.dirty_tracker = dirty_tracker;

            let (slot_id, cap_bytes, stride, slot_fd, damage) = copy_out?;
            let Some(damage_rect) = damage else {
                return Ok(self.frame_seq.load(Ordering::Acquire));
            };

            let seq = self.frame_seq.fetch_add(1, Ordering::AcqRel) + 1;
            let slot = st.shm_slots[idx].as_mut().unwrap();
            slot.in_flight = true;
            slot.last_seq = seq;
            let scale_120 = st.mode.scale_120();

            (
                idx,
                sock,
                vm_id,
                cur_gen,
                need_register,
                slot_id,
                cap_bytes,
                stride,
                slot_fd,
                damage_rect,
                seq,
                scale_120,
            )
        };

        let (
            idx,
            sock,
            vm_id,
            cur_gen,
            need_register,
            slot_id,
            cap_bytes,
            stride,
            slot_fd,
            damage_rect,
            seq,
            scale_120,
        ) = prepared;

        // Perform all socket I/O with inner unlocked and MSG_DONTWAIT so a slow sink can
        // never deadlock the GPU presenter thread or rx_thread.
        let mut reg_sent = false;
        if need_register {
            let reg = RegisterShmSlotPayload {
                slot_id,
                drm_fourcc: fourcc,
                size_bytes: cap_bytes,
                cap_width: frame.width,
                cap_height: frame.height,
            };
            let bytes = reg.encode();
            let hdr = DisplayIpcHeader::new(
                KDSP_MSG_REGISTER_SHM_SLOT,
                bytes.len() as u32,
                vm_id,
                cur_gen,
            );
            match send_kdsp_packet_nonblock(sock.as_raw_fd(), &hdr, &bytes, &[slot_fd.as_raw_fd()])
            {
                Ok(true) => {
                    reg_sent = true;
                }
                Ok(false) => {
                    let mut st = self.inner.lock().unwrap();
                    if let Some(ref mut slot) = st.shm_slots[idx] {
                        if slot.last_seq == seq {
                            slot.in_flight = false;
                        }
                    }
                    st.dirty_tracker.reset();
                    self.coalesced_frames.fetch_add(1, Ordering::AcqRel);
                    return Ok(self.frame_seq.load(Ordering::Acquire));
                }
                Err(e) => {
                    let mut st = self.inner.lock().unwrap();
                    if let Some(ref mut slot) = st.shm_slots[idx] {
                        if slot.last_seq == seq {
                            slot.in_flight = false;
                        }
                    }
                    st.dirty_tracker.reset();
                    return Err(format!("send REGISTER_SHM_SLOT: {e}"));
                }
            }
        }

        let present = PresentPayload {
            slot_id,
            present_flags: KDSP_PRESENT_FLAG_SHM | KDSP_PRESENT_FLAG_OPAQUE,
            frame_seq: seq,
            width: frame.width,
            height: frame.height,
            stride,
            drm_fourcc: fourcc,
            damage: damage_rect,
            scale_120,
        };
        let bytes = present.encode();
        let hdr = DisplayIpcHeader::new(KDSP_MSG_PRESENT, bytes.len() as u32, vm_id, cur_gen);
        match send_kdsp_packet_nonblock(sock.as_raw_fd(), &hdr, &bytes, &[]) {
            Ok(true) => {
                let mut st = self.inner.lock().unwrap();
                if let Some(ref mut slot) = st.shm_slots[idx] {
                    if reg_sent {
                        slot.registered_gen = cur_gen;
                    }
                }
                st.next_shm_slot = (idx + 1) % SHM_STAGING_SLOTS;
                st.committed_fb_size = (frame.width, frame.height);
                Ok(seq)
            }
            Ok(false) => {
                let mut st = self.inner.lock().unwrap();
                if let Some(ref mut slot) = st.shm_slots[idx] {
                    if reg_sent {
                        slot.registered_gen = cur_gen;
                    }
                    if slot.last_seq == seq {
                        slot.in_flight = false;
                    }
                }
                st.dirty_tracker.reset();
                self.coalesced_frames.fetch_add(1, Ordering::AcqRel);
                Ok(self.frame_seq.load(Ordering::Acquire))
            }
            Err(e) => {
                let mut st = self.inner.lock().unwrap();
                if let Some(ref mut slot) = st.shm_slots[idx] {
                    if reg_sent {
                        slot.registered_gen = cur_gen;
                    }
                    if slot.last_seq == seq {
                        slot.in_flight = false;
                    }
                }
                st.dirty_tracker.reset();
                Err(format!("send PRESENT(shm): {e}"))
            }
        }
    }

    fn present_dmabuf(&self, frame: DmabufFrame) -> Result<u64, String> {
        if frame.fd < 0 {
            return Err("invalid negative DMA-BUF fd".to_string());
        }
        if frame.drm_fourcc != DRM_FORMAT_XRGB8888 && frame.drm_fourcc != DRM_FORMAT_ARGB8888 {
            return Err(format!(
                "unsupported DMA-BUF fourcc {:#010x} (expected XR24 or AR24)",
                frame.drm_fourcc
            ));
        }
        if !(MIN_DISPLAY_DIM..=MAX_DISPLAY_DIM).contains(&frame.width)
            || !(MIN_DISPLAY_DIM..=MAX_DISPLAY_DIM).contains(&frame.height)
        {
            return Err(format!(
                "invalid DMA-BUF dimensions {}x{}",
                frame.width, frame.height
            ));
        }
        if frame.stride < frame.width.saturating_mul(4) {
            return Err(format!(
                "invalid DMA-BUF stride {} for width {}",
                frame.stride, frame.width
            ));
        }

        let _tx = self.tx_mu.lock().unwrap();
        let slot_id = {
            let st = self.inner.lock().unwrap();
            if st.quiesced {
                return Err("EBUSY: display sink is quiesced for snapshot".to_string());
            }
            let required_cap = if frame.drm_fourcc == DRM_FORMAT_ARGB8888 {
                KDSP_CAP_DMABUF_ARGB8888
            } else {
                KDSP_CAP_DMABUF_XRGB8888
            };
            if (st.sink_caps & required_cap) == 0 {
                return Err(format!(
                    "display sink does not advertise DMA-BUF support for fourcc {:#010x}",
                    frame.drm_fourcc
                ));
            }
            let mut chosen = None;
            for offset in 0..(MAX_DMABUF_SLOTS as u32) {
                let cand = DMABUF_SLOT_BASE + offset;
                if st.dmabuf_slots.get(&cand).is_none_or(|s| !s.in_flight) {
                    chosen = Some(cand);
                    break;
                }
            }
            chosen.ok_or_else(|| {
                "EBUSY: all DMA-BUF swapchain slots are still in flight".to_string()
            })?
        };
        self.register_host_dmabuf_slot_locked(
            slot_id,
            frame.fd,
            frame.width,
            frame.height,
            frame.stride,
            0,
            frame.drm_fourcc,
            frame.modifier,
            0,
        )?;
        self.present_dmabuf_slot_locked(slot_id, DamageRect::full(frame.width, frame.height), None)
    }

    fn poll_input_wire(&self, max_events: u32, out_cap: usize) -> Option<(u32, u32, Vec<u8>)> {
        self.input_queue.poll_wire_bytes(max_events, out_cap)
    }

    fn quiesce_for_snapshot(&self, timeout: Duration) -> Result<(), String> {
        let effective_timeout = if timeout.is_zero() {
            DEFAULT_QUIESCE_TIMEOUT
        } else {
            timeout
        };
        // Compute overall deadline BEFORE taking any lock or performing any socket send.
        let deadline = Instant::now() + effective_timeout;

        if let Some(ref mb) = *self.mailbox.lock().unwrap() {
            mb.set_video_viewers(0);
        }

        // Release held guest inputs cleanly, then fence rx_thread input injection so guest
        // RAM, VirtIO used rings, and vGIC IRQs cannot be mutated during snapshot capture.
        {
            let _in_guard = self.input_dispatch_mu.lock().unwrap();
            if !self.input_fenced.load(Ordering::Acquire) {
                if let Some(ref bridge) = *self.input_bridge.lock().unwrap() {
                    bridge.release_all_held();
                }
            }
            self.input_fenced.store(true, Ordering::Release);
        }

        let target_seq = self.quiesce_seq.fetch_add(1, Ordering::AcqRel) + 1;

        // Serialize QUIESCE_REQ behind any in-progress non-blocking PRESENT via tx_mu,
        // and immediately invalidate slot registrations so post-resume PRESENT always
        // re-registers even if this quiesce later times out.
        let (send_info, had_inflight_dmabuf) = {
            let _tx = self.tx_mu.lock().unwrap();
            let (send_info, had_dmabuf) = {
                let mut st = self.inner.lock().unwrap();
                st.quiesced = true;
                let had_dmabuf = st.unconfirmed_dmabuf_release || !st.dmabuf_slots.is_empty();
                if had_dmabuf {
                    st.unconfirmed_dmabuf_release = true;
                }
                st.shm_slots = [None, None, None];
                st.dmabuf_slots.clear();
                st.dirty_tracker.reset();
                self.slot_cv.notify_all();
                let info = st
                    .sock
                    .as_ref()
                    .filter(|_| st.connected)
                    .map(|s| (Arc::clone(s), st.vm_id, st.generation));
                (info, had_dmabuf)
            };

            if let Some((ref sock, vm_id, generation)) = send_info {
                let req = QuiesceReqPayload {
                    quiesce_seq: target_seq,
                    flags: 0,
                };
                let bytes = req.encode();
                let hdr = DisplayIpcHeader::new(
                    KDSP_MSG_QUIESCE_REQ,
                    bytes.len() as u32,
                    vm_id,
                    generation,
                );
                send_kdsp_packet_bounded(sock.as_raw_fd(), &hdr, &bytes, &[], deadline)
                    .map_err(|e| format!("EBUSY: display sink QUIESCE send failed: {e}"))?;
            }
            (send_info.is_some(), had_dmabuf)
        };

        if !send_info {
            if had_inflight_dmabuf {
                return Err(
                    "EBUSY: display sink disconnected with unconfirmed in-flight DMA-BUFs"
                        .to_string(),
                );
            }
            return Ok(());
        }

        let (lock, cv) = &self.quiesce_state;
        let mut qs = lock.lock().unwrap();
        while qs.last_acked_seq < target_seq && !qs.disconnected {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(format!(
                    "EBUSY: display sink quiesce barrier seq={target_seq} timed out after {}ms",
                    effective_timeout.as_millis()
                ));
            }
            let (guard, res) = cv.wait_timeout(qs, rem).unwrap();
            qs = guard;
            if res.timed_out() && qs.last_acked_seq < target_seq && !qs.disconnected {
                return Err(format!(
                    "EBUSY: display sink quiesce barrier seq={target_seq} timed out after {}ms",
                    effective_timeout.as_millis()
                ));
            }
        }
        let ack_status = qs.last_status;
        let disconnected = qs.disconnected;
        drop(qs);

        if disconnected {
            if had_inflight_dmabuf {
                return Err(
                    "EBUSY: display sink disconnected during quiesce with unconfirmed DMA-BUFs"
                        .to_string(),
                );
            }
            return Ok(());
        }
        if ack_status != 0 {
            self.inner.lock().unwrap().unconfirmed_dmabuf_release = true;
            return Err(format!(
                "EBUSY: display sink rejected quiesce barrier with status {ack_status}"
            ));
        }
        self.inner.lock().unwrap().unconfirmed_dmabuf_release = false;
        Ok(())
    }

    fn resume_after_snapshot(&self) {
        let active = {
            let mut st = self.inner.lock().unwrap();
            st.quiesced = false;
            st.connected
        };
        self.input_fenced.store(false, Ordering::Release);
        if let Some(ref mb) = *self.mailbox.lock().unwrap() {
            mb.set_video_viewers(u32::from(active));
        }
    }

    /// Fork-safe restore rebind: disconnects locally without sending anything onto an
    /// inherited parent socket so the parent VM's sink stays undisturbed, clears queued
    /// input, releases held keys, and bumps `(new_vm_id, new_generation)`.
    fn rebind_after_restore(&self, new_vm_id: u64, new_generation: u64) -> Result<(), String> {
        self.stop_rx_thread();
        self.input_fenced.store(false, Ordering::Release);
        self.input_queue.clear();
        if let Some(ref bridge) = *self.input_bridge.lock().unwrap() {
            bridge.release_all_held();
        }
        {
            let _tx = self.tx_mu.lock().unwrap();
            let mut st = self.inner.lock().unwrap();
            st.sock = None;
            st.child = None;
            st.connected = false;
            st.vm_id = new_vm_id;
            st.generation = new_generation;
            st.quiesced = false;
            st.unconfirmed_dmabuf_release = false;
            st.sink_caps = KDSP_CAP_SHM;
            st.dmabuf_formats_mask = 0;
            st.shm_slots = [None, None, None];
            st.dmabuf_slots.clear();
            st.dirty_tracker.reset();
            st.active_output = None;
        }
        {
            let (lock, cv) = &self.quiesce_state;
            let mut qs = lock.lock().unwrap();
            qs.disconnected = true;
            cv.notify_all();
        }
        if let Some(ref mb) = *self.mailbox.lock().unwrap() {
            mb.set_video_viewers(0);
        }
        Ok(())
    }
}

fn create_wake_pipe() -> Result<(OwnedFd, OwnedFd), String> {
    let mut fds = [-1i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(format!("pipe failed: {}", io::Error::last_os_error()));
    }
    unsafe {
        for fd in fds {
            let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            let fl = libc::fcntl(fd, libc::F_GETFL);
            if fl >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
            }
        }
        Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])))
    }
}

const WL_SINK_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "XDG_RUNTIME_DIR",
    "WAYLAND_DISPLAY",
    "WAYLAND_DEBUG",
    "KIDO_WL_SINK_DEBUG",
];

fn apply_wl_sink_env(cmd: &mut Command) {
    cmd.env_clear();
    for &key in WL_SINK_ENV_ALLOWLIST {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
}

/// Discovers the standalone `kido-wl-sink` binary in priority order:
/// explicit CLI path -> `KIDO_WL_SINK` env -> sibling of `kido-vmm` -> libexec -> `PATH`.
#[allow(dead_code)]
pub fn resolve_wl_sink_binary(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        return Err(format!("--wayland-sink '{}' does not exist", p.display()));
    }
    if let Ok(env_p) = std::env::var("KIDO_WL_SINK") {
        let trimmed = env_p.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return Ok(p);
            }
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("kido-wl-sink");
            if sibling.is_file() {
                return Ok(sibling);
            }
        }
    }
    for fixed in [
        "/usr/local/libexec/kido/kido-wl-sink",
        "/usr/libexec/kido/kido-wl-sink",
        "/usr/local/bin/kido-wl-sink",
    ] {
        let p = PathBuf::from(fixed);
        if p.is_file() {
            return Ok(p);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("kido-wl-sink");
            if cand.is_file() {
                return Ok(cand);
            }
        }
    }
    Err(
        "kido-wl-sink binary not found (install next to kido-vmm, set KIDO_WL_SINK, or pass --wayland-sink)"
            .to_string(),
    )
}

/// Generates a unique non-zero VM display ID for epoch fencing.
#[allow(dead_code)]
pub fn generate_display_vm_id() -> u64 {
    static NEXT_SEQ: AtomicU64 = AtomicU64::new(1);
    let pid = u64::from(std::process::id());
    let seq = NEXT_SEQ.fetch_add(1, Ordering::Relaxed);
    (pid << 32) | (seq & 0xFFFF_FFFF)
}
