//! Headless remote web display and input server for `kido-vmm`.
//!
//! Serves a self-contained HTML5 canvas viewer over HTTP/1.1, single-frame PNG and BMP
//! snapshots (`/frame.png`, `/frame.bmp`), metadata (`/meta`, `/healthz`), and a zero-dependency
//! RFC 6455 WebSocket (`/ws`) streaming binary frames from a non-blocking latest-frame swap slot
//! while receiving pointer, scroll, and keyboard events into a `KMTL_OP_POLL_INPUT` buffer.

mod config;
mod encode;
mod http;
mod input;
mod mailbox;
mod ws;

#[cfg(test)]
mod tests;

#[allow(unused_imports)]
pub use config::*;
#[allow(unused_imports)]
pub use encode::*;
#[allow(unused_imports)]
pub use http::{MAX_HTTP_HEADERS, MAX_HTTP_HEADER_BYTES};
#[allow(unused_imports)]
pub use input::*;
#[allow(unused_imports)]
pub use mailbox::*;
#[allow(unused_imports)]
pub use ws::*;

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use self::http::{handle_connection, HTTP_IO_TIMEOUT};
use self::input::INPUT_RING_DEFAULT_CAP;

/// Self-contained single-page HTML5 canvas viewer (zero external CDN/npm dependencies).
pub const VIEWER_HTML: &str = include_str!("viewer.html");

const FRAME_BUF_POOL_MAX_ENTRIES: usize = 4;

#[derive(Debug, Default)]
pub(super) struct FrameBufPool {
    rgba_bufs: Mutex<Vec<Vec<u8>>>,
    wire_bufs: Mutex<Vec<Vec<u8>>>,
}

impl FrameBufPool {
    fn take_rgba(&self) -> Vec<u8> {
        self.rgba_bufs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop()
            .unwrap_or_default()
    }

    fn put_rgba(&self, buf: Vec<u8>) {
        if buf.capacity() == 0 || buf.capacity() > MAX_FRAME_BYTES {
            return;
        }
        let mut pool = self.rgba_bufs.lock().unwrap_or_else(|e| e.into_inner());
        if pool.len() < FRAME_BUF_POOL_MAX_ENTRIES {
            pool.push(buf);
        }
    }

    fn take_wire(&self) -> Vec<u8> {
        let mut buf = self
            .wire_bufs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop()
            .unwrap_or_default();
        buf.clear();
        buf
    }

    fn put_wire(&self, mut buf: Vec<u8>) {
        if buf.capacity() == 0 || buf.capacity() > MAX_FRAME_BYTES + FRAME_WIRE_HEADER_LEN + 1024 {
            return;
        }
        buf.clear();
        let mut pool = self.wire_bufs.lock().unwrap_or_else(|e| e.into_inner());
        if pool.len() < FRAME_BUF_POOL_MAX_ENTRIES {
            pool.push(buf);
        }
    }
}

/// A published, immutable RGBA8 frame stored in the latest-frame swap slot.
#[derive(Debug)]
#[allow(dead_code)]
pub struct PublishedFrame {
    pub seq: u64,
    pub width: u32,
    pub height: u32,
    pub mtl_pixel_format: u32,
    pub timestamp_ms: u32,
    pub rgba: Vec<u8>,
    pub wire_header: [u8; FRAME_WIRE_HEADER_LEN],
    pub wire_rle: Option<Vec<u8>>,
    pool: Option<Arc<FrameBufPool>>,
}

impl PublishedFrame {
    #[cfg(test)]
    pub fn wire_encoding(&self) -> u8 {
        self.wire_header[5]
    }

    #[cfg(test)]
    pub fn wire_len(&self) -> usize {
        if let Some(ref pkt) = self.wire_rle {
            pkt.len()
        } else {
            FRAME_WIRE_HEADER_LEN + self.rgba.len()
        }
    }
}

impl Drop for PublishedFrame {
    fn drop(&mut self) {
        if let Some(pool) = self.pool.take() {
            pool.put_rgba(std::mem::take(&mut self.rgba));
            if let Some(pkt) = self.wire_rle.take() {
                pool.put_wire(pkt);
            }
        }
    }
}

struct FrameSlot {
    latest: Option<Arc<PublishedFrame>>,
    default_width: u32,
    default_height: u32,
    fps_window_start: Instant,
    fps_window_frames: u32,
    last_fps_x10: u32,
}

struct GamepadDispatchState {
    owner: Option<u64>,
    listener: Option<GamepadEventListener>,
}

/// Non-blocking latest-frame swap slot + HTTP/WebSocket server + input bridge.
pub struct WebDisplayServer {
    local_addr: SocketAddr,
    token: Option<String>,
    max_viewers: usize,
    default_input_only: bool,
    frame_seq: AtomicU64,
    dropped_frames: AtomicU64,
    active_viewers: AtomicUsize,
    video_viewers: AtomicUsize,
    next_ws_conn_id: AtomicU64,
    mailbox: Mutex<Option<Arc<DisplayMailbox>>>,
    slot: Mutex<FrameSlot>,
    slot_cv: Condvar,
    buf_pool: Arc<FrameBufPool>,
    input: WebInputQueue,
    gamepad_dispatch: Mutex<GamepadDispatchState>,
    start_instant: Instant,
    shutdown: AtomicBool,
    wake_write_fd: Mutex<Option<RawFd>>,
    accept_thread: Mutex<Option<JoinHandle<()>>>,
    viewer_threads: Mutex<Vec<JoinHandle<()>>>,
}

impl WebDisplayServer {
    /// Starts the headless web display server on `cfg.bind_addr` (ephemeral port `:0` supported).
    pub fn start(cfg: WebDisplayConfig) -> Result<Arc<Self>, String> {
        if !(MIN_FRAME_DIM..=MAX_FRAME_DIM).contains(&cfg.width)
            || !(MIN_FRAME_DIM..=MAX_FRAME_DIM).contains(&cfg.height)
        {
            return Err(format!(
                "invalid web display dimensions {}x{}",
                cfg.width, cfg.height
            ));
        }
        if cfg.token.is_none() && !cfg.bind_addr.ip().is_loopback() {
            return Err(format!(
                "unauthenticated web display cannot bind to non-loopback address {}",
                cfg.bind_addr
            ));
        }
        let max_viewers = cfg.max_viewers.clamp(1, MAX_ALLOWED_VIEWERS);
        let listener = TcpListener::bind(cfg.bind_addr)
            .map_err(|e| format!("bind web display on {}: {e}", cfg.bind_addr))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("query web display local_addr: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("set web display listener nonblocking: {e}"))?;

        let (wake_r, wake_w) = create_cloexec_nonblock_pipe()?;

        let server = Arc::new(Self {
            local_addr,
            token: cfg.token,
            max_viewers,
            default_input_only: cfg.default_input_only,
            frame_seq: AtomicU64::new(0),
            dropped_frames: AtomicU64::new(0),
            active_viewers: AtomicUsize::new(0),
            video_viewers: AtomicUsize::new(0),
            next_ws_conn_id: AtomicU64::new(1),
            mailbox: Mutex::new(None),
            slot: Mutex::new(FrameSlot {
                latest: None,
                default_width: cfg.width,
                default_height: cfg.height,
                fps_window_start: Instant::now(),
                fps_window_frames: 0,
                last_fps_x10: 0,
            }),
            slot_cv: Condvar::new(),
            buf_pool: Arc::new(FrameBufPool::default()),
            input: WebInputQueue::new(INPUT_RING_DEFAULT_CAP),
            gamepad_dispatch: Mutex::new(GamepadDispatchState {
                owner: None,
                listener: None,
            }),
            start_instant: Instant::now(),
            shutdown: AtomicBool::new(false),
            wake_write_fd: Mutex::new(Some(wake_w)),
            accept_thread: Mutex::new(None),
            viewer_threads: Mutex::new(Vec::new()),
        });

        let srv_clone = Arc::clone(&server);
        let handle = thread::Builder::new()
            .name("kido-web-display".to_string())
            .spawn(move || {
                srv_clone.accept_loop(listener, wake_r);
            })
            .map_err(|e| {
                unsafe {
                    libc::close(wake_r);
                    libc::close(wake_w);
                }
                format!("spawn web display thread: {e}")
            })?;
        *server.accept_thread.lock().unwrap() = Some(handle);
        Ok(server)
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    pub fn default_size(&self) -> (u32, u32) {
        let s = self.slot.lock().unwrap();
        (s.default_width, s.default_height)
    }

    pub fn set_default_size(&self, width: u32, height: u32) {
        let mut s = self.slot.lock().unwrap();
        s.default_width = width;
        s.default_height = height;
    }

    pub fn frame_seq(&self) -> u64 {
        self.frame_seq.load(Ordering::Acquire)
    }

    pub fn dropped_frames(&self) -> u64 {
        self.dropped_frames.load(Ordering::Acquire)
    }

    pub fn active_viewers(&self) -> usize {
        self.active_viewers.load(Ordering::Acquire)
    }

    pub fn video_viewers(&self) -> usize {
        self.video_viewers.load(Ordering::Acquire)
    }

    pub fn default_input_only(&self) -> bool {
        self.default_input_only
    }

    /// Attaches the shared `KDMB` mailbox so viewer subscribe/unsubscribe and one-shot
    /// snapshot requests immediately steer `kido-vk-worker` GPU->CPU readback.
    pub fn attach_mailbox(&self, mb: Arc<DisplayMailbox>) {
        let cur_video = self.video_viewers.load(Ordering::Acquire).min(u32::MAX as usize) as u32;
        mb.set_video_viewers(cur_video);
        *self.mailbox.lock().unwrap() = Some(mb);
    }

    pub(super) fn add_video_viewer(&self) {
        let now = self.video_viewers.fetch_add(1, Ordering::AcqRel) + 1;
        if let Some(ref mb) = *self.mailbox.lock().unwrap() {
            mb.set_video_viewers(now.min(u32::MAX as usize) as u32);
        }
    }

    pub(super) fn remove_video_viewer(&self) {
        let prev = self.video_viewers.fetch_sub(1, Ordering::AcqRel);
        let now = prev.saturating_sub(1);
        if let Some(ref mb) = *self.mailbox.lock().unwrap() {
            mb.set_video_viewers(now.min(u32::MAX as usize) as u32);
        }
    }

    /// Requests a fresh frame from the GPU worker when no video viewers are active (input-only
    /// mode) and waits briefly for the new frame to arrive, falling back to the cached latest frame.
    pub(super) fn capture_snapshot_frame(&self, wait_timeout: Duration) -> Option<Arc<PublishedFrame>> {
        let had_seq = self.frame_seq.load(Ordering::Acquire);
        let requested = if self.video_viewers.load(Ordering::Acquire) == 0 {
            if let Some(ref mb) = *self.mailbox.lock().unwrap() {
                let _ = mb.request_snapshot();
                true
            } else {
                false
            }
        } else {
            false
        };
        if requested && !wait_timeout.is_zero() {
            let deadline = Instant::now() + wait_timeout;
            let mut guard = self.slot.lock().unwrap();
            while !self.shutdown.load(Ordering::Acquire) {
                if let Some(ref f) = guard.latest {
                    if f.seq > had_seq {
                        return Some(Arc::clone(f));
                    }
                }
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let (g, _) = self
                    .slot_cv
                    .wait_timeout(guard, deadline.saturating_duration_since(now))
                    .unwrap();
                guard = g;
            }
            return guard.latest.clone();
        }
        self.latest_frame()
    }

    pub fn input_queue(&self) -> &WebInputQueue {
        &self.input
    }

    pub(super) fn alloc_ws_conn_id(&self) -> u64 {
        self.next_ws_conn_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Registers a host listener for incoming WebSocket gamepad frames.
    pub fn set_on_gamepad(&self, cb: GamepadEventListener) {
        self.gamepad_dispatch
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .listener = Some(cb);
    }

    /// Atomically assigns gamepad ownership to `conn_id` and emits `state`.
    /// Serializing ownership and emission prevents a disconnecting prior viewer from
    /// overtaking a newer viewer's active input.
    pub(super) fn dispatch_gamepad(&self, conn_id: u64, state: WebGamepadState) {
        let mut g = self
            .gamepad_dispatch
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        g.owner = Some(conn_id);
        if let Some(ref listener) = g.listener {
            listener(state);
        }
    }

    /// Releases gamepad ownership for `conn_id` on disconnect, emitting a neutral
    /// centered state ONLY if `conn_id` is still the active gamepad owner.
    pub(super) fn release_gamepad(&self, conn_id: u64) {
        let mut g = self
            .gamepad_dispatch
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if g.owner == Some(conn_id) {
            g.owner = None;
            if let Some(ref listener) = g.listener {
                listener(WebGamepadState::default());
            }
        }
    }

    /// Reads the latest mailbox frame with `seq > last_seq` directly into a pooled RGBA8
    /// buffer (zero steady-state heap allocations) and publishes it into the swap slot.
    /// Returns `Ok(Some((mailbox_seq, width, height)))` when a new frame was published.
    pub fn publish_from_mailbox(
        &self,
        mailbox: &DisplayMailbox,
        last_seq: u64,
        row_scratch: &mut Vec<u8>,
    ) -> Result<Option<(u64, u32, u32)>, String> {
        let mut rgba = self.buf_pool.take_rgba();
        match mailbox.read_latest_rgba8_into(last_seq, row_scratch, &mut rgba) {
            Ok(Some((seq, w, h, pf))) => {
                self.publish_rgba_frame(w, h, pf, rgba);
                Ok(Some((seq, w, h)))
            }
            Ok(None) => {
                self.buf_pool.put_rgba(rgba);
                Ok(None)
            }
            Err(e) => {
                self.buf_pool.put_rgba(rgba);
                Err(e)
            }
        }
    }

    fn publish_rgba_frame(
        &self,
        width: u32,
        height: u32,
        mtl_pixel_format: u32,
        rgba: Vec<u8>,
    ) -> u64 {
        let seq = self.frame_seq.fetch_add(1, Ordering::AcqRel) + 1;
        let ts_ms = (self.start_instant.elapsed().as_millis() & 0xFFFF_FFFF) as u32;

        let mut rle_pkt = self.buf_pool.take_wire();
        let (wire_header, used_rle) =
            encode_frame_wire_into(seq, width, height, ts_ms, &rgba, &mut rle_pkt);
        let wire_rle = if used_rle {
            Some(rle_pkt)
        } else {
            self.buf_pool.put_wire(rle_pkt);
            None
        };

        let frame = Arc::new(PublishedFrame {
            seq,
            width,
            height,
            mtl_pixel_format,
            timestamp_ms: ts_ms,
            rgba,
            wire_header,
            wire_rle,
            pool: Some(Arc::clone(&self.buf_pool)),
        });

        let replaced = {
            let mut slot = self.slot.lock().unwrap();
            let prev = if slot.latest.as_ref().is_none_or(|f| seq >= f.seq) {
                slot.default_width = width;
                slot.default_height = height;
                slot.latest.replace(frame)
            } else {
                Some(frame)
            };
            slot.fps_window_frames = slot.fps_window_frames.saturating_add(1);
            let elapsed = slot.fps_window_start.elapsed();
            if elapsed >= Duration::from_millis(500) {
                let ms = elapsed.as_millis().max(1) as u64;
                let fps_x10 = ((u64::from(slot.fps_window_frames) * 10_000) / ms) as u32;
                slot.last_fps_x10 = fps_x10;
                slot.fps_window_frames = 0;
                slot.fps_window_start = Instant::now();
            }
            self.slot_cv.notify_all();
            prev
        };
        drop(replaced);
        seq
    }

    /// Publishes a newly presented GPU frame into the latest-frame swap slot without ever
    /// blocking on network viewers.
    pub fn publish_frame(
        &self,
        width: u32,
        height: u32,
        mtl_pixel_format: u32,
        pixels: &[u8],
        bytes_per_row: usize,
    ) -> Result<u64, String> {
        let mut rgba = self.buf_pool.take_rgba();
        if let Err(e) =
            convert_to_rgba8_into(width, height, mtl_pixel_format, pixels, bytes_per_row, &mut rgba)
        {
            self.buf_pool.put_rgba(rgba);
            return Err(e);
        }
        Ok(self.publish_rgba_frame(width, height, mtl_pixel_format, rgba))
    }

    pub fn latest_frame(&self) -> Option<Arc<PublishedFrame>> {
        self.slot.lock().unwrap().latest.clone()
    }

    /// Signals shutdown, wakes the accept loop and all viewer threads, and joins every thread.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.slot_cv.notify_all();
        if let Some(wfd) = self.wake_write_fd.lock().unwrap().take() {
            let b = [1u8];
            unsafe {
                let _ = libc::write(wfd, b.as_ptr().cast(), 1);
                libc::close(wfd);
            }
        }
        if let Some(h) = self.accept_thread.lock().unwrap().take() {
            let _ = h.join();
        }
        let threads: Vec<JoinHandle<()>> = {
            let mut list = self.viewer_threads.lock().unwrap();
            std::mem::take(&mut *list)
        };
        for h in threads {
            let _ = h.join();
        }
    }

    pub(super) fn max_viewers(&self) -> usize {
        self.max_viewers
    }

    pub(super) fn meta_snapshot(&self) -> (u32, u32, u32, u64, u32) {
        let s = self.slot.lock().unwrap();
        match s.latest {
            Some(ref f) => (f.width, f.height, f.mtl_pixel_format, f.seq, s.last_fps_x10),
            None => (
                s.default_width,
                s.default_height,
                MTL_PF_BGRA8_UNORM,
                0,
                s.last_fps_x10,
            ),
        }
    }

    pub(super) fn try_acquire_viewer(&self) -> bool {
        let mut cur = self.active_viewers.load(Ordering::Acquire);
        while cur < self.max_viewers {
            match self.active_viewers.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
        false
    }

    pub(super) fn release_viewer(&self) {
        self.active_viewers.fetch_sub(1, Ordering::AcqRel);
    }

    pub(super) fn is_shutting_down(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
    }

    pub(super) fn notify_slot_waiters(&self) {
        self.slot_cv.notify_all();
    }

    pub(super) fn record_dropped_frames(&self, skipped: u64) {
        self.dropped_frames.fetch_add(skipped, Ordering::Relaxed);
    }

    pub(super) fn wait_next_frame(
        &self,
        last_sent_seq: u64,
        conn_closed: &AtomicBool,
        video_enabled: &AtomicBool,
    ) -> Option<Arc<PublishedFrame>> {
        let mut guard = self.slot.lock().unwrap();
        loop {
            if self.shutdown.load(Ordering::Acquire) || conn_closed.load(Ordering::Acquire) {
                return None;
            }
            if video_enabled.load(Ordering::Acquire) {
                if let Some(ref f) = guard.latest {
                    if f.seq > last_sent_seq {
                        return Some(Arc::clone(f));
                    }
                }
            }
            let (g, _) = self
                .slot_cv
                .wait_timeout(guard, Duration::from_millis(100))
                .unwrap();
            guard = g;
        }
    }

    fn accept_loop(self: &Arc<Self>, listener: TcpListener, wake_r: RawFd) {
        let mut fds = [
            libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: wake_r,
                events: libc::POLLIN,
                revents: 0,
            },
        ];

        while !self.shutdown.load(Ordering::Acquire) {
            fds[0].revents = 0;
            fds[1].revents = 0;
            let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, 250) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if (fds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                break;
            }
            if (fds[0].revents & libc::POLLIN) != 0 {
                loop {
                    match listener.accept() {
                        Ok((stream, _peer)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_nodelay(true);
                            let _ = stream.set_read_timeout(Some(HTTP_IO_TIMEOUT));
                            let _ = stream.set_write_timeout(Some(HTTP_IO_TIMEOUT));
                            self.spawn_connection_thread(stream);
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            }
            self.reap_finished_threads();
        }

        unsafe {
            libc::close(wake_r);
        }
    }

    fn spawn_connection_thread(self: &Arc<Self>, stream: TcpStream) {
        let srv = Arc::clone(self);
        if let Ok(handle) = thread::Builder::new()
            .name("kido-web-conn".to_string())
            .spawn(move || {
                handle_connection(&srv, stream);
            })
        {
            self.viewer_threads.lock().unwrap().push(handle);
        }
    }

    fn reap_finished_threads(&self) {
        let mut list = self.viewer_threads.lock().unwrap();
        let mut i = 0;
        while i < list.len() {
            if list[i].is_finished() {
                let h = list.swap_remove(i);
                let _ = h.join();
            } else {
                i += 1;
            }
        }
    }
}

impl Drop for WebDisplayServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub(super) fn create_cloexec_nonblock_pipe() -> Result<(RawFd, RawFd), String> {
    let mut fds = [-1i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(format!("pipe failed: {}", io::Error::last_os_error()));
    }
    for &fd in &fds {
        let fl = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if fl < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, fl | libc::FD_CLOEXEC) } < 0 {
            unsafe {
                libc::close(fds[0]);
                libc::close(fds[1]);
            }
            return Err("fcntl FD_CLOEXEC failed on pipe".to_string());
        }
        let sfl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if sfl < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, sfl | libc::O_NONBLOCK) } < 0 {
            unsafe {
                libc::close(fds[0]);
                libc::close(fds[1]);
            }
            return Err("fcntl O_NONBLOCK failed on pipe".to_string());
        }
    }
    Ok((fds[0], fds[1]))
}

pub(super) fn monotonic_time_ns() -> u64 {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0 {
        (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64)
    } else {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos().min(u128::from(u64::MAX)) as u64)
            .unwrap_or(0)
    }
}
