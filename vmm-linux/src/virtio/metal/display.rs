//! Display presentation sink and output mode abstraction for `VirtioMetal`.
//!
//! Decouples VirtIO-Metal RPC transport and `KDMB` mailbox handling from concrete
//! frame scanout implementations (`WebDisplaySink`, `KmsDisplaySink`, `NullDisplaySink`,
//! and future DRM-KMS / Wayland / SwiftUI `Kido.app` sinks).

use std::io;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::web_display::{
    DisplayMailbox, WebDisplayServer, MAX_FRAME_DIM, MIN_FRAME_DIM,
};

/// Default logical scale factor when not explicitly configured.
pub const DEFAULT_DISPLAY_SCALE_FACTOR: f32 = 1.0;
/// Default vertical refresh rate in Hz when not explicitly configured.
pub const DEFAULT_DISPLAY_REFRESH_HZ: u32 = 60;
/// Maximum supported vertical refresh rate in Hz (matches 1000 Hz presenter cap).
pub const MAX_DISPLAY_REFRESH_HZ: u32 = 1000;
/// Minimum allowed HiDPI scale factor.
pub const MIN_DISPLAY_SCALE_FACTOR: f32 = 0.25;
/// Maximum allowed HiDPI scale factor.
pub const MAX_DISPLAY_SCALE_FACTOR: f32 = 8.0;
/// DRM fourcc `XR24` (`DRM_FORMAT_XRGB8888`, opaque little-endian BGRX8888).
#[allow(dead_code)]
pub const DRM_FORMAT_XRGB8888: u32 = 0x3432_5258;
/// DRM fourcc `AR24` (`DRM_FORMAT_ARGB8888`, premultiplied little-endian BGRA8888).
#[allow(dead_code)]
pub const DRM_FORMAT_ARGB8888: u32 = 0x3432_5241;

/// Physical pixel geometry, HiDPI scale factor, and refresh rate of a display output.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DisplayMode {
    pub width: u32,
    pub height: u32,
    /// Backing scale factor (for example `1.0` standard, `2.0` Retina, `1.5` fractional).
    pub scale_factor: f32,
    /// Target vertical refresh rate in Hz (`0` indicates uncapped / unspecified).
    pub refresh_hz: u32,
}

impl DisplayMode {
    /// Validates and constructs a [`DisplayMode`].
    pub fn new(
        width: u32,
        height: u32,
        scale_factor: f32,
        refresh_hz: u32,
    ) -> Result<Self, String> {
        if !(MIN_FRAME_DIM..=MAX_FRAME_DIM).contains(&width)
            || !(MIN_FRAME_DIM..=MAX_FRAME_DIM).contains(&height)
        {
            return Err(format!(
                "invalid display dimensions {width}x{height} (valid: {MIN_FRAME_DIM}..={MAX_FRAME_DIM})"
            ));
        }
        if !scale_factor.is_finite()
            || !(MIN_DISPLAY_SCALE_FACTOR..=MAX_DISPLAY_SCALE_FACTOR).contains(&scale_factor)
        {
            return Err(format!(
                "invalid display scale_factor {scale_factor} (valid: {MIN_DISPLAY_SCALE_FACTOR}..={MAX_DISPLAY_SCALE_FACTOR})"
            ));
        }
        if refresh_hz > MAX_DISPLAY_REFRESH_HZ {
            return Err(format!(
                "invalid display refresh_hz {refresh_hz} (max: {MAX_DISPLAY_REFRESH_HZ})"
            ));
        }
        Ok(Self {
            width,
            height,
            scale_factor,
            refresh_hz,
        })
    }

    /// Constructs a `1.0x @ 60 Hz` mode from `(width, height)`.
    pub fn standard(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            scale_factor: DEFAULT_DISPLAY_SCALE_FACTOR,
            refresh_hz: DEFAULT_DISPLAY_REFRESH_HZ,
        }
    }

    /// Returns logical point dimensions `(width / scale_factor, height / scale_factor)`.
    #[allow(dead_code)]
    pub fn logical_size(&self) -> (u32, u32) {
        let scale = if self.scale_factor.is_finite() && self.scale_factor > 0.0 {
            self.scale_factor
        } else {
            1.0
        };
        let lw = ((self.width as f32) / scale).round().max(1.0) as u32;
        let lh = ((self.height as f32) / scale).round().max(1.0) as u32;
        (lw, lh)
    }

    /// Returns the scale factor encoded in `1/120` fractional units (`120 == 1.0x`, `240 == 2.0x`).
    #[allow(dead_code)]
    pub fn scale_120(&self) -> u32 {
        let scale = if self.scale_factor.is_finite() && self.scale_factor > 0.0 {
            self.scale_factor
        } else {
            1.0
        };
        (scale * 120.0).round().max(1.0) as u32
    }
}

/// Capabilities exposed by a concrete [`DisplaySink`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayCapabilities {
    pub supports_shm: bool,
    pub supports_dmabuf: bool,
    pub supports_iosurface: bool,
    pub supports_input: bool,
    pub supports_mode_switch: bool,
    pub max_width: u32,
    pub max_height: u32,
}

/// CPU-readable shared-memory frame delivered from the `KDMB` mailbox.
#[derive(Debug, Clone, Copy)]
pub struct ShmFrame<'a> {
    #[allow(dead_code)]
    pub seq: u64,
    pub width: u32,
    pub height: u32,
    pub mtl_pixel_format: u32,
    pub bytes_per_row: usize,
    pub pixels: &'a [u8],
}

/// Zero-copy Linux `dma-buf` frame descriptor for DRM-KMS / Wayland sinks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub struct DmabufFrame {
    pub fd: RawFd,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub drm_fourcc: u32,
    pub modifier: u64,
}

/// Zero-copy macOS `IOSurface` frame descriptor for native desktop sinks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub struct IosurfaceFrame {
    pub surface_id: u32,
    pub width: u32,
    pub height: u32,
    pub mtl_pixel_format: u32,
}

/// Abstraction separating VirtIO-Metal RPC transport from frame scanout and input delivery.
pub trait DisplaySink: Send + Sync {
    /// Returns transport and feature capabilities of this display sink.
    fn capabilities(&self) -> DisplayCapabilities;

    /// Returns the active display output mode.
    fn mode(&self) -> DisplayMode;

    /// Updates the display output mode (called on resize / `CONFIGURE_SURFACE`).
    fn set_mode(&self, mode: DisplayMode) -> Result<(), String>;

    /// Attaches the shared `KDMB` mailbox so demand-aware sinks can steer GPU->CPU readback.
    fn attach_mailbox(&self, _mailbox: Arc<DisplayMailbox>) {}

    /// Reads the latest frame with `seq > last_seq` from `mailbox` using `scratch` to avoid
    /// per-frame heap allocations, returning `Ok(Some(new_seq))` if a frame was presented.
    fn present_from_mailbox(
        &self,
        mailbox: &DisplayMailbox,
        last_seq: u64,
        scratch: &mut Vec<u8>,
    ) -> Result<Option<u64>, String> {
        if let Some((seq, width, height, mtl_pixel_format, bytes_per_row)) =
            mailbox.read_latest_into(last_seq, scratch)?
        {
            self.present_shm(ShmFrame {
                seq,
                width,
                height,
                mtl_pixel_format,
                bytes_per_row,
                pixels: scratch,
            })?;
            return Ok(Some(seq));
        }
        Ok(None)
    }

    /// Presents a CPU-readable frame read from the shared `KDMB` mailbox.
    fn present_shm(&self, frame: ShmFrame<'_>) -> Result<u64, String>;

    /// Optional zero-copy `dma-buf` presentation hook (DRM-KMS / Wayland).
    #[allow(dead_code)]
    fn present_dmabuf(&self, _frame: DmabufFrame) -> Result<u64, String> {
        Err("dmabuf presentation is not supported by this display sink".to_string())
    }

    /// Optional zero-copy `IOSurface` presentation hook (macOS native app).
    #[allow(dead_code)]
    fn present_iosurface(&self, _frame: IosurfaceFrame) -> Result<u64, String> {
        Err("IOSurface presentation is not supported by this display sink".to_string())
    }

    /// Polls encoded `KMTL_OP_POLL_INPUT` wire bytes when `capabilities().supports_input` is true.
    fn poll_input_wire(&self, _max_events: u32, _out_cap: usize) -> Option<(u32, u32, Vec<u8>)> {
        None
    }

    /// Optional worker `--kms-display` specification for in-worker DRM-KMS scanout.
    #[allow(dead_code)]
    fn worker_kms_spec(&self) -> Option<&str> {
        None
    }

    /// Quiesces any external display consumer so zero host or guest DMA-BUF/SHM
    /// references remain live before `kmst.rs` checkpoints GPU state.
    fn quiesce_for_snapshot(&self, _timeout: Duration) -> Result<(), String> {
        Ok(())
    }

    /// Resumes frame presentation after a live snapshot completes in the parent VM.
    #[allow(dead_code)]
    fn resume_after_snapshot(&self) {}

    /// Bumps the display epoch on `--restore` / fork so a child VM never disturbs
    /// the parent VM's display sink or accepts stale-generation input events.
    #[allow(dead_code)]
    fn rebind_after_restore(&self, _new_vm_id: u64, _new_generation: u64) -> Result<(), String> {
        Ok(())
    }
}

/// Default HTTP/WebSocket remote display and input sink backed by [`WebDisplayServer`].
pub struct WebDisplaySink {
    server: Arc<WebDisplayServer>,
    mode: Mutex<DisplayMode>,
}

impl WebDisplaySink {
    pub fn new(server: Arc<WebDisplayServer>) -> Self {
        let (w, h) = server.default_size();
        Self {
            server,
            mode: Mutex::new(DisplayMode::standard(w, h)),
        }
    }

    #[allow(dead_code)]
    pub fn server(&self) -> &Arc<WebDisplayServer> {
        &self.server
    }
}

impl DisplaySink for WebDisplaySink {
    fn capabilities(&self) -> DisplayCapabilities {
        DisplayCapabilities {
            supports_shm: true,
            supports_dmabuf: false,
            supports_iosurface: false,
            supports_input: true,
            supports_mode_switch: true,
            max_width: MAX_FRAME_DIM,
            max_height: MAX_FRAME_DIM,
        }
    }

    fn mode(&self) -> DisplayMode {
        *self.mode.lock().unwrap()
    }

    fn set_mode(&self, mode: DisplayMode) -> Result<(), String> {
        let validated =
            DisplayMode::new(mode.width, mode.height, mode.scale_factor, mode.refresh_hz)?;
        *self.mode.lock().unwrap() = validated;
        self.server.set_default_size(validated.width, validated.height);
        Ok(())
    }

    fn attach_mailbox(&self, mailbox: Arc<DisplayMailbox>) {
        self.server.attach_mailbox(mailbox);
    }

    fn present_from_mailbox(
        &self,
        mailbox: &DisplayMailbox,
        last_seq: u64,
        scratch: &mut Vec<u8>,
    ) -> Result<Option<u64>, String> {
        if let Some((seq, width, height)) =
            self.server.publish_from_mailbox(mailbox, last_seq, scratch)?
        {
            if let Ok(mut m) = self.mode.lock() {
                m.width = width;
                m.height = height;
            }
            return Ok(Some(seq));
        }
        Ok(None)
    }

    fn present_shm(&self, frame: ShmFrame<'_>) -> Result<u64, String> {
        let seq = self.server.publish_frame(
            frame.width,
            frame.height,
            frame.mtl_pixel_format,
            frame.pixels,
            frame.bytes_per_row,
        )?;
        if let Ok(mut m) = self.mode.lock() {
            m.width = frame.width;
            m.height = frame.height;
        }
        Ok(seq)
    }

    fn poll_input_wire(&self, max_events: u32, out_cap: usize) -> Option<(u32, u32, Vec<u8>)> {
        self.server
            .input_queue()
            .poll_wire_bytes(max_events, out_cap)
    }
}

/// Lightweight headless no-op sink that tracks mode changes and presented frame counts.
#[allow(dead_code)]
pub struct NullDisplaySink {
    mode: Mutex<DisplayMode>,
    frames_presented: AtomicU64,
}

impl NullDisplaySink {
    #[allow(dead_code)]
    pub fn new(mode: DisplayMode) -> Self {
        Self {
            mode: Mutex::new(mode),
            frames_presented: AtomicU64::new(0),
        }
    }

    #[allow(dead_code)]
    pub fn frames_presented(&self) -> u64 {
        self.frames_presented.load(Ordering::Acquire)
    }
}

impl DisplaySink for NullDisplaySink {
    fn capabilities(&self) -> DisplayCapabilities {
        DisplayCapabilities {
            supports_shm: true,
            supports_dmabuf: false,
            supports_iosurface: false,
            supports_input: false,
            supports_mode_switch: true,
            max_width: MAX_FRAME_DIM,
            max_height: MAX_FRAME_DIM,
        }
    }

    fn mode(&self) -> DisplayMode {
        *self.mode.lock().unwrap()
    }

    fn set_mode(&self, mode: DisplayMode) -> Result<(), String> {
        let validated =
            DisplayMode::new(mode.width, mode.height, mode.scale_factor, mode.refresh_hz)?;
        *self.mode.lock().unwrap() = validated;
        Ok(())
    }

    fn present_shm(&self, frame: ShmFrame<'_>) -> Result<u64, String> {
        if frame.pixels.is_empty() {
            return Err("empty SHM frame payload".to_string());
        }
        let seq = self.frames_presented.fetch_add(1, Ordering::AcqRel) + 1;
        if let Ok(mut m) = self.mode.lock() {
            m.width = frame.width;
            m.height = frame.height;
        }
        Ok(seq)
    }
}

/// Direct DRM-KMS scanout sink descriptor passed to `kido-vk-worker --kms-display`.
#[allow(dead_code)]
pub struct KmsDisplaySink {
    spec: String,
    mode: Mutex<DisplayMode>,
}

impl KmsDisplaySink {
    #[allow(dead_code)]
    pub fn new(spec: String, mode: DisplayMode) -> Self {
        Self {
            spec,
            mode: Mutex::new(mode),
        }
    }
}

impl DisplaySink for KmsDisplaySink {
    fn capabilities(&self) -> DisplayCapabilities {
        DisplayCapabilities {
            supports_shm: false,
            supports_dmabuf: true,
            supports_iosurface: false,
            supports_input: false,
            supports_mode_switch: true,
            max_width: MAX_FRAME_DIM,
            max_height: MAX_FRAME_DIM,
        }
    }

    fn mode(&self) -> DisplayMode {
        *self.mode.lock().unwrap()
    }

    fn set_mode(&self, mode: DisplayMode) -> Result<(), String> {
        let validated =
            DisplayMode::new(mode.width, mode.height, mode.scale_factor, mode.refresh_hz)?;
        *self.mode.lock().unwrap() = validated;
        Ok(())
    }

    fn present_shm(&self, _frame: ShmFrame<'_>) -> Result<u64, String> {
        Err("DRM-KMS sink scans out directly in worker without SHM frames".to_string())
    }

    fn worker_kms_spec(&self) -> Option<&str> {
        Some(&self.spec)
    }
}

/// Spawns a background mailbox watcher thread that wakes on `notify_read_fd` and delivers
/// completed `KDMB` frames to `sink.present_shm(...)` until `shutdown` is set or EOF occurs.
pub fn spawn_display_sink_watcher(
    mailbox: Arc<DisplayMailbox>,
    notify_read_fd: RawFd,
    sink: Arc<dyn DisplaySink>,
    shutdown: Arc<AtomicBool>,
) -> Result<JoinHandle<()>, String> {
    sink.attach_mailbox(Arc::clone(&mailbox));
    thread::Builder::new()
        .name("kido-disp-watch".to_string())
        .spawn(move || {
            let mut last_seq = 0u64;
            let mut drain_buf = [0u8; 64];
            let mut scratch: Vec<u8> = Vec::new();
            let mut pfd = libc::pollfd {
                fd: notify_read_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            while !shutdown.load(Ordering::Acquire) {
                pfd.revents = 0;
                let rc = unsafe { libc::poll(&mut pfd, 1, 100) };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if (pfd.revents & libc::POLLIN) != 0 {
                    loop {
                        let r = unsafe {
                            libc::read(
                                notify_read_fd,
                                drain_buf.as_mut_ptr().cast(),
                                drain_buf.len(),
                            )
                        };
                        if r <= 0 {
                            break;
                        }
                    }
                    if let Ok(Some(seq)) = sink.present_from_mailbox(&mailbox, last_seq, &mut scratch)
                    {
                        last_seq = seq;
                    }
                }
                if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
                    let _ = sink.present_from_mailbox(&mailbox, last_seq, &mut scratch);
                    break;
                }
            }
            unsafe {
                libc::close(notify_read_fd);
            }
        })
        .map_err(|e| format!("spawn display sink watcher: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web_display::{
        create_notify_pipe, MTL_PF_BGRA8_UNORM,
    };
    use std::time::{Duration, Instant};

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct RecordedFrame {
        seq: u64,
        width: u32,
        height: u32,
        mtl_pixel_format: u32,
        bytes_per_row: usize,
        pixel_len: usize,
        first_pixel: [u8; 4],
    }

    struct MockDisplaySink {
        mode: Mutex<DisplayMode>,
        mailbox_attached: AtomicBool,
        frames: Mutex<Vec<RecordedFrame>>,
        next_seq: AtomicU64,
    }

    impl MockDisplaySink {
        fn new(mode: DisplayMode) -> Self {
            Self {
                mode: Mutex::new(mode),
                mailbox_attached: AtomicBool::new(false),
                frames: Mutex::new(Vec::new()),
                next_seq: AtomicU64::new(0),
            }
        }
    }

    impl DisplaySink for MockDisplaySink {
        fn capabilities(&self) -> DisplayCapabilities {
            DisplayCapabilities {
                supports_shm: true,
                supports_dmabuf: false,
                supports_iosurface: false,
                supports_input: false,
                supports_mode_switch: true,
                max_width: MAX_FRAME_DIM,
                max_height: MAX_FRAME_DIM,
            }
        }

        fn mode(&self) -> DisplayMode {
            *self.mode.lock().unwrap()
        }

        fn set_mode(&self, mode: DisplayMode) -> Result<(), String> {
            let validated =
                DisplayMode::new(mode.width, mode.height, mode.scale_factor, mode.refresh_hz)?;
            *self.mode.lock().unwrap() = validated;
            Ok(())
        }

        fn attach_mailbox(&self, _mailbox: Arc<DisplayMailbox>) {
            self.mailbox_attached.store(true, Ordering::Release);
        }

        fn present_shm(&self, frame: ShmFrame<'_>) -> Result<u64, String> {
            let seq = self.next_seq.fetch_add(1, Ordering::AcqRel) + 1;
            let mut first = [0u8; 4];
            if frame.pixels.len() >= 4 {
                first.copy_from_slice(&frame.pixels[..4]);
            }
            self.frames.lock().unwrap().push(RecordedFrame {
                seq: frame.seq,
                width: frame.width,
                height: frame.height,
                mtl_pixel_format: frame.mtl_pixel_format,
                bytes_per_row: frame.bytes_per_row,
                pixel_len: frame.pixels.len(),
                first_pixel: first,
            });
            *self.mode.lock().unwrap() = DisplayMode {
                width: frame.width,
                height: frame.height,
                ..self.mode()
            };
            Ok(seq)
        }
    }

    #[test]
    fn display_mode_validation_and_scaling() {
        let m = DisplayMode::new(2560, 1440, 2.0, 120).expect("valid Retina 120Hz mode");
        assert_eq!(m.logical_size(), (1280, 720));
        assert_eq!(m.scale_120(), 240);

        let frac = DisplayMode::new(1920, 1080, 1.5, 60).expect("valid 1.5x mode");
        assert_eq!(frac.logical_size(), (1280, 720));
        assert_eq!(frac.scale_120(), 180);

        let uncapped = DisplayMode::new(1280, 720, 1.0, 0).expect("uncapped refresh 0 allowed");
        assert_eq!(uncapped.refresh_hz, 0);

        assert!(DisplayMode::new(8, 720, 1.0, 60).is_err());
        assert!(DisplayMode::new(1280, 99999, 1.0, 60).is_err());
        assert!(DisplayMode::new(1280, 720, 0.0, 60).is_err());
        assert!(DisplayMode::new(1280, 720, f32::NAN, 60).is_err());
        assert!(DisplayMode::new(1280, 720, 16.0, 60).is_err());
        assert!(DisplayMode::new(1280, 720, 1.0, 1001).is_err());
    }

    #[test]
    fn mock_display_sink_receives_mailbox_frames_and_mode_updates() {
        let mb = Arc::new(DisplayMailbox::create(1024 * 1024, 640, 480).expect("create mailbox"));
        let (notify_r, notify_w) = create_notify_pipe().expect("create notify pipe");
        let sink = Arc::new(MockDisplaySink::new(DisplayMode::standard(640, 480)));
        let shutdown = Arc::new(AtomicBool::new(false));

        let watcher = spawn_display_sink_watcher(
            Arc::clone(&mb),
            notify_r,
            Arc::clone(&sink) as Arc<dyn DisplaySink>,
            Arc::clone(&shutdown),
        )
        .expect("spawn watcher");

        assert!(sink.mailbox_attached.load(Ordering::Acquire));
        assert!(sink
            .present_dmabuf(DmabufFrame {
                fd: -1,
                width: 64,
                height: 64,
                stride: 256,
                drm_fourcc: 0,
                modifier: 0,
            })
            .is_err());
        assert!(sink
            .present_iosurface(IosurfaceFrame {
                surface_id: 1,
                width: 64,
                height: 64,
                mtl_pixel_format: MTL_PF_BGRA8_UNORM,
            })
            .is_err());

        sink.set_mode(DisplayMode::new(1280, 720, 2.0, 120).unwrap())
            .expect("set_mode");
        assert_eq!(sink.mode().width, 1280);
        assert_eq!(sink.mode().scale_factor, 2.0);
        assert_eq!(sink.mode().refresh_hz, 120);

        let pixels = [0x11u8, 0x22, 0x33, 0xFF].repeat(32 * 16);
        let seq = mb
            .write_frame_seqlock(32, 16, MTL_PF_BGRA8_UNORM, 32 * 4, &pixels)
            .expect("write frame");
        let wake = [1u8];
        unsafe {
            let _ = libc::write(notify_w, wake.as_ptr().cast(), 1);
        }

        let deadline = Instant::now() + Duration::from_secs(2);
        while sink.frames.lock().unwrap().is_empty() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }

        shutdown.store(true, Ordering::Release);
        unsafe {
            libc::close(notify_w);
        }
        watcher.join().expect("watcher join");

        let frames = sink.frames.lock().unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(
            frames[0],
            RecordedFrame {
                seq,
                width: 32,
                height: 16,
                mtl_pixel_format: MTL_PF_BGRA8_UNORM,
                bytes_per_row: 128,
                pixel_len: 32 * 16 * 4,
                first_pixel: [0x11, 0x22, 0x33, 0xFF],
            }
        );
        assert_eq!(sink.mode().width, 32);
        assert_eq!(sink.mode().height, 16);
    }

    #[test]
    fn null_and_kms_sinks_advertise_expected_capabilities() {
        let null_sink = NullDisplaySink::new(DisplayMode::standard(1024, 768));
        assert!(null_sink.capabilities().supports_shm);
        assert!(!null_sink.capabilities().supports_input);
        assert_eq!(null_sink.frames_presented(), 0);
        let seq = null_sink
            .present_shm(ShmFrame {
                seq: 1,
                width: 800,
                height: 600,
                mtl_pixel_format: MTL_PF_BGRA8_UNORM,
                bytes_per_row: 3200,
                pixels: &[0u8; 4],
            })
            .expect("null present");
        assert_eq!(seq, 1);
        assert_eq!(null_sink.frames_presented(), 1);
        assert_eq!(null_sink.mode().width, 800);

        let kms_sink = KmsDisplaySink::new("auto".to_string(), DisplayMode::standard(1920, 1080));
        assert!(!kms_sink.capabilities().supports_shm);
        assert!(kms_sink.capabilities().supports_dmabuf);
        assert_eq!(kms_sink.worker_kms_spec(), Some("auto"));
        assert!(kms_sink
            .present_shm(ShmFrame {
                seq: 1,
                width: 1920,
                height: 1080,
                mtl_pixel_format: MTL_PF_BGRA8_UNORM,
                bytes_per_row: 1920 * 4,
                pixels: &[0u8; 4],
            })
            .is_err());
    }
}
