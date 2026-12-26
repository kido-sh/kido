//! Host Linux `evdev` (`/dev/input/event*`) reader and frame forwarder for VirtIO-Input.
//!
//! Parses standard 64-bit Linux `struct input_event` records, preserves `SYN_REPORT` packet
//! boundaries, supports auto-discovery under `/dev/input/by-id/*-event-{kbd,mouse}`, and
//! implements an optional `EVIOCGRAB` release chord (`RightCtrl + RightAlt`).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

use super::keymap::{KEY_RIGHTALT, KEY_RIGHTCTRL};
use super::{VirtioInputEvent, EV_ABS, EV_KEY, EV_REL, EV_SYN, SYN_REPORT};

/// Size of `struct input_event` on 64-bit Linux (`timeval` 16B + `type` 2B + `code` 2B + `value` 4B).
pub const LINUX_INPUT_EVENT_64_SIZE: usize = 24;
const MAX_FRAME_EVENTS: usize = 64;

/// Parsed CLI specification for `--input-evdev`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvdevSpec {
    Auto,
    Path(PathBuf),
}

impl EvdevSpec {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.contains('\0') {
            return Err("invalid --input-evdev value: empty or contains NUL".to_string());
        }
        if trimmed.eq_ignore_ascii_case("auto") {
            return Ok(Self::Auto);
        }
        if !trimmed.starts_with('/') {
            return Err(format!(
                "invalid --input-evdev '{trimmed}': expected 'auto' or an absolute path"
            ));
        }
        Ok(Self::Path(PathBuf::from(trimmed)))
    }
}

/// Classification of a host `evdev` device used to route events to the matching VirtIO profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvdevKind {
    Keyboard,
    Mouse,
    Tablet,
}

/// Decodes a 24-byte 64-bit Linux `struct input_event` into a `VirtioInputEvent`.
pub fn decode_linux_input_event(raw: &[u8]) -> Option<VirtioInputEvent> {
    if raw.len() < LINUX_INPUT_EVENT_64_SIZE {
        return None;
    }
    let ev_type = u16::from_le_bytes([raw[16], raw[17]]);
    let code = u16::from_le_bytes([raw[18], raw[19]]);
    let value = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]);
    Some(VirtioInputEvent::new(ev_type, code, value))
}

/// Tracks the `RightCtrl + RightAlt` grab-release chord cleanly across `EV_KEY` events.
#[derive(Debug, Default)]
pub struct GrabReleaseChord {
    grabbed: bool,
    rctrl_down: bool,
    ralt_down: bool,
}

impl GrabReleaseChord {
    pub fn new(grabbed: bool) -> Self {
        Self {
            grabbed,
            rctrl_down: false,
            ralt_down: false,
        }
    }

    pub fn is_grabbed(&self) -> bool {
        self.grabbed
    }

    /// Updates modifier tracking for an incoming event. Returns `true` on the transition
    /// where the release chord fires and host grab should be released.
    pub fn observe(&mut self, ev: VirtioInputEvent) -> bool {
        if ev.ev_type != EV_KEY {
            return false;
        }
        let down = ev.value != 0;
        match ev.code {
            KEY_RIGHTCTRL => self.rctrl_down = down,
            KEY_RIGHTALT => self.ralt_down = down,
            _ => return false,
        }
        if self.grabbed && self.rctrl_down && self.ralt_down {
            self.grabbed = false;
            return true;
        }
        false
    }
}

/// Accumulates host `evdev` events into complete `SYN_REPORT`-terminated frames.
#[derive(Debug, Default)]
pub struct EvdevFrameAccumulator {
    buf: Vec<VirtioInputEvent>,
}

impl EvdevFrameAccumulator {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(16),
        }
    }

    /// Pushes one decoded event. Returns `Some(frame)` when a non-empty frame completes
    /// on `EV_SYN/SYN_REPORT`, preserving exact report boundaries.
    pub fn push(&mut self, ev: VirtioInputEvent) -> Option<Vec<VirtioInputEvent>> {
        match ev.ev_type {
            EV_SYN => {
                if ev.code != SYN_REPORT || self.buf.is_empty() {
                    return None;
                }
                self.buf.push(VirtioInputEvent::syn_report());
                let frame = std::mem::take(&mut self.buf);
                Some(frame)
            }
            EV_KEY | EV_REL | EV_ABS => {
                if self.buf.len() < MAX_FRAME_EVENTS {
                    self.buf.push(ev);
                }
                None
            }
            _ => None,
        }
    }
}

/// Discovers `/dev/input/by-id/*-event-{kbd,mouse}` entries deterministically.
pub fn discover_by_id_paths(by_id_dir: &Path) -> Vec<(PathBuf, EvdevKind)> {
    let Ok(entries) = std::fs::read_dir(by_id_dir) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.ends_with("-event-kbd") {
            found.push((entry.path(), EvdevKind::Keyboard));
        } else if name_str.ends_with("-event-mouse") {
            found.push((entry.path(), EvdevKind::Mouse));
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found
}

/// Classifies an `evdev` path from its filename suffix when ioctl probing is unavailable.
pub fn infer_kind_from_path(path: &Path) -> EvdevKind {
    if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
        if name.contains("kbd") || name.contains("keyboard") {
            return EvdevKind::Keyboard;
        }
        if name.contains("tablet") || name.contains("touch") {
            return EvdevKind::Tablet;
        }
    }
    EvdevKind::Mouse
}

/// Prepared host `evdev` file descriptor ready to spawn a non-blocking reader thread.
pub struct PreparedEvdev {
    pub path: PathBuf,
    pub kind: EvdevKind,
    #[cfg(target_os = "linux")]
    fd: std::os::unix::io::OwnedFd,
    #[cfg(target_os = "linux")]
    grabbed: bool,
}

/// Running host `evdev` reader pool stopped cleanly on VM exit.
pub struct EvdevHostPool {
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl EvdevHostPool {
    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        for h in self.threads.drain(..) {
            let _ = h.join();
        }
    }
}

impl Drop for EvdevHostPool {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::ffi::CString;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;

    use super::{
        decode_linux_input_event, discover_by_id_paths, infer_kind_from_path,
        EvdevFrameAccumulator, EvdevHostPool, EvdevKind, EvdevSpec, GrabReleaseChord,
        PreparedEvdev, LINUX_INPUT_EVENT_64_SIZE,
    };
    use crate::virtio::input::keymap::{BTN_LEFT, KEY_RIGHTALT, KEY_RIGHTCTRL};
    use crate::virtio::input::{VirtioInput, VirtioInputEvent, ABS_X, ABS_Y, EV_ABS, EV_KEY, EV_REL, REL_X, REL_Y};

    // Linux ioctl numbers for evdev (architecture-independent on ARM64/x86_64).
    const EVIOCGRAB: libc::c_ulong = 0x4004_4590;

    fn eviocgbit(ev: u8, len: usize) -> libc::c_ulong {
        (2u64 << 30) | ((len as u64) << 16) | ((b'E' as u64) << 8) | (0x20u64 + u64::from(ev))
    }

    fn test_bit(bits: &[u8], bit: u16) -> bool {
        let idx = (bit as usize) / 8;
        idx < bits.len() && (bits[idx] & (1u8 << (bit & 7))) != 0
    }

    fn probe_evdev_kind(fd: RawFd, fallback_path: &Path) -> EvdevKind {
        let mut ev_bits = [0u8; 8];
        let rc = unsafe {
            libc::ioctl(
                fd,
                eviocgbit(0, ev_bits.len()) as _,
                ev_bits.as_mut_ptr(),
            )
        };
        if rc < 0 {
            return infer_kind_from_path(fallback_path);
        }
        if test_bit(&ev_bits, EV_REL) {
            let mut rel_bits = [0u8; 4];
            let r = unsafe {
                libc::ioctl(
                    fd,
                    eviocgbit(EV_REL as u8, rel_bits.len()) as _,
                    rel_bits.as_mut_ptr(),
                )
            };
            if r >= 0 && test_bit(&rel_bits, REL_X) && test_bit(&rel_bits, REL_Y) {
                return EvdevKind::Mouse;
            }
        }
        if test_bit(&ev_bits, EV_ABS) {
            let mut abs_bits = [0u8; 8];
            let r = unsafe {
                libc::ioctl(
                    fd,
                    eviocgbit(EV_ABS as u8, abs_bits.len()) as _,
                    abs_bits.as_mut_ptr(),
                )
            };
            if r >= 0 && test_bit(&abs_bits, ABS_X) && test_bit(&abs_bits, ABS_Y) {
                return EvdevKind::Tablet;
            }
        }
        if test_bit(&ev_bits, EV_KEY) {
            let mut key_bits = [0u8; 96];
            let r = unsafe {
                libc::ioctl(
                    fd,
                    eviocgbit(EV_KEY as u8, key_bits.len()) as _,
                    key_bits.as_mut_ptr(),
                )
            };
            if r >= 0 && !test_bit(&key_bits, BTN_LEFT) {
                return EvdevKind::Keyboard;
            }
        }
        infer_kind_from_path(fallback_path)
    }

    fn open_one(path: &Path, want_grab: bool) -> Result<PreparedEvdev, String> {
        let cpath = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| format!("invalid evdev path '{}'", path.display()))?;
        let raw_fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if raw_fd < 0 {
            return Err(format!(
                "open evdev '{}': {}",
                path.display(),
                io::Error::last_os_error()
            ));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let kind = probe_evdev_kind(fd.as_raw_fd(), path);
        let mut grabbed = false;
        if want_grab {
            let rc = unsafe { libc::ioctl(fd.as_raw_fd(), EVIOCGRAB as _, 1usize) };
            if rc == 0 {
                grabbed = true;
            } else {
                eprintln!(
                    "kido-vmm: warning: EVIOCGRAB failed on '{}': {}",
                    path.display(),
                    io::Error::last_os_error()
                );
            }
        }
        Ok(PreparedEvdev {
            path: path.to_path_buf(),
            kind,
            fd,
            grabbed,
        })
    }

    pub fn prepare_evdev_devices(
        specs: &[EvdevSpec],
        want_grab: bool,
    ) -> Result<Vec<PreparedEvdev>, String> {
        let mut out = Vec::new();
        let mut seen_canon: Vec<PathBuf> = Vec::new();
        for spec in specs {
            match spec {
                EvdevSpec::Auto => {
                    let discovered = discover_by_id_paths(Path::new("/dev/input/by-id"));
                    for (path, _) in discovered {
                        let canon = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
                        if seen_canon.contains(&canon) {
                            continue;
                        }
                        match open_one(&path, want_grab) {
                            Ok(dev) => {
                                seen_canon.push(canon);
                                out.push(dev);
                            }
                            Err(e) => {
                                eprintln!("kido-vmm: evdev auto skip '{}': {e}", path.display());
                            }
                        }
                    }
                }
                EvdevSpec::Path(path) => {
                    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.clone());
                    if seen_canon.contains(&canon) {
                        continue;
                    }
                    let dev = open_one(path, want_grab)?;
                    seen_canon.push(canon);
                    out.push(dev);
                }
            }
        }
        Ok(out)
    }

    pub fn spawn_evdev_readers(
        devices: Vec<PreparedEvdev>,
        keyboard: Arc<VirtioInput>,
        tablet: Arc<VirtioInput>,
        mouse: Arc<VirtioInput>,
    ) -> Result<EvdevHostPool, String> {
        let stop = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::with_capacity(devices.len());
        for dev in devices {
            let target = match dev.kind {
                EvdevKind::Keyboard => Arc::clone(&keyboard),
                EvdevKind::Tablet => Arc::clone(&tablet),
                EvdevKind::Mouse => Arc::clone(&mouse),
            };
            let stop_flag = Arc::clone(&stop);
            let path_display = dev.path.display().to_string();
            let kind = dev.kind;
            let fd = dev.fd;
            let grabbed = dev.grabbed;
            let handle = thread::Builder::new()
                .name("kido-evdev-in".to_string())
                .spawn(move || {
                    evdev_reader_loop(fd, grabbed, &path_display, kind, target, stop_flag);
                })
                .map_err(|e| format!("spawn evdev reader thread: {e}"))?;
            threads.push(handle);
        }
        Ok(EvdevHostPool { stop, threads })
    }

    fn evdev_reader_loop(
        fd: OwnedFd,
        grabbed: bool,
        path: &str,
        kind: EvdevKind,
        target: Arc<VirtioInput>,
        stop: Arc<AtomicBool>,
    ) {
        let raw_fd = fd.as_raw_fd();
        let mut chord = GrabReleaseChord::new(grabbed);
        let mut acc = EvdevFrameAccumulator::new();
        let mut pfd = libc::pollfd {
            fd: raw_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let mut buf = [0u8; LINUX_INPUT_EVENT_64_SIZE * 32];

        eprintln!(
            "kido-vmm: evdev passthrough active: {path} (kind={kind:?}, grab={grabbed})"
        );

        while !stop.load(Ordering::Acquire) {
            pfd.revents = 0;
            let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
            if rc < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if rc == 0 {
                continue;
            }
            if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                break;
            }
            if (pfd.revents & libc::POLLIN) == 0 {
                continue;
            }
            loop {
                let n = unsafe {
                    libc::read(raw_fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len())
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::WouldBlock {
                        break;
                    }
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return;
                }
                if n == 0 {
                    return;
                }
                let n = n as usize;
                let usable = n - (n % LINUX_INPUT_EVENT_64_SIZE);
                for chunk in buf[..usable].chunks_exact(LINUX_INPUT_EVENT_64_SIZE) {
                    if let Some(ev) = decode_linux_input_event(chunk) {
                        if chord.observe(ev) {
                            unsafe {
                                let _ = libc::ioctl(raw_fd, EVIOCGRAB as _, 0usize);
                            }
                            eprintln!(
                                "kido-vmm: evdev grab released via RightCtrl+RightAlt on {path}"
                            );
                            // Synthesize release for chord modifiers inside the guest.
                            target.push_events(&[
                                VirtioInputEvent::key(KEY_RIGHTCTRL, 0),
                                VirtioInputEvent::key(KEY_RIGHTALT, 0),
                                VirtioInputEvent::syn_report(),
                            ]);
                            continue;
                        }
                        if let Some(frame) = acc.push(ev) {
                            target.push_events(&frame);
                        }
                    }
                }
            }
        }

        if chord.is_grabbed() {
            unsafe {
                let _ = libc::ioctl(raw_fd, EVIOCGRAB as _, 0usize);
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(unused_imports)]
pub use linux_impl::{prepare_evdev_devices, spawn_evdev_readers};

#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
pub fn prepare_evdev_devices(
    specs: &[EvdevSpec],
    _want_grab: bool,
) -> Result<Vec<PreparedEvdev>, String> {
    if specs.is_empty() {
        return Ok(Vec::new());
    }
    Err("--input-evdev is only supported on Linux hosts".to_string())
}
