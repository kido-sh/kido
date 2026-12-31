//! PipeWire host audio backend for desktop Linux hosts (Raspberry Pi OS, Ubuntu, GNOME).
//!
//! Probes `pw-cat --help` once at startup for PipeWire 1.0 vs 1.2+ `--raw` flag support,
//! enforces 8-byte stereo `f32` frame-aligned carry buffers across non-blocking pipe I/O,
//! returns explicit EOF/error on child death or microphone unplug, bounds `pw-dump` with a
//! strict timeout, and pins exclusive microphones with `target.object` + `node.dont-fallback=true`.

#[cfg(target_os = "linux")]
use std::ffi::CStr;
use std::io::{Read, Write};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use kido_audio_ipc::protocol::validate_mic_target;

use super::{HostAudioBackend, HostAudioSourceInfo, HostInputSource, HostOutputSink};
use crate::mixer::{CANONICAL_CHANNELS, CANONICAL_SAMPLE_RATE, DEFAULT_TICK_FRAMES};

#[cfg(target_os = "linux")]
const LIBPIPEWIRE_SONAME: &[u8] = b"libpipewire-0.3.so.0\0";

/// 1 stereo `f32` frame = 2 channels x 4 bytes = 8 bytes.
const STEREO_F32_FRAME_BYTES: usize = 8;
/// Maximum queued bytes in `PipeWireSink` carry buffer (4 ticks = 40 ms).
const MAX_SINK_PENDING_BYTES: usize = DEFAULT_TICK_FRAMES * STEREO_F32_FRAME_BYTES * 4;
const PW_PROBE_TIMEOUT: Duration = Duration::from_millis(500);
const PW_DUMP_TIMEOUT: Duration = Duration::from_millis(1500);
const MAX_PW_DUMP_BYTES: usize = 2 * 1024 * 1024;

/// Result of probing `libpipewire-0.3.so.0` via `dlopen`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipeWireLibProbe {
    pub loaded: bool,
    pub version: Option<String>,
}

/// Probes `libpipewire-0.3.so.0` dynamically via `dlopen`/`dlsym("pw_get_library_version")`.
pub fn probe_libpipewire() -> PipeWireLibProbe {
    #[cfg(target_os = "linux")]
    unsafe {
        let handle = libc::dlopen(
            LIBPIPEWIRE_SONAME.as_ptr().cast::<libc::c_char>(),
            libc::RTLD_LAZY | libc::RTLD_LOCAL,
        );
        if handle.is_null() {
            return PipeWireLibProbe {
                loaded: false,
                version: None,
            };
        }
        let sym = libc::dlsym(handle, c"pw_get_library_version".as_ptr());
        let version = if sym.is_null() {
            None
        } else {
            let func: extern "C" fn() -> *const libc::c_char = std::mem::transmute(sym);
            let ptr = func();
            if ptr.is_null() {
                None
            } else {
                Some(CStr::from_ptr(ptr).to_string_lossy().into_owned())
            }
        };
        libc::dlclose(handle);
        PipeWireLibProbe {
            loaded: true,
            version,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        PipeWireLibProbe {
            loaded: false,
            version: None,
        }
    }
}

/// Returns candidate PipeWire socket paths for the current user session.
pub fn candidate_pipewire_sockets() -> Vec<PathBuf> {
    let remote = std::env::var("PIPEWIRE_REMOTE")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "pipewire-0".to_string());
    let mut out = Vec::new();
    if let Ok(dir) = std::env::var("PIPEWIRE_RUNTIME_DIR") {
        if !dir.is_empty() {
            out.push(PathBuf::from(dir).join(&remote));
        }
    }
    if let Ok(dir) = std::env::var("XDG_RUNTIME_DIR") {
        if !dir.is_empty() {
            let p = PathBuf::from(dir).join(&remote);
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let uid = unsafe { libc::geteuid() };
        let p = PathBuf::from(format!("/run/user/{uid}/{remote}"));
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// Checks whether a PipeWire daemon is actively accepting connections on its Unix socket.
pub fn is_pipewire_daemon_active() -> bool {
    candidate_pipewire_sockets()
        .iter()
        .any(|p| is_unix_socket_live(p))
}

/// Checks whether a PulseAudio daemon is actively accepting connections.
pub fn is_pulseaudio_daemon_active() -> bool {
    if let Ok(server) = std::env::var("PULSE_SERVER") {
        if let Some(path) = server.strip_prefix("unix:") {
            if is_unix_socket_live(Path::new(path)) {
                return true;
            }
        }
    }
    let mut candidates = Vec::new();
    if let Ok(dir) = std::env::var("XDG_RUNTIME_DIR") {
        if !dir.is_empty() {
            candidates.push(PathBuf::from(dir).join("pulse").join("native"));
        }
    }
    #[cfg(target_os = "linux")]
    {
        let uid = unsafe { libc::geteuid() };
        let p = PathBuf::from(format!("/run/user/{uid}/pulse/native"));
        if !candidates.contains(&p) {
            candidates.push(p);
        }
    }
    candidates.iter().any(|p| is_unix_socket_live(p))
}

/// Returns the active desktop sound server name if PipeWire or PulseAudio is live.
pub fn detect_active_sound_server() -> Option<&'static str> {
    if is_pipewire_daemon_active() {
        return Some("pipewire");
    }
    if is_pulseaudio_daemon_active() {
        return Some("pulseaudio");
    }
    None
}

fn is_unix_socket_live(path: &Path) -> bool {
    if !path.exists() {
        return false;
    }
    UnixStream::connect(path).is_ok()
}

fn find_executable_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
}

/// Runs a short helper command (`pw-cat --help` or `pw-dump`) with a hard wall-clock
/// deadline and bounded stdout capture, killing and reaping the child on timeout.
fn run_command_bounded(
    bin: &Path,
    args: &[&str],
    timeout: Duration,
    max_bytes: usize,
) -> Result<String, String> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", bin.display()))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| format!("{} missing stdout pipe", bin.display()))?;
    set_nonblocking_fd(stdout.as_raw_fd());

    let deadline = Instant::now() + timeout;
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut eof = false;

    while Instant::now() < deadline {
        match stdout.read(&mut chunk) {
            Ok(0) => {
                eof = true;
                break;
            }
            Ok(n) => {
                let take = n.min(max_bytes.saturating_sub(out.len()));
                out.extend_from_slice(&chunk[..take]);
                if out.len() >= max_bytes {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if let Ok(Some(_)) = child.try_wait() {
                    // Drain any final bytes after process exit.
                    while let Ok(n) = stdout.read(&mut chunk) {
                        if n == 0 {
                            break;
                        }
                        let take = n.min(max_bytes.saturating_sub(out.len()));
                        out.extend_from_slice(&chunk[..take]);
                    }
                    eof = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }

    if !eof {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!(
            "{} timed out after {}ms",
            bin.display(),
            timeout.as_millis()
        ));
    }

    // After stdout closes (EOF), wait cleanly until `deadline` for child exit status
    // rather than killing immediately on a single non-blocking try_wait().
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "{} did not exit before {}ms deadline",
                        bin.display(),
                        timeout.as_millis()
                    ));
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{} try_wait failed: {e}", bin.display()));
            }
        }
    };
    if !status.success() {
        return Err(format!("{} exited with {status}", bin.display()));
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Parses `pw-cat --help` output to detect whether this PipeWire build supports `--raw`.
pub fn pw_cat_help_supports_raw(help_text: &str) -> bool {
    help_text.contains("--raw")
}

/// Builds the PipeWire SPA property JSON string for a playback or capture stream.
///
/// When `exclusive_target` is `Some(target)`, emits BOTH `target.object` AND
/// `node.dont-fallback = true` so unplugging the pinned hardware microphone NEVER
/// silently switches a VM onto a different physical microphone.
pub fn build_pipewire_stream_properties(
    stream_name: &str,
    exclusive_target: Option<&str>,
) -> Result<String, String> {
    let clean_name: String = stream_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
        .collect();
    let media_name = if clean_name.is_empty() {
        "kido-audio".to_string()
    } else {
        clean_name
    };

    if let Some(target) = exclusive_target {
        validate_mic_target(target)?;
        Ok(format!(
            "{{ application.name = \"kido-audio-worker\" media.name = \"{media_name}\" target.object = \"{target}\" node.dont-fallback = true node.autoconnect = true }}"
        ))
    } else {
        Ok(format!(
            "{{ application.name = \"kido-audio-worker\" media.name = \"{media_name}\" node.autoconnect = true }}"
        ))
    }
}

/// Builds the `pw-cat` command-line argument vector for a capture stream.
///
/// `use_raw` should be `true` only when `pw-cat --help` advertises `--raw` (PipeWire 1.2+),
/// avoiding fatal `unrecognized option '--raw'` failures on PipeWire 1.0.x.
pub fn build_pw_cat_capture_args(
    stream_name: &str,
    exclusive_target: Option<&str>,
    use_raw: bool,
) -> Result<Vec<String>, String> {
    let props = build_pipewire_stream_properties(stream_name, exclusive_target)?;
    let mut args = vec!["--record".to_string()];
    if use_raw {
        args.push("--raw".to_string());
    }
    args.extend([
        "--rate".to_string(),
        CANONICAL_SAMPLE_RATE.to_string(),
        "--channels".to_string(),
        CANONICAL_CHANNELS.to_string(),
        "--format".to_string(),
        "f32".to_string(),
        "--latency".to_string(),
        "10ms".to_string(),
    ]);
    if let Some(target) = exclusive_target {
        args.push("--target".to_string());
        args.push(target.to_string());
    }
    args.push("--properties".to_string());
    args.push(props);
    args.push("-".to_string());
    Ok(args)
}

/// Builds the `pw-cat` command-line argument vector for the mixed playback stream.
pub fn build_pw_cat_playback_args(stream_name: &str, use_raw: bool) -> Result<Vec<String>, String> {
    let props = build_pipewire_stream_properties(stream_name, None)?;
    let mut args = vec!["--playback".to_string()];
    if use_raw {
        args.push("--raw".to_string());
    }
    args.extend([
        "--rate".to_string(),
        CANONICAL_SAMPLE_RATE.to_string(),
        "--channels".to_string(),
        CANONICAL_CHANNELS.to_string(),
        "--format".to_string(),
        "f32".to_string(),
        "--latency".to_string(),
        "10ms".to_string(),
        "--properties".to_string(),
        props,
        "-".to_string(),
    ]);
    Ok(args)
}

/// Parsed PipeWire `Audio/Source` record including `object.serial` alias for canonicalization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PwSourceRecord {
    pub info: HostAudioSourceInfo,
    pub serial: Option<String>,
}

/// Parses `pw-dump` JSON output (without external JSON crates) to extract `Audio/Source`
/// nodes along with their optional `object.serial` aliases.
pub fn parse_pw_dump_source_records(json: &str) -> Vec<PwSourceRecord> {
    let mut sources: Vec<PwSourceRecord> = Vec::new();
    let mut search_from = 0usize;
    while let Some(rel) = json[search_from..].find("\"Audio/Source\"") {
        let hit = search_from + rel;
        search_from = hit + "\"Audio/Source\"".len();

        let win_start = json[..hit].rfind('{').unwrap_or(0);
        let win_end = json[hit..]
            .find('}')
            .map(|o| hit + o + 1)
            .unwrap_or(json.len());
        let block = &json[win_start..win_end];

        let Some(node_name) = extract_json_string_field(block, "node.name") else {
            continue;
        };
        let desc = extract_json_string_field(block, "node.description")
            .or_else(|| extract_json_string_field(block, "node.nick"))
            .unwrap_or_else(|| node_name.clone());
        let serial = extract_json_scalar_field(block, "object.serial");

        if !sources.iter().any(|s| s.info.id == node_name) {
            sources.push(PwSourceRecord {
                info: HostAudioSourceInfo {
                    id: node_name,
                    name: desc,
                    backend: "pipewire".to_string(),
                    is_default: sources.is_empty(),
                },
                serial,
            });
        }
    }
    sources
}

/// Parses `pw-dump` JSON output (without external JSON crates) to extract `Audio/Source` nodes.
pub fn parse_pw_dump_audio_sources(json: &str) -> Vec<HostAudioSourceInfo> {
    parse_pw_dump_source_records(json)
        .into_iter()
        .map(|r| r.info)
        .collect()
}

/// Resolves a PipeWire target (node.name, object.serial, or description) against a source
/// snapshot to its canonical `node.name`.
pub fn canonicalize_pw_target_with_records(records: &[PwSourceRecord], target: &str) -> String {
    for rec in records {
        if rec.info.id == target || rec.serial.as_deref() == Some(target) {
            return rec.info.id.clone();
        }
    }
    target.to_string()
}

fn extract_json_scalar_field(block: &str, key: &str) -> Option<String> {
    if let Some(s) = extract_json_string_field(block, key) {
        return Some(s);
    }
    let needle = format!("\"{key}\"");
    let pos = block.find(&needle)?;
    let rest = &block[pos + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let digits: String = after
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        None
    } else {
        Some(digits)
    }
}

fn extract_json_string_field(block: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = block.find(&needle)?;
    let rest = &block[pos + needle.len()..];
    let colon = rest.find(':')?;
    let after_colon = rest[colon + 1..].trim_start();
    let quoted = after_colon.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = quoted.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(esc) = chars.next() {
                out.push(esc);
            }
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

fn set_nonblocking_fd(fd: libc::c_int) {
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        if fl >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
        }
    }
}

fn spawn_pw_cat_command(pw_cat: &Path, args: &[String]) -> Command {
    let mut cmd = Command::new(pw_cat);
    cmd.args(args);
    cmd.stderr(Stdio::null());
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                Ok(())
            });
        }
    }
    cmd
}

/// Verifies a freshly spawned `pw-cat` did not immediately exit with an argument/connect error.
fn verify_child_alive_after_spawn(child: &mut Child, label: &str) -> Result<(), String> {
    std::thread::sleep(Duration::from_millis(5));
    match child.try_wait() {
        Ok(Some(status)) => Err(format!("pw-cat {label} exited immediately with {status}")),
        Ok(None) => Ok(()),
        Err(e) => Err(format!("pw-cat {label} try_wait failed: {e}")),
    }
}

/// Frame-aligned non-blocking byte writer ensuring partial writes never misalign 8-byte
/// stereo `f32` frames.
struct FrameAlignedPipeWriter<W: Write> {
    writer: W,
    pending: Vec<u8>,
    pending_off: usize,
    max_pending_bytes: usize,
}

impl<W: Write> FrameAlignedPipeWriter<W> {
    fn new(writer: W, max_pending_bytes: usize) -> Self {
        Self {
            writer,
            pending: Vec::with_capacity(max_pending_bytes.min(32 * 1024)),
            pending_off: 0,
            max_pending_bytes: max_pending_bytes.max(STEREO_F32_FRAME_BYTES),
        }
    }

    fn write_frames(&mut self, samples: &[f32]) -> Result<(), String> {
        // First drain any already-queued bytes (especially any partial 8-byte frame tail).
        self.flush_pending()?;

        let incoming_frames = samples.len() / 2;
        if incoming_frames == 0 {
            return Ok(());
        }
        let incoming_bytes = incoming_frames * STEREO_F32_FRAME_BYTES;
        let queued = self.pending.len().saturating_sub(self.pending_off);

        // If the pipe is backpressured past our cap, drop whole incoming frames cleanly
        // WITHOUT ever discarding an in-flight partial frame tail!
        if queued + incoming_bytes > self.max_pending_bytes {
            return Ok(());
        }

        if self.pending_off > 0 && self.pending_off == self.pending.len() {
            self.pending.clear();
            self.pending_off = 0;
        } else if self.pending_off > 4096 {
            self.pending.drain(..self.pending_off);
            self.pending_off = 0;
        }

        self.pending.reserve(incoming_bytes);
        for &s in &samples[..incoming_frames * 2] {
            self.pending.extend_from_slice(&s.to_le_bytes());
        }

        self.flush_pending()
    }

    fn flush_pending(&mut self) -> Result<(), String> {
        while self.pending_off < self.pending.len() {
            match self.writer.write(&self.pending[self.pending_off..]) {
                Ok(0) => {
                    return Err("pw-cat playback pipe closed (EOF)".to_string());
                }
                Ok(n) => {
                    self.pending_off += n;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("pw-cat playback write failed: {e}")),
            }
        }
        if self.pending_off >= self.pending.len() {
            self.pending.clear();
            self.pending_off = 0;
        }
        Ok(())
    }
}

/// Frame-aligned non-blocking byte reader preserving 0..7 leftover bytes across reads so
/// stereo `f32` frames and L/R channels can never drift or misalign.
struct FrameAlignedPipeReader<R: Read> {
    reader: R,
    carry: [u8; STEREO_F32_FRAME_BYTES],
    carry_len: usize,
    raw_buf: Vec<u8>,
}

impl<R: Read> FrameAlignedPipeReader<R> {
    fn new(reader: R) -> Self {
        Self {
            reader,
            carry: [0u8; STEREO_F32_FRAME_BYTES],
            carry_len: 0,
            raw_buf: Vec::with_capacity(4096),
        }
    }

    fn read_frames(&mut self, dst: &mut [f32]) -> Result<usize, String> {
        dst.fill(0.0);
        let want_frames = dst.len() / 2;
        if want_frames == 0 {
            return Ok(0);
        }
        let target_bytes = want_frames * STEREO_F32_FRAME_BYTES;
        if self.raw_buf.len() < target_bytes {
            self.raw_buf.resize(target_bytes, 0);
        }

        // Seed raw_buf with leftover carry bytes from the prior read.
        let mut total = self.carry_len;
        if total > 0 {
            self.raw_buf[..total].copy_from_slice(&self.carry[..total]);
            self.carry_len = 0;
        }

        while total < target_bytes {
            match self.reader.read(&mut self.raw_buf[total..target_bytes]) {
                Ok(0) => {
                    return Err("pw-cat capture stream closed (EOF)".to_string());
                }
                Ok(n) => total += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("pw-cat capture read failed: {e}")),
            }
        }

        let complete_frames = total / STEREO_F32_FRAME_BYTES;
        let complete_bytes = complete_frames * STEREO_F32_FRAME_BYTES;
        let rem = total - complete_bytes;
        if rem > 0 {
            self.carry[..rem].copy_from_slice(&self.raw_buf[complete_bytes..total]);
            self.carry_len = rem;
        }

        let out_samples = complete_frames * 2;
        for (slot, b) in dst[..out_samples]
            .iter_mut()
            .zip(self.raw_buf[..complete_bytes].chunks_exact(4))
        {
            let v = f32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            *slot = if v.is_finite() { v } else { 0.0 };
        }
        Ok(out_samples)
    }
}

/// PipeWire host audio backend.
pub struct PipeWireHostBackend {
    pw_cat: PathBuf,
    pw_dump: Option<PathBuf>,
    supports_raw_flag: bool,
    lib_version: Option<String>,
    /// Cached `pw-dump` source snapshot refreshed off the 10ms tick thread (on startup
    /// and `list_sources()`) so `open_shared_input` and `canonicalize_source_id` never
    /// fork/exec `pw-dump` on the real-time tick thread or under `router.lock()`.
    cached_sources: Mutex<Option<Vec<PwSourceRecord>>>,
}

impl PipeWireHostBackend {
    pub fn try_new() -> Result<Self, String> {
        if !is_pipewire_daemon_active() {
            return Err("PipeWire daemon socket is not active".to_string());
        }
        let probe = probe_libpipewire();
        let pw_cat = find_executable_in_path("pw-cat")
            .ok_or_else(|| "PipeWire daemon active but 'pw-cat' binary not found in PATH".to_string())?;
        let help = run_command_bounded(&pw_cat, &["--help"], PW_PROBE_TIMEOUT, 64 * 1024)
            .or_else(|_| run_command_bounded(&pw_cat, &["--help"], PW_PROBE_TIMEOUT, 64 * 1024))
            .unwrap_or_default();
        let supports_raw_flag = pw_cat_help_supports_raw(&help);
        let pw_dump = find_executable_in_path("pw-dump");
        let initial_sources = pw_dump.as_ref().and_then(|bin| {
            run_command_bounded(bin, &[], PW_DUMP_TIMEOUT, MAX_PW_DUMP_BYTES)
                .ok()
                .map(|json| parse_pw_dump_source_records(&json))
        });
        Ok(Self {
            pw_cat,
            pw_dump,
            supports_raw_flag,
            lib_version: probe.version,
            cached_sources: Mutex::new(initial_sources),
        })
    }

    pub fn library_version(&self) -> Option<&str> {
        self.lib_version.as_deref()
    }
}

struct PipeWireSink {
    child: Child,
    writer: FrameAlignedPipeWriter<ChildStdin>,
}

impl HostOutputSink for PipeWireSink {
    fn write_stereo_f32_48k(&mut self, samples: &[f32]) -> Result<(), String> {
        if let Ok(Some(st)) = self.child.try_wait() {
            return Err(format!("pw-cat playback exited ({st})"));
        }
        self.writer.write_frames(samples)
    }
}

impl Drop for PipeWireSink {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct PipeWireSource {
    child: Child,
    reader: FrameAlignedPipeReader<ChildStdout>,
}

impl HostInputSource for PipeWireSource {
    fn read_stereo_f32_48k(&mut self, dst: &mut [f32]) -> Result<usize, String> {
        if let Ok(Some(st)) = self.child.try_wait() {
            return Err(format!("pw-cat capture exited ({st})"));
        }
        self.reader.read_frames(dst)
    }
}

impl Drop for PipeWireSource {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn canonicalize_pw_target_strict(
    records: Option<&[PwSourceRecord]>,
    target: &str,
) -> Result<String, String> {
    let is_numeric_serial = !target.is_empty() && target.bytes().all(|b| b.is_ascii_digit());
    match records {
        Some(recs) => {
            let resolved = canonicalize_pw_target_with_records(recs, target);
            if is_numeric_serial
                && resolved == target
                && !recs.iter().any(|r| r.info.id == target)
            {
                return Err(format!(
                    "unresolved PipeWire numeric source serial '{target}'"
                ));
            }
            Ok(resolved)
        }
        None => {
            if is_numeric_serial {
                Err(format!(
                    "PipeWire source snapshot unavailable to resolve numeric serial '{target}'"
                ))
            } else {
                Ok(target.to_string())
            }
        }
    }
}

impl HostAudioBackend for PipeWireHostBackend {
    fn name(&self) -> &'static str {
        "pipewire"
    }

    fn canonicalize_source_id(&self, target: &str) -> Result<String, String> {
        let guard = self.cached_sources.lock().unwrap();
        canonicalize_pw_target_strict(guard.as_deref(), target)
    }

    fn list_sources(&self) -> Vec<HostAudioSourceInfo> {
        let Some(ref pw_dump) = self.pw_dump else {
            return Vec::new();
        };
        if let Ok(json) = run_command_bounded(pw_dump, &[], PW_DUMP_TIMEOUT, MAX_PW_DUMP_BYTES) {
            let records = parse_pw_dump_source_records(&json);
            let out: Vec<HostAudioSourceInfo> = records.iter().map(|r| r.info.clone()).collect();
            *self.cached_sources.lock().unwrap() = Some(records);
            return out;
        }
        self.cached_sources
            .lock()
            .unwrap()
            .as_deref()
            .map(|r| r.iter().map(|x| x.info.clone()).collect())
            .unwrap_or_default()
    }

    fn open_output(&self) -> Result<Box<dyn HostOutputSink>, String> {
        let args = build_pw_cat_playback_args("kido-audio-mix", self.supports_raw_flag)?;
        let mut cmd = spawn_pw_cat_command(&self.pw_cat, &args);
        cmd.stdin(Stdio::piped()).stdout(Stdio::null());
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("spawn pw-cat playback failed: {e}"))?;
        if let Err(e) = verify_child_alive_after_spawn(&mut child, "playback") {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "pw-cat playback missing stdin pipe".to_string())?;
        set_nonblocking_fd(stdin.as_raw_fd());
        Ok(Box::new(PipeWireSink {
            child,
            writer: FrameAlignedPipeWriter::new(stdin, MAX_SINK_PENDING_BYTES),
        }))
    }

    fn open_exclusive_input(&self, target: &str) -> Result<Box<dyn HostInputSource>, String> {
        let args =
            build_pw_cat_capture_args("kido-audio-mic-exclusive", Some(target), self.supports_raw_flag)?;
        let mut cmd = spawn_pw_cat_command(&self.pw_cat, &args);
        cmd.stdin(Stdio::null()).stdout(Stdio::piped());
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("spawn pw-cat exclusive capture failed: {e}"))?;
        if let Err(e) = verify_child_alive_after_spawn(&mut child, "exclusive capture") {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "pw-cat capture missing stdout pipe".to_string())?;
        set_nonblocking_fd(stdout.as_raw_fd());
        Ok(Box::new(PipeWireSource {
            child,
            reader: FrameAlignedPipeReader::new(stdout),
        }))
    }

    fn open_shared_input(
        &self,
        excluded_targets: &[String],
    ) -> Result<Box<dyn HostInputSource>, String> {
        // When another VM holds an exclusive claim on a physical mic, read ONLY from the
        // cached off-tick `pw-dump` snapshot (never blocking the 10ms tick thread!) and
        // fail closed if no unclaimed source is known.
        let explicit_target = if excluded_targets.is_empty() {
            None
        } else {
            let guard = self.cached_sources.lock().unwrap();
            let records = guard.as_deref().ok_or_else(|| {
                "PipeWire source snapshot unavailable; failing closed for shared capture".to_string()
            })?;
            let unclaimed = records
                .iter()
                .find(|r| {
                    !excluded_targets.iter().any(|ex| {
                        ex == &r.info.id || r.serial.as_deref() == Some(ex.as_str())
                    })
                })
                .ok_or_else(|| "all PipeWire capture sources are exclusively claimed".to_string())?;
            Some(unclaimed.info.id.clone())
        };
        let args = build_pw_cat_capture_args(
            "kido-audio-mic-shared",
            explicit_target.as_deref(),
            self.supports_raw_flag,
        )?;
        let mut cmd = spawn_pw_cat_command(&self.pw_cat, &args);
        cmd.stdin(Stdio::null()).stdout(Stdio::piped());
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("spawn pw-cat shared capture failed: {e}"))?;
        if let Err(e) = verify_child_alive_after_spawn(&mut child, "shared capture") {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "pw-cat capture missing stdout pipe".to_string())?;
        set_nonblocking_fd(stdout.as_raw_fd());
        Ok(Box::new(PipeWireSource {
            child,
            reader: FrameAlignedPipeReader::new(stdout),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusive_pipewire_properties_and_pw10_vs_pw12_raw_flag() {
        let props = build_pipewire_stream_properties(
            "kido-mic-vm1",
            Some("alsa_input.usb-C-Media_USB_Mic-00.mono-fallback"),
        )
        .unwrap();
        assert!(props.contains("target.object = \"alsa_input.usb-C-Media_USB_Mic-00.mono-fallback\""));
        assert!(props.contains("node.dont-fallback = true"));

        // PipeWire 1.0 (use_raw = false) omits --raw.
        let args_10 = build_pw_cat_capture_args(
            "kido-mic-vm1",
            Some("alsa_input.usb-C-Media_USB_Mic-00.mono-fallback"),
            false,
        )
        .unwrap();
        assert!(!args_10.contains(&"--raw".to_string()));
        assert!(args_10.contains(&"--target".to_string()));

        // PipeWire 1.2+ (use_raw = true) includes --raw.
        let args_12 = build_pw_cat_capture_args("kido-mic-vm1", None, true).unwrap();
        assert!(args_12.contains(&"--raw".to_string()));
        assert!(!pw_cat_help_supports_raw("Usage: pw-cat --playback --rate 48000"));
        assert!(pw_cat_help_supports_raw("  -a, --raw   Raw audio mode"));

        let shared = build_pipewire_stream_properties("kido-mic-shared", None).unwrap();
        assert!(!shared.contains("node.dont-fallback"));
        assert!(!shared.contains("target.object"));
    }

    #[test]
    fn frame_aligned_pipe_reader_and_writer_preserve_8byte_alignment_and_detect_eof() {
        // Simulate a non-blocking pipe that only accepts 3 bytes per write() call!
        struct ChoppyWriter {
            max_per_call: usize,
            out: Vec<u8>,
            eof: bool,
        }
        impl Write for ChoppyWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if self.eof {
                    return Ok(0);
                }
                let n = buf.len().min(self.max_per_call);
                self.out.extend_from_slice(&buf[..n]);
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let mut fw = FrameAlignedPipeWriter::new(
            ChoppyWriter {
                max_per_call: 3,
                out: Vec::new(),
                eof: false,
            },
            1024,
        );
        let samples = vec![0.25f32, -0.5f32, 0.75f32, -0.25f32]; // 2 frames = 16 bytes
        fw.write_frames(&samples).unwrap();
        assert_eq!(fw.writer.out.len(), 16);

        // Simulate a choppy non-blocking reader returning 3 bytes, then 5 bytes, then 2, then 6, then EOF!
        struct ChoppyReader {
            chunks: Vec<Vec<u8>>,
            idx: usize,
        }
        impl Read for ChoppyReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.idx >= self.chunks.len() {
                    return Ok(0);
                }
                let c = &self.chunks[self.idx];
                self.idx += 1;
                if c.is_empty() {
                    return Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "eagain"));
                }
                let n = c.len().min(buf.len());
                buf[..n].copy_from_slice(&c[..n]);
                Ok(n)
            }
        }

        let raw = fw.writer.out.clone();
        let mut fr = FrameAlignedPipeReader::new(ChoppyReader {
            chunks: vec![
                raw[0..3].to_vec(),
                vec![], // WouldBlock after 3 bytes -> cached in carry
                raw[3..8].to_vec(), // completes frame 0 (8 bytes == target_bytes)
                raw[8..10].to_vec(),
                raw[10..16].to_vec(), // completes frame 1 (8 bytes == target_bytes)
            ],
            idx: 0,
        });

        let mut out = [0.0f32; 2];
        assert_eq!(fr.read_frames(&mut out).unwrap(), 0); // 3 bytes cached in carry
        assert_eq!(fr.read_frames(&mut out).unwrap(), 2); // 3 + 5 = 8 bytes -> frame 0 exact!
        assert_eq!(out, [0.25f32, -0.5f32]);

        assert_eq!(fr.read_frames(&mut out).unwrap(), 2); // 2 + 6 = 8 bytes -> frame 1 exact!
        assert_eq!(out, [0.75f32, -0.25f32]);

        // Next read hits Ok(0) EOF -> explicit error so router reaps dead child!
        assert!(fr.read_frames(&mut out).is_err());

        // Writer EOF also returns explicit error.
        fw.writer.eof = true;
        assert!(fw.write_frames(&samples).is_err());
    }

    #[test]
    fn pw_dump_parser_extracts_audio_sources_and_canonicalizes_serial_aliases() {
        let sample = r#"[
          {
            "id": 42,
            "info": {
              "props": {
                "media.class": "Audio/Sink",
                "node.name": "alsa_output.hdmi-0",
                "node.description": "HDMI Audio"
              }
            }
          },
          {
            "id": 43,
            "info": {
              "props": {
                "object.serial": 1043,
                "media.class": "Audio/Source",
                "node.name": "alsa_input.usb-mic-a",
                "node.description": "USB Podcast Mic A"
              }
            }
          }
        ]"#;
        let records = parse_pw_dump_source_records(sample);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].info.id, "alsa_input.usb-mic-a");
        assert_eq!(records[0].serial.as_deref(), Some("1043"));
        assert!(records[0].info.is_default);
        assert_eq!(
            canonicalize_pw_target_strict(Some(&records), "1043").unwrap(),
            "alsa_input.usb-mic-a"
        );
        assert_eq!(
            canonicalize_pw_target_strict(Some(&records), "alsa_input.usb-mic-a").unwrap(),
            "alsa_input.usb-mic-a"
        );
        // Unresolved numeric serials MUST fail closed instead of bypassing exclusive claims.
        assert!(canonicalize_pw_target_strict(Some(&records), "9999").is_err());
        assert!(canonicalize_pw_target_strict(None, "1043").is_err());
        // Stable node.name remains allowed even if snapshot is currently empty (unplugged USB mic).
        assert_eq!(
            canonicalize_pw_target_strict(None, "alsa_input.usb-mic-a").unwrap(),
            "alsa_input.usb-mic-a"
        );
    }
}
