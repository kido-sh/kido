//! Control `AF_UNIX` socket protocol and client (`kido-audio-worker ctl ...`).
//!
//! Enforces lockfile-guarded socket binding, inode-verified unlink on drop, mutual
//! same-UID credential verification (`SO_PEERCRED`), bounded `Read::take` request parsing,
//! and off-lock `list-sources` execution so slow host probes never stall audio ticks.

use std::io::{BufReader, Read, Write};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kido_audio_ipc::protocol::{validate_vm_id, MicPolicy};
use kido_audio_ipc::transport::{
    prepare_secure_socket_path, record_socket_inode, unlink_if_same_inode, verify_same_uid,
    BoundSocketIdentity, SocketLockGuard,
};

use crate::router::{AudioRouter, InjectionTarget};
use crate::wav::decode_wav_file_to_stereo_48k;

const MAX_CTL_LINE_BYTES: usize = 4096;
const CTL_READ_DEADLINE: Duration = Duration::from_secs(2);
const CTL_READ_SLICE: Duration = Duration::from_millis(250);

enum ControlReadError {
    Empty,
    Oversized,
    TimedOutOrIo,
}

fn read_control_line_with_deadline(
    stream: &mut UnixStream,
    max_bytes: usize,
    deadline: Instant,
) -> Result<String, ControlReadError> {
    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 512];
    loop {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return Err(ControlReadError::TimedOutOrIo);
        };
        let _ = stream.set_read_timeout(Some(rem.min(CTL_READ_SLICE).max(Duration::from_millis(1))));
        let limit = (max_bytes + 1).saturating_sub(buf.len()).min(chunk.len());
        match stream.read(&mut chunk[..limit]) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(nl_pos) = chunk[..n].iter().position(|&b| b == b'\n') {
                    buf.extend_from_slice(&chunk[..=nl_pos]);
                    if buf.len() > max_bytes {
                        return Err(ControlReadError::Oversized);
                    }
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > max_bytes {
                    return Err(ControlReadError::Oversized);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => return Err(ControlReadError::TimedOutOrIo),
        }
    }
    if buf.is_empty() {
        return Err(ControlReadError::Empty);
    }
    String::from_utf8(buf).map_err(|_| ControlReadError::TimedOutOrIo)
}

/// Lockfile-guarded, inode-verified control socket listener.
pub struct BoundControlListener {
    listener: UnixListener,
    path: PathBuf,
    inode: BoundSocketIdentity,
    _lock: SocketLockGuard,
}

impl BoundControlListener {
    pub fn bind(path: &Path) -> Result<Self, String> {
        let lock = prepare_secure_socket_path(path)?;
        let listener = UnixListener::bind(path)
            .map_err(|e| format!("bind control socket '{}': {e}", path.display()))?;
        let inode = match record_socket_inode(path) {
            Ok(id) => id,
            Err(e) => {
                let _ = std::fs::remove_file(path);
                return Err(e);
            }
        };
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("set control listener nonblocking: {e}"))?;
        Ok(Self {
            listener,
            path: path.to_path_buf(),
            inode,
            _lock: lock,
        })
    }

    pub fn accept(&self) -> std::io::Result<(UnixStream, std::os::unix::net::SocketAddr)> {
        self.listener.accept()
    }
}

impl Drop for BoundControlListener {
    fn drop(&mut self) {
        unlink_if_same_inode(&self.path, self.inode);
    }
}

/// Parsed control socket command.
#[derive(Debug, Clone, PartialEq)]
pub enum ControlCommand {
    ListVms,
    ListSources,
    SetMic { vm_id: String, policy: MicPolicy },
    SetGain { vm_id: String, gain: f32 },
    MuteOut { vm_id: String, muted: bool },
    Duck { vm_id: String, factor: f32 },
    Inject { target: InjectionTarget, wav_path: PathBuf },
    Status,
    Shutdown,
}

impl ControlCommand {
    pub fn parse_line(line: &str) -> Result<Self, String> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Err("empty control command".to_string());
        }
        let mut parts = trimmed.splitn(3, char::is_whitespace);
        let cmd = parts.next().unwrap_or("");
        match cmd {
            "list-vms" => Ok(Self::ListVms),
            "list-sources" => Ok(Self::ListSources),
            "status" => Ok(Self::Status),
            "shutdown" => Ok(Self::Shutdown),
            "set-mic" => {
                let vm_id = parts.next().ok_or_else(|| {
                    "usage: set-mic <vm_id> <share|exclusive:TARGET|mute>".to_string()
                })?;
                let pol_raw = parts.next().ok_or_else(|| {
                    "usage: set-mic <vm_id> <share|exclusive:TARGET|mute>".to_string()
                })?;
                validate_vm_id(vm_id)?;
                let policy = MicPolicy::parse(pol_raw)?;
                Ok(Self::SetMic {
                    vm_id: vm_id.to_string(),
                    policy,
                })
            }
            "set-gain" => {
                let vm_id = parts
                    .next()
                    .ok_or_else(|| "usage: set-gain <vm_id> <0.0..2.0>".to_string())?;
                let gain_raw = parts
                    .next()
                    .ok_or_else(|| "usage: set-gain <vm_id> <0.0..2.0>".to_string())?;
                validate_vm_id(vm_id)?;
                let gain = gain_raw
                    .trim()
                    .parse::<f32>()
                    .map_err(|_| format!("invalid gain '{gain_raw}'"))?;
                if !gain.is_finite() || !(0.0..=2.0).contains(&gain) {
                    return Err(format!("gain must be within 0.0..=2.0 (got {gain})"));
                }
                Ok(Self::SetGain {
                    vm_id: vm_id.to_string(),
                    gain,
                })
            }
            "mute-out" => {
                let vm_id = parts
                    .next()
                    .ok_or_else(|| "usage: mute-out <vm_id> <on|off>".to_string())?;
                let state = parts
                    .next()
                    .ok_or_else(|| "usage: mute-out <vm_id> <on|off>".to_string())?
                    .trim();
                validate_vm_id(vm_id)?;
                let muted = match state.to_ascii_lowercase().as_str() {
                    "on" | "1" | "true" => true,
                    "off" | "0" | "false" => false,
                    other => {
                        return Err(format!(
                            "invalid mute-out state '{other}' (expected on or off)"
                        ))
                    }
                };
                Ok(Self::MuteOut {
                    vm_id: vm_id.to_string(),
                    muted,
                })
            }
            "duck" => {
                let vm_id = parts
                    .next()
                    .ok_or_else(|| "usage: duck <vm_id> <0.0..1.0>".to_string())?;
                let fac_raw = parts
                    .next()
                    .ok_or_else(|| "usage: duck <vm_id> <0.0..1.0>".to_string())?;
                validate_vm_id(vm_id)?;
                let factor = fac_raw
                    .trim()
                    .parse::<f32>()
                    .map_err(|_| format!("invalid duck factor '{fac_raw}'"))?;
                if !factor.is_finite() || !(0.0..=1.0).contains(&factor) {
                    return Err(format!(
                        "duck factor must be within 0.0..=1.0 (got {factor})"
                    ));
                }
                Ok(Self::Duck {
                    vm_id: vm_id.to_string(),
                    factor,
                })
            }
            "inject" => {
                let target_raw = parts
                    .next()
                    .ok_or_else(|| "usage: inject <vm_id|all> <path.wav>".to_string())?;
                let path_raw = parts
                    .next()
                    .ok_or_else(|| "usage: inject <vm_id|all> <path.wav>".to_string())?
                    .trim();
                if path_raw.is_empty() {
                    return Err("usage: inject <vm_id|all> <path.wav>".to_string());
                }
                let target = if target_raw.eq_ignore_ascii_case("all") {
                    InjectionTarget::All
                } else {
                    validate_vm_id(target_raw)?;
                    InjectionTarget::Vm(target_raw.to_string())
                };
                Ok(Self::Inject {
                    target,
                    wav_path: PathBuf::from(path_raw),
                })
            }
            other => Err(format!("unknown control command '{other}'")),
        }
    }
}

/// Executes a parsed control command against the shared [`AudioRouter`].
pub fn execute_control_command(
    cmd: ControlCommand,
    router: &Arc<Mutex<AudioRouter>>,
    shutdown: &Arc<AtomicBool>,
) -> Result<String, String> {
    match cmd {
        ControlCommand::ListVms => {
            let vms = router.lock().unwrap().list_vms();
            let mut out = String::new();
            for vm in vms {
                out.push_str(&format!(
                    "vm={} gen={} playback={}:{} capture={}:{} mic={} gain={:.2} duck={:.2} muted={} drops={} underruns={} injected_frames={}\n",
                    vm.vm_id,
                    vm.generation,
                    if vm.playback_open { "open" } else { "closed" },
                    if vm.playback_started { "run" } else { "stop" },
                    if vm.capture_open { "open" } else { "closed" },
                    if vm.capture_started { "run" } else { "stop" },
                    vm.mic_policy,
                    vm.gain,
                    vm.duck_factor,
                    if vm.output_muted { "on" } else { "off" },
                    vm.capture_drops,
                    vm.playback_underruns,
                    vm.injected_frames_remaining,
                ));
            }
            Ok(out)
        }
        ControlCommand::ListSources => {
            // Enumerate host sources strictly OUTSIDE router.lock() so slow pw-dump probes
            // never stall real-time audio ticks or IPC threads.
            let backend = router.lock().unwrap().backend();
            let raw_sources = backend.list_sources();
            let claims = router.lock().unwrap().exclusive_claims_snapshot();
            let mut out = String::new();
            for src in raw_sources {
                let owner_str = claims.get(&src.id).map(String::as_str).unwrap_or("-");
                out.push_str(&format!(
                    "id={} backend={} default={} exclusive_owner={} name={}\n",
                    src.id,
                    src.backend,
                    if src.is_default { "yes" } else { "no" },
                    owner_str,
                    src.name,
                ));
            }
            Ok(out)
        }
        ControlCommand::SetMic { vm_id, policy } => {
            // Refresh off-lock backend source cache when pinning an exclusive source so
            // hot-plugged device serial/name aliases resolve without holding router.lock().
            if matches!(policy, MicPolicy::Exclusive(_)) {
                let backend = router.lock().unwrap().backend();
                let _ = backend.list_sources();
            }
            router.lock().unwrap().set_mic_policy(&vm_id, policy.clone())?;
            Ok(format!("vm={vm_id} mic={policy}\n"))
        }
        ControlCommand::SetGain { vm_id, gain } => {
            router.lock().unwrap().set_gain(&vm_id, gain)?;
            Ok(format!("vm={vm_id} gain={gain:.2}\n"))
        }
        ControlCommand::MuteOut { vm_id, muted } => {
            router.lock().unwrap().set_output_muted(&vm_id, muted)?;
            Ok(format!(
                "vm={vm_id} mute_out={}\n",
                if muted { "on" } else { "off" }
            ))
        }
        ControlCommand::Duck { vm_id, factor } => {
            router.lock().unwrap().set_duck(&vm_id, factor)?;
            Ok(format!("vm={vm_id} duck={factor:.2}\n"))
        }
        ControlCommand::Inject { target, wav_path } => {
            let decoded = decode_wav_file_to_stereo_48k(&wav_path)?;
            let dur_ms = decoded.duration_ms();
            let target_label = match &target {
                InjectionTarget::All => "all".to_string(),
                InjectionTarget::Vm(id) => id.clone(),
            };
            let frames = router
                .lock()
                .unwrap()
                .inject_pcm(target, &decoded.stereo_48k)?;
            Ok(format!(
                "injected target={target_label} frames_48k={frames} duration_ms={dur_ms} src_rate={} src_ch={} src_bits={}\n",
                decoded.source_sample_rate,
                decoded.source_channels,
                decoded.source_bits_per_sample,
            ))
        }
        ControlCommand::Status => {
            let r = router.lock().unwrap();
            Ok(format!(
                "backend={} vms={} ticks={} sample_rate=48000 channels=2\n",
                r.backend_name(),
                r.vm_count(),
                r.tick_count()
            ))
        }
        ControlCommand::Shutdown => {
            shutdown.store(true, Ordering::Release);
            Ok("shutting down\n".to_string())
        }
    }
}

/// Handles a single control client connection (same-UID verified, strictly bounded read
/// with an absolute wall-clock deadline across partial reads).
pub fn handle_control_client(
    mut stream: UnixStream,
    router: &Arc<Mutex<AudioRouter>>,
    shutdown: &Arc<AtomicBool>,
) {
    let deadline = Instant::now() + CTL_READ_DEADLINE;
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    if let Err(e) = verify_same_uid(stream.as_raw_fd()) {
        let _ = writeln!(stream, "ERR {e}");
        return;
    }

    let line = match read_control_line_with_deadline(&mut stream, MAX_CTL_LINE_BYTES, deadline) {
        Ok(line) => line,
        Err(ControlReadError::Empty) => {
            let _ = writeln!(stream, "ERR empty control request");
            return;
        }
        Err(ControlReadError::Oversized) => {
            let _ = writeln!(
                stream,
                "ERR oversized control request (max {MAX_CTL_LINE_BYTES} bytes)"
            );
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
            return;
        }
        Err(ControlReadError::TimedOutOrIo) => {
            let _ = writeln!(stream, "ERR invalid or timed-out control request");
            return;
        }
    };

    match ControlCommand::parse_line(&line)
        .and_then(|cmd| execute_control_command(cmd, router, shutdown))
    {
        Ok(body) => {
            let _ = write!(stream, "OK\n{body}");
        }
        Err(e) => {
            let _ = writeln!(stream, "ERR {e}");
        }
    }
}

/// Sends a single control command over the control `AF_UNIX` socket and verifies server UID.
pub fn send_control_command(ctl_socket: &Path, command_line: &str) -> Result<String, String> {
    let mut stream = UnixStream::connect(ctl_socket)
        .map_err(|e| format!("connect control socket '{}': {e}", ctl_socket.display()))?;
    verify_same_uid(stream.as_raw_fd())?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    writeln!(stream, "{}", command_line.trim())
        .map_err(|e| format!("write control command: {e}"))?;
    let _ = stream.shutdown(std::net::Shutdown::Write);

    let mut resp = String::new();
    let mut reader = BufReader::new(stream.take(1024 * 1024));
    reader
        .read_to_string(&mut resp)
        .map_err(|e| format!("read control response: {e}"))?;
    if let Some(rest) = resp.strip_prefix("OK\n") {
        Ok(rest.to_string())
    } else if let Some(err) = resp.strip_prefix("ERR ") {
        Err(err.trim().to_string())
    } else if resp.trim() == "OK" {
        Ok(String::new())
    } else {
        Err(format!("unexpected control response: {}", resp.trim()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_command_parsing_covers_all_verbs() {
        assert_eq!(
            ControlCommand::parse_line("list-vms").unwrap(),
            ControlCommand::ListVms
        );
        assert_eq!(
            ControlCommand::parse_line("list-sources").unwrap(),
            ControlCommand::ListSources
        );
        assert_eq!(
            ControlCommand::parse_line("set-mic vm1 exclusive:usb-mic-1").unwrap(),
            ControlCommand::SetMic {
                vm_id: "vm1".to_string(),
                policy: MicPolicy::Exclusive("usb-mic-1".to_string())
            }
        );
        assert_eq!(
            ControlCommand::parse_line("set-gain vm1 1.5").unwrap(),
            ControlCommand::SetGain {
                vm_id: "vm1".to_string(),
                gain: 1.5
            }
        );
        assert_eq!(
            ControlCommand::parse_line("mute-out vm1 on").unwrap(),
            ControlCommand::MuteOut {
                vm_id: "vm1".to_string(),
                muted: true
            }
        );
        assert_eq!(
            ControlCommand::parse_line("inject all /tmp/prompt.wav").unwrap(),
            ControlCommand::Inject {
                target: InjectionTarget::All,
                wav_path: PathBuf::from("/tmp/prompt.wav")
            }
        );
        assert!(ControlCommand::parse_line("set-gain vm1 3.5").is_err());
        assert!(ControlCommand::parse_line("mute-out vm1 maybe").is_err());
    }

    #[test]
    fn control_line_reader_enforces_absolute_deadline_across_partial_writes() {
        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        let sender = std::thread::spawn(move || {
            for _ in 0..8 {
                if writer.write_all(b"a").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(35));
            }
        });
        let started = Instant::now();
        let res = read_control_line_with_deadline(
            &mut reader,
            MAX_CTL_LINE_BYTES,
            started + Duration::from_millis(120),
        );
        assert!(matches!(res, Err(ControlReadError::TimedOutOrIo)));
        assert!(
            started.elapsed() < Duration::from_millis(300),
            "absolute deadline failed across partial reads: {:?}",
            started.elapsed()
        );
        let _ = sender.join();
    }
}
