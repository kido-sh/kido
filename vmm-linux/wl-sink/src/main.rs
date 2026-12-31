//! Standalone `kido-wl-sink` Wayland window and DRM lease display sink binary.

use std::io;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};

use kido_display_ipc::{
    accept_ipc_client_interruptible, bind_and_listen_ipc_socket, connect_ipc_socket,
    recv_kdsp_packet, verify_peer_same_uid, BoundIpcSocket, MAX_DISPLAY_DIM, MIN_DISPLAY_DIM,
};
use kido_wl_sink::client::{WaylandSinkClient, WaylandSinkConfig, DEFAULT_DRM_LEASE_TIMEOUT};
use kido_wl_sink::ergonomics::EscapeChordSpec;

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::Release);
}

#[derive(Debug)]
struct CliOpts {
    ipc_fd: Option<RawFd>,
    ipc_sock: Option<PathBuf>,
    lease_fd_sock: Option<PathBuf>,
    probe: bool,
    sink_cfg: WaylandSinkConfig,
}

fn parse_size(raw: &str) -> Result<(u32, u32), String> {
    let (ws, hs) = raw
        .split_once('x')
        .or_else(|| raw.split_once('X'))
        .ok_or_else(|| format!("invalid --size '{raw}' (expected WxH)"))?;
    let w: u32 = ws
        .parse()
        .map_err(|_| format!("invalid width in --size '{raw}'"))?;
    let h: u32 = hs
        .parse()
        .map_err(|_| format!("invalid height in --size '{raw}'"))?;
    if !(MIN_DISPLAY_DIM..=MAX_DISPLAY_DIM).contains(&w)
        || !(MIN_DISPLAY_DIM..=MAX_DISPLAY_DIM).contains(&h)
    {
        return Err(format!(
            "--size {w}x{h} out of valid range ({MIN_DISPLAY_DIM}..={MAX_DISPLAY_DIM})"
        ));
    }
    Ok((w, h))
}

fn parse_cli<I: IntoIterator<Item = String>>(args: I) -> Result<CliOpts, String> {
    let mut iter = args.into_iter().skip(1);
    let mut ipc_fd = None;
    let mut ipc_sock = None;
    let mut lease_fd_sock = None;
    let mut probe = false;
    let mut sink_cfg = WaylandSinkConfig::default();

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--probe" => probe = true,
            "--fullscreen" => sink_cfg.fullscreen = true,
            "--coherence-alpha" => sink_cfg.coherence_alpha = true,
            "--ipc-fd" => {
                let v = iter.next().ok_or("--ipc-fd requires a value")?;
                let fd: RawFd = v.parse().map_err(|_| format!("invalid --ipc-fd '{v}'"))?;
                if fd < 3 {
                    return Err("--ipc-fd must be >= 3".to_string());
                }
                ipc_fd = Some(fd);
            }
            "--ipc-sock" => {
                let v = iter.next().ok_or("--ipc-sock requires a path")?;
                ipc_sock = Some(PathBuf::from(v));
            }
            "--wayland-display" => {
                let v = iter.next().ok_or("--wayland-display requires a value")?;
                sink_cfg.wayland_display = Some(v);
            }
            "--title" => {
                sink_cfg.title = iter.next().ok_or("--title requires a value")?;
            }
            "--size" => {
                let v = iter.next().ok_or("--size requires WxH")?;
                let (w, h) = parse_size(&v)?;
                sink_cfg.initial_width = w;
                sink_cfg.initial_height = h;
            }
            "--output" => {
                let v = iter.next().ok_or("--output requires a connector name")?;
                sink_cfg.output_name = Some(v);
            }
            "--escape-chord" => {
                let v = iter.next().ok_or("--escape-chord requires a value")?;
                sink_cfg.escape_chord = EscapeChordSpec::parse(&v)?;
            }
            "--drm-lease" => {
                let v = iter.next().ok_or("--drm-lease requires a connector name")?;
                sink_cfg.drm_lease_connector = Some(v);
            }
            "--lease-fd-sock" => {
                let v = iter.next().ok_or("--lease-fd-sock requires a path")?;
                lease_fd_sock = Some(PathBuf::from(v));
            }
            "-h" | "--help" => {
                eprintln!(
                    "Usage: kido-wl-sink [--probe | --drm-lease CONNECTOR [--lease-fd-sock PATH] | --ipc-fd N | --ipc-sock PATH]\n\
                     Options: --wayland-display NAME --title STR --size WxH --output CONNECTOR --fullscreen --escape-chord CHORD --coherence-alpha"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }

    if ipc_fd.is_some() && ipc_sock.is_some() {
        return Err("--ipc-fd and --ipc-sock are mutually exclusive".to_string());
    }
    if lease_fd_sock.is_some() && sink_cfg.drm_lease_connector.is_none() {
        return Err("--lease-fd-sock requires --drm-lease <CONNECTOR>".to_string());
    }
    if !probe && sink_cfg.drm_lease_connector.is_none() && ipc_fd.is_none() && ipc_sock.is_none() {
        return Err("specify one of --probe, --drm-lease, --ipc-fd, or --ipc-sock".to_string());
    }

    Ok(CliOpts {
        ipc_fd,
        ipc_sock,
        lease_fd_sock,
        probe,
        sink_cfg,
    })
}

/// Adopts and validates an inherited `--ipc-fd` BEFORE opening any new descriptors (such as
/// the Wayland socket) so an invalid FD number can never alias a freshly opened descriptor.
fn adopt_and_validate_ipc_fd(raw_fd: RawFd) -> Result<OwnedFd, String> {
    if raw_fd < 3 {
        return Err(format!("invalid --ipc-fd {raw_fd}"));
    }
    let flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(format!(
            "invalid --ipc-fd {raw_fd}: {}",
            io::Error::last_os_error()
        ));
    }
    let mut sock_type: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            raw_fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut sock_type as *mut libc::c_int).cast::<libc::c_void>(),
            &mut len,
        )
    } != 0
    {
        return Err(format!(
            "--ipc-fd {raw_fd} is not a Unix socket: {}",
            io::Error::last_os_error()
        ));
    }
    #[cfg(target_os = "linux")]
    if sock_type != libc::SOCK_SEQPACKET && sock_type != libc::SOCK_STREAM {
        return Err(format!(
            "--ipc-fd {raw_fd} has unsupported socket type {sock_type}"
        ));
    }
    #[cfg(not(target_os = "linux"))]
    if sock_type != libc::SOCK_STREAM {
        return Err(format!(
            "--ipc-fd {raw_fd} has unsupported socket type {sock_type}"
        ));
    }
    unsafe {
        let _ = libc::fcntl(raw_fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
    }
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    verify_peer_same_uid(owned.as_raw_fd())?;
    Ok(owned)
}

fn send_leased_fd_over_unix_sock(sock_path: &Path, leased_fd: RawFd) -> Result<(), String> {
    let conn = connect_ipc_socket(sock_path)?;
    let byte = [b'L'];
    let mut iov = libc::iovec {
        iov_base: byte.as_ptr() as *mut libc::c_void,
        iov_len: 1,
    };
    #[repr(C)]
    union CmsgBuf {
        buf: [u8; 64],
        _align: libc::cmsghdr,
    }
    let mut cmsg_buf = CmsgBuf { buf: [0u8; 64] };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    let fd_bytes = std::mem::size_of::<RawFd>();
    let space = unsafe { libc::CMSG_SPACE(fd_bytes as u32) } as usize;
    msg.msg_control = unsafe { cmsg_buf.buf.as_mut_ptr().cast::<libc::c_void>() };
    msg.msg_controllen = space as _;
    unsafe {
        let cm = libc::CMSG_FIRSTHDR(&msg);
        (*cm).cmsg_level = libc::SOL_SOCKET;
        (*cm).cmsg_type = libc::SCM_RIGHTS;
        (*cm).cmsg_len = libc::CMSG_LEN(fd_bytes as u32) as _;
        std::ptr::copy_nonoverlapping(
            (&leased_fd as *const RawFd).cast::<u8>(),
            libc::CMSG_DATA(cm),
            fd_bytes,
        );
    }
    #[cfg(target_os = "linux")]
    let flags = libc::MSG_NOSIGNAL;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;

    let rc = unsafe { libc::sendmsg(conn.as_raw_fd(), &msg, flags) };
    if rc != 1 {
        return Err(format!(
            "sendmsg leased DRM fd to '{}': {}",
            sock_path.display(),
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn run(opts: CliOpts) -> Result<(), String> {
    unsafe {
        libc::signal(libc::SIGINT, handle_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, handle_signal as *const () as libc::sighandler_t);
    }

    // Adopt and validate inherited --ipc-fd BEFORE opening the Wayland socket.
    let preadopted_ipc = match opts.ipc_fd {
        Some(raw_fd) => Some(adopt_and_validate_ipc_fd(raw_fd)?),
        None => None,
    };

    let mut client = WaylandSinkClient::connect(opts.sink_cfg.clone())?;
    client.bootstrap_and_discover()?;

    if opts.probe {
        let report = client.probe_report();
        println!("{}", report.to_json());
        return Ok(());
    }

    if let Some(ref conn_name) = opts.sink_cfg.drm_lease_connector {
        let leased_fd = client.acquire_drm_lease(conn_name, DEFAULT_DRM_LEASE_TIMEOUT)?;
        if let Some(ref sock_path) = opts.lease_fd_sock {
            send_leased_fd_over_unix_sock(sock_path, leased_fd.as_raw_fd())?;
            println!(
                "{{\"connector\":\"{conn_name}\",\"leased_fd\":{},\"status\":\"leased\",\"handoff\":\"{}\"}}",
                leased_fd.as_raw_fd(),
                sock_path.display()
            );
            let res = client.hold_drm_lease_until_stopped(&STOP_REQUESTED);
            drop(leased_fd);
            return res;
        }
        println!(
            "{{\"connector\":\"{conn_name}\",\"leased_fd\":{},\"status\":\"leased\",\"mode\":\"probe\"}}",
            leased_fd.as_raw_fd()
        );
        let _ = client.destroy_active_drm_lease();
        drop(leased_fd);
        return Ok(());
    }

    // Keep BoundIpcSocket alive until shutdown so its flock lockfile stays held and Drop
    // unlinks the socket only if (st_dev, st_ino) still matches.
    let mut _bound_listener: Option<BoundIpcSocket> = None;
    let ipc_owned: OwnedFd = if let Some(fd) = preadopted_ipc {
        fd
    } else if let Some(ref path) = opts.ipc_sock {
        let bound = bind_and_listen_ipc_socket(path)?;
        eprintln!(
            "kido-wl-sink: listening on {} for kido-vmm connection",
            path.display()
        );
        let accepted =
            match accept_ipc_client_interruptible(bound.listener_fd(), &STOP_REQUESTED)? {
                Some(client_fd) => client_fd,
                None => return Ok(()),
            };
        _bound_listener = Some(bound);
        accepted
    } else {
        unreachable!();
    };

    let ipc_fd = ipc_owned.as_raw_fd();
    client.create_window(Some(ipc_fd))?;

    let wl_fd = client.wayland_fd();
    let mut pfds = [
        libc::pollfd {
            fd: wl_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: ipc_fd,
            events: libc::POLLIN,
            revents: 0,
        },
    ];

    let mut loop_res = Ok(());
    while !STOP_REQUESTED.load(Ordering::Acquire) && !client.close_requested() {
        pfds[0].events = libc::POLLIN | if client.has_pending_wl_tx() { libc::POLLOUT } else { 0 };
        pfds[1].events = libc::POLLIN | if client.has_pending_ipc_tx() { libc::POLLOUT } else { 0 };
        pfds[0].revents = 0;
        pfds[1].revents = 0;

        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 100) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            loop_res = Err(format!("poll failed: {err}"));
            break;
        }
        if (pfds[0].revents & libc::POLLOUT) != 0 {
            if let Err(e) = client.flush_wl_nonblock() {
                loop_res = Err(e);
                break;
            }
        }
        if (pfds[1].revents & libc::POLLOUT) != 0 {
            if let Err(e) = client.flush_ipc_nonblock(ipc_fd) {
                loop_res = Err(e);
                break;
            }
        }
        if (pfds[0].revents & libc::POLLIN) != 0 {
            match client.poll_wayland(Some(ipc_fd)) {
                Ok(true) => {}
                Ok(false) => break,
                Err(e) => {
                    loop_res = Err(e);
                    break;
                }
            }
        } else if (pfds[0].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
            break;
        }

        if (pfds[1].revents & libc::POLLIN) != 0 {
            match recv_kdsp_packet(ipc_fd) {
                Ok(Some((hdr, payload, fds))) => {
                    match client.handle_ipc_message(&hdr, &payload, fds, ipc_fd) {
                        Ok(true) => {}
                        Ok(false) => break,
                        Err(e) => {
                            loop_res = Err(e);
                            break;
                        }
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    loop_res = Err(format!("IPC recv failed: {e}"));
                    break;
                }
            }
        } else if (pfds[1].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
            break;
        }
    }

    let _ = client.perform_quiesce(None);
    loop_res
}

fn main() -> ExitCode {
    match parse_cli(std::env::args()).and_then(run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("kido-wl-sink: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    #[test]
    fn parse_cli_modes_and_validation() {
        let probe = parse_cli(["kido-wl-sink", "--probe"].into_iter().map(String::from)).unwrap();
        assert!(probe.probe);

        let dual = parse_cli(
            [
                "kido-wl-sink",
                "--ipc-sock",
                "/tmp/kido-wl.sock",
                "--output",
                "HDMI-A-2",
                "--fullscreen",
                "--size",
                "8192x8192",
                "--escape-chord",
                "rightctrl+rightalt",
                "--coherence-alpha",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(dual.sink_cfg.output_name.as_deref(), Some("HDMI-A-2"));
        assert!(dual.sink_cfg.fullscreen);
        assert!(dual.sink_cfg.coherence_alpha);
        assert_eq!(
            (dual.sink_cfg.initial_width, dual.sink_cfg.initial_height),
            (8192, 8192)
        );

        let lease = parse_cli(
            [
                "kido-wl-sink",
                "--drm-lease",
                "HDMI-A-2",
                "--lease-fd-sock",
                "/tmp/lease.sock",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(
            lease.sink_cfg.drm_lease_connector.as_deref(),
            Some("HDMI-A-2")
        );
        assert_eq!(
            lease.lease_fd_sock.as_deref(),
            Some(Path::new("/tmp/lease.sock"))
        );

        assert!(parse_cli(["kido-wl-sink"].into_iter().map(String::from)).is_err());
        assert!(parse_cli(["kido-wl-sink", "--ipc-fd", "2"].into_iter().map(String::from)).is_err());
        assert!(parse_cli(
            [
                "kido-wl-sink",
                "--ipc-fd",
                "4",
                "--ipc-sock",
                "/tmp/x.sock"
            ]
            .into_iter()
            .map(String::from)
        )
        .is_err());
        assert!(parse_cli(
            ["kido-wl-sink", "--probe", "--size", "32x32"]
                .into_iter()
                .map(String::from)
        )
        .is_err());
        assert!(parse_cli(
            ["kido-wl-sink", "--lease-fd-sock", "/tmp/x.sock"]
                .into_iter()
                .map(String::from)
        )
        .is_err());
        // Reject invalid / non-socket FD cleanly before touching Wayland.
        assert!(adopt_and_validate_ipc_fd(9999).is_err());
    }
}
