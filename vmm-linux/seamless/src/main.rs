//! Entry point for `kido-seamless`, the host Linux Wayland seamless window client.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use kido_seamless::agent_conn::{AgentConnection, AgentEndpoint};
use kido_seamless::demo::run_self_test_window;
use kido_seamless::gbm::GbmAllocator;
use kido_seamless::protocol::{
    monotonic_time_ms, FrameAckPayload, FrameReadyPayload, HelloMessage, WindowKey,
    WindowListMessage, AGENT_MSG_FRAME_READY, AGENT_MSG_HELLO, AGENT_MSG_WINDOW_LIST,
};
use kido_seamless::vk_client::VkSeamlessClient;
use kido_seamless::vmm_input::{VmmInputClient, VmmInputEndpoint};
use kido_seamless::wallpaper::read_gnome_wallpaper;
use kido_seamless::wayland::{SeamlessWaylandClient, HostAction};

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

#[derive(Debug, Default)]
struct CliArgs {
    wayland_display: Option<String>,
    seamless_sock: Option<PathBuf>,
    agent_endpoint: Option<AgentEndpoint>,
    vm_id: u32,
    render_node: Option<PathBuf>,
    sync_wallpaper: bool,
    wallpaper_file: Option<PathBuf>,
    vmm_native: bool,
    vmm_input_ws: Option<VmmInputEndpoint>,
    force_shm: bool,
    self_test_window: bool,
    duration_ms: u64,
    width: u32,
    height: u32,
}

fn print_usage() {
    eprintln!(
        "Usage: kido-seamless [OPTIONS]\n\
         \n\
         Live Seamless options:\n\
           --seamless-sock <path>     kido-vk-worker AF_UNIX SOCK_SEQPACKET socket\n\
           --agent-vsock <cid>:<port>  Guest kido-seamless-agent AF_VSOCK endpoint\n\
           --agent-tcp <host>:<port>   Guest kido-seamless-agent TCP endpoint\n\
           --agent-unix <path>         Guest kido-seamless-agent AF_UNIX stream socket\n\
           --vm-id <u32>               VM namespace ID for multi-VM window tracking (default: 0)\n\
           --sync-wallpaper            Read GNOME gsettings wallpaper once and push to guest\n\
           --wallpaper-file <path>     Explicit PNG/JPEG wallpaper path for --sync-wallpaper\n\
           --vmm-native                Force VMM-Native display-crop mode (auto-enabled on guest HELLO)\n\
           --vmm-input-ws <addr|url>   kido-vmm --web-display WebSocket for zero-TCC hardware HID input\n\
         \n\
         Wayland / GPU options:\n\
           --wayland-display <name>    Wayland display name or absolute socket path\n\
           --render-node <path>        Explicit /dev/dri/renderD* node for libgbm.so.1\n\
           --force-shm                 Disable GBM DMA-BUF and use wl_shm AR24 fallback\n\
         \n\
         Standalone visual verification:\n\
           --self-test-window          Open a transparent rounded-corner AR24 glass card\n\
           --demo-glass-window         Alias for --self-test-window\n\
           --duration-ms <u64>         Auto-exit self-test after N ms (default: 0 = manual close)\n\
           --width <u32>               Self-test card width in logical px (default: 560)\n\
           --height <u32>              Self-test card height in logical px (default: 360)\n\
           -h, --help                  Show this help message"
    );
}

fn parse_args() -> Result<Option<CliArgs>, String> {
    let mut cfg = CliArgs {
        width: 560,
        height: 360,
        ..CliArgs::default()
    };
    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(None);
            }
            "--wayland-display" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--wayland-display requires a value".to_string())?;
                cfg.wayland_display = Some(v);
            }
            "--seamless-sock" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--seamless-sock requires a path".to_string())?;
                cfg.seamless_sock = Some(PathBuf::from(v));
            }
            "--agent-vsock" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--agent-vsock requires <cid>:<port>".to_string())?;
                cfg.agent_endpoint = Some(AgentEndpoint::parse_vsock(&v)?);
            }
            "--agent-tcp" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--agent-tcp requires <host>:<port>".to_string())?;
                cfg.agent_endpoint = Some(AgentEndpoint::Tcp(v));
            }
            "--agent-unix" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--agent-unix requires a path".to_string())?;
                cfg.agent_endpoint = Some(AgentEndpoint::Unix(PathBuf::from(v)));
            }
            "--vm-id" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--vm-id requires a u32".to_string())?;
                cfg.vm_id = v.parse().map_err(|_| format!("invalid --vm-id '{v}'"))?;
            }
            "--render-node" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--render-node requires a path".to_string())?;
                cfg.render_node = Some(PathBuf::from(v));
            }
            "--sync-wallpaper" => {
                cfg.sync_wallpaper = true;
            }
            "--wallpaper-file" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--wallpaper-file requires a path".to_string())?;
                cfg.wallpaper_file = Some(PathBuf::from(v));
                cfg.sync_wallpaper = true;
            }
            "--vmm-native" => {
                cfg.vmm_native = true;
            }
            "--vmm-input-ws" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--vmm-input-ws requires <host:port> or ws://...".to_string())?;
                cfg.vmm_input_ws = Some(VmmInputEndpoint::parse(&v)?);
            }
            "--force-shm" => {
                cfg.force_shm = true;
            }
            "--self-test-window" | "--demo-glass-window" => {
                cfg.self_test_window = true;
            }
            "--duration-ms" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--duration-ms requires a u64".to_string())?;
                cfg.duration_ms = v
                    .parse()
                    .map_err(|_| format!("invalid --duration-ms '{v}'"))?;
            }
            "--width" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--width requires a u32".to_string())?;
                cfg.width = v.parse().map_err(|_| format!("invalid --width '{v}'"))?;
            }
            "--height" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--height requires a u32".to_string())?;
                cfg.height = v.parse().map_err(|_| format!("invalid --height '{v}'"))?;
            }
            other => {
                return Err(format!("unknown argument '{other}' (try --help)"));
            }
        }
    }
    Ok(Some(cfg))
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_signal as *const () as usize;
        // Explicitly omit SA_RESTART so blocking syscalls/poll wake promptly on SIGINT/SIGTERM.
        sa.sa_flags = 0;
        libc::sigemptyset(&mut sa.sa_mask);
        let _ = libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        let _ = libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
    }
}

fn flush_frame_acks_best_effort(
    wl: &mut SeamlessWaylandClient,
    agent: &mut AgentConnection,
) {
    for ack in wl.take_frame_acks() {
        let _ = agent.queue_frame_ack(FrameAckPayload {
            wid: ack.wid,
            seq: ack.seq,
            status: ack.status,
        });
    }
    let _ = agent.flush_nonblock();
}

#[inline]
fn wake_poll_from_idle(last_activity: &mut Instant, next_poll_at: &mut Instant) {
    let now = Instant::now();
    *last_activity = now;
    // Wake immediately when sleeping on the 100 ms idle cadence without turning
    // high-rate active pointer motion into > 60 Hz display polls.
    if next_poll_at.saturating_duration_since(now) > Duration::from_millis(16) {
        *next_poll_at = now;
    }
}

#[allow(clippy::too_many_arguments)]
fn flush_host_actions(
    wl: &mut SeamlessWaylandClient,
    agent: &mut AgentConnection,
    vmm_input: &mut Option<VmmInputClient>,
    hid_display_dims: Option<(u32, u32)>,
    vmm_native_mode: bool,
    sync_wallpaper: bool,
    last_activity: &mut Instant,
    next_poll_at: &mut Instant,
    last_vmm_input_warn: &mut Option<Instant>,
) -> Result<(), String> {
    let actions = wl.take_actions();
    if actions.is_empty() {
        return Ok(());
    }
    let mut queued_agent = false;
    for action in actions {
        match action {
            HostAction::Input { vm_id, event } => {
                if vmm_native_mode {
                    wake_poll_from_idle(last_activity, next_poll_at);
                }
                if let Some(vmm) = vmm_input.as_mut() {
                    let win_geom = wl
                        .window(WindowKey::new(vm_id, event.wid))
                        .map(|w| (w.guest_x, w.guest_y, w.guest_scale_120));
                    // Flush prior agent control events (e.g. FOCUS/RAISE) before emitting
                    // subsequent HID packets so guest focus ordering is preserved.
                    if queued_agent {
                        let _ = agent.flush_nonblock()?;
                        queued_agent = false;
                    }
                    match vmm.dispatch_input_event(&event, win_geom, hid_display_dims) {
                        Ok(true) => continue,
                        Ok(false) => {}
                        Err(e) => {
                            let should_log = last_vmm_input_warn
                                .is_none_or(|t| t.elapsed() >= Duration::from_secs(2));
                            if should_log {
                                eprintln!("kido-seamless: vmm-input-ws send skipped ({e})");
                                *last_vmm_input_warn = Some(Instant::now());
                            }
                            continue;
                        }
                    }
                }
                agent.queue_input_event(event)?;
                queued_agent = true;
            }
            HostAction::ParkGuestPointer => {
                if vmm_native_mode {
                    wake_poll_from_idle(last_activity, next_poll_at);
                }
                if let Some(vmm) = vmm_input.as_mut() {
                    if let Err(e) = vmm.send_park_pointer() {
                        let should_log = last_vmm_input_warn
                            .is_none_or(|t| t.elapsed() >= Duration::from_secs(2));
                        if should_log {
                            eprintln!("kido-seamless: vmm-input-ws send skipped ({e})");
                            *last_vmm_input_warn = Some(Instant::now());
                        }
                    }
                }
            }
            HostAction::WindowPosSync { pos, .. } => {
                if sync_wallpaper {
                    agent.queue_window_pos_sync(pos)?;
                    queued_agent = true;
                }
            }
            HostAction::PopupDismissed(_) | HostAction::WindowCloseRequested(_) => {}
        }
    }
    if queued_agent {
        let _ = agent.flush_nonblock()?;
    }
    if let Some(vmm) = vmm_input.as_ref() {
        wl.set_vmm_input_mode(vmm.is_open());
    }
    Ok(())
}

fn run_live_session(cfg: &CliArgs, wl: &mut SeamlessWaylandClient) -> Result<(), String> {
    if cfg.force_shm {
        return Err(
            "--force-shm is only supported with --self-test-window; live mode requires GBM AR24 DMA-BUF"
                .to_string(),
        );
    }
    if !wl.can_use_gbm_dmabuf() {
        return Err(
            "live Seamless Mode requires libgbm.so.1 and Wayland zwp_linux_dmabuf_v1 AR24 linear support"
                .to_string(),
        );
    }
    wl.set_allow_shm_fallback(false);

    let vk_sock = cfg
        .seamless_sock
        .as_deref()
        .ok_or_else(|| "live mode requires --seamless-sock <unix_path>".to_string())?;
    let endpoint = cfg.agent_endpoint.as_ref().ok_or_else(|| {
        "live mode requires one of --agent-vsock, --agent-tcp, or --agent-unix".to_string()
    })?;

    let mut vk = VkSeamlessClient::connect(vk_sock)?;
    vk.set_stop_flag(&STOP_REQUESTED);
    let ping = vk.ping()?;
    if ping.status != 0 {
        return Err(format!(
            "kido-vk-worker seamless PING returned non-zero status {}",
            ping.status
        ));
    }

    let mut agent = AgentConnection::connect(endpoint)?;
    let hello = HelloMessage::host_default(cfg.vm_id, wl.can_use_gbm_dmabuf(), cfg.sync_wallpaper);
    agent.queue_hello(&hello)?;

    if cfg.sync_wallpaper {
        match read_gnome_wallpaper(cfg.wallpaper_file.as_deref()) {
            Ok(img) => {
                eprintln!(
                    "kido-seamless: pushing host wallpaper '{}' ({} bytes, {:?})",
                    img.path.display(),
                    img.bytes.len(),
                    img.format
                );
                agent.queue_wallpaper(img.format.wire_format(), &img.bytes)?;
            }
            Err(e) => {
                eprintln!("kido-seamless: wallpaper sync skipped ({e})");
            }
        }
    }
    let _ = agent.flush_nonblock()?;

    let mut vmm_input = cfg.vmm_input_ws.clone().map(|ep| {
        let mut client = VmmInputClient::new(ep);
        let ready = client.wait_connected(Duration::from_millis(250));
        wl.set_vmm_input_mode(ready);
        wl.set_hid_edge_resize(true);
        eprintln!(
            "kido-seamless: vmm-input-ws {} ({} target={})",
            if ready { "connected" } else { "connecting" },
            client.endpoint().connect_addr,
            client.endpoint().redacted_ws_target(),
        );
        client
    });
    let mut last_vmm_input_warn: Option<Instant> = None;

    let mut vm_id = cfg.vm_id;
    let mut vmm_native_mode = cfg.vmm_native;
    let mut has_display_seq = false;
    let mut last_display_seq: u32 = 0;
    let mut last_display_dims: (u32, u32) = (0, 0);
    let mut hid_display_dims: Option<(u32, u32)> = None;
    let mut last_activity = Instant::now();
    let mut next_poll_at = Instant::now();
    let mut vmm_native_presents: u64 = 0;
    let summary = wl.summary();
    eprintln!(
        "kido-seamless: connected (vm_id={} mode={} dmabuf_ar24_linear={} gbm_node={} cursor={} hid_input={})",
        vm_id,
        if vmm_native_mode { "vmm-native" } else { "auto" },
        summary.dmabuf_ar24_linear_supported,
        summary.gbm_render_node.as_deref().unwrap_or("none"),
        if summary.cursor_shape_supported {
            "wp-cursor-shape-v1"
        } else {
            "wl-shm-ar24"
        },
        vmm_input.is_some(),
    );

    while !STOP_REQUESTED.load(Ordering::Relaxed) {
        if let Some(ref mut vmm) = vmm_input {
            vmm.poll_step();
            wl.set_vmm_input_mode(vmm.is_open());
        }
        let vmm_interest = vmm_input.as_ref().and_then(VmmInputClient::poll_interest);
        let mut pfds = [
            libc::pollfd {
                fd: wl.raw_fd(),
                events: libc::POLLIN
                    | if wl.has_pending_tx() {
                        libc::POLLOUT
                    } else {
                        0
                    },
                revents: 0,
            },
            libc::pollfd {
                fd: agent.raw_fd(),
                events: libc::POLLIN
                    | if agent.has_pending_tx() {
                        libc::POLLOUT
                    } else {
                        0
                    },
                revents: 0,
            },
            libc::pollfd {
                fd: vmm_interest.map_or(-1, |(fd, _)| fd),
                events: vmm_interest.map_or(0, |(_, ev)| ev),
                revents: 0,
            },
        ];
        let nfds = if vmm_interest.is_some() { 3 } else { 2 };

        let base_timeout_ms: libc::c_int = if vmm_native_mode {
            let now = Instant::now();
            let poll_rem = next_poll_at.saturating_duration_since(now);
            let wait = match wl.next_vmm_native_present_delay(
                now,
                has_display_seq,
                last_display_seq,
            ) {
                Some(dirty_rem) => poll_rem.min(dirty_rem),
                None => poll_rem,
            };
            if wait.is_zero() {
                0
            } else {
                wait.as_millis().clamp(1, 100) as libc::c_int
            }
        } else {
            50
        };
        let mut poll_timeout_ms: libc::c_int = match wl.next_resize_deadline_ms() {
            Some(dl) => {
                let rem = dl.saturating_sub(monotonic_time_ms()).min(base_timeout_ms as u64);
                rem as libc::c_int
            }
            None => base_timeout_ms,
        };
        if let Some(vmm_dl) = vmm_input.as_ref().and_then(VmmInputClient::next_deadline) {
            let rem_ms = vmm_dl
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(poll_timeout_ms.max(0) as u128) as libc::c_int;
            poll_timeout_ms = rem_ms;
        }

        let rc = unsafe {
            libc::poll(
                pfds.as_mut_ptr(),
                nfds as libc::nfds_t,
                poll_timeout_ms,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("poll main loop failed: {err}"));
        }

        if (pfds[0].revents & libc::POLLOUT) != 0 {
            let _ = wl.flush_nonblock()?;
        }
        if (pfds[0].revents & libc::POLLIN) != 0 && !wl.pump_nonblocking()? {
            eprintln!("kido-seamless: Wayland compositor closed connection");
            break;
        }
        if (pfds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            eprintln!("kido-seamless: Wayland socket hung up");
            break;
        }

        if nfds == 3 && pfds[2].revents != 0 {
            if let Some(ref mut vmm) = vmm_input {
                vmm.poll_step();
                wl.set_vmm_input_mode(vmm.is_open());
            }
        }

        // Flush coalesced interactive resize requests on deadline.
        wl.poll_resize_emissions(monotonic_time_ms());

        // Forward interactive Wayland input/resize events to the guest immediately
        // before any blocking GBM DMA-BUF import, GPU blit, or vk.evict_dmabuf IPC.
        flush_host_actions(
            wl,
            &mut agent,
            &mut vmm_input,
            hid_display_dims,
            vmm_native_mode,
            cfg.sync_wallpaper,
            &mut last_activity,
            &mut next_poll_at,
            &mut last_vmm_input_warn,
        )?;

        // Flush deferred/coalesced SCStream frames on newly configured or newly released slots
        // before processing fresher incoming agent frames.
        if let Err(e) = wl.flush_pending_frames(&mut vk) {
            flush_frame_acks_best_effort(wl, &mut agent);
            return Err(e);
        }

        if (pfds[1].revents & libc::POLLOUT) != 0 {
            let _ = agent.flush_nonblock()?;
        }
        if (pfds[1].revents & libc::POLLIN) != 0 {
            if !agent.read_available()? {
                eprintln!("kido-seamless: guest agent closed connection");
                break;
            }
            while let Some((hdr, payload)) = agent.next_frame()? {
                match hdr.msg_type {
                    AGENT_MSG_HELLO => {
                        if let Ok(peer) = HelloMessage::decode_json(&payload) {
                            if cfg.vm_id == 0 && peer.vm_id != 0 {
                                vm_id = peer.vm_id;
                            }
                            if peer.is_vmm_native() && !vmm_native_mode {
                                vmm_native_mode = true;
                                last_activity = Instant::now();
                                next_poll_at = Instant::now();
                            }
                            if vmm_input.is_some() {
                                wl.set_hid_edge_resize(peer.ax_trusted != Some(true));
                            }
                            eprintln!(
                                "kido-seamless: peer HELLO role={} mode={} vm_id={} ax_trusted={:?}",
                                peer.role, peer.mode, peer.vm_id, peer.ax_trusted
                            );
                        }
                    }
                    AGENT_MSG_WINDOW_LIST => {
                        let list = WindowListMessage::decode_json(&payload)?;
                        let target_vm = list.vm_id.unwrap_or(vm_id);
                        wl.sync_window_list(target_vm, &list.windows)?;
                        if vmm_native_mode {
                            last_activity = Instant::now();
                            next_poll_at = Instant::now();
                        }
                    }
                    AGENT_MSG_FRAME_READY => {
                        let frame = FrameReadyPayload::decode(&payload)?;
                        if let Err(e) = wl.present_guest_frame(vm_id, frame, &mut vk) {
                            flush_frame_acks_best_effort(wl, &mut agent);
                            return Err(e);
                        }
                    }
                    _ => {}
                }
            }
        }
        if (pfds[1].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            eprintln!("kido-seamless: guest agent socket hung up");
            break;
        }

        if let Err(e) = wl.flush_pending_frames(&mut vk) {
            flush_frame_acks_best_effort(wl, &mut agent);
            return Err(e);
        }
        for ack in wl.take_frame_acks() {
            agent.queue_frame_ack(FrameAckPayload {
                wid: ack.wid,
                seq: ack.seq,
                status: ack.status,
            })?;
        }

        // VMM-Native mode: poll kido-vk-worker display_present_seq (60 Hz active / 10 Hz idle)
        // and crop+mask each mapped window directly from WindowServer's latest scanout VkImage.
        if vmm_native_mode {
            let now = Instant::now();
            wl.reconcile_expired_resizes(now)?;
            let mut seq_changed = false;
            if now >= next_poll_at {
                let poll_resp = vk.poll_display()?;
                if poll_resp.status == 0
                    && poll_resp.has_display_seq()
                    && poll_resp.src_width > 0
                    && poll_resp.src_height > 0
                {
                    let seq = poll_resp.blit_us;
                    let dims = (poll_resp.src_width, poll_resp.src_height);
                    if !has_display_seq || seq != last_display_seq || dims != last_display_dims {
                        seq_changed = true;
                        has_display_seq = true;
                        last_display_seq = seq;
                        last_display_dims = dims;
                        hid_display_dims = Some(dims);
                        last_activity = now;
                    }
                }
                let cadence = if last_activity.elapsed() < Duration::from_millis(500) {
                    Duration::from_millis(16)
                } else {
                    Duration::from_millis(100)
                };
                next_poll_at = Instant::now() + cadence;
            }
            if has_display_seq
                && (seq_changed
                    || wl.has_vmm_native_ready_dirty_windows(now, last_display_seq))
            {
                let committed = wl.present_vmm_native_windows(
                    last_display_dims.0,
                    last_display_dims.1,
                    last_display_seq,
                    seq_changed,
                    &mut vk,
                )?;
                vmm_native_presents = vmm_native_presents.saturating_add(committed as u64);
                if committed > 0 {
                    last_activity = Instant::now();
                }
            }
        }

        // Evict freed DMA-BUF cookies from kido-vk-worker cache; propagate transport errors
        // so timeouts or worker EOF trigger clean session teardown instead of seq desync.
        for cookie in wl.take_evicted_dmabuf_cookies() {
            vk.evict_dmabuf(cookie)?;
        }

        // Forward any remaining actions produced during window list sync or resize snap-back.
        flush_host_actions(
            wl,
            &mut agent,
            &mut vmm_input,
            hid_display_dims,
            vmm_native_mode,
            cfg.sync_wallpaper,
            &mut last_activity,
            &mut next_poll_at,
            &mut last_vmm_input_warn,
        )?;
        let _ = wl.flush_nonblock()?;
    }

    if vmm_native_mode {
        eprintln!(
            "kido-seamless: vmm-native summary: display_seq={} display={}x{} window_presents={} wl_protocol_errors={}",
            last_display_seq,
            last_display_dims.0,
            last_display_dims.1,
            vmm_native_presents,
            wl.wl_error_count(),
        );
    }

    wl.destroy_all_windows()?;
    for cookie in wl.take_evicted_dmabuf_cookies() {
        let _ = vk.evict_dmabuf(cookie);
    }
    Ok(())
}

fn main() {
    install_signal_handlers();
    let cfg = match parse_args() {
        Ok(Some(c)) => c,
        Ok(None) => return,
        Err(e) => {
            eprintln!("kido-seamless error: {e}");
            std::process::exit(2);
        }
    };

    let gbm = if cfg.force_shm {
        None
    } else {
        match GbmAllocator::open(cfg.render_node.as_deref()) {
            Ok(alloc) => Some(alloc),
            Err(e) => {
                eprintln!("kido-seamless: libgbm unavailable ({e}); using wl_shm AR24 fallback");
                None
            }
        }
    };

    let mut wl = match SeamlessWaylandClient::connect(
        cfg.wayland_display.as_deref(),
        gbm,
        cfg.force_shm,
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("kido-seamless error: {e}");
            std::process::exit(1);
        }
    };

    let res = if cfg.self_test_window {
        run_self_test_window(&mut wl, cfg.width, cfg.height, cfg.duration_ms, &STOP_REQUESTED)
    } else {
        run_live_session(&cfg, &mut wl)
    };

    if let Err(e) = res {
        eprintln!("kido-seamless error: {e}");
        std::process::exit(1);
    }
}
