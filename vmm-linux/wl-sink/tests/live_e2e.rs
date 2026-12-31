//! Multi-process end-to-end integration test launching the compiled `kido-wl-sink` binary
//! against a live Unix-socket Wayland compositor enforcing strict `xdg-shell` unmap &
//! post-quiesce reconfigure rules (`--probe`, `--drm-lease` with `--lease-fd-sock` handoff,
//! `SOCK_SEQPACKET` + sealed `memfd` + `/dev/udmabuf` async DMA-BUF + `Quiesce()` +
//! post-quiesce resume + input roundtrip).

use std::collections::HashMap;
use std::io;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(target_os = "linux")]
use std::os::unix::io::RawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use kido_wl_sink::ipc::{
    bind_and_listen_ipc_socket, connect_ipc_socket, create_sealed_staging_fd, recv_kdsp_packet,
    send_kdsp_packet, DamageRect, DisplayInputPayload, DisplayIpcHeader, FrameReleasePayload,
    HelloAckPayload, HelloPayload, PresentPayload, QuiesceAckPayload, QuiesceReqPayload,
    RegisterDmabufSlotPayload, RegisterShmSlotPayload, DRM_FORMAT_ARGB8888, DRM_FORMAT_MOD_LINEAR,
    DRM_FORMAT_XRGB8888, KDSP_ABI_VERSION, KDSP_HELLO_FLAG_FULLSCREEN, KDSP_INPUT_KEY,
    KDSP_INPUT_POINTER_ABS, KDSP_MSG_FRAME_RELEASE, KDSP_MSG_HELLO, KDSP_MSG_HELLO_ACK,
    KDSP_MSG_INPUT_EVENT, KDSP_MSG_OUTPUT_INFO, KDSP_MSG_PRESENT, KDSP_MSG_QUIESCE_ACK,
    KDSP_MSG_QUIESCE_REQ, KDSP_MSG_REGISTER_DMABUF_SLOT, KDSP_MSG_REGISTER_SHM_SLOT,
    KDSP_MSG_SHUTDOWN, KDSP_PRESENT_FLAG_ALPHA, KDSP_PRESENT_FLAG_DMABUF,
    KDSP_PRESENT_FLAG_OPAQUE, KDSP_PRESENT_FLAG_SHM,
};
use kido_wl_sink::protocols::*;
use kido_wl_sink::wire::{WlConnection, WlMsgBuilder, WlMsgReader, WL_DISPLAY_ID};

fn wl_sink_bin() -> PathBuf {
    if let Ok(p) = std::env::var("KIDO_WL_SINK_BIN") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return pb;
        }
    }
    PathBuf::from(env!("CARGO_BIN_EXE_kido-wl-sink"))
}

fn bind_unix_stream_listener(path: &Path) -> OwnedFd {
    let _ = std::fs::remove_file(path);
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = path.to_str().unwrap().as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        addr.sun_path[i] = b as libc::c_char;
    }
    #[cfg(target_os = "linux")]
    let ty = libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    #[cfg(not(target_os = "linux"))]
    let ty = libc::SOCK_STREAM;
    let fd = unsafe { libc::socket(libc::AF_UNIX, ty, 0) };
    assert!(fd >= 0);
    #[cfg(not(target_os = "linux"))]
    unsafe {
        let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        let fl = libc::fcntl(fd, libc::F_GETFL);
        let _ = libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
    }
    assert_eq!(
        unsafe {
            libc::bind(
                fd,
                (&addr as *const libc::sockaddr_un).cast(),
                std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
            )
        },
        0
    );
    assert_eq!(unsafe { libc::listen(fd, 8) }, 0);
    unsafe { OwnedFd::from_raw_fd(fd) }
}

fn connect_ipc_with_retry(path: &Path, timeout: Duration) -> OwnedFd {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(fd) = connect_ipc_socket(path) {
            return fd;
        }
        assert!(
            Instant::now() < deadline,
            "timed out connecting to IPC sock '{}'",
            path.display()
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn create_sealed_shm_with_pattern(size: usize, pattern: [u8; 4]) -> OwnedFd {
    let owned = create_sealed_staging_fd(size).expect("sealed shm");
    let mapped = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            owned.as_raw_fd(),
            0,
        )
    };
    assert_ne!(mapped, libc::MAP_FAILED);
    unsafe {
        let slice = std::slice::from_raw_parts_mut(mapped.cast::<u8>(), size);
        for px in slice.chunks_exact_mut(4) {
            px.copy_from_slice(&pattern);
        }
        libc::munmap(mapped, size);
    }
    owned
}

/// On Linux with `/dev/udmabuf` accessible, exports a real kernel `dma-buf` FD backed by
/// a page-aligned sealed `memfd`. Falls back to a sealed memfd when unavailable.
fn create_host_dmabuf_fd(size: usize) -> (OwnedFd, bool) {
    let page_sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as usize;
    let aligned = (size + page_sz - 1) & !(page_sz - 1);

    #[cfg(target_os = "linux")]
    {
        let udmabuf =
            unsafe { libc::open(c"/dev/udmabuf".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if udmabuf >= 0 {
            let memfd = unsafe {
                libc::syscall(
                    libc::SYS_memfd_create,
                    c"kido-host-dmabuf".as_ptr(),
                    libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
                ) as RawFd
            };
            if memfd >= 0
                && unsafe { libc::ftruncate(memfd, aligned as libc::off_t) } == 0
                && unsafe { libc::fcntl(memfd, libc::F_ADD_SEALS, libc::F_SEAL_SHRINK) } == 0
            {
                #[repr(C)]
                struct UdmabufCreate {
                    memfd: u32,
                    flags: u32,
                    offset: u64,
                    size: u64,
                }
                const UDMABUF_CREATE: libc::c_ulong = 0x4018_7542;
                let mut req = UdmabufCreate {
                    memfd: memfd as u32,
                    flags: 1,
                    offset: 0,
                    size: aligned as u64,
                };
                let dmabuf_fd = unsafe { libc::ioctl(udmabuf, UDMABUF_CREATE as _, &mut req) };
                unsafe {
                    libc::close(memfd);
                    libc::close(udmabuf);
                }
                if dmabuf_fd >= 0 {
                    return (unsafe { OwnedFd::from_raw_fd(dmabuf_fd) }, true);
                }
            } else {
                if memfd >= 0 {
                    unsafe { libc::close(memfd) };
                }
                unsafe { libc::close(udmabuf) };
            }
        }
    }

    (
        create_sealed_shm_with_pattern(aligned, [0x44, 0x33, 0x22, 0xFF]),
        false,
    )
}

#[cfg(target_os = "linux")]
fn count_child_memfd_or_dmabuf_fds(pid: u32) -> usize {
    let dir = format!("/proc/{pid}/fd");
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut count = 0usize;
    for ent in entries.flatten() {
        if let Ok(target) = std::fs::read_link(ent.path()) {
            let s = target.to_string_lossy();
            if s.contains("memfd:") || s.contains("dmabuf") {
                count += 1;
            }
        }
    }
    count
}

#[derive(Default)]
struct LiveCompStats {
    fullscreen_output: Option<u32>,
    shm_first_pixel: Option<[u8; 4]>,
    dmabuf_formats: Vec<u32>,
    detached_on_quiesce: bool,
    buffers_destroyed: usize,
    configure_acks: usize,
    post_quiesce_commits: usize,
    unconfigured_buffer_errors: usize,
}

fn spawn_live_wayland_server(
    sock_path: PathBuf,
    stop: Arc<AtomicBool>,
    trigger_input: Arc<AtomicBool>,
    stats: Arc<Mutex<LiveCompStats>>,
) -> thread::JoinHandle<()> {
    let listen_fd = bind_unix_stream_listener(&sock_path);
    thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop.load(Ordering::Acquire) {
            let mut pfd = libc::pollfd {
                fd: listen_fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, 20) };
            if rc <= 0 || (pfd.revents & libc::POLLIN) == 0 {
                continue;
            }
            let cfd = unsafe {
                libc::accept(
                    listen_fd.as_raw_fd(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if cfd < 0 {
                continue;
            }
            unsafe {
                let _ = libc::fcntl(cfd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
            let client_fd = unsafe { OwnedFd::from_raw_fd(cfd) };
            let stop_c = Arc::clone(&stop);
            let input_c = Arc::clone(&trigger_input);
            let stats_c = Arc::clone(&stats);
            workers.push(thread::spawn(move || {
                serve_wayland_client(client_fd, stop_c, input_c, stats_c);
            }));
        }
        for w in workers {
            let _ = w.join();
        }
        drop(listen_fd);
        let _ = std::fs::remove_file(&sock_path);
    })
}

fn serve_wayland_client(
    fd: OwnedFd,
    stop: Arc<AtomicBool>,
    trigger_input: Arc<AtomicBool>,
    stats: Arc<Mutex<LiveCompStats>>,
) {
    let mut conn = WlConnection::from_fd(fd);
    let mut objs: HashMap<u32, &'static str> = HashMap::new();
    let mut xdg_surf_id = 0u32;
    let mut xdg_tl_id = 0u32;
    let mut surf_id = 0u32;
    let mut kbd_id = 0u32;
    let mut ptr_id = 0u32;
    let mut committed_buf: Option<u32> = None;
    let mut pending_attach: Option<u32> = None;
    let mut xdg_configured = false;
    let mut pending_serial: Option<u32> = None;
    let mut next_serial = 1u32;
    let mut next_server_buf = 0xFF00_0100u32;
    let mut saw_unmap = false;
    let mut sent_input = false;
    let lease_conn_id = 0xFF00_0001u32;

    while !stop.load(Ordering::Acquire) {
        if trigger_input.load(Ordering::Acquire) && !sent_input && kbd_id != 0 && ptr_id != 0 {
            sent_input = true;
            let _ = conn.queue(
                WlMsgBuilder::new(kbd_id, WL_KEYBOARD_EVT_KEY)
                    .u32(1)
                    .u32(10)
                    .u32(30) // KEY_A
                    .u32(1),
            );
            let _ = conn.queue(
                WlMsgBuilder::new(ptr_id, WL_POINTER_EVT_MOTION)
                    .u32(11)
                    .fixed(64.0)
                    .fixed(32.0),
            );
            let _ = conn.flush();
        }

        let mut pfd = libc::pollfd {
            fd: conn.raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, 10) };
        if rc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if rc == 0 {
            continue;
        }
        if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
            && (pfd.revents & libc::POLLIN) == 0
        {
            break;
        }
        match conn.read_available(true) {
            Ok(true) => {}
            Ok(false) | Err(_) => break,
        }
        while let Ok(Some(msg)) = conn.next_message() {
            let mut r = WlMsgReader::new(&msg.args, conn.rx_fds_mut());
            if msg.object_id == WL_DISPLAY_ID {
                match msg.opcode {
                    WL_DISPLAY_REQ_SYNC => {
                        let cb = r.u32().unwrap();
                        let _ = conn.queue(WlMsgBuilder::new(cb, WL_CALLBACK_EVT_DONE).u32(0));
                        let _ = conn.queue(
                            WlMsgBuilder::new(WL_DISPLAY_ID, WL_DISPLAY_EVT_DELETE_ID).u32(cb),
                        );
                    }
                    WL_DISPLAY_REQ_GET_REGISTRY => {
                        let reg = r.u32().unwrap();
                        objs.insert(reg, "wl_registry");
                        let globals: &[(u32, &str, u32)] = &[
                            (1, IFACE_WL_COMPOSITOR, 6),
                            (2, IFACE_WL_SHM, 1),
                            (3, IFACE_XDG_WM_BASE, 6),
                            (4, IFACE_WL_SEAT, 8),
                            (5, IFACE_WL_OUTPUT, 4),
                            (6, IFACE_WL_OUTPUT, 4),
                            (7, IFACE_ZWP_LINUX_DMABUF_V1, 3),
                            (8, IFACE_WP_FRACTIONAL_SCALE_MANAGER_V1, 1),
                            (9, IFACE_WP_VIEWPORTER, 1),
                            (10, IFACE_ZWP_KEYBOARD_SHORTCUTS_INHIBIT_MANAGER_V1, 1),
                            (11, IFACE_ZWP_POINTER_CONSTRAINTS_V1, 1),
                            (12, IFACE_ZWP_RELATIVE_POINTER_MANAGER_V1, 1),
                            (13, IFACE_ZWP_POINTER_GESTURES_V1, 3),
                            (14, IFACE_WP_DRM_LEASE_DEVICE_V1, 1),
                        ];
                        for &(n, iface, ver) in globals {
                            let _ = conn.queue(
                                WlMsgBuilder::new(reg, WL_REGISTRY_EVT_GLOBAL)
                                    .u32(n)
                                    .string(iface)
                                    .u32(ver),
                            );
                        }
                    }
                    _ => {}
                }
                let _ = conn.flush();
                continue;
            }

            let kind = objs.get(&msg.object_id).copied().unwrap_or("");
            match (kind, msg.opcode) {
                ("wl_registry", WL_REGISTRY_REQ_BIND) => {
                    let name = r.u32().unwrap();
                    let iface = r.string().unwrap();
                    let _ver = r.u32().unwrap();
                    let id = r.u32().unwrap();
                    match iface.as_str() {
                        IFACE_WL_COMPOSITOR => {
                            objs.insert(id, "wl_compositor");
                        }
                        IFACE_WL_SHM => {
                            objs.insert(id, "wl_shm");
                            let _ = conn.queue(
                                WlMsgBuilder::new(id, WL_SHM_EVT_FORMAT)
                                    .u32(WL_SHM_FORMAT_XRGB8888),
                            );
                            let _ = conn.queue(
                                WlMsgBuilder::new(id, WL_SHM_EVT_FORMAT)
                                    .u32(WL_SHM_FORMAT_ARGB8888),
                            );
                        }
                        IFACE_XDG_WM_BASE => {
                            objs.insert(id, "xdg_wm_base");
                        }
                        IFACE_WL_SEAT => {
                            objs.insert(id, "wl_seat");
                            let _ = conn.queue(
                                WlMsgBuilder::new(id, WL_SEAT_EVT_CAPABILITIES)
                                    .u32(WL_SEAT_CAP_POINTER | WL_SEAT_CAP_KEYBOARD),
                            );
                        }
                        IFACE_WL_OUTPUT => {
                            objs.insert(id, "wl_output");
                            let (oname, w, h) = if name == 5 {
                                ("HDMI-A-1", 1920, 1080)
                            } else {
                                ("HDMI-A-2", 3840, 2160)
                            };
                            let _ = conn.queue(
                                WlMsgBuilder::new(id, WL_OUTPUT_EVT_MODE)
                                    .u32(WL_OUTPUT_MODE_CURRENT)
                                    .i32(w)
                                    .i32(h)
                                    .i32(60_000),
                            );
                            let _ = conn
                                .queue(WlMsgBuilder::new(id, WL_OUTPUT_EVT_NAME).string(oname));
                            let _ = conn.queue(WlMsgBuilder::new(id, WL_OUTPUT_EVT_DONE));
                        }
                        IFACE_ZWP_LINUX_DMABUF_V1 => {
                            objs.insert(id, "zwp_linux_dmabuf_v1");
                            let _ = conn.queue(
                                WlMsgBuilder::new(id, ZWP_LINUX_DMABUF_EVT_MODIFIER)
                                    .u32(DRM_FORMAT_XRGB8888)
                                    .u32(0)
                                    .u32(0),
                            );
                            let _ = conn.queue(
                                WlMsgBuilder::new(id, ZWP_LINUX_DMABUF_EVT_MODIFIER)
                                    .u32(DRM_FORMAT_ARGB8888)
                                    .u32(0)
                                    .u32(0),
                            );
                        }
                        IFACE_WP_DRM_LEASE_DEVICE_V1 => {
                            objs.insert(id, "wp_drm_lease_device_v1");
                            let _ = conn.queue(
                                WlMsgBuilder::new(id, WP_DRM_LEASE_DEV_EVT_CONNECTOR)
                                    .u32(lease_conn_id),
                            );
                            let _ = conn.queue(
                                WlMsgBuilder::new(lease_conn_id, WP_DRM_LEASE_CONN_EVT_NAME)
                                    .string("HDMI-A-2"),
                            );
                            let _ = conn.queue(
                                WlMsgBuilder::new(
                                    lease_conn_id,
                                    WP_DRM_LEASE_CONN_EVT_CONNECTOR_ID,
                                )
                                .u32(44),
                            );
                            let _ = conn.queue(WlMsgBuilder::new(
                                lease_conn_id,
                                WP_DRM_LEASE_CONN_EVT_DONE,
                            ));
                            let _ = conn.queue(WlMsgBuilder::new(id, WP_DRM_LEASE_DEV_EVT_DONE));
                        }
                        _ => {}
                    }
                }
                ("wl_compositor", WL_COMPOSITOR_REQ_CREATE_SURFACE) => {
                    surf_id = r.u32().unwrap();
                    objs.insert(surf_id, "wl_surface");
                }
                ("wl_shm", WL_SHM_REQ_CREATE_POOL) => {
                    let pid = r.u32().unwrap();
                    let shm_fd = r.fd().unwrap();
                    let _sz = r.i32().unwrap();
                    let mapped = unsafe {
                        libc::mmap(
                            std::ptr::null_mut(),
                            4096,
                            libc::PROT_READ,
                            libc::MAP_SHARED,
                            shm_fd.as_raw_fd(),
                            0,
                        )
                    };
                    if mapped != libc::MAP_FAILED {
                        let mut px = [0u8; 4];
                        unsafe {
                            std::ptr::copy_nonoverlapping(mapped.cast::<u8>(), px.as_mut_ptr(), 4);
                            libc::munmap(mapped, 4096);
                        }
                        stats.lock().unwrap().shm_first_pixel = Some(px);
                    }
                    objs.insert(pid, "wl_shm_pool");
                }
                ("wl_shm_pool", WL_SHM_POOL_REQ_CREATE_BUFFER) => {
                    let bid = r.u32().unwrap();
                    objs.insert(bid, "wl_buffer");
                }
                ("wl_buffer", WL_BUFFER_REQ_DESTROY) => {
                    stats.lock().unwrap().buffers_destroyed += 1;
                    let _ = conn.queue(
                        WlMsgBuilder::new(WL_DISPLAY_ID, WL_DISPLAY_EVT_DELETE_ID)
                            .u32(msg.object_id),
                    );
                }
                ("wl_surface", WL_SURFACE_REQ_ATTACH) => {
                    let bid = r.u32().unwrap();
                    pending_attach = Some(bid);
                }
                ("wl_surface", WL_SURFACE_REQ_COMMIT) => {
                    if let Some(bid) = pending_attach.take() {
                        if bid == 0 {
                            if let Some(prev) = committed_buf.take() {
                                let _ = conn.queue(WlMsgBuilder::new(prev, WL_BUFFER_EVT_RELEASE));
                            }
                            xdg_configured = false;
                            pending_serial = None;
                            saw_unmap = true;
                            stats.lock().unwrap().detached_on_quiesce = true;
                        } else if !xdg_configured {
                            stats.lock().unwrap().unconfigured_buffer_errors += 1;
                            let _ = conn.queue(
                                WlMsgBuilder::new(WL_DISPLAY_ID, WL_DISPLAY_EVT_ERROR)
                                    .u32(xdg_surf_id)
                                    .u32(3)
                                    .string("xdg_surface::error::unconfigured_buffer"),
                            );
                        } else {
                            if let Some(prev) = committed_buf.replace(bid) {
                                if prev != bid {
                                    let _ =
                                        conn.queue(WlMsgBuilder::new(prev, WL_BUFFER_EVT_RELEASE));
                                }
                            }
                            if saw_unmap {
                                stats.lock().unwrap().post_quiesce_commits += 1;
                            }
                        }
                    } else if !xdg_configured && xdg_surf_id != 0 {
                        let s = next_serial;
                        next_serial += 1;
                        pending_serial = Some(s);
                        let _ = conn.queue(
                            WlMsgBuilder::new(xdg_tl_id, XDG_TOPLEVEL_EVT_CONFIGURE)
                                .i32(1280)
                                .i32(720)
                                .array(&[]),
                        );
                        let _ = conn.queue(
                            WlMsgBuilder::new(xdg_surf_id, XDG_SURFACE_EVT_CONFIGURE).u32(s),
                        );
                    }
                }
                ("xdg_wm_base", XDG_WM_BASE_REQ_GET_XDG_SURFACE) => {
                    xdg_surf_id = r.u32().unwrap();
                    objs.insert(xdg_surf_id, "xdg_surface");
                }
                ("xdg_surface", XDG_SURFACE_REQ_GET_TOPLEVEL) => {
                    xdg_tl_id = r.u32().unwrap();
                    objs.insert(xdg_tl_id, "xdg_toplevel");
                }
                ("xdg_surface", XDG_SURFACE_REQ_ACK_CONFIGURE) => {
                    let s = r.u32().unwrap();
                    if pending_serial == Some(s) {
                        xdg_configured = true;
                    }
                    stats.lock().unwrap().configure_acks += 1;
                }
                ("xdg_toplevel", XDG_TOPLEVEL_REQ_SET_FULLSCREEN) => {
                    let oid = r.u32().unwrap();
                    stats.lock().unwrap().fullscreen_output = Some(oid);
                }
                ("wl_seat", WL_SEAT_REQ_GET_POINTER) => {
                    ptr_id = r.u32().unwrap();
                    objs.insert(ptr_id, "wl_pointer");
                }
                ("wl_seat", WL_SEAT_REQ_GET_KEYBOARD) => {
                    kbd_id = r.u32().unwrap();
                    objs.insert(kbd_id, "wl_keyboard");
                }
                ("zwp_linux_dmabuf_v1", ZWP_LINUX_DMABUF_REQ_CREATE_PARAMS) => {
                    let pid = r.u32().unwrap();
                    objs.insert(pid, "zwp_linux_buffer_params_v1");
                }
                ("zwp_linux_buffer_params_v1", ZWP_LINUX_BUFFER_PARAMS_REQ_ADD) => {
                    let _fd = r.fd().unwrap();
                }
                ("zwp_linux_buffer_params_v1", ZWP_LINUX_BUFFER_PARAMS_REQ_CREATE) => {
                    let _w = r.i32().unwrap();
                    let _h = r.i32().unwrap();
                    let fmt = r.u32().unwrap();
                    let _flags = r.u32().unwrap();
                    let bid = next_server_buf;
                    next_server_buf += 1;
                    objs.insert(bid, "wl_buffer");
                    stats.lock().unwrap().dmabuf_formats.push(fmt);
                    let _ = conn.queue(
                        WlMsgBuilder::new(msg.object_id, ZWP_LINUX_BUFFER_PARAMS_EVT_CREATED)
                            .u32(bid),
                    );
                }
                ("wp_drm_lease_device_v1", WP_DRM_LEASE_DEV_REQ_CREATE_REQUEST) => {
                    let req_id = r.u32().unwrap();
                    objs.insert(req_id, "wp_drm_lease_request_v1");
                }
                ("wp_drm_lease_request_v1", WP_DRM_LEASE_REQ_SUBMIT) => {
                    let lid = r.u32().unwrap();
                    objs.insert(lid, "wp_drm_lease_v1");
                    let leased = create_sealed_shm_with_pattern(4096, [0, 0, 0, 0]);
                    let _ = conn.queue(
                        WlMsgBuilder::new(lid, WP_DRM_LEASE_EVT_LEASE_FD).fd(leased.as_raw_fd()),
                    );
                }
                _ => {}
            }
            let _ = surf_id;
            let _ = conn.flush();
        }
    }
}

#[test]
fn live_multiprocess_kido_wl_sink_strict_xdg_resume_drm_lease_handoff_and_quiesce() {
    let tmp = std::env::temp_dir().join(format!("kido-wl-live-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let wl_sock = tmp.join("wayland-kido-test");
    let ipc_sock = tmp.join("display-ipc.sock");
    let lease_sock = tmp.join("drm-lease-handoff.sock");

    let stop = Arc::new(AtomicBool::new(false));
    let trigger_input = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(Mutex::new(LiveCompStats::default()));
    let server = spawn_live_wayland_server(
        wl_sock.clone(),
        Arc::clone(&stop),
        Arc::clone(&trigger_input),
        Arc::clone(&stats),
    );

    let bin = wl_sink_bin();

    // 1. Subprocess --probe check against live Unix-socket Wayland server.
    let probe_out = Command::new(&bin)
        .args(["--probe", "--wayland-display"])
        .arg(&wl_sock)
        .output()
        .expect("run kido-wl-sink --probe");
    assert!(
        probe_out.status.success(),
        "probe stderr: {}",
        String::from_utf8_lossy(&probe_out.stderr)
    );
    let probe_json = String::from_utf8_lossy(&probe_out.stdout);
    assert!(probe_json.contains("\"HDMI-A-1\""), "json={probe_json}");
    assert!(probe_json.contains("\"HDMI-A-2\""), "json={probe_json}");
    assert!(probe_json.contains("\"dmabuf_xrgb8888\":true"));
    assert!(probe_json.contains("\"dmabuf_argb8888\":true"));
    assert!(probe_json.contains("\"drm_lease\":true"));

    // 2. Subprocess --drm-lease HDMI-A-2 --lease-fd-sock handoff + SIGTERM clean exit.
    let lease_listener = bind_and_listen_ipc_socket(&lease_sock).unwrap();
    let mut lease_child = Command::new(&bin)
        .args(["--drm-lease", "HDMI-A-2", "--lease-fd-sock"])
        .arg(&lease_sock)
        .args(["--wayland-display"])
        .arg(&wl_sock)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kido-wl-sink --drm-lease");

    let stop_accept = AtomicBool::new(false);
    let lease_peer =
        kido_wl_sink::ipc::accept_ipc_client_interruptible(lease_listener.as_raw_fd(), &stop_accept)
            .unwrap()
            .expect("lease handoff client");
    // Read 1-byte marker + SCM_RIGHTS leased FD from lease_peer!
    let mut b = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: b.as_mut_ptr().cast(),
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
    msg.msg_control = unsafe { cmsg_buf.buf.as_mut_ptr().cast() };
    msg.msg_controllen = 64 as _;
    let n = unsafe { libc::recvmsg(lease_peer.as_raw_fd(), &mut msg, 0) };
    assert_eq!(n, 1);
    assert_eq!(b[0], b'L');
    let mut got_fd = -1i32;
    unsafe {
        let cm = libc::CMSG_FIRSTHDR(&msg);
        assert!(!cm.is_null());
        std::ptr::copy_nonoverlapping(
            libc::CMSG_DATA(cm),
            (&mut got_fd as *mut i32).cast::<u8>(),
            std::mem::size_of::<i32>(),
        );
    }
    assert!(got_fd >= 0);
    unsafe { libc::close(got_fd) };
    // Terminate lease holder cleanly via SIGTERM.
    unsafe { libc::kill(lease_child.id() as libc::pid_t, libc::SIGTERM) };
    let lease_status = lease_child.wait().expect("wait lease child");
    assert!(lease_status.success(), "lease status: {lease_status}");
    drop(lease_peer);
    drop(lease_listener);

    // 3. Spawn live kido-wl-sink daemon listening on 0600 SOCK_SEQPACKET --ipc-sock.
    let mut child = Command::new(&bin)
        .args(["--ipc-sock"])
        .arg(&ipc_sock)
        .args(["--wayland-display"])
        .arg(&wl_sock)
        .args(["--output", "HDMI-A-2", "--fullscreen", "--size", "128x64"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kido-wl-sink");
    let child_pid = child.id();

    let ipc_fd = connect_ipc_with_retry(&ipc_sock, Duration::from_secs(5));

    // HELLO -> HELLO_ACK + OUTPUT_INFO.
    let hb = HelloPayload {
        width: 128,
        height: 64,
        scale_120: 120,
        refresh_hz: 60,
        hello_flags: KDSP_HELLO_FLAG_FULLSCREEN,
    }
    .encode();
    send_kdsp_packet(
        ipc_fd.as_raw_fd(),
        &DisplayIpcHeader::new(KDSP_MSG_HELLO, hb.len() as u32, 9001, 1),
        &hb,
        &[],
    )
    .unwrap();

    let (ah, ap, _) = recv_kdsp_packet(ipc_fd.as_raw_fd()).unwrap().unwrap();
    assert_eq!(ah.msg_type, KDSP_MSG_HELLO_ACK);
    assert_eq!(HelloAckPayload::decode(&ap).unwrap().abi_version, KDSP_ABI_VERSION);

    let (oh, _, _) = recv_kdsp_packet(ipc_fd.as_raw_fd()).unwrap().unwrap();
    assert_eq!(oh.msg_type, KDSP_MSG_OUTPUT_INFO);

    // Present sealed memfd XRGB8888 frame with pixel pattern [0x33, 0x22, 0x11, 0xFF].
    let shm_size = 128 * 64 * 4;
    let shm_fd = create_sealed_shm_with_pattern(shm_size, [0x33, 0x22, 0x11, 0xFF]);
    let rsb = RegisterShmSlotPayload {
        slot_id: 0,
        drm_fourcc: DRM_FORMAT_XRGB8888,
        size_bytes: shm_size as u64,
        cap_width: 128,
        cap_height: 64,
    }
    .encode();
    send_kdsp_packet(
        ipc_fd.as_raw_fd(),
        &DisplayIpcHeader::new(KDSP_MSG_REGISTER_SHM_SLOT, rsb.len() as u32, 9001, 1),
        &rsb,
        &[shm_fd.as_raw_fd()],
    )
    .unwrap();

    let pb = PresentPayload {
        slot_id: 0,
        present_flags: KDSP_PRESENT_FLAG_SHM | KDSP_PRESENT_FLAG_OPAQUE,
        frame_seq: 1,
        width: 128,
        height: 64,
        stride: 128 * 4,
        drm_fourcc: DRM_FORMAT_XRGB8888,
        damage: DamageRect::full(128, 64),
        scale_120: 120,
    }
    .encode();
    send_kdsp_packet(
        ipc_fd.as_raw_fd(),
        &DisplayIpcHeader::new(KDSP_MSG_PRESENT, pb.len() as u32, 9001, 1),
        &pb,
        &[],
    )
    .unwrap();

    // Register & present host-owned ARGB8888 DMA-BUF (real /dev/udmabuf on Linux when available!).
    let (dmabuf_fd, used_real_udmabuf) = create_host_dmabuf_fd(shm_size);
    let rdb = RegisterDmabufSlotPayload {
        slot_id: 16,
        width: 128,
        height: 64,
        stride: 128 * 4,
        offset: 0,
        drm_fourcc: DRM_FORMAT_ARGB8888,
        modifier: DRM_FORMAT_MOD_LINEAR,
        dmabuf_flags: 0,
    }
    .encode();
    send_kdsp_packet(
        ipc_fd.as_raw_fd(),
        &DisplayIpcHeader::new(KDSP_MSG_REGISTER_DMABUF_SLOT, rdb.len() as u32, 9001, 1),
        &rdb,
        &[dmabuf_fd.as_raw_fd()],
    )
    .unwrap();

    let pdb = PresentPayload {
        slot_id: 16,
        present_flags: KDSP_PRESENT_FLAG_DMABUF | KDSP_PRESENT_FLAG_ALPHA,
        frame_seq: 2,
        width: 128,
        height: 64,
        stride: 128 * 4,
        drm_fourcc: DRM_FORMAT_ARGB8888,
        damage: DamageRect::full(128, 64),
        scale_120: 120,
    }
    .encode();
    send_kdsp_packet(
        ipc_fd.as_raw_fd(),
        &DisplayIpcHeader::new(KDSP_MSG_PRESENT, pdb.len() as u32, 9001, 1),
        &pdb,
        &[],
    )
    .unwrap();

    let (fh, fp, _) = recv_kdsp_packet(ipc_fd.as_raw_fd()).unwrap().unwrap();
    assert_eq!(fh.msg_type, KDSP_MSG_FRAME_RELEASE);
    let rel = FrameReleasePayload::decode(&fp).unwrap();
    assert_eq!((rel.slot_id, rel.frame_seq), (0, 1));

    #[cfg(target_os = "linux")]
    {
        let open_before = count_child_memfd_or_dmabuf_fds(child_pid);
        assert!(
            open_before >= 2,
            "expected >=2 open memfd/dmabuf FDs before quiesce (got {open_before}, udmabuf={used_real_udmabuf})"
        );
    }
    let _ = (child_pid, used_real_udmabuf);

    // Send Quiesce() barrier and verify 0 dangling memfd/dmabuf FDs remain!
    let qb = QuiesceReqPayload {
        quiesce_seq: 1,
        flags: 0,
    }
    .encode();
    send_kdsp_packet(
        ipc_fd.as_raw_fd(),
        &DisplayIpcHeader::new(KDSP_MSG_QUIESCE_REQ, qb.len() as u32, 9001, 1),
        &qb,
        &[],
    )
    .unwrap();

    let qack = loop {
        let (h, p, _) = recv_kdsp_packet(ipc_fd.as_raw_fd()).unwrap().unwrap();
        if h.msg_type == KDSP_MSG_QUIESCE_ACK {
            break QuiesceAckPayload::decode(&p).unwrap();
        }
    };
    assert_eq!((qack.quiesce_seq, qack.status, qack.released_slots), (1, 0, 2));

    #[cfg(target_os = "linux")]
    {
        let open_after = count_child_memfd_or_dmabuf_fds(child_pid);
        assert_eq!(
            open_after, 0,
            "kido-wl-sink MUST hold 0 memfd/dmabuf FDs after Quiesce() (found {open_after})"
        );
    }

    // Post-quiesce resume: re-register SHM slot and present a frame! Strict xdg-shell server
    // requires bufferless commit + configure + ack_configure before attaching buffer!
    let shm_fd_resume = create_sealed_shm_with_pattern(shm_size, [0x77, 0x66, 0x55, 0xFF]);
    send_kdsp_packet(
        ipc_fd.as_raw_fd(),
        &DisplayIpcHeader::new(KDSP_MSG_REGISTER_SHM_SLOT, rsb.len() as u32, 9001, 1),
        &rsb,
        &[shm_fd_resume.as_raw_fd()],
    )
    .unwrap();
    let pb_resume = PresentPayload {
        slot_id: 0,
        present_flags: KDSP_PRESENT_FLAG_SHM | KDSP_PRESENT_FLAG_OPAQUE,
        frame_seq: 3,
        width: 128,
        height: 64,
        stride: 128 * 4,
        drm_fourcc: DRM_FORMAT_XRGB8888,
        damage: DamageRect::full(128, 64),
        scale_120: 120,
    }
    .encode();
    send_kdsp_packet(
        ipc_fd.as_raw_fd(),
        &DisplayIpcHeader::new(KDSP_MSG_PRESENT, pb_resume.len() as u32, 9001, 1),
        &pb_resume,
        &[],
    )
    .unwrap();

    // Trigger Wayland keyboard + pointer input and verify roundtrip over SOCK_SEQPACKET!
    trigger_input.store(true, Ordering::Release);
    let mut got_key = false;
    let mut got_ptr = false;
    let input_dl = Instant::now() + Duration::from_secs(2);
    while (!got_key || !got_ptr) && Instant::now() < input_dl {
        let (ih, ip, _) = recv_kdsp_packet(ipc_fd.as_raw_fd()).unwrap().unwrap();
        if ih.msg_type == KDSP_MSG_INPUT_EVENT {
            let ev = DisplayInputPayload::decode(&ip).unwrap();
            if ev.kind == KDSP_INPUT_KEY && ev.code == 30 && ev.value == 1 {
                got_key = true;
            } else if ev.kind == KDSP_INPUT_POINTER_ABS {
                got_ptr = true;
            }
        }
    }
    assert!(got_key && got_ptr);

    // Send SHUTDOWN and confirm clean exit 0.
    let sb = [0u8; 8];
    send_kdsp_packet(
        ipc_fd.as_raw_fd(),
        &DisplayIpcHeader::new(KDSP_MSG_SHUTDOWN, sb.len() as u32, 9001, 1),
        &sb,
        &[],
    )
    .unwrap();
    let status = child.wait().expect("wait kido-wl-sink");
    assert!(status.success(), "kido-wl-sink exit status: {status}");

    {
        let st = stats.lock().unwrap();
        assert!(st.fullscreen_output.is_some());
        assert_eq!(st.shm_first_pixel, Some([0x77, 0x66, 0x55, 0xFF]));
        assert_eq!(st.dmabuf_formats, vec![DRM_FORMAT_ARGB8888]);
        assert!(st.detached_on_quiesce);
        assert_eq!(st.unconfigured_buffer_errors, 0);
        assert!(st.configure_acks >= 2);
        assert!(st.post_quiesce_commits >= 1);
        assert!(st.buffers_destroyed >= 3);
    }

    stop.store(true, Ordering::Release);
    server.join().unwrap();
    let _ = std::fs::remove_dir_all(&tmp);
}
