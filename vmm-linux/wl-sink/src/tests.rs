use std::collections::{HashMap, VecDeque};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use kido_display_ipc::{
    create_ipc_socketpair, create_sealed_staging_fd, recv_kdsp_packet, validate_memfd_seals_mask,
    verify_memfd_seals_and_size, DamageRect, DisplayInputPayload, DisplayIpcHeader,
    FrameReleasePayload, HelloAckPayload, HelloPayload, ModePayload, PresentPayload,
    QuiesceAckPayload, QuiesceReqPayload, RebindEpochPayload, RegisterDmabufSlotPayload,
    RegisterShmSlotPayload, DRM_FORMAT_ARGB8888, DRM_FORMAT_MOD_INVALID, DRM_FORMAT_MOD_LINEAR,
    DRM_FORMAT_XRGB8888, KDSP_ABI_VERSION, KDSP_CAP_DMABUF_ARGB8888, KDSP_CAP_DMABUF_XRGB8888,
    KDSP_CAP_DRM_LEASE, KDSP_CAP_FRACTIONAL_SCALE, KDSP_CAP_POINTER_CONSTRAINTS,
    KDSP_CAP_POINTER_GESTURES, KDSP_CAP_RELATIVE_POINTER, KDSP_CAP_SHM, KDSP_CAP_SHORTCUTS_INHIBIT,
    KDSP_HELLO_FLAG_FULLSCREEN, KDSP_INPUT_FLAG_PRECISE, KDSP_INPUT_FLAG_RELATIVE,
    KDSP_INPUT_FOCUS, KDSP_INPUT_GESTURE_PINCH, KDSP_INPUT_GESTURE_SWIPE, KDSP_INPUT_KEY,
    KDSP_INPUT_POINTER_ABS, KDSP_INPUT_POINTER_BTN, KDSP_INPUT_POINTER_REL, KDSP_INPUT_SCROLL,
    KDSP_MSG_FRAME_RELEASE, KDSP_MSG_HELLO, KDSP_MSG_HELLO_ACK, KDSP_MSG_INPUT_EVENT,
    KDSP_MSG_OUTPUT_INFO, KDSP_MSG_PRESENT, KDSP_MSG_QUIESCE_ACK, KDSP_MSG_QUIESCE_REQ,
    KDSP_MSG_REBIND_EPOCH, KDSP_MSG_REGISTER_DMABUF_SLOT, KDSP_MSG_REGISTER_SHM_SLOT,
    KDSP_MSG_RESIZE_REQUEST, KDSP_MSG_SHUTDOWN, KDSP_PRESENT_FLAG_ALPHA,
    KDSP_PRESENT_FLAG_DMABUF, KDSP_PRESENT_FLAG_HAS_ACQUIRE_FENCE, KDSP_PRESENT_FLAG_OPAQUE,
    KDSP_PRESENT_FLAG_SHM, KDSP_RELEASE_FLAG_FALLBACK, KMTL_INPUT_MOD_CAPS, REQUIRED_MEMFD_SEALS,
};

use crate::client::{WaylandSinkClient, WaylandSinkConfig, DEFAULT_DRM_LEASE_TIMEOUT};
use crate::ergonomics::{
    DmabufNegotiator, DrmLeaseTracker, EscapeAction, EscapeChordFsm, EscapeChordSpec, OutputInfo,
    OutputRegistry, ViewportGeometry, KEY_LEFTALT, KEY_LEFTCTRL, KEY_LEFTMETA, KEY_LEFTSHIFT,
    KEY_RIGHTALT, KEY_RIGHTCTRL,
};
use crate::ipc_tx::IpcTxQueue;
use crate::protocols::*;
use crate::wire::{
    wl_fixed_from_f64, wl_fixed_to_f64, wl_fixed_to_q16, ObjectIdAllocator, WlConnection,
    WlMsgBuilder, WlMsgReader, WL_DISPLAY_ID,
};

fn make_unix_stream_pair() -> (OwnedFd, OwnedFd) {
    let mut sv = [-1i32; 2];
    #[cfg(target_os = "linux")]
    let ty = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let ty = libc::SOCK_STREAM;
    assert_eq!(
        unsafe { libc::socketpair(libc::AF_UNIX, ty, 0, sv.as_mut_ptr()) },
        0
    );
    unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) }
}

fn create_test_sealed_shm(size: usize) -> OwnedFd {
    create_sealed_staging_fd(size).expect("sealed test shm")
}

#[test]
fn wire_fixed_point_message_codec_id_recycling_and_ipc_tx_coalescing() {
    let f = wl_fixed_from_f64(123.5);
    assert!((wl_fixed_to_f64(f) - 123.5).abs() < 1e-6);
    assert_eq!(wl_fixed_to_q16(f), (123 << 16) + 32768);

    let (bytes, fds) = WlMsgBuilder::new(42, 7)
        .u32(0x1122_3344)
        .i32(-99)
        .string("HDMI-A-2")
        .array(&[1, 2, 3, 4, 5])
        .finish();
    assert!(fds.is_empty());
    assert_eq!(bytes.len() & 3, 0);

    let mut q = VecDeque::new();
    let mut r = WlMsgReader::new(&bytes[8..], &mut q);
    assert_eq!(r.u32().unwrap(), 0x1122_3344);
    assert_eq!(r.i32().unwrap(), -99);
    assert_eq!(r.string().unwrap(), "HDMI-A-2");
    assert_eq!(r.array().unwrap(), vec![1, 2, 3, 4, 5]);

    let mut alloc = ObjectIdAllocator::new();
    let a = alloc.alloc().unwrap();
    let b = alloc.alloc().unwrap();
    assert_eq!((a, b), (2, 3));
    alloc.recycle(a);
    assert_eq!(alloc.alloc().unwrap(), 2);

    // Verify IpcTxQueue coalesces back-to-back relative motion cleanly.
    let mut tx = IpcTxQueue::default();
    let hdr = DisplayIpcHeader::new(KDSP_MSG_INPUT_EVENT, DisplayInputPayload::LEN as u32, 1, 1);
    let m1 = DisplayInputPayload {
        timestamp_ns: 1,
        kind: KDSP_INPUT_POINTER_REL,
        code: 0,
        value: 0,
        flags: KDSP_INPUT_FLAG_RELATIVE,
        modifiers: 0,
        x_q16: 0,
        y_q16: 0,
        dx_q16: 10 << 16,
        dy_q16: -4 << 16,
        aux0_q16: 0,
        aux1_q16: 0,
    };
    let m2 = DisplayInputPayload {
        timestamp_ns: 2,
        dx_q16: 5 << 16,
        dy_q16: -6 << 16,
        ..m1
    };
    tx.enqueue(hdr, m1.encode().to_vec()).unwrap();
    tx.enqueue(hdr, m2.encode().to_vec()).unwrap();
    assert_eq!(tx.len(), 1);
    let (a_fd, b_fd) = create_ipc_socketpair().unwrap();
    assert!(tx.flush_nonblock(a_fd.as_raw_fd()).unwrap());
    let (_, raw, _) = recv_kdsp_packet(b_fd.as_raw_fd()).unwrap().unwrap();
    let dec = DisplayInputPayload::decode(&raw).unwrap();
    assert_eq!((dec.dx_q16, dec.dy_q16), (15 << 16, -10 << 16));
}

#[test]
fn ipc_tx_queue_separates_control_lane_and_preserves_discrete_releases() {
    let mut tx = IpcTxQueue::default();
    let in_hdr = DisplayIpcHeader::new(KDSP_MSG_INPUT_EVENT, DisplayInputPayload::LEN as u32, 1, 1);

    // Fill input lane beyond high-water with motion + a critical KEY_UP release.
    let key_up = DisplayInputPayload {
        timestamp_ns: 1,
        kind: KDSP_INPUT_KEY,
        code: 30,
        value: 0,
        flags: 0,
        modifiers: 0,
        x_q16: 0,
        y_q16: 0,
        dx_q16: 0,
        dy_q16: 0,
        aux0_q16: 0,
        aux1_q16: 0,
    };
    let abs_ev = DisplayInputPayload {
        timestamp_ns: 2,
        kind: KDSP_INPUT_POINTER_ABS,
        code: 0,
        value: 0,
        flags: 0,
        modifiers: 0,
        x_q16: 100 << 16,
        y_q16: 100 << 16,
        dx_q16: 0,
        dy_q16: 0,
        aux0_q16: 0,
        aux1_q16: 0,
    };
    let btn_down = DisplayInputPayload {
        timestamp_ns: 3,
        kind: KDSP_INPUT_POINTER_BTN,
        code: 0x110,
        value: 1,
        flags: 0,
        modifiers: 0,
        x_q16: 0,
        y_q16: 0,
        dx_q16: 0,
        dy_q16: 0,
        aux0_q16: 0,
        aux1_q16: 0,
    };
    let btn_up = DisplayInputPayload {
        timestamp_ns: 4,
        value: 0,
        ..btn_down
    };
    let focus_ev = DisplayInputPayload {
        timestamp_ns: 5,
        kind: KDSP_INPUT_FOCUS,
        code: 0,
        value: 0,
        flags: 0,
        modifiers: 0,
        x_q16: 0,
        y_q16: 0,
        dx_q16: 0,
        dy_q16: 0,
        aux0_q16: 0,
        aux1_q16: 0,
    };

    for _ in 0..300 {
        tx.enqueue(in_hdr, btn_down.encode().to_vec()).unwrap();
    }
    tx.enqueue(in_hdr, key_up.encode().to_vec()).unwrap();
    tx.enqueue(in_hdr, btn_up.encode().to_vec()).unwrap();
    tx.enqueue(in_hdr, focus_ev.encode().to_vec()).unwrap();
    // Motion must be dropped/coalesced above high-water, never evicting releases.
    tx.enqueue(in_hdr, abs_ev.encode().to_vec()).unwrap();

    // Enqueue control packets AFTER input packets: control lane must flush FIRST!
    let rel = FrameReleasePayload {
        slot_id: 2,
        release_flags: 0,
        frame_seq: 9,
    }
    .encode();
    let rel_hdr = DisplayIpcHeader::new(KDSP_MSG_FRAME_RELEASE, rel.len() as u32, 1, 1);
    tx.enqueue(rel_hdr, rel.to_vec()).unwrap();

    let qack = QuiesceAckPayload {
        quiesce_seq: 4,
        status: 0,
        released_slots: 1,
    }
    .encode();
    let qack_hdr = DisplayIpcHeader::new(KDSP_MSG_QUIESCE_ACK, qack.len() as u32, 1, 1);
    tx.enqueue(qack_hdr, qack.to_vec()).unwrap();

    let (a_fd, b_fd) = create_ipc_socketpair().unwrap();
    let mut seen_types = Vec::new();
    let mut saw_key_up = false;
    let mut saw_btn_up = false;
    let mut saw_focus = false;
    while !tx.is_empty() {
        let _ = tx.flush_nonblock(a_fd.as_raw_fd()).unwrap();
        while let Ok(Some((h, p, _))) = {
            let mut pfd = libc::pollfd {
                fd: b_fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            if unsafe { libc::poll(&mut pfd, 1, 0) } > 0 {
                recv_kdsp_packet(b_fd.as_raw_fd())
            } else {
                Ok(None)
            }
        } {
            seen_types.push(h.msg_type);
            if h.msg_type == KDSP_MSG_INPUT_EVENT {
                let ev = DisplayInputPayload::decode(&p).unwrap();
                if ev.kind == KDSP_INPUT_KEY && ev.value == 0 {
                    saw_key_up = true;
                }
                if ev.kind == KDSP_INPUT_POINTER_BTN && ev.value == 0 {
                    saw_btn_up = true;
                }
                if ev.kind == KDSP_INPUT_FOCUS {
                    saw_focus = true;
                }
            }
        }
    }
    assert_eq!(seen_types[0], KDSP_MSG_FRAME_RELEASE);
    assert_eq!(seen_types[1], KDSP_MSG_QUIESCE_ACK);
    assert!(saw_key_up, "KEY_UP release must never be dropped");
    assert!(saw_btn_up, "BTN_UP release must never be dropped");
    assert!(saw_focus, "FOCUS transition must never be dropped");

    // Control lane saturation beyond 512 packets MUST return Err instead of evicting!
    let mut tx_ctrl = IpcTxQueue::default();
    for i in 0..512u64 {
        let r = FrameReleasePayload {
            slot_id: 0,
            release_flags: 0,
            frame_seq: i + 1,
        }
        .encode();
        tx_ctrl.enqueue(rel_hdr, r.to_vec()).unwrap();
    }
    assert!(tx_ctrl.enqueue(rel_hdr, rel.to_vec()).is_err());
}

#[test]
fn escape_chord_fsm_modifiers_and_seals_validation() {
    assert!(validate_memfd_seals_mask(REQUIRED_MEMFD_SEALS).is_ok());
    assert!(validate_memfd_seals_mask(0).is_err());

    let spec = EscapeChordSpec::parse("ctrl+alt+shift").unwrap();
    let mut fsm = EscapeChordFsm::new(spec);
    assert!(fsm.inhibit_shortcuts());

    fsm.sync_modifiers(0, 0, 1 << 1);
    assert_ne!(fsm.modifiers_mask() & KMTL_INPUT_MOD_CAPS, 0);
    fsm.sync_modifiers(0, 0, 0);
    assert_eq!(fsm.modifiers_mask() & KMTL_INPUT_MOD_CAPS, 0);

    assert_eq!(fsm.observe_key(KEY_LEFTCTRL, true), EscapeAction::None);
    assert_eq!(fsm.observe_key(KEY_LEFTALT, true), EscapeAction::None);
    assert_eq!(
        fsm.observe_key(KEY_LEFTSHIFT, true),
        EscapeAction::ToggleGrab {
            inhibit_shortcuts: false,
            release_pointer_lock: false,
        }
    );
    assert!(!fsm.inhibit_shortcuts());

    assert_eq!(fsm.observe_key(KEY_LEFTSHIFT, true), EscapeAction::None);
    assert_eq!(fsm.observe_key(KEY_LEFTSHIFT, false), EscapeAction::None);

    assert_eq!(
        fsm.observe_key(KEY_LEFTSHIFT, true),
        EscapeAction::ToggleGrab {
            inhibit_shortcuts: true,
            release_pointer_lock: false,
        }
    );
    assert!(fsm.inhibit_shortcuts());

    fsm.observe_key(KEY_LEFTSHIFT, false);
    fsm.set_pointer_locked(true);
    assert_eq!(
        fsm.observe_key(KEY_LEFTSHIFT, true),
        EscapeAction::ToggleGrab {
            inhibit_shortcuts: false,
            release_pointer_lock: true,
        }
    );
    assert!(!fsm.pointer_locked());

    let rspec = EscapeChordSpec::parse("rightctrl+rightalt").unwrap();
    let mut rfsm = EscapeChordFsm::new(rspec);
    assert_eq!(rfsm.observe_key(KEY_LEFTCTRL, true), EscapeAction::None);
    assert_eq!(rfsm.observe_key(KEY_RIGHTALT, true), EscapeAction::None);
    assert_eq!(
        rfsm.observe_key(KEY_RIGHTCTRL, true),
        EscapeAction::ToggleGrab {
            inhibit_shortcuts: false,
            release_pointer_lock: false,
        }
    );
}

#[test]
fn viewport_geometry_divisible_scale_output_matching_and_exact_dmabuf_negotiator() {
    let vp2x = ViewportGeometry::new(1920, 1080, 240);
    assert_eq!(vp2x.physical_size(), (3840, 2160));
    assert_eq!(vp2x.integer_buffer_scale(), 2);
    assert_eq!(vp2x.divisible_integer_scale(3840, 2160), 2);
    // Odd buffer dimensions must fall back to scale=1 so compositor never rejects invalid_size!
    assert_eq!(vp2x.divisible_integer_scale(1921, 1081), 1);

    let (sx, sy, sw, sh) = vp2x.buffer_damage_to_surface_damage(
        DamageRect {
            x: 100,
            y: 200,
            w: 64,
            h: 16,
        },
        (3840, 2160),
        false,
        2,
    );
    assert_eq!((sx, sy, sw, sh), (50, 100, 32, 8));

    let vp15x = ViewportGeometry::new(1280, 720, 180);
    assert_eq!(vp15x.physical_size(), (1920, 1080));

    let (xq, yq) = vp2x.surface_fixed_to_framebuffer_q16(
        wl_fixed_from_f64(960.0),
        wl_fixed_from_f64(540.0),
        3840,
        2160,
    );
    assert_eq!(xq, 1920 << 16);
    assert_eq!(yq, 1080 << 16);

    let mut reg = OutputRegistry::default();
    let mut o1 = OutputInfo::new(10, 1);
    o1.name = "HDMI-A-1".to_string();
    o1.mode_width = 1920;
    o1.mode_height = 1080;
    let mut o2 = OutputInfo::new(11, 2);
    o2.name = "HDMI-A-2".to_string();
    o2.mode_width = 3840;
    o2.mode_height = 2160;
    o2.integer_scale = 2;
    reg.insert(o1);
    reg.insert(o2);

    assert_eq!(reg.match_output("hdmi-a-2").unwrap().object_id, 11);
    assert!(reg.match_output("DP-1").is_none());

    // Exact modifier matching: MOD_INVALID MUST NOT act as a wildcard for explicit modifiers!
    let mut neg = DmabufNegotiator::default();
    neg.record_modifier(DRM_FORMAT_XRGB8888, DRM_FORMAT_MOD_INVALID);
    assert!(neg.supports(DRM_FORMAT_XRGB8888, DRM_FORMAT_MOD_INVALID));
    assert!(!neg.supports(DRM_FORMAT_XRGB8888, DRM_FORMAT_MOD_LINEAR));
    assert!(!neg.supports(DRM_FORMAT_XRGB8888, 0x0700_0000_0000_0001));

    // v4 format_table + tranche_formats atomically replace on feedback done.
    let mut table = Vec::new();
    table.extend_from_slice(&DRM_FORMAT_XRGB8888.to_le_bytes());
    table.extend_from_slice(&0u32.to_le_bytes());
    table.extend_from_slice(&DRM_FORMAT_MOD_LINEAR.to_le_bytes());
    table.extend_from_slice(&DRM_FORMAT_ARGB8888.to_le_bytes());
    table.extend_from_slice(&0u32.to_le_bytes());
    table.extend_from_slice(&0x0700_0000_0000_0001u64.to_le_bytes());
    neg.load_feedback_format_table(&table);
    let mut idxs = Vec::new();
    idxs.extend_from_slice(&0u16.to_ne_bytes());
    idxs.extend_from_slice(&1u16.to_ne_bytes());
    neg.apply_tranche_indices(&idxs);
    // Not committed until commit_feedback_done()!
    assert!(!neg.supports(DRM_FORMAT_ARGB8888, 0x0700_0000_0000_0001));
    neg.commit_feedback_done();
    assert!(neg.supports(DRM_FORMAT_XRGB8888, DRM_FORMAT_MOD_LINEAR));
    assert!(!neg.supports(DRM_FORMAT_XRGB8888, DRM_FORMAT_MOD_INVALID));
    assert!(neg.supports(DRM_FORMAT_ARGB8888, 0x0700_0000_0000_0001));
    assert_eq!(neg.formats_mask(), 0b11);

    let mut leases = DrmLeaseTracker::default();
    leases.add_device(50);
    leases.add_connector(50, 51);
    leases.connector_mut(51).unwrap().name = "HDMI-A-2".to_string();
    leases.connector_mut(51).unwrap().connector_id = 33;
    assert_eq!(leases.find_connector("HDMI-A-2").unwrap().connector_id, 33);
    leases.connector_mut(51).unwrap().withdrawn = true;
    assert!(leases.find_connector("HDMI-A-2").is_none());
}

// ---------------------------------------------------------------------------
// Strict xdg-shell & async DMA-BUF Mock Wayland Compositor
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct CompositorRecord {
    fullscreen_output_id: Option<u32>,
    attached_buffers: Vec<u32>,
    destroyed_buffers: Vec<u32>,
    destroyed_pools: Vec<u32>,
    regions_created: usize,
    dmabuf_created_formats: Vec<u32>,
    dmabuf_failed_count: usize,
    viewport_destinations: Vec<(i32, i32)>,
    inhibitors_created: usize,
    inhibitors_destroyed: usize,
    pointer_locks_created: usize,
    pointer_locks_destroyed: usize,
    pointer_releases: usize,
    keyboard_releases: usize,
    seat_binds: usize,
    seat_releases: usize,
    cursor_hides: usize,
    pong_serials: Vec<u32>,
    configure_acks: usize,
    lease_requests_submitted: usize,
    unconfigured_buffer_errors: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MockObjKind {
    Registry,
    Compositor,
    Shm,
    ShmPool,
    Buffer,
    Surface,
    Region,
    XdgWmBase,
    XdgSurface,
    XdgToplevel,
    Seat,
    Pointer,
    Keyboard,
    Touch,
    Output(u32),
    LinuxDmabuf,
    DmabufParams,
    DmabufFeedback,
    FractionalScaleMgr,
    FractionalScale,
    Viewporter,
    Viewport,
    ShortcutsInhibitMgr,
    ShortcutsInhibitor,
    PtrConstraints,
    LockedPtr,
    RelPtrMgr,
    RelPtr,
    PtrGestures,
    SwipeGesture,
    PinchGesture,
    DrmLeaseDevice,
    DrmLeaseRequest,
    DrmLease,
}

enum MockControlCmd {
    SendConfigure { width: i32, height: i32, scale_120: u32 },
    SendPing(u32),
    SendUnlockedMotion,
    SendLockedInputSuite,
    SendFocusLeaveEnter,
    SendEscapeChord,
    DropAndRestoreSeatCaps,
    FailNextDmabufCreate,
    HoldBufferReleases(bool),
    DelayNextDmabufCreate(bool),
    FlushDelayedDmabufCreate,
    SendStaleConfigureDuringUnmap(bool),
    SendZombieKeymapFd,
    RemoveAndReplaceSeatGlobal,
    Stop,
}

fn spawn_mock_compositor(
    server_fd: OwnedFd,
) -> (
    Arc<Mutex<CompositorRecord>>,
    std::sync::mpsc::Sender<MockControlCmd>,
    thread::JoinHandle<()>,
) {
    let rec = Arc::new(Mutex::new(CompositorRecord::default()));
    let rec_c = Arc::clone(&rec);
    let (ctrl_tx, ctrl_rx) = std::sync::mpsc::channel::<MockControlCmd>();

    let handle = thread::spawn(move || {
        let mut conn = WlConnection::from_fd(server_fd);
        let mut objs: HashMap<u32, MockObjKind> = HashMap::new();
        let mut reg_id_tracked = 0u32;
        let mut xdg_wm_id = 0u32;
        let mut xdg_surf_id = 0u32;
        let mut xdg_tl_id = 0u32;
        let mut surf_id = 0u32;
        let mut fscale_id = 0u32;
        let mut seat_id = 0u32;
        let mut kbd_id = 0u32;
        let mut last_kbd_id = 0u32;
        let mut ptr_id = 0u32;
        let mut rel_ptr_id = 0u32;
        let mut swipe_id = 0u32;
        let mut pinch_id = 0u32;
        let mut committed_buffer: Option<u32> = None;
        let mut pending_attach: Option<u32> = None;
        let mut xdg_configured = false;
        let mut pending_configure_serial: Option<u32> = None;
        let mut serial = 10u32;
        let mut next_server_id = 0xFF00_0100u32;
        let mut fail_next_dmabuf = false;
        let mut hold_buffer_releases = false;
        let mut delay_next_dmabuf = false;
        let mut delayed_dmabuf_params: Option<(u32, u32)> = None;
        let mut stale_configure_during_unmap = false;
        let lease_conn_server_id = 0xFF00_0001u32;

        loop {
            while let Ok(cmd) = ctrl_rx.try_recv() {
                match cmd {
                    MockControlCmd::SendConfigure {
                        width,
                        height,
                        scale_120,
                    } => {
                        serial += 1;
                        pending_configure_serial = Some(serial);
                        if fscale_id != 0 {
                            let _ = conn.queue(
                                WlMsgBuilder::new(
                                    fscale_id,
                                    WP_FRACTIONAL_SCALE_EVT_PREFERRED_SCALE,
                                )
                                .u32(scale_120),
                            );
                        }
                        if xdg_tl_id != 0 && xdg_surf_id != 0 {
                            let mut states = Vec::new();
                            states.extend_from_slice(&2u32.to_ne_bytes());
                            let _ = conn.queue(
                                WlMsgBuilder::new(xdg_tl_id, XDG_TOPLEVEL_EVT_CONFIGURE)
                                    .i32(width)
                                    .i32(height)
                                    .array(&states),
                            );
                            let _ = conn.queue(
                                WlMsgBuilder::new(xdg_surf_id, XDG_SURFACE_EVT_CONFIGURE)
                                    .u32(serial),
                            );
                        }
                        let _ = conn.flush();
                    }
                    MockControlCmd::SendPing(s) => {
                        if xdg_wm_id != 0 {
                            let _ = conn
                                .queue(WlMsgBuilder::new(xdg_wm_id, XDG_WM_BASE_EVT_PING).u32(s));
                            let _ = conn.flush();
                        }
                    }
                    MockControlCmd::SendUnlockedMotion => {
                        if ptr_id != 0 {
                            let _ = conn.queue(
                                WlMsgBuilder::new(ptr_id, WL_POINTER_EVT_ENTER)
                                    .u32(50)
                                    .u32(surf_id)
                                    .fixed(100.0)
                                    .fixed(200.0),
                            );
                            let _ = conn.queue(
                                WlMsgBuilder::new(ptr_id, WL_POINTER_EVT_MOTION)
                                    .u32(101)
                                    .fixed(960.0)
                                    .fixed(540.0),
                            );
                        }
                        // Also fire relative_motion while unlocked: client MUST NOT forward it!
                        if rel_ptr_id != 0 {
                            let _ = conn.queue(
                                WlMsgBuilder::new(rel_ptr_id, ZWP_REL_PTR_EVT_RELATIVE_MOTION)
                                    .u32(0)
                                    .u32(102)
                                    .fixed(5.0)
                                    .fixed(5.0)
                                    .fixed(5.0)
                                    .fixed(5.0),
                            );
                        }
                        let _ = conn.flush();
                    }
                    MockControlCmd::SendLockedInputSuite => {
                        if kbd_id != 0 {
                            let _ = conn.queue(
                                WlMsgBuilder::new(kbd_id, WL_KEYBOARD_EVT_ENTER)
                                    .u32(1)
                                    .u32(surf_id)
                                    .array(&[]),
                            );
                            let _ = conn.queue(
                                WlMsgBuilder::new(kbd_id, WL_KEYBOARD_EVT_KEY)
                                    .u32(2)
                                    .u32(100)
                                    .u32(u32::from(KEY_LEFTMETA))
                                    .u32(1),
                            );
                        }
                        if ptr_id != 0 {
                            // Motion while locked MUST be suppressed; button MUST carry RELATIVE flag.
                            let _ = conn.queue(
                                WlMsgBuilder::new(ptr_id, WL_POINTER_EVT_MOTION)
                                    .u32(101)
                                    .fixed(960.0)
                                    .fixed(540.0),
                            );
                            let _ = conn.queue(
                                WlMsgBuilder::new(ptr_id, WL_POINTER_EVT_BUTTON)
                                    .u32(3)
                                    .u32(102)
                                    .u32(0x110)
                                    .u32(1),
                            );
                            let _ = conn.queue(
                                WlMsgBuilder::new(ptr_id, WL_POINTER_EVT_AXIS_SOURCE)
                                    .u32(WL_POINTER_AXIS_SOURCE_FINGER),
                            );
                            let _ = conn.queue(
                                WlMsgBuilder::new(ptr_id, WL_POINTER_EVT_AXIS)
                                    .u32(103)
                                    .u32(WL_POINTER_AXIS_VERTICAL)
                                    .fixed(-15.0),
                            );
                            let _ = conn.queue(WlMsgBuilder::new(ptr_id, WL_POINTER_EVT_FRAME));
                        }
                        if rel_ptr_id != 0 {
                            let _ = conn.queue(
                                WlMsgBuilder::new(rel_ptr_id, ZWP_REL_PTR_EVT_RELATIVE_MOTION)
                                    .u32(0)
                                    .u32(104)
                                    .fixed(8.0)
                                    .fixed(-4.0)
                                    .fixed(8.0)
                                    .fixed(-4.0),
                            );
                        }
                        if swipe_id != 0 {
                            let _ = conn.queue(
                                WlMsgBuilder::new(swipe_id, ZWP_GESTURE_SWIPE_EVT_UPDATE)
                                    .u32(105)
                                    .fixed(10.0)
                                    .fixed(2.0),
                            );
                        }
                        if pinch_id != 0 {
                            let _ = conn.queue(
                                WlMsgBuilder::new(pinch_id, ZWP_GESTURE_PINCH_EVT_UPDATE)
                                    .u32(106)
                                    .fixed(0.0)
                                    .fixed(0.0)
                                    .fixed(1.25)
                                    .fixed(0.5),
                            );
                        }
                        let _ = conn.flush();
                    }
                    MockControlCmd::SendFocusLeaveEnter => {
                        if kbd_id != 0 {
                            let _ = conn.queue(
                                WlMsgBuilder::new(kbd_id, WL_KEYBOARD_EVT_LEAVE)
                                    .u32(30)
                                    .u32(surf_id),
                            );
                            let _ = conn.queue(
                                WlMsgBuilder::new(kbd_id, WL_KEYBOARD_EVT_ENTER)
                                    .u32(31)
                                    .u32(surf_id)
                                    .array(&[]),
                            );
                            let _ = conn.flush();
                        }
                    }
                    MockControlCmd::SendEscapeChord => {
                        if kbd_id != 0 {
                            for (i, k) in [KEY_LEFTCTRL, KEY_LEFTALT, KEY_LEFTSHIFT]
                                .iter()
                                .enumerate()
                            {
                                let _ = conn.queue(
                                    WlMsgBuilder::new(kbd_id, WL_KEYBOARD_EVT_KEY)
                                        .u32(20 + i as u32)
                                        .u32(200 + i as u32)
                                        .u32(u32::from(*k))
                                        .u32(1),
                                );
                            }
                            let _ = conn.flush();
                        }
                    }
                    MockControlCmd::DropAndRestoreSeatCaps => {
                        if seat_id != 0 {
                            let _ = conn.queue(
                                WlMsgBuilder::new(seat_id, WL_SEAT_EVT_CAPABILITIES).u32(0),
                            );
                            let _ = conn.queue(
                                WlMsgBuilder::new(seat_id, WL_SEAT_EVT_CAPABILITIES)
                                    .u32(WL_SEAT_CAP_POINTER | WL_SEAT_CAP_KEYBOARD),
                            );
                            let _ = conn.flush();
                        }
                    }
                    MockControlCmd::FailNextDmabufCreate => {
                        fail_next_dmabuf = true;
                    }
                    MockControlCmd::HoldBufferReleases(hold) => {
                        hold_buffer_releases = hold;
                    }
                    MockControlCmd::DelayNextDmabufCreate(delay) => {
                        delay_next_dmabuf = delay;
                    }
                    MockControlCmd::FlushDelayedDmabufCreate => {
                        if let Some((params_id, fmt)) = delayed_dmabuf_params.take() {
                            let server_bid = next_server_id;
                            next_server_id += 1;
                            objs.insert(server_bid, MockObjKind::Buffer);
                            rec_c.lock().unwrap().dmabuf_created_formats.push(fmt);
                            let _ = conn.queue(
                                WlMsgBuilder::new(
                                    params_id,
                                    ZWP_LINUX_BUFFER_PARAMS_EVT_CREATED,
                                )
                                .u32(server_bid),
                            );
                            let _ = conn.flush();
                        }
                    }
                    MockControlCmd::SendStaleConfigureDuringUnmap(enable) => {
                        stale_configure_during_unmap = enable;
                    }
                    MockControlCmd::SendZombieKeymapFd => {
                        if last_kbd_id != 0 {
                            let keymap_fd = create_test_sealed_shm(4096);
                            let _ = conn.queue(
                                WlMsgBuilder::new(last_kbd_id, WL_KEYBOARD_EVT_KEYMAP)
                                    .u32(1)
                                    .fd(keymap_fd.as_raw_fd())
                                    .u32(4096),
                            );
                            let _ = conn.flush();
                        }
                    }
                    MockControlCmd::RemoveAndReplaceSeatGlobal => {
                        if reg_id_tracked != 0 {
                            let _ = conn.queue(
                                WlMsgBuilder::new(reg_id_tracked, WL_REGISTRY_EVT_GLOBAL_REMOVE)
                                    .u32(4),
                            );
                            let _ = conn.queue(
                                WlMsgBuilder::new(reg_id_tracked, WL_REGISTRY_EVT_GLOBAL)
                                    .u32(24)
                                    .string(IFACE_WL_SEAT)
                                    .u32(8),
                            );
                            let _ = conn.flush();
                        }
                    }
                    MockControlCmd::Stop => return,
                }
            }

            let mut pfd = libc::pollfd {
                fd: conn.raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, 10) };
            if rc <= 0 || (pfd.revents & libc::POLLIN) == 0 {
                continue;
            }
            match conn.read_available(true) {
                Ok(true) => {}
                Ok(false) | Err(_) => return,
            }
            while let Ok(Some(msg)) = conn.next_message() {
                let mut r = WlMsgReader::new(&msg.args, conn.rx_fds_mut());
                if msg.object_id == WL_DISPLAY_ID {
                    match msg.opcode {
                        WL_DISPLAY_REQ_SYNC => {
                            let cb = r.u32().unwrap();
                            let _ = conn
                                .queue(WlMsgBuilder::new(cb, WL_CALLBACK_EVT_DONE).u32(0));
                            let _ = conn.queue(
                                WlMsgBuilder::new(WL_DISPLAY_ID, WL_DISPLAY_EVT_DELETE_ID).u32(cb),
                            );
                        }
                        WL_DISPLAY_REQ_GET_REGISTRY => {
                            let reg_id = r.u32().unwrap();
                            reg_id_tracked = reg_id;
                            objs.insert(reg_id, MockObjKind::Registry);
                            let globals: &[(u32, &str, u32)] = &[
                                (1, IFACE_WL_COMPOSITOR, 6),
                                (2, IFACE_WL_SHM, 1),
                                (3, IFACE_XDG_WM_BASE, 6),
                                (4, IFACE_WL_SEAT, 8),
                                (5, IFACE_WL_OUTPUT, 4),
                                (6, IFACE_WL_OUTPUT, 4),
                                (7, IFACE_ZWP_LINUX_DMABUF_V1, 4),
                                (8, IFACE_WP_FRACTIONAL_SCALE_MANAGER_V1, 1),
                                (9, IFACE_WP_VIEWPORTER, 1),
                                (10, IFACE_ZWP_KEYBOARD_SHORTCUTS_INHIBIT_MANAGER_V1, 1),
                                (11, IFACE_ZWP_POINTER_CONSTRAINTS_V1, 1),
                                (12, IFACE_ZWP_RELATIVE_POINTER_MANAGER_V1, 1),
                                (13, IFACE_ZWP_POINTER_GESTURES_V1, 3),
                                (14, IFACE_WP_DRM_LEASE_DEVICE_V1, 1),
                            ];
                            for &(name, iface, ver) in globals {
                                let _ = conn.queue(
                                    WlMsgBuilder::new(reg_id, WL_REGISTRY_EVT_GLOBAL)
                                        .u32(name)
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

                let kind = objs.get(&msg.object_id).copied();
                match (kind, msg.opcode) {
                    (Some(MockObjKind::Registry), WL_REGISTRY_REQ_BIND) => {
                        let name = r.u32().unwrap();
                        let iface = r.string().unwrap();
                        let _ver = r.u32().unwrap();
                        let new_id = r.u32().unwrap();
                        match iface.as_str() {
                            IFACE_WL_COMPOSITOR => {
                                objs.insert(new_id, MockObjKind::Compositor);
                            }
                            IFACE_WL_SHM => {
                                objs.insert(new_id, MockObjKind::Shm);
                                let _ = conn.queue(
                                    WlMsgBuilder::new(new_id, WL_SHM_EVT_FORMAT)
                                        .u32(WL_SHM_FORMAT_XRGB8888),
                                );
                                let _ = conn.queue(
                                    WlMsgBuilder::new(new_id, WL_SHM_EVT_FORMAT)
                                        .u32(WL_SHM_FORMAT_ARGB8888),
                                );
                            }
                            IFACE_XDG_WM_BASE => {
                                xdg_wm_id = new_id;
                                objs.insert(new_id, MockObjKind::XdgWmBase);
                            }
                            IFACE_WL_SEAT => {
                                seat_id = new_id;
                                objs.insert(new_id, MockObjKind::Seat);
                                rec_c.lock().unwrap().seat_binds += 1;
                                let _ = conn.queue(
                                    WlMsgBuilder::new(new_id, WL_SEAT_EVT_CAPABILITIES)
                                        .u32(WL_SEAT_CAP_POINTER | WL_SEAT_CAP_KEYBOARD),
                                );
                            }
                            IFACE_WL_OUTPUT => {
                                objs.insert(new_id, MockObjKind::Output(name));
                                let (oname, model, w, h, sc) = if name == 5 {
                                    ("HDMI-A-1", "Display-1", 1920, 1080, 1)
                                } else {
                                    ("HDMI-A-2", "Display-2", 3840, 2160, 2)
                                };
                                // Emit opcode-0 WL_OUTPUT_EVT_GEOMETRY to verify typed object dispatch.
                                let _ = conn.queue(
                                    WlMsgBuilder::new(new_id, WL_OUTPUT_EVT_GEOMETRY)
                                        .i32(0)
                                        .i32(0)
                                        .i32(600)
                                        .i32(340)
                                        .i32(0)
                                        .string("Generic")
                                        .string(model)
                                        .i32(0),
                                );
                                let _ = conn.queue(
                                    WlMsgBuilder::new(new_id, WL_OUTPUT_EVT_MODE)
                                        .u32(WL_OUTPUT_MODE_CURRENT)
                                        .i32(w)
                                        .i32(h)
                                        .i32(60_000),
                                );
                                let _ = conn.queue(
                                    WlMsgBuilder::new(new_id, WL_OUTPUT_EVT_SCALE).i32(sc),
                                );
                                let _ = conn.queue(
                                    WlMsgBuilder::new(new_id, WL_OUTPUT_EVT_NAME).string(oname),
                                );
                                let _ = conn.queue(WlMsgBuilder::new(new_id, WL_OUTPUT_EVT_DONE));
                            }
                            IFACE_ZWP_LINUX_DMABUF_V1 => {
                                objs.insert(new_id, MockObjKind::LinuxDmabuf);
                                let _ = conn.queue(
                                    WlMsgBuilder::new(new_id, ZWP_LINUX_DMABUF_EVT_MODIFIER)
                                        .u32(DRM_FORMAT_XRGB8888)
                                        .u32(0)
                                        .u32(0),
                                );
                                let _ = conn.queue(
                                    WlMsgBuilder::new(new_id, ZWP_LINUX_DMABUF_EVT_MODIFIER)
                                        .u32(DRM_FORMAT_ARGB8888)
                                        .u32(0)
                                        .u32(0),
                                );
                            }
                            IFACE_WP_FRACTIONAL_SCALE_MANAGER_V1 => {
                                objs.insert(new_id, MockObjKind::FractionalScaleMgr);
                            }
                            IFACE_WP_VIEWPORTER => {
                                objs.insert(new_id, MockObjKind::Viewporter);
                            }
                            IFACE_ZWP_KEYBOARD_SHORTCUTS_INHIBIT_MANAGER_V1 => {
                                objs.insert(new_id, MockObjKind::ShortcutsInhibitMgr);
                            }
                            IFACE_ZWP_POINTER_CONSTRAINTS_V1 => {
                                objs.insert(new_id, MockObjKind::PtrConstraints);
                            }
                            IFACE_ZWP_RELATIVE_POINTER_MANAGER_V1 => {
                                objs.insert(new_id, MockObjKind::RelPtrMgr);
                            }
                            IFACE_ZWP_POINTER_GESTURES_V1 => {
                                objs.insert(new_id, MockObjKind::PtrGestures);
                            }
                            IFACE_WP_DRM_LEASE_DEVICE_V1 => {
                                objs.insert(new_id, MockObjKind::DrmLeaseDevice);
                                let _ = conn.queue(
                                    WlMsgBuilder::new(new_id, WP_DRM_LEASE_DEV_EVT_CONNECTOR)
                                        .u32(lease_conn_server_id),
                                );
                                let _ = conn.queue(
                                    WlMsgBuilder::new(
                                        lease_conn_server_id,
                                        WP_DRM_LEASE_CONN_EVT_NAME,
                                    )
                                    .string("HDMI-A-2"),
                                );
                                let _ = conn.queue(
                                    WlMsgBuilder::new(
                                        lease_conn_server_id,
                                        WP_DRM_LEASE_CONN_EVT_CONNECTOR_ID,
                                    )
                                    .u32(42),
                                );
                                let _ = conn.queue(WlMsgBuilder::new(
                                    lease_conn_server_id,
                                    WP_DRM_LEASE_CONN_EVT_DONE,
                                ));
                                let _ = conn
                                    .queue(WlMsgBuilder::new(new_id, WP_DRM_LEASE_DEV_EVT_DONE));
                            }
                            _ => {}
                        }
                    }
                    (Some(MockObjKind::Compositor), WL_COMPOSITOR_REQ_CREATE_SURFACE) => {
                        surf_id = r.u32().unwrap();
                        objs.insert(surf_id, MockObjKind::Surface);
                    }
                    (Some(MockObjKind::Compositor), WL_COMPOSITOR_REQ_CREATE_REGION) => {
                        let rid = r.u32().unwrap();
                        objs.insert(rid, MockObjKind::Region);
                        rec_c.lock().unwrap().regions_created += 1;
                    }
                    (Some(MockObjKind::Shm), WL_SHM_REQ_CREATE_POOL) => {
                        let pid = r.u32().unwrap();
                        let _fd = r.fd().unwrap();
                        let _sz = r.i32().unwrap();
                        objs.insert(pid, MockObjKind::ShmPool);
                    }
                    (Some(MockObjKind::ShmPool), WL_SHM_POOL_REQ_CREATE_BUFFER) => {
                        let bid = r.u32().unwrap();
                        objs.insert(bid, MockObjKind::Buffer);
                    }
                    (Some(MockObjKind::ShmPool), WL_SHM_POOL_REQ_DESTROY) => {
                        rec_c.lock().unwrap().destroyed_pools.push(msg.object_id);
                        let _ = conn.queue(
                            WlMsgBuilder::new(WL_DISPLAY_ID, WL_DISPLAY_EVT_DELETE_ID)
                                .u32(msg.object_id),
                        );
                    }
                    (Some(MockObjKind::Buffer), WL_BUFFER_REQ_DESTROY) => {
                        rec_c.lock().unwrap().destroyed_buffers.push(msg.object_id);
                        // Send a late wl_buffer.release before delete_id to verify zombie
                        // handling prevents spoofing wl_display.sync.
                        let _ = conn.queue(WlMsgBuilder::new(msg.object_id, WL_BUFFER_EVT_RELEASE));
                        let _ = conn.queue(
                            WlMsgBuilder::new(WL_DISPLAY_ID, WL_DISPLAY_EVT_DELETE_ID)
                                .u32(msg.object_id),
                        );
                    }
                    (Some(MockObjKind::Surface), WL_SURFACE_REQ_ATTACH) => {
                        let bid = r.u32().unwrap();
                        rec_c.lock().unwrap().attached_buffers.push(bid);
                        pending_attach = Some(bid);
                    }
                    (Some(MockObjKind::Surface), WL_SURFACE_REQ_COMMIT) => {
                        if let Some(bid) = pending_attach.take() {
                            if bid == 0 {
                                // Unmap per xdg-shell.
                                if stale_configure_during_unmap && xdg_surf_id != 0 {
                                    stale_configure_during_unmap = false;
                                    serial += 1;
                                    let _ = conn.queue(
                                        WlMsgBuilder::new(xdg_surf_id, XDG_SURFACE_EVT_CONFIGURE)
                                            .u32(serial),
                                    );
                                }
                                if let Some(prev) = committed_buffer.take() {
                                    if !hold_buffer_releases {
                                        let _ = conn
                                            .queue(WlMsgBuilder::new(prev, WL_BUFFER_EVT_RELEASE));
                                    }
                                }
                                xdg_configured = false;
                                pending_configure_serial = None;
                            } else if !xdg_configured {
                                // Strict xdg-shell enforcement: attaching buffer while unconfigured.
                                rec_c.lock().unwrap().unconfigured_buffer_errors += 1;
                                let _ = conn.queue(
                                    WlMsgBuilder::new(WL_DISPLAY_ID, WL_DISPLAY_EVT_ERROR)
                                        .u32(xdg_surf_id)
                                        .u32(3)
                                        .string("xdg_surface::error::unconfigured_buffer"),
                                );
                            } else if let Some(prev) = committed_buffer.replace(bid) {
                                if prev != bid && !hold_buffer_releases {
                                    let _ = conn
                                        .queue(WlMsgBuilder::new(prev, WL_BUFFER_EVT_RELEASE));
                                }
                            }
                        } else if !xdg_configured && xdg_surf_id != 0 {
                            // Bufferless commit while unconfigured -> emit fresh configure!
                            serial += 1;
                            pending_configure_serial = Some(serial);
                            let _ = conn.queue(
                                WlMsgBuilder::new(xdg_tl_id, XDG_TOPLEVEL_EVT_CONFIGURE)
                                    .i32(1280)
                                    .i32(720)
                                    .array(&[]),
                            );
                            let _ = conn.queue(
                                WlMsgBuilder::new(xdg_surf_id, XDG_SURFACE_EVT_CONFIGURE)
                                    .u32(serial),
                            );
                        }
                    }
                    (Some(MockObjKind::XdgWmBase), XDG_WM_BASE_REQ_GET_XDG_SURFACE) => {
                        xdg_surf_id = r.u32().unwrap();
                        objs.insert(xdg_surf_id, MockObjKind::XdgSurface);
                    }
                    (Some(MockObjKind::XdgWmBase), XDG_WM_BASE_REQ_PONG) => {
                        let s = r.u32().unwrap();
                        rec_c.lock().unwrap().pong_serials.push(s);
                    }
                    (Some(MockObjKind::XdgSurface), XDG_SURFACE_REQ_GET_TOPLEVEL) => {
                        xdg_tl_id = r.u32().unwrap();
                        objs.insert(xdg_tl_id, MockObjKind::XdgToplevel);
                    }
                    (Some(MockObjKind::XdgSurface), XDG_SURFACE_REQ_ACK_CONFIGURE) => {
                        let ack_s = r.u32().unwrap();
                        if pending_configure_serial == Some(ack_s) {
                            xdg_configured = true;
                        }
                        rec_c.lock().unwrap().configure_acks += 1;
                    }
                    (Some(MockObjKind::XdgToplevel), XDG_TOPLEVEL_REQ_SET_FULLSCREEN) => {
                        let out_id = r.u32().unwrap();
                        rec_c.lock().unwrap().fullscreen_output_id = Some(out_id);
                    }
                    (Some(MockObjKind::Seat), WL_SEAT_REQ_GET_POINTER) => {
                        ptr_id = r.u32().unwrap();
                        objs.insert(ptr_id, MockObjKind::Pointer);
                    }
                    (Some(MockObjKind::Seat), WL_SEAT_REQ_GET_KEYBOARD) => {
                        kbd_id = r.u32().unwrap();
                        last_kbd_id = kbd_id;
                        objs.insert(kbd_id, MockObjKind::Keyboard);
                    }
                    (Some(MockObjKind::Seat), WL_SEAT_REQ_RELEASE) => {
                        rec_c.lock().unwrap().seat_releases += 1;
                        seat_id = 0;
                    }
                    (Some(MockObjKind::Seat), WL_SEAT_REQ_GET_TOUCH) => {
                        let tid = r.u32().unwrap();
                        objs.insert(tid, MockObjKind::Touch);
                    }
                    (Some(MockObjKind::Pointer), WL_POINTER_REQ_SET_CURSOR) => {
                        let _serial = r.u32().unwrap();
                        let surf = r.u32().unwrap();
                        if surf == 0 {
                            rec_c.lock().unwrap().cursor_hides += 1;
                        }
                    }
                    (Some(MockObjKind::Pointer), WL_POINTER_REQ_RELEASE) => {
                        rec_c.lock().unwrap().pointer_releases += 1;
                        ptr_id = 0;
                    }
                    (Some(MockObjKind::Keyboard), WL_KEYBOARD_REQ_RELEASE) => {
                        rec_c.lock().unwrap().keyboard_releases += 1;
                        kbd_id = 0;
                    }
                    (Some(MockObjKind::LinuxDmabuf), ZWP_LINUX_DMABUF_REQ_CREATE_PARAMS) => {
                        let pid = r.u32().unwrap();
                        objs.insert(pid, MockObjKind::DmabufParams);
                    }
                    (Some(MockObjKind::LinuxDmabuf), ZWP_LINUX_DMABUF_REQ_GET_DEFAULT_FEEDBACK) => {
                        let fid = r.u32().unwrap();
                        objs.insert(fid, MockObjKind::DmabufFeedback);
                        let _ = conn.queue(WlMsgBuilder::new(
                            fid,
                            ZWP_LINUX_DMABUF_FEEDBACK_EVT_DONE,
                        ));
                    }
                    (Some(MockObjKind::DmabufParams), ZWP_LINUX_BUFFER_PARAMS_REQ_ADD) => {
                        let _fd = r.fd().unwrap();
                    }
                    (Some(MockObjKind::DmabufParams), ZWP_LINUX_BUFFER_PARAMS_REQ_CREATE) => {
                        let _w = r.i32().unwrap();
                        let _h = r.i32().unwrap();
                        let fmt = r.u32().unwrap();
                        let _flags = r.u32().unwrap();
                        if fail_next_dmabuf {
                            fail_next_dmabuf = false;
                            rec_c.lock().unwrap().dmabuf_failed_count += 1;
                            let _ = conn.queue(WlMsgBuilder::new(
                                msg.object_id,
                                ZWP_LINUX_BUFFER_PARAMS_EVT_FAILED,
                            ));
                        } else if delay_next_dmabuf {
                            delay_next_dmabuf = false;
                            delayed_dmabuf_params = Some((msg.object_id, fmt));
                        } else {
                            let server_bid = next_server_id;
                            next_server_id += 1;
                            objs.insert(server_bid, MockObjKind::Buffer);
                            rec_c.lock().unwrap().dmabuf_created_formats.push(fmt);
                            let _ = conn.queue(
                                WlMsgBuilder::new(
                                    msg.object_id,
                                    ZWP_LINUX_BUFFER_PARAMS_EVT_CREATED,
                                )
                                .u32(server_bid),
                            );
                        }
                    }
                    (Some(MockObjKind::FractionalScaleMgr), WP_FRACTIONAL_SCALE_MANAGER_REQ_GET) => {
                        fscale_id = r.u32().unwrap();
                        objs.insert(fscale_id, MockObjKind::FractionalScale);
                    }
                    (Some(MockObjKind::Viewporter), WP_VIEWPORTER_REQ_GET_VIEWPORT) => {
                        let vpid = r.u32().unwrap();
                        objs.insert(vpid, MockObjKind::Viewport);
                    }
                    (Some(MockObjKind::Viewport), WP_VIEWPORT_REQ_SET_DESTINATION) => {
                        let w = r.i32().unwrap();
                        let h = r.i32().unwrap();
                        rec_c.lock().unwrap().viewport_destinations.push((w, h));
                    }
                    (Some(MockObjKind::ShortcutsInhibitMgr), ZWP_KBD_INHIBIT_MGR_REQ_INHIBIT) => {
                        let iid = r.u32().unwrap();
                        objs.insert(iid, MockObjKind::ShortcutsInhibitor);
                        rec_c.lock().unwrap().inhibitors_created += 1;
                    }
                    (Some(MockObjKind::ShortcutsInhibitor), ZWP_KBD_INHIBITOR_REQ_DESTROY) => {
                        rec_c.lock().unwrap().inhibitors_destroyed += 1;
                    }
                    (Some(MockObjKind::PtrConstraints), ZWP_PTR_CONSTRAINTS_REQ_LOCK_POINTER) => {
                        let lid = r.u32().unwrap();
                        objs.insert(lid, MockObjKind::LockedPtr);
                        rec_c.lock().unwrap().pointer_locks_created += 1;
                        let _ = conn
                            .queue(WlMsgBuilder::new(lid, ZWP_LOCKED_POINTER_EVT_LOCKED));
                    }
                    (Some(MockObjKind::LockedPtr), ZWP_LOCKED_POINTER_REQ_DESTROY) => {
                        rec_c.lock().unwrap().pointer_locks_destroyed += 1;
                    }
                    (Some(MockObjKind::RelPtrMgr), ZWP_REL_PTR_MGR_REQ_GET_RELATIVE_POINTER) => {
                        rel_ptr_id = r.u32().unwrap();
                        objs.insert(rel_ptr_id, MockObjKind::RelPtr);
                    }
                    (Some(MockObjKind::PtrGestures), ZWP_PTR_GESTURES_REQ_GET_SWIPE) => {
                        swipe_id = r.u32().unwrap();
                        objs.insert(swipe_id, MockObjKind::SwipeGesture);
                    }
                    (Some(MockObjKind::PtrGestures), ZWP_PTR_GESTURES_REQ_GET_PINCH) => {
                        pinch_id = r.u32().unwrap();
                        objs.insert(pinch_id, MockObjKind::PinchGesture);
                    }
                    (Some(MockObjKind::DrmLeaseDevice), WP_DRM_LEASE_DEV_REQ_CREATE_REQUEST) => {
                        let req_id = r.u32().unwrap();
                        objs.insert(req_id, MockObjKind::DrmLeaseRequest);
                    }
                    (Some(MockObjKind::DrmLeaseRequest), WP_DRM_LEASE_REQ_SUBMIT) => {
                        let lease_id = r.u32().unwrap();
                        objs.insert(lease_id, MockObjKind::DrmLease);
                        rec_c.lock().unwrap().lease_requests_submitted += 1;
                        let mock_drm_fd = create_test_sealed_shm(4096);
                        let _ = conn.queue(
                            WlMsgBuilder::new(lease_id, WP_DRM_LEASE_EVT_LEASE_FD)
                                .fd(mock_drm_fd.as_raw_fd()),
                        );
                    }
                    _ => {}
                }
                let _ = conn.flush();
            }
        }
    });

    (rec, ctrl_tx, handle)
}

#[test]
fn end_to_end_strict_xdg_shell_post_quiesce_resume_async_dmabuf_and_input() {
    let (wl_client_fd, wl_server_fd) = make_unix_stream_pair();
    let (rec, ctrl_tx, comp_thread) = spawn_mock_compositor(wl_server_fd);
    let (ipc_vmm_fd, ipc_sink_fd) = create_ipc_socketpair().expect("ipc socketpair");

    let cfg = WaylandSinkConfig {
        output_name: Some("HDMI-A-2".to_string()),
        fullscreen: true,
        title: "Kido Dual-HDMI".to_string(),
        initial_width: 1920,
        initial_height: 1080,
        ..Default::default()
    };
    let mut client =
        WaylandSinkClient::from_connection(WlConnection::from_fd(wl_client_fd), cfg).unwrap();
    client.bootstrap_and_discover().unwrap();

    // 1. Verify wl_output.geometry (opcode 0) populated make/model properly.
    let hdmi2 = client.outputs.match_output("HDMI-A-2").unwrap();
    assert_eq!(hdmi2.make, "Generic");
    assert_eq!(hdmi2.model, "Display-2");

    // 2. Acquire DRM lease with explicit timeout.
    let leased_fd = client
        .acquire_drm_lease("HDMI-A-2", DEFAULT_DRM_LEASE_TIMEOUT)
        .expect("acquire lease");
    assert!(leased_fd.as_raw_fd() >= 0);
    client.destroy_active_drm_lease().unwrap();
    assert_eq!(rec.lock().unwrap().lease_requests_submitted, 1);

    // 3. Create window (strictly waits for xdg_surface.configure + ack_configure).
    client.create_window(Some(ipc_sink_fd.as_raw_fd())).unwrap();
    assert!(client.is_configured());
    let hdmi2_obj_id = client.outputs.match_output("HDMI-A-2").unwrap().object_id;
    assert_eq!(rec.lock().unwrap().fullscreen_output_id, Some(hdmi2_obj_id));
    assert_eq!(rec.lock().unwrap().inhibitors_created, 1);

    // Pre-HELLO packets MUST be ignored safely.
    let bogus_pres = PresentPayload {
        slot_id: 0,
        present_flags: KDSP_PRESENT_FLAG_SHM,
        frame_seq: 99,
        width: 128,
        height: 64,
        stride: 128 * 4,
        drm_fourcc: DRM_FORMAT_XRGB8888,
        damage: DamageRect::full(128, 64),
        scale_120: 120,
    }
    .encode();
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_PRESENT, bogus_pres.len() as u32, 77, 1),
            &bogus_pres,
            Vec::new(),
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    assert_eq!(client.presented_frames(), 0);

    // 4. HELLO handshake.
    let hb = HelloPayload {
        width: 1280,
        height: 720,
        scale_120: 240,
        refresh_hz: 60,
        hello_flags: KDSP_HELLO_FLAG_FULLSCREEN,
    }
    .encode();
    assert!(client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_HELLO, hb.len() as u32, 77, 1),
            &hb,
            Vec::new(),
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap());
    let (ack_hdr, ack_pl, _) = recv_kdsp_packet(ipc_vmm_fd.as_raw_fd()).unwrap().unwrap();
    assert_eq!(ack_hdr.msg_type, KDSP_MSG_HELLO_ACK);
    let ack = HelloAckPayload::decode(&ack_pl).unwrap();
    assert_eq!(ack.abi_version, KDSP_ABI_VERSION);
    let expected_caps = KDSP_CAP_SHM
        | KDSP_CAP_DMABUF_XRGB8888
        | KDSP_CAP_DMABUF_ARGB8888
        | KDSP_CAP_FRACTIONAL_SCALE
        | KDSP_CAP_SHORTCUTS_INHIBIT
        | KDSP_CAP_POINTER_CONSTRAINTS
        | KDSP_CAP_RELATIVE_POINTER
        | KDSP_CAP_POINTER_GESTURES
        | KDSP_CAP_DRM_LEASE;
    assert_eq!(ack.cap_flags, expected_caps);
    let (out_hdr, _, _) = recv_kdsp_packet(ipc_vmm_fd.as_raw_fd()).unwrap().unwrap();
    assert_eq!(out_hdr.msg_type, KDSP_MSG_OUTPUT_INFO);

    // 5. Present two SHM frames -> verify opaque wl_region is cached (created ONCE, not twice!).
    let shm_fd = create_test_sealed_shm(128 * 64 * 4);
    let rsb = RegisterShmSlotPayload {
        slot_id: 0,
        drm_fourcc: DRM_FORMAT_XRGB8888,
        size_bytes: (128 * 64 * 4) as u64,
        cap_width: 128,
        cap_height: 64,
    }
    .encode();
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_REGISTER_SHM_SLOT, rsb.len() as u32, 77, 1),
            &rsb,
            vec![shm_fd],
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();

    for seq in 1..=2u64 {
        let pb = PresentPayload {
            slot_id: 0,
            present_flags: KDSP_PRESENT_FLAG_SHM | KDSP_PRESENT_FLAG_OPAQUE,
            frame_seq: seq,
            width: 128,
            height: 64,
            stride: 128 * 4,
            drm_fourcc: DRM_FORMAT_XRGB8888,
            damage: DamageRect::full(128, 64),
            scale_120: 240,
        }
        .encode();
        client
            .handle_ipc_message(
                &DisplayIpcHeader::new(KDSP_MSG_PRESENT, pb.len() as u32, 77, 1),
                &pb,
                Vec::new(),
                ipc_sink_fd.as_raw_fd(),
            )
            .unwrap();
    }
    client.roundtrip(Some(ipc_sink_fd.as_raw_fd())).unwrap();
    assert_eq!(rec.lock().unwrap().regions_created, 1);

    // 6. Async DMA-BUF create (AR24) + signaled acquire sync_file FD.
    let dma_fd = create_test_sealed_shm(128 * 64 * 4);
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
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_REGISTER_DMABUF_SLOT, rdb.len() as u32, 77, 1),
            &rdb,
            vec![dma_fd],
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();

    // Create a signaled pipe read-end simulating a signaled acquire sync_file FD.
    let mut p_fds = [-1i32; 2];
    assert_eq!(unsafe { libc::pipe(p_fds.as_mut_ptr()) }, 0);
    unsafe {
        let _ = libc::write(p_fds[1], [1u8].as_ptr().cast(), 1);
        libc::close(p_fds[1]);
    }
    let fence_fd = unsafe { OwnedFd::from_raw_fd(p_fds[0]) };

    let pdb = PresentPayload {
        slot_id: 16,
        present_flags: KDSP_PRESENT_FLAG_DMABUF
            | KDSP_PRESENT_FLAG_ALPHA
            | KDSP_PRESENT_FLAG_HAS_ACQUIRE_FENCE,
        frame_seq: 3,
        width: 128,
        height: 64,
        stride: 128 * 4,
        drm_fourcc: DRM_FORMAT_ARGB8888,
        damage: DamageRect::full(128, 64),
        scale_120: 240,
    }
    .encode();
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_PRESENT, pdb.len() as u32, 77, 1),
            &pdb,
            vec![fence_fd],
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    client.roundtrip(Some(ipc_sink_fd.as_raw_fd())).unwrap();
    assert_eq!(
        rec.lock().unwrap().dmabuf_created_formats,
        vec![DRM_FORMAT_ARGB8888]
    );
    let (rel_hdr, rel_pl, _) = recv_kdsp_packet(ipc_vmm_fd.as_raw_fd()).unwrap().unwrap();
    assert_eq!(rel_hdr.msg_type, KDSP_MSG_FRAME_RELEASE);
    assert_eq!(FrameReleasePayload::decode(&rel_pl).unwrap().slot_id, 0);

    // 7. Non-fatal async DMA-BUF `failed` event -> sends KDSP_RELEASE_FLAG_FALLBACK without disconnect!
    ctrl_tx.send(MockControlCmd::FailNextDmabufCreate).unwrap();
    thread::sleep(Duration::from_millis(15));
    let dma_fail_fd = create_test_sealed_shm(128 * 64 * 4);
    let rdb_fail = RegisterDmabufSlotPayload {
        slot_id: 17,
        width: 128,
        height: 64,
        stride: 128 * 4,
        offset: 0,
        drm_fourcc: DRM_FORMAT_XRGB8888,
        modifier: DRM_FORMAT_MOD_LINEAR,
        dmabuf_flags: 0,
    }
    .encode();
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_REGISTER_DMABUF_SLOT, rdb_fail.len() as u32, 77, 1),
            &rdb_fail,
            vec![dma_fail_fd],
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    let pdb_fail = PresentPayload {
        slot_id: 17,
        present_flags: KDSP_PRESENT_FLAG_DMABUF | KDSP_PRESENT_FLAG_OPAQUE,
        frame_seq: 4,
        width: 128,
        height: 64,
        stride: 128 * 4,
        drm_fourcc: DRM_FORMAT_XRGB8888,
        damage: DamageRect::full(128, 64),
        scale_120: 240,
    }
    .encode();
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_PRESENT, pdb_fail.len() as u32, 77, 1),
            &pdb_fail,
            Vec::new(),
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    let (fb_hdr, fb_pl, _) = recv_kdsp_packet(ipc_vmm_fd.as_raw_fd()).unwrap().unwrap();
    assert_eq!(fb_hdr.msg_type, KDSP_MSG_FRAME_RELEASE);
    let fb_rel = FrameReleasePayload::decode(&fb_pl).unwrap();
    assert_eq!(
        (fb_rel.slot_id, fb_rel.release_flags),
        (17, KDSP_RELEASE_FLAG_FALLBACK)
    );

    // 8. Quiesce() unmaps xdg_toplevel, drains release, destroys all buffers/pools!
    let qb = QuiesceReqPayload {
        quiesce_seq: 9,
        flags: 0,
    }
    .encode();
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_QUIESCE_REQ, qb.len() as u32, 77, 1),
            &qb,
            Vec::new(),
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    // Drain any FrameRelease emitted while unmapping before QUIESCE_ACK.
    let qack = loop {
        let (h, p, _) = recv_kdsp_packet(ipc_vmm_fd.as_raw_fd()).unwrap().unwrap();
        if h.msg_type == KDSP_MSG_QUIESCE_ACK {
            break QuiesceAckPayload::decode(&p).unwrap();
        }
    };
    assert_eq!((qack.quiesce_seq, qack.status, qack.released_slots), (9, 0, 3));
    assert_eq!(client.active_slot_count(), 0);
    assert!(!client.is_configured());

    // 9. Post-quiesce resume PRESENT MUST cleanly re-run xdg-shell remap + configure handshake
    //    with ZERO xdg_surface::error::unconfigured_buffer errors.
    let shm_fd2 = create_test_sealed_shm(128 * 64 * 4);
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_REGISTER_SHM_SLOT, rsb.len() as u32, 77, 1),
            &rsb,
            vec![shm_fd2],
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    let pb_resume = PresentPayload {
        slot_id: 0,
        present_flags: KDSP_PRESENT_FLAG_SHM | KDSP_PRESENT_FLAG_OPAQUE,
        frame_seq: 5,
        width: 128,
        height: 64,
        stride: 128 * 4,
        drm_fourcc: DRM_FORMAT_XRGB8888,
        damage: DamageRect::full(128, 64),
        scale_120: 240,
    }
    .encode();
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_PRESENT, pb_resume.len() as u32, 77, 1),
            &pb_resume,
            Vec::new(),
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    client.roundtrip(Some(ipc_sink_fd.as_raw_fd())).unwrap();
    assert!(client.is_configured());
    assert_eq!(rec.lock().unwrap().unconfigured_buffer_errors, 0);
    assert!(rec.lock().unwrap().configure_acks >= 2);
    // Drain resize request emitted by post-quiesce configure if any.
    while {
        let mut pfd = libc::pollfd {
            fd: ipc_vmm_fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        unsafe { libc::poll(&mut pfd, 1, 10) > 0 }
    } {
        let _ = recv_kdsp_packet(ipc_vmm_fd.as_raw_fd());
    }

    // 10. Ping/pong + Retina fractional scale configure.
    ctrl_tx.send(MockControlCmd::SendPing(555)).unwrap();
    ctrl_tx
        .send(MockControlCmd::SendConfigure {
            width: 1920,
            height: 1080,
            scale_120: 240,
        })
        .unwrap();
    thread::sleep(Duration::from_millis(25));
    client.roundtrip(Some(ipc_sink_fd.as_raw_fd())).unwrap();
    client.roundtrip(Some(ipc_sink_fd.as_raw_fd())).unwrap();
    assert_eq!(rec.lock().unwrap().pong_serials, vec![555]);

    let (rs_hdr, rs_pl, _) = recv_kdsp_packet(ipc_vmm_fd.as_raw_fd()).unwrap().unwrap();
    assert_eq!(rs_hdr.msg_type, KDSP_MSG_RESIZE_REQUEST);
    let mode = ModePayload::decode(&rs_pl).unwrap();
    assert_eq!((mode.width, mode.height, mode.scale_120), (3840, 2160, 240));

    // 11. Unlocked motion emits ONLY POINTER_ABS (never POINTER_REL) and hides cursor.
    ctrl_tx.send(MockControlCmd::SendUnlockedMotion).unwrap();
    thread::sleep(Duration::from_millis(25));
    client.roundtrip(Some(ipc_sink_fd.as_raw_fd())).unwrap();
    client.roundtrip(Some(ipc_sink_fd.as_raw_fd())).unwrap();
    assert!(rec.lock().unwrap().cursor_hides >= 1);
    let mut unlocked_kinds = Vec::new();
    while {
        let mut pfd = libc::pollfd {
            fd: ipc_vmm_fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        unsafe { libc::poll(&mut pfd, 1, 15) > 0 }
    } {
        let (ih, ip, _) = recv_kdsp_packet(ipc_vmm_fd.as_raw_fd()).unwrap().unwrap();
        assert_eq!(ih.msg_type, KDSP_MSG_INPUT_EVENT);
        unlocked_kinds.push(DisplayInputPayload::decode(&ip).unwrap().kind);
    }
    assert!(!unlocked_kinds.is_empty());
    assert!(unlocked_kinds.iter().all(|&k| k == KDSP_INPUT_POINTER_ABS));

    // 12. Focus leave/enter MUST keep shortcuts inhibitor alive across focus changes.
    ctrl_tx.send(MockControlCmd::SendFocusLeaveEnter).unwrap();
    thread::sleep(Duration::from_millis(20));
    client.roundtrip(Some(ipc_sink_fd.as_raw_fd())).unwrap();
    client.roundtrip(Some(ipc_sink_fd.as_raw_fd())).unwrap();
    assert_eq!(rec.lock().unwrap().inhibitors_created, 1);
    assert_eq!(rec.lock().unwrap().inhibitors_destroyed, 0);
    // Drain the two focus events.
    let _ = recv_kdsp_packet(ipc_vmm_fd.as_raw_fd()).unwrap();
    let _ = recv_kdsp_packet(ipc_vmm_fd.as_raw_fd()).unwrap();

    // 13. Locked pointer: suppresses POINTER_ABS, emits POINTER_REL & RELATIVE-tagged button!
    assert!(client.request_pointer_lock().unwrap());
    client.roundtrip(Some(ipc_sink_fd.as_raw_fd())).unwrap();
    assert!(client.escape_fsm.pointer_locked());

    ctrl_tx.send(MockControlCmd::SendLockedInputSuite).unwrap();
    thread::sleep(Duration::from_millis(25));
    client.roundtrip(Some(ipc_sink_fd.as_raw_fd())).unwrap();
    client.roundtrip(Some(ipc_sink_fd.as_raw_fd())).unwrap();

    let mut seen_kinds = Vec::new();
    for _ in 0..7 {
        let (ih, ip, _) = recv_kdsp_packet(ipc_vmm_fd.as_raw_fd()).unwrap().unwrap();
        assert_eq!(ih.msg_type, KDSP_MSG_INPUT_EVENT);
        let ev = DisplayInputPayload::decode(&ip).unwrap();
        if ev.kind == KDSP_INPUT_POINTER_BTN {
            assert_ne!(ev.flags & KDSP_INPUT_FLAG_RELATIVE, 0);
        }
        if ev.kind == KDSP_INPUT_SCROLL {
            assert_ne!(ev.flags & KDSP_INPUT_FLAG_PRECISE, 0);
        }
        seen_kinds.push(ev.kind);
    }
    assert_eq!(
        seen_kinds,
        vec![
            KDSP_INPUT_FOCUS,
            KDSP_INPUT_KEY,
            KDSP_INPUT_POINTER_BTN,
            KDSP_INPUT_SCROLL,
            KDSP_INPUT_POINTER_REL,
            KDSP_INPUT_GESTURE_SWIPE,
            KDSP_INPUT_GESTURE_PINCH,
        ]
    );

    // 14. Escape chord unlocks pointer, destroys inhibitor, and emits explicit key-ups!
    ctrl_tx.send(MockControlCmd::SendEscapeChord).unwrap();
    thread::sleep(Duration::from_millis(25));
    client.roundtrip(Some(ipc_sink_fd.as_raw_fd())).unwrap();
    client.roundtrip(Some(ipc_sink_fd.as_raw_fd())).unwrap();
    {
        let r = rec.lock().unwrap();
        assert_eq!(r.pointer_locks_created, 1);
        assert_eq!(r.pointer_locks_destroyed, 1);
        assert_eq!(r.inhibitors_destroyed, 1);
    }

    // 15. wl_seat capability removal + restoration cleanly releases and re-binds input.
    ctrl_tx.send(MockControlCmd::DropAndRestoreSeatCaps).unwrap();
    thread::sleep(Duration::from_millis(25));
    client.roundtrip(Some(ipc_sink_fd.as_raw_fd())).unwrap();
    client.roundtrip(Some(ipc_sink_fd.as_raw_fd())).unwrap();
    {
        let r = rec.lock().unwrap();
        assert_eq!(r.pointer_releases, 1);
        assert_eq!(r.keyboard_releases, 1);
    }

    ctrl_tx.send(MockControlCmd::Stop).unwrap();
    comp_thread.join().unwrap();
}


#[test]
fn quiesce_dmabuf_timeout_unmapped_surface_fence_fallback_zombie_fd_and_seat_removal() {
    let (wl_client_fd, wl_server_fd) = make_unix_stream_pair();
    let (rec, ctrl_tx, comp_thread) = spawn_mock_compositor(wl_server_fd);
    let (ipc_vmm_fd, ipc_sink_fd) = create_ipc_socketpair().expect("ipc socketpair");

    let mut client = WaylandSinkClient::from_connection(
        WlConnection::from_fd(wl_client_fd),
        WaylandSinkConfig::default(),
    )
    .unwrap();
    client.bootstrap_and_discover().unwrap();
    client.create_window(Some(ipc_sink_fd.as_raw_fd())).unwrap();
    assert!(client.is_configured());

    let hb = HelloPayload {
        width: 128,
        height: 64,
        scale_120: 120,
        refresh_hz: 60,
        hello_flags: 0,
    }
    .encode();
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_HELLO, hb.len() as u32, 33, 1),
            &hb,
            Vec::new(),
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    let _ = recv_kdsp_packet(ipc_vmm_fd.as_raw_fd()).unwrap();
    let _ = recv_kdsp_packet(ipc_vmm_fd.as_raw_fd()).unwrap();

    // 1. Quiesce while surface is Configured but never Mapped: must NOT attach(0) or unconfigure!
    let qb1 = QuiesceReqPayload {
        quiesce_seq: 1,
        flags: 0,
    }
    .encode();
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_QUIESCE_REQ, qb1.len() as u32, 33, 1),
            &qb1,
            Vec::new(),
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    let (qh1, qp1, _) = recv_kdsp_packet(ipc_vmm_fd.as_raw_fd()).unwrap().unwrap();
    assert_eq!(qh1.msg_type, KDSP_MSG_QUIESCE_ACK);
    assert_eq!(QuiesceAckPayload::decode(&qp1).unwrap().status, 0);
    assert!(client.is_configured());
    assert!(rec.lock().unwrap().attached_buffers.is_empty());

    // 2. Present SHM (now Mapped), then quiesce while a stale pre-unmap configure races in!
    let shm_fd = create_test_sealed_shm(128 * 64 * 4);
    let rsb = RegisterShmSlotPayload {
        slot_id: 0,
        drm_fourcc: DRM_FORMAT_XRGB8888,
        size_bytes: (128 * 64 * 4) as u64,
        cap_width: 128,
        cap_height: 64,
    }
    .encode();
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_REGISTER_SHM_SLOT, rsb.len() as u32, 33, 1),
            &rsb,
            vec![shm_fd],
            ipc_sink_fd.as_raw_fd(),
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
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_PRESENT, pb.len() as u32, 33, 1),
            &pb,
            Vec::new(),
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();

    ctrl_tx
        .send(MockControlCmd::SendStaleConfigureDuringUnmap(true))
        .unwrap();
    thread::sleep(Duration::from_millis(15));
    let qb2 = QuiesceReqPayload {
        quiesce_seq: 2,
        flags: 0,
    }
    .encode();
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_QUIESCE_REQ, qb2.len() as u32, 33, 1),
            &qb2,
            Vec::new(),
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    let qack2 = loop {
        let (h, p, _) = recv_kdsp_packet(ipc_vmm_fd.as_raw_fd()).unwrap().unwrap();
        if h.msg_type == KDSP_MSG_QUIESCE_ACK {
            break QuiesceAckPayload::decode(&p).unwrap();
        }
    };
    assert_eq!(qack2.status, 0);
    // Stale configure during Unmapping MUST be ignored so surface resets cleanly to Unmapped!
    assert!(!client.is_configured());

    // Subsequent PRESENT cleanly re-runs configure with 0 unconfigured_buffer errors!
    let shm_fd2 = create_test_sealed_shm(128 * 64 * 4);
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_REGISTER_SHM_SLOT, rsb.len() as u32, 33, 1),
            &rsb,
            vec![shm_fd2],
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_PRESENT, pb.len() as u32, 33, 1),
            &pb,
            Vec::new(),
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    client.roundtrip(Some(ipc_sink_fd.as_raw_fd())).unwrap();
    assert_eq!(rec.lock().unwrap().unconfigured_buffer_errors, 0);
    // Drain resize request emitted by remap configure.
    while {
        let mut pfd = libc::pollfd {
            fd: ipc_vmm_fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        unsafe { libc::poll(&mut pfd, 1, 10) > 0 }
    } {
        let _ = recv_kdsp_packet(ipc_vmm_fd.as_raw_fd());
    }

    // 3. Unsignaled acquire fence times out per-frame -> KDSP_RELEASE_FLAG_FALLBACK without killing sink!
    let dma_fd = create_test_sealed_shm(128 * 64 * 4);
    let rdb = RegisterDmabufSlotPayload {
        slot_id: 16,
        width: 128,
        height: 64,
        stride: 128 * 4,
        offset: 0,
        drm_fourcc: DRM_FORMAT_XRGB8888,
        modifier: DRM_FORMAT_MOD_LINEAR,
        dmabuf_flags: 0,
    }
    .encode();
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_REGISTER_DMABUF_SLOT, rdb.len() as u32, 33, 1),
            &rdb,
            vec![dma_fd],
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    let mut unsignaled = [-1i32; 2];
    assert_eq!(unsafe { libc::pipe(unsignaled.as_mut_ptr()) }, 0);
    let fence_read = unsafe { OwnedFd::from_raw_fd(unsignaled[0]) };
    let _fence_write_keepopen = unsafe { OwnedFd::from_raw_fd(unsignaled[1]) };
    let pdb_fence = PresentPayload {
        slot_id: 16,
        present_flags: KDSP_PRESENT_FLAG_DMABUF
            | KDSP_PRESENT_FLAG_OPAQUE
            | KDSP_PRESENT_FLAG_HAS_ACQUIRE_FENCE,
        frame_seq: 10,
        width: 128,
        height: 64,
        stride: 128 * 4,
        drm_fourcc: DRM_FORMAT_XRGB8888,
        damage: DamageRect::full(128, 64),
        scale_120: 120,
    }
    .encode();
    assert!(client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_PRESENT, pdb_fence.len() as u32, 33, 1),
            &pdb_fence,
            vec![fence_read],
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap());
    let (fh_tmo, fp_tmo, _) = recv_kdsp_packet(ipc_vmm_fd.as_raw_fd()).unwrap().unwrap();
    assert_eq!(fh_tmo.msg_type, KDSP_MSG_FRAME_RELEASE);
    let rel_tmo = FrameReleasePayload::decode(&fp_tmo).unwrap();
    assert_eq!(
        (rel_tmo.slot_id, rel_tmo.frame_seq, rel_tmo.release_flags),
        (16, 10, KDSP_RELEASE_FLAG_FALLBACK)
    );

    // 4. Pending DmabufParams orphaned across quiesce: quiesce reports non-zero status AND late
    //    CREATED event destroys the orphan server wl_buffer cleanly!
    ctrl_tx
        .send(MockControlCmd::DelayNextDmabufCreate(true))
        .unwrap();
    thread::sleep(Duration::from_millis(15));
    let dma_pending_fd = create_test_sealed_shm(128 * 64 * 4);
    let rdb_pending = RegisterDmabufSlotPayload {
        slot_id: 17,
        width: 128,
        height: 64,
        stride: 128 * 4,
        offset: 0,
        drm_fourcc: DRM_FORMAT_XRGB8888,
        modifier: DRM_FORMAT_MOD_LINEAR,
        dmabuf_flags: 0,
    }
    .encode();
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_REGISTER_DMABUF_SLOT, rdb_pending.len() as u32, 33, 1),
            &rdb_pending,
            vec![dma_pending_fd],
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    let pdb_delay = PresentPayload {
        slot_id: 16,
        present_flags: KDSP_PRESENT_FLAG_DMABUF | KDSP_PRESENT_FLAG_OPAQUE,
        frame_seq: 11,
        width: 128,
        height: 64,
        stride: 128 * 4,
        drm_fourcc: DRM_FORMAT_XRGB8888,
        damage: DamageRect::full(128, 64),
        scale_120: 120,
    }
    .encode();
    let qb3 = QuiesceReqPayload {
        quiesce_seq: 3,
        flags: 0,
    }
    .encode();
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_QUIESCE_REQ, qb3.len() as u32, 33, 1),
            &qb3,
            Vec::new(),
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    let qack3 = loop {
        let (h, p, _) = recv_kdsp_packet(ipc_vmm_fd.as_raw_fd()).unwrap().unwrap();
        if h.msg_type == KDSP_MSG_QUIESCE_ACK {
            break QuiesceAckPayload::decode(&p).unwrap();
        }
    };
    assert_eq!(qack3.status, -libc::ETIMEDOUT);

    let destroyed_before = rec.lock().unwrap().destroyed_buffers.len();
    ctrl_tx
        .send(MockControlCmd::FlushDelayedDmabufCreate)
        .unwrap();
    thread::sleep(Duration::from_millis(15));
    client.roundtrip(Some(ipc_sink_fd.as_raw_fd())).unwrap();
    client.roundtrip(Some(ipc_sink_fd.as_raw_fd())).unwrap();
    assert!(
        rec.lock().unwrap().destroyed_buffers.len() > destroyed_before,
        "orphan DmabufParams server wl_buffer must be destroyed on late CREATED"
    );

    // 5. Unreleased in-flight DMA-BUF fails both QUIESCE_ACK (non-zero status) and REBIND_EPOCH!
    ctrl_tx.send(MockControlCmd::HoldBufferReleases(true)).unwrap();
    thread::sleep(Duration::from_millis(15));
    let dma_fd2 = create_test_sealed_shm(128 * 64 * 4);
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_REGISTER_DMABUF_SLOT, rdb.len() as u32, 33, 1),
            &rdb,
            vec![dma_fd2],
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_PRESENT, pdb_delay.len() as u32, 33, 1),
            &pdb_delay,
            Vec::new(),
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    let qb4 = QuiesceReqPayload {
        quiesce_seq: 4,
        flags: 0,
    }
    .encode();
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_QUIESCE_REQ, qb4.len() as u32, 33, 1),
            &qb4,
            Vec::new(),
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    let qack4 = loop {
        let (h, p, _) = recv_kdsp_packet(ipc_vmm_fd.as_raw_fd()).unwrap().unwrap();
        if h.msg_type == KDSP_MSG_QUIESCE_ACK {
            break QuiesceAckPayload::decode(&p).unwrap();
        }
    };
    assert_eq!(qack4.status, -libc::ETIMEDOUT);

    // REBIND_EPOCH must also refuse while DMA-BUF remains unreleased!
    let rb_fail = RebindEpochPayload {
        new_vm_id: 44,
        new_generation: 2,
        flags: 0,
    }
    .encode();
    assert!(client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_REBIND_EPOCH, rb_fail.len() as u32, 33, 1),
            &rb_fail,
            Vec::new(),
            ipc_sink_fd.as_raw_fd(),
        )
        .is_err());
    ctrl_tx.send(MockControlCmd::HoldBufferReleases(false)).unwrap();

    // 6. Late FD-bearing WL_KEYBOARD_EVT_KEYMAP on a Zombie keyboard pops & drops the FD
    //    without desynchronizing rx_fds for subsequent FD-bearing events (DRM lease)!
    ctrl_tx.send(MockControlCmd::DropAndRestoreSeatCaps).unwrap();
    thread::sleep(Duration::from_millis(15));
    client.roundtrip(Some(ipc_sink_fd.as_raw_fd())).unwrap();
    ctrl_tx.send(MockControlCmd::SendZombieKeymapFd).unwrap();
    thread::sleep(Duration::from_millis(15));
    client.roundtrip(Some(ipc_sink_fd.as_raw_fd())).unwrap();
    let lease_fd = client
        .acquire_drm_lease("HDMI-A-2", DEFAULT_DRM_LEASE_TIMEOUT)
        .expect("rx_fds stayed aligned after Zombie keymap FD");
    assert!(lease_fd.as_raw_fd() >= 0);
    client.destroy_active_drm_lease().unwrap();

    // 7. wl_registry.global_remove for wl_seat releases seat/input and binds replacement seat!
    let binds_before = rec.lock().unwrap().seat_binds;
    let releases_before = rec.lock().unwrap().seat_releases;
    ctrl_tx
        .send(MockControlCmd::RemoveAndReplaceSeatGlobal)
        .unwrap();
    thread::sleep(Duration::from_millis(20));
    client.roundtrip(Some(ipc_sink_fd.as_raw_fd())).unwrap();
    client.roundtrip(Some(ipc_sink_fd.as_raw_fd())).unwrap();
    {
        let r = rec.lock().unwrap();
        assert_eq!(r.seat_releases, releases_before + 1);
        assert_eq!(r.seat_binds, binds_before + 1);
    }

    // 8. KDSP_MSG_SHUTDOWN enforces (vm_id, generation) epoch guard once vm_id != 0!
    let shutdown_pl = [0u8; 8];
    assert!(
        client
            .handle_ipc_message(
                &DisplayIpcHeader::new(KDSP_MSG_SHUTDOWN, 8, 999, 1),
                &shutdown_pl,
                Vec::new(),
                ipc_sink_fd.as_raw_fd(),
            )
            .unwrap(),
        "stale-epoch SHUTDOWN must be ignored"
    );
    assert!(
        !client
            .handle_ipc_message(
                &DisplayIpcHeader::new(KDSP_MSG_SHUTDOWN, 8, 33, 1),
                &shutdown_pl,
                Vec::new(),
                ipc_sink_fd.as_raw_fd(),
            )
            .unwrap(),
        "matching-epoch SHUTDOWN must return Ok(false)"
    );

    ctrl_tx.send(MockControlCmd::Stop).unwrap();
    comp_thread.join().unwrap();
}


#[test]
fn xdg_output_v1_fallback_and_epoch_rebind_and_dmabuf_fallback_and_errors() {
    assert!(EscapeChordSpec::parse("").is_err());
    assert!(EscapeChordSpec::parse("ctrl").is_err());
    assert!(EscapeChordSpec::parse("ctrl+boguskey").is_err());
    assert!(EscapeChordSpec::parse("ctrl+0").is_err());
    assert!(EscapeChordSpec::parse("ctrl+alt+g").is_ok());

    let small_fd = create_test_sealed_shm(4096);
    assert!(verify_memfd_seals_and_size(small_fd.as_raw_fd(), 4096).is_ok());
    assert!(verify_memfd_seals_and_size(small_fd.as_raw_fd(), 65536).is_err());

    let mut reg = OutputRegistry::default();
    reg.insert(OutputInfo::new(20, 1));
    reg.attach_xdg_output(20, 21);
    {
        let out = reg.get_by_xdg_mut(21).unwrap();
        out.name = "HDMI-A-2".to_string();
        out.mode_width = 3840;
        out.mode_height = 2160;
        out.logical_width = 1920;
        out.logical_height = 1080;
    }
    let matched = reg.match_output("HDMI-A-2").unwrap();
    assert_eq!(matched.object_id, 20);
    assert_eq!(matched.effective_scale_120(), 240);
    reg.remove_by_global(1);
    assert!(reg.match_output("HDMI-A-2").is_none());

    let (wl_client_fd, wl_server_fd) = make_unix_stream_pair();
    let (_rec, ctrl_tx, comp_thread) = spawn_mock_compositor(wl_server_fd);
    let (ipc_vmm_fd, ipc_sink_fd) = create_ipc_socketpair().expect("ipc socketpair");

    let mut client = WaylandSinkClient::from_connection(
        WlConnection::from_fd(wl_client_fd),
        WaylandSinkConfig::default(),
    )
    .unwrap();
    client.bootstrap_and_discover().unwrap();
    assert!(client
        .acquire_drm_lease("DP-99", Duration::from_millis(200))
        .is_err());
    client.create_window(Some(ipc_sink_fd.as_raw_fd())).unwrap();

    let hb = HelloPayload {
        width: 128,
        height: 64,
        scale_120: 120,
        refresh_hz: 60,
        hello_flags: 0,
    }
    .encode();
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_HELLO, hb.len() as u32, 10, 1),
            &hb,
            Vec::new(),
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    let _ = recv_kdsp_packet(ipc_vmm_fd.as_raw_fd()).unwrap();
    let _ = recv_kdsp_packet(ipc_vmm_fd.as_raw_fd()).unwrap();

    // Unsupported modifier -> marks slot Failed and sends KDSP_RELEASE_FLAG_FALLBACK.
    let dma_fd = create_test_sealed_shm(128 * 64 * 4);
    let rdb = RegisterDmabufSlotPayload {
        slot_id: 17,
        width: 128,
        height: 64,
        stride: 128 * 4,
        offset: 0,
        drm_fourcc: DRM_FORMAT_XRGB8888,
        modifier: 0x1234_5678_9ABC_DEF0,
        dmabuf_flags: 0,
    }
    .encode();
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_REGISTER_DMABUF_SLOT, rdb.len() as u32, 10, 1),
            &rdb,
            vec![dma_fd],
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    let pdb = PresentPayload {
        slot_id: 17,
        present_flags: KDSP_PRESENT_FLAG_DMABUF | KDSP_PRESENT_FLAG_OPAQUE,
        frame_seq: 1,
        width: 128,
        height: 64,
        stride: 128 * 4,
        drm_fourcc: DRM_FORMAT_XRGB8888,
        damage: DamageRect::full(128, 64),
        scale_120: 120,
    }
    .encode();
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_PRESENT, pdb.len() as u32, 10, 1),
            &pdb,
            Vec::new(),
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    let (fh, fp, _) = recv_kdsp_packet(ipc_vmm_fd.as_raw_fd()).unwrap().unwrap();
    assert_eq!(fh.msg_type, KDSP_MSG_FRAME_RELEASE);
    let rel = FrameReleasePayload::decode(&fp).unwrap();
    assert_eq!((rel.slot_id, rel.release_flags), (17, KDSP_RELEASE_FLAG_FALLBACK));

    // REBIND_EPOCH bumps to (20, 2) and releases all prior slots.
    let rb = RebindEpochPayload {
        new_vm_id: 20,
        new_generation: 2,
        flags: 0,
    }
    .encode();
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_REBIND_EPOCH, rb.len() as u32, 10, 1),
            &rb,
            Vec::new(),
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    assert_eq!(client.active_slot_count(), 0);
    let (oh, _, _) = recv_kdsp_packet(ipc_vmm_fd.as_raw_fd()).unwrap().unwrap();
    assert_eq!(oh.msg_type, KDSP_MSG_OUTPUT_INFO);
    assert_eq!((oh.vm_id, oh.generation), (20, 2));

    // Stale-epoch PRESENT from (10, 1) is ignored cleanly.
    let prev_frames = client.presented_frames();
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_PRESENT, pdb.len() as u32, 10, 1),
            &pdb,
            Vec::new(),
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    assert_eq!(client.presented_frames(), prev_frames);

    ctrl_tx.send(MockControlCmd::Stop).unwrap();
    comp_thread.join().unwrap();
}

#[test]
fn dmabuf_slot_replace_while_inflight_and_compositor_eof_during_quiesce() {
    // 1. Replacing an in-flight DMA-BUF slot via REGISTER_DMABUF_SLOT latches
    //    unconfirmed_dmabuf_release in destroy_dmabuf_slot_objects so subsequent QUIESCE
    //    fails closed with -EBUSY even if later releases arrive.
    let (wl_client_fd, wl_server_fd) = make_unix_stream_pair();
    let (_rec, ctrl_tx, comp_thread) = spawn_mock_compositor(wl_server_fd);
    let (ipc_vmm_fd, ipc_sink_fd) = create_ipc_socketpair().expect("ipc socketpair");

    let mut client = WaylandSinkClient::from_connection(
        WlConnection::from_fd(wl_client_fd),
        WaylandSinkConfig::default(),
    )
    .unwrap();
    client.bootstrap_and_discover().unwrap();
    client.create_window(Some(ipc_sink_fd.as_raw_fd())).unwrap();

    let hb = HelloPayload {
        width: 128,
        height: 64,
        scale_120: 120,
        refresh_hz: 60,
        hello_flags: 0,
    }
    .encode();
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_HELLO, hb.len() as u32, 55, 1),
            &hb,
            Vec::new(),
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    let _ = recv_kdsp_packet(ipc_vmm_fd.as_raw_fd()).unwrap();
    let _ = recv_kdsp_packet(ipc_vmm_fd.as_raw_fd()).unwrap();

    ctrl_tx.send(MockControlCmd::HoldBufferReleases(true)).unwrap();
    thread::sleep(Duration::from_millis(15));
    let rdb = RegisterDmabufSlotPayload {
        slot_id: 16,
        width: 128,
        height: 64,
        stride: 128 * 4,
        offset: 0,
        drm_fourcc: DRM_FORMAT_XRGB8888,
        modifier: DRM_FORMAT_MOD_LINEAR,
        dmabuf_flags: 0,
    }
    .encode();
    let pdb = PresentPayload {
        slot_id: 16,
        present_flags: KDSP_PRESENT_FLAG_DMABUF | KDSP_PRESENT_FLAG_OPAQUE,
        frame_seq: 1,
        width: 128,
        height: 64,
        stride: 128 * 4,
        drm_fourcc: DRM_FORMAT_XRGB8888,
        damage: DamageRect::full(128, 64),
        scale_120: 120,
    }
    .encode();
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_REGISTER_DMABUF_SLOT, rdb.len() as u32, 55, 1),
            &rdb,
            vec![create_test_sealed_shm(128 * 64 * 4)],
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_PRESENT, pdb.len() as u32, 55, 1),
            &pdb,
            Vec::new(),
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    // Replace slot 16 while its buffer is still compositor-owned!
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_REGISTER_DMABUF_SLOT, rdb.len() as u32, 55, 1),
            &rdb,
            vec![create_test_sealed_shm(128 * 64 * 4)],
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    ctrl_tx.send(MockControlCmd::HoldBufferReleases(false)).unwrap();
    thread::sleep(Duration::from_millis(15));

    let qb = QuiesceReqPayload {
        quiesce_seq: 1,
        flags: 0,
    }
    .encode();
    client
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_QUIESCE_REQ, qb.len() as u32, 55, 1),
            &qb,
            Vec::new(),
            ipc_sink_fd.as_raw_fd(),
        )
        .unwrap();
    let qack = loop {
        let (h, p, _) = recv_kdsp_packet(ipc_vmm_fd.as_raw_fd()).unwrap().unwrap();
        if h.msg_type == KDSP_MSG_QUIESCE_ACK {
            break QuiesceAckPayload::decode(&p).unwrap();
        }
    };
    assert_eq!(qack.status, -libc::EBUSY);
    ctrl_tx.send(MockControlCmd::Stop).unwrap();
    comp_thread.join().unwrap();

    // 2. Compositor EOF during perform_quiesce MUST propagate Err instead of claiming status 0!
    let (wl_client_fd2, wl_server_fd2) = make_unix_stream_pair();
    let (_rec2, ctrl_tx2, comp_thread2) = spawn_mock_compositor(wl_server_fd2);
    let (ipc_vmm_fd2, ipc_sink_fd2) = create_ipc_socketpair().expect("ipc socketpair 2");
    let mut client2 = WaylandSinkClient::from_connection(
        WlConnection::from_fd(wl_client_fd2),
        WaylandSinkConfig::default(),
    )
    .unwrap();
    client2.bootstrap_and_discover().unwrap();
    client2.create_window(Some(ipc_sink_fd2.as_raw_fd())).unwrap();
    client2
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_HELLO, hb.len() as u32, 56, 1),
            &hb,
            Vec::new(),
            ipc_sink_fd2.as_raw_fd(),
        )
        .unwrap();
    let _ = recv_kdsp_packet(ipc_vmm_fd2.as_raw_fd()).unwrap();
    let _ = recv_kdsp_packet(ipc_vmm_fd2.as_raw_fd()).unwrap();

    let rsb = RegisterShmSlotPayload {
        slot_id: 0,
        drm_fourcc: DRM_FORMAT_XRGB8888,
        size_bytes: (128 * 64 * 4) as u64,
        cap_width: 128,
        cap_height: 64,
    }
    .encode();
    client2
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_REGISTER_SHM_SLOT, rsb.len() as u32, 56, 1),
            &rsb,
            vec![create_test_sealed_shm(128 * 64 * 4)],
            ipc_sink_fd2.as_raw_fd(),
        )
        .unwrap();
    let pb_shm = PresentPayload {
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
    client2
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_PRESENT, pb_shm.len() as u32, 56, 1),
            &pb_shm,
            Vec::new(),
            ipc_sink_fd2.as_raw_fd(),
        )
        .unwrap();

    // Kill the compositor socket right before QUIESCE_REQ -> must return Err!
    ctrl_tx2.send(MockControlCmd::Stop).unwrap();
    comp_thread2.join().unwrap();
    assert!(client2
        .handle_ipc_message(
            &DisplayIpcHeader::new(KDSP_MSG_QUIESCE_REQ, qb.len() as u32, 56, 1),
            &qb,
            Vec::new(),
            ipc_sink_fd2.as_raw_fd(),
        )
        .is_err());
    assert_eq!(client2.active_slot_count(), 0);
}
