use std::io::{Read, Write};
use std::net::TcpListener;

use super::prelude::*;
use super::MockCompositor;
use crate::vmm_input::{
    compute_ws_accept, linux_btn_to_kmtl, linux_evdev_to_kvk, window_body_to_guest_px,
    xkb_mods_to_kmtl_flags, VmmInputClient, VmmInputEndpoint, KMTL_BINARY_INPUT_LEN,
    KMTL_INPUT_MOD_CTRL, KMTL_INPUT_MOD_META, KMTL_INPUT_MOD_SHIFT, KMTL_IN_EV_BTN_DOWN,
    KMTL_IN_EV_BTN_UP, KMTL_IN_EV_FOCUS, KMTL_IN_EV_KEY_DOWN, KMTL_IN_EV_PTR_MOVE,
    KMTL_IN_EV_SCROLL,
};
use crate::wayland::cursor::{
    cursor_shape_for_resize_edges, render_shm_cursor_ar24, ShmCursorKind, CURSOR_BYTES,
};

struct CursorShapeMockCompositor {
    conn: WlConnection,
    recorded_reqs: Vec<WlRawMessage>,
    advertise_cursor_shape: bool,
    registry_id: u32,
    compositor_id: u32,
    shm_id: u32,
    seat_id: u32,
    wm_base_id: u32,
    cursor_shape_mgr_id: u32,
    pointer_id: u32,
    cursor_shape_dev_id: u32,
    surfaces: Vec<u32>,
    xdg_surfaces: Vec<u32>,
    toplevels: Vec<u32>,
}

impl CursorShapeMockCompositor {
    fn new(fd: OwnedFd, advertise_cursor_shape: bool) -> Self {
        Self {
            conn: WlConnection::from_fd(fd),
            recorded_reqs: Vec::new(),
            advertise_cursor_shape,
            registry_id: 0,
            compositor_id: 0,
            shm_id: 0,
            seat_id: 0,
            wm_base_id: 0,
            cursor_shape_mgr_id: 0,
            pointer_id: 0,
            cursor_shape_dev_id: 0,
            surfaces: Vec::new(),
            xdg_surfaces: Vec::new(),
            toplevels: Vec::new(),
        }
    }

    fn step_all(&mut self) {
        let _ = self.conn.read_available(true);
        while let Ok(Some(msg)) = self.conn.next_message() {
            let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
            self.recorded_reqs.push(msg.clone());
            if msg.object_id == WL_DISPLAY_ID {
                match msg.opcode {
                    WL_DISPLAY_REQ_GET_REGISTRY => {
                        self.registry_id = r.u32().unwrap();
                        let mut globals = vec![
                            (1u32, IFACE_WL_COMPOSITOR, 6u32),
                            (2, IFACE_WL_SHM, 1),
                            (3, IFACE_WL_SEAT, 8),
                            (4, IFACE_XDG_WM_BASE, 6),
                        ];
                        if self.advertise_cursor_shape {
                            globals.push((5, IFACE_WP_CURSOR_SHAPE_MANAGER_V1, 1));
                        }
                        for (name, iface, ver) in globals {
                            self.conn
                                .queue(
                                    WlMsgBuilder::new(self.registry_id, WL_REGISTRY_EVT_GLOBAL)
                                        .u32(name)
                                        .string(iface)
                                        .u32(ver),
                                )
                                .unwrap();
                        }
                    }
                    WL_DISPLAY_REQ_SYNC => {
                        let cb_id = r.u32().unwrap();
                        self.conn
                            .queue(WlMsgBuilder::new(cb_id, WL_CALLBACK_EVT_DONE).u32(1))
                            .unwrap();
                        self.conn
                            .queue(
                                WlMsgBuilder::new(WL_DISPLAY_ID, WL_DISPLAY_EVT_DELETE_ID)
                                    .u32(cb_id),
                            )
                            .unwrap();
                    }
                    _ => {}
                }
            } else if msg.object_id == self.registry_id && msg.opcode == WL_REGISTRY_REQ_BIND {
                let _name = r.u32().unwrap();
                let iface = r.string().unwrap();
                let _ver = r.u32().unwrap();
                let new_id = r.u32().unwrap();
                match iface.as_str() {
                    IFACE_WL_COMPOSITOR => self.compositor_id = new_id,
                    IFACE_WL_SHM => {
                        self.shm_id = new_id;
                        self.conn
                            .queue(
                                WlMsgBuilder::new(self.shm_id, WL_SHM_EVT_FORMAT)
                                    .u32(WL_SHM_FORMAT_ARGB8888),
                            )
                            .unwrap();
                    }
                    IFACE_WL_SEAT => {
                        self.seat_id = new_id;
                        self.conn
                            .queue(
                                WlMsgBuilder::new(self.seat_id, WL_SEAT_EVT_CAPABILITIES)
                                    .u32(WL_SEAT_CAP_POINTER | WL_SEAT_CAP_KEYBOARD),
                            )
                            .unwrap();
                    }
                    IFACE_XDG_WM_BASE => self.wm_base_id = new_id,
                    IFACE_WP_CURSOR_SHAPE_MANAGER_V1 => self.cursor_shape_mgr_id = new_id,
                    _ => {}
                }
            } else if msg.object_id == self.seat_id && msg.opcode == WL_SEAT_REQ_GET_POINTER {
                self.pointer_id = r.u32().unwrap();
            } else if self.cursor_shape_mgr_id != 0
                && msg.object_id == self.cursor_shape_mgr_id
                && msg.opcode == WP_CURSOR_SHAPE_MANAGER_REQ_GET_POINTER
            {
                self.cursor_shape_dev_id = r.u32().unwrap();
            } else if msg.object_id == self.compositor_id
                && msg.opcode == WL_COMPOSITOR_REQ_CREATE_SURFACE
            {
                self.surfaces.push(r.u32().unwrap());
            } else if msg.object_id == self.wm_base_id
                && msg.opcode == XDG_WM_BASE_REQ_GET_XDG_SURFACE
            {
                self.xdg_surfaces.push(r.u32().unwrap());
            } else if self.xdg_surfaces.contains(&msg.object_id)
                && msg.opcode == XDG_SURFACE_REQ_GET_TOPLEVEL
            {
                let tl = r.u32().unwrap();
                self.toplevels.push(tl);
                self.conn
                    .queue(
                        WlMsgBuilder::new(tl, XDG_TOPLEVEL_EVT_CONFIGURE)
                            .i32(0)
                            .i32(0)
                            .array(&XDG_TOPLEVEL_STATE_ACTIVATED.to_ne_bytes()),
                    )
                    .unwrap();
                self.conn
                    .queue(WlMsgBuilder::new(msg.object_id, XDG_SURFACE_EVT_CONFIGURE).u32(77))
                    .unwrap();
            } else if msg.object_id == self.shm_id && msg.opcode == WL_SHM_REQ_CREATE_POOL {
                let _pool_id = r.u32().unwrap();
                let _fd = r.fd().unwrap();
                let _size = r.i32().unwrap();
            }
        }
        let _ = self.conn.flush_nonblock();
    }
}

fn sample_window_meta(wid: u32, x: i32, y: i32, w: u32, h: u32) -> WindowMeta {
    WindowMeta {
        wid,
        pid: 100,
        title: "Finder".to_string(),
        app_id: "com.apple.finder".to_string(),
        x,
        y,
        width: w,
        height: h,
        scale_120: 120,
        layer: 0,
        parent_wid: None,
        role: WindowRoleKind::Toplevel,
        resizable: true,
        corner_radii: CornerRadii::uniform(22),
        layout_generation: 0,
        has_translucent_glass: false,
        crop_rect_px: None,
        min_width: 200,
        min_height: 150,
        body_rect: None,
        shadow_insets: ShadowInsets::default(),
        drag_rects: vec![Rect::new(0, 0, w as i32, 44)],
        exclude_rects: Vec::new(),
    }
}

#[test]
fn cursor_shape_mapping_and_shm_glyph_invariants() {
    // Official cursor-shape-v1.xml enum mapping across all 8 resize directions.
    assert_eq!(cursor_shape_for_resize_edges(XDG_RESIZE_EDGE_TOP), 19);
    assert_eq!(cursor_shape_for_resize_edges(XDG_RESIZE_EDGE_BOTTOM), 22);
    assert_eq!(cursor_shape_for_resize_edges(XDG_RESIZE_EDGE_LEFT), 25);
    assert_eq!(cursor_shape_for_resize_edges(XDG_RESIZE_EDGE_RIGHT), 18);
    assert_eq!(cursor_shape_for_resize_edges(XDG_RESIZE_EDGE_TOP_LEFT), 21);
    assert_eq!(cursor_shape_for_resize_edges(XDG_RESIZE_EDGE_TOP_RIGHT), 20);
    assert_eq!(cursor_shape_for_resize_edges(XDG_RESIZE_EDGE_BOTTOM_LEFT), 24);
    assert_eq!(cursor_shape_for_resize_edges(XDG_RESIZE_EDGE_BOTTOM_RIGHT), 23);
    assert_eq!(cursor_shape_for_resize_edges(XDG_RESIZE_EDGE_NONE), 1);

    let all_kinds = [
        ShmCursorKind::Default,
        ShmCursorKind::ResizeNS,
        ShmCursorKind::ResizeEW,
        ShmCursorKind::ResizeNWSE,
        ShmCursorKind::ResizeNESW,
    ];
    for kind in all_kinds {
        let pixels = render_shm_cursor_ar24(kind);
        assert_eq!(pixels.len(), CURSOR_BYTES);
        let has_black = pixels
            .chunks_exact(4)
            .any(|p| p == [0x00, 0x00, 0x00, 0xFF]);
        let has_white = pixels
            .chunks_exact(4)
            .any(|p| p == [0xFF, 0xFF, 0xFF, 0xFF]);
        assert!(
            has_black && has_white,
            "cursor {kind:?} must have black border and white fill"
        );
    }
    let arrow = render_shm_cursor_ar24(ShmCursorKind::Default);
    let tip_off = (24 + 1) * 4;
    assert_eq!(&arrow[tip_off..tip_off + 4], &[0x00, 0x00, 0x00, 0xFF]);
    assert_eq!(ShmCursorKind::Default.hotspot(), (1, 1));
    assert_eq!(ShmCursorKind::ResizeNWSE.hotspot(), (12, 12));
}

#[test]
fn cursor_shape_v1_enter_resize_dedup_rebind_and_global_remove_fallback() {
    let (client_fd, server_fd) = test_socketpair().unwrap();

    let server_thread = thread::spawn(move || {
        let mut srv = CursorShapeMockCompositor::new(server_fd, true);
        let mut sent_events = false;
        let mut sent_cap_cycle = false;
        let mut sent_mgr_remove = false;
        for _ in 0..240 {
            srv.step_all();
            if !sent_events
                && srv.toplevels.len() == 1
                && srv.pointer_id != 0
                && srv.cursor_shape_dev_id != 0
            {
                let surf = srv.surfaces[0];
                let ptr = srv.pointer_id;
                // Enter interior (200, 200) -> DEFAULT (1)
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_ENTER)
                            .u32(42)
                            .u32(surf)
                            .fixed(200.0)
                            .fixed(200.0),
                    )
                    .unwrap();
                // Motion still in interior -> deduplicated
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_MOTION)
                            .u32(100)
                            .fixed(210.0)
                            .fixed(205.0),
                    )
                    .unwrap();
                // Motion onto top-left resize corner -> NW_RESIZE (21)
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_MOTION)
                            .u32(101)
                            .fixed(3.0)
                            .fixed(3.0),
                    )
                    .unwrap();
                // Duplicate motion inside top-left corner -> deduplicated
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_MOTION)
                            .u32(102)
                            .fixed(4.0)
                            .fixed(5.0),
                    )
                    .unwrap();
                // Motion onto right edge -> E_RESIZE (18)
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_MOTION)
                            .u32(103)
                            .fixed(596.0)
                            .fixed(200.0),
                    )
                    .unwrap();
                // Leave and re-enter interior with new serial 99 -> must re-emit DEFAULT (1)
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_LEAVE)
                            .u32(98)
                            .u32(surf),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_ENTER)
                            .u32(99)
                            .u32(surf)
                            .fixed(200.0)
                            .fixed(200.0),
                    )
                    .unwrap();
                let _ = srv.conn.flush();
                sent_events = true;
            }
            if sent_events && !sent_cap_cycle {
                let shape_count = srv
                    .recorded_reqs
                    .iter()
                    .filter(|m| {
                        m.object_id == srv.cursor_shape_dev_id
                            && m.opcode == WP_CURSOR_SHAPE_DEVICE_REQ_SET_SHAPE
                    })
                    .count();
                if shape_count >= 4 {
                    // Drop and re-add pointer capability to verify clean destroy + rebind.
                    srv.conn
                        .queue(
                            WlMsgBuilder::new(srv.seat_id, WL_SEAT_EVT_CAPABILITIES)
                                .u32(WL_SEAT_CAP_KEYBOARD),
                        )
                        .unwrap();
                    srv.conn
                        .queue(
                            WlMsgBuilder::new(srv.seat_id, WL_SEAT_EVT_CAPABILITIES)
                                .u32(WL_SEAT_CAP_POINTER | WL_SEAT_CAP_KEYBOARD),
                        )
                        .unwrap();
                    let _ = srv.conn.flush();
                    sent_cap_cycle = true;
                }
            }
            if sent_cap_cycle && !sent_mgr_remove {
                let dev_count = srv
                    .recorded_reqs
                    .iter()
                    .filter(|m| {
                        m.object_id == srv.cursor_shape_mgr_id
                            && m.opcode == WP_CURSOR_SHAPE_MANAGER_REQ_GET_POINTER
                    })
                    .count();
                if dev_count >= 2 {
                    // Remove global 5 (wp_cursor_shape_manager_v1), then enter surface:
                    // client must cleanly fall back to wl_pointer.set_cursor SHM!
                    let surf = srv.surfaces[0];
                    let ptr = srv.pointer_id;
                    srv.conn
                        .queue(
                            WlMsgBuilder::new(srv.registry_id, WL_REGISTRY_EVT_GLOBAL_REMOVE)
                                .u32(5),
                        )
                        .unwrap();
                    srv.conn
                        .queue(
                            WlMsgBuilder::new(ptr, WL_POINTER_EVT_ENTER)
                                .u32(120)
                                .u32(surf)
                                .fixed(250.0)
                                .fixed(250.0),
                        )
                        .unwrap();
                    let _ = srv.conn.flush();
                    sent_mgr_remove = true;
                }
            }
            thread::sleep(Duration::from_millis(5));
        }
        srv
    });

    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(client_fd), None, true)
            .unwrap();
    assert!(client.summary().cursor_shape_supported);

    client
        .sync_window_list(0, &[sample_window_meta(1, 500, 185, 600, 400)])
        .unwrap();
    client
        .wait_for_window_configured(WindowKey::new(0, 1), Duration::from_secs(2))
        .unwrap();

    for _ in 0..160 {
        let _ = client.pump_nonblocking().unwrap();
        if !client.summary().cursor_shape_supported {
            // One extra pump to process the fallback WL_POINTER_EVT_ENTER.
            let _ = client.pump_nonblocking().unwrap();
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(!client.summary().cursor_shape_supported);
    assert_eq!(client.wl_error_count(), 0);
    client.flush().unwrap();
    drop(client);

    let srv = server_thread.join().unwrap();
    let get_ptr_devs: Vec<u32> = srv
        .recorded_reqs
        .iter()
        .filter(|m| {
            m.object_id == srv.cursor_shape_mgr_id
                && m.opcode == WP_CURSOR_SHAPE_MANAGER_REQ_GET_POINTER
                && m.args.len() >= 8
        })
        .map(|m| u32::from_ne_bytes(m.args[0..4].try_into().unwrap()))
        .collect();
    assert_eq!(get_ptr_devs.len(), 2);

    let first_dev = get_ptr_devs[0];
    let set_shapes: Vec<(u32, u32)> = srv
        .recorded_reqs
        .iter()
        .filter(|m| {
            m.object_id == first_dev
                && m.opcode == WP_CURSOR_SHAPE_DEVICE_REQ_SET_SHAPE
                && m.args.len() >= 8
        })
        .map(|m| {
            (
                u32::from_ne_bytes(m.args[0..4].try_into().unwrap()),
                u32::from_ne_bytes(m.args[4..8].try_into().unwrap()),
            )
        })
        .collect();
    assert_eq!(
        set_shapes,
        vec![
            (42, WP_CURSOR_SHAPE_DEFAULT),
            (42, WP_CURSOR_SHAPE_NW_RESIZE),
            (42, WP_CURSOR_SHAPE_E_RESIZE),
            (99, WP_CURSOR_SHAPE_DEFAULT),
        ]
    );

    let first_ptr = srv
        .recorded_reqs
        .iter()
        .find(|m| {
            m.object_id == srv.seat_id && m.opcode == WL_SEAT_REQ_GET_POINTER && m.args.len() >= 4
        })
        .map(|m| u32::from_ne_bytes(m.args[0..4].try_into().unwrap()))
        .expect("initial wl_pointer created");
    let dev_destroy_idx = srv
        .recorded_reqs
        .iter()
        .position(|m| m.object_id == first_dev && m.opcode == WP_CURSOR_SHAPE_DEVICE_REQ_DESTROY)
        .expect("old wp_cursor_shape_device_v1 destroyed on pointer loss");
    let ptr_release_idx = srv
        .recorded_reqs
        .iter()
        .position(|m| m.object_id == first_ptr && m.opcode == WL_POINTER_REQ_RELEASE)
        .expect("old wl_pointer released on pointer loss");
    assert!(dev_destroy_idx < ptr_release_idx);

    // After wp_cursor_shape_manager_v1 global removal, enter(120) must fall back to set_cursor.
    let fallback_cursor = srv.recorded_reqs.iter().any(|m| {
        m.object_id == srv.pointer_id
            && m.opcode == WL_POINTER_REQ_SET_CURSOR
            && m.args.len() >= 16
            && u32::from_ne_bytes(m.args[0..4].try_into().unwrap()) == 120
    });
    assert!(
        fallback_cursor,
        "client must fall back to wl_pointer.set_cursor after cursor_shape_manager global removal"
    );
}

#[test]
fn shm_cursor_fallback_sets_cursor_on_enter_and_updates_resize_shapes() {
    let (client_fd, server_fd) = test_socketpair().unwrap();

    let server_thread = thread::spawn(move || {
        let mut srv = CursorShapeMockCompositor::new(server_fd, false);
        let mut sent = false;
        for _ in 0..120 {
            srv.step_all();
            if !sent && srv.toplevels.len() == 1 && srv.pointer_id != 0 {
                let surf = srv.surfaces[0];
                let ptr = srv.pointer_id;
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_ENTER)
                            .u32(55)
                            .u32(surf)
                            .fixed(200.0)
                            .fixed(200.0),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_MOTION)
                            .u32(200)
                            .fixed(205.0)
                            .fixed(205.0),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_MOTION)
                            .u32(201)
                            .fixed(596.0)
                            .fixed(396.0),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_MOTION)
                            .u32(202)
                            .fixed(300.0)
                            .fixed(200.0),
                    )
                    .unwrap();
                let _ = srv.conn.flush();
                sent = true;
            }
            thread::sleep(Duration::from_millis(5));
        }
        srv
    });

    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(client_fd), None, true)
            .unwrap();
    client.set_allow_shm_fallback(false);
    assert!(!client.summary().cursor_shape_supported);

    client
        .sync_window_list(0, &[sample_window_meta(1, 500, 660, 600, 400)])
        .unwrap();
    client
        .wait_for_window_configured(WindowKey::new(0, 1), Duration::from_secs(2))
        .unwrap();

    for _ in 0..60 {
        let _ = client.pump_nonblocking().unwrap();
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(client.wl_error_count(), 0);
    client.flush().unwrap();
    drop(client);

    let srv = server_thread.join().unwrap();
    assert_eq!(srv.cursor_shape_mgr_id, 0);
    assert!(srv.surfaces.len() >= 2);
    let cursor_surf = srv.surfaces[1];

    let set_cursors: Vec<(u32, u32, i32, i32)> = srv
        .recorded_reqs
        .iter()
        .filter(|m| {
            m.object_id == srv.pointer_id
                && m.opcode == WL_POINTER_REQ_SET_CURSOR
                && m.args.len() >= 16
        })
        .map(|m| {
            (
                u32::from_ne_bytes(m.args[0..4].try_into().unwrap()),
                u32::from_ne_bytes(m.args[4..8].try_into().unwrap()),
                i32::from_ne_bytes(m.args[8..12].try_into().unwrap()),
                i32::from_ne_bytes(m.args[12..16].try_into().unwrap()),
            )
        })
        .collect();
    assert_eq!(
        set_cursors,
        vec![
            (55, cursor_surf, 1, 1),
            (55, cursor_surf, 12, 12),
            (55, cursor_surf, 1, 1),
        ]
    );
    let cursor_commits = srv
        .recorded_reqs
        .iter()
        .filter(|m| m.object_id == cursor_surf && m.opcode == WL_SURFACE_REQ_COMMIT)
        .count();
    assert_eq!(cursor_commits, 3);
}

#[test]
fn hid_edge_resize_snaps_tracks_origin_shift_and_releases_on_destroy() {
    let (client_fd, server_fd) = test_socketpair().unwrap();

    let server_thread = thread::spawn(move || {
        let mut srv = MockCompositor::new(server_fd);
        let mut sent_press = false;
        let mut sent_motion = false;
        for _ in 0..140 {
            srv.step_all();
            if !sent_press && srv.toplevels.len() == 1 && srv.pointer_id != 0 {
                let surf = srv.surfaces[0];
                let ptr = srv.pointer_id;
                // Press 6 px inside bottom-right corner (within 10 px / 18 px widened zone).
                // Zero-AX HID resize restricts edges to RIGHT | BOTTOM | BOTTOM_RIGHT.
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_ENTER)
                            .u32(10)
                            .u32(surf)
                            .fixed(594.0)
                            .fixed(394.0),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_BUTTON)
                            .u32(11)
                            .u32(100)
                            .u32(WL_POINTER_BTN_LEFT)
                            .u32(WL_POINTER_BTN_PRESSED),
                    )
                    .unwrap();
                let _ = srv.conn.flush();
                sent_press = true;
            } else if sent_press && !sent_motion {
                thread::sleep(Duration::from_millis(60));
                let ptr = srv.pointer_id;
                // Drag outward by (+40, +20) px.
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_MOTION)
                            .u32(101)
                            .fixed(634.0)
                            .fixed(414.0),
                    )
                    .unwrap();
                let _ = srv.conn.flush();
                sent_motion = true;
            }
            thread::sleep(Duration::from_millis(5));
        }
        srv
    });

    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(client_fd), None, true)
            .unwrap();
    client.set_hid_edge_resize(true);

    client
        .sync_window_list(0, &[sample_window_meta(1, 500, 185, 600, 400)])
        .unwrap();
    client
        .wait_for_window_configured(WindowKey::new(0, 1), Duration::from_secs(2))
        .unwrap();

    // Wait for initial snapped press at bottom-right (599, 399).
    let mut actions = Vec::new();
    for _ in 0..40 {
        let _ = client.pump_nonblocking().unwrap();
        actions.extend(client.take_actions());
        if actions.iter().any(|a| {
            matches!(a, HostAction::Input { event, .. } if event.kind == INPUT_KIND_PTR_BTN && event.d == 1)
        }) {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(actions.iter().any(|a| matches!(
        a,
        HostAction::Input { event, .. }
        if event.kind == INPUT_KIND_PTR_BTN && event.a == 599 && event.b == 399 && event.d == 1
    )));

    // Simulate macOS shifting guest window origin by (+25, +10) mid-drag.
    client
        .sync_window_list(0, &[sample_window_meta(1, 525, 195, 640, 420)])
        .unwrap();

    // Drag motion (+40, +20) from anchor guest (500+599=1099, 185+399=584) -> target guest (1139, 604).
    // Relative to shifted guest origin (525, 195), body coords must be (614, 409).
    for _ in 0..60 {
        let _ = client.pump_nonblocking().unwrap();
        actions.extend(client.take_actions());
        if actions.iter().any(|a| {
            matches!(a, HostAction::Input { event, .. } if event.kind == INPUT_KIND_PTR_MOVE && event.a == 614 && event.b == 409)
        }) {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(actions.iter().any(|a| matches!(
        a,
        HostAction::Input { event, .. }
        if event.kind == INPUT_KIND_PTR_MOVE && event.a == 614 && event.b == 409
    )));

    // Destroying the window mid-HID-resize must synthesize a clean BTN_LEFT release.
    client.destroy_window(WindowKey::new(0, 1)).unwrap();
    let destroy_actions = client.take_actions();
    assert!(destroy_actions.iter().any(|a| matches!(
        a,
        HostAction::Input { event, .. }
        if event.kind == INPUT_KIND_PTR_BTN && event.d == 0
    )));
    assert_eq!(client.local_resizes_triggered(), 0);
    drop(client);

    let srv = server_thread.join().unwrap();
    let tl_id = srv.toplevels[0];
    assert!(
        !srv.recorded_reqs
            .iter()
            .any(|m| m.object_id == tl_id && m.opcode == XDG_TOPLEVEL_REQ_RESIZE),
        "HID edge resize mode must not invoke xdg_toplevel.resize"
    );
}

#[test]
fn vmm_input_mode_hides_linux_cursor_in_interior_restores_on_resize_edge_and_parks_guest_pointer() {
    let (client_fd, server_fd) = test_socketpair().unwrap();

    let server_thread = thread::spawn(move || {
        let mut srv = CursorShapeMockCompositor::new(server_fd, false);
        let mut sent = false;
        for _ in 0..140 {
            srv.step_all();
            if !sent && srv.toplevels.len() == 1 && srv.pointer_id != 0 {
                let surf = srv.surfaces[0];
                let ptr = srv.pointer_id;
                // 1) Enter interior (200, 200) -> hide Linux cursor via set_cursor(serial, 0, 0, 0)
                //    and forward PTR_MOVE(200, 200) to macOS.
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_ENTER)
                            .u32(70)
                            .u32(surf)
                            .fixed(200.0)
                            .fixed(200.0),
                    )
                    .unwrap();
                // 2) Hover top-left (3, 3) in zero-AX mode -> NOT a resize edge, cursor stays hidden!
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_MOTION)
                            .u32(101)
                            .fixed(3.0)
                            .fixed(3.0),
                    )
                    .unwrap();
                // 3) Hover right resize edge (596, 200) -> restore Linux SHM E-resize cursor
                //    AND emit ParkGuestPointer (0, 0) instead of forwarding PTR_MOVE(596, 200).
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_MOTION)
                            .u32(102)
                            .fixed(596.0)
                            .fixed(200.0),
                    )
                    .unwrap();
                // 4) Return to interior (300, 200) -> hide Linux cursor again & forward PTR_MOVE(300, 200).
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_MOTION)
                            .u32(103)
                            .fixed(300.0)
                            .fixed(200.0),
                    )
                    .unwrap();
                // 5) Leave window -> emit ParkGuestPointer so no frozen macOS ghost cursor stays behind.
                srv.conn
                    .queue(WlMsgBuilder::new(ptr, WL_POINTER_EVT_LEAVE).u32(71).u32(surf))
                    .unwrap();
                let _ = srv.conn.flush();
                sent = true;
            }
            thread::sleep(Duration::from_millis(5));
        }
        srv
    });

    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(client_fd), None, true)
            .unwrap();
    client.set_vmm_input_mode(true);
    client.set_hid_edge_resize(true);

    client
        .sync_window_list(0, &[sample_window_meta(1, 500, 185, 600, 400)])
        .unwrap();
    client
        .wait_for_window_configured(WindowKey::new(0, 1), Duration::from_secs(2))
        .unwrap();

    let mut actions = Vec::new();
    for _ in 0..80 {
        let _ = client.pump_nonblocking().unwrap();
        actions.extend(client.take_actions());
        let park_count = actions
            .iter()
            .filter(|a| matches!(a, HostAction::ParkGuestPointer))
            .count();
        if park_count >= 2 {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    client.flush().unwrap();
    drop(client);

    let srv = server_thread.join().unwrap();
    assert!(srv.surfaces.len() >= 2, "resize edge must allocate SHM cursor surface");
    let cursor_surf = srv.surfaces[1];
    let set_cursors: Vec<(u32, u32, i32, i32)> = srv
        .recorded_reqs
        .iter()
        .filter(|m| {
            m.object_id == srv.pointer_id
                && m.opcode == WL_POINTER_REQ_SET_CURSOR
                && m.args.len() >= 16
        })
        .map(|m| {
            (
                u32::from_ne_bytes(m.args[0..4].try_into().unwrap()),
                u32::from_ne_bytes(m.args[4..8].try_into().unwrap()),
                i32::from_ne_bytes(m.args[8..12].try_into().unwrap()),
                i32::from_ne_bytes(m.args[12..16].try_into().unwrap()),
            )
        })
        .collect();
    assert_eq!(
        set_cursors,
        vec![
            (70, 0, 0, 0),
            (70, cursor_surf, 12, 12),
            (70, 0, 0, 0),
        ],
        "vmm-input mode must hide cursor on enter/interior and show resize cursor only on RIGHT/BOTTOM edges"
    );

    let park_count = actions
        .iter()
        .filter(|a| matches!(a, HostAction::ParkGuestPointer))
        .count();
    assert_eq!(
        park_count, 2,
        "must park guest pointer once on resize-edge hover and once on WL_POINTER_EVT_LEAVE"
    );
    assert!(
        !actions.iter().any(|a| matches!(
            a,
            HostAction::Input { event, .. }
            if event.kind == INPUT_KIND_PTR_MOVE && event.a == 596 && event.b == 200
        )),
        "hovering a Linux-drawn resize edge must not forward PTR_MOVE inside the guest window"
    );
}

#[test]
fn vmm_input_mode_with_cursor_shape_v1_hides_via_set_cursor_zero_and_restores_via_set_shape() {
    let (client_fd, server_fd) = test_socketpair().unwrap();

    let server_thread = thread::spawn(move || {
        let mut srv = CursorShapeMockCompositor::new(server_fd, true);
        let mut sent = false;
        for _ in 0..140 {
            srv.step_all();
            if !sent
                && srv.toplevels.len() == 1
                && srv.pointer_id != 0
                && srv.cursor_shape_dev_id != 0
            {
                let surf = srv.surfaces[0];
                let ptr = srv.pointer_id;
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_ENTER)
                            .u32(80)
                            .u32(surf)
                            .fixed(200.0)
                            .fixed(200.0),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_MOTION)
                            .u32(101)
                            .fixed(596.0)
                            .fixed(396.0),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_MOTION)
                            .u32(102)
                            .fixed(250.0)
                            .fixed(250.0),
                    )
                    .unwrap();
                let _ = srv.conn.flush();
                sent = true;
            }
            thread::sleep(Duration::from_millis(5));
        }
        srv
    });

    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(client_fd), None, true)
            .unwrap();
    client.set_vmm_input_mode(true);
    client.set_hid_edge_resize(true);
    client
        .sync_window_list(0, &[sample_window_meta(1, 500, 185, 600, 400)])
        .unwrap();
    client
        .wait_for_window_configured(WindowKey::new(0, 1), Duration::from_secs(2))
        .unwrap();

    for _ in 0..60 {
        let _ = client.pump_nonblocking().unwrap();
        thread::sleep(Duration::from_millis(5));
    }
    client.flush().unwrap();
    drop(client);

    let srv = server_thread.join().unwrap();
    let hide_calls: Vec<(u32, u32)> = srv
        .recorded_reqs
        .iter()
        .filter(|m| {
            m.object_id == srv.pointer_id
                && m.opcode == WL_POINTER_REQ_SET_CURSOR
                && m.args.len() >= 16
        })
        .map(|m| {
            (
                u32::from_ne_bytes(m.args[0..4].try_into().unwrap()),
                u32::from_ne_bytes(m.args[4..8].try_into().unwrap()),
            )
        })
        .collect();
    assert_eq!(hide_calls, vec![(80, 0), (80, 0)]);

    let shape_calls: Vec<(u32, u32)> = srv
        .recorded_reqs
        .iter()
        .filter(|m| {
            m.object_id == srv.cursor_shape_dev_id
                && m.opcode == WP_CURSOR_SHAPE_DEVICE_REQ_SET_SHAPE
                && m.args.len() >= 8
        })
        .map(|m| {
            (
                u32::from_ne_bytes(m.args[0..4].try_into().unwrap()),
                u32::from_ne_bytes(m.args[4..8].try_into().unwrap()),
            )
        })
        .collect();
    assert_eq!(shape_calls, vec![(80, WP_CURSOR_SHAPE_SE_RESIZE)]);
}

#[test]
fn vmm_input_ws_security_known_answer_reconnect_ping_pong_and_focus_reset() {
    // Official RFC 6455 §1.3 known-answer Sec-WebSocket-Accept vector.
    assert_eq!(
        compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );

    let ep1 = VmmInputEndpoint::parse("127.0.0.1:8090").unwrap();
    assert_eq!(ep1.connect_addr, "127.0.0.1:8090");
    assert_eq!(ep1.ws_target, "/ws?mode=input");

    let ep2 = VmmInputEndpoint::parse("ws://127.0.0.1:8090/ws?token=supersecret&mode=video").unwrap();
    assert_eq!(ep2.ws_target, "/ws?token=supersecret&mode=input");
    assert_eq!(ep2.redacted_ws_target(), "/ws?token=<redacted>&mode=input");

    // Security rejections: non-loopback host, missing port, wss scheme, and #fragment.
    assert!(VmmInputEndpoint::parse("198.51.100.10:8090").is_err());
    assert!(VmmInputEndpoint::parse("ws://example.com:8090/ws").is_err());
    assert!(VmmInputEndpoint::parse("127.0.0.1").is_err());
    assert!(VmmInputEndpoint::parse("wss://127.0.0.1:8090/ws").is_err());
    assert!(VmmInputEndpoint::parse("ws://127.0.0.1:8090/ws#frag").is_err());

    assert_eq!(linux_evdev_to_kvk(30), Some(0)); // KEY_A -> kVK_ANSI_A
    assert_eq!(linux_evdev_to_kvk(28), Some(36)); // KEY_ENTER -> kVK_Return
    assert_eq!(linux_evdev_to_kvk(125), Some(55)); // KEY_LEFTMETA -> kVK_Command
    assert_eq!(linux_btn_to_kmtl(0x110), Some(0)); // BTN_LEFT -> 0
    assert_eq!(linux_btn_to_kmtl(0x112), Some(1)); // BTN_MIDDLE -> 1
    assert_eq!(linux_btn_to_kmtl(0x111), Some(2)); // BTN_RIGHT -> 2
    assert_eq!(
        xkb_mods_to_kmtl_flags((1 << 0) | (1 << 2) | (1 << 6), 0),
        KMTL_INPUT_MOD_SHIFT | KMTL_INPUT_MOD_CTRL | KMTL_INPUT_MOD_META
    );

    // Coordinate scaling: 1x, 2x Retina, scale=0 defaults to 1x, out-of-display dropped unless clamped.
    assert_eq!(
        window_body_to_guest_px(500, 185, 120, 100, 50, Some((1920, 1080)), false),
        Some((600.0, 235.0))
    );
    assert_eq!(
        window_body_to_guest_px(100, 100, 240, 50, 50, Some((2560, 1600)), false),
        Some((300.0, 300.0))
    );
    assert_eq!(
        window_body_to_guest_px(100, 100, 0, 50, 50, Some((1920, 1080)), false),
        Some((150.0, 150.0))
    );
    assert_eq!(
        window_body_to_guest_px(-50, 100, 120, 10, 10, Some((1920, 1080)), false),
        None
    );
    assert_eq!(
        window_body_to_guest_px(-50, 100, 120, 10, 10, Some((1920, 1080)), true),
        Some((0.0, 110.0))
    );

    // Live RFC 6455 server testing:
    // Session 1: handshake, binary packets, server PING -> client PONG, server CLOSE.
    // Session 2: automatic nonblocking reconnect -> first packet MUST be KMTL_IN_EV_FOCUS(0)!
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server_thread = thread::spawn(move || {
        let mut session1_pkts: Vec<[u8; KMTL_BINARY_INPUT_LEN]> = Vec::new();
        let mut session2_pkts: Vec<[u8; KMTL_BINARY_INPUT_LEN]> = Vec::new();
        let mut saw_pong = false;
        let mut saw_mode_input = false;

        for session_idx in 0..2 {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") {
                if s.read(&mut b).unwrap_or(0) == 0 {
                    break;
                }
                req.push(b[0]);
            }
            let text = String::from_utf8_lossy(&req).to_string();
            if session_idx == 0 {
                saw_mode_input = text.starts_with("GET /ws?mode=input HTTP/1.1");
            }
            let ws_key = text
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim().to_string())
                })
                .unwrap();
            let accept = compute_ws_accept(&ws_key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            s.write_all(resp.as_bytes()).unwrap();

            if session_idx == 0 {
                // Send unmasked server PING("hi") immediately.
                s.write_all(&[0x89, 0x02, b'h', b'i']).unwrap();
            }

            loop {
                let mut hdr = [0u8; 2];
                if s.read_exact(&mut hdr).is_err() {
                    break;
                }
                let op = hdr[0] & 0x0F;
                assert!((hdr[1] & 0x80) != 0, "client WS frames must be masked");
                let len = (hdr[1] & 0x7F) as usize;
                let mut mask = [0u8; 4];
                s.read_exact(&mut mask).unwrap();
                let mut payload = vec![0u8; len];
                s.read_exact(&mut payload).unwrap();
                for (i, byte) in payload.iter_mut().enumerate() {
                    *byte ^= mask[i & 3];
                }
                if op == 0xA && payload == b"hi" {
                    saw_pong = true;
                    continue;
                }
                if op == 0x8 {
                    break;
                }
                if op == 0x2 && payload.len() == KMTL_BINARY_INPUT_LEN {
                    let mut pkt = [0u8; KMTL_BINARY_INPUT_LEN];
                    pkt.copy_from_slice(&payload);
                    if session_idx == 0 {
                        session1_pkts.push(pkt);
                        if session1_pkts.len() == 6 {
                            // Server initiates CLOSE to test client reconnect + FOCUS(0) reset.
                            s.write_all(&[0x88, 0x02, 0x03, 0xE8]).unwrap();
                        }
                    } else {
                        session2_pkts.push(pkt);
                    }
                }
            }
        }
        (saw_mode_input, saw_pong, session1_pkts, session2_pkts)
    });

    let ep = VmmInputEndpoint::parse(&addr.to_string()).unwrap();
    let mut client = VmmInputClient::new(ep);
    assert!(client.wait_connected(Duration::from_secs(2)));

    let win = Some((500, 185, 120));
    let dims = Some((1920, 1080));
    assert!(client
        .dispatch_input_event(&InputEventPayload::ptr_move(1, 100, 50, 1), win, dims)
        .unwrap());
    assert!(client
        .dispatch_input_event(
            &InputEventPayload::ptr_btn(1, 100, 50, WL_POINTER_BTN_LEFT, true, 2),
            win,
            dims,
        )
        .unwrap());
    assert!(client
        .dispatch_input_event(
            &InputEventPayload::ptr_btn(1, 100, 50, WL_POINTER_BTN_LEFT, false, 3),
            None,
            dims,
        )
        .unwrap());
    assert!(client
        .dispatch_input_event(&InputEventPayload::scroll(1, 100, 50, 0, 36, 4), win, dims)
        .unwrap());
    assert!(client
        .dispatch_input_event(&InputEventPayload::key(1, 30, true, 1 << 0, 0, 5), win, dims)
        .unwrap());
    assert!(!client
        .dispatch_input_event(&InputEventPayload::focus(1, true, 6), win, dims)
        .unwrap());

    // Drive client until it receives server PING, replies PONG, processes server CLOSE,
    // waits 250 ms reconnect backoff, and reconnects cleanly with FOCUS(0) reset!
    for _ in 0..80 {
        client.poll_step();
        if !client.is_open() {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(!client.is_open(), "server CLOSE must disconnect client");
    assert!(
        client.wait_connected(Duration::from_secs(2)),
        "client must auto-reconnect non-blockingly after backoff"
    );
    drop(client);

    let (saw_mode_input, saw_pong, s1, s2) = server_thread.join().unwrap();
    assert!(saw_mode_input);
    assert!(saw_pong, "client must answer server PING with matching PONG");
    let s1_types: Vec<u16> = s1
        .iter()
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .collect();
    assert_eq!(
        s1_types,
        vec![
            KMTL_IN_EV_PTR_MOVE,
            KMTL_IN_EV_BTN_DOWN,
            KMTL_IN_EV_BTN_UP,
            KMTL_IN_EV_PTR_MOVE,
            KMTL_IN_EV_SCROLL,
            KMTL_IN_EV_KEY_DOWN,
        ]
    );
    let x0 = i32::from_le_bytes(s1[0][8..12].try_into().unwrap());
    let y0 = i32::from_le_bytes(s1[0][12..16].try_into().unwrap());
    assert_eq!(x0, 600 * 65536);
    assert_eq!(y0, 235 * 65536);
    assert_eq!(u16::from_le_bytes([s1[5][2], s1[5][3]]), 0);
    assert_eq!(
        u32::from_le_bytes(s1[5][4..8].try_into().unwrap()),
        KMTL_INPUT_MOD_SHIFT
    );

    // Session 2 MUST begin with synthetic KMTL_IN_EV_FOCUS(0) to clear held keys/buttons.
    assert!(!s2.is_empty());
    assert_eq!(u16::from_le_bytes([s2[0][0], s2[0][1]]), KMTL_IN_EV_FOCUS);
    assert_eq!(u16::from_le_bytes([s2[0][2], s2[0][3]]), 0);
}

#[test]
fn vmm_input_fractional_scroll_accumulates_whole_detents_and_parks_pointer_at_origin() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server_thread = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        let mut req = Vec::new();
        let mut b = [0u8; 1];
        while !req.ends_with(b"\r\n\r\n") {
            if s.read(&mut b).unwrap_or(0) == 0 {
                break;
            }
            req.push(b[0]);
        }
        let text = String::from_utf8_lossy(&req);
        let ws_key = text
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| v.trim().to_string())
            })
            .unwrap();
        let accept = compute_ws_accept(&ws_key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        s.write_all(resp.as_bytes()).unwrap();

        let mut pkts: Vec<[u8; KMTL_BINARY_INPUT_LEN]> = Vec::new();
        loop {
            let mut hdr = [0u8; 2];
            if s.read_exact(&mut hdr).is_err() {
                break;
            }
            let op = hdr[0] & 0x0F;
            let len = (hdr[1] & 0x7F) as usize;
            let mut mask = [0u8; 4];
            s.read_exact(&mut mask).unwrap();
            let mut payload = vec![0u8; len];
            s.read_exact(&mut payload).unwrap();
            for (i, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[i & 3];
            }
            if op == 0x8 {
                break;
            }
            if op == 0x2 && payload.len() == KMTL_BINARY_INPUT_LEN {
                let mut pkt = [0u8; KMTL_BINARY_INPUT_LEN];
                pkt.copy_from_slice(&payload);
                pkts.push(pkt);
            }
        }
        pkts
    });

    let ep = VmmInputEndpoint::parse(&addr.to_string()).unwrap();
    let mut client = VmmInputClient::new(ep);
    assert!(client.wait_connected(Duration::from_secs(2)));

    let win = Some((500, 185, 120));
    let dims = Some((1920, 1080));
    // Three fine trackpad deltas (+12, +12, +16 = +40): first two stay buffered (0 packets),
    // third emits 1 detent (+60.0) and retains remainder +4.
    assert!(client
        .dispatch_input_event(&InputEventPayload::scroll(1, 50, 50, 0, 12, 1), win, dims)
        .unwrap());
    assert!(client
        .dispatch_input_event(&InputEventPayload::scroll(1, 50, 50, 0, 12, 2), win, dims)
        .unwrap());
    assert!(client
        .dispatch_input_event(&InputEventPayload::scroll(1, 50, 50, 0, 16, 3), win, dims)
        .unwrap());
    // Remainder (+4) + (+32) = 36 -> emits a second detent (+60.0).
    assert!(client
        .dispatch_input_event(&InputEventPayload::scroll(1, 50, 50, 0, 32, 4), win, dims)
        .unwrap());
    // Switching windows resets any fractional remainder (+20 on wid=1 ignored on wid=2).
    assert!(client
        .dispatch_input_event(&InputEventPayload::scroll(1, 50, 50, 0, 20, 5), win, dims)
        .unwrap());
    assert!(client
        .dispatch_input_event(&InputEventPayload::scroll(2, 50, 50, 0, 20, 6), win, dims)
        .unwrap());
    // Reversing scroll direction zeros stale opposite-sign remainder (+20 then -20 = 0 detents).
    assert!(client
        .dispatch_input_event(&InputEventPayload::scroll(2, 50, 50, 0, -20, 7), win, dims)
        .unwrap());
    // Park guest pointer at (0, 0).
    client.send_park_pointer().unwrap();
    drop(client);

    let pkts = server_thread.join().unwrap();
    // Expected: [PTR_MOVE, SCROLL(+60), PTR_MOVE, SCROLL(+60), PTR_MOVE(0, 0)] + drop FOCUS(0).
    assert!(pkts.len() >= 5, "unexpected packets: {}", pkts.len());
    let types: Vec<u16> = pkts[..5]
        .iter()
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .collect();
    assert_eq!(
        types,
        vec![
            KMTL_IN_EV_PTR_MOVE,
            KMTL_IN_EV_SCROLL,
            KMTL_IN_EV_PTR_MOVE,
            KMTL_IN_EV_SCROLL,
            KMTL_IN_EV_PTR_MOVE,
        ]
    );
    let dy1 = i32::from_le_bytes(pkts[1][20..24].try_into().unwrap());
    let dy2 = i32::from_le_bytes(pkts[3][20..24].try_into().unwrap());
    assert_eq!(dy1, 60 * 65536);
    assert_eq!(dy2, 60 * 65536);
    let park_x = i32::from_le_bytes(pkts[4][8..12].try_into().unwrap());
    let park_y = i32::from_le_bytes(pkts[4][12..16].try_into().unwrap());
    assert_eq!((park_x, park_y), (0, 0));
}
