use super::prelude::*;
use super::MockCompositor;

#[test]
fn host_fractional_scale_preserves_guest_scale_corner_radius_and_crop() {
    let (cli_fd, srv_fd) = test_socketpair().unwrap();
    let server_thread = thread::spawn(move || {
        let mut conn = WlConnection::from_fd(srv_fd);
        let mut reg_id = 0u32;
        let mut comp_id = 0u32;
        let mut wm_id = 0u32;
        let mut fs_mgr_id = 0u32;
        let mut fs_obj_id = 0u32;
        let mut sent_scale = false;

        for _ in 0..100 {
            let _ = conn.read_available(true);
            while let Ok(Some(msg)) = conn.next_message() {
                let mut r = WlMsgReader::new(&msg.args, conn.rx_fds_mut());
                if msg.object_id == WL_DISPLAY_ID {
                    match msg.opcode {
                        WL_DISPLAY_REQ_GET_REGISTRY => {
                            reg_id = r.u32().unwrap();
                            for (name, iface, ver) in [
                                (1u32, IFACE_WL_COMPOSITOR, 4u32),
                                (2, IFACE_XDG_WM_BASE, 4),
                                (3, IFACE_WP_FRACTIONAL_SCALE_MANAGER_V1, 1),
                            ] {
                                conn.queue(
                                    WlMsgBuilder::new(reg_id, WL_REGISTRY_EVT_GLOBAL)
                                        .u32(name)
                                        .string(iface)
                                        .u32(ver),
                                )
                                .unwrap();
                            }
                        }
                        WL_DISPLAY_REQ_SYNC => {
                            let cb = r.u32().unwrap();
                            conn.queue(WlMsgBuilder::new(cb, WL_CALLBACK_EVT_DONE).u32(1))
                                .unwrap();
                        }
                        _ => {}
                    }
                } else if msg.object_id == reg_id && msg.opcode == WL_REGISTRY_REQ_BIND {
                    let _n = r.u32().unwrap();
                    let iface = r.string().unwrap();
                    let _v = r.u32().unwrap();
                    let nid = r.u32().unwrap();
                    match iface.as_str() {
                        IFACE_WL_COMPOSITOR => comp_id = nid,
                        IFACE_XDG_WM_BASE => wm_id = nid,
                        IFACE_WP_FRACTIONAL_SCALE_MANAGER_V1 => fs_mgr_id = nid,
                        _ => {}
                    }
                } else if msg.object_id == comp_id && msg.opcode == WL_COMPOSITOR_REQ_CREATE_SURFACE
                {
                    let _ = r.u32().unwrap();
                } else if msg.object_id == wm_id && msg.opcode == XDG_WM_BASE_REQ_GET_XDG_SURFACE {
                    let xid = r.u32().unwrap();
                    conn.queue(WlMsgBuilder::new(xid, XDG_SURFACE_EVT_CONFIGURE).u32(1))
                        .unwrap();
                } else if msg.object_id == fs_mgr_id
                    && msg.opcode == WP_FRACTIONAL_SCALE_MANAGER_REQ_GET
                {
                    fs_obj_id = r.u32().unwrap();
                }
            }
            if !sent_scale && fs_obj_id != 0 {
                // Host 4K monitor @ 200% sends preferred_scale(240).
                conn.queue(
                    WlMsgBuilder::new(fs_obj_id, WP_FRACTIONAL_SCALE_EVT_PREFERRED_SCALE).u32(240),
                )
                .unwrap();
                sent_scale = true;
            }
            let _ = conn.flush_nonblock();
            thread::sleep(Duration::from_millis(5));
        }
    });

    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(cli_fd), None, true).unwrap();
    let key = WindowKey::new(0, 81);
    let meta = WindowMeta {
        wid: 81,
        pid: 10,
        title: "ScaleTest".to_string(),
        app_id: "sh.kido.test".to_string(),
        x: 32,
        y: 64,
        width: 800,
        height: 500,
        scale_120: 120,
        layer: 0,
        parent_wid: None,
        role: WindowRoleKind::Toplevel,
        resizable: true,
        corner_radii: CornerRadii::uniform(16),
        layout_generation: 0,
        has_translucent_glass: true,
        crop_rect_px: None,
        min_width: 80,
        min_height: 80,
        body_rect: None,
        shadow_insets: ShadowInsets::default(),
        drag_rects: Vec::new(),
        exclude_rects: Vec::new(),
    };
    client.sync_window_list(0, &[meta]).unwrap();
    client
        .wait_for_window_configured(key, Duration::from_secs(2))
        .unwrap();

    for _ in 0..40 {
        let _ = client.pump_nonblocking().unwrap();
        if client.window(key).unwrap().host_preferred_scale_120 == Some(240) {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }

    let win = client.window(key).unwrap();
    assert_eq!(win.host_preferred_scale_120, Some(240));
    assert_eq!(win.guest_scale_120, 120);
    assert_eq!(
        win.corner_radius_px(),
        16,
        "host 200% output scale must not double 1x guest corner radius"
    );
    assert_eq!(
        win.resolve_display_crop(2560, 1600),
        Some((32, 64, 800, 500)),
        "fallback display crop must use guest_scale_120"
    );
    drop(client);
    server_thread.join().unwrap();
}

#[test]
fn interactive_resize_duplicate_list_guard_clipped_crop_and_odd_scale_rounding() {
    let (cli_fd, srv_fd) = test_socketpair().unwrap();
    let server_thread = thread::spawn(move || {
        let mut srv = MockCompositor::new(srv_fd);
        for _ in 0..120 {
            srv.step_all();
            thread::sleep(Duration::from_millis(5));
        }
        srv
    });

    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(cli_fd), None, true).unwrap();
    let key = WindowKey::new(0, 91);
    let mut m1 = WindowMeta {
        wid: 91,
        pid: 10,
        title: "ResizeAtomic".to_string(),
        app_id: "sh.kido.test".to_string(),
        x: 10,
        y: 20,
        width: 400,
        height: 300,
        scale_120: 240,
        layer: 0,
        parent_wid: None,
        role: WindowRoleKind::Toplevel,
        resizable: true,
        corner_radii: CornerRadii::uniform(16),
        layout_generation: 0,
        has_translucent_glass: true,
        crop_rect_px: Some((20, 40, 800, 600)),
        min_width: 80,
        min_height: 80,
        body_rect: None,
        shadow_insets: ShadowInsets::default(),
        drag_rects: Vec::new(),
        exclude_rects: Vec::new(),
    };
    client
        .sync_window_list(0, std::slice::from_ref(&m1))
        .unwrap();
    client
        .wait_for_window_configured(key, Duration::from_secs(2))
        .unwrap();
    let buf_a = vec![0u8; 800 * 600 * 4];
    assert!(client
        .present_cpu_bgra(key, 800, 600, &buf_a, 800 * 4)
        .unwrap()
        .is_some());
    assert_eq!(client.window(key).unwrap().committed_size, Some((400, 300)));

    // Guest resizes A (400x300) -> B (600x450).
    m1.width = 600;
    m1.height = 450;
    m1.crop_rect_px = Some((20, 40, 1200, 900));
    client
        .sync_window_list(0, std::slice::from_ref(&m1))
        .unwrap();
    assert_eq!(
        client.window(key).unwrap().pending_input_region,
        Some(Rect::new(0, 0, 600, 450))
    );

    // Duplicate WINDOW_LIST at size B before buffer B commits MUST NOT apply
    // window_geometry(B) against old committed buffer A.
    client
        .sync_window_list(0, std::slice::from_ref(&m1))
        .unwrap();
    assert_eq!(
        client.window(key).unwrap().pending_input_region,
        Some(Rect::new(0, 0, 600, 450)),
        "duplicate WINDOW_LIST must keep pending_input_region deferred until buffer B commits"
    );
    assert_eq!(
        client.window(key).unwrap().applied_input_region,
        Some(Rect::new(0, 0, 400, 300))
    );

    // Clipped right-edge crop with viewporter preserves unstretched logical dest.
    let clipped_vp = client
        .window(key)
        .unwrap()
        .resolve_display_crop_detailed(501, 501, true)
        .unwrap();
    assert_eq!(clipped_vp.crop, (20, 40, 481, 461));
    assert_eq!(clipped_vp.dest_logical_w, 241);
    assert_eq!(clipped_vp.dest_logical_h, 231);

    // Left/top-clipped body rect translates by (-clip_x, -clip_y) before clamping to surface.
    let shifted_body = crate::wayland::clamp_rect_to_surface(
        Rect::new(24, 16, 400, 300),
        348,
        344,
        (100, 0),
    );
    assert_eq!(shifted_body, Rect::new(0, 16, 324, 300));

    // Without wp_viewporter, odd edge-clamped 2x crop rounds down to even pixels
    // so wl_surface.set_buffer_scale remains 2 instead of flipping to 1.
    let clipped_no_vp = client
        .window(key)
        .unwrap()
        .resolve_display_crop_detailed(501, 501, false)
        .unwrap();
    assert_eq!(clipped_no_vp.crop, (20, 40, 480, 460));
    assert_eq!(clipped_no_vp.dest_logical_w, 240);
    assert_eq!(clipped_no_vp.dest_logical_h, 230);

    // Committing buffer B atomically applies geometry(B) and clears pending_input_region.
    let buf_b = vec![0u8; 1200 * 900 * 4];
    assert!(client
        .present_cpu_bgra(key, 1200, 900, &buf_b, 1200 * 4)
        .unwrap()
        .is_some());
    let win_b = client.window(key).unwrap();
    assert_eq!(win_b.pending_input_region, None);
    assert_eq!(win_b.applied_input_region, Some(Rect::new(0, 0, 600, 450)));
    assert_eq!(win_b.committed_size, Some((600, 450)));
    assert_eq!(win_b.applied_buffer_scale, 2);

    // Fixed-size window sends matching min_size and max_size constraints.
    let fixed_meta = WindowMeta {
        wid: 92,
        resizable: false,
        width: 230,
        height: 408,
        crop_rect_px: Some((0, 0, 230, 408)),
        scale_120: 120,
        ..m1.clone()
    };
    client.sync_window_list(0, &[m1, fixed_meta]).unwrap();
    client.flush().unwrap();
    drop(client);

    let srv = server_thread.join().unwrap();
    assert!(srv.toplevels.len() >= 2);
    let fixed_tl = srv.toplevels[1];
    assert!(srv.recorded_reqs.iter().any(|m| {
        m.object_id == fixed_tl
            && m.opcode == XDG_TOPLEVEL_REQ_SET_MAX_SIZE
            && m.args == [230i32.to_ne_bytes(), 408i32.to_ne_bytes()].concat()
    }));
}

#[test]
fn pointer_button_ownership_swallows_rejected_local_grab_and_cancels_guest_drag_on_leave() {
    let (cli_fd, srv_fd) = test_socketpair().unwrap();
    let server_thread = thread::spawn(move || {
        let mut srv = MockCompositor::new(srv_fd);
        let mut injected = false;
        for _ in 0..120 {
            srv.step_all();
            if !injected && !srv.surfaces.is_empty() && srv.pointer_id != 0 {
                let surf = srv.surfaces[0];
                let ptr = srv.pointer_id;
                // 1) Press and drag >= 5 px in draggable titlebar (200, 20) -> (210, 20), then
                //    compositor rejects grab and sends BTN_LEFT release: guest MUST receive neither
                //    press nor release.
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_ENTER)
                            .u32(1)
                            .u32(surf)
                            .fixed(200.0)
                            .fixed(20.0),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_BUTTON)
                            .u32(2)
                            .u32(10)
                            .u32(WL_POINTER_BTN_LEFT)
                            .u32(WL_POINTER_BTN_PRESSED),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_MOTION)
                            .u32(11)
                            .fixed(210.0)
                            .fixed(20.0),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_BUTTON)
                            .u32(3)
                            .u32(12)
                            .u32(WL_POINTER_BTN_LEFT)
                            .u32(0),
                    )
                    .unwrap();

                // 2) Move into window body (200, 150), press BTN_LEFT (forwarded to guest),
                //    then compositor interrupts with WL_POINTER_EVT_LEAVE without release:
                //    client MUST synthesize BTN_LEFT release to guest.
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_MOTION)
                            .u32(12)
                            .fixed(200.0)
                            .fixed(150.0),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_BUTTON)
                            .u32(4)
                            .u32(13)
                            .u32(WL_POINTER_BTN_LEFT)
                            .u32(WL_POINTER_BTN_PRESSED),
                    )
                    .unwrap();
                srv.conn
                    .queue(WlMsgBuilder::new(ptr, WL_POINTER_EVT_LEAVE).u32(5).u32(surf))
                    .unwrap();
                let _ = srv.conn.flush();
                injected = true;
            }
            thread::sleep(Duration::from_millis(5));
        }
        srv
    });

    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(cli_fd), None, true).unwrap();
    let meta = WindowMeta {
        wid: 95,
        pid: 10,
        title: "DragOwn".to_string(),
        app_id: "sh.kido.test".to_string(),
        x: 0,
        y: 0,
        width: 400,
        height: 300,
        scale_120: 120,
        layer: 0,
        parent_wid: None,
        role: WindowRoleKind::Toplevel,
        resizable: true,
        corner_radii: CornerRadii::uniform(16),
        layout_generation: 0,
        has_translucent_glass: true,
        crop_rect_px: None,
        min_width: 80,
        min_height: 80,
        body_rect: None,
        shadow_insets: ShadowInsets::default(),
        drag_rects: vec![Rect::new(0, 0, 400, 36)],
        exclude_rects: vec![Rect::new(0, 0, 78, 36)],
    };
    client.sync_window_list(0, &[meta]).unwrap();
    client
        .wait_for_window_configured(WindowKey::new(0, 95), Duration::from_secs(2))
        .unwrap();

    let mut btn_events = Vec::new();
    for _ in 0..60 {
        let _ = client.pump_nonblocking().unwrap();
        for a in client.take_actions() {
            if let HostAction::Input { event, .. } = a {
                if event.kind == INPUT_KIND_PTR_BTN {
                    btn_events.push((event.a, event.b, event.c, event.d));
                }
            }
        }
        if btn_events.len() >= 2 {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }

    assert_eq!(client.local_moves_triggered(), 1);
    assert_eq!(
        btn_events,
        vec![
            (200, 150, WL_POINTER_BTN_LEFT as i32, 1),
            (200, 150, WL_POINTER_BTN_LEFT as i32, 0),
        ],
        "rejected local move grab must not leak release, and pointer leave must cancel held guest drag"
    );
    drop(client);
    let _ = server_thread.join().unwrap();
}

#[test]
fn deferred_move_replays_short_click_triggers_move_at_5px_and_clears_on_leave() {
    let (cli_fd, srv_fd) = test_socketpair().unwrap();
    let server_thread = thread::spawn(move || {
        let mut srv = MockCompositor::new(srv_fd);
        let mut injected = false;
        for _ in 0..140 {
            srv.step_all();
            if !injected && !srv.surfaces.is_empty() && srv.pointer_id != 0 {
                let surf = srv.surfaces[0];
                let ptr = srv.pointer_id;
                // 1) Zero-AX short click (<5px) inside traffic-light fallback exclude_rect (20, 14):
                //    press -> 3px jitter -> release must replay ptr_move + btn_down + btn_up at (20, 14)
                //    and MUST NOT emit xdg_toplevel.move.
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_ENTER)
                            .u32(10)
                            .u32(surf)
                            .fixed(20.0)
                            .fixed(14.0),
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
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_MOTION)
                            .u32(101)
                            .fixed(23.0)
                            .fixed(14.0),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_BUTTON)
                            .u32(12)
                            .u32(102)
                            .u32(WL_POINTER_BTN_LEFT)
                            .u32(0),
                    )
                    .unwrap();

                // 2) Zero-AX drag >= 5px starting inside traffic-light gap (30, 14) -> (35, 14):
                //    MUST emit xdg_toplevel.move with press serial 13 and send ZERO button/motion to guest.
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_MOTION)
                            .u32(103)
                            .fixed(30.0)
                            .fixed(14.0),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_BUTTON)
                            .u32(13)
                            .u32(104)
                            .u32(WL_POINTER_BTN_LEFT)
                            .u32(WL_POINTER_BTN_PRESSED),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_MOTION)
                            .u32(105)
                            .fixed(35.0)
                            .fixed(14.0),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_BUTTON)
                            .u32(14)
                            .u32(106)
                            .u32(WL_POINTER_BTN_LEFT)
                            .u32(0),
                    )
                    .unwrap();

                // 3) PendingMove interrupted by WL_POINTER_EVT_LEAVE clears cleanly with zero replay.
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_MOTION)
                            .u32(107)
                            .fixed(180.0)
                            .fixed(20.0),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_BUTTON)
                            .u32(15)
                            .u32(108)
                            .u32(WL_POINTER_BTN_LEFT)
                            .u32(WL_POINTER_BTN_PRESSED),
                    )
                    .unwrap();
                srv.conn
                    .queue(WlMsgBuilder::new(ptr, WL_POINTER_EVT_LEAVE).u32(16).u32(surf))
                    .unwrap();
                let _ = srv.conn.flush();
                injected = true;
            }
            thread::sleep(Duration::from_millis(5));
        }
        srv
    });

    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(cli_fd), None, true).unwrap();
    client.set_hid_edge_resize(true);
    let meta = WindowMeta {
        wid: 96,
        pid: 10,
        title: "Finder".to_string(),
        app_id: "Finder".to_string(),
        x: 500,
        y: 185,
        width: 600,
        height: 400,
        scale_120: 120,
        layer: 0,
        parent_wid: None,
        role: WindowRoleKind::Toplevel,
        resizable: true,
        corner_radii: CornerRadii::uniform(22),
        layout_generation: 0,
        has_translucent_glass: false,
        crop_rect_px: None,
        min_width: 80,
        min_height: 80,
        body_rect: None,
        shadow_insets: ShadowInsets::default(),
        drag_rects: vec![Rect::new(0, 0, 600, 56)],
        exclude_rects: vec![Rect::new(0, 0, 78, 28)],
    };
    client.sync_window_list(0, &[meta]).unwrap();
    client
        .wait_for_window_configured(WindowKey::new(0, 96), Duration::from_secs(2))
        .unwrap();

    let mut actions = Vec::new();
    for _ in 0..80 {
        let _ = client.pump_nonblocking().unwrap();
        actions.extend(client.take_actions());
        if client.local_moves_triggered() >= 1
            && actions.iter().any(|a| {
                matches!(
                    a,
                    HostAction::Input { event, .. }
                    if event.kind == INPUT_KIND_PTR_MOVE && event.a == 180 && event.b == 20
                )
            })
        {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    // Give leave event one more pump.
    for _ in 0..10 {
        let _ = client.pump_nonblocking().unwrap();
        actions.extend(client.take_actions());
        thread::sleep(Duration::from_millis(5));
    }

    assert_eq!(client.local_moves_triggered(), 1);
    let btns: Vec<(i32, i32, i32)> = actions
        .iter()
        .filter_map(|a| match a {
            HostAction::Input { event, .. } if event.kind == INPUT_KIND_PTR_BTN => {
                Some((event.a, event.b, event.d))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        btns,
        vec![(20, 14, 1), (20, 14, 0)],
        "only the <5px traffic-light click must replay to guest; >=5px gap drag and LEAVE-aborted press must send zero buttons"
    );
    // Jitter motion (23, 14) while PendingMove must NOT have been sent to guest.
    assert!(
        !actions.iter().any(|a| matches!(
            a,
            HostAction::Input { event, .. }
            if event.kind == INPUT_KIND_PTR_MOVE && event.a == 23 && event.b == 14
        )),
        "PTR_MOVE must be suppressed while PendingMove owns BTN_LEFT"
    );
    client.flush().unwrap();
    drop(client);

    let srv = server_thread.join().unwrap();
    let tl_id = srv.toplevels[0];
    let move_serials: Vec<u32> = srv
        .recorded_reqs
        .iter()
        .filter(|m| m.object_id == tl_id && m.opcode == XDG_TOPLEVEL_REQ_MOVE && m.args.len() >= 8)
        .map(|m| u32::from_ne_bytes(m.args[4..8].try_into().unwrap()))
        .collect();
    assert_eq!(
        move_serials,
        vec![13],
        "xdg_toplevel.move must fire once using the stored BTN_LEFT press serial"
    );
}

#[test]
fn active_guest_grab_latches_origin_across_window_list_moves_without_feedback_loop() {
    let (cli_fd, srv_fd) = test_socketpair().unwrap();
    let server_thread = thread::spawn(move || {
        let mut srv = MockCompositor::new(srv_fd);
        let mut sent_press = false;
        let mut sent_motion = false;
        for _ in 0..140 {
            srv.step_all();
            if !sent_press && !srv.surfaces.is_empty() && srv.pointer_id != 0 {
                let surf = srv.surfaces[0];
                let ptr = srv.pointer_id;
                // Press in window body (200, 150), non-resize guest-owned grab.
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_ENTER)
                            .u32(1)
                            .u32(surf)
                            .fixed(200.0)
                            .fixed(150.0),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_BUTTON)
                            .u32(2)
                            .u32(10)
                            .u32(WL_POINTER_BTN_LEFT)
                            .u32(WL_POINTER_BTN_PRESSED),
                    )
                    .unwrap();
                let _ = srv.conn.flush();
                sent_press = true;
            } else if sent_press && !sent_motion {
                thread::sleep(Duration::from_millis(60));
                let ptr = srv.pointer_id;
                // Move pointer +10, +5 while guest window shifted +50, +20 in WINDOW_LIST.
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_MOTION)
                            .u32(11)
                            .fixed(210.0)
                            .fixed(155.0),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_BUTTON)
                            .u32(3)
                            .u32(12)
                            .u32(WL_POINTER_BTN_LEFT)
                            .u32(0),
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
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(cli_fd), None, true).unwrap();
    let mut meta = WindowMeta {
        wid: 97,
        pid: 10,
        title: "GrabLatch".to_string(),
        app_id: "sh.kido.test".to_string(),
        x: 500,
        y: 185,
        width: 600,
        height: 400,
        scale_120: 120,
        layer: 0,
        parent_wid: None,
        role: WindowRoleKind::Toplevel,
        resizable: true,
        corner_radii: CornerRadii::uniform(16),
        layout_generation: 0,
        has_translucent_glass: false,
        crop_rect_px: None,
        min_width: 80,
        min_height: 80,
        body_rect: None,
        shadow_insets: ShadowInsets::default(),
        drag_rects: vec![Rect::new(0, 0, 600, 28)],
        exclude_rects: Vec::new(),
    };
    client
        .sync_window_list(0, std::slice::from_ref(&meta))
        .unwrap();
    client
        .wait_for_window_configured(WindowKey::new(0, 97), Duration::from_secs(2))
        .unwrap();

    // Wait for initial guest press at (200, 150) -> latched anchor_guest = (700, 335).
    let mut actions = Vec::new();
    for _ in 0..40 {
        let _ = client.pump_nonblocking().unwrap();
        actions.extend(client.take_actions());
        if actions.iter().any(|a| {
            matches!(
                a,
                HostAction::Input { event, .. } if event.kind == INPUT_KIND_PTR_BTN && event.d == 1
            )
        }) {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }

    // Shift guest window origin by (+50, +20) to (550, 205) mid-drag.
    meta.x = 550;
    meta.y = 205;
    client.sync_window_list(0, &[meta]).unwrap();

    // Motion (+10, +5) targets guest (710, 340). Relative to shifted (550, 205),
    // body coords MUST be (160, 135) so (550 + 160, 205 + 135) == (710, 340), zero runaway!
    for _ in 0..60 {
        let _ = client.pump_nonblocking().unwrap();
        actions.extend(client.take_actions());
        if actions.iter().any(|a| {
            matches!(
                a,
                HostAction::Input { event, .. } if event.kind == INPUT_KIND_PTR_BTN && event.d == 0
            )
        }) {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }

    assert!(
        actions.iter().any(|a| matches!(
            a,
            HostAction::Input { event, .. }
            if event.kind == INPUT_KIND_PTR_MOVE && event.a == 160 && event.b == 135
        )),
        "guest grab motion must compensate for WINDOW_LIST origin shift: {actions:?}"
    );
    assert!(
        actions.iter().any(|a| matches!(
            a,
            HostAction::Input { event, .. }
            if event.kind == INPUT_KIND_PTR_BTN && event.a == 160 && event.b == 135 && event.d == 0
        )),
        "guest grab release must use latched anchor coordinates"
    );
    drop(client);
    let _ = server_thread.join().unwrap();
}

#[test]
fn same_pid_modal_occlusion_suppresses_older_window_and_restores_on_close() {
    let (cli_fd, srv_fd) = test_socketpair().unwrap();
    let server_thread = thread::spawn(move || {
        let mut srv = MockCompositor::new(srv_fd);
        for _ in 0..100 {
            srv.step_all();
            thread::sleep(Duration::from_millis(5));
        }
        srv
    });

    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(cli_fd), None, true).unwrap();
    let install_dialog = WindowMeta {
        wid: 50,
        pid: 812,
        title: "Install Command Line Tools".to_string(),
        app_id: "Install".to_string(),
        x: 750,
        y: 440,
        width: 420,
        height: 190,
        scale_120: 120,
        layer: 0,
        parent_wid: None,
        role: WindowRoleKind::Toplevel,
        resizable: false,
        corner_radii: CornerRadii::uniform(16),
        layout_generation: 0,
        has_translucent_glass: false,
        crop_rect_px: None,
        min_width: 80,
        min_height: 80,
        body_rect: None,
        shadow_insets: ShadowInsets::default(),
        drag_rects: Vec::new(),
        exclude_rects: Vec::new(),
    };
    let other_pid_win = WindowMeta {
        wid: 60,
        pid: 900,
        title: "Terminal".to_string(),
        app_id: "Terminal".to_string(),
        x: 700,
        y: 350,
        width: 560,
        height: 440,
        ..install_dialog.clone()
    };

    // 1) Older Install dialog + overlapping window from a DIFFERENT PID: neither occluded.
    client
        .sync_window_list(0, &[install_dialog.clone(), other_pid_win.clone()])
        .unwrap();
    let k_install = WindowKey::new(0, 50);
    let k_other = WindowKey::new(0, 60);
    client
        .wait_for_window_configured(k_install, Duration::from_secs(2))
        .unwrap();
    client
        .wait_for_window_configured(k_other, Duration::from_secs(2))
        .unwrap();
    assert!(!client.window(k_install).unwrap().vmm_native_occluded);
    assert!(!client.window(k_other).unwrap().vmm_native_occluded);

    // 2) Newer same-PID License Agreement modal sheet covers 100% of Install dialog:
    //    Install dialog becomes occluded (skipped by vmm_native_ready), modal stays active.
    let agreement_modal = WindowMeta {
        wid: 55,
        pid: 812,
        title: "License Agreement".to_string(),
        app_id: "Install".to_string(),
        x: 680,
        y: 320,
        width: 560,
        height: 440,
        ..install_dialog.clone()
    };
    client
        .sync_window_list(
            0,
            &[
                agreement_modal.clone(),
                install_dialog.clone(),
                other_pid_win.clone(),
            ],
        )
        .unwrap();
    let k_modal = WindowKey::new(0, 55);
    client
        .wait_for_window_configured(k_modal, Duration::from_secs(2))
        .unwrap();
    let now = Instant::now();
    assert!(client.window(k_install).unwrap().vmm_native_occluded);
    assert!(!client.window(k_install).unwrap().vmm_native_ready(now, 1));
    assert!(!client.window(k_modal).unwrap().vmm_native_occluded);
    assert!(client.window(k_modal).unwrap().vmm_native_ready(now, 1));
    // Older larger same-PID window must NOT occlude a newer smaller child sheet.
    let small_sheet = WindowMeta {
        wid: 56,
        pid: 812,
        title: "Confirm".to_string(),
        app_id: "Install".to_string(),
        x: 780,
        y: 420,
        width: 240,
        height: 120,
        ..install_dialog.clone()
    };
    client
        .sync_window_list(
            0,
            &[
                small_sheet,
                agreement_modal,
                install_dialog.clone(),
                other_pid_win.clone(),
            ],
        )
        .unwrap();
    let k_small = WindowKey::new(0, 56);
    client
        .wait_for_window_configured(k_small, Duration::from_secs(2))
        .unwrap();
    assert!(
        !client.window(k_small).unwrap().vmm_native_occluded,
        "older larger window must never occlude a newer smaller modal"
    );

    // 3) Raising the older Install dialog in live z-order (putting it BEFORE Agreement in WINDOW_LIST)
    //    must immediately un-occlude it even while Agreement remains open.
    let agreement_back = WindowMeta {
        wid: 55,
        pid: 812,
        title: "License Agreement".to_string(),
        app_id: "Install".to_string(),
        x: 680,
        y: 320,
        width: 560,
        height: 440,
        ..install_dialog.clone()
    };
    client.window_mut(k_install).unwrap().vmm_native_dirty = false;
    client
        .sync_window_list(0, &[install_dialog.clone(), agreement_back, other_pid_win.clone()])
        .unwrap();
    assert!(!client.window(k_install).unwrap().vmm_native_occluded);
    assert!(client.window(k_install).unwrap().vmm_native_dirty);
    assert!(client.window(k_install).unwrap().vmm_native_ready(Instant::now(), 2));

    // 4) Closing the modal leaves Install cleanly un-occluded.
    client
        .sync_window_list(0, &[install_dialog, other_pid_win])
        .unwrap();
    assert!(!client.window(k_install).unwrap().vmm_native_occluded);
    assert!(client.window(k_install).unwrap().vmm_native_ready(Instant::now(), 3));

    drop(client);
    let _ = server_thread.join().unwrap();
}

#[test]
fn move_promotion_restores_cursor_parks_guest_and_enter_clears_stale_local_owner() {
    let (cli_fd, srv_fd) = test_socketpair().unwrap();
    let server_thread = thread::spawn(move || {
        let mut srv = MockCompositor::new(srv_fd);
        let mut injected = false;
        for _ in 0..140 {
            srv.step_all();
            if !injected && !srv.surfaces.is_empty() && srv.pointer_id != 0 {
                let surf = srv.surfaces[0];
                let ptr = srv.pointer_id;
                // 1) Enter titlebar (200, 20) -> hides Linux cursor in vmm_input_mode.
                // 2) Press + drag >= 5px -> promotes to xdg_toplevel.move, MUST restore Linux
                //    default cursor AND park guest pointer at (0, 0).
                // 3) Compositor consumes BTN_LEFT release internally (no release/leave sent) and
                //    later sends fresh WL_POINTER_EVT_ENTER + MOTION(250, 250): stale Local owner
                //    MUST be cleared on enter so guest PTR_MOVE(250, 250) is NOT blocked!
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_ENTER)
                            .u32(20)
                            .u32(surf)
                            .fixed(200.0)
                            .fixed(20.0),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_BUTTON)
                            .u32(21)
                            .u32(100)
                            .u32(WL_POINTER_BTN_LEFT)
                            .u32(WL_POINTER_BTN_PRESSED),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_MOTION)
                            .u32(101)
                            .fixed(212.0)
                            .fixed(20.0),
                    )
                    .unwrap();
                // Fresh enter without prior leave or button release.
                srv.conn
                    .queue(
                        WlMsgBuilder::new(ptr, WL_POINTER_EVT_ENTER)
                            .u32(22)
                            .u32(surf)
                            .fixed(240.0)
                            .fixed(240.0),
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
                injected = true;
            }
            thread::sleep(Duration::from_millis(5));
        }
        srv
    });

    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(cli_fd), None, true).unwrap();
    client.set_vmm_input_mode(true);
    client.set_hid_edge_resize(true);
    let meta = WindowMeta {
        wid: 98,
        pid: 10,
        title: "MoveCursor".to_string(),
        app_id: "Finder".to_string(),
        x: 500,
        y: 185,
        width: 600,
        height: 400,
        scale_120: 120,
        layer: 0,
        parent_wid: None,
        role: WindowRoleKind::Toplevel,
        resizable: true,
        corner_radii: CornerRadii::uniform(22),
        layout_generation: 0,
        has_translucent_glass: false,
        crop_rect_px: None,
        min_width: 80,
        min_height: 80,
        body_rect: None,
        shadow_insets: ShadowInsets::default(),
        drag_rects: vec![Rect::new(0, 0, 600, 56)],
        exclude_rects: vec![Rect::new(0, 0, 78, 28)],
    };
    client.sync_window_list(0, &[meta]).unwrap();
    client
        .wait_for_window_configured(WindowKey::new(0, 98), Duration::from_secs(2))
        .unwrap();

    let mut actions = Vec::new();
    for _ in 0..80 {
        let _ = client.pump_nonblocking().unwrap();
        actions.extend(client.take_actions());
        if actions.iter().any(|a| {
            matches!(
                a,
                HostAction::Input { event, .. }
                if event.kind == INPUT_KIND_PTR_MOVE && event.a == 250 && event.b == 250
            )
        }) {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    client.flush().unwrap();
    assert_eq!(client.local_moves_triggered(), 1);
    assert!(
        actions.iter().any(|a| matches!(a, HostAction::ParkGuestPointer)),
        "promoting PendingMove to xdg_toplevel.move must park guest pointer at (0, 0)"
    );
    assert!(
        actions.iter().any(|a| matches!(
            a,
            HostAction::Input { event, .. }
            if event.kind == INPUT_KIND_PTR_MOVE && event.a == 250 && event.b == 250
        )),
        "fresh WL_POINTER_EVT_ENTER must clear stale Local owner so subsequent guest hover works"
    );
    drop(client);

    let srv = server_thread.join().unwrap();
    let set_cursors: Vec<(u32, u32)> = srv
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
    // Serial 20: hide on enter (0), restore visible SHM arrow (!= 0) on move promotion;
    // Serial 22: hide on fresh enter (0).
    assert_eq!(set_cursors.len(), 3, "unexpected set_cursor sequence: {set_cursors:?}");
    assert_eq!(set_cursors[0], (20, 0));
    assert_eq!(set_cursors[1].0, 20);
    assert_ne!(set_cursors[1].1, 0);
    assert_eq!(set_cursors[2], (22, 0));
}
