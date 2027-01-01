use super::prelude::*;
use super::{make_temp_fd, MockCompositor};

#[test]
fn wayland_multi_window_popup_configure_input_region_and_local_move_resize() {
    let (client_fd, server_fd) = test_socketpair().unwrap();

    let server_thread = thread::spawn(move || {
        let mut srv = MockCompositor::new(server_fd);
        for _ in 0..80 {
            srv.step_all();
            if srv.toplevels.len() == 1 && srv.popups.len() == 1 {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }

        // Inject pointer enter on toplevel surface, click on draggable titlebar,
        // click on bottom-right resize corner, and click on excluded close button.
        let tl_surf = srv.surfaces[0];
        let ptr_id = srv.pointer_id;
        assert_ne!(ptr_id, 0);

        // 1) Pointer enters at draggable titlebar glass (160, 35) -> expects xdg_toplevel.move
        srv.conn
            .queue(
                WlMsgBuilder::new(ptr_id, WL_POINTER_EVT_ENTER)
                    .u32(10)
                    .u32(tl_surf)
                    .fixed(160.0)
                    .fixed(35.0),
            )
            .unwrap();
        srv.conn
            .queue(
                WlMsgBuilder::new(ptr_id, WL_POINTER_EVT_BUTTON)
                    .u32(11)
                    .u32(100)
                    .u32(WL_POINTER_BTN_LEFT)
                    .u32(WL_POINTER_BTN_PRESSED),
            )
            .unwrap();
        // 2) Move to bottom-right resize corner (821, 613) -> expects xdg_toplevel.resize(10)
        srv.conn
            .queue(
                WlMsgBuilder::new(ptr_id, WL_POINTER_EVT_MOTION)
                    .u32(101)
                    .fixed(821.0)
                    .fixed(613.0),
            )
            .unwrap();
        srv.conn
            .queue(
                WlMsgBuilder::new(ptr_id, WL_POINTER_EVT_BUTTON)
                    .u32(12)
                    .u32(102)
                    .u32(WL_POINTER_BTN_LEFT)
                    .u32(WL_POINTER_BTN_PRESSED),
            )
            .unwrap();
        // 3) Move to excluded close traffic light (44, 36) -> forwards PTR_BTN to guest
        srv.conn
            .queue(
                WlMsgBuilder::new(ptr_id, WL_POINTER_EVT_MOTION)
                    .u32(103)
                    .fixed(44.0)
                    .fixed(36.0),
            )
            .unwrap();
        srv.conn
            .queue(
                WlMsgBuilder::new(ptr_id, WL_POINTER_EVT_BUTTON)
                    .u32(13)
                    .u32(104)
                    .u32(WL_POINTER_BTN_LEFT)
                    .u32(WL_POINTER_BTN_PRESSED),
            )
            .unwrap();
        let _ = srv.conn.flush();

        // Keep serving until client finishes teardown.
        for _ in 0..80 {
            srv.step_all();
            thread::sleep(Duration::from_millis(5));
        }
        srv
    });

    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(client_fd), None, true)
            .expect("Wayland init");
    let sum = client.summary();
    assert!(sum.dmabuf_ar24_linear_supported);
    assert_eq!(sum.linux_dmabuf_version, Some(5));

    let parent_meta = WindowMeta {
        wid: 1,
        pid: 100,
        title: "Main Window".to_string(),
        app_id: "sh.kido.test".to_string(),
        x: 50,
        y: 50,
        width: 848,
        height: 644,
        scale_120: 120,
        layer: 0,
        parent_wid: None,
        role: WindowRoleKind::Toplevel,
        resizable: true,
        corner_radii: CornerRadii::uniform(22),
        layout_generation: 0,
        has_translucent_glass: true,
        crop_rect_px: None,
        min_width: 300,
        min_height: 200,
        body_rect: None,
        shadow_insets: ShadowInsets {
            left: 24,
            top: 16,
            right: 24,
            bottom: 28,
        },
        drag_rects: vec![Rect::new(24, 16, 800, 44)],
        exclude_rects: vec![Rect::new(38, 30, 16, 16)],
    };
    let popup_meta = WindowMeta {
        wid: 2,
        pid: 100,
        title: "Menu".to_string(),
        app_id: "sh.kido.test".to_string(),
        x: 90,
        y: 98,
        width: 200,
        height: 140,
        scale_120: 120,
        layer: 101,
        parent_wid: Some(1),
        role: WindowRoleKind::PopupSubsurface,
        resizable: false,
        corner_radii: CornerRadii::uniform(8),
        layout_generation: 0,
        has_translucent_glass: true,
        crop_rect_px: None,
        min_width: 0,
        min_height: 0,
        body_rect: None,
        shadow_insets: ShadowInsets::default(),
        drag_rects: Vec::new(),
        exclude_rects: Vec::new(),
    };

    client.sync_window_list(0, &[parent_meta, popup_meta]).unwrap();
    client
        .wait_for_window_configured(WindowKey::new(0, 1), Duration::from_secs(2))
        .unwrap();
    // Popup stays deferred until parent transitions to Mapped (first buffer commit).
    assert_eq!(client.window_count(), 1);
    let dummy_bgra = vec![0u8; 848 * 644 * 4];
    let backend = client
        .present_cpu_bgra(WindowKey::new(0, 1), 848, 644, &dummy_bgra, 848 * 4)
        .unwrap();
    assert_eq!(backend, Some("wl-shm-ar24"));
    client
        .wait_for_window_configured(WindowKey::new(0, 2), Duration::from_secs(2))
        .unwrap();
    assert_eq!(client.window_count(), 2);

    // Wait for mock compositor pointer events to arrive and be handled.
    for _ in 0..40 {
        let _ = client.pump_nonblocking().unwrap();
        if client.local_moves_triggered() >= 1 && client.local_resizes_triggered() >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }

    assert_eq!(client.local_moves_triggered(), 1);
    assert_eq!(client.local_resizes_triggered(), 1);
    let actions = client.take_actions();
    // Surface click (44, 36) minus shadow body offset (24, 16) -> body-relative (20, 20).
    let forwarded_btn = actions.iter().any(|a| {
        matches!(
            a,
            HostAction::Input { event, .. }
            if event.kind == INPUT_KIND_PTR_BTN && event.a == 20 && event.b == 20
        )
    });
    assert!(forwarded_btn, "excluded close button must forward body-relative PTR_BTN to guest");

    // Destroying parent must automatically destroy child popup first.
    client.destroy_window(WindowKey::new(0, 1)).unwrap();
    assert_eq!(client.window_count(), 0);
    client.flush().unwrap();
    drop(client);

    let srv = server_thread.join().unwrap();

    // Verify ZERO set_opaque_region requests on transparent AR24 surfaces.
    let opaque_calls = srv
        .recorded_reqs
        .iter()
        .filter(|m| {
            srv.surfaces.contains(&m.object_id) && m.opcode == WL_SURFACE_REQ_SET_OPAQUE_REGION
        })
        .count();
    assert_eq!(opaque_calls, 0);

    // Verify set_input_region was invoked on surfaces.
    let input_region_calls = srv
        .recorded_reqs
        .iter()
        .filter(|m| {
            srv.surfaces.contains(&m.object_id) && m.opcode == WL_SURFACE_REQ_SET_INPUT_REGION
        })
        .count();
    assert!(input_region_calls >= 2);

    // Verify xdg_toplevel.move and xdg_toplevel.resize(BOTTOM_RIGHT=10) were sent.
    let tl_id = srv.toplevels[0];
    assert!(srv
        .recorded_reqs
        .iter()
        .any(|m| m.object_id == tl_id && m.opcode == XDG_TOPLEVEL_REQ_MOVE));
    assert!(srv.recorded_reqs.iter().any(|m| {
        if m.object_id == tl_id && m.opcode == XDG_TOPLEVEL_REQ_RESIZE && m.args.len() >= 12 {
            let edges = u32::from_ne_bytes(m.args[8..12].try_into().unwrap());
            edges == XDG_RESIZE_EDGE_BOTTOM_RIGHT
        } else {
            false
        }
    }));

    // Verify popup destroy happened BEFORE parent toplevel destroy.
    let pop_id = srv.popups[0];
    let pop_destroy_idx = srv
        .recorded_reqs
        .iter()
        .position(|m| m.object_id == pop_id && m.opcode == XDG_POPUP_REQ_DESTROY)
        .expect("popup destroy sent");
    let tl_destroy_idx = srv
        .recorded_reqs
        .iter()
        .position(|m| m.object_id == tl_id && m.opcode == XDG_TOPLEVEL_REQ_DESTROY)
        .expect("toplevel destroy sent");
    assert!(
        pop_destroy_idx < tl_destroy_idx,
        "xdg_popup must be destroyed before parent xdg_toplevel"
    );
}


#[test]
fn wayland_keyboard_scroll_close_resize_popup_done_and_shm_commit() {
    let (client_fd, server_fd) = test_socketpair().unwrap();

    let server_thread = thread::spawn(move || {
        let mut srv = MockCompositor::new(server_fd);
        let mut keyboard_id: u32 = 0;
        let mut sent_input_events = false;
        let mut released_buffers = 0usize;

        for _ in 0..160 {
            srv.step_all();
            for m in &srv.recorded_reqs {
                if m.object_id == srv.seat_id
                    && m.opcode == WL_SEAT_REQ_GET_KEYBOARD
                    && m.args.len() >= 4
                {
                    keyboard_id = u32::from_ne_bytes(m.args[0..4].try_into().unwrap());
                }
                if m.opcode == WL_SURFACE_REQ_ATTACH
                    && srv.surfaces.contains(&m.object_id)
                    && m.args.len() >= 4
                    && released_buffers == 0
                {
                    let buf_id = u32::from_ne_bytes(m.args[0..4].try_into().unwrap());
                    if buf_id != 0 {
                        srv.conn
                            .queue(WlMsgBuilder::new(buf_id, WL_BUFFER_EVT_RELEASE))
                            .unwrap();
                        released_buffers += 1;
                    }
                }
            }

            if !sent_input_events
                && srv.toplevels.len() == 1
                && srv.popups.len() == 1
                && srv.pointer_id != 0
                && keyboard_id != 0
            {
                let tl_surf = srv.surfaces[0];
                let tl_id = srv.toplevels[0];
                let pop_id = srv.popups[0];
                let tl_xdg = srv.xdg_surfaces[0];

                // Keymap FD (must be drained cleanly without desync), enter, modifiers, key, leave.
                let km_fd = make_temp_fd(b"xkb_keymap{}");
                srv.conn
                    .queue(
                        WlMsgBuilder::new(keyboard_id, WL_KEYBOARD_EVT_KEYMAP)
                            .u32(1)
                            .fd(km_fd.as_raw_fd())
                            .u32(12),
                    )
                    .unwrap();
                drop(km_fd);
                srv.conn
                    .queue(
                        WlMsgBuilder::new(keyboard_id, WL_KEYBOARD_EVT_ENTER)
                            .u32(20)
                            .u32(tl_surf)
                            .array(&[]),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(keyboard_id, WL_KEYBOARD_EVT_MODIFIERS)
                            .u32(21)
                            .u32(0x04)
                            .u32(0)
                            .u32(0x02)
                            .u32(0),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(keyboard_id, WL_KEYBOARD_EVT_KEY)
                            .u32(22)
                            .u32(300)
                            .u32(30)
                            .u32(1),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(keyboard_id, WL_KEYBOARD_EVT_LEAVE)
                            .u32(23)
                            .u32(tl_surf),
                    )
                    .unwrap();

                // Pointer enter + scroll axis_value120 + frame.
                srv.conn
                    .queue(
                        WlMsgBuilder::new(srv.pointer_id, WL_POINTER_EVT_ENTER)
                            .u32(24)
                            .u32(tl_surf)
                            .fixed(120.0)
                            .fixed(180.0),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(srv.pointer_id, WL_POINTER_EVT_AXIS_VALUE120)
                            .u32(WL_POINTER_AXIS_VERTICAL)
                            .i32(-120),
                    )
                    .unwrap();
                srv.conn
                    .queue(WlMsgBuilder::new(srv.pointer_id, WL_POINTER_EVT_FRAME))
                    .unwrap();

                // Toplevel resize configure + close, plus popup_done dismissal.
                srv.conn
                    .queue(
                        WlMsgBuilder::new(tl_id, XDG_TOPLEVEL_EVT_CONFIGURE)
                            .i32(720)
                            .i32(500)
                            .array(&XDG_TOPLEVEL_STATE_ACTIVATED.to_ne_bytes()),
                    )
                    .unwrap();
                srv.conn
                    .queue(WlMsgBuilder::new(tl_xdg, XDG_SURFACE_EVT_CONFIGURE).u32(99))
                    .unwrap();
                srv.conn
                    .queue(WlMsgBuilder::new(pop_id, XDG_POPUP_EVT_POPUP_DONE))
                    .unwrap();
                srv.conn
                    .queue(WlMsgBuilder::new(tl_id, XDG_TOPLEVEL_EVT_CLOSE))
                    .unwrap();
                let _ = srv.conn.flush();
                sent_input_events = true;
            }
            thread::sleep(Duration::from_millis(5));
        }
    });

    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(client_fd), None, true)
            .unwrap();

    let layout = DemoWindowLayout::new(320, 220);
    let mut main_meta = layout.to_window_meta(10);
    main_meta.x = 50;
    main_meta.y = 50;
    let popup_meta = WindowMeta {
        wid: 11,
        pid: 1,
        title: "Tooltip".to_string(),
        app_id: "sh.kido.test".to_string(),
        x: 80,
        y: 80,
        width: 160,
        height: 80,
        scale_120: 120,
        layer: 103,
        parent_wid: Some(10),
        role: WindowRoleKind::PopupSubsurface,
        resizable: false,
        corner_radii: CornerRadii::uniform(6),
        layout_generation: 0,
        has_translucent_glass: true,
        crop_rect_px: None,
        min_width: 0,
        min_height: 0,
        body_rect: None,
        shadow_insets: ShadowInsets::default(),
        drag_rects: Vec::new(),
        exclude_rects: Vec::new(),
    };
    client.sync_window_list(1, &[main_meta, popup_meta]).unwrap();
    let main_key = WindowKey::new(1, 10);
    let popup_key = WindowKey::new(1, 11);
    client
        .wait_for_window_configured(main_key, Duration::from_secs(2))
        .unwrap();

    // Commit a CPU BGRA frame via wl_shm fallback; mapping parent promotes popup.
    let bgra = render_demo_glass_bgra(&layout, 0.25);
    let backend = client
        .present_cpu_bgra(
            main_key,
            layout.surface_width,
            layout.surface_height,
            &bgra,
            (layout.surface_width as usize) * 4,
        )
        .unwrap();
    assert_eq!(backend, Some("wl-shm-ar24"));
    assert_eq!(
        client.window(main_key).unwrap().state,
        WindowSurfaceState::Mapped
    );
    client
        .wait_for_window_configured(popup_key, Duration::from_secs(2))
        .unwrap();

    let mut all_actions = Vec::new();
    for _ in 0..80 {
        let _ = client.pump_nonblocking().unwrap();
        all_actions.extend(client.take_actions());
        let saw_close = all_actions
            .iter()
            .any(|a| matches!(a, HostAction::WindowCloseRequested(k) if *k == main_key));
        let saw_popup_done = all_actions
            .iter()
            .any(|a| matches!(a, HostAction::PopupDismissed(k) if *k == popup_key));
        if saw_close && saw_popup_done {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }

    assert!(client.window(popup_key).is_none(), "popup_done must destroy popup");
    assert!(all_actions.iter().any(|a| matches!(
        a,
        HostAction::Input { vm_id: 1, event } if event.kind == INPUT_KIND_FOCUS && event.a == 1
    )));
    assert!(all_actions.iter().any(|a| matches!(
        a,
        HostAction::Input { vm_id: 1, event }
        if event.kind == INPUT_KIND_KEY && event.a == 30 && event.b == 1 && event.c == 0x04 && event.d == 0x02
    )));
    // Keyboard leave synthesizes key-up for held key 30 before FOCUS(0).
    assert!(all_actions.iter().any(|a| matches!(
        a,
        HostAction::Input { vm_id: 1, event }
        if event.kind == INPUT_KIND_KEY && event.a == 30 && event.b == 0 && event.c == 0
    )));
    assert!(all_actions.iter().any(|a| matches!(
        a,
        HostAction::Input { vm_id: 1, event } if event.kind == INPUT_KIND_FOCUS && event.a == 0
    )));
    // Normalized Wayland scroll: axis_value120 = -120 -> -36 logical px (preserving Wayland sign).
    assert!(all_actions.iter().any(|a| matches!(
        a,
        HostAction::Input { vm_id: 1, event } if event.kind == INPUT_KIND_SCROLL && event.d == -36
    )));
    // Toplevel configure (720x500 body) emits resize AND records requested_size (768x544 surface)
    // without mutating logical_width / logical_height until the guest confirms via WINDOW_LIST.
    assert!(all_actions.iter().any(|a| matches!(
        a,
        HostAction::Input { vm_id: 1, event } if event.kind == INPUT_KIND_RESIZE && event.a == 720 && event.b == 500
    )));
    let main_after = client.window(main_key).unwrap();
    assert_eq!(main_after.requested_size, Some((720 + 48, 500 + 44)));
    assert_eq!(main_after.logical_width, 320 + 48);
    assert_eq!(main_after.logical_height, 220 + 44);
    // popup_done sends KEY_ESC press + release to parent wid 10.
    assert!(all_actions.iter().any(|a| matches!(
        a,
        HostAction::Input { vm_id: 1, event } if event.wid == 10 && event.kind == INPUT_KIND_KEY && event.a == 1 && event.b == 1
    )));
    assert!(all_actions.iter().any(|a| matches!(
        a,
        HostAction::Input { vm_id: 1, event } if event.wid == 10 && event.kind == INPUT_KIND_KEY && event.a == 1 && event.b == 0
    )));
    assert!(all_actions.iter().any(|a| matches!(
        a,
        HostAction::Input { vm_id: 1, event } if event.kind == INPUT_KIND_CLOSE && event.wid == 10
    )));

    // Multi-VM namespacing: VM 2 with same wid=10 coexists independently of VM 1 wid=10.
    let vm2_meta = DemoWindowLayout::new(300, 200).to_window_meta(10);
    client.sync_window_list(2, &[vm2_meta]).unwrap();
    assert!(client.window(WindowKey::new(1, 10)).is_some());
    assert!(client.window(WindowKey::new(2, 10)).is_some());
    assert_eq!(client.window_count(), 2);

    // Pre-configure FRAME_READY on VM 2 wid=10 defers cleanly without emitting ACK yet;
    // a second pre-configure frame supersedes the first and ACKs seq=1 cleanly.
    let mut dummy_vk_fds = [-1 as RawFd; 2];
    #[cfg(target_os = "linux")]
    let vk_sock_ty = libc::SOCK_SEQPACKET;
    #[cfg(not(target_os = "linux"))]
    let vk_sock_ty = libc::SOCK_DGRAM;
    assert_eq!(
        unsafe { libc::socketpair(libc::AF_UNIX, vk_sock_ty, 0, dummy_vk_fds.as_mut_ptr()) },
        0
    );
    let mut dummy_vk =
        VkSeamlessClient::from_fd(unsafe { OwnedFd::from_raw_fd(dummy_vk_fds[0]) });
    let _peer_vk = unsafe { OwnedFd::from_raw_fd(dummy_vk_fds[1]) };
    let make_frame = |seq: u32| FrameReadyPayload {
        wid: 10,
        seq,
        width: 348,
        height: 244,
        scale_120: 120,
        flags: FRAME_READY_FLAG_HAS_SHADOW,
        iosurface_token: [0x55; 16],
        crop_x: 0,
        crop_y: 0,
        crop_w: 0,
        crop_h: 0,
        reserved: 0,
    };
    client.present_guest_frame(2, make_frame(1), &mut dummy_vk).unwrap();
    assert!(client.take_frame_acks().is_empty());
    assert_eq!(client.window(WindowKey::new(2, 10)).unwrap().pending_frame.unwrap().seq, 1);

    client.present_guest_frame(2, make_frame(2), &mut dummy_vk).unwrap();
    let acks = client.take_frame_acks();
    assert_eq!(acks.len(), 1);
    assert_eq!(acks[0].seq, 1);
    assert_eq!(acks[0].status, 0);
    assert_eq!(client.window(WindowKey::new(2, 10)).unwrap().pending_frame.unwrap().seq, 2);

    client.destroy_all_windows().unwrap();
    assert_eq!(client.window_count(), 0);
    drop(client);
    server_thread.join().unwrap();
}

#[test]
fn wayland_xdg_wm_base_ping_triggers_pong_and_zero_errors() {
    let (client_fd, server_fd) = test_socketpair().unwrap();

    let server_thread = thread::spawn(move || {
        let mut srv = MockCompositor::new(server_fd);
        let mut ping_sent = false;
        let mut got_pong = false;
        for _ in 0..80 {
            srv.step_all();
            if !ping_sent && srv.wm_base_id != 0 {
                srv.conn
                    .queue(WlMsgBuilder::new(srv.wm_base_id, XDG_WM_BASE_EVT_PING).u32(0xCAFE_1234))
                    .unwrap();
                let _ = srv.conn.flush();
                ping_sent = true;
            }
            if srv.recorded_reqs.iter().any(|m| {
                m.object_id == srv.wm_base_id
                    && m.opcode == XDG_WM_BASE_REQ_PONG
                    && m.args == 0xCAFE_1234u32.to_ne_bytes()
            }) {
                got_pong = true;
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(got_pong, "client must reply to xdg_wm_base.ping with exact pong serial");
    });

    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(client_fd), None, true)
            .unwrap();
    for _ in 0..40 {
        let _ = client.pump_nonblocking().unwrap();
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(client.wl_error_count(), 0);
    drop(client);
    server_thread.join().unwrap();
}

