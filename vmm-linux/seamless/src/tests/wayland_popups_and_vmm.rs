use super::prelude::*;
use super::MockCompositor;

#[test]
fn seat_v4_flushes_scroll_immediately_without_pointer_frame() {
    let (client_fd, server_fd) = test_socketpair().unwrap();

    let server_thread = thread::spawn(move || {
        let mut conn = WlConnection::from_fd(server_fd);
        let mut reg_id = 0u32;
        let mut comp_id = 0u32;
        let mut seat_id = 0u32;
        let mut wm_id = 0u32;
        let mut ptr_id = 0u32;
        let mut surf_id = 0u32;
        let mut sent_scroll = false;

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
                                (2, IFACE_WL_SEAT, 4), // v4: NO wl_pointer.frame
                                (3, IFACE_XDG_WM_BASE, 4),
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
                        IFACE_WL_SEAT => {
                            seat_id = nid;
                            conn.queue(
                                WlMsgBuilder::new(seat_id, WL_SEAT_EVT_CAPABILITIES)
                                    .u32(WL_SEAT_CAP_POINTER),
                            )
                            .unwrap();
                        }
                        IFACE_XDG_WM_BASE => wm_id = nid,
                        _ => {}
                    }
                } else if msg.object_id == seat_id && msg.opcode == WL_SEAT_REQ_GET_POINTER {
                    ptr_id = r.u32().unwrap();
                } else if msg.object_id == comp_id && msg.opcode == WL_COMPOSITOR_REQ_CREATE_SURFACE
                {
                    surf_id = r.u32().unwrap();
                } else if msg.object_id == wm_id && msg.opcode == XDG_WM_BASE_REQ_GET_XDG_SURFACE {
                    let xid = r.u32().unwrap();
                    conn.queue(WlMsgBuilder::new(xid, XDG_SURFACE_EVT_CONFIGURE).u32(1))
                        .unwrap();
                }
            }
            if !sent_scroll && ptr_id != 0 && surf_id != 0 {
                conn.queue(
                    WlMsgBuilder::new(ptr_id, WL_POINTER_EVT_ENTER)
                        .u32(1)
                        .u32(surf_id)
                        .fixed(50.0)
                        .fixed(60.0),
                )
                .unwrap();
                // Send axis WITHOUT wl_pointer.frame (wl_seat v4).
                conn.queue(
                    WlMsgBuilder::new(ptr_id, WL_POINTER_EVT_AXIS)
                        .u32(10)
                        .u32(WL_POINTER_AXIS_VERTICAL)
                        .fixed(12.0),
                )
                .unwrap();
                sent_scroll = true;
            }
            let _ = conn.flush_nonblock();
            thread::sleep(Duration::from_millis(5));
        }
    });

    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(client_fd), None, true)
            .unwrap();
    let meta = DemoWindowLayout::new(300, 200).to_window_meta(1);
    client.sync_window_list(0, &[meta]).unwrap();
    let mut got_scroll = false;
    for _ in 0..50 {
        let _ = client.pump_nonblocking().unwrap();
        for a in client.take_actions() {
            if let HostAction::Input { event, .. } = a {
                if event.kind == INPUT_KIND_SCROLL && event.d == 12 {
                    got_scroll = true;
                }
            }
        }
        if got_scroll {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        got_scroll,
        "wl_seat v4 must flush axis scroll immediately without wl_pointer.frame"
    );
    drop(client);
    server_thread.join().unwrap();
}

#[test]
fn older_sibling_popup_removal_unwinds_newer_sibling_first_and_positioner_uses_body_size() {
    let (client_fd, server_fd) = test_socketpair().unwrap();

    let server_thread = thread::spawn(move || {
        let mut srv = MockCompositor::new(server_fd);
        for _ in 0..160 {
            srv.step_all();
            thread::sleep(Duration::from_millis(5));
        }
        srv
    });

    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(client_fd), None, true)
            .unwrap();
    let p_meta = DemoWindowLayout::new(400, 300).to_window_meta(1);
    client
        .sync_window_list(0, std::slice::from_ref(&p_meta))
        .unwrap();
    client
        .wait_for_window_configured(WindowKey::new(0, 1), Duration::from_secs(2))
        .unwrap();
    let p_bgra = vec![0u8; (p_meta.width * p_meta.height * 4) as usize];
    assert!(client
        .present_cpu_bgra(
            WindowKey::new(0, 1),
            p_meta.width,
            p_meta.height,
            &p_bgra,
            (p_meta.width as usize) * 4,
        )
        .unwrap()
        .is_some());

    // Sibling popup A (shadowed: surface 248x184, body 200x140) and sibling popup B.
    let pop_a = WindowMeta {
        wid: 2,
        pid: 1,
        title: "MenuA".to_string(),
        app_id: "sh.kido.test".to_string(),
        x: 130,
        y: 110,
        width: 248,
        height: 184,
        scale_120: 120,
        layer: 101,
        parent_wid: Some(1),
        role: WindowRoleKind::PopupSubsurface,
        resizable: false,
        corner_radii: CornerRadii::uniform(10),
        layout_generation: 0,
        has_translucent_glass: true,
        crop_rect_px: None,
        min_width: 0,
        min_height: 0,
        body_rect: None,
        shadow_insets: ShadowInsets {
            left: 24,
            top: 16,
            right: 24,
            bottom: 28,
        },
        drag_rects: Vec::new(),
        exclude_rects: Vec::new(),
    };
    let pop_b = WindowMeta {
        wid: 3,
        title: "MenuB".to_string(),
        shadow_insets: ShadowInsets::default(),
        width: 160,
        height: 90,
        ..pop_a.clone()
    };

    client
        .sync_window_list(0, &[p_meta.clone(), pop_a.clone()])
        .unwrap();
    client
        .wait_for_window_configured(WindowKey::new(0, 2), Duration::from_secs(2))
        .unwrap();
    client
        .sync_window_list(0, &[p_meta.clone(), pop_a, pop_b.clone()])
        .unwrap();
    client
        .wait_for_window_configured(WindowKey::new(0, 3), Duration::from_secs(2))
        .unwrap();

    // Remove older sibling A (wid=2) while newer sibling B (wid=3) survives:
    // B must unwind BEFORE A, then B must be recreated cleanly.
    client
        .sync_window_list(0, &[p_meta, pop_b])
        .unwrap();
    assert!(client.window(WindowKey::new(0, 2)).is_none());
    assert!(client.window(WindowKey::new(0, 3)).is_some());
    client
        .wait_for_window_configured(WindowKey::new(0, 3), Duration::from_secs(2))
        .unwrap();
    client.destroy_all_windows().unwrap();
    drop(client);

    let srv = server_thread.join().unwrap();
    assert!(srv.popups.len() >= 3);
    let pop_a_id = srv.popups[0];
    let pop_b_first_id = srv.popups[1];

    // Verify popup B destroyed before older sibling popup A.
    let destroy_b_idx = srv
        .recorded_reqs
        .iter()
        .position(|m| m.object_id == pop_b_first_id && m.opcode == XDG_POPUP_REQ_DESTROY)
        .expect("newer sibling popup B destroyed first");
    let destroy_a_idx = srv
        .recorded_reqs
        .iter()
        .position(|m| m.object_id == pop_a_id && m.opcode == XDG_POPUP_REQ_DESTROY)
        .expect("older sibling popup A destroyed second");
    assert!(
        destroy_b_idx < destroy_a_idx,
        "newer sibling popup must unwind before older sibling popup"
    );

    // Verify xdg_positioner.set_size for shadowed popup A used body_rect (200x140), not 248x184.
    let mut saw_body_size = false;
    let mut saw_padded_size = false;
    for m in &srv.recorded_reqs {
        if m.opcode == XDG_POSITIONER_REQ_SET_SIZE && m.args.len() == 8 {
            let w = i32::from_ne_bytes(m.args[0..4].try_into().unwrap());
            let h = i32::from_ne_bytes(m.args[4..8].try_into().unwrap());
            if w == 200 && h == 140 {
                saw_body_size = true;
            }
            if w == 248 && h == 184 {
                saw_padded_size = true;
            }
        }
    }
    assert!(saw_body_size, "positioner set_size must use popup body_rect");
    assert!(!saw_padded_size, "positioner set_size must not include shadow padding");
}

#[test]
fn buffer_scale_fallback_transitions_2x_back_to_1x_and_destroy_releases_held_keys() {
    let (client_fd, server_fd) = test_socketpair().unwrap();

    let server_thread = thread::spawn(move || {
        let mut srv = MockCompositor::new(server_fd);
        let mut kbd_id = 0u32;
        let mut sent_keys = false;
        for _ in 0..140 {
            srv.step_all();
            for m in &srv.recorded_reqs {
                if m.object_id == srv.seat_id
                    && m.opcode == WL_SEAT_REQ_GET_KEYBOARD
                    && m.args.len() >= 4
                {
                    kbd_id = u32::from_ne_bytes(m.args[0..4].try_into().unwrap());
                }
            }
            if !sent_keys && kbd_id != 0 && !srv.surfaces.is_empty() {
                let surf = srv.surfaces[0];
                srv.conn
                    .queue(
                        WlMsgBuilder::new(kbd_id, WL_KEYBOARD_EVT_ENTER)
                            .u32(1)
                            .u32(surf)
                            .array(&[]),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(kbd_id, WL_KEYBOARD_EVT_KEY)
                            .u32(2)
                            .u32(10)
                            .u32(125) // KEY_LEFTMETA
                            .u32(1),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(kbd_id, WL_KEYBOARD_EVT_KEY)
                            .u32(3)
                            .u32(11)
                            .u32(17) // KEY_W
                            .u32(1),
                    )
                    .unwrap();
                let _ = srv.conn.flush();
                sent_keys = true;
            }
            thread::sleep(Duration::from_millis(5));
        }
        srv
    });

    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(client_fd), None, true)
            .unwrap();
    let key = WindowKey::new(0, 1);
    let mut meta = WindowMeta {
        wid: 1,
        pid: 1,
        title: "HiDPI".to_string(),
        app_id: "sh.kido.test".to_string(),
        x: 0,
        y: 0,
        width: 100,
        height: 80,
        scale_120: 240,
        layer: 0,
        parent_wid: None,
        role: WindowRoleKind::Toplevel,
        resizable: true,
        corner_radii: CornerRadii::uniform(12),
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
    client
        .sync_window_list(0, std::slice::from_ref(&meta))
        .unwrap();
    client
        .wait_for_window_configured(key, Duration::from_secs(2))
        .unwrap();

    // Commit 2x even buffer (200x160 for 100x80 logical) -> set_buffer_scale(2).
    let buf_2x = vec![0u8; 200 * 160 * 4];
    assert!(client
        .present_cpu_bgra(key, 200, 160, &buf_2x, 200 * 4)
        .unwrap()
        .is_some());
    assert_eq!(client.window(key).unwrap().applied_buffer_scale, 2);

    // Transition back to 1x (100x80) -> must emit set_buffer_scale(1).
    meta.scale_120 = 120;
    client.sync_window_list(0, &[meta]).unwrap();
    let buf_1x = vec![0u8; 100 * 80 * 4];
    assert!(client
        .present_cpu_bgra(key, 100, 80, &buf_1x, 100 * 4)
        .unwrap()
        .is_some());
    assert_eq!(client.window(key).unwrap().applied_buffer_scale, 1);

    // Pump held key presses (125, 17), then destroy window BEFORE wl_keyboard.leave.
    let mut got_presses = 0usize;
    for _ in 0..40 {
        let _ = client.pump_nonblocking().unwrap();
        for a in client.take_actions() {
            if matches!(a, HostAction::Input { event, .. } if event.kind == INPUT_KIND_KEY && event.b == 1)
            {
                got_presses += 1;
            }
        }
        if got_presses >= 2 {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(got_presses, 2);

    client.destroy_window(key).unwrap();
    let release_actions = client.take_actions();
    assert!(release_actions.iter().any(|a| matches!(
        a,
        HostAction::Input { event, .. } if event.kind == INPUT_KIND_KEY && event.a == 125 && event.b == 0 && event.c == 0
    )));
    assert!(release_actions.iter().any(|a| matches!(
        a,
        HostAction::Input { event, .. } if event.kind == INPUT_KIND_KEY && event.a == 17 && event.b == 0 && event.c == 0
    )));
    client.flush().unwrap();
    drop(client);

    let srv = server_thread.join().unwrap();
    let surf_id = srv.surfaces[0];
    let scales: Vec<i32> = srv
        .recorded_reqs
        .iter()
        .filter(|m| m.object_id == surf_id && m.opcode == WL_SURFACE_REQ_SET_BUFFER_SCALE)
        .map(|m| i32::from_ne_bytes(m.args[0..4].try_into().unwrap()))
        .collect();
    assert_eq!(scales, vec![2, 1]);
}


#[test]
fn vmm_native_vk_wire_codec_and_window_crop_resolution() {
    use crate::protocol::{
        pack_vk_corner_radius, unpack_vk_corner_radius, VK_MAX_CORNER_RADIUS, VK_OP_POLL_DISPLAY,
        VK_REQ_FLAG_HAS_CROP_RECT, VK_REQ_FLAG_ROUNDED_MASK, VK_REQ_FLAG_SRC_DISPLAY,
        VK_RESP_FLAG_HAS_DISPLAY_SEQ,
    };

    // POLL_DISPLAY 72B request wire parity.
    let poll_req = VkSeamlessRequest::poll_display(42);
    let poll_bytes = poll_req.encode();
    assert_eq!(poll_bytes.len(), VK_SEAMLESS_REQ_SIZE);
    let poll_dec = VkSeamlessRequest::decode(&poll_bytes).unwrap();
    assert_eq!(poll_dec.op, VK_OP_POLL_DISPLAY);
    assert_eq!(poll_dec.seq, 42);
    assert_eq!(poll_dec.flags, 0);

    // POLL_DISPLAY response carrying display_present_seq + display dimensions.
    let poll_resp = VkSeamlessResponse {
        magic: VK_SEAMLESS_MAGIC,
        version: VK_SEAMLESS_VERSION,
        op: VK_OP_POLL_DISPLAY,
        seq: 42,
        status: 0,
        src_width: 2560,
        src_height: 1600,
        blit_us: 1337,
        flags: VK_RESP_FLAG_HAS_DISPLAY_SEQ,
    };
    let resp_dec = VkSeamlessResponse::decode(&poll_resp.encode()).unwrap();
    assert!(resp_dec.has_display_seq());
    assert_eq!(resp_dec.display_present_seq(), Some(1337));
    assert_eq!((resp_dec.src_width, resp_dec.src_height), (2560, 1600));

    // BLIT display crop request packs SRC_DISPLAY | ROUNDED_MASK | HAS_CROP_RECT + radius_px.
    let blit_req = VkSeamlessRequest::blit_display_crop(
        99,
        0xCAFE_0001,
        920,
        436,
        3680,
        DRM_FORMAT_ARGB8888,
        DRM_FORMAT_MOD_LINEAR,
        (32, 88, 920, 436),
        16,
    );
    let blit_dec = VkSeamlessRequest::decode(&blit_req.encode()).unwrap();
    assert_eq!(
        blit_dec.flags,
        VK_REQ_FLAG_HAS_CROP_RECT
            | VK_REQ_FLAG_SRC_DISPLAY
            | VK_REQ_FLAG_ROUNDED_MASK
            | pack_vk_corner_radius(16)
    );
    assert_eq!(unpack_vk_corner_radius(blit_dec.flags), 16);
    assert_eq!(blit_dec.iosurface_token, [0u8; 16]);
    assert_eq!(
        (blit_dec.src_x, blit_dec.src_y, blit_dec.src_w, blit_dec.src_h),
        (32, 88, 920, 436)
    );

    // Oversized corner radius clamps cleanly to VK_MAX_CORNER_RADIUS.
    let clamped_req = VkSeamlessRequest::blit_display_crop(
        100,
        0xCAFE_0002,
        640,
        480,
        2560,
        DRM_FORMAT_ARGB8888,
        DRM_FORMAT_MOD_LINEAR,
        (0, 0, 640, 480),
        9999,
    );
    assert_eq!(
        unpack_vk_corner_radius(clamped_req.flags),
        VK_MAX_CORNER_RADIUS
    );

    // HELLO mode detection ("vmm-native" vs legacy default "scstream").
    let vmm_hello = HelloMessage::decode_json(
        br#"{"version":1,"vm_id":"macos27","scale":2.0,"supports_path_a_lite":true,"mode":"vmm-native"}"#,
    )
    .unwrap();
    assert!(vmm_hello.is_vmm_native());
    assert_eq!(vmm_hello.mode, "vmm-native");

    let legacy_hello = HelloMessage::decode_json(
        br#"{"version":1,"vm_id":"macos27","scale":2.0,"supports_path_a_lite":false}"#,
    )
    .unwrap();
    assert!(!legacy_hello.is_vmm_native());
    assert_eq!(legacy_hello.mode, "scstream");

    // WINDOW_LIST explicit pixel crop parsing and Wayland window crop clamping + radius scaling.
    let wl_list = WindowListMessage::decode_json(
        br#"[{"wid":55,"app_pid":100,"app_name":"Finder","title":"demo","x":16,"y":44,"w":920,"h":436,"scale":2.0,"scale_120":240,"layer":0,"corner_radius":16,"crop_x":32,"crop_y":88,"crop_w":1840,"crop_h":872}]"#,
    )
    .unwrap();
    assert_eq!(wl_list.windows.len(), 1);
    assert_eq!(wl_list.windows[0].crop_rect_px, Some((32, 88, 1840, 872)));
    assert_eq!(wl_list.windows[0].corner_radius(), 16);

    let (cli_fd, srv_fd) = test_socketpair().unwrap();
    let server_thread = thread::spawn(move || {
        let mut srv = MockCompositor::new(srv_fd);
        for _ in 0..80 {
            srv.step_all();
            thread::sleep(Duration::from_millis(5));
        }
        srv
    });
    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(cli_fd), None, true).unwrap();
    client.sync_window_list(0, &wl_list.windows).unwrap();
    let key = WindowKey::new(0, 55);
    let win = client.window(key).unwrap();
    assert_eq!(win.corner_radius_px(), 32);
    assert_eq!(win.resolve_display_crop(3840, 2160), Some((32, 88, 1840, 872)));
    // Clamps cleanly when display shrinks below crop extent.
    assert_eq!(win.resolve_display_crop(1000, 600), Some((32, 88, 968, 512)));
    drop(client);
    let _ = server_thread.join().unwrap();
}

#[test]
fn vmm_native_dirty_delay_avoids_pre_scanout_spin_and_hello_gates_capability_on_dmabuf() {
    // Wrapping 32-bit sequence comparison for post-resize scanout wait.
    assert!(crate::wayland::window::seq_reached(11, 11));
    assert!(crate::wayland::window::seq_reached(12, 11));
    assert!(!crate::wayland::window::seq_reached(10, 11));
    assert!(crate::wayland::window::seq_reached(0, u32::MAX));
    assert!(!crate::wayland::window::seq_reached(u32::MAX, 0));

    // HELLO advertises "vmm-native" only when dmabuf_enabled is true.
    let hello_dmabuf = HelloMessage::host_default(1, true, true);
    assert!(hello_dmabuf.capabilities.iter().any(|c| c == "vmm-native"));
    let hello_shm = HelloMessage::host_default(1, false, true);
    assert!(!hello_shm.capabilities.iter().any(|c| c == "vmm-native"));

    let (cli_fd, srv_fd) = test_socketpair().unwrap();
    let server_thread = thread::spawn(move || {
        let mut srv = MockCompositor::new(srv_fd);
        for _ in 0..80 {
            srv.step_all();
            thread::sleep(Duration::from_millis(5));
        }
        srv
    });
    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(cli_fd), None, true).unwrap();
    let key = WindowKey::new(0, 70);
    let meta = DemoWindowLayout::new(320, 200).to_window_meta(70);
    client.sync_window_list(0, &[meta]).unwrap();
    client
        .wait_for_window_configured(key, Duration::from_secs(2))
        .unwrap();

    let now = Instant::now();
    // Before first display scanout (has_display_seq == false), never force immediate spin.
    assert_eq!(client.next_vmm_native_present_delay(now, false, 0), None);
    // Once a display scanout exists, configured dirty window is immediately ready.
    assert_eq!(
        client.next_vmm_native_present_delay(now, true, 1),
        Some(Duration::ZERO)
    );
    assert!(client.has_vmm_native_ready_dirty_windows(now, 1));

    // Attempting VMM-Native display crop on an SHM-only client clears dirty cleanly (non-retryable).
    let mut vk_fds = [-1 as RawFd; 2];
    #[cfg(target_os = "linux")]
    let sock_ty = libc::SOCK_SEQPACKET;
    #[cfg(not(target_os = "linux"))]
    let sock_ty = libc::SOCK_DGRAM;
    assert_eq!(
        unsafe { libc::socketpair(libc::AF_UNIX, sock_ty, 0, vk_fds.as_mut_ptr()) },
        0
    );
    let mut vk = VkSeamlessClient::from_fd(unsafe { OwnedFd::from_raw_fd(vk_fds[0]) });
    let _vk_peer = unsafe { OwnedFd::from_raw_fd(vk_fds[1]) };
    let committed = client
        .present_vmm_native_windows(2560, 1600, 1, false, &mut vk)
        .unwrap();
    assert_eq!(committed, 0);
    assert!(!client.window(key).unwrap().vmm_native_dirty);
    assert_eq!(
        client.next_vmm_native_present_delay(Instant::now(), true, 1),
        None
    );

    // Verify awaiting_slot_release suppresses polling until wl_buffer.release re-arms dirty.
    let bgra = vec![0u8; (368 * 244 * 4) as usize];
    for _ in 0..3 {
        assert!(client
            .present_cpu_bgra(key, 368, 244, &bgra, 368 * 4)
            .unwrap()
            .is_some());
    }
    // Calling present_vmm_native_windows(force_all=true) with all 3 slots busy marks
    // awaiting_slot_release=true so next_vmm_native_present_delay returns None (zero spin).
    let committed_busy = client
        .present_vmm_native_windows(2560, 1600, 2, true, &mut vk)
        .unwrap();
    assert_eq!(committed_busy, 0);
    let w_busy = client.window(key).unwrap();
    assert!(w_busy.vmm_native_dirty);
    assert!(w_busy.vmm_native_awaiting_slot_release);
    assert_eq!(
        client.next_vmm_native_present_delay(Instant::now(), true, 2),
        None
    );

    // Verify force_all does not reset active retry backoff under contention.
    {
        let w_mut = client.window_mut(key).unwrap();
        w_mut.vmm_native_awaiting_slot_release = false;
        w_mut.schedule_vmm_native_retry(60, 250);
    }
    let committed_backoff = client
        .present_vmm_native_windows(2560, 1600, 3, true, &mut vk)
        .unwrap();
    assert_eq!(committed_backoff, 0);
    let w_after_force = client.window(key).unwrap();
    assert!(w_after_force.vmm_native_dirty);
    assert_eq!(w_after_force.vmm_native_retry_backoff_ms, 60);
    assert!(w_after_force.vmm_native_retry_after.is_some());
    assert!(
        client
            .next_vmm_native_present_delay(Instant::now(), true, 3)
            .is_some_and(|d| d > Duration::ZERO),
        "force_all must preserve retry backoff rather than spinning at 0ms"
    );

    drop(client);
    let _ = server_thread.join().unwrap();
}

