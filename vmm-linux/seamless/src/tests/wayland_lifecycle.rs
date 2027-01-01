use super::prelude::*;
use super::MockCompositor;

// ---------------------------------------------------------------------------
// 7. Regression tests for slot ownership, cookie retry, resize/viewport,
//    grab serials, dmabuf caps, scroll normalization, bounds, and zombies
// ---------------------------------------------------------------------------

#[test]
fn busy_slots_never_overwritten_until_wl_buffer_release() {
    let (client_fd, server_fd) = test_socketpair().unwrap();

    let server_thread = thread::spawn(move || {
        let mut srv = MockCompositor::new(server_fd);
        let mut attached_bufs: Vec<u32> = Vec::new();
        let mut released_first = false;
        for _ in 0..120 {
            srv.step_all();
            for m in &srv.recorded_reqs {
                if m.opcode == WL_SURFACE_REQ_ATTACH
                    && srv.surfaces.contains(&m.object_id)
                    && m.args.len() >= 4
                {
                    let bid = u32::from_ne_bytes(m.args[0..4].try_into().unwrap());
                    if bid != 0 && !attached_bufs.contains(&bid) {
                        attached_bufs.push(bid);
                    }
                }
            }
            if attached_bufs.len() == 3 && !released_first {
                // Hold all 3 slots busy briefly so client observes exhaustion, then release slot 0.
                thread::sleep(Duration::from_millis(40));
                srv.conn
                    .queue(WlMsgBuilder::new(attached_bufs[0], WL_BUFFER_EVT_RELEASE))
                    .unwrap();
                let _ = srv.conn.flush();
                released_first = true;
            }
            thread::sleep(Duration::from_millis(5));
        }
    });

    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(client_fd), None, true)
            .unwrap();
    let key = WindowKey::new(0, 1);
    let meta = DemoWindowLayout::new(240, 160).to_window_meta(1);
    let w = meta.width;
    let h = meta.height;
    client.sync_window_list(0, &[meta]).unwrap();
    client
        .wait_for_window_configured(key, Duration::from_secs(2))
        .unwrap();

    let bgra = vec![0u8; (w * h * 4) as usize];
    for _ in 0..3 {
        let res = client
            .present_cpu_bgra(key, w, h, &bgra, (w as usize) * 4)
            .unwrap();
        assert_eq!(res, Some("wl-shm-ar24"));
    }
    // All 3 slots are now compositor-owned; pick_free_slot MUST return None and
    // present_cpu_bgra MUST return Ok(None) rather than overwriting a busy buffer.
    assert_eq!(client.window(key).unwrap().pick_free_slot(w, h), None);
    assert_eq!(
        client
            .present_cpu_bgra(key, w, h, &bgra, (w as usize) * 4)
            .unwrap(),
        None
    );

    // Wait for compositor to release slot 0, then verify slot becomes reusable.
    let mut reused = false;
    for _ in 0..40 {
        let _ = client.pump_nonblocking().unwrap();
        if client.window(key).unwrap().pick_free_slot(w, h).is_some() {
            let res = client
                .present_cpu_bgra(key, w, h, &bgra, (w as usize) * 4)
                .unwrap();
            assert_eq!(res, Some("wl-shm-ar24"));
            reused = true;
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(reused, "released buffer slot must become reusable");
    drop(client);
    server_thread.join().unwrap();
}


#[test]
fn guest_resize_updates_logical_dims_and_dmabuf_caps_rejects_mod_invalid() {
    let mut caps = DmabufCaps::default();
    let mut table = [0u8; 16];
    table[0..4].copy_from_slice(&DRM_FORMAT_ARGB8888.to_ne_bytes());
    table[8..16].copy_from_slice(&DRM_FORMAT_MOD_INVALID.to_ne_bytes());
    caps.load_format_table(&table);
    caps.apply_tranche_indices(&0u16.to_ne_bytes());
    caps.commit_feedback_done();
    assert!(
        !caps.supports(DRM_FORMAT_ARGB8888, DRM_FORMAT_MOD_LINEAR),
        "v4+ format_table advertising only MOD_INVALID must not match explicit MOD_LINEAR"
    );

    let (client_fd, server_fd) = test_socketpair().unwrap();
    let srv_t = thread::spawn(move || {
        let mut srv = MockCompositor::new(server_fd);
        for _ in 0..40 {
            srv.step_all();
            thread::sleep(Duration::from_millis(5));
        }
    });
    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(client_fd), None, true)
            .unwrap();
    let key = WindowKey::new(0, 5);
    let m1 = DemoWindowLayout::new(400, 300).to_window_meta(5);
    client.sync_window_list(0, &[m1]).unwrap();
    client
        .wait_for_window_configured(key, Duration::from_secs(2))
        .unwrap();
    assert_eq!(client.window(key).unwrap().logical_width, 448);
    assert_eq!(client.window(key).unwrap().logical_height, 344);

    // Guest resizes window to 640x480 body (688x524 surface) @ 2x scale.
    let mut m2 = DemoWindowLayout::new(640, 480).to_window_meta(5);
    m2.scale_120 = 240;
    client.sync_window_list(0, &[m2]).unwrap();
    let w = client.window(key).unwrap();
    assert_eq!(w.logical_width, 688);
    assert_eq!(w.logical_height, 524);
    assert_eq!(w.guest_scale_120, 240);
    assert_eq!(w.pending_input_region, Some(Rect::new(24, 16, 640, 480)));
    drop(client);
    srv_t.join().unwrap();
}

#[test]
fn early_frames_buffered_bounded_and_promoted_on_window_creation() {
    let (client_fd, server_fd) = test_socketpair().unwrap();
    let srv_t = thread::spawn(move || {
        let mut srv = MockCompositor::new(server_fd);
        for _ in 0..40 {
            srv.step_all();
            thread::sleep(Duration::from_millis(5));
        }
    });
    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(client_fd), None, true)
            .unwrap();

    let mut dummy_vk_fds = [-1 as RawFd; 2];
    #[cfg(target_os = "linux")]
    let sock_ty = libc::SOCK_SEQPACKET;
    #[cfg(not(target_os = "linux"))]
    let sock_ty = libc::SOCK_DGRAM;
    assert_eq!(
        unsafe { libc::socketpair(libc::AF_UNIX, sock_ty, 0, dummy_vk_fds.as_mut_ptr()) },
        0
    );
    let mut dummy_vk =
        VkSeamlessClient::from_fd(unsafe { OwnedFd::from_raw_fd(dummy_vk_fds[0]) });
    let _peer_vk = unsafe { OwnedFd::from_raw_fd(dummy_vk_fds[1]) };

    // Push 34 distinct unannounced window frames; oldest 2 must evict with non-zero ACK.
    for wid in 1u32..=34u32 {
        client
            .present_guest_frame(
                0,
                FrameReadyPayload {
                    wid,
                    seq: wid * 10,
                    width: 320,
                    height: 200,
                    scale_120: 120,
                    flags: 0,
                    iosurface_token: [wid as u8; 16],
                    crop_x: 0,
                    crop_y: 0,
                    crop_w: 0,
                    crop_h: 0,
                    reserved: 0,
                },
                &mut dummy_vk,
            )
            .unwrap();
    }
    assert_eq!(client.early_frame_count(), 32);
    let evicted = client.take_frame_acks();
    assert_eq!(evicted.len(), 2);
    assert_eq!(evicted[0].wid, 1);
    assert_eq!(evicted[0].status, 1);
    assert_eq!(evicted[1].wid, 2);
    assert_eq!(evicted[1].status, 1);

    // Announcing wid 34 promotes its buffered early frame directly into pending_frame.
    let meta = DemoWindowLayout::new(320, 200).to_window_meta(34);
    client.sync_window_list(0, &[meta]).unwrap();
    let promoted = client
        .window(WindowKey::new(0, 34))
        .unwrap()
        .pending_frame
        .expect("early frame must promote into pending_frame");
    assert_eq!(promoted.seq, 340);
    assert_eq!(client.early_frame_count(), 31);

    drop(client);
    srv_t.join().unwrap();
}


#[test]
fn popup_suppression_reverse_teardown_and_zombie_dmabuf_params_cleanup() {
    let (client_fd, server_fd) = test_socketpair().unwrap();

    let server_thread = thread::spawn(move || {
        let mut srv = MockCompositor::new(server_fd);
        let mut sent_pop_done = false;

        for _ in 0..180 {
            srv.step_all();
            let acked_xdg = srv
                .recorded_reqs
                .iter()
                .filter(|m| {
                    srv.xdg_surfaces.contains(&m.object_id)
                        && m.opcode == XDG_SURFACE_REQ_ACK_CONFIGURE
                })
                .count();
            if srv.popups.len() == 2 && acked_xdg >= 3 && !sent_pop_done {
                // Send popup_done on top popup (popup #2) AFTER client acked its configure.
                let top_pop = srv.popups[1];
                srv.conn
                    .queue(WlMsgBuilder::new(top_pop, XDG_POPUP_EVT_POPUP_DONE))
                    .unwrap();
                let _ = srv.conn.flush();
                sent_pop_done = true;
            }
            thread::sleep(Duration::from_millis(5));
        }
        srv
    });

    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(client_fd), None, true)
            .unwrap();
    let p_meta = DemoWindowLayout::new(400, 300).to_window_meta(1);
    let pop1 = WindowMeta {
        wid: 2,
        pid: 1,
        title: "Menu1".to_string(),
        app_id: "sh.kido.test".to_string(),
        x: 60,
        y: 60,
        width: 150,
        height: 100,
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
    let pop2 = WindowMeta {
        wid: 3,
        parent_wid: Some(2),
        title: "Submenu2".to_string(),
        ..pop1.clone()
    };

    // Map parent 1 -> create & map popup 2 -> create popup 3.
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

    client
        .sync_window_list(0, &[p_meta.clone(), pop1.clone()])
        .unwrap();
    client
        .wait_for_window_configured(WindowKey::new(0, 2), Duration::from_secs(2))
        .unwrap();
    let m_bgra = vec![0u8; (pop1.width * pop1.height * 4) as usize];
    assert!(client
        .present_cpu_bgra(
            WindowKey::new(0, 2),
            pop1.width,
            pop1.height,
            &m_bgra,
            (pop1.width as usize) * 4,
        )
        .unwrap()
        .is_some());

    client
        .sync_window_list(0, &[p_meta.clone(), pop1.clone(), pop2.clone()])
        .unwrap();
    client
        .wait_for_window_configured(WindowKey::new(0, 3), Duration::from_secs(2))
        .unwrap();

    // Wait for popup_done on wid=3.
    for _ in 0..50 {
        let _ = client.pump_nonblocking().unwrap();
        if client.window(WindowKey::new(0, 3)).is_none() {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(client.window(WindowKey::new(0, 3)).is_none());

    // Re-receiving stale WINDOW_LIST still containing wid=3 MUST NOT recreate it.
    client
        .sync_window_list(0, &[p_meta.clone(), pop1.clone(), pop2.clone()])
        .unwrap();
    assert!(client.window(WindowKey::new(0, 3)).is_none());

    // Once guest removes wid=3 from WINDOW_LIST, suppression clears cleanly.
    client
        .sync_window_list(0, &[p_meta.clone(), pop1.clone()])
        .unwrap();
    client
        .sync_window_list(0, &[p_meta.clone(), pop1, pop2])
        .unwrap();
    assert!(client.window(WindowKey::new(0, 3)).is_some());

    // Removing both popups destroys wid=3 BEFORE wid=2 (reverse creation order).
    client.sync_window_list(0, &[p_meta]).unwrap();
    assert_eq!(client.window_count(), 1);
    client.destroy_all_windows().unwrap();
    drop(client);

    let srv = server_thread.join().unwrap();
    assert!(srv.popups.len() >= 3);
    let pop1_id = srv.popups[0];
    let pop2_recreated_id = srv.popups[2];
    let d2 = srv
        .recorded_reqs
        .iter()
        .position(|m| m.object_id == pop2_recreated_id && m.opcode == XDG_POPUP_REQ_DESTROY)
        .expect("topmost submenu destroyed");
    let d1 = srv
        .recorded_reqs
        .iter()
        .position(|m| m.object_id == pop1_id && m.opcode == XDG_POPUP_REQ_DESTROY)
        .expect("parent menu destroyed");
    assert!(d2 < d1, "stale popups must unwind topmost-first");
}

#[test]
fn popup_grab_uses_press_serial_only_and_zombie_params_destroys_late_buffer() {
    let (client_fd, server_fd) = test_socketpair().unwrap();

    let server_thread = thread::spawn(move || {
        let mut srv = MockCompositor::new(server_fd);
        let mut injected = false;
        let mut sent_late_created = false;
        for _ in 0..160 {
            srv.step_all();
            if !injected && !srv.surfaces.is_empty() && srv.pointer_id != 0 {
                let surf = srv.surfaces[0];
                // Enter (serial 100) -> Button Press (serial 777) -> Button Release (serial 888)
                // -> Leave (serial 999). Only press serial 777 is a valid implicit grab serial.
                srv.conn
                    .queue(
                        WlMsgBuilder::new(srv.pointer_id, WL_POINTER_EVT_ENTER)
                            .u32(100)
                            .u32(surf)
                            .fixed(100.0)
                            .fixed(100.0),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(srv.pointer_id, WL_POINTER_EVT_BUTTON)
                            .u32(777)
                            .u32(10)
                            .u32(WL_POINTER_BTN_LEFT)
                            .u32(WL_POINTER_BTN_PRESSED),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(srv.pointer_id, WL_POINTER_EVT_BUTTON)
                            .u32(888)
                            .u32(11)
                            .u32(WL_POINTER_BTN_LEFT)
                            .u32(0),
                    )
                    .unwrap();
                srv.conn
                    .queue(
                        WlMsgBuilder::new(srv.pointer_id, WL_POINTER_EVT_LEAVE)
                            .u32(999)
                            .u32(surf),
                    )
                    .unwrap();
                let _ = srv.conn.flush();
                injected = true;
            }
            if !sent_late_created && injected {
                // Deliver late created(0xFF00_0007) on synthetic zombie params ID 4242.
                srv.conn
                    .queue(
                        WlMsgBuilder::new(4242, ZWP_LINUX_BUFFER_PARAMS_EVT_CREATED)
                            .u32(MIN_SERVER_OBJ_ID + 7),
                    )
                    .unwrap();
                let _ = srv.conn.flush();
                sent_late_created = true;
            }
            thread::sleep(Duration::from_millis(5));
        }
        srv
    });

    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(client_fd), None, true)
            .unwrap();
    client.test_register_zombie_dmabuf_params(4242);

    // Server-allocated object IDs must be immediately removed from objects on destroy.
    let before = client.tracked_object_count();
    client.test_register_and_destroy_server_buffer(MIN_SERVER_OBJ_ID + 99);
    assert_eq!(client.tracked_object_count(), before);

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

    // Pump pointer sequence + late created event.
    for _ in 0..40 {
        let _ = client.pump_nonblocking().unwrap();
        thread::sleep(Duration::from_millis(5));
    }

    // Create interactive menu popup (layer 101): grab must use serial 777 (not 888 or 999).
    let pop = WindowMeta {
        wid: 2,
        pid: 1,
        title: "Menu".to_string(),
        app_id: "sh.kido.test".to_string(),
        x: 80,
        y: 80,
        width: 150,
        height: 100,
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
    client.sync_window_list(0, &[p_meta, pop]).unwrap();
    client.flush().unwrap();
    drop(client);

    let srv = server_thread.join().unwrap();
    let pop_id = srv.popups[0];
    let grab = srv
        .recorded_reqs
        .iter()
        .find(|m| m.object_id == pop_id && m.opcode == XDG_POPUP_REQ_GRAB)
        .expect("xdg_popup.grab must be sent for layer 101 menu");
    let grab_serial = u32::from_ne_bytes(grab.args[4..8].try_into().unwrap());
    assert_eq!(
        grab_serial, 777,
        "xdg_popup.grab must use implicit button-press serial, not enter/release/leave"
    );
    assert!(
        srv.recorded_reqs.iter().any(|m| {
            m.object_id == MIN_SERVER_OBJ_ID + 7 && m.opcode == WL_BUFFER_REQ_DESTROY
        }),
        "late created wl_buffer on zombie DmabufParams must be destroyed immediately"
    );
}

