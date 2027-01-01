use super::prelude::*;

// ---------------------------------------------------------------------------
// 1. Wire protocol binary parity tests (vk-worker + guest agent)
// ---------------------------------------------------------------------------

#[test]
fn vk_seamless_request_72b_exact_layout_and_roundtrip() {
    assert_eq!(VK_SEAMLESS_REQ_SIZE, 72);
    assert_eq!(VK_SEAMLESS_MAGIC, u32::from_le_bytes(*b"KOHC"));
    assert_eq!(DRM_FORMAT_ARGB8888, u32::from_le_bytes(*b"AR24"));

    let token = [
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE,
        0x0F,
    ];
    let req = VkSeamlessRequest::blit_iosurface(
        42,
        token,
        0x1122_3344_5566_7788,
        1280,
        800,
        5120,
        DRM_FORMAT_ARGB8888,
        DRM_FORMAT_MOD_LINEAR,
        Some((12, 24, 640, 480)),
    );
    let raw = req.encode();
    assert_eq!(raw.len(), 72);

    // Verify exact byte offsets shared with C worker struct.
    assert_eq!(&raw[0..4], &0x4348_4F4Bu32.to_le_bytes());
    assert_eq!(&raw[4..6], &1u16.to_le_bytes());
    assert_eq!(&raw[6..8], &VK_OP_BLIT_IOSURFACE.to_le_bytes());
    assert_eq!(&raw[8..12], &42u32.to_le_bytes());
    assert_eq!(&raw[12..16], &VK_REQ_FLAG_HAS_CROP_RECT.to_le_bytes());
    assert_eq!(&raw[16..32], &token);
    assert_eq!(&raw[32..40], &0x1122_3344_5566_7788u64.to_le_bytes());
    assert_eq!(&raw[40..44], &1280u32.to_le_bytes());
    assert_eq!(&raw[44..48], &800u32.to_le_bytes());
    assert_eq!(&raw[48..52], &5120u32.to_le_bytes());
    assert_eq!(&raw[52..56], &0x3432_5241u32.to_le_bytes());
    assert_eq!(&raw[56..64], &0u64.to_le_bytes());
    assert_eq!(&raw[64..66], &12u16.to_le_bytes());
    assert_eq!(&raw[66..68], &24u16.to_le_bytes());
    assert_eq!(&raw[68..70], &640u16.to_le_bytes());
    assert_eq!(&raw[70..72], &480u16.to_le_bytes());

    let decoded = VkSeamlessRequest::decode(&raw).expect("decode 72B request");
    assert_eq!(decoded, req);
    assert!(VkSeamlessRequest::decode(&raw[..64]).is_err());

    let evict = VkSeamlessRequest::evict_dmabuf(99, 777);
    assert_eq!(evict.op, VK_OP_EVICT_DMABUF);
    assert_eq!(VkSeamlessRequest::decode(&evict.encode()).unwrap(), evict);

    let ping = VkSeamlessRequest::ping(100);
    assert_eq!(ping.op, VK_OP_PING);
    assert_eq!(VkSeamlessRequest::decode(&ping.encode()).unwrap(), ping);
}

#[test]
fn vk_seamless_response_32b_exact_layout_and_roundtrip() {
    assert_eq!(VK_SEAMLESS_RESP_SIZE, 32);
    let resp = VkSeamlessResponse {
        magic: VK_SEAMLESS_MAGIC,
        version: VK_SEAMLESS_VERSION,
        op: VK_OP_BLIT_IOSURFACE,
        seq: 7,
        status: 0,
        src_width: 1920,
        src_height: 1080,
        blit_us: 171,
        flags: VK_RESP_FLAG_HAS_SYNC_FD,
    };
    let raw = resp.encode();
    assert_eq!(raw.len(), 32);
    assert_eq!(&raw[0..4], &VK_SEAMLESS_MAGIC.to_le_bytes());
    assert_eq!(&raw[12..16], &0i32.to_le_bytes());
    assert_eq!(&raw[16..20], &1920u32.to_le_bytes());
    assert_eq!(&raw[20..24], &1080u32.to_le_bytes());
    assert_eq!(&raw[24..28], &171u32.to_le_bytes());
    assert_eq!(&raw[28..32], &VK_RESP_FLAG_HAS_SYNC_FD.to_le_bytes());

    let decoded = VkSeamlessResponse::decode(&raw).unwrap();
    assert_eq!(decoded, resp);
    assert!(decoded.has_sync_fd());
}

#[test]
fn agent_binary_frame_parity_hdr_frame_ready_ack_input_pos() {
    assert_eq!(AGENT_HDR_SIZE, 12);
    assert_eq!(FRAME_READY_SIZE, 52);
    assert_eq!(FRAME_ACK_SIZE, 12);
    assert_eq!(INPUT_EVENT_SIZE, 32);
    assert_eq!(WINDOW_POS_SYNC_SIZE, 16);
    assert_eq!(AGENT_MAGIC, 0x4B43_4F48);

    let hdr = AgentFrameHeader::new(AGENT_MSG_FRAME_READY, 3, FRAME_READY_SIZE as u32);
    let hraw = hdr.encode();
    assert_eq!(&hraw[0..4], &0x4B43_4F48u32.to_le_bytes());
    assert_eq!(&hraw[4..6], &3u16.to_le_bytes());
    assert_eq!(&hraw[6..8], &3u16.to_le_bytes());
    assert_eq!(&hraw[8..12], &52u32.to_le_bytes());
    assert_eq!(AgentFrameHeader::decode(&hraw).unwrap(), hdr);

    let token = [0xAB; 16];
    let fr = FrameReadyPayload {
        wid: 101,
        seq: 55,
        width: 1440,
        height: 900,
        scale_120: 240,
        flags: FRAME_READY_FLAG_HAS_SHADOW | FRAME_READY_FLAG_PATH_A_LITE,
        iosurface_token: token,
        crop_x: 4,
        crop_y: 8,
        crop_w: 1400,
        crop_h: 880,
        reserved: 0x1234_5678,
    };
    let fraw = fr.encode();
    assert_eq!(fraw.len(), 52);
    assert_eq!(&fraw[24..40], &token);
    assert_eq!(&fraw[48..52], &0x1234_5678u32.to_le_bytes());
    assert_eq!(FrameReadyPayload::decode(&fraw).unwrap(), fr);
    assert_eq!(fr.crop_rect(), Some((4, 8, 1400, 880)));

    let ack = FrameAckPayload {
        wid: 101,
        seq: 55,
        status: 0,
    };
    assert_eq!(FrameAckPayload::decode(&ack.encode()).unwrap(), ack);

    let events = [
        InputEventPayload::ptr_move(10, 120, 240, 1001),
        InputEventPayload::ptr_btn(10, 120, 240, WL_POINTER_BTN_LEFT, true, 1002),
        InputEventPayload::scroll(10, 120, 240, -15, 30, 1003),
        InputEventPayload::key(10, 30, true, 0x4, 0x2, 1004),
        InputEventPayload::focus(10, true, 1005),
        InputEventPayload::close(10, 1006),
        InputEventPayload::resize(10, 1024, 768, 240, 1007),
        InputEventPayload::raise(10, 1008),
    ];
    let kinds = [
        INPUT_KIND_PTR_MOVE,
        INPUT_KIND_PTR_BTN,
        INPUT_KIND_SCROLL,
        INPUT_KIND_KEY,
        INPUT_KIND_FOCUS,
        INPUT_KIND_CLOSE,
        INPUT_KIND_RESIZE,
        INPUT_KIND_RAISE,
    ];
    for (ev, expected_kind) in events.iter().zip(kinds.iter()) {
        assert_eq!(ev.kind, *expected_kind);
        let raw = ev.encode();
        assert_eq!(raw.len(), 32);
        assert_eq!(InputEventPayload::decode(&raw).unwrap(), *ev);
    }

    let pos = WindowPosSyncPayload {
        wid: 101,
        x: -32,
        y: 64,
        flags: 1,
    };
    let praw = pos.encode();
    assert_eq!(praw.len(), 16);
    assert_eq!(WindowPosSyncPayload::decode(&praw).unwrap(), pos);

    assert_eq!(SET_WALLPAPER_HDR_SIZE, 12);
    let wall = SetWallpaperBackdropPayload {
        enable: true,
        format: WALLPAPER_FMT_PNG,
        reserved: 0,
        width: 1920,
        height: 1080,
        image_bytes: b"\x89PNG\r\n\x1a\n".to_vec(),
    };
    let wraw = wall.encode();
    assert_eq!(wraw.len(), 20);
    assert_eq!(wraw[0], 1);
    assert_eq!(wraw[1], WALLPAPER_FMT_PNG);
    assert_eq!(SetWallpaperBackdropPayload::decode(&wraw).unwrap(), wall);
}

#[test]
fn hello_and_window_list_json_roundtrip() {
    let hello = HelloMessage::host_default(2, true, true);
    let encoded = hello.encode_json();
    let decoded = HelloMessage::decode_json(&encoded).unwrap();
    assert_eq!(decoded.protocol_version, 1);
    assert_eq!(decoded.role, "host-wayland");
    assert_eq!(decoded.vm_id, 2);
    assert!(decoded.capabilities.contains(&"dmabuf-ar24-linear".to_string()));
    assert!(decoded.capabilities.contains(&"wallpaper-backdrop".to_string()));

    let json = br#"{
        "vm_id": 3,
        "windows": [
            {
                "wid": 401,
                "pid": 888,
                "title": "Workspace \"Main\"",
                "app_id": "com.example.editor",
                "x": 100,
                "y": 50,
                "width": 1048,
                "height": 744,
                "scale_120": 240,
                "layer": 0,
                "is_popup": false,
                "corner_radius": 22,
                "shadow_insets": {"left": 24, "top": 16, "right": 24, "bottom": 28},
                "drag_rects": [{"x": 24, "y": 16, "w": 1000, "h": 44}],
                "exclude_rects": [{"x": 38, "y": 30, "w": 68, "h": 16}]
            },
            {
                "wid": 402,
                "title": "Context Menu",
                "x": 320,
                "y": 140,
                "width": 220,
                "height": 180,
                "layer": 101,
                "parent_wid": 401,
                "is_popup": true
            }
        ]
    }"#;
    let list = WindowListMessage::decode_json(json).unwrap();
    assert_eq!(list.vm_id, Some(3));
    assert_eq!(list.windows.len(), 2);
    assert_eq!(list.windows[0].wid, 401);
    assert_eq!(list.windows[0].title, "Workspace \"Main\"");
    assert_eq!(list.windows[0].shadow_insets.left, 24);
    assert_eq!(list.windows[0].drag_rects.len(), 1);
    assert_eq!(list.windows[0].exclude_rects.len(), 1);
    assert!(list.windows[1].is_popup());
    assert_eq!(list.windows[1].parent_wid, Some(401));
    assert!(!list.windows[1].resizable);

    // Also verify top-level array encoding with string vm_id, app_pid, and float scale.
    let guest_hello = br#"{"scale":2.0,"supports_path_a_lite":true,"version":1,"vm_id":"vm-7"}"#;
    let gh = HelloMessage::decode_json(guest_hello).unwrap();
    assert_eq!(gh.protocol_version, 1);
    assert_eq!(gh.vm_id, 7);
    assert_eq!(gh.vm_label, "vm-7");
    assert!(gh.supports_path_a_lite);

    let array_list = br#"[{"app_name":"Terminal","app_pid":412,"corner_radius":26,"drag_rects":[{"h":44,"w":600,"x":0,"y":0}],"exclude_rects":[],"h":500,"is_focused":true,"is_popup":false,"layer":0,"parent_wid":0,"scale":2.0,"title":"Shell","w":600,"wid":77,"x":10,"y":20}]"#;
    let al = WindowListMessage::decode_json(array_list).unwrap();
    assert_eq!(al.windows.len(), 1);
    assert_eq!(al.windows[0].wid, 77);
    assert_eq!(al.windows[0].pid, 412);
    assert_eq!(al.windows[0].scale_120, 240);
    assert_eq!(al.windows[0].parent_wid, None);

    // Exact shared golden JSON vector matching Swift SeamlessAgentTests.
    let golden = br#"[
          {"wid":10,"app_pid":500,"app_name":"Finder","title":"Home","x":16,"y":44,"w":920,"h":600,"scale":2.0,"layer":0,"window_role":"toplevel","corner_radii":[20,20,16,16],"layout_generation":42,"has_translucent_glass":true},
          {"wid":11,"app_pid":500,"app_name":"Finder","title":"Save","x":120,"y":90,"w":440,"h":300,"scale":2.0,"layer":0,"parent_wid":10,"window_role":"dialog","corner_radius":10,"corner_radii":[18,14],"has_translucent_glass":false},
          {"wid":12,"app_pid":500,"app_name":"Finder","title":"","x":200,"y":120,"w":180,"h":200,"scale":2.0,"layer":101,"parent_wid":10,"corner_radii":[70000,-4,"bad",8]},
          {"wid":13,"app_pid":500,"app_name":"Finder","title":"Panel","x":300,"y":120,"w":300,"h":240,"scale":2.0,"layer":101,"window_role":123,"is_popup":false,"corner_radii":{"tl":99},"layout_generation":-5}
        ]"#;
    let gl = WindowListMessage::decode_json(golden).unwrap();
    assert_eq!(gl.windows.len(), 4);
    assert_eq!(gl.windows[0].role, WindowRoleKind::Toplevel);
    assert_eq!(gl.windows[0].corner_radii, CornerRadii { tl: 20, tr: 20, br: 16, bl: 16 });
    assert_eq!(gl.windows[0].layout_generation, 42);
    assert!(gl.windows[0].has_translucent_glass);

    assert_eq!(gl.windows[1].role, WindowRoleKind::ModalChild);
    assert_eq!(gl.windows[1].parent_wid, Some(10));
    assert_eq!(gl.windows[1].corner_radii, CornerRadii { tl: 18, tr: 14, br: 10, bl: 10 });
    assert!(!gl.windows[1].has_translucent_glass);

    assert_eq!(gl.windows[2].role, WindowRoleKind::PopupSubsurface);
    assert_eq!(gl.windows[2].corner_radii, CornerRadii { tl: 65535, tr: 12, br: 12, bl: 8 });

    assert_eq!(gl.windows[3].role, WindowRoleKind::Toplevel);
    assert_eq!(gl.windows[3].corner_radii, CornerRadii::uniform(12));
    assert_eq!(gl.windows[3].layout_generation, 0);
    assert!(gl.windows[3].has_translucent_glass);
}

#[test]
fn json_parser_rejects_excessive_nesting_and_malformed_inputs() {
    let mut deep = String::new();
    for _ in 0..40 {
        deep.push('[');
    }
    for _ in 0..40 {
        deep.push(']');
    }
    assert!(parse_json(deep.as_bytes()).is_err());
    assert!(parse_json(br#"{"a": 1,}"#).is_err());
    assert!(parse_json(br#"{"a": "\uD83D"}"#).is_err());
    let emoji = parse_json(br#"{"s":"\uD83D\uDE80"}"#).unwrap();
    assert_eq!(emoji.get("s").and_then(JsonValue::as_str), Some("\u{1F680}"));
}

// ---------------------------------------------------------------------------
// 2. Local < 0.01 ms hit-test, edge resize, and input-region exclusion tests
// ---------------------------------------------------------------------------

#[test]
fn hit_test_drag_rects_minus_exclude_rects_and_all_eight_resize_edges() {
    let body = compute_input_region(
        848,
        644,
        None,
        ShadowInsets {
            left: 24,
            top: 16,
            right: 24,
            bottom: 28,
        },
    );
    assert_eq!(body, Rect::new(24, 16, 800, 600));

    let hit = WindowHitRegion::new(
        body,
        true,
        vec![Rect::new(24, 16, 800, 44)],
        vec![
            Rect::new(38, 30, 16, 16),  // close traffic light
            Rect::new(60, 30, 16, 16),  // minimize
            Rect::new(220, 24, 80, 28), // toolbar button
        ],
    );

    // Excluded interactive controls inside titlebar forward to guest.
    assert_eq!(hit.classify_left_click(45.0, 38.0), HitAction::ForwardToGuest);
    assert_eq!(hit.classify_left_click(250.0, 35.0), HitAction::ForwardToGuest);

    // Empty glass inside titlebar triggers immediate local Move.
    assert_eq!(hit.classify_left_click(140.0, 35.0), HitAction::Move);
    assert_eq!(hit.classify_left_click(500.0, 35.0), HitAction::Move);

    // Client content area below titlebar forwards to guest.
    assert_eq!(hit.classify_left_click(400.0, 300.0), HitAction::ForwardToGuest);

    // Transparent drop-shadow margin outside body is neither Move nor Resize.
    assert_eq!(hit.edge_resize_zone(5.0, 5.0), XDG_RESIZE_EDGE_NONE);
    assert_eq!(hit.classify_left_click(5.0, 5.0), HitAction::ForwardToGuest);

    // All 8 resize edge/corner zones around body_rect (24..824, 16..616).
    assert_eq!(hit.classify_left_click(400.0, 17.0), HitAction::Resize(XDG_RESIZE_EDGE_TOP));
    assert_eq!(hit.classify_left_click(400.0, 614.0), HitAction::Resize(XDG_RESIZE_EDGE_BOTTOM));
    assert_eq!(hit.classify_left_click(25.0, 300.0), HitAction::Resize(XDG_RESIZE_EDGE_LEFT));
    assert_eq!(hit.classify_left_click(822.0, 300.0), HitAction::Resize(XDG_RESIZE_EDGE_RIGHT));
    assert_eq!(hit.classify_left_click(26.0, 18.0), HitAction::Resize(XDG_RESIZE_EDGE_TOP_LEFT));
    assert_eq!(hit.classify_left_click(820.0, 18.0), HitAction::Resize(XDG_RESIZE_EDGE_TOP_RIGHT));
    assert_eq!(hit.classify_left_click(26.0, 614.0), HitAction::Resize(XDG_RESIZE_EDGE_BOTTOM_LEFT));
    assert_eq!(hit.classify_left_click(820.0, 614.0), HitAction::Resize(XDG_RESIZE_EDGE_BOTTOM_RIGHT));

    // Non-finite coords fail closed to ForwardToGuest.
    assert_eq!(hit.classify_left_click(f64::NAN, 35.0), HitAction::ForwardToGuest);

    // Zero-AX allowed_resize_edges restricted to RIGHT | BOTTOM | BOTTOM_RIGHT.
    let zero_ax = hit.with_allowed_resize_edges(XDG_RESIZE_EDGE_BOTTOM_RIGHT_ONLY);
    assert_eq!(zero_ax.edge_resize_zone(400.0, 17.0), XDG_RESIZE_EDGE_NONE);
    assert_eq!(zero_ax.edge_resize_zone(25.0, 300.0), XDG_RESIZE_EDGE_NONE);
    assert_eq!(zero_ax.edge_resize_zone(26.0, 18.0), XDG_RESIZE_EDGE_NONE);
    assert_eq!(zero_ax.edge_resize_zone(820.0, 18.0), XDG_RESIZE_EDGE_RIGHT);
    assert_eq!(zero_ax.edge_resize_zone(26.0, 614.0), XDG_RESIZE_EDGE_BOTTOM);
    assert_eq!(zero_ax.edge_resize_zone(822.0, 300.0), XDG_RESIZE_EDGE_RIGHT);
    assert_eq!(zero_ax.edge_resize_zone(400.0, 614.0), XDG_RESIZE_EDGE_BOTTOM);
    assert_eq!(zero_ax.edge_resize_zone(820.0, 614.0), XDG_RESIZE_EDGE_BOTTOM_RIGHT);
    // Top border falls through to Move instead of stealing the titlebar.
    assert_eq!(zero_ax.classify_left_click(400.0, 17.0), HitAction::Move);
}

// ---------------------------------------------------------------------------
// 3. xdg-shell configure state machine, GBM/DMA-BUF constants & fence sync
// ---------------------------------------------------------------------------

#[test]
fn xdg_shell_state_machine_forbids_pre_configure_commit() {
    let s = WindowSurfaceState::AwaitingConfigure;
    assert!(!s.can_attach_buffer());
    assert!(s.on_buffer_committed().is_err());

    let s = s.on_configure_acked();
    assert_eq!(s, WindowSurfaceState::Configured);
    assert!(s.can_attach_buffer());

    let s = s.on_buffer_committed().unwrap();
    assert_eq!(s, WindowSurfaceState::Mapped);
    assert_eq!(s.on_configure_acked(), WindowSurfaceState::Mapped);
}

#[test]
fn gbm_and_dmabuf_sync_ioctl_constants_match_linux_uapi() {
    assert_eq!(GBM_FORMAT_ARGB8888, 0x3432_5241);
    assert_eq!(GBM_BO_USE_RENDERING | GBM_BO_USE_LINEAR, 0x14);
    assert_eq!(DMA_BUF_IOCTL_SYNC, 0x4008_6200);
    assert_eq!(DMA_BUF_IOCTL_IMPORT_SYNC_FILE, 0x4008_6203);
    assert_eq!(DMA_BUF_SYNC_READ, 1);
    assert_eq!(DMA_BUF_SYNC_WRITE, 2);
    assert_eq!(DMA_BUF_SYNC_START, 0);
    assert_eq!(DMA_BUF_SYNC_END, 4);
    assert_eq!(std::mem::size_of::<DmaBufSync>(), 8);
    assert_eq!(std::mem::size_of::<DmaBufImportSyncFile>(), 8);

    // Verify sync_acquire_fence poll fallback succeeds immediately on a readable pipe FD.
    let mut pipe_fds = [-1 as RawFd; 2];
    assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
    let rfd = unsafe { OwnedFd::from_raw_fd(pipe_fds[0]) };
    let wfd = unsafe { OwnedFd::from_raw_fd(pipe_fds[1]) };
    let byte = [1u8];
    assert_eq!(
        unsafe { libc::write(wfd.as_raw_fd(), byte.as_ptr().cast(), 1) },
        1
    );
    assert!(sync_acquire_fence(None, rfd).unwrap());
    drop(wfd);
}

#[test]
fn dmabuf_caps_v5_format_table_parses_ar24_linear() {
    let mut table = Vec::new();
    // Entry 0: XR24 linear
    table.extend_from_slice(&0x3432_5258u32.to_ne_bytes());
    table.extend_from_slice(&0u32.to_ne_bytes());
    table.extend_from_slice(&0u64.to_ne_bytes());
    // Entry 1: AR24 linear
    table.extend_from_slice(&DRM_FORMAT_ARGB8888.to_ne_bytes());
    table.extend_from_slice(&0u32.to_ne_bytes());
    table.extend_from_slice(&DRM_FORMAT_MOD_LINEAR.to_ne_bytes());

    let mut caps = DmabufCaps::default();
    caps.load_format_table(&table);
    let indices = [1u16.to_ne_bytes()].concat();
    caps.apply_tranche_indices(&indices);
    caps.commit_feedback_done();

    assert!(caps.supports(DRM_FORMAT_ARGB8888, DRM_FORMAT_MOD_LINEAR));
    assert!(!caps.supports(0x3432_5258, DRM_FORMAT_MOD_LINEAR));
    assert!(!caps.supports(DRM_FORMAT_ARGB8888, 0x0800_0000_0000_0001));
}


#[test]
fn scroll_normalization_preserves_wayland_sign_and_modifier_clear_works() {
    // Keep Wayland sign (positive = down/right); the guest agent negates once for macOS.
    assert_eq!(normalize_wayland_scroll(0.0, 0.0, 0, 0, 0, 120), (0, 36));
    assert_eq!(normalize_wayland_scroll(0.0, 0.0, 0, 0, 0, -120), (0, -36));
    assert_eq!(normalize_wayland_scroll(0.0, 0.0, 0, 0, 0, 15), (0, 4));
    assert_eq!(normalize_wayland_scroll(0.0, 0.0, 0, 0, 0, 1), (0, 1));
    assert_eq!(normalize_wayland_scroll(0.0, 0.0, 2, -1, 0, 0), (72, -36));
    assert_eq!(normalize_wayland_scroll(14.6, -9.2, 0, 0, 0, 0), (15, -9));

    // Verify XKB modifier clearing on key(up)-before-modifiers ordering.
    let all_mods = 0x01 | 0x02 | 0x04 | 0x08 | 0x40;
    assert_eq!(clear_xkb_mod_for_evdev(all_mods, 42) & 0x01, 0);
    assert_eq!(clear_xkb_mod_for_evdev(all_mods, 29) & 0x04, 0);
    assert_eq!(clear_xkb_mod_for_evdev(all_mods, 56) & 0x08, 0);
    assert_eq!(clear_xkb_mod_for_evdev(all_mods, 125) & 0x40, 0);
    assert_eq!(clear_xkb_mod_for_evdev(all_mods, 30), all_mods);
}

#[test]
fn string_sanitization_wl_msg_size_limit_linear_json_and_list_caps() {
    // Strip NULs and truncate multi-byte UTF-8 cleanly on char boundaries.
    let mut wide = String::from("a\0b");
    for _ in 0..400 {
        wide.push('\u{3042}'); // 3-byte UTF-8 char
    }
    let clean = sanitize_wl_string(&wide, MAX_WL_META_STR_BYTES);
    assert!(!clean.contains('\0'));
    assert!(clean.len() <= MAX_WL_META_STR_BYTES);
    assert!(std::str::from_utf8(clean.as_bytes()).is_ok());

    // Oversized Wayland outgoing message returns Err cleanly instead of wrapping u16.
    let huge = "x".repeat(5000);
    assert!(WlMsgBuilder::new(2, 0).string(&huge).finish().is_err());

    // Linear O(N) parsing of a 128 KiB multi-byte UTF-8 JSON string.
    let big_str = "\u{6F22}".repeat(40_000);
    let big_json = format!(r#"{{"s":"{big_str}"}}"#);
    let parsed = parse_json(big_json.as_bytes()).unwrap();
    assert_eq!(
        parsed.get("s").and_then(JsonValue::as_str).unwrap().len(),
        big_str.len()
    );

    // Cap WINDOW_LIST at MAX_WINDOWS_PER_LIST (256) and drag_rects at MAX_RECTS_PER_WINDOW (64).
    let mut rects_json = String::new();
    for i in 0..100 {
        if i > 0 {
            rects_json.push(',');
        }
        rects_json.push_str(r#"{"x":0,"y":0,"w":10,"h":10}"#);
    }
    let mut wins_json = String::from("[");
    for wid in 1..=300u32 {
        if wid > 1 {
            wins_json.push(',');
        }
        if wid == 1 {
            wins_json.push_str(&format!(
                r#"{{"wid":1,"title":"w1","drag_rects":[{rects_json}]}}"#
            ));
        } else {
            wins_json.push_str(&format!(r#"{{"wid":{wid},"title":"w{wid}"}}"#));
        }
    }
    wins_json.push(']');
    let list = WindowListMessage::decode_json(wins_json.as_bytes()).unwrap();
    assert_eq!(list.windows.len(), MAX_WINDOWS_PER_LIST);
    assert_eq!(list.windows[0].drag_rects.len(), MAX_RECTS_PER_WINDOW);
}

#[test]
fn frame_dims_cap_wallpaper_directory_reject_and_vk_timeout() {
    assert!(validate_frame_dims(8192, 4096).is_ok()); // 128 MiB <= 256 MiB
    assert!(validate_frame_dims(16384, 16384).is_err()); // 1 GiB > 256 MiB
    assert!(validate_frame_dims(0, 100).is_err());

    // open(O_RDONLY|O_NONBLOCK|O_CLOEXEC) + fstat rejects directories safely.
    assert!(load_wallpaper_file(std::path::Path::new("/tmp")).is_err());

    // VkSeamlessClient returns timeout error cleanly when worker does not respond.
    let mut fds = [-1 as RawFd; 2];
    #[cfg(target_os = "linux")]
    let sock_ty = libc::SOCK_SEQPACKET;
    #[cfg(not(target_os = "linux"))]
    let sock_ty = libc::SOCK_DGRAM;
    assert_eq!(
        unsafe { libc::socketpair(libc::AF_UNIX, sock_ty, 0, fds.as_mut_ptr()) },
        0
    );
    let mut vk = VkSeamlessClient::from_fd(unsafe { OwnedFd::from_raw_fd(fds[0]) });
    let _silent_peer = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    vk.set_io_timeout(Duration::from_millis(60));
    let err = vk.ping().unwrap_err();
    assert!(err.contains("timed out"), "unexpected timeout err: {err}");
}

