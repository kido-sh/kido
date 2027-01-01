use super::make_temp_fd;
use super::prelude::*;

use crate::gbm::{align_bucket_64, bucket_alloc_dims, bucket_should_shrink};
use crate::hit_test::compute_inset_opaque_region;
use crate::interaction::{Interaction, RESIZE_COALESCE_MS};
use crate::protocol::{
    VkSeamlessMatteRequest, VK_SEAMLESS_MATTE_REQ_SIZE, VK_MATTE_FLAG_CONTINUOUS_CORNER,
    VK_OP_BLIT_MATTE, VK_OP_REGISTER_DMABUF,
};

/// Mock compositor supporting `wl_subcompositor`, `wp_viewporter`, explicit
/// `wl_pointer.leave` on interactive move/resize grabs (Mutter/labwc/Weston
/// semantics), and `wl_buffer.release` on attach/commit.
struct RichMockCompositor {
    conn: WlConnection,
    reqs: Vec<WlRawMessage>,
    registry_id: u32,
    compositor_id: u32,
    subcompositor_id: u32,
    shm_id: u32,
    seat_id: u32,
    wm_base_id: u32,
    viewporter_id: u32,
    pointer_id: u32,
    surfaces: Vec<u32>,
    xdg_surfaces: Vec<u32>,
    toplevels: Vec<u32>,
    subsurfaces: Vec<u32>,
    viewports: Vec<u32>,
    tl_to_surface: std::collections::HashMap<u32, u32>,
    xdg_to_surface: std::collections::HashMap<u32, u32>,
    emit_leave_on_grab: bool,
    next_serial: u32,
}

impl RichMockCompositor {
    fn new(fd: OwnedFd, emit_leave_on_grab: bool) -> Self {
        Self {
            conn: WlConnection::from_fd(fd),
            reqs: Vec::new(),
            registry_id: 0,
            compositor_id: 0,
            subcompositor_id: 0,
            shm_id: 0,
            seat_id: 0,
            wm_base_id: 0,
            viewporter_id: 0,
            pointer_id: 0,
            surfaces: Vec::new(),
            xdg_surfaces: Vec::new(),
            toplevels: Vec::new(),
            subsurfaces: Vec::new(),
            viewports: Vec::new(),
            tl_to_surface: std::collections::HashMap::new(),
            xdg_to_surface: std::collections::HashMap::new(),
            emit_leave_on_grab,
            next_serial: 100,
        }
    }

    fn step_all(&mut self) {
        let _ = self.conn.read_available(true);
        while let Ok(Some(msg)) = self.conn.next_message() {
            let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
            self.reqs.push(msg.clone());
            if msg.object_id == WL_DISPLAY_ID {
                match msg.opcode {
                    WL_DISPLAY_REQ_GET_REGISTRY => {
                        self.registry_id = r.u32().unwrap();
                        for (name, iface, ver) in [
                            (1u32, IFACE_WL_COMPOSITOR, 6u32),
                            (2, IFACE_WL_SUBCOMPOSITOR, 1),
                            (3, IFACE_WL_SHM, 1),
                            (4, IFACE_WL_SEAT, 8),
                            (5, IFACE_XDG_WM_BASE, 6),
                            (6, IFACE_WP_VIEWPORTER, 1),
                        ] {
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
                        let cb = r.u32().unwrap();
                        self.conn
                            .queue(WlMsgBuilder::new(cb, WL_CALLBACK_EVT_DONE).u32(1))
                            .unwrap();
                        self.conn
                            .queue(WlMsgBuilder::new(WL_DISPLAY_ID, WL_DISPLAY_EVT_DELETE_ID).u32(cb))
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
                    IFACE_WL_SUBCOMPOSITOR => self.subcompositor_id = new_id,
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
                    IFACE_WP_VIEWPORTER => self.viewporter_id = new_id,
                    _ => {}
                }
            } else if msg.object_id == self.seat_id && msg.opcode == WL_SEAT_REQ_GET_POINTER {
                self.pointer_id = r.u32().unwrap();
            } else if msg.object_id == self.compositor_id
                && msg.opcode == WL_COMPOSITOR_REQ_CREATE_SURFACE
            {
                self.surfaces.push(r.u32().unwrap());
            } else if msg.object_id == self.subcompositor_id
                && msg.opcode == WL_SUBCOMPOSITOR_REQ_GET_SUBSURFACE
            {
                self.subsurfaces.push(r.u32().unwrap());
            } else if msg.object_id == self.viewporter_id
                && msg.opcode == WP_VIEWPORTER_REQ_GET_VIEWPORT
            {
                self.viewports.push(r.u32().unwrap());
            } else if msg.object_id == self.wm_base_id
                && msg.opcode == XDG_WM_BASE_REQ_GET_XDG_SURFACE
            {
                let xdg_id = r.u32().unwrap();
                let surf_id = r.u32().unwrap();
                self.xdg_surfaces.push(xdg_id);
                self.xdg_to_surface.insert(xdg_id, surf_id);
            } else if self.xdg_surfaces.contains(&msg.object_id)
                && msg.opcode == XDG_SURFACE_REQ_GET_TOPLEVEL
            {
                let tl = r.u32().unwrap();
                self.toplevels.push(tl);
                if let Some(&s) = self.xdg_to_surface.get(&msg.object_id) {
                    self.tl_to_surface.insert(tl, s);
                }
                self.next_serial += 1;
                self.conn
                    .queue(
                        WlMsgBuilder::new(tl, XDG_TOPLEVEL_EVT_CONFIGURE)
                            .i32(0)
                            .i32(0)
                            .array(&XDG_TOPLEVEL_STATE_ACTIVATED.to_ne_bytes()),
                    )
                    .unwrap();
                self.conn
                    .queue(
                        WlMsgBuilder::new(msg.object_id, XDG_SURFACE_EVT_CONFIGURE)
                            .u32(self.next_serial),
                    )
                    .unwrap();
            } else if self.emit_leave_on_grab
                && self.toplevels.contains(&msg.object_id)
                && (msg.opcode == XDG_TOPLEVEL_REQ_MOVE || msg.opcode == XDG_TOPLEVEL_REQ_RESIZE)
            {
                if let Some(&surf) = self.tl_to_surface.get(&msg.object_id) {
                    self.next_serial += 1;
                    self.conn
                        .queue(
                            WlMsgBuilder::new(self.pointer_id, WL_POINTER_EVT_LEAVE)
                                .u32(self.next_serial)
                                .u32(surf),
                        )
                        .unwrap();
                }
            }
        }
        let _ = self.conn.flush_nonblock();
    }
}

fn meta_toplevel(wid: u32, pid: i32, w: u32, h: u32) -> WindowMeta {
    WindowMeta {
        wid,
        pid,
        title: format!("Win-{wid}"),
        app_id: format!("sh.kido.pid{pid}"),
        width: w,
        height: h,
        corner_radii: CornerRadii::uniform(16),
        drag_rects: vec![Rect::new(0, 0, w as i32, 36)],
        ..WindowMeta::default()
    }
}

#[test]
fn grab_leave_without_release_never_sticks_left_button_or_resize() {
    let (cli_fd, srv_fd) = test_socketpair().unwrap();
    let server = thread::spawn(move || {
        let mut srv = RichMockCompositor::new(srv_fd, true);
        let mut phase = 0u8;
        for _ in 0..160 {
            srv.step_all();
            if phase == 0 && !srv.surfaces.is_empty() && srv.pointer_id != 0 {
                let s = srv.surfaces[0];
                let p = srv.pointer_id;
                // Enter + click top-left resize edge (triggers xdg_toplevel.resize -> mock sends LEAVE, NO release).
                srv.conn
                    .queue(WlMsgBuilder::new(p, WL_POINTER_EVT_ENTER).u32(1).u32(s).fixed(2.0).fixed(2.0))
                    .unwrap();
                srv.conn
                    .queue(WlMsgBuilder::new(p, WL_POINTER_EVT_BUTTON).u32(2).u32(10).u32(WL_POINTER_BTN_LEFT).u32(WL_POINTER_BTN_PRESSED))
                    .unwrap();
                let _ = srv.conn.flush();
                phase = 1;
            } else if phase == 1
                && srv.reqs.iter().any(|m| m.opcode == XDG_TOPLEVEL_REQ_RESIZE)
            {
                let s = srv.surfaces[0];
                let p = srv.pointer_id;
                // Re-enter interior and perform a normal press + release click.
                srv.conn
                    .queue(WlMsgBuilder::new(p, WL_POINTER_EVT_ENTER).u32(3).u32(s).fixed(200.0).fixed(150.0))
                    .unwrap();
                srv.conn
                    .queue(WlMsgBuilder::new(p, WL_POINTER_EVT_BUTTON).u32(4).u32(20).u32(WL_POINTER_BTN_LEFT).u32(WL_POINTER_BTN_PRESSED))
                    .unwrap();
                srv.conn
                    .queue(WlMsgBuilder::new(p, WL_POINTER_EVT_BUTTON).u32(5).u32(21).u32(WL_POINTER_BTN_LEFT).u32(0))
                    .unwrap();
                let _ = srv.conn.flush();
                phase = 2;
            }
            thread::sleep(Duration::from_millis(4));
        }
        srv
    });

    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(cli_fd), None, true).unwrap();
    let key = WindowKey::new(0, 10);
    client
        .sync_window_list(0, &[meta_toplevel(10, 100, 400, 300)])
        .unwrap();
    client.wait_for_window_configured(key, Duration::from_secs(2)).unwrap();

    let mut btns = Vec::new();
    for _ in 0..100 {
        let _ = client.pump_nonblocking().unwrap();
        for a in client.take_actions() {
            if let HostAction::Input { event, .. } = a {
                if event.kind == INPUT_KIND_PTR_BTN {
                    btns.push((event.a, event.b, event.d));
                }
            }
        }
        if btns.len() >= 2 {
            break;
        }
        thread::sleep(Duration::from_millis(4));
    }

    assert_eq!(client.local_resizes_triggered(), 1);
    assert!(!client.window(key).unwrap().interaction.is_resizing());
    assert_eq!(btns, vec![(200, 150, 1), (200, 150, 0)]);
    drop(client);
    let _ = server.join().unwrap();
}

#[test]
fn coalesced_resize_generation_and_stale_window_list_guard() {
    // Coalesced configures do not advance generation until poll(); continuous drag
    // when guest RTT > 16 ms keeps in-flight frames from the first drag emission
    // accepted while still rejecting pre-drag and out-of-order frames.
    let mut inter = Interaction::new((400, 300), 1);
    inter.on_configure((500, 350), true, 100);
    let e1 = inter.poll(100).expect("first resize emits immediately");
    assert_eq!((e1.body, e1.generation), ((500, 350), 2));
    assert!(!inter.accepts_frame(1), "pre-drag gen=1 must be rejected");
    assert!(inter.accepts_frame(2));

    // Rapid zig-zag configures within 16 ms keep expected_layout_generation == 2.
    inter.on_configure((540, 370), true, 104);
    inter.on_configure((520, 360), true, 108);
    assert_eq!(inter.poll(110), None);
    assert_eq!(inter.expected_layout_generation, 2);
    assert!(inter.accepts_frame(2));

    // Stale pre-resize WINDOW_LIST (400x300) mid-drag must be rejected.
    assert!(!inter.observe_window_list((400, 300), 0));
    assert!(!inter.observe_window_list((400, 300), 1));

    // Once 16 ms coalescing window expires, emits latest zig-zag size with gen=3 while
    // keeping gen=2 accepted so guest RTT > 16 ms never starves continuous drag.
    let e2 = inter.poll(100 + RESIZE_COALESCE_MS).unwrap();
    assert_eq!((e2.body, e2.generation), ((520, 360), 3));
    assert_eq!(inter.last_sent_generation, 3);
    assert!(inter.accepts_frame(2), "in-flight gen=2 accepted when RTT > 16 ms");
    assert!(inter.accepts_frame(3));

    // Cell-quantized / clamped tagged WINDOW_LIST (512x352 instead of 520x360) is authoritative
    // and advances the acceptance floor to gen=3 (now late gen=2 is rejected).
    assert!(inter.observe_window_list((512, 352), 3));
    assert!(!inter.accepts_frame(2));
    assert!(!inter.observe_window_list((500, 350), 2));

    // Untagged quantized guest resize also adopts genuine size change (not stuck at drag start).
    let mut untagged = Interaction::new((400, 300), 0);
    untagged.on_configure((520, 360), true, 200);
    let _ = untagged.poll(200).unwrap();
    assert!(!untagged.observe_window_list((400, 300), 0));
    assert!(untagged.observe_window_list((512, 352), 0));

    // Focus configure arriving between drag release and guest ACK must NOT spuriously
    // start a new drag or bump expected_layout_generation past the pending final gen.
    let mut focus_race = Interaction::new((400, 300), 1);
    focus_race.on_configure((520, 360), true, 100);
    let ef = focus_race.poll(100).unwrap();
    assert_eq!(ef.generation, 2);
    focus_race.on_configure((520, 360), false, 120);
    assert_eq!(focus_race.poll(120), None);
    // Focus change delivers another non-resizing configure at (520, 360) before guest ACKs.
    focus_race.on_configure((520, 360), false, 125);
    assert_eq!(focus_race.poll(125), None);
    assert_eq!(focus_race.last_sent_generation, 2);
    assert!(focus_race.accepts_frame(2));
    assert!(focus_race.observe_window_list((520, 360), 2));
    assert!(focus_race.resize.is_none());

    // Settle and confirm via WINDOW_LIST.
    inter.on_configure((512, 352), false, 130);
    assert!(inter.observe_window_list((512, 352), 3));
    assert!(!inter.is_resizing());

    // End-to-end check through SeamlessWaylandClient::poll_resize_emissions.
    let (cli_fd, srv_fd) = test_socketpair().unwrap();
    let server = thread::spawn(move || {
        let mut srv = RichMockCompositor::new(srv_fd, false);
        for _ in 0..80 {
            srv.step_all();
            thread::sleep(Duration::from_millis(4));
        }
        srv
    });
    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(cli_fd), None, true).unwrap();
    let key = WindowKey::new(0, 20);
    let mut m = meta_toplevel(20, 200, 400, 300);
    m.layout_generation = 1;
    client.sync_window_list(0, std::slice::from_ref(&m)).unwrap();
    client.wait_for_window_configured(key, Duration::from_secs(2)).unwrap();

    // Queue a coalesced configure at t=1000 then t=1005; poll_resize_emissions at t=1020
    // must update requested_size AND emit INPUT_KIND_RESIZE with gen=3 via the shared helper.
    {
        let w = client.window_mut(key).unwrap();
        w.interaction.on_configure((500, 350), true, 1000);
    }
    client.poll_resize_emissions(1000);
    let _ = client.take_actions();
    {
        let w = client.window_mut(key).unwrap();
        w.interaction.on_configure((620, 440), true, 1005);
    }
    assert!(client.next_resize_deadline_ms().is_some());
    client.poll_resize_emissions(1020);
    assert_eq!(client.window(key).unwrap().requested_size, Some((620, 440)));
    let actions = client.take_actions();
    assert!(actions.iter().any(|a| matches!(
        a,
        HostAction::Input { event, .. }
            if event.kind == INPUT_KIND_RESIZE
                && event.a == 620
                && event.b == 440
                && event.resize_generation() == 3
    )));

    // Pre-drag stale WINDOW_LIST (gen=1) must NOT overwrite logical_width/height or clear requested_size.
    let mut stale = m.clone();
    stale.width = 450;
    stale.height = 310;
    stale.layout_generation = 1;
    client.sync_window_list(0, &[stale]).unwrap();
    assert_eq!(client.window(key).unwrap().logical_width, 400);
    assert_eq!(client.window(key).unwrap().requested_size, Some((620, 440)));

    // 3-generation in-flight drag (g1=810, g2=820, g3=830): intermediate generations adopt
    // smoothly while keeping requested_size armed until g3 reaches last_sent_generation.
    let k3 = WindowKey::new(0, 21);
    let mut m3 = meta_toplevel(21, 200, 800, 500);
    m3.scale_120 = 120;
    client.sync_window_list(0, &[m.clone(), m3.clone()]).unwrap();
    client.wait_for_window_configured(k3, Duration::from_secs(2)).unwrap();
    {
        let w = client.window_mut(k3).unwrap();
        w.interaction.on_configure((810, 500), true, 2000);
    }
    client.poll_resize_emissions(2000); // g1=810
    {
        let w = client.window_mut(k3).unwrap();
        w.interaction.on_configure((820, 500), true, 2016);
    }
    client.poll_resize_emissions(2016); // g2=820
    {
        let w = client.window_mut(k3).unwrap();
        w.interaction.on_configure((830, 500), false, 2032);
    }
    client.poll_resize_emissions(2032); // g3=830
    assert_eq!(client.window(k3).unwrap().interaction.last_sent_generation, 3);
    assert_eq!(client.window(k3).unwrap().requested_size, Some((830, 500)));

    // Frame adoption across g1 -> g2 -> g3 keeps requested_size armed through g1 & g2 and clears on g3.
    {
        let w = client.window_mut(k3).unwrap();
        w.adopt_frame_resize(810, 500, 1);
        assert_eq!((w.logical_width, w.requested_size), (810, Some((830, 500))));
        w.adopt_frame_resize(820, 500, 2);
        assert_eq!((w.logical_width, w.requested_size), (820, Some((830, 500))));
        w.adopt_frame_resize(830, 500, 3);
        assert_eq!((w.logical_width, w.requested_size), (830, None));
    }

    // Same gate on WINDOW_LIST: intermediate g4 keeps requested_size armed until g5 arrives.
    {
        let w = client.window_mut(k3).unwrap();
        w.interaction.on_configure((840, 500), true, 3000);
    }
    client.poll_resize_emissions(3000); // g4=840
    {
        let w = client.window_mut(k3).unwrap();
        w.interaction.on_configure((850, 500), false, 3016);
    }
    client.poll_resize_emissions(3016); // g5=850
    let mut mid_wl = m3.clone();
    mid_wl.width = 840;
    mid_wl.layout_generation = 4;
    client.sync_window_list(0, &[m.clone(), mid_wl]).unwrap();
    assert_eq!(client.window(k3).unwrap().logical_width, 840);
    assert_eq!(client.window(k3).unwrap().requested_size, Some((850, 500)));
    let mut fin_wl = m3;
    fin_wl.width = 850;
    fin_wl.layout_generation = 5;
    client.sync_window_list(0, &[m, fin_wl]).unwrap();
    assert_eq!(client.window(k3).unwrap().logical_width, 850);
    assert_eq!(client.window(k3).unwrap().requested_size, None);

    drop(client);
    let _ = server.join().unwrap();
}

#[test]
fn same_pid_multi_window_deferred_modal_parent_and_role_recreate() {
    let (cli_fd, srv_fd) = test_socketpair().unwrap();
    let server = thread::spawn(move || {
        let mut srv = RichMockCompositor::new(srv_fd, false);
        for _ in 0..120 {
            srv.step_all();
            thread::sleep(Duration::from_millis(4));
        }
        srv
    });

    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(cli_fd), None, true).unwrap();
    let k1 = WindowKey::new(0, 101);
    let k2 = WindowKey::new(0, 102);
    let k_modal = WindowKey::new(0, 103);

    // Same PID: Finder #1, Finder #2 (independent Toplevel carrying parent_wid), and Save ModalChild.
    let f1 = meta_toplevel(101, 555, 600, 400);
    let mut f2 = meta_toplevel(102, 555, 500, 350);
    f2.parent_wid = Some(101); // Independent Toplevel carrying parent_wid must NOT set_parent.
    let mut modal = meta_toplevel(103, 555, 360, 220);
    modal.role = WindowRoleKind::ModalChild;
    modal.parent_wid = Some(101);

    client.sync_window_list(0, &[f1.clone(), f2.clone(), modal.clone()]).unwrap();
    client.wait_for_window_configured(k1, Duration::from_secs(2)).unwrap();
    client.wait_for_window_configured(k_modal, Duration::from_secs(2)).unwrap();

    // Parent k1 is Configured (not yet Mapped), so modal_parent MUST still be None.
    assert_eq!(client.window(k_modal).unwrap().modal_parent_key(), None);
    assert_eq!(client.window(k2).unwrap().modal_parent_key(), None);

    // Map k1 -> triggers deferred xdg_toplevel.set_parent on modal (NOT on independent f2!).
    let px = vec![255u8; 600 * 400 * 4];
    assert!(client.present_cpu_bgra(k1, 600, 400, &px, 600 * 4).unwrap().is_some());
    assert_eq!(client.window(k_modal).unwrap().modal_parent_key(), Some(k1));
    assert_eq!(client.window(k2).unwrap().modal_parent_key(), None);

    // Changing modal's role to Toplevel recreates cleanly with a new surface ID.
    let old_surf = client.window(k_modal).unwrap().surface_id;
    let mut promoted = modal.clone();
    promoted.role = WindowRoleKind::Toplevel;
    client.sync_window_list(0, &[f1.clone(), f2.clone(), promoted]).unwrap();
    assert_ne!(client.window(k_modal).unwrap().surface_id, old_surf);
    assert_eq!(client.window(k_modal).unwrap().modal_parent_key(), None);

    // Nested modal grandparent preservation: f1 -> modal2 -> modal3; closing modal2 reparents modal3 -> f1.
    let k_modal2 = WindowKey::new(0, 104);
    let k_modal3 = WindowKey::new(0, 105);
    let mut modal2 = meta_toplevel(104, 555, 320, 200);
    modal2.role = WindowRoleKind::ModalChild;
    modal2.parent_wid = Some(101);
    let mut modal3 = meta_toplevel(105, 555, 240, 160);
    modal3.role = WindowRoleKind::ModalChild;
    modal3.parent_wid = Some(104);
    client.sync_window_list(0, &[f1.clone(), f2.clone(), modal2.clone(), modal3.clone()]).unwrap();
    client.wait_for_window_configured(k_modal2, Duration::from_secs(2)).unwrap();
    let m2_px = vec![255u8; 320 * 200 * 4];
    assert!(client.present_cpu_bgra(k_modal2, 320, 200, &m2_px, 320 * 4).unwrap().is_some());
    assert_eq!(client.window(k_modal2).unwrap().modal_parent_key(), Some(k1));
    assert_eq!(client.window(k_modal3).unwrap().modal_parent_key(), Some(k_modal2));
    // Close modal2: modal3 reparents cleanly to grandparent k1, then closing f1 unlinks modal3 to None.
    client.sync_window_list(0, &[f1, f2.clone(), modal3.clone()]).unwrap();
    assert_eq!(client.window(k_modal3).unwrap().modal_parent_key(), Some(k1));
    client.sync_window_list(0, &[f2, modal3]).unwrap();
    assert_eq!(client.window(k_modal3).unwrap().modal_parent_key(), None);

    client.roundtrip(Duration::from_secs(2)).unwrap();
    drop(client);
    let srv = server.join().unwrap();
    let set_parent_count = srv
        .reqs
        .iter()
        .filter(|m| {
            srv.toplevels.contains(&m.object_id) && m.opcode == XDG_TOPLEVEL_REQ_SET_PARENT
        })
        .count();
    // modal->f1, modal2->f1, modal3->modal2, modal3->f1 (grandparent), modal3->0.
    assert_eq!(set_parent_count, 5);
}

#[test]
fn subsurface_overflow_deferred_commit_and_opaque_region_reversal() {
    let (cli_fd, srv_fd) = test_socketpair().unwrap();
    let server = thread::spawn(move || {
        let mut srv = RichMockCompositor::new(srv_fd, false);
        for _ in 0..120 {
            srv.step_all();
            thread::sleep(Duration::from_millis(4));
        }
        srv
    });

    let mut client =
        SeamlessWaylandClient::from_connection(WlConnection::from_fd(cli_fd), None, true).unwrap();
    assert!(client.summary().subcompositor_supported);
    assert!(client.summary().viewporter_supported);

    let pk = WindowKey::new(0, 201);
    let sk = WindowKey::new(0, 202);
    let mut parent = meta_toplevel(201, 800, 400, 300);
    parent.x = 100;
    parent.y = 100;
    parent.has_translucent_glass = false; // Opaque interior inset enabled.
    client.sync_window_list(0, std::slice::from_ref(&parent)).unwrap();
    client.wait_for_window_configured(pk, Duration::from_secs(2)).unwrap();

    // Map parent (A=400x300, bucketed to 448x320 with wp_viewport.set_source).
    let buf_a = vec![255u8; 400 * 300 * 4];
    assert!(client.present_cpu_bgra(pk, 400, 300, &buf_a, 400 * 4).unwrap().is_some());
    assert_eq!(
        client.window(pk).unwrap().applied_opaque_region,
        Some(Rect::new(16, 16, 368, 268))
    );

    // A -> B -> A size reversal updates applied_opaque_region cleanly without stale state.
    parent.width = 420;
    parent.height = 310;
    client.sync_window_list(0, std::slice::from_ref(&parent)).unwrap();
    let buf_b = vec![255u8; 420 * 310 * 4];
    assert!(client.present_cpu_bgra(pk, 420, 310, &buf_b, 420 * 4).unwrap().is_some());
    assert_eq!(
        client.window(pk).unwrap().applied_opaque_region,
        Some(Rect::new(16, 16, 388, 278))
    );
    parent.width = 400;
    parent.height = 300;
    client.sync_window_list(0, std::slice::from_ref(&parent)).unwrap();
    assert!(client.present_cpu_bgra(pk, 400, 300, &buf_a, 400 * 4).unwrap().is_some());
    assert_eq!(
        client.window(pk).unwrap().applied_opaque_region,
        Some(Rect::new(16, 16, 368, 268))
    );

    // Create overflowing PopupSubsurface at (-20, 44) relative to parent.
    let mut sub = WindowMeta {
        wid: 202,
        pid: 800,
        x: 80,
        y: 144,
        width: 180,
        height: 120,
        parent_wid: Some(201),
        role: WindowRoleKind::PopupSubsurface,
        resizable: false,
        ..WindowMeta::default()
    };
    client.sync_window_list(0, &[parent.clone(), sub.clone()]).unwrap();
    assert!(client.window(sk).unwrap().is_subsurface());
    let sbuf = vec![255u8; 180 * 120 * 4];
    assert!(client.present_cpu_bgra(sk, 180, 120, &sbuf, 180 * 4).unwrap().is_some());

    // While parent is mid-resize (requested_size set), moving subsurface defers parent commit,
    // and clearing requested_size replays the deferred parent commit cleanly.
    client.window_mut(pk).unwrap().requested_size = Some((460, 340));
    sub.x = 70;
    client.sync_window_list(0, &[parent.clone(), sub.clone()]).unwrap();
    assert!(client.window(pk).unwrap().pending_subsurface_commit);
    client.window_mut(pk).unwrap().requested_size = None;
    // Static glass/radii toggle also refreshes set_opaque_region immediately and replays commit.
    parent.has_translucent_glass = true;
    client.sync_window_list(0, &[parent.clone(), sub]).unwrap();
    assert!(!client.window(pk).unwrap().pending_subsurface_commit);
    assert_eq!(client.window(pk).unwrap().applied_opaque_region, None);

    // Dismissing subsurface removes it cleanly.
    client.sync_window_list(0, &[parent]).unwrap();
    assert!(client.window(sk).is_none());

    client.roundtrip(Duration::from_secs(2)).unwrap();
    drop(client);
    let srv = server.join().unwrap();
    assert_eq!(srv.subsurfaces.len(), 1);
    assert!(srv.reqs.iter().any(|m| {
        srv.subsurfaces.contains(&m.object_id) && m.opcode == WL_SUBSURFACE_REQ_SET_POSITION
    }));
    assert!(srv.reqs.iter().any(|m| {
        srv.subsurfaces.contains(&m.object_id) && m.opcode == WL_SUBSURFACE_REQ_SET_DESYNC
    }));
    assert!(srv.reqs.iter().any(|m| {
        srv.viewports.contains(&m.object_id) && m.opcode == WP_VIEWPORT_REQ_SET_SOURCE
    }));
    assert!(srv.reqs.iter().any(|m| {
        srv.surfaces.contains(&m.object_id) && m.opcode == WL_SURFACE_REQ_SET_OPAQUE_REGION
    }));
}

#[test]
fn bucket_register_diagonal_headroom_traffic_lights_and_matte_wire() {
    // Traffic-lights guard protects (0..78, 0..36) while preserving top-left corner resize.
    let body = Rect::new(0, 0, 500, 360);
    let hit = WindowHitRegion::new(body, true, vec![Rect::new(0, 0, 500, 36)], Vec::new())
        .with_macos_traffic_lights_guard();
    assert_eq!(hit.classify_left_click(2.0, 2.0), HitAction::Resize(XDG_RESIZE_EDGE_TOP_LEFT));
    assert_eq!(hit.classify_left_click(30.0, 20.0), HitAction::ForwardToGuest);
    assert_eq!(hit.classify_left_click(200.0, 20.0), HitAction::Move);
    assert_eq!(compute_inset_opaque_region(body, CornerRadii::uniform(16), true), None);
    assert_eq!(
        compute_inset_opaque_region(body, CornerRadii::uniform(16), false),
        Some(Rect::new(16, 16, 468, 328))
    );

    // Diagonal resize preserves other-axis bucket headroom while resizing.
    assert_eq!(align_bucket_64(600), 640);
    assert!(!bucket_should_shrink(600, 400, 640, 448));
    assert_eq!(bucket_alloc_dims(680, 380, Some((640, 448)), true), (704, 448));
    assert_eq!(bucket_alloc_dims(300, 200, Some((704, 448)), false), (320, 256));

    // Explicit is_popup: false overrides layer == 101; [u16; 4] corner_radii parses cleanly.
    let raw = br#"{"windows":[{"wid":7,"layer":101,"is_popup":false,"corner_radii":[24,20,12,8]}]}"#;
    let parsed = WindowListMessage::decode_json(raw).unwrap();
    assert_eq!(parsed.windows[0].role, WindowRoleKind::Toplevel);
    assert_eq!(
        parsed.windows[0].corner_radii,
        CornerRadii { tl: 24, tr: 20, br: 12, bl: 8 }
    );

    // Bucketed REGISTER_DMABUF and 128B BLIT_MATTE over real AF_UNIX socketpair.
    let (cli_fd, srv_fd) = test_socketpair().unwrap();
    let dmabuf_dummy = make_temp_fd(&[0u8; 4096]);
    let worker = thread::spawn(move || {
        let mut fd_count = 0u32;
        let mut ops = Vec::new();
        for _ in 0..4 {
            let mut buf = [0u8; VK_SEAMLESS_MATTE_REQ_SIZE];
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            };
            let mut cbuf = [0u8; 64];
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf.as_mut_ptr().cast();
            msg.msg_controllen = cbuf.len() as _;
            let n = unsafe { libc::recvmsg(srv_fd.as_raw_fd(), &mut msg, 0) } as usize;
            unsafe {
                let cm = libc::CMSG_FIRSTHDR(&msg);
                if !cm.is_null() && (*cm).cmsg_type == libc::SCM_RIGHTS {
                    let mut rfd: RawFd = -1;
                    std::ptr::copy_nonoverlapping(
                        libc::CMSG_DATA(cm),
                        (&mut rfd as *mut RawFd).cast::<u8>(),
                        std::mem::size_of::<RawFd>(),
                    );
                    if rfd >= 0 {
                        fd_count += 1;
                        libc::close(rfd);
                    }
                }
            }
            let op = u16::from_le_bytes(buf[6..8].try_into().unwrap());
            let seq = u32::from_le_bytes(buf[8..12].try_into().unwrap());
            ops.push((op, n));
            if op == VK_OP_BLIT_MATTE {
                let decoded = VkSeamlessMatteRequest::decode(&buf[..n]).unwrap();
                assert_eq!(decoded.body_w, 120);
                assert_eq!(decoded.matte_flags, VK_MATTE_FLAG_CONTINUOUS_CORNER);
            }
            let resp = VkSeamlessResponse {
                magic: VK_SEAMLESS_MAGIC,
                version: VK_SEAMLESS_VERSION,
                op,
                seq,
                status: 0,
                src_width: 480,
                src_height: 350,
                blit_us: 10,
                flags: 0,
            }
            .encode();
            let sent = unsafe { libc::send(srv_fd.as_raw_fd(), resp.as_ptr().cast(), resp.len(), 0) };
            assert_eq!(sent as usize, VK_SEAMLESS_RESP_SIZE);
        }
        (fd_count, ops)
    });

    let mut vk = VkSeamlessClient::from_fd(cli_fd);
    let (mut reg, mut ever) = (false, false);
    // Frame 1 (480x350 in 512x384 bucket): sends REGISTER_DMABUF(1 FD) + BLIT_IOSURFACE(0 FDs).
    let (r1, _) = vk
        .blit_iosurface_bucketed_with_retry(
            [1; 16], 42, 512, 384, 480, 350, 2048, DRM_FORMAT_ARGB8888, DRM_FORMAT_MOD_LINEAR,
            None, dmabuf_dummy.as_raw_fd(), &mut reg, &mut ever,
        )
        .unwrap();
    assert_eq!(r1.status, 0);
    assert!(reg && ever);
    // Frame 2 (496x360 in SAME 512x384 bucket): 0 FDs, 0 re-imports!
    let (r2, _) = vk
        .blit_iosurface_bucketed_with_retry(
            [1; 16], 42, 512, 384, 496, 360, 2048, DRM_FORMAT_ARGB8888, DRM_FORMAT_MOD_LINEAR,
            None, dmabuf_dummy.as_raw_fd(), &mut reg, &mut ever,
        )
        .unwrap();
    assert_eq!(r2.status, 0);

    // Wired 128B BLIT_MATTE roundtrip.
    let mreq = VkSeamlessMatteRequest {
        base: VkSeamlessRequest::blit_iosurface(
            0, [2; 16], 42, 160, 120, 640, DRM_FORMAT_ARGB8888, DRM_FORMAT_MOD_LINEAR, None,
        ),
        body_x: 20,
        body_y: 16,
        body_w: 120,
        body_h: 88,
        r_tl: 16.0,
        r_tr: 16.0,
        r_br: 12.0,
        r_bl: 12.0,
        apron_r: 0.9,
        apron_g: 0.9,
        apron_b: 0.9,
        matte_flags: VK_MATTE_FLAG_CONTINUOUS_CORNER,
    };
    let (rm, _) = vk.blit_matte(mreq, None).unwrap();
    assert_eq!(rm.status, 0);

    let (fd_count, ops) = worker.join().unwrap();
    assert_eq!(fd_count, 1, "bucketed DMA-BUF must be imported once");
    assert_eq!(
        ops,
        vec![
            (VK_OP_REGISTER_DMABUF, VK_SEAMLESS_REQ_SIZE),
            (VK_OP_BLIT_IOSURFACE, VK_SEAMLESS_REQ_SIZE),
            (VK_OP_BLIT_IOSURFACE, VK_SEAMLESS_REQ_SIZE),
            (VK_OP_BLIT_MATTE, VK_SEAMLESS_MATTE_REQ_SIZE),
        ]
    );
}
