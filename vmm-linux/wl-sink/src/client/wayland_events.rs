//! Typed Wayland event dispatch, FD-readiness gating, seat hotplug, input forwarding,
//! touch fallback, and safe `format_table` reader for `WaylandSinkClient`.

use std::io;
use std::os::unix::io::{AsRawFd, RawFd};

use kido_display_ipc::{
    monotonic_time_ns, DisplayInputPayload, KDSP_INPUT_FLAG_PRECISE, KDSP_INPUT_FLAG_RELATIVE,
    KDSP_INPUT_GESTURE_PINCH, KDSP_INPUT_GESTURE_SWIPE, KDSP_INPUT_KEY, KDSP_INPUT_POINTER_BTN,
    KDSP_INPUT_POINTER_REL, KDSP_INPUT_SCROLL,
};

use super::{
    fd_opcode_for_kind, DmabufImportState, GlobalBinding, PendingAxisFrame, SurfaceState,
    WaylandSinkClient, WlObjectKind,
};
use crate::ergonomics::{EscapeAction, OutputInfo};
use crate::protocols::*;
use crate::wire::{wl_fixed_to_q16, WlMsgBuilder, WlMsgReader, WlRawMessage, WL_DISPLAY_ID};

const BTN_LEFT_LINUX: u16 = 0x110;

impl WaylandSinkClient {
    pub(super) fn event_requires_fd(&self, obj: u32, op: u16) -> bool {
        self.objects
            .get(&obj)
            .copied()
            .and_then(fd_opcode_for_kind)
            == Some(op)
    }

    pub(super) fn dispatch_buffered_wayland_events(
        &mut self,
        ipc_fd: Option<RawFd>,
    ) -> Result<(), String> {
        while let Some((obj, op)) = self.conn.peek_next_header()? {
            if self.event_requires_fd(obj, op) && self.conn.rx_fd_count() == 0 {
                // Wait for the accompanying SCM_RIGHTS FD to arrive before consuming this message.
                break;
            }
            let Some(msg) = self.conn.next_message()? else {
                break;
            };
            self.handle_wayland_event(msg, ipc_fd)?;
        }
        Ok(())
    }

    pub(super) fn handle_wayland_event(
        &mut self,
        msg: WlRawMessage,
        ipc_fd: Option<RawFd>,
    ) -> Result<(), String> {
        let obj = msg.object_id;
        let op = msg.opcode;

        if obj == WL_DISPLAY_ID {
            let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
            match op {
                WL_DISPLAY_EVT_ERROR => {
                    let err_obj = r.u32()?;
                    let code = r.u32()?;
                    let text = r.string()?;
                    self.last_wl_error = Some(format!(
                        "Wayland protocol error on obj={err_obj} code={code}: {text}"
                    ));
                }
                WL_DISPLAY_EVT_DELETE_ID => {
                    let id = r.u32()?;
                    self.objects.remove(&id);
                    self.pending_sync_callbacks.remove(&id);
                    self.buffer_to_slot.remove(&id);
                    self.in_flight_buffers.remove(&id);
                    self.in_flight_dmabuf_buffers.remove(&id);
                    self.ids.recycle(id);
                }
                _ => {}
            }
            return Ok(());
        }

        let Some(kind) = self.objects.get(&obj).copied() else {
            return Ok(());
        };

        match kind {
            WlObjectKind::Zombie { fd_opcode } => {
                // Consume and drop any late FD carried by a destroyed object's in-flight
                // event so the incoming SCM_RIGHTS queue never desynchronizes.
                if fd_opcode == Some(op) {
                    if let Some(fd) = self.conn.pop_rx_fd() {
                        drop(fd);
                    }
                }
            }
            WlObjectKind::SyncCallback => {
                if op == WL_CALLBACK_EVT_DONE && self.pending_sync_callbacks.remove(&obj) {
                    self.sync_done_callbacks.insert(obj);
                }
            }
            WlObjectKind::Registry => {
                let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
                match op {
                    WL_REGISTRY_EVT_GLOBAL => {
                        let name = r.u32()?;
                        let iface = r.string()?;
                        let version = r.u32()?;
                        self.on_registry_global(name, &iface, version)?;
                    }
                    WL_REGISTRY_EVT_GLOBAL_REMOVE => {
                        let name = r.u32()?;
                        if let Some((oid, xid)) = self.outputs.remove_by_global(name) {
                            self.mark_zombie(oid);
                            if let Some(x) = xid {
                                self.mark_zombie(x);
                            }
                            if self.matched_output_id == Some(oid) {
                                self.matched_output_id = None;
                            }
                        }
                        if let Some(seat) = self.seat {
                            if seat.name == name {
                                self.on_seat_capabilities(seat.id, 0, ipc_fd)?;
                                if let Some(iid) = self.shortcuts_inhibitor_id.take() {
                                    self.conn.queue(req_kbd_inhibitor_destroy(iid))?;
                                    self.mark_zombie(iid);
                                }
                                if seat.version >= 5 {
                                    self.conn
                                        .queue(WlMsgBuilder::new(seat.id, WL_SEAT_REQ_RELEASE))?;
                                }
                                self.mark_zombie(seat.id);
                                self.seat = None;
                            }
                        }
                    }
                    _ => {}
                }
            }
            WlObjectKind::Shm => {
                if op == WL_SHM_EVT_FORMAT {
                    let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
                    let fmt = r.u32()?;
                    self.shm_formats.insert(fmt);
                }
            }
            WlObjectKind::XdgWmBase => {
                if op == XDG_WM_BASE_EVT_PING {
                    let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
                    let serial = r.u32()?;
                    self.conn.queue(req_xdg_pong(obj, serial))?;
                }
            }
            WlObjectKind::XdgSurface => {
                if op == XDG_SURFACE_EVT_CONFIGURE {
                    let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
                    let serial = r.u32()?;
                    // Ignore stale pre-unmap configure events arriving while unmapping for quiesce.
                    if self.surface_state == SurfaceState::Unmapping {
                        self.pending_configure_size = None;
                        return Ok(());
                    }
                    self.conn.queue(req_xdg_surface_ack_configure(obj, serial))?;
                    if matches!(
                        self.surface_state,
                        SurfaceState::Unmapped | SurfaceState::AwaitingConfigure
                    ) {
                        self.surface_state = SurfaceState::Configured;
                    }
                    if let Some((w, h)) = self.pending_configure_size.take() {
                        if w > 0 && h > 0 {
                            self.viewport.logical_width = w;
                            self.viewport.logical_height = h;
                            if let Some(fd) = ipc_fd {
                                self.send_resize_request(fd);
                            }
                        }
                    }
                }
            }
            WlObjectKind::XdgToplevel => {
                let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
                match op {
                    XDG_TOPLEVEL_EVT_CONFIGURE => {
                        let w = r.i32()?.max(0) as u32;
                        let h = r.i32()?.max(0) as u32;
                        let states = r.array()?;
                        let mut is_fs = false;
                        for chunk in states.chunks_exact(4) {
                            if u32::from_ne_bytes(chunk.try_into().unwrap()) == 2 {
                                is_fs = true;
                            }
                        }
                        self.fullscreen_active = is_fs;
                        if w > 0 && h > 0 {
                            self.pending_configure_size = Some((w, h));
                        }
                    }
                    XDG_TOPLEVEL_EVT_CLOSE => {
                        self.close_requested = true;
                    }
                    _ => {}
                }
            }
            WlObjectKind::FractionalScale => {
                if op == WP_FRACTIONAL_SCALE_EVT_PREFERRED_SCALE {
                    let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
                    let scale_120 = r.u32()?.clamp(30, 960);
                    if scale_120 != self.viewport.scale_120 {
                        self.viewport.scale_120 = scale_120;
                        if let Some(fd) = ipc_fd {
                            self.send_resize_request(fd);
                        }
                    }
                }
            }
            WlObjectKind::Buffer => {
                if op == WL_BUFFER_EVT_RELEASE {
                    self.in_flight_buffers.remove(&obj);
                    self.in_flight_dmabuf_buffers.remove(&obj);
                    if let Some(&(slot_id, frame_seq)) = self.buffer_to_slot.get(&obj) {
                        if let Some(fd) = ipc_fd {
                            self.send_frame_release(fd, slot_id, frame_seq, 0);
                        }
                    }
                }
            }
            WlObjectKind::Seat => {
                if op == WL_SEAT_EVT_CAPABILITIES {
                    let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
                    let caps = r.u32()?;
                    self.on_seat_capabilities(obj, caps, ipc_fd)?;
                }
            }
            WlObjectKind::Keyboard => {
                self.handle_keyboard_event(op, &msg.args, ipc_fd)?;
            }
            WlObjectKind::Pointer => {
                self.handle_pointer_event(op, &msg.args, ipc_fd)?;
            }
            WlObjectKind::Touch => {
                self.handle_touch_event(op, &msg.args, ipc_fd)?;
            }
            WlObjectKind::RelativePointer => {
                if op == ZWP_REL_PTR_EVT_RELATIVE_MOTION {
                    let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
                    let _utime_hi = r.u32()?;
                    let _utime_lo = r.u32()?;
                    let dx = r.fixed_raw()?;
                    let dy = r.fixed_raw()?;
                    let dx_unaccel = r.fixed_raw()?;
                    let dy_unaccel = r.fixed_raw()?;
                    // Only emit POINTER_REL while pointer lock is active so unlocked motion
                    // never double-injects both POINTER_ABS and POINTER_REL.
                    if self.escape_fsm.pointer_locked() {
                        if let Some(fd) = ipc_fd {
                            let ev = DisplayInputPayload {
                                timestamp_ns: monotonic_time_ns(),
                                kind: KDSP_INPUT_POINTER_REL,
                                code: 0,
                                value: 0,
                                flags: KDSP_INPUT_FLAG_RELATIVE,
                                modifiers: self.escape_fsm.modifiers_mask(),
                                x_q16: 0,
                                y_q16: 0,
                                dx_q16: wl_fixed_to_q16(if dx_unaccel != 0 {
                                    dx_unaccel
                                } else {
                                    dx
                                }),
                                dy_q16: wl_fixed_to_q16(if dy_unaccel != 0 {
                                    dy_unaccel
                                } else {
                                    dy
                                }),
                                aux0_q16: 0,
                                aux1_q16: 0,
                            };
                            self.send_input_event(fd, ev);
                        }
                    }
                }
            }
            WlObjectKind::LockedPointer => match op {
                ZWP_LOCKED_POINTER_EVT_LOCKED => self.escape_fsm.set_pointer_locked(true),
                ZWP_LOCKED_POINTER_EVT_UNLOCKED => self.escape_fsm.set_pointer_locked(false),
                _ => {}
            },
            WlObjectKind::SwipeGesture => {
                self.handle_swipe_gesture(op, &msg.args, ipc_fd)?;
            }
            WlObjectKind::PinchGesture => {
                self.handle_pinch_gesture(op, &msg.args, ipc_fd)?;
            }
            WlObjectKind::LinuxDmabuf => {
                let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
                match op {
                    ZWP_LINUX_DMABUF_EVT_FORMAT => {
                        let fourcc = r.u32()?;
                        self.dmabuf.record_format(fourcc);
                    }
                    ZWP_LINUX_DMABUF_EVT_MODIFIER => {
                        let fourcc = r.u32()?;
                        let hi = r.u32()?;
                        let lo = r.u32()?;
                        let modifier = (u64::from(hi) << 32) | u64::from(lo);
                        self.dmabuf.record_modifier(fourcc, modifier);
                    }
                    _ => {}
                }
            }
            WlObjectKind::DmabufFeedback => {
                let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
                match op {
                    ZWP_LINUX_DMABUF_FEEDBACK_EVT_FORMAT_TABLE => {
                        let fd = r.fd()?;
                        let size = r.u32()? as usize;
                        if let Ok(bytes) = read_format_table_fd(fd.as_raw_fd(), size) {
                            self.dmabuf.load_feedback_format_table(&bytes);
                        }
                        drop(fd);
                    }
                    ZWP_LINUX_DMABUF_FEEDBACK_EVT_TRANCHE_FORMATS => {
                        let indices = r.array()?;
                        self.dmabuf.apply_tranche_indices(&indices);
                    }
                    ZWP_LINUX_DMABUF_FEEDBACK_EVT_DONE => {
                        self.dmabuf.commit_feedback_done();
                    }
                    _ => {}
                }
            }
            WlObjectKind::DmabufParams { slot_id } => {
                let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
                match op {
                    ZWP_LINUX_BUFFER_PARAMS_EVT_CREATED => {
                        let bid = r.u32()?;
                        self.objects.insert(bid, WlObjectKind::Buffer);
                        self.conn.queue(req_dmabuf_params_destroy(obj))?;
                        self.mark_zombie(obj);
                        let attached = slot_id.and_then(|sid| self.dmabuf_slots.get_mut(&sid));
                        if let Some(slot) = attached {
                            if matches!(slot.state, DmabufImportState::Pending { params_id } if params_id == obj)
                            {
                                slot.state = DmabufImportState::Ready(bid);
                            } else {
                                self.conn.queue(req_buffer_destroy(bid))?;
                                self.mark_zombie(bid);
                            }
                        } else {
                            // Orphaned pending params (e.g., replaced or quiesced): destroy immediately.
                            self.conn.queue(req_buffer_destroy(bid))?;
                            self.mark_zombie(bid);
                        }
                    }
                    ZWP_LINUX_BUFFER_PARAMS_EVT_FAILED => {
                        self.conn.queue(req_dmabuf_params_destroy(obj))?;
                        self.mark_zombie(obj);
                        if let Some(slot) = slot_id.and_then(|sid| self.dmabuf_slots.get_mut(&sid))
                        {
                            if matches!(slot.state, DmabufImportState::Pending { params_id } if params_id == obj)
                            {
                                slot.state = DmabufImportState::Failed;
                                slot.fd = None;
                            }
                        }
                    }
                    _ => {}
                }
            }
            WlObjectKind::Output => {
                let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
                if let Some(out) = self.outputs.get_mut(obj) {
                    match op {
                        WL_OUTPUT_EVT_GEOMETRY => {
                            let _x = r.i32()?;
                            let _y = r.i32()?;
                            let _pw = r.i32()?;
                            let _ph = r.i32()?;
                            let _sub = r.i32()?;
                            out.make = r.string()?;
                            out.model = r.string()?;
                            let _tf = r.i32()?;
                        }
                        WL_OUTPUT_EVT_MODE => {
                            let flags = r.u32()?;
                            let w = r.i32()?.max(0) as u32;
                            let h = r.i32()?.max(0) as u32;
                            let refresh = r.i32()?.max(0) as u32;
                            if (flags & WL_OUTPUT_MODE_CURRENT) != 0 || out.mode_width == 0 {
                                out.mode_width = w;
                                out.mode_height = h;
                                out.refresh_mhz = refresh;
                            }
                        }
                        WL_OUTPUT_EVT_SCALE => {
                            out.integer_scale = r.i32()?.max(1) as u32;
                        }
                        WL_OUTPUT_EVT_NAME => {
                            out.name = r.string()?;
                        }
                        WL_OUTPUT_EVT_DESCRIPTION => {
                            out.description = r.string()?;
                        }
                        WL_OUTPUT_EVT_DONE => {
                            out.done = true;
                        }
                        _ => {}
                    }
                }
            }
            WlObjectKind::XdgOutput => {
                let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
                if let Some(out) = self.outputs.get_by_xdg_mut(obj) {
                    match op {
                        ZXDG_OUTPUT_EVT_LOGICAL_POSITION => {
                            let _x = r.i32()?;
                            let _y = r.i32()?;
                        }
                        ZXDG_OUTPUT_EVT_LOGICAL_SIZE => {
                            out.logical_width = r.i32()?.max(0) as u32;
                            out.logical_height = r.i32()?.max(0) as u32;
                        }
                        ZXDG_OUTPUT_EVT_NAME => {
                            let n = r.string()?;
                            if out.name.is_empty() {
                                out.name = n;
                            }
                        }
                        ZXDG_OUTPUT_EVT_DESCRIPTION => {
                            let d = r.string()?;
                            if out.description.is_empty() {
                                out.description = d;
                            }
                        }
                        ZXDG_OUTPUT_EVT_DONE => {
                            out.done = true;
                        }
                        _ => {}
                    }
                }
            }
            WlObjectKind::DrmLeaseDevice => {
                let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
                match op {
                    WP_DRM_LEASE_DEV_EVT_DRM_FD => {
                        let fd = r.fd()?;
                        drop(fd);
                    }
                    WP_DRM_LEASE_DEV_EVT_CONNECTOR => {
                        let conn_obj_id = r.u32()?;
                        self.objects
                            .insert(conn_obj_id, WlObjectKind::DrmLeaseConnector);
                        self.drm_leases.add_connector(obj, conn_obj_id);
                    }
                    WP_DRM_LEASE_DEV_EVT_DONE | WP_DRM_LEASE_DEV_EVT_RELEASED => {}
                    _ => {}
                }
            }
            WlObjectKind::DrmLeaseConnector => {
                let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
                if let Some(conn) = self.drm_leases.connector_mut(obj) {
                    match op {
                        WP_DRM_LEASE_CONN_EVT_NAME => conn.name = r.string()?,
                        WP_DRM_LEASE_CONN_EVT_DESCRIPTION => conn.description = r.string()?,
                        WP_DRM_LEASE_CONN_EVT_CONNECTOR_ID => conn.connector_id = r.u32()?,
                        WP_DRM_LEASE_CONN_EVT_DONE => conn.done = true,
                        WP_DRM_LEASE_CONN_EVT_WITHDRAWN => conn.withdrawn = true,
                        _ => {}
                    }
                }
            }
            WlObjectKind::DrmLease => {
                let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
                match op {
                    WP_DRM_LEASE_EVT_LEASE_FD => {
                        let fd = r.fd()?;
                        self.drm_leases.leased_fd = Some(fd);
                    }
                    WP_DRM_LEASE_EVT_FINISHED => {
                        self.drm_leases.lease_finished = true;
                    }
                    _ => {}
                }
            }
            WlObjectKind::Compositor
            | WlObjectKind::ShmPool
            | WlObjectKind::Surface
            | WlObjectKind::Region
            | WlObjectKind::ShortcutsInhibitor
            | WlObjectKind::Viewport
            | WlObjectKind::DrmLeaseRequest => {}
        }

        Ok(())
    }

    fn on_registry_global(
        &mut self,
        name: u32,
        iface: &str,
        version: u32,
    ) -> Result<(), String> {
        match iface {
            IFACE_WL_COMPOSITOR if self.compositor.is_none() => {
                let v = version.min(6);
                let id = self.bind_global(name, iface, v, WlObjectKind::Compositor)?;
                self.compositor = Some(GlobalBinding { name, id, version: v });
            }
            IFACE_WL_SHM if self.shm.is_none() => {
                let v = version.min(1);
                let id = self.bind_global(name, iface, v, WlObjectKind::Shm)?;
                self.shm = Some(GlobalBinding { name, id, version: v });
            }
            IFACE_XDG_WM_BASE if self.xdg_wm_base.is_none() => {
                let v = version.min(6);
                let id = self.bind_global(name, iface, v, WlObjectKind::XdgWmBase)?;
                self.xdg_wm_base = Some(GlobalBinding { name, id, version: v });
            }
            IFACE_WL_SEAT if self.seat.is_none() => {
                let v = version.min(8);
                let id = self.bind_global(name, iface, v, WlObjectKind::Seat)?;
                self.seat = Some(GlobalBinding { name, id, version: v });
            }
            IFACE_WL_OUTPUT => {
                let v = version.min(4);
                let id = self.bind_global(name, iface, v, WlObjectKind::Output)?;
                self.outputs.insert(OutputInfo::new(id, name));
            }
            IFACE_ZXDG_OUTPUT_MANAGER_V1 if self.xdg_output_mgr.is_none() => {
                let v = version.min(3);
                let id = self.bind_global(name, iface, v, WlObjectKind::XdgOutput)?;
                self.xdg_output_mgr = Some(GlobalBinding { name, id, version: v });
            }
            IFACE_ZWP_LINUX_DMABUF_V1 if self.linux_dmabuf.is_none() => {
                let v = version.min(4);
                let id = self.bind_global(name, iface, v, WlObjectKind::LinuxDmabuf)?;
                self.linux_dmabuf = Some(GlobalBinding { name, id, version: v });
            }
            IFACE_WP_FRACTIONAL_SCALE_MANAGER_V1 if self.fractional_scale_mgr.is_none() => {
                let v = version.min(1);
                let id = self.bind_global(name, iface, v, WlObjectKind::FractionalScale)?;
                self.fractional_scale_mgr = Some(GlobalBinding { name, id, version: v });
            }
            IFACE_WP_VIEWPORTER if self.viewporter.is_none() => {
                let v = version.min(1);
                let id = self.bind_global(name, iface, v, WlObjectKind::Viewport)?;
                self.viewporter = Some(GlobalBinding { name, id, version: v });
            }
            IFACE_ZWP_KEYBOARD_SHORTCUTS_INHIBIT_MANAGER_V1
                if self.shortcuts_inhibit_mgr.is_none() =>
            {
                let v = version.min(1);
                let id = self.bind_global(name, iface, v, WlObjectKind::ShortcutsInhibitor)?;
                self.shortcuts_inhibit_mgr = Some(GlobalBinding { name, id, version: v });
            }
            IFACE_ZWP_POINTER_CONSTRAINTS_V1 if self.pointer_constraints.is_none() => {
                let v = version.min(1);
                let id = self.bind_global(name, iface, v, WlObjectKind::LockedPointer)?;
                self.pointer_constraints = Some(GlobalBinding { name, id, version: v });
            }
            IFACE_ZWP_RELATIVE_POINTER_MANAGER_V1 if self.relative_pointer_mgr.is_none() => {
                let v = version.min(1);
                let id = self.bind_global(name, iface, v, WlObjectKind::RelativePointer)?;
                self.relative_pointer_mgr = Some(GlobalBinding { name, id, version: v });
            }
            IFACE_ZWP_POINTER_GESTURES_V1 if self.pointer_gestures.is_none() => {
                let v = version.min(3);
                let id = self.bind_global(name, iface, v, WlObjectKind::SwipeGesture)?;
                self.pointer_gestures = Some(GlobalBinding { name, id, version: v });
            }
            IFACE_WP_DRM_LEASE_DEVICE_V1 => {
                let v = version.min(1);
                let id = self.bind_global(name, iface, v, WlObjectKind::DrmLeaseDevice)?;
                self.drm_leases.add_device(id);
            }
            _ => {}
        }
        Ok(())
    }

    fn bind_global(
        &mut self,
        name: u32,
        iface: &str,
        version: u32,
        kind: WlObjectKind,
    ) -> Result<u32, String> {
        let id = self.alloc_obj(kind)?;
        self.conn
            .queue(req_registry_bind(self.registry_id, name, iface, version, id))?;
        Ok(id)
    }

    /// Handles dynamic `wl_seat` capability advertisement and removal (hotplug/sleep recovery).
    fn on_seat_capabilities(
        &mut self,
        seat_id: u32,
        caps: u32,
        ipc_fd: Option<RawFd>,
    ) -> Result<(), String> {
        let seat_ver = self.seat.map_or(1, |s| s.version);

        // Pointer capability added / removed.
        if (caps & WL_SEAT_CAP_POINTER) != 0 {
            if self.pointer_id.is_none() {
                let pid = self.alloc_obj(WlObjectKind::Pointer)?;
                self.conn
                    .queue(WlMsgBuilder::new(seat_id, WL_SEAT_REQ_GET_POINTER).u32(pid))?;
                self.pointer_id = Some(pid);

                if let Some(rel_mgr) = self.relative_pointer_mgr {
                    let rid = self.alloc_obj(WlObjectKind::RelativePointer)?;
                    self.conn.queue(req_rel_ptr_get(rel_mgr.id, rid, pid))?;
                    self.rel_pointer_id = Some(rid);
                }
                if let Some(gest_mgr) = self.pointer_gestures {
                    let sw_id = self.alloc_obj(WlObjectKind::SwipeGesture)?;
                    let pi_id = self.alloc_obj(WlObjectKind::PinchGesture)?;
                    self.conn
                        .queue(req_ptr_gestures_get_swipe(gest_mgr.id, sw_id, pid))?;
                    self.conn
                        .queue(req_ptr_gestures_get_pinch(gest_mgr.id, pi_id, pid))?;
                    self.swipe_gesture_id = Some(sw_id);
                    self.pinch_gesture_id = Some(pi_id);
                }
            }
        } else if let Some(pid) = self.pointer_id.take() {
            if let Some(lid) = self.locked_pointer_id.take() {
                self.conn.queue(req_locked_pointer_destroy(lid))?;
                self.mark_zombie(lid);
            }
            if let Some(rid) = self.rel_pointer_id.take() {
                self.conn.queue(req_rel_ptr_destroy(rid))?;
                self.mark_zombie(rid);
            }
            if let Some(sw_id) = self.swipe_gesture_id.take() {
                self.conn.queue(req_gesture_swipe_destroy(sw_id))?;
                self.mark_zombie(sw_id);
            }
            if let Some(pi_id) = self.pinch_gesture_id.take() {
                self.conn.queue(req_gesture_pinch_destroy(pi_id))?;
                self.mark_zombie(pi_id);
            }
            if seat_ver >= 3 {
                self.conn.queue(req_pointer_release(pid))?;
            }
            self.mark_zombie(pid);
            self.pending_axis = PendingAxisFrame::default();
            self.escape_fsm.set_pointer_locked(false);
            if let Some(fd) = ipc_fd {
                self.send_focus_event(fd, false);
            }
        }

        // Keyboard capability added / removed.
        if (caps & WL_SEAT_CAP_KEYBOARD) != 0 {
            if self.keyboard_id.is_none() {
                let kid = self.alloc_obj(WlObjectKind::Keyboard)?;
                self.conn
                    .queue(WlMsgBuilder::new(seat_id, WL_SEAT_REQ_GET_KEYBOARD).u32(kid))?;
                self.keyboard_id = Some(kid);
                self.sync_shortcuts_inhibitor()?;
            }
        } else if let Some(kid) = self.keyboard_id.take() {
            if let Some(iid) = self.shortcuts_inhibitor_id.take() {
                self.conn.queue(req_kbd_inhibitor_destroy(iid))?;
                self.mark_zombie(iid);
            }
            if seat_ver >= 3 {
                self.conn.queue(req_keyboard_release(kid))?;
            }
            self.mark_zombie(kid);
            self.kbd_focused = false;
            self.escape_fsm.reset_keys();
            if let Some(fd) = ipc_fd {
                self.send_focus_event(fd, false);
            }
        }

        // Touch capability added / removed.
        if (caps & WL_SEAT_CAP_TOUCH) != 0 {
            if self.touch_id.is_none() {
                let tid = self.alloc_obj(WlObjectKind::Touch)?;
                self.conn
                    .queue(WlMsgBuilder::new(seat_id, WL_SEAT_REQ_GET_TOUCH).u32(tid))?;
                self.touch_id = Some(tid);
            }
        } else if let Some(tid) = self.touch_id.take() {
            if seat_ver >= 3 {
                self.conn.queue(req_touch_release(tid))?;
            }
            self.mark_zombie(tid);
            if self.active_touch_id.take().is_some() {
                if let Some(fd) = ipc_fd {
                    self.emit_touch_button(fd, false);
                }
            }
        }

        Ok(())
    }

    fn handle_keyboard_event(
        &mut self,
        op: u16,
        args: &[u8],
        ipc_fd: Option<RawFd>,
    ) -> Result<(), String> {
        let mut r = WlMsgReader::new(args, self.conn.rx_fds_mut());
        match op {
            WL_KEYBOARD_EVT_KEYMAP => {
                let _format = r.u32()?;
                let fd = r.fd()?;
                let _size = r.u32()?;
                drop(fd);
            }
            WL_KEYBOARD_EVT_ENTER => {
                let _serial = r.u32()?;
                let _surface = r.u32()?;
                let keys_bytes = r.array()?;
                let mut keys = Vec::with_capacity(keys_bytes.len() / 4);
                for chunk in keys_bytes.chunks_exact(4) {
                    keys.push(u32::from_ne_bytes(chunk.try_into().unwrap()) as u16);
                }
                self.kbd_focused = true;
                self.escape_fsm.sync_entered_keys(&keys);
                if let Some(fd) = ipc_fd {
                    self.send_focus_event(fd, true);
                }
            }
            WL_KEYBOARD_EVT_LEAVE => {
                let _serial = r.u32()?;
                let _surface = r.u32()?;
                self.kbd_focused = false;
                self.escape_fsm.reset_keys();
                // Keep shortcuts inhibitor alive across focus leave/enter (no re-prompt loops).
                if let Some(fd) = ipc_fd {
                    self.send_focus_event(fd, false);
                }
            }
            WL_KEYBOARD_EVT_KEY => {
                let _serial = r.u32()?;
                let _time = r.u32()?;
                let key = r.u32()? as u16;
                let state = r.u32()?;
                let pressed = state != 0;
                match self.escape_fsm.observe_key(key, pressed) {
                    EscapeAction::ToggleGrab {
                        inhibit_shortcuts: _,
                        release_pointer_lock,
                    } => {
                        if release_pointer_lock {
                            self.release_pointer_lock()?;
                        }
                        self.sync_shortcuts_inhibitor()?;
                        // Emit explicit key-ups for currently held chord keys while keeping
                        // guest focus intact so typing resumes cleanly.
                        if let Some(fd) = ipc_fd {
                            let held = self.escape_fsm.pressed_keys();
                            self.emit_key_releases(fd, &held);
                        }
                        return Ok(());
                    }
                    EscapeAction::None => {}
                }
                if let Some(fd) = ipc_fd {
                    let ev = DisplayInputPayload {
                        timestamp_ns: monotonic_time_ns(),
                        kind: KDSP_INPUT_KEY,
                        code: key,
                        value: i32::from(pressed),
                        flags: 0,
                        modifiers: self.escape_fsm.modifiers_mask(),
                        x_q16: 0,
                        y_q16: 0,
                        dx_q16: 0,
                        dy_q16: 0,
                        aux0_q16: 0,
                        aux1_q16: 0,
                    };
                    self.send_input_event(fd, ev);
                }
            }
            WL_KEYBOARD_EVT_MODIFIERS => {
                let _serial = r.u32()?;
                let depressed = r.u32()?;
                let latched = r.u32()?;
                let locked = r.u32()?;
                let _group = r.u32()?;
                self.escape_fsm.sync_modifiers(depressed, latched, locked);
            }
            WL_KEYBOARD_EVT_REPEAT_INFO => {}
            _ => {}
        }
        Ok(())
    }

    fn handle_pointer_event(
        &mut self,
        op: u16,
        args: &[u8],
        ipc_fd: Option<RawFd>,
    ) -> Result<(), String> {
        let mut r = WlMsgReader::new(args, self.conn.rx_fds_mut());
        match op {
            WL_POINTER_EVT_ENTER => {
                let serial = r.u32()?;
                let _surface = r.u32()?;
                let sx = r.fixed_raw()?;
                let sy = r.fixed_raw()?;
                self.last_pointer_fixed = (sx, sy);
                // Hide redundant host compositor cursor over the guest macOS desktop surface.
                if let Some(pid) = self.pointer_id {
                    self.conn
                        .queue(req_pointer_set_cursor(pid, serial, 0, 0, 0))?;
                }
                if !self.escape_fsm.pointer_locked() {
                    if let Some(fd) = ipc_fd {
                        self.emit_pointer_abs(fd, sx, sy);
                    }
                }
            }
            WL_POINTER_EVT_LEAVE => {
                let _serial = r.u32()?;
                let _surface = r.u32()?;
            }
            WL_POINTER_EVT_MOTION => {
                let _time = r.u32()?;
                let sx = r.fixed_raw()?;
                let sy = r.fixed_raw()?;
                self.last_pointer_fixed = (sx, sy);
                if !self.escape_fsm.pointer_locked() {
                    if let Some(fd) = ipc_fd {
                        self.emit_pointer_abs(fd, sx, sy);
                    }
                }
            }
            WL_POINTER_EVT_BUTTON => {
                let _serial = r.u32()?;
                let _time = r.u32()?;
                let button = r.u32()? as u16;
                let state = r.u32()?;
                if let Some(fd) = ipc_fd {
                    let (xq, yq) = self.viewport.surface_fixed_to_framebuffer_q16(
                        self.last_pointer_fixed.0,
                        self.last_pointer_fixed.1,
                        self.fb_width,
                        self.fb_height,
                    );
                    let ev = DisplayInputPayload {
                        timestamp_ns: monotonic_time_ns(),
                        kind: KDSP_INPUT_POINTER_BTN,
                        code: button,
                        value: i32::from(state != 0),
                        flags: if self.escape_fsm.pointer_locked() {
                            KDSP_INPUT_FLAG_RELATIVE
                        } else {
                            0
                        },
                        modifiers: self.escape_fsm.modifiers_mask(),
                        x_q16: xq,
                        y_q16: yq,
                        dx_q16: 0,
                        dy_q16: 0,
                        aux0_q16: 0,
                        aux1_q16: 0,
                    };
                    self.send_input_event(fd, ev);
                }
            }
            WL_POINTER_EVT_AXIS => {
                let _time = r.u32()?;
                let axis = r.u32()?;
                let val_fixed = r.fixed_raw()?;
                let q16 = wl_fixed_to_q16(val_fixed);
                if axis == WL_POINTER_AXIS_HORIZONTAL {
                    self.pending_axis.dx_q16 = self.pending_axis.dx_q16.saturating_add(q16);
                } else if axis == WL_POINTER_AXIS_VERTICAL {
                    self.pending_axis.dy_q16 = self.pending_axis.dy_q16.saturating_add(q16);
                }
                self.pending_axis.has_data = true;
                if self.seat.is_some_and(|s| s.version < 5) {
                    if let Some(fd) = ipc_fd {
                        self.flush_pending_axis(fd);
                    }
                }
            }
            WL_POINTER_EVT_AXIS_SOURCE => {
                let src = r.u32()?;
                if src == WL_POINTER_AXIS_SOURCE_FINGER || src == WL_POINTER_AXIS_SOURCE_CONTINUOUS
                {
                    self.pending_axis.precise = true;
                }
            }
            WL_POINTER_EVT_FRAME => {
                // Always clear pending_axis on frame boundary so `precise` never leaks into
                // a subsequent discrete wheel event.
                let ax = std::mem::take(&mut self.pending_axis);
                if ax.has_data {
                    if let Some(fd) = ipc_fd {
                        self.emit_scroll_frame(fd, ax);
                    }
                }
            }
            WL_POINTER_EVT_AXIS_STOP
            | WL_POINTER_EVT_AXIS_DISCRETE
            | WL_POINTER_EVT_AXIS_VALUE120 => {}
            _ => {}
        }
        Ok(())
    }

    fn handle_touch_event(
        &mut self,
        op: u16,
        args: &[u8],
        ipc_fd: Option<RawFd>,
    ) -> Result<(), String> {
        let mut r = WlMsgReader::new(args, self.conn.rx_fds_mut());
        match op {
            WL_TOUCH_EVT_DOWN => {
                let _serial = r.u32()?;
                let _time = r.u32()?;
                let _surface = r.u32()?;
                let id = r.i32()?;
                let sx = r.fixed_raw()?;
                let sy = r.fixed_raw()?;
                if self.active_touch_id.is_none() {
                    self.active_touch_id = Some(id);
                    self.last_pointer_fixed = (sx, sy);
                    if let Some(fd) = ipc_fd {
                        self.emit_pointer_abs(fd, sx, sy);
                        self.emit_touch_button(fd, true);
                    }
                }
            }
            WL_TOUCH_EVT_MOTION => {
                let _time = r.u32()?;
                let id = r.i32()?;
                let sx = r.fixed_raw()?;
                let sy = r.fixed_raw()?;
                if self.active_touch_id == Some(id) {
                    self.last_pointer_fixed = (sx, sy);
                    if let Some(fd) = ipc_fd {
                        self.emit_pointer_abs(fd, sx, sy);
                    }
                }
            }
            WL_TOUCH_EVT_UP => {
                let _serial = r.u32()?;
                let _time = r.u32()?;
                let id = r.i32()?;
                if self.active_touch_id == Some(id) {
                    self.active_touch_id = None;
                    if let Some(fd) = ipc_fd {
                        self.emit_touch_button(fd, false);
                    }
                }
            }
            WL_TOUCH_EVT_CANCEL => {
                if self.active_touch_id.take().is_some() {
                    if let Some(fd) = ipc_fd {
                        self.emit_touch_button(fd, false);
                    }
                }
            }
            WL_TOUCH_EVT_FRAME => {}
            _ => {}
        }
        Ok(())
    }

    fn emit_touch_button(&mut self, ipc_fd: RawFd, down: bool) {
        let (xq, yq) = self.viewport.surface_fixed_to_framebuffer_q16(
            self.last_pointer_fixed.0,
            self.last_pointer_fixed.1,
            self.fb_width,
            self.fb_height,
        );
        let ev = DisplayInputPayload {
            timestamp_ns: monotonic_time_ns(),
            kind: KDSP_INPUT_POINTER_BTN,
            code: BTN_LEFT_LINUX,
            value: i32::from(down),
            flags: 0,
            modifiers: self.escape_fsm.modifiers_mask(),
            x_q16: xq,
            y_q16: yq,
            dx_q16: 0,
            dy_q16: 0,
            aux0_q16: 0,
            aux1_q16: 0,
        };
        self.send_input_event(ipc_fd, ev);
    }

    fn flush_pending_axis(&mut self, ipc_fd: RawFd) {
        let ax = std::mem::take(&mut self.pending_axis);
        if ax.has_data {
            self.emit_scroll_frame(ipc_fd, ax);
        }
    }

    fn emit_scroll_frame(&mut self, ipc_fd: RawFd, ax: PendingAxisFrame) {
        let (xq, yq) = self.viewport.surface_fixed_to_framebuffer_q16(
            self.last_pointer_fixed.0,
            self.last_pointer_fixed.1,
            self.fb_width,
            self.fb_height,
        );
        let mut flags = if ax.precise {
            KDSP_INPUT_FLAG_PRECISE
        } else {
            0
        };
        if self.escape_fsm.pointer_locked() {
            flags |= KDSP_INPUT_FLAG_RELATIVE;
        }
        let ev = DisplayInputPayload {
            timestamp_ns: monotonic_time_ns(),
            kind: KDSP_INPUT_SCROLL,
            code: 0,
            value: 0,
            flags,
            modifiers: self.escape_fsm.modifiers_mask(),
            x_q16: xq,
            y_q16: yq,
            dx_q16: ax.dx_q16,
            dy_q16: ax.dy_q16,
            aux0_q16: 0,
            aux1_q16: 0,
        };
        self.send_input_event(ipc_fd, ev);
    }

    fn handle_swipe_gesture(
        &mut self,
        op: u16,
        args: &[u8],
        ipc_fd: Option<RawFd>,
    ) -> Result<(), String> {
        let mut r = WlMsgReader::new(args, self.conn.rx_fds_mut());
        let ev = match op {
            ZWP_GESTURE_SWIPE_EVT_BEGIN => {
                let _serial = r.u32()?;
                let _time = r.u32()?;
                let _surf = r.u32()?;
                let fingers = r.u32()? as i32;
                DisplayInputPayload {
                    timestamp_ns: monotonic_time_ns(),
                    kind: KDSP_INPUT_GESTURE_SWIPE,
                    code: 0,
                    value: fingers,
                    flags: 0,
                    modifiers: self.escape_fsm.modifiers_mask(),
                    x_q16: 0,
                    y_q16: 0,
                    dx_q16: 0,
                    dy_q16: 0,
                    aux0_q16: 0,
                    aux1_q16: 0,
                }
            }
            ZWP_GESTURE_SWIPE_EVT_UPDATE => {
                let _time = r.u32()?;
                let dx = r.fixed_raw()?;
                let dy = r.fixed_raw()?;
                DisplayInputPayload {
                    timestamp_ns: monotonic_time_ns(),
                    kind: KDSP_INPUT_GESTURE_SWIPE,
                    code: 1,
                    value: 0,
                    flags: 0,
                    modifiers: self.escape_fsm.modifiers_mask(),
                    x_q16: 0,
                    y_q16: 0,
                    dx_q16: wl_fixed_to_q16(dx),
                    dy_q16: wl_fixed_to_q16(dy),
                    aux0_q16: 0,
                    aux1_q16: 0,
                }
            }
            ZWP_GESTURE_SWIPE_EVT_END => {
                let _serial = r.u32()?;
                let _time = r.u32()?;
                let cancelled = r.i32()?;
                DisplayInputPayload {
                    timestamp_ns: monotonic_time_ns(),
                    kind: KDSP_INPUT_GESTURE_SWIPE,
                    code: if cancelled != 0 { 3 } else { 2 },
                    value: 0,
                    flags: 0,
                    modifiers: self.escape_fsm.modifiers_mask(),
                    x_q16: 0,
                    y_q16: 0,
                    dx_q16: 0,
                    dy_q16: 0,
                    aux0_q16: 0,
                    aux1_q16: 0,
                }
            }
            _ => return Ok(()),
        };
        if let Some(fd) = ipc_fd {
            self.send_input_event(fd, ev);
        }
        Ok(())
    }

    fn handle_pinch_gesture(
        &mut self,
        op: u16,
        args: &[u8],
        ipc_fd: Option<RawFd>,
    ) -> Result<(), String> {
        let mut r = WlMsgReader::new(args, self.conn.rx_fds_mut());
        let ev = match op {
            ZWP_GESTURE_PINCH_EVT_BEGIN => {
                let _serial = r.u32()?;
                let _time = r.u32()?;
                let _surf = r.u32()?;
                let fingers = r.u32()? as i32;
                DisplayInputPayload {
                    timestamp_ns: monotonic_time_ns(),
                    kind: KDSP_INPUT_GESTURE_PINCH,
                    code: 0,
                    value: fingers,
                    flags: 0,
                    modifiers: self.escape_fsm.modifiers_mask(),
                    x_q16: 0,
                    y_q16: 0,
                    dx_q16: 0,
                    dy_q16: 0,
                    aux0_q16: 65536,
                    aux1_q16: 0,
                }
            }
            ZWP_GESTURE_PINCH_EVT_UPDATE => {
                let _time = r.u32()?;
                let dx = r.fixed_raw()?;
                let dy = r.fixed_raw()?;
                let scale = r.fixed_raw()?;
                let rotation = r.fixed_raw()?;
                DisplayInputPayload {
                    timestamp_ns: monotonic_time_ns(),
                    kind: KDSP_INPUT_GESTURE_PINCH,
                    code: 1,
                    value: 0,
                    flags: 0,
                    modifiers: self.escape_fsm.modifiers_mask(),
                    x_q16: 0,
                    y_q16: 0,
                    dx_q16: wl_fixed_to_q16(dx),
                    dy_q16: wl_fixed_to_q16(dy),
                    aux0_q16: wl_fixed_to_q16(scale),
                    aux1_q16: wl_fixed_to_q16(rotation),
                }
            }
            ZWP_GESTURE_PINCH_EVT_END => {
                let _serial = r.u32()?;
                let _time = r.u32()?;
                let cancelled = r.i32()?;
                DisplayInputPayload {
                    timestamp_ns: monotonic_time_ns(),
                    kind: KDSP_INPUT_GESTURE_PINCH,
                    code: if cancelled != 0 { 3 } else { 2 },
                    value: 0,
                    flags: 0,
                    modifiers: self.escape_fsm.modifiers_mask(),
                    x_q16: 0,
                    y_q16: 0,
                    dx_q16: 0,
                    dy_q16: 0,
                    aux0_q16: 65536,
                    aux1_q16: 0,
                }
            }
            _ => return Ok(()),
        };
        if let Some(fd) = ipc_fd {
            self.send_input_event(fd, ev);
        }
        Ok(())
    }
}

/// Safely reads `zwp_linux_dmabuf_feedback_v1.format_table` after validating `fstat` size
/// and 16-byte entry alignment, using bounded `pread` (never `SIGBUS`-prone `mmap`).
pub(super) fn read_format_table_fd(fd: RawFd, size: usize) -> Result<Vec<u8>, String> {
    if size == 0 || size > 4 * 1024 * 1024 || !size.is_multiple_of(16) {
        return Err(format!("invalid dmabuf format_table size {size}"));
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(format!(
            "fstat dmabuf format_table: {}",
            io::Error::last_os_error()
        ));
    }
    let actual = usize::try_from(st.st_size).unwrap_or(0);
    if actual < size {
        return Err(format!(
            "dmabuf format_table fd size {actual} smaller than declared {size}"
        ));
    }
    let mut out = vec![0u8; size];
    let mut off = 0usize;
    while off < size {
        let rc = unsafe {
            libc::pread(
                fd,
                out[off..].as_mut_ptr().cast::<libc::c_void>(),
                size - off,
                off as libc::off_t,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            // Fallback to read-only mmap on non-seekable SHM FDs (e.g. macOS shm_open ENOTSUP)
            // after fstat size has already been verified.
            if err.raw_os_error() == Some(libc::ENOTSUP) || err.raw_os_error() == Some(libc::ESPIPE)
            {
                let mapped = unsafe {
                    libc::mmap(
                        std::ptr::null_mut(),
                        size,
                        libc::PROT_READ,
                        libc::MAP_PRIVATE,
                        fd,
                        0,
                    )
                };
                if mapped == libc::MAP_FAILED {
                    return Err(format!(
                        "mmap dmabuf format_table: {}",
                        io::Error::last_os_error()
                    ));
                }
                unsafe {
                    std::ptr::copy_nonoverlapping(mapped.cast::<u8>(), out.as_mut_ptr(), size);
                    libc::munmap(mapped, size);
                }
                return Ok(out);
            }
            return Err(format!("pread dmabuf format_table: {err}"));
        }
        if rc == 0 {
            return Err("unexpected EOF reading dmabuf format_table".to_string());
        }
        off += rc as usize;
    }
    Ok(out)
}
