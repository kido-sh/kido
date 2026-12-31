//! Stateful pure-Rust Wayland window & DRM lease client bridging `kido-vmm` (`KDSP` v1)
//! to standard Wayland compositors (`wl_compositor`, `wl_shm`, `xdg-shell`, `linux-dmabuf-v1`,
//! `fractional-scale-v1`, `viewporter`, `keyboard-shortcuts-inhibit`, `pointer-constraints`,
//! `relative-pointer`, `pointer-gestures`, and `drm-lease-v1`).

mod present;
mod wayland_events;

use std::collections::{HashMap, HashSet};
use std::io;
use std::os::unix::io::{AsRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use kido_display_ipc::{
    monotonic_time_ns, verify_memfd_seals_and_size, DisplayInputPayload, DisplayIpcHeader,
    FrameReleasePayload, HelloAckPayload, HelloPayload, ModePayload, OutputInfoPayload,
    PresentPayload, QuiesceAckPayload, QuiesceReqPayload, RebindEpochPayload,
    RegisterDmabufSlotPayload, RegisterShmSlotPayload, KDSP_ABI_VERSION, KDSP_CAP_DMABUF_ARGB8888,
    KDSP_CAP_DMABUF_XRGB8888, KDSP_CAP_DRM_LEASE, KDSP_CAP_FRACTIONAL_SCALE,
    KDSP_CAP_POINTER_CONSTRAINTS, KDSP_CAP_POINTER_GESTURES, KDSP_CAP_RELATIVE_POINTER,
    KDSP_CAP_SHM, KDSP_CAP_SHORTCUTS_INHIBIT, KDSP_HELLO_FLAG_COHERENCE_ALPHA,
    KDSP_HELLO_FLAG_FULLSCREEN, KDSP_INPUT_FOCUS, KDSP_INPUT_KEY, KDSP_INPUT_POINTER_ABS,
    KDSP_MSG_FRAME_RELEASE, KDSP_MSG_HELLO, KDSP_MSG_HELLO_ACK, KDSP_MSG_INPUT_EVENT,
    KDSP_MSG_OUTPUT_INFO, KDSP_MSG_PRESENT, KDSP_MSG_QUIESCE_ACK, KDSP_MSG_QUIESCE_REQ,
    KDSP_MSG_REBIND_EPOCH, KDSP_MSG_REGISTER_DMABUF_SLOT, KDSP_MSG_REGISTER_SHM_SLOT,
    KDSP_MSG_RESIZE_REQUEST, KDSP_MSG_SET_MODE, KDSP_MSG_SHUTDOWN,
    KDSP_PRESENT_FLAG_HAS_ACQUIRE_FENCE,
};

use crate::ergonomics::{
    DmabufNegotiator, DrmLeaseTracker, EscapeChordFsm, EscapeChordSpec, OutputInfo, OutputRegistry,
    ViewportGeometry,
};
use crate::ipc_tx::IpcTxQueue;
use crate::protocols::*;
use crate::wire::{ObjectIdAllocator, WlConnection, WlMsgBuilder};

pub(super) const CONFIGURE_TIMEOUT: Duration = Duration::from_secs(2);
pub(super) const ROUNDTRIP_TIMEOUT: Duration = Duration::from_secs(2);
pub(super) const QUIESCE_RELEASE_WAIT: Duration = Duration::from_millis(150);
pub(super) const DMABUF_CREATE_TIMEOUT: Duration = Duration::from_millis(500);
pub const DEFAULT_DRM_LEASE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct WaylandSinkConfig {
    pub wayland_display: Option<String>,
    pub title: String,
    pub initial_width: u32,
    pub initial_height: u32,
    pub output_name: Option<String>,
    pub fullscreen: bool,
    pub escape_chord: EscapeChordSpec,
    pub coherence_alpha: bool,
    pub drm_lease_connector: Option<String>,
}

impl Default for WaylandSinkConfig {
    fn default() -> Self {
        Self {
            wayland_display: None,
            title: "Kido macOS".to_string(),
            initial_width: 1280,
            initial_height: 720,
            output_name: None,
            fullscreen: false,
            escape_chord: EscapeChordSpec::default(),
            coherence_alpha: false,
            drm_lease_connector: None,
        }
    }
}

/// Structured summary returned by `--probe` for hardware/compositor diagnostics.
#[derive(Debug, Clone)]
pub struct ProbeReport {
    pub compositor_version: u32,
    pub has_wl_shm: bool,
    pub has_xdg_wm_base: bool,
    pub has_wl_seat: bool,
    pub has_linux_dmabuf: bool,
    pub dmabuf_xrgb8888: bool,
    pub dmabuf_argb8888: bool,
    pub dmabuf_modifier_pairs: usize,
    pub has_fractional_scale: bool,
    pub has_viewporter: bool,
    pub has_shortcuts_inhibit: bool,
    pub has_pointer_constraints: bool,
    pub has_relative_pointer: bool,
    pub has_pointer_gestures: bool,
    pub has_drm_lease: bool,
    pub outputs: Vec<OutputInfo>,
    pub lease_connectors: Vec<(String, u32)>,
}

impl ProbeReport {
    pub fn to_json(&self) -> String {
        let mut outs = String::from("[");
        for (i, o) in self.outputs.iter().enumerate() {
            if i > 0 {
                outs.push(',');
            }
            outs.push_str(&format!(
                "{{\"name\":{},\"width\":{},\"height\":{},\"refresh_mhz\":{},\"scale\":{}}}",
                json_escape(&o.name),
                o.mode_width,
                o.mode_height,
                o.refresh_mhz,
                o.integer_scale
            ));
        }
        outs.push(']');

        let mut leases = String::from("[");
        for (i, (name, cid)) in self.lease_connectors.iter().enumerate() {
            if i > 0 {
                leases.push(',');
            }
            leases.push_str(&format!(
                "{{\"name\":{},\"connector_id\":{cid}}}",
                json_escape(name)
            ));
        }
        leases.push(']');

        format!(
            "{{\"wl_compositor_version\":{},\"wl_shm\":{},\"xdg_wm_base\":{},\"wl_seat\":{},\"linux_dmabuf\":{},\"dmabuf_xrgb8888\":{},\"dmabuf_argb8888\":{},\"dmabuf_modifier_pairs\":{},\"fractional_scale\":{},\"viewporter\":{},\"shortcuts_inhibit\":{},\"pointer_constraints\":{},\"relative_pointer\":{},\"pointer_gestures\":{},\"drm_lease\":{},\"outputs\":{outs},\"drm_lease_connectors\":{leases}}}",
            self.compositor_version,
            self.has_wl_shm,
            self.has_xdg_wm_base,
            self.has_wl_seat,
            self.has_linux_dmabuf,
            self.dmabuf_xrgb8888,
            self.dmabuf_argb8888,
            self.dmabuf_modifier_pairs,
            self.has_fractional_scale,
            self.has_viewporter,
            self.has_shortcuts_inhibit,
            self.has_pointer_constraints,
            self.has_relative_pointer,
            self.has_pointer_gestures,
            self.has_drm_lease,
        )
    }
}

/// Explicit Wayland object identity table replacing negative-exclusion dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WlObjectKind {
    Registry,
    SyncCallback,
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
    RelativePointer,
    LockedPointer,
    ShortcutsInhibitor,
    SwipeGesture,
    PinchGesture,
    Output,
    XdgOutput,
    LinuxDmabuf,
    DmabufFeedback,
    DmabufParams { slot_id: Option<u32> },
    FractionalScale,
    Viewport,
    DrmLeaseDevice,
    DrmLeaseConnector,
    DrmLeaseRequest,
    DrmLease,
    /// Destroyed client-side; preserves any FD-bearing event opcode so late events still
    /// pop and drop their accompanying `SCM_RIGHTS` FD until `wl_display.delete_id`.
    Zombie { fd_opcode: Option<u16> },
}

/// Explicit `xdg_toplevel` surface lifecycle preventing bogus unmap on unmapped surfaces
/// and ignoring stale pre-unmap `configure` events during snapshot quiescence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SurfaceState {
    Unmapped,
    AwaitingConfigure,
    Configured,
    Mapped,
    Unmapping,
}

pub(super) fn fd_opcode_for_kind(kind: WlObjectKind) -> Option<u16> {
    match kind {
        WlObjectKind::Keyboard => Some(WL_KEYBOARD_EVT_KEYMAP),
        WlObjectKind::DmabufFeedback => Some(ZWP_LINUX_DMABUF_FEEDBACK_EVT_FORMAT_TABLE),
        WlObjectKind::DrmLeaseDevice => Some(WP_DRM_LEASE_DEV_EVT_DRM_FD),
        WlObjectKind::DrmLease => Some(WP_DRM_LEASE_EVT_LEASE_FD),
        WlObjectKind::Zombie { fd_opcode } => fd_opcode,
        _ => None,
    }
}

pub(super) struct RegisteredShmSlot {
    pub(super) fd: OwnedFd,
    pub(super) pool_id: u32,
    pub(super) size_bytes: u64,
    pub(super) drm_fourcc: u32,
    pub(super) buffer_id: Option<u32>,
    pub(super) buf_width: u32,
    pub(super) buf_height: u32,
    pub(super) buf_stride: u32,
    pub(super) buf_fourcc: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DmabufImportState {
    Pending { params_id: u32 },
    Ready(u32),
    Failed,
}

pub(super) struct RegisteredDmabufSlot {
    pub(super) fd: Option<OwnedFd>,
    pub(super) state: DmabufImportState,
}

#[derive(Debug, Default)]
pub(super) struct PendingAxisFrame {
    pub(super) dx_q16: i32,
    pub(super) dy_q16: i32,
    pub(super) precise: bool,
    pub(super) has_data: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct GlobalBinding {
    pub(super) name: u32,
    pub(super) id: u32,
    pub(super) version: u32,
}

pub struct WaylandSinkClient {
    pub(super) conn: WlConnection,
    pub(super) ids: ObjectIdAllocator,
    pub(super) objects: HashMap<u32, WlObjectKind>,
    pub(super) ipc_tx: IpcTxQueue,
    pub(super) cfg: WaylandSinkConfig,
    pub(super) registry_id: u32,

    // Bound Wayland globals.
    pub(super) compositor: Option<GlobalBinding>,
    pub(super) shm: Option<GlobalBinding>,
    pub(super) xdg_wm_base: Option<GlobalBinding>,
    pub(super) seat: Option<GlobalBinding>,
    pub(super) xdg_output_mgr: Option<GlobalBinding>,
    pub(super) linux_dmabuf: Option<GlobalBinding>,
    pub(super) dmabuf_feedback_id: Option<u32>,
    pub(super) fractional_scale_mgr: Option<GlobalBinding>,
    pub(super) viewporter: Option<GlobalBinding>,
    pub(super) shortcuts_inhibit_mgr: Option<GlobalBinding>,
    pub(super) pointer_constraints: Option<GlobalBinding>,
    pub(super) relative_pointer_mgr: Option<GlobalBinding>,
    pub(super) pointer_gestures: Option<GlobalBinding>,
    pub(super) shm_formats: HashSet<u32>,

    // Window & surface objects.
    pub(super) surface_id: Option<u32>,
    pub(super) xdg_surface_id: Option<u32>,
    pub(super) xdg_toplevel_id: Option<u32>,
    pub(super) viewport_id: Option<u32>,
    pub(super) fractional_scale_id: Option<u32>,
    pub(super) opaque_region_id: Option<u32>,
    pub(super) opaque_region_cache: Option<(bool, u32, u32)>,
    pub(super) surface_state: SurfaceState,
    pub(super) pending_configure_size: Option<(u32, u32)>,
    pub(super) fullscreen_active: bool,
    pub(super) matched_output_id: Option<u32>,
    pub(super) close_requested: bool,

    // Seat & input objects.
    pub(super) pointer_id: Option<u32>,
    pub(super) keyboard_id: Option<u32>,
    pub(super) touch_id: Option<u32>,
    pub(super) rel_pointer_id: Option<u32>,
    pub(super) locked_pointer_id: Option<u32>,
    pub(super) shortcuts_inhibitor_id: Option<u32>,
    pub(super) swipe_gesture_id: Option<u32>,
    pub(super) pinch_gesture_id: Option<u32>,
    pub(super) kbd_focused: bool,
    pub(super) last_pointer_fixed: (i32, i32),
    pub(super) pending_axis: PendingAxisFrame,
    pub(super) active_touch_id: Option<i32>,

    // Ergonomics, outputs, DMA-BUF & DRM lease state.
    pub outputs: OutputRegistry,
    pub dmabuf: DmabufNegotiator,
    pub drm_leases: DrmLeaseTracker,
    pub escape_fsm: EscapeChordFsm,
    pub viewport: ViewportGeometry,

    // Framebuffer & IPC state.
    pub(super) vm_id: u64,
    pub(super) generation: u64,
    pub(super) fb_width: u32,
    pub(super) fb_height: u32,
    pub(super) shm_slots: HashMap<u32, RegisteredShmSlot>,
    pub(super) dmabuf_slots: HashMap<u32, RegisteredDmabufSlot>,
    pub(super) buffer_to_slot: HashMap<u32, (u32, u64)>,
    pub(super) in_flight_buffers: HashSet<u32>,
    pub(super) in_flight_dmabuf_buffers: HashSet<u32>,
    pub(super) unconfirmed_dmabuf_release: bool,
    pub(super) pending_sync_callbacks: HashSet<u32>,
    pub(super) sync_done_callbacks: HashSet<u32>,
    pub(super) presented_frames: u64,
    pub(super) last_wl_error: Option<String>,
    pub(super) last_ipc_tx_error: Option<String>,
}

impl WaylandSinkClient {
    pub fn connect(cfg: WaylandSinkConfig) -> Result<Self, String> {
        let conn = WlConnection::connect(cfg.wayland_display.as_deref())?;
        Self::from_connection(conn, cfg)
    }

    pub fn from_connection(conn: WlConnection, cfg: WaylandSinkConfig) -> Result<Self, String> {
        let mut ids = ObjectIdAllocator::new();
        let registry_id = ids.alloc()?;
        let mut objects = HashMap::new();
        objects.insert(registry_id, WlObjectKind::Registry);
        let viewport = ViewportGeometry::new(cfg.initial_width, cfg.initial_height, 120);
        let escape_fsm = EscapeChordFsm::new(cfg.escape_chord.clone());
        let fb_w = cfg.initial_width;
        let fb_h = cfg.initial_height;
        Ok(Self {
            conn,
            ids,
            objects,
            ipc_tx: IpcTxQueue::default(),
            cfg,
            registry_id,
            compositor: None,
            shm: None,
            xdg_wm_base: None,
            seat: None,
            xdg_output_mgr: None,
            linux_dmabuf: None,
            dmabuf_feedback_id: None,
            fractional_scale_mgr: None,
            viewporter: None,
            shortcuts_inhibit_mgr: None,
            pointer_constraints: None,
            relative_pointer_mgr: None,
            pointer_gestures: None,
            shm_formats: HashSet::new(),
            surface_id: None,
            xdg_surface_id: None,
            xdg_toplevel_id: None,
            viewport_id: None,
            fractional_scale_id: None,
            opaque_region_id: None,
            opaque_region_cache: None,
            surface_state: SurfaceState::Unmapped,
            pending_configure_size: None,
            fullscreen_active: false,
            matched_output_id: None,
            close_requested: false,
            pointer_id: None,
            keyboard_id: None,
            touch_id: None,
            rel_pointer_id: None,
            locked_pointer_id: None,
            shortcuts_inhibitor_id: None,
            swipe_gesture_id: None,
            pinch_gesture_id: None,
            kbd_focused: false,
            last_pointer_fixed: (0, 0),
            pending_axis: PendingAxisFrame::default(),
            active_touch_id: None,
            outputs: OutputRegistry::default(),
            dmabuf: DmabufNegotiator::default(),
            drm_leases: DrmLeaseTracker::default(),
            escape_fsm,
            viewport,
            vm_id: 0,
            generation: 0,
            fb_width: fb_w,
            fb_height: fb_h,
            shm_slots: HashMap::new(),
            dmabuf_slots: HashMap::new(),
            buffer_to_slot: HashMap::new(),
            in_flight_buffers: HashSet::new(),
            in_flight_dmabuf_buffers: HashSet::new(),
            unconfirmed_dmabuf_release: false,
            pending_sync_callbacks: HashSet::new(),
            sync_done_callbacks: HashSet::new(),
            presented_frames: 0,
            last_wl_error: None,
            last_ipc_tx_error: None,
        })
    }

    pub(super) fn alloc_obj(&mut self, kind: WlObjectKind) -> Result<u32, String> {
        let id = self.ids.alloc()?;
        self.objects.insert(id, kind);
        Ok(id)
    }

    pub(super) fn mark_zombie(&mut self, id: u32) {
        let fd_opcode = self
            .objects
            .get(&id)
            .copied()
            .and_then(fd_opcode_for_kind);
        self.objects.insert(id, WlObjectKind::Zombie { fd_opcode });
    }

    pub(super) fn has_pending_dmabuf_params(&self) -> bool {
        self.objects
            .values()
            .any(|k| matches!(k, WlObjectKind::DmabufParams { .. }))
    }

    pub fn wayland_fd(&self) -> RawFd {
        self.conn.raw_fd()
    }

    pub fn has_pending_wl_tx(&self) -> bool {
        self.conn.has_pending_tx()
    }

    pub fn has_pending_ipc_tx(&self) -> bool {
        self.ipc_tx.has_pending()
    }

    pub fn flush_wl_nonblock(&mut self) -> Result<bool, String> {
        self.conn.flush_nonblock()
    }

    pub fn flush_ipc_nonblock(&mut self, ipc_fd: RawFd) -> Result<bool, String> {
        self.ipc_tx.flush_nonblock(ipc_fd)
    }

    pub fn close_requested(&self) -> bool {
        self.close_requested
    }

    pub fn is_configured(&self) -> bool {
        matches!(
            self.surface_state,
            SurfaceState::Configured | SurfaceState::Mapped
        )
    }

    pub fn presented_frames(&self) -> u64 {
        self.presented_frames
    }

    pub fn active_slot_count(&self) -> usize {
        self.shm_slots.len() + self.dmabuf_slots.len()
    }

    pub fn matched_output_name(&self) -> Option<String> {
        let oid = self.matched_output_id?;
        self.outputs
            .all()
            .into_iter()
            .find(|o| o.object_id == oid)
            .map(|o| o.name.clone())
    }

    pub fn capability_flags(&self) -> u32 {
        let mut caps = 0u32;
        if self.shm.is_some() {
            caps |= KDSP_CAP_SHM;
        }
        if self.linux_dmabuf.is_some() && self.dmabuf.supports_xrgb8888() {
            caps |= KDSP_CAP_DMABUF_XRGB8888;
        }
        if self.linux_dmabuf.is_some() && self.dmabuf.supports_argb8888() {
            caps |= KDSP_CAP_DMABUF_ARGB8888;
        }
        if self.fractional_scale_mgr.is_some() && self.viewporter.is_some() {
            caps |= KDSP_CAP_FRACTIONAL_SCALE;
        }
        if self.shortcuts_inhibit_mgr.is_some() {
            caps |= KDSP_CAP_SHORTCUTS_INHIBIT;
        }
        if self.pointer_constraints.is_some() {
            caps |= KDSP_CAP_POINTER_CONSTRAINTS;
        }
        if self.relative_pointer_mgr.is_some() {
            caps |= KDSP_CAP_RELATIVE_POINTER;
        }
        if self.pointer_gestures.is_some() {
            caps |= KDSP_CAP_POINTER_GESTURES;
        }
        if !self.drm_leases.devices.is_empty() {
            caps |= KDSP_CAP_DRM_LEASE;
        }
        caps
    }

    /// Performs initial `wl_display.get_registry` + two roundtrips so all globals,
    /// `wl_output` / `zxdg_output_v1` connector names, `zwp_linux_dmabuf_v1` formats,
    /// `wl_seat` capabilities, and `wp_drm_lease_device_v1` connectors are populated.
    pub fn bootstrap_and_discover(&mut self) -> Result<(), String> {
        self.conn.queue(req_display_get_registry(self.registry_id))?;
        self.roundtrip(None)?;

        if let Some(mgr) = self.xdg_output_mgr {
            let output_ids: Vec<u32> = self.outputs.all().iter().map(|o| o.object_id).collect();
            for oid in output_ids {
                let xid = self.alloc_obj(WlObjectKind::XdgOutput)?;
                self.conn.queue(
                    WlMsgBuilder::new(mgr.id, ZXDG_OUTPUT_MANAGER_REQ_GET_XDG_OUTPUT)
                        .u32(xid)
                        .u32(oid),
                )?;
                self.outputs.attach_xdg_output(oid, xid);
            }
        }
        if let Some(dmabuf) = self.linux_dmabuf {
            if dmabuf.version >= 4 {
                let fid = self.alloc_obj(WlObjectKind::DmabufFeedback)?;
                self.conn
                    .queue(req_dmabuf_get_default_feedback(dmabuf.id, fid))?;
                self.dmabuf_feedback_id = Some(fid);
            }
        }
        self.roundtrip(None)?;

        if let Some(ref target) = self.cfg.output_name.clone() {
            if let Some(matched) = self.outputs.match_output(target) {
                self.matched_output_id = Some(matched.object_id);
                let s120 = matched.effective_scale_120();
                self.viewport.scale_120 = s120;
            }
        }
        Ok(())
    }

    pub fn probe_report(&self) -> ProbeReport {
        ProbeReport {
            compositor_version: self.compositor.map_or(0, |b| b.version),
            has_wl_shm: self.shm.is_some(),
            has_xdg_wm_base: self.xdg_wm_base.is_some(),
            has_wl_seat: self.seat.is_some(),
            has_linux_dmabuf: self.linux_dmabuf.is_some(),
            dmabuf_xrgb8888: self.dmabuf.supports_xrgb8888(),
            dmabuf_argb8888: self.dmabuf.supports_argb8888(),
            dmabuf_modifier_pairs: self.dmabuf.total_pairs(),
            has_fractional_scale: self.fractional_scale_mgr.is_some(),
            has_viewporter: self.viewporter.is_some(),
            has_shortcuts_inhibit: self.shortcuts_inhibit_mgr.is_some(),
            has_pointer_constraints: self.pointer_constraints.is_some(),
            has_relative_pointer: self.relative_pointer_mgr.is_some(),
            has_pointer_gestures: self.pointer_gestures.is_some(),
            has_drm_lease: !self.drm_leases.devices.is_empty(),
            outputs: self.outputs.all().into_iter().cloned().collect(),
            lease_connectors: self
                .drm_leases
                .active_connectors()
                .into_iter()
                .map(|c| (c.name.clone(), c.connector_id))
                .collect(),
        }
    }

    /// Creates the `wl_surface` + `xdg_surface` + `xdg_toplevel` window, wires HiDPI
    /// `wp_fractional_scale_v1` + `wp_viewporter`, applies `--output` + `--fullscreen`,
    /// creates the persistent shortcuts inhibitor, and waits until `xdg_surface.configure`
    /// is received and acknowledged.
    pub fn create_window(&mut self, ipc_fd: Option<RawFd>) -> Result<(), String> {
        let comp = self
            .compositor
            .ok_or_else(|| "Wayland compositor missing wl_compositor global".to_string())?;
        let wm_base = self
            .xdg_wm_base
            .ok_or_else(|| "Wayland compositor missing xdg_wm_base global".to_string())?;

        let surf_id = self.alloc_obj(WlObjectKind::Surface)?;
        let xdg_surf_id = self.alloc_obj(WlObjectKind::XdgSurface)?;
        let toplevel_id = self.alloc_obj(WlObjectKind::XdgToplevel)?;
        self.conn.queue(req_compositor_create_surface(comp.id, surf_id))?;
        self.conn
            .queue(req_xdg_get_surface(wm_base.id, xdg_surf_id, surf_id))?;
        self.conn
            .queue(req_xdg_surface_get_toplevel(xdg_surf_id, toplevel_id))?;
        self.conn
            .queue(req_xdg_toplevel_set_title(toplevel_id, &self.cfg.title))?;
        self.conn
            .queue(req_xdg_toplevel_set_app_id(toplevel_id, "sh.kido.macos"))?;

        if let Some(vp) = self.viewporter {
            let vpid = self.alloc_obj(WlObjectKind::Viewport)?;
            self.conn
                .queue(req_viewporter_get_viewport(vp.id, vpid, surf_id))?;
            self.viewport_id = Some(vpid);
        }
        if let Some(fscale) = self.fractional_scale_mgr {
            let fsid = self.alloc_obj(WlObjectKind::FractionalScale)?;
            self.conn
                .queue(req_fractional_scale_get(fscale.id, fsid, surf_id))?;
            self.fractional_scale_id = Some(fsid);
        }

        if self.cfg.fullscreen {
            let out_id = self.matched_output_id.unwrap_or(0);
            self.conn
                .queue(req_xdg_toplevel_set_fullscreen(toplevel_id, out_id))?;
            self.fullscreen_active = true;
        }

        self.surface_id = Some(surf_id);
        self.xdg_surface_id = Some(xdg_surf_id);
        self.xdg_toplevel_id = Some(toplevel_id);
        self.surface_state = SurfaceState::AwaitingConfigure;

        // Create shortcuts inhibitor once at window creation (kept alive across focus changes).
        self.sync_shortcuts_inhibitor()?;

        self.conn.queue(req_surface_commit(surf_id))?;
        self.wait_for_configure(ipc_fd, CONFIGURE_TIMEOUT)?;
        Ok(())
    }

    /// Requests a DRM lease for `connector_name` via `wp_drm_lease_device_v1` and polls
    /// up to `timeout` until the compositor delivers `lease_fd` or `finished`.
    pub fn acquire_drm_lease(
        &mut self,
        connector_name: &str,
        timeout: Duration,
    ) -> Result<OwnedFd, String> {
        let conn_info = self
            .drm_leases
            .find_connector(connector_name)
            .cloned()
            .ok_or_else(|| {
                format!(
                    "DRM lease connector '{connector_name}' not advertised by Wayland compositor"
                )
            })?;
        let req_id = self.alloc_obj(WlObjectKind::DrmLeaseRequest)?;
        let lease_id = self.alloc_obj(WlObjectKind::DrmLease)?;
        self.drm_leases.active_lease_id = Some(lease_id);
        self.drm_leases.leased_fd = None;
        self.drm_leases.lease_finished = false;

        self.conn
            .queue(req_drm_lease_create_request(conn_info.device_id, req_id))?;
        self.conn
            .queue(req_drm_lease_add_connector(req_id, conn_info.object_id))?;
        self.conn.queue(req_drm_lease_submit(req_id, lease_id))?;
        self.mark_zombie(req_id);

        let deadline = Instant::now() + timeout;
        self.conn.flush_bounded(deadline)?;

        while self.drm_leases.leased_fd.is_none() && !self.drm_leases.lease_finished {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(format!(
                    "timed out waiting for DRM lease_fd for '{connector_name}'"
                ));
            }
            if !self.pump_wayland_once(None, rem)? {
                return Err(format!(
                    "Wayland compositor closed while waiting for DRM lease '{connector_name}'"
                ));
            }
        }

        if let Some(fd) = self.drm_leases.leased_fd.take() {
            Ok(fd)
        } else {
            Err(format!(
                "compositor declined or finished DRM lease for '{connector_name}'"
            ))
        }
    }

    /// Keeps the Wayland DRM lease connection alive until `stop_flag` fires or the
    /// compositor revokes the lease (`wp_drm_lease_v1.finished`), then destroys the lease.
    pub fn hold_drm_lease_until_stopped(&mut self, stop_flag: &AtomicBool) -> Result<(), String> {
        while !stop_flag.load(Ordering::Acquire) && !self.drm_leases.lease_finished {
            if !self.pump_wayland_once(None, Duration::from_millis(50))? {
                break;
            }
        }
        self.destroy_active_drm_lease()
    }

    pub fn destroy_active_drm_lease(&mut self) -> Result<(), String> {
        if let Some(lid) = self.drm_leases.active_lease_id.take() {
            self.conn.queue(req_drm_lease_destroy(lid))?;
            self.mark_zombie(lid);
            let _ = self.conn.flush_nonblock();
        }
        Ok(())
    }

    /// Locks pointer via `zwp_pointer_constraints_v1` when supported (for 3D/game relative mode).
    pub fn request_pointer_lock(&mut self) -> Result<bool, String> {
        let (Some(mgr), Some(surf), Some(ptr)) =
            (self.pointer_constraints, self.surface_id, self.pointer_id)
        else {
            return Ok(false);
        };
        if self.locked_pointer_id.is_some() {
            return Ok(true);
        }
        let lid = self.alloc_obj(WlObjectKind::LockedPointer)?;
        self.conn
            .queue(req_ptr_constraints_lock(mgr.id, lid, surf, ptr))?;
        let _ = self.conn.flush_nonblock()?;
        self.locked_pointer_id = Some(lid);
        Ok(true)
    }

    pub fn release_pointer_lock(&mut self) -> Result<(), String> {
        if let Some(lid) = self.locked_pointer_id.take() {
            self.conn.queue(req_locked_pointer_destroy(lid))?;
            self.mark_zombie(lid);
            let _ = self.conn.flush_nonblock()?;
        }
        self.escape_fsm.set_pointer_locked(false);
        Ok(())
    }

    /// Synchronizes `zwp_keyboard_shortcuts_inhibitor_v1` based on escape-chord state ONLY
    /// (kept alive across focus leave/enter so compositors with permission dialogs do not
    /// re-prompt on every focus switch).
    pub(super) fn sync_shortcuts_inhibitor(&mut self) -> Result<(), String> {
        let want = self.escape_fsm.inhibit_shortcuts();
        if want && self.shortcuts_inhibitor_id.is_none() {
            if let (Some(mgr), Some(surf), Some(seat)) =
                (self.shortcuts_inhibit_mgr, self.surface_id, self.seat)
            {
                let iid = self.alloc_obj(WlObjectKind::ShortcutsInhibitor)?;
                self.conn
                    .queue(req_kbd_inhibit(mgr.id, iid, surf, seat.id))?;
                self.shortcuts_inhibitor_id = Some(iid);
            }
        } else if !want {
            if let Some(iid) = self.shortcuts_inhibitor_id.take() {
                self.conn.queue(req_kbd_inhibitor_destroy(iid))?;
                self.mark_zombie(iid);
            }
        }
        Ok(())
    }

    /// Synchronous bounded Wayland `wl_display.sync` roundtrip using an explicit
    /// `pending_sync_callbacks` registry so late `wl_buffer.release` can never spoof completion.
    pub fn roundtrip(&mut self, ipc_fd: Option<RawFd>) -> Result<(), String> {
        self.roundtrip_bounded(ipc_fd, ROUNDTRIP_TIMEOUT)
    }

    pub(super) fn roundtrip_bounded(
        &mut self,
        ipc_fd: Option<RawFd>,
        timeout: Duration,
    ) -> Result<(), String> {
        let cb_id = self.alloc_obj(WlObjectKind::SyncCallback)?;
        self.sync_done_callbacks.remove(&cb_id);
        self.pending_sync_callbacks.insert(cb_id);
        self.conn.queue(req_display_sync(cb_id))?;
        let deadline = Instant::now() + timeout;
        self.conn.flush_bounded(deadline)?;

        while !self.sync_done_callbacks.remove(&cb_id) {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                self.pending_sync_callbacks.remove(&cb_id);
                return Err("Wayland roundtrip timed out".to_string());
            }
            if !self.pump_wayland_once(ipc_fd, rem)? {
                self.pending_sync_callbacks.remove(&cb_id);
                return Err("Wayland compositor closed connection during roundtrip".to_string());
            }
        }
        Ok(())
    }

    pub(super) fn wait_for_configure(
        &mut self,
        ipc_fd: Option<RawFd>,
        timeout: Duration,
    ) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        self.conn.flush_bounded(deadline)?;
        while !self.is_configured() {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err("timed out waiting for initial xdg_surface.configure".to_string());
            }
            if !self.pump_wayland_once(ipc_fd, rem)? {
                return Err(
                    "Wayland compositor closed while waiting for xdg_surface.configure".to_string(),
                );
            }
        }
        self.conn.flush_bounded(deadline)?;
        Ok(())
    }

    /// Polls `wl_fd` (for `POLLIN`, plus `POLLOUT` when TX is queued) up to `wait`,
    /// reads and dispatches any ready Wayland events, and opportunistically drains queued
    /// Wayland/IPC TX without blocking on `ipc_fd`.
    pub(super) fn pump_wayland_once(
        &mut self,
        ipc_fd: Option<RawFd>,
        wait: Duration,
    ) -> Result<bool, String> {
        let timeout_ms = wait.as_millis().clamp(1, 50) as libc::c_int;
        let mut events = libc::POLLIN;
        if self.conn.has_pending_tx() {
            events |= libc::POLLOUT;
        }
        let mut pfd = libc::pollfd {
            fd: self.conn.raw_fd(),
            events,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                return Ok(true);
            }
            return Err(format!("poll Wayland socket failed: {err}"));
        }
        if (pfd.revents & libc::POLLOUT) != 0 {
            let _ = self.conn.flush_nonblock()?;
        }
        if (pfd.revents & libc::POLLIN) != 0 {
            if !self.poll_wayland(ipc_fd)? {
                return Ok(false);
            }
        } else if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
            return Ok(false);
        }
        if let Some(fd) = ipc_fd {
            if self.ipc_tx.has_pending() {
                let _ = self.ipc_tx.flush_nonblock(fd);
            }
        }
        Ok(true)
    }

    /// Drains all currently readable Wayland events without blocking.
    pub fn poll_wayland(&mut self, ipc_fd: Option<RawFd>) -> Result<bool, String> {
        let alive = self.conn.read_available(true)?;
        self.dispatch_buffered_wayland_events(ipc_fd)?;
        if let Some(err) = self.last_wl_error.take() {
            return Err(err);
        }
        if let Some(err) = self.last_ipc_tx_error.take() {
            return Err(err);
        }
        let _ = self.conn.flush_nonblock()?;
        Ok(alive)
    }

    /// Processes a single incoming KDSP v1 IPC message from `kido-vmm`.
    /// Returns `Ok(false)` if an epoch-valid `MSG_SHUTDOWN` was received.
    pub fn handle_ipc_message(
        &mut self,
        hdr: &DisplayIpcHeader,
        payload: &[u8],
        mut fds: Vec<OwnedFd>,
        ipc_fd: RawFd,
    ) -> Result<bool, String> {
        if hdr.msg_type == KDSP_MSG_HELLO {
            drop(fds);
            let hello = HelloPayload::decode(payload)?;
            if hdr.vm_id == 0 {
                return Err("KDSP HELLO received with invalid vm_id=0".to_string());
            }
            self.vm_id = hdr.vm_id;
            self.generation = hdr.generation;
            self.fb_width = hello.width.max(1);
            self.fb_height = hello.height.max(1);
            if (hello.hello_flags & KDSP_HELLO_FLAG_COHERENCE_ALPHA) != 0 {
                self.cfg.coherence_alpha = true;
            }
            if (hello.hello_flags & KDSP_HELLO_FLAG_FULLSCREEN) != 0 {
                self.cfg.fullscreen = true;
                if !self.fullscreen_active {
                    if let Some(tl) = self.xdg_toplevel_id {
                        self.conn.queue(req_xdg_toplevel_set_fullscreen(
                            tl,
                            self.matched_output_id.unwrap_or(0),
                        ))?;
                        self.fullscreen_active = true;
                    }
                }
            }
            let (pw, ph) = self.viewport.physical_size();
            let ack = HelloAckPayload {
                abi_version: KDSP_ABI_VERSION,
                cap_flags: self.capability_flags(),
                width: pw,
                height: ph,
                scale_120: self.viewport.scale_120,
                refresh_hz: self.active_refresh_hz(),
                dmabuf_formats_mask: self.dmabuf.formats_mask(),
            };
            let b = ack.encode().to_vec();
            let ah = DisplayIpcHeader::new(
                KDSP_MSG_HELLO_ACK,
                b.len() as u32,
                self.vm_id,
                self.generation,
            );
            self.ipc_tx.enqueue_and_try_flush(ipc_fd, ah, b)?;
            self.send_matched_output_info(ipc_fd);
            if let Some(err) = self.last_ipc_tx_error.take() {
                return Err(err);
            }
            let _ = self.conn.flush_nonblock()?;
            return Ok(true);
        }

        if hdr.msg_type == KDSP_MSG_SHUTDOWN {
            drop(fds);
            if self.vm_id != 0 && (hdr.vm_id != self.vm_id || hdr.generation != self.generation) {
                return Ok(true);
            }
            let _ = self.perform_quiesce(None);
            return Ok(false);
        }

        // Strict pre-HELLO and epoch guard: drop any packet arriving before HELLO or from a stale epoch.
        if self.vm_id == 0 || hdr.vm_id != self.vm_id || hdr.generation != self.generation {
            drop(fds);
            return Ok(true);
        }

        match hdr.msg_type {
            KDSP_MSG_REGISTER_SHM_SLOT => {
                let reg = RegisterShmSlotPayload::decode(payload)?;
                let fd = fds
                    .drain(..)
                    .next()
                    .ok_or_else(|| "REGISTER_SHM_SLOT missing memfd".to_string())?;
                verify_memfd_seals_and_size(fd.as_raw_fd(), reg.size_bytes)?;
                self.register_shm_slot(reg, fd)?;
            }
            KDSP_MSG_REGISTER_DMABUF_SLOT => {
                let reg = RegisterDmabufSlotPayload::decode(payload)?;
                let fd = fds
                    .drain(..)
                    .next()
                    .ok_or_else(|| "REGISTER_DMABUF_SLOT missing dmabuf fd".to_string())?;
                self.register_dmabuf_slot(reg, fd)?;
            }
            KDSP_MSG_PRESENT => {
                let pres = PresentPayload::decode(payload)?;
                let acquire_fence = if (pres.present_flags & KDSP_PRESENT_FLAG_HAS_ACQUIRE_FENCE)
                    != 0
                {
                    let fd = fds.drain(..).next().ok_or_else(|| {
                        "PRESENT with HAS_ACQUIRE_FENCE missing sync_file fd".to_string()
                    })?;
                    Some(fd)
                } else {
                    drop(fds);
                    None
                };
                self.handle_present(pres, acquire_fence, ipc_fd)?;
            }
            KDSP_MSG_SET_MODE => {
                let mp = ModePayload::decode(payload)?;
                self.fb_width = mp.width.max(1);
                self.fb_height = mp.height.max(1);
            }
            KDSP_MSG_QUIESCE_REQ => {
                let qreq = QuiesceReqPayload::decode(payload)?;
                let (released, status) = self.perform_quiesce(Some(ipc_fd))?;
                let qack = QuiesceAckPayload {
                    quiesce_seq: qreq.quiesce_seq,
                    status,
                    released_slots: released,
                };
                let b = qack.encode().to_vec();
                let ah = DisplayIpcHeader::new(
                    KDSP_MSG_QUIESCE_ACK,
                    b.len() as u32,
                    self.vm_id,
                    self.generation,
                );
                self.ipc_tx.enqueue(ah, b)?;
                self.ipc_tx
                    .flush_bounded(ipc_fd, Instant::now() + ROUNDTRIP_TIMEOUT)?;
            }
            KDSP_MSG_REBIND_EPOCH => {
                let rebind = RebindEpochPayload::decode(payload)?;
                let (_, qstatus) = self.perform_quiesce(Some(ipc_fd))?;
                if qstatus != 0 {
                    return Err(format!(
                        "REBIND_EPOCH aborted because quiesce left unreleased DMA-BUFs (status {qstatus})"
                    ));
                }
                self.vm_id = rebind.new_vm_id;
                self.generation = rebind.new_generation;
                self.escape_fsm.reset_keys();
                self.send_matched_output_info(ipc_fd);
            }
            _ => {}
        }
        if let Some(err) = self.last_ipc_tx_error.take() {
            return Err(err);
        }
        let _ = self.conn.flush_nonblock()?;
        Ok(true)
    }

    pub(super) fn emit_pointer_abs(&mut self, ipc_fd: RawFd, sx_fixed: i32, sy_fixed: i32) {
        let (xq, yq) = self.viewport.surface_fixed_to_framebuffer_q16(
            sx_fixed,
            sy_fixed,
            self.fb_width,
            self.fb_height,
        );
        let ev = DisplayInputPayload {
            timestamp_ns: monotonic_time_ns(),
            kind: KDSP_INPUT_POINTER_ABS,
            code: 0,
            value: 0,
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

    pub(super) fn send_focus_event(&mut self, ipc_fd: RawFd, focused: bool) {
        let ev = DisplayInputPayload {
            timestamp_ns: monotonic_time_ns(),
            kind: KDSP_INPUT_FOCUS,
            code: 0,
            value: i32::from(focused),
            flags: 0,
            modifiers: self.escape_fsm.modifiers_mask(),
            x_q16: 0,
            y_q16: 0,
            dx_q16: 0,
            dy_q16: 0,
            aux0_q16: 0,
            aux1_q16: 0,
        };
        self.send_input_event(ipc_fd, ev);
    }

    pub(super) fn emit_key_releases(&mut self, ipc_fd: RawFd, keys: &[u16]) {
        let ts = monotonic_time_ns();
        for &key in keys {
            let ev = DisplayInputPayload {
                timestamp_ns: ts,
                kind: KDSP_INPUT_KEY,
                code: key,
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
            self.send_input_event(ipc_fd, ev);
        }
    }

    pub(super) fn send_input_event(&mut self, ipc_fd: RawFd, ev: DisplayInputPayload) {
        if self.vm_id == 0 {
            return;
        }
        let b = ev.encode().to_vec();
        let hdr = DisplayIpcHeader::new(
            KDSP_MSG_INPUT_EVENT,
            b.len() as u32,
            self.vm_id,
            self.generation,
        );
        if let Err(e) = self.ipc_tx.enqueue_and_try_flush(ipc_fd, hdr, b) {
            if self.last_ipc_tx_error.is_none() {
                self.last_ipc_tx_error = Some(e);
            }
        }
    }

    pub(super) fn send_frame_release(
        &mut self,
        ipc_fd: RawFd,
        slot_id: u32,
        frame_seq: u64,
        flags: u32,
    ) {
        if self.vm_id == 0 {
            return;
        }
        let rel = FrameReleasePayload {
            slot_id,
            release_flags: flags,
            frame_seq,
        };
        let b = rel.encode().to_vec();
        let hdr = DisplayIpcHeader::new(
            KDSP_MSG_FRAME_RELEASE,
            b.len() as u32,
            self.vm_id,
            self.generation,
        );
        if let Err(e) = self.ipc_tx.enqueue_and_try_flush(ipc_fd, hdr, b) {
            if self.last_ipc_tx_error.is_none() {
                self.last_ipc_tx_error = Some(e);
            }
        }
    }

    pub(super) fn send_resize_request(&mut self, ipc_fd: RawFd) {
        if self.vm_id == 0 {
            return;
        }
        let (pw, ph) = self.viewport.physical_size();
        let mp = ModePayload {
            width: pw,
            height: ph,
            scale_120: self.viewport.scale_120,
            refresh_hz: self.active_refresh_hz(),
            flags: 0,
        };
        let b = mp.encode().to_vec();
        let hdr = DisplayIpcHeader::new(
            KDSP_MSG_RESIZE_REQUEST,
            b.len() as u32,
            self.vm_id,
            self.generation,
        );
        if let Err(e) = self.ipc_tx.enqueue_and_try_flush(ipc_fd, hdr, b) {
            if self.last_ipc_tx_error.is_none() {
                self.last_ipc_tx_error = Some(e);
            }
        }
    }

    pub(super) fn send_matched_output_info(&mut self, ipc_fd: RawFd) {
        if self.vm_id == 0 {
            return;
        }
        let chosen = self
            .matched_output_id
            .and_then(|oid| self.outputs.all().into_iter().find(|o| o.object_id == oid))
            .or_else(|| self.outputs.all().into_iter().next())
            .cloned();
        let Some(out) = chosen else {
            return;
        };
        let info = OutputInfoPayload {
            output_id: out.global_name,
            width: out.mode_width,
            height: out.mode_height,
            refresh_mhz: out.refresh_mhz,
            scale_120: out.effective_scale_120(),
            flags: u32::from(self.fullscreen_active),
            name: out.name,
        };
        let b = info.encode().to_vec();
        let hdr = DisplayIpcHeader::new(
            KDSP_MSG_OUTPUT_INFO,
            b.len() as u32,
            self.vm_id,
            self.generation,
        );
        if let Err(e) = self.ipc_tx.enqueue_and_try_flush(ipc_fd, hdr, b) {
            if self.last_ipc_tx_error.is_none() {
                self.last_ipc_tx_error = Some(e);
            }
        }
    }

    pub(super) fn active_refresh_hz(&self) -> u32 {
        let mhz = self
            .matched_output_id
            .and_then(|oid| self.outputs.all().into_iter().find(|o| o.object_id == oid))
            .or_else(|| self.outputs.all().into_iter().next())
            .map_or(60_000, |o| o.refresh_mhz);
        (mhz / 1000).clamp(1, 1000)
    }
}

pub(super) fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
