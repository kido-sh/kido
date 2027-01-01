//! Multi-window pure-Rust Wayland Seamless client supporting `xdg_toplevel`,
//! `xdg_popup`, `libgbm.so.1` linear `AR24` DMA-BUF, `wl_shm` fallback, and
//! local `< 0.01 ms` titlebar drag and edge resize.

pub mod cursor;
pub mod protocols;
pub mod window;
pub mod wire;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::os::unix::io::{AsRawFd, RawFd};
#[cfg(test)]
use std::os::unix::io::OwnedFd;
use std::time::{Duration, Instant};

use crate::gbm::{bucket_alloc_dims, sync_acquire_fence, GbmAllocator, ShmBuffer};
use crate::hit_test::{
    compute_input_region, compute_inset_opaque_region, HitAction, WindowHitRegion,
    XDG_RESIZE_EDGE_ALL, XDG_RESIZE_EDGE_BOTTOM, XDG_RESIZE_EDGE_BOTTOM_RIGHT_ONLY,
    XDG_RESIZE_EDGE_LEFT, XDG_RESIZE_EDGE_RIGHT, XDG_RESIZE_EDGE_TOP,
};
use crate::interaction::Interaction;
use crate::protocol::{
    generation_accepted, monotonic_time_ms, validate_frame_dims, FrameReadyPayload,
    InputEventPayload, Rect, WindowKey, WindowMeta, WindowPosSyncPayload, WindowRoleKind,
    DRM_FORMAT_ARGB8888, DRM_FORMAT_MOD_LINEAR,
};
use crate::vk_client::VkSeamlessClient;

use self::cursor::{
    cursor_shape_for_resize_edges, render_shm_cursor_ar24, ShmCursorCache, ShmCursorKind,
    ShmCursorSlot, CURSOR_DIM,
};
use self::protocols::*;
use self::window::{
    BufferImportState, SeamlessWindow, DmabufCaps, SlotBacking, WindowBufferSlot, WindowRole,
    WindowSurfaceState,
};
use self::wire::{
    read_format_table_fd, wl_fixed_to_f64, ObjectIdAllocator, WlConnection, WlMsgReader,
    WlRawMessage, MIN_SERVER_OBJ_ID, WL_DISPLAY_ID,
};

const ROUNDTRIP_TIMEOUT: Duration = Duration::from_secs(3);
const DMABUF_CREATE_TIMEOUT: Duration = Duration::from_millis(500);
const RESIZE_SNAPBACK_TIMEOUT: Duration = Duration::from_millis(500);
const VMM_NATIVE_MIN_SEQ_TIMEOUT: Duration = Duration::from_millis(120);
const VMM_NATIVE_MIN_RETRY_BACKOFF_MS: u32 = 16;
const VMM_NATIVE_MAX_RETRY_BACKOFF_MS: u32 = 250;
const MIN_RESIZABLE_WINDOW_DIM: u32 = 80;
const DEFAULT_BUFFER_SLOTS: usize = 3;
const MAX_EARLY_FRAMES: usize = 32;
const SCROLL_PX_PER_DETENT: i32 = 36;
const DRAG_MOVE_THRESHOLD_PX: f64 = 5.0;
const EVDEV_KEY_ESC: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CursorVisual {
    Hidden,
    Shape(u32),
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct ActiveGuestGrab {
    key: WindowKey,
    anchor_surf_x: f64,
    anchor_surf_y: f64,
    anchor_guest_x: i32,
    anchor_guest_y: i32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum PointerButtonOwner {
    Local,
    PendingMove {
        key: WindowKey,
        serial: u32,
        press_surf_x: f64,
        press_surf_y: f64,
        press_bx: i32,
        press_by: i32,
        press_time: u32,
    },
    Guest(ActiveGuestGrab),
}

/// Returns `true` when `newer` covers at least 75% of `older`'s area on the
/// shared guest display backing framebuffer (overflow-free integer math).
fn rect_overlap_covers_three_quarters(
    older: (i64, i64, i64, i64),
    newer: (i64, i64, i64, i64),
) -> bool {
    let (ax0, ay0, aw, ah) = older;
    let (bx0, by0, bw, bh) = newer;
    if aw <= 0 || ah <= 0 || bw <= 0 || bh <= 0 {
        return false;
    }
    let ax1 = ax0.saturating_add(aw);
    let ay1 = ay0.saturating_add(ah);
    let bx1 = bx0.saturating_add(bw);
    let by1 = by0.saturating_add(bh);
    let ix0 = ax0.max(bx0);
    let iy0 = ay0.max(by0);
    let ix1 = ax1.min(bx1);
    let iy1 = ay1.min(by1);
    if ix1 <= ix0 || iy1 <= iy0 {
        return false;
    }
    let inter_area = (ix1 - ix0) as u128 * (iy1 - iy0) as u128;
    let older_area = aw as u128 * ah as u128;
    inter_area.saturating_mul(4) >= older_area.saturating_mul(3)
}

/// Translates `body` into clipped surface-local coordinates by `(-clip_x, -clip_y)`
/// and intersects it with `(0, 0, surf_w, surf_h)`.
pub(crate) fn clamp_rect_to_surface(
    body: Rect,
    surf_w: u32,
    surf_h: u32,
    clip_origin: (i32, i32),
) -> Rect {
    let sw = surf_w.max(1) as i32;
    let sh = surf_h.max(1) as i32;
    let bx0 = body.x.saturating_sub(clip_origin.0);
    let by0 = body.y.saturating_sub(clip_origin.1);
    let bx1 = bx0.saturating_add(body.w.max(0));
    let by1 = by0.saturating_add(body.h.max(0));
    let x0 = bx0.clamp(0, sw - 1);
    let y0 = by0.clamp(0, sh - 1);
    let x1 = bx1.clamp(x0 + 1, sw);
    let y1 = by1.clamp(y0 + 1, sh);
    Rect::new(x0, y0, (x1 - x0).max(1), (y1 - y0).max(1))
}

#[allow(clippy::too_many_arguments)]
fn crop_grew_or_shifted(
    old_crop: Option<(u16, u16, u16, u16)>,
    new_crop: Option<(u16, u16, u16, u16)>,
    old_x: i32,
    old_y: i32,
    old_w: u32,
    old_h: u32,
    new_x: i32,
    new_y: i32,
    new_w: u32,
    new_h: u32,
) -> bool {
    if old_x != new_x || old_y != new_y || new_w > old_w || new_h > old_h {
        return true;
    }
    match (old_crop, new_crop) {
        (Some((ox, oy, ow, oh)), Some((nx, ny, nw, nh))) => {
            nx != ox || ny != oy || nw > ow || nh > oh
        }
        (a, b) => a != b,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GlobalBinding {
    name: u32,
    id: u32,
    version: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WlObjectKind {
    Registry,
    SyncCallback,
    Compositor,
    Subcompositor,
    Shm,
    Seat,
    Pointer,
    Keyboard,
    XdgWmBase,
    LinuxDmabuf,
    DmabufFeedback,
    FractionalScaleMgr,
    Viewporter,
    CursorShapeMgr,
    CursorShapeDevice,
    CursorSurface,
    CursorBuffer,
    Surface(WindowKey),
    Subsurface(WindowKey),
    XdgSurface(WindowKey),
    XdgToplevel(WindowKey),
    XdgPopup(WindowKey),
    FractionalScale(WindowKey),
    Viewport(WindowKey),
    DmabufParams {
        win: WindowKey,
        cookie: u64,
    },
    ZombieDmabufParams,
    ShmPool,
    Buffer {
        win: WindowKey,
        cookie: u64,
    },
    Zombie {
        fd_opcode: Option<u16>,
    },
}

fn fd_opcode_for_kind(kind: WlObjectKind) -> Option<u16> {
    match kind {
        WlObjectKind::Keyboard => Some(WL_KEYBOARD_EVT_KEYMAP),
        WlObjectKind::DmabufFeedback => Some(ZWP_LINUX_DMABUF_FEEDBACK_EVT_FORMAT_TABLE),
        WlObjectKind::Zombie { fd_opcode } => fd_opcode,
        _ => None,
    }
}

/// Outbound `FRAME_ACK` queued by the Wayland state machine (including
/// immediate completions, coalesced/superseded frames, and non-fatal errors).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingFrameAck {
    pub vm_id: u32,
    pub wid: u32,
    pub seq: u32,
    pub status: u32,
}

/// Outbound actions emitted by Wayland events toward the guest agent or self-test loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostAction {
    Input {
        vm_id: u32,
        event: InputEventPayload,
    },
    ParkGuestPointer,
    WindowPosSync {
        vm_id: u32,
        pos: WindowPosSyncPayload,
    },
    PopupDismissed(WindowKey),
    WindowCloseRequested(WindowKey),
}

#[derive(Debug, Default)]
struct PendingAxis {
    smooth_x: f64,
    smooth_y: f64,
    discrete_x: i32,
    discrete_y: i32,
    v120_x: i32,
    v120_y: i32,
    dirty: bool,
}

/// Normalizes Wayland pointer axis sources into logical pixel deltas while
/// preserving Wayland sign convention (`positive dy = down`, `positive dx = right`)
/// so the guest agent applies a single canonical sign inversion into macOS `CGEvent`.
pub fn normalize_wayland_scroll(
    smooth_x: f64,
    smooth_y: f64,
    discrete_x: i32,
    discrete_y: i32,
    v120_x: i32,
    v120_y: i32,
) -> (i32, i32) {
    let scale_v120 = |v: i32| -> i32 {
        let px = v.saturating_mul(SCROLL_PX_PER_DETENT) / 120;
        if px == 0 && v != 0 {
            v.signum()
        } else {
            px
        }
    };
    let dx = if v120_x != 0 {
        scale_v120(v120_x)
    } else if discrete_x != 0 {
        discrete_x.saturating_mul(SCROLL_PX_PER_DETENT)
    } else if smooth_x.is_finite() {
        smooth_x.round() as i32
    } else {
        0
    };
    let dy = if v120_y != 0 {
        scale_v120(v120_y)
    } else if discrete_y != 0 {
        discrete_y.saturating_mul(SCROLL_PX_PER_DETENT)
    } else if smooth_y.is_finite() {
        smooth_y.round() as i32
    } else {
        0
    };
    (dx, dy)
}

/// Clears the corresponding XKB depressed-modifier bit when an evdev modifier
/// key-up arrives before the compositor's `wl_keyboard.modifiers` event.
pub fn clear_xkb_mod_for_evdev(mods: u32, evdev_keycode: u32) -> u32 {
    let mask = match evdev_keycode {
        42 | 54 => 1 << 0,   // KEY_LEFTSHIFT / KEY_RIGHTSHIFT -> Shift
        58 => 1 << 1,        // KEY_CAPSLOCK -> Lock
        29 | 97 => 1 << 2,   // KEY_LEFTCTRL / KEY_RIGHTCTRL -> Control
        56 | 100 => 1 << 3,  // KEY_LEFTALT / KEY_RIGHTALT -> Mod1 (Option)
        125 | 126 => 1 << 6, // KEY_LEFTMETA / KEY_RIGHTMETA -> Mod4 (Command)
        _ => 0,
    };
    mods & !mask
}

/// Generates a non-zero upper 32-bit per-client cookie namespace so concurrent
/// clients cannot collide in `kido-vk-worker`'s shared DMA-BUF cookie cache.
fn generate_cookie_prefix() -> u64 {
    let mut salt: u32 = 0;
    let raw = unsafe {
        libc::open(
            c"/dev/urandom".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if raw >= 0 {
        let mut buf = [0u8; 4];
        let n = unsafe { libc::read(raw, buf.as_mut_ptr().cast(), 4) };
        unsafe {
            libc::close(raw);
        }
        if n == 4 {
            salt = u32::from_ne_bytes(buf);
        }
    }
    let pid = std::process::id();
    let ts = monotonic_time_ms() as u32;
    salt ^= pid.rotate_left(13) ^ ts.wrapping_mul(0x9E37_79B9);
    if salt == 0 {
        salt = 1;
    }
    u64::from(salt) << 32
}

/// Summary diagnostics reported after initialization or self-test runs.
#[derive(Debug, Clone)]
pub struct WaylandBackendSummary {
    pub compositor_version: u32,
    pub subcompositor_supported: bool,
    pub xdg_wm_base_version: u32,
    pub linux_dmabuf_version: Option<u32>,
    pub dmabuf_ar24_linear_supported: bool,
    pub gbm_render_node: Option<String>,
    pub shm_ar24_supported: bool,
    pub fractional_scale_supported: bool,
    pub viewporter_supported: bool,
    pub cursor_shape_supported: bool,
}

pub struct SeamlessWaylandClient {
    conn: WlConnection,
    ids: ObjectIdAllocator,
    objects: HashMap<u32, WlObjectKind>,
    pending_syncs: HashSet<u32>,
    done_syncs: HashSet<u32>,

    registry_id: u32,
    compositor: Option<GlobalBinding>,
    subcompositor: Option<GlobalBinding>,
    shm: Option<GlobalBinding>,
    seat: Option<GlobalBinding>,
    xdg_wm_base: Option<GlobalBinding>,
    linux_dmabuf: Option<GlobalBinding>,
    fractional_scale_mgr: Option<GlobalBinding>,
    viewporter: Option<GlobalBinding>,
    cursor_shape_mgr: Option<GlobalBinding>,
    dmabuf_feedback_id: Option<u32>,

    pointer_id: Option<u32>,
    cursor_shape_device_id: Option<u32>,
    keyboard_id: Option<u32>,
    shm_cursor: ShmCursorCache,
    shm_formats: HashSet<u32>,
    dmabuf_caps: DmabufCaps,
    gbm: Option<GbmAllocator>,
    force_shm: bool,
    allow_shm_fallback: bool,
    buffer_slots_per_window: usize,
    cookie_prefix: u64,
    next_cookie_lo: u32,

    windows: BTreeMap<WindowKey, SeamlessWindow>,
    window_creation_order: Vec<WindowKey>,
    deferred_popups: BTreeMap<WindowKey, WindowMeta>,
    dismissed_popups: HashSet<WindowKey>,
    early_frames: VecDeque<(WindowKey, FrameReadyPayload)>,
    deferred_acks: Vec<PendingFrameAck>,
    actions: Vec<HostAction>,
    evict_cookies: Vec<u64>,

    pointer_focus: Option<WindowKey>,
    pointer_x: f64,
    pointer_y: f64,
    pointer_enter_serial: Option<u32>,
    current_cursor: Option<CursorVisual>,
    vmm_input_mode: bool,
    guest_cursor_parked: bool,
    hid_edge_resize: bool,
    last_implicit_grab_serial: u32,
    pressed_buttons: HashMap<u32, PointerButtonOwner>,
    pending_axis: PendingAxis,

    has_vmm_display_seq: bool,
    last_vmm_display_seq: u32,

    keyboard_focus: Option<WindowKey>,
    pressed_keys: Vec<(WindowKey, u32)>,
    mods_depressed: u32,
    mods_latched: u32,
    mods_locked: u32,

    wl_error_count: u64,
    last_wl_error: Option<String>,
    dmabuf_buffers_created: u64,
    dmabuf_buffers_failed: u64,
    local_moves_triggered: u64,
    local_resizes_triggered: u64,
}

impl SeamlessWaylandClient {
    /// Connects to the host Wayland compositor, discovers globals, fetches
    /// `zwp_linux_dmabuf_v1` `format_table` feedback, and optionally opens
    /// `libgbm.so.1` on an unprivileged `/dev/dri/renderD*` node.
    pub fn connect(
        display_override: Option<&str>,
        gbm: Option<GbmAllocator>,
        force_shm: bool,
    ) -> Result<Self, String> {
        let conn = WlConnection::connect(display_override)?;
        Self::from_connection(conn, gbm, force_shm)
    }

    /// Initializes a client over an existing Wayland socket (used by live mode and unit tests).
    pub fn from_connection(
        conn: WlConnection,
        gbm: Option<GbmAllocator>,
        force_shm: bool,
    ) -> Result<Self, String> {
        let mut client = Self {
            conn,
            ids: ObjectIdAllocator::new(),
            objects: HashMap::new(),
            pending_syncs: HashSet::new(),
            done_syncs: HashSet::new(),
            registry_id: 0,
            compositor: None,
            subcompositor: None,
            shm: None,
            seat: None,
            xdg_wm_base: None,
            linux_dmabuf: None,
            fractional_scale_mgr: None,
            viewporter: None,
            cursor_shape_mgr: None,
            dmabuf_feedback_id: None,
            pointer_id: None,
            cursor_shape_device_id: None,
            keyboard_id: None,
            shm_cursor: ShmCursorCache::default(),
            shm_formats: HashSet::new(),
            dmabuf_caps: DmabufCaps::default(),
            gbm,
            force_shm,
            allow_shm_fallback: true,
            buffer_slots_per_window: DEFAULT_BUFFER_SLOTS,
            cookie_prefix: generate_cookie_prefix(),
            next_cookie_lo: 1,
            windows: BTreeMap::new(),
            window_creation_order: Vec::new(),
            deferred_popups: BTreeMap::new(),
            dismissed_popups: HashSet::new(),
            early_frames: VecDeque::new(),
            deferred_acks: Vec::new(),
            actions: Vec::new(),
            evict_cookies: Vec::new(),
            pointer_focus: None,
            pointer_x: 0.0,
            pointer_y: 0.0,
            pointer_enter_serial: None,
            current_cursor: None,
            vmm_input_mode: false,
            guest_cursor_parked: false,
            hid_edge_resize: false,
            last_implicit_grab_serial: 0,
            pressed_buttons: HashMap::new(),
            pending_axis: PendingAxis::default(),
            has_vmm_display_seq: false,
            last_vmm_display_seq: 0,
            keyboard_focus: None,
            pressed_keys: Vec::new(),
            mods_depressed: 0,
            mods_latched: 0,
            mods_locked: 0,
            wl_error_count: 0,
            last_wl_error: None,
            dmabuf_buffers_created: 0,
            dmabuf_buffers_failed: 0,
            local_moves_triggered: 0,
            local_resizes_triggered: 0,
        };

        let reg_id = client.alloc_obj(WlObjectKind::Registry)?;
        client.registry_id = reg_id;
        client.conn.queue(req_display_get_registry(reg_id))?;
        client.roundtrip(ROUNDTRIP_TIMEOUT)?;

        if client.compositor.is_none() {
            return Err("Wayland compositor missing wl_compositor".to_string());
        }
        if client.xdg_wm_base.is_none() {
            return Err("Wayland compositor missing xdg_wm_base".to_string());
        }

        if let Some(dmabuf) = client.linux_dmabuf {
            if dmabuf.version >= 4 {
                let fb_id = client.alloc_obj(WlObjectKind::DmabufFeedback)?;
                client.dmabuf_feedback_id = Some(fb_id);
                client
                    .conn
                    .queue(req_dmabuf_get_default_feedback(dmabuf.id, fb_id))?;
            }
        }
        client.roundtrip(ROUNDTRIP_TIMEOUT)?;

        if let Some(fb_id) = client.dmabuf_feedback_id.take() {
            client.conn.queue(req_dmabuf_feedback_destroy(fb_id))?;
            client.mark_zombie(fb_id);
        }

        if let Some(err) = client.last_wl_error.clone() {
            return Err(err);
        }
        Ok(client)
    }

    pub fn set_allow_shm_fallback(&mut self, allow: bool) {
        self.allow_shm_fallback = allow;
    }

    /// Enables `--vmm-input-ws` single-cursor mode: hides the Linux Wayland
    /// cursor while hovering in-bounds guest interiors (letting the native
    /// macOS cursor show with zero double cursor), shows crisp Linux resize
    /// arrows on resize edges, and parks the guest pointer at `(0, 0)` on
    /// resize-edge hover or pointer leave.
    pub fn set_vmm_input_mode(&mut self, enabled: bool) {
        if self.vmm_input_mode == enabled {
            return;
        }
        self.vmm_input_mode = enabled;
        self.current_cursor = None;
        self.guest_cursor_parked = false;
        if let Some(enter_serial) = self.pointer_enter_serial {
            let _ = self.sync_hover_cursor_and_park(enter_serial, true);
        }
    }

    /// Controls whether outer-edge resize drags skip `xdg_toplevel.resize`
    /// and forward snapped `RIGHT | BOTTOM | BOTTOM_RIGHT` edge drags directly
    /// to guest hardware HID (used when running zero-AX `--vmm-input-ws` mode
    /// so macOS `WindowServer` resizes natively without stealing titlebars or
    /// fighting Wayland's top-left anchor).
    pub fn set_hid_edge_resize(&mut self, enabled: bool) {
        self.hid_edge_resize = enabled;
        let allowed = if enabled {
            XDG_RESIZE_EDGE_BOTTOM_RIGHT_ONLY
        } else {
            XDG_RESIZE_EDGE_ALL
        };
        for win in self.windows.values_mut() {
            win.hit_region.allowed_resize_edges = allowed;
        }
    }

    pub fn cookie_prefix(&self) -> u64 {
        self.cookie_prefix
    }

    pub fn tracked_object_count(&self) -> usize {
        self.objects.len()
    }

    #[cfg(test)]
    pub fn test_register_zombie_dmabuf_params(&mut self, params_id: u32) {
        self.objects
            .insert(params_id, WlObjectKind::ZombieDmabufParams);
    }

    #[cfg(test)]
    pub fn test_register_and_destroy_server_buffer(&mut self, server_buf_id: u32) {
        self.objects.insert(
            server_buf_id,
            WlObjectKind::Buffer {
                win: WindowKey::new(0, 1),
                cookie: 1,
            },
        );
        self.mark_zombie(server_buf_id);
    }

    pub fn raw_fd(&self) -> RawFd {
        self.conn.raw_fd()
    }

    pub fn has_pending_tx(&self) -> bool {
        self.conn.has_pending_tx()
    }

    pub fn flush(&mut self) -> Result<(), String> {
        self.conn.flush()
    }

    pub fn flush_nonblock(&mut self) -> Result<bool, String> {
        self.conn.flush_nonblock()
    }

    pub fn wl_error_count(&self) -> u64 {
        self.wl_error_count
    }

    pub fn last_wl_error(&self) -> Option<&str> {
        self.last_wl_error.as_deref()
    }

    pub fn dmabuf_buffers_created(&self) -> u64 {
        self.dmabuf_buffers_created
    }

    pub fn dmabuf_buffers_failed(&self) -> u64 {
        self.dmabuf_buffers_failed
    }

    pub fn local_moves_triggered(&self) -> u64 {
        self.local_moves_triggered
    }

    pub fn local_resizes_triggered(&self) -> u64 {
        self.local_resizes_triggered
    }

    pub fn window_count(&self) -> usize {
        self.windows.len()
    }

    pub fn window(&self, key: WindowKey) -> Option<&SeamlessWindow> {
        self.windows.get(&key)
    }

    #[cfg(test)]
    pub fn window_mut(&mut self, key: WindowKey) -> Option<&mut SeamlessWindow> {
        self.windows.get_mut(&key)
    }

    pub fn early_frame_count(&self) -> usize {
        self.early_frames.len()
    }

    pub fn can_use_gbm_dmabuf(&self) -> bool {
        !self.force_shm
            && self.gbm.is_some()
            && self.linux_dmabuf.is_some()
            && self
                .dmabuf_caps
                .supports(DRM_FORMAT_ARGB8888, DRM_FORMAT_MOD_LINEAR)
    }

    pub fn summary(&self) -> WaylandBackendSummary {
        WaylandBackendSummary {
            compositor_version: self.compositor.map(|g| g.version).unwrap_or(0),
            subcompositor_supported: self.subcompositor.is_some(),
            xdg_wm_base_version: self.xdg_wm_base.map(|g| g.version).unwrap_or(0),
            linux_dmabuf_version: self.linux_dmabuf.map(|g| g.version),
            dmabuf_ar24_linear_supported: self
                .dmabuf_caps
                .supports(DRM_FORMAT_ARGB8888, DRM_FORMAT_MOD_LINEAR),
            gbm_render_node: self
                .gbm
                .as_ref()
                .map(|g| g.render_node().display().to_string()),
            shm_ar24_supported: self.shm_formats.contains(&WL_SHM_FORMAT_ARGB8888)
                || self.shm.is_some(),
            fractional_scale_supported: self.fractional_scale_mgr.is_some(),
            viewporter_supported: self.viewporter.is_some(),
            cursor_shape_supported: self.cursor_shape_mgr.is_some(),
        }
    }

    pub fn take_actions(&mut self) -> Vec<HostAction> {
        std::mem::take(&mut self.actions)
    }

    pub fn take_frame_acks(&mut self) -> Vec<PendingFrameAck> {
        std::mem::take(&mut self.deferred_acks)
    }

    pub fn take_evicted_dmabuf_cookies(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.evict_cookies)
    }

    fn alloc_obj(&mut self, kind: WlObjectKind) -> Result<u32, String> {
        let id = self.ids.alloc()?;
        self.objects.insert(id, kind);
        Ok(id)
    }

    fn alloc_cookie(&mut self) -> u64 {
        let lo = self.next_cookie_lo;
        self.next_cookie_lo = lo.wrapping_add(1).max(1);
        self.cookie_prefix | u64::from(lo)
    }

    fn push_ack(&mut self, vm_id: u32, wid: u32, seq: u32, status: u32) {
        self.deferred_acks.push(PendingFrameAck {
            vm_id,
            wid,
            seq,
            status,
        });
    }

    fn mark_zombie(&mut self, id: u32) {
        // Server-allocated object IDs (>= 0xFF00_0000) never receive wl_display.delete_id;
        // reclaim immediately so self.objects cannot leak over long sessions.
        if id >= MIN_SERVER_OBJ_ID {
            self.objects.remove(&id);
            return;
        }
        if let Some(old) = self.objects.get(&id).copied() {
            match old {
                WlObjectKind::DmabufParams { .. } | WlObjectKind::ZombieDmabufParams => {
                    self.objects.insert(id, WlObjectKind::ZombieDmabufParams);
                }
                _ => {
                    let fd_opcode = fd_opcode_for_kind(old);
                    self.objects.insert(id, WlObjectKind::Zombie { fd_opcode });
                }
            }
        }
    }

    /// Performs a bounded `wl_display.sync` roundtrip, dispatching incoming events.
    pub fn roundtrip(&mut self, timeout: Duration) -> Result<(), String> {
        let cb_id = self.alloc_obj(WlObjectKind::SyncCallback)?;
        self.pending_syncs.insert(cb_id);
        self.conn.queue(req_display_sync(cb_id))?;
        let deadline = Instant::now() + timeout;
        self.conn.flush_bounded(deadline)?;

        loop {
            self.dispatch_buffered_events()?;
            if self.done_syncs.remove(&cb_id) {
                return Ok(());
            }
            if let Some(err) = &self.last_wl_error {
                return Err(err.clone());
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err("Wayland roundtrip timed out".to_string());
            }
            let mut pfd = libc::pollfd {
                fd: self.conn.raw_fd(),
                events: libc::POLLIN
                    | if self.conn.has_pending_tx() {
                        libc::POLLOUT
                    } else {
                        0
                    },
                revents: 0,
            };
            let wait_ms = rem.as_millis().clamp(1, 50) as libc::c_int;
            let rc = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(format!("poll Wayland roundtrip failed: {err}"));
            }
            if (pfd.revents & libc::POLLOUT) != 0 {
                let _ = self.conn.flush_nonblock()?;
            }
            if (pfd.revents & libc::POLLIN) != 0 && !self.conn.read_available(true)? {
                return Err("Wayland compositor closed connection during roundtrip".to_string());
            }
            if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                let _ = self.conn.read_available(true);
                self.dispatch_buffered_events()?;
                if let Some(err) = &self.last_wl_error {
                    return Err(err.clone());
                }
                return Err("Wayland compositor hung up during roundtrip".to_string());
            }
        }
    }

    /// Reads and dispatches currently available Wayland events without blocking.
    /// Returns `Ok(false)` on clean compositor disconnect.
    pub fn pump_nonblocking(&mut self) -> Result<bool, String> {
        let open = self.conn.read_available(true)?;
        self.dispatch_buffered_events()?;
        let _ = self.conn.flush_nonblock()?;
        if let Some(err) = &self.last_wl_error {
            return Err(err.clone());
        }
        Ok(open)
    }

    /// Earliest pending coalesced resize deadline across all windows, if any.
    pub fn next_resize_deadline_ms(&self) -> Option<u64> {
        self.windows
            .values()
            .filter_map(|w| w.interaction.deadline_ms)
            .min()
    }

    /// Emits any coalesced `WINDOW_RESIZE` events whose 16 ms deadline elapsed.
    pub fn poll_resize_emissions(&mut self, now_ms: u64) {
        let keys: Vec<WindowKey> = self
            .windows
            .iter()
            .filter_map(|(&k, w)| w.interaction.deadline_ms.filter(|&dl| now_ms >= dl).map(|_| k))
            .collect();
        for key in keys {
            self.poll_window_resize(key, now_ms);
        }
    }

    fn poll_window_resize(&mut self, key: WindowKey, now_ms: u64) {
        let emission = self
            .windows
            .get_mut(&key)
            .and_then(|w| w.interaction.poll(now_ms));
        if let Some(em) = emission {
            self.apply_resize_emission(key, em.body, em.generation, now_ms);
        }
    }

    /// Single shared path for applying a newly emitted compositor resize target
    /// (called from both immediate `xdg_surface.configure` and coalesced
    /// `poll_resize_emissions`) so requested geometry and guest resize events
    /// never diverge.
    fn apply_resize_emission(
        &mut self,
        key: WindowKey,
        body: (u32, u32),
        generation: u32,
        now_ms: u64,
    ) {
        let mut replay_sub_surf = None;
        let Some(w) = self.windows.get_mut(&key) else {
            return;
        };
        let pad_x = w
            .shadow_insets
            .left
            .max(0)
            .saturating_add(w.shadow_insets.right.max(0)) as u32;
        let pad_y = w
            .shadow_insets
            .top
            .max(0)
            .saturating_add(w.shadow_insets.bottom.max(0)) as u32;
        let target_surf_w = body.0.saturating_add(pad_x);
        let target_surf_h = body.1.saturating_add(pad_y);
        let cur_body_w = w.hit_region.body_rect.w.max(0) as u32;
        let cur_body_h = w.hit_region.body_rect.h.max(0) as u32;
        if body.0 != cur_body_w || body.1 != cur_body_h {
            w.requested_size = Some((target_surf_w, target_surf_h));
            w.requested_size_deadline = Some(Instant::now() + RESIZE_SNAPBACK_TIMEOUT);
        } else {
            w.requested_size = None;
            w.requested_size_deadline = None;
            if w.pending_subsurface_commit
                && w.state == WindowSurfaceState::Mapped
                && w.pending_input_region.is_none()
            {
                w.pending_subsurface_commit = false;
                replay_sub_surf = Some(w.surface_id);
            }
        }
        let scale = w.host_preferred_scale_120.unwrap_or(w.guest_scale_120);
        self.actions.push(HostAction::Input {
            vm_id: key.vm_id,
            event: InputEventPayload::resize_with_generation(
                key.wid, body.0, body.1, scale, generation, now_ms,
            ),
        });
        if let Some(surf) = replay_sub_surf {
            let _ = self.conn.queue(req_surface_commit(surf));
        }
    }

    fn would_create_modal_cycle(&self, child: WindowKey, parent: WindowKey) -> bool {
        let mut cur = Some(parent);
        for _ in 0..=self.windows.len() {
            let Some(k) = cur else {
                return false;
            };
            if k == child {
                return true;
            }
            cur = self.windows.get(&k).and_then(|w| {
                w.modal_parent_key()
                    .or_else(|| w.desired_modal_parent_key())
            });
        }
        true
    }

    /// Resolves a modal parent's `xdg_toplevel` strictly once the parent is
    /// `Mapped` (`xdg-shell` ignores `set_parent` against unmapped parents).
    fn resolve_modal_parent_tl(
        &self,
        child: WindowKey,
        desired: Option<WindowKey>,
    ) -> Option<(WindowKey, u32)> {
        let pkey = desired?;
        let parent = self.windows.get(&pkey)?;
        if parent.state != WindowSurfaceState::Mapped {
            return None;
        }
        let ptl = parent.toplevel_id()?;
        if self.would_create_modal_cycle(child, pkey) {
            return None;
        }
        Some((pkey, ptl))
    }

    fn link_waiting_modal_children(&mut self, parent_key: WindowKey) -> Result<(), String> {
        let waiting: Vec<(WindowKey, u32)> = self
            .windows
            .iter()
            .filter_map(|(&ckey, w)| {
                if w.desired_modal_parent_key() == Some(parent_key)
                    && w.modal_parent_key() != Some(parent_key)
                {
                    let ctl = w.toplevel_id()?;
                    Some((ckey, ctl))
                } else {
                    None
                }
            })
            .collect();
        for (ckey, ctl) in waiting {
            if let Some((pkey, ptl)) = self.resolve_modal_parent_tl(ckey, Some(parent_key)) {
                self.conn.queue(req_xdg_toplevel_set_parent(ctl, ptl))?;
                if let Some(w) = self.windows.get_mut(&ckey) {
                    if let WindowRole::Toplevel {
                        ref mut modal_parent,
                        ..
                    } = w.role
                    {
                        *modal_parent = Some(pkey);
                    }
                }
            }
        }
        Ok(())
    }

    /// Returns the guest-coordinate origin corresponding to the parent surface's
    /// `(0, 0)` (accounting for any VMM-Native edge-clip crop offset).
    fn parent_surface_guest_origin(&self, parent_key: WindowKey) -> Option<(i32, i32)> {
        let p = self.windows.get(&parent_key)?;
        Some((
            p.guest_x.saturating_add(p.committed_crop_origin_offset.0),
            p.guest_y.saturating_add(p.committed_crop_origin_offset.1),
        ))
    }

    fn commit_subsurface_parent_if_safe(&mut self, parent_key: WindowKey) -> Result<(), String> {
        let safe_surf = if let Some(p) = self.windows.get_mut(&parent_key) {
            if p.state == WindowSurfaceState::Mapped
                && p.pending_input_region.is_none()
                && p.requested_size.is_none()
            {
                p.pending_subsurface_commit = false;
                Some(p.surface_id)
            } else {
                p.pending_subsurface_commit = true;
                None
            }
        } else {
            None
        };
        if let Some(psurf) = safe_surf {
            self.conn.queue(req_surface_commit(psurf))?;
        }
        Ok(())
    }

    /// Synchronizes the full guest `WINDOW_LIST` for `vm_id`, creating new
    /// toplevels/modals/popups, updating metadata on existing windows, and
    /// destroying closed windows in strict reverse creation order.
    pub fn sync_window_list(
        &mut self,
        vm_id: u32,
        metas: &[WindowMeta],
    ) -> Result<(), String> {
        let active_keys: HashSet<WindowKey> =
            metas.iter().map(|m| WindowKey::new(vm_id, m.wid)).collect();

        self.dismissed_popups
            .retain(|k| k.vm_id != vm_id || active_keys.contains(k));
        self.deferred_popups
            .retain(|k, _| k.vm_id != vm_id || active_keys.contains(k));

        // 1. Unwind xdg_popup stack from the earliest stale popup to avoid not_the_topmost_popup.
        let earliest_stale_popup_idx = self.window_creation_order.iter().position(|k| {
            k.vm_id == vm_id
                && !active_keys.contains(k)
                && self
                    .windows
                    .get(k)
                    .map(SeamlessWindow::is_popup)
                    .unwrap_or(false)
        });
        if let Some(start_idx) = earliest_stale_popup_idx {
            let unwind_popups: Vec<WindowKey> = self.window_creation_order[start_idx..]
                .iter()
                .rev()
                .copied()
                .filter(|k| {
                    k.vm_id == vm_id
                        && self
                            .windows
                            .get(k)
                            .map(SeamlessWindow::is_popup)
                            .unwrap_or(false)
                })
                .collect();
            for key in unwind_popups {
                self.destroy_window(key)?;
            }
        }

        // 2. Destroy stale windows (destroy_window unwinds Popup and Subsurface children first).
        let stale: Vec<WindowKey> = self
            .window_creation_order
            .iter()
            .rev()
            .copied()
            .filter(|k| k.vm_id == vm_id && !active_keys.contains(k))
            .collect();
        for key in stale {
            if self.windows.contains_key(&key) {
                self.destroy_window(key)?;
            }
        }

        // 3. Create or update independent toplevels, then modals, then transient popups/subsurfaces.
        for meta in metas.iter().filter(|m| m.role == WindowRoleKind::Toplevel) {
            self.upsert_window(vm_id, meta)?;
        }
        for meta in metas.iter().filter(|m| m.role == WindowRoleKind::ModalChild) {
            self.upsert_window(vm_id, meta)?;
        }
        for meta in metas.iter().filter(|m| m.is_popup()) {
            let key = WindowKey::new(vm_id, meta.wid);
            if self.dismissed_popups.contains(&key) {
                continue;
            }
            self.upsert_window(vm_id, meta)?;
        }
        // Record live guest front-to-back z-order from CGWindowList ordering (index 0 = frontmost).
        for (idx, meta) in metas.iter().enumerate() {
            if let Some(w) = self.windows.get_mut(&WindowKey::new(vm_id, meta.wid)) {
                w.z_order = idx as u32;
            }
        }
        self.recompute_same_pid_occlusion();
        let _ = self.conn.flush_nonblock()?;
        Ok(())
    }

    /// Suppresses VMM-Native display-crop updates on any background window that is
    /// substantially (>= 75% area) covered by a frontmost non-popup window of the
    /// same guest PID on the shared backing display (e.g. a modal sheet covering
    /// a smaller parent dialog), and restores it cleanly once uncovered or raised.
    fn recompute_same_pid_occlusion(&mut self) {
        struct OccInfo {
            key: WindowKey,
            pid: i32,
            z_order: u32,
            rect: (i64, i64, i64, i64),
        }
        let candidates: Vec<OccInfo> = self
            .windows
            .values()
            .filter(|w| w.pid > 0 && !w.is_popup() && !w.is_subsurface())
            .map(|w| OccInfo {
                key: w.key,
                pid: w.pid,
                z_order: w.z_order,
                rect: (
                    i64::from(w.guest_x),
                    i64::from(w.guest_y),
                    i64::from(w.logical_width),
                    i64::from(w.logical_height),
                ),
            })
            .collect();
        let mut focused_occ_changed = false;
        for w in self.windows.values_mut() {
            let occluded = if w.pid > 0 && !w.is_popup() && !w.is_subsurface() {
                let target_rect = (
                    i64::from(w.guest_x),
                    i64::from(w.guest_y),
                    i64::from(w.logical_width),
                    i64::from(w.logical_height),
                );
                candidates.iter().any(|c| {
                    c.key != w.key
                        && c.key.vm_id == w.key.vm_id
                        && c.pid == w.pid
                        && c.z_order < w.z_order
                        && rect_overlap_covers_three_quarters(target_rect, c.rect)
                })
            } else {
                false
            };
            let was_occluded = w.vmm_native_occluded;
            w.vmm_native_occluded = occluded;
            if was_occluded != occluded && self.pointer_focus == Some(w.key) {
                focused_occ_changed = true;
            }
            if was_occluded && !occluded {
                w.vmm_native_dirty = true;
                w.vmm_native_retry_after = None;
                w.vmm_native_retry_backoff_ms = 0;
            }
        }
        if focused_occ_changed && self.pressed_buttons.is_empty() {
            if let Some(enter_serial) = self.pointer_enter_serial {
                let _ = self.sync_hover_cursor_and_park(enter_serial, false);
            }
        }
    }

    /// Creates or updates a single window surface from `WindowMeta`.
    pub fn upsert_window(&mut self, vm_id: u32, meta: &WindowMeta) -> Result<(), String> {
        let key = WindowKey::new(vm_id, meta.wid);
        if meta.is_popup() && self.dismissed_popups.contains(&key) {
            return Ok(());
        }
        let desired_parent = meta.parent_wid.map(|p| WindowKey::new(vm_id, p));
        let body_rect =
            compute_input_region(meta.width, meta.height, meta.body_rect, meta.shadow_insets);
        let mut hit_region = WindowHitRegion::new(
            body_rect,
            meta.resizable && !meta.is_popup(),
            meta.drag_rects.clone(),
            meta.exclude_rects.clone(),
        );
        if self.hid_edge_resize {
            hit_region = hit_region.with_allowed_resize_edges(XDG_RESIZE_EDGE_BOTTOM_RIGHT_ONLY);
        }
        if !meta.is_popup() && meta.exclude_rects.is_empty() && !meta.drag_rects.is_empty() {
            hit_region = hit_region.with_macos_traffic_lights_guard();
        }

        // Recreate cleanly if window role kind or popup/subsurface parent changed.
        let needs_recreate = self.windows.get(&key).is_some_and(|w| {
            w.role_kind != meta.role
                || ((w.is_subsurface() || w.is_popup()) && w.parent_key() != desired_parent)
        });
        if needs_recreate {
            self.destroy_window(key)?;
        }

        if self.windows.contains_key(&key) {
            return self.update_existing_window(key, meta, desired_parent, body_rect, hit_region);
        }

        // Anchored transient popup/subsurface requires a mapped parent; defer otherwise.
        let anchored_parent = if meta.is_popup() {
            if let Some(pkey) = desired_parent {
                match self.windows.get(&pkey) {
                    Some(p) if p.state == WindowSurfaceState::Mapped => Some((
                        pkey,
                        p.surface_id,
                        p.xdg_surface_id,
                        p.guest_x.saturating_add(p.committed_crop_origin_offset.0),
                        p.guest_y.saturating_add(p.committed_crop_origin_offset.1),
                        p.hit_region.body_rect.w.max(1),
                        p.hit_region.body_rect.h.max(1),
                    )),
                    Some(_) => {
                        self.deferred_popups.insert(key, meta.clone());
                        return Ok(());
                    }
                    None => None,
                }
            } else {
                None
            }
        } else {
            None
        };

        let compositor = self
            .compositor
            .ok_or_else(|| "wl_compositor unavailable".to_string())?;
        let surface_id = self.alloc_obj(WlObjectKind::Surface(key))?;
        self.conn
            .queue(req_compositor_create_surface(compositor.id, surface_id))?;

        let (xdg_surface_id, role, init_state, subsurface_parent_to_commit) =
            if let (Some(subcomp), Some((parent_key, parent_surf_id, _, px, py, _, _))) =
                (self.subcompositor, anchored_parent)
            {
                let sub_id = self.alloc_obj(WlObjectKind::Subsurface(key))?;
                let rel_x = meta.x.saturating_sub(px);
                let rel_y = meta.y.saturating_sub(py);
                self.conn.queue(req_subcompositor_get_subsurface(
                    subcomp.id,
                    sub_id,
                    surface_id,
                    parent_surf_id,
                ))?;
                self.conn
                    .queue(req_subsurface_set_position(sub_id, rel_x, rel_y))?;
                self.conn.queue(req_subsurface_set_desync(sub_id))?;
                (
                    None,
                    WindowRole::Subsurface {
                        subsurface_id: sub_id,
                        parent: parent_key,
                        rel_x,
                        rel_y,
                    },
                    WindowSurfaceState::Configured,
                    Some(parent_key),
                )
            } else {
                let wm_base = self
                    .xdg_wm_base
                    .ok_or_else(|| "xdg_wm_base unavailable".to_string())?;
                let xdg_id = self.alloc_obj(WlObjectKind::XdgSurface(key))?;
                self.conn
                    .queue(req_xdg_get_surface(wm_base.id, xdg_id, surface_id))?;

                let role = if let Some((parent_key, _, Some(parent_xdg_id), px, py, pw, ph)) =
                    anchored_parent
                {
                    let pos_id = self.alloc_obj(WlObjectKind::Zombie { fd_opcode: None })?;
                    self.conn
                        .queue(req_xdg_create_positioner(wm_base.id, pos_id))?;

                    let rel_x = meta.x.saturating_sub(px);
                    let rel_y = meta.y.saturating_sub(py);
                    let anchor_x = rel_x.clamp(0, pw.max(1) - 1);
                    let anchor_y = rel_y.clamp(0, ph.max(1) - 1);
                    let offset_x = rel_x.saturating_sub(anchor_x);
                    let offset_y = rel_y.saturating_sub(anchor_y);
                    let pop_w = body_rect.w.max(1);
                    let pop_h = body_rect.h.max(1);

                    self.conn
                        .queue(req_positioner_set_size(pos_id, pop_w, pop_h))?;
                    self.conn
                        .queue(req_positioner_set_anchor_rect(pos_id, anchor_x, anchor_y, 1, 1))?;
                    self.conn
                        .queue(req_positioner_set_anchor(pos_id, XDG_ANCHOR_TOP_LEFT))?;
                    self.conn
                        .queue(req_positioner_set_gravity(pos_id, XDG_GRAVITY_BOTTOM_RIGHT))?;
                    self.conn.queue(req_positioner_set_constraint_adjustment(
                        pos_id,
                        XDG_CONSTRAINT_SLIDE_X
                            | XDG_CONSTRAINT_SLIDE_Y
                            | XDG_CONSTRAINT_FLIP_X
                            | XDG_CONSTRAINT_FLIP_Y,
                    ))?;
                    if offset_x != 0 || offset_y != 0 {
                        self.conn
                            .queue(req_positioner_set_offset(pos_id, offset_x, offset_y))?;
                    }

                    let popup_id = self.alloc_obj(WlObjectKind::XdgPopup(key))?;
                    self.conn.queue(req_xdg_surface_get_popup(
                        xdg_id,
                        popup_id,
                        parent_xdg_id,
                        pos_id,
                    ))?;
                    self.conn.queue(req_positioner_destroy(pos_id))?;

                    // Grab seat strictly with a button/key press implicit-grab serial (skip tooltips).
                    if meta.layer != 103 && self.last_implicit_grab_serial != 0 {
                        if let Some(seat) = self.seat {
                            self.conn.queue(req_xdg_popup_grab(
                                popup_id,
                                seat.id,
                                self.last_implicit_grab_serial,
                            ))?;
                        }
                    }
                    WindowRole::Popup {
                        popup_id,
                        parent: parent_key,
                        rel_x,
                        rel_y,
                    }
                } else {
                    let toplevel_id = self.alloc_obj(WlObjectKind::XdgToplevel(key))?;
                    self.conn
                        .queue(req_xdg_surface_get_toplevel(xdg_id, toplevel_id))?;
                    self.conn
                        .queue(req_xdg_toplevel_set_title(toplevel_id, &meta.title))?;
                    self.conn
                        .queue(req_xdg_toplevel_set_app_id(toplevel_id, &meta.app_id))?;
                    self.apply_toplevel_size_constraints(
                        toplevel_id,
                        meta.resizable && !meta.is_popup(),
                        body_rect,
                        meta.min_width,
                        meta.min_height,
                    )?;
                    // Only ModalChild links xdg_toplevel.set_parent, and only once parent is Mapped.
                    let desired_modal_parent = if meta.role == WindowRoleKind::ModalChild {
                        desired_parent
                    } else {
                        None
                    };
                    let modal_parent = if let Some((pkey, ptl)) =
                        self.resolve_modal_parent_tl(key, desired_modal_parent)
                    {
                        self.conn
                            .queue(req_xdg_toplevel_set_parent(toplevel_id, ptl))?;
                        Some(pkey)
                    } else {
                        None
                    };
                    WindowRole::Toplevel {
                        toplevel_id,
                        activated: false,
                        suspended: false,
                        modal_parent,
                        desired_modal_parent,
                    }
                };
                (Some(xdg_id), role, WindowSurfaceState::AwaitingConfigure, None)
            };

        let fractional_scale_id = if let Some(mgr) = self.fractional_scale_mgr {
            let fid = self.alloc_obj(WlObjectKind::FractionalScale(key))?;
            self.conn
                .queue(req_fractional_scale_get(mgr.id, fid, surface_id))?;
            Some(fid)
        } else {
            None
        };

        let viewport_id = if let Some(vp) = self.viewporter {
            let vid = self.alloc_obj(WlObjectKind::Viewport(key))?;
            self.conn
                .queue(req_viewporter_get_viewport(vp.id, vid, surface_id))?;
            Some(vid)
        } else {
            None
        };

        self.apply_input_region_and_geometry(surface_id, xdg_surface_id, body_rect)?;

        if xdg_surface_id.is_some() {
            // Initial empty commit to trigger compositor xdg_surface.configure.
            self.conn.queue(req_surface_commit(surface_id))?;
        }
        if let Some(pkey) = subsurface_parent_to_commit {
            self.commit_subsurface_parent_if_safe(pkey)?;
        }

        let promoted_early = self.take_early_frame(key);
        let init_body = (body_rect.w.max(1) as u32, body_rect.h.max(1) as u32);

        let win = SeamlessWindow {
            key,
            pid: meta.pid,
            z_order: u32::MAX,
            title: meta.title.clone(),
            app_id: meta.app_id.clone(),
            surface_id,
            xdg_surface_id,
            role,
            role_kind: meta.role,
            viewport_id,
            fractional_scale_id,
            state: init_state,
            logical_width: meta.width,
            logical_height: meta.height,
            requested_size: None,
            requested_size_deadline: None,
            committed_size: None,
            committed_crop_origin_offset: (0, 0),
            guest_scale_120: meta.scale_120,
            host_preferred_scale_120: None,
            applied_buffer_scale: 1,
            resizable: meta.resizable && !meta.is_popup(),
            min_width: meta.min_width,
            min_height: meta.min_height,
            guest_x: meta.x,
            guest_y: meta.y,
            corner_radii: meta.corner_radii,
            has_translucent_glass: meta.has_translucent_glass,
            crop_rect_px: meta.crop_rect_px,
            vmm_native_dirty: true,
            vmm_native_occluded: false,
            vmm_native_awaiting_slot_release: false,
            vmm_native_retry_after: None,
            vmm_native_retry_backoff_ms: 0,
            vmm_native_min_present_seq: None,
            vmm_native_min_seq_deadline: None,
            shadow_insets: meta.shadow_insets,
            pending_configure: None,
            applied_input_region: Some(body_rect),
            pending_input_region: None,
            applied_opaque_region: None,
            applied_viewport_source: None,
            pending_subsurface_commit: false,
            interaction: Interaction::new(init_body, meta.layout_generation),
            hit_region,
            slots: Vec::new(),
            pending_frame: promoted_early,
            committed_frames: 0,
        };
        self.windows.insert(key, win);
        self.window_creation_order.push(key);
        Ok(())
    }

    fn update_existing_window(
        &mut self,
        key: WindowKey,
        meta: &WindowMeta,
        desired_parent: Option<WindowKey>,
        body_rect: Rect,
        hit_region: WindowHitRegion,
    ) -> Result<(), String> {
        let desired_modal_parent = if meta.role == WindowRoleKind::ModalChild {
            match desired_parent {
                Some(pk) if self.windows.contains_key(&pk) => Some(pk),
                Some(_) => self
                    .windows
                    .get(&key)
                    .and_then(SeamlessWindow::modal_parent_key),
                None => None,
            }
        } else {
            None
        };
        let resolved_modal = self.resolve_modal_parent_tl(key, desired_modal_parent);
        let parent_origin = desired_parent.and_then(|p| self.parent_surface_guest_origin(p));

        struct UpdateOps {
            tl_id: Option<u32>,
            surf_id: u32,
            xdg_id: Option<u32>,
            title_changed: bool,
            app_changed: bool,
            constraints_changed: bool,
            effective_resizable: bool,
            modal_parent_change: Option<(u32, u32)>,
            subsurface_move: Option<(u32, WindowKey, i32, i32)>,
            apply_immediate_body: Option<Rect>,
            apply_immediate_opaque: Option<Option<Rect>>,
            should_commit: bool,
        }

        let body_dims = (body_rect.w.max(1) as u32, body_rect.h.max(1) as u32);
        let ops = {
            let existing = self.windows.get_mut(&key).unwrap();
            let accept_geom = existing
                .interaction
                .observe_window_list(body_dims, meta.layout_generation);

            let title_changed = existing.title != meta.title;
            let app_changed = existing.app_id != meta.app_id;
            let radii_changed = existing.corner_radii != meta.corner_radii;
            let glass_changed = existing.has_translucent_glass != meta.has_translucent_glass;
            existing.pid = meta.pid;
            existing.title = meta.title.clone();
            existing.app_id = meta.app_id.clone();
            existing.corner_radii = meta.corner_radii;
            existing.has_translucent_glass = meta.has_translucent_glass;

            let mut modal_parent_change = None;
            let mut subsurface_move = None;
            match &mut existing.role {
                WindowRole::Toplevel {
                    toplevel_id,
                    modal_parent,
                    desired_modal_parent: ref mut prev_desired,
                    ..
                } => {
                    *prev_desired = desired_modal_parent;
                    let next_parent = resolved_modal.map(|(pk, _)| pk);
                    if *modal_parent != next_parent {
                        *modal_parent = next_parent;
                        let target_tl = resolved_modal.map(|(_, ptl)| ptl).unwrap_or(0);
                        modal_parent_change = Some((*toplevel_id, target_tl));
                    }
                }
                WindowRole::Subsurface {
                    subsurface_id,
                    parent,
                    rel_x,
                    rel_y,
                } => {
                    if let Some((px, py)) = parent_origin {
                        let nx = meta.x.saturating_sub(px);
                        let ny = meta.y.saturating_sub(py);
                        if nx != *rel_x || ny != *rel_y {
                            *rel_x = nx;
                            *rel_y = ny;
                            subsurface_move = Some((*subsurface_id, *parent, nx, ny));
                        }
                    }
                }
                WindowRole::Popup { .. } => {}
            }

            let mut constraints_changed = false;
            let mut apply_immediate_body = None;
            let mut apply_immediate_opaque = None;
            let mut should_commit = false;

            if accept_geom {
                let size_changed =
                    existing.logical_width != meta.width || existing.logical_height != meta.height;
                let next_resizable = meta.resizable && !meta.is_popup();
                constraints_changed = existing.resizable != next_resizable
                    || existing.min_width != meta.min_width
                    || existing.min_height != meta.min_height
                    || (size_changed && !next_resizable);
                let crop_changed = existing.guest_x != meta.x
                    || existing.guest_y != meta.y
                    || existing.guest_scale_120 != meta.scale_120
                    || existing.crop_rect_px != meta.crop_rect_px
                    || radii_changed;
                let needs_fresh_scanout = existing.committed_frames > 0
                    && self.has_vmm_display_seq
                    && crop_grew_or_shifted(
                        existing.crop_rect_px,
                        meta.crop_rect_px,
                        existing.guest_x,
                        existing.guest_y,
                        existing.logical_width,
                        existing.logical_height,
                        meta.x,
                        meta.y,
                        meta.width,
                        meta.height,
                    );
                let input_changed = existing.applied_input_region != Some(body_rect);
                let snap_back_fixed =
                    existing.requested_size.is_some() && !meta.resizable && !size_changed;

                existing.logical_width = meta.width;
                existing.logical_height = meta.height;
                existing.guest_scale_120 = meta.scale_120;
                existing.resizable = next_resizable;
                existing.min_width = meta.min_width;
                existing.min_height = meta.min_height;
                existing.shadow_insets = meta.shadow_insets;
                existing.guest_x = meta.x;
                existing.guest_y = meta.y;
                existing.crop_rect_px = meta.crop_rect_px;
                let reached_latest_gen = meta.layout_generation == 0
                    || generation_accepted(
                        meta.layout_generation,
                        existing.interaction.last_sent_generation,
                    );
                if (size_changed && reached_latest_gen) || snap_back_fixed {
                    existing.requested_size = None;
                    existing.requested_size_deadline = None;
                }
                if size_changed || crop_changed || snap_back_fixed {
                    existing.vmm_native_dirty = true;
                    existing.vmm_native_retry_after = None;
                    existing.vmm_native_retry_backoff_ms = 0;
                }
                if needs_fresh_scanout {
                    existing.vmm_native_min_present_seq =
                        Some(self.last_vmm_display_seq.wrapping_add(1));
                    existing.vmm_native_min_seq_deadline =
                        Some(Instant::now() + VMM_NATIVE_MIN_SEQ_TIMEOUT);
                }
                existing.hit_region = hit_region;

                let size_differs_from_committed = existing
                    .committed_size
                    .is_some_and(|(cw, ch)| cw != meta.width || ch != meta.height);
                let has_pending_input = existing.pending_input_region.is_some();

                if size_changed || size_differs_from_committed || has_pending_input {
                    if input_changed || has_pending_input {
                        existing.pending_input_region = Some(body_rect);
                    }
                } else if input_changed || snap_back_fixed {
                    let effective_body = if let Some((cw, ch)) = existing.committed_size {
                        clamp_rect_to_surface(
                            body_rect,
                            cw,
                            ch,
                            existing.committed_crop_origin_offset,
                        )
                    } else {
                        body_rect
                    };
                    existing.applied_input_region = Some(effective_body);
                    existing.pending_input_region = None;
                    apply_immediate_body = Some(effective_body);
                    should_commit = existing.state.can_attach_buffer()
                        && (input_changed || existing.state == WindowSurfaceState::Mapped);
                }
            }

            // Refresh inset opaque region immediately on static glass/radii updates.
            if (radii_changed || glass_changed)
                && existing.state == WindowSurfaceState::Mapped
                && existing.pending_input_region.is_none()
                && existing.requested_size.is_none()
            {
                let effective_body = apply_immediate_body
                    .or(existing.applied_input_region)
                    .unwrap_or(existing.hit_region.body_rect);
                let desired_opaque = compute_inset_opaque_region(
                    effective_body,
                    existing.corner_radii,
                    existing.has_translucent_glass,
                );
                if existing.applied_opaque_region != desired_opaque {
                    existing.applied_opaque_region = desired_opaque;
                    apply_immediate_opaque = Some(desired_opaque);
                    should_commit = true;
                }
            }

            // Replay any deferred subsurface commit once parent resize/pending-input clears.
            if existing.pending_subsurface_commit
                && existing.state == WindowSurfaceState::Mapped
                && existing.requested_size.is_none()
                && existing.pending_input_region.is_none()
            {
                existing.pending_subsurface_commit = false;
                should_commit = true;
            }

            UpdateOps {
                tl_id: existing.toplevel_id(),
                surf_id: existing.surface_id,
                xdg_id: existing.xdg_surface_id,
                title_changed,
                app_changed,
                constraints_changed,
                effective_resizable: existing.resizable,
                modal_parent_change,
                subsurface_move,
                apply_immediate_body,
                apply_immediate_opaque,
                should_commit,
            }
        };

        if let Some(tl) = ops.tl_id {
            if ops.title_changed {
                self.conn.queue(req_xdg_toplevel_set_title(tl, &meta.title))?;
            }
            if ops.app_changed {
                self.conn
                    .queue(req_xdg_toplevel_set_app_id(tl, &meta.app_id))?;
            }
            if ops.constraints_changed {
                self.apply_toplevel_size_constraints(
                    tl,
                    ops.effective_resizable,
                    body_rect,
                    meta.min_width,
                    meta.min_height,
                )?;
            }
        }
        if let Some((ctl, ptl)) = ops.modal_parent_change {
            self.conn.queue(req_xdg_toplevel_set_parent(ctl, ptl))?;
        }
        if let Some((sub_id, parent_key, nx, ny)) = ops.subsurface_move {
            self.conn
                .queue(req_subsurface_set_position(sub_id, nx, ny))?;
            self.commit_subsurface_parent_if_safe(parent_key)?;
        }
        if let Some(effective_body) = ops.apply_immediate_body {
            self.apply_input_region_and_geometry(ops.surf_id, ops.xdg_id, effective_body)?;
        }
        if let Some(opaque) = ops.apply_immediate_opaque {
            self.apply_opaque_region(ops.surf_id, opaque)?;
        }
        if ops.should_commit {
            self.conn.queue(req_surface_commit(ops.surf_id))?;
        }
        Ok(())
    }

    fn take_early_frame(&mut self, key: WindowKey) -> Option<FrameReadyPayload> {
        let pos = self.early_frames.iter().position(|(k, _)| *k == key)?;
        self.early_frames.remove(pos).map(|(_, f)| f)
    }

    fn buffer_early_frame(&mut self, key: WindowKey, frame: FrameReadyPayload) {
        if let Some(pos) = self.early_frames.iter().position(|(k, _)| *k == key) {
            if let Some((_, old)) = self.early_frames.remove(pos) {
                self.push_ack(key.vm_id, old.wid, old.seq, 0);
            }
        }
        if self.early_frames.len() >= MAX_EARLY_FRAMES {
            if let Some((evicted_key, evicted)) = self.early_frames.pop_front() {
                self.push_ack(evicted_key.vm_id, evicted.wid, evicted.seq, 1);
            }
        }
        self.early_frames.push_back((key, frame));
    }

    fn promote_deferred_popups_for_parent(&mut self, parent_key: WindowKey) -> Result<(), String> {
        let ready_keys: Vec<WindowKey> = self
            .deferred_popups
            .iter()
            .filter_map(|(&k, m)| {
                if k.vm_id == parent_key.vm_id && m.parent_wid == Some(parent_key.wid) {
                    Some(k)
                } else {
                    None
                }
            })
            .collect();
        for pkey in ready_keys {
            if let Some(meta) = self.deferred_popups.remove(&pkey) {
                self.upsert_window(pkey.vm_id, &meta)?;
            }
        }
        Ok(())
    }

    fn apply_toplevel_size_constraints(
        &mut self,
        toplevel_id: u32,
        resizable: bool,
        body_rect: Rect,
        min_width: u32,
        min_height: u32,
    ) -> Result<(), String> {
        if !resizable {
            let bw = body_rect.w.max(1);
            let bh = body_rect.h.max(1);
            self.conn
                .queue(req_xdg_toplevel_set_min_size(toplevel_id, bw, bh))?;
            self.conn
                .queue(req_xdg_toplevel_set_max_size(toplevel_id, bw, bh))?;
        } else {
            let min_w = if min_width > 0 {
                min_width
            } else {
                MIN_RESIZABLE_WINDOW_DIM.min(body_rect.w.max(1) as u32)
            };
            let min_h = if min_height > 0 {
                min_height
            } else {
                MIN_RESIZABLE_WINDOW_DIM.min(body_rect.h.max(1) as u32)
            };
            self.conn.queue(req_xdg_toplevel_set_min_size(
                toplevel_id,
                min_w as i32,
                min_h as i32,
            ))?;
            self.conn
                .queue(req_xdg_toplevel_set_max_size(toplevel_id, 0, 0))?;
        }
        Ok(())
    }

    fn release_guest_buttons(&mut self, target_window: Option<WindowKey>, clear_local: bool) {
        let mut to_release: Vec<(u32, ActiveGuestGrab)> = Vec::new();
        self.pressed_buttons.retain(|&btn, owner| match *owner {
            PointerButtonOwner::Local => !clear_local,
            PointerButtonOwner::PendingMove { key, .. } => {
                !(clear_local || target_window.is_none() || target_window == Some(key))
            }
            PointerButtonOwner::Guest(grab) => {
                if target_window.is_none() || target_window == Some(grab.key) {
                    to_release.push((btn, grab));
                    false
                } else {
                    true
                }
            }
        });
        if to_release.is_empty() {
            return;
        }
        let ts = monotonic_time_ms();
        for (btn, grab) in to_release {
            let (bx, by) = self.guest_grab_body_coords(grab);
            self.guest_cursor_parked = false;
            self.actions.push(HostAction::Input {
                vm_id: grab.key.vm_id,
                event: InputEventPayload::ptr_btn(grab.key.wid, bx, by, btn, false, ts),
            });
        }
    }

    fn apply_input_region_and_geometry(
        &mut self,
        surface_id: u32,
        xdg_surface_id: Option<u32>,
        body: Rect,
    ) -> Result<(), String> {
        let compositor = self
            .compositor
            .ok_or_else(|| "wl_compositor unavailable".to_string())?;
        let reg_id = self.alloc_obj(WlObjectKind::Zombie { fd_opcode: None })?;
        self.conn
            .queue(req_compositor_create_region(compositor.id, reg_id))?;
        self.conn
            .queue(req_region_add(reg_id, body.x, body.y, body.w, body.h))?;
        self.conn
            .queue(req_surface_set_input_region(surface_id, reg_id))?;
        self.conn.queue(req_region_destroy(reg_id))?;
        if let Some(xdg_id) = xdg_surface_id {
            self.conn.queue(req_xdg_surface_set_window_geometry(
                xdg_id, body.x, body.y, body.w, body.h,
            ))?;
        }
        Ok(())
    }

    fn apply_opaque_region(
        &mut self,
        surface_id: u32,
        opaque: Option<Rect>,
    ) -> Result<(), String> {
        if let Some(rect) = opaque {
            let compositor = self
                .compositor
                .ok_or_else(|| "wl_compositor unavailable".to_string())?;
            let reg_id = self.alloc_obj(WlObjectKind::Zombie { fd_opcode: None })?;
            self.conn
                .queue(req_compositor_create_region(compositor.id, reg_id))?;
            self.conn
                .queue(req_region_add(reg_id, rect.x, rect.y, rect.w, rect.h))?;
            self.conn
                .queue(req_surface_set_opaque_region(surface_id, reg_id))?;
            self.conn.queue(req_region_destroy(reg_id))?;
        } else {
            self.conn
                .queue(req_surface_set_opaque_region(surface_id, 0))?;
        }
        Ok(())
    }

    /// Destroys a window and any descendant `xdg_popup` / `wl_subsurface` surfaces
    /// (topmost-first), unlinks any surviving `ModalChild` toplevels, queues
    /// `EVICT_DMABUF` cookies, and ACKs any pending frame.
    pub fn destroy_window(&mut self, key: WindowKey) -> Result<(), String> {
        let children: Vec<WindowKey> = self
            .window_creation_order
            .iter()
            .rev()
            .copied()
            .filter(|k| {
                self.windows
                    .get(k)
                    .and_then(SeamlessWindow::parent_key)
                    == Some(key)
            })
            .collect();
        for child in children {
            self.destroy_window(child)?;
        }

        // Reparent surviving modal children to grandparent (if mapped) or unlink to 0.
        let grandparent_key = self
            .windows
            .get(&key)
            .and_then(SeamlessWindow::modal_parent_key);
        let modal_children: Vec<(WindowKey, u32)> = self
            .windows
            .iter()
            .filter_map(|(&ckey, w)| {
                if w.modal_parent_key() == Some(key) {
                    Some((ckey, w.toplevel_id()?))
                } else {
                    None
                }
            })
            .collect();
        for (ckey, ctl) in modal_children {
            let fallback = self.resolve_modal_parent_tl(ckey, grandparent_key);
            let target_tl = fallback.map(|(_, ptl)| ptl).unwrap_or(0);
            self.conn.queue(req_xdg_toplevel_set_parent(ctl, target_tl))?;
            if let Some(w) = self.windows.get_mut(&ckey) {
                if let WindowRole::Toplevel {
                    ref mut modal_parent,
                    ref mut desired_modal_parent,
                    ..
                } = w.role
                {
                    *modal_parent = fallback.map(|(pk, _)| pk);
                    if *desired_modal_parent == Some(key) {
                        *desired_modal_parent = grandparent_key;
                    }
                }
            }
        }

        let Some(win) = self.windows.remove(&key) else {
            return Ok(());
        };
        self.window_creation_order.retain(|&k| k != key);
        let held_keys: Vec<u32> = self
            .pressed_keys
            .iter()
            .filter(|(k, _)| *k == key)
            .map(|(_, kc)| *kc)
            .collect();
        self.pressed_keys.retain(|(k, _)| *k != key);
        let was_pointer_focused = self.pointer_focus == Some(key);
        if was_pointer_focused {
            self.pointer_focus = None;
            self.pointer_enter_serial = None;
            self.current_cursor = None;
        }
        self.release_guest_buttons(Some(key), false);
        if was_pointer_focused {
            self.park_guest_pointer_if_needed();
        }
        if self.keyboard_focus == Some(key) {
            self.keyboard_focus = None;
            self.mods_depressed = 0;
        }
        if !held_keys.is_empty() {
            let ts = monotonic_time_ms();
            for kc in held_keys {
                self.actions.push(HostAction::Input {
                    vm_id: key.vm_id,
                    event: InputEventPayload::key(key.wid, kc, false, 0, self.mods_locked, ts),
                });
            }
        }
        if let Some(pending) = win.pending_frame {
            self.push_ack(key.vm_id, pending.wid, pending.seq, 1);
        }

        self.release_window_slots(win.slots)?;

        if let Some(vid) = win.viewport_id {
            self.conn.queue(req_viewport_destroy(vid))?;
            self.mark_zombie(vid);
        }
        if let Some(fid) = win.fractional_scale_id {
            self.conn.queue(req_fractional_scale_destroy(fid))?;
            self.mark_zombie(fid);
        }
        match win.role {
            WindowRole::Toplevel { toplevel_id, .. } => {
                self.conn.queue(req_xdg_toplevel_destroy(toplevel_id))?;
                self.mark_zombie(toplevel_id);
            }
            WindowRole::Popup { popup_id, .. } => {
                self.conn.queue(req_xdg_popup_destroy(popup_id))?;
                self.mark_zombie(popup_id);
            }
            WindowRole::Subsurface { subsurface_id, .. } => {
                self.conn.queue(req_subsurface_destroy(subsurface_id))?;
                self.mark_zombie(subsurface_id);
            }
        }
        if let Some(xdg_id) = win.xdg_surface_id {
            self.conn.queue(req_xdg_surface_destroy(xdg_id))?;
            self.mark_zombie(xdg_id);
        }
        self.conn.queue(req_surface_destroy(win.surface_id))?;
        self.mark_zombie(win.surface_id);
        self.recompute_same_pid_occlusion();
        Ok(())
    }

    /// Destroys all active windows cleanly (popups before toplevels) on shutdown.
    pub fn destroy_all_windows(&mut self) -> Result<(), String> {
        let keys: Vec<WindowKey> = self.window_creation_order.iter().rev().copied().collect();
        for key in keys {
            if self.windows.contains_key(&key) {
                self.destroy_window(key)?;
            }
        }
        let _ = self.conn.flush();
        Ok(())
    }

    fn release_window_slots(&mut self, slots: Vec<WindowBufferSlot>) -> Result<(), String> {
        for slot in slots {
            if slot.is_gbm() && slot.vk_ever_registered {
                self.evict_cookies.push(slot.cookie);
            }
            match slot.import_state {
                BufferImportState::Ready(bid) => {
                    self.conn.queue(req_buffer_destroy(bid))?;
                    self.mark_zombie(bid);
                }
                BufferImportState::Pending { params_id } => {
                    self.conn.queue(req_dmabuf_params_destroy(params_id))?;
                    self.mark_zombie(params_id);
                }
                BufferImportState::Failed => {}
            }
            if let SlotBacking::Shm { pool_id, .. } = slot.backing {
                self.conn.queue(req_shm_pool_destroy(pool_id))?;
                self.mark_zombie(pool_id);
            }
        }
        Ok(())
    }

    /// Allocates (or re-allocates on dimension change) triple-buffered `AR24`
    /// slots for `key`. Uses 64 px bucketed sizing when `wp_viewporter` is
    /// available and `allow_bucket` is `true` so interactive drag/resize avoids
    /// per-frame GBM reallocation.
    pub fn ensure_buffer_pool(
        &mut self,
        key: WindowKey,
        width: u32,
        height: u32,
    ) -> Result<bool, String> {
        self.ensure_buffer_pool_inner(key, width, height, false)
    }

    fn ensure_buffer_pool_inner(
        &mut self,
        key: WindowKey,
        frame_w: u32,
        frame_h: u32,
        allow_bucket: bool,
    ) -> Result<bool, String> {
        validate_frame_dims(frame_w, frame_h)?;
        let Some((current_alloc, is_resizing, has_viewport)) = self.windows.get(&key).map(|w| {
            let cur = w.slots.first().and_then(|s| {
                w.slots
                    .iter()
                    .all(|x| {
                        x.width == s.width
                            && x.height == s.height
                            && matches!(x.import_state, BufferImportState::Ready(_))
                    })
                    .then_some((s.width, s.height))
            });
            (cur, w.interaction.is_resizing(), w.viewport_id.is_some())
        }) else {
            return Ok(false);
        };

        let (width, height) = if allow_bucket && has_viewport {
            bucket_alloc_dims(frame_w, frame_h, current_alloc, is_resizing)
        } else {
            (frame_w, frame_h)
        };
        if current_alloc == Some((width, height)) {
            return Ok(true);
        }

        let old_slots = {
            let win = self.windows.get_mut(&key).unwrap();
            std::mem::take(&mut win.slots)
        };
        self.release_window_slots(old_slots)?;

        let mut use_gbm = self.can_use_gbm_dmabuf();
        let mut new_slots = Vec::with_capacity(self.buffer_slots_per_window);

        if use_gbm {
            if let (Some(gbm), Some(dmabuf)) = (self.gbm.clone(), self.linux_dmabuf) {
                for _ in 0..self.buffer_slots_per_window {
                    match gbm.alloc_ar24_linear(width, height) {
                        Ok(bo) => {
                            let cookie = self.alloc_cookie();
                            let params_id = self.alloc_obj(WlObjectKind::DmabufParams {
                                win: key,
                                cookie,
                            })?;
                            self.conn
                                .queue(req_dmabuf_create_params(dmabuf.id, params_id))?;
                            self.conn.queue(req_dmabuf_params_add(
                                params_id,
                                bo.dmabuf_fd(),
                                0,
                                bo.offset,
                                bo.stride,
                                bo.modifier,
                            ))?;
                            self.conn.queue(req_dmabuf_params_create(
                                params_id,
                                width as i32,
                                height as i32,
                                bo.drm_fourcc,
                                0,
                            ))?;
                            new_slots.push(WindowBufferSlot {
                                cookie,
                                width,
                                height,
                                stride: bo.stride,
                                drm_fourcc: bo.drm_fourcc,
                                modifier: bo.modifier,
                                backing: SlotBacking::Gbm(bo),
                                import_state: BufferImportState::Pending { params_id },
                                busy: false,
                                vk_registered: false,
                                vk_ever_registered: false,
                            });
                        }
                        Err(_) => {
                            use_gbm = false;
                            break;
                        }
                    }
                }
            } else {
                use_gbm = false;
            }
        }

        if use_gbm && !new_slots.is_empty() {
            if let Some(win) = self.windows.get_mut(&key) {
                win.slots = new_slots;
            } else {
                self.release_window_slots(new_slots)?;
                return Ok(false);
            }
            self.wait_for_pending_dmabuf_imports(key)?;
            // Re-check existence: popup_done may have destroyed this window mid-wait.
            if !self.windows.contains_key(&key) {
                return Ok(false);
            }
            let all_ready = self
                .windows
                .get(&key)
                .map(|w| {
                    !w.slots.is_empty()
                        && w.slots
                            .iter()
                            .all(|s| matches!(s.import_state, BufferImportState::Ready(_)))
                })
                .unwrap_or(false);
            if all_ready {
                return Ok(true);
            }
            let failed_slots = self
                .windows
                .get_mut(&key)
                .map(|w| std::mem::take(&mut w.slots))
                .unwrap_or_default();
            self.release_window_slots(failed_slots)?;
        } else if !new_slots.is_empty() {
            self.release_window_slots(new_slots)?;
        }

        if !self.allow_shm_fallback || !self.windows.contains_key(&key) {
            return Ok(false);
        }
        self.allocate_shm_pool(key, width, height)
    }

    fn allocate_shm_pool(
        &mut self,
        key: WindowKey,
        width: u32,
        height: u32,
    ) -> Result<bool, String> {
        if !self.windows.contains_key(&key) {
            return Ok(false);
        }
        let Some(shm) = self.shm else {
            return Ok(false);
        };
        let mut slots = Vec::with_capacity(self.buffer_slots_per_window);
        for _ in 0..self.buffer_slots_per_window {
            let Ok(buf) = ShmBuffer::alloc_ar24(width, height) else {
                self.release_window_slots(slots)?;
                return Ok(false);
            };
            let cookie = self.alloc_cookie();
            let pool_id = self.alloc_obj(WlObjectKind::ShmPool)?;
            let Ok(size_i32) = i32::try_from(buf.size_bytes) else {
                self.mark_zombie(pool_id);
                self.release_window_slots(slots)?;
                return Ok(false);
            };
            self.conn
                .queue(req_shm_create_pool(shm.id, pool_id, buf.raw_fd(), size_i32))?;
            let buffer_id = self.alloc_obj(WlObjectKind::Buffer { win: key, cookie })?;
            self.conn.queue(req_shm_pool_create_buffer(
                pool_id,
                buffer_id,
                0,
                width as i32,
                height as i32,
                buf.stride as i32,
                WL_SHM_FORMAT_ARGB8888,
            ))?;
            slots.push(WindowBufferSlot {
                cookie,
                width,
                height,
                stride: buf.stride,
                drm_fourcc: DRM_FORMAT_ARGB8888,
                modifier: DRM_FORMAT_MOD_LINEAR,
                backing: SlotBacking::Shm { buf, pool_id },
                import_state: BufferImportState::Ready(buffer_id),
                busy: false,
                vk_registered: false,
                vk_ever_registered: false,
            });
        }
        if let Some(win) = self.windows.get_mut(&key) {
            win.slots = slots;
            let _ = self.conn.flush_nonblock()?;
            Ok(true)
        } else {
            self.release_window_slots(slots)?;
            Ok(false)
        }
    }

    fn wait_for_pending_dmabuf_imports(&mut self, key: WindowKey) -> Result<(), String> {
        let deadline = Instant::now() + DMABUF_CREATE_TIMEOUT;
        self.conn.flush_bounded(deadline)?;
        loop {
            self.dispatch_buffered_events()?;
            let still_pending = self
                .windows
                .get(&key)
                .map(|w| {
                    w.slots
                        .iter()
                        .any(|s| matches!(s.import_state, BufferImportState::Pending { .. }))
                })
                .unwrap_or(false);
            if !still_pending {
                return Ok(());
            }
            if let Some(err) = &self.last_wl_error {
                return Err(err.clone());
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Ok(());
            }
            let mut pfd = libc::pollfd {
                fd: self.conn.raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, rem.as_millis().clamp(1, 25) as libc::c_int) };
            if rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
                let _ = self.conn.read_available(true)?;
            }
        }
    }

    /// Waits boundedly until `key` receives its initial `xdg_surface.configure`.
    pub fn wait_for_window_configured(
        &mut self,
        key: WindowKey,
        timeout: Duration,
    ) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        self.conn.flush_bounded(deadline)?;
        loop {
            self.dispatch_buffered_events()?;
            if let Some(err) = &self.last_wl_error {
                return Err(err.clone());
            }
            match self.windows.get(&key) {
                Some(w) if w.state.can_attach_buffer() => return Ok(()),
                None => return Err(format!("window {key:?} disappeared awaiting configure")),
                _ => {}
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(format!("timed out awaiting xdg_surface.configure for {key:?}"));
            }
            let mut pfd = libc::pollfd {
                fd: self.conn.raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, rem.as_millis().clamp(1, 25) as libc::c_int) };
            if rc > 0 && (pfd.revents & libc::POLLIN) != 0 && !self.conn.read_available(true)? {
                return Err("Wayland compositor closed while awaiting configure".to_string());
            }
        }
    }

    fn coalesce_pending_frame(&mut self, key: WindowKey, frame: FrameReadyPayload) {
        let superseded = self
            .windows
            .get_mut(&key)
            .and_then(|w| w.pending_frame.replace(frame));
        if let Some(old) = superseded {
            self.push_ack(key.vm_id, old.wid, old.seq, 0);
        }
    }

    /// Handles a guest `FRAME_READY` notification:
    /// - Buffers early frames for not-yet-announced windows (bounded LRU).
    /// - Defers frames before initial `xdg_surface.configure` or when all 3
    ///   slots are compositor-owned (`busy`), ACKing any superseded pending frame.
    /// - Blits `iosurface_token` into a strictly free linear `AR24` GBM DMA-BUF,
    ///   retrying once with `dmabuf_fd` on worker LRU cache eviction (`-ENOENT`
    ///   with `src_width > 0`), imports `sync_fd`, and commits cleanly.
    /// - Queues exact `FRAME_ACK` entries into `take_frame_acks()` and treats
    ///   per-window allocation/dimension/blit errors as non-fatal.
    pub fn present_guest_frame(
        &mut self,
        vm_id: u32,
        frame: FrameReadyPayload,
        vk: &mut VkSeamlessClient,
    ) -> Result<(), String> {
        let key = WindowKey::new(vm_id, frame.wid);
        if self.dismissed_popups.contains(&key) {
            self.push_ack(vm_id, frame.wid, frame.seq, 1);
            return Ok(());
        }
        let (dst_w, dst_h) = match frame.crop_rect() {
            Some((_, _, cw, ch)) => (u32::from(cw), u32::from(ch)),
            None => (frame.width, frame.height),
        };
        if validate_frame_dims(dst_w, dst_h).is_err() {
            self.push_ack(vm_id, frame.wid, frame.seq, 1);
            return Ok(());
        }

        let Some((state, accepts_gen)) = self
            .windows
            .get(&key)
            .map(|w| (w.state, w.interaction.accepts_frame(frame.layout_generation())))
        else {
            self.buffer_early_frame(key, frame);
            return Ok(());
        };
        if !accepts_gen {
            self.push_ack(vm_id, frame.wid, frame.seq, 0);
            return Ok(());
        }
        if !state.can_attach_buffer() {
            self.coalesce_pending_frame(key, frame);
            return Ok(());
        }

        let pool_ready = match self.ensure_buffer_pool_inner(key, dst_w, dst_h, true) {
            Ok(ok) => ok,
            Err(e) => {
                if self.last_wl_error.is_some() {
                    return Err(e);
                }
                false
            }
        };
        if !pool_ready {
            self.push_ack(vm_id, frame.wid, frame.seq, 1);
            return Ok(());
        }

        let mut slot_idx = self
            .windows
            .get(&key)
            .and_then(|w| w.pick_free_slot_covering(dst_w, dst_h));
        if slot_idx.is_none() {
            let _ = self.pump_nonblocking()?;
            if !self.windows.contains_key(&key) {
                self.push_ack(vm_id, frame.wid, frame.seq, 1);
                return Ok(());
            }
            slot_idx = self
                .windows
                .get(&key)
                .and_then(|w| w.pick_free_slot_covering(dst_w, dst_h));
        }
        let Some(slot_idx) = slot_idx else {
            self.coalesce_pending_frame(key, frame);
            return Ok(());
        };

        if let Some(old) = self
            .windows
            .get_mut(&key)
            .and_then(|w| w.pending_frame.take())
        {
            self.push_ack(vm_id, old.wid, old.seq, 0);
        }

        let (
            cookie,
            alloc_w,
            alloc_h,
            stride,
            fourcc,
            modifier,
            mut vk_registered,
            mut vk_ever_registered,
            target_dmabuf_fd,
            is_gbm,
        ) = {
            let win = self.windows.get(&key).unwrap();
            let slot = &win.slots[slot_idx];
            (
                slot.cookie,
                slot.width,
                slot.height,
                slot.stride,
                slot.drm_fourcc,
                slot.modifier,
                slot.vk_registered,
                slot.vk_ever_registered,
                slot.dmabuf_fd(),
                slot.is_gbm(),
            )
        };

        let Some(raw_dmabuf_fd) = target_dmabuf_fd.filter(|_| is_gbm) else {
            self.push_ack(vm_id, frame.wid, frame.seq, 1);
            return Ok(());
        };

        let blit_res = vk.blit_iosurface_bucketed_with_retry(
            frame.iosurface_token,
            cookie,
            alloc_w,
            alloc_h,
            dst_w,
            dst_h,
            stride,
            fourcc,
            modifier,
            frame.crop_rect(),
            raw_dmabuf_fd,
            &mut vk_registered,
            &mut vk_ever_registered,
        );

        if let Some(win) = self.windows.get_mut(&key) {
            if let Some(slot) = win.slots.get_mut(slot_idx) {
                slot.vk_registered = vk_registered;
                slot.vk_ever_registered = vk_ever_registered;
            }
        }

        let (resp, sync_fd) = match blit_res {
            Ok(pair) => pair,
            Err(e) => {
                self.push_ack(vm_id, frame.wid, frame.seq, 3);
                return Err(e);
            }
        };
        if resp.status != 0 {
            self.push_ack(vm_id, frame.wid, frame.seq, resp.status as u32);
            return Ok(());
        }

        if let Some(sfd) = sync_fd {
            if !sync_acquire_fence(Some(raw_dmabuf_fd), sfd)? {
                self.push_ack(vm_id, frame.wid, frame.seq, 2);
                return Ok(());
            }
        }

        if let Some(win) = self.windows.get_mut(&key) {
            if frame.scale_120 >= 30 {
                win.guest_scale_120 = frame.scale_120;
            }
            win.adopt_frame_resize(dst_w, dst_h, frame.layout_generation());
        }

        self.commit_slot(key, slot_idx, (dst_w, dst_h), None, (0, 0))?;
        self.push_ack(vm_id, frame.wid, frame.seq, 0);
        Ok(())
    }

    /// Snaps back any window whose compositor-requested resize timed out without
    /// guest confirmation (for example fixed-size or resize-clamping apps).
    pub fn reconcile_expired_resizes(&mut self, now: Instant) -> Result<(), String> {
        let expired: Vec<WindowKey> = self
            .windows
            .iter()
            .filter_map(|(&k, w)| {
                if w.requested_size.is_some()
                    && w.requested_size_deadline.is_some_and(|dl| now >= dl)
                {
                    Some(k)
                } else {
                    None
                }
            })
            .collect();
        for key in expired {
            let snap_commit = if let Some(w) = self.windows.get_mut(&key) {
                w.requested_size = None;
                w.requested_size_deadline = None;
                w.vmm_native_dirty = true;
                w.vmm_native_retry_after = None;
                w.vmm_native_retry_backoff_ms = 0;
                if w.state == WindowSurfaceState::Mapped {
                    w.pending_subsurface_commit = false;
                    let (sw, sh) = w
                        .committed_size
                        .unwrap_or((w.logical_width, w.logical_height));
                    let body = clamp_rect_to_surface(
                        w.hit_region.body_rect,
                        sw,
                        sh,
                        w.committed_crop_origin_offset,
                    );
                    Some((w.surface_id, w.xdg_surface_id, body))
                } else {
                    None
                }
            } else {
                None
            };
            if let Some((surf_id, xdg_id, body)) = snap_commit {
                self.apply_input_region_and_geometry(surf_id, xdg_id, body)?;
                self.conn.queue(req_surface_commit(surf_id))?;
                if let Some(w) = self.windows.get_mut(&key) {
                    w.applied_input_region = Some(body);
                }
            }
        }
        Ok(())
    }

    /// Returns the shortest wait until any VMM-Native dirty window or resize
    /// snap-back deadline becomes actionable. Returns `None` when idle or when
    /// all dirty windows are waiting on `wl_buffer.release` or the first display
    /// scanout frame (`!has_display_seq`).
    pub fn next_vmm_native_present_delay(
        &self,
        now: Instant,
        has_display_seq: bool,
        display_seq: u32,
    ) -> Option<Duration> {
        let mut best: Option<Duration> = None;
        for w in self.windows.values() {
            if let Some(dl) = w.requested_size_deadline {
                if w.requested_size.is_some() {
                    let rem = dl.saturating_duration_since(now);
                    best = Some(match best {
                        Some(b) => b.min(rem),
                        None => rem,
                    });
                }
            }
            if !has_display_seq
                || !w.state.can_attach_buffer()
                || w.vmm_native_occluded
                || !w.vmm_native_dirty
                || w.vmm_native_awaiting_slot_release
            {
                continue;
            }
            let seq_rem = if w.min_seq_satisfied(display_seq, now) {
                Duration::ZERO
            } else {
                w.vmm_native_min_seq_deadline
                    .map(|dl| dl.saturating_duration_since(now))
                    .unwrap_or(Duration::ZERO)
            };
            let retry_rem = w
                .vmm_native_retry_after
                .map(|t| t.saturating_duration_since(now))
                .unwrap_or(Duration::ZERO);
            let rem = seq_rem.max(retry_rem);
            best = Some(match best {
                Some(b) => b.min(rem),
                None => rem,
            });
        }
        best
    }

    /// Returns true if any configured window is immediately eligible for a
    /// VMM-Native display-crop blit right now (dirty, not waiting on
    /// `wl_buffer.release`, retry backoff elapsed, and post-resize scanout seq reached).
    pub fn has_vmm_native_ready_dirty_windows(&self, now: Instant, display_seq: u32) -> bool {
        self.windows
            .values()
            .any(|w| w.vmm_native_ready(now, display_seq))
    }

    /// Presents a single window in VMM-Native mode by cropping its display-space
    /// tile from `WindowServer`'s latest scanout via `KIDO_SEAMLESS_REQ_FLAG_SRC_DISPLAY`
    /// with GPU rounded-rect alpha masking. Returns `Ok(true)` if a frame was
    /// committed, `Ok(false)` if skipped/deferred (unconfigured, busy, or errored).
    pub fn present_display_crop_window(
        &mut self,
        key: WindowKey,
        display_w: u32,
        display_h: u32,
        vk: &mut VkSeamlessClient,
    ) -> Result<bool, String> {
        let Some((state, resolved, corner_radius_px)) = self.windows.get(&key).map(|w| {
            let has_viewporter = w.viewport_id.is_some();
            (
                w.state,
                w.resolve_display_crop_detailed(display_w, display_h, has_viewporter),
                w.corner_radius_px(),
            )
        }) else {
            return Ok(false);
        };
        if !state.can_attach_buffer() {
            return Ok(false);
        }
        let Some(resolved) = resolved else {
            if let Some(w) = self.windows.get_mut(&key) {
                w.clear_vmm_native();
            }
            return Ok(false);
        };
        let crop = resolved.crop;
        let dst_w = u32::from(crop.2);
        let dst_h = u32::from(crop.3);
        if validate_frame_dims(dst_w, dst_h).is_err() {
            if let Some(w) = self.windows.get_mut(&key) {
                w.clear_vmm_native();
            }
            return Ok(false);
        }

        let pool_ready = match self.ensure_buffer_pool(key, dst_w, dst_h) {
            Ok(ok) => ok,
            Err(e) => {
                if self.last_wl_error.is_some() {
                    return Err(e);
                }
                false
            }
        };
        if !pool_ready {
            if let Some(w) = self.windows.get_mut(&key) {
                w.clear_vmm_native();
            }
            return Ok(false);
        }

        let mut slot_idx = self
            .windows
            .get(&key)
            .and_then(|w| w.pick_free_slot(dst_w, dst_h));
        if slot_idx.is_none() {
            let _ = self.pump_nonblocking()?;
            if !self.windows.contains_key(&key) {
                return Ok(false);
            }
            slot_idx = self
                .windows
                .get(&key)
                .and_then(|w| w.pick_free_slot(dst_w, dst_h));
        }
        let Some(slot_idx) = slot_idx else {
            if let Some(w) = self.windows.get_mut(&key) {
                w.vmm_native_dirty = true;
                w.vmm_native_awaiting_slot_release = true;
            }
            return Ok(false);
        };

        let (cookie, stride, fourcc, modifier, mut vk_registered, target_dmabuf_fd, is_gbm) = {
            let win = self.windows.get(&key).unwrap();
            let slot = &win.slots[slot_idx];
            (
                slot.cookie,
                slot.stride,
                slot.drm_fourcc,
                slot.modifier,
                slot.vk_registered,
                slot.dmabuf_fd(),
                slot.is_gbm(),
            )
        };
        let Some(raw_dmabuf_fd) = target_dmabuf_fd.filter(|_| is_gbm) else {
            if let Some(w) = self.windows.get_mut(&key) {
                w.clear_vmm_native();
            }
            return Ok(false);
        };

        let blit_res = vk.blit_display_crop_with_retry(
            cookie,
            dst_w,
            dst_h,
            stride,
            fourcc,
            modifier,
            crop,
            corner_radius_px,
            raw_dmabuf_fd,
            &mut vk_registered,
        );

        if let Some(win) = self.windows.get_mut(&key) {
            if let Some(slot) = win.slots.get_mut(slot_idx) {
                slot.vk_registered = vk_registered;
                if vk_registered {
                    slot.vk_ever_registered = true;
                }
            }
        }

        let (resp, sync_fd) = blit_res?;
        if resp.status != 0 {
            if let Some(w) = self.windows.get_mut(&key) {
                if resp.status == -libc::EAGAIN {
                    w.schedule_vmm_native_retry(
                        VMM_NATIVE_MIN_RETRY_BACKOFF_MS,
                        VMM_NATIVE_MAX_RETRY_BACKOFF_MS,
                    );
                } else {
                    w.clear_vmm_native();
                }
            }
            return Ok(false);
        }

        if let Some(sfd) = sync_fd {
            if !sync_acquire_fence(Some(raw_dmabuf_fd), sfd)? {
                if let Some(w) = self.windows.get_mut(&key) {
                    w.schedule_vmm_native_retry(
                        VMM_NATIVE_MIN_RETRY_BACKOFF_MS,
                        VMM_NATIVE_MAX_RETRY_BACKOFF_MS,
                    );
                }
                return Ok(false);
            }
        }

        self.commit_slot(
            key,
            slot_idx,
            (dst_w, dst_h),
            Some((resolved.dest_logical_w, resolved.dest_logical_h)),
            (resolved.origin_offset_x, resolved.origin_offset_y),
        )?;
        if let Some(w) = self.windows.get_mut(&key) {
            w.clear_vmm_native();
            w.vmm_native_min_present_seq = None;
            w.vmm_native_min_seq_deadline = None;
        }
        Ok(true)
    }

    /// Presents all eligible configured windows in VMM-Native mode.
    /// When `force_all` is true (`display_present_seq` advanced), marks every
    /// configured window dirty without resetting active `-EAGAIN` retry backoff
    /// so stalled slots cannot starve the event loop at 60 Hz.
    pub fn present_vmm_native_windows(
        &mut self,
        display_w: u32,
        display_h: u32,
        display_seq: u32,
        force_all: bool,
        vk: &mut VkSeamlessClient,
    ) -> Result<usize, String> {
        self.has_vmm_display_seq = true;
        self.last_vmm_display_seq = display_seq;
        let now = Instant::now();
        if force_all {
            for w in self.windows.values_mut() {
                if w.state.can_attach_buffer() {
                    w.vmm_native_dirty = true;
                }
            }
        }
        let keys: Vec<WindowKey> = self
            .window_creation_order
            .iter()
            .copied()
            .filter(|k| {
                self.windows
                    .get(k)
                    .is_some_and(|w| w.vmm_native_ready(now, display_seq))
            })
            .collect();
        let mut committed = 0usize;
        for key in keys {
            if self.present_display_crop_window(key, display_w, display_h, vk)? {
                committed += 1;
            }
        }
        Ok(committed)
    }

    /// Uploads CPU-rendered premultiplied `BGRA8888` pixels into a strictly free
    /// buffer slot (GBM DMA-BUF linear or `wl_shm`) and commits the surface.
    /// Returns `Ok(None)` without overwriting when all slots are compositor-busy.
    pub fn present_cpu_bgra(
        &mut self,
        key: WindowKey,
        width: u32,
        height: u32,
        bgra: &[u8],
        src_stride: usize,
    ) -> Result<Option<&'static str>, String> {
        if !self.ensure_buffer_pool_inner(key, width, height, true)? {
            return Err(format!("unable to allocate buffer pool for {key:?}"));
        }
        let mut slot_idx = self
            .windows
            .get(&key)
            .and_then(|w| w.pick_free_slot_covering(width, height));
        if slot_idx.is_none() {
            let _ = self.pump_nonblocking()?;
            slot_idx = self
                .windows
                .get(&key)
                .and_then(|w| w.pick_free_slot_covering(width, height));
        }
        let Some(slot_idx) = slot_idx else {
            return Ok(None);
        };

        let backend_label = {
            let win = self
                .windows
                .get_mut(&key)
                .ok_or_else(|| format!("unknown window {key:?}"))?;
            let slot = &mut win.slots[slot_idx];
            match &mut slot.backing {
                SlotBacking::Gbm(g) => {
                    g.write_bgra_subrect(width, height, bgra, src_stride)?;
                    "gbm-dmabuf-ar24"
                }
                SlotBacking::Shm { buf, .. } => {
                    buf.write_bgra_subrect(width, height, bgra, src_stride)?;
                    "wl-shm-ar24"
                }
            }
        };

        self.commit_slot(key, slot_idx, (width, height), None, (0, 0))?;
        Ok(Some(backend_label))
    }

    fn commit_slot(
        &mut self,
        key: WindowKey,
        slot_idx: usize,
        content_px: (u32, u32),
        dest_override: Option<(u32, u32)>,
        crop_origin_offset: (i32, i32),
    ) -> Result<(), String> {
        let compositor_ver = self.compositor.map(|c| c.version).unwrap_or(1);
        let use_damage_buffer = compositor_ver >= 4;
        struct CommitPlan {
            surface_id: u32,
            xdg_surface_id: Option<u32>,
            viewport_id: Option<u32>,
            dest_w: u32,
            dest_h: u32,
            guest_scale_120: u32,
            applied_buffer_scale: i32,
            buf_id: u32,
            buf_w: u32,
            buf_h: u32,
            body_to_apply: Option<Rect>,
            opaque_to_apply: Option<Option<Rect>>,
            viewport_source_change: Option<Option<(u32, u32)>>,
            newly_mapped: bool,
            crop_offset_changed: bool,
            parent_origin_px: (i32, i32),
        }

        let plan = {
            let win = self
                .windows
                .get_mut(&key)
                .ok_or_else(|| format!("unknown window {key:?}"))?;
            let was_mapped = win.state == WindowSurfaceState::Mapped;
            let next_state = win.state.on_buffer_committed()?;
            let slot = win
                .slots
                .get_mut(slot_idx)
                .ok_or_else(|| "invalid buffer slot index".to_string())?;
            let buf_id = slot
                .ready_wl_buffer_id()
                .ok_or_else(|| "buffer slot is not ready for commit".to_string())?;
            let buf_w = slot.width;
            let buf_h = slot.height;
            slot.busy = true;
            win.state = next_state;
            win.pending_subsurface_commit = false;
            win.committed_frames = win.committed_frames.saturating_add(1);
            let (dest_w, dest_h) = dest_override.unwrap_or((win.logical_width, win.logical_height));
            win.committed_size = Some((dest_w, dest_h));
            let prev_crop_offset = win.committed_crop_origin_offset;
            win.committed_crop_origin_offset = crop_origin_offset;
            let crop_offset_changed = prev_crop_offset != crop_origin_offset;
            let parent_origin_px = (
                win.guest_x.saturating_add(crop_origin_offset.0),
                win.guest_y.saturating_add(crop_origin_offset.1),
            );

            let pending_input = win.pending_input_region.take();
            let base_body = pending_input.unwrap_or(win.hit_region.body_rect);
            let effective_body =
                clamp_rect_to_surface(base_body, dest_w, dest_h, crop_origin_offset);
            let body_to_apply = if pending_input.is_some()
                || win.applied_input_region != Some(effective_body)
            {
                win.applied_input_region = Some(effective_body);
                Some(effective_body)
            } else {
                None
            };

            let desired_opaque = compute_inset_opaque_region(
                effective_body,
                win.corner_radii,
                win.has_translucent_glass,
            );
            let opaque_to_apply = if win.applied_opaque_region != desired_opaque {
                win.applied_opaque_region = desired_opaque;
                Some(desired_opaque)
            } else {
                None
            };

            let desired_vp_src = if content_px != (buf_w, buf_h) {
                Some(content_px)
            } else {
                None
            };
            let viewport_source_change =
                if win.viewport_id.is_some() && win.applied_viewport_source != desired_vp_src {
                    win.applied_viewport_source = desired_vp_src;
                    Some(desired_vp_src)
                } else {
                    None
                };

            CommitPlan {
                surface_id: win.surface_id,
                xdg_surface_id: win.xdg_surface_id,
                viewport_id: win.viewport_id,
                dest_w,
                dest_h,
                guest_scale_120: win.guest_scale_120,
                applied_buffer_scale: win.applied_buffer_scale,
                buf_id,
                buf_w,
                buf_h,
                body_to_apply,
                opaque_to_apply,
                viewport_source_change,
                newly_mapped: !was_mapped && next_state == WindowSurfaceState::Mapped,
                crop_offset_changed,
                parent_origin_px,
            }
        };

        // Keep attached subsurfaces aligned when a parent's VMM-Native edge-clip offset changes.
        if plan.crop_offset_changed {
            let sub_moves: Vec<(u32, i32, i32)> = self
                .windows
                .values_mut()
                .filter_map(|w| {
                    if let WindowRole::Subsurface {
                        subsurface_id,
                        parent,
                        rel_x,
                        rel_y,
                    } = &mut w.role
                    {
                        if *parent == key {
                            let nx = w.guest_x.saturating_sub(plan.parent_origin_px.0);
                            let ny = w.guest_y.saturating_sub(plan.parent_origin_px.1);
                            if nx != *rel_x || ny != *rel_y {
                                *rel_x = nx;
                                *rel_y = ny;
                                return Some((*subsurface_id, nx, ny));
                            }
                        }
                    }
                    None
                })
                .collect();
            for (sub_id, nx, ny) in sub_moves {
                self.conn
                    .queue(req_subsurface_set_position(sub_id, nx, ny))?;
            }
        }

        if let Some(body) = plan.body_to_apply {
            self.apply_input_region_and_geometry(plan.surface_id, plan.xdg_surface_id, body)?;
        }
        if let Some(opaque) = plan.opaque_to_apply {
            self.apply_opaque_region(plan.surface_id, opaque)?;
        }

        if let Some(vid) = plan.viewport_id {
            if let Some(src_opt) = plan.viewport_source_change {
                match src_opt {
                    Some((sw, sh)) => {
                        self.conn.queue(req_viewport_set_source(
                            vid,
                            0.0,
                            0.0,
                            f64::from(sw),
                            f64::from(sh),
                        ))?;
                    }
                    None => {
                        self.conn
                            .queue(req_viewport_set_source(vid, -1.0, -1.0, -1.0, -1.0))?;
                    }
                }
            }
            self.conn.queue(req_viewport_set_destination(
                vid,
                plan.dest_w as i32,
                plan.dest_h as i32,
            ))?;
        } else if compositor_ver >= 3 {
            let target_scale = (plan.guest_scale_120 / 120).clamp(1, 4) as i32;
            let desired_scale = if target_scale > 1
                && plan.buf_w.is_multiple_of(target_scale as u32)
                && plan.buf_h.is_multiple_of(target_scale as u32)
                && plan.buf_w >= plan.dest_w.saturating_mul(target_scale as u32)
                && plan.buf_h >= plan.dest_h.saturating_mul(target_scale as u32)
            {
                target_scale
            } else {
                1
            };
            if desired_scale != plan.applied_buffer_scale {
                self.conn
                    .queue(req_surface_set_buffer_scale(plan.surface_id, desired_scale))?;
                if let Some(win) = self.windows.get_mut(&key) {
                    win.applied_buffer_scale = desired_scale;
                }
            }
        }

        self.conn
            .queue(req_surface_attach(plan.surface_id, plan.buf_id, 0, 0))?;
        self.conn.queue(req_surface_damage(
            plan.surface_id,
            use_damage_buffer,
            0,
            0,
            content_px.0 as i32,
            content_px.1 as i32,
        ))?;
        self.conn.queue(req_surface_commit(plan.surface_id))?;
        let _ = self.conn.flush_nonblock()?;

        if plan.newly_mapped {
            self.promote_deferred_popups_for_parent(key)?;
            self.link_waiting_modal_children(key)?;
        }
        Ok(())
    }

    /// Replays deferred `FRAME_READY` payloads for configured windows that have
    /// an available buffer slot (or are ready to allocate their initial pool).
    pub fn flush_pending_frames(&mut self, vk: &mut VkSeamlessClient) -> Result<(), String> {
        let ready: Vec<(WindowKey, FrameReadyPayload)> = self
            .windows
            .iter_mut()
            .filter_map(|(&k, w)| {
                if !w.state.can_attach_buffer() {
                    return None;
                }
                let frame = w.pending_frame?;
                let (dw, dh) = match frame.crop_rect() {
                    Some((_, _, cw, ch)) => (u32::from(cw), u32::from(ch)),
                    None => (frame.width, frame.height),
                };
                let can_try = w.slots.is_empty()
                    || w.slots.iter().any(|s| s.width < dw || s.height < dh)
                    || w.pick_free_slot_covering(dw, dh).is_some();
                if can_try {
                    w.pending_frame.take().map(|f| (k, f))
                } else {
                    None
                }
            })
            .collect();
        for (key, frame) in ready {
            self.present_guest_frame(key.vm_id, frame, vk)?;
        }
        Ok(())
    }

    fn event_requires_fd(&self, obj: u32, op: u16) -> bool {
        self.objects
            .get(&obj)
            .copied()
            .and_then(fd_opcode_for_kind)
            == Some(op)
    }

    fn dispatch_buffered_events(&mut self) -> Result<(), String> {
        while let Some((obj, op)) = self.conn.peek_next_header()? {
            if self.event_requires_fd(obj, op) && self.conn.rx_fd_count() == 0 {
                break;
            }
            let Some(msg) = self.conn.next_message()? else {
                break;
            };
            self.handle_event(msg)?;
        }
        Ok(())
    }

    fn handle_event(&mut self, msg: WlRawMessage) -> Result<(), String> {
        let obj = msg.object_id;
        let op = msg.opcode;

        if obj == WL_DISPLAY_ID {
            let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
            match op {
                WL_DISPLAY_EVT_ERROR => {
                    let err_obj = r.u32()?;
                    let code = r.u32()?;
                    let text = r.string()?;
                    self.wl_error_count = self.wl_error_count.saturating_add(1);
                    self.last_wl_error = Some(format!(
                        "Wayland protocol error on obj={err_obj} code={code}: {text}"
                    ));
                }
                WL_DISPLAY_EVT_DELETE_ID => {
                    let id = r.u32()?;
                    self.objects.remove(&id);
                    self.pending_syncs.remove(&id);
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
                if fd_opcode == Some(op) {
                    if let Some(fd) = self.conn.pop_rx_fd() {
                        drop(fd);
                    }
                }
            }
            WlObjectKind::ZombieDmabufParams => {
                if op == ZWP_LINUX_BUFFER_PARAMS_EVT_CREATED {
                    let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
                    let bid = r.u32()?;
                    self.conn.queue(req_buffer_destroy(bid))?;
                }
            }
            WlObjectKind::SyncCallback => {
                if op == WL_CALLBACK_EVT_DONE && self.pending_syncs.remove(&obj) {
                    self.done_syncs.insert(obj);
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
                        if let Some(seat) = self.seat {
                            if seat.name == name {
                                self.on_seat_capabilities(seat.id, 0)?;
                                self.mark_zombie(seat.id);
                                self.seat = None;
                            }
                        }
                        if let Some(mgr) = self.cursor_shape_mgr {
                            if mgr.name == name {
                                self.destroy_cursor_shape_device()?;
                                self.conn.queue(req_cursor_shape_manager_destroy(mgr.id))?;
                                self.mark_zombie(mgr.id);
                                self.cursor_shape_mgr = None;
                                self.current_cursor = None;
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
            WlObjectKind::LinuxDmabuf => {
                let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
                match op {
                    ZWP_LINUX_DMABUF_EVT_FORMAT => {
                        let fourcc = r.u32()?;
                        self.dmabuf_caps.record_legacy_format(fourcc);
                    }
                    ZWP_LINUX_DMABUF_EVT_MODIFIER => {
                        let fourcc = r.u32()?;
                        let hi = r.u32()?;
                        let lo = r.u32()?;
                        let modifier = (u64::from(hi) << 32) | u64::from(lo);
                        self.dmabuf_caps.record_legacy_modifier(fourcc, modifier);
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
                            self.dmabuf_caps.load_format_table(&bytes);
                        }
                        drop(fd);
                    }
                    ZWP_LINUX_DMABUF_FEEDBACK_EVT_TRANCHE_FORMATS => {
                        let indices = r.array()?;
                        self.dmabuf_caps.apply_tranche_indices(&indices);
                    }
                    ZWP_LINUX_DMABUF_FEEDBACK_EVT_DONE => {
                        self.dmabuf_caps.commit_feedback_done();
                    }
                    _ => {}
                }
            }
            WlObjectKind::DmabufParams { win, cookie } => {
                let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
                match op {
                    ZWP_LINUX_BUFFER_PARAMS_EVT_CREATED => {
                        let bid = r.u32()?;
                        self.dmabuf_buffers_created = self.dmabuf_buffers_created.saturating_add(1);
                        self.conn.queue(req_dmabuf_params_destroy(obj))?;
                        self.mark_zombie(obj);
                        let mut matched = false;
                        if let Some(w) = self.windows.get_mut(&win) {
                            if let Some(slot) = w.slots.iter_mut().find(|s| s.cookie == cookie) {
                                if matches!(slot.import_state, BufferImportState::Pending { params_id } if params_id == obj)
                                {
                                    self.objects
                                        .insert(bid, WlObjectKind::Buffer { win, cookie });
                                    slot.import_state = BufferImportState::Ready(bid);
                                    matched = true;
                                }
                            }
                        }
                        if !matched {
                            self.conn.queue(req_buffer_destroy(bid))?;
                            self.mark_zombie(bid);
                        }
                    }
                    ZWP_LINUX_BUFFER_PARAMS_EVT_FAILED => {
                        self.dmabuf_buffers_failed = self.dmabuf_buffers_failed.saturating_add(1);
                        self.conn.queue(req_dmabuf_params_destroy(obj))?;
                        self.mark_zombie(obj);
                        if let Some(w) = self.windows.get_mut(&win) {
                            if let Some(slot) = w.slots.iter_mut().find(|s| s.cookie == cookie) {
                                if matches!(slot.import_state, BufferImportState::Pending { params_id } if params_id == obj)
                                {
                                    slot.import_state = BufferImportState::Failed;
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            WlObjectKind::Buffer { win, cookie } => {
                if op == WL_BUFFER_EVT_RELEASE {
                    if let Some(w) = self.windows.get_mut(&win) {
                        if let Some(slot) = w.slots.iter_mut().find(|s| s.cookie == cookie) {
                            slot.busy = false;
                        }
                        if w.vmm_native_awaiting_slot_release {
                            w.vmm_native_awaiting_slot_release = false;
                            w.vmm_native_dirty = true;
                        }
                    }
                }
            }
            WlObjectKind::XdgSurface(key) => {
                if op == XDG_SURFACE_EVT_CONFIGURE {
                    let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
                    let serial = r.u32()?;
                    self.conn.queue(req_xdg_surface_ack_configure(obj, serial))?;
                    let now_ms = monotonic_time_ms();
                    let mut poll_resize = false;
                    if let Some(w) = self.windows.get_mut(&key) {
                        let was_awaiting_configure =
                            w.state == WindowSurfaceState::AwaitingConfigure;
                        w.state = w.state.on_configure_acked();
                        if was_awaiting_configure {
                            w.vmm_native_dirty = true;
                        }
                        if let Some((cw, ch, is_resizing)) = w.pending_configure.take() {
                            if cw > 0 && ch > 0 {
                                w.interaction.on_configure((cw, ch), is_resizing, now_ms);
                                poll_resize = true;
                            }
                        }
                    }
                    if poll_resize {
                        self.poll_window_resize(key, now_ms);
                    }
                }
            }
            WlObjectKind::XdgToplevel(key) => {
                let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
                match op {
                    XDG_TOPLEVEL_EVT_CONFIGURE => {
                        let w = r.i32()?.max(0) as u32;
                        let h = r.i32()?.max(0) as u32;
                        let states = r.array()?;
                        let mut activated = false;
                        let mut suspended = false;
                        let mut resizing = false;
                        for chunk in states.chunks_exact(4) {
                            match u32::from_ne_bytes(chunk.try_into().unwrap()) {
                                XDG_TOPLEVEL_STATE_RESIZING => resizing = true,
                                XDG_TOPLEVEL_STATE_ACTIVATED => activated = true,
                                XDG_TOPLEVEL_STATE_SUSPENDED => suspended = true,
                                _ => {}
                            }
                        }
                        let mut emit_raise = false;
                        if let Some(win) = self.windows.get_mut(&key) {
                            if let WindowRole::Toplevel {
                                activated: ref mut prev_act,
                                suspended: ref mut prev_susp,
                                ..
                            } = win.role
                            {
                                if activated && !*prev_act {
                                    emit_raise = true;
                                }
                                *prev_act = activated;
                                *prev_susp = suspended;
                            }
                            if w > 0 && h > 0 {
                                win.pending_configure = Some((w, h, resizing));
                            }
                        }
                        if emit_raise {
                            self.actions.push(HostAction::Input {
                                vm_id: key.vm_id,
                                event: InputEventPayload::raise(key.wid, monotonic_time_ms()),
                            });
                        }
                    }
                    XDG_TOPLEVEL_EVT_CLOSE => {
                        self.actions.push(HostAction::WindowCloseRequested(key));
                        self.actions.push(HostAction::Input {
                            vm_id: key.vm_id,
                            event: InputEventPayload::close(key.wid, monotonic_time_ms()),
                        });
                    }
                    _ => {}
                }
            }
            WlObjectKind::XdgPopup(key) => {
                let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
                match op {
                    XDG_POPUP_EVT_CONFIGURE => {
                        let x = r.i32()?;
                        let y = r.i32()?;
                        let w = r.i32()?.max(0) as u32;
                        let h = r.i32()?.max(0) as u32;
                        if let Some(win) = self.windows.get_mut(&key) {
                            if let WindowRole::Popup {
                                ref mut rel_x,
                                ref mut rel_y,
                                ..
                            } = win.role
                            {
                                *rel_x = x;
                                *rel_y = y;
                            }
                            if w > 0 && h > 0 {
                                win.pending_configure = Some((w, h, false));
                            }
                        }
                    }
                    XDG_POPUP_EVT_POPUP_DONE => {
                        let esc_target_wid = self
                            .windows
                            .get(&key)
                            .and_then(SeamlessWindow::parent_key)
                            .map(|p| p.wid)
                            .unwrap_or(key.wid);
                        self.dismissed_popups.insert(key);
                        self.destroy_window(key)?;
                        self.actions.push(HostAction::PopupDismissed(key));
                        let ts = monotonic_time_ms();
                        self.actions.push(HostAction::Input {
                            vm_id: key.vm_id,
                            event: InputEventPayload::key(
                                esc_target_wid,
                                EVDEV_KEY_ESC,
                                true,
                                0,
                                self.mods_locked,
                                ts,
                            ),
                        });
                        self.actions.push(HostAction::Input {
                            vm_id: key.vm_id,
                            event: InputEventPayload::key(
                                esc_target_wid,
                                EVDEV_KEY_ESC,
                                false,
                                0,
                                self.mods_locked,
                                ts,
                            ),
                        });
                    }
                    _ => {}
                }
            }
            WlObjectKind::FractionalScale(key) => {
                if op == WP_FRACTIONAL_SCALE_EVT_PREFERRED_SCALE {
                    let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
                    let scale_120 = r.u32()?.clamp(30, 960);
                    let mut resize_ev = None;
                    if let Some(win) = self.windows.get_mut(&key) {
                        // Keep host_preferred_scale_120 strictly separate from guest_scale_120
                        // so host output scaling never distorts guest corner_radius_px() or
                        // scanout display crop math.
                        if win.host_preferred_scale_120 != Some(scale_120) {
                            win.host_preferred_scale_120 = Some(scale_120);
                            let bw = win.hit_region.body_rect.w.max(1) as u32;
                            let bh = win.hit_region.body_rect.h.max(1) as u32;
                            resize_ev = Some(InputEventPayload::resize(
                                key.wid,
                                bw,
                                bh,
                                scale_120,
                                monotonic_time_ms(),
                            ));
                        }
                    }
                    if let Some(ev) = resize_ev {
                        self.actions.push(HostAction::Input {
                            vm_id: key.vm_id,
                            event: ev,
                        });
                    }
                }
            }
            WlObjectKind::Seat => {
                if op == WL_SEAT_EVT_CAPABILITIES {
                    let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
                    let caps = r.u32()?;
                    self.on_seat_capabilities(obj, caps)?;
                }
            }
            WlObjectKind::Pointer => {
                self.handle_pointer_event(op, &msg.args)?;
            }
            WlObjectKind::Keyboard => {
                self.handle_keyboard_event(op, &msg.args)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn on_registry_global(&mut self, name: u32, iface: &str, version: u32) -> Result<(), String> {
        match iface {
            IFACE_WL_COMPOSITOR if self.compositor.is_none() => {
                let v = version.min(6);
                let id = self.alloc_obj(WlObjectKind::Compositor)?;
                self.conn
                    .queue(req_registry_bind(self.registry_id, name, iface, v, id))?;
                self.compositor = Some(GlobalBinding { name, id, version: v });
            }
            IFACE_WL_SUBCOMPOSITOR if self.subcompositor.is_none() => {
                let v = version.min(1);
                let id = self.alloc_obj(WlObjectKind::Subcompositor)?;
                self.conn
                    .queue(req_registry_bind(self.registry_id, name, iface, v, id))?;
                self.subcompositor = Some(GlobalBinding { name, id, version: v });
            }
            IFACE_WL_SHM if self.shm.is_none() => {
                let v = version.min(1);
                let id = self.alloc_obj(WlObjectKind::Shm)?;
                self.conn
                    .queue(req_registry_bind(self.registry_id, name, iface, v, id))?;
                self.shm = Some(GlobalBinding { name, id, version: v });
            }
            IFACE_WL_SEAT if self.seat.is_none() => {
                let v = version.min(8);
                let id = self.alloc_obj(WlObjectKind::Seat)?;
                self.conn
                    .queue(req_registry_bind(self.registry_id, name, iface, v, id))?;
                self.seat = Some(GlobalBinding { name, id, version: v });
            }
            IFACE_XDG_WM_BASE if self.xdg_wm_base.is_none() => {
                let v = version.min(6);
                let id = self.alloc_obj(WlObjectKind::XdgWmBase)?;
                self.conn
                    .queue(req_registry_bind(self.registry_id, name, iface, v, id))?;
                self.xdg_wm_base = Some(GlobalBinding { name, id, version: v });
            }
            IFACE_ZWP_LINUX_DMABUF_V1 if self.linux_dmabuf.is_none() => {
                let v = version.min(5);
                let id = self.alloc_obj(WlObjectKind::LinuxDmabuf)?;
                self.conn
                    .queue(req_registry_bind(self.registry_id, name, iface, v, id))?;
                self.linux_dmabuf = Some(GlobalBinding { name, id, version: v });
            }
            IFACE_WP_FRACTIONAL_SCALE_MANAGER_V1 if self.fractional_scale_mgr.is_none() => {
                let v = version.min(1);
                let id = self.alloc_obj(WlObjectKind::FractionalScaleMgr)?;
                self.conn
                    .queue(req_registry_bind(self.registry_id, name, iface, v, id))?;
                self.fractional_scale_mgr = Some(GlobalBinding { name, id, version: v });
            }
            IFACE_WP_VIEWPORTER if self.viewporter.is_none() => {
                let v = version.min(1);
                let id = self.alloc_obj(WlObjectKind::Viewporter)?;
                self.conn
                    .queue(req_registry_bind(self.registry_id, name, iface, v, id))?;
                self.viewporter = Some(GlobalBinding { name, id, version: v });
            }
            IFACE_WP_CURSOR_SHAPE_MANAGER_V1 if self.cursor_shape_mgr.is_none() => {
                let v = version.min(1);
                let id = self.alloc_obj(WlObjectKind::CursorShapeMgr)?;
                self.conn
                    .queue(req_registry_bind(self.registry_id, name, iface, v, id))?;
                self.cursor_shape_mgr = Some(GlobalBinding { name, id, version: v });
                self.current_cursor = None;
                if let Some(pid) = self.pointer_id {
                    self.ensure_cursor_shape_device(pid)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn ensure_cursor_shape_device(&mut self, pointer_id: u32) -> Result<(), String> {
        if self.cursor_shape_device_id.is_some() {
            return Ok(());
        }
        let Some(mgr) = self.cursor_shape_mgr else {
            return Ok(());
        };
        let dev_id = self.alloc_obj(WlObjectKind::CursorShapeDevice)?;
        self.conn.queue(req_cursor_shape_manager_get_pointer(
            mgr.id,
            dev_id,
            pointer_id,
        ))?;
        self.cursor_shape_device_id = Some(dev_id);
        Ok(())
    }

    fn destroy_cursor_shape_device(&mut self) -> Result<(), String> {
        if let Some(dev_id) = self.cursor_shape_device_id.take() {
            self.conn
                .queue(req_cursor_shape_device_destroy(dev_id))?;
            self.mark_zombie(dev_id);
        }
        Ok(())
    }

    fn desired_cursor_shape_for_hover(&self) -> u32 {
        let Some(key) = self.pointer_focus else {
            return WP_CURSOR_SHAPE_DEFAULT;
        };
        let Some(win) = self.windows.get(&key) else {
            return WP_CURSOR_SHAPE_DEFAULT;
        };
        if win.toplevel_id().is_none() {
            return WP_CURSOR_SHAPE_DEFAULT;
        }
        let (clip_x, clip_y) = win.committed_crop_origin_offset;
        match win.hit_region.classify_left_click(
            self.pointer_x + f64::from(clip_x),
            self.pointer_y + f64::from(clip_y),
        ) {
            HitAction::Resize(edges) => cursor_shape_for_resize_edges(edges),
            HitAction::Move | HitAction::ForwardToGuest => WP_CURSOR_SHAPE_DEFAULT,
        }
    }

    fn ensure_shm_cursor_slot(&mut self, kind: ShmCursorKind) -> Result<Option<(u32, u32)>, String> {
        let Some(compositor) = self.compositor else {
            return Ok(None);
        };
        let Some(shm) = self.shm else {
            return Ok(None);
        };

        let surf_id = match self.shm_cursor.surface_id {
            Some(id) => id,
            None => {
                let id = self.alloc_obj(WlObjectKind::CursorSurface)?;
                self.conn
                    .queue(req_compositor_create_surface(compositor.id, id))?;
                self.shm_cursor.surface_id = Some(id);
                id
            }
        };

        if let Some(slot) = self.shm_cursor.slots.get(&kind) {
            return Ok(Some((surf_id, slot.buffer_id)));
        }

        let Ok(mut buf) = ShmBuffer::alloc_ar24(CURSOR_DIM, CURSOR_DIM) else {
            return Ok(None);
        };
        let pixels = render_shm_cursor_ar24(kind);
        if buf.write_bgra_rows(&pixels, (CURSOR_DIM as usize) * 4).is_err() {
            return Ok(None);
        }
        let Ok(size_i32) = i32::try_from(buf.size_bytes) else {
            return Ok(None);
        };
        let pool_id = self.alloc_obj(WlObjectKind::ShmPool)?;
        self.conn
            .queue(req_shm_create_pool(shm.id, pool_id, buf.raw_fd(), size_i32))?;
        let buffer_id = self.alloc_obj(WlObjectKind::CursorBuffer)?;
        self.conn.queue(req_shm_pool_create_buffer(
            pool_id,
            buffer_id,
            0,
            CURSOR_DIM as i32,
            CURSOR_DIM as i32,
            buf.stride as i32,
            WL_SHM_FORMAT_ARGB8888,
        ))?;
        self.conn.queue(req_shm_pool_destroy(pool_id))?;
        self.mark_zombie(pool_id);
        self.shm_cursor.slots.insert(
            kind,
            ShmCursorSlot {
                _buf: buf,
                buffer_id,
            },
        );
        Ok(Some((surf_id, buffer_id)))
    }

    fn desired_cursor_for_hover(&self) -> CursorVisual {
        let shape = self.desired_cursor_shape_for_hover();
        if !self.vmm_input_mode {
            return CursorVisual::Shape(shape);
        }
        if shape != WP_CURSOR_SHAPE_DEFAULT {
            return CursorVisual::Shape(shape);
        }
        let Some(key) = self.pointer_focus else {
            return CursorVisual::Shape(WP_CURSOR_SHAPE_DEFAULT);
        };
        let Some(win) = self.windows.get(&key) else {
            return CursorVisual::Shape(WP_CURSOR_SHAPE_DEFAULT);
        };
        if win.vmm_native_occluded {
            return CursorVisual::Shape(WP_CURSOR_SHAPE_DEFAULT);
        }
        let (clip_x, clip_y) = win.committed_crop_origin_offset;
        let in_body = win.hit_region.body_rect.contains_f64(
            self.pointer_x + f64::from(clip_x),
            self.pointer_y + f64::from(clip_y),
        );
        if in_body {
            CursorVisual::Hidden
        } else {
            CursorVisual::Shape(WP_CURSOR_SHAPE_DEFAULT)
        }
    }

    fn park_guest_pointer_if_needed(&mut self) {
        if self.vmm_input_mode && !self.guest_cursor_parked {
            self.guest_cursor_parked = true;
            self.actions.push(HostAction::ParkGuestPointer);
        }
    }

    /// Updates hover cursor visual and, in `--vmm-input-ws` mode when showing any
    /// Linux cursor (resize edge or out-of-body margin on an unoccluded window),
    /// parks the guest pointer at `(0, 0)` and returns `true` so hover never
    /// creates a double cursor or bleeds into neighboring guest tiles.
    fn sync_hover_cursor_and_park(
        &mut self,
        enter_serial: u32,
        force_reapply: bool,
    ) -> Result<bool, String> {
        let visual = self.desired_cursor_for_hover();
        self.apply_cursor_visual(enter_serial, visual, force_reapply)?;
        if self.vmm_input_mode && !matches!(visual, CursorVisual::Hidden) {
            self.park_guest_pointer_if_needed();
            return Ok(true);
        }
        Ok(false)
    }

    fn apply_cursor_visual(
        &mut self,
        enter_serial: u32,
        visual: CursorVisual,
        force_reapply: bool,
    ) -> Result<(), String> {
        let shape = match visual {
            CursorVisual::Hidden => {
                if !force_reapply && self.current_cursor == Some(CursorVisual::Hidden) {
                    return Ok(());
                }
                if let Some(ptr_id) = self.pointer_id {
                    self.conn
                        .queue(req_pointer_set_cursor(ptr_id, enter_serial, 0, 0, 0))?;
                    self.current_cursor = Some(CursorVisual::Hidden);
                }
                return Ok(());
            }
            CursorVisual::Shape(s) => s,
        };

        if let Some(dev_id) = self.cursor_shape_device_id {
            if !force_reapply && self.current_cursor == Some(CursorVisual::Shape(shape)) {
                return Ok(());
            }
            self.conn
                .queue(req_cursor_shape_device_set_shape(dev_id, enter_serial, shape))?;
            self.current_cursor = Some(CursorVisual::Shape(shape));
            return Ok(());
        }

        let Some(ptr_id) = self.pointer_id else {
            return Ok(());
        };
        let kind = ShmCursorKind::from_wp_shape(shape);
        let prev_kind = match self.current_cursor {
            Some(CursorVisual::Shape(s)) => Some(ShmCursorKind::from_wp_shape(s)),
            _ => None,
        };
        if !force_reapply && prev_kind == Some(kind) {
            self.current_cursor = Some(CursorVisual::Shape(shape));
            return Ok(());
        }
        let was_hidden = self.current_cursor == Some(CursorVisual::Hidden);
        let Some((surf_id, buf_id)) = self.ensure_shm_cursor_slot(kind)? else {
            return Ok(());
        };
        let (hx, hy) = kind.hotspot();
        self.conn
            .queue(req_pointer_set_cursor(ptr_id, enter_serial, surf_id, hx, hy))?;
        if force_reapply || was_hidden || self.shm_cursor.last_attached != Some(kind) {
            let use_damage_buffer = self.compositor.is_some_and(|c| c.version >= 4);
            self.conn.queue(req_surface_attach(surf_id, buf_id, 0, 0))?;
            self.conn.queue(req_surface_damage(
                surf_id,
                use_damage_buffer,
                0,
                0,
                CURSOR_DIM as i32,
                CURSOR_DIM as i32,
            ))?;
            self.conn.queue(req_surface_commit(surf_id))?;
            self.shm_cursor.last_attached = Some(kind);
        }
        self.current_cursor = Some(CursorVisual::Shape(shape));
        Ok(())
    }

    fn guest_grab_body_coords(&self, grab: ActiveGuestGrab) -> (i32, i32) {
        let dx = (self.pointer_x - grab.anchor_surf_x).round() as i32;
        let dy = (self.pointer_y - grab.anchor_surf_y).round() as i32;
        let target_guest_x = grab.anchor_guest_x.saturating_add(dx);
        let target_guest_y = grab.anchor_guest_y.saturating_add(dy);
        let (cur_gx, cur_gy) = self
            .windows
            .get(&grab.key)
            .map(|w| (w.guest_x, w.guest_y))
            .unwrap_or((0, 0));
        (
            target_guest_x.saturating_sub(cur_gx),
            target_guest_y.saturating_sub(cur_gy),
        )
    }

    fn active_guest_grab(&self) -> Option<ActiveGuestGrab> {
        if let Some(&PointerButtonOwner::Guest(grab)) =
            self.pressed_buttons.get(&WL_POINTER_BTN_LEFT)
        {
            return Some(grab);
        }
        self.pressed_buttons.values().find_map(|owner| match *owner {
            PointerButtonOwner::Guest(grab) => Some(grab),
            PointerButtonOwner::Local | PointerButtonOwner::PendingMove { .. } => None,
        })
    }

    fn on_seat_capabilities(&mut self, seat_id: u32, caps: u32) -> Result<(), String> {
        let seat_ver = self.seat.map(|s| s.version).unwrap_or(1);
        let has_ptr = (caps & WL_SEAT_CAP_POINTER) != 0;
        if has_ptr && self.pointer_id.is_none() {
            let pid = self.alloc_obj(WlObjectKind::Pointer)?;
            self.conn.queue(req_seat_get_pointer(seat_id, pid))?;
            self.pointer_id = Some(pid);
            self.ensure_cursor_shape_device(pid)?;
        } else if !has_ptr {
            self.destroy_cursor_shape_device()?;
            if let Some(pid) = self.pointer_id.take() {
                if seat_ver >= 3 {
                    self.conn.queue(req_pointer_release(pid))?;
                }
                self.mark_zombie(pid);
            }
            self.pointer_focus = None;
            self.pointer_enter_serial = None;
            self.current_cursor = None;
            self.release_guest_buttons(None, true);
            self.park_guest_pointer_if_needed();
        }

        let has_kbd = (caps & WL_SEAT_CAP_KEYBOARD) != 0;
        if has_kbd && self.keyboard_id.is_none() {
            let kid = self.alloc_obj(WlObjectKind::Keyboard)?;
            self.conn.queue(req_seat_get_keyboard(seat_id, kid))?;
            self.keyboard_id = Some(kid);
        } else if !has_kbd {
            if let Some(kid) = self.keyboard_id.take() {
                if seat_ver >= 3 {
                    self.conn.queue(req_keyboard_release(kid))?;
                }
                self.mark_zombie(kid);
            }
            self.keyboard_focus = None;
        }
        Ok(())
    }

    fn body_relative_pointer(&self, key: WindowKey) -> (i32, i32) {
        let ((ox, oy), (clip_x, clip_y)) = self
            .windows
            .get(&key)
            .map(|w| {
                (
                    (w.hit_region.body_rect.x, w.hit_region.body_rect.y),
                    w.committed_crop_origin_offset,
                )
            })
            .unwrap_or(((0, 0), (0, 0)));
        (
            (self.pointer_x.round() as i32)
                .saturating_sub(ox)
                .saturating_add(clip_x),
            (self.pointer_y.round() as i32)
                .saturating_sub(oy)
                .saturating_add(clip_y),
        )
    }

    fn flush_pending_axis(&mut self) {
        if !self.pending_axis.dirty {
            return;
        }
        if let Some(key) = self.pointer_focus {
            let (dx, dy) = normalize_wayland_scroll(
                self.pending_axis.smooth_x,
                self.pending_axis.smooth_y,
                self.pending_axis.discrete_x,
                self.pending_axis.discrete_y,
                self.pending_axis.v120_x,
                self.pending_axis.v120_y,
            );
            if dx != 0 || dy != 0 {
                let (bx, by) = self.body_relative_pointer(key);
                self.guest_cursor_parked = false;
                self.actions.push(HostAction::Input {
                    vm_id: key.vm_id,
                    event: InputEventPayload::scroll(
                        key.wid,
                        bx,
                        by,
                        dx,
                        dy,
                        monotonic_time_ms(),
                    ),
                });
            }
        }
        self.pending_axis = PendingAxis::default();
    }

    fn handle_pointer_event(&mut self, op: u16, args: &[u8]) -> Result<(), String> {
        let mut r = WlMsgReader::new(args, self.conn.rx_fds_mut());
        let seat_has_frame = self.seat.map(|s| s.version >= 5).unwrap_or(true);
        match op {
            WL_POINTER_EVT_ENTER => {
                let serial = r.u32()?;
                let surface_id = r.u32()?;
                let sx = wl_fixed_to_f64(r.fixed_raw()?);
                let sy = wl_fixed_to_f64(r.fixed_raw()?);
                self.pointer_x = sx;
                self.pointer_y = sy;
                self.current_cursor = None;
                // A fresh wl_pointer.enter implies no active implicit grab of ours; clear
                // any stale Local/PendingMove entries and release any stuck Guest buttons.
                self.release_guest_buttons(None, true);
                self.pointer_focus = match self.objects.get(&surface_id).copied() {
                    Some(WlObjectKind::Surface(k)) => Some(k),
                    _ => None,
                };
                if let Some(key) = self.pointer_focus {
                    self.pointer_enter_serial = Some(serial);
                    if !self.sync_hover_cursor_and_park(serial, true)? {
                        let (bx, by) = self.body_relative_pointer(key);
                        self.guest_cursor_parked = false;
                        self.actions.push(HostAction::Input {
                            vm_id: key.vm_id,
                            event: InputEventPayload::ptr_move(
                                key.wid,
                                bx,
                                by,
                                monotonic_time_ms(),
                            ),
                        });
                    }
                } else {
                    self.pointer_enter_serial = None;
                }
            }
            WL_POINTER_EVT_LEAVE => {
                let _serial = r.u32()?;
                let surface_id = r.u32()?;
                let left_key = match self.objects.get(&surface_id).copied() {
                    Some(WlObjectKind::Surface(k)) => Some(k),
                    _ => self.pointer_focus,
                };
                self.pointer_focus = None;
                self.pointer_enter_serial = None;
                self.current_cursor = None;
                self.pending_axis = PendingAxis::default();
                // Cancel any interrupted guest drag when compositor steals pointer focus
                // and clear local/pending move or resize grab ownership.
                self.release_guest_buttons(left_key, true);
                self.park_guest_pointer_if_needed();
            }
            WL_POINTER_EVT_MOTION => {
                let time = r.u32()?;
                let sx = wl_fixed_to_f64(r.fixed_raw()?);
                let sy = wl_fixed_to_f64(r.fixed_raw()?);
                self.pointer_x = sx;
                self.pointer_y = sy;

                // Promote deferred titlebar drag to compositor xdg_toplevel.move once
                // motion reaches >= 5 logical px while BTN_LEFT is held.
                if let Some(&PointerButtonOwner::PendingMove {
                    key,
                    serial,
                    press_surf_x,
                    press_surf_y,
                    ..
                }) = self.pressed_buttons.get(&WL_POINTER_BTN_LEFT)
                {
                    let dx = sx - press_surf_x;
                    let dy = sy - press_surf_y;
                    if dx * dx + dy * dy >= DRAG_MOVE_THRESHOLD_PX * DRAG_MOVE_THRESHOLD_PX {
                        let live_tl = self
                            .windows
                            .get(&key)
                            .and_then(SeamlessWindow::toplevel_id);
                        if let (Some(seat), Some(toplevel_id)) = (self.seat, live_tl) {
                            if let Some(enter_serial) = self.pointer_enter_serial {
                                self.apply_cursor_visual(
                                    enter_serial,
                                    CursorVisual::Shape(WP_CURSOR_SHAPE_DEFAULT),
                                    false,
                                )?;
                            }
                            self.park_guest_pointer_if_needed();
                            self.local_moves_triggered =
                                self.local_moves_triggered.saturating_add(1);
                            self.pressed_buttons
                                .insert(WL_POINTER_BTN_LEFT, PointerButtonOwner::Local);
                            self.conn.queue(req_xdg_toplevel_move(
                                toplevel_id,
                                seat.id,
                                serial,
                            ))?;
                        } else {
                            self.pressed_buttons.remove(&WL_POINTER_BTN_LEFT);
                        }
                    }
                    return Ok(());
                }

                // Never forward PTR_MOVE to macOS while a local compositor grab owns a button.
                if self.pressed_buttons.values().any(|o| {
                    matches!(
                        o,
                        PointerButtonOwner::Local | PointerButtonOwner::PendingMove { .. }
                    )
                }) {
                    return Ok(());
                }

                if let Some(grab) = self.active_guest_grab() {
                    let (bx, by) = self.guest_grab_body_coords(grab);
                    self.guest_cursor_parked = false;
                    self.actions.push(HostAction::Input {
                        vm_id: grab.key.vm_id,
                        event: InputEventPayload::ptr_move(grab.key.wid, bx, by, u64::from(time)),
                    });
                } else if let Some(key) = self.pointer_focus {
                    // Keep cursor visual steady while any guest drag is active so dragging
                    // a text selection across a border does not flicker to a resize arrow.
                    if self.pressed_buttons.is_empty() {
                        if let Some(enter_serial) = self.pointer_enter_serial {
                            if self.sync_hover_cursor_and_park(enter_serial, false)? {
                                return Ok(());
                            }
                        }
                    }
                    let (bx, by) = self.body_relative_pointer(key);
                    self.guest_cursor_parked = false;
                    self.actions.push(HostAction::Input {
                        vm_id: key.vm_id,
                        event: InputEventPayload::ptr_move(key.wid, bx, by, u64::from(time)),
                    });
                }
            }
            WL_POINTER_EVT_BUTTON => {
                let serial = r.u32()?;
                let time = r.u32()?;
                let button = r.u32()?;
                let state = r.u32()?;
                let pressed = state == WL_POINTER_BTN_PRESSED;
                if pressed {
                    self.last_implicit_grab_serial = serial;
                    let Some(key) = self.pointer_focus else {
                        return Ok(());
                    };

                    // Local < 0.01 ms titlebar drag & edge resize hit-test on BTN_LEFT press.
                    if button == WL_POINTER_BTN_LEFT {
                        let local_action = self.windows.get(&key).and_then(|win| {
                            let toplevel_id = win.toplevel_id()?;
                            let (clip_x, clip_y) = win.committed_crop_origin_offset;
                            let surf_x = self.pointer_x + f64::from(clip_x);
                            let surf_y = self.pointer_y + f64::from(clip_y);
                            let mut action = win.hit_region.classify_left_click(surf_x, surf_y);
                            // In zero-AX mode, treat the fallback top-left traffic-lights zone
                            // inside drag_rects as a deferred-move candidate too so gaps between
                            // traffic lights never leak a drag into macOS while < 5 px clicks
                            // still replay cleanly onto traffic-light buttons (and real AX
                            // exclude_rects outside the traffic-lights zone still forward).
                            if self.hid_edge_resize
                                && action == HitAction::ForwardToGuest
                                && win.hit_region.in_drag_rect(surf_x, surf_y)
                                && win.hit_region.in_traffic_lights_zone(surf_x, surf_y)
                            {
                                action = HitAction::Move;
                            }
                            Some((toplevel_id, action))
                        });
                        if let (Some(seat), Some((toplevel_id, action))) = (self.seat, local_action)
                        {
                            match action {
                                HitAction::Resize(edges) if self.hid_edge_resize => {
                                    // Zero-AX mode: snap press onto the exact RIGHT/BOTTOM macOS
                                    // window edge so WindowServer drives native 60 FPS resize
                                    // while Wayland's top-left anchor stays stationary.
                                    let (raw_bx, raw_by) = self.body_relative_pointer(key);
                                    let (bw, bh, gx, gy) = self
                                        .windows
                                        .get(&key)
                                        .map(|w| {
                                            (
                                                w.hit_region.body_rect.w.max(1),
                                                w.hit_region.body_rect.h.max(1),
                                                w.guest_x,
                                                w.guest_y,
                                            )
                                        })
                                        .unwrap_or((1, 1, 0, 0));
                                    let mut snap_bx = raw_bx.clamp(0, bw - 1);
                                    let mut snap_by = raw_by.clamp(0, bh - 1);
                                    if (edges & XDG_RESIZE_EDGE_LEFT) != 0 {
                                        snap_bx = 0;
                                    } else if (edges & XDG_RESIZE_EDGE_RIGHT) != 0 {
                                        snap_bx = bw - 1;
                                    }
                                    if (edges & XDG_RESIZE_EDGE_TOP) != 0 {
                                        snap_by = 0;
                                    } else if (edges & XDG_RESIZE_EDGE_BOTTOM) != 0 {
                                        snap_by = bh - 1;
                                    }
                                    let grab = ActiveGuestGrab {
                                        key,
                                        anchor_surf_x: self.pointer_x,
                                        anchor_surf_y: self.pointer_y,
                                        anchor_guest_x: gx.saturating_add(snap_bx),
                                        anchor_guest_y: gy.saturating_add(snap_by),
                                    };
                                    self.pressed_buttons
                                        .insert(button, PointerButtonOwner::Guest(grab));
                                    self.guest_cursor_parked = false;
                                    self.actions.push(HostAction::Input {
                                        vm_id: key.vm_id,
                                        event: InputEventPayload::ptr_move(
                                            key.wid,
                                            snap_bx,
                                            snap_by,
                                            u64::from(time),
                                        ),
                                    });
                                    self.actions.push(HostAction::Input {
                                        vm_id: key.vm_id,
                                        event: InputEventPayload::ptr_btn(
                                            key.wid,
                                            snap_bx,
                                            snap_by,
                                            button,
                                            true,
                                            u64::from(time),
                                        ),
                                    });
                                    return Ok(());
                                }
                                HitAction::Resize(edges) => {
                                    self.local_resizes_triggered =
                                        self.local_resizes_triggered.saturating_add(1);
                                    self.pressed_buttons
                                        .insert(button, PointerButtonOwner::Local);
                                    self.conn.queue(req_xdg_toplevel_resize(
                                        toplevel_id,
                                        seat.id,
                                        serial,
                                        edges,
                                    ))?;
                                    return Ok(());
                                }
                                HitAction::Move => {
                                    let (press_bx, press_by) = self.body_relative_pointer(key);
                                    self.pressed_buttons.insert(
                                        button,
                                        PointerButtonOwner::PendingMove {
                                            key,
                                            serial,
                                            press_surf_x: self.pointer_x,
                                            press_surf_y: self.pointer_y,
                                            press_bx,
                                            press_by,
                                            press_time: time,
                                        },
                                    );
                                    return Ok(());
                                }
                                HitAction::ForwardToGuest => {}
                            }
                        }
                    }

                    let (bx, by) = self.body_relative_pointer(key);
                    let (gx, gy) = self
                        .windows
                        .get(&key)
                        .map(|w| (w.guest_x, w.guest_y))
                        .unwrap_or((0, 0));
                    let grab = ActiveGuestGrab {
                        key,
                        anchor_surf_x: self.pointer_x,
                        anchor_surf_y: self.pointer_y,
                        anchor_guest_x: gx.saturating_add(bx),
                        anchor_guest_y: gy.saturating_add(by),
                    };
                    self.pressed_buttons
                        .insert(button, PointerButtonOwner::Guest(grab));
                    self.guest_cursor_parked = false;
                    self.actions.push(HostAction::Input {
                        vm_id: key.vm_id,
                        event: InputEventPayload::ptr_btn(
                            key.wid,
                            bx,
                            by,
                            button,
                            true,
                            u64::from(time),
                        ),
                    });
                } else {
                    // Match release strictly against press ownership so a rejected local
                    // move/resize grab never leaks an orphan BTN_LEFT release to the guest.
                    match self.pressed_buttons.remove(&button) {
                        Some(PointerButtonOwner::Local) | None => return Ok(()),
                        Some(PointerButtonOwner::PendingMove {
                            key,
                            press_bx,
                            press_by,
                            press_time,
                            ..
                        }) => {
                            if self.windows.contains_key(&key) {
                                self.guest_cursor_parked = false;
                                self.actions.push(HostAction::Input {
                                    vm_id: key.vm_id,
                                    event: InputEventPayload::ptr_move(
                                        key.wid,
                                        press_bx,
                                        press_by,
                                        u64::from(press_time),
                                    ),
                                });
                                self.actions.push(HostAction::Input {
                                    vm_id: key.vm_id,
                                    event: InputEventPayload::ptr_btn(
                                        key.wid,
                                        press_bx,
                                        press_by,
                                        button,
                                        true,
                                        u64::from(press_time),
                                    ),
                                });
                                self.actions.push(HostAction::Input {
                                    vm_id: key.vm_id,
                                    event: InputEventPayload::ptr_btn(
                                        key.wid,
                                        press_bx,
                                        press_by,
                                        button,
                                        false,
                                        u64::from(time),
                                    ),
                                });
                            }
                            if self.pressed_buttons.is_empty() {
                                if let Some(enter_serial) = self.pointer_enter_serial {
                                    let _ = self.sync_hover_cursor_and_park(enter_serial, false)?;
                                }
                            }
                        }
                        Some(PointerButtonOwner::Guest(grab)) => {
                            let (bx, by) = self.guest_grab_body_coords(grab);
                            self.guest_cursor_parked = false;
                            self.actions.push(HostAction::Input {
                                vm_id: grab.key.vm_id,
                                event: InputEventPayload::ptr_btn(
                                    grab.key.wid,
                                    bx,
                                    by,
                                    button,
                                    false,
                                    u64::from(time),
                                ),
                            });
                            if self.pressed_buttons.is_empty() {
                                if let Some(enter_serial) = self.pointer_enter_serial {
                                    let _ = self.sync_hover_cursor_and_park(enter_serial, false)?;
                                }
                            }
                        }
                    }
                }
            }
            WL_POINTER_EVT_AXIS => {
                let _time = r.u32()?;
                let axis = r.u32()?;
                let val = wl_fixed_to_f64(r.fixed_raw()?);
                if axis == WL_POINTER_AXIS_HORIZONTAL {
                    self.pending_axis.smooth_x += val;
                } else if axis == WL_POINTER_AXIS_VERTICAL {
                    self.pending_axis.smooth_y += val;
                }
                self.pending_axis.dirty = true;
                if !seat_has_frame {
                    self.flush_pending_axis();
                }
            }
            WL_POINTER_EVT_AXIS_DISCRETE => {
                let axis = r.u32()?;
                let steps = r.i32()?;
                if axis == WL_POINTER_AXIS_HORIZONTAL {
                    self.pending_axis.discrete_x =
                        self.pending_axis.discrete_x.saturating_add(steps);
                } else if axis == WL_POINTER_AXIS_VERTICAL {
                    self.pending_axis.discrete_y =
                        self.pending_axis.discrete_y.saturating_add(steps);
                }
                self.pending_axis.dirty = true;
                if !seat_has_frame {
                    self.flush_pending_axis();
                }
            }
            WL_POINTER_EVT_AXIS_VALUE120 => {
                let axis = r.u32()?;
                let val120 = r.i32()?;
                if axis == WL_POINTER_AXIS_HORIZONTAL {
                    self.pending_axis.v120_x = self.pending_axis.v120_x.saturating_add(val120);
                } else if axis == WL_POINTER_AXIS_VERTICAL {
                    self.pending_axis.v120_y = self.pending_axis.v120_y.saturating_add(val120);
                }
                self.pending_axis.dirty = true;
                if !seat_has_frame {
                    self.flush_pending_axis();
                }
            }
            WL_POINTER_EVT_FRAME => {
                self.flush_pending_axis();
            }
            _ => {}
        }
        Ok(())
    }

    fn handle_keyboard_event(&mut self, op: u16, args: &[u8]) -> Result<(), String> {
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
                let surface_id = r.u32()?;
                let keys = r.array()?;
                self.keyboard_focus = match self.objects.get(&surface_id).copied() {
                    Some(WlObjectKind::Surface(k)) => Some(k),
                    _ => None,
                };
                if let Some(key) = self.keyboard_focus {
                    for chunk in keys.chunks_exact(4) {
                        let kc = u32::from_ne_bytes(chunk.try_into().unwrap());
                        if !self.pressed_keys.contains(&(key, kc)) {
                            self.pressed_keys.push((key, kc));
                        }
                    }
                    self.actions.push(HostAction::Input {
                        vm_id: key.vm_id,
                        event: InputEventPayload::focus(key.wid, true, monotonic_time_ms()),
                    });
                }
            }
            WL_KEYBOARD_EVT_LEAVE => {
                let _serial = r.u32()?;
                let _surface_id = r.u32()?;
                if let Some(prev) = self.keyboard_focus.take() {
                    let ts = monotonic_time_ms();
                    // Synthesize key-up releases for any held keys/modifiers before FOCUS(0).
                    let held: Vec<u32> = self
                        .pressed_keys
                        .iter()
                        .filter(|(k, _)| *k == prev)
                        .map(|(_, kc)| *kc)
                        .collect();
                    self.pressed_keys.retain(|(k, _)| *k != prev);
                    self.mods_depressed = 0;
                    for kc in held {
                        self.actions.push(HostAction::Input {
                            vm_id: prev.vm_id,
                            event: InputEventPayload::key(
                                prev.wid,
                                kc,
                                false,
                                0,
                                self.mods_locked,
                                ts,
                            ),
                        });
                    }
                    self.actions.push(HostAction::Input {
                        vm_id: prev.vm_id,
                        event: InputEventPayload::focus(prev.wid, false, ts),
                    });
                }
            }
            WL_KEYBOARD_EVT_KEY => {
                let serial = r.u32()?;
                let time = r.u32()?;
                let keycode = r.u32()?;
                let state = r.u32()?;
                let pressed = state != 0;
                if pressed {
                    self.last_implicit_grab_serial = serial;
                }
                if let Some(win_key) = self.keyboard_focus {
                    if pressed {
                        if !self.pressed_keys.contains(&(win_key, keycode)) {
                            self.pressed_keys.push((win_key, keycode));
                        }
                    } else {
                        self.pressed_keys
                            .retain(|&(k, kc)| !(k == win_key && kc == keycode));
                        // Handle Wayland key(up)-before-modifiers ordering so a released
                        // modifier bit is cleared before forwarding the key-up event.
                        self.mods_depressed = clear_xkb_mod_for_evdev(self.mods_depressed, keycode);
                    }
                    self.actions.push(HostAction::Input {
                        vm_id: win_key.vm_id,
                        event: InputEventPayload::key(
                            win_key.wid,
                            keycode,
                            pressed,
                            self.mods_depressed,
                            self.mods_locked,
                            u64::from(time),
                        ),
                    });
                }
            }
            WL_KEYBOARD_EVT_MODIFIERS => {
                let _serial = r.u32()?;
                self.mods_depressed = r.u32()?;
                self.mods_latched = r.u32()?;
                self.mods_locked = r.u32()?;
                let _group = r.u32()?;
            }
            _ => {}
        }
        Ok(())
    }
}

/// Creates an `OwnedFd` pair for local Wayland wire tests.
#[cfg(test)]
pub fn test_socketpair() -> Result<(OwnedFd, OwnedFd), String> {
    use std::os::unix::io::FromRawFd;
    let mut fds = [-1 as RawFd; 2];
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) };
    if rc != 0 {
        return Err(format!(
            "socketpair failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}
