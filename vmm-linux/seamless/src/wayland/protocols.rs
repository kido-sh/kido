//! Wayland core, `xdg-shell` (toplevel + popup + positioner), `linux-dmabuf-v1`,
//! `fractional-scale-v1`, and `viewporter` protocol opcodes and builders.

use std::os::unix::io::RawFd;

use super::wire::{WlMsgBuilder, WL_DISPLAY_ID};

// Interface names advertised via wl_registry.global.
pub const IFACE_WL_COMPOSITOR: &str = "wl_compositor";
pub const IFACE_WL_SUBCOMPOSITOR: &str = "wl_subcompositor";
pub const IFACE_WL_SHM: &str = "wl_shm";
pub const IFACE_WL_SEAT: &str = "wl_seat";
pub const IFACE_XDG_WM_BASE: &str = "xdg_wm_base";
pub const IFACE_ZWP_LINUX_DMABUF_V1: &str = "zwp_linux_dmabuf_v1";
pub const IFACE_WP_FRACTIONAL_SCALE_MANAGER_V1: &str = "wp_fractional_scale_manager_v1";
pub const IFACE_WP_VIEWPORTER: &str = "wp_viewporter";
pub const IFACE_WP_CURSOR_SHAPE_MANAGER_V1: &str = "wp_cursor_shape_manager_v1";

// wl_shm formats (wayland.xml).
pub const WL_SHM_FORMAT_ARGB8888: u32 = 0;
pub const WL_SHM_FORMAT_XRGB8888: u32 = 1;

// wl_display opcodes.
pub const WL_DISPLAY_REQ_SYNC: u16 = 0;
pub const WL_DISPLAY_REQ_GET_REGISTRY: u16 = 1;
pub const WL_DISPLAY_EVT_ERROR: u16 = 0;
pub const WL_DISPLAY_EVT_DELETE_ID: u16 = 1;

// wl_registry opcodes.
pub const WL_REGISTRY_REQ_BIND: u16 = 0;
pub const WL_REGISTRY_EVT_GLOBAL: u16 = 0;
pub const WL_REGISTRY_EVT_GLOBAL_REMOVE: u16 = 1;

// wl_callback opcodes.
pub const WL_CALLBACK_EVT_DONE: u16 = 0;

// wl_compositor opcodes.
pub const WL_COMPOSITOR_REQ_CREATE_SURFACE: u16 = 0;
pub const WL_COMPOSITOR_REQ_CREATE_REGION: u16 = 1;

// wl_subcompositor / wl_subsurface opcodes.
pub const WL_SUBCOMPOSITOR_REQ_GET_SUBSURFACE: u16 = 1;
pub const WL_SUBSURFACE_REQ_DESTROY: u16 = 0;
pub const WL_SUBSURFACE_REQ_SET_POSITION: u16 = 1;
pub const WL_SUBSURFACE_REQ_SET_DESYNC: u16 = 5;

// wl_shm / wl_shm_pool / wl_buffer opcodes.
pub const WL_SHM_REQ_CREATE_POOL: u16 = 0;
pub const WL_SHM_EVT_FORMAT: u16 = 0;
pub const WL_SHM_POOL_REQ_CREATE_BUFFER: u16 = 0;
pub const WL_SHM_POOL_REQ_DESTROY: u16 = 1;
pub const WL_BUFFER_REQ_DESTROY: u16 = 0;
pub const WL_BUFFER_EVT_RELEASE: u16 = 0;

// wl_surface opcodes.
pub const WL_SURFACE_REQ_DESTROY: u16 = 0;
pub const WL_SURFACE_REQ_ATTACH: u16 = 1;
pub const WL_SURFACE_REQ_DAMAGE: u16 = 2;
pub const WL_SURFACE_REQ_FRAME: u16 = 3;
pub const WL_SURFACE_REQ_SET_OPAQUE_REGION: u16 = 4;
pub const WL_SURFACE_REQ_SET_INPUT_REGION: u16 = 5;
pub const WL_SURFACE_REQ_COMMIT: u16 = 6;
pub const WL_SURFACE_REQ_SET_BUFFER_SCALE: u16 = 8;
pub const WL_SURFACE_REQ_DAMAGE_BUFFER: u16 = 9;

// wl_region opcodes.
pub const WL_REGION_REQ_DESTROY: u16 = 0;
pub const WL_REGION_REQ_ADD: u16 = 1;

// wl_seat opcodes and capability masks.
pub const WL_SEAT_REQ_GET_POINTER: u16 = 0;
pub const WL_SEAT_REQ_GET_KEYBOARD: u16 = 1;
pub const WL_SEAT_EVT_CAPABILITIES: u16 = 0;
pub const WL_SEAT_CAP_POINTER: u32 = 1 << 0;
pub const WL_SEAT_CAP_KEYBOARD: u32 = 1 << 1;

// wl_pointer opcodes.
pub const WL_POINTER_REQ_SET_CURSOR: u16 = 0;
pub const WL_POINTER_REQ_RELEASE: u16 = 1;
pub const WL_POINTER_EVT_ENTER: u16 = 0;
pub const WL_POINTER_EVT_LEAVE: u16 = 1;
pub const WL_POINTER_EVT_MOTION: u16 = 2;
pub const WL_POINTER_EVT_BUTTON: u16 = 3;
pub const WL_POINTER_EVT_AXIS: u16 = 4;
pub const WL_POINTER_EVT_FRAME: u16 = 5;
pub const WL_POINTER_EVT_AXIS_DISCRETE: u16 = 8;
pub const WL_POINTER_EVT_AXIS_VALUE120: u16 = 9;
pub const WL_POINTER_AXIS_VERTICAL: u32 = 0;
pub const WL_POINTER_AXIS_HORIZONTAL: u32 = 1;
pub const WL_POINTER_BTN_LEFT: u32 = 0x110;
pub const WL_POINTER_BTN_PRESSED: u32 = 1;

// wl_keyboard opcodes.
pub const WL_KEYBOARD_REQ_RELEASE: u16 = 0;
pub const WL_KEYBOARD_EVT_KEYMAP: u16 = 0;
pub const WL_KEYBOARD_EVT_ENTER: u16 = 1;
pub const WL_KEYBOARD_EVT_LEAVE: u16 = 2;
pub const WL_KEYBOARD_EVT_KEY: u16 = 3;
pub const WL_KEYBOARD_EVT_MODIFIERS: u16 = 4;

// xdg_wm_base opcodes.
pub const XDG_WM_BASE_REQ_DESTROY: u16 = 0;
pub const XDG_WM_BASE_REQ_CREATE_POSITIONER: u16 = 1;
pub const XDG_WM_BASE_REQ_GET_XDG_SURFACE: u16 = 2;
pub const XDG_WM_BASE_REQ_PONG: u16 = 3;
pub const XDG_WM_BASE_EVT_PING: u16 = 0;

// xdg_positioner opcodes and anchor/gravity/constraint flags.
pub const XDG_POSITIONER_REQ_DESTROY: u16 = 0;
pub const XDG_POSITIONER_REQ_SET_SIZE: u16 = 1;
pub const XDG_POSITIONER_REQ_SET_ANCHOR_RECT: u16 = 2;
pub const XDG_POSITIONER_REQ_SET_ANCHOR: u16 = 3;
pub const XDG_POSITIONER_REQ_SET_GRAVITY: u16 = 4;
pub const XDG_POSITIONER_REQ_SET_CONSTRAINT_ADJUSTMENT: u16 = 5;
pub const XDG_POSITIONER_REQ_SET_OFFSET: u16 = 6;

pub const XDG_ANCHOR_TOP_LEFT: u32 = 5;
pub const XDG_GRAVITY_BOTTOM_RIGHT: u32 = 8;
pub const XDG_CONSTRAINT_SLIDE_X: u32 = 1;
pub const XDG_CONSTRAINT_SLIDE_Y: u32 = 2;
pub const XDG_CONSTRAINT_FLIP_X: u32 = 4;
pub const XDG_CONSTRAINT_FLIP_Y: u32 = 8;

// xdg_surface opcodes.
pub const XDG_SURFACE_REQ_DESTROY: u16 = 0;
pub const XDG_SURFACE_REQ_GET_TOPLEVEL: u16 = 1;
pub const XDG_SURFACE_REQ_GET_POPUP: u16 = 2;
pub const XDG_SURFACE_REQ_SET_WINDOW_GEOMETRY: u16 = 3;
pub const XDG_SURFACE_REQ_ACK_CONFIGURE: u16 = 4;
pub const XDG_SURFACE_EVT_CONFIGURE: u16 = 0;

// xdg_toplevel opcodes and state constants.
pub const XDG_TOPLEVEL_REQ_DESTROY: u16 = 0;
pub const XDG_TOPLEVEL_REQ_SET_PARENT: u16 = 1;
pub const XDG_TOPLEVEL_REQ_SET_TITLE: u16 = 2;
pub const XDG_TOPLEVEL_REQ_SET_APP_ID: u16 = 3;
pub const XDG_TOPLEVEL_REQ_MOVE: u16 = 5;
pub const XDG_TOPLEVEL_REQ_RESIZE: u16 = 6;
pub const XDG_TOPLEVEL_REQ_SET_MAX_SIZE: u16 = 7;
pub const XDG_TOPLEVEL_REQ_SET_MIN_SIZE: u16 = 8;
pub const XDG_TOPLEVEL_EVT_CONFIGURE: u16 = 0;
pub const XDG_TOPLEVEL_EVT_CLOSE: u16 = 1;
pub const XDG_TOPLEVEL_STATE_RESIZING: u32 = 3;
pub const XDG_TOPLEVEL_STATE_ACTIVATED: u32 = 4;
pub const XDG_TOPLEVEL_STATE_SUSPENDED: u32 = 9;

// xdg_popup opcodes.
pub const XDG_POPUP_REQ_DESTROY: u16 = 0;
pub const XDG_POPUP_REQ_GRAB: u16 = 1;
pub const XDG_POPUP_EVT_CONFIGURE: u16 = 0;
pub const XDG_POPUP_EVT_POPUP_DONE: u16 = 1;

// zwp_linux_dmabuf_v1 / params / feedback opcodes.
pub const ZWP_LINUX_DMABUF_REQ_CREATE_PARAMS: u16 = 1;
pub const ZWP_LINUX_DMABUF_REQ_GET_DEFAULT_FEEDBACK: u16 = 2;
pub const ZWP_LINUX_DMABUF_EVT_FORMAT: u16 = 0;
pub const ZWP_LINUX_DMABUF_EVT_MODIFIER: u16 = 1;

pub const ZWP_LINUX_BUFFER_PARAMS_REQ_DESTROY: u16 = 0;
pub const ZWP_LINUX_BUFFER_PARAMS_REQ_ADD: u16 = 1;
pub const ZWP_LINUX_BUFFER_PARAMS_REQ_CREATE: u16 = 2;
pub const ZWP_LINUX_BUFFER_PARAMS_EVT_CREATED: u16 = 0;
pub const ZWP_LINUX_BUFFER_PARAMS_EVT_FAILED: u16 = 1;

pub const ZWP_LINUX_DMABUF_FEEDBACK_REQ_DESTROY: u16 = 0;
pub const ZWP_LINUX_DMABUF_FEEDBACK_EVT_DONE: u16 = 0;
pub const ZWP_LINUX_DMABUF_FEEDBACK_EVT_FORMAT_TABLE: u16 = 1;
pub const ZWP_LINUX_DMABUF_FEEDBACK_EVT_TRANCHE_FORMATS: u16 = 5;

// wp_fractional_scale_manager_v1 / wp_fractional_scale_v1.
pub const WP_FRACTIONAL_SCALE_MANAGER_REQ_GET: u16 = 1;
pub const WP_FRACTIONAL_SCALE_REQ_DESTROY: u16 = 0;
pub const WP_FRACTIONAL_SCALE_EVT_PREFERRED_SCALE: u16 = 0;

// wp_viewporter / wp_viewport.
pub const WP_VIEWPORTER_REQ_GET_VIEWPORT: u16 = 1;
pub const WP_VIEWPORT_REQ_DESTROY: u16 = 0;
pub const WP_VIEWPORT_REQ_SET_SOURCE: u16 = 1;
pub const WP_VIEWPORT_REQ_SET_DESTINATION: u16 = 2;

// wp_cursor_shape_manager_v1 / wp_cursor_shape_device_v1 (cursor-shape-v1.xml).
pub const WP_CURSOR_SHAPE_MANAGER_REQ_DESTROY: u16 = 0;
pub const WP_CURSOR_SHAPE_MANAGER_REQ_GET_POINTER: u16 = 1;
pub const WP_CURSOR_SHAPE_DEVICE_REQ_DESTROY: u16 = 0;
pub const WP_CURSOR_SHAPE_DEVICE_REQ_SET_SHAPE: u16 = 1;

// Official wp_cursor_shape_device_v1.shape enum values from cursor-shape-v1.xml.
pub const WP_CURSOR_SHAPE_DEFAULT: u32 = 1;
pub const WP_CURSOR_SHAPE_E_RESIZE: u32 = 18;
pub const WP_CURSOR_SHAPE_N_RESIZE: u32 = 19;
pub const WP_CURSOR_SHAPE_NE_RESIZE: u32 = 20;
pub const WP_CURSOR_SHAPE_NW_RESIZE: u32 = 21;
pub const WP_CURSOR_SHAPE_S_RESIZE: u32 = 22;
pub const WP_CURSOR_SHAPE_SE_RESIZE: u32 = 23;
pub const WP_CURSOR_SHAPE_SW_RESIZE: u32 = 24;
pub const WP_CURSOR_SHAPE_W_RESIZE: u32 = 25;

// Request builders.

pub fn req_display_sync(callback_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(WL_DISPLAY_ID, WL_DISPLAY_REQ_SYNC).u32(callback_id)
}

pub fn req_display_get_registry(registry_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(WL_DISPLAY_ID, WL_DISPLAY_REQ_GET_REGISTRY).u32(registry_id)
}

pub fn req_registry_bind(
    registry_id: u32,
    global_name: u32,
    interface: &str,
    version: u32,
    new_id: u32,
) -> WlMsgBuilder {
    WlMsgBuilder::new(registry_id, WL_REGISTRY_REQ_BIND)
        .u32(global_name)
        .string(interface)
        .u32(version)
        .u32(new_id)
}

pub fn req_compositor_create_surface(compositor_id: u32, surface_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(compositor_id, WL_COMPOSITOR_REQ_CREATE_SURFACE).u32(surface_id)
}

pub fn req_compositor_create_region(compositor_id: u32, region_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(compositor_id, WL_COMPOSITOR_REQ_CREATE_REGION).u32(region_id)
}

pub fn req_region_add(region_id: u32, x: i32, y: i32, w: i32, h: i32) -> WlMsgBuilder {
    WlMsgBuilder::new(region_id, WL_REGION_REQ_ADD)
        .i32(x)
        .i32(y)
        .i32(w)
        .i32(h)
}

pub fn req_region_destroy(region_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(region_id, WL_REGION_REQ_DESTROY)
}

pub fn req_shm_create_pool(shm_id: u32, pool_id: u32, fd: RawFd, size: i32) -> WlMsgBuilder {
    WlMsgBuilder::new(shm_id, WL_SHM_REQ_CREATE_POOL)
        .u32(pool_id)
        .fd(fd)
        .i32(size)
}

pub fn req_shm_pool_create_buffer(
    pool_id: u32,
    buffer_id: u32,
    offset: i32,
    width: i32,
    height: i32,
    stride: i32,
    format: u32,
) -> WlMsgBuilder {
    WlMsgBuilder::new(pool_id, WL_SHM_POOL_REQ_CREATE_BUFFER)
        .u32(buffer_id)
        .i32(offset)
        .i32(width)
        .i32(height)
        .i32(stride)
        .u32(format)
}

pub fn req_shm_pool_destroy(pool_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(pool_id, WL_SHM_POOL_REQ_DESTROY)
}

pub fn req_buffer_destroy(buffer_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(buffer_id, WL_BUFFER_REQ_DESTROY)
}

pub fn req_surface_attach(surface_id: u32, buffer_id: u32, x: i32, y: i32) -> WlMsgBuilder {
    WlMsgBuilder::new(surface_id, WL_SURFACE_REQ_ATTACH)
        .u32(buffer_id)
        .i32(x)
        .i32(y)
}

pub fn req_surface_damage(
    surface_id: u32,
    use_damage_buffer: bool,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
) -> WlMsgBuilder {
    let op = if use_damage_buffer {
        WL_SURFACE_REQ_DAMAGE_BUFFER
    } else {
        WL_SURFACE_REQ_DAMAGE
    };
    WlMsgBuilder::new(surface_id, op)
        .i32(x)
        .i32(y)
        .i32(w)
        .i32(h)
}

pub fn req_surface_set_opaque_region(surface_id: u32, region_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(surface_id, WL_SURFACE_REQ_SET_OPAQUE_REGION).u32(region_id)
}

pub fn req_surface_set_input_region(surface_id: u32, region_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(surface_id, WL_SURFACE_REQ_SET_INPUT_REGION).u32(region_id)
}

pub fn req_surface_set_buffer_scale(surface_id: u32, scale: i32) -> WlMsgBuilder {
    WlMsgBuilder::new(surface_id, WL_SURFACE_REQ_SET_BUFFER_SCALE).i32(scale)
}

pub fn req_surface_commit(surface_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(surface_id, WL_SURFACE_REQ_COMMIT)
}

pub fn req_surface_destroy(surface_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(surface_id, WL_SURFACE_REQ_DESTROY)
}

pub fn req_seat_get_pointer(seat_id: u32, pointer_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(seat_id, WL_SEAT_REQ_GET_POINTER).u32(pointer_id)
}

pub fn req_seat_get_keyboard(seat_id: u32, keyboard_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(seat_id, WL_SEAT_REQ_GET_KEYBOARD).u32(keyboard_id)
}

pub fn req_pointer_set_cursor(
    pointer_id: u32,
    serial: u32,
    surface_id: u32,
    hotspot_x: i32,
    hotspot_y: i32,
) -> WlMsgBuilder {
    WlMsgBuilder::new(pointer_id, WL_POINTER_REQ_SET_CURSOR)
        .u32(serial)
        .u32(surface_id)
        .i32(hotspot_x)
        .i32(hotspot_y)
}

pub fn req_pointer_release(pointer_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(pointer_id, WL_POINTER_REQ_RELEASE)
}

pub fn req_keyboard_release(keyboard_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(keyboard_id, WL_KEYBOARD_REQ_RELEASE)
}

pub fn req_xdg_create_positioner(wm_base_id: u32, pos_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(wm_base_id, XDG_WM_BASE_REQ_CREATE_POSITIONER).u32(pos_id)
}

pub fn req_xdg_get_surface(wm_base_id: u32, xdg_surf_id: u32, surface_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(wm_base_id, XDG_WM_BASE_REQ_GET_XDG_SURFACE)
        .u32(xdg_surf_id)
        .u32(surface_id)
}

pub fn req_xdg_pong(wm_base_id: u32, serial: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(wm_base_id, XDG_WM_BASE_REQ_PONG).u32(serial)
}

pub fn req_positioner_set_size(pos_id: u32, w: i32, h: i32) -> WlMsgBuilder {
    WlMsgBuilder::new(pos_id, XDG_POSITIONER_REQ_SET_SIZE)
        .i32(w)
        .i32(h)
}

pub fn req_positioner_set_anchor_rect(pos_id: u32, x: i32, y: i32, w: i32, h: i32) -> WlMsgBuilder {
    WlMsgBuilder::new(pos_id, XDG_POSITIONER_REQ_SET_ANCHOR_RECT)
        .i32(x)
        .i32(y)
        .i32(w)
        .i32(h)
}

pub fn req_positioner_set_anchor(pos_id: u32, anchor: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(pos_id, XDG_POSITIONER_REQ_SET_ANCHOR).u32(anchor)
}

pub fn req_positioner_set_gravity(pos_id: u32, gravity: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(pos_id, XDG_POSITIONER_REQ_SET_GRAVITY).u32(gravity)
}

pub fn req_positioner_set_constraint_adjustment(pos_id: u32, flags: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(pos_id, XDG_POSITIONER_REQ_SET_CONSTRAINT_ADJUSTMENT).u32(flags)
}

pub fn req_positioner_set_offset(pos_id: u32, x: i32, y: i32) -> WlMsgBuilder {
    WlMsgBuilder::new(pos_id, XDG_POSITIONER_REQ_SET_OFFSET)
        .i32(x)
        .i32(y)
}

pub fn req_positioner_destroy(pos_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(pos_id, XDG_POSITIONER_REQ_DESTROY)
}

pub fn req_xdg_surface_destroy(xdg_surf_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(xdg_surf_id, XDG_SURFACE_REQ_DESTROY)
}

pub fn req_xdg_surface_get_toplevel(xdg_surf_id: u32, toplevel_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(xdg_surf_id, XDG_SURFACE_REQ_GET_TOPLEVEL).u32(toplevel_id)
}

pub fn req_xdg_surface_get_popup(
    xdg_surf_id: u32,
    popup_id: u32,
    parent_xdg_surf_id: u32,
    positioner_id: u32,
) -> WlMsgBuilder {
    WlMsgBuilder::new(xdg_surf_id, XDG_SURFACE_REQ_GET_POPUP)
        .u32(popup_id)
        .u32(parent_xdg_surf_id)
        .u32(positioner_id)
}

pub fn req_xdg_surface_set_window_geometry(
    xdg_surf_id: u32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
) -> WlMsgBuilder {
    WlMsgBuilder::new(xdg_surf_id, XDG_SURFACE_REQ_SET_WINDOW_GEOMETRY)
        .i32(x)
        .i32(y)
        .i32(w)
        .i32(h)
}

pub fn req_xdg_surface_ack_configure(xdg_surf_id: u32, serial: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(xdg_surf_id, XDG_SURFACE_REQ_ACK_CONFIGURE).u32(serial)
}

pub fn req_xdg_toplevel_destroy(toplevel_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(toplevel_id, XDG_TOPLEVEL_REQ_DESTROY)
}

pub fn req_xdg_toplevel_set_parent(toplevel_id: u32, parent_toplevel_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(toplevel_id, XDG_TOPLEVEL_REQ_SET_PARENT).u32(parent_toplevel_id)
}

pub fn req_xdg_toplevel_set_title(toplevel_id: u32, title: &str) -> WlMsgBuilder {
    WlMsgBuilder::new(toplevel_id, XDG_TOPLEVEL_REQ_SET_TITLE).string(title)
}

pub fn req_xdg_toplevel_set_app_id(toplevel_id: u32, app_id: &str) -> WlMsgBuilder {
    WlMsgBuilder::new(toplevel_id, XDG_TOPLEVEL_REQ_SET_APP_ID).string(app_id)
}

pub fn req_xdg_toplevel_move(toplevel_id: u32, seat_id: u32, serial: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(toplevel_id, XDG_TOPLEVEL_REQ_MOVE)
        .u32(seat_id)
        .u32(serial)
}

pub fn req_xdg_toplevel_resize(
    toplevel_id: u32,
    seat_id: u32,
    serial: u32,
    edges: u32,
) -> WlMsgBuilder {
    WlMsgBuilder::new(toplevel_id, XDG_TOPLEVEL_REQ_RESIZE)
        .u32(seat_id)
        .u32(serial)
        .u32(edges)
}

pub fn req_xdg_toplevel_set_max_size(toplevel_id: u32, w: i32, h: i32) -> WlMsgBuilder {
    WlMsgBuilder::new(toplevel_id, XDG_TOPLEVEL_REQ_SET_MAX_SIZE)
        .i32(w)
        .i32(h)
}

pub fn req_xdg_toplevel_set_min_size(toplevel_id: u32, w: i32, h: i32) -> WlMsgBuilder {
    WlMsgBuilder::new(toplevel_id, XDG_TOPLEVEL_REQ_SET_MIN_SIZE)
        .i32(w)
        .i32(h)
}

pub fn req_xdg_popup_destroy(popup_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(popup_id, XDG_POPUP_REQ_DESTROY)
}

pub fn req_xdg_popup_grab(popup_id: u32, seat_id: u32, serial: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(popup_id, XDG_POPUP_REQ_GRAB)
        .u32(seat_id)
        .u32(serial)
}

pub fn req_dmabuf_create_params(dmabuf_id: u32, params_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(dmabuf_id, ZWP_LINUX_DMABUF_REQ_CREATE_PARAMS).u32(params_id)
}

pub fn req_dmabuf_get_default_feedback(dmabuf_id: u32, feedback_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(dmabuf_id, ZWP_LINUX_DMABUF_REQ_GET_DEFAULT_FEEDBACK).u32(feedback_id)
}

pub fn req_dmabuf_feedback_destroy(feedback_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(feedback_id, ZWP_LINUX_DMABUF_FEEDBACK_REQ_DESTROY)
}

pub fn req_dmabuf_params_add(
    params_id: u32,
    fd: RawFd,
    plane_idx: u32,
    offset: u32,
    stride: u32,
    modifier: u64,
) -> WlMsgBuilder {
    WlMsgBuilder::new(params_id, ZWP_LINUX_BUFFER_PARAMS_REQ_ADD)
        .fd(fd)
        .u32(plane_idx)
        .u32(offset)
        .u32(stride)
        .u32((modifier >> 32) as u32)
        .u32(modifier as u32)
}

pub fn req_dmabuf_params_create(
    params_id: u32,
    width: i32,
    height: i32,
    format: u32,
    flags: u32,
) -> WlMsgBuilder {
    WlMsgBuilder::new(params_id, ZWP_LINUX_BUFFER_PARAMS_REQ_CREATE)
        .i32(width)
        .i32(height)
        .u32(format)
        .u32(flags)
}

pub fn req_dmabuf_params_destroy(params_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(params_id, ZWP_LINUX_BUFFER_PARAMS_REQ_DESTROY)
}

pub fn req_fractional_scale_get(mgr_id: u32, scale_id: u32, surface_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(mgr_id, WP_FRACTIONAL_SCALE_MANAGER_REQ_GET)
        .u32(scale_id)
        .u32(surface_id)
}

pub fn req_fractional_scale_destroy(scale_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(scale_id, WP_FRACTIONAL_SCALE_REQ_DESTROY)
}

pub fn req_viewporter_get_viewport(vp_id: u32, viewport_id: u32, surface_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(vp_id, WP_VIEWPORTER_REQ_GET_VIEWPORT)
        .u32(viewport_id)
        .u32(surface_id)
}

pub fn req_subcompositor_get_subsurface(
    subcompositor_id: u32,
    subsurface_id: u32,
    surface_id: u32,
    parent_surface_id: u32,
) -> WlMsgBuilder {
    WlMsgBuilder::new(subcompositor_id, WL_SUBCOMPOSITOR_REQ_GET_SUBSURFACE)
        .u32(subsurface_id)
        .u32(surface_id)
        .u32(parent_surface_id)
}

pub fn req_subsurface_destroy(subsurface_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(subsurface_id, WL_SUBSURFACE_REQ_DESTROY)
}

pub fn req_subsurface_set_position(subsurface_id: u32, x: i32, y: i32) -> WlMsgBuilder {
    WlMsgBuilder::new(subsurface_id, WL_SUBSURFACE_REQ_SET_POSITION)
        .i32(x)
        .i32(y)
}

pub fn req_subsurface_set_desync(subsurface_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(subsurface_id, WL_SUBSURFACE_REQ_SET_DESYNC)
}

pub fn req_viewport_set_source(
    viewport_id: u32,
    x: f64,
    y: f64,
    width: f64,
    height: f64,
) -> WlMsgBuilder {
    WlMsgBuilder::new(viewport_id, WP_VIEWPORT_REQ_SET_SOURCE)
        .fixed(x)
        .fixed(y)
        .fixed(width)
        .fixed(height)
}

pub fn req_viewport_set_destination(viewport_id: u32, width: i32, height: i32) -> WlMsgBuilder {
    WlMsgBuilder::new(viewport_id, WP_VIEWPORT_REQ_SET_DESTINATION)
        .i32(width)
        .i32(height)
}

pub fn req_viewport_destroy(viewport_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(viewport_id, WP_VIEWPORT_REQ_DESTROY)
}

pub fn req_cursor_shape_manager_destroy(mgr_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(mgr_id, WP_CURSOR_SHAPE_MANAGER_REQ_DESTROY)
}

pub fn req_cursor_shape_manager_get_pointer(
    mgr_id: u32,
    device_id: u32,
    pointer_id: u32,
) -> WlMsgBuilder {
    WlMsgBuilder::new(mgr_id, WP_CURSOR_SHAPE_MANAGER_REQ_GET_POINTER)
        .u32(device_id)
        .u32(pointer_id)
}

pub fn req_cursor_shape_device_destroy(device_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(device_id, WP_CURSOR_SHAPE_DEVICE_REQ_DESTROY)
}

pub fn req_cursor_shape_device_set_shape(
    device_id: u32,
    serial: u32,
    shape: u32,
) -> WlMsgBuilder {
    WlMsgBuilder::new(device_id, WP_CURSOR_SHAPE_DEVICE_REQ_SET_SHAPE)
        .u32(serial)
        .u32(shape)
}
