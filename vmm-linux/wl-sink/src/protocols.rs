//! Official Wayland core & extension protocol interface names, opcodes, and builders.
//!
//! Covers:
//! - Core `wayland.xml`: `wl_display`, `wl_registry`, `wl_callback`, `wl_compositor`,
//!   `wl_region`, `wl_shm`, `wl_shm_pool`, `wl_buffer`, `wl_surface`, `wl_seat`,
//!   `wl_pointer`, `wl_keyboard`, `wl_touch`, `wl_output` (v4).
//! - `xdg-shell`: `xdg_wm_base`, `xdg_surface`, `xdg_toplevel`.
//! - `xdg-output-unstable-v1`: `zxdg_output_manager_v1`, `zxdg_output_v1`.
//! - `linux-dmabuf-v1`: `zwp_linux_dmabuf_v1` (v3/v4), `zwp_linux_buffer_params_v1`,
//!   `zwp_linux_dmabuf_feedback_v1`.
//! - `fractional-scale-v1` + `viewporter`: `wp_fractional_scale_manager_v1`, `wp_viewporter`.
//! - `keyboard-shortcuts-inhibit-unstable-v1`: `zwp_keyboard_shortcuts_inhibit_manager_v1`.
//! - `pointer-constraints-unstable-v1` + `relative-pointer-unstable-v1`.
//! - `pointer-gestures-unstable-v1`: pinch and swipe gestures.
//! - `drm-lease-v1`: `wp_drm_lease_device_v1`, `wp_drm_lease_connector_v1`,
//!   `wp_drm_lease_request_v1`, `wp_drm_lease_v1`.

use std::os::unix::io::RawFd;

use kido_display_ipc::{DRM_FORMAT_ARGB8888, DRM_FORMAT_XRGB8888};

use crate::wire::{WlMsgBuilder, WL_DISPLAY_ID};

// Interface names advertised via wl_registry.global.
pub const IFACE_WL_COMPOSITOR: &str = "wl_compositor";
pub const IFACE_WL_SHM: &str = "wl_shm";
pub const IFACE_WL_SEAT: &str = "wl_seat";
pub const IFACE_WL_OUTPUT: &str = "wl_output";
pub const IFACE_XDG_WM_BASE: &str = "xdg_wm_base";
pub const IFACE_ZXDG_OUTPUT_MANAGER_V1: &str = "zxdg_output_manager_v1";
pub const IFACE_ZWP_LINUX_DMABUF_V1: &str = "zwp_linux_dmabuf_v1";
pub const IFACE_WP_FRACTIONAL_SCALE_MANAGER_V1: &str = "wp_fractional_scale_manager_v1";
pub const IFACE_WP_VIEWPORTER: &str = "wp_viewporter";
pub const IFACE_ZWP_KEYBOARD_SHORTCUTS_INHIBIT_MANAGER_V1: &str =
    "zwp_keyboard_shortcuts_inhibit_manager_v1";
pub const IFACE_ZWP_POINTER_CONSTRAINTS_V1: &str = "zwp_pointer_constraints_v1";
pub const IFACE_ZWP_RELATIVE_POINTER_MANAGER_V1: &str = "zwp_relative_pointer_manager_v1";
pub const IFACE_ZWP_POINTER_GESTURES_V1: &str = "zwp_pointer_gestures_v1";
pub const IFACE_WP_DRM_LEASE_DEVICE_V1: &str = "wp_drm_lease_device_v1";

// wl_shm formats (wayland.xml: ARGB8888=0, XRGB8888=1; other formats use DRM fourcc).
pub const WL_SHM_FORMAT_ARGB8888: u32 = 0;
pub const WL_SHM_FORMAT_XRGB8888: u32 = 1;

pub fn drm_fourcc_to_wl_shm_format(fourcc: u32) -> Option<u32> {
    match fourcc {
        DRM_FORMAT_ARGB8888 => Some(WL_SHM_FORMAT_ARGB8888),
        DRM_FORMAT_XRGB8888 => Some(WL_SHM_FORMAT_XRGB8888),
        _ => None,
    }
}

// wl_display opcodes
pub const WL_DISPLAY_REQ_SYNC: u16 = 0;
pub const WL_DISPLAY_REQ_GET_REGISTRY: u16 = 1;
pub const WL_DISPLAY_EVT_ERROR: u16 = 0;
pub const WL_DISPLAY_EVT_DELETE_ID: u16 = 1;

// wl_registry opcodes
pub const WL_REGISTRY_REQ_BIND: u16 = 0;
pub const WL_REGISTRY_EVT_GLOBAL: u16 = 0;
pub const WL_REGISTRY_EVT_GLOBAL_REMOVE: u16 = 1;

// wl_callback opcodes
pub const WL_CALLBACK_EVT_DONE: u16 = 0;

// wl_compositor opcodes
pub const WL_COMPOSITOR_REQ_CREATE_SURFACE: u16 = 0;
pub const WL_COMPOSITOR_REQ_CREATE_REGION: u16 = 1;

// wl_shm opcodes
pub const WL_SHM_REQ_CREATE_POOL: u16 = 0;
pub const WL_SHM_EVT_FORMAT: u16 = 0;

// wl_shm_pool opcodes
pub const WL_SHM_POOL_REQ_CREATE_BUFFER: u16 = 0;
pub const WL_SHM_POOL_REQ_DESTROY: u16 = 1;

// wl_buffer opcodes
pub const WL_BUFFER_REQ_DESTROY: u16 = 0;
pub const WL_BUFFER_EVT_RELEASE: u16 = 0;

// wl_surface opcodes
pub const WL_SURFACE_REQ_DESTROY: u16 = 0;
pub const WL_SURFACE_REQ_ATTACH: u16 = 1;
pub const WL_SURFACE_REQ_DAMAGE: u16 = 2;
pub const WL_SURFACE_REQ_FRAME: u16 = 3;
pub const WL_SURFACE_REQ_SET_OPAQUE_REGION: u16 = 4;
pub const WL_SURFACE_REQ_COMMIT: u16 = 6;
pub const WL_SURFACE_REQ_SET_BUFFER_SCALE: u16 = 8;
pub const WL_SURFACE_REQ_DAMAGE_BUFFER: u16 = 9;
pub const WL_SURFACE_EVT_ENTER: u16 = 0;
pub const WL_SURFACE_EVT_LEAVE: u16 = 1;

// wl_region opcodes
pub const WL_REGION_REQ_DESTROY: u16 = 0;
pub const WL_REGION_REQ_ADD: u16 = 1;

// wl_seat opcodes & capability flags
pub const WL_SEAT_REQ_GET_POINTER: u16 = 0;
pub const WL_SEAT_REQ_GET_KEYBOARD: u16 = 1;
pub const WL_SEAT_REQ_GET_TOUCH: u16 = 2;
pub const WL_SEAT_REQ_RELEASE: u16 = 3;
pub const WL_SEAT_EVT_CAPABILITIES: u16 = 0;
pub const WL_SEAT_EVT_NAME: u16 = 1;
pub const WL_SEAT_CAP_POINTER: u32 = 1 << 0;
pub const WL_SEAT_CAP_KEYBOARD: u32 = 1 << 1;
pub const WL_SEAT_CAP_TOUCH: u32 = 1 << 2;

// wl_pointer opcodes
pub const WL_POINTER_REQ_SET_CURSOR: u16 = 0;
pub const WL_POINTER_REQ_RELEASE: u16 = 1;
pub const WL_POINTER_EVT_ENTER: u16 = 0;
pub const WL_POINTER_EVT_LEAVE: u16 = 1;
pub const WL_POINTER_EVT_MOTION: u16 = 2;
pub const WL_POINTER_EVT_BUTTON: u16 = 3;
pub const WL_POINTER_EVT_AXIS: u16 = 4;
pub const WL_POINTER_EVT_FRAME: u16 = 5;
pub const WL_POINTER_EVT_AXIS_SOURCE: u16 = 6;
pub const WL_POINTER_EVT_AXIS_STOP: u16 = 7;
pub const WL_POINTER_EVT_AXIS_DISCRETE: u16 = 8;
pub const WL_POINTER_EVT_AXIS_VALUE120: u16 = 9;
pub const WL_POINTER_AXIS_VERTICAL: u32 = 0;
pub const WL_POINTER_AXIS_HORIZONTAL: u32 = 1;
pub const WL_POINTER_AXIS_SOURCE_FINGER: u32 = 1;
pub const WL_POINTER_AXIS_SOURCE_CONTINUOUS: u32 = 2;

// wl_keyboard opcodes
pub const WL_KEYBOARD_REQ_RELEASE: u16 = 0;
pub const WL_KEYBOARD_EVT_KEYMAP: u16 = 0;
pub const WL_KEYBOARD_EVT_ENTER: u16 = 1;
pub const WL_KEYBOARD_EVT_LEAVE: u16 = 2;
pub const WL_KEYBOARD_EVT_KEY: u16 = 3;
pub const WL_KEYBOARD_EVT_MODIFIERS: u16 = 4;
pub const WL_KEYBOARD_EVT_REPEAT_INFO: u16 = 5;

// wl_touch opcodes
pub const WL_TOUCH_REQ_RELEASE: u16 = 0;
pub const WL_TOUCH_EVT_DOWN: u16 = 0;
pub const WL_TOUCH_EVT_UP: u16 = 1;
pub const WL_TOUCH_EVT_MOTION: u16 = 2;
pub const WL_TOUCH_EVT_FRAME: u16 = 3;
pub const WL_TOUCH_EVT_CANCEL: u16 = 4;

// wl_output opcodes
pub const WL_OUTPUT_EVT_GEOMETRY: u16 = 0;
pub const WL_OUTPUT_EVT_MODE: u16 = 1;
pub const WL_OUTPUT_EVT_DONE: u16 = 2;
pub const WL_OUTPUT_EVT_SCALE: u16 = 3;
pub const WL_OUTPUT_EVT_NAME: u16 = 4;
pub const WL_OUTPUT_EVT_DESCRIPTION: u16 = 5;
pub const WL_OUTPUT_MODE_CURRENT: u32 = 1 << 0;

// xdg_wm_base / xdg_surface / xdg_toplevel opcodes
pub const XDG_WM_BASE_REQ_GET_XDG_SURFACE: u16 = 2;
pub const XDG_WM_BASE_REQ_PONG: u16 = 3;
pub const XDG_WM_BASE_EVT_PING: u16 = 0;

pub const XDG_SURFACE_REQ_DESTROY: u16 = 0;
pub const XDG_SURFACE_REQ_GET_TOPLEVEL: u16 = 1;
pub const XDG_SURFACE_REQ_ACK_CONFIGURE: u16 = 4;
pub const XDG_SURFACE_EVT_CONFIGURE: u16 = 0;

pub const XDG_TOPLEVEL_REQ_DESTROY: u16 = 0;
pub const XDG_TOPLEVEL_REQ_SET_TITLE: u16 = 2;
pub const XDG_TOPLEVEL_REQ_SET_APP_ID: u16 = 3;
pub const XDG_TOPLEVEL_REQ_SET_FULLSCREEN: u16 = 11;
pub const XDG_TOPLEVEL_REQ_UNSET_FULLSCREEN: u16 = 12;
pub const XDG_TOPLEVEL_EVT_CONFIGURE: u16 = 0;
pub const XDG_TOPLEVEL_EVT_CLOSE: u16 = 1;

// zxdg_output_manager_v1 / zxdg_output_v1 opcodes
pub const ZXDG_OUTPUT_MANAGER_REQ_GET_XDG_OUTPUT: u16 = 1;
pub const ZXDG_OUTPUT_EVT_LOGICAL_POSITION: u16 = 0;
pub const ZXDG_OUTPUT_EVT_LOGICAL_SIZE: u16 = 1;
pub const ZXDG_OUTPUT_EVT_DONE: u16 = 2;
pub const ZXDG_OUTPUT_EVT_NAME: u16 = 3;
pub const ZXDG_OUTPUT_EVT_DESCRIPTION: u16 = 4;

// zwp_linux_dmabuf_v1 / zwp_linux_buffer_params_v1 / zwp_linux_dmabuf_feedback_v1 opcodes
pub const ZWP_LINUX_DMABUF_REQ_CREATE_PARAMS: u16 = 1;
pub const ZWP_LINUX_DMABUF_REQ_GET_DEFAULT_FEEDBACK: u16 = 2;
pub const ZWP_LINUX_DMABUF_EVT_FORMAT: u16 = 0;
pub const ZWP_LINUX_DMABUF_EVT_MODIFIER: u16 = 1;

pub const ZWP_LINUX_BUFFER_PARAMS_REQ_DESTROY: u16 = 0;
pub const ZWP_LINUX_BUFFER_PARAMS_REQ_ADD: u16 = 1;
pub const ZWP_LINUX_BUFFER_PARAMS_REQ_CREATE: u16 = 2;
pub const ZWP_LINUX_BUFFER_PARAMS_REQ_CREATE_IMMED: u16 = 3;
pub const ZWP_LINUX_BUFFER_PARAMS_EVT_CREATED: u16 = 0;
pub const ZWP_LINUX_BUFFER_PARAMS_EVT_FAILED: u16 = 1;

pub const ZWP_LINUX_DMABUF_FEEDBACK_REQ_DESTROY: u16 = 0;
pub const ZWP_LINUX_DMABUF_FEEDBACK_EVT_DONE: u16 = 0;
pub const ZWP_LINUX_DMABUF_FEEDBACK_EVT_FORMAT_TABLE: u16 = 1;
pub const ZWP_LINUX_DMABUF_FEEDBACK_EVT_TRANCHE_DONE: u16 = 3;
pub const ZWP_LINUX_DMABUF_FEEDBACK_EVT_TRANCHE_FORMATS: u16 = 5;

// wp_fractional_scale_manager_v1 / wp_fractional_scale_v1
pub const WP_FRACTIONAL_SCALE_MANAGER_REQ_GET: u16 = 1;
pub const WP_FRACTIONAL_SCALE_REQ_DESTROY: u16 = 0;
pub const WP_FRACTIONAL_SCALE_EVT_PREFERRED_SCALE: u16 = 0;

// wp_viewporter / wp_viewport
pub const WP_VIEWPORTER_REQ_GET_VIEWPORT: u16 = 1;
pub const WP_VIEWPORT_REQ_DESTROY: u16 = 0;
pub const WP_VIEWPORT_REQ_SET_DESTINATION: u16 = 2;

// zwp_keyboard_shortcuts_inhibit_manager_v1 / inhibitor
pub const ZWP_KBD_INHIBIT_MGR_REQ_INHIBIT: u16 = 1;
pub const ZWP_KBD_INHIBITOR_REQ_DESTROY: u16 = 0;
pub const ZWP_KBD_INHIBITOR_EVT_ACTIVE: u16 = 0;
pub const ZWP_KBD_INHIBITOR_EVT_INACTIVE: u16 = 1;

// zwp_pointer_constraints_v1 / zwp_locked_pointer_v1
pub const ZWP_PTR_CONSTRAINTS_REQ_LOCK_POINTER: u16 = 1;
pub const ZWP_LOCKED_POINTER_REQ_DESTROY: u16 = 0;
pub const ZWP_LOCKED_POINTER_EVT_LOCKED: u16 = 0;
pub const ZWP_LOCKED_POINTER_EVT_UNLOCKED: u16 = 1;
pub const ZWP_PTR_CONSTRAINTS_LIFETIME_PERSISTENT: u32 = 2;

// zwp_relative_pointer_manager_v1 / zwp_relative_pointer_v1
pub const ZWP_REL_PTR_MGR_REQ_GET_RELATIVE_POINTER: u16 = 1;
pub const ZWP_REL_PTR_REQ_DESTROY: u16 = 0;
pub const ZWP_REL_PTR_EVT_RELATIVE_MOTION: u16 = 0;

// zwp_pointer_gestures_v1 / swipe / pinch
pub const ZWP_PTR_GESTURES_REQ_GET_SWIPE: u16 = 0;
pub const ZWP_PTR_GESTURES_REQ_GET_PINCH: u16 = 1;
pub const ZWP_GESTURE_SWIPE_REQ_DESTROY: u16 = 0;
pub const ZWP_GESTURE_SWIPE_EVT_BEGIN: u16 = 0;
pub const ZWP_GESTURE_SWIPE_EVT_UPDATE: u16 = 1;
pub const ZWP_GESTURE_SWIPE_EVT_END: u16 = 2;
pub const ZWP_GESTURE_PINCH_REQ_DESTROY: u16 = 0;
pub const ZWP_GESTURE_PINCH_EVT_BEGIN: u16 = 0;
pub const ZWP_GESTURE_PINCH_EVT_UPDATE: u16 = 1;
pub const ZWP_GESTURE_PINCH_EVT_END: u16 = 2;

// wp_drm_lease_device_v1 / connector / request / lease
pub const WP_DRM_LEASE_DEV_REQ_CREATE_REQUEST: u16 = 0;
pub const WP_DRM_LEASE_DEV_REQ_RELEASE: u16 = 1;
pub const WP_DRM_LEASE_DEV_EVT_DRM_FD: u16 = 0;
pub const WP_DRM_LEASE_DEV_EVT_CONNECTOR: u16 = 1;
pub const WP_DRM_LEASE_DEV_EVT_DONE: u16 = 2;
pub const WP_DRM_LEASE_DEV_EVT_RELEASED: u16 = 3;

pub const WP_DRM_LEASE_CONN_REQ_DESTROY: u16 = 0;
pub const WP_DRM_LEASE_CONN_EVT_NAME: u16 = 0;
pub const WP_DRM_LEASE_CONN_EVT_DESCRIPTION: u16 = 1;
pub const WP_DRM_LEASE_CONN_EVT_CONNECTOR_ID: u16 = 2;
pub const WP_DRM_LEASE_CONN_EVT_DONE: u16 = 3;
pub const WP_DRM_LEASE_CONN_EVT_WITHDRAWN: u16 = 4;

pub const WP_DRM_LEASE_REQ_REQUEST_CONNECTOR: u16 = 0;
pub const WP_DRM_LEASE_REQ_SUBMIT: u16 = 1;

pub const WP_DRM_LEASE_REQ_DESTROY: u16 = 0;
pub const WP_DRM_LEASE_EVT_LEASE_FD: u16 = 0;
pub const WP_DRM_LEASE_EVT_FINISHED: u16 = 1;

// Convenience request builders.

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

pub fn req_surface_set_buffer_scale(surface_id: u32, scale: i32) -> WlMsgBuilder {
    WlMsgBuilder::new(surface_id, WL_SURFACE_REQ_SET_BUFFER_SCALE).i32(scale)
}

pub fn req_surface_commit(surface_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(surface_id, WL_SURFACE_REQ_COMMIT)
}

pub fn req_surface_destroy(surface_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(surface_id, WL_SURFACE_REQ_DESTROY)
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

pub fn req_touch_release(touch_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(touch_id, WL_TOUCH_REQ_RELEASE)
}

pub fn req_xdg_get_surface(wm_base_id: u32, xdg_surf_id: u32, surface_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(wm_base_id, XDG_WM_BASE_REQ_GET_XDG_SURFACE)
        .u32(xdg_surf_id)
        .u32(surface_id)
}

pub fn req_xdg_pong(wm_base_id: u32, serial: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(wm_base_id, XDG_WM_BASE_REQ_PONG).u32(serial)
}

pub fn req_xdg_surface_get_toplevel(xdg_surf_id: u32, toplevel_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(xdg_surf_id, XDG_SURFACE_REQ_GET_TOPLEVEL).u32(toplevel_id)
}

pub fn req_xdg_surface_ack_configure(xdg_surf_id: u32, serial: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(xdg_surf_id, XDG_SURFACE_REQ_ACK_CONFIGURE).u32(serial)
}

pub fn req_xdg_toplevel_set_title(toplevel_id: u32, title: &str) -> WlMsgBuilder {
    WlMsgBuilder::new(toplevel_id, XDG_TOPLEVEL_REQ_SET_TITLE).string(title)
}

pub fn req_xdg_toplevel_set_app_id(toplevel_id: u32, app_id: &str) -> WlMsgBuilder {
    WlMsgBuilder::new(toplevel_id, XDG_TOPLEVEL_REQ_SET_APP_ID).string(app_id)
}

pub fn req_xdg_toplevel_set_fullscreen(toplevel_id: u32, output_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(toplevel_id, XDG_TOPLEVEL_REQ_SET_FULLSCREEN).u32(output_id)
}

pub fn req_xdg_toplevel_unset_fullscreen(toplevel_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(toplevel_id, XDG_TOPLEVEL_REQ_UNSET_FULLSCREEN)
}

pub fn req_dmabuf_create_params(dmabuf_id: u32, params_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(dmabuf_id, ZWP_LINUX_DMABUF_REQ_CREATE_PARAMS).u32(params_id)
}

pub fn req_dmabuf_get_default_feedback(dmabuf_id: u32, feedback_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(dmabuf_id, ZWP_LINUX_DMABUF_REQ_GET_DEFAULT_FEEDBACK).u32(feedback_id)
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

/// Non-fatal asynchronous `zwp_linux_buffer_params_v1.create` (yields `created` or `failed`
/// without terminating the Wayland client connection).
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

pub fn req_dmabuf_params_create_immed(
    params_id: u32,
    buffer_id: u32,
    width: i32,
    height: i32,
    format: u32,
    flags: u32,
) -> WlMsgBuilder {
    WlMsgBuilder::new(params_id, ZWP_LINUX_BUFFER_PARAMS_REQ_CREATE_IMMED)
        .u32(buffer_id)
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

pub fn req_viewporter_get_viewport(vp_id: u32, viewport_id: u32, surface_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(vp_id, WP_VIEWPORTER_REQ_GET_VIEWPORT)
        .u32(viewport_id)
        .u32(surface_id)
}

pub fn req_viewport_set_destination(viewport_id: u32, width: i32, height: i32) -> WlMsgBuilder {
    WlMsgBuilder::new(viewport_id, WP_VIEWPORT_REQ_SET_DESTINATION)
        .i32(width)
        .i32(height)
}

pub fn req_kbd_inhibit(
    mgr_id: u32,
    inhibitor_id: u32,
    surface_id: u32,
    seat_id: u32,
) -> WlMsgBuilder {
    WlMsgBuilder::new(mgr_id, ZWP_KBD_INHIBIT_MGR_REQ_INHIBIT)
        .u32(inhibitor_id)
        .u32(surface_id)
        .u32(seat_id)
}

pub fn req_kbd_inhibitor_destroy(inhibitor_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(inhibitor_id, ZWP_KBD_INHIBITOR_REQ_DESTROY)
}

pub fn req_ptr_constraints_lock(
    mgr_id: u32,
    locked_id: u32,
    surface_id: u32,
    pointer_id: u32,
) -> WlMsgBuilder {
    WlMsgBuilder::new(mgr_id, ZWP_PTR_CONSTRAINTS_REQ_LOCK_POINTER)
        .u32(locked_id)
        .u32(surface_id)
        .u32(pointer_id)
        .u32(0)
        .u32(ZWP_PTR_CONSTRAINTS_LIFETIME_PERSISTENT)
}

pub fn req_locked_pointer_destroy(locked_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(locked_id, ZWP_LOCKED_POINTER_REQ_DESTROY)
}

pub fn req_rel_ptr_get(mgr_id: u32, rel_id: u32, pointer_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(mgr_id, ZWP_REL_PTR_MGR_REQ_GET_RELATIVE_POINTER)
        .u32(rel_id)
        .u32(pointer_id)
}

pub fn req_rel_ptr_destroy(rel_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(rel_id, ZWP_REL_PTR_REQ_DESTROY)
}

pub fn req_ptr_gestures_get_swipe(mgr_id: u32, swipe_id: u32, pointer_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(mgr_id, ZWP_PTR_GESTURES_REQ_GET_SWIPE)
        .u32(swipe_id)
        .u32(pointer_id)
}

pub fn req_gesture_swipe_destroy(swipe_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(swipe_id, ZWP_GESTURE_SWIPE_REQ_DESTROY)
}

pub fn req_ptr_gestures_get_pinch(mgr_id: u32, pinch_id: u32, pointer_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(mgr_id, ZWP_PTR_GESTURES_REQ_GET_PINCH)
        .u32(pinch_id)
        .u32(pointer_id)
}

pub fn req_gesture_pinch_destroy(pinch_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(pinch_id, ZWP_GESTURE_PINCH_REQ_DESTROY)
}

pub fn req_drm_lease_create_request(dev_id: u32, req_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(dev_id, WP_DRM_LEASE_DEV_REQ_CREATE_REQUEST).u32(req_id)
}

pub fn req_drm_lease_add_connector(req_id: u32, connector_obj_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(req_id, WP_DRM_LEASE_REQ_REQUEST_CONNECTOR).u32(connector_obj_id)
}

pub fn req_drm_lease_submit(req_id: u32, lease_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(req_id, WP_DRM_LEASE_REQ_SUBMIT).u32(lease_id)
}

pub fn req_drm_lease_destroy(lease_id: u32) -> WlMsgBuilder {
    WlMsgBuilder::new(lease_id, WP_DRM_LEASE_REQ_DESTROY)
}
