//! Domain-organized unit tests for `kido-seamless`.

mod protocol_and_hit_test;
mod resize_and_child_windows;
mod transport_and_gbm;
mod wayland_core;
mod wayland_cursor_and_vmm_input;
mod wayland_lifecycle;
mod wayland_popups_and_vmm;
mod wayland_vmm_resize;

#[allow(unused_imports)]
pub(super) mod prelude {
    //! Unit and mock-compositor wire tests for `kido-seamless`.
    
    pub use std::collections::VecDeque;
    pub use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    pub use std::thread;
    pub use std::time::{Duration, Instant};
    
    pub use crate::agent_conn::{AgentConnection, AgentEndpoint};
    pub use crate::demo::{render_demo_glass_bgra, DemoWindowLayout};
    pub use crate::gbm::{
        sync_acquire_fence, validate_gbm_stride_bytes, DmaBufImportSyncFile, DmaBufSync,
        DMA_BUF_IOCTL_IMPORT_SYNC_FILE, DMA_BUF_IOCTL_SYNC, DMA_BUF_SYNC_END, DMA_BUF_SYNC_READ,
        DMA_BUF_SYNC_START, DMA_BUF_SYNC_WRITE, GBM_BO_USE_LINEAR, GBM_BO_USE_RENDERING,
        GBM_FORMAT_ARGB8888,
    };
    pub use crate::hit_test::{
        compute_input_region, HitAction, WindowHitRegion, XDG_RESIZE_EDGE_ALL,
        XDG_RESIZE_EDGE_BOTTOM, XDG_RESIZE_EDGE_BOTTOM_LEFT, XDG_RESIZE_EDGE_BOTTOM_RIGHT,
        XDG_RESIZE_EDGE_BOTTOM_RIGHT_ONLY, XDG_RESIZE_EDGE_LEFT, XDG_RESIZE_EDGE_NONE,
        XDG_RESIZE_EDGE_RIGHT, XDG_RESIZE_EDGE_TOP, XDG_RESIZE_EDGE_TOP_LEFT,
        XDG_RESIZE_EDGE_TOP_RIGHT,
    };
    pub use crate::json::{parse_json, JsonValue};
    pub use crate::protocol::{
        sanitize_wl_string, validate_frame_dims, AgentFrameHeader, FrameAckPayload, FrameReadyPayload,
        HelloMessage, InputEventPayload, Rect, SetWallpaperBackdropPayload, ShadowInsets,
        VkSeamlessRequest, VkSeamlessResponse, WindowKey, WindowListMessage, WindowMeta,
        WindowPosSyncPayload, AGENT_HDR_SIZE, AGENT_MAGIC, AGENT_MSG_FRAME_ACK, AGENT_MSG_FRAME_READY,
        AGENT_MSG_HELLO, AGENT_MSG_INPUT_EVENT, AGENT_MSG_WINDOW_POS_SYNC, DRM_FORMAT_ARGB8888,
        DRM_FORMAT_MOD_INVALID, DRM_FORMAT_MOD_LINEAR, FRAME_ACK_SIZE, FRAME_READY_FLAG_HAS_SHADOW,
        FRAME_READY_FLAG_PATH_A_LITE, FRAME_READY_SIZE, INPUT_EVENT_SIZE, INPUT_KIND_CLOSE,
        INPUT_KIND_FOCUS, INPUT_KIND_KEY, INPUT_KIND_PTR_BTN, INPUT_KIND_PTR_MOVE, INPUT_KIND_RAISE,
        INPUT_KIND_RESIZE, INPUT_KIND_SCROLL, MAX_RECTS_PER_WINDOW, MAX_WINDOWS_PER_LIST,
        MAX_WL_META_STR_BYTES, SET_WALLPAPER_HDR_SIZE, VK_SEAMLESS_MAGIC, VK_SEAMLESS_REQ_SIZE,
        VK_SEAMLESS_RESP_SIZE, VK_SEAMLESS_VERSION, VK_OP_BLIT_IOSURFACE, VK_OP_EVICT_DMABUF,
        VK_OP_PING, VK_REQ_FLAG_HAS_CROP_RECT, VK_RESP_FLAG_HAS_SYNC_FD, WALLPAPER_FMT_PNG,
        WINDOW_POS_SYNC_SIZE,
    };
    pub use crate::vk_client::VkSeamlessClient;
    pub use crate::wallpaper::{
        detect_image_format, load_wallpaper_file, parse_gsettings_file_uri, WallpaperFormat,
    };
    pub use crate::wayland::protocols::*;
    pub use crate::wayland::window::{DmabufCaps, WindowSurfaceState};
    pub use crate::wayland::wire::{
        WlConnection, WlMsgBuilder, WlMsgReader, WlRawMessage, MIN_SERVER_OBJ_ID, WL_DISPLAY_ID,
    };
    pub use crate::wayland::{
        clear_xkb_mod_for_evdev, normalize_wayland_scroll, test_socketpair, SeamlessWaylandClient,
        HostAction,
    };
    
    pub use crate::protocol::{CornerRadii, WindowRoleKind};
}

use self::prelude::*;

// ---------------------------------------------------------------------------
// 4. Live mock Wayland compositor tests (multi-window, xdg_popup, local move,
//    no set_opaque_region, strict input_region, v5 dmabuf format_table)
// ---------------------------------------------------------------------------

pub(super) struct MockCompositor {
    pub(super) conn: WlConnection,
    pub(super) recorded_reqs: Vec<WlRawMessage>,
    pub(super) registry_id: u32,
    pub(super) compositor_id: u32,
    pub(super) shm_id: u32,
    pub(super) seat_id: u32,
    pub(super) wm_base_id: u32,
    pub(super) dmabuf_id: u32,
    pub(super) pointer_id: u32,
    pub(super) surfaces: Vec<u32>,
    pub(super) xdg_surfaces: Vec<u32>,
    pub(super) toplevels: Vec<u32>,
    pub(super) popups: Vec<u32>,
}

impl MockCompositor {
    pub(super) fn new(fd: OwnedFd) -> Self {
        Self {
            conn: WlConnection::from_fd(fd),
            recorded_reqs: Vec::new(),
            registry_id: 0,
            compositor_id: 0,
            shm_id: 0,
            seat_id: 0,
            wm_base_id: 0,
            dmabuf_id: 0,
            pointer_id: 0,
            surfaces: Vec::new(),
            xdg_surfaces: Vec::new(),
            toplevels: Vec::new(),
            popups: Vec::new(),
        }
    }

    pub(super) fn step_all(&mut self) {
        let _ = self.conn.read_available(true);
        while let Ok(Some(msg)) = self.conn.next_message() {
            let mut r = WlMsgReader::new(&msg.args, self.conn.rx_fds_mut());
            self.recorded_reqs.push(msg.clone());
            if msg.object_id == WL_DISPLAY_ID {
                match msg.opcode {
                    WL_DISPLAY_REQ_GET_REGISTRY => {
                        self.registry_id = r.u32().unwrap();
                        let globals = [
                            (1u32, IFACE_WL_COMPOSITOR, 6u32),
                            (2, IFACE_WL_SHM, 1),
                            (3, IFACE_WL_SEAT, 8),
                            (4, IFACE_XDG_WM_BASE, 6),
                            (5, IFACE_ZWP_LINUX_DMABUF_V1, 5),
                        ];
                        for (name, iface, ver) in globals {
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
                        let cb_id = r.u32().unwrap();
                        self.conn
                            .queue(WlMsgBuilder::new(cb_id, WL_CALLBACK_EVT_DONE).u32(1))
                            .unwrap();
                        self.conn
                            .queue(WlMsgBuilder::new(WL_DISPLAY_ID, WL_DISPLAY_EVT_DELETE_ID).u32(cb_id))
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
                    IFACE_ZWP_LINUX_DMABUF_V1 => self.dmabuf_id = new_id,
                    _ => {}
                }
            } else if msg.object_id == self.dmabuf_id
                && msg.opcode == ZWP_LINUX_DMABUF_REQ_GET_DEFAULT_FEEDBACK
            {
                let fb_id = r.u32().unwrap();
                // Create a 1-entry format_table temp file advertising AR24 + LINEAR.
                let mut table = [0u8; 16];
                table[0..4].copy_from_slice(&DRM_FORMAT_ARGB8888.to_ne_bytes());
                table[8..16].copy_from_slice(&DRM_FORMAT_MOD_LINEAR.to_ne_bytes());
                let fd = make_temp_fd(&table);
                self.conn
                    .queue(
                        WlMsgBuilder::new(fb_id, ZWP_LINUX_DMABUF_FEEDBACK_EVT_FORMAT_TABLE)
                            .fd(fd.as_raw_fd())
                            .u32(16),
                    )
                    .unwrap();
                drop(fd);
                self.conn
                    .queue(
                        WlMsgBuilder::new(fb_id, ZWP_LINUX_DMABUF_FEEDBACK_EVT_TRANCHE_FORMATS)
                            .array(&0u16.to_ne_bytes()),
                    )
                    .unwrap();
                self.conn
                    .queue(WlMsgBuilder::new(fb_id, ZWP_LINUX_DMABUF_FEEDBACK_EVT_DONE))
                    .unwrap();
            } else if msg.object_id == self.seat_id && msg.opcode == WL_SEAT_REQ_GET_POINTER {
                self.pointer_id = r.u32().unwrap();
            } else if msg.object_id == self.compositor_id
                && msg.opcode == WL_COMPOSITOR_REQ_CREATE_SURFACE
            {
                self.surfaces.push(r.u32().unwrap());
            } else if msg.object_id == self.wm_base_id
                && msg.opcode == XDG_WM_BASE_REQ_GET_XDG_SURFACE
            {
                self.xdg_surfaces.push(r.u32().unwrap());
            } else if self.xdg_surfaces.contains(&msg.object_id) {
                if msg.opcode == XDG_SURFACE_REQ_GET_TOPLEVEL {
                    let tl = r.u32().unwrap();
                    self.toplevels.push(tl);
                    self.conn
                        .queue(
                            WlMsgBuilder::new(tl, XDG_TOPLEVEL_EVT_CONFIGURE)
                                .i32(0)
                                .i32(0)
                                .array(&XDG_TOPLEVEL_STATE_ACTIVATED.to_ne_bytes()),
                        )
                        .unwrap();
                    self.conn
                        .queue(WlMsgBuilder::new(msg.object_id, XDG_SURFACE_EVT_CONFIGURE).u32(77))
                        .unwrap();
                } else if msg.opcode == XDG_SURFACE_REQ_GET_POPUP {
                    let pop = r.u32().unwrap();
                    self.popups.push(pop);
                    self.conn
                        .queue(
                            WlMsgBuilder::new(pop, XDG_POPUP_EVT_CONFIGURE)
                                .i32(40)
                                .i32(48)
                                .i32(200)
                                .i32(140),
                        )
                        .unwrap();
                    self.conn
                        .queue(WlMsgBuilder::new(msg.object_id, XDG_SURFACE_EVT_CONFIGURE).u32(78))
                        .unwrap();
                }
            }
        }
        let _ = self.conn.flush_nonblock();
    }
}

pub(super) fn make_temp_fd(data: &[u8]) -> OwnedFd {
    let mut tmpl = b"/tmp/kido-seamless-test-XXXXXX\0".to_vec();
    let raw = unsafe { libc::mkstemp(tmpl.as_mut_ptr().cast::<libc::c_char>()) };
    assert!(raw >= 0);
    unsafe {
        let _ = libc::unlink(tmpl.as_ptr().cast::<libc::c_char>());
        let written = libc::write(raw, data.as_ptr().cast(), data.len());
        assert_eq!(written as usize, data.len());
    }
    unsafe { OwnedFd::from_raw_fd(raw) }
}

