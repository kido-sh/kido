//! Local `< 0.01 ms` titlebar drag and edge-resize hit-test classifier.
//!
//! Evaluates left-button presses strictly in host memory against the cached
//! `drag_rects`, `exclude_rects`, and visible body border zones received from
//! guest `WINDOW_LIST` updates so `xdg_toplevel.move` and `xdg_toplevel.resize`
//! fire immediately without any vsock roundtrip or stale Wayland input serial.

use crate::protocol::{CornerRadii, Rect, ShadowInsets};

// Official xdg_toplevel.resize_edge bitmask values from xdg-shell.xml.
pub const XDG_RESIZE_EDGE_NONE: u32 = 0;
pub const XDG_RESIZE_EDGE_TOP: u32 = 1;
pub const XDG_RESIZE_EDGE_BOTTOM: u32 = 2;
pub const XDG_RESIZE_EDGE_LEFT: u32 = 4;
pub const XDG_RESIZE_EDGE_TOP_LEFT: u32 = XDG_RESIZE_EDGE_TOP | XDG_RESIZE_EDGE_LEFT;
pub const XDG_RESIZE_EDGE_BOTTOM_LEFT: u32 = XDG_RESIZE_EDGE_BOTTOM | XDG_RESIZE_EDGE_LEFT;
pub const XDG_RESIZE_EDGE_RIGHT: u32 = 8;
pub const XDG_RESIZE_EDGE_TOP_RIGHT: u32 = XDG_RESIZE_EDGE_TOP | XDG_RESIZE_EDGE_RIGHT;
pub const XDG_RESIZE_EDGE_BOTTOM_RIGHT: u32 = XDG_RESIZE_EDGE_BOTTOM | XDG_RESIZE_EDGE_RIGHT;
pub const XDG_RESIZE_EDGE_ALL: u32 =
    XDG_RESIZE_EDGE_TOP | XDG_RESIZE_EDGE_BOTTOM | XDG_RESIZE_EDGE_LEFT | XDG_RESIZE_EDGE_RIGHT;
pub const XDG_RESIZE_EDGE_BOTTOM_RIGHT_ONLY: u32 = XDG_RESIZE_EDGE_RIGHT | XDG_RESIZE_EDGE_BOTTOM;

pub const DEFAULT_RESIZE_BORDER_PX: i32 = 10;
pub const DEFAULT_RESIZE_CORNER_PX: i32 = 18;
pub const MACOS_TRAFFIC_LIGHTS_WIDTH_PX: i32 = 78;
pub const MACOS_TRAFFIC_LIGHTS_HEIGHT_PX: i32 = 36;

/// Outcome of classifying a left mouse press at surface-local `(x, y)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HitAction {
    /// Start compositor-driven interactive resize (`xdg_toplevel.resize`).
    Resize(u32),
    /// Start compositor-driven interactive move (`xdg_toplevel.move`).
    Move,
    /// Forward the pointer button event directly to the guest window.
    ForwardToGuest,
}

/// Cached local hit-test geometry for one window surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowHitRegion {
    pub body_rect: Rect,
    pub resizable: bool,
    pub allowed_resize_edges: u32,
    pub border_px: i32,
    pub corner_px: i32,
    pub traffic_lights_guard: bool,
    pub drag_rects: Vec<Rect>,
    pub exclude_rects: Vec<Rect>,
}

impl WindowHitRegion {
    pub fn new(
        body_rect: Rect,
        resizable: bool,
        drag_rects: Vec<Rect>,
        exclude_rects: Vec<Rect>,
    ) -> Self {
        Self {
            body_rect,
            resizable,
            allowed_resize_edges: XDG_RESIZE_EDGE_ALL,
            border_px: DEFAULT_RESIZE_BORDER_PX,
            corner_px: DEFAULT_RESIZE_CORNER_PX,
            traffic_lights_guard: false,
            drag_rects,
            exclude_rects,
        }
    }

    /// Restricts `edge_resize_zone` (and therefore both resize hit-testing and
    /// hover cursor shapes) to the specified `XDG_RESIZE_EDGE_*` bitmask.
    pub fn with_allowed_resize_edges(mut self, mask: u32) -> Self {
        self.allowed_resize_edges = mask & XDG_RESIZE_EDGE_ALL;
        self
    }

    /// Enables the fallback top-left traffic-lights guard (checked strictly
    /// below outer edge-resize zones so top-left corner resize still works).
    pub fn with_macos_traffic_lights_guard(mut self) -> Self {
        self.traffic_lights_guard = true;
        self
    }

    /// Returns the `xdg_toplevel.resize_edge` bitmask if `(x, y)` lies on a
    /// resizable edge or corner of `body_rect`, or `XDG_RESIZE_EDGE_NONE`.
    pub fn edge_resize_zone(&self, x: f64, y: f64) -> u32 {
        let allowed = self.allowed_resize_edges & XDG_RESIZE_EDGE_ALL;
        if !self.resizable
            || allowed == XDG_RESIZE_EDGE_NONE
            || self.body_rect.is_empty()
            || !x.is_finite()
            || !y.is_finite()
        {
            return XDG_RESIZE_EDGE_NONE;
        }
        let r = self.body_rect;
        if !r.contains_f64(x, y) {
            return XDG_RESIZE_EDGE_NONE;
        }
        // Keep a central non-resize interior even on very small windows.
        let max_bx = (r.w / 4).max(1);
        let max_by = (r.h / 4).max(1);
        let bx = f64::from(self.border_px.clamp(1, max_bx));
        let by = f64::from(self.border_px.clamp(1, max_by));
        let cx = f64::from(self.corner_px.clamp(1, (r.w / 3).max(1)));
        let cy = f64::from(self.corner_px.clamp(1, (r.h / 3).max(1)));

        let left_dist = x - f64::from(r.x);
        let right_dist = f64::from(r.x.saturating_add(r.w)) - x;
        let top_dist = y - f64::from(r.y);
        let bottom_dist = f64::from(r.y.saturating_add(r.h)) - y;

        let mut edges = XDG_RESIZE_EDGE_NONE;
        if (allowed & XDG_RESIZE_EDGE_LEFT) != 0 && left_dist < bx {
            edges |= XDG_RESIZE_EDGE_LEFT;
        } else if (allowed & XDG_RESIZE_EDGE_RIGHT) != 0 && right_dist <= bx {
            edges |= XDG_RESIZE_EDGE_RIGHT;
        }
        if (allowed & XDG_RESIZE_EDGE_TOP) != 0 && top_dist < by {
            edges |= XDG_RESIZE_EDGE_TOP;
        } else if (allowed & XDG_RESIZE_EDGE_BOTTOM) != 0 && bottom_dist <= by {
            edges |= XDG_RESIZE_EDGE_BOTTOM;
        }

        // Widen corner diagonal grab targets when already on one outer edge.
        if edges != XDG_RESIZE_EDGE_NONE {
            if (edges & (XDG_RESIZE_EDGE_TOP | XDG_RESIZE_EDGE_BOTTOM)) != 0 {
                if (allowed & XDG_RESIZE_EDGE_LEFT) != 0 && left_dist < cx {
                    edges |= XDG_RESIZE_EDGE_LEFT;
                } else if (allowed & XDG_RESIZE_EDGE_RIGHT) != 0 && right_dist <= cx {
                    edges |= XDG_RESIZE_EDGE_RIGHT;
                }
            }
            if (edges & (XDG_RESIZE_EDGE_LEFT | XDG_RESIZE_EDGE_RIGHT)) != 0 {
                if (allowed & XDG_RESIZE_EDGE_TOP) != 0 && top_dist < cy {
                    edges |= XDG_RESIZE_EDGE_TOP;
                } else if (allowed & XDG_RESIZE_EDGE_BOTTOM) != 0 && bottom_dist <= cy {
                    edges |= XDG_RESIZE_EDGE_BOTTOM;
                }
            }
        }
        edges
    }

    /// Returns `true` when `(x, y)` hits an interactive control exclusion rect.
    #[inline]
    pub fn in_exclude_rect(&self, x: f64, y: f64) -> bool {
        self.exclude_rects.iter().any(|r| r.contains_f64(x, y))
    }

    /// Returns `true` when `(x, y)` lies inside a draggable titlebar rect.
    #[inline]
    pub fn in_drag_rect(&self, x: f64, y: f64) -> bool {
        self.drag_rects.iter().any(|r| r.contains_f64(x, y))
    }

    /// Returns `true` when `(x, y)` lies inside the top-left macOS traffic-lights zone.
    #[inline]
    pub fn in_traffic_lights_zone(&self, x: f64, y: f64) -> bool {
        let guard = Rect::new(
            self.body_rect.x,
            self.body_rect.y,
            self.body_rect.w.min(MACOS_TRAFFIC_LIGHTS_WIDTH_PX),
            self.body_rect.h.min(MACOS_TRAFFIC_LIGHTS_HEIGHT_PX),
        );
        guard.contains_f64(x, y)
    }

    /// Classifies a left mouse button press in surface-local coordinates.
    ///
    /// Precedence:
    /// 1. Explicit interactive controls (`exclude_rects`) forward to the guest.
    /// 2. Resizable outer border / corner zones trigger `xdg_toplevel.resize`.
    /// 3. Fallback macOS traffic-lights guard forwards to the guest.
    /// 4. Draggable titlebar / toolbar glass (`drag_rects`) triggers `xdg_toplevel.move`.
    /// 5. Everything else forwards to the guest.
    pub fn classify_left_click(&self, x: f64, y: f64) -> HitAction {
        if self.in_exclude_rect(x, y) {
            return HitAction::ForwardToGuest;
        }
        let edges = self.edge_resize_zone(x, y);
        if edges != XDG_RESIZE_EDGE_NONE {
            return HitAction::Resize(edges);
        }
        if self.traffic_lights_guard && self.in_traffic_lights_zone(x, y) {
            return HitAction::ForwardToGuest;
        }
        if self.in_drag_rect(x, y) {
            return HitAction::Move;
        }
        HitAction::ForwardToGuest
    }
}

/// Computes the visible window body rectangle (excluding transparent drop-shadow
/// margins) clamped strictly inside the surface bounds `(0..surface_w, 0..surface_h)`.
///
/// Used both for `wl_surface.set_input_region` (click-through outside window
/// body) and `xdg_surface.set_window_geometry`.
pub fn compute_input_region(
    surface_w: u32,
    surface_h: u32,
    explicit_body: Option<Rect>,
    shadow: ShadowInsets,
) -> Rect {
    let sw = i32::try_from(surface_w).unwrap_or(i32::MAX).max(1);
    let sh = i32::try_from(surface_h).unwrap_or(i32::MAX).max(1);

    let raw = if let Some(b) = explicit_body {
        if !b.is_empty() {
            b
        } else {
            Rect::new(0, 0, sw, sh)
        }
    } else {
        let x = shadow.left.clamp(0, sw - 1);
        let y = shadow.top.clamp(0, sh - 1);
        let w = sw.saturating_sub(x).saturating_sub(shadow.right.max(0));
        let h = sh.saturating_sub(y).saturating_sub(shadow.bottom.max(0));
        if w > 0 && h > 0 {
            Rect::new(x, y, w, h)
        } else {
            Rect::new(0, 0, sw, sh)
        }
    };

    let x0 = raw.x.clamp(0, sw - 1);
    let y0 = raw.y.clamp(0, sh - 1);
    let x1 = raw.x.saturating_add(raw.w).clamp(x0 + 1, sw);
    let y1 = raw.y.saturating_add(raw.h).clamp(y0 + 1, sh);
    Rect::new(x0, y0, x1 - x0, y1 - y0)
}

/// Computes the strictly opaque interior rectangle inset past rounded corner
/// radii for `wl_surface.set_opaque_region`. Returns `None` for translucent
/// glass surfaces or when the inset collapses to empty.
pub fn compute_inset_opaque_region(
    body: Rect,
    radii: CornerRadii,
    has_translucent_glass: bool,
) -> Option<Rect> {
    if has_translucent_glass || body.is_empty() {
        return None;
    }
    let inset_top = i32::from(radii.tl.max(radii.tr));
    let inset_bottom = i32::from(radii.bl.max(radii.br));
    let inset_left = i32::from(radii.tl.max(radii.bl));
    let inset_right = i32::from(radii.tr.max(radii.br));
    let w = body.w.saturating_sub(inset_left).saturating_sub(inset_right);
    let h = body.h.saturating_sub(inset_top).saturating_sub(inset_bottom);
    if w <= 0 || h <= 0 {
        return None;
    }
    Some(Rect::new(
        body.x.saturating_add(inset_left),
        body.y.saturating_add(inset_top),
        w,
        h,
    ))
}
