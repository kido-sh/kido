//! Wayland cursor shape mapping (`wp_cursor_shape_device_v1`) and built-in
//! `wl_shm` `ARGB8888` `24x24` fallback cursor renderer (default arrow plus
//! directional resize arrows) for compositors without `cursor-shape-v1`.

use std::collections::HashMap;

use crate::gbm::ShmBuffer;
use crate::hit_test::{
    XDG_RESIZE_EDGE_BOTTOM, XDG_RESIZE_EDGE_BOTTOM_LEFT, XDG_RESIZE_EDGE_BOTTOM_RIGHT,
    XDG_RESIZE_EDGE_LEFT, XDG_RESIZE_EDGE_RIGHT, XDG_RESIZE_EDGE_TOP, XDG_RESIZE_EDGE_TOP_LEFT,
    XDG_RESIZE_EDGE_TOP_RIGHT,
};

use super::protocols::{
    WP_CURSOR_SHAPE_DEFAULT, WP_CURSOR_SHAPE_E_RESIZE, WP_CURSOR_SHAPE_NE_RESIZE,
    WP_CURSOR_SHAPE_NW_RESIZE, WP_CURSOR_SHAPE_N_RESIZE, WP_CURSOR_SHAPE_SE_RESIZE,
    WP_CURSOR_SHAPE_SW_RESIZE, WP_CURSOR_SHAPE_S_RESIZE, WP_CURSOR_SHAPE_W_RESIZE,
};

pub const CURSOR_DIM: u32 = 24;
pub const CURSOR_BYTES: usize = (CURSOR_DIM as usize) * (CURSOR_DIM as usize) * 4;

/// Maps an `xdg_toplevel.resize_edge` bitmask to the official
/// `wp_cursor_shape_device_v1.shape` enum value from `cursor-shape-v1.xml`.
pub fn cursor_shape_for_resize_edges(edges: u32) -> u32 {
    match edges {
        XDG_RESIZE_EDGE_TOP => WP_CURSOR_SHAPE_N_RESIZE,
        XDG_RESIZE_EDGE_BOTTOM => WP_CURSOR_SHAPE_S_RESIZE,
        XDG_RESIZE_EDGE_LEFT => WP_CURSOR_SHAPE_W_RESIZE,
        XDG_RESIZE_EDGE_RIGHT => WP_CURSOR_SHAPE_E_RESIZE,
        XDG_RESIZE_EDGE_TOP_LEFT => WP_CURSOR_SHAPE_NW_RESIZE,
        XDG_RESIZE_EDGE_TOP_RIGHT => WP_CURSOR_SHAPE_NE_RESIZE,
        XDG_RESIZE_EDGE_BOTTOM_LEFT => WP_CURSOR_SHAPE_SW_RESIZE,
        XDG_RESIZE_EDGE_BOTTOM_RIGHT => WP_CURSOR_SHAPE_SE_RESIZE,
        _ => WP_CURSOR_SHAPE_DEFAULT,
    }
}

/// Distinct visual cursor glyphs rendered for the `wl_shm` fallback path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShmCursorKind {
    Default,
    ResizeNS,
    ResizeEW,
    ResizeNWSE,
    ResizeNESW,
}

impl ShmCursorKind {
    pub fn from_wp_shape(shape: u32) -> Self {
        match shape {
            WP_CURSOR_SHAPE_N_RESIZE | WP_CURSOR_SHAPE_S_RESIZE => Self::ResizeNS,
            WP_CURSOR_SHAPE_E_RESIZE | WP_CURSOR_SHAPE_W_RESIZE => Self::ResizeEW,
            WP_CURSOR_SHAPE_NW_RESIZE | WP_CURSOR_SHAPE_SE_RESIZE => Self::ResizeNWSE,
            WP_CURSOR_SHAPE_NE_RESIZE | WP_CURSOR_SHAPE_SW_RESIZE => Self::ResizeNESW,
            _ => Self::Default,
        }
    }

    /// Surface-local cursor hotspot `(x, y)` passed to `wl_pointer.set_cursor`.
    pub const fn hotspot(self) -> (i32, i32) {
        match self {
            Self::Default => (1, 1),
            Self::ResizeNS | Self::ResizeEW | Self::ResizeNWSE | Self::ResizeNESW => (12, 12),
        }
    }
}

/// Owned immutable `wl_shm` cursor backing buffer and Wayland object ID.
pub struct ShmCursorSlot {
    pub _buf: ShmBuffer,
    pub buffer_id: u32,
}

/// Lazily initialized `wl_surface` + per-shape `wl_shm` cursor cache.
#[derive(Default)]
pub struct ShmCursorCache {
    pub surface_id: Option<u32>,
    pub slots: HashMap<ShmCursorKind, ShmCursorSlot>,
    pub last_attached: Option<ShmCursorKind>,
}

const ARROW_GLYPH: [&str; 24] = [
    "........................",
    ".BB.....................",
    ".BWB....................",
    ".BWWB...................",
    ".BWWWB..................",
    ".BWWWWB.................",
    ".BWWWWWB................",
    ".BWWWWWWB...............",
    ".BWWWWWWWB..............",
    ".BWWWWWWWWB.............",
    ".BWWWWWWWWWB............",
    ".BWWWWWWWWWWB...........",
    ".BWWWWWWWWWWWB..........",
    ".BWWWWWWBBBBBBB.........",
    ".BWWWBWWB...............",
    ".BWWB.BWWB..............",
    ".BWB..BWWB..............",
    ".BB....BWWB.............",
    ".......BWWB.............",
    "........BWWB............",
    "........BWWB............",
    ".........BB.............",
    "........................",
    "........................",
];

const RESIZE_NS_GLYPH: [&str; 24] = [
    "........................",
    "........................",
    "............B...........",
    "...........BWB..........",
    "..........BWWWB.........",
    ".........BWWWWWB........",
    "........BWWWWWWWB.......",
    ".......BWWWWWWWWWB......",
    ".......BBBBWWWBBBB......",
    "..........BWWWB.........",
    "..........BWWWB.........",
    "..........BWWWB.........",
    "..........BWWWB.........",
    "..........BWWWB.........",
    "..........BWWWB.........",
    "..........BWWWB.........",
    ".......BBBBWWWBBBB......",
    ".......BWWWWWWWWWB......",
    "........BWWWWWWWB.......",
    ".........BWWWWWB........",
    "..........BWWWB.........",
    "...........BWB..........",
    "............B...........",
    "........................",
];

#[inline]
fn diag_nwse_is_white(x: i32, y: i32) -> bool {
    let sum = x + y;
    let in_tl_head = x >= 5 && y >= 5 && sum <= 14;
    let in_br_head = x <= 19 && y <= 19 && sum >= 34;
    let in_shaft = (13..=35).contains(&sum) && (x - y).abs() <= 1;
    in_tl_head || in_br_head || in_shaft
}

fn glyph_pixel_from_rows(rows: &[&str; 24], x: usize, y: usize) -> u8 {
    rows[y].as_bytes()[x]
}

fn glyph_pixel_diag(x: i32, y: i32, mirror_x: bool) -> u8 {
    let mx = if mirror_x { 24 - x } else { x };
    if diag_nwse_is_white(mx, y) {
        return b'W';
    }
    for dy in -1..=1 {
        for dx in -1..=1 {
            if dx == 0 && dy == 0 {
                continue;
            }
            if diag_nwse_is_white(mx + dx, y + dy) {
                return b'B';
            }
        }
    }
    b'.'
}

/// Renders a crisp `24x24` premultiplied `WL_SHM_FORMAT_ARGB8888` (little-endian
/// `B, G, R, A`) cursor image with a 1 px solid black border and pure white fill.
pub fn render_shm_cursor_ar24(kind: ShmCursorKind) -> [u8; CURSOR_BYTES] {
    let mut grid = [[b'.'; 24]; 24];
    for (y, row) in grid.iter_mut().enumerate() {
        for (x, cell) in row.iter_mut().enumerate() {
            *cell = match kind {
                ShmCursorKind::Default => glyph_pixel_from_rows(&ARROW_GLYPH, x, y),
                ShmCursorKind::ResizeNS => glyph_pixel_from_rows(&RESIZE_NS_GLYPH, x, y),
                ShmCursorKind::ResizeEW => glyph_pixel_from_rows(&RESIZE_NS_GLYPH, y, x),
                ShmCursorKind::ResizeNWSE => glyph_pixel_diag(x as i32, y as i32, false),
                ShmCursorKind::ResizeNESW => glyph_pixel_diag(x as i32, y as i32, true),
            };
        }
    }

    let mut out = [0u8; CURSOR_BYTES];
    for y in 0..24usize {
        for x in 0..24usize {
            let px: [u8; 4] = match grid[y][x] {
                b'W' => [0xFF, 0xFF, 0xFF, 0xFF],
                b'B' => [0x00, 0x00, 0x00, 0xFF],
                _ => {
                    // Add a subtle 1 px bottom-right shadow outside opaque border pixels.
                    let has_shadow = (x > 0 && grid[y][x - 1] == b'B')
                        || (y > 0 && grid[y - 1][x] == b'B')
                        || (x > 0 && y > 0 && grid[y - 1][x - 1] == b'B');
                    if has_shadow {
                        [0x00, 0x00, 0x00, 0x48]
                    } else {
                        [0x00, 0x00, 0x00, 0x00]
                    }
                }
            };
            let off = (y * 24 + x) * 4;
            out[off..off + 4].copy_from_slice(&px);
        }
    }
    out
}
