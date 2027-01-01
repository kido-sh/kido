//! Hybrid `disp0..3` Home + Focus + Page Head display scheduler.
//!
//! Assigns macOS windows across four static virtual displays:
//! - `Disp0Home` (`1280x800`): Home/menubar/dock and stacked parked windows
//!   (`suspended`, `minimized`, or beyond `max_live_windows`).
//! - `Disp1Focus` (`<= 4096`): Dedicated Focus Head hosting the active focused
//!   toplevel root inset by `(gutter, gutter)` for drop-shadow aprons, co-located
//!   with its attached `ModalChild` dialogs and `PopupSubsurface` children.
//! - `Disp2Page` / `Disp3Page` (`<= 4096` V3D-safe): Skyline bottom-left
//!   non-overlapping packed background pages with `48..=64 pt` shadow gutters,
//!   preserving existing background cell placements across focus changes.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use crate::protocol::{next_generation, WindowRoleKind};

/// Maximum pixel dimension per axis across all virtual heads (matches V3D
/// `V3D_MAX_IMAGE_DIMENSION = 4096`).
pub const MAX_HEAD_DIM: u32 = 4096;

/// Minimum and maximum shadow gutter margins in logical points.
pub const MIN_GUTTER_PT: u32 = 48;
pub const MAX_GUTTER_PT: u32 = 64;
pub const DEFAULT_GUTTER_PT: u32 = 56;
pub const DEFAULT_MAX_LIVE_WINDOWS: usize = 6;

const HOME_PX: (u32, u32) = (1280, 800);
const PARK_ANCHOR: (i64, i64) = (64, 64);

type Size = (u32, u32);
type Windows<'a> = BTreeMap<u32, &'a SchedWindowInput>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum DisplayHeadId {
    Disp0Home = 0,
    Disp1Focus = 1,
    Disp2Page = 2,
    Disp3Page = 3,
}

use self::DisplayHeadId::{Disp0Home, Disp1Focus, Disp2Page, Disp3Page};
use crate::protocol::WindowRoleKind::{ModalChild, PopupSubsurface};

/// Configuration for the static `disp0..3` virtual display topology.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchedulerConfig {
    pub focus_px: Size,
    pub page_px: Size,
    pub guest_scale: u32,
    pub gutter_pt: u32,
    pub max_live_windows: usize,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            focus_px: (1920, 1080),
            page_px: (1920, 1080),
            guest_scale: 1,
            gutter_pt: DEFAULT_GUTTER_PT,
            max_live_windows: DEFAULT_MAX_LIVE_WINDOWS,
        }
    }
}

/// Scheduling input describing one live guest window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchedWindowInput {
    pub wid: u32,
    pub role: WindowRoleKind,
    pub parent_wid: Option<u32>,
    pub width: u32,
    pub height: u32,
    pub rel_offset: (i32, i32),
    pub focused: bool,
    pub suspended: bool,
    pub minimized: bool,
    pub last_active_seq: u64,
}

/// Head-local logical rectangle in points.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeadRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl HeadRect {
    fn right(&self) -> u32 {
        self.x.saturating_add(self.width)
    }

    fn bottom(&self) -> u32 {
        self.y.saturating_add(self.height)
    }

    fn intersects_with_gutter(&self, other: &Self, gutter: u32) -> bool {
        let ax0 = self.x.saturating_sub(gutter);
        let ay0 = self.y.saturating_sub(gutter);
        let ax1 = self.right().saturating_add(gutter);
        let ay1 = self.bottom().saturating_add(gutter);
        ax0 < other.right() && other.x < ax1 && ay0 < other.bottom() && other.y < ay1
    }
}

/// Computed display assignment for one window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placement {
    pub head: DisplayHeadId,
    pub cell_rect: HeadRect,
    pub parked: bool,
    pub active_focus: bool,
    pub relative_offset: Option<(i32, i32)>,
}

/// AX move/resize operation emitted only for movable windows whose target head,
/// position, or clamped cell size changed (never emitted for `PopupSubsurface`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AxMove {
    pub wid: u32,
    pub head: DisplayHeadId,
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DismissReason {
    ParentMissing,
    ParentParked,
    Hidden,
}

/// Delta orphan-prevention and re-attach actions for child windows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ChildLifecycleAction {
    ReparentModalToToplevel {
        wid: u32,
    },
    ReattachModalToParent {
        wid: u32,
        parent_wid: u32,
    },
    DismissOrParkSubsurface {
        wid: u32,
        parent_wid: Option<u32>,
        reason: DismissReason,
    },
}

/// Complete deterministic output of a `DisplayHeadScheduler::recompute` pass.
#[derive(Debug, Clone)]
pub struct SchedulePlan {
    pub layout_generation: u32,
    pub head_active_mask: u8,
    pub placements: Arc<BTreeMap<u32, Placement>>,
    pub moves: Vec<AxMove>,
    pub actions: Vec<ChildLifecycleAction>,
}

/// Estimated graphics memory footprint across active scanouts, live GBM pools,
/// and the shared 480x270 A/B backdrop texture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryBudget {
    pub scanout_bytes: u64,
    pub gbm_single_bytes: u64,
    pub backdrop_bytes: u64,
    pub double_buffered_bytes: u64,
    pub triple_buffered_bytes: u64,
}

impl SchedWindowInput {
    fn visible(&self) -> bool {
        !self.suspended && !self.minimized && self.width != 0 && self.height != 0
    }

    /// Clamps a window into `bounds` using `i64` origin math to prevent overflow.
    fn bounded(&self, bounds: Size, origin: (i64, i64), clip: bool) -> HeadRect {
        let (bw, bh) = (i64::from(bounds.0), i64::from(bounds.1));
        let (w, h) = (i64::from(self.width), i64::from(self.height));
        let (x, width) = if clip {
            let x0 = origin.0.clamp(0, bw);
            let x1 = origin.0.saturating_add(w).clamp(x0, bw);
            (x0, x1 - x0)
        } else {
            let width = w.min(bw);
            (origin.0.clamp(0, bw - width), width)
        };
        let (y, height) = if clip {
            let y0 = origin.1.clamp(0, bh);
            let y1 = origin.1.saturating_add(h).clamp(y0, bh);
            (y0, y1 - y0)
        } else {
            let height = h.min(bh);
            (origin.1.clamp(0, bh - height), height)
        };
        HeadRect {
            x: x as u32,
            y: y as u32,
            width: width as u32,
            height: height as u32,
        }
    }
}

impl Placement {
    fn ax_move(&self, wid: u32) -> AxMove {
        AxMove {
            wid,
            head: self.head,
            x: self.cell_rect.x,
            y: self.cell_rect.y,
            width: self.cell_rect.width,
            height: self.cell_rect.height,
        }
    }
}

#[derive(Clone, Copy)]
struct Segment {
    x: u32,
    y: u32,
    width: u32,
}

/// Bottom-left Skyline packer with gutter-aware fixed-cell reservation so
/// surviving background windows stay pinned in place across focus changes.
#[derive(Clone)]
struct Skyline {
    width: u32,
    height: u32,
    gutter: u32,
    segments: Vec<Segment>,
    occupied: Vec<HeadRect>,
}

impl Skyline {
    fn new((width, height): Size, gutter: u32) -> Self {
        Self {
            width,
            height,
            gutter,
            segments: vec![Segment { x: 0, y: 0, width }],
            occupied: Vec::new(),
        }
    }

    fn max_cell_dims(&self) -> Size {
        (
            self.width.saturating_sub(2 * self.gutter),
            self.height.saturating_sub(2 * self.gutter),
        )
    }

    /// Removes a previously reserved/inserted cell and rebuilds the skyline envelope.
    fn remove(&mut self, rect: HeadRect) {
        let Some(pos) = self.occupied.iter().position(|&o| o == rect) else {
            return;
        };
        self.occupied.swap_remove(pos);
        self.segments.clear();
        self.segments.push(Segment {
            x: 0,
            y: 0,
            width: self.width,
        });
        let g = self.gutter;
        let kept = self.occupied.clone();
        for o in kept {
            self.raise_span(o.x - g, o.right() + g, o.bottom() + g);
        }
    }

    /// Reserves an existing placement in place if it fits within page margins
    /// without violating the `2 * gutter` cell-to-cell apron gap.
    fn try_reserve(&mut self, rect: HeadRect) -> bool {
        let g = self.gutter;
        if rect.width == 0
            || rect.height == 0
            || rect.x < g
            || rect.y < g
            || rect.right() + g > self.width
            || rect.bottom() + g > self.height
        {
            return false;
        }
        if self
            .occupied
            .iter()
            .any(|o| o.intersects_with_gutter(&rect, 2 * g))
        {
            return false;
        }
        self.occupied.push(rect);
        let rx0 = rect.x - g;
        let rx1 = rect.right() + g;
        let new_y = rect.bottom() + g;
        self.raise_span(rx0, rx1, new_y);
        true
    }

    fn insert(&mut self, w: u32, h: u32) -> Option<HeadRect> {
        let g = self.gutter;
        let (max_w, max_h) = self.max_cell_dims();
        if w == 0 || h == 0 || max_w == 0 || max_h == 0 {
            return None;
        }
        let cw = w.min(max_w);
        let ch = h.min(max_h);
        let padded_w = cw + 2 * g;
        let padded_h = ch + 2 * g;

        let mut best: Option<(u32, u32)> = None;
        for i in 0..self.segments.len() {
            let x = self.segments[i].x;
            if x + padded_w > self.width {
                continue;
            }
            let mut y = 0u32;
            let mut j = i;
            let mut rem = padded_w;
            while rem > 0 && j < self.segments.len() {
                y = y.max(self.segments[j].y);
                rem = rem.saturating_sub(self.segments[j].width);
                j += 1;
            }
            if rem > 0 || y + padded_h > self.height {
                continue;
            }
            if best.is_none_or(|(by, bx)| (y, x) < (by, bx)) {
                best = Some((y, x));
            }
        }

        // If pinned lower-row survivors raised skyline segments above vacated holes,
        // scan candidate coordinates formed by `(0, occupied edges)` against `occupied`
        // with `2 * g` apron separation so fragmented pages stay packable.
        if best.is_none() {
            let mut xs = Vec::with_capacity(self.occupied.len() + 1);
            let mut ys = Vec::with_capacity(self.occupied.len() + 1);
            xs.push(0u32);
            ys.push(0u32);
            for o in &self.occupied {
                xs.push(o.right() + g);
                ys.push(o.bottom() + g);
            }
            for &y in &ys {
                if y + padded_h > self.height {
                    continue;
                }
                for &x in &xs {
                    if x + padded_w > self.width {
                        continue;
                    }
                    let cand = HeadRect {
                        x: x + g,
                        y: y + g,
                        width: cw,
                        height: ch,
                    };
                    if !self
                        .occupied
                        .iter()
                        .any(|o| o.intersects_with_gutter(&cand, 2 * g))
                        && best.is_none_or(|(by, bx)| (y, x) < (by, bx))
                    {
                        best = Some((y, x));
                    }
                }
            }
        }

        let (y, x) = best?;
        let rect = HeadRect {
            x: x + g,
            y: y + g,
            width: cw,
            height: ch,
        };
        self.occupied.push(rect);
        self.raise_span(x, x + padded_w, y + padded_h);
        Some(rect)
    }

    fn raise_span(&mut self, span_x0: u32, span_x1: u32, min_y: u32) {
        let mut next = Vec::with_capacity(self.segments.len() + 2);
        for seg in self.segments.drain(..) {
            let sx0 = seg.x;
            let sx1 = seg.x + seg.width;
            if sx1 <= span_x0 || sx0 >= span_x1 {
                next.push(seg);
                continue;
            }
            if sx0 < span_x0 {
                next.push(Segment {
                    x: sx0,
                    y: seg.y,
                    width: span_x0 - sx0,
                });
            }
            let mid_x0 = sx0.max(span_x0);
            let mid_x1 = sx1.min(span_x1);
            if mid_x1 > mid_x0 {
                next.push(Segment {
                    x: mid_x0,
                    y: seg.y.max(min_y),
                    width: mid_x1 - mid_x0,
                });
            }
            if sx1 > span_x1 {
                next.push(Segment {
                    x: span_x1,
                    y: seg.y,
                    width: sx1 - span_x1,
                });
            }
        }
        // Coalesce adjacent segments at the same height.
        for seg in next {
            if let Some(last) = self.segments.last_mut() {
                if last.y == seg.y && last.x + last.width == seg.x {
                    last.width += seg.width;
                    continue;
                }
            }
            self.segments.push(seg);
        }
    }
}

/// Deterministic hybrid `disp0..3` scheduler.
pub struct DisplayHeadScheduler {
    heads_px: [Size; 4],
    guest_scale: u32,
    gutter: u32,
    max_live: usize,
    layout_generation: u32,
    previous: Arc<BTreeMap<u32, Placement>>,
    last_emitted_moves: BTreeMap<u32, AxMove>,
    previous_actions: BTreeSet<ChildLifecycleAction>,
    detached_modals: BTreeSet<u32>,
}

impl DisplayHeadScheduler {
    pub fn new(config: SchedulerConfig) -> Self {
        let clamp = |(w, h): Size| (w.clamp(1, MAX_HEAD_DIM), h.clamp(1, MAX_HEAD_DIM));
        let page = clamp(config.page_px);
        Self {
            heads_px: [HOME_PX, clamp(config.focus_px), page, page],
            guest_scale: config.guest_scale.max(1),
            gutter: config.gutter_pt.clamp(MIN_GUTTER_PT, MAX_GUTTER_PT),
            max_live: config.max_live_windows,
            layout_generation: 0,
            previous: Arc::new(BTreeMap::new()),
            last_emitted_moves: BTreeMap::new(),
            previous_actions: BTreeSet::new(),
            detached_modals: BTreeSet::new(),
        }
    }

    pub fn head_px(&self, head: DisplayHeadId) -> Size {
        self.heads_px[head as usize]
    }

    pub fn head_bounds_pt(&self, head: DisplayHeadId) -> Size {
        let (w, h) = self.head_px(head);
        (
            (w / self.guest_scale).max(1),
            (h / self.guest_scale).max(1),
        )
    }

    pub fn layout_generation(&self) -> u32 {
        self.layout_generation
    }

    /// Walks up visible `parent_wid` links, returning `(root_wid, depth)` or
    /// `None` on a cyclic chain (fail-closed). Stops at hidden/minimized parents
    /// so a visible focused `ModalChild` can take `Disp1Focus` when its parent is
    /// minimized.
    fn root_and_depth(wid: u32, windows: &Windows<'_>) -> Option<(u32, usize)> {
        let mut cur = wid;
        for d in 0..=windows.len() {
            let w = windows.get(&cur)?;
            let Some(pid) = w.parent_wid.filter(|&p| {
                p != cur && windows.get(&p).is_some_and(|pw| pw.visible())
            }) else {
                return Some((cur, d));
            };
            cur = pid;
        }
        None
    }

    fn focus_apron_box(&self) -> (u32, u32, u32, u32) {
        let (bw, bh) = self.head_bounds_pt(Disp1Focus);
        let gx = self.gutter.min(bw.saturating_sub(1) / 2);
        let gy = self.gutter.min(bh.saturating_sub(1) / 2);
        (gx, gy, bw.saturating_sub(2 * gx).max(1), bh.saturating_sub(2 * gy).max(1))
    }

    fn child_rect(&self, w: &SchedWindowInput, parent: Placement, clip: bool) -> HeadRect {
        let origin = (
            i64::from(parent.cell_rect.x) + i64::from(w.rel_offset.0),
            i64::from(parent.cell_rect.y) + i64::from(w.rel_offset.1),
        );
        if !clip && parent.head == Disp1Focus {
            let (gx, gy, avail_w, avail_h) = self.focus_apron_box();
            let mut r = w.bounded(
                (avail_w, avail_h),
                (origin.0 - i64::from(gx), origin.1 - i64::from(gy)),
                false,
            );
            r.x += gx;
            r.y += gy;
            return r;
        }
        w.bounded(self.head_bounds_pt(parent.head), origin, clip)
    }

    /// Places a focused root inset by `(gutter, gutter)` on `Disp1Focus` so
    /// drop shadows and negative-offset popups are never clipped at `(0, 0)`
    /// and keyed matte requests always have `>= 1 px` apron margin.
    fn focus_root_rect(&self, w: &SchedWindowInput) -> HeadRect {
        let (gx, gy, avail_w, avail_h) = self.focus_apron_box();
        HeadRect {
            x: gx,
            y: gy,
            width: w.width.min(avail_w),
            height: w.height.min(avail_h),
        }
    }

    pub fn recompute(&mut self, inputs: &[SchedWindowInput]) -> SchedulePlan {
        let mut windows: Windows<'_> = BTreeMap::new();
        for w in inputs {
            windows.insert(w.wid, w);
        }

        // Compute cycle-free (visible ancestor root, depth) for every window.
        let mut ancestry: BTreeMap<u32, (u32, usize)> = BTreeMap::new();
        for &wid in windows.keys() {
            if let Some(rd) = Self::root_and_depth(wid, &windows) {
                ancestry.insert(wid, rd);
            }
        }

        // Select the focused root. A focused PopupSubsurface or ModalChild promotes
        // its owning visible ancestor onto Disp1Focus; an orphaned PopupSubsurface
        // can never become a focus root.
        let focus_root = windows
            .values()
            .filter(|w| w.visible() && w.focused)
            .filter_map(|w| {
                let (r, _) = *ancestry.get(&w.wid)?;
                windows
                    .get(&r)
                    .filter(|rw| rw.visible() && rw.role != PopupSubsurface)
                    .map(|_| (w, r))
            })
            .max_by_key(|(w, _)| (w.last_active_seq, Reverse(w.wid)))
            .map(|(_, r)| r);

        // Partition visible cycle-free windows into:
        // 1. Focus family (ordered by depth ascending so root precedes children).
        // 2. Background movable trees grouped by visible root (admitted atomically by
        //    tree-max MRU so a live parent never silently parks its modal children).
        // 3. Background popups (placed only if their parent was placed).
        let mut focus_family: Vec<u32> = Vec::new();
        let mut bg_trees_map: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        let mut bg_popups: Vec<u32> = Vec::new();
        for w in windows
            .values()
            .filter(|w| w.visible() && ancestry.contains_key(&w.wid))
        {
            let root = ancestry[&w.wid].0;
            if focus_root == Some(root) {
                focus_family.push(w.wid);
            } else if w.role == PopupSubsurface {
                bg_popups.push(w.wid);
            } else {
                bg_trees_map.entry(root).or_default().push(w.wid);
            }
        }
        focus_family.sort_by_key(|&wid| (ancestry[&wid].1, Reverse(windows[&wid].last_active_seq), wid));
        bg_popups.sort_by_key(|&wid| (ancestry[&wid].1, wid));

        let mut pages = [
            (Disp2Page, Skyline::new(self.head_bounds_pt(Disp2Page), self.gutter)),
            (Disp3Page, Skyline::new(self.head_bounds_pt(Disp3Page), self.gutter)),
        ];
        let mut placed: BTreeMap<u32, Placement> = BTreeMap::new();
        let mut slots = self.max_live;
        let mut current_actions: BTreeSet<ChildLifecycleAction> = BTreeSet::new();

        // 1. Place focus root and its attached modals/popups on Disp1Focus.
        for wid in focus_family {
            let w = windows[&wid];
            let popup = w.role == PopupSubsurface;
            let parent = w.parent_wid.and_then(|pid| placed.get(&pid).copied());
            if popup && parent.is_none() {
                continue;
            }
            let active_focus = focus_root == Some(wid);
            let (head, cell_rect) = if active_focus {
                if slots == 0 {
                    continue;
                }
                slots -= 1;
                (Disp1Focus, self.focus_root_rect(w))
            } else if let Some(p) = parent {
                if !popup {
                    if slots == 0 {
                        continue;
                    }
                    slots -= 1;
                }
                (p.head, self.child_rect(w, p, popup))
            } else {
                continue;
            };
            placed.insert(
                wid,
                Placement {
                    head,
                    cell_rect,
                    parked: false,
                    active_focus,
                    relative_offset: popup.then_some(w.rel_offset),
                },
            );
        }

        // 2. Admit background movable families atomically ranked by tree-max MRU.
        let mut bg_trees: Vec<(u64, u32, Vec<u32>)> = bg_trees_map
            .into_iter()
            .map(|(root, mut members)| {
                members.sort_by_key(|&wid| (ancestry[&wid].1, Reverse(windows[&wid].last_active_seq), wid));
                let tree_seq = members
                    .iter()
                    .map(|&wid| windows[&wid].last_active_seq)
                    .max()
                    .unwrap_or(0);
                (tree_seq, root, members)
            })
            .collect();
        bg_trees.sort_by_key(|(seq, root, _)| (Reverse(*seq), *root));

        // 2a. Reserve surviving page cells for trees within the nominal MRU slot budget,
        //     prioritizing unchanged-size survivors before resized survivors so a grown
        //     window never evicts an unchanged cell.
        let mut preview_slots = slots;
        let mut survivor_order: Vec<u32> = Vec::new();
        for (_, _, members) in &bg_trees {
            if members.len() <= preview_slots {
                preview_slots -= members.len();
                for &wid in members {
                    if self
                        .previous
                        .get(&wid)
                        .is_some_and(|p| !p.parked && matches!(p.head, Disp2Page | Disp3Page))
                    {
                        survivor_order.push(wid);
                    }
                }
            }
        }
        survivor_order.sort_by_key(|&wid| {
            let w = windows[&wid];
            let prev = self.previous[&wid];
            let page_idx = usize::from(prev.head == Disp3Page);
            let (max_w, max_h) = pages[page_idx].1.max_cell_dims();
            let resized = w.width.min(max_w) != prev.cell_rect.width
                || w.height.min(max_h) != prev.cell_rect.height;
            (resized, Reverse(w.last_active_seq), wid)
        });
        let mut reserved: BTreeMap<u32, (DisplayHeadId, HeadRect)> = BTreeMap::new();
        for wid in survivor_order {
            let w = windows[&wid];
            let prev = self.previous[&wid];
            let page_idx = usize::from(prev.head == Disp3Page);
            let (max_w, max_h) = pages[page_idx].1.max_cell_dims();
            let want = HeadRect {
                x: prev.cell_rect.x,
                y: prev.cell_rect.y,
                width: w.width.min(max_w),
                height: w.height.min(max_h),
            };
            if pages[page_idx].1.try_reserve(want) {
                reserved.insert(wid, (prev.head, want));
            }
        }

        // 2b. Place each background family atomically (parent before children) and debit
        //     `slots` ONLY when the entire tree fits; if any member fails to fit, roll back
        //     and free its reserved cells so smaller subsequent trees can still be admitted.
        for (_, _, members) in bg_trees {
            if members.len() > slots {
                for &wid in &members {
                    if let Some((head, rect)) = reserved.remove(&wid) {
                        pages[usize::from(head == Disp3Page)].1.remove(rect);
                    }
                }
                continue;
            }
            let saved_pages = pages.clone();
            let mut tree_placed: Vec<(u32, DisplayHeadId, HeadRect)> =
                Vec::with_capacity(members.len());
            let mut all_fit = true;
            for &wid in &members {
                if let Some(&(head, rect)) = reserved.get(&wid) {
                    tree_placed.push((wid, head, rect));
                } else {
                    let w = windows[&wid];
                    if let Some((head, rect)) = pages
                        .iter_mut()
                        .find_map(|(head, skyline)| skyline.insert(w.width, w.height).map(|r| (*head, r)))
                    {
                        tree_placed.push((wid, head, rect));
                    } else {
                        all_fit = false;
                        break;
                    }
                }
            }
            if all_fit {
                slots -= members.len();
                for (wid, head, cell_rect) in tree_placed {
                    placed.insert(
                        wid,
                        Placement {
                            head,
                            cell_rect,
                            parked: false,
                            active_focus: false,
                            relative_offset: None,
                        },
                    );
                }
            } else {
                pages = saved_pages;
                for &wid in &members {
                    if let Some((head, rect)) = reserved.remove(&wid) {
                        let page_idx = usize::from(head == Disp3Page);
                        pages[page_idx].1.remove(rect);
                    }
                }
            }
        }

        // 3. Place background popups relative to their live page parent.
        for wid in bg_popups {
            let w = windows[&wid];
            let Some(p) = w.parent_wid.and_then(|pid| placed.get(&pid).copied()) else {
                continue;
            };
            placed.insert(
                wid,
                Placement {
                    head: p.head,
                    cell_rect: self.child_rect(w, p, true),
                    parked: false,
                    active_focus: false,
                    relative_offset: Some(w.rel_offset),
                },
            );
        }

        self.last_emitted_moves
            .retain(|wid, _| windows.contains_key(wid));
        let mut mask = 1u8; // Disp0Home stays active for menubar/dock/parked apps.
        let mut moves = Vec::new();
        let mut changed = self.previous.len() != windows.len();
        let mut next_detached: BTreeSet<u32> = BTreeSet::new();

        for (&wid, &w) in &windows {
            let popup = w.role == PopupSubsurface;
            let parent_live = w
                .parent_wid
                .is_some_and(|pid| placed.get(&pid).is_some_and(|pp| !pp.parked));
            let p = placed.entry(wid).or_insert_with(|| Placement {
                head: Disp0Home,
                // Preserve unclipped (width, height) when parked so restoring never shrinks it.
                cell_rect: HeadRect {
                    x: PARK_ANCHOR.0 as u32,
                    y: PARK_ANCHOR.1 as u32,
                    width: w.width,
                    height: w.height,
                },
                parked: true,
                active_focus: false,
                relative_offset: popup.then_some(w.rel_offset),
            });

            if w.role == ModalChild {
                if !p.parked {
                    if let Some(pid) = w.parent_wid {
                        if !parent_live {
                            current_actions
                                .insert(ChildLifecycleAction::ReparentModalToToplevel { wid });
                            next_detached.insert(wid);
                        } else if self.detached_modals.contains(&wid) {
                            current_actions.insert(ChildLifecycleAction::ReattachModalToParent {
                                wid,
                                parent_wid: pid,
                            });
                        }
                    }
                } else if self.detached_modals.contains(&wid) {
                    // Retain detached tracking while parked/minimized so restore still re-attaches.
                    next_detached.insert(wid);
                }
            } else if popup && p.parked {
                let reason = if !w.parent_wid.is_some_and(|id| windows.contains_key(&id)) {
                    DismissReason::ParentMissing
                } else if !w.visible() {
                    DismissReason::Hidden
                } else {
                    DismissReason::ParentParked
                };
                current_actions.insert(ChildLifecycleAction::DismissOrParkSubsurface {
                    wid,
                    parent_wid: w.parent_wid,
                    reason,
                });
            }

            mask |= 1u8 << (p.head as u8);
            let old = self.previous.get(&wid);
            changed |= old != Some(p);

            // Never emit AX moves for PopupSubsurface or hidden/minimized/0x0 windows;
            // diff against last_emitted_moves so un-minimizing into a parked slot still moves it.
            if !popup && w.visible() {
                let target = p.ax_move(wid);
                if self.last_emitted_moves.get(&wid) != Some(&target) {
                    moves.push(target);
                    self.last_emitted_moves.insert(wid, target);
                }
            }
        }
        self.detached_modals = next_detached;

        moves.sort_unstable_by_key(|m| (Reverse(windows[&m.wid].last_active_seq), m.wid));

        // Emit only newly-triggered child lifecycle actions (delta parity with moves).
        let actions: Vec<ChildLifecycleAction> = current_actions
            .difference(&self.previous_actions)
            .copied()
            .collect();
        self.previous_actions = current_actions;

        if changed {
            self.layout_generation = next_generation(self.layout_generation);
        }

        let placements = Arc::new(placed);
        self.previous = Arc::clone(&placements);

        SchedulePlan {
            layout_generation: self.layout_generation,
            head_active_mask: mask,
            placements,
            moves,
            actions,
        }
    }

    /// Estimates BGRA8 scanout, host GBM pool, and shared 480x270 A/B backdrop bytes.
    pub fn estimate_memory_bytes(&self, plan: &SchedulePlan) -> MemoryBudget {
        let bytes = |(w, h): Size| 4 * u64::from(w) * u64::from(h);
        let px = |n: u32| n.saturating_mul(self.guest_scale).min(MAX_HEAD_DIM);

        let scanout_bytes: u64 = self
            .heads_px
            .iter()
            .enumerate()
            .filter(|(i, _)| (plan.head_active_mask & (1u8 << *i)) != 0)
            .map(|(_, &size)| bytes(size))
            .sum();

        let gbm_single_bytes: u64 = plan
            .placements
            .values()
            .filter(|p| !p.parked)
            .map(|p| bytes((px(p.cell_rect.width), px(p.cell_rect.height))))
            .sum();

        let backdrop_bytes = 2 * bytes((480, 270));
        let fixed = scanout_bytes + backdrop_bytes;

        MemoryBudget {
            scanout_bytes,
            gbm_single_bytes,
            backdrop_bytes,
            double_buffered_bytes: fixed + 2 * gbm_single_bytes,
            triple_buffered_bytes: fixed + 3 * gbm_single_bytes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::WindowRoleKind::Toplevel;
    use ChildLifecycleAction::*;

    fn win(wid: u32) -> SchedWindowInput {
        SchedWindowInput {
            wid,
            role: Toplevel,
            parent_wid: None,
            width: 600,
            height: 400,
            rel_offset: (0, 0),
            focused: false,
            suspended: false,
            minimized: false,
            last_active_seq: u64::from(wid),
        }
    }

    #[test]
    fn focus_apron_offset_and_popup_focus_promotes_parent_root() {
        let mut s = DisplayHeadScheduler::new(SchedulerConfig::default());
        let parent = SchedWindowInput { width: 1200, height: 800, ..win(1) };
        let popover = SchedWindowInput {
            role: PopupSubsurface,
            parent_wid: Some(1),
            width: 240,
            height: 180,
            rel_offset: (-24, 48),
            focused: true,
            ..win(2)
        };
        let modal = SchedWindowInput {
            role: ModalChild,
            parent_wid: Some(1),
            width: 400,
            height: 260,
            rel_offset: (-100, -80),
            ..win(3)
        };

        let plan = s.recompute(&[parent, popover, modal]);
        let p1 = plan.placements[&1];
        let p2 = plan.placements[&2];
        let p3 = plan.placements[&3];

        // Focused root AND attached Disp1Focus modals stay inside the (gutter, gutter) apron box.
        assert_eq!(p1.head, Disp1Focus);
        assert_eq!((p1.cell_rect.x, p1.cell_rect.y), (DEFAULT_GUTTER_PT, DEFAULT_GUTTER_PT));
        assert_eq!(p3.head, Disp1Focus);
        assert_eq!((p3.cell_rect.x, p3.cell_rect.y), (DEFAULT_GUTTER_PT, DEFAULT_GUTTER_PT));
        // Focused popover promoted its parent and stays co-located with unclipped negative offset.
        assert_eq!(p2.head, Disp1Focus);
        assert_eq!((p2.cell_rect.x, p2.cell_rect.y), (DEFAULT_GUTTER_PT - 24, DEFAULT_GUTTER_PT + 48));
        assert!(!plan.moves.iter().any(|m| m.wid == 2));

        // Focused ModalChild with minimized parent takes Disp1Focus, emits ReparentModalToToplevel,
        // and emits ReattachModalToParent once parent becomes visible again.
        let hidden_parent = SchedWindowInput { minimized: true, ..parent };
        let focused_modal = SchedWindowInput { focused: true, last_active_seq: 50, ..modal };
        let p_detach = s.recompute(&[hidden_parent, focused_modal]);
        assert_eq!(p_detach.placements[&3].head, Disp1Focus);
        assert!(!p_detach.moves.iter().any(|m| m.wid == 1), "minimized window must not emit AxMove");
        assert!(p_detach.actions.contains(&ReparentModalToToplevel { wid: 3 }));

        let p_reattach = s.recompute(&[parent, focused_modal]);
        assert_eq!(p_reattach.placements[&1].head, Disp1Focus);
        assert_eq!(p_reattach.placements[&3].head, Disp1Focus);
        assert!(p_reattach.actions.contains(&ReattachModalToParent { wid: 3, parent_wid: 1 }));
    }

    #[test]
    fn oversized_background_window_clamps_into_page_and_surviving_cells_stay_stable() {
        let mut s = DisplayHeadScheduler::new(SchedulerConfig::default());
        let a = SchedWindowInput { focused: true, width: 800, height: 600, last_active_seq: 10, ..win(1) };
        let b = SchedWindowInput { width: 1920, height: 1080, last_active_seq: 9, ..win(2) };
        let c = SchedWindowInput { width: 500, height: 400, last_active_seq: 8, ..win(3) };

        let p1 = s.recompute(&[a, b, c]);
        let b_place = p1.placements[&2];
        let c_place = p1.placements[&3];
        // Unfocused 1920x1080 clamps to page - 2*gutter instead of permanently parking.
        assert!(!b_place.parked);
        assert_eq!(b_place.head, Disp2Page);
        assert_eq!(b_place.cell_rect.width, 1920 - 2 * DEFAULT_GUTTER_PT);
        assert_eq!(b_place.cell_rect.height, 1080 - 2 * DEFAULT_GUTTER_PT);
        assert!(!c_place.parked);

        // Swap focus to B: surviving background window C MUST stay at its exact cell (no move).
        let a2 = SchedWindowInput { focused: false, ..a };
        let b2 = SchedWindowInput { focused: true, last_active_seq: 20, ..b };
        let p2 = s.recompute(&[a2, b2, c]);
        assert_eq!(p2.placements[&3], c_place);
        assert!(!p2.moves.iter().any(|m| m.wid == 3));
        assert_eq!(p2.placements[&2].head, Disp1Focus);
        assert_eq!(p2.placements[&2].cell_rect.width, 1920 - 2 * DEFAULT_GUTTER_PT);
    }

    #[test]
    fn live_cap_counts_focus_modals_and_actions_are_delta_tracked() {
        let mut s = DisplayHeadScheduler::new(SchedulerConfig {
            max_live_windows: 3,
            ..SchedulerConfig::default()
        });
        let w1 = SchedWindowInput { focused: true, last_active_seq: 10, ..win(1) };
        let m1 = SchedWindowInput { role: ModalChild, parent_wid: Some(1), last_active_seq: 9, ..win(2) };
        let w3 = SchedWindowInput { last_active_seq: 8, ..win(3) };
        let w4 = SchedWindowInput { last_active_seq: 7, ..win(4) };
        let p1 = s.recompute(&[w1, m1, w3, w4]);
        // Cap = 3 -> w1 (focus) + m1 (focus modal) + w3 (page) live; w4 parked.
        assert!(!p1.placements[&1].parked);
        assert!(!p1.placements[&2].parked);
        assert!(!p1.placements[&3].parked);
        assert!(p1.placements[&4].parked);

        // Orphaned popup emits DismissOrParkSubsurface ONCE; steady second tick emits []!
        let orphan = SchedWindowInput {
            role: PopupSubsurface,
            parent_wid: Some(999),
            width: 100,
            height: 80,
            focused: true,
            last_active_seq: 99,
            ..win(50)
        };
        let p2 = s.recompute(&[w1, orphan]);
        // Orphaned focused popup must NOT steal Disp1Focus away from w1.
        assert_eq!(p2.placements[&1].head, Disp1Focus);
        assert_eq!(
            p2.actions,
            vec![DismissOrParkSubsurface {
                wid: 50,
                parent_wid: Some(999),
                reason: DismissReason::ParentMissing,
            }]
        );
        let p3 = s.recompute(&[w1, orphan]);
        assert!(p3.moves.is_empty());
        assert!(p3.actions.is_empty());
        assert_eq!(p3.layout_generation, p2.layout_generation);

        // Promoting previously parked w4 keeps newly-demoted MRU w1 live and evicts LRU w3.
        let p4 = s.recompute(&[
            SchedWindowInput { focused: false, last_active_seq: 20, ..w1 },
            SchedWindowInput { focused: false, last_active_seq: 8, ..w3 },
            SchedWindowInput { focused: true, last_active_seq: 30, ..w4 },
            SchedWindowInput { last_active_seq: 15, ..win(5) },
        ]);
        assert_eq!(p4.placements[&4].head, Disp1Focus);
        assert!(!p4.placements[&1].parked);
        assert!(!p4.placements[&5].parked);
        // Atomic background family admission: cap=3 with focus F, bg A+M (tree_seq 9), bg B (seq 1)
        // admits A and M together and parks B with unclipped dimensions.
        let f = SchedWindowInput { focused: true, last_active_seq: 40, ..win(10) };
        let a = SchedWindowInput { last_active_seq: 9, ..win(11) };
        let m = SchedWindowInput { role: ModalChild, parent_wid: Some(11), last_active_seq: 8, ..win(12) };
        let b = SchedWindowInput { width: 1920, height: 1080, last_active_seq: 1, ..win(13) };
        let p5 = s.recompute(&[f, a, m, b]);
        assert!(!p5.placements[&11].parked);
        assert!(!p5.placements[&12].parked);
        assert!(p5.placements[&13].parked);
        assert_eq!((p5.placements[&13].cell_rect.width, p5.placements[&13].cell_rect.height), (1920, 1080));
        assert!(p5.moves.iter().any(|mv| mv.wid == 13 && mv.width == 1920 && mv.height == 1080));
    }

    #[test]
    fn v3d_4096_cap_cycle_guard_and_memory_budget() {
        let mut s = DisplayHeadScheduler::new(SchedulerConfig {
            focus_px: (8192, 6000),
            page_px: (5120, 4320),
            guest_scale: 2,
            gutter_pt: 200,
            max_live_windows: 6,
        });
        assert_eq!(s.head_px(Disp1Focus), (MAX_HEAD_DIM, MAX_HEAD_DIM));
        assert_eq!(s.head_px(Disp2Page), (MAX_HEAD_DIM, MAX_HEAD_DIM));

        // Cyclic parent_wid fails closed into parked Disp0Home without looping.
        let a = SchedWindowInput { role: ModalChild, parent_wid: Some(2), ..win(1) };
        let b = SchedWindowInput { role: ModalChild, parent_wid: Some(1), ..win(2) };
        let c = SchedWindowInput { focused: true, width: 1000, height: 700, ..win(3) };
        let plan = s.recompute(&[a, b, c]);
        assert!(plan.placements[&1].parked);
        assert!(plan.placements[&2].parked);
        assert_eq!(plan.placements[&3].head, Disp1Focus);

        let budget = s.estimate_memory_bytes(&plan);
        assert!(budget.triple_buffered_bytes > budget.double_buffered_bytes);
        assert_eq!(budget.backdrop_bytes, 2 * 4 * 480 * 270);
    }

    #[test]
    fn focus_cycling_reuses_fragmented_holes_and_places_trees_atomically() {
        // 6 normal 600x400 windows across two 1920x1080 2x2 pages; cycling focus A->B->E->F
        // must reuse vacated top-row holes and never park any of the 6 live windows.
        let mut s = DisplayHeadScheduler::new(SchedulerConfig::default());
        let mut seq = 10u64;
        let make = |focused_wid: u32, seq_base: u64| -> Vec<SchedWindowInput> {
            (1u32..=6)
                .map(|wid| SchedWindowInput {
                    focused: wid == focused_wid,
                    last_active_seq: if wid == focused_wid { seq_base } else { u64::from(wid) },
                    ..win(wid)
                })
                .collect()
        };
        for &fw in &[6u32, 1, 2, 5, 6] {
            seq += 1;
            let plan = s.recompute(&make(fw, seq));
            assert_eq!(plan.placements[&fw].head, Disp1Focus);
            for wid in 1u32..=6 {
                assert!(
                    !plan.placements[&wid].parked,
                    "wid {wid} must stay live during focus cycle at fw={fw}"
                );
            }
        }

        // Atomic 2b tree placement on 1000x700 windows (1 per 1920x1080 page):
        // A(seq 9) + M(ModalChild of A, seq 7) + B(seq 8) places A and M atomically; B parks.
        let mut s2 = DisplayHeadScheduler::new(SchedulerConfig::default());
        let f = SchedWindowInput { focused: true, width: 1000, height: 700, last_active_seq: 50, ..win(1) };
        let a = SchedWindowInput { width: 1000, height: 700, last_active_seq: 9, ..win(2) };
        let m = SchedWindowInput { role: ModalChild, parent_wid: Some(2), width: 1000, height: 700, last_active_seq: 7, ..win(3) };
        let b = SchedWindowInput { width: 1000, height: 700, last_active_seq: 8, ..win(4) };
        let p_am = s2.recompute(&[f, a, m, b]);
        assert!(!p_am.placements[&2].parked && !p_am.placements[&3].parked);
        assert!(p_am.placements[&4].parked);

        // If a 3-member tree (A+M1+M2) exceeds 2 pages under a tight cap (max_live=4, slots=3),
        // rolling back must NOT consume slots, so smaller subsequent tree B still gets admitted!
        let mut s_tight = DisplayHeadScheduler::new(SchedulerConfig {
            max_live_windows: 4,
            ..SchedulerConfig::default()
        });
        let m2 = SchedWindowInput { role: ModalChild, parent_wid: Some(2), width: 1000, height: 700, last_active_seq: 6, ..win(5) };
        let p_rb = s_tight.recompute(&[f, a, m, m2, b]);
        assert!(p_rb.placements[&2].parked && p_rb.placements[&3].parked && p_rb.placements[&5].parked);
        assert!(!p_rb.placements[&4].parked);
        assert_eq!(p_rb.placements[&4].head, Disp2Page);
    }

    #[test]
    fn unminimize_over_cap_emits_park_move_and_detached_modal_survives_park() {
        // Un-minimizing a window while still over cap must emit its park AxMove to Disp0Home.
        let mut s = DisplayHeadScheduler::new(SchedulerConfig {
            max_live_windows: 2,
            ..SchedulerConfig::default()
        });
        let w1 = SchedWindowInput { focused: true, last_active_seq: 20, ..win(1) };
        let w2 = SchedWindowInput { last_active_seq: 10, ..win(2) };
        let w3 = SchedWindowInput { last_active_seq: 5, ..win(3) };
        let p1 = s.recompute(&[w1, w2]);
        assert_eq!(p1.placements[&2].head, Disp2Page);

        // Minimize w2 while w3 takes the live page slot -> no AxMove for minimized w2.
        let p2 = s.recompute(&[w1, SchedWindowInput { minimized: true, ..w2 }, w3]);
        assert!(!p2.moves.iter().any(|m| m.wid == 2));
        assert_eq!(p2.placements[&3].head, Disp2Page);

        // Un-minimize w2 while still over cap (w3 has higher seq) -> w2 MUST emit park AxMove.
        let p3 = s.recompute(&[
            w1,
            SchedWindowInput { last_active_seq: 4, ..w2 },
            SchedWindowInput { last_active_seq: 15, ..w3 },
        ]);
        assert!(p3.placements[&2].parked);
        assert!(p3.moves.iter().any(|m| m.wid == 2 && m.head == Disp0Home));

        // Detached modal briefly parked still emits ReattachModalToParent once both restore.
        let mut s2 = DisplayHeadScheduler::new(SchedulerConfig::default());
        let parent = SchedWindowInput { last_active_seq: 10, ..win(10) };
        let modal = SchedWindowInput { role: ModalChild, parent_wid: Some(10), focused: true, last_active_seq: 20, ..win(11) };
        let d1 = s2.recompute(&[SchedWindowInput { minimized: true, ..parent }, modal]);
        assert!(d1.actions.contains(&ReparentModalToToplevel { wid: 11 }));
        let _d2 = s2.recompute(&[
            SchedWindowInput { minimized: true, ..parent },
            SchedWindowInput { minimized: true, ..modal },
        ]);
        let d3 = s2.recompute(&[parent, modal]);
        assert!(d3.actions.contains(&ReattachModalToParent { wid: 11, parent_wid: 10 }));

        // Pass 2a reserves unchanged-size survivors before resized survivors.
        let mut s3 = DisplayHeadScheduler::new(SchedulerConfig::default());
        let f = SchedWindowInput { focused: true, last_active_seq: 50, ..win(1) };
        let s_left = SchedWindowInput { width: 600, height: 400, last_active_seq: 20, ..win(2) };
        let s_right = SchedWindowInput { width: 600, height: 400, last_active_seq: 10, ..win(3) };
        let b1 = s3.recompute(&[f, s_left, s_right]);
        let right_before = b1.placements[&3];
        let b2 = s3.recompute(&[
            f,
            SchedWindowInput { width: 900, height: 400, last_active_seq: 30, ..s_left },
            s_right,
        ]);
        assert_eq!(b2.placements[&3], right_before);
    }
}
