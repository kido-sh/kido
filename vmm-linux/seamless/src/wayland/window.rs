//! Per-window Wayland `xdg-shell` state machine, buffer slots, and DMA-BUF
//! format/modifier capability tracker.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use crate::gbm::{GbmBuffer, ShmBuffer};
use crate::hit_test::{compute_input_region, WindowHitRegion};
use crate::interaction::Interaction;
use crate::protocol::{
    generation_accepted, CornerRadii, FrameReadyPayload, Rect, ShadowInsets, WindowKey,
    WindowRoleKind, VK_MAX_CORNER_RADIUS,
};

/// Strict `xdg-shell` lifecycle state for a single window surface.
///
/// Guarantees a buffer is never attached before `xdg_surface.configure` has
/// been received and acknowledged with `xdg_surface.ack_configure`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowSurfaceState {
    AwaitingConfigure,
    Configured,
    Mapped,
}

impl WindowSurfaceState {
    pub fn can_attach_buffer(self) -> bool {
        matches!(self, Self::Configured | Self::Mapped)
    }

    pub fn on_configure_acked(self) -> Self {
        match self {
            Self::AwaitingConfigure => Self::Configured,
            Self::Configured | Self::Mapped => self,
        }
    }

    pub fn on_buffer_committed(self) -> Result<Self, String> {
        if !self.can_attach_buffer() {
            return Err(
                "xdg-shell protocol violation: attempted buffer commit before initial configure"
                    .to_string(),
            );
        }
        Ok(Self::Mapped)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowRole {
    Toplevel {
        toplevel_id: u32,
        activated: bool,
        suspended: bool,
        modal_parent: Option<WindowKey>,
        desired_modal_parent: Option<WindowKey>,
    },
    Popup {
        popup_id: u32,
        parent: WindowKey,
        rel_x: i32,
        rel_y: i32,
    },
    Subsurface {
        subsurface_id: u32,
        parent: WindowKey,
        rel_x: i32,
        rel_y: i32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BufferImportState {
    Pending { params_id: u32 },
    Ready(u32),
    Failed,
}

pub enum SlotBacking {
    Gbm(GbmBuffer),
    Shm { buf: ShmBuffer, pool_id: u32 },
}

pub struct WindowBufferSlot {
    pub cookie: u64,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub drm_fourcc: u32,
    pub modifier: u64,
    pub backing: SlotBacking,
    pub import_state: BufferImportState,
    pub busy: bool,
    pub vk_registered: bool,
    pub vk_ever_registered: bool,
}

impl WindowBufferSlot {
    pub fn ready_wl_buffer_id(&self) -> Option<u32> {
        match self.import_state {
            BufferImportState::Ready(id) => Some(id),
            _ => None,
        }
    }

    pub fn is_gbm(&self) -> bool {
        matches!(self.backing, SlotBacking::Gbm(_))
    }

    pub fn dmabuf_fd(&self) -> Option<std::os::unix::io::RawFd> {
        match &self.backing {
            SlotBacking::Gbm(g) => Some(g.dmabuf_fd()),
            SlotBacking::Shm { .. } => None,
        }
    }
}

/// Resolved display scanout crop rect together with its unstretched logical
/// destination dimensions and clipped top-left origin offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedDisplayCrop {
    pub crop: (u16, u16, u16, u16),
    pub dest_logical_w: u32,
    pub dest_logical_h: u32,
    pub origin_offset_x: i32,
    pub origin_offset_y: i32,
}

/// Returns true if `current >= target` in wrapping 32-bit sequence space.
#[inline]
pub fn seq_reached(current: u32, target: u32) -> bool {
    current.wrapping_sub(target) < 0x8000_0000
}

pub struct SeamlessWindow {
    pub key: WindowKey,
    pub pid: i32,
    pub z_order: u32,
    pub title: String,
    pub app_id: String,
    pub surface_id: u32,
    pub xdg_surface_id: Option<u32>,
    pub role: WindowRole,
    pub role_kind: WindowRoleKind,
    pub viewport_id: Option<u32>,
    pub fractional_scale_id: Option<u32>,
    pub state: WindowSurfaceState,
    pub logical_width: u32,
    pub logical_height: u32,
    pub requested_size: Option<(u32, u32)>,
    pub requested_size_deadline: Option<Instant>,
    pub committed_size: Option<(u32, u32)>,
    pub committed_crop_origin_offset: (i32, i32),
    pub guest_scale_120: u32,
    pub host_preferred_scale_120: Option<u32>,
    pub applied_buffer_scale: i32,
    pub resizable: bool,
    pub min_width: u32,
    pub min_height: u32,
    pub guest_x: i32,
    pub guest_y: i32,
    pub corner_radii: CornerRadii,
    pub has_translucent_glass: bool,
    pub crop_rect_px: Option<(u16, u16, u16, u16)>,
    pub vmm_native_dirty: bool,
    pub vmm_native_occluded: bool,
    pub vmm_native_awaiting_slot_release: bool,
    pub vmm_native_retry_after: Option<Instant>,
    pub vmm_native_retry_backoff_ms: u32,
    pub vmm_native_min_present_seq: Option<u32>,
    pub vmm_native_min_seq_deadline: Option<Instant>,
    pub shadow_insets: ShadowInsets,
    pub pending_configure: Option<(u32, u32, bool)>,
    pub applied_input_region: Option<Rect>,
    pub pending_input_region: Option<Rect>,
    pub applied_opaque_region: Option<Rect>,
    pub applied_viewport_source: Option<(u32, u32)>,
    pub pending_subsurface_commit: bool,
    pub interaction: Interaction,
    pub hit_region: WindowHitRegion,
    pub slots: Vec<WindowBufferSlot>,
    pub pending_frame: Option<FrameReadyPayload>,
    pub committed_frames: u64,
}

impl SeamlessWindow {
    pub fn toplevel_id(&self) -> Option<u32> {
        match self.role {
            WindowRole::Toplevel { toplevel_id, .. } => Some(toplevel_id),
            WindowRole::Popup { .. } | WindowRole::Subsurface { .. } => None,
        }
    }

    pub fn popup_id(&self) -> Option<u32> {
        match self.role {
            WindowRole::Popup { popup_id, .. } => Some(popup_id),
            WindowRole::Toplevel { .. } | WindowRole::Subsurface { .. } => None,
        }
    }

    pub fn is_popup(&self) -> bool {
        matches!(self.role, WindowRole::Popup { .. })
    }

    pub fn is_subsurface(&self) -> bool {
        matches!(self.role, WindowRole::Subsurface { .. })
    }

    pub fn parent_key(&self) -> Option<WindowKey> {
        match self.role {
            WindowRole::Popup { parent, .. } | WindowRole::Subsurface { parent, .. } => {
                Some(parent)
            }
            WindowRole::Toplevel { .. } => None,
        }
    }

    pub fn modal_parent_key(&self) -> Option<WindowKey> {
        match self.role {
            WindowRole::Toplevel { modal_parent, .. } => modal_parent,
            _ => None,
        }
    }

    pub fn desired_modal_parent_key(&self) -> Option<WindowKey> {
        match self.role {
            WindowRole::Toplevel {
                desired_modal_parent,
                ..
            } => desired_modal_parent,
            _ => None,
        }
    }

    /// Adopts guest-rendered frame dimensions while an interactive resize is pending.
    /// Keeps `requested_size` armed until `fgen` reaches `last_sent_generation` (or is
    /// untagged) so intermediate drag generations adopt smoothly without clobbering
    /// subsequent in-flight generations.
    pub fn adopt_frame_resize(&mut self, dst_w: u32, dst_h: u32, fgen: u32) {
        self.interaction.advance_generation(fgen);
        let Some((rw, rh)) = self.requested_size else {
            return;
        };
        let s = self.guest_scale_120.clamp(30, 960);
        let raw_w = (dst_w.saturating_mul(120).saturating_add(s / 2) / s).max(1);
        let raw_h = (dst_h.saturating_mul(120).saturating_add(s / 2) / s).max(1);
        let dims_changed = raw_w != self.logical_width || raw_h != self.logical_height;
        if fgen != 0 || dims_changed {
            let adopted_w = if raw_w.abs_diff(rw) <= 1 { rw } else { raw_w };
            let adopted_h = if raw_h.abs_diff(rh) <= 1 { rh } else { raw_h };
            self.logical_width = adopted_w;
            self.logical_height = adopted_h;
            let body = compute_input_region(adopted_w, adopted_h, None, self.shadow_insets);
            self.hit_region.body_rect = body;
            self.pending_input_region = Some(body);
            if fgen == 0 || generation_accepted(fgen, self.interaction.last_sent_generation) {
                self.requested_size = None;
                self.requested_size_deadline = None;
            }
            self.interaction.adopt_body(
                (body.w.max(1) as u32, body.h.max(1) as u32),
                fgen,
            );
        }
    }

    /// Selects a strictly free (`!busy`) and `Ready` buffer slot matching
    /// exact `(width, height)`.
    pub fn pick_free_slot(&self, width: u32, height: u32) -> Option<usize> {
        self.slots.iter().enumerate().find_map(|(idx, s)| {
            if s.width == width
                && s.height == height
                && !s.busy
                && matches!(s.import_state, BufferImportState::Ready(_))
            {
                Some(idx)
            } else {
                None
            }
        })
    }

    /// Selects a strictly free (`!busy`) and `Ready` bucketed buffer slot large
    /// enough to hold `(frame_w, frame_h)`.
    pub fn pick_free_slot_covering(&self, frame_w: u32, frame_h: u32) -> Option<usize> {
        self.slots.iter().enumerate().find_map(|(idx, s)| {
            if s.width >= frame_w
                && s.height >= frame_h
                && !s.busy
                && matches!(s.import_state, BufferImportState::Ready(_))
            {
                Some(idx)
            } else {
                None
            }
        })
    }

    /// Computes the window's rounded-corner radius in guest scanout physical pixels.
    /// Always uses `guest_scale_120` (never host output `host_preferred_scale_120`).
    pub fn corner_radius_px(&self) -> u16 {
        let scaled = (u64::from(self.corner_radii.max_radius())
            .saturating_mul(u64::from(self.guest_scale_120))
            .saturating_add(60))
            / 120;
        scaled.min(u64::from(VK_MAX_CORNER_RADIUS)) as u16
    }

    /// Returns true if this window's post-resize minimum `display_present_seq`
    /// gate is satisfied (or its safety fallback deadline has elapsed).
    pub fn min_seq_satisfied(&self, current_seq: u32, now: Instant) -> bool {
        let Some(target) = self.vmm_native_min_present_seq else {
            return true;
        };
        if seq_reached(current_seq, target) {
            return true;
        }
        self.vmm_native_min_seq_deadline.is_some_and(|dl| now >= dl)
    }

    /// Clears VMM-Native dirty, slot-release wait, and retry backoff state.
    pub fn clear_vmm_native(&mut self) {
        self.vmm_native_dirty = false;
        self.vmm_native_awaiting_slot_release = false;
        self.vmm_native_retry_after = None;
        self.vmm_native_retry_backoff_ms = 0;
    }

    /// Schedules an exponential VMM-Native retry after a transient `-EAGAIN`
    /// or sync-fence timeout.
    pub fn schedule_vmm_native_retry(&mut self, min_ms: u32, max_ms: u32) {
        let next_ms = if self.vmm_native_retry_backoff_ms == 0 {
            min_ms
        } else {
            self.vmm_native_retry_backoff_ms
                .saturating_mul(2)
                .min(max_ms)
        };
        self.vmm_native_dirty = true;
        self.vmm_native_retry_backoff_ms = next_ms;
        self.vmm_native_retry_after =
            Some(Instant::now() + Duration::from_millis(u64::from(next_ms)));
    }

    /// Returns true if this window is immediately eligible for a VMM-Native blit.
    pub fn vmm_native_ready(&self, now: Instant, display_seq: u32) -> bool {
        self.state.can_attach_buffer()
            && !self.vmm_native_occluded
            && self.vmm_native_dirty
            && !self.vmm_native_awaiting_slot_release
            && self.vmm_native_retry_after.is_none_or(|t| now >= t)
            && self.min_seq_satisfied(display_seq, now)
    }

    /// Resolves and clamps this window's display scanout crop rect together with
    /// unstretched logical destination dimensions and clipped origin offset.
    pub fn resolve_display_crop_detailed(
        &self,
        display_w: u32,
        display_h: u32,
        has_viewporter: bool,
    ) -> Option<ResolvedDisplayCrop> {
        if display_w == 0 || display_h == 0 {
            return None;
        }
        let (raw_x, raw_y, raw_w, raw_h) = if let Some((cx, cy, cw, ch)) = self.crop_rect_px {
            (i64::from(cx), i64::from(cy), i64::from(cw), i64::from(ch))
        } else {
            let s = f64::from(self.guest_scale_120.clamp(30, 960)) / 120.0;
            (
                (f64::from(self.guest_x) * s).round() as i64,
                (f64::from(self.guest_y) * s).round() as i64,
                (f64::from(self.logical_width) * s).round() as i64,
                (f64::from(self.logical_height) * s).round() as i64,
            )
        };
        if raw_w <= 0 || raw_h <= 0 {
            return None;
        }
        let dw = i64::from(display_w);
        let dh = i64::from(display_h);
        let x0 = raw_x.clamp(0, dw);
        let y0 = raw_y.clamp(0, dh);
        let x1 = raw_x.saturating_add(raw_w).clamp(0, dw);
        let y1 = raw_y.saturating_add(raw_h).clamp(0, dh);
        let mut cw = x1 - x0;
        let mut ch = y1 - y0;
        let int_scale = i64::from((self.guest_scale_120 / 120).clamp(1, 4));
        if !has_viewporter && int_scale > 1 {
            // Keep crop dimensions divisible by integer buffer_scale so odd edge-clamped
            // crops never flip wl_surface.set_buffer_scale from 2x down to 1x.
            cw -= cw % int_scale;
            ch -= ch % int_scale;
        }
        if cw <= 0
            || ch <= 0
            || x0 > i64::from(u16::MAX)
            || y0 > i64::from(u16::MAX)
            || cw > i64::from(u16::MAX)
            || ch > i64::from(u16::MAX)
        {
            return None;
        }

        let lw = i64::from(self.logical_width.max(1));
        let lh = i64::from(self.logical_height.max(1));
        let (dest_logical_w, dest_logical_h) = if !has_viewporter {
            (
                (cw / int_scale).max(1) as u32,
                (ch / int_scale).max(1) as u32,
            )
        } else {
            let dw_log = if cw == raw_w {
                self.logical_width.max(1)
            } else {
                ((cw * lw + raw_w / 2) / raw_w).clamp(1, lw) as u32
            };
            let dh_log = if ch == raw_h {
                self.logical_height.max(1)
            } else {
                ((ch * lh + raw_h / 2) / raw_h).clamp(1, lh) as u32
            };
            (dw_log, dh_log)
        };

        let left_clip_px = (x0 - raw_x).max(0);
        let top_clip_px = (y0 - raw_y).max(0);
        let origin_offset_x = if left_clip_px == 0 {
            0
        } else {
            ((left_clip_px * lw + raw_w / 2) / raw_w).clamp(0, lw) as i32
        };
        let origin_offset_y = if top_clip_px == 0 {
            0
        } else {
            ((top_clip_px * lh + raw_h / 2) / raw_h).clamp(0, lh) as i32
        };

        Some(ResolvedDisplayCrop {
            crop: (x0 as u16, y0 as u16, cw as u16, ch as u16),
            dest_logical_w,
            dest_logical_h,
            origin_offset_x,
            origin_offset_y,
        })
    }

    /// Resolves and clamps this window's display scanout crop rect in pixels.
    pub fn resolve_display_crop(&self, display_w: u32, display_h: u32) -> Option<(u16, u16, u16, u16)> {
        self.resolve_display_crop_detailed(display_w, display_h, true)
            .map(|r| r.crop)
    }
}

/// Tracks advertised `(drm_fourcc, modifier)` pairs from `zwp_linux_dmabuf_v1`
/// (both v3 `format`/`modifier` events and v4/v5 `default_feedback` `format_table`).
#[derive(Debug, Default)]
pub struct DmabufCaps {
    legacy_formats: HashSet<u32>,
    supported: HashMap<u32, HashSet<u64>>,
    feedback_table: Vec<(u32, u64)>,
    saw_tranche: bool,
    feedback_done: bool,
    explicit_mods_advertised: bool,
}

impl DmabufCaps {
    pub fn record_legacy_format(&mut self, fourcc: u32) {
        self.legacy_formats.insert(fourcc);
    }

    pub fn record_legacy_modifier(&mut self, fourcc: u32, modifier: u64) {
        self.explicit_mods_advertised = true;
        self.supported.entry(fourcc).or_default().insert(modifier);
    }

    pub fn load_format_table(&mut self, bytes: &[u8]) {
        self.explicit_mods_advertised = true;
        self.feedback_table.clear();
        self.saw_tranche = false;
        for chunk in bytes.chunks_exact(16) {
            let fourcc = u32::from_ne_bytes(chunk[0..4].try_into().unwrap());
            let modifier = u64::from_ne_bytes(chunk[8..16].try_into().unwrap());
            self.feedback_table.push((fourcc, modifier));
        }
    }

    pub fn apply_tranche_indices(&mut self, raw_indices: &[u8]) {
        self.explicit_mods_advertised = true;
        for pair in raw_indices.chunks_exact(2) {
            let idx = u16::from_ne_bytes(pair.try_into().unwrap()) as usize;
            if let Some(&(fourcc, modifier)) = self.feedback_table.get(idx) {
                self.supported.entry(fourcc).or_default().insert(modifier);
                self.saw_tranche = true;
            }
        }
    }

    pub fn commit_feedback_done(&mut self) {
        self.explicit_mods_advertised = true;
        if !self.saw_tranche {
            for &(fourcc, modifier) in &self.feedback_table {
                self.supported.entry(fourcc).or_default().insert(modifier);
            }
        }
        self.feedback_done = true;
    }

    /// Returns `true` only when `(fourcc, modifier)` is explicitly supported.
    /// On v3/v4/v5 compositors that advertise modifiers, `DRM_FORMAT_MOD_INVALID`
    /// is never treated as matching explicit `DRM_FORMAT_MOD_LINEAR` (`0`).
    pub fn supports(&self, fourcc: u32, modifier: u64) -> bool {
        if self.explicit_mods_advertised {
            return self
                .supported
                .get(&fourcc)
                .is_some_and(|mods| mods.contains(&modifier));
        }
        // Legacy v1/v2 fallback when only format events were sent.
        modifier == 0 && self.legacy_formats.contains(&fourcc)
    }

    pub fn is_populated(&self) -> bool {
        !self.supported.is_empty() || !self.legacy_formats.is_empty() || self.feedback_done
    }
}
