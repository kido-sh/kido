//! Per-window interactive resize state machine with configure coalescing and
//! monotonic `layout_generation` tracking.

use crate::protocol::{generation_accepted, next_generation};

/// Logical window body dimensions `(width, height)` excluding drop shadows.
pub type BodySize = (u32, u32);

/// Minimum interval between intermediate coalesced `WINDOW_RESIZE` emissions
/// while an interactive compositor resize drag is in progress.
pub const RESIZE_COALESCE_MS: u64 = 16;

/// Active compositor-driven resize state for a toplevel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResizeState {
    pub target_body: BodySize,
    pub emitted_body: Option<BodySize>,
    pub last_emit_ms: u64,
    pub settled: bool,
}

/// Coalesced resize request ready to emit to the guest agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResizeEmission {
    pub body: BodySize,
    pub generation: u32,
}

/// Tracks interactive resize coalescing and monotonic `layout_generation`
/// acceptance for one window.
///
/// Separates `last_sent_generation` (incremented on every emitted resize) from
/// `expected_layout_generation` (minimum accepted floor, raised on the first
/// resize emission of a drag and on each accepted frame/`WINDOW_LIST`) so
/// continuous drags when guest RTT exceeds `RESIZE_COALESCE_MS` never starve
/// in-flight frames while still rejecting pre-drag and out-of-order frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interaction {
    pub resize: Option<ResizeState>,
    pub last_sent_generation: u32,
    pub expected_layout_generation: u32,
    pub deadline_ms: Option<u64>,
    body: BodySize,
}

impl Interaction {
    pub fn new(body: BodySize, generation: u32) -> Self {
        Self {
            resize: None,
            last_sent_generation: generation,
            expected_layout_generation: generation,
            deadline_ms: None,
            body,
        }
    }

    pub fn is_resizing(&self) -> bool {
        matches!(self.resize, Some(r) if !r.settled)
    }

    pub fn target_body(&self) -> BodySize {
        self.resize.map(|r| r.target_body).unwrap_or(self.body)
    }

    /// Returns `true` when `generation` is current (or legacy untagged `0`).
    #[inline]
    pub fn accepts_frame(&self, generation: u32) -> bool {
        generation_accepted(generation, self.expected_layout_generation)
    }

    /// Advances the accepted generation floor monotonically for non-zero tags.
    pub fn advance_generation(&mut self, generation: u32) {
        if generation != 0 && self.accepts_frame(generation) {
            self.expected_layout_generation = generation;
            if generation_accepted(generation, self.last_sent_generation) {
                self.last_sent_generation = generation;
            }
        }
    }

    /// Adopts guest-rendered logical dimensions from an accepted frame during resize.
    pub fn adopt_body(&mut self, body: BodySize, generation: u32) {
        self.advance_generation(generation);
        self.body = body;
        if let Some(r) = self.resize {
            if r.settled
                && (generation == 0 || generation_accepted(generation, self.last_sent_generation))
            {
                self.resize = None;
                self.deadline_ms = None;
            }
        }
    }

    /// Synchronizes body size and monotonic generation from a guest `WINDOW_LIST`
    /// update. Tagged replies at or above the accepted generation floor are
    /// authoritative (supporting quantized, aspect-locked, or min-size-clamped
    /// guests). Untagged (`generation == 0`) updates during active drag reject
    /// stale pre-resize duplicates while adopting genuine guest size changes.
    pub fn observe_window_list(&mut self, body: BodySize, generation: u32) -> bool {
        if generation != 0 {
            if !self.accepts_frame(generation) {
                return false;
            }
            self.adopt_body(body, generation);
            return true;
        }
        match self.resize {
            Some(r) if !r.settled => {
                if r.emitted_body == Some(body) || (r.emitted_body.is_some() && body != self.body) {
                    self.body = body;
                    true
                } else {
                    false
                }
            }
            Some(_) => {
                self.resize = None;
                self.deadline_ms = None;
                self.body = body;
                true
            }
            None => {
                self.body = body;
                true
            }
        }
    }

    /// Records a compositor `xdg_surface.configure` size update without advancing
    /// `last_sent_generation` or `expected_layout_generation` until emission.
    pub fn on_configure(&mut self, body: BodySize, is_resizing: bool, now_ms: u64) {
        let prev = self.resize;
        let emitted_body = prev.and_then(|r| r.emitted_body);
        let last_emit_ms = prev.map(|r| r.last_emit_ms).unwrap_or(0);

        if !is_resizing {
            let matches_current =
                self.body == body && emitted_body.is_none_or(|emitted| emitted == body);
            if matches_current {
                self.resize = None;
                self.deadline_ms = None;
                return;
            }
        }

        self.resize = Some(ResizeState {
            target_body: body,
            emitted_body,
            last_emit_ms,
            settled: !is_resizing,
        });

        let needs_emit = emitted_body.unwrap_or(self.body) != body;
        if !needs_emit {
            self.deadline_ms = None;
        } else if emitted_body.is_none() || !is_resizing {
            self.deadline_ms = Some(now_ms);
        } else {
            let next_allowed = last_emit_ms.saturating_add(RESIZE_COALESCE_MS);
            self.deadline_ms = Some(now_ms.max(next_allowed));
        }
    }

    /// Emits a coalesced `ResizeEmission` once its deadline arrives.
    pub fn poll(&mut self, now_ms: u64) -> Option<ResizeEmission> {
        let dl = self.deadline_ms?;
        if now_ms < dl {
            return None;
        }
        let r = self.resize.as_mut()?;
        self.deadline_ms = None;
        if r.emitted_body.unwrap_or(self.body) == r.target_body {
            if r.settled {
                self.resize = None;
            }
            return None;
        }
        let first_in_drag = r.emitted_body.is_none();
        self.last_sent_generation = next_generation(self.last_sent_generation);
        if first_in_drag {
            self.expected_layout_generation = self.last_sent_generation;
        }
        let body = r.target_body;
        r.emitted_body = Some(body);
        r.last_emit_ms = now_ms;
        Some(ResizeEmission {
            body,
            generation: self.last_sent_generation,
        })
    }
}
