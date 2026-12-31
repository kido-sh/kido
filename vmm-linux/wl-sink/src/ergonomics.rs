//! Desktop ergonomics: escape chord FSM, HiDPI fractional viewport math, Wayland output
//! connector matching, exact DMA-BUF format/modifier negotiation, and DRM lease tracking.

use std::collections::{HashMap, HashSet};
use std::os::unix::io::OwnedFd;

use kido_display_ipc::{
    DamageRect, DRM_FORMAT_ARGB8888, DRM_FORMAT_MOD_INVALID, DRM_FORMAT_XRGB8888,
    KMTL_INPUT_MOD_ALT, KMTL_INPUT_MOD_CAPS, KMTL_INPUT_MOD_CTRL, KMTL_INPUT_MOD_META,
    KMTL_INPUT_MOD_SHIFT,
};

use crate::wire::wl_fixed_to_f64;

// Linux evdev keycodes for modifier & escape chord tracking.
pub const KEY_LEFTCTRL: u16 = 29;
pub const KEY_RIGHTCTRL: u16 = 97;
pub const KEY_LEFTSHIFT: u16 = 42;
pub const KEY_RIGHTSHIFT: u16 = 54;
pub const KEY_LEFTALT: u16 = 56;
pub const KEY_RIGHTALT: u16 = 100;
pub const KEY_LEFTMETA: u16 = 125;
pub const KEY_RIGHTMETA: u16 = 126;
pub const KEY_CAPSLOCK: u16 = 58;
pub const KEY_G: u16 = 34;
pub const KEY_ESC: u16 = 1;
pub const KEY_F12: u16 = 88;

/// Modifier/key requirement for triggering the shortcut-inhibit / pointer-lock escape chord.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscapeChordSpec {
    pub need_ctrl: bool,
    pub need_right_ctrl_only: bool,
    pub need_alt: bool,
    pub need_right_alt_only: bool,
    pub need_shift: bool,
    pub need_meta: bool,
    pub extra_key: Option<u16>,
}

impl Default for EscapeChordSpec {
    fn default() -> Self {
        Self {
            need_ctrl: true,
            need_right_ctrl_only: false,
            need_alt: true,
            need_right_alt_only: false,
            need_shift: true,
            need_meta: false,
            extra_key: None,
        }
    }
}

impl EscapeChordSpec {
    /// Parses chord strings such as `"ctrl+alt+shift"`, `"rightctrl+rightalt"`, `"ctrl+alt+g"`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("empty escape chord specification".to_string());
        }
        let mut spec = Self {
            need_ctrl: false,
            need_right_ctrl_only: false,
            need_alt: false,
            need_right_alt_only: false,
            need_shift: false,
            need_meta: false,
            extra_key: None,
        };
        let mut count = 0usize;
        for token in trimmed.split('+') {
            let t = token.trim().to_ascii_lowercase();
            if t.is_empty() {
                return Err(format!("invalid escape chord '{raw}'"));
            }
            match t.as_str() {
                "ctrl" | "control" => spec.need_ctrl = true,
                "rightctrl" | "rctrl" => {
                    spec.need_ctrl = true;
                    spec.need_right_ctrl_only = true;
                }
                "alt" | "option" => spec.need_alt = true,
                "rightalt" | "ralt" => {
                    spec.need_alt = true;
                    spec.need_right_alt_only = true;
                }
                "shift" => spec.need_shift = true,
                "meta" | "super" | "cmd" => spec.need_meta = true,
                "g" => spec.extra_key = Some(KEY_G),
                "esc" | "escape" => spec.extra_key = Some(KEY_ESC),
                "f12" => spec.extra_key = Some(KEY_F12),
                other => {
                    if let Ok(code) = other.parse::<u16>() {
                        if code > 0 {
                            spec.extra_key = Some(code);
                        } else {
                            return Err(format!("invalid keycode 0 in escape chord '{raw}'"));
                        }
                    } else {
                        return Err(format!(
                            "unknown token '{other}' in escape chord '{raw}'"
                        ));
                    }
                }
            }
            count += 1;
        }
        if count < 2 {
            return Err(format!(
                "escape chord '{raw}' must include at least 2 keys/modifiers"
            ));
        }
        Ok(spec)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscapeAction {
    None,
    ToggleGrab {
        inhibit_shortcuts: bool,
        release_pointer_lock: bool,
    },
}

/// Edge-triggered finite state machine tracking physical modifiers and toggling
/// keyboard-shortcut inhibition / pointer lock on the configured escape chord.
#[derive(Debug)]
pub struct EscapeChordFsm {
    spec: EscapeChordSpec,
    pressed: HashSet<u16>,
    caps_locked: bool,
    chord_triggered: bool,
    inhibit_shortcuts: bool,
    pointer_locked: bool,
}

impl EscapeChordFsm {
    pub fn new(spec: EscapeChordSpec) -> Self {
        Self {
            spec,
            pressed: HashSet::new(),
            caps_locked: false,
            chord_triggered: false,
            inhibit_shortcuts: true,
            pointer_locked: false,
        }
    }

    pub fn inhibit_shortcuts(&self) -> bool {
        self.inhibit_shortcuts
    }

    pub fn pointer_locked(&self) -> bool {
        self.pointer_locked
    }

    pub fn set_pointer_locked(&mut self, locked: bool) {
        self.pointer_locked = locked;
    }

    pub fn reset_keys(&mut self) {
        self.pressed.clear();
        self.chord_triggered = false;
    }

    /// Synchronizes currently pressed keys reported by `wl_keyboard.enter`.
    pub fn sync_entered_keys(&mut self, keys: &[u16]) {
        self.pressed.clear();
        for &k in keys {
            self.pressed.insert(k);
        }
        self.chord_triggered = self.chord_matches();
    }

    /// Synchronizes host XKB lock state from `wl_keyboard.modifiers` (standard XKB Lock bit 1).
    pub fn sync_modifiers(&mut self, _depressed: u32, _latched: u32, locked: u32) {
        self.caps_locked = (locked & (1 << 1)) != 0;
    }

    /// Returns a sorted snapshot of currently held keycodes (for explicit release on chord).
    pub fn pressed_keys(&self) -> Vec<u16> {
        let mut keys: Vec<u16> = self.pressed.iter().copied().collect();
        keys.sort_unstable();
        keys
    }

    pub fn modifiers_mask(&self) -> u32 {
        let mut mask = 0u32;
        if self.pressed.contains(&KEY_LEFTSHIFT) || self.pressed.contains(&KEY_RIGHTSHIFT) {
            mask |= KMTL_INPUT_MOD_SHIFT;
        }
        if self.pressed.contains(&KEY_LEFTCTRL) || self.pressed.contains(&KEY_RIGHTCTRL) {
            mask |= KMTL_INPUT_MOD_CTRL;
        }
        if self.pressed.contains(&KEY_LEFTALT) || self.pressed.contains(&KEY_RIGHTALT) {
            mask |= KMTL_INPUT_MOD_ALT;
        }
        if self.pressed.contains(&KEY_LEFTMETA) || self.pressed.contains(&KEY_RIGHTMETA) {
            mask |= KMTL_INPUT_MOD_META;
        }
        if self.caps_locked {
            mask |= KMTL_INPUT_MOD_CAPS;
        }
        mask
    }

    /// Processes a physical Linux evdev key event (`pressed = true` on press, `false` on release).
    pub fn observe_key(&mut self, linux_key: u16, pressed: bool) -> EscapeAction {
        if pressed {
            if linux_key == KEY_CAPSLOCK && !self.pressed.contains(&KEY_CAPSLOCK) {
                self.caps_locked = !self.caps_locked;
            }
            self.pressed.insert(linux_key);
        } else {
            self.pressed.remove(&linux_key);
        }

        let matched = self.chord_matches();
        if matched && !self.chord_triggered {
            self.chord_triggered = true;
            let release_lock = self.pointer_locked;
            if release_lock {
                self.pointer_locked = false;
                self.inhibit_shortcuts = false;
            } else {
                self.inhibit_shortcuts = !self.inhibit_shortcuts;
            }
            return EscapeAction::ToggleGrab {
                inhibit_shortcuts: self.inhibit_shortcuts,
                release_pointer_lock: release_lock,
            };
        }
        if !matched {
            self.chord_triggered = false;
        }
        EscapeAction::None
    }

    fn chord_matches(&self) -> bool {
        if self.spec.need_ctrl {
            let ok = if self.spec.need_right_ctrl_only {
                self.pressed.contains(&KEY_RIGHTCTRL)
            } else {
                self.pressed.contains(&KEY_LEFTCTRL) || self.pressed.contains(&KEY_RIGHTCTRL)
            };
            if !ok {
                return false;
            }
        }
        if self.spec.need_alt {
            let ok = if self.spec.need_right_alt_only {
                self.pressed.contains(&KEY_RIGHTALT)
            } else {
                self.pressed.contains(&KEY_LEFTALT) || self.pressed.contains(&KEY_RIGHTALT)
            };
            if !ok {
                return false;
            }
        }
        if self.spec.need_shift
            && !self.pressed.contains(&KEY_LEFTSHIFT)
            && !self.pressed.contains(&KEY_RIGHTSHIFT)
        {
            return false;
        }
        if self.spec.need_meta
            && !self.pressed.contains(&KEY_LEFTMETA)
            && !self.pressed.contains(&KEY_RIGHTMETA)
        {
            return false;
        }
        if let Some(k) = self.spec.extra_key {
            if !self.pressed.contains(&k) {
                return false;
            }
        }
        true
    }
}

/// HiDPI fractional scale (`1/120` units) and `wp_viewporter` geometry calculator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewportGeometry {
    pub logical_width: u32,
    pub logical_height: u32,
    /// Wayland `wp_fractional_scale_v1` scale (`120 == 1.0x`, `180 == 1.5x`, `240 == 2.0x`).
    pub scale_120: u32,
}

impl ViewportGeometry {
    pub fn new(logical_width: u32, logical_height: u32, scale_120: u32) -> Self {
        Self {
            logical_width: logical_width.max(1),
            logical_height: logical_height.max(1),
            scale_120: scale_120.clamp(30, 960),
        }
    }

    /// Physical backing pixel size following Wayland fractional-scale rounding:
    /// `round(logical * scale_120 / 120) = (logical * scale_120 + 60) / 120`.
    pub fn physical_size(&self) -> (u32, u32) {
        let pw = ((u64::from(self.logical_width) * u64::from(self.scale_120) + 60) / 120).max(1)
            as u32;
        let ph = ((u64::from(self.logical_height) * u64::from(self.scale_120) + 60) / 120).max(1)
            as u32;
        (pw, ph)
    }

    /// Target integer `wl_surface.set_buffer_scale` when `wp_viewporter` is unavailable.
    pub fn integer_buffer_scale(&self) -> i32 {
        self.scale_120.div_ceil(120).clamp(1, 8) as i32
    }

    /// Returns the largest integer scale `<= integer_buffer_scale()` that evenly divides
    /// both `buf_width` and `buf_height` (preventing `wl_surface::error::invalid_size`).
    pub fn divisible_integer_scale(&self, buf_width: u32, buf_height: u32) -> i32 {
        let max_s = self.integer_buffer_scale().max(1) as u32;
        for s in (1..=max_s).rev() {
            if buf_width.is_multiple_of(s) && buf_height.is_multiple_of(s) {
                return s as i32;
            }
        }
        1
    }

    /// Converts buffer-pixel damage coordinates into logical surface coordinates for legacy
    /// `wl_compositor < 4` `wl_surface.damage` calls.
    pub fn buffer_damage_to_surface_damage(
        &self,
        damage: DamageRect,
        buf_size: (u32, u32),
        has_viewport: bool,
        integer_scale: i32,
    ) -> (i32, i32, i32, i32) {
        let DamageRect { x, y, w, h } = damage;
        let (buf_w, buf_h) = buf_size;
        if has_viewport {
            let bw = u64::from(buf_w.max(1));
            let bh = u64::from(buf_h.max(1));
            let lw = u64::from(self.logical_width);
            let lh = u64::from(self.logical_height);
            let sx0 = (u64::from(x) * lw) / bw;
            let sy0 = (u64::from(y) * lh) / bh;
            let sx1 = (u64::from(x.saturating_add(w)) * lw).div_ceil(bw).min(lw);
            let sy1 = (u64::from(y.saturating_add(h)) * lh).div_ceil(bh).min(lh);
            (
                sx0 as i32,
                sy0 as i32,
                sx1.saturating_sub(sx0).max(1) as i32,
                sy1.saturating_sub(sy0).max(1) as i32,
            )
        } else {
            let s = (integer_scale.max(1)) as u32;
            let sx0 = x / s;
            let sy0 = y / s;
            let sx1 = x.saturating_add(w).div_ceil(s);
            let sy1 = y.saturating_add(h).div_ceil(s);
            (
                sx0 as i32,
                sy0 as i32,
                sx1.saturating_sub(sx0).max(1) as i32,
                sy1.saturating_sub(sy0).max(1) as i32,
            )
        }
    }

    /// Converts Wayland logical surface coordinates (`wl_fixed` 24.8) into physical
    /// guest framebuffer Q16.16 coordinates `[0..fb_w, 0..fb_h]`.
    pub fn surface_fixed_to_framebuffer_q16(
        &self,
        surface_x_fixed: i32,
        surface_y_fixed: i32,
        fb_width: u32,
        fb_height: u32,
    ) -> (i32, i32) {
        let lx = wl_fixed_to_f64(surface_x_fixed).clamp(0.0, f64::from(self.logical_width));
        let ly = wl_fixed_to_f64(surface_y_fixed).clamp(0.0, f64::from(self.logical_height));
        let fx = (lx / f64::from(self.logical_width)) * f64::from(fb_width.max(1));
        let fy = (ly / f64::from(self.logical_height)) * f64::from(fb_height.max(1));
        let x_q16 = (fx * 65536.0)
            .round()
            .clamp(0.0, f64::from(i32::MAX)) as i32;
        let y_q16 = (fy * 65536.0)
            .round()
            .clamp(0.0, f64::from(i32::MAX)) as i32;
        (x_q16, y_q16)
    }
}

/// Physical/logical metadata for a Wayland `wl_output`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputInfo {
    pub object_id: u32,
    pub global_name: u32,
    pub xdg_output_id: Option<u32>,
    pub name: String,
    pub description: String,
    pub make: String,
    pub model: String,
    pub mode_width: u32,
    pub mode_height: u32,
    pub refresh_mhz: u32,
    pub integer_scale: u32,
    pub logical_width: u32,
    pub logical_height: u32,
    pub done: bool,
}

impl OutputInfo {
    pub fn new(object_id: u32, global_name: u32) -> Self {
        Self {
            object_id,
            global_name,
            xdg_output_id: None,
            name: String::new(),
            description: String::new(),
            make: String::new(),
            model: String::new(),
            mode_width: 0,
            mode_height: 0,
            refresh_mhz: 60_000,
            integer_scale: 1,
            logical_width: 0,
            logical_height: 0,
            done: false,
        }
    }

    pub fn effective_scale_120(&self) -> u32 {
        if self.logical_width > 0 && self.mode_width > 0 {
            let s = ((u64::from(self.mode_width) * 120) + u64::from(self.logical_width / 2))
                / u64::from(self.logical_width);
            return (s as u32).clamp(60, 480);
        }
        self.integer_scale.clamp(1, 4) * 120
    }
}

/// Registry of Wayland outputs supporting exact & normalized connector matching (`HDMI-A-2`).
#[derive(Debug, Default)]
pub struct OutputRegistry {
    outputs: HashMap<u32, OutputInfo>,
    xdg_to_output: HashMap<u32, u32>,
}

impl OutputRegistry {
    pub fn insert(&mut self, info: OutputInfo) {
        self.outputs.insert(info.object_id, info);
    }

    pub fn attach_xdg_output(&mut self, output_id: u32, xdg_output_id: u32) {
        if let Some(o) = self.outputs.get_mut(&output_id) {
            o.xdg_output_id = Some(xdg_output_id);
            self.xdg_to_output.insert(xdg_output_id, output_id);
        }
    }

    pub fn get_mut(&mut self, output_id: u32) -> Option<&mut OutputInfo> {
        self.outputs.get_mut(&output_id)
    }

    pub fn get_by_xdg_mut(&mut self, xdg_output_id: u32) -> Option<&mut OutputInfo> {
        let oid = *self.xdg_to_output.get(&xdg_output_id)?;
        self.outputs.get_mut(&oid)
    }

    pub fn remove_by_global(&mut self, global_name: u32) -> Option<(u32, Option<u32>)> {
        let oid = self
            .outputs
            .iter()
            .find(|(_, info)| info.global_name == global_name)
            .map(|(&oid, _)| oid)?;
        let removed = self.outputs.remove(&oid)?;
        if let Some(xid) = removed.xdg_output_id {
            self.xdg_to_output.remove(&xid);
        }
        Some((oid, removed.xdg_output_id))
    }

    pub fn all(&self) -> Vec<&OutputInfo> {
        let mut v: Vec<&OutputInfo> = self.outputs.values().collect();
        v.sort_by_key(|o| o.global_name);
        v
    }

    /// Matches an output selector such as `"HDMI-A-2"` or `"DP-1"`.
    pub fn match_output(&self, query: &str) -> Option<&OutputInfo> {
        let needle = query.trim();
        if needle.is_empty() {
            return None;
        }
        let ordered = self.all();
        if let Some(exact) = ordered
            .iter()
            .find(|o| !o.name.is_empty() && o.name.eq_ignore_ascii_case(needle))
        {
            return Some(*exact);
        }
        let needle_lower = needle.to_ascii_lowercase();
        ordered
            .iter()
            .find(|o| !o.name.is_empty() && o.name.to_ascii_lowercase().starts_with(&needle_lower))
            .copied()
    }
}

/// Tracks compositor-advertised `zwp_linux_dmabuf_v1` formats and exact 64-bit DRM modifiers.
#[derive(Debug, Default)]
pub struct DmabufNegotiator {
    formats: HashMap<u32, HashSet<u64>>,
    feedback_table: Vec<(u32, u64)>,
    pending_feedback: HashMap<u32, HashSet<u64>>,
    feedback_dirty: bool,
}

impl DmabufNegotiator {
    pub fn record_format(&mut self, fourcc: u32) {
        self.formats.entry(fourcc).or_default();
    }

    pub fn record_modifier(&mut self, fourcc: u32, modifier: u64) {
        self.formats.entry(fourcc).or_default().insert(modifier);
    }

    /// Parses a v4 `zwp_linux_dmabuf_feedback_v1.format_table` blob (`16` bytes per entry:
    /// `[fourcc: u32 LE, pad: u32, modifier: u64 LE]`).
    pub fn load_feedback_format_table(&mut self, bytes: &[u8]) {
        self.feedback_table.clear();
        self.pending_feedback.clear();
        self.feedback_dirty = true;
        for entry in bytes.chunks_exact(16) {
            let fourcc = u32::from_le_bytes(entry[0..4].try_into().unwrap());
            let modifier = u64::from_le_bytes(entry[8..16].try_into().unwrap());
            self.feedback_table.push((fourcc, modifier));
        }
    }

    /// Records v4 `tranche_formats` (`u16` indices into `feedback_table`) into the staged set
    /// until `zwp_linux_dmabuf_feedback_v1.done` commits the replacement atomically.
    pub fn apply_tranche_indices(&mut self, raw_indices: &[u8]) {
        self.feedback_dirty = true;
        for chunk in raw_indices.chunks_exact(2) {
            let idx = u16::from_ne_bytes([chunk[0], chunk[1]]) as usize;
            if let Some(&(fourcc, modifier)) = self.feedback_table.get(idx) {
                self.pending_feedback
                    .entry(fourcc)
                    .or_default()
                    .insert(modifier);
            }
        }
    }

    /// Atomically commits pending v4 feedback tranches on `zwp_linux_dmabuf_feedback_v1.done`.
    pub fn commit_feedback_done(&mut self) {
        if self.feedback_dirty {
            self.formats = std::mem::take(&mut self.pending_feedback);
            self.feedback_dirty = false;
        }
    }

    /// Exact modifier matching: `DRM_FORMAT_MOD_INVALID` ONLY matches `DRM_FORMAT_MOD_INVALID`
    /// (implicit modifier), never acting as a wildcard for explicit modifiers.
    pub fn supports(&self, fourcc: u32, modifier: u64) -> bool {
        let Some(mods) = self.formats.get(&fourcc) else {
            return false;
        };
        if mods.is_empty() {
            return modifier == DRM_FORMAT_MOD_INVALID;
        }
        mods.contains(&modifier)
    }

    pub fn supports_xrgb8888(&self) -> bool {
        self.formats.contains_key(&DRM_FORMAT_XRGB8888)
    }

    pub fn supports_argb8888(&self) -> bool {
        self.formats.contains_key(&DRM_FORMAT_ARGB8888)
    }

    pub fn formats_mask(&self) -> u32 {
        let mut mask = 0u32;
        if self.supports_xrgb8888() {
            mask |= 1 << 0;
        }
        if self.supports_argb8888() {
            mask |= 1 << 1;
        }
        mask
    }

    pub fn total_pairs(&self) -> usize {
        self.formats.values().map(|s| s.len().max(1)).sum()
    }
}

/// Connector advertised by a compositor's `wp_drm_lease_device_v1` global.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrmLeaseConnector {
    pub object_id: u32,
    pub device_id: u32,
    pub name: String,
    pub description: String,
    pub connector_id: u32,
    pub done: bool,
    pub withdrawn: bool,
}

/// Tracks `wp_drm_lease_device_v1` devices, leasable physical connectors, and active leases.
#[derive(Debug, Default)]
pub struct DrmLeaseTracker {
    pub devices: Vec<u32>,
    pub connectors: HashMap<u32, DrmLeaseConnector>,
    pub active_lease_id: Option<u32>,
    pub leased_fd: Option<OwnedFd>,
    pub lease_finished: bool,
}

impl DrmLeaseTracker {
    pub fn add_device(&mut self, dev_id: u32) {
        if !self.devices.contains(&dev_id) {
            self.devices.push(dev_id);
        }
    }

    pub fn add_connector(&mut self, device_id: u32, connector_obj_id: u32) {
        self.connectors.insert(
            connector_obj_id,
            DrmLeaseConnector {
                object_id: connector_obj_id,
                device_id,
                name: String::new(),
                description: String::new(),
                connector_id: 0,
                done: false,
                withdrawn: false,
            },
        );
    }

    pub fn connector_mut(&mut self, connector_obj_id: u32) -> Option<&mut DrmLeaseConnector> {
        self.connectors.get_mut(&connector_obj_id)
    }

    pub fn find_connector(&self, query: &str) -> Option<&DrmLeaseConnector> {
        let needle = query.trim();
        if needle.is_empty() {
            return None;
        }
        let mut available: Vec<&DrmLeaseConnector> = self
            .connectors
            .values()
            .filter(|c| !c.withdrawn && !c.name.is_empty())
            .collect();
        available.sort_by_key(|c| c.connector_id);
        available
            .into_iter()
            .find(|c| c.name.eq_ignore_ascii_case(needle))
    }

    pub fn active_connectors(&self) -> Vec<&DrmLeaseConnector> {
        let mut list: Vec<&DrmLeaseConnector> = self
            .connectors
            .values()
            .filter(|c| !c.withdrawn)
            .collect();
        list.sort_by_key(|c| c.connector_id);
        list
    }
}
