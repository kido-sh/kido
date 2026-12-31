//! Browser input decoding, pointer motion coalescing, and `KMTL_OP_POLL_INPUT` serialization.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use super::config::MAX_FRAME_DIM;

/// Wire constants matching `vmm/kmtl_proto.h` input ABI.
pub const KMTL_MAX_INPUT_BATCH: u32 = 256;
pub const KMTL_INPUT_TIER_WEB_COALESCED: u32 = 2;
pub const KMTL_IN_EV_KEY_DOWN: u16 = 1;
pub const KMTL_IN_EV_KEY_UP: u16 = 2;
pub const KMTL_IN_EV_MODIFIERS: u16 = 3;
pub const KMTL_IN_EV_PTR_MOVE: u16 = 4;
pub const KMTL_IN_EV_BTN_DOWN: u16 = 5;
pub const KMTL_IN_EV_BTN_UP: u16 = 6;
pub const KMTL_IN_EV_SCROLL: u16 = 7;
pub const KMTL_IN_EV_FOCUS: u16 = 12;

pub const KMTL_INPUT_FLAG_COALESCED: u32 = 1 << 1;
pub const KMTL_INPUT_FLAG_SYNTHETIC: u32 = 1 << 2;
pub const KMTL_INPUT_FLAG_REPEAT: u32 = 1 << 3;
pub const KMTL_INPUT_FLAG_PRECISE: u32 = 1 << 4;

pub const KMTL_INPUT_MOD_SHIFT: u32 = 1 << 16;
pub const KMTL_INPUT_MOD_CTRL: u32 = 1 << 17;
pub const KMTL_INPUT_MOD_ALT: u32 = 1 << 18;
pub const KMTL_INPUT_MOD_META: u32 = 1 << 19;
pub const KMTL_INPUT_MOD_CAPS: u32 = 1 << 20;
const KMTL_INPUT_MOD_MASK: u32 = KMTL_INPUT_MOD_SHIFT
    | KMTL_INPUT_MOD_CTRL
    | KMTL_INPUT_MOD_ALT
    | KMTL_INPUT_MOD_META
    | KMTL_INPUT_MOD_CAPS;

pub const KMTL_INPUT_CAP_REL_PTR: u32 = 1 << 0;
pub const KMTL_INPUT_CAP_ABS_PTR: u32 = 1 << 1;
pub const KMTL_INPUT_CAP_SCROLL: u32 = 1 << 2;

pub const KMTL_INPUT_EVENT_LEN: usize = 32;
pub const KMTL_INPUT_POLL_RESP_LEN: usize = 48;

pub(super) const INPUT_RING_DEFAULT_CAP: usize = 2048;
const INPUT_RING_MAX_CAP: usize = 16384;
const MAX_BUTTON_CODE: u16 = 31;
const MAX_KEY_CODE: u16 = 511;

/// Wire-compatible `kmtl_input_event_t` (32 bytes, little-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KmtlInputEvent {
    pub timestamp_ns: u64,
    pub ev_type: u16,
    pub code: u16,
    pub flags: u32,
    pub x_q16: i32,
    pub y_q16: i32,
    pub dx_q16: i32,
    pub dy_q16: i32,
}

impl KmtlInputEvent {
    pub fn encode_le(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.timestamp_ns.to_le_bytes());
        out.extend_from_slice(&self.ev_type.to_le_bytes());
        out.extend_from_slice(&self.code.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.x_q16.to_le_bytes());
        out.extend_from_slice(&self.y_q16.to_le_bytes());
        out.extend_from_slice(&self.dx_q16.to_le_bytes());
        out.extend_from_slice(&self.dy_q16.to_le_bytes());
    }
}

/// Converts a finite `f64` coordinate/delta into signed Q16.16 fixed-point with clamping.
pub fn f64_to_q16(v: f64) -> Option<i32> {
    if !v.is_finite() {
        return None;
    }
    let scaled = v * 65536.0;
    if scaled >= i32::MAX as f64 {
        Some(i32::MAX)
    } else if scaled <= i32::MIN as f64 {
        Some(i32::MIN)
    } else {
        Some(scaled as i32)
    }
}

/// Optional sink invoked alongside `WebInputQueue` insertion (e.g., VirtIO-Input bridge).
pub type InputEventListener = Arc<dyn Fn(KmtlInputEvent, u32, u32) + Send + Sync>;

/// Binary header magic (`"KG"`) and packet length for compact 18-byte WebSocket gamepad frames:
/// `[magic: 2B ("KG"), version: u8 (1), lx: i16 LE, ly: i16 LE, rx: i16 LE, ry: i16 LE,
///  l2: u16 LE, r2: u16 LE, hat: u8, buttons: u16 LE]`.
pub const WEB_GAMEPAD_BINARY_MAGIC: [u8; 2] = *b"KG";
pub const WEB_GAMEPAD_BINARY_VERSION: u8 = 1;
pub const WEB_GAMEPAD_BINARY_LEN: usize = 18;

/// Decoded host-to-guest gamepad state received over `--web-display` WebSocket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebGamepadState {
    pub lx: i16,
    pub ly: i16,
    pub rx: i16,
    pub ry: i16,
    pub l2: u16,
    pub r2: u16,
    pub hat: u8,
    pub buttons: u16,
}

impl Default for WebGamepadState {
    fn default() -> Self {
        Self {
            lx: 0,
            ly: 0,
            rx: 0,
            ry: 0,
            l2: 0,
            r2: 0,
            hat: 8,
            buttons: 0,
        }
    }
}

/// Optional sink invoked for incoming `--web-display` WebSocket gamepad frames.
pub type GamepadEventListener = Arc<dyn Fn(WebGamepadState) + Send + Sync>;

/// Thread-safe input buffer implementing `kmtl_input_ring_t` backpressure invariants:
/// under load, consecutive pointer motion events are coalesced while discrete key/button
/// press and release events are preserved.
pub struct WebInputQueue {
    inner: Mutex<InputQueueInner>,
    listener: Mutex<Option<InputEventListener>>,
}

struct InputQueueInner {
    events: VecDeque<KmtlInputEvent>,
    cap: usize,
    coalesced_count: u64,
    dropped_count: u64,
    total_pushed: u64,
    last_ts_ns: u64,
}

impl WebInputQueue {
    pub fn new(initial_cap: usize) -> Self {
        let cap = initial_cap.clamp(16, INPUT_RING_MAX_CAP);
        Self {
            inner: Mutex::new(InputQueueInner {
                events: VecDeque::with_capacity(cap),
                cap,
                coalesced_count: 0,
                dropped_count: 0,
                total_pushed: 0,
                last_ts_ns: 0,
            }),
            listener: Mutex::new(None),
        }
    }

    /// Registers a listener notified for each incoming event with current display dimensions.
    pub fn set_on_event(&self, cb: InputEventListener) {
        *self.listener.lock().unwrap() = Some(cb);
    }

    /// Pushes an event into the ring and forwards it to any registered listener with
    /// `(surface_w, surface_h)`.
    pub fn push_with_size(&self, ev: KmtlInputEvent, surface_w: u32, surface_h: u32) -> bool {
        let ok = self.push(ev);
        let cb = self.listener.lock().unwrap().clone();
        if let Some(listener) = cb {
            listener(ev, surface_w, surface_h);
        }
        ok
    }

    pub fn push(&self, mut ev: KmtlInputEvent) -> bool {
        let mut q = self.inner.lock().unwrap();
        if ev.timestamp_ns < q.last_ts_ns {
            ev.timestamp_ns = q.last_ts_ns;
        } else {
            q.last_ts_ns = ev.timestamp_ns;
        }

        let reserve = (q.cap / 4).clamp(4, 256).min(q.cap / 2);
        let high_water = q.cap.saturating_sub(reserve);
        let discrete_reserve = (reserve / 2).max(2);

        if ev.ev_type == KMTL_IN_EV_PTR_MOVE {
            if q.events.len() >= high_water {
                if let Some(tail) = q.events.back_mut() {
                    if tail.ev_type == KMTL_IN_EV_PTR_MOVE && tail.code == ev.code {
                        coalesce_ptr_move(tail, &ev);
                        q.coalesced_count = q.coalesced_count.saturating_add(1);
                        q.total_pushed = q.total_pushed.saturating_add(1);
                        return true;
                    }
                }
                if q.events.len() >= q.cap.saturating_sub(discrete_reserve) {
                    compact_motion(&mut q);
                    if let Some(tail) = q.events.back_mut() {
                        if tail.ev_type == KMTL_IN_EV_PTR_MOVE && tail.code == ev.code {
                            coalesce_ptr_move(tail, &ev);
                            q.coalesced_count = q.coalesced_count.saturating_add(1);
                            q.total_pushed = q.total_pushed.saturating_add(1);
                            return true;
                        }
                    }
                    if q.events.len() >= q.cap.saturating_sub(discrete_reserve) {
                        if q.cap < INPUT_RING_MAX_CAP {
                            q.cap = (q.cap * 2).min(INPUT_RING_MAX_CAP);
                        } else {
                            q.dropped_count = q.dropped_count.saturating_add(1);
                            return false;
                        }
                    }
                }
            }
            q.events.push_back(ev);
            q.total_pushed = q.total_pushed.saturating_add(1);
            return true;
        }

        // Discrete events (key/button/scroll/modifiers/focus): preserve headroom.
        if q.events.len() >= q.cap {
            compact_motion(&mut q);
        }
        if q.events.len() >= q.cap {
            if q.cap < INPUT_RING_MAX_CAP {
                q.cap = (q.cap * 2).min(INPUT_RING_MAX_CAP);
            } else {
                q.dropped_count = q.dropped_count.saturating_add(1);
                return false;
            }
        }
        q.events.push_back(ev);
        q.total_pushed = q.total_pushed.saturating_add(1);
        true
    }

    pub fn poll_events(&self, max_events: usize) -> (Vec<KmtlInputEvent>, u32, u32, u64, u64) {
        let mut q = self.inner.lock().unwrap();
        let n = max_events.min(q.events.len());
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            if let Some(ev) = q.events.pop_front() {
                out.push(ev);
            }
        }
        (
            out,
            q.events.len() as u32,
            q.cap as u32,
            q.coalesced_count,
            q.dropped_count,
        )
    }

    /// Encodes a complete `KMTL_OP_POLL_INPUT` extra response payload (`kmtl_input_poll_resp_t`
    /// followed by `count` `kmtl_input_event_t` entries). Returns `Some((count, pending, bytes))`
    /// or `None` if `out_cap` cannot hold the fixed 48-byte response header.
    pub fn poll_wire_bytes(&self, req_max: u32, out_cap: usize) -> Option<(u32, u32, Vec<u8>)> {
        if out_cap < KMTL_INPUT_POLL_RESP_LEN {
            return None;
        }
        let fit_max = (out_cap - KMTL_INPUT_POLL_RESP_LEN) / KMTL_INPUT_EVENT_LEN;
        let capped = (req_max.min(KMTL_MAX_INPUT_BATCH) as usize).min(fit_max);
        let (events, pending, ring_cap, coalesced, dropped) = self.poll_events(capped);
        let count = events.len() as u32;
        let cap_flags = KMTL_INPUT_CAP_REL_PTR | KMTL_INPUT_CAP_ABS_PTR | KMTL_INPUT_CAP_SCROLL;

        let mut buf = Vec::with_capacity(
            KMTL_INPUT_POLL_RESP_LEN + events.len() * KMTL_INPUT_EVENT_LEN,
        );
        // kmtl_input_caps_t (24 bytes)
        buf.extend_from_slice(&KMTL_INPUT_TIER_WEB_COALESCED.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // source_max_hz = 0 (event-driven)
        buf.extend_from_slice(&ring_cap.to_le_bytes());
        buf.extend_from_slice(&cap_flags.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        // kmtl_input_poll_resp_t tail (24 bytes)
        buf.extend_from_slice(&count.to_le_bytes());
        buf.extend_from_slice(&pending.to_le_bytes());
        buf.extend_from_slice(&coalesced.to_le_bytes());
        buf.extend_from_slice(&dropped.to_le_bytes());
        debug_assert_eq!(buf.len(), KMTL_INPUT_POLL_RESP_LEN);

        for ev in &events {
            ev.encode_le(&mut buf);
        }
        Some((count, pending, buf))
    }

    pub fn total_pushed(&self) -> u64 {
        self.inner.lock().unwrap().total_pushed
    }

    #[allow(dead_code)]
    pub fn clear(&self) {
        self.inner.lock().unwrap().events.clear();
    }
}

fn coalesce_ptr_move(dst: &mut KmtlInputEvent, src: &KmtlInputEvent) {
    dst.timestamp_ns = src.timestamp_ns;
    dst.x_q16 = src.x_q16;
    dst.y_q16 = src.y_q16;
    dst.dx_q16 = dst.dx_q16.saturating_add(src.dx_q16);
    dst.dy_q16 = dst.dy_q16.saturating_add(src.dy_q16);
    dst.flags = src.flags | KMTL_INPUT_FLAG_COALESCED;
}

fn compact_motion(q: &mut InputQueueInner) {
    if q.events.len() < 2 {
        return;
    }
    let mut compacted: VecDeque<KmtlInputEvent> = VecDeque::with_capacity(q.events.len());
    while let Some(cur) = q.events.pop_front() {
        if cur.ev_type == KMTL_IN_EV_PTR_MOVE {
            if let Some(prev) = compacted.back_mut() {
                if prev.ev_type == KMTL_IN_EV_PTR_MOVE && prev.code == cur.code {
                    coalesce_ptr_move(prev, &cur);
                    q.coalesced_count = q.coalesced_count.saturating_add(1);
                    continue;
                }
            }
        }
        compacted.push_back(cur);
    }
    q.events = compacted;
}

/// Validates and parses a JSON input message received from a browser WebSocket client.
pub fn parse_input_json(
    text: &str,
    surface_w: u32,
    surface_h: u32,
    now_ns: u64,
) -> Result<KmtlInputEvent, &'static str> {
    if text.len() > 2048 {
        return Err("input message too large");
    }
    let s = text.trim();
    if !s.starts_with('{') || !s.ends_with('}') {
        return Err("input message must be a JSON object");
    }
    let max_x = f64::from(surface_w.max(MAX_FRAME_DIM));
    let max_y = f64::from(surface_h.max(MAX_FRAME_DIM));

    let kind = json_find_str(s, "t").ok_or("missing event type 't'")?;
    let mod_bits = (json_find_u64(s, "mod").unwrap_or(0) as u32) & KMTL_INPUT_MOD_MASK;

    match kind {
        "move" => {
            let x = json_find_f64(s, "x").ok_or("missing move x")?;
            let y = json_find_f64(s, "y").ok_or("missing move y")?;
            let dx = json_find_f64(s, "dx").unwrap_or(0.0);
            let dy = json_find_f64(s, "dy").unwrap_or(0.0);
            if !x.is_finite() || !y.is_finite() || !dx.is_finite() || !dy.is_finite() {
                return Err("non-finite pointer coordinates");
            }
            if x < -max_x || x > max_x * 2.0 || y < -max_y || y > max_y * 2.0 {
                return Err("pointer coordinates out of bounds");
            }
            if dx.abs() > max_x * 2.0 || dy.abs() > max_y * 2.0 {
                return Err("pointer delta out of bounds");
            }
            let cx = x.clamp(0.0, f64::from(surface_w.max(1)));
            let cy = y.clamp(0.0, f64::from(surface_h.max(1)));
            Ok(KmtlInputEvent {
                timestamp_ns: now_ns,
                ev_type: KMTL_IN_EV_PTR_MOVE,
                code: 0,
                flags: mod_bits,
                x_q16: f64_to_q16(cx).ok_or("x overflow")?,
                y_q16: f64_to_q16(cy).ok_or("y overflow")?,
                dx_q16: f64_to_q16(dx).ok_or("dx overflow")?,
                dy_q16: f64_to_q16(dy).ok_or("dy overflow")?,
            })
        }
        "btn" => {
            let btn = json_find_u64(s, "b").ok_or("missing button 'b'")?;
            if btn > u64::from(MAX_BUTTON_CODE) {
                return Err("button code out of range");
            }
            let down = json_find_bool(s, "d").ok_or("missing button state 'd'")?;
            let x = json_find_f64(s, "x").unwrap_or(0.0);
            let y = json_find_f64(s, "y").unwrap_or(0.0);
            if !x.is_finite() || !y.is_finite() {
                return Err("non-finite button coordinates");
            }
            let cx = x.clamp(0.0, f64::from(surface_w.max(1)));
            let cy = y.clamp(0.0, f64::from(surface_h.max(1)));
            Ok(KmtlInputEvent {
                timestamp_ns: now_ns,
                ev_type: if down {
                    KMTL_IN_EV_BTN_DOWN
                } else {
                    KMTL_IN_EV_BTN_UP
                },
                code: btn as u16,
                flags: mod_bits,
                x_q16: f64_to_q16(cx).ok_or("x overflow")?,
                y_q16: f64_to_q16(cy).ok_or("y overflow")?,
                dx_q16: 0,
                dy_q16: 0,
            })
        }
        "wheel" => {
            let dx = json_find_f64(s, "dx").unwrap_or(0.0);
            let dy = json_find_f64(s, "dy").unwrap_or(0.0);
            let x = json_find_f64(s, "x").unwrap_or(0.0);
            let y = json_find_f64(s, "y").unwrap_or(0.0);
            if !dx.is_finite() || !dy.is_finite() || !x.is_finite() || !y.is_finite() {
                return Err("non-finite wheel values");
            }
            if dx.abs() > 32768.0 || dy.abs() > 32768.0 {
                return Err("wheel delta out of bounds");
            }
            let precise = json_find_bool(s, "p").unwrap_or(false);
            let flags = mod_bits | if precise { KMTL_INPUT_FLAG_PRECISE } else { 0 };
            let cx = x.clamp(0.0, f64::from(surface_w.max(1)));
            let cy = y.clamp(0.0, f64::from(surface_h.max(1)));
            Ok(KmtlInputEvent {
                timestamp_ns: now_ns,
                ev_type: KMTL_IN_EV_SCROLL,
                code: 0,
                flags,
                x_q16: f64_to_q16(cx).ok_or("x overflow")?,
                y_q16: f64_to_q16(cy).ok_or("y overflow")?,
                dx_q16: f64_to_q16(dx).ok_or("dx overflow")?,
                dy_q16: f64_to_q16(dy).ok_or("dy overflow")?,
            })
        }
        "key" => {
            let code = json_find_u64(s, "c").ok_or("missing key code 'c'")?;
            if code > u64::from(MAX_KEY_CODE) {
                return Err("key code out of range");
            }
            let down = json_find_bool(s, "d").ok_or("missing key state 'd'")?;
            let repeat = json_find_bool(s, "r").unwrap_or(false);
            let flags = mod_bits | if repeat { KMTL_INPUT_FLAG_REPEAT } else { 0 };
            Ok(KmtlInputEvent {
                timestamp_ns: now_ns,
                ev_type: if down {
                    KMTL_IN_EV_KEY_DOWN
                } else {
                    KMTL_IN_EV_KEY_UP
                },
                code: code as u16,
                flags,
                x_q16: 0,
                y_q16: 0,
                dx_q16: 0,
                dy_q16: 0,
            })
        }
        "mod" => Ok(KmtlInputEvent {
            timestamp_ns: now_ns,
            ev_type: KMTL_IN_EV_MODIFIERS,
            code: 0,
            flags: mod_bits,
            x_q16: 0,
            y_q16: 0,
            dx_q16: 0,
            dy_q16: 0,
        }),
        "focus" => {
            let focused = json_find_bool(s, "f").ok_or("missing focus flag 'f'")?;
            Ok(KmtlInputEvent {
                timestamp_ns: now_ns,
                ev_type: KMTL_IN_EV_FOCUS,
                code: u16::from(focused),
                flags: mod_bits,
                x_q16: 0,
                y_q16: 0,
                dx_q16: 0,
                dy_q16: 0,
            })
        }
        _ => Err("unsupported input event type"),
    }
}

/// Parses a compact 24-byte binary input packet (`[ev_type:u16, code:u16, flags:u32,
/// x_q16:i32, y_q16:i32, dx_q16:i32, dy_q16:i32]`).
pub fn parse_input_binary(data: &[u8], now_ns: u64) -> Result<KmtlInputEvent, &'static str> {
    if data.len() != 24 {
        return Err("binary input event must be 24 bytes");
    }
    let ev_type = u16::from_le_bytes(data[0..2].try_into().unwrap());
    let code = u16::from_le_bytes(data[2..4].try_into().unwrap());
    let raw_flags = u32::from_le_bytes(data[4..8].try_into().unwrap());
    let x_q16 = i32::from_le_bytes(data[8..12].try_into().unwrap());
    let y_q16 = i32::from_le_bytes(data[12..16].try_into().unwrap());
    let dx_q16 = i32::from_le_bytes(data[16..20].try_into().unwrap());
    let dy_q16 = i32::from_le_bytes(data[20..24].try_into().unwrap());

    let allowed_flags = KMTL_INPUT_MOD_MASK | KMTL_INPUT_FLAG_REPEAT | KMTL_INPUT_FLAG_PRECISE;
    let flags = raw_flags & allowed_flags;
    match ev_type {
        KMTL_IN_EV_KEY_DOWN | KMTL_IN_EV_KEY_UP => {
            if code > MAX_KEY_CODE {
                return Err("binary key code out of range");
            }
        }
        KMTL_IN_EV_BTN_DOWN | KMTL_IN_EV_BTN_UP => {
            if code > MAX_BUTTON_CODE {
                return Err("binary button code out of range");
            }
        }
        KMTL_IN_EV_PTR_MOVE | KMTL_IN_EV_SCROLL | KMTL_IN_EV_MODIFIERS => {
            if code != 0 {
                return Err("unexpected non-zero code");
            }
        }
        KMTL_IN_EV_FOCUS => {
            if code > 1 {
                return Err("invalid focus code");
            }
        }
        _ => return Err("unsupported binary input event type"),
    }
    Ok(KmtlInputEvent {
        timestamp_ns: now_ns,
        ev_type,
        code,
        flags,
        x_q16,
        y_q16,
        dx_q16,
        dy_q16,
    })
}

/// Parses a JSON gamepad state message (`{"t":"gamepad","lx":0,"ly":0,"rx":0,"ry":0,
/// "l2":0,"r2":0,"hat":8,"b":0}`) received over `--web-display` WebSocket.
/// Returns `Ok(None)` if the JSON message is a different event type.
pub fn parse_gamepad_json(text: &str) -> Result<Option<WebGamepadState>, &'static str> {
    if text.len() > 2048 {
        return Err("gamepad message too large");
    }
    let s = text.trim();
    if !s.starts_with('{') || !s.ends_with('}') {
        return Err("gamepad message must be a JSON object");
    }
    let Some(kind) = json_find_str(s, "t") else {
        return Ok(None);
    };
    if kind != "gamepad" {
        return Ok(None);
    }
    let parse_axis = |key: &str| -> Result<i16, &'static str> {
        let Some(raw) = json_find_i64(s, key) else {
            return if json_find_value(s, key).is_some() {
                Err("invalid gamepad axis value")
            } else {
                Ok(0)
            };
        };
        if !(i64::from(i16::MIN)..=i64::from(i16::MAX)).contains(&raw) {
            return Err("gamepad axis out of range");
        }
        Ok((raw as i16).clamp(-32767, 32767))
    };
    let parse_u16_field = |key: &str| -> Result<u16, &'static str> {
        let Some(raw) = json_find_u64(s, key) else {
            return if json_find_value(s, key).is_some() {
                Err("invalid gamepad unsigned field")
            } else {
                Ok(0)
            };
        };
        if raw > u64::from(u16::MAX) {
            return Err("gamepad unsigned field out of range");
        }
        Ok(raw as u16)
    };

    let lx = parse_axis("lx")?;
    let ly = parse_axis("ly")?;
    let rx = parse_axis("rx")?;
    let ry = parse_axis("ry")?;
    let l2 = parse_u16_field("l2")?;
    let r2 = parse_u16_field("r2")?;
    let buttons = parse_u16_field("b")?;
    let hat = match json_find_u64(s, "hat") {
        Some(v) if v <= 7 => v as u8,
        Some(v) if v <= 15 => 8,
        Some(_) => return Err("gamepad hat value out of range"),
        None if json_find_value(s, "hat").is_some() => return Err("invalid gamepad hat value"),
        None => 8,
    };

    Ok(Some(WebGamepadState {
        lx,
        ly,
        rx,
        ry,
        l2,
        r2,
        hat,
        buttons,
    }))
}

/// Parses a compact 18-byte binary gamepad frame (`"KG"`, version `1`, followed by the
/// 15-byte little-endian gamepad HID payload).
pub fn parse_gamepad_binary(data: &[u8]) -> Result<WebGamepadState, &'static str> {
    if data.len() != WEB_GAMEPAD_BINARY_LEN {
        return Err("binary gamepad packet must be 18 bytes");
    }
    if data[0..2] != WEB_GAMEPAD_BINARY_MAGIC {
        return Err("invalid binary gamepad magic");
    }
    if data[2] != WEB_GAMEPAD_BINARY_VERSION {
        return Err("unsupported binary gamepad version");
    }
    let lx = i16::from_le_bytes([data[3], data[4]]).clamp(-32767, 32767);
    let ly = i16::from_le_bytes([data[5], data[6]]).clamp(-32767, 32767);
    let rx = i16::from_le_bytes([data[7], data[8]]).clamp(-32767, 32767);
    let ry = i16::from_le_bytes([data[9], data[10]]).clamp(-32767, 32767);
    let l2 = u16::from_le_bytes([data[11], data[12]]);
    let r2 = u16::from_le_bytes([data[13], data[14]]);
    let raw_hat = data[15];
    if raw_hat > 15 {
        return Err("binary gamepad hat out of range");
    }
    let hat = if raw_hat <= 7 { raw_hat } else { 8 };
    let buttons = u16::from_le_bytes([data[16], data[17]]);
    Ok(WebGamepadState {
        lx,
        ly,
        rx,
        ry,
        l2,
        r2,
        hat,
        buttons,
    })
}

fn json_find_i64(obj: &str, key: &str) -> Option<i64> {
    let val = json_find_value(obj, key)?;
    let end = val
        .find([',', '}', ' ', '\t', '\r', '\n'])
        .unwrap_or(val.len());
    val[..end].parse::<i64>().ok()
}

/// Finds the value slice for a top-level (depth == 1) JSON object key, skipping nested
/// objects/arrays and string literals with escape sequences so nested keys cannot shadow
/// top-level fields.
fn json_find_value<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let bytes = obj.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b'{' {
        return None;
    }
    i += 1;

    let mut depth: usize = 1;
    let mut expect_key = true;

    while i < bytes.len() && depth > 0 {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        match bytes[i] {
            b'"' => {
                let str_start = i + 1;
                i += 1;
                let mut escaped = false;
                while i < bytes.len() {
                    let b = bytes[i];
                    if escaped {
                        escaped = false;
                    } else if b == b'\\' {
                        escaped = true;
                    } else if b == b'"' {
                        break;
                    }
                    i += 1;
                }
                if i >= bytes.len() {
                    return None;
                }
                let content = &obj[str_start..i];
                i += 1;
                if depth == 1 && expect_key {
                    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    if i >= bytes.len() || bytes[i] != b':' {
                        return None;
                    }
                    i += 1;
                    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    if content == key {
                        return Some(&obj[i..]);
                    }
                    expect_key = false;
                }
            }
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth -= 1;
                i += 1;
                if depth == 1 {
                    expect_key = false;
                }
            }
            b',' => {
                i += 1;
                if depth == 1 {
                    expect_key = true;
                }
            }
            _ => {
                i += 1;
            }
        }
    }
    None
}

fn json_find_str<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let val = json_find_value(obj, key)?;
    let rest = val.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn json_find_f64(obj: &str, key: &str) -> Option<f64> {
    let val = json_find_value(obj, key)?;
    let end = val
        .find([',', '}', ' ', '\t', '\r', '\n'])
        .unwrap_or(val.len());
    val[..end].parse::<f64>().ok()
}

fn json_find_u64(obj: &str, key: &str) -> Option<u64> {
    let val = json_find_value(obj, key)?;
    let end = val
        .find([',', '}', ' ', '\t', '\r', '\n'])
        .unwrap_or(val.len());
    val[..end].parse::<u64>().ok()
}

fn json_find_bool(obj: &str, key: &str) -> Option<bool> {
    let val = json_find_value(obj, key)?;
    if val.starts_with("true") {
        Some(true)
    } else if val.starts_with("false") {
        Some(false)
    } else {
        None
    }
}
