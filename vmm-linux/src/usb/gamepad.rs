//! Virtual USB 2.0 High-Speed HID Gamepad (`Usage Page 0x01` Generic Desktop,
//! `Usage 0x05` Game Pad) compatible with macOS `IOHIDFamily` and Linux
//! `hid-generic` / `evdev` without any guest driver.
//!
//! Packed 15-byte Input Report layout (little-endian, no Report ID):
//! - Bytes `0..8`:  4x signed 16-bit analog stick axes `LX`, `LY`, `RX`, `RY` (`-32767..=32767`)
//!   mapped to Generic Desktop usages `X (0x30)`, `Y (0x31)`, `Rx (0x33)`, `Ry (0x34)`.
//! - Bytes `8..12`: 2x unsigned 16-bit analog triggers `L2`, `R2` (`0..=65535`)
//!   mapped to Generic Desktop usages `Z (0x32)`, `Rz (0x35)`.
//! - Byte `12`:     4-bit 8-way Hat Switch (`0..=7` N..NW, `8` centered/null) in bits `0..4`,
//!   plus 4-bit constant zero padding in bits `4..8`.
//! - Bytes `13..15`: 16-bit digital button bitmask (`Buttons 1..=16`, bits `0..16`).
//!
//! Packed 2-byte Output Report layout (no Report ID, delivered via Interrupt OUT `0x01`
//! or Control `SET_REPORT` Output):
//! - Byte `0`: `strong_motor` (`0..=255`, low-frequency rumble motor)
//! - Byte `1`: `weak_motor` (`0..=255`, high-frequency rumble motor)

use std::sync::{Arc, Mutex};

use super::device::{
    encode_usb_string_desc, SetupPacket, UsbDevice, UsbDeviceInfo, UsbEndpointKind, UsbSpeed,
    UsbTransferResult, HID_REQ_GET_IDLE, HID_REQ_GET_PROTOCOL, HID_REQ_GET_REPORT,
    HID_REQ_SET_IDLE, HID_REQ_SET_PROTOCOL, HID_REQ_SET_REPORT, USB_DESC_CONFIGURATION,
    USB_DESC_DEVICE, USB_DESC_DEVICE_QUALIFIER, USB_DESC_ENDPOINT, USB_DESC_HID,
    USB_DESC_HID_REPORT, USB_DESC_INTERFACE, USB_DESC_STRING, USB_REQ_CLEAR_FEATURE,
    USB_REQ_GET_CONFIGURATION, USB_REQ_GET_DESCRIPTOR, USB_REQ_GET_INTERFACE, USB_REQ_GET_STATUS,
    USB_REQ_SET_ADDRESS, USB_REQ_SET_CONFIGURATION, USB_REQ_SET_FEATURE, USB_REQ_SET_INTERFACE,
    USB_TYPE_CLASS, USB_TYPE_STANDARD,
};

pub const VIRTUAL_GAMEPAD_VENDOR_ID: u16 = 0x1b36;
pub const VIRTUAL_GAMEPAD_PRODUCT_ID: u16 = 0x0103;

pub const VIRTUAL_GAMEPAD_EP_IN: u8 = 0x81;
pub const VIRTUAL_GAMEPAD_EP_OUT: u8 = 0x01;
pub const VIRTUAL_GAMEPAD_MAX_PACKET: u16 = 64;
/// USB 2.0 High-Speed bInterval = 6 => 2^(6-1) * 125 us = 4 ms (250 Hz polling).
pub const VIRTUAL_GAMEPAD_POLL_INTERVAL_HS: u8 = 6;

/// 4x i16 axes (8B) + 2x u16 triggers (4B) + 4b hat/4b pad (1B) + u16 buttons (2B) = 15 bytes.
pub const GAMEPAD_INPUT_REPORT_BYTES: usize = 15;
/// Dual-motor rumble feedback: `[strong_motor: u8, weak_motor: u8]`.
pub const GAMEPAD_OUTPUT_REPORT_BYTES: usize = 2;

/// Fixed ring capacity for queued discrete gamepad state transitions (zero heap growth).
pub const GAMEPAD_MAX_QUEUED_REPORTS: usize = 64;

pub const GAMEPAD_AXIS_MIN: i16 = -32767;
pub const GAMEPAD_AXIS_MAX: i16 = 32767;
#[allow(dead_code)]
pub const GAMEPAD_TRIGGER_MAX: u16 = 65535;

// Standard 16-button bitmask constants (HID Button Usage Page 0x09, Buttons 1..=16).
#[allow(dead_code)]
pub const GAMEPAD_BTN_SOUTH: u16 = 1 << 0;
#[allow(dead_code)]
pub const GAMEPAD_BTN_EAST: u16 = 1 << 1;
#[allow(dead_code)]
pub const GAMEPAD_BTN_WEST: u16 = 1 << 2;
#[allow(dead_code)]
pub const GAMEPAD_BTN_NORTH: u16 = 1 << 3;
#[allow(dead_code)]
pub const GAMEPAD_BTN_L1: u16 = 1 << 4;
#[allow(dead_code)]
pub const GAMEPAD_BTN_R1: u16 = 1 << 5;
#[allow(dead_code)]
pub const GAMEPAD_BTN_L2_DIGITAL: u16 = 1 << 6;
#[allow(dead_code)]
pub const GAMEPAD_BTN_R2_DIGITAL: u16 = 1 << 7;
#[allow(dead_code)]
pub const GAMEPAD_BTN_SELECT: u16 = 1 << 8;
#[allow(dead_code)]
pub const GAMEPAD_BTN_START: u16 = 1 << 9;
#[allow(dead_code)]
pub const GAMEPAD_BTN_L3: u16 = 1 << 10;
#[allow(dead_code)]
pub const GAMEPAD_BTN_R3: u16 = 1 << 11;
#[allow(dead_code)]
pub const GAMEPAD_BTN_HOME: u16 = 1 << 12;
#[allow(dead_code)]
pub const GAMEPAD_BTN_CAPTURE: u16 = 1 << 13;
#[allow(dead_code)]
pub const GAMEPAD_BTN_EXTRA1: u16 = 1 << 14;
#[allow(dead_code)]
pub const GAMEPAD_BTN_EXTRA2: u16 = 1 << 15;

const HID_REPORT_TYPE_INPUT: u8 = 1;
const HID_REPORT_TYPE_OUTPUT: u8 = 2;

const USB_RECIP_DEVICE: u8 = 0;
const USB_RECIP_INTERFACE: u8 = 1;
const USB_RECIP_ENDPOINT: u8 = 2;

const GAMEPAD_CONFIG_DESC_LEN: usize = 41;

/// 8-way HID Hat Switch direction plus centered (Null State = 8).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum GamepadHat {
    North = 0,
    NorthEast = 1,
    East = 2,
    SouthEast = 3,
    South = 4,
    SouthWest = 5,
    West = 6,
    NorthWest = 7,
    #[default]
    Center = 8,
}

impl GamepadHat {
    /// Decodes a raw 4-bit hat switch value (`0..=7` => compass direction, `>= 8` => `Center`).
    #[inline]
    pub fn from_raw(raw: u8) -> Self {
        match raw & 0x0f {
            0 => Self::North,
            1 => Self::NorthEast,
            2 => Self::East,
            3 => Self::SouthEast,
            4 => Self::South,
            5 => Self::SouthWest,
            6 => Self::West,
            7 => Self::NorthWest,
            _ => Self::Center,
        }
    }

    /// Converts 4 discrete D-Pad booleans into an 8-way hat switch value.
    /// Opposing pairs (`up && down`, `left && right`) cancel cleanly to neutral.
    #[allow(dead_code)]
    #[inline]
    pub fn from_dpad(up: bool, down: bool, left: bool, right: bool) -> Self {
        let v = (up as i8) - (down as i8);
        let h = (right as i8) - (left as i8);
        match (v, h) {
            (1, 0) => Self::North,
            (1, 1) => Self::NorthEast,
            (0, 1) => Self::East,
            (-1, 1) => Self::SouthEast,
            (-1, 0) => Self::South,
            (-1, -1) => Self::SouthWest,
            (0, -1) => Self::West,
            (1, -1) => Self::NorthWest,
            _ => Self::Center,
        }
    }

    /// Expands a hat switch direction into `(up, down, left, right)` booleans.
    #[allow(dead_code)]
    #[inline]
    pub fn to_dpad(self) -> (bool, bool, bool, bool) {
        match self {
            Self::North => (true, false, false, false),
            Self::NorthEast => (true, false, false, true),
            Self::East => (false, false, false, true),
            Self::SouthEast => (false, true, false, true),
            Self::South => (false, true, false, false),
            Self::SouthWest => (false, true, true, false),
            Self::West => (false, false, true, false),
            Self::NorthWest => (true, false, true, false),
            Self::Center => (false, false, false, false),
        }
    }
}

/// Complete snapshot of virtual USB HID Gamepad controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GamepadState {
    pub lx: i16,
    pub ly: i16,
    pub rx: i16,
    pub ry: i16,
    pub l2: u16,
    pub r2: u16,
    pub hat: GamepadHat,
    pub buttons: u16,
}

impl Default for GamepadState {
    fn default() -> Self {
        Self {
            lx: 0,
            ly: 0,
            rx: 0,
            ry: 0,
            l2: 0,
            r2: 0,
            hat: GamepadHat::Center,
            buttons: 0,
        }
    }
}

#[inline]
fn clamp_axis(v: i16) -> i16 {
    v.clamp(GAMEPAD_AXIS_MIN, GAMEPAD_AXIS_MAX)
}

#[allow(dead_code)]
#[inline]
fn norm_f32_to_axis(v: f32) -> i16 {
    if !v.is_finite() {
        return 0;
    }
    let clamped = v.clamp(-1.0, 1.0);
    let scaled = (f64::from(clamped) * f64::from(GAMEPAD_AXIS_MAX)).round();
    (scaled as i32).clamp(i32::from(GAMEPAD_AXIS_MIN), i32::from(GAMEPAD_AXIS_MAX)) as i16
}

#[allow(dead_code)]
#[inline]
fn norm_f32_to_trigger(v: f32) -> u16 {
    if !v.is_finite() {
        return 0;
    }
    let clamped = v.clamp(0.0, 1.0);
    let scaled = (f64::from(clamped) * f64::from(GAMEPAD_TRIGGER_MAX)).round();
    (scaled as i64).clamp(0, i64::from(GAMEPAD_TRIGGER_MAX)) as u16
}

impl GamepadState {
    /// Returns a copy with all signed stick axes clamped strictly to `[-32767, 32767]`.
    #[inline]
    pub fn clamped(self) -> Self {
        Self {
            lx: clamp_axis(self.lx),
            ly: clamp_axis(self.ly),
            rx: clamp_axis(self.rx),
            ry: clamp_axis(self.ry),
            l2: self.l2,
            r2: self.r2,
            hat: self.hat,
            buttons: self.buttons,
        }
    }

    /// Constructs a `GamepadState` from normalized floating-point axes (`[-1.0, 1.0]`) and
    /// triggers (`[0.0, 1.0]`). Non-finite inputs (`NaN`, `+-inf`) safely map to `0`.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub fn from_normalized(
        lx: f32,
        ly: f32,
        rx: f32,
        ry: f32,
        l2: f32,
        r2: f32,
        hat: GamepadHat,
        buttons: u16,
    ) -> Self {
        Self {
            lx: norm_f32_to_axis(lx),
            ly: norm_f32_to_axis(ly),
            rx: norm_f32_to_axis(rx),
            ry: norm_f32_to_axis(ry),
            l2: norm_f32_to_trigger(l2),
            r2: norm_f32_to_trigger(r2),
            hat,
            buttons,
        }
    }

    /// Encodes into the exact 15-byte packed little-endian HID Input Report.
    pub fn encode(&self) -> [u8; GAMEPAD_INPUT_REPORT_BYTES] {
        let s = self.clamped();
        let mut buf = [0u8; GAMEPAD_INPUT_REPORT_BYTES];
        buf[0..2].copy_from_slice(&s.lx.to_le_bytes());
        buf[2..4].copy_from_slice(&s.ly.to_le_bytes());
        buf[4..6].copy_from_slice(&s.rx.to_le_bytes());
        buf[6..8].copy_from_slice(&s.ry.to_le_bytes());
        buf[8..10].copy_from_slice(&s.l2.to_le_bytes());
        buf[10..12].copy_from_slice(&s.r2.to_le_bytes());
        // Lower 4 bits: Hat Switch (0..=8); upper 4 bits: constant 0 padding.
        buf[12] = (s.hat as u8) & 0x0f;
        buf[13..15].copy_from_slice(&s.buttons.to_le_bytes());
        buf
    }

    /// Decodes a 15-byte HID Input Report back into a `GamepadState`.
    #[allow(dead_code)]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() != GAMEPAD_INPUT_REPORT_BYTES {
            return None;
        }
        Some(Self {
            lx: clamp_axis(i16::from_le_bytes([raw[0], raw[1]])),
            ly: clamp_axis(i16::from_le_bytes([raw[2], raw[3]])),
            rx: clamp_axis(i16::from_le_bytes([raw[4], raw[5]])),
            ry: clamp_axis(i16::from_le_bytes([raw[6], raw[7]])),
            l2: u16::from_le_bytes([raw[8], raw[9]]),
            r2: u16::from_le_bytes([raw[10], raw[11]]),
            hat: GamepadHat::from_raw(raw[12]),
            buttons: u16::from_le_bytes([raw[13], raw[14]]),
        })
    }
}

/// Dual-motor rumble feedback payload received from the guest via Interrupt OUT or `SET_REPORT`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GamepadRumble {
    pub strong_motor: u8,
    pub weak_motor: u8,
}

impl GamepadRumble {
    pub const ZERO: Self = Self {
        strong_motor: 0,
        weak_motor: 0,
    };

    #[allow(dead_code)]
    #[inline]
    pub fn encode(&self) -> [u8; GAMEPAD_OUTPUT_REPORT_BYTES] {
        [self.strong_motor, self.weak_motor]
    }

    #[allow(dead_code)]
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < GAMEPAD_OUTPUT_REPORT_BYTES {
            return None;
        }
        Some(Self {
            strong_motor: raw[0],
            weak_motor: raw[1],
        })
    }
}

/// Queue telemetry snapshot for observability and backpressure verification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[allow(dead_code)]
pub struct GamepadQueueStats {
    pub pending: usize,
    pub pushed: u64,
    pub coalesced: u64,
    pub dropped: u64,
}

pub type GamepadPushCallback = Arc<dyn Fn() + Send + Sync>;
#[allow(dead_code)]
pub type GamepadRumbleCallback = Arc<dyn Fn(GamepadRumble) + Send + Sync>;

/// Fixed-capacity ring buffer with analog-only tail coalescing and zero heap allocations
/// on push/pop.
struct GamepadReportRing {
    ring: [[u8; GAMEPAD_INPUT_REPORT_BYTES]; GAMEPAD_MAX_QUEUED_REPORTS],
    head: usize,
    len: usize,
    last_report: [u8; GAMEPAD_INPUT_REPORT_BYTES],
    last_rumble: GamepadRumble,
    pushed_count: u64,
    coalesced_count: u64,
    dropped_count: u64,
}

impl GamepadReportRing {
    fn new() -> Self {
        let neutral = GamepadState::default().encode();
        Self {
            ring: [neutral; GAMEPAD_MAX_QUEUED_REPORTS],
            head: 0,
            len: 0,
            last_report: neutral,
            last_rumble: GamepadRumble::ZERO,
            pushed_count: 0,
            coalesced_count: 0,
            dropped_count: 0,
        }
    }

    fn push(&mut self, state: GamepadState) {
        let encoded = state.encode();
        self.last_report = encoded;
        self.pushed_count = self.pushed_count.saturating_add(1);

        if self.len > 0 {
            let tail_idx = (self.head + self.len - 1) % GAMEPAD_MAX_QUEUED_REPORTS;
            let tail = &mut self.ring[tail_idx];
            // Bytes 12..15 carry Hat Switch (4b) + pad (4b) + 16-bit buttons bitmask.
            // Coalesce consecutive analog-only (sticks/triggers) updates in place so high-rate
            // 250 Hz analog bursts never bloat latency or drop discrete button/D-pad edges.
            if tail[12..15] == encoded[12..15] {
                *tail = encoded;
                self.coalesced_count = self.coalesced_count.saturating_add(1);
                return;
            }
        }

        if self.len == GAMEPAD_MAX_QUEUED_REPORTS {
            self.head = (self.head + 1) % GAMEPAD_MAX_QUEUED_REPORTS;
            self.len -= 1;
            self.dropped_count = self.dropped_count.saturating_add(1);
        }

        let write_idx = (self.head + self.len) % GAMEPAD_MAX_QUEUED_REPORTS;
        self.ring[write_idx] = encoded;
        self.len += 1;
    }

    fn pop_front(&mut self) -> Option<[u8; GAMEPAD_INPUT_REPORT_BYTES]> {
        if self.len == 0 {
            return None;
        }
        let item = self.ring[self.head];
        self.head = (self.head + 1) % GAMEPAD_MAX_QUEUED_REPORTS;
        self.len -= 1;
        Some(item)
    }

    fn reset_inputs(&mut self) {
        self.head = 0;
        self.len = 0;
        self.last_report = GamepadState::default().encode();
    }
}

struct GamepadShared {
    inner: Mutex<GamepadReportRing>,
    on_push: Mutex<Option<GamepadPushCallback>>,
    on_rumble: Mutex<Option<GamepadRumbleCallback>>,
}

impl GamepadShared {
    fn new() -> Self {
        Self {
            inner: Mutex::new(GamepadReportRing::new()),
            on_push: Mutex::new(None),
            on_rumble: Mutex::new(None),
        }
    }

    fn notify_push(&self) {
        let cb = self
            .on_push
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(wake) = cb {
            wake();
        }
    }

    fn set_rumble(&self, rumble: GamepadRumble) {
        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.last_rumble = rumble;
        }
        let cb = self
            .on_rumble
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(handler) = cb {
            handler(rumble);
        }
    }

    fn stop_rumble_if_active(&self) {
        let was_active = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.last_rumble != GamepadRumble::ZERO {
                guard.last_rumble = GamepadRumble::ZERO;
                true
            } else {
                false
            }
        };
        if was_active {
            let cb = self
                .on_rumble
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(handler) = cb {
                handler(GamepadRumble::ZERO);
            }
        }
    }
}

/// Thread-safe handle allowing host controller bridges, `--web-display`, or tests to inject
/// gamepad input reports and subscribe to guest rumble feedback.
#[derive(Clone)]
pub struct VirtualGamepadHandle {
    shared: Arc<GamepadShared>,
}

impl VirtualGamepadHandle {
    /// Registers a wake callback invoked whenever a new gamepad report is enqueued
    /// (typically `xhci.wake_callback()`).
    pub fn set_on_push(&self, cb: GamepadPushCallback) {
        *self.shared.on_push.lock().unwrap_or_else(|e| e.into_inner()) = Some(cb);
    }

    /// Registers a callback invoked whenever the guest sends a dual-motor rumble report
    /// (via Interrupt OUT EP1 or Control `SET_REPORT`) or resets/detaches while vibrating.
    /// The callback is invoked without holding internal gamepad locks, though `XhciController`'s
    /// controller mutex may still be held during synchronous USB control/interrupt/reset handlers;
    /// host backends that block or acquire VMM locks should enqueue onto a non-blocking channel.
    #[allow(dead_code)]
    pub fn set_on_rumble(&self, cb: GamepadRumbleCallback) {
        *self
            .shared
            .on_rumble
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(cb);
    }

    /// Enqueues a gamepad state snapshot into the bounded coalescing ring and wakes xHCI.
    pub fn push_state(&self, state: GamepadState) {
        {
            let mut guard = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.push(state);
        }
        self.shared.notify_push();
    }

    /// Enqueues a neutral/centered state (all sticks 0, triggers 0, hat centered, buttons 0).
    #[allow(dead_code)]
    pub fn push_neutral(&self) {
        self.push_state(GamepadState::default());
    }

    #[allow(dead_code)]
    pub fn last_state(&self) -> GamepadState {
        let raw = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_report;
        GamepadState::decode(&raw).unwrap_or_default()
    }

    #[allow(dead_code)]
    pub fn last_rumble(&self) -> GamepadRumble {
        self.shared
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_rumble
    }

    #[allow(dead_code)]
    pub fn pending_len(&self) -> usize {
        self.shared
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len
    }

    #[allow(dead_code)]
    pub fn stats(&self) -> GamepadQueueStats {
        let guard = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        GamepadQueueStats {
            pending: guard.len,
            pushed: guard.pushed_count,
            coalesced: guard.coalesced_count,
            dropped: guard.dropped_count,
        }
    }
}

/// Builds the USB HID 1.11 Report Descriptor for the standard driverless Gamepad:
/// - Input Report (15 bytes, 120 bits, no Report ID):
///   - 4x signed 16-bit stick axes (`X`, `Y`, `Rx`, `Ry`) in `[-32767, 32767]`
///   - 2x unsigned 16-bit triggers (`Z`, `Rz`) in `[0, 65535]`
///   - 4-bit 8-way Hat Switch (`0..=7` N..NW, Null State `8` = centered) + 4-bit const padding
///   - 16-bit button bitmask (Buttons `1..=16`)
/// - Output Report (2 bytes, 16 bits, no Report ID):
///   - 2x unsigned 8-bit rumble motor intensities (`strong_motor`, `weak_motor` in `0..=255`)
pub fn build_gamepad_report_descriptor() -> Vec<u8> {
    vec![
        // Top-level Game Pad Application Collection
        0x05, 0x01, // Usage Page (Generic Desktop)
        0x09, 0x05, // Usage (Game Pad)
        0xa1, 0x01, // Collection (Application)
        // 4x signed 16-bit analog stick axes: LX(X), LY(Y), RX(Rx), RY(Ry) in [-32767, 32767]
        0x09, 0x30, //   Usage (X)
        0x09, 0x31, //   Usage (Y)
        0x09, 0x33, //   Usage (Rx)
        0x09, 0x34, //   Usage (Ry)
        0x16, 0x01, 0x80, // Logical Minimum (-32767)
        0x26, 0xff, 0x7f, // Logical Maximum (32767)
        0x75, 0x10, //   Report Size (16)
        0x95, 0x04, //   Report Count (4)
        0x81, 0x02, //   Input (Data, Var, Abs)
        // 2x unsigned 16-bit analog triggers: L2(Z), R2(Rz) in [0, 65535]
        0x09, 0x32, //   Usage (Z)
        0x09, 0x35, //   Usage (Rz)
        0x15, 0x00, //   Logical Minimum (0)
        0x27, 0xff, 0xff, 0x00, 0x00, // Logical Maximum (65535)
        0x75, 0x10, //   Report Size (16)
        0x95, 0x02, //   Report Count (2)
        0x81, 0x02, //   Input (Data, Var, Abs)
        // 4-bit 8-way Hat Switch (0..=7, Null State 8 = centered) + 4-bit const padding
        0x09, 0x39, //   Usage (Hat switch)
        0x15, 0x00, //   Logical Minimum (0)
        0x25, 0x07, //   Logical Maximum (7)
        0x35, 0x00, //   Physical Minimum (0)
        0x46, 0x3b, 0x01, // Physical Maximum (315)
        0x65, 0x14, //   Unit (Eng Rot: Angular Pos, Degrees)
        0x75, 0x04, //   Report Size (4)
        0x95, 0x01, //   Report Count (1)
        0x81, 0x42, //   Input (Data, Var, Abs, Null State)
        // Reset global Physical Min/Max and Unit before padding and subsequent fields
        0x35, 0x00, //   Physical Minimum (0)
        0x45, 0x00, //   Physical Maximum (0)
        0x65, 0x00, //   Unit (None)
        0x75, 0x04, //   Report Size (4)
        0x95, 0x01, //   Report Count (1)
        0x81, 0x03, //   Input (Const, Var, Abs)
        // 16 digital buttons in exact bit order matching GAMEPAD_BTN_* and Linux hid-input.c
        // BTN_GAMEPAD + (usage - 1) codes (routing BTN_C=3 and BTN_Z=6 to EXTRA1/EXTRA2).
        0x05, 0x09, //   Usage Page (Button)
        0x09, 0x01, //   bit 0:  Usage 1  (SOUTH / BTN_SOUTH)
        0x09, 0x02, //   bit 1:  Usage 2  (EAST / BTN_EAST)
        0x09, 0x05, //   bit 2:  Usage 5  (WEST / BTN_WEST)
        0x09, 0x04, //   bit 3:  Usage 4  (NORTH / BTN_NORTH)
        0x09, 0x07, //   bit 4:  Usage 7  (L1 / BTN_TL)
        0x09, 0x08, //   bit 5:  Usage 8  (R1 / BTN_TR)
        0x09, 0x09, //   bit 6:  Usage 9  (L2_DIGITAL / BTN_TL2)
        0x09, 0x0a, //   bit 7:  Usage 10 (R2_DIGITAL / BTN_TR2)
        0x09, 0x0b, //   bit 8:  Usage 11 (SELECT / BTN_SELECT)
        0x09, 0x0c, //   bit 9:  Usage 12 (START / BTN_START)
        0x09, 0x0e, //   bit 10: Usage 14 (L3 / BTN_THUMBL)
        0x09, 0x0f, //   bit 11: Usage 15 (R3 / BTN_THUMBR)
        0x09, 0x0d, //   bit 12: Usage 13 (HOME / BTN_MODE)
        0x09, 0x10, //   bit 13: Usage 16 (CAPTURE / Button 16)
        0x09, 0x03, //   bit 14: Usage 3  (EXTRA1 / BTN_C)
        0x09, 0x06, //   bit 15: Usage 6  (EXTRA2 / BTN_Z)
        0x15, 0x00, //   Logical Minimum (0)
        0x25, 0x01, //   Logical Maximum (1)
        0x75, 0x01, //   Report Size (1)
        0x95, 0x10, //   Report Count (16)
        0x81, 0x02, //   Input (Data, Var, Abs)
        // 2-byte Output Report: dual-motor rumble (strong_motor, weak_motor in 0..=255)
        0x06, 0x00, 0xff, // Usage Page (Vendor Defined 0xFF00)
        0x09, 0x01, //   Usage (0x01 - Strong Rumble Motor)
        0x09, 0x02, //   Usage (0x02 - Weak Rumble Motor)
        0x15, 0x00, //   Logical Minimum (0)
        0x26, 0xff, 0x00, // Logical Maximum (255)
        0x75, 0x08, //   Report Size (8)
        0x95, 0x02, //   Report Count (2)
        0x91, 0x02, //   Output (Data, Var, Abs)
        0xc0, // End Collection (Application)
    ]
}

/// Virtual USB 2.0 High-Speed HID Gamepad implementing `UsbDevice`.
pub struct VirtualUsbGamepad {
    report_desc: Vec<u8>,
    address: u8,
    configuration: u8,
    alt_setting: u8,
    idle_rate: u8,
    protocol: u8,
    remote_wakeup: bool,
    ep_in_halted: bool,
    ep_out_halted: bool,
    shared: Arc<GamepadShared>,
}

impl Drop for VirtualUsbGamepad {
    fn drop(&mut self) {
        self.shared.stop_rumble_if_active();
    }
}

impl VirtualUsbGamepad {
    pub fn new() -> (Self, VirtualGamepadHandle) {
        let shared = Arc::new(GamepadShared::new());
        let handle = VirtualGamepadHandle {
            shared: Arc::clone(&shared),
        };
        let dev = Self {
            report_desc: build_gamepad_report_descriptor(),
            address: 0,
            configuration: 0,
            alt_setting: 0,
            idle_rate: 0,
            protocol: 1, // Report protocol
            remote_wakeup: false,
            ep_in_halted: false,
            ep_out_halted: false,
            shared,
        };
        (dev, handle)
    }

    fn device_descriptor(&self) -> [u8; 18] {
        let vid = VIRTUAL_GAMEPAD_VENDOR_ID.to_le_bytes();
        let pid = VIRTUAL_GAMEPAD_PRODUCT_ID.to_le_bytes();
        [
            18,              // bLength
            USB_DESC_DEVICE, // bDescriptorType
            0x00,
            0x02, // bcdUSB = 2.00
            0x00, // bDeviceClass (per-interface)
            0x00, // bDeviceSubClass
            0x00, // bDeviceProtocol
            64,   // bMaxPacketSize0
            vid[0],
            vid[1], // idVendor
            pid[0],
            pid[1], // idProduct
            0x00,
            0x01, // bcdDevice = 1.00
            1,    // iManufacturer
            2,    // iProduct
            3,    // iSerialNumber
            1,    // bNumConfigurations
        ]
    }

    fn device_qualifier_descriptor(&self) -> [u8; 10] {
        [
            10,
            USB_DESC_DEVICE_QUALIFIER,
            0x00,
            0x02,
            0x00,
            0x00,
            0x00,
            64,
            1,
            0,
        ]
    }

    fn hid_descriptor(&self) -> [u8; 9] {
        let rlen = (self.report_desc.len() as u16).to_le_bytes();
        [
            9,
            USB_DESC_HID,
            0x11,
            0x01, // bcdHID 1.11
            0x00, // bCountryCode
            0x01, // bNumDescriptors
            USB_DESC_HID_REPORT,
            rlen[0],
            rlen[1],
        ]
    }

    fn config_descriptor(&self) -> [u8; GAMEPAD_CONFIG_DESC_LEN] {
        let tl = (GAMEPAD_CONFIG_DESC_LEN as u16).to_le_bytes();
        let mps = VIRTUAL_GAMEPAD_MAX_PACKET.to_le_bytes();
        let hid = self.hid_descriptor();
        let mut out = [0u8; GAMEPAD_CONFIG_DESC_LEN];
        // Configuration Descriptor (9 bytes)
        out[0..9].copy_from_slice(&[
            9,
            USB_DESC_CONFIGURATION,
            tl[0],
            tl[1],
            1,    // bNumInterfaces
            1,    // bConfigurationValue
            0,    // iConfiguration
            0xa0, // bmAttributes (bus-powered, remote wakeup)
            50,   // bMaxPower (100 mA)
        ]);
        // Interface Descriptor (9 bytes): HID Class, non-boot SubClass/Protocol
        out[9..18].copy_from_slice(&[
            9,
            USB_DESC_INTERFACE,
            0,    // bInterfaceNumber
            0,    // bAlternateSetting
            2,    // bNumEndpoints (EP1 IN + EP1 OUT)
            0x03, // bInterfaceClass = HID
            0x00, // bInterfaceSubClass = None
            0x00, // bInterfaceProtocol = None
            0,    // iInterface
        ]);
        // HID Descriptor (9 bytes)
        out[18..27].copy_from_slice(&hid);
        // Endpoint Descriptor 1 (7 bytes): EP1 IN Interrupt (4 ms / 250 Hz at HS)
        out[27..34].copy_from_slice(&[
            7,
            USB_DESC_ENDPOINT,
            VIRTUAL_GAMEPAD_EP_IN,
            0x03, // Interrupt
            mps[0],
            mps[1],
            VIRTUAL_GAMEPAD_POLL_INTERVAL_HS,
        ]);
        // Endpoint Descriptor 2 (7 bytes): EP1 OUT Interrupt (rumble feedback)
        out[34..41].copy_from_slice(&[
            7,
            USB_DESC_ENDPOINT,
            VIRTUAL_GAMEPAD_EP_OUT,
            0x03, // Interrupt
            mps[0],
            mps[1],
            VIRTUAL_GAMEPAD_POLL_INTERVAL_HS,
        ]);
        out
    }

    fn copy_out(src: &[u8], dst: &mut [u8], max_len: u16) -> UsbTransferResult {
        let n = src.len().min(dst.len()).min(usize::from(max_len));
        dst[..n].copy_from_slice(&src[..n]);
        UsbTransferResult::Completed(n)
    }

    fn handle_get_descriptor(&self, setup: &SetupPacket, data: &mut [u8]) -> UsbTransferResult {
        if !setup.is_in() {
            return UsbTransferResult::Stall;
        }
        let desc_type = (setup.w_value >> 8) as u8;
        let desc_index = (setup.w_value & 0xff) as u8;
        match desc_type {
            USB_DESC_DEVICE => {
                if setup.recipient() != USB_RECIP_DEVICE || desc_index != 0 || setup.w_index != 0 {
                    return UsbTransferResult::Stall;
                }
                Self::copy_out(&self.device_descriptor(), data, setup.w_length)
            }
            USB_DESC_CONFIGURATION => {
                if setup.recipient() != USB_RECIP_DEVICE || desc_index != 0 || setup.w_index != 0 {
                    return UsbTransferResult::Stall;
                }
                Self::copy_out(&self.config_descriptor(), data, setup.w_length)
            }
            USB_DESC_DEVICE_QUALIFIER => {
                if setup.recipient() != USB_RECIP_DEVICE || desc_index != 0 || setup.w_index != 0 {
                    return UsbTransferResult::Stall;
                }
                Self::copy_out(&self.device_qualifier_descriptor(), data, setup.w_length)
            }
            USB_DESC_HID => {
                if !matches!(setup.recipient(), USB_RECIP_INTERFACE | USB_RECIP_DEVICE)
                    || desc_index != 0
                    || setup.w_index != 0
                {
                    return UsbTransferResult::Stall;
                }
                Self::copy_out(&self.hid_descriptor(), data, setup.w_length)
            }
            USB_DESC_HID_REPORT => {
                if !matches!(setup.recipient(), USB_RECIP_INTERFACE | USB_RECIP_DEVICE)
                    || desc_index != 0
                    || setup.w_index != 0
                {
                    return UsbTransferResult::Stall;
                }
                Self::copy_out(&self.report_desc, data, setup.w_length)
            }
            USB_DESC_STRING => {
                if setup.recipient() != USB_RECIP_DEVICE {
                    return UsbTransferResult::Stall;
                }
                match desc_index {
                    0 => Self::copy_out(&[4, USB_DESC_STRING, 0x09, 0x04], data, setup.w_length),
                    1 => Self::copy_out(&encode_usb_string_desc("Kido"), data, setup.w_length),
                    2 => Self::copy_out(
                        &encode_usb_string_desc("Kido Virtual USB Gamepad"),
                        data,
                        setup.w_length,
                    ),
                    3 => Self::copy_out(&encode_usb_string_desc("KIDO-GP01"), data, setup.w_length),
                    _ => UsbTransferResult::Stall,
                }
            }
            _ => UsbTransferResult::Stall,
        }
    }
}

impl UsbDevice for VirtualUsbGamepad {
    fn info(&self) -> UsbDeviceInfo {
        UsbDeviceInfo {
            vendor_id: VIRTUAL_GAMEPAD_VENDOR_ID,
            product_id: VIRTUAL_GAMEPAD_PRODUCT_ID,
            speed: UsbSpeed::High,
            name: "Kido Virtual USB Gamepad".to_string(),
        }
    }

    fn reset(&mut self) {
        self.address = 0;
        self.configuration = 0;
        self.alt_setting = 0;
        self.idle_rate = 0;
        self.protocol = 1;
        self.remote_wakeup = false;
        self.ep_in_halted = false;
        self.ep_out_halted = false;
        {
            let mut guard = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.reset_inputs();
        }
        self.shared.stop_rumble_if_active();
    }

    fn cancel_all(&mut self) {
        self.shared.stop_rumble_if_active();
    }

    fn set_address(&mut self, addr: u8) {
        self.address = addr & 0x7f;
    }

    fn control_transfer(&mut self, setup: &SetupPacket, data: &mut [u8]) -> UsbTransferResult {
        match setup.req_type() {
            USB_TYPE_STANDARD => match setup.b_request {
                USB_REQ_GET_DESCRIPTOR => self.handle_get_descriptor(setup, data),
                USB_REQ_GET_STATUS => {
                    if !setup.is_in() || setup.w_value != 0 {
                        return UsbTransferResult::Stall;
                    }
                    match setup.recipient() {
                        USB_RECIP_DEVICE => {
                            if setup.w_index != 0 {
                                return UsbTransferResult::Stall;
                            }
                            let flags = if self.remote_wakeup { 0x02 } else { 0x00 };
                            Self::copy_out(&[flags, 0x00], data, setup.w_length)
                        }
                        USB_RECIP_INTERFACE => {
                            if self.configuration != 1 || setup.w_index != 0 {
                                return UsbTransferResult::Stall;
                            }
                            Self::copy_out(&[0x00, 0x00], data, setup.w_length)
                        }
                        USB_RECIP_ENDPOINT => match setup.w_index {
                            0 => Self::copy_out(&[0x00, 0x00], data, setup.w_length),
                            w if self.configuration == 1 && w == u16::from(VIRTUAL_GAMEPAD_EP_IN) => {
                                Self::copy_out(
                                    &[u8::from(self.ep_in_halted), 0x00],
                                    data,
                                    setup.w_length,
                                )
                            }
                            w if self.configuration == 1
                                && w == u16::from(VIRTUAL_GAMEPAD_EP_OUT) =>
                            {
                                Self::copy_out(
                                    &[u8::from(self.ep_out_halted), 0x00],
                                    data,
                                    setup.w_length,
                                )
                            }
                            _ => UsbTransferResult::Stall,
                        },
                        _ => UsbTransferResult::Stall,
                    }
                }
                USB_REQ_CLEAR_FEATURE => {
                    if setup.is_in() || setup.w_length != 0 || !data.is_empty() {
                        return UsbTransferResult::Stall;
                    }
                    match setup.recipient() {
                        USB_RECIP_DEVICE if setup.w_value == 1 && setup.w_index == 0 => {
                            self.remote_wakeup = false;
                            UsbTransferResult::Completed(0)
                        }
                        USB_RECIP_ENDPOINT if setup.w_value == 0 => match setup.w_index {
                            0 => UsbTransferResult::Completed(0),
                            w if self.configuration == 1 && w == u16::from(VIRTUAL_GAMEPAD_EP_IN) => {
                                self.ep_in_halted = false;
                                UsbTransferResult::Completed(0)
                            }
                            w if self.configuration == 1
                                && w == u16::from(VIRTUAL_GAMEPAD_EP_OUT) =>
                            {
                                self.ep_out_halted = false;
                                UsbTransferResult::Completed(0)
                            }
                            _ => UsbTransferResult::Stall,
                        },
                        _ => UsbTransferResult::Stall,
                    }
                }
                USB_REQ_SET_FEATURE => {
                    if setup.is_in() || setup.w_length != 0 || !data.is_empty() {
                        return UsbTransferResult::Stall;
                    }
                    match setup.recipient() {
                        USB_RECIP_DEVICE if setup.w_value == 1 && setup.w_index == 0 => {
                            self.remote_wakeup = true;
                            UsbTransferResult::Completed(0)
                        }
                        USB_RECIP_ENDPOINT if setup.w_value == 0 => match setup.w_index {
                            0 => UsbTransferResult::Completed(0),
                            w if self.configuration == 1 && w == u16::from(VIRTUAL_GAMEPAD_EP_IN) => {
                                self.ep_in_halted = true;
                                UsbTransferResult::Completed(0)
                            }
                            w if self.configuration == 1
                                && w == u16::from(VIRTUAL_GAMEPAD_EP_OUT) =>
                            {
                                self.ep_out_halted = true;
                                UsbTransferResult::Completed(0)
                            }
                            _ => UsbTransferResult::Stall,
                        },
                        _ => UsbTransferResult::Stall,
                    }
                }
                USB_REQ_SET_ADDRESS => {
                    if setup.is_in()
                        || setup.recipient() != USB_RECIP_DEVICE
                        || setup.w_index != 0
                        || setup.w_length != 0
                        || !data.is_empty()
                        || setup.w_value > 127
                    {
                        return UsbTransferResult::Stall;
                    }
                    self.address = setup.w_value as u8;
                    UsbTransferResult::Completed(0)
                }
                USB_REQ_GET_CONFIGURATION => {
                    if !setup.is_in()
                        || setup.recipient() != USB_RECIP_DEVICE
                        || setup.w_value != 0
                        || setup.w_index != 0
                    {
                        return UsbTransferResult::Stall;
                    }
                    Self::copy_out(&[self.configuration], data, setup.w_length)
                }
                USB_REQ_SET_CONFIGURATION => {
                    if setup.is_in()
                        || setup.recipient() != USB_RECIP_DEVICE
                        || setup.w_index != 0
                        || setup.w_length != 0
                        || !data.is_empty()
                        || setup.w_value > 1
                    {
                        return UsbTransferResult::Stall;
                    }
                    self.configuration = setup.w_value as u8;
                    self.ep_in_halted = false;
                    self.ep_out_halted = false;
                    if self.configuration == 0 {
                        self.shared.stop_rumble_if_active();
                    }
                    UsbTransferResult::Completed(0)
                }
                USB_REQ_GET_INTERFACE => {
                    if self.configuration != 1
                        || !setup.is_in()
                        || setup.recipient() != USB_RECIP_INTERFACE
                        || setup.w_value != 0
                        || setup.w_index != 0
                    {
                        return UsbTransferResult::Stall;
                    }
                    Self::copy_out(&[self.alt_setting], data, setup.w_length)
                }
                USB_REQ_SET_INTERFACE => {
                    if self.configuration != 1
                        || setup.is_in()
                        || setup.recipient() != USB_RECIP_INTERFACE
                        || setup.w_index != 0
                        || setup.w_value != 0
                        || setup.w_length != 0
                        || !data.is_empty()
                    {
                        return UsbTransferResult::Stall;
                    }
                    self.alt_setting = 0;
                    // Per USB 2.0 Section 9.4.5: SET_INTERFACE clears endpoint halt state.
                    self.ep_in_halted = false;
                    self.ep_out_halted = false;
                    UsbTransferResult::Completed(0)
                }
                _ => UsbTransferResult::Stall,
            },
            USB_TYPE_CLASS => {
                if self.configuration != 1
                    || setup.recipient() != USB_RECIP_INTERFACE
                    || setup.w_index != 0
                {
                    return UsbTransferResult::Stall;
                }
                match setup.b_request {
                    HID_REQ_GET_REPORT => {
                        if !setup.is_in() {
                            return UsbTransferResult::Stall;
                        }
                        let report_type = (setup.w_value >> 8) as u8;
                        let report_id = (setup.w_value & 0xff) as u8;
                        if report_type == HID_REPORT_TYPE_INPUT && report_id == 0 {
                            let last = self
                                .shared
                                .inner
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .last_report;
                            Self::copy_out(&last, data, setup.w_length)
                        } else {
                            UsbTransferResult::Stall
                        }
                    }
                    HID_REQ_SET_REPORT => {
                        if setup.is_in() {
                            return UsbTransferResult::Stall;
                        }
                        let report_type = (setup.w_value >> 8) as u8;
                        let report_id = (setup.w_value & 0xff) as u8;
                        if report_type != HID_REPORT_TYPE_OUTPUT
                            || report_id != 0
                            || usize::from(setup.w_length) != GAMEPAD_OUTPUT_REPORT_BYTES
                            || data.len() != GAMEPAD_OUTPUT_REPORT_BYTES
                        {
                            return UsbTransferResult::Stall;
                        }
                        let rumble = GamepadRumble {
                            strong_motor: data[0],
                            weak_motor: data[1],
                        };
                        self.shared.set_rumble(rumble);
                        UsbTransferResult::Completed(GAMEPAD_OUTPUT_REPORT_BYTES)
                    }
                    HID_REQ_GET_IDLE => {
                        if !setup.is_in() || setup.w_value != 0 {
                            return UsbTransferResult::Stall;
                        }
                        Self::copy_out(&[self.idle_rate], data, setup.w_length)
                    }
                    HID_REQ_SET_IDLE => {
                        if setup.is_in()
                            || setup.w_length != 0
                            || !data.is_empty()
                            || (setup.w_value & 0xff) != 0
                        {
                            return UsbTransferResult::Stall;
                        }
                        self.idle_rate = (setup.w_value >> 8) as u8;
                        UsbTransferResult::Completed(0)
                    }
                    HID_REQ_GET_PROTOCOL => {
                        if !setup.is_in() || setup.w_value != 0 {
                            return UsbTransferResult::Stall;
                        }
                        Self::copy_out(&[self.protocol], data, setup.w_length)
                    }
                    HID_REQ_SET_PROTOCOL => {
                        if setup.is_in()
                            || setup.w_length != 0
                            || !data.is_empty()
                            || setup.w_value > 1
                        {
                            return UsbTransferResult::Stall;
                        }
                        self.protocol = setup.w_value as u8;
                        UsbTransferResult::Completed(0)
                    }
                    _ => UsbTransferResult::Stall,
                }
            }
            _ => UsbTransferResult::Stall,
        }
    }

    fn data_transfer(
        &mut self,
        ep_addr: u8,
        kind: UsbEndpointKind,
        data: &mut [u8],
    ) -> UsbTransferResult {
        if self.configuration != 1 || kind != UsbEndpointKind::Interrupt {
            return UsbTransferResult::Stall;
        }
        match ep_addr {
            VIRTUAL_GAMEPAD_EP_IN => {
                if self.ep_in_halted {
                    return UsbTransferResult::Stall;
                }
                let mut guard = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
                if guard.len == 0 {
                    return UsbTransferResult::Nak;
                }
                if data.len() < GAMEPAD_INPUT_REPORT_BYTES {
                    return UsbTransferResult::Babble;
                }
                let Some(report) = guard.pop_front() else {
                    return UsbTransferResult::Nak;
                };
                data[..GAMEPAD_INPUT_REPORT_BYTES].copy_from_slice(&report);
                UsbTransferResult::Completed(GAMEPAD_INPUT_REPORT_BYTES)
            }
            VIRTUAL_GAMEPAD_EP_OUT => {
                if self.ep_out_halted {
                    return UsbTransferResult::Stall;
                }
                if data.len() < GAMEPAD_OUTPUT_REPORT_BYTES
                    || data.len() > usize::from(VIRTUAL_GAMEPAD_MAX_PACKET)
                {
                    return UsbTransferResult::Stall;
                }
                let rumble = GamepadRumble {
                    strong_motor: data[0],
                    weak_motor: data[1],
                };
                self.shared.set_rumble(rumble);
                UsbTransferResult::Completed(data.len())
            }
            _ => UsbTransferResult::Stall,
        }
    }

    fn clear_halt(&mut self, ep_addr: u8) {
        match ep_addr {
            VIRTUAL_GAMEPAD_EP_IN => self.ep_in_halted = false,
            VIRTUAL_GAMEPAD_EP_OUT => self.ep_out_halted = false,
            _ => {}
        }
    }

    fn has_pending_interrupt(&self, ep_addr: u8) -> bool {
        self.configuration == 1
            && ep_addr == VIRTUAL_GAMEPAD_EP_IN
            && !self.ep_in_halted
            && self
                .shared
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len
                > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct ParsedHidField {
        kind: u8, // 8=Input, 9=Output, 11=Feature
        flags: u32,
        usage_page: u32,
        usages: Vec<u32>,
        logical_min: i64,
        logical_max: i64,
        physical_min: i64,
        physical_max: i64,
        unit: u32,
        bit_offset: usize,
        report_size: usize,
        report_count: usize,
    }

    #[derive(Debug)]
    struct ParsedHidReportDesc {
        top_usage_page: u32,
        top_usage: u32,
        input_bits: usize,
        output_bits: usize,
        feature_bits: usize,
        has_report_id: bool,
        fields: Vec<ParsedHidField>,
    }

    fn sign_extend(raw: u32, bytes: usize) -> i64 {
        match bytes {
            0 => 0,
            1 => i64::from((raw as u8) as i8),
            2 => i64::from((raw as u16) as i16),
            4 => i64::from(raw as i32),
            _ => unreachable!(),
        }
    }

    /// Strict USB HID 1.11 Short-Item Report Descriptor parser validating tag structure,
    /// collection balance, signed logical/physical bounds, bit widths, and byte alignment.
    fn parse_and_validate_hid_report_descriptor(desc: &[u8]) -> Result<ParsedHidReportDesc, String> {
        let mut i = 0usize;
        let mut depth = 0usize;
        let mut top_usage_page = 0u32;
        let mut top_usage = 0u32;
        let mut saw_top_collection = false;

        // Global state
        let mut usage_page = 0u32;
        let mut logical_min = 0i64;
        let mut logical_max = 0i64;
        let mut physical_min = 0i64;
        let mut physical_max = 0i64;
        let mut unit = 0u32;
        let mut report_size = 0usize;
        let mut report_count = 0usize;
        let mut has_report_id = false;

        // Local state (cleared on every Main item)
        let mut usages: Vec<u32> = Vec::new();
        let mut usage_min: Option<u32> = None;
        let mut usage_max: Option<u32> = None;

        let mut input_bits = 0usize;
        let mut output_bits = 0usize;
        let mut feature_bits = 0usize;
        let mut fields = Vec::new();

        while i < desc.len() {
            let prefix = desc[i];
            if prefix == 0xfe {
                return Err(format!("unexpected long HID item at offset {i}"));
            }
            let size_code = prefix & 0x03;
            let data_len = match size_code {
                0 => 0usize,
                1 => 1,
                2 => 2,
                3 => 4,
                _ => unreachable!(),
            };
            let item_type = (prefix >> 2) & 0x03;
            let tag = (prefix >> 4) & 0x0f;
            if i + 1 + data_len > desc.len() {
                return Err(format!(
                    "truncated HID item at offset {i}: need {data_len} payload bytes"
                ));
            }
            let mut raw = 0u32;
            for b in 0..data_len {
                raw |= u32::from(desc[i + 1 + b]) << (b * 8);
            }
            i += 1 + data_len;

            match item_type {
                // Main
                0 => {
                    match tag {
                        0x08 | 0x09 | 0x0b => {
                            if report_size == 0 || report_count == 0 {
                                return Err(format!(
                                    "zero report_size ({report_size}) or report_count ({report_count})"
                                ));
                            }
                            let is_const = (raw & 0x01) != 0;
                            if !is_const {
                                if logical_min > logical_max {
                                    return Err(format!(
                                        "invalid logical range [{logical_min}, {logical_max}]"
                                    ));
                                }
                                // Verify logical range fits in report_size bits per HID 1.11 sign rule.
                                if logical_min < 0 {
                                    let min_fit = -(1i64 << (report_size - 1));
                                    let max_fit = (1i64 << (report_size - 1)) - 1;
                                    if logical_min < min_fit || logical_max > max_fit {
                                        return Err(format!(
                                            "signed range [{logical_min}, {logical_max}] overflows {report_size} bits"
                                        ));
                                    }
                                } else {
                                    let max_fit = (1i64 << report_size) - 1;
                                    if logical_max > max_fit {
                                        return Err(format!(
                                            "unsigned range [{logical_min}, {logical_max}] overflows {report_size} bits"
                                        ));
                                    }
                                }
                            }
                            let expanded_usages = if !usages.is_empty() {
                                usages.clone()
                            } else if let (Some(umin), Some(umax)) = (usage_min, usage_max) {
                                if umin > umax {
                                    return Err(format!("usage_min ({umin}) > usage_max ({umax})"));
                                }
                                (umin..=umax).collect()
                            } else {
                                Vec::new()
                            };
                            let bit_offset = match tag {
                                0x08 => input_bits,
                                0x09 => output_bits,
                                0x0b => feature_bits,
                                _ => unreachable!(),
                            };
                            let total = report_size * report_count;
                            match tag {
                                0x08 => input_bits += total,
                                0x09 => output_bits += total,
                                0x0b => feature_bits += total,
                                _ => unreachable!(),
                            }
                            fields.push(ParsedHidField {
                                kind: tag,
                                flags: raw,
                                usage_page,
                                usages: expanded_usages,
                                logical_min,
                                logical_max,
                                physical_min,
                                physical_max,
                                unit,
                                bit_offset,
                                report_size,
                                report_count,
                            });
                        }
                        0x0a => {
                            // Collection
                            if depth == 0 && !saw_top_collection {
                                saw_top_collection = true;
                                top_usage_page = usage_page;
                                top_usage = usages.first().copied().unwrap_or(0);
                                if raw != 0x01 {
                                    return Err(format!(
                                        "top-level collection must be Application (0x01), got {raw:#x}"
                                    ));
                                }
                            }
                            depth += 1;
                        }
                        0x0c => {
                            // End Collection
                            if depth == 0 {
                                return Err("unmatched End Collection".to_string());
                            }
                            depth -= 1;
                        }
                        _ => return Err(format!("unknown Main tag {tag:#x}")),
                    }
                    // Every Main item clears Local state.
                    usages.clear();
                    usage_min = None;
                    usage_max = None;
                }
                // Global
                1 => match tag {
                    0x00 => usage_page = raw,
                    0x01 => logical_min = sign_extend(raw, data_len),
                    0x02 => logical_max = sign_extend(raw, data_len),
                    0x03 => physical_min = sign_extend(raw, data_len),
                    0x04 => physical_max = sign_extend(raw, data_len),
                    0x05 => {} // Unit Exponent
                    0x06 => unit = raw,
                    0x07 => report_size = raw as usize,
                    0x08 => has_report_id = true,
                    0x09 => report_count = raw as usize,
                    _ => return Err(format!("unsupported Global tag {tag:#x}")),
                },
                // Local
                2 => match tag {
                    0x00 => usages.push(raw),
                    0x01 => usage_min = Some(raw),
                    0x02 => usage_max = Some(raw),
                    _ => return Err(format!("unsupported Local tag {tag:#x}")),
                },
                _ => return Err(format!("reserved HID item type {item_type}")),
            }
        }

        if depth != 0 {
            return Err(format!("unclosed Collection depth {depth}"));
        }
        if !saw_top_collection {
            return Err("missing top-level Application Collection".to_string());
        }
        if !input_bits.is_multiple_of(8)
            || !output_bits.is_multiple_of(8)
            || !feature_bits.is_multiple_of(8)
        {
            return Err(format!(
                "non-byte-aligned reports: in={input_bits}b out={output_bits}b feat={feature_bits}b"
            ));
        }

        Ok(ParsedHidReportDesc {
            top_usage_page,
            top_usage,
            input_bits,
            output_bits,
            feature_bits,
            has_report_id,
            fields,
        })
    }

    fn configure_gamepad(dev: &mut VirtualUsbGamepad) {
        let set_cfg = SetupPacket {
            bm_request_type: 0x00,
            b_request: USB_REQ_SET_CONFIGURATION,
            w_value: 1,
            w_index: 0,
            w_length: 0,
        };
        assert_eq!(
            dev.control_transfer(&set_cfg, &mut []),
            UsbTransferResult::Completed(0)
        );
    }

    #[test]
    fn gamepad_hid_report_descriptor_parses_with_exact_bit_alignment_and_ranges() {
        let desc = build_gamepad_report_descriptor();
        let parsed = parse_and_validate_hid_report_descriptor(&desc)
            .expect("gamepad HID report descriptor must be strictly valid HID 1.11");

        assert_eq!(parsed.top_usage_page, 0x01); // Generic Desktop
        assert_eq!(parsed.top_usage, 0x05); // Game Pad
        assert!(!parsed.has_report_id);
        assert_eq!(parsed.input_bits, GAMEPAD_INPUT_REPORT_BYTES * 8);
        assert_eq!(parsed.output_bits, GAMEPAD_OUTPUT_REPORT_BYTES * 8);
        assert_eq!(parsed.feature_bits, 0);
        assert_eq!(parsed.fields.len(), 6);

        // Field 0: 4x signed 16-bit analog sticks (LX=X, LY=Y, RX=Rx, RY=Ry) at bits 0..64
        let sticks = &parsed.fields[0];
        assert_eq!(sticks.kind, 0x08);
        assert_eq!(sticks.flags, 0x02); // Data, Var, Abs
        assert_eq!(sticks.usage_page, 0x01);
        assert_eq!(sticks.usages, vec![0x30, 0x31, 0x33, 0x34]);
        assert_eq!(sticks.logical_min, -32767);
        assert_eq!(sticks.logical_max, 32767);
        assert_eq!(sticks.bit_offset, 0);
        assert_eq!(sticks.report_size, 16);
        assert_eq!(sticks.report_count, 4);

        // Field 1: 2x unsigned 16-bit analog triggers (L2=Z, R2=Rz) at bits 64..96
        let triggers = &parsed.fields[1];
        assert_eq!(triggers.kind, 0x08);
        assert_eq!(triggers.flags, 0x02);
        assert_eq!(triggers.usage_page, 0x01);
        assert_eq!(triggers.usages, vec![0x32, 0x35]);
        assert_eq!(triggers.logical_min, 0);
        assert_eq!(triggers.logical_max, 65535);
        assert_eq!(triggers.bit_offset, 64);
        assert_eq!(triggers.report_size, 16);
        assert_eq!(triggers.report_count, 2);

        // Field 2: 4-bit 8-way Hat Switch with Null State (0x42) at bits 96..100
        let hat = &parsed.fields[2];
        assert_eq!(hat.kind, 0x08);
        assert_eq!(hat.flags, 0x42); // Data, Var, Abs, Null State
        assert_eq!(hat.usage_page, 0x01);
        assert_eq!(hat.usages, vec![0x39]);
        assert_eq!(hat.logical_min, 0);
        assert_eq!(hat.logical_max, 7);
        assert_eq!(hat.physical_min, 0);
        assert_eq!(hat.physical_max, 315);
        assert_eq!(hat.unit, 0x14);
        assert_eq!(hat.bit_offset, 96);
        assert_eq!(hat.report_size, 4);
        assert_eq!(hat.report_count, 1);

        // Field 3: 4-bit const padding at bits 100..104 with reset Physical/Unit
        let pad = &parsed.fields[3];
        assert_eq!(pad.kind, 0x08);
        assert_eq!(pad.flags, 0x03); // Const, Var, Abs
        assert_eq!(pad.physical_min, 0);
        assert_eq!(pad.physical_max, 0);
        assert_eq!(pad.unit, 0);
        assert_eq!(pad.bit_offset, 100);
        assert_eq!(pad.report_size, 4);
        assert_eq!(pad.report_count, 1);

        // Field 4: 16 buttons in bit order matching GAMEPAD_BTN_* and Linux hid-input.c
        // BTN_GAMEPAD (0x130) + (usage - 1), routing BTN_C (3) and BTN_Z (6) to bits 14..15.
        let btns = &parsed.fields[4];
        assert_eq!(btns.kind, 0x08);
        assert_eq!(btns.flags, 0x02);
        assert_eq!(btns.usage_page, 0x09);
        let expected_usages: Vec<u32> =
            vec![1, 2, 5, 4, 7, 8, 9, 10, 11, 12, 14, 15, 13, 16, 3, 6];
        assert_eq!(btns.usages, expected_usages);
        // Verify bijection of HID Button Usages 1..=16 (macOS IOHIDFamily sees all 16 buttons).
        let mut sorted_usages = btns.usages.clone();
        sorted_usages.sort_unstable();
        assert_eq!(sorted_usages, (1..=16).collect::<Vec<u32>>());
        // Verify exact Linux evdev BTN_GAMEPAD + (usage - 1) code for every named bitmask.
        const BTN_GAMEPAD_BASE: u32 = 0x130;
        let expected_evdev_by_bit: [(u16, u32); 16] = [
            (GAMEPAD_BTN_SOUTH, 0x130),      // BTN_SOUTH
            (GAMEPAD_BTN_EAST, 0x131),       // BTN_EAST
            (GAMEPAD_BTN_WEST, 0x134),       // BTN_WEST
            (GAMEPAD_BTN_NORTH, 0x133),      // BTN_NORTH
            (GAMEPAD_BTN_L1, 0x136),         // BTN_TL
            (GAMEPAD_BTN_R1, 0x137),         // BTN_TR
            (GAMEPAD_BTN_L2_DIGITAL, 0x138), // BTN_TL2
            (GAMEPAD_BTN_R2_DIGITAL, 0x139), // BTN_TR2
            (GAMEPAD_BTN_SELECT, 0x13a),     // BTN_SELECT
            (GAMEPAD_BTN_START, 0x13b),      // BTN_START
            (GAMEPAD_BTN_L3, 0x13d),         // BTN_THUMBL
            (GAMEPAD_BTN_R3, 0x13e),         // BTN_THUMBR
            (GAMEPAD_BTN_HOME, 0x13c),       // BTN_MODE
            (GAMEPAD_BTN_CAPTURE, 0x13f),    // BTN_GAMEPAD + 15
            (GAMEPAD_BTN_EXTRA1, 0x132),     // BTN_C
            (GAMEPAD_BTN_EXTRA2, 0x135),     // BTN_Z
        ];
        for (bit_idx, (mask, evdev_code)) in expected_evdev_by_bit.into_iter().enumerate() {
            assert_eq!(mask, 1u16 << bit_idx);
            assert_eq!(BTN_GAMEPAD_BASE + (btns.usages[bit_idx] - 1), evdev_code);
        }
        assert_eq!(btns.logical_min, 0);
        assert_eq!(btns.logical_max, 1);
        assert_eq!(btns.physical_min, 0);
        assert_eq!(btns.physical_max, 0);
        assert_eq!(btns.unit, 0);
        assert_eq!(btns.bit_offset, 104);
        assert_eq!(btns.report_size, 1);
        assert_eq!(btns.report_count, 16);

        // Field 5: 2-byte Output Report (strong_motor, weak_motor) at output bits 0..16
        let rumble = &parsed.fields[5];
        assert_eq!(rumble.kind, 0x09);
        assert_eq!(rumble.flags, 0x02);
        assert_eq!(rumble.usage_page, 0xff00);
        assert_eq!(rumble.usages, vec![0x01, 0x02]);
        assert_eq!(rumble.logical_min, 0);
        assert_eq!(rumble.logical_max, 255);
        assert_eq!(rumble.bit_offset, 0);
        assert_eq!(rumble.report_size, 8);
        assert_eq!(rumble.report_count, 2);
    }

    #[test]
    fn gamepad_usb_configuration_and_string_descriptors_walk_cleanly() {
        let (mut dev, _handle) = VirtualUsbGamepad::new();

        // Walk full 41-byte Configuration Descriptor chain
        let setup_cfg = SetupPacket {
            bm_request_type: 0x80,
            b_request: USB_REQ_GET_DESCRIPTOR,
            w_value: (USB_DESC_CONFIGURATION as u16) << 8,
            w_index: 0,
            w_length: 64,
        };
        let mut cfg = [0u8; 64];
        assert_eq!(
            dev.control_transfer(&setup_cfg, &mut cfg),
            UsbTransferResult::Completed(GAMEPAD_CONFIG_DESC_LEN)
        );
        assert_eq!(
            u16::from_le_bytes([cfg[2], cfg[3]]),
            GAMEPAD_CONFIG_DESC_LEN as u16
        );

        let mut off = 0usize;
        let mut types = Vec::new();
        while off < GAMEPAD_CONFIG_DESC_LEN {
            let blen = cfg[off] as usize;
            assert!(blen >= 2 && off + blen <= GAMEPAD_CONFIG_DESC_LEN);
            types.push((cfg[off + 1], blen));
            off += blen;
        }
        assert_eq!(off, GAMEPAD_CONFIG_DESC_LEN);
        assert_eq!(
            types,
            vec![
                (USB_DESC_CONFIGURATION, 9),
                (USB_DESC_INTERFACE, 9),
                (USB_DESC_HID, 9),
                (USB_DESC_ENDPOINT, 7),
                (USB_DESC_ENDPOINT, 7),
            ]
        );
        // Interface: HID class 0x03, SubClass 0x00, Protocol 0x00, 2 endpoints
        assert_eq!(cfg[9 + 4], 2);
        assert_eq!(cfg[9 + 5], 0x03);
        assert_eq!(cfg[9 + 6], 0x00);
        assert_eq!(cfg[9 + 7], 0x00);
        // HID Descriptor: report descriptor length matches build_gamepad_report_descriptor().len()
        let hid_rlen = u16::from_le_bytes([cfg[18 + 7], cfg[18 + 8]]) as usize;
        assert_eq!(hid_rlen, build_gamepad_report_descriptor().len());
        // EP1 IN (0x81, Interrupt, 64B, interval 6 = 4ms @ HS)
        assert_eq!(cfg[27 + 2], VIRTUAL_GAMEPAD_EP_IN);
        assert_eq!(cfg[27 + 3], 0x03);
        assert_eq!(
            u16::from_le_bytes([cfg[27 + 4], cfg[27 + 5]]),
            VIRTUAL_GAMEPAD_MAX_PACKET
        );
        assert_eq!(cfg[27 + 6], VIRTUAL_GAMEPAD_POLL_INTERVAL_HS);
        // EP1 OUT (0x01, Interrupt, 64B, interval 6 = 4ms @ HS)
        assert_eq!(cfg[34 + 2], VIRTUAL_GAMEPAD_EP_OUT);
        assert_eq!(cfg[34 + 3], 0x03);
        assert_eq!(cfg[34 + 6], VIRTUAL_GAMEPAD_POLL_INTERVAL_HS);

        // Strings 0..=3 succeed; string 4 stalls
        for idx in 0..=3u16 {
            let setup_str = SetupPacket {
                bm_request_type: 0x80,
                b_request: USB_REQ_GET_DESCRIPTOR,
                w_value: ((USB_DESC_STRING as u16) << 8) | idx,
                w_index: if idx == 0 { 0 } else { 0x0409 },
                w_length: 64,
            };
            let mut sbuf = [0u8; 64];
            let res = dev.control_transfer(&setup_str, &mut sbuf);
            assert!(matches!(res, UsbTransferResult::Completed(n) if n >= 4));
            assert_eq!(sbuf[1], USB_DESC_STRING);
        }
        let bad_str = SetupPacket {
            bm_request_type: 0x80,
            b_request: USB_REQ_GET_DESCRIPTOR,
            w_value: ((USB_DESC_STRING as u16) << 8) | 4,
            w_index: 0x0409,
            w_length: 64,
        };
        assert_eq!(
            dev.control_transfer(&bad_str, &mut cfg),
            UsbTransferResult::Stall
        );

        // Control IN copy_out clamps strictly to setup.w_length even if caller buffer is larger.
        let short_dev_req = SetupPacket {
            bm_request_type: 0x80,
            b_request: USB_REQ_GET_DESCRIPTOR,
            w_value: (USB_DESC_DEVICE as u16) << 8,
            w_index: 0,
            w_length: 8,
        };
        let mut big_buf = [0xeeu8; 64];
        assert_eq!(
            dev.control_transfer(&short_dev_req, &mut big_buf),
            UsbTransferResult::Completed(8)
        );
        assert_eq!(big_buf[0], 18);
        assert_eq!(big_buf[1], USB_DESC_DEVICE);
        assert_eq!(big_buf[8], 0xee);
    }

    #[test]
    fn gamepad_state_encoding_clamping_hat_and_normalized_conversion() {
        // Default neutral state must have Hat Switch = 8 (Center), NOT 0 (North/Up)!
        let neutral = GamepadState::default();
        let raw_neutral = neutral.encode();
        assert_eq!(raw_neutral.len(), GAMEPAD_INPUT_REPORT_BYTES);
        assert_eq!(raw_neutral[0..12], [0u8; 12]);
        assert_eq!(raw_neutral[12], 0x08);
        assert_eq!(raw_neutral[13..15], [0u8; 2]);
        assert_eq!(GamepadState::decode(&raw_neutral), Some(neutral));

        // i16::MIN (-32768) clamps strictly to -32767 so it stays within Logical Minimum.
        let extreme = GamepadState {
            lx: i16::MIN,
            ly: i16::MAX,
            rx: -12345,
            ry: 23456,
            l2: 0,
            r2: u16::MAX,
            hat: GamepadHat::SouthWest,
            buttons: GAMEPAD_BTN_SOUTH | GAMEPAD_BTN_R1 | GAMEPAD_BTN_START | GAMEPAD_BTN_EXTRA2,
        };
        let enc = extreme.encode();
        assert_eq!(i16::from_le_bytes([enc[0], enc[1]]), GAMEPAD_AXIS_MIN);
        assert_eq!(i16::from_le_bytes([enc[2], enc[3]]), GAMEPAD_AXIS_MAX);
        assert_eq!(i16::from_le_bytes([enc[4], enc[5]]), -12345);
        assert_eq!(i16::from_le_bytes([enc[6], enc[7]]), 23456);
        assert_eq!(u16::from_le_bytes([enc[8], enc[9]]), 0);
        assert_eq!(u16::from_le_bytes([enc[10], enc[11]]), 65535);
        assert_eq!(enc[12], 5); // SouthWest, upper 4 padding bits == 0
        assert_eq!(
            u16::from_le_bytes([enc[13], enc[14]]),
            GAMEPAD_BTN_SOUTH | GAMEPAD_BTN_R1 | GAMEPAD_BTN_START | GAMEPAD_BTN_EXTRA2
        );
        let dec = GamepadState::decode(&enc).unwrap();
        assert_eq!(dec.lx, GAMEPAD_AXIS_MIN);
        assert_eq!(dec.hat, GamepadHat::SouthWest);

        // Hat 8-way + opposing D-pad cancellation + out-of-range raw normalization
        for raw in 0..=7u8 {
            let h = GamepadHat::from_raw(raw);
            assert_eq!(h as u8, raw);
            let (u, d, l, r) = h.to_dpad();
            assert_eq!(GamepadHat::from_dpad(u, d, l, r), h);
        }
        assert_eq!(GamepadHat::from_raw(8), GamepadHat::Center);
        assert_eq!(GamepadHat::from_raw(15), GamepadHat::Center);
        assert_eq!(GamepadHat::from_raw(0xff), GamepadHat::Center);
        assert_eq!(GamepadHat::from_dpad(true, true, false, false), GamepadHat::Center);
        assert_eq!(GamepadHat::from_dpad(false, false, true, true), GamepadHat::Center);
        assert_eq!(GamepadHat::from_dpad(true, true, false, true), GamepadHat::East);

        // Normalized float conversion handles NaN/Inf and out-of-range floats safely.
        let norm = GamepadState::from_normalized(
            f32::NAN,
            f32::INFINITY,
            -2.5,
            1.5,
            f32::NEG_INFINITY,
            1.25,
            GamepadHat::NorthEast,
            GAMEPAD_BTN_NORTH,
        );
        assert_eq!(norm.lx, 0);
        assert_eq!(norm.ly, 0);
        assert_eq!(norm.rx, GAMEPAD_AXIS_MIN);
        assert_eq!(norm.ry, GAMEPAD_AXIS_MAX);
        assert_eq!(norm.l2, 0);
        assert_eq!(norm.r2, GAMEPAD_TRIGGER_MAX);
        assert_eq!(norm.hat, GamepadHat::NorthEast);
        assert_eq!(norm.buttons, GAMEPAD_BTN_NORTH);
    }

    #[test]
    fn gamepad_analog_coalescing_preserves_discrete_edges_and_bounds_queue() {
        let (mut dev, handle) = VirtualUsbGamepad::new();
        configure_gamepad(&mut dev);
        let wakes = Arc::new(AtomicUsize::new(0));
        let wakes_c = Arc::clone(&wakes);
        handle.set_on_push(Arc::new(move || {
            wakes_c.fetch_add(1, Ordering::Relaxed);
        }));

        // Burst of 500 high-rate 250 Hz analog stick updates while guest is busy ->
        // coalesces into 1 latest entry with zero drops!
        for i in 0..500i16 {
            handle.push_state(GamepadState {
                lx: i * 50,
                ly: -i * 40,
                l2: (i as u16) * 100,
                ..GamepadState::default()
            });
        }
        let st = handle.stats();
        assert_eq!(st.pending, 1);
        assert_eq!(st.pushed, 500);
        assert_eq!(st.coalesced, 499);
        assert_eq!(st.dropped, 0);
        assert_eq!(wakes.load(Ordering::Relaxed), 500);

        // Now push a rapid press + analog move + release before guest drains:
        // discrete press and release MUST both be preserved!
        handle.push_state(GamepadState {
            lx: 1000,
            buttons: GAMEPAD_BTN_SOUTH,
            ..GamepadState::default()
        });
        handle.push_state(GamepadState {
            lx: 2000,
            buttons: GAMEPAD_BTN_SOUTH,
            ..GamepadState::default()
        });
        handle.push_state(GamepadState {
            lx: 2500,
            buttons: 0,
            ..GamepadState::default()
        });
        assert_eq!(handle.pending_len(), 3);

        let mut buf = [0u8; GAMEPAD_INPUT_REPORT_BYTES];
        // Report 1: coalesced idle analog burst (latest lx = 499*50 = 24950)
        assert_eq!(
            dev.data_transfer(VIRTUAL_GAMEPAD_EP_IN, UsbEndpointKind::Interrupt, &mut buf),
            UsbTransferResult::Completed(GAMEPAD_INPUT_REPORT_BYTES)
        );
        let r1 = GamepadState::decode(&buf).unwrap();
        assert_eq!(r1.lx, 499 * 50);
        assert_eq!(r1.buttons, 0);

        // Report 2: button press preserved with freshest analog lx = 2000
        assert_eq!(
            dev.data_transfer(VIRTUAL_GAMEPAD_EP_IN, UsbEndpointKind::Interrupt, &mut buf),
            UsbTransferResult::Completed(GAMEPAD_INPUT_REPORT_BYTES)
        );
        let r2 = GamepadState::decode(&buf).unwrap();
        assert_eq!(r2.lx, 2000);
        assert_eq!(r2.buttons, GAMEPAD_BTN_SOUTH);

        // Report 3: button release preserved
        assert_eq!(
            dev.data_transfer(VIRTUAL_GAMEPAD_EP_IN, UsbEndpointKind::Interrupt, &mut buf),
            UsbTransferResult::Completed(GAMEPAD_INPUT_REPORT_BYTES)
        );
        let r3 = GamepadState::decode(&buf).unwrap();
        assert_eq!(r3.lx, 2500);
        assert_eq!(r3.buttons, 0);

        // Queue now empty -> Nak
        assert!(!dev.has_pending_interrupt(VIRTUAL_GAMEPAD_EP_IN));
        assert_eq!(
            dev.data_transfer(VIRTUAL_GAMEPAD_EP_IN, UsbEndpointKind::Interrupt, &mut buf),
            UsbTransferResult::Nak
        );

        // Flood with 200 alternating discrete button toggles -> strictly bounded to 64 entries.
        for i in 0..200u16 {
            handle.push_state(GamepadState {
                lx: i as i16,
                buttons: if i % 2 == 0 { GAMEPAD_BTN_EAST } else { 0 },
                ..GamepadState::default()
            });
        }
        let flood = handle.stats();
        assert_eq!(flood.pending, GAMEPAD_MAX_QUEUED_REPORTS);
        assert_eq!(flood.dropped, (200 - GAMEPAD_MAX_QUEUED_REPORTS) as u64);

        // Drain all 64 and verify oldest dropped cleanly and newest (i=199) is last.
        let mut last_seen = GamepadState::default();
        for idx in 0..GAMEPAD_MAX_QUEUED_REPORTS {
            assert_eq!(
                dev.data_transfer(VIRTUAL_GAMEPAD_EP_IN, UsbEndpointKind::Interrupt, &mut buf),
                UsbTransferResult::Completed(GAMEPAD_INPUT_REPORT_BYTES)
            );
            last_seen = GamepadState::decode(&buf).unwrap();
            assert_eq!(last_seen.lx, (200 - GAMEPAD_MAX_QUEUED_REPORTS + idx) as i16);
        }
        assert_eq!(last_seen.lx, 199);
        assert_eq!(last_seen.buttons, 0);
        assert_eq!(
            dev.data_transfer(VIRTUAL_GAMEPAD_EP_IN, UsbEndpointKind::Interrupt, &mut buf),
            UsbTransferResult::Nak
        );
    }

    #[test]
    fn gamepad_hid_class_requests_rumble_callbacks_and_malformed_rejection() {
        let (mut dev, handle) = VirtualUsbGamepad::new();
        let rumble_log = Arc::new(Mutex::new(Vec::<GamepadRumble>::new()));
        let rumble_log_c = Arc::clone(&rumble_log);
        handle.set_on_rumble(Arc::new(move |r| {
            rumble_log_c.lock().unwrap().push(r);
        }));

        // Before SET_CONFIGURATION(1): Interrupt IN/OUT, has_pending_interrupt, HID class
        // requests, and Interface/EP1 standard requests MUST fail closed (Stall / false).
        handle.push_state(GamepadState {
            lx: 1000,
            buttons: GAMEPAD_BTN_SOUTH,
            ..GamepadState::default()
        });
        assert!(!dev.has_pending_interrupt(VIRTUAL_GAMEPAD_EP_IN));
        let mut rbuf = [0u8; GAMEPAD_INPUT_REPORT_BYTES];
        assert_eq!(
            dev.data_transfer(VIRTUAL_GAMEPAD_EP_IN, UsbEndpointKind::Interrupt, &mut rbuf),
            UsbTransferResult::Stall
        );
        let mut uncfg_out = [0x10u8, 0x20u8];
        assert_eq!(
            dev.data_transfer(VIRTUAL_GAMEPAD_EP_OUT, UsbEndpointKind::Interrupt, &mut uncfg_out),
            UsbTransferResult::Stall
        );
        let get_rep = SetupPacket {
            bm_request_type: 0xa1,
            b_request: HID_REQ_GET_REPORT,
            w_value: u16::from(HID_REPORT_TYPE_INPUT) << 8,
            w_index: 0,
            w_length: GAMEPAD_INPUT_REPORT_BYTES as u16,
        };
        assert_eq!(
            dev.control_transfer(&get_rep, &mut rbuf),
            UsbTransferResult::Stall
        );
        let set_iface = SetupPacket {
            bm_request_type: 0x01,
            b_request: USB_REQ_SET_INTERFACE,
            w_value: 0,
            w_index: 0,
            w_length: 0,
        };
        assert_eq!(
            dev.control_transfer(&set_iface, &mut []),
            UsbTransferResult::Stall
        );
        let get_ep1_st = SetupPacket {
            bm_request_type: 0x82,
            b_request: USB_REQ_GET_STATUS,
            w_value: 0,
            w_index: u16::from(VIRTUAL_GAMEPAD_EP_IN),
            w_length: 2,
        };
        let mut st2 = [0u8; 2];
        assert_eq!(
            dev.control_transfer(&get_ep1_st, &mut st2),
            UsbTransferResult::Stall
        );
        assert_eq!(handle.pending_len(), 1);

        // Reset back to clean neutral state and configure (SET_CONFIGURATION(1)).
        dev.reset();
        configure_gamepad(&mut dev);

        // GET_REPORT (Input, ID 0) before any push returns neutral centered state (hat == 8).
        assert_eq!(
            dev.control_transfer(&get_rep, &mut rbuf),
            UsbTransferResult::Completed(GAMEPAD_INPUT_REPORT_BYTES)
        );
        assert_eq!(GamepadState::decode(&rbuf), Some(GamepadState::default()));

        // Push state -> GET_REPORT reflects latest state even without popping Interrupt IN queue.
        let pressed = GamepadState {
            lx: 12000,
            r2: 40000,
            hat: GamepadHat::North,
            buttons: GAMEPAD_BTN_WEST,
            ..GamepadState::default()
        };
        handle.push_state(pressed);
        assert_eq!(
            dev.control_transfer(&get_rep, &mut rbuf),
            UsbTransferResult::Completed(GAMEPAD_INPUT_REPORT_BYTES)
        );
        assert_eq!(GamepadState::decode(&rbuf), Some(pressed));
        assert_eq!(handle.pending_len(), 1);

        // SET_IDLE / GET_IDLE round-trip
        let set_idle = SetupPacket {
            bm_request_type: 0x21,
            b_request: HID_REQ_SET_IDLE,
            w_value: 25 << 8, // 100 ms idle rate
            w_index: 0,
            w_length: 0,
        };
        assert_eq!(
            dev.control_transfer(&set_idle, &mut []),
            UsbTransferResult::Completed(0)
        );
        let get_idle = SetupPacket {
            bm_request_type: 0xa1,
            b_request: HID_REQ_GET_IDLE,
            w_value: 0,
            w_index: 0,
            w_length: 1,
        };
        let mut b1 = [0u8; 1];
        assert_eq!(
            dev.control_transfer(&get_idle, &mut b1),
            UsbTransferResult::Completed(1)
        );
        assert_eq!(b1[0], 25);

        // GET_PROTOCOL / SET_PROTOCOL round-trip (default Report=1, valid 0 or 1, >=2 Stalls)
        let get_proto = SetupPacket {
            bm_request_type: 0xa1,
            b_request: HID_REQ_GET_PROTOCOL,
            w_value: 0,
            w_index: 0,
            w_length: 1,
        };
        assert_eq!(
            dev.control_transfer(&get_proto, &mut b1),
            UsbTransferResult::Completed(1)
        );
        assert_eq!(b1[0], 1);
        let set_proto_bad = SetupPacket {
            bm_request_type: 0x21,
            b_request: HID_REQ_SET_PROTOCOL,
            w_value: 2,
            w_index: 0,
            w_length: 0,
        };
        assert_eq!(
            dev.control_transfer(&set_proto_bad, &mut []),
            UsbTransferResult::Stall
        );

        // SET_REPORT Output (Control EP0) triggers rumble callback
        let set_rep = SetupPacket {
            bm_request_type: 0x21,
            b_request: HID_REQ_SET_REPORT,
            w_value: u16::from(HID_REPORT_TYPE_OUTPUT) << 8,
            w_index: 0,
            w_length: 2,
        };
        let mut rumble_in = [0xc0u8, 0x40u8];
        assert_eq!(
            dev.control_transfer(&set_rep, &mut rumble_in),
            UsbTransferResult::Completed(2)
        );
        assert_eq!(
            handle.last_rumble(),
            GamepadRumble {
                strong_motor: 0xc0,
                weak_motor: 0x40,
            }
        );

        // Interrupt OUT EP1 (0x01) also triggers rumble callback
        let mut out_pkt = [0xffu8, 0x80u8];
        assert_eq!(
            dev.data_transfer(VIRTUAL_GAMEPAD_EP_OUT, UsbEndpointKind::Interrupt, &mut out_pkt),
            UsbTransferResult::Completed(2)
        );
        assert_eq!(
            handle.last_rumble(),
            GamepadRumble {
                strong_motor: 0xff,
                weak_motor: 0x80,
            }
        );

        // Reset automatically emits zero rumble stop + clears pending queue + restores neutral state
        // and drops configuration back to 0.
        dev.reset();
        assert_eq!(handle.last_rumble(), GamepadRumble::ZERO);
        assert_eq!(handle.pending_len(), 0);
        assert_eq!(handle.last_state(), GamepadState::default());
        assert_eq!(
            dev.data_transfer(VIRTUAL_GAMEPAD_EP_IN, UsbEndpointKind::Interrupt, &mut rbuf),
            UsbTransferResult::Stall
        );
        assert_eq!(
            *rumble_log.lock().unwrap(),
            vec![
                GamepadRumble {
                    strong_motor: 0xc0,
                    weak_motor: 0x40,
                },
                GamepadRumble {
                    strong_motor: 0xff,
                    weak_motor: 0x80,
                },
                GamepadRumble::ZERO,
            ]
        );
        configure_gamepad(&mut dev);

        // Malformed guest requests MUST Stall cleanly without panicking:
        // 1. Short / wrong-length SET_REPORT
        let mut short_out = [0x11u8];
        assert_eq!(
            dev.control_transfer(&set_rep, &mut short_out),
            UsbTransferResult::Stall
        );
        let mut long_out = [0x11u8, 0x22, 0x33];
        assert_eq!(
            dev.control_transfer(&set_rep, &mut long_out),
            UsbTransferResult::Stall
        );
        // 2. Unknown Report ID / Feature Report / Wrong Interface / Wrong Direction
        let bad_cases = [
            SetupPacket {
                bm_request_type: 0xa1,
                b_request: HID_REQ_GET_REPORT,
                w_value: (u16::from(HID_REPORT_TYPE_INPUT) << 8) | 1, // non-zero Report ID
                w_index: 0,
                w_length: 15,
            },
            SetupPacket {
                bm_request_type: 0xa1,
                b_request: HID_REQ_GET_REPORT,
                w_value: 3 << 8, // unsupported Feature report
                w_index: 0,
                w_length: 15,
            },
            SetupPacket {
                bm_request_type: 0xa1,
                b_request: HID_REQ_GET_REPORT,
                w_value: u16::from(HID_REPORT_TYPE_INPUT) << 8,
                w_index: 1, // non-existent Interface 1
                w_length: 15,
            },
            SetupPacket {
                bm_request_type: 0x21, // wrong direction (OUT) for GET_REPORT
                b_request: HID_REQ_GET_REPORT,
                w_value: u16::from(HID_REPORT_TYPE_INPUT) << 8,
                w_index: 0,
                w_length: 15,
            },
            SetupPacket {
                bm_request_type: 0x21,
                b_request: HID_REQ_SET_IDLE,
                w_value: 0x0001, // non-zero Report ID
                w_index: 0,
                w_length: 0,
            },
            SetupPacket {
                bm_request_type: 0x00,
                b_request: USB_REQ_SET_CONFIGURATION,
                w_value: 2, // invalid config value
                w_index: 0,
                w_length: 0,
            },
            SetupPacket {
                bm_request_type: 0x00,
                b_request: USB_REQ_SET_ADDRESS,
                w_value: 200, // > 127
                w_index: 0,
                w_length: 0,
            },
            SetupPacket {
                bm_request_type: 0x82,
                b_request: USB_REQ_GET_STATUS,
                w_value: 0,
                w_index: 0x82, // non-existent endpoint
                w_length: 2,
            },
        ];
        for bad in bad_cases {
            let mut tmp = [0u8; 16];
            let slice = if bad.w_length == 0 {
                &mut tmp[..0]
            } else {
                &mut tmp[..usize::from(bad.w_length).min(16)]
            };
            assert_eq!(
                dev.control_transfer(&bad, slice),
                UsbTransferResult::Stall,
                "expected Stall for malformed setup {bad:?}"
            );
        }

        // 3. Malformed data transfers (Bulk on Interrupt EP, wrong EP addr, short/oversize OUT)
        assert_eq!(
            dev.data_transfer(VIRTUAL_GAMEPAD_EP_IN, UsbEndpointKind::Bulk, &mut rbuf),
            UsbTransferResult::Stall
        );
        assert_eq!(
            dev.data_transfer(0x82, UsbEndpointKind::Interrupt, &mut rbuf),
            UsbTransferResult::Stall
        );
        let mut tiny = [0x01u8];
        assert_eq!(
            dev.data_transfer(VIRTUAL_GAMEPAD_EP_OUT, UsbEndpointKind::Interrupt, &mut tiny),
            UsbTransferResult::Stall
        );
        let mut huge = [0u8; 65];
        assert_eq!(
            dev.data_transfer(VIRTUAL_GAMEPAD_EP_OUT, UsbEndpointKind::Interrupt, &mut huge),
            UsbTransferResult::Stall
        );

        // 4. Endpoint Halt / Clear Halt on both EP1 IN and EP1 OUT, plus SET_INTERFACE(0) halt clear
        for ep in [VIRTUAL_GAMEPAD_EP_IN, VIRTUAL_GAMEPAD_EP_OUT] {
            let set_halt = SetupPacket {
                bm_request_type: 0x02,
                b_request: USB_REQ_SET_FEATURE,
                w_value: 0,
                w_index: u16::from(ep),
                w_length: 0,
            };
            assert_eq!(
                dev.control_transfer(&set_halt, &mut []),
                UsbTransferResult::Completed(0)
            );
            let get_st = SetupPacket {
                bm_request_type: 0x82,
                b_request: USB_REQ_GET_STATUS,
                w_value: 0,
                w_index: u16::from(ep),
                w_length: 2,
            };
            let mut st = [0u8; 2];
            assert_eq!(
                dev.control_transfer(&get_st, &mut st),
                UsbTransferResult::Completed(2)
            );
            assert_eq!(st, [1, 0]);
            let mut d = [0u8; 2];
            assert_eq!(
                dev.data_transfer(ep, UsbEndpointKind::Interrupt, &mut d),
                UsbTransferResult::Stall
            );
            dev.clear_halt(ep);
            assert_eq!(
                dev.control_transfer(&get_st, &mut st),
                UsbTransferResult::Completed(2)
            );
            assert_eq!(st, [0, 0]);
        }

        // USB 2.0 Sec 9.4.5: SET_INTERFACE(0) clears halt state on both EP1 IN and EP1 OUT.
        for ep in [VIRTUAL_GAMEPAD_EP_IN, VIRTUAL_GAMEPAD_EP_OUT] {
            let set_halt = SetupPacket {
                bm_request_type: 0x02,
                b_request: USB_REQ_SET_FEATURE,
                w_value: 0,
                w_index: u16::from(ep),
                w_length: 0,
            };
            assert_eq!(
                dev.control_transfer(&set_halt, &mut []),
                UsbTransferResult::Completed(0)
            );
        }
        assert_eq!(
            dev.control_transfer(&set_iface, &mut []),
            UsbTransferResult::Completed(0)
        );
        for ep in [VIRTUAL_GAMEPAD_EP_IN, VIRTUAL_GAMEPAD_EP_OUT] {
            let get_st = SetupPacket {
                bm_request_type: 0x82,
                b_request: USB_REQ_GET_STATUS,
                w_value: 0,
                w_index: u16::from(ep),
                w_length: 2,
            };
            let mut st = [0u8; 2];
            assert_eq!(
                dev.control_transfer(&get_st, &mut st),
                UsbTransferResult::Completed(2)
            );
            assert_eq!(st, [0, 0]);
        }

        // 5. Undersized Interrupt IN buffer returns Babble without losing queued report;
        //    standard 64-byte wMaxPacketSize buffer delivers the exact 15-byte report.
        let sample = GamepadState {
            lx: -7777,
            r2: 54321,
            hat: GamepadHat::South,
            buttons: GAMEPAD_BTN_START,
            ..GamepadState::default()
        };
        handle.push_state(sample);
        let mut too_small = [0u8; 8];
        assert_eq!(
            dev.data_transfer(VIRTUAL_GAMEPAD_EP_IN, UsbEndpointKind::Interrupt, &mut too_small),
            UsbTransferResult::Babble
        );
        assert_eq!(handle.pending_len(), 1);
        let mut full_pkt = [0u8; VIRTUAL_GAMEPAD_MAX_PACKET as usize];
        assert_eq!(
            dev.data_transfer(VIRTUAL_GAMEPAD_EP_IN, UsbEndpointKind::Interrupt, &mut full_pkt),
            UsbTransferResult::Completed(GAMEPAD_INPUT_REPORT_BYTES)
        );
        assert_eq!(
            GamepadState::decode(&full_pkt[..GAMEPAD_INPUT_REPORT_BYTES]),
            Some(sample)
        );
    }

    #[test]
    fn gamepad_multithreaded_burst_stays_bounded_and_valid() {
        let (mut dev, handle) = VirtualUsbGamepad::new();
        configure_gamepad(&mut dev);
        let mut producers = Vec::new();
        for tid in 0..4u16 {
            let h = handle.clone();
            producers.push(std::thread::spawn(move || {
                for step in 0..250i16 {
                    h.push_state(GamepadState {
                        lx: step * 100,
                        ly: -step * 100,
                        rx: i16::MIN,
                        ry: i16::MAX,
                        l2: (step as u16) * 200,
                        r2: u16::MAX - (step as u16) * 100,
                        hat: GamepadHat::from_raw((step as u8) % 9),
                        buttons: if step % 10 == 0 { 1u16 << tid } else { 0 },
                    });
                }
            }));
        }

        let mut received = 0usize;
        let mut buf = [0u8; GAMEPAD_INPUT_REPORT_BYTES];
        for p in producers {
            p.join().unwrap();
        }
        assert!(handle.pending_len() <= GAMEPAD_MAX_QUEUED_REPORTS);
        while let UsbTransferResult::Completed(n) =
            dev.data_transfer(VIRTUAL_GAMEPAD_EP_IN, UsbEndpointKind::Interrupt, &mut buf)
        {
            assert_eq!(n, GAMEPAD_INPUT_REPORT_BYTES);
            let st = GamepadState::decode(&buf).unwrap();
            assert!((GAMEPAD_AXIS_MIN..=GAMEPAD_AXIS_MAX).contains(&st.lx));
            assert!((GAMEPAD_AXIS_MIN..=GAMEPAD_AXIS_MAX).contains(&st.rx));
            assert_eq!(buf[12] & 0xf0, 0); // upper 4 padding bits always zero
            received += 1;
        }
        assert!(received > 0 && received <= GAMEPAD_MAX_QUEUED_REPORTS);
        let stats = handle.stats();
        assert_eq!(stats.pushed, 1000);
        assert_eq!(stats.pending, 0);
    }
}
