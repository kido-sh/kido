//! Modern VirtIO 1.1 Input device (`VIRTIO_ID_INPUT = 18`, PCI `1af4:1052`).
//!
//! Provides portable Keyboard, Absolute Pointer (Tablet), and Relative Pointer (Mouse)
//! profiles compliant with VirtIO 1.1 section 5.8 and native to both Linux `virtio-input`
//! and stock macOS `AppleVirtIOInput{Keyboard,Trackpad,Mouse}` drivers.

pub mod evdev;
pub mod keymap;

#[cfg(test)]
mod tests;

use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex, Weak};

use crate::memory::GuestMemory;
use crate::pci::PCI_DEVICE_VIRTIO_INPUT;
use crate::virtio::pci::VirtioPciDevice;
use crate::virtio::queue::{QueueError, VirtQueue};
use crate::virtio::{QueueOutcome, VirtioDevice, VIRTIO_F_VERSION_1};
use crate::web_display::{
    KmtlInputEvent, KMTL_INPUT_FLAG_REPEAT, KMTL_IN_EV_BTN_DOWN, KMTL_IN_EV_BTN_UP,
    KMTL_IN_EV_FOCUS, KMTL_IN_EV_KEY_DOWN, KMTL_IN_EV_KEY_UP, KMTL_IN_EV_PTR_MOVE,
    KMTL_IN_EV_SCROLL,
};

use self::keymap::{
    kvk_to_linux_key, web_button_to_linux_btn, BTN_EXTRA, BTN_LEFT, BTN_MIDDLE, BTN_RIGHT,
    BTN_SIDE, KEY_COMPOSE, KEY_ESC,
};

// VirtIO 1.1 Input subsystem ID and PCI class code (Input controller / Other).
pub const VIRTIO_ID_INPUT: u16 = 18;
const PCI_CLASS_INPUT_OTHER: u32 = 0x09_8000;

// VirtIO 1.1 Input config select constants (Section 5.8.4).
pub const VIRTIO_INPUT_CFG_UNSET: u8 = 0x00;
pub const VIRTIO_INPUT_CFG_ID_NAME: u8 = 0x01;
pub const VIRTIO_INPUT_CFG_ID_SERIAL: u8 = 0x02;
pub const VIRTIO_INPUT_CFG_ID_DEVIDS: u8 = 0x03;
pub const VIRTIO_INPUT_CFG_PROP_BITS: u8 = 0x10;
pub const VIRTIO_INPUT_CFG_EV_BITS: u8 = 0x11;
pub const VIRTIO_INPUT_CFG_ABS_INFO: u8 = 0x12;

// Linux event types and codes used on the wire (8-byte virtio_input_event).
pub const EV_SYN: u16 = 0x00;
pub const EV_KEY: u16 = 0x01;
pub const EV_REL: u16 = 0x02;
pub const EV_ABS: u16 = 0x03;
pub const EV_LED: u16 = 0x11;
pub const EV_REP: u16 = 0x14;

pub const SYN_REPORT: u16 = 0x00;

pub const REL_X: u16 = 0x00;
pub const REL_Y: u16 = 0x01;
pub const REL_HWHEEL: u16 = 0x06;
pub const REL_WHEEL: u16 = 0x08;

pub const ABS_X: u16 = 0x00;
pub const ABS_Y: u16 = 0x01;

pub const LED_NUML: u16 = 0x00;
pub const LED_CAPSL: u16 = 0x01;
pub const LED_SCROLLL: u16 = 0x02;

pub const INPUT_PROP_POINTER: u16 = 0x00;
pub const INPUT_PROP_DIRECT: u16 = 0x01;

pub const ABS_AXIS_MIN: u32 = 0;
pub const ABS_AXIS_MAX: u32 = 32_767;

pub const VIRTIO_INPUT_EVENT_SIZE: usize = 8;
pub const VIRTIO_INPUT_CONFIG_MAX_PAYLOAD: usize = 128;
pub const VIRTIO_INPUT_ABSINFO_SIZE: usize = 20;
const BUS_VIRTUAL: u16 = 0x06;

const QUEUE_MAX_SIZES: [u16; 2] = [256, 256];
const EVENT_QUEUE_IDX: u16 = 0;
const STATUS_QUEUE_IDX: u16 = 1;
const MAX_PENDING_EVENTS: usize = 4096;

/// Wire-format 8-byte `struct virtio_input_event` (little-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioInputEvent {
    pub ev_type: u16,
    pub code: u16,
    pub value: u32,
}

impl VirtioInputEvent {
    pub const fn new(ev_type: u16, code: u16, value: u32) -> Self {
        Self {
            ev_type,
            code,
            value,
        }
    }

    pub const fn syn_report() -> Self {
        Self::new(EV_SYN, SYN_REPORT, 0)
    }

    pub const fn key(code: u16, value: u32) -> Self {
        Self::new(EV_KEY, code, value)
    }

    pub const fn rel(code: u16, delta: i32) -> Self {
        Self::new(EV_REL, code, delta as u32)
    }

    pub const fn abs(code: u16, pos: u32) -> Self {
        Self::new(EV_ABS, code, pos)
    }

    pub fn encode_le(self) -> [u8; VIRTIO_INPUT_EVENT_SIZE] {
        let mut out = [0u8; VIRTIO_INPUT_EVENT_SIZE];
        out[0..2].copy_from_slice(&self.ev_type.to_le_bytes());
        out[2..4].copy_from_slice(&self.code.to_le_bytes());
        out[4..8].copy_from_slice(&self.value.to_le_bytes());
        out
    }

    pub fn decode_le(raw: &[u8; VIRTIO_INPUT_EVENT_SIZE]) -> Self {
        Self {
            ev_type: u16::from_le_bytes([raw[0], raw[1]]),
            code: u16::from_le_bytes([raw[2], raw[3]]),
            value: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        }
    }
}

/// Supported VirtIO-Input device profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputDeviceProfile {
    /// Standard keyboard (`EV_SYN`, `EV_KEY` `KEY_ESC..=KEY_COMPOSE`, `EV_LED`, `EV_REP`).
    /// Explicitly omits `BTN_LEFT` so drivers classify it unambiguously as a keyboard.
    Keyboard,
    /// Absolute pointer with scroll wheel (`EV_SYN`, `EV_KEY` buttons, `EV_ABS` `ABS_X/Y`
    /// `0..=32767`, `EV_REL` `REL_WHEEL`/`REL_HWHEEL`). Explicitly omits `REL_X`/`REL_Y`
    /// so macOS `AppleVirtIOInput` binds its absolute pointing driver (`AppleVirtIOInputTrackpad`).
    Tablet,
    /// Relative mouse with scroll wheel (`EV_SYN`, `EV_KEY` buttons, `EV_REL` `REL_X/Y/WHEEL/HWHEEL`).
    Mouse,
}

impl InputDeviceProfile {
    pub fn name(self) -> &'static str {
        match self {
            Self::Keyboard => "Kido VirtIO Keyboard",
            Self::Tablet => "Kido VirtIO Tablet",
            Self::Mouse => "Kido VirtIO Mouse",
        }
    }

    pub fn serial(self) -> &'static str {
        match self {
            Self::Keyboard => "kido-virtio-kbd-0",
            Self::Tablet => "kido-virtio-tablet-0",
            Self::Mouse => "kido-virtio-mouse-0",
        }
    }

    pub fn product_id(self) -> u16 {
        match self {
            Self::Keyboard => 0x0001,
            Self::Tablet => 0x0002,
            Self::Mouse => 0x0003,
        }
    }

    fn query_config(self, select: u8, subsel: u8) -> Vec<u8> {
        match select {
            VIRTIO_INPUT_CFG_UNSET => Vec::new(),
            VIRTIO_INPUT_CFG_ID_NAME if subsel == 0 => self.name().as_bytes().to_vec(),
            VIRTIO_INPUT_CFG_ID_SERIAL if subsel == 0 => self.serial().as_bytes().to_vec(),
            VIRTIO_INPUT_CFG_ID_DEVIDS if subsel == 0 => {
                let mut out = Vec::with_capacity(8);
                out.extend_from_slice(&BUS_VIRTUAL.to_le_bytes());
                out.extend_from_slice(&0x1af4u16.to_le_bytes());
                out.extend_from_slice(&self.product_id().to_le_bytes());
                out.extend_from_slice(&0x0001u16.to_le_bytes());
                out
            }
            VIRTIO_INPUT_CFG_PROP_BITS if subsel == 0 => match self {
                Self::Tablet => bitset_from_codes(&[INPUT_PROP_DIRECT]),
                Self::Mouse => bitset_from_codes(&[INPUT_PROP_POINTER]),
                Self::Keyboard => Vec::new(),
            },
            VIRTIO_INPUT_CFG_EV_BITS => self.ev_bits(subsel),
            VIRTIO_INPUT_CFG_ABS_INFO => self.abs_info(subsel),
            _ => Vec::new(),
        }
    }

    fn ev_bits(self, ev_type: u8) -> Vec<u8> {
        match (self, u16::from(ev_type)) {
            (Self::Keyboard, EV_SYN) => bitset_from_codes(&[SYN_REPORT]),
            (Self::Keyboard, EV_KEY) => {
                let codes: Vec<u16> = (KEY_ESC..=KEY_COMPOSE).collect();
                bitset_from_codes(&codes)
            }
            (Self::Keyboard, EV_LED) => bitset_from_codes(&[LED_NUML, LED_CAPSL, LED_SCROLLL]),
            (Self::Keyboard, EV_REP) => bitset_from_codes(&[0, 1]),

            (Self::Tablet, EV_SYN) => bitset_from_codes(&[SYN_REPORT]),
            (Self::Tablet, EV_KEY) => {
                bitset_from_codes(&[BTN_LEFT, BTN_RIGHT, BTN_MIDDLE, BTN_SIDE, BTN_EXTRA])
            }
            (Self::Tablet, EV_ABS) => bitset_from_codes(&[ABS_X, ABS_Y]),
            (Self::Tablet, EV_REL) => bitset_from_codes(&[REL_HWHEEL, REL_WHEEL]),

            (Self::Mouse, EV_SYN) => bitset_from_codes(&[SYN_REPORT]),
            (Self::Mouse, EV_KEY) => {
                bitset_from_codes(&[BTN_LEFT, BTN_RIGHT, BTN_MIDDLE, BTN_SIDE, BTN_EXTRA])
            }
            (Self::Mouse, EV_REL) => bitset_from_codes(&[REL_X, REL_Y, REL_HWHEEL, REL_WHEEL]),

            _ => Vec::new(),
        }
    }

    fn abs_info(self, axis: u8) -> Vec<u8> {
        if self != Self::Tablet || !matches!(u16::from(axis), ABS_X | ABS_Y) {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(VIRTIO_INPUT_ABSINFO_SIZE);
        out.extend_from_slice(&ABS_AXIS_MIN.to_le_bytes()); // min
        out.extend_from_slice(&ABS_AXIS_MAX.to_le_bytes()); // max
        out.extend_from_slice(&0u32.to_le_bytes()); // fuzz
        out.extend_from_slice(&0u32.to_le_bytes()); // flat
        out.extend_from_slice(&0u32.to_le_bytes()); // res
        out
    }
}

fn bitset_from_codes(codes: &[u16]) -> Vec<u8> {
    let Some(&max_code) = codes.iter().max() else {
        return Vec::new();
    };
    let len = ((max_code as usize) / 8 + 1).min(VIRTIO_INPUT_CONFIG_MAX_PAYLOAD);
    let mut bits = vec![0u8; len];
    for &c in codes {
        let idx = (c as usize) / 8;
        if idx < bits.len() {
            bits[idx] |= 1u8 << (c & 7);
        }
    }
    bits
}

/// Serializable VirtIO-Input config selector and LED state for a PCI slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtioInputSnapshot {
    pub dev_num: u8,
    pub select: u8,
    pub subsel: u8,
    pub led_state: u32,
}

struct InputInner {
    select: u8,
    subsel: u8,
    pending: VecDeque<VirtioInputEvent>,
    led_state: u32,
}

/// Shared VirtIO 1.1 Input device state.
pub struct VirtioInput {
    profile: InputDeviceProfile,
    inner: Mutex<InputInner>,
    vpci: Mutex<Option<Weak<VirtioPciDevice>>>,
}

impl VirtioInput {
    pub fn new(profile: InputDeviceProfile) -> Arc<Self> {
        Arc::new(Self {
            profile,
            inner: Mutex::new(InputInner {
                select: VIRTIO_INPUT_CFG_UNSET,
                subsel: 0,
                pending: VecDeque::with_capacity(128),
                led_state: 0,
            }),
            vpci: Mutex::new(None),
        })
    }

    pub fn keyboard() -> Arc<Self> {
        Self::new(InputDeviceProfile::Keyboard)
    }

    pub fn tablet() -> Arc<Self> {
        Self::new(InputDeviceProfile::Tablet)
    }

    pub fn mouse() -> Arc<Self> {
        Self::new(InputDeviceProfile::Mouse)
    }

    pub fn set_vpci(&self, vpci: &Arc<VirtioPciDevice>) {
        *self.vpci.lock().unwrap() = Some(Arc::downgrade(vpci));
    }

    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub fn snapshot_state(&self, dev_num: u8) -> VirtioInputSnapshot {
        let st = self.inner.lock().unwrap();
        VirtioInputSnapshot {
            dev_num,
            select: st.select,
            subsel: st.subsel,
            led_state: st.led_state,
        }
    }

    #[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
    pub fn restore_state(&self, snap: &VirtioInputSnapshot) {
        let mut st = self.inner.lock().unwrap();
        st.select = snap.select;
        st.subsel = snap.subsel;
        st.led_state = snap.led_state;
        st.pending.clear();
    }

    #[cfg(test)]
    pub fn led_state(&self) -> u32 {
        self.inner.lock().unwrap().led_state
    }

    #[cfg(test)]
    pub fn pending_len(&self) -> usize {
        self.inner.lock().unwrap().pending.len()
    }

    /// Enqueues a complete event batch (typically ending in `SYN_REPORT`) and wakes
    /// `eventq` (VQ0) so the guest receives events immediately via MSI-X / INTx.
    pub fn push_events(&self, events: &[VirtioInputEvent]) {
        if events.is_empty() {
            return;
        }
        {
            let mut st = self.inner.lock().unwrap();
            // Drop oldest complete SYN_REPORT frames if queue is near capacity.
            while st.pending.len().saturating_add(events.len()) > MAX_PENDING_EVENTS {
                let mut dropped_any = false;
                while let Some(ev) = st.pending.pop_front() {
                    dropped_any = true;
                    if ev.ev_type == EV_SYN && ev.code == SYN_REPORT {
                        break;
                    }
                }
                if !dropped_any {
                    break;
                }
            }
            for &ev in events {
                if st.pending.len() < MAX_PENDING_EVENTS {
                    st.pending.push_back(ev);
                }
            }
        }
        let target = self
            .vpci
            .lock()
            .unwrap()
            .as_ref()
            .and_then(Weak::upgrade);
        if let Some(vpci) = target {
            vpci.inject_queue(EVENT_QUEUE_IDX);
        }
    }

    fn process_eventq(&self, queue: &mut VirtQueue, mem: &GuestMemory) -> QueueOutcome {
        let mut outcome = QueueOutcome::default();
        let budget = queue.size() as usize;
        for _ in 0..budget {
            let next_ev = {
                let st = self.inner.lock().unwrap();
                st.pending.front().copied()
            };
            let Some(ev) = next_ev else {
                break;
            };
            let chain = match queue.pop_avail(mem) {
                Ok(Some(c)) => c,
                Ok(None) | Err(QueueError::NotReady) => break,
                Err(_) => {
                    outcome.needs_reset = true;
                    break;
                }
            };
            let bytes = ev.encode_le();
            let mut written = 0usize;
            for d in &chain.descriptors {
                if !d.is_write() || written >= bytes.len() {
                    continue;
                }
                let take = (d.len as usize).min(bytes.len() - written);
                if mem
                    .write_slice(d.addr, &bytes[written..written + take])
                    .is_err()
                {
                    break;
                }
                written += take;
            }
            if written == VIRTIO_INPUT_EVENT_SIZE {
                let _ = self.inner.lock().unwrap().pending.pop_front();
                if queue.push_used(mem, chain.head_index, VIRTIO_INPUT_EVENT_SIZE as u32) {
                    outcome.raise_irq = true;
                }
            } else {
                // Malformed/undersized guest descriptor: complete with 0 bytes so ring stays live.
                if queue.push_used(mem, chain.head_index, 0) {
                    outcome.raise_irq = true;
                }
            }
        }
        let has_more = !self.inner.lock().unwrap().pending.is_empty();
        if !outcome.needs_reset && has_more && queue.has_pending_avail(mem) {
            outcome.more_pending = true;
        }
        outcome
    }

    fn process_statusq(&self, queue: &mut VirtQueue, mem: &GuestMemory) -> QueueOutcome {
        let mut outcome = QueueOutcome::default();
        let budget = queue.size() as usize;
        for _ in 0..budget {
            let chain = match queue.pop_avail(mem) {
                Ok(Some(c)) => c,
                Ok(None) | Err(QueueError::NotReady) => break,
                Err(_) => {
                    outcome.needs_reset = true;
                    break;
                }
            };
            let mut raw = [0u8; VIRTIO_INPUT_EVENT_SIZE];
            let mut read = 0usize;
            for d in &chain.descriptors {
                if d.is_write() || read >= raw.len() {
                    continue;
                }
                let take = (d.len as usize).min(raw.len() - read);
                if mem
                    .read_slice(d.addr, &mut raw[read..read + take])
                    .is_err()
                {
                    break;
                }
                read += take;
            }
            if read == VIRTIO_INPUT_EVENT_SIZE {
                let ev = VirtioInputEvent::decode_le(&raw);
                if ev.ev_type == EV_LED && ev.code < 32 {
                    let mut st = self.inner.lock().unwrap();
                    if ev.value != 0 {
                        st.led_state |= 1u32 << ev.code;
                    } else {
                        st.led_state &= !(1u32 << ev.code);
                    }
                }
            }
            if queue.push_used(mem, chain.head_index, 0) {
                outcome.raise_irq = true;
            }
        }
        outcome
    }
}

/// Thin `VirtioDevice` adapter owning an `Arc<VirtioInput>`.
pub struct VirtioInputAdapter(pub Arc<VirtioInput>);

impl VirtioDevice for VirtioInputAdapter {
    fn pci_device_id(&self) -> u16 {
        PCI_DEVICE_VIRTIO_INPUT
    }

    fn pci_subsystem_id(&self) -> u16 {
        VIRTIO_ID_INPUT
    }

    fn pci_class_code(&self) -> u32 {
        PCI_CLASS_INPUT_OTHER
    }

    fn features(&self) -> u64 {
        VIRTIO_F_VERSION_1
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &QUEUE_MAX_SIZES
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let (select, subsel) = {
            let st = self.0.inner.lock().unwrap();
            (st.select, st.subsel)
        };
        let payload = self.0.profile.query_config(select, subsel);
        let size = payload.len().min(VIRTIO_INPUT_CONFIG_MAX_PAYLOAD) as u8;
        for (i, byte) in data.iter_mut().enumerate() {
            let pos = offset.saturating_add(i as u64);
            *byte = match pos {
                0 => select,
                1 => subsel,
                2 => size,
                3..=7 => 0,
                8..=135 => payload.get((pos - 8) as usize).copied().unwrap_or(0),
                _ => 0,
            };
        }
    }

    fn write_config(&self, offset: u64, data: &[u8]) {
        let mut st = self.0.inner.lock().unwrap();
        for (i, &byte) in data.iter().enumerate() {
            match offset.saturating_add(i as u64) {
                0 => st.select = byte,
                1 => st.subsel = byte,
                _ => {}
            }
        }
    }

    fn process_queue(
        &self,
        queue_index: u16,
        queue: &mut VirtQueue,
        mem: &GuestMemory,
    ) -> QueueOutcome {
        match queue_index {
            EVENT_QUEUE_IDX => self.0.process_eventq(queue, mem),
            STATUS_QUEUE_IDX => self.0.process_statusq(queue, mem),
            _ => QueueOutcome::default(),
        }
    }

    fn reset(&self) {
        let mut st = self.0.inner.lock().unwrap();
        st.select = VIRTIO_INPUT_CFG_UNSET;
        st.subsel = 0;
        st.pending.clear();
        st.led_state = 0;
    }
}

// ---------------------------------------------------------------------------
// WebInputQueue -> VirtIO-Input bridge
// ---------------------------------------------------------------------------

struct BridgeState {
    pressed_keys: HashSet<u16>,
    pressed_buttons: HashSet<u16>,
}

/// Translates `WebInputQueue` browser events into VirtIO-Input keyboard and absolute
/// tablet frames, maintaining pressed-key/button state for clean focus-loss release.
pub struct WebToVirtioBridge {
    keyboard: Arc<VirtioInput>,
    tablet: Arc<VirtioInput>,
    state: Mutex<BridgeState>,
}

impl WebToVirtioBridge {
    pub fn new(keyboard: Arc<VirtioInput>, tablet: Arc<VirtioInput>) -> Arc<Self> {
        Arc::new(Self {
            keyboard,
            tablet,
            state: Mutex::new(BridgeState {
                pressed_keys: HashSet::new(),
                pressed_buttons: HashSet::new(),
            }),
        })
    }

    /// Converts a `KmtlInputEvent` from the web display viewer into VirtIO-Input events
    /// terminated by `SYN_REPORT`.
    pub fn handle_web_event(&self, ev: KmtlInputEvent, surface_w: u32, surface_h: u32) {
        match ev.ev_type {
            KMTL_IN_EV_PTR_MOVE => {
                let (ax, ay) = q16_to_abs(ev.x_q16, ev.y_q16, surface_w, surface_h);
                self.tablet.push_events(&[
                    VirtioInputEvent::abs(ABS_X, ax),
                    VirtioInputEvent::abs(ABS_Y, ay),
                    VirtioInputEvent::syn_report(),
                ]);
            }
            KMTL_IN_EV_BTN_DOWN | KMTL_IN_EV_BTN_UP => {
                let Some(btn) = web_button_to_linux_btn(ev.code) else {
                    return;
                };
                let down = ev.ev_type == KMTL_IN_EV_BTN_DOWN;
                {
                    let mut st = self.state.lock().unwrap();
                    if down {
                        st.pressed_buttons.insert(btn);
                    } else {
                        st.pressed_buttons.remove(&btn);
                    }
                }
                let (ax, ay) = q16_to_abs(ev.x_q16, ev.y_q16, surface_w, surface_h);
                self.tablet.push_events(&[
                    VirtioInputEvent::abs(ABS_X, ax),
                    VirtioInputEvent::abs(ABS_Y, ay),
                    VirtioInputEvent::key(btn, u32::from(down)),
                    VirtioInputEvent::syn_report(),
                ]);
            }
            KMTL_IN_EV_SCROLL => {
                let v_steps = scroll_q16_to_detents(-ev.dy_q16);
                let h_steps = scroll_q16_to_detents(ev.dx_q16);
                let mut batch = Vec::with_capacity(3);
                if v_steps != 0 {
                    batch.push(VirtioInputEvent::rel(REL_WHEEL, v_steps));
                }
                if h_steps != 0 {
                    batch.push(VirtioInputEvent::rel(REL_HWHEEL, h_steps));
                }
                if !batch.is_empty() {
                    batch.push(VirtioInputEvent::syn_report());
                    self.tablet.push_events(&batch);
                }
            }
            KMTL_IN_EV_KEY_DOWN | KMTL_IN_EV_KEY_UP => {
                let Some(linux_key) = kvk_to_linux_key(ev.code) else {
                    return;
                };
                let value = if ev.ev_type == KMTL_IN_EV_KEY_DOWN {
                    if (ev.flags & KMTL_INPUT_FLAG_REPEAT) != 0 {
                        2
                    } else {
                        1
                    }
                } else {
                    0
                };
                {
                    let mut st = self.state.lock().unwrap();
                    if value != 0 {
                        st.pressed_keys.insert(linux_key);
                    } else {
                        st.pressed_keys.remove(&linux_key);
                    }
                }
                self.keyboard.push_events(&[
                    VirtioInputEvent::key(linux_key, value),
                    VirtioInputEvent::syn_report(),
                ]);
            }
            KMTL_IN_EV_FOCUS if ev.code == 0 => {
                self.release_all_held();
            }
            _ => {}
        }
    }

    pub fn release_all_held(&self) {
        let (keys, buttons): (Vec<u16>, Vec<u16>) = {
            let mut st = self.state.lock().unwrap();
            let k = st.pressed_keys.drain().collect();
            let b = st.pressed_buttons.drain().collect();
            (k, b)
        };
        if !keys.is_empty() {
            let mut batch = Vec::with_capacity(keys.len() + 1);
            for k in keys {
                batch.push(VirtioInputEvent::key(k, 0));
            }
            batch.push(VirtioInputEvent::syn_report());
            self.keyboard.push_events(&batch);
        }
        if !buttons.is_empty() {
            let mut batch = Vec::with_capacity(buttons.len() + 1);
            for b in buttons {
                batch.push(VirtioInputEvent::key(b, 0));
            }
            batch.push(VirtioInputEvent::syn_report());
            self.tablet.push_events(&batch);
        }
    }
}

/// Converts Q16.16 pixel coordinates `[0..surface_w, 0..surface_h]` to `[0..=32767]`.
pub fn q16_to_abs(x_q16: i32, y_q16: i32, surface_w: u32, surface_h: u32) -> (u32, u32) {
    let denom_x = f64::from(surface_w.saturating_sub(1).max(1));
    let denom_y = f64::from(surface_h.saturating_sub(1).max(1));
    let x_px = (f64::from(x_q16) / 65536.0).clamp(0.0, denom_x);
    let y_px = (f64::from(y_q16) / 65536.0).clamp(0.0, denom_y);
    let ax = ((x_px / denom_x) * f64::from(ABS_AXIS_MAX)).round() as u32;
    let ay = ((y_px / denom_y) * f64::from(ABS_AXIS_MAX)).round() as u32;
    (ax.min(ABS_AXIS_MAX), ay.min(ABS_AXIS_MAX))
}

fn scroll_q16_to_detents(delta_q16: i32) -> i32 {
    if delta_q16 == 0 {
        return 0;
    }
    let px = f64::from(delta_q16) / 65536.0;
    // Standard browser wheel notch is ~100-120px; preserve sign for fine deltas.
    let steps = (px / 60.0).round() as i32;
    let clamped = if steps == 0 {
        if px > 0.0 {
            1
        } else {
            -1
        }
    } else {
        steps
    };
    clamped.clamp(-127, 127)
}
