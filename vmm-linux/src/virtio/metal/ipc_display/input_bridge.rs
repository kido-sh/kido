//! Resize debouncer and `VirtioInput` + `WebInputQueue` bridge for out-of-process display sinks.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kido_display_ipc::{
    monotonic_time_ns, DisplayInputPayload, KDSP_INPUT_FLAG_PRECISE, KDSP_INPUT_FLAG_RELATIVE,
    KDSP_INPUT_FLAG_REPEAT, KDSP_INPUT_FOCUS, KDSP_INPUT_GESTURE_PINCH, KDSP_INPUT_GESTURE_SWIPE,
    KDSP_INPUT_KEY, KDSP_INPUT_POINTER_ABS, KDSP_INPUT_POINTER_BTN, KDSP_INPUT_POINTER_REL,
    KDSP_INPUT_SCROLL,
};

use crate::virtio::input::keymap::{linux_btn_to_web_btn, linux_key_to_kvk};
use crate::virtio::input::{
    q16_to_abs, VirtioInput, VirtioInputEvent, ABS_X, ABS_Y, REL_HWHEEL, REL_WHEEL, REL_X, REL_Y,
};
use crate::virtio::metal::display::DisplayMode;
use crate::web_display::{
    KmtlInputEvent, WebInputQueue, KMTL_INPUT_FLAG_PRECISE, KMTL_INPUT_FLAG_REPEAT,
    KMTL_INPUT_FLAG_SYNTHETIC, KMTL_IN_EV_BTN_DOWN, KMTL_IN_EV_BTN_UP, KMTL_IN_EV_FOCUS,
    KMTL_IN_EV_KEY_DOWN, KMTL_IN_EV_KEY_UP, KMTL_IN_EV_PTR_MOVE, KMTL_IN_EV_SCROLL,
};

/// Coalesces rapid window resize requests before invoking the resize callback.
#[derive(Debug)]
pub struct ResizeDebouncer {
    interval: Duration,
    pending: Option<(DisplayMode, Instant)>,
    last_applied: Option<DisplayMode>,
}

impl ResizeDebouncer {
    pub fn new(interval: Duration) -> Self {
        Self {
            interval,
            pending: None,
            last_applied: None,
        }
    }

    pub fn record(&mut self, mode: DisplayMode, now: Instant) {
        if self.last_applied == Some(mode) {
            self.pending = None;
            return;
        }
        self.pending = Some((mode, now));
    }

    pub fn poll_ready(&mut self, now: Instant) -> Option<DisplayMode> {
        let (mode, recorded_at) = self.pending?;
        if now.saturating_duration_since(recorded_at) >= self.interval {
            self.pending = None;
            self.last_applied = Some(mode);
            Some(mode)
        } else {
            None
        }
    }

    pub fn time_until_ready(&self, now: Instant) -> Option<Duration> {
        let (_, recorded_at) = self.pending?;
        let elapsed = now.saturating_duration_since(recorded_at);
        Some(self.interval.saturating_sub(elapsed))
    }
}

/// Optional callback invoked when a debounced dynamic resize request settles.
pub type ResizeCallback = Arc<dyn Fn(DisplayMode) + Send + Sync>;

/// Optional callback invoked for trackpad pinch/swipe gesture deltas.
pub type GestureCallback = Arc<dyn Fn(DisplayInputPayload) + Send + Sync>;

struct InputBridgeState {
    pressed_keys: HashSet<u16>,
    /// Tracks held Linux `BTN_*` code -> whether pressed while pointer-locked (relative mouse).
    pressed_buttons: HashMap<u16, bool>,
    scroll_rem_x: i32,
    scroll_rem_y: i32,
    rel_rem_x: i32,
    rel_rem_y: i32,
}

/// Bridges incoming `kido-wl-sink` Linux evdev / Wayland input events into
/// `VirtioInput` (keyboard, absolute tablet, relative mouse) and `WebInputQueue`
/// (translating evdev codes into macOS `kVK_*` / KMTL button indices).
pub struct IpcInputBridge {
    keyboard: Option<Arc<VirtioInput>>,
    tablet: Option<Arc<VirtioInput>>,
    mouse: Option<Arc<VirtioInput>>,
    kmtl_queue: Arc<WebInputQueue>,
    gesture_cb: Mutex<Option<GestureCallback>>,
    state: Mutex<InputBridgeState>,
}

impl IpcInputBridge {
    pub fn new(
        keyboard: Option<Arc<VirtioInput>>,
        tablet: Option<Arc<VirtioInput>>,
        mouse: Option<Arc<VirtioInput>>,
        kmtl_queue: Arc<WebInputQueue>,
    ) -> Arc<Self> {
        Arc::new(Self {
            keyboard,
            tablet,
            mouse,
            kmtl_queue,
            gesture_cb: Mutex::new(None),
            state: Mutex::new(InputBridgeState {
                pressed_keys: HashSet::new(),
                pressed_buttons: HashMap::new(),
                scroll_rem_x: 0,
                scroll_rem_y: 0,
                rel_rem_x: 0,
                rel_rem_y: 0,
            }),
        })
    }

    #[allow(dead_code)]
    pub fn set_gesture_callback(&self, cb: GestureCallback) {
        *self.gesture_cb.lock().unwrap() = Some(cb);
    }

    pub fn dispatch(&self, ev: DisplayInputPayload, surface_w: u32, surface_h: u32) {
        match ev.kind {
            KDSP_INPUT_KEY => {
                let val = if ev.value == 0 {
                    0u32
                } else if (ev.flags & KDSP_INPUT_FLAG_REPEAT) != 0 || ev.value >= 2 {
                    2u32
                } else {
                    1u32
                };
                {
                    let mut st = self.state.lock().unwrap();
                    if val != 0 {
                        st.pressed_keys.insert(ev.code);
                    } else {
                        st.pressed_keys.remove(&ev.code);
                    }
                }
                if let Some(ref kbd) = self.keyboard {
                    kbd.push_events(&[
                        VirtioInputEvent::key(ev.code, val),
                        VirtioInputEvent::syn_report(),
                    ]);
                }
                if let Some(kvk) = linux_key_to_kvk(ev.code) {
                    self.kmtl_queue.push(KmtlInputEvent {
                        timestamp_ns: ev.timestamp_ns,
                        ev_type: if val == 0 {
                            KMTL_IN_EV_KEY_UP
                        } else {
                            KMTL_IN_EV_KEY_DOWN
                        },
                        code: kvk,
                        flags: ev.modifiers
                            | if val == 2 {
                                KMTL_INPUT_FLAG_REPEAT
                            } else {
                                0
                            },
                        x_q16: 0,
                        y_q16: 0,
                        dx_q16: 0,
                        dy_q16: 0,
                    });
                }
            }
            KDSP_INPUT_POINTER_ABS => {
                let (ax, ay) = q16_to_abs(ev.x_q16, ev.y_q16, surface_w, surface_h);
                if let Some(ref tab) = self.tablet {
                    tab.push_events(&[
                        VirtioInputEvent::abs(ABS_X, ax),
                        VirtioInputEvent::abs(ABS_Y, ay),
                        VirtioInputEvent::syn_report(),
                    ]);
                }
                self.kmtl_queue.push(KmtlInputEvent {
                    timestamp_ns: ev.timestamp_ns,
                    ev_type: KMTL_IN_EV_PTR_MOVE,
                    code: 0,
                    flags: ev.modifiers,
                    x_q16: ev.x_q16,
                    y_q16: ev.y_q16,
                    dx_q16: ev.dx_q16,
                    dy_q16: ev.dy_q16,
                });
            }
            KDSP_INPUT_POINTER_REL => {
                // Accumulate fractional Q16.16 relative deltas with truncation toward zero
                // so negative micro-motions never experience arithmetic-shift up-left drift.
                const ONE_Q16: i32 = 65536;
                let (dx, dy) = {
                    let mut st = self.state.lock().unwrap();
                    let acc_x = st.rel_rem_x.saturating_add(ev.dx_q16);
                    let acc_y = st.rel_rem_y.saturating_add(ev.dy_q16);
                    let ix = (acc_x / ONE_Q16).clamp(-32767, 32767);
                    let iy = (acc_y / ONE_Q16).clamp(-32767, 32767);
                    st.rel_rem_x = acc_x - ix * ONE_Q16;
                    st.rel_rem_y = acc_y - iy * ONE_Q16;
                    (ix, iy)
                };
                if let Some(ref mouse) = self.mouse {
                    let mut batch = Vec::with_capacity(3);
                    if dx != 0 {
                        batch.push(VirtioInputEvent::rel(REL_X, dx));
                    }
                    if dy != 0 {
                        batch.push(VirtioInputEvent::rel(REL_Y, dy));
                    }
                    if !batch.is_empty() {
                        batch.push(VirtioInputEvent::syn_report());
                        mouse.push_events(&batch);
                    }
                }
                self.kmtl_queue.push(KmtlInputEvent {
                    timestamp_ns: ev.timestamp_ns,
                    ev_type: KMTL_IN_EV_PTR_MOVE,
                    code: 1,
                    flags: ev.modifiers,
                    x_q16: ev.x_q16,
                    y_q16: ev.y_q16,
                    dx_q16: ev.dx_q16,
                    dy_q16: ev.dy_q16,
                });
            }
            KDSP_INPUT_POINTER_BTN => {
                let down = ev.value != 0;
                let want_rel = (ev.flags & KDSP_INPUT_FLAG_RELATIVE) != 0;
                let route_rel = {
                    let mut st = self.state.lock().unwrap();
                    if down {
                        let use_rel = want_rel && self.mouse.is_some();
                        st.pressed_buttons.insert(ev.code, use_rel);
                        use_rel
                    } else {
                        st.pressed_buttons
                            .remove(&ev.code)
                            .unwrap_or(want_rel && self.mouse.is_some())
                    }
                };
                if route_rel {
                    if let Some(ref mouse) = self.mouse {
                        mouse.push_events(&[
                            VirtioInputEvent::key(ev.code, u32::from(down)),
                            VirtioInputEvent::syn_report(),
                        ]);
                    }
                } else if let Some(ref tab) = self.tablet {
                    let (ax, ay) = q16_to_abs(ev.x_q16, ev.y_q16, surface_w, surface_h);
                    tab.push_events(&[
                        VirtioInputEvent::abs(ABS_X, ax),
                        VirtioInputEvent::abs(ABS_Y, ay),
                        VirtioInputEvent::key(ev.code, u32::from(down)),
                        VirtioInputEvent::syn_report(),
                    ]);
                } else if let Some(ref mouse) = self.mouse {
                    mouse.push_events(&[
                        VirtioInputEvent::key(ev.code, u32::from(down)),
                        VirtioInputEvent::syn_report(),
                    ]);
                }
                if let Some(web_btn) = linux_btn_to_web_btn(ev.code) {
                    self.kmtl_queue.push(KmtlInputEvent {
                        timestamp_ns: ev.timestamp_ns,
                        ev_type: if down {
                            KMTL_IN_EV_BTN_DOWN
                        } else {
                            KMTL_IN_EV_BTN_UP
                        },
                        code: web_btn,
                        flags: ev.modifiers,
                        x_q16: ev.x_q16,
                        y_q16: ev.y_q16,
                        dx_q16: 0,
                        dy_q16: 0,
                    });
                }
            }
            KDSP_INPUT_SCROLL => {
                const STEP_Q16: i32 = 15 * 65536;
                let (h_steps, v_steps) = {
                    let mut st = self.state.lock().unwrap();
                    let acc_x = st.scroll_rem_x.saturating_add(ev.dx_q16);
                    let acc_y = st.scroll_rem_y.saturating_add(-ev.dy_q16);
                    let hs = (acc_x / STEP_Q16).clamp(-127, 127);
                    let vs = (acc_y / STEP_Q16).clamp(-127, 127);
                    st.scroll_rem_x = acc_x - hs * STEP_Q16;
                    st.scroll_rem_y = acc_y - vs * STEP_Q16;
                    (hs, vs)
                };
                if (h_steps != 0 || v_steps != 0)
                    && (self.tablet.is_some() || self.mouse.is_some())
                {
                    let mut batch = Vec::with_capacity(3);
                    if v_steps != 0 {
                        batch.push(VirtioInputEvent::rel(REL_WHEEL, v_steps));
                    }
                    if h_steps != 0 {
                        batch.push(VirtioInputEvent::rel(REL_HWHEEL, h_steps));
                    }
                    batch.push(VirtioInputEvent::syn_report());
                    let use_mouse = (ev.flags & KDSP_INPUT_FLAG_RELATIVE) != 0 && self.mouse.is_some();
                    if use_mouse {
                        if let Some(ref mouse) = self.mouse {
                            mouse.push_events(&batch);
                        }
                    } else if let Some(ref tab) = self.tablet {
                        tab.push_events(&batch);
                    } else if let Some(ref mouse) = self.mouse {
                        mouse.push_events(&batch);
                    }
                }
                self.kmtl_queue.push(KmtlInputEvent {
                    timestamp_ns: ev.timestamp_ns,
                    ev_type: KMTL_IN_EV_SCROLL,
                    code: 0,
                    flags: ev.modifiers
                        | if (ev.flags & KDSP_INPUT_FLAG_PRECISE) != 0 {
                            KMTL_INPUT_FLAG_PRECISE
                        } else {
                            0
                        },
                    x_q16: ev.x_q16,
                    y_q16: ev.y_q16,
                    dx_q16: ev.dx_q16,
                    dy_q16: ev.dy_q16,
                });
            }
            KDSP_INPUT_GESTURE_PINCH | KDSP_INPUT_GESTURE_SWIPE => {
                if let Some(cb) = self.gesture_cb.lock().unwrap().clone() {
                    cb(ev);
                }
            }
            KDSP_INPUT_FOCUS => {
                if ev.value == 0 {
                    self.release_all_held();
                }
                self.kmtl_queue.push(KmtlInputEvent {
                    timestamp_ns: ev.timestamp_ns,
                    ev_type: KMTL_IN_EV_FOCUS,
                    code: u16::from(ev.value != 0),
                    flags: ev.modifiers,
                    x_q16: 0,
                    y_q16: 0,
                    dx_q16: 0,
                    dy_q16: 0,
                });
            }
            _ => {}
        }
    }

    /// Synthesizes neutral key-up / button-up events on both `VirtioInput` and `WebInputQueue`
    /// for all held inputs on focus loss, disconnect, snapshot quiesce, or restore.
    pub fn release_all_held(&self) {
        let (keys, buttons): (Vec<u16>, Vec<(u16, bool)>) = {
            let mut st = self.state.lock().unwrap();
            st.scroll_rem_x = 0;
            st.scroll_rem_y = 0;
            st.rel_rem_x = 0;
            st.rel_rem_y = 0;
            (
                st.pressed_keys.drain().collect(),
                st.pressed_buttons.drain().collect(),
            )
        };
        let now_ns = monotonic_time_ns();
        let had_any = !keys.is_empty() || !buttons.is_empty();

        if !keys.is_empty() {
            if let Some(ref kbd) = self.keyboard {
                let mut batch = Vec::with_capacity(keys.len() + 1);
                for &k in &keys {
                    batch.push(VirtioInputEvent::key(k, 0));
                }
                batch.push(VirtioInputEvent::syn_report());
                kbd.push_events(&batch);
            }
            for k in keys {
                if let Some(kvk) = linux_key_to_kvk(k) {
                    self.kmtl_queue.push(KmtlInputEvent {
                        timestamp_ns: now_ns,
                        ev_type: KMTL_IN_EV_KEY_UP,
                        code: kvk,
                        flags: KMTL_INPUT_FLAG_SYNTHETIC,
                        x_q16: 0,
                        y_q16: 0,
                        dx_q16: 0,
                        dy_q16: 0,
                    });
                }
            }
        }
        if !buttons.is_empty() {
            let mut tab_batch = Vec::new();
            let mut mouse_batch = Vec::new();
            for &(b, rel) in &buttons {
                if rel && self.mouse.is_some() {
                    mouse_batch.push(VirtioInputEvent::key(b, 0));
                } else if self.tablet.is_some() {
                    tab_batch.push(VirtioInputEvent::key(b, 0));
                } else if self.mouse.is_some() {
                    mouse_batch.push(VirtioInputEvent::key(b, 0));
                }
            }
            if !tab_batch.is_empty() {
                tab_batch.push(VirtioInputEvent::syn_report());
                if let Some(ref tab) = self.tablet {
                    tab.push_events(&tab_batch);
                }
            }
            if !mouse_batch.is_empty() {
                mouse_batch.push(VirtioInputEvent::syn_report());
                if let Some(ref mouse) = self.mouse {
                    mouse.push_events(&mouse_batch);
                }
            }
            for (b, _) in buttons {
                if let Some(web_btn) = linux_btn_to_web_btn(b) {
                    self.kmtl_queue.push(KmtlInputEvent {
                        timestamp_ns: now_ns,
                        ev_type: KMTL_IN_EV_BTN_UP,
                        code: web_btn,
                        flags: KMTL_INPUT_FLAG_SYNTHETIC,
                        x_q16: 0,
                        y_q16: 0,
                        dx_q16: 0,
                        dy_q16: 0,
                    });
                }
            }
        }
        if had_any {
            self.kmtl_queue.push(KmtlInputEvent {
                timestamp_ns: now_ns,
                ev_type: KMTL_IN_EV_FOCUS,
                code: 0,
                flags: KMTL_INPUT_FLAG_SYNTHETIC,
                x_q16: 0,
                y_q16: 0,
                dx_q16: 0,
                dy_q16: 0,
            });
        }
    }
}
