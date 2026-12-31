//! Dual-lane non-blocking outgoing KDSP IPC queue for `kido-wl-sink`.
//!
//! Separates critical control replies (`HELLO_ACK`, `FRAME_RELEASE`, `QUIESCE_ACK`,
//! `OUTPUT_INFO`, `RESIZE_REQUEST`) from input traffic so control packets are never
//! evicted under backpressure. Coalesces consecutive pointer motion packets and preserves
//! discrete key/button release and focus transitions; saturating the control lane or
//! release reserve returns an explicit error so the sink disconnects cleanly instead of
//! leaking VMM staging slots or leaving stuck keys.

use std::collections::VecDeque;
use std::io;
use std::os::unix::io::RawFd;
use std::time::Instant;

use kido_display_ipc::{
    send_kdsp_packet_nonblock, DisplayInputPayload, DisplayIpcHeader, KDSP_INPUT_FOCUS,
    KDSP_INPUT_KEY, KDSP_INPUT_POINTER_ABS, KDSP_INPUT_POINTER_BTN, KDSP_INPUT_POINTER_REL,
    KDSP_MSG_INPUT_EVENT,
};

const MAX_CONTROL_PACKETS: usize = 512;
const MAX_INPUT_PACKETS: usize = 256;
const INPUT_MOTION_HIGH_WATER: usize = 192;
const RELEASE_HEADROOM_CAP: usize = 384;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputClass {
    Motion(u16),
    DiscretePressOrScroll,
    DiscreteReleaseOrFocus,
}

#[derive(Debug, Clone)]
struct QueuedPacket {
    hdr: DisplayIpcHeader,
    payload: Vec<u8>,
    input_class: Option<InputClass>,
}

#[derive(Debug, Default)]
pub struct IpcTxQueue {
    control: VecDeque<QueuedPacket>,
    input: VecDeque<QueuedPacket>,
    dropped_motion: u64,
}

impl IpcTxQueue {
    pub fn has_pending(&self) -> bool {
        !self.control.is_empty() || !self.input.is_empty()
    }

    pub fn len(&self) -> usize {
        self.control.len() + self.input.len()
    }

    pub fn control_len(&self) -> usize {
        self.control.len()
    }

    pub fn is_empty(&self) -> bool {
        self.control.is_empty() && self.input.is_empty()
    }

    pub fn dropped_motion(&self) -> u64 {
        self.dropped_motion
    }

    /// Enqueues a KDSP packet into the control or input lane and attempts a non-blocking flush.
    /// Returns `Err` on fatal control/release saturation or socket error.
    pub fn enqueue_and_try_flush(
        &mut self,
        ipc_fd: RawFd,
        hdr: DisplayIpcHeader,
        payload: Vec<u8>,
    ) -> Result<(), String> {
        self.enqueue(hdr, payload)?;
        let _ = self.flush_nonblock(ipc_fd)?;
        Ok(())
    }

    /// Enqueues a packet without blocking.
    /// Control packets (`FRAME_RELEASE`, `QUIESCE_ACK`, `HELLO_ACK`, etc.) are never evicted;
    /// hitting `MAX_CONTROL_PACKETS` returns an explicit saturation error.
    pub fn enqueue(&mut self, hdr: DisplayIpcHeader, payload: Vec<u8>) -> Result<(), String> {
        if hdr.msg_type != KDSP_MSG_INPUT_EVENT {
            if self.control.len() >= MAX_CONTROL_PACKETS {
                return Err(
                    "IPC control TX lane saturated; disconnecting unresponsive peer".to_string(),
                );
            }
            self.control.push_back(QueuedPacket {
                hdr,
                payload,
                input_class: None,
            });
            return Ok(());
        }

        let class = classify_input(&payload);
        if let InputClass::Motion(motion_kind) = class {
            if let Some(back) = self.input.back_mut() {
                if back.input_class == Some(InputClass::Motion(motion_kind))
                    && back.hdr.vm_id == hdr.vm_id
                    && back.hdr.generation == hdr.generation
                {
                    if motion_kind == KDSP_INPUT_POINTER_REL {
                        if let (Ok(mut prev), Ok(next)) = (
                            DisplayInputPayload::decode(&back.payload),
                            DisplayInputPayload::decode(&payload),
                        ) {
                            prev.timestamp_ns = next.timestamp_ns;
                            prev.modifiers = next.modifiers;
                            prev.dx_q16 = prev.dx_q16.saturating_add(next.dx_q16);
                            prev.dy_q16 = prev.dy_q16.saturating_add(next.dy_q16);
                            back.payload = prev.encode().to_vec();
                            return Ok(());
                        }
                    } else {
                        back.payload = payload;
                        return Ok(());
                    }
                }
            }
            if self.input.len() >= INPUT_MOTION_HIGH_WATER {
                self.dropped_motion = self.dropped_motion.saturating_add(1);
                return Ok(());
            }
            self.input.push_back(QueuedPacket {
                hdr,
                payload,
                input_class: Some(class),
            });
            return Ok(());
        }

        // Discrete input: evict queued motion first if at soft capacity.
        if self.input.len() >= MAX_INPUT_PACKETS {
            if let Some(pos) = self
                .input
                .iter()
                .position(|p| matches!(p.input_class, Some(InputClass::Motion(_))))
            {
                self.input.remove(pos);
                self.dropped_motion = self.dropped_motion.saturating_add(1);
            }
        }

        match class {
            InputClass::DiscretePressOrScroll => {
                if self.input.len() >= MAX_INPUT_PACKETS {
                    self.dropped_motion = self.dropped_motion.saturating_add(1);
                    return Ok(());
                }
            }
            InputClass::DiscreteReleaseOrFocus => {
                // Never silently drop KEY_UP / BTN_UP / FOCUS transitions: use dedicated release
                // headroom and disconnect cleanly if even the hard release cap is exceeded.
                if self.input.len() >= RELEASE_HEADROOM_CAP {
                    return Err(
                        "IPC input release reserve saturated; disconnecting peer".to_string(),
                    );
                }
            }
            InputClass::Motion(_) => unreachable!(),
        }

        self.input.push_back(QueuedPacket {
            hdr,
            payload,
            input_class: Some(class),
        });
        Ok(())
    }

    /// Drains queued packets using `MSG_DONTWAIT`, prioritizing the control lane strictly
    /// ahead of input events. Returns `Ok(true)` when empty, `Ok(false)` on `WouldBlock`.
    pub fn flush_nonblock(&mut self, ipc_fd: RawFd) -> Result<bool, String> {
        while let Some(front) = self.control.front() {
            match send_kdsp_packet_nonblock(ipc_fd, &front.hdr, &front.payload, &[]) {
                Ok(true) => {
                    self.control.pop_front();
                }
                Ok(false) => return Ok(false),
                Err(e) => return Err(format!("IPC control sendmsg failed: {e}")),
            }
        }
        while let Some(front) = self.input.front() {
            match send_kdsp_packet_nonblock(ipc_fd, &front.hdr, &front.payload, &[]) {
                Ok(true) => {
                    self.input.pop_front();
                }
                Ok(false) => return Ok(false),
                Err(e) => return Err(format!("IPC input sendmsg failed: {e}")),
            }
        }
        Ok(true)
    }

    /// Drains queued packets up to `deadline` via `poll(POLLOUT)`.
    pub fn flush_bounded(&mut self, ipc_fd: RawFd, deadline: Instant) -> Result<(), String> {
        loop {
            if self.flush_nonblock(ipc_fd)? {
                return Ok(());
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err("IPC TX flush timed out waiting for peer".to_string());
            }
            let timeout_ms = rem.as_millis().clamp(1, 50) as libc::c_int;
            let mut pfd = libc::pollfd {
                fd: ipc_fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(format!("poll IPC POLLOUT failed: {err}"));
            }
            if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                return Err("IPC peer disconnected during flush".to_string());
            }
        }
    }
}

fn classify_input(payload: &[u8]) -> InputClass {
    let Ok(ev) = DisplayInputPayload::decode(payload) else {
        return InputClass::DiscretePressOrScroll;
    };
    match ev.kind {
        KDSP_INPUT_POINTER_ABS | KDSP_INPUT_POINTER_REL => InputClass::Motion(ev.kind),
        KDSP_INPUT_FOCUS => InputClass::DiscreteReleaseOrFocus,
        KDSP_INPUT_KEY | KDSP_INPUT_POINTER_BTN if ev.value == 0 => {
            InputClass::DiscreteReleaseOrFocus
        }
        _ => InputClass::DiscretePressOrScroll,
    }
}
