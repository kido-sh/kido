use std::collections::{HashMap, VecDeque};
use std::io::BufReader;
use std::net::Shutdown;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rand_core::{OsRng, RngCore};

use crate::proto::{
    self, ChannelReader, ChannelWriter, DeadlineStream, FRAME_CLOSE_STDIN, FRAME_EXIT,
    FRAME_RESIZE, FRAME_RESPONSE, FRAME_SIGNAL, FRAME_STDIN, Request, Response,
};
use crate::transport::AgentStream;

pub const SESSION_RING_CAPACITY: usize = 256 * 1024;
pub const MAX_RESUMABLE_SESSIONS: usize = 128;
pub const DEFAULT_DETACH_TIMEOUT: Duration = Duration::from_secs(60);
pub const MAX_DETACH_TIMEOUT: Duration = Duration::from_secs(3600);
pub const REPLAY_CHUNK_BYTES: usize = 32 << 10;
pub const MAX_SESSION_ID_LEN: usize = 64;
const FINISH_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_SIGNAL: u8 = 31;
const HELPER_STACK_BYTES: usize = 256 * 1024;

pub fn generate_session_id() -> String {
    let mut raw = [0u8; 16];
    OsRng.fill_bytes(&mut raw);
    let mut out = String::with_capacity(5 + 32);
    out.push_str("sess_");
    for b in raw {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn validate_session_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > MAX_SESSION_ID_LEN {
        return Err(format!(
            "invalid session_id length {} (must be 1..={MAX_SESSION_ID_LEN})",
            id.len()
        ));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(format!("invalid session_id {id:?}"));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OutputRun {
    start_seq: u64,
    len: usize,
    frame_type: u8,
}

impl OutputRun {
    fn end_seq(&self) -> u64 {
        self.start_seq + self.len as u64
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RingSlice {
    pub frame_type: u8,
    pub start_seq: u64,
    pub end_seq: u64,
    pub data: Vec<u8>,
}

/// Bounded circular output ring buffer (default 256 KiB) with monotonic `seq` byte offset
/// tracking across `FRAME_STDOUT` and `FRAME_STDERR`.
pub struct OutputRingBuffer {
    buf: Vec<u8>,
    base_seq: u64,
    next_seq: u64,
    runs: VecDeque<OutputRun>,
}

impl OutputRingBuffer {
    #[must_use]
    pub fn with_default_capacity() -> Self {
        Self::new(SESSION_RING_CAPACITY)
    }

    #[must_use]
    pub fn new(capacity: usize) -> Self {
        assert!(capacity > 0, "ring buffer capacity must be non-zero");
        Self {
            buf: vec![0u8; capacity],
            base_seq: 0,
            next_seq: 0,
            runs: VecDeque::new(),
        }
    }

    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    #[must_use]
    pub fn base_seq(&self) -> u64 {
        self.base_seq
    }

    #[must_use]
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn buffered_len(&self) -> usize {
        (self.next_seq - self.base_seq) as usize
    }

    fn write_circular(&mut self, start_seq: u64, data: &[u8]) {
        let cap = self.buf.len();
        let pos = (start_seq % cap as u64) as usize;
        let first = (cap - pos).min(data.len());
        self.buf[pos..pos + first].copy_from_slice(&data[..first]);
        let rem = data.len() - first;
        if rem > 0 {
            self.buf[..rem].copy_from_slice(&data[first..]);
        }
    }

    fn read_circular(&self, start_seq: u64, len: usize) -> Vec<u8> {
        let cap = self.buf.len();
        let mut out = vec![0u8; len];
        let pos = (start_seq % cap as u64) as usize;
        let first = (cap - pos).min(len);
        out[..first].copy_from_slice(&self.buf[pos..pos + first]);
        let rem = len - first;
        if rem > 0 {
            out[first..].copy_from_slice(&self.buf[..rem]);
        }
        out
    }

    pub fn push(&mut self, frame_type: u8, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let cap = self.buf.len();
        let start = self.next_seq;
        let len = data.len();

        if len >= cap {
            let keep = &data[len - cap..];
            let keep_start = start + (len - cap) as u64;
            self.write_circular(keep_start, keep);
            self.runs.clear();
            self.runs.push_back(OutputRun {
                start_seq: keep_start,
                len: cap,
                frame_type,
            });
            self.base_seq = keep_start;
            self.next_seq = start + len as u64;
            return;
        }

        self.write_circular(start, data);
        if let Some(back) = self.runs.back_mut()
            && back.frame_type == frame_type
            && back.end_seq() == start
        {
            back.len += len;
        } else {
            self.runs.push_back(OutputRun {
                start_seq: start,
                len,
                frame_type,
            });
        }
        self.next_seq = start + len as u64;

        let span = self.next_seq - self.base_seq;
        if span > cap as u64 {
            let new_base = self.next_seq - cap as u64;
            while let Some(front) = self.runs.front_mut() {
                let end = front.end_seq();
                if end <= new_base {
                    self.runs.pop_front();
                } else if front.start_seq < new_base {
                    let trim = (new_base - front.start_seq) as usize;
                    front.start_seq = new_base;
                    front.len -= trim;
                    break;
                } else {
                    break;
                }
            }
            self.base_seq = new_base;
        }
    }

    /// Reads the next contiguous same-stream chunk starting at `max(from_seq, base_seq)` up to
    /// `max_bytes`. Returns `None` when caught up to `next_seq`.
    #[must_use]
    pub fn read_next_chunk(&self, from_seq: u64, max_bytes: usize) -> Option<RingSlice> {
        let eff_start = from_seq.max(self.base_seq);
        if eff_start >= self.next_seq || max_bytes == 0 {
            return None;
        }
        for run in &self.runs {
            let run_end = run.end_seq();
            if run_end <= eff_start {
                continue;
            }
            let slice_start = eff_start.max(run.start_seq);
            let avail = (run_end - slice_start) as usize;
            let take = avail.min(max_bytes);
            let data = self.read_circular(slice_start, take);
            return Some(RingSlice {
                frame_type: run.frame_type,
                start_seq: slice_start,
                end_seq: slice_start + take as u64,
                data,
            });
        }
        None
    }
}

struct ManagedSessionInner {
    ring: OutputRingBuffer,
    pumps_remaining: usize,
    exit_status: Option<i32>,
    exit_delivered: bool,
    attachment_epoch: u64,
    attached_stream: Option<Arc<AgentStream>>,
    detached_at: Option<Instant>,
    closed: bool,
}

struct ProcControl {
    ptmx: Option<Arc<OwnedFd>>,
    stop_w: Option<OwnedFd>,
    stdin_tx: Option<SyncSender<Vec<u8>>>,
    exited: bool,
}

#[derive(Debug, Clone)]
pub struct AttachTicket {
    pub epoch: u64,
    pub start_seq: u64,
    pub base_seq: u64,
    pub truncated: bool,
    pub exited: bool,
    pub exit_status: Option<i32>,
}

enum DeliveryAction {
    Data(RingSlice),
    Exit(i32),
    Superseded,
}

pub struct ManagedSession {
    pub id: String,
    pub pid: i32,
    pub tty: bool,
    detach_timeout: Duration,
    inner: Mutex<ManagedSessionInner>,
    cvar: Condvar,
    proc_mu: Mutex<ProcControl>,
    exit_cvar: Condvar,
}

impl ManagedSession {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        pid: i32,
        tty: bool,
        pumps_count: usize,
        ptmx: Option<Arc<OwnedFd>>,
        stop_w: OwnedFd,
        stdin_tx: SyncSender<Vec<u8>>,
        detach_timeout: Duration,
    ) -> Self {
        Self {
            id,
            pid,
            tty,
            detach_timeout,
            inner: Mutex::new(ManagedSessionInner {
                ring: OutputRingBuffer::with_default_capacity(),
                pumps_remaining: pumps_count,
                exit_status: None,
                exit_delivered: false,
                attachment_epoch: 0,
                attached_stream: None,
                detached_at: Some(Instant::now()),
                closed: false,
            }),
            cvar: Condvar::new(),
            proc_mu: Mutex::new(ProcControl {
                ptmx,
                stop_w: Some(stop_w),
                stdin_tx: Some(stdin_tx),
                exited: false,
            }),
            exit_cvar: Condvar::new(),
        }
    }

    pub fn push_output(&self, frame_type: u8, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.ring.push(frame_type, data);
        self.cvar.notify_all();
    }

    pub fn pump_done(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.pumps_remaining = g.pumps_remaining.saturating_sub(1);
        self.cvar.notify_all();
    }

    pub fn wait_pumps_timeout(&self, timeout: Duration) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let deadline = Instant::now() + timeout;
        while g.pumps_remaining > 0 {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (guard, res) = self
                .cvar
                .wait_timeout(g, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            g = guard;
            if res.timed_out() && g.pumps_remaining > 0 {
                return false;
            }
        }
        true
    }

    pub fn mark_exited(&self, status: i32) {
        {
            let mut p = self.proc_mu.lock().unwrap_or_else(|e| e.into_inner());
            p.exited = true;
            self.exit_cvar.notify_all();
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.exit_status = Some(status);
        self.cvar.notify_all();
    }

    pub fn wait_exit_timeout(&self, timeout: Duration) -> bool {
        let mut p = self.proc_mu.lock().unwrap_or_else(|e| e.into_inner());
        if p.exited {
            return true;
        }
        let Some(deadline) = Instant::now().checked_add(timeout) else {
            while !p.exited {
                p = self.exit_cvar.wait(p).unwrap_or_else(|e| e.into_inner());
            }
            return true;
        };
        while !p.exited {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (guard, res) = self
                .exit_cvar
                .wait_timeout(p, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            p = guard;
            if p.exited {
                return true;
            }
            if res.timed_out() {
                return false;
            }
        }
        true
    }

    /// Waits until either the session's `FRAME_EXIT` has been delivered to an attached host
    /// connection, or the session stays detached past `detach_timeout`.
    pub fn wait_until_exit_delivered_or_expired(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if g.exit_delivered || g.closed {
                return;
            }
            if let Some(detached_at) = g.detached_at {
                let elapsed = detached_at.elapsed();
                if elapsed >= self.detach_timeout {
                    g.closed = true;
                    self.cvar.notify_all();
                    return;
                }
                let rem = self.detach_timeout - elapsed;
                let (guard, _) = self
                    .cvar
                    .wait_timeout(g, rem)
                    .unwrap_or_else(|e| e.into_inner());
                g = guard;
            } else {
                g = self.cvar.wait(g).unwrap_or_else(|e| e.into_inner());
            }
        }
    }

    /// Watches detach expiration while the child process is still alive; returns `true` if the
    /// session stayed detached past `detach_timeout` before process exit.
    pub fn wait_detach_expired_or_process_exited(&self) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if g.exit_status.is_some() || g.closed {
                return false;
            }
            if let Some(detached_at) = g.detached_at {
                let elapsed = detached_at.elapsed();
                if elapsed >= self.detach_timeout {
                    return true;
                }
                let rem = self.detach_timeout - elapsed;
                let (guard, _) = self
                    .cvar
                    .wait_timeout(g, rem)
                    .unwrap_or_else(|e| e.into_inner());
                g = guard;
            } else {
                g = self.cvar.wait(g).unwrap_or_else(|e| e.into_inner());
            }
        }
    }

    pub fn attach(
        &self,
        stream: Arc<AgentStream>,
        last_acked_seq: u64,
    ) -> Result<AttachTicket, String> {
        let (ticket, prev_stream) = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.closed {
                return Err(format!("session {:?} is already closed", self.id));
            }
            let current_seq = g.ring.next_seq();
            if last_acked_seq > current_seq {
                return Err(format!(
                    "session {:?}: last_acked_seq {last_acked_seq} exceeds current seq {current_seq}",
                    self.id
                ));
            }
            let base_seq = g.ring.base_seq();
            let truncated = last_acked_seq < base_seq;
            let start_seq = last_acked_seq.max(base_seq);
            g.attachment_epoch = g.attachment_epoch.wrapping_add(1);
            let epoch = g.attachment_epoch;
            let prev = g.attached_stream.replace(stream);
            g.detached_at = None;
            self.cvar.notify_all();
            (
                AttachTicket {
                    epoch,
                    start_seq,
                    base_seq,
                    truncated,
                    exited: g.exit_status.is_some(),
                    exit_status: g.exit_status,
                },
                prev,
            )
        };
        if let Some(old) = prev_stream {
            let _ = old.shutdown(Shutdown::Both);
        }
        Ok(ticket)
    }

    pub fn detach(&self, epoch: u64) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.attachment_epoch == epoch {
            g.attached_stream = None;
            if !g.closed {
                g.detached_at = Some(Instant::now());
            }
            self.cvar.notify_all();
        }
    }

    /// Shuts down the currently attached transport (fencing source Node A during cutover)
    /// while leaving the running child process and its 256 KiB output ring buffer intact.
    pub fn fence_attachment(&self) {
        let prev = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.closed {
                return;
            }
            g.attachment_epoch = g.attachment_epoch.wrapping_add(1);
            let prev = g.attached_stream.take();
            g.detached_at = Some(Instant::now());
            self.cvar.notify_all();
            prev
        };
        if let Some(old) = prev {
            let _ = old.shutdown(Shutdown::Both);
        }
    }

    fn next_delivery(&self, epoch: u64, cursor_seq: u64) -> DeliveryAction {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if g.attachment_epoch != epoch || g.closed {
                return DeliveryAction::Superseded;
            }
            if let Some(chunk) = g.ring.read_next_chunk(cursor_seq, REPLAY_CHUNK_BYTES) {
                return DeliveryAction::Data(chunk);
            }
            if let Some(status) = g.exit_status
                && g.pumps_remaining == 0
            {
                return DeliveryAction::Exit(status);
            }
            g = self.cvar.wait(g).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn mark_exit_delivered(&self, epoch: u64) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.attachment_epoch == epoch {
            g.exit_delivered = true;
            g.closed = true;
            g.attached_stream = None;
            self.cvar.notify_all();
        }
    }

    pub fn send_stdin(&self, data: Vec<u8>) {
        let tx = {
            let p = self.proc_mu.lock().unwrap_or_else(|e| e.into_inner());
            p.stdin_tx.clone()
        };
        if let Some(tx) = tx {
            let _ = tx.send(data);
        }
    }

    pub fn close_stdin(&self) {
        let mut p = self.proc_mu.lock().unwrap_or_else(|e| e.into_inner());
        p.stdin_tx = None;
    }

    pub fn signal(&self, sig: libc::c_int) {
        let p = self.proc_mu.lock().unwrap_or_else(|e| e.into_inner());
        if p.exited {
            return;
        }
        if let Some(ref ptmx) = p.ptmx {
            let mut pgrp: libc::c_int = 0;
            let rc = unsafe { libc::ioctl(ptmx.as_raw_fd(), libc::TIOCGPGRP as _, &mut pgrp) };
            if rc == 0 && pgrp > 0 && unsafe { libc::kill(-pgrp, sig) } == 0 {
                return;
            }
        }
        if unsafe { libc::kill(-self.pid, sig) } != 0 {
            unsafe {
                libc::kill(self.pid, sig);
            }
        }
    }

    pub fn kill_group(&self, sig: libc::c_int) {
        let p = self.proc_mu.lock().unwrap_or_else(|e| e.into_inner());
        if p.exited {
            return;
        }
        let mut fg_pgrp: libc::c_int = 0;
        if let Some(ref ptmx) = p.ptmx {
            let rc = unsafe { libc::ioctl(ptmx.as_raw_fd(), libc::TIOCGPGRP as _, &mut fg_pgrp) };
            if rc == 0 && fg_pgrp > 0 {
                unsafe {
                    libc::kill(-fg_pgrp, sig);
                }
            }
        }
        if fg_pgrp != self.pid && unsafe { libc::kill(-self.pid, sig) } != 0 {
            unsafe {
                libc::kill(self.pid, sig);
            }
        }
    }

    pub fn resize(&self, rows: u16, cols: u16) {
        if rows == 0 || cols == 0 {
            return;
        }
        let p = self.proc_mu.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref ptmx) = p.ptmx {
            let ws = libc::winsize {
                ws_row: rows,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            unsafe {
                libc::ioctl(ptmx.as_raw_fd(), libc::TIOCSWINSZ as _, &ws);
            }
        }
    }

    pub fn stop_io(&self) {
        let mut p = self.proc_mu.lock().unwrap_or_else(|e| e.into_inner());
        p.stop_w.take();
    }

    pub fn clear_ptmx(&self) {
        let mut p = self.proc_mu.lock().unwrap_or_else(|e| e.into_inner());
        p.ptmx = None;
    }

    pub fn mark_closed(&self) {
        let prev = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.closed = true;
            let prev = g.attached_stream.take();
            self.cvar.notify_all();
            prev
        };
        if let Some(old) = prev {
            let _ = old.shutdown(Shutdown::Both);
        }
    }
}

#[derive(Default)]
pub struct SessionRegistry {
    sessions: Mutex<HashMap<String, Arc<ManagedSession>>>,
}

impl SessionRegistry {
    pub fn register(&self, sess: Arc<ManagedSession>) -> Result<(), String> {
        let mut g = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if g.contains_key(&sess.id) {
            return Err(format!("session_id {:?} already exists", sess.id));
        }
        if g.len() >= MAX_RESUMABLE_SESSIONS {
            return Err(format!(
                "too many resumable sessions (limit {MAX_RESUMABLE_SESSIONS})"
            ));
        }
        g.insert(sess.id.clone(), sess);
        Ok(())
    }

    #[must_use]
    pub fn get(&self, id: &str) -> Option<Arc<ManagedSession>> {
        let g = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        g.get(id).cloned()
    }

    pub fn remove(&self, id: &str) {
        let mut g = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        g.remove(id);
    }

    /// Fences all active transport attachments across every resumable session (used by
    /// `OP_MIGRATE_REKEY` on the destination node) and returns the sorted list of surviving IDs.
    pub fn fence_all_attachments(&self) -> Vec<String> {
        let sessions: Vec<Arc<ManagedSession>> = {
            let g = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            g.values().cloned().collect()
        };
        let mut ids = Vec::with_capacity(sessions.len());
        for s in sessions {
            s.fence_attachment();
            ids.push(s.id.clone());
        }
        ids.sort_unstable();
        ids
    }
}

/// Streams replay + live output and bidirectional stdin/signal/resize frames for an attached
/// `ManagedSession` until either `FRAME_EXIT` is delivered, a newer attachment supersedes this
/// connection, or this transport disconnects (leaving the session alive for re-attach).
pub fn serve_attached_session(
    sess: Arc<ManagedSession>,
    stream: Arc<AgentStream>,
    mut cw: ChannelWriter<DeadlineStream>,
    mut cr: ChannelReader<BufReader<DeadlineStream>>,
    ticket: AttachTicket,
    initial_resp: Response,
) {
    if cw.write_message(FRAME_RESPONSE, &initial_resp).is_err() {
        sess.detach(ticket.epoch);
        let _ = stream.shutdown(Shutdown::Both);
        return;
    }

    let epoch = ticket.epoch;
    let sess_in = Arc::clone(&sess);
    let stream_in = Arc::clone(&stream);
    let input_handle = thread::Builder::new()
        .stack_size(HELPER_STACK_BYTES)
        .spawn(move || {
            loop {
                match cr.read_frame() {
                    Ok((FRAME_STDIN, payload)) => {
                        if !payload.is_empty() {
                            sess_in.send_stdin(payload);
                        }
                    }
                    Ok((FRAME_CLOSE_STDIN, _)) => {
                        sess_in.close_stdin();
                    }
                    Ok((FRAME_SIGNAL, payload)) => {
                        if payload.len() == 1 && (1..=MAX_SIGNAL).contains(&payload[0]) {
                            let sig = payload[0] as libc::c_int;
                            if sig == libc::SIGKILL {
                                sess_in.kill_group(sig);
                            } else {
                                sess_in.signal(sig);
                            }
                        }
                    }
                    Ok((FRAME_RESIZE, payload)) => {
                        if let Some((rows, cols)) = proto::parse_resize(&payload) {
                            sess_in.resize(rows, cols);
                        }
                    }
                    Ok((other, _)) => {
                        crate::log_line(&format!(
                            "session {} pid {}: ignoring frame type {other}",
                            sess_in.id, sess_in.pid
                        ));
                    }
                    Err(_) => {
                        // Transport disconnected: detach cleanly WITHOUT killing or SIGHUPing
                        // the child process so a destination node can re-attach zero-drop.
                        sess_in.detach(epoch);
                        let _ = stream_in.shutdown(Shutdown::Both);
                        return;
                    }
                }
            }
        });

    let mut cursor_seq = ticket.start_seq;
    loop {
        match sess.next_delivery(epoch, cursor_seq) {
            DeliveryAction::Data(chunk) => {
                if cw.write_frame(chunk.frame_type, &chunk.data).is_err() {
                    sess.detach(epoch);
                    let _ = stream.shutdown(Shutdown::Both);
                    break;
                }
                cursor_seq = chunk.end_seq;
            }
            DeliveryAction::Exit(status) => {
                cw.writer_mut()
                    .set_deadline(Some(Instant::now() + FINISH_TIMEOUT));
                if cw
                    .write_frame(FRAME_EXIT, &proto::exit_payload(status))
                    .is_ok()
                {
                    sess.mark_exit_delivered(epoch);
                } else {
                    sess.detach(epoch);
                }
                let _ = stream.shutdown(Shutdown::Both);
                break;
            }
            DeliveryAction::Superseded => {
                let _ = stream.shutdown(Shutdown::Both);
                break;
            }
        }
    }

    if let Ok(h) = input_handle {
        let _ = h.join();
    }
}

/// Handles `OP_SESSION_ATTACH`: looks up `req.session_id`, re-attaches at `req.last_acked_seq`,
/// replays all buffered bytes without dropping a single character, and seamlessly resumes live I/O.
pub fn handle_session_attach(
    registry: &SessionRegistry,
    stream: Arc<AgentStream>,
    mut cw: ChannelWriter<DeadlineStream>,
    cr: ChannelReader<BufReader<DeadlineStream>>,
    req: &Request,
    is_pq: bool,
) {
    if let Err(e) = validate_session_id(&req.session_id) {
        let _ = cw.write_message(FRAME_RESPONSE, &Response::err(e));
        return;
    }
    let Some(sess) = registry.get(&req.session_id) else {
        let _ = cw.write_message(
            FRAME_RESPONSE,
            &Response::err(format!("session {:?} not found", req.session_id)),
        );
        return;
    };
    let ticket = match sess.attach(Arc::clone(&stream), req.last_acked_seq) {
        Ok(t) => t,
        Err(e) => {
            let _ = cw.write_message(FRAME_RESPONSE, &Response::err(e));
            return;
        }
    };
    let resp = Response::ok_session_attach(
        is_pq,
        sess.pid,
        sess.id.clone(),
        ticket.start_seq,
        ticket.base_seq,
        ticket.truncated,
        ticket.exited,
        ticket.exit_status,
    );
    serve_attached_session(sess, stream, cw, cr, ticket, resp);
}

pub fn detach_timeout_from_req(req: &Request) -> Duration {
    if req.detach_timeout_ms == 0 {
        return DEFAULT_DETACH_TIMEOUT;
    }
    Duration::from_millis(req.detach_timeout_ms).clamp(Duration::from_millis(100), MAX_DETACH_TIMEOUT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{FRAME_STDERR, FRAME_STDOUT};

    #[test]
    fn ring_buffer_256k_exact_wrap_and_zero_drop_replay() {
        let mut ring = OutputRingBuffer::with_default_capacity();
        assert_eq!(ring.capacity(), 256 * 1024);

        // Interleave stdout and stderr within capacity: every byte replays identically.
        ring.push(FRAME_STDOUT, b"hello ");
        ring.push(FRAME_STDERR, b"warn:");
        ring.push(FRAME_STDOUT, b"world!");
        assert_eq!(ring.base_seq(), 0);
        assert_eq!(ring.next_seq(), 17);
        assert_eq!(ring.buffered_len(), 17);

        // Resume mid-run at seq=3 ("lo " + "warn:" + "world!").
        let mut seq = 3u64;
        let mut replayed = Vec::new();
        while let Some(chunk) = ring.read_next_chunk(seq, 1024) {
            assert_eq!(chunk.start_seq, seq);
            replayed.push((chunk.frame_type, chunk.data));
            seq = chunk.end_seq;
        }
        assert_eq!(seq, 17);
        assert_eq!(
            replayed,
            vec![
                (FRAME_STDOUT, b"lo ".to_vec()),
                (FRAME_STDERR, b"warn:".to_vec()),
                (FRAME_STDOUT, b"world!".to_vec()),
            ]
        );

        // Push 300 KiB total to wrap cleanly past 256 KiB boundary.
        let mut ring2 = OutputRingBuffer::with_default_capacity();
        let total = 300 * 1024usize;
        let pattern: Vec<u8> = (0..total).map(|i| ((i * 7 + 13) & 0xff) as u8).collect();
        for chunk in pattern.chunks(4096) {
            ring2.push(FRAME_STDOUT, chunk);
        }
        assert_eq!(ring2.next_seq(), total as u64);
        assert_eq!(ring2.base_seq(), (total - SESSION_RING_CAPACITY) as u64);
        assert_eq!(ring2.buffered_len(), SESSION_RING_CAPACITY);

        // Requesting seq before base_seq replays the exact last 256 KiB cleanly.
        let mut cur = 0u64;
        let mut got = Vec::new();
        while let Some(c) = ring2.read_next_chunk(cur, REPLAY_CHUNK_BYTES) {
            got.extend_from_slice(&c.data);
            cur = c.end_seq;
        }
        assert_eq!(cur, total as u64);
        assert_eq!(got.len(), SESSION_RING_CAPACITY);
        assert_eq!(got, &pattern[total - SESSION_RING_CAPACITY..]);

        // Requesting exact last_acked_seq inside the wrapped tail drops ZERO bytes.
        let resume_at = (total - 10_000) as u64;
        let mut cur2 = resume_at;
        let mut tail = Vec::new();
        while let Some(c) = ring2.read_next_chunk(cur2, 1024) {
            tail.extend_from_slice(&c.data);
            cur2 = c.end_seq;
        }
        assert_eq!(cur2, total as u64);
        assert_eq!(tail, &pattern[total - 10_000..]);
    }

    #[test]
    fn ring_buffer_handles_single_oversized_write_and_mixed_wrap() {
        let mut ring = OutputRingBuffer::new(16);
        ring.push(FRAME_STDOUT, b"0123456789");
        ring.push(FRAME_STDERR, b"abcdefghij"); // total 20 -> base=4, keeps "456789" + "abcdefghij"
        assert_eq!(ring.base_seq(), 4);
        assert_eq!(ring.next_seq(), 20);
        let c1 = ring.read_next_chunk(4, 64).unwrap();
        assert_eq!((c1.frame_type, c1.data.as_slice()), (FRAME_STDOUT, b"456789".as_slice()));
        let c2 = ring.read_next_chunk(c1.end_seq, 64).unwrap();
        assert_eq!((c2.frame_type, c2.data.as_slice()), (FRAME_STDERR, b"abcdefghij".as_slice()));
        assert!(ring.read_next_chunk(c2.end_seq, 64).is_none());

        // Single write >= capacity keeps exact last `capacity` bytes.
        let big: Vec<u8> = (0..40u8).collect();
        ring.push(FRAME_STDOUT, &big);
        assert_eq!(ring.next_seq(), 60);
        assert_eq!(ring.base_seq(), 44);
        let c3 = ring.read_next_chunk(44, 64).unwrap();
        assert_eq!(c3.data, &big[24..40]);
    }

    #[test]
    fn session_id_generation_and_validation() {
        let id1 = generate_session_id();
        let id2 = generate_session_id();
        assert_ne!(id1, id2);
        assert!(id1.starts_with("sess_"));
        validate_session_id(&id1).unwrap();
        assert!(validate_session_id("").is_err());
        assert!(validate_session_id("bad/slash").is_err());
        assert!(validate_session_id(&"x".repeat(MAX_SESSION_ID_LEN + 1)).is_err());
    }
}
