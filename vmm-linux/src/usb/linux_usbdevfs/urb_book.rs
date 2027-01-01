//! Pointer-keyed asynchronous Linux `usbdevfs` URB bookkeeping with UAF-free
//! cancel/reap discipline and zero-copy completion buffering.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::{HashMap, VecDeque};
use std::ptr::NonNull;
use std::time::{Duration, Instant};

use super::super::device::{SetupPacket, UsbEndpointKind, UsbTransferResult};

pub(crate) const USBDEVFS_URB_TYPE_INTERRUPT: u8 = 1;
pub(crate) const USBDEVFS_URB_TYPE_CONTROL: u8 = 2;
pub(crate) const USBDEVFS_URB_TYPE_BULK: u8 = 3;

#[repr(C)]
pub(crate) struct UsbdevfsUrb {
    pub typ: u8,
    pub endpoint: u8,
    pub status: libc::c_int,
    pub flags: libc::c_uint,
    pub buffer: *mut libc::c_void,
    pub buffer_length: libc::c_int,
    pub actual_length: libc::c_int,
    pub start_frame: libc::c_int,
    pub stream_id_or_number_of_packets: libc::c_uint,
    pub error_count: libc::c_int,
    pub signr: libc::c_uint,
    pub usercontext: *mut libc::c_void,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<UsbdevfsUrb>() == 56);

/// Holds kernel-submitted URB and data buffer allocations behind raw pointers so
/// moving this struct inside a `HashMap` never retags `Box` references while the
/// kernel owns the pointers. Allocations are reclaimed only after the kernel returns
/// the URB via reap or after the `usbdevfs` FD is closed.
struct InFlightUrb {
    ep_addr: u8,
    td_token: u64,
    is_control: bool,
    is_in: bool,
    requested_len: usize,
    cancelled: bool,
    urb: NonNull<UsbdevfsUrb>,
    buf: Option<NonNull<[u8]>>,
}

impl InFlightUrb {
    fn take_buf(&mut self) -> Option<Box<[u8]>> {
        self.buf
            .take()
            .map(|ptr| unsafe { Box::from_raw(ptr.as_ptr()) })
    }
}

impl Drop for InFlightUrb {
    fn drop(&mut self) {
        unsafe {
            drop(Box::from_raw(self.urb.as_ptr()));
            if let Some(buf) = self.buf.take() {
                drop(Box::from_raw(buf.as_ptr()));
            }
        }
    }
}

// SAFETY: Raw pointers inside `InFlightUrb` are uniquely owned by this entry and point to
// heap allocations whose ownership is synchronized with kernel reap / FD close. Shared
// (`&self`) methods on `AsyncUrbBook` never dereference `urb` or `buf`, so `Sync` is sound
// as required by `UsbDevice: Send + Sync`.
unsafe impl Send for InFlightUrb {}
unsafe impl Sync for InFlightUrb {}

struct ReapedCompletion {
    td_token: u64,
    result: UsbTransferResult,
    buf: Box<[u8]>,
    data_off: usize,
    data_len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReapStatus {
    Ok,
    Disconnected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SubmitOutcome {
    Result(UsbTransferResult),
    Disconnected,
    Unreapable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiscardOutcome {
    Reaped,
    Disconnected,
    Unreapable,
}

pub(crate) trait UrbSyscalls {
    fn submit_urb(&mut self, urb: *mut UsbdevfsUrb) -> Result<(), i32>;
    fn discard_urb(&mut self, urb: *mut UsbdevfsUrb) -> Result<(), i32>;
    /// Non-blocking reap: returns `Ok(None)` on `EAGAIN`, `Err(errno)` on real errors.
    fn reap_urb_ndelay(&mut self) -> Result<Option<*mut UsbdevfsUrb>, i32>;
    fn wait_reap_ready(&mut self, timeout_ms: i32) -> Result<bool, i32>;
}

#[inline]
pub(crate) fn is_disconnect_errno(errno: i32) -> bool {
    matches!(errno, libc::ENODEV | libc::ESHUTDOWN | libc::EBADF)
}

pub(crate) fn map_completed_urb_status(
    status: libc::c_int,
    actual: libc::c_int,
    requested_len: usize,
) -> UsbTransferResult {
    if status == 0 && actual >= 0 {
        return UsbTransferResult::Completed((actual as usize).min(requested_len));
    }
    let errno = if status < 0 { -status } else { libc::EIO };
    match errno {
        libc::EPIPE => UsbTransferResult::Stall,
        libc::EOVERFLOW => UsbTransferResult::Babble,
        // Never map completed transfer timeouts (ETIMEDOUT) to Nak.
        _ => UsbTransferResult::Error,
    }
}

pub(crate) fn map_submit_or_ctrl_errno(errno: i32) -> UsbTransferResult {
    match errno {
        libc::EPIPE => UsbTransferResult::Stall,
        libc::EOVERFLOW => UsbTransferResult::Babble,
        _ => UsbTransferResult::Error,
    }
}

/// Pointer-keyed asynchronous URB tracker with per-endpoint completion buffering.
///
/// The book never closes the underlying `usbdevfs` FD itself; instead `discard_matching`
/// returns [`DiscardOutcome::Unreapable`] and `reap_all_ready` returns
/// [`ReapStatus::Disconnected`] so the owning device closes the FD first and then calls
/// [`AsyncUrbBook::drop_all_after_fd_close`].
pub(crate) struct AsyncUrbBook {
    in_flight: HashMap<usize, InFlightUrb>,
    active_by_ep: HashMap<u8, (usize, u64)>,
    completions: HashMap<u8, VecDeque<ReapedCompletion>>,
}

impl AsyncUrbBook {
    pub(crate) fn new() -> Self {
        Self {
            in_flight: HashMap::new(),
            active_by_ep: HashMap::new(),
            completions: HashMap::new(),
        }
    }

    pub(crate) fn has_completion(&self, ep_addr: u8) -> bool {
        self.completions
            .get(&ep_addr)
            .is_some_and(|q| !q.is_empty())
    }

    #[cfg(test)]
    pub(crate) fn has_in_flight(&self) -> bool {
        !self.in_flight.is_empty()
    }

    /// Drops all tracked in-flight URB allocations. Caller MUST have already closed
    /// the `usbdevfs` FD so the kernel has synchronously detached every URB.
    pub(crate) fn drop_all_after_fd_close(&mut self) {
        self.in_flight.clear();
        self.active_by_ep.clear();
        self.completions.clear();
    }

    fn handle_reaped_ptr(&mut self, reaped_ptr: *mut UsbdevfsUrb) {
        let key = reaped_ptr as usize;
        let Some(mut pending) = self.in_flight.remove(&key) else {
            debug_assert!(
                false,
                "usbdevfs returned unknown URB pointer {reaped_ptr:p}"
            );
            return;
        };
        if let Some(&(active_key, _)) = self.active_by_ep.get(&pending.ep_addr) {
            if active_key == key {
                self.active_by_ep.remove(&pending.ep_addr);
            }
        }
        if pending.cancelled {
            // Kernel returned ownership of this cancelled URB; drop `pending` now.
            return;
        }
        let (status, actual) = unsafe {
            let urb = pending.urb.as_ref();
            (urb.status, urb.actual_length)
        };
        let result = map_completed_urb_status(status, actual, pending.requested_len);
        let data_off = if pending.is_control { 8 } else { 0 };
        let (buf, data_len) = if pending.is_in {
            if let UsbTransferResult::Completed(actual_len) = result {
                let buf = pending.take_buf().unwrap_or_default();
                let avail = buf.len().saturating_sub(data_off);
                let n = actual_len.min(avail);
                (buf, n)
            } else {
                (Box::from([]), 0)
            }
        } else {
            (Box::from([]), 0)
        };
        self.completions
            .entry(pending.ep_addr)
            .or_default()
            .push_back(ReapedCompletion {
                td_token: pending.td_token,
                result,
                buf,
                data_off,
                data_len,
            });
    }

    pub(crate) fn reap_all_ready(&mut self, sys: &mut impl UrbSyscalls) -> ReapStatus {
        loop {
            match sys.reap_urb_ndelay() {
                Ok(Some(ptr)) if !ptr.is_null() => self.handle_reaped_ptr(ptr),
                Ok(_) => return ReapStatus::Ok,
                Err(errno) if is_disconnect_errno(errno) => return ReapStatus::Disconnected,
                Err(_) => return ReapStatus::Ok,
            }
        }
    }

    fn take_matching_completion(
        &mut self,
        ep_addr: u8,
        td_token: u64,
        is_in: bool,
        dst: &mut [u8],
    ) -> Option<UsbTransferResult> {
        let q = self.completions.get_mut(&ep_addr)?;
        while let Some(comp) = q.pop_front() {
            if comp.td_token != td_token {
                // Drop obsolete completion from a previous cancelled/replaced TD.
                continue;
            }
            if is_in {
                if let UsbTransferResult::Completed(actual) = comp.result {
                    let n = actual.min(dst.len()).min(comp.data_len);
                    dst[..n].copy_from_slice(&comp.buf[comp.data_off..comp.data_off + n]);
                    return Some(UsbTransferResult::Completed(n));
                }
            }
            return Some(comp.result);
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_or_poll(
        &mut self,
        sys: &mut impl UrbSyscalls,
        td_token: u64,
        ep_addr: u8,
        urb_type: u8,
        is_control: bool,
        is_in: bool,
        requested_len: usize,
        buffer_length: libc::c_int,
        build_buf: impl FnOnce(&[u8]) -> Box<[u8]>,
        dst: &mut [u8],
    ) -> SubmitOutcome {
        debug_assert!(td_token != 0, "async URB td_token must be non-zero");

        if self.reap_all_ready(sys) == ReapStatus::Disconnected {
            return SubmitOutcome::Disconnected;
        }
        if let Some(res) = self.take_matching_completion(ep_addr, td_token, is_in, dst) {
            return SubmitOutcome::Result(res);
        }
        if let Some(&(_, active_tok)) = self.active_by_ep.get(&ep_addr) {
            if active_tok == td_token {
                return SubmitOutcome::Result(UsbTransferResult::Nak);
            }
            match self.discard_matching(sys, Some(ep_addr)) {
                DiscardOutcome::Reaped => {}
                DiscardOutcome::Disconnected => return SubmitOutcome::Disconnected,
                DiscardOutcome::Unreapable => return SubmitOutcome::Unreapable,
            }
        }

        let buf = build_buf(dst);
        let buf_raw = Box::into_raw(buf);
        let buf_data_ptr = buf_raw.cast::<u8>().cast::<libc::c_void>();
        let urb_raw = Box::into_raw(Box::new(UsbdevfsUrb {
            typ: urb_type,
            endpoint: ep_addr,
            status: 0,
            flags: 0,
            buffer: buf_data_ptr,
            buffer_length,
            actual_length: 0,
            start_frame: 0,
            stream_id_or_number_of_packets: 0,
            error_count: 0,
            signr: 0,
            usercontext: std::ptr::null_mut(),
        }));

        if let Err(errno) = sys.submit_urb(urb_raw) {
            unsafe {
                drop(Box::from_raw(urb_raw));
                drop(Box::from_raw(buf_raw));
            }
            if is_disconnect_errno(errno) {
                return SubmitOutcome::Disconnected;
            }
            return SubmitOutcome::Result(map_submit_or_ctrl_errno(errno));
        }

        let key = urb_raw as usize;
        self.in_flight.insert(
            key,
            InFlightUrb {
                ep_addr,
                td_token,
                is_control,
                is_in,
                requested_len,
                cancelled: false,
                urb: NonNull::new(urb_raw).expect("Box::into_raw is non-null"),
                buf: NonNull::new(buf_raw),
            },
        );
        self.active_by_ep.insert(ep_addr, (key, td_token));

        if self.reap_all_ready(sys) == ReapStatus::Disconnected {
            return SubmitOutcome::Disconnected;
        }
        if let Some(res) = self.take_matching_completion(ep_addr, td_token, is_in, dst) {
            return SubmitOutcome::Result(res);
        }
        SubmitOutcome::Result(UsbTransferResult::Nak)
    }

    pub(crate) fn submit_or_reap_control(
        &mut self,
        sys: &mut impl UrbSyscalls,
        td_token: u64,
        setup: &SetupPacket,
        data: &mut [u8],
    ) -> SubmitOutcome {
        let transfer_len = data.len().min(setup.w_length as usize);
        let is_in = setup.is_in();
        let buffer_length = (8 + transfer_len) as libc::c_int;
        let build_buf = |payload: &[u8]| {
            let mut buf = vec![0u8; 8 + transfer_len].into_boxed_slice();
            buf[0] = setup.bm_request_type;
            buf[1] = setup.b_request;
            buf[2..4].copy_from_slice(&setup.w_value.to_le_bytes());
            buf[4..6].copy_from_slice(&setup.w_index.to_le_bytes());
            buf[6..8].copy_from_slice(&(transfer_len as u16).to_le_bytes());
            if !is_in && !payload.is_empty() {
                buf[8..8 + payload.len()].copy_from_slice(payload);
            }
            buf
        };
        self.submit_or_poll(
            sys,
            td_token,
            0,
            USBDEVFS_URB_TYPE_CONTROL,
            true,
            is_in,
            transfer_len,
            buffer_length,
            build_buf,
            &mut data[..transfer_len],
        )
    }

    pub(crate) fn submit_or_reap_data(
        &mut self,
        sys: &mut impl UrbSyscalls,
        td_token: u64,
        ep_addr: u8,
        kind: UsbEndpointKind,
        data: &mut [u8],
    ) -> SubmitOutcome {
        let Ok(buffer_length) = libc::c_int::try_from(data.len()) else {
            return SubmitOutcome::Result(UsbTransferResult::Error);
        };
        let is_in = (ep_addr & 0x80) != 0;
        let urb_type = match kind {
            UsbEndpointKind::Bulk => USBDEVFS_URB_TYPE_BULK,
            UsbEndpointKind::Interrupt => USBDEVFS_URB_TYPE_INTERRUPT,
        };
        let requested_len = data.len();
        let build_buf = |payload: &[u8]| {
            let mut buf = vec![0u8; requested_len.max(1)].into_boxed_slice();
            if !is_in && !payload.is_empty() {
                buf[..payload.len()].copy_from_slice(payload);
            }
            buf
        };
        self.submit_or_poll(
            sys,
            td_token,
            ep_addr,
            urb_type,
            false,
            is_in,
            requested_len,
            buffer_length,
            build_buf,
            data,
        )
    }

    /// Cancels every targeted URB, then synchronously reaps every exact URB pointer before
    /// dropping its allocations. Non-targeted endpoints' completions are preserved in
    /// `self.completions`. Returns [`DiscardOutcome::Unreapable`] if the device disconnected
    /// or any targeted URB could not be reaped within the bounded wait, signalling the caller
    /// to close the `usbdevfs` FD before calling [`AsyncUrbBook::drop_all_after_fd_close`].
    pub(crate) fn discard_matching(
        &mut self,
        sys: &mut impl UrbSyscalls,
        ep_filter: Option<u8>,
    ) -> DiscardOutcome {
        if let Some(ep) = ep_filter {
            self.completions.remove(&ep);
            self.active_by_ep.remove(&ep);
        } else {
            self.completions.clear();
            self.active_by_ep.clear();
        }

        let target_keys: Vec<usize> = self
            .in_flight
            .iter()
            .filter(|(_, p)| ep_filter.is_none_or(|ep| p.ep_addr == ep))
            .map(|(&k, _)| k)
            .collect();
        if target_keys.is_empty() {
            return DiscardOutcome::Reaped;
        }

        let mut disconnected = false;
        for &key in &target_keys {
            if let Some(pending) = self.in_flight.get_mut(&key) {
                pending.cancelled = true;
            }
            if let Err(errno) = sys.discard_urb(key as *mut UsbdevfsUrb) {
                if is_disconnect_errno(errno) {
                    disconnected = true;
                }
            }
        }

        let deadline = Instant::now() + Duration::from_secs(2);
        const MAX_WAIT_ITERS: usize = 200;
        for _ in 0..MAX_WAIT_ITERS {
            let mut reap_err = false;
            loop {
                match sys.reap_urb_ndelay() {
                    Ok(Some(ptr)) if !ptr.is_null() => self.handle_reaped_ptr(ptr),
                    Ok(_) => break,
                    Err(errno) => {
                        if is_disconnect_errno(errno) {
                            disconnected = true;
                        }
                        reap_err = true;
                        break;
                    }
                }
            }
            if disconnected {
                return DiscardOutcome::Disconnected;
            }
            if !target_keys.iter().any(|k| self.in_flight.contains_key(k)) {
                return DiscardOutcome::Reaped;
            }
            if reap_err || Instant::now() >= deadline {
                break;
            }
            let remaining_ms = deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .clamp(1, 100) as i32;
            if sys.wait_reap_ready(remaining_ms).is_err() {
                break;
            }
        }

        if target_keys.iter().any(|k| self.in_flight.contains_key(k)) {
            if disconnected {
                DiscardOutcome::Disconnected
            } else {
                DiscardOutcome::Unreapable
            }
        } else {
            DiscardOutcome::Reaped
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockUrbSyscalls {
        submitted: Vec<usize>,
        discarded: Vec<usize>,
        reap_queue: VecDeque<Result<Option<usize>, i32>>,
        disconnect_on_discard: bool,
        disconnect_on_submit: bool,
    }

    impl MockUrbSyscalls {
        fn new() -> Self {
            Self {
                submitted: Vec::new(),
                discarded: Vec::new(),
                reap_queue: VecDeque::new(),
                disconnect_on_discard: false,
                disconnect_on_submit: false,
            }
        }
    }

    impl UrbSyscalls for MockUrbSyscalls {
        fn submit_urb(&mut self, urb: *mut UsbdevfsUrb) -> Result<(), i32> {
            if self.disconnect_on_submit {
                return Err(libc::ENODEV);
            }
            self.submitted.push(urb as usize);
            Ok(())
        }

        fn discard_urb(&mut self, urb: *mut UsbdevfsUrb) -> Result<(), i32> {
            let ptr = urb as usize;
            self.discarded.push(ptr);
            if self.disconnect_on_discard {
                return Err(libc::ENODEV);
            }
            Ok(())
        }

        fn reap_urb_ndelay(&mut self) -> Result<Option<*mut UsbdevfsUrb>, i32> {
            match self.reap_queue.pop_front() {
                Some(Ok(Some(p))) => Ok(Some(p as *mut UsbdevfsUrb)),
                Some(Ok(None)) | None => Ok(None),
                Some(Err(e)) => Err(e),
            }
        }

        fn wait_reap_ready(&mut self, _timeout_ms: i32) -> Result<bool, i32> {
            Ok(!self.reap_queue.is_empty())
        }
    }

    #[test]
    fn pointer_keyed_urb_cancel_waits_for_exact_reap_and_preserves_other_endpoints() {
        let mut book = AsyncUrbBook::new();
        let mut sys = MockUrbSyscalls::new();

        let mut buf1 = [0u8; 8];
        let mut buf2 = [0u8; 8];
        assert_eq!(
            book.submit_or_reap_data(&mut sys, 10, 0x81, UsbEndpointKind::Interrupt, &mut buf1),
            SubmitOutcome::Result(UsbTransferResult::Nak)
        );
        assert_eq!(
            book.submit_or_reap_data(&mut sys, 20, 0x82, UsbEndpointKind::Interrupt, &mut buf2),
            SubmitOutcome::Result(UsbTransferResult::Nak)
        );
        assert_eq!(book.in_flight.len(), 2);
        let urb1_ptr = sys.submitted[0];
        let urb2_ptr = sys.submitted[1];

        {
            let p2 = book.in_flight.get_mut(&urb2_ptr).unwrap();
            unsafe {
                let slice = p2.buf.unwrap().as_mut();
                slice[0..4].copy_from_slice(b"HID2");
                let urb = p2.urb.as_mut();
                urb.status = 0;
                urb.actual_length = 4;
            }
        }

        // Matches real LinuxUrbFd::reap_urb_ndelay contract (EAGAIN -> Ok(None)).
        sys.reap_queue.push_back(Ok(None));
        sys.reap_queue.push_back(Ok(Some(urb2_ptr)));
        sys.reap_queue.push_back(Ok(None));
        sys.reap_queue.push_back(Ok(Some(urb1_ptr)));

        assert_eq!(
            book.discard_matching(&mut sys, Some(0x81)),
            DiscardOutcome::Reaped
        );

        assert_eq!(sys.discarded, vec![urb1_ptr]);
        assert!(book.in_flight.is_empty());

        assert!(book.has_completion(0x82));
        assert!(!book.has_completion(0x81));
        assert_eq!(
            book.submit_or_reap_data(&mut sys, 20, 0x82, UsbEndpointKind::Interrupt, &mut buf2),
            SubmitOutcome::Result(UsbTransferResult::Completed(4))
        );
        assert_eq!(&buf2[..4], b"HID2");
    }

    #[test]
    fn disconnect_signals_unreapable_and_disconnected_without_freeing_prematurely() {
        let mut book = AsyncUrbBook::new();
        let mut sys = MockUrbSyscalls::new();

        let setup = SetupPacket {
            bm_request_type: 0x80,
            b_request: 0x06,
            w_value: 0x0100,
            w_index: 0,
            w_length: 18,
        };
        let mut data = [0u8; 18];
        assert_eq!(
            book.submit_or_reap_control(&mut sys, 1, &setup, &mut data),
            SubmitOutcome::Result(UsbTransferResult::Nak)
        );
        assert!(book.has_in_flight());

        // Device unplugged (ENODEV): discard_matching returns Disconnected without freeing
        // allocations until caller closes the FD and calls drop_all_after_fd_close().
        sys.disconnect_on_discard = true;
        sys.reap_queue.push_back(Err(libc::ENODEV));
        assert_eq!(
            book.discard_matching(&mut sys, None),
            DiscardOutcome::Disconnected
        );
        assert!(book.has_in_flight());
        book.drop_all_after_fd_close();
        assert!(!book.has_in_flight());

        // Reap ENODEV transitions directly to Disconnected.
        sys.reap_queue.push_back(Err(libc::ENODEV));
        assert_eq!(book.reap_all_ready(&mut sys), ReapStatus::Disconnected);

        // Submit ENODEV frees rejected URB immediately and returns Disconnected.
        sys.disconnect_on_submit = true;
        assert_eq!(
            book.submit_or_reap_control(&mut sys, 2, &setup, &mut data),
            SubmitOutcome::Disconnected
        );
        assert!(!book.has_in_flight());
    }

    #[test]
    fn control_transfer_supports_large_descriptors_and_respects_w_length() {
        let mut book = AsyncUrbBook::new();
        let mut sys = MockUrbSyscalls::new();

        // > 4096 bytes must succeed via async SUBMITURB (no artificial PAGE_SIZE cap).
        let setup_large = SetupPacket {
            bm_request_type: 0x80,
            b_request: 0x06,
            w_value: 0x0200,
            w_index: 0,
            w_length: 6000,
        };
        let mut large_buf = vec![0u8; 6000];
        assert_eq!(
            book.submit_or_reap_control(&mut sys, 1, &setup_large, &mut large_buf),
            SubmitOutcome::Result(UsbTransferResult::Nak)
        );
        let urb_ptr = sys.submitted[0];
        {
            let entry = book.in_flight.get(&urb_ptr).unwrap();
            unsafe {
                let urb = entry.urb.as_ref();
                assert_eq!(urb.buffer_length, 6008);
                let setup_bytes = entry.buf.unwrap().as_ref();
                assert_eq!(u16::from_le_bytes([setup_bytes[6], setup_bytes[7]]), 6000);
            }
        }
        book.drop_all_after_fd_close();

        // When data.len() > setup.w_length, wLength and buffer_length honor setup.w_length.
        let setup_short = SetupPacket {
            bm_request_type: 0x80,
            b_request: 0x06,
            w_value: 0x0100,
            w_index: 0,
            w_length: 8,
        };
        let mut oversized = [0u8; 64];
        assert_eq!(
            book.submit_or_reap_control(&mut sys, 2, &setup_short, &mut oversized),
            SubmitOutcome::Result(UsbTransferResult::Nak)
        );
        let urb2_ptr = sys.submitted[1];
        {
            let entry = book.in_flight.get(&urb2_ptr).unwrap();
            unsafe {
                let urb = entry.urb.as_ref();
                assert_eq!(urb.buffer_length, 16);
                let setup_bytes = entry.buf.unwrap().as_ref();
                assert_eq!(u16::from_le_bytes([setup_bytes[6], setup_bytes[7]]), 8);
            }
        }
        book.drop_all_after_fd_close();
    }

    #[test]
    fn control_timeout_maps_to_error_never_nak() {
        assert_eq!(
            map_completed_urb_status(-libc::ETIMEDOUT, 0, 64),
            UsbTransferResult::Error
        );
        assert_eq!(
            map_completed_urb_status(-libc::EPIPE, 0, 64),
            UsbTransferResult::Stall
        );
        assert_eq!(
            map_completed_urb_status(-libc::EOVERFLOW, 0, 64),
            UsbTransferResult::Babble
        );
        assert_eq!(
            map_submit_or_ctrl_errno(libc::ETIMEDOUT),
            UsbTransferResult::Error
        );
    }
}
