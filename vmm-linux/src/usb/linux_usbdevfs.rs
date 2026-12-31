//! Zero-dependency Linux `usbdevfs` (`/dev/bus/usb/BBB/DDD`) host USB passthrough backend.
//!
//! Discovers devices via `/sys/bus/usb/devices/*` (`idVendor`/`idProduct` or `bus:addr`),
//! verifies character-device identity (`O_NOFOLLOW` + `fstat` `S_ISCHR` major 189),
//! submits Control, Bulk, and Interrupt transfers asynchronously via `USBDEVFS_SUBMITURB`,
//! tracks all in-flight URBs in a pointer-keyed map until reaped (closing the FD first on
//! disconnect so kernel `usbfs` detaches every URB before freeing host buffers), detaches
//! kernel drivers (`USBDEVFS_DISCONNECT`) on claim, and reattaches them (`USBDEVFS_CONNECT`)
//! on `Drop`.

use std::collections::{HashMap, HashSet, VecDeque};

use super::device::{SetupPacket, UsbDevice, UsbEndpointKind, UsbTransferResult};
use super::UsbPassthroughSpec;

/// Linux `drivers/usb/core/devio.c` limits single control transfer payloads to 1 page (4096 B).
#[allow(dead_code)]
pub const MAX_USBDEVFS_CTRL_DATA_LEN: usize = 4096;

#[allow(dead_code)]
const USBDEVFS_URB_TYPE_INTERRUPT: u8 = 1;
#[allow(dead_code)]
const USBDEVFS_URB_TYPE_CONTROL: u8 = 2;
#[allow(dead_code)]
const USBDEVFS_URB_TYPE_BULK: u8 = 3;

#[repr(C)]
#[allow(dead_code)]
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

#[allow(dead_code)]
struct InFlightUrb {
    ep_addr: u8,
    td_token: u64,
    is_control: bool,
    is_in: bool,
    requested_len: usize,
    cancelled: bool,
    urb: Box<UsbdevfsUrb>,
    buf: Box<[u8]>,
}

// Raw pointers inside `urb` point exclusively to its own heap-allocated `buf`.
unsafe impl Send for InFlightUrb {}
unsafe impl Sync for InFlightUrb {}

#[allow(dead_code)]
struct ReapedCompletion {
    td_token: u64,
    result: UsbTransferResult,
    data: Vec<u8>,
}

#[allow(dead_code)]
trait UrbSyscalls {
    fn submit_urb(&mut self, urb: *mut UsbdevfsUrb) -> Result<(), i32>;
    fn discard_urb(&mut self, urb: *mut UsbdevfsUrb) -> Result<(), i32>;
    fn reap_urb_ndelay(&mut self) -> Result<Option<*mut UsbdevfsUrb>, i32>;
    fn wait_reap_ready(&mut self, timeout_ms: i32) -> Result<bool, i32>;
    fn close_fd_before_drop(&mut self);
}

#[allow(dead_code)]
fn map_completed_urb_status(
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

#[allow(dead_code)]
fn map_submit_or_ctrl_errno(errno: i32) -> UsbTransferResult {
    match errno {
        libc::EPIPE => UsbTransferResult::Stall,
        libc::EOVERFLOW => UsbTransferResult::Babble,
        _ => UsbTransferResult::Error,
    }
}

/// Pointer-keyed asynchronous URB tracker with per-endpoint completion buffering and
/// UAF-free synchronous discard/reap (or FD-close-first on disconnect).
#[allow(dead_code)]
struct AsyncUrbBook {
    in_flight: HashMap<usize, InFlightUrb>,
    active_by_ep: HashMap<u8, (usize, u64)>,
    completions: HashMap<u8, VecDeque<ReapedCompletion>>,
}

#[allow(dead_code)]
impl AsyncUrbBook {
    fn new() -> Self {
        Self {
            in_flight: HashMap::new(),
            active_by_ep: HashMap::new(),
            completions: HashMap::new(),
        }
    }

    fn has_completion(&self, ep_addr: u8) -> bool {
        self.completions
            .get(&ep_addr)
            .is_some_and(|q| !q.is_empty())
    }

    fn handle_reaped_ptr(&mut self, reaped_ptr: *mut UsbdevfsUrb) {
        let key = reaped_ptr as usize;
        let Some(pending) = self.in_flight.remove(&key) else {
            return;
        };
        if let Some(&(active_key, _)) = self.active_by_ep.get(&pending.ep_addr) {
            if active_key == key {
                self.active_by_ep.remove(&pending.ep_addr);
            }
        }
        if pending.cancelled {
            // Kernel has returned ownership of this cancelled URB; drop `urb` and `buf` now.
            return;
        }
        let result = map_completed_urb_status(
            pending.urb.status,
            pending.urb.actual_length,
            pending.requested_len,
        );
        let data = if pending.is_in {
            if let UsbTransferResult::Completed(actual) = result {
                let data_off = if pending.is_control { 8 } else { 0 };
                let avail = pending.buf.len().saturating_sub(data_off);
                let n = actual.min(avail);
                pending.buf[data_off..data_off + n].to_vec()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        self.completions
            .entry(pending.ep_addr)
            .or_default()
            .push_back(ReapedCompletion {
                td_token: pending.td_token,
                result,
                data,
            });
    }

    fn reap_all_ready(&mut self, sys: &mut impl UrbSyscalls) {
        loop {
            match sys.reap_urb_ndelay() {
                Ok(Some(ptr)) if !ptr.is_null() => self.handle_reaped_ptr(ptr),
                _ => break,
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
                    let n = actual.min(dst.len()).min(comp.data.len());
                    dst[..n].copy_from_slice(&comp.data[..n]);
                    return Some(UsbTransferResult::Completed(n));
                }
            }
            return Some(comp.result);
        }
        None
    }

    fn submit_or_reap_control(
        &mut self,
        sys: &mut impl UrbSyscalls,
        td_token: u64,
        setup: &SetupPacket,
        data: &mut [u8],
    ) -> UsbTransferResult {
        if data.len() > MAX_USBDEVFS_CTRL_DATA_LEN {
            return UsbTransferResult::Error;
        }
        let ep_addr = 0u8;
        let is_in = setup.is_in();
        self.reap_all_ready(sys);
        if let Some(res) = self.take_matching_completion(ep_addr, td_token, is_in, data) {
            return res;
        }
        if let Some(&(_, active_tok)) = self.active_by_ep.get(&ep_addr) {
            if active_tok == td_token {
                return UsbTransferResult::Nak;
            }
            self.discard_matching(sys, Some(ep_addr));
        }

        let mut buf = vec![0u8; 8 + data.len()].into_boxed_slice();
        buf[0] = setup.bm_request_type;
        buf[1] = setup.b_request;
        buf[2..4].copy_from_slice(&setup.w_value.to_le_bytes());
        buf[4..6].copy_from_slice(&setup.w_index.to_le_bytes());
        buf[6..8].copy_from_slice(&(data.len() as u16).to_le_bytes());
        if !is_in && !data.is_empty() {
            buf[8..8 + data.len()].copy_from_slice(data);
        }

        let buf_ptr = buf.as_mut_ptr().cast::<libc::c_void>();
        let mut urb = Box::new(UsbdevfsUrb {
            typ: USBDEVFS_URB_TYPE_CONTROL,
            endpoint: 0,
            status: 0,
            flags: 0,
            buffer: buf_ptr,
            buffer_length: (8 + data.len()) as libc::c_int,
            actual_length: 0,
            start_frame: 0,
            stream_id_or_number_of_packets: 0,
            error_count: 0,
            signr: 0,
            usercontext: std::ptr::null_mut(),
        });
        let urb_ptr: *mut UsbdevfsUrb = &mut *urb;
        if let Err(errno) = sys.submit_urb(urb_ptr) {
            return map_submit_or_ctrl_errno(errno);
        }
        let key = urb_ptr as usize;
        self.in_flight.insert(
            key,
            InFlightUrb {
                ep_addr,
                td_token,
                is_control: true,
                is_in,
                requested_len: data.len(),
                cancelled: false,
                urb,
                buf,
            },
        );
        self.active_by_ep.insert(ep_addr, (key, td_token));

        self.reap_all_ready(sys);
        if let Some(res) = self.take_matching_completion(ep_addr, td_token, is_in, data) {
            return res;
        }
        UsbTransferResult::Nak
    }

    fn submit_or_reap_data(
        &mut self,
        sys: &mut impl UrbSyscalls,
        td_token: u64,
        ep_addr: u8,
        kind: UsbEndpointKind,
        data: &mut [u8],
    ) -> UsbTransferResult {
        let is_in = (ep_addr & 0x80) != 0;
        self.reap_all_ready(sys);
        if let Some(res) = self.take_matching_completion(ep_addr, td_token, is_in, data) {
            return res;
        }
        if let Some(&(_, active_tok)) = self.active_by_ep.get(&ep_addr) {
            if active_tok == td_token {
                return UsbTransferResult::Nak;
            }
            self.discard_matching(sys, Some(ep_addr));
        }

        let mut buf = vec![0u8; data.len().max(1)].into_boxed_slice();
        if !is_in && !data.is_empty() {
            buf[..data.len()].copy_from_slice(data);
        }
        let buf_ptr = buf.as_mut_ptr().cast::<libc::c_void>();
        let urb_type = match kind {
            UsbEndpointKind::Bulk => USBDEVFS_URB_TYPE_BULK,
            UsbEndpointKind::Interrupt => USBDEVFS_URB_TYPE_INTERRUPT,
        };
        let mut urb = Box::new(UsbdevfsUrb {
            typ: urb_type,
            endpoint: ep_addr,
            status: 0,
            flags: 0,
            buffer: buf_ptr,
            buffer_length: data.len() as libc::c_int,
            actual_length: 0,
            start_frame: 0,
            stream_id_or_number_of_packets: 0,
            error_count: 0,
            signr: 0,
            usercontext: std::ptr::null_mut(),
        });
        let urb_ptr: *mut UsbdevfsUrb = &mut *urb;
        if let Err(errno) = sys.submit_urb(urb_ptr) {
            return map_submit_or_ctrl_errno(errno);
        }
        let key = urb_ptr as usize;
        self.in_flight.insert(
            key,
            InFlightUrb {
                ep_addr,
                td_token,
                is_control: false,
                is_in,
                requested_len: data.len(),
                cancelled: false,
                urb,
                buf,
            },
        );
        self.active_by_ep.insert(ep_addr, (key, td_token));

        self.reap_all_ready(sys);
        if let Some(res) = self.take_matching_completion(ep_addr, td_token, is_in, data) {
            return res;
        }
        UsbTransferResult::Nak
    }

    /// Cancels every targeted URB, then synchronously reaps every exact URB pointer before
    /// dropping its `Box<UsbdevfsUrb>` and `Box<[u8]>`. Non-targeted endpoints' completions
    /// are preserved in `self.completions`. If the device is disconnected (`ENODEV`) or any
    /// targeted URB cannot be reaped, closes the `usbdevfs` FD FIRST (forcing the kernel to
    /// detach all URBs before `close()` returns) and only then drops the owned allocations.
    fn discard_matching(&mut self, sys: &mut impl UrbSyscalls, ep_filter: Option<u8>) {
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
            return;
        }

        let mut disconnected = false;
        for &key in &target_keys {
            if let Some(pending) = self.in_flight.get_mut(&key) {
                pending.cancelled = true;
            }
            if let Err(errno) = sys.discard_urb(key as *mut UsbdevfsUrb) {
                if errno == libc::ENODEV || errno == libc::EBADF {
                    disconnected = true;
                }
            }
        }

        // Reap until every targeted URB pointer has been returned by the kernel.
        const MAX_WAIT_ITERS: usize = 20;
        for _ in 0..MAX_WAIT_ITERS {
            loop {
                match sys.reap_urb_ndelay() {
                    Ok(Some(ptr)) if !ptr.is_null() => self.handle_reaped_ptr(ptr),
                    Ok(_) => break,
                    Err(libc::EAGAIN) => break,
                    Err(libc::ENODEV | libc::EBADF) => {
                        disconnected = true;
                        break;
                    }
                    Err(_) => {
                        disconnected = true;
                        break;
                    }
                }
            }
            if !target_keys.iter().any(|k| self.in_flight.contains_key(k)) {
                return;
            }
            if disconnected {
                break;
            }
            match sys.wait_reap_ready(100) {
                Ok(_) => {}
                Err(_) => break,
            }
        }

        // Any target URB still unreaped (e.g. ENODEV): close FD FIRST so kernel usbfs
        // synchronously kills/detaches every URB before Rust frees Box<UsbdevfsUrb>/Box<[u8]>.
        if target_keys.iter().any(|k| self.in_flight.contains_key(k)) {
            sys.close_fd_before_drop();
            self.in_flight.clear();
            self.active_by_ep.clear();
            self.completions.clear();
        }
    }
}

/// Parses Linux `usbdevfs` raw descriptor stream (`DeviceDescriptor` + all `ConfigDescriptors`)
/// into a map of `bConfigurationValue -> sorted unique bInterfaceNumber` so interface sets
/// remain known even after Landlock blocks `/sys/bus/usb/devices`.
#[allow(dead_code)]
fn parse_config_interfaces_from_raw_descriptors(
    raw: &[u8],
    max_ifaces: usize,
) -> HashMap<u8, Vec<u32>> {
    let mut map: HashMap<u8, Vec<u32>> = HashMap::new();
    if raw.len() < 18 || raw[0] < 18 || raw[1] != 1 {
        return map;
    }
    let mut off = raw[0] as usize;
    while off + 9 <= raw.len() {
        let len = raw[off] as usize;
        let dtype = raw[off + 1];
        if len < 9 || dtype != 2 {
            break;
        }
        let total_len = u16::from_le_bytes([raw[off + 2], raw[off + 3]]) as usize;
        let cfg_val = raw[off + 5];
        if total_len < len || off.saturating_add(total_len) > raw.len() {
            break;
        }
        let cfg_end = off + total_len;
        let mut cur = off + len;
        let entry = map.entry(cfg_val).or_default();
        while cur + 2 <= cfg_end {
            let dlen = raw[cur] as usize;
            let dt = raw[cur + 1];
            if dlen < 2 || cur + dlen > cfg_end {
                break;
            }
            if dt == 4 && dlen >= 9 {
                let ifno = raw[cur + 2] as u32;
                if !entry.contains(&ifno) && entry.len() < max_ifaces {
                    entry.push(ifno);
                }
            }
            cur += dlen;
        }
        entry.sort_unstable();
        off = cfg_end;
    }
    map
}

#[cfg(target_os = "linux")]
mod imp {
    use std::collections::{HashMap, HashSet};
    use std::fs::{self, File, OpenOptions};
    use std::io;
    use std::os::unix::fs::{FileExt, OpenOptionsExt};
    use std::os::unix::io::{AsRawFd, RawFd};
    use std::path::Path;

    use super::super::device::{
        SetupPacket, UsbDevice, UsbDeviceInfo, UsbEndpointKind, UsbSpeed, UsbTransferResult,
        USB_REQ_CLEAR_FEATURE, USB_REQ_SET_ADDRESS, USB_REQ_SET_CONFIGURATION,
        USB_REQ_SET_INTERFACE, USB_TYPE_STANDARD,
    };
    use super::super::UsbPassthroughSpec;
    use super::{
        map_submit_or_ctrl_errno, parse_config_interfaces_from_raw_descriptors, AsyncUrbBook,
        UrbSyscalls, UsbdevfsUrb,
    };

    const IOC_NONE: u32 = 0;
    const IOC_WRITE: u32 = 1;
    const IOC_READ: u32 = 2;

    const fn ioc(dir: u32, ty: u8, nr: u8, size: usize) -> libc::Ioctl {
        ((dir << 30) | ((size as u32) << 16) | ((ty as u32) << 8) | (nr as u32)) as libc::Ioctl
    }

    #[repr(C)]
    struct UsbdevfsSetInterface {
        interface: libc::c_uint,
        altsetting: libc::c_uint,
    }

    #[repr(C)]
    struct UsbdevfsIoctl {
        ifno: libc::c_int,
        ioctl_code: libc::c_int,
        data: *mut libc::c_void,
    }

    // Compile-time ABI checks on 64-bit Linux targets.
    const _: () = assert!(std::mem::size_of::<UsbdevfsSetInterface>() == 8);
    const _: () = assert!(std::mem::size_of::<UsbdevfsIoctl>() == 16);
    const _: () = assert!(std::mem::size_of::<UsbdevfsUrb>() == 56);

    const USBDEVFS_SETINTERFACE: libc::Ioctl = ioc(
        IOC_READ,
        b'U',
        4,
        std::mem::size_of::<UsbdevfsSetInterface>(),
    );
    const USBDEVFS_SETCONFIGURATION: libc::Ioctl =
        ioc(IOC_READ, b'U', 5, std::mem::size_of::<libc::c_uint>());
    const USBDEVFS_SUBMITURB: libc::Ioctl =
        ioc(IOC_READ, b'U', 10, std::mem::size_of::<UsbdevfsUrb>());
    const USBDEVFS_DISCARDURB: libc::Ioctl = ioc(IOC_NONE, b'U', 11, 0);
    const USBDEVFS_REAPURBNDELAY: libc::Ioctl = ioc(
        IOC_WRITE,
        b'U',
        13,
        std::mem::size_of::<*mut libc::c_void>(),
    );
    const USBDEVFS_CLAIMINTERFACE: libc::Ioctl =
        ioc(IOC_READ, b'U', 15, std::mem::size_of::<libc::c_uint>());
    const USBDEVFS_RELEASEINTERFACE: libc::Ioctl =
        ioc(IOC_READ, b'U', 16, std::mem::size_of::<libc::c_uint>());
    const USBDEVFS_IOCTL: libc::Ioctl = ioc(
        IOC_READ | IOC_WRITE,
        b'U',
        18,
        std::mem::size_of::<UsbdevfsIoctl>(),
    );
    const USBDEVFS_RESET: libc::Ioctl = ioc(IOC_NONE, b'U', 20, 0);
    const USBDEVFS_CLEAR_HALT: libc::Ioctl =
        ioc(IOC_READ, b'U', 21, std::mem::size_of::<libc::c_uint>());
    const USBDEVFS_DISCONNECT: libc::c_int = ioc(IOC_NONE, b'U', 22, 0) as libc::c_int;
    const USBDEVFS_CONNECT: libc::c_int = ioc(IOC_NONE, b'U', 23, 0) as libc::c_int;

    const MAX_USB_INTERFACES: usize = 32;
    /// Linux kernel `USB_DEVICE_MAJOR` (`drivers/usb/core/devio.c`).
    const USB_DEVICE_MAJOR: u32 = 189;

    #[inline]
    fn linux_dev_major(rdev: u64) -> u32 {
        (((rdev >> 8) & 0x0fff) | ((rdev >> 32) & !0x0fff)) as u32
    }

    struct LinuxUrbFd {
        file: Option<File>,
    }

    impl LinuxUrbFd {
        fn fd(&self) -> Option<RawFd> {
            self.file.as_ref().map(|f| f.as_raw_fd())
        }
    }

    impl UrbSyscalls for LinuxUrbFd {
        fn submit_urb(&mut self, urb: *mut UsbdevfsUrb) -> Result<(), i32> {
            let Some(fd) = self.fd() else {
                return Err(libc::ENODEV);
            };
            let rc = unsafe { libc::ioctl(fd, USBDEVFS_SUBMITURB, urb) };
            if rc < 0 {
                Err(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO))
            } else {
                Ok(())
            }
        }

        fn discard_urb(&mut self, urb: *mut UsbdevfsUrb) -> Result<(), i32> {
            let Some(fd) = self.fd() else {
                return Err(libc::ENODEV);
            };
            let rc = unsafe { libc::ioctl(fd, USBDEVFS_DISCARDURB, urb) };
            if rc < 0 {
                Err(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO))
            } else {
                Ok(())
            }
        }

        fn reap_urb_ndelay(&mut self) -> Result<Option<*mut UsbdevfsUrb>, i32> {
            let Some(fd) = self.fd() else {
                return Err(libc::ENODEV);
            };
            let mut reaped: *mut UsbdevfsUrb = std::ptr::null_mut();
            let rc = unsafe { libc::ioctl(fd, USBDEVFS_REAPURBNDELAY, &mut reaped) };
            if rc < 0 {
                let errno = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
                if errno == libc::EAGAIN {
                    Ok(None)
                } else {
                    Err(errno)
                }
            } else if reaped.is_null() {
                Ok(None)
            } else {
                Ok(Some(reaped))
            }
        }

        fn wait_reap_ready(&mut self, timeout_ms: i32) -> Result<bool, i32> {
            let Some(fd) = self.fd() else {
                return Err(libc::ENODEV);
            };
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLOUT | libc::POLLERR | libc::POLLHUP,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
            if rc < 0 {
                let errno = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
                if errno == libc::EINTR {
                    return Ok(false);
                }
                return Err(errno);
            }
            Ok(rc > 0)
        }

        fn close_fd_before_drop(&mut self) {
            // Dropping `File` synchronously invokes `close()` -> kernel `usbdev_release()`,
            // killing and detaching every in-flight URB before callers drop Box allocations.
            drop(self.file.take());
        }
    }

    struct SysfsUsbDevice {
        bus: u8,
        addr: u8,
        vendor_id: u16,
        product_id: u16,
        speed: UsbSpeed,
        name: String,
        active_config: u8,
        interfaces: Vec<u32>,
    }

    fn read_trimmed(path: &Path) -> Option<String> {
        fs::read_to_string(path).ok().map(|s| s.trim().to_string())
    }

    fn parse_sysfs_speed(raw: &str) -> UsbSpeed {
        match raw {
            "1.5" => UsbSpeed::Low,
            "12" => UsbSpeed::Full,
            "480" => UsbSpeed::High,
            "5000" => UsbSpeed::Super,
            "10000" | "20000" => UsbSpeed::SuperPlus,
            _ => UsbSpeed::High,
        }
    }

    fn collect_interfaces(dev_dir: &Path, dev_name: &str) -> Vec<u32> {
        let mut ifaces = Vec::new();
        let prefix = format!("{dev_name}:");
        if let Ok(entries) = fs::read_dir(dev_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name_str) = name.to_str() else {
                    continue;
                };
                if !name_str.starts_with(&prefix) {
                    continue;
                }
                if let Some(raw_num) = read_trimmed(&entry.path().join("bInterfaceNumber")) {
                    if let Ok(n) = u32::from_str_radix(&raw_num, 16) {
                        if !ifaces.contains(&n) && ifaces.len() < MAX_USB_INTERFACES {
                            ifaces.push(n);
                        }
                    }
                }
            }
        }
        if ifaces.is_empty() {
            if let Some(raw_cnt) = read_trimmed(&dev_dir.join("bNumInterfaces")) {
                if let Ok(cnt) = raw_cnt.parse::<u32>() {
                    for i in 0..cnt.min(MAX_USB_INTERFACES as u32) {
                        ifaces.push(i);
                    }
                }
            }
        }
        ifaces.sort_unstable();
        ifaces
    }

    fn discover_sysfs_device(spec: &UsbPassthroughSpec) -> Result<SysfsUsbDevice, String> {
        let root = Path::new("/sys/bus/usb/devices");
        let entries = fs::read_dir(root)
            .map_err(|e| format!("read '{}': {e}", root.display()))?;
        for entry in entries.flatten() {
            let path = entry.path();
            let name_os = entry.file_name();
            let Some(dev_name) = name_os.to_str() else {
                continue;
            };
            // Skip interface subdirectories (e.g. "1-1:1.0").
            if dev_name.contains(':') {
                continue;
            }
            let Some(bus_str) = read_trimmed(&path.join("busnum")) else {
                continue;
            };
            let Some(addr_str) = read_trimmed(&path.join("devnum")) else {
                continue;
            };
            let (Ok(bus), Ok(addr)) = (bus_str.parse::<u8>(), addr_str.parse::<u8>()) else {
                continue;
            };
            let vendor_id = read_trimmed(&path.join("idVendor"))
                .and_then(|s| u16::from_str_radix(&s, 16).ok())
                .unwrap_or(0);
            let product_id = read_trimmed(&path.join("idProduct"))
                .and_then(|s| u16::from_str_radix(&s, 16).ok())
                .unwrap_or(0);

            let matched = match *spec {
                UsbPassthroughSpec::VidPid {
                    vendor_id: v,
                    product_id: p,
                } => vendor_id == v && product_id == p,
                UsbPassthroughSpec::BusAddr { bus: b, addr: a } => bus == b && addr == a,
            };
            if !matched {
                continue;
            }
            let speed = read_trimmed(&path.join("speed"))
                .map(|s| parse_sysfs_speed(&s))
                .unwrap_or(UsbSpeed::High);
            let product = read_trimmed(&path.join("product"))
                .unwrap_or_else(|| format!("USB {vendor_id:04x}:{product_id:04x}"));
            let active_config = read_trimmed(&path.join("bConfigurationValue"))
                .and_then(|s| s.parse::<u8>().ok())
                .unwrap_or(1);
            let interfaces = collect_interfaces(&path, dev_name);
            return Ok(SysfsUsbDevice {
                bus,
                addr,
                vendor_id,
                product_id,
                speed,
                name: product,
                active_config,
                interfaces,
            });
        }
        Err(format!("host USB device '{spec}' not found in /sys/bus/usb/devices"))
    }

    pub struct LinuxUsbdevfsDevice {
        sys: LinuxUrbFd,
        bus: u8,
        addr: u8,
        info: UsbDeviceInfo,
        active_config: u8,
        config_ifaces: HashMap<u8, Vec<u32>>,
        claimed_ifaces: Vec<u32>,
        detached_ifaces: Vec<u32>,
        urb_book: AsyncUrbBook,
    }

    impl LinuxUsbdevfsDevice {
        pub fn open(
            spec: &UsbPassthroughSpec,
            claimed_bus_addrs: &mut HashSet<(u8, u8)>,
        ) -> Result<Self, String> {
            let discovered = discover_sysfs_device(spec)?;
            if claimed_bus_addrs.contains(&(discovered.bus, discovered.addr)) {
                return Err(format!(
                    "duplicate host USB passthrough device {}:{} for '{spec}'",
                    discovered.bus, discovered.addr
                ));
            }
            let dev_path = format!("/dev/bus/usb/{:03}/{:03}", discovered.bus, discovered.addr);
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                .open(&dev_path)
                .map_err(|e| format!("open '{dev_path}' for USB device '{spec}': {e}"))?;

            // Verify opened FD is a real Linux usbdevfs character device (major 189).
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } < 0 {
                let err = io::Error::last_os_error();
                return Err(format!("fstat '{dev_path}': {err}"));
            }
            if (st.st_mode & libc::S_IFMT) != libc::S_IFCHR {
                return Err(format!(
                    "'{dev_path}' is not a character device (mode {:#o})",
                    st.st_mode
                ));
            }
            let major = linux_dev_major(st.st_rdev);
            if major != USB_DEVICE_MAJOR {
                return Err(format!(
                    "'{dev_path}' has unexpected device major {major} (expected {USB_DEVICE_MAJOR})"
                ));
            }

            // Read raw device + configuration descriptors from usbdevfs pre-Landlock so
            // SET_CONFIGURATION and USBDEVFS_RESET know each config's interface numbers.
            let mut raw_desc = vec![0u8; 4096];
            let raw_len = file.read_at(&mut raw_desc, 0).unwrap_or(0);
            let mut config_ifaces = parse_config_interfaces_from_raw_descriptors(
                &raw_desc[..raw_len],
                MAX_USB_INTERFACES,
            );
            if !discovered.interfaces.is_empty() {
                config_ifaces
                    .entry(discovered.active_config)
                    .or_insert_with(|| discovered.interfaces.clone());
            }

            let mut dev = Self {
                sys: LinuxUrbFd { file: Some(file) },
                bus: discovered.bus,
                addr: discovered.addr,
                info: UsbDeviceInfo {
                    vendor_id: discovered.vendor_id,
                    product_id: discovered.product_id,
                    speed: discovered.speed,
                    name: discovered.name,
                },
                active_config: discovered.active_config,
                config_ifaces,
                claimed_ifaces: Vec::new(),
                detached_ifaces: Vec::new(),
                urb_book: AsyncUrbBook::new(),
            };
            dev.claim_interfaces(&discovered.interfaces)?;
            claimed_bus_addrs.insert((discovered.bus, discovered.addr));
            Ok(dev)
        }

        fn discover_active_interfaces(&self, cfg_val: u8) -> Vec<u32> {
            if cfg_val == 0 {
                return Vec::new();
            }
            if let Ok(found) = discover_sysfs_device(&UsbPassthroughSpec::BusAddr {
                bus: self.bus,
                addr: self.addr,
            }) {
                if !found.interfaces.is_empty() {
                    return found.interfaces;
                }
            }
            if let Some(ifaces) = self.config_ifaces.get(&cfg_val) {
                return ifaces.clone();
            }
            self.config_ifaces
                .values()
                .next()
                .cloned()
                .unwrap_or_default()
        }

        fn detach_kernel_driver(&mut self, ifno: u32) {
            let Some(fd) = self.sys.fd() else {
                return;
            };
            let mut req = UsbdevfsIoctl {
                ifno: ifno as libc::c_int,
                ioctl_code: USBDEVFS_DISCONNECT,
                data: std::ptr::null_mut(),
            };
            let rc = unsafe { libc::ioctl(fd, USBDEVFS_IOCTL, &mut req) };
            if rc >= 0 && !self.detached_ifaces.contains(&ifno) {
                self.detached_ifaces.push(ifno);
            }
        }

        fn claim_interfaces(&mut self, ifaces: &[u32]) -> Result<(), String> {
            for &ifno in ifaces {
                let Some(fd) = self.sys.fd() else {
                    return Err("usbdevfs device disconnected".to_string());
                };
                self.detach_kernel_driver(ifno);
                let mut num: libc::c_uint = ifno;
                let rc = unsafe { libc::ioctl(fd, USBDEVFS_CLAIMINTERFACE, &mut num) };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    return Err(format!("USBDEVFS_CLAIMINTERFACE({ifno}): {err}"));
                }
                if !self.claimed_ifaces.contains(&ifno) {
                    self.claimed_ifaces.push(ifno);
                }
            }
            Ok(())
        }

        fn release_all_interfaces(&mut self, reattach_drivers: bool) {
            let Some(fd) = self.sys.fd() else {
                self.claimed_ifaces.clear();
                self.detached_ifaces.clear();
                return;
            };
            for ifno in self.claimed_ifaces.drain(..) {
                let mut num: libc::c_uint = ifno;
                let _ = unsafe { libc::ioctl(fd, USBDEVFS_RELEASEINTERFACE, &mut num) };
            }
            if reattach_drivers {
                for ifno in self.detached_ifaces.drain(..) {
                    let mut req = UsbdevfsIoctl {
                        ifno: ifno as libc::c_int,
                        ioctl_code: USBDEVFS_CONNECT,
                        data: std::ptr::null_mut(),
                    };
                    let _ = unsafe { libc::ioctl(fd, USBDEVFS_IOCTL, &mut req) };
                }
            }
        }
    }

    impl Drop for LinuxUsbdevfsDevice {
        fn drop(&mut self) {
            self.urb_book.discard_matching(&mut self.sys, None);
            self.release_all_interfaces(true);
        }
    }

    impl UsbDevice for LinuxUsbdevfsDevice {
        fn info(&self) -> UsbDeviceInfo {
            self.info.clone()
        }

        fn reset(&mut self) {
            self.urb_book.discard_matching(&mut self.sys, None);
            let prev = self.claimed_ifaces.clone();
            self.release_all_interfaces(false);
            if let Some(fd) = self.sys.fd() {
                let _ = unsafe { libc::ioctl(fd, USBDEVFS_RESET) };
            }
            let target_ifaces = if self.active_config == 0 {
                prev
            } else {
                let discovered = self.discover_active_interfaces(self.active_config);
                if discovered.is_empty() {
                    prev
                } else {
                    discovered
                }
            };
            // Re-detach kernel drivers rebound by usb_reset_device() and re-claim interfaces.
            let _ = self.claim_interfaces(&target_ifaces);
        }

        fn control_transfer(&mut self, setup: &SetupPacket, data: &mut [u8]) -> UsbTransferResult {
            self.control_transfer_with_token(0, setup, data)
        }

        fn control_transfer_with_token(
            &mut self,
            td_token: u64,
            setup: &SetupPacket,
            data: &mut [u8],
        ) -> UsbTransferResult {
            let Some(fd) = self.sys.fd() else {
                return UsbTransferResult::Error;
            };
            if setup.req_type() == USB_TYPE_STANDARD {
                match setup.b_request {
                    USB_REQ_SET_ADDRESS => return UsbTransferResult::Completed(0),
                    USB_REQ_SET_CONFIGURATION => {
                        self.urb_book.discard_matching(&mut self.sys, None);
                        let prev_cfg = self.active_config;
                        let prev_ifaces = self.claimed_ifaces.clone();
                        self.release_all_interfaces(false);
                        let mut cfg: libc::c_uint = setup.w_value as libc::c_uint;
                        let rc = unsafe {
                            libc::ioctl(fd, USBDEVFS_SETCONFIGURATION, &mut cfg)
                        };
                        // Capture errno immediately before any subsequent ioctls overwrite it.
                        if rc < 0 {
                            let errno =
                                io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
                            let reclaim = if !prev_ifaces.is_empty() {
                                prev_ifaces
                            } else {
                                self.discover_active_interfaces(prev_cfg)
                            };
                            let _ = self.claim_interfaces(&reclaim);
                            return map_submit_or_ctrl_errno(errno);
                        }
                        self.active_config = (cfg & 0xff) as u8;
                        if self.active_config != 0 {
                            let new_ifaces = self.discover_active_interfaces(self.active_config);
                            if self.claim_interfaces(&new_ifaces).is_err() {
                                return UsbTransferResult::Error;
                            }
                        }
                        return UsbTransferResult::Completed(0);
                    }
                    USB_REQ_SET_INTERFACE => {
                        let mut req = UsbdevfsSetInterface {
                            interface: setup.w_index as libc::c_uint,
                            altsetting: setup.w_value as libc::c_uint,
                        };
                        let rc =
                            unsafe { libc::ioctl(fd, USBDEVFS_SETINTERFACE, &mut req) };
                        if rc < 0 {
                            let errno =
                                io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
                            return map_submit_or_ctrl_errno(errno);
                        }
                        return UsbTransferResult::Completed(0);
                    }
                    USB_REQ_CLEAR_FEATURE if setup.recipient() == 2 && setup.w_value == 0 => {
                        let mut ep: libc::c_uint = (setup.w_index & 0xff) as libc::c_uint;
                        let rc = unsafe { libc::ioctl(fd, USBDEVFS_CLEAR_HALT, &mut ep) };
                        if rc < 0 {
                            let errno =
                                io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
                            return map_submit_or_ctrl_errno(errno);
                        }
                        return UsbTransferResult::Completed(0);
                    }
                    _ => {}
                }
            }

            self.urb_book
                .submit_or_reap_control(&mut self.sys, td_token, setup, data)
        }

        fn data_transfer(
            &mut self,
            ep_addr: u8,
            kind: UsbEndpointKind,
            data: &mut [u8],
        ) -> UsbTransferResult {
            self.data_transfer_with_token(0, ep_addr, kind, data)
        }

        fn data_transfer_with_token(
            &mut self,
            td_token: u64,
            ep_addr: u8,
            kind: UsbEndpointKind,
            data: &mut [u8],
        ) -> UsbTransferResult {
            self.urb_book
                .submit_or_reap_data(&mut self.sys, td_token, ep_addr, kind, data)
        }

        fn clear_halt(&mut self, ep_addr: u8) {
            self.urb_book
                .discard_matching(&mut self.sys, Some(ep_addr));
            if let Some(fd) = self.sys.fd() {
                let mut ep: libc::c_uint = ep_addr as libc::c_uint;
                let _ = unsafe { libc::ioctl(fd, USBDEVFS_CLEAR_HALT, &mut ep) };
            }
        }

        fn cancel_endpoint(&mut self, ep_addr: u8) {
            self.urb_book
                .discard_matching(&mut self.sys, Some(ep_addr));
        }

        fn cancel_all(&mut self) {
            self.urb_book.discard_matching(&mut self.sys, None);
        }

        fn poll_completions(&mut self) {
            self.urb_book.reap_all_ready(&mut self.sys);
        }

        fn has_ready_transfer(&self, ep_addr: u8) -> bool {
            self.urb_book.has_completion(ep_addr)
        }

        fn has_pending_interrupt(&self, ep_addr: u8) -> bool {
            self.urb_book.has_completion(ep_addr)
        }

        fn poll_fd(&self) -> Option<RawFd> {
            self.sys.fd()
        }
    }
}

/// Opens a Linux host USB device via `usbdevfs`, rejecting duplicate physical `(bus, addr)`
/// attachments. On non-Linux hosts, returns an explicit error instead of silently ignoring.
#[cfg(target_os = "linux")]
pub fn open_host_usb_device(
    spec: &UsbPassthroughSpec,
    claimed_bus_addrs: &mut HashSet<(u8, u8)>,
) -> Result<Box<dyn UsbDevice>, String> {
    let dev = imp::LinuxUsbdevfsDevice::open(spec, claimed_bus_addrs)?;
    Ok(Box::new(dev))
}

#[cfg(not(target_os = "linux"))]
pub fn open_host_usb_device(
    spec: &UsbPassthroughSpec,
    _claimed_bus_addrs: &mut HashSet<(u8, u8)>,
) -> Result<Box<dyn UsbDevice>, String> {
    Err(format!(
        "--usb-passthrough '{spec}' is only supported on Linux hosts"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockUrbSyscalls {
        submitted: Vec<usize>,
        discarded: Vec<usize>,
        reap_queue: VecDeque<Result<Option<usize>, i32>>,
        fd_closed: bool,
        disconnect_on_discard: bool,
    }

    impl MockUrbSyscalls {
        fn new() -> Self {
            Self {
                submitted: Vec::new(),
                discarded: Vec::new(),
                reap_queue: VecDeque::new(),
                fd_closed: false,
                disconnect_on_discard: false,
            }
        }
    }

    impl UrbSyscalls for MockUrbSyscalls {
        fn submit_urb(&mut self, urb: *mut UsbdevfsUrb) -> Result<(), i32> {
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

        fn close_fd_before_drop(&mut self) {
            self.fd_closed = true;
        }
    }

    #[test]
    fn pointer_keyed_urb_cancel_waits_for_exact_reap_and_preserves_other_endpoints() {
        let mut book = AsyncUrbBook::new();
        let mut sys = MockUrbSyscalls::new();

        // Submit two concurrent Interrupt IN URBs on two different endpoints (composite device).
        let mut buf1 = [0u8; 8];
        let mut buf2 = [0u8; 8];
        assert_eq!(
            book.submit_or_reap_data(&mut sys, 10, 0x81, UsbEndpointKind::Interrupt, &mut buf1),
            UsbTransferResult::Nak
        );
        assert_eq!(
            book.submit_or_reap_data(&mut sys, 20, 0x82, UsbEndpointKind::Interrupt, &mut buf2),
            UsbTransferResult::Nak
        );
        assert_eq!(book.in_flight.len(), 2);
        let urb1_ptr = sys.submitted[0];
        let urb2_ptr = sys.submitted[1];

        // Fill EP 0x82's buffer to simulate kernel DMA write before reap.
        {
            let p2 = book.in_flight.get_mut(&urb2_ptr).unwrap();
            p2.buf[0..4].copy_from_slice(b"HID2");
            p2.urb.status = 0;
            p2.urb.actual_length = 4;
        }

        // During cancel of EP 0x81: kernel first returns EAGAIN, then completes EP 0x82,
        // and only on a later poll returns cancelled EP 0x81.
        sys.reap_queue.push_back(Err(libc::EAGAIN));
        sys.reap_queue.push_back(Ok(Some(urb2_ptr)));
        sys.reap_queue.push_back(Err(libc::EAGAIN));
        sys.reap_queue.push_back(Ok(Some(urb1_ptr)));

        book.discard_matching(&mut sys, Some(0x81));

        // Exact pointer for EP 0x81 was discarded and reaped; FD did not need emergency close.
        assert_eq!(sys.discarded, vec![urb1_ptr]);
        assert!(!sys.fd_closed);
        assert!(book.in_flight.is_empty());

        // EP 0x82's completion was buffered instead of discarded!
        assert!(book.has_completion(0x82));
        assert!(!book.has_completion(0x81));
        assert_eq!(
            book.submit_or_reap_data(&mut sys, 20, 0x82, UsbEndpointKind::Interrupt, &mut buf2),
            UsbTransferResult::Completed(4)
        );
        assert_eq!(&buf2[..4], b"HID2");
    }

    #[test]
    fn disconnect_during_discard_closes_fd_before_dropping_urb_boxes() {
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
            UsbTransferResult::Nak
        );
        assert_eq!(book.in_flight.len(), 1);

        // Device unplugged (ENODEV): URB cannot be reaped, so FD MUST be closed first.
        sys.disconnect_on_discard = true;
        sys.reap_queue.push_back(Err(libc::ENODEV));
        book.discard_matching(&mut sys, None);

        assert!(sys.fd_closed);
        assert!(book.in_flight.is_empty());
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

    #[test]
    fn parse_raw_usb_descriptors_extracts_per_config_interfaces() {
        let mut raw = vec![0u8; 18];
        raw[0] = 18;
        raw[1] = 1; // Device descriptor
        raw[17] = 1; // bNumConfigurations
        // Config 1 (total_len = 9 + 9 + 9 = 27) with interfaces 0 and 2
        raw.extend_from_slice(&[9, 2, 27, 0, 2, 1, 0, 0x80, 50]);
        raw.extend_from_slice(&[9, 4, 0, 0, 1, 3, 0, 0, 0]);
        raw.extend_from_slice(&[9, 4, 2, 0, 1, 3, 0, 0, 0]);
        let parsed = parse_config_interfaces_from_raw_descriptors(&raw, 32);
        assert_eq!(parsed.get(&1), Some(&vec![0, 2]));
    }
}
