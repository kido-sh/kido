//! Linux `usbdevfs` character-device transport, ioctl wrappers, atomic interface
//! claim/reattach lifecycle, and `UsbDevice` trait implementation.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};

use super::super::device::{
    SetupPacket, UsbDevice, UsbDeviceInfo, UsbEndpointKind, UsbTransferResult,
    USB_REQ_CLEAR_FEATURE, USB_REQ_SET_ADDRESS, USB_REQ_SET_CONFIGURATION, USB_REQ_SET_INTERFACE,
    USB_TYPE_STANDARD,
};
use super::discovery::{
    discover_sysfs_device_in, parse_raw_usb_descriptors, read_sysfs_active_config,
    verify_sysfs_device_serial_at, MAX_USB_INTERFACES,
};
use super::urb_book::{
    is_disconnect_errno, map_submit_or_ctrl_errno, AsyncUrbBook, DiscardOutcome, ReapStatus,
    SubmitOutcome, UrbSyscalls, UsbdevfsUrb,
};
use super::UsbPassthroughSpec;

#[cfg(not(any(
    target_arch = "aarch64",
    target_arch = "x86_64",
    target_arch = "riscv64"
)))]
compile_error!("linux_usbdevfs ioctl encoding assumes asm-generic _IOC layout");

const IOC_NONE: u32 = 0;
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

const fn ioc(dir: u32, ty: u8, nr: u8, size: usize) -> libc::Ioctl {
    ((dir << 30) | ((size as u32) << 16) | ((ty as u32) << 8) | (nr as u32)) as libc::Ioctl
}

const USBDEVFS_MAXDRIVERNAME: usize = 255;
const USBDEVFS_DISCONNECT_CLAIM_EXCEPT_DRIVER: libc::c_uint = 0x02;

/// Linux kernel `USB_DEVICE_MAJOR` (`drivers/usb/core/devio.c`).
const USB_DEVICE_MAJOR: libc::c_uint = 189;

/// Bounded upper limit for reading device + configuration descriptors from `usbdevfs`.
const MAX_RAW_DESCRIPTORS_BYTES: usize = 1 << 20;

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

#[repr(C)]
struct UsbdevfsDisconnectClaim {
    interface: libc::c_uint,
    flags: libc::c_uint,
    driver: [u8; USBDEVFS_MAXDRIVERNAME + 1],
}

// Compile-time ABI checks against Linux uapi/linux/usbdevice_fs.h.
const _: () = assert!(std::mem::size_of::<UsbdevfsSetInterface>() == 8);
const _: () = assert!(std::mem::size_of::<UsbdevfsDisconnectClaim>() == 264);
#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<UsbdevfsIoctl>() == 16);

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
const USBDEVFS_CONNECT: libc::c_int = ioc(IOC_NONE, b'U', 23, 0) as libc::c_int;
const USBDEVFS_DISCONNECT_CLAIM: libc::Ioctl = ioc(
    IOC_READ,
    b'U',
    27,
    std::mem::size_of::<UsbdevfsDisconnectClaim>(),
);

#[inline]
fn last_errno() -> i32 {
    io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

#[inline]
unsafe fn ioctl_ptr<T>(fd: RawFd, req: libc::Ioctl, arg: *mut T) -> Result<(), i32> {
    if libc::ioctl(fd, req, arg) < 0 {
        Err(last_errno())
    } else {
        Ok(())
    }
}

#[inline]
unsafe fn ioctl_none(fd: RawFd, req: libc::Ioctl) -> Result<(), i32> {
    if libc::ioctl(fd, req) < 0 {
        Err(last_errno())
    } else {
        Ok(())
    }
}

fn open_verified_usbdevfs_file(dev_path: &str, bus: u8, addr: u8) -> Result<File, String> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(dev_path)
        .map_err(|e| format!("open '{dev_path}': {e}"))?;

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } < 0 {
        return Err(format!("fstat '{dev_path}': {}", io::Error::last_os_error()));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFCHR {
        return Err(format!(
            "'{dev_path}' is not a character device (mode {:#o})",
            st.st_mode
        ));
    }
    let major = libc::major(st.st_rdev);
    if major != USB_DEVICE_MAJOR {
        return Err(format!(
            "'{dev_path}' has unexpected device major {major} (expected {USB_DEVICE_MAJOR})"
        ));
    }
    let expected_minor = ((bus as u32 - 1) * 128 + (addr as u32 - 1)) as libc::c_uint;
    let minor = libc::minor(st.st_rdev);
    if minor != expected_minor {
        return Err(format!(
            "'{dev_path}' has unexpected device minor {minor} (expected {expected_minor} for {bus}:{addr})"
        ));
    }
    Ok(file)
}

struct LinuxUrbFd {
    file: Option<File>,
}

impl LinuxUrbFd {
    fn fd(&self) -> Option<RawFd> {
        self.file.as_ref().map(|f| f.as_raw_fd())
    }

    fn close(&mut self) {
        // Dropping `File` synchronously invokes `close()` -> kernel `usbdev_release()`,
        // killing and detaching every in-flight URB before callers free URB allocations.
        drop(self.file.take());
    }
}

impl UrbSyscalls for LinuxUrbFd {
    fn submit_urb(&mut self, urb: *mut UsbdevfsUrb) -> Result<(), i32> {
        let Some(fd) = self.fd() else {
            return Err(libc::ENODEV);
        };
        unsafe { ioctl_ptr(fd, USBDEVFS_SUBMITURB, urb) }
    }

    fn discard_urb(&mut self, urb: *mut UsbdevfsUrb) -> Result<(), i32> {
        let Some(fd) = self.fd() else {
            return Err(libc::ENODEV);
        };
        unsafe { ioctl_ptr(fd, USBDEVFS_DISCARDURB, urb) }
    }

    fn reap_urb_ndelay(&mut self) -> Result<Option<*mut UsbdevfsUrb>, i32> {
        let Some(fd) = self.fd() else {
            return Err(libc::ENODEV);
        };
        let mut reaped: *mut UsbdevfsUrb = std::ptr::null_mut();
        match unsafe { ioctl_ptr(fd, USBDEVFS_REAPURBNDELAY, &mut reaped) } {
            Ok(()) if reaped.is_null() => Ok(None),
            Ok(()) => Ok(Some(reaped)),
            Err(libc::EAGAIN) => Ok(None),
            Err(errno) => Err(errno),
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
            let errno = last_errno();
            if errno == libc::EINTR {
                return Ok(false);
            }
            return Err(errno);
        }
        Ok(rc > 0)
    }
}

pub(crate) struct LinuxUsbdevfsDevice {
    // Field drop order is load-bearing as a backstop if Drop is ever bypassed:
    // `sys` MUST precede `urb_book` so `File` closes before `urb_book` frees raw URB pointers.
    sys: LinuxUrbFd,
    dev_path: String,
    sysfs_path: PathBuf,
    serial: Option<String>,
    bus: u8,
    addr: u8,
    info: UsbDeviceInfo,
    initial_config: u8,
    active_config: u8,
    config_ifaces: HashMap<u8, Vec<u32>>,
    claimed_ifaces: Vec<u32>,
    detached_ifaces: Vec<u32>,
    disconnected: bool,
    unplugged: bool,
    config_uncertain: bool,
    next_fallback_token: u64,
    urb_book: AsyncUrbBook,
}

impl LinuxUsbdevfsDevice {
    pub(crate) fn open(
        spec: &UsbPassthroughSpec,
        claimed_bus_addrs: &mut HashSet<(u8, u8)>,
    ) -> Result<Self, String> {
        let discovered = discover_sysfs_device_in(Path::new("/sys/bus/usb/devices"), spec)?;
        if claimed_bus_addrs.contains(&(discovered.bus, discovered.addr)) {
            return Err(format!(
                "duplicate host USB passthrough device {}:{} for '{spec}'",
                discovered.bus, discovered.addr
            ));
        }

        let dev_path = format!("/dev/bus/usb/{:03}/{:03}", discovered.bus, discovered.addr);
        let file = open_verified_usbdevfs_file(&dev_path, discovered.bus, discovered.addr)
            .map_err(|e| format!("USB device '{spec}': {e}"))?;

        // Read complete raw device + configuration descriptors pre-Landlock into a
        // zero-initialized buffer (bounded to 1 MiB). Linux `usbdev_read()` skips over
        // truncated trailing config bytes without writing them while still counting them
        // in the returned length; pre-zeroing ensures skipped bytes are deterministically 0
        // (stopping descriptor parsing cleanly) and avoids uninitialized read_buf UB.
        let mut raw_desc = vec![0u8; MAX_RAW_DESCRIPTORS_BYTES];
        let mut raw_len = 0usize;
        while raw_len < raw_desc.len() {
            match (&file).read(&mut raw_desc[raw_len..]) {
                Ok(0) => break,
                Ok(r) => raw_len += r,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    return Err(format!(
                        "read descriptors from '{dev_path}' for '{spec}': {e}"
                    ));
                }
            }
        }
        raw_desc.truncate(raw_len);

        let parsed = parse_raw_usb_descriptors(&raw_desc, MAX_USB_INTERFACES)
            .map_err(|e| format!("USB device '{spec}' ({dev_path}): {e}"))?;

        // Refuse USB hubs (device-class or interface-class 0x09): detaching the host hub
        // driver disconnects every downstream host device.
        if parsed.is_hub {
            return Err(format!(
                "refusing to pass through USB hub device '{spec}' at {}:{} (class 0x09)",
                discovered.bus, discovered.addr
            ));
        }

        // Verify the opened usbdevfs FD still matches the discovered device identity before
        // detaching any host kernel drivers.
        if (matches!(spec, UsbPassthroughSpec::VidPid { .. })
            || discovered.vendor_id != 0
            || discovered.product_id != 0)
            && (parsed.vendor_id, parsed.product_id) != (discovered.vendor_id, discovered.product_id)
        {
            return Err(format!(
                "USB device at {}:{} changed during open for '{spec}' (expected {:04x}:{:04x}, got {:04x}:{:04x})",
                discovered.bus,
                discovered.addr,
                discovered.vendor_id,
                discovered.product_id,
                parsed.vendor_id,
                parsed.product_id,
            ));
        }
        if let UsbPassthroughSpec::VidPid {
            serial: Some(want_serial),
            ..
        } = spec
        {
            if !verify_sysfs_device_serial_at(
                &discovered.sysfs_path,
                discovered.bus,
                discovered.addr,
                want_serial,
            ) {
                return Err(format!(
                    "USB device at {}:{} changed identity or serial during open for '{spec}'",
                    discovered.bus, discovered.addr
                ));
            }
        }

        let active_config = discovered.active_config.ok_or_else(|| {
            format!(
                "USB device '{spec}' ({dev_path}): failed to read sysfs bConfigurationValue"
            )
        })?;
        let initial_ifaces = if active_config == 0 {
            Vec::new()
        } else {
            parsed
                .config_ifaces
                .get(&active_config)
                .cloned()
                .ok_or_else(|| {
                    format!(
                        "USB device '{spec}' ({dev_path}): active configuration {active_config} missing from descriptors"
                    )
                })?
        };

        let mut dev = Self {
            sys: LinuxUrbFd { file: Some(file) },
            dev_path,
            sysfs_path: discovered.sysfs_path,
            serial: discovered.serial,
            bus: discovered.bus,
            addr: discovered.addr,
            info: UsbDeviceInfo {
                vendor_id: parsed.vendor_id,
                product_id: parsed.product_id,
                speed: discovered.speed,
                name: discovered.name,
            },
            initial_config: active_config,
            active_config,
            config_ifaces: parsed.config_ifaces,
            claimed_ifaces: Vec::new(),
            detached_ifaces: Vec::new(),
            disconnected: false,
            unplugged: false,
            config_uncertain: false,
            next_fallback_token: 1,
            urb_book: AsyncUrbBook::new(),
        };
        dev.claim_interfaces(&initial_ifaces)?;
        if read_sysfs_active_config(&dev.sysfs_path) != Some(active_config) {
            return Err(format!(
                "USB device '{spec}' ({}) changed active configuration during open",
                dev.dev_path
            ));
        }
        claimed_bus_addrs.insert((discovered.bus, discovered.addr));
        Ok(dev)
    }

    fn alloc_fallback_token(&mut self) -> u64 {
        let tok = self.next_fallback_token;
        self.next_fallback_token = self.next_fallback_token.wrapping_add(1).max(1);
        tok | (1u64 << 63)
    }

    fn mark_disconnected_and_close(&mut self, unplugged: bool) {
        self.disconnected = true;
        self.unplugged |= unplugged;
        self.sys.close();
        self.urb_book.drop_all_after_fd_close();
    }

    fn discard_book(&mut self, ep_filter: Option<u8>) {
        match self.urb_book.discard_matching(&mut self.sys, ep_filter) {
            DiscardOutcome::Reaped => {}
            DiscardOutcome::Disconnected => self.mark_disconnected_and_close(true),
            DiscardOutcome::Unreapable => self.mark_disconnected_and_close(false),
        }
    }

    fn interfaces_for_config(&self, cfg_val: u8) -> Vec<u32> {
        if cfg_val == 0 {
            return Vec::new();
        }
        self.config_ifaces
            .get(&cfg_val)
            .cloned()
            .unwrap_or_default()
    }

    fn claim_interfaces(&mut self, ifaces: &[u32]) -> Result<(), String> {
        for &ifno in ifaces {
            let Some(fd) = self.sys.fd() else {
                return Err("usbdevfs device disconnected".to_string());
            };
            // Try a non-detaching claim first; only on EBUSY atomically detach any non-usbfs
            // host driver and claim, so every detached kernel driver is recorded accurately
            // without a TOCTOU gap and another usbfs VM is never stolen from.
            let mut num: libc::c_uint = ifno;
            match unsafe { ioctl_ptr(fd, USBDEVFS_CLAIMINTERFACE, &mut num) } {
                Ok(()) => {}
                Err(libc::EBUSY) => {
                    let mut dc = UsbdevfsDisconnectClaim {
                        interface: ifno as libc::c_uint,
                        flags: USBDEVFS_DISCONNECT_CLAIM_EXCEPT_DRIVER,
                        driver: [0; USBDEVFS_MAXDRIVERNAME + 1],
                    };
                    dc.driver[..b"usbfs\0".len()].copy_from_slice(b"usbfs\0");
                    if let Err(errno) =
                        unsafe { ioctl_ptr(fd, USBDEVFS_DISCONNECT_CLAIM, &mut dc) }
                    {
                        if is_disconnect_errno(errno) {
                            // ENODEV can also indicate a deauthorized interface rather than
                            // physical unplug; keep `unplugged=false` so earlier detached
                            // interfaces can still be reattached on Drop if the node exists.
                            self.mark_disconnected_and_close(false);
                        }
                        let err = io::Error::from_raw_os_error(errno);
                        if errno == libc::EBUSY {
                            return Err(format!(
                                "USBDEVFS_DISCONNECT_CLAIM({ifno}): interface is already claimed by another process ({err})"
                            ));
                        }
                        return Err(format!("USBDEVFS_DISCONNECT_CLAIM({ifno}): {err}"));
                    }
                    if !self.detached_ifaces.contains(&ifno) {
                        self.detached_ifaces.push(ifno);
                    }
                }
                Err(errno) => {
                    if is_disconnect_errno(errno) {
                        self.mark_disconnected_and_close(false);
                    }
                    let err = io::Error::from_raw_os_error(errno);
                    return Err(format!("USBDEVFS_CLAIMINTERFACE({ifno}): {err}"));
                }
            }
            if !self.claimed_ifaces.contains(&ifno) {
                self.claimed_ifaces.push(ifno);
            }
        }
        Ok(())
    }

    fn reattach_detached_on_fd(fd: RawFd, detached: &mut Vec<u32>) {
        for ifno in detached.drain(..) {
            let mut req = UsbdevfsIoctl {
                ifno: ifno as libc::c_int,
                ioctl_code: USBDEVFS_CONNECT,
                data: std::ptr::null_mut(),
            };
            let _ = unsafe { ioctl_ptr(fd, USBDEVFS_IOCTL, &mut req) };
        }
    }

    fn release_all_interfaces(&mut self, reattach_drivers: bool) {
        let Some(fd) = self.sys.fd() else {
            self.claimed_ifaces.clear();
            if reattach_drivers
                && !self.unplugged
                && (self.config_uncertain
                    || self.active_config != self.initial_config
                    || !self.detached_ifaces.is_empty())
            {
                // Emergency close after unreapable timeout (device may still be connected):
                // briefly reopen with full node + VID/PID (+ pinned serial) verification
                // before reattaching drivers so a different device later assigned the same
                // bus:addr is never touched.
                if let Ok(file) = open_verified_usbdevfs_file(&self.dev_path, self.bus, self.addr) {
                    let mut desc = [0u8; 18];
                    let same_vid_pid = (&file)
                        .read_exact(&mut desc)
                        .ok()
                        .filter(|_| desc[1] == 1)
                        .is_some_and(|_| {
                            let vid = u16::from_ne_bytes([desc[8], desc[9]]);
                            let pid = u16::from_ne_bytes([desc[10], desc[11]]);
                            vid == self.info.vendor_id && pid == self.info.product_id
                        });
                    let same_serial = self.serial.as_deref().is_none_or(|ser| {
                        verify_sysfs_device_serial_at(&self.sysfs_path, self.bus, self.addr, ser)
                    });
                    if same_vid_pid && same_serial {
                        let reopen_fd = file.as_raw_fd();
                        if read_sysfs_active_config(&self.sysfs_path) != Some(self.initial_config) {
                            let mut cfg: libc::c_uint = self.initial_config as libc::c_uint;
                            let _ = unsafe { ioctl_ptr(reopen_fd, USBDEVFS_SETCONFIGURATION, &mut cfg) };
                        }
                        Self::reattach_detached_on_fd(reopen_fd, &mut self.detached_ifaces);
                    } else {
                        self.detached_ifaces.clear();
                    }
                } else {
                    self.detached_ifaces.clear();
                }
            }
            return;
        };

        // Release both tracked claims and any interface numbers in the active config
        // (guards against kernel usbfs auto-claims wedging SETCONFIGURATION or RESET).
        let mut to_release = std::mem::take(&mut self.claimed_ifaces);
        for ifno in self.interfaces_for_config(self.active_config) {
            if !to_release.contains(&ifno) {
                to_release.push(ifno);
            }
        }
        for ifno in to_release {
            let mut num: libc::c_uint = ifno;
            let _ = unsafe { ioctl_ptr(fd, USBDEVFS_RELEASEINTERFACE, &mut num) };
        }
        if reattach_drivers {
            // Restore the host's initial configuration whenever the guest changed it
            // (including to/from config 0) before reattaching detached host drivers.
            if self.active_config != self.initial_config {
                let mut cfg: libc::c_uint = self.initial_config as libc::c_uint;
                if unsafe { ioctl_ptr(fd, USBDEVFS_SETCONFIGURATION, &mut cfg) }.is_ok() {
                    self.active_config = self.initial_config;
                }
            }
            Self::reattach_detached_on_fd(fd, &mut self.detached_ifaces);
        }
    }

    fn set_configuration(&mut self, cfg_val: u8) -> UsbTransferResult {
        if cfg_val != 0 && !self.config_ifaces.contains_key(&cfg_val) {
            return UsbTransferResult::Stall;
        }
        self.discard_book(None);
        if self.disconnected {
            return UsbTransferResult::Error;
        }
        let prev_cfg = self.active_config;
        let prev_ifaces = self.interfaces_for_config(prev_cfg);
        self.release_all_interfaces(false);

        // Fetch fresh FD strictly after `discard_book` so a closed FD is never reused.
        let Some(fd) = self.sys.fd() else {
            self.disconnected = true;
            return UsbTransferResult::Error;
        };
        let mut cfg: libc::c_uint = cfg_val as libc::c_uint;
        if let Err(errno) = unsafe { ioctl_ptr(fd, USBDEVFS_SETCONFIGURATION, &mut cfg) } {
            if is_disconnect_errno(errno) {
                self.mark_disconnected_and_close(true);
                return UsbTransferResult::Error;
            }
            if matches!(errno, libc::EBUSY | libc::EINVAL) {
                if self.claim_interfaces(&prev_ifaces).is_err() {
                    self.config_uncertain = true;
                    self.release_all_interfaces(false);
                    self.mark_disconnected_and_close(false);
                }
            } else {
                // Resulting device configuration is uncertain (e.g. ENOMEM/EIO); fail closed
                // rather than operating with guessed active_config or unclaimed interfaces.
                self.config_uncertain = true;
                self.release_all_interfaces(false);
                self.mark_disconnected_and_close(false);
            }
            return map_submit_or_ctrl_errno(errno);
        }

        self.active_config = cfg_val;
        if cfg_val != 0 {
            let new_ifaces = self.interfaces_for_config(cfg_val);
            if self.claim_interfaces(&new_ifaces).is_err() {
                self.release_all_interfaces(false);
                self.mark_disconnected_and_close(false);
                return UsbTransferResult::Error;
            }
        }
        UsbTransferResult::Completed(0)
    }
}

impl Drop for LinuxUsbdevfsDevice {
    fn drop(&mut self) {
        self.discard_book(None);
        self.release_all_interfaces(true);
    }
}

impl UsbDevice for LinuxUsbdevfsDevice {
    fn info(&self) -> UsbDeviceInfo {
        self.info.clone()
    }

    fn reset(&mut self) {
        self.discard_book(None);
        if self.disconnected {
            return;
        }
        self.release_all_interfaces(false);
        if let Some(fd) = self.sys.fd() {
            if let Err(errno) = unsafe { ioctl_none(fd, USBDEVFS_RESET) } {
                if is_disconnect_errno(errno) {
                    self.mark_disconnected_and_close(true);
                    return;
                }
            }
        }
        let target_ifaces = self.interfaces_for_config(self.active_config);
        if self.claim_interfaces(&target_ifaces).is_err() {
            self.release_all_interfaces(false);
            self.mark_disconnected_and_close(false);
        }
    }

    fn control_transfer(&mut self, setup: &SetupPacket, data: &mut [u8]) -> UsbTransferResult {
        let tok = self.alloc_fallback_token();
        self.control_transfer_with_token(tok, setup, data)
    }

    fn control_transfer_with_token(
        &mut self,
        td_token: u64,
        setup: &SetupPacket,
        data: &mut [u8],
    ) -> UsbTransferResult {
        if self.disconnected || self.sys.fd().is_none() {
            return UsbTransferResult::Error;
        }
        if setup.req_type() == USB_TYPE_STANDARD {
            match setup.b_request {
                USB_REQ_SET_ADDRESS => return UsbTransferResult::Completed(0),
                USB_REQ_SET_CONFIGURATION => {
                    return self.set_configuration((setup.w_value & 0xff) as u8);
                }
                USB_REQ_SET_INTERFACE => {
                    self.discard_book(None);
                    let Some(fd) = self.sys.fd() else {
                        self.disconnected = true;
                        return UsbTransferResult::Error;
                    };
                    let mut req = UsbdevfsSetInterface {
                        interface: setup.w_index as libc::c_uint,
                        altsetting: setup.w_value as libc::c_uint,
                    };
                    return match unsafe { ioctl_ptr(fd, USBDEVFS_SETINTERFACE, &mut req) } {
                        Ok(()) => UsbTransferResult::Completed(0),
                        Err(errno) => {
                            if is_disconnect_errno(errno) {
                                self.mark_disconnected_and_close(true);
                            }
                            map_submit_or_ctrl_errno(errno)
                        }
                    };
                }
                USB_REQ_CLEAR_FEATURE if setup.recipient() == 2 && setup.w_value == 0 => {
                    let ep_addr = (setup.w_index & 0xff) as u8;
                    self.discard_book(Some(ep_addr));
                    let Some(fd) = self.sys.fd() else {
                        self.disconnected = true;
                        return UsbTransferResult::Error;
                    };
                    let mut ep: libc::c_uint = ep_addr as libc::c_uint;
                    return match unsafe { ioctl_ptr(fd, USBDEVFS_CLEAR_HALT, &mut ep) } {
                        Ok(()) => UsbTransferResult::Completed(0),
                        Err(errno) => {
                            if is_disconnect_errno(errno) {
                                self.mark_disconnected_and_close(true);
                            }
                            map_submit_or_ctrl_errno(errno)
                        }
                    };
                }
                _ => {}
            }
        }

        match self
            .urb_book
            .submit_or_reap_control(&mut self.sys, td_token, setup, data)
        {
            SubmitOutcome::Result(res) => res,
            SubmitOutcome::Disconnected => {
                self.mark_disconnected_and_close(true);
                UsbTransferResult::Error
            }
            SubmitOutcome::Unreapable => {
                self.mark_disconnected_and_close(false);
                UsbTransferResult::Error
            }
        }
    }

    fn data_transfer(
        &mut self,
        ep_addr: u8,
        kind: UsbEndpointKind,
        data: &mut [u8],
    ) -> UsbTransferResult {
        let tok = self.alloc_fallback_token();
        self.data_transfer_with_token(tok, ep_addr, kind, data)
    }

    fn data_transfer_with_token(
        &mut self,
        td_token: u64,
        ep_addr: u8,
        kind: UsbEndpointKind,
        data: &mut [u8],
    ) -> UsbTransferResult {
        if self.disconnected || self.sys.fd().is_none() {
            return UsbTransferResult::Error;
        }
        match self
            .urb_book
            .submit_or_reap_data(&mut self.sys, td_token, ep_addr, kind, data)
        {
            SubmitOutcome::Result(res) => res,
            SubmitOutcome::Disconnected => {
                self.mark_disconnected_and_close(true);
                UsbTransferResult::Error
            }
            SubmitOutcome::Unreapable => {
                self.mark_disconnected_and_close(false);
                UsbTransferResult::Error
            }
        }
    }

    fn clear_halt(&mut self, ep_addr: u8) {
        self.discard_book(Some(ep_addr));
        if let Some(fd) = self.sys.fd() {
            let mut ep: libc::c_uint = ep_addr as libc::c_uint;
            if let Err(errno) = unsafe { ioctl_ptr(fd, USBDEVFS_CLEAR_HALT, &mut ep) } {
                if is_disconnect_errno(errno) {
                    self.mark_disconnected_and_close(true);
                }
            }
        }
    }

    fn cancel_endpoint(&mut self, ep_addr: u8) {
        self.discard_book(Some(ep_addr));
    }

    fn cancel_all(&mut self) {
        self.discard_book(None);
    }

    fn poll_completions(&mut self) {
        if self.disconnected {
            return;
        }
        if self.urb_book.reap_all_ready(&mut self.sys) == ReapStatus::Disconnected {
            self.mark_disconnected_and_close(true);
        }
    }

    fn has_ready_transfer(&self, ep_addr: u8) -> bool {
        self.urb_book.has_completion(ep_addr)
    }

    fn has_pending_interrupt(&self, ep_addr: u8) -> bool {
        self.has_ready_transfer(ep_addr)
    }

    fn poll_fd(&self) -> Option<RawFd> {
        if self.disconnected {
            None
        } else {
            self.sys.fd()
        }
    }

    fn is_disconnected(&self) -> bool {
        self.disconnected
    }
}
