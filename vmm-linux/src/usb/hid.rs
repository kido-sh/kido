//! Virtual USB 2.0 HID device with standard Tablet and Multi-Touch Digitizer
//! (`Usage Page 0x0D`, `Usage 0x04` Touch Screen, up to 10 contacts) modes.

use std::collections::VecDeque;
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

pub const VIRTUAL_HID_VENDOR_ID: u16 = 0x1b36;
pub const VIRTUAL_HID_PRODUCT_TABLET: u16 = 0x0101;
pub const VIRTUAL_HID_PRODUCT_MULTITOUCH: u16 = 0x0102;

pub const VIRTUAL_HID_EP_IN: u8 = 0x81;
pub const VIRTUAL_HID_MAX_PACKET: u16 = 64;

/// Maximum simultaneous contacts exposed by the Multi-Touch Digitizer report descriptor.
pub const MAX_TOUCH_CONTACTS: u8 = 10;
pub const TOUCH_REPORT_ID_INPUT: u8 = 1;
pub const TOUCH_REPORT_ID_MAX_COUNT: u8 = 2;
/// 1B Report ID + 10 * 6B contact slots + 1B Contact Count + 2B Scan Time = 64 bytes.
pub const TOUCH_INPUT_REPORT_BYTES: usize = 1 + (MAX_TOUCH_CONTACTS as usize) * 6 + 1 + 2;
pub const TABLET_INPUT_REPORT_BYTES: usize = 6;

#[allow(dead_code)]
const MAX_QUEUED_REPORTS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum VirtualHidMode {
    Tablet,
    MultiTouch,
}

/// One touch contact for a USB HID Multi-Touch Digitizer frame.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[allow(dead_code)]
pub struct TouchContact {
    pub id: u8,
    pub tip_down: bool,
    pub in_range: bool,
    /// Normalized X coordinate (`0..=32767`).
    pub x: u16,
    /// Normalized Y coordinate (`0..=32767`).
    pub y: u16,
}

type PushWakeCallback = Arc<dyn Fn() + Send + Sync>;

/// Thread-safe handle allowing host input bridges or tests to enqueue HID reports
/// into a `VirtualHidDevice` attached to an xHCI controller.
#[derive(Clone)]
#[allow(dead_code)]
pub struct VirtualHidHandle {
    mode: VirtualHidMode,
    queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
    last_report: Arc<Mutex<Vec<u8>>>,
    on_push: Arc<Mutex<Option<PushWakeCallback>>>,
}

#[allow(dead_code)]
impl VirtualHidHandle {
    /// Registers a wake callback invoked whenever a new HID report is enqueued.
    pub fn set_on_push(&self, cb: PushWakeCallback) {
        *self.on_push.lock().unwrap() = Some(cb);
    }

    pub fn push_raw_report(&self, report: Vec<u8>) {
        *self.last_report.lock().unwrap() = report.clone();
        {
            let mut q = self.queue.lock().unwrap();
            if q.len() >= MAX_QUEUED_REPORTS {
                q.pop_front();
            }
            q.push_back(report);
        }
        let cb = self.on_push.lock().unwrap().clone();
        if let Some(wake) = cb {
            wake();
        }
    }

    /// Encodes and enqueues a 6-byte USB HID Tablet input report.
    pub fn push_tablet_report(&self, buttons: u8, x: u16, y: u16, wheel: i8) {
        debug_assert_eq!(self.mode, VirtualHidMode::Tablet);
        let mut buf = [0u8; TABLET_INPUT_REPORT_BYTES];
        buf[0] = buttons & 0x07;
        buf[1..3].copy_from_slice(&x.min(32767).to_le_bytes());
        buf[3..5].copy_from_slice(&y.min(32767).to_le_bytes());
        buf[5] = wheel as u8;
        self.push_raw_report(buf.to_vec());
    }

    /// Encodes and enqueues a 64-byte USB HID Multi-Touch Digitizer input frame
    /// (up to `MAX_TOUCH_CONTACTS` parallel finger contacts).
    pub fn push_touch_frame(&self, contacts: &[TouchContact], scan_time_100us: u16) {
        debug_assert_eq!(self.mode, VirtualHidMode::MultiTouch);
        let mut buf = vec![0u8; TOUCH_INPUT_REPORT_BYTES];
        buf[0] = TOUCH_REPORT_ID_INPUT;
        let count = contacts.len().min(MAX_TOUCH_CONTACTS as usize);
        for (i, c) in contacts.iter().take(count).enumerate() {
            let off = 1 + i * 6;
            let mut flags = 0u8;
            if c.tip_down {
                flags |= 0x01;
            }
            if c.in_range {
                flags |= 0x02;
            }
            buf[off] = flags;
            buf[off + 1] = c.id.min(MAX_TOUCH_CONTACTS - 1);
            buf[off + 2..off + 4].copy_from_slice(&c.x.min(32767).to_le_bytes());
            buf[off + 4..off + 6].copy_from_slice(&c.y.min(32767).to_le_bytes());
        }
        buf[1 + (MAX_TOUCH_CONTACTS as usize) * 6] = count as u8;
        let st_off = 1 + (MAX_TOUCH_CONTACTS as usize) * 6 + 1;
        buf[st_off..st_off + 2].copy_from_slice(&scan_time_100us.to_le_bytes());
        self.push_raw_report(buf);
    }

    pub fn pending_len(&self) -> usize {
        self.queue.lock().unwrap().len()
    }
}

/// Builds the USB HID Report Descriptor for a standard 3-button absolute Tablet.
pub fn build_tablet_report_descriptor() -> Vec<u8> {
    vec![
        0x05, 0x01, // Usage Page (Generic Desktop)
        0x09, 0x02, // Usage (Mouse)
        0xa1, 0x01, // Collection (Application)
        0x09, 0x01, //   Usage (Pointer)
        0xa1, 0x00, //   Collection (Physical)
        0x05, 0x09, //     Usage Page (Button)
        0x19, 0x01, //     Usage Minimum (1)
        0x29, 0x03, //     Usage Maximum (3)
        0x15, 0x00, //     Logical Minimum (0)
        0x25, 0x01, //     Logical Maximum (1)
        0x95, 0x03, //     Report Count (3)
        0x75, 0x01, //     Report Size (1)
        0x81, 0x02, //     Input (Data, Var, Abs)
        0x95, 0x01, //     Report Count (1)
        0x75, 0x05, //     Report Size (5)
        0x81, 0x03, //     Input (Const, Var, Abs)
        0x05, 0x01, //     Usage Page (Generic Desktop)
        0x09, 0x30, //     Usage (X)
        0x09, 0x31, //     Usage (Y)
        0x15, 0x00, //     Logical Minimum (0)
        0x26, 0xff, 0x7f, // Logical Maximum (32767)
        0x35, 0x00, //     Physical Minimum (0)
        0x46, 0xff, 0x7f, // Physical Maximum (32767)
        0x75, 0x10, //     Report Size (16)
        0x95, 0x02, //     Report Count (2)
        0x81, 0x02, //     Input (Data, Var, Abs)
        0x35, 0x00, //     Physical Minimum (0) - reset global physical range
        0x45, 0x00, //     Physical Maximum (0)
        0x09, 0x38, //     Usage (Wheel)
        0x15, 0x81, //     Logical Minimum (-127)
        0x25, 0x7f, //     Logical Maximum (127)
        0x75, 0x08, //     Report Size (8)
        0x95, 0x01, //     Report Count (1)
        0x81, 0x06, //     Input (Data, Var, Rel)
        0xc0, //   End Collection
        0xc0, // End Collection
    ]
}

/// Builds a USB HID Multi-Touch Digitizer Report Descriptor (`Usage Page 0x0D` Digitizers,
/// `Usage 0x04` Touch Screen) with `MAX_TOUCH_CONTACTS` (10) parallel Finger collections,
/// Contact Count (`0x54`), Scan Time (`0x56`), and Contact Count Maximum (`0x55`) Feature report.
pub fn build_multitouch_report_descriptor() -> Vec<u8> {
    let mut desc = Vec::with_capacity(512);
    // Top-level Touch Screen Application Collection
    desc.extend_from_slice(&[
        0x05, 0x0d, // Usage Page (Digitizers)
        0x09, 0x04, // Usage (Touch Screen)
        0xa1, 0x01, // Collection (Application)
        0x85, TOUCH_REPORT_ID_INPUT, // Report ID (1)
    ]);

    // 10 parallel Finger Logical Collections (6 bytes each)
    for _ in 0..MAX_TOUCH_CONTACTS {
        desc.extend_from_slice(&[
            0x05, 0x0d, // Usage Page (Digitizers)
            0x09, 0x22, // Usage (Finger)
            0xa1, 0x02, // Collection (Logical)
            0x09, 0x42, //   Usage (Tip Switch)
            0x09, 0x32, //   Usage (In Range)
            0x15, 0x00, //   Logical Minimum (0)
            0x25, 0x01, //   Logical Maximum (1)
            0x75, 0x01, //   Report Size (1)
            0x95, 0x02, //   Report Count (2)
            0x81, 0x02, //   Input (Data, Var, Abs)
            0x75, 0x06, //   Report Size (6)
            0x95, 0x01, //   Report Count (1)
            0x81, 0x03, //   Input (Const, Var, Abs)
            0x09, 0x51, //   Usage (Contact Identifier)
            0x15, 0x00, //   Logical Minimum (0)
            0x25, MAX_TOUCH_CONTACTS - 1, // Logical Maximum (9)
            0x75, 0x08, //   Report Size (8)
            0x95, 0x01, //   Report Count (1)
            0x81, 0x02, //   Input (Data, Var, Abs)
            0x05, 0x01, //   Usage Page (Generic Desktop)
            0x09, 0x30, //   Usage (X)
            0x09, 0x31, //   Usage (Y)
            0x15, 0x00, //   Logical Minimum (0)
            0x26, 0xff, 0x7f, // Logical Maximum (32767)
            0x35, 0x00, //   Physical Minimum (0)
            0x46, 0xff, 0x7f, // Physical Maximum (32767)
            0x75, 0x10, //   Report Size (16)
            0x95, 0x02, //   Report Count (2)
            0x81, 0x02, //   Input (Data, Var, Abs)
            0x35, 0x00, //   Physical Minimum (0) - reset before next collection/usage
            0x45, 0x00, //   Physical Maximum (0)
            0xc0, // End Collection (Logical)
        ]);
    }

    // Contact Count (0x54) + Scan Time (0x56)
    desc.extend_from_slice(&[
        0x05, 0x0d, // Usage Page (Digitizers)
        0x09, 0x54, // Usage (Contact Count)
        0x15, 0x00, // Logical Minimum (0)
        0x25, MAX_TOUCH_CONTACTS, // Logical Maximum (10)
        0x75, 0x08, // Report Size (8)
        0x95, 0x01, // Report Count (1)
        0x81, 0x02, // Input (Data, Var, Abs)
        0x09, 0x56, // Usage (Scan Time)
        0x55, 0x0c, // Unit Exponent (-4 => 100 us)
        0x66, 0x01, 0x10, // Unit (Seconds)
        0x15, 0x00, // Logical Minimum (0)
        0x27, 0xff, 0xff, 0x00, 0x00, // Logical Maximum (65535)
        0x75, 0x10, // Report Size (16)
        0x95, 0x01, // Report Count (1)
        0x81, 0x02, // Input (Data, Var, Abs)
        // Reset Unit / Unit Exponent global items before Feature Report ID 2
        0x55, 0x00, // Unit Exponent (0)
        0x65, 0x00, // Unit (None)
        // Feature Report ID 2: Contact Count Maximum (0x55)
        0x85, TOUCH_REPORT_ID_MAX_COUNT, // Report ID (2)
        0x09, 0x55, // Usage (Contact Count Maximum)
        0x15, 0x00, // Logical Minimum (0)
        0x25, MAX_TOUCH_CONTACTS, // Logical Maximum (10)
        0x75, 0x08, // Report Size (8)
        0x95, 0x01, // Report Count (1)
        0xb1, 0x02, // Feature (Data, Var, Abs)
        0xc0, // End Collection (Application)
    ]);
    desc
}

/// Virtual USB 2.0 High-Speed HID device (Tablet or 10-contact Multi-Touch Digitizer).
pub struct VirtualHidDevice {
    mode: VirtualHidMode,
    report_desc: Vec<u8>,
    address: u8,
    configuration: u8,
    alt_setting: u8,
    idle_rate: u8,
    protocol: u8,
    remote_wakeup: bool,
    ep_halted: bool,
    queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
    last_report: Arc<Mutex<Vec<u8>>>,
}

impl VirtualHidDevice {
    pub fn new(mode: VirtualHidMode) -> (Self, VirtualHidHandle) {
        let (report_desc, default_report) = match mode {
            VirtualHidMode::Tablet => (
                build_tablet_report_descriptor(),
                vec![0u8; TABLET_INPUT_REPORT_BYTES],
            ),
            VirtualHidMode::MultiTouch => {
                let mut r = vec![0u8; TOUCH_INPUT_REPORT_BYTES];
                r[0] = TOUCH_REPORT_ID_INPUT;
                (build_multitouch_report_descriptor(), r)
            }
        };
        let queue = Arc::new(Mutex::new(VecDeque::new()));
        let last_report = Arc::new(Mutex::new(default_report));
        let handle = VirtualHidHandle {
            mode,
            queue: Arc::clone(&queue),
            last_report: Arc::clone(&last_report),
            on_push: Arc::new(Mutex::new(None)),
        };
        let dev = Self {
            mode,
            report_desc,
            address: 0,
            configuration: 0,
            alt_setting: 0,
            idle_rate: 0,
            protocol: 1, // Report protocol
            remote_wakeup: false,
            ep_halted: false,
            queue,
            last_report,
        };
        (dev, handle)
    }

    pub fn new_multitouch() -> (Self, VirtualHidHandle) {
        Self::new(VirtualHidMode::MultiTouch)
    }

    #[allow(dead_code)]
    pub fn new_tablet() -> (Self, VirtualHidHandle) {
        Self::new(VirtualHidMode::Tablet)
    }

    fn product_id(&self) -> u16 {
        match self.mode {
            VirtualHidMode::Tablet => VIRTUAL_HID_PRODUCT_TABLET,
            VirtualHidMode::MultiTouch => VIRTUAL_HID_PRODUCT_MULTITOUCH,
        }
    }

    fn product_name(&self) -> &'static str {
        match self.mode {
            VirtualHidMode::Tablet => "Kido Virtual USB Tablet",
            VirtualHidMode::MultiTouch => "Kido Virtual Multi-Touch Digitizer",
        }
    }

    fn device_descriptor(&self) -> [u8; 18] {
        let vid = VIRTUAL_HID_VENDOR_ID.to_le_bytes();
        let pid = self.product_id().to_le_bytes();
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

    fn config_descriptor(&self) -> [u8; 34] {
        let total_len: u16 = 34;
        let tl = total_len.to_le_bytes();
        let mps = VIRTUAL_HID_MAX_PACKET.to_le_bytes();
        let hid = self.hid_descriptor();
        let mut out = [0u8; 34];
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
        // Interface Descriptor (9 bytes)
        out[9..18].copy_from_slice(&[
            9,
            USB_DESC_INTERFACE,
            0,    // bInterfaceNumber
            0,    // bAlternateSetting
            1,    // bNumEndpoints
            0x03, // bInterfaceClass = HID
            0x00, // bInterfaceSubClass = None
            0x00, // bInterfaceProtocol = None
            0,    // iInterface
        ]);
        // HID Descriptor (9 bytes)
        out[18..27].copy_from_slice(&hid);
        // Endpoint Descriptor (7 bytes): EP1 IN Interrupt
        out[27..34].copy_from_slice(&[
            7,
            USB_DESC_ENDPOINT,
            VIRTUAL_HID_EP_IN,
            0x03, // Interrupt
            mps[0],
            mps[1],
            4, // bInterval (1 ms at HS)
        ]);
        out
    }

    fn copy_out(src: &[u8], dst: &mut [u8]) -> UsbTransferResult {
        let n = src.len().min(dst.len());
        dst[..n].copy_from_slice(&src[..n]);
        UsbTransferResult::Completed(n)
    }

    fn handle_get_descriptor(&self, setup: &SetupPacket, data: &mut [u8]) -> UsbTransferResult {
        let desc_type = (setup.w_value >> 8) as u8;
        let desc_index = (setup.w_value & 0xff) as u8;
        match desc_type {
            USB_DESC_DEVICE => Self::copy_out(&self.device_descriptor(), data),
            USB_DESC_CONFIGURATION => Self::copy_out(&self.config_descriptor(), data),
            USB_DESC_DEVICE_QUALIFIER => Self::copy_out(&self.device_qualifier_descriptor(), data),
            USB_DESC_HID => Self::copy_out(&self.hid_descriptor(), data),
            USB_DESC_HID_REPORT => Self::copy_out(&self.report_desc, data),
            USB_DESC_STRING => match desc_index {
                0 => Self::copy_out(&[4, USB_DESC_STRING, 0x09, 0x04], data),
                1 => Self::copy_out(&encode_usb_string_desc("Kido"), data),
                2 => Self::copy_out(&encode_usb_string_desc(self.product_name()), data),
                3 => Self::copy_out(&encode_usb_string_desc("000001"), data),
                _ => UsbTransferResult::Stall,
            },
            _ => UsbTransferResult::Stall,
        }
    }
}

impl UsbDevice for VirtualHidDevice {
    fn info(&self) -> UsbDeviceInfo {
        UsbDeviceInfo {
            vendor_id: VIRTUAL_HID_VENDOR_ID,
            product_id: self.product_id(),
            speed: UsbSpeed::High,
            name: self.product_name().to_string(),
        }
    }

    fn reset(&mut self) {
        self.address = 0;
        self.configuration = 0;
        self.alt_setting = 0;
        self.idle_rate = 0;
        self.protocol = 1;
        self.remote_wakeup = false;
        self.ep_halted = false;
        self.queue.lock().unwrap().clear();
    }

    fn set_address(&mut self, addr: u8) {
        self.address = addr;
    }

    fn control_transfer(&mut self, setup: &SetupPacket, data: &mut [u8]) -> UsbTransferResult {
        match setup.req_type() {
            USB_TYPE_STANDARD => match setup.b_request {
                USB_REQ_GET_DESCRIPTOR => self.handle_get_descriptor(setup, data),
                USB_REQ_GET_STATUS => match setup.recipient() {
                    0 => {
                        if setup.w_index != 0 {
                            return UsbTransferResult::Stall;
                        }
                        let flags = if self.remote_wakeup { 0x02 } else { 0x00 };
                        Self::copy_out(&[flags, 0x00], data)
                    }
                    1 => {
                        if setup.w_index != 0 {
                            return UsbTransferResult::Stall;
                        }
                        Self::copy_out(&[0x00, 0x00], data)
                    }
                    2 => {
                        if setup.w_index == 0 {
                            Self::copy_out(&[0x00, 0x00], data)
                        } else if setup.w_index == VIRTUAL_HID_EP_IN as u16 {
                            Self::copy_out(&[u8::from(self.ep_halted), 0x00], data)
                        } else {
                            UsbTransferResult::Stall
                        }
                    }
                    _ => UsbTransferResult::Stall,
                },
                USB_REQ_CLEAR_FEATURE => match setup.recipient() {
                    0 if setup.w_value == 1 && setup.w_index == 0 => {
                        self.remote_wakeup = false;
                        UsbTransferResult::Completed(0)
                    }
                    2 if setup.w_value == 0 => {
                        if setup.w_index == VIRTUAL_HID_EP_IN as u16 {
                            self.ep_halted = false;
                            UsbTransferResult::Completed(0)
                        } else if setup.w_index == 0 {
                            UsbTransferResult::Completed(0)
                        } else {
                            UsbTransferResult::Stall
                        }
                    }
                    _ => UsbTransferResult::Stall,
                },
                USB_REQ_SET_FEATURE => match setup.recipient() {
                    0 if setup.w_value == 1 && setup.w_index == 0 => {
                        self.remote_wakeup = true;
                        UsbTransferResult::Completed(0)
                    }
                    2 if setup.w_value == 0 => {
                        if setup.w_index == VIRTUAL_HID_EP_IN as u16 {
                            self.ep_halted = true;
                            UsbTransferResult::Completed(0)
                        } else if setup.w_index == 0 {
                            UsbTransferResult::Completed(0)
                        } else {
                            UsbTransferResult::Stall
                        }
                    }
                    _ => UsbTransferResult::Stall,
                },
                USB_REQ_SET_ADDRESS => {
                    self.address = (setup.w_value & 0x7f) as u8;
                    UsbTransferResult::Completed(0)
                }
                USB_REQ_GET_CONFIGURATION => Self::copy_out(&[self.configuration], data),
                USB_REQ_SET_CONFIGURATION => {
                    let cfg = (setup.w_value & 0xff) as u8;
                    if cfg > 1 {
                        return UsbTransferResult::Stall;
                    }
                    self.configuration = cfg;
                    self.ep_halted = false;
                    UsbTransferResult::Completed(0)
                }
                USB_REQ_GET_INTERFACE => {
                    if setup.w_index != 0 {
                        return UsbTransferResult::Stall;
                    }
                    Self::copy_out(&[self.alt_setting], data)
                }
                USB_REQ_SET_INTERFACE => {
                    if setup.w_index != 0 || setup.w_value != 0 {
                        return UsbTransferResult::Stall;
                    }
                    self.alt_setting = 0;
                    UsbTransferResult::Completed(0)
                }
                _ => UsbTransferResult::Stall,
            },
            USB_TYPE_CLASS => match setup.b_request {
                HID_REQ_GET_REPORT => {
                    let report_type = (setup.w_value >> 8) as u8;
                    let report_id = (setup.w_value & 0xff) as u8;
                    match self.mode {
                        VirtualHidMode::MultiTouch => match (report_type, report_id) {
                            (3, TOUCH_REPORT_ID_MAX_COUNT) => Self::copy_out(
                                &[TOUCH_REPORT_ID_MAX_COUNT, MAX_TOUCH_CONTACTS],
                                data,
                            ),
                            (1, TOUCH_REPORT_ID_INPUT) => {
                                let last = self.last_report.lock().unwrap().clone();
                                Self::copy_out(&last, data)
                            }
                            _ => UsbTransferResult::Stall,
                        },
                        VirtualHidMode::Tablet => {
                            if report_type == 1 && report_id == 0 {
                                let last = self.last_report.lock().unwrap().clone();
                                Self::copy_out(&last, data)
                            } else {
                                UsbTransferResult::Stall
                            }
                        }
                    }
                }
                HID_REQ_GET_IDLE => Self::copy_out(&[self.idle_rate], data),
                HID_REQ_GET_PROTOCOL => Self::copy_out(&[self.protocol], data),
                HID_REQ_SET_REPORT => UsbTransferResult::Completed(data.len()),
                HID_REQ_SET_IDLE => {
                    self.idle_rate = (setup.w_value >> 8) as u8;
                    UsbTransferResult::Completed(0)
                }
                HID_REQ_SET_PROTOCOL => {
                    self.protocol = (setup.w_value & 0xff) as u8;
                    UsbTransferResult::Completed(0)
                }
                _ => UsbTransferResult::Stall,
            },
            _ => UsbTransferResult::Stall,
        }
    }

    fn data_transfer(
        &mut self,
        ep_addr: u8,
        _kind: UsbEndpointKind,
        data: &mut [u8],
    ) -> UsbTransferResult {
        if ep_addr != VIRTUAL_HID_EP_IN {
            return UsbTransferResult::Stall;
        }
        if self.ep_halted {
            return UsbTransferResult::Stall;
        }
        let Some(report) = self.queue.lock().unwrap().pop_front() else {
            return UsbTransferResult::Nak;
        };
        let n = report.len().min(data.len());
        data[..n].copy_from_slice(&report[..n]);
        UsbTransferResult::Completed(n)
    }

    fn clear_halt(&mut self, ep_addr: u8) {
        if ep_addr == VIRTUAL_HID_EP_IN {
            self.ep_halted = false;
        }
    }

    fn has_pending_interrupt(&self, ep_addr: u8) -> bool {
        ep_addr == VIRTUAL_HID_EP_IN && !self.queue.lock().unwrap().is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multitouch_report_descriptor_has_digitizer_touchscreen_and_10_contacts() {
        let desc = build_multitouch_report_descriptor();
        // Starts with Usage Page (Digitizers 0x0D), Usage (Touch Screen 0x04), Collection (App)
        assert_eq!(&desc[0..6], &[0x05, 0x0d, 0x09, 0x04, 0xa1, 0x01]);
        // Contains 10 Finger collections (0x09, 0x22, 0xa1, 0x02)
        let finger_count = desc
            .windows(4)
            .filter(|w| *w == [0x09, 0x22, 0xa1, 0x02])
            .count();
        assert_eq!(finger_count, MAX_TOUCH_CONTACTS as usize);
        // Contains Tip Switch (0x42), Contact Identifier (0x51), Contact Count (0x54),
        // Scan Time (0x56), and Contact Count Maximum (0x55)
        assert!(desc.windows(2).any(|w| w == [0x09, 0x42]));
        assert!(desc.windows(2).any(|w| w == [0x09, 0x51]));
        assert!(desc.windows(2).any(|w| w == [0x09, 0x54]));
        assert!(desc.windows(2).any(|w| w == [0x09, 0x55]));
        assert!(desc.windows(2).any(|w| w == [0x09, 0x56]));
        // Ends with End Collection (0xC0)
        assert_eq!(*desc.last().unwrap(), 0xc0);
    }

    #[test]
    fn virtual_hid_standard_and_class_requests_and_touch_frames() {
        let (mut dev, handle) = VirtualHidDevice::new_multitouch();

        // GET_DESCRIPTOR (Device)
        let setup_dev = SetupPacket {
            bm_request_type: 0x80,
            b_request: USB_REQ_GET_DESCRIPTOR,
            w_value: (USB_DESC_DEVICE as u16) << 8,
            w_index: 0,
            w_length: 18,
        };
        let mut buf = [0u8; 64];
        assert_eq!(
            dev.control_transfer(&setup_dev, &mut buf[..18]),
            UsbTransferResult::Completed(18)
        );
        assert_eq!(buf[0], 18);
        assert_eq!(buf[1], USB_DESC_DEVICE);
        assert_eq!(
            u16::from_le_bytes([buf[8], buf[9]]),
            VIRTUAL_HID_VENDOR_ID
        );
        assert_eq!(
            u16::from_le_bytes([buf[10], buf[11]]),
            VIRTUAL_HID_PRODUCT_MULTITOUCH
        );

        // GET_REPORT Feature ID 2 returns Contact Count Maximum = 10
        let setup_feat = SetupPacket {
            bm_request_type: 0xa1,
            b_request: HID_REQ_GET_REPORT,
            w_value: (3 << 8) | (TOUCH_REPORT_ID_MAX_COUNT as u16),
            w_index: 0,
            w_length: 2,
        };
        let mut feat = [0u8; 2];
        assert_eq!(
            dev.control_transfer(&setup_feat, &mut feat),
            UsbTransferResult::Completed(2)
        );
        assert_eq!(feat, [TOUCH_REPORT_ID_MAX_COUNT, MAX_TOUCH_CONTACTS]);

        // Empty Interrupt IN returns Nak
        let mut report = [0u8; TOUCH_INPUT_REPORT_BYTES];
        assert_eq!(
            dev.data_transfer(VIRTUAL_HID_EP_IN, UsbEndpointKind::Interrupt, &mut report),
            UsbTransferResult::Nak
        );

        // Enqueue a 2-finger touch frame and read it via EP1 IN
        handle.push_touch_frame(
            &[
                TouchContact {
                    id: 0,
                    tip_down: true,
                    in_range: true,
                    x: 1000,
                    y: 2000,
                },
                TouchContact {
                    id: 1,
                    tip_down: true,
                    in_range: true,
                    x: 20000,
                    y: 15000,
                },
            ],
            0x1234,
        );
        assert!(dev.has_pending_interrupt(VIRTUAL_HID_EP_IN));
        assert_eq!(
            dev.data_transfer(VIRTUAL_HID_EP_IN, UsbEndpointKind::Interrupt, &mut report),
            UsbTransferResult::Completed(TOUCH_INPUT_REPORT_BYTES)
        );
        assert_eq!(report[0], TOUCH_REPORT_ID_INPUT);
        assert_eq!(report[1], 0x03); // tip_down | in_range
        assert_eq!(report[2], 0);
        assert_eq!(u16::from_le_bytes([report[3], report[4]]), 1000);
        assert_eq!(u16::from_le_bytes([report[5], report[6]]), 2000);
        assert_eq!(report[61], 2); // Contact Count = 2
        assert_eq!(u16::from_le_bytes([report[62], report[63]]), 0x1234);

        // Tablet mode smoke test
        let (mut tab, tab_handle) = VirtualHidDevice::new_tablet();
        tab_handle.push_tablet_report(0x01, 12345, 23456, -3);
        assert_eq!(tab_handle.pending_len(), 1);
        let mut tab_buf = [0u8; TABLET_INPUT_REPORT_BYTES];
        assert_eq!(
            tab.data_transfer(VIRTUAL_HID_EP_IN, UsbEndpointKind::Interrupt, &mut tab_buf),
            UsbTransferResult::Completed(TABLET_INPUT_REPORT_BYTES)
        );
        assert_eq!(tab_buf[0], 0x01);
        assert_eq!(u16::from_le_bytes([tab_buf[1], tab_buf[2]]), 12345);
        assert_eq!(u16::from_le_bytes([tab_buf[3], tab_buf[4]]), 23456);
        assert_eq!(tab_buf[5] as i8, -3);
    }

    #[test]
    fn hid_global_items_reset_and_status_and_unknown_report_id_stall() {
        // Verify tablet descriptor resets Physical Min/Max (0x35, 0x00, 0x45, 0x00) before Wheel.
        let tab_desc = build_tablet_report_descriptor();
        let wheel_pos = tab_desc
            .windows(2)
            .position(|w| w == [0x09, 0x38])
            .expect("Wheel usage present");
        let phys_reset_pos = tab_desc[..wheel_pos]
            .windows(4)
            .position(|w| w == [0x35, 0x00, 0x45, 0x00])
            .expect("Physical Min/Max reset before Wheel");
        assert!(phys_reset_pos < wheel_pos);

        // Verify multi-touch descriptor resets Physical Min/Max in all 10 Finger collections
        // and resets Unit Exponent/Unit (0x55, 0x00, 0x65, 0x00) before Feature Report ID 2.
        let mt_desc = build_multitouch_report_descriptor();
        let phys_resets = mt_desc
            .windows(4)
            .filter(|w| *w == [0x35, 0x00, 0x45, 0x00])
            .count();
        assert_eq!(phys_resets, MAX_TOUCH_CONTACTS as usize);
        let feat_pos = mt_desc
            .windows(2)
            .position(|w| w == [0x85, TOUCH_REPORT_ID_MAX_COUNT])
            .expect("Feature Report ID 2 present");
        let unit_reset_pos = mt_desc[..feat_pos]
            .windows(4)
            .position(|w| w == [0x55, 0x00, 0x65, 0x00])
            .expect("Unit Exponent/Unit reset before Feature Report ID 2");
        assert!(unit_reset_pos < feat_pos);

        let (mut dev, _handle) = VirtualHidDevice::new_multitouch();

        // Unknown report IDs and invalid report types must Stall.
        let bad_report = SetupPacket {
            bm_request_type: 0xa1,
            b_request: HID_REQ_GET_REPORT,
            w_value: (1 << 8) | 99,
            w_index: 0,
            w_length: 64,
        };
        let mut buf = [0u8; 64];
        assert_eq!(
            dev.control_transfer(&bad_report, &mut buf),
            UsbTransferResult::Stall
        );
        let bad_feat_id0 = SetupPacket {
            bm_request_type: 0xa1,
            b_request: HID_REQ_GET_REPORT,
            w_value: 3 << 8,
            w_index: 0,
            w_length: 2,
        };
        assert_eq!(
            dev.control_transfer(&bad_feat_id0, &mut buf[..2]),
            UsbTransferResult::Stall
        );

        // Remote wakeup SET_FEATURE / GET_STATUS / CLEAR_FEATURE tracking.
        let set_rw = SetupPacket {
            bm_request_type: 0x00,
            b_request: USB_REQ_SET_FEATURE,
            w_value: 1,
            w_index: 0,
            w_length: 0,
        };
        assert_eq!(
            dev.control_transfer(&set_rw, &mut []),
            UsbTransferResult::Completed(0)
        );
        let get_dev_status = SetupPacket {
            bm_request_type: 0x80,
            b_request: USB_REQ_GET_STATUS,
            w_value: 0,
            w_index: 0,
            w_length: 2,
        };
        let mut st = [0u8; 2];
        assert_eq!(
            dev.control_transfer(&get_dev_status, &mut st),
            UsbTransferResult::Completed(2)
        );
        assert_eq!(st, [0x02, 0x00]);

        // GET_STATUS with invalid wIndex must Stall for Device, Interface, and Endpoint.
        let bad_ep_status = SetupPacket {
            bm_request_type: 0x82,
            b_request: USB_REQ_GET_STATUS,
            w_value: 0,
            w_index: 0x82,
            w_length: 2,
        };
        assert_eq!(
            dev.control_transfer(&bad_ep_status, &mut st),
            UsbTransferResult::Stall
        );
        let bad_iface_status = SetupPacket {
            bm_request_type: 0x81,
            b_request: USB_REQ_GET_STATUS,
            w_value: 0,
            w_index: 1,
            w_length: 2,
        };
        assert_eq!(
            dev.control_transfer(&bad_iface_status, &mut st),
            UsbTransferResult::Stall
        );
    }
}
