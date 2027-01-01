//! USB 2.0/3.0 protocol primitives and clean `UsbDevice` trait abstracting
//! virtual USB devices and host passthrough backends.

/// USB port speed encoded as xHCI Port Speed ID (PSI).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum UsbSpeed {
    Full = 1,
    Low = 2,
    High = 3,
    Super = 4,
    SuperPlus = 5,
}

impl UsbSpeed {
    #[inline]
    pub fn psi(self) -> u32 {
        self as u32
    }

    #[inline]
    pub fn is_usb3(self) -> bool {
        matches!(self, UsbSpeed::Super | UsbSpeed::SuperPlus)
    }
}

/// USB data endpoint transfer category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsbEndpointKind {
    Bulk,
    Interrupt,
}

/// Decoded 8-byte USB Control Setup Packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetupPacket {
    pub bm_request_type: u8,
    pub b_request: u8,
    pub w_value: u16,
    pub w_index: u16,
    pub w_length: u16,
}

impl SetupPacket {
    #[inline]
    pub fn from_u64(param: u64) -> Self {
        let b = param.to_le_bytes();
        Self {
            bm_request_type: b[0],
            b_request: b[1],
            w_value: u16::from_le_bytes([b[2], b[3]]),
            w_index: u16::from_le_bytes([b[4], b[5]]),
            w_length: u16::from_le_bytes([b[6], b[7]]),
        }
    }

    #[allow(dead_code)]
    #[inline]
    pub fn to_u64(self) -> u64 {
        let mut b = [0u8; 8];
        b[0] = self.bm_request_type;
        b[1] = self.b_request;
        b[2..4].copy_from_slice(&self.w_value.to_le_bytes());
        b[4..6].copy_from_slice(&self.w_index.to_le_bytes());
        b[6..8].copy_from_slice(&self.w_length.to_le_bytes());
        u64::from_le_bytes(b)
    }

    #[inline]
    pub fn is_in(&self) -> bool {
        (self.bm_request_type & 0x80) != 0
    }

    #[inline]
    pub fn req_type(&self) -> u8 {
        (self.bm_request_type >> 5) & 0x03
    }

    #[inline]
    pub fn recipient(&self) -> u8 {
        self.bm_request_type & 0x1f
    }
}

// USB 2.0 Chapter 9 request type classes (bmRequestType[6:5])
pub const USB_TYPE_STANDARD: u8 = 0;
pub const USB_TYPE_CLASS: u8 = 1;

// USB 2.0 Chapter 9 standard request codes
pub const USB_REQ_GET_STATUS: u8 = 0x00;
pub const USB_REQ_CLEAR_FEATURE: u8 = 0x01;
pub const USB_REQ_SET_FEATURE: u8 = 0x03;
pub const USB_REQ_SET_ADDRESS: u8 = 0x05;
pub const USB_REQ_GET_DESCRIPTOR: u8 = 0x06;
pub const USB_REQ_GET_CONFIGURATION: u8 = 0x08;
pub const USB_REQ_SET_CONFIGURATION: u8 = 0x09;
pub const USB_REQ_GET_INTERFACE: u8 = 0x0a;
pub const USB_REQ_SET_INTERFACE: u8 = 0x0b;

// USB Descriptor types
pub const USB_DESC_DEVICE: u8 = 0x01;
pub const USB_DESC_CONFIGURATION: u8 = 0x02;
pub const USB_DESC_STRING: u8 = 0x03;
pub const USB_DESC_INTERFACE: u8 = 0x04;
pub const USB_DESC_ENDPOINT: u8 = 0x05;
pub const USB_DESC_DEVICE_QUALIFIER: u8 = 0x06;
pub const USB_DESC_HID: u8 = 0x21;
pub const USB_DESC_HID_REPORT: u8 = 0x22;

// USB HID 1.11 Class-Specific Request Codes (Section 7.2)
pub const HID_REQ_GET_REPORT: u8 = 0x01;
pub const HID_REQ_GET_IDLE: u8 = 0x02;
pub const HID_REQ_GET_PROTOCOL: u8 = 0x03;
pub const HID_REQ_SET_REPORT: u8 = 0x09;
pub const HID_REQ_SET_IDLE: u8 = 0x0a;
pub const HID_REQ_SET_PROTOCOL: u8 = 0x0b;

/// Encodes a UTF-8 string into a USB UTF-16LE String Descriptor (capped at 254 bytes).
pub fn encode_usb_string_desc(s: &str) -> Vec<u8> {
    let utf16: Vec<u16> = s.encode_utf16().collect();
    let total_len = (2 + utf16.len() * 2).min(254);
    let mut out = Vec::with_capacity(total_len);
    out.push(total_len as u8);
    out.push(USB_DESC_STRING);
    for unit in utf16.into_iter().take((total_len - 2) / 2) {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

/// Outcome of a control, bulk, or interrupt transfer against a `UsbDevice`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsbTransferResult {
    /// Transfer succeeded with `usize` bytes transferred.
    Completed(usize),
    /// Device has no data ready yet (Interrupt IN TD remains parked on the ring).
    Nak,
    /// Endpoint returned STALL.
    Stall,
    /// Device returned more data than requested.
    Babble,
    /// Unrecoverable transport/hardware error.
    Error,
}

/// Static identity summary for an attached USB device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbDeviceInfo {
    pub vendor_id: u16,
    pub product_id: u16,
    pub speed: UsbSpeed,
    pub name: String,
}

/// Trait implemented by every USB device attached to an xHCI root-hub port.
pub trait UsbDevice: Send + Sync {
    fn info(&self) -> UsbDeviceInfo;

    fn speed(&self) -> UsbSpeed {
        self.info().speed
    }

    fn reset(&mut self);

    fn set_address(&mut self, _addr: u8) {}

    fn control_transfer(&mut self, setup: &SetupPacket, data: &mut [u8]) -> UsbTransferResult;

    /// Token-tagged control transfer for asynchronous backends (default delegates to `control_transfer`).
    fn control_transfer_with_token(
        &mut self,
        _td_token: u64,
        setup: &SetupPacket,
        data: &mut [u8],
    ) -> UsbTransferResult {
        self.control_transfer(setup, data)
    }

    fn data_transfer(
        &mut self,
        ep_addr: u8,
        kind: UsbEndpointKind,
        data: &mut [u8],
    ) -> UsbTransferResult;

    /// Token-tagged bulk/interrupt transfer for asynchronous backends (default delegates to `data_transfer`).
    fn data_transfer_with_token(
        &mut self,
        _td_token: u64,
        ep_addr: u8,
        kind: UsbEndpointKind,
        data: &mut [u8],
    ) -> UsbTransferResult {
        self.data_transfer(ep_addr, kind, data)
    }

    fn clear_halt(&mut self, _ep_addr: u8) {}

    /// Cancels any in-flight or buffered asynchronous transfers for USB endpoint `ep_addr`
    /// (`0` for EP0 control, `0x01..=0x0f` OUT, `0x81..=0x8f` IN).
    fn cancel_endpoint(&mut self, _ep_addr: u8) {}

    /// Cancels all in-flight and buffered asynchronous transfers across every endpoint.
    fn cancel_all(&mut self) {}

    /// Non-blockingly drains host completion notifications into per-endpoint buffers.
    fn poll_completions(&mut self) {}

    /// Returns true if `ep_addr` has a ready completion or pending interrupt report.
    fn has_ready_transfer(&self, ep_addr: u8) -> bool {
        self.has_pending_interrupt(ep_addr)
    }

    #[allow(dead_code)]
    fn has_pending_interrupt(&self, _ep_addr: u8) -> bool {
        false
    }

    /// Optional pollable host file descriptor (e.g., Linux `usbdevfs` fd signalled on `POLLOUT`).
    #[cfg(unix)]
    fn poll_fd(&self) -> Option<std::os::unix::io::RawFd> {
        None
    }

    /// Returns true once the underlying host device has permanently disconnected
    /// (for example physical USB unplug returning `ENODEV`), signalling xHCI to
    /// detach the root-hub port and emit a Port Status Change event.
    fn is_disconnected(&self) -> bool {
        false
    }
}
