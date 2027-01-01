//! Standard xHCI 1.1 PCIe USB Host Controller (`0x0c0330`), virtual HID devices
//! (Tablet, Multi-Touch Digitizer, and Gamepad), and Linux `usbdevfs` host USB
//! passthrough backend.

pub mod device;
pub mod gamepad;
pub mod hid;
pub mod linux_usbdevfs;
pub mod trb;
pub mod xhci;

pub use linux_usbdevfs::UsbPassthroughSpec;
