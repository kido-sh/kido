//! Standard xHCI 1.1 PCIe USB Host Controller (`0x0c0330`), virtual HID devices
//! (Tablet, Multi-Touch Digitizer, and Gamepad), and Linux `usbdevfs` host USB
//! passthrough backend.

pub mod device;
pub mod gamepad;
pub mod hid;
pub mod linux_usbdevfs;
pub mod trb;
pub mod xhci;

use std::fmt;

/// Host USB passthrough selector parsed from `--usb-passthrough <vid:pid|bus:addr>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsbPassthroughSpec {
    VidPid { vendor_id: u16, product_id: u16 },
    BusAddr { bus: u8, addr: u8 },
}

impl fmt::Display for UsbPassthroughSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UsbPassthroughSpec::VidPid {
                vendor_id,
                product_id,
            } => write!(f, "{vendor_id:04x}:{product_id:04x}"),
            UsbPassthroughSpec::BusAddr { bus, addr } => write!(f, "{bus}:{addr}"),
        }
    }
}

fn is_hex_alpha(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, b'a'..=b'f' | b'A'..=b'F'))
}

fn parse_hex_u16(raw: &str) -> Option<u16> {
    let trimmed = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if trimmed.is_empty() || trimmed.len() > 4 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u16::from_str_radix(trimmed, 16).ok()
}

fn parse_dec_u8(raw: &str) -> Option<u8> {
    if raw.is_empty() || raw.len() > 3 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u8>().ok()
}

impl UsbPassthroughSpec {
    /// Parses `<vid:pid>` (4-digit hex or `0x`-prefixed hex) or `<bus:addr>` (1..=3 decimal digits).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let Some((lhs, rhs)) = trimmed.split_once(':') else {
            return Err(format!(
                "invalid --usb-passthrough '{raw}' (expected vid:pid or bus:addr)"
            ));
        };
        if lhs.is_empty() || rhs.is_empty() || rhs.contains(':') {
            return Err(format!(
                "invalid --usb-passthrough '{raw}' (expected vid:pid or bus:addr)"
            ));
        }

        let explicit_hex = lhs.starts_with("0x")
            || lhs.starts_with("0X")
            || rhs.starts_with("0x")
            || rhs.starts_with("0X")
            || lhs.len() == 4
            || rhs.len() == 4
            || is_hex_alpha(lhs)
            || is_hex_alpha(rhs);

        if explicit_hex {
            let vendor_id = parse_hex_u16(lhs).ok_or_else(|| {
                format!("invalid vendor ID in --usb-passthrough '{raw}' (expected hex u16)")
            })?;
            let product_id = parse_hex_u16(rhs).ok_or_else(|| {
                format!("invalid product ID in --usb-passthrough '{raw}' (expected hex u16)")
            })?;
            if vendor_id == 0 && product_id == 0 {
                return Err(format!(
                    "invalid --usb-passthrough '{raw}' (0000:0000 is not a valid USB ID)"
                ));
            }
            return Ok(Self::VidPid {
                vendor_id,
                product_id,
            });
        }

        let bus = parse_dec_u8(lhs).ok_or_else(|| {
            format!("invalid bus number in --usb-passthrough '{raw}' (expected 1..=255)")
        })?;
        let addr = parse_dec_u8(rhs).ok_or_else(|| {
            format!("invalid device address in --usb-passthrough '{raw}' (expected 1..=127)")
        })?;
        if bus == 0 || addr == 0 || addr > 127 {
            return Err(format!(
                "invalid --usb-passthrough '{raw}' (bus must be 1..=255 and addr 1..=127)"
            ));
        }
        Ok(Self::BusAddr { bus, addr })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_usb_passthrough_specs() {
        assert_eq!(
            UsbPassthroughSpec::parse("1050:0407").unwrap(),
            UsbPassthroughSpec::VidPid {
                vendor_id: 0x1050,
                product_id: 0x0407,
            }
        );
        assert_eq!(
            UsbPassthroughSpec::parse("0x05ac:0x12a8").unwrap(),
            UsbPassthroughSpec::VidPid {
                vendor_id: 0x05ac,
                product_id: 0x12a8,
            }
        );
        assert_eq!(
            UsbPassthroughSpec::parse("1:5").unwrap(),
            UsbPassthroughSpec::BusAddr { bus: 1, addr: 5 }
        );
        assert_eq!(
            UsbPassthroughSpec::parse("002:017").unwrap(),
            UsbPassthroughSpec::BusAddr { bus: 2, addr: 17 }
        );
        assert!(UsbPassthroughSpec::parse("").is_err());
        assert!(UsbPassthroughSpec::parse("1050").is_err());
        assert!(UsbPassthroughSpec::parse("0000:0000").is_err());
        assert!(UsbPassthroughSpec::parse("0:5").is_err());
        assert!(UsbPassthroughSpec::parse("1:128").is_err());
        assert!(UsbPassthroughSpec::parse("1:2:3").is_err());
    }
}
