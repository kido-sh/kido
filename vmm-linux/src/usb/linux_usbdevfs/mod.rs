//! Zero-dependency Linux `usbdevfs` (`/dev/bus/usb/BBB/DDD`) host USB passthrough backend.
//!
//! Organized into three focused layers:
//! - [`discovery`]: sysfs device matching, raw descriptor parsing, hub rejection, and display sanitization
//! - [`urb_book`]: pointer-keyed asynchronous URB tracker with UAF-free cancel/reap discipline
//! - `device` (Linux-only): `usbdevfs` character-device verification, ioctls, and `UsbDevice` implementation

pub mod discovery;
pub mod urb_book;

#[cfg(target_os = "linux")]
mod device;

use std::collections::HashSet;
use std::fmt;

use super::device::UsbDevice;

/// Host USB passthrough selector parsed from `--usb-passthrough <vid:pid[:serial]|bus:addr>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsbPassthroughSpec {
    VidPid {
        vendor_id: u16,
        product_id: u16,
        serial: Option<String>,
    },
    BusAddr {
        bus: u8,
        addr: u8,
    },
}

impl fmt::Display for UsbPassthroughSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UsbPassthroughSpec::VidPid {
                vendor_id,
                product_id,
                serial: Some(serial),
            } => write!(f, "{vendor_id:04x}:{product_id:04x}:{serial}"),
            UsbPassthroughSpec::VidPid {
                vendor_id,
                product_id,
                serial: None,
            } => write!(f, "{vendor_id:04x}:{product_id:04x}"),
            UsbPassthroughSpec::BusAddr { bus, addr } => write!(f, "{bus}:{addr}"),
        }
    }
}

pub(crate) fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

fn has_disallowed_control(s: &str) -> bool {
    s.chars().any(|c| c.is_control() || is_bidi_control(c))
}

fn is_bus_addr_shape(lhs: &str, rhs: &str) -> bool {
    (1..=3).contains(&lhs.len())
        && (1..=3).contains(&rhs.len())
        && lhs.bytes().all(|b| b.is_ascii_digit())
        && rhs.bytes().all(|b| b.is_ascii_digit())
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

fn parse_vid_pid(raw: &str, lhs: &str, rhs: &str) -> Result<(u16, u16), String> {
    let vendor_id = parse_hex_u16(lhs).ok_or_else(|| {
        format!("invalid vendor ID in --usb-passthrough {raw:?} (expected hex u16)")
    })?;
    let product_id = parse_hex_u16(rhs).ok_or_else(|| {
        format!("invalid product ID in --usb-passthrough {raw:?} (expected hex u16)")
    })?;
    if vendor_id == 0 && product_id == 0 {
        return Err(format!(
            "invalid --usb-passthrough {raw:?} (0000:0000 is not a valid USB ID)"
        ));
    }
    Ok((vendor_id, product_id))
}

impl UsbPassthroughSpec {
    /// Parses `<vid:pid[:serial]>` or `<bus:addr>`.
    ///
    /// Disambiguation rule: two 1..=3 ASCII decimal-digit fields (such as `1:5` or `002:017`)
    /// are reserved for `BUS:ADDR` (`bus` in `1..=255`, `addr` in `1..=127`) and are rejected
    /// if a `:SERIAL` suffix is appended. Use 4-digit or `0x`-prefixed hex IDs (for example
    /// `0001:0005:SN1`, `0x1:0x5:SN1`, or `1050:0407`) for hex `VID:PID[:SERIAL]` matching.
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw.is_empty() || raw != raw.trim() {
            return Err(format!(
                "invalid --usb-passthrough {raw:?} (expected vid:pid[:serial] or bus:addr without edge whitespace)"
            ));
        }
        if has_disallowed_control(raw) {
            return Err(format!(
                "invalid --usb-passthrough {raw:?} (control characters are not allowed)"
            ));
        }
        let Some((lhs, rest)) = raw.split_once(':') else {
            return Err(format!(
                "invalid --usb-passthrough {raw:?} (expected vid:pid[:serial] or bus:addr)"
            ));
        };
        let (rhs, serial_raw) = match rest.split_once(':') {
            Some((pid, ser)) => (pid, Some(ser)),
            None => (rest, None),
        };
        if lhs.is_empty() || rhs.is_empty() {
            return Err(format!(
                "invalid --usb-passthrough {raw:?} (expected vid:pid[:serial] or bus:addr)"
            ));
        }

        let bus_addr_shape = is_bus_addr_shape(lhs, rhs);

        if let Some(serial) = serial_raw {
            if bus_addr_shape {
                return Err(format!(
                    "invalid --usb-passthrough {raw:?} (expected vid:pid:serial with hex vendor/product IDs)"
                ));
            }
            if serial.is_empty() || serial != serial.trim() {
                return Err(format!(
                    "invalid serial number in --usb-passthrough {raw:?} (must be non-empty without edge whitespace)"
                ));
            }
            let (vendor_id, product_id) = parse_vid_pid(raw, lhs, rhs)?;
            return Ok(Self::VidPid {
                vendor_id,
                product_id,
                serial: Some(serial.to_string()),
            });
        }

        if !bus_addr_shape {
            let (vendor_id, product_id) = parse_vid_pid(raw, lhs, rhs)?;
            return Ok(Self::VidPid {
                vendor_id,
                product_id,
                serial: None,
            });
        }

        let bus = parse_dec_u8(lhs).ok_or_else(|| {
            format!("invalid bus number in --usb-passthrough {raw:?} (expected 1..=255)")
        })?;
        let addr = parse_dec_u8(rhs).ok_or_else(|| {
            format!("invalid device address in --usb-passthrough {raw:?} (expected 1..=127)")
        })?;
        if bus == 0 || addr == 0 || addr > 127 {
            return Err(format!(
                "invalid --usb-passthrough {raw:?} (bus must be 1..=255 and addr 1..=127)"
            ));
        }
        Ok(Self::BusAddr { bus, addr })
    }

    /// Returns true if two selectors are exact duplicates or overlap syntactically
    /// (for example bare `VID:PID` combined with `VID:PID:SERIAL` for the same IDs).
    pub fn conflicts_with(&self, other: &Self) -> bool {
        if self == other {
            return true;
        }
        match (self, other) {
            (
                Self::VidPid {
                    vendor_id: v1,
                    product_id: p1,
                    serial: s1,
                },
                Self::VidPid {
                    vendor_id: v2,
                    product_id: p2,
                    serial: s2,
                },
            ) => v1 == v2 && p1 == p2 && (s1.is_none() || s2.is_none()),
            _ => false,
        }
    }
}

/// Opens a Linux host USB device via `usbdevfs`, rejecting USB hubs, TOCTOU identity
/// mismatches, and duplicate physical `(bus, addr)` attachments. On non-Linux hosts,
/// returns an explicit error instead of silently ignoring.
#[cfg(target_os = "linux")]
pub fn open_host_usb_device(
    spec: &UsbPassthroughSpec,
    claimed_bus_addrs: &mut HashSet<(u8, u8)>,
) -> Result<Box<dyn UsbDevice>, String> {
    let dev = device::LinuxUsbdevfsDevice::open(spec, claimed_bus_addrs)?;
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
    use std::path::Path;

    fn decode_fixture_escapes(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len());
        let bytes = raw.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                match bytes[i + 1] {
                    b'n' => {
                        out.push('\n');
                        i += 2;
                    }
                    b'r' => {
                        out.push('\r');
                        i += 2;
                    }
                    b't' => {
                        out.push('\t');
                        i += 2;
                    }
                    b'\\' => {
                        out.push('\\');
                        i += 2;
                    }
                    b'x' if i + 3 < bytes.len() => {
                        let hex = &raw[i + 2..i + 4];
                        let val = u8::from_str_radix(hex, 16)
                            .unwrap_or_else(|e| panic!("bad \\x escape '{hex}': {e}"));
                        out.push(val as char);
                        i += 4;
                    }
                    b'u' if i + 3 < bytes.len() && bytes[i + 2] == b'{' => {
                        let end = raw[i + 3..]
                            .find('}')
                            .map(|off| i + 3 + off)
                            .unwrap_or_else(|| panic!("unterminated \\u{{...}} in {raw:?}"));
                        let hex = &raw[i + 3..end];
                        let code = u32::from_str_radix(hex, 16)
                            .unwrap_or_else(|e| panic!("bad \\u escape '{hex}': {e}"));
                        let ch = char::from_u32(code)
                            .unwrap_or_else(|| panic!("invalid scalar U+{code:04X}"));
                        out.push(ch);
                        i = end + 1;
                    }
                    other => panic!("unsupported escape \\{} in {raw:?}", other as char),
                }
            } else {
                let ch = raw[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
        out
    }

    #[test]
    fn shared_fixture_usb_passthrough_specs() {
        let fixture_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../tests/testdata/usb_passthrough_specs.txt");
        let text = std::fs::read_to_string(&fixture_path)
            .unwrap_or_else(|e| panic!("read {}: {e}", fixture_path.display()));
        let mut ok_count = 0usize;
        let mut err_count = 0usize;
        for (line_no, raw_line) in text.lines().enumerate() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = raw_line.split('\t').collect();
            match fields.as_slice() {
                ["OK", raw_in, raw_want] => {
                    let input = decode_fixture_escapes(raw_in);
                    let want = decode_fixture_escapes(raw_want);
                    let parsed = UsbPassthroughSpec::parse(&input).unwrap_or_else(|e| {
                        panic!("line {}: expected OK for {input:?}, got err: {e}", line_no + 1)
                    });
                    assert_eq!(
                        parsed.to_string(),
                        want,
                        "line {}: canonical mismatch for {input:?}",
                        line_no + 1
                    );
                    // Canonical output must round-trip identically.
                    let roundtrip = UsbPassthroughSpec::parse(&want).unwrap_or_else(|e| {
                        panic!("line {}: canonical {want:?} failed roundtrip: {e}", line_no + 1)
                    });
                    assert_eq!(roundtrip, parsed);
                    ok_count += 1;
                }
                ["ERR", raw_in] => {
                    let input = decode_fixture_escapes(raw_in);
                    assert!(
                        UsbPassthroughSpec::parse(&input).is_err(),
                        "line {}: expected ERR for {input:?}",
                        line_no + 1
                    );
                    err_count += 1;
                }
                _ => panic!("line {}: malformed fixture row {raw_line:?}", line_no + 1),
            }
        }
        assert!(ok_count >= 10 && err_count >= 20);
    }

    #[test]
    fn conflicts_with_rejects_duplicates_and_overlapping_vid_pid() {
        let bare = UsbPassthroughSpec::parse("0403:6001").unwrap();
        let sn1 = UsbPassthroughSpec::parse("0403:6001:FT001").unwrap();
        let sn2 = UsbPassthroughSpec::parse("0403:6001:FT002").unwrap();
        let other_vid = UsbPassthroughSpec::parse("1050:0407").unwrap();
        let bus = UsbPassthroughSpec::parse("1:5").unwrap();

        assert!(bare.conflicts_with(&bare));
        assert!(bare.conflicts_with(&sn1));
        assert!(sn1.conflicts_with(&bare));
        assert!(sn1.conflicts_with(&sn1));
        assert!(!sn1.conflicts_with(&sn2));
        assert!(!bare.conflicts_with(&other_vid));
        assert!(!bare.conflicts_with(&bus));
        assert!(bus.conflicts_with(&bus));
    }
}
