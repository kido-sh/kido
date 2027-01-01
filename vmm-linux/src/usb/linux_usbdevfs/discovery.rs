//! Sysfs USB device discovery, raw USB descriptor parsing, hub classification,
//! and untrusted descriptor display sanitization.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use super::super::device::UsbSpeed;
use super::{is_bidi_control, UsbPassthroughSpec};

/// Maximum interfaces permitted on a single passthrough device configuration.
pub(crate) const MAX_USB_INTERFACES: usize = 32;

/// USB Base Class `0x09` (Hub, covering both root hubs and external hubs).
pub(crate) const USB_CLASS_HUB: u8 = 0x09;

/// Parsed identity and per-configuration interface sets from Linux `usbdevfs` raw descriptors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawUsbDescriptors {
    pub device_class: u8,
    pub is_hub: bool,
    pub vendor_id: u16,
    pub product_id: u16,
    pub config_ifaces: HashMap<u8, Vec<u32>>,
}

/// Parses Linux `usbdevfs` raw descriptor stream (`usbdev_read()` outputs a fixed 18-byte
/// host-endian `usb_device_descriptor` followed by raw little-endian configuration descriptors)
/// into authoritative identity fields, hub classification (both device-class and interface-class
/// `0x09`), and a map of `bConfigurationValue -> sorted unique bInterfaceNumber`.
///
/// Failing when any configuration exceeds `max_ifaces` prevents silently leaving host
/// kernel drivers bound to unclaimed interfaces.
pub(crate) fn parse_raw_usb_descriptors(
    raw: &[u8],
    max_ifaces: usize,
) -> Result<RawUsbDescriptors, String> {
    if raw.len() < 18 || raw[1] != 1 {
        return Err(format!(
            "invalid USB device descriptor (len={}, bDescriptorType={})",
            raw.len(),
            raw.get(1).copied().unwrap_or(0),
        ));
    }
    let device_class = raw[4];
    let mut is_hub = device_class == USB_CLASS_HUB;
    // `drivers/usb/core/devio.c` `usbdev_read()` converts the cached 18-byte device
    // descriptor fields (`idVendor`, `idProduct`, `bcdUSB`, `bcdDevice`) to host endianness.
    let vendor_id = u16::from_ne_bytes([raw[8], raw[9]]);
    let product_id = u16::from_ne_bytes([raw[10], raw[11]]);

    let mut config_ifaces: HashMap<u8, Vec<u32>> = HashMap::new();
    let mut off = 18usize;
    while off + 9 <= raw.len() {
        let len = raw[off] as usize;
        let dtype = raw[off + 1];
        if len < 9 || dtype != 2 {
            break;
        }
        let total_len = u16::from_le_bytes([raw[off + 2], raw[off + 3]]) as usize;
        let cfg_val = raw[off + 5];
        if cfg_val == 0 {
            return Err("USB device advertises unsupported configuration value 0".to_string());
        }
        if total_len < len || off.saturating_add(total_len) > raw.len() {
            break;
        }
        let cfg_end = off + total_len;
        let mut cur = off + len;
        let entry = config_ifaces.entry(cfg_val).or_default();
        while cur + 2 <= cfg_end {
            let dlen = raw[cur] as usize;
            let dt = raw[cur + 1];
            if dlen < 2 || cur + dlen > cfg_end {
                break;
            }
            if dt == 4 && dlen >= 9 {
                let ifno = raw[cur + 2] as u32;
                if raw[cur + 5] == USB_CLASS_HUB {
                    is_hub = true;
                }
                if !entry.contains(&ifno) {
                    if entry.len() >= max_ifaces {
                        return Err(format!(
                            "USB configuration {cfg_val} exceeds max supported interfaces ({max_ifaces})"
                        ));
                    }
                    entry.push(ifno);
                }
            }
            cur += dlen;
        }
        entry.sort_unstable();
        off = cfg_end;
    }

    Ok(RawUsbDescriptors {
        device_class,
        is_hub,
        vendor_id,
        product_id,
        config_ifaces,
    })
}

/// Escapes ASCII/Unicode control characters and bidi overrides in untrusted USB
/// descriptor strings (such as sysfs `product`) while keeping printable text readable.
pub(crate) fn sanitize_usb_display_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_control() || is_bidi_control(ch) {
            for esc in ch.escape_default() {
                out.push(esc);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SysfsUsbDevice {
    pub bus: u8,
    pub addr: u8,
    pub vendor_id: u16,
    pub product_id: u16,
    pub serial: Option<String>,
    pub speed: UsbSpeed,
    pub name: String,
    /// `Some(0)` when sysfs `bConfigurationValue` is legitimately empty (unconfigured),
    /// `Some(n)` when configured, or `None` if unreadable/malformed.
    pub active_config: Option<u8>,
    pub sysfs_path: PathBuf,
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

/// Reads a Linux sysfs USB `serial` attribute, stripping only the sysfs-appended
/// trailing newline so meaningful leading/trailing spaces in hardware serial strings
/// are preserved and never collapsed onto a different serial.
pub(crate) fn read_sysfs_serial(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed_nl = raw.strip_suffix('\n').unwrap_or(&raw);
    if trimmed_nl.is_empty() {
        None
    } else {
        Some(trimmed_nl.to_string())
    }
}

/// Reads sysfs `bConfigurationValue`, returning `Some(0)` when legitimately empty
/// (unconfigured), `Some(n)` for `1..=255`, or `None` if unreadable, malformed, or literal `"0"`.
pub(crate) fn read_sysfs_active_config(dev_dir: &Path) -> Option<u8> {
    read_trimmed(&dev_dir.join("bConfigurationValue")).and_then(|s| {
        if s.is_empty() {
            Some(0)
        } else {
            s.parse::<u8>().ok().filter(|&v| v != 0)
        }
    })
}

/// Verifies that the sysfs device directory still describes the exact pinned `(bus, addr)`
/// and `want_serial` after the `usbdevfs` FD has been opened.
pub(crate) fn verify_sysfs_device_serial_at(
    dev_dir: &Path,
    bus: u8,
    addr: u8,
    want_serial: &str,
) -> bool {
    let Some(cur_bus) = read_trimmed(&dev_dir.join("busnum")).and_then(|s| s.parse::<u8>().ok())
    else {
        return false;
    };
    let Some(cur_addr) = read_trimmed(&dev_dir.join("devnum")).and_then(|s| s.parse::<u8>().ok())
    else {
        return false;
    };
    if cur_bus != bus || cur_addr != addr {
        return false;
    }
    read_sysfs_serial(&dev_dir.join("serial")).as_deref() == Some(want_serial)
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

struct SysfsCandidate {
    bus: u8,
    addr: u8,
    vendor_id: u16,
    product_id: u16,
    serial: Option<String>,
    path: PathBuf,
}

impl SysfsCandidate {
    fn describe(&self) -> String {
        match self.serial.as_deref() {
            Some(s) => format!("{}:{} serial={s:?}", self.bus, self.addr),
            None => format!("{}:{} (no serial)", self.bus, self.addr),
        }
    }

    fn into_device(self) -> SysfsUsbDevice {
        let speed = read_trimmed(&self.path.join("speed"))
            .map(|s| parse_sysfs_speed(&s))
            .unwrap_or(UsbSpeed::High);
        let product = read_trimmed(&self.path.join("product"))
            .filter(|s| !s.is_empty())
            .map(|s| sanitize_usb_display_text(&s))
            .unwrap_or_else(|| format!("USB {:04x}:{:04x}", self.vendor_id, self.product_id));
        let active_config = read_sysfs_active_config(&self.path);
        SysfsUsbDevice {
            bus: self.bus,
            addr: self.addr,
            vendor_id: self.vendor_id,
            product_id: self.product_id,
            serial: self.serial,
            speed,
            name: product,
            active_config,
            sysfs_path: self.path,
        }
    }
}

pub(crate) fn discover_sysfs_device_in(
    root: &Path,
    spec: &UsbPassthroughSpec,
) -> Result<SysfsUsbDevice, String> {
    let entries = fs::read_dir(root).map_err(|e| format!("read '{}': {e}", root.display()))?;
    let mut vid_pid_matches: Vec<SysfsCandidate> = Vec::new();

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
        let vendor_id =
            read_trimmed(&path.join("idVendor")).and_then(|s| u16::from_str_radix(&s, 16).ok());
        let product_id =
            read_trimmed(&path.join("idProduct")).and_then(|s| u16::from_str_radix(&s, 16).ok());

        match spec {
            UsbPassthroughSpec::BusAddr { bus: b, addr: a } => {
                if bus == *b && addr == *a {
                    let serial = read_sysfs_serial(&path.join("serial"));
                    return Ok(SysfsCandidate {
                        bus,
                        addr,
                        vendor_id: vendor_id.unwrap_or(0),
                        product_id: product_id.unwrap_or(0),
                        serial,
                        path,
                    }
                    .into_device());
                }
            }
            UsbPassthroughSpec::VidPid {
                vendor_id: v,
                product_id: p,
                ..
            } => {
                if let (Some(vid), Some(pid)) = (vendor_id, product_id) {
                    if vid == *v && pid == *p {
                        let serial = read_sysfs_serial(&path.join("serial"));
                        vid_pid_matches.push(SysfsCandidate {
                            bus,
                            addr,
                            vendor_id: vid,
                            product_id: pid,
                            serial,
                            path,
                        });
                    }
                }
            }
        }
    }

    let UsbPassthroughSpec::VidPid {
        vendor_id,
        product_id,
        serial: want_serial,
    } = spec
    else {
        return Err(format!(
            "host USB device '{spec}' not found in {}",
            root.display()
        ));
    };

    vid_pid_matches.sort_by_key(|c| (c.bus, c.addr));

    if let Some(want_serial) = want_serial {
        let mut exact: Vec<SysfsCandidate> = Vec::new();
        let mut others: Vec<String> = Vec::new();
        for cand in vid_pid_matches {
            if cand.serial.as_deref() == Some(want_serial.as_str()) {
                exact.push(cand);
            } else {
                others.push(cand.describe());
            }
        }
        return match exact.len() {
            1 => Ok(exact.pop().unwrap().into_device()),
            0 if others.is_empty() => Err(format!(
                "host USB device '{spec}' not found in {}",
                root.display()
            )),
            0 => Err(format!(
                "host USB device '{spec}' not found in {} (found {} matching {vendor_id:04x}:{product_id:04x} device(s): {}; specify BUS:ADDR to target directly)",
                root.display(),
                others.len(),
                others.join(", ")
            )),
            n => {
                let desc: Vec<String> = exact.iter().map(SysfsCandidate::describe).collect();
                Err(format!(
                    "ambiguous host USB device '{spec}': matched {n} devices ({}); specify BUS:ADDR",
                    desc.join(", ")
                ))
            }
        };
    }

    match vid_pid_matches.len() {
        1 => Ok(vid_pid_matches.pop().unwrap().into_device()),
        0 => Err(format!(
            "host USB device '{spec}' not found in {}",
            root.display()
        )),
        n => {
            let desc: Vec<String> = vid_pid_matches
                .iter()
                .map(SysfsCandidate::describe)
                .collect();
            Err(format!(
                "ambiguous host USB device '{spec}': matched {n} devices ({}); specify VID:PID:SERIAL or BUS:ADDR",
                desc.join(", ")
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_raw_usb_descriptors_extracts_identity_hub_class_and_configs() {
        let mut raw = vec![0u8; 18];
        raw[0] = 18;
        raw[1] = 1; // Device descriptor
        raw[4] = USB_CLASS_HUB;
        raw[8..10].copy_from_slice(&0x1d6bu16.to_ne_bytes());
        raw[10..12].copy_from_slice(&0x0002u16.to_ne_bytes());
        raw[17] = 1;
        // Config 1 (total_len = 9 + 9 + 9 = 27) with interfaces 0 and 2
        raw.extend_from_slice(&[9, 2, 27, 0, 2, 1, 0, 0x80, 50]);
        raw.extend_from_slice(&[9, 4, 0, 0, 1, 3, 0, 0, 0]);
        raw.extend_from_slice(&[9, 4, 2, 0, 1, 3, 0, 0, 0]);
        let parsed = parse_raw_usb_descriptors(&raw, MAX_USB_INTERFACES).unwrap();
        assert_eq!(parsed.device_class, USB_CLASS_HUB);
        assert!(parsed.is_hub);
        assert_eq!(parsed.vendor_id, 0x1d6b);
        assert_eq!(parsed.product_id, 0x0002);
        assert_eq!(parsed.config_ifaces.get(&1), Some(&vec![0, 2]));

        // Interface-class hub (bDeviceClass=0x00, bInterfaceClass=0x09) and non-18 bLength
        // must still parse the fixed 18-byte usbdev_read() header and classify as a hub.
        let mut iface_hub = vec![0u8; 18];
        iface_hub[0] = 20; // Quirky bLength: usbdev_read() still emits exactly 18 bytes.
        iface_hub[1] = 1;
        iface_hub[4] = 0x00;
        iface_hub[8..10].copy_from_slice(&0x0451u16.to_ne_bytes());
        iface_hub[10..12].copy_from_slice(&0x8142u16.to_ne_bytes());
        iface_hub.extend_from_slice(&[9, 2, 18, 0, 1, 1, 0, 0x80, 50]);
        iface_hub.extend_from_slice(&[9, 4, 0, 0, 1, USB_CLASS_HUB, 0, 0, 0]);
        let parsed_iface_hub = parse_raw_usb_descriptors(&iface_hub, MAX_USB_INTERFACES).unwrap();
        assert_eq!(parsed_iface_hub.device_class, 0x00);
        assert!(parsed_iface_hub.is_hub);
        assert_eq!(parsed_iface_hub.config_ifaces.get(&1), Some(&vec![0]));

        // Configuration descriptor with bConfigurationValue == 0 must fail closed.
        let mut cfg0 = vec![0u8; 18];
        cfg0[0] = 18;
        cfg0[1] = 1;
        cfg0.extend_from_slice(&[9, 2, 9, 0, 0, 0, 0, 0x80, 50]);
        assert!(parse_raw_usb_descriptors(&cfg0, MAX_USB_INTERFACES).is_err());
    }

    #[test]
    fn parse_raw_usb_descriptors_rejects_excess_interfaces() {
        let mut raw = vec![0u8; 18];
        raw[0] = 18;
        raw[1] = 1;
        raw[17] = 1;
        let total_len = (9 + 3 * 9) as u16;
        raw.extend_from_slice(&[9, 2, total_len as u8, (total_len >> 8) as u8, 3, 1, 0, 0x80, 50]);
        for ifno in 0..3u8 {
            raw.extend_from_slice(&[9, 4, ifno, 0, 0, 0xff, 0, 0, 0]);
        }
        let err = parse_raw_usb_descriptors(&raw, 2).unwrap_err();
        assert!(err.contains("exceeds max supported interfaces"), "got: {err}");
    }

    #[test]
    fn sanitize_usb_display_text_escapes_control_and_bidi_chars() {
        assert_eq!(sanitize_usb_display_text("YubiKey 5C NFC"), "YubiKey 5C NFC");
        let sanitized = sanitize_usb_display_text("Dev\x1b[31m\nFAKE\u{202e}txt");
        assert!(!sanitized.contains('\x1b'));
        assert!(!sanitized.contains('\n'));
        assert!(!sanitized.contains('\u{202e}'));
        assert_eq!(sanitized, "Dev\\u{1b}[31m\\nFAKE\\u{202e}txt");
    }

    struct TempSysfs {
        root: PathBuf,
    }

    impl TempSysfs {
        fn new(tag: &str) -> Self {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
            let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "kido-usb-sysfs-{tag}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            Self { root }
        }

        #[allow(clippy::too_many_arguments)]
        fn add_device(
            &self,
            dev_name: &str,
            bus: u8,
            addr: u8,
            vid: &str,
            pid: &str,
            serial: Option<&[u8]>,
            product: Option<&str>,
            cfg_val: Option<&str>,
        ) {
            let dir = self.root.join(dev_name);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("busnum"), format!("{bus}\n")).unwrap();
            fs::write(dir.join("devnum"), format!("{addr}\n")).unwrap();
            fs::write(dir.join("idVendor"), format!("{vid}\n")).unwrap();
            fs::write(dir.join("idProduct"), format!("{pid}\n")).unwrap();
            fs::write(dir.join("speed"), "480\n").unwrap();
            if let Some(cfg) = cfg_val {
                fs::write(dir.join("bConfigurationValue"), format!("{cfg}\n")).unwrap();
            }
            if let Some(ser) = serial {
                fs::write(dir.join("serial"), ser).unwrap();
            }
            if let Some(prod) = product {
                fs::write(dir.join("product"), format!("{prod}\n")).unwrap();
            }
        }
    }

    impl Drop for TempSysfs {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn sysfs_matching_disambiguates_identical_vid_pid_by_serial() {
        let sysfs = TempSysfs::new("disambig");
        sysfs.add_device(
            "1-1",
            1,
            4,
            "0403",
            "6001",
            Some(b"FT001\n"),
            Some("FT232R Board A"),
            Some("1"),
        );
        sysfs.add_device(
            "1-2",
            1,
            5,
            "0403",
            "6001",
            Some(b"FT002\n"),
            Some("FT232R Board B"),
            Some("1"),
        );
        fs::create_dir_all(sysfs.root.join("1-1:1.0")).unwrap();

        let dev_a = discover_sysfs_device_in(
            &sysfs.root,
            &UsbPassthroughSpec::parse("0403:6001:FT001").unwrap(),
        )
        .unwrap();
        assert_eq!((dev_a.bus, dev_a.addr), (1, 4));
        assert_eq!(dev_a.serial.as_deref(), Some("FT001"));
        assert_eq!(dev_a.name, "FT232R Board A");
        assert_eq!(dev_a.active_config, Some(1));
        assert!(verify_sysfs_device_serial_at(&dev_a.sysfs_path, 1, 4, "FT001"));
        assert!(!verify_sysfs_device_serial_at(&dev_a.sysfs_path, 1, 5, "FT001"));
        assert!(!verify_sysfs_device_serial_at(&dev_a.sysfs_path, 1, 4, "FT002"));

        let dev_b = discover_sysfs_device_in(
            &sysfs.root,
            &UsbPassthroughSpec::parse("0403:6001:FT002").unwrap(),
        )
        .unwrap();
        assert_eq!((dev_b.bus, dev_b.addr), (1, 5));
        assert_eq!(dev_b.serial.as_deref(), Some("FT002"));

        let ambig = discover_sysfs_device_in(
            &sysfs.root,
            &UsbPassthroughSpec::parse("0403:6001").unwrap(),
        )
        .unwrap_err();
        assert!(ambig.contains("ambiguous"), "got: {ambig}");
        assert!(ambig.contains("1:4 serial=\"FT001\""), "got: {ambig}");
        assert!(ambig.contains("1:5 serial=\"FT002\""), "got: {ambig}");
        assert!(ambig.contains("VID:PID:SERIAL"), "got: {ambig}");

        let missing = discover_sysfs_device_in(
            &sysfs.root,
            &UsbPassthroughSpec::parse("0403:6001:FT999").unwrap(),
        )
        .unwrap_err();
        assert!(missing.contains("not found"), "got: {missing}");
        assert!(missing.contains("1:4 serial=\"FT001\""), "got: {missing}");
        assert!(missing.contains("1:5 serial=\"FT002\""), "got: {missing}");
        assert!(missing.contains("specify BUS:ADDR"), "got: {missing}");

        let by_bus = discover_sysfs_device_in(
            &sysfs.root,
            &UsbPassthroughSpec::parse("1:5").unwrap(),
        )
        .unwrap();
        assert_eq!((by_bus.bus, by_bus.addr), (1, 5));
    }

    #[test]
    fn sysfs_matching_handles_absent_padded_malicious_and_unconfigured_devices() {
        let sysfs = TempSysfs::new("edge-cases");
        sysfs.add_device("1-1", 1, 2, "2e8a", "0005", None, None, None);
        sysfs.add_device("1-2", 1, 3, "2e8a", "0005", Some(b"\n"), None, Some(""));
        sysfs.add_device("1-3", 1, 4, "2e8a", "0005", Some(&[0xff, 0xfe]), None, Some("1"));
        sysfs.add_device(
            "1-4",
            1,
            5,
            "2e8a",
            "0005",
            Some(b"PICO-04\n"),
            Some("Pico\x1b[31m\nFAKE"),
            Some("1"),
        );

        let matched = discover_sysfs_device_in(
            &sysfs.root,
            &UsbPassthroughSpec::parse("2e8a:0005:PICO-04").unwrap(),
        )
        .unwrap();
        assert_eq!((matched.bus, matched.addr), (1, 5));
        assert!(!matched.name.contains('\x1b'));
        assert!(!matched.name.contains('\n'));

        // Missing bConfigurationValue returns None (unreadable), while empty returns Some(0).
        let missing_cfg = discover_sysfs_device_in(
            &sysfs.root,
            &UsbPassthroughSpec::parse("1:2").unwrap(),
        )
        .unwrap();
        assert_eq!(missing_cfg.active_config, None);

        let uncfg = discover_sysfs_device_in(
            &sysfs.root,
            &UsbPassthroughSpec::parse("1:3").unwrap(),
        )
        .unwrap();
        assert_eq!(uncfg.active_config, Some(0));

        let ambig = discover_sysfs_device_in(
            &sysfs.root,
            &UsbPassthroughSpec::parse("2e8a:0005").unwrap(),
        )
        .unwrap_err();
        assert!(ambig.contains("1:2 (no serial)"), "got: {ambig}");
        assert!(ambig.contains("1:5 serial=\"PICO-04\""), "got: {ambig}");

        // Duplicate serial across two devices fails with BUS:ADDR guidance.
        let dup_ser = TempSysfs::new("dup-serial");
        dup_ser.add_device("1-1", 1, 2, "0483", "5740", Some(b"CLONE\n"), None, Some("1"));
        dup_ser.add_device("1-2", 1, 3, "0483", "5740", Some(b"CLONE\n"), None, Some("1"));
        let err = discover_sysfs_device_in(
            &dup_ser.root,
            &UsbPassthroughSpec::parse("0483:5740:CLONE").unwrap(),
        )
        .unwrap_err();
        assert!(err.contains("ambiguous"), "got: {err}");
        assert!(err.contains("specify BUS:ADDR"), "got: {err}");
        assert!(!err.contains("VID:PID:SERIAL"), "got: {err}");

        // Hardware serials with leading/trailing spaces never collapse onto trimmed serials.
        let ws = TempSysfs::new("serial-whitespace");
        ws.add_device("1-1", 1, 2, "0403", "6001", Some(b" ABC \n"), None, Some("1"));
        ws.add_device("1-2", 1, 3, "0403", "6001", Some(b"ABC\n"), None, Some("1"));
        let exact_abc = discover_sysfs_device_in(
            &ws.root,
            &UsbPassthroughSpec::parse("0403:6001:ABC").unwrap(),
        )
        .unwrap();
        assert_eq!((exact_abc.bus, exact_abc.addr), (1, 3));

        let ws_only = TempSysfs::new("serial-padded-only");
        ws_only.add_device("1-1", 1, 2, "0403", "6001", Some(b" ABC \n"), None, Some("1"));
        let ws_err = discover_sysfs_device_in(
            &ws_only.root,
            &UsbPassthroughSpec::parse("0403:6001:ABC").unwrap(),
        )
        .unwrap_err();
        assert!(ws_err.contains("1:2 serial=\" ABC \""), "got: {ws_err}");
        assert!(ws_err.contains("specify BUS:ADDR"), "got: {ws_err}");

        // Hardware serials with control characters are escaped in diagnostics.
        let ctrl_ser = TempSysfs::new("serial-ctrl-escape");
        ctrl_ser.add_device(
            "1-1",
            1,
            2,
            "0403",
            "6001",
            Some(b"BAD\x1b[31m\nFAKE\n"),
            None,
            Some("1"),
        );
        let ctrl_err = discover_sysfs_device_in(
            &ctrl_ser.root,
            &UsbPassthroughSpec::parse("0403:6001:GOOD").unwrap(),
        )
        .unwrap_err();
        assert!(!ctrl_err.contains('\x1b'), "raw ESC leaked: {ctrl_err:?}");
        assert!(!ctrl_err.contains('\n'), "raw newline leaked: {ctrl_err:?}");
        assert!(ctrl_err.contains("serial=\"BAD\\u{1b}[31m\\nFAKE\""), "got: {ctrl_err}");

        // Malformed idProduct must not default to 0x0000 for VID:PID matching.
        let bad_pid = TempSysfs::new("bad-pid");
        let dev_dir = bad_pid.root.join("1-9");
        fs::create_dir_all(&dev_dir).unwrap();
        fs::write(dev_dir.join("busnum"), "1\n").unwrap();
        fs::write(dev_dir.join("devnum"), "9\n").unwrap();
        fs::write(dev_dir.join("idVendor"), "0403\n").unwrap();
        fs::write(dev_dir.join("idProduct"), "nothex\n").unwrap();
        fs::write(dev_dir.join("serial"), "SN1\n").unwrap();
        assert!(discover_sysfs_device_in(
            &bad_pid.root,
            &UsbPassthroughSpec::parse("0403:0000").unwrap(),
        )
        .is_err());
        assert!(discover_sysfs_device_in(
            &bad_pid.root,
            &UsbPassthroughSpec::parse("0403:0000:SN1").unwrap(),
        )
        .is_err());
        let by_bus = discover_sysfs_device_in(
            &bad_pid.root,
            &UsbPassthroughSpec::parse("1:9").unwrap(),
        )
        .unwrap();
        assert_eq!((by_bus.bus, by_bus.addr), (1, 9));
    }
}
