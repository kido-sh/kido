//! Zero-TCC hardware HID input bridge to `kido-vmm --web-display` over RFC 6455 WebSocket.
//!
//! Connects non-blockingly to `GET /ws?mode=input` (zero video frame subscription)
//! and streams compact 24-byte binary `KmtlInputEvent` packets into `kido-vmm`'s
//! VirtIO-Input tablet and keyboard devices so Full-SIP macOS guests receive
//! pointer moves, clicks, drags, scrolls, and keyboard input without requiring
//! macOS Accessibility TCC permission.

use std::collections::{HashSet, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

use crate::protocol::{
    InputEventPayload, INPUT_KIND_KEY, INPUT_KIND_PTR_BTN, INPUT_KIND_PTR_MOVE, INPUT_KIND_SCROLL,
};
use crate::wayland::protocols::WL_POINTER_BTN_LEFT;

// KMTL binary input event opcodes (matching kido/vmm-linux/src/web_display/input.rs).
pub const KMTL_IN_EV_KEY_DOWN: u16 = 1;
pub const KMTL_IN_EV_KEY_UP: u16 = 2;
pub const KMTL_IN_EV_PTR_MOVE: u16 = 4;
pub const KMTL_IN_EV_BTN_DOWN: u16 = 5;
pub const KMTL_IN_EV_BTN_UP: u16 = 6;
pub const KMTL_IN_EV_SCROLL: u16 = 7;
pub const KMTL_IN_EV_FOCUS: u16 = 12;

pub const KMTL_INPUT_MOD_SHIFT: u32 = 1 << 16;
pub const KMTL_INPUT_MOD_CTRL: u32 = 1 << 17;
pub const KMTL_INPUT_MOD_ALT: u32 = 1 << 18;
pub const KMTL_INPUT_MOD_META: u32 = 1 << 19;
pub const KMTL_INPUT_MOD_CAPS: u32 = 1 << 20;

pub const KMTL_BINARY_INPUT_LEN: usize = 24;

const WL_POINTER_BTN_RIGHT: u32 = 0x111;
const WL_POINTER_BTN_MIDDLE: u32 = 0x112;
const WL_POINTER_BTN_SIDE: u32 = 0x113;
const WL_POINTER_BTN_EXTRA: u32 = 0x114;

const WS_OP_BINARY: u8 = 0x2;
const WS_OP_CLOSE: u8 = 0x8;
const WS_OP_PING: u8 = 0x9;
const WS_OP_PONG: u8 = 0xA;
const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);
const RECONNECT_BACKOFF: Duration = Duration::from_millis(250);
const MAX_HTTP_RESP_BYTES: usize = 8192;
const MAX_TX_QUEUE_BYTES: usize = 64 * 1024;
const MAX_RX_BUF_BYTES: usize = 64 * 1024;
const SCROLL_PX_PER_DETENT: i32 = 36;

/// Parsed loopback `--vmm-input-ws` endpoint (`127.0.0.1:8090`, `ws://127.0.0.1:8090/ws`, etc.).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmmInputEndpoint {
    pub host_header: String,
    pub connect_addr: String,
    pub resolved_addr: SocketAddr,
    pub ws_target: String,
}

impl VmmInputEndpoint {
    /// Parses a loopback `<host>:<port>`, `ws://<host>:<port>[/path[?query]]`, or
    /// `http://...` endpoint and enforces `mode=input` on the WebSocket query so
    /// `kido-vmm` never streams display video frames over the input control socket.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("--vmm-input-ws endpoint cannot be empty".to_string());
        }
        let rest = trimmed
            .strip_prefix("ws://")
            .or_else(|| trimmed.strip_prefix("http://"))
            .unwrap_or(trimmed);
        if rest.contains("://") {
            return Err(format!("unsupported --vmm-input-ws scheme in '{raw}'"));
        }

        let (authority, path_and_query) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/ws"),
        };
        if authority.is_empty()
            || authority
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'@' | b'?' | b'#'))
        {
            return Err(format!("invalid --vmm-input-ws authority '{authority}'"));
        }

        let (host_only, has_port) = if let Some(after_bracket) = authority.strip_prefix('[') {
            match after_bracket.split_once("]:") {
                Some((h, p)) if !h.is_empty() && p.parse::<u16>().is_ok() => (h, true),
                _ => ("", false),
            }
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) if !h.is_empty() && p.parse::<u16>().is_ok() => (h, true),
                _ => ("", false),
            }
        };
        if !has_port {
            return Err("--vmm-input-ws must include :<port>".to_string());
        }
        if !is_loopback_host(host_only) {
            return Err(format!(
                "--vmm-input-ws cleartext WebSocket is restricted to loopback hosts (got '{host_only}')"
            ));
        }
        let resolved_addr = authority
            .to_socket_addrs()
            .map_err(|e| format!("resolve --vmm-input-ws '{authority}': {e}"))?
            .find(|a| a.ip().is_loopback())
            .ok_or_else(|| format!("no loopback address resolved for '{authority}'"))?;
        if path_and_query.contains('#') {
            return Err("--vmm-input-ws target must not contain a URI fragment".to_string());
        }

        let (base_path, query) = match path_and_query.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path_and_query, None),
        };
        if base_path.bytes().any(|b| b <= 0x20 || b == 0x7F) {
            return Err(format!("invalid --vmm-input-ws path '{base_path}'"));
        }
        let ws_path = if base_path.is_empty() || base_path == "/" {
            "/ws"
        } else {
            base_path
        };

        let mut clean_query = String::new();
        if let Some(q) = query {
            if q.bytes().any(|b| b <= 0x20 || b == 0x7F) {
                return Err("invalid control characters in --vmm-input-ws query".to_string());
            }
            for pair in q.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let (k, _) = pair.split_once('=').unwrap_or((pair, ""));
                if k == "mode" {
                    // Always enforce mode=input so kido-vmm never streams video frames here.
                    continue;
                }
                if !clean_query.is_empty() {
                    clean_query.push('&');
                }
                clean_query.push_str(pair);
            }
        }
        if !clean_query.is_empty() {
            clean_query.push('&');
        }
        clean_query.push_str("mode=input");
        let ws_target = format!("{ws_path}?{clean_query}");

        Ok(Self {
            host_header: authority.to_string(),
            connect_addr: authority.to_string(),
            resolved_addr,
            ws_target,
        })
    }

    /// Returns `ws_target` with any `token=` query parameter value redacted for logging.
    pub fn redacted_ws_target(&self) -> String {
        let Some((path, query)) = self.ws_target.split_once('?') else {
            return self.ws_target.clone();
        };
        let mut out = String::with_capacity(self.ws_target.len());
        out.push_str(path);
        out.push('?');
        for (idx, pair) in query.split('&').enumerate() {
            if idx > 0 {
                out.push('&');
            }
            if let Some((k, _)) = pair.split_once('=') {
                if k == "token" {
                    out.push_str("token=<redacted>");
                    continue;
                }
            }
            out.push_str(pair);
        }
        out
    }
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Converts a Linux `input-event-codes.h` evdev keycode into a macOS Carbon `kVK_*`
/// code matching `kido/vmm-linux/src/virtio/input/keymap.rs::kvk_to_linux_key`.
pub fn linux_evdev_to_kvk(evdev: u32) -> Option<u16> {
    let kvk = match evdev {
        1 => 53,    // KEY_ESC
        2 => 18,    // KEY_1
        3 => 19,    // KEY_2
        4 => 20,    // KEY_3
        5 => 21,    // KEY_4
        6 => 23,    // KEY_5
        7 => 22,    // KEY_6
        8 => 26,    // KEY_7
        9 => 28,    // KEY_8
        10 => 25,   // KEY_9
        11 => 29,   // KEY_0
        12 => 27,   // KEY_MINUS
        13 => 24,   // KEY_EQUAL
        14 => 51,   // KEY_BACKSPACE
        15 => 48,   // KEY_TAB
        16 => 12,   // KEY_Q
        17 => 13,   // KEY_W
        18 => 14,   // KEY_E
        19 => 15,   // KEY_R
        20 => 17,   // KEY_T
        21 => 16,   // KEY_Y
        22 => 32,   // KEY_U
        23 => 34,   // KEY_I
        24 => 31,   // KEY_O
        25 => 35,   // KEY_P
        26 => 33,   // KEY_LEFTBRACE
        27 => 30,   // KEY_RIGHTBRACE
        28 => 36,   // KEY_ENTER
        29 => 59,   // KEY_LEFTCTRL
        30 => 0,    // KEY_A
        31 => 1,    // KEY_S
        32 => 2,    // KEY_D
        33 => 3,    // KEY_F
        34 => 5,    // KEY_G
        35 => 4,    // KEY_H
        36 => 38,   // KEY_J
        37 => 40,   // KEY_K
        38 => 37,   // KEY_L
        39 => 41,   // KEY_SEMICOLON
        40 => 39,   // KEY_APOSTROPHE
        41 => 50,   // KEY_GRAVE
        42 => 56,   // KEY_LEFTSHIFT
        43 => 42,   // KEY_BACKSLASH
        44 => 6,    // KEY_Z
        45 => 7,    // KEY_X
        46 => 8,    // KEY_C
        47 => 9,    // KEY_V
        48 => 11,   // KEY_B
        49 => 45,   // KEY_N
        50 => 46,   // KEY_M
        51 => 43,   // KEY_COMMA
        52 => 47,   // KEY_DOT
        53 => 44,   // KEY_SLASH
        54 => 60,   // KEY_RIGHTSHIFT
        55 => 67,   // KEY_KPASTERISK
        56 => 58,   // KEY_LEFTALT
        57 => 49,   // KEY_SPACE
        58 => 57,   // KEY_CAPSLOCK
        59 => 122,  // KEY_F1
        60 => 120,  // KEY_F2
        61 => 99,   // KEY_F3
        62 => 118,  // KEY_F4
        63 => 96,   // KEY_F5
        64 => 97,   // KEY_F6
        65 => 98,   // KEY_F7
        66 => 100,  // KEY_F8
        67 => 101,  // KEY_F9
        68 => 109,  // KEY_F10
        69 => 71,   // KEY_NUMLOCK
        71 => 89,   // KEY_KP7
        72 => 91,   // KEY_KP8
        73 => 92,   // KEY_KP9
        74 => 78,   // KEY_KPMINUS
        75 => 86,   // KEY_KP4
        76 => 87,   // KEY_KP5
        77 => 88,   // KEY_KP6
        78 => 69,   // KEY_KPPLUS
        79 => 83,   // KEY_KP1
        80 => 84,   // KEY_KP2
        81 => 85,   // KEY_KP3
        82 => 82,   // KEY_KP0
        83 => 65,   // KEY_KPDOT
        86 => 10,   // KEY_102ND
        87 => 103,  // KEY_F11
        88 => 111,  // KEY_F12
        96 => 76,   // KEY_KPENTER
        97 => 62,   // KEY_RIGHTCTRL
        98 => 75,   // KEY_KPSLASH
        100 => 61,  // KEY_RIGHTALT
        102 => 115, // KEY_HOME
        103 => 126, // KEY_UP
        104 => 116, // KEY_PAGEUP
        105 => 123, // KEY_LEFT
        106 => 124, // KEY_RIGHT
        107 => 119, // KEY_END
        108 => 125, // KEY_DOWN
        109 => 121, // KEY_PAGEDOWN
        110 => 114, // KEY_INSERT
        111 => 117, // KEY_DELETE
        113 => 74,  // KEY_MUTE
        114 => 73,  // KEY_VOLUMEDOWN
        115 => 72,  // KEY_VOLUMEUP
        117 => 81,  // KEY_KPEQUAL
        125 => 55,  // KEY_LEFTMETA
        126 => 54,  // KEY_RIGHTMETA
        _ => return None,
    };
    Some(kvk)
}

/// Maps Linux `BTN_*` pointer button codes to KMTL/DOM button indices
/// (`0 = left`, `1 = middle`, `2 = right`, `3 = side`, `4 = extra`).
pub fn linux_btn_to_kmtl(btn: u32) -> Option<u16> {
    match btn {
        WL_POINTER_BTN_LEFT => Some(0),
        WL_POINTER_BTN_MIDDLE => Some(1),
        WL_POINTER_BTN_RIGHT => Some(2),
        WL_POINTER_BTN_SIDE => Some(3),
        WL_POINTER_BTN_EXTRA => Some(4),
        _ => None,
    }
}

/// Maps XKB depressed/locked modifier bitmasks into `KMTL_INPUT_MOD_*` flags.
pub fn xkb_mods_to_kmtl_flags(depressed: u32, locked: u32) -> u32 {
    let mut out = 0u32;
    if (depressed & (1 << 0)) != 0 {
        out |= KMTL_INPUT_MOD_SHIFT;
    }
    if (locked & (1 << 1)) != 0 {
        out |= KMTL_INPUT_MOD_CAPS;
    }
    if (depressed & (1 << 2)) != 0 {
        out |= KMTL_INPUT_MOD_CTRL;
    }
    if (depressed & (1 << 3)) != 0 {
        out |= KMTL_INPUT_MOD_ALT;
    }
    if (depressed & (1 << 6)) != 0 {
        out |= KMTL_INPUT_MOD_META;
    }
    out
}

/// Converts a finite `f64` coordinate or delta into signed Q16.16 fixed-point.
pub fn f64_to_q16(v: f64) -> i32 {
    if !v.is_finite() {
        return 0;
    }
    let scaled = v * 65536.0;
    if scaled >= f64::from(i32::MAX) {
        i32::MAX
    } else if scaled <= f64::from(i32::MIN) {
        i32::MIN
    } else {
        scaled as i32
    }
}

/// Encodes a 24-byte binary `KmtlInputEvent` packet expected by `kido-vmm` `/ws`.
pub fn encode_kmtl_input_packet(
    ev_type: u16,
    code: u16,
    flags: u32,
    x: f64,
    y: f64,
    dx: f64,
    dy: f64,
) -> [u8; KMTL_BINARY_INPUT_LEN] {
    let mut out = [0u8; KMTL_BINARY_INPUT_LEN];
    out[0..2].copy_from_slice(&ev_type.to_le_bytes());
    out[2..4].copy_from_slice(&code.to_le_bytes());
    out[4..8].copy_from_slice(&flags.to_le_bytes());
    out[8..12].copy_from_slice(&f64_to_q16(x).to_le_bytes());
    out[12..16].copy_from_slice(&f64_to_q16(y).to_le_bytes());
    out[16..20].copy_from_slice(&f64_to_q16(dx).to_le_bytes());
    out[20..24].copy_from_slice(&f64_to_q16(dy).to_le_bytes());
    out
}

/// Translates window-body-local logical coordinates `(bx, by)` into guest
/// framebuffer pixel coordinates for `kido-vmm` `WebToVirtioBridge`.
///
/// When `display_dims` is known and `clamp_out_of_bounds` is `false`, points
/// outside `[0, display_w) x [0, display_h)` return `None` instead of clamping
/// onto the screen edge (which would spuriously trigger macOS Dock/hot corners).
pub fn window_body_to_guest_px(
    guest_x: i32,
    guest_y: i32,
    guest_scale_120: u32,
    bx: i32,
    by: i32,
    display_dims: Option<(u32, u32)>,
    clamp_out_of_bounds: bool,
) -> Option<(f64, f64)> {
    let effective_scale = if guest_scale_120 == 0 {
        120
    } else {
        guest_scale_120.clamp(30, 960)
    };
    let scale = f64::from(effective_scale) / 120.0;
    let raw_x = (f64::from(guest_x) + f64::from(bx)) * scale;
    let raw_y = (f64::from(guest_y) + f64::from(by)) * scale;
    if !raw_x.is_finite() || !raw_y.is_finite() {
        return None;
    }
    match display_dims {
        Some((dw, dh)) if dw > 0 && dh > 0 => {
            let max_x = f64::from(dw.saturating_sub(1));
            let max_y = f64::from(dh.saturating_sub(1));
            if clamp_out_of_bounds {
                Some((raw_x.clamp(0.0, max_x), raw_y.clamp(0.0, max_y)))
            } else if raw_x >= 0.0
                && raw_x <= f64::from(dw)
                && raw_y >= 0.0
                && raw_y <= f64::from(dh)
            {
                Some((raw_x.min(max_x), raw_y.min(max_y)))
            } else {
                None
            }
        }
        _ => {
            if clamp_out_of_bounds {
                Some((raw_x.clamp(0.0, 32767.0), raw_y.clamp(0.0, 32767.0)))
            } else if (0.0..=32767.0).contains(&raw_x) && (0.0..=32767.0).contains(&raw_y) {
                Some((raw_x, raw_y))
            } else {
                None
            }
        }
    }
}

/// Computes the RFC 6455 `Sec-WebSocket-Accept` digest for a client key.
pub fn compute_ws_accept(client_key: &str) -> String {
    let mut buf = Vec::with_capacity(client_key.len() + WS_GUID.len());
    buf.extend_from_slice(client_key.as_bytes());
    buf.extend_from_slice(WS_GUID);
    base64_encode(&sha1_digest(&buf))
}

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in padded.chunks_exact(64) {
        for (dst, bytes) in w[..16].iter_mut().zip(chunk.chunks_exact(4)) {
            *dst = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn read_os_random(dst: &mut [u8]) -> bool {
    let raw = unsafe {
        libc::open(
            c"/dev/urandom".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return false;
    }
    let mut off = 0usize;
    while off < dst.len() {
        let n = unsafe {
            libc::read(
                raw,
                dst[off..].as_mut_ptr().cast(),
                dst.len() - off,
            )
        };
        if n <= 0 {
            unsafe {
                libc::close(raw);
            }
            return false;
        }
        off += n as usize;
    }
    unsafe {
        libc::close(raw);
    }
    true
}

fn seed_prng() -> u64 {
    let mut bytes = [0u8; 8];
    let _ = read_os_random(&mut bytes);
    let mut v = u64::from_ne_bytes(bytes);
    v ^= u64::from(std::process::id()).rotate_left(17) ^ 0x9E37_79B9_7F4A_7C15;
    if v == 0 {
        v = 0xD1B5_4A32_D192_ED03;
    }
    v
}

/// Opens a strictly non-blocking loopback TCP socket so `connect()` never stalls
/// the Wayland compositor event loop.
fn connect_tcp_nonblocking(sock_addr: SocketAddr) -> Result<TcpStream, String> {
    let domain = match sock_addr {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };
    #[cfg(target_os = "linux")]
    let sock_type = libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let sock_type = libc::SOCK_STREAM;

    let raw = unsafe { libc::socket(domain, sock_type, 0) };
    if raw < 0 {
        return Err(format!("socket(): {}", io::Error::last_os_error()));
    }
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };
    #[cfg(not(target_os = "linux"))]
    unsafe {
        let _ = libc::fcntl(owned.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
        let fl = libc::fcntl(owned.as_raw_fd(), libc::F_GETFL);
        if fl >= 0 {
            let _ = libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, fl | libc::O_NONBLOCK);
        }
    }

    let rc = match sock_addr {
        SocketAddr::V4(v4) => {
            let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_port = v4.port().to_be();
            sa.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.ip().octets()),
            };
            unsafe {
                libc::connect(
                    owned.as_raw_fd(),
                    (&sa as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sa.sin6_port = v6.port().to_be();
            sa.sin6_addr = libc::in6_addr {
                s6_addr: v6.ip().octets(),
            };
            unsafe {
                libc::connect(
                    owned.as_raw_fd(),
                    (&sa as *const libc::sockaddr_in6).cast(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(format!("connect({sock_addr}): {err}"));
        }
    }
    let stream = TcpStream::from(owned);
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

enum WsConnState {
    Disconnected {
        retry_at: Option<Instant>,
    },
    Connecting {
        stream: TcpStream,
        started_at: Instant,
        req_buf: Vec<u8>,
        req_off: usize,
        resp_buf: Vec<u8>,
        expected_accept: String,
    },
    Open {
        stream: TcpStream,
        tx_buf: VecDeque<u8>,
        rx_buf: Vec<u8>,
    },
}

/// Non-blocking RFC 6455 binary WebSocket input client for `kido-vmm --web-display`.
pub struct VmmInputClient {
    endpoint: VmmInputEndpoint,
    state: WsConnState,
    prng_state: u64,
    last_ptr_px: (f64, f64),
    held_keys: HashSet<u16>,
    held_buttons: HashSet<u16>,
    scroll_rem_x: i32,
    scroll_rem_y: i32,
    last_scroll_wid: Option<u32>,
    last_scroll_ts_ms: u64,
    needs_reset_on_open: bool,
    has_ever_connected: bool,
}

impl VmmInputClient {
    /// Creates a non-blocking input client and immediately initiates the first
    /// asynchronous TCP + RFC 6455 WebSocket handshake.
    pub fn new(endpoint: VmmInputEndpoint) -> Self {
        let mut client = Self {
            endpoint,
            state: WsConnState::Disconnected { retry_at: None },
            prng_state: seed_prng(),
            last_ptr_px: (0.0, 0.0),
            held_keys: HashSet::new(),
            held_buttons: HashSet::new(),
            scroll_rem_x: 0,
            scroll_rem_y: 0,
            last_scroll_wid: None,
            last_scroll_ts_ms: 0,
            needs_reset_on_open: false,
            has_ever_connected: false,
        };
        client.try_start_connect();
        client
    }

    /// Drives the non-blocking handshake for up to `timeout` (used on startup
    /// and in tests). Returns `true` if the WebSocket reached `Open` state.
    pub fn wait_connected(&mut self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            self.poll_step();
            if self.is_open() {
                return true;
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return false;
            }
            if let Some((fd, events)) = self.poll_interest() {
                let mut pfd = libc::pollfd {
                    fd,
                    events,
                    revents: 0,
                };
                let wait_ms = rem.as_millis().clamp(1, 25) as libc::c_int;
                let _ = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
            } else {
                std::thread::sleep(rem.min(Duration::from_millis(10)));
            }
        }
    }

    pub fn is_open(&self) -> bool {
        matches!(self.state, WsConnState::Open { .. })
    }

    pub fn endpoint(&self) -> &VmmInputEndpoint {
        &self.endpoint
    }

    /// Returns `(fd, poll_events)` to register in the main event loop's `poll()`.
    pub fn poll_interest(&self) -> Option<(RawFd, i16)> {
        match &self.state {
            WsConnState::Disconnected { .. } => None,
            WsConnState::Connecting {
                stream,
                req_buf,
                req_off,
                ..
            } => {
                let events = if *req_off < req_buf.len() {
                    libc::POLLIN | libc::POLLOUT
                } else {
                    libc::POLLIN
                };
                Some((stream.as_raw_fd(), events))
            }
            WsConnState::Open { stream, tx_buf, .. } => {
                let events = if !tx_buf.is_empty() {
                    libc::POLLIN | libc::POLLOUT
                } else {
                    libc::POLLIN
                };
                Some((stream.as_raw_fd(), events))
            }
        }
    }

    /// Returns the next reconnect backoff or handshake timeout deadline, if any.
    pub fn next_deadline(&self) -> Option<Instant> {
        match &self.state {
            WsConnState::Disconnected { retry_at } => *retry_at,
            WsConnState::Connecting { started_at, .. } => Some(*started_at + HANDSHAKE_TIMEOUT),
            WsConnState::Open { .. } => None,
        }
    }

    fn next_rand_u32(&mut self) -> u32 {
        let mut x = self.prng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.prng_state = x;
        ((x.wrapping_mul(0x2545_F491_4F6C_DD1D)) >> 32) as u32
    }

    fn next_mask_key(&mut self) -> [u8; 4] {
        self.next_rand_u32().to_ne_bytes()
    }

    fn try_start_connect(&mut self) {
        if !matches!(self.state, WsConnState::Disconnected { .. }) {
            return;
        }
        if let WsConnState::Disconnected { retry_at: Some(t) } = self.state {
            if Instant::now() < t {
                return;
            }
        }
        let Ok(stream) = connect_tcp_nonblocking(self.endpoint.resolved_addr) else {
            self.state = WsConnState::Disconnected {
                retry_at: Some(Instant::now() + RECONNECT_BACKOFF),
            };
            return;
        };
        let mut nonce = [0u8; 16];
        if !read_os_random(&mut nonce) {
            for chunk in nonce.chunks_exact_mut(4) {
                chunk.copy_from_slice(&self.next_rand_u32().to_ne_bytes());
            }
        }
        let ws_key = base64_encode(&nonce);
        let expected_accept = compute_ws_accept(&ws_key);
        let req = format!(
            "GET {} HTTP/1.1\r\n\
             Host: {}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n",
            self.endpoint.ws_target, self.endpoint.host_header, ws_key
        );
        self.state = WsConnState::Connecting {
            stream,
            started_at: Instant::now(),
            req_buf: req.into_bytes(),
            req_off: 0,
            resp_buf: Vec::with_capacity(512),
            expected_accept,
        };
    }

    fn disconnect(&mut self) {
        if !self.held_keys.is_empty() || !self.held_buttons.is_empty() || self.has_ever_connected {
            self.needs_reset_on_open = true;
        }
        self.held_keys.clear();
        self.held_buttons.clear();
        self.scroll_rem_x = 0;
        self.scroll_rem_y = 0;
        self.last_scroll_wid = None;
        self.last_scroll_ts_ms = 0;
        let next_retry = match self.state {
            WsConnState::Disconnected { retry_at: Some(t) } if t > Instant::now() => t,
            _ => Instant::now() + RECONNECT_BACKOFF,
        };
        self.state = WsConnState::Disconnected {
            retry_at: Some(next_retry),
        };
    }

    /// Advances connect/handshake, flushes queued outbound frames, and drains
    /// server control frames (`PING`/`CLOSE`) completely non-blockingly.
    pub fn poll_step(&mut self) {
        if matches!(self.state, WsConnState::Disconnected { .. }) {
            self.try_start_connect();
        }
        match &mut self.state {
            WsConnState::Disconnected { .. } => {}
            WsConnState::Connecting { .. } => self.step_connecting(),
            WsConnState::Open { .. } => {
                self.flush_tx_nonblock();
                self.pump_rx_nonblock();
            }
        }
    }

    fn step_connecting(&mut self) {
        let mut promote: Option<(TcpStream, Vec<u8>)> = None;
        let mut failed = false;

        if let WsConnState::Connecting {
            stream,
            started_at,
            req_buf,
            req_off,
            resp_buf,
            expected_accept,
        } = &mut self.state
        {
            if started_at.elapsed() >= HANDSHAKE_TIMEOUT {
                failed = true;
            }
            if !failed && *req_off < req_buf.len() {
                // On POSIX non-blocking connect(), wait until POLLOUT signals handshake completion
                // before reading SO_ERROR and writing the HTTP upgrade request.
                if *req_off == 0 {
                    let mut pfd = libc::pollfd {
                        fd: stream.as_raw_fd(),
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    let prc = unsafe { libc::poll(&mut pfd, 1, 0) };
                    if prc == 0 {
                        return;
                    }
                    if prc < 0 {
                        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                            failed = true;
                        } else {
                            return;
                        }
                    }
                }
                if !failed {
                    let mut so_err: libc::c_int = 0;
                    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                    let rc = unsafe {
                        libc::getsockopt(
                            stream.as_raw_fd(),
                            libc::SOL_SOCKET,
                            libc::SO_ERROR,
                            (&mut so_err as *mut libc::c_int).cast(),
                            &mut len,
                        )
                    };
                    if rc != 0 || so_err != 0 {
                        failed = true;
                    } else {
                        while *req_off < req_buf.len() {
                            match stream.write(&req_buf[*req_off..]) {
                                Ok(0) => {
                                    failed = true;
                                    break;
                                }
                                Ok(n) => *req_off += n,
                                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                Err(_) => {
                                    failed = true;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            if !failed && *req_off >= req_buf.len() {
                let mut tmp = [0u8; 512];
                loop {
                    match stream.read(&mut tmp) {
                        Ok(0) => {
                            failed = true;
                            break;
                        }
                        Ok(n) => {
                            resp_buf.extend_from_slice(&tmp[..n]);
                            if let Some(end_pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n")
                            {
                                let hdr_bytes = &resp_buf[..end_pos + 4];
                                let leftover = resp_buf[end_pos + 4..].to_vec();
                                let ok = std::str::from_utf8(hdr_bytes).ok().is_some_and(|text| {
                                    let mut lines = text.split("\r\n");
                                    let status = lines.next().unwrap_or("");
                                    if !status.starts_with("HTTP/1.1 101") {
                                        return false;
                                    }
                                    lines.any(|line| {
                                        line.split_once(':').is_some_and(|(k, v)| {
                                            k.trim().eq_ignore_ascii_case("sec-websocket-accept")
                                                && v.trim() == expected_accept.as_str()
                                        })
                                    })
                                });
                                if ok {
                                    if let Ok(cloned) = stream.try_clone() {
                                        promote = Some((cloned, leftover));
                                    } else {
                                        failed = true;
                                    }
                                } else {
                                    failed = true;
                                }
                                break;
                            }
                            if resp_buf.len() > MAX_HTTP_RESP_BYTES {
                                failed = true;
                                break;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => {
                            failed = true;
                            break;
                        }
                    }
                }
            }
        }

        if let Some((stream, rx_buf)) = promote {
            let need_reset = self.needs_reset_on_open || self.has_ever_connected;
            self.has_ever_connected = true;
            self.needs_reset_on_open = false;
            self.held_keys.clear();
            self.held_buttons.clear();
            self.state = WsConnState::Open {
                stream,
                tx_buf: VecDeque::with_capacity(512),
                rx_buf,
            };
            if need_reset {
                // Guarantee zero stuck keys/buttons in kido-vmm after any reconnect.
                let pkt = encode_kmtl_input_packet(KMTL_IN_EV_FOCUS, 0, 0, 0.0, 0.0, 0.0, 0.0);
                let _ = self.queue_ws_frame(WS_OP_BINARY, &pkt);
            }
            self.flush_tx_nonblock();
            self.pump_rx_nonblock();
        } else if failed {
            self.disconnect();
        }
    }

    fn flush_tx_nonblock(&mut self) {
        let mut failed = false;
        if let WsConnState::Open { stream, tx_buf, .. } = &mut self.state {
            while !tx_buf.is_empty() {
                let (s0, _) = tx_buf.as_slices();
                if s0.is_empty() {
                    tx_buf.make_contiguous();
                    continue;
                }
                match stream.write(s0) {
                    Ok(0) => {
                        failed = true;
                        break;
                    }
                    Ok(n) => {
                        tx_buf.drain(..n);
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
            }
        }
        if failed {
            self.disconnect();
        }
    }

    fn pump_rx_nonblock(&mut self) {
        let mut disconnected = false;
        let mut pongs: Vec<([u8; 125], usize)> = Vec::new();
        let mut saw_close = false;

        if let WsConnState::Open { stream, rx_buf, .. } = &mut self.state {
            let mut tmp = [0u8; 512];
            loop {
                match stream.read(&mut tmp) {
                    Ok(0) => {
                        disconnected = true;
                        break;
                    }
                    Ok(n) => {
                        rx_buf.extend_from_slice(&tmp[..n]);
                        if rx_buf.len() > MAX_RX_BUF_BYTES * 2 {
                            disconnected = true;
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        disconnected = true;
                        break;
                    }
                }
            }

            // Parse complete buffered frames BEFORE enforcing the rx_buf cap so
            // bursts of small control frames never trigger spurious disconnects.
            while rx_buf.len() >= 2 {
                let b0 = rx_buf[0];
                let b1 = rx_buf[1];
                let opcode = b0 & 0x0F;
                let masked = (b1 & 0x80) != 0;
                let len7 = (b1 & 0x7F) as usize;
                let (hdr_len, payload_len) = match len7 {
                    0..=125 => (2usize, len7),
                    126 => {
                        if rx_buf.len() < 4 {
                            break;
                        }
                        let l = u16::from_be_bytes([rx_buf[2], rx_buf[3]]) as usize;
                        (4usize, l)
                    }
                    127 => {
                        if rx_buf.len() < 10 {
                            break;
                        }
                        let l = u64::from_be_bytes(rx_buf[2..10].try_into().unwrap());
                        let Ok(l) = usize::try_from(l) else {
                            disconnected = true;
                            break;
                        };
                        (10usize, l)
                    }
                    _ => unreachable!(),
                };
                if payload_len > MAX_RX_BUF_BYTES {
                    disconnected = true;
                    break;
                }
                let total = hdr_len
                    .saturating_add(if masked { 4 } else { 0 })
                    .saturating_add(payload_len);
                if rx_buf.len() < total {
                    break;
                }
                let payload_start = hdr_len + if masked { 4 } else { 0 };
                match opcode {
                    WS_OP_CLOSE => {
                        saw_close = true;
                        rx_buf.drain(..total);
                        break;
                    }
                    WS_OP_PING if payload_len <= 125 => {
                        let mut buf = [0u8; 125];
                        buf[..payload_len].copy_from_slice(&rx_buf[payload_start..total]);
                        if masked {
                            let mask = [
                                rx_buf[hdr_len],
                                rx_buf[hdr_len + 1],
                                rx_buf[hdr_len + 2],
                                rx_buf[hdr_len + 3],
                            ];
                            for (i, b) in buf[..payload_len].iter_mut().enumerate() {
                                *b ^= mask[i & 3];
                            }
                        }
                        pongs.push((buf, payload_len));
                    }
                    _ => {}
                }
                rx_buf.drain(..total);
            }
            if rx_buf.len() > MAX_RX_BUF_BYTES {
                disconnected = true;
            }
        }

        if saw_close {
            let _ = self.queue_ws_frame(WS_OP_CLOSE, &1000u16.to_be_bytes());
            self.flush_tx_nonblock();
            self.disconnect();
            return;
        }
        if disconnected {
            self.disconnect();
            return;
        }
        for (buf, len) in pongs {
            let _ = self.queue_ws_frame(WS_OP_PONG, &buf[..len]);
        }
        if !matches!(self.state, WsConnState::Disconnected { .. }) {
            self.flush_tx_nonblock();
        }
    }

    fn queue_ws_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), String> {
        if payload.len() > 125 {
            return Err("WebSocket payload exceeds 125-byte short frame limit".to_string());
        }
        if matches!(self.state, WsConnState::Disconnected { .. }) {
            self.try_start_connect();
        }
        if matches!(self.state, WsConnState::Connecting { .. }) {
            self.step_connecting();
        }
        let mask = self.next_mask_key();
        let mut frame = [0u8; 6 + 125];
        frame[0] = 0x80 | (opcode & 0x0F);
        frame[1] = 0x80 | (payload.len() as u8);
        frame[2..6].copy_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame[6 + i] = b ^ mask[i & 3];
        }
        let frame_len = 6 + payload.len();

        let overflow = match &mut self.state {
            WsConnState::Open { tx_buf, .. } => {
                if tx_buf.len() + frame_len > MAX_TX_QUEUE_BYTES {
                    true
                } else {
                    tx_buf.extend(&frame[..frame_len]);
                    false
                }
            }
            _ => return Err("vmm-input-ws not yet connected".to_string()),
        };
        if overflow {
            self.disconnect();
            return Err("vmm-input-ws outbound queue saturated; disconnected".to_string());
        }
        self.flush_tx_nonblock();
        if self.is_open() {
            Ok(())
        } else {
            Err("vmm-input-ws socket closed on write".to_string())
        }
    }

    /// Sends one 24-byte `KmtlInputEvent` packet over the non-blocking WebSocket channel.
    pub fn send_packet(&mut self, pkt: &[u8; KMTL_BINARY_INPUT_LEN]) -> Result<(), String> {
        self.queue_ws_frame(WS_OP_BINARY, pkt)
    }

    /// Sends a synthetic focus event (`focused = false` releases all held HID keys/buttons).
    pub fn send_focus(&mut self, focused: bool) -> Result<(), String> {
        let pkt = encode_kmtl_input_packet(
            KMTL_IN_EV_FOCUS,
            u16::from(focused),
            0,
            0.0,
            0.0,
            0.0,
            0.0,
        );
        self.send_packet(&pkt)
    }

    /// Parks the guest VirtIO tablet pointer at `(0, 0)` (outside application windows)
    /// so no frozen macOS cursor remains inside a window crop after leave or edge hover.
    pub fn send_park_pointer(&mut self) -> Result<(), String> {
        self.last_ptr_px = (0.0, 0.0);
        let pkt = encode_kmtl_input_packet(KMTL_IN_EV_PTR_MOVE, 0, 0, 0.0, 0.0, 0.0, 0.0);
        self.send_packet(&pkt)
    }

    /// Routes pointer move/button/scroll and keyboard events directly into `kido-vmm`
    /// hardware HID. Returns `Ok(true)` if the event was handled by VMM HID (and
    /// must NOT also be sent to `kido-seamless-agent`), or `Ok(false)` for control
    /// events (`FOCUS`, `RAISE`, `CLOSE`, `RESIZE`) that should still go to the agent.
    pub fn dispatch_input_event(
        &mut self,
        event: &InputEventPayload,
        win_geom: Option<(i32, i32, u32)>,
        display_dims: Option<(u32, u32)>,
    ) -> Result<bool, String> {
        let has_held_btn = !self.held_buttons.is_empty();
        match event.kind {
            INPUT_KIND_PTR_MOVE => {
                if let Some((gx, gy, scale_120)) = win_geom {
                    if let Some((px, py)) = window_body_to_guest_px(
                        gx,
                        gy,
                        scale_120,
                        event.a,
                        event.b,
                        display_dims,
                        has_held_btn,
                    ) {
                        self.last_ptr_px = (px, py);
                        let pkt = encode_kmtl_input_packet(
                            KMTL_IN_EV_PTR_MOVE,
                            0,
                            0,
                            px,
                            py,
                            0.0,
                            0.0,
                        );
                        self.send_packet(&pkt)?;
                    }
                }
                Ok(true)
            }
            INPUT_KIND_PTR_BTN => {
                let Some(btn_code) = linux_btn_to_kmtl(event.c as u32) else {
                    return Ok(true);
                };
                let pressed = event.d != 0;
                let coords = match win_geom {
                    Some((gx, gy, scale_120)) => {
                        match window_body_to_guest_px(
                            gx,
                            gy,
                            scale_120,
                            event.a,
                            event.b,
                            display_dims,
                            !pressed,
                        ) {
                            Some(p) => {
                                self.last_ptr_px = p;
                                Some(p)
                            }
                            None if !pressed => Some(self.last_ptr_px),
                            None => None,
                        }
                    }
                    // Always deliver synthetic button-up releases even if the window was just destroyed.
                    None if !pressed => Some(self.last_ptr_px),
                    None => None,
                };
                if let Some((px, py)) = coords {
                    let ev_type = if pressed {
                        KMTL_IN_EV_BTN_DOWN
                    } else {
                        KMTL_IN_EV_BTN_UP
                    };
                    let pkt = encode_kmtl_input_packet(ev_type, btn_code, 0, px, py, 0.0, 0.0);
                    let res = self.send_packet(&pkt);
                    if res.is_ok() {
                        if pressed {
                            self.held_buttons.insert(btn_code);
                        } else {
                            self.held_buttons.remove(&btn_code);
                        }
                    } else if !pressed || !self.held_buttons.is_empty() || !self.held_keys.is_empty()
                    {
                        self.needs_reset_on_open = true;
                        if self.is_open() {
                            self.disconnect();
                        }
                    }
                    res?;
                }
                Ok(true)
            }
            INPUT_KIND_SCROLL => {
                if let Some((gx, gy, scale_120)) = win_geom {
                    if let Some((px, py)) = window_body_to_guest_px(
                        gx,
                        gy,
                        scale_120,
                        event.a,
                        event.b,
                        display_dims,
                        false,
                    ) {
                        if self.last_scroll_wid != Some(event.wid)
                            || event.ts_ms.saturating_sub(self.last_scroll_ts_ms) > 300
                        {
                            self.scroll_rem_x = 0;
                            self.scroll_rem_y = 0;
                            self.last_scroll_wid = Some(event.wid);
                        }
                        self.last_scroll_ts_ms = event.ts_ms;
                        if (self.scroll_rem_x > 0 && event.c < 0)
                            || (self.scroll_rem_x < 0 && event.c > 0)
                        {
                            self.scroll_rem_x = 0;
                        }
                        if (self.scroll_rem_y > 0 && event.d < 0)
                            || (self.scroll_rem_y < 0 && event.d > 0)
                        {
                            self.scroll_rem_y = 0;
                        }
                        let acc_x = self.scroll_rem_x.saturating_add(event.c);
                        let acc_y = self.scroll_rem_y.saturating_add(event.d);
                        let steps_x = (acc_x / SCROLL_PX_PER_DETENT).clamp(-127, 127);
                        let steps_y = (acc_y / SCROLL_PX_PER_DETENT).clamp(-127, 127);
                        self.scroll_rem_x = acc_x % SCROLL_PX_PER_DETENT;
                        self.scroll_rem_y = acc_y % SCROLL_PX_PER_DETENT;
                        if steps_x != 0 || steps_y != 0 {
                            self.last_ptr_px = (px, py);
                            // Position the virtual tablet pointer at the hovered window coordinates
                            // before scrolling (non-overlapping VMM-Native guest canvas).
                            let mv = encode_kmtl_input_packet(
                                KMTL_IN_EV_PTR_MOVE,
                                0,
                                0,
                                px,
                                py,
                                0.0,
                                0.0,
                            );
                            self.send_packet(&mv)?;
                            // Emit whole detents scaled to WebToVirtioBridge's 60 px/detent divisor.
                            let dx = f64::from(steps_x) * 60.0;
                            let dy = f64::from(steps_y) * 60.0;
                            let sc =
                                encode_kmtl_input_packet(KMTL_IN_EV_SCROLL, 0, 0, px, py, dx, dy);
                            self.send_packet(&sc)?;
                        }
                    }
                }
                Ok(true)
            }
            INPUT_KIND_KEY => {
                if let Some(kvk) = linux_evdev_to_kvk(event.a as u32) {
                    let pressed = event.b != 0;
                    let ev_type = if pressed {
                        KMTL_IN_EV_KEY_DOWN
                    } else {
                        KMTL_IN_EV_KEY_UP
                    };
                    let mod_flags = xkb_mods_to_kmtl_flags(event.c as u32, event.d as u32);
                    let pkt =
                        encode_kmtl_input_packet(ev_type, kvk, mod_flags, 0.0, 0.0, 0.0, 0.0);
                    let res = self.send_packet(&pkt);
                    if res.is_ok() {
                        if pressed {
                            self.held_keys.insert(kvk);
                        } else {
                            self.held_keys.remove(&kvk);
                        }
                    } else if !pressed || !self.held_keys.is_empty() || !self.held_buttons.is_empty()
                    {
                        self.needs_reset_on_open = true;
                        if self.is_open() {
                            self.disconnect();
                        }
                    }
                    res?;
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

impl Drop for VmmInputClient {
    fn drop(&mut self) {
        if self.is_open() {
            let _ = self.send_focus(false);
            let _ = self.queue_ws_frame(WS_OP_CLOSE, &1000u16.to_be_bytes());
            self.flush_tx_nonblock();
        }
    }
}
