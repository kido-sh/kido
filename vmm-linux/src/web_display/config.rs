//! CLI/environment configuration parsing and constant-time token comparison.

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// Default and hard bounds for viewer concurrency and display frame geometry.
pub const DEFAULT_MAX_VIEWERS: usize = 4;
pub const MAX_ALLOWED_VIEWERS: usize = 16;
pub const MIN_FRAME_DIM: u32 = 64;
pub const MAX_FRAME_DIM: u32 = 8192;
pub const MAX_FRAME_BYTES: usize = 128 * 1024 * 1024;
pub const DEFAULT_DISPLAY_WIDTH: u32 = 1280;
pub const DEFAULT_DISPLAY_HEIGHT: u32 = 720;

/// Configuration for [`super::WebDisplayServer`].
#[derive(Debug, Clone)]
pub struct WebDisplayConfig {
    pub bind_addr: SocketAddr,
    pub token: Option<String>,
    pub width: u32,
    pub height: u32,
    pub max_viewers: usize,
    pub default_input_only: bool,
}

impl Default for WebDisplayConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
            token: None,
            width: DEFAULT_DISPLAY_WIDTH,
            height: DEFAULT_DISPLAY_HEIGHT,
            max_viewers: DEFAULT_MAX_VIEWERS,
            default_input_only: false,
        }
    }
}

/// Parses `--web-display` bind address. Bare ports (`8080`, `:8080`) default to `127.0.0.1`.
pub fn parse_web_display_addr(raw: &str) -> Result<SocketAddr, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty --web-display address".to_string());
    }
    if let Some(port_str) = s.strip_prefix(':') {
        let port = port_str
            .parse::<u16>()
            .map_err(|_| format!("invalid --web-display port '{raw}'"))?;
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }
    if s.chars().all(|c| c.is_ascii_digit()) {
        let port = s
            .parse::<u16>()
            .map_err(|_| format!("invalid --web-display port '{raw}'"))?;
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }
    s.parse::<SocketAddr>().map_err(|_| {
        format!("invalid --web-display '{raw}' (expected HOST:PORT, :PORT, or PORT)")
    })
}

/// Parses `--web-display-size` (`WxH`) with strict bounds.
pub fn parse_web_display_size(raw: &str) -> Result<(u32, u32), String> {
    let s = raw.trim();
    let (w_str, h_str) = s
        .split_once('x')
        .or_else(|| s.split_once('X'))
        .ok_or_else(|| format!("invalid --web-display-size '{raw}' (expected WxH)"))?;
    let w = w_str
        .parse::<u32>()
        .map_err(|_| format!("invalid --web-display-size width '{raw}'"))?;
    let h = h_str
        .parse::<u32>()
        .map_err(|_| format!("invalid --web-display-size height '{raw}'"))?;
    if !(MIN_FRAME_DIM..=MAX_FRAME_DIM).contains(&w)
        || !(MIN_FRAME_DIM..=MAX_FRAME_DIM).contains(&h)
    {
        return Err(format!(
            "--web-display-size '{raw}' out of range ({MIN_FRAME_DIM}..={MAX_FRAME_DIM})"
        ));
    }
    Ok((w, h))
}

/// Generates a cryptographically random 128-bit (32 lowercase hex chars) bearer/query token.
pub fn generate_web_display_token() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    let mut f = std::fs::File::open("/dev/urandom")
        .map_err(|e| format!("open /dev/urandom for web display token: {e}"))?;
    f.read_exact(&mut bytes)
        .map_err(|e| format!("read /dev/urandom for web display token: {e}"))?;
    let mut out = String::with_capacity(32);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

/// Validates or generates (`auto`) a bearer/query authentication token.
pub fn resolve_web_display_token(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("--web-display-token must not be empty".to_string());
    }
    if s.eq_ignore_ascii_case("auto") {
        return generate_web_display_token();
    }
    if s.len() > 256 {
        return Err("--web-display-token exceeds 256 bytes".to_string());
    }
    if !s
        .bytes()
        .all(|b| (0x21..=0x7E).contains(&b) && b != b'"' && b != b'\'' && b != b'\\')
    {
        return Err(
            "--web-display-token must contain only printable ASCII characters without spaces or quotes"
                .to_string(),
        );
    }
    Ok(s.to_string())
}

/// Resolves `--web-display-token` for a target bind address.
///
/// When omitted, generates a random 32-hex token by default. Explicit `none` disables
/// token auth only on loopback addresses (`127.0.0.1`, `::1`).
pub fn resolve_web_display_token_for_bind(
    raw: Option<&str>,
    bind_addr: SocketAddr,
) -> Result<Option<String>, String> {
    let Some(raw_val) = raw else {
        return Ok(Some(generate_web_display_token()?));
    };
    let s = raw_val.trim();
    if s.eq_ignore_ascii_case("none") {
        if !bind_addr.ip().is_loopback() {
            return Err(format!(
                "--web-display-token none is only allowed on loopback addresses (got {bind_addr})"
            ));
        }
        return Ok(None);
    }
    Ok(Some(resolve_web_display_token(s)?))
}

/// Constant-time byte slice comparison (never short-circuits on content mismatch).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff: u8 = if a.len() == b.len() { 0 } else { 1 };
    for i in 0..max_len {
        let xa = *a.get(i).unwrap_or(&0);
        let xb = *b.get(i).unwrap_or(&0);
        diff |= xa ^ xb;
    }
    diff == 0
}
