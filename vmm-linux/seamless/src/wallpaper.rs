//! Optional Linux desktop wallpaper reader for guest backdrop refraction sync.
//!
//! Reads GNOME `gsettings` (`org.gnome.desktop.background picture-uri` or
//! `picture-uri-dark` when `color-scheme` is `prefer-dark`), or an explicit
//! local file path override, validates PNG/JPEG headers and bounded regular
//! file size, and returns raw image bytes for `SET_WALLPAPER_BACKDROP`.

use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::io::FromRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::protocol::{WALLPAPER_FMT_JPEG, WALLPAPER_FMT_PNG};

pub const MAX_WALLPAPER_BYTES: usize = 12 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WallpaperFormat {
    Png,
    Jpeg,
}

impl WallpaperFormat {
    pub fn wire_format(self) -> u8 {
        match self {
            Self::Png => WALLPAPER_FMT_PNG,
            Self::Jpeg => WALLPAPER_FMT_JPEG,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WallpaperImage {
    pub format: WallpaperFormat,
    pub path: PathBuf,
    pub bytes: Vec<u8>,
}

/// Detects PNG or JPEG image signature from leading magic bytes.
pub fn detect_image_format(bytes: &[u8]) -> Option<WallpaperFormat> {
    const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    const JPEG_MAGIC: &[u8; 3] = &[0xFF, 0xD8, 0xFF];
    if bytes.starts_with(PNG_MAGIC) {
        Some(WallpaperFormat::Png)
    } else if bytes.starts_with(JPEG_MAGIC) {
        Some(WallpaperFormat::Jpeg)
    } else {
        None
    }
}

/// Parses a `gsettings` output line such as `'file:///usr/share/backgrounds/foo%20bar.png'`
/// into an absolute local filesystem path.
pub fn parse_gsettings_file_uri(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    let unquoted = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        .or_else(|| trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
        .unwrap_or(trimmed)
        .trim();
    if unquoted.is_empty() {
        return Err("empty wallpaper URI".to_string());
    }
    let path_encoded = if let Some(rest) = unquoted.strip_prefix("file://") {
        // Accept both file:///abs/path and file://localhost/abs/path.
        if let Some(after_host) = rest.strip_prefix("localhost/") {
            format!("/{after_host}")
        } else if rest.starts_with('/') {
            rest.to_string()
        } else {
            return Err(format!("non-local file URI '{unquoted}'"));
        }
    } else if unquoted.starts_with('/') {
        unquoted.to_string()
    } else {
        return Err(format!("unsupported wallpaper URI scheme '{unquoted}'"));
    };

    let decoded = percent_decode_utf8(&path_encoded)?;
    if decoded.contains('\0') {
        return Err("wallpaper path contains NUL byte".to_string());
    }
    let path = PathBuf::from(decoded);
    if !path.is_absolute() {
        return Err(format!(
            "wallpaper path '{}' is not absolute",
            path.display()
        ));
    }
    Ok(path)
}

fn percent_decode_utf8(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("truncated percent-escape in file URI".to_string());
            }
            let hi = hex_nibble(bytes[i + 1])
                .ok_or_else(|| "invalid hex digit in file URI".to_string())?;
            let lo = hex_nibble(bytes[i + 2])
                .ok_or_else(|| "invalid hex digit in file URI".to_string())?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "percent-decoded file URI is not valid UTF-8".to_string())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Loads a bounded regular PNG or JPEG wallpaper file from disk without
/// stat-then-open TOCTOU races (`O_RDONLY | O_NONBLOCK | O_CLOEXEC` + `fstat`).
pub fn load_wallpaper_file(path: &Path) -> Result<WallpaperImage, String> {
    let cpath = CString::new(path.to_string_lossy().as_bytes())
        .map_err(|_| "wallpaper path contains NUL byte".to_string())?;
    let flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let raw_fd = unsafe { libc::open(cpath.as_ptr(), flags) };
    if raw_fd < 0 {
        return Err(format!(
            "open wallpaper '{}': {}",
            path.display(),
            io::Error::last_os_error()
        ));
    }
    let mut file = unsafe { File::from_raw_fd(raw_fd) };
    let meta = file
        .metadata()
        .map_err(|e| format!("fstat wallpaper '{}': {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("wallpaper '{}' is not a regular file", path.display()));
    }
    if meta.len() == 0 || meta.len() > MAX_WALLPAPER_BYTES as u64 {
        return Err(format!(
            "wallpaper '{}' size {} outside 1..={MAX_WALLPAPER_BYTES}",
            path.display(),
            meta.len()
        ));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.by_ref()
        .take((MAX_WALLPAPER_BYTES as u64) + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read wallpaper '{}': {e}", path.display()))?;
    if bytes.len() > MAX_WALLPAPER_BYTES {
        return Err(format!(
            "wallpaper '{}' exceeded max size {MAX_WALLPAPER_BYTES}",
            path.display()
        ));
    }
    let format = detect_image_format(&bytes).ok_or_else(|| {
        format!(
            "wallpaper '{}' is not a PNG or JPEG image",
            path.display()
        )
    })?;
    Ok(WallpaperImage {
        format,
        path: path.to_path_buf(),
        bytes,
    })
}

/// Queries GNOME `gsettings` for the active wallpaper path and loads its bytes.
pub fn read_gnome_wallpaper(override_path: Option<&Path>) -> Result<WallpaperImage, String> {
    if let Some(p) = override_path {
        return load_wallpaper_file(p);
    }

    let prefer_dark = run_gsettings(&["get", "org.gnome.desktop.interface", "color-scheme"])
        .map(|s| s.contains("prefer-dark"))
        .unwrap_or(false);

    let keys: &[&str] = if prefer_dark {
        &["picture-uri-dark", "picture-uri"]
    } else {
        &["picture-uri", "picture-uri-dark"]
    };

    let mut last_err = String::from("gsettings did not return a valid wallpaper URI");
    for key in keys {
        match run_gsettings(&["get", "org.gnome.desktop.background", key])
            .and_then(|raw| parse_gsettings_file_uri(&raw))
            .and_then(|path| load_wallpaper_file(&path))
        {
            Ok(img) => return Ok(img),
            Err(e) => last_err = format!("{key}: {e}"),
        }
    }
    Err(last_err)
}

fn run_gsettings(args: &[&str]) -> Result<String, String> {
    let output = Command::new("gsettings")
        .args(args)
        .output()
        .map_err(|e| format!("spawn gsettings: {e}"))?;
    if !output.status.success() {
        return Err(format!("gsettings exited with {}", output.status));
    }
    String::from_utf8(output.stdout).map_err(|_| "gsettings stdout is not UTF-8".to_string())
}
