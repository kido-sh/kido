use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::launch::probe_worker_with_timeout;

pub(super) const WORKER_DIR_ETC: &str = "/etc/kido/metal-workers.d";
pub(super) const WORKER_DIR_LOCAL: &str = "/usr/local/share/kido/metal-workers.d";
pub(super) const WORKER_DIR_USR: &str = "/usr/share/kido/metal-workers.d";

pub const METAL_WORKER_API_VERSION: i64 = 1;
pub const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
pub const WORKER_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
pub(super) const MAX_MANIFEST_NAME_LEN: usize = 64;
pub(super) const MAX_JSON_DEPTH: usize = 32;
pub(super) const MAX_WORKER_SPEC_LEN: usize = 127;

pub const GPU_BACKEND_NAMES: &[&str] = &[
    "auto",
    "vulkan",
    "metal",
    "null",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetalWorkerManifest {
    pub name: String,
    pub exec: PathBuf,
    pub priority: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerSelection {
    Explicit { path: PathBuf, source: &'static str },
    Plugin(MetalWorkerManifest),
    #[allow(dead_code)]
    DefaultFallback(PathBuf),
}

impl WorkerSelection {
    pub fn path(&self) -> &Path {
        match self {
            WorkerSelection::Explicit { path, .. } => path,
            WorkerSelection::Plugin(m) => &m.exec,
            WorkerSelection::DefaultFallback(path) => path,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ProbeOutcome {
    Ready,
    NotAvailable,
    TimedOut,
    SpawnError(String),
}

pub(super) fn is_executable_file(p: &Path) -> bool {
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
}

pub(super) fn is_valid_manifest_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_MANIFEST_NAME_LEN
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub(super) fn validate_manifest_exec(exec: &Path) -> Result<(), String> {
    if !exec.is_absolute() {
        return Err(format!("exec '{}' must be an absolute path", exec.display()));
    }
    if exec
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "exec '{}' must not contain '..' traversal",
            exec.display()
        ));
    }
    if let Some(parent) = exec.parent() {
        let pmeta = std::fs::metadata(parent)
            .map_err(|e| format!("cannot stat parent of '{}': {e}", exec.display()))?;
        let pmode = pmeta.permissions().mode();
        if (pmode & 0o002) != 0 {
            return Err(format!(
                "exec parent directory '{}' must not be world-writable",
                parent.display()
            ));
        }
    }
    let resolved = std::fs::canonicalize(exec)
        .map_err(|e| format!("cannot resolve exec '{}': {e}", exec.display()))?;
    let meta = std::fs::metadata(&resolved)
        .map_err(|e| format!("cannot stat exec '{}': {e}", resolved.display()))?;
    if !meta.is_file() {
        return Err(format!("exec '{}' is not a regular file", exec.display()));
    }
    let mode = meta.permissions().mode();
    if (mode & 0o111) == 0 {
        return Err(format!("exec '{}' is not executable", exec.display()));
    }
    if (mode & 0o002) != 0 {
        return Err(format!("exec '{}' must not be world-writable", exec.display()));
    }
    if let Some(parent) = resolved.parent() {
        let pmeta = std::fs::metadata(parent)
            .map_err(|e| format!("cannot stat parent of '{}': {e}", resolved.display()))?;
        let pmode = pmeta.permissions().mode();
        if (pmode & 0o002) != 0 {
            return Err(format!(
                "exec parent directory '{}' must not be world-writable",
                parent.display()
            ));
        }
    }
    Ok(())
}

/// Validates that a GPU worker spec is bounded to 127 bytes, carries a valid
/// manifest/backend identifier (`auto`, `local`, or `[A-Za-z0-9._-]`) before any
/// `:`, does not start with `:` or contain `..`, and uses strictly ASCII
/// `[A-Za-z0-9._:=-]` in the optional subspec after `:`.
pub fn validate_worker_spec(spec: &str) -> Result<(), String> {
    if spec.len() > MAX_WORKER_SPEC_LEN {
        return Err(format!(
            "invalid GPU worker spec: length {} exceeds maximum {MAX_WORKER_SPEC_LEN}",
            spec.len()
        ));
    }
    if spec
        .bytes()
        .any(|b| b == 0 || b < 0x20 || b == 0x7f || b == b'/' || b == b'\\')
    {
        return Err(
            "invalid GPU worker spec: path separators, NUL, and control characters are forbidden"
                .to_string(),
        );
    }
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.starts_with(':') || trimmed.contains("..") {
        return Err(
            "invalid GPU worker spec: leading ':' and '..' traversal are forbidden".to_string(),
        );
    }
    let (name, subspec) = match trimmed.split_once(':') {
        Some((n, rest)) => (n, Some(rest)),
        None => (trimmed, None),
    };
    if name.is_empty() || (name != "auto" && name != "local" && !is_valid_manifest_name(name)) {
        return Err(format!(
            "invalid GPU worker spec name '{name}' (must be a valid manifest identifier)"
        ));
    }
    if let Some(sub) = subspec {
        if sub.is_empty() {
            return Err("invalid GPU worker spec: empty subspec after ':'".to_string());
        }
        if !sub
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-' | b'='))
        {
            return Err(
                "invalid GPU worker spec subspec: only ASCII [A-Za-z0-9._:=-] characters are allowed"
                    .to_string(),
            );
        }
    }
    Ok(())
}

/// Parses and validates a `--gpu-backend` or `KIDO_GPU_BACKEND` specification.
pub fn parse_gpu_backend_spec(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("GPU backend spec must not be empty".to_string());
    }
    validate_worker_spec(trimmed)?;
    let name = match trimmed.split_once(':') {
        Some((n, _)) => n,
        None => trimmed,
    };
    if !GPU_BACKEND_NAMES.contains(&name) {
        return Err(format!(
            "unsupported GPU backend '{name}' (expected one of: {})",
            GPU_BACKEND_NAMES.join(", ")
        ));
    }
    Ok(trimmed.to_string())
}

/// Decouples KMST snapshot restore worker selection from the saved checkpoint's
/// worker spec so destination backend policy always governs worker resolution.
pub fn select_restore_worker_spec(saved_spec: &str, dest_backend: &str) -> String {
    let _ = saved_spec;
    let trimmed = dest_backend.trim();
    if trimmed.is_empty() || trimmed == "auto" {
        "auto".to_string()
    } else {
        trimmed.to_string()
    }
}

pub(super) fn validate_root_owned_path(path: &Path, label: &str) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot lstat {label} '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("{label} '{}' must not be a symlink", path.display()));
    }
    if meta.uid() != 0 {
        return Err(format!("{label} '{}' must be owned by root", path.display()));
    }
    if (meta.permissions().mode() & 0o022) != 0 {
        return Err(format!(
            "{label} '{}' must not be group- or world-writable",
            path.display()
        ));
    }
    Ok(())
}

/// Verifies `path` is absolute, contains no `..` components, and every component from `/`
/// down to `path` inclusive is a non-symlink owned by root (`uid == 0`) with `(mode & 0o022) == 0`.
pub(super) fn validate_root_owned_path_and_ancestors(path: &Path, label: &str) -> Result<(), String> {
    use std::path::Component;
    if !path.is_absolute() {
        return Err(format!("{label} '{}' must be absolute", path.display()));
    }
    let mut cur = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => cur.push(Path::new("/")),
            Component::Normal(part) => cur.push(part),
            Component::CurDir => continue,
            Component::ParentDir | Component::Prefix(_) => {
                return Err(format!(
                    "{label} '{}' must not contain '..' traversal",
                    path.display()
                ));
            }
        }
        validate_root_owned_path(&cur, label)?;
    }
    Ok(())
}

pub(super) fn system_manifest_dirs() -> [PathBuf; 3] {
    [
        PathBuf::from(WORKER_DIR_ETC),
        PathBuf::from(WORKER_DIR_LOCAL),
        PathBuf::from(WORKER_DIR_USR),
    ]
}

pub(super) fn discover_verified_root_manifest_candidates(dirs: &[PathBuf]) -> Vec<MetalWorkerManifest> {
    let mut by_name: HashMap<String, MetalWorkerManifest> = HashMap::new();
    for dir in dirs {
        if validate_root_owned_path_and_ancestors(dir, "metal worker manifest dir").is_err() {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut json_paths: Vec<PathBuf> = rd
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_str().is_some_and(|s| s.ends_with(".json")))
            .map(|e| e.path())
            .collect();
        json_paths.sort();

        for path in json_paths {
            if validate_root_owned_path(&path, "metal worker manifest").is_err() {
                continue;
            }
            let Ok(mut manifest) = load_manifest_file(&path) else {
                continue;
            };
            let Ok(resolved) = std::fs::canonicalize(&manifest.exec) else {
                continue;
            };
            if validate_root_owned_path_and_ancestors(&resolved, "metal worker executable").is_err()
            {
                continue;
            }
            if !is_executable_file(&resolved) {
                continue;
            }
            // Pin the verified canonical path so later spawn never follows a symlink race.
            manifest.exec = resolved;
            by_name.entry(manifest.name.clone()).or_insert(manifest);
        }
    }
    let mut candidates: Vec<MetalWorkerManifest> = by_name.into_values().collect();
    candidates.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.name.cmp(&b.name))
    });
    candidates
}

pub(super) struct JsonParser<'a> {
    pub(super) src: &'a str,
    pub(super) bytes: &'a [u8],
    pub(super) pos: usize,
}

impl<'a> JsonParser<'a> {
    pub(super) fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    pub(super) fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    pub(super) fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    pub(super) fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(b) => Err(format!(
                "expected '{}' at byte {}, got '{}'",
                expected as char, self.pos, b as char
            )),
            None => Err(format!("unexpected end of JSON, expected '{}'", expected as char)),
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos.checked_add(4).is_none_or(|end| end > self.bytes.len()) {
            return Err("truncated \\u escape".to_string());
        }
        let mut val: u16 = 0;
        for &b in &self.bytes[self.pos..self.pos + 4] {
            let nibble = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err("invalid \\u hex escape".to_string()),
            };
            val = (val << 4) | nibble;
        }
        self.pos += 4;
        Ok(val)
    }

    pub(super) fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err(format!("unescaped control byte 0x{b:02x} in string"));
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self
                    .peek()
                    .ok_or_else(|| "unterminated escape sequence".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.pos + 2 > self.bytes.len()
                                || self.bytes[self.pos] != b'\\'
                                || self.bytes[self.pos + 1] != b'u'
                            {
                                return Err("unpaired high UTF-16 surrogate".to_string());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid low UTF-16 surrogate".to_string());
                            }
                            let cp = 0x10000
                                + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            let ch = char::from_u32(cp)
                                .ok_or_else(|| "invalid Unicode scalar value".to_string())?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err("unexpected low UTF-16 surrogate".to_string());
                        } else {
                            let ch = char::from_u32(code as u32)
                                .ok_or_else(|| "invalid Unicode scalar value".to_string())?;
                            out.push(ch);
                        }
                    }
                    other => return Err(format!("invalid string escape '\\{}'", other as char)),
                }
            } else {
                let rest = &self.src[self.pos..];
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| "unexpected end of string".to_string())?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_integer(&mut self) -> Result<i64, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err("leading zeros are not valid in JSON numbers".to_string());
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("expected integer at byte {}", self.pos)),
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err("expected integer, got floating-point number".to_string());
        }
        self.src[start..self.pos]
            .parse::<i64>()
            .map_err(|_| format!("integer out of range: '{}'", &self.src[start..self.pos]))
    }

    fn skip_number(&mut self) -> Result<(), String> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err("leading zeros are not valid in JSON numbers".to_string());
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid JSON number at byte {}", self.pos)),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("expected digit after decimal point".to_string());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("expected digit in exponent".to_string());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(())
    }

    pub(super) fn parse_bool(&mut self) -> Result<bool, String> {
        self.skip_ws();
        match self.peek() {
            Some(b't') => {
                self.skip_literal(b"true")?;
                Ok(true)
            }
            Some(b'f') => {
                self.skip_literal(b"false")?;
                Ok(false)
            }
            _ => Err(format!("expected boolean at byte {}", self.pos)),
        }
    }

    pub(super) fn parse_u64(&mut self) -> Result<u64, String> {
        self.skip_ws();
        let start = self.pos;
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err("leading zeros are not valid in JSON numbers".to_string());
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("expected unsigned integer at byte {}", self.pos)),
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err("expected unsigned integer, got floating-point number".to_string());
        }
        self.src[start..self.pos]
            .parse::<u64>()
            .map_err(|_| format!("u64 out of range: '{}'", &self.src[start..self.pos]))
    }

    pub(super) fn skip_literal(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("unexpected token at byte {}", self.pos))
        }
    }

    pub(super) fn skip_value(&mut self, depth: usize) -> Result<(), String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeded".to_string());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'"') => {
                let _ = self.parse_string()?;
                Ok(())
            }
            Some(b'{') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_ws();
                    let _ = self.parse_string()?;
                    self.skip_ws();
                    self.expect_byte(b':')?;
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
                    }
                }
            }
            Some(b't') => self.skip_literal(b"true"),
            Some(b'f') => self.skip_literal(b"false"),
            Some(b'n') => self.skip_literal(b"null"),
            Some(b'-' | b'0'..=b'9') => self.skip_number(),
            _ => Err(format!("unexpected token at byte {}", self.pos)),
        }
    }
}

pub fn parse_manifest_json(input: &str) -> Result<MetalWorkerManifest, String> {
    let mut parser = JsonParser::new(input);
    parser.skip_ws();
    parser.expect_byte(b'{')?;
    parser.skip_ws();

    let mut api_version: Option<i64> = None;
    let mut name: Option<String> = None;
    let mut exec: Option<String> = None;
    let mut priority: Option<i32> = None;

    if parser.peek() != Some(b'}') {
        loop {
            parser.skip_ws();
            let key = parser.parse_string()?;
            parser.skip_ws();
            parser.expect_byte(b':')?;
            parser.skip_ws();
            match key.as_str() {
                "api_version" => {
                    if api_version.is_some() {
                        return Err("duplicate field 'api_version'".to_string());
                    }
                    api_version = Some(parser.parse_integer()?);
                }
                "name" => {
                    if name.is_some() {
                        return Err("duplicate field 'name'".to_string());
                    }
                    name = Some(parser.parse_string()?);
                }
                "exec" => {
                    if exec.is_some() {
                        return Err("duplicate field 'exec'".to_string());
                    }
                    exec = Some(parser.parse_string()?);
                }
                "priority" => {
                    if priority.is_some() {
                        return Err("duplicate field 'priority'".to_string());
                    }
                    let raw = parser.parse_integer()?;
                    let p = i32::try_from(raw)
                        .map_err(|_| format!("priority {raw} out of i32 range"))?;
                    priority = Some(p);
                }
                _ => {
                    parser.skip_value(1)?;
                }
            }
            parser.skip_ws();
            match parser.peek() {
                Some(b',') => parser.pos += 1,
                Some(b'}') => break,
                _ => return Err(format!("expected ',' or '}}' at byte {}", parser.pos)),
            }
        }
    }
    parser.expect_byte(b'}')?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("unexpected trailing content at byte {}", parser.pos));
    }

    match api_version {
        Some(METAL_WORKER_API_VERSION) => {}
        Some(other) => {
            return Err(format!(
                "unsupported api_version {other} (expected {METAL_WORKER_API_VERSION})"
            ));
        }
        None => return Err("missing required field 'api_version'".to_string()),
    }

    let name = name.ok_or_else(|| "missing required field 'name'".to_string())?;
    if !is_valid_manifest_name(&name) {
        return Err(format!(
            "invalid worker name '{name}' (must be 1..={MAX_MANIFEST_NAME_LEN} ASCII [A-Za-z0-9._-])"
        ));
    }

    let exec = exec.ok_or_else(|| "missing required field 'exec'".to_string())?;
    if exec.is_empty() || exec.contains('\0') {
        return Err("invalid empty or NUL-containing 'exec' path".to_string());
    }

    Ok(MetalWorkerManifest {
        name,
        exec: PathBuf::from(exec),
        priority: priority.unwrap_or(0),
    })
}

pub(super) fn load_manifest_file(path: &Path) -> Result<MetalWorkerManifest, String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("cannot stat '{}': {e}", path.display()))?;
    if !meta.is_file() {
        return Err("not a regular file".to_string());
    }
    if meta.len() > MAX_MANIFEST_BYTES {
        return Err(format!(
            "manifest exceeds maximum size of {MAX_MANIFEST_BYTES} bytes"
        ));
    }
    if (meta.permissions().mode() & 0o002) != 0 {
        return Err("manifest file must not be world-writable".to_string());
    }
    let file = File::open(path).map_err(|e| format!("open failed: {e}"))?;
    let mut buf = Vec::new();
    file.take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read failed: {e}"))?;
    if buf.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(format!(
            "manifest exceeds maximum size of {MAX_MANIFEST_BYTES} bytes"
        ));
    }
    let text = String::from_utf8(buf).map_err(|_| "manifest is not valid UTF-8".to_string())?;
    let manifest = parse_manifest_json(&text)?;
    validate_manifest_exec(&manifest.exec)?;
    Ok(manifest)
}

pub(super) fn default_sibling_worker_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "kido-metal-worker"
    } else {
        "kido-vk-worker"
    }
}

pub(super) fn expected_sibling_worker_for_backend(name: &str) -> Option<(&'static str, bool)> {
    match name {
        "vulkan" => Some(("kido-vk-worker", false)),
        "metal" => Some(("kido-metal-worker", false)),
        "null" => Some(("kido-null-gpu-worker", false)),
        _ => None,
    }
}

/// Checks for a named sibling worker binary residing in `dir`.
/// Rejects symlinks, group/world-writable directories or binaries, and binaries owned by
/// another non-root user.
pub(super) fn verified_sibling_worker_in_dir(dir: &Path, bin_name: &str) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    if bin_name.is_empty() || bin_name.contains('/') || bin_name.contains('\\') {
        return None;
    }
    let dir_meta = std::fs::symlink_metadata(dir).ok()?;
    if !dir_meta.file_type().is_dir() || (dir_meta.mode() & 0o022) != 0 {
        return None;
    }
    let euid = unsafe { libc::geteuid() };
    if dir_meta.uid() != 0 && dir_meta.uid() != euid {
        return None;
    }
    let cand = dir.join(bin_name);
    let meta = std::fs::symlink_metadata(&cand).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let mode = meta.mode();
    if (mode & 0o111) == 0 || (mode & 0o022) != 0 {
        return None;
    }
    if meta.uid() != 0 && meta.uid() != euid {
        return None;
    }
    Some(cand)
}

/// Checks for a named sibling worker residing in the exact same directory as `kido-vmm`.
pub(super) fn verified_sibling_worker_named(bin_name: &str) -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    verified_sibling_worker_in_dir(dir, bin_name)
}

pub(super) fn resolve_metal_worker_for_spec_with<S, P>(
    spec: &str,
    explicit: Option<(&'static str, &Path)>,
    candidates: Vec<MetalWorkerManifest>,
    mut lookup_sibling: S,
    mut probe: P,
) -> Result<(WorkerSelection, Option<String>), String>
where
    S: FnMut(&str) -> Option<PathBuf>,
    P: FnMut(&Path) -> ProbeOutcome,
{
    validate_worker_spec(spec)?;
    let trimmed = spec.trim();
    let (name, subspec) = if trimmed.is_empty() {
        ("auto", None)
    } else {
        match trimmed.split_once(':') {
            Some((n, rest)) => (n, Some(rest.to_string())),
            None => (trimmed, None),
        }
    };
    let effective_subspec_for = |backend_name: &str, raw_sub: Option<String>| -> Option<String> {
        if matches!(
            expected_sibling_worker_for_backend(backend_name),
            Some((_, true))
        ) {
            Some(match raw_sub {
                Some(s) => format!("{backend_name}:{s}"),
                None => backend_name.to_string(),
            })
        } else {
            raw_sub
        }
    };
    // Always honor operator-pinned --gpu-worker / --vk-worker directly without consulting
    // environment variables, user-writable manifest directories, or PATH.
    if let Some((flag, p)) = explicit {
        if is_executable_file(p) {
            return Ok((
                WorkerSelection::Explicit {
                    path: p.to_path_buf(),
                    source: flag,
                },
                effective_subspec_for(name, subspec),
            ));
        }
        return Err(format!("{flag} '{}' is not an executable file", p.display()));
    }
    if name == "auto" || name == "local" {
        let mut ordered: Vec<MetalWorkerManifest> = candidates
            .into_iter()
            .filter(|c| c.name != "null")
            .collect();
        ordered.sort_by(|a, b| {
            {
                b.priority.cmp(&a.priority).then_with(|| a.name.cmp(&b.name))
            }
        });
        for candidate in ordered {
            if matches!(probe(&candidate.exec), ProbeOutcome::Ready) {
                let eff = effective_subspec_for(&candidate.name, subspec);
                return Ok((WorkerSelection::Plugin(candidate), eff));
            }
        }
        if let Some(sibling) = lookup_sibling(default_sibling_worker_name()) {
            return Ok((WorkerSelection::DefaultFallback(sibling), subspec));
        }
        return Err(
            "no verified root-owned Metal GPU worker manifest found in system metal-workers.d (pass --gpu-worker to pin a binary)"
                .to_string(),
        );
    }
    for candidate in candidates {
        if candidate.name == name {
            match probe(&candidate.exec) {
                ProbeOutcome::Ready => {
                    return Ok((
                        WorkerSelection::Plugin(candidate),
                        effective_subspec_for(name, subspec),
                    ));
                }
                ProbeOutcome::NotAvailable => {
                    return Err(format!("metal worker '{name}' reported not available"));
                }
                ProbeOutcome::TimedOut => {
                    return Err(format!("metal worker '{name}' probe timed out"));
                }
                ProbeOutcome::SpawnError(e) => {
                    return Err(format!("metal worker '{name}' probe failed: {e}"));
                }
            }
        }
    }
    if let Some((bin_name, _)) = expected_sibling_worker_for_backend(name) {
        if let Some(sibling) = lookup_sibling(bin_name) {
            return Ok((
                WorkerSelection::DefaultFallback(sibling),
                effective_subspec_for(name, subspec),
            ));
        }
        return Err(format!(
            "GPU backend '{name}' is not available: no verified root-owned manifest and sibling binary '{bin_name}' was not found"
        ));
    }
    Err(format!(
        "unknown GPU worker spec '{trimmed}' (no matching root-owned manifest in system metal-workers.d)"
    ))
}

pub fn resolve_metal_worker_for_spec(
    spec: &str,
    explicit: Option<(&'static str, &Path)>,
) -> Result<(WorkerSelection, Option<String>), String> {
    // Without an operator-pinned worker binary, resolve strictly via verified root-owned
    // system manifests and verified sibling binaries (never user-writable HOME/XDG or PATH).
    let candidates = if explicit.is_some() {
        Vec::new()
    } else {
        let manifest_dirs = system_manifest_dirs();
        discover_verified_root_manifest_candidates(&manifest_dirs)
    };
    resolve_metal_worker_for_spec_with(
        spec,
        explicit,
        candidates,
        verified_sibling_worker_named,
        |exec| probe_worker_with_timeout(exec, WORKER_PROBE_TIMEOUT),
    )
}
