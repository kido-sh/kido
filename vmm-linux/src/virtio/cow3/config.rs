use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use crate::cow_io::{
    parse_byte_size, IsolationProfile, COW_BLOCK_SIZE, DEFAULT_DISK_QUOTA, DEFAULT_DISK_RAM_BUDGET,
};

pub const MIN_BLK_BYTES: u32 = 4096;
pub const MAX_BLK_BYTES: u32 = 262_144;
pub const MIN_SEG_BYTES: u64 = 1024 * 1024;
pub const MAX_SEG_BYTES: u64 = 1024 * 1024 * 1024;
pub const MIN_FD_LRU: usize = 4;
pub const MAX_FD_LRU: usize = 4096;
pub const MIN_RADIX_CACHE: usize = 16;
pub const MAX_RADIX_CACHE: usize = 262_144;
pub const MIN_COALESCE_BYTES: usize = 4096;
pub const MAX_COALESCE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_CONF_BYTES: u64 = 256 * 1024;
pub const MAX_GRACE_EPOCHS: u64 = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Cow3Profile {
    Balanced = 0,
    LargeBlob = 1,
    Ephemeral = 2,
}

impl Cow3Profile {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "balanced" => Ok(Self::Balanced),
            "large-blob" | "large_blob" => Ok(Self::LargeBlob),
            "ephemeral" => Ok(Self::Ephemeral),
            _ => Err(format!(
                "invalid disk profile '{s}' (expected balanced|large-blob|ephemeral)"
            )),
        }
    }

    pub fn from_u8(v: u8) -> Result<Self, String> {
        match v {
            0 => Ok(Self::Balanced),
            1 => Ok(Self::LargeBlob),
            2 => Ok(Self::Ephemeral),
            _ => Err(format!("invalid KIDOCOW3 profile code {v}")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Balanced => "balanced",
            Self::LargeBlob => "large-blob",
            Self::Ephemeral => "ephemeral",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cow3Config {
    pub profile: Cow3Profile,
    pub block_bytes: u32,
    pub subcluster_bits: u8,
    pub segment_max_bytes: u64,
    pub fd_lru_cap: usize,
    pub radix_cache_entries: usize,
    pub read_coalesce_bytes: usize,
    pub gc_live_ratio_pct: u8,
    pub gc_geometric_ratio: u8,
    pub gc_grace_epochs: u64,
    pub dedup_offline: bool,
    pub isolation: IsolationProfile,
    pub ram_budget: u64,
    pub disk_quota: u64,
    pub sync_on_commit: bool,
}

impl Default for Cow3Config {
    fn default() -> Self {
        Self::for_profile(Cow3Profile::Balanced)
    }
}

impl Cow3Config {
    pub fn for_profile(profile: Cow3Profile) -> Self {
        match profile {
            Cow3Profile::Balanced => Self {
                profile,
                block_bytes: 4096,
                subcluster_bits: 0,
                segment_max_bytes: 64 * 1024 * 1024,
                fd_lru_cap: 32,
                radix_cache_entries: 1024,
                read_coalesce_bytes: 1024 * 1024,
                gc_live_ratio_pct: 50,
                gc_geometric_ratio: 2,
                gc_grace_epochs: 2,
                dedup_offline: false,
                isolation: IsolationProfile::Standard,
                ram_budget: DEFAULT_DISK_RAM_BUDGET,
                disk_quota: DEFAULT_DISK_QUOTA,
                sync_on_commit: true,
            },
            Cow3Profile::LargeBlob => Self {
                profile,
                block_bytes: 4096,
                subcluster_bits: 0,
                segment_max_bytes: 256 * 1024 * 1024,
                fd_lru_cap: 32,
                radix_cache_entries: 1024,
                read_coalesce_bytes: 4 * 1024 * 1024,
                gc_live_ratio_pct: 50,
                gc_geometric_ratio: 2,
                gc_grace_epochs: 2,
                dedup_offline: false,
                isolation: IsolationProfile::Standard,
                ram_budget: DEFAULT_DISK_RAM_BUDGET,
                disk_quota: DEFAULT_DISK_QUOTA,
                sync_on_commit: true,
            },
            Cow3Profile::Ephemeral => Self {
                profile,
                block_bytes: 4096,
                subcluster_bits: 0,
                segment_max_bytes: 64 * 1024 * 1024,
                fd_lru_cap: 16,
                radix_cache_entries: 512,
                read_coalesce_bytes: 1024 * 1024,
                gc_live_ratio_pct: 50,
                gc_geometric_ratio: 2,
                gc_grace_epochs: 1,
                dedup_offline: false,
                isolation: IsolationProfile::Standard,
                ram_budget: DEFAULT_DISK_RAM_BUDGET,
                disk_quota: DEFAULT_DISK_QUOTA,
                sync_on_commit: false,
            },
        }
    }

    pub fn layout_4k() -> Self {
        let mut cfg = Self::for_profile(Cow3Profile::Balanced);
        cfg.block_bytes = 4096;
        cfg.subcluster_bits = 0;
        cfg
    }

    pub fn layout_64k_sub4k() -> Self {
        let mut cfg = Self::for_profile(Cow3Profile::Balanced);
        cfg.block_bytes = 65_536;
        cfg.subcluster_bits = 16;
        cfg
    }

    pub fn layout_64k_naive() -> Self {
        let mut cfg = Self::for_profile(Cow3Profile::Balanced);
        cfg.block_bytes = 65_536;
        cfg.subcluster_bits = 0;
        cfg
    }

    pub fn layout_256k_naive() -> Self {
        let mut cfg = Self::for_profile(Cow3Profile::LargeBlob);
        cfg.block_bytes = 262_144;
        cfg.subcluster_bits = 0;
        cfg
    }

    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_BLK_BYTES..=MAX_BLK_BYTES).contains(&self.block_bytes)
            || !self.block_bytes.is_power_of_two()
        {
            return Err(format!(
                "invalid block_bytes {} (expected power-of-2 in {}..={})",
                self.block_bytes, MIN_BLK_BYTES, MAX_BLK_BYTES
            ));
        }
        match self.subcluster_bits {
            0 => {}
            16 => {
                if self.block_bytes != 65_536 {
                    return Err(format!(
                        "subcluster_bits=16 requires block_bytes=65536 (got {})",
                        self.block_bytes
                    ));
                }
            }
            other => {
                return Err(format!(
                    "unsupported subcluster_bits {other} (expected 0 or 16)"
                ));
            }
        }
        if !(MIN_SEG_BYTES..=MAX_SEG_BYTES).contains(&self.segment_max_bytes)
            || !self.segment_max_bytes.is_multiple_of(COW_BLOCK_SIZE)
            || !self.segment_max_bytes.is_multiple_of(self.block_bytes as u64)
        {
            return Err(format!(
                "invalid segment_max_bytes {} (must be in {}..={} and aligned to block_bytes)",
                self.segment_max_bytes, MIN_SEG_BYTES, MAX_SEG_BYTES
            ));
        }
        if !(MIN_FD_LRU..=MAX_FD_LRU).contains(&self.fd_lru_cap) {
            return Err(format!(
                "invalid fd_lru_cap {} (expected {}..={})",
                self.fd_lru_cap, MIN_FD_LRU, MAX_FD_LRU
            ));
        }
        if !(MIN_RADIX_CACHE..=MAX_RADIX_CACHE).contains(&self.radix_cache_entries) {
            return Err(format!(
                "invalid radix_cache_entries {} (expected {}..={})",
                self.radix_cache_entries, MIN_RADIX_CACHE, MAX_RADIX_CACHE
            ));
        }
        if !(MIN_COALESCE_BYTES..=MAX_COALESCE_BYTES).contains(&self.read_coalesce_bytes)
            || !(self.read_coalesce_bytes as u64).is_multiple_of(COW_BLOCK_SIZE)
        {
            return Err(format!(
                "invalid read_coalesce_bytes {} (expected 4K-aligned in {}..={})",
                self.read_coalesce_bytes, MIN_COALESCE_BYTES, MAX_COALESCE_BYTES
            ));
        }
        if !(1..=95).contains(&self.gc_live_ratio_pct) {
            return Err(format!(
                "invalid gc_live_ratio_pct {} (expected 1..=95)",
                self.gc_live_ratio_pct
            ));
        }
        if !(2..=8).contains(&self.gc_geometric_ratio) {
            return Err(format!(
                "invalid gc_geometric_ratio {} (expected 2..=8)",
                self.gc_geometric_ratio
            ));
        }
        if self.gc_grace_epochs > MAX_GRACE_EPOCHS {
            return Err(format!(
                "invalid gc_grace_epochs {} (max {})",
                self.gc_grace_epochs, MAX_GRACE_EPOCHS
            ));
        }
        if self.isolation == IsolationProfile::Strict && self.dedup_offline {
            return Err(
                "dedup_offline is forbidden under --isolation=strict".to_string()
            );
        }
        Ok(())
    }

    /// Parses a Postgres-style `key = value` configuration file (`kido-disk.conf`).
    pub fn parse_conf_str(text: &str) -> Result<Self, String> {
        let mut cfg = Self::default();
        let mut overrides: Vec<(usize, String, String)> = Vec::new();
        for (idx, raw_line) in text.lines().enumerate() {
            let line_no = idx + 1;
            let stripped = strip_conf_comment(raw_line).trim();
            if stripped.is_empty() {
                continue;
            }
            let Some((k, v)) = stripped.split_once('=') else {
                return Err(format!(
                    "kido-disk.conf line {line_no}: expected 'key = value'"
                ));
            };
            let key = k.trim().to_ascii_lowercase();
            let val = unquote_conf_value(v.trim())
                .map_err(|e| format!("kido-disk.conf line {line_no}: {e}"))?;
            if key == "profile" {
                let prof = Cow3Profile::parse(&val)
                    .map_err(|e| format!("kido-disk.conf line {line_no}: {e}"))?;
                cfg = Self::for_profile(prof);
            } else {
                overrides.push((line_no, key, val));
            }
        }
        for (line_no, key, val) in overrides {
            cfg.apply_kv(&key, &val)
                .map_err(|e| format!("kido-disk.conf line {line_no}: {e}"))?;
        }
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load_conf_file(path: &Path) -> Result<Self, String> {
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)
            .map_err(|e| format!("open disk config '{}': {e}", path.display()))?;
        let meta = f
            .metadata()
            .map_err(|e| format!("stat disk config '{}': {e}", path.display()))?;
        if !meta.is_file() {
            return Err(format!("disk config '{}' is not a regular file", path.display()));
        }
        if meta.len() > MAX_CONF_BYTES {
            return Err(format!(
                "disk config '{}' exceeds {} bytes",
                path.display(),
                MAX_CONF_BYTES
            ));
        }
        let mut raw = Vec::new();
        f.take(MAX_CONF_BYTES + 1)
            .read_to_end(&mut raw)
            .map_err(|e| format!("read disk config '{}': {e}", path.display()))?;
        if raw.len() as u64 > MAX_CONF_BYTES {
            return Err(format!(
                "disk config '{}' exceeds {} bytes",
                path.display(),
                MAX_CONF_BYTES
            ));
        }
        let text = String::from_utf8(raw)
            .map_err(|_| format!("disk config '{}' is not valid UTF-8", path.display()))?;
        Self::parse_conf_str(&text)
    }

    /// Applies one `--disk-opt key=value` (or comma-separated list of `key=value`) override.
    pub fn apply_disk_opt(&mut self, opt: &str) -> Result<(), String> {
        for part in opt.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((k, v)) = trimmed.split_once('=') else {
                return Err(format!(
                    "invalid --disk-opt '{trimmed}' (expected key=value)"
                ));
            };
            let key = k.trim().to_ascii_lowercase();
            let val = unquote_conf_value(v.trim())?;
            if key == "profile" {
                let prof = Cow3Profile::parse(&val)?;
                let iso = self.isolation;
                *self = Self::for_profile(prof);
                if iso == IsolationProfile::Strict {
                    self.isolation = IsolationProfile::Strict;
                    self.dedup_offline = false;
                }
            } else {
                self.apply_kv(&key, &val)?;
            }
        }
        self.validate()
    }

    fn apply_kv(&mut self, key: &str, val: &str) -> Result<(), String> {
        match key {
            "block_size" | "block_bytes" => {
                let bytes = parse_byte_size(val)?;
                self.block_bytes = u32::try_from(bytes)
                    .map_err(|_| format!("block_size '{val}' exceeds u32"))?;
            }
            "subcluster_count" | "subcluster_bits" => {
                self.subcluster_bits = val
                    .parse::<u8>()
                    .map_err(|_| format!("invalid subcluster_count '{val}'"))?;
            }
            "segment_max_bytes" | "segment_size" => {
                self.segment_max_bytes = parse_byte_size(val)?;
            }
            "fd_lru_cap" | "max_open_segments" => {
                self.fd_lru_cap = val
                    .parse::<usize>()
                    .map_err(|_| format!("invalid fd_lru_cap '{val}'"))?;
            }
            "radix_cache_entries" => {
                self.radix_cache_entries = val
                    .parse::<usize>()
                    .map_err(|_| format!("invalid radix_cache_entries '{val}'"))?;
            }
            "read_coalesce_bytes" => {
                let bytes = parse_byte_size(val)?;
                self.read_coalesce_bytes = usize::try_from(bytes)
                    .map_err(|_| format!("read_coalesce_bytes '{val}' overflows usize"))?;
            }
            "gc_live_ratio_pct" => {
                self.gc_live_ratio_pct = val
                    .parse::<u8>()
                    .map_err(|_| format!("invalid gc_live_ratio_pct '{val}'"))?;
            }
            "gc_geometric_ratio" => {
                self.gc_geometric_ratio = val
                    .parse::<u8>()
                    .map_err(|_| format!("invalid gc_geometric_ratio '{val}'"))?;
            }
            "gc_grace_epochs" => {
                self.gc_grace_epochs = val
                    .parse::<u64>()
                    .map_err(|_| format!("invalid gc_grace_epochs '{val}'"))?;
            }
            "dedup_offline" => {
                self.dedup_offline = parse_bool(val)?;
            }
            "isolation" => {
                self.isolation = IsolationProfile::parse(val)?;
            }
            "ram_budget" | "disk_ram_budget" => {
                self.ram_budget = parse_byte_size(val)?;
            }
            "disk_quota" => {
                self.disk_quota = parse_byte_size(val)?;
            }
            "sync_mode" => match val.to_ascii_lowercase().as_str() {
                "full" | "on" | "true" => self.sync_on_commit = true,
                "none" | "off" | "false" => self.sync_on_commit = false,
                _ => return Err(format!("invalid sync_mode '{val}' (expected full|none)")),
            },
            _ => return Err(format!("unknown disk config parameter '{key}'")),
        }
        Ok(())
    }
}

fn parse_bool(s: &str) -> Result<bool, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "on" | "true" | "1" | "yes" => Ok(true),
        "off" | "false" | "0" | "no" => Ok(false),
        _ => Err(format!("invalid boolean '{s}' (expected on|off|true|false)")),
    }
}

fn strip_conf_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn unquote_conf_value(raw: &str) -> Result<String, String> {
    if raw.len() >= 2
        && ((raw.starts_with('\'') && raw.ends_with('\''))
            || (raw.starts_with('"') && raw.ends_with('"')))
    {
        Ok(raw[1..raw.len() - 1].to_string())
    } else if raw.starts_with('\'') || raw.starts_with('"') {
        Err(format!("unterminated quote in value '{raw}'"))
    } else {
        Ok(raw.to_string())
    }
}
