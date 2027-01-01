//! Dynamic Linux host hardware auto-probing for Apple `vma2` ADT branding.
//!
//! Probes host SoC/CPU, board/product name, SMBIOS memory type/vendor, L2 cache
//! size, connected DRM EDID monitor metadata, and optional GPU core count from
//! standard Linux sysfs/procfs interfaces with CLI overrides and neutral
//! fallbacks. Contains zero hardcoded board, SoC, or GPU vendor strings.

use std::fs;
use std::path::Path;
use std::sync::OnceLock;

pub const VMA2_FIRMWARE_VERSION: &str = "Kido VMA2 1.0";
pub const VMA2_FALLBACK_CHIP_NAME: &str = "ARM64 Virtual SoC";
pub const VMA2_FALLBACK_PRODUCT_PREFIX: &str = "Kido Virtual Mac";
pub const VMA2_FALLBACK_DRAM_TYPE: &str = "Unified Memory";
pub const VMA2_FALLBACK_DRAM_VENDOR: &str = "Kido";

pub const KIDO_DISPLAY_INFO_MAGIC: u32 = 0x5053_444b; // "KDSP" LE
pub const KIDO_DISPLAY_INFO_VERSION_V1: u16 = 1;
pub const KIDO_DISPLAY_INFO_VERSION_V2: u16 = 2;
pub const KIDO_DISPLAY_INFO_V1_WIRE_LEN: usize = 88;
pub const KIDO_DISPLAY_INFO_WIRE_LEN: usize = 108;

pub const KIDO_DISPLAY_SCALE_1X: u32 = 120;
pub const KIDO_DISPLAY_SCALE_2X: u32 = 240;

pub const KIDO_DISPLAY_TRANSPORT_AUTO: u32 = 0;
pub const KIDO_DISPLAY_TRANSPORT_HDMI: u32 = 1;
pub const KIDO_DISPLAY_TRANSPORT_DP: u32 = 2;
pub const KIDO_DISPLAY_TRANSPORT_INTERNAL: u32 = 3;

/// Optional CLI overrides taking precedence over auto-probed host display and system values.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Vma2HostOverrides {
    pub chip_name: Option<String>,
    pub product_name: Option<String>,
    pub dram_type: Option<String>,
    pub dram_vendor: Option<String>,
    pub display_name: Option<String>,
    pub display_preferred_w: Option<u32>,
    pub display_preferred_h: Option<u32>,
    pub display_preferred_refresh_mhz: Option<u32>,
    pub display_scale_120: Option<u32>,
    pub display_transport: Option<u32>,
    pub kms_card_hint: Option<String>,
    pub kms_connector_hint: Option<String>,
    pub use_drm_edid_mode: bool,
}

/// Connected monitor metadata parsed from VESA EDID 1.3/1.4, host display APIs, or CLI overrides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vma2DisplayInfo {
    pub product_name: String,
    pub manufacturer_id: [u8; 3],
    pub legacy_mfg_id: u16,
    pub product_id: u16,
    pub width_cm: u16,
    pub height_cm: u16,
    pub year: u16,
    pub week: u16,
    pub preferred_w: u32,
    pub preferred_h: u32,
    pub preferred_refresh_mhz: u32,
    pub scale_120: u32,
    pub transport: u32,
}

impl Vma2DisplayInfo {
    fn effective_size_cm(&self) -> (u16, u16) {
        if self.width_cm > 0 && self.height_cm > 0 {
            (self.width_cm, self.height_cm)
        } else if self.scale_120 >= KIDO_DISPLAY_SCALE_2X && self.preferred_w >= 3840 {
            (60, 34)
        } else {
            (53, 30)
        }
    }

    fn write_v1_prefix(&self, version: u16, buf: &mut [u8]) {
        let (w_cm, h_cm) = self.effective_size_cm();
        buf[0..4].copy_from_slice(&KIDO_DISPLAY_INFO_MAGIC.to_le_bytes());
        buf[4..6].copy_from_slice(&version.to_le_bytes());
        buf[6..8].copy_from_slice(&self.legacy_mfg_id.to_le_bytes());
        buf[8..10].copy_from_slice(&self.product_id.to_le_bytes());
        buf[10..12].copy_from_slice(&w_cm.to_le_bytes());
        buf[12..14].copy_from_slice(&h_cm.to_le_bytes());
        buf[14..16].copy_from_slice(&self.year.to_le_bytes());
        buf[16..18].copy_from_slice(&self.week.to_le_bytes());
        buf[20..23].copy_from_slice(&self.manufacturer_id);
        buf[23] = 0;
        let name_bytes = self.product_name.as_bytes();
        let mut copy_len = name_bytes.len().min(63);
        if copy_len < name_bytes.len() {
            while copy_len > 0 && (name_bytes[copy_len] & 0xc0) == 0x80 {
                copy_len -= 1;
            }
        }
        buf[24..24 + copy_len].copy_from_slice(&name_bytes[..copy_len]);
        buf[24 + copy_len] = 0;
    }

    /// Encodes the 88-byte little-endian `KDSP` v1 record for backward compatibility checks.
    #[allow(dead_code)]
    pub fn encode_v1(&self) -> [u8; KIDO_DISPLAY_INFO_V1_WIRE_LEN] {
        let mut buf = [0u8; KIDO_DISPLAY_INFO_V1_WIRE_LEN];
        self.write_v1_prefix(KIDO_DISPLAY_INFO_VERSION_V1, &mut buf);
        buf
    }

    /// Encodes the 108-byte little-endian `/chosen/kido-display-info` (`KDSP` v2) wire record.
    pub fn encode(&self) -> [u8; KIDO_DISPLAY_INFO_WIRE_LEN] {
        let mut buf = [0u8; KIDO_DISPLAY_INFO_WIRE_LEN];
        self.write_v1_prefix(KIDO_DISPLAY_INFO_VERSION_V2, &mut buf);
        buf[88..92].copy_from_slice(&self.preferred_w.to_le_bytes());
        buf[92..96].copy_from_slice(&self.preferred_h.to_le_bytes());
        buf[96..100].copy_from_slice(&self.preferred_refresh_mhz.to_le_bytes());
        buf[100..104].copy_from_slice(&self.scale_120.to_le_bytes());
        buf[104..108].copy_from_slice(&self.transport.to_le_bytes());
        buf
    }
}

/// Parsed display routing hints extracted from a `--kms-display` specification string.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KmsDisplayHints {
    pub card: Option<String>,
    pub connector: Option<String>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub refresh_hz: Option<u32>,
    pub transport: Option<u32>,
}

/// Derives display transport from a Linux DRM connector name (e.g. `DP-4`, `eDP-1`, `HDMI-A-1`).
pub fn transport_from_connector_name(conn: &str) -> u32 {
    if conn.starts_with("eDP-") || conn.starts_with("DSI-") || conn.starts_with("LVDS-") {
        KIDO_DISPLAY_TRANSPORT_INTERNAL
    } else if conn.starts_with("DP-") {
        KIDO_DISPLAY_TRANSPORT_DP
    } else if conn.starts_with("HDMI-") {
        KIDO_DISPLAY_TRANSPORT_HDMI
    } else {
        KIDO_DISPLAY_TRANSPORT_AUTO
    }
}

/// Extracts card, connector, target dimensions/refresh, and transport hints from `--kms-display`.
pub fn parse_kms_display_hints(spec: &str) -> KmsDisplayHints {
    let mut hints = KmsDisplayHints::default();
    let parts: Vec<&str> = spec.trim().split(':').collect();
    if parts.is_empty() || parts.len() > 3 {
        return hints;
    }

    if let Some(rest) = parts[0].strip_prefix("/dev/dri/") {
        if rest.starts_with("card") {
            hints.card = Some(rest.to_string());
        }
    } else if parts[0].starts_with("card") {
        hints.card = Some(parts[0].to_string());
    }

    let parse_mode = |tok: &str| -> Option<(u32, u32, Option<u32>)> {
        let (wh, hz_opt) = match tok.split_once('@') {
            Some((a, b)) => (a, Some(b.parse::<u32>().ok()?)),
            None => (tok, None),
        };
        let (ws, hs) = wh.split_once('x').or_else(|| wh.split_once('X'))?;
        let w = ws.parse::<u32>().ok()?;
        let h = hs.parse::<u32>().ok()?;
        if !(64..=16384).contains(&w) || !(64..=16384).contains(&h) {
            return None;
        }
        if let Some(hz) = hz_opt {
            if !(1..=1000).contains(&hz) {
                return None;
            }
        }
        Some((w, h, hz_opt))
    };

    if parts.len() == 2 {
        if let Some((w, h, hz)) = parse_mode(parts[1]) {
            hints.width = Some(w);
            hints.height = Some(h);
            hints.refresh_hz = hz;
        } else if !parts[1].is_empty() {
            let tr = transport_from_connector_name(parts[1]);
            if tr != KIDO_DISPLAY_TRANSPORT_AUTO {
                hints.transport = Some(tr);
            }
            hints.connector = Some(parts[1].to_string());
        }
    } else if parts.len() == 3 {
        if !parts[1].is_empty() {
            let tr = transport_from_connector_name(parts[1]);
            if tr != KIDO_DISPLAY_TRANSPORT_AUTO {
                hints.transport = Some(tr);
            }
            hints.connector = Some(parts[1].to_string());
        }
        if let Some((w, h, hz)) = parse_mode(parts[2]) {
            hints.width = Some(w);
            hints.height = Some(h);
            hints.refresh_hz = hz;
        }
    }
    hints
}

/// Performance tier of a physical host CPU core, classified dynamically from
/// Linux `cpu_capacity` (preferred) or `cpufreq/cpuinfo_max_freq`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuCoreTier {
    Performance,
    Efficiency,
}

/// Dynamically probed host CPU performance-tier topology.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostCpuTopology {
    pub performance_cpus: Vec<usize>,
    pub efficiency_cpus: Vec<usize>,
}

impl HostCpuTopology {
    pub fn is_heterogeneous(&self) -> bool {
        !self.performance_cpus.is_empty() && !self.efficiency_cpus.is_empty()
    }

    pub fn tier_for_cpu(&self, cpu_id: usize) -> Option<CpuCoreTier> {
        if self.performance_cpus.binary_search(&cpu_id).is_ok() {
            Some(CpuCoreTier::Performance)
        } else if self.efficiency_cpus.binary_search(&cpu_id).is_ok() {
            Some(CpuCoreTier::Efficiency)
        } else {
            None
        }
    }

    /// Returns `(performance_count, efficiency_count)` among the given host CPU IDs.
    pub fn pinned_tier_counts(&self, pinned: &[usize]) -> (usize, usize) {
        let mut p = 0usize;
        let mut e = 0usize;
        for &cpu in pinned {
            match self.tier_for_cpu(cpu) {
                Some(CpuCoreTier::Performance) => p += 1,
                Some(CpuCoreTier::Efficiency) => e += 1,
                None => {}
            }
        }
        (p, e)
    }
}

/// Cache type reported by Linux `/sys/devices/system/cpu/cpu0/cache/index*/type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheKind {
    Data,
    Instruction,
    Unified,
}

/// Geometry of a single CPU cache level probed from Linux sysfs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheLevelGeometry {
    pub level: u8,
    pub kind: CacheKind,
    pub size_bytes: u64,
    pub line_size_bytes: u32,
    pub ways: u32,
    pub sets: u32,
}

/// Probed host CPU cache hierarchy (L1I, L1D, L2, and optional L3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostCacheGeometry {
    pub l1i: Option<CacheLevelGeometry>,
    pub l1d: Option<CacheLevelGeometry>,
    pub l2: Option<CacheLevelGeometry>,
    pub l3: Option<CacheLevelGeometry>,
    /// Bitmask of levels populated from ARM64 `MIDR_EL1` baseline (`bit 0..=3`: L1I, L1D, L2, L3).
    pub midr_baseline_mask: u8,
}

impl HostCacheGeometry {
    pub const MIDR_MASK_L1I: u8 = 1 << 0;
    pub const MIDR_MASK_L1D: u8 = 1 << 1;
    pub const MIDR_MASK_L2: u8 = 1 << 2;
    pub const MIDR_MASK_L3: u8 = 1 << 3;

    pub fn is_empty(&self) -> bool {
        self.l1i.is_none() && self.l1d.is_none() && self.l2.is_none() && self.l3.is_none()
    }

    pub fn used_midr_baseline(&self) -> bool {
        self.midr_baseline_mask != 0
    }
}

const DEFAULT_CACHE_LINE_BYTES: u32 = 64;

/// Planned ARM64 `CCSIDR_EL1` write via KVM `KVM_REG_ARM_DEMUX_ID_CCSIDR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CcsidrWrite {
    pub csselr: u8,
    pub value: u64,
    pub is_64bit: bool,
    pub level: u8,
    pub kind: CacheKind,
    pub size_bytes: u64,
}

/// Dynamically probed host hardware identity published into the `vma2` ADT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vma2HostInfo {
    pub chip_name: String,
    pub product_name: String,
    pub dram_type: String,
    pub dram_vendor: String,
    pub firmware_version: String,
    pub l2_cache_bytes: Option<u32>,
    pub cache_geometry: HostCacheGeometry,
    pub gpu_core_count: Option<u32>,
    pub display_info: Option<Vma2DisplayInfo>,
    pub cpu_topology: HostCpuTopology,
}

impl Default for Vma2HostInfo {
    fn default() -> Self {
        Self {
            chip_name: VMA2_FALLBACK_CHIP_NAME.to_string(),
            product_name: VMA2_FALLBACK_PRODUCT_PREFIX.to_string(),
            dram_type: VMA2_FALLBACK_DRAM_TYPE.to_string(),
            dram_vendor: VMA2_FALLBACK_DRAM_VENDOR.to_string(),
            firmware_version: VMA2_FIRMWARE_VERSION.to_string(),
            l2_cache_bytes: None,
            cache_geometry: HostCacheGeometry::default(),
            gpu_core_count: None,
            display_info: None,
            cpu_topology: HostCpuTopology::default(),
        }
    }
}

/// Probes host hardware from Linux sysfs/procfs and merges CLI overrides.
pub fn probe_host_info(overrides: &Vma2HostOverrides) -> Vma2HostInfo {
    probe_host_info_at(Path::new("/"), overrides)
}

pub fn probe_host_info_at(root: &Path, overrides: &Vma2HostOverrides) -> Vma2HostInfo {
    let smbios = fs::read(root.join("sys/firmware/dmi/tables/DMI")).ok();
    let smbios_info = smbios.as_deref().map(parse_smbios_tables).unwrap_or_default();

    let board = probe_board_name(root);
    let product_name = match overrides.product_name.as_deref().and_then(clean_label) {
        Some(explicit) => explicit,
        None => match board {
            Some(b) => format!("{VMA2_FALLBACK_PRODUCT_PREFIX} ({b})"),
            None => VMA2_FALLBACK_PRODUCT_PREFIX.to_string(),
        },
    };

    let chip_name = overrides
        .chip_name
        .as_deref()
        .and_then(clean_label)
        .or_else(|| probe_chip_name(root, &smbios_info))
        .unwrap_or_else(|| VMA2_FALLBACK_CHIP_NAME.to_string());

    let dram_type = overrides
        .dram_type
        .as_deref()
        .and_then(clean_label)
        .or(smbios_info.dram_type)
        .unwrap_or_else(|| VMA2_FALLBACK_DRAM_TYPE.to_string());

    let dram_vendor = overrides
        .dram_vendor
        .as_deref()
        .and_then(clean_label)
        .or(smbios_info.dram_vendor)
        .unwrap_or_else(|| VMA2_FALLBACK_DRAM_VENDOR.to_string());

    let cpu_topology = probe_host_cpu_topology_at(root);
    let cache_geometry = probe_host_cache_geometry_at_with_context(
        root,
        Some(smbios_info.cache_entries.as_slice()),
        Some(&cpu_topology),
    );
    let measured_geom_l2 = if (cache_geometry.midr_baseline_mask & HostCacheGeometry::MIDR_MASK_L2) == 0 {
        cache_geometry
            .l2
            .and_then(|c| u32::try_from(c.size_bytes).ok())
    } else {
        None
    };
    let l2_cache_bytes = measured_geom_l2
        .or_else(|| probe_l2_cache_bytes(root, &cpu_topology))
        .or(smbios_info.l2_cache_bytes)
        .or_else(|| {
            cache_geometry
                .l2
                .and_then(|c| u32::try_from(c.size_bytes).ok())
        });
    let gpu_core_count = probe_gpu_core_count(root);

    let mut display_info = probe_drm_edid(
        root,
        overrides.kms_card_hint.as_deref(),
        overrides.kms_connector_hint.as_deref(),
    );
    if !overrides.use_drm_edid_mode {
        if let Some(d) = display_info.as_mut() {
            d.preferred_w = 0;
            d.preferred_h = 0;
            d.preferred_refresh_mhz = 0;
            d.scale_120 = 0;
        }
    }
    let mut scale_measured = false;
    #[cfg(target_os = "macos")]
    if display_info.is_none() && root == Path::new("/") {
        display_info = probe_macos_main_display();
        if display_info.as_ref().is_some_and(|d| d.scale_120 != 0) {
            scale_measured = true;
        }
    }

    let has_display_override = overrides
        .display_name
        .as_deref()
        .and_then(clean_label)
        .is_some()
        || overrides.display_preferred_w.is_some()
        || overrides.display_preferred_h.is_some()
        || overrides.display_preferred_refresh_mhz.is_some()
        || overrides.display_scale_120.is_some()
        || overrides.display_transport.is_some();

    if has_display_override {
        let explicit_disp = overrides.display_name.as_deref().and_then(clean_label);
        let disp = display_info.get_or_insert_with(|| Vma2DisplayInfo {
            product_name: explicit_disp
                .clone()
                .unwrap_or_else(|| "Kido Virtual Display".to_string()),
            manufacturer_id: *b"KDO",
            legacy_mfg_id: 0x2c8f,
            product_id: 0x1090,
            width_cm: 0,
            height_cm: 0,
            year: 2026,
            week: 1,
            preferred_w: 0,
            preferred_h: 0,
            preferred_refresh_mhz: 0,
            scale_120: 0,
            transport: KIDO_DISPLAY_TRANSPORT_AUTO,
        });
        if let Some(name) = explicit_disp {
            disp.product_name = name;
        }
        if let (Some(w), Some(h)) = (overrides.display_preferred_w, overrides.display_preferred_h) {
            disp.preferred_w = w;
            disp.preferred_h = h;
            scale_measured = false;
        }
        if let Some(rmhz) = overrides.display_preferred_refresh_mhz {
            disp.preferred_refresh_mhz = rmhz;
        }
        if let Some(tr) = overrides.display_transport {
            disp.transport = tr;
        }
        if let Some(sc) = overrides.display_scale_120 {
            disp.scale_120 = sc;
            if sc >= KIDO_DISPLAY_SCALE_2X && disp.preferred_w == 0 && disp.preferred_h == 0 {
                disp.preferred_w = 3840;
                disp.preferred_h = 2160;
            }
        }
    }

    if let Some(disp) = display_info.as_mut() {
        if overrides.display_scale_120.is_none() && !scale_measured {
            if disp.preferred_w >= 3840 && disp.preferred_h >= 2160 {
                disp.scale_120 = KIDO_DISPLAY_SCALE_2X;
            } else if disp.preferred_w > 0 && disp.preferred_w < 2560 {
                disp.scale_120 = KIDO_DISPLAY_SCALE_1X;
            } else {
                disp.scale_120 = 0;
            }
        }
    }

    Vma2HostInfo {
        chip_name,
        product_name,
        dram_type,
        dram_vendor,
        firmware_version: VMA2_FIRMWARE_VERSION.to_string(),
        l2_cache_bytes,
        cache_geometry,
        gpu_core_count,
        display_info,
        cpu_topology,
    }
}

/// Probes host CPU performance tiers dynamically from Linux sysfs.
///
/// Prefers `/sys/devices/system/cpu/cpuN/cpu_capacity` (Linux EAS DMIPS/MHz
/// normalized capacity), falling back to `cpufreq/cpuinfo_max_freq` (kHz).
/// Cores below 65% of the maximum observed metric are classified as Efficiency;
/// all other cores are classified as Performance.
pub fn probe_host_cpu_topology_at(root: &Path) -> HostCpuTopology {
    let cpu_root = root.join("sys/devices/system/cpu");
    let Ok(entries) = fs::read_dir(&cpu_root) else {
        return HostCpuTopology::default();
    };

    let mut cpu_ids: Vec<usize> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let s = name.to_str()?;
            let suffix = s.strip_prefix("cpu")?;
            if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            suffix.parse::<usize>().ok()
        })
        .collect();
    cpu_ids.sort_unstable();
    if cpu_ids.is_empty() {
        return HostCpuTopology::default();
    }

    let read_u64 = |path: std::path::PathBuf| -> Option<u64> {
        fs::read_to_string(path).ok()?.trim().parse::<u64>().ok().filter(|&v| v > 0)
    };

    let capacities: Vec<(usize, u64)> = cpu_ids
        .iter()
        .filter_map(|&id| {
            read_u64(cpu_root.join(format!("cpu{id}/cpu_capacity"))).map(|v| (id, v))
        })
        .collect();

    let metrics: Vec<(usize, u64)> = if capacities.len() == cpu_ids.len() {
        let min_c = capacities.iter().map(|&(_, v)| v).min().unwrap_or(0);
        let max_c = capacities.iter().map(|&(_, v)| v).max().unwrap_or(0);
        if max_c > min_c {
            capacities
        } else {
            let freqs: Vec<(usize, u64)> = cpu_ids
                .iter()
                .filter_map(|&id| {
                    read_u64(cpu_root.join(format!("cpu{id}/cpufreq/cpuinfo_max_freq")))
                        .map(|v| (id, v))
                })
                .collect();
            if freqs.len() == cpu_ids.len() {
                freqs
            } else {
                capacities
            }
        }
    } else {
        let freqs: Vec<(usize, u64)> = cpu_ids
            .iter()
            .filter_map(|&id| {
                read_u64(cpu_root.join(format!("cpu{id}/cpufreq/cpuinfo_max_freq")))
                    .map(|v| (id, v))
            })
            .collect();
        if freqs.len() == cpu_ids.len() {
            freqs
        } else {
            return HostCpuTopology {
                performance_cpus: cpu_ids,
                efficiency_cpus: Vec::new(),
            };
        }
    };

    let max_metric = metrics.iter().map(|&(_, v)| v).max().unwrap_or(0);
    if max_metric == 0 {
        return HostCpuTopology {
            performance_cpus: cpu_ids,
            efficiency_cpus: Vec::new(),
        };
    }

    let mut performance_cpus = Vec::new();
    let mut efficiency_cpus = Vec::new();
    for (id, score) in metrics {
        if score.saturating_mul(100) < max_metric.saturating_mul(65) {
            efficiency_cpus.push(id);
        } else {
            performance_cpus.push(id);
        }
    }
    performance_cpus.sort_unstable();
    efficiency_cpus.sort_unstable();

    HostCpuTopology {
        performance_cpus,
        efficiency_cpus,
    }
}

fn clean_label(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace())
        .replace('\0', " ");
    let collapsed: String = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return None;
    }
    let lower = collapsed.to_ascii_lowercase();
    const GENERIC: &[&str] = &[
        "default",
        "default string",
        "to be filled by o.e.m.",
        "to be filled by oem",
        "not specified",
        "not applicable",
        "unknown",
        "none",
        "n/a",
        "system product name",
        "system manufacturer",
        "system version",
        "base board product name",
    ];
    if GENERIC.contains(&lower.as_str()) {
        return None;
    }
    Some(collapsed)
}

fn read_clean_file(path: &Path) -> Option<String> {
    let raw = fs::read(path).ok()?;
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let text = std::str::from_utf8(&raw[..end]).ok()?;
    clean_label(text)
}

fn probe_board_name(root: &Path) -> Option<String> {
    if let Some(m) = read_clean_file(&root.join("proc/device-tree/model")) {
        return Some(m);
    }
    if let Some(p) = read_clean_file(&root.join("sys/devices/virtual/dmi/id/product_name")) {
        return Some(p);
    }
    read_clean_file(&root.join("sys/devices/virtual/dmi/id/board_name"))
}

fn probe_chip_name(root: &Path, smbios: &SmbiosParsed) -> Option<String> {
    // 1. Linux SoC bus sysfs (standard on DT/OF ARM64 kernels).
    //    Prefer `machine` (human-readable SoC model per sysfs-devices-soc) over
    //    `soc_id`, which on many SoCs is a numeric hardware ID.
    let soc_family = read_clean_file(&root.join("sys/devices/soc0/family"));
    let soc_machine = read_clean_file(&root.join("sys/devices/soc0/machine"));
    let soc_id = read_clean_file(&root.join("sys/devices/soc0/soc_id"));
    let soc_model = soc_machine.or(soc_id);
    match (soc_family, soc_model) {
        (Some(fam), Some(model)) => {
            if model.to_ascii_lowercase().starts_with(&fam.to_ascii_lowercase()) {
                return Some(model);
            }
            return Some(format!("{fam} {model}"));
        }
        (None, Some(model)) => return Some(model),
        (Some(fam), None) => return Some(fam),
        (None, None) => {}
    }

    // 2. SMBIOS Type 4 Processor Version (standard on ACPI/UEFI ARM64 & x86_64 systems).
    if let Some(ref proc_ver) = smbios.processor_version {
        return Some(proc_ver.clone());
    }

    // 3. DMI product_family when populated with a non-generic SoC family string.
    if let Some(fam) = read_clean_file(&root.join("sys/devices/virtual/dmi/id/product_family")) {
        return Some(fam);
    }

    // 4. DeviceTree root `compatible` NUL-separated string list (last entry is typically SoC).
    if let Ok(raw) = fs::read(root.join("proc/device-tree/compatible")) {
        let entries: Vec<&str> = raw
            .split(|&b| b == 0)
            .filter_map(|s| std::str::from_utf8(s).ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if let Some(soc_compat) = entries.last() {
            if let Some(formatted) = format_dt_compatible_soc(soc_compat) {
                return Some(formatted);
            }
        }
    }

    // 5. /proc/cpuinfo `Model` / `Hardware` / `model name` fallback.
    if let Ok(cpuinfo) = fs::read_to_string(root.join("proc/cpuinfo")) {
        for key in ["model name", "Model", "Hardware"] {
            for line in cpuinfo.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case(key) {
                        if let Some(val) = clean_label(v) {
                            return Some(val);
                        }
                    }
                }
            }
        }
    }

    None
}

fn format_dt_compatible_soc(compat: &str) -> Option<String> {
    let (_, chip) = compat.split_once(',').unwrap_or(("", compat));
    let cleaned = clean_label(chip)?;
    Some(cleaned.to_ascii_uppercase())
}

#[derive(Debug, Default)]
struct SmbiosParsed {
    processor_version: Option<String>,
    dram_type: Option<String>,
    dram_vendor: Option<String>,
    l2_cache_bytes: Option<u32>,
    cache_entries: Vec<SmbiosCacheEntry>,
}

#[derive(Debug, Clone, Copy)]
struct SmbiosCacheEntry {
    level: u8,
    kind: CacheKind,
    size_bytes: u64,
    ways: Option<u32>,
}

/// Standard DMTF SMBIOS Type 7 Associativity enum (DSP0134).
fn smbios_cache_associativity_ways(code: u8) -> Option<u32> {
    match code {
        0x03 => Some(1),  // Direct Mapped
        0x04 => Some(2),  // 2-way
        0x05 => Some(4),  // 4-way
        0x07 => Some(8),  // 8-way
        0x08 => Some(16), // 16-way
        0x09 => Some(12), // 12-way
        0x0a => Some(24), // 24-way
        0x0b => Some(32), // 32-way
        0x0c => Some(48), // 48-way
        0x0d => Some(64), // 64-way
        0x0e => Some(20), // 20-way
        _ => None,
    }
}

/// Standard DMTF SMBIOS Type 7 System Cache Type enum (DSP0134), with socket
/// designation fallback when firmware leaves the enum at Unknown (0x02).
fn smbios_cache_kind(code: u8, designation: Option<&str>) -> Option<CacheKind> {
    match code {
        0x03 => Some(CacheKind::Instruction),
        0x04 => Some(CacheKind::Data),
        0x05 => Some(CacheKind::Unified),
        _ => {
            let d = designation?.to_ascii_lowercase();
            if d.contains("instruction") || d.contains("icache") || d.contains("l1i") {
                Some(CacheKind::Instruction)
            } else if d.contains("data") || d.contains("dcache") || d.contains("l1d") {
                Some(CacheKind::Data)
            } else if d.contains("unified") || d.contains("l2") || d.contains("l3") {
                Some(CacheKind::Unified)
            } else {
                None
            }
        }
    }
}

/// Parses raw DMTF SMBIOS structure table bytes (`/sys/firmware/dmi/tables/DMI`)
/// for Type 4 (Processor Version) and Type 17 (Memory Device type & vendor).
fn parse_smbios_tables(data: &[u8]) -> SmbiosParsed {
    let mut out = SmbiosParsed::default();
    let mut pos = 0usize;

    while pos + 4 <= data.len() {
        let s_type = data[pos];
        let s_len = data[pos + 1] as usize;
        if s_len < 4 || pos + s_len > data.len() {
            break;
        }
        let formatted = &data[pos..pos + s_len];
        let mut str_pos = pos + s_len;
        let mut strings: Vec<&str> = Vec::new();

        // String-set terminates with double NUL (\0\0).
        if str_pos + 2 <= data.len() && data[str_pos] == 0 && data[str_pos + 1] == 0 {
            str_pos += 2;
        } else {
            while str_pos < data.len() {
                if data[str_pos] == 0 {
                    str_pos += 1;
                    break;
                }
                let start = str_pos;
                while str_pos < data.len() && data[str_pos] != 0 {
                    str_pos += 1;
                }
                if let Ok(s) = std::str::from_utf8(&data[start..str_pos]) {
                    strings.push(s);
                }
                if str_pos < data.len() {
                    str_pos += 1;
                }
            }
        }

        let get_str = |idx: u8| -> Option<String> {
            if idx == 0 {
                return None;
            }
            strings
                .get((idx - 1) as usize)
                .and_then(|s| clean_label(s))
        };

        if s_type == 127 {
            break;
        }

        // Type 4: Processor Information (offset 0x10 = Processor Version string index).
        if s_type == 4 && s_len > 0x10 && out.processor_version.is_none() {
            out.processor_version = get_str(formatted[0x10]);
        }

        // Type 7: Cache Information (offset 0x04 = Socket Designation idx, 0x05 = Cache Config u16,
        // 0x09 = Installed Size u16, 0x11 = System Cache Type u8, 0x12 = Associativity u8,
        // 0x17 = SMBIOS 3.1+ Installed Cache Size 2 u32).
        if s_type == 7 && s_len >= 0x0b {
            let cfg = u16::from_le_bytes([formatted[0x05], formatted[0x06]]);
            let level = ((cfg & 0x7) + 1) as u8;
            let enabled = (cfg & (1 << 7)) != 0;
            if enabled && (1..=7).contains(&level) {
                let raw16 = u16::from_le_bytes([formatted[0x09], formatted[0x0a]]);
                let bytes_u64 = if raw16 == 0xffff && s_len >= 0x1b {
                    let raw32 = u32::from_le_bytes([
                        formatted[0x17],
                        formatted[0x18],
                        formatted[0x19],
                        formatted[0x1a],
                    ]);
                    let gran = if (raw32 & 0x8000_0000) != 0 {
                        64 * 1024u64
                    } else {
                        1024u64
                    };
                    u64::from(raw32 & 0x7fff_ffff).saturating_mul(gran)
                } else {
                    let gran = if (raw16 & 0x8000) != 0 {
                        64 * 1024u64
                    } else {
                        1024u64
                    };
                    u64::from(raw16 & 0x7fff).saturating_mul(gran)
                };
                if bytes_u64 >= 1024 {
                    if level == 2 {
                        if let Ok(b) = u32::try_from(bytes_u64) {
                            out.l2_cache_bytes =
                                Some(out.l2_cache_bytes.map_or(b, |prev| prev.max(b)));
                        }
                    }
                    let designation = get_str(formatted[0x04]);
                    let kind_code = if s_len > 0x11 { formatted[0x11] } else { 0 };
                    let assoc_code = if s_len > 0x12 { formatted[0x12] } else { 0 };
                    let kind = smbios_cache_kind(kind_code, designation.as_deref()).or(
                        if level >= 2 {
                            Some(CacheKind::Unified)
                        } else {
                            None
                        },
                    );
                    if let Some(k) = kind {
                        out.cache_entries.push(SmbiosCacheEntry {
                            level,
                            kind: k,
                            size_bytes: bytes_u64,
                            ways: smbios_cache_associativity_ways(assoc_code),
                        });
                    }
                }
            }
        }

        // Type 17: Memory Device (offset 0x0C = Size u16, 0x12 = Memory Type u8, 0x17 = Manufacturer idx).
        if s_type == 17 && s_len > 0x12 {
            let size_field = u16::from_le_bytes([formatted[0x0c], formatted[0x0d]]);
            let populated = size_field != 0;
            if populated {
                if out.dram_type.is_none() {
                    if let Some(mt) = smbios_memory_type_name(formatted[0x12]) {
                        out.dram_type = Some(mt.to_string());
                    }
                }
                if out.dram_vendor.is_none() && s_len > 0x17 {
                    if let Some(vendor) = get_str(formatted[0x17]) {
                        // Ignore raw JEDEC hex-only placeholders like "0x0000" or "0000".
                        let hex_only = vendor
                            .strip_prefix("0x")
                            .or_else(|| vendor.strip_prefix("0X"))
                            .unwrap_or(&vendor)
                            .chars()
                            .all(|c| c.is_ascii_hexdigit());
                        if !hex_only {
                            out.dram_vendor = Some(vendor);
                        }
                    }
                }
            }
        }

        pos = str_pos;
    }

    out
}

/// Standard DMTF SMBIOS Type 17 Memory Type enum (DSP0134).
fn smbios_memory_type_name(code: u8) -> Option<&'static str> {
    match code {
        0x12 => Some("DDR"),
        0x13 => Some("DDR2"),
        0x18 => Some("DDR3"),
        0x1a => Some("DDR4"),
        0x1b => Some("LPDDR"),
        0x1c => Some("LPDDR2"),
        0x1d => Some("LPDDR3"),
        0x1e => Some("LPDDR4"),
        0x22 => Some("DDR5"),
        0x23 => Some("LPDDR5"),
        0x24 => Some("LPDDR5X"),
        _ => None,
    }
}

fn parse_cache_size_u64(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let (num_str, mult) = if let Some(n) = s.strip_suffix('K').or_else(|| s.strip_suffix('k')) {
        (n, 1024u64)
    } else if let Some(n) = s.strip_suffix('M').or_else(|| s.strip_suffix('m')) {
        (n, 1024u64 * 1024)
    } else if let Some(n) = s.strip_suffix('G').or_else(|| s.strip_suffix('g')) {
        (n, 1024u64 * 1024 * 1024)
    } else if let Some(n) = s.strip_suffix('B').or_else(|| s.strip_suffix('b')) {
        (n, 1u64)
    } else {
        (s, 1u64)
    };
    let val = num_str.trim().parse::<u64>().ok()?;
    let bytes = val.checked_mul(mult)?;
    (bytes >= 1024).then_some(bytes)
}

fn parse_cache_size_str(raw: &str) -> Option<u32> {
    let bytes = parse_cache_size_u64(raw)?;
    u32::try_from(bytes).ok()
}

fn parse_cache_kind(raw: &str) -> Option<CacheKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "data" => Some(CacheKind::Data),
        "instruction" => Some(CacheKind::Instruction),
        "unified" => Some(CacheKind::Unified),
        _ => None,
    }
}

fn reconcile_cache_geometry_with_default_line(
    level: u8,
    kind: CacheKind,
    size_opt: Option<u64>,
    line_opt: Option<u32>,
    ways_opt: Option<u32>,
    sets_opt: Option<u32>,
    default_line_bytes: Option<u32>,
) -> Option<CacheLevelGeometry> {
    let valid_line = |l: u32| (16..=2048).contains(&l) && l.is_power_of_two();
    let line_size_bytes = match line_opt.filter(|&l| valid_line(l)) {
        Some(l) => l,
        None => {
            let derived = (|| -> Option<u32> {
                let sz = size_opt?;
                let w = u64::from(ways_opt.filter(|&v| v > 0)?);
                let s = u64::from(sets_opt.filter(|&v| v > 0)?);
                let denom = w.checked_mul(s)?;
                if denom == 0 || !sz.is_multiple_of(denom) {
                    return None;
                }
                let d = u32::try_from(sz / denom).ok()?;
                valid_line(d).then_some(d)
            })();
            derived.or_else(|| default_line_bytes.filter(|&l| valid_line(l)))?
        }
    };

    let (ways, sets, size_bytes) = match (ways_opt.filter(|&v| v > 0), sets_opt.filter(|&v| v > 0)) {
        (Some(w), Some(s)) => {
            let computed = u64::from(line_size_bytes)
                .checked_mul(u64::from(w))?
                .checked_mul(u64::from(s))?;
            if let Some(sz) = size_opt {
                if sz != computed {
                    return None;
                }
            }
            (w, s, computed)
        }
        (Some(w), None) => {
            let sz = size_opt?;
            let denom = u64::from(line_size_bytes).checked_mul(u64::from(w))?;
            if denom == 0 || !sz.is_multiple_of(denom) {
                return None;
            }
            let s = u32::try_from(sz / denom).ok().filter(|&v| v > 0)?;
            (w, s, sz)
        }
        (None, Some(s)) => {
            let sz = size_opt?;
            let denom = u64::from(line_size_bytes).checked_mul(u64::from(s))?;
            if denom == 0 || !sz.is_multiple_of(denom) {
                return None;
            }
            let w = u32::try_from(sz / denom).ok().filter(|&v| v > 0)?;
            (w, s, sz)
        }
        (None, None) => {
            let sz = size_opt?;
            let line_u64 = u64::from(line_size_bytes);
            if !sz.is_multiple_of(line_u64) {
                return None;
            }
            let lines = sz / line_u64;
            if lines == 0 {
                return None;
            }
            let mut chosen_w = 1u64;
            for cand in [8u64, 4, 2, 1] {
                if lines.is_multiple_of(cand) {
                    chosen_w = cand;
                    break;
                }
            }
            let w = u32::try_from(chosen_w).ok()?;
            let s = u32::try_from(lines / chosen_w).ok().filter(|&v| v > 0)?;
            (w, s, sz)
        }
    };

    Some(CacheLevelGeometry {
        level,
        kind,
        size_bytes,
        line_size_bytes,
        ways,
        sets,
    })
}

fn reconcile_cache_geometry(
    level: u8,
    kind: CacheKind,
    size_opt: Option<u64>,
    line_opt: Option<u32>,
    ways_opt: Option<u32>,
    sets_opt: Option<u32>,
) -> Option<CacheLevelGeometry> {
    reconcile_cache_geometry_with_default_line(
        level, kind, size_opt, line_opt, ways_opt, sets_opt, None,
    )
}

fn assign_cache_slot(out: &mut HostCacheGeometry, geom: CacheLevelGeometry) {
    match (geom.level, geom.kind) {
        (1, CacheKind::Instruction) if out.l1i.is_none() => out.l1i = Some(geom),
        (1, CacheKind::Data | CacheKind::Unified) if out.l1d.is_none() => out.l1d = Some(geom),
        (2, CacheKind::Unified | CacheKind::Data) if out.l2.is_none() => out.l2 = Some(geom),
        (3, CacheKind::Unified | CacheKind::Data) if out.l3.is_none() => out.l3 = Some(geom),
        _ => {}
    }
}

/// Parses ACPI 6.2+ PPTT (Processor Properties Topology Table) Type 1 Cache nodes
/// referenced from leaf processor nodes and their ancestor cluster/package nodes.
/// On heterogeneous systems, prefers the leaf processor tier with the largest
/// L2/L1 cache hierarchy.
fn probe_pptt_cache_geometry(data: &[u8], out: &mut HostCacheGeometry) {
    const PPTT_HDR_LEN: usize = 36;
    if data.len() < PPTT_HDR_LEN || &data[0..4] != b"PPTT" {
        return;
    }

    let mut proc_nodes: Vec<(usize, usize, bool, Vec<usize>)> = Vec::new();
    let mut parent_offsets: Vec<usize> = Vec::new();
    let mut pos = PPTT_HDR_LEN;
    while pos.checked_add(2).is_some_and(|e| e <= data.len()) {
        let ntype = data[pos];
        let nlen = data[pos + 1] as usize;
        if nlen < 2 || pos.checked_add(nlen).is_none_or(|e| e > data.len()) {
            break;
        }
        // Type 0: Processor Hierarchy Node (length >= 20, flags at +4, parent at +8, nres at +16).
        if ntype == 0 && nlen >= 20 {
            let flags = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap());
            let parent = u32::from_le_bytes(data[pos + 8..pos + 12].try_into().unwrap()) as usize;
            let nres = u32::from_le_bytes(data[pos + 16..pos + 20].try_into().unwrap()) as usize;
            let is_leaf = (flags & (1 << 3)) != 0;
            let res_end = nres.checked_mul(4).and_then(|b| b.checked_add(20));
            let mut resources = Vec::new();
            if let Some(end) = res_end.filter(|&e| e <= nlen) {
                let mut rpos = pos + 20;
                let rlimit = pos + end;
                while rpos + 4 <= rlimit {
                    let off = u32::from_le_bytes(data[rpos..rpos + 4].try_into().unwrap()) as usize;
                    resources.push(off);
                    rpos += 4;
                }
            }
            if parent >= PPTT_HDR_LEN {
                parent_offsets.push(parent);
            }
            proc_nodes.push((pos, parent, is_leaf, resources));
        }
        pos += nlen;
    }

    // Prefer explicit rev-2+ Leaf processor nodes; fall back to rev-1 processor
    // nodes that are not referenced as another node's parent.
    let mut leaf_indices: Vec<usize> = proc_nodes
        .iter()
        .enumerate()
        .filter(|(_, (_, _, is_leaf, res))| *is_leaf && !res.is_empty())
        .map(|(i, _)| i)
        .collect();
    if leaf_indices.is_empty() {
        leaf_indices = proc_nodes
            .iter()
            .enumerate()
            .filter(|(_, (off, _, _, res))| !res.is_empty() && !parent_offsets.contains(off))
            .map(|(i, _)| i)
            .collect();
    }
    if leaf_indices.is_empty() {
        return;
    }

    let eval_leaf = |leaf_idx: usize| -> HostCacheGeometry {
        let mut cand = HostCacheGeometry::default();
        let mut visited_caches: Vec<usize> = Vec::new();
        let mut walk_cache_chain = |start_off: usize, init_level: u8, dst: &mut HostCacheGeometry| {
            let mut cur = start_off;
            let mut level = init_level;
            let mut hops = 0u8;
            while cur >= PPTT_HDR_LEN
                && cur.checked_add(24).is_some_and(|e| e <= data.len())
                && level <= 3
                && hops < 8
            {
                if visited_caches.contains(&cur) {
                    break;
                }
                visited_caches.push(cur);
                hops += 1;
                let ntype = data[cur];
                let nlen = data[cur + 1] as usize;
                if ntype != 1 || nlen < 24 || cur.checked_add(nlen).is_none_or(|e| e > data.len()) {
                    break;
                }
                let flags = u32::from_le_bytes(data[cur + 4..cur + 8].try_into().unwrap());
                let next_lvl =
                    u32::from_le_bytes(data[cur + 8..cur + 12].try_into().unwrap()) as usize;
                let size = u32::from_le_bytes(data[cur + 12..cur + 16].try_into().unwrap());
                let sets = u32::from_le_bytes(data[cur + 16..cur + 20].try_into().unwrap());
                let assoc = data[cur + 20];
                let attr = data[cur + 21];
                let line = u16::from_le_bytes(data[cur + 22..cur + 24].try_into().unwrap());

                let size_opt = ((flags & (1 << 0)) != 0 && size > 0).then_some(u64::from(size));
                let sets_opt = ((flags & (1 << 1)) != 0 && sets > 0).then_some(sets);
                let ways_opt = ((flags & (1 << 2)) != 0 && assoc > 0).then_some(u32::from(assoc));
                let line_opt = ((flags & (1 << 6)) != 0 && line > 0).then_some(u32::from(line));
                let kind = if (flags & (1 << 4)) != 0 {
                    match (attr >> 2) & 0x3 {
                        0 => CacheKind::Data,
                        1 => CacheKind::Instruction,
                        2 | 3 => CacheKind::Unified,
                        _ => CacheKind::Unified,
                    }
                } else if level == 1 {
                    CacheKind::Data
                } else {
                    CacheKind::Unified
                };

                if let Some(geom) =
                    reconcile_cache_geometry(level, kind, size_opt, line_opt, ways_opt, sets_opt)
                {
                    assign_cache_slot(dst, geom);
                }
                cur = next_lvl;
                level = level.saturating_add(1);
            }
        };

        for &res_off in &proc_nodes[leaf_idx].3 {
            walk_cache_chain(res_off, 1, &mut cand);
        }

        // Walk ancestor cluster/package nodes for shared L2/L3 caches not linked via next_lvl.
        let mut cur_parent = proc_nodes[leaf_idx].1;
        let mut visited_parents: Vec<usize> = vec![proc_nodes[leaf_idx].0];
        let mut parent_hops = 0u8;
        while cur_parent >= PPTT_HDR_LEN
            && parent_hops < 4
            && (cand.l2.is_none() || cand.l3.is_none())
        {
            if visited_parents.contains(&cur_parent) {
                break;
            }
            visited_parents.push(cur_parent);
            parent_hops += 1;
            let Some((_, next_parent, _, res)) =
                proc_nodes.iter().find(|(o, _, _, _)| *o == cur_parent)
            else {
                break;
            };
            let start_level = if cand.l2.is_none() { 2 } else { 3 };
            for &res_off in res {
                walk_cache_chain(res_off, start_level, &mut cand);
            }
            cur_parent = *next_parent;
        }
        cand
    };

    let rank = |g: &HostCacheGeometry| -> (u64, u64, u64, u64) {
        (
            g.l2.map_or(0, |c| c.size_bytes),
            g.l1d.map_or(0, |c| c.size_bytes),
            g.l1i.map_or(0, |c| c.size_bytes),
            g.l3.map_or(0, |c| c.size_bytes),
        )
    };

    let mut best: Option<HostCacheGeometry> = None;
    for leaf_idx in leaf_indices.into_iter().take(64) {
        let cand = eval_leaf(leaf_idx);
        if cand.is_empty() {
            continue;
        }
        if best.as_ref().is_none_or(|b| rank(&cand) > rank(b)) {
            best = Some(cand);
        }
    }

    if let Some(best) = best {
        for geom in [best.l1i, best.l1d, best.l2, best.l3].into_iter().flatten() {
            assign_cache_slot(out, geom);
        }
    }
}

/// Fills missing cache levels from SMBIOS Type 7 entries.
///
/// Multi-core ARM64 UEFI/ACPI firmware often reports aggregate socket totals in
/// SMBIOS Type 7 for private L1 caches (e.g. `640 KiB` for 8x64 KiB + 4x32 KiB).
/// When `level == 1`, `total_cpus > 1`, and `size_bytes > 192 KiB`, normalizes
/// to per-core L1 capacity via `(size_bytes / total_cpus).next_power_of_two()`.
fn fill_cache_geometry_from_smbios(
    entries: &[SmbiosCacheEntry],
    total_cpus: usize,
    out: &mut HostCacheGeometry,
) {
    for ent in entries {
        let mut sz = ent.size_bytes;
        if ent.level == 1 && total_cpus > 1 && sz > 192 * 1024 {
            let per_core = (sz / (total_cpus as u64)).max(16 * 1024);
            sz = per_core.next_power_of_two().clamp(16 * 1024, 256 * 1024);
        }
        let geom = reconcile_cache_geometry(
            ent.level,
            ent.kind,
            Some(sz),
            Some(DEFAULT_CACHE_LINE_BYTES),
            ent.ways,
            None,
        )
        .or_else(|| {
            reconcile_cache_geometry(
                ent.level,
                ent.kind,
                Some(sz),
                Some(DEFAULT_CACHE_LINE_BYTES),
                None,
                None,
            )
        });
        if let Some(geom) = geom {
            assign_cache_slot(out, geom);
        }
    }
}

/// Returns candidate host CPU IDs ordered performance-cores-first (highest
/// capacity/frequency first, tie-broken by lowest CPU ID), falling back to `[0]`.
fn candidate_cache_cpus(root: &Path, topo: &HostCpuTopology) -> Vec<usize> {
    let cpu_root = root.join("sys/devices/system/cpu");
    let read_u64 = |path: std::path::PathBuf| -> u64 {
        fs::read_to_string(path)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0)
    };
    let rank_tier = |ids: &[usize]| -> Vec<usize> {
        let mut ranked: Vec<(u64, u64, usize)> = ids
            .iter()
            .map(|&id| {
                let cap = read_u64(cpu_root.join(format!("cpu{id}/cpu_capacity")));
                let freq = read_u64(cpu_root.join(format!("cpu{id}/cpufreq/cpuinfo_max_freq")));
                (cap, freq, id)
            })
            .collect();
        ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)).then_with(|| a.2.cmp(&b.2)));
        ranked.into_iter().map(|(_, _, id)| id).collect()
    };

    let mut out = rank_tier(&topo.performance_cpus);
    out.extend(rank_tier(&topo.efficiency_cpus));
    if out.is_empty() {
        out.push(0);
    }
    out
}

fn read_be_u32(path: &Path) -> Option<u32> {
    let bytes = fs::read(path).ok()?;
    if bytes.len() < 4 {
        return None;
    }
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_be_u64_or_u32(path: &Path) -> Option<u64> {
    let bytes = fs::read(path).ok()?;
    if bytes.len() >= 8 {
        Some(u64::from_be_bytes(bytes[..8].try_into().ok()?))
    } else if bytes.len() >= 4 {
        Some(u64::from(u32::from_be_bytes(bytes[..4].try_into().ok()?)))
    } else {
        None
    }
}

/// Parses Linux DeviceTree `/proc/device-tree/cpus` cache properties (`i-cache-*`,
/// `d-cache-*`, and `next-level-cache` phandle chains). Prefers the highest-capacity
/// CPU node on heterogeneous SoCs. Returns true if any L3 cache node is present.
fn probe_devicetree_cache_geometry(root: &Path, out: &mut HostCacheGeometry) -> bool {
    const MAX_DT_NODES: usize = 256;
    let cpus_dir = root.join("proc/device-tree/cpus");
    let Ok(entries) = fs::read_dir(&cpus_dir) else {
        return false;
    };

    // Bounded walk under /proc/device-tree/cpus to index phandles -> directory paths.
    let mut phandle_map: std::collections::HashMap<u32, std::path::PathBuf> =
        std::collections::HashMap::new();
    let mut stack: Vec<(std::path::PathBuf, u8)> = vec![(cpus_dir.clone(), 0)];
    let mut visited = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        if visited >= MAX_DT_NODES {
            break;
        }
        visited += 1;
        if let Some(ph) = read_be_u32(&dir.join("phandle")).filter(|&v| v != 0) {
            phandle_map.entry(ph).or_insert_with(|| dir.clone());
        }
        if depth >= 4 {
            continue;
        }
        if let Ok(sub) = fs::read_dir(&dir) {
            for ent in sub.flatten() {
                if ent.file_type().is_ok_and(|ft| ft.is_dir()) {
                    stack.push((ent.path(), depth + 1));
                }
            }
        }
    }

    let mut cpu_nodes: Vec<(u32, u64, String, std::path::PathBuf)> = Vec::new();
    for ent in entries.flatten() {
        if !ent.file_type().is_ok_and(|ft| ft.is_dir()) {
            continue;
        }
        let path = ent.path();
        let name = ent.file_name().to_string_lossy().into_owned();
        let is_cpu = read_clean_file(&path.join("device_type")).as_deref() == Some("cpu")
            || name.starts_with("cpu@");
        if !is_cpu {
            continue;
        }
        let cap = read_be_u32(&path.join("capacity-dmips-mhz")).unwrap_or(0);
        let freq = read_be_u64_or_u32(&path.join("clock-frequency")).unwrap_or(0);
        cpu_nodes.push((cap, freq, name, path));
    }
    cpu_nodes.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
    });

    let mut has_l3_hint = false;
    for (_, _, _, cpu_path) in cpu_nodes {
        let mut cand = HostCacheGeometry::default();
        let l1i_sz = read_be_u32(&cpu_path.join("i-cache-size")).map(u64::from);
        let l1i_line = read_be_u32(&cpu_path.join("i-cache-line-size"));
        let l1i_sets = read_be_u32(&cpu_path.join("i-cache-sets"));
        if let Some(g) = reconcile_cache_geometry_with_default_line(
            1,
            CacheKind::Instruction,
            l1i_sz,
            l1i_line,
            None,
            l1i_sets,
            Some(DEFAULT_CACHE_LINE_BYTES),
        ) {
            assign_cache_slot(&mut cand, g);
        }

        let l1d_sz = read_be_u32(&cpu_path.join("d-cache-size")).map(u64::from);
        let l1d_line = read_be_u32(&cpu_path.join("d-cache-line-size"));
        let l1d_sets = read_be_u32(&cpu_path.join("d-cache-sets"));
        if let Some(g) = reconcile_cache_geometry_with_default_line(
            1,
            CacheKind::Data,
            l1d_sz,
            l1d_line,
            None,
            l1d_sets,
            Some(DEFAULT_CACHE_LINE_BYTES),
        ) {
            assign_cache_slot(&mut cand, g);
        }

        let mut next_ph = read_be_u32(&cpu_path.join("next-level-cache"));
        let mut visited_ph: Vec<u32> = Vec::new();
        let mut fallback_level = 2u8;
        let mut hops = 0u8;
        while let Some(ph) = next_ph.filter(|&v| v != 0) {
            if hops >= 8 || visited_ph.contains(&ph) {
                break;
            }
            visited_ph.push(ph);
            hops += 1;
            let Some(node_path) = phandle_map.get(&ph) else {
                break;
            };
            let level = read_be_u32(&node_path.join("cache-level"))
                .and_then(|v| u8::try_from(v).ok())
                .filter(|&l| (1..=7).contains(&l))
                .unwrap_or(fallback_level);
            if level == 3 {
                has_l3_hint = true;
            }
            let unified = node_path.join("cache-unified").exists();
            let sz = read_be_u32(&node_path.join("cache-size")).map(u64::from);
            let line = read_be_u32(&node_path.join("cache-line-size"));
            let sets = read_be_u32(&node_path.join("cache-sets"));
            let kind = if unified || level >= 2 {
                CacheKind::Unified
            } else {
                CacheKind::Data
            };
            if let Some(g) = reconcile_cache_geometry_with_default_line(
                level,
                kind,
                sz,
                line,
                None,
                sets,
                Some(DEFAULT_CACHE_LINE_BYTES),
            ) {
                assign_cache_slot(&mut cand, g);
            }
            fallback_level = level.saturating_add(1);
            next_ph = read_be_u32(&node_path.join("next-level-cache"));
        }

        if !cand.is_empty() {
            for geom in [cand.l1i, cand.l1d, cand.l2, cand.l3].into_iter().flatten() {
                assign_cache_slot(out, geom);
            }
            break;
        }
    }
    has_l3_hint
}

/// Parses an ARM64 `MIDR_EL1` hex string (e.g. `0x00000000411fd411`).
fn parse_hex_u64(raw: &str) -> Option<u64> {
    let s = raw.trim();
    let hex = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    u64::from_str_radix(hex, 16).ok()
}

/// Probes the representative ARM64 `MIDR_EL1` of the highest-priority host CPU
/// under `root` from world-readable `regs/identification/midr_el1`, falling back
/// to `/proc/cpuinfo` (`CPU implementer` + `CPU part`).
fn probe_host_midr_el1_at(root: &Path, candidates: &[usize]) -> Option<u64> {
    let cpu_root = root.join("sys/devices/system/cpu");
    for &id in candidates {
        let p = cpu_root.join(format!("cpu{id}/regs/identification/midr_el1"));
        if let Ok(raw) = fs::read_to_string(p) {
            if let Some(midr) = parse_hex_u64(&raw).filter(|&v| v != 0) {
                return Some(midr);
            }
        }
    }

    let cpuinfo = fs::read_to_string(root.join("proc/cpuinfo")).ok()?;
    let mut per_cpu: std::collections::HashMap<usize, (Option<u8>, Option<u16>)> =
        std::collections::HashMap::new();
    let mut cur_cpu: Option<usize> = None;
    for line in cpuinfo.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("processor") {
            cur_cpu = val.parse::<usize>().ok();
        } else if let Some(id) = cur_cpu {
            if key.eq_ignore_ascii_case("CPU implementer") {
                if let Some(imp) = parse_hex_u64(val).and_then(|n| u8::try_from(n).ok()) {
                    per_cpu.entry(id).or_default().0 = Some(imp);
                }
            } else if key.eq_ignore_ascii_case("CPU part") {
                if let Some(part) = parse_hex_u64(val).and_then(|n| u16::try_from(n & 0xfff).ok()) {
                    per_cpu.entry(id).or_default().1 = Some(part);
                }
            }
        }
    }

    for &id in candidates {
        if let Some(&(Some(imp), Some(part))) = per_cpu.get(&id) {
            return Some((u64::from(imp) << 24) | (u64::from(part) << 4));
        }
    }
    None
}

struct Arm64MidrCacheBaseline {
    l1i_bytes: u64,
    l1i_ways: u32,
    l1d_bytes: u64,
    l1d_ways: u32,
    l2_bytes: u64,
    l2_ways: u32,
}

/// Architectural baseline cache sizes derived from standard ARM64 `MIDR_EL1` `(implementer, partnum)`.
///
/// Used ONLY as a last-resort fallback when Linux sysfs, DeviceTree, ACPI PPTT,
/// and SMBIOS Type 7 all omit or restrict (`EACCES`) cache size tables.
fn arm64_midr_baseline_cache_sizes(midr_el1: Option<u64>) -> Arm64MidrCacheBaseline {
    const K: u64 = 1024;
    let (l1i_bytes, l1i_ways, l1d_bytes, l1d_ways, l2_bytes, l2_ways) = match midr_el1.map(|m| {
        (((m >> 24) & 0xff) as u8, ((m >> 4) & 0xfff) as u16)
    }) {
        // ARM efficiency / in-order cores (Cortex-A53/A35/A55/A510/A520/A320)
        Some((0x41, 0xd03 | 0xd04 | 0xd05 | 0xd46 | 0xd80 | 0xd8f)) => {
            (32 * K, 4, 32 * K, 4, 128 * K, 4)
        }
        // ARM Cortex-A57 / Cortex-A72
        Some((0x41, 0xd07 | 0xd08)) => (48 * K, 3, 32 * K, 2, 1024 * K, 16),
        // ARM Cortex-A73
        Some((0x41, 0xd09)) => (64 * K, 4, 32 * K, 4, 1024 * K, 16),
        // ARM Cortex-A75 / Cortex-A78 / Cortex-A78AE / Cortex-A78C
        Some((0x41, 0xd0a | 0xd41 | 0xd42 | 0xd4b)) => (64 * K, 4, 64 * K, 4, 256 * K, 8),
        // ARM Cortex-A76 / A76AE / A77 / A710 / A715 / A720
        Some((0x41, 0xd0b | 0xd0d | 0xd0e | 0xd47 | 0xd4d | 0xd81)) => {
            (64 * K, 4, 64 * K, 4, 512 * K, 8)
        }
        // ARM Neoverse N1/V1/N2, Cortex-X1/X2/X3/A725
        Some((0x41, 0xd0c | 0xd40 | 0xd44 | 0xd48 | 0xd49 | 0xd4e | 0xd87)) => {
            (64 * K, 4, 64 * K, 4, 1024 * K, 8)
        }
        // ARM Neoverse V2/V3/N3, Cortex-X4/X925
        Some((0x41, 0xd4f | 0xd82 | 0xd84 | 0xd85 | 0xd8e)) => (64 * K, 4, 64 * K, 4, 2048 * K, 8),
        // Apple Silicon cores
        Some((0x61, _)) => (128 * K, 8, 64 * K, 8, 4096 * K, 16),
        // Generic ARMv8/v9 architectural baseline for any other implementer/part
        _ => (64 * K, 4, 64 * K, 4, 512 * K, 8),
    };
    Arm64MidrCacheBaseline {
        l1i_bytes,
        l1i_ways,
        l1d_bytes,
        l1d_ways,
        l2_bytes,
        l2_ways,
    }
}

#[allow(clippy::too_many_arguments)]
fn fill_midr_level(
    slot: &mut Option<CacheLevelGeometry>,
    mask_out: &mut u8,
    mask_bit: u8,
    level: u8,
    kind: CacheKind,
    size_bytes: u64,
    line_bytes: u32,
    ways: u32,
) -> bool {
    if slot.is_some() {
        return false;
    }
    if let Some(g) =
        reconcile_cache_geometry(level, kind, Some(size_bytes), Some(line_bytes), Some(ways), None)
    {
        *slot = Some(g);
        *mask_out |= mask_bit;
        true
    } else {
        false
    }
}

/// Fills any missing cache levels in `out` from standard ARM64 `MIDR_EL1` + `CTR_EL0`
/// architectural baselines so KVM guest `CCSIDR_EL1` never falls back to the 64-byte
/// kernel placeholder when host sysfs/DT omit sizes and DMI/PPTT are restricted.
pub fn fill_missing_cache_geometry_from_midr(
    out: &mut HostCacheGeometry,
    midr_el1: Option<u64>,
    ctr_el0: u64,
    has_l3_hint: bool,
) -> bool {
    const FALLBACK_L3_BYTES: u64 = 2 * 1024 * 1024;
    let iline = ctr_el0_min_line_bytes(ctr_el0, true).clamp(32, 256);
    let dline = ctr_el0_min_line_bytes(ctr_el0, false).clamp(32, 256);
    let base = arm64_midr_baseline_cache_sizes(midr_el1);
    let mut filled = false;
    filled |= fill_midr_level(
        &mut out.l1i,
        &mut out.midr_baseline_mask,
        HostCacheGeometry::MIDR_MASK_L1I,
        1,
        CacheKind::Instruction,
        base.l1i_bytes,
        iline,
        base.l1i_ways,
    );
    filled |= fill_midr_level(
        &mut out.l1d,
        &mut out.midr_baseline_mask,
        HostCacheGeometry::MIDR_MASK_L1D,
        1,
        CacheKind::Data,
        base.l1d_bytes,
        dline,
        base.l1d_ways,
    );
    filled |= fill_midr_level(
        &mut out.l2,
        &mut out.midr_baseline_mask,
        HostCacheGeometry::MIDR_MASK_L2,
        2,
        CacheKind::Unified,
        base.l2_bytes,
        dline,
        base.l2_ways,
    );
    if has_l3_hint {
        filled |= fill_midr_level(
            &mut out.l3,
            &mut out.midr_baseline_mask,
            HostCacheGeometry::MIDR_MASK_L3,
            3,
            CacheKind::Unified,
            FALLBACK_L3_BYTES,
            dline,
            8,
        );
    }
    filled
}

/// Probes host L1I, L1D, L2, and optional L3 cache geometry from Linux sysfs
/// (preferring P-cores on heterogeneous SoCs), DeviceTree `/proc/device-tree/cpus`,
/// ACPI `PPTT`, SMBIOS Type 7 (`/sys/firmware/dmi/tables/DMI`), and finally
/// world-readable ARM64 `MIDR_EL1` architectural baselines when firmware tables
/// omit sizes or are root-only (`0400`).
/// Results for `/` are cached process-wide via `OnceLock`.
pub fn probe_host_cache_geometry() -> HostCacheGeometry {
    static CACHED: OnceLock<HostCacheGeometry> = OnceLock::new();
    CACHED
        .get_or_init(|| probe_host_cache_geometry_at(Path::new("/")))
        .clone()
}

pub fn probe_host_cache_geometry_at(root: &Path) -> HostCacheGeometry {
    probe_host_cache_geometry_at_with_context(root, None, None)
}

fn probe_host_cache_geometry_at_with_context(
    root: &Path,
    smbios_caches_opt: Option<&[SmbiosCacheEntry]>,
    topo_opt: Option<&HostCpuTopology>,
) -> HostCacheGeometry {
    const DEFAULT_CTR_EL0: u64 = (4 << 16) | 4; // 64B IminLine / DminLine

    let owned_topo;
    let topo = match topo_opt {
        Some(t) => t,
        None => {
            owned_topo = probe_host_cpu_topology_at(root);
            &owned_topo
        }
    };
    let candidates = candidate_cache_cpus(root, topo);

    let mut out = HostCacheGeometry::default();
    let mut has_l3_hint = false;

    // 1. Linux sysfs cacheinfo, preferring performance cores on heterogeneous SoCs.
    for &cpu_id in &candidates {
        let cache_dir = root.join(format!("sys/devices/system/cpu/cpu{cpu_id}/cache"));
        let Ok(entries) = fs::read_dir(cache_dir) else {
            continue;
        };
        let mut dirs: Vec<_> = entries
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|name| name.starts_with("index"))
            })
            .map(|e| e.path())
            .collect();
        dirs.sort();

        let read_u32 = |p: std::path::PathBuf| -> Option<u32> {
            fs::read_to_string(p).ok()?.trim().parse::<u32>().ok()
        };

        let mut cpu_geom = HostCacheGeometry::default();
        for p in dirs {
            let Some(level) = fs::read_to_string(p.join("level"))
                .ok()
                .and_then(|s| s.trim().parse::<u8>().ok())
                .filter(|&l| (1..=7).contains(&l))
            else {
                continue;
            };
            if level == 3 {
                has_l3_hint = true;
            }
            let Some(kind) = fs::read_to_string(p.join("type"))
                .ok()
                .and_then(|s| parse_cache_kind(&s))
            else {
                continue;
            };
            let size_opt = fs::read_to_string(p.join("size"))
                .ok()
                .and_then(|s| parse_cache_size_u64(&s));
            let line_opt = read_u32(p.join("coherency_line_size"));
            let ways_opt = read_u32(p.join("ways_of_associativity"));
            let sets_opt = read_u32(p.join("number_of_sets"));

            if let Some(geom) = reconcile_cache_geometry_with_default_line(
                level,
                kind,
                size_opt,
                line_opt,
                ways_opt,
                sets_opt,
                Some(DEFAULT_CACHE_LINE_BYTES),
            ) {
                assign_cache_slot(&mut cpu_geom, geom);
            }
        }
        if !cpu_geom.is_empty() {
            out = cpu_geom;
            break;
        }
    }

    // 2. Linux DeviceTree /proc/device-tree/cpus cache properties.
    if (out.l1i.is_none() || out.l1d.is_none() || out.l2.is_none() || out.l3.is_none())
        && probe_devicetree_cache_geometry(root, &mut out)
    {
        has_l3_hint = true;
    }

    // 3. ACPI PPTT Type 1 cache nodes (requires read access).
    if out.l1i.is_none() || out.l1d.is_none() || out.l2.is_none() || out.l3.is_none() {
        if let Ok(pptt) = fs::read(root.join("sys/firmware/acpi/tables/PPTT")) {
            probe_pptt_cache_geometry(&pptt, &mut out);
        }
    }

    // 4. SMBIOS Type 7 cache tables (requires read access).
    if out.l1i.is_none() || out.l1d.is_none() || out.l2.is_none() || out.l3.is_none() {
        let owned_smbios;
        let cache_entries = match smbios_caches_opt {
            Some(entries) => entries,
            None => {
                if let Ok(dmi) = fs::read(root.join("sys/firmware/dmi/tables/DMI")) {
                    owned_smbios = parse_smbios_tables(&dmi);
                    owned_smbios.cache_entries.as_slice()
                } else {
                    &[]
                }
            }
        };
        if !cache_entries.is_empty() {
            let total_cpus = topo.performance_cpus.len() + topo.efficiency_cpus.len();
            fill_cache_geometry_from_smbios(cache_entries, total_cpus, &mut out);
        }
    }

    // 5. World-readable ARM64 MIDR_EL1 architectural baseline when firmware
    // tables omit cache sizes or are root-only (e.g. 0400 DMI/PPTT).
    if out.l1i.is_none() || out.l1d.is_none() || out.l2.is_none() || (has_l3_hint && out.l3.is_none()) {
        if let Some(midr) = probe_host_midr_el1_at(root, &candidates) {
            fill_missing_cache_geometry_from_midr(&mut out, Some(midr), DEFAULT_CTR_EL0, has_l3_hint);
        }
    }

    out
}

/// Returns true when guest `ID_AA64MMFR2_EL1.CCIDX` (bits `[23:20]`) advertises
/// the 64-bit `FEAT_CCIDX` `CCSIDR_EL1` encoding.
pub fn id_aa64mmfr2_has_ccidx(id_aa64mmfr2_el1: u64) -> bool {
    ((id_aa64mmfr2_el1 >> 20) & 0xf) != 0
}

/// Extracts the architectural minimum cache line size in bytes from `CTR_EL0`
/// (`IminLine` bits `[3:0]` for instruction caches, `DminLine` bits `[19:16]` for data/unified).
pub fn ctr_el0_min_line_bytes(ctr_el0: u64, is_icache: bool) -> u32 {
    let shift = if is_icache { 0 } else { 16 };
    let exp = ((ctr_el0 >> shift) & 0xf) as u32;
    4u32.checked_shl(exp).unwrap_or(64)
}

/// Encodes a cache level geometry into an ARM64 `CCSIDR_EL1` register value.
///
/// Supports both the standard 32-bit format (`LineSize[2:0]`, `Associativity[12:3]`,
/// `NumSets[27:13]`, `RES0[31:28]=0`) and the 64-bit `FEAT_CCIDX` format
/// (`LineSize[2:0]`, `Associativity[23:3]`, `RES0[31:24]=0`, `NumSets[55:32]`,
/// `RES0[63:56]=0`). Clamps `line_size_bytes` up to `min_line_bytes` (from `CTR_EL0`)
/// so Linux KVM `set_ccsidr` validation accepts the value.
pub fn encode_ccsidr_el1(
    geom: CacheLevelGeometry,
    has_ccidx: bool,
    min_line_bytes: u32,
) -> Option<u64> {
    let mut line_size = geom.line_size_bytes;
    if !line_size.is_power_of_two() || !(16..=2048).contains(&line_size) {
        return None;
    }
    let mut ways = u64::from(geom.ways);
    let mut sets = u64::from(geom.sets);
    if ways == 0 || sets == 0 {
        return None;
    }

    if min_line_bytes.is_power_of_two() && min_line_bytes > line_size && min_line_bytes <= 2048 {
        let ratio = u64::from(min_line_bytes / line_size);
        line_size = min_line_bytes;
        if sets >= ratio && sets.is_multiple_of(ratio) {
            sets /= ratio;
        } else if ways >= ratio && ways.is_multiple_of(ratio) {
            ways /= ratio;
        } else {
            let total_lines = (geom.size_bytes / u64::from(line_size)).max(1);
            sets = (total_lines / ways).max(1);
        }
    }

    let line_enc = u64::from(line_size.trailing_zeros().checked_sub(4)?);
    if line_enc > 7 {
        return None;
    }

    if has_ccidx {
        const MAX_WAYS_64: u64 = 1 << 21;
        const MAX_SETS_64: u64 = 1 << 24;
        if ways > MAX_WAYS_64 || sets > MAX_SETS_64 {
            return None;
        }
        Some(line_enc | ((ways - 1) << 3) | ((sets - 1) << 32))
    } else {
        const MAX_WAYS_32: u64 = 1 << 10;
        const MAX_SETS_32: u64 = 1 << 15;
        while sets > MAX_SETS_32 && sets.is_multiple_of(2) && ways * 2 <= MAX_WAYS_32 {
            sets /= 2;
            ways *= 2;
        }
        while ways > MAX_WAYS_32 && ways.is_multiple_of(2) && sets * 2 <= MAX_SETS_32 {
            ways /= 2;
            sets *= 2;
        }
        if ways > MAX_WAYS_32 || sets > MAX_SETS_32 {
            return None;
        }
        Some(line_enc | ((ways - 1) << 3) | ((sets - 1) << 13))
    }
}

/// Builds the ordered list of `CCSIDR_EL1` writes matching the cache levels
/// advertised by guest `CLIDR_EL1` and probed from host Linux sysfs.
pub fn plan_ccsidr_writes(
    geom: &HostCacheGeometry,
    clidr_el1: u64,
    id_aa64mmfr2_el1: u64,
    ctr_el0: u64,
) -> Vec<CcsidrWrite> {
    let has_ccidx = id_aa64mmfr2_has_ccidx(id_aa64mmfr2_el1);
    let min_dline = ctr_el0_min_line_bytes(ctr_el0, false);
    let min_iline = ctr_el0_min_line_bytes(ctr_el0, true);
    let mut writes = Vec::new();

    let mut push_level = |level: u8, ind: u8, entry: Option<CacheLevelGeometry>| {
        let Some(g) = entry else {
            return;
        };
        let min_line = if ind != 0 { min_iline } else { min_dline };
        if let Some(val) = encode_ccsidr_el1(g, has_ccidx, min_line) {
            let csselr = ((level - 1) << 1) | (ind & 1);
            writes.push(CcsidrWrite {
                csselr,
                value: val,
                is_64bit: has_ccidx,
                level,
                kind: g.kind,
                size_bytes: g.size_bytes,
            });
        }
    };

    // CLIDR_EL1 Ctype<n> occupies 3 bits starting at (n - 1) * 3:
    //   1 = I-only, 2 = D-only, 3 = Separate I & D, 4 = Unified.
    // On ARMv8.3+/ARMv9 hosts with CTR_EL0.IDC=1, Linux KVM synthesizes CLIDR_EL1
    // with Ctype1=1 (I-only) while still emulating CSSELR=0 (L1D) with the bogus
    // 64-byte default, which Apple XNU reads unconditionally for hw.l1dcachesize.
    // Populate L1D (csselr=0) whenever any L1 cache is advertised by CLIDR_EL1.
    let ctype1 = clidr_el1 & 0x7;
    if ctype1 != 0 {
        push_level(1, 0, geom.l1d);
        if matches!(ctype1, 1 | 3) {
            push_level(1, 1, geom.l1i);
        }
    }

    let ctype2 = (clidr_el1 >> 3) & 0x7;
    if matches!(ctype2, 2..=4) {
        push_level(2, 0, geom.l2);
    }

    let ctype3 = (clidr_el1 >> 6) & 0x7;
    if matches!(ctype3, 2..=4) {
        push_level(3, 0, geom.l3);
    }

    writes
}

fn probe_l2_cache_bytes(root: &Path, topo: &HostCpuTopology) -> Option<u32> {
    for cpu_id in candidate_cache_cpus(root, topo) {
        let cache_dir = root.join(format!("sys/devices/system/cpu/cpu{cpu_id}/cache"));
        let Ok(entries) = fs::read_dir(cache_dir) else {
            continue;
        };
        let mut best: Option<u32> = None;
        for ent in entries.flatten() {
            let p = ent.path();
            let Ok(lvl) = fs::read_to_string(p.join("level")) else {
                continue;
            };
            if lvl.trim() != "2" {
                continue;
            }
            let Ok(sz_str) = fs::read_to_string(p.join("size")) else {
                continue;
            };
            if let Some(bytes) = parse_cache_size_str(&sz_str) {
                best = Some(best.map_or(bytes, |prev| prev.max(bytes)));
            }
        }
        if best.is_some() {
            return best;
        }
    }
    None
}

fn probe_gpu_core_count(root: &Path) -> Option<u32> {
    // Generic Linux GPU shader core mask sysfs attribute (popcount of hex mask).
    for dir in [
        root.join("sys/devices/platform"),
        root.join("sys/class/misc"),
    ] {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in entries.flatten() {
            let p = ent.path();
            for cand in [p.join("core_mask"), p.join("device/core_mask")] {
                if let Ok(raw) = fs::read_to_string(&cand) {
                    if let Some(cnt) = parse_core_mask_popcount(&raw) {
                        return Some(cnt);
                    }
                }
            }
        }
    }
    None
}

fn parse_core_mask_popcount(raw: &str) -> Option<u32> {
    // Prefer an explicit "Available" mask line when multiple status lines exist.
    let extract_line = |line: &str| -> Option<u32> {
        for token in line.split_whitespace() {
            if let Some(h) = token
                .strip_prefix("0x")
                .or_else(|| token.strip_prefix("0X"))
            {
                if let Ok(mask) = u64::from_str_radix(h, 16) {
                    let bits = mask.count_ones();
                    if (1..=256).contains(&bits) {
                        return Some(bits);
                    }
                }
            }
        }
        None
    };

    for line in raw.lines() {
        if line.to_ascii_lowercase().contains("available") {
            if let Some(cnt) = extract_line(line) {
                return Some(cnt);
            }
        }
    }
    for line in raw.lines() {
        if let Some(cnt) = extract_line(line) {
            return Some(cnt);
        }
    }
    None
}

/// Parses a standard 128-byte VESA EDID 1.3/1.4 base block.
pub fn parse_edid(edid: &[u8]) -> Option<Vma2DisplayInfo> {
    if edid.len() < 128 {
        return None;
    }
    const EDID_HEADER: [u8; 8] = [0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00];
    if edid[0..8] != EDID_HEADER {
        return None;
    }
    let checksum = edid[..128].iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    if checksum != 0 {
        return None;
    }

    let raw_mfg_be = u16::from_be_bytes([edid[8], edid[9]]);
    let c0 = (((raw_mfg_be >> 10) & 0x1f) as u8).saturating_add(b'A' - 1);
    let c1 = (((raw_mfg_be >> 5) & 0x1f) as u8).saturating_add(b'A' - 1);
    let c2 = ((raw_mfg_be & 0x1f) as u8).saturating_add(b'A' - 1);
    let manufacturer_id = if c0.is_ascii_uppercase() && c1.is_ascii_uppercase() && c2.is_ascii_uppercase() {
        [c0, c1, c2]
    } else {
        *b"KDO"
    };

    let product_id = u16::from_le_bytes([edid[10], edid[11]]);
    let week = u16::from(edid[16]);
    let year = 1990u16.saturating_add(u16::from(edid[17]));
    let mut width_cm = u16::from(edid[21]);
    let mut height_cm = u16::from(edid[22]);

    // Parse Detailed Timing Descriptor 0 (bytes 54..72) for preferred resolution,
    // refresh rate, and millimeter physical size fallback when base cm bytes are zero.
    let mut preferred_w = 0u32;
    let mut preferred_h = 0u32;
    let mut preferred_refresh_mhz = 0u32;
    let dtd0 = &edid[54..72];
    let pclk_10khz = u16::from_le_bytes([dtd0[0], dtd0[1]]);
    if pclk_10khz != 0 {
        let interlaced = (dtd0[17] & 0x80) != 0;
        let ha = u32::from(dtd0[2]) | (u32::from(dtd0[4] & 0xf0) << 4);
        let hb = u32::from(dtd0[3]) | (u32::from(dtd0[4] & 0x0f) << 8);
        let raw_va = u32::from(dtd0[5]) | (u32::from(dtd0[7] & 0xf0) << 4);
        let raw_vb = u32::from(dtd0[6]) | (u32::from(dtd0[7] & 0x0f) << 8);
        let va = if interlaced { raw_va.saturating_mul(2) } else { raw_va };
        let htot = ha.saturating_add(hb);
        let field_vtot = raw_va.saturating_add(raw_vb);
        if ha >= 640 && va >= 480 && htot > ha && field_vtot > raw_va {
            preferred_w = ha;
            preferred_h = va;
            let total_px = u64::from(htot) * u64::from(field_vtot) * if interlaced { 2 } else { 1 };
            let pclk_mhz_num = u64::from(pclk_10khz) * 10_000_000u64;
            let rmhz = (pclk_mhz_num + total_px / 2) / total_px;
            if (20_000..=360_000).contains(&rmhz) {
                preferred_refresh_mhz = rmhz as u32;
            }
        }
        if width_cm == 0 || height_cm == 0 {
            let w_mm = u32::from(dtd0[12]) | (u32::from(dtd0[14] & 0xf0) << 4);
            let h_mm = u32::from(dtd0[13]) | (u32::from(dtd0[14] & 0x0f) << 8);
            if w_mm >= 100 && h_mm >= 100 {
                width_cm = ((w_mm + 5) / 10).min(u32::from(u16::MAX)) as u16;
                height_cm = ((h_mm + 5) / 10).min(u32::from(u16::MAX)) as u16;
            }
        }
    }

    // Search the four 18-byte descriptor blocks (offsets 54, 72, 90, 108) for
    // tag 0xFC (Display Product Name).
    let mut product_name: Option<String> = None;
    for off in [54usize, 72, 90, 108] {
        let blk = &edid[off..off + 18];
        if blk[0] == 0 && blk[1] == 0 && blk[2] == 0 && blk[3] == 0xfc && blk[4] == 0 {
            let text_raw = &blk[5..18];
            let end = text_raw
                .iter()
                .position(|&b| b == 0x0a || b == 0x00)
                .unwrap_or(text_raw.len());
            if let Ok(s) = std::str::from_utf8(&text_raw[..end]) {
                if let Some(cleaned) = clean_label(s) {
                    product_name = Some(cleaned);
                    break;
                }
            }
        }
    }

    let product_name = product_name.unwrap_or_else(|| {
        format!(
            "{}{}{} Display",
            manufacturer_id[0] as char, manufacturer_id[1] as char, manufacturer_id[2] as char
        )
    });

    Some(Vma2DisplayInfo {
        product_name,
        manufacturer_id,
        legacy_mfg_id: raw_mfg_be,
        product_id,
        width_cm,
        height_cm,
        year: if year >= 1990 { year } else { 2026 },
        week: if week > 0 && week <= 54 { week } else { 1 },
        preferred_w,
        preferred_h,
        preferred_refresh_mhz,
        scale_120: 0,
        transport: KIDO_DISPLAY_TRANSPORT_AUTO,
    })
}

fn connector_transport_from_dir(dir_name: &str) -> u32 {
    if let Some((_, conn)) = dir_name.split_once('-') {
        transport_from_connector_name(conn)
    } else {
        KIDO_DISPLAY_TRANSPORT_AUTO
    }
}

fn probe_drm_edid(
    root: &Path,
    card_hint: Option<&str>,
    conn_hint: Option<&str>,
) -> Option<Vma2DisplayInfo> {
    let drm_dir = root.join("sys/class/drm");
    let mut connectors: Vec<_> = fs::read_dir(drm_dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .collect();
    connectors.sort();

    let strict_target = card_hint.is_some() || conn_hint.is_some();
    for conn in connectors {
        let dir_name = conn
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        let card_ok = card_hint.is_none_or(|c| {
            dir_name
                .strip_prefix(c)
                .is_some_and(|rest| rest.starts_with('-'))
        });
        let conn_ok = conn_hint.is_none_or(|n| {
            dir_name
                .split_once('-')
                .is_some_and(|(_, suffix)| suffix == n)
        });
        if strict_target && !(card_ok && conn_ok) {
            continue;
        }
        let Ok(status) = fs::read_to_string(conn.join("status")) else {
            continue;
        };
        if status.trim() != "connected" {
            continue;
        }
        let Ok(edid) = fs::read(conn.join("edid")) else {
            continue;
        };
        let Some(mut info) = parse_edid(&edid) else {
            continue;
        };
        info.transport = connector_transport_from_dir(dir_name);
        return Some(info);
    }
    None
}

#[cfg(target_os = "macos")]
fn probe_macos_main_display() -> Option<Vma2DisplayInfo> {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CgSize {
        width: f64,
        height: f64,
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGMainDisplayID() -> u32;
        fn CGDisplayCopyDisplayMode(display: u32) -> *const libc::c_void;
        fn CGDisplayModeRelease(mode: *const libc::c_void);
        fn CGDisplayModeGetPixelWidth(mode: *const libc::c_void) -> usize;
        fn CGDisplayModeGetPixelHeight(mode: *const libc::c_void) -> usize;
        fn CGDisplayModeGetWidth(mode: *const libc::c_void) -> usize;
        fn CGDisplayModeGetHeight(mode: *const libc::c_void) -> usize;
        fn CGDisplayModeGetRefreshRate(mode: *const libc::c_void) -> f64;
        fn CGDisplayScreenSize(display: u32) -> CgSize;
        fn CGDisplayVendorNumber(display: u32) -> u32;
        fn CGDisplayModelNumber(display: u32) -> u32;
    }

    unsafe {
        let did = CGMainDisplayID();
        if did == 0 {
            return None;
        }
        let mode = CGDisplayCopyDisplayMode(did);
        if mode.is_null() {
            return None;
        }
        let pixel_w = CGDisplayModeGetPixelWidth(mode) as u32;
        let pixel_h = CGDisplayModeGetPixelHeight(mode) as u32;
        let logical_w = CGDisplayModeGetWidth(mode) as u32;
        let logical_h = CGDisplayModeGetHeight(mode) as u32;
        let hz = CGDisplayModeGetRefreshRate(mode);
        CGDisplayModeRelease(mode);

        if pixel_w < 640 || pixel_h < 480 {
            return None;
        }
        let size_mm = CGDisplayScreenSize(did);
        let width_cm = if size_mm.width.is_finite() && size_mm.width >= 100.0 {
            ((size_mm.width + 5.0) / 10.0).min(f64::from(u16::MAX)) as u16
        } else {
            0
        };
        let height_cm = if size_mm.height.is_finite() && size_mm.height >= 100.0 {
            ((size_mm.height + 5.0) / 10.0).min(f64::from(u16::MAX)) as u16
        } else {
            0
        };
        let scale_120 = if logical_w > 0 && logical_h > 0 {
            let ratio = ((u64::from(pixel_w) * 120 + u64::from(logical_w) / 2)
                / u64::from(logical_w)) as u32;
            if ratio >= 180 {
                KIDO_DISPLAY_SCALE_2X
            } else {
                KIDO_DISPLAY_SCALE_1X
            }
        } else {
            0
        };
        let refresh_mhz = if hz.is_finite() && (24.0..=360.0).contains(&hz) {
            (hz * 1000.0).round() as u32
        } else {
            0
        };
        let vendor = CGDisplayVendorNumber(did);
        let model = CGDisplayModelNumber(did);
        let mfg = if vendor == 0x0610 { *b"APP" } else { *b"KDO" };

        Some(Vma2DisplayInfo {
            product_name: "Host Display".to_string(),
            manufacturer_id: mfg,
            legacy_mfg_id: (vendor & 0xffff) as u16,
            product_id: (model & 0xffff) as u16,
            width_cm,
            height_cm,
            year: 2026,
            week: 1,
            preferred_w: pixel_w,
            preferred_h: pixel_h,
            preferred_refresh_mhz: refresh_mhz,
            scale_120,
            transport: KIDO_DISPLAY_TRANSPORT_DP,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_test_edid(mfg: [u8; 3], prod_id: u16, w_cm: u8, h_cm: u8, name: &str) -> [u8; 128] {
        let mut edid = [0u8; 128];
        edid[0..8].copy_from_slice(&[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00]);
        let mfg_be = (u16::from(mfg[0] - b'A' + 1) << 10)
            | (u16::from(mfg[1] - b'A' + 1) << 5)
            | u16::from(mfg[2] - b'A' + 1);
        edid[8..10].copy_from_slice(&mfg_be.to_be_bytes());
        edid[10..12].copy_from_slice(&prod_id.to_le_bytes());
        edid[16] = 12; // week
        edid[17] = 35; // 1990 + 35 = 2025
        edid[21] = w_cm;
        edid[22] = h_cm;
        // Descriptor block 0 at offset 54: 0xFC Display Product Name
        edid[54..59].copy_from_slice(&[0x00, 0x00, 0x00, 0xfc, 0x00]);
        let nb = name.as_bytes();
        let n = nb.len().min(13);
        edid[59..59 + n].copy_from_slice(&nb[..n]);
        if n < 13 {
            edid[59 + n] = 0x0a;
        }
        let sum = edid[..127].iter().fold(0u8, |a, &b| a.wrapping_add(b));
        edid[127] = 0u8.wrapping_sub(sum);
        edid
    }

    #[test]
    fn edid_parser_and_wire_encoding() {
        let edid = build_test_edid(*b"DEL", 0x4123, 60, 34, "U2723QE");
        let parsed = parse_edid(&edid).expect("valid EDID");
        assert_eq!(parsed.manufacturer_id, *b"DEL");
        assert_eq!(parsed.product_id, 0x4123);
        assert_eq!(parsed.width_cm, 60);
        assert_eq!(parsed.height_cm, 34);
        assert_eq!(parsed.year, 2025);
        assert_eq!(parsed.week, 12);
        assert_eq!(parsed.product_name, "U2723QE");

        let wire = parsed.encode();
        assert_eq!(wire.len(), KIDO_DISPLAY_INFO_WIRE_LEN);
        assert_eq!(
            u32::from_le_bytes(wire[0..4].try_into().unwrap()),
            KIDO_DISPLAY_INFO_MAGIC
        );
        assert_eq!(
            u16::from_le_bytes(wire[4..6].try_into().unwrap()),
            KIDO_DISPLAY_INFO_VERSION_V2
        );
        assert_eq!(&wire[20..24], b"DEL\0");
        assert!(wire[24..].starts_with(b"U2723QE\0"));

        let wire_v1 = parsed.encode_v1();
        assert_eq!(wire_v1.len(), KIDO_DISPLAY_INFO_V1_WIRE_LEN);
        assert_eq!(
            u16::from_le_bytes(wire_v1[4..6].try_into().unwrap()),
            KIDO_DISPLAY_INFO_VERSION_V1
        );

        // Corrupted checksum fails closed.
        let mut bad = edid;
        bad[127] ^= 1;
        assert!(parse_edid(&bad).is_none());
    }

    #[test]
    fn edid_dtd0_4k60_and_kms_hints_encode_v2_fields() {
        // Synthetic 4K@60Hz DTD0 (3840x2160, pclk=533.28MHz, htot=4000, vtot=2222, 609x355mm)
        // with base cm bytes zeroed to verify millimeter fallback.
        let mut edid = [0u8; 128];
        edid[0..8].copy_from_slice(&[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00]);
        let mfg_be = (u16::from(b'T' - b'A' + 1) << 10)
            | (u16::from(b'S' - b'A' + 1) << 5)
            | u16::from(b'T' - b'A' + 1);
        edid[8..10].copy_from_slice(&mfg_be.to_be_bytes());
        edid[10..12].copy_from_slice(&0x0420u16.to_le_bytes());
        edid[16] = 43;
        edid[17] = 30;
        edid[21] = 0;
        edid[22] = 0;
        edid[54..72].copy_from_slice(&[
            0x50, 0xd0, 0x00, 0xa0, 0xf0, 0x70, 0x3e, 0x80, 0x30, 0x20, 0x35, 0x00, 0x61, 0x63,
            0x21, 0x00, 0x00, 0x1a,
        ]);
        edid[72..77].copy_from_slice(&[0x00, 0x00, 0x00, 0xfc, 0x00]);
        edid[77..84].copy_from_slice(b"Monitor");
        edid[84] = 0x0a;
        let sum = edid[..127].iter().fold(0u8, |a, &b| a.wrapping_add(b));
        edid[127] = 0u8.wrapping_sub(sum);

        let parsed = parse_edid(&edid).expect("valid 4K DTD0 EDID");
        assert_eq!(parsed.manufacturer_id, *b"TST");
        assert_eq!(parsed.width_cm, 61);
        assert_eq!(parsed.height_cm, 36);
        assert_eq!(parsed.preferred_w, 3840);
        assert_eq!(parsed.preferred_h, 2160);
        assert_eq!(parsed.preferred_refresh_mhz, 60_000);
        assert_eq!(parsed.scale_120, 0);

        // Interlaced 1080i DTD0 (field height 540, flags bit 7 set) must decode as 1920x1080@30Hz.
        let mut edid_i = [0u8; 128];
        edid_i[0..8].copy_from_slice(&[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00]);
        edid_i[8..10].copy_from_slice(&mfg_be.to_be_bytes());
        edid_i[54..72].copy_from_slice(&[
            0x01, 0x1d, 0x80, 0x18, 0x71, 0x1c, 0x16, 0x20, 0x58, 0x2c, 0x25, 0x00, 0xc4, 0x8e,
            0x21, 0x00, 0x00, 0x9e,
        ]);
        let sum_i = edid_i[..127].iter().fold(0u8, |a, &b| a.wrapping_add(b));
        edid_i[127] = 0u8.wrapping_sub(sum_i);
        let parsed_i = parse_edid(&edid_i).expect("valid 1080i EDID");
        assert_eq!(parsed_i.preferred_w, 1920);
        assert_eq!(parsed_i.preferred_h, 1080);

        let mut v2 = parsed.clone();
        v2.preferred_refresh_mhz = 120_000;
        v2.scale_120 = KIDO_DISPLAY_SCALE_2X;
        v2.transport = KIDO_DISPLAY_TRANSPORT_DP;
        let wire = v2.encode();
        assert_eq!(u32::from_le_bytes(wire[88..92].try_into().unwrap()), 3840);
        assert_eq!(u32::from_le_bytes(wire[92..96].try_into().unwrap()), 2160);
        assert_eq!(u32::from_le_bytes(wire[96..100].try_into().unwrap()), 120_000);
        assert_eq!(u32::from_le_bytes(wire[100..104].try_into().unwrap()), 240);
        assert_eq!(
            u32::from_le_bytes(wire[104..108].try_into().unwrap()),
            KIDO_DISPLAY_TRANSPORT_DP
        );

        // Explicit 53x30 cm physical size must NOT be overwritten to 60x34 cm on 4K 2x.
        let mut p24 = v2.clone();
        p24.width_cm = 53;
        p24.height_cm = 30;
        let w24 = p24.encode();
        assert_eq!(u16::from_le_bytes(w24[10..12].try_into().unwrap()), 53);
        assert_eq!(u16::from_le_bytes(w24[12..14].try_into().unwrap()), 30);

        let h_dp = parse_kms_display_hints("/dev/dri/card0:DP-1:3840x2160@120");
        assert_eq!(h_dp.card.as_deref(), Some("card0"));
        assert_eq!(h_dp.connector.as_deref(), Some("DP-1"));
        assert_eq!(h_dp.width, Some(3840));
        assert_eq!(h_dp.height, Some(2160));
        assert_eq!(h_dp.refresh_hz, Some(120));
        assert_eq!(h_dp.transport, Some(KIDO_DISPLAY_TRANSPORT_DP));

        let h_hdmi = parse_kms_display_hints("auto:HDMI-A-1:1920x1080@60");
        assert_eq!(h_hdmi.card, None);
        assert_eq!(h_hdmi.connector.as_deref(), Some("HDMI-A-1"));
        assert_eq!(h_hdmi.width, Some(1920));
        assert_eq!(h_hdmi.height, Some(1080));
        assert_eq!(h_hdmi.refresh_hz, Some(60));
        assert_eq!(h_hdmi.transport, Some(KIDO_DISPLAY_TRANSPORT_HDMI));
    }

    #[test]
    fn smbios_parser_decodes_processor_and_memory_device() {
        let mut tbl = Vec::new();
        // Type 4: length 0x20, Processor Version string index 1 at offset 0x10
        let mut t4 = vec![0u8; 0x20];
        t4[0] = 4;
        t4[1] = 0x20;
        t4[0x10] = 1;
        tbl.extend_from_slice(&t4);
        tbl.extend_from_slice(b"Synthetic SoC X1\0\0");

        // Type 17: length 0x20, Size=8192 MB at 0x0c, Type=0x23 (LPDDR5) at 0x12, Mfg idx=1 at 0x17
        let mut t17 = vec![0u8; 0x20];
        t17[0] = 17;
        t17[1] = 0x20;
        t17[0x0c..0x0e].copy_from_slice(&8192u16.to_le_bytes());
        t17[0x12] = 0x23;
        t17[0x17] = 1;
        tbl.extend_from_slice(&t17);
        tbl.extend_from_slice(b"Micron\0\0");

        // Type 7: L2 Cache enabled (cfg = (1 << 7) | 1 = 0x0081), Installed Size = 4096 KB (0x1000)
        let mut t7 = vec![0u8; 0x13];
        t7[0] = 7;
        t7[1] = 0x13;
        t7[0x05..0x07].copy_from_slice(&0x0081u16.to_le_bytes());
        t7[0x09..0x0b].copy_from_slice(&4096u16.to_le_bytes());
        tbl.extend_from_slice(&t7);
        tbl.extend_from_slice(&[0, 0]);

        // Type 127 end-of-table
        tbl.extend_from_slice(&[127, 4, 0, 0, 0, 0]);

        let parsed = parse_smbios_tables(&tbl);
        assert_eq!(parsed.processor_version.as_deref(), Some("Synthetic SoC X1"));
        assert_eq!(parsed.dram_type.as_deref(), Some("LPDDR5"));
        assert_eq!(parsed.dram_vendor.as_deref(), Some("Micron"));
        assert_eq!(parsed.l2_cache_bytes, Some(4 * 1024 * 1024));

        assert_eq!(
            parse_core_mask_popcount(
                "Current desired core mask : 0x110000\nAvailable core mask : 0x550555\n"
            ),
            Some(10)
        );
    }

    #[test]
    fn probe_host_info_at_synthetic_sysfs_and_cli_overrides() {
        let dir = std::env::temp_dir().join(format!("kido-vma2-hostinfo-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sys/devices/virtual/dmi/id")).unwrap();
        fs::create_dir_all(dir.join("sys/devices/system/cpu/cpu0/cache/index2")).unwrap();
        fs::create_dir_all(dir.join("sys/class/drm/card0-HDMI-A-1")).unwrap();
        fs::create_dir_all(dir.join("sys/class/misc/gpu0/device")).unwrap();
        fs::create_dir_all(dir.join("proc/device-tree")).unwrap();

        fs::write(dir.join("proc/device-tree/model"), b"Test Board Rev2\0").unwrap();
        fs::write(dir.join("proc/device-tree/compatible"), b"vendor,board\0vendor,soc99\0").unwrap();
        fs::write(dir.join("sys/devices/system/cpu/cpu0/cache/index2/level"), "2\n").unwrap();
        fs::write(dir.join("sys/devices/system/cpu/cpu0/cache/index2/size"), "1024K\n").unwrap();
        fs::write(dir.join("sys/class/misc/gpu0/device/core_mask"), "0x3ff\n").unwrap();
        fs::write(dir.join("sys/class/drm/card0-HDMI-A-1/status"), "connected\n").unwrap();
        fs::write(
            dir.join("sys/class/drm/card0-HDMI-A-1/edid"),
            build_test_edid(*b"SAM", 0x1234, 70, 39, "TestMon4K"),
        )
        .unwrap();

        let auto = probe_host_info_at(&dir, &Vma2HostOverrides::default());
        assert_eq!(auto.product_name, "Kido Virtual Mac (Test Board Rev2)");
        assert_eq!(auto.chip_name, "SOC99");
        assert_eq!(auto.dram_type, VMA2_FALLBACK_DRAM_TYPE);
        assert_eq!(auto.dram_vendor, VMA2_FALLBACK_DRAM_VENDOR);
        assert_eq!(auto.l2_cache_bytes, Some(1024 * 1024));
        assert_eq!(auto.gpu_core_count, Some(10));
        assert_eq!(
            auto.display_info.as_ref().map(|d| d.product_name.as_str()),
            Some("TestMon4K")
        );

        let overridden = probe_host_info_at(
            &dir,
            &Vma2HostOverrides {
                chip_name: Some("Custom Chip".to_string()),
                product_name: Some("Custom Mac".to_string()),
                dram_type: Some("LPDDR5X".to_string()),
                dram_vendor: Some("SK Hynix".to_string()),
                display_name: Some("Studio Monitor".to_string()),
                ..Vma2HostOverrides::default()
            },
        );
        assert_eq!(overridden.chip_name, "Custom Chip");
        assert_eq!(overridden.product_name, "Custom Mac");
        assert_eq!(overridden.dram_type, "LPDDR5X");
        assert_eq!(overridden.dram_vendor, "SK Hynix");
        assert_eq!(
            overridden.display_info.as_ref().map(|d| d.product_name.as_str()),
            Some("Studio Monitor")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_host_cpu_topology_classifies_asymmetric_capacity_tiers() {
        let dir = std::env::temp_dir().join(format!(
            "kido-vma2-cputopo-asym-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let caps: &[(usize, u64)] = &[
            (0, 1024),
            (1, 1024),
            (2, 279),
            (3, 279),
            (4, 279),
            (5, 279),
            (6, 905),
            (7, 905),
            (8, 866),
            (9, 866),
            (10, 984),
            (11, 984),
        ];
        for &(id, cap) in caps {
            let p = dir.join(format!("sys/devices/system/cpu/cpu{id}"));
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("cpu_capacity"), format!("{cap}\n")).unwrap();
        }
        let topo = probe_host_cpu_topology_at(&dir);
        assert!(topo.is_heterogeneous());
        assert_eq!(topo.performance_cpus, vec![0, 1, 6, 7, 8, 9, 10, 11]);
        assert_eq!(topo.efficiency_cpus, vec![2, 3, 4, 5]);
        assert_eq!(topo.pinned_tier_counts(&[0, 1, 6, 7, 10, 11]), (6, 0));
        assert_eq!(topo.pinned_tier_counts(&[0, 1, 6, 7, 10, 11, 2, 3, 4, 5]), (6, 4));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_host_cpu_topology_falls_back_to_max_freq_and_handles_homogeneous() {
        let dir = std::env::temp_dir().join(format!(
            "kido-vma2-cputopo-freq-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        for &(id, khz) in &[(0usize, 3_000_000u64), (1, 3_000_000), (2, 1_800_000), (3, 1_800_000)] {
            let p = dir.join(format!("sys/devices/system/cpu/cpu{id}/cpufreq"));
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("cpuinfo_max_freq"), format!("{khz}\n")).unwrap();
        }
        let topo = probe_host_cpu_topology_at(&dir);
        assert!(topo.is_heterogeneous());
        assert_eq!(topo.performance_cpus, vec![0, 1]);
        assert_eq!(topo.efficiency_cpus, vec![2, 3]);
        let _ = fs::remove_dir_all(&dir);

        let sym = std::env::temp_dir().join(format!(
            "kido-vma2-cputopo-sym-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&sym);
        for id in 0..4 {
            let p = sym.join(format!("sys/devices/system/cpu/cpu{id}"));
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("cpu_capacity"), "1024\n").unwrap();
        }
        let sym_topo = probe_host_cpu_topology_at(&sym);
        assert!(!sym_topo.is_heterogeneous());
        assert_eq!(sym_topo.performance_cpus, vec![0, 1, 2, 3]);
        assert!(sym_topo.efficiency_cpus.is_empty());
        let _ = fs::remove_dir_all(&sym);
    }

    fn decode_ccsidr_bytes(val: u64, has_ccidx: bool) -> (u32, u32, u32, u64) {
        let line_size = 1u32 << (((val & 0x7) as u32) + 4);
        let (ways, sets) = if has_ccidx {
            assert_eq!((val >> 24) & 0xff, 0, "FEAT_CCIDX RES0[31:24] must be 0");
            assert_eq!((val >> 56) & 0xff, 0, "FEAT_CCIDX RES0[63:56] must be 0");
            ((((val >> 3) & 0x1f_ffff) as u32) + 1, (((val >> 32) & 0xff_ffff) as u32) + 1)
        } else {
            assert_eq!(val >> 28, 0, "32-bit CCSIDR_EL1 RES0[63:28] must be 0");
            ((((val >> 3) & 0x3ff) as u32) + 1, (((val >> 13) & 0x7fff) as u32) + 1)
        };
        let total = u64::from(line_size) * u64::from(ways) * u64::from(sets);
        (line_size, ways, sets, total)
    }

    #[test]
    fn probe_host_cache_geometry_parses_sysfs_and_derives_missing_fields() {
        let dir = std::env::temp_dir().join(format!(
            "kido-vma2-cache-geom-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let base = dir.join("sys/devices/system/cpu/cpu0/cache");
        for (idx, level, kind, size, line, ways, sets) in [
            ("index0", "1", "Data", "64K", "64", "4", "256"),
            ("index1", "1", "Instruction", "64K", "64", "4", "256"),
            ("index2", "2", "Unified", "512K", "64", "8", ""),
            ("index3", "3", "Unified", "12288K", "64", "", "16384"),
        ] {
            let p = base.join(idx);
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("level"), format!("{level}\n")).unwrap();
            fs::write(p.join("type"), format!("{kind}\n")).unwrap();
            fs::write(p.join("size"), format!("{size}\n")).unwrap();
            fs::write(p.join("coherency_line_size"), format!("{line}\n")).unwrap();
            if !ways.is_empty() {
                fs::write(p.join("ways_of_associativity"), format!("{ways}\n")).unwrap();
            }
            if !sets.is_empty() {
                fs::write(p.join("number_of_sets"), format!("{sets}\n")).unwrap();
            }
        }

        let geom = probe_host_cache_geometry_at(&dir);
        assert!(!geom.is_empty());
        assert_eq!(
            geom.l1d,
            Some(CacheLevelGeometry {
                level: 1,
                kind: CacheKind::Data,
                size_bytes: 64 * 1024,
                line_size_bytes: 64,
                ways: 4,
                sets: 256,
            })
        );
        assert_eq!(
            geom.l1i,
            Some(CacheLevelGeometry {
                level: 1,
                kind: CacheKind::Instruction,
                size_bytes: 64 * 1024,
                line_size_bytes: 64,
                ways: 4,
                sets: 256,
            })
        );
        assert_eq!(
            geom.l2,
            Some(CacheLevelGeometry {
                level: 2,
                kind: CacheKind::Unified,
                size_bytes: 512 * 1024,
                line_size_bytes: 64,
                ways: 8,
                sets: 1024,
            })
        );
        assert_eq!(
            geom.l3,
            Some(CacheLevelGeometry {
                level: 3,
                kind: CacheKind::Unified,
                size_bytes: 12 * 1024 * 1024,
                line_size_bytes: 64,
                ways: 12,
                sets: 16384,
            })
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ccsidr_el1_encoding_supports_standard_32bit_and_ccidx_64bit() {
        let geom = HostCacheGeometry {
            l1d: Some(CacheLevelGeometry {
                level: 1,
                kind: CacheKind::Data,
                size_bytes: 64 * 1024,
                line_size_bytes: 64,
                ways: 4,
                sets: 256,
            }),
            l1i: Some(CacheLevelGeometry {
                level: 1,
                kind: CacheKind::Instruction,
                size_bytes: 64 * 1024,
                line_size_bytes: 64,
                ways: 4,
                sets: 256,
            }),
            l2: Some(CacheLevelGeometry {
                level: 2,
                kind: CacheKind::Unified,
                size_bytes: 1024 * 1024,
                line_size_bytes: 64,
                ways: 8,
                sets: 2048,
            }),
            l3: Some(CacheLevelGeometry {
                level: 3,
                kind: CacheKind::Unified,
                size_bytes: 12 * 1024 * 1024,
                line_size_bytes: 64,
                ways: 12,
                sets: 16384,
            }),
            midr_baseline_mask: 0,
        };

        // CLIDR_EL1: L1 separate I+D (3), L2 unified (4), L3 unified (4).
        let clidr: u64 = 3 | (4 << 3) | (4 << 6);
        // CTR_EL0: DminLine=4 (64B), IminLine=4 (64B).
        let ctr: u64 = (4 << 16) | 4;

        // Standard 32-bit CCSIDR_EL1 (ID_AA64MMFR2_EL1.CCIDX == 0).
        let std_writes = plan_ccsidr_writes(&geom, clidr, 0, ctr);
        assert_eq!(std_writes.len(), 4);
        assert_eq!(std_writes[0].csselr, 0);
        assert_eq!(std_writes[1].csselr, 1);
        assert_eq!(std_writes[2].csselr, 2);
        assert_eq!(std_writes[3].csselr, 4);
        assert!(!std_writes[0].is_64bit);
        assert_eq!(decode_ccsidr_bytes(std_writes[0].value, false), (64, 4, 256, 64 * 1024));
        assert_eq!(decode_ccsidr_bytes(std_writes[1].value, false), (64, 4, 256, 64 * 1024));
        assert_eq!(decode_ccsidr_bytes(std_writes[2].value, false), (64, 8, 2048, 1024 * 1024));
        assert_eq!(
            decode_ccsidr_bytes(std_writes[3].value, false),
            (64, 12, 16384, 12 * 1024 * 1024)
        );

        // 64-bit FEAT_CCIDX CCSIDR_EL1 (ID_AA64MMFR2_EL1.CCIDX == 1 at bits [23:20]).
        let mmfr2_ccidx: u64 = 1 << 20;
        assert!(id_aa64mmfr2_has_ccidx(mmfr2_ccidx));
        let ccidx_writes = plan_ccsidr_writes(&geom, clidr, mmfr2_ccidx, ctr);
        assert_eq!(ccidx_writes.len(), 4);
        assert!(ccidx_writes[0].is_64bit);
        assert_eq!(decode_ccsidr_bytes(ccidx_writes[0].value, true), (64, 4, 256, 64 * 1024));
        assert_eq!(decode_ccsidr_bytes(ccidx_writes[2].value, true), (64, 8, 2048, 1024 * 1024));
        assert_eq!(
            decode_ccsidr_bytes(ccidx_writes[3].value, true),
            (64, 12, 16384, 12 * 1024 * 1024)
        );

        // CTR_EL0 minimum line size clamping preserves total cache size.
        let big_ctr: u64 = (5 << 16) | 5; // 128B min line
        let clamped = encode_ccsidr_el1(geom.l1d.unwrap(), false, ctr_el0_min_line_bytes(big_ctr, false))
            .expect("clamped 128B line encoding");
        assert_eq!(decode_ccsidr_bytes(clamped, false), (128, 4, 128, 64 * 1024));

        // 32-bit NumSets folding when sets > 32768 preserves exact total cache size.
        let wide_sets = CacheLevelGeometry {
            level: 3,
            kind: CacheKind::Unified,
            size_bytes: 16 * 1024 * 1024,
            line_size_bytes: 64,
            ways: 4,
            sets: 65536,
        };
        let folded = encode_ccsidr_el1(wide_sets, false, 64).expect("folded 32-bit encoding");
        assert_eq!(decode_ccsidr_bytes(folded, false), (64, 8, 32768, 16 * 1024 * 1024));

        // Linux KVM IDC=1 synthesized CLIDR_EL1 (0x2000021: Ctype1=1 I-only, Ctype2=4 Unified)
        // must still emit csselr=0 (L1D) alongside csselr=1 (L1I) and csselr=2 (L2U).
        let idc_writes = plan_ccsidr_writes(&geom, 0x200_0021, 0, ctr);
        let csselrs: Vec<u8> = idc_writes.iter().map(|w| w.csselr).collect();
        assert_eq!(csselrs, vec![0, 1, 2]);
    }

    #[test]
    fn probe_host_cache_geometry_falls_back_to_smbios_type7_when_sysfs_omits_sizes() {
        let dir = std::env::temp_dir().join(format!(
            "kido-vma2-cache-smbios-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sys/firmware/dmi/tables")).unwrap();
        for id in 0..12 {
            let p = dir.join(format!("sys/devices/system/cpu/cpu{id}"));
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("cpu_capacity"), "1024\n").unwrap();
        }
        // Sysfs cache entries with only level+type (no size/ways/line), mirroring ACPI kernels without PPTT Type 1.
        for (idx, lvl, kind) in [("index0", "1", "Data"), ("index1", "1", "Instruction"), ("index2", "2", "Unified")] {
            let p = dir.join(format!("sys/devices/system/cpu/cpu0/cache/{idx}"));
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("level"), format!("{lvl}\n")).unwrap();
            fs::write(p.join("type"), format!("{kind}\n")).unwrap();
        }

        let mut dmi = Vec::new();
        // L1I: 640 KiB aggregate across 12 cores, 4-way (code 0x05), type=Instruction (0x03)
        let mut t7_l1i = vec![0u8; 0x1b];
        t7_l1i[0] = 7;
        t7_l1i[1] = 0x1b;
        t7_l1i[0x05..0x07].copy_from_slice(&0x0080u16.to_le_bytes()); // enabled, L1
        t7_l1i[0x09..0x0b].copy_from_slice(&640u16.to_le_bytes());
        t7_l1i[0x11] = 0x03;
        t7_l1i[0x12] = 0x05;
        dmi.extend_from_slice(&t7_l1i);
        dmi.extend_from_slice(&[0, 0]);

        // L1D: 640 KiB aggregate across 12 cores, 4-way (0x05), type=Data (0x04)
        let mut t7_l1d = t7_l1i.clone();
        t7_l1d[0x11] = 0x04;
        dmi.extend_from_slice(&t7_l1d);
        dmi.extend_from_slice(&[0, 0]);

        // L2: 4 MiB (4096 KiB), 8-way (0x07), type=Unified (0x05)
        let mut t7_l2 = vec![0u8; 0x1b];
        t7_l2[0] = 7;
        t7_l2[1] = 0x1b;
        t7_l2[0x05..0x07].copy_from_slice(&0x0081u16.to_le_bytes()); // enabled, L2
        t7_l2[0x09..0x0b].copy_from_slice(&4096u16.to_le_bytes());
        t7_l2[0x11] = 0x05;
        t7_l2[0x12] = 0x07;
        dmi.extend_from_slice(&t7_l2);
        dmi.extend_from_slice(&[0, 0]);

        // L3: 12 MiB (12288 KiB), 12-way (0x09), type=Unified (0x05)
        let mut t7_l3 = vec![0u8; 0x1b];
        t7_l3[0] = 7;
        t7_l3[1] = 0x1b;
        t7_l3[0x05..0x07].copy_from_slice(&0x0082u16.to_le_bytes()); // enabled, L3
        t7_l3[0x09..0x0b].copy_from_slice(&12288u16.to_le_bytes());
        t7_l3[0x11] = 0x05;
        t7_l3[0x12] = 0x09;
        dmi.extend_from_slice(&t7_l3);
        dmi.extend_from_slice(&[0, 0]);

        dmi.extend_from_slice(&[127, 4, 0, 0, 0, 0]);
        fs::write(dir.join("sys/firmware/dmi/tables/DMI"), &dmi).unwrap();

        let geom = probe_host_cache_geometry_at(&dir);
        assert_eq!(geom.l1i.unwrap().size_bytes, 64 * 1024);
        assert_eq!(geom.l1i.unwrap().ways, 4);
        assert_eq!(geom.l1i.unwrap().sets, 256);
        assert_eq!(geom.l1d.unwrap().size_bytes, 64 * 1024);
        assert_eq!(geom.l2.unwrap().size_bytes, 4 * 1024 * 1024);
        assert_eq!(geom.l2.unwrap().ways, 8);
        assert_eq!(geom.l2.unwrap().sets, 8192);
        assert_eq!(geom.l3.unwrap().size_bytes, 12 * 1024 * 1024);
        assert_eq!(geom.l3.unwrap().ways, 12);
        assert_eq!(geom.l3.unwrap().sets, 16384);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_cache_geometry_rejects_mismatched_size_and_smbios_retries_nondividing_ways() {
        // Explicit size must agree with line * ways * sets when all three are provided.
        assert!(reconcile_cache_geometry(
            1,
            CacheKind::Data,
            Some(128 * 1024),
            Some(64),
            Some(4),
            Some(256),
        )
        .is_none());
        assert_eq!(
            reconcile_cache_geometry(
                1,
                CacheKind::Data,
                Some(64 * 1024),
                Some(64),
                Some(4),
                Some(256),
            )
            .unwrap()
            .size_bytes,
            64 * 1024
        );

        // 12-way SMBIOS L1 does not divide power-of-2 rounded 64 KiB / 64 B = 1024 lines;
        // fallback must still populate L1 rather than dropping it.
        let mut out = HostCacheGeometry::default();
        fill_cache_geometry_from_smbios(
            &[SmbiosCacheEntry {
                level: 1,
                kind: CacheKind::Data,
                size_bytes: 640 * 1024,
                ways: Some(12),
            }],
            12,
            &mut out,
        );
        let l1d = out.l1d.expect("12-way L1 fallback must populate L1D");
        assert_eq!(l1d.size_bytes, 64 * 1024);
        assert_eq!(
            u64::from(l1d.line_size_bytes) * u64::from(l1d.ways) * u64::from(l1d.sets),
            64 * 1024
        );
    }

    #[test]
    fn probe_pptt_cache_geometry_parses_chains_ancestors_and_rejects_malformed_offsets() {
        let mut pptt = vec![0u8; 36];
        pptt[0..4].copy_from_slice(b"PPTT");

        // Helper to push Type 1 cache node (24 bytes) and return its table offset.
        let push_cache = |buf: &mut Vec<u8>,
                          next_lvl: u32,
                          size: u32,
                          sets: u32,
                          assoc: u8,
                          attr: u8,
                          line: u16|
         -> u32 {
            let off = buf.len() as u32;
            let mut node = [0u8; 24];
            node[0] = 1; // Type 1: Cache
            node[1] = 24;
            let flags: u32 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 4) | (1 << 6);
            node[4..8].copy_from_slice(&flags.to_le_bytes());
            node[8..12].copy_from_slice(&next_lvl.to_le_bytes());
            node[12..16].copy_from_slice(&size.to_le_bytes());
            node[16..20].copy_from_slice(&sets.to_le_bytes());
            node[20] = assoc;
            node[21] = attr;
            node[22..24].copy_from_slice(&line.to_le_bytes());
            buf.extend_from_slice(&node);
            off
        };

        // Shared L3 attached to parent cluster node (attr bits [3:2] = 2 -> Unified).
        let l3_off = push_cache(&mut pptt, 0, 12 * 1024 * 1024, 16384, 12, 2 << 2, 64);
        // L2 chained from leaf L1D (Unified).
        let l2_off = push_cache(&mut pptt, 0, 512 * 1024, 1024, 8, 2 << 2, 64);
        // Leaf L1D (Data = 0) -> L2, and L1I (Instruction = 1).
        let l1d_off = push_cache(&mut pptt, l2_off, 64 * 1024, 256, 4, 0, 64);
        let l1i_off = push_cache(&mut pptt, 0, 64 * 1024, 256, 4, 1 << 2, 64);

        // Parent cluster Type 0 node with 1 shared L3 resource.
        let cluster_off = pptt.len() as u32;
        let mut cluster = vec![0u8; 24];
        cluster[0] = 0;
        cluster[1] = 24;
        cluster[16..20].copy_from_slice(&1u32.to_le_bytes());
        cluster[20..24].copy_from_slice(&l3_off.to_le_bytes());
        pptt.extend_from_slice(&cluster);

        // Leaf Type 0 node (flags bit 3 = Leaf, parent = cluster_off, 2 private resources: L1D, L1I).
        let mut leaf = vec![0u8; 28];
        leaf[0] = 0;
        leaf[1] = 28;
        leaf[4..8].copy_from_slice(&(1u32 << 3).to_le_bytes());
        leaf[8..12].copy_from_slice(&cluster_off.to_le_bytes());
        leaf[16..20].copy_from_slice(&2u32.to_le_bytes());
        leaf[20..24].copy_from_slice(&l1d_off.to_le_bytes());
        leaf[24..28].copy_from_slice(&l1i_off.to_le_bytes());
        pptt.extend_from_slice(&leaf);

        let mut geom = HostCacheGeometry::default();
        probe_pptt_cache_geometry(&pptt, &mut geom);
        assert_eq!(geom.l1d.unwrap().size_bytes, 64 * 1024);
        assert_eq!(geom.l1i.unwrap().size_bytes, 64 * 1024);
        assert_eq!(geom.l2.unwrap().size_bytes, 512 * 1024);
        assert_eq!(geom.l3.unwrap().size_bytes, 12 * 1024 * 1024);

        // Malformed PPTT: resource offset < 36 (inside ACPI header), huge nres, and cyclic next_lvl.
        let mut bad = vec![0u8; 36];
        bad[0..4].copy_from_slice(b"PPTT");
        // Cyclic cache node at offset 36 pointing to itself.
        let cyc_off = bad.len() as u32;
        let _ = push_cache(&mut bad, cyc_off, 64 * 1024, 256, 4, 0, 64);
        let mut bad_leaf = vec![0u8; 28];
        bad_leaf[0] = 0;
        bad_leaf[1] = 28;
        bad_leaf[4..8].copy_from_slice(&(1u32 << 3).to_le_bytes());
        bad_leaf[8..12].copy_from_slice(&12u32.to_le_bytes()); // parent inside header (< 36)
        bad_leaf[16..20].copy_from_slice(&2u32.to_le_bytes());
        bad_leaf[20..24].copy_from_slice(&4u32.to_le_bytes()); // cache offset inside header (< 36)
        bad_leaf[24..28].copy_from_slice(&cyc_off.to_le_bytes());
        bad.extend_from_slice(&bad_leaf);
        // Trailing node with overflowing nres.
        let mut ovf = vec![0u8; 20];
        ovf[0] = 0;
        ovf[1] = 20;
        ovf[4..8].copy_from_slice(&(1u32 << 3).to_le_bytes());
        ovf[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        bad.extend_from_slice(&ovf);

        let mut bad_geom = HostCacheGeometry::default();
        probe_pptt_cache_geometry(&bad, &mut bad_geom);
        assert_eq!(bad_geom.l1d.unwrap().size_bytes, 64 * 1024);
        assert!(bad_geom.l2.is_none());
        assert!(bad_geom.l3.is_none());
    }

    #[test]
    fn probe_chip_name_prefers_soc0_machine_over_numeric_soc_id() {
        let dir = std::env::temp_dir().join(format!(
            "kido-vmm-host-info-soc0-machine-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sys/devices/soc0")).unwrap();
        fs::write(dir.join("sys/devices/soc0/family"), "Snapdragon\n").unwrap();
        fs::write(dir.join("sys/devices/soc0/machine"), "QCS6490\n").unwrap();
        fs::write(dir.join("sys/devices/soc0/soc_id"), "498\n").unwrap();

        let info = probe_host_info_at(&dir, &Vma2HostOverrides::default());
        assert_eq!(info.chip_name, "Snapdragon QCS6490");

        // When machine already includes family prefix, avoid duplicating it.
        fs::write(dir.join("sys/devices/soc0/machine"), "Snapdragon QCS6490\n").unwrap();
        let info_prefixed = probe_host_info_at(&dir, &Vma2HostOverrides::default());
        assert_eq!(info_prefixed.chip_name, "Snapdragon QCS6490");

        // Fallback to soc_id when machine is absent.
        fs::remove_file(dir.join("sys/devices/soc0/machine")).unwrap();
        let info_fallback = probe_host_info_at(&dir, &Vma2HostOverrides::default());
        assert_eq!(info_fallback.chip_name, "Snapdragon 498");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_host_cache_geometry_prefers_pcore_sysfs_over_ecore_cpu0() {
        let dir = std::env::temp_dir().join(format!(
            "kido-vma2-cache-pcore-sysfs-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);

        // cpu0..3: efficiency cluster (32K L1, 64K L2); cpu4..7: performance cluster (64K L1, 256K L2).
        for id in 0..8usize {
            let is_perf = id >= 4;
            let cpu_dir = dir.join(format!("sys/devices/system/cpu/cpu{id}"));
            fs::create_dir_all(&cpu_dir).unwrap();
            fs::write(
                cpu_dir.join("cpu_capacity"),
                if is_perf { "1024\n" } else { "382\n" },
            )
            .unwrap();
            let (l1, l2) = if is_perf { ("64K", "256K") } else { ("32K", "64K") };
            for (idx, level, kind, sz) in [
                ("index0", "1", "Data", l1),
                ("index1", "1", "Instruction", l1),
                ("index2", "2", "Unified", l2),
            ] {
                let p = cpu_dir.join(format!("cache/{idx}"));
                fs::create_dir_all(&p).unwrap();
                fs::write(p.join("level"), format!("{level}\n")).unwrap();
                fs::write(p.join("type"), format!("{kind}\n")).unwrap();
                fs::write(p.join("size"), format!("{sz}\n")).unwrap();
                // Omit coherency_line_size to also verify 64B default reconciliation.
            }
        }

        let info = probe_host_info_at(&dir, &Vma2HostOverrides::default());
        assert_eq!(info.cache_geometry.l1d.unwrap().size_bytes, 64 * 1024);
        assert_eq!(info.cache_geometry.l1i.unwrap().size_bytes, 64 * 1024);
        assert_eq!(info.cache_geometry.l2.unwrap().size_bytes, 256 * 1024);
        assert_eq!(info.l2_cache_bytes, Some(256 * 1024));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_host_cache_geometry_parses_devicetree_phandle_chain_for_pcore() {
        let dir = std::env::temp_dir().join(format!(
            "kido-vma2-cache-dt-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);

        // Shared L3 phandle=0x30
        let l3 = dir.join("proc/device-tree/cpus/l3-cache");
        fs::create_dir_all(&l3).unwrap();
        fs::write(l3.join("phandle"), 0x30u32.to_be_bytes()).unwrap();
        fs::write(l3.join("cache-level"), 3u32.to_be_bytes()).unwrap();
        fs::write(l3.join("cache-unified"), b"").unwrap();
        fs::write(l3.join("cache-size"), (4u32 * 1024 * 1024).to_be_bytes()).unwrap();
        fs::write(l3.join("cache-line-size"), 64u32.to_be_bytes()).unwrap();
        fs::write(l3.join("cache-sets"), 4096u32.to_be_bytes()).unwrap();

        // E-core cpu@0 (capacity=382, 32K L1, 128K L2 phandle=0x12)
        let e_cpu = dir.join("proc/device-tree/cpus/cpu@0");
        let e_l2 = e_cpu.join("l2-cache");
        fs::create_dir_all(&e_l2).unwrap();
        fs::write(e_cpu.join("device_type"), b"cpu\0").unwrap();
        fs::write(e_cpu.join("capacity-dmips-mhz"), 382u32.to_be_bytes()).unwrap();
        fs::write(e_cpu.join("i-cache-size"), (32u32 * 1024).to_be_bytes()).unwrap();
        fs::write(e_cpu.join("d-cache-size"), (32u32 * 1024).to_be_bytes()).unwrap();
        fs::write(e_cpu.join("next-level-cache"), 0x12u32.to_be_bytes()).unwrap();
        fs::write(e_l2.join("phandle"), 0x12u32.to_be_bytes()).unwrap();
        fs::write(e_l2.join("cache-level"), 2u32.to_be_bytes()).unwrap();
        fs::write(e_l2.join("cache-unified"), b"").unwrap();
        fs::write(e_l2.join("cache-size"), (128u32 * 1024).to_be_bytes()).unwrap();
        fs::write(e_l2.join("next-level-cache"), 0x30u32.to_be_bytes()).unwrap();

        // P-core cpu@400 (capacity=1024, 64K L1, 512K L2 phandle=0x22 -> L3)
        let p_cpu = dir.join("proc/device-tree/cpus/cpu@400");
        let p_l2 = p_cpu.join("l2-cache");
        fs::create_dir_all(&p_l2).unwrap();
        fs::write(p_cpu.join("device_type"), b"cpu\0").unwrap();
        fs::write(p_cpu.join("capacity-dmips-mhz"), 1024u32.to_be_bytes()).unwrap();
        fs::write(p_cpu.join("i-cache-size"), (64u32 * 1024).to_be_bytes()).unwrap();
        fs::write(p_cpu.join("i-cache-line-size"), 64u32.to_be_bytes()).unwrap();
        fs::write(p_cpu.join("i-cache-sets"), 256u32.to_be_bytes()).unwrap();
        fs::write(p_cpu.join("d-cache-size"), (64u32 * 1024).to_be_bytes()).unwrap();
        fs::write(p_cpu.join("d-cache-line-size"), 64u32.to_be_bytes()).unwrap();
        fs::write(p_cpu.join("d-cache-sets"), 256u32.to_be_bytes()).unwrap();
        fs::write(p_cpu.join("next-level-cache"), 0x22u32.to_be_bytes()).unwrap();
        fs::write(p_l2.join("phandle"), 0x22u32.to_be_bytes()).unwrap();
        fs::write(p_l2.join("cache-level"), 2u32.to_be_bytes()).unwrap();
        fs::write(p_l2.join("cache-unified"), b"").unwrap();
        fs::write(p_l2.join("cache-size"), (512u32 * 1024).to_be_bytes()).unwrap();
        fs::write(p_l2.join("cache-line-size"), 64u32.to_be_bytes()).unwrap();
        fs::write(p_l2.join("cache-sets"), 1024u32.to_be_bytes()).unwrap();
        fs::write(p_l2.join("next-level-cache"), 0x30u32.to_be_bytes()).unwrap();

        let geom = probe_host_cache_geometry_at(&dir);
        assert_eq!(geom.l1i.unwrap().size_bytes, 64 * 1024);
        assert_eq!(geom.l1i.unwrap().ways, 4);
        assert_eq!(geom.l1d.unwrap().size_bytes, 64 * 1024);
        assert_eq!(geom.l2.unwrap().size_bytes, 512 * 1024);
        assert_eq!(geom.l2.unwrap().ways, 8);
        assert_eq!(geom.l3.unwrap().size_bytes, 4 * 1024 * 1024);
        assert_eq!(geom.l3.unwrap().ways, 16);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_host_cache_geometry_falls_back_to_pcore_midr_when_sysfs_and_dt_omit_sizes() {
        let dir = std::env::temp_dir().join(format!(
            "kido-vma2-cache-midr-fallback-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);

        // Mirrors a heterogeneous ARM64 DT host without root DMI access:
        // sysfs cache entries expose only level+type (including L3), no size files.
        for id in 0..8usize {
            let is_perf = id >= 4;
            let cpu_dir = dir.join(format!("sys/devices/system/cpu/cpu{id}"));
            fs::create_dir_all(cpu_dir.join("regs/identification")).unwrap();
            fs::write(
                cpu_dir.join("cpu_capacity"),
                if id == 7 {
                    "1024\n"
                } else if is_perf {
                    "889\n"
                } else {
                    "382\n"
                },
            )
            .unwrap();
            fs::write(
                cpu_dir.join("regs/identification/midr_el1"),
                if is_perf {
                    "0x00000000411fd411\n"
                } else {
                    "0x00000000412fd050\n"
                },
            )
            .unwrap();
            for (idx, level, kind) in [
                ("index0", "1", "Data"),
                ("index1", "1", "Instruction"),
                ("index2", "2", "Unified"),
                ("index3", "3", "Unified"),
            ] {
                let p = cpu_dir.join(format!("cache/{idx}"));
                fs::create_dir_all(&p).unwrap();
                fs::write(p.join("level"), format!("{level}\n")).unwrap();
                fs::write(p.join("type"), format!("{kind}\n")).unwrap();
            }
        }

        let geom = probe_host_cache_geometry_at(&dir);
        assert_eq!(geom.l1i.unwrap().size_bytes, 64 * 1024);
        assert_eq!(geom.l1d.unwrap().size_bytes, 64 * 1024);
        assert_eq!(geom.l2.unwrap().size_bytes, 256 * 1024);
        assert_eq!(geom.l3.unwrap().size_bytes, 2 * 1024 * 1024);

        // Verify /proc/cpuinfo fallback when regs/identification/midr_el1 is absent.
        for id in 0..8usize {
            let _ = fs::remove_file(
                dir.join(format!("sys/devices/system/cpu/cpu{id}/regs/identification/midr_el1")),
            );
        }
        fs::create_dir_all(dir.join("proc")).unwrap();
        let mut cpuinfo = String::new();
        for id in 0..8usize {
            let part = if id >= 4 { "0xd41" } else { "0xd05" };
            cpuinfo.push_str(&format!(
                "processor\t: {id}\nCPU implementer\t: 0x41\nCPU part\t: {part}\n\n"
            ));
        }
        fs::write(dir.join("proc/cpuinfo"), cpuinfo).unwrap();

        let geom_cpuinfo = probe_host_cache_geometry_at(&dir);
        assert_eq!(geom_cpuinfo.l1i.unwrap().size_bytes, 64 * 1024);
        assert_eq!(geom_cpuinfo.l1d.unwrap().size_bytes, 64 * 1024);
        assert_eq!(geom_cpuinfo.l2.unwrap().size_bytes, 256 * 1024);
        assert_eq!(geom_cpuinfo.l3.unwrap().size_bytes, 2 * 1024 * 1024);

        // Verify generic fallback for unknown MIDR with 128B CTR_EL0 line size and partial preservation.
        let mut partial = HostCacheGeometry {
            l2: Some(CacheLevelGeometry {
                level: 2,
                kind: CacheKind::Unified,
                size_bytes: 1024 * 1024,
                line_size_bytes: 64,
                ways: 8,
                sets: 2048,
            }),
            ..HostCacheGeometry::default()
        };
        let ctr_128: u64 = (5 << 16) | 5;
        assert!(fill_missing_cache_geometry_from_midr(&mut partial, None, ctr_128, false));
        assert_eq!(partial.l1i.unwrap().line_size_bytes, 128);
        assert_eq!(partial.l1i.unwrap().size_bytes, 64 * 1024);
        assert_eq!(partial.l1d.unwrap().line_size_bytes, 128);
        assert_eq!(partial.l1d.unwrap().size_bytes, 64 * 1024);
        // Existing L2 must not be overwritten.
        assert_eq!(partial.l2.unwrap().size_bytes, 1024 * 1024);
        assert!(partial.l3.is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_pptt_prefers_larger_pcore_leaf_over_earlier_ecore_leaf() {
        let mut pptt = vec![0u8; 36];
        pptt[0..4].copy_from_slice(b"PPTT");
        let push_cache = |buf: &mut Vec<u8>,
                          next_lvl: u32,
                          size: u32,
                          sets: u32,
                          assoc: u8,
                          attr: u8,
                          line: u16|
         -> u32 {
            let off = buf.len() as u32;
            let mut node = [0u8; 24];
            node[0] = 1;
            node[1] = 24;
            let flags: u32 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 4) | (1 << 6);
            node[4..8].copy_from_slice(&flags.to_le_bytes());
            node[8..12].copy_from_slice(&next_lvl.to_le_bytes());
            node[12..16].copy_from_slice(&size.to_le_bytes());
            node[16..20].copy_from_slice(&sets.to_le_bytes());
            node[20] = assoc;
            node[21] = attr;
            node[22..24].copy_from_slice(&line.to_le_bytes());
            buf.extend_from_slice(&node);
            off
        };

        let e_l2 = push_cache(&mut pptt, 0, 128 * 1024, 512, 4, 2 << 2, 64);
        let e_l1d = push_cache(&mut pptt, e_l2, 32 * 1024, 128, 4, 0, 64);
        let p_l2 = push_cache(&mut pptt, 0, 512 * 1024, 1024, 8, 2 << 2, 64);
        let p_l1d = push_cache(&mut pptt, p_l2, 64 * 1024, 256, 4, 0, 64);
        let p_l1i = push_cache(&mut pptt, 0, 64 * 1024, 256, 4, 1 << 2, 64);

        // E-core leaf appears first in PPTT.
        let mut e_leaf = vec![0u8; 24];
        e_leaf[0] = 0;
        e_leaf[1] = 24;
        e_leaf[4..8].copy_from_slice(&(1u32 << 3).to_le_bytes());
        e_leaf[16..20].copy_from_slice(&1u32.to_le_bytes());
        e_leaf[20..24].copy_from_slice(&e_l1d.to_le_bytes());
        pptt.extend_from_slice(&e_leaf);

        // P-core leaf appears second.
        let mut p_leaf = vec![0u8; 28];
        p_leaf[0] = 0;
        p_leaf[1] = 28;
        p_leaf[4..8].copy_from_slice(&(1u32 << 3).to_le_bytes());
        p_leaf[16..20].copy_from_slice(&2u32.to_le_bytes());
        p_leaf[20..24].copy_from_slice(&p_l1d.to_le_bytes());
        p_leaf[24..28].copy_from_slice(&p_l1i.to_le_bytes());
        pptt.extend_from_slice(&p_leaf);

        let mut geom = HostCacheGeometry::default();
        probe_pptt_cache_geometry(&pptt, &mut geom);
        assert_eq!(geom.l1d.unwrap().size_bytes, 64 * 1024);
        assert_eq!(geom.l1i.unwrap().size_bytes, 64 * 1024);
        assert_eq!(geom.l2.unwrap().size_bytes, 512 * 1024);
    }
}
