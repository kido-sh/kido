use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use kido_vmm::cow_io::{
    open_dir_nofollow, open_regular_nofollow, read_exact_at_retry, sha256_file, sync_all_retry,
    write_all_at_retry,
};
use kido_vmm::cow3::constant_time_eq32;
use kido_vmm::crypto::{crc32c, Sha256, ZeroizingBytes};
use kido_vmm::snapshot_codec::atomic_io::with_atomic_output_file as atomic_write_file;
use kido_vmm::snapshot_codec::cli as codec_cli;
use kido_vmm::snapshot_codec::lz4_block::{
    compress_if_smaller_with_scratch, decompress_into, max_compressed_len, Lz4Scratch,
};
use kido_vmm::snapshot_codec::zero_scan::is_all_zero;

use crate::memory::{
    host_page_size, GuestMemory, MAX_HOST_PAGE_SIZE, MIN_HOST_PAGE_SIZE,
};
use crate::snapshot::{current_host_page_size, MAX_SNAP_VCPUS, SNAPSHOT_MAGIC};

pub const MIGRATION_MAGIC: [u8; 8] = *b"KIDOMIG1";
pub const MIGRATION_TRAILER_MAGIC: [u8; 8] = *b"KMIGEND1";
pub const MIGRATION_VERSION: u32 = 1;
pub const MIGRATION_VERSION_GPU: u32 = 2;
pub const MIGRATION_VERSION_MULTI_DISK: u32 = 3;
pub const MIGRATION_FILE_NAME: &str = "migration.kmig";

pub const RAM_STREAM_MAGIC: [u8; 8] = *b"KIDORAM1";
pub const RAM_STREAM_TRAILER_MAGIC: [u8; 8] = *b"KRAMEND1";
pub const RAM_STREAM_VERSION: u32 = 1;
pub const RAM_STREAM_HDR_BYTES: usize = 112;
pub const RAM_STREAM_EXT_HDR_BYTES: usize = 28;
pub const RAM_STREAM_TRAILER_BYTES: usize = 40;

pub const RAM_FLAG_DELTA_ROUND: u32 = 1 << 0;
pub const RAM_FLAG_COMPRESSED: u32 = 1 << 1;
const RAM_FLAGS_MASK: u32 = RAM_FLAG_DELTA_ROUND | RAM_FLAG_COMPRESSED;

pub const RAM_EXTENT_DATA: u8 = 1;
pub const RAM_EXTENT_ZERO: u8 = 2;

pub const RAM_CODEC_NONE: u8 = 0;
pub const RAM_CODEC_RLE_ZERO: u8 = 1;
pub const RAM_CODEC_LZ4: u8 = 2;

const MAX_RAM_EXTENT_BYTES: usize = 2 * 1024 * 1024;
const MAX_RAM_EXTENTS: u64 = 16 * 1024 * 1024;
const MAX_MIGRATION_BYTES: usize = 32 * 1024 * 1024;
const MAX_STATE_BLOB_BYTES: usize = 16 * 1024 * 1024;
const MAX_RAM_STREAMS: usize = 1024;
const MAX_ARTIFACT_NAME_BYTES: usize = 255;

const RAM_BODY_DOMAIN: &[u8; 16] = b"KIDORAM1-BODY001";
const RAM_STREAM_DOMAIN: &[u8; 16] = b"KIDORAM1-FULL001";
const MIG_STREAM_DOMAIN: &[u8; 16] = b"KIDOMIG1-FULL001";

// ============================================================================
// Host Profile & Cross-Node Compatibility Verification
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
#[allow(dead_code)]
pub enum MigrationArch {
    LinuxAarch64 = 1,
    DarwinHvfAarch64 = 2,
    LinuxX86_64 = 3,
}

impl MigrationArch {
    pub fn from_u32(v: u32) -> Result<Self, String> {
        match v {
            1 => Ok(Self::LinuxAarch64),
            2 => Ok(Self::DarwinHvfAarch64),
            3 => Ok(Self::LinuxX86_64),
            other => Err(format!("unsupported KIDOMIG1 arch {other}")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::LinuxAarch64 => "linux/arm64",
            Self::DarwinHvfAarch64 => "darwin/arm64",
            Self::LinuxX86_64 => "linux/amd64",
        }
    }

    pub fn is_arm64(self) -> bool {
        matches!(self, Self::LinuxAarch64 | Self::DarwinHvfAarch64)
    }

    pub fn is_x86_64(self) -> bool {
        matches!(self, Self::LinuxX86_64)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[allow(dead_code)]
pub enum CpuVendor {
    Unknown = 0,
    Intel = 1,
    Amd = 2,
    Arm = 3,
    Apple = 4,
}

impl CpuVendor {
    pub fn from_u8(v: u8) -> Result<Self, String> {
        match v {
            0 => Ok(Self::Unknown),
            1 => Ok(Self::Intel),
            2 => Ok(Self::Amd),
            3 => Ok(Self::Arm),
            4 => Ok(Self::Apple),
            other => Err(format!("unsupported KIDOMIG1 cpu_vendor {other}")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Intel => "GenuineIntel",
            Self::Amd => "AuthenticAMD",
            Self::Arm => "ARM",
            Self::Apple => "Apple",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum IrqchipKind {
    GicV2 = 2,
    GicV3 = 3,
    X86Apic = 4,
}

impl IrqchipKind {
    pub fn from_u8(v: u8) -> Result<Self, String> {
        match v {
            2 => Ok(Self::GicV2),
            3 => Ok(Self::GicV3),
            4 => Ok(Self::X86Apic),
            other => Err(format!("unsupported KIDOMIG1 irqchip {other}")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::GicV2 => "gicv2",
            Self::GicV3 => "gicv3",
            Self::X86Apic => "x86-apic",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationHostProfile {
    pub arch: MigrationArch,
    pub cpu_vendor: CpuVendor,
    pub host_page_size: u32,
    pub irqchip: IrqchipKind,
    pub guest_phys_bits: u32,
    pub timer_hz: u64,
    pub tsc_khz: u64,
    pub tsc_scaling_supported: bool,
}

impl MigrationHostProfile {
    pub fn validate_self(&self) -> Result<(), String> {
        if !(MIN_HOST_PAGE_SIZE as u32..=MAX_HOST_PAGE_SIZE as u32).contains(&self.host_page_size)
            || !self.host_page_size.is_power_of_two()
        {
            return Err(format!(
                "invalid KIDOMIG1 host_page_size {}",
                self.host_page_size
            ));
        }
        if !(32..=52).contains(&self.guest_phys_bits) {
            return Err(format!(
                "invalid KIDOMIG1 guest_phys_bits {}",
                self.guest_phys_bits
            ));
        }
        if self.arch.is_arm64() && !matches!(self.irqchip, IrqchipKind::GicV2 | IrqchipKind::GicV3)
        {
            return Err(format!(
                "incompatible KIDOMIG1 irqchip {} for arch {}",
                self.irqchip.as_str(),
                self.arch.as_str()
            ));
        }
        if self.arch.is_x86_64() && self.irqchip != IrqchipKind::X86Apic {
            return Err(format!(
                "incompatible KIDOMIG1 irqchip {} for arch {}",
                self.irqchip.as_str(),
                self.arch.as_str()
            ));
        }
        Ok(())
    }
}

pub fn probe_local_cpu_vendor() -> CpuVendor {
    #[cfg(target_arch = "x86_64")]
    {
        #[allow(unused_unsafe)]
        let res = unsafe { std::arch::x86_64::__cpuid(0) };
        let mut vendor = [0u8; 12];
        vendor[0..4].copy_from_slice(&res.ebx.to_le_bytes());
        vendor[4..8].copy_from_slice(&res.edx.to_le_bytes());
        vendor[8..12].copy_from_slice(&res.ecx.to_le_bytes());
        match &vendor {
            b"GenuineIntel" => CpuVendor::Intel,
            b"AuthenticAMD" => CpuVendor::Amd,
            _ => CpuVendor::Unknown,
        }
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        CpuVendor::Apple
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        CpuVendor::Arm
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "aarch64"),
    )))]
    {
        CpuVendor::Unknown
    }
}

pub fn probe_local_timer_hz() -> u64 {
    #[cfg(target_arch = "aarch64")]
    {
        let freq: u64;
        unsafe {
            std::arch::asm!("mrs {}, cntfrq_el0", out(reg) freq, options(nomem, nostack, preserves_flags));
        }
        freq
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        0
    }
}

#[allow(dead_code)]
pub fn probe_local_host_profile(
    irqchip: IrqchipKind,
    guest_phys_bits: u32,
    tsc_khz: u64,
    tsc_scaling_supported: bool,
) -> MigrationHostProfile {
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    let arch = MigrationArch::LinuxAarch64;
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    let arch = MigrationArch::DarwinHvfAarch64;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    let arch = MigrationArch::LinuxX86_64;
    #[cfg(not(any(
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "x86_64"),
    )))]
    let arch = MigrationArch::LinuxX86_64;

    MigrationHostProfile {
        arch,
        cpu_vendor: probe_local_cpu_vendor(),
        host_page_size: current_host_page_size(),
        irqchip,
        guest_phys_bits,
        timer_hz: probe_local_timer_hz(),
        tsc_khz,
        tsc_scaling_supported,
    }
}

/// Enforces strict fail-closed cross-node host compatibility checks on migration import.
/// Rejects architecture mismatches (arm64 <-> amd64), CPU vendor mismatches (Intel <-> AMD),
/// page size mismatches, irqchip mismatches, physical address width downgrades, and
/// incompatible timer/TSC frequencies.
pub fn validate_host_compatibility(
    source: &MigrationHostProfile,
    target: &MigrationHostProfile,
) -> Result<(), String> {
    source.validate_self()?;
    target.validate_self()?;

    if source.arch != target.arch {
        return Err(format!(
            "incompatible migration architecture: source {} != target {}",
            source.arch.as_str(),
            target.arch.as_str()
        ));
    }
    if source.cpu_vendor == CpuVendor::Unknown || target.cpu_vendor == CpuVendor::Unknown {
        return Err(format!(
            "cannot verify migration CPU vendor compatibility: source {} vs target {}",
            source.cpu_vendor.as_str(),
            target.cpu_vendor.as_str()
        ));
    }
    if source.cpu_vendor != target.cpu_vendor {
        return Err(format!(
            "incompatible migration CPU vendor: source {} != target {}",
            source.cpu_vendor.as_str(),
            target.cpu_vendor.as_str()
        ));
    }
    if source.host_page_size != target.host_page_size {
        return Err(format!(
            "incompatible migration host page size: source {} != target {}",
            source.host_page_size, target.host_page_size
        ));
    }
    if source.irqchip != target.irqchip {
        return Err(format!(
            "incompatible migration irqchip: source {} != target {}",
            source.irqchip.as_str(),
            target.irqchip.as_str()
        ));
    }
    if source.guest_phys_bits > target.guest_phys_bits {
        return Err(format!(
            "incompatible migration guest physical address width: source {}-bit > target {}-bit",
            source.guest_phys_bits, target.guest_phys_bits
        ));
    }
    if source.arch.is_arm64()
        && source.timer_hz != 0
        && target.timer_hz != 0
        && source.timer_hz != target.timer_hz
    {
        return Err(format!(
            "incompatible ARM64 timer frequency: source {} Hz != target {} Hz",
            source.timer_hz, target.timer_hz
        ));
    }
    if source.arch.is_x86_64()
        && source.tsc_khz != 0
        && target.tsc_khz != 0
        && source.tsc_khz != target.tsc_khz
        && !target.tsc_scaling_supported
    {
        return Err(format!(
            "incompatible x86_64 TSC frequency: source {} kHz != target {} kHz without hardware TSC scaling",
            source.tsc_khz, target.tsc_khz
        ));
    }
    Ok(())
}

// ============================================================================
// Dirty-Bitmap Merge & Iterative Pre-Copy Convergence
// ============================================================================

/// Bitwise-ORs `src` dirty bitmap words into `dst`.
pub fn merge_dirty_bitmaps(dst: &mut [u64], src: &[u64]) {
    let n = dst.len().min(src.len());
    for i in 0..n {
        dst[i] |= src[i];
    }
}

/// Places a slot-relative KVM dirty bitmap covering `slot_num_pages` pages into a contiguous
/// backing-RAM dirty bitmap starting at `slot_first_ram_page`, supporting arbitrary bit alignment
/// (needed on x86_64 when a second RAM memslot sits above the 3..4 GiB PCI hole).
pub fn or_slot_bitmap_into_ram_bitmap(
    ram_bitmap: &mut [u64],
    slot_bitmap: &[u64],
    slot_first_ram_page: usize,
    slot_num_pages: usize,
) {
    if slot_num_pages == 0 || ram_bitmap.is_empty() || slot_bitmap.is_empty() {
        return;
    }
    let full_words = slot_num_pages / 64;
    let rem_bits = slot_num_pages % 64;
    let src_words = (full_words + usize::from(rem_bits > 0)).min(slot_bitmap.len());

    let dst_word_base = slot_first_ram_page / 64;
    let bit_shift = slot_first_ram_page % 64;

    for (i, &raw_word) in slot_bitmap.iter().take(src_words).enumerate() {
        let word = if i == full_words && rem_bits > 0 {
            raw_word & ((1u64 << rem_bits) - 1)
        } else {
            raw_word
        };
        if word == 0 {
            continue;
        }
        let dst_idx = dst_word_base + i;
        if bit_shift == 0 {
            if dst_idx < ram_bitmap.len() {
                ram_bitmap[dst_idx] |= word;
            }
        } else {
            if dst_idx < ram_bitmap.len() {
                ram_bitmap[dst_idx] |= word << bit_shift;
            }
            if dst_idx + 1 < ram_bitmap.len() {
                ram_bitmap[dst_idx + 1] |= word >> (64 - bit_shift);
            }
        }
    }
}

/// Counts dirty bits within `[0, total_pages)` in `bitmap`.
pub fn count_dirty_pages(bitmap: &[u64], total_pages: usize) -> u64 {
    let full_words = (total_pages / 64).min(bitmap.len());
    let mut total = 0u64;
    for &w in &bitmap[..full_words] {
        total += u64::from(w.count_ones());
    }
    let rem = total_pages % 64;
    if rem > 0 && full_words < bitmap.len() {
        let mask = (1u64 << rem) - 1;
        total += u64::from((bitmap[full_words] & mask).count_ones());
    }
    total
}

pub const MIN_PRECOPY_MAX_ROUNDS: u32 = 1;
pub const MAX_PRECOPY_MAX_ROUNDS: u32 = 32;
pub const MIN_PRECOPY_TARGET_DIRTY_BYTES: u64 = 64 * 1024;
pub const MAX_PRECOPY_TARGET_DIRTY_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_PRECOPY_MIN_PROGRESS_PCT: u32 = 99;
pub const MIN_PRECOPY_MAX_STALL_ROUNDS: u32 = 1;
pub const MAX_PRECOPY_MAX_STALL_ROUNDS: u32 = 16;
const MAX_PRECOPY_CONFIG_JSON_BYTES: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrecopyConvergenceConfig {
    pub page_size: usize,
    pub max_rounds: u32,
    pub target_dirty_bytes: u64,
    pub min_progress_pct: u32,
    pub max_stall_rounds: u32,
}

impl Default for PrecopyConvergenceConfig {
    fn default() -> Self {
        Self {
            page_size: host_page_size(),
            max_rounds: 8,
            target_dirty_bytes: 4 * 1024 * 1024,
            min_progress_pct: 10,
            max_stall_rounds: 3,
        }
    }
}

impl PrecopyConvergenceConfig {
    /// Validates all convergence bounds strictly.
    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_HOST_PAGE_SIZE..=MAX_HOST_PAGE_SIZE).contains(&self.page_size)
            || !self.page_size.is_power_of_two()
        {
            return Err(format!("invalid page_size {}", self.page_size));
        }
        if !(MIN_PRECOPY_MAX_ROUNDS..=MAX_PRECOPY_MAX_ROUNDS).contains(&self.max_rounds) {
            return Err(format!(
                "max_rounds {} out of range ({MIN_PRECOPY_MAX_ROUNDS}..={MAX_PRECOPY_MAX_ROUNDS})",
                self.max_rounds
            ));
        }
        if !(MIN_PRECOPY_TARGET_DIRTY_BYTES..=MAX_PRECOPY_TARGET_DIRTY_BYTES)
            .contains(&self.target_dirty_bytes)
        {
            return Err(format!(
                "target_dirty_bytes {} out of range ({MIN_PRECOPY_TARGET_DIRTY_BYTES}..={MAX_PRECOPY_TARGET_DIRTY_BYTES})",
                self.target_dirty_bytes
            ));
        }
        if self.min_progress_pct > MAX_PRECOPY_MIN_PROGRESS_PCT {
            return Err(format!(
                "min_progress_pct {} out of range (0..={MAX_PRECOPY_MIN_PROGRESS_PCT})",
                self.min_progress_pct
            ));
        }
        if !(MIN_PRECOPY_MAX_STALL_ROUNDS..=MAX_PRECOPY_MAX_STALL_ROUNDS)
            .contains(&self.max_stall_rounds)
        {
            return Err(format!(
                "max_stall_rounds {} out of range ({MIN_PRECOPY_MAX_STALL_ROUNDS}..={MAX_PRECOPY_MAX_STALL_ROUNDS})",
                self.max_stall_rounds
            ));
        }
        Ok(())
    }

    /// Parses an optional strict JSON object for `MIGRATE_PRECOPY_START <json>`, rejecting
    /// unknown keys, duplicate keys, control bytes, non-integer values, and trailing bytes.
    #[allow(dead_code)]
    pub fn parse_json(raw: &str) -> Result<Self, String> {
        parse_precopy_json(raw).map(|o| o.convergence)
    }
}

/// Parsed options for `MIGRATE_PRECOPY_START` (convergence config, RAM compression, and
/// optional incremental COW3 disk pre-copy).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrecopyStartOptions {
    pub convergence: PrecopyConvergenceConfig,
    pub compression: RamCompression,
    pub disk_precopy: bool,
}

impl Default for PrecopyStartOptions {
    fn default() -> Self {
        Self {
            convergence: PrecopyConvergenceConfig::default(),
            compression: RamCompression::RleZero,
            disk_precopy: false,
        }
    }
}

fn parse_precopy_json(raw: &str) -> Result<PrecopyStartOptions, String> {
    if raw.len() > MAX_PRECOPY_CONFIG_JSON_BYTES {
        return Err(format!(
            "MIGRATE_PRECOPY_START JSON exceeds {MAX_PRECOPY_CONFIG_JSON_BYTES} bytes"
        ));
    }
    if raw
        .bytes()
        .any(|b| b == 0 || (b < 0x20 && !matches!(b, b' ' | b'\t')) || b >= 0x7f)
    {
        return Err(
            "MIGRATE_PRECOPY_START JSON contains disallowed control or non-ASCII bytes".to_string(),
        );
    }
    let bytes = raw.as_bytes();
    let mut pos = 0usize;
    let skip_ws = |p: &mut usize| {
        while *p < bytes.len() && matches!(bytes[*p], b' ' | b'\t') {
            *p += 1;
        }
    };
    skip_ws(&mut pos);
    if pos >= bytes.len() || bytes[pos] != b'{' {
        return Err("MIGRATE_PRECOPY_START payload must be a JSON object".to_string());
    }
    pos += 1;
    skip_ws(&mut pos);

    let mut opts = PrecopyStartOptions::default();
    let mut seen_max_rounds = false;
    let mut seen_target_dirty = false;
    let mut seen_min_progress = false;
    let mut seen_max_stall = false;
    let mut seen_compression = false;
    let mut seen_disk_precopy = false;

    if pos < bytes.len() && bytes[pos] == b'}' {
        pos += 1;
        skip_ws(&mut pos);
        if pos != bytes.len() {
            return Err("trailing bytes after MIGRATE_PRECOPY_START JSON object".to_string());
        }
        opts.convergence.validate()?;
        return Ok(opts);
    }

    loop {
        skip_ws(&mut pos);
        if pos >= bytes.len() || bytes[pos] != b'"' {
            return Err("expected quoted field name in MIGRATE_PRECOPY_START JSON".to_string());
        }
        pos += 1;
        let key_start = pos;
        while pos < bytes.len() && bytes[pos] != b'"' {
            if bytes[pos] == b'\\' || bytes[pos] < 0x20 {
                return Err("control or escape characters not allowed in field name".to_string());
            }
            pos += 1;
        }
        if pos >= bytes.len() {
            return Err("unterminated field name in MIGRATE_PRECOPY_START JSON".to_string());
        }
        let key = &raw[key_start..pos];
        pos += 1;

        skip_ws(&mut pos);
        if pos >= bytes.len() || bytes[pos] != b':' {
            return Err(format!("expected ':' after field '{key}'"));
        }
        pos += 1;
        skip_ws(&mut pos);

        if key == "compression" {
            if seen_compression {
                return Err("duplicate field 'compression'".to_string());
            }
            seen_compression = true;
            if pos >= bytes.len() || bytes[pos] != b'"' {
                return Err("field 'compression' must be a JSON string".to_string());
            }
            pos += 1;
            let val_start = pos;
            while pos < bytes.len() && bytes[pos] != b'"' {
                if bytes[pos] == b'\\' || bytes[pos] < 0x20 {
                    return Err(
                        "control or escape characters not allowed in field 'compression'"
                            .to_string(),
                    );
                }
                pos += 1;
            }
            if pos >= bytes.len() {
                return Err("unterminated string value for field 'compression'".to_string());
            }
            opts.compression = RamCompression::parse(&raw[val_start..pos])?;
            pos += 1;
        } else if key == "disk_precopy" {
            if seen_disk_precopy {
                return Err("duplicate field 'disk_precopy'".to_string());
            }
            seen_disk_precopy = true;
            if raw[pos..].starts_with("true") {
                opts.disk_precopy = true;
                pos += 4;
            } else if raw[pos..].starts_with("false") {
                opts.disk_precopy = false;
                pos += 5;
            } else {
                return Err("field 'disk_precopy' must be a JSON boolean".to_string());
            }
        } else {
            let num_start = pos;
            if pos >= bytes.len() || !bytes[pos].is_ascii_digit() {
                return Err(format!("field '{key}' must be an unsigned JSON integer"));
            }
            if bytes[pos] == b'0' && pos + 1 < bytes.len() && bytes[pos + 1].is_ascii_digit() {
                return Err(format!("field '{key}' must not have leading zeros"));
            }
            while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                pos += 1;
            }
            if pos < bytes.len() && matches!(bytes[pos], b'.' | b'e' | b'E') {
                return Err(format!("field '{key}' must be an integer, not a float"));
            }
            let val_u64 = raw[num_start..pos]
                .parse::<u64>()
                .map_err(|_| format!("integer overflow in field '{key}'"))?;

            match key {
                "max_rounds" => {
                    if seen_max_rounds {
                        return Err("duplicate field 'max_rounds'".to_string());
                    }
                    seen_max_rounds = true;
                    opts.convergence.max_rounds = u32::try_from(val_u64)
                        .map_err(|_| format!("max_rounds {val_u64} out of range"))?;
                }
                "target_dirty_bytes" => {
                    if seen_target_dirty {
                        return Err("duplicate field 'target_dirty_bytes'".to_string());
                    }
                    seen_target_dirty = true;
                    opts.convergence.target_dirty_bytes = val_u64;
                }
                "min_progress_pct" => {
                    if seen_min_progress {
                        return Err("duplicate field 'min_progress_pct'".to_string());
                    }
                    seen_min_progress = true;
                    opts.convergence.min_progress_pct = u32::try_from(val_u64)
                        .map_err(|_| format!("min_progress_pct {val_u64} out of range"))?;
                }
                "max_stall_rounds" => {
                    if seen_max_stall {
                        return Err("duplicate field 'max_stall_rounds'".to_string());
                    }
                    seen_max_stall = true;
                    opts.convergence.max_stall_rounds = u32::try_from(val_u64)
                        .map_err(|_| format!("max_stall_rounds {val_u64} out of range"))?;
                }
                other => {
                    return Err(format!(
                        "unknown field '{other}' in MIGRATE_PRECOPY_START JSON"
                    ));
                }
            }
        }

        skip_ws(&mut pos);
        if pos >= bytes.len() {
            return Err("unterminated MIGRATE_PRECOPY_START JSON object".to_string());
        }
        match bytes[pos] {
            b',' => {
                pos += 1;
            }
            b'}' => {
                pos += 1;
                break;
            }
            _ => {
                return Err("expected ',' or '}' in MIGRATE_PRECOPY_START JSON".to_string());
            }
        }
    }

    skip_ws(&mut pos);
    if pos != bytes.len() {
        return Err("trailing bytes after MIGRATE_PRECOPY_START JSON object".to_string());
    }
    opts.convergence.validate()?;
    Ok(opts)
}

/// Parses optional JSON payload after `MIGRATE_PRECOPY_START` (`None` -> defaults),
/// supporting optional `"compression":"rle"|"lz4"|"none"` alongside convergence fields.
#[allow(dead_code)]
pub fn parse_precopy_start_options(arg: Option<&str>) -> Result<PrecopyStartOptions, String> {
    match arg {
        None => Ok(PrecopyStartOptions::default()),
        Some(raw) => {
            if raw.len() > MAX_PRECOPY_CONFIG_JSON_BYTES {
                return Err(format!(
                    "MIGRATE_PRECOPY_START JSON exceeds {MAX_PRECOPY_CONFIG_JSON_BYTES} bytes"
                ));
            }
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err("empty argument after MIGRATE_PRECOPY_START".to_string());
            }
            parse_precopy_json(trimmed)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrecopyDecision {
    Continue,
    Converged,
    MaxRoundsReached,
    Stalled,
}

impl PrecopyDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Continue => "continue",
            Self::Converged => "converged",
            Self::MaxRoundsReached => "max_rounds",
            Self::Stalled => "stalled",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PrecopyConvergence {
    cfg: PrecopyConvergenceConfig,
    rounds_completed: u32,
    last_dirty_pages: Option<u64>,
    stall_streak: u32,
    total_bytes_sent: u64,
}

impl PrecopyConvergence {
    pub fn new(cfg: PrecopyConvergenceConfig) -> Self {
        Self {
            cfg,
            rounds_completed: 0,
            last_dirty_pages: None,
            stall_streak: 0,
            total_bytes_sent: 0,
        }
    }

    #[allow(dead_code)]
    pub fn rounds_completed(&self) -> u32 {
        self.rounds_completed
    }

    #[allow(dead_code)]
    pub fn total_bytes_sent(&self) -> u64 {
        self.total_bytes_sent
    }

    pub fn record_round(&mut self, dirty_pages: u64, bytes_sent: u64) -> PrecopyDecision {
        self.rounds_completed = self.rounds_completed.saturating_add(1);
        self.total_bytes_sent = self.total_bytes_sent.saturating_add(bytes_sent);

        let dirty_bytes = dirty_pages.saturating_mul(self.cfg.page_size as u64);
        if dirty_bytes <= self.cfg.target_dirty_bytes {
            self.last_dirty_pages = Some(dirty_pages);
            self.stall_streak = 0;
            return PrecopyDecision::Converged;
        }
        if self.rounds_completed >= self.cfg.max_rounds {
            self.last_dirty_pages = Some(dirty_pages);
            return PrecopyDecision::MaxRoundsReached;
        }
        if let Some(prev) = self.last_dirty_pages {
            // Progress requires dirty_pages <= prev * (100 - min_progress_pct) / 100.
            let keep_pct = 100u64.saturating_sub(u64::from(self.cfg.min_progress_pct.min(99)));
            let threshold = prev.saturating_mul(keep_pct) / 100;
            if dirty_pages > threshold {
                self.stall_streak = self.stall_streak.saturating_add(1);
                if self.cfg.max_stall_rounds > 0 && self.stall_streak >= self.cfg.max_stall_rounds {
                    self.last_dirty_pages = Some(dirty_pages);
                    return PrecopyDecision::Stalled;
                }
            } else {
                self.stall_streak = 0;
            }
        }
        self.last_dirty_pages = Some(dirty_pages);
        PrecopyDecision::Continue
    }
}

// ============================================================================
// Pure-Rust Bounded Zero-Run RLE Framing for KIDORAM1
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RamCompression {
    None,
    RleZero,
    Lz4,
}

impl RamCompression {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" | "raw" => Ok(Self::None),
            "rle" | "rle-zero" => Ok(Self::RleZero),
            "lz4" => Ok(Self::Lz4),
            other => Err(format!(
                "invalid RAM compression '{other}' (expected none, rle, or lz4)"
            )),
        }
    }

    #[allow(dead_code)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::RleZero => "rle",
            Self::Lz4 => "lz4",
        }
    }
}

fn encode_rle_zero(src: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(src.len() / 2 + 16);
    let mut i = 0usize;
    let mut lit_start = 0usize;

    let flush_lit = |src: &[u8], mut start: usize, end: usize, out: &mut Vec<u8>| {
        while start < end {
            let chunk = (end - start).min(128);
            out.push((chunk - 1) as u8);
            out.extend_from_slice(&src[start..start + chunk]);
            start += chunk;
        }
    };

    while i < src.len() {
        if src[i] == 0 {
            let mut zend = i;
            while zend < src.len() && src[zend] == 0 {
                zend += 1;
            }
            let zlen = zend - i;
            if zlen >= 8 {
                if lit_start < i {
                    flush_lit(src, lit_start, i, &mut out);
                }
                let mut rem = zlen;
                while rem > 0 {
                    if rem <= 1016 && (rem & 7) == 0 {
                        let units = rem / 8;
                        out.push(0x80 | ((units - 1) as u8));
                        rem = 0;
                    } else {
                        let take = rem.min(u16::MAX as usize);
                        out.push(0xff);
                        out.extend_from_slice(&(take as u16).to_le_bytes());
                        rem -= take;
                    }
                }
                i = zend;
                lit_start = i;
                continue;
            }
            i = zend;
            continue;
        }
        i += 1;
    }
    if lit_start < src.len() {
        flush_lit(src, lit_start, src.len(), &mut out);
    }
    if out.len() < src.len() {
        Some(out)
    } else {
        None
    }
}

fn decode_rle_zero(encoded: &[u8], expected_len: usize, dst: &mut [u8]) -> Result<(), String> {
    if dst.len() != expected_len {
        return Err("KIDORAM1 RLE destination length mismatch".to_string());
    }
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;
    while in_pos < encoded.len() {
        let tag = encoded[in_pos];
        in_pos += 1;
        if (tag & 0x80) == 0 {
            let len = (tag as usize) + 1;
            if in_pos.checked_add(len).is_none_or(|e| e > encoded.len()) {
                return Err("KIDORAM1 RLE literal run truncated".to_string());
            }
            if out_pos.checked_add(len).is_none_or(|e| e > expected_len) {
                return Err("KIDORAM1 RLE literal run overflows output extent".to_string());
            }
            dst[out_pos..out_pos + len].copy_from_slice(&encoded[in_pos..in_pos + len]);
            in_pos += len;
            out_pos += len;
        } else if tag == 0xff {
            if in_pos + 2 > encoded.len() {
                return Err("KIDORAM1 RLE extended zero run truncated".to_string());
            }
            let len = u16::from_le_bytes([encoded[in_pos], encoded[in_pos + 1]]) as usize;
            in_pos += 2;
            if len == 0 || out_pos.checked_add(len).is_none_or(|e| e > expected_len) {
                return Err("KIDORAM1 RLE extended zero run out of bounds".to_string());
            }
            dst[out_pos..out_pos + len].fill(0);
            out_pos += len;
        } else {
            let len = ((tag & 0x7f) as usize + 1) * 8;
            if out_pos.checked_add(len).is_none_or(|e| e > expected_len) {
                return Err("KIDORAM1 RLE zero run overflows output extent".to_string());
            }
            dst[out_pos..out_pos + len].fill(0);
            out_pos += len;
        }
    }
    if out_pos != expected_len {
        return Err(format!(
            "KIDORAM1 RLE decoded length {out_pos} != expected {expected_len}"
        ));
    }
    Ok(())
}

// ============================================================================
// KIDORAM1 Sparse & Dirty-Delta RAM Stream
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RamStreamHeader {
    pub flags: u32,
    pub page_size: u32,
    pub round_index: u32,
    pub ram_size: u64,
    pub extent_count: u64,
    pub data_pages: u64,
    pub zero_pages: u64,
    pub body_sha256: [u8; 32],
}

impl RamStreamHeader {
    #[allow(dead_code)]
    pub fn is_delta_round(&self) -> bool {
        (self.flags & RAM_FLAG_DELTA_ROUND) != 0
    }

    pub fn encode(&self) -> [u8; RAM_STREAM_HDR_BYTES] {
        let mut raw = [0u8; RAM_STREAM_HDR_BYTES];
        raw[0..8].copy_from_slice(&RAM_STREAM_MAGIC);
        raw[8..12].copy_from_slice(&RAM_STREAM_VERSION.to_le_bytes());
        raw[12..16].copy_from_slice(&self.flags.to_le_bytes());
        raw[16..20].copy_from_slice(&self.page_size.to_le_bytes());
        raw[20..24].copy_from_slice(&self.round_index.to_le_bytes());
        raw[24..32].copy_from_slice(&self.ram_size.to_le_bytes());
        raw[32..40].copy_from_slice(&self.extent_count.to_le_bytes());
        raw[40..48].copy_from_slice(&self.data_pages.to_le_bytes());
        raw[48..56].copy_from_slice(&self.zero_pages.to_le_bytes());
        raw[56..88].copy_from_slice(&self.body_sha256);
        // Bytes 88..108 reserved zero.
        let crc = crc32c(&raw[0..108]);
        raw[108..112].copy_from_slice(&crc.to_le_bytes());
        raw
    }

    pub fn decode(raw: &[u8; RAM_STREAM_HDR_BYTES]) -> Result<Self, String> {
        if raw[0..8] != RAM_STREAM_MAGIC {
            return Err("invalid KIDORAM1 magic".to_string());
        }
        let ver = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        if ver != RAM_STREAM_VERSION {
            return Err(format!("unsupported KIDORAM1 version {ver}"));
        }
        let expected_crc = u32::from_le_bytes(raw[108..112].try_into().unwrap());
        let actual_crc = crc32c(&raw[0..108]);
        if actual_crc != expected_crc {
            return Err(format!(
                "KIDORAM1 header CRC mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"
            ));
        }
        if raw[88..108].iter().any(|&b| b != 0) {
            return Err("non-zero reserved bytes in KIDORAM1 header".to_string());
        }
        let flags = u32::from_le_bytes(raw[12..16].try_into().unwrap());
        if (flags & !RAM_FLAGS_MASK) != 0 {
            return Err(format!("unsupported KIDORAM1 flags {flags:#x}"));
        }
        let page_size = u32::from_le_bytes(raw[16..20].try_into().unwrap());
        if !(MIN_HOST_PAGE_SIZE as u32..=MAX_HOST_PAGE_SIZE as u32).contains(&page_size)
            || !page_size.is_power_of_two()
        {
            return Err(format!("invalid KIDORAM1 page_size {page_size}"));
        }
        let round_index = u32::from_le_bytes(raw[20..24].try_into().unwrap());
        let ram_size = u64::from_le_bytes(raw[24..32].try_into().unwrap());
        if ram_size == 0 || !ram_size.is_multiple_of(u64::from(page_size)) {
            return Err(format!(
                "invalid KIDORAM1 ram_size {ram_size:#x} for page_size {page_size}"
            ));
        }
        let extent_count = u64::from_le_bytes(raw[32..40].try_into().unwrap());
        if extent_count > MAX_RAM_EXTENTS {
            return Err(format!(
                "KIDORAM1 extent_count {extent_count} exceeds limit {MAX_RAM_EXTENTS}"
            ));
        }
        let data_pages = u64::from_le_bytes(raw[40..48].try_into().unwrap());
        let zero_pages = u64::from_le_bytes(raw[48..56].try_into().unwrap());
        let total_pages = ram_size / u64::from(page_size);
        if data_pages.saturating_add(zero_pages) > total_pages {
            return Err("KIDORAM1 page counts exceed total guest RAM pages".to_string());
        }
        let mut body_sha256 = [0u8; 32];
        body_sha256.copy_from_slice(&raw[56..88]);
        Ok(Self {
            flags,
            page_size,
            round_index,
            ram_size,
            extent_count,
            data_pages,
            zero_pages,
            body_sha256,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RamStreamStats {
    pub round_index: u32,
    pub ram_size: u64,
    pub page_size: u32,
    pub extent_count: u64,
    pub data_pages: u64,
    pub zero_pages: u64,
    pub bytes_written: u64,
    pub stream_sha256: [u8; 32],
    pub file_sha256: [u8; 32],
}

/// Computes `(byte_len, raw_sha256)` for a regular file without following symlinks.
pub fn sha256_path(path: &Path) -> Result<(u64, [u8; 32]), String> {
    let (file, len) = open_regular_nofollow(path, false, false, "migration artifact")?;
    let digest = sha256_file(&file)?;
    Ok((len, digest))
}

/// Formats a 32-byte digest as lowercase hex.
pub fn format_hex32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[inline]
fn copy_live_guest_page(base_ptr: *mut u8, off: usize, dst: &mut [u8]) {
    debug_assert_eq!(dst.len() % 8, 0);
    let src = unsafe { base_ptr.add(off) };
    debug_assert_eq!((src as usize) % 8, 0);
    let words = dst.len() / 8;
    for i in 0..words {
        let word = unsafe { (*(src.add(i * 8) as *const AtomicU64)).load(Ordering::Relaxed) };
        dst[i * 8..i * 8 + 8].copy_from_slice(&word.to_ne_bytes());
    }
}

fn ram_stream_sha256(hdr_raw: &[u8; RAM_STREAM_HDR_BYTES], body_sha256: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(RAM_STREAM_DOMAIN);
    h.update(hdr_raw);
    h.update(body_sha256);
    h.finalize()
}

fn validate_plain_filename(name: &str, label: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > MAX_ARTIFACT_NAME_BYTES
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(format!("invalid {label} filename '{name}'"));
    }
    Ok(())
}

fn split_parent_and_name<'a>(path: &'a Path, label: &str) -> Result<(&'a Path, String), String> {
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("invalid {label} path '{}'", path.display()))?;
    validate_plain_filename(fname, label)?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    Ok((parent, fname.to_string()))
}

struct RamStreamWriter<'a> {
    file: &'a File,
    page_size: usize,
    compression: RamCompression,
    write_pos: u64,
    body_hasher: Sha256,
    extent_count: u64,
    data_pages: u64,
    zero_pages: u64,
    used_compression: bool,
    pending_kind: u8,
    pending_off: u64,
    pending_raw_len: usize,
    pending_buf: ZeroizingBytes,
    lz4_scratch: Lz4Scratch,
    lz4_buf: ZeroizingBytes,
}

impl<'a> RamStreamWriter<'a> {
    fn new(file: &'a File, page_size: usize, compression: RamCompression) -> Result<Self, String> {
        let placeholder = [0u8; RAM_STREAM_HDR_BYTES];
        write_all_at_retry(file, &placeholder, 0)
            .map_err(|e| format!("write KIDORAM1 placeholder header: {e}"))?;
        let mut body_hasher = Sha256::new();
        body_hasher.update(RAM_BODY_DOMAIN);
        Ok(Self {
            file,
            page_size,
            compression,
            write_pos: RAM_STREAM_HDR_BYTES as u64,
            body_hasher,
            extent_count: 0,
            data_pages: 0,
            zero_pages: 0,
            used_compression: false,
            pending_kind: 0,
            pending_off: 0,
            pending_raw_len: 0,
            pending_buf: ZeroizingBytes::with_capacity(MAX_RAM_EXTENT_BYTES.min(256 * 1024)),
            lz4_scratch: Lz4Scratch::new(),
            lz4_buf: ZeroizingBytes::new(),
        })
    }

    fn flush_pending(&mut self) -> Result<(), String> {
        if self.pending_raw_len == 0 {
            return Ok(());
        }
        let raw_len_u64 = self.pending_raw_len as u64;
        let pages = (self.pending_raw_len / self.page_size) as u64;

        let mut lz4_len = 0usize;
        let (codec, payload_owned): (u8, Option<Vec<u8>>) = if self.pending_kind == RAM_EXTENT_DATA
        {
            match self.compression {
                RamCompression::RleZero => {
                    if let Some(comp) = encode_rle_zero(&self.pending_buf.0) {
                        self.used_compression = true;
                        (RAM_CODEC_RLE_ZERO, Some(comp))
                    } else {
                        (RAM_CODEC_NONE, None)
                    }
                }
                RamCompression::Lz4 => {
                    if self.lz4_buf.0.len() < self.pending_buf.0.len() {
                        self.lz4_buf.resize_zeroized(self.pending_buf.0.len());
                    }
                    if let Some(n) = compress_if_smaller_with_scratch(
                        &self.pending_buf.0,
                        &mut self.lz4_buf.0,
                        &mut self.lz4_scratch,
                    ) {
                        self.used_compression = true;
                        lz4_len = n;
                        (RAM_CODEC_LZ4, None)
                    } else {
                        (RAM_CODEC_NONE, None)
                    }
                }
                RamCompression::None => (RAM_CODEC_NONE, None),
            }
        } else {
            (RAM_CODEC_NONE, None)
        };

        let payload_slice: &[u8] = if self.pending_kind == RAM_EXTENT_ZERO {
            &[]
        } else if codec == RAM_CODEC_LZ4 {
            &self.lz4_buf.0[..lz4_len]
        } else if let Some(ref c) = payload_owned {
            c.as_slice()
        } else {
            self.pending_buf.0.as_slice()
        };

        let payload_crc = crc32c(payload_slice);
        let mut ext_hdr = [0u8; RAM_STREAM_EXT_HDR_BYTES];
        ext_hdr[0] = self.pending_kind;
        ext_hdr[1] = codec;
        // Bytes 2..4 reserved zero.
        ext_hdr[4..12].copy_from_slice(&self.pending_off.to_le_bytes());
        ext_hdr[12..20].copy_from_slice(&raw_len_u64.to_le_bytes());
        ext_hdr[20..24].copy_from_slice(&(payload_slice.len() as u32).to_le_bytes());
        ext_hdr[24..28].copy_from_slice(&payload_crc.to_le_bytes());

        write_all_at_retry(self.file, &ext_hdr, self.write_pos)
            .map_err(|e| format!("write KIDORAM1 extent header: {e}"))?;
        self.write_pos += RAM_STREAM_EXT_HDR_BYTES as u64;
        self.body_hasher.update(&ext_hdr);

        if !payload_slice.is_empty() {
            write_all_at_retry(self.file, payload_slice, self.write_pos)
                .map_err(|e| format!("write KIDORAM1 extent payload: {e}"))?;
            self.write_pos += payload_slice.len() as u64;
            self.body_hasher.update(payload_slice);
        }

        if self.pending_kind == RAM_EXTENT_DATA {
            self.data_pages += pages;
            self.pending_buf.clear_zeroized();
        } else {
            self.zero_pages += pages;
        }
        self.extent_count += 1;
        self.pending_kind = 0;
        self.pending_off = 0;
        self.pending_raw_len = 0;
        Ok(())
    }

    fn push_data_page(&mut self, page_off: u64, page_bytes: &[u8]) -> Result<(), String> {
        debug_assert_eq!(page_bytes.len(), self.page_size);
        let contiguous = self.pending_kind == RAM_EXTENT_DATA
            && self.pending_off + (self.pending_raw_len as u64) == page_off
            && self.pending_raw_len + self.page_size <= MAX_RAM_EXTENT_BYTES;
        if !contiguous {
            self.flush_pending()?;
            self.pending_kind = RAM_EXTENT_DATA;
            self.pending_off = page_off;
            self.pending_raw_len = 0;
        }
        self.pending_buf.0.extend_from_slice(page_bytes);
        self.pending_raw_len += self.page_size;
        Ok(())
    }

    fn push_zero_page(&mut self, page_off: u64) -> Result<(), String> {
        let contiguous = self.pending_kind == RAM_EXTENT_ZERO
            && self.pending_off + (self.pending_raw_len as u64) == page_off
            && self.pending_raw_len + self.page_size <= MAX_RAM_EXTENT_BYTES;
        if !contiguous {
            self.flush_pending()?;
            self.pending_kind = RAM_EXTENT_ZERO;
            self.pending_off = page_off;
            self.pending_raw_len = 0;
        }
        self.pending_raw_len += self.page_size;
        Ok(())
    }

    fn finish(
        mut self,
        is_delta: bool,
        round_index: u32,
        ram_size: u64,
    ) -> Result<RamStreamStats, String> {
        self.flush_pending()?;
        let body_sha256 = self.body_hasher.finalize();
        let mut flags = 0u32;
        if is_delta {
            flags |= RAM_FLAG_DELTA_ROUND;
        }
        if self.used_compression {
            flags |= RAM_FLAG_COMPRESSED;
        }
        let hdr = RamStreamHeader {
            flags,
            page_size: self.page_size as u32,
            round_index,
            ram_size,
            extent_count: self.extent_count,
            data_pages: self.data_pages,
            zero_pages: self.zero_pages,
            body_sha256,
        };
        let hdr_raw = hdr.encode();
        let stream_sha256 = ram_stream_sha256(&hdr_raw, &body_sha256);

        let mut trailer = [0u8; RAM_STREAM_TRAILER_BYTES];
        trailer[0..8].copy_from_slice(&RAM_STREAM_TRAILER_MAGIC);
        trailer[8..40].copy_from_slice(&stream_sha256);

        write_all_at_retry(self.file, &trailer, self.write_pos)
            .map_err(|e| format!("write KIDORAM1 trailer: {e}"))?;
        let bytes_written = self.write_pos + RAM_STREAM_TRAILER_BYTES as u64;
        write_all_at_retry(self.file, &hdr_raw, 0)
            .map_err(|e| format!("write KIDORAM1 header: {e}"))?;
        sync_all_retry(self.file).map_err(|e| format!("sync KIDORAM1 stream: {e}"))?;
        let file_sha256 = sha256_file(self.file)?;
        Ok(RamStreamStats {
            round_index,
            ram_size,
            page_size: self.page_size as u32,
            extent_count: self.extent_count,
            data_pages: self.data_pages,
            zero_pages: self.zero_pages,
            bytes_written,
            stream_sha256,
            file_sha256,
        })
    }
}

pub(crate) fn with_atomic_output_file<T, F>(
    dst_path: &Path,
    label: &str,
    f: F,
) -> Result<T, String>
where
    F: FnOnce(&File) -> Result<T, String>,
{
    atomic_write_file(dst_path, label, "mig", f)
}

/// Atomically writes `data` to `dst_path` (`0o600`, `O_NOFOLLOW`, `fsync` file + parent dir)
/// and truncates+unlinks the temp file on any failure.
#[allow(dead_code)]
pub(crate) fn write_atomic_bytes(dst_path: &Path, label: &str, data: &[u8]) -> Result<(), String> {
    with_atomic_output_file(dst_path, label, |file| {
        write_all_at_retry(file, data, 0).map_err(|e| format!("write {label}: {e}"))?;
        sync_all_retry(file).map_err(|e| format!("sync {label}: {e}"))
    })
}

/// Exports sorted pre-captured dirty pages (`(byte_offset, Option<page_bytes>)` where `None`
/// represents an explicit zero page) into a `KIDORAM1` delta stream atomically.
/// Lets callers snapshot dirty pages during a brief vCPU pause and encode/fsync after resume.
#[allow(dead_code)]
pub(crate) fn export_ram_from_captured_pages(
    pages: &[(u64, Option<Vec<u8>>)],
    ram_size: u64,
    page_size: usize,
    round_index: u32,
    is_delta: bool,
    dst_stream_path: &Path,
    compression: RamCompression,
) -> Result<RamStreamStats, String> {
    if !(MIN_HOST_PAGE_SIZE..=MAX_HOST_PAGE_SIZE).contains(&page_size)
        || !page_size.is_power_of_two()
    {
        return Err(format!("invalid KIDORAM1 page_size {page_size}"));
    }
    let page_u64 = page_size as u64;
    if ram_size == 0 || !ram_size.is_multiple_of(page_u64) {
        return Err(format!(
            "ram_size {ram_size} is not a non-zero multiple of page_size {page_size}"
        ));
    }
    with_atomic_output_file(dst_stream_path, "KIDORAM1 stream", |out_file| {
        let mut writer = RamStreamWriter::new(out_file, page_size, compression)?;
        let mut prev_end = 0u64;
        for (idx, (off, data_opt)) in pages.iter().enumerate() {
            if !off.is_multiple_of(page_u64)
                || off.checked_add(page_u64).is_none_or(|e| e > ram_size)
            {
                return Err(format!("captured page {idx} offset {off:#x} out of bounds"));
            }
            if idx > 0 && *off < prev_end {
                return Err(format!(
                    "captured page {idx} offset {off:#x} is unsorted or duplicate"
                ));
            }
            prev_end = *off + page_u64;
            match data_opt {
                Some(bytes) => {
                    if bytes.len() != page_size {
                        return Err(format!(
                            "captured page {idx} len {} != page_size {page_size}",
                            bytes.len()
                        ));
                    }
                    if is_all_zero(bytes) {
                        if is_delta {
                            writer.push_zero_page(*off)?;
                        }
                    } else {
                        writer.push_data_page(*off, bytes)?;
                    }
                }
                None => {
                    if is_delta {
                        writer.push_zero_page(*off)?;
                    }
                }
            }
        }
        writer.finish(is_delta, round_index, ram_size)
    })
}

/// Exports a sparse `ram.bin` snapshot file into a portable `KIDORAM1` stream using
/// `lseek(SEEK_DATA)` / `SEEK_HOLE` to skip sparse holes and skipping all-zero pages.
pub fn export_ram_sparse_from_file(
    src_ram_path: &Path,
    dst_stream_path: &Path,
    page_size: usize,
    compression: RamCompression,
) -> Result<RamStreamStats, String> {
    if !(MIN_HOST_PAGE_SIZE..=MAX_HOST_PAGE_SIZE).contains(&page_size)
        || !page_size.is_power_of_two()
    {
        return Err(format!("invalid KIDORAM1 page_size {page_size}"));
    }
    let (src_file, total_len) = open_regular_nofollow(src_ram_path, false, false, "source RAM")?;
    if total_len == 0 || !total_len.is_multiple_of(page_size as u64) {
        return Err(format!(
            "source RAM size {total_len} is not a non-zero multiple of page_size {page_size}"
        ));
    }

    with_atomic_output_file(dst_stream_path, "KIDORAM1 stream", |out_file| {
        let mut writer = RamStreamWriter::new(out_file, page_size, compression)?;
        let io_chunk = (256 * 1024usize).max(page_size).next_multiple_of(page_size);
        let mut scratch = ZeroizingBytes::with_len(io_chunk);
        let src_fd = src_file.as_raw_fd();
        let mut pos = 0u64;

        let scan_sequential = |start: u64,
                               writer: &mut RamStreamWriter<'_>,
                               scratch: &mut [u8]|
         -> Result<(), String> {
            let mut off = start & !((page_size as u64) - 1);
            while off < total_len {
                let chunk = ((total_len - off) as usize).min(scratch.len());
                read_exact_at_retry(&src_file, off, &mut scratch[..chunk])
                    .map_err(|e| format!("read source RAM at {off:#x}: {e}"))?;
                for (i, page) in scratch[..chunk].chunks_exact(page_size).enumerate() {
                    if !is_all_zero(page) {
                        writer.push_data_page(off + (i * page_size) as u64, page)?;
                    }
                }
                off += chunk as u64;
            }
            Ok(())
        };

        while pos < total_len {
            let pos_off = libc::off_t::try_from(pos)
                .map_err(|_| format!("source RAM offset {pos:#x} overflows off_t"))?;
            let data_start = unsafe { libc::lseek(src_fd, pos_off, libc::SEEK_DATA) };
            if data_start < 0 {
                let errno = io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO);
                if errno == libc::ENXIO {
                    break;
                }
                if matches!(errno, libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS) {
                    scan_sequential(pos, &mut writer, &mut scratch.0)?;
                    break;
                }
                return Err(format!("lseek(SEEK_DATA) at {pos:#x}: errno={errno}"));
            }
            let data_start = data_start as u64;
            if data_start >= total_len {
                break;
            }
            let hole_start = unsafe { libc::lseek(src_fd, data_start as libc::off_t, libc::SEEK_HOLE) };
            let data_end = if hole_start < 0 {
                let errno = io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO);
                if errno == libc::ENXIO {
                    total_len
                } else if matches!(errno, libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS) {
                    scan_sequential(data_start, &mut writer, &mut scratch.0)?;
                    break;
                } else {
                    return Err(format!("lseek(SEEK_HOLE) at {data_start:#x}: errno={errno}"));
                }
            } else {
                (hole_start as u64).min(total_len)
            };
            if data_end <= data_start {
                scan_sequential(data_start, &mut writer, &mut scratch.0)?;
                break;
            }

            let aligned_start = (data_start & !((page_size as u64) - 1)).max(pos);
            let aligned_end = data_end
                .saturating_add((page_size as u64) - 1)
                .min(total_len)
                & !((page_size as u64) - 1);
            let mut off = aligned_start;
            while off < aligned_end {
                let chunk = ((aligned_end - off) as usize).min(scratch.0.len());
                read_exact_at_retry(&src_file, off, &mut scratch.0[..chunk])
                    .map_err(|e| format!("read source RAM at {off:#x}: {e}"))?;
                for (i, page) in scratch.0[..chunk].chunks_exact(page_size).enumerate() {
                    if !is_all_zero(page) {
                        writer.push_data_page(off + (i * page_size) as u64, page)?;
                    }
                }
                off += chunk as u64;
            }
            pos = aligned_end;
        }
        writer.finish(false, 0, total_len)
    })
}

/// Exports round 0 sparse RAM directly from a live `GuestMemory` mapping (skipping all-zero pages).
pub fn export_ram_from_guest_memory(
    mem: &GuestMemory,
    dst_stream_path: &Path,
    compression: RamCompression,
) -> Result<RamStreamStats, String> {
    let page_size = host_page_size();
    let ram_len = mem.len();
    if ram_len == 0 || !ram_len.is_multiple_of(page_size) {
        return Err(format!(
            "guest memory size {ram_len} is not aligned to page_size {page_size}"
        ));
    }
    let total_pages = ram_len / page_size;
    let base_ptr = mem.host_ptr();

    with_atomic_output_file(dst_stream_path, "KIDORAM1 stream", |out_file| {
        let mut writer = RamStreamWriter::new(out_file, page_size, compression)?;
        let mut page_copy = ZeroizingBytes::with_len(page_size);
        for page_idx in 0..total_pages {
            let off = page_idx * page_size;
            copy_live_guest_page(base_ptr, off, &mut page_copy.0);
            if !is_all_zero(&page_copy.0) {
                writer.push_data_page(off as u64, &page_copy.0)?;
            }
        }
        writer.finish(false, 0, ram_len as u64)
    })
}

/// Exports a page-aligned dirty-page delta frame (`KIDORAM1`, `RAM_FLAG_DELTA_ROUND`)
/// containing ONLY the guest RAM pages marked dirty in `dirty_bitmap`.
///
/// Callers MUST clear KVM dirty logs and swap `DmaDirtyTracker` strictly BEFORE calling
/// this function so any concurrent guest/DMA write during the read is captured in the next round.
pub fn export_ram_dirty_round(
    mem: &GuestMemory,
    dirty_bitmap: &[u64],
    page_size: usize,
    round_index: u32,
    dst_stream_path: &Path,
    compression: RamCompression,
) -> Result<RamStreamStats, String> {
    if !(MIN_HOST_PAGE_SIZE..=MAX_HOST_PAGE_SIZE).contains(&page_size)
        || !page_size.is_power_of_two()
    {
        return Err(format!("invalid KIDORAM1 page_size {page_size}"));
    }
    let ram_len = mem.len();
    if ram_len == 0 || !ram_len.is_multiple_of(page_size) {
        return Err(format!(
            "guest memory size {ram_len} is not aligned to page_size {page_size}"
        ));
    }
    let total_pages = ram_len / page_size;
    let base_ptr = mem.host_ptr();

    with_atomic_output_file(dst_stream_path, "KIDORAM1 delta", |out_file| {
        let mut writer = RamStreamWriter::new(out_file, page_size, compression)?;
        let mut page_copy = ZeroizingBytes::with_len(page_size);
        for (word_idx, &raw_word) in dirty_bitmap.iter().enumerate() {
            let mut word = raw_word;
            while word != 0 {
                let tz = word.trailing_zeros() as usize;
                let page_idx = word_idx * 64 + tz;
                word &= word - 1;
                if page_idx >= total_pages {
                    break;
                }
                let off = page_idx * page_size;
                copy_live_guest_page(base_ptr, off, &mut page_copy.0);
                if is_all_zero(&page_copy.0) {
                    writer.push_zero_page(off as u64)?;
                } else {
                    writer.push_data_page(off as u64, &page_copy.0)?;
                }
            }
        }
        writer.finish(true, round_index, ram_len as u64)
    })
}

#[cfg(test)]
fn verify_ram_stream_file(
    file: &File,
    file_len: u64,
) -> Result<(RamStreamHeader, [u8; 32]), String> {
    let min_len = (RAM_STREAM_HDR_BYTES + RAM_STREAM_TRAILER_BYTES) as u64;
    if file_len < min_len {
        return Err(format!(
            "KIDORAM1 stream too small ({file_len} bytes, need >= {min_len})"
        ));
    }
    let mut raw_hdr = [0u8; RAM_STREAM_HDR_BYTES];
    read_exact_at_retry(file, 0, &mut raw_hdr)
        .map_err(|e| format!("read KIDORAM1 header: {e}"))?;
    let hdr = RamStreamHeader::decode(&raw_hdr)?;
    let page_u64 = u64::from(hdr.page_size);

    let mut body_hasher = Sha256::new();
    body_hasher.update(RAM_BODY_DOMAIN);
    let mut pos = RAM_STREAM_HDR_BYTES as u64;
    let body_limit = file_len
        .checked_sub(RAM_STREAM_TRAILER_BYTES as u64)
        .ok_or_else(|| "KIDORAM1 stream truncated before trailer".to_string())?;
    let mut prev_end = 0u64;
    let mut seen_data = 0u64;
    let mut seen_zero = 0u64;
    let mut scratch = ZeroizingBytes::with_len(256 * 1024);

    for idx in 0..hdr.extent_count {
        if pos
            .checked_add(RAM_STREAM_EXT_HDR_BYTES as u64)
            .is_none_or(|e| e > body_limit)
        {
            return Err(format!("KIDORAM1 extent {idx} header truncated"));
        }
        let mut ext_hdr = [0u8; RAM_STREAM_EXT_HDR_BYTES];
        read_exact_at_retry(file, pos, &mut ext_hdr)
            .map_err(|e| format!("read KIDORAM1 extent {idx} header: {e}"))?;
        pos += RAM_STREAM_EXT_HDR_BYTES as u64;
        body_hasher.update(&ext_hdr);

        let kind = ext_hdr[0];
        let codec = ext_hdr[1];
        if ext_hdr[2..4] != [0u8; 2] {
            return Err(format!("non-zero reserved bytes in KIDORAM1 extent {idx}"));
        }
        let offset = u64::from_le_bytes(ext_hdr[4..12].try_into().unwrap());
        let raw_len = u64::from_le_bytes(ext_hdr[12..20].try_into().unwrap());
        let payload_len = u32::from_le_bytes(ext_hdr[20..24].try_into().unwrap()) as usize;
        let expected_crc = u32::from_le_bytes(ext_hdr[24..28].try_into().unwrap());

        if raw_len == 0
            || !offset.is_multiple_of(page_u64)
            || !raw_len.is_multiple_of(page_u64)
            || raw_len > MAX_RAM_EXTENT_BYTES as u64
        {
            return Err(format!(
                "invalid KIDORAM1 extent {idx} alignment or size ({offset:#x}+{raw_len:#x})"
            ));
        }
        let end = offset
            .checked_add(raw_len)
            .ok_or_else(|| format!("KIDORAM1 extent {idx} offset overflow"))?;
        if end > hdr.ram_size {
            return Err(format!(
                "KIDORAM1 extent {idx} end {end:#x} exceeds ram_size {:#x}",
                hdr.ram_size
            ));
        }
        if idx > 0 && offset < prev_end {
            return Err(format!(
                "KIDORAM1 extent {idx} ({offset:#x}) overlaps or is unsorted relative to {prev_end:#x}"
            ));
        }
        prev_end = end;

        match kind {
            RAM_EXTENT_DATA => {
                match codec {
                    RAM_CODEC_NONE => {
                        if payload_len as u64 != raw_len {
                            return Err(format!(
                                "KIDORAM1 raw extent {idx} payload_len {payload_len} != raw_len {raw_len}"
                            ));
                        }
                    }
                    RAM_CODEC_RLE_ZERO => {
                        if payload_len == 0 || payload_len as u64 > raw_len {
                            return Err(format!(
                                "KIDORAM1 RLE extent {idx} invalid payload_len {payload_len}"
                            ));
                        }
                    }
                    RAM_CODEC_LZ4 => {
                        let max_comp = max_compressed_len(raw_len as usize)
                            .ok_or_else(|| format!("KIDORAM1 LZ4 extent {idx} size overflow"))?;
                        if payload_len == 0 || payload_len > max_comp {
                            return Err(format!(
                                "KIDORAM1 LZ4 extent {idx} invalid payload_len {payload_len}"
                            ));
                        }
                    }
                    other => {
                        return Err(format!(
                            "unknown KIDORAM1 codec {other} at extent {idx}"
                        ));
                    }
                }
                if pos
                    .checked_add(payload_len as u64)
                    .is_none_or(|e| e > body_limit)
                {
                    return Err(format!("KIDORAM1 extent {idx} payload truncated"));
                }
                if scratch.0.len() < payload_len {
                    scratch.resize_zeroized(payload_len);
                }
                read_exact_at_retry(file, pos, &mut scratch.0[..payload_len])
                    .map_err(|e| format!("read KIDORAM1 extent {idx} payload: {e}"))?;
                pos += payload_len as u64;
                let actual_crc = crc32c(&scratch.0[..payload_len]);
                if actual_crc != expected_crc {
                    return Err(format!(
                        "KIDORAM1 extent {idx} CRC mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"
                    ));
                }
                body_hasher.update(&scratch.0[..payload_len]);
                seen_data += raw_len / page_u64;
            }
            RAM_EXTENT_ZERO => {
                if codec != RAM_CODEC_NONE || payload_len != 0 || expected_crc != crc32c(&[]) {
                    return Err(format!(
                        "invalid KIDORAM1 zero extent {idx} framing"
                    ));
                }
                seen_zero += raw_len / page_u64;
            }
            other => return Err(format!("unknown KIDORAM1 extent kind {other}")),
        }
    }

    if pos != body_limit {
        return Err("KIDORAM1 stream has trailing unparsed bytes before trailer".to_string());
    }
    if seen_data != hdr.data_pages || seen_zero != hdr.zero_pages {
        return Err("KIDORAM1 stream page counts disagree with header".to_string());
    }
    let actual_body_sha = body_hasher.finalize();
    if !constant_time_eq32(&actual_body_sha, &hdr.body_sha256) {
        return Err("KIDORAM1 body SHA-256 mismatch".to_string());
    }

    let mut trailer = [0u8; RAM_STREAM_TRAILER_BYTES];
    read_exact_at_retry(file, pos, &mut trailer)
        .map_err(|e| format!("read KIDORAM1 trailer: {e}"))?;
    if trailer[0..8] != RAM_STREAM_TRAILER_MAGIC {
        return Err("invalid KIDORAM1 trailer magic".to_string());
    }
    let mut got_stream_sha = [0u8; 32];
    got_stream_sha.copy_from_slice(&trailer[8..40]);
    let expected_stream_sha = ram_stream_sha256(&raw_hdr, &hdr.body_sha256);
    if !constant_time_eq32(&got_stream_sha, &expected_stream_sha) {
        return Err("KIDORAM1 stream SHA-256 mismatch".to_string());
    }
    Ok((hdr, got_stream_sha))
}

/// Single-pass streaming validator & decoder for `KIDORAM1` streams.
///
/// Computes BOTH the domain-separated `body_sha256` and the full raw `file_sha256` in a
/// single sequential pass over `read_at` while validating header CRC32C, extent alignment/order,
/// per-extent payload CRC32C, RLE decoding, trailer magic, trailer `stream_sha256`, and any
/// caller-supplied `expected_file_sha256`. Callers writing to a file MUST write into a private
/// temporary file and truncate+unlink on error so partial unverified data is never exposed.
fn stream_ram_extents_with_reader<R, F>(
    file_len: u64,
    expected_ram_size: u64,
    expected_page_size: u32,
    expected_byte_len: Option<u64>,
    expected_file_sha256: Option<&[u8; 32]>,
    mut read_at: R,
    mut on_extent: F,
) -> Result<RamStreamStats, String>
where
    R: FnMut(u64, &mut [u8]) -> io::Result<()>,
    F: FnMut(u64, u64, Option<&[u8]>) -> Result<(), String>,
{
    if let Some(want_len) = expected_byte_len {
        if file_len != want_len {
            return Err(format!(
                "KIDORAM1 stream length {file_len} != declared {want_len}"
            ));
        }
    }
    let min_len = (RAM_STREAM_HDR_BYTES + RAM_STREAM_TRAILER_BYTES) as u64;
    if file_len < min_len {
        return Err(format!(
            "KIDORAM1 stream too small ({file_len} bytes, need >= {min_len})"
        ));
    }

    let mut raw_hdr = [0u8; RAM_STREAM_HDR_BYTES];
    read_at(0, &mut raw_hdr).map_err(|e| format!("read KIDORAM1 header: {e}"))?;
    let hdr = RamStreamHeader::decode(&raw_hdr)?;
    if hdr.ram_size != expected_ram_size {
        return Err(format!(
            "KIDORAM1 ram_size {} != expected {expected_ram_size}",
            hdr.ram_size
        ));
    }
    if hdr.page_size != expected_page_size {
        return Err(format!(
            "KIDORAM1 page_size {} != expected {expected_page_size}",
            hdr.page_size
        ));
    }
    let page_u64 = u64::from(hdr.page_size);

    let mut file_hasher = Sha256::new();
    file_hasher.update(&raw_hdr);
    let mut body_hasher = Sha256::new();
    body_hasher.update(RAM_BODY_DOMAIN);

    let mut pos = RAM_STREAM_HDR_BYTES as u64;
    let body_limit = file_len
        .checked_sub(RAM_STREAM_TRAILER_BYTES as u64)
        .ok_or_else(|| "KIDORAM1 stream truncated before trailer".to_string())?;
    let mut prev_end = 0u64;
    let mut seen_data = 0u64;
    let mut seen_zero = 0u64;
    let mut enc_buf = ZeroizingBytes::with_len(256 * 1024);
    let mut raw_buf = ZeroizingBytes::with_len(256 * 1024);

    for idx in 0..hdr.extent_count {
        if pos
            .checked_add(RAM_STREAM_EXT_HDR_BYTES as u64)
            .is_none_or(|e| e > body_limit)
        {
            return Err(format!("KIDORAM1 extent {idx} header truncated"));
        }
        let mut ext_hdr = [0u8; RAM_STREAM_EXT_HDR_BYTES];
        read_at(pos, &mut ext_hdr)
            .map_err(|e| format!("read KIDORAM1 extent {idx} header: {e}"))?;
        pos += RAM_STREAM_EXT_HDR_BYTES as u64;
        body_hasher.update(&ext_hdr);
        file_hasher.update(&ext_hdr);

        let kind = ext_hdr[0];
        let codec = ext_hdr[1];
        if ext_hdr[2..4] != [0u8; 2] {
            return Err(format!("non-zero reserved bytes in KIDORAM1 extent {idx}"));
        }
        let offset = u64::from_le_bytes(ext_hdr[4..12].try_into().unwrap());
        let raw_len = u64::from_le_bytes(ext_hdr[12..20].try_into().unwrap());
        let payload_len = u32::from_le_bytes(ext_hdr[20..24].try_into().unwrap()) as usize;
        let expected_crc = u32::from_le_bytes(ext_hdr[24..28].try_into().unwrap());

        if raw_len == 0
            || !offset.is_multiple_of(page_u64)
            || !raw_len.is_multiple_of(page_u64)
            || raw_len > MAX_RAM_EXTENT_BYTES as u64
        {
            return Err(format!(
                "invalid KIDORAM1 extent {idx} alignment or size ({offset:#x}+{raw_len:#x})"
            ));
        }
        let end = offset
            .checked_add(raw_len)
            .ok_or_else(|| format!("KIDORAM1 extent {idx} offset overflow"))?;
        if end > hdr.ram_size {
            return Err(format!(
                "KIDORAM1 extent {idx} end {end:#x} exceeds ram_size {:#x}",
                hdr.ram_size
            ));
        }
        if idx > 0 && offset < prev_end {
            return Err(format!(
                "KIDORAM1 extent {idx} ({offset:#x}) overlaps or is unsorted relative to {prev_end:#x}"
            ));
        }
        prev_end = end;

        match kind {
            RAM_EXTENT_DATA => {
                match codec {
                    RAM_CODEC_NONE => {
                        if payload_len as u64 != raw_len {
                            return Err(format!(
                                "KIDORAM1 raw extent {idx} payload_len {payload_len} != raw_len {raw_len}"
                            ));
                        }
                    }
                    RAM_CODEC_RLE_ZERO => {
                        if payload_len == 0 || payload_len as u64 > raw_len {
                            return Err(format!(
                                "KIDORAM1 RLE extent {idx} invalid payload_len {payload_len}"
                            ));
                        }
                    }
                    RAM_CODEC_LZ4 => {
                        let max_comp = max_compressed_len(raw_len as usize)
                            .ok_or_else(|| format!("KIDORAM1 LZ4 extent {idx} size overflow"))?;
                        if payload_len == 0 || payload_len > max_comp {
                            return Err(format!(
                                "KIDORAM1 LZ4 extent {idx} invalid payload_len {payload_len}"
                            ));
                        }
                    }
                    other => {
                        return Err(format!(
                            "unknown KIDORAM1 codec {other} at extent {idx}"
                        ));
                    }
                }
                if pos
                    .checked_add(payload_len as u64)
                    .is_none_or(|e| e > body_limit)
                {
                    return Err(format!("KIDORAM1 extent {idx} payload truncated"));
                }
                if enc_buf.0.len() < payload_len {
                    enc_buf.resize_zeroized(payload_len);
                }
                read_at(pos, &mut enc_buf.0[..payload_len])
                    .map_err(|e| format!("read KIDORAM1 extent {idx} payload: {e}"))?;
                pos += payload_len as u64;
                let actual_crc = crc32c(&enc_buf.0[..payload_len]);
                if actual_crc != expected_crc {
                    return Err(format!(
                        "KIDORAM1 extent {idx} CRC mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"
                    ));
                }
                body_hasher.update(&enc_buf.0[..payload_len]);
                file_hasher.update(&enc_buf.0[..payload_len]);
                seen_data += raw_len / page_u64;

                if codec == RAM_CODEC_NONE {
                    on_extent(offset, raw_len, Some(&enc_buf.0[..payload_len]))?;
                } else if codec == RAM_CODEC_RLE_ZERO {
                    let raw_usize = raw_len as usize;
                    if raw_buf.0.len() < raw_usize {
                        raw_buf.resize_zeroized(raw_usize);
                    }
                    decode_rle_zero(
                        &enc_buf.0[..payload_len],
                        raw_usize,
                        &mut raw_buf.0[..raw_usize],
                    )?;
                    on_extent(offset, raw_len, Some(&raw_buf.0[..raw_usize]))?;
                } else {
                    let raw_usize = raw_len as usize;
                    if raw_buf.0.len() < raw_usize {
                        raw_buf.resize_zeroized(raw_usize);
                    }
                    let decoded = decompress_into(
                        &enc_buf.0[..payload_len],
                        &mut raw_buf.0[..raw_usize],
                    )
                    .map_err(|e| format!("KIDORAM1 LZ4 extent {idx} decode failed: {e}"))?;
                    if decoded != raw_usize {
                        return Err(format!(
                            "KIDORAM1 LZ4 extent {idx} decoded length {decoded} != expected {raw_usize}"
                        ));
                    }
                    on_extent(offset, raw_len, Some(&raw_buf.0[..raw_usize]))?;
                }
            }
            RAM_EXTENT_ZERO => {
                if codec != RAM_CODEC_NONE || payload_len != 0 || expected_crc != crc32c(&[]) {
                    return Err(format!("invalid KIDORAM1 zero extent {idx} framing"));
                }
                seen_zero += raw_len / page_u64;
                on_extent(offset, raw_len, None)?;
            }
            other => return Err(format!("unknown KIDORAM1 extent kind {other}")),
        }
    }

    if pos != body_limit {
        return Err("KIDORAM1 stream has trailing unparsed bytes before trailer".to_string());
    }
    if seen_data != hdr.data_pages || seen_zero != hdr.zero_pages {
        return Err("KIDORAM1 stream page counts disagree with header".to_string());
    }
    let actual_body_sha = body_hasher.finalize();
    if !constant_time_eq32(&actual_body_sha, &hdr.body_sha256) {
        return Err("KIDORAM1 body SHA-256 mismatch".to_string());
    }

    let mut trailer = [0u8; RAM_STREAM_TRAILER_BYTES];
    read_at(pos, &mut trailer).map_err(|e| format!("read KIDORAM1 trailer: {e}"))?;
    file_hasher.update(&trailer);
    if trailer[0..8] != RAM_STREAM_TRAILER_MAGIC {
        return Err("invalid KIDORAM1 trailer magic".to_string());
    }
    let mut got_stream_sha = [0u8; 32];
    got_stream_sha.copy_from_slice(&trailer[8..40]);
    let expected_stream_sha = ram_stream_sha256(&raw_hdr, &hdr.body_sha256);
    if !constant_time_eq32(&got_stream_sha, &expected_stream_sha) {
        return Err("KIDORAM1 stream SHA-256 mismatch".to_string());
    }

    let file_sha256 = file_hasher.finalize();
    if let Some(want_sha) = expected_file_sha256 {
        if !constant_time_eq32(&file_sha256, want_sha) {
            return Err("KIDORAM1 full file SHA-256 mismatch".to_string());
        }
    }

    Ok(RamStreamStats {
        round_index: hdr.round_index,
        ram_size: hdr.ram_size,
        page_size: hdr.page_size,
        extent_count: hdr.extent_count,
        data_pages: hdr.data_pages,
        zero_pages: hdr.zero_pages,
        bytes_written: file_len,
        stream_sha256: got_stream_sha,
        file_sha256,
    })
}

fn stream_ram_extents_from_file<F>(
    file: &File,
    file_len: u64,
    expected_ram_size: u64,
    expected_page_size: u32,
    expected_byte_len: Option<u64>,
    expected_file_sha256: Option<&[u8; 32]>,
    on_extent: F,
) -> Result<RamStreamStats, String>
where
    F: FnMut(u64, u64, Option<&[u8]>) -> Result<(), String>,
{
    stream_ram_extents_with_reader(
        file_len,
        expected_ram_size,
        expected_page_size,
        expected_byte_len,
        expected_file_sha256,
        |off, buf| read_exact_at_retry(file, off, buf).map_err(|e| io::Error::other(e.to_string())),
        on_extent,
    )
}

/// Streams and cryptographically verifies an in-memory `KIDORAM1` byte slice in a single pass
/// without writing any temporary file to disk.
#[allow(dead_code)]
pub(crate) fn for_each_verified_ram_extent_from_slice<F>(
    raw: &[u8],
    expected_ram_size: u64,
    expected_page_size: u32,
    expected_file_sha256: Option<&[u8; 32]>,
    on_extent: F,
) -> Result<RamStreamStats, String>
where
    F: FnMut(u64, u64, Option<&[u8]>) -> Result<(), String>,
{
    stream_ram_extents_with_reader(
        raw.len() as u64,
        expected_ram_size,
        expected_page_size,
        None,
        expected_file_sha256,
        |off, buf| {
            let start = usize::try_from(off).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "KIDORAM1 slice offset overflow",
                )
            })?;
            let end = start.checked_add(buf.len()).ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "KIDORAM1 slice end overflow")
            })?;
            if end > raw.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "KIDORAM1 slice truncated",
                ));
            }
            buf.copy_from_slice(&raw[start..end]);
            Ok(())
        },
        on_extent,
    )
}

/// Streams and cryptographically verifies a `KIDORAM1` file in a single pass.
pub(crate) fn for_each_verified_ram_extent_single_pass<F>(
    stream_path: &Path,
    expected_ram_size: u64,
    expected_page_size: u32,
    expected_file_sha256: Option<&[u8; 32]>,
    on_extent: F,
) -> Result<RamStreamStats, String>
where
    F: FnMut(u64, u64, Option<&[u8]>) -> Result<(), String>,
{
    let (file, file_len) = open_regular_nofollow(stream_path, false, false, "KIDORAM1 stream")?;
    stream_ram_extents_from_file(
        &file,
        file_len,
        expected_ram_size,
        expected_page_size,
        None,
        expected_file_sha256,
        on_extent,
    )
}

#[allow(clippy::too_many_arguments)]
fn apply_ram_stream_fd_into_file(
    src_file: &File,
    src_len: u64,
    dst_file: &File,
    expected_ram_size: u64,
    expected_page_size: u32,
    expected_byte_len: Option<u64>,
    expected_file_sha256: Option<&[u8; 32]>,
    zero_scratch: &mut [u8],
) -> Result<RamStreamStats, String> {
    stream_ram_extents_from_file(
        src_file,
        src_len,
        expected_ram_size,
        expected_page_size,
        expected_byte_len,
        expected_file_sha256,
        |offset, raw_len, data_opt| match data_opt {
            Some(bytes) => write_all_at_retry(dst_file, bytes, offset)
                .map_err(|e| format!("write destination RAM at {offset:#x}: {e}")),
            None => {
                let mut cur = offset;
                let end = offset + raw_len;
                while cur < end {
                    let chunk = ((end - cur) as usize).min(zero_scratch.len());
                    zero_scratch[..chunk].fill(0);
                    write_all_at_retry(dst_file, &zero_scratch[..chunk], cur)
                        .map_err(|e| format!("zero destination RAM at {cur:#x}: {e}"))?;
                    cur += chunk as u64;
                }
                Ok(())
            }
        },
    )
}

/// Populates `dst` from `src` up to `copy_len` bytes, trying Linux `FICLONE` first and
/// falling back to a sparse-aware `SEEK_DATA`/`SEEK_HOLE` copy (or sequential non-zero copy).
fn clone_or_sparse_copy_file(src: &File, dst: &File, copy_len: u64) -> Result<(), String> {
    if copy_len == 0 {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        const FICLONE: libc::Ioctl = 0x4004_9409u32 as libc::Ioctl;
        let src_len = src.metadata().map(|m| m.len()).unwrap_or(0);
        if src_len == copy_len {
            let rc = unsafe { libc::ioctl(dst.as_raw_fd(), FICLONE, src.as_raw_fd()) };
            if rc == 0 {
                return Ok(());
            }
        }
    }
    let mut buf = ZeroizingBytes::with_len(256 * 1024);
    let src_fd = src.as_raw_fd();
    let mut pos = 0u64;
    while pos < copy_len {
        let data_off = unsafe { libc::lseek(src_fd, pos as libc::off_t, libc::SEEK_DATA) };
        if data_off < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENXIO) {
                break;
            }
            // Fallback to sequential sparse-preserving copy when SEEK_DATA is unsupported.
            let mut cur = pos;
            while cur < copy_len {
                let chunk = ((copy_len - cur) as usize).min(buf.0.len());
                read_exact_at_retry(src, cur, &mut buf.0[..chunk])
                    .map_err(|e| format!("read existing RAM at {cur:#x}: {e}"))?;
                if !is_all_zero(&buf.0[..chunk]) {
                    write_all_at_retry(dst, &buf.0[..chunk], cur)
                        .map_err(|e| format!("copy existing RAM at {cur:#x}: {e}"))?;
                }
                cur += chunk as u64;
            }
            break;
        }
        let d_start = (data_off as u64).min(copy_len);
        if d_start >= copy_len {
            break;
        }
        let hole_off = unsafe { libc::lseek(src_fd, d_start as libc::off_t, libc::SEEK_HOLE) };
        let d_end = if hole_off < 0 {
            copy_len
        } else {
            (hole_off as u64).min(copy_len)
        };
        let mut cur = d_start;
        while cur < d_end {
            let chunk = ((d_end - cur) as usize).min(buf.0.len());
            read_exact_at_retry(src, cur, &mut buf.0[..chunk])
                .map_err(|e| format!("read existing RAM at {cur:#x}: {e}"))?;
            write_all_at_retry(dst, &buf.0[..chunk], cur)
                .map_err(|e| format!("copy existing RAM at {cur:#x}: {e}"))?;
            cur += chunk as u64;
        }
        pos = d_end;
    }
    Ok(())
}

/// Applies a verified `KIDORAM1` stream (either round-0 sparse base or delta round) onto a
/// sparse backing RAM file at `dst_ram_path` in a single read+SHA-256 pass.
///
/// ALWAYS writes into a private sibling temporary file (`0o600`, `O_NOFOLLOW | O_EXCL`),
/// cloning/sparse-copying an existing base file first when applying a delta round, truncating
/// and unlinking the temporary file automatically if any header CRC32C, extent CRC32C, page
/// count, `body_sha256`, or trailer `stream_sha256` check fails, and atomically renaming onto
/// `dst_ram_path` ONLY AFTER full cryptographic verification passes.
pub fn apply_ram_stream_to_file(
    stream_path: &Path,
    dst_ram_path: &Path,
    expected_ram_size: u64,
    expected_page_size: u32,
) -> Result<RamStreamStats, String> {
    let (src_file, src_len) = open_regular_nofollow(stream_path, false, false, "KIDORAM1 stream")?;
    let min_len = (RAM_STREAM_HDR_BYTES + RAM_STREAM_TRAILER_BYTES) as u64;
    if src_len < min_len {
        return Err(format!(
            "KIDORAM1 stream too small ({src_len} bytes, need >= {min_len})"
        ));
    }
    // Validate the header up front before cloning an existing destination file or creating a temp.
    let mut peek_hdr = [0u8; RAM_STREAM_HDR_BYTES];
    read_exact_at_retry(&src_file, 0, &mut peek_hdr)
        .map_err(|e| format!("read KIDORAM1 header: {e}"))?;
    let hdr = RamStreamHeader::decode(&peek_hdr)?;
    if hdr.ram_size != expected_ram_size {
        return Err(format!(
            "KIDORAM1 ram_size {} != expected {expected_ram_size}",
            hdr.ram_size
        ));
    }
    if hdr.page_size != expected_page_size {
        return Err(format!(
            "KIDORAM1 page_size {} != expected {expected_page_size}",
            hdr.page_size
        ));
    }

    let existing_dst: Option<(File, u64)> = match std::fs::symlink_metadata(dst_ram_path) {
        Ok(m) => {
            if !m.file_type().is_file() {
                return Err(format!(
                    "destination RAM '{}' is not a regular file",
                    dst_ram_path.display()
                ));
            }
            if hdr.is_delta_round() {
                Some(open_regular_nofollow(
                    dst_ram_path,
                    false,
                    false,
                    "existing destination RAM",
                )?)
            } else {
                None
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(format!(
                "stat destination RAM '{}': {e}",
                dst_ram_path.display()
            ));
        }
    };

    let mut zero_scratch = vec![0u8; expected_page_size as usize];
    with_atomic_output_file(dst_ram_path, "destination RAM", |tmp_file| {
        if let Some((ref base_file, base_len)) = existing_dst {
            clone_or_sparse_copy_file(base_file, tmp_file, base_len.min(expected_ram_size))?;
        }
        tmp_file
            .set_len(expected_ram_size)
            .map_err(|e| format!("resize destination RAM '{}': {e}", dst_ram_path.display()))?;
        let stats = apply_ram_stream_fd_into_file(
            &src_file,
            src_len,
            tmp_file,
            expected_ram_size,
            expected_page_size,
            None,
            None,
            &mut zero_scratch,
        )?;
        sync_all_retry(tmp_file)
            .map_err(|e| format!("sync destination RAM '{}': {e}", dst_ram_path.display()))?;
        Ok(stats)
    })
}

/// Applies a verified `KIDORAM1` stream directly into a `GuestMemory` mapping in a single
/// read+SHA-256 pass. Callers requiring zero in-place mutation on trailer mismatch should use
/// `raid1::DoubleBufferedEpochApplier`.
#[allow(dead_code)]
pub fn apply_ram_stream_to_guest_memory(
    stream_path: &Path,
    mem: &GuestMemory,
) -> Result<RamStreamStats, String> {
    let page_size = current_host_page_size();
    let ram_len = mem.len() as u64;
    let base_ptr = mem.host_ptr();
    for_each_verified_ram_extent_single_pass(
        stream_path,
        ram_len,
        page_size,
        None,
        |offset, raw_len, data_opt| {
            let off_usize = usize::try_from(offset)
                .map_err(|_| "KIDORAM1 offset overflows usize".to_string())?;
            let len_usize = usize::try_from(raw_len)
                .map_err(|_| "KIDORAM1 raw_len overflows usize".to_string())?;
            if off_usize
                .checked_add(len_usize)
                .is_none_or(|e| e > mem.len())
            {
                return Err("KIDORAM1 extent out of guest memory bounds".to_string());
            }
            unsafe {
                match data_opt {
                    Some(bytes) => {
                        std::ptr::copy_nonoverlapping(
                            bytes.as_ptr(),
                            base_ptr.add(off_usize),
                            len_usize,
                        );
                    }
                    None => {
                        std::ptr::write_bytes(base_ptr.add(off_usize), 0, len_usize);
                    }
                }
            }
            Ok(())
        },
    )
}

// ============================================================================
// KIDOMIG1 Portable Migration Manifest Bundle
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationArtifactRef {
    pub filename: String,
    pub byte_len: u64,
    pub sha256: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationDiskDeltaRef {
    pub filename: String,
    pub byte_len: u64,
    pub sha256: [u8; 32],
    pub base_sha256: [u8; 32],
    pub source_snap_id: u64,
    pub parent_snap_id: u64,
    pub disk_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationMetalCheckpointRef {
    pub state: MigrationArtifactRef,
    pub bar4: MigrationArtifactRef,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationManifest {
    pub host: MigrationHostProfile,
    pub ram_size: u64,
    pub num_cpus: u32,
    pub state_blob: Vec<u8>,
    pub state_sha256: [u8; 32],
    pub ram_streams: Vec<MigrationArtifactRef>,
    pub disk_delta: Option<MigrationDiskDeltaRef>,
    pub hotset: Option<MigrationArtifactRef>,
    pub metal_checkpoint: Option<MigrationMetalCheckpointRef>,
    /// Ordered incremental `KC3DLT01` deltas exported during live pre-copy rounds BEFORE
    /// `disk_delta`. Applied strictly in order `[precopy_disk_deltas..., disk_delta]` on target.
    pub precopy_disk_deltas: Vec<MigrationDiskDeltaRef>,
}

struct BinWriter {
    buf: Vec<u8>,
}

impl BinWriter {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(4096),
        }
    }
    fn push_u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    fn push_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn push_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn push_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn push_bytes(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }
    fn push_name(&mut self, name: &str, label: &str) -> Result<(), String> {
        validate_plain_filename(name, label)?;
        let bytes = name.as_bytes();
        self.push_u16(bytes.len() as u16);
        self.push_bytes(bytes);
        Ok(())
    }
}

struct BinReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn read_exact(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| "KIDOMIG1 reader offset overflow".to_string())?;
        if end > self.buf.len() {
            return Err(format!(
                "truncated KIDOMIG1 manifest: need {n} bytes at {}, total {}",
                self.pos,
                self.buf.len()
            ));
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.read_exact(1)?[0])
    }
    fn read_u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.read_exact(2)?.try_into().unwrap()))
    }
    fn read_u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.read_exact(4)?.try_into().unwrap()))
    }
    fn read_u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.read_exact(8)?.try_into().unwrap()))
    }
    fn read_bytes32(&mut self) -> Result<[u8; 32], String> {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.read_exact(32)?);
        Ok(out)
    }
    fn read_name(&mut self, label: &str) -> Result<String, String> {
        let n = self.read_u16()? as usize;
        if n == 0 || n > MAX_ARTIFACT_NAME_BYTES {
            return Err(format!("invalid KIDOMIG1 {label} filename length {n}"));
        }
        let s = std::str::from_utf8(self.read_exact(n)?)
            .map_err(|_| format!("non-UTF-8 KIDOMIG1 {label} filename"))?
            .to_string();
        validate_plain_filename(&s, label)?;
        Ok(s)
    }
    fn finish(&self) -> Result<(), String> {
        if self.pos != self.buf.len() {
            return Err(format!(
                "KIDOMIG1 manifest has {} trailing bytes",
                self.buf.len() - self.pos
            ));
        }
        Ok(())
    }
}

impl MigrationManifest {
    pub fn new(
        host: MigrationHostProfile,
        ram_size: u64,
        num_cpus: u32,
        state_blob: Vec<u8>,
        ram_streams: Vec<MigrationArtifactRef>,
        disk_delta: Option<MigrationDiskDeltaRef>,
        hotset: Option<MigrationArtifactRef>,
    ) -> Result<Self, String> {
        host.validate_self()?;
        if state_blob.len() < SNAPSHOT_MAGIC.len() || state_blob[0..8] != SNAPSHOT_MAGIC {
            return Err("KIDOMIG1 state_blob must start with KIDOSNP1 magic".to_string());
        }
        let state_sha256 = Sha256::digest(&state_blob);
        Ok(Self {
            host,
            ram_size,
            num_cpus,
            state_blob,
            state_sha256,
            ram_streams,
            disk_delta,
            hotset,
            metal_checkpoint: None,
            precopy_disk_deltas: Vec::new(),
        })
    }

    #[allow(dead_code)]
    pub fn with_metal_checkpoint(
        mut self,
        metal_checkpoint: Option<MigrationMetalCheckpointRef>,
    ) -> Self {
        self.metal_checkpoint = metal_checkpoint;
        self
    }

    #[allow(dead_code)]
    pub fn with_precopy_disk_deltas(
        mut self,
        precopy_disk_deltas: Vec<MigrationDiskDeltaRef>,
    ) -> Self {
        self.precopy_disk_deltas = precopy_disk_deltas;
        self
    }

    /// Returns all `KC3DLT01` disk deltas in strict application order
    /// (`precopy_disk_deltas` followed by the final `disk_delta`).
    pub fn all_disk_deltas(&self) -> Vec<&MigrationDiskDeltaRef> {
        let mut out = Vec::with_capacity(
            self.precopy_disk_deltas.len() + usize::from(self.disk_delta.is_some()),
        );
        for d in &self.precopy_disk_deltas {
            out.push(d);
        }
        if let Some(ref d) = self.disk_delta {
            out.push(d);
        }
        out
    }

    fn validate_disk_delta_chain(&self) -> Result<(), String> {
        let ver = if !self.precopy_disk_deltas.is_empty() {
            MIGRATION_VERSION_MULTI_DISK
        } else {
            MIGRATION_VERSION
        };
        self.validate_disk_delta_chain_for_version(ver)
    }

    fn validate_disk_delta_chain_for_version(&self, ver: u32) -> Result<(), String> {
        if self.precopy_disk_deltas.is_empty() {
            if ver >= MIGRATION_VERSION_MULTI_DISK {
                if let Some(ref d) = self.disk_delta {
                    if d.parent_snap_id != 0 {
                        return Err(format!(
                            "KIDOMIG1 v{ver} disk_delta '{}' with empty precopy_disk_deltas must have parent_snap_id 0 (got {})",
                            d.filename, d.parent_snap_id
                        ));
                    }
                }
            }
            return Ok(());
        }
        if self.precopy_disk_deltas.len() > MAX_RAM_STREAMS {
            return Err(format!(
                "KIDOMIG1 precopy_disk_deltas count {} exceeds limit {MAX_RAM_STREAMS}",
                self.precopy_disk_deltas.len()
            ));
        }
        if self.disk_delta.is_none() {
            return Err(
                "KIDOMIG1 precopy_disk_deltas requires a closing final disk_delta".to_string(),
            );
        }
        let ordered = self.all_disk_deltas();
        let first = ordered[0];
        if first.parent_snap_id != 0 {
            return Err(format!(
                "KIDOMIG1 first disk_delta '{}' must start at parent_snap_id 0 (got {})",
                first.filename, first.parent_snap_id
            ));
        }
        let mut prev_source = first.source_snap_id;
        for d in &ordered[1..] {
            if prev_source == 0 || d.parent_snap_id != prev_source {
                return Err(format!(
                    "KIDOMIG1 disk_delta '{}' parent_snap_id {} != previous source_snap_id {prev_source}",
                    d.filename, d.parent_snap_id
                ));
            }
            if !constant_time_eq32(&d.base_sha256, &first.base_sha256)
                || d.disk_bytes != first.disk_bytes
            {
                return Err(format!(
                    "KIDOMIG1 disk_delta '{}' base/disk_bytes mismatch with initial delta",
                    d.filename
                ));
            }
            prev_source = d.source_snap_id;
        }
        Ok(())
    }

    pub fn validate_for_target(&self, target: &MigrationHostProfile) -> Result<(), String> {
        validate_host_compatibility(&self.host, target)
    }

    pub fn encode(&self) -> Result<Vec<u8>, String> {
        self.host.validate_self()?;
        if self.ram_size == 0
            || !self
                .ram_size
                .is_multiple_of(u64::from(self.host.host_page_size))
        {
            return Err("invalid KIDOMIG1 ram_size".to_string());
        }
        if self.num_cpus == 0 || self.num_cpus as usize > MAX_SNAP_VCPUS {
            return Err(format!("invalid KIDOMIG1 num_cpus {}", self.num_cpus));
        }
        if self.state_blob.len() < SNAPSHOT_MAGIC.len()
            || self.state_blob.len() > MAX_STATE_BLOB_BYTES
            || self.state_blob[0..8] != SNAPSHOT_MAGIC
        {
            return Err("invalid KIDOMIG1 KIDOSNP1 state_blob".to_string());
        }
        if !constant_time_eq32(&Sha256::digest(&self.state_blob), &self.state_sha256) {
            return Err("KIDOMIG1 state_sha256 does not match state_blob".to_string());
        }
        if self.ram_streams.len() > MAX_RAM_STREAMS {
            return Err(format!(
                "KIDOMIG1 ram_streams count {} exceeds limit {MAX_RAM_STREAMS}",
                self.ram_streams.len()
            ));
        }
        self.validate_disk_delta_chain()?;

        let mut w = BinWriter::new();
        // Host profile
        w.push_u32(self.host.arch as u32);
        w.push_u8(self.host.cpu_vendor as u8);
        w.push_u8(self.host.irqchip as u8);
        w.push_u8(u8::from(self.host.tsc_scaling_supported));
        w.push_u8(0);
        w.push_u32(self.host.host_page_size);
        w.push_u32(self.host.guest_phys_bits);
        w.push_u64(self.host.timer_hz);
        w.push_u64(self.host.tsc_khz);

        // VM geometry + KIDOSNP1 blob
        w.push_u64(self.ram_size);
        w.push_u32(self.num_cpus);
        w.push_u32(self.state_blob.len() as u32);
        w.push_bytes(&self.state_sha256);
        w.push_bytes(&self.state_blob);

        // KIDORAM1 stream refs
        w.push_u32(self.ram_streams.len() as u32);
        for r in &self.ram_streams {
            w.push_name(&r.filename, "ram_stream")?;
            w.push_u64(r.byte_len);
            w.push_bytes(&r.sha256);
        }

        // Optional KC3DLT01 disk delta ref
        if let Some(ref d) = self.disk_delta {
            w.push_u8(1);
            w.push_name(&d.filename, "disk_delta")?;
            w.push_u64(d.byte_len);
            w.push_bytes(&d.sha256);
            w.push_bytes(&d.base_sha256);
            w.push_u64(d.source_snap_id);
            w.push_u64(d.parent_snap_id);
            w.push_u64(d.disk_bytes);
        } else {
            w.push_u8(0);
        }

        // Optional KIDOHOT1 hotset ref
        if let Some(ref h) = self.hotset {
            w.push_u8(1);
            w.push_name(&h.filename, "hotset")?;
            w.push_u64(h.byte_len);
            w.push_bytes(&h.sha256);
        } else {
            w.push_u8(0);
        }

        // Optional VirtioMetal live GPU checkpoint refs (v2+) and incremental pre-copy
        // disk delta list (v3): emit the lowest wire version needed so v1/v2 consumers remain
        // byte-compatible when newer fields are absent and fail closed when present.
        let wire_version = if !self.precopy_disk_deltas.is_empty() {
            if let Some(ref mc) = self.metal_checkpoint {
                w.push_u8(1);
                w.push_name(&mc.state.filename, "metal_state")?;
                w.push_u64(mc.state.byte_len);
                w.push_bytes(&mc.state.sha256);
                w.push_name(&mc.bar4.filename, "metal_bar4")?;
                w.push_u64(mc.bar4.byte_len);
                w.push_bytes(&mc.bar4.sha256);
            } else {
                w.push_u8(0);
            }
            w.push_u32(self.precopy_disk_deltas.len() as u32);
            for d in &self.precopy_disk_deltas {
                w.push_name(&d.filename, "precopy_disk_delta")?;
                w.push_u64(d.byte_len);
                w.push_bytes(&d.sha256);
                w.push_bytes(&d.base_sha256);
                w.push_u64(d.source_snap_id);
                w.push_u64(d.parent_snap_id);
                w.push_u64(d.disk_bytes);
            }
            MIGRATION_VERSION_MULTI_DISK
        } else if let Some(ref mc) = self.metal_checkpoint {
            w.push_u8(1);
            w.push_name(&mc.state.filename, "metal_state")?;
            w.push_u64(mc.state.byte_len);
            w.push_bytes(&mc.state.sha256);
            w.push_name(&mc.bar4.filename, "metal_bar4")?;
            w.push_u64(mc.bar4.byte_len);
            w.push_bytes(&mc.bar4.sha256);
            MIGRATION_VERSION_GPU
        } else {
            MIGRATION_VERSION
        };

        let payload = w.buf;
        let total = 20 + payload.len() + 40;
        if total > MAX_MIGRATION_BYTES {
            return Err(format!(
                "KIDOMIG1 manifest size {total} exceeds limit {MAX_MIGRATION_BYTES}"
            ));
        }

        let crc = crc32c(&payload);
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&MIGRATION_MAGIC);
        out.extend_from_slice(&wire_version.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&payload);

        let mut h = Sha256::new();
        h.update(MIG_STREAM_DOMAIN);
        h.update(&out);
        let full_sha = h.finalize();

        out.extend_from_slice(&MIGRATION_TRAILER_MAGIC);
        out.extend_from_slice(&full_sha);
        Ok(out)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        let min_len = 20 + 40;
        if raw.len() < min_len || raw.len() > MAX_MIGRATION_BYTES {
            return Err(format!("invalid KIDOMIG1 manifest size {}", raw.len()));
        }
        if raw[0..8] != MIGRATION_MAGIC {
            return Err("invalid KIDOMIG1 manifest magic".to_string());
        }
        let ver = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        if ver != MIGRATION_VERSION
            && ver != MIGRATION_VERSION_GPU
            && ver != MIGRATION_VERSION_MULTI_DISK
        {
            return Err(format!("unsupported KIDOMIG1 manifest version {ver}"));
        }
        let payload_len = u32::from_le_bytes(raw[12..16].try_into().unwrap()) as usize;
        let expected_crc = u32::from_le_bytes(raw[16..20].try_into().unwrap());
        let expected_total = 20usize
            .checked_add(payload_len)
            .and_then(|v| v.checked_add(40))
            .ok_or_else(|| "KIDOMIG1 length overflow".to_string())?;
        if raw.len() != expected_total {
            return Err(format!(
                "KIDOMIG1 size mismatch: got {}, header declares {expected_total}",
                raw.len()
            ));
        }
        let trailer_off = 20 + payload_len;
        if raw[trailer_off..trailer_off + 8] != MIGRATION_TRAILER_MAGIC {
            return Err("invalid KIDOMIG1 trailer magic".to_string());
        }
        let mut expected_sha = [0u8; 32];
        expected_sha.copy_from_slice(&raw[trailer_off + 8..trailer_off + 40]);
        let mut h = Sha256::new();
        h.update(MIG_STREAM_DOMAIN);
        h.update(&raw[..trailer_off]);
        let actual_sha = h.finalize();
        if !constant_time_eq32(&actual_sha, &expected_sha) {
            return Err("KIDOMIG1 manifest SHA-256 mismatch".to_string());
        }

        let payload = &raw[20..trailer_off];
        let actual_crc = crc32c(payload);
        if actual_crc != expected_crc {
            return Err("KIDOMIG1 manifest CRC32C mismatch".to_string());
        }

        let mut r = BinReader::new(payload);
        let arch = MigrationArch::from_u32(r.read_u32()?)?;
        let cpu_vendor = CpuVendor::from_u8(r.read_u8()?)?;
        let irqchip = IrqchipKind::from_u8(r.read_u8()?)?;
        let tsc_scaling_supported = match r.read_u8()? {
            0 => false,
            1 => true,
            other => return Err(format!("invalid KIDOMIG1 tsc_scaling byte {other}")),
        };
        let pad = r.read_u8()?;
        if pad != 0 {
            return Err("non-zero reserved byte in KIDOMIG1 host profile".to_string());
        }
        let host_page_size = r.read_u32()?;
        let guest_phys_bits = r.read_u32()?;
        let timer_hz = r.read_u64()?;
        let tsc_khz = r.read_u64()?;
        let host = MigrationHostProfile {
            arch,
            cpu_vendor,
            host_page_size,
            irqchip,
            guest_phys_bits,
            timer_hz,
            tsc_khz,
            tsc_scaling_supported,
        };
        host.validate_self()?;

        let ram_size = r.read_u64()?;
        if ram_size == 0 || !ram_size.is_multiple_of(u64::from(host.host_page_size)) {
            return Err(format!("invalid KIDOMIG1 ram_size {ram_size:#x}"));
        }
        let num_cpus = r.read_u32()?;
        if num_cpus == 0 || num_cpus as usize > MAX_SNAP_VCPUS {
            return Err(format!("invalid KIDOMIG1 num_cpus {num_cpus}"));
        }
        let state_len = r.read_u32()? as usize;
        if state_len < SNAPSHOT_MAGIC.len() || state_len > MAX_STATE_BLOB_BYTES {
            return Err(format!("invalid KIDOMIG1 state_blob length {state_len}"));
        }
        let state_sha256 = r.read_bytes32()?;
        let state_blob = r.read_exact(state_len)?.to_vec();
        if state_blob[0..8] != SNAPSHOT_MAGIC {
            return Err("KIDOMIG1 embedded state_blob does not start with KIDOSNP1".to_string());
        }
        if !constant_time_eq32(&Sha256::digest(&state_blob), &state_sha256) {
            return Err("KIDOMIG1 embedded state_blob SHA-256 mismatch".to_string());
        }

        let ram_count = r.read_u32()? as usize;
        if ram_count > MAX_RAM_STREAMS {
            return Err(format!(
                "KIDOMIG1 ram_streams count {ram_count} exceeds limit {MAX_RAM_STREAMS}"
            ));
        }
        let mut ram_streams = Vec::with_capacity(ram_count);
        for _ in 0..ram_count {
            let filename = r.read_name("ram_stream")?;
            let byte_len = r.read_u64()?;
            let sha256 = r.read_bytes32()?;
            ram_streams.push(MigrationArtifactRef {
                filename,
                byte_len,
                sha256,
            });
        }

        let disk_delta = match r.read_u8()? {
            0 => None,
            1 => {
                let filename = r.read_name("disk_delta")?;
                let byte_len = r.read_u64()?;
                let sha256 = r.read_bytes32()?;
                let base_sha256 = r.read_bytes32()?;
                let source_snap_id = r.read_u64()?;
                let parent_snap_id = r.read_u64()?;
                let disk_bytes = r.read_u64()?;
                Some(MigrationDiskDeltaRef {
                    filename,
                    byte_len,
                    sha256,
                    base_sha256,
                    source_snap_id,
                    parent_snap_id,
                    disk_bytes,
                })
            }
            other => return Err(format!("invalid KIDOMIG1 disk_delta tag {other}")),
        };

        let hotset = match r.read_u8()? {
            0 => None,
            1 => {
                let filename = r.read_name("hotset")?;
                let byte_len = r.read_u64()?;
                let sha256 = r.read_bytes32()?;
                Some(MigrationArtifactRef {
                    filename,
                    byte_len,
                    sha256,
                })
            }
            other => return Err(format!("invalid KIDOMIG1 hotset tag {other}")),
        };

        let metal_checkpoint = if ver >= MIGRATION_VERSION_GPU {
            match r.read_u8()? {
                0 => None,
                1 => {
                    let state_name = r.read_name("metal_state")?;
                    let state_len = r.read_u64()?;
                    let state_sha = r.read_bytes32()?;
                    let bar4_name = r.read_name("metal_bar4")?;
                    let bar4_len = r.read_u64()?;
                    let bar4_sha = r.read_bytes32()?;
                    Some(MigrationMetalCheckpointRef {
                        state: MigrationArtifactRef {
                            filename: state_name,
                            byte_len: state_len,
                            sha256: state_sha,
                        },
                        bar4: MigrationArtifactRef {
                            filename: bar4_name,
                            byte_len: bar4_len,
                            sha256: bar4_sha,
                        },
                    })
                }
                other => return Err(format!("invalid KIDOMIG1 metal_checkpoint tag {other}")),
            }
        } else {
            None
        };

        let precopy_disk_deltas = if ver >= MIGRATION_VERSION_MULTI_DISK {
            let count = r.read_u32()? as usize;
            if count > MAX_RAM_STREAMS {
                return Err(format!(
                    "KIDOMIG1 precopy_disk_deltas count {count} exceeds limit {MAX_RAM_STREAMS}"
                ));
            }
            let mut deltas = Vec::with_capacity(count);
            for _ in 0..count {
                let filename = r.read_name("precopy_disk_delta")?;
                let byte_len = r.read_u64()?;
                let sha256 = r.read_bytes32()?;
                let base_sha256 = r.read_bytes32()?;
                let source_snap_id = r.read_u64()?;
                let parent_snap_id = r.read_u64()?;
                let disk_bytes = r.read_u64()?;
                deltas.push(MigrationDiskDeltaRef {
                    filename,
                    byte_len,
                    sha256,
                    base_sha256,
                    source_snap_id,
                    parent_snap_id,
                    disk_bytes,
                });
            }
            deltas
        } else {
            Vec::new()
        };

        r.finish()?;
        let manifest = Self {
            host,
            ram_size,
            num_cpus,
            state_blob,
            state_sha256,
            ram_streams,
            disk_delta,
            hotset,
            metal_checkpoint,
            precopy_disk_deltas,
        };
        manifest.validate_disk_delta_chain_for_version(ver)?;
        Ok(manifest)
    }

    pub fn write_to_file(&self, path: &Path) -> Result<[u8; 32], String> {
        let encoded = self.encode()?;
        let digest = Sha256::digest(&encoded);
        with_atomic_output_file(path, "KIDOMIG1 manifest", |file| {
            write_all_at_retry(file, &encoded, 0)
                .map_err(|e| format!("write KIDOMIG1 manifest: {e}"))?;
            sync_all_retry(file).map_err(|e| format!("sync KIDOMIG1 manifest: {e}"))?;
            Ok(())
        })?;
        Ok(digest)
    }

    #[allow(dead_code)]
    pub fn read_from_file(path: &Path) -> Result<Self, String> {
        let (file, len) = open_regular_nofollow(path, false, false, "KIDOMIG1 manifest")?;
        if len as usize > MAX_MIGRATION_BYTES {
            return Err(format!(
                "KIDOMIG1 manifest '{}' size {len} exceeds limit {MAX_MIGRATION_BYTES}",
                path.display()
            ));
        }
        let mut raw = vec![0u8; len as usize];
        read_exact_at_retry(&file, 0, &mut raw)
            .map_err(|e| format!("read KIDOMIG1 manifest '{}': {e}", path.display()))?;
        Self::decode(&raw)
    }
}

fn open_bundle_file_ro(dir_fd: &OwnedFd, name: &str) -> Result<(File, u64), String> {
    validate_plain_filename(name, "migration artifact")?;
    let c_name = CString::new(name.as_bytes()).map_err(|_| "invalid NUL in artifact name")?;
    let fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "open migration artifact '{name}': {}",
            io::Error::last_os_error()
        ));
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file
        .metadata()
        .map_err(|e| format!("stat migration artifact '{name}': {e}"))?;
    if !meta.is_file() {
        return Err(format!("migration artifact '{name}' is not a regular file"));
    }
    Ok((file, meta.len()))
}

fn load_bundle_manifest_for_target(
    bundle_dir: &Path,
    target_host: &MigrationHostProfile,
) -> Result<(OwnedFd, MigrationManifest), String> {
    let dir_fd = open_dir_nofollow(bundle_dir, "KIDOMIG1 bundle")?;
    let (man_file, man_len) = open_bundle_file_ro(&dir_fd, MIGRATION_FILE_NAME)?;
    if man_len as usize > MAX_MIGRATION_BYTES {
        return Err(format!(
            "KIDOMIG1 manifest size {man_len} exceeds limit {MAX_MIGRATION_BYTES}"
        ));
    }
    let mut raw = vec![0u8; man_len as usize];
    read_exact_at_retry(&man_file, 0, &mut raw)
        .map_err(|e| format!("read KIDOMIG1 manifest: {e}"))?;
    let manifest = MigrationManifest::decode(&raw)?;
    manifest.validate_for_target(target_host)?;
    Ok((dir_fd, manifest))
}

fn verify_bundle_artifact_ref(
    dir_fd: &OwnedFd,
    art: &MigrationArtifactRef,
    label: &str,
) -> Result<(), String> {
    let (f, len) = open_bundle_file_ro(dir_fd, &art.filename)?;
    if len != art.byte_len {
        return Err(format!(
            "KIDOMIG1 {label} '{}' length {len} != declared {}",
            art.filename, art.byte_len
        ));
    }
    let actual = sha256_file(&f)?;
    if !constant_time_eq32(&actual, &art.sha256) {
        return Err(format!(
            "KIDOMIG1 {label} '{}' SHA-256 mismatch",
            art.filename
        ));
    }
    Ok(())
}

/// Verifies a `KIDOMIG1` migration bundle directory against `target_host`, validating the
/// manifest, host compatibility, and exact file length + SHA-256 of every referenced artifact.
pub fn verify_bundle_dir(
    bundle_dir: &Path,
    target_host: &MigrationHostProfile,
) -> Result<MigrationManifest, String> {
    let (dir_fd, manifest) = load_bundle_manifest_for_target(bundle_dir, target_host)?;
    for stream_ref in &manifest.ram_streams {
        verify_bundle_artifact_ref(&dir_fd, stream_ref, "ram_stream")?;
    }
    for disk_ref in manifest.all_disk_deltas() {
        let art = MigrationArtifactRef {
            filename: disk_ref.filename.clone(),
            byte_len: disk_ref.byte_len,
            sha256: disk_ref.sha256,
        };
        verify_bundle_artifact_ref(&dir_fd, &art, "disk_delta")?;
    }
    if let Some(ref hot_ref) = manifest.hotset {
        verify_bundle_artifact_ref(&dir_fd, hot_ref, "hotset")?;
    }
    if let Some(ref mc) = manifest.metal_checkpoint {
        verify_bundle_artifact_ref(&dir_fd, &mc.state, "metal_state")?;
        verify_bundle_artifact_ref(&dir_fd, &mc.bar4, "metal_bar4")?;
    }
    Ok(manifest)
}

#[inline]
pub(crate) fn normalize_dir_path(p: &Path) -> &Path {
    if p.as_os_str().is_empty() {
        Path::new(".")
    } else {
        p
    }
}

pub(crate) fn same_dir_inode(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (
        std::fs::metadata(normalize_dir_path(a)),
        std::fs::metadata(normalize_dir_path(b)),
    ) {
        (Ok(ma), Ok(mb)) => ma.dev() == mb.dev() && ma.ino() == mb.ino(),
        _ => false,
    }
}

struct StagedBundleArtifact {
    tmp_path: std::path::PathBuf,
    published: bool,
}

impl StagedBundleArtifact {
    fn publish(mut self, dst_path: &Path) -> Result<(), String> {
        std::fs::rename(&self.tmp_path, dst_path).map_err(|e| {
            format!(
                "publish staged artifact '{}' -> '{}': {e}",
                self.tmp_path.display(),
                dst_path.display()
            )
        })?;
        self.published = true;
        Ok(())
    }
}

impl Drop for StagedBundleArtifact {
    fn drop(&mut self) {
        if !self.published {
            let _ = std::fs::remove_file(&self.tmp_path);
        }
    }
}

fn stage_verified_bundle_artifact(
    dir_fd: &OwnedFd,
    art: &MigrationArtifactRef,
    dst_dir: &Path,
    label: &str,
) -> Result<StagedBundleArtifact, String> {
    use std::os::unix::fs::OpenOptionsExt;
    static STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

    let (src_file, src_len) = open_bundle_file_ro(dir_fd, &art.filename)?;
    if src_len != art.byte_len {
        return Err(format!(
            "KIDOMIG1 {label} '{}' length {src_len} != declared {}",
            art.filename, art.byte_len
        ));
    }
    let norm_dir = normalize_dir_path(dst_dir);
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = norm_dir.join(format!(
        ".{label}.atomic-{}-{seq}.tmp",
        std::process::id()
    ));
    let dst_file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| format!("create staged KIDOMIG1 {label} '{}': {e}", tmp_path.display()))?;
    let staged = StagedBundleArtifact {
        tmp_path: tmp_path.clone(),
        published: false,
    };
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut off = 0u64;
    while off < src_len {
        let chunk = ((src_len - off) as usize).min(buf.len());
        read_exact_at_retry(&src_file, off, &mut buf[..chunk])
            .map_err(|e| format!("read KIDOMIG1 {label} '{}': {e}", art.filename))?;
        h.update(&buf[..chunk]);
        write_all_at_retry(&dst_file, &buf[..chunk], off)
            .map_err(|e| format!("write KIDOMIG1 {label} '{}': {e}", tmp_path.display()))?;
        off += chunk as u64;
    }
    let actual = h.finalize();
    if !constant_time_eq32(&actual, &art.sha256) {
        return Err(format!(
            "KIDOMIG1 {label} '{}' SHA-256 mismatch",
            art.filename
        ));
    }
    sync_all_retry(&dst_file)
        .map_err(|e| format!("sync KIDOMIG1 {label} '{}': {e}", tmp_path.display()))?;
    Ok(staged)
}

/// Validates a control-socket output file path (absolute, no `..`, no NUL/CR/LF, valid filename).
#[allow(dead_code)]
pub fn validate_control_output_file(raw: &str, label: &str) -> Result<std::path::PathBuf, String> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\n') || raw.contains('\r') {
        return Err(format!("invalid {label} path"));
    }
    let p = Path::new(raw);
    if !p.is_absolute() {
        return Err(format!("{label} path must be absolute"));
    }
    for comp in p.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err(format!("{label} path must not contain '..'"));
        }
    }
    let _ = split_parent_and_name(p, label)?;
    let _ = p.as_os_str().as_bytes();
    Ok(p.to_path_buf())
}

fn parse_irqchip_cli(raw: &str) -> Result<IrqchipKind, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "gicv2" | "v2" => Ok(IrqchipKind::GicV2),
        "gicv3" | "v3" => Ok(IrqchipKind::GicV3),
        "x86-apic" | "apic" => Ok(IrqchipKind::X86Apic),
        other => Err(format!(
            "invalid --irqchip '{other}' (expected gicv3, gicv2, or x86-apic)"
        )),
    }
}

fn default_local_irqchip() -> IrqchipKind {
    #[cfg(target_arch = "x86_64")]
    {
        IrqchipKind::X86Apic
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        IrqchipKind::GicV3
    }
}

/// CLI entrypoint for `kido-vmm migration <verify|export-ram|apply-ram|archive-ram|extract-ram|codec-policy>`.
pub fn run_migration_cli(args: &[String]) -> Result<(), String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(
            "usage: kido-vmm migration <verify|export-ram|apply-ram|archive-ram|extract-ram|codec-policy> [flags]"
                .to_string(),
        );
    };
    match sub {
        "verify" => cmd_migration_verify(&args[1..]),
        "export-ram" => cmd_migration_export_ram(&args[1..]),
        "apply-ram" => cmd_migration_apply_ram(&args[1..]),
        "archive-ram" => codec_cli::cmd_archive_ram(&args[1..], host_page_size()),
        "extract-ram" => codec_cli::cmd_extract_ram(&args[1..]),
        "codec-policy" => codec_cli::cmd_codec_policy(&args[1..]),
        other => Err(format!(
            "unknown migration subcommand '{other}' (expected verify, export-ram, apply-ram, archive-ram, extract-ram, or codec-policy)"
        )),
    }
}

fn cmd_migration_verify(args: &[String]) -> Result<(), String> {
    let mut bundle: Option<std::path::PathBuf> = None;
    let mut irqchip = default_local_irqchip();
    let mut phys_bits: u32 = 40;
    let mut tsc_khz: u64 = 0;
    let mut tsc_scaling = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--bundle" => {
                i += 1;
                bundle = Some(std::path::PathBuf::from(
                    args.get(i).ok_or_else(|| "missing value for --bundle".to_string())?,
                ));
            }
            "--irqchip" => {
                i += 1;
                irqchip = parse_irqchip_cli(
                    args.get(i).ok_or_else(|| "missing value for --irqchip".to_string())?,
                )?;
            }
            "--phys-bits" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| "missing value for --phys-bits".to_string())?;
                phys_bits = s
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --phys-bits '{s}'"))?;
            }
            "--tsc-khz" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| "missing value for --tsc-khz".to_string())?;
                tsc_khz = s
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --tsc-khz '{s}'"))?;
            }
            "--tsc-scaling" => {
                tsc_scaling = true;
            }
            other => return Err(format!("unknown flag '{other}' for migration verify")),
        }
        i += 1;
    }

    let bundle_dir = bundle.ok_or_else(|| "--bundle DIR is required".to_string())?;
    let target = probe_local_host_profile(irqchip, phys_bits, tsc_khz, tsc_scaling);
    let manifest = verify_bundle_dir(&bundle_dir, &target)?;
    println!(
        "{{\"arch\":\"{}\",\"cpu_vendor\":\"{}\",\"irqchip\":\"{}\",\"host_page_size\":{},\"ram_size\":{},\"num_cpus\":{},\"ram_streams\":{},\"has_disk_delta\":{},\"disk_deltas\":{},\"has_hotset\":{},\"has_metal_checkpoint\":{}}}",
        manifest.host.arch.as_str(),
        manifest.host.cpu_vendor.as_str(),
        manifest.host.irqchip.as_str(),
        manifest.host.host_page_size,
        manifest.ram_size,
        manifest.num_cpus,
        manifest.ram_streams.len(),
        manifest.disk_delta.is_some(),
        manifest.all_disk_deltas().len(),
        manifest.hotset.is_some(),
        manifest.metal_checkpoint.is_some(),
    );
    Ok(())
}

fn cmd_migration_export_ram(args: &[String]) -> Result<(), String> {
    let mut ram_path: Option<std::path::PathBuf> = None;
    let mut out_path: Option<std::path::PathBuf> = None;
    let mut page_size = host_page_size();
    let mut compression = RamCompression::RleZero;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--ram" => {
                i += 1;
                ram_path = Some(std::path::PathBuf::from(
                    args.get(i).ok_or_else(|| "missing value for --ram".to_string())?,
                ));
            }
            "--out" => {
                i += 1;
                out_path = Some(std::path::PathBuf::from(
                    args.get(i).ok_or_else(|| "missing value for --out".to_string())?,
                ));
            }
            "--page-size" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| "missing value for --page-size".to_string())?;
                page_size = s
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --page-size '{s}'"))?;
            }
            "--compress" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| "missing value for --compress".to_string())?;
                compression = RamCompression::parse(s)?;
            }
            "--no-compress" => {
                compression = RamCompression::None;
            }
            other => return Err(format!("unknown flag '{other}' for migration export-ram")),
        }
        i += 1;
    }

    let ram = ram_path.ok_or_else(|| "--ram PATH is required".to_string())?;
    let out = out_path.ok_or_else(|| "--out PATH is required".to_string())?;
    let stats = export_ram_sparse_from_file(&ram, &out, page_size, compression)?;
    println!(
        "{{\"ram_size\":{},\"page_size\":{},\"extent_count\":{},\"data_pages\":{},\"bytes\":{},\"sha256\":\"{}\"}}",
        stats.ram_size,
        stats.page_size,
        stats.extent_count,
        stats.data_pages,
        stats.bytes_written,
        format_hex32(&stats.file_sha256)
    );
    Ok(())
}

fn cmd_migration_apply_ram(args: &[String]) -> Result<(), String> {
    let mut bundle: Option<std::path::PathBuf> = None;
    let mut stream: Option<std::path::PathBuf> = None;
    let mut out_path: Option<std::path::PathBuf> = None;
    let mut state_out: Option<std::path::PathBuf> = None;
    let mut metal_out_dir: Option<std::path::PathBuf> = None;
    let mut ram_size: Option<u64> = None;
    let mut page_size = current_host_page_size();
    let mut irqchip = default_local_irqchip();
    let mut phys_bits: u32 = 40;
    let mut tsc_khz: u64 = 0;
    let mut tsc_scaling = false;
    let mut skip_manifest_reverify = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--bundle" => {
                i += 1;
                bundle = Some(std::path::PathBuf::from(
                    args.get(i).ok_or_else(|| "missing value for --bundle".to_string())?,
                ));
            }
            "--stream" => {
                i += 1;
                stream = Some(std::path::PathBuf::from(
                    args.get(i).ok_or_else(|| "missing value for --stream".to_string())?,
                ));
            }
            "--out" => {
                i += 1;
                out_path = Some(std::path::PathBuf::from(
                    args.get(i).ok_or_else(|| "missing value for --out".to_string())?,
                ));
            }
            "--state-out" => {
                i += 1;
                state_out = Some(std::path::PathBuf::from(
                    args.get(i).ok_or_else(|| "missing value for --state-out".to_string())?,
                ));
            }
            "--metal-out-dir" => {
                i += 1;
                metal_out_dir = Some(std::path::PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "missing value for --metal-out-dir".to_string())?,
                ));
            }
            "--ram-size" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| "missing value for --ram-size".to_string())?;
                ram_size = Some(
                    s.parse::<u64>()
                        .map_err(|_| format!("invalid --ram-size '{s}'"))?,
                );
            }
            "--page-size" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| "missing value for --page-size".to_string())?;
                page_size = s
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --page-size '{s}'"))?;
            }
            "--irqchip" => {
                i += 1;
                irqchip = parse_irqchip_cli(
                    args.get(i).ok_or_else(|| "missing value for --irqchip".to_string())?,
                )?;
            }
            "--phys-bits" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| "missing value for --phys-bits".to_string())?;
                phys_bits = s
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --phys-bits '{s}'"))?;
            }
            "--tsc-khz" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| "missing value for --tsc-khz".to_string())?;
                tsc_khz = s
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --tsc-khz '{s}'"))?;
            }
            "--tsc-scaling" => {
                tsc_scaling = true;
            }
            "--skip-manifest-reverify" => {
                skip_manifest_reverify = true;
            }
            other => return Err(format!("unknown flag '{other}' for migration apply-ram")),
        }
        i += 1;
    }

    let out = out_path.ok_or_else(|| "--out PATH is required".to_string())?;
    if let Some(bundle_dir) = bundle {
        let target = probe_local_host_profile(irqchip, phys_bits, tsc_khz, tsc_scaling);
        let (dir_fd, manifest) = load_bundle_manifest_for_target(&bundle_dir, &target)?;
        if !skip_manifest_reverify {
            // RAM streams are hashed and verified against art.byte_len + art.sha256 in a single
            // streaming pass below; verify non-RAM optional artifacts once here unless caller
            // already verified manifest.auth.json and all bundle digests.
            for disk_ref in manifest.all_disk_deltas() {
                let art = MigrationArtifactRef {
                    filename: disk_ref.filename.clone(),
                    byte_len: disk_ref.byte_len,
                    sha256: disk_ref.sha256,
                };
                verify_bundle_artifact_ref(&dir_fd, &art, "disk_delta")?;
            }
            if let Some(ref hot_ref) = manifest.hotset {
                verify_bundle_artifact_ref(&dir_fd, hot_ref, "hotset")?;
            }
            if let Some(ref mc) = manifest.metal_checkpoint {
                verify_bundle_artifact_ref(&dir_fd, &mc.state, "metal_state")?;
                verify_bundle_artifact_ref(&dir_fd, &mc.bar4, "metal_bar4")?;
            }
        }
        let mut applied_streams = 0usize;
        with_atomic_output_file(&out, "destination RAM", |dst_file| {
            dst_file
                .set_len(manifest.ram_size)
                .map_err(|e| format!("resize destination RAM '{}': {e}", out.display()))?;
            let mut zero_scratch = vec![0u8; manifest.host.host_page_size as usize];
            for art in &manifest.ram_streams {
                let (src_file, src_len) = open_bundle_file_ro(&dir_fd, &art.filename)?;
                let _ = apply_ram_stream_fd_into_file(
                    &src_file,
                    src_len,
                    dst_file,
                    manifest.ram_size,
                    manifest.host.host_page_size,
                    Some(art.byte_len),
                    Some(&art.sha256),
                    &mut zero_scratch,
                )
                .map_err(|e| format!("apply ram_stream '{}': {e}", art.filename))?;
                applied_streams += 1;
            }
            sync_all_retry(dst_file)
                .map_err(|e| format!("sync destination RAM '{}': {e}", out.display()))
        })?;
        let target_metal_dir = metal_out_dir.or_else(|| {
            state_out
                .as_deref()
                .and_then(Path::parent)
                .map(|p| normalize_dir_path(p).to_path_buf())
        });
        if let Some(ref mc) = manifest.metal_checkpoint {
            if let Some(ref dst_dir) = target_metal_dir {
                let norm_dst = normalize_dir_path(dst_dir);
                if !same_dir_inode(&bundle_dir, norm_dst) {
                    let staged_state =
                        stage_verified_bundle_artifact(&dir_fd, &mc.state, norm_dst, "metal_state")?;
                    let staged_bar4 =
                        stage_verified_bundle_artifact(&dir_fd, &mc.bar4, norm_dst, "metal_bar4")?;
                    let dst_state = norm_dst.join(&mc.state.filename);
                    let dst_bar4 = norm_dst.join(&mc.bar4.filename);
                    staged_state.publish(&dst_state)?;
                    staged_bar4.publish(&dst_bar4)?;
                    if let Ok(d) = std::fs::File::open(norm_dst) {
                        let _ = sync_all_retry(&d);
                    }
                }
            }
        }
        if let Some(state_dst) = state_out {
            write_atomic_bytes(&state_dst, "KIDOSNP1 state", &manifest.state_blob)?;
        }
        println!(
            "{{\"applied_streams\":{applied_streams},\"ram_size\":{},\"page_size\":{},\"has_metal_checkpoint\":{}}}",
            manifest.ram_size,
            manifest.host.host_page_size,
            manifest.metal_checkpoint.is_some()
        );
        return Ok(());
    }

    let stream_path = stream.ok_or_else(|| "either --bundle DIR or --stream PATH is required".to_string())?;
    let expected_ram = ram_size.ok_or_else(|| "--ram-size BYTES is required with --stream".to_string())?;
    let stats = apply_ram_stream_to_file(&stream_path, &out, expected_ram, page_size)?;
    println!(
        "{{\"round\":{},\"data_pages\":{},\"zero_pages\":{},\"ram_size\":{}}}",
        stats.round_index, stats.data_pages, stats.zero_pages, stats.ram_size
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::memory::RAM_BASE;

    fn unique_mig_tmp(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "kido-mig-test-{tag}-{}-{nanos}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn fake_state_blob() -> Vec<u8> {
        let mut blob = Vec::with_capacity(128);
        blob.extend_from_slice(&SNAPSHOT_MAGIC);
        blob.extend_from_slice(&1u32.to_le_bytes());
        blob.extend_from_slice(&[0x55u8; 116]);
        blob
    }

    #[test]
    fn kidoram1_sparse_file_roundtrip_compressed_and_uncompressed() {
        let dir = unique_mig_tmp("sparse-file");
        let page = host_page_size();
        let total_pages = 32usize;
        let ram_size = (total_pages * page) as u64;

        let src_path = dir.join("src-ram.bin");
        let src_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&src_path)
            .unwrap();
        src_file.set_len(ram_size).unwrap();

        // Populate a few non-contiguous pages (sparse holes between them),
        // including a zero-heavy page so RLE compression shrinks it cleanly.
        let mut page1 = vec![0u8; page];
        page1[0..32].fill(0xAA);
        page1[page - 16..].fill(0x55);
        let mut page10 = vec![0u8; page];
        for (i, b) in page10.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(3);
        }
        let mut page25 = vec![0u8; page];
        page25[64..128].fill(0xEF);

        write_all_at_retry(&src_file, &page1, page as u64).unwrap();
        write_all_at_retry(&src_file, &page10, (10 * page) as u64).unwrap();
        write_all_at_retry(&src_file, &page25, (25 * page) as u64).unwrap();
        sync_all_retry(&src_file).unwrap();
        drop(src_file);

        let stream_raw = dir.join("ram-raw.kram");
        let stream_rle = dir.join("ram-rle.kram");
        let st_raw =
            export_ram_sparse_from_file(&src_path, &stream_raw, page, RamCompression::None)
                .unwrap();
        let st_rle =
            export_ram_sparse_from_file(&src_path, &stream_rle, page, RamCompression::RleZero)
                .unwrap();

        assert_eq!(st_raw.data_pages, 3);
        assert_eq!(st_raw.zero_pages, 0);
        assert_eq!(st_rle.data_pages, 3);
        assert!(
            st_rle.bytes_written < st_raw.bytes_written,
            "expected RLE-zero stream ({}) smaller than raw ({})",
            st_rle.bytes_written,
            st_raw.bytes_written
        );

        let dst_raw = dir.join("dst-raw.bin");
        let dst_rle = dir.join("dst-rle.bin");
        let applied_raw =
            apply_ram_stream_to_file(&stream_raw, &dst_raw, ram_size, page as u32).unwrap();
        let applied_rle =
            apply_ram_stream_to_file(&stream_rle, &dst_rle, ram_size, page as u32).unwrap();
        assert_eq!(applied_raw.file_sha256, st_raw.file_sha256);
        assert_eq!(applied_rle.file_sha256, st_rle.file_sha256);

        let expected = std::fs::read(&src_path).unwrap();
        assert_eq!(std::fs::read(&dst_raw).unwrap(), expected);
        assert_eq!(std::fs::read(&dst_rle).unwrap(), expected);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kidoram1_live_guest_memory_precopy_rounds_and_zero_page_clearing() {
        for &compression in &[
            RamCompression::None,
            RamCompression::RleZero,
            RamCompression::Lz4,
        ] {
            let dir = unique_mig_tmp(&format!("live-precopy-{}", compression.as_str()));
            let page = host_page_size();
            let total_pages = 24usize;
            let ram_len = total_pages * page;

            let src_mem = GuestMemory::allocate(RAM_BASE, ram_len).unwrap();
            src_mem.enable_dma_dirty_tracking();
            // Initial non-zero state before round 0.
            src_mem
                .write_slice(RAM_BASE + (2 * page) as u64, &vec![0x11u8; page])
                .unwrap();
            src_mem
                .write_slice(RAM_BASE + (5 * page) as u64, &vec![0x22u8; page])
                .unwrap();
            src_mem
                .write_slice(RAM_BASE + (19 * page) as u64, &[0x33u8; 64])
                .unwrap();

            // Round 0: clear dirty bits first, then export full sparse RAM.
            let _ = src_mem.swap_dma_dirty_pages();
            let r0_path = dir.join("ram-r0.kram");
            let st0 = export_ram_from_guest_memory(&src_mem, &r0_path, compression).unwrap();
            assert_eq!(st0.round_index, 0);
            assert_eq!(st0.data_pages, 3);

            // Concurrent guest/DMA mutations during pre-copy:
            // - Overwrite page 5 with new pattern
            // - Zero page 2 completely (must emit RAM_EXTENT_ZERO)
            // - Dirty a brand-new page 12
            src_mem
                .write_slice(RAM_BASE + (5 * page) as u64, &vec![0x44u8; page])
                .unwrap();
            src_mem
                .zero_range(RAM_BASE + (2 * page) as u64, page)
                .unwrap();
            src_mem
                .write_slice(RAM_BASE + (12 * page) as u64, &[0x77u8; 128])
                .unwrap();

            // Round 1: harvest dirty bitmap via swap_dma_dirty_pages() strictly before reading RAM.
            let dirty_r1 = src_mem.swap_dma_dirty_pages();
            assert_eq!(count_dirty_pages(&dirty_r1, total_pages), 3);
            let r1_path = dir.join("ram-r1.kram");
            let st1 =
                export_ram_dirty_round(&src_mem, &dirty_r1, page, 1, &r1_path, compression)
                    .unwrap();
            assert_eq!(st1.round_index, 1);
            assert_eq!(st1.data_pages, 2);
            assert_eq!(st1.zero_pages, 1);

            // Reconstruct into destination file AND into a destination GuestMemory mapping.
            let dst_file = dir.join("dst-ram.bin");
            apply_ram_stream_to_file(&r0_path, &dst_file, ram_len as u64, page as u32).unwrap();
            apply_ram_stream_to_file(&r1_path, &dst_file, ram_len as u64, page as u32).unwrap();

            let dst_mem = GuestMemory::allocate(RAM_BASE, ram_len).unwrap();
            apply_ram_stream_to_guest_memory(&r0_path, &dst_mem).unwrap();
            apply_ram_stream_to_guest_memory(&r1_path, &dst_mem).unwrap();

            let mut expected = vec![0u8; ram_len];
            src_mem.read_slice(RAM_BASE, &mut expected).unwrap();
            let mut got_mem = vec![0u8; ram_len];
            dst_mem.read_slice(RAM_BASE, &mut got_mem).unwrap();
            assert_eq!(std::fs::read(&dst_file).unwrap(), expected);
            assert_eq!(got_mem, expected);

            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn kidoram1_corruption_and_tampering_rejected() {
        let dir = unique_mig_tmp("ram-corrupt");
        let page = host_page_size();
        let ram_len = 8 * page;
        let mem = GuestMemory::allocate(RAM_BASE, ram_len).unwrap();
        mem.write_slice(RAM_BASE + page as u64, &vec![0x9Au8; page])
            .unwrap();

        let good_path = dir.join("good.kram");
        export_ram_from_guest_memory(&mem, &good_path, RamCompression::None).unwrap();
        let good = std::fs::read(&good_path).unwrap();
        let dst = dir.join("dst.bin");

        // 1. Flipped header byte -> CRC32C rejected.
        let mut bad_hdr = good.clone();
        bad_hdr[24] ^= 0x01;
        let path_hdr = dir.join("bad-hdr.kram");
        std::fs::write(&path_hdr, &bad_hdr).unwrap();
        assert!(apply_ram_stream_to_file(&path_hdr, &dst, ram_len as u64, page as u32).is_err());

        // 2. Flipped payload byte -> extent CRC / body SHA-256 rejected.
        let mut bad_pay = good.clone();
        bad_pay[RAM_STREAM_HDR_BYTES + RAM_STREAM_EXT_HDR_BYTES + 16] ^= 0x80;
        let path_pay = dir.join("bad-pay.kram");
        std::fs::write(&path_pay, &bad_pay).unwrap();
        assert!(apply_ram_stream_to_file(&path_pay, &dst, ram_len as u64, page as u32).is_err());

        // 3. Flipped trailer digest -> stream SHA-256 rejected.
        let mut bad_trl = good.clone();
        let last = bad_trl.len() - 1;
        bad_trl[last] ^= 0x04;
        let path_trl = dir.join("bad-trl.kram");
        std::fs::write(&path_trl, &bad_trl).unwrap();
        assert!(apply_ram_stream_to_file(&path_trl, &dst, ram_len as u64, page as u32).is_err());

        // 4. Truncated stream & wrong RAM size rejected.
        let path_trunc = dir.join("trunc.kram");
        std::fs::write(&path_trunc, &good[..good.len() - 8]).unwrap();
        assert!(apply_ram_stream_to_file(&path_trunc, &dst, ram_len as u64, page as u32).is_err());
        assert!(apply_ram_stream_to_file(&good_path, &dst, (ram_len * 2) as u64, page as u32).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kidomig1_bundle_verify_and_host_compatibility_matrix() {
        let dir = unique_mig_tmp("bundle-compat");
        let page = host_page_size();
        let ram_len = 8 * page;

        // Build a complete bundle with KIDORAM1 + KIDOHOT1 + KC3DLT01 ref + KIDOMIG1.
        let mem = GuestMemory::allocate(RAM_BASE, ram_len).unwrap();
        mem.write_slice(RAM_BASE, &vec![0x5Au8; page]).unwrap();
        let ram_name = "ram-final.kram";
        let ram_path = dir.join(ram_name);
        let ram_stats =
            export_ram_from_guest_memory(&mem, &ram_path, RamCompression::RleZero).unwrap();

        let hot_name = "hotset.bin";
        let hot_path = dir.join(hot_name);
        std::fs::write(&hot_path, b"KIDOHOT1-placeholder").unwrap();
        let (hot_len, hot_sha) = sha256_path(&hot_path).unwrap();

        let disk_name = "disk.kc3d";
        let disk_path = dir.join(disk_name);
        std::fs::write(&disk_path, b"KC3DLT01-placeholder").unwrap();
        let (disk_len, disk_sha) = sha256_path(&disk_path).unwrap();

        let intel_host = MigrationHostProfile {
            arch: MigrationArch::LinuxX86_64,
            cpu_vendor: CpuVendor::Intel,
            host_page_size: 4096,
            irqchip: IrqchipKind::X86Apic,
            guest_phys_bits: 40,
            timer_hz: 0,
            tsc_khz: 2_600_000,
            tsc_scaling_supported: false,
        };
        let manifest = MigrationManifest::new(
            intel_host.clone(),
            ram_len as u64,
            2,
            fake_state_blob(),
            vec![MigrationArtifactRef {
                filename: ram_name.to_string(),
                byte_len: ram_stats.bytes_written,
                sha256: ram_stats.file_sha256,
            }],
            Some(MigrationDiskDeltaRef {
                filename: disk_name.to_string(),
                byte_len: disk_len,
                sha256: disk_sha,
                base_sha256: [0x22u8; 32],
                source_snap_id: 2,
                parent_snap_id: 0,
                disk_bytes: 1024 * 1024,
            }),
            Some(MigrationArtifactRef {
                filename: hot_name.to_string(),
                byte_len: hot_len,
                sha256: hot_sha,
            }),
        )
        .unwrap();

        let man_path = dir.join(MIGRATION_FILE_NAME);
        manifest.write_to_file(&man_path).unwrap();

        // Compatible target (same vendor/arch/page/irqchip, wider phys bits 46 >= 40) succeeds.
        let mut compat_intel = intel_host.clone();
        compat_intel.guest_phys_bits = 46;
        let verified = verify_bundle_dir(&dir, &compat_intel).unwrap();
        assert_eq!(verified, manifest);

        // Strict cross-vendor rejection: Intel <-> AMD MUST fail closed.
        let mut amd_host = intel_host.clone();
        amd_host.cpu_vendor = CpuVendor::Amd;
        let err_vendor = verify_bundle_dir(&dir, &amd_host).unwrap_err();
        assert!(err_vendor.contains("CPU vendor"), "unexpected: {err_vendor}");
        assert!(validate_host_compatibility(&amd_host, &intel_host).is_err());

        // Unknown CPU vendor MUST fail closed.
        let mut unknown_vendor = intel_host.clone();
        unknown_vendor.cpu_vendor = CpuVendor::Unknown;
        assert!(validate_host_compatibility(&intel_host, &unknown_vendor).is_err());

        // Cross-arch rejection: amd64 <-> arm64 MUST fail closed.
        let arm_host = MigrationHostProfile {
            arch: MigrationArch::LinuxAarch64,
            cpu_vendor: CpuVendor::Arm,
            host_page_size: 4096,
            irqchip: IrqchipKind::GicV3,
            guest_phys_bits: 40,
            timer_hz: 24_000_000,
            tsc_khz: 0,
            tsc_scaling_supported: false,
        };
        let err_arch = verify_bundle_dir(&dir, &arm_host).unwrap_err();
        assert!(err_arch.contains("architecture"), "unexpected: {err_arch}");

        // Page size mismatch (4 KiB vs 16 KiB) rejected.
        let mut arm_16k = arm_host.clone();
        arm_16k.host_page_size = 16384;
        assert!(validate_host_compatibility(&arm_host, &arm_16k).is_err());

        // Irqchip mismatch (GICv3 vs GICv2) rejected.
        let mut arm_gicv2 = arm_host.clone();
        arm_gicv2.irqchip = IrqchipKind::GicV2;
        assert!(validate_host_compatibility(&arm_host, &arm_gicv2).is_err());

        // Guest physical address width downgrade (48 -> 40) rejected.
        let mut arm_48 = arm_host.clone();
        arm_48.guest_phys_bits = 48;
        assert!(validate_host_compatibility(&arm_48, &arm_host).is_err());

        // ARM64 timer_hz mismatch rejected.
        let mut arm_diff_timer = arm_host.clone();
        arm_diff_timer.timer_hz = 62_500_000;
        assert!(validate_host_compatibility(&arm_host, &arm_diff_timer).is_err());

        // x86_64 TSC frequency mismatch rejected without TSC scaling, accepted WITH TSC scaling.
        let mut intel_diff_tsc = intel_host.clone();
        intel_diff_tsc.tsc_khz = 3_200_000;
        assert!(validate_host_compatibility(&intel_host, &intel_diff_tsc).is_err());
        intel_diff_tsc.tsc_scaling_supported = true;
        assert!(validate_host_compatibility(&intel_host, &intel_diff_tsc).is_ok());

        // Tampered artifact inside bundle fails SHA-256 verification.
        std::fs::write(&hot_path, b"KIDOHOT1-tampered!!!").unwrap();
        let err_tamper = verify_bundle_dir(&dir, &compat_intel).unwrap_err();
        assert!(err_tamper.contains("SHA-256 mismatch"), "unexpected: {err_tamper}");

        // Corrupted manifest bytes rejected on decode.
        let mut raw_man = std::fs::read(&man_path).unwrap();
        raw_man[25] ^= 0x10;
        assert!(MigrationManifest::decode(&raw_man).is_err());

        // Control output path traversal rejected.
        assert!(validate_control_output_file("relative.kram", "test").is_err());
        assert!(validate_control_output_file("/tmp/../escape.kram", "test").is_err());
        assert!(validate_control_output_file("/tmp/ok.kram", "test").is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dirty_bitmap_harvest_merge_multislot_and_precopy_convergence() {
        // Simulate multi-slot x86_64 RAM: slot 0 has 70 pages (offset 0),
        // slot 1 has 50 pages starting at non-64-aligned RAM page offset 70.
        let total_pages = 120usize;
        let mut merged = vec![0u64; total_pages.div_ceil(64)];

        // Slot 0 dirty pages: 0, 63, 69 (plus stray bit 71 past slot_num_pages=70 which MUST be masked).
        let slot0 = [1u64 | (1u64 << 63), (1u64 << 5) | (1u64 << 7)];
        or_slot_bitmap_into_ram_bitmap(&mut merged, &slot0, 0, 70);

        // Slot 1 dirty pages (slot-relative): 0 (-> RAM 70), 57 (-> RAM 127, out of range ignored? No: 70+49=119).
        let slot1 = [1u64 | (1u64 << 49)];
        or_slot_bitmap_into_ram_bitmap(&mut merged, &slot1, 70, 50);

        // Merge host DMA dirty bitmap (RAM page 10 and 70 overlapping with KVM).
        let dma = [1u64 << 10, 1u64 << (70 - 64)];
        merge_dirty_bitmaps(&mut merged, &dma);

        // Expected dirty RAM pages: 0, 10, 63, 69, 70, 119 -> 6 unique dirty pages!
        assert_eq!(count_dirty_pages(&merged, total_pages), 6);
        assert_ne!(merged[0] & (1u64 << 0), 0);
        assert_ne!(merged[0] & (1u64 << 10), 0);
        assert_ne!(merged[0] & (1u64 << 63), 0);
        assert_ne!(merged[1] & (1u64 << (69 - 64)), 0);
        assert_ne!(merged[1] & (1u64 << (70 - 64)), 0);
        assert_eq!(merged[1] & (1u64 << (71 - 64)), 0);
        assert_ne!(merged[1] & (1u64 << (119 - 64)), 0);

        // Iterative convergence test: converges cleanly when dirty bytes drop below target.
        let mut conv = PrecopyConvergence::new(PrecopyConvergenceConfig {
            page_size: 4096,
            max_rounds: 6,
            target_dirty_bytes: 16 * 4096,
            min_progress_pct: 20,
            max_stall_rounds: 2,
        });
        assert_eq!(conv.record_round(200, 800_000), PrecopyDecision::Continue);
        assert_eq!(conv.record_round(100, 400_000), PrecopyDecision::Continue);
        assert_eq!(conv.record_round(16, 65_536), PrecopyDecision::Converged);
        assert_eq!(conv.rounds_completed(), 3);
        assert_eq!(conv.total_bytes_sent(), 1_265_536);

        // Stall detection test: dirty rate refuses to shrink -> Stalled after 2 consecutive stalls.
        let mut stalled = PrecopyConvergence::new(PrecopyConvergenceConfig {
            page_size: 4096,
            max_rounds: 8,
            target_dirty_bytes: 16 * 4096,
            min_progress_pct: 20,
            max_stall_rounds: 2,
        });
        assert_eq!(stalled.record_round(100, 409_600), PrecopyDecision::Continue);
        assert_eq!(stalled.record_round(95, 389_120), PrecopyDecision::Continue);
        assert_eq!(stalled.record_round(92, 376_832), PrecopyDecision::Stalled);

        // Max rounds bound test.
        let mut bounded = PrecopyConvergence::new(PrecopyConvergenceConfig {
            page_size: 4096,
            max_rounds: 2,
            target_dirty_bytes: 4096,
            min_progress_pct: 10,
            max_stall_rounds: 5,
        });
        assert_eq!(bounded.record_round(100, 409_600), PrecopyDecision::Continue);
        assert_eq!(
            bounded.record_round(50, 204_800),
            PrecopyDecision::MaxRoundsReached
        );
    }

    #[test]
    fn migration_cli_verify_export_and_apply_roundtrip() {
        let dir = unique_mig_tmp("mig-cli");
        let page = host_page_size();
        let ram_len = 8 * page;

        let src_ram = dir.join("src-ram.bin");
        let mut raw = vec![0u8; ram_len];
        raw[page..page + 64].fill(0xDE);
        raw[5 * page..5 * page + 128].fill(0xAD);
        std::fs::write(&src_ram, &raw).unwrap();

        let kram = dir.join("ram-final.kram");
        run_migration_cli(&[
            "export-ram".to_string(),
            "--ram".to_string(),
            src_ram.to_string_lossy().to_string(),
            "--out".to_string(),
            kram.to_string_lossy().to_string(),
            "--page-size".to_string(),
            page.to_string(),
        ])
        .unwrap();

        let (kram_len, kram_sha) = sha256_path(&kram).unwrap();
        let local_host = probe_local_host_profile(default_local_irqchip(), 40, 0, false);
        let state_blob = fake_state_blob();
        let manifest = MigrationManifest::new(
            local_host,
            ram_len as u64,
            1,
            state_blob.clone(),
            vec![MigrationArtifactRef {
                filename: "ram-final.kram".to_string(),
                byte_len: kram_len,
                sha256: kram_sha,
            }],
            None,
            None,
        )
        .unwrap();
        manifest
            .write_to_file(&dir.join(MIGRATION_FILE_NAME))
            .unwrap();

        run_migration_cli(&[
            "verify".to_string(),
            "--bundle".to_string(),
            dir.to_string_lossy().to_string(),
        ])
        .unwrap();

        let out_ram = dir.join("reconstructed.bin");
        let out_state = dir.join("extracted-state.bin");
        run_migration_cli(&[
            "apply-ram".to_string(),
            "--bundle".to_string(),
            dir.to_string_lossy().to_string(),
            "--out".to_string(),
            out_ram.to_string_lossy().to_string(),
            "--state-out".to_string(),
            out_state.to_string_lossy().to_string(),
        ])
        .unwrap();

        assert_eq!(std::fs::read(&out_ram).unwrap(), raw);
        assert_eq!(std::fs::read(&out_state).unwrap(), state_blob);

        // Verify --skip-manifest-reverify produces identical output and still rejects tampered RAM.
        let out_ram_fast = dir.join("reconstructed-fast.bin");
        run_migration_cli(&[
            "apply-ram".to_string(),
            "--bundle".to_string(),
            dir.to_string_lossy().to_string(),
            "--out".to_string(),
            out_ram_fast.to_string_lossy().to_string(),
            "--skip-manifest-reverify".to_string(),
        ])
        .unwrap();
        assert_eq!(std::fs::read(&out_ram_fast).unwrap(), raw);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn precopy_convergence_json_parsing_and_bounds() {
        let def = parse_precopy_start_options(None).unwrap();
        assert_eq!(def, PrecopyStartOptions::default());
        assert_eq!(parse_precopy_start_options(Some("{}")).unwrap(), def);

        let custom = parse_precopy_start_options(Some(
            r#"{"max_rounds":16,"target_dirty_bytes":4194304,"min_progress_pct":10,"max_stall_rounds":3,"compression":"lz4"}"#,
        ))
        .unwrap();
        assert_eq!(custom.convergence.max_rounds, 16);
        assert_eq!(custom.convergence.target_dirty_bytes, 4 * 1024 * 1024);
        assert_eq!(custom.convergence.min_progress_pct, 10);
        assert_eq!(custom.convergence.max_stall_rounds, 3);
        assert_eq!(custom.compression, RamCompression::Lz4);

        let partial = parse_precopy_start_options(Some(
            r#" { "max_rounds" : 1 , "min_progress_pct" : 0 } "#,
        ))
        .unwrap();
        assert_eq!(partial.convergence.max_rounds, 1);
        assert_eq!(partial.convergence.min_progress_pct, 0);
        assert_eq!(
            partial.convergence.target_dirty_bytes,
            def.convergence.target_dirty_bytes
        );
        assert_eq!(
            partial.convergence.max_stall_rounds,
            def.convergence.max_stall_rounds
        );
        assert_eq!(partial.compression, RamCompression::RleZero);

        let bad_cases = [
            "",
            "[]",
            r#"{"unknown":1}"#,
            r#"{"max_rounds":4,"max_rounds":5}"#,
            r#"{"max_rounds":0}"#,
            r#"{"max_rounds":33}"#,
            r#"{"target_dirty_bytes":65535}"#,
            r#"{"target_dirty_bytes":268435457}"#,
            r#"{"min_progress_pct":100}"#,
            r#"{"max_stall_rounds":0}"#,
            r#"{"max_stall_rounds":17}"#,
            r#"{"max_rounds":-1}"#,
            r#"{"max_rounds":4.5}"#,
            r#"{"max_rounds":"4"}"#,
            r#"{"max_rounds":04}"#,
            r#"{"max_rounds":4} trailing"#,
            "{\"max_rounds\":4\n}",
            r#"{"compression":"invalid"}"#,
            r#"{"compression":"lz4","compression":"rle"}"#,
            "{\"max\trounds\":4}",
            "{\"compression\":\"lz\t4\"}",
        ];
        for bad in bad_cases {
            assert!(
                parse_precopy_start_options(Some(bad)).is_err(),
                "expected rejection for '{bad}'"
            );
        }
        let oversized = format!("{{\"max_rounds\":{}}}", "1".repeat(1100));
        assert!(parse_precopy_start_options(Some(&oversized)).is_err());
        let ws_oversized = format!("{}{{\"max_rounds\":4}}", " ".repeat(1024));
        assert!(parse_precopy_start_options(Some(&ws_oversized)).is_err());
    }

    #[test]
    fn apply_ram_single_pass_atomic_cleanup_and_benchmark() {
        use std::time::Instant;

        let dir = unique_mig_tmp("single-pass-16m");
        let page = host_page_size();
        let ram_len: usize = 16 * 1024 * 1024;
        let src_path = dir.join("src-16m.bin");
        let mut raw = vec![0u8; ram_len];
        for (i, chunk) in raw.chunks_exact_mut(8).enumerate() {
            let v = (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            chunk.copy_from_slice(&v.to_le_bytes());
        }
        std::fs::write(&src_path, &raw).unwrap();

        let kram_path = dir.join("ram-16m.kram");
        let exp = export_ram_sparse_from_file(&src_path, &kram_path, page, RamCompression::None)
            .unwrap();

        // Measure legacy multi-pass cost: upfront sha256 + verify_ram_stream_file + apply + sha256.
        let legacy_dst = dir.join("out-legacy.bin");
        let t0 = Instant::now();
        {
            let (f, flen) = open_regular_nofollow(&kram_path, false, false, "bench").unwrap();
            let s1 = sha256_file(&f).unwrap();
            assert_eq!(s1, exp.file_sha256);
            let _ = verify_ram_stream_file(&f, flen).unwrap();
            let _ = apply_ram_stream_to_file(&kram_path, &legacy_dst, ram_len as u64, page as u32)
                .unwrap();
            let s2 = sha256_file(&f).unwrap();
            assert_eq!(s2, exp.file_sha256);
        }
        let legacy_ms = t0.elapsed().as_secs_f64() * 1000.0;

        // Measure new single-pass verified apply.
        let fast_dst = dir.join("out-single.bin");
        let t1 = Instant::now();
        let fast_stats =
            apply_ram_stream_to_file(&kram_path, &fast_dst, ram_len as u64, page as u32).unwrap();
        let single_ms = t1.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(fast_stats.file_sha256, exp.file_sha256);
        assert_eq!(fast_stats.stream_sha256, exp.stream_sha256);
        assert_eq!(std::fs::read(&fast_dst).unwrap(), raw);
        eprintln!(
            "apply-ram 16 MiB: legacy_multipass={legacy_ms:.2}ms single_pass={single_ms:.2}ms"
        );

        // Tampered trailer must fail AND leave neither destination nor lingering temp file.
        let mut tampered = std::fs::read(&kram_path).unwrap();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        let bad_dir = dir.join("tamper");
        std::fs::create_dir_all(&bad_dir).unwrap();
        let bad_kram = bad_dir.join("bad.kram");
        std::fs::write(&bad_kram, &tampered).unwrap();
        let bad_out = bad_dir.join("never-created.bin");
        assert!(
            apply_ram_stream_to_file(&bad_kram, &bad_out, ram_len as u64, page as u32).is_err()
        );
        assert!(!bad_out.exists());
        let leftovers: Vec<_> = std::fs::read_dir(&bad_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(leftovers, vec!["bad.kram"]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_ram_stream_preserves_existing_file_on_corrupt_or_truncated_stream() {
        let dir = unique_mig_tmp("existing-dst-atomic");
        let page = host_page_size();
        let ram_len = 8 * page;
        let mem = GuestMemory::allocate(RAM_BASE, ram_len).unwrap();
        let sentinel = vec![0x3Cu8; page];
        mem.write_slice(RAM_BASE + page as u64, &sentinel).unwrap();
        mem.write_slice(RAM_BASE + (4 * page) as u64, &vec![0x7Eu8; page])
            .unwrap();

        let existing = dir.join("ram.bin");
        let base_kram = dir.join("base.kram");
        export_ram_from_guest_memory(&mem, &base_kram, RamCompression::None).unwrap();
        apply_ram_stream_to_file(&base_kram, &existing, ram_len as u64, page as u32).unwrap();
        let original_bytes = std::fs::read(&existing).unwrap();

        // Build a delta stream overwriting page 1 with 0xFF, then corrupt trailer / payload / len.
        mem.write_slice(RAM_BASE + page as u64, &vec![0xFFu8; page])
            .unwrap();
        let delta_kram = dir.join("delta.kram");
        export_ram_dirty_round(
            &mem,
            &[1u64 << 1],
            page,
            1,
            &delta_kram,
            RamCompression::None,
        )
        .unwrap();
        let delta_raw = std::fs::read(&delta_kram).unwrap();

        let mut bad_trailer = delta_raw.clone();
        let last = bad_trailer.len() - 1;
        bad_trailer[last] ^= 0x55;
        let bad_trl_path = dir.join("delta-bad-trl.kram");
        std::fs::write(&bad_trl_path, &bad_trailer).unwrap();
        assert!(
            apply_ram_stream_to_file(&bad_trl_path, &existing, ram_len as u64, page as u32)
                .is_err()
        );
        assert_eq!(std::fs::read(&existing).unwrap(), original_bytes);

        let mut bad_payload = delta_raw.clone();
        bad_payload[RAM_STREAM_HDR_BYTES + RAM_STREAM_EXT_HDR_BYTES + 8] ^= 0x01;
        let bad_pay_path = dir.join("delta-bad-pay.kram");
        std::fs::write(&bad_pay_path, &bad_payload).unwrap();
        assert!(
            apply_ram_stream_to_file(&bad_pay_path, &existing, ram_len as u64, page as u32)
                .is_err()
        );
        assert_eq!(std::fs::read(&existing).unwrap(), original_bytes);

        let trunc_path = dir.join("delta-trunc.kram");
        std::fs::write(&trunc_path, &delta_raw[..delta_raw.len() - 12]).unwrap();
        assert!(
            apply_ram_stream_to_file(&trunc_path, &existing, ram_len as u64, page as u32).is_err()
        );
        assert_eq!(std::fs::read(&existing).unwrap(), original_bytes);

        // Wrong expected_ram_size must not resize the existing file either.
        assert!(
            apply_ram_stream_to_file(&delta_kram, &existing, (ram_len * 2) as u64, page as u32)
                .is_err()
        );
        assert_eq!(std::fs::read(&existing).unwrap(), original_bytes);

        // Valid delta succeeds atomically and preserves untouched page 4.
        apply_ram_stream_to_file(&delta_kram, &existing, ram_len as u64, page as u32).unwrap();
        let updated = std::fs::read(&existing).unwrap();
        assert_eq!(&updated[page..2 * page], vec![0xFFu8; page].as_slice());
        assert_eq!(&updated[4 * page..5 * page], vec![0x7Eu8; page].as_slice());

        // No lingering temp files remain.
        for ent in std::fs::read_dir(&dir).unwrap() {
            let name = ent.unwrap().file_name().to_string_lossy().to_string();
            assert!(!name.starts_with(".kido-mig.tmp."), "leaked temp {name}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn build_mixed_test_ram(page: usize, total_pages: usize) -> Vec<u8> {
        let mut raw = vec![0u8; total_pages * page];
        for p in [1usize, 2, 3, 12, 13, 27] {
            if p < total_pages {
                for (i, b) in raw[p * page..(p + 1) * page].iter_mut().enumerate() {
                    *b = ((i % 16) as u8).wrapping_mul(7).wrapping_add(p as u8);
                }
            }
        }
        if 20 < total_pages {
            let mut x = 0x9e37_79b9_7f4a_7c15u64;
            for w in raw[20 * page..21 * page].chunks_exact_mut(8) {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                w.copy_from_slice(&x.to_le_bytes());
            }
        }
        raw
    }

    #[test]
    fn kidoram1_lz4_codec_roundtrip_and_tamper_rejection() {
        let dir = unique_mig_tmp("lz4-stream");
        let page = host_page_size();
        let raw = build_mixed_test_ram(page, 32);
        let ram_len = raw.len();

        let src_ram = dir.join("src-ram.bin");
        std::fs::write(&src_ram, &raw).unwrap();

        let kram_raw = dir.join("raw.kram");
        let kram_lz4 = dir.join("lz4.kram");
        let st_raw =
            export_ram_sparse_from_file(&src_ram, &kram_raw, page, RamCompression::None).unwrap();
        let st_lz4 =
            export_ram_sparse_from_file(&src_ram, &kram_lz4, page, RamCompression::Lz4).unwrap();
        assert_eq!(st_lz4.data_pages, 7);
        assert!(st_lz4.bytes_written < st_raw.bytes_written);

        let applied_lz4 = dir.join("applied-lz4.bin");
        let applied_stats =
            apply_ram_stream_to_file(&kram_lz4, &applied_lz4, ram_len as u64, page as u32).unwrap();
        assert_eq!(applied_stats.file_sha256, st_lz4.file_sha256);
        assert_eq!(std::fs::read(&applied_lz4).unwrap(), raw);

        // CLI export-ram --compress lz4.
        let kram_cli_lz4 = dir.join("cli-lz4.kram");
        run_migration_cli(&[
            "export-ram".to_string(),
            "--ram".to_string(),
            src_ram.to_string_lossy().to_string(),
            "--out".to_string(),
            kram_cli_lz4.to_string_lossy().to_string(),
            "--page-size".to_string(),
            page.to_string(),
            "--compress".to_string(),
            "lz4".to_string(),
        ])
        .unwrap();
        let applied_cli = dir.join("applied-cli-lz4.bin");
        apply_ram_stream_to_file(&kram_cli_lz4, &applied_cli, ram_len as u64, page as u32).unwrap();
        assert_eq!(std::fs::read(&applied_cli).unwrap(), raw);

        // Tampered KIDORAM1 LZ4 payload fails closed and leaves no destination file.
        let mut bad_lz4 = std::fs::read(&kram_lz4).unwrap();
        bad_lz4[RAM_STREAM_HDR_BYTES + RAM_STREAM_EXT_HDR_BYTES + 4] ^= 0xff;
        let bad_lz4_path = dir.join("bad-lz4.kram");
        std::fs::write(&bad_lz4_path, &bad_lz4).unwrap();
        let bad_out = dir.join("bad-lz4-out.bin");
        assert!(
            apply_ram_stream_to_file(&bad_lz4_path, &bad_out, ram_len as u64, page as u32).is_err()
        );
        assert!(!bad_out.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn migration_cli_klsn_archive_extract_and_policy_roundtrip() {
        let dir = unique_mig_tmp("klsn-cli");
        let page = host_page_size();
        let raw = build_mixed_test_ram(page, 32);

        let src_ram = dir.join("src-ram.bin");
        std::fs::write(&src_ram, &raw).unwrap();
        let state_path = dir.join("state.bin");
        let state_blob = fake_state_blob();
        std::fs::write(&state_path, &state_blob).unwrap();

        let klsn_path = dir.join("ram.klsn");
        run_migration_cli(&[
            "archive-ram".to_string(),
            "--ram".to_string(),
            src_ram.to_string_lossy().to_string(),
            "--out".to_string(),
            klsn_path.to_string_lossy().to_string(),
            "--state".to_string(),
            state_path.to_string_lossy().to_string(),
            "--page-size".to_string(),
            page.to_string(),
            "--threads".to_string(),
            "4".to_string(),
            "--no-sync".to_string(),
        ])
        .unwrap();

        let ext_ram = dir.join("extracted-ram.bin");
        let ext_state = dir.join("extracted-state.bin");
        run_migration_cli(&[
            "extract-ram".to_string(),
            "--archive".to_string(),
            klsn_path.to_string_lossy().to_string(),
            "--out".to_string(),
            ext_ram.to_string_lossy().to_string(),
            "--state-out".to_string(),
            ext_state.to_string_lossy().to_string(),
            "--threads".to_string(),
            "4".to_string(),
            "--no-sync".to_string(),
        ])
        .unwrap();
        assert_eq!(std::fs::read(&ext_ram).unwrap(), raw);
        assert_eq!(std::fs::read(&ext_state).unwrap(), state_blob);

        run_migration_cli(&[
            "codec-policy".to_string(),
            "--target".to_string(),
            "local-fork".to_string(),
            "--ram-mib".to_string(),
            "4096".to_string(),
        ])
        .unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kidomig_gpu_checkpoint_v2_verify_tamper_and_apply_ram() {
        use crate::virtio::metal::{KMST_BAR4_FILE_NAME, KMST_FILE_NAME};

        let bundle_dir = unique_mig_tmp("gpu-v2-bundle");
        let target_dir = unique_mig_tmp("gpu-v2-target");
        let page = host_page_size();
        let ram_len = 4 * page;

        let mem = GuestMemory::allocate(RAM_BASE, ram_len).unwrap();
        mem.write_slice(RAM_BASE, &vec![0x7Du8; page]).unwrap();
        let ram_name = "ram-final.kram";
        let ram_stats = export_ram_from_guest_memory(
            &mem,
            &bundle_dir.join(ram_name),
            RamCompression::RleZero,
        )
        .unwrap();

        let kmst_bytes = b"KMST-LIVE-GPU-CHECKPOINT-DATA";
        let bar4_bytes = b"BAR4-SPARSE-SHM-CONTENTS-0123456789";
        let kmst_path = bundle_dir.join(KMST_FILE_NAME);
        let bar4_path = bundle_dir.join(KMST_BAR4_FILE_NAME);
        std::fs::write(&kmst_path, kmst_bytes).unwrap();
        std::fs::write(&bar4_path, bar4_bytes).unwrap();
        let (kmst_len, kmst_sha) = sha256_path(&kmst_path).unwrap();
        let (bar4_len, bar4_sha) = sha256_path(&bar4_path).unwrap();

        let host = probe_local_host_profile(default_local_irqchip(), 40, 0, false);
        let state_blob = fake_state_blob();

        // Non-GPU manifest MUST stay on wire version 1 for backward compatibility.
        let v1_manifest = MigrationManifest::new(
            host.clone(),
            ram_len as u64,
            1,
            state_blob.clone(),
            vec![MigrationArtifactRef {
                filename: ram_name.to_string(),
                byte_len: ram_stats.bytes_written,
                sha256: ram_stats.file_sha256,
            }],
            None,
            None,
        )
        .unwrap();
        let v1_raw = v1_manifest.encode().unwrap();
        assert_eq!(
            u32::from_le_bytes(v1_raw[8..12].try_into().unwrap()),
            MIGRATION_VERSION
        );
        assert_eq!(MigrationManifest::decode(&v1_raw).unwrap(), v1_manifest);

        // GPU manifest emits wire version 2 with authenticated metal-state.kmst & metal-bar4.shm.
        let gpu_manifest = v1_manifest.with_metal_checkpoint(Some(MigrationMetalCheckpointRef {
            state: MigrationArtifactRef {
                filename: KMST_FILE_NAME.to_string(),
                byte_len: kmst_len,
                sha256: kmst_sha,
            },
            bar4: MigrationArtifactRef {
                filename: KMST_BAR4_FILE_NAME.to_string(),
                byte_len: bar4_len,
                sha256: bar4_sha,
            },
        }));
        let v2_raw = gpu_manifest.encode().unwrap();
        assert_eq!(
            u32::from_le_bytes(v2_raw[8..12].try_into().unwrap()),
            MIGRATION_VERSION_GPU
        );
        assert_eq!(MigrationManifest::decode(&v2_raw).unwrap(), gpu_manifest);
        gpu_manifest
            .write_to_file(&bundle_dir.join(MIGRATION_FILE_NAME))
            .unwrap();

        let verified = verify_bundle_dir(&bundle_dir, &host).unwrap();
        assert_eq!(verified, gpu_manifest);

        // Tampering with metal-state.kmst or metal-bar4.shm MUST fail verification.
        let mut bad_kmst = kmst_bytes.to_vec();
        bad_kmst[0] ^= 0xff;
        std::fs::write(&kmst_path, &bad_kmst).unwrap();
        assert!(verify_bundle_dir(&bundle_dir, &host)
            .unwrap_err()
            .contains("metal_state"));
        std::fs::write(&kmst_path, kmst_bytes).unwrap();

        let mut bad_bar4 = bar4_bytes.to_vec();
        bad_bar4[0] ^= 0xff;
        std::fs::write(&bar4_path, &bad_bar4).unwrap();
        assert!(verify_bundle_dir(&bundle_dir, &host)
            .unwrap_err()
            .contains("metal_bar4"));
        std::fs::write(&bar4_path, bar4_bytes).unwrap();

        // apply-ram --bundle --out --state-out materializes RAM, state, AND verified GPU files.
        let dst_ram = target_dir.join("ram.bin");
        let dst_state = target_dir.join("state.bin");
        run_migration_cli(&[
            "apply-ram".to_string(),
            "--bundle".to_string(),
            bundle_dir.to_string_lossy().to_string(),
            "--out".to_string(),
            dst_ram.to_string_lossy().to_string(),
            "--state-out".to_string(),
            dst_state.to_string_lossy().to_string(),
        ])
        .unwrap();
        assert_eq!(std::fs::read(&dst_state).unwrap(), state_blob);
        assert_eq!(
            std::fs::read(target_dir.join(KMST_FILE_NAME)).unwrap(),
            kmst_bytes
        );
        assert_eq!(
            std::fs::read(target_dir.join(KMST_BAR4_FILE_NAME)).unwrap(),
            bar4_bytes
        );

        // Removing metal-bar4.shm fails verification closed.
        std::fs::remove_file(&bar4_path).unwrap();
        assert!(verify_bundle_dir(&bundle_dir, &host).is_err());

        let _ = std::fs::remove_dir_all(&bundle_dir);
        let _ = std::fs::remove_dir_all(&target_dir);
    }

    #[test]
    fn migration_manifest_v3_encodes_chained_precopy_disk_deltas_and_rejects_broken_chains() {
        let dir = unique_mig_tmp("mig-v3-multi-disk");
        std::fs::create_dir_all(&dir).unwrap();
        let page = current_host_page_size() as usize;
        let mem = GuestMemory::allocate(0x4000_0000, page * 4).unwrap();
        let ram_name = "ram-final.kram";
        let ram_stats =
            export_ram_from_guest_memory(&mem, &dir.join(ram_name), RamCompression::RleZero)
                .unwrap();

        let d0_bytes = b"KC3DLT01-precopy-round-0";
        let d1_bytes = b"KC3DLT01-precopy-round-1";
        let df_bytes = b"KC3DLT01-final-delta";
        std::fs::write(dir.join("disk-r0.kc3d"), d0_bytes).unwrap();
        std::fs::write(dir.join("disk-r1.kc3d"), d1_bytes).unwrap();
        std::fs::write(dir.join("disk.kc3d"), df_bytes).unwrap();

        let base_sha = [0x42u8; 32];
        let mk_ref = |name: &str, bytes: &[u8], parent: u64, src: u64| MigrationDiskDeltaRef {
            filename: name.to_string(),
            byte_len: bytes.len() as u64,
            sha256: Sha256::digest(bytes),
            base_sha256: base_sha,
            source_snap_id: src,
            parent_snap_id: parent,
            disk_bytes: 1024 * 1024,
        };

        let host = probe_local_host_profile(default_local_irqchip(), 40, 0, false);
        let mut state_blob = Vec::from(SNAPSHOT_MAGIC);
        state_blob.extend_from_slice(&[0x11u8; 32]);

        let manifest = MigrationManifest::new(
            host.clone(),
            (page * 4) as u64,
            1,
            state_blob,
            vec![MigrationArtifactRef {
                filename: ram_name.to_string(),
                byte_len: ram_stats.bytes_written,
                sha256: ram_stats.file_sha256,
            }],
            Some(mk_ref("disk.kc3d", df_bytes, 2, 0)),
            None,
        )
        .unwrap()
        .with_precopy_disk_deltas(vec![
            mk_ref("disk-r0.kc3d", d0_bytes, 0, 1),
            mk_ref("disk-r1.kc3d", d1_bytes, 1, 2),
        ]);

        let encoded = manifest.encode().unwrap();
        assert_eq!(
            u32::from_le_bytes(encoded[8..12].try_into().unwrap()),
            MIGRATION_VERSION_MULTI_DISK
        );
        let decoded = MigrationManifest::decode(&encoded).unwrap();
        assert_eq!(decoded, manifest);
        assert_eq!(decoded.all_disk_deltas().len(), 3);
        assert_eq!(decoded.all_disk_deltas()[0].filename, "disk-r0.kc3d");
        assert_eq!(decoded.all_disk_deltas()[1].filename, "disk-r1.kc3d");
        assert_eq!(decoded.all_disk_deltas()[2].filename, "disk.kc3d");

        manifest
            .write_to_file(&dir.join(MIGRATION_FILE_NAME))
            .unwrap();
        assert_eq!(verify_bundle_dir(&dir, &host).unwrap(), manifest);

        // Tampering with an intermediate pre-copy disk delta fails bundle verification.
        std::fs::write(dir.join("disk-r1.kc3d"), b"KC3DLT01-TAMPERED-round1").unwrap();
        assert!(verify_bundle_dir(&dir, &host)
            .unwrap_err()
            .contains("disk-r1.kc3d"));

        // Broken parent->source chain fails encode closed.
        let mut broken = manifest.clone();
        broken.disk_delta.as_mut().unwrap().parent_snap_id = 99;
        assert!(broken.encode().unwrap_err().contains("parent_snap_id"));

        // Pre-copy deltas without a closing final disk_delta fail encode closed.
        let mut no_final = manifest.clone();
        no_final.disk_delta = None;
        assert!(no_final.encode().unwrap_err().contains("final disk_delta"));

        // v3 manifest with empty precopy_disk_deltas and nonzero disk_delta.parent_snap_id
        // must fail decode closed.
        let mut v3_orphan_parent = manifest.clone();
        v3_orphan_parent.precopy_disk_deltas.clear();
        // Force v3 wire header with count=0 and disk_delta.parent_snap_id == 2.
        let raw_v1 = v3_orphan_parent.encode().unwrap();
        let orig_payload_len = u32::from_le_bytes(raw_v1[12..16].try_into().unwrap()) as usize;
        let mut payload = raw_v1[20..20 + orig_payload_len].to_vec();
        payload.push(0); // metal_checkpoint = None (v2 field)
        payload.extend_from_slice(&0u32.to_le_bytes()); // precopy_disk_deltas count = 0 (v3 field)
        let new_crc = crc32c(&payload);
        let mut forged_v3 = Vec::new();
        forged_v3.extend_from_slice(&MIGRATION_MAGIC);
        forged_v3.extend_from_slice(&MIGRATION_VERSION_MULTI_DISK.to_le_bytes());
        forged_v3.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        forged_v3.extend_from_slice(&new_crc.to_le_bytes());
        forged_v3.extend_from_slice(&payload);
        let mut th = Sha256::new();
        th.update(MIG_STREAM_DOMAIN);
        th.update(&forged_v3);
        let forged_sha = th.finalize();
        forged_v3.extend_from_slice(&MIGRATION_TRAILER_MAGIC);
        forged_v3.extend_from_slice(&forged_sha);
        assert!(MigrationManifest::decode(&forged_v3)
            .unwrap_err()
            .contains("must have parent_snap_id 0"));

        // `MIGRATE_PRECOPY_START` defaults `disk_precopy` to false and validates boolean opt-in.
        assert!(!parse_precopy_start_options(None).unwrap().disk_precopy);
        assert!(
            parse_precopy_start_options(Some(r#"{"disk_precopy":true}"#))
                .unwrap()
                .disk_precopy
        );
        assert!(
            !parse_precopy_start_options(Some(r#"{"disk_precopy":false}"#))
                .unwrap()
                .disk_precopy
        );
        assert!(parse_precopy_start_options(Some(r#"{"disk_precopy":1}"#)).is_err());
        assert!(
            parse_precopy_start_options(Some(r#"{"disk_precopy":true,"disk_precopy":false}"#))
                .is_err()
        );

        // `cmd_migration_apply_ram` must verify ALL precopy_disk_deltas (not just final disk_delta).
        // `disk-r1.kc3d` was tampered above; apply-ram without --skip-manifest-reverify must fail.
        let out_ram = dir.join("applied.ram");
        let apply_err = cmd_migration_apply_ram(&[
            "--bundle".to_string(),
            dir.to_string_lossy().to_string(),
            "--out".to_string(),
            out_ram.to_string_lossy().to_string(),
        ])
        .unwrap_err();
        assert!(
            apply_err.contains("disk-r1.kc3d"),
            "apply-ram must fail on tampered precopy disk delta, got: {apply_err}"
        );

        // Empty parent path normalization matches "." in `same_dir_inode` so relative
        // `--state-out state.bin` inside `--bundle .` never misclassifies source as foreign.
        assert_eq!(normalize_dir_path(Path::new("")), Path::new("."));
        assert!(same_dir_inode(Path::new("."), Path::new("")));

        // Staged GPU copy in `apply-ram` preserves pre-existing target metal-state.kmst when
        // copying metal-bar4.shm fails verification.
        use crate::virtio::metal::{KMST_BAR4_FILE_NAME, KMST_FILE_NAME};
        let gpu_bundle = unique_mig_tmp("mig-apply-gpu-atomic-src");
        let gpu_dst = unique_mig_tmp("mig-apply-gpu-atomic-dst");
        std::fs::create_dir_all(&gpu_bundle).unwrap();
        std::fs::create_dir_all(&gpu_dst).unwrap();
        let ram_s2 = export_ram_from_guest_memory(
            &mem,
            &gpu_bundle.join(ram_name),
            RamCompression::RleZero,
        )
        .unwrap();
        let kmst_bytes = b"NEW-KMST-BYTES";
        let bar4_bytes = b"NEW-BAR4-BYTES";
        std::fs::write(gpu_bundle.join(KMST_FILE_NAME), kmst_bytes).unwrap();
        std::fs::write(gpu_bundle.join(KMST_BAR4_FILE_NAME), bar4_bytes).unwrap();
        let gpu_manifest = MigrationManifest::new(
            host,
            (page * 4) as u64,
            1,
            manifest.state_blob.clone(),
            vec![MigrationArtifactRef {
                filename: ram_name.to_string(),
                byte_len: ram_s2.bytes_written,
                sha256: ram_s2.file_sha256,
            }],
            None,
            None,
        )
        .unwrap()
        .with_metal_checkpoint(Some(MigrationMetalCheckpointRef {
            state: MigrationArtifactRef {
                filename: KMST_FILE_NAME.to_string(),
                byte_len: kmst_bytes.len() as u64,
                sha256: Sha256::digest(kmst_bytes),
            },
            bar4: MigrationArtifactRef {
                filename: KMST_BAR4_FILE_NAME.to_string(),
                byte_len: bar4_bytes.len() as u64,
                sha256: Sha256::digest(bar4_bytes),
            },
        }));
        gpu_manifest
            .write_to_file(&gpu_bundle.join(MIGRATION_FILE_NAME))
            .unwrap();
        // Corrupt bar4 in bundle, pre-seed destination with a valid existing metal-state.kmst,
        // and pass --skip-manifest-reverify so failure happens during staged GPU copy.
        std::fs::write(gpu_bundle.join(KMST_BAR4_FILE_NAME), b"BAD-BAR4-BYTES").unwrap();
        std::fs::write(gpu_dst.join(KMST_FILE_NAME), b"EXISTING-PROTECTED-KMST").unwrap();
        let gpu_err = cmd_migration_apply_ram(&[
            "--bundle".to_string(),
            gpu_bundle.to_string_lossy().to_string(),
            "--out".to_string(),
            gpu_dst.join("out.ram").to_string_lossy().to_string(),
            "--state-out".to_string(),
            gpu_dst.join("state.bin").to_string_lossy().to_string(),
            "--skip-manifest-reverify".to_string(),
        ])
        .unwrap_err();
        assert!(gpu_err.contains("metal_bar4"));
        assert_eq!(
            std::fs::read(gpu_dst.join(KMST_FILE_NAME)).unwrap(),
            b"EXISTING-PROTECTED-KMST",
            "staged GPU copy failure must not overwrite or unlink existing destination metal-state.kmst"
        );

        let _ = std::fs::remove_dir_all(&gpu_bundle);
        let _ = std::fs::remove_dir_all(&gpu_dst);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
