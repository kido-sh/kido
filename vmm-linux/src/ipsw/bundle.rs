//! End-to-end Mac-free Kido `vma2` bundle inspector and builder from Apple
//! UniversalMac `.ipsw` files or HTTPS URLs.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use crate::crypto::{sha256_hex, sha384_hex, Sha256, Sha384};
use crate::ipsw::aea1::{
    extract_aea1_profile1_stream_with_progress, probe_aea1_profile1, AeaExtractSummary, AeaHeader,
    AeaRootHeader, PROFILE_SYMMETRIC,
};
use crate::ipsw::inflate::crc32_update;
use crate::ipsw::plist::{validate_ipsw_member_path, ManifestComponent, Vma2BuildManifest};
use crate::ipsw::progress::{emit_progress, emit_step_progress, json_escape, ProgressSink};
use crate::ipsw::range_io::{open_source, RangeReader, RangeStats};
use crate::ipsw::udif::{
    extract_udif_to_sparse_with_progress, parse_udif_from_range, ApfsSuperblockInfo,
    KOLY_TRAILER_SIZE,
};
use crate::ipsw::zip64::{ZipArchiveIndex, ZipEntry, METHOD_STORE};
use crate::vma2::im4p::{
    inspect_im4m, inspect_im4p_type, unwrap_im4p_or_raw, unwrap_im4p_or_raw_bounded, Im4mSummary,
};
pub use crate::vma2::im4p::validate_uuid_str as validate_preboot_uuid;
use crate::vma2::profile::{Vma2PatchPlan, Vma2ResolvedProfile};

static STAGING_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

const MAX_MANIFEST_BYTES: usize = 128 * 1024 * 1024;
const MAX_KERNELCACHE_BYTES: usize = 256 * 1024 * 1024;
const MAX_DEVICETREE_BYTES: usize = 16 * 1024 * 1024;
const MAX_TRUSTCACHE_BYTES: usize = 32 * 1024 * 1024;
const MAX_IM4M_TICKET_BYTES: usize = 1024 * 1024;
const MAX_ROOT_HASH_BYTES: usize = 64 * 1024;
const MAX_CRYPTEX_IMAGE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const CRYPTEX_TICKET_PREFIX: &str = "Firmware/Manifests/restore/cryptex1/";
const CRYPTEX_STREAM_BUF_BYTES: usize = 256 * 1024;

/// Validated Apple TrustCache v1/v2 summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustCacheSummary {
    pub version: u32,
    pub uuid: String,
    pub entry_count: u32,
    pub raw_bytes: usize,
}

/// Validated Apple DeviceTree (`ADT`) header summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceTreeSummary {
    pub root_properties: u32,
    pub root_children: u32,
    pub model: Option<String>,
    pub compatible: Option<String>,
    pub raw_bytes: usize,
}

/// Validated `vma2` kernelcache verification report produced by
/// [`Vma2ResolvedProfile::resolve`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelVerifySummary {
    pub im4p_bytes: usize,
    pub raw_macho_bytes: usize,
    pub uuid: String,
    pub virt_base: u64,
    pub fairplay_start_va: u64,
    pub timebase_cave_va: u64,
    pub el0_sync_vector_va: Option<u64>,
    pub kvm_compat_sites: usize,
    pub full_os_service_sites: usize,
    pub fips_hmac_sites: usize,
}

/// Detected rootfs OS DMG format inside an IPSW.
#[derive(Debug, Clone)]
pub enum RootfsFormatProbe {
    Aea1 {
        zip_entry_size: u64,
        profile: u32,
        fcs_key_url: Option<String>,
        root: Option<AeaRootHeader>,
        apfs: Option<ApfsSuperblockInfo>,
        probe_note: Option<String>,
    },
    Udif {
        zip_entry_size: u64,
        sector_count: u64,
        partitions: Vec<String>,
    },
    RawApfs {
        zip_entry_size: u64,
        apfs: ApfsSuperblockInfo,
    },
    Other {
        zip_entry_size: u64,
        method: u16,
        note: String,
    },
}

/// Result of inspecting an IPSW (zero full-file download).
#[derive(Debug, Clone)]
pub struct IpswInspectReport {
    pub source: String,
    pub ipsw_size: u64,
    pub zip_entries: usize,
    pub manifest: Vma2BuildManifest,
    pub cryptex_ticket_path: Option<String>,
    pub rootfs: RootfsFormatProbe,
    pub stats: RangeStats,
    pub elapsed_ms: u64,
}

/// Options controlling sealed Cryptex1 `authapfs` staging.
#[derive(Debug, Clone, Default)]
pub struct Cryptex1StageOptions {
    pub preboot_uuid: Option<String>,
    pub extract_images: bool,
    pub fcs_key_pem_override: Option<Vec<u8>>,
    pub aea_sym_key_override: Option<[u8; 32]>,
}

/// Summary of an extracted sealed APFS Cryptex1 disk image (`os.dmg` / `app.dmg`).
#[derive(Debug, Clone)]
pub struct Cryptex1ImageSummary {
    pub source_path: String,
    pub output_file: String,
    pub format: String,
    pub raw_bytes: u64,
    pub apfs: ApfsSuperblockInfo,
}

/// Summary of staged sealed Cryptex1 `authapfs` assets (`cryptex1/current/`).
#[derive(Debug, Clone)]
pub struct Cryptex1StageSummary {
    pub current_dir: PathBuf,
    pub preboot_uuid: Option<String>,
    pub ticket_source_path: Option<String>,
    pub ticket_filename: Option<String>,
    pub ticket_bytes: usize,
    pub os_version: Option<String>,
    pub os_root_hash_tag: Option<String>,
    pub os_trustcache: Option<TrustCacheSummary>,
    pub app_root_hash_tag: Option<String>,
    pub app_trustcache: Option<TrustCacheSummary>,
    pub os_image: Option<Cryptex1ImageSummary>,
    pub app_image: Option<Cryptex1ImageSummary>,
}

/// Options controlling `build_vma2_bundle`.
#[derive(Debug, Clone, Default)]
pub struct BundleBuildOptions {
    pub unpack_raw: bool,
    pub extract_os: bool,
    pub extract_cryptex: bool,
    pub preboot_uuid: Option<String>,
    pub skip_fcs_probe: bool,
    pub fcs_key_pem_override: Option<Vec<u8>>,
    pub aea_sym_key_override: Option<[u8; 32]>,
}

/// Complete report emitted by [`build_vma2_bundle`].
#[derive(Debug, Clone)]
pub struct BundleBuildReport {
    pub out_dir: PathBuf,
    pub ipsw_size: u64,
    pub manifest: Vma2BuildManifest,
    pub kernel: KernelVerifySummary,
    pub devicetree: DeviceTreeSummary,
    pub trustcache: Option<TrustCacheSummary>,
    pub cryptex1: Option<Cryptex1StageSummary>,
    pub rootfs: RootfsFormatProbe,
    pub os_extract: Option<AeaExtractSummary>,
    pub boot_assets_bytes_transferred: u64,
    pub total_bytes_transferred: u64,
    pub http_requests: u64,
    pub elapsed_ms: u64,
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

struct TempDirGuard {
    path: PathBuf,
    armed: bool,
}

impl TempDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn ensure_root_dir_no_symlink(dir: &Path) -> Result<(), String> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to write through symlink directory {}",
                    dir.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "output path {} exists and is not a directory",
                    dir.display()
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)
                .map_err(|err| format!("create output dir {}: {err}", dir.display()))?;
            let meta = fs::symlink_metadata(dir)
                .map_err(|err| format!("stat output dir {}: {err}", dir.display()))?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "output path {} is not a real directory",
                    dir.display()
                ));
            }
            Ok(())
        }
        Err(e) => Err(format!("stat output dir {}: {e}", dir.display())),
    }
}

fn reject_symlink_descendant_if_exists(base: &Path, components: &[&str]) -> Result<(), String> {
    let mut cur = base.to_path_buf();
    for (idx, comp) in components.iter().enumerate() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!("refusing symlink path {}", cur.display()));
                }
                if idx + 1 < components.len() && !meta.is_dir() {
                    return Err(format!(
                        "expected directory at {}, found non-directory",
                        cur.display()
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("stat {}: {e}", cur.display())),
        }
    }
    Ok(())
}

fn ensure_descendant_dir_no_symlink(base: &Path, components: &[&str]) -> Result<PathBuf, String> {
    let mut cur = base.to_path_buf();
    for comp in components {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!("refusing symlink directory {}", cur.display()));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "expected directory at {}, found non-directory",
                        cur.display()
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur)
                    .map_err(|err| format!("create dir {}: {err}", cur.display()))?;
            }
            Err(e) => return Err(format!("stat {}: {e}", cur.display())),
        }
    }
    Ok(cur)
}

fn create_exclusive_sibling_dir(parent: &Path, prefix: &str) -> Result<TempDirGuard, String> {
    let pid = std::process::id();
    for _ in 0..1024 {
        let seq = STAGING_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{prefix}.{pid}.{seq}"));
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(TempDirGuard::new(candidate)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "create staging dir {}: {e}",
                    candidate.display()
                ));
            }
        }
    }
    Err(format!(
        "exhausted unique staging directory attempts under {}",
        parent.display()
    ))
}

fn write_new_file_no_follow(path: &Path, data: &[u8]) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    let mut f = opts
        .open(path)
        .map_err(|e| format!("create {}: {e}", path.display()))?;
    let mut guard = TempFileGuard::new(path.to_path_buf());
    f.write_all(data)
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    f.flush()
        .map_err(|e| format!("flush {}: {e}", path.display()))?;
    guard.disarm();
    Ok(())
}

fn swap_staging_dir_into_current(
    staging_guard: &mut TempDirGuard,
    current_dir: &Path,
) -> Result<(), String> {
    match fs::symlink_metadata(current_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::rename(staging_guard.path(), current_dir).map_err(|err| {
                format!(
                    "publish staging dir {} -> {}: {err}",
                    staging_guard.path().display(),
                    current_dir.display()
                )
            })?;
            staging_guard.disarm();
            Ok(())
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "refusing to replace symlink or non-directory at {}",
                    current_dir.display()
                ));
            }
            let parent = current_dir
                .parent()
                .ok_or_else(|| format!("invalid target dir {}", current_dir.display()))?;
            let pid = std::process::id();
            let mut backup_path = None;
            for _ in 0..1024 {
                let seq = STAGING_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
                let cand = parent.join(format!(".current.old.{pid}.{seq}"));
                if matches!(fs::symlink_metadata(&cand), Err(e) if e.kind() == io::ErrorKind::NotFound)
                {
                    backup_path = Some(cand);
                    break;
                }
            }
            let backup_dir = backup_path
                .ok_or_else(|| "exhausted backup directory names for atomic swap".to_string())?;
            fs::rename(current_dir, &backup_dir).map_err(|e| {
                format!(
                    "move previous {} -> {}: {e}",
                    current_dir.display(),
                    backup_dir.display()
                )
            })?;
            if let Err(e) = fs::rename(staging_guard.path(), current_dir) {
                let _ = fs::rename(&backup_dir, current_dir);
                return Err(format!(
                    "publish staging dir {} -> {}: {e}",
                    staging_guard.path().display(),
                    current_dir.display()
                ));
            }
            staging_guard.disarm();
            let _ = fs::remove_dir_all(&backup_dir);
            Ok(())
        }
        Err(e) => Err(format!("stat target dir {}: {e}", current_dir.display())),
    }
}

enum StreamingDigest {
    None,
    Sha256(Sha256, String),
    Sha384(Sha384, String),
}

impl StreamingDigest {
    fn new(label: &str, expected_hex: Option<&str>) -> Result<Self, String> {
        match expected_hex {
            None => Ok(Self::None),
            Some(hex) if hex.len() == 96 => Ok(Self::Sha384(Sha384::new(), hex.to_string())),
            Some(hex) if hex.len() == 64 => Ok(Self::Sha256(Sha256::new(), hex.to_string())),
            Some(hex) => Err(format!(
                "{label}: unsupported BuildManifest digest length ({} hex chars)",
                hex.len()
            )),
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::None => {}
            Self::Sha256(h, _) => h.update(data),
            Self::Sha384(h, _) => h.update(data),
        }
    }

    fn verify(self, label: &str) -> Result<(), String> {
        match self {
            Self::None => Ok(()),
            Self::Sha256(h, expected) => {
                let actual = sha256_hex(&h.finalize());
                if !actual.eq_ignore_ascii_case(&expected) {
                    return Err(format!(
                        "{label}: digest mismatch (expected {}, got {actual})",
                        expected.to_ascii_lowercase()
                    ));
                }
                Ok(())
            }
            Self::Sha384(h, expected) => {
                let actual = sha384_hex(&h.finalize());
                if !actual.eq_ignore_ascii_case(&expected) {
                    return Err(format!(
                        "{label}: digest mismatch (expected {}, got {actual})",
                        expected.to_ascii_lowercase()
                    ));
                }
                Ok(())
            }
        }
    }
}

struct HashingReader<R> {
    inner: R,
    crc: u32,
    digest: StreamingDigest,
    bytes_read: u64,
}

impl<R: Read> HashingReader<R> {
    fn new(inner: R, label: &str, expected_hex: Option<&str>) -> Result<Self, String> {
        Ok(Self {
            inner,
            crc: 0,
            digest: StreamingDigest::new(label, expected_hex)?,
            bytes_read: 0,
        })
    }

    fn finish_and_verify(
        self,
        expected_len: u64,
        expected_crc: u32,
        label: &str,
    ) -> Result<(), String> {
        self.finish_and_verify_with_progress(expected_len, expected_crc, label, "", &mut None)
    }

    fn finish_and_verify_with_progress(
        mut self,
        expected_len: u64,
        expected_crc: u32,
        label: &str,
        stage: &str,
        progress: &mut Option<&mut dyn ProgressSink>,
    ) -> Result<(), String> {
        let mut buf = [0u8; 64 * 1024];
        while self.bytes_read < expected_len {
            let want = ((expected_len - self.bytes_read) as usize).min(buf.len());
            let n = self
                .read(&mut buf[..want])
                .map_err(|e| format!("{label}: stream read while verifying integrity: {e}"))?;
            if n == 0 {
                return Err(format!(
                    "{label}: truncated stream ({} bytes read, expected {expected_len})",
                    self.bytes_read
                ));
            }
            if !stage.is_empty() {
                emit_progress(progress, stage, self.bytes_read, expected_len, label);
            }
        }
        if self.bytes_read != expected_len {
            return Err(format!(
                "{label}: stream byte count {} != expected {expected_len}",
                self.bytes_read
            ));
        }
        if self.crc != expected_crc {
            return Err(format!(
                "{label}: ZIP CRC-32 mismatch (expected {expected_crc:#010x}, got {:#010x})",
                self.crc
            ));
        }
        self.digest.verify(label)
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.crc = crc32_update(self.crc, &buf[..n]);
            self.digest.update(&buf[..n]);
            self.bytes_read = self.bytes_read.saturating_add(n as u64);
        }
        Ok(n)
    }
}

fn verify_manifest_digest(
    label: &str,
    data: &[u8],
    expected_hex: Option<&str>,
) -> Result<(), String> {
    let mut hasher = StreamingDigest::new(label, expected_hex)?;
    hasher.update(data);
    hasher.verify(label)
}

fn parse_manifest_hex_u64(label: &str, raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
            .map_err(|_| format!("BuildManifest {label} invalid hex value {raw:?}"))
    } else {
        s.parse::<u64>()
            .map_err(|_| format!("BuildManifest {label} invalid integer value {raw:?}"))
    }
}

fn validate_global_vma2_ticket(
    im4m: &Im4mSummary,
    manifest: &Vma2BuildManifest,
    ticket_path: &str,
) -> Result<String, String> {
    if im4m.has_ecid {
        return Err(format!(
            "Cryptex1 ticket {ticket_path} is ECID-personalized; expected universal global ticket without ECID"
        ));
    }
    if im4m.sdom != Some(1) {
        return Err(format!(
            "Cryptex1 ticket {ticket_path} has SDOM {:?}, expected 1",
            im4m.sdom
        ));
    }
    let os_version = im4m
        .os_version
        .as_deref()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            format!("Cryptex1 ticket {ticket_path} missing MANP vnum/pave OS version")
        })?;
    let ticket_bord = im4m.board_id.ok_or_else(|| {
        format!("Cryptex1 ticket {ticket_path} missing MANP BORD board_id")
    })?;
    let ticket_chip = im4m.chip_id.ok_or_else(|| {
        format!("Cryptex1 ticket {ticket_path} missing MANP CHIP chip_id")
    })?;
    if let Some(ref bid_str) = manifest.board_id {
        let expected_bord = parse_manifest_hex_u64("ApBoardID", bid_str)?;
        if ticket_bord != expected_bord {
            return Err(format!(
                "Cryptex1 ticket {ticket_path} BORD {ticket_bord:#x} != BuildManifest ApBoardID {expected_bord:#x}"
            ));
        }
    }
    if let Some(ref cid_str) = manifest.chip_id {
        let expected_chip = parse_manifest_hex_u64("ApChipID", cid_str)?;
        if ticket_chip != expected_chip {
            return Err(format!(
                "Cryptex1 ticket {ticket_path} CHIP {ticket_chip:#x} != BuildManifest ApChipID {expected_chip:#x}"
            ));
        }
    }
    Ok(os_version.to_string())
}

/// Locates the universal global Cryptex1 `apticket.<device_class>.im4m` entry
/// inside an IPSW ZIP index using `BuildManifest.plist` metadata.
///
/// When `manifest.macos_variant` is `Some`, only the exact variant path is
/// accepted (no cross-variant fallback).
pub fn resolve_cryptex1_ticket_entry<'a>(
    index: &'a ZipArchiveIndex,
    manifest: &Vma2BuildManifest,
) -> Result<Option<&'a ZipEntry>, String> {
    let ticket_name = format!("apticket.{}.im4m", manifest.device_class.to_ascii_lowercase());
    if let Some(ref variant) = manifest.macos_variant {
        let exact = format!("{CRYPTEX_TICKET_PREFIX}{variant}/{ticket_name}");
        validate_ipsw_member_path(&exact)?;
        return Ok(index.find(&exact));
    }
    let suffix = format!("/{ticket_name}");
    let mut fallback: Option<&ZipEntry> = None;
    for entry in &index.entries {
        if entry.name.starts_with(CRYPTEX_TICKET_PREFIX) && entry.name.ends_with(&suffix) {
            validate_ipsw_member_path(&entry.name)?;
            if entry.name.contains("/macOS Customer/") {
                return Ok(Some(entry));
            }
            if fallback.is_none() {
                fallback = Some(entry);
            }
        }
    }
    Ok(fallback)
}

fn verify_staged_apfs_image(path: &Path) -> Result<(u64, ApfsSuperblockInfo), String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    let mut f = opts
        .open(path)
        .map_err(|e| format!("open staged cryptex image {}: {e}", path.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("stat staged cryptex image {}: {e}", path.display()))?;
    let mut head = [0u8; 4096];
    let n = f
        .read(&mut head)
        .map_err(|e| format!("read staged cryptex image {}: {e}", path.display()))?;
    let apfs = ApfsSuperblockInfo::parse(&head[..n]).ok_or_else(|| {
        format!(
            "staged cryptex image {} is not a valid raw APFS (NXSB) container",
            path.display()
        )
    })?;
    if meta.len() < apfs.total_bytes {
        return Err(format!(
            "staged cryptex image {} is truncated ({} bytes < APFS container size {} bytes)",
            path.display(),
            meta.len(),
            apfs.total_bytes
        ));
    }
    Ok((meta.len(), apfs))
}

#[allow(clippy::too_many_arguments)]
fn copy_raw_stored_entry_to_file(
    reader: &dyn RangeReader,
    data_off: u64,
    size: u64,
    expected_crc: u32,
    expected_digest_hex: Option<&str>,
    label: &str,
    out_path: &Path,
    stage: &str,
    progress: &mut Option<&mut dyn ProgressSink>,
) -> Result<(), String> {
    if size > MAX_CRYPTEX_IMAGE_BYTES {
        return Err(format!(
            "cryptex image size {size} exceeds cap {MAX_CRYPTEX_IMAGE_BYTES}"
        ));
    }
    let mut stream = reader.open_stream(data_off, size)?;
    let mut digest = StreamingDigest::new(label, expected_digest_hex)?;
    let mut crc = 0u32;

    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    open_opts.custom_flags(libc::O_NOFOLLOW);
    let mut out = open_opts
        .open(out_path)
        .map_err(|e| format!("create {}: {e}", out_path.display()))?;
    let mut file_guard = TempFileGuard::new(out_path.to_path_buf());

    let mut buf = vec![0u8; CRYPTEX_STREAM_BUF_BYTES];
    let mut remaining = size;
    emit_progress(progress, stage, 0, size, label);
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let n = stream
            .read(&mut buf[..want])
            .map_err(|e| format!("stream read cryptex image: {e}"))?;
        if n == 0 {
            return Err("truncated cryptex image stream".to_string());
        }
        crc = crc32_update(crc, &buf[..n]);
        digest.update(&buf[..n]);
        out.write_all(&buf[..n])
            .map_err(|e| format!("write {}: {e}", out_path.display()))?;
        remaining -= n as u64;
        emit_progress(progress, stage, size - remaining, size, label);
    }
    out.flush()
        .map_err(|e| format!("flush {}: {e}", out_path.display()))?;
    if crc != expected_crc {
        return Err(format!(
            "{label}: ZIP CRC-32 mismatch (expected {expected_crc:#010x}, got {crc:#010x})"
        ));
    }
    digest.verify(label)?;
    file_guard.disarm();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn extract_sealed_cryptex_image(
    reader: &dyn RangeReader,
    index: &ZipArchiveIndex,
    comp: &ManifestComponent,
    staging_dir: &Path,
    out_filename: &str,
    opts: &Cryptex1StageOptions,
    stage: &str,
    progress: &mut Option<&mut dyn ProgressSink>,
) -> Result<Cryptex1ImageSummary, String> {
    validate_ipsw_member_path(&comp.path)?;
    let entry = index
        .find(&comp.path)
        .ok_or_else(|| format!("IPSW missing cryptex image {}", comp.path))?;
    if entry.compression_method != METHOD_STORE {
        return Err(format!(
            "cryptex image {} must be stored uncompressed (method={})",
            comp.path, entry.compression_method
        ));
    }
    if entry.compressed_size != entry.uncompressed_size {
        return Err(format!(
            "cryptex image {} STORE entry size mismatch (compressed={} != uncompressed={})",
            comp.path, entry.compressed_size, entry.uncompressed_size
        ));
    }
    if entry.compressed_size > MAX_CRYPTEX_IMAGE_BYTES {
        return Err(format!(
            "cryptex image {} size {} exceeds cap {MAX_CRYPTEX_IMAGE_BYTES}",
            comp.path, entry.compressed_size
        ));
    }
    let data_off = index.entry_data_offset(reader, entry)?;
    let head_len = entry.compressed_size.min(4096) as usize;
    let head = reader.read_range(data_off, head_len)?;
    let out_path = staging_dir.join(out_filename);
    let mut out_guard = TempFileGuard::new(out_path.clone());

    let is_udif = if !head.starts_with(b"AEA1") && entry.compressed_size >= KOLY_TRAILER_SIZE as u64
    {
        let tail = reader.read_range(
            data_off + entry.compressed_size - KOLY_TRAILER_SIZE as u64,
            KOLY_TRAILER_SIZE,
        )?;
        tail.starts_with(b"koly")
    } else {
        false
    };

    let format = if head.starts_with(b"AEA1") {
        let hdr = AeaHeader::read_from_range(reader, data_off, entry.compressed_size)?;
        let sym_key = if let Some(k) = opts.aea_sym_key_override {
            k
        } else if let Some(ref pem) = opts.fcs_key_pem_override {
            hdr.unwrap_fcs_key_with_pem(pem)?
        } else {
            hdr.fetch_and_unwrap_public_fcs_key()?
        };
        let stream = reader.open_stream(data_off, entry.compressed_size)?;
        // Verify ZIP byte count and CRC-32 over the stored encrypted .dmg.aea member;
        // BuildManifest.plist Digest covers the decrypted plaintext .dmg payload.
        let mut hashing = HashingReader::new(stream, out_filename, None)?;
        let mut plain_digest = StreamingDigest::new(out_filename, comp.digest_hex.as_deref())?;
        let _ = extract_aea1_profile1_stream_with_progress(
            &mut hashing,
            &sym_key,
            &out_path,
            Some(MAX_CRYPTEX_IMAGE_BYTES),
            |chunk| plain_digest.update(chunk),
            |done, total| emit_progress(progress, stage, done, total, out_filename),
        )?;
        hashing.finish_and_verify(entry.compressed_size, entry.crc32, out_filename)?;
        plain_digest.verify(out_filename)?;
        "aea1"
    } else if is_udif {
        let (koly, _) = parse_udif_from_range(reader, data_off, entry.compressed_size)?;
        let declared_out = koly
            .sector_count
            .checked_mul(512)
            .ok_or_else(|| "udif: output byte size overflow".to_string())?;
        if declared_out > MAX_CRYPTEX_IMAGE_BYTES {
            return Err(format!(
                "udif: cryptex image {} declared output size {declared_out} exceeds cap {MAX_CRYPTEX_IMAGE_BYTES}",
                comp.path
            ));
        }
        let stream = reader.open_stream(data_off, entry.compressed_size)?;
        let hashing = HashingReader::new(stream, out_filename, comp.digest_hex.as_deref())?;
        let verify_stage = format!("{stage}_verify");
        hashing.finish_and_verify_with_progress(
            entry.compressed_size,
            entry.crc32,
            out_filename,
            &verify_stage,
            progress,
        )?;
        let _ = extract_udif_to_sparse_with_progress(
            reader,
            data_off,
            entry.compressed_size,
            &out_path,
            Some(MAX_CRYPTEX_IMAGE_BYTES),
            |done, total| emit_progress(progress, stage, done, total, out_filename),
        )?;
        "udif"
    } else if ApfsSuperblockInfo::parse(&head).is_some() {
        copy_raw_stored_entry_to_file(
            reader,
            data_off,
            entry.compressed_size,
            entry.crc32,
            comp.digest_hex.as_deref(),
            out_filename,
            &out_path,
            stage,
            progress,
        )?;
        "raw_apfs"
    } else {
        return Err(format!(
            "cryptex image {} is neither AEA1, UDIF (koly), nor raw APFS (NXSB)",
            comp.path
        ));
    };

    let (raw_bytes, apfs) = verify_staged_apfs_image(&out_path)?;
    out_guard.disarm();

    Ok(Cryptex1ImageSummary {
        source_path: comp.path.clone(),
        output_file: out_filename.to_string(),
        format: format.to_string(),
        raw_bytes,
        apfs,
    })
}

fn extract_and_stage_root_hash(
    reader: &dyn RangeReader,
    index: &ZipArchiveIndex,
    comp: &ManifestComponent,
    expected_tag: &[u8; 4],
    staging_dir: &Path,
    out_filename: &str,
) -> Result<String, String> {
    validate_ipsw_member_path(&comp.path)?;
    let entry = index
        .find(&comp.path)
        .ok_or_else(|| format!("IPSW missing Cryptex1 root_hash {}", comp.path))?;
    let raw = index.extract_entry(reader, entry, MAX_ROOT_HASH_BYTES)?;
    verify_manifest_digest(out_filename, &raw, comp.digest_hex.as_deref())?;
    let tag = inspect_im4p_type(&raw)
        .map_err(|e| format!("{out_filename} ({}): {e}", comp.path))?;
    if &tag != expected_tag {
        return Err(format!(
            "{out_filename} ({}): expected IM4P tag {:?}, got {:?}",
            comp.path,
            String::from_utf8_lossy(expected_tag),
            String::from_utf8_lossy(&tag)
        ));
    }
    write_new_file_no_follow(&staging_dir.join(out_filename), &raw)?;
    Ok(String::from_utf8_lossy(&tag).into_owned())
}

fn extract_and_stage_cryptex_trustcache(
    reader: &dyn RangeReader,
    index: &ZipArchiveIndex,
    comp: &ManifestComponent,
    expected_tag: &[u8; 4],
    staging_dir: &Path,
    out_filename: &str,
) -> Result<TrustCacheSummary, String> {
    validate_ipsw_member_path(&comp.path)?;
    let entry = index
        .find(&comp.path)
        .ok_or_else(|| format!("IPSW missing Cryptex1 trustcache {}", comp.path))?;
    let raw = index.extract_entry(reader, entry, MAX_TRUSTCACHE_BYTES)?;
    verify_manifest_digest(out_filename, &raw, comp.digest_hex.as_deref())?;
    let tag = inspect_im4p_type(&raw)
        .map_err(|e| format!("{out_filename} ({}): {e}", comp.path))?;
    if &tag != expected_tag {
        return Err(format!(
            "{out_filename} ({}): expected IM4P tag {:?}, got {:?}",
            comp.path,
            String::from_utf8_lossy(expected_tag),
            String::from_utf8_lossy(&tag)
        ));
    }
    let unwrapped = unwrap_im4p_or_raw_bounded(&raw, MAX_TRUSTCACHE_BYTES)?;
    let summary = validate_trustcache(&unwrapped)?;
    write_new_file_no_follow(&staging_dir.join(out_filename), &raw)?;
    Ok(summary)
}

fn stage_cryptex1_from_index(
    reader: &dyn RangeReader,
    index: &ZipArchiveIndex,
    manifest: &Vma2BuildManifest,
    out_dir: &Path,
    opts: &Cryptex1StageOptions,
    progress: &mut Option<&mut dyn ProgressSink>,
) -> Result<Cryptex1StageSummary, String> {
    let preboot_uuid = match opts.preboot_uuid.as_deref() {
        Some(raw) => Some(validate_preboot_uuid(raw)?),
        None => None,
    };

    // Require complete sealed Cryptex1 set up front before creating any output directories.
    let ticket_entry = resolve_cryptex1_ticket_entry(index, manifest)?.ok_or_else(|| {
        format!(
            "IPSW missing universal Cryptex1 global ticket for {} (variant={:?})",
            manifest.device_class, manifest.macos_variant
        )
    })?;
    let sys_vol = manifest
        .cryptex_system_volume
        .as_ref()
        .ok_or_else(|| "BuildManifest missing required Cryptex1,SystemVolume".to_string())?;
    let sys_tc = manifest
        .cryptex_system_trustcache
        .as_ref()
        .ok_or_else(|| "BuildManifest missing required Cryptex1,SystemTrustCache".to_string())?;
    let app_vol = manifest
        .cryptex_app_volume
        .as_ref()
        .ok_or_else(|| "BuildManifest missing required Cryptex1,AppVolume".to_string())?;
    let app_tc = manifest
        .cryptex_app_trustcache
        .as_ref()
        .ok_or_else(|| "BuildManifest missing required Cryptex1,AppTrustCache".to_string())?;
    let (sys_os, app_os) = if opts.extract_images {
        let s = manifest
            .cryptex_system_os
            .as_ref()
            .ok_or_else(|| "BuildManifest missing required Cryptex1,SystemOS".to_string())?;
        let a = manifest
            .cryptex_app_os
            .as_ref()
            .ok_or_else(|| "BuildManifest missing required Cryptex1,AppOS".to_string())?;
        (Some(s), Some(a))
    } else {
        (None, None)
    };

    // Reject any pre-existing symlinks along out_dir and its target descendants before downloading.
    ensure_root_dir_no_symlink(out_dir)?;
    if let Some(ref uuid) = preboot_uuid {
        for graft in [
            &["Cryptexes", "OS"][..],
            &["Cryptexes", "App"][..],
            &["Cryptexes", "Incoming", "OS"][..],
            &["Cryptexes", "Incoming", "App"][..],
        ] {
            reject_symlink_descendant_if_exists(out_dir, graft)?;
        }
        reject_symlink_descendant_if_exists(out_dir, &[uuid.as_str(), "cryptex1", "current"])?;
    } else {
        reject_symlink_descendant_if_exists(out_dir, &["cryptex1", "current"])?;
    }

    let cryptex1_parent = if let Some(ref uuid) = preboot_uuid {
        ensure_descendant_dir_no_symlink(out_dir, &[uuid.as_str(), "cryptex1"])?
    } else {
        ensure_descendant_dir_no_symlink(out_dir, &["cryptex1"])?
    };
    let current_dir = cryptex1_parent.join("current");

    // Stage all assets into a fresh exclusively created sibling temp dir guarded by RAII cleanup.
    let mut staging_guard = create_exclusive_sibling_dir(&cryptex1_parent, "current.staging")?;
    let staging_dir = staging_guard.path().to_path_buf();

    emit_step_progress(progress, "cryptex_meta", 0, 5, "staging Cryptex1 ticket and trustcaches");
    let ticket_raw = index.extract_entry(reader, ticket_entry, MAX_IM4M_TICKET_BYTES)?;
    let im4m = inspect_im4m(&ticket_raw)
        .map_err(|e| format!("invalid Cryptex1 global ticket {}: {e}", ticket_entry.name))?;
    let os_version = validate_global_vma2_ticket(&im4m, manifest, &ticket_entry.name)?;
    let ticket_filename = format!(
        "apticket.{}.im4m",
        manifest.device_class.to_ascii_lowercase()
    );
    write_new_file_no_follow(&staging_dir.join(&ticket_filename), &ticket_raw)?;
    emit_step_progress(progress, "cryptex_meta", 1, 5, &ticket_filename);

    let os_root_hash_tag = extract_and_stage_root_hash(
        reader,
        index,
        sys_vol,
        b"cssy",
        &staging_dir,
        "os.dmg.root_hash",
    )?;
    emit_step_progress(progress, "cryptex_meta", 2, 5, "os.dmg.root_hash");
    let os_trustcache = extract_and_stage_cryptex_trustcache(
        reader,
        index,
        sys_tc,
        b"trcs",
        &staging_dir,
        "os.dmg.trustcache",
    )?;
    emit_step_progress(progress, "cryptex_meta", 3, 5, "os.dmg.trustcache");
    let app_root_hash_tag = extract_and_stage_root_hash(
        reader,
        index,
        app_vol,
        b"casy",
        &staging_dir,
        "app.dmg.root_hash",
    )?;
    emit_step_progress(progress, "cryptex_meta", 4, 5, "app.dmg.root_hash");
    let app_trustcache = extract_and_stage_cryptex_trustcache(
        reader,
        index,
        app_tc,
        b"trca",
        &staging_dir,
        "app.dmg.trustcache",
    )?;
    emit_step_progress(progress, "cryptex_meta", 5, 5, "app.dmg.trustcache");

    let os_image = match sys_os {
        Some(comp) => Some(extract_sealed_cryptex_image(
            reader,
            index,
            comp,
            &staging_dir,
            "os.dmg",
            opts,
            "cryptex_os",
            progress,
        )?),
        None => None,
    };
    let app_image = match app_os {
        Some(comp) => Some(extract_sealed_cryptex_image(
            reader,
            index,
            comp,
            &staging_dir,
            "app.dmg",
            opts,
            "cryptex_app",
            progress,
        )?),
        None => None,
    };

    // Only after 100% validation succeeds, ensure graft dirs (if preboot_uuid set) and
    // atomically publish the staging directory into cryptex1/current/.
    if preboot_uuid.is_some() {
        for graft in [
            &["Cryptexes", "OS"][..],
            &["Cryptexes", "App"][..],
            &["Cryptexes", "Incoming", "OS"][..],
            &["Cryptexes", "Incoming", "App"][..],
        ] {
            let _ = ensure_descendant_dir_no_symlink(out_dir, graft)?;
        }
    }
    swap_staging_dir_into_current(&mut staging_guard, &current_dir)?;

    Ok(Cryptex1StageSummary {
        current_dir,
        preboot_uuid,
        ticket_source_path: Some(ticket_entry.name.clone()),
        ticket_filename: Some(ticket_filename),
        ticket_bytes: im4m.raw_bytes,
        os_version: Some(os_version),
        os_root_hash_tag: Some(os_root_hash_tag),
        os_trustcache: Some(os_trustcache),
        app_root_hash_tag: Some(app_root_hash_tag),
        app_trustcache: Some(app_trustcache),
        os_image,
        app_image,
    })
}

/// Stages sealed `authapfs` Cryptex1 assets (`apticket.<dc>.im4m`, `.root_hash`,
/// `.trustcache`, and optionally sealed `os.dmg` / `app.dmg`) directly from an
/// IPSW URL or local path into `<out_dir>/[<UUID>/]cryptex1/current/`.
pub fn stage_cryptex1_from_ipsw(
    source: &str,
    out_dir: &Path,
    opts: &Cryptex1StageOptions,
) -> Result<Cryptex1StageSummary, String> {
    stage_cryptex1_from_ipsw_with_progress(source, out_dir, opts, None)
}

/// Stages sealed `authapfs` Cryptex1 assets with optional incremental progress reporting.
pub fn stage_cryptex1_from_ipsw_with_progress(
    source: &str,
    out_dir: &Path,
    opts: &Cryptex1StageOptions,
    mut progress: Option<&mut dyn ProgressSink>,
) -> Result<Cryptex1StageSummary, String> {
    if let Some(ref raw_uuid) = opts.preboot_uuid {
        let _ = validate_preboot_uuid(raw_uuid)?;
    }
    ensure_root_dir_no_symlink(out_dir)?;
    emit_step_progress(&mut progress, "open", 0, 1, "opening IPSW archive");
    let reader = open_source(source)?;
    let index = ZipArchiveIndex::open(reader.as_ref())?;
    emit_step_progress(&mut progress, "open", 1, 1, "ZIP64 directory loaded");
    let bm_entry = index
        .find("BuildManifest.plist")
        .ok_or_else(|| "IPSW missing BuildManifest.plist".to_string())?;
    emit_progress(&mut progress, "manifest", 0, bm_entry.compressed_size, "reading BuildManifest.plist");
    let bm_xml = index.extract_entry(reader.as_ref(), bm_entry, MAX_MANIFEST_BYTES)?;
    let manifest = Vma2BuildManifest::from_xml(&bm_xml)?;
    if progress.is_some() {
        let detail = format!("{} ({})", manifest.product_version, manifest.product_build_version);
        emit_progress(
            &mut progress,
            "manifest",
            bm_entry.compressed_size,
            bm_entry.compressed_size,
            &detail,
        );
    }
    let summary = stage_cryptex1_from_index(reader.as_ref(), &index, &manifest, out_dir, opts, &mut progress)?;
    let stats = reader.stats();
    emit_progress(&mut progress, "done", stats.bytes_read, stats.bytes_read, "Cryptex1 staging complete");
    Ok(summary)
}

/// Parses and validates an unwrapped TrustCache v1 or v2 binary buffer.
pub fn validate_trustcache(raw: &[u8]) -> Result<TrustCacheSummary, String> {
    if raw.len() < 24 {
        return Err(format!("trustcache too short ({} bytes)", raw.len()));
    }
    let version = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    let entry_size = match version {
        1 => 22usize,
        2 => 24usize,
        _ => return Err(format!("unsupported TrustCache version {version}")),
    };
    let u = &raw[4..20];
    let uuid = format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
        u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
    );
    let entry_count = u32::from_le_bytes(raw[20..24].try_into().unwrap());
    let expected = (entry_count as usize)
        .checked_mul(entry_size)
        .and_then(|n| n.checked_add(24))
        .ok_or_else(|| "trustcache size overflow".to_string())?;
    if expected != raw.len() {
        return Err(format!(
            "trustcache length mismatch: expected {expected} bytes for v{version} ({entry_count} entries), got {}",
            raw.len()
        ));
    }
    Ok(TrustCacheSummary {
        version,
        uuid,
        entry_count,
        raw_bytes: raw.len(),
    })
}

/// Validates an unwrapped Apple DeviceTree (`ADT`) root node and extracts
/// `model` and `compatible` properties if present.
pub fn validate_adt(raw: &[u8]) -> Result<DeviceTreeSummary, String> {
    if raw.len() < 8 {
        return Err(format!("ADT too short ({} bytes)", raw.len()));
    }
    let root_properties = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    let root_children = u32::from_le_bytes(raw[4..8].try_into().unwrap());
    if root_properties == 0 || root_properties > 1024 || root_children > 1024 {
        return Err(format!(
            "ADT root header implausible: props={root_properties} children={root_children}"
        ));
    }

    let mut pos = 8usize;
    let mut model = None;
    let mut compatible = None;
    for _ in 0..root_properties {
        if pos + 36 > raw.len() {
            return Err("ADT truncated inside root properties".to_string());
        }
        let name_raw = &raw[pos..pos + 32];
        let name_end = name_raw.iter().position(|&b| b == 0).unwrap_or(32);
        let name = String::from_utf8_lossy(&name_raw[..name_end]);
        let val_len = (u32::from_le_bytes(raw[pos + 32..pos + 36].try_into().unwrap()) & 0x7fff_ffff) as usize;
        pos += 36;
        let padded = (val_len + 3) & !3;
        if pos + padded > raw.len() {
            return Err(format!("ADT property {name:?} value overflows buffer"));
        }
        let val = &raw[pos..pos + val_len];
        if name == "model" {
            let end = val.iter().position(|&b| b == 0).unwrap_or(val.len());
            model = Some(String::from_utf8_lossy(&val[..end]).into_owned());
        } else if name == "compatible" {
            let end = val.iter().position(|&b| b == 0).unwrap_or(val.len());
            compatible = Some(String::from_utf8_lossy(&val[..end]).into_owned());
        }
        pos += padded;
    }

    Ok(DeviceTreeSummary {
        root_properties,
        root_children,
        model,
        compatible,
        raw_bytes: raw.len(),
    })
}

/// Unwraps an IM4P/IMG4 kernelcache (or raw Mach-O) and runs Kido's full
/// dynamic [`Vma2ResolvedProfile::resolve`] compatibility verification.
pub fn verify_kernelcache_bytes(im4p_or_raw: &[u8]) -> Result<(Vec<u8>, KernelVerifySummary), String> {
    let raw = unwrap_im4p_or_raw(im4p_or_raw)?;
    let full_plan = Vma2PatchPlan {
        apply_kvm_patches: true,
        full_os_patches: true,
        isa_compat: true,
        need_timebase_patch: true,
    };
    let resolved = Vma2ResolvedProfile::resolve(&raw, &full_plan)?;
    resolved.validate_before_mutation(&raw, resolved.virt_base, &full_plan)?;

    let summary = KernelVerifySummary {
        im4p_bytes: im4p_or_raw.len(),
        raw_macho_bytes: raw.len(),
        uuid: resolved.uuid_string(),
        virt_base: resolved.virt_base,
        fairplay_start_va: resolved.caves.fairplay_start_va,
        timebase_cave_va: resolved.caves.timebase_cave_va,
        el0_sync_vector_va: resolved.isa_compat.map(|a| a.el0_sync_vector_va),
        kvm_compat_sites: resolved.kvm_compat_sites.len(),
        full_os_service_sites: resolved.full_os_service_sites.len(),
        fips_hmac_sites: resolved.fips_hmac_sites.len(),
    };
    Ok((raw, summary))
}

fn probe_os_dmg(
    reader: &dyn RangeReader,
    index: &ZipArchiveIndex,
    entry: &ZipEntry,
    skip_fcs_probe: bool,
    fcs_pem: Option<&[u8]>,
    sym_key_override: Option<[u8; 32]>,
) -> Result<RootfsFormatProbe, String> {
    if entry.compression_method != METHOD_STORE {
        return Ok(RootfsFormatProbe::Other {
            zip_entry_size: entry.compressed_size,
            method: entry.compression_method,
            note: format!(
                "ZIP-compressed (method={}); uncompressed_size={}",
                entry.compression_method, entry.uncompressed_size
            ),
        });
    }
    let data_off = index.entry_data_offset(reader, entry)?;
    let head_len = (entry.compressed_size.min(4096)) as usize;
    let head = reader.read_range(data_off, head_len)?;

    if head.starts_with(b"AEA1") {
        let hdr = AeaHeader::read_from_range(reader, data_off, entry.compressed_size)?;
        let fcs_key_url = hdr.fcs_key_url();
        let profile = hdr.profile;
        if profile == PROFILE_SYMMETRIC && !skip_fcs_probe {
            let sym_res = if let Some(k) = sym_key_override {
                Ok(k)
            } else if let Some(pem) = fcs_pem {
                hdr.unwrap_fcs_key_with_pem(pem)
            } else {
                hdr.fetch_and_unwrap_public_fcs_key()
            };
            match sym_res {
                Ok(sym_key) => match probe_aea1_profile1(reader, data_off, hdr, &sym_key) {
                    Ok(probe) => {
                        let apfs = ApfsSuperblockInfo::parse(&probe.segment0_prefix);
                        return Ok(RootfsFormatProbe::Aea1 {
                            zip_entry_size: entry.compressed_size,
                            profile,
                            fcs_key_url,
                            root: Some(probe.root),
                            apfs,
                            probe_note: None,
                        });
                    }
                    Err(e) => {
                        return Ok(RootfsFormatProbe::Aea1 {
                            zip_entry_size: entry.compressed_size,
                            profile,
                            fcs_key_url,
                            root: None,
                            apfs: None,
                            probe_note: Some(format!("AEA1 probe failed: {e}")),
                        });
                    }
                },
                Err(e) => {
                    return Ok(RootfsFormatProbe::Aea1 {
                        zip_entry_size: entry.compressed_size,
                        profile,
                        fcs_key_url,
                        root: None,
                        apfs: None,
                        probe_note: Some(format!("FCS key unwrap skipped/failed: {e}")),
                    });
                }
            }
        }
        return Ok(RootfsFormatProbe::Aea1 {
            zip_entry_size: entry.compressed_size,
            profile,
            fcs_key_url,
            root: None,
            apfs: None,
            probe_note: if skip_fcs_probe {
                Some("FCS probe skipped by option".to_string())
            } else {
                None
            },
        });
    }

    if entry.compressed_size >= KOLY_TRAILER_SIZE as u64 {
        let tail = reader.read_range(
            data_off + entry.compressed_size - KOLY_TRAILER_SIZE as u64,
            KOLY_TRAILER_SIZE,
        )?;
        if tail.starts_with(b"koly") {
            let (koly, tables) = parse_udif_from_range(reader, data_off, entry.compressed_size)?;
            let partitions = tables.into_iter().map(|t| t.name).collect();
            return Ok(RootfsFormatProbe::Udif {
                zip_entry_size: entry.compressed_size,
                sector_count: koly.sector_count,
                partitions,
            });
        }
    }

    if let Some(apfs) = ApfsSuperblockInfo::parse(&head) {
        return Ok(RootfsFormatProbe::RawApfs {
            zip_entry_size: entry.compressed_size,
            apfs,
        });
    }

    Ok(RootfsFormatProbe::Other {
        zip_entry_size: entry.compressed_size,
        method: entry.compression_method,
        note: "unrecognized stored DMG container format".to_string(),
    })
}

/// Inspects an IPSW URL or local path without downloading full payload DMGs.
pub fn inspect_ipsw(source: &str, skip_fcs_probe: bool) -> Result<IpswInspectReport, String> {
    inspect_ipsw_with_progress(source, skip_fcs_probe, None)
}

/// Inspects an IPSW URL or local path with optional incremental progress reporting.
pub fn inspect_ipsw_with_progress(
    source: &str,
    skip_fcs_probe: bool,
    mut progress: Option<&mut dyn ProgressSink>,
) -> Result<IpswInspectReport, String> {
    let t0 = Instant::now();
    emit_step_progress(&mut progress, "open", 0, 1, "opening IPSW archive");
    let reader = open_source(source)?;
    let index = ZipArchiveIndex::open(reader.as_ref())?;
    if progress.is_some() {
        let detail = format!("ZIP64 index loaded ({} entries)", index.entries.len());
        emit_step_progress(&mut progress, "open", 1, 1, &detail);
    }
    let bm_entry = index
        .find("BuildManifest.plist")
        .ok_or_else(|| "IPSW missing BuildManifest.plist".to_string())?;
    emit_progress(
        &mut progress,
        "manifest",
        0,
        bm_entry.compressed_size,
        "extracting BuildManifest.plist",
    );
    let bm_xml = index.extract_entry(reader.as_ref(), bm_entry, MAX_MANIFEST_BYTES)?;
    let manifest = Vma2BuildManifest::from_xml(&bm_xml)?;
    if progress.is_some() {
        let detail = format!(
            "macOS {} ({}) [{}]",
            manifest.product_version, manifest.product_build_version, manifest.device_class
        );
        emit_progress(
            &mut progress,
            "manifest",
            bm_entry.compressed_size,
            bm_entry.compressed_size,
            &detail,
        );
    }
    let cryptex_ticket_path = resolve_cryptex1_ticket_entry(&index, &manifest)?
        .map(|e| e.name.clone());

    let os_entry = index
        .find(&manifest.os_dmg.path)
        .ok_or_else(|| {
            format!(
                "IPSW missing OS DMG {} referenced by BuildManifest.plist",
                manifest.os_dmg.path
            )
        })?;
    emit_step_progress(&mut progress, "probe_rootfs", 0, 1, &manifest.os_dmg.path);
    let rootfs = probe_os_dmg(reader.as_ref(), &index, os_entry, skip_fcs_probe, None, None)?;
    emit_step_progress(&mut progress, "probe_rootfs", 1, 1, "OS DMG probed");

    let stats = reader.stats();
    emit_progress(
        &mut progress,
        "done",
        stats.bytes_read,
        stats.bytes_read,
        "IPSW inspection complete",
    );

    Ok(IpswInspectReport {
        source: source.to_string(),
        ipsw_size: index.total_size,
        zip_entries: index.entries.len(),
        manifest,
        cryptex_ticket_path,
        rootfs,
        stats,
        elapsed_ms: t0.elapsed().as_millis() as u64,
    })
}

/// Renders an [`IpswInspectReport`] as structured JSON.
pub fn render_inspect_json(rep: &IpswInspectReport) -> String {
    let opt_str = |s: Option<&str>| -> String {
        s.map(|v| format!("\"{}\"", json_escape(v)))
            .unwrap_or_else(|| "null".to_string())
    };
    let rootfs_json = render_rootfs_json(&rep.rootfs);
    format!(
        "{{\"source\":\"{}\",\"ipsw_size_bytes\":{},\"zip_entries\":{},\"product_version\":\"{}\",\"product_build_version\":\"{}\",\"device_class\":\"{}\",\"variant\":\"{}\",\"kernelcache_path\":\"{}\",\"devicetree_path\":\"{}\",\"trustcache_path\":{},\"cryptex_ticket_path\":{},\"os_dmg_path\":\"{}\",\"rootfs\":{},\"transfer_bytes\":{},\"range_requests\":{},\"elapsed_ms\":{}}}",
        json_escape(&rep.source),
        rep.ipsw_size,
        rep.zip_entries,
        json_escape(&rep.manifest.product_version),
        json_escape(&rep.manifest.product_build_version),
        json_escape(&rep.manifest.device_class),
        json_escape(&rep.manifest.variant),
        json_escape(&rep.manifest.kernelcache.path),
        json_escape(&rep.manifest.devicetree.path),
        opt_str(rep.manifest.static_trustcache.as_ref().map(|c| c.path.as_str())),
        opt_str(rep.cryptex_ticket_path.as_deref()),
        json_escape(&rep.manifest.os_dmg.path),
        rootfs_json,
        rep.stats.bytes_read,
        rep.stats.requests,
        rep.elapsed_ms,
    )
}

fn render_rootfs_json(rootfs: &RootfsFormatProbe) -> String {
    match rootfs {
        RootfsFormatProbe::Aea1 {
            zip_entry_size,
            profile,
            fcs_key_url,
            root,
            apfs,
            probe_note,
        } => {
            let url_s = fcs_key_url
                .as_deref()
                .map(|u| format!("\"{}\"", json_escape(u)))
                .unwrap_or_else(|| "null".to_string());
            let raw_s = root.map_or_else(|| "null".to_string(), |r| r.raw_size.to_string());
            let comp_s = root.map_or_else(
                || "null".to_string(),
                |r| format!("\"{}\"", r.compression_name()),
            );
            let apfs_s = match apfs {
                Some(a) => format!(
                    "{{\"block_size\":{},\"block_count\":{},\"total_bytes\":{},\"container_uuid\":\"{}\"}}",
                    a.block_size, a.block_count, a.total_bytes, a.container_uuid
                ),
                None => "null".to_string(),
            };
            let note_s = probe_note
                .as_deref()
                .map(|n| format!("\"{}\"", json_escape(n)))
                .unwrap_or_else(|| "null".to_string());
            format!(
                "{{\"format\":\"aea1\",\"zip_entry_size\":{zip_entry_size},\"profile\":{profile},\"fcs_key_url\":{url_s},\"decrypted_raw_bytes\":{raw_s},\"compression\":{comp_s},\"apfs\":{apfs_s},\"note\":{note_s}}}"
            )
        }
        RootfsFormatProbe::Udif {
            zip_entry_size,
            sector_count,
            partitions,
        } => {
            let parts = partitions
                .iter()
                .map(|p| format!("\"{}\"", json_escape(p)))
                .collect::<Vec<_>>()
                .join(",");
            format!(
                "{{\"format\":\"udif\",\"zip_entry_size\":{zip_entry_size},\"sector_count\":{sector_count},\"partitions\":[{parts}]}}"
            )
        }
        RootfsFormatProbe::RawApfs {
            zip_entry_size,
            apfs,
        } => format!(
            "{{\"format\":\"raw_apfs\",\"zip_entry_size\":{zip_entry_size},\"apfs\":{{\"block_size\":{},\"block_count\":{},\"total_bytes\":{},\"container_uuid\":\"{}\"}}}}",
            apfs.block_size, apfs.block_count, apfs.total_bytes, apfs.container_uuid
        ),
        RootfsFormatProbe::Other {
            zip_entry_size,
            method,
            note,
        } => format!(
            "{{\"format\":\"other\",\"zip_entry_size\":{zip_entry_size},\"method\":{method},\"note\":\"{}\"}}",
            json_escape(note)
        ),
    }
}

fn render_bundle_json(report: &BundleBuildReport) -> String {
    let tc_json = match &report.trustcache {
        Some(tc) => format!(
            "{{\"version\":{},\"uuid\":\"{}\",\"entry_count\":{},\"raw_bytes\":{}}}",
            tc.version,
            json_escape(&tc.uuid),
            tc.entry_count,
            tc.raw_bytes
        ),
        None => "null".to_string(),
    };
    let opt_str_json = |s: Option<&str>| -> String {
        s.map(|v| format!("\"{}\"", json_escape(v)))
            .unwrap_or_else(|| "null".to_string())
    };
    let cryptex_img_json = |img: Option<&Cryptex1ImageSummary>| -> String {
        match img {
            Some(i) => format!(
                "{{\"file\":\"{}\",\"format\":\"{}\",\"raw_bytes\":{},\"container_uuid\":\"{}\"}}",
                json_escape(&i.output_file),
                json_escape(&i.format),
                i.raw_bytes,
                json_escape(&i.apfs.container_uuid)
            ),
            None => "null".to_string(),
        }
    };
    let cryptex_json = match &report.cryptex1 {
        Some(c) => format!(
            "{{\"current_dir\":\"{}\",\"preboot_uuid\":{},\"ticket\":{},\"ticket_bytes\":{},\"os_version\":{},\"os_root_hash_tag\":{},\"app_root_hash_tag\":{},\"os_image\":{},\"app_image\":{}}}",
            json_escape(&c.current_dir.display().to_string()),
            opt_str_json(c.preboot_uuid.as_deref()),
            opt_str_json(c.ticket_filename.as_deref()),
            c.ticket_bytes,
            opt_str_json(c.os_version.as_deref()),
            opt_str_json(c.os_root_hash_tag.as_deref()),
            opt_str_json(c.app_root_hash_tag.as_deref()),
            cryptex_img_json(c.os_image.as_ref()),
            cryptex_img_json(c.app_image.as_ref()),
        ),
        None => "null".to_string(),
    };
    let rootfs_json = render_rootfs_json(&report.rootfs);
    let el0_va = report
        .kernel
        .el0_sync_vector_va
        .map(|v| format!("\"{v:#x}\""))
        .unwrap_or_else(|| "null".to_string());
    let model = report
        .devicetree
        .model
        .as_deref()
        .map(|s| format!("\"{}\"", json_escape(s)))
        .unwrap_or_else(|| "null".to_string());

    format!(
        "{{\n  \"product_version\": \"{}\",\n  \"product_build_version\": \"{}\",\n  \"device_class\": \"{}\",\n  \"variant\": \"{}\",\n  \"ipsw_size_bytes\": {},\n  \"boot_assets_downloaded_bytes\": {},\n  \"total_downloaded_bytes\": {},\n  \"range_requests\": {},\n  \"elapsed_ms\": {},\n  \"kernel\": {{\n    \"path\": \"{}\",\n    \"uuid\": \"{}\",\n    \"im4p_bytes\": {},\n    \"raw_macho_bytes\": {},\n    \"virt_base\": \"{:#x}\",\n    \"fairplay_start_va\": \"{:#x}\",\n    \"timebase_cave_va\": \"{:#x}\",\n    \"el0_sync_vector_va\": {},\n    \"kvm_compat_sites\": {},\n    \"full_os_service_sites\": {},\n    \"fips_hmac_sites\": {}\n  }},\n  \"devicetree\": {{\n    \"path\": \"{}\",\n    \"model\": {},\n    \"root_properties\": {},\n    \"root_children\": {},\n    \"raw_bytes\": {}\n  }},\n  \"trustcache\": {},\n  \"cryptex1\": {},\n  \"rootfs\": {}\n}}\n",
        json_escape(&report.manifest.product_version),
        json_escape(&report.manifest.product_build_version),
        json_escape(&report.manifest.device_class),
        json_escape(&report.manifest.variant),
        report.ipsw_size,
        report.boot_assets_bytes_transferred,
        report.total_bytes_transferred,
        report.http_requests,
        report.elapsed_ms,
        json_escape(&report.manifest.kernelcache.path),
        json_escape(&report.kernel.uuid),
        report.kernel.im4p_bytes,
        report.kernel.raw_macho_bytes,
        report.kernel.virt_base,
        report.kernel.fairplay_start_va,
        report.kernel.timebase_cave_va,
        el0_va,
        report.kernel.kvm_compat_sites,
        report.kernel.full_os_service_sites,
        report.kernel.fips_hmac_sites,
        json_escape(&report.manifest.devicetree.path),
        model,
        report.devicetree.root_properties,
        report.devicetree.root_children,
        report.devicetree.raw_bytes,
        tc_json,
        cryptex_json,
        rootfs_json,
    )
}

/// Builds a verified Kido `vma2` VM boot bundle from an Apple UniversalMac
/// `.ipsw` URL or local file into `out_dir` without any macOS host tools.
pub fn build_vma2_bundle(
    source: &str,
    out_dir: &Path,
    opts: &BundleBuildOptions,
) -> Result<BundleBuildReport, String> {
    build_vma2_bundle_with_progress(source, out_dir, opts, None)
}

/// Builds a verified Kido `vma2` VM boot bundle with optional incremental progress reporting.
pub fn build_vma2_bundle_with_progress(
    source: &str,
    out_dir: &Path,
    opts: &BundleBuildOptions,
    mut progress: Option<&mut dyn ProgressSink>,
) -> Result<BundleBuildReport, String> {
    let t0 = Instant::now();
    if let Some(ref raw_uuid) = opts.preboot_uuid {
        let _ = validate_preboot_uuid(raw_uuid)?;
        if !opts.extract_cryptex {
            return Err("--preboot-uuid requires --extract-cryptex".to_string());
        }
    }
    if opts.extract_os && opts.extract_cryptex && opts.aea_sym_key_override.is_some() {
        return Err(
            "--key-hex cannot be combined with both --extract-os and --extract-cryptex (each AEA1 archive uses a distinct symmetric key; use --fcs-key-pem or stage-cryptex separately)"
                .to_string(),
        );
    }
    ensure_root_dir_no_symlink(out_dir)?;

    emit_step_progress(&mut progress, "open", 0, 1, "opening IPSW archive");
    let reader = open_source(source)?;
    let index = ZipArchiveIndex::open(reader.as_ref())?;
    emit_step_progress(&mut progress, "open", 1, 1, "ZIP64 directory loaded");

    // 1. Extract and parse BuildManifest.plist
    let bm_entry = index
        .find("BuildManifest.plist")
        .ok_or_else(|| "IPSW missing BuildManifest.plist".to_string())?;
    emit_progress(
        &mut progress,
        "manifest",
        0,
        bm_entry.compressed_size,
        "extracting BuildManifest.plist",
    );
    let bm_xml = index.extract_entry(reader.as_ref(), bm_entry, MAX_MANIFEST_BYTES)?;
    let manifest = Vma2BuildManifest::from_xml(&bm_xml)?;
    fs::write(out_dir.join("BuildManifest.plist"), &bm_xml)
        .map_err(|e| format!("write BuildManifest.plist: {e}"))?;
    if progress.is_some() {
        let detail = format!(
            "macOS {} ({}) [{}]",
            manifest.product_version, manifest.product_build_version, manifest.device_class
        );
        emit_progress(
            &mut progress,
            "manifest",
            bm_entry.compressed_size,
            bm_entry.compressed_size,
            &detail,
        );
    }

    // 2. Selectively extract kernelcache, unwrap IM4P, and verify via Vma2ResolvedProfile::resolve()
    let kc_entry = index
        .find(&manifest.kernelcache.path)
        .ok_or_else(|| format!("IPSW missing kernelcache {}", manifest.kernelcache.path))?;
    emit_progress(
        &mut progress,
        "kernelcache",
        0,
        kc_entry.compressed_size,
        &manifest.kernelcache.path,
    );
    let kc_im4p = index.extract_entry(reader.as_ref(), kc_entry, MAX_KERNELCACHE_BYTES)?;
    let (kc_raw, kernel_summary) = verify_kernelcache_bytes(&kc_im4p)?;
    let kc_name = Path::new(&manifest.kernelcache.path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("kernelcache.release.vma2");
    fs::write(out_dir.join(kc_name), &kc_im4p)
        .map_err(|e| format!("write {kc_name}: {e}"))?;
    if opts.unpack_raw {
        fs::write(out_dir.join("kernelcache.raw"), &kc_raw)
            .map_err(|e| format!("write kernelcache.raw: {e}"))?;
    }
    emit_progress(
        &mut progress,
        "kernelcache",
        kc_entry.compressed_size,
        kc_entry.compressed_size,
        kc_name,
    );

    // 3. Selectively extract DeviceTree, unwrap IM4P, and validate ADT structure
    let dt_entry = index
        .find(&manifest.devicetree.path)
        .ok_or_else(|| format!("IPSW missing DeviceTree {}", manifest.devicetree.path))?;
    emit_progress(
        &mut progress,
        "devicetree",
        0,
        dt_entry.compressed_size,
        &manifest.devicetree.path,
    );
    let dt_im4p = index.extract_entry(reader.as_ref(), dt_entry, MAX_DEVICETREE_BYTES)?;
    let dt_raw = unwrap_im4p_or_raw_bounded(&dt_im4p, MAX_DEVICETREE_BYTES)?;
    let dt_summary = validate_adt(&dt_raw)?;
    let dt_name = Path::new(&manifest.devicetree.path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("DeviceTree.vma2.im4p");
    fs::write(out_dir.join(dt_name), &dt_im4p)
        .map_err(|e| format!("write {dt_name}: {e}"))?;
    if opts.unpack_raw {
        fs::write(out_dir.join("DeviceTree.raw"), &dt_raw)
            .map_err(|e| format!("write DeviceTree.raw: {e}"))?;
    }
    emit_progress(
        &mut progress,
        "devicetree",
        dt_entry.compressed_size,
        dt_entry.compressed_size,
        dt_name,
    );

    // 4. Selectively extract StaticTrustCache, unwrap IM4P, and validate v1/v2 header
    let trustcache_summary = if let Some(ref tc_comp) = manifest.static_trustcache {
        let tc_entry = index
            .find(&tc_comp.path)
            .ok_or_else(|| format!("IPSW missing StaticTrustCache {}", tc_comp.path))?;
        emit_progress(
            &mut progress,
            "trustcache",
            0,
            tc_entry.compressed_size,
            &tc_comp.path,
        );
        let tc_im4p = index.extract_entry(reader.as_ref(), tc_entry, MAX_TRUSTCACHE_BYTES)?;
        let tc_raw = unwrap_im4p_or_raw_bounded(&tc_im4p, MAX_TRUSTCACHE_BYTES)?;
        let summary = validate_trustcache(&tc_raw)?;
        let tc_name = Path::new(&tc_comp.path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("static.trustcache");
        fs::write(out_dir.join(tc_name), &tc_im4p)
            .map_err(|e| format!("write {tc_name}: {e}"))?;
        if opts.unpack_raw {
            fs::write(out_dir.join("static.trustcache.raw"), &tc_raw)
                .map_err(|e| format!("write static.trustcache.raw: {e}"))?;
        }
        emit_progress(
            &mut progress,
            "trustcache",
            tc_entry.compressed_size,
            tc_entry.compressed_size,
            tc_name,
        );
        Some(summary)
    } else {
        None
    };

    let boot_assets_bytes_transferred = reader.stats().bytes_read;

    // 4b. Stage sealed Cryptex1 authapfs metadata and sealed os.dmg / app.dmg
    //     only when explicitly requested via --extract-cryptex.
    let cryptex1 = if opts.extract_cryptex {
        Some(stage_cryptex1_from_index(
            reader.as_ref(),
            &index,
            &manifest,
            out_dir,
            &Cryptex1StageOptions {
                preboot_uuid: opts.preboot_uuid.clone(),
                extract_images: true,
                fcs_key_pem_override: opts.fcs_key_pem_override.clone(),
                aea_sym_key_override: opts.aea_sym_key_override,
            },
            &mut progress,
        )?)
    } else {
        None
    };

    // 5. Probe OS DMG format (AEA1 / UDIF / raw APFS)
    let os_entry = index
        .find(&manifest.os_dmg.path)
        .ok_or_else(|| format!("IPSW missing OS DMG {}", manifest.os_dmg.path))?;
    let os_probe_key = if opts.extract_cryptex && !opts.extract_os {
        None
    } else {
        opts.aea_sym_key_override
    };
    emit_step_progress(&mut progress, "probe_rootfs", 0, 1, &manifest.os_dmg.path);
    let rootfs = probe_os_dmg(
        reader.as_ref(),
        &index,
        os_entry,
        opts.skip_fcs_probe,
        opts.fcs_key_pem_override.as_deref(),
        os_probe_key,
    )?;
    emit_step_progress(&mut progress, "probe_rootfs", 1, 1, "OS DMG probed");

    // 6. Optional full sparse OS DMG streaming extraction (staged to unique sibling temp path
    //    and renamed atomically only after all integrity checks succeed, preserving any existing
    //    os-apfs.raw on failure).
    let os_extract = if opts.extract_os {
        static OS_STAGE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let data_off = index.entry_data_offset(reader.as_ref(), os_entry)?;
        let os_out = out_dir.join("os-apfs.raw");
        let seq = OS_STAGE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let os_tmp = out_dir.join(format!(
            ".os-apfs.raw.tmp.{}.{stamp}.{seq}",
            std::process::id()
        ));
        let mut os_guard = TempFileGuard::new(os_tmp.clone());
        match &rootfs {
            RootfsFormatProbe::Aea1 { .. } => {
                let hdr =
                    AeaHeader::read_from_range(reader.as_ref(), data_off, os_entry.compressed_size)?;
                let sym_key = if let Some(k) = opts.aea_sym_key_override {
                    k
                } else if let Some(ref pem) = opts.fcs_key_pem_override {
                    hdr.unwrap_fcs_key_with_pem(pem)?
                } else {
                    hdr.fetch_and_unwrap_public_fcs_key()?
                };
                let stream = reader.open_stream(data_off, os_entry.compressed_size)?;
                let mut hashing = HashingReader::new(stream, "os-apfs.raw", None)?;
                let mut plain_digest =
                    StreamingDigest::new("os-apfs.raw", manifest.os_dmg.digest_hex.as_deref())?;
                let summary = extract_aea1_profile1_stream_with_progress(
                    &mut hashing,
                    &sym_key,
                    &os_tmp,
                    None,
                    |chunk| plain_digest.update(chunk),
                    |done, total| emit_progress(&mut progress, "extract_os", done, total, "os-apfs.raw"),
                )?;
                hashing.finish_and_verify(os_entry.compressed_size, os_entry.crc32, "os-apfs.raw")?;
                plain_digest.verify("os-apfs.raw")?;
                fs::rename(&os_tmp, &os_out).map_err(|e| {
                    format!(
                        "bundle: rename {} -> {}: {e}",
                        os_tmp.display(),
                        os_out.display()
                    )
                })?;
                os_guard.disarm();
                Some(summary)
            }
            RootfsFormatProbe::Udif { .. } => {
                let u = extract_udif_to_sparse_with_progress(
                    reader.as_ref(),
                    data_off,
                    os_entry.compressed_size,
                    &os_tmp,
                    None,
                    |done, total| emit_progress(&mut progress, "extract_os", done, total, "os-apfs.raw"),
                )?;
                fs::rename(&os_tmp, &os_out).map_err(|e| {
                    format!(
                        "bundle: rename {} -> {}: {e}",
                        os_tmp.display(),
                        os_out.display()
                    )
                })?;
                os_guard.disarm();
                Some(AeaExtractSummary {
                    raw_bytes: u.output_bytes,
                    written_non_zero_bytes: u.written_bytes,
                    sparse_zero_bytes: u.sparse_zero_bytes,
                    clusters_processed: 1,
                    segments_processed: u.chunks_processed as u64,
                })
            }
            _ => {
                return Err(format!(
                    "extract-os not supported for rootfs format of {}",
                    manifest.os_dmg.path
                ));
            }
        }
    } else {
        None
    };

    let final_stats = reader.stats();
    let report = BundleBuildReport {
        out_dir: out_dir.to_path_buf(),
        ipsw_size: index.total_size,
        manifest,
        kernel: kernel_summary,
        devicetree: dt_summary,
        trustcache: trustcache_summary,
        cryptex1,
        rootfs,
        os_extract,
        boot_assets_bytes_transferred,
        total_bytes_transferred: final_stats.bytes_read,
        http_requests: final_stats.requests,
        elapsed_ms: t0.elapsed().as_millis() as u64,
    };

    fs::write(out_dir.join("bundle.json"), render_bundle_json(&report))
        .map_err(|e| format!("write bundle.json: {e}"))?;
    emit_progress(
        &mut progress,
        "done",
        report.total_bytes_transferred,
        report.total_bytes_transferred,
        "vma2 bundle ready",
    );
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_trustcache_v2_and_rejects_truncated_buffer() {
        let mut tc = vec![0u8; 24 + 24 * 3];
        tc[0..4].copy_from_slice(&2u32.to_le_bytes());
        tc[4..20].copy_from_slice(&[0xaa; 16]);
        tc[20..24].copy_from_slice(&3u32.to_le_bytes());
        let s = validate_trustcache(&tc).unwrap();
        assert_eq!(s.version, 2);
        assert_eq!(s.entry_count, 3);
        assert_eq!(s.raw_bytes, 96);

        assert!(validate_trustcache(&tc[..50]).is_err());
    }

    #[test]
    fn validates_minimal_adt_header_and_model_property() {
        let mut adt = Vec::new();
        adt.extend_from_slice(&2u32.to_le_bytes()); // 2 properties
        adt.extend_from_slice(&0u32.to_le_bytes()); // 0 children

        let mut prop_model = [0u8; 32];
        prop_model[..5].copy_from_slice(b"model");
        adt.extend_from_slice(&prop_model);
        let val1 = b"VirtualMac2,1\0";
        adt.extend_from_slice(&(val1.len() as u32).to_le_bytes());
        adt.extend_from_slice(val1);
        adt.extend_from_slice(&[0u8; 2]); // align to 4

        let mut prop_compat = [0u8; 32];
        prop_compat[..10].copy_from_slice(b"compatible");
        adt.extend_from_slice(&prop_compat);
        let val2 = b"vma2macosap\0";
        adt.extend_from_slice(&(val2.len() as u32).to_le_bytes());
        adt.extend_from_slice(val2);

        let summary = validate_adt(&adt).unwrap();
        assert_eq!(summary.root_properties, 2);
        assert_eq!(summary.model.as_deref(), Some("VirtualMac2,1"));
        assert_eq!(summary.compatible.as_deref(), Some("vma2macosap"));
    }

    #[test]
    fn inspects_synthetic_ipsw_over_http_range_with_raw_apfs_os_dmg() {
        use crate::ipsw::inflate::crc32;
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::thread;

        let manifest_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>ProductVersion</key><string>27.3.1</string>
  <key>ProductBuildVersion</key><string>26C91</string>
  <key>BuildIdentities</key><array><dict>
    <key>Info</key><dict>
      <key>DeviceClass</key><string>vma2macosap</string>
      <key>RestoreBehavior</key><string>Erase</string>
      <key>Variant</key><string>Customer Erase Install (IPSW)</string>
    </dict>
    <key>Manifest</key><dict>
      <key>OS</key><dict><key>Info</key><dict><key>Path</key><string>os.dmg</string></dict></dict>
      <key>KernelCache</key><dict><key>Info</key><dict><key>Path</key><string>kc</string></dict></dict>
      <key>DeviceTree</key><dict><key>Info</key><dict><key>Path</key><string>dt</string></dict></dict>
    </dict>
  </dict></array>
</dict></plist>"#;

        let mut os_dmg = vec![0u8; 65536];
        os_dmg[32..36].copy_from_slice(b"NXSB");
        os_dmg[36..40].copy_from_slice(&4096u32.to_le_bytes());
        os_dmg[40..48].copy_from_slice(&16u64.to_le_bytes());

        // Assemble minimal ZIP archive with Store entries.
        let mut zip = Vec::new();
        let mut cd = Vec::new();
        for &(name, data) in &[
            ("os.dmg", os_dmg.as_slice()),
            ("BuildManifest.plist", manifest_xml.as_slice()),
        ] {
            let lhoff = zip.len() as u32;
            let c = crc32(data);
            zip.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            zip.extend_from_slice(&20u16.to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes());
            zip.extend_from_slice(&0u32.to_le_bytes());
            zip.extend_from_slice(&c.to_le_bytes());
            zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
            zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
            zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes());
            zip.extend_from_slice(name.as_bytes());
            zip.extend_from_slice(data);

            cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&c.to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&lhoff.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_off = zip.len() as u32;
        let cd_len = cd.len() as u32;
        zip.extend_from_slice(&cd);
        zip.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&2u16.to_le_bytes());
        zip.extend_from_slice(&2u16.to_le_bytes());
        zip.extend_from_slice(&cd_len.to_le_bytes());
        zip.extend_from_slice(&cd_off.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());

        let archive = Arc::new(zip);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_arc = Arc::clone(&archive);
        let srv = thread::spawn(move || {
            for _ in 0..8 {
                let (mut conn, _) = listener.accept().unwrap();
                let mut br = BufReader::new(conn.try_clone().unwrap());
                let mut req_line = String::new();
                br.read_line(&mut req_line).unwrap();
                let method = req_line.split_whitespace().next().unwrap_or("");
                let mut range_hdr = None;
                loop {
                    let mut line = String::new();
                    br.read_line(&mut line).unwrap();
                    if line == "\r\n" || line == "\n" || line.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("range") {
                            range_hdr = Some(v.trim().to_string());
                        }
                    }
                }
                if method == "HEAD" {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\n\r\n",
                        srv_arc.len()
                    );
                    conn.write_all(resp.as_bytes()).unwrap();
                } else if let Some(rh) = range_hdr {
                    let (a, b) = rh.strip_prefix("bytes=").unwrap().split_once('-').unwrap();
                    let s: usize = a.parse().unwrap();
                    let e: usize = b.parse().unwrap();
                    let slice = &srv_arc[s..=e];
                    let resp = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\n\r\n",
                        slice.len()
                    );
                    conn.write_all(resp.as_bytes()).unwrap();
                    conn.write_all(slice).unwrap();
                }
            }
        });

        let url = format!("http://{addr}/Synthetic.ipsw");
        let rep = inspect_ipsw(&url, true).unwrap();
        assert_eq!(rep.manifest.product_build_version, "26C91");
        match rep.rootfs {
            RootfsFormatProbe::RawApfs { apfs, .. } => {
                assert_eq!(apfs.block_size, 4096);
                assert_eq!(apfs.block_count, 16);
                assert_eq!(apfs.total_bytes, 65536);
            }
            other => panic!("expected RawApfs probe, got {other:?}"),
        }
        srv.join().unwrap();
    }

    #[test]
    fn inspect_ipsw_with_progress_emits_stages_and_renders_json() {
        let manifest_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>ProductVersion</key><string>27.3.1</string>
  <key>ProductBuildVersion</key><string>26C91</string>
  <key>BuildIdentities</key><array><dict>
    <key>Info</key><dict>
      <key>DeviceClass</key><string>vma2macosap</string>
      <key>RestoreBehavior</key><string>Erase</string>
      <key>Variant</key><string>Customer Erase Install (IPSW)</string>
    </dict>
    <key>Manifest</key><dict>
      <key>OS</key><dict><key>Info</key><dict><key>Path</key><string>os.dmg</string></dict></dict>
      <key>KernelCache</key><dict><key>Info</key><dict><key>Path</key><string>kc</string></dict></dict>
      <key>DeviceTree</key><dict><key>Info</key><dict><key>Path</key><string>dt</string></dict></dict>
    </dict>
  </dict></array>
</dict></plist>"#;
        let mut os_dmg = vec![0u8; 65536];
        os_dmg[32..36].copy_from_slice(b"NXSB");
        os_dmg[36..40].copy_from_slice(&4096u32.to_le_bytes());
        os_dmg[40..48].copy_from_slice(&16u64.to_le_bytes());

        let zip = build_store_zip(&[
            ("os.dmg", os_dmg.as_slice()),
            ("BuildManifest.plist", manifest_xml.as_slice()),
        ]);
        let tmp = std::env::temp_dir().join(format!(
            "kido_ipsw_progress_inspect_{}.ipsw",
            std::process::id()
        ));
        fs::write(&tmp, &zip).unwrap();

        let mut buf: Vec<u8> = Vec::new();
        let mut sink = crate::ipsw::progress::JsonWriterProgress::with_interval(
            &mut buf,
            std::time::Duration::from_millis(0),
        );
        let rep = inspect_ipsw_with_progress(tmp.to_str().unwrap(), true, Some(&mut sink)).unwrap();
        drop(sink);
        let _ = fs::remove_file(&tmp);

        let lines = String::from_utf8(buf).unwrap();
        assert!(lines.contains("\"stage\":\"open\""), "missing open: {lines}");
        assert!(lines.contains("\"stage\":\"manifest\""), "missing manifest: {lines}");
        assert!(lines.contains("\"stage\":\"probe_rootfs\""), "missing probe_rootfs: {lines}");
        assert!(lines.contains("\"stage\":\"done\""), "missing done: {lines}");

        let json = render_inspect_json(&rep);
        assert!(json.contains("\"product_version\":\"27.3.1\""), "bad json: {json}");
        assert!(json.contains("\"product_build_version\":\"26C91\""), "bad json: {json}");
        assert!(json.contains("\"format\":\"raw_apfs\""), "bad json: {json}");
    }

    fn build_store_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use crate::ipsw::inflate::crc32;
        let mut zip = Vec::new();
        let mut cd = Vec::new();
        for &(name, data) in entries {
            let lhoff = zip.len() as u32;
            let c = crc32(data);
            zip.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            zip.extend_from_slice(&20u16.to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes());
            zip.extend_from_slice(&0u32.to_le_bytes());
            zip.extend_from_slice(&c.to_le_bytes());
            zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
            zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
            zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes());
            zip.extend_from_slice(name.as_bytes());
            zip.extend_from_slice(data);

            cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&c.to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&lhoff.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_off = zip.len() as u32;
        let cd_len = cd.len() as u32;
        let count = entries.len() as u16;
        zip.extend_from_slice(&cd);
        zip.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&count.to_le_bytes());
        zip.extend_from_slice(&count.to_le_bytes());
        zip.extend_from_slice(&cd_len.to_le_bytes());
        zip.extend_from_slice(&cd_off.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip
    }

    fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if val.len() < 0x80 {
            out.push(val.len() as u8);
        } else if val.len() <= 0xff {
            out.push(0x81);
            out.push(val.len() as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(val.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(val);
        out
    }

    fn der_private_4cc(fourcc: &[u8; 4], inner: &[u8]) -> Vec<u8> {
        let n = u32::from_be_bytes(*fourcc);
        let mut vlq = Vec::new();
        for shift in [28, 21, 14, 7, 0] {
            let chunk = ((n >> shift) & 0x7f) as u8;
            if !vlq.is_empty() || chunk != 0 || shift == 0 {
                vlq.push(if shift > 0 { chunk | 0x80 } else { chunk });
            }
        }
        let mut out = vec![0xff];
        out.extend_from_slice(&vlq);
        if inner.len() < 0x80 {
            out.push(inner.len() as u8);
        } else if inner.len() <= 0xff {
            out.push(0x81);
            out.push(inner.len() as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(inner.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(inner);
        out
    }

    fn make_im4p(tag: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut inner = Vec::new();
        inner.extend_from_slice(&der_tlv(0x16, b"IM4P"));
        inner.extend_from_slice(&der_tlv(0x16, tag));
        inner.extend_from_slice(&der_tlv(0x16, b"cryptex"));
        inner.extend_from_slice(&der_tlv(0x04, payload));
        der_tlv(0x30, &inner)
    }

    fn make_im4m_ticket(
        os_ver: Option<&str>,
        sdom: u8,
        bord: u8,
        chip: &[u8],
        include_ecid: bool,
    ) -> Vec<u8> {
        let mut manp_entries = Vec::new();
        if let Some(ver) = os_ver {
            let mut kv = der_tlv(0x16, b"vnum");
            kv.extend_from_slice(&der_tlv(0x16, ver.as_bytes()));
            manp_entries.extend_from_slice(&der_private_4cc(b"vnum", &der_tlv(0x30, &kv)));
        }
        for (k, v) in [
            (b"SDOM", der_tlv(0x02, &[sdom])),
            (b"BORD", der_tlv(0x02, &[bord])),
            (b"CHIP", der_tlv(0x02, chip)),
        ] {
            let mut kv = der_tlv(0x16, k);
            kv.extend_from_slice(&v);
            manp_entries.extend_from_slice(&der_private_4cc(k, &der_tlv(0x30, &kv)));
        }
        if include_ecid {
            let mut kv = der_tlv(0x16, b"ECID");
            kv.extend_from_slice(&der_tlv(0x02, &[0x12, 0x34, 0x56, 0x78]));
            manp_entries.extend_from_slice(&der_private_4cc(b"ECID", &der_tlv(0x30, &kv)));
        }
        let mut manp_body = der_tlv(0x16, b"MANP");
        manp_body.extend_from_slice(&der_tlv(0x31, &manp_entries));
        let manp_wrap = der_private_4cc(b"MANP", &der_tlv(0x30, &manp_body));

        let mut manb_body = der_tlv(0x16, b"MANB");
        manb_body.extend_from_slice(&der_tlv(0x31, &manp_wrap));
        let manb_wrap = der_private_4cc(b"MANB", &der_tlv(0x30, &manb_body));

        let dummy_cert = der_tlv(0x30, &[0x02, 0x01, 0x01]);
        let mut body = Vec::new();
        body.extend_from_slice(&der_tlv(0x16, b"IM4M"));
        body.extend_from_slice(&der_tlv(0x02, &[0]));
        body.extend_from_slice(&der_tlv(0x31, &manb_wrap));
        body.extend_from_slice(&der_tlv(0x04, &[0x42; 16]));
        body.extend_from_slice(&der_tlv(0x30, &dummy_cert));
        der_tlv(0x30, &body)
    }

    fn make_global_im4m(os_ver: &str) -> Vec<u8> {
        make_im4m_ticket(Some(os_ver), 1, 0x20, &[0x00, 0xfe, 0x00], false)
    }

    fn make_unique_test_dir(prefix: &str) -> TempDirGuard {
        let base = std::env::temp_dir();
        create_exclusive_sibling_dir(&base, prefix).unwrap()
    }

    fn make_valid_apfs_image(block_count: u64, byte_len: usize) -> Vec<u8> {
        let mut img = vec![0u8; byte_len];
        img[32..36].copy_from_slice(b"NXSB");
        img[36..40].copy_from_slice(&4096u32.to_le_bytes());
        img[40..48].copy_from_slice(&block_count.to_le_bytes());
        img
    }

    fn make_valid_trustcache_payload(entry_count: u32) -> Vec<u8> {
        let mut tc_payload = vec![0u8; 24 + 24 * (entry_count as usize)];
        tc_payload[0..4].copy_from_slice(&2u32.to_le_bytes());
        tc_payload[4..20].copy_from_slice(&[0x11; 16]);
        tc_payload[20..24].copy_from_slice(&entry_count.to_le_bytes());
        tc_payload
    }

    struct CryptexFixture {
        os_rh: Vec<u8>,
        app_rh: Vec<u8>,
        os_tc: Vec<u8>,
        app_tc: Vec<u8>,
        ticket: Vec<u8>,
        os_img: Vec<u8>,
        app_img: Vec<u8>,
        manifest_xml: String,
    }

    fn make_cryptex_fixture() -> CryptexFixture {
        let tc_payload = make_valid_trustcache_payload(2);
        let os_rh = make_im4p(b"cssy", &[0xaa; 48]);
        let app_rh = make_im4p(b"casy", &[0xbb; 48]);
        let os_tc = make_im4p(b"trcs", &tc_payload);
        let app_tc = make_im4p(b"trca", &tc_payload);
        let ticket = make_global_im4m("26.3.91.0.0,0");
        let mut os_img = make_valid_apfs_image(2, 8192);
        os_img[72..88].fill(0x11);
        let mut app_img = make_valid_apfs_image(2, 8192);
        app_img[72..88].fill(0x22);
        let manifest_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>ProductVersion</key><string>27.3.1</string>
  <key>ProductBuildVersion</key><string>26C91</string>
  <key>BuildIdentities</key><array><dict>
    <key>ApBoardID</key><string>0x20</string>
    <key>ApChipID</key><string>0xfe00</string>
    <key>Info</key><dict>
      <key>DeviceClass</key><string>vma2macosap</string>
      <key>MacOSVariant</key><string>macOS Customer</string>
      <key>RestoreBehavior</key><string>Erase</string>
      <key>Variant</key><string>Customer Erase Install (IPSW)</string>
    </dict>
    <key>Manifest</key><dict>
      <key>OS</key><dict><key>Info</key><dict><key>Path</key><string>os.dmg</string></dict></dict>
      <key>KernelCache</key><dict><key>Info</key><dict><key>Path</key><string>kc</string></dict></dict>
      <key>DeviceTree</key><dict><key>Info</key><dict><key>Path</key><string>dt</string></dict></dict>
      <key>Cryptex1,SystemOS</key><dict>
        <key>Digest</key><data>{}</data>
        <key>Info</key><dict><key>Path</key><string>cryptex-os.dmg</string></dict>
      </dict>
      <key>Cryptex1,SystemVolume</key><dict>
        <key>Digest</key><data>{}</data>
        <key>Info</key><dict><key>Path</key><string>Firmware/cryptex-os.dmg.root_hash</string></dict>
      </dict>
      <key>Cryptex1,SystemTrustCache</key><dict>
        <key>Digest</key><data>{}</data>
        <key>Info</key><dict><key>Path</key><string>Firmware/cryptex-os.dmg.trustcache</string></dict>
      </dict>
      <key>Cryptex1,AppOS</key><dict>
        <key>Digest</key><data>{}</data>
        <key>Info</key><dict><key>Path</key><string>cryptex-app.dmg</string></dict>
      </dict>
      <key>Cryptex1,AppVolume</key><dict>
        <key>Digest</key><data>{}</data>
        <key>Info</key><dict><key>Path</key><string>Firmware/cryptex-app.dmg.root_hash</string></dict>
      </dict>
      <key>Cryptex1,AppTrustCache</key><dict>
        <key>Digest</key><data>{}</data>
        <key>Info</key><dict><key>Path</key><string>Firmware/cryptex-app.dmg.trustcache</string></dict>
      </dict>
    </dict>
  </dict></array>
</dict></plist>"#,
            encode_base64(&Sha384::digest(&os_img)),
            encode_base64(&Sha384::digest(&os_rh)),
            encode_base64(&Sha384::digest(&os_tc)),
            encode_base64(&Sha384::digest(&app_img)),
            encode_base64(&Sha384::digest(&app_rh)),
            encode_base64(&Sha384::digest(&app_tc)),
        );
        CryptexFixture {
            os_rh,
            app_rh,
            os_tc,
            app_tc,
            ticket,
            os_img,
            app_img,
            manifest_xml,
        }
    }

    fn encode_base64(input: &[u8]) -> String {
        const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        let mut i = 0;
        while i < input.len() {
            let b0 = input[i];
            let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
            let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
            out.push(TBL[(b0 >> 2) as usize] as char);
            out.push(TBL[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if i + 1 < input.len() {
                out.push(TBL[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if i + 2 < input.len() {
                out.push(TBL[(b2 & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
            i += 3;
        }
        out
    }

    #[test]
    fn stages_sealed_cryptex1_complete_layout_and_replaces_atomically() {
        let fx = make_cryptex_fixture();
        let zip = build_store_zip(&[
            ("BuildManifest.plist", fx.manifest_xml.as_bytes()),
            ("os.dmg", &fx.os_img),
            ("cryptex-os.dmg", &fx.os_img),
            ("cryptex-app.dmg", &fx.app_img),
            ("Firmware/cryptex-os.dmg.root_hash", &fx.os_rh),
            ("Firmware/cryptex-os.dmg.trustcache", &fx.os_tc),
            ("Firmware/cryptex-app.dmg.root_hash", &fx.app_rh),
            ("Firmware/cryptex-app.dmg.trustcache", &fx.app_tc),
            (
                "Firmware/Manifests/restore/cryptex1/macOS Customer/apticket.vma2macosap.im4m",
                &fx.ticket,
            ),
        ]);

        let tmp = make_unique_test_dir("kido-cryptex1-stage");
        let ipsw_path = tmp.path().join("test.ipsw");
        fs::write(&ipsw_path, &zip).unwrap();

        let preboot_dir = tmp.path().join("preboot");
        let summary = stage_cryptex1_from_ipsw(
            ipsw_path.to_str().unwrap(),
            &preboot_dir,
            &Cryptex1StageOptions {
                preboot_uuid: Some("12345678-1234-4321-8765-123456789abc".to_string()),
                extract_images: true,
                ..Cryptex1StageOptions::default()
            },
        )
        .unwrap();

        let want_dir = preboot_dir
            .join("12345678-1234-4321-8765-123456789ABC")
            .join("cryptex1")
            .join("current");
        assert_eq!(summary.current_dir, want_dir);
        assert_eq!(summary.os_version.as_deref(), Some("26.3.91.0.0,0"));
        assert_eq!(
            summary.ticket_filename.as_deref(),
            Some("apticket.vma2macosap.im4m")
        );
        assert_eq!(summary.os_root_hash_tag.as_deref(), Some("cssy"));
        assert_eq!(summary.app_root_hash_tag.as_deref(), Some("casy"));
        assert_eq!(summary.os_trustcache.as_ref().unwrap().entry_count, 2);
        assert_eq!(summary.app_trustcache.as_ref().unwrap().entry_count, 2);
        assert_eq!(summary.os_image.as_ref().unwrap().format, "raw_apfs");
        assert_eq!(summary.app_image.as_ref().unwrap().format, "raw_apfs");

        for rel in [
            "Cryptexes/OS",
            "Cryptexes/App",
            "Cryptexes/Incoming/OS",
            "Cryptexes/Incoming/App",
        ] {
            assert!(preboot_dir.join(rel).is_dir());
        }
        assert_eq!(
            fs::read(want_dir.join("apticket.vma2macosap.im4m")).unwrap(),
            fx.ticket
        );
        assert_eq!(fs::read(want_dir.join("os.dmg.root_hash")).unwrap(), fx.os_rh);
        assert_eq!(fs::read(want_dir.join("os.dmg.trustcache")).unwrap(), fx.os_tc);
        assert_eq!(fs::read(want_dir.join("app.dmg.root_hash")).unwrap(), fx.app_rh);
        assert_eq!(fs::read(want_dir.join("app.dmg.trustcache")).unwrap(), fx.app_tc);
        assert_eq!(fs::read(want_dir.join("os.dmg")).unwrap(), fx.os_img);
        assert_eq!(fs::read(want_dir.join("app.dmg")).unwrap(), fx.app_img);

        // Re-staging metadata-only into an existing directory replaces current/ atomically
        // without mixing stale os.dmg/app.dmg from the previous build.
        let summary2 = stage_cryptex1_from_ipsw(
            ipsw_path.to_str().unwrap(),
            &preboot_dir,
            &Cryptex1StageOptions {
                preboot_uuid: Some("12345678-1234-4321-8765-123456789abc".to_string()),
                extract_images: false,
                ..Cryptex1StageOptions::default()
            },
        )
        .unwrap();
        assert_eq!(summary2.current_dir, want_dir);
        assert!(!want_dir.join("os.dmg").exists());
        assert!(!want_dir.join("app.dmg").exists());
        assert!(want_dir.join("apticket.vma2macosap.im4m").is_file());
    }

    #[cfg(unix)]
    #[test]
    fn cryptex1_staging_rejects_symlinks_and_cleans_up_failed_stage() {
        use std::os::unix::fs::symlink;

        let fx = make_cryptex_fixture();
        let zip = build_store_zip(&[
            ("BuildManifest.plist", fx.manifest_xml.as_bytes()),
            ("cryptex-os.dmg", &fx.os_img),
            ("cryptex-app.dmg", &fx.app_img),
            ("Firmware/cryptex-os.dmg.root_hash", &fx.os_rh),
            ("Firmware/cryptex-os.dmg.trustcache", &fx.os_tc),
            ("Firmware/cryptex-app.dmg.root_hash", &fx.app_rh),
            ("Firmware/cryptex-app.dmg.trustcache", &fx.app_tc),
            (
                "Firmware/Manifests/restore/cryptex1/macOS Customer/apticket.vma2macosap.im4m",
                &fx.ticket,
            ),
        ]);
        let tmp = make_unique_test_dir("kido-cryptex1-symlink");
        let ipsw_path = tmp.path().join("valid.ipsw");
        fs::write(&ipsw_path, &zip).unwrap();

        // 1. Symlink at out_dir/cryptex1/current must be rejected without writing to target.
        let victim = tmp.path().join("victim");
        fs::create_dir_all(&victim).unwrap();
        let sym_out = tmp.path().join("sym_out");
        fs::create_dir_all(sym_out.join("cryptex1")).unwrap();
        symlink(&victim, sym_out.join("cryptex1/current")).unwrap();
        let err = stage_cryptex1_from_ipsw(
            ipsw_path.to_str().unwrap(),
            &sym_out,
            &Cryptex1StageOptions::default(),
        )
        .unwrap_err();
        assert!(err.contains("symlink"), "unexpected symlink error: {err}");
        assert!(fs::read_dir(&victim).unwrap().next().is_none());

        // 2. Failed image stage must leave zero staging dirs and zero partial files in current/.
        let bad_app_img = vec![0xdeu8; 8192];
        let zip_bad = build_store_zip(&[
            ("BuildManifest.plist", fx.manifest_xml.as_bytes()),
            ("cryptex-os.dmg", &fx.os_img),
            ("cryptex-app.dmg", &bad_app_img),
            ("Firmware/cryptex-os.dmg.root_hash", &fx.os_rh),
            ("Firmware/cryptex-os.dmg.trustcache", &fx.os_tc),
            ("Firmware/cryptex-app.dmg.root_hash", &fx.app_rh),
            ("Firmware/cryptex-app.dmg.trustcache", &fx.app_tc),
            (
                "Firmware/Manifests/restore/cryptex1/macOS Customer/apticket.vma2macosap.im4m",
                &fx.ticket,
            ),
        ]);
        let bad_ipsw = tmp.path().join("bad_img.ipsw");
        fs::write(&bad_ipsw, &zip_bad).unwrap();
        let fail_out = tmp.path().join("fail_out");
        assert!(stage_cryptex1_from_ipsw(
            bad_ipsw.to_str().unwrap(),
            &fail_out,
            &Cryptex1StageOptions {
                extract_images: true,
                ..Cryptex1StageOptions::default()
            },
        )
        .is_err());
        assert!(!fail_out.join("cryptex1/current").exists());
        if let Ok(entries) = fs::read_dir(fail_out.join("cryptex1")) {
            assert_eq!(
                entries.count(),
                0,
                "RAII guard must remove staging temp directory on error"
            );
        }
    }

    #[test]
    fn cryptex1_staging_rejects_digest_mismatch_wrong_tag_oversized_and_truncated_apfs() {
        let fx = make_cryptex_fixture();
        let tmp = make_unique_test_dir("kido-cryptex1-integrity");

        // 1. SHA-384 digest mismatch on root_hash fails closed.
        let mut bad_os_rh = fx.os_rh.clone();
        *bad_os_rh.last_mut().unwrap() ^= 0xff;
        let bad_rh_ipsw = tmp.path().join("bad_rh.ipsw");
        fs::write(
            &bad_rh_ipsw,
            build_store_zip(&[
                ("BuildManifest.plist", fx.manifest_xml.as_bytes()),
                ("Firmware/cryptex-os.dmg.root_hash", &bad_os_rh),
                ("Firmware/cryptex-os.dmg.trustcache", &fx.os_tc),
                ("Firmware/cryptex-app.dmg.root_hash", &fx.app_rh),
                ("Firmware/cryptex-app.dmg.trustcache", &fx.app_tc),
                (
                    "Firmware/Manifests/restore/cryptex1/macOS Customer/apticket.vma2macosap.im4m",
                    &fx.ticket,
                ),
            ]),
        )
        .unwrap();
        let err = stage_cryptex1_from_ipsw(
            bad_rh_ipsw.to_str().unwrap(),
            &tmp.path().join("out_bad_rh"),
            &Cryptex1StageOptions::default(),
        )
        .unwrap_err();
        assert!(err.contains("digest mismatch"), "unexpected err: {err}");

        // 2. SHA-384 digest mismatch on sealed os.dmg fails closed.
        let mut tampered_os_img = fx.os_img.clone();
        tampered_os_img[4096] ^= 0x55;
        let bad_dmg_ipsw = tmp.path().join("bad_dmg_digest.ipsw");
        fs::write(
            &bad_dmg_ipsw,
            build_store_zip(&[
                ("BuildManifest.plist", fx.manifest_xml.as_bytes()),
                ("cryptex-os.dmg", &tampered_os_img),
                ("cryptex-app.dmg", &fx.app_img),
                ("Firmware/cryptex-os.dmg.root_hash", &fx.os_rh),
                ("Firmware/cryptex-os.dmg.trustcache", &fx.os_tc),
                ("Firmware/cryptex-app.dmg.root_hash", &fx.app_rh),
                ("Firmware/cryptex-app.dmg.trustcache", &fx.app_tc),
                (
                    "Firmware/Manifests/restore/cryptex1/macOS Customer/apticket.vma2macosap.im4m",
                    &fx.ticket,
                ),
            ]),
        )
        .unwrap();
        let err = stage_cryptex1_from_ipsw(
            bad_dmg_ipsw.to_str().unwrap(),
            &tmp.path().join("out_bad_dmg"),
            &Cryptex1StageOptions {
                extract_images: true,
                ..Cryptex1StageOptions::default()
            },
        )
        .unwrap_err();
        assert!(err.contains("digest mismatch"), "unexpected err: {err}");

        // 3. Truncated APFS image (meta.len() < apfs.total_bytes) fails closed even with matching digest.
        let truncated_apfs = make_valid_apfs_image(16, 4096); // declares 64 KiB, file is 4 KiB
        let trunc_manifest = fx.manifest_xml.replace(
            &encode_base64(&Sha384::digest(&fx.os_img)),
            &encode_base64(&Sha384::digest(&truncated_apfs)),
        );
        let trunc_ipsw = tmp.path().join("trunc_apfs.ipsw");
        fs::write(
            &trunc_ipsw,
            build_store_zip(&[
                ("BuildManifest.plist", trunc_manifest.as_bytes()),
                ("cryptex-os.dmg", &truncated_apfs),
                ("cryptex-app.dmg", &fx.app_img),
                ("Firmware/cryptex-os.dmg.root_hash", &fx.os_rh),
                ("Firmware/cryptex-os.dmg.trustcache", &fx.os_tc),
                ("Firmware/cryptex-app.dmg.root_hash", &fx.app_rh),
                ("Firmware/cryptex-app.dmg.trustcache", &fx.app_tc),
                (
                    "Firmware/Manifests/restore/cryptex1/macOS Customer/apticket.vma2macosap.im4m",
                    &fx.ticket,
                ),
            ]),
        )
        .unwrap();
        let err = stage_cryptex1_from_ipsw(
            trunc_ipsw.to_str().unwrap(),
            &tmp.path().join("out_trunc"),
            &Cryptex1StageOptions {
                extract_images: true,
                ..Cryptex1StageOptions::default()
            },
        )
        .unwrap_err();
        assert!(err.contains("truncated"), "unexpected err: {err}");

        // 4. Wrong IM4P tag (`casy` inside SystemVolume) fails closed even when digest matches.
        let wrong_tag_manifest = fx.manifest_xml.replace(
            &encode_base64(&Sha384::digest(&fx.os_rh)),
            &encode_base64(&Sha384::digest(&fx.app_rh)),
        );
        let wrong_tag_ipsw = tmp.path().join("wrong_tag.ipsw");
        fs::write(
            &wrong_tag_ipsw,
            build_store_zip(&[
                ("BuildManifest.plist", wrong_tag_manifest.as_bytes()),
                ("Firmware/cryptex-os.dmg.root_hash", &fx.app_rh),
                ("Firmware/cryptex-os.dmg.trustcache", &fx.os_tc),
                ("Firmware/cryptex-app.dmg.root_hash", &fx.app_rh),
                ("Firmware/cryptex-app.dmg.trustcache", &fx.app_tc),
                (
                    "Firmware/Manifests/restore/cryptex1/macOS Customer/apticket.vma2macosap.im4m",
                    &fx.ticket,
                ),
            ]),
        )
        .unwrap();
        let err = stage_cryptex1_from_ipsw(
            wrong_tag_ipsw.to_str().unwrap(),
            &tmp.path().join("out_wrong_tag"),
            &Cryptex1StageOptions::default(),
        )
        .unwrap_err();
        assert!(err.contains("expected IM4P tag"), "unexpected err: {err}");

        // 5. Oversized root_hash (> 64 KiB) rejected before extraction.
        let oversized_rh = vec![0x30u8; MAX_ROOT_HASH_BYTES + 16];
        let oversized_ipsw = tmp.path().join("oversized.ipsw");
        fs::write(
            &oversized_ipsw,
            build_store_zip(&[
                ("BuildManifest.plist", fx.manifest_xml.as_bytes()),
                ("Firmware/cryptex-os.dmg.root_hash", &oversized_rh),
                ("Firmware/cryptex-os.dmg.trustcache", &fx.os_tc),
                ("Firmware/cryptex-app.dmg.root_hash", &fx.app_rh),
                ("Firmware/cryptex-app.dmg.trustcache", &fx.app_tc),
                (
                    "Firmware/Manifests/restore/cryptex1/macOS Customer/apticket.vma2macosap.im4m",
                    &fx.ticket,
                ),
            ]),
        )
        .unwrap();
        assert!(stage_cryptex1_from_ipsw(
            oversized_ipsw.to_str().unwrap(),
            &tmp.path().join("out_oversized"),
            &Cryptex1StageOptions::default(),
        )
        .is_err());
    }

    #[test]
    fn cryptex1_staging_rejects_personalized_ecid_wrong_sdom_and_wrong_board_tickets() {
        let fx = make_cryptex_fixture();
        let tmp = make_unique_test_dir("kido-cryptex1-tickets");

        let bad_tickets: &[(&str, Vec<u8>, &str)] = &[
            (
                "ecid",
                make_im4m_ticket(Some("26.3.91.0.0,0"), 1, 0x20, &[0x00, 0xfe, 0x00], true),
                "ECID",
            ),
            (
                "sdom0",
                make_im4m_ticket(Some("26.3.91.0.0,0"), 0, 0x20, &[0x00, 0xfe, 0x00], false),
                "SDOM",
            ),
            (
                "bord",
                make_im4m_ticket(Some("26.3.91.0.0,0"), 1, 0x22, &[0x00, 0xfe, 0x00], false),
                "BORD",
            ),
            (
                "no_ver",
                make_im4m_ticket(None, 1, 0x20, &[0x00, 0xfe, 0x00], false),
                "OS version",
            ),
            (
                "malformed",
                b"not-a-valid-der-im4m-ticket-bytes-here".to_vec(),
                "invalid Cryptex1 global ticket",
            ),
        ];

        for (label, ticket_bytes, want_substr) in bad_tickets {
            let ipsw = tmp.path().join(format!("ticket_{label}.ipsw"));
            fs::write(
                &ipsw,
                build_store_zip(&[
                    ("BuildManifest.plist", fx.manifest_xml.as_bytes()),
                    ("Firmware/cryptex-os.dmg.root_hash", &fx.os_rh),
                    ("Firmware/cryptex-os.dmg.trustcache", &fx.os_tc),
                    ("Firmware/cryptex-app.dmg.root_hash", &fx.app_rh),
                    ("Firmware/cryptex-app.dmg.trustcache", &fx.app_tc),
                    (
                        "Firmware/Manifests/restore/cryptex1/macOS Customer/apticket.vma2macosap.im4m",
                        ticket_bytes,
                    ),
                ]),
            )
            .unwrap();
            let err = stage_cryptex1_from_ipsw(
                ipsw.to_str().unwrap(),
                &tmp.path().join(format!("out_{label}")),
                &Cryptex1StageOptions::default(),
            )
            .unwrap_err();
            assert!(
                err.contains(want_substr),
                "case {label}: expected {want_substr:?} in {err:?}"
            );
        }
    }

    #[test]
    fn cryptex1_staging_enforces_32mib_trustcache_unwrap_cap() {
        let fx = make_cryptex_fixture();
        let tmp = make_unique_test_dir("kido-cryptex1-tc-cap");

        // Build a tiny LZFSE bvx- stream claiming (MAX_TRUSTCACHE_BYTES + 4096) raw output
        // wrapped in a valid IM4P `trcs` container. Unwrapping MUST reject at the 32 MiB cap.
        let mut bomb_lzfse = Vec::new();
        bomb_lzfse.extend_from_slice(b"bvx-");
        bomb_lzfse.extend_from_slice(&((MAX_TRUSTCACHE_BYTES + 4096) as u32).to_le_bytes());
        bomb_lzfse.extend_from_slice(b"bvx$");
        let bomb_tc = make_im4p(b"trcs", &bomb_lzfse);

        let manifest = fx.manifest_xml.replace(
            &encode_base64(&Sha384::digest(&fx.os_tc)),
            &encode_base64(&Sha384::digest(&bomb_tc)),
        );
        let ipsw = tmp.path().join("tc_bomb.ipsw");
        fs::write(
            &ipsw,
            build_store_zip(&[
                ("BuildManifest.plist", manifest.as_bytes()),
                ("Firmware/cryptex-os.dmg.root_hash", &fx.os_rh),
                ("Firmware/cryptex-os.dmg.trustcache", &bomb_tc),
                ("Firmware/cryptex-app.dmg.root_hash", &fx.app_rh),
                ("Firmware/cryptex-app.dmg.trustcache", &fx.app_tc),
                (
                    "Firmware/Manifests/restore/cryptex1/macOS Customer/apticket.vma2macosap.im4m",
                    &fx.ticket,
                ),
            ]),
        )
        .unwrap();
        let err = stage_cryptex1_from_ipsw(
            ipsw.to_str().unwrap(),
            &tmp.path().join("out_tc_bomb"),
            &Cryptex1StageOptions::default(),
        )
        .unwrap_err();
        assert!(
            err.contains("maximum size limit"),
            "expected 32 MiB LZFSE unwrap cap error, got: {err}"
        );
    }

    #[test]
    fn cryptex1_staging_rejects_partial_set_and_cross_variant_ticket_fallback() {
        let fx = make_cryptex_fixture();
        let tmp = make_unique_test_dir("kido-cryptex1-variant");

        // 1. When MacOSVariant is Some("macOS Customer"), do NOT fall back to another variant's ticket.
        let wrong_variant_ipsw = tmp.path().join("wrong_variant.ipsw");
        fs::write(
            &wrong_variant_ipsw,
            build_store_zip(&[
                ("BuildManifest.plist", fx.manifest_xml.as_bytes()),
                ("Firmware/cryptex-os.dmg.root_hash", &fx.os_rh),
                ("Firmware/cryptex-os.dmg.trustcache", &fx.os_tc),
                ("Firmware/cryptex-app.dmg.root_hash", &fx.app_rh),
                ("Firmware/cryptex-app.dmg.trustcache", &fx.app_tc),
                (
                    "Firmware/Manifests/restore/cryptex1/macOS Internal/apticket.vma2macosap.im4m",
                    &fx.ticket,
                ),
            ]),
        )
        .unwrap();
        let err = stage_cryptex1_from_ipsw(
            wrong_variant_ipsw.to_str().unwrap(),
            &tmp.path().join("out_wrong_variant"),
            &Cryptex1StageOptions::default(),
        )
        .unwrap_err();
        assert!(
            err.contains("missing universal Cryptex1 global ticket"),
            "unexpected err: {err}"
        );

        // 2. Partial Cryptex1 manifest (missing AppTrustCache) must fail closed.
        let partial_manifest = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>BuildIdentities</key><array><dict>
    <key>Info</key><dict>
      <key>DeviceClass</key><string>vma2macosap</string>
      <key>MacOSVariant</key><string>macOS Customer</string>
      <key>RestoreBehavior</key><string>Erase</string>
    </dict>
    <key>Manifest</key><dict>
      <key>OS</key><dict><key>Info</key><dict><key>Path</key><string>os.dmg</string></dict></dict>
      <key>KernelCache</key><dict><key>Info</key><dict><key>Path</key><string>kc</string></dict></dict>
      <key>DeviceTree</key><dict><key>Info</key><dict><key>Path</key><string>dt</string></dict></dict>
      <key>Cryptex1,SystemVolume</key><dict><key>Info</key><dict><key>Path</key><string>Firmware/cryptex-os.dmg.root_hash</string></dict></dict>
      <key>Cryptex1,SystemTrustCache</key><dict><key>Info</key><dict><key>Path</key><string>Firmware/cryptex-os.dmg.trustcache</string></dict></dict>
      <key>Cryptex1,AppVolume</key><dict><key>Info</key><dict><key>Path</key><string>Firmware/cryptex-app.dmg.root_hash</string></dict></dict>
    </dict>
  </dict></array>
</dict></plist>"#;
        let partial_ipsw = tmp.path().join("partial.ipsw");
        fs::write(
            &partial_ipsw,
            build_store_zip(&[
                ("BuildManifest.plist", partial_manifest.as_bytes()),
                ("Firmware/cryptex-os.dmg.root_hash", &fx.os_rh),
                ("Firmware/cryptex-os.dmg.trustcache", &fx.os_tc),
                ("Firmware/cryptex-app.dmg.root_hash", &fx.app_rh),
                (
                    "Firmware/Manifests/restore/cryptex1/macOS Customer/apticket.vma2macosap.im4m",
                    &fx.ticket,
                ),
            ]),
        )
        .unwrap();
        let err = stage_cryptex1_from_ipsw(
            partial_ipsw.to_str().unwrap(),
            &tmp.path().join("out_partial"),
            &Cryptex1StageOptions::default(),
        )
        .unwrap_err();
        assert!(
            err.contains("Cryptex1,AppTrustCache"),
            "unexpected partial-set error: {err}"
        );
    }

    #[test]
    fn cryptex1_format_dispatch_checks_koly_before_nxsb() {
        // Build a valid UDIF image whose sector 0 (raw chunk at file offset 0) starts with an
        // APFS NXSB superblock, so checking NXSB before koly would misclassify it as raw_apfs.
        let mut apfs_raw = make_valid_apfs_image(1, 4096);
        apfs_raw[512..4096].fill(0x5a);

        let mut data_fork = Vec::new();
        // Sector 0 stored RAW at offset 0 (contains NXSB at offset 32).
        data_fork.extend_from_slice(&apfs_raw[0..512]);
        // Sectors 1..8 stored as LZFSE bvx- block so raw copy would NOT produce valid tail.
        let lzfse_off = data_fork.len() as u64;
        data_fork.extend_from_slice(b"bvx-");
        data_fork.extend_from_slice(&3584u32.to_le_bytes());
        data_fork.extend_from_slice(&apfs_raw[512..4096]);
        data_fork.extend_from_slice(b"bvx$");
        let lzfse_len = (data_fork.len() as u64) - lzfse_off;

        let mut mish = vec![0u8; 204];
        mish[0..4].copy_from_slice(b"mish");
        mish[16..24].copy_from_slice(&8u64.to_be_bytes());
        mish[200..204].copy_from_slice(&3u32.to_be_bytes());
        let push_chunk = |buf: &mut Vec<u8>, ty: u32, sec: u64, cnt: u64, off: u64, len: u64| {
            buf.extend_from_slice(&ty.to_be_bytes());
            buf.extend_from_slice(&0u32.to_be_bytes());
            buf.extend_from_slice(&sec.to_be_bytes());
            buf.extend_from_slice(&cnt.to_be_bytes());
            buf.extend_from_slice(&off.to_be_bytes());
            buf.extend_from_slice(&len.to_be_bytes());
        };
        push_chunk(&mut mish, 0x0000_0001, 0, 1, 0, 512);
        push_chunk(&mut mish, 0x8000_0007, 1, 7, lzfse_off, lzfse_len);
        push_chunk(&mut mish, 0xffff_ffff, 8, 0, 0, 0);

        let xml = format!(
            "<plist version=\"1.0\"><dict><key>resource-fork</key><dict><key>blkx</key><array><dict><key>Name</key><string>APFS</string><key>Data</key><data>{}</data></dict></array></dict></dict></plist>",
            encode_base64(&mish)
        );
        let xml_off = data_fork.len() as u64;
        let mut udif_dmg = data_fork;
        udif_dmg.extend_from_slice(xml.as_bytes());
        let mut koly = [0u8; KOLY_TRAILER_SIZE];
        koly[0..4].copy_from_slice(b"koly");
        koly[4..8].copy_from_slice(&4u32.to_be_bytes());
        koly[32..40].copy_from_slice(&xml_off.to_be_bytes());
        koly[216..224].copy_from_slice(&xml_off.to_be_bytes());
        koly[224..232].copy_from_slice(&(xml.len() as u64).to_be_bytes());
        koly[492..500].copy_from_slice(&8u64.to_be_bytes());
        udif_dmg.extend_from_slice(&koly);

        let fx = make_cryptex_fixture();
        let manifest = fx.manifest_xml.replace(
            &encode_base64(&Sha384::digest(&fx.app_img)),
            &encode_base64(&Sha384::digest(&udif_dmg)),
        );
        let tmp = make_unique_test_dir("kido-cryptex1-udif-nxsb");
        let ipsw = tmp.path().join("udif_nxsb.ipsw");
        fs::write(
            &ipsw,
            build_store_zip(&[
                ("BuildManifest.plist", manifest.as_bytes()),
                ("cryptex-os.dmg", &fx.os_img),
                ("cryptex-app.dmg", &udif_dmg),
                ("Firmware/cryptex-os.dmg.root_hash", &fx.os_rh),
                ("Firmware/cryptex-os.dmg.trustcache", &fx.os_tc),
                ("Firmware/cryptex-app.dmg.root_hash", &fx.app_rh),
                ("Firmware/cryptex-app.dmg.trustcache", &fx.app_tc),
                (
                    "Firmware/Manifests/restore/cryptex1/macOS Customer/apticket.vma2macosap.im4m",
                    &fx.ticket,
                ),
            ]),
        )
        .unwrap();
        let out_dir = tmp.path().join("out");
        let sum = stage_cryptex1_from_ipsw(
            ipsw.to_str().unwrap(),
            &out_dir,
            &Cryptex1StageOptions {
                extract_images: true,
                ..Cryptex1StageOptions::default()
            },
        )
        .unwrap();
        assert_eq!(sum.app_image.as_ref().unwrap().format, "udif");
        assert_eq!(fs::read(sum.current_dir.join("app.dmg")).unwrap(), apfs_raw);
    }

    #[test]
    fn build_vma2_bundle_validates_preboot_uuid_and_key_hex_conflicts_eagerly() {
        let tmp = make_unique_test_dir("kido-bundle-opts");
        let nonexistent = tmp.path().join("does-not-exist.ipsw");
        let out_dir = tmp.path().join("out");

        // Invalid preboot_uuid fails before opening source or creating out_dir.
        let err = build_vma2_bundle(
            nonexistent.to_str().unwrap(),
            &out_dir,
            &BundleBuildOptions {
                extract_cryptex: true,
                preboot_uuid: Some("not-a-uuid".to_string()),
                ..BundleBuildOptions::default()
            },
        )
        .unwrap_err();
        assert!(err.contains("invalid vma2 UUID"), "unexpected err: {err}");
        assert!(!out_dir.exists());

        // preboot_uuid without extract_cryptex fails eagerly.
        let err = build_vma2_bundle(
            nonexistent.to_str().unwrap(),
            &out_dir,
            &BundleBuildOptions {
                extract_cryptex: false,
                preboot_uuid: Some("12345678-1234-4321-8765-123456789abc".to_string()),
                ..BundleBuildOptions::default()
            },
        )
        .unwrap_err();
        assert!(
            err.contains("--preboot-uuid requires --extract-cryptex"),
            "unexpected err: {err}"
        );

        // --key-hex combined with both --extract-os and --extract-cryptex fails eagerly.
        let err = build_vma2_bundle(
            nonexistent.to_str().unwrap(),
            &out_dir,
            &BundleBuildOptions {
                extract_os: true,
                extract_cryptex: true,
                aea_sym_key_override: Some([0x11; 32]),
                ..BundleBuildOptions::default()
            },
        )
        .unwrap_err();
        assert!(err.contains("--key-hex"), "unexpected err: {err}");
    }

    #[test]
    fn cryptex1_staging_extracts_aea1_os_dmg_verifying_plaintext_digest_and_zip_crc() {
        use crate::ipsw::aea1::tests::build_test_aea1_profile1;

        let fx = make_cryptex_fixture();
        // Multi-segment APFS container (16 KiB: superblock, sparse zero block, data blocks).
        let mut plain_os_img = make_valid_apfs_image(4, 16 * 1024);
        plain_os_img[72..88].fill(0x31);
        plain_os_img[8192..12288].fill(0x7e);
        plain_os_img[12288..16384].fill(0x42);

        let sym_key = [0x5bu8; 32];
        let aea_os_img = build_test_aea1_profile1(&plain_os_img, &sym_key, 4096, b'e', 2);
        assert_ne!(
            Sha384::digest(&plain_os_img),
            Sha384::digest(&aea_os_img),
            "plaintext and encrypted AEA1 SHA-384 digests must be distinct"
        );

        // Apple BuildManifest.plist records SHA-384 of decrypted plaintext os.dmg even when
        // the ZIP member is stored as an encrypted .dmg.aea archive.
        let manifest_with_plain_digest = fx
            .manifest_xml
            .replace(
                &encode_base64(&Sha384::digest(&fx.os_img)),
                &encode_base64(&Sha384::digest(&plain_os_img)),
            )
            .replace(
                "<string>cryptex-os.dmg</string>",
                "<string>cryptex-os.dmg.aea</string>",
            );

        let tmp = make_unique_test_dir("kido-cryptex1-aea1-digest");
        let ipsw_ok = tmp.path().join("aea1_ok.ipsw");
        fs::write(
            &ipsw_ok,
            build_store_zip(&[
                ("BuildManifest.plist", manifest_with_plain_digest.as_bytes()),
                ("cryptex-os.dmg.aea", &aea_os_img),
                ("cryptex-app.dmg", &fx.app_img),
                ("Firmware/cryptex-os.dmg.root_hash", &fx.os_rh),
                ("Firmware/cryptex-os.dmg.trustcache", &fx.os_tc),
                ("Firmware/cryptex-app.dmg.root_hash", &fx.app_rh),
                ("Firmware/cryptex-app.dmg.trustcache", &fx.app_tc),
                (
                    "Firmware/Manifests/restore/cryptex1/macOS Customer/apticket.vma2macosap.im4m",
                    &fx.ticket,
                ),
            ]),
        )
        .unwrap();

        let out_ok = tmp.path().join("out_ok");
        let sum = stage_cryptex1_from_ipsw(
            ipsw_ok.to_str().unwrap(),
            &out_ok,
            &Cryptex1StageOptions {
                extract_images: true,
                aea_sym_key_override: Some(sym_key),
                ..Cryptex1StageOptions::default()
            },
        )
        .unwrap();
        let os_meta = sum.os_image.as_ref().unwrap();
        assert_eq!(os_meta.format, "aea1");
        assert_eq!(os_meta.raw_bytes, plain_os_img.len() as u64);
        assert_eq!(fs::read(sum.current_dir.join("os.dmg")).unwrap(), plain_os_img);

        // Negative 1: BuildManifest digest matching ciphertext instead of decrypted plaintext
        // MUST fail closed with a digest mismatch.
        let manifest_with_ct_digest = manifest_with_plain_digest.replace(
            &encode_base64(&Sha384::digest(&plain_os_img)),
            &encode_base64(&Sha384::digest(&aea_os_img)),
        );
        let ipsw_ct_digest = tmp.path().join("aea1_ct_digest.ipsw");
        fs::write(
            &ipsw_ct_digest,
            build_store_zip(&[
                ("BuildManifest.plist", manifest_with_ct_digest.as_bytes()),
                ("cryptex-os.dmg.aea", &aea_os_img),
                ("cryptex-app.dmg", &fx.app_img),
                ("Firmware/cryptex-os.dmg.root_hash", &fx.os_rh),
                ("Firmware/cryptex-os.dmg.trustcache", &fx.os_tc),
                ("Firmware/cryptex-app.dmg.root_hash", &fx.app_rh),
                ("Firmware/cryptex-app.dmg.trustcache", &fx.app_tc),
                (
                    "Firmware/Manifests/restore/cryptex1/macOS Customer/apticket.vma2macosap.im4m",
                    &fx.ticket,
                ),
            ]),
        )
        .unwrap();
        let err = stage_cryptex1_from_ipsw(
            ipsw_ct_digest.to_str().unwrap(),
            &tmp.path().join("out_ct_digest"),
            &Cryptex1StageOptions {
                extract_images: true,
                aea_sym_key_override: Some(sym_key),
                ..Cryptex1StageOptions::default()
            },
        )
        .unwrap_err();
        assert!(err.contains("digest mismatch"), "unexpected err: {err}");

        // Negative 2: Tampered AEA1 ciphertext byte fails HMAC authentication and leaves no output.
        let mut tampered_aea = aea_os_img.clone();
        *tampered_aea.last_mut().unwrap() ^= 0x01;
        let ipsw_tampered = tmp.path().join("aea1_tampered.ipsw");
        fs::write(
            &ipsw_tampered,
            build_store_zip(&[
                ("BuildManifest.plist", manifest_with_plain_digest.as_bytes()),
                ("cryptex-os.dmg.aea", &tampered_aea),
                ("cryptex-app.dmg", &fx.app_img),
                ("Firmware/cryptex-os.dmg.root_hash", &fx.os_rh),
                ("Firmware/cryptex-os.dmg.trustcache", &fx.os_tc),
                ("Firmware/cryptex-app.dmg.root_hash", &fx.app_rh),
                ("Firmware/cryptex-app.dmg.trustcache", &fx.app_tc),
                (
                    "Firmware/Manifests/restore/cryptex1/macOS Customer/apticket.vma2macosap.im4m",
                    &fx.ticket,
                ),
            ]),
        )
        .unwrap();
        let out_tampered = tmp.path().join("out_tampered");
        let err = stage_cryptex1_from_ipsw(
            ipsw_tampered.to_str().unwrap(),
            &out_tampered,
            &Cryptex1StageOptions {
                extract_images: true,
                aea_sym_key_override: Some(sym_key),
                ..Cryptex1StageOptions::default()
            },
        )
        .unwrap_err();
        assert!(err.contains("HMAC"), "unexpected HMAC err: {err}");
        assert!(!out_tampered.join("cryptex1/current").exists());

        // Negative 3: Corrupt ZIP Central Directory CRC-32 for .dmg.aea fails closed.
        let mut zip_bad_crc = fs::read(&ipsw_ok).unwrap();
        let target_crc = crate::ipsw::inflate::crc32(&aea_os_img).to_le_bytes();
        let mut flipped = 0usize;
        for i in 0..zip_bad_crc.len().saturating_sub(4) {
            if zip_bad_crc[i..i + 4] == target_crc {
                zip_bad_crc[i] ^= 0xff;
                flipped += 1;
            }
        }
        assert!(flipped >= 1, "expected to find AEA1 CRC-32 in ZIP headers");
        let ipsw_bad_crc = tmp.path().join("aea1_bad_crc.ipsw");
        fs::write(&ipsw_bad_crc, &zip_bad_crc).unwrap();
        let err = stage_cryptex1_from_ipsw(
            ipsw_bad_crc.to_str().unwrap(),
            &tmp.path().join("out_bad_crc"),
            &Cryptex1StageOptions {
                extract_images: true,
                aea_sym_key_override: Some(sym_key),
                ..Cryptex1StageOptions::default()
            },
        )
        .unwrap_err();
        assert!(err.contains("CRC-32 mismatch"), "unexpected CRC err: {err}");
    }
}
