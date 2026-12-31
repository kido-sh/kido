//! Continuous asynchronous sandbox RAID-1 dirty-epoch primitives (`KIDOR1E1`).
//!
//! Provides:
//! - Canonical binary epoch streaming container (`KIDOR1E1`) with CRC32C-protected
//!   header and payload plus domain-separated, length-prefixed SHA-256 verification.
//! - Monotonic epoch session tracking with durable `pending_dirty_bitmap` union across
//!   failed captures and incremental `KIDOCOW3` anchor rotation (`Cow3AnchorRotator`)
//!   that prunes superseded snapshots and runs bounded GC only after `meta.json` commits.
//! - Fast in-memory dirty-page capture helper bounded on actual copied pages so vCPUs
//!   resume immediately after a brief micro-pause while `KIDORAM1` RLE-zero encoding,
//!   hashing, and `fsync` complete outside the pause window.
//! - Shared post-pause commit helper reused across ARM64 and x86_64 KVM backends.
//! - Atomic in-memory epoch applier (`DoubleBufferedEpochApplier`) with explicit pending
//!   patch byte limits (no redundant full guest-RAM shadow copy and zero temp-file bounce).

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use kido_vmm::crypto::{crc32c, crc32c_update, Sha256};

use crate::memory::{host_page_size, GuestMemory};
use crate::migration::{
    count_dirty_pages, export_ram_dirty_round, export_ram_from_captured_pages,
    export_ram_from_guest_memory, for_each_verified_ram_extent_from_slice,
    for_each_verified_ram_extent_single_pass, format_hex32, merge_dirty_bitmaps, sha256_path,
    write_atomic_bytes, RamCompression, RamStreamStats,
};
use crate::snapshot::SNAPSHOT_MAGIC;
use crate::virtio::blk::VirtioBlk;
use crate::virtio::metal::{VirtioMetal, KMST_BAR4_FILE_NAME, KMST_FILE_NAME};

/// Binary magic identifying a continuous RAID-1 epoch frame.
pub const RAID1_EPOCH_MAGIC: [u8; 8] = *b"KIDOR1E1";
/// Binary container format version.
pub const RAID1_EPOCH_VERSION: u32 = 1;
/// Fixed encoded byte length of `Raid1EpochHeader`.
pub const RAID1_HEADER_BYTES: usize = 120;

/// Flag indicating `ram_stream` contains a full sparse RAM baseline (epoch 0).
pub const RAID1_FLAG_FULL_RAM: u64 = 1 << 0;
/// Flag indicating an incremental `KC3DLT01` disk delta follows `state_blob`.
pub const RAID1_FLAG_HAS_DISK_DELTA: u64 = 1 << 1;
const RAID1_KNOWN_FLAGS: u64 = RAID1_FLAG_FULL_RAM | RAID1_FLAG_HAS_DISK_DELTA;

/// Domain separation prefix for length-prefixed `KIDOR1E1` payload digests.
const RAID1_PAYLOAD_DOMAIN: &[u8] = b"KIDOR1E1-PAYLOAD-V1\0";
/// Domain separation prefix for `epoch-<N>.meta.json` bundle digests.
const RAID1_BUNDLE_DOMAIN: &[u8] = b"KIDOR1E1-BUNDLE\0";

/// Maximum serialized `KIDOSNP1` device/vCPU state payload in an epoch frame (16 MiB).
pub const MAX_RAID1_STATE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum `KIDORAM1` stream payload accepted by in-memory frame decoding (1 GiB).
pub const MAX_RAID1_RAM_STREAM_BYTES: u64 = 1024 * 1024 * 1024;
/// Maximum `KC3DLT01` disk delta accepted by in-memory frame decoding (1 GiB).
pub const MAX_RAID1_DISK_DELTA_BYTES: u64 = 1024 * 1024 * 1024;

/// Default maximum number of internal `cow3` epoch anchor snapshots retained locally.
pub const DEFAULT_MAX_RETAINED_EPOCHS: usize = 2;
/// Hard ceiling for `max_retained_epochs`.
pub const MAX_RETAINED_EPOCHS: usize = 64;
/// Maximum dirty RAM copied in memory during a micro-pause before falling back to direct stream
/// export (64 MiB avoids doubling RSS on large full-RAM epoch-0 captures).
#[allow(dead_code)]
pub const MAX_IN_MEMORY_CAPTURE_BYTES: usize = 64 * 1024 * 1024;
/// Default cap on pending unverified delta patch payload bytes held in `DoubleBufferedEpochApplier`
/// (256 MiB bounds transient RSS while keeping per-epoch atomic commit without a full RAM shadow).
#[allow(dead_code)]
pub const DEFAULT_MAX_APPLIER_PENDING_BYTES: usize = 256 * 1024 * 1024;

fn constant_time_eq32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Fixed 120-byte header for a `KIDOR1E1` continuous RAID-1 epoch frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raid1EpochHeader {
    pub epoch_id: u64,
    pub flags: u64,
    pub ram_len: u64,
    pub state_len: u64,
    pub disk_len: u64,
    pub dirty_pages: u64,
    pub pause_us: u64,
    pub total_us: u64,
    pub payload_sha256: [u8; 32],
    pub payload_crc32c: u32,
}

impl Raid1EpochHeader {
    pub fn validate(&self) -> Result<(), String> {
        if (self.flags & !RAID1_KNOWN_FLAGS) != 0 {
            return Err(format!("unknown KIDOR1E1 flags {:#x}", self.flags));
        }
        if self.ram_len == 0 || self.ram_len > MAX_RAID1_RAM_STREAM_BYTES {
            return Err(format!(
                "invalid KIDOR1E1 ram_len {} (limit {MAX_RAID1_RAM_STREAM_BYTES})",
                self.ram_len
            ));
        }
        if self.state_len < SNAPSHOT_MAGIC.len() as u64
            || self.state_len > MAX_RAID1_STATE_BYTES as u64
        {
            return Err(format!(
                "invalid KIDOR1E1 state_len {} (limit {MAX_RAID1_STATE_BYTES})",
                self.state_len
            ));
        }
        let has_disk_flag = (self.flags & RAID1_FLAG_HAS_DISK_DELTA) != 0;
        if has_disk_flag && self.disk_len == 0 {
            return Err("KIDOR1E1 HAS_DISK_DELTA flag set with disk_len == 0".to_string());
        }
        if !has_disk_flag && self.disk_len != 0 {
            return Err("KIDOR1E1 disk_len > 0 without HAS_DISK_DELTA flag".to_string());
        }
        if self.disk_len > MAX_RAID1_DISK_DELTA_BYTES {
            return Err(format!(
                "invalid KIDOR1E1 disk_len {} (limit {MAX_RAID1_DISK_DELTA_BYTES})",
                self.disk_len
            ));
        }
        Ok(())
    }

    pub fn total_payload_len(&self) -> Result<u64, String> {
        self.ram_len
            .checked_add(self.state_len)
            .and_then(|v| v.checked_add(self.disk_len))
            .ok_or_else(|| "KIDOR1E1 payload length overflow".to_string())
    }

    pub fn encode(&self) -> Result<[u8; RAID1_HEADER_BYTES], String> {
        self.validate()?;
        let mut raw = [0u8; RAID1_HEADER_BYTES];
        raw[0..8].copy_from_slice(&RAID1_EPOCH_MAGIC);
        raw[8..12].copy_from_slice(&RAID1_EPOCH_VERSION.to_le_bytes());
        // Bytes 12..16 reserved zero.
        raw[16..24].copy_from_slice(&self.epoch_id.to_le_bytes());
        raw[24..32].copy_from_slice(&self.flags.to_le_bytes());
        raw[32..40].copy_from_slice(&self.ram_len.to_le_bytes());
        raw[40..48].copy_from_slice(&self.state_len.to_le_bytes());
        raw[48..56].copy_from_slice(&self.disk_len.to_le_bytes());
        raw[56..64].copy_from_slice(&self.dirty_pages.to_le_bytes());
        raw[64..72].copy_from_slice(&self.pause_us.to_le_bytes());
        raw[72..80].copy_from_slice(&self.total_us.to_le_bytes());
        raw[80..112].copy_from_slice(&self.payload_sha256);
        raw[112..116].copy_from_slice(&self.payload_crc32c.to_le_bytes());
        let hdr_crc = crc32c(&raw[0..116]);
        raw[116..120].copy_from_slice(&hdr_crc.to_le_bytes());
        Ok(raw)
    }

    pub fn decode(raw: &[u8; RAID1_HEADER_BYTES]) -> Result<Self, String> {
        if raw[0..8] != RAID1_EPOCH_MAGIC {
            return Err("invalid KIDOR1E1 magic".to_string());
        }
        let ver = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        if ver != RAID1_EPOCH_VERSION {
            return Err(format!("unsupported KIDOR1E1 version {ver}"));
        }
        let reserved = u32::from_le_bytes(raw[12..16].try_into().unwrap());
        if reserved != 0 {
            return Err("non-zero reserved field in KIDOR1E1 header".to_string());
        }
        let expected_crc = u32::from_le_bytes(raw[116..120].try_into().unwrap());
        let actual_crc = crc32c(&raw[0..116]);
        if actual_crc != expected_crc {
            return Err(format!(
                "KIDOR1E1 header CRC32C mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"
            ));
        }
        let mut payload_sha256 = [0u8; 32];
        payload_sha256.copy_from_slice(&raw[80..112]);
        let hdr = Self {
            epoch_id: u64::from_le_bytes(raw[16..24].try_into().unwrap()),
            flags: u64::from_le_bytes(raw[24..32].try_into().unwrap()),
            ram_len: u64::from_le_bytes(raw[32..40].try_into().unwrap()),
            state_len: u64::from_le_bytes(raw[40..48].try_into().unwrap()),
            disk_len: u64::from_le_bytes(raw[48..56].try_into().unwrap()),
            dirty_pages: u64::from_le_bytes(raw[56..64].try_into().unwrap()),
            pause_us: u64::from_le_bytes(raw[64..72].try_into().unwrap()),
            total_us: u64::from_le_bytes(raw[72..80].try_into().unwrap()),
            payload_sha256,
            payload_crc32c: u32::from_le_bytes(raw[112..116].try_into().unwrap()),
        };
        hdr.validate()?;
        Ok(hdr)
    }
}

/// Computes domain-separated, explicitly length-prefixed SHA-256 and CRC32C digests over
/// `(ram_stream, state_blob, disk_delta)` so section-boundary slides cannot collide.
fn compute_frame_payload_digests(
    epoch_id: u64,
    flags: u64,
    ram_stream: &[u8],
    state_blob: &[u8],
    disk_delta: &[u8],
) -> ([u8; 32], u32) {
    let ram_len_le = (ram_stream.len() as u64).to_le_bytes();
    let state_len_le = (state_blob.len() as u64).to_le_bytes();
    let disk_len_le = (disk_delta.len() as u64).to_le_bytes();

    let mut h = Sha256::new();
    h.update(RAID1_PAYLOAD_DOMAIN);
    h.update(&epoch_id.to_le_bytes());
    h.update(&flags.to_le_bytes());
    h.update(&ram_len_le);
    h.update(ram_stream);
    h.update(&state_len_le);
    h.update(state_blob);
    h.update(&disk_len_le);
    h.update(disk_delta);
    let sha = h.finalize();

    let mut crc = crc32c(&ram_len_le);
    crc = crc32c_update(crc, ram_stream);
    crc = crc32c_update(crc, &state_len_le);
    crc = crc32c_update(crc, state_blob);
    crc = crc32c_update(crc, &disk_len_le);
    crc = crc32c_update(crc, disk_delta);
    (sha, crc)
}

/// Encodes a complete `KIDOR1E1` binary frame containing `ram_stream`, `state_blob`, and optional
/// incremental `disk_delta`.
#[allow(clippy::too_many_arguments)]
#[allow(dead_code)]
pub fn encode_epoch_frame(
    epoch_id: u64,
    is_full_ram: bool,
    dirty_pages: u64,
    pause_us: u64,
    total_us: u64,
    ram_stream: &[u8],
    state_blob: &[u8],
    disk_delta: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    if state_blob.len() < SNAPSHOT_MAGIC.len() || state_blob[0..8] != SNAPSHOT_MAGIC {
        return Err("KIDOR1E1 state_blob must start with KIDOSNP1".to_string());
    }
    let disk_slice = disk_delta.unwrap_or(&[]);
    let mut flags = 0u64;
    if is_full_ram {
        flags |= RAID1_FLAG_FULL_RAM;
    }
    if !disk_slice.is_empty() {
        flags |= RAID1_FLAG_HAS_DISK_DELTA;
    }
    let (payload_sha256, payload_crc32c) =
        compute_frame_payload_digests(epoch_id, flags, ram_stream, state_blob, disk_slice);
    let hdr = Raid1EpochHeader {
        epoch_id,
        flags,
        ram_len: ram_stream.len() as u64,
        state_len: state_blob.len() as u64,
        disk_len: disk_slice.len() as u64,
        dirty_pages,
        pause_us,
        total_us,
        payload_sha256,
        payload_crc32c,
    };
    let raw_hdr = hdr.encode()?;
    let total_payload = usize::try_from(hdr.total_payload_len()?)
        .map_err(|_| "KIDOR1E1 frame size overflows usize".to_string())?;
    let mut out = Vec::with_capacity(RAID1_HEADER_BYTES + total_payload);
    out.extend_from_slice(&raw_hdr);
    out.extend_from_slice(ram_stream);
    out.extend_from_slice(state_blob);
    out.extend_from_slice(disk_slice);
    Ok(out)
}

/// Decoded zero-copy slices inside a verified `KIDOR1E1` frame.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedEpochFrame<'a> {
    pub header: Raid1EpochHeader,
    pub ram_stream: &'a [u8],
    pub state_blob: &'a [u8],
    pub disk_delta: Option<&'a [u8]>,
}

/// Decodes and cryptographically verifies a `KIDOR1E1` binary frame (header CRC32C,
/// exact length, length-prefixed payload CRC32C, and constant-time SHA-256).
#[allow(dead_code)]
pub fn decode_and_verify_epoch_frame(raw: &[u8]) -> Result<DecodedEpochFrame<'_>, String> {
    if raw.len() < RAID1_HEADER_BYTES {
        return Err(format!(
            "KIDOR1E1 frame too small ({} bytes, need >= {RAID1_HEADER_BYTES})",
            raw.len()
        ));
    }
    let raw_hdr: &[u8; RAID1_HEADER_BYTES] = raw[0..RAID1_HEADER_BYTES].try_into().unwrap();
    let header = Raid1EpochHeader::decode(raw_hdr)?;
    let expected_payload = usize::try_from(header.total_payload_len()?)
        .map_err(|_| "KIDOR1E1 payload length overflows usize".to_string())?;
    let expected_total = RAID1_HEADER_BYTES
        .checked_add(expected_payload)
        .ok_or_else(|| "KIDOR1E1 frame total length overflow".to_string())?;
    if raw.len() != expected_total {
        return Err(format!(
            "KIDOR1E1 frame length mismatch: got {}, header declares {expected_total}",
            raw.len()
        ));
    }
    let ram_len = header.ram_len as usize;
    let state_len = header.state_len as usize;
    let disk_len = header.disk_len as usize;
    let ram_start = RAID1_HEADER_BYTES;
    let state_start = ram_start + ram_len;
    let disk_start = state_start + state_len;
    let ram_stream = &raw[ram_start..state_start];
    let state_blob = &raw[state_start..disk_start];
    let disk_slice = &raw[disk_start..disk_start + disk_len];

    if state_blob[0..8] != SNAPSHOT_MAGIC {
        return Err("KIDOR1E1 embedded state_blob does not start with KIDOSNP1".to_string());
    }
    let (actual_sha, actual_crc) = compute_frame_payload_digests(
        header.epoch_id,
        header.flags,
        ram_stream,
        state_blob,
        disk_slice,
    );
    if actual_crc != header.payload_crc32c {
        return Err(format!(
            "KIDOR1E1 payload CRC32C mismatch: expected {:#010x}, got {actual_crc:#010x}",
            header.payload_crc32c
        ));
    }
    if !constant_time_eq32(&actual_sha, &header.payload_sha256) {
        return Err("KIDOR1E1 payload SHA-256 mismatch".to_string());
    }
    let disk_delta = (!disk_slice.is_empty()).then_some(disk_slice);
    Ok(DecodedEpochFrame {
        header,
        ram_stream,
        state_blob,
        disk_delta,
    })
}

/// Authenticated live GPU checkpoint artifact references attached to a RAID-1 epoch.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raid1MetalCheckpointMeta {
    pub state_filename: String,
    pub state_bytes: u64,
    pub state_sha256: [u8; 32],
    pub bar4_filename: String,
    pub bar4_bytes: u64,
    pub bar4_sha256: [u8; 32],
}

/// Computes the deterministic SHA-256 digest written into `epoch-<N>.meta.json` when no
/// live GPU checkpoint is attached.
#[allow(dead_code)]
pub fn compute_epoch_bundle_sha256(
    epoch_id: u64,
    ram_sha256: &[u8; 32],
    state_sha256: &[u8; 32],
    disk_sha256: Option<&[u8; 32]>,
) -> [u8; 32] {
    compute_epoch_bundle_sha256_with_metal(epoch_id, ram_sha256, state_sha256, disk_sha256, None)
}

/// Computes the deterministic SHA-256 digest written into `epoch-<N>.meta.json`, folding
/// authenticated `metal-state.kmst` and `metal-bar4.shm` digests when present while keeping
/// non-GPU epoch digests byte-for-byte identical.
#[allow(dead_code)]
pub fn compute_epoch_bundle_sha256_with_metal(
    epoch_id: u64,
    ram_sha256: &[u8; 32],
    state_sha256: &[u8; 32],
    disk_sha256: Option<&[u8; 32]>,
    metal_meta: Option<&Raid1MetalCheckpointMeta>,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(RAID1_BUNDLE_DOMAIN);
    h.update(&epoch_id.to_le_bytes());
    h.update(ram_sha256);
    h.update(state_sha256);
    match disk_sha256 {
        Some(d) => {
            h.update(&[1u8]);
            h.update(d);
        }
        None => h.update(&[0u8]),
    }
    if let Some(m) = metal_meta {
        h.update(b"METAL1\0");
        h.update(&m.state_bytes.to_le_bytes());
        h.update(&m.state_sha256);
        h.update(&m.bar4_bytes.to_le_bytes());
        h.update(&m.bar4_sha256);
    }
    h.finalize()
}

/// Metadata written to `epoch-<N>.meta.json` and returned by `RAID1_EPOCH_CAPTURE`.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raid1EpochMeta {
    pub epoch_id: u64,
    pub dirty_pages: u64,
    pub ram_bytes: u64,
    pub disk_bytes: u64,
    pub pause_us: u64,
    pub total_us: u64,
    pub sha256: [u8; 32],
    pub metal_checkpoint: Option<Raid1MetalCheckpointMeta>,
}

impl Raid1EpochMeta {
    #[allow(dead_code)]
    pub fn to_json(&self) -> String {
        match self.metal_checkpoint {
            Some(ref m) => format!(
                "{{\"epoch_id\":{},\"dirty_pages\":{},\"ram_bytes\":{},\"disk_bytes\":{},\"pause_us\":{},\"total_us\":{},\"sha256\":\"{}\",\"metal_state\":\"{}\",\"metal_state_bytes\":{},\"metal_state_sha256\":\"{}\",\"metal_bar4\":\"{}\",\"metal_bar4_bytes\":{},\"metal_bar4_sha256\":\"{}\"}}",
                self.epoch_id,
                self.dirty_pages,
                self.ram_bytes,
                self.disk_bytes,
                self.pause_us,
                self.total_us,
                format_hex32(&self.sha256),
                m.state_filename,
                m.state_bytes,
                format_hex32(&m.state_sha256),
                m.bar4_filename,
                m.bar4_bytes,
                format_hex32(&m.bar4_sha256),
            ),
            None => format!(
                "{{\"epoch_id\":{},\"dirty_pages\":{},\"ram_bytes\":{},\"disk_bytes\":{},\"pause_us\":{},\"total_us\":{},\"sha256\":\"{}\"}}",
                self.epoch_id,
                self.dirty_pages,
                self.ram_bytes,
                self.disk_bytes,
                self.pause_us,
                self.total_us,
                format_hex32(&self.sha256),
            ),
        }
    }
}

/// Staged live GPU checkpoint produced inside a RAID-1 micro-pause before atomic publish.
/// Automatically removes its staging directory if dropped before publishing.
#[allow(dead_code)]
pub(crate) struct CapturedEpochMetal {
    stage_dir: PathBuf,
    disarmed: bool,
}

impl CapturedEpochMetal {
    fn publish_into(
        mut self,
        dir: &Path,
        epoch_id: u64,
    ) -> Result<Raid1MetalCheckpointMeta, String> {
        let state_filename = format!("epoch-{epoch_id}.{KMST_FILE_NAME}");
        let bar4_filename = format!("epoch-{epoch_id}.{KMST_BAR4_FILE_NAME}");
        let dst_state = dir.join(&state_filename);
        let dst_bar4 = dir.join(&bar4_filename);
        let src_state = self.stage_dir.join(KMST_FILE_NAME);
        let src_bar4 = self.stage_dir.join(KMST_BAR4_FILE_NAME);

        std::fs::rename(&src_state, &dst_state).map_err(|e| {
            format!(
                "publish RAID1 GPU state '{}' -> '{}': {e}",
                src_state.display(),
                dst_state.display()
            )
        })?;
        if let Err(e) = std::fs::rename(&src_bar4, &dst_bar4) {
            let _ = std::fs::remove_file(&dst_state);
            return Err(format!(
                "publish RAID1 GPU bar4 '{}' -> '{}': {e}",
                src_bar4.display(),
                dst_bar4.display()
            ));
        }
        let _ = std::fs::remove_dir(&self.stage_dir);
        self.disarmed = true;

        let (state_bytes, state_sha256) = match sha256_path(&dst_state) {
            Ok(v) => v,
            Err(e) => {
                let _ = std::fs::remove_file(&dst_state);
                let _ = std::fs::remove_file(&dst_bar4);
                return Err(e);
            }
        };
        let (bar4_bytes, bar4_sha256) = match sha256_path(&dst_bar4) {
            Ok(v) => v,
            Err(e) => {
                let _ = std::fs::remove_file(&dst_state);
                let _ = std::fs::remove_file(&dst_bar4);
                return Err(e);
            }
        };
        Ok(Raid1MetalCheckpointMeta {
            state_filename,
            state_bytes,
            state_sha256,
            bar4_filename,
            bar4_bytes,
            bar4_sha256,
        })
    }
}

impl Drop for CapturedEpochMetal {
    fn drop(&mut self) {
        if !self.disarmed {
            let _ = std::fs::remove_dir_all(&self.stage_dir);
        }
    }
}

/// Captures a live GPU checkpoint into an isolated per-epoch staging directory using `run_ckpt`
/// (matching `VirtioMetal::checkpoint_to_dir`). Fails closed if the checkpoint returns an error
/// or succeeds with `true` without emitting both `metal-state.kmst` and `metal-bar4.shm`.
#[allow(dead_code)]
pub(crate) fn capture_metal_checkpoint_for_epoch_with(
    dir: &Path,
    epoch_id: u64,
    run_ckpt: impl FnOnce(&Path, bool) -> Result<bool, String>,
) -> Result<Option<CapturedEpochMetal>, String> {
    use std::os::unix::fs::DirBuilderExt;
    static STAGE_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let stage_dir = dir.join(format!(
        ".epoch-{epoch_id}-gpu-{}-{seq}.tmp",
        std::process::id()
    ));
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700);
    builder
        .create(&stage_dir)
        .map_err(|e| format!("create RAID1 GPU staging dir '{}': {e}", stage_dir.display()))?;
    let staged = CapturedEpochMetal {
        stage_dir: stage_dir.clone(),
        disarmed: false,
    };
    let wrote = run_ckpt(&stage_dir, true)
        .map_err(|e| format!("checkpoint live GPU state for RAID1 epoch {epoch_id}: {e}"))?;
    if !wrote {
        drop(staged);
        return Ok(None);
    }
    let src_state = stage_dir.join(KMST_FILE_NAME);
    let src_bar4 = stage_dir.join(KMST_BAR4_FILE_NAME);
    if !src_state.is_file() || !src_bar4.is_file() {
        drop(staged);
        return Err(format!(
            "live GPU checkpoint for RAID1 epoch {epoch_id} missing {KMST_FILE_NAME} or {KMST_BAR4_FILE_NAME}"
        ));
    }
    Ok(Some(staged))
}

#[allow(dead_code)]
pub(crate) fn capture_metal_checkpoint_for_epoch(
    metal: Option<&VirtioMetal>,
    dir: &Path,
    epoch_id: u64,
) -> Result<Option<CapturedEpochMetal>, String> {
    let Some(metal) = metal else {
        return Ok(None);
    };
    capture_metal_checkpoint_for_epoch_with(dir, epoch_id, |stage_dir, durable| {
        metal.checkpoint_to_dir(stage_dir, durable)
    })
}

/// Rotates internal incremental `KIDOCOW3` snapshot anchors across RAID-1 epochs so disk
/// usage stays bounded by `max_retained_epochs` while never pruning the active anchor.
#[derive(Debug, Clone)]
pub struct Cow3AnchorRotator {
    max_retained_epochs: usize,
    last_snap_id: u64,
    retained: VecDeque<u64>,
}

impl Cow3AnchorRotator {
    pub fn new(max_retained_epochs: usize) -> Result<Self, String> {
        if !(1..=MAX_RETAINED_EPOCHS).contains(&max_retained_epochs) {
            return Err(format!(
                "max_retained_epochs {max_retained_epochs} out of range (1..={MAX_RETAINED_EPOCHS})"
            ));
        }
        Ok(Self {
            max_retained_epochs,
            last_snap_id: 0,
            retained: VecDeque::with_capacity(max_retained_epochs + 1),
        })
    }

    pub fn parent_snap_id(&self) -> u64 {
        self.last_snap_id
    }

    #[allow(dead_code)]
    pub fn retained_len(&self) -> usize {
        self.retained.len()
    }

    /// Records a newly committed epoch snapshot anchor and returns superseded anchor IDs
    /// eligible for `delete_cow3_snapshot`. Never returns `new_snap_id` (the active anchor).
    pub fn record_committed(&mut self, new_snap_id: u64) -> Vec<u64> {
        if new_snap_id == 0 {
            return Vec::new();
        }
        if self.last_snap_id != new_snap_id {
            self.retained.push_back(new_snap_id);
            self.last_snap_id = new_snap_id;
        }
        let mut prune = Vec::new();
        while self.retained.len() > self.max_retained_epochs {
            if let Some(old_id) = self.retained.pop_front() {
                if old_id != self.last_snap_id {
                    prune.push(old_id);
                } else {
                    self.retained.push_front(old_id);
                    break;
                }
            }
        }
        prune
    }

    /// Drains all older retained anchors except the currently active `last_snap_id`.
    #[allow(dead_code)]
    pub fn drain_superseded(&mut self) -> Vec<u64> {
        let mut prune = Vec::new();
        while self.retained.len() > 1 {
            if let Some(old_id) = self.retained.pop_front() {
                if old_id != self.last_snap_id {
                    prune.push(old_id);
                } else {
                    self.retained.push_back(old_id);
                    break;
                }
            }
        }
        prune
    }
}

/// Active continuous RAID-1 dirty-epoch tracking session owned by the KVM control loop.
///
/// Retains `pending_dirty_bitmap` across failed captures (bitwise OR of every harvested
/// dirty bitmap until `epoch-<N>.meta.json` commits atomically) so a failed capture never
/// drops dirty RAM pages on retry. Also tracks any uncommitted `cow3` snapshot anchors that
/// could not be immediately deleted (for example active tips in exclusive mode) so the next
/// epoch prunes them automatically.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct Raid1EpochSession {
    pub next_epoch_id: u64,
    pub anchors: Cow3AnchorRotator,
    pending_dirty_bitmap: Option<Vec<u64>>,
    orphaned_snap_ids: Vec<u64>,
}

impl Raid1EpochSession {
    #[allow(dead_code)]
    pub fn new(max_retained_epochs: usize) -> Result<Self, String> {
        Ok(Self {
            next_epoch_id: 0,
            anchors: Cow3AnchorRotator::new(max_retained_epochs)?,
            pending_dirty_bitmap: None,
            orphaned_snap_ids: Vec::new(),
        })
    }

    /// Returns `next_epoch_id` validated as a `KIDORAM1` `u32` `round_index` without clamping.
    #[allow(dead_code)]
    pub fn current_round_index_u32(&self) -> Result<u32, String> {
        u32::try_from(self.next_epoch_id)
            .map_err(|_| format!("RAID1 epoch_id {} exceeds u32::MAX", self.next_epoch_id))
    }

    /// Merges a freshly harvested dirty bitmap into `pending_dirty_bitmap` via bitwise OR
    /// and returns a slice covering the full accumulated union since the last committed epoch.
    #[allow(dead_code)]
    pub fn merge_harvested_bitmap(&mut self, harvested: &[u64]) -> &[u64] {
        match self.pending_dirty_bitmap {
            Some(ref mut acc) => {
                if acc.len() < harvested.len() {
                    acc.resize(harvested.len(), 0);
                }
                merge_dirty_bitmaps(acc, harvested);
            }
            None => {
                self.pending_dirty_bitmap = Some(harvested.to_vec());
            }
        }
        self.pending_dirty_bitmap.as_deref().unwrap()
    }

    /// Clears `pending_dirty_bitmap` strictly after `epoch-<N>.meta.json` commits atomically.
    #[allow(dead_code)]
    pub fn clear_pending_bitmap(&mut self) {
        self.pending_dirty_bitmap = None;
    }

    #[allow(dead_code)]
    pub fn pending_bitmap(&self) -> Option<&[u64]> {
        self.pending_dirty_bitmap.as_deref()
    }

    /// Advances `next_epoch_id` using checked arithmetic, preventing wraparound or clamping.
    #[allow(dead_code)]
    pub fn advance_epoch_id(&mut self) -> Result<u64, String> {
        let next = self
            .next_epoch_id
            .checked_add(1)
            .ok_or_else(|| "RAID1 epoch_id overflow".to_string())?;
        self.next_epoch_id = next;
        Ok(next)
    }

    /// Best-effort deletes an uncommitted `cow3` snapshot anchor on capture failure; if the
    /// snapshot is currently the active tip (exclusive mode), retains it for pruning once a
    /// subsequent epoch advances `active_snap_id`.
    #[allow(dead_code)]
    pub fn record_or_delete_failed_snap(&mut self, blk: Option<&VirtioBlk>, snap_id: u64) {
        if snap_id == 0 {
            return;
        }
        if let Some(b) = blk {
            if b.delete_cow3_snapshot(snap_id).is_ok() {
                let _ = b.run_cow3_gc();
                return;
            }
        }
        if !self.orphaned_snap_ids.contains(&snap_id) {
            self.orphaned_snap_ids.push(snap_id);
        }
    }

    /// Attempts to prune previously deferred orphaned snapshots (skipping `keep_id`).
    /// Returns the number of snapshots deleted.
    #[allow(dead_code)]
    pub fn prune_orphans(&mut self, blk: &VirtioBlk, keep_id: u64) -> usize {
        let mut deleted = 0usize;
        self.orphaned_snap_ids.retain(|&id| {
            if id == keep_id {
                return true;
            }
            if blk.delete_cow3_snapshot(id).is_ok() {
                deleted += 1;
                false
            } else {
                true
            }
        });
        deleted
    }
}

/// Captured RAM output produced inside the vCPU micro-pause.
#[allow(dead_code)]
pub(crate) enum CapturedEpochRam {
    DeferredPages(Vec<(u64, Option<Vec<u8>>)>),
    DirectWritten(RamStreamStats),
}

/// Captures dirty RAM pages (or full baseline for epoch 0) strictly inside the vCPU pause
/// using the merged `session.pending_dirty_bitmap` union so failed retries never lose pages.
#[allow(dead_code)]
pub(crate) fn capture_epoch_ram_under_pause(
    session: &mut Raid1EpochSession,
    harvested_bitmap: &[u64],
    mem: &GuestMemory,
    page_sz: usize,
    ram_path: &Path,
) -> Result<(u64, CapturedEpochRam), String> {
    let epoch_id = session.next_epoch_id;
    let round_u32 = session.current_round_index_u32()?;
    // Merge harvested dirty bits BEFORE any fallible I/O so an error never loses them.
    let union_bitmap = session.merge_harvested_bitmap(harvested_bitmap);
    let total_pages = mem.len() / page_sz;
    if epoch_id == 0 {
        let s = export_ram_from_guest_memory(mem, ram_path, RamCompression::RleZero)?;
        Ok((s.data_pages, CapturedEpochRam::DirectWritten(s)))
    } else {
        let dirty = count_dirty_pages(union_bitmap, total_pages);
        if let Some(pages) = capture_dirty_pages_bounded(
            mem,
            union_bitmap,
            page_sz,
            dirty,
            MAX_IN_MEMORY_CAPTURE_BYTES,
        ) {
            Ok((dirty, CapturedEpochRam::DeferredPages(pages)))
        } else {
            let s = export_ram_dirty_round(
                mem,
                union_bitmap,
                page_sz,
                round_u32,
                ram_path,
                RamCompression::RleZero,
            )?;
            Ok((dirty, CapturedEpochRam::DirectWritten(s)))
        }
    }
}

/// Completes post-pause RAID-1 epoch materialization identically for ARM64 and x86_64 KVM.
///
/// Atomicity invariants:
/// - `session.pending_dirty_bitmap` is cleared ONLY AFTER `epoch-<N>.meta.json` commits.
/// - `session.anchors.record_committed(new_snap_id)` and superseded snapshot deletion + GC
///   run ONLY AFTER `epoch-<N>.meta.json` commits.
/// - On ANY error before `meta.json` commits, `pending_dirty_bitmap` is preserved for the next
///   retry and an uncommitted `new_snap_id` is best-effort deleted (or recorded for pruning).
#[allow(clippy::too_many_arguments)]
#[allow(dead_code)]
pub(crate) fn finalize_captured_epoch(
    session: &mut Raid1EpochSession,
    dir: &Path,
    mem_len: u64,
    page_sz: usize,
    dirty_pages: u64,
    captured_ram: CapturedEpochRam,
    captured_metal: Option<CapturedEpochMetal>,
    state_blob: &[u8],
    root_blk: Option<&VirtioBlk>,
    prev_snap_id: u64,
    committed_snap_id: Option<u64>,
    pause_us: u64,
    total_start: std::time::Instant,
) -> Result<String, String> {
    let epoch_id = session.next_epoch_id;
    let round_u32 = session.current_round_index_u32()?;
    // Verify next_epoch_id can advance BEFORE committing artifacts so overflow fails cleanly.
    let _ = epoch_id
        .checked_add(1)
        .ok_or_else(|| "RAID1 epoch_id overflow".to_string())?;
    let ram_path = dir.join(format!("epoch-{epoch_id}.kram"));
    let state_path = dir.join(format!("epoch-{epoch_id}.state"));
    let disk_path = dir.join(format!("epoch-{epoch_id}.kc3d"));
    let meta_path = dir.join(format!("epoch-{epoch_id}.meta.json"));
    let mut published_metal_paths: Option<(PathBuf, PathBuf)> = None;

    let commit_res = (|| -> Result<String, String> {
        let ram_stats = match captured_ram {
            CapturedEpochRam::DirectWritten(s) => s,
            CapturedEpochRam::DeferredPages(pages) => export_ram_from_captured_pages(
                &pages,
                mem_len,
                page_sz,
                round_u32,
                true,
                &ram_path,
                RamCompression::RleZero,
            )?,
        };

        let state_sha = Sha256::digest(state_blob);
        write_atomic_bytes(&state_path, "RAID1 epoch state", state_blob)?;

        let (disk_bytes, disk_sha) = match (root_blk, committed_snap_id) {
            (Some(blk), Some(new_snap_id)) => {
                let _ = blk.export_cow3_snapshot_delta(new_snap_id, prev_snap_id, &disk_path)?;
                let (dlen, dsha) = sha256_path(&disk_path)?;
                (dlen, Some(dsha))
            }
            _ => (0u64, None),
        };

        let metal_checkpoint = match captured_metal {
            Some(staged) => {
                let meta = staged.publish_into(dir, epoch_id)?;
                published_metal_paths = Some((
                    dir.join(&meta.state_filename),
                    dir.join(&meta.bar4_filename),
                ));
                Some(meta)
            }
            None => None,
        };

        let total_us = total_start.elapsed().as_micros() as u64;
        let bundle_sha = compute_epoch_bundle_sha256_with_metal(
            epoch_id,
            &ram_stats.file_sha256,
            &state_sha,
            disk_sha.as_ref(),
            metal_checkpoint.as_ref(),
        );
        let meta = Raid1EpochMeta {
            epoch_id,
            dirty_pages,
            ram_bytes: ram_stats.bytes_written,
            disk_bytes,
            pause_us,
            total_us,
            sha256: bundle_sha,
            metal_checkpoint,
        };
        let meta_json = meta.to_json();
        write_atomic_bytes(&meta_path, "RAID1 epoch metadata", meta_json.as_bytes())?;
        Ok(meta_json)
    })();

    match commit_res {
        Ok(meta_json) => {
            session.clear_pending_bitmap();
            session.advance_epoch_id()?;
            if let (Some(blk), Some(new_snap_id)) = (root_blk, committed_snap_id) {
                let mut pruned = 0usize;
                for old_id in session.anchors.record_committed(new_snap_id) {
                    if blk.delete_cow3_snapshot(old_id).is_ok() {
                        pruned += 1;
                    }
                }
                pruned += session.prune_orphans(blk, new_snap_id);
                if pruned > 0 {
                    let _ = blk.run_cow3_gc();
                }
            }
            Ok(meta_json)
        }
        Err(e) => {
            if let Some((st_p, b4_p)) = published_metal_paths {
                let _ = std::fs::remove_file(st_p);
                let _ = std::fs::remove_file(b4_p);
            }
            if let Some(new_snap_id) = committed_snap_id {
                session.record_or_delete_failed_snap(root_blk, new_snap_id);
            }
            // Keep `session.pending_dirty_bitmap` intact so the next retry captures the union.
            Err(e)
        }
    }
}

/// Cleans up superseded and orphaned `cow3` anchors when stopping a RAID-1 session.
#[allow(dead_code)]
pub(crate) fn cleanup_stopped_raid1_session(
    sess: &mut Raid1EpochSession,
    root_blk: Option<&VirtioBlk>,
) {
    if let Some(blk) = root_blk {
        if blk.is_cow3() {
            let mut pruned = 0usize;
            for old_id in sess.anchors.drain_superseded() {
                if blk.delete_cow3_snapshot(old_id).is_ok() {
                    pruned += 1;
                }
            }
            let keep_id = sess.anchors.parent_snap_id();
            pruned += sess.prune_orphans(blk, keep_id);
            if pruned > 0 {
                let _ = blk.run_cow3_gc();
            }
        }
    }
}

/// Parses optional JSON payload after `RAID1_EPOCH_START` (`None` -> default `max_retained_epochs = 2`).
/// Rejects RFC 8259 leading zeros, unknown fields, control bytes, and out-of-range values.
#[allow(dead_code)]
pub fn parse_raid1_start_arg(arg: Option<&str>) -> Result<usize, String> {
    let Some(raw) = arg else {
        return Ok(DEFAULT_MAX_RETAINED_EPOCHS);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty argument after RAID1_EPOCH_START".to_string());
    }
    if trimmed.len() > 256
        || trimmed
            .bytes()
            .any(|b| b == 0 || (b < 0x20 && !matches!(b, b' ' | b'\t')) || b >= 0x7f)
    {
        return Err("invalid RAID1_EPOCH_START JSON".to_string());
    }
    let inner = trimmed
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or_else(|| "RAID1_EPOCH_START payload must be a JSON object".to_string())?
        .trim();
    if inner.is_empty() {
        return Ok(DEFAULT_MAX_RETAINED_EPOCHS);
    }
    let (k, v) = inner
        .split_once(':')
        .ok_or_else(|| "expected key:value in RAID1_EPOCH_START JSON".to_string())?;
    if k.trim() != "\"max_retained_epochs\"" {
        return Err(format!("unknown field {} in RAID1_EPOCH_START JSON", k.trim()));
    }
    let vs = v.trim();
    let vb = vs.as_bytes();
    if vb.is_empty() || !vb.iter().all(|b| b.is_ascii_digit()) {
        return Err("max_retained_epochs must be an unsigned integer".to_string());
    }
    if vb[0] == b'0' && vb.len() > 1 {
        return Err("max_retained_epochs must not have leading zeros".to_string());
    }
    let val = vs
        .parse::<usize>()
        .map_err(|_| "max_retained_epochs overflow".to_string())?;
    if !(1..=MAX_RETAINED_EPOCHS).contains(&val) {
        return Err(format!(
            "max_retained_epochs {val} out of range (1..={MAX_RETAINED_EPOCHS})"
        ));
    }
    Ok(val)
}

/// Snapshots dirty guest RAM pages into a sorted `Vec` if total dirty bytes fit within
/// `max_capture_bytes`, enforcing the limit on both caller-reported `dirty_pages` AND actual
/// set bits copied inside the bitmap scan. Returns `None` if the limit is exceeded.
#[allow(dead_code)]
pub fn capture_dirty_pages_bounded(
    mem: &GuestMemory,
    bitmap: &[u64],
    page_size: usize,
    dirty_pages: u64,
    max_capture_bytes: usize,
) -> Option<Vec<(u64, Option<Vec<u8>>)>> {
    if page_size == 0 {
        return None;
    }
    let max_pages = max_capture_bytes / page_size;
    let needed = dirty_pages.checked_mul(page_size as u64)?;
    if needed > max_capture_bytes as u64 {
        return None;
    }
    let ram_len = mem.len();
    let total_pages = ram_len / page_size;
    let base_ptr = mem.host_ptr();
    let mut out = Vec::with_capacity((dirty_pages as usize).min(max_pages));
    let mut copied_pages: usize = 0;

    for (w_idx, &word) in bitmap.iter().enumerate() {
        let mut bits = word;
        while bits != 0 {
            let tz = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            let page_idx = w_idx * 64 + tz;
            if page_idx >= total_pages {
                break;
            }
            copied_pages = copied_pages.checked_add(1)?;
            if copied_pages > max_pages {
                return None;
            }
            let off = page_idx * page_size;
            let mut buf = vec![0u8; page_size];
            unsafe {
                std::ptr::copy_nonoverlapping(base_ptr.add(off), buf.as_mut_ptr(), page_size);
            }
            if buf.iter().all(|&b| b == 0) {
                out.push((off as u64, None));
            } else {
                out.push((off as u64, Some(buf)));
            }
        }
    }
    Some(out)
}

/// Atomic bounded-memory applier for continuous RAID-1 dirty epochs.
///
/// Decodes and cryptographically verifies each incoming `KIDORAM1` stream into an isolated,
/// byte-capped sparse patch list BEFORE mutating `GuestMemory` (without holding a redundant
/// full guest-RAM shadow buffer and without writing temporary files on frame apply).
/// Any corrupted, tampered, truncated, oversize, or out-of-order epoch leaves `GuestMemory`,
/// `committed_epoch`, and `committed_state` completely untouched.
#[allow(dead_code)]
pub struct DoubleBufferedEpochApplier {
    ram_size: usize,
    page_size: usize,
    max_pending_bytes: usize,
    committed_epoch: Option<u64>,
    committed_state: Vec<u8>,
}

impl DoubleBufferedEpochApplier {
    #[allow(dead_code)]
    pub fn new(ram_size: usize, page_size: usize) -> Result<Self, String> {
        Self::with_max_pending_bytes(ram_size, page_size, DEFAULT_MAX_APPLIER_PENDING_BYTES)
    }

    #[allow(dead_code)]
    pub fn with_max_pending_bytes(
        ram_size: usize,
        page_size: usize,
        max_pending_bytes: usize,
    ) -> Result<Self, String> {
        if ram_size == 0
            || page_size == 0
            || !page_size.is_power_of_two()
            || !ram_size.is_multiple_of(page_size)
        {
            return Err(format!(
                "invalid DoubleBufferedEpochApplier geometry (ram={ram_size}, page={page_size})"
            ));
        }
        if max_pending_bytes < page_size {
            return Err(format!(
                "max_pending_bytes {max_pending_bytes} must be >= page_size {page_size}"
            ));
        }
        Ok(Self {
            ram_size,
            page_size,
            max_pending_bytes,
            committed_epoch: None,
            committed_state: Vec::new(),
        })
    }

    #[allow(dead_code)]
    pub fn committed_epoch(&self) -> Option<u64> {
        self.committed_epoch
    }

    #[allow(dead_code)]
    pub fn committed_state(&self) -> &[u8] {
        &self.committed_state
    }

    #[allow(dead_code)]
    pub fn max_pending_bytes(&self) -> usize {
        self.max_pending_bytes
    }

    fn validate_apply_preconditions(
        &self,
        epoch_id: u64,
        state_blob: &[u8],
        mem: &GuestMemory,
    ) -> Result<(), String> {
        if let Some(prev) = self.committed_epoch {
            if epoch_id <= prev {
                return Err(format!(
                    "non-monotonic RAID-1 epoch {epoch_id} (last committed {prev})"
                ));
            }
        }
        if mem.len() != self.ram_size {
            return Err(format!(
                "GuestMemory len {} != applier ram_size {}",
                mem.len(),
                self.ram_size
            ));
        }
        if state_blob.len() < SNAPSHOT_MAGIC.len()
            || state_blob.len() > MAX_RAID1_STATE_BYTES
            || state_blob[0..8] != SNAPSHOT_MAGIC
        {
            return Err("invalid RAID-1 epoch KIDOSNP1 state blob".to_string());
        }
        Ok(())
    }

    fn commit_verified_patches(
        &mut self,
        epoch_id: u64,
        state_blob: &[u8],
        pending: Vec<(usize, usize, Option<Vec<u8>>)>,
        mem: &GuestMemory,
    ) {
        let base_ptr = mem.host_ptr();
        for (off, len, data_opt) in pending {
            unsafe {
                match data_opt {
                    Some(bytes) => {
                        std::ptr::copy_nonoverlapping(bytes.as_ptr(), base_ptr.add(off), len);
                    }
                    None => {
                        std::ptr::write_bytes(base_ptr.add(off), 0, len);
                    }
                }
            }
        }
        self.committed_state.clear();
        self.committed_state.extend_from_slice(state_blob);
        self.committed_epoch = Some(epoch_id);
    }

    /// Verifies a file-backed `KIDORAM1` stream in a single streaming pass into an isolated,
    /// `max_pending_bytes`-capped patch list and commits atomically to `mem` only after full
    /// CRC32C + `body_sha256` + trailer `stream_sha256` verification succeeds.
    #[allow(dead_code)]
    pub fn apply_epoch_stream_to_guest_memory(
        &mut self,
        epoch_id: u64,
        kram_path: &Path,
        state_blob: &[u8],
        mem: &GuestMemory,
    ) -> Result<RamStreamStats, String> {
        self.validate_apply_preconditions(epoch_id, state_blob, mem)?;
        let mut pending: Vec<(usize, usize, Option<Vec<u8>>)> = Vec::new();
        let mut pending_bytes: usize = 0;
        let ram_len = self.ram_size;
        let cap = self.max_pending_bytes;
        let stats = for_each_verified_ram_extent_single_pass(
            kram_path,
            self.ram_size as u64,
            self.page_size as u32,
            None,
            |offset, raw_len, data_opt| {
                let off = usize::try_from(offset)
                    .map_err(|_| "KIDORAM1 offset overflows usize".to_string())?;
                let len = usize::try_from(raw_len)
                    .map_err(|_| "KIDORAM1 raw_len overflows usize".to_string())?;
                if off.checked_add(len).is_none_or(|e| e > ram_len) {
                    return Err("KIDORAM1 extent out of guest memory bounds".to_string());
                }
                let owned = match data_opt {
                    Some(b) => {
                        pending_bytes = pending_bytes
                            .checked_add(b.len())
                            .ok_or_else(|| "pending epoch patch byte count overflow".to_string())?;
                        if pending_bytes > cap {
                            return Err(format!(
                                "pending epoch patch bytes {pending_bytes} exceed cap {cap}"
                            ));
                        }
                        Some(b.to_vec())
                    }
                    None => None,
                };
                pending.push((off, len, owned));
                Ok(())
            },
        )?;
        self.commit_verified_patches(epoch_id, state_blob, pending, mem);
        Ok(stats)
    }

    /// Verifies an incoming `KIDOR1E1` binary frame and decodes its embedded `KIDORAM1` stream
    /// directly in memory (zero temp-file writes), committing atomically to `mem`.
    #[allow(dead_code)]
    pub fn apply_frame_to_guest_memory(
        &mut self,
        frame_bytes: &[u8],
        mem: &GuestMemory,
    ) -> Result<Raid1EpochHeader, String> {
        let decoded = decode_and_verify_epoch_frame(frame_bytes)?;
        self.validate_apply_preconditions(decoded.header.epoch_id, decoded.state_blob, mem)?;
        let mut pending: Vec<(usize, usize, Option<Vec<u8>>)> = Vec::new();
        let mut pending_bytes: usize = 0;
        let ram_len = self.ram_size;
        let cap = self.max_pending_bytes;
        let _ = for_each_verified_ram_extent_from_slice(
            decoded.ram_stream,
            self.ram_size as u64,
            self.page_size as u32,
            None,
            |offset, raw_len, data_opt| {
                let off = usize::try_from(offset)
                    .map_err(|_| "KIDORAM1 offset overflows usize".to_string())?;
                let len = usize::try_from(raw_len)
                    .map_err(|_| "KIDORAM1 raw_len overflows usize".to_string())?;
                if off.checked_add(len).is_none_or(|e| e > ram_len) {
                    return Err("KIDORAM1 extent out of guest memory bounds".to_string());
                }
                let owned = match data_opt {
                    Some(b) => {
                        pending_bytes = pending_bytes
                            .checked_add(b.len())
                            .ok_or_else(|| "pending epoch patch byte count overflow".to_string())?;
                        if pending_bytes > cap {
                            return Err(format!(
                                "pending epoch patch bytes {pending_bytes} exceed cap {cap}"
                            ));
                        }
                        Some(b.to_vec())
                    }
                    None => None,
                };
                pending.push((off, len, owned));
                Ok(())
            },
        )?;
        self.commit_verified_patches(decoded.header.epoch_id, decoded.state_blob, pending, mem);
        Ok(decoded.header)
    }

    /// Creates an applier matched to `mem` and the current host page size.
    #[allow(dead_code)]
    pub fn for_guest_memory(mem: &GuestMemory) -> Result<Self, String> {
        Self::new(mem.len(), host_page_size())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::memory::RAM_BASE;

    fn unique_tmp(tag: &str) -> std::path::PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!(
            "kido-raid1-{tag}-{}-{ns}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn fake_state(marker: u8) -> Vec<u8> {
        let mut v = Vec::with_capacity(64);
        v.extend_from_slice(&SNAPSHOT_MAGIC);
        v.extend_from_slice(&1u32.to_le_bytes());
        v.extend_from_slice(&[marker; 52]);
        v
    }

    #[test]
    fn kidor1e1_frame_roundtrip_length_prefix_and_tamper_rejection() {
        let ram = vec![0x42u8; 512];
        let state = fake_state(0x11);
        let disk = vec![0x99u8; 256];
        let frame = encode_epoch_frame(7, true, 12, 340, 1250, &ram, &state, Some(&disk)).unwrap();
        let dec = decode_and_verify_epoch_frame(&frame).unwrap();
        assert_eq!(dec.header.epoch_id, 7);
        assert_eq!(
            dec.header.flags,
            RAID1_FLAG_FULL_RAM | RAID1_FLAG_HAS_DISK_DELTA
        );
        assert_eq!(dec.header.dirty_pages, 12);
        assert_eq!(dec.header.pause_us, 340);
        assert_eq!(dec.header.total_us, 1250);
        assert_eq!(dec.ram_stream, ram.as_slice());
        assert_eq!(dec.state_blob, state.as_slice());
        assert_eq!(dec.disk_delta, Some(disk.as_slice()));

        // Section-boundary slide with identical concatenated bytes MUST yield distinct digests.
        let (sha_a, crc_a) = compute_frame_payload_digests(1, 0, b"abcd", b"ef", b"gh");
        let (sha_b, crc_b) = compute_frame_payload_digests(1, 0, b"abc", b"def", b"gh");
        assert_ne!(sha_a, sha_b);
        assert_ne!(crc_a, crc_b);

        // Flipped header byte rejected via header CRC32C.
        let mut bad_hdr = frame.clone();
        bad_hdr[16] ^= 0x01;
        assert!(decode_and_verify_epoch_frame(&bad_hdr)
            .unwrap_err()
            .contains("header CRC32C"));

        // Flipped payload byte rejected via payload CRC32C / SHA-256.
        let mut bad_pay = frame.clone();
        bad_pay[RAID1_HEADER_BYTES + 10] ^= 0x80;
        assert!(decode_and_verify_epoch_frame(&bad_pay).is_err());

        // Truncated frame rejected.
        assert!(decode_and_verify_epoch_frame(&frame[..frame.len() - 1]).is_err());
        // Trailing byte rejected.
        let mut trailing = frame;
        trailing.push(0);
        assert!(decode_and_verify_epoch_frame(&trailing).is_err());
    }

    #[test]
    fn cow3_anchor_rotator_bounds_retained_and_never_prunes_active() {
        let mut rot = Cow3AnchorRotator::new(2).unwrap();
        assert_eq!(rot.parent_snap_id(), 0);
        assert!(rot.record_committed(10).is_empty());
        assert_eq!(rot.parent_snap_id(), 10);
        assert!(rot.record_committed(11).is_empty());
        assert_eq!(rot.record_committed(12), vec![10]);
        assert_eq!(rot.record_committed(13), vec![11]);
        assert_eq!(rot.retained_len(), 2);
        assert_eq!(rot.parent_snap_id(), 13);
        assert_eq!(rot.drain_superseded(), vec![12]);
        assert_eq!(rot.retained_len(), 1);
        assert_eq!(rot.parent_snap_id(), 13);

        // max_retained_epochs == 1 immediately prunes prior anchor without pruning active.
        let mut rot1 = Cow3AnchorRotator::new(1).unwrap();
        assert!(rot1.record_committed(1).is_empty());
        assert_eq!(rot1.record_committed(2), vec![1]);
        assert_eq!(rot1.parent_snap_id(), 2);
        assert!(rot1.drain_superseded().is_empty());

        assert!(Cow3AnchorRotator::new(0).is_err());
        assert!(Cow3AnchorRotator::new(MAX_RETAINED_EPOCHS + 1).is_err());
        assert_eq!(
            parse_raid1_start_arg(None).unwrap(),
            DEFAULT_MAX_RETAINED_EPOCHS
        );
        assert_eq!(
            parse_raid1_start_arg(Some("{}")).unwrap(),
            DEFAULT_MAX_RETAINED_EPOCHS
        );
        assert_eq!(
            parse_raid1_start_arg(Some(r#"{"max_retained_epochs":4}"#)).unwrap(),
            4
        );
        assert!(parse_raid1_start_arg(Some(r#"{"max_retained_epochs":0}"#)).is_err());
        assert!(parse_raid1_start_arg(Some(r#"{"max_retained_epochs":02}"#)).is_err());
        assert!(parse_raid1_start_arg(Some(r#"{"other":1}"#)).is_err());
    }

    #[test]
    fn raid1_session_preserves_dirty_bitmap_union_on_failure_and_checks_overflow() {
        let dir = unique_tmp("session-union");
        let page = host_page_size();
        let mem = GuestMemory::allocate(RAM_BASE, 8 * page).unwrap();

        let mut sess = Raid1EpochSession::new(2).unwrap();
        sess.next_epoch_id = 1;
        // Merge first attempt dirty bits (pages 1, 3), then simulate failure before meta.json.
        assert_eq!(
            sess.merge_harvested_bitmap(&[(1u64 << 1) | (1u64 << 3)]),
            &[(1u64 << 1) | (1u64 << 3)]
        );
        let bad_dir = dir.join("missing-subdir-does-not-exist");
        let fail = finalize_captured_epoch(
            &mut sess,
            &bad_dir,
            mem.len() as u64,
            page,
            2,
            CapturedEpochRam::DeferredPages(vec![(page as u64, Some(vec![0x11; page]))]),
            None,
            &fake_state(1),
            None,
            0,
            None,
            10,
            std::time::Instant::now(),
        );
        assert!(fail.is_err());
        assert_eq!(sess.next_epoch_id, 1);
        assert_eq!(
            sess.pending_bitmap(),
            Some(&[(1u64 << 1) | (1u64 << 3)][..])
        );

        // Retry merges new dirty page 5 -> union contains {1, 3, 5}.
        assert_eq!(
            sess.merge_harvested_bitmap(&[1u64 << 5]),
            &[(1u64 << 1) | (1u64 << 3) | (1u64 << 5)]
        );
        // Successful commit clears pending_dirty_bitmap and advances epoch_id to 2.
        let ok = finalize_captured_epoch(
            &mut sess,
            &dir,
            mem.len() as u64,
            page,
            3,
            CapturedEpochRam::DeferredPages(vec![(page as u64, Some(vec![0x22; page]))]),
            None,
            &fake_state(2),
            None,
            0,
            None,
            12,
            std::time::Instant::now(),
        );
        assert!(ok.is_ok());
        assert_eq!(sess.next_epoch_id, 2);
        assert!(sess.pending_bitmap().is_none());

        // Round index > u32::MAX fails cleanly instead of clamping.
        sess.next_epoch_id = u64::from(u32::MAX) + 1;
        assert!(sess.current_round_index_u32().is_err());
        sess.next_epoch_id = u64::MAX;
        assert!(sess.advance_epoch_id().is_err());

        // capture_dirty_pages_bounded enforces cap on actual set bits even if caller under-reports.
        let many_bits = vec![0b1111_1111u64]; // 8 dirty pages
        assert!(capture_dirty_pages_bounded(&mem, &many_bits, page, 1, 2 * page).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn double_buffered_applier_is_atomic_in_memory_and_bounded() {
        let dir = unique_tmp("applier");
        let page = host_page_size();
        let ram_len = 8 * page;
        let src = GuestMemory::allocate(RAM_BASE, ram_len).unwrap();
        let dst = GuestMemory::allocate(RAM_BASE, ram_len).unwrap();

        // Epoch 0 baseline: populate pages 1 and 5.
        let p1_v0 = vec![0xAAu8; page];
        let p5_v0 = vec![0x55u8; page];
        src.write_slice(RAM_BASE + page as u64, &p1_v0).unwrap();
        src.write_slice(RAM_BASE + (5 * page) as u64, &p5_v0).unwrap();
        let e0_path = dir.join("epoch-0.kram");
        export_ram_from_guest_memory(&src, &e0_path, RamCompression::RleZero).unwrap();
        let s0 = fake_state(0x01);

        // Enforce max_pending_bytes cap cleanly (1 page cap rejects 2-page payload without mutating dst).
        let f0 = encode_epoch_frame(
            0,
            true,
            2,
            100,
            500,
            &std::fs::read(&e0_path).unwrap(),
            &s0,
            None,
        )
        .unwrap();
        let mut tight =
            DoubleBufferedEpochApplier::with_max_pending_bytes(ram_len, page, page).unwrap();
        assert!(tight
            .apply_frame_to_guest_memory(&f0, &dst)
            .unwrap_err()
            .contains("exceed cap"));
        assert_eq!(tight.committed_epoch(), None);

        // In-memory frame apply (no scratch_dir / temp file!) commits epoch 0.
        let mut applier = DoubleBufferedEpochApplier::for_guest_memory(&dst).unwrap();
        assert_eq!(
            applier.max_pending_bytes(),
            DEFAULT_MAX_APPLIER_PENDING_BYTES
        );
        applier.apply_frame_to_guest_memory(&f0, &dst).unwrap();
        assert_eq!(applier.committed_epoch(), Some(0));
        assert_eq!(applier.committed_state(), s0.as_slice());

        // Reject replayed/non-monotonic epoch 0.
        assert!(applier
            .apply_epoch_stream_to_guest_memory(0, &e0_path, &s0, &dst)
            .is_err());

        // Epoch 1: modify page 1, zero page 5, then tamper trailer -> MUST leave epoch 0 intact!
        let p1_v1 = vec![0xBBu8; page];
        src.write_slice(RAM_BASE + page as u64, &p1_v1).unwrap();
        src.write_slice(RAM_BASE + (5 * page) as u64, &vec![0u8; page])
            .unwrap();
        let bm = vec![(1u64 << 1) | (1u64 << 5)];
        let captured =
            capture_dirty_pages_bounded(&src, &bm, page, 2, MAX_IN_MEMORY_CAPTURE_BYTES)
                .expect("fits in capture cap");
        let e1_path = dir.join("epoch-1.kram");
        export_ram_from_captured_pages(
            &captured,
            ram_len as u64,
            page,
            1,
            true,
            &e1_path,
            RamCompression::RleZero,
        )
        .unwrap();

        let mut bad_e1 = std::fs::read(&e1_path).unwrap();
        let last = bad_e1.len() - 1;
        bad_e1[last] ^= 0x0F;
        let bad_e1_path = dir.join("epoch-1-bad.kram");
        std::fs::write(&bad_e1_path, &bad_e1).unwrap();
        let s1 = fake_state(0x02);
        assert!(applier
            .apply_epoch_stream_to_guest_memory(1, &bad_e1_path, &s1, &dst)
            .is_err());

        // Verify GuestMemory, epoch_id, and state remain exactly at epoch 0!
        assert_eq!(applier.committed_epoch(), Some(0));
        assert_eq!(applier.committed_state(), s0.as_slice());
        let mut check = vec![0u8; page];
        dst.read_slice(RAM_BASE + page as u64, &mut check).unwrap();
        assert_eq!(check, p1_v0);
        dst.read_slice(RAM_BASE + (5 * page) as u64, &mut check)
            .unwrap();
        assert_eq!(check, p5_v0);

        // Apply valid epoch 1 -> updates page 1 to 0xBB and zeros page 5 cleanly.
        applier
            .apply_epoch_stream_to_guest_memory(1, &e1_path, &s1, &dst)
            .unwrap();
        assert_eq!(applier.committed_epoch(), Some(1));
        assert_eq!(applier.committed_state(), s1.as_slice());
        dst.read_slice(RAM_BASE + page as u64, &mut check).unwrap();
        assert_eq!(check, p1_v1);
        dst.read_slice(RAM_BASE + (5 * page) as u64, &mut check)
            .unwrap();
        assert_eq!(check, vec![0u8; page]);

        // Verify export_ram_dirty_round parity via direct in-memory frame apply on epoch 2.
        let p3_v2 = vec![0xCCu8; page];
        src.write_slice(RAM_BASE + (3 * page) as u64, &p3_v2).unwrap();
        let e2_path = dir.join("epoch-2.kram");
        export_ram_dirty_round(
            &src,
            &[1u64 << 3],
            page,
            2,
            &e2_path,
            RamCompression::RleZero,
        )
        .unwrap();
        let s2 = fake_state(0x03);
        let f2 = encode_epoch_frame(
            2,
            false,
            1,
            40,
            90,
            &std::fs::read(&e2_path).unwrap(),
            &s2,
            None,
        )
        .unwrap();
        applier.apply_frame_to_guest_memory(&f2, &dst).unwrap();
        assert_eq!(applier.committed_epoch(), Some(2));
        dst.read_slice(RAM_BASE + (3 * page) as u64, &mut check)
            .unwrap();
        assert_eq!(check, p3_v2);

        let meta = Raid1EpochMeta {
            epoch_id: 2,
            dirty_pages: 1,
            ram_bytes: 123,
            disk_bytes: 456,
            pause_us: 78,
            total_us: 90,
            sha256: compute_epoch_bundle_sha256(2, &[1u8; 32], &[2u8; 32], Some(&[3u8; 32])),
            metal_checkpoint: None,
        };
        let mj = meta.to_json();
        assert!(mj.contains("\"epoch_id\":2") && mj.contains("\"pause_us\":78"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn raid1_epoch_gpu_checkpoint_records_artifacts_and_fails_closed() {
        let dir = unique_tmp("gpu-epoch");
        let page = host_page_size();
        let mem = GuestMemory::allocate(RAM_BASE, 4 * page).unwrap();

        // 1. Active GPU checkpoint stages, publishes epoch-0.metal-state.kmst and
        // epoch-0.metal-bar4.shm, and authenticates both digests in epoch-0.meta.json.
        let mut sess = Raid1EpochSession::new(2).unwrap();
        let staged = capture_metal_checkpoint_for_epoch_with(&dir, 0, |stage, durable| {
            assert!(durable);
            std::fs::write(stage.join(KMST_FILE_NAME), b"EPOCH0-KMST-STATE").unwrap();
            std::fs::write(stage.join(KMST_BAR4_FILE_NAME), b"EPOCH0-BAR4-SHM").unwrap();
            Ok(true)
        })
        .unwrap();
        assert!(staged.is_some());

        let meta_json = finalize_captured_epoch(
            &mut sess,
            &dir,
            mem.len() as u64,
            page,
            1,
            CapturedEpochRam::DeferredPages(vec![(0, Some(vec![0xAB; page]))]),
            staged,
            &fake_state(0x10),
            None,
            0,
            None,
            25,
            std::time::Instant::now(),
        )
        .unwrap();
        assert_eq!(sess.next_epoch_id, 1);
        assert!(meta_json.contains("\"metal_state\":\"epoch-0.metal-state.kmst\""));
        assert!(meta_json.contains("\"metal_bar4\":\"epoch-0.metal-bar4.shm\""));
        assert_eq!(
            std::fs::read(dir.join("epoch-0.metal-state.kmst")).unwrap(),
            b"EPOCH0-KMST-STATE"
        );
        assert_eq!(
            std::fs::read(dir.join("epoch-0.metal-bar4.shm")).unwrap(),
            b"EPOCH0-BAR4-SHM"
        );

        // Bundle hash with GPU checkpoint MUST differ from bundle hash without GPU checkpoint.
        let base_sha = compute_epoch_bundle_sha256(0, &[1u8; 32], &[2u8; 32], None);
        let gpu_meta = Raid1MetalCheckpointMeta {
            state_filename: "epoch-0.metal-state.kmst".to_string(),
            state_bytes: 17,
            state_sha256: [3u8; 32],
            bar4_filename: "epoch-0.metal-bar4.shm".to_string(),
            bar4_bytes: 15,
            bar4_sha256: [4u8; 32],
        };
        let gpu_sha = compute_epoch_bundle_sha256_with_metal(
            0,
            &[1u8; 32],
            &[2u8; 32],
            None,
            Some(&gpu_meta),
        );
        assert_ne!(base_sha, gpu_sha);

        // 2. Dormant GPU (Ok(false)) cleans staging dir and emits no GPU files.
        let dormant = capture_metal_checkpoint_for_epoch_with(&dir, 1, |_, _| Ok(false)).unwrap();
        assert!(dormant.is_none());

        // 3. GPU checkpoint error fails closed and removes temp staging dir.
        let err = capture_metal_checkpoint_for_epoch_with(&dir, 1, |stage, _| {
            std::fs::write(stage.join(KMST_FILE_NAME), b"partial").unwrap();
            Err("EBUSY: GPU dmabuf active".to_string())
        })
        .err()
        .expect("GPU error must fail closed");
        assert!(err.contains("EBUSY"));

        // 4. Missing metal-bar4.shm fails closed.
        let err_missing = capture_metal_checkpoint_for_epoch_with(&dir, 1, |stage, _| {
            std::fs::write(stage.join(KMST_FILE_NAME), b"only-state").unwrap();
            Ok(true)
        })
        .err()
        .expect("missing bar4 must fail closed");
        assert!(err_missing.contains(KMST_BAR4_FILE_NAME));

        // 5. Downstream finalize failure preserves pending_dirty_bitmap and cleans up staged GPU.
        let staged_fail = capture_metal_checkpoint_for_epoch_with(&dir, 1, |stage, _| {
            std::fs::write(stage.join(KMST_FILE_NAME), b"rollback-kmst").unwrap();
            std::fs::write(stage.join(KMST_BAR4_FILE_NAME), b"rollback-bar4").unwrap();
            Ok(true)
        })
        .unwrap();
        sess.merge_harvested_bitmap(&[1u64 << 2]);
        let missing_dir = dir.join("nonexistent-subdir");
        assert!(finalize_captured_epoch(
            &mut sess,
            &missing_dir,
            mem.len() as u64,
            page,
            1,
            CapturedEpochRam::DeferredPages(vec![(0, Some(vec![0xCD; page]))]),
            staged_fail,
            &fake_state(0x20),
            None,
            0,
            None,
            10,
            std::time::Instant::now(),
        )
        .is_err());
        assert_eq!(sess.pending_bitmap(), Some(&[1u64 << 2][..]));
        // Verify no leftover .epoch-*-gpu-*.tmp staging directories exist in `dir`.
        for entry in std::fs::read_dir(&dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(
                !name.starts_with(".epoch-"),
                "leftover GPU staging dir found: {name}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
