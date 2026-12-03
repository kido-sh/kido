use crate::cow_io::{CowError, IsolationProfile, COW_BLOCK_SIZE, MAX_COW_DISK_BYTES, SECTOR_SIZE};
use crate::crypto::{crc32c, Sha256};
use crate::cow3::config::{Cow3Config, Cow3Profile};

pub const COW3_MAGIC: [u8; 8] = *b"KIDOCOW3";
pub const COW3_VERSION: u32 = 3;
pub const COW3_HDR_BYTES: usize = 160;
pub const COW3_KIND_VOL: u8 = 1;
pub const COW3_KIND_DESC: u8 = 2;

pub const SEG_MAGIC: [u8; 8] = *b"KC3SEG01";
pub const SEG_VERSION: u32 = 1;
pub const SEG_HDR_BYTES: usize = 4096;
pub const SEG_FLAG_ENC: u32 = 1 << 0;

pub const NODE_MAGIC: [u8; 4] = *b"KC3N";
pub const NODE_BYTES: usize = 4096;
pub const NODE_HDR_BYTES: usize = 16;
pub const L1_FANOUT: usize = 510;
pub const LEAF8_FANOUT: usize = 510;
pub const LEAF16_FANOUT: usize = 255;

pub const MAN_MAGIC: u32 = 0x4d33_434b;
pub const MAX_MAN_REC_BYTES: usize = 1024 * 1024;
pub const MAX_DESC_REL_BYTES: usize = 512;

pub const PHYS_UNALLOC: u64 = 0;
pub const PHYS_TOMBSTONE: u64 = 1;
pub const PHYS_ALLOC_BIT: u64 = 1u64 << 63;
pub const SEG_ID_SHIFT: u32 = 36;
pub const SEG_ID_MASK: u64 = (1u64 << 27) - 1;
pub const PAGE_IDX_MASK: u64 = (1u64 << 36) - 1;
pub const MAX_SEG_ID: u32 = (1u32 << 27) - 1;

pub const HDR_FLAG_DEDUP: u32 = 1 << 0;
pub const HDR_FLAG_ENC: u32 = 1 << 1;
pub const HDR_FLAG_BASE_SPARSE_HASH: u32 = 1 << 2;
const HDR_FLAGS_MASK: u32 = HDR_FLAG_DEDUP | HDR_FLAG_ENC | HDR_FLAG_BASE_SPARSE_HASH;

const KEYCHK_DOMAIN: &[u8; 16] = b"KIDOCOW3-KEYCHK1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PhysAddr {
    Unalloc,
    Tombstone,
    Alloc { seg_id: u32, byte_off: u64 },
}

impl PhysAddr {
    pub fn encode_alloc(seg_id: u32, byte_off: u64) -> Result<u64, CowError> {
        if seg_id == 0 || seg_id > MAX_SEG_ID {
            return Err(CowError::InvalidFormat);
        }
        if !byte_off.is_multiple_of(COW_BLOCK_SIZE) || byte_off < SEG_HDR_BYTES as u64 {
            return Err(CowError::InvalidFormat);
        }
        let page_idx = byte_off / COW_BLOCK_SIZE;
        if page_idx > PAGE_IDX_MASK {
            return Err(CowError::InvalidFormat);
        }
        Ok(PHYS_ALLOC_BIT | ((seg_id as u64) << SEG_ID_SHIFT) | page_idx)
    }

    #[inline]
    pub fn decode(raw: u64) -> Result<Self, CowError> {
        if raw == PHYS_UNALLOC {
            return Ok(Self::Unalloc);
        }
        if raw == PHYS_TOMBSTONE {
            return Ok(Self::Tombstone);
        }
        if (raw & PHYS_ALLOC_BIT) == 0 {
            return Err(CowError::InvalidFormat);
        }
        let seg_id = ((raw >> SEG_ID_SHIFT) & SEG_ID_MASK) as u32;
        let page_idx = raw & PAGE_IDX_MASK;
        if seg_id == 0 || page_idx == 0 {
            return Err(CowError::InvalidFormat);
        }
        let byte_off = page_idx
            .checked_mul(COW_BLOCK_SIZE)
            .ok_or(CowError::InvalidFormat)?;
        Ok(Self::Alloc { seg_id, byte_off })
    }
}

pub fn compute_key_check(master_key: &[u8; 32], arena_uuid: &[u8; 16]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(KEYCHK_DOMAIN);
    h.update(master_key);
    h.update(arena_uuid);
    h.finalize()
}

pub fn constant_time_eq32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= std::hint::black_box(a[i] ^ b[i]);
    }
    std::hint::black_box(diff) == 0
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cow3VolumeHeader {
    pub block_bytes: u32,
    pub subcluster_bits: u8,
    pub profile: Cow3Profile,
    pub isolation: IsolationProfile,
    pub flags: u32,
    pub fd_lru_cap: u32,
    pub segment_max_bytes: u64,
    pub disk_bytes: u64,
    pub arena_uuid: [u8; 16],
    pub base_sha256: [u8; 32],
    pub key_check: [u8; 32],
    pub gc_live_ratio_pct: u8,
    pub gc_geometric_ratio: u8,
    pub gc_grace_epochs: u16,
    pub read_coalesce_bytes: u32,
    pub radix_cache_entries: u32,
}

impl Cow3VolumeHeader {
    pub fn from_config(
        cfg: &Cow3Config,
        disk_bytes: u64,
        arena_uuid: [u8; 16],
        base_sha256: [u8; 32],
        key_check: [u8; 32],
    ) -> Result<Self, String> {
        cfg.validate()?;
        if disk_bytes < SECTOR_SIZE
            || !disk_bytes.is_multiple_of(SECTOR_SIZE)
            || disk_bytes > MAX_COW_DISK_BYTES
        {
            return Err(format!("invalid KIDOCOW3 disk_bytes {disk_bytes}"));
        }
        if base_sha256 == [0u8; 32] {
            return Err("KIDOCOW3 volume header requires non-zero base_sha256".to_string());
        }
        let mut flags = HDR_FLAG_BASE_SPARSE_HASH;
        if cfg.dedup_offline && cfg.isolation == IsolationProfile::Standard {
            flags |= HDR_FLAG_DEDUP;
        }
        if cfg.isolation.is_hardened() {
            flags |= HDR_FLAG_ENC;
        }
        Ok(Self {
            block_bytes: cfg.block_bytes,
            subcluster_bits: cfg.subcluster_bits,
            profile: cfg.profile,
            isolation: cfg.isolation,
            flags,
            fd_lru_cap: cfg.fd_lru_cap as u32,
            segment_max_bytes: cfg.segment_max_bytes,
            disk_bytes,
            arena_uuid,
            base_sha256,
            key_check,
            gc_live_ratio_pct: cfg.gc_live_ratio_pct,
            gc_geometric_ratio: cfg.gc_geometric_ratio,
            gc_grace_epochs: cfg.gc_grace_epochs as u16,
            read_coalesce_bytes: cfg.read_coalesce_bytes as u32,
            radix_cache_entries: cfg.radix_cache_entries as u32,
        })
    }

    pub fn has_sparse_base_hash(&self) -> bool {
        (self.flags & HDR_FLAG_BASE_SPARSE_HASH) != 0
    }

    pub fn to_config(&self) -> Result<Cow3Config, String> {
        let mut cfg = Cow3Config::for_profile(self.profile);
        cfg.block_bytes = self.block_bytes;
        cfg.subcluster_bits = self.subcluster_bits;
        cfg.isolation = self.isolation;
        cfg.dedup_offline = (self.flags & HDR_FLAG_DEDUP) != 0;
        cfg.fd_lru_cap = self.fd_lru_cap as usize;
        cfg.segment_max_bytes = self.segment_max_bytes;
        cfg.gc_live_ratio_pct = self.gc_live_ratio_pct;
        cfg.gc_geometric_ratio = self.gc_geometric_ratio;
        cfg.gc_grace_epochs = self.gc_grace_epochs as u64;
        cfg.read_coalesce_bytes = self.read_coalesce_bytes as usize;
        cfg.radix_cache_entries = self.radix_cache_entries as usize;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn encode(&self) -> [u8; COW3_HDR_BYTES] {
        let mut raw = [0u8; COW3_HDR_BYTES];
        raw[0..8].copy_from_slice(&COW3_MAGIC);
        raw[8..12].copy_from_slice(&COW3_VERSION.to_le_bytes());
        raw[12] = COW3_KIND_VOL;
        raw[13] = self.subcluster_bits;
        raw[14] = self.profile as u8;
        raw[15] = match self.isolation {
            IsolationProfile::Standard => 0,
            IsolationProfile::Strict => 1,
            IsolationProfile::Tenant => 2,
        };
        raw[16..20].copy_from_slice(&self.block_bytes.to_le_bytes());
        raw[20..24].copy_from_slice(&self.flags.to_le_bytes());
        raw[24..28].copy_from_slice(&self.fd_lru_cap.to_le_bytes());
        raw[28..32].copy_from_slice(&self.read_coalesce_bytes.to_le_bytes());
        raw[32..40].copy_from_slice(&self.segment_max_bytes.to_le_bytes());
        raw[40..48].copy_from_slice(&self.disk_bytes.to_le_bytes());
        raw[48..64].copy_from_slice(&self.arena_uuid);
        raw[64..96].copy_from_slice(&self.base_sha256);
        raw[96..128].copy_from_slice(&self.key_check);
        raw[128..132].copy_from_slice(&self.radix_cache_entries.to_le_bytes());
        raw[132] = self.gc_live_ratio_pct;
        raw[133] = self.gc_geometric_ratio;
        raw[134..136].copy_from_slice(&self.gc_grace_epochs.to_le_bytes());
        // Bytes 136..156 reserved zero.
        let crc = crc32c(&raw[0..156]);
        raw[156..160].copy_from_slice(&crc.to_le_bytes());
        raw
    }

    pub fn decode(raw: &[u8; COW3_HDR_BYTES]) -> Result<Self, String> {
        if raw[0..8] != COW3_MAGIC {
            return Err("invalid KIDOCOW3 volume magic".to_string());
        }
        let ver = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        if ver != COW3_VERSION {
            return Err(format!("unsupported KIDOCOW3 version {ver}"));
        }
        if raw[12] != COW3_KIND_VOL {
            return Err(format!("unexpected KIDOCOW3 header kind {}", raw[12]));
        }
        let expected_crc = u32::from_le_bytes(raw[156..160].try_into().unwrap());
        let actual_crc = crc32c(&raw[0..156]);
        if actual_crc != expected_crc {
            return Err(format!(
                "KIDOCOW3 header CRC mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"
            ));
        }
        if raw[136..156].iter().any(|&b| b != 0) {
            return Err("non-zero reserved bytes in KIDOCOW3 volume header".to_string());
        }
        let subcluster_bits = raw[13];
        let profile = Cow3Profile::from_u8(raw[14])?;
        let isolation = match raw[15] {
            0 => IsolationProfile::Standard,
            1 => IsolationProfile::Strict,
            2 => IsolationProfile::Tenant,
            other => return Err(format!("invalid KIDOCOW3 isolation code {other}")),
        };
        let block_bytes = u32::from_le_bytes(raw[16..20].try_into().unwrap());
        let flags = u32::from_le_bytes(raw[20..24].try_into().unwrap());
        if (flags & !HDR_FLAGS_MASK) != 0 {
            return Err(format!("unsupported KIDOCOW3 header flags {flags:#x}"));
        }
        if isolation.is_hardened() {
            if (flags & HDR_FLAG_ENC) == 0 {
                return Err(format!(
                    "{} KIDOCOW3 header missing encryption flag",
                    isolation.as_str()
                ));
            }
            if (flags & HDR_FLAG_DEDUP) != 0 {
                return Err(format!(
                    "{} KIDOCOW3 header cannot enable dedup",
                    isolation.as_str()
                ));
            }
        } else if (flags & HDR_FLAG_ENC) != 0 {
            return Err("standard KIDOCOW3 header cannot set encryption flag".to_string());
        }
        let fd_lru_cap = u32::from_le_bytes(raw[24..28].try_into().unwrap());
        let read_coalesce_bytes = u32::from_le_bytes(raw[28..32].try_into().unwrap());
        let segment_max_bytes = u64::from_le_bytes(raw[32..40].try_into().unwrap());
        let disk_bytes = u64::from_le_bytes(raw[40..48].try_into().unwrap());
        if disk_bytes < SECTOR_SIZE
            || !disk_bytes.is_multiple_of(SECTOR_SIZE)
            || disk_bytes > MAX_COW_DISK_BYTES
        {
            return Err(format!("invalid KIDOCOW3 disk_bytes {disk_bytes}"));
        }
        let mut arena_uuid = [0u8; 16];
        arena_uuid.copy_from_slice(&raw[48..64]);
        if arena_uuid == [0u8; 16] {
            return Err("KIDOCOW3 volume header has zero arena_uuid".to_string());
        }
        let mut base_sha256 = [0u8; 32];
        base_sha256.copy_from_slice(&raw[64..96]);
        if base_sha256 == [0u8; 32] {
            return Err("KIDOCOW3 volume header has zero base_sha256".to_string());
        }
        let mut key_check = [0u8; 32];
        key_check.copy_from_slice(&raw[96..128]);
        if isolation.is_hardened() && key_check == [0u8; 32] {
            return Err(format!(
                "{} KIDOCOW3 volume header missing key_check",
                isolation.as_str()
            ));
        }
        if !isolation.is_hardened() && key_check != [0u8; 32] {
            return Err("standard KIDOCOW3 volume header has non-zero key_check".to_string());
        }
        let radix_cache_entries = u32::from_le_bytes(raw[128..132].try_into().unwrap());
        let gc_live_ratio_pct = raw[132];
        let gc_geometric_ratio = raw[133];
        let gc_grace_epochs = u16::from_le_bytes(raw[134..136].try_into().unwrap());
        let hdr = Self {
            block_bytes,
            subcluster_bits,
            profile,
            isolation,
            flags,
            fd_lru_cap,
            segment_max_bytes,
            disk_bytes,
            arena_uuid,
            base_sha256,
            key_check,
            gc_live_ratio_pct,
            gc_geometric_ratio,
            gc_grace_epochs,
            read_coalesce_bytes,
            radix_cache_entries,
        };
        let _ = hdr.to_config()?;
        Ok(hdr)
    }
}

/// Compact snapshot handle file (`magic = b"KIDOCOW3"`, `kind = COW3_KIND_DESC`)
/// pointing at an arena directory relative to the handle file's parent directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cow3Descriptor {
    pub snap_id: u64,
    pub arena_rel: String,
}

impl Cow3Descriptor {
    pub fn validate_rel_path(rel: &str) -> Result<(), String> {
        if rel.len() > MAX_DESC_REL_BYTES {
            return Err("KIDOCOW3 descriptor arena path too long".to_string());
        }
        if rel.is_empty() {
            return Ok(());
        }
        if rel.contains('\0') || rel.contains('\\') {
            return Err("KIDOCOW3 descriptor arena path contains invalid byte".to_string());
        }
        if rel.starts_with('/') || rel.ends_with('/') {
            return Err("KIDOCOW3 descriptor arena path must be a clean relative path".to_string());
        }
        for comp in rel.split('/') {
            if comp.is_empty() || comp == "." || comp == ".." {
                return Err(format!(
                    "KIDOCOW3 descriptor arena path contains forbidden component '{comp}'"
                ));
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, String> {
        Self::validate_rel_path(&self.arena_rel)?;
        let rel_bytes = self.arena_rel.as_bytes();
        let mut out = Vec::with_capacity(32 + rel_bytes.len() + 4);
        out.extend_from_slice(&COW3_MAGIC);
        out.extend_from_slice(&COW3_VERSION.to_le_bytes());
        out.push(COW3_KIND_DESC);
        out.push(0);
        out.extend_from_slice(&(rel_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.snap_id.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());
        out.extend_from_slice(rel_bytes);
        let crc = crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        Ok(out)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < 36 || raw.len() > 36 + MAX_DESC_REL_BYTES {
            return Err(format!("invalid KIDOCOW3 descriptor length {}", raw.len()));
        }
        if raw[0..8] != COW3_MAGIC {
            return Err("invalid KIDOCOW3 descriptor magic".to_string());
        }
        let ver = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        if ver != COW3_VERSION {
            return Err(format!("unsupported KIDOCOW3 descriptor version {ver}"));
        }
        if raw[12] != COW3_KIND_DESC {
            return Err(format!("unexpected KIDOCOW3 descriptor kind {}", raw[12]));
        }
        if raw[13] != 0 || raw[24..32].iter().any(|&b| b != 0) {
            return Err("non-zero reserved bytes in KIDOCOW3 descriptor".to_string());
        }
        let rel_len = u16::from_le_bytes(raw[14..16].try_into().unwrap()) as usize;
        if raw.len() != 36 + rel_len {
            return Err("KIDOCOW3 descriptor length mismatch".to_string());
        }
        let expected_crc = u32::from_le_bytes(raw[32 + rel_len..36 + rel_len].try_into().unwrap());
        let actual_crc = crc32c(&raw[..32 + rel_len]);
        if actual_crc != expected_crc {
            return Err("KIDOCOW3 descriptor CRC mismatch".to_string());
        }
        let snap_id = u64::from_le_bytes(raw[16..24].try_into().unwrap());
        let arena_rel = std::str::from_utf8(&raw[32..32 + rel_len])
            .map_err(|_| "non-UTF-8 path in KIDOCOW3 descriptor".to_string())?
            .to_string();
        Self::validate_rel_path(&arena_rel)?;
        Ok(Self { snap_id, arena_rel })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentHeader {
    pub seg_id: u32,
    pub arena_uuid: [u8; 16],
    pub flags: u32,
}

impl SegmentHeader {
    pub fn encode(&self) -> [u8; SEG_HDR_BYTES] {
        let mut raw = [0u8; SEG_HDR_BYTES];
        raw[0..8].copy_from_slice(&SEG_MAGIC);
        raw[8..12].copy_from_slice(&SEG_VERSION.to_le_bytes());
        raw[12..16].copy_from_slice(&self.seg_id.to_le_bytes());
        raw[16..32].copy_from_slice(&self.arena_uuid);
        raw[32..36].copy_from_slice(&self.flags.to_le_bytes());
        let crc = crc32c(&raw[0..36]);
        raw[36..40].copy_from_slice(&crc.to_le_bytes());
        raw
    }

    pub fn decode(raw: &[u8; SEG_HDR_BYTES]) -> Result<Self, CowError> {
        if raw[0..8] != SEG_MAGIC {
            return Err(CowError::InvalidFormat);
        }
        let ver = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        if ver != SEG_VERSION {
            return Err(CowError::InvalidFormat);
        }
        let expected_crc = u32::from_le_bytes(raw[36..40].try_into().unwrap());
        if crc32c(&raw[0..36]) != expected_crc {
            return Err(CowError::InvalidFormat);
        }
        let seg_id = u32::from_le_bytes(raw[12..16].try_into().unwrap());
        if seg_id == 0 || seg_id > MAX_SEG_ID {
            return Err(CowError::InvalidFormat);
        }
        let mut arena_uuid = [0u8; 16];
        arena_uuid.copy_from_slice(&raw[16..32]);
        let flags = u32::from_le_bytes(raw[32..36].try_into().unwrap());
        if (flags & !SEG_FLAG_ENC) != 0 {
            return Err(CowError::InvalidFormat);
        }
        if raw[40..SEG_HDR_BYTES].iter().any(|&b| b != 0) {
            return Err(CowError::InvalidFormat);
        }
        Ok(Self {
            seg_id,
            arena_uuid,
            flags,
        })
    }
}
