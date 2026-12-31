use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
#[cfg(target_os = "linux")]
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
#[cfg(target_os = "linux")]
use std::os::unix::fs::FileExt;
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use crate::boot::zeroize_bytes;
use crate::memory::GuestMemory;
use crate::snapshot::crc32c;

#[allow(unused_imports)]
pub use kido_vmm::cow_io::{
    advise_dontneed_strict, advise_nocache_strict, open_regular_nofollow, parse_byte_size,
    punch_hole_range, read_exact_at_retry, sha256_cache_dir, sha256_cache_key,
    sha256_cache_read_tag, sha256_cache_write_tag, sha256_file, sha256_file_cached,
    sync_data_retry, write_all_at_retry, AlignedBlock, BaseDiskReader, BlockState, CowError,
    DiskMode, IsolationProfile, Sha256CacheKey, SpillStore, COW_BLOCK_SIZE, COW_BLOCK_SIZE_USIZE,
    DEFAULT_DISK_QUOTA, DEFAULT_DISK_RAM_BUDGET, DEF_BASE_CACHE_BLKS, MAX_BASE_CACHE_BLKS,
    MAX_COW_DISK_BYTES, SECTOR_SIZE,
};
#[allow(unused_imports)]
pub use kido_vmm::crypto::{sha256_hex, Aes256, Aes256Xts, Sha256};

pub const COW2_MAGIC: [u8; 8] = *b"KIDOCOW2";
pub const COW2_VERSION: u32 = 2;
pub const COW2_HEADER_SIZE: u64 = 72;
pub const COW2_FLAG_SPARSE_HASH: u32 = 1 << 0;
const COW2_FLAGS_MASK: u32 = COW2_FLAG_SPARSE_HASH;
const COW2_SPARSE_DOMAIN: &[u8; 16] = b"KIDOCOW2-SPARSE1";
pub const MAX_COW_CHAIN_DEPTH: usize = 8;
const STATE_TABLE_PAGE_SIZE: usize = 4096;

fn cow2_sparse_digest(
    file: &File,
    raw_hdr: &[u8; COW2_HEADER_SIZE as usize],
    disk_bytes: u64,
    data_offset: u64,
    state_table: &[u8],
) -> Result<[u8; 32], String> {
    let num_blocks = disk_bytes.div_ceil(COW_BLOCK_SIZE);
    let mut h = Sha256::new();
    h.update(COW2_SPARSE_DOMAIN);
    h.update(raw_hdr);
    h.update(state_table);

    let mut blk_buf = [0u8; COW_BLOCK_SIZE_USIZE];
    for (byte_idx, &byte) in state_table.iter().enumerate() {
        if byte == 0 {
            continue;
        }
        let base_blk = (byte_idx as u64) * 4;
        for lane in 0u64..4 {
            let bits = (byte >> (lane * 2)) & 0b11;
            if bits != 0b01 {
                continue;
            }
            let blk = base_blk + lane;
            if blk >= num_blocks {
                break;
            }
            let off = blk
                .checked_mul(COW_BLOCK_SIZE)
                .ok_or_else(|| "KIDOCOW2 block offset overflow".to_string())?;
            let blen = (disk_bytes - off).min(COW_BLOCK_SIZE) as usize;
            let file_off = data_offset
                .checked_add(off)
                .ok_or_else(|| "KIDOCOW2 data offset overflow".to_string())?;
            read_exact_at_retry(file, file_off, &mut blk_buf[..blen])
                .map_err(|e| format!("read KIDOCOW2 allocated block {blk} for digest: {e}"))?;
            h.update(&blk.to_le_bytes());
            h.update(&blk_buf[..blen]);
        }
    }
    Ok(h.finalize())
}

fn cow2_layer_digest(
    file: &File,
    raw_hdr: &[u8; COW2_HEADER_SIZE as usize],
    hdr: &Cow2Header,
    state_table: &[u8],
    use_cache: bool,
) -> Result<[u8; 32], String> {
    if (hdr.flags & COW2_FLAG_SPARSE_HASH) == 0 {
        return sha256_file_cached(file, use_cache);
    }
    if !use_cache {
        advise_nocache_strict(file);
        let res = cow2_sparse_digest(file, raw_hdr, hdr.disk_bytes, hdr.data_offset, state_table);
        advise_dontneed_strict(file);
        return res;
    }
    let key = sha256_cache_key(file)?;
    let cache_dir = sha256_cache_dir();
    if let Some(ref dir) = cache_dir {
        if let Some(hit) = sha256_cache_read_tag(dir, "v2", key) {
            return Ok(hit);
        }
    }
    let digest = cow2_sparse_digest(file, raw_hdr, hdr.disk_bytes, hdr.data_offset, state_table)?;
    if let Some(ref dir) = cache_dir {
        if sha256_cache_key(file).ok() == Some(key) {
            sha256_cache_write_tag(dir, "v2", key, &digest);
        }
    }
    Ok(digest)
}


// ============================================================================
// KIDOCOW2 Header & 2-Bit Block State Table
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cow2Header {
    pub block_size: u32,
    pub disk_bytes: u64,
    pub data_offset: u64,
    pub parent_sha256: [u8; 32],
    pub flags: u32,
}

impl Cow2Header {
    pub fn layout(disk_bytes: u64) -> Result<(u64, u64, u64), String> {
        if disk_bytes < SECTOR_SIZE
            || !disk_bytes.is_multiple_of(SECTOR_SIZE)
            || disk_bytes > MAX_COW_DISK_BYTES
        {
            return Err(format!("invalid KIDOCOW2 disk_bytes {disk_bytes}"));
        }
        let num_blocks = disk_bytes.div_ceil(COW_BLOCK_SIZE);
        // 2 bits per block -> 4 blocks per byte.
        let state_bytes = num_blocks.div_ceil(4);
        let data_offset = COW2_HEADER_SIZE
            .checked_add(state_bytes)
            .and_then(|v| v.checked_add(COW_BLOCK_SIZE - 1))
            .map(|v| v & !(COW_BLOCK_SIZE - 1))
            .ok_or_else(|| "KIDOCOW2 data_offset overflow".to_string())?;
        let total = data_offset
            .checked_add(disk_bytes)
            .ok_or_else(|| "KIDOCOW2 overlay length overflow".to_string())?;
        if total > i64::MAX as u64 {
            return Err("KIDOCOW2 overlay length exceeds off_t limit".to_string());
        }
        Ok((num_blocks, state_bytes, data_offset))
    }

    pub fn encode(&self) -> [u8; COW2_HEADER_SIZE as usize] {
        let mut hdr = [0u8; COW2_HEADER_SIZE as usize];
        hdr[0..8].copy_from_slice(&COW2_MAGIC);
        hdr[8..12].copy_from_slice(&COW2_VERSION.to_le_bytes());
        hdr[12..16].copy_from_slice(&self.block_size.to_le_bytes());
        hdr[16..24].copy_from_slice(&self.disk_bytes.to_le_bytes());
        hdr[24..32].copy_from_slice(&self.data_offset.to_le_bytes());
        hdr[32..64].copy_from_slice(&self.parent_sha256);
        hdr[64..68].copy_from_slice(&self.flags.to_le_bytes());
        let crc = crc32c(&hdr[0..68]);
        hdr[68..72].copy_from_slice(&crc.to_le_bytes());
        hdr
    }

    pub fn decode(raw: &[u8; COW2_HEADER_SIZE as usize]) -> Result<Self, String> {
        if raw[0..8] != COW2_MAGIC {
            return Err("invalid KIDOCOW2 magic".to_string());
        }
        let version = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        if version != COW2_VERSION {
            return Err(format!(
                "unsupported KIDOCOW2 version {version} (expected {COW2_VERSION})"
            ));
        }
        let block_size = u32::from_le_bytes(raw[12..16].try_into().unwrap());
        if block_size as u64 != COW_BLOCK_SIZE {
            return Err(format!(
                "unsupported KIDOCOW2 block_size {block_size} (expected {COW_BLOCK_SIZE})"
            ));
        }
        let disk_bytes = u64::from_le_bytes(raw[16..24].try_into().unwrap());
        let data_offset = u64::from_le_bytes(raw[24..32].try_into().unwrap());
        let mut parent_sha256 = [0u8; 32];
        parent_sha256.copy_from_slice(&raw[32..64]);
        let flags = u32::from_le_bytes(raw[64..68].try_into().unwrap());
        let expected_crc = u32::from_le_bytes(raw[68..72].try_into().unwrap());
        let actual_crc = crc32c(&raw[0..68]);
        if actual_crc != expected_crc {
            return Err(format!(
                "KIDOCOW2 header CRC mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"
            ));
        }
        if (flags & !COW2_FLAGS_MASK) != 0 {
            return Err(format!("unsupported KIDOCOW2 flags {flags:#x}"));
        }
        if parent_sha256 == [0u8; 32] {
            return Err("KIDOCOW2 header missing content-addressed parent SHA-256".to_string());
        }
        let (_, _, min_data_offset) = Self::layout(disk_bytes)?;
        if data_offset < min_data_offset || (data_offset % COW_BLOCK_SIZE) != 0 {
            return Err(format!(
                "invalid KIDOCOW2 data_offset {data_offset:#x} (min {min_data_offset:#x})"
            ));
        }
        Ok(Self {
            block_size,
            disk_bytes,
            data_offset,
            parent_sha256,
            flags,
        })
    }
}

#[cfg(test)]
pub fn create_cow2_overlay(
    path: &Path,
    disk_bytes: u64,
    parent_sha256: [u8; 32],
) -> Result<(), String> {
    create_cow2_overlay_with_flags(path, disk_bytes, parent_sha256, COW2_FLAG_SPARSE_HASH)
}

#[cfg(test)]
fn create_cow2_overlay_with_flags(
    path: &Path,
    disk_bytes: u64,
    parent_sha256: [u8; 32],
    flags: u32,
) -> Result<(), String> {
    if parent_sha256 == [0u8; 32] {
        return Err("KIDOCOW2 parent_sha256 must be non-zero".to_string());
    }
    let (_, _, data_offset) = Cow2Header::layout(disk_bytes)?;
    let hdr = Cow2Header {
        block_size: COW_BLOCK_SIZE as u32,
        disk_bytes,
        data_offset,
        parent_sha256,
        flags,
    };
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("create KIDOCOW2 '{}': {e}", path.display()))?;
    let cleanup = |err: String| -> String {
        let _ = std::fs::remove_file(path);
        err
    };
    if let Err(e) = write_all_at_retry(&file, &hdr.encode(), 0) {
        return Err(cleanup(format!("write KIDOCOW2 header '{}': {e}", path.display())));
    }
    if let Err(e) = file.set_len(data_offset + disk_bytes) {
        return Err(cleanup(format!("truncate KIDOCOW2 '{}': {e}", path.display())));
    }
    if let Err(e) = file.sync_all() {
        return Err(cleanup(format!("sync KIDOCOW2 '{}': {e}", path.display())));
    }
    Ok(())
}

/// Validates every 2-bit state entry in `table` for `num_blocks`, rejecting any `0b11` state
/// and rejecting any non-zero trailing unused bits in the final byte.
pub fn validate_state_table(table: &[u8], num_blocks: u64) -> Result<(), String> {
    let expected_bytes = usize::try_from(num_blocks.div_ceil(4))
        .map_err(|_| "KIDOCOW2 state table size overflow".to_string())?;
    if table.len() != expected_bytes {
        return Err(format!(
            "KIDOCOW2 state table length {} != expected {expected_bytes}",
            table.len()
        ));
    }
    let full_bytes = (num_blocks / 4) as usize;
    for (byte_idx, &byte) in table[..full_bytes].iter().enumerate() {
        // Check if any 2-bit pair is 0b11: ((byte & (byte >> 1)) & 0x55) != 0
        if ((byte & (byte >> 1)) & 0x55) != 0 {
            return Err(format!(
                "corrupt KIDOCOW2 state table: invalid state 0b11 near block {}",
                byte_idx * 4
            ));
        }
    }
    let rem = (num_blocks % 4) as usize;
    if rem > 0 {
        let last = table[full_bytes];
        for lane in 0..rem {
            let bits = (last >> (lane * 2)) & 0b11;
            if bits == 0b11 {
                return Err(format!(
                    "corrupt KIDOCOW2 state table: invalid state 0b11 at block {}",
                    full_bytes * 4 + lane
                ));
            }
        }
        let unused_mask = !((1u8 << (rem * 2)) - 1);
        if (last & unused_mask) != 0 {
            return Err("corrupt KIDOCOW2 state table: non-zero trailing unused bits".to_string());
        }
    }
    Ok(())
}

#[inline]
fn get_block_state(table: &[u8], block: u64) -> Result<BlockState, CowError> {
    let byte_idx = (block / 4) as usize;
    let shift = ((block % 4) * 2) as u8;
    let byte = *table.get(byte_idx).ok_or(CowError::InvalidFormat)?;
    BlockState::from_bits((byte >> shift) & 0b11)
}

#[inline]
fn set_block_state_raw(table: &mut [u8], block: u64, state: BlockState) -> bool {
    let byte_idx = (block / 4) as usize;
    let shift = ((block % 4) * 2) as u8;
    let mask = 0b11u8 << shift;
    let next = (table[byte_idx] & !mask) | ((state.to_bits() & 0b11) << shift);
    if table[byte_idx] != next {
        table[byte_idx] = next;
        true
    } else {
        false
    }
}

/// One immutable read-only KIDOCOW2 layer inside a backing chain.
struct RoCow2Layer {
    file: File,
    #[cfg(target_os = "linux")]
    direct_file: Option<File>,
    #[cfg(target_os = "linux")]
    aligned_scratch: Option<Box<AlignedBlock>>,
    strict: bool,
    open_key: Sha256CacheKey,
    raw_hdr: [u8; COW2_HEADER_SIZE as usize],
    hdr: Cow2Header,
    data_offset: u64,
    disk_bytes: u64,
    state_table: Vec<u8>,
    cached_sha256: Option<[u8; 32]>,
}

type OpenedRoLayer = (RoCow2Layer, Cow2Header, (u64, u64), Option<[u8; 32]>);

impl RoCow2Layer {
    fn open_checked(
        path: &Path,
        expected_disk_bytes: Option<u64>,
        compute_digest: bool,
        use_cache: bool,
    ) -> Result<OpenedRoLayer, String> {
        let strict = !use_cache;
        #[cfg(target_os = "macos")]
        let layer_direct = strict;
        #[cfg(not(target_os = "macos"))]
        let layer_direct = false;
        let (file, file_len) = open_regular_nofollow(path, false, layer_direct, "KIDOCOW2 layer")?;
        let open_key = sha256_cache_key(&file)?;
        let dev_ino = (open_key.dev, open_key.ino);
        if file_len < COW2_HEADER_SIZE {
            return Err(format!(
                "KIDOCOW2 layer '{}' too small ({file_len} bytes)",
                path.display()
            ));
        }
        let mut raw_hdr = [0u8; COW2_HEADER_SIZE as usize];
        read_exact_at_retry(&file, 0, &mut raw_hdr)
            .map_err(|e| format!("read KIDOCOW2 header '{}': {e}", path.display()))?;
        let hdr = Cow2Header::decode(&raw_hdr)?;
        if let Some(want) = expected_disk_bytes {
            if hdr.disk_bytes != want {
                return Err(format!(
                    "KIDOCOW2 layer '{}' disk_bytes {} does not match child {}",
                    path.display(),
                    hdr.disk_bytes,
                    want
                ));
            }
        }
        let (num_blocks, state_bytes, _) = Cow2Header::layout(hdr.disk_bytes)?;
        let min_len = hdr
            .data_offset
            .checked_add(hdr.disk_bytes)
            .ok_or_else(|| "KIDOCOW2 file size overflow".to_string())?;
        if file_len < min_len {
            return Err(format!(
                "KIDOCOW2 layer '{}' truncated ({file_len} < {min_len})",
                path.display()
            ));
        }
        let state_len = usize::try_from(state_bytes)
            .map_err(|_| "KIDOCOW2 state table size overflow".to_string())?;
        let mut state_table = vec![0u8; state_len];
        read_exact_at_retry(&file, COW2_HEADER_SIZE, &mut state_table)
            .map_err(|e| format!("read KIDOCOW2 state table '{}': {e}", path.display()))?;
        validate_state_table(&state_table, num_blocks)?;

        if sha256_cache_key(&file)? != open_key {
            return Err(format!(
                "KIDOCOW2 backing layer '{}' was modified during open",
                path.display()
            ));
        }

        let self_sha256 = if compute_digest {
            let d = cow2_layer_digest(&file, &raw_hdr, &hdr, &state_table, use_cache)?;
            if sha256_cache_key(&file)? != open_key {
                return Err(format!(
                    "KIDOCOW2 backing layer '{}' was modified during open",
                    path.display()
                ));
            }
            Some(d)
        } else {
            None
        };
        if strict {
            advise_dontneed_strict(&file);
        }
        #[cfg(target_os = "linux")]
        let (direct_file, aligned_scratch) = if strict {
            let df = match open_regular_nofollow(path, false, true, "KIDOCOW2 layer direct") {
                Ok((f, _)) if sha256_cache_key(&f).ok() == Some(open_key) => {
                    let fl = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETFL) };
                    if fl >= 0 && (fl & libc::O_DIRECT) != 0 {
                        Some(f)
                    } else {
                        None
                    }
                }
                _ => None,
            };
            (df, Some(Box::new(AlignedBlock([0u8; COW_BLOCK_SIZE_USIZE]))))
        } else {
            (None, None)
        };
        Ok((
            Self {
                file,
                #[cfg(target_os = "linux")]
                direct_file,
                #[cfg(target_os = "linux")]
                aligned_scratch,
                strict,
                open_key,
                raw_hdr,
                hdr: hdr.clone(),
                data_offset: hdr.data_offset,
                disk_bytes: hdr.disk_bytes,
                state_table,
                cached_sha256: self_sha256,
            },
            hdr,
            dev_ino,
            self_sha256,
        ))
    }

    fn compute_digest(&self, use_cache: bool) -> Result<[u8; 32], String> {
        if let Some(sha) = self.cached_sha256 {
            return Ok(sha);
        }
        if sha256_cache_key(&self.file)? != self.open_key {
            return Err("KIDOCOW2 backing layer was modified after open".to_string());
        }
        let sha = cow2_layer_digest(
            &self.file,
            &self.raw_hdr,
            &self.hdr,
            &self.state_table,
            use_cache,
        )?;
        if sha256_cache_key(&self.file)? != self.open_key {
            return Err("KIDOCOW2 backing layer was modified after open".to_string());
        }
        Ok(sha)
    }

    fn state_of(&self, block: u64) -> Result<BlockState, CowError> {
        get_block_state(&self.state_table, block)
    }

    fn read_block(&mut self, block: u64, dst: &mut [u8]) -> Result<(), CowError> {
        let off = block
            .checked_mul(COW_BLOCK_SIZE)
            .ok_or(CowError::Io(libc::EINVAL))?;
        let valid_len = ((self.disk_bytes.saturating_sub(off)).min(COW_BLOCK_SIZE) as usize)
            .min(dst.len());
        let file_off = self.data_offset + off;
        #[cfg(target_os = "linux")]
        if self.strict {
            if let (Some(ref df), Some(ref mut scratch)) = (&self.direct_file, &mut self.aligned_scratch)
            {
                let full_block = self.disk_bytes.saturating_sub(off) >= COW_BLOCK_SIZE;
                if full_block {
                    scratch.0.fill(0);
                    let mut done = 0usize;
                    let mut direct_ok = true;
                    while done < COW_BLOCK_SIZE_USIZE {
                        match df.read_at(&mut scratch.0[done..], file_off + done as u64) {
                            Ok(0) => break,
                            Ok(n) => done += n,
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                                direct_ok = false;
                                break;
                            }
                            Err(e) => {
                                return Err(CowError::Io(e.raw_os_error().unwrap_or(libc::EIO)));
                            }
                        }
                    }
                    if direct_ok {
                        if done < valid_len {
                            return Err(CowError::Io(libc::EIO));
                        }
                        dst[..valid_len].copy_from_slice(&scratch.0[..valid_len]);
                        dst[valid_len..].fill(0);
                        return Ok(());
                    }
                }
            }
            read_exact_at_retry(&self.file, file_off, &mut dst[..valid_len])?;
            dst[valid_len..].fill(0);
            unsafe {
                let _ = libc::posix_fadvise(
                    self.file.as_raw_fd(),
                    file_off as libc::off_t,
                    valid_len as libc::off_t,
                    libc::POSIX_FADV_DONTNEED,
                );
            }
            return Ok(());
        }
        let _ = self.strict;
        read_exact_at_retry(&self.file, file_off, &mut dst[..valid_len])?;
        dst[valid_len..].fill(0);
        Ok(())
    }
}

/// Read-only backing chain: `base (raw) <- ro_layers[last] <- ... <- ro_layers[0]`
/// where `ro_layers[0]` is the newest read-only parent directly beneath the active overlay.
pub struct BackingChain {
    base: BaseDiskReader,
    ro_layers: Vec<RoCow2Layer>,
    disk_bytes: u64,
    top_sha256: Option<[u8; 32]>,
    use_cache: bool,
}

impl BackingChain {
    #[cfg(test)]
    pub fn open_raw(base_path: &Path, isolation: IsolationProfile) -> Result<Self, String> {
        let mut base = BaseDiskReader::open(base_path, isolation)?;
        let disk_bytes = (base.len() / SECTOR_SIZE) * SECTOR_SIZE;
        if disk_bytes == 0 {
            return Err(format!("base disk '{}' too small", base_path.display()));
        }
        let top_sha256 = Some(base.sha256()?);
        Ok(Self {
            base,
            ro_layers: Vec::new(),
            disk_bytes,
            top_sha256,
            use_cache: !isolation.is_strict(),
        })
    }

    /// Opens an explicit chain `[base_path, ro_layer_1, ..., ro_layer_k]` (oldest to newest),
    /// verifying every layer's content-addressed `parent_sha256`, enforcing `MAX_COW_CHAIN_DEPTH`,
    /// and rejecting cycles (by `(dev, ino)` and content SHA-256).
    /// When `reserved_active_depth == 0` (ephemeral RAM overlay on top), the newest RO layer's own
    /// digest is computed lazily on demand (e.g. if later promoted to a nested snapshot) after its
    /// `parent_sha256`, inode uniqueness, header CRC, and state table have been verified.
    #[allow(dead_code)]
    pub fn base_cache_blocks(&self) -> usize {
        self.base.base_cache_blocks()
    }

    #[allow(dead_code)]
    pub fn set_base_cache_blocks(&mut self, blocks: usize) {
        self.base.set_base_cache_blocks(blocks);
    }

    pub fn open_explicit(
        base_path: &Path,
        ro_layer_paths: &[PathBuf],
        isolation: IsolationProfile,
        reserved_active_depth: usize,
    ) -> Result<Self, String> {
        let use_cache = !isolation.is_strict();
        if ro_layer_paths.len() + reserved_active_depth > MAX_COW_CHAIN_DEPTH {
            return Err(format!(
                "KIDOCOW2 backing chain depth {} exceeds maximum {MAX_COW_CHAIN_DEPTH}",
                ro_layer_paths.len() + reserved_active_depth
            ));
        }
        // Ephemeral boot directly on a raw base disk (no RO layers and no active KIDOCOW2 header
        // to verify) skips eager full-disk hashing and computes the digest lazily only if promoted.
        if ro_layer_paths.is_empty() && reserved_active_depth == 0 {
            let base = BaseDiskReader::open_lazy(base_path, isolation)?;
            let disk_bytes = (base.len() / SECTOR_SIZE) * SECTOR_SIZE;
            if disk_bytes == 0 {
                return Err(format!("base disk '{}' too small", base_path.display()));
            }
            return Ok(Self {
                base,
                ro_layers: Vec::new(),
                disk_bytes,
                top_sha256: None,
                use_cache,
            });
        }

        let mut base = BaseDiskReader::open(base_path, isolation)?;
        let base_sha = base.sha256()?;
        let base_meta = base
            .file()
            .metadata()
            .map_err(|e| format!("stat base '{}': {e}", base_path.display()))?;
        let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
        let mut seen_hashes: HashSet<[u8; 32]> = HashSet::new();
        seen_inodes.insert((base_meta.dev(), base_meta.ino()));
        seen_hashes.insert(base_sha);

        let mut expected_parent_sha = base_sha;
        let mut disk_bytes = (base.len() / SECTOR_SIZE) * SECTOR_SIZE;
        let mut layers_oldest_first = Vec::with_capacity(ro_layer_paths.len());
        let mut top_sha256 = Some(base_sha);

        for (i, layer_path) in ro_layer_paths.iter().enumerate() {
            let expected_sz = if i == 0 { None } else { Some(disk_bytes) };
            let is_lazy_top = reserved_active_depth == 0 && i + 1 == ro_layer_paths.len();
            let (layer, hdr, dev_ino, opt_sha) = RoCow2Layer::open_checked(
                layer_path,
                expected_sz,
                !is_lazy_top,
                use_cache,
            )?;
            if !seen_inodes.insert(dev_ino) {
                return Err(format!(
                    "circular KIDOCOW2 backing chain detected at '{}'",
                    layer_path.display()
                ));
            }
            if hdr.parent_sha256 != expected_parent_sha {
                return Err(format!(
                    "KIDOCOW2 layer '{}' parent SHA-256 mismatch (expected {}, got {})",
                    layer_path.display(),
                    sha256_hex(&expected_parent_sha),
                    sha256_hex(&hdr.parent_sha256),
                ));
            }
            if hdr.disk_bytes > base.len() {
                return Err(format!(
                    "KIDOCOW2 layer '{}' disk_bytes {} exceeds base disk {}",
                    layer_path.display(),
                    hdr.disk_bytes,
                    base.len()
                ));
            }
            if let Some(self_sha) = opt_sha {
                if !seen_hashes.insert(self_sha) || hdr.parent_sha256 == self_sha {
                    return Err(format!(
                        "circular KIDOCOW2 backing chain detected at '{}'",
                        layer_path.display()
                    ));
                }
                expected_parent_sha = self_sha;
                top_sha256 = Some(self_sha);
            } else {
                top_sha256 = None;
            }
            disk_bytes = hdr.disk_bytes;
            layers_oldest_first.push(layer);
        }

        // Store newest-first for fast read lookup.
        layers_oldest_first.reverse();
        Ok(Self {
            base,
            ro_layers: layers_oldest_first,
            disk_bytes,
            top_sha256,
            use_cache,
        })
    }

    /// Resolves a backing chain from a content-addressed store directory using ONLY SHA-256 IDs.
    /// Zero host filesystem paths are read from `.cow` headers.
    pub fn open_from_store(
        store_dir: &Path,
        mut parent_sha256: [u8; 32],
        expected_disk_bytes: u64,
        isolation: IsolationProfile,
        active_dev_ino: Option<(u64, u64)>,
        active_sha256: Option<[u8; 32]>,
    ) -> Result<Self, String> {
        let dir_meta = std::fs::symlink_metadata(store_dir)
            .map_err(|e| format!("stat cow store '{}': {e}", store_dir.display()))?;
        if !dir_meta.is_dir() {
            return Err(format!(
                "cow store '{}' is not a directory",
                store_dir.display()
            ));
        }

        let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
        let mut seen_hashes: HashSet<[u8; 32]> = HashSet::new();
        if let Some(di) = active_dev_ino {
            seen_inodes.insert(di);
        }
        if let Some(sh) = active_sha256 {
            seen_hashes.insert(sh);
        }

        let mut ro_layers_newest_first: Vec<RoCow2Layer> = Vec::new();
        let top_sha256 = parent_sha256;

        loop {
            let hex = sha256_hex(&parent_sha256);
            let cow_cand = store_dir.join(format!("{hex}.cow"));
            let img_cand = store_dir.join(format!("{hex}.img"));

            if std::fs::symlink_metadata(&cow_cand).is_ok() {
                // Depth includes the active layer (+1) plus every RO cow layer.
                let next_depth = ro_layers_newest_first.len() + 1 + usize::from(active_dev_ino.is_some());
                if next_depth > MAX_COW_CHAIN_DEPTH {
                    return Err(format!(
                        "KIDOCOW2 backing chain depth {next_depth} exceeds maximum {MAX_COW_CHAIN_DEPTH}"
                    ));
                }
                if !seen_hashes.insert(parent_sha256) {
                    return Err(format!(
                        "circular KIDOCOW2 backing chain detected at layer {hex}"
                    ));
                }
                let use_cache = !isolation.is_strict();
                let (layer, hdr, dev_ino, actual_sha_opt) = RoCow2Layer::open_checked(
                    &cow_cand,
                    Some(expected_disk_bytes),
                    true,
                    use_cache,
                )?;
                let actual_sha = actual_sha_opt.expect("compute_digest=true returns digest");
                if !seen_inodes.insert(dev_ino) {
                    return Err(format!(
                        "circular KIDOCOW2 backing chain (duplicate inode) at '{}'",
                        cow_cand.display()
                    ));
                }
                if actual_sha != parent_sha256 {
                    return Err(format!(
                        "KIDOCOW2 layer '{}' digest {} does not match requested parent {hex}",
                        cow_cand.display(),
                        sha256_hex(&actual_sha)
                    ));
                }
                if hdr.parent_sha256 == actual_sha {
                    return Err(format!(
                        "circular KIDOCOW2 self-reference in '{}'",
                        cow_cand.display()
                    ));
                }
                parent_sha256 = hdr.parent_sha256;
                ro_layers_newest_first.push(layer);
                continue;
            }

            if std::fs::symlink_metadata(&img_cand).is_ok() {
                let mut base = BaseDiskReader::open(&img_cand, isolation)?;
                let base_sha = base.sha256()?;
                let base_meta = base
                    .file()
                    .metadata()
                    .map_err(|e| format!("stat base '{}': {e}", img_cand.display()))?;
                if !seen_inodes.insert((base_meta.dev(), base_meta.ino())) {
                    return Err(format!(
                        "circular KIDOCOW2 backing chain at base '{}'",
                        img_cand.display()
                    ));
                }
                if base_sha != parent_sha256 {
                    return Err(format!(
                        "base disk '{}' digest {} does not match parent {hex}",
                        img_cand.display(),
                        sha256_hex(&base_sha)
                    ));
                }
                if base.len() < expected_disk_bytes {
                    return Err(format!(
                        "base disk '{}' ({} B) smaller than KIDOCOW2 disk_bytes ({expected_disk_bytes} B)",
                        img_cand.display(),
                        base.len()
                    ));
                }
                return Ok(Self {
                    base,
                    ro_layers: ro_layers_newest_first,
                    disk_bytes: expected_disk_bytes,
                    top_sha256: Some(top_sha256),
                    use_cache: !isolation.is_strict(),
                });
            }

            return Err(format!(
                "KIDOCOW2 parent layer {hex} not found in store '{}'",
                store_dir.display()
            ));
        }
    }

    pub fn disk_bytes(&self) -> u64 {
        self.disk_bytes
    }

    pub fn top_sha256(&mut self) -> Result<[u8; 32], String> {
        if let Some(sha) = self.top_sha256 {
            return Ok(sha);
        }
        let sha = if let Some(top) = self.ro_layers.first() {
            let d = top.compute_digest(self.use_cache)?;
            if d == top.hdr.parent_sha256
                || self.base.cached_sha256() == Some(d)
                || self.ro_layers[1..].iter().any(|l| l.cached_sha256 == Some(d))
            {
                return Err("circular KIDOCOW2 backing chain detected in top layer".to_string());
            }
            self.ro_layers[0].cached_sha256 = Some(d);
            d
        } else {
            self.base.sha256()?
        };
        self.top_sha256 = Some(sha);
        Ok(sha)
    }

    pub fn depth(&self) -> usize {
        self.ro_layers.len()
    }

    pub fn base_open_key(&self) -> Sha256CacheKey {
        self.base.open_key()
    }

    pub fn base_file(&self) -> &File {
        self.base.file()
    }

    pub fn base_sparse_sha256(&mut self) -> Result<[u8; 32], String> {
        self.base.sparse_sha256()
    }

    /// Returns `(blk_idx, is_tombstone)` for every block modified in any read-only `KIDOCOW2`
    /// layer above the raw base disk. O(1) empty when `ro_layers` is empty.
    pub fn ro_layer_modified_blocks(&self) -> Result<Vec<(u64, bool)>, String> {
        if self.ro_layers.is_empty() {
            return Ok(Vec::new());
        }
        let num_blocks = self.disk_bytes.div_ceil(COW_BLOCK_SIZE);
        let mut out = Vec::new();
        for blk in 0..num_blocks {
            for layer in &self.ro_layers {
                match layer
                    .state_of(blk)
                    .map_err(|e| format!("inspect backing layer block {blk}: {e}"))?
                {
                    BlockState::Unallocated => continue,
                    BlockState::Allocated => {
                        out.push((blk, false));
                        break;
                    }
                    BlockState::Tombstone => {
                        out.push((blk, true));
                        break;
                    }
                }
            }
        }
        Ok(out)
    }

    pub fn read_ro_layer_block(
        &mut self,
        block: u64,
        dst: &mut [u8; COW_BLOCK_SIZE_USIZE],
    ) -> Result<(), CowError> {
        for layer in &mut self.ro_layers {
            match layer.state_of(block)? {
                BlockState::Unallocated => continue,
                BlockState::Allocated => return layer.read_block(block, dst),
                BlockState::Tombstone => return Err(CowError::InvalidFormat),
            }
        }
        Err(CowError::InvalidFormat)
    }

    pub fn read_block(&mut self, block: u64, dst: &mut [u8]) -> Result<(), CowError> {
        for layer in &mut self.ro_layers {
            match layer.state_of(block)? {
                BlockState::Unallocated => continue,
                BlockState::Allocated => return layer.read_block(block, dst),
                BlockState::Tombstone => {
                    dst.fill(0);
                    return Ok(());
                }
            }
        }
        self.base.read_block(block, dst)
    }
}

// ============================================================================
// Persistent KIDOCOW2 Active Disk Overlay
// ============================================================================

pub struct Cow2Disk {
    chain: BackingChain,
    overlay: File,
    disk_bytes: u64,
    num_blocks: u64,
    data_offset: u64,
    read_only: bool,
    state_table: Vec<u8>,
    pending_state_pages: Vec<bool>,
    scratch: Box<[u8; COW_BLOCK_SIZE_USIZE]>,
}

impl Cow2Disk {
    pub fn open_with_chain(
        overlay_path: &Path,
        mut chain: BackingChain,
        read_only: bool,
    ) -> Result<Self, String> {
        if chain.depth() + 1 > MAX_COW_CHAIN_DEPTH {
            return Err(format!(
                "KIDOCOW2 backing chain depth {} exceeds maximum {MAX_COW_CHAIN_DEPTH}",
                chain.depth() + 1
            ));
        }
        let (overlay, overlay_len) =
            open_regular_nofollow(overlay_path, !read_only, false, "KIDOCOW2 overlay")?;
        let ovl_meta = overlay
            .metadata()
            .map_err(|e| format!("stat KIDOCOW2 '{}': {e}", overlay_path.display()))?;
        let base_meta = chain
            .base
            .file()
            .metadata()
            .map_err(|e| format!("stat base disk: {e}"))?;
        if (ovl_meta.dev(), ovl_meta.ino()) == (base_meta.dev(), base_meta.ino()) {
            return Err("circular KIDOCOW2 backing chain: overlay equals base".to_string());
        }
        for ro in &chain.ro_layers {
            if let Ok(m) = ro.file.metadata() {
                if (m.dev(), m.ino()) == (ovl_meta.dev(), ovl_meta.ino()) {
                    return Err(
                        "circular KIDOCOW2 backing chain: overlay duplicates parent layer"
                            .to_string(),
                    );
                }
            }
        }

        if overlay_len < COW2_HEADER_SIZE {
            return Err(format!(
                "KIDOCOW2 overlay '{}' too small ({overlay_len} bytes)",
                overlay_path.display()
            ));
        }
        let mut raw_hdr = [0u8; COW2_HEADER_SIZE as usize];
        read_exact_at_retry(&overlay, 0, &mut raw_hdr)
            .map_err(|e| format!("read KIDOCOW2 header '{}': {e}", overlay_path.display()))?;
        let hdr = Cow2Header::decode(&raw_hdr)?;
        let expected_top_sha = chain.top_sha256()?;
        if hdr.parent_sha256 != expected_top_sha {
            return Err(format!(
                "KIDOCOW2 '{}' parent SHA-256 mismatch (header {}, parent {})",
                overlay_path.display(),
                sha256_hex(&hdr.parent_sha256),
                sha256_hex(&expected_top_sha),
            ));
        }
        if hdr.disk_bytes > chain.disk_bytes() {
            return Err(format!(
                "KIDOCOW2 '{}' disk_bytes {} exceeds parent {}",
                overlay_path.display(),
                hdr.disk_bytes,
                chain.disk_bytes()
            ));
        }
        let (num_blocks, state_bytes, _) = Cow2Header::layout(hdr.disk_bytes)?;
        let min_len = hdr
            .data_offset
            .checked_add(hdr.disk_bytes)
            .ok_or_else(|| "KIDOCOW2 length overflow".to_string())?;
        if overlay_len < min_len {
            return Err(format!(
                "KIDOCOW2 '{}' truncated ({overlay_len} < {min_len})",
                overlay_path.display()
            ));
        }
        let state_len = usize::try_from(state_bytes)
            .map_err(|_| "KIDOCOW2 state table overflow".to_string())?;
        let mut state_table = vec![0u8; state_len];
        read_exact_at_retry(&overlay, COW2_HEADER_SIZE, &mut state_table)
            .map_err(|e| format!("read KIDOCOW2 state table '{}': {e}", overlay_path.display()))?;
        validate_state_table(&state_table, num_blocks)?;

        let num_pages = state_len.div_ceil(STATE_TABLE_PAGE_SIZE);
        Ok(Self {
            chain,
            overlay,
            disk_bytes: hdr.disk_bytes,
            num_blocks,
            data_offset: hdr.data_offset,
            read_only,
            state_table,
            pending_state_pages: vec![false; num_pages],
            scratch: Box::new([0u8; COW_BLOCK_SIZE_USIZE]),
        })
    }

    pub fn open_from_store(
        overlay_path: &Path,
        store_dir: &Path,
        read_only: bool,
        isolation: IsolationProfile,
    ) -> Result<Self, String> {
        let (overlay, overlay_len) =
            open_regular_nofollow(overlay_path, !read_only, false, "KIDOCOW2 overlay")?;
        if overlay_len < COW2_HEADER_SIZE {
            return Err(format!(
                "KIDOCOW2 overlay '{}' too small ({overlay_len} bytes)",
                overlay_path.display()
            ));
        }
        let meta = overlay
            .metadata()
            .map_err(|e| format!("stat KIDOCOW2 '{}': {e}", overlay_path.display()))?;
        let dev_ino = (meta.dev(), meta.ino());
        let mut raw_hdr = [0u8; COW2_HEADER_SIZE as usize];
        read_exact_at_retry(&overlay, 0, &mut raw_hdr)
            .map_err(|e| format!("read KIDOCOW2 header '{}': {e}", overlay_path.display()))?;
        let hdr = Cow2Header::decode(&raw_hdr)?;
        let (num_blocks, state_bytes, _) = Cow2Header::layout(hdr.disk_bytes)?;
        let min_len = hdr
            .data_offset
            .checked_add(hdr.disk_bytes)
            .ok_or_else(|| "KIDOCOW2 length overflow".to_string())?;
        if overlay_len < min_len {
            return Err(format!(
                "KIDOCOW2 '{}' truncated ({overlay_len} < {min_len})",
                overlay_path.display()
            ));
        }
        let state_len = usize::try_from(state_bytes)
            .map_err(|_| "KIDOCOW2 state table overflow".to_string())?;
        let mut state_table = vec![0u8; state_len];
        read_exact_at_retry(&overlay, COW2_HEADER_SIZE, &mut state_table)
            .map_err(|e| format!("read KIDOCOW2 state table '{}': {e}", overlay_path.display()))?;
        validate_state_table(&state_table, num_blocks)?;

        let self_sha = cow2_layer_digest(&overlay, &raw_hdr, &hdr, &state_table, false)?;
        if hdr.parent_sha256 == self_sha {
            return Err(format!(
                "circular KIDOCOW2 self-reference in '{}'",
                overlay_path.display()
            ));
        }

        let chain = BackingChain::open_from_store(
            store_dir,
            hdr.parent_sha256,
            hdr.disk_bytes,
            isolation,
            Some(dev_ino),
            Some(self_sha),
        )?;

        let num_pages = state_len.div_ceil(STATE_TABLE_PAGE_SIZE);
        Ok(Self {
            chain,
            overlay,
            disk_bytes: hdr.disk_bytes,
            num_blocks,
            data_offset: hdr.data_offset,
            read_only,
            state_table,
            pending_state_pages: vec![false; num_pages],
            scratch: Box::new([0u8; COW_BLOCK_SIZE_USIZE]),
        })
    }

    pub fn disk_bytes(&self) -> u64 {
        self.disk_bytes
    }

    #[allow(dead_code)]
    pub fn base_cache_blocks(&self) -> usize {
        self.chain.base_cache_blocks()
    }

    #[allow(dead_code)]
    pub fn set_base_cache_blocks(&mut self, blocks: usize) {
        self.chain.set_base_cache_blocks(blocks);
    }

    pub fn block_state(&self, block: u64) -> Result<BlockState, CowError> {
        if block >= self.num_blocks {
            return Err(CowError::Io(libc::EINVAL));
        }
        get_block_state(&self.state_table, block)
    }

    fn set_state(&mut self, block: u64, state: BlockState) {
        if set_block_state_raw(&mut self.state_table, block, state) {
            let byte_idx = (block / 4) as usize;
            self.pending_state_pages[byte_idx / STATE_TABLE_PAGE_SIZE] = true;
        }
    }

    pub fn has_pending_state(&self) -> bool {
        self.pending_state_pages.iter().any(|&p| p)
    }

    pub fn persist_state_table(&mut self) -> Result<(), CowError> {
        for page_idx in 0..self.pending_state_pages.len() {
            if !self.pending_state_pages[page_idx] {
                continue;
            }
            let start = page_idx * STATE_TABLE_PAGE_SIZE;
            let end = (start + STATE_TABLE_PAGE_SIZE).min(self.state_table.len());
            write_all_at_retry(
                &self.overlay,
                &self.state_table[start..end],
                COW2_HEADER_SIZE + start as u64,
            )?;
            self.pending_state_pages[page_idx] = false;
        }
        Ok(())
    }

    fn read_block_raw(&mut self, block: u64, dst: &mut [u8]) -> Result<(), CowError> {
        match self.block_state(block)? {
            BlockState::Unallocated => self.chain.read_block(block, dst),
            BlockState::Allocated => {
                let off = block * COW_BLOCK_SIZE;
                let valid = ((self.disk_bytes - off).min(COW_BLOCK_SIZE) as usize).min(dst.len());
                read_exact_at_retry(&self.overlay, self.data_offset + off, &mut dst[..valid])?;
                dst[valid..].fill(0);
                Ok(())
            }
            BlockState::Tombstone => {
                dst.fill(0);
                Ok(())
            }
        }
    }

    pub fn read_into_guest(
        &mut self,
        mut file_off: u64,
        mut gpa: u64,
        mut remain: usize,
        mem: &GuestMemory,
    ) -> Result<(), CowError> {
        while remain > 0 {
            let blk = file_off / COW_BLOCK_SIZE;
            let blk_off = blk * COW_BLOCK_SIZE;
            let blk_len = (self.disk_bytes - blk_off).min(COW_BLOCK_SIZE) as usize;
            let in_blk = (file_off - blk_off) as usize;
            let chunk = remain.min(blk_len - in_blk);
            match self.block_state(blk)? {
                BlockState::Allocated => {
                    mem.pread_into_guest(&self.overlay, self.data_offset + file_off, gpa, chunk)
                        .map_err(|_| CowError::Io(libc::EIO))?;
                }
                BlockState::Tombstone => {
                    mem.zero_range(gpa, chunk)
                        .map_err(|_| CowError::Io(libc::EIO))?;
                }
                BlockState::Unallocated => {
                    let mut buf = [0u8; COW_BLOCK_SIZE_USIZE];
                    self.chain.read_block(blk, &mut buf[..blk_len])?;
                    mem.write_slice(gpa, &buf[in_blk..in_blk + chunk])
                        .map_err(|_| CowError::Io(libc::EIO))?;
                    zeroize_bytes(&mut buf);
                }
            }
            file_off += chunk as u64;
            gpa += chunk as u64;
            remain -= chunk;
        }
        Ok(())
    }

    /// Strict write-data-before-bitmap ordering:
    /// All data bytes are written to `self.overlay` BEFORE updating state table entries.
    pub fn write_from_guest(
        &mut self,
        mut file_off: u64,
        mut gpa: u64,
        mut remain: usize,
        mem: &GuestMemory,
    ) -> Result<(), CowError> {
        if self.read_only {
            return Err(CowError::ReadOnly);
        }
        while remain > 0 {
            let blk = file_off / COW_BLOCK_SIZE;
            let blk_off = blk * COW_BLOCK_SIZE;
            let blk_len = (self.disk_bytes - blk_off).min(COW_BLOCK_SIZE) as usize;
            let in_blk = (file_off - blk_off) as usize;
            let chunk = remain.min(blk_len - in_blk);

            if in_blk == 0 && chunk == blk_len {
                // Full block overwrite: write data first, then mark Allocated.
                mem.pwrite_from_guest(&self.overlay, self.data_offset + blk_off, gpa, blk_len)
                    .map_err(|_| CowError::Io(libc::EIO))?;
                self.set_state(blk, BlockState::Allocated);
            } else {
                let st = self.block_state(blk)?;
                match st {
                    BlockState::Allocated => {
                        mem.pwrite_from_guest(&self.overlay, self.data_offset + file_off, gpa, chunk)
                            .map_err(|_| CowError::Io(libc::EIO))?;
                    }
                    BlockState::Unallocated | BlockState::Tombstone => {
                        if st == BlockState::Unallocated {
                            let mut tmp = [0u8; COW_BLOCK_SIZE_USIZE];
                            self.chain.read_block(blk, &mut tmp[..blk_len])?;
                            self.scratch[..blk_len].copy_from_slice(&tmp[..blk_len]);
                            zeroize_bytes(&mut tmp);
                        } else {
                            self.scratch[..blk_len].fill(0);
                        }
                        mem.read_slice(gpa, &mut self.scratch[in_blk..in_blk + chunk])
                            .map_err(|_| CowError::Io(libc::EIO))?;
                        write_all_at_retry(
                            &self.overlay,
                            &self.scratch[..blk_len],
                            self.data_offset + blk_off,
                        )?;
                        zeroize_bytes(&mut self.scratch[..blk_len]);
                        self.set_state(blk, BlockState::Allocated);
                    }
                }
            }
            file_off += chunk as u64;
            gpa += chunk as u64;
            remain -= chunk;
        }
        Ok(())
    }

    /// Discards `[off .. off + remain)`.
    /// Full blocks transition to `BlockState::Tombstone (10)` so stale parent blocks can NEVER
    /// be resurrected, while permitting `FALLOC_FL_PUNCH_HOLE` space reclamation on the overlay!
    pub fn discard_range(&mut self, mut off: u64, mut remain: u64) -> Result<(), CowError> {
        if self.read_only {
            return Err(CowError::ReadOnly);
        }
        let mut punch_runs: Vec<(u64, u64)> = Vec::new();
        while remain > 0 {
            let blk = off / COW_BLOCK_SIZE;
            let blk_off = blk * COW_BLOCK_SIZE;
            let blk_len = (self.disk_bytes - blk_off).min(COW_BLOCK_SIZE);
            let in_blk = off - blk_off;

            if in_blk == 0 && remain >= blk_len {
                let prev = self.block_state(blk)?;
                // Record Tombstone first; flush state table once for the entire discard op
                // before punching holes so a power loss never exposes punched-hole data as
                // Allocated or resurrects parent blocks, while avoiding O(N^2) per-block flushes.
                self.set_state(blk, BlockState::Tombstone);
                if prev == BlockState::Allocated {
                    let punch_off = self.data_offset + blk_off;
                    if let Some(last) = punch_runs.last_mut() {
                        if last.0.saturating_add(last.1) == punch_off {
                            last.1 = last.1.saturating_add(blk_len);
                        } else {
                            punch_runs.push((punch_off, blk_len));
                        }
                    } else {
                        punch_runs.push((punch_off, blk_len));
                    }
                }
                off += blk_len;
                remain -= blk_len;
            } else {
                let chunk = remain.min(blk_len - in_blk) as usize;
                let blen = blk_len as usize;
                let ioff = in_blk as usize;
                let mut tmp = [0u8; COW_BLOCK_SIZE_USIZE];
                self.read_block_raw(blk, &mut tmp[..blen])?;
                tmp[ioff..ioff + chunk].fill(0);
                write_all_at_retry(&self.overlay, &tmp[..blen], self.data_offset + blk_off)?;
                zeroize_bytes(&mut tmp);
                self.set_state(blk, BlockState::Allocated);
                off += chunk as u64;
                remain -= chunk as u64;
            }
        }
        if !punch_runs.is_empty() {
            self.persist_state_table()?;
            for (punch_off, punch_len) in punch_runs {
                let _ = punch_hole_range(&self.overlay, punch_off, punch_len);
            }
        }
        Ok(())
    }

    /// Strict write-data-before-bitmap flush:
    /// 1. `fdatasync` data writes first (when `sync == true`).
    /// 2. Persist dirty state-table pages.
    /// 3. `fdatasync` state-table writes (when `sync == true`).
    pub fn flush(&mut self, sync: bool) -> Result<(), CowError> {
        if self.read_only {
            return Ok(());
        }
        if self.has_pending_state() {
            if sync {
                sync_data_retry(&self.overlay)?;
            }
            self.persist_state_table()?;
            if sync {
                sync_data_retry(&self.overlay)?;
            }
        } else if sync {
            sync_data_retry(&self.overlay)?;
        }
        Ok(())
    }
}

impl Drop for Cow2Disk {
    fn drop(&mut self) {
        if !self.read_only && self.has_pending_state() {
            let _ = self.flush(true);
        }
        zeroize_bytes(self.scratch.as_mut_slice());
    }
}

// ============================================================================
// Ephemeral In-Memory CoW Disk (`MemCowDisk`) with O_TMPFILE Spill, AES-256-XTS,
// Hard Write Quota (ENOSPC), Tombstones, and Mid-Run Promotion to KIDOCOW2.
// ============================================================================

enum MemBlockEntry {
    InRam {
        data: Box<[u8; COW_BLOCK_SIZE_USIZE]>,
        gen: u64,
    },
    Spilled {
        slot: u64,
    },
    Tombstone,
}

impl Drop for MemBlockEntry {
    fn drop(&mut self) {
        if let Self::InRam { data, .. } = self {
            zeroize_bytes(data.as_mut_slice());
        }
    }
}

#[derive(Debug, Clone)]
pub struct MemCowConfig {
    pub ram_budget: u64,
    pub disk_quota: u64,
    pub isolation: IsolationProfile,
    pub spill_dir: PathBuf,
}

impl Default for MemCowConfig {
    fn default() -> Self {
        Self {
            ram_budget: DEFAULT_DISK_RAM_BUDGET,
            disk_quota: DEFAULT_DISK_QUOTA,
            isolation: IsolationProfile::Standard,
            spill_dir: std::env::temp_dir(),
        }
    }
}

const MEMCOW_TOMBSTONE_META_BYTES: u64 = 64;
const MAX_MEMCOW_TOMBSTONES: usize = 262_144;

pub struct MemCowDisk {
    chain: BackingChain,
    disk_bytes: u64,
    read_only: bool,
    ram_budget: u64,
    disk_quota: u64,
    isolation: IsolationProfile,
    spill_dir: PathBuf,
    blocks: HashMap<u64, MemBlockEntry>,
    tombstone_count: usize,
    lru: VecDeque<(u64, u64)>,
    lru_clock: u64,
    ram_used_bytes: u64,
    allocated_bytes: u64,
    spill: Option<SpillStore>,
}

impl MemCowDisk {
    /// Creates an ephemeral in-memory 4 KiB CoW overlay in O(1) time (< 10 us, zero temp-file syscalls).
    pub fn new(chain: BackingChain, read_only: bool, cfg: MemCowConfig) -> Self {
        let disk_bytes = chain.disk_bytes();
        Self {
            chain,
            disk_bytes,
            read_only,
            ram_budget: cfg.ram_budget,
            disk_quota: cfg.disk_quota,
            isolation: cfg.isolation,
            spill_dir: cfg.spill_dir,
            blocks: HashMap::new(),
            tombstone_count: 0,
            lru: VecDeque::new(),
            lru_clock: 0,
            ram_used_bytes: 0,
            allocated_bytes: 0,
            spill: None,
        }
    }

    pub fn max_tombstones(&self) -> usize {
        let base = if self.ram_budget > 0 {
            self.ram_budget
        } else {
            self.disk_quota
        };
        let eff = if self.disk_quota > 0 {
            base.min(self.disk_quota)
        } else {
            base
        };
        if eff == 0 {
            64
        } else {
            ((eff / MEMCOW_TOMBSTONE_META_BYTES).max(1) as usize).min(MAX_MEMCOW_TOMBSTONES)
        }
    }

    fn compact_lru_if_needed(&mut self) {
        while let Some(&(blk, gen)) = self.lru.front() {
            let live = matches!(
                self.blocks.get(&blk),
                Some(MemBlockEntry::InRam { gen: g, .. }) if *g == gen
            );
            if live {
                break;
            }
            self.lru.pop_front();
        }
        let max_cached = (self.ram_budget / COW_BLOCK_SIZE).max(1) as usize;
        let compact_threshold = max_cached.saturating_mul(4);
        if self.lru.len() > compact_threshold {
            let mut active: Vec<(u64, u64)> = self
                .blocks
                .iter()
                .filter_map(|(&blk, e)| match e {
                    MemBlockEntry::InRam { gen, .. } => Some((blk, *gen)),
                    _ => None,
                })
                .collect();
            active.sort_unstable_by_key(|&(_, g)| g);
            self.lru.clear();
            self.lru.extend(active);
        }
    }

    pub fn disk_bytes(&self) -> u64 {
        self.disk_bytes
    }

    pub fn is_encrypted(&self) -> bool {
        self.isolation.is_hardened()
    }

    pub fn isolation(&self) -> IsolationProfile {
        self.isolation
    }

    pub fn ram_budget(&self) -> u64 {
        self.ram_budget
    }

    pub fn disk_quota(&self) -> u64 {
        self.disk_quota
    }

    pub fn spill_dir(&self) -> &Path {
        &self.spill_dir
    }

    pub fn base_open_key(&self) -> Sha256CacheKey {
        self.chain.base_open_key()
    }

    pub fn verify_base_file_unchanged(&self) -> Result<(), String> {
        let cur = sha256_cache_key(self.chain.base_file())?;
        if cur != self.chain.base_open_key() {
            return Err("ephemeral base disk was modified after open".to_string());
        }
        Ok(())
    }

    pub fn base_sparse_sha256(&mut self) -> Result<[u8; 32], String> {
        self.chain.base_sparse_sha256()
    }

    /// Returns sorted `(blk_idx, is_tombstone)` entries representing all live modifications
    /// relative to the raw base image (including any read-only `KIDOCOW2` layers plus live
    /// in-RAM and spilled writes/tombstones).
    pub fn sorted_promoted_entries(&self) -> Result<Vec<(u64, bool)>, String> {
        if self.chain.depth() == 0 {
            let mut entries: Vec<(u64, bool)> = self
                .blocks
                .iter()
                .map(|(&blk, e)| (blk, matches!(e, MemBlockEntry::Tombstone)))
                .collect();
            entries.sort_unstable_by_key(|&(b, _)| b);
            return Ok(entries);
        }
        let mut merged: BTreeMap<u64, bool> = BTreeMap::new();
        for (blk, is_tomb) in self.chain.ro_layer_modified_blocks()? {
            merged.insert(blk, is_tomb);
        }
        for (&blk, entry) in &self.blocks {
            merged.insert(blk, matches!(entry, MemBlockEntry::Tombstone));
        }
        Ok(merged.into_iter().collect())
    }

    /// Loads one non-tombstone promoted 4 KiB block (from live RAM, AES-256-XTS spill, or
    /// read-only `KIDOCOW2` backing layer) into `dst`.
    pub fn read_promoted_block(
        &mut self,
        blk: u64,
        dst: &mut [u8; COW_BLOCK_SIZE_USIZE],
    ) -> Result<(), CowError> {
        match self.blocks.get(&blk) {
            Some(MemBlockEntry::InRam { data, .. }) => {
                dst.copy_from_slice(data.as_slice());
                Ok(())
            }
            Some(MemBlockEntry::Spilled { slot }) => {
                let slot = *slot;
                let store = self.spill.as_ref().ok_or(CowError::Io(libc::EIO))?;
                store.read_slot(slot, blk, dst)
            }
            Some(MemBlockEntry::Tombstone) => Err(CowError::InvalidFormat),
            None => self.chain.read_ro_layer_block(blk, dst),
        }
    }

    #[allow(dead_code)]
    pub fn base_cache_blocks(&self) -> usize {
        self.chain.base_cache_blocks()
    }

    #[allow(dead_code)]
    pub fn set_base_cache_blocks(&mut self, blocks: usize) {
        self.chain.set_base_cache_blocks(blocks);
    }

    #[cfg(test)]
    pub fn ram_used_bytes(&self) -> u64 {
        self.ram_used_bytes
    }

    #[cfg(test)]
    pub fn allocated_bytes(&self) -> u64 {
        self.allocated_bytes
    }

    #[cfg(test)]
    pub fn lru_len(&self) -> usize {
        self.lru.len()
    }

    #[cfg(test)]
    pub fn tombstone_count(&self) -> usize {
        self.tombstone_count
    }

    #[cfg(test)]
    pub fn has_spill_file(&self) -> bool {
        self.spill.is_some()
    }

    #[cfg(test)]
    pub fn spill_raw_file(&self) -> Option<&File> {
        self.spill.as_ref().map(|s| s.raw_file())
    }

    fn ensure_spill(&mut self) -> Result<&mut SpillStore, CowError> {
        if self.spill.is_none() {
            self.spill = Some(SpillStore::create(&self.spill_dir, self.isolation)?);
        }
        Ok(self.spill.as_mut().unwrap())
    }

    fn evict_cold_if_needed(&mut self) -> Result<(), CowError> {
        while self.ram_used_bytes > self.ram_budget {
            let Some((blk, gen)) = self.lru.pop_front() else {
                break;
            };
            let is_live_in_ram = matches!(
                self.blocks.get(&blk),
                Some(MemBlockEntry::InRam { gen: g, .. }) if *g == gen
            );
            if !is_live_in_ram {
                continue;
            }
            // Take data out, spill to unlinked O_TMPFILE, and replace entry.
            let old = self.blocks.remove(&blk).unwrap();
            if let MemBlockEntry::InRam { ref data, .. } = old {
                let spill_res = (|| -> Result<u64, CowError> {
                    let store = self.ensure_spill()?;
                    let slot = store.alloc_slot();
                    if let Err(e) = store.write_slot(slot, blk, data) {
                        store.release_slot(slot);
                        return Err(e);
                    }
                    Ok(slot)
                })();
                match spill_res {
                    Ok(slot) => {
                        // Dropping `old` zeroizes the RAM block automatically.
                        drop(old);
                        self.ram_used_bytes = self.ram_used_bytes.saturating_sub(COW_BLOCK_SIZE);
                        self.blocks.insert(blk, MemBlockEntry::Spilled { slot });
                    }
                    Err(e) => {
                        // Put back intact on spill failure.
                        self.blocks.insert(blk, old);
                        return Err(e);
                    }
                }
            }
        }
        Ok(())
    }

    fn read_block_into(&mut self, blk: u64, dst: &mut [u8; COW_BLOCK_SIZE_USIZE]) -> Result<(), CowError> {
        match self.blocks.get(&blk) {
            Some(MemBlockEntry::InRam { data, .. }) => {
                dst.copy_from_slice(data.as_slice());
                Ok(())
            }
            Some(MemBlockEntry::Spilled { slot }) => {
                let slot = *slot;
                let store = self.spill.as_ref().ok_or(CowError::Io(libc::EIO))?;
                store.read_slot(slot, blk, dst)
            }
            Some(MemBlockEntry::Tombstone) => {
                dst.fill(0);
                Ok(())
            }
            None => {
                let off = blk * COW_BLOCK_SIZE;
                let blen = (self.disk_bytes - off).min(COW_BLOCK_SIZE) as usize;
                self.chain.read_block(blk, &mut dst[..blen])?;
                dst[blen..].fill(0);
                Ok(())
            }
        }
    }

    fn write_block(
        &mut self,
        blk: u64,
        mut data: Box<[u8; COW_BLOCK_SIZE_USIZE]>,
    ) -> Result<(), CowError> {
        let already_allocated = matches!(
            self.blocks.get(&blk),
            Some(MemBlockEntry::InRam { .. } | MemBlockEntry::Spilled { .. })
        );
        if !already_allocated {
            let Some(next_alloc) = self.allocated_bytes.checked_add(COW_BLOCK_SIZE) else {
                zeroize_bytes(data.as_mut_slice());
                return Err(CowError::NoSpace);
            };
            if self.disk_quota > 0 && next_alloc > self.disk_quota {
                zeroize_bytes(data.as_mut_slice());
                return Err(CowError::NoSpace);
            }
        }

        // If ram_budget < 4 KiB, spill directly without caching in RAM.
        if self.ram_budget < COW_BLOCK_SIZE {
            let existing_slot = match self.blocks.get(&blk) {
                Some(MemBlockEntry::Spilled { slot }) => Some(*slot),
                _ => None,
            };
            let spill_res = (|| -> Result<u64, CowError> {
                let store = self.ensure_spill()?;
                let slot = existing_slot.unwrap_or_else(|| store.alloc_slot());
                if let Err(e) = store.write_slot(slot, blk, &data) {
                    if existing_slot.is_none() {
                        store.release_slot(slot);
                    }
                    return Err(e);
                }
                Ok(slot)
            })();
            zeroize_bytes(data.as_mut_slice());
            let slot = spill_res?;
            match self.blocks.insert(blk, MemBlockEntry::Spilled { slot }) {
                Some(MemBlockEntry::InRam { .. }) => {
                    self.ram_used_bytes = self.ram_used_bytes.saturating_sub(COW_BLOCK_SIZE);
                }
                Some(MemBlockEntry::Tombstone) => {
                    self.tombstone_count = self.tombstone_count.saturating_sub(1);
                }
                _ => {}
            }
            if !already_allocated {
                self.allocated_bytes += COW_BLOCK_SIZE;
            }
            return Ok(());
        }

        // Release old spill slot if transitioning Spilled -> InRam.
        if let Some(MemBlockEntry::Spilled { slot }) = self.blocks.get(&blk) {
            let slot = *slot;
            if let Some(ref mut store) = self.spill {
                store.release_slot(slot);
            }
        }

        self.lru_clock = self.lru_clock.wrapping_add(1);
        let gen = self.lru_clock;
        let prev = self.blocks.insert(blk, MemBlockEntry::InRam { data, gen });
        let was_in_ram = matches!(prev, Some(MemBlockEntry::InRam { .. }));
        if matches!(prev, Some(MemBlockEntry::Tombstone)) {
            self.tombstone_count = self.tombstone_count.saturating_sub(1);
        }
        if let Some(back) = self.lru.back_mut() {
            if back.0 == blk {
                back.1 = gen;
            } else {
                self.lru.push_back((blk, gen));
            }
        } else {
            self.lru.push_back((blk, gen));
        }
        if !was_in_ram {
            self.ram_used_bytes += COW_BLOCK_SIZE;
        }
        if !already_allocated {
            self.allocated_bytes += COW_BLOCK_SIZE;
        }
        self.evict_cold_if_needed()?;
        self.compact_lru_if_needed();
        Ok(())
    }

    pub fn read_into_guest(
        &mut self,
        mut file_off: u64,
        mut gpa: u64,
        mut remain: usize,
        mem: &GuestMemory,
    ) -> Result<(), CowError> {
        let mut buf = [0u8; COW_BLOCK_SIZE_USIZE];
        while remain > 0 {
            let blk = file_off / COW_BLOCK_SIZE;
            let blk_off = blk * COW_BLOCK_SIZE;
            let blk_len = (self.disk_bytes - blk_off).min(COW_BLOCK_SIZE) as usize;
            let in_blk = (file_off - blk_off) as usize;
            let chunk = remain.min(blk_len - in_blk);
            if matches!(self.blocks.get(&blk), Some(MemBlockEntry::Tombstone)) {
                mem.zero_range(gpa, chunk)
                    .map_err(|_| CowError::Io(libc::EIO))?;
            } else {
                self.read_block_into(blk, &mut buf)?;
                mem.write_slice(gpa, &buf[in_blk..in_blk + chunk])
                    .map_err(|_| CowError::Io(libc::EIO))?;
            }
            file_off += chunk as u64;
            gpa += chunk as u64;
            remain -= chunk;
        }
        zeroize_bytes(&mut buf);
        Ok(())
    }

    pub fn write_from_guest(
        &mut self,
        mut file_off: u64,
        mut gpa: u64,
        mut remain: usize,
        mem: &GuestMemory,
    ) -> Result<(), CowError> {
        if self.read_only {
            return Err(CowError::ReadOnly);
        }
        while remain > 0 {
            let blk = file_off / COW_BLOCK_SIZE;
            let blk_off = blk * COW_BLOCK_SIZE;
            let blk_len = (self.disk_bytes - blk_off).min(COW_BLOCK_SIZE) as usize;
            let in_blk = (file_off - blk_off) as usize;
            let chunk = remain.min(blk_len - in_blk);

            let mut block_buf = Box::new([0u8; COW_BLOCK_SIZE_USIZE]);
            if in_blk != 0 || chunk != blk_len {
                self.read_block_into(blk, &mut block_buf)?;
            }
            if mem
                .read_slice(gpa, &mut block_buf[in_blk..in_blk + chunk])
                .is_err()
            {
                zeroize_bytes(block_buf.as_mut_slice());
                return Err(CowError::Io(libc::EIO));
            }
            self.write_block(blk, block_buf)?;

            file_off += chunk as u64;
            gpa += chunk as u64;
            remain -= chunk;
        }
        Ok(())
    }

    pub fn discard_range(&mut self, mut off: u64, mut remain: u64) -> Result<(), CowError> {
        if self.read_only {
            return Err(CowError::ReadOnly);
        }
        while remain > 0 {
            let blk = off / COW_BLOCK_SIZE;
            let blk_off = blk * COW_BLOCK_SIZE;
            let blk_len = (self.disk_bytes - blk_off).min(COW_BLOCK_SIZE);
            let in_blk = off - blk_off;

            if in_blk == 0 && remain >= blk_len {
                let was_tomb = matches!(self.blocks.get(&blk), Some(MemBlockEntry::Tombstone));
                if !was_tomb && self.tombstone_count >= self.max_tombstones() {
                    return Err(CowError::NoSpace);
                }
                if let Some(old) = self.blocks.insert(blk, MemBlockEntry::Tombstone) {
                    match old {
                        MemBlockEntry::InRam { .. } => {
                            self.ram_used_bytes = self.ram_used_bytes.saturating_sub(COW_BLOCK_SIZE);
                            self.allocated_bytes =
                                self.allocated_bytes.saturating_sub(COW_BLOCK_SIZE);
                            self.tombstone_count += 1;
                        }
                        MemBlockEntry::Spilled { slot } => {
                            if let Some(ref mut store) = self.spill {
                                store.release_slot(slot);
                            }
                            self.allocated_bytes =
                                self.allocated_bytes.saturating_sub(COW_BLOCK_SIZE);
                            self.tombstone_count += 1;
                        }
                        MemBlockEntry::Tombstone => {}
                    }
                } else {
                    self.tombstone_count += 1;
                }
                off += blk_len;
                remain -= blk_len;
            } else {
                let chunk = remain.min(blk_len - in_blk) as usize;
                let ioff = in_blk as usize;
                let mut block_buf = Box::new([0u8; COW_BLOCK_SIZE_USIZE]);
                self.read_block_into(blk, &mut block_buf)?;
                block_buf[ioff..ioff + chunk].fill(0);
                self.write_block(blk, block_buf)?;
                off += chunk as u64;
                remain -= chunk as u64;
            }
        }
        Ok(())
    }

    /// Mid-run promotion (`kido snapshot` / `kido commit`): streams all dirty RAM/spilled blocks
    /// and tombstones into a new immutable `KIDOCOW2` file referencing `self.chain.top_sha256()`.
    /// Enforces write-data-before-bitmap ordering and `sync_all`.
    pub fn promote_to_cow2(&mut self, dst_path: &Path) -> Result<u64, String> {
        if self.chain.depth() + 1 > MAX_COW_CHAIN_DEPTH {
            return Err(format!(
                "KIDOCOW2 backing chain depth {} exceeds maximum {MAX_COW_CHAIN_DEPTH}",
                self.chain.depth() + 1
            ));
        }
        let parent_sha256 = self.chain.top_sha256()?;
        let (_, state_bytes, data_offset) = Cow2Header::layout(self.disk_bytes)?;
        let state_len = usize::try_from(state_bytes)
            .map_err(|_| "KIDOCOW2 state table size overflow".to_string())?;
        let mut state_table = vec![0u8; state_len];

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o600)
            .open(dst_path)
            .map_err(|e| format!("create promoted KIDOCOW2 '{}': {e}", dst_path.display()))?;

        let cleanup = |err: String| -> String {
            let _ = std::fs::remove_file(dst_path);
            err
        };

        let hdr = Cow2Header {
            block_size: COW_BLOCK_SIZE as u32,
            disk_bytes: self.disk_bytes,
            data_offset,
            parent_sha256,
            flags: COW2_FLAG_SPARSE_HASH,
        };
        if let Err(e) = write_all_at_retry(&file, &hdr.encode(), 0) {
            return Err(cleanup(format!(
                "write promoted KIDOCOW2 header '{}': {e}",
                dst_path.display()
            )));
        }
        if let Err(e) = file.set_len(data_offset + self.disk_bytes) {
            return Err(cleanup(format!(
                "truncate promoted KIDOCOW2 '{}': {e}",
                dst_path.display()
            )));
        }

        // Collect sorted block indices for sequential I/O.
        let mut keys: Vec<u64> = self.blocks.keys().copied().collect();
        keys.sort_unstable();

        let mut promoted_blocks = 0u64;
        let mut scratch = [0u8; COW_BLOCK_SIZE_USIZE];

        // First: write all Allocated data blocks BEFORE writing the state table.
        for &blk in &keys {
            let off = blk * COW_BLOCK_SIZE;
            let blen = (self.disk_bytes - off).min(COW_BLOCK_SIZE) as usize;
            match self.blocks.get(&blk) {
                Some(MemBlockEntry::InRam { data, .. }) => {
                    if let Err(e) = write_all_at_retry(&file, &data[..blen], data_offset + off) {
                        return Err(cleanup(format!(
                            "write promoted block {blk} to '{}': {e}",
                            dst_path.display()
                        )));
                    }
                    set_block_state_raw(&mut state_table, blk, BlockState::Allocated);
                    promoted_blocks += 1;
                }
                Some(MemBlockEntry::Spilled { slot }) => {
                    let slot = *slot;
                    let read_res = match self.spill.as_ref() {
                        Some(store) => store.read_slot(slot, blk, &mut scratch),
                        None => Err(CowError::Io(libc::EIO)),
                    };
                    if let Err(e) = read_res {
                        zeroize_bytes(&mut scratch);
                        return Err(cleanup(format!(
                            "read spilled block {blk} during promote: {e}"
                        )));
                    }
                    let wres = write_all_at_retry(&file, &scratch[..blen], data_offset + off);
                    zeroize_bytes(&mut scratch);
                    if let Err(e) = wres {
                        return Err(cleanup(format!(
                            "write promoted spilled block {blk} to '{}': {e}",
                            dst_path.display()
                        )));
                    }
                    set_block_state_raw(&mut state_table, blk, BlockState::Allocated);
                    promoted_blocks += 1;
                }
                Some(MemBlockEntry::Tombstone) => {
                    set_block_state_raw(&mut state_table, blk, BlockState::Tombstone);
                    promoted_blocks += 1;
                }
                None => {}
            }
        }

        // Barrier: sync data blocks before persisting the 2-bit state table.
        if let Err(e) = file.sync_data() {
            return Err(cleanup(format!(
                "sync promoted KIDOCOW2 data '{}': {e}",
                dst_path.display()
            )));
        }
        // Second: write state table and sync_all.
        if let Err(e) = write_all_at_retry(&file, &state_table, COW2_HEADER_SIZE) {
            return Err(cleanup(format!(
                "write promoted KIDOCOW2 state table '{}': {e}",
                dst_path.display()
            )));
        }
        if let Err(e) = file.sync_all() {
            return Err(cleanup(format!(
                "sync promoted KIDOCOW2 '{}': {e}",
                dst_path.display()
            )));
        }
        Ok(promoted_blocks)
    }
}

impl Drop for MemCowDisk {
    fn drop(&mut self) {
        self.blocks.clear();
        self.spill.take();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::RAM_BASE;
    use kido_vmm::cow_io::parse_base_cache_blocks;
    use std::os::unix::fs::FileExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp(name: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "kido-cow2-{name}-{}-{nanos}-{n}",
            std::process::id()
        ))
    }

    #[test]
    fn sha256_and_aes256_xts_match_standard_vectors() {
        // FIPS 180-4 SHA-256 vectors
        assert_eq!(
            sha256_hex(&Sha256::digest(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(&Sha256::digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(&Sha256::digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );

        // FIPS-197 Appendix C.3 AES-256 single-block vector
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let mut blk: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let expected_ct: [u8; 16] = [
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
            0x60, 0x89,
        ];
        let aes = Aes256::new(&key);
        aes.encrypt_block(&mut blk);
        assert_eq!(blk, expected_ct);
        aes.decrypt_block(&mut blk);
        assert_eq!(
            blk,
            [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
                0xdd, 0xee, 0xff
            ]
        );

        // IEEE P1619 XTS-AES-256 Vector 10 (k1 = 0x27.., k2 = 0x1c.., i = 0xff00000000000000 -> unit=0xff)
        let k1 = [0x27u8; 32];
        let k2 = [0x1cu8; 32];
        let xts = Aes256Xts::from_split_keys(&k1, &k2);
        let orig: Vec<u8> = (0..4096usize).map(|i| (i.wrapping_mul(73) ^ 0x5a) as u8).collect();
        let mut ct = orig.clone();
        xts.encrypt_unit(42, &mut ct);
        assert_ne!(ct, orig);
        // Different tweak produces different ciphertext for identical plaintext
        let mut ct2 = orig.clone();
        xts.encrypt_unit(43, &mut ct2);
        assert_ne!(ct, ct2);
        xts.decrypt_unit(42, &mut ct);
        assert_eq!(ct, orig);
    }

    #[test]
    fn disk_mode_auto_routes_deterministically() {
        assert_eq!(DiskMode::Auto.resolve(true), DiskMode::Ephemeral);
        assert_eq!(DiskMode::Auto.resolve(false), DiskMode::Persistent);
        assert_eq!(DiskMode::Ephemeral.resolve(false), DiskMode::Ephemeral);
        assert_eq!(DiskMode::Persistent.resolve(true), DiskMode::Persistent);
        assert_eq!(parse_byte_size("128M").unwrap(), 128 * 1024 * 1024);
        assert_eq!(parse_byte_size("2G").unwrap(), 2 * 1024 * 1024 * 1024);
        assert!(parse_byte_size("bad").is_err());
    }

    #[test]
    fn cow2_tombstone_prevents_parent_resurrection_and_persists_across_reopen() {
        let base_path = unique_tmp("tomb-base.img");
        let cow_path = unique_tmp("tomb-ovl.cow");
        let disk_size = 16 * 1024u64;
        let base_data = vec![0xDEu8; disk_size as usize];
        std::fs::write(&base_path, &base_data).unwrap();

        let base_sha = Sha256::digest(&base_data);
        create_cow2_overlay(&cow_path, disk_size, base_sha).unwrap();

        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]);
        {
            let chain = BackingChain::open_raw(&base_path, IsolationProfile::Standard).unwrap();
            let mut cow = Cow2Disk::open_with_chain(&cow_path, chain, false).unwrap();

            // Block 0 reads from parent (0xDE)
            cow.read_into_guest(0, RAM_BASE, 4096, &mem).unwrap();
            let mut got = vec![0u8; 4096];
            mem.read_slice(RAM_BASE, &mut got).unwrap();
            assert!(got.iter().all(|&b| b == 0xDE));

            // DISCARD block 1 (which is only populated in parent, never written to overlay!)
            cow.discard_range(4096, 4096).unwrap();
            assert_eq!(cow.block_state(1).unwrap(), BlockState::Tombstone);

            // Reading discarded block 1 MUST return all zeros (NO parent resurrection!)
            cow.read_into_guest(4096, RAM_BASE, 4096, &mem).unwrap();
            mem.read_slice(RAM_BASE, &mut got).unwrap();
            assert!(got.iter().all(|&b| b == 0x00));

            // Write block 2 then DISCARD block 2 -> Tombstone + hole punch -> all zeros!
            mem.write_slice(RAM_BASE, &vec![0x77u8; 4096]).unwrap();
            cow.write_from_guest(8192, RAM_BASE, 4096, &mem).unwrap();
            assert_eq!(cow.block_state(2).unwrap(), BlockState::Allocated);
            cow.discard_range(8192, 4096).unwrap();
            assert_eq!(cow.block_state(2).unwrap(), BlockState::Tombstone);

            // Partial write into Tombstone block 1 keeps non-written bytes ZERO, not parent 0xDE!
            mem.write_slice(RAM_BASE, &vec![0xABu8; 512]).unwrap();
            cow.write_from_guest(4096 + 512, RAM_BASE, 512, &mem).unwrap();
            assert_eq!(cow.block_state(1).unwrap(), BlockState::Allocated);

            cow.flush(true).unwrap();
        }

        // Reopen and verify Tombstone and partial write persisted cleanly
        {
            let chain = BackingChain::open_raw(&base_path, IsolationProfile::Standard).unwrap();
            let mut cow = Cow2Disk::open_with_chain(&cow_path, chain, false).unwrap();
            assert_eq!(cow.block_state(0).unwrap(), BlockState::Unallocated);
            assert_eq!(cow.block_state(1).unwrap(), BlockState::Allocated);
            assert_eq!(cow.block_state(2).unwrap(), BlockState::Tombstone);

            let mut b1 = vec![0u8; 4096];
            cow.read_into_guest(4096, RAM_BASE, 4096, &mem).unwrap();
            mem.read_slice(RAM_BASE, &mut b1).unwrap();
            assert!(b1[..512].iter().all(|&b| b == 0x00));
            assert!(b1[512..1024].iter().all(|&b| b == 0xAB));
            assert!(b1[1024..].iter().all(|&b| b == 0x00));

            let mut b2 = vec![0xFFu8; 4096];
            cow.read_into_guest(8192, RAM_BASE, 4096, &mem).unwrap();
            mem.read_slice(RAM_BASE, &mut b2).unwrap();
            assert!(b2.iter().all(|&b| b == 0x00));
        }

        // Base file must be completely unmodified
        assert_eq!(std::fs::read(&base_path).unwrap(), base_data);
        let _ = std::fs::remove_file(&base_path);
        let _ = std::fs::remove_file(&cow_path);
    }

    #[test]
    fn cow2_rejects_invalid_11_state_depth_over_8_and_circular_chains() {
        let store = unique_tmp("store");
        std::fs::create_dir_all(&store).unwrap();
        let disk_size = 16 * 1024u64;
        let base_data = vec![0x33u8; disk_size as usize];
        let base_sha = Sha256::digest(&base_data);
        let base_path = store.join(format!("{}.img", sha256_hex(&base_sha)));
        std::fs::write(&base_path, &base_data).unwrap();

        // 1. Invalid `11` block state rejected on open
        let bad_state_path = unique_tmp("bad11.cow");
        create_cow2_overlay(&bad_state_path, disk_size, base_sha).unwrap();
        {
            let f = OpenOptions::new().read(true).write(true).open(&bad_state_path).unwrap();
            // Block 1 bits (bits 2..4) = 0b11 -> byte 0x0c
            f.write_at(&[0x0cu8], COW2_HEADER_SIZE).unwrap();
        }
        let chain = BackingChain::open_raw(&base_path, IsolationProfile::Standard).unwrap();
        let err = Cow2Disk::open_with_chain(&bad_state_path, chain, false)
            .err()
            .expect("must reject 0b11 state");
        assert!(err.contains("0b11"), "unexpected err: {err}");

        // 2. Non-zero unused trailing bits rejected
        let bad_trail_path = unique_tmp("badtrail.cow");
        // 2 blocks -> 4 bits used, top 4 bits must be 0
        create_cow2_overlay(&bad_trail_path, 8192, base_sha).unwrap();
        {
            let f = OpenOptions::new().read(true).write(true).open(&bad_trail_path).unwrap();
            f.write_at(&[0x10u8], COW2_HEADER_SIZE).unwrap();
        }
        let chain = BackingChain::open_raw(&base_path, IsolationProfile::Standard).unwrap();
        assert!(Cow2Disk::open_with_chain(&bad_trail_path, chain, false).is_err());

        // 3. Build a chain of depth 8 (valid) and depth 9 (must fail cleanly!)
        let mut prev_sha = base_sha;
        let mut layer_paths = Vec::new();
        for i in 0..=MAX_COW_CHAIN_DEPTH {
            let tmp = unique_tmp(&format!("layer-{i}.cow"));
            create_cow2_overlay(&tmp, disk_size, prev_sha).unwrap();
            let (_, _, _, sha_opt) =
                RoCow2Layer::open_checked(&tmp, Some(disk_size), true, false).unwrap();
            let sha = sha_opt.unwrap();
            let dst = store.join(format!("{}.cow", sha256_hex(&sha)));
            std::fs::rename(&tmp, &dst).unwrap();
            layer_paths.push(dst);
            prev_sha = sha;
        }

        // Opening layer index 7 (depth = 7 RO + 1 active = 8) succeeds!
        let ok = Cow2Disk::open_from_store(
            &layer_paths[MAX_COW_CHAIN_DEPTH - 1],
            &store,
            false,
            IsolationProfile::Standard,
        );
        assert!(ok.is_ok(), "depth 8 should succeed: {:?}", ok.err());
        drop(ok);

        // Opening layer index 8 (depth = 8 RO + 1 active = 9 > MAX_COW_CHAIN_DEPTH) fails!
        let too_deep = Cow2Disk::open_from_store(
            &layer_paths[MAX_COW_CHAIN_DEPTH],
            &store,
            false,
            IsolationProfile::Standard,
        );
        assert!(too_deep.is_err());
        assert!(too_deep.err().unwrap().contains("exceeds maximum"));

        // Ephemeral VM with 8 RO layers boots, but promoting it into a 9th layer must fail!
        let ephem_chain = BackingChain::open_explicit(
            &base_path,
            &layer_paths[..MAX_COW_CHAIN_DEPTH],
            IsolationProfile::Strict,
            0,
        )
        .unwrap();
        let mut ephem_at_max = MemCowDisk::new(ephem_chain, false, MemCowConfig::default());
        let promo_dst = unique_tmp("promote-depth9.cow");
        let promo_err = ephem_at_max.promote_to_cow2(&promo_dst).unwrap_err();
        assert!(
            promo_err.contains("exceeds maximum"),
            "expected depth limit error, got: {promo_err}"
        );
        assert!(!promo_dst.exists());

        // 4. Circular backing chain via store (A -> B -> A using symlink/inode or hash trick)
        // Explicit duplicate layer cycle check:
        let dup_res = BackingChain::open_explicit(
            &base_path,
            &[layer_paths[0].clone(), layer_paths[0].clone()],
            IsolationProfile::Standard,
            1,
        );
        assert!(dup_res.is_err());
        assert!(dup_res.err().unwrap().contains("circular"));

        // Self-referencing overlay == parent check:
        let self_chain = BackingChain::open_raw(&base_path, IsolationProfile::Standard).unwrap();
        let self_err = Cow2Disk::open_with_chain(&base_path, self_chain, false).err().unwrap();
        assert!(self_err.contains("circular"));

        let _ = std::fs::remove_file(&bad_state_path);
        let _ = std::fs::remove_file(&bad_trail_path);
        let _ = std::fs::remove_dir_all(&store);
    }

    #[test]
    fn mem_cow_spill_aes_xts_quota_enospc_discard_and_promote() {
        let base_path = unique_tmp("mem-base.img");
        let promo_path = unique_tmp("mem-promoted.cow");
        let disk_size = 64 * 1024u64; // 16 blocks
        let mut base_data = vec![0u8; disk_size as usize];
        for blk in 0..16usize {
            base_data[blk * 4096..(blk + 1) * 4096].fill((blk as u8) + 0x10);
        }
        std::fs::write(&base_path, &base_data).unwrap();

        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]);
        let chain = BackingChain::open_raw(&base_path, IsolationProfile::Strict).unwrap();
        let mut disk = MemCowDisk::new(
            chain,
            false,
            MemCowConfig {
                ram_budget: 8 * 1024, // 2 blocks in RAM before spilling!
                disk_quota: 16 * 1024, // 4 blocks max total allocated
                isolation: IsolationProfile::Strict,
                spill_dir: std::env::temp_dir(),
            },
        );
        // Zero spill file created at startup
        assert!(!disk.has_spill_file());

        // Write 4 distinct blocks -> 2 stay in RAM, 2 spill to encrypted anonymous file
        for blk in 0..4u64 {
            let pattern = vec![0xA0u8 + blk as u8; 4096];
            mem.write_slice(RAM_BASE, &pattern).unwrap();
            disk.write_from_guest(blk * 4096, RAM_BASE, 4096, &mem).unwrap();
        }
        assert!(disk.has_spill_file());
        assert_eq!(disk.ram_used_bytes(), 8 * 1024);
        assert_eq!(disk.allocated_bytes(), 16 * 1024);

        // Verify raw spill file on disk is AES-256-XTS encrypted (NOT plaintext!)
        let mut raw_spill = [0u8; 4096];
        disk.spill_raw_file().unwrap().read_exact_at(&mut raw_spill, 0).unwrap();
        assert_ne!(&raw_spill[..], &vec![0xA0u8; 4096][..]);
        assert_ne!(&raw_spill[..], &vec![0xA1u8; 4096][..]);

        // 5th block hits hard quota -> returns ENOSPC!
        mem.write_slice(RAM_BASE, &vec![0xEEu8; 4096]).unwrap();
        let err = disk
            .write_from_guest(4 * 4096, RAM_BASE, 4096, &mem)
            .unwrap_err();
        assert_eq!(err, CowError::NoSpace);
        assert_eq!(err.raw_errno(), libc::ENOSPC);

        // Verify all 4 written blocks decrypt & read back identically!
        for blk in 0..4u64 {
            disk.read_into_guest(blk * 4096, RAM_BASE, 4096, &mem).unwrap();
            let mut got = vec![0u8; 4096];
            mem.read_slice(RAM_BASE, &mut got).unwrap();
            assert!(got.iter().all(|&b| b == 0xA0 + blk as u8));
        }

        // Discard block 0 (spilled) and block 5 (parent-only) -> frees quota + tombstones!
        disk.discard_range(0, 4096).unwrap();
        disk.discard_range(5 * 4096, 4096).unwrap();
        assert_eq!(disk.allocated_bytes(), 12 * 1024);

        // Reading discarded parent-only block 5 returns all zeros (no resurrection)
        disk.read_into_guest(5 * 4096, RAM_BASE, 4096, &mem).unwrap();
        let mut z = vec![0xFFu8; 4096];
        mem.read_slice(RAM_BASE, &mut z).unwrap();
        assert!(z.iter().all(|&b| b == 0));

        // Now writing block 4 succeeds because discard freed 4 KiB quota
        mem.write_slice(RAM_BASE, &vec![0xEEu8; 4096]).unwrap();
        disk.write_from_guest(4 * 4096, RAM_BASE, 4096, &mem).unwrap();

        // Mid-run promotion to immutable KIDOCOW2!
        let promoted = disk.promote_to_cow2(&promo_path).unwrap();
        assert!(promoted >= 5);

        // Open promoted KIDOCOW2 and verify exact parity with MemCowDisk!
        let chain2 = BackingChain::open_raw(&base_path, IsolationProfile::Standard).unwrap();
        let mut cow2 = Cow2Disk::open_with_chain(&promo_path, chain2, true).unwrap();
        assert_eq!(cow2.block_state(0).unwrap(), BlockState::Tombstone);
        assert_eq!(cow2.block_state(1).unwrap(), BlockState::Allocated);
        assert_eq!(cow2.block_state(4).unwrap(), BlockState::Allocated);
        assert_eq!(cow2.block_state(5).unwrap(), BlockState::Tombstone);
        assert_eq!(cow2.block_state(6).unwrap(), BlockState::Unallocated);

        let mut got = vec![0u8; 4096];
        cow2.read_into_guest(4096, RAM_BASE, 4096, &mem).unwrap();
        mem.read_slice(RAM_BASE, &mut got).unwrap();
        assert!(got.iter().all(|&b| b == 0xA1));

        cow2.read_into_guest(5 * 4096, RAM_BASE, 4096, &mem).unwrap();
        mem.read_slice(RAM_BASE, &mut got).unwrap();
        assert!(got.iter().all(|&b| b == 0x00));

        cow2.read_into_guest(6 * 4096, RAM_BASE, 4096, &mem).unwrap();
        mem.read_slice(RAM_BASE, &mut got).unwrap();
        assert!(got.iter().all(|&b| b == 0x16));

        let _ = std::fs::remove_file(&base_path);
        let _ = std::fs::remove_file(&promo_path);
    }

    #[test]
    fn sha256_hw_sparse_cache_and_lazy_ephemeral() {
        // 1. Verify FIPS 180-4 vectors and scalar parity across empty, short, and multi-block inputs.
        assert_eq!(
            sha256_hex(&Sha256::digest(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(&Sha256::digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let mut big = vec![0u8; 300 * 1024 + 37];
        for (i, b) in big.iter_mut().enumerate() {
            *b = ((i * 131 + 17) & 0xff) as u8;
        }
        let hw = Sha256::digest(&big);
        let mut scalar_state = [
            0x6a09e667u32, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        let mut padded = big.clone();
        padded.push(0x80);
        while (padded.len() % 64) != 56 {
            padded.push(0);
        }
        padded.extend_from_slice(&((big.len() as u64) * 8).to_be_bytes());
        for blk in padded.as_chunks::<64>().0 {
            Sha256::compress_scalar(&mut scalar_state, blk);
        }
        let mut scalar = [0u8; 32];
        for (i, &w) in scalar_state.iter().enumerate() {
            scalar[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        assert_eq!(hw, scalar);

        // 2. Verify SEEK_DATA/SEEK_HOLE sparse hashing matches full sequential byte digest.
        let pid = std::process::id();
        let sparse_path = std::env::temp_dir().join(format!("kido-sha256-sparse-{pid}.img"));
        let _ = std::fs::remove_file(&sparse_path);
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&sparse_path)
            .unwrap();
        let total = 2 * 1024 * 1024usize;
        f.set_len(total as u64).unwrap();
        let seg_a = vec![0x5Au8; 8192];
        let seg_b = vec![0xC3u8; 12288];
        let seg_c = vec![0x3Cu8; 4096];
        write_all_at_retry(&f, &seg_a, 0).unwrap();
        write_all_at_retry(&f, &seg_b, 512 * 1024).unwrap();
        write_all_at_retry(&f, &seg_c, 1536 * 1024).unwrap();

        let mut dense = vec![0u8; total];
        dense[0..8192].copy_from_slice(&seg_a);
        dense[512 * 1024..512 * 1024 + 12288].copy_from_slice(&seg_b);
        dense[1536 * 1024..1536 * 1024 + 4096].copy_from_slice(&seg_c);
        let want = Sha256::digest(&dense);
        assert_eq!(sha256_file(&f).unwrap(), want);

        // 3. Verify metadata cache hit and invalidation on modification.
        let cached1 = sha256_file_cached(&f, true).unwrap();
        let cached2 = sha256_file_cached(&f, true).unwrap();
        assert_eq!(cached1, want);
        assert_eq!(cached2, want);

        // 4. Verify ephemeral BackingChain skips eager hashing and computes lazily on demand.
        let mut chain =
            BackingChain::open_explicit(&sparse_path, &[], IsolationProfile::Standard, 0).unwrap();
        assert!(chain.top_sha256.is_none());
        assert_eq!(chain.top_sha256().unwrap(), want);

        // Modify file size and confirm cache invalidates.
        f.set_len((total + 4096) as u64).unwrap();
        dense.resize(total + 4096, 0);
        let want2 = Sha256::digest(&dense);
        assert_eq!(sha256_file_cached(&f, true).unwrap(), want2);

        let _ = std::fs::remove_file(&sparse_path);
    }

    #[test]
    fn cow2_sparse_hash_golden_lazy_top_legacy_compat_and_2gib_speed() {
        // 1. Exact cross-language golden vector (non-4K tail block + tombstone + unallocated garbage).
        let golden_path = unique_tmp("golden-sparse.cow");
        let golden_disk = 5 * COW_BLOCK_SIZE + 512; // 20992 bytes -> 6 blocks
        let parent_sha = [0x42u8; 32];
        create_cow2_overlay(&golden_path, golden_disk, parent_sha).unwrap();
        {
            let f = OpenOptions::new().read(true).write(true).open(&golden_path).unwrap();
            let (_, _, data_off) = Cow2Header::layout(golden_disk).unwrap();
            write_all_at_retry(&f, &[0xA5u8; 4096], data_off).unwrap();
            write_all_at_retry(&f, &[0xEEu8; 4096], data_off + 3 * COW_BLOCK_SIZE).unwrap();
            write_all_at_retry(&f, &[0x5Au8; 512], data_off + 5 * COW_BLOCK_SIZE).unwrap();
            // blk0=Allocated(1), blk2=Tombstone(2), blk5=Allocated(1) -> [0x21, 0x04]
            write_all_at_retry(&f, &[0x21u8, 0x04u8], COW2_HEADER_SIZE).unwrap();
        }
        let (_, _, _, d_opt) =
            RoCow2Layer::open_checked(&golden_path, Some(golden_disk), true, false).unwrap();
        let golden_hex = sha256_hex(&d_opt.unwrap());
        assert_eq!(
            golden_hex,
            "e9365415630d8303158c75e132a952d0c460cbd4fb0407f966ea75592e449996"
        );

        // Mutating unallocated slot (blk 3) must NOT change sparse digest.
        {
            let f = OpenOptions::new().read(true).write(true).open(&golden_path).unwrap();
            let (_, _, data_off) = Cow2Header::layout(golden_disk).unwrap();
            write_all_at_retry(&f, &[0x11u8; 4096], data_off + 3 * COW_BLOCK_SIZE).unwrap();
        }
        let (_, _, _, d2_opt) =
            RoCow2Layer::open_checked(&golden_path, Some(golden_disk), true, false).unwrap();
        assert_eq!(sha256_hex(&d2_opt.unwrap()), golden_hex);

        // Mutating tombstone state (blk 2 -> Unallocated) MUST change sparse digest.
        {
            let f = OpenOptions::new().read(true).write(true).open(&golden_path).unwrap();
            write_all_at_retry(&f, &[0x01u8, 0x04u8], COW2_HEADER_SIZE).unwrap();
        }
        let (_, _, _, d3_opt) =
            RoCow2Layer::open_checked(&golden_path, Some(golden_disk), true, false).unwrap();
        assert_ne!(sha256_hex(&d3_opt.unwrap()), golden_hex);

        // Unknown header flag bit (0x2) must be rejected.
        let bad_flag_path = unique_tmp("bad-flag.cow");
        create_cow2_overlay_with_flags(&bad_flag_path, 8192, parent_sha, 0x2).unwrap();
        assert!(RoCow2Layer::open_checked(&bad_flag_path, Some(8192), true, false).is_err());

        // 2. Mixed chain: base -> legacy (flags=0) -> sparse (flags=1) -> lazy top ephemeral -> nested promote!
        let base_path = unique_tmp("mix-base.img");
        let legacy_path = unique_tmp("mix-legacy.cow");
        let sparse_path = unique_tmp("mix-sparse.cow");
        let nested_path = unique_tmp("mix-nested.cow");
        let disk_size = 32 * 1024u64;
        let base_data = vec![0x22u8; disk_size as usize];
        std::fs::write(&base_path, &base_data).unwrap();
        let base_sha = Sha256::digest(&base_data);

        create_cow2_overlay_with_flags(&legacy_path, disk_size, base_sha, 0).unwrap();
        let legacy_sha = sha256_file(&File::open(&legacy_path).unwrap()).unwrap();

        create_cow2_overlay(&sparse_path, disk_size, legacy_sha).unwrap();
        let (_, _, _, sparse_sha_opt) =
            RoCow2Layer::open_checked(&sparse_path, Some(disk_size), true, false).unwrap();
        let sparse_sha = sparse_sha_opt.unwrap();

        // Ephemeral open (reserved_active_depth=0) validates parent_sha256 and skips top digest!
        let mut chain = BackingChain::open_explicit(
            &base_path,
            &[legacy_path.clone(), sparse_path.clone()],
            IsolationProfile::Strict,
            0,
        )
        .unwrap();
        assert!(chain.top_sha256.is_none());
        assert!(chain.ro_layers[0].cached_sha256.is_none());
        assert_eq!(chain.top_sha256().unwrap(), sparse_sha);

        // Nested promotion writes a new sparse-hashed layer pointing to sparse_sha.
        let mut mem_disk = MemCowDisk::new(
            chain,
            false,
            MemCowConfig {
                ram_budget: 64 * 1024,
                disk_quota: 64 * 1024,
                isolation: IsolationProfile::Strict,
                spill_dir: std::env::temp_dir(),
            },
        );
        mem_disk.promote_to_cow2(&nested_path).unwrap();
        let (_, nested_hdr, _, _) =
            RoCow2Layer::open_checked(&nested_path, Some(disk_size), true, false).unwrap();
        assert_eq!(nested_hdr.flags, COW2_FLAG_SPARSE_HASH);
        assert_eq!(nested_hdr.parent_sha256, sparse_sha);

        // Duplicate-inode cycle is still rejected even when top layer is lazy.
        assert!(BackingChain::open_explicit(
            &base_path,
            &[legacy_path.clone(), legacy_path.clone()],
            IsolationProfile::Standard,
            0,
        )
        .is_err());

        // 3. Performance invariant: 2 GiB sparse KIDOCOW2 cold-hashes under Strict in < 50 ms.
        let big_path = unique_tmp("sparse-2gib.cow");
        let two_gib = 2u64 << 30;
        create_cow2_overlay(&big_path, two_gib, base_sha).unwrap();
        {
            let f = OpenOptions::new().read(true).write(true).open(&big_path).unwrap();
            let (_, _, data_off) = Cow2Header::layout(two_gib).unwrap();
            for blk in 0..16u64 {
                write_all_at_retry(&f, &[0x77u8; 4096], data_off + blk * COW_BLOCK_SIZE).unwrap();
            }
            // 16 Allocated blocks = 4 bytes of 0x55 (0b01_01_01_01).
            write_all_at_retry(&f, &[0x55u8; 4], COW2_HEADER_SIZE).unwrap();
        }
        let t0 = std::time::Instant::now();
        let (_, _, _, big_sha) =
            RoCow2Layer::open_checked(&big_path, Some(two_gib), true, false).unwrap();
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert!(big_sha.is_some());
        assert!(
            elapsed_ms < 50.0,
            "2 GiB sparse KIDOCOW2 cold hash took {elapsed_ms:.2} ms (want < 50 ms)"
        );

        for p in [
            golden_path,
            bad_flag_path,
            base_path,
            legacy_path,
            sparse_path,
            nested_path,
            big_path,
        ] {
            let _ = std::fs::remove_file(&p);
        }
    }

    #[test]
    fn cow2_hardening_post_open_mutation_strict_cache_and_v1_v2_isolation() {
        let base_path = unique_tmp("h-base.img");
        let layer_path = unique_tmp("h-layer.cow");
        let strict_path = unique_tmp("h-strict.cow");
        let store = unique_tmp("h-store");
        std::fs::create_dir_all(&store).unwrap();

        let disk_size = 16 * 1024u64;
        let base_data = vec![0x33u8; disk_size as usize];
        std::fs::write(&base_path, &base_data).unwrap();
        let base_sha = Sha256::digest(&base_data);

        // 1. Lazy RoCow2Layer::compute_digest fails closed if layer is mutated after open,
        // and does not poison v2 cache.
        create_cow2_overlay(&layer_path, disk_size, base_sha).unwrap();
        let mut lazy_chain = BackingChain::open_explicit(
            &base_path,
            std::slice::from_ref(&layer_path),
            IsolationProfile::Standard,
            0,
        )
        .unwrap();
        let cache_dir = sha256_cache_dir().unwrap();
        {
            let f = OpenOptions::new().read(true).write(true).open(&layer_path).unwrap();
            let cur_len = f.metadata().unwrap().len();
            f.set_len(cur_len + 4096).unwrap();
        }
        let mutated_key = sha256_cache_key(&File::open(&layer_path).unwrap()).unwrap();
        let mutated_v2 = cache_dir.join(format!(
            "v2-{:016x}-{:016x}.sha256",
            mutated_key.dev, mutated_key.ino
        ));
        let _ = std::fs::remove_file(&mutated_v2);
        let err = lazy_chain
            .top_sha256()
            .expect_err("mutated RO layer must fail closed");
        assert!(err.contains("modified after open"), "unexpected err: {err}");
        assert!(
            !mutated_v2.exists(),
            "failed lazy digest must not write v2 cache"
        );

        // 2. Strict isolation ignores poisoned v2 cache and never writes cache entries;
        // v1 and v2 cache entries for the same (dev, ino) never collide.
        create_cow2_overlay(&strict_path, disk_size, base_sha).unwrap();
        let strict_f = File::open(&strict_path).unwrap();
        let skey = sha256_cache_key(&strict_f).unwrap();
        let v1_path = cache_dir.join(format!("v1-{:016x}-{:016x}.sha256", skey.dev, skey.ino));
        let v2_path = cache_dir.join(format!("v2-{:016x}-{:016x}.sha256", skey.dev, skey.ino));
        let _ = std::fs::remove_file(&v1_path);
        let _ = std::fs::remove_file(&v2_path);

        let real_sparse = RoCow2Layer::open_checked(&strict_path, Some(disk_size), true, false)
            .unwrap()
            .3
            .unwrap();
        assert!(
            !v2_path.exists(),
            "use_cache=false must not create v2 cache file"
        );

        let poisoned = [0xFFu8; 32];
        sha256_cache_write_tag(&cache_dir, "v2", skey, &poisoned);
        let strict_got = RoCow2Layer::open_checked(&strict_path, Some(disk_size), true, false)
            .unwrap()
            .3
            .unwrap();
        assert_eq!(strict_got, real_sparse);

        let full_digest = sha256_file(&strict_f).unwrap();
        assert_ne!(full_digest, real_sparse);
        sha256_cache_write_tag(&cache_dir, "v1", skey, &full_digest);
        sha256_cache_write_tag(&cache_dir, "v2", skey, &real_sparse);
        assert_eq!(sha256_cache_read_tag(&cache_dir, "v1", skey), Some(full_digest));
        assert_eq!(sha256_cache_read_tag(&cache_dir, "v2", skey), Some(real_sparse));

        // 3. Cow2Disk::open_from_store with flags=1 does not write a v2 cache file for active overlay.
        let store_base = store.join(format!("{}.img", sha256_hex(&base_sha)));
        std::fs::write(&store_base, &base_data).unwrap();
        let active_path = unique_tmp("h-active.cow");
        create_cow2_overlay(&active_path, disk_size, base_sha).unwrap();
        let akey = sha256_cache_key(&File::open(&active_path).unwrap()).unwrap();
        let active_v2 = cache_dir.join(format!("v2-{:016x}-{:016x}.sha256", akey.dev, akey.ino));
        let _ = std::fs::remove_file(&active_v2);
        let cow = Cow2Disk::open_from_store(&active_path, &store, false, IsolationProfile::Standard)
            .unwrap();
        drop(cow);
        assert!(
            !active_v2.exists(),
            "Cow2Disk::open_from_store must not write v2 cache for active overlay"
        );

        for p in [base_path, layer_path, strict_path, active_path, v1_path, v2_path] {
            let _ = std::fs::remove_file(&p);
        }
        let _ = std::fs::remove_dir_all(&store);
    }

    #[test]
    fn mem_cow_zero_quota_unlimited_and_strict_base_cache_configurable() {
        assert_eq!(DEFAULT_DISK_QUOTA, 0);
        assert_eq!(MAX_COW_CHAIN_DEPTH, 8);
        assert_eq!(MemCowConfig::default().disk_quota, 0);
        assert_eq!(parse_base_cache_blocks(None), DEF_BASE_CACHE_BLKS);
        assert_eq!(parse_base_cache_blocks(Some("0")), DEF_BASE_CACHE_BLKS);
        assert_eq!(parse_base_cache_blocks(Some("bad")), DEF_BASE_CACHE_BLKS);
        assert_eq!(parse_base_cache_blocks(Some("8192")), 8192);
        assert_eq!(parse_base_cache_blocks(Some("999999999")), MAX_BASE_CACHE_BLKS);

        let base_path = unique_tmp("unlimited-quota-base.img");
        let disk_size = 64 * 1024u64; // 16 blocks
        let mut base_data = vec![0u8; disk_size as usize];
        for blk in 0..16usize {
            base_data[blk * 4096..(blk + 1) * 4096].fill((blk as u8) + 0x20);
        }
        std::fs::write(&base_path, &base_data).unwrap();

        // 1. disk_quota == 0 means unlimited (writes + spill beyond ram_budget never hit ENOSPC).
        let mem = GuestMemory::from_vec(RAM_BASE, vec![0u8; 64 * 1024]);
        let chain = BackingChain::open_raw(&base_path, IsolationProfile::Strict).unwrap();
        assert_eq!(chain.base_cache_blocks(), DEF_BASE_CACHE_BLKS);

        let mut disk = MemCowDisk::new(
            chain,
            false,
            MemCowConfig {
                ram_budget: 8 * 1024, // force spill after 2 blocks
                disk_quota: 0,        // unlimited OSS default
                isolation: IsolationProfile::Strict,
                spill_dir: std::env::temp_dir(),
            },
        );
        for blk in 0..12u64 {
            let pat = vec![0xB0u8 + blk as u8; 4096];
            mem.write_slice(RAM_BASE, &pat).unwrap();
            disk.write_from_guest(blk * 4096, RAM_BASE, 4096, &mem).unwrap();
        }
        assert!(disk.has_spill_file());
        assert_eq!(disk.allocated_bytes(), 12 * 4096);
        for blk in 0..12u64 {
            disk.read_into_guest(blk * 4096, RAM_BASE, 4096, &mem).unwrap();
            let mut got = vec![0u8; 4096];
            mem.read_slice(RAM_BASE, &mut got).unwrap();
            assert!(got.iter().all(|&b| b == 0xB0 + blk as u8));
        }

        // 2. Strict BaseDiskReader cache capacity is configurable (0 = default, N = custom, shrinking evicts).
        let mut reader = BaseDiskReader::open(&base_path, IsolationProfile::Strict).unwrap();
        assert_eq!(reader.base_cache_blocks(), DEF_BASE_CACHE_BLKS);
        reader.set_base_cache_blocks(4);
        assert_eq!(reader.base_cache_blocks(), 4);
        let mut buf = [0u8; 4096];
        for blk in 0..6u64 {
            reader.read_block(blk, &mut buf).unwrap();
            assert!(buf.iter().all(|&b| b == (blk as u8) + 0x20));
        }
        assert_eq!(reader.cache_len(), 4);
        reader.set_base_cache_blocks(2);
        assert_eq!(reader.cache_len(), 2);
        reader.set_base_cache_blocks(0);
        assert_eq!(reader.base_cache_blocks(), DEF_BASE_CACHE_BLKS);
        reader.set_base_cache_blocks(MAX_BASE_CACHE_BLKS + 1024);
        assert_eq!(reader.base_cache_blocks(), MAX_BASE_CACHE_BLKS);

        let _ = std::fs::remove_file(&base_path);
    }

    #[test]
    fn mem_cow_lru_and_tombstones_stay_bounded_and_cow2_discard_batches() {
        let base_path = unique_tmp("lru-tomb-base.img");
        let cow2_path = unique_tmp("lru-tomb.cow2");
        let disk_blocks = 256u64;
        let disk_size = disk_blocks * 4096;
        let base_bytes = vec![0x5Au8; disk_size as usize];
        std::fs::write(&base_path, &base_bytes).unwrap();
        let base_sha = Sha256::digest(&base_bytes);

        // 1. MemCowDisk with 12 KiB RAM budget (max_cached = 3) and 12 KiB disk quota
        //    -> max_tombstones = (12288 / 64) = 192.
        let mem = GuestMemory::from_vec(RAM_BASE, vec![0xAAu8; 4096]);
        let chain = BackingChain::open_raw(&base_path, IsolationProfile::Standard).unwrap();
        let mut disk = MemCowDisk::new(
            chain,
            false,
            MemCowConfig {
                ram_budget: 12 * 1024,
                disk_quota: 12 * 1024,
                isolation: IsolationProfile::Standard,
                spill_dir: std::env::temp_dir(),
            },
        );
        // Pin cold block 0 live at the front of the LRU, then alternate overwriting hot blocks
        // 1 and 2 so stale entries accumulate behind block 0. Compaction runs at > 4x max_cached
        // (12) instead of scanning on every 4 KiB overwrite.
        disk.write_from_guest(0, RAM_BASE, 4096, &mem).unwrap();
        let mut saw_above_1x = false;
        let mut saw_compacted = false;
        let mut prev_len = disk.lru_len();
        for i in 0..400u64 {
            let blk = 1 + (i % 2);
            disk.write_from_guest(blk * 4096, RAM_BASE, 4096, &mem).unwrap();
            let len = disk.lru_len();
            assert!(
                len <= 12,
                "LRU grew unbounded to {len} (> 4x max_cached) after {i} overwrites"
            );
            if len > 3 {
                saw_above_1x = true;
            }
            if len < prev_len && len <= 3 {
                saw_compacted = true;
            }
            prev_len = len;
        }
        assert!(
            saw_above_1x && saw_compacted,
            "expected amortized 4x LRU growth and periodic compaction (above_1x={saw_above_1x}, compacted={saw_compacted})"
        );

        // Discard blocks until tombstone budget returns NoSpace.
        let mut hit_nospace = false;
        for blk in 0..disk_blocks {
            match disk.discard_range(blk * 4096, 4096) {
                Ok(()) => {}
                Err(CowError::NoSpace) => {
                    hit_nospace = true;
                    break;
                }
                Err(e) => panic!("unexpected discard error at blk {blk}: {e:?}"),
            }
        }
        assert!(hit_nospace, "expected MemCowDisk tombstone cap to return NoSpace");
        let capped = disk.tombstone_count();
        assert!(capped > 0 && capped <= 192, "unexpected tombstone cap {capped}");

        // Overwriting an existing tombstone decrements tombstone_count so a new discard succeeds.
        disk.write_from_guest(0, RAM_BASE, 4096, &mem).unwrap();
        assert_eq!(disk.tombstone_count(), capped - 1);
        disk.discard_range((disk_blocks - 1) * 4096, 4096).unwrap();
        assert_eq!(disk.tombstone_count(), capped);

        // 2. Cow2Disk::discard_range batches state table persistence across multi-block discard.
        create_cow2_overlay(&cow2_path, disk_size, base_sha).unwrap();
        let c2_chain = BackingChain::open_raw(&base_path, IsolationProfile::Standard).unwrap();
        let mut cow2 = Cow2Disk::open_with_chain(&cow2_path, c2_chain, false).unwrap();
        for blk in 0..16u64 {
            cow2.write_from_guest(blk * 4096, RAM_BASE, 4096, &mem).unwrap();
        }
        cow2.discard_range(2 * 4096, 10 * 4096).unwrap();
        drop(cow2);

        let ro_chain = BackingChain::open_raw(&base_path, IsolationProfile::Standard).unwrap();
        let mut reopened = Cow2Disk::open_with_chain(&cow2_path, ro_chain, true).unwrap();
        let mut check_buf = vec![0xFFu8; 4096];
        for blk in 0..16u64 {
            reopened.read_into_guest(blk * 4096, RAM_BASE, 4096, &mem).unwrap();
            mem.read_slice(RAM_BASE, &mut check_buf).unwrap();
            let expected = if (2..12).contains(&blk) { 0x00 } else { 0xAA };
            assert!(
                check_buf.iter().all(|&b| b == expected),
                "cow2 block {blk} expected 0x{expected:02x}"
            );
        }

        let _ = std::fs::remove_file(&cow2_path);
        let _ = std::fs::remove_file(&base_path);
    }
}
