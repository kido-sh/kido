//! Shared Linux KVM dirty-page tracking, live-migration pre-copy / stop-and-copy
//! finalization, and continuous RAID-1 dirty-epoch helpers reused across ARM64
//! and x86_64 backends.

use std::path::{Path, PathBuf};

use crate::migration::{
    count_dirty_pages, merge_dirty_bitmaps, or_slot_bitmap_into_ram_bitmap, sha256_path,
    MigrationArtifactRef, MigrationDiskDeltaRef, MigrationMetalCheckpointRef, PrecopyConvergence,
    PrecopyDecision, RamCompression, RamStreamStats,
};
use crate::virtio::metal::{KMST_BAR4_FILE_NAME, KMST_FILE_NAME};

/// Maximum 64-bit bitmap words cleared per `KVM_CLEAR_DIRTY_LOG` ioctl
/// (`65_536 * 64 = 4_194_304` pages = 16 GiB at 4 KiB pages, well under `u32::MAX`).
pub const MAX_DIRTY_CLEAR_CHUNK_WORDS: usize = 65_536;

/// Returns the inclusive `(first_word, last_word)` indices containing at least one
/// set bit within `[0..total_pages)` of `bitmap`, or `None` when no in-range page
/// is dirty. Trailing bits beyond `total_pages` are masked out.
#[inline]
pub fn bitmap_nonzero_word_bounds(bitmap: &[u64], total_pages: usize) -> Option<(usize, usize)> {
    if total_pages == 0 || bitmap.is_empty() {
        return None;
    }
    let full_words = (total_pages / 64).min(bitmap.len());
    let tail_bits = total_pages % 64;
    let tail_word = if tail_bits != 0 && full_words < bitmap.len() {
        bitmap[full_words] & ((1u64 << tail_bits) - 1)
    } else {
        0
    };
    let mut bounds: Option<(usize, usize)> = None;
    for (w_idx, &word) in bitmap[..full_words].iter().enumerate() {
        if word != 0 {
            bounds = Some(bounds.map_or((w_idx, w_idx), |(first, _)| (first, w_idx)));
        }
    }
    if tail_word != 0 {
        bounds = Some(bounds.map_or((full_words, full_words), |(first, _)| (first, full_words)));
    }
    bounds
}

/// Bounded word/page range for a single `KVM_CLEAR_DIRTY_LOG` ioctl call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirtyClearChunk {
    pub word_start: usize,
    pub word_end: usize,
    pub first_page: u64,
    pub num_pages: u32,
}

/// Partitions `[first_word..=last_word]` into bounded `KVM_CLEAR_DIRTY_LOG` chunks
/// with zero allocations and strict bounds/overflow checks, without borrowing the
/// underlying bitmap slice so callers can pass `&mut bm[chunk.word_start..=chunk.word_end]`.
pub fn for_each_dirty_clear_chunk(
    first_word: usize,
    last_word: usize,
    slot_pages: usize,
    max_chunk_words: usize,
    mut on_chunk: impl FnMut(DirtyClearChunk) -> Result<(), String>,
) -> Result<(), String> {
    if max_chunk_words == 0 {
        return Err("dirty log clear chunk size must be non-zero".to_string());
    }
    if slot_pages == 0 || first_word > last_word {
        return Ok(());
    }
    let mut cur_w = first_word;
    loop {
        let first_page_usize = cur_w
            .checked_mul(64)
            .ok_or_else(|| "dirty log clear first_page overflows usize".to_string())?;
        if first_page_usize >= slot_pages {
            return Ok(());
        }
        let end_w = cur_w.saturating_add(max_chunk_words - 1).min(last_word);
        let remaining = slot_pages - first_page_usize;
        let chunk_pages = (end_w - cur_w + 1)
            .checked_mul(64)
            .map_or(remaining, |cap| cap.min(remaining));
        let num_pages = u32::try_from(chunk_pages)
            .map_err(|_| "dirty log clear range overflows u32".to_string())?;
        let first_page = u64::try_from(first_page_usize)
            .map_err(|_| "dirty log clear first_page overflows u64".to_string())?;
        on_chunk(DirtyClearChunk { word_start: cur_w, word_end: end_w, first_page, num_pages })?;
        match end_w.checked_add(1) {
            Some(next_w) if next_w <= last_word => cur_w = next_w,
            _ => return Ok(()),
        }
    }
}

/// Visits maximal contiguous dirty page spans `[start_page, end_page)` across
/// `bitmap[first_word..=last_word]`, coalescing runs across 64-bit word boundaries
/// and masking out any trailing bits at or beyond `total_pages`.
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
pub fn for_each_dirty_page_span(
    bitmap: &[u64],
    first_word: usize,
    last_word: usize,
    total_pages: usize,
    mut on_span: impl FnMut(usize, usize),
) {
    if bitmap.is_empty() || total_pages == 0 || first_word > last_word || first_word >= bitmap.len() {
        return;
    }
    let end_word = last_word.min(bitmap.len() - 1);
    let mut span: Option<(usize, usize)> = None;
    for (rel_idx, &bitmap_word) in bitmap[first_word..=end_word].iter().enumerate() {
        let Some(word_base) = (first_word + rel_idx).checked_mul(64) else { break };
        if word_base >= total_pages {
            break;
        }
        let rem_pages = total_pages - word_base;
        let mut word = if rem_pages >= 64 { bitmap_word } else { bitmap_word & ((1u64 << rem_pages) - 1) };
        if word == 0 {
            if let Some((s, e)) = span.take() {
                on_span(s, e);
            }
            continue;
        }
        while word != 0 {
            let tz = word.trailing_zeros() as usize;
            let page = word_base + tz;
            let run = (word >> tz).trailing_ones() as usize;
            let run_end = page + run;
            match span {
                Some((s, e)) if e == page => span = Some((s, run_end)),
                Some((s, e)) => {
                    on_span(s, e);
                    span = Some((page, run_end));
                }
                None => span = Some((page, run_end)),
            }
            word = if tz + run >= 64 { 0 } else { word & !(((1u64 << run) - 1) << tz) };
        }
    }
    if let Some((s, e)) = span {
        on_span(s, e);
    }
}

/// Validates guest RAM alignment and multi-slot `(gpa, host_offset, byte_len)`
/// bounds before enabling KVM dirty-page tracking.
pub fn validate_dirty_slot_regions(
    ram_len: usize,
    page_size: usize,
    regions: &[(u64, usize, usize)],
) -> Result<(), String> {
    if page_size == 0 || !page_size.is_power_of_two() || !ram_len.is_multiple_of(page_size) {
        return Err("guest RAM size is not aligned to host page size".to_string());
    }
    for (slot_idx, &(gpa, host_off, byte_len)) in regions.iter().enumerate() {
        if !byte_len.is_multiple_of(page_size) {
            return Err(format!("KVM memslot {slot_idx} length {byte_len:#x} not page aligned"));
        }
        if !host_off.is_multiple_of(page_size) {
            return Err(format!("KVM memslot {slot_idx} host offset {host_off:#x} not page aligned"));
        }
        if host_off.checked_add(byte_len).is_none_or(|end| end > ram_len) {
            return Err(format!(
                "KVM memslot {slot_idx} range [{host_off:#x}..+{byte_len:#x}) exceeds guest RAM {ram_len:#x}"
            ));
        }
        if gpa.checked_add(byte_len as u64).is_none() {
            return Err(format!(
                "KVM memslot {slot_idx} GPA range [{gpa:#x}..+{byte_len:#x}) overflows u64"
            ));
        }
    }
    Ok(())
}

/// Multi-slot dirty-bitmap harvest accumulator that retains already-harvested dirty bits
/// across partial-slot or mid-chunk ioctl failures so retries never drop dirty pages.
#[allow(dead_code)]
pub struct DirtyHarvestAccumulator {
    slot_bitmaps: Vec<Vec<u64>>,
    pending_harvest: Vec<u64>,
}

#[allow(dead_code)]
impl DirtyHarvestAccumulator {
    pub fn empty() -> Self {
        Self {
            slot_bitmaps: Vec::new(),
            pending_harvest: Vec::new(),
        }
    }

    pub fn new(total_pages: usize, slot_page_counts: &[usize]) -> Self {
        let slot_bitmaps = slot_page_counts
            .iter()
            .map(|&pages| vec![0u64; pages.div_ceil(64)])
            .collect();
        Self {
            slot_bitmaps,
            pending_harvest: vec![0u64; total_pages.div_ceil(64)],
        }
    }

    pub fn clear(&mut self) {
        self.slot_bitmaps.clear();
        self.pending_harvest.clear();
    }

    #[cfg(test)]
    pub fn pending_bitmap(&self) -> &[u64] {
        &self.pending_harvest
    }

    /// Harvests dirty bitmaps across all `regions`, OR-ing every slot's dirty bits into
    /// `self.pending_harvest` BEFORE clearing that slot or proceeding to the next slot.
    /// If any `get_slot` or `clear_chunk` ioctl fails partway through, all previously
    /// observed dirty bits remain durably stored in `self.pending_harvest` for the next
    /// successful harvest call.
    pub fn harvest<GetSlot, ClearChunk, Aux>(
        &mut self,
        regions: &[(u64, usize, usize)],
        host_page_size: usize,
        manual_dirty_clear: bool,
        mut get_slot: GetSlot,
        mut clear_chunk: ClearChunk,
        harvest_aux: Aux,
    ) -> Result<Vec<u64>, String>
    where
        GetSlot: FnMut(u32, &mut [u64]) -> Result<(), String>,
        ClearChunk: FnMut(u32, DirtyClearChunk, &mut [u64]) -> Result<(), String>,
        Aux: FnOnce(&mut [u64]),
    {
        if self.slot_bitmaps.len() != regions.len() {
            return Err("KVM dirty tracker slot layout mismatch".to_string());
        }
        for (slot_idx, &(_gpa, host_off, byte_len)) in regions.iter().enumerate() {
            let slot_pages = byte_len / host_page_size;
            let bm = &mut self.slot_bitmaps[slot_idx];
            if bm.len() != slot_pages.div_ceil(64) {
                return Err("KVM dirty tracker slot bitmap size mismatch".to_string());
            }
            bm.fill(0);
            get_slot(slot_idx as u32, bm)?;

            // Accumulate harvested bits into durable pending_harvest BEFORE clearing any
            // chunk or moving to the next slot so partial-slot errors never lose dirty pages.
            or_slot_bitmap_into_ram_bitmap(
                &mut self.pending_harvest,
                bm,
                host_off / host_page_size,
                slot_pages,
            );

            if manual_dirty_clear {
                if let Some((first_w, last_w)) = bitmap_nonzero_word_bounds(bm, slot_pages) {
                    for_each_dirty_clear_chunk(
                        first_w,
                        last_w,
                        slot_pages,
                        MAX_DIRTY_CLEAR_CHUNK_WORDS,
                        |chunk| {
                            clear_chunk(
                                slot_idx as u32,
                                chunk,
                                &mut bm[chunk.word_start..=chunk.word_end],
                            )
                        },
                    )?;
                }
            }
        }
        harvest_aux(&mut self.pending_harvest);
        let words = self.pending_harvest.len();
        Ok(std::mem::replace(
            &mut self.pending_harvest,
            vec![0u64; words],
        ))
    }
}

/// Durable live-migration pre-copy session state that retains harvested dirty bitmaps in
/// `pending_dirty` across failed pre-copy rounds and failed finalize attempts until the
/// exported stream or manifest actually commits, and tracks incremental COW3 disk anchors
/// and deltas exported during live pre-copy rounds so paused finalize only exports the
/// final increment since the last anchor.
#[allow(dead_code)]
pub struct PrecopySessionState {
    pub next_round: u32,
    pub convergence: PrecopyConvergence,
    pub compression: RamCompression,
    pub ram_streams: Vec<MigrationArtifactRef>,
    pending_dirty: Option<Vec<u64>>,
    disk_precopy: bool,
    disk_bundle_dir: Option<PathBuf>,
    disk_anchors: Vec<u64>,
    last_exported_disk_anchor: Option<u64>,
    disk_deltas: Vec<MigrationDiskDeltaRef>,
}

#[allow(dead_code)]
impl PrecopySessionState {
    pub fn new(convergence: PrecopyConvergence, compression: RamCompression) -> Self {
        Self {
            next_round: 0,
            convergence,
            compression,
            ram_streams: Vec::new(),
            pending_dirty: None,
            disk_precopy: false,
            disk_bundle_dir: None,
            disk_anchors: Vec::new(),
            last_exported_disk_anchor: None,
            disk_deltas: Vec::new(),
        }
    }

    pub fn with_disk_precopy(mut self, enabled: bool) -> Self {
        self.disk_precopy = enabled;
        self
    }

    pub fn pending_dirty(&self) -> Option<&[u64]> {
        self.pending_dirty.as_deref()
    }

    pub fn last_disk_anchor(&self) -> Option<u64> {
        self.last_exported_disk_anchor
    }

    pub fn disk_deltas(&self) -> &[MigrationDiskDeltaRef] {
        &self.disk_deltas
    }

    pub fn record_disk_anchor(&mut self, anchor_snap_id: u64) {
        if anchor_snap_id != 0 && !self.disk_anchors.contains(&anchor_snap_id) {
            self.disk_anchors.push(anchor_snap_id);
        }
    }

    pub fn record_disk_precopy_round(
        &mut self,
        bundle_dir: PathBuf,
        anchor_snap_id: u64,
        delta_ref: MigrationDiskDeltaRef,
    ) {
        if self.disk_bundle_dir.is_none() {
            self.disk_bundle_dir = Some(bundle_dir);
        }
        self.record_disk_anchor(anchor_snap_id);
        self.last_exported_disk_anchor = Some(anchor_snap_id);
        self.disk_deltas.push(delta_ref);
    }

    /// Disables incremental disk pre-copy for the remainder of this session after a
    /// per-round disk export failure so `MIGRATE_FINALIZE` falls back to a full parent-0
    /// export while preserving all committed RAM rounds and tracked temporary anchors.
    pub fn fallback_disk_precopy_to_full(&mut self) {
        self.disk_precopy = false;
        self.last_exported_disk_anchor = None;
        self.disk_deltas.clear();
    }

    pub fn take_disk_anchors(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.disk_anchors)
    }

    /// Returns `(last_anchor_snap_id, precopy_disk_deltas)` when the session previously
    /// exported incremental COW3 deltas into the same directory as `finalize_dir`.
    pub fn matching_disk_precopy_anchor(
        &self,
        finalize_dir: &Path,
    ) -> Option<(u64, Vec<MigrationDiskDeltaRef>)> {
        let last_anchor = self.last_disk_anchor()?;
        if last_anchor == 0 || self.disk_deltas.is_empty() {
            return None;
        }
        let prev_dir = self.disk_bundle_dir.as_deref()?;
        if crate::migration::same_dir_inode(prev_dir, finalize_dir) {
            Some((last_anchor, self.disk_deltas.clone()))
        } else {
            None
        }
    }

    /// Merges a freshly harvested dirty bitmap into `pending_dirty` via bitwise OR and
    /// returns the full accumulated union since the last committed round.
    pub fn merge_harvested_dirty(&mut self, harvested: &[u64]) -> &[u64] {
        match self.pending_dirty {
            Some(ref mut acc) => {
                if acc.len() < harvested.len() {
                    acc.resize(harvested.len(), 0);
                }
                merge_dirty_bitmaps(acc, harvested);
            }
            None => {
                self.pending_dirty = Some(harvested.to_vec());
            }
        }
        self.pending_dirty.as_deref().unwrap()
    }

    /// Executes a single pre-copy round while preserving any harvested dirty bits in
    /// `pending_dirty` if `export_delta` fails, clearing `pending_dirty` ONLY after the
    /// stream is written, verified, and appended to `ram_streams`.
    pub fn run_round_with<H, E0, ED>(
        &mut self,
        total_pages: usize,
        filename: String,
        harvest: H,
        export_full: E0,
        export_delta: ED,
    ) -> Result<(u64, RamStreamStats, PrecopyDecision), String>
    where
        H: FnOnce() -> Result<Vec<u64>, String>,
        E0: FnOnce(RamCompression) -> Result<RamStreamStats, String>,
        ED: FnOnce(&[u64], u32, RamCompression) -> Result<RamStreamStats, String>,
    {
        let round = self.next_round;
        let compression = self.compression;
        let (dirty_pages, stats) = if round == 0 {
            // Clear dirty logs BEFORE reading round-0 full sparse RAM so concurrent
            // guest/DMA writes during this stream are captured in round 1.
            let _ = harvest()?;
            let s = export_full(compression)?;
            (s.data_pages, s)
        } else {
            let harvested = harvest()?;
            // Merge harvested dirty bits BEFORE any fallible export I/O so an error
            // (ENOSPC/EDQUOT/EIO/sync failure) never loses dirty pages on retry or finalize.
            let union_bitmap = self.merge_harvested_dirty(&harvested);
            let dirty = count_dirty_pages(union_bitmap, total_pages);
            let s = export_delta(union_bitmap, round, compression)?;
            (dirty, s)
        };
        let decision = self.convergence.record_round(dirty_pages, stats.bytes_written);
        self.ram_streams.push(MigrationArtifactRef {
            filename,
            byte_len: stats.bytes_written,
            sha256: stats.file_sha256,
        });
        self.pending_dirty = None;
        self.next_round = round.saturating_add(1);
        Ok((dirty_pages, stats, decision))
    }

    /// Harvests final dirty bits and merges them into `pending_dirty` BEFORE the final
    /// stop-and-copy RAM export so any earlier failed pre-copy round (or failed finalize
    /// retry) is included in the union.
    pub fn prepare_finalize_bitmap<H>(&mut self, harvest: H) -> Result<&[u64], String>
    where
        H: FnOnce() -> Result<Vec<u64>, String>,
    {
        let harvested = harvest()?;
        Ok(self.merge_harvested_dirty(&harvested))
    }

    pub fn clear_pending_dirty(&mut self) {
        self.pending_dirty = None;
    }
}

/// Resolves `(byte_len, file_sha256)` for a freshly exported `KC3DLT01` delta, using the
/// writer's in-memory raw file SHA-256 directly when present (0 disk re-reads) and falling
/// back to `sha256_path` only for multi-MiB streams that exceeded the in-memory cap.
#[allow(dead_code)]
pub fn finalize_disk_delta_ref(
    filename: String,
    disk_path: &Path,
    stats: &crate::virtio::cow3::DeltaExportStats,
) -> Result<MigrationDiskDeltaRef, String> {
    let (byte_len, sha256) = match stats.file_sha256 {
        Some(digest) => (stats.bytes_written, digest),
        None => sha256_path(disk_path)?,
    };
    Ok(MigrationDiskDeltaRef {
        filename,
        byte_len,
        sha256,
        base_sha256: stats.base_sha256,
        source_snap_id: stats.source_snap_id,
        parent_snap_id: stats.parent_snap_id,
        disk_bytes: stats.disk_bytes,
    })
}

/// Best-effort cleanup of temporary COW3 migration anchor snapshots without ever deleting
/// the live disk's currently active snapshot. Returns any anchor IDs that could not yet be
/// retired (still active or delete error) so callers can retain ownership across retries.
#[allow(dead_code)]
pub fn cleanup_migration_disk_anchors(
    root_blk: Option<&crate::virtio::blk::VirtioBlk>,
    anchors: &[u64],
) -> Vec<u64> {
    if anchors.is_empty() {
        return Vec::new();
    }
    let Some(blk) = root_blk else {
        return anchors.iter().copied().filter(|&id| id != 0).collect();
    };
    if !blk.is_cow3() || blk.is_read_only() {
        return anchors.iter().copied().filter(|&id| id != 0).collect();
    }
    let active = blk.cow3_active_snap_id();
    let mut unretired = Vec::new();
    for &snap_id in anchors {
        if snap_id == 0 {
            continue;
        }
        if active == Some(snap_id) || blk.delete_cow3_snapshot(snap_id).is_err() {
            unretired.push(snap_id);
        }
    }
    unretired
}

/// RAII staging guard for live GPU checkpoint files written during `MIGRATE_FINALIZE`.
///
/// GPU files are checkpointed into an isolated `0700` temp subdirectory inside `dir` so
/// failures during checkpointing, RAM/disk export, or manifest encoding never delete or
/// overwrite pre-existing committed GPU files in `dir`. Call [`Self::publish`] right before
/// committing `migration.kmig` and [`Self::finish_committed`] immediately after.
#[allow(dead_code)]
pub struct MigrationMetalCleanupGuard {
    stage_dir: Option<PathBuf>,
    target_dir: Option<PathBuf>,
    dormant_cleanup_dir: Option<PathBuf>,
}

#[allow(dead_code)]
impl MigrationMetalCleanupGuard {
    pub fn none() -> Self {
        Self {
            stage_dir: None,
            target_dir: None,
            dormant_cleanup_dir: None,
        }
    }

    fn staged(stage_dir: PathBuf, target_dir: PathBuf) -> Self {
        Self {
            stage_dir: Some(stage_dir),
            target_dir: Some(target_dir),
            dormant_cleanup_dir: None,
        }
    }

    fn dormant(target_dir: PathBuf) -> Self {
        Self {
            stage_dir: None,
            target_dir: None,
            dormant_cleanup_dir: Some(target_dir),
        }
    }

    /// Publishes staged `metal-state.kmst` and `metal-bar4.shm` atomically into the target
    /// bundle directory. No-op when no GPU checkpoint was staged.
    pub fn publish(&mut self) -> Result<(), String> {
        let (Some(stage_dir), Some(target_dir)) = (self.stage_dir.as_ref(), self.target_dir.as_ref())
        else {
            return Ok(());
        };
        let src_state = stage_dir.join(KMST_FILE_NAME);
        let src_bar4 = stage_dir.join(KMST_BAR4_FILE_NAME);
        let dst_state = target_dir.join(KMST_FILE_NAME);
        let dst_bar4 = target_dir.join(KMST_BAR4_FILE_NAME);
        std::fs::rename(&src_state, &dst_state).map_err(|e| {
            format!(
                "publish live GPU checkpoint '{}' -> '{}': {e}",
                src_state.display(),
                dst_state.display()
            )
        })?;
        if let Err(e) = std::fs::rename(&src_bar4, &dst_bar4) {
            return Err(format!(
                "publish live GPU checkpoint '{}' -> '{}': {e}",
                src_bar4.display(),
                dst_bar4.display()
            ));
        }
        if let Ok(d) = std::fs::File::open(target_dir) {
            let _ = d.sync_all();
        }
        let _ = std::fs::remove_dir_all(stage_dir);
        self.stage_dir = None;
        self.target_dir = None;
        Ok(())
    }

    /// Completes post-commit cleanup once `migration.kmig` has been atomically written.
    /// Removes stale pre-existing GPU files only when the newly committed bundle is dormant.
    pub fn finish_committed(&mut self) {
        if let Some(dir) = self.dormant_cleanup_dir.take() {
            let _ = std::fs::remove_file(dir.join(KMST_FILE_NAME));
            let _ = std::fs::remove_file(dir.join(KMST_BAR4_FILE_NAME));
        }
        self.stage_dir = None;
        self.target_dir = None;
    }
}

impl Drop for MigrationMetalCleanupGuard {
    fn drop(&mut self) {
        if let Some(stage_dir) = self.stage_dir.take() {
            let _ = std::fs::remove_dir_all(stage_dir);
        }
    }
}

/// Invokes live GPU checkpointing for `MIGRATE_FINALIZE` into an isolated `0700` staging
/// subdirectory of `dir`, returning authenticated `metal-state.kmst` + `metal-bar4.shm`
/// artifact refs and an armed staging guard when active, or `Ok((None, dormant_guard))`
/// when dormant. Fails closed and cleans only the staging subdirectory on any error,
/// leaving any previously committed bundle in `dir` intact.
#[allow(dead_code)]
pub fn checkpoint_metal_for_migration_with(
    dir: &Path,
    run_ckpt: impl FnOnce(&Path, bool) -> Result<bool, String>,
) -> Result<(Option<MigrationMetalCheckpointRef>, MigrationMetalCleanupGuard), String> {
    use std::os::unix::fs::DirBuilderExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static STAGE_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let stage_dir = dir.join(format!(".mig-gpu-{}-{seq}.tmp", std::process::id()));
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(&stage_dir).map_err(|e| {
        format!(
            "create migration GPU staging dir '{}': {e}",
            stage_dir.display()
        )
    })?;
    let guard = MigrationMetalCleanupGuard::staged(stage_dir.clone(), dir.to_path_buf());
    let wrote = run_ckpt(&stage_dir, true).map_err(|e| format!("checkpoint live GPU state: {e}"))?;
    if !wrote {
        drop(guard);
        return Ok((None, MigrationMetalCleanupGuard::dormant(dir.to_path_buf())));
    }
    let state_path = stage_dir.join(KMST_FILE_NAME);
    let bar4_path = stage_dir.join(KMST_BAR4_FILE_NAME);
    let (state_len, state_sha) = sha256_path(&state_path)
        .map_err(|e| format!("hash live GPU checkpoint {KMST_FILE_NAME}: {e}"))?;
    let (bar4_len, bar4_sha) = sha256_path(&bar4_path)
        .map_err(|e| format!("hash live GPU checkpoint {KMST_BAR4_FILE_NAME}: {e}"))?;
    Ok((
        Some(MigrationMetalCheckpointRef {
            state: MigrationArtifactRef {
                filename: KMST_FILE_NAME.to_string(),
                byte_len: state_len,
                sha256: state_sha,
            },
            bar4: MigrationArtifactRef {
                filename: KMST_BAR4_FILE_NAME.to_string(),
                byte_len: bar4_len,
                sha256: bar4_sha,
            },
        }),
        guard,
    ))
}

/// Executes paused state preparation (device quiesce plus vGIC/ITS table flushes into guest
/// RAM) strictly BEFORE harvesting dirty bitmaps and exporting guest RAM, then invokes the
/// returned state encoder with the exported page count.
#[cfg_attr(
    not(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64"))),
    allow(dead_code)
)]
pub(crate) fn run_paused_state_before_ram_export<R, F>(
    prepare_state: impl FnOnce() -> Result<F, String>,
    export_ram: impl FnOnce() -> Result<(u64, R), String>,
) -> Result<(R, Vec<u8>), String>
where
    F: FnOnce(u64) -> Result<Vec<u8>, String>,
{
    let encode_state = prepare_state()?;
    let (exported_pages, ram_res) = export_ram()?;
    let state_blob = encode_state(exported_pages)?;
    Ok((ram_res, state_blob))
}

#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")))]
mod linux_kvm {
    use std::os::unix::io::{AsRawFd, RawFd};
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use kvm_bindings::{
        kvm_ioeventfd, kvm_ioeventfd_flag_nr_deassign, kvm_userspace_memory_region, KVMIO,
    };
    use kvm_ioctls::VmFd;

    use super::{
        checkpoint_metal_for_migration_with, cleanup_migration_disk_anchors,
        finalize_disk_delta_ref, validate_dirty_slot_regions, DirtyHarvestAccumulator,
        MigrationMetalCleanupGuard, PrecopySessionState,
    };
    use crate::memory::{host_page_size, GuestMemory};
    use crate::metrics::VmRuntimeClock;
    use crate::migration::{
        export_ram_dirty_round, export_ram_from_guest_memory, format_hex32, merge_dirty_bitmaps,
        normalize_dir_path, parse_precopy_start_options, same_dir_inode, sha256_path,
        validate_control_output_file, MigrationArtifactRef, MigrationDiskDeltaRef,
        MigrationHostProfile, MigrationManifest, PrecopyConvergence, RamCompression,
        MIGRATION_FILE_NAME,
    };
    use crate::raid1::{
        capture_epoch_ram_under_pause, capture_metal_checkpoint_for_epoch,
        cleanup_stopped_raid1_session, finalize_captured_epoch, parse_raid1_start_arg,
        Raid1EpochSession,
    };
    use crate::snapshot::{
        current_host_page_size, validate_snapshot_dir, HotSet, DEFAULT_HOTSET_MAX_BYTES,
        HOTSET_FILE_NAME, MAX_HOTSET_EXTENTS,
    };
    use crate::virtio::blk::VirtioBlk;
    use crate::virtio::metal::VirtioMetal;
    use crate::virtio::vsock::VirtioVsock;

    pub const KVM_MEM_LOG_DIRTY_PAGES: u32 = 1 << 0;
    const KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2: libc::c_ulong = 168;
    const KVM_DIRTY_LOG_MANUAL_PROTECT_ENABLE: u64 = 1 << 0;
    pub const KVM_CHECK_EXTENSION: libc::Ioctl = 0x0000_ae03u32 as libc::Ioctl;
    const KVM_GET_DIRTY_LOG: libc::Ioctl = 0x4010_ae42u32 as libc::Ioctl;
    pub const KVM_ENABLE_CAP: libc::Ioctl = 0x4068_aea3u32 as libc::Ioctl;
    const KVM_CLEAR_DIRTY_LOG: libc::Ioctl = 0xc018_aec0u32 as libc::Ioctl;
    const KVM_IOEVENTFD_IOCTL: libc::c_ulong = (1u64 << 30)
        | ((std::mem::size_of::<kvm_ioeventfd>() as u64) << 16)
        | ((KVMIO as u64) << 8)
        | 0x79;
    const _: () = assert!(std::mem::size_of::<kvm_ioeventfd>() == 64);

    /// Shared Linux KVM `KVM_IOEVENTFD` backend for VirtIO MMIO queue notify doorbells.
    pub struct KvmQueueNotifyIoevent {
        vm: Arc<VmFd>,
    }

    impl KvmQueueNotifyIoevent {
        pub fn new(vm: Arc<VmFd>) -> Self {
            Self { vm }
        }
    }

    impl crate::pci::QueueNotifyIoevent for KvmQueueNotifyIoevent {
        fn register_mmio(&self, gpa: u64, fd: RawFd) -> Result<(), String> {
            let req = kvm_ioeventfd {
                datamatch: 0,
                addr: gpa,
                len: 0,
                fd,
                flags: 0,
                ..Default::default()
            };
            let rc = unsafe { libc::ioctl(self.vm.as_raw_fd(), KVM_IOEVENTFD_IOCTL as _, &req) };
            if rc == 0 {
                Ok(())
            } else {
                Err(format!(
                    "KVM_IOEVENTFD assign gpa={gpa:#x}: {}",
                    std::io::Error::last_os_error()
                ))
            }
        }

        fn unregister_mmio(&self, gpa: u64, fd: RawFd) -> Result<(), String> {
            let req = kvm_ioeventfd {
                datamatch: 0,
                addr: gpa,
                len: 0,
                fd,
                flags: 1u32 << kvm_ioeventfd_flag_nr_deassign,
                ..Default::default()
            };
            let rc = unsafe { libc::ioctl(self.vm.as_raw_fd(), KVM_IOEVENTFD_IOCTL as _, &req) };
            if rc == 0 {
                Ok(())
            } else {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOENT) {
                    return Ok(());
                }
                Err(format!("KVM_IOEVENTFD deassign gpa={gpa:#x}: {err}"))
            }
        }
    }

    #[repr(C)]
    pub struct KvmEnableCap {
        pub cap: u32,
        pub flags: u32,
        pub args: [u64; 4],
        pub pad: [u8; 64],
    }

    #[repr(C)]
    struct KvmDirtyLog {
        slot: u32,
        padding1: u32,
        dirty_bitmap: *mut libc::c_void,
    }

    #[repr(C)]
    struct KvmClearDirtyLog {
        slot: u32,
        num_pages: u32,
        first_page: u64,
        dirty_bitmap: *mut libc::c_void,
    }

    const _: () = {
        assert!(std::mem::size_of::<KvmEnableCap>() == 0x68);
        assert!(std::mem::size_of::<KvmDirtyLog>() == 0x10);
        assert!(std::mem::size_of::<KvmClearDirtyLog>() == 0x18);
    };

    pub fn enable_manual_dirty_log_protect(vm: &VmFd) -> bool {
        let cap_bits = unsafe {
            libc::ioctl(vm.as_raw_fd(), KVM_CHECK_EXTENSION, KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2)
        };
        if cap_bits <= 0 || ((cap_bits as u64) & KVM_DIRTY_LOG_MANUAL_PROTECT_ENABLE) == 0 {
            return false;
        }
        let enable = KvmEnableCap {
            cap: KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2 as u32,
            flags: 0,
            args: [KVM_DIRTY_LOG_MANUAL_PROTECT_ENABLE, 0, 0, 0],
            pad: [0u8; 64],
        };
        unsafe { libc::ioctl(vm.as_raw_fd(), KVM_ENABLE_CAP, &enable) == 0 }
    }

    pub fn set_user_memory_region_retry(vm: &VmFd, region: kvm_userspace_memory_region) -> Result<(), String> {
        loop {
            match unsafe { vm.set_user_memory_region(region) } {
                Ok(()) => return Ok(()),
                Err(e) if e.errno() == libc::EINTR => continue,
                Err(e) => return Err(format!(
                    "KVM_SET_USER_MEMORY_REGION(slot={}, flags={:#x}): {e}", region.slot, region.flags
                )),
            }
        }
    }

    fn retry_ioctl(mut f: impl FnMut() -> libc::c_int, label: impl FnOnce(std::io::Error) -> String) -> Result<(), String> {
        loop {
            if f() == 0 {
                return Ok(());
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINTR) {
                return Err(label(err));
            }
        }
    }

    pub fn ioctl_get_dirty_log(vm: &VmFd, slot: u32, bitmap: &mut [u64]) -> Result<(), String> {
        let log = KvmDirtyLog { slot, padding1: 0, dirty_bitmap: bitmap.as_mut_ptr().cast() };
        retry_ioctl(
            || unsafe { libc::ioctl(vm.as_raw_fd(), KVM_GET_DIRTY_LOG, &log) },
            |err| format!("KVM_GET_DIRTY_LOG(slot={slot}): {err}"),
        )
    }

    pub fn ioctl_clear_dirty_log(
        vm: &VmFd, slot: u32, first_page: u64, num_pages: u32, sub_bitmap: &mut [u64],
    ) -> Result<(), String> {
        let mut clear = KvmClearDirtyLog {
            slot, num_pages, first_page, dirty_bitmap: sub_bitmap.as_mut_ptr().cast(),
        };
        retry_ioctl(
            || unsafe { libc::ioctl(vm.as_raw_fd(), KVM_CLEAR_DIRTY_LOG, &mut clear) },
            |err| format!("KVM_CLEAR_DIRTY_LOG(slot={slot}, first={first_page}, n={num_pages}): {err}"),
        )
    }

    /// Per-VM vCPU snapshot capture handshake embedded inside arch-specific pause state.
    pub struct VcpuCaptureState<T> {
        pub capture_epoch: u64,
        pub captured: usize,
        pub snaps: Vec<Option<Result<T, String>>>,
    }

    impl<T> VcpuCaptureState<T> {
        pub fn new(num_vcpus: usize) -> Self {
            Self { capture_epoch: 0, captured: 0, snaps: (0..num_vcpus).map(|_| None).collect() }
        }
    }

    /// Signals all parked vCPU threads to capture their arch-specific register state
    /// and collects the ordered `Vec<T>`, failing cleanly if the VM shuts down mid-capture.
    pub fn trigger_vcpu_snapshot_capture<S, T>(
        pause_sync: &(Mutex<S>, Condvar),
        num_vcpus: usize,
        shutdown: &AtomicBool,
        op_name: &str,
        mut access: impl FnMut(&mut S) -> &mut VcpuCaptureState<T>,
    ) -> Result<Vec<T>, String> {
        let (mu, cv) = pause_sync;
        let mut st = mu.lock().unwrap();
        {
            let cap = access(&mut st);
            cap.capture_epoch = cap.capture_epoch.wrapping_add(1).max(1);
            cap.captured = 0;
            cap.snaps.fill_with(|| None);
        }
        cv.notify_all();
        while access(&mut st).captured < num_vcpus && !shutdown.load(Ordering::Acquire) {
            st = cv.wait_timeout(st, Duration::from_millis(10)).unwrap().0;
        }
        if shutdown.load(Ordering::Acquire) {
            return Err(format!("VM shut down during {op_name}"));
        }
        let mut out = Vec::with_capacity(num_vcpus);
        for (idx, slot) in access(&mut st).snaps.iter_mut().enumerate() {
            match slot.take() {
                Some(Ok(v)) => out.push(v),
                Some(Err(e)) => return Err(format!("capture vcpu{idx}: {e}")),
                None => return Err(format!("missing vcpu{idx} snapshot")),
            }
        }
        Ok(out)
    }

    pub fn export_cow3_delta_cmd(
        root_blk: Option<&Arc<VirtioBlk>>,
        arg: &str,
        is_paused: bool,
    ) -> Result<String, String> {
        if !is_paused {
            return Err("VM must be paused before COW3_EXPORT_DELTA".to_string());
        }
        let blk = root_blk.ok_or_else(|| "VM has no root disk attached".to_string())?;
        let s = blk.handle_export_delta_cmd(arg)?;
        Ok(format!(
            "{{\"source_snap_id\":{},\"parent_snap_id\":{},\"extent_count\":{},\"data_blocks\":{},\"tombstone_blocks\":{},\"bytes\":{},\"stream_sha256\":\"{}\"}}",
            s.source_snap_id, s.parent_snap_id, s.extent_count, s.data_blocks, s.tombstone_blocks,
            s.bytes_written, format_hex32(&s.stream_sha256)
        ))
    }

    struct GuestDirtyTrackState {
        enabled: bool,
        acc: DirtyHarvestAccumulator,
        vsock: Option<Arc<VirtioVsock>>,
    }

    /// Manages multi-slot KVM guest RAM dirty-page logging (`KVM_MEM_LOG_DIRTY_PAGES`,
    /// `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2`, `KVM_GET_DIRTY_LOG`, `KVM_CLEAR_DIRTY_LOG`)
    /// merged atomically with `GuestMemory`'s lock-free `DmaDirtyTracker` and optional
    /// `vhost-vsock` dirty tracking.
    pub struct KvmGuestDirtyTracker {
        vm: Arc<VmFd>,
        mem: Arc<GuestMemory>,
        host_page_size: usize,
        manual_dirty_clear: bool,
        state: Mutex<GuestDirtyTrackState>,
    }

    impl KvmGuestDirtyTracker {
        pub fn new(vm: Arc<VmFd>, mem: Arc<GuestMemory>, manual_dirty_clear: bool) -> Self {
            Self {
                vm,
                mem,
                host_page_size: host_page_size(),
                manual_dirty_clear,
                state: Mutex::new(GuestDirtyTrackState {
                    enabled: false,
                    acc: DirtyHarvestAccumulator::empty(),
                    vsock: None,
                }),
            }
        }

        pub fn attach_vsock(&self, vsock: Option<Arc<VirtioVsock>>) {
            self.state.lock().unwrap().vsock = vsock;
        }

        fn make_region(&self, slot: usize, gpa: u64, off: usize, len: usize, flags: u32) -> kvm_userspace_memory_region {
            kvm_userspace_memory_region {
                slot: slot as u32, flags, guest_phys_addr: gpa, memory_size: len as u64,
                userspace_addr: unsafe { self.mem.host_ptr().add(off) } as u64,
            }
        }

        fn clear_slot_dirty_flags(&self, regions: &[(u64, usize, usize)]) -> Option<String> {
            let mut first_err: Option<String> = None;
            for (slot_idx, &(gpa, host_off, byte_len)) in regions.iter().enumerate() {
                if let Err(e) = set_user_memory_region_retry(&self.vm, self.make_region(slot_idx, gpa, host_off, byte_len, 0)) {
                    first_err.get_or_insert(e);
                }
            }
            first_err
        }

        /// Enables KVM dirty-page logging on all guest RAM memslots and activates
        /// `GuestMemory`'s host-side `DmaDirtyTracker`. Returns `true` when
        /// `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2` incremental clearing is active.
        pub fn enable_dirty_tracking(&self) -> Result<bool, String> {
            let mut st = self.state.lock().unwrap();
            if st.enabled {
                return Ok(self.manual_dirty_clear);
            }
            let regions = self.mem.regions();
            validate_dirty_slot_regions(self.mem.len(), self.host_page_size, &regions)?;
            let mut slot_page_counts = Vec::with_capacity(regions.len());
            for (slot_idx, &(gpa, host_off, byte_len)) in regions.iter().enumerate() {
                let region = self.make_region(slot_idx, gpa, host_off, byte_len, KVM_MEM_LOG_DIRTY_PAGES);
                if let Err(e) = set_user_memory_region_retry(&self.vm, region) {
                    let _ = self.clear_slot_dirty_flags(&regions[..slot_idx]);
                    return Err(e);
                }
                slot_page_counts.push(byte_len / self.host_page_size);
            }
            self.mem.enable_dma_dirty_tracking();
            let _ = self.mem.swap_dma_dirty_pages();
            if let Some(ref vsock) = st.vsock {
                if let Err(e) = vsock.enable_dirty_log(&self.mem) {
                    self.mem.disable_dma_dirty_tracking();
                    let _ = self.clear_slot_dirty_flags(&regions);
                    return Err(e);
                }
            }
            let total_pages = self.mem.len() / self.host_page_size;
            st.acc = DirtyHarvestAccumulator::new(total_pages, &slot_page_counts);
            st.enabled = true;
            Ok(self.manual_dirty_clear)
        }

        /// Harvests and clears KVM dirty logs (via `KVM_CLEAR_DIRTY_LOG` when
        /// `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2` is active, or automatic clear via
        /// `KVM_GET_DIRTY_LOG`) and atomically merges `DmaDirtyTracker::swap_dirty_pages()`.
        /// Preserves already-harvested slot/chunk dirty bits across partial-slot ioctl
        /// failures inside `st.acc` so retries never drop dirty pages.
        /// Must be called strictly BEFORE reading guest RAM pages for a pre-copy round.
        pub fn harvest_dirty_bitmap(&self) -> Result<Vec<u64>, String> {
            let mut st = self.state.lock().unwrap();
            if !st.enabled {
                return Err("KVM dirty tracking is not enabled".to_string());
            }
            let regions = self.mem.regions();
            let vm = &self.vm;
            let mem = &self.mem;
            let host_page_size = self.host_page_size;
            let manual_clear = self.manual_dirty_clear;
            let GuestDirtyTrackState { acc, vsock, .. } = &mut *st;
            acc.harvest(
                &regions,
                host_page_size,
                manual_clear,
                |slot, bm| ioctl_get_dirty_log(vm, slot, bm),
                |slot, chunk, sub_bm| {
                    ioctl_clear_dirty_log(vm, slot, chunk.first_page, chunk.num_pages, sub_bm)
                },
                |pending| {
                    // Swap host DMA dirty bits strictly before returning so concurrent host writes
                    // during the upcoming RAM read set fresh bits for the next round.
                    let dma_dirty = mem.swap_dma_dirty_pages();
                    merge_dirty_bitmaps(pending, &dma_dirty);
                    if let Some(ref v) = vsock {
                        v.harvest_dirty_into_ram_bitmap(mem, host_page_size, pending);
                    }
                },
            )
        }

        /// Disables KVM dirty-page logging on all guest RAM memslots and turns off
        /// `DmaDirtyTracker` and `vhost-vsock` dirty logging. Safe when already disabled.
        pub fn disable_dirty_tracking(&self) -> Result<(), String> {
            let mut st = self.state.lock().unwrap();
            if !st.enabled {
                return Ok(());
            }
            self.mem.disable_dma_dirty_tracking();
            let mut first_err: Option<String> = None;
            if let Some(ref vsock) = st.vsock {
                if let Err(e) = vsock.disable_dirty_log() {
                    first_err = Some(e);
                }
            }
            let regions = self.mem.regions();
            if let Some(e) = self.clear_slot_dirty_flags(&regions) {
                first_err.get_or_insert(e);
            }
            st.acc.clear();
            st.enabled = false;
            first_err.map_or(Ok(()), Err)
        }
    }

    /// Configuration for constructing `KvmLiveSessionManager`.
    pub struct KvmLiveSessionConfig {
        pub dirty_tracker: Arc<KvmGuestDirtyTracker>,
        pub mem: Arc<GuestMemory>,
        pub root_blk: Option<Arc<VirtioBlk>>,
        pub metal: Option<Arc<VirtioMetal>>,
        pub num_vcpus: usize,
        pub allow_snapshot: bool,
        pub snapshot_block_reason: Option<&'static str>,
        pub shutdown: Arc<AtomicBool>,
        pub alive: Arc<(Mutex<usize>, Condvar)>,
    }

    /// Orchestrates live-migration pre-copy rounds, stop-and-copy finalization, and
    /// continuous RAID-1 dirty-epoch captures on top of `KvmGuestDirtyTracker`.
    pub struct KvmLiveSessionManager {
        cfg: KvmLiveSessionConfig,
        precopy: Mutex<Option<PrecopySessionState>>,
        raid1: Mutex<Option<Raid1EpochSession>>,
    }

    impl Drop for KvmLiveSessionManager {
        fn drop(&mut self) {
            if let Ok(mut guard) = self.precopy.lock() {
                if let Some(mut sess) = guard.take() {
                    let anchors = sess.take_disk_anchors();
                    cleanup_migration_disk_anchors(self.cfg.root_blk.as_deref(), &anchors);
                }
            }
        }
    }

    impl KvmLiveSessionManager {
        pub fn new(cfg: KvmLiveSessionConfig) -> Self {
            Self { cfg, precopy: Mutex::new(None), raid1: Mutex::new(None) }
        }

        fn ensure_allowed_and_running(&self, blocked_msg: &str) -> Result<(), String> {
            if !self.cfg.allow_snapshot {
                return Err(self
                    .cfg
                    .snapshot_block_reason
                    .unwrap_or(blocked_msg)
                    .to_string());
            }
            if self.cfg.shutdown.load(Ordering::Acquire) {
                return Err("VM is shutting down".to_string());
            }
            Ok(())
        }

        fn verify_all_vcpus_alive(&self) -> Result<(), String> {
            let expected_alive = *self.cfg.alive.0.lock().unwrap();
            if expected_alive != self.cfg.num_vcpus {
                return Err(format!("expected {} live vCPU threads, found {expected_alive}", self.cfg.num_vcpus));
            }
            Ok(())
        }

        fn check_metal_checkpointable(&self) -> Result<(), String> {
            if let Some(ref metal) = self.cfg.metal { metal.can_checkpoint()?; }
            Ok(())
        }

        fn quiesce_metal_for_checkpoint(&self) -> Result<(), String> {
            if let Some(ref metal) = self.cfg.metal {
                metal.drain_prewarmed_pool();
                metal.quiesce_for_snapshot()?;
                metal.can_checkpoint()?;
            }
            Ok(())
        }

        pub fn migrate_precopy_start(&self, arg: Option<&str>) -> Result<String, String> {
            self.ensure_allowed_and_running("cannot migrate VM with live virtio-fs shares")?;
            let opts = parse_precopy_start_options(arg)?;
            let cfg = opts.convergence;
            let mut guard = self.precopy.lock().unwrap();
            let raid1_guard = self.raid1.lock().unwrap();
            if raid1_guard.is_some() {
                return Err("cannot start migration pre-copy while RAID1 epoch session is active".to_string());
            }
            if guard.is_some() {
                return Err("migration pre-copy session is already active".to_string());
            }
            let manual_clear = self.cfg.dirty_tracker.enable_dirty_tracking()?;
            *guard = Some(
                PrecopySessionState::new(PrecopyConvergence::new(cfg), opts.compression)
                    .with_disk_precopy(opts.disk_precopy),
            );
            Ok(format!(
                "{{\"manual_dirty_clear\":{manual_clear},\"page_size\":{},\"ram_size\":{},\"max_rounds\":{},\"target_dirty_bytes\":{},\"min_progress_pct\":{},\"max_stall_rounds\":{},\"compression\":\"{}\",\"disk_precopy\":{}}}",
                current_host_page_size(), self.cfg.mem.len(), cfg.max_rounds,
                cfg.target_dirty_bytes, cfg.min_progress_pct, cfg.max_stall_rounds,
                opts.compression.as_str(), opts.disk_precopy,
            ))
        }

        pub fn migrate_precopy_round(&self, arg: &str) -> Result<String, String> {
            if self.cfg.shutdown.load(Ordering::Acquire) {
                return Err("VM is shutting down".to_string());
            }
            let out_path = validate_control_output_file(arg, "KIDORAM1 pre-copy round")?;
            let filename = out_path.file_name().and_then(|s| s.to_str())
                .ok_or_else(|| "invalid pre-copy output filename".to_string())?.to_string();
            let mut guard = self.precopy.lock().unwrap();
            let Some(session) = guard.as_mut() else {
                return Err("no active pre-copy session; call MIGRATE_PRECOPY_START first".to_string());
            };
            let page_sz = host_page_size();
            let total_pages = self.cfg.mem.len() / page_sz;
            let (dirty_pages, stats, decision) = session.run_round_with(
                total_pages,
                filename,
                || self.cfg.dirty_tracker.harvest_dirty_bitmap(),
                |compression| export_ram_from_guest_memory(&self.cfg.mem, &out_path, compression),
                |bitmap, round, compression| {
                    export_ram_dirty_round(
                        &self.cfg.mem,
                        bitmap,
                        page_sz,
                        round,
                        &out_path,
                        compression,
                    )
                },
            )?;

            // Incrementally pre-copy COW3 disk changes alongside RAM rounds ONLY when
            // explicitly opted in via `MIGRATE_PRECOPY_START {"disk_precopy":true}` and
            // the disk is a non-ephemeral writable COW3 overlay. Ephemeral overlays keep
            // `dirty` across commits and would re-export 100% each round; per-round disk
            // export errors fall back cleanly to a full parent-0 finalize export without
            // desynchronizing the already-committed RAM round or leaking snapshot anchors.
            let mut disk_json = String::new();
            if session.disk_precopy {
                if let Some(ref blk) = self.cfg.root_blk {
                    if blk.is_cow3() && !blk.is_read_only() && !blk.is_cow3_ephemeral_overlay() {
                        if let Some(raw_round_dir) = out_path.parent() {
                            let round_dir = normalize_dir_path(raw_round_dir);
                            let dir_ok = session
                                .disk_bundle_dir
                                .as_deref()
                                .is_none_or(|prev| same_dir_inode(prev, round_dir));
                            if dir_ok {
                                let disk_name = format!("disk-r{}.kc3d", stats.round_index);
                                let disk_path = round_dir.join(&disk_name);
                                let parent_anchor = session.last_disk_anchor().unwrap_or(0);
                                let mut export_started = false;
                                let disk_round_res: Result<MigrationDiskDeltaRef, String> = (|| {
                                    let anchor_id = blk.commit_cow3_snapshot()?;
                                    // Record the temporary anchor immediately so abort/drop/finalize
                                    // always cleans it up even if the live export below fails.
                                    session.record_disk_anchor(anchor_id);
                                    let disk_stats = blk.export_cow3_snapshot_delta_live(
                                        anchor_id,
                                        parent_anchor,
                                        &disk_path,
                                    )?;
                                    export_started = true;
                                    let delta_ref = finalize_disk_delta_ref(
                                        disk_name.clone(),
                                        &disk_path,
                                        &disk_stats,
                                    )?;
                                    session.record_disk_precopy_round(
                                        round_dir.to_path_buf(),
                                        anchor_id,
                                        delta_ref.clone(),
                                    );
                                    Ok(delta_ref)
                                })();
                                match disk_round_res {
                                    Ok(delta_ref) => {
                                        disk_json = format!(
                                            ",\"disk_delta\":\"{}\",\"disk_bytes\":{},\"disk_source_snap\":{},\"disk_parent_snap\":{}",
                                            delta_ref.filename,
                                            delta_ref.byte_len,
                                            delta_ref.source_snap_id,
                                            delta_ref.parent_snap_id,
                                        );
                                    }
                                    Err(e) => {
                                        if export_started {
                                            let _ = std::fs::remove_file(&disk_path);
                                        }
                                        for prev in &session.disk_deltas {
                                            let _ = std::fs::remove_file(round_dir.join(&prev.filename));
                                        }
                                        let anchors = session.take_disk_anchors();
                                        let unretired =
                                            cleanup_migration_disk_anchors(Some(blk), &anchors);
                                        session.fallback_disk_precopy_to_full();
                                        for id in unretired {
                                            session.record_disk_anchor(id);
                                        }
                                        eprintln!(
                                            "kido-vmm: disk pre-copy round {} failed ({e}); falling back to full finalize disk export",
                                            stats.round_index
                                        );
                                        disk_json = ",\"disk_precopy_fallback\":true".to_string();
                                    }
                                }
                            }
                        }
                    }
                }
            }

            Ok(format!(
                "{{\"round\":{},\"dirty_pages\":{dirty_pages},\"data_pages\":{},\"zero_pages\":{},\"extent_count\":{},\"bytes\":{},\"decision\":\"{}\",\"sha256\":\"{}\"{disk_json}}}",
                stats.round_index, stats.data_pages, stats.zero_pages, stats.extent_count,
                stats.bytes_written, decision.as_str(), format_hex32(&stats.file_sha256)
            ))
        }

        pub fn migrate_precopy_abort(&self) -> Result<(), String> {
            let mut guard = self.precopy.lock().unwrap();
            let raid1_guard = self.raid1.lock().unwrap();
            if let Some(mut sess) = guard.take() {
                let anchors = sess.take_disk_anchors();
                cleanup_migration_disk_anchors(self.cfg.root_blk.as_deref(), &anchors);
                if raid1_guard.is_none() {
                    self.cfg.dirty_tracker.disable_dirty_tracking()
                } else {
                    Ok(())
                }
            } else {
                Ok(())
            }
        }

        fn write_optional_hotset(&self, dir: &Path) -> Result<Option<MigrationArtifactRef>, String> {
            let extents = self.cfg.mem.collect_hot_extents(DEFAULT_HOTSET_MAX_BYTES, MAX_HOTSET_EXTENTS);
            if extents.is_empty() { return Ok(None); }
            let path = dir.join(HOTSET_FILE_NAME);
            HotSet { extents }.write_to_file(&path)?;
            let (byte_len, sha256) = sha256_path(&path)?;
            Ok(Some(MigrationArtifactRef { filename: HOTSET_FILE_NAME.to_string(), byte_len, sha256 }))
        }

        fn export_optional_disk_delta(
            &self,
            dir: &Path,
            parent_snap_id: u64,
        ) -> Result<Option<MigrationDiskDeltaRef>, String> {
            let Some(ref blk) = self.cfg.root_blk else { return Ok(None) };
            if !blk.is_cow3() { return Ok(None); }
            let disk_name = "disk.kc3d";
            let disk_path = dir.join(disk_name);
            let stats = blk.export_cow3_delta(parent_snap_id, &disk_path)?;
            Ok(Some(finalize_disk_delta_ref(
                disk_name.to_string(),
                &disk_path,
                &stats,
            )?))
        }

        pub fn migrate_finalize<F>(
            &self, arg: &str, is_paused: &mut bool, clock: &mut VmRuntimeClock,
            host_profile: MigrationHostProfile,
            mut pause_vm: impl FnMut(&mut bool, &mut VmRuntimeClock),
            prepare_state: impl FnOnce() -> Result<F, String>,
        ) -> Result<String, String>
        where
            F: FnOnce(u64) -> Result<Vec<u8>, String>,
        {
            self.ensure_allowed_and_running("cannot migrate VM with live virtio-fs shares")?;
            let dir = validate_snapshot_dir(arg)?;
            self.check_metal_checkpointable()?;
            if !*is_paused {
                pause_vm(is_paused, clock);
                if !*is_paused { return Err("failed to pause VM for MIGRATE_FINALIZE".to_string()); }
            }
            self.quiesce_metal_for_checkpoint()?;
            self.verify_all_vcpus_alive()?;

            // Checkpoint live VirtioMetal GPU state into `dir` BEFORE exporting RAM/manifest so
            // any active-GPU checkpoint failure fails closed cleanly with zero dropped GPU state.
            let (metal_ckpt, mut metal_guard) = match self.cfg.metal {
                Some(ref metal) => checkpoint_metal_for_migration_with(&dir, |d, durable| {
                    metal.checkpoint_to_dir(d, durable)
                })?,
                None => (None, MigrationMetalCleanupGuard::none()),
            };

            let final_ram_name = "ram-final.kram";
            let final_ram_path = dir.join(final_ram_name);
            let page_sz = host_page_size();
            let mut pg = self.precopy.lock().unwrap();
            let has_raid1 = self.raid1.lock().unwrap().is_some();

            // Prepare paused device/vGIC/ITS state STRICTLY BEFORE harvesting dirty bitmaps and
            // exporting guest RAM so KVM table flushes (VGIC SAVE_PENDING_TABLES / ITS SAVE_TABLES)
            // are captured in both the final dirty bitmap and the exported RAM stream.
            // State is embedded in migration.kmig with state_sha256 (extracted by apply-ram
            // --state-out); do not emit a redundant loose state.bin file in the bundle directory.
            let ((mut ram_streams, final_stats), state_blob) =
                super::run_paused_state_before_ram_export(prepare_state, || {
                    let (streams, stats) = match pg.as_mut() {
                        Some(sess) if sess.next_round > 0 => {
                            let round_idx = sess.next_round;
                            let compression = sess.compression;
                            let union_bitmap = sess.prepare_finalize_bitmap(|| {
                                self.cfg.dirty_tracker.harvest_dirty_bitmap()
                            })?;
                            let stats = export_ram_dirty_round(
                                &self.cfg.mem,
                                union_bitmap,
                                page_sz,
                                round_idx,
                                &final_ram_path,
                                compression,
                            )?;
                            (sess.ram_streams.clone(), stats)
                        }
                        other => {
                            let compression = other
                                .as_ref()
                                .map_or(RamCompression::RleZero, |s| s.compression);
                            let stats = export_ram_from_guest_memory(
                                &self.cfg.mem,
                                &final_ram_path,
                                compression,
                            )?;
                            (Vec::new(), stats)
                        }
                    };
                    Ok((stats.data_pages, (streams, stats)))
                })?;
            ram_streams.push(MigrationArtifactRef {
                filename: final_ram_name.to_string(), byte_len: final_stats.bytes_written, sha256: final_stats.file_sha256,
            });
            let hotset_ref = self.write_optional_hotset(&dir)?;
            let (disk_parent_anchor, precopy_disk_deltas) = pg
                .as_ref()
                .and_then(|s| s.matching_disk_precopy_anchor(&dir))
                .unwrap_or((0, Vec::new()));
            let disk_delta_ref = self.export_optional_disk_delta(&dir, disk_parent_anchor)?;

            let manifest = MigrationManifest::new(
                host_profile, self.cfg.mem.len() as u64, self.cfg.num_vcpus as u32,
                state_blob, ram_streams, disk_delta_ref, hotset_ref,
            )?
            .with_metal_checkpoint(metal_ckpt.clone())
            .with_precopy_disk_deltas(precopy_disk_deltas);
            // Validate & encode manifest BEFORE publishing staged GPU files so any encode
            // error leaves pre-existing committed GPU files in `dir` untouched.
            let _ = manifest.encode()?;
            metal_guard.publish()?;
            let manifest_sha = manifest.write_to_file(&dir.join(MIGRATION_FILE_NAME))?;
            // Commit succeeded: remove stale dormant GPU files if applicable, retire temporary
            // COW3 pre-copy anchors, clear pre-copy session, and turn off dirty tracking.
            metal_guard.finish_committed();
            if let Some(mut sess) = pg.take() {
                let anchors = sess.take_disk_anchors();
                cleanup_migration_disk_anchors(self.cfg.root_blk.as_deref(), &anchors);
                if !has_raid1 {
                    let _ = self.cfg.dirty_tracker.disable_dirty_tracking();
                }
            }
            let metal_fields = match metal_ckpt {
                Some(ref mc) => format!(
                    ",\"has_metal_checkpoint\":true,\"metal_state\":\"{}\",\"metal_bar4\":\"{}\"",
                    mc.state.filename, mc.bar4.filename
                ),
                None => ",\"has_metal_checkpoint\":false".to_string(),
            };
            Ok(format!(
                "{{\"manifest\":\"{MIGRATION_FILE_NAME}\",\"final_ram\":\"{final_ram_name}\",\"final_data_pages\":{},\"final_zero_pages\":{},\"manifest_sha256\":\"{}\"{metal_fields}}}",
                final_stats.data_pages, final_stats.zero_pages, format_hex32(&manifest_sha)
            ))
        }

        pub fn raid1_epoch_start(&self, arg: Option<&str>) -> Result<String, String> {
            self.ensure_allowed_and_running("cannot run RAID1 epoch capture with live virtio-fs shares")?;
            let max_retained = parse_raid1_start_arg(arg)?;
            let precopy_guard = self.precopy.lock().unwrap();
            let mut guard = self.raid1.lock().unwrap();
            if precopy_guard.is_some() {
                return Err("cannot start RAID1 epoch session while migration pre-copy is active".to_string());
            }
            if guard.is_some() {
                return Err("RAID1 epoch session is already active".to_string());
            }
            let sess = Raid1EpochSession::new(max_retained)?;
            let manual_clear = self.cfg.dirty_tracker.enable_dirty_tracking()?;
            if let Err(e) = self.cfg.dirty_tracker.harvest_dirty_bitmap() {
                let _ = self.cfg.dirty_tracker.disable_dirty_tracking();
                return Err(e);
            }
            *guard = Some(sess);
            Ok(format!(
                "{{\"epoch_id\":0,\"manual_dirty_clear\":{manual_clear},\"page_size\":{},\"ram_size\":{},\"max_retained_epochs\":{max_retained}}}",
                current_host_page_size(), self.cfg.mem.len(),
            ))
        }

        pub fn raid1_epoch_capture<F>(
            &self, arg: &str, is_paused: &mut bool, clock: &mut VmRuntimeClock,
            mut pause_vm: impl FnMut(&mut bool, &mut VmRuntimeClock),
            mut resume_vm: impl FnMut(&mut bool, &mut VmRuntimeClock),
            prepare_state: impl FnOnce() -> Result<F, String>,
        ) -> Result<String, String>
        where
            F: FnOnce(u64) -> Result<Vec<u8>, String>,
        {
            self.ensure_allowed_and_running("cannot run RAID1 epoch capture with live virtio-fs shares")?;
            let dir = validate_snapshot_dir(arg)?;
            let mut sess_guard = self.raid1.lock().unwrap();
            let Some(session) = sess_guard.as_mut() else {
                return Err("no active RAID1 epoch session; call RAID1_EPOCH_START first".to_string());
            };
            let epoch_id = session.next_epoch_id;
            let _ = session.current_round_index_u32()?;
            let _ = epoch_id.checked_add(1).ok_or_else(|| "RAID1 epoch_id overflow".to_string())?;
            let prev_snap_id = session.anchors.parent_snap_id();
            let total_start = Instant::now();
            let ram_path = dir.join(format!("epoch-{epoch_id}.kram"));
            let page_sz = host_page_size();
            self.check_metal_checkpointable()?;

            let was_paused = *is_paused;
            let pause_start = Instant::now();
            if !was_paused {
                pause_vm(is_paused, clock);
                if !*is_paused { return Err("failed to pause VM for RAID1_EPOCH_CAPTURE".to_string()); }
            }
            let captured_res = (|| -> Result<_, String> {
                self.quiesce_metal_for_checkpoint()?;
                self.verify_all_vcpus_alive()?;
                // Capture live GPU checkpoint while paused and quiesced so GPU state stays
                // strictly consistent with guest RAM and device state (fails closed on error).
                let captured_metal = capture_metal_checkpoint_for_epoch(
                    self.cfg.metal.as_deref(),
                    &dir,
                    epoch_id,
                )?;
                // Prepare paused device/vGIC/ITS state STRICTLY BEFORE harvesting dirty bitmaps
                // and capturing epoch RAM so KVM table flushes into guest RAM are included in
                // the epoch bitmap and RAM delta.
                let ((dirty_pages, captured_ram), state_blob) =
                    super::run_paused_state_before_ram_export(prepare_state, || {
                        // Harvest and immediately merge into session.pending_dirty_bitmap before
                        // any fallible operation so a failed capture never drops dirty RAM pages.
                        let bitmap = self.cfg.dirty_tracker.harvest_dirty_bitmap()?;
                        let (dirty_pages, captured_ram) = capture_epoch_ram_under_pause(
                            session,
                            &bitmap,
                            &self.cfg.mem,
                            page_sz,
                            &ram_path,
                        )?;
                        Ok((dirty_pages, (dirty_pages, captured_ram)))
                    })?;
                // Commit CoW3 anchor last inside the pause so earlier errors leave no anchor.
                let committed_snap_id = match self.cfg.root_blk {
                    Some(ref blk) if blk.is_cow3() => Some(blk.commit_cow3_snapshot()?),
                    _ => None,
                };
                Ok((dirty_pages, captured_ram, captured_metal, state_blob, committed_snap_id))
            })();
            if !was_paused && *is_paused {
                resume_vm(is_paused, clock);
            }
            let pause_us = pause_start.elapsed().as_micros() as u64;
            let (dirty_pages, captured_ram, captured_metal, state_blob, committed_snap_id) =
                captured_res?;
            finalize_captured_epoch(
                session, &dir, self.cfg.mem.len() as u64, page_sz, dirty_pages, captured_ram,
                captured_metal, &state_blob, self.cfg.root_blk.as_deref(), prev_snap_id,
                committed_snap_id, pause_us, total_start,
            )
        }

        pub fn raid1_epoch_stop(&self) -> Result<(), String> {
            let precopy_guard = self.precopy.lock().unwrap();
            let Some(mut sess) = self.raid1.lock().unwrap().take() else { return Ok(()) };
            cleanup_stopped_raid1_session(&mut sess, self.cfg.root_blk.as_deref());
            if precopy_guard.is_none() {
                self.cfg.dirty_tracker.disable_dirty_tracking()
            } else {
                Ok(())
            }
        }
    }

    pub struct KvmMigrationControlHandlers<'a> {
        pub sessions: &'a KvmLiveSessionManager,
        pub root_blk: Option<&'a Arc<VirtioBlk>>,
        pub do_migrate_finalize: &'a dyn Fn(&str, &mut bool, &mut VmRuntimeClock) -> Result<String, String>,
        pub do_raid1_epoch_capture: &'a dyn Fn(&str, &mut bool, &mut VmRuntimeClock) -> Result<String, String>,
    }

    fn reply_json(res: Result<String, String>) -> String {
        res.map_or_else(crate::format_control_err, |json| format!("OK {json}\n"))
    }

    fn reply_ok(res: Result<(), String>) -> String {
        res.map_or_else(crate::format_control_err, |()| "OK\n".to_string())
    }

    pub fn try_dispatch_kvm_migration_command(
        trimmed: &str,
        is_paused: &mut bool,
        vm_clock: &mut VmRuntimeClock,
        h: &KvmMigrationControlHandlers<'_>,
    ) -> Option<(String, Duration)> {
        let short = Duration::from_secs(5);
        let long = Duration::from_secs(300);
        if let Some(arg) = trimmed.strip_prefix("COW3_EXPORT_DELTA ") {
            Some((reply_json(export_cow3_delta_cmd(h.root_blk, arg, *is_paused)), long))
        } else if trimmed == "MIGRATE_PRECOPY_START" {
            Some((reply_json(h.sessions.migrate_precopy_start(None)), short))
        } else if let Some(cfg) = trimmed.strip_prefix("MIGRATE_PRECOPY_START ") {
            Some((reply_json(h.sessions.migrate_precopy_start(Some(cfg))), short))
        } else if let Some(path) = trimmed.strip_prefix("MIGRATE_PRECOPY_ROUND ") {
            Some((reply_json(h.sessions.migrate_precopy_round(path)), long))
        } else if trimmed == "MIGRATE_PRECOPY_ABORT" {
            Some((reply_ok(h.sessions.migrate_precopy_abort()), short))
        } else if let Some(dir) = trimmed.strip_prefix("MIGRATE_FINALIZE ") {
            Some((reply_json((h.do_migrate_finalize)(dir, is_paused, vm_clock)), long))
        } else if trimmed == "RAID1_EPOCH_START" {
            Some((reply_json(h.sessions.raid1_epoch_start(None)), short))
        } else if let Some(cfg) = trimmed.strip_prefix("RAID1_EPOCH_START ") {
            Some((reply_json(h.sessions.raid1_epoch_start(Some(cfg))), short))
        } else if let Some(dir) = trimmed.strip_prefix("RAID1_EPOCH_CAPTURE ") {
            Some((reply_json((h.do_raid1_epoch_capture)(dir, is_paused, vm_clock)), long))
        } else if trimmed == "RAID1_EPOCH_STOP" {
            Some((reply_ok(h.sessions.raid1_epoch_stop()), short))
        } else {
            None
        }
    }
}

#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")))]
pub use linux_kvm::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitmap_nonzero_word_bounds_handles_empty_full_and_partial_tail() {
        assert_eq!(bitmap_nonzero_word_bounds(&[], 64), None);
        assert_eq!(bitmap_nonzero_word_bounds(&[0, 0, 0], 192), None);
        assert_eq!(bitmap_nonzero_word_bounds(&[u64::MAX], 0), None);
        // Trailing bits beyond total_pages must be ignored.
        assert_eq!(bitmap_nonzero_word_bounds(&[0, 1u64 << 10], 70), None);
        assert_eq!(bitmap_nonzero_word_bounds(&[0, 1u64 << 5], 70), Some((1, 1)));
        assert_eq!(bitmap_nonzero_word_bounds(&[0, 1u64 << 63, 0, 1u64, 0], 320), Some((1, 3)));
        // Exact 64-page boundary and single-bit tail word boundary.
        assert_eq!(bitmap_nonzero_word_bounds(&[1u64 << 63], 64), Some((0, 0)));
        assert_eq!(bitmap_nonzero_word_bounds(&[0, 1u64 << 1], 65), None);
        assert_eq!(bitmap_nonzero_word_bounds(&[0, 1u64 << 0], 65), Some((1, 1)));
        // Oversized bitmap slice beyond total_pages.div_ceil(64) must not be scanned.
        assert_eq!(bitmap_nonzero_word_bounds(&[0, 0, u64::MAX], 128), None);
    }

    #[test]
    fn dirty_clear_chunk_batches_and_clamps_trailing_pages() {
        let mut chunks = Vec::new();
        for_each_dirty_clear_chunk(1, 5, 340, 2, |c| { chunks.push(c); Ok(()) }).unwrap();
        assert_eq!(
            chunks,
            vec![
                DirtyClearChunk { word_start: 1, word_end: 2, first_page: 64, num_pages: 128 },
                DirtyClearChunk { word_start: 3, word_end: 4, first_page: 192, num_pages: 128 },
                DirtyClearChunk { word_start: 5, word_end: 5, first_page: 320, num_pages: 20 },
            ]
        );
        let mut empty = Vec::new();
        for_each_dirty_clear_chunk(4, 2, 512, 64, |c| { empty.push(c); Ok(()) }).unwrap();
        for_each_dirty_clear_chunk(0, 0, 0, 64, |c| { empty.push(c); Ok(()) }).unwrap();
        for_each_dirty_clear_chunk(8, 10, 512, 64, |c| { empty.push(c); Ok(()) }).unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn dirty_clear_chunk_rejects_zero_chunk_and_overflow_and_propagates_err() {
        assert!(for_each_dirty_clear_chunk(0, 1, 128, 0, |_| Ok(())).unwrap_err().contains("non-zero"));
        assert!(for_each_dirty_clear_chunk(usize::MAX, usize::MAX, usize::MAX, 1, |_| Ok(()))
            .unwrap_err()
            .contains("overflows"));

        let mut seen = 0usize;
        let err_cb = for_each_dirty_clear_chunk(0, 3, 256, 1, |_| {
            seen += 1;
            if seen == 2 { Err("ioctl failed".to_string()) } else { Ok(()) }
        })
        .unwrap_err();
        assert_eq!((seen, err_cb.as_str()), (2, "ioctl failed"));

        #[cfg(target_pointer_width = "64")]
        {
            let huge_pages = (u32::MAX as usize) + 128;
            let huge_words = huge_pages / 64;
            let err_u32 =
                for_each_dirty_clear_chunk(0, huge_words, huge_pages, huge_words + 1, |_| Ok(()))
                    .unwrap_err();
            assert!(err_u32.contains("overflows u32"));
        }
    }

    #[test]
    fn for_each_dirty_page_span_coalesces_across_word_boundaries_and_bounds_tail() {
        let bm = [0u64, (1u64 << 0) | (1u64 << 1) | (1u64 << 63), u64::MAX, 0b1011u64 | (1u64 << 60)];
        let mut spans = Vec::new();
        // total_pages = 196 => word 3 keeps only low 4 bits (pages 192, 193, 195); bit 60 ignored.
        for_each_dirty_page_span(&bm, 1, 3, 196, |s, e| spans.push((s, e)));
        assert_eq!(spans, vec![(64, 66), (127, 194), (195, 196)]);

        // Word-boundary 2-page bridge (bit 63 -> bit 0 of next word) and clamped last_word.
        let bridge = [1u64 << 63, 1u64 << 0];
        let mut bridge_spans = Vec::new();
        for_each_dirty_page_span(&bridge, 0, 99, 128, |s, e| bridge_spans.push((s, e)));
        assert_eq!(bridge_spans, vec![(63, 65)]);

        let mut empty = Vec::new();
        for_each_dirty_page_span(&bm, 3, 1, 196, |s, e| empty.push((s, e)));
        for_each_dirty_page_span(&bm, 10, 12, 196, |s, e| empty.push((s, e)));
        for_each_dirty_page_span(&bm, 0, 3, 0, |s, e| empty.push((s, e)));
        assert!(empty.is_empty());
    }

    #[test]
    fn validate_dirty_slot_regions_checks_alignment_bounds_and_overflow() {
        let page = 4096usize;
        let ok = [(0x0u64, 0usize, 0x2000usize), (0x1_0000_0000u64, 0x2000, 0x4000)];
        assert!(validate_dirty_slot_regions(0x6000, page, &ok).is_ok());
        assert!(validate_dirty_slot_regions(0x6000, 0, &ok).is_err());
        assert!(validate_dirty_slot_regions(0x6000, 3000, &ok).is_err());
        assert!(validate_dirty_slot_regions(0x5000, page, &ok).is_err());
        assert!(validate_dirty_slot_regions(0x6000, page, &[(0, 0, 0x1800)]).is_err());
        assert!(validate_dirty_slot_regions(0x6000, page, &[(0, 0x100, 0x1000)]).is_err());
        assert!(validate_dirty_slot_regions(0x6000, page, &[(u64::MAX - 0xfff, 0, 0x2000)]).is_err());
    }

    #[test]
    fn dirty_harvest_accumulator_preserves_bits_across_partial_slot_and_chunk_failures() {
        let page = 4096usize;
        // Two slots: slot 0 = pages 0..64, slot 1 = pages 64..128 (total 128 pages = 2 words).
        let regions = [
            (0x0u64, 0usize, 64 * page),
            (0x1_0000_0000u64, 64 * page, 64 * page),
        ];

        // 1. Auto-clear mode (!manual_dirty_clear): slot 0 clears in kernel, then slot 1 fails.
        let mut acc = DirtyHarvestAccumulator::new(128, &[64, 64]);
        let mut kvm_slots = [(1u64 << 2) | (1u64 << 17), (1u64 << 5) | (1u64 << 31)];
        let err = acc
            .harvest(
                &regions,
                page,
                false,
                |slot, bm| {
                    if slot == 1 {
                        return Err("simulated EIO on slot 1".to_string());
                    }
                    bm[0] = kvm_slots[slot as usize];
                    // Auto-clear KVM_GET_DIRTY_LOG zeroes kernel bitmap for slot 0.
                    kvm_slots[slot as usize] = 0;
                    Ok(())
                },
                |_, _, _| Ok(()),
                |_| {},
            )
            .unwrap_err();
        assert!(err.contains("slot 1"));
        assert_eq!(kvm_slots[0], 0, "slot 0 was already cleared in KVM");
        assert_eq!(
            acc.pending_bitmap(),
            &[(1u64 << 2) | (1u64 << 17), 0],
            "slot 0 dirty bits must remain durable in accumulator after slot 1 error"
        );

        // Guest dirties another page in slot 0 before retry; retry succeeds and returns union.
        kvm_slots[0] |= 1u64 << 40;
        let harvested = acc
            .harvest(
                &regions,
                page,
                false,
                |slot, bm| {
                    bm[0] = kvm_slots[slot as usize];
                    kvm_slots[slot as usize] = 0;
                    Ok(())
                },
                |_, _, _| Ok(()),
                |pending| {
                    // Simulate host DMA dirtying page 70 (word 1, bit 6).
                    pending[1] |= 1u64 << 6;
                },
            )
            .unwrap();
        assert_eq!(
            harvested,
            vec![
                (1u64 << 2) | (1u64 << 17) | (1u64 << 40),
                (1u64 << 5) | (1u64 << 6) | (1u64 << 31),
            ]
        );
        assert_eq!(acc.pending_bitmap(), &[0, 0]);

        // 2. Manual-clear mode: slot 0 gets+clears cleanly, slot 1 fails during KVM_CLEAR_DIRTY_LOG.
        let mut acc_manual = DirtyHarvestAccumulator::new(128, &[64, 64]);
        let manual_slots = std::cell::RefCell::new([1u64 << 9, 1u64 << 12]);
        let err_clear = acc_manual
            .harvest(
                &regions,
                page,
                true,
                |slot, bm| {
                    bm[0] = manual_slots.borrow()[slot as usize];
                    Ok(())
                },
                |slot, _chunk, sub_bm| {
                    if slot == 1 {
                        return Err("simulated clear failure on slot 1".to_string());
                    }
                    manual_slots.borrow_mut()[slot as usize] &= !sub_bm[0];
                    Ok(())
                },
                |_| {},
            )
            .unwrap_err();
        assert!(err_clear.contains("clear failure"));
        assert_eq!(manual_slots.borrow()[0], 0);
        assert_eq!(acc_manual.pending_bitmap(), &[1u64 << 9, 1u64 << 12]);

        let recovered = acc_manual
            .harvest(
                &regions,
                page,
                true,
                |slot, bm| {
                    bm[0] = manual_slots.borrow()[slot as usize];
                    Ok(())
                },
                |slot, _chunk, sub_bm| {
                    manual_slots.borrow_mut()[slot as usize] &= !sub_bm[0];
                    Ok(())
                },
                |_| {},
            )
            .unwrap();
        assert_eq!(recovered, vec![1u64 << 9, 1u64 << 12]);
        assert_eq!(*manual_slots.borrow(), [0, 0]);
        assert_eq!(acc_manual.pending_bitmap(), &[0, 0]);
    }

    #[test]
    fn precopy_session_preserves_dirty_bitmap_on_round_failure_retry_and_finalize() {
        use std::time::{SystemTime, UNIX_EPOCH};

        use crate::memory::{host_page_size, GuestMemory, RAM_BASE};
        use crate::migration::{
            apply_ram_stream_to_guest_memory, export_ram_dirty_round,
            export_ram_from_guest_memory, PrecopyConvergenceConfig,
        };

        let page = host_page_size();
        let total_pages = 32usize;
        let ram_len = total_pages * page;
        let dir = std::env::temp_dir().join(format!(
            "kido-precopy-dirty-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let src = GuestMemory::allocate(RAM_BASE, ram_len).unwrap();
        // Seed initial RAM for round 0.
        src.write_slice(RAM_BASE + page as u64, &vec![0x11u8; page])
            .unwrap();

        let mut sess = PrecopySessionState::new(
            PrecopyConvergence::new(PrecopyConvergenceConfig::default()),
            RamCompression::RleZero,
        );

        // Round 0: full sparse export succeeds.
        let r0_path = dir.join("round-0.kram");
        sess.run_round_with(
            total_pages,
            "round-0.kram".to_string(),
            || Ok(vec![0u64; 1]),
            |comp| export_ram_from_guest_memory(&src, &r0_path, comp),
            |_, _, _| unreachable!(),
        )
        .unwrap();
        assert_eq!(sess.next_round, 1);
        assert!(sess.pending_dirty().is_none());

        // Guest dirties pages 2 and 7; round 1 harvest succeeds, then export fails (ENOSPC).
        src.write_slice(RAM_BASE + (2 * page) as u64, &vec![0x22u8; page])
            .unwrap();
        src.write_slice(RAM_BASE + (7 * page) as u64, &vec![0x77u8; page])
            .unwrap();
        let err1 = sess
            .run_round_with(
                total_pages,
                "round-1.kram".to_string(),
                || Ok(vec![(1u64 << 2) | (1u64 << 7)]),
                |_| unreachable!(),
                |_, _, _| Err("simulated ENOSPC during round 1".to_string()),
            )
            .unwrap_err();
        assert!(err1.contains("ENOSPC"));
        assert_eq!(sess.next_round, 1, "failed round must not advance next_round");
        assert_eq!(sess.ram_streams.len(), 1);
        assert_eq!(
            sess.pending_dirty(),
            Some(&[(1u64 << 2) | (1u64 << 7)][..]),
            "harvested dirty bits must survive round 1 failure"
        );

        // Guest dirties page 11; round 1 retry exports union {2, 7, 11} and clears pending_dirty.
        src.write_slice(RAM_BASE + (11 * page) as u64, &vec![0xBBu8; page])
            .unwrap();
        let r1_path = dir.join("round-1.kram");
        let (dirty1, _, _) = sess
            .run_round_with(
                total_pages,
                "round-1.kram".to_string(),
                || Ok(vec![1u64 << 11]),
                |_| unreachable!(),
                |bm, round, comp| export_ram_dirty_round(&src, bm, page, round, &r1_path, comp),
            )
            .unwrap();
        assert_eq!(dirty1, 3, "retry must export all 3 union dirty pages");
        assert_eq!(sess.next_round, 2);
        assert!(sess.pending_dirty().is_none());

        // Round 2 harvests pages 3 and 9, then fails; caller proceeds directly to finalize
        // after guest dirties page 15. Finalize MUST export {3, 9, 15}.
        src.write_slice(RAM_BASE + (3 * page) as u64, &vec![0x33u8; page])
            .unwrap();
        src.write_slice(RAM_BASE + (9 * page) as u64, &vec![0x99u8; page])
            .unwrap();
        let err2 = sess
            .run_round_with(
                total_pages,
                "round-2.kram".to_string(),
                || Ok(vec![(1u64 << 3) | (1u64 << 9)]),
                |_| unreachable!(),
                |_, _, _| Err("simulated EIO during round 2".to_string()),
            )
            .unwrap_err();
        assert!(err2.contains("EIO"));
        assert_eq!(sess.next_round, 2);

        src.write_slice(RAM_BASE + (15 * page) as u64, &vec![0xFFu8; page])
            .unwrap();
        let final_path = dir.join("ram-final.kram");
        let final_bm = sess
            .prepare_finalize_bitmap(|| Ok(vec![1u64 << 15]))
            .unwrap()
            .to_vec();
        assert_eq!(final_bm, vec![(1u64 << 3) | (1u64 << 9) | (1u64 << 15)]);
        export_ram_dirty_round(
            &src,
            &final_bm,
            page,
            sess.next_round,
            &final_path,
            sess.compression,
        )
        .unwrap();
        sess.clear_pending_dirty();
        assert!(sess.pending_dirty().is_none());

        // Apply round-0, round-1, and ram-final onto a fresh destination GuestMemory and verify
        // 100% bit-exact RAM equivalence (zero lost dirty pages).
        let dst = GuestMemory::allocate(RAM_BASE, ram_len).unwrap();
        for p in [&r0_path, &r1_path, &final_path] {
            apply_ram_stream_to_guest_memory(p, &dst).unwrap();
        }
        let mut want = vec![0u8; ram_len];
        let mut got = vec![0u8; ram_len];
        src.read_slice(RAM_BASE, &mut want).unwrap();
        dst.read_slice(RAM_BASE, &mut got).unwrap();
        assert_eq!(got, want, "destination RAM must contain all dirty pages across failures");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn checkpoint_metal_for_migration_records_refs_and_fails_closed() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let dir = std::env::temp_dir().join(format!(
            "kido-mig-metal-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // 1. Active GPU writes both files into an isolated staging subdir, returns verified
        //    refs, and publishes them into `dir` only on explicit `publish()`.
        let (mc_opt, mut guard) = checkpoint_metal_for_migration_with(&dir, |d, durable| {
            assert!(durable);
            assert_ne!(d, dir.as_path(), "GPU checkpoint must write in isolated temp subdir");
            std::fs::write(d.join(KMST_FILE_NAME), b"KMST-STATE-V1-BYTES").unwrap();
            std::fs::write(d.join(KMST_BAR4_FILE_NAME), b"BAR4-SHM-PAYLOAD").unwrap();
            Ok(true)
        })
        .unwrap();
        let mc = mc_opt.expect("active GPU checkpoint must produce MigrationMetalCheckpointRef");
        assert_eq!(mc.state.filename, KMST_FILE_NAME);
        assert_eq!(mc.state.byte_len, b"KMST-STATE-V1-BYTES".len() as u64);
        assert_eq!(mc.bar4.filename, KMST_BAR4_FILE_NAME);
        assert_eq!(mc.bar4.byte_len, b"BAR4-SHM-PAYLOAD".len() as u64);
        assert!(!dir.join(KMST_FILE_NAME).exists());
        guard.publish().unwrap();
        guard.finish_committed();
        drop(guard);
        assert_eq!(
            std::fs::read(dir.join(KMST_FILE_NAME)).unwrap(),
            b"KMST-STATE-V1-BYTES"
        );
        assert_eq!(
            std::fs::read(dir.join(KMST_BAR4_FILE_NAME)).unwrap(),
            b"BAR4-SHM-PAYLOAD"
        );

        // 2. Armed guard removes ONLY its staging subdir on downstream failure and leaves
        //    previously committed GPU files in `dir` intact.
        let (_, armed_guard) = checkpoint_metal_for_migration_with(&dir, |d, _| {
            std::fs::write(d.join(KMST_FILE_NAME), b"rollback-kmst").unwrap();
            std::fs::write(d.join(KMST_BAR4_FILE_NAME), b"rollback-bar4").unwrap();
            Ok(true)
        })
        .unwrap();
        drop(armed_guard);
        assert_eq!(
            std::fs::read(dir.join(KMST_FILE_NAME)).unwrap(),
            b"KMST-STATE-V1-BYTES"
        );
        assert_eq!(
            std::fs::read(dir.join(KMST_BAR4_FILE_NAME)).unwrap(),
            b"BAR4-SHM-PAYLOAD"
        );

        // 3. Failing GPU checkpoint leaves previously committed GPU files in `dir` intact.
        let err = checkpoint_metal_for_migration_with(&dir, |d, _| {
            std::fs::write(d.join(KMST_FILE_NAME), b"partial").unwrap();
            Err("EBUSY: active guest-dmabuf zero-copy buffers".to_string())
        })
        .err()
        .expect("GPU checkpoint error must fail closed");
        assert!(err.contains("EBUSY"));
        assert_eq!(
            std::fs::read(dir.join(KMST_FILE_NAME)).unwrap(),
            b"KMST-STATE-V1-BYTES"
        );

        // 4. Returning Ok(true) without emitting metal-bar4.shm fails closed without clobbering `dir`.
        let err_missing = checkpoint_metal_for_migration_with(&dir, |d, _| {
            std::fs::write(d.join(KMST_FILE_NAME), b"only-state").unwrap();
            Ok(true)
        })
        .err()
        .expect("missing metal-bar4.shm must fail closed");
        assert!(err_missing.contains(KMST_BAR4_FILE_NAME));
        assert_eq!(
            std::fs::read(dir.join(KMST_FILE_NAME)).unwrap(),
            b"KMST-STATE-V1-BYTES"
        );

        // 5. Dormant GPU (Ok(false)) preserves pre-existing files until `finish_committed()`.
        let (dormant_opt, mut dormant_guard) =
            checkpoint_metal_for_migration_with(&dir, |_, _| Ok(false)).unwrap();
        assert!(dormant_opt.is_none());
        assert!(dir.join(KMST_FILE_NAME).exists());
        dormant_guard.finish_committed();
        assert!(!dir.join(KMST_FILE_NAME).exists());
        assert!(!dir.join(KMST_BAR4_FILE_NAME).exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn incremental_cow3_precopy_exports_only_tail_at_finalize_and_uses_streaming_sha256() {
        use crate::virtio::blk::{DiskSyncMode, VirtioBlk};
        use crate::virtio::cow::IsolationProfile;
        use crate::virtio::cow3::{Cow3Arena, Cow3Config, Cow3Disk};
        use std::time::{SystemTime, UNIX_EPOCH};

        let dir = std::env::temp_dir().join(format!(
            "kido-mig-cow3-precopy-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let src_arena_dir = dir.join("src-arena");
        let dst_arena_dir = dir.join("dst-arena");
        let bundle_dir = dir.join("bundle");
        let spill_dir = dir.join("spill");
        std::fs::create_dir_all(&bundle_dir).unwrap();
        std::fs::create_dir_all(&spill_dir).unwrap();

        let base_path = dir.join("base.img");
        let base_bytes = vec![0x10u8; 256 * 1024];
        std::fs::write(&base_path, &base_bytes).unwrap();

        let cfg = Cow3Config::layout_4k();
        drop(Cow3Arena::create(&src_arena_dir, &base_path, cfg.clone(), None).unwrap());
        drop(Cow3Arena::create(&dst_arena_dir, &base_path, cfg, None).unwrap());

        let tip_path = dir.join("cow3.tip");
        let blk = VirtioBlk::open_cow3_shared(
            &src_arena_dir,
            &base_path,
            0,
            None,
            false,
            false,
            DiskSyncMode::Full,
            false,
            IsolationProfile::Standard,
            None,
            spill_dir,
            Some(tip_path),
            0,
        )
        .unwrap();

        // Write 32 blocks (128 KiB) before pre-copy round 0.
        let mut live_disk = Cow3Disk::open_shared_arena(
            &src_arena_dir,
            &base_path,
            0,
            None,
            false,
            false,
            None,
            dir.join("spill-helper"),
            None,
        )
        .unwrap();
        for b in 0..32u64 {
            live_disk.write_at(b * 4096, &[0xA0u8 + (b as u8); 4096]).unwrap();
        }
        let s0 = live_disk.commit_snapshot().unwrap();
        drop(live_disk);

        // Export round-0 anchor delta via lock-free shared-arena handle.
        let d0_path = bundle_dir.join("disk-r0.kc3d");
        let d0_stats = blk.export_cow3_snapshot_delta_live(s0, 0, &d0_path).unwrap();
        assert_eq!(d0_stats.data_blocks, 32);
        assert!(
            d0_stats.file_sha256.is_some(),
            "small delta must provide streaming file_sha256 without disk re-read"
        );
        let (disk_len, disk_sha) = sha256_path(&d0_path).unwrap();
        assert_eq!(d0_stats.bytes_written, disk_len);
        assert_eq!(d0_stats.file_sha256.unwrap(), disk_sha);
        let d0_ref = finalize_disk_delta_ref("disk-r0.kc3d".to_string(), &d0_path, &d0_stats).unwrap();

        // Record round 0 in PrecopySessionState and verify matching finalize dir returns anchor s0.
        let mut sess = PrecopySessionState::new(
            PrecopyConvergence::new(Default::default()),
            RamCompression::RleZero,
        );
        sess.record_disk_precopy_round(bundle_dir.clone(), s0, d0_ref);
        let (anchor, deltas) = sess
            .matching_disk_precopy_anchor(&bundle_dir)
            .expect("matching bundle dir must reuse last COW3 pre-copy anchor");
        assert_eq!(anchor, s0);
        assert_eq!(deltas.len(), 1);
        assert!(
            sess.matching_disk_precopy_anchor(&dir).is_none(),
            "mismatched finalize dir must fall back cleanly to full parent=0 export"
        );

        // Write just 2 new blocks after anchor s0; incremental export from s0 must export ONLY
        // those 2 blocks (not all 34 blocks from base!).
        let mut live_disk2 = Cow3Disk::open_shared_arena(
            &src_arena_dir,
            &base_path,
            s0,
            None,
            false,
            false,
            None,
            dir.join("spill-helper-2"),
            None,
        )
        .unwrap();
        live_disk2.write_at(32 * 4096, &[0xE1u8; 4096]).unwrap();
        live_disk2.write_at(33 * 4096, &[0xE2u8; 4096]).unwrap();
        let df_path = bundle_dir.join("disk.kc3d");
        let df_stats = live_disk2.export_delta_live(anchor, &df_path).unwrap();
        assert_eq!(df_stats.parent_snap_id, s0);
        assert_eq!(df_stats.data_blocks, 2, "paused finalize must export only tail blocks");
        let (f_len, f_sha) = sha256_path(&df_path).unwrap();
        assert_eq!(df_stats.bytes_written, f_len);
        assert_eq!(df_stats.file_sha256.unwrap(), f_sha);
        drop(live_disk2);

        // Import d0 followed by df onto fresh destination arena and verify all 34 blocks match.
        let mut dst_arena = Cow3Arena::open(&dst_arena_dir, &base_path, None, false, None).unwrap();
        let imp0 = dst_arena.import_delta(&d0_path, 0).unwrap();
        let imp1 = dst_arena.import_delta(&df_path, imp0.snap_id).unwrap();
        let mut got = [0u8; 4096];
        for b in 0..32u64 {
            dst_arena
                .read_snapshot_range(imp1.snap_id, b * 4096, &mut got)
                .unwrap();
            assert!(got.iter().all(|&x| x == 0xA0u8 + (b as u8)));
        }
        dst_arena
            .read_snapshot_range(imp1.snap_id, 32 * 4096, &mut got)
            .unwrap();
        assert!(got.iter().all(|&x| x == 0xE1));
        dst_arena
            .read_snapshot_range(imp1.snap_id, 33 * 4096, &mut got)
            .unwrap();
        assert!(got.iter().all(|&x| x == 0xE2));
        drop(dst_arena);

        // Anchor cleanup removes retired temporary migration anchors and returns any unretired
        // active anchor IDs so fallback preserves ownership for later cleanup.
        let anchors = sess.take_disk_anchors();
        let unretired = cleanup_migration_disk_anchors(Some(&blk), &anchors);
        assert!(unretired.is_empty());
        let src_check = Cow3Arena::open(&src_arena_dir, &base_path, None, true, None).unwrap();
        assert!(src_check.snapshot_record(s0).is_none());

        // When an anchor is currently the active snapshot (e.g. exclusive/non-tip COW3 commit),
        // cleanup_migration_disk_anchors skips deleting it and returns it as unretired.
        let excl_dir = dir.join("excl-arena");
        let excl_arena = Cow3Arena::create(&excl_dir, &base_path, Cow3Config::layout_4k(), None).unwrap();
        let mut excl_disk = Cow3Disk::from_arena(excl_arena, None, false).unwrap();
        excl_disk.write_at(0, &[0x55u8; 4096]).unwrap();
        let active_anchor = excl_disk.commit_snapshot().unwrap();
        drop(excl_disk);
        let excl_spill = dir.join("excl-spill");
        std::fs::create_dir_all(&excl_spill).unwrap();
        let excl_blk = VirtioBlk::open_cow3_shared(
            &excl_dir,
            &base_path,
            active_anchor,
            None,
            false,
            false,
            DiskSyncMode::Full,
            true,
            IsolationProfile::Standard,
            None,
            excl_spill,
            None,
            1,
        )
        .unwrap();
        assert_eq!(excl_blk.cow3_active_snap_id(), Some(active_anchor));
        let mut fb_sess = PrecopySessionState::new(
            PrecopyConvergence::new(crate::migration::PrecopyConvergenceConfig::default()),
            RamCompression::RleZero,
        );
        assert!(!fb_sess.disk_precopy);
        fb_sess = fb_sess.with_disk_precopy(true);
        assert!(fb_sess.disk_precopy);
        fb_sess.record_disk_anchor(active_anchor);
        assert!(fb_sess.last_disk_anchor().is_none());
        let taken = fb_sess.take_disk_anchors();
        let still_active = cleanup_migration_disk_anchors(Some(&excl_blk), &taken);
        assert_eq!(still_active, vec![active_anchor]);
        fb_sess.fallback_disk_precopy_to_full();
        for id in still_active {
            fb_sess.record_disk_anchor(id);
        }
        assert!(!fb_sess.disk_precopy);
        assert!(fb_sess.matching_disk_precopy_anchor(&bundle_dir).is_none());
        assert_eq!(fb_sess.take_disk_anchors(), vec![active_anchor]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn paused_state_flush_runs_before_ram_dirty_harvest_and_export() {
        use std::cell::RefCell;

        let guest_ram = RefCell::new(vec![0u8; 4096]);
        let dirty_page = RefCell::new(false);
        let order = RefCell::new(Vec::<&'static str>::new());
        let exported_snapshot = RefCell::new(Vec::<u8>::new());

        let (ram_val, state_blob) = run_paused_state_before_ram_export(
            || {
                order.borrow_mut().push("flush_its_and_pending_tables");
                guest_ram.borrow_mut()[0..8]
                    .copy_from_slice(&0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes());
                *dirty_page.borrow_mut() = true;
                Ok(move |exported_pages: u64| Ok(exported_pages.to_le_bytes().to_vec()))
            },
            || {
                order.borrow_mut().push("harvest_and_export_ram");
                assert!(
                    *dirty_page.borrow(),
                    "ITS/LPI table flush must dirty guest RAM before harvest"
                );
                *exported_snapshot.borrow_mut() = guest_ram.borrow()[0..8].to_vec();
                Ok((1u64, 0x1234u32))
            },
        )
        .unwrap();

        assert_eq!(
            *order.borrow(),
            vec!["flush_its_and_pending_tables", "harvest_and_export_ram"]
        );
        assert_eq!(
            *exported_snapshot.borrow(),
            0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes()
        );
        assert_eq!(ram_val, 0x1234);
        assert_eq!(state_blob, 1u64.to_le_bytes());
    }
}
