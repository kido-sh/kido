use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::cow_io::{
    clear_nonblock, dup_fd_cloexec, open_file_in_dir_nofollow, sync_all_retry, sync_data_retry,
    sync_dir_fd, write_all_at_retry, CowError,
};
use crate::cow3::format::{PhysAddr, MAN_MAGIC, MAX_MAN_REC_BYTES, MAX_SEG_ID};
use crate::cow3::gc::compute_snap_merkle;
use crate::crypto::crc32c;

const REC_CREATE_SNAP: u8 = 1;
const REC_DELETE_SNAP: u8 = 2;
const REC_GC_COMMIT: u8 = 3;
const REC_CHECKPOINT: u8 = 4;
const REC_CREATE_SNAP_V2: u8 = 5;
const REC_CHECKPOINT_V2: u8 = 6;

const REC_HDR_BYTES: usize = 12;
const REC_CRC_BYTES: usize = 4;
const REC_MIN_BYTES: usize = REC_HDR_BYTES + REC_CRC_BYTES;
const MAX_SNAPS_IN_CHECKPOINT: usize = 1_000_000;
const MAX_QUAR_ENTRIES: usize = 262_144;
const MAX_TAIL_SCAN_HITS: usize = 64;
const AUTO_CKPT_BYTES: u64 = 16 * 1024 * 1024;
const MANIFEST_PREALLOC_CHUNK_BYTES: u64 = 256 * 1024;
const MANIFEST_PREALLOC_MIN_CKPT_BYTES: u64 = 64 * 1024;
const MANIFEST_PREALLOC_MIN_WRITE_POS: u64 = 4096;
const MANIFEST_PREALLOC_ZERO_SLICE_BYTES: usize = 64 * 1024;
pub const MAX_MANIFEST_FILE_BYTES: u64 = 128 * 1024 * 1024;

static MAN_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapRecord {
    pub snap_id: u64,
    pub parent_id: u64,
    pub epoch: u64,
    pub disk_bytes: u64,
    pub delta_bytes_written: u64,
    pub merkle_root: [u8; 32],
    pub l0_ptrs: Vec<u64>,
}

#[derive(Debug, Clone)]
pub struct ManifestState {
    pub snapshots: BTreeMap<u64, SnapRecord>,
    pub quarantined: BTreeMap<u32, u64>,
    pub next_snap_id: u64,
    pub epoch: u64,
    pub next_seg_id: u32,
    pub active_seg_id: u32,
    pub active_seg_tail: u64,
    pub latest_snap_id: u64,
    pub recovered_torn_tail: bool,
}

impl Default for ManifestState {
    fn default() -> Self {
        Self {
            snapshots: BTreeMap::new(),
            quarantined: BTreeMap::new(),
            next_snap_id: 1,
            epoch: 0,
            next_seg_id: 1,
            active_seg_id: 0,
            active_seg_tail: 0,
            latest_snap_id: 0,
            recovered_torn_tail: false,
        }
    }
}

pub struct ManifestLog {
    arena_dir_fd: OwnedFd,
    manifest_name: String,
    file: File,
    file_id: Option<(u64, u64)>,
    write_pos: u64,
    file_alloc_len: u64,
    auto_ckpt_bytes: u64,
    next_ckpt_at: u64,
    read_only: bool,
    expected_l0_slots: usize,
    append_poisoned: bool,
    prealloc_bytes_written: AtomicU64,
    sync_count: AtomicU64,
    pub state: ManifestState,
    #[cfg(test)]
    prezero_fail_after: Option<usize>,
    #[cfg(test)]
    fail_sync_once: bool,
}

impl ManifestLog {
    pub fn open(
        arena_dir_fd: RawFd,
        manifest_name: &str,
        expected_l0_slots: usize,
        expected_disk_bytes: u64,
        block_bytes: u32,
        subcluster_bits: u8,
        read_only: bool,
    ) -> Result<Self, String> {
        if manifest_name.is_empty()
            || manifest_name == "."
            || manifest_name == ".."
            || manifest_name.contains('/')
            || manifest_name.contains('\0')
        {
            return Err(format!("invalid KIDOCOW3 manifest name '{manifest_name}'"));
        }
        let dir_fd = dup_fd_cloexec(arena_dir_fd)?;
        let c_name = CString::new(manifest_name.as_bytes())
            .map_err(|_| "invalid NUL in manifest filename".to_string())?;
        let mut flags = libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
        if read_only {
            flags |= libc::O_RDONLY;
        } else {
            flags |= libc::O_RDWR | libc::O_CREAT;
        }
        let raw_fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_name.as_ptr(),
                flags,
                0o600 as libc::c_uint,
            )
        };
        if raw_fd < 0 {
            let err = io::Error::last_os_error();
            return Err(format!("open KIDOCOW3 manifest '{manifest_name}': {err}"));
        }
        let file = unsafe { File::from_raw_fd(raw_fd) };
        let meta = file
            .metadata()
            .map_err(|e| format!("stat KIDOCOW3 manifest '{manifest_name}': {e}"))?;
        if !meta.is_file() {
            return Err(format!(
                "KIDOCOW3 manifest '{manifest_name}' is not a regular file"
            ));
        }
        clear_nonblock(file.as_raw_fd());
        // Lock-free read-only opens do not hold the exclusive arena writer lock, so they
        // must never seed an unverified incremental baseline on the first writer-lock
        // acquisition. Once a locked RW commit succeeds, `sync_cached_state_from` pins the
        // flock-verified `(dev, ino)` for subsequent incremental opens.
        let file_id = if read_only {
            None
        } else {
            Some((meta.dev(), meta.ino()))
        };
        let file_len = meta.len();
        if file_len > MAX_MANIFEST_FILE_BYTES {
            return Err(format!(
                "KIDOCOW3 manifest '{manifest_name}' size {file_len} exceeds limit {MAX_MANIFEST_FILE_BYTES}"
            ));
        }
        let raw = read_manifest_slice(&file, 0, file_len as usize, manifest_name)?;

        let (state, valid_end) = replay_manifest_bytes(
            &raw,
            expected_l0_slots,
            expected_disk_bytes,
            block_bytes,
            subcluster_bits,
        )?;
        if state.recovered_torn_tail && !read_only {
            file.set_len(valid_end as u64)
                .map_err(|e| format!("truncate torn KIDOCOW3 manifest tail: {e}"))?;
            sync_all_retry(&file)
                .map_err(|e| format!("sync truncated KIDOCOW3 manifest: {e}"))?;
        }
        let write_pos = valid_end as u64;
        let file_alloc_len = if state.recovered_torn_tail && !read_only {
            write_pos
        } else {
            file_len
        };
        let auto_ckpt_bytes = AUTO_CKPT_BYTES;
        let next_ckpt_at = write_pos
            .saturating_mul(2)
            .max(auto_ckpt_bytes)
            .min(MAX_MANIFEST_FILE_BYTES);
        Ok(Self {
            arena_dir_fd: dir_fd,
            manifest_name: manifest_name.to_string(),
            file,
            file_id,
            write_pos,
            file_alloc_len,
            auto_ckpt_bytes,
            next_ckpt_at,
            read_only,
            expected_l0_slots,
            append_poisoned: false,
            prealloc_bytes_written: AtomicU64::new(0),
            sync_count: AtomicU64::new(0),
            state,
            #[cfg(test)]
            prezero_fail_after: None,
            #[cfg(test)]
            fail_sync_once: false,
        })
    }

    /// Opens `manifest.log` read-write under the exclusive arena writer lock, reusing
    /// `prev`'s in-memory state and replaying only newly appended tail bytes when the
    /// underlying `(dev, ino)` is unchanged and `file_len >= prev.write_pos`. Falls back
    /// to a full byte-0 replay on compaction/checkpoint rename, truncation, or any error.
    #[allow(clippy::too_many_arguments)]
    pub fn open_rw_incremental(
        prev: &Self,
        arena_dir_fd: RawFd,
        manifest_name: &str,
        expected_l0_slots: usize,
        expected_disk_bytes: u64,
        block_bytes: u32,
        subcluster_bits: u8,
    ) -> Result<Self, String> {
        if manifest_name.is_empty()
            || manifest_name == "."
            || manifest_name == ".."
            || manifest_name.contains('/')
            || manifest_name.contains('\0')
        {
            return Err(format!("invalid KIDOCOW3 manifest name '{manifest_name}'"));
        }
        let dir_fd = dup_fd_cloexec(arena_dir_fd)?;
        let c_name = CString::new(manifest_name.as_bytes())
            .map_err(|_| "invalid NUL in manifest filename".to_string())?;
        let flags = libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_RDWR | libc::O_CREAT;
        let raw_fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_name.as_ptr(),
                flags,
                0o600 as libc::c_uint,
            )
        };
        if raw_fd < 0 {
            let err = io::Error::last_os_error();
            return Err(format!("open KIDOCOW3 manifest '{manifest_name}': {err}"));
        }
        let file = unsafe { File::from_raw_fd(raw_fd) };
        let meta = file
            .metadata()
            .map_err(|e| format!("stat KIDOCOW3 manifest '{manifest_name}': {e}"))?;
        if !meta.is_file() {
            return Err(format!(
                "KIDOCOW3 manifest '{manifest_name}' is not a regular file"
            ));
        }
        clear_nonblock(file.as_raw_fd());
        let file_id = Some((meta.dev(), meta.ino()));
        let file_len = meta.len();
        if file_len > MAX_MANIFEST_FILE_BYTES {
            return Err(format!(
                "KIDOCOW3 manifest '{manifest_name}' size {file_len} exceeds limit {MAX_MANIFEST_FILE_BYTES}"
            ));
        }

        let can_incremental = !prev.append_poisoned
            && prev.file_id == file_id
            && !prev.state.recovered_torn_tail
            && file_len >= prev.write_pos
            && prev.expected_l0_slots == expected_l0_slots;

        if can_incremental {
            if file_len == prev.write_pos {
                return Ok(Self {
                    arena_dir_fd: dir_fd,
                    manifest_name: manifest_name.to_string(),
                    file,
                    file_id,
                    write_pos: prev.write_pos,
                    file_alloc_len: file_len,
                    auto_ckpt_bytes: prev.auto_ckpt_bytes,
                    next_ckpt_at: prev.next_ckpt_at,
                    read_only: false,
                    expected_l0_slots,
                    append_poisoned: false,
                    prealloc_bytes_written: AtomicU64::new(0),
            sync_count: AtomicU64::new(0),
                    state: prev.state.clone(),
                    #[cfg(test)]
                    prezero_fail_after: None,
                    #[cfg(test)]
                    fail_sync_once: false,
                });
            }
            let delta_len = (file_len - prev.write_pos) as usize;
            let delta = read_manifest_slice(&file, prev.write_pos, delta_len, manifest_name)?;
            if file_len == prev.file_alloc_len
                && file_len.is_multiple_of(MANIFEST_PREALLOC_CHUNK_BYTES)
                && delta_len <= MANIFEST_PREALLOC_CHUNK_BYTES as usize
                && is_all_zero_slice(&delta)
            {
                return Ok(Self {
                    arena_dir_fd: dir_fd,
                    manifest_name: manifest_name.to_string(),
                    file,
                    file_id,
                    write_pos: prev.write_pos,
                    file_alloc_len: file_len,
                    auto_ckpt_bytes: prev.auto_ckpt_bytes,
                    next_ckpt_at: prev.next_ckpt_at,
                    read_only: false,
                    expected_l0_slots,
                    append_poisoned: false,
                    prealloc_bytes_written: AtomicU64::new(0),
            sync_count: AtomicU64::new(0),
                    state: prev.state.clone(),
                    #[cfg(test)]
                    prezero_fail_after: None,
                    #[cfg(test)]
                    fail_sync_once: false,
                });
            }
            let mut staged_state = prev.state.clone();
            if let Ok(delta_valid) = replay_manifest_records(
                &mut staged_state,
                &delta,
                prev.write_pos as usize,
                expected_l0_slots,
                expected_disk_bytes,
                block_bytes,
                subcluster_bits,
            ) {
                let valid_end = prev.write_pos + delta_valid as u64;
                if staged_state.recovered_torn_tail {
                    file.set_len(valid_end)
                        .map_err(|e| format!("truncate torn KIDOCOW3 manifest tail: {e}"))?;
                    sync_all_retry(&file)
                        .map_err(|e| format!("sync truncated KIDOCOW3 manifest: {e}"))?;
                }
                let file_alloc_len = if staged_state.recovered_torn_tail {
                    valid_end
                } else {
                    file_len
                };
                let next_ckpt_at = prev
                    .next_ckpt_at
                    .max(valid_end.saturating_mul(2))
                    .max(prev.auto_ckpt_bytes)
                    .min(MAX_MANIFEST_FILE_BYTES);
                return Ok(Self {
                    arena_dir_fd: dir_fd,
                    manifest_name: manifest_name.to_string(),
                    file,
                    file_id,
                    write_pos: valid_end,
                    file_alloc_len,
                    auto_ckpt_bytes: prev.auto_ckpt_bytes,
                    next_ckpt_at,
                    read_only: false,
                    expected_l0_slots,
                    append_poisoned: false,
                    prealloc_bytes_written: AtomicU64::new(0),
            sync_count: AtomicU64::new(0),
                    state: staged_state,
                    #[cfg(test)]
                    prezero_fail_after: None,
                    #[cfg(test)]
                    fail_sync_once: false,
                });
            }
        }

        let raw = read_manifest_slice(&file, 0, file_len as usize, manifest_name)?;
        let (state, valid_end) = replay_manifest_bytes(
            &raw,
            expected_l0_slots,
            expected_disk_bytes,
            block_bytes,
            subcluster_bits,
        )?;
        if state.recovered_torn_tail {
            file.set_len(valid_end as u64)
                .map_err(|e| format!("truncate torn KIDOCOW3 manifest tail: {e}"))?;
            sync_all_retry(&file)
                .map_err(|e| format!("sync truncated KIDOCOW3 manifest: {e}"))?;
        }
        let write_pos = valid_end as u64;
        let file_alloc_len = if state.recovered_torn_tail {
            write_pos
        } else {
            file_len
        };
        let auto_ckpt_bytes = prev.auto_ckpt_bytes;
        let next_ckpt_at = write_pos
            .saturating_mul(2)
            .max(auto_ckpt_bytes)
            .min(MAX_MANIFEST_FILE_BYTES);
        Ok(Self {
            arena_dir_fd: dir_fd,
            manifest_name: manifest_name.to_string(),
            file,
            file_id,
            write_pos,
            file_alloc_len,
            auto_ckpt_bytes,
            next_ckpt_at,
            read_only: false,
            expected_l0_slots,
            append_poisoned: false,
            prealloc_bytes_written: AtomicU64::new(0),
            sync_count: AtomicU64::new(0),
            state,
            #[cfg(test)]
            prezero_fail_after: None,
            #[cfg(test)]
            fail_sync_once: false,
        })
    }

    pub fn sync_cached_state_from(&mut self, rw: &mut Self) {
        let rw_prealloc = rw.prealloc_bytes_written.swap(0, Ordering::Relaxed);
        if rw_prealloc > 0 {
            self.prealloc_bytes_written
                .fetch_add(rw_prealloc, Ordering::Relaxed);
        }
        let rw_syncs = rw.sync_count.swap(0, Ordering::Relaxed);
        if rw_syncs > 0 {
            self.sync_count.fetch_add(rw_syncs, Ordering::Relaxed);
        }
        self.state = std::mem::take(&mut rw.state);
        self.write_pos = rw.write_pos;
        self.file_alloc_len = rw.file_alloc_len;
        self.next_ckpt_at = rw.next_ckpt_at;
        if rw.append_poisoned || rw.file_id.is_none() {
            self.invalidate_cached_identity();
            return;
        }
        // Pin the cached `(dev, ino)` with an open read-only FD so external checkpoint
        // unlinks cannot recycle the same inode number behind our cached state.
        if self.file_id == rw.file_id {
            return;
        }
        let Some(target_id) = rw.file_id else {
            self.invalidate_cached_identity();
            return;
        };
        let pinned = open_file_in_dir_nofollow(
            self.arena_dir_fd.as_raw_fd(),
            &self.manifest_name,
            false,
            false,
            false,
            0o600,
        )
        .ok()
        .filter(|f| {
            f.metadata()
                .ok()
                .is_some_and(|m| m.is_file() && (m.dev(), m.ino()) == target_id)
        });
        if let Some(ro_file) = pinned {
            self.file = ro_file;
            self.file_id = Some(target_id);
        } else {
            self.invalidate_cached_identity();
        }
    }

    pub fn prealloc_bytes_written(&self) -> u64 {
        self.prealloc_bytes_written.load(Ordering::Relaxed)
    }

    pub fn reset_counters(&self) {
        self.prealloc_bytes_written.store(0, Ordering::Relaxed);
        self.sync_count.store(0, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub fn sync_count(&self) -> u64 {
        self.sync_count.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub fn set_prezero_fail_after_for_test(&mut self, limit: Option<usize>) {
        self.prezero_fail_after = limit;
    }

    #[cfg(test)]
    pub fn set_fail_sync_once_for_test(&mut self, fail: bool) {
        self.fail_sync_once = fail;
    }

    #[cfg(test)]
    pub fn file_id_is_pinned_for_test(&self) -> bool {
        self.file_id.is_some()
    }

    pub fn invalidate_cached_identity(&mut self) {
        self.file_id = None;
        self.file_alloc_len = 0;
    }

    #[cfg(test)]
    pub fn set_auto_ckpt_bytes(&mut self, bytes: u64) {
        self.auto_ckpt_bytes = bytes.clamp(4096, MAX_MANIFEST_FILE_BYTES);
        self.next_ckpt_at = self
            .write_pos
            .saturating_mul(2)
            .max(self.auto_ckpt_bytes)
            .min(MAX_MANIFEST_FILE_BYTES);
    }

    pub fn sync_file(&self) -> Result<(), CowError> {
        sync_data_retry(&self.file)
    }

    fn encode_create_snap_payload(
        snap: &SnapRecord,
        next_seg_id: u32,
        active_seg_id: u32,
        active_seg_tail: u64,
    ) -> Vec<u8> {
        let mut payload = Vec::with_capacity(92 + snap.l0_ptrs.len() * 8);
        payload.extend_from_slice(&snap.snap_id.to_le_bytes());
        payload.extend_from_slice(&snap.parent_id.to_le_bytes());
        payload.extend_from_slice(&snap.epoch.to_le_bytes());
        payload.extend_from_slice(&snap.disk_bytes.to_le_bytes());
        payload.extend_from_slice(&next_seg_id.to_le_bytes());
        payload.extend_from_slice(&active_seg_id.to_le_bytes());
        payload.extend_from_slice(&active_seg_tail.to_le_bytes());
        payload.extend_from_slice(&snap.merkle_root);
        payload.extend_from_slice(&(snap.l0_ptrs.len() as u32).to_le_bytes());
        for &ptr in &snap.l0_ptrs {
            payload.extend_from_slice(&ptr.to_le_bytes());
        }
        payload.extend_from_slice(&snap.delta_bytes_written.to_le_bytes());
        payload
    }

    pub fn append_create_snap(
        &mut self,
        snap: SnapRecord,
        next_seg_id: u32,
        active_seg_id: u32,
        active_seg_tail: u64,
        sync: bool,
    ) -> Result<(), CowError> {
        if self.read_only {
            return Err(CowError::ReadOnly);
        }
        if snap.snap_id == 0
            || self.state.snapshots.contains_key(&snap.snap_id)
            || snap.l0_ptrs.len() != self.expected_l0_slots
        {
            return Err(CowError::InvalidFormat);
        }
        let next_snap_id = snap.snap_id.checked_add(1).ok_or(CowError::NoSpace)?;
        let payload =
            Self::encode_create_snap_payload(&snap, next_seg_id, active_seg_id, active_seg_tail);
        self.commit_or_compact(REC_CREATE_SNAP_V2, &payload, sync, move |st| {
            st.epoch = snap.epoch;
            st.next_snap_id = st.next_snap_id.max(next_snap_id);
            st.next_seg_id = st.next_seg_id.max(next_seg_id);
            st.active_seg_id = active_seg_id;
            st.active_seg_tail = active_seg_tail;
            st.latest_snap_id = snap.snap_id;
            st.snapshots.insert(snap.snap_id, snap);
        })
    }

    /// Appends `REC_CREATE_SNAP_V2(snap)` followed by `REC_DELETE_SNAP` for each valid ID
    /// in `retire_snaps` in a single contiguous write + single `fdatasync(2)` (or a single
    /// checkpoint compaction when projected size crosses `next_ckpt_at`).
    ///
    /// Ordering `CreateSnap` strictly before `DeleteSnap` guarantees crash safety even when
    /// retiring an exclusive arena's previous flush tip: partial persistence never deletes
    /// the prior tip without the replacement snapshot already being valid in the log.
    pub fn append_create_snap_and_retire(
        &mut self,
        snap: SnapRecord,
        retire_snaps: &[u64],
        next_seg_id: u32,
        active_seg_id: u32,
        active_seg_tail: u64,
        sync: bool,
    ) -> Result<(), CowError> {
        if self.read_only {
            return Err(CowError::ReadOnly);
        }
        if snap.snap_id == 0
            || self.state.snapshots.contains_key(&snap.snap_id)
            || snap.l0_ptrs.len() != self.expected_l0_slots
        {
            return Err(CowError::InvalidFormat);
        }
        let mut unique_retire: Vec<u64> = Vec::new();
        for &id in retire_snaps {
            if id != 0
                && id != snap.snap_id
                && self.state.snapshots.contains_key(&id)
                && !unique_retire.contains(&id)
            {
                unique_retire.push(id);
            }
        }
        if unique_retire.is_empty() {
            return self.append_create_snap(
                snap,
                next_seg_id,
                active_seg_id,
                active_seg_tail,
                sync,
            );
        }

        let next_snap_id = snap.snap_id.checked_add(1).ok_or(CowError::NoSpace)?;
        let create_payload =
            Self::encode_create_snap_payload(&snap, next_seg_id, active_seg_id, active_seg_tail);
        let create_frame = encode_framed_record(REC_CREATE_SNAP_V2, &create_payload)?;
        let mut batch = Vec::with_capacity(
            create_frame.len() + unique_retire.len() * (REC_HDR_BYTES + 16 + REC_CRC_BYTES),
        );
        batch.extend_from_slice(&create_frame);

        let mut cur_epoch = snap.epoch;
        for &rid in &unique_retire {
            cur_epoch = cur_epoch.checked_add(1).ok_or(CowError::NoSpace)?;
            let mut del_payload = [0u8; 16];
            del_payload[0..8].copy_from_slice(&rid.to_le_bytes());
            del_payload[8..16].copy_from_slice(&cur_epoch.to_le_bytes());
            let del_frame = encode_framed_record(REC_DELETE_SNAP, &del_payload)?;
            batch.extend_from_slice(&del_frame);
        }

        let final_epoch = cur_epoch;
        let apply = move |st: &mut ManifestState| {
            st.next_snap_id = st.next_snap_id.max(next_snap_id);
            st.next_seg_id = st.next_seg_id.max(next_seg_id);
            st.active_seg_id = active_seg_id;
            st.active_seg_tail = active_seg_tail;
            st.latest_snap_id = snap.snap_id;
            st.snapshots.insert(snap.snap_id, snap);
            for rid in unique_retire {
                st.snapshots.remove(&rid);
            }
            st.epoch = final_epoch;
        };

        let projected = self.write_pos.saturating_add(batch.len() as u64);
        if self.append_poisoned
            || projected > MAX_MANIFEST_FILE_BYTES
            || projected >= self.next_ckpt_at
        {
            let mut staged = self.state.clone();
            apply(&mut staged);
            self.write_checkpoint_from(&staged)?;
            self.state = staged;
            return Ok(());
        }
        self.append_raw_bytes(&batch, sync)?;
        apply(&mut self.state);
        Ok(())
    }

    pub fn append_delete_snap(&mut self, snap_id: u64, sync: bool) -> Result<(), CowError> {
        if self.read_only {
            return Err(CowError::ReadOnly);
        }
        if !self.state.snapshots.contains_key(&snap_id) {
            return Err(CowError::Io(libc::ENOENT));
        }
        let next_epoch = self.state.epoch.checked_add(1).ok_or(CowError::NoSpace)?;
        let mut payload = [0u8; 16];
        payload[0..8].copy_from_slice(&snap_id.to_le_bytes());
        payload[8..16].copy_from_slice(&next_epoch.to_le_bytes());
        self.commit_or_compact(REC_DELETE_SNAP, &payload, sync, move |st| {
            st.snapshots.remove(&snap_id);
            st.epoch = next_epoch;
            if st.latest_snap_id == snap_id {
                st.latest_snap_id = st.snapshots.keys().next_back().copied().unwrap_or(0);
            }
        })
    }

    /// Appends `REC_DELETE_SNAP` for all existing unique IDs in `snap_ids` with a single
    /// contiguous write and a single `fdatasync(2)`. Unknown IDs are ignored cleanly.
    pub fn append_delete_snaps_batch(
        &mut self,
        snap_ids: &[u64],
        sync: bool,
    ) -> Result<(), CowError> {
        if self.read_only {
            return Err(CowError::ReadOnly);
        }
        let mut unique: Vec<u64> = Vec::new();
        for &id in snap_ids {
            if id != 0 && self.state.snapshots.contains_key(&id) && !unique.contains(&id) {
                unique.push(id);
            }
        }
        if unique.is_empty() {
            return Ok(());
        }
        let mut batch = Vec::with_capacity(unique.len() * (REC_HDR_BYTES + 16 + REC_CRC_BYTES));
        let mut cur_epoch = self.state.epoch;
        for &id in &unique {
            cur_epoch = cur_epoch.checked_add(1).ok_or(CowError::NoSpace)?;
            let mut payload = [0u8; 16];
            payload[0..8].copy_from_slice(&id.to_le_bytes());
            payload[8..16].copy_from_slice(&cur_epoch.to_le_bytes());
            let frame = encode_framed_record(REC_DELETE_SNAP, &payload)?;
            batch.extend_from_slice(&frame);
        }
        let final_epoch = cur_epoch;
        let apply = move |st: &mut ManifestState| {
            for id in unique {
                st.snapshots.remove(&id);
            }
            st.epoch = final_epoch;
            if !st.snapshots.contains_key(&st.latest_snap_id) {
                st.latest_snap_id = st.snapshots.keys().next_back().copied().unwrap_or(0);
            }
        };
        let projected = self.write_pos.saturating_add(batch.len() as u64);
        if self.append_poisoned
            || projected > MAX_MANIFEST_FILE_BYTES
            || projected >= self.next_ckpt_at
        {
            let mut staged = self.state.clone();
            apply(&mut staged);
            self.write_checkpoint_from(&staged)?;
            self.state = staged;
            return Ok(());
        }
        self.append_raw_bytes(&batch, sync)?;
        apply(&mut self.state);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append_gc_commit(
        &mut self,
        next_seg_id: u32,
        active_seg_id: u32,
        active_seg_tail: u64,
        remapped_snaps: &[(u64, Vec<u64>, [u8; 32])],
        newly_quarantined: &[(u32, u64)],
        reclaimed_segs: &[u32],
        sync: bool,
    ) -> Result<u64, CowError> {
        if self.read_only {
            return Err(CowError::ReadOnly);
        }
        let next_epoch = self.state.epoch.checked_add(1).ok_or(CowError::NoSpace)?;
        let mut payload = Vec::with_capacity(
            40 + remapped_snaps.len() * (44 + self.expected_l0_slots * 8)
                + newly_quarantined.len() * 12
                + reclaimed_segs.len() * 4,
        );
        payload.extend_from_slice(&next_epoch.to_le_bytes());
        payload.extend_from_slice(&next_seg_id.to_le_bytes());
        payload.extend_from_slice(&active_seg_id.to_le_bytes());
        payload.extend_from_slice(&active_seg_tail.to_le_bytes());
        payload.extend_from_slice(&(remapped_snaps.len() as u32).to_le_bytes());
        payload.extend_from_slice(&(newly_quarantined.len() as u32).to_le_bytes());
        payload.extend_from_slice(&(reclaimed_segs.len() as u32).to_le_bytes());
        for (sid, l0, merkle) in remapped_snaps {
            if l0.len() != self.expected_l0_slots {
                return Err(CowError::InvalidFormat);
            }
            payload.extend_from_slice(&sid.to_le_bytes());
            payload.extend_from_slice(merkle);
            payload.extend_from_slice(&(l0.len() as u32).to_le_bytes());
            for &p in l0 {
                payload.extend_from_slice(&p.to_le_bytes());
            }
        }
        for &(seg_id, dead_epoch) in newly_quarantined {
            if seg_id == 0 || seg_id > MAX_SEG_ID {
                return Err(CowError::InvalidFormat);
            }
            payload.extend_from_slice(&seg_id.to_le_bytes());
            payload.extend_from_slice(&dead_epoch.to_le_bytes());
        }
        for &seg_id in reclaimed_segs {
            if seg_id == 0 || seg_id > MAX_SEG_ID {
                return Err(CowError::InvalidFormat);
            }
            payload.extend_from_slice(&seg_id.to_le_bytes());
        }

        self.commit_or_compact(REC_GC_COMMIT, &payload, sync, move |st| {
            st.epoch = next_epoch;
            st.next_seg_id = st.next_seg_id.max(next_seg_id);
            st.active_seg_id = active_seg_id;
            st.active_seg_tail = active_seg_tail;
            for (sid, l0, merkle) in remapped_snaps {
                if let Some(rec) = st.snapshots.get_mut(sid) {
                    rec.l0_ptrs = l0.clone();
                    rec.merkle_root = *merkle;
                }
            }
            for &(seg_id, dead_epoch) in newly_quarantined {
                st.quarantined.entry(seg_id).or_insert(dead_epoch);
            }
            for &seg_id in reclaimed_segs {
                st.quarantined.remove(&seg_id);
            }
        })?;
        Ok(next_epoch)
    }

    pub fn write_checkpoint(&mut self) -> Result<(), CowError> {
        let snapshot = self.state.clone();
        self.write_checkpoint_from(&snapshot)
    }

    fn commit_or_compact<F>(
        &mut self,
        rec_type: u8,
        payload: &[u8],
        sync: bool,
        apply: F,
    ) -> Result<(), CowError>
    where
        F: FnOnce(&mut ManifestState),
    {
        let framed_len = REC_HDR_BYTES
            .checked_add(payload.len())
            .and_then(|v| v.checked_add(REC_CRC_BYTES))
            .ok_or(CowError::InvalidFormat)?;
        let projected = self.write_pos.saturating_add(framed_len as u64);
        if self.append_poisoned
            || framed_len > MAX_MAN_REC_BYTES
            || projected > MAX_MANIFEST_FILE_BYTES
            || projected >= self.next_ckpt_at
        {
            let mut staged = self.state.clone();
            apply(&mut staged);
            self.write_checkpoint_from(&staged)?;
            self.state = staged;
            return Ok(());
        }
        self.append_framed(rec_type, payload, sync)?;
        apply(&mut self.state);
        Ok(())
    }

    fn write_checkpoint_from(&mut self, st: &ManifestState) -> Result<(), CowError> {
        if self.read_only {
            return Err(CowError::ReadOnly);
        }
        if st.snapshots.len() > MAX_SNAPS_IN_CHECKPOINT || st.quarantined.len() > MAX_QUAR_ENTRIES {
            return Err(CowError::NoSpace);
        }
        let mut payload = Vec::new();
        payload.extend_from_slice(&st.next_snap_id.to_le_bytes());
        payload.extend_from_slice(&st.epoch.to_le_bytes());
        payload.extend_from_slice(&st.next_seg_id.to_le_bytes());
        payload.extend_from_slice(&st.active_seg_id.to_le_bytes());
        payload.extend_from_slice(&st.active_seg_tail.to_le_bytes());
        payload.extend_from_slice(&st.latest_snap_id.to_le_bytes());
        payload.extend_from_slice(&(st.snapshots.len() as u32).to_le_bytes());
        payload.extend_from_slice(&(st.quarantined.len() as u32).to_le_bytes());
        for snap in st.snapshots.values() {
            payload.extend_from_slice(&snap.snap_id.to_le_bytes());
            payload.extend_from_slice(&snap.parent_id.to_le_bytes());
            payload.extend_from_slice(&snap.epoch.to_le_bytes());
            payload.extend_from_slice(&snap.disk_bytes.to_le_bytes());
            payload.extend_from_slice(&snap.merkle_root);
            payload.extend_from_slice(&(snap.l0_ptrs.len() as u32).to_le_bytes());
            for &p in &snap.l0_ptrs {
                payload.extend_from_slice(&p.to_le_bytes());
            }
            payload.extend_from_slice(&snap.delta_bytes_written.to_le_bytes());
        }
        for (&seg_id, &dead_epoch) in &st.quarantined {
            payload.extend_from_slice(&seg_id.to_le_bytes());
            payload.extend_from_slice(&dead_epoch.to_le_bytes());
        }
        let framed = encode_framed_record(REC_CHECKPOINT_V2, &payload)?;
        if framed.len() as u64 > MAX_MANIFEST_FILE_BYTES {
            return Err(CowError::NoSpace);
        }
        let dir_fd = self.arena_dir_fd.as_raw_fd();
        let seq = MAN_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".manifest.tmp.{}.{seq}", std::process::id());
        let c_tmp = CString::new(tmp_name.as_bytes()).map_err(|_| CowError::InvalidFormat)?;
        let c_dst = CString::new(self.manifest_name.as_bytes()).map_err(|_| CowError::InvalidFormat)?;
        let tmp_file = open_file_in_dir_nofollow(dir_fd, &tmp_name, true, true, false, 0o600)?;
        let mut renamed = false;
        let res = (|| -> Result<(), CowError> {
            write_all_at_retry(&tmp_file, &framed, 0)?;
            sync_all_retry(&tmp_file)?;
            self.sync_count.fetch_add(1, Ordering::Relaxed);
            let rc = unsafe { libc::renameat(dir_fd, c_tmp.as_ptr(), dir_fd, c_dst.as_ptr()) };
            if rc != 0 {
                return Err(CowError::Io(
                    io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(libc::EIO),
                ));
            }
            renamed = true;
            sync_dir_fd(dir_fd)?;
            Ok(())
        })();
        if let Err(e) = res {
            drop(tmp_file);
            if renamed {
                self.append_poisoned = true;
                self.invalidate_cached_identity();
            } else {
                unsafe {
                    libc::unlinkat(dir_fd, c_tmp.as_ptr(), 0);
                }
            }
            return Err(e);
        }
        self.file_id = tmp_file.metadata().ok().map(|m| (m.dev(), m.ino()));
        self.file = tmp_file;
        self.write_pos = framed.len() as u64;
        self.file_alloc_len = self.write_pos;
        self.append_poisoned = false;
        self.next_ckpt_at = self
            .write_pos
            .saturating_mul(2)
            .max(self.auto_ckpt_bytes)
            .min(MAX_MANIFEST_FILE_BYTES);
        Ok(())
    }

    pub fn file_len(&self) -> u64 {
        self.write_pos
    }

    pub fn has_prealloc_tail(&self) -> bool {
        self.file_alloc_len > self.write_pos
    }

    /// Truncates any pre-zeroed chunk padding past `write_pos` on clean shutdown so
    /// the closed manifest file length matches the exact valid record end.
    pub fn trim_prealloc_tail(&mut self) -> Result<(), CowError> {
        if self.read_only || self.file_alloc_len <= self.write_pos {
            return Ok(());
        }
        self.file.set_len(self.write_pos).map_err(|e| {
            CowError::Io(e.raw_os_error().unwrap_or(libc::EIO))
        })?;
        sync_all_retry(&self.file)?;
        self.file_alloc_len = self.write_pos;
        Ok(())
    }

    fn reconcile_file_alloc_len(&mut self, fallback: u64) {
        if let Ok(meta) = self.file.metadata() {
            self.file_alloc_len = meta.len();
        } else {
            self.file_alloc_len = self.file_alloc_len.max(fallback);
        }
    }

    fn rollback_failed_append(&mut self, prev_write_pos: u64) {
        if self.file.set_len(prev_write_pos).is_ok() {
            self.file_alloc_len = prev_write_pos;
            if sync_all_retry(&self.file).is_err() {
                self.append_poisoned = true;
                self.invalidate_cached_identity();
            }
        } else {
            self.reconcile_file_alloc_len(prev_write_pos);
            self.append_poisoned = true;
            self.invalidate_cached_identity();
        }
    }

    fn prezero_chunk_if_needed(&mut self, prev_write_pos: u64, end_pos: u64) -> bool {
        if self.auto_ckpt_bytes < MANIFEST_PREALLOC_MIN_CKPT_BYTES
            || prev_write_pos < MANIFEST_PREALLOC_MIN_WRITE_POS
            || end_pos <= self.file_alloc_len
        {
            return false;
        }
        let ceiling = self.next_ckpt_at.min(MAX_MANIFEST_FILE_BYTES);
        let target = end_pos.next_multiple_of(MANIFEST_PREALLOC_CHUNK_BYTES);
        let prev_alloc = self.file_alloc_len.max(end_pos);
        if target <= prev_alloc || target > ceiling {
            return false;
        }
        let zeros = vec![0u8; MANIFEST_PREALLOC_ZERO_SLICE_BYTES];
        let mut off = prev_alloc;
        let mut written: u64 = 0;
        while off < target {
            let chunk = ((target - off) as usize).min(zeros.len());
            #[cfg(test)]
            if let Some(limit) = self.prezero_fail_after {
                if (written as usize).saturating_add(chunk) > limit {
                    let partial = limit.saturating_sub(written as usize);
                    if partial > 0 && write_all_at_retry(&self.file, &zeros[..partial], off).is_ok()
                    {
                        written += partial as u64;
                        off += partial as u64;
                    }
                    if self.file.set_len(prev_alloc).is_err() {
                        self.reconcile_file_alloc_len(off);
                    }
                    if written > 0 {
                        self.prealloc_bytes_written
                            .fetch_add(written, Ordering::Relaxed);
                    }
                    return false;
                }
            }
            if write_all_at_retry(&self.file, &zeros[..chunk], off).is_err() {
                if self.file.set_len(prev_alloc).is_err() {
                    self.reconcile_file_alloc_len(off);
                }
                if written > 0 {
                    self.prealloc_bytes_written
                        .fetch_add(written, Ordering::Relaxed);
                }
                return false;
            }
            off += chunk as u64;
            written += chunk as u64;
        }
        self.file_alloc_len = target;
        if written > 0 {
            self.prealloc_bytes_written
                .fetch_add(written, Ordering::Relaxed);
        }
        true
    }

    fn append_framed(&mut self, rec_type: u8, payload: &[u8], sync: bool) -> Result<(), CowError> {
        let framed = encode_framed_record(rec_type, payload)?;
        self.append_raw_bytes(&framed, sync)
    }

    fn append_raw_bytes(&mut self, framed: &[u8], sync: bool) -> Result<(), CowError> {
        if self.append_poisoned {
            return Err(CowError::Io(libc::EIO));
        }
        let prev_write_pos = self.write_pos;
        let end_pos = prev_write_pos
            .checked_add(framed.len() as u64)
            .filter(|&v| v <= MAX_MANIFEST_FILE_BYTES)
            .ok_or(CowError::NoSpace)?;
        // Write and durably sync the required record BEFORE advancing `write_pos` or
        // extending speculative trailing zeros, so transient write/sync errors cleanly
        // roll back to `prev_write_pos` and interrupted pre-zeroing never shares an
        // unsynced frame boundary.
        if let Err(e) = write_all_at_retry(&self.file, framed, prev_write_pos) {
            self.rollback_failed_append(prev_write_pos);
            return Err(e);
        }
        if sync {
            #[cfg(test)]
            let sync_res = if self.fail_sync_once {
                self.fail_sync_once = false;
                Err(CowError::Io(libc::EIO))
            } else {
                sync_data_retry(&self.file)
            };
            #[cfg(not(test))]
            let sync_res = sync_data_retry(&self.file);
            if let Err(e) = sync_res {
                self.rollback_failed_append(prev_write_pos);
                return Err(e);
            }
            self.sync_count.fetch_add(1, Ordering::Relaxed);
        }
        self.write_pos = end_pos;
        if sync && self.prezero_chunk_if_needed(prev_write_pos, end_pos) {
            // Runs at most once per 256 KiB chunk; sync the newly zeroed tail so future
            // appends inside the chunk remain pure overwrites.
            if sync_data_retry(&self.file).is_err() {
                if self.file.set_len(end_pos).is_ok() {
                    self.file_alloc_len = end_pos;
                } else {
                    self.reconcile_file_alloc_len(end_pos);
                }
            }
        }
        if self.write_pos > self.file_alloc_len {
            self.file_alloc_len = self.write_pos;
        }
        Ok(())
    }
}

fn encode_framed_record(rec_type: u8, payload: &[u8]) -> Result<Vec<u8>, CowError> {
    let total = REC_HDR_BYTES
        .checked_add(payload.len())
        .and_then(|v| v.checked_add(REC_CRC_BYTES))
        .ok_or(CowError::InvalidFormat)?;
    if matches!(rec_type, REC_CHECKPOINT | REC_CHECKPOINT_V2) {
        if total as u64 > MAX_MANIFEST_FILE_BYTES {
            return Err(CowError::NoSpace);
        }
    } else if total > MAX_MAN_REC_BYTES {
        return Err(CowError::InvalidFormat);
    }
    let rec_len = u32::try_from(total).map_err(|_| CowError::InvalidFormat)?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&MAN_MAGIC.to_le_bytes());
    out.extend_from_slice(&rec_len.to_le_bytes());
    out.push(rec_type);
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(payload);
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(out)
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_exact(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| "manifest cursor overflow".to_string())?;
        if end > self.buf.len() {
            return Err("truncated manifest record payload".to_string());
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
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

    fn ensure_eof(&self) -> Result<(), String> {
        if self.pos != self.buf.len() {
            return Err("trailing bytes in manifest record".to_string());
        }
        Ok(())
    }
}

fn validate_l0_ptrs(ptrs: &[u64], expected_l0_slots: usize) -> Result<(), String> {
    if ptrs.len() != expected_l0_slots {
        return Err(format!(
            "manifest L0 slot count {} != expected {expected_l0_slots}",
            ptrs.len()
        ));
    }
    for &p in ptrs {
        match PhysAddr::decode(p) {
            Ok(PhysAddr::Unalloc | PhysAddr::Alloc { .. }) => {}
            _ => return Err("invalid L0 physical pointer in manifest".to_string()),
        }
    }
    Ok(())
}

/// Scans `tail` for any subsequent valid CRC32C-framed manifest record.
/// If one exists, a preceding malformed record is mid-log corruption (never a torn tail).
fn has_later_valid_frame(tail: &[u8]) -> bool {
    let magic_bytes = MAN_MAGIC.to_le_bytes();
    if tail.len() < REC_MIN_BYTES {
        return false;
    }
    let mut i = 0usize;
    let mut hits = 0usize;
    while i + REC_MIN_BYTES <= tail.len() {
        if tail[i..i + 4] == magic_bytes {
            hits += 1;
            if hits > MAX_TAIL_SCAN_HITS {
                return true;
            }
            let rec_len = u32::from_le_bytes(tail[i + 4..i + 8].try_into().unwrap()) as usize;
            let rec_type = tail[i + 8];
            let max_len = match rec_type {
                REC_CREATE_SNAP | REC_CREATE_SNAP_V2 | REC_DELETE_SNAP | REC_GC_COMMIT => {
                    Some(MAX_MAN_REC_BYTES)
                }
                REC_CHECKPOINT | REC_CHECKPOINT_V2 => Some(MAX_MANIFEST_FILE_BYTES as usize),
                _ => None,
            };
            if let Some(max_rec) = max_len {
                if (REC_MIN_BYTES..=max_rec).contains(&rec_len)
                    && tail[i + 9..i + 12] == [0u8; 3]
                {
                    if let Some(end) = i.checked_add(rec_len) {
                        if end <= tail.len() {
                            let crc_off = end - REC_CRC_BYTES;
                            let expected =
                                u32::from_le_bytes(tail[crc_off..end].try_into().unwrap());
                            if crc32c(&tail[i..crc_off]) == expected {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        i += 1;
    }
    false
}

fn read_manifest_slice(
    file: &File,
    offset: u64,
    len: usize,
    manifest_name: &str,
) -> Result<Vec<u8>, String> {
    let mut raw = vec![0u8; len];
    let mut done = 0usize;
    while done < len {
        match file.read_at(&mut raw[done..], offset + done as u64) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(format!("read KIDOCOW3 manifest '{manifest_name}': {e}"));
            }
        }
    }
    raw.truncate(done);
    Ok(raw)
}

fn replay_manifest_bytes(
    raw: &[u8],
    expected_l0_slots: usize,
    expected_disk_bytes: u64,
    block_bytes: u32,
    subcluster_bits: u8,
) -> Result<(ManifestState, usize), String> {
    let mut state = ManifestState::default();
    let valid = replay_manifest_records(
        &mut state,
        raw,
        0,
        expected_l0_slots,
        expected_disk_bytes,
        block_bytes,
        subcluster_bits,
    )?;
    Ok((state, valid))
}

fn is_all_zero_slice(buf: &[u8]) -> bool {
    let mut chunks = buf.chunks_exact(8);
    if chunks.any(|c| u64::from_ne_bytes(c.try_into().unwrap()) != 0) {
        return false;
    }
    chunks.remainder().iter().all(|&b| b == 0)
}

fn is_bounded_zero_padding_tail(tail: &[u8]) -> bool {
    !tail.is_empty()
        && tail.len() <= MANIFEST_PREALLOC_CHUNK_BYTES as usize
        && is_all_zero_slice(tail)
}

fn is_prealloc_torn_tail(abs_pos: usize, pos: usize, raw: &[u8], base_offset: usize) -> bool {
    let remain = raw.len() - pos;
    let total_end = base_offset + raw.len();
    abs_pos >= MANIFEST_PREALLOC_MIN_WRITE_POS as usize
        && remain <= MAX_MAN_REC_BYTES.saturating_add(MANIFEST_PREALLOC_CHUNK_BYTES as usize)
        && total_end.is_multiple_of(MANIFEST_PREALLOC_CHUNK_BYTES as usize)
        && (pos + 4 >= raw.len() || !has_later_valid_frame(&raw[pos + 4..]))
}

fn is_partial_magic_with_zero_rest(four: &[u8]) -> bool {
    let magic_bytes = MAN_MAGIC.to_le_bytes();
    (1..4).any(|k| four[..k] == magic_bytes[..k] && four[k..].iter().all(|&b| b == 0))
}

fn replay_manifest_records(
    state: &mut ManifestState,
    raw: &[u8],
    base_offset: usize,
    expected_l0_slots: usize,
    expected_disk_bytes: u64,
    block_bytes: u32,
    subcluster_bits: u8,
) -> Result<usize, String> {
    let mut pos = 0usize;
    while pos < raw.len() {
        let abs_pos = base_offset + pos;
        let remain = raw.len() - pos;
        let total_end = base_offset + raw.len();
        if remain < REC_MIN_BYTES {
            // Only accept a short trailing tail if it is all zeros OR starts with a
            // partial MAN_MAGIC prefix (never non-zero garbage at offset 0).
            let magic_bytes = MAN_MAGIC.to_le_bytes();
            let prefix_len = remain.min(4);
            let is_zero_tail = is_all_zero_slice(&raw[pos..]);
            if is_zero_tail
                && abs_pos >= MANIFEST_PREALLOC_MIN_WRITE_POS as usize
                && total_end.is_multiple_of(MANIFEST_PREALLOC_CHUNK_BYTES as usize)
            {
                break;
            }
            let is_magic_prefix = raw[pos..pos + prefix_len] == magic_bytes[..prefix_len];
            if is_zero_tail || is_magic_prefix {
                state.recovered_torn_tail = true;
                break;
            }
            return Err(format!(
                "corrupt short KIDOCOW3 manifest tail ({remain} B) at offset {abs_pos}"
            ));
        }
        let magic = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
        if magic != MAN_MAGIC {
            if is_all_zero_slice(&raw[pos..]) {
                if abs_pos >= MANIFEST_PREALLOC_MIN_WRITE_POS as usize
                    && remain <= MANIFEST_PREALLOC_CHUNK_BYTES as usize
                    && total_end
                        <= abs_pos.next_multiple_of(MANIFEST_PREALLOC_CHUNK_BYTES as usize)
                {
                    if !total_end.is_multiple_of(MANIFEST_PREALLOC_CHUNK_BYTES as usize) {
                        state.recovered_torn_tail = true;
                    }
                    break;
                }
                if remain <= MAX_MAN_REC_BYTES {
                    state.recovered_torn_tail = true;
                    break;
                }
            }
            if (magic == 0 || is_partial_magic_with_zero_rest(&raw[pos..pos + 4]))
                && (is_prealloc_torn_tail(abs_pos, pos, raw, base_offset)
                    || (abs_pos >= MANIFEST_PREALLOC_MIN_WRITE_POS as usize
                        && remain
                            <= MAX_MAN_REC_BYTES
                                .saturating_add(MANIFEST_PREALLOC_CHUNK_BYTES as usize)
                        && total_end
                            <= abs_pos.next_multiple_of(MANIFEST_PREALLOC_CHUNK_BYTES as usize)
                        && is_all_zero_slice(&raw[pos + 4..])))
            {
                state.recovered_torn_tail = true;
                break;
            }
            return Err(format!(
                "corrupt KIDOCOW3 manifest magic {magic:#010x} at offset {abs_pos}"
            ));
        }
        let rec_len = u32::from_le_bytes(raw[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let rec_type = raw[pos + 8];

        // REC_CHECKPOINT / REC_CHECKPOINT_V2 is written atomically via temp+fsync+rename and can
        // NEVER be an in-place torn append; any corruption fails closed unconditionally.
        let is_checkpoint = matches!(rec_type, REC_CHECKPOINT | REC_CHECKPOINT_V2);
        if is_checkpoint && abs_pos > 0 {
            return Err(format!(
                "unexpected KIDOCOW3 checkpoint record at non-zero offset {abs_pos}"
            ));
        }
        let max_len = if is_checkpoint {
            MAX_MANIFEST_FILE_BYTES as usize
        } else {
            MAX_MAN_REC_BYTES
        };
        if rec_len < REC_MIN_BYTES || rec_len > max_len {
            let zero_after_magic = abs_pos >= MANIFEST_PREALLOC_MIN_WRITE_POS as usize
                && remain <= MAX_MAN_REC_BYTES.saturating_add(MANIFEST_PREALLOC_CHUNK_BYTES as usize)
                && total_end <= abs_pos.next_multiple_of(MANIFEST_PREALLOC_CHUNK_BYTES as usize)
                && is_all_zero_slice(&raw[pos + 4..]);
            if !is_checkpoint
                && (is_prealloc_torn_tail(abs_pos, pos, raw, base_offset) || zero_after_magic)
            {
                state.recovered_torn_tail = true;
                break;
            }
            return Err(format!(
                "invalid KIDOCOW3 manifest record length {rec_len} at offset {abs_pos}"
            ));
        }

        let Some(rec_end) = pos.checked_add(rec_len) else {
            return Err(format!("manifest record length overflow at offset {abs_pos}"));
        };
        if rec_end > raw.len() {
            let can_recover = !is_checkpoint
                && (remain <= MAX_MAN_REC_BYTES
                    || is_prealloc_torn_tail(abs_pos, pos, raw, base_offset))
                && !has_later_valid_frame(&raw[pos + 4..]);
            if !can_recover {
                return Err(format!(
                    "truncated or corrupt KIDOCOW3 manifest record at offset {abs_pos}"
                ));
            }
            state.recovered_torn_tail = true;
            break;
        }
        let abs_rec_end = base_offset + rec_end;
        let trailing_zero_pad = abs_pos >= MANIFEST_PREALLOC_MIN_WRITE_POS as usize
            && total_end <= abs_rec_end.next_multiple_of(MANIFEST_PREALLOC_CHUNK_BYTES as usize)
            && is_bounded_zero_padding_tail(&raw[rec_end..]);
        if raw[pos + 9..pos + 12] != [0u8; 3] {
            let can_recover = !is_checkpoint
                && (((rec_end == raw.len() || trailing_zero_pad)
                    && (rec_end - pos) <= MAX_MAN_REC_BYTES)
                    || is_prealloc_torn_tail(abs_pos, pos, raw, base_offset))
                && !has_later_valid_frame(&raw[pos + 4..]);
            if can_recover {
                state.recovered_torn_tail = true;
                break;
            }
            return Err(format!(
                "non-zero reserved bytes in KIDOCOW3 manifest at offset {abs_pos}"
            ));
        }
        let crc_off = rec_end - REC_CRC_BYTES;
        let expected_crc = u32::from_le_bytes(raw[crc_off..rec_end].try_into().unwrap());
        let actual_crc = crc32c(&raw[pos..crc_off]);
        if actual_crc != expected_crc {
            let can_recover = !is_checkpoint
                && (((rec_end == raw.len() || trailing_zero_pad)
                    && (rec_end - pos) <= MAX_MAN_REC_BYTES)
                    || is_prealloc_torn_tail(abs_pos, pos, raw, base_offset))
                && !has_later_valid_frame(&raw[pos + 4..]);
            if can_recover {
                state.recovered_torn_tail = true;
                break;
            }
            return Err(format!(
                "KIDOCOW3 manifest CRC mismatch at offset {abs_pos}"
            ));
        }

        let payload = &raw[pos + REC_HDR_BYTES..crc_off];
        let mut cur = Cursor::new(payload);
        match rec_type {
            REC_CREATE_SNAP | REC_CREATE_SNAP_V2 => {
                let snap_id = cur.read_u64()?;
                let parent_id = cur.read_u64()?;
                let epoch = cur.read_u64()?;
                let disk_bytes = cur.read_u64()?;
                let next_seg_id = cur.read_u32()?;
                let active_seg_id = cur.read_u32()?;
                let active_seg_tail = cur.read_u64()?;
                let merkle_root = cur.read_bytes32()?;
                let l0_cnt = cur.read_u32()? as usize;
                if l0_cnt != expected_l0_slots {
                    return Err(format!(
                        "manifest CreateSnap L0 count {l0_cnt} != expected {expected_l0_slots}"
                    ));
                }
                let mut l0_ptrs = Vec::with_capacity(l0_cnt.min(cur.remaining() / 8));
                for _ in 0..l0_cnt {
                    l0_ptrs.push(cur.read_u64()?);
                }
                let delta_bytes_written = if rec_type == REC_CREATE_SNAP_V2 {
                    cur.read_u64()?
                } else {
                    0
                };
                cur.ensure_eof()?;
                validate_l0_ptrs(&l0_ptrs, expected_l0_slots)?;
                if snap_id == 0 || state.snapshots.contains_key(&snap_id) {
                    return Err(format!("invalid or duplicate manifest snap_id {snap_id}"));
                }
                if disk_bytes != expected_disk_bytes {
                    return Err(format!(
                        "manifest snap {snap_id} disk_bytes {disk_bytes} != volume {expected_disk_bytes}"
                    ));
                }
                let expected_merkle =
                    compute_snap_merkle(disk_bytes, block_bytes, subcluster_bits, &l0_ptrs);
                if merkle_root != expected_merkle {
                    return Err(format!("manifest snap {snap_id} merkle_root mismatch"));
                }
                let next_sid = snap_id
                    .checked_add(1)
                    .ok_or_else(|| "manifest snap_id overflow".to_string())?;
                state.epoch = state.epoch.max(epoch);
                state.next_snap_id = state.next_snap_id.max(next_sid);
                state.next_seg_id = state.next_seg_id.max(next_seg_id.max(1));
                state.active_seg_id = active_seg_id;
                state.active_seg_tail = active_seg_tail;
                state.latest_snap_id = snap_id;
                state.snapshots.insert(
                    snap_id,
                    SnapRecord {
                        snap_id,
                        parent_id,
                        epoch,
                        disk_bytes,
                        delta_bytes_written,
                        merkle_root,
                        l0_ptrs,
                    },
                );
            }
            REC_DELETE_SNAP => {
                let snap_id = cur.read_u64()?;
                let epoch = cur.read_u64()?;
                cur.ensure_eof()?;
                if snap_id == 0 {
                    return Err("manifest DeleteSnap has zero snap_id".to_string());
                }
                state.snapshots.remove(&snap_id);
                state.epoch = state.epoch.max(epoch);
                if state.latest_snap_id == snap_id {
                    state.latest_snap_id = state.snapshots.keys().next_back().copied().unwrap_or(0);
                }
            }
            REC_GC_COMMIT => {
                let epoch = cur.read_u64()?;
                let next_seg_id = cur.read_u32()?;
                let active_seg_id = cur.read_u32()?;
                let active_seg_tail = cur.read_u64()?;
                let remap_cnt = cur.read_u32()? as usize;
                let quar_cnt = cur.read_u32()? as usize;
                let recl_cnt = cur.read_u32()? as usize;
                if remap_cnt > MAX_SNAPS_IN_CHECKPOINT
                    || quar_cnt > MAX_QUAR_ENTRIES
                    || recl_cnt > MAX_QUAR_ENTRIES
                {
                    return Err("manifest GcCommit entry count exceeds bound".to_string());
                }
                let min_remap_bytes = 44usize.saturating_add(expected_l0_slots.saturating_mul(8));
                let mut remaps =
                    Vec::with_capacity(remap_cnt.min(cur.remaining() / min_remap_bytes.max(1)));
                for _ in 0..remap_cnt {
                    let sid = cur.read_u64()?;
                    let merkle = cur.read_bytes32()?;
                    let l0_cnt = cur.read_u32()? as usize;
                    if l0_cnt != expected_l0_slots {
                        return Err("manifest GcCommit L0 count mismatch".to_string());
                    }
                    let mut l0 = Vec::with_capacity(l0_cnt.min(cur.remaining() / 8));
                    for _ in 0..l0_cnt {
                        l0.push(cur.read_u64()?);
                    }
                    validate_l0_ptrs(&l0, expected_l0_slots)?;
                    let expected_merkle = compute_snap_merkle(
                        expected_disk_bytes,
                        block_bytes,
                        subcluster_bits,
                        &l0,
                    );
                    if merkle != expected_merkle {
                        return Err(format!("manifest GcCommit snap {sid} merkle mismatch"));
                    }
                    remaps.push((sid, l0, merkle));
                }
                let mut quars = Vec::with_capacity(quar_cnt.min(cur.remaining() / 12));
                for _ in 0..quar_cnt {
                    let seg_id = cur.read_u32()?;
                    let dead_ep = cur.read_u64()?;
                    if seg_id == 0 || seg_id > MAX_SEG_ID {
                        return Err(format!("invalid quarantined seg_id {seg_id} in GcCommit"));
                    }
                    quars.push((seg_id, dead_ep));
                }
                let mut recls = Vec::with_capacity(recl_cnt.min(cur.remaining() / 4));
                for _ in 0..recl_cnt {
                    let seg_id = cur.read_u32()?;
                    if seg_id == 0 || seg_id > MAX_SEG_ID {
                        return Err(format!("invalid reclaimed seg_id {seg_id} in GcCommit"));
                    }
                    recls.push(seg_id);
                }
                cur.ensure_eof()?;
                state.epoch = state.epoch.max(epoch);
                state.next_seg_id = state.next_seg_id.max(next_seg_id.max(1));
                state.active_seg_id = active_seg_id;
                state.active_seg_tail = active_seg_tail;
                for (sid, l0, merkle) in remaps {
                    if let Some(rec) = state.snapshots.get_mut(&sid) {
                        rec.l0_ptrs = l0;
                        rec.merkle_root = merkle;
                    }
                }
                for (seg_id, dead_epoch) in quars {
                    state.quarantined.entry(seg_id).or_insert(dead_epoch);
                }
                for seg_id in recls {
                    state.quarantined.remove(&seg_id);
                }
            }
            REC_CHECKPOINT | REC_CHECKPOINT_V2 => {
                let next_snap_id = cur.read_u64()?;
                let epoch = cur.read_u64()?;
                let next_seg_id = cur.read_u32()?;
                let active_seg_id = cur.read_u32()?;
                let active_seg_tail = cur.read_u64()?;
                let latest_snap_id = cur.read_u64()?;
                let snap_cnt = cur.read_u32()? as usize;
                let quar_cnt = cur.read_u32()? as usize;
                if snap_cnt > MAX_SNAPS_IN_CHECKPOINT || quar_cnt > MAX_QUAR_ENTRIES {
                    return Err("manifest checkpoint counts exceed limit".to_string());
                }
                let mut snaps = BTreeMap::new();
                for _ in 0..snap_cnt {
                    let snap_id = cur.read_u64()?;
                    let parent_id = cur.read_u64()?;
                    let snap_epoch = cur.read_u64()?;
                    let disk_bytes = cur.read_u64()?;
                    let merkle_root = cur.read_bytes32()?;
                    let l0_cnt = cur.read_u32()? as usize;
                    if l0_cnt != expected_l0_slots {
                        return Err("manifest checkpoint L0 count mismatch".to_string());
                    }
                    let mut l0_ptrs = Vec::with_capacity(l0_cnt.min(cur.remaining() / 8));
                    for _ in 0..l0_cnt {
                        l0_ptrs.push(cur.read_u64()?);
                    }
                    let delta_bytes_written = if rec_type == REC_CHECKPOINT_V2 {
                        cur.read_u64()?
                    } else {
                        0
                    };
                    validate_l0_ptrs(&l0_ptrs, expected_l0_slots)?;
                    if snap_id == 0 || snaps.contains_key(&snap_id) {
                        return Err(format!("invalid or duplicate checkpoint snap_id {snap_id}"));
                    }
                    if disk_bytes != expected_disk_bytes {
                        return Err(format!(
                            "checkpoint snap {snap_id} disk_bytes {disk_bytes} != volume {expected_disk_bytes}"
                        ));
                    }
                    let expected_merkle =
                        compute_snap_merkle(disk_bytes, block_bytes, subcluster_bits, &l0_ptrs);
                    if merkle_root != expected_merkle {
                        return Err(format!("checkpoint snap {snap_id} merkle mismatch"));
                    }
                    snaps.insert(
                        snap_id,
                        SnapRecord {
                            snap_id,
                            parent_id,
                            epoch: snap_epoch,
                            disk_bytes,
                            delta_bytes_written,
                            merkle_root,
                            l0_ptrs,
                        },
                    );
                }
                let mut quarantined = BTreeMap::new();
                for _ in 0..quar_cnt {
                    let seg_id = cur.read_u32()?;
                    let dead_ep = cur.read_u64()?;
                    if seg_id == 0 || seg_id > MAX_SEG_ID {
                        return Err(format!("invalid quarantined seg_id {seg_id} in checkpoint"));
                    }
                    quarantined.insert(seg_id, dead_ep);
                }
                cur.ensure_eof()?;
                state.snapshots = snaps;
                state.quarantined = quarantined;
                state.next_snap_id = next_snap_id.max(1);
                state.epoch = epoch;
                state.next_seg_id = next_seg_id.max(1);
                state.active_seg_id = active_seg_id;
                state.active_seg_tail = active_seg_tail;
                state.latest_snap_id = latest_snap_id;
            }
            other => {
                return Err(format!(
                    "unknown KIDOCOW3 manifest record type {other} at offset {abs_pos}"
                ));
            }
        }
        pos = rec_end;
    }
    Ok(pos)
}
