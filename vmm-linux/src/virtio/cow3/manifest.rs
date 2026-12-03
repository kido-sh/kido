use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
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
    write_pos: u64,
    auto_ckpt_bytes: u64,
    next_ckpt_at: u64,
    read_only: bool,
    expected_l0_slots: usize,
    pub state: ManifestState,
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
        let file_len = meta.len();
        if file_len > MAX_MANIFEST_FILE_BYTES {
            return Err(format!(
                "KIDOCOW3 manifest '{manifest_name}' size {file_len} exceeds limit {MAX_MANIFEST_FILE_BYTES}"
            ));
        }
        let raw_len = file_len as usize;
        let mut raw = vec![0u8; raw_len];
        let mut done = 0usize;
        while done < raw_len {
            match file.read_at(&mut raw[done..], done as u64) {
                Ok(0) => break,
                Ok(n) => done += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(format!("read KIDOCOW3 manifest '{manifest_name}': {e}"));
                }
            }
        }
        raw.truncate(done);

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
        let auto_ckpt_bytes = AUTO_CKPT_BYTES;
        let next_ckpt_at = write_pos
            .saturating_mul(2)
            .max(auto_ckpt_bytes)
            .min(MAX_MANIFEST_FILE_BYTES);
        Ok(Self {
            arena_dir_fd: dir_fd,
            manifest_name: manifest_name.to_string(),
            file,
            write_pos,
            auto_ckpt_bytes,
            next_ckpt_at,
            read_only,
            expected_l0_slots,
            state,
        })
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
        if framed_len > MAX_MAN_REC_BYTES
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
        let res = (|| -> Result<(), CowError> {
            write_all_at_retry(&tmp_file, &framed, 0)?;
            sync_all_retry(&tmp_file)?;
            let rc = unsafe { libc::renameat(dir_fd, c_tmp.as_ptr(), dir_fd, c_dst.as_ptr()) };
            if rc != 0 {
                return Err(CowError::Io(
                    io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(libc::EIO),
                ));
            }
            sync_dir_fd(dir_fd)?;
            Ok(())
        })();
        if let Err(e) = res {
            drop(tmp_file);
            unsafe {
                libc::unlinkat(dir_fd, c_tmp.as_ptr(), 0);
            }
            return Err(e);
        }
        self.file = tmp_file;
        self.write_pos = framed.len() as u64;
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

    fn append_framed(&mut self, rec_type: u8, payload: &[u8], sync: bool) -> Result<(), CowError> {
        let framed = encode_framed_record(rec_type, payload)?;
        if self.write_pos.saturating_add(framed.len() as u64) > MAX_MANIFEST_FILE_BYTES {
            return Err(CowError::NoSpace);
        }
        write_all_at_retry(&self.file, &framed, self.write_pos)?;
        if sync {
            sync_data_retry(&self.file)?;
        }
        self.write_pos += framed.len() as u64;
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

fn replay_manifest_bytes(
    raw: &[u8],
    expected_l0_slots: usize,
    expected_disk_bytes: u64,
    block_bytes: u32,
    subcluster_bits: u8,
) -> Result<(ManifestState, usize), String> {
    let mut state = ManifestState::default();
    let mut pos = 0usize;
    while pos < raw.len() {
        let remain = raw.len() - pos;
        if remain < REC_MIN_BYTES {
            // Only accept a short trailing tail if it is all zeros OR starts with a
            // partial MAN_MAGIC prefix (never non-zero garbage at offset 0).
            let magic_bytes = MAN_MAGIC.to_le_bytes();
            let prefix_len = remain.min(4);
            let is_zero_tail = raw[pos..].iter().all(|&b| b == 0);
            let is_magic_prefix = raw[pos..pos + prefix_len] == magic_bytes[..prefix_len];
            if is_zero_tail || is_magic_prefix {
                state.recovered_torn_tail = true;
                break;
            }
            return Err(format!(
                "corrupt short KIDOCOW3 manifest tail ({remain} B) at offset {pos}"
            ));
        }
        let magic = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
        if magic != MAN_MAGIC {
            if raw[pos..].iter().all(|&b| b == 0) && remain <= MAX_MAN_REC_BYTES {
                state.recovered_torn_tail = true;
                break;
            }
            return Err(format!(
                "corrupt KIDOCOW3 manifest magic {magic:#010x} at offset {pos}"
            ));
        }
        let rec_len = u32::from_le_bytes(raw[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let rec_type = raw[pos + 8];

        // REC_CHECKPOINT / REC_CHECKPOINT_V2 is written atomically via temp+fsync+rename and can
        // NEVER be an in-place torn append; any corruption fails closed unconditionally.
        let is_checkpoint = matches!(rec_type, REC_CHECKPOINT | REC_CHECKPOINT_V2);
        let max_len = if is_checkpoint {
            MAX_MANIFEST_FILE_BYTES as usize
        } else {
            MAX_MAN_REC_BYTES
        };
        if rec_len < REC_MIN_BYTES || rec_len > max_len {
            return Err(format!(
                "invalid KIDOCOW3 manifest record length {rec_len} at offset {pos}"
            ));
        }

        let Some(rec_end) = pos.checked_add(rec_len) else {
            return Err(format!("manifest record length overflow at offset {pos}"));
        };
        if rec_end > raw.len() {
            if is_checkpoint || remain > MAX_MAN_REC_BYTES || has_later_valid_frame(&raw[pos + 4..])
            {
                return Err(format!(
                    "truncated or corrupt KIDOCOW3 manifest record at offset {pos}"
                ));
            }
            state.recovered_torn_tail = true;
            break;
        }
        if raw[pos + 9..pos + 12] != [0u8; 3] {
            if !is_checkpoint
                && rec_end == raw.len()
                && remain <= MAX_MAN_REC_BYTES
                && !has_later_valid_frame(&raw[pos + 4..])
            {
                state.recovered_torn_tail = true;
                break;
            }
            return Err(format!(
                "non-zero reserved bytes in KIDOCOW3 manifest at offset {pos}"
            ));
        }
        let crc_off = rec_end - REC_CRC_BYTES;
        let expected_crc = u32::from_le_bytes(raw[crc_off..rec_end].try_into().unwrap());
        let actual_crc = crc32c(&raw[pos..crc_off]);
        if actual_crc != expected_crc {
            if !is_checkpoint
                && rec_end == raw.len()
                && remain <= MAX_MAN_REC_BYTES
                && !has_later_valid_frame(&raw[pos + 4..])
            {
                state.recovered_torn_tail = true;
                break;
            }
            return Err(format!(
                "KIDOCOW3 manifest CRC mismatch at offset {pos}"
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
                    "unknown KIDOCOW3 manifest record type {other} at offset {pos}"
                ));
            }
        }
        pos = rec_end;
    }
    Ok((state, pos))
}
