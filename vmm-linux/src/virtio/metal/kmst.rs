use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::Shutdown;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use super::bar4::*;
use super::launch::IsolatedShaderCacheDir;
use super::proto::*;
use super::resolve::{
    resolve_metal_worker_for_spec, select_restore_worker_spec, validate_worker_spec,
};
use super::slot_loop::{SlotBuildParams, SlotJob, SlotRuntime, WorkerCkptOutput};
use super::worker::*;
use super::VirtioMetal;

impl VirtioMetal {
    /// Drains all in-flight VirtIO GPU RPCs on every active slot so guest RAM,
    /// VirtIO used rings, and vGIC IRQ lines are fully settled before VM capture.
    pub fn quiesce_for_snapshot(&self) -> Result<(), String> {
        self.wait_initial_attach();
        let (slots, detaching, unconfirmed, has_quarantined_bar4) = {
            let st = self.state.lock().unwrap();
            let active: Vec<Arc<SlotRuntime>> = st.slots.values().cloned().collect();
            let det: Vec<Arc<SlotRuntime>> = st.detaching_slots.values().cloned().collect();
            let unc: Vec<(u64, u64)> = st.unconfirmed_guest_dma_extents.iter().copied().collect();
            (active, det, unc, !st.quarantined_bar4.is_empty())
        };
        if !unconfirmed.is_empty() || has_quarantined_bar4 {
            self.mark_guest_extents_dirty(&unconfirmed);
            return Err(
                "EBUSY: GPU device has unconfirmed guest-dmabuf or quarantined BAR4 DMA teardown; cannot snapshot"
                    .to_string(),
            );
        }
        let deadline = self
            .policy
            .effective_drain_timeout()
            .and_then(|d| Instant::now().checked_add(d));
        for slot in detaching {
            let rem = deadline
                .map(|dl| dl.saturating_duration_since(Instant::now()))
                .unwrap_or(Duration::from_secs(5));
            let wait_res = super::guest_dma::wait_detaching_slot_teardown(self, &slot, rem);
            let dirty_exts: Vec<(u64, u64)> = {
                let gdmas = slot.tracked_guest_dmabufs.lock().unwrap();
                gdmas.values().flat_map(|v| v.iter().copied()).collect()
            };
            if !dirty_exts.is_empty() {
                self.mark_guest_extents_dirty(&dirty_exts);
            }
            if !wait_res.confirmed || wait_res.unconfirmed_guest_dma || !dirty_exts.is_empty() {
                return Err(format!(
                    "EBUSY: detaching GPU slot {} teardown did not confirm before snapshot",
                    slot.slot_id
                ));
            }
        }
        for slot in slots {
            let tx = slot.tx.lock().unwrap().clone();
            let Some(tx) = tx else {
                let rem = deadline
                    .map(|dl| dl.saturating_duration_since(Instant::now()))
                    .unwrap_or(Duration::from_secs(5));
                let wait_res = super::guest_dma::wait_detaching_slot_teardown(self, &slot, rem);
                let dirty_exts: Vec<(u64, u64)> = {
                    let gdmas = slot.tracked_guest_dmabufs.lock().unwrap();
                    gdmas.values().flat_map(|v| v.iter().copied()).collect()
                };
                if !dirty_exts.is_empty() {
                    self.mark_guest_extents_dirty(&dirty_exts);
                }
                if !wait_res.confirmed || wait_res.unconfirmed_guest_dma || !dirty_exts.is_empty() {
                    return Err(format!(
                        "EBUSY: GPU slot {} entered detach/shutdown without confirmed teardown during quiesce",
                        slot.slot_id
                    ));
                }
                continue;
            };
            let (reply_tx, reply_rx) = mpsc::sync_channel::<Result<(), String>>(1);
            if tx.send(SlotJob::Quiesce { reply: reply_tx }).is_err() {
                let rem = deadline
                    .map(|dl| dl.saturating_duration_since(Instant::now()))
                    .unwrap_or(Duration::from_secs(5));
                let _ = super::guest_dma::wait_detaching_slot_teardown(self, &slot, rem);
                return Err(format!(
                    "GPU slot {} worker thread stopped during quiesce",
                    slot.slot_id
                ));
            }
            if let Some(dl) = deadline {
                let rem = dl.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(format!(
                        "EBUSY: GPU slot {} quiesce drain timed out",
                        slot.slot_id
                    ));
                }
                match reply_rx.recv_timeout(rem) {
                    Ok(res) => res?,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        return Err(format!(
                            "EBUSY: GPU slot {} quiesce drain timed out",
                            slot.slot_id
                        ));
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        let rem2 = dl.saturating_duration_since(Instant::now());
                        let _ = super::guest_dma::wait_detaching_slot_teardown(self, &slot, rem2);
                        return Err(format!(
                            "GPU slot {} worker thread disconnected during quiesce",
                            slot.slot_id
                        ));
                    }
                }
            } else {
                reply_rx
                    .recv()
                    .map_err(|e| format!("GPU slot {} quiesce failed: {e}", slot.slot_id))??;
            }
            // Mark any active guest-dmabuf pinned GPA extents dirty so DmaDirtyTracker
            // captures GPU writes that bypassed KVM stage-2 dirty logging.
            let dirty_exts: Vec<(u64, u64)> = {
                let gdmas = slot.tracked_guest_dmabufs.lock().unwrap();
                gdmas.values().flat_map(|v| v.iter().copied()).collect()
            };
            self.mark_guest_extents_dirty(&dirty_exts);
        }
        let (unconfirmed_after, has_quarantined_after) = {
            let st = self.state.lock().unwrap();
            (
                st.unconfirmed_guest_dma_extents
                    .iter()
                    .copied()
                    .collect::<Vec<_>>(),
                !st.quarantined_bar4.is_empty(),
            )
        };
        if !unconfirmed_after.is_empty() || has_quarantined_after {
            self.mark_guest_extents_dirty(&unconfirmed_after);
            return Err(
                "EBUSY: GPU device recorded unconfirmed DMA teardown or quarantined BAR4 during quiesce"
                    .to_string(),
            );
        }
        // Quiesce any external display sink AFTER GPU slots finish draining so failed GPU
        // drains never disrupt active presentation and zero external SHM/DMA-BUF references
        // remain live across the snapshot boundary.
        if let Some(sink) = self.display_sink.lock().unwrap().clone() {
            let rem = match deadline {
                Some(dl) => {
                    let r = dl.saturating_duration_since(Instant::now());
                    if r.is_zero() {
                        return Err(
                            "EBUSY: display sink quiesce skipped because drain deadline expired"
                                .to_string(),
                        );
                    }
                    r
                }
                None => Duration::from_secs(2),
            };
            sink.quiesce_for_snapshot(rem)?;
        }
        Ok(())
    }

    /// Pre-checks whether all active GPU slots can be checkpointed or migrated
    /// without mutating state or writing RAM artifacts. Returns `Err("EBUSY: ...")`
    /// if any active or detaching slot holds guest-dmabuf zero-copy buffers or any
    /// prior slot failed to confirm guest-dmabuf teardown.
    pub fn can_checkpoint(&self) -> Result<(), String> {
        self.wait_initial_attach();
        let (slots, detaching, unconfirmed, has_quarantined_bar4) = {
            let st = self.state.lock().unwrap();
            let active: Vec<Arc<SlotRuntime>> = st.slots.values().cloned().collect();
            let det: Vec<Arc<SlotRuntime>> = st.detaching_slots.values().cloned().collect();
            let unc: Vec<(u64, u64)> = st.unconfirmed_guest_dma_extents.iter().copied().collect();
            (active, det, unc, !st.quarantined_bar4.is_empty())
        };
        if !unconfirmed.is_empty() || has_quarantined_bar4 {
            self.mark_guest_extents_dirty(&unconfirmed);
            return Err(
                "EBUSY: GPU device cannot checkpoint after unconfirmed DMA or quarantined BAR4 teardown"
                    .to_string(),
            );
        }
        for slot in slots.iter().chain(detaching.iter()) {
            let inflight = slot.inflight_guest_dmabuf_creates.load(Ordering::SeqCst) > 0;
            let dirty_exts: Vec<(u64, u64)> = {
                let gdmas = slot.tracked_guest_dmabufs.lock().unwrap();
                gdmas.values().flat_map(|v| v.iter().copied()).collect()
            };
            if inflight || !dirty_exts.is_empty() {
                self.mark_guest_extents_dirty(&dirty_exts);
                return Err(format!(
                    "EBUSY: GPU slot {} cannot checkpoint while guest-dmabuf zero-copy buffers are active",
                    slot.slot_id
                ));
            }
        }
        Ok(())
    }

    /// Serializes all active GPU slots into `metal-state.kmst` v1 and sparse
    /// `metal-bar4.shm` inside `dir`. When `durable` is true, flushes both files
    /// and the snapshot directory to storage before returning. Returns `Ok(false)`
    /// when dormant (writing no files so non-GPU snapshot fast paths stay unchanged).
    pub fn checkpoint_to_dir(&self, dir: &Path, durable: bool) -> Result<bool, String> {
        static CKPT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
        self.wait_initial_attach();
        self.can_checkpoint()?;

        let (
            slots,
            all_slots,
            detaching,
            unconfirmed,
            has_quarantined_bar4,
            removed_clients,
            topology_epoch,
            next_generation,
            bar_size,
        ) = {
            let st = self.state.lock().unwrap();
            let unc: Vec<(u64, u64)> = st.unconfirmed_guest_dma_extents.iter().copied().collect();
            let qbar4 = !st.quarantined_bar4.is_empty();
            let all: Vec<Arc<SlotRuntime>> = st.slots.values().cloned().collect();
            let active: Vec<Arc<SlotRuntime>> = all
                .iter()
                .filter(|s| {
                    let cur = s.state.load(Ordering::Acquire);
                    cur == KMTL_SLOT_STATE_ONLINE || cur == KMTL_SLOT_STATE_REMOVAL_REQUESTED
                })
                .cloned()
                .collect();
            let det: Vec<Arc<SlotRuntime>> = st.detaching_slots.values().cloned().collect();
            if active.is_empty() && all.is_empty() && det.is_empty() && unc.is_empty() && !qbar4 {
                return Ok(false);
            }
            let removed: Vec<(u32, u32, u32)> = st
                .clients
                .iter()
                .filter(|(_, b)| b.removed)
                .map(|(&cid, b)| (cid, b.slot_id, b.generation))
                .collect();
            (
                active,
                all,
                det,
                unc,
                qbar4,
                removed,
                st.topology_epoch,
                st.next_generation,
                st.bar4.bar_size(),
            )
        };

        if !unconfirmed.is_empty() || has_quarantined_bar4 {
            self.mark_guest_extents_dirty(&unconfirmed);
            return Err(
                "EBUSY: GPU device cannot checkpoint after unconfirmed DMA or quarantined BAR4 teardown"
                    .to_string(),
            );
        }
        for slot in all_slots.iter().chain(detaching.iter()) {
            let inflight = slot.inflight_guest_dmabuf_creates.load(Ordering::SeqCst) > 0;
            let dirty_exts: Vec<(u64, u64)> = {
                let gdmas = slot.tracked_guest_dmabufs.lock().unwrap();
                gdmas.values().flat_map(|v| v.iter().copied()).collect()
            };
            if inflight || !dirty_exts.is_empty() {
                self.mark_guest_extents_dirty(&dirty_exts);
                return Err(format!(
                    "EBUSY: GPU slot {} cannot checkpoint while guest-dmabuf zero-copy buffers are active",
                    slot.slot_id
                ));
            }
        }
        if slots.is_empty() {
            return Ok(false);
        }

        let drain_timeout_ms = self
            .policy
            .effective_drain_timeout()
            .map(|d| d.as_millis().clamp(1, (u64::MAX - 1) as u128) as u64)
            .unwrap_or(0);
        let mut temp_guard = TempFilesGuard::default();

        // 1. Dispatch checkpoints to every active worker in parallel so all
        // slots drain in-flight Vulkan work concurrently under the single
        // wall-clock drain_timeout_ms budget, flush GPU-dirty BAR4 buffers, and
        // publish final completion-page sequences before we snapshot BAR4 SHM.
        enum ScannedWorkerCkpt {
            File {
                path: PathBuf,
                file: File,
                secs: Vec<(u32, u32, u64, u64)>,
            },
            Bytes(Vec<u8>),
        }

        type PendingCkptReply = (u32, PathBuf, mpsc::Receiver<Result<WorkerCkptOutput, String>>);
        let mut pending_replies: Vec<PendingCkptReply> = Vec::with_capacity(slots.len());
        let mut dispatch_err: Option<String> = None;
        for slot in &slots {
            let seq = CKPT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let slot_tmp = dir.join(format!(
                ".kmst-slot-{}-{}-{seq}.tmp",
                slot.slot_id,
                std::process::id()
            ));
            let ckpt_file = match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .mode(0o600)
                .open(&slot_tmp)
            {
                Ok(f) => f,
                Err(e) => {
                    dispatch_err = Some(format!("create '{}': {e}", slot_tmp.display()));
                    break;
                }
            };
            temp_guard.push(slot_tmp.clone());

            let tx = match slot.tx.lock().unwrap().clone() {
                Some(tx) => tx,
                None => {
                    dispatch_err = Some(format!("GPU slot {} worker channel closed", slot.slot_id));
                    break;
                }
            };
            let allow_graphics = (slot.effective_features & KMTL_FEAT_GRAPHICS as u64) != 0;
            let (reply_tx, reply_rx) = mpsc::sync_channel::<Result<WorkerCkptOutput, String>>(1);
            if tx
                .send(SlotJob::Checkpoint {
                    slot_id: slot.slot_id,
                    slot_gen: slot.generation,
                    allow_graphics,
                    drain_timeout_ms,
                    ckpt_file,
                    reply: reply_tx,
                })
                .is_err()
            {
                dispatch_err = Some(format!(
                    "GPU slot {} worker stopped before checkpoint",
                    slot.slot_id
                ));
                break;
            }
            pending_replies.push((slot.slot_id, slot_tmp, reply_rx));
        }

        // Always drain every dispatched reply before returning so no worker is
        // still writing to a temp file when TempFilesGuard unlinks it.
        let mut worker_ckpts: Vec<ScannedWorkerCkpt> = Vec::with_capacity(pending_replies.len());
        let mut max_next_handle = 1u64;
        let mut first_err = dispatch_err;
        for (slot_id, slot_tmp, reply_rx) in pending_replies {
            let output = match reply_rx.recv() {
                Ok(Ok(out)) => out,
                Ok(Err(e)) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                    continue;
                }
                Err(_) => {
                    if first_err.is_none() {
                        first_err = Some(format!(
                            "GPU slot {slot_id} worker thread disconnected during checkpoint"
                        ));
                    }
                    continue;
                }
            };
            if first_err.is_some() {
                continue;
            }
            match output {
                WorkerCkptOutput::File(mut f) => match scan_kmst_file_sections(&mut f) {
                    Ok((whdr, secs)) => {
                        max_next_handle = max_next_handle.max(whdr.next_handle);
                        worker_ckpts.push(ScannedWorkerCkpt::File {
                            path: slot_tmp,
                            file: f,
                            secs,
                        });
                    }
                    Err(e) => first_err = Some(e),
                },
                WorkerCkptOutput::Bytes(blob) => match parse_kmst_sections(&blob) {
                    Ok((whdr, _)) => {
                        max_next_handle = max_next_handle.max(whdr.next_handle);
                        worker_ckpts.push(ScannedWorkerCkpt::Bytes(blob));
                    }
                    Err(e) => first_err = Some(e),
                },
            }
        }
        if let Some(e) = first_err {
            return Err(e);
        }

        // 2. Save sparse BAR4 backing image (zero pages remain holes).
        let bar4_path = dir.join(KMST_BAR4_FILE_NAME);
        let kmst_path = dir.join(KMST_FILE_NAME);
        let bar4_slices: Vec<(u64, Arc<ShmBacking>)> = slots
            .iter()
            .map(|s| (s.bar4_offset, Arc::clone(&s.shm)))
            .collect();
        if let Err(e) = write_bar4_sparse(&bar4_path, &bar4_slices, durable) {
            let _ = std::fs::remove_file(&bar4_path);
            return Err(e);
        }

        // 3. Fast path for single-slot checkpoints whose worker already emitted a
        // leading fixed-size KMST_SEC_SLOTS section: patch the 64-byte header and
        // 448-byte slot record in place and rename directly, avoiding a full 2x
        // read+write copy of multi-hundred-MiB GPU texture/buffer payloads.
        let can_commit_in_place = slots.len() == 1
            && worker_ckpts.len() == 1
            && removed_clients.is_empty()
            && matches!(
                worker_ckpts.first(),
                Some(ScannedWorkerCkpt::File { secs, .. })
                    if secs.len() <= KMST_MAX_SECTIONS
                        && matches!(
                            secs.first(),
                            Some(&(KMST_SEC_SLOTS, _, data_off, payload_len))
                                if data_off == (KMST_HDR_LEN + KMST_SEC_HDR_LEN) as u64
                                    && payload_len == KMST_SLOT_REC_LEN as u64
                        )
                        && !secs[1..].iter().any(|s| s.0 == KMST_SEC_SLOTS)
            );

        if can_commit_in_place {
            let Some(ScannedWorkerCkpt::File {
                path: slot_tmp,
                mut file,
                secs,
            }) = worker_ckpts.pop()
            else {
                unreachable!();
            };
            let commit_res: Result<(), String> = (|| {
                let expected_len = file
                    .metadata()
                    .map_err(|e| format!("stat KMST file: {e}"))?
                    .len();
                let slot = &slots[0];
                let rec = KmstSlotRec {
                    slot_id: slot.slot_id,
                    generation: slot.generation,
                    state: slot.state.load(Ordering::Acquire),
                    flags: slot.flags,
                    bar4_offset: slot.bar4_offset,
                    bar4_size: slot.bar4_size,
                    private_vram_bytes: slot.private_vram_bytes,
                    lease_min_ns: slot.lease_min.as_nanos().min(u64::MAX as u128) as u64,
                    effective_features: slot.effective_features,
                    effective_family_mask: slot.effective_family_mask,
                    spec: slot.spec.clone(),
                    info: slot.dev_info,
                };
                let mut slot_payload = Vec::with_capacity(KMST_SLOT_REC_LEN);
                rec.encode(&mut slot_payload);
                file.seek(SeekFrom::Start(KMST_HDR_LEN as u64))
                    .map_err(|e| format!("seek KMST slot section: {e}"))?;
                write_kmst_section_hdr(&mut file, KMST_SEC_SLOTS, 1, slot_payload.len() as u64)?;
                file.write_all(&slot_payload)
                    .map_err(|e| format!("write KMST slot section: {e}"))?;

                let host_page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
                let hdr = KmstHeader {
                    flags: 0,
                    host_page_size: if host_page > 0 {
                        host_page as u32
                    } else {
                        DARWIN_PAGE_SIZE
                    },
                    shm_limit_bytes: bar_size,
                    next_handle: max_next_handle,
                    next_session_tok: 0,
                    topology_epoch,
                    hotplug_next_gen: next_generation,
                    hotplug_max_slots: self.policy.max_slots,
                    section_count: secs.len() as u32,
                };
                file.seek(SeekFrom::Start(0))
                    .map_err(|e| format!("seek KMST header: {e}"))?;
                file.write_all(&hdr.encode())
                    .map_err(|e| format!("write KMST header: {e}"))?;
                file.flush()
                    .map_err(|e| format!("flush KMST file: {e}"))?;
                let after_len = file
                    .metadata()
                    .map_err(|e| format!("stat KMST file after patch: {e}"))?
                    .len();
                if after_len != expected_len {
                    return Err(format!(
                        "KMST file size changed during in-place commit ({expected_len} -> {after_len})"
                    ));
                }
                let (verified_hdr, verified_secs) = scan_kmst_file_sections(&mut file)?;
                if verified_hdr.section_count != secs.len() as u32 || verified_secs != secs {
                    return Err(
                        "KMST section table changed unexpectedly during in-place commit"
                            .to_string(),
                    );
                }
                if durable {
                    file.sync_data()
                        .map_err(|e| format!("sync KMST file: {e}"))?;
                }
                drop(file);

                std::fs::rename(&slot_tmp, &kmst_path).map_err(|e| {
                    format!(
                        "rename '{}' -> '{}': {e}",
                        slot_tmp.display(),
                        kmst_path.display()
                    )
                })?;
                temp_guard.disarm(&slot_tmp);
                if durable {
                    sync_dir(dir)?;
                }
                Ok(())
            })();

            if let Err(e) = commit_res {
                let _ = std::fs::remove_file(&bar4_path);
                let _ = std::fs::remove_file(&kmst_path);
                return Err(e);
            }
            drop(temp_guard);
            return Ok(true);
        }

        // 4. Stream-merge metal-state.kmst v1 with KMST_SEC_SLOTS + worker sections
        // without buffering multi-GiB VRAM sections in memory.
        let merge_seq = CKPT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let kmst_tmp = dir.join(format!(
            ".{KMST_FILE_NAME}.{}.{merge_seq}.tmp",
            std::process::id()
        ));
        let merge_res: Result<(), String> = (|| {
            let mut out_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .mode(0o600)
                .open(&kmst_tmp)
                .map_err(|e| format!("create '{}': {e}", kmst_tmp.display()))?;
            temp_guard.push(kmst_tmp.clone());

            // Reserve 64-byte header at offset 0; backfilled once section_count is final.
            out_file
                .write_all(&[0u8; KMST_HDR_LEN])
                .map_err(|e| format!("write KMST header placeholder: {e}"))?;

            let mut section_count = 0u32;

            let mut slots_payload = Vec::with_capacity(slots.len() * KMST_SLOT_REC_LEN);
            for slot in &slots {
                let rec = KmstSlotRec {
                    slot_id: slot.slot_id,
                    generation: slot.generation,
                    state: slot.state.load(Ordering::Acquire),
                    flags: slot.flags,
                    bar4_offset: slot.bar4_offset,
                    bar4_size: slot.bar4_size,
                    private_vram_bytes: slot.private_vram_bytes,
                    lease_min_ns: slot.lease_min.as_nanos().min(u64::MAX as u128) as u64,
                    effective_features: slot.effective_features,
                    effective_family_mask: slot.effective_family_mask,
                    spec: slot.spec.clone(),
                    info: slot.dev_info,
                };
                rec.encode(&mut slots_payload);
            }
            write_kmst_section_to_file(
                &mut out_file,
                KMST_SEC_SLOTS,
                slots.len() as u32,
                &slots_payload,
                &mut section_count,
            )?;

            if !removed_clients.is_empty() {
                let mut rem_payload = Vec::with_capacity(removed_clients.len() * 24);
                for (cid, sid, sgen) in &removed_clients {
                    rem_payload.extend_from_slice(&cid.to_le_bytes());
                    rem_payload.extend_from_slice(&sid.to_le_bytes());
                    rem_payload.extend_from_slice(&sgen.to_le_bytes());
                    rem_payload.extend_from_slice(&1u32.to_le_bytes()); // removed flag
                    rem_payload.extend_from_slice(&0u64.to_le_bytes()); // session token
                }
                write_kmst_section_to_file(
                    &mut out_file,
                    KMST_SEC_CLIENTS,
                    removed_clients.len() as u32,
                    &rem_payload,
                    &mut section_count,
                )?;
            }

            for ckpt in &mut worker_ckpts {
                match ckpt {
                    ScannedWorkerCkpt::File { file, secs, .. } => {
                        for &(sec_type, count, data_off, payload_len) in secs.iter() {
                            if sec_type == KMST_SEC_SLOTS {
                                continue;
                            }
                            if (section_count as usize) >= KMST_MAX_SECTIONS {
                                return Err(
                                    "KMST checkpoint exceeded maximum section count".to_string()
                                );
                            }
                            write_kmst_section_hdr(&mut out_file, sec_type, count, payload_len)?;
                            file.seek(SeekFrom::Start(data_off))
                                .map_err(|e| format!("seek worker KMST section: {e}"))?;
                            stream_copy_exact(file, &mut out_file, payload_len)?;
                            section_count += 1;
                        }
                    }
                    ScannedWorkerCkpt::Bytes(blob) => {
                        let (_, secs) = parse_kmst_sections(blob)?;
                        for (sec_type, count, data) in secs {
                            if sec_type == KMST_SEC_SLOTS {
                                continue;
                            }
                            if (section_count as usize) >= KMST_MAX_SECTIONS {
                                return Err(
                                    "KMST checkpoint exceeded maximum section count".to_string()
                                );
                            }
                            write_kmst_section_to_file(
                                &mut out_file,
                                sec_type,
                                count,
                                data,
                                &mut section_count,
                            )?;
                        }
                    }
                }
            }

            let host_page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            let hdr = KmstHeader {
                flags: 0,
                host_page_size: if host_page > 0 {
                    host_page as u32
                } else {
                    DARWIN_PAGE_SIZE
                },
                shm_limit_bytes: bar_size,
                next_handle: max_next_handle,
                next_session_tok: 0,
                topology_epoch,
                hotplug_next_gen: next_generation,
                hotplug_max_slots: self.policy.max_slots,
                section_count,
            };
            out_file
                .seek(SeekFrom::Start(0))
                .map_err(|e| format!("seek KMST header: {e}"))?;
            out_file
                .write_all(&hdr.encode())
                .map_err(|e| format!("write KMST header: {e}"))?;
            out_file
                .flush()
                .map_err(|e| format!("flush KMST file: {e}"))?;
            if durable {
                out_file
                    .sync_data()
                    .map_err(|e| format!("sync KMST file: {e}"))?;
            }
            drop(out_file);

            std::fs::rename(&kmst_tmp, &kmst_path).map_err(|e| {
                format!(
                    "rename '{}' -> '{}': {e}",
                    kmst_tmp.display(),
                    kmst_path.display()
                )
            })?;
            temp_guard.disarm(&kmst_tmp);
            if durable {
                sync_dir(dir)?;
            }
            Ok(())
        })();

        if let Err(e) = merge_res {
            let _ = std::fs::remove_file(&bar4_path);
            let _ = std::fs::remove_file(&kmst_path);
            return Err(e);
        }
        drop(worker_ckpts);
        drop(temp_guard);
        Ok(true)
    }

    /// Restores GPU slots, sparse BAR4 SHM, and worker objects from `dir/metal-state.kmst`
    /// and `dir/metal-bar4.shm` using the configured GPU worker binary.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn restore_from_snapshot_dir(self: &Arc<Self>, dir: &Path) -> Result<bool, String> {
        self.restore_from_snapshot_dir_with_factory(dir, |spec, bar4_size, load_fn| {
            let explicit = self
                .worker_override
                .as_ref()
                .map(|(f, p)| (*f, p.as_path()));
            let (selection, subspec) = resolve_metal_worker_for_spec(spec, explicit)?;
            let worker_path = selection.path().to_path_buf();
            let shm = ShmBacking::new_shared(bar4_size)?;
            load_fn(&shm)?;
            let disp_sink = self.display_sink.lock().unwrap().clone();
            let kms_disp = self.kms_display.lock().unwrap().clone();
            let gpu_pins = self.gpu_pin_cpus.lock().unwrap().clone();
            let spawned = self.spawn_external_worker_with_shm(
                &worker_path,
                subspec.as_deref(),
                shm,
                Duration::from_secs(10),
                self.policy.effective_drain_timeout(),
                self.policy.strict_isolation,
                self.policy.shader_cache_root.as_deref(),
                disp_sink.as_ref(),
                kms_disp.as_deref(),
                &gpu_pins,
            )?;
            Ok(RestoredWorker {
                sock: Some(spawned.sock),
                shm: Some(spawned.shm),
                child: Some(spawned.child),
                shader_cache: spawned.shader_cache,
                display_channel: spawned.display_channel,
                raw_dev_info: spawned.dev_info,
                device_name: spawned.device_name,
            })
        })
    }

    /// Cross-platform restore engine accepting a worker factory closure (used directly
    /// on Linux via `restore_from_snapshot_dir` and in unit tests with mock workers).
    pub(crate) fn restore_from_snapshot_dir_with_factory<F>(
        self: &Arc<Self>,
        dir: &Path,
        mut make_worker: F,
    ) -> Result<bool, String>
    where
        F: FnMut(
            &str,
            u64,
            &mut dyn FnMut(&ShmBacking) -> Result<(), String>,
        ) -> Result<RestoredWorker, String>,
    {
        let kmst_path = dir.join(KMST_FILE_NAME);
        if !kmst_path.exists() {
            return Ok(false);
        }
        if self.policy.strict_isolation && !self.policy.allow_hardened_gpu {
            return Err(
                "EPERM: GPU snapshot restore is disabled under hardened isolation without explicit operator policy"
                    .to_string(),
            );
        }
        if !self.is_dormant() {
            return Err("cannot restore GPU checkpoint into non-dormant VirtioMetal".to_string());
        }

        let mut kmst_file = open_regular_readonly(&kmst_path)?;
        let parsed = parse_kmst_meta_from_file(&mut kmst_file)?;

        let bar4_path = dir.join(KMST_BAR4_FILE_NAME);
        let bar4_file = open_regular_readonly(&bar4_path)?;
        let bar4_file_len = bar4_file
            .metadata()
            .map_err(|e| format!("stat '{}': {e}", bar4_path.display()))?
            .len();

        let hdr = parsed.hdr;
        let kmst_file_len = parsed.file_len;
        let slot_recs = parsed.slots;
        let client_recs = parsed.clients;
        let buf_recs = parsed.buffers;

        if slot_recs.is_empty() {
            return Ok(false);
        }
        if self.policy.max_slots != 0
            && self.policy.max_slots != u32::MAX
            && slot_recs.len() as u32 > self.policy.max_slots
        {
            return Err(format!(
                "GPU checkpoint has {} slots, exceeding max_slots {}",
                slot_recs.len(),
                self.policy.max_slots
            ));
        }

        {
            let mut st = self.state.lock().unwrap();
            st.topology_epoch = hdr.topology_epoch;
            st.next_generation = hdr.hotplug_next_gen.max(1);
        }

        let dest_backend = self.gpu_backend();
        let mut legacy_kmst_bytes: Option<Vec<u8>> = None;

        let res: Result<(), String> = (|| {
            for rec in &slot_recs {
                if rec.state != KMTL_SLOT_STATE_ONLINE
                    && rec.state != KMTL_SLOT_STATE_REMOVAL_REQUESTED
                {
                    continue;
                }
                let restore_spec = select_restore_worker_spec(&rec.spec, &dest_backend);
                let slice_id = {
                    let mut st = self.state.lock().unwrap();
                    if st.slots.contains_key(&rec.slot_id)
                        || st.pending_slot_ids.contains(&rec.slot_id)
                    {
                        return Err(format!(
                            "duplicate GPU slot {} in KMST checkpoint",
                            rec.slot_id
                        ));
                    }
                    if !st.bar4.reserve(rec.bar4_offset, rec.bar4_size) {
                        return Err(format!(
                            "cannot reserve BAR4 slice [{:#x}, +{:#x}) for restored GPU slot {}",
                            rec.bar4_offset, rec.bar4_size, rec.slot_id
                        ));
                    }
                    st.pending_slot_ids.insert(rec.slot_id);
                    st.next_generation = st.next_generation.max(rec.generation.wrapping_add(1)).max(1);
                    st.allocate_slice_id()
                };
                let mut reservation = PendingSlotReservation::new(
                    self,
                    rec.slot_id,
                    slice_id,
                    rec.bar4_offset,
                    rec.bar4_size,
                );

                let mut load_bar4 = |shm: &ShmBacking| -> Result<(), String> {
                    load_bar4_sparse(&bar4_file, bar4_file_len, rec.bar4_offset, shm)
                };
                let mut rw = make_worker(&restore_spec, rec.bar4_size, &mut load_bar4)?;

                if let Err(e) = kmst_file.seek(SeekFrom::Start(0)) {
                    rw.terminate();
                    return Err(format!("seek '{}': {e}", kmst_path.display()));
                }

                let mut rst_req = [0u8; KMTL_REQ_HDR_LEN];
                rst_req[0..4].copy_from_slice(&KMTL_MAGIC.to_le_bytes());
                rst_req[4..8].copy_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
                rst_req[24..32].copy_from_slice(&(rec.slot_id as u64).to_le_bytes());
                rst_req[32..40].copy_from_slice(&kmst_file_len.to_le_bytes());
                let restore_timeout = Some(Duration::from_secs(300));
                let _ = rw.sock_mut().set_read_timeout(restore_timeout);
                let _ = rw.sock_mut().set_write_timeout(restore_timeout);
                let fd_res = exchange_frame_with_fd(
                    rw.sock_mut(),
                    KMTL_FRAME_RESTORE_FD,
                    &rst_req,
                    kmst_file.as_raw_fd(),
                    1024,
                );
                let (mut resp_hdr, mut extra) = match fd_res {
                    Ok(v) => v,
                    Err(e) => {
                        rw.terminate();
                        return Err(format!(
                            "GPU slot {} restore RPC I/O error: {e}",
                            rec.slot_id
                        ));
                    }
                };
                let mut status = i32::from_le_bytes(resp_hdr[0..4].try_into().unwrap());
                if is_legacy_fd_frame_unsupported(status, &extra) {
                    // Legacy worker fallback (KMTL_FRAME_RESTORE = 4).
                    if kmst_file_len > KMST_MAX_BLOB_BYTES as u64 {
                        rw.terminate();
                        return Err(format!(
                            "GPU slot {} worker lacks KMTL_FRAME_RESTORE_FD for {kmst_file_len}-byte checkpoint",
                            rec.slot_id
                        ));
                    }
                    let blob = match legacy_kmst_bytes.as_ref() {
                        Some(b) => b,
                        None => {
                            let mut buf = vec![0u8; kmst_file_len as usize];
                            if let Err(e) = kmst_file
                                .seek(SeekFrom::Start(0))
                                .and_then(|_| kmst_file.read_exact(&mut buf))
                            {
                                rw.terminate();
                                return Err(format!("read '{}': {e}", kmst_path.display()));
                            }
                            legacy_kmst_bytes = Some(buf);
                            legacy_kmst_bytes.as_ref().unwrap()
                        }
                    };
                    let mut legacy_req = rst_req;
                    legacy_req[32..40].fill(0);
                    match exchange_blob_frame(
                        rw.sock_mut(),
                        KMTL_FRAME_RESTORE,
                        &legacy_req,
                        blob,
                        1024,
                    ) {
                        Ok((rh, ex)) => {
                            resp_hdr = rh;
                            extra = ex;
                            status = i32::from_le_bytes(resp_hdr[0..4].try_into().unwrap());
                        }
                        Err(e) => {
                            rw.terminate();
                            return Err(format!(
                                "GPU slot {} legacy restore RPC I/O error: {e}",
                                rec.slot_id
                            ));
                        }
                    }
                }
                if status != 0 {
                    rw.terminate();
                    let msg = String::from_utf8_lossy(&extra);
                    return Err(format!(
                        "GPU slot {} worker restore failed (status={status}): {msg}",
                        rec.slot_id
                    ));
                }

                let live_dma_coherent =
                    (read_u32_le(&rw.raw_dev_info, INFO_OFF_FLAGS) & KMTL_FEAT_DMA_COHERENT) != 0;
                let rw_shm = rw
                    .shm
                    .as_ref()
                    .expect("RestoredWorker shm missing before consume");
                let dirty_sync = match self.slice_mapper {
                    Some(ref mapper) => match mapper.map_slice(
                        slice_id,
                        rec.bar4_offset,
                        Arc::clone(rw_shm),
                        live_dma_coherent,
                    ) {
                        Ok(ds) => {
                            reservation.mark_mapped();
                            ds
                        }
                        Err(e) => {
                            rw.terminate();
                            return Err(e);
                        }
                    },
                    None => None,
                };

                let sock = rw
                    .sock
                    .take()
                    .expect("RestoredWorker sock missing before consume");
                let shm = rw
                    .shm
                    .take()
                    .expect("RestoredWorker shm missing before consume");
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                let child = rw.child.take();
                let shader_cache = rw.shader_cache.take();
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                let display_channel = rw.display_channel.take();
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                let display_channel = None;

                let mut tracked_buffers = HashMap::new();
                for &(sid, cid, handle, alloc_size) in &buf_recs {
                    if sid == rec.slot_id {
                        tracked_buffers.insert((cid, handle), alloc_size);
                    }
                }
                let mut tracked_comp_pages = HashMap::new();
                let mut live_client_count = 0usize;
                for c in &client_recs {
                    if !c.removed && c.slot_id == rec.slot_id {
                        live_client_count += 1;
                        if let Some((comp_off, comp_cnt)) = c.comp_page {
                            tracked_comp_pages.insert(c.client_id, (comp_off, comp_cnt));
                        }
                    }
                }

                const INFO_OFF_FAMILY: usize = 160;
                let disp_sink = self.display_sink.lock().unwrap().clone();
                let allow_dest_display =
                    disp_sink.is_some() || self.kms_display.lock().unwrap().is_some();
                let live_worker_flags = read_u32_le(&rw.raw_dev_info, INFO_OFF_FLAGS);
                let live_allowed_flags = if allow_dest_display {
                    live_worker_flags
                        | KMTL_FEAT_MULTI_DEVICE
                        | if (live_worker_flags & KMTL_FEAT_DISPLAY) != 0 {
                            KMTL_FEAT_INPUT
                        } else {
                            0
                        }
                } else {
                    (live_worker_flags | KMTL_FEAT_MULTI_DEVICE)
                        & !(KMTL_FEAT_DISPLAY | KMTL_FEAT_INPUT)
                };
                let mut restored_info = rec.info;
                let intersected_flags =
                    read_u32_le(&restored_info, INFO_OFF_FLAGS) & live_allowed_flags;
                restored_info[INFO_OFF_FLAGS..INFO_OFF_FLAGS + 4]
                    .copy_from_slice(&intersected_flags.to_le_bytes());
                let mut restored_features = rec.effective_features & (live_allowed_flags as u64);
                let live_family_mask = read_u64_le(&rw.raw_dev_info, INFO_OFF_FAMILY);
                let restored_family_mask = rec.effective_family_mask & live_family_mask;
                restored_info[INFO_OFF_FAMILY..INFO_OFF_FAMILY + 8]
                    .copy_from_slice(&restored_family_mask.to_le_bytes());
                if !self.guest_dmabuf_ready() {
                    restored_features &= !(KMTL_FEAT_GUEST_DMABUF as u64);
                    let info_flags =
                        read_u32_le(&restored_info, INFO_OFF_FLAGS) & !KMTL_FEAT_GUEST_DMABUF;
                    restored_info[INFO_OFF_FLAGS..INFO_OFF_FLAGS + 4]
                        .copy_from_slice(&info_flags.to_le_bytes());
                }

                let slot = self.build_and_start_slot(SlotBuildParams {
                    slot_id: rec.slot_id,
                    generation: rec.generation,
                    slice_id,
                    spec: restore_spec,
                    device_name: rw.device_name.clone(),
                    raw_dev_info: rw.raw_dev_info,
                    dev_info: restored_info,
                    effective_features: restored_features,
                    effective_family_mask: restored_family_mask,
                    bar4_offset: rec.bar4_offset,
                    bar4_size: rec.bar4_size,
                    private_vram_bytes: rec.private_vram_bytes,
                    flags: rec.flags,
                    dma_coherent: live_dma_coherent,
                    dmabuf_guard_bytes: read_u32_le(&rw.raw_dev_info, INFO_OFF_DMABUF_GUARD) as u64,
                    lease_min: Duration::from_nanos(rec.lease_min_ns),
                    initial_state: rec.state,
                    active_clients: live_client_count,
                    tracked_buffers,
                    tracked_comp_pages,
                    sock,
                    shm,
                    dirty_sync,
                    #[cfg(any(target_os = "linux", target_os = "macos"))]
                    child,
                    shader_cache,
                    display_channel,
                    disp_sink,
                    prewarm_key: None,
                    thread_name: format!("kido-metal-s{}", rec.slot_id),
                })?;

                let mut st = self.state.lock().unwrap();
                reservation.commit(&mut st);
                st.slots.insert(rec.slot_id, slot);
                for c in &client_recs {
                    if !c.removed && c.slot_id == rec.slot_id {
                        st.clients.insert(
                            c.client_id,
                            ClientBinding {
                                slot_id: rec.slot_id,
                                generation: rec.generation,
                                removed: false,
                                client_caps: (if (c.cflags & 32) != 0 {
                                    KMTL_CLIENT_CAP_SHARED_OVERFLOW
                                } else {
                                    0
                                }) | (if (c.cflags & 64) != 0 {
                                    KMTL_CLIENT_CAP_GUEST_DMABUF
                                } else {
                                    0
                                }),
                            },
                        );
                    }
                }
            }

            let mut st = self.state.lock().unwrap();
            for c in &client_recs {
                if c.removed {
                    st.removed_slot_teardown_ok
                        .insert((c.slot_id, c.generation), true);
                    st.clients.entry(c.client_id).or_insert(ClientBinding {
                        slot_id: c.slot_id,
                        generation: c.generation,
                        removed: true,
                        client_caps: 0,
                    });
                }
            }
            st.rebuild_dev_config(self.policy.max_slots);
            Ok(())
        })();

        if let Err(e) = res {
            self.shutdown();
            return Err(e);
        }
        Ok(true)
    }
}

pub(crate) struct RestoredWorker {
    pub(crate) sock: Option<UnixStream>,
    pub(crate) shm: Option<Arc<ShmBacking>>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) child: Option<std::process::Child>,
    pub(crate) shader_cache: Option<IsolatedShaderCacheDir>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) display_channel: Option<(Arc<crate::web_display::DisplayMailbox>, OwnedFd)>,
    pub(crate) raw_dev_info: [u8; KMTL_DEV_INFO_LEN],
    pub(crate) device_name: String,
}

impl RestoredWorker {
    pub(super) fn sock_mut(&mut self) -> &mut UnixStream {
        self.sock
            .as_mut()
            .expect("RestoredWorker sock missing before consume")
    }

    pub(super) fn terminate(&mut self) {
        if let Some(s) = self.sock.take() {
            let _ = s.shutdown(Shutdown::Both);
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        drop(self.display_channel.take());
        drop(self.shader_cache.take());
    }
}

impl Drop for RestoredWorker {
    fn drop(&mut self) {
        self.terminate();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct KmstHeader {
    pub(super) flags: u32,
    pub(super) host_page_size: u32,
    pub(super) shm_limit_bytes: u64,
    pub(super) next_handle: u64,
    pub(super) next_session_tok: u64,
    pub(super) topology_epoch: u64,
    pub(super) hotplug_next_gen: u32,
    pub(super) hotplug_max_slots: u32,
    pub(super) section_count: u32,
}

impl KmstHeader {
    pub(super) fn encode(&self) -> [u8; KMST_HDR_LEN] {
        let mut out = [0u8; KMST_HDR_LEN];
        out[0..4].copy_from_slice(&KMST_MAGIC.to_le_bytes());
        out[4..8].copy_from_slice(&KMST_VERSION.to_le_bytes());
        out[8..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.host_page_size.to_le_bytes());
        out[16..24].copy_from_slice(&self.shm_limit_bytes.to_le_bytes());
        out[24..32].copy_from_slice(&self.next_handle.to_le_bytes());
        out[32..40].copy_from_slice(&self.next_session_tok.to_le_bytes());
        out[40..48].copy_from_slice(&self.topology_epoch.to_le_bytes());
        out[48..52].copy_from_slice(&self.hotplug_next_gen.to_le_bytes());
        out[52..56].copy_from_slice(&self.hotplug_max_slots.to_le_bytes());
        out[56..60].copy_from_slice(&self.section_count.to_le_bytes());
        out
    }

    pub(super) fn decode(buf: &[u8]) -> Result<Self, String> {
        if buf.len() < KMST_HDR_LEN {
            return Err(format!("truncated KMST header ({} bytes)", buf.len()));
        }
        let magic = read_u32_le(buf, 0);
        if magic != KMST_MAGIC {
            return Err(format!("invalid KMST magic {magic:#x}"));
        }
        let version = read_u32_le(buf, 4);
        if version != KMST_VERSION {
            return Err(format!("unsupported KMST version {version}"));
        }
        let section_count = read_u32_le(buf, 56);
        if (section_count as usize) > KMST_MAX_SECTIONS {
            return Err(format!("KMST section count {section_count} exceeds limit"));
        }
        Ok(Self {
            flags: read_u32_le(buf, 8),
            host_page_size: read_u32_le(buf, 12),
            shm_limit_bytes: read_u64_le(buf, 16),
            next_handle: read_u64_le(buf, 24),
            next_session_tok: read_u64_le(buf, 32),
            topology_epoch: read_u64_le(buf, 40),
            hotplug_next_gen: read_u32_le(buf, 48),
            hotplug_max_slots: read_u32_le(buf, 52),
            section_count,
        })
    }
}

#[derive(Debug, Clone)]
pub(super) struct KmstSlotRec {
    pub(super) slot_id: u32,
    pub(super) generation: u32,
    pub(super) state: u32,
    pub(super) flags: u32,
    pub(super) bar4_offset: u64,
    pub(super) bar4_size: u64,
    pub(super) private_vram_bytes: u64,
    pub(super) lease_min_ns: u64,
    pub(super) effective_features: u64,
    pub(super) effective_family_mask: u64,
    pub(super) spec: String,
    pub(super) info: [u8; KMTL_DEV_INFO_LEN],
}

impl KmstSlotRec {
    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        let mut rec = [0u8; KMST_SLOT_REC_LEN];
        rec[0..4].copy_from_slice(&self.slot_id.to_le_bytes());
        rec[4..8].copy_from_slice(&self.generation.to_le_bytes());
        rec[8..12].copy_from_slice(&self.state.to_le_bytes());
        rec[12..16].copy_from_slice(&self.flags.to_le_bytes());
        rec[16..24].copy_from_slice(&self.bar4_offset.to_le_bytes());
        rec[24..32].copy_from_slice(&self.bar4_size.to_le_bytes());
        rec[32..40].copy_from_slice(&self.private_vram_bytes.to_le_bytes());
        rec[40..48].copy_from_slice(&self.lease_min_ns.to_le_bytes());
        rec[48..56].copy_from_slice(&self.effective_features.to_le_bytes());
        rec[56..64].copy_from_slice(&self.effective_family_mask.to_le_bytes());
        let sb = self.spec.as_bytes();
        let copy_len = sb.len().min(127);
        rec[64..64 + copy_len].copy_from_slice(&sb[..copy_len]);
        rec[192..192 + KMTL_DEV_INFO_LEN].copy_from_slice(&self.info);
        out.extend_from_slice(&rec);
    }

    pub(super) fn decode(rec: &[u8]) -> Result<Self, String> {
        if rec.len() != KMST_SLOT_REC_LEN {
            return Err("invalid KMST slot record length".to_string());
        }
        let spec_raw = &rec[64..192];
        let spec_end = spec_raw.iter().position(|&b| b == 0).unwrap_or(spec_raw.len());
        let spec_str = std::str::from_utf8(&spec_raw[..spec_end])
            .map_err(|_| "invalid non-UTF-8 GPU worker spec in KMST slot record".to_string())?;
        validate_worker_spec(spec_str)?;
        let spec = spec_str.to_string();
        let mut info = [0u8; KMTL_DEV_INFO_LEN];
        info.copy_from_slice(&rec[192..192 + KMTL_DEV_INFO_LEN]);
        Ok(Self {
            slot_id: read_u32_le(rec, 0),
            generation: read_u32_le(rec, 4),
            state: read_u32_le(rec, 8),
            flags: read_u32_le(rec, 12),
            bar4_offset: read_u64_le(rec, 16),
            bar4_size: read_u64_le(rec, 24),
            private_vram_bytes: read_u64_le(rec, 32),
            lease_min_ns: read_u64_le(rec, 40),
            effective_features: read_u64_le(rec, 48),
            effective_family_mask: read_u64_le(rec, 56),
            spec,
            info,
        })
    }
}

pub(super) struct KmstClientRec {
    pub(super) client_id: u32,
    pub(super) slot_id: u32,
    pub(super) generation: u32,
    pub(super) cflags: u32,
    pub(super) removed: bool,
    pub(super) comp_page: Option<(u64, u32)>,
}

#[derive(Default)]
pub(super) struct TempFilesGuard {
    paths: Vec<PathBuf>,
}

impl TempFilesGuard {
    pub(super) fn push(&mut self, path: PathBuf) {
        self.paths.push(path);
    }

    pub(super) fn disarm(&mut self, path: &Path) {
        self.paths.retain(|p| p != path);
    }
}

impl Drop for TempFilesGuard {
    fn drop(&mut self) {
        for p in &self.paths {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[cfg(test)]
pub(super) fn append_kmst_section(
    out: &mut Vec<u8>,
    sec_type: u32,
    count: u32,
    payload: &[u8],
    sec_count: &mut u32,
) {
    out.extend_from_slice(&sec_type.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    out.extend_from_slice(payload);
    *sec_count += 1;
}

pub(super) fn write_kmst_section_hdr(
    out: &mut File,
    sec_type: u32,
    count: u32,
    payload_len: u64,
) -> Result<(), String> {
    let mut hdr = [0u8; KMST_SEC_HDR_LEN];
    hdr[0..4].copy_from_slice(&sec_type.to_le_bytes());
    hdr[4..8].copy_from_slice(&count.to_le_bytes());
    hdr[8..16].copy_from_slice(&payload_len.to_le_bytes());
    out.write_all(&hdr)
        .map_err(|e| format!("write KMST section header {sec_type}: {e}"))
}

pub(super) fn write_kmst_section_to_file(
    out: &mut File,
    sec_type: u32,
    count: u32,
    payload: &[u8],
    sec_count: &mut u32,
) -> Result<(), String> {
    write_kmst_section_hdr(out, sec_type, count, payload.len() as u64)?;
    out.write_all(payload)
        .map_err(|e| format!("write KMST section payload {sec_type}: {e}"))?;
    *sec_count += 1;
    Ok(())
}

pub(super) fn stream_copy_exact(src: &mut File, dst: &mut File, mut remaining: u64) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let src_fd = src.as_raw_fd();
        let dst_fd = dst.as_raw_fd();
        while remaining > 0 {
            let want = remaining.min(1u64 << 30) as libc::size_t;
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_copy_file_range,
                    src_fd,
                    std::ptr::null_mut::<libc::off_t>(),
                    dst_fd,
                    std::ptr::null_mut::<libc::off_t>(),
                    want,
                    0 as libc::c_uint,
                )
            };
            if rc > 0 {
                remaining -= rc as u64;
                continue;
            }
            if rc == 0 {
                return Err("unexpected EOF while streaming KMST section".to_string());
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            // Fall back cleanly to buffered copy on EXDEV / ENOSYS / EINVAL / EOPNOTSUPP.
            break;
        }
    }
    if remaining == 0 {
        return Ok(());
    }
    let dst_start = dst
        .stream_position()
        .map_err(|e| format!("query streamed KMST position: {e}"))?;
    let target_end = dst_start
        .checked_add(remaining)
        .ok_or_else(|| "streamed KMST section offset overflow".to_string())?;
    let mut buf = vec![0u8; KMST_STREAM_BUF];
    let mut trailing_hole = false;
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        match src.read(&mut buf[..want]) {
            Ok(0) => return Err("unexpected EOF while streaming KMST section".to_string()),
            Ok(n) => {
                if is_slice_all_zero(&buf[..n]) {
                    dst.seek(SeekFrom::Current(n as i64))
                        .map_err(|e| format!("seek sparse KMST hole: {e}"))?;
                    trailing_hole = true;
                } else {
                    dst.write_all(&buf[..n])
                        .map_err(|e| format!("write streamed KMST section: {e}"))?;
                    trailing_hole = false;
                }
                remaining -= n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read streamed KMST section: {e}")),
        }
    }
    if trailing_hole {
        dst.set_len(target_end)
            .map_err(|e| format!("extend sparse KMST tail: {e}"))?;
    }
    Ok(())
}

pub(super) type KmstFileSec = (u32, u32, u64, u64);

pub(super) fn scan_kmst_file_sections(file: &mut File) -> Result<(KmstHeader, Vec<KmstFileSec>), String> {
    let file_len = file
        .metadata()
        .map_err(|e| format!("stat worker KMST file: {e}"))?
        .len();
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek worker KMST header: {e}"))?;
    if file_len < KMST_HDR_LEN as u64 {
        return Err(format!("truncated worker KMST file ({file_len} bytes)"));
    }
    let mut hdr_buf = [0u8; KMST_HDR_LEN];
    file.read_exact(&mut hdr_buf)
        .map_err(|e| format!("read worker KMST header: {e}"))?;
    let hdr = KmstHeader::decode(&hdr_buf)?;
    let mut pos = KMST_HDR_LEN as u64;
    let mut secs = Vec::with_capacity(hdr.section_count as usize);
    for _ in 0..hdr.section_count {
        if pos
            .checked_add(KMST_SEC_HDR_LEN as u64)
            .is_none_or(|end| end > file_len)
        {
            return Err("truncated worker KMST section header".to_string());
        }
        let mut shdr = [0u8; KMST_SEC_HDR_LEN];
        file.read_exact(&mut shdr)
            .map_err(|e| format!("read worker KMST section header: {e}"))?;
        let sec_type = read_u32_le(&shdr, 0);
        let count = read_u32_le(&shdr, 4);
        let payload_len = read_u64_le(&shdr, 8);
        pos += KMST_SEC_HDR_LEN as u64;
        let next_pos = pos
            .checked_add(payload_len)
            .filter(|&end| end <= file_len)
            .ok_or_else(|| format!("truncated worker KMST section type {sec_type}"))?;
        secs.push((sec_type, count, pos, payload_len));
        pos = next_pos;
        file.seek(SeekFrom::Start(pos))
            .map_err(|e| format!("seek past worker KMST section {sec_type}: {e}"))?;
    }
    if pos != file_len {
        return Err(format!(
            "worker KMST file has {} trailing bytes (parsed {pos}, file_len {file_len})",
            file_len - pos
        ));
    }
    Ok((hdr, secs))
}

pub(super) struct ParsedKmstMeta {
    pub(super) hdr: KmstHeader,
    pub(super) file_len: u64,
    pub(super) slots: Vec<KmstSlotRec>,
    pub(super) clients: Vec<KmstClientRec>,
    pub(super) buffers: Vec<(u32, u32, u64, u64)>,
}

pub(super) fn parse_kmst_buffers_from_file(
    file: &mut File,
    sec_start: u64,
    sec_len: u64,
    count: u32,
    out: &mut Vec<(u32, u32, u64, u64)>,
) -> Result<(), String> {
    if (count as u64)
        .checked_mul(61)
        .is_none_or(|m| m > KMST_MAX_META_BYTES)
    {
        return Err("KMST buffers metadata count exceeds safety bound".to_string());
    }
    let sec_end = sec_start
        .checked_add(sec_len)
        .ok_or_else(|| "KMST buffers section end overflow".to_string())?;
    let mut pos = sec_start;
    let mut rec = [0u8; 61];
    for _ in 0..count {
        if pos.checked_add(61).is_none_or(|end| end > sec_end) {
            return Err("truncated KMST buffers section".to_string());
        }
        file.read_exact(&mut rec)
            .map_err(|e| format!("read KMST buffer record: {e}"))?;
        let handle = read_u64_le(&rec, 0);
        let cid = read_u32_le(&rec, 8);
        let sid = read_u32_le(&rec, 12);
        let alen = read_u64_le(&rec, 36);
        let rlen = read_u64_le(&rec, 44);
        let dlen = read_u64_le(&rec, 53);
        pos += 61;
        let next_pos = pos
            .checked_add(dlen)
            .filter(|&end| end <= sec_end)
            .ok_or_else(|| "truncated KMST buffer raw payload".to_string())?;
        pos = next_pos;
        if dlen > 0 {
            file.seek(SeekFrom::Start(pos))
                .map_err(|e| format!("seek past KMST buffer payload: {e}"))?;
        }
        out.push((sid, cid, handle, alen.max(rlen)));
    }
    Ok(())
}

pub(super) fn parse_kmst_meta_from_file(file: &mut File) -> Result<ParsedKmstMeta, String> {
    let file_len = file
        .metadata()
        .map_err(|e| format!("stat KMST file: {e}"))?
        .len();
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek KMST header: {e}"))?;
    if file_len < KMST_HDR_LEN as u64 {
        return Err(format!("truncated KMST header ({file_len} bytes)"));
    }
    let mut hdr_buf = [0u8; KMST_HDR_LEN];
    file.read_exact(&mut hdr_buf)
        .map_err(|e| format!("read KMST header: {e}"))?;
    let hdr = KmstHeader::decode(&hdr_buf)?;

    let mut slots: Vec<KmstSlotRec> = Vec::new();
    let mut clients: Vec<KmstClientRec> = Vec::new();
    let mut seen_clients: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let mut buffers: Vec<(u32, u32, u64, u64)> = Vec::new();
    let mut cumulative_meta_bytes: u64 = 0;
    let mut pos = KMST_HDR_LEN as u64;

    for _ in 0..hdr.section_count {
        if pos
            .checked_add(KMST_SEC_HDR_LEN as u64)
            .is_none_or(|end| end > file_len)
        {
            return Err("truncated KMST section header".to_string());
        }
        let mut shdr = [0u8; KMST_SEC_HDR_LEN];
        file.read_exact(&mut shdr)
            .map_err(|e| format!("read KMST section header: {e}"))?;
        let sec_type = read_u32_le(&shdr, 0);
        let count = read_u32_le(&shdr, 4);
        let payload_len = read_u64_le(&shdr, 8);
        pos += KMST_SEC_HDR_LEN as u64;
        let next_pos = pos
            .checked_add(payload_len)
            .filter(|&end| end <= file_len)
            .ok_or_else(|| format!("truncated KMST section type {sec_type}"))?;

        match sec_type {
            KMST_SEC_SLOTS => {
                cumulative_meta_bytes = cumulative_meta_bytes
                    .checked_add(payload_len)
                    .filter(|&tot| tot <= KMST_MAX_META_BYTES)
                    .ok_or_else(|| {
                        "KMST cumulative metadata exceeds safety bound".to_string()
                    })?;
                let expected = (count as u64)
                    .checked_mul(KMST_SLOT_REC_LEN as u64)
                    .ok_or_else(|| "KMST slots section size overflow".to_string())?;
                if payload_len != expected {
                    return Err(format!(
                        "KMST slots section length {payload_len} != expected {expected}"
                    ));
                }
                let mut data = vec![0u8; payload_len as usize];
                file.read_exact(&mut data)
                    .map_err(|e| format!("read KMST slots section: {e}"))?;
                for i in 0..(count as usize) {
                    let off = i * KMST_SLOT_REC_LEN;
                    slots.push(KmstSlotRec::decode(&data[off..off + KMST_SLOT_REC_LEN])?);
                }
            }
            KMST_SEC_CLIENTS => {
                cumulative_meta_bytes = cumulative_meta_bytes
                    .checked_add(payload_len)
                    .filter(|&tot| tot <= KMST_MAX_META_BYTES)
                    .ok_or_else(|| {
                        "KMST cumulative metadata exceeds safety bound".to_string()
                    })?;
                let mut data = vec![0u8; payload_len as usize];
                file.read_exact(&mut data)
                    .map_err(|e| format!("read KMST clients section: {e}"))?;
                let before = clients.len();
                parse_kmst_clients(&data, count, &mut clients)?;
                for c in &clients[before..] {
                    if !seen_clients.insert(c.client_id) {
                        return Err(format!(
                            "duplicate client_id {} in KMST checkpoint",
                            c.client_id
                        ));
                    }
                }
            }
            KMST_SEC_BUFFERS => {
                let buf_meta = (count as u64)
                    .checked_mul(61)
                    .ok_or_else(|| "KMST buffers metadata count exceeds safety bound".to_string())?;
                cumulative_meta_bytes = cumulative_meta_bytes
                    .checked_add(buf_meta)
                    .filter(|&tot| tot <= KMST_MAX_META_BYTES)
                    .ok_or_else(|| {
                        "KMST cumulative metadata exceeds safety bound".to_string()
                    })?;
                parse_kmst_buffers_from_file(file, pos, payload_len, count, &mut buffers)?;
                file.seek(SeekFrom::Start(next_pos))
                    .map_err(|e| format!("seek end of KMST buffers section: {e}"))?;
            }
            _ => {
                file.seek(SeekFrom::Start(next_pos))
                    .map_err(|e| format!("seek past KMST section {sec_type}: {e}"))?;
            }
        }
        pos = next_pos;
    }

    Ok(ParsedKmstMeta {
        hdr,
        file_len,
        slots,
        clients,
        buffers,
    })
}

pub(super) type KmstSec<'a> = (u32, u32, &'a [u8]);

pub(super) fn parse_kmst_sections(blob: &[u8]) -> Result<(KmstHeader, Vec<KmstSec<'_>>), String> {
    let hdr = KmstHeader::decode(blob)?;
    let mut pos = KMST_HDR_LEN;
    let mut secs = Vec::with_capacity(hdr.section_count as usize);
    for _ in 0..hdr.section_count {
        if pos + KMST_SEC_HDR_LEN > blob.len() {
            return Err("truncated KMST section header".to_string());
        }
        let sec_type = read_u32_le(blob, pos);
        let count = read_u32_le(blob, pos + 4);
        let payload_len = read_u64_le(blob, pos + 8) as usize;
        pos += KMST_SEC_HDR_LEN;
        if payload_len > blob.len() - pos {
            return Err(format!("truncated KMST section type {sec_type}"));
        }
        secs.push((sec_type, count, &blob[pos..pos + payload_len]));
        pos += payload_len;
    }
    Ok((hdr, secs))
}

pub(super) fn parse_kmst_clients(
    data: &[u8],
    count: u32,
    out: &mut Vec<KmstClientRec>,
) -> Result<(), String> {
    let mut pos = 0usize;
    let gen_bytes = (KMTL_MAX_COMP_SLOTS as usize) * 4;
    for _ in 0..count {
        if pos + 24 > data.len() {
            return Err("truncated KMST clients section".to_string());
        }
        let client_id = read_u32_le(data, pos);
        let slot_id = read_u32_le(data, pos + 4);
        let generation = read_u32_le(data, pos + 8);
        let cflags = read_u32_le(data, pos + 12);
        pos += 24; // includes 8B session token
        let mut comp_page = None;
        if (cflags & 8u32) != 0 {
            let need = 8 + 8 + 4 + 8 + gen_bytes;
            if pos + need > data.len() {
                return Err("truncated KMST client completion page".to_string());
            }
            let comp_off = read_u64_le(data, pos);
            let comp_cnt = read_u32_le(data, pos + 16);
            pos += need;
            comp_page = Some((comp_off, comp_cnt));
        }
        out.push(KmstClientRec {
            client_id,
            slot_id,
            generation,
            cflags,
            removed: (cflags & 1u32) != 0,
            comp_page,
        });
    }
    Ok(())
}

/// Peeks `metal-state.kmst` in `dir` to recover the checkpointed BAR4 aperture size.
#[allow(dead_code)]
pub fn peek_kmst_bar_size(dir: &Path) -> Option<u64> {
    let path = dir.join(KMST_FILE_NAME);
    let mut f = open_regular_readonly(&path).ok()?;
    let mut buf = [0u8; KMST_HDR_LEN];
    f.read_exact(&mut buf).ok()?;
    let hdr = KmstHeader::decode(&buf).ok()?;
    let sz = hdr.shm_limit_bytes;
    if (MIN_GPU_BAR_BYTES..=MAX_GPU_BAR_BYTES).contains(&sz) && sz.is_power_of_two() {
        Some(sz)
    } else {
        None
    }
}

pub(super) fn open_regular_readonly(path: &Path) -> Result<File, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("open '{}': {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("stat '{}': {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("'{}' is not a regular file", path.display()));
    }
    Ok(file)
}

pub(super) fn is_slice_all_zero(buf: &[u8]) -> bool {
    let chunks = buf.chunks_exact(16);
    let rem = chunks.remainder();
    for c in chunks {
        if u128::from_ne_bytes(c.try_into().unwrap()) != 0 {
            return false;
        }
    }
    rem.iter().all(|&b| b == 0)
}

fn sync_dir(dir: &Path) -> Result<(), String> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(dir)
        .map_err(|e| format!("open snapshot dir '{}' for sync: {e}", dir.display()))?;
    f.sync_all()
        .map_err(|e| format!("sync snapshot dir '{}': {e}", dir.display()))
}

pub(super) fn write_bar4_sparse(
    path: &Path,
    slices: &[(u64, Arc<ShmBacking>)],
    durable: bool,
) -> Result<u64, String> {
    static BAR4_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
    const MAX_BATCH: usize = 2 * 1024 * 1024;
    let page = SHM_PAGE_SIZE as usize;

    let mut total_len = 0u64;
    for &(off, ref shm) in slices {
        let end = off
            .checked_add(shm.size())
            .ok_or_else(|| "BAR4 snapshot size overflow".to_string())?;
        total_len = total_len.max(end);
    }

    let seq = BAR4_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = PathBuf::from(format!(
        "{}.{}.{seq}.tmp",
        path.display(),
        std::process::id()
    ));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("create '{}': {e}", tmp.display()))?;

    let cleanup = |err: String| -> String {
        let _ = std::fs::remove_file(&tmp);
        err
    };

    if let Err(e) = file.set_len(total_len) {
        return Err(cleanup(format!("truncate '{}' to {total_len}: {e}", tmp.display())));
    }

    for &(bar4_off, ref shm) in slices {
        if shm.size() == 0 {
            continue;
        }
        // Hold ShmReadGuard across the entire slice scan/write so concurrent
        // detach_slot()/shutdown() cannot mprotect(..., PROT_NONE) underneath us.
        let Some(shm_guard) = shm.try_read_slice() else {
            return Err(cleanup(format!(
                "BAR4 slice at {bar4_off:#x} was torn down during checkpoint"
            )));
        };
        let data = shm_guard.as_slice();
        let total_pages = data.len() / page;
        let mut run_start: Option<usize> = None;
        let flush_run = |start_pg: usize, end_pg: usize| -> Result<(), String> {
            let mut rel = start_pg * page;
            let rel_end = end_pg * page;
            while rel < rel_end {
                let chunk = (rel_end - rel).min(MAX_BATCH);
                let slice = &data[rel..rel + chunk];
                let mut written = 0usize;
                while written < slice.len() {
                    match file.write_at(&slice[written..], bar4_off + (rel + written) as u64) {
                        Ok(0) => {
                            return Err(format!(
                                "short write to BAR4 snapshot at {:#x}",
                                bar4_off + (rel + written) as u64
                            ));
                        }
                        Ok(n) => written += n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => {
                            return Err(format!(
                                "write BAR4 snapshot at {:#x}: {e}",
                                bar4_off + (rel + written) as u64
                            ));
                        }
                    }
                }
                rel += chunk;
            }
            Ok(())
        };

        for pg in 0..total_pages {
            let pslice = &data[pg * page..(pg + 1) * page];
            if !is_slice_all_zero(pslice) {
                if run_start.is_none() {
                    run_start = Some(pg);
                }
            } else if let Some(s) = run_start.take() {
                if let Err(e) = flush_run(s, pg) {
                    return Err(cleanup(e));
                }
            }
        }
        if let Some(s) = run_start.take() {
            if let Err(e) = flush_run(s, total_pages) {
                return Err(cleanup(e));
            }
        }
    }

    if durable {
        if let Err(e) = file.sync_data() {
            return Err(cleanup(format!(
                "sync BAR4 snapshot '{}': {e}",
                tmp.display()
            )));
        }
    }
    drop(file);
    std::fs::rename(&tmp, path).map_err(|e| {
        cleanup(format!(
            "rename '{}' -> '{}': {e}",
            tmp.display(),
            path.display()
        ))
    })?;
    Ok(total_len)
}

pub(super) fn load_bar4_sparse(
    file: &File,
    file_len: u64,
    bar4_off: u64,
    shm: &ShmBacking,
) -> Result<(), String> {
    let shm_len = shm.size();
    if shm_len == 0 {
        return Ok(());
    }
    let end = bar4_off.checked_add(shm_len).ok_or_else(|| {
        format!("BAR4 snapshot range overflow: offset {bar4_off:#x} + size {shm_len:#x}")
    })?;
    if end > file_len {
        return Err(format!(
            "truncated BAR4 snapshot: slice [{bar4_off:#x}, {end:#x}) exceeds file length {file_len:#x}"
        ));
    }

    shm.with_rw_access(|base, _| {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::io::AsRawFd;
            let copy_range = |start: u64, stop: u64| -> Result<(), String> {
                let mut off = start;
                while off < stop {
                    let chunk = ((stop - off) as usize).min(256 * 1024);
                    let dst = unsafe {
                        std::slice::from_raw_parts_mut(base.add((off - bar4_off) as usize), chunk)
                    };
                    file.read_exact_at(dst, off)
                        .map_err(|e| format!("read BAR4 snapshot at {off:#x}: {e}"))?;
                    off += chunk as u64;
                }
                Ok(())
            };
            let fd = file.as_raw_fd();
            let mut pos = bar4_off;
            let mut seek_fallback = false;
            while pos < end {
                let d = unsafe { libc::lseek(fd, pos as libc::off_t, libc::SEEK_DATA) };
                if d < 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::ENXIO) {
                        let cur_len = file
                            .metadata()
                            .map_err(|e| format!("re-stat BAR4 snapshot after ENXIO: {e}"))?
                            .len();
                        if cur_len < end {
                            return Err(format!(
                                "truncated BAR4 snapshot during restore: slice [{bar4_off:#x}, {end:#x}) exceeds current file length {cur_len:#x}"
                            ));
                        }
                        return Ok(());
                    }
                    seek_fallback = true;
                    break;
                }
                let data_start = (d as u64).max(pos);
                if data_start >= end {
                    return Ok(());
                }
                let h = unsafe { libc::lseek(fd, data_start as libc::off_t, libc::SEEK_HOLE) };
                let data_end = if h < 0 { end } else { (h as u64).min(end) };
                if data_end > data_start {
                    copy_range(data_start, data_end)?;
                }
                pos = data_end.max(data_start + 1);
            }
            if !seek_fallback {
                return Ok(());
            }
        }

        // Portable fallback (macOS tests or filesystems without SEEK_DATA): skip zero pages.
        let page = SHM_PAGE_SIZE as usize;
        let mut tmp = vec![0u8; page];
        let mut off = bar4_off;
        while off < end {
            let chunk = ((end - off) as usize).min(page);
            file.read_exact_at(&mut tmp[..chunk], off)
                .map_err(|e| format!("read BAR4 snapshot at {off:#x}: {e}"))?;
            if !is_slice_all_zero(&tmp[..chunk]) {
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        tmp.as_ptr(),
                        base.add((off - bar4_off) as usize),
                        chunk,
                    );
                }
            }
            off += chunk as u64;
        }
        Ok(())
    })
    .unwrap_or_else(|| {
        Err(format!(
            "BAR4 target slice at {bar4_off:#x} is protected or unmapped during restore"
        ))
    })
}
