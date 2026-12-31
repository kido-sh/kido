use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::atomic::Ordering;
#[cfg(target_os = "linux")]
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use crate::virtio::metal_trace::MetalTracer;

use super::proto::*;
use super::slot_loop::{SlotJob, SlotRuntime};
use super::worker::{PrewarmedWorker, DEF_SHUTDOWN_ZEROIZE_SECS};
use super::VirtioMetal;

pub(super) type GuestDmabufMap = HashMap<(u32, u64), Vec<(u64, u64)>>;

pub(super) fn apply_socket_deadline(sock: &UnixStream, deadline: Instant) -> bool {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return false;
    }
    let _ = sock.set_read_timeout(Some(rem));
    let _ = sock.set_write_timeout(Some(rem));
    true
}

pub(super) fn run_worker_vram_zeroize_and_reset(
    sock: &mut UnixStream,
    tracked: &[(u32, u64, u64)],
) -> (bool, u64, bool) {
    run_worker_vram_zeroize_and_reset_bounded(
        sock,
        tracked,
        Duration::from_secs(DEF_SHUTDOWN_ZEROIZE_SECS),
    )
}

pub(super) fn run_worker_vram_zeroize_and_reset_bounded(
    sock: &mut UnixStream,
    tracked: &[(u32, u64, u64)],
    budget: Duration,
) -> (bool, u64, bool) {
    let deadline = Instant::now() + budget;
    if !apply_socket_deadline(sock, deadline) {
        return (false, 0, false);
    }

    let mut any_chunk_ok = false;
    let mut all_chunks_ok = true;
    let mut blit_bytes = 0u64;

    // Group tracked buffers by client_id and execute a synchronous GPU blit-fill-zero pass.
    let mut by_client: BTreeMap<u32, Vec<(u64, u64)>> = BTreeMap::new();
    for &(cid, handle, size) in tracked {
        if size > 0 {
            by_client.entry(cid).or_default().push((handle, size));
        }
    }

    for (cid, bufs) in by_client {
        if !apply_socket_deadline(sock, deadline) {
            return (false, blit_bytes, false);
        }
        let mut q_req = [0u8; KMTL_REQ_HDR_LEN];
        q_req[0..4].copy_from_slice(&KMTL_MAGIC.to_le_bytes());
        q_req[4..8].copy_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
        q_req[8..12].copy_from_slice(&KMTL_OP_CREATE_QUEUE.to_le_bytes());
        q_req[12..16].copy_from_slice(&cid.to_le_bytes());

        let Ok((q_resp, _)) = exchange_frame(sock, KMTL_FRAME_GUEST_RPC, &q_req, &[], 0) else {
            return (false, blit_bytes, false);
        };
        if i32::from_le_bytes(q_resp[0..4].try_into().unwrap()) != 0 {
            all_chunks_ok = false;
            continue;
        }
        let queue_handle = read_u64_le(&q_resp, 8);

        let mut payload = Vec::new();
        for chunk in bufs.chunks(16_384) {
            payload.clear();
            let cap = 16usize.saturating_add(chunk.len().saturating_mul(40));
            if payload.capacity() < cap {
                payload.reserve(cap - payload.capacity());
            }
            // KMTL_CMD_BEGIN_BLIT (8B)
            payload.extend_from_slice(&KMTL_CMD_BEGIN_BLIT.to_le_bytes());
            payload.extend_from_slice(&0u16.to_le_bytes());
            payload.extend_from_slice(&8u32.to_le_bytes());
            let mut client_bytes = 0u64;
            for &(buf_handle, len) in chunk {
                // struct kmtl_cmd_blit_fill (40B): hdr(8) + dst_handle(8) + offset(8) + size(8) + value(1) + pad(7)
                payload.extend_from_slice(&KMTL_CMD_BLIT_FILL_BUFFER.to_le_bytes());
                payload.extend_from_slice(&KMTL_BLIT_FILL_FLAG_VRAM_ZEROIZE.to_le_bytes());
                payload.extend_from_slice(&40u32.to_le_bytes());
                payload.extend_from_slice(&buf_handle.to_le_bytes());
                payload.extend_from_slice(&0u64.to_le_bytes());
                payload.extend_from_slice(&len.to_le_bytes());
                payload.extend_from_slice(&[0u8; 8]);
                client_bytes = client_bytes.saturating_add(len);
            }
            // KMTL_CMD_END_ENCODER (8B)
            payload.extend_from_slice(&KMTL_CMD_END_ENCODER.to_le_bytes());
            payload.extend_from_slice(&0u16.to_le_bytes());
            payload.extend_from_slice(&8u32.to_le_bytes());

            let mut cb_req = [0u8; KMTL_REQ_HDR_LEN];
            cb_req[0..4].copy_from_slice(&KMTL_MAGIC.to_le_bytes());
            cb_req[4..8].copy_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
            cb_req[8..12].copy_from_slice(&KMTL_OP_COMMIT_COMMAND_BUFFER.to_le_bytes());
            cb_req[12..16].copy_from_slice(&cid.to_le_bytes());
            cb_req[16..24].copy_from_slice(&queue_handle.to_le_bytes());
            cb_req[24..32].copy_from_slice(&KMTL_COMMIT_WAIT_COMPLETED.to_le_bytes());

            if !apply_socket_deadline(sock, deadline) {
                return (false, blit_bytes, false);
            }
            if let Ok((cb_resp, _)) =
                exchange_frame(sock, KMTL_FRAME_GUEST_RPC, &cb_req, &payload, 0)
            {
                if i32::from_le_bytes(cb_resp[0..4].try_into().unwrap()) == 0 {
                    any_chunk_ok = true;
                    blit_bytes = blit_bytes.saturating_add(client_bytes);
                } else {
                    all_chunks_ok = false;
                }
            } else {
                return (false, blit_bytes, false);
            }
        }

        if !apply_socket_deadline(sock, deadline) {
            return (false, blit_bytes, false);
        }
        let mut dq_req = [0u8; KMTL_REQ_HDR_LEN];
        dq_req[0..4].copy_from_slice(&KMTL_MAGIC.to_le_bytes());
        dq_req[4..8].copy_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
        dq_req[8..12].copy_from_slice(&KMTL_OP_DESTROY_QUEUE.to_le_bytes());
        dq_req[12..16].copy_from_slice(&cid.to_le_bytes());
        dq_req[16..24].copy_from_slice(&queue_handle.to_le_bytes());
        if exchange_frame(sock, KMTL_FRAME_GUEST_RPC, &dq_req, &[], 0).is_err() {
            return (false, blit_bytes, false);
        }
    }

    let gpu_blit_executed = any_chunk_ok && all_chunks_ok;
    if !apply_socket_deadline(sock, deadline) {
        return (gpu_blit_executed, blit_bytes, false);
    }
    let clean_reset = exchange_vmm_reset(sock).is_ok();
    (gpu_blit_executed, blit_bytes, clean_reset)
}

/// Executes `KMTL_FRAME_VMM_RESET` for `slot` when `desired_reset_gen > *applied`.
/// Strictly validates a `KMTL_OK` (0) reply status under a bounded socket timeout:
/// on dead socket, I/O error, or non-OK status, marks `*sock_dead = true` and publishes
/// `failed_gen` (waking any waiting `reset()` immediately) WITHOUT advancing
/// `applied_ok_gen` or clearing `tracked_guest_dmabufs`.
pub(super) fn apply_slot_vmm_reset(
    metal_weak: &Weak<VirtioMetal>,
    slot: &SlotRuntime,
    sock: &mut UnixStream,
    sock_dead: &mut bool,
    applied: &mut u64,
    tracer: &mut Option<MetalTracer>,
) -> Result<(), ()> {
    let want = slot.desired_reset_gen.load(Ordering::SeqCst);
    if want <= *applied {
        return Ok(());
    }
    if let Some(ref mut t) = tracer {
        t.on_reset();
    }
    let record_failure = || {
        let (lock, cv) = &slot.applied_reset_gen;
        let mut cur = lock.lock().unwrap();
        cur.1 = cur.1.max(want);
        cv.notify_all();
    };
    if *sock_dead {
        record_failure();
        return Err(());
    }
    let reset_timeout = metal_weak
        .upgrade()
        .and_then(|m| m.policy.effective_drain_timeout())
        .unwrap_or(Duration::from_secs(5));
    let _ = sock.set_read_timeout(Some(reset_timeout));
    let _ = sock.set_write_timeout(Some(reset_timeout));
    let res = exchange_vmm_reset(sock);
    let _ = sock.set_read_timeout(None);
    let _ = sock.set_write_timeout(None);
    if res.is_err() {
        *sock_dead = true;
        record_failure();
        return Err(());
    }
    *applied = want;
    // Drain tracked guest-dmabuf GPAs and mark them dirty strictly after KMTL_OK.
    let dirty_exts: Vec<(u64, u64)> = {
        let mut gdmas = slot.tracked_guest_dmabufs.lock().unwrap();
        gdmas.drain().flat_map(|(_, v)| v.into_iter()).collect()
    };
    if !dirty_exts.is_empty() {
        if let Some(metal) = metal_weak.upgrade() {
            metal.mark_guest_extents_dirty(&dirty_exts);
        }
    }
    *slot.primary_display_surface.lock().unwrap() = None;
    let (lock, cv) = &slot.applied_reset_gen;
    let mut cur = lock.lock().unwrap();
    cur.0 = want;
    cv.notify_all();
    Ok(())
}

pub(super) struct DetachWaitOutcome {
    pub(super) confirmed: bool,
    pub(super) unconfirmed_guest_dma: bool,
}

/// Synchronizes VirtIO device `reset()` or snapshot quiesce against a slot already
/// moved to `detaching_slots`.
pub(super) fn wait_detaching_slot_teardown(
    metal: &VirtioMetal,
    slot: &SlotRuntime,
    reset_timeout: Duration,
) -> DetachWaitOutcome {
    let deadline = Instant::now().checked_add(reset_timeout);
    let (lock, cv) = &slot.teardown_done;
    let mut guard = lock.lock().unwrap();
    let confirmed = loop {
        if let Some(ok) = *guard {
            break ok;
        }
        if metal.vm_stopping.load(Ordering::Acquire) {
            break false;
        }
        if let Some(dl) = deadline {
            let rem = dl.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break false;
            }
            let (g, tr) = cv.wait_timeout(guard, rem).unwrap();
            guard = g;
            if tr.timed_out() && guard.is_none() {
                break false;
            }
        } else {
            guard = cv.wait(guard).unwrap();
        }
    };
    drop(guard);

    if confirmed {
        return DetachWaitOutcome {
            confirmed: true,
            unconfirmed_guest_dma: false,
        };
    }

    slot.shutdown_flag.store(true, Ordering::Release);
    drop(slot.tx.lock().unwrap().take());
    if let Some(s) = slot.sock_shutdown.lock().unwrap().take() {
        let _ = s.shutdown(Shutdown::Both);
    }
    let _ = slot.kill_and_reap_child();
    // Do NOT clear tracked_guest_dmabufs on failed/timed-out teardown: reaping the
    // userspace worker process stops new submissions but does not prove already-
    // dispatched GPU hardware jobs have retired their kernel DRM/udmabuf references.
    let inflight = slot.inflight_guest_dmabuf_creates.load(Ordering::SeqCst) > 0;
    let dirty_exts: Vec<(u64, u64)> = {
        let gdmas = slot.tracked_guest_dmabufs.lock().unwrap();
        gdmas.values().flat_map(|v| v.iter().copied()).collect()
    };
    let external_bar4 = slot.had_child && (slot.shm.has_shared_fd() || slot.has_display_channel);
    if external_bar4 {
        metal.quarantine_bar4(Arc::clone(&slot.shm));
    }
    let unconfirmed_guest_dma = inflight || !dirty_exts.is_empty() || external_bar4;
    if !dirty_exts.is_empty() {
        metal.record_unconfirmed_guest_dma(&dirty_exts);
    }
    DetachWaitOutcome {
        confirmed: false,
        unconfirmed_guest_dma,
    }
}

/// Synchronizes VirtIO device `reset()` against the slot worker. When guest-DMA
/// buffers are pinned, waits for confirmed `KMTL_OK` from `VMM_RESET` (the worker
/// thread itself drains `tracked_guest_dmabufs` before publishing `applied_ok_gen`).
/// On any failure, timeout, or dead worker, forces `kill()+wait()` to stop new
/// submissions, retains `tracked_guest_dmabufs` (recording unconfirmed extents),
/// and returns `false` so the caller marks the device `NEEDS_RESET` and blocks
/// checkpointing.
pub(super) fn wait_slot_reset_or_reap(
    metal: &VirtioMetal,
    slot: &SlotRuntime,
    reset_timeout: Duration,
) -> bool {
    slot.active_clients.store(0, Ordering::Release);
    slot.tracked_buffers.lock().unwrap().clear();
    slot.tracked_comp_pages.lock().unwrap().clear();
    *slot.primary_display_surface.lock().unwrap() = None;

    let target_gen = slot.desired_reset_gen.fetch_add(1, Ordering::SeqCst) + 1;
    // Check inflight_guest_dmabuf_creates (SeqCst) BEFORE inspecting tracked_guest_dmabufs:
    // producer increments inflight (SeqCst) before issuing the RPC, inserts into
    // tracked_guest_dmabufs, and only then decrements inflight (SeqCst), so a concurrent
    // create cannot slip between these two checks.
    let has_guest_dmabufs = slot.inflight_guest_dmabuf_creates.load(Ordering::SeqCst) > 0
        || !slot.tracked_guest_dmabufs.lock().unwrap().is_empty();
    let has_external_bar4_dma =
        slot.had_child && (slot.shm.has_shared_fd() || slot.has_display_channel);

    let sent = if !slot.reset_wake_pending.swap(true, Ordering::SeqCst) {
        if let Some(tx) = slot.tx.lock().unwrap().as_ref() {
            if tx.send(SlotJob::WakeReset).is_err() {
                slot.reset_wake_pending.store(false, Ordering::Release);
                false
            } else {
                true
            }
        } else {
            slot.reset_wake_pending.store(false, Ordering::Release);
            false
        }
    } else {
        true
    };
    if !has_guest_dmabufs && !has_external_bar4_dma {
        return true;
    }

    let mut acked = false;
    if sent {
        let deadline = Instant::now().checked_add(reset_timeout);
        let (lock, cv) = &slot.applied_reset_gen;
        let mut cur = lock.lock().unwrap();
        loop {
            if cur.0 >= target_gen {
                acked = true;
                break;
            }
            if cur.1 >= target_gen
                || *slot.worker_done.0.lock().unwrap()
                || metal.vm_stopping.load(Ordering::Acquire)
            {
                break;
            }
            if let Some(dl) = deadline {
                let rem = dl.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                let (g, tr) = cv.wait_timeout(cur, rem).unwrap();
                cur = g;
                if tr.timed_out() && cur.0 < target_gen {
                    break;
                }
            } else {
                cur = cv.wait(cur).unwrap();
            }
        }
    }

    if acked {
        // `apply_slot_vmm_reset()` on the worker thread already drained the old
        // generation's `tracked_guest_dmabufs` and marked extents dirty before
        // publishing `applied_ok_gen`; never drain a second time here or a new
        // generation's import could be erased.
        return true;
    }

    // Reset failed, timed out, or worker died: shut down the socket, kill+reap
    // the external worker process, and drop any returned socket so this worker
    // can never be reused or pooled. Leave the slot thread running (with sock_dead)
    // to drain any queued RPCs with KMTL_ERR_IO rather than stranding descriptors.
    if let Some(s) = slot.sock_shutdown.lock().unwrap().take() {
        let _ = s.shutdown(Shutdown::Both);
    }
    let _ = slot.kill_and_reap_child();
    drop(slot.returned_sock.lock().unwrap().take());

    // Even when `kill_and_reap_child()` reaps the userspace worker process, an
    // already-dispatched GPU hardware job can still hold kernel DRM/udmabuf
    // references until retirement. Retain `tracked_guest_dmabufs`, record the
    // unconfirmed extents, and signal reset failure.
    let dirty_exts: Vec<(u64, u64)> = {
        let gdmas = slot.tracked_guest_dmabufs.lock().unwrap();
        gdmas.values().flat_map(|v| v.iter().copied()).collect()
    };
    metal.record_unconfirmed_guest_dma(&dirty_exts);
    if has_external_bar4_dma {
        metal.quarantine_bar4(Arc::clone(&slot.shm));
    }
    false
}

pub(super) struct DetachTeardownOutcome {
    pub(super) buffer_count: usize,
    pub(super) total_zeroized: u64,
    pub(super) gpu_blit_executed: bool,
    pub(super) unmap_ok: bool,
    pub(super) teardown_confirmed: bool,
    pub(super) bar4_quarantined: bool,
}

/// Completes worker stop, VRAM blit zeroization, `VMM_RESET` validation, BAR4 unmap +
/// SHM scrub, optional prewarm pooling (strictly on confirmed `KMTL_OK` reset), and
/// forced `kill()+wait()` reaping on any reset failure before releasing guest DMA pins.
pub(super) fn finalize_slot_detach_teardown(
    metal: &VirtioMetal,
    slot: &SlotRuntime,
    forced: bool,
) -> DetachTeardownOutcome {
    // Stop slot worker thread without hanging if worker is stalled on a hung RPC,
    // WakeReset, Quiesce, or Checkpoint socket read.
    slot.shutdown_flag.store(true, Ordering::Release);
    drop(slot.tx.lock().unwrap().take());

    let vm_stopping = metal.vm_stopping.load(Ordering::Acquire);
    let wait_budget = if forced || vm_stopping {
        if slot.inflight_rpcs.load(Ordering::Acquire) > 0 || vm_stopping {
            Duration::ZERO
        } else {
            Duration::from_millis(50)
        }
    } else {
        metal
            .policy
            .effective_drain_timeout()
            .unwrap_or(Duration::from_secs(5))
    };
    let worker_exited = {
        let (lock, cv) = &slot.worker_done;
        let mut done = lock.lock().unwrap();
        let dl = Instant::now() + wait_budget;
        while !*done && !metal.vm_stopping.load(Ordering::Acquire) {
            let rem = dl.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            let (g, tr) = cv.wait_timeout(done, rem).unwrap();
            done = g;
            if tr.timed_out() {
                break;
            }
        }
        *done
    };
    if !worker_exited {
        if let Some(s) = slot.sock_shutdown.lock().unwrap().take() {
            let _ = s.shutdown(Shutdown::Both);
        }
        let _ = slot.kill_and_reap_child();
    }

    if let Some(h) = slot.worker.lock().unwrap().take() {
        let _ = h.join();
    }

    // Complete any RPC enqueued right as the slot transitioned to REMOVED so no
    // VirtIO descriptor chain can ever remain stranded.
    let vpci_opt = metal.vpci.lock().unwrap().as_ref().and_then(Weak::upgrade);
    let _ = slot.fail_all_pending(vpci_opt.as_deref(), KMTL_ERR_DEV_REMOVED);

    // Inspect pinned guest-dmabuf handles strictly after slot_worker_loop has exited,
    // keeping tracked_guest_dmabufs populated until teardown is confirmed.
    let (guest_dmabuf_handles, guest_dirty_exts) = {
        let gmap = slot.tracked_guest_dmabufs.lock().unwrap();
        let mut handles: HashSet<(u32, u64)> = HashSet::with_capacity(gmap.len());
        let mut exts: Vec<(u64, u64)> = Vec::new();
        for (&k, v) in gmap.iter() {
            handles.insert(k);
            exts.extend_from_slice(v);
        }
        (handles, exts)
    };

    // Drain tracked_buffers strictly after slot_worker_loop has exited so any
    // in-flight CREATE_BUFFER completed during drain is included in VRAM zeroization,
    // defensively excluding any guest-dmabuf handles.
    let tracked: Vec<(u32, u64, u64)> = {
        let mut map = slot.tracked_buffers.lock().unwrap();
        map.drain()
            .filter(|(k, _)| !guest_dmabuf_handles.contains(k))
            .map(|((cid, h), sz)| (cid, h, sz))
            .collect()
    };

    // Mandatory VRAM zeroization pass (GPU blit fill 0 + strict VMM_RESET + host SHM scrub).
    let mut live_sock = slot.returned_sock.lock().unwrap().take();
    let vm_stopping_now = metal.vm_stopping.load(Ordering::Acquire);
    let (gpu_blit_executed, blit_bytes, worker_clean_reset) = match live_sock.as_mut() {
        Some(sock) if vm_stopping_now => {
            let budget = metal
                .policy
                .shutdown_zeroize_timeout
                .clamp(Duration::from_millis(50), Duration::from_secs(2));
            run_worker_vram_zeroize_and_reset_bounded(sock, &tracked, budget)
        }
        Some(sock) => run_worker_vram_zeroize_and_reset(sock, &tracked),
        None => (false, 0, false),
    };

    // Unmap KVM/HVF BAR4 slice BEFORE scrubbing/tearing down host SHM so guest cannot observe or dirty it.
    let unmap_ok = if let Some(ref mapper) = metal.slice_mapper {
        match mapper.unmap_slice(slot.slice_id) {
            Ok(()) => true,
            Err(e) => {
                eprintln!(
                    "kido-vmm: virtio-metal failed to unmap BAR4 slice {} before SHM scrub: {e}",
                    slot.slice_id
                );
                false
            }
        }
    } else {
        true
    };

    // Determine whether an external worker may hold kernel udmabuf or KMS scanout
    // references to this slot's BAR4 memfd without a confirmed KMTL_OK VMM_RESET.
    let external_bar4_dma =
        slot.had_child && (slot.shm.has_shared_fd() || slot.has_display_channel);
    let bar4_quarantined = !worker_clean_reset && external_bar4_dma;

    if bar4_quarantined {
        metal.quarantine_bar4(Arc::clone(&slot.shm));
    } else if unmap_ok {
        slot.shm.teardown_zero_and_protect();
    }

    let mut total_zeroized = if unmap_ok && !bar4_quarantined {
        blit_bytes.max(slot.bar4_size)
    } else {
        blit_bytes
    };
    if gpu_blit_executed {
        for &(_, _, sz) in &tracked {
            total_zeroized = total_zeroized.max(sz);
        }
    }

    if worker_clean_reset {
        slot.tracked_guest_dmabufs.lock().unwrap().clear();
    }

    // Optionally stash clean scrubbed worker channel in prewarm pool for sub-ms re-attach.
    // Disabled on failed VMM_RESET, forced detach, VM shutdown, reaped/closed worker,
    // strict isolation, display-attached slots, or failed BAR4 unmap.
    let mut stashed_prewarm = false;
    if unmap_ok
        && worker_clean_reset
        && !forced
        && !metal.vm_stopping.load(Ordering::Acquire)
        && !metal.policy.strict_isolation
        && !slot.has_display_channel
    {
        if let Some(key) = slot.prewarm_key.clone() {
            let mut st = metal.state.lock().unwrap();
            if st.prewarmed.len() < metal.policy.prewarm_pool_cap
                && !metal.vm_stopping.load(Ordering::Acquire)
            {
                // Hold `sock_shutdown` and `child` locks simultaneously so a concurrent
                // teardown waiter cannot kill+reap the worker between checking socket
                // liveness and transferring `child` ownership into the prewarm pool.
                let mut sock_sd = slot.sock_shutdown.lock().unwrap();
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                let mut child_guard = slot.child.lock().unwrap();
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                let child_intact = !slot.had_child || child_guard.is_some();
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                let child_intact = true;
                if sock_sd.is_some() && !slot.was_child_reaped() && child_intact {
                    if let Some(sock) = live_sock.take() {
                        drop(sock_sd.take());
                        #[cfg(any(target_os = "linux", target_os = "macos"))]
                        let child = child_guard.take();
                        #[cfg(any(target_os = "linux", target_os = "macos"))]
                        drop(child_guard);
                        drop(sock_sd);
                        let shader_cache = slot.shader_cache.lock().unwrap().take();
                        st.prewarmed.push(PrewarmedWorker {
                            key,
                            sock: Some(sock),
                            shm: Some(Arc::clone(&slot.shm)),
                            dev_info: slot.raw_dev_info,
                            device_name: slot.device_name.clone(),
                            #[cfg(any(target_os = "linux", target_os = "macos"))]
                            child,
                            shader_cache,
                        });
                        stashed_prewarm = true;
                    }
                }
            }
        }
    }
    if !stashed_prewarm {
        drop(live_sock);
        if let Some(s) = slot.sock_shutdown.lock().unwrap().take() {
            let _ = s.shutdown(Shutdown::Both);
        }
        let _ = slot.kill_and_reap_child();
        drop(slot.shader_cache.lock().unwrap().take());
    }

    let child_reaped = slot.was_child_reaped();
    let teardown_confirmed = if guest_dmabuf_handles.is_empty() && !external_bar4_dma {
        worker_clean_reset || child_reaped || !slot.had_child
    } else {
        // With pinned guest-dmabuf pages, worker-created BAR4 udmabuf imports, or KMS
        // display scanout, reaping the userspace worker process stops new submissions
        // but does not guarantee already-dispatched GPU/display hardware jobs have
        // retired their kernel DMA references; only a confirmed KMTL_OK VMM_RESET does.
        worker_clean_reset
    };

    if teardown_confirmed {
        slot.tracked_guest_dmabufs.lock().unwrap().clear();
        metal.mark_guest_extents_dirty(&guest_dirty_exts);
    } else if !guest_dirty_exts.is_empty() {
        metal.record_unconfirmed_guest_dma(&guest_dirty_exts);
    } else {
        metal.mark_guest_extents_dirty(&guest_dirty_exts);
    }

    {
        let (lock, cv) = &slot.teardown_done;
        let mut td = lock.lock().unwrap();
        *td = Some(teardown_confirmed);
        cv.notify_all();
    }

    DetachTeardownOutcome {
        buffer_count: tracked.len(),
        total_zeroized,
        gpu_blit_executed,
        unmap_ok,
        teardown_confirmed,
        bar4_quarantined,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn handle_create_buffer_guest_pages_rpc(
    metal: &VirtioMetal,
    slot: &SlotRuntime,
    sock: &mut UnixStream,
    sock_dead: &mut bool,
    client_id: u32,
    forward_hdr: &mut [u8; KMTL_REQ_HDR_LEN],
    in_payload: &[u8],
    out_cap: u32,
    pending_guest_extents: &mut Option<Vec<(u64, u64)>>,
) -> ([u8; KMTL_RESP_HDR_LEN], Vec<u8>) {
    let client_caps = {
        let st = metal.state.lock().unwrap();
        st.clients.get(&client_id).map_or(0u64, |b| b.client_caps)
    };
    if (slot.effective_features & KMTL_FEAT_GUEST_DMABUF as u64) == 0
        || (client_caps & KMTL_CLIENT_CAP_GUEST_DMABUF) == 0
    {
        return (make_error_resp(KMTL_ERR_UNSUPP), Vec::new());
    }
    if metal.policy.max_quarantined_bar4_bytes > 0
        && metal.quarantined_bar4_bytes() >= metal.policy.max_quarantined_bar4_bytes
    {
        return (make_error_resp(KMTL_ERR_NOMEM), Vec::new());
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        use super::bar4::validate_guest_dmabuf_request;

        static UNCONFIRMED_HANDLE_SEQ: AtomicU64 = AtomicU64::new(1);

        let udma_opt = metal.guest_udmabuf.as_ref().cloned();
        let mem_opt = metal.guest_mem.lock().unwrap().clone();
        match (udma_opt, mem_opt) {
            (Some(udma), Some(mem))
                if mem.backing_kind() == crate::memory::RamBackingKind::SharedMemfd =>
            {
                if let Some(memfd_raw) = mem.shared_memfd_raw_fd() {
                    let max_buf = read_u64_le(&slot.dev_info, INFO_OFF_MAXBUF);
                    match validate_guest_dmabuf_request(
                        in_payload,
                        udma.host_page_size(),
                        max_buf,
                        |gpa, len| mem.gpa_to_backing_offset(gpa, len).ok(),
                    ) {
                        Ok(validated) => {
                            let guard_bytes = if slot.dmabuf_guard_bytes > 0 {
                                slot.dmabuf_guard_bytes
                            } else if !slot.dma_coherent {
                                udma.host_page_size()
                            } else {
                                0
                            };
                            match udma.create_dmabuf(
                                memfd_raw,
                                &validated.memfd_slices,
                                guard_bytes,
                            ) {
                                Ok(dmabuf_fd) => {
                                    forward_hdr[24..32].copy_from_slice(
                                        &validated.total_mapped_bytes.to_le_bytes(),
                                    );
                                    forward_hdr[32..40]
                                        .copy_from_slice(&guard_bytes.to_le_bytes());
                                    let rpc_res = exchange_frame_with_fd_and_payload(
                                        sock,
                                        KMTL_FRAME_GUEST_RPC_FD,
                                        forward_hdr,
                                        &in_payload[..KMTL_CREATE_GUEST_PAGES_HDR_LEN],
                                        dmabuf_fd.as_raw_fd(),
                                        out_cap,
                                    );
                                    drop(dmabuf_fd);
                                    match rpc_res {
                                        Ok(r) => {
                                            *pending_guest_extents = Some(validated.gpa_extents);
                                            r
                                        }
                                        Err(e) => {
                                            if !slot.shutdown_flag.load(Ordering::Acquire)
                                                && slot.state.load(Ordering::Acquire)
                                                    != KMTL_SLOT_STATE_REMOVED
                                            {
                                                eprintln!(
                                                    "kido-vmm: metal slot {} guest-dmabuf RPC I/O error: {e}",
                                                    slot.slot_id
                                                );
                                            }
                                            *sock_dead = true;
                                            // The worker may have received and imported dmabuf_fd
                                            // before the socket broke. Kill+reap the external worker
                                            // immediately AND retain the unconfirmed extents so
                                            // reset()/checkpoint() fail closed.
                                            if let Some(s) = slot.sock_shutdown.lock().unwrap().take() {
                                                let _ = s.shutdown(Shutdown::Both);
                                            }
                                            let _ = slot.kill_and_reap_child();
                                            let synth = u64::MAX.wrapping_sub(
                                                UNCONFIRMED_HANDLE_SEQ
                                                    .fetch_add(1, Ordering::Relaxed),
                                            );
                                            metal.record_unconfirmed_guest_dma(
                                                &validated.gpa_extents,
                                            );
                                            slot.tracked_guest_dmabufs
                                                .lock()
                                                .unwrap()
                                                .insert((client_id, synth), validated.gpa_extents);
                                            let code = if slot.state.load(Ordering::Acquire)
                                                == KMTL_SLOT_STATE_REMOVED
                                            {
                                                KMTL_ERR_DEV_REMOVED
                                            } else {
                                                KMTL_ERR_IO
                                            };
                                            (make_error_resp(code), Vec::new())
                                        }
                                    }
                                }
                                Err(_) => (make_error_resp(KMTL_ERR_NOMEM), Vec::new()),
                            }
                        }
                        Err(code) => (make_error_resp(code), Vec::new()),
                    }
                } else {
                    (make_error_resp(KMTL_ERR_UNSUPP), Vec::new())
                }
            }
            _ => (make_error_resp(KMTL_ERR_UNSUPP), Vec::new()),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            sock,
            sock_dead,
            forward_hdr,
            in_payload,
            out_cap,
            pending_guest_extents,
        );
        (make_error_resp(KMTL_ERR_UNSUPP), Vec::new())
    }
}
