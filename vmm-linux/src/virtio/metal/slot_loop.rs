use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::net::Shutdown;
use std::os::fd::{IntoRawFd, OwnedFd};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::virtio::metal_trace::{trace_now_ns, MetalTracer};
use crate::virtio::pci::VirtioPciDevice;

use super::bar4::{ShmBacking, ShmDirtySync};
use super::guest_dma::{apply_slot_vmm_reset, handle_create_buffer_guest_pages_rpc, GuestDmabufMap};
use super::launch::IsolatedShaderCacheDir;
use super::proto::*;
use super::worker::{slot_state_name, ClientBinding, SlotSummary};
use super::VirtioMetal;

pub(super) struct SlotRuntime {
    pub(super) slot_id: u32,
    pub(super) generation: u32,
    pub(super) slice_id: u32,
    pub(super) spec: String,
    pub(super) device_name: String,
    pub(super) raw_dev_info: [u8; KMTL_DEV_INFO_LEN],
    pub(super) dev_info: [u8; KMTL_DEV_INFO_LEN],
    pub(super) effective_features: u64,
    pub(super) effective_family_mask: u64,
    pub(super) bar4_offset: u64,
    pub(super) bar4_size: u64,
    pub(super) private_vram_bytes: u64,
    pub(super) flags: u32,
    pub(super) dma_coherent: bool,
    pub(super) dmabuf_guard_bytes: u64,
    pub(super) attached_at: Instant,
    pub(super) lease_min: Duration,
    pub(super) state: AtomicU32,
    pub(super) detaching: AtomicBool,
    pub(super) had_child: bool,
    pub(super) child_reaped: AtomicBool,
    pub(super) shutdown_flag: Arc<AtomicBool>,
    pub(super) desired_reset_gen: Arc<AtomicU64>,
    /// Tracks `(applied_ok_gen, failed_gen)` for `KMTL_FRAME_VMM_RESET` barriers.
    pub(super) applied_reset_gen: (Mutex<(u64, u64)>, Condvar),
    pub(super) reset_wake_pending: AtomicBool,
    pub(super) inflight_rpcs: AtomicUsize,
    pub(super) inflight_guest_dmabuf_creates: AtomicUsize,
    pub(super) active_clients: AtomicUsize,
    pub(super) shm: Arc<ShmBacking>,
    pub(super) sock_shutdown: Mutex<Option<UnixStream>>,
    pub(super) returned_sock: Mutex<Option<UnixStream>>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(super) child: Mutex<Option<std::process::Child>>,
    pub(super) shader_cache: Mutex<Option<IsolatedShaderCacheDir>>,
    pub(super) tx: Mutex<Option<Sender<SlotJob>>>,
    pub(super) worker: Mutex<Option<JoinHandle<()>>>,
    pub(super) display_watcher: Mutex<Option<JoinHandle<()>>>,
    pub(super) has_display_channel: bool,
    pub(super) worker_done: (Mutex<bool>, Condvar),
    pub(super) teardown_done: (Mutex<Option<bool>>, Condvar),
    pub(super) pending_list: Mutex<Vec<Arc<PendingCompletion>>>,
    pub(super) tracked_buffers: Mutex<HashMap<(u32, u64), u64>>,
    pub(super) tracked_comp_pages: Mutex<HashMap<u32, (u64, u32)>>,
    pub(super) tracked_guest_dmabufs: Mutex<GuestDmabufMap>,
    pub(super) primary_display_surface: Mutex<Option<(u32, u64)>>,
    pub(super) prewarm_key: Option<String>,
}

impl SlotRuntime {
    pub(super) fn summary(&self) -> SlotSummary {
        SlotSummary {
            slot_id: self.slot_id,
            generation: self.generation,
            state: self.state.load(Ordering::Acquire),
            flags: self.flags,
            spec: self.spec.clone(),
            name: self.device_name.clone(),
            mode: format_effective_mode(self.effective_features).to_string(),
            metal_api: format_effective_api(self.effective_family_mask).to_string(),
            family: format_effective_family(self.effective_family_mask).to_string(),
            features: self.effective_features,
            gpu_family_mask: self.effective_family_mask,
            registry_id: read_u64_le(&self.dev_info, 128),
            bar4_offset: self.bar4_offset,
            bar4_size: self.bar4_size,
            private_vram_bytes: self.private_vram_bytes,
            lease_min_ns: self.lease_min.as_nanos().min(u64::MAX as u128) as u64,
            active_clients: self.active_clients.load(Ordering::Acquire),
            inflight_rpcs: self.inflight_rpcs.load(Ordering::Acquire),
            dma_coherent: self.dma_coherent,
        }
    }

    pub(super) fn encode_slot_info(&self, out: &mut Vec<u8>) {
        let mut entry = [0u8; KMTL_DEVICE_SLOT_INFO_LEN];
        entry[0..4].copy_from_slice(&self.slot_id.to_le_bytes());
        entry[4..8].copy_from_slice(&self.generation.to_le_bytes());
        entry[8..12].copy_from_slice(&self.state.load(Ordering::Acquire).to_le_bytes());
        entry[12..16].copy_from_slice(&self.flags.to_le_bytes());
        entry[16..24].copy_from_slice(&self.bar4_offset.to_le_bytes());
        entry[24..32].copy_from_slice(&self.bar4_size.to_le_bytes());
        entry[32..40].copy_from_slice(&self.private_vram_bytes.to_le_bytes());
        let lease_ns = self.lease_min.as_nanos().min(u64::MAX as u128) as u64;
        entry[40..48].copy_from_slice(&lease_ns.to_le_bytes());
        entry[48..48 + KMTL_DEV_INFO_LEN].copy_from_slice(&self.dev_info);
        out.extend_from_slice(&entry);
    }

    pub(super) fn summary_json(&self) -> String {
        let s = self.summary();
        format!(
            "{{\"slot_id\":{},\"generation\":{},\"state\":{},\"flags\":{},\"spec\":{},\"name\":{},\"mode\":{},\"metal_api\":{},\"family\":{},\"features\":{},\"gpu_family_mask\":{},\"registry_id\":{},\"bar4_offset\":{},\"bar4_size\":{},\"private_vram_bytes\":{},\"lease_min_ns\":{},\"active_clients\":{},\"inflight_rpcs\":{},\"dma_coherent\":{}}}",
            s.slot_id,
            s.generation,
            json_escape(slot_state_name(s.state)),
            s.flags,
            json_escape(&s.spec),
            json_escape(&s.name),
            json_escape(&s.mode),
            json_escape(&s.metal_api),
            json_escape(&s.family),
            s.features,
            s.gpu_family_mask,
            s.registry_id,
            s.bar4_offset,
            s.bar4_size,
            s.private_vram_bytes,
            s.lease_min_ns,
            s.active_clients,
            s.inflight_rpcs,
            if s.dma_coherent { "true" } else { "false" }
        )
    }

    pub(super) fn add_pending(&self, p: Arc<PendingCompletion>) {
        let mut list = self.pending_list.lock().unwrap();
        list.retain(|item| !item.completed.load(Ordering::Acquire));
        list.push(p);
    }

    pub(super) fn fail_all_pending(&self, vpci: Option<&VirtioPciDevice>, status: i32) -> usize {
        let items: Vec<Arc<PendingCompletion>> = {
            let mut list = self.pending_list.lock().unwrap();
            std::mem::take(&mut *list)
        };
        let err_resp = make_error_resp(status);
        let mut count = 0usize;
        for p in items {
            if let Some(v) = vpci {
                if p.complete_once(v, &err_resp) {
                    count += 1;
                }
            } else if !p.completed.swap(true, Ordering::AcqRel) {
                count += 1;
            }
        }
        count
    }

    /// Forces termination and reaping of any external worker child process so the
    /// kernel closes all worker FDs (including DRM/udmabuf handles) before guest
    /// pages are released. Holds `self.child` across `kill()` and `wait()` so
    /// concurrent callers observe `true` strictly after reaping completes.
    pub(super) fn kill_and_reap_child(&self) -> bool {
        if self.child_reaped.load(Ordering::Acquire) {
            return true;
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let mut guard = self.child.lock().unwrap();
            if self.child_reaped.load(Ordering::Acquire) {
                return true;
            }
            if let Some(c) = guard.as_mut() {
                let _ = c.kill();
                match c.wait() {
                    Ok(_) => {
                        *guard = None;
                        self.child_reaped.store(true, Ordering::Release);
                        return true;
                    }
                    Err(e) if e.raw_os_error() == Some(libc::ECHILD) => {
                        *guard = None;
                        self.child_reaped.store(true, Ordering::Release);
                        return true;
                    }
                    Err(_) => return false,
                }
            }
        }
        self.child_reaped.load(Ordering::Acquire)
    }

    pub(super) fn was_child_reaped(&self) -> bool {
        self.child_reaped.load(Ordering::Acquire)
    }

    /// Marks every mapped client completion page in this slot as removed so guest
    /// userspace threads polling BAR4 wake up immediately with `KMTL_ERR_DEV_REMOVED`.
    pub(super) fn mark_comp_pages_removed(&self) {
        let pages: Vec<(u64, u32)> = {
            let mut map = self.tracked_comp_pages.lock().unwrap();
            map.drain().map(|(_, v)| v).collect()
        };
        let _ = self.shm.with_rw_access(|base, shm_size| {
            for (worker_off, slot_count) in pages {
                if (worker_off & 3) != 0 {
                    continue;
                }
                let n = slot_count.min(KMTL_MAX_COMP_SLOTS) as u64;
                let span = n.saturating_mul(KMTL_COMP_SLOT_BYTES);
                if worker_off > shm_size || span > shm_size - worker_off {
                    continue;
                }
                for i in 0..n {
                    let off = (worker_off + i * KMTL_COMP_SLOT_BYTES) as usize;
                    unsafe {
                        let err_ptr = base.add(off + 16).cast::<i32>();
                        let gen_ptr = base.add(off + 20).cast::<u32>();
                        if !(err_ptr as usize).is_multiple_of(std::mem::align_of::<AtomicI32>())
                            || !(gen_ptr as usize).is_multiple_of(std::mem::align_of::<AtomicU32>())
                        {
                            break;
                        }
                        AtomicI32::from_ptr(err_ptr)
                            .store(KMTL_ERR_DEV_REMOVED, Ordering::Relaxed);
                        AtomicU32::from_ptr(gen_ptr).fetch_add(1, Ordering::Release);
                    }
                }
            }
        });
    }
}

impl Drop for SlotRuntime {
    fn drop(&mut self) {
        self.shutdown_flag.store(true, Ordering::Release);
        if let Ok(mut tx) = self.tx.lock() {
            drop(tx.take());
        }
        if let Ok(mut sock) = self.sock_shutdown.lock() {
            if let Some(s) = sock.take() {
                let _ = s.shutdown(Shutdown::Both);
            }
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Ok(mut child) = self.child.lock() {
            if let Some(mut c) = child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
        if let Ok(mut worker) = self.worker.lock() {
            if let Some(h) = worker.take() {
                if h.thread().id() != thread::current().id() {
                    let _ = h.join();
                }
            }
        }
        if let Ok(mut watcher) = self.display_watcher.lock() {
            if let Some(h) = watcher.take() {
                if h.thread().id() != thread::current().id() {
                    let _ = h.join();
                }
            }
        }
        if let Ok(mut rs) = self.returned_sock.lock() {
            drop(rs.take());
        }
        if let Ok(mut sc) = self.shader_cache.lock() {
            drop(sc.take());
        }
    }
}

pub(super) struct SlotBuildParams {
    pub(super) slot_id: u32,
    pub(super) generation: u32,
    pub(super) slice_id: u32,
    pub(super) spec: String,
    pub(super) device_name: String,
    pub(super) raw_dev_info: [u8; KMTL_DEV_INFO_LEN],
    pub(super) dev_info: [u8; KMTL_DEV_INFO_LEN],
    pub(super) effective_features: u64,
    pub(super) effective_family_mask: u64,
    pub(super) bar4_offset: u64,
    pub(super) bar4_size: u64,
    pub(super) private_vram_bytes: u64,
    pub(super) flags: u32,
    pub(super) dma_coherent: bool,
    pub(super) dmabuf_guard_bytes: u64,
    pub(super) lease_min: Duration,
    pub(super) initial_state: u32,
    pub(super) active_clients: usize,
    pub(super) tracked_buffers: HashMap<(u32, u64), u64>,
    pub(super) tracked_comp_pages: HashMap<u32, (u64, u32)>,
    pub(super) sock: UnixStream,
    pub(super) shm: Arc<ShmBacking>,
    pub(super) dirty_sync: Option<Arc<dyn ShmDirtySync>>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(super) child: Option<std::process::Child>,
    pub(super) shader_cache: Option<IsolatedShaderCacheDir>,
    pub(super) display_channel: Option<(Arc<crate::web_display::DisplayMailbox>, OwnedFd)>,
    pub(super) disp_sink: Option<Arc<dyn super::display::DisplaySink>>,
    pub(super) prewarm_key: Option<String>,
    pub(super) thread_name: String,
}

impl VirtioMetal {
    /// Unified `SlotRuntime` constructor, worker thread launcher, and display watcher
    /// wiring shared by both hotplug attach and KMST snapshot restore.
    pub(super) fn build_and_start_slot(
        self: &Arc<Self>,
        mut params: SlotBuildParams,
    ) -> Result<Arc<SlotRuntime>, String> {
        let _ = params.sock.set_read_timeout(None);
        let _ = params.sock.set_write_timeout(None);
        let sock_shutdown = params.sock.try_clone().ok();
        let tracer = self
            .trace_path
            .as_ref()
            .and_then(|p| MetalTracer::open(p, &params.device_name).ok());
        let (tx, rx) = mpsc::channel::<SlotJob>();
        let has_display_channel = params.display_channel.is_some();
        let slot_id = params.slot_id;
        let slice_id = params.slice_id;
        let bar4_offset = params.bar4_offset;
        let bar4_size = params.bar4_size;

        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let had_child = params.child.is_some();
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let had_child = false;

        let slot = Arc::new(SlotRuntime {
            slot_id,
            generation: params.generation,
            slice_id,
            spec: params.spec,
            device_name: params.device_name,
            raw_dev_info: params.raw_dev_info,
            dev_info: params.dev_info,
            effective_features: params.effective_features,
            effective_family_mask: params.effective_family_mask,
            bar4_offset,
            bar4_size,
            private_vram_bytes: params.private_vram_bytes,
            flags: params.flags,
            dma_coherent: params.dma_coherent,
            dmabuf_guard_bytes: params.dmabuf_guard_bytes,
            attached_at: Instant::now(),
            lease_min: params.lease_min.max(self.policy.min_lease_floor),
            state: AtomicU32::new(params.initial_state),
            detaching: AtomicBool::new(false),
            had_child,
            child_reaped: AtomicBool::new(false),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            desired_reset_gen: Arc::new(AtomicU64::new(0)),
            applied_reset_gen: (Mutex::new((0, 0)), Condvar::new()),
            reset_wake_pending: AtomicBool::new(false),
            inflight_rpcs: AtomicUsize::new(0),
            inflight_guest_dmabuf_creates: AtomicUsize::new(0),
            active_clients: AtomicUsize::new(params.active_clients),
            shm: params.shm,
            sock_shutdown: Mutex::new(sock_shutdown),
            returned_sock: Mutex::new(None),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            child: Mutex::new(params.child),
            shader_cache: Mutex::new(params.shader_cache),
            tx: Mutex::new(Some(tx)),
            worker: Mutex::new(None),
            display_watcher: Mutex::new(None),
            has_display_channel,
            worker_done: (Mutex::new(false), Condvar::new()),
            teardown_done: (Mutex::new(None), Condvar::new()),
            pending_list: Mutex::new(Vec::new()),
            tracked_buffers: Mutex::new(params.tracked_buffers),
            tracked_comp_pages: Mutex::new(params.tracked_comp_pages),
            tracked_guest_dmabufs: Mutex::new(HashMap::new()),
            primary_display_surface: Mutex::new(None),
            prewarm_key: if has_display_channel {
                None
            } else {
                params.prewarm_key
            },
        });

        let metal_weak = Arc::downgrade(self);
        let slot_for_thread = Arc::clone(&slot);
        let sock = params.sock;
        let dirty_sync = params.dirty_sync;
        let thread_name = params.thread_name;
        let handle = thread::Builder::new()
            .name(thread_name.clone())
            .spawn(move || {
                slot_worker_loop(metal_weak, slot_for_thread, sock, rx, dirty_sync, tracer);
            })
            .map_err(|e| format!("spawn {thread_name} thread: {e}"))?;
        *slot.worker.lock().unwrap() = Some(handle);

        if let Some((mailbox, notify_r)) = params.display_channel.take() {
            if let Some(sink) = params.disp_sink {
                let raw_fd = notify_r.as_raw_fd();
                if let Ok(wh) = super::display::spawn_display_sink_watcher(
                    mailbox,
                    raw_fd,
                    sink,
                    Arc::clone(&slot.shutdown_flag),
                ) {
                    let _ = notify_r.into_raw_fd();
                    *slot.display_watcher.lock().unwrap() = Some(wh);
                }
            }
        }

        Ok(slot)
    }
}

pub(super) struct InflightBudgetGuard {
    pub(super) counter: Arc<AtomicUsize>,
    pub(super) bytes: usize,
}

impl Drop for InflightBudgetGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

pub(super) struct PendingCompletion {
    pub(super) head_index: u16,
    pub(super) expected_gen: u64,
    pub(super) out_segs: Vec<(u64, u32)>,
    pub(super) completed: AtomicBool,
}

impl PendingCompletion {
    pub(super) fn complete_once(&self, vpci: &VirtioPciDevice, payload: &[u8]) -> bool {
        if !self.completed.swap(true, Ordering::AcqRel) {
            vpci.complete_used_with_write(
                0,
                self.head_index,
                self.expected_gen,
                &self.out_segs,
                payload,
            );
            true
        } else {
            false
        }
    }
}

pub(super) enum WorkerCkptOutput {
    File(File),
    Bytes(Vec<u8>),
}

pub(super) enum SlotJob {
    Rpc {
        pending: Arc<PendingCompletion>,
        req_hdr: [u8; KMTL_REQ_HDR_LEN],
        in_payload: Vec<u8>,
        out_cap: u32,
        _budget: InflightBudgetGuard,
    },
    Quiesce {
        reply: SyncSender<Result<(), String>>,
    },
    Checkpoint {
        slot_id: u32,
        slot_gen: u32,
        allow_graphics: bool,
        drain_timeout_ms: u64,
        ckpt_file: File,
        reply: SyncSender<Result<WorkerCkptOutput, String>>,
    },
    WakeReset,
}

pub(super) fn slot_worker_loop(
    metal_weak: Weak<VirtioMetal>,
    slot: Arc<SlotRuntime>,
    mut sock: UnixStream,
    rx: Receiver<SlotJob>,
    dirty_sync: Option<Arc<dyn ShmDirtySync>>,
    mut tracer: Option<MetalTracer>,
) {
    struct WorkerDoneGuard<'a>(&'a SlotRuntime);
    impl Drop for WorkerDoneGuard<'_> {
        fn drop(&mut self) {
            {
                let (lock, cv) = &self.0.worker_done;
                let mut done = lock.lock().unwrap();
                *done = true;
                cv.notify_all();
            }
            {
                let (lock, cv) = &self.0.applied_reset_gen;
                let _guard = lock.lock().unwrap();
                cv.notify_all();
            }
        }
    }
    let _done_guard = WorkerDoneGuard(&slot);
    let mut sock_dead = false;
    let mut applied_reset_gen = 0u64;

    while let Ok(job) = rx.recv() {
        if slot.shutdown_flag.load(Ordering::Acquire) {
            break;
        }
        slot.reset_wake_pending.store(false, Ordering::SeqCst);
        let _ = apply_slot_vmm_reset(
            &metal_weak,
            &slot,
            &mut sock,
            &mut sock_dead,
            &mut applied_reset_gen,
            &mut tracer,
        );
        match job {
            SlotJob::WakeReset => {}
            SlotJob::Quiesce { reply } => {
                if sock_dead {
                    let _ = reply.send(Err(format!(
                        "GPU slot {} worker socket disconnected during quiesce",
                        slot.slot_id
                    )));
                    continue;
                }
                let mut q_req = [0u8; KMTL_REQ_HDR_LEN];
                q_req[0..4].copy_from_slice(&KMTL_MAGIC.to_le_bytes());
                q_req[4..8].copy_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
                let quiesce_timeout = metal_weak
                    .upgrade()
                    .and_then(|m| m.policy.effective_drain_timeout())
                    .unwrap_or(Duration::from_secs(5));
                let _ = sock.set_read_timeout(Some(quiesce_timeout));
                let _ = sock.set_write_timeout(Some(quiesce_timeout));
                let frame_res =
                    exchange_frame(&mut sock, KMTL_FRAME_VMM_QUIESCE, &q_req, &[], 256);
                let _ = sock.set_read_timeout(None);
                let _ = sock.set_write_timeout(None);
                let res = match frame_res {
                    Ok((resp_hdr, extra)) => {
                        let status = i32::from_le_bytes(resp_hdr[0..4].try_into().unwrap());
                        if status == 0 {
                            Ok(())
                        } else if status == KMTL_ERR_INVAL || status == KMTL_ERR_UNSUPP {
                            let has_guest_dmabuf = !slot
                                .tracked_guest_dmabufs
                                .lock()
                                .unwrap()
                                .is_empty();
                            if !has_guest_dmabuf {
                                Ok(())
                            } else {
                                Err(format!(
                                    "EBUSY: GPU slot {} worker lacks KMTL_FRAME_VMM_QUIESCE drain support",
                                    slot.slot_id
                                ))
                            }
                        } else {
                            let msg = String::from_utf8_lossy(&extra);
                            Err(format!(
                                "GPU slot {} quiesce drain failed (status={status}): {msg}",
                                slot.slot_id
                            ))
                        }
                    }
                    Err(e) => {
                        sock_dead = true;
                        Err(format!(
                            "GPU slot {} quiesce drain RPC I/O error: {e}",
                            slot.slot_id
                        ))
                    }
                };
                let _ = reply.send(res);
            }
            SlotJob::Checkpoint {
                slot_id,
                slot_gen,
                allow_graphics,
                drain_timeout_ms,
                ckpt_file,
                reply,
            } => {
                if sock_dead {
                    let _ = reply.send(Err(format!(
                        "GPU slot {slot_id} worker socket disconnected before checkpoint"
                    )));
                    continue;
                }
                let mut req_hdr = [0u8; KMTL_REQ_HDR_LEN];
                req_hdr[0..4].copy_from_slice(&KMTL_MAGIC.to_le_bytes());
                req_hdr[4..8].copy_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
                // Match vk_checkpoint_save.c: UINT64_MAX overrides worker CLI drain timeout to unlimited.
                let wire_drain_ms = if drain_timeout_ms == 0 {
                    u64::MAX
                } else {
                    drain_timeout_ms
                };
                req_hdr[16..24].copy_from_slice(&wire_drain_ms.to_le_bytes());
                req_hdr[24..32].copy_from_slice(&(slot_id as u64).to_le_bytes());
                let arg1 = ((slot_gen as u64) << 32) | if allow_graphics { 2u64 } else { 0u64 };
                req_hdr[32..40].copy_from_slice(&arg1.to_le_bytes());
                let ckpt_timeout = if drain_timeout_ms > 0 {
                    Duration::from_millis(drain_timeout_ms).saturating_add(Duration::from_secs(30))
                } else {
                    Duration::from_secs(300)
                };
                let _ = sock.set_read_timeout(Some(ckpt_timeout));
                let _ = sock.set_write_timeout(Some(ckpt_timeout));
                let fd_res = exchange_frame_with_fd(
                    &mut sock,
                    KMTL_FRAME_CHECKPOINT_FD,
                    &req_hdr,
                    ckpt_file.as_raw_fd(),
                    1024,
                );
                let out_res: Result<WorkerCkptOutput, String> = match fd_res {
                    Ok((resp_hdr, extra)) => {
                        let status = i32::from_le_bytes(resp_hdr[0..4].try_into().unwrap());
                        if status == 0 {
                            Ok(WorkerCkptOutput::File(ckpt_file))
                        } else if status == KMTL_ERR_BUSY {
                            let msg = String::from_utf8_lossy(&extra);
                            Err(format!(
                                "EBUSY: GPU slot {slot_id} checkpoint drain timed out: {msg}"
                            ))
                        } else if is_legacy_fd_frame_unsupported(status, &extra) {
                            // Legacy worker fallback (KMTL_FRAME_CHECKPOINT = 3).
                            if drain_timeout_ms > 0 {
                                let legacy_t = Some(
                                    Duration::from_millis(drain_timeout_ms)
                                        .saturating_add(Duration::from_secs(5)),
                                );
                                let _ = sock.set_read_timeout(legacy_t);
                                let _ = sock.set_write_timeout(legacy_t);
                            }
                            match exchange_blob_frame(
                                &mut sock,
                                KMTL_FRAME_CHECKPOINT,
                                &req_hdr,
                                &[],
                                KMST_MAX_BLOB_BYTES as u32,
                            ) {
                                Ok((lresp, lextra)) => {
                                    let lstatus =
                                        i32::from_le_bytes(lresp[0..4].try_into().unwrap());
                                    if lstatus == 0 {
                                        Ok(WorkerCkptOutput::Bytes(lextra))
                                    } else if lstatus == KMTL_ERR_BUSY {
                                        let msg = String::from_utf8_lossy(&lextra);
                                        Err(format!(
                                            "EBUSY: GPU slot {slot_id} checkpoint drain timed out: {msg}"
                                        ))
                                    } else {
                                        let msg = String::from_utf8_lossy(&lextra);
                                        Err(format!(
                                            "GPU slot {slot_id} checkpoint failed (status={lstatus}): {msg}"
                                        ))
                                    }
                                }
                                Err(e) => {
                                    sock_dead = true;
                                    if matches!(
                                        e.kind(),
                                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                                    ) {
                                        Err(format!(
                                            "EBUSY: GPU slot {slot_id} checkpoint drain timed out: {e}"
                                        ))
                                    } else {
                                        Err(format!(
                                            "GPU slot {slot_id} legacy checkpoint RPC I/O error: {e}"
                                        ))
                                    }
                                }
                            }
                        } else {
                            let msg = String::from_utf8_lossy(&extra);
                            Err(format!(
                                "GPU slot {slot_id} checkpoint failed (status={status}): {msg}"
                            ))
                        }
                    }
                    Err(e) => {
                        sock_dead = true;
                        Err(format!(
                            "GPU slot {slot_id} checkpoint RPC I/O error: {e}"
                        ))
                    }
                };
                let default_rpc_timeout = Some(Duration::from_secs(300));
                let _ = sock.set_read_timeout(default_rpc_timeout);
                let _ = sock.set_write_timeout(default_rpc_timeout);
                let _ = reply.send(out_res);
            }
            SlotJob::Rpc {
                pending,
                req_hdr,
                in_payload,
                out_cap,
                _budget,
            } => {
                struct InflightGuard<'a> {
                    slot: &'a SlotRuntime,
                    metal_weak: &'a Weak<VirtioMetal>,
                }
                impl Drop for InflightGuard<'_> {
                    fn drop(&mut self) {
                        let prev = self.slot.inflight_rpcs.fetch_sub(1, Ordering::AcqRel);
                        if prev == 1 {
                            if let Some(m) = self.metal_weak.upgrade() {
                                let _g = m.state.lock().unwrap();
                                m.state_cv.notify_all();
                            }
                        }
                    }
                }
                let _inflight_guard = InflightGuard {
                    slot: &slot,
                    metal_weak: &metal_weak,
                };

                let Some(metal) = metal_weak.upgrade() else {
                    break;
                };
                let vpci_opt = metal.vpci.lock().unwrap().as_ref().and_then(Weak::upgrade);
                if let Some(ref vpci) = vpci_opt {
                    if vpci.reset_generation() != pending.expected_gen {
                        continue;
                    }
                }
                if slot.state.load(Ordering::Acquire) == KMTL_SLOT_STATE_REMOVED
                    || slot.shutdown_flag.load(Ordering::Acquire)
                {
                    if let Some(ref vpci) = vpci_opt {
                        let err_resp = make_error_resp(KMTL_ERR_DEV_REMOVED);
                        pending.complete_once(vpci, &err_resp);
                    }
                    continue;
                }

                let opcode = read_u32_le(&req_hdr, 8);
                let client_id = read_u32_le(&req_hdr, 12);
                let has_graphics = (slot.effective_features & KMTL_FEAT_GRAPHICS as u64) != 0;
                let has_display = (slot.effective_features & KMTL_FEAT_DISPLAY as u64) != 0;
                if (!has_graphics
                    && (is_graphics_opcode(opcode)
                        || (opcode == KMTL_OP_COMMIT_COMMAND_BUFFER
                            && cmd_stream_has_graphics_cmd(&in_payload))))
                    || (!has_display
                        && (is_display_opcode(opcode)
                            || (opcode == KMTL_OP_COMMIT_COMMAND_BUFFER
                                && cmd_stream_has_display_cmd(&in_payload))))
                {
                    if let Some(ref vpci) = vpci_opt {
                        let err_resp = make_error_resp(KMTL_ERR_UNSUPP);
                        pending.complete_once(vpci, &err_resp);
                    }
                    continue;
                }
                let mut forward_hdr = req_hdr;
                if opcode == KMTL_OP_CLIENT_OPEN {
                    // Preserve v1 compatibility with single-GPU external workers (slot/gen in arg0/arg1);
                    // req.handle [16..24] carries KMTL_CLIENT_CAP_* unchanged.
                    forward_hdr[24..40].fill(0);
                }

                let trace_start_ns = if tracer.is_some() { trace_now_ns() } else { 0 };
                struct GuestDmabufCreateGuard<'a>(Option<&'a SlotRuntime>);
                impl Drop for GuestDmabufCreateGuard<'_> {
                    fn drop(&mut self) {
                        if let Some(s) = self.0 {
                            s.inflight_guest_dmabuf_creates.fetch_sub(1, Ordering::SeqCst);
                        }
                    }
                }
                let _gdma_create_guard = if opcode == KMTL_OP_CREATE_BUFFER_GUEST_PAGES {
                    slot.inflight_guest_dmabuf_creates
                        .fetch_add(1, Ordering::SeqCst);
                    if vpci_opt
                        .as_ref()
                        .is_some_and(|vpci| vpci.reset_generation() != pending.expected_gen)
                        || slot.desired_reset_gen.load(Ordering::SeqCst) > applied_reset_gen
                    {
                        slot.inflight_guest_dmabuf_creates
                            .fetch_sub(1, Ordering::SeqCst);
                        continue;
                    }
                    GuestDmabufCreateGuard(Some(&slot))
                } else {
                    GuestDmabufCreateGuard(None)
                };
                let mut pending_guest_extents: Option<Vec<(u64, u64)>> = None;
                let (mut resp_hdr, extra) = if sock_dead {
                    (make_error_resp(KMTL_ERR_IO), Vec::new())
                } else if opcode == KMTL_OP_CREATE_BUFFER_GUEST_PAGES {
                    handle_create_buffer_guest_pages_rpc(
                        &metal,
                        &slot,
                        &mut sock,
                        &mut sock_dead,
                        client_id,
                        &mut forward_hdr,
                        &in_payload,
                        out_cap,
                        &mut pending_guest_extents,
                    )
                } else {
                    let frame_kind = if opcode == KMTL_OP_COMMIT_COMMAND_BUFFER
                        && dirty_sync.as_ref().is_some_and(|ds| ds.sync_dirty_to_poc())
                    {
                        KMTL_FRAME_GUEST_RPC_PREFLUSHED
                    } else {
                        KMTL_FRAME_GUEST_RPC
                    };
                    match exchange_frame(&mut sock, frame_kind, &forward_hdr, &in_payload, out_cap)
                    {
                        Ok(r) => r,
                        Err(e) => {
                            if !slot.shutdown_flag.load(Ordering::Acquire)
                                && slot.state.load(Ordering::Acquire) != KMTL_SLOT_STATE_REMOVED
                            {
                                eprintln!(
                                    "kido-vmm: metal slot {} worker RPC I/O error: {e}",
                                    slot.slot_id
                                );
                            }
                            sock_dead = true;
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
                };

                let status = i32::from_le_bytes(resp_hdr[0..4].try_into().unwrap());
                if status == 0 {
                    match opcode {
                        KMTL_OP_CLIENT_OPEN => {
                            let client_caps = read_u64_le(&req_hdr, 16);
                            resp_hdr[16..24].copy_from_slice(&(slot.slot_id as u64).to_le_bytes());
                            resp_hdr[24..32]
                                .copy_from_slice(&(slot.generation as u64).to_le_bytes());
                            let mut st = metal.state.lock().unwrap();
                            // Recheck reset_generation (lock-free atomic) under `metal.state` so
                            // a concurrent `reset()` clearing `st.clients` cannot interleave
                            // between the check and the insert.
                            let stale_reset = vpci_opt
                                .as_ref()
                                .is_some_and(|vpci| vpci.reset_generation() != pending.expected_gen);
                            if !stale_reset
                                && slot.state.load(Ordering::Acquire) != KMTL_SLOT_STATE_REMOVED
                            {
                                let prev = st.clients.insert(
                                    client_id,
                                    ClientBinding {
                                        slot_id: slot.slot_id,
                                        generation: slot.generation,
                                        removed: false,
                                        client_caps,
                                    },
                                );
                                match prev {
                                    None => {
                                        slot.active_clients.fetch_add(1, Ordering::AcqRel);
                                    }
                                    Some(old)
                                        if old.removed
                                            || old.slot_id != slot.slot_id
                                            || old.generation != slot.generation =>
                                    {
                                        if !old.removed {
                                            if let Some(old_slot) = st.slots.get(&old.slot_id) {
                                                if old_slot.generation == old.generation {
                                                    #[allow(deprecated)]
                                                    let _ = old_slot.active_clients.fetch_update(
                                                        Ordering::AcqRel,
                                                        Ordering::Acquire,
                                                        |c| Some(c.saturating_sub(1)),
                                                    );
                                                    metal.state_cv.notify_all();
                                                }
                                            }
                                        }
                                        slot.active_clients.fetch_add(1, Ordering::AcqRel);
                                    }
                                    Some(_) => {}
                                }
                            }
                        }
                        KMTL_OP_CLIENT_CLOSE => {
                            {
                                let mut bufs = slot.tracked_buffers.lock().unwrap();
                                bufs.retain(|&(cid, _), _| cid != client_id);
                            }
                            {
                                let mut gdmas = slot.tracked_guest_dmabufs.lock().unwrap();
                                let mut dirty = Vec::new();
                                gdmas.retain(|&(cid, _), exts| {
                                    if cid == client_id {
                                        dirty.extend_from_slice(exts);
                                        false
                                    } else {
                                        true
                                    }
                                });
                                drop(gdmas);
                                metal.mark_guest_extents_dirty(&dirty);
                            }
                            slot.tracked_comp_pages.lock().unwrap().remove(&client_id);
                            {
                                let mut primary = slot.primary_display_surface.lock().unwrap();
                                if primary.is_some_and(|(cid, _)| cid == client_id) {
                                    *primary = None;
                                }
                            }
                            let mut st = metal.state.lock().unwrap();
                            let matches_slot = st.clients.get(&client_id).is_some_and(|b| {
                                !b.removed
                                    && b.slot_id == slot.slot_id
                                    && b.generation == slot.generation
                            });
                            if matches_slot {
                                st.clients.remove(&client_id);
                                #[allow(deprecated)]
                                let _ = slot.active_clients.fetch_update(
                                    Ordering::AcqRel,
                                    Ordering::Acquire,
                                    |c| Some(c.saturating_sub(1)),
                                );
                                metal.state_cv.notify_all();
                            }
                        }
                        KMTL_OP_GET_COMPLETION_PAGE => {
                            let slot_count = read_u64_le(&resp_hdr, 8) as u32;
                            let worker_off = read_u64_le(&resp_hdr, 16);
                            let comp_len = read_u64_le(&resp_hdr, 24);
                            let valid_range = comp_len > 0
                                && (worker_off & 3) == 0
                                && worker_off <= slot.bar4_size
                                && comp_len <= slot.bar4_size - worker_off;
                            if valid_range {
                                if let Some(abs_off) = slot.bar4_offset.checked_add(worker_off) {
                                    resp_hdr[16..24].copy_from_slice(&abs_off.to_le_bytes());
                                    slot.tracked_comp_pages
                                        .lock()
                                        .unwrap()
                                        .insert(client_id, (worker_off, slot_count));
                                } else {
                                    resp_hdr = make_error_resp(KMTL_ERR_NOMEM);
                                }
                            } else {
                                resp_hdr = make_error_resp(KMTL_ERR_INVAL);
                            }
                        }
                        KMTL_OP_CREATE_BUFFER => {
                            let buf_handle = read_u64_le(&resp_hdr, 8);
                            let worker_off = read_u64_le(&resp_hdr, 16);
                            let alloc_size =
                                read_u64_le(&resp_hdr, 24).max(read_u64_le(&req_hdr, 24));
                            let req_opts = read_u64_le(&req_hdr, 32);
                            let storage_mode = (req_opts & KMTL_RESOURCE_STORAGE_MODE_MASK)
                                >> KMTL_RESOURCE_STORAGE_MODE_SHIFT;
                            if worker_off == KMTL_SHM_OFFSET_NONE
                                || storage_mode == KMTL_STORAGE_MODE_PRIVATE
                            {
                                resp_hdr[16..24]
                                    .copy_from_slice(&KMTL_SHM_OFFSET_NONE.to_le_bytes());
                            } else if worker_off > slot.bar4_size
                                || alloc_size > slot.bar4_size - worker_off
                            {
                                resp_hdr = make_error_resp(KMTL_ERR_INVAL);
                            } else if let Some(abs_off) = slot.bar4_offset.checked_add(worker_off) {
                                resp_hdr[16..24].copy_from_slice(&abs_off.to_le_bytes());
                            } else {
                                resp_hdr = make_error_resp(KMTL_ERR_NOMEM);
                            }
                            if i32::from_le_bytes(resp_hdr[0..4].try_into().unwrap()) == 0 {
                                slot.tracked_buffers
                                    .lock()
                                    .unwrap()
                                    .insert((client_id, buf_handle), alloc_size);
                            }
                        }
                        KMTL_OP_CREATE_BUFFER_GUEST_PAGES => {
                            let buf_handle = read_u64_le(&resp_hdr, 8);
                            resp_hdr[16..24]
                                .copy_from_slice(&KMTL_SHM_OFFSET_NONE.to_le_bytes());
                            // Keep guest-dmabuf handles exclusively in tracked_guest_dmabufs
                            // (never in tracked_buffers so GPU_DETACH VRAM zeroize never touches guest RAM).
                            if let Some(exts) = pending_guest_extents.take() {
                                let reset_racing =
                                    slot.desired_reset_gen.load(Ordering::SeqCst) > applied_reset_gen;
                                if reset_racing {
                                    metal.mark_guest_extents_dirty(&exts);
                                }
                                slot.tracked_guest_dmabufs
                                    .lock()
                                    .unwrap()
                                    .insert((client_id, buf_handle), exts);
                            }
                        }
                        KMTL_OP_DESTROY_BUFFER => {
                            let buf_handle = read_u64_le(&req_hdr, 16);
                            slot.tracked_buffers
                                .lock()
                                .unwrap()
                                .remove(&(client_id, buf_handle));
                            if let Some(exts) = slot
                                .tracked_guest_dmabufs
                                .lock()
                                .unwrap()
                                .remove(&(client_id, buf_handle))
                            {
                                metal.mark_guest_extents_dirty(&exts);
                            }
                        }
                        KMTL_OP_DESTROY_SURFACE => {
                            let surf_handle = read_u64_le(&req_hdr, 16);
                            let mut primary = slot.primary_display_surface.lock().unwrap();
                            if *primary == Some((client_id, surf_handle)) {
                                *primary = None;
                            }
                        }
                        KMTL_OP_CREATE_SURFACE | KMTL_OP_CONFIGURE_SURFACE => {
                            let surf_handle = if opcode == KMTL_OP_CREATE_SURFACE {
                                read_u64_le(&resp_hdr, 8)
                            } else {
                                read_u64_le(&req_hdr, 16)
                            };
                            let is_primary = if surf_handle != 0 {
                                let mut primary = slot.primary_display_surface.lock().unwrap();
                                if primary.is_none() {
                                    *primary = Some((client_id, surf_handle));
                                }
                                *primary == Some((client_id, surf_handle))
                            } else {
                                false
                            };
                            if is_primary && extra.len() >= 20 {
                                let sw = read_u32_le(&extra, 0);
                                let sh = read_u32_le(&extra, 4);
                                let scale_milli = read_u32_le(&extra, 16);
                                let scale_factor = if scale_milli > 0 {
                                    (scale_milli as f32) / 1000.0
                                } else {
                                    super::display::DEFAULT_DISPLAY_SCALE_FACTOR
                                };
                                if let Some(sink) = metal.display_sink.lock().unwrap().clone() {
                                    if sink.capabilities().supports_mode_switch {
                                        let cur = sink.mode();
                                        if let Ok(next_mode) = super::display::DisplayMode::new(
                                            sw,
                                            sh,
                                            scale_factor,
                                            cur.refresh_hz,
                                        ) {
                                            let _ = sink.set_mode(next_mode);
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }

                if let Some(ref mut t) = tracer {
                    let trace_end_ns = trace_now_ns();
                    t.record_rpc(
                        &req_hdr,
                        &in_payload,
                        &resp_hdr,
                        &extra,
                        trace_start_ns,
                        trace_end_ns,
                    );
                }

                if let Some(ref vpci) = vpci_opt {
                    let final_resp = if slot.state.load(Ordering::Acquire) == KMTL_SLOT_STATE_REMOVED
                        && opcode != KMTL_OP_CLIENT_CLOSE
                    {
                        make_error_resp(KMTL_ERR_DEV_REMOVED).to_vec()
                    } else {
                        let mut combined = Vec::with_capacity(KMTL_RESP_HDR_LEN + extra.len());
                        combined.extend_from_slice(&resp_hdr);
                        combined.extend_from_slice(&extra);
                        combined
                    };
                    pending.complete_once(vpci, &final_resp);
                }
            }
        }
    }

    if let Some(ref mut t) = tracer {
        t.finish();
    }
    if !sock_dead {
        *slot.returned_sock.lock().unwrap() = Some(sock);
    }
}
