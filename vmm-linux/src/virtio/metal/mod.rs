use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread;
use std::time::{Duration, Instant};

use crate::memory::GuestMemory;
use crate::pci::PCI_DEVICE_VIRTIO_METAL;
use crate::virtio::pci::VirtioPciDevice;
use crate::virtio::queue::{QueueError, VirtQueue};
use crate::virtio::{
    QueueOutcome, VirtioDevice, VIRTIO_F_VERSION_1, VIRTIO_RING_F_INDIRECT_DESC,
};

mod bar4;
mod display;
mod guest_dma;
mod ipc_display;
mod kmst;
mod launch;
mod proto;
mod resolve;
mod slot_loop;
mod worker;

#[cfg(test)]
mod tests;

#[allow(unused_imports)]
pub use display::{
    spawn_display_sink_watcher, DisplayCapabilities, DisplayMode, DisplaySink, DmabufFrame,
    IosurfaceFrame, KmsDisplaySink, NullDisplaySink, ShmFrame, WebDisplaySink,
    DEFAULT_DISPLAY_REFRESH_HZ, DEFAULT_DISPLAY_SCALE_FACTOR, DRM_FORMAT_ARGB8888,
    DRM_FORMAT_XRGB8888, MAX_DISPLAY_REFRESH_HZ, MAX_DISPLAY_SCALE_FACTOR,
    MIN_DISPLAY_SCALE_FACTOR,
};
#[allow(unused_imports)]
pub use ipc_display::{
    generate_display_vm_id, DamageRect, DisplayInputPayload, DisplayIpcHeader, IpcDisplaySink,
    IpcInputBridge, WaylandSinkLaunchConfig, KDSP_HELLO_FLAG_SEAMLESS_ALPHA,
    KDSP_HELLO_FLAG_DMABUF_CAP, KDSP_HELLO_FLAG_FULLSCREEN, KDSP_HELLO_FLAG_SHM_CAP,
};

#[allow(unused_imports)]
pub use kmst::peek_kmst_bar_size;
#[allow(unused_imports)]
pub(crate) use kmst::RestoredWorker;
#[allow(unused_imports)]
pub use proto::{
    format_effective_api, format_effective_family, format_effective_mode, format_metal_api_level,
    make_device_config_from_info, make_dormant_device_config, make_multi_device_config,
    parse_gpu_bar_size, parse_metal_api_level, GpuFamily, GpuMode, GpuProfile,
    DEFAULT_LINUX_GPU_MIB, KMST_BAR4_FILE_NAME, KMST_FILE_NAME, KMST_HDR_LEN, KMST_MAGIC,
    KMST_MAX_BLOB_BYTES, KMST_MAX_SECTIONS, KMST_SEC_BUFFERS, KMST_SEC_CLIENTS, KMST_SEC_HDR_LEN,
    KMST_SEC_SLOTS, KMST_SLOT_REC_LEN, KMST_VERSION, KMTL_CMD_BEGIN_BLIT, KMTL_CMD_BEGIN_RENDER,
    KMTL_CMD_BLEND_COLOR, KMTL_CMD_BLIT_BUF2TEX, KMTL_CMD_BLIT_FILL_BUFFER,
    KMTL_CMD_BLIT_GEN_MIPS, KMTL_CMD_COMP_SAMP, KMTL_CMD_COMP_TEX, KMTL_CMD_DRAW,
    KMTL_CMD_DRAW_IDX_IND, KMTL_CMD_END_ENCODER, KMTL_CMD_FRAG_SAMP, KMTL_CMD_PRESENT_DRAWABLE,
    KMTL_CMD_VTX_BUF, KMTL_COMMIT_WAIT_COMPLETED, KMTL_COMP_SLOT_BYTES, KMTL_DEVICE_SLOT_INFO_LEN,
    KMTL_DEV_CFG_LEN, KMTL_DEV_CFG_V1_LEN, KMTL_DEV_INFO_LEN, KMTL_ERR_BUSY, KMTL_ERR_DEV_REMOVED,
    KMTL_ERR_GPU, KMTL_ERR_INVAL, KMTL_ERR_IO, KMTL_ERR_NOENT, KMTL_ERR_NOMEM, KMTL_ERR_NOSPC,
    KMTL_ERR_PERM, KMTL_ERR_UNSUPP, KMTL_FAM_APPLE1, KMTL_FAM_APPLE10, KMTL_FAM_APPLE2,
    KMTL_FAM_APPLE3, KMTL_FAM_APPLE4, KMTL_FAM_APPLE5, KMTL_FAM_APPLE6, KMTL_FAM_APPLE7,
    KMTL_FAM_APPLE8, KMTL_FAM_APPLE9, KMTL_FAM_COMMON1, KMTL_FAM_COMMON2, KMTL_FAM_COMMON3,
    KMTL_FAM_MAC2, KMTL_FAM_METAL3, KMTL_FAM_METAL4, KMTL_FEAT_BFLOAT16,
    KMTL_FEAT_COMPLETION_PAGE, KMTL_FEAT_DISPLAY, KMTL_FEAT_DMA_COHERENT, KMTL_FEAT_GRAPHICS,
    KMTL_FEAT_INPUT, KMTL_FEAT_IOSURFACE, KMTL_FEAT_MULTI_DEVICE, KMTL_FEAT_NATIVE_METALLIB,
    KMTL_FEAT_SIMDGROUP_MATRIX, KMTL_FEAT_UNIFIED_MEMORY, KMTL_FRAME_CHECKPOINT,
    KMTL_FRAME_CHECKPOINT_FD, KMTL_FRAME_GUEST_RPC, KMTL_FRAME_GUEST_RPC_PREFLUSHED,
    KMTL_FRAME_RESTORE, KMTL_FRAME_RESTORE_FD, KMTL_FRAME_VMM_QUIESCE, KMTL_FRAME_VMM_RESET,
    KMTL_LIST_DEVICES_HDR_LEN,
    KMTL_MAGIC, KMTL_MAX_COMP_SLOTS, KMTL_MAX_INFLIGHT_BYTES, KMTL_MAX_IN_PAYLOAD,
    KMTL_MAX_OUT_PAYLOAD, KMTL_OP_ACQUIRE_DRAWABLE, KMTL_OP_CLIENT_CLOSE, KMTL_OP_CLIENT_OPEN,
    KMTL_OP_COMMIT_COMMAND_BUFFER, KMTL_OP_CONFIGURE_SURFACE, KMTL_OP_CREATE_BUFFER,
    KMTL_OP_CREATE_DEPTH_STENCIL, KMTL_OP_CREATE_QUEUE, KMTL_OP_CREATE_RENDER_PIPELINE,
    KMTL_OP_CREATE_SAMPLER, KMTL_OP_CREATE_SURFACE, KMTL_OP_CREATE_TEXTURE,
    KMTL_OP_DESTROY_BUFFER, KMTL_OP_DESTROY_DEPTH_STENCIL, KMTL_OP_DESTROY_QUEUE,
    KMTL_OP_DESTROY_RENDER_PIPELINE, KMTL_OP_DESTROY_SAMPLER, KMTL_OP_DESTROY_SURFACE,
    KMTL_OP_DESTROY_TEXTURE, KMTL_OP_DIFF_BUFFER, KMTL_OP_EXPORT_IOSURFACE,
    KMTL_OP_GET_COMPLETION_PAGE, KMTL_OP_GET_DEVICE_INFO, KMTL_OP_IMPORT_IOSURFACE,
    KMTL_OP_LIST_DEVICES, KMTL_OP_POLL_INPUT, KMTL_OP_PRESENT_DRAWABLE, KMTL_OP_READ_BUFFER,
    KMTL_OP_TEXTURE_GET_BYTES, KMTL_OP_TEXTURE_REPLACE_REGION, KMTL_OP_WAIT_QUEUE,
    KMTL_OP_WRITE_BUFFER, KMTL_PCI_CLASS_CODE, KMTL_PROTO_VERSION, KMTL_REQ_HDR_LEN,
    KMTL_RESOURCE_STORAGE_MODE_MASK, KMTL_RESOURCE_STORAGE_MODE_SHIFT, KMTL_RESP_HDR_LEN,
    KMTL_SHM_OFFSET_NONE, KMTL_SLOT_FLAG_REMOTE, KMTL_SLOT_FLAG_REMOVABLE, KMTL_SLOT_STATE_OFFLINE,
    KMTL_SLOT_STATE_ONLINE, KMTL_SLOT_STATE_REMOVAL_REQUESTED, KMTL_SLOT_STATE_REMOVED,
    KMTL_STORAGE_MODE_PRIVATE, KMTL_VIRTIO_DEVICE_ID, MAX_GPU_BAR_BYTES, MAX_GPU_MIB,
    MIN_GPU_BAR_BYTES, MIN_GPU_MIB,
};
#[allow(unused_imports)]
pub use bar4::{Bar4Aperture, Bar4SliceMapper, ShmBacking, ShmDirtySync};
use bar4::GuestUdmabufContext;
#[allow(unused_imports)]
pub(crate) use launch::IsolatedShaderCacheDir;
#[allow(unused_imports)]
pub use resolve::{
    parse_gpu_backend_spec, parse_manifest_json, resolve_metal_worker_for_spec,
    select_restore_worker_spec, validate_worker_spec, MetalWorkerManifest, WorkerSelection,
    GPU_BACKEND_NAMES, MAX_MANIFEST_BYTES, METAL_WORKER_API_VERSION, WORKER_PROBE_TIMEOUT,
};
#[allow(unused_imports)]
pub use worker::{
    parse_attach_request_json, parse_detach_request_json, AttachRequest, DetachReport,
    DetachRequest, HotplugPolicy, MetalPolicy, SlotSummary, TokenBucket, VramZeroizeEvent,
    VramZeroizer, DEFAULT_HOTPLUG_BURST, DEFAULT_HOTPLUG_RATE_PER_SEC, DEFAULT_MAX_GPU_SLOTS,
    DEFAULT_PREWARM_POOL_CAP, KMTL_MIN_LEASE_FLOOR, KMTL_MIN_LEASE_NS,
};

use guest_dma::run_worker_vram_zeroize_and_reset_bounded;
use launch::WorkerSpawner;
use proto::*;
use slot_loop::{InflightBudgetGuard, PendingCompletion, SlotJob, SlotRuntime};
use worker::*;

pub struct VirtioMetal {
    policy: HotplugPolicy,
    #[allow(dead_code)]
    bar_size: u64,
    worker_override: Option<(&'static str, PathBuf)>,
    backend_policy: Mutex<String>,
    trace_path: Option<PathBuf>,
    slice_mapper: Option<Arc<dyn Bar4SliceMapper>>,
    zeroizer: Mutex<Arc<dyn VramZeroizer>>,
    state: Mutex<HotplugState>,
    state_cv: Condvar,
    inflight_bytes: Arc<AtomicUsize>,
    vpci: Mutex<Option<Weak<VirtioPciDevice>>>,
    display_sink: Mutex<Option<Arc<dyn DisplaySink>>>,
    kms_display: Mutex<Option<String>>,
    seamless_sock: Mutex<Option<String>>,
    gpu_pin_cpus: Mutex<Vec<usize>>,
    guest_mem: Mutex<Option<Arc<GuestMemory>>>,
    guest_udmabuf: Option<Arc<GuestUdmabufContext>>,
    guest_dmabuf_disabled: AtomicBool,
    initial_attach_pending: AtomicBool,
    initial_attach_shutdown: Arc<(Mutex<bool>, Condvar)>,
    initial_attach_mu: Mutex<Option<thread::JoinHandle<()>>>,
    initial_attach_cv: Condvar,
    worker_spawner: WorkerSpawner,
    pub(super) handshake_sockets: Mutex<HashMap<u64, UnixStream>>,
    pub(super) handshake_seq: AtomicU64,
    pub(super) vm_stopping: AtomicBool,
}

impl VirtioMetal {
    pub fn new_dormant(
        bar_size: u64,
        policy: HotplugPolicy,
        slice_mapper: Option<Arc<dyn Bar4SliceMapper>>,
        worker_override: Option<(&'static str, PathBuf)>,
        trace_path: Option<PathBuf>,
    ) -> Result<Arc<Self>, String> {
        let mut effective_policy = policy;
        if !effective_policy.strict_isolation
            && std::env::var("KIDO_ISOLATION").is_ok_and(|v| {
                let trimmed = v.trim();
                trimmed.eq_ignore_ascii_case("strict") || trimmed.eq_ignore_ascii_case("tenant")
            })
        {
            effective_policy.strict_isolation = true;
        }
        if effective_policy.min_lease_floor < KMTL_MIN_LEASE_FLOOR {
            effective_policy.min_lease_floor = KMTL_MIN_LEASE_FLOOR;
        }
        if effective_policy.max_slots == 0 {
            effective_policy.max_slots = u32::MAX;
        }
        let bar4 = Bar4Aperture::new(bar_size)?;
        let dev_config = make_dormant_device_config(bar_size, 0, 0, effective_policy.max_slots);
        let rate_limiter = TokenBucket::new(effective_policy.rate_per_sec, effective_policy.rate_burst);
        Ok(Arc::new(Self {
            policy: effective_policy,
            bar_size,
            worker_override,
            backend_policy: Mutex::new("auto".to_string()),
            trace_path,
            slice_mapper,
            zeroizer: Mutex::new(Arc::new(NoopVramZeroizer)),
            state: Mutex::new(HotplugState {
                dev_config,
                topology_epoch: 0,
                next_generation: 1,
                next_slice_id: 1,
                bar4,
                rate_limiter,
                slots: BTreeMap::new(),
                pending_slot_ids: HashSet::new(),
                pending_slice_ids: HashSet::new(),
                detaching_slots: HashMap::new(),
                removed_slot_teardown_ok: HashMap::new(),
                unconfirmed_guest_dma_extents: HashSet::new(),
                quarantined_bar4: Vec::new(),
                quarantined_bar4_bytes: 0,
                clients: HashMap::new(),
                prewarmed: Vec::new(),
                zeroize_passes: 0,
                zeroized_bytes: 0,
            }),
            state_cv: Condvar::new(),
            inflight_bytes: Arc::new(AtomicUsize::new(0)),
            vpci: Mutex::new(None),
            display_sink: Mutex::new(None),
            kms_display: Mutex::new(None),
            seamless_sock: Mutex::new(None),
            gpu_pin_cpus: Mutex::new(Vec::new()),
            guest_mem: Mutex::new(None),
            guest_udmabuf: GuestUdmabufContext::try_open(),
            guest_dmabuf_disabled: AtomicBool::new(false),
            initial_attach_pending: AtomicBool::new(false),
            initial_attach_shutdown: Arc::new((Mutex::new(false), Condvar::new())),
            initial_attach_mu: Mutex::new(None),
            initial_attach_cv: Condvar::new(),
            worker_spawner: WorkerSpawner::new(),
            handshake_sockets: Mutex::new(HashMap::new()),
            handshake_seq: AtomicU64::new(1),
            vm_stopping: AtomicBool::new(false),
        }))
    }

    #[inline]
    pub fn wait_initial_attach(&self) {
        if !self.initial_attach_pending.load(Ordering::Acquire) {
            return;
        }
        let mut guard = self.initial_attach_mu.lock().unwrap();
        while self.initial_attach_pending.load(Ordering::Acquire) {
            guard = self.initial_attach_cv.wait(guard).unwrap();
        }
    }

    pub fn set_vpci(&self, vpci: &Arc<VirtioPciDevice>) {
        *self.vpci.lock().unwrap() = Some(Arc::downgrade(vpci));
    }

    pub fn set_gpu_backend(&self, spec: String) {
        let trimmed = spec.trim();
        *self.backend_policy.lock().unwrap() = if trimmed.is_empty() {
            "auto".to_string()
        } else {
            trimmed.to_string()
        };
    }

    pub fn gpu_backend(&self) -> String {
        self.backend_policy.lock().unwrap().clone()
    }

    #[allow(dead_code)]
    pub fn set_display_sink(&self, sink: Arc<dyn DisplaySink>) {
        *self.display_sink.lock().unwrap() = Some(sink);
    }

    #[allow(dead_code)]
    pub fn resume_display_after_snapshot(&self) {
        if let Some(sink) = self.display_sink.lock().unwrap().clone() {
            sink.resume_after_snapshot();
        }
    }

    #[allow(dead_code)]
    pub fn set_web_display(&self, srv: Arc<crate::web_display::WebDisplayServer>) {
        self.set_display_sink(Arc::new(WebDisplaySink::new(srv)));
    }

    #[allow(dead_code)]
    pub fn set_kms_display(&self, spec: String) {
        *self.kms_display.lock().unwrap() = Some(spec);
    }

    #[allow(dead_code)]
    pub fn set_seamless_sock(&self, path: String) {
        *self.seamless_sock.lock().unwrap() = Some(path);
    }

    #[allow(dead_code)]
    pub fn set_gpu_pin_cpus(&self, cpus: Vec<usize>) {
        *self.gpu_pin_cpus.lock().unwrap() = cpus;
    }

    #[allow(dead_code)]
    pub fn set_guest_memory(&self, mem: Arc<GuestMemory>) {
        *self.guest_mem.lock().unwrap() = Some(mem);
    }

    #[allow(dead_code)]
    pub fn set_disable_guest_dmabuf(&self, disabled: bool) {
        self.guest_dmabuf_disabled.store(disabled, Ordering::Release);
    }

    pub(super) fn guest_dmabuf_ready(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            if self.guest_dmabuf_disabled.load(Ordering::Acquire) || self.guest_udmabuf.is_none() {
                return false;
            }
            self.guest_mem
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|m| {
                    m.backing_kind() == crate::memory::RamBackingKind::SharedMemfd
                        && m.shared_memfd_raw_fd().is_some()
                })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (&self.guest_udmabuf, &self.guest_dmabuf_disabled);
            false
        }
    }

    pub(super) fn mark_guest_extents_dirty(&self, extents: &[(u64, u64)]) {
        if extents.is_empty() {
            return;
        }
        if let Some(mem) = self.guest_mem.lock().unwrap().as_ref() {
            for &(gpa, len) in extents {
                if let Ok(len_usize) = usize::try_from(len) {
                    mem.mark_dma_dirty_gpa(gpa, len_usize);
                }
            }
        }
    }

    pub(super) fn record_unconfirmed_guest_dma(&self, extents: &[(u64, u64)]) {
        self.mark_guest_extents_dirty(extents);
        if extents.is_empty() {
            return;
        }
        let mut st = self.state.lock().unwrap();
        st.unconfirmed_guest_dma_extents
            .extend(extents.iter().copied());
    }

    pub(super) fn quarantine_bar4(&self, shm: Arc<ShmBacking>) {
        shm.quarantine();
        let mut st = self.state.lock().unwrap();
        if !st.quarantined_bar4.iter().any(|existing| Arc::ptr_eq(existing, &shm)) {
            st.quarantined_bar4_bytes = st.quarantined_bar4_bytes.saturating_add(shm.size());
            st.quarantined_bar4.push(shm);
        }
    }

    #[allow(dead_code)]
    pub fn quarantined_bar4_bytes(&self) -> u64 {
        self.state.lock().unwrap().quarantined_bar4_bytes
    }

    #[allow(dead_code)]
    pub fn set_zeroizer(&self, zeroizer: Arc<dyn VramZeroizer>) {
        *self.zeroizer.lock().unwrap() = zeroizer;
    }

    #[allow(dead_code)]
    pub fn bar_size(&self) -> u64 {
        self.bar_size
    }

    pub fn is_dormant(&self) -> bool {
        self.wait_initial_attach();
        self.state.lock().unwrap().active_device_count() == 0
    }

    #[allow(dead_code)]
    pub fn active_device_count(&self) -> u32 {
        self.wait_initial_attach();
        self.state.lock().unwrap().active_device_count()
    }

    pub fn topology_epoch(&self) -> u64 {
        self.wait_initial_attach();
        self.state.lock().unwrap().topology_epoch
    }

    #[allow(dead_code)]
    pub fn zeroize_pass_count(&self) -> u64 {
        self.state.lock().unwrap().zeroize_passes
    }

    #[allow(dead_code)]
    pub fn total_zeroized_bytes(&self) -> u64 {
        self.state.lock().unwrap().zeroized_bytes
    }

    #[allow(dead_code)]
    pub fn prewarmed_count(&self) -> usize {
        self.state.lock().unwrap().prewarmed.len()
    }

    #[allow(dead_code)]
    pub fn list_slots(&self) -> Vec<SlotSummary> {
        self.wait_initial_attach();
        let st = self.state.lock().unwrap();
        st.slots.values().map(|s| s.summary()).collect()
    }

    pub fn list_slots_json(&self) -> String {
        self.wait_initial_attach();
        let st = self.state.lock().unwrap();
        let mut out = String::from("[");
        for (idx, slot) in st.slots.values().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str(&slot.summary_json());
        }
        out.push(']');
        out
    }

    fn notify_config_change(&self) {
        let vpci = self.vpci.lock().unwrap().as_ref().and_then(Weak::upgrade);
        if let Some(v) = vpci {
            v.notify_config_change();
        }
    }

    pub fn drain_prewarmed_pool(&self) {
        let workers = {
            let mut st = self.state.lock().unwrap();
            std::mem::take(&mut st.prewarmed)
        };
        drop(workers);
    }

    pub fn handle_control_command(self: &Arc<Self>, line: &str) -> Result<String, String> {
        let trimmed = line.trim();
        if trimmed == "GPU_LS" {
            return Ok(self.list_slots_json());
        }
        if let Some(payload) = trimmed.strip_prefix("GPU_ATTACH") {
            if self.policy.strict_isolation && !self.policy.allow_hardened_gpu {
                return Err(
                    "EPERM: GPU_ATTACH is disabled under hardened isolation without explicit operator policy"
                        .to_string(),
                );
            }
            let req = parse_attach_request_json(payload.trim())?;
            validate_worker_spec(&req.spec)?;
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                let summary = self.attach_slot(req)?;
                return Ok(format!(
                    "{{\"slot_id\":{},\"generation\":{},\"state\":{},\"spec\":{},\"name\":{},\"mode\":{},\"metal_api\":{},\"family\":{},\"features\":{},\"gpu_family_mask\":{},\"bar4_offset\":{},\"bar4_size\":{},\"private_vram_bytes\":{},\"topology_epoch\":{}}}",
                    summary.slot_id,
                    summary.generation,
                    json_escape(slot_state_name(summary.state)),
                    json_escape(&summary.spec),
                    json_escape(&summary.name),
                    json_escape(&summary.mode),
                    json_escape(&summary.metal_api),
                    json_escape(&summary.family),
                    summary.features,
                    summary.gpu_family_mask,
                    summary.bar4_offset,
                    summary.bar4_size,
                    summary.private_vram_bytes,
                    self.topology_epoch()
                ));
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            {
                let _ = req;
                return Err("GPU_ATTACH via external worker requires Linux or macOS host".to_string());
            }
        }
        if let Some(payload) = trimmed.strip_prefix("GPU_DETACH") {
            let req = parse_detach_request_json(payload.trim())?;
            let rep = self.detach_slot(req)?;
            return Ok(format!(
                "{{\"slot_id\":{},\"generation\":{},\"forced\":{},\"failed_inflight\":{},\"zeroized_bytes\":{},\"gpu_blit_executed\":{},\"topology_epoch\":{},\"active_devices\":{}}}",
                rep.slot_id,
                rep.generation,
                if rep.forced { "true" } else { "false" },
                rep.failed_inflight,
                rep.zeroized_bytes,
                if rep.gpu_blit_executed { "true" } else { "false" },
                rep.topology_epoch,
                rep.active_devices
            ));
        }
        Err(format!("unknown GPU control command '{trimmed}'"))
    }

    /// Signals any in-progress graceful `detach_slot()` drains, worker teardown/reset
    /// waits, and attach handshakes to stop waiting and escalate immediately during VM shutdown.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn begin_vm_shutdown(&self) {
        self.vm_stopping.store(true, Ordering::Release);
        let handshakes: Vec<UnixStream> = {
            let mut hs = self.handshake_sockets.lock().unwrap();
            hs.drain().map(|(_, s)| s).collect()
        };
        for s in handshakes {
            let _ = s.shutdown(Shutdown::Both);
        }
        let slots: Vec<Arc<SlotRuntime>> = {
            let st = self.state.lock().unwrap();
            self.state_cv.notify_all();
            st.slots
                .values()
                .chain(st.detaching_slots.values())
                .cloned()
                .collect()
        };
        for slot in slots {
            {
                let (lock, cv) = &slot.worker_done;
                let _guard = lock.lock().unwrap();
                cv.notify_all();
            }
            {
                let (lock, cv) = &slot.applied_reset_gen;
                let _guard = lock.lock().unwrap();
                cv.notify_all();
            }
            {
                let (lock, cv) = &slot.teardown_done;
                let _guard = lock.lock().unwrap();
                cv.notify_all();
            }
        }
    }

    pub fn shutdown(&self) {
        self.begin_vm_shutdown();
        self.wait_initial_attach();
        self.drain_prewarmed_pool();
        let slots: Vec<Arc<SlotRuntime>> = {
            let mut st = self.state.lock().unwrap();
            let list: Vec<Arc<SlotRuntime>> = st.slots.values().cloned().collect();
            st.slots.clear();
            st.clients.clear();
            st.rebuild_dev_config(self.policy.max_slots);
            list
        };
        let vpci_opt = self.vpci.lock().unwrap().as_ref().and_then(Weak::upgrade);
        let strict_total_deadline = if self.policy.strict_isolation {
            let budget = self
                .policy
                .shutdown_zeroize_timeout
                .max(Duration::from_millis(50));
            Some(Instant::now() + budget)
        } else {
            None
        };
        for slot in slots {
            slot.state.store(KMTL_SLOT_STATE_REMOVED, Ordering::Release);
            slot.mark_comp_pages_removed();
            slot.shutdown_flag.store(true, Ordering::Release);
            let _ = slot.fail_all_pending(vpci_opt.as_deref(), KMTL_ERR_DEV_REMOVED);
            drop(slot.tx.lock().unwrap().take());

            let mut tracked: Vec<(u32, u64, u64)> = Vec::new();
            let mut strict_gpu_blit = false;
            let mut strict_blit_bytes = 0u64;
            let mut clean_reset = false;
            if let Some(deadline) = strict_total_deadline {
                let rem_total = deadline.saturating_duration_since(Instant::now());
                let join_wait = (rem_total / 2).min(Duration::from_millis(500));
                let worker_exited = if rem_total.is_zero() {
                    *slot.worker_done.0.lock().unwrap()
                } else {
                    let (lock, cv) = &slot.worker_done;
                    let mut done = lock.lock().unwrap();
                    let join_deadline = Instant::now() + join_wait;
                    while !*done {
                        let rem = join_deadline.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            break;
                        }
                        let (guard, res) = cv.wait_timeout(done, rem).unwrap();
                        done = guard;
                        if res.timed_out() {
                            break;
                        }
                    }
                    *done
                };

                if worker_exited {
                    if let Some(h) = slot.worker.lock().unwrap().take() {
                        let _ = h.join();
                    }
                    // Drain tracked_buffers strictly after slot_worker_loop has exited so any
                    // in-flight CREATE_BUFFER completed during drain is included in zeroization.
                    {
                        let mut map = slot.tracked_buffers.lock().unwrap();
                        tracked.extend(map.drain().map(|((cid, h), sz)| (cid, h, sz)));
                    }
                    let mut live_sock = slot.returned_sock.lock().unwrap().take();
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if let Some(sock) = live_sock.as_mut() {
                        if !rem.is_zero() {
                            let (blit_ok, blit_b, rst_ok) =
                                run_worker_vram_zeroize_and_reset_bounded(sock, &tracked, rem);
                            strict_gpu_blit = blit_ok;
                            strict_blit_bytes = blit_b;
                            clean_reset = rst_ok;
                        }
                    }
                    drop(live_sock);
                }
            }

            if let Some(s) = slot.sock_shutdown.lock().unwrap().take() {
                let _ = s.shutdown(Shutdown::Both);
            }
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                let grace_deadline = Instant::now() + Duration::from_millis(200);
                let mut exited = false;
                while Instant::now() < grace_deadline {
                    let mut cg = slot.child.lock().unwrap();
                    match cg.as_mut().map(|c| c.try_wait()) {
                        Some(Ok(Some(_))) => {
                            *cg = None;
                            slot.child_reaped.store(true, Ordering::Release);
                            exited = true;
                            break;
                        }
                        Some(Ok(None)) => {
                            drop(cg);
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        _ => {
                            exited = cg.is_none();
                            break;
                        }
                    }
                }
                if !exited {
                    let _ = slot.kill_and_reap_child();
                }
            }
            if let Some(h) = slot.worker.lock().unwrap().take() {
                let _ = h.join();
            }
            {
                let mut map = slot.tracked_buffers.lock().unwrap();
                tracked.extend(map.drain().map(|((cid, h), sz)| (cid, h, sz)));
            }
            drop(slot.returned_sock.lock().unwrap().take());
            let unmap_ok = if let Some(ref mapper) = self.slice_mapper {
                match mapper.unmap_slice(slot.slice_id) {
                    Ok(()) => true,
                    Err(e) => {
                        eprintln!(
                            "kido-vmm: virtio-metal shutdown failed to unmap BAR4 slice {}: {e}",
                            slot.slice_id
                        );
                        false
                    }
                }
            } else {
                true
            };
            let bar4_quarantined = !clean_reset
                && slot.had_child
                && (slot.shm.has_shared_fd() || slot.has_display_channel);
            if bar4_quarantined {
                self.quarantine_bar4(Arc::clone(&slot.shm));
            } else if unmap_ok {
                slot.shm.teardown_zero_and_protect();
            }
            drop(slot.shader_cache.lock().unwrap().take());

            if self.policy.strict_isolation {
                let mut total_zeroized = if unmap_ok && !bar4_quarantined {
                    strict_blit_bytes.max(slot.bar4_size)
                } else {
                    strict_blit_bytes
                };
                if strict_gpu_blit {
                    for &(_, _, sz) in &tracked {
                        total_zeroized = total_zeroized.max(sz);
                    }
                }
                {
                    let mut st = self.state.lock().unwrap();
                    st.zeroize_passes = st.zeroize_passes.saturating_add(1);
                    st.zeroized_bytes = st.zeroized_bytes.saturating_add(total_zeroized);
                    if unmap_ok && !bar4_quarantined {
                        st.bar4.free(slot.bar4_offset, slot.bar4_size);
                    }
                }
                let z_event = VramZeroizeEvent {
                    slot_id: slot.slot_id,
                    generation: slot.generation,
                    buffer_count: tracked.len(),
                    zeroized_bytes: total_zeroized,
                    shm_bytes: slot.bar4_size,
                    gpu_blit_executed: strict_gpu_blit,
                };
                let zeroizer = Arc::clone(&self.zeroizer.lock().unwrap());
                zeroizer.on_zeroize(&z_event);
            } else if unmap_ok && !bar4_quarantined {
                let mut st = self.state.lock().unwrap();
                st.bar4.free(slot.bar4_offset, slot.bar4_size);
            }
        }
        {
            let (ref mu, ref cv) = *self.initial_attach_shutdown;
            *mu.lock().unwrap() = true;
            cv.notify_all();
        }
        let attach_handle = self.initial_attach_mu.lock().unwrap().take();
        if let Some(h) = attach_handle {
            if h.thread().id() != thread::current().id() {
                let _ = h.join();
            }
        }
        self.worker_spawner.shutdown();
    }
}

impl Drop for VirtioMetal {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub struct VirtioMetalAdapter(pub Arc<VirtioMetal>);

impl VirtioDevice for VirtioMetalAdapter {
    fn pci_device_id(&self) -> u16 {
        PCI_DEVICE_VIRTIO_METAL
    }

    fn pci_subsystem_id(&self) -> u16 {
        KMTL_VIRTIO_DEVICE_ID
    }

    fn pci_class_code(&self) -> u32 {
        KMTL_PCI_CLASS_CODE
    }

    fn features(&self) -> u64 {
        self.0.wait_initial_attach();
        VIRTIO_F_VERSION_1 | VIRTIO_RING_F_INDIRECT_DESC
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &[QUEUE_MAX_SIZE, QUEUE_MAX_SIZE]
    }

    fn is_dormant(&self) -> bool {
        self.0.is_dormant()
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        self.0.wait_initial_attach();
        let st = self.0.state.lock().unwrap();
        for (i, b) in data.iter_mut().enumerate() {
            let idx = offset as usize + i;
            *b = st.dev_config.get(idx).copied().unwrap_or(0);
        }
    }

    fn process_queue(
        &self,
        queue_index: u16,
        queue: &mut VirtQueue,
        mem: &GuestMemory,
    ) -> QueueOutcome {
        self.0.wait_initial_attach();
        let budget = queue.size() as usize;
        if queue_index != 0 {
            let mut raise_irq = false;
            for _ in 0..budget {
                let Ok(Some(chain)) = queue.pop_avail(mem) else {
                    break;
                };
                if queue.push_used(mem, chain.head_index, 0) {
                    raise_irq = true;
                }
            }
            return QueueOutcome {
                raise_irq,
                needs_reset: false,
                more_pending: false,
            };
        }
        let expected_gen = self
            .0
            .vpci
            .lock()
            .unwrap()
            .as_ref()
            .and_then(Weak::upgrade)
            .map_or(0, |v| v.reset_generation());
        let mut raise_irq = false;

        for _ in 0..budget {
            let chain = match queue.pop_avail(mem) {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(QueueError::NotReady) => break,
                Err(e) => {
                    eprintln!("kido-vmm: virtio-metal queue pop error: {e:?}");
                    return QueueOutcome {
                        raise_irq,
                        needs_reset: true,
                        more_pending: false,
                    };
                }
            };

            let mut total_read: usize = 0;
            let mut total_write: usize = 0;
            let mut read_segs = Vec::new();
            let mut out_segs = Vec::new();
            let mut bad_chain = false;

            for d in &chain.descriptors {
                if d.is_write() {
                    out_segs.push((d.addr, d.len));
                    total_write = total_write.saturating_add(d.len as usize);
                } else {
                    if !out_segs.is_empty() {
                        bad_chain = true;
                        break;
                    }
                    total_read = total_read.saturating_add(d.len as usize);
                    if total_read > KMTL_REQ_HDR_LEN + KMTL_MAX_IN_PAYLOAD {
                        bad_chain = true;
                        break;
                    }
                    read_segs.push((d.addr, d.len));
                }
            }

            if bad_chain || total_read < KMTL_REQ_HDR_LEN || total_write < KMTL_RESP_HDR_LEN {
                let err_resp = make_error_resp(KMTL_ERR_INVAL);
                let written = scatter_write(mem, &out_segs, &err_resp);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
                continue;
            }

            let payload_len = total_read - KMTL_REQ_HDR_LEN;
            let reserved = payload_len
                .saturating_add(
                    out_segs
                        .len()
                        .saturating_mul(std::mem::size_of::<(u64, u32)>() * 2),
                )
                .saturating_add(KMTL_REQ_HDR_LEN + 256);
            let mut budget_ok = false;
            loop {
                let cur = self.0.inflight_bytes.load(Ordering::Acquire);
                if cur.saturating_add(reserved) > KMTL_MAX_INFLIGHT_BYTES {
                    break;
                }
                if self
                    .0
                    .inflight_bytes
                    .compare_exchange_weak(
                        cur,
                        cur + reserved,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    budget_ok = true;
                    break;
                }
            }
            if !budget_ok {
                let err_resp = make_error_resp(KMTL_ERR_NOMEM);
                let written = scatter_write(mem, &out_segs, &err_resp);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
                continue;
            }
            let budget_guard = InflightBudgetGuard {
                counter: Arc::clone(&self.0.inflight_bytes),
                bytes: reserved,
            };

            let mut req_hdr = [0u8; KMTL_REQ_HDR_LEN];
            let mut in_payload = vec![0u8; payload_len];
            let mut off = 0usize;
            let mut read_ok = true;
            for (gpa, len) in read_segs {
                let mut seg_off = 0usize;
                let seg_len = len as usize;
                while seg_off < seg_len {
                    if off < KMTL_REQ_HDR_LEN {
                        let take = (KMTL_REQ_HDR_LEN - off).min(seg_len - seg_off);
                        if mem
                            .read_slice(gpa + seg_off as u64, &mut req_hdr[off..off + take])
                            .is_err()
                        {
                            read_ok = false;
                            break;
                        }
                        off += take;
                        seg_off += take;
                    } else {
                        let p_off = off - KMTL_REQ_HDR_LEN;
                        let take = (payload_len - p_off).min(seg_len - seg_off);
                        if mem
                            .read_slice(gpa + seg_off as u64, &mut in_payload[p_off..p_off + take])
                            .is_err()
                        {
                            read_ok = false;
                            break;
                        }
                        off += take;
                        seg_off += take;
                    }
                }
                if !read_ok {
                    break;
                }
            }
            if !read_ok {
                let err_resp = make_error_resp(KMTL_ERR_INVAL);
                let written = scatter_write(mem, &out_segs, &err_resp);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
                continue;
            }

            let magic = read_u32_le(&req_hdr, 0);
            let version = read_u32_le(&req_hdr, 4);
            let opcode = read_u32_le(&req_hdr, 8);
            let client_id = read_u32_le(&req_hdr, 12);
            if magic != KMTL_MAGIC || version != KMTL_PROTO_VERSION {
                let err_resp = make_error_resp(KMTL_ERR_INVAL);
                let written = scatter_write(mem, &out_segs, &err_resp);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
                continue;
            }
            if opcode >= 0xFFFF_0000 {
                let err_resp = make_error_resp(KMTL_ERR_UNSUPP);
                let written = scatter_write(mem, &out_segs, &err_resp);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
                continue;
            }

            let out_cap = (total_write - KMTL_RESP_HDR_LEN).min(KMTL_MAX_OUT_PAYLOAD) as u32;

            // Inline control-plane opcodes (never head-of-line blocked behind GPU workers).
            if opcode == KMTL_OP_LIST_DEVICES {
                if (out_cap as usize) < KMTL_LIST_DEVICES_HDR_LEN {
                    let err_resp = make_error_resp(KMTL_ERR_INVAL);
                    let written = scatter_write(mem, &out_segs, &err_resp);
                    if queue.push_used(mem, chain.head_index, written) {
                        raise_irq = true;
                    }
                    continue;
                }
                let start_idx = read_u64_le(&req_hdr, 24) as usize;
                let max_entries =
                    ((out_cap as usize) - KMTL_LIST_DEVICES_HDR_LEN) / KMTL_DEVICE_SLOT_INFO_LEN;
                let (epoch, active_count, payload) = {
                    let st = self.0.state.lock().unwrap();
                    let visible: Vec<&Arc<SlotRuntime>> = st
                        .slots
                        .values()
                        .filter(|s| {
                            let state = s.state.load(Ordering::Acquire);
                            state == KMTL_SLOT_STATE_ONLINE
                                || state == KMTL_SLOT_STATE_REMOVAL_REQUESTED
                        })
                        .collect();
                    let total = visible.len() as u32;
                    let slice = if start_idx < visible.len() {
                        let end = (start_idx + max_entries).min(visible.len());
                        &visible[start_idx..end]
                    } else {
                        &[]
                    };
                    let mut buf = Vec::with_capacity(
                        KMTL_LIST_DEVICES_HDR_LEN + slice.len() * KMTL_DEVICE_SLOT_INFO_LEN,
                    );
                    buf.extend_from_slice(&st.topology_epoch.to_le_bytes());
                    buf.extend_from_slice(&(slice.len() as u32).to_le_bytes());
                    buf.extend_from_slice(&total.to_le_bytes());
                    for s in slice {
                        s.encode_slot_info(&mut buf);
                    }
                    (st.topology_epoch, total, buf)
                };
                let mut resp = [0u8; KMTL_RESP_HDR_LEN];
                resp[4..8].copy_from_slice(&(payload.len() as u32).to_le_bytes());
                resp[16..24].copy_from_slice(&epoch.to_le_bytes());
                resp[24..32].copy_from_slice(&(active_count as u64).to_le_bytes());
                let mut combined = Vec::with_capacity(KMTL_RESP_HDR_LEN + payload.len());
                combined.extend_from_slice(&resp);
                combined.extend_from_slice(&payload);
                let written = scatter_write(mem, &out_segs, &combined);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
                continue;
            }

            if opcode == KMTL_OP_GET_DEVICE_INFO {
                let info_res: Result<[u8; KMTL_DEV_INFO_LEN], i32> = {
                    let st = self.0.state.lock().unwrap();
                    let target_slot = if client_id != 0 {
                        match st.clients.get(&client_id) {
                            Some(b) if b.removed => Err(KMTL_ERR_DEV_REMOVED),
                            Some(b) => Ok(b.slot_id),
                            None => Ok(read_u64_le(&req_hdr, 24) as u32),
                        }
                    } else {
                        Ok(read_u64_le(&req_hdr, 24) as u32)
                    };
                    match target_slot {
                        Ok(sid) => match st.slots.get(&sid) {
                            Some(slot)
                                if matches!(
                                    slot.state.load(Ordering::Acquire),
                                    KMTL_SLOT_STATE_ONLINE | KMTL_SLOT_STATE_REMOVAL_REQUESTED
                                ) =>
                            {
                                Ok(slot.dev_info)
                            }
                            _ => Err(KMTL_ERR_NOENT),
                        },
                        Err(code) => Err(code),
                    }
                };
                let combined = match info_res {
                    Ok(info) if (out_cap as usize) >= KMTL_DEV_INFO_LEN => {
                        let mut resp = [0u8; KMTL_RESP_HDR_LEN];
                        resp[4..8].copy_from_slice(&(KMTL_DEV_INFO_LEN as u32).to_le_bytes());
                        let mut v = Vec::with_capacity(KMTL_RESP_HDR_LEN + KMTL_DEV_INFO_LEN);
                        v.extend_from_slice(&resp);
                        v.extend_from_slice(&info);
                        v
                    }
                    Ok(_) => make_error_resp(KMTL_ERR_INVAL).to_vec(),
                    Err(code) => make_error_resp(code).to_vec(),
                };
                let written = scatter_write(mem, &out_segs, &combined);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
                continue;
            }

            if opcode == KMTL_OP_POLL_INPUT {
                let disp_sink = self.0.display_sink.lock().unwrap().clone();
                let sink_has_input = disp_sink
                    .as_ref()
                    .is_some_and(|s| s.capabilities().supports_input);
                let auth_res: Result<(), i32> = {
                    let st = self.0.state.lock().unwrap();
                    match st.clients.get(&client_id) {
                        None => Err(KMTL_ERR_PERM),
                        Some(b) if b.removed => Err(KMTL_ERR_DEV_REMOVED),
                        Some(b) => match st.slots.get(&b.slot_id) {
                            Some(slot)
                                if (slot.effective_features & KMTL_FEAT_INPUT as u64) != 0
                                    && sink_has_input =>
                            {
                                Ok(())
                            }
                            _ => Err(KMTL_ERR_UNSUPP),
                        },
                    }
                };
                let combined = match (auth_res, disp_sink) {
                    (Ok(()), Some(sink)) => {
                        let req_max = read_u64_le(&req_hdr, 24)
                            .min(u64::from(crate::web_display::KMTL_MAX_INPUT_BATCH))
                            as u32;
                        match sink.poll_input_wire(req_max, out_cap as usize) {
                            Some((count, pending, payload)) => {
                                let mut resp = [0u8; KMTL_RESP_HDR_LEN];
                                resp[4..8]
                                    .copy_from_slice(&(payload.len() as u32).to_le_bytes());
                                resp[16..24].copy_from_slice(&u64::from(count).to_le_bytes());
                                resp[24..32].copy_from_slice(&u64::from(pending).to_le_bytes());
                                let mut v =
                                    Vec::with_capacity(KMTL_RESP_HDR_LEN + payload.len());
                                v.extend_from_slice(&resp);
                                v.extend_from_slice(&payload);
                                v
                            }
                            None => make_error_resp(KMTL_ERR_INVAL).to_vec(),
                        }
                    }
                    (Err(code), _) => make_error_resp(code).to_vec(),
                    (Ok(()), None) => make_error_resp(KMTL_ERR_UNSUPP).to_vec(),
                };
                let written = scatter_write(mem, &out_segs, &combined);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
                continue;
            }

            // Route CLIENT_OPEN and client-scoped RPCs to the target slot's independent worker.
            let target_slot: Result<Option<Arc<SlotRuntime>>, i32> = if opcode == KMTL_OP_CLIENT_OPEN {
                if client_id == 0 {
                    Err(KMTL_ERR_INVAL)
                } else {
                    let slot_id = read_u64_le(&req_hdr, 24) as u32;
                    let expected_slot_gen = read_u64_le(&req_hdr, 32) as u32;
                    let st = self.0.state.lock().unwrap();
                    match st.slots.get(&slot_id) {
                        Some(slot) => {
                            let sstate = slot.state.load(Ordering::Acquire);
                            if (sstate != KMTL_SLOT_STATE_ONLINE
                                && sstate != KMTL_SLOT_STATE_REMOVAL_REQUESTED)
                                || (expected_slot_gen != 0 && slot.generation != expected_slot_gen)
                            {
                                Err(KMTL_ERR_DEV_REMOVED)
                            } else {
                                Ok(Some(Arc::clone(slot)))
                            }
                        }
                        None => Err(KMTL_ERR_DEV_REMOVED),
                    }
                }
            } else {
                let mut wait_detaching: Option<(Arc<SlotRuntime>, u32)> = None;
                let immediate_res: Result<Option<Arc<SlotRuntime>>, i32> = {
                    let mut st = self.0.state.lock().unwrap();
                    match st.clients.get(&client_id) {
                        Some(b) if b.removed => {
                            if opcode == KMTL_OP_CLIENT_CLOSE {
                                let key = (b.slot_id, b.generation);
                                if let Some(ds) = st.detaching_slots.get(&key).cloned() {
                                    wait_detaching = Some((ds, client_id));
                                    Err(KMTL_ERR_DEV_REMOVED)
                                } else if st
                                    .removed_slot_teardown_ok
                                    .get(&key)
                                    .copied()
                                    .unwrap_or(false)
                                {
                                    st.clients.remove(&client_id);
                                    Ok(None)
                                } else {
                                    Err(KMTL_ERR_DEV_REMOVED)
                                }
                            } else {
                                Err(KMTL_ERR_DEV_REMOVED)
                            }
                        }
                        Some(b) => {
                            let sid = b.slot_id;
                            let sgen = b.generation;
                            match st.slots.get(&sid) {
                                Some(slot)
                                    if slot.generation == sgen
                                        && slot.state.load(Ordering::Acquire)
                                            != KMTL_SLOT_STATE_REMOVED =>
                                {
                                    Ok(Some(Arc::clone(slot)))
                                }
                                _ => {
                                    if opcode == KMTL_OP_CLIENT_CLOSE {
                                        let key = (sid, sgen);
                                        if let Some(ds) = st.detaching_slots.get(&key).cloned() {
                                            wait_detaching = Some((ds, client_id));
                                            Err(KMTL_ERR_DEV_REMOVED)
                                        } else if st
                                            .removed_slot_teardown_ok
                                            .get(&key)
                                            .copied()
                                            .unwrap_or(false)
                                        {
                                            st.clients.remove(&client_id);
                                            Ok(None)
                                        } else {
                                            Err(KMTL_ERR_DEV_REMOVED)
                                        }
                                    } else {
                                        Err(KMTL_ERR_DEV_REMOVED)
                                    }
                                }
                            }
                        }
                        None => {
                            if opcode == KMTL_OP_CLIENT_CLOSE {
                                Ok(None)
                            } else {
                                Err(KMTL_ERR_INVAL)
                            }
                        }
                    }
                };
                if let Some((ds, cid)) = wait_detaching {
                    // Wait for the detaching slot worker to finish draining GPU fences / exiting
                    // before replying KMTL_OK to CLIENT_CLOSE so the guest never unpins live DMA pages.
                    let timeout = self
                        .0
                        .policy
                        .effective_drain_timeout()
                        .unwrap_or(Duration::from_secs(5))
                        .min(Duration::from_secs(5));
                    let deadline = Instant::now() + timeout;
                    let (lock, cv) = &ds.teardown_done;
                    let mut guard = lock.lock().unwrap();
                    let confirmed = loop {
                        if let Some(ok) = *guard {
                            break ok;
                        }
                        let rem = deadline.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            break false;
                        }
                        let (g, tr) = cv.wait_timeout(guard, rem).unwrap();
                        guard = g;
                        if tr.timed_out() && guard.is_none() {
                            break false;
                        }
                    };
                    if confirmed {
                        let mut st = self.0.state.lock().unwrap();
                        let matches_slot = st.clients.get(&cid).is_some_and(|b| {
                            b.slot_id == ds.slot_id && b.generation == ds.generation
                        });
                        if matches_slot {
                            st.clients.remove(&cid);
                        }
                        Ok(None)
                    } else {
                        Err(KMTL_ERR_DEV_REMOVED)
                    }
                } else {
                    immediate_res
                }
            };

            let slot = match target_slot {
                Ok(Some(s)) => s,
                Ok(None) => {
                    // Tombstoned or already-closed client closed cleanly.
                    let ok_resp = [0u8; KMTL_RESP_HDR_LEN];
                    let written = scatter_write(mem, &out_segs, &ok_resp);
                    if queue.push_used(mem, chain.head_index, written) {
                        raise_irq = true;
                    }
                    continue;
                }
                Err(code) => {
                    let err_resp = make_error_resp(code);
                    let written = scatter_write(mem, &out_segs, &err_resp);
                    if queue.push_used(mem, chain.head_index, written) {
                        raise_irq = true;
                    }
                    continue;
                }
            };

            // Enforce genuine VirtIO ring invariant: a compliant guest cannot have more
            // than QUEUE_MAX_SIZE uncompleted chains in flight on a 1024-entry ring.
            let mut slot_ok = false;
            loop {
                let cur = slot.inflight_rpcs.load(Ordering::Acquire);
                if cur >= QUEUE_MAX_SIZE as usize {
                    break;
                }
                if slot
                    .inflight_rpcs
                    .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    slot_ok = true;
                    break;
                }
            }
            if !slot_ok {
                let err_resp = make_error_resp(KMTL_ERR_NOMEM);
                let written = scatter_write(mem, &out_segs, &err_resp);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
                continue;
            }

            let pending = Arc::new(PendingCompletion {
                head_index: chain.head_index,
                expected_gen,
                out_segs: out_segs.clone(),
                completed: AtomicBool::new(false),
            });
            slot.add_pending(Arc::clone(&pending));

            let send_status = match slot.tx.lock().unwrap().as_ref() {
                Some(tx) => match tx.send(SlotJob::Rpc {
                    pending: Arc::clone(&pending),
                    req_hdr,
                    in_payload,
                    out_cap,
                    _budget: budget_guard,
                }) {
                    Ok(()) => Ok(()),
                    Err(_) => Err(KMTL_ERR_DEV_REMOVED),
                },
                None => Err(KMTL_ERR_DEV_REMOVED),
            };
            if let Err(err_code) = send_status {
                slot.inflight_rpcs.fetch_sub(1, Ordering::AcqRel);
                if !pending.completed.swap(true, Ordering::AcqRel) {
                    let err_resp = make_error_resp(err_code);
                    let written = scatter_write(mem, &out_segs, &err_resp);
                    if queue.push_used(mem, chain.head_index, written) {
                        raise_irq = true;
                    }
                }
            }
        }

        QueueOutcome {
            raise_irq,
            needs_reset: false,
            more_pending: false,
        }
    }

    fn reset(&self) {
        self.0.wait_initial_attach();
        let (slots, detaching, prior_unconfirmed) = {
            let mut st = self.0.state.lock().unwrap();
            st.clients.clear();
            let active: Vec<Arc<SlotRuntime>> = st.slots.values().cloned().collect();
            let det: Vec<Arc<SlotRuntime>> = st.detaching_slots.values().cloned().collect();
            let prior = !st.unconfirmed_guest_dma_extents.is_empty()
                || !st.quarantined_bar4.is_empty();
            (active, det, prior)
        };
        let reset_timeout = self
            .0
            .policy
            .effective_drain_timeout()
            .unwrap_or(Duration::from_secs(5));
        let mut all_dma_confirmed = !prior_unconfirmed;
        for slot in slots {
            if !guest_dma::wait_slot_reset_or_reap(&self.0, &slot, reset_timeout) {
                all_dma_confirmed = false;
            }
        }
        for slot in detaching {
            if guest_dma::wait_detaching_slot_teardown(&self.0, &slot, reset_timeout)
                .unconfirmed_guest_dma
            {
                all_dma_confirmed = false;
            }
        }
        if !all_dma_confirmed {
            eprintln!(
                "kido-vmm: virtio-metal reset could not confirm guest-DMA quiescence; \
                 marking device NEEDS_RESET"
            );
            let vpci_opt = self.0.vpci.lock().unwrap().as_ref().and_then(Weak::upgrade);
            if let Some(vpci) = vpci_opt {
                vpci.mark_device_needs_reset();
            }
        }
    }
}
