use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};
use std::thread;
use std::time::{Duration, Instant};

use super::bar4::*;
use super::guest_dma::finalize_slot_detach_teardown;
use super::launch::IsolatedShaderCacheDir;
use super::proto::*;
use super::resolve::{resolve_metal_worker_for_spec, validate_worker_spec, JsonParser};
use super::slot_loop::{SlotBuildParams, SlotRuntime};
use super::VirtioMetal;

pub const KMTL_MIN_LEASE_FLOOR: Duration = Duration::from_millis(5);
#[allow(dead_code)]
pub const KMTL_MIN_LEASE_NS: u64 = 5_000_000;
pub(super) const DEF_GPU_DRAIN_SECS: u64 = 30;
pub const DEFAULT_MAX_GPU_SLOTS: u32 = u32::MAX;
pub const DEFAULT_HOTPLUG_RATE_PER_SEC: f64 = 0.0;
pub const DEFAULT_HOTPLUG_BURST: f64 = 0.0;
pub const DEFAULT_PREWARM_POOL_CAP: usize = usize::MAX;
pub(super) const DEF_SHUTDOWN_ZEROIZE_SECS: u64 = 2;
pub const DEFAULT_MAX_QUARANTINED_BAR4_BYTES: u64 = 1u64 << 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VramZeroizeEvent {
    pub slot_id: u32,
    pub generation: u32,
    pub buffer_count: usize,
    pub zeroized_bytes: u64,
    pub shm_bytes: u64,
    pub gpu_blit_executed: bool,
}

pub trait VramZeroizer: Send + Sync {
    fn on_zeroize(&self, event: &VramZeroizeEvent);
}

pub(super) struct NoopVramZeroizer;
impl VramZeroizer for NoopVramZeroizer {
    fn on_zeroize(&self, _event: &VramZeroizeEvent) {}
}

#[derive(Debug, Clone)]
pub struct HotplugPolicy {
    pub max_slots: u32,
    pub min_lease_floor: Duration,
    pub rate_per_sec: f64,
    pub rate_burst: f64,
    pub prewarm_pool_cap: usize,
    pub gpu_drain_timeout: Option<Duration>,
    /// When true, isolates external GPU worker shader/temp caches into private `0700`
    /// directories, disables prewarm reuse, and unconditionally executes bounded
    /// GPU VRAM blit zeroization + worker reset during VM-exit `shutdown()`.
    pub strict_isolation: bool,
    /// When false (default), GPU attach and snapshot restore are rejected under hardened
    /// (`tenant`/`strict`) isolation unless explicitly enabled by operator policy.
    pub allow_hardened_gpu: bool,
    /// Optional parent directory for private per-VM shader cache directories.
    pub shader_cache_root: Option<PathBuf>,
    /// Total monotonic wall-clock bound for VM-exit VRAM zeroization in `shutdown()`.
    pub shutdown_zeroize_timeout: Duration,
    /// Cap on total BAR4 bytes retained in DMA quarantine before refusing new attaches/imports.
    pub max_quarantined_bar4_bytes: u64,
}

#[allow(dead_code)]
pub type MetalPolicy = HotplugPolicy;

impl HotplugPolicy {
    pub fn effective_drain_timeout(&self) -> Option<Duration> {
        self.gpu_drain_timeout.filter(|d| !d.is_zero())
    }
}

impl Default for HotplugPolicy {
    fn default() -> Self {
        Self {
            max_slots: DEFAULT_MAX_GPU_SLOTS,
            min_lease_floor: KMTL_MIN_LEASE_FLOOR,
            rate_per_sec: DEFAULT_HOTPLUG_RATE_PER_SEC,
            rate_burst: DEFAULT_HOTPLUG_BURST,
            prewarm_pool_cap: DEFAULT_PREWARM_POOL_CAP,
            gpu_drain_timeout: Some(Duration::from_secs(DEF_GPU_DRAIN_SECS)),
            strict_isolation: false,
            allow_hardened_gpu: false,
            shader_cache_root: None,
            shutdown_zeroize_timeout: Duration::from_secs(DEF_SHUTDOWN_ZEROIZE_SECS),
            max_quarantined_bar4_bytes: DEFAULT_MAX_QUARANTINED_BAR4_BYTES,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TokenBucket {
    rate_per_sec: f64,
    burst: f64,
    tokens: f64,
    last: Option<Instant>,
}

impl TokenBucket {
    pub fn new(rate_per_sec: f64, burst: f64) -> Self {
        if !rate_per_sec.is_finite() || rate_per_sec <= 0.0 || !burst.is_finite() {
            return Self {
                rate_per_sec: 0.0,
                burst: 0.0,
                tokens: f64::INFINITY,
                last: None,
            };
        }
        let cap = burst.max(1.0);
        Self {
            rate_per_sec,
            burst: cap,
            tokens: cap,
            last: None,
        }
    }

    pub fn try_take(&mut self, now: Instant) -> bool {
        if self.rate_per_sec <= 0.0 || !self.rate_per_sec.is_finite() {
            return true;
        }
        if let Some(prev) = self.last {
            if now > prev {
                let dt = now.duration_since(prev).as_secs_f64();
                self.tokens = (self.tokens + dt * self.rate_per_sec).min(self.burst);
            }
        }
        self.last = Some(now);
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }
}

#[derive(Debug, Clone)]
pub struct AttachRequest {
    pub spec: String,
    pub slot_id: Option<u32>,
    pub memory_bytes: u64,
    pub lease_min: Duration,
    pub timeout: Duration,
    pub private_vram_bytes: Option<u64>,
    pub flags: u32,
    pub profile: GpuProfile,
}

impl Default for AttachRequest {
    fn default() -> Self {
        Self {
            spec: "auto".to_string(),
            slot_id: None,
            memory_bytes: (DEFAULT_LINUX_GPU_MIB as u64) << 20,
            lease_min: KMTL_MIN_LEASE_FLOOR,
            timeout: Duration::from_secs(10),
            private_vram_bytes: None,
            flags: KMTL_SLOT_FLAG_REMOVABLE,
            profile: GpuProfile::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DetachRequest {
    pub slot_id: Option<u32>,
    pub target: Option<String>,
    pub timeout: Duration,
    pub force: bool,
}

impl Default for DetachRequest {
    fn default() -> Self {
        Self {
            slot_id: None,
            target: None,
            timeout: Duration::from_secs(30),
            force: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotSummary {
    pub slot_id: u32,
    pub generation: u32,
    pub state: u32,
    pub flags: u32,
    pub spec: String,
    pub name: String,
    pub mode: String,
    pub metal_api: String,
    pub family: String,
    pub features: u64,
    pub gpu_family_mask: u64,
    pub registry_id: u64,
    pub bar4_offset: u64,
    pub bar4_size: u64,
    pub private_vram_bytes: u64,
    pub lease_min_ns: u64,
    pub active_clients: usize,
    pub inflight_rpcs: usize,
    pub dma_coherent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetachReport {
    pub slot_id: u32,
    pub generation: u32,
    pub forced: bool,
    pub failed_inflight: usize,
    pub zeroized_bytes: u64,
    pub gpu_blit_executed: bool,
    pub topology_epoch: u64,
    pub active_devices: u32,
}

pub(super) fn slot_state_name(state: u32) -> &'static str {
    match state {
        KMTL_SLOT_STATE_OFFLINE => "offline",
        KMTL_SLOT_STATE_ONLINE => "online",
        KMTL_SLOT_STATE_REMOVAL_REQUESTED => "removal_requested",
        KMTL_SLOT_STATE_REMOVED => "removed",
        _ => "unknown",
    }
}

pub(super) fn spec_is_remote(spec: &str) -> bool {
    let lower = spec.to_ascii_lowercase();
    lower.starts_with("remote:")
        || lower.starts_with("rdma:")
        || lower.starts_with("tcp:")
        || lower.starts_with("net:")
}

pub fn parse_attach_request_json(input: &str) -> Result<AttachRequest, String> {
    let mut req = AttachRequest::default();
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(req);
    }
    let mut parser = JsonParser::new(trimmed);
    parser.skip_ws();
    parser.expect_byte(b'{')?;
    parser.skip_ws();
    if parser.peek() != Some(b'}') {
        loop {
            parser.skip_ws();
            let key = parser.parse_string()?;
            parser.skip_ws();
            parser.expect_byte(b':')?;
            parser.skip_ws();
            match key.as_str() {
                "spec" => {
                    let s = parser.parse_string()?;
                    validate_worker_spec(&s)?;
                    req.spec = s;
                }
                "slot_id" | "slot" => {
                    let v = parser.parse_u64()?;
                    req.slot_id = Some(
                        u32::try_from(v).map_err(|_| format!("slot_id {v} out of u32 range"))?,
                    );
                }
                "memory_mb" => {
                    let mb = parser.parse_u64()?;
                    req.memory_bytes = mb
                        .checked_mul(1u64 << 20)
                        .ok_or_else(|| format!("memory_mb {mb} overflows u64"))?;
                }
                "memory_bytes" | "shm_bytes" => req.memory_bytes = parser.parse_u64()?,
                "private_vram_bytes" => req.private_vram_bytes = Some(parser.parse_u64()?),
                "lease_min_ms" => req.lease_min = Duration::from_millis(parser.parse_u64()?),
                "lease_min_ns" => req.lease_min = Duration::from_nanos(parser.parse_u64()?),
                "timeout_ms" => req.timeout = Duration::from_millis(parser.parse_u64()?),
                "flags" => {
                    let f = parser.parse_u64()?;
                    req.flags =
                        u32::try_from(f).map_err(|_| format!("flags {f} out of u32 range"))?;
                }
                "mode" => {
                    if parser.peek() == Some(b'n') {
                        parser.skip_literal(b"null")?;
                    } else {
                        let s = parser.parse_string()?;
                        req.profile.mode = GpuMode::parse(&s)?;
                    }
                }
                "min_metal" => {
                    if parser.peek() == Some(b'n') {
                        parser.skip_literal(b"null")?;
                    } else if parser.peek() == Some(b'"') {
                        let s = parser.parse_string()?;
                        req.profile.min_metal = parse_metal_api_level(&s)?;
                    } else {
                        let v = parser.parse_u64()?;
                        req.profile.min_metal = match v {
                            0 => None,
                            2..=4 => Some(v as u8),
                            _ => {
                                return Err(format!(
                                    "invalid min_metal {v} (expected 2, 3, or 4)"
                                ))
                            }
                        };
                    }
                }
                "max_metal" => {
                    if parser.peek() == Some(b'n') {
                        parser.skip_literal(b"null")?;
                    } else if parser.peek() == Some(b'"') {
                        let s = parser.parse_string()?;
                        req.profile.max_metal = parse_metal_api_level(&s)?;
                    } else {
                        let v = parser.parse_u64()?;
                        req.profile.max_metal = match v {
                            0 => None,
                            2..=4 => Some(v as u8),
                            _ => {
                                return Err(format!(
                                    "invalid max_metal {v} (expected 2, 3, or 4)"
                                ))
                            }
                        };
                    }
                }
                "min_family" => {
                    if parser.peek() == Some(b'n') {
                        parser.skip_literal(b"null")?;
                    } else {
                        let s = parser.parse_string()?;
                        req.profile.min_family = GpuFamily::parse(&s)?;
                    }
                }
                "max_family" => {
                    if parser.peek() == Some(b'n') {
                        parser.skip_literal(b"null")?;
                    } else {
                        let s = parser.parse_string()?;
                        req.profile.max_family = GpuFamily::parse(&s)?;
                    }
                }
                _ => parser.skip_value(1)?,
            }
            parser.skip_ws();
            match parser.peek() {
                Some(b',') => parser.pos += 1,
                Some(b'}') => break,
                _ => return Err(format!("expected ',' or '}}' at byte {}", parser.pos)),
            }
        }
    }
    parser.expect_byte(b'}')?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("unexpected trailing content at byte {}", parser.pos));
    }
    if req.spec.is_empty() {
        req.spec = "auto".to_string();
    }
    if spec_is_remote(&req.spec) {
        req.flags |= KMTL_SLOT_FLAG_REMOTE;
    }
    req.flags |= KMTL_SLOT_FLAG_REMOVABLE;
    req.profile.validate_config()?;
    Ok(req)
}

pub fn parse_detach_request_json(input: &str) -> Result<DetachRequest, String> {
    let mut req = DetachRequest::default();
    let mut parser = JsonParser::new(input.trim());
    parser.skip_ws();
    parser.expect_byte(b'{')?;
    parser.skip_ws();
    if parser.peek() != Some(b'}') {
        loop {
            parser.skip_ws();
            let key = parser.parse_string()?;
            parser.skip_ws();
            parser.expect_byte(b':')?;
            parser.skip_ws();
            match key.as_str() {
                "slot_id" | "slot" => {
                    let v = parser.parse_u64()?;
                    req.slot_id = Some(
                        u32::try_from(v).map_err(|_| format!("slot_id {v} out of u32 range"))?,
                    );
                }
                "dev" | "target" | "device" => req.target = Some(parser.parse_string()?),
                "timeout_ms" => req.timeout = Duration::from_millis(parser.parse_u64()?),
                "force" => req.force = parser.parse_bool()?,
                _ => parser.skip_value(1)?,
            }
            parser.skip_ws();
            match parser.peek() {
                Some(b',') => parser.pos += 1,
                Some(b'}') => break,
                _ => return Err(format!("expected ',' or '}}' at byte {}", parser.pos)),
            }
        }
    }
    parser.expect_byte(b'}')?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("unexpected trailing content at byte {}", parser.pos));
    }
    if req.slot_id.is_none() && req.target.is_none() {
        return Err("detach requires 'slot_id' or 'dev'".to_string());
    }
    Ok(req)
}

pub(super) struct ClientBinding {
    pub(super) slot_id: u32,
    pub(super) generation: u32,
    pub(super) removed: bool,
    pub(super) client_caps: u64,
}

pub(super) struct PrewarmedWorker {
    pub(super) key: String,
    pub(super) sock: Option<UnixStream>,
    pub(super) shm: Option<Arc<ShmBacking>>,
    pub(super) dev_info: [u8; KMTL_DEV_INFO_LEN],
    pub(super) device_name: String,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(super) child: Option<std::process::Child>,
    pub(super) shader_cache: Option<IsolatedShaderCacheDir>,
}

impl PrewarmedWorker {
    pub(super) fn terminate(&mut self) {
        if let Some(sock) = self.sock.take() {
            let _ = sock.shutdown(Shutdown::Both);
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(shm) = self.shm.take() {
            shm.teardown_zero_and_protect();
        }
        drop(self.shader_cache.take());
    }
}

impl Drop for PrewarmedWorker {
    fn drop(&mut self) {
        self.terminate();
    }
}

pub(super) struct HotplugState {
    pub(super) dev_config: [u8; KMTL_DEV_CFG_LEN],
    pub(super) topology_epoch: u64,
    pub(super) next_generation: u32,
    pub(super) next_slice_id: u32,
    pub(super) bar4: Bar4Aperture,
    pub(super) rate_limiter: TokenBucket,
    pub(super) slots: BTreeMap<u32, Arc<SlotRuntime>>,
    pub(super) pending_slot_ids: HashSet<u32>,
    pub(super) pending_slice_ids: HashSet<u32>,
    pub(super) detaching_slots: HashMap<(u32, u32), Arc<SlotRuntime>>,
    pub(super) removed_slot_teardown_ok: HashMap<(u32, u32), bool>,
    pub(super) unconfirmed_guest_dma_extents: HashSet<(u64, u64)>,
    pub(super) quarantined_bar4: Vec<Arc<ShmBacking>>,
    pub(super) quarantined_bar4_bytes: u64,
    pub(super) clients: HashMap<u32, ClientBinding>,
    pub(super) prewarmed: Vec<PrewarmedWorker>,
    pub(super) zeroize_passes: u64,
    pub(super) zeroized_bytes: u64,
}

impl HotplugState {
    pub(super) fn rebuild_dev_config(&mut self, max_slots: u32) {
        let active: u32 = self
            .slots
            .values()
            .filter(|s| {
                let st = s.state.load(Ordering::Acquire);
                st == KMTL_SLOT_STATE_ONLINE || st == KMTL_SLOT_STATE_REMOVAL_REQUESTED
            })
            .count() as u32;
        let primary = self
            .slots
            .values()
            .find(|s| s.state.load(Ordering::Acquire) == KMTL_SLOT_STATE_ONLINE)
            .or_else(|| {
                self.slots
                    .values()
                    .find(|s| s.state.load(Ordering::Acquire) == KMTL_SLOT_STATE_REMOVAL_REQUESTED)
            })
            .map(|s| s.dev_info.as_slice());
        self.dev_config = make_multi_device_config(
            primary,
            self.bar4.bar_size(),
            self.topology_epoch,
            active,
            max_slots,
        );
    }

    pub(super) fn active_device_count(&self) -> u32 {
        self.slots
            .values()
            .filter(|s| {
                let st = s.state.load(Ordering::Acquire);
                st == KMTL_SLOT_STATE_ONLINE || st == KMTL_SLOT_STATE_REMOVAL_REQUESTED
            })
            .count() as u32
    }

    pub(super) fn reserve_slot_id(
        &mut self,
        requested: Option<u32>,
        max_slots: u32,
    ) -> Result<u32, String> {
        let occupied = self.slots.len().saturating_add(self.pending_slot_ids.len());
        if max_slots != 0 && max_slots != u32::MAX && occupied as u32 >= max_slots {
            return Err(format!(
                "ENOSPC: maximum GPU slots ({max_slots}) already attached"
            ));
        }
        if let Some(id) = requested {
            if self.slots.contains_key(&id) || self.pending_slot_ids.contains(&id) {
                return Err(format!("EEXIST: GPU slot {id} is already attached"));
            }
            self.pending_slot_ids.insert(id);
            return Ok(id);
        }
        let mut candidate = 0u32;
        while self.slots.contains_key(&candidate) || self.pending_slot_ids.contains(&candidate) {
            candidate = candidate
                .checked_add(1)
                .ok_or_else(|| "ENOSPC: no free GPU slot_id".to_string())?;
        }
        self.pending_slot_ids.insert(candidate);
        Ok(candidate)
    }

    pub(super) fn allocate_slice_id(&mut self) -> u32 {
        loop {
            let id = self.next_slice_id;
            self.next_slice_id = self.next_slice_id.wrapping_add(1).max(1);
            if id != 0
                && !self.slots.values().any(|s| s.slice_id == id)
                && !self.pending_slice_ids.contains(&id)
            {
                self.pending_slice_ids.insert(id);
                return id;
            }
        }
    }

    pub(super) fn resolve_slot_id(&self, req: &DetachRequest) -> Result<u32, String> {
        if let Some(id) = req.slot_id {
            if self.slots.contains_key(&id) {
                return Ok(id);
            }
            return Err(format!("ENOENT: GPU slot {id} is not attached"));
        }
        let Some(ref target) = req.target else {
            return Err("EINVAL: missing detach target".to_string());
        };
        let t = target.trim();
        if let Ok(id) = t.parse::<u32>() {
            if self.slots.contains_key(&id) {
                return Ok(id);
            }
        }
        if let Some(rest) = t
            .strip_prefix("gpu")
            .or_else(|| t.strip_prefix("slot"))
            .or_else(|| t.strip_prefix("metal"))
        {
            if let Ok(id) = rest.parse::<u32>() {
                if self.slots.contains_key(&id) {
                    return Ok(id);
                }
            }
        }
        let matches: Vec<u32> = self
            .slots
            .values()
            .filter(|s| s.spec == t || s.device_name == t)
            .map(|s| s.slot_id)
            .collect();
        match matches.len() {
            1 => Ok(matches[0]),
            0 => Err(format!("ENOENT: GPU '{t}' is not attached")),
            _ => Err(format!(
                "EINVAL: GPU target '{t}' matches multiple slots ({matches:?}); specify slot_id"
            )),
        }
    }
}

pub(super) struct PendingSlotReservation<'a> {
    metal: &'a VirtioMetal,
    slot_id: u32,
    slice_id: u32,
    bar4_offset: u64,
    shm_size: u64,
    mapped: bool,
    committed: bool,
}

impl<'a> PendingSlotReservation<'a> {
    pub(super) fn new(
        metal: &'a VirtioMetal,
        slot_id: u32,
        slice_id: u32,
        bar4_offset: u64,
        shm_size: u64,
    ) -> Self {
        Self {
            metal,
            slot_id,
            slice_id,
            bar4_offset,
            shm_size,
            mapped: false,
            committed: false,
        }
    }

    pub(super) fn mark_mapped(&mut self) {
        self.mapped = true;
    }

    pub(super) fn commit(mut self, st: &mut HotplugState) {
        st.pending_slot_ids.remove(&self.slot_id);
        st.pending_slice_ids.remove(&self.slice_id);
        self.committed = true;
    }
}

impl Drop for PendingSlotReservation<'_> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let unmap_ok = if self.mapped {
            if let Some(ref mapper) = self.metal.slice_mapper {
                mapper.unmap_slice(self.slice_id).is_ok()
            } else {
                true
            }
        } else {
            true
        };
        let mut st = self.metal.state.lock().unwrap();
        st.pending_slot_ids.remove(&self.slot_id);
        st.pending_slice_ids.remove(&self.slice_id);
        if unmap_ok {
            st.bar4.free(self.bar4_offset, self.shm_size);
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct ChildKillGuard(Option<std::process::Child>);

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct ResolvedAttachTarget {
    worker_path: PathBuf,
    subspec: Option<String>,
    disp_sink: Option<Arc<dyn super::display::DisplaySink>>,
    kms_disp: Option<String>,
    gpu_pins: Vec<usize>,
}

impl VirtioMetal {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn resolve_attach_target(&self, req: &AttachRequest) -> Result<ResolvedAttachTarget, String> {
        if self.policy.strict_isolation && !self.policy.allow_hardened_gpu {
            return Err(
                "EPERM: GPU attach is disabled under hardened isolation without explicit operator policy"
                    .to_string(),
            );
        }
        validate_worker_spec(&req.spec).map_err(|e| format!("EINVAL: {e}"))?;
        req.profile
            .validate_config()
            .map_err(|e| format!("EINVAL: {e}"))?;
        let explicit = self
            .worker_override
            .as_ref()
            .map(|(f, p)| (*f, p.as_path()));
        let (selection, subspec) = resolve_metal_worker_for_spec(&req.spec, explicit)?;
        Ok(ResolvedAttachTarget {
            worker_path: selection.path().to_path_buf(),
            subspec,
            disp_sink: self.display_sink.lock().unwrap().clone(),
            kms_disp: self.kms_display.lock().unwrap().clone(),
            gpu_pins: self.gpu_pin_cpus.lock().unwrap().clone(),
        })
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn attach_slot(self: &Arc<Self>, req: AttachRequest) -> Result<SlotSummary, String> {
        self.wait_initial_attach();
        if self.vm_stopping.load(Ordering::Acquire) {
            return Err("EBUSY: VM is shutting down".to_string());
        }
        let target = self.resolve_attach_target(&req)?;
        let prewarm_key = if self.policy.strict_isolation
            || target.disp_sink.is_some()
            || self.seamless_sock.lock().unwrap().is_some()
        {
            None
        } else {
            Some(format!(
                "{}:{}:{}",
                target.worker_path.display(),
                target.subspec.as_deref().unwrap_or(""),
                req.memory_bytes
            ))
        };

        let reused = if let Some(ref key) = prewarm_key {
            let mut st = self.state.lock().unwrap();
            if let Some(pos) = st.prewarmed.iter().position(|w| &w.key == key) {
                let mut w = st.prewarmed.remove(pos);
                if w.shm.as_ref().is_some_and(|s| s.restore_rw()) {
                    if let (Some(sock), Some(shm)) = (w.sock.take(), w.shm.take()) {
                        Some((
                            sock,
                            shm,
                            w.child.take(),
                            w.shader_cache.take(),
                            w.dev_info,
                            w.device_name.clone(),
                        ))
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        if let Some((sock, shm, child, shader_cache, dev_info, device_name)) = reused {
            return self.attach_slot_internal(
                req,
                sock,
                shm,
                child,
                shader_cache,
                None,
                Some((dev_info, device_name)),
                prewarm_key,
                true,
                true,
            );
        }

        let spawned = self.spawn_external_worker(
            &target.worker_path,
            target.subspec.as_deref(),
            req.memory_bytes,
            req.timeout,
            self.policy.effective_drain_timeout(),
            self.policy.strict_isolation,
            self.policy.shader_cache_root.as_deref(),
            target.disp_sink.as_ref(),
            target.kms_disp.as_deref(),
            &target.gpu_pins,
        )?;
        self.attach_slot_internal(
            req,
            spawned.sock,
            spawned.shm,
            Some(spawned.child),
            spawned.shader_cache,
            spawned.display_channel,
            Some((spawned.dev_info, spawned.device_name)),
            prewarm_key,
            true,
            true,
        )
    }

    /// Cross-platform attach entry point accepting an already-connected worker UnixStream and ShmBacking.
    #[allow(dead_code)]
    pub fn attach_slot_with_stream(
        self: &Arc<Self>,
        req: AttachRequest,
        sock: UnixStream,
        shm: Arc<ShmBacking>,
        allow_prewarm: bool,
    ) -> Result<SlotSummary, String> {
        let prewarm_key = if allow_prewarm && !self.policy.strict_isolation {
            Some(format!("stream:{}:{}", req.spec, shm.size()))
        } else {
            None
        };
        self.attach_slot_internal(
            req,
            sock,
            shm,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            None,
            None,
            None,
            None,
            prewarm_key,
            true,
            true,
        )
    }

    /// Boot-time attach used for `--gpu` that does not consume a hotplug rate-limit token.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn attach_initial_slot(self: &Arc<Self>, req: AttachRequest) -> Result<SlotSummary, String> {
        let target = self.resolve_attach_target(&req)?;
        let spawned = self.spawn_external_worker(
            &target.worker_path,
            target.subspec.as_deref(),
            req.memory_bytes,
            req.timeout,
            self.policy.effective_drain_timeout(),
            self.policy.strict_isolation,
            self.policy.shader_cache_root.as_deref(),
            target.disp_sink.as_ref(),
            target.kms_disp.as_deref(),
            &target.gpu_pins,
        )?;
        self.attach_slot_internal(
            req,
            spawned.sock,
            spawned.shm,
            Some(spawned.child),
            spawned.shader_cache,
            spawned.display_channel,
            Some((spawned.dev_info, spawned.device_name)),
            None,
            false,
            true,
        )
    }

    /// Validates initial GPU attach synchronously, then overlaps worker spawn + Vulkan/KMS init
    /// with early guest boot. All guest VirtIO accesses (`features`, `read_config`,
    /// `process_queue`, `is_dormant`) and `shutdown` synchronize on completion without touching
    /// `vpci.state` from the background thread (strictly acyclic lock ordering).
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn start_initial_slot_async(self: &Arc<Self>, req: AttachRequest) -> Result<(), String> {
        let target = self.resolve_attach_target(&req)?;

        let mut slot_guard = self.initial_attach_mu.lock().unwrap();
        if self.initial_attach_pending.load(Ordering::Acquire) || slot_guard.is_some() {
            return Err("initial GPU attach already in progress".to_string());
        }
        self.initial_attach_pending.store(true, Ordering::Release);

        let metal = Arc::clone(self);
        let shutdown_sig = Arc::clone(&self.initial_attach_shutdown);
        let handle = thread::Builder::new()
            .name("kido-gpu-init".to_string())
            .spawn(move || {
                struct ReadyGuard(Arc<VirtioMetal>);
                impl Drop for ReadyGuard {
                    fn drop(&mut self) {
                        let _g = self.0.initial_attach_mu.lock().unwrap();
                        self.0.initial_attach_pending.store(false, Ordering::Release);
                        self.0.initial_attach_cv.notify_all();
                    }
                }
                let _ready = ReadyGuard(Arc::clone(&metal));
                #[cfg(target_os = "linux")]
                if !target.gpu_pins.is_empty() {
                    let _ = crate::affinity::pin_current_thread(&target.gpu_pins);
                }
                let attach_ok = match metal.spawn_external_worker(
                    &target.worker_path,
                    target.subspec.as_deref(),
                    req.memory_bytes,
                    req.timeout,
                    metal.policy.effective_drain_timeout(),
                    metal.policy.strict_isolation,
                    metal.policy.shader_cache_root.as_deref(),
                    target.disp_sink.as_ref(),
                    target.kms_disp.as_deref(),
                    &target.gpu_pins,
                ) {
                    Ok(spawned) => match metal.attach_slot_internal(
                        req,
                        spawned.sock,
                        spawned.shm,
                        Some(spawned.child),
                        spawned.shader_cache,
                        spawned.display_channel,
                        Some((spawned.dev_info, spawned.device_name)),
                        None,
                        false,
                        false,
                    ) {
                        Ok(_) => true,
                        Err(e) => {
                            eprintln!("kido-vmm: async initial GPU attach failed: {e}");
                            false
                        }
                    },
                    Err(e) => {
                        eprintln!("kido-vmm: async initial GPU worker spawn failed: {e}");
                        false
                    }
                };
                // Publish readiness immediately and release our Arc<VirtioMetal> before parking
                // so Drop for VirtioMetal fires even if shutdown() is not invoked explicitly.
                drop(_ready);
                drop(metal);
                // Linux PR_SET_PDEATHSIG tracks the spawning *thread*, not the process. Keep this
                // thread parked until shutdown() so the child worker never receives premature SIGTERM.
                if attach_ok {
                    let (ref mu, ref cv) = *shutdown_sig;
                    let mut stopped = mu.lock().unwrap();
                    while !*stopped {
                        stopped = cv.wait(stopped).unwrap();
                    }
                }
            })
            .map_err(|e| {
                self.initial_attach_pending.store(false, Ordering::Release);
                self.initial_attach_cv.notify_all();
                format!("spawn async initial GPU attach thread: {e}")
            })?;
        *slot_guard = Some(handle);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn attach_slot_internal(
        self: &Arc<Self>,
        req: AttachRequest,
        mut sock: UnixStream,
        shm: Arc<ShmBacking>,
        #[cfg(any(target_os = "linux", target_os = "macos"))] child: Option<std::process::Child>,
        shader_cache: Option<IsolatedShaderCacheDir>,
        display_channel: Option<(Arc<crate::web_display::DisplayMailbox>, OwnedFd)>,
        pre_handshaked: Option<([u8; KMTL_DEV_INFO_LEN], String)>,
        prewarm_key: Option<String>,
        consume_rate_token: bool,
        notify_change: bool,
    ) -> Result<SlotSummary, String> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let mut child_guard = ChildKillGuard(child);

        if let Err(e) = req.profile.validate_config() {
            return Err(format!("EINVAL: {e}"));
        }
        if self.vm_stopping.load(Ordering::Acquire) {
            return Err("EBUSY: VM is shutting down".to_string());
        }
        let shm_size = shm.size();
        if shm_size == 0 || (shm_size & SHM_PAGE_MASK) != 0 {
            return Err(format!("EINVAL: invalid GPU SHM size {shm_size:#x}"));
        }

        // Atomically check rate limiter and reserve slot_id, slice_id, and BAR4 range
        // under the state lock BEFORE handshaking or mapping so concurrent attaches cannot
        // collide on the same slot_id or exceed max_slots.
        let (slot_id, generation, slice_id, bar4_offset) = {
            let mut st = self.state.lock().unwrap();
            if self.vm_stopping.load(Ordering::Acquire) {
                return Err("EBUSY: VM is shutting down".to_string());
            }
            if self.policy.max_quarantined_bar4_bytes > 0
                && st.quarantined_bar4_bytes >= self.policy.max_quarantined_bar4_bytes
            {
                return Err(format!(
                    "ENOMEM: GPU BAR4 DMA quarantine budget ({} B) exhausted; refusing new attach",
                    self.policy.max_quarantined_bar4_bytes
                ));
            }
            let now = Instant::now();
            if consume_rate_token && !st.rate_limiter.try_take(now) {
                return Err("EBUSY: GPU hotplug rate limit exceeded".to_string());
            }
            let slot_id = st.reserve_slot_id(req.slot_id, self.policy.max_slots)?;
            let Some(bar4_offset) = st.bar4.alloc(shm_size) else {
                st.pending_slot_ids.remove(&slot_id);
                return Err(format!(
                    "ENOSPC: insufficient BAR4 aperture for {} MiB GPU slice",
                    shm_size >> 20
                ));
            };
            let generation = st.next_generation;
            st.next_generation = st.next_generation.wrapping_add(1).max(1);
            let slice_id = st.allocate_slice_id();
            (slot_id, generation, slice_id, bar4_offset)
        };
        let mut reservation =
            PendingSlotReservation::new(self, slot_id, slice_id, bar4_offset, shm_size);

        let (mut dev_info, device_name) = match pre_handshaked {
            Some(v) => v,
            None => self.handshake_worker_stream_interruptible(&mut sock, req.timeout)?,
        };

        // Ensure multi-device flag is advertised; expose KMTL_FEAT_DISPLAY when
        // either a DisplaySink or direct KMS display is enabled and supported.
        let disp_sink = self.display_sink.lock().unwrap().clone();
        let kms_disp = self.kms_display.lock().unwrap().clone();
        let allow_display = disp_sink.is_some() || kms_disp.is_some();
        let mut raw_dev_info = dev_info;
        let mut raw_flags = if allow_display {
            (read_u32_le(&raw_dev_info, 188) | KMTL_FEAT_MULTI_DEVICE) as u64
        } else {
            ((read_u32_le(&raw_dev_info, 188) | KMTL_FEAT_MULTI_DEVICE) & !KMTL_FEAT_DISPLAY) as u64
        };
        if !self.guest_dmabuf_ready() {
            raw_flags &= !(KMTL_FEAT_GUEST_DMABUF as u64);
        }
        let dmabuf_guard_bytes = read_u32_le(&raw_dev_info, INFO_OFF_DMABUF_GUARD) as u64;
        raw_dev_info[188..192].copy_from_slice(&(raw_flags as u32).to_le_bytes());
        let raw_family_mask = read_u64_le(&raw_dev_info, 160);
        req.profile.validate_hardware(raw_flags, raw_family_mask)?;
        let (effective_features, effective_family_mask) =
            req.profile
                .apply_with_display(raw_flags, raw_family_mask, allow_display);
        dev_info = raw_dev_info;
        dev_info[160..168].copy_from_slice(&effective_family_mask.to_le_bytes());
        dev_info[188..192].copy_from_slice(&(effective_features as u32).to_le_bytes());
        let dma_coherent = (effective_features as u32 & KMTL_FEAT_DMA_COHERENT) != 0;
        let private_vram_bytes = req
            .private_vram_bytes
            .unwrap_or_else(|| read_u64_le(&dev_info, 144).max(shm_size));

        // Map BAR4 shared slice into hypervisor if a slice mapper is attached.
        let dirty_sync = match self.slice_mapper {
            Some(ref mapper) => {
                let ds = mapper.map_slice(slice_id, bar4_offset, Arc::clone(&shm), dma_coherent)?;
                reservation.mark_mapped();
                ds
            }
            None => None,
        };

        let slot = self.build_and_start_slot(SlotBuildParams {
            slot_id,
            generation,
            slice_id,
            spec: req.spec,
            device_name: device_name.clone(),
            raw_dev_info,
            dev_info,
            effective_features,
            effective_family_mask,
            bar4_offset,
            bar4_size: shm_size,
            private_vram_bytes,
            flags: req.flags | KMTL_SLOT_FLAG_REMOVABLE,
            dma_coherent,
            dmabuf_guard_bytes,
            lease_min: req.lease_min,
            initial_state: KMTL_SLOT_STATE_ONLINE,
            active_clients: 0,
            tracked_buffers: HashMap::new(),
            tracked_comp_pages: HashMap::new(),
            sock,
            shm,
            dirty_sync,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            child: child_guard.0.take(),
            shader_cache,
            display_channel,
            disp_sink,
            prewarm_key,
            thread_name: format!("metal-slot-{slot_id}"),
        })?;

        let summary = slot.summary();
        let stopped_before_commit = {
            let mut st = self.state.lock().unwrap();
            if self.vm_stopping.load(Ordering::Acquire) {
                true
            } else {
                reservation.commit(&mut st);
                let prev = st.slots.insert(slot_id, Arc::clone(&slot));
                debug_assert!(prev.is_none());
                st.topology_epoch = st.topology_epoch.saturating_add(1);
                st.rebuild_dev_config(self.policy.max_slots);
                false
            }
        };
        if stopped_before_commit {
            slot.state.store(KMTL_SLOT_STATE_REMOVED, Ordering::Release);
            slot.shutdown_flag.store(true, Ordering::Release);
            drop(slot.tx.lock().unwrap().take());
            if let Some(s) = slot.sock_shutdown.lock().unwrap().take() {
                let _ = s.shutdown(Shutdown::Both);
            }
            let _ = slot.kill_and_reap_child();
            if let Some(h) = slot.worker.lock().unwrap().take() {
                let _ = h.join();
            }
            return Err("EBUSY: VM is shutting down".to_string());
        }
        if notify_change {
            self.notify_config_change();
        }
        eprintln!(
            "kido-vmm: virtio-metal attached slot={} gen={} name='{}' bar4={:#x}+{:#x} private_vram={} MiB",
            slot_id,
            generation,
            device_name,
            bar4_offset,
            shm_size,
            private_vram_bytes >> 20
        );
        Ok(summary)
    }

    pub fn detach_slot(&self, req: DetachRequest) -> Result<DetachReport, String> {
        self.wait_initial_attach();
        let now = Instant::now();
        let slot = {
            let mut st = self.state.lock().unwrap();
            if !st.rate_limiter.try_take(now) {
                return Err("EBUSY: GPU hotplug rate limit exceeded".to_string());
            }
            let slot_id = st.resolve_slot_id(&req)?;
            let slot = Arc::clone(st.slots.get(&slot_id).unwrap());
            let min_lease = slot.lease_min.max(self.policy.min_lease_floor);
            let held = now.duration_since(slot.attached_at);
            if held < min_lease {
                let rem_ms = min_lease.saturating_sub(held).as_millis().max(1);
                return Err(format!(
                    "EBUSY: GPU slot {slot_id} minimum lease floor ({} ms) not elapsed ({rem_ms} ms remaining)",
                    min_lease.as_millis()
                ));
            }
            if slot
                .detaching
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return Err(format!(
                    "EBUSY: GPU slot {slot_id} detach already in progress"
                ));
            }
            // Exclusive detach ownership is enforced by `slot.detaching`; accept both
            // ONLINE and a restored non-detaching REMOVAL_REQUESTED slot so snapshots
            // taken mid-drain can still complete detaching after restore.
            let prev = slot
                .state
                .swap(KMTL_SLOT_STATE_REMOVAL_REQUESTED, Ordering::AcqRel);
            if prev == KMTL_SLOT_STATE_REMOVED {
                slot.state.store(KMTL_SLOT_STATE_REMOVED, Ordering::Release);
                slot.detaching.store(false, Ordering::Release);
                return Err(format!("ENOENT: GPU slot {slot_id} already removed"));
            }
            st.topology_epoch = st.topology_epoch.saturating_add(1);
            st.rebuild_dev_config(self.policy.max_slots);
            slot
        };

        // Notify guest of removal request (MTLDeviceRemovalRequestedNotification).
        self.notify_config_change();

        // First: Graceful drain wait up to timeout unless --force or VM shutting down.
        if !req.force && !req.timeout.is_zero() && !self.vm_stopping.load(Ordering::Acquire) {
            let deadline = Instant::now() + req.timeout;
            let mut st = self.state.lock().unwrap();
            while !self.vm_stopping.load(Ordering::Acquire)
                && (slot.active_clients.load(Ordering::Acquire) > 0
                    || slot.inflight_rpcs.load(Ordering::Acquire) > 0)
            {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                let (guard, timeout_res) = self.state_cv.wait_timeout(st, rem).unwrap();
                st = guard;
                if timeout_res.timed_out() {
                    break;
                }
            }
        }

        let forced = req.force
            || self.vm_stopping.load(Ordering::Acquire)
            || slot.active_clients.load(Ordering::Acquire) > 0
            || slot.inflight_rpcs.load(Ordering::Acquire) > 0;

        // Second: Atomically mark REMOVED, tombstone clients, and move the slot from
        // `st.slots` to `st.detaching_slots` under the state lock so concurrent reset or
        // checkpoint barriers can never miss a slot mid-transition.
        let (topology_epoch, active_devices) = {
            let mut st = self.state.lock().unwrap();
            slot.state.store(KMTL_SLOT_STATE_REMOVED, Ordering::Release);
            for binding in st.clients.values_mut() {
                if binding.slot_id == slot.slot_id && binding.generation == slot.generation {
                    binding.removed = true;
                }
            }
            if st
                .slots
                .get(&slot.slot_id)
                .is_some_and(|cur| cur.generation == slot.generation)
            {
                st.slots.remove(&slot.slot_id);
            }
            st.detaching_slots
                .insert((slot.slot_id, slot.generation), Arc::clone(&slot));
            st.topology_epoch = st.topology_epoch.saturating_add(1);
            st.rebuild_dev_config(self.policy.max_slots);
            (st.topology_epoch, st.active_device_count())
        };
        slot.mark_comp_pages_removed();

        let vpci_opt = self.vpci.lock().unwrap().as_ref().and_then(Weak::upgrade);
        let failed_inflight = slot.fail_all_pending(vpci_opt.as_deref(), KMTL_ERR_DEV_REMOVED);

        let td = finalize_slot_detach_teardown(self, &slot, forced);

        {
            let mut st = self.state.lock().unwrap();
            st.detaching_slots.remove(&(slot.slot_id, slot.generation));
            if st.removed_slot_teardown_ok.len() >= 256 {
                let referenced: HashSet<(u32, u32)> = st
                    .clients
                    .values()
                    .map(|b| (b.slot_id, b.generation))
                    .collect();
                st.removed_slot_teardown_ok
                    .retain(|k, _| referenced.contains(k));
            }
            st.removed_slot_teardown_ok
                .insert((slot.slot_id, slot.generation), td.teardown_confirmed);
            if td.unmap_ok && !td.bar4_quarantined {
                st.bar4.free(slot.bar4_offset, slot.bar4_size);
            }
            st.zeroize_passes = st.zeroize_passes.saturating_add(1);
            st.zeroized_bytes = st.zeroized_bytes.saturating_add(td.total_zeroized);
        }

        let z_event = VramZeroizeEvent {
            slot_id: slot.slot_id,
            generation: slot.generation,
            buffer_count: td.buffer_count,
            zeroized_bytes: td.total_zeroized,
            shm_bytes: slot.bar4_size,
            gpu_blit_executed: td.gpu_blit_executed,
        };
        let zeroizer = Arc::clone(&self.zeroizer.lock().unwrap());
        zeroizer.on_zeroize(&z_event);

        // Notify guest that device is gone (MTLDeviceWasRemovedNotification).
        self.notify_config_change();

        eprintln!(
            "kido-vmm: virtio-metal detached slot={} gen={} forced={} failed_inflight={} zeroized={} B gpu_blit={}",
            slot.slot_id,
            slot.generation,
            forced,
            failed_inflight,
            td.total_zeroized,
            td.gpu_blit_executed
        );

        Ok(DetachReport {
            slot_id: slot.slot_id,
            generation: slot.generation,
            forced,
            failed_inflight,
            zeroized_bytes: td.total_zeroized,
            gpu_blit_executed: td.gpu_blit_executed,
            topology_epoch,
            active_devices,
        })
    }
}
