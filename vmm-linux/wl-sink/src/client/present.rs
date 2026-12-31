//! SHM/DMA-BUF slot registration, acquire-fence sync, strict `xdg-shell` remap/present,
//! cached opaque region updates, and snapshot quiescence teardown for `WaylandSinkClient`.

use std::io;
use std::os::unix::io::{AsRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

use kido_display_ipc::{
    DamageRect, PresentPayload, RegisterDmabufSlotPayload, RegisterShmSlotPayload,
    DRM_FORMAT_ARGB8888, KDSP_PRESENT_FLAG_ALPHA, KDSP_PRESENT_FLAG_DMABUF,
    KDSP_RELEASE_FLAG_FALLBACK, MAX_DISPLAY_DIM, MAX_DMABUF_SLOTS, MAX_SHM_SLOTS, MIN_DISPLAY_DIM,
};

use super::{
    DmabufImportState, RegisteredDmabufSlot, RegisteredShmSlot, SurfaceState, WaylandSinkClient,
    WlObjectKind, CONFIGURE_TIMEOUT, DMABUF_CREATE_TIMEOUT, QUIESCE_RELEASE_WAIT,
};
use crate::protocols::*;

#[cfg(target_os = "linux")]
#[repr(C)]
struct DmaBufImportSyncFile {
    flags: u32,
    fd: i32,
}

/// Imports an acquire `sync_file` into the target DMA-BUF as an exclusive write fence
/// (`DMA_BUF_SYNC_WRITE = 2`) via `DMA_BUF_IOCTL_IMPORT_SYNC_FILE` so downstream compositor
/// GPU/KMS readers wait on it. Falls back to bounded `poll(POLLIN)` when unsupported by the
/// kernel/FD. Returns `Ok(true)` if synchronized, or `Ok(false)` if the fence timed out or
/// errored (allowing per-frame fallback release without terminating the sink).
fn sync_acquire_fence(dmabuf_fd: Option<RawFd>, acquire_fd: OwnedFd) -> Result<bool, String> {
    #[cfg(target_os = "linux")]
    {
        if let Some(target_fd) = dmabuf_fd {
            // _IOW('b', 3, struct dma_buf_import_sync_file) = 0x40086203; DMA_BUF_SYNC_WRITE = 2
            const DMA_BUF_IOCTL_IMPORT_SYNC_FILE: libc::c_ulong = 0x4008_6203;
            const DMA_BUF_SYNC_WRITE: u32 = 2;
            let req = DmaBufImportSyncFile {
                flags: DMA_BUF_SYNC_WRITE,
                fd: acquire_fd.as_raw_fd(),
            };
            let rc = unsafe {
                libc::ioctl(
                    target_fd,
                    DMA_BUF_IOCTL_IMPORT_SYNC_FILE as _,
                    &req as *const DmaBufImportSyncFile,
                )
            };
            if rc == 0 {
                drop(acquire_fd);
                return Ok(true);
            }
            let err = io::Error::last_os_error();
            let raw = err.raw_os_error();
            if !matches!(raw, Some(libc::ENOTTY | libc::EINVAL | libc::ENOSYS)) {
                return Ok(false);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = dmabuf_fd;

    let deadline = Instant::now() + Duration::from_millis(50);
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        let timeout_ms = rem.as_millis().min(50) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd: acquire_fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Ok(false);
        }
        if rc > 0 {
            if (pfd.revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                return Ok(false);
            }
            return Ok(true);
        }
        if rem.is_zero() {
            return Ok(false);
        }
    }
}

impl WaylandSinkClient {
    pub(super) fn register_shm_slot(
        &mut self,
        reg: RegisterShmSlotPayload,
        fd: OwnedFd,
    ) -> Result<(), String> {
        if reg.slot_id >= MAX_SHM_SLOTS {
            return Err(format!(
                "SHM slot_id {} exceeds limit {MAX_SHM_SLOTS}",
                reg.slot_id
            ));
        }
        let shm = self
            .shm
            .ok_or_else(|| "Wayland compositor lacks wl_shm".to_string())?;
        if let Some(old) = self.shm_slots.remove(&reg.slot_id) {
            self.destroy_shm_slot_objects(old)?;
        }
        let pool_id = self.alloc_obj(WlObjectKind::ShmPool)?;
        let size_i32 = i32::try_from(reg.size_bytes)
            .map_err(|_| format!("SHM slot size {} overflows i32", reg.size_bytes))?;
        if size_i32 <= 0 {
            return Err("SHM slot size must be positive".to_string());
        }
        self.conn
            .queue(req_shm_create_pool(shm.id, pool_id, fd.as_raw_fd(), size_i32))?;
        self.shm_slots.insert(
            reg.slot_id,
            RegisteredShmSlot {
                fd,
                pool_id,
                size_bytes: reg.size_bytes,
                drm_fourcc: reg.drm_fourcc,
                buffer_id: None,
                buf_width: 0,
                buf_height: 0,
                buf_stride: 0,
                buf_fourcc: 0,
            },
        );
        Ok(())
    }

    pub(super) fn register_dmabuf_slot(
        &mut self,
        reg: RegisterDmabufSlotPayload,
        fd: OwnedFd,
    ) -> Result<(), String> {
        if self.dmabuf_slots.len() >= MAX_DMABUF_SLOTS
            && !self.dmabuf_slots.contains_key(&reg.slot_id)
        {
            return Err(format!(
                "DMA-BUF slot count limit ({MAX_DMABUF_SLOTS}) reached"
            ));
        }
        if !(MIN_DISPLAY_DIM..=MAX_DISPLAY_DIM).contains(&reg.width)
            || !(MIN_DISPLAY_DIM..=MAX_DISPLAY_DIM).contains(&reg.height)
        {
            return Err(format!(
                "invalid DMA-BUF slot dimensions {}x{}",
                reg.width, reg.height
            ));
        }
        let min_stride = reg
            .width
            .checked_mul(4)
            .ok_or_else(|| "DMA-BUF width overflow".to_string())?;
        if reg.stride < min_stride {
            return Err(format!(
                "DMA-BUF stride {} smaller than minimum {min_stride}",
                reg.stride
            ));
        }
        let w_i32 = i32::try_from(reg.width).map_err(|_| "DMA-BUF width overflow".to_string())?;
        let h_i32 = i32::try_from(reg.height).map_err(|_| "DMA-BUF height overflow".to_string())?;

        if let Some(old) = self.dmabuf_slots.remove(&reg.slot_id) {
            self.destroy_dmabuf_slot_objects(old)?;
        }

        // Use non-fatal asynchronous `zwp_linux_buffer_params_v1.create` so compositor
        // rejection yields a recoverable `failed` event instead of killing the client.
        if let Some(dmabuf) = self.linux_dmabuf {
            if self.dmabuf.supports(reg.drm_fourcc, reg.modifier) {
                let params_id = self.alloc_obj(WlObjectKind::DmabufParams {
                    slot_id: Some(reg.slot_id),
                })?;
                self.conn
                    .queue(req_dmabuf_create_params(dmabuf.id, params_id))?;
                self.conn.queue(req_dmabuf_params_add(
                    params_id,
                    fd.as_raw_fd(),
                    0,
                    reg.offset,
                    reg.stride,
                    reg.modifier,
                ))?;
                self.conn.queue(req_dmabuf_params_create(
                    params_id,
                    w_i32,
                    h_i32,
                    reg.drm_fourcc,
                    0,
                ))?;
                let _ = self.conn.flush_nonblock()?;
                self.dmabuf_slots.insert(
                    reg.slot_id,
                    RegisteredDmabufSlot {
                        fd: Some(fd),
                        state: DmabufImportState::Pending { params_id },
                    },
                );
                return Ok(());
            }
        }

        drop(fd);
        self.dmabuf_slots.insert(
            reg.slot_id,
            RegisteredDmabufSlot {
                fd: None,
                state: DmabufImportState::Failed,
            },
        );
        Ok(())
    }

    pub(super) fn ensure_configured_for_present(
        &mut self,
        ipc_fd: Option<RawFd>,
    ) -> Result<(), String> {
        let Some(surf_id) = self.surface_id else {
            return Err("cannot present before window surface creation".to_string());
        };
        match self.surface_state {
            SurfaceState::Configured | SurfaceState::Mapped => Ok(()),
            SurfaceState::AwaitingConfigure => self.wait_for_configure(ipc_fd, CONFIGURE_TIMEOUT),
            SurfaceState::Unmapped => {
                if let Some(tl) = self.xdg_toplevel_id {
                    self.conn
                        .queue(req_xdg_toplevel_set_title(tl, &self.cfg.title))?;
                    self.conn
                        .queue(req_xdg_toplevel_set_app_id(tl, "sh.kido.macos"))?;
                    if self.cfg.fullscreen {
                        let out_id = self.matched_output_id.unwrap_or(0);
                        self.conn
                            .queue(req_xdg_toplevel_set_fullscreen(tl, out_id))?;
                        self.fullscreen_active = true;
                    }
                }
                self.surface_state = SurfaceState::AwaitingConfigure;
                self.conn.queue(req_surface_commit(surf_id))?;
                self.wait_for_configure(ipc_fd, CONFIGURE_TIMEOUT)
            }
            SurfaceState::Unmapping => {
                Err("cannot present while surface is unmapping for quiesce".to_string())
            }
        }
    }

    pub(super) fn handle_present(
        &mut self,
        pres: PresentPayload,
        acquire_fence: Option<OwnedFd>,
        ipc_fd: RawFd,
    ) -> Result<(), String> {
        let Some(surf_id) = self.surface_id else {
            return Err("cannot present before window surface creation".to_string());
        };
        if !(MIN_DISPLAY_DIM..=MAX_DISPLAY_DIM).contains(&pres.width)
            || !(MIN_DISPLAY_DIM..=MAX_DISPLAY_DIM).contains(&pres.height)
        {
            return Err(format!(
                "invalid PRESENT dimensions {}x{}",
                pres.width, pres.height
            ));
        }
        let min_stride = pres
            .width
            .checked_mul(4)
            .ok_or_else(|| "PRESENT width overflow".to_string())?;
        if pres.stride < min_stride {
            return Err(format!(
                "PRESENT stride {} smaller than minimum {min_stride}",
                pres.stride
            ));
        }

        // Strict xdg-shell invariant: never attach/commit a buffer to an unconfigured surface.
        self.ensure_configured_for_present(Some(ipc_fd))?;

        let is_dmabuf = (pres.present_flags & KDSP_PRESENT_FLAG_DMABUF) != 0;
        let is_alpha = (pres.present_flags & KDSP_PRESENT_FLAG_ALPHA) != 0
            || pres.drm_fourcc == DRM_FORMAT_ARGB8888
            || self.cfg.coherence_alpha;

        let buffer_id = if is_dmabuf {
            let deadline = Instant::now() + DMABUF_CREATE_TIMEOUT;
            loop {
                let state = self
                    .dmabuf_slots
                    .get(&pres.slot_id)
                    .ok_or_else(|| format!("unregistered DMA-BUF slot {}", pres.slot_id))?
                    .state;
                match state {
                    DmabufImportState::Ready(bid) => {
                        if let Some(afd) = acquire_fence {
                            let target_fd = self
                                .dmabuf_slots
                                .get(&pres.slot_id)
                                .and_then(|s| s.fd.as_ref().map(AsRawFd::as_raw_fd));
                            if !sync_acquire_fence(target_fd, afd)? {
                                self.send_frame_release(
                                    ipc_fd,
                                    pres.slot_id,
                                    pres.frame_seq,
                                    KDSP_RELEASE_FLAG_FALLBACK,
                                );
                                return Ok(());
                            }
                        }
                        break bid;
                    }
                    DmabufImportState::Failed => {
                        drop(acquire_fence);
                        self.send_frame_release(
                            ipc_fd,
                            pres.slot_id,
                            pres.frame_seq,
                            KDSP_RELEASE_FLAG_FALLBACK,
                        );
                        return Ok(());
                    }
                    DmabufImportState::Pending { .. } => {
                        let rem = deadline.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            if let Some(slot) = self.dmabuf_slots.get_mut(&pres.slot_id) {
                                if let DmabufImportState::Pending { params_id } = slot.state {
                                    // Keep params object live as orphan so late CREATED destroys buffer.
                                    self.objects.insert(
                                        params_id,
                                        WlObjectKind::DmabufParams { slot_id: None },
                                    );
                                }
                                slot.state = DmabufImportState::Failed;
                                slot.fd = None;
                            }
                            drop(acquire_fence);
                            self.send_frame_release(
                                ipc_fd,
                                pres.slot_id,
                                pres.frame_seq,
                                KDSP_RELEASE_FLAG_FALLBACK,
                            );
                            return Ok(());
                        }
                        if !self.pump_wayland_once(Some(ipc_fd), rem)? {
                            return Err(
                                "Wayland compositor closed while creating DMA-BUF wl_buffer"
                                    .to_string(),
                            );
                        }
                    }
                }
            }
        } else {
            drop(acquire_fence);
            let w_i32 =
                i32::try_from(pres.width).map_err(|_| "SHM width overflows i32".to_string())?;
            let h_i32 =
                i32::try_from(pres.height).map_err(|_| "SHM height overflows i32".to_string())?;
            let stride_i32 =
                i32::try_from(pres.stride).map_err(|_| "SHM stride overflows i32".to_string())?;

            let (pool_id, effective_fourcc, need_recreate, old_bid) = {
                let slot = self
                    .shm_slots
                    .get(&pres.slot_id)
                    .ok_or_else(|| format!("unregistered SHM slot {}", pres.slot_id))?;
                let required_bytes = u64::from(pres.stride)
                    .checked_mul(u64::from(pres.height))
                    .ok_or_else(|| "SHM frame size overflow".to_string())?;
                if required_bytes > slot.size_bytes {
                    return Err(format!(
                        "SHM frame {required_bytes}B exceeds slot {} capacity {}B",
                        pres.slot_id, slot.size_bytes
                    ));
                }
                let eff_fourcc = if pres.drm_fourcc != 0 {
                    pres.drm_fourcc
                } else {
                    slot.drm_fourcc
                };
                let recreate = slot.buffer_id.is_none()
                    || slot.buf_width != pres.width
                    || slot.buf_height != pres.height
                    || slot.buf_stride != pres.stride
                    || slot.buf_fourcc != eff_fourcc;
                (slot.pool_id, eff_fourcc, recreate, slot.buffer_id)
            };

            if need_recreate {
                if let Some(old_id) = old_bid {
                    self.buffer_to_slot.remove(&old_id);
                    self.in_flight_buffers.remove(&old_id);
                    self.in_flight_dmabuf_buffers.remove(&old_id);
                    self.conn.queue(req_buffer_destroy(old_id))?;
                    self.mark_zombie(old_id);
                }
                let wl_fmt = drm_fourcc_to_wl_shm_format(effective_fourcc)
                    .ok_or_else(|| format!("unsupported wl_shm fourcc {effective_fourcc:#x}"))?;
                let bid = self.alloc_obj(WlObjectKind::Buffer)?;
                self.conn.queue(req_shm_pool_create_buffer(
                    pool_id, bid, 0, w_i32, h_i32, stride_i32, wl_fmt,
                ))?;
                let slot = self.shm_slots.get_mut(&pres.slot_id).unwrap();
                slot.buffer_id = Some(bid);
                slot.buf_width = pres.width;
                slot.buf_height = pres.height;
                slot.buf_stride = pres.stride;
                slot.buf_fourcc = effective_fourcc;
                bid
            } else {
                old_bid.unwrap()
            }
        };

        self.fb_width = pres.width;
        self.fb_height = pres.height;
        self.buffer_to_slot
            .insert(buffer_id, (pres.slot_id, pres.frame_seq));
        self.in_flight_buffers.insert(buffer_id);
        if is_dmabuf {
            self.in_flight_dmabuf_buffers.insert(buffer_id);
        }

        self.update_opaque_region(surf_id, !is_alpha)?;

        let mut int_scale = 1i32;
        if let Some(vpid) = self.viewport_id {
            self.conn.queue(req_viewport_set_destination(
                vpid,
                self.viewport.logical_width as i32,
                self.viewport.logical_height as i32,
            ))?;
        } else if self.compositor.is_some_and(|c| c.version >= 3) {
            int_scale = self
                .viewport
                .divisible_integer_scale(pres.width, pres.height);
            self.conn
                .queue(req_surface_set_buffer_scale(surf_id, int_scale))?;
        }

        self.conn.queue(req_surface_attach(surf_id, buffer_id, 0, 0))?;
        let use_damage_buffer = self.compositor.is_some_and(|c| c.version >= 4);
        let DamageRect { x, y, w, h } = pres.damage;
        if use_damage_buffer {
            self.conn.queue(req_surface_damage(
                surf_id,
                true,
                x as i32,
                y as i32,
                w.max(1) as i32,
                h.max(1) as i32,
            ))?;
        } else {
            let (sx, sy, sw, sh) = self.viewport.buffer_damage_to_surface_damage(
                DamageRect {
                    x,
                    y,
                    w: w.max(1),
                    h: h.max(1),
                },
                (pres.width, pres.height),
                self.viewport_id.is_some(),
                int_scale,
            );
            self.conn
                .queue(req_surface_damage(surf_id, false, sx, sy, sw, sh))?;
        }
        self.conn.queue(req_surface_commit(surf_id))?;
        self.surface_state = SurfaceState::Mapped;
        self.presented_frames = self.presented_frames.saturating_add(1);
        Ok(())
    }

    /// Updates the surface opaque region only when `(opaque, logical_w, logical_h)` changes.
    fn update_opaque_region(&mut self, surf_id: u32, opaque: bool) -> Result<(), String> {
        let key = (
            opaque,
            self.viewport.logical_width,
            self.viewport.logical_height,
        );
        if self.opaque_region_cache == Some(key) {
            return Ok(());
        }
        if let Some(old_reg) = self.opaque_region_id.take() {
            self.conn.queue(req_region_destroy(old_reg))?;
            self.mark_zombie(old_reg);
        }
        if opaque {
            if let Some(comp) = self.compositor {
                let reg_id = self.alloc_obj(WlObjectKind::Region)?;
                self.conn
                    .queue(req_compositor_create_region(comp.id, reg_id))?;
                self.conn.queue(req_region_add(
                    reg_id,
                    0,
                    0,
                    self.viewport.logical_width as i32,
                    self.viewport.logical_height as i32,
                ))?;
                self.conn
                    .queue(req_surface_set_opaque_region(surf_id, reg_id))?;
                self.opaque_region_id = Some(reg_id);
            }
        } else {
            self.conn.queue(req_surface_set_opaque_region(surf_id, 0))?;
        }
        self.opaque_region_cache = Some(key);
        Ok(())
    }

    /// Unmaps a mapped surface, waits up to `QUIESCE_RELEASE_WAIT` for outstanding
    /// `wl_buffer.release` and pending `DmabufParams` resolutions, destroys all SHM/DMA-BUF
    /// resources and closes their FDs, roundtrips with the compositor, and returns
    /// `(released_slots, status)` where `status` is `0` only if every in-flight DMA-BUF and
    /// pending import confirmed release (otherwise `-libc::ETIMEDOUT` or `-libc::EBUSY`).
    pub fn perform_quiesce(&mut self, ipc_fd: Option<RawFd>) -> Result<(u32, i32), String> {
        let mut pump_err: Option<String> = None;

        // Only detach/unmap if the surface was actually mapped; an unmapped/configured-only
        // surface stays in its valid state without sending a bogus null attach.
        if self.surface_state == SurfaceState::Mapped {
            if let Some(surf_id) = self.surface_id {
                self.surface_state = SurfaceState::Unmapping;
                self.opaque_region_cache = None;
                self.conn.queue(req_surface_attach(surf_id, 0, 0, 0))?;
                self.conn.queue(req_surface_commit(surf_id))?;
            }
        }

        // Convert any pending DMA-BUF params to orphans BEFORE waiting so CREATED destroys
        // the server-side wl_buffer immediately instead of leaking it.
        let mut released = 0u32;
        let shm_slots: Vec<RegisteredShmSlot> = self.shm_slots.drain().map(|(_, s)| s).collect();
        let dmabuf_slots: Vec<RegisteredDmabufSlot> =
            self.dmabuf_slots.drain().map(|(_, s)| s).collect();
        for s in &dmabuf_slots {
            if let DmabufImportState::Pending { params_id } = s.state {
                self.objects
                    .insert(params_id, WlObjectKind::DmabufParams { slot_id: None });
            }
        }

        let release_deadline = Instant::now() + QUIESCE_RELEASE_WAIT;
        let _ = self.conn.flush_bounded(release_deadline);
        while !self.in_flight_buffers.is_empty() || self.has_pending_dmabuf_params() {
            let rem = release_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            match self.pump_wayland_once(ipc_fd, rem) {
                Ok(true) => {}
                Ok(false) => {
                    pump_err = Some("Wayland compositor closed during quiesce".to_string());
                    break;
                }
                Err(e) => {
                    pump_err = Some(e);
                    break;
                }
            }
        }

        let attached_dmabuf_unreleased = !self.in_flight_dmabuf_buffers.is_empty();
        let pending_params_unreleased = self.has_pending_dmabuf_params();
        if attached_dmabuf_unreleased {
            self.unconfirmed_dmabuf_release = true;
        }

        // Always tear down local SHM/DMA-BUF FDs before returning any compositor/pump error.
        for s in shm_slots {
            if let Err(e) = self.destroy_shm_slot_objects(s) {
                if pump_err.is_none() {
                    pump_err = Some(e);
                }
            }
            released += 1;
        }
        for s in dmabuf_slots {
            if let Err(e) = self.destroy_dmabuf_slot_objects(s) {
                if pump_err.is_none() {
                    pump_err = Some(e);
                }
            }
            released += 1;
        }
        self.buffer_to_slot.clear();
        self.in_flight_buffers.clear();
        self.in_flight_dmabuf_buffers.clear();

        if let Some(err) = pump_err {
            return Err(err);
        }

        self.roundtrip(ipc_fd)?;

        if self.surface_state == SurfaceState::Unmapping {
            self.surface_state = SurfaceState::Unmapped;
        }

        let status = if self.unconfirmed_dmabuf_release {
            if attached_dmabuf_unreleased {
                -libc::ETIMEDOUT
            } else {
                -libc::EBUSY
            }
        } else if pending_params_unreleased || self.has_pending_dmabuf_params() {
            -libc::ETIMEDOUT
        } else {
            0
        };
        Ok((released, status))
    }

    pub(super) fn destroy_shm_slot_objects(
        &mut self,
        slot: RegisteredShmSlot,
    ) -> Result<(), String> {
        if let Some(bid) = slot.buffer_id {
            self.buffer_to_slot.remove(&bid);
            self.in_flight_buffers.remove(&bid);
            self.conn.queue(req_buffer_destroy(bid))?;
            self.mark_zombie(bid);
        }
        self.conn.queue(req_shm_pool_destroy(slot.pool_id))?;
        self.mark_zombie(slot.pool_id);
        drop(slot.fd);
        Ok(())
    }

    pub(super) fn destroy_dmabuf_slot_objects(
        &mut self,
        slot: RegisteredDmabufSlot,
    ) -> Result<(), String> {
        match slot.state {
            DmabufImportState::Ready(bid) => {
                self.buffer_to_slot.remove(&bid);
                self.in_flight_buffers.remove(&bid);
                if self.in_flight_dmabuf_buffers.remove(&bid) {
                    self.unconfirmed_dmabuf_release = true;
                }
                self.conn.queue(req_buffer_destroy(bid))?;
                self.mark_zombie(bid);
            }
            DmabufImportState::Pending { params_id } => {
                // Keep params object live as orphan until compositor replies CREATED/FAILED
                // so any server-created wl_buffer is destroyed immediately instead of leaked.
                if matches!(
                    self.objects.get(&params_id),
                    Some(WlObjectKind::DmabufParams { .. })
                ) {
                    self.objects
                        .insert(params_id, WlObjectKind::DmabufParams { slot_id: None });
                }
            }
            DmabufImportState::Failed => {}
        }
        drop(slot.fd);
        Ok(())
    }
}
