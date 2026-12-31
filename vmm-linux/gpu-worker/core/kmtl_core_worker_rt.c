/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host-authoritative monotonic synthetic GPU VA allocator, acceleration
 * structure RPCs (90..92), and guest-pages DMA-BUF buffer creation (15) for
 * kmtl_core_worker_t (zero Vulkan/DRM/Mesa dependencies).
 */
#include "kmtl_core_worker.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static uint64_t align_up_va_u64(uint64_t v, uint64_t a) {
  if (a <= 1ULL) return v;
  uint64_t r = v % a;
  if (r == 0ULL) return v;
  if (v > UINT64_MAX - (a - r)) return 0ULL;
  return v + (a - r);
}

bool kmtl_core_va_alloc(kmtl_core_worker_t *w, uint64_t requested_len, uint64_t *out_va) {
  if (!w || !out_va || requested_len == 0ULL) return false;
  if (w->va_next < KMTL_CORE_GUEST_VA_BASE) w->va_next = KMTL_CORE_GUEST_VA_BASE;
  uint64_t aligned = align_up_va_u64(requested_len, KMTL_CORE_GUEST_VA_GUARD);
  if (aligned == 0ULL || aligned > UINT64_MAX - KMTL_CORE_GUEST_VA_GUARD) return false;
  uint64_t stride = aligned + KMTL_CORE_GUEST_VA_GUARD;
  if (w->va_next >= KMTL_CORE_GUEST_VA_LIMIT ||
      stride > KMTL_CORE_GUEST_VA_LIMIT - w->va_next) {
    return false;
  }
  *out_va = w->va_next;
  w->va_next += stride;
  return true;
}

void kmtl_core_va_bump(kmtl_core_worker_t *w, uint64_t guest_va, uint64_t requested_len) {
  if (!w || guest_va < KMTL_CORE_GUEST_VA_BASE || guest_va >= KMTL_CORE_GUEST_VA_LIMIT) return;
  uint64_t aligned = align_up_va_u64(requested_len ? requested_len : KMTL_CORE_GUEST_VA_GUARD,
                                     KMTL_CORE_GUEST_VA_GUARD);
  if (aligned == 0ULL || aligned > UINT64_MAX - KMTL_CORE_GUEST_VA_GUARD) return;
  uint64_t stride = aligned + KMTL_CORE_GUEST_VA_GUARD;
  if (stride > KMTL_CORE_GUEST_VA_LIMIT - guest_va) return;
  uint64_t end = guest_va + stride;
  if (end > w->va_next) w->va_next = end;
}

kmtl_core_accel_t *kmtl_core_find_accel(kmtl_core_worker_t *w, uint64_t handle, uint32_t cid) {
  if (!w || handle == 0ULL) return NULL;
  for (size_t i = 0u; i < w->accels_cap; i++) {
    if (w->accels[i].active && w->accels[i].handle == handle &&
        (cid == 0u || w->accels[i].client_id == cid)) {
      return &w->accels[i];
    }
  }
  return NULL;
}

static uint32_t count_client_accels(const kmtl_core_worker_t *w, uint32_t cid) {
  uint32_t n = 0u;
  for (size_t i = 0u; i < w->accels_cap; i++) {
    if (w->accels[i].active && w->accels[i].client_id == cid) n++;
  }
  return n;
}

static uint32_t count_client_bufs_rt(const kmtl_core_worker_t *w, uint32_t cid) {
  uint32_t n = 0u;
  for (size_t i = 0u; i < w->buffers_cap; i++) {
    if (w->buffers[i].active && w->buffers[i].client_id == cid) n++;
  }
  return n;
}

static void drop_client_surface_tex(uint64_t tex_handle, void *ctx) {
  kmtl_core_worker_t *w = (kmtl_core_worker_t *)ctx;
  kmtl_core_texture_t *t = kmtl_core_find_texture(w, tex_handle, 0u);
  if (t) kmtl_core_release_texture_slot(w, t);
}

void kmtl_core_release_client_disp_rt(kmtl_core_worker_t *w, uint32_t cid) {
  if (!w) return;
  if (w->surfaces_init) {
    for (uint32_t i = 0u; i < w->surfaces.count; i++) {
      if (w->surfaces.items[i].client_id == cid && w->surfaces.items[i].user_data &&
          kmtl_gpu_backend_ops_has_surface(w->ops)) {
        w->ops->surface_destroy(w->backend_ctx, w->surfaces.items[i].user_data);
        w->surfaces.items[i].user_data = NULL;
      }
    }
    kmtl_surface_close_client(&w->surfaces, cid, drop_client_surface_tex, w);
  }
  for (size_t i = 0u; i < w->events_cap; i++) {
    if (w->events[i].active && w->events[i].client_id == cid) {
      memset(&w->events[i], 0, sizeof(w->events[i]));
    }
  }
  for (size_t i = 0u; i < w->accels_cap; i++) {
    if (w->accels[i].active && w->accels[i].client_id == cid) {
      if (w->accels[i].backend_accel && kmtl_gpu_backend_ops_has_accel(w->ops)) {
        w->ops->accel_destroy(w->backend_ctx, w->accels[i].backend_accel);
      }
      if (w->vram_bytes_live >= w->accels[i].size_bytes) {
        w->vram_bytes_live -= w->accels[i].size_bytes;
      }
      memset(&w->accels[i], 0, sizeof(w->accels[i]));
    }
  }
}

void kmtl_core_reset_disp_rt(kmtl_core_worker_t *w) {
  if (!w) return;
  if (w->surfaces_init) {
    for (uint32_t i = 0u; i < w->surfaces.count; i++) {
      if (w->surfaces.items[i].user_data && kmtl_gpu_backend_ops_has_surface(w->ops)) {
        w->ops->surface_destroy(w->backend_ctx, w->surfaces.items[i].user_data);
        w->surfaces.items[i].user_data = NULL;
      }
    }
    kmtl_surface_table_clear(&w->surfaces);
  }
  for (size_t i = 0u; i < w->events_cap; i++) {
    memset(&w->events[i], 0, sizeof(w->events[i]));
  }
  for (size_t i = 0u; i < w->accels_cap; i++) {
    if (w->accels[i].active) {
      if (w->accels[i].backend_accel && kmtl_gpu_backend_ops_has_accel(w->ops)) {
        w->ops->accel_destroy(w->backend_ctx, w->accels[i].backend_accel);
      }
      memset(&w->accels[i], 0, sizeof(w->accels[i]));
    }
  }
  w->va_next = KMTL_CORE_GUEST_VA_BASE;
  w->display_present_seq = 0ULL;
}

void kmtl_core_destroy_disp_rt(kmtl_core_worker_t *w, bool clean_backend) {
  if (!w) return;
  if (w->surfaces_init) {
    if (clean_backend && kmtl_gpu_backend_ops_has_surface(w->ops)) {
      for (uint32_t i = 0u; i < w->surfaces.count; i++) {
        if (w->surfaces.items[i].user_data) {
          w->ops->surface_destroy(w->backend_ctx, w->surfaces.items[i].user_data);
          w->surfaces.items[i].user_data = NULL;
        }
      }
    }
    kmtl_surface_table_destroy(&w->surfaces);
    w->surfaces_init = false;
  }
  free(w->events);
  w->events = NULL;
  w->events_cap = 0u;
  free(w->accels);
  w->accels = NULL;
  w->accels_cap = 0u;
}

static bool set_extra_copy_rt(const void *src,
                              size_t len,
                              uint32_t out_cap,
                              struct kmtl_resp_hdr *resp,
                              uint8_t **out_extra,
                              size_t *out_extra_len) {
  if (len == 0u) {
    resp->extra_len = 0u;
    return true;
  }
  if (len > (size_t)out_cap) {
    resp->status = KMTL_ERR_NOSPC;
    resp->extra_len = 0u;
    return false;
  }
  uint8_t *buf = (uint8_t *)malloc(len);
  if (!buf) {
    resp->status = KMTL_ERR_NOMEM;
    resp->extra_len = 0u;
    return false;
  }
  memcpy(buf, src, len);
  resp->extra_len = (uint32_t)len;
  *out_extra = buf;
  *out_extra_len = len;
  return true;
}

bool kmtl_core_worker_dispatch_rt(kmtl_core_worker_t *w,
                                  uint8_t frame_kind,
                                  const struct kmtl_req_hdr *req,
                                  const uint8_t *in_buf,
                                  uint32_t in_len,
                                  uint32_t out_cap,
                                  int *passed_fd_io,
                                  struct kmtl_resp_hdr *out_resp,
                                  uint8_t **out_extra,
                                  size_t *out_extra_len) {
  switch (req->opcode) {
  case KMTL_OP_CREATE_BUFFER_GUEST_PAGES: {
    kmtl_core_client_t *c = kmtl_core_find_client(w, req->client_id);
    if (!c) { out_resp->status = KMTL_ERR_NOENT; return true; }
    if ((w->dev_info.feature_flags & KMTL_FEAT_GUEST_DMABUF) == 0u ||
        (c->client_caps & KMTL_CLIENT_CAP_GUEST_DMABUF) == 0ULL ||
        frame_kind != KMTL_FRAME_GUEST_RPC_FD || !passed_fd_io || *passed_fd_io < 0) {
      out_resp->status = KMTL_ERR_UNSUPP;
      return true;
    }
    if (count_client_bufs_rt(w, req->client_id) >= w->quotas.max_buffers_per_client) {
      out_resp->status = KMTL_ERR_NOSPC;
      return true;
    }
    if (!in_buf || in_len < sizeof(struct kmtl_create_buffer_guest_pages_req)) {
      out_resp->status = KMTL_ERR_INVAL;
      return true;
    }
    struct kmtl_create_buffer_guest_pages_req gr;
    memcpy(&gr, in_buf, sizeof(gr));
    uint64_t mapped_bytes = req->arg0;
    uint64_t guard_bytes = req->arg1;
    if (gr.reserved != 0u || gr.length == 0ULL || gr.length > w->dev_info.max_buffer_length ||
        (gr.page_size != 4096u && gr.page_size != 16384u) || gr.page_offset >= gr.page_size ||
        mapped_bytes == 0ULL || gr.length > mapped_bytes ||
        (uint64_t)gr.page_offset > mapped_bytes - gr.length) {
      out_resp->status = KMTL_ERR_INVAL;
      return true;
    }
    uint64_t handle = 0ULL;
    if (!kmtl_handle_alloc_next(&w->handles, true, kmtl_core_handle_in_use, w, &handle)) {
      out_resp->status = KMTL_ERR_NOSPC;
      return true;
    }
    uint64_t guest_va = 0ULL;
    if (!kmtl_core_va_alloc(w, gr.length, &guest_va)) {
      out_resp->status = KMTL_ERR_NOSPC;
      return true;
    }
    int dmabuf_fd = *passed_fd_io;
    kmtl_gpu_buf_desc_t bdesc = {
        .handle = handle,
        .client_id = req->client_id,
        .requested_len = gr.length,
        .aligned_len = gr.length,
        .resource_options = gr.options,
        .shm_offset = KMTL_SHM_OFFSET_NONE,
        .shm_len = 0ULL,
        .is_private = false,
        .is_guest_dmabuf = true,
        .dmabuf_fd = dmabuf_fd,
        .guest_page_offset = gr.page_offset,
        .guest_va = guest_va,
        .dmabuf_total_bytes = mapped_bytes,
        .dmabuf_guard_bytes = guard_bytes,
    };
    void *backend_buf = NULL;
    int32_t rc = w->ops->buf_create(w->backend_ctx, &bdesc, &backend_buf);
    if (rc != KMTL_OK) {
      out_resp->status = rc;
      return true;
    }
    /* Backend consumed or dup'd the FD; caller closes *passed_fd_io if still >= 0. */
    size_t idx = SIZE_MAX;
    for (size_t i = 0u; i < w->buffers_cap; i++) {
      if (!w->buffers[i].active) { idx = i; break; }
    }
    if (idx == SIZE_MAX) {
      size_t ncap = 0u;
      kmtl_core_buffer_t *nb = (kmtl_core_buffer_t *)kmtl_safe_grow_array(
          w->buffers, w->buffers_cap, 32u, sizeof(*nb), &ncap, true);
      if (!nb) {
        w->ops->buf_destroy(w->backend_ctx, backend_buf);
        out_resp->status = KMTL_ERR_NOMEM;
        return true;
      }
      idx = w->buffers_cap;
      w->buffers = nb;
      w->buffers_cap = ncap;
    }
    w->buffers[idx] = (kmtl_core_buffer_t){
        .active = true,
        .handle = handle,
        .client_id = req->client_id,
        .resource_options = gr.options,
        .shm_offset = KMTL_SHM_OFFSET_NONE,
        .shm_len = 0ULL,
        .aligned_len = gr.length,
        .requested_len = gr.length,
        .guest_va = guest_va,
        .gpu_write_gen = 1ULL,
        .is_private = false,
        .is_guest_dmabuf = true,
        .backend_buf = backend_buf,
    };
    w->core_stats.buffers_created++;
    out_resp->status = KMTL_OK;
    out_resp->handle = handle;
    out_resp->arg0 = KMTL_SHM_OFFSET_NONE;
    out_resp->arg1 = gr.length;
    if ((c->client_caps & KMTL_CLIENT_CAP_GPU_ADDRESS) != 0ULL &&
        out_cap >= sizeof(struct kmtl_gpu_address_resp)) {
      struct kmtl_gpu_address_resp gva = {.guest_va = guest_va, .reserved = 0ULL};
      (void)set_extra_copy_rt(&gva, sizeof(gva), out_cap, out_resp, out_extra, out_extra_len);
    }
    return true;
  }

  case KMTL_OP_GET_ACCEL_BUILD_SIZES: {
    if (!kmtl_core_find_client(w, req->client_id)) { out_resp->status = KMTL_ERR_NOENT; return true; }
    if ((w->dev_info.feature_flags & KMTL_FEAT_RAYTRACING) == 0u ||
        !kmtl_gpu_backend_ops_has_accel(w->ops)) {
      out_resp->status = KMTL_ERR_UNSUPP;
      return true;
    }
    if (!in_buf || in_len < sizeof(struct kmtl_accel_build_desc)) {
      out_resp->status = KMTL_ERR_INVAL;
      return true;
    }
    struct kmtl_accel_build_desc bd;
    memcpy(&bd, in_buf, sizeof(bd));
    const struct kmtl_accel_tri_geom *geoms = NULL;
    if (bd.kind == KMTL_AS_KIND_BOTTOM) {
      if (bd.geometry_count == 0u || bd.geometry_count > KMTL_MAX_AS_GEOMETRIES) {
        out_resp->status = KMTL_ERR_INVAL;
        return true;
      }
      size_t need = sizeof(bd) + (size_t)bd.geometry_count * sizeof(struct kmtl_accel_tri_geom);
      if (in_len < need) { out_resp->status = KMTL_ERR_INVAL; return true; }
      geoms = (const struct kmtl_accel_tri_geom *)(in_buf + sizeof(bd));
    } else if (bd.kind == KMTL_AS_KIND_TOP) {
      if (bd.instance_count > KMTL_MAX_AS_INSTANCES) {
        out_resp->status = KMTL_ERR_INVAL;
        return true;
      }
    } else {
      out_resp->status = KMTL_ERR_INVAL;
      return true;
    }
    struct kmtl_accel_sizes sizes;
    memset(&sizes, 0, sizeof(sizes));
    int32_t rc = w->ops->accel_build_sizes(w->backend_ctx, &bd, geoms, &sizes);
    if (rc != KMTL_OK) { out_resp->status = rc; return true; }
    out_resp->status = KMTL_OK;
    out_resp->arg0 = sizes.acceleration_structure_size;
    out_resp->arg1 = sizes.build_scratch_size;
    if (out_cap >= sizeof(sizes)) {
      (void)set_extra_copy_rt(&sizes, sizeof(sizes), out_cap, out_resp, out_extra, out_extra_len);
    }
    return true;
  }

  case KMTL_OP_CREATE_ACCEL_STRUCT: {
    kmtl_core_client_t *c = kmtl_core_find_client(w, req->client_id);
    if (!c) { out_resp->status = KMTL_ERR_NOENT; return true; }
    if ((w->dev_info.feature_flags & KMTL_FEAT_RAYTRACING) == 0u ||
        !kmtl_gpu_backend_ops_has_accel(w->ops)) {
      out_resp->status = KMTL_ERR_UNSUPP;
      return true;
    }
    if (count_client_accels(w, req->client_id) >= KMTL_MAX_ACCEL_STRUCTS_PER_CLIENT) {
      out_resp->status = KMTL_ERR_NOSPC;
      return true;
    }
    uint64_t sz = req->arg0;
    if (sz == 0ULL || sz > w->quotas.max_vram_bytes ||
        w->vram_bytes_live > w->quotas.max_vram_bytes - sz) {
      out_resp->status = (sz == 0ULL) ? KMTL_ERR_INVAL : KMTL_ERR_NOMEM;
      return true;
    }
    uint64_t handle = 0ULL;
    if (!kmtl_handle_alloc_next(&w->handles, false, kmtl_core_handle_in_use, w, &handle)) {
      out_resp->status = KMTL_ERR_NOSPC;
      return true;
    }
    uint64_t guest_va = 0ULL;
    if (!kmtl_core_va_alloc(w, sz, &guest_va)) {
      out_resp->status = KMTL_ERR_NOSPC;
      return true;
    }
    void *baccel = NULL;
    int32_t rc = w->ops->accel_create(w->backend_ctx, handle, req->client_id, sz, guest_va,
                                      &baccel);
    if (rc != KMTL_OK) { out_resp->status = rc; return true; }
    size_t idx = SIZE_MAX;
    for (size_t i = 0u; i < w->accels_cap; i++) {
      if (!w->accels[i].active) { idx = i; break; }
    }
    if (idx == SIZE_MAX) {
      size_t ncap = 0u;
      kmtl_core_accel_t *na = (kmtl_core_accel_t *)kmtl_safe_grow_array(
          w->accels, w->accels_cap, 16u, sizeof(*na), &ncap, true);
      if (!na) {
        w->ops->accel_destroy(w->backend_ctx, baccel);
        out_resp->status = KMTL_ERR_NOMEM;
        return true;
      }
      idx = w->accels_cap;
      w->accels = na;
      w->accels_cap = ncap;
    }
    w->accels[idx] = (kmtl_core_accel_t){
        .active = true,
        .handle = handle,
        .client_id = req->client_id,
        .size_bytes = sz,
        .guest_va = guest_va,
        .backend_accel = baccel,
    };
    w->vram_bytes_live += sz;
    out_resp->status = KMTL_OK;
    out_resp->handle = handle;
    out_resp->arg0 = guest_va;
    out_resp->arg1 = sz;
    if ((c->client_caps & KMTL_CLIENT_CAP_GPU_ADDRESS) != 0ULL &&
        out_cap >= sizeof(struct kmtl_gpu_address_resp)) {
      struct kmtl_gpu_address_resp gva = {.guest_va = guest_va, .reserved = 0ULL};
      (void)set_extra_copy_rt(&gva, sizeof(gva), out_cap, out_resp, out_extra, out_extra_len);
    }
    return true;
  }

  case KMTL_OP_DESTROY_ACCEL_STRUCT: {
    if ((w->dev_info.feature_flags & KMTL_FEAT_RAYTRACING) == 0u ||
        !kmtl_gpu_backend_ops_has_accel(w->ops)) {
      out_resp->status = KMTL_ERR_UNSUPP;
      return true;
    }
    kmtl_core_accel_t *a = kmtl_core_find_accel(w, req->handle, req->client_id);
    if (!a) { out_resp->status = KMTL_ERR_INVALID_HANDLE; return true; }
    if (a->backend_accel && kmtl_gpu_backend_ops_has_accel(w->ops)) {
      w->ops->accel_destroy(w->backend_ctx, a->backend_accel);
    }
    if (w->vram_bytes_live >= a->size_bytes) w->vram_bytes_live -= a->size_bytes;
    memset(a, 0, sizeof(*a));
    out_resp->status = KMTL_OK;
    return true;
  }

  default:
    return false;
  }
}

void kmtl_core_iosurf_drop_cb(void *backing, void *ctx) {
  kmtl_core_worker_t *w = (kmtl_core_worker_t *)ctx;
  kmtl_core_tex_shared_t *sh = (kmtl_core_tex_shared_t *)backing;
  if (!w || !sh) return;
  if (sh->ref_count > 1u) {
    sh->ref_count--;
    return;
  }
  if (sh->backend_tex && w->ops && w->backend_ctx) {
    w->ops->tex_destroy(w->backend_ctx, sh->backend_tex);
  }
  if (w->vram_bytes_live >= sh->vram_bytes) w->vram_bytes_live -= sh->vram_bytes;
  free(sh);
}

void kmtl_core_release_texture_slot(kmtl_core_worker_t *w, kmtl_core_texture_t *t) {
  if (!t || !t->active) return;
  if (w->iosurfaces.initialized) {
    kido_vk_iosurf_release_handle(&w->iosurfaces, t->handle, kmtl_core_iosurf_drop_cb, w);
  }
  kmtl_core_tex_shared_t *sh = (kmtl_core_tex_shared_t *)t->backing_refcount;
  if (sh) {
    if (t->backend_tex && t->backend_tex != sh->backend_tex && w->ops && w->backend_ctx) {
      w->ops->tex_destroy(w->backend_ctx, t->backend_tex);
    }
    kmtl_core_iosurf_drop_cb(sh, w);
  } else if (t->backend_tex && w->ops && w->backend_ctx) {
    w->ops->tex_destroy(w->backend_ctx, t->backend_tex);
    if (w->vram_bytes_live >= t->total_bytes) w->vram_bytes_live -= t->total_bytes;
  }
  w->core_stats.textures_destroyed++;
  memset(t, 0, sizeof(*t));
}
