/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Backend-agnostic display surface swapchain (opcodes 60..64) and timeline
 * event helpers for kmtl_core_worker_t (zero Vulkan/DRM/Mesa dependencies).
 */
#define _GNU_SOURCE

#include "kmtl_core_worker.h"

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static bool set_extra_copy_disp(const void *src,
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

bool kmtl_core_tex_owned_by_surface(const kmtl_core_worker_t *w, uint64_t tex_handle) {
  if (!w || !w->surfaces_init || tex_handle == 0ULL) return false;
  for (uint32_t i = 0u; i < w->surfaces.count; i++) {
    const kmtl_surface_t *sf = &w->surfaces.items[i];
    for (uint32_t k = 0u; k < sf->drawable_count && k < KMTL_MAX_SWAPCHAIN_DRAWABLES; k++) {
      if (sf->slots[k].tex_handle == tex_handle) return true;
    }
  }
  return false;
}

bool kmtl_core_alloc_surface_drawable_tex(kmtl_core_worker_t *w,
                                          uint32_t client_id,
                                          uint64_t tex_handle,
                                          uint32_t width,
                                          uint32_t height,
                                          uint32_t pixel_format,
                                          bool framebuffer_only,
                                          kmtl_core_texture_t **out_tex) {
  if (out_tex) *out_tex = NULL;
  if (!w || tex_handle == 0ULL || client_id == 0u) return false;

  struct kmtl_texture_desc td;
  memset(&td, 0, sizeof(td));
  td.texture_type = 2u; /* MTLTextureType2D */
  td.pixel_format = pixel_format;
  td.width = width;
  td.height = height;
  td.depth = 1u;
  td.mipmap_level_count = 1u;
  td.sample_count = 1u;
  td.array_length = 1u;
  td.storage_mode = framebuffer_only ? KMTL_STORAGE_MODE_PRIVATE : KMTL_STORAGE_MODE_SHARED;
  td.usage = framebuffer_only ? 0x5u : 0x7u;

  uint32_t bpp = 0u;
  uint64_t total_bytes = 0ULL;
  if (!kmtl_texture_compute_total_bytes(&td, &bpp, &total_bytes)) return false;
  if (total_bytes > w->quotas.max_vram_bytes ||
      w->vram_bytes_live > w->quotas.max_vram_bytes - total_bytes) {
    return false;
  }

  kmtl_gpu_tex_desc_t gtd = {
      .handle = tex_handle,
      .client_id = client_id,
      .desc = td,
      .flags = td.flags,
      .is_alias = false,
      .parent_handle = 0ULL,
      .grant_usage_mask = td.usage,
      .parent_backend_tex = NULL,
  };
  void *btex = NULL;
  if (w->ops->tex_create(w->backend_ctx, &gtd, &btex) != KMTL_OK) return false;

  kmtl_core_tex_shared_t *sh = (kmtl_core_tex_shared_t *)calloc(1u, sizeof(*sh));
  if (!sh) {
    w->ops->tex_destroy(w->backend_ctx, btex);
    return false;
  }
  sh->backend_tex = btex;
  sh->root_handle = tex_handle;
  sh->ref_count = 1u;
  sh->vram_bytes = total_bytes;
  sh->create_desc = td;

  size_t idx = SIZE_MAX;
  for (size_t i = 0u; i < w->textures_cap; i++) {
    if (!w->textures[i].active) { idx = i; break; }
  }
  if (idx == SIZE_MAX) {
    size_t ncap = 0u;
    kmtl_core_texture_t *nt = (kmtl_core_texture_t *)kmtl_safe_grow_array(
        w->textures, w->textures_cap, 32u, sizeof(*nt), &ncap, true);
    if (!nt) {
      w->ops->tex_destroy(w->backend_ctx, btex);
      free(sh);
      return false;
    }
    idx = w->textures_cap;
    w->textures = nt;
    w->textures_cap = ncap;
  }
  w->textures[idx] = (kmtl_core_texture_t){
      .active = true,
      .handle = tex_handle,
      .client_id = client_id,
      .desc = td,
      .flags = td.flags,
      .grant_usage_mask = td.usage,
      .bpp = bpp,
      .total_bytes = total_bytes,
      .is_alias = false,
      .is_view = false,
      .is_surface_drawable = true,
      .is_a8 = (pixel_format == 1u),
      .alias_parent_handle = 0ULL,
      .backend_tex = btex,
      .backing_refcount = (uint32_t *)sh,
  };
  w->vram_bytes_live += total_bytes;
  w->core_stats.textures_created++;
  if (out_tex) *out_tex = &w->textures[idx];
  return true;
}

static void drop_surface_tex_cb(uint64_t tex_handle, void *ctx) {
  kmtl_core_worker_t *w = (kmtl_core_worker_t *)ctx;
  kmtl_core_texture_t *t = kmtl_core_find_texture(w, tex_handle, 0u);
  if (t) kmtl_core_release_texture_slot(w, t);
}

static void fill_surface_info(const kmtl_core_worker_t *w,
                              const kmtl_surface_t *sf,
                              struct kmtl_surface_info *out) {
  memset(out, 0, sizeof(*out));
  if (!sf) return;
  uint32_t dw = (w && w->display_width) ? w->display_width : sf->width;
  uint32_t dh = (w && w->display_height) ? w->display_height : sf->height;
  out->width = sf->width;
  out->height = sf->height;
  out->window_width = dw;
  out->window_height = dh;
  out->scale_milli = 1000u;
  out->pixel_format = sf->pixel_format;
  out->drawable_count = sf->drawable_count;
  out->state_flags = 0u;
}

bool kmtl_core_surface_validate_present_cb(void *ctx,
                                           uint32_t client_id,
                                           uint64_t surface_handle,
                                           uint64_t drawable_id) {
  kmtl_core_worker_t *w = (kmtl_core_worker_t *)ctx;
  if (!w || !w->surfaces_init || surface_handle == 0ULL || drawable_id == 0ULL) return false;
  kmtl_surface_t *sf = kmtl_surface_find(&w->surfaces, surface_handle, client_id);
  if (!sf) return false;
  return kmtl_surface_validate_present(sf, drawable_id, NULL, NULL);
}

void kmtl_core_release_cb_presents(kmtl_core_worker_t *w,
                                   uint32_t client_id,
                                   const uint8_t *cmd_bytes,
                                   size_t cmd_len) {
  if (!w || !w->surfaces_init || !cmd_bytes || cmd_len == 0u) return;
  size_t pos = 0u;
  while (pos + sizeof(struct kmtl_cmd_hdr) <= cmd_len) {
    struct kmtl_cmd_hdr hdr;
    memcpy(&hdr, cmd_bytes + pos, sizeof(hdr));
    if (hdr.size < sizeof(hdr) || hdr.size > cmd_len - pos) break;
    if (hdr.op == KMTL_CMD_PRESENT_DRAWABLE && hdr.size >= sizeof(struct kmtl_cmd_present_drawable)) {
      struct kmtl_cmd_present_drawable pc;
      memcpy(&pc, cmd_bytes + pos, sizeof(pc));
      kmtl_surface_t *sf = kmtl_surface_find(&w->surfaces, pc.surface_handle, client_id);
      if (sf) {
        uint32_t sidx = 0u, sgen = 0u;
        uint64_t th = 0ULL;
        if (kmtl_surface_begin_present(sf, pc.drawable_id, &sidx, &th, &sgen)) {
          (void)kmtl_surface_finish_present(sf, sidx, sgen);
          w->display_present_seq++;
        }
      }
    }
    pos += hdr.size;
  }
}

bool kmtl_core_worker_dispatch_disp(kmtl_core_worker_t *w,
                                    const struct kmtl_req_hdr *req,
                                    const uint8_t *in_buf,
                                    uint32_t in_len,
                                    uint32_t out_cap,
                                    struct kmtl_resp_hdr *out_resp,
                                    uint8_t **out_extra,
                                    size_t *out_extra_len) {
  switch (req->opcode) {
  case KMTL_OP_CREATE_SURFACE: {
    if (!kmtl_core_find_client(w, req->client_id)) { out_resp->status = KMTL_ERR_NOENT; return true; }
    if (!w->surfaces_init || (w->dev_info.feature_flags & KMTL_FEAT_DISPLAY) == 0u) {
      out_resp->status = KMTL_ERR_UNSUPP;
      return true;
    }
    if (in_len < sizeof(struct kmtl_surface_desc) || !in_buf) {
      out_resp->status = KMTL_ERR_INVAL;
      return true;
    }
    struct kmtl_surface_desc sd;
    memcpy(&sd, in_buf, sizeof(sd));
    if (sd.width == 0u) sd.width = w->display_width ? w->display_width : KMTL_DISP_DEF_W;
    if (sd.height == 0u) sd.height = w->display_height ? w->display_height : KMTL_DISP_DEF_H;
    if (sd.pixel_format == 0u) sd.pixel_format = 80u; /* BGRA8Unorm */
    uint32_t dcnt = kmtl_surface_clamp_drawable_count(sd.drawable_count);
    if (sd.width == 0u || sd.height == 0u || sd.width > KMTL_SURFACE_MAX_DIM ||
        sd.height > KMTL_SURFACE_MAX_DIM || !kmtl_surface_valid_pixel_format(sd.pixel_format)) {
      out_resp->status = KMTL_ERR_INVAL;
      return true;
    }
    if (kmtl_surface_count_client(&w->surfaces, req->client_id) >= KMTL_MAX_SURFACES_PER_CLIENT) {
      out_resp->status = KMTL_ERR_NOSPC;
      return true;
    }
    uint64_t shandle = 0ULL;
    if (!kmtl_handle_alloc_next(&w->handles, false, kmtl_core_handle_in_use, w, &shandle)) {
      out_resp->status = KMTL_ERR_NOSPC;
      return true;
    }
    bool fb_only = (sd.flags & KMTL_SURFACE_FLAG_FRAMEBUFFER_ONLY) != 0u;
    bool disp_sync = (sd.flags & KMTL_SURFACE_FLAG_DISPLAY_SYNC) != 0u;
    uint64_t thandles[KMTL_MAX_SWAPCHAIN_DRAWABLES] = {0};
    for (uint32_t k = 0u; k < dcnt; k++) {
      if (!kmtl_handle_alloc_next(&w->handles, false, kmtl_core_handle_in_use, w, &thandles[k]) ||
          !kmtl_core_alloc_surface_drawable_tex(w, req->client_id, thandles[k], sd.width, sd.height,
                                                sd.pixel_format, fb_only, NULL)) {
        for (uint32_t j = 0u; j < k; j++) drop_surface_tex_cb(thandles[j], w);
        out_resp->status = KMTL_ERR_NOMEM;
        return true;
      }
    }
    void *backend_surf = NULL;
    struct kmtl_surface_info binfo;
    memset(&binfo, 0, sizeof(binfo));
    if (kmtl_gpu_backend_ops_has_surface(w->ops)) {
      sd.drawable_count = dcnt;
      int32_t rc = w->ops->surface_create(w->backend_ctx, shandle, req->client_id, &sd, &binfo,
                                          &backend_surf);
      if (rc != KMTL_OK) {
        for (uint32_t j = 0u; j < dcnt; j++) drop_surface_tex_cb(thandles[j], w);
        out_resp->status = rc;
        return true;
      }
    }
    kmtl_surface_t *sf = kmtl_surface_create(&w->surfaces, shandle, req->client_id, sd.width,
                                             sd.height, sd.pixel_format, dcnt, fb_only, disp_sync,
                                             thandles);
    if (!sf) {
      if (backend_surf && kmtl_gpu_backend_ops_has_surface(w->ops)) {
        w->ops->surface_destroy(w->backend_ctx, backend_surf);
      }
      for (uint32_t j = 0u; j < dcnt; j++) drop_surface_tex_cb(thandles[j], w);
      out_resp->status = KMTL_ERR_NOMEM;
      return true;
    }
    sf->user_data = backend_surf;
    struct kmtl_surface_info info;
    fill_surface_info(w, sf, &info);
    if (binfo.window_width > 0u) info.window_width = binfo.window_width;
    if (binfo.window_height > 0u) info.window_height = binfo.window_height;
    if (binfo.scale_milli > 0u) info.scale_milli = binfo.scale_milli;
    out_resp->status = KMTL_OK;
    out_resp->handle = shandle;
    out_resp->arg0 = ((uint64_t)info.width) | (((uint64_t)info.height) << 32);
    out_resp->arg1 = ((uint64_t)info.pixel_format) | (((uint64_t)info.drawable_count) << 32);
    if (out_cap >= sizeof(info)) {
      (void)set_extra_copy_disp(&info, sizeof(info), out_cap, out_resp, out_extra, out_extra_len);
    }
    return true;
  }

  case KMTL_OP_DESTROY_SURFACE: {
    if (!w->surfaces_init || (w->dev_info.feature_flags & KMTL_FEAT_DISPLAY) == 0u) {
      out_resp->status = KMTL_ERR_UNSUPP;
      return true;
    }
    kmtl_surface_t *sf = kmtl_surface_find(&w->surfaces, req->handle, req->client_id);
    if (!sf) { out_resp->status = KMTL_ERR_INVALID_HANDLE; return true; }
    void *bsurf = sf->user_data;
    uint64_t old_tex[KMTL_MAX_SWAPCHAIN_DRAWABLES] = {0};
    uint32_t old_cnt = 0u;
    (void)kmtl_surface_destroy(&w->surfaces, req->handle, req->client_id, old_tex, &old_cnt);
    if (bsurf && kmtl_gpu_backend_ops_has_surface(w->ops)) {
      w->ops->surface_destroy(w->backend_ctx, bsurf);
    }
    for (uint32_t k = 0u; k < old_cnt; k++) drop_surface_tex_cb(old_tex[k], w);
    out_resp->status = KMTL_OK;
    return true;
  }

  case KMTL_OP_CONFIGURE_SURFACE: {
    if (!w->surfaces_init || (w->dev_info.feature_flags & KMTL_FEAT_DISPLAY) == 0u) {
      out_resp->status = KMTL_ERR_UNSUPP;
      return true;
    }
    kmtl_surface_t *sf = kmtl_surface_find(&w->surfaces, req->handle, req->client_id);
    if (!sf) { out_resp->status = KMTL_ERR_INVALID_HANDLE; return true; }
    if (in_len < sizeof(struct kmtl_surface_desc) || !in_buf) {
      out_resp->status = KMTL_ERR_INVAL;
      return true;
    }
    struct kmtl_surface_desc sd;
    memcpy(&sd, in_buf, sizeof(sd));
    if ((sd.flags & KMTL_SURFACE_FLAG_QUERY_ONLY) != 0u) {
      struct kmtl_surface_info info;
      fill_surface_info(w, sf, &info);
      out_resp->status = KMTL_OK;
      out_resp->handle = sf->handle;
      if (out_cap >= sizeof(info)) {
        (void)set_extra_copy_disp(&info, sizeof(info), out_cap, out_resp, out_extra, out_extra_len);
      }
      return true;
    }
    uint32_t nw = sd.width ? sd.width : sf->width;
    uint32_t nh = sd.height ? sd.height : sf->height;
    uint32_t nfmt = sd.pixel_format ? sd.pixel_format : sf->pixel_format;
    uint32_t ndcnt = sd.drawable_count ? kmtl_surface_clamp_drawable_count(sd.drawable_count)
                                       : sf->drawable_count;
    bool nfb = (sd.flags & KMTL_SURFACE_FLAG_FRAMEBUFFER_ONLY) != 0u;
    bool nsync = (sd.flags & KMTL_SURFACE_FLAG_DISPLAY_SYNC) != 0u;
    if (nw > KMTL_SURFACE_MAX_DIM || nh > KMTL_SURFACE_MAX_DIM ||
        !kmtl_surface_valid_pixel_format(nfmt)) {
      out_resp->status = KMTL_ERR_INVAL;
      return true;
    }
    bool need_rebuild = (nw != sf->width || nh != sf->height || nfmt != sf->pixel_format ||
                         ndcnt != sf->drawable_count || nfb != sf->framebuffer_only);
    if (need_rebuild) {
      uint64_t new_tex[KMTL_MAX_SWAPCHAIN_DRAWABLES] = {0};
      for (uint32_t k = 0u; k < ndcnt; k++) {
        if (!kmtl_handle_alloc_next(&w->handles, false, kmtl_core_handle_in_use, w, &new_tex[k]) ||
            !kmtl_core_alloc_surface_drawable_tex(w, req->client_id, new_tex[k], nw, nh, nfmt, nfb,
                                                  NULL)) {
          for (uint32_t j = 0u; j < k; j++) drop_surface_tex_cb(new_tex[j], w);
          out_resp->status = KMTL_ERR_NOMEM;
          return true;
        }
      }
      uint64_t old_tex[KMTL_MAX_SWAPCHAIN_DRAWABLES] = {0};
      uint32_t old_cnt = 0u;
      if (!kmtl_surface_reconfigure(sf, nw, nh, nfmt, ndcnt, nfb, nsync, new_tex, old_tex,
                                    &old_cnt)) {
        for (uint32_t j = 0u; j < ndcnt; j++) drop_surface_tex_cb(new_tex[j], w);
        out_resp->status = KMTL_ERR_INVAL;
        return true;
      }
      for (uint32_t k = 0u; k < old_cnt; k++) drop_surface_tex_cb(old_tex[k], w);
    } else {
      (void)kmtl_surface_reconfigure(sf, nw, nh, nfmt, ndcnt, nfb, nsync, NULL, NULL, NULL);
    }
    struct kmtl_surface_info binfo;
    memset(&binfo, 0, sizeof(binfo));
    if (sf->user_data && kmtl_gpu_backend_ops_has_surface(w->ops)) {
      sd.width = nw;
      sd.height = nh;
      sd.pixel_format = nfmt;
      sd.drawable_count = ndcnt;
      (void)w->ops->surface_configure(w->backend_ctx, sf->user_data, &sd, &binfo);
    }
    struct kmtl_surface_info info;
    fill_surface_info(w, sf, &info);
    if (binfo.window_width > 0u) info.window_width = binfo.window_width;
    if (binfo.window_height > 0u) info.window_height = binfo.window_height;
    out_resp->status = KMTL_OK;
    out_resp->handle = sf->handle;
    if (out_cap >= sizeof(info)) {
      (void)set_extra_copy_disp(&info, sizeof(info), out_cap, out_resp, out_extra, out_extra_len);
    }
    return true;
  }

  case KMTL_OP_ACQUIRE_DRAWABLE: {
    if (!w->surfaces_init || (w->dev_info.feature_flags & KMTL_FEAT_DISPLAY) == 0u) {
      out_resp->status = KMTL_ERR_UNSUPP;
      return true;
    }
    kmtl_surface_t *sf = kmtl_surface_find(&w->surfaces, req->handle, req->client_id);
    if (!sf) { out_resp->status = KMTL_ERR_INVALID_HANDLE; return true; }
    uint32_t slot_idx = 0u;
    uint64_t did = 0ULL, th = 0ULL;
    if (!kmtl_surface_acquire(sf, &slot_idx, &did, &th)) {
      out_resp->status = KMTL_ERR_BUSY;
      return true;
    }
    struct kmtl_drawable_info di = {
        .drawable_id = did,
        .texture_handle = th,
        .width = sf->width,
        .height = sf->height,
        .pixel_format = sf->pixel_format,
        .state_flags = 0u,
    };
    if (sf->user_data && kmtl_gpu_backend_ops_has_surface(w->ops)) {
      kmtl_core_texture_t *t = kmtl_core_find_texture(w, th, req->client_id);
      if (!t || !t->backend_tex) {
        (void)kmtl_surface_discard(sf, did);
        out_resp->status = KMTL_ERR_INVALID_HANDLE;
        return true;
      }
      void *btex = t->backend_tex;
      int32_t rc = w->ops->surface_acquire(w->backend_ctx, sf->user_data, did, th, &di, &btex);
      if (rc != KMTL_OK) {
        (void)kmtl_surface_discard(sf, did);
        out_resp->status = rc;
        return true;
      }
    }
    out_resp->status = KMTL_OK;
    out_resp->handle = did;
    out_resp->arg0 = th;
    out_resp->arg1 = ((uint64_t)sf->width) | (((uint64_t)sf->height) << 32);
    if (out_cap >= sizeof(di)) {
      (void)set_extra_copy_disp(&di, sizeof(di), out_cap, out_resp, out_extra, out_extra_len);
    }
    return true;
  }

  case KMTL_OP_PRESENT_DRAWABLE: {
    if (!w->surfaces_init || (w->dev_info.feature_flags & KMTL_FEAT_DISPLAY) == 0u) {
      out_resp->status = KMTL_ERR_UNSUPP;
      return true;
    }
    kmtl_surface_t *sf = kmtl_surface_find(&w->surfaces, req->handle, req->client_id);
    if (!sf) { out_resp->status = KMTL_ERR_INVALID_HANDLE; return true; }
    if (in_len < sizeof(struct kmtl_present_req) || !in_buf) {
      out_resp->status = KMTL_ERR_INVAL;
      return true;
    }
    struct kmtl_present_req pr;
    memcpy(&pr, in_buf, sizeof(pr));
    if ((pr.flags & KMTL_PRESENT_FLAG_DISCARD) != 0u) {
      if (!kmtl_surface_discard(sf, pr.drawable_id)) {
        out_resp->status = KMTL_ERR_INVAL;
        return true;
      }
      out_resp->status = KMTL_OK;
      return true;
    }
    bool direct_tex = (pr.drawable_id == 0ULL && req->arg0 != 0ULL);
    uint32_t sidx = 0u, sgen = 0u;
    uint64_t th = 0ULL;
    if (direct_tex) {
      th = req->arg0;
      kmtl_core_texture_t *t = kmtl_core_find_texture(w, th, req->client_id);
      if (!t) { out_resp->status = KMTL_ERR_INVALID_HANDLE; return true; }
      kmtl_tex_aspect_info_t ai;
      if (t->desc.texture_type != 2u || t->desc.sample_count > 1u ||
          t->desc.width == 0u || t->desc.height == 0u ||
          !kmtl_pixfmt_aspect_info(t->desc.pixel_format, &ai) ||
          ai.is_depth || ai.is_stencil || ai.is_compressed || ai.is_ycbcr_2p) {
        out_resp->status = KMTL_ERR_INVAL;
        return true;
      }
    } else if (!kmtl_surface_begin_present(sf, pr.drawable_id, &sidx, &th, &sgen)) {
      out_resp->status = KMTL_ERR_INVAL;
      return true;
    }
    int32_t prc = KMTL_OK;
    if (sf->user_data && kmtl_gpu_backend_ops_has_surface(w->ops)) {
      prc = w->ops->surface_present(w->backend_ctx, sf->user_data, &pr, direct_tex ? th : 0ULL);
    }
    if (!direct_tex) (void)kmtl_surface_finish_present(sf, sidx, sgen);
    if (prc != KMTL_OK) {
      out_resp->status = prc;
      return true;
    }
    w->display_present_seq++;
    out_resp->status = KMTL_OK;
    out_resp->arg0 = w->display_present_seq;
    return true;
  }

  default:
    return false;
  }
}

static bool wait_for_rpc_or_retire_core(kmtl_core_worker_t *w, int sock_fd) {
  while (w->inflight_count > 0u) {
    kmtl_core_retire_completions(w);
    if (w->inflight_count == 0u) break;

    struct pollfd pfds[2];
    nfds_t nfds = 1u;
    pfds[0] = (struct pollfd){.fd = sock_fd, .events = POLLIN, .revents = 0};
    if (w->rt_info.completion_fd >= 0) {
      pfds[nfds++] =
          (struct pollfd){.fd = w->rt_info.completion_fd, .events = POLLIN, .revents = 0};
    }

    uint64_t now = kmtl_monotonic_ns();
    uint64_t age_ns = (now >= w->last_submit_ns) ? (now - w->last_submit_ns) : 0ULL;
#if defined(__linux__)
    struct timespec ts = {.tv_sec = 0, .tv_nsec = 1000000L};
    if (age_ns < 500000ULL) ts.tv_nsec = 5000L;
    else if (age_ns < 5000000ULL) ts.tv_nsec = 25000L;
    else if (age_ns < 25000000ULL) ts.tv_nsec = 100000L;
    int pr = ppoll(pfds, nfds, &ts, NULL);
#else
    (void)age_ns;
    int pr = poll(pfds, nfds, 1);
#endif
    if (pr < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (pr > 0) {
      if (nfds > 1u && (pfds[1].revents & POLLIN) != 0) {
        kmtl_core_retire_completions(w);
      }
      if ((pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0) break;
    }
  }
  return true;
}

bool kmtl_core_worker_serve_fd(kmtl_core_worker_t *w, int sock_fd) {
  if (!w || sock_fd < 0) return false;
  for (;;) {
    if (w->inflight_count > 0u && !wait_for_rpc_or_retire_core(w, sock_fd)) {
      break;
    }
    uint8_t frame_hdr[KMTL_WIRE_REQ_FRAME_HDR_LEN];
    int passed_fd = -1;
    if (!kmtl_recv_frame_header(sock_fd, frame_hdr, sizeof(frame_hdr), &passed_fd)) {
      break;
    }
    uint8_t frame_kind = frame_hdr[0];
    if (frame_kind != KMTL_FRAME_CHECKPOINT_FD &&
        frame_kind != KMTL_FRAME_RESTORE_FD &&
        frame_kind != KMTL_FRAME_GUEST_RPC_FD &&
        passed_fd >= 0) {
      close(passed_fd);
      passed_fd = -1;
    }
    struct kmtl_req_hdr req;
    uint32_t in_len = 0u;
    uint32_t out_cap = 0u;
    memcpy(&req, frame_hdr + 1u, sizeof(req));
    memcpy(&in_len, frame_hdr + 1u + sizeof(req), sizeof(in_len));
    memcpy(&out_cap, frame_hdr + 1u + sizeof(req) + 4u, sizeof(out_cap));

    uint32_t max_in = (w->quotas.max_rpc_bytes > 0u && w->quotas.max_rpc_bytes < KMTL_MAX_IN_PAYLOAD)
                          ? w->quotas.max_rpc_bytes
                          : KMTL_MAX_IN_PAYLOAD;
    if (in_len > max_in) {
      if (passed_fd >= 0) close(passed_fd);
      if ((uint64_t)in_len > (uint64_t)KMTL_MAX_IN_PAYLOAD * 2ULL ||
          !kmtl_drain_fd_bytes(sock_fd, (size_t)in_len, w->quotas.drain_timeout_ms)) {
        return false;
      }
      struct kmtl_resp_hdr err_resp;
      memset(&err_resp, 0, sizeof(err_resp));
      err_resp.status = KMTL_ERR_INVAL;
      if (!kmtl_send_resp_frame(sock_fd, &err_resp, NULL, 0u)) return false;
      continue;
    }
    uint8_t *in_buf = NULL;
    if (in_len > 0u) {
      if (!kmtl_read_full_incremental(sock_fd, (size_t)in_len, w->quotas.drain_timeout_ms,
                                      &in_buf)) {
        if (passed_fd >= 0) close(passed_fd);
        return false;
      }
    }
    struct kmtl_resp_hdr resp;
    uint8_t *extra = NULL;
    size_t extra_len = 0u;
    bool ok = kmtl_core_worker_dispatch(w, frame_kind, &req, in_buf, in_len, out_cap, &passed_fd,
                                        &resp, &extra, &extra_len);
    free(in_buf);
    if (passed_fd >= 0) close(passed_fd);
    if (!ok) {
      free(extra);
      return false;
    }
    bool sent = kmtl_send_resp_frame(sock_fd, &resp, extra, extra_len);
    free(extra);
    if (!sent || w->fatal_error) return false;
  }
  return true;
}
