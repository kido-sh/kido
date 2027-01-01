/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "vk_seamless.h"

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#if defined(__linux__)
#include <linux/dma-buf.h>
#include <sys/vfs.h>
#ifndef DMA_BUF_MAGIC
#define DMA_BUF_MAGIC 0x444d4142UL
#endif
#endif

enum {
  KIDO_SEAMLESS_MAX_SCM_FDS_DRAIN = 8u,
};

bool kido_vk_coh_fourcc_supported(uint32_t drm_fourcc) {
  return drm_fourcc == KIDO_SEAMLESS_DRM_FORMAT_ARGB8888 ||
         drm_fourcc == KIDO_SEAMLESS_DRM_FORMAT_XRGB8888;
}

void kido_vk_coh_init_resp(kido_vk_coh_resp_t *resp,
                           uint16_t op,
                           uint32_t seq,
                           int32_t status) {
  if (!resp) return;
  memset(resp, 0, sizeof(*resp));
  resp->magic = KIDO_SEAMLESS_MAGIC;
  resp->version = KIDO_SEAMLESS_VERSION;
  resp->op = op;
  resp->seq = seq;
  resp->status = status;
}

static int32_t validate_dst_layout(const kido_vk_coh_req_t *req) {
  if (req->dmabuf_cookie == 0ULL) return -EINVAL;
  if (req->dst_width == 0u || req->dst_width > KIDO_SEAMLESS_MAX_DIM) return -EINVAL;
  if (req->dst_height == 0u || req->dst_height > KIDO_SEAMLESS_MAX_DIM) return -EINVAL;
  if (!kido_vk_coh_fourcc_supported(req->drm_fourcc)) return -EINVAL;
  if (req->drm_modifier == KIDO_SEAMLESS_DRM_MOD_INVALID) return -EINVAL;

  uint64_t min_stride = (uint64_t)req->dst_width * 4ULL;
  if ((uint64_t)req->dst_stride < min_stride) return -EINVAL;
  if (req->drm_modifier == KIDO_SEAMLESS_DRM_MOD_LINEAR && (req->dst_stride & 3u) != 0u) {
    return -EINVAL;
  }
  uint64_t total_bytes = (uint64_t)req->dst_stride * (uint64_t)req->dst_height;
  if (total_bytes == 0ULL || total_bytes > KIDO_SEAMLESS_MAX_IMAGE_BYTES) return -EINVAL;
  return 0;
}

int32_t kido_vk_coh_validate_req(const kido_vk_coh_req_t *req, bool has_fd) {
  if (!req) return -EINVAL;
  if (req->magic != KIDO_SEAMLESS_MAGIC || req->version != KIDO_SEAMLESS_VERSION) {
    return -EINVAL;
  }

  switch (req->op) {
  case KIDO_SEAMLESS_OP_PING:
  case KIDO_SEAMLESS_OP_POLL_DISPLAY:
    if (req->flags != 0u || has_fd) return -EINVAL;
    return 0;

  case KIDO_SEAMLESS_OP_EVICT_DMABUF:
    if (req->flags != 0u || has_fd || req->dmabuf_cookie == 0ULL) return -EINVAL;
    return 0;

  case KIDO_SEAMLESS_OP_REGISTER_DMABUF:
    if (req->flags != 0u || !has_fd) return -EINVAL;
    return validate_dst_layout(req);

  case KIDO_SEAMLESS_OP_BLIT_IOSURFACE: {
    uint32_t low_flags = req->flags & 0xFFFFu;
    uint16_t corner_radius = kido_vk_coh_req_corner_radius(req->flags);
    if ((low_flags & ~KIDO_SEAMLESS_REQ_FLAG_VALID_BITS) != 0u) return -EINVAL;
    if ((low_flags & KIDO_SEAMLESS_REQ_FLAG_ROUNDED_MASK) == 0u) {
      if (corner_radius != 0u) return -EINVAL;
    } else {
      if (corner_radius > KIDO_SEAMLESS_MAX_CORNER_RADIUS) return -EINVAL;
      if (corner_radius > 0u && req->drm_fourcc != KIDO_SEAMLESS_DRM_FORMAT_ARGB8888) {
        return -EINVAL;
      }
    }
    return validate_dst_layout(req);
  }

  default:
    return -EINVAL;
  }
}

static inline float matte_clampf(float x, float hi) {
  return fminf(fmaxf(x, 0.0f), hi);
}

static bool matte_validate_body_and_apron(uint32_t dst_w,
                                          uint32_t dst_h,
                                          uint32_t body_x,
                                          uint32_t body_y,
                                          uint32_t body_w,
                                          uint32_t body_h,
                                          float r_tl,
                                          float r_tr,
                                          float r_br,
                                          float r_bl,
                                          float apron_r,
                                          float apron_g,
                                          float apron_b,
                                          uint32_t flags) {
  if (body_w == 0u || body_h == 0u || body_x >= dst_w || body_y >= dst_h ||
      body_w > dst_w - body_x || body_h > dst_h - body_y) {
    return false;
  }
  if (!isfinite(r_tl) || !isfinite(r_tr) || !isfinite(r_br) || !isfinite(r_bl)) {
    return false;
  }
  if (!(apron_r >= 0.0f && apron_r <= 1.0f &&
        apron_g >= 0.0f && apron_g <= 1.0f &&
        apron_b >= 0.0f && apron_b <= 1.0f)) {
    return false;
  }
  bool rounded = (r_tl > 0.0f || r_tr > 0.0f || r_br > 0.0f || r_bl > 0.0f);
  bool observable = (apron_r > 0.0f || apron_g > 0.0f || apron_b > 0.0f);
  if ((flags & KIDO_SEAMLESS_MATTE_SRC_A_IS_SHADOW) == 0u && rounded && observable) {
    /* RGB-only rounded-corner outward tap requires >= 1 px apron around body. */
    if (body_x == 0u || body_y == 0u ||
        body_w == dst_w - body_x || body_h == dst_h - body_y) {
      return false;
    }
  }
  return true;
}

bool kido_vk_seamless_matte_prepare(kido_vk_seamless_matte_pc_t *p) {
  if (!p) return false;
  if ((p->flags & ~KIDO_SEAMLESS_MATTE_VALID_FLAGS) != 0u) return false;
  if ((p->flags & (KIDO_SEAMLESS_MATTE_SRC_REENCODE_SRGB | KIDO_SEAMLESS_MATTE_SRC_LINEAR_BLEND)) ==
      (KIDO_SEAMLESS_MATTE_SRC_REENCODE_SRGB | KIDO_SEAMLESS_MATTE_SRC_LINEAR_BLEND)) {
    return false;
  }
  if (p->dst_w == 0u || p->dst_h == 0u || p->dst_w > KIDO_SEAMLESS_MAX_DIM || p->dst_h > KIDO_SEAMLESS_MAX_DIM) {
    return false;
  }
  /* Matte corner outward-diagonal tap requires 1:1 crop == dst extent. */
  if (p->src_w != p->dst_w || p->src_h != p->dst_h) {
    return false;
  }
  if (!matte_validate_body_and_apron(p->dst_w, p->dst_h, p->body_x, p->body_y,
                                     p->body_w, p->body_h, p->r_tl, p->r_tr, p->r_br, p->r_bl,
                                     p->apron_r, p->apron_g, p->apron_b, p->flags)) {
    return false;
  }

  float min_dim = (float)(p->body_w < p->body_h ? p->body_w : p->body_h);
  float limit = 0.5f * min_dim;
  p->r_tl = matte_clampf(p->r_tl, limit);
  p->r_tr = matte_clampf(p->r_tr, limit);
  p->r_br = matte_clampf(p->r_br, limit);
  p->r_bl = matte_clampf(p->r_bl, limit);
  return true;
}

int32_t kido_vk_coh_validate_matte_req(const kido_vk_seamless_matte_req_t *req) {
  if (!req) return -EINVAL;
  if (req->base.magic != KIDO_SEAMLESS_MAGIC || req->base.version != KIDO_SEAMLESS_VERSION) {
    return -EINVAL;
  }
  if (req->base.op != KIDO_SEAMLESS_OP_BLIT_MATTE) return -EINVAL;
  if (req->reserved[0] != 0u || req->reserved[1] != 0u) return -EINVAL;
  if ((req->matte_flags & ~KIDO_SEAMLESS_MATTE_CLIENT_FLAGS) != 0u) return -EINVAL;
  if ((req->base.flags & ~(KIDO_SEAMLESS_REQ_FLAG_HAS_CROP_RECT | KIDO_SEAMLESS_REQ_FLAG_SRC_DISPLAY)) != 0u) {
    return -EINVAL;
  }
  /* Display scanout X-channel is not a per-window shadow alpha matte. */
  if ((req->base.flags & KIDO_SEAMLESS_REQ_FLAG_SRC_DISPLAY) != 0u &&
      (req->matte_flags & KIDO_SEAMLESS_MATTE_SRC_A_IS_SHADOW) != 0u) {
    return -EINVAL;
  }
  if (req->base.drm_fourcc != KIDO_SEAMLESS_DRM_FORMAT_ARGB8888) return -EINVAL;
  int32_t drc = validate_dst_layout(&req->base);
  if (drc != 0) return drc;
  if ((req->base.flags & KIDO_SEAMLESS_REQ_FLAG_HAS_CROP_RECT) != 0u &&
      (req->base.src_w != req->base.dst_width || req->base.src_h != req->base.dst_height)) {
    return -EINVAL;
  }
  return matte_validate_body_and_apron(req->base.dst_width, req->base.dst_height,
                                       req->body_x, req->body_y, req->body_w, req->body_h,
                                       req->r_tl, req->r_tr, req->r_br, req->r_bl,
                                       req->apron_r, req->apron_g, req->apron_b, req->matte_flags)
             ? 0
             : -EINVAL;
}

bool kido_vk_coh_resolve_crop(const kido_vk_coh_req_t *req,
                              uint32_t src_width,
                              uint32_t src_height,
                              kido_vk_coh_rect_t *out_rect) {
  if (!req || !out_rect || src_width == 0u || src_height == 0u ||
      src_width > KIDO_SEAMLESS_MAX_DIM || src_height > KIDO_SEAMLESS_MAX_DIM) {
    return false;
  }

  if ((req->flags & KIDO_SEAMLESS_REQ_FLAG_HAS_CROP_RECT) == 0u) {
    out_rect->x = 0u;
    out_rect->y = 0u;
    out_rect->w = src_width;
    out_rect->h = src_height;
    return true;
  }

  uint32_t cx = (uint32_t)req->src_x;
  uint32_t cy = (uint32_t)req->src_y;
  if (cx >= src_width || cy >= src_height) return false;

  uint32_t cw = (req->src_w == 0u) ? (src_width - cx) : (uint32_t)req->src_w;
  uint32_t ch = (req->src_h == 0u) ? (src_height - cy) : (uint32_t)req->src_h;
  if (cw == 0u || ch == 0u) return false;
  if (cw > src_width - cx || ch > src_height - cy) return false;

  out_rect->x = cx;
  out_rect->y = cy;
  out_rect->w = cw;
  out_rect->h = ch;
  return true;
}

int kido_vk_coh_pick_idle_slot(const bool *slot_busy, uint32_t slot_count, uint32_t *io_next) {
  if (!slot_busy || slot_count == 0u || !io_next) return -EINVAL;
  uint32_t start = (*io_next) % slot_count;
  for (uint32_t k = 0u; k < slot_count; k++) {
    uint32_t cand = (start + k) % slot_count;
    if (!slot_busy[cand]) {
      *io_next = (cand + 1u) % slot_count;
      return (int)cand;
    }
  }
  return -EAGAIN;
}

bool kido_vk_coh_cache_init(kido_vk_coh_cache_t *cache,
                            size_t max_entries,
                            kido_vk_coh_item_destroy_fn destroy_fn,
                            void *destroy_ctx) {
  if (!cache || max_entries == 0u || max_entries > KIDO_SEAMLESS_MAX_CACHED_DMABUFS) {
    return false;
  }
  memset(cache, 0, sizeof(*cache));
  cache->items = (kido_vk_coh_cache_item_t **)calloc(max_entries, sizeof(*cache->items));
  if (!cache->items) return false;
  cache->max_entries = max_entries;
  cache->destroy_fn = destroy_fn;
  cache->destroy_ctx = destroy_ctx;
  return true;
}

void kido_vk_coh_cache_item_retain(kido_vk_coh_cache_item_t *item) {
  if (!item || item->ref_count == UINT32_MAX) return;
  item->ref_count++;
}

void kido_vk_coh_cache_item_release(kido_vk_coh_cache_t *cache, kido_vk_coh_cache_item_t *item) {
  if (!item) return;
  if (item->ref_count > 1u) {
    item->ref_count--;
    return;
  }
  item->ref_count = 0u;
  if (cache && cache->destroy_fn && item->user_data) {
    cache->destroy_fn(item->user_data, cache->destroy_ctx);
  }
  free(item);
}

void kido_vk_coh_cache_destroy(kido_vk_coh_cache_t *cache) {
  if (!cache) return;
  for (size_t i = 0u; i < cache->count; i++) {
    kido_vk_coh_cache_item_release(cache, cache->items[i]);
    cache->items[i] = NULL;
  }
  free(cache->items);
  memset(cache, 0, sizeof(*cache));
}

kido_vk_coh_cache_item_t *kido_vk_coh_cache_lookup(kido_vk_coh_cache_t *cache,
                                                   uint64_t client_id,
                                                   uint64_t cookie) {
  if (!cache || !cache->items || client_id == 0ULL || cookie == 0ULL) return NULL;
  for (size_t i = 0u; i < cache->count; i++) {
    kido_vk_coh_cache_item_t *it = cache->items[i];
    if (it && it->client_id == client_id && it->cookie == cookie) {
      it->last_used = ++cache->lru_clock;
      return it;
    }
  }
  return NULL;
}

bool kido_vk_coh_cache_item_matches(const kido_vk_coh_cache_item_t *item,
                                    uint32_t width,
                                    uint32_t height,
                                    uint32_t stride,
                                    uint32_t drm_fourcc,
                                    uint64_t drm_modifier) {
  if (!item) return false;
  return item->width == width &&
         item->height == height &&
         item->stride == stride &&
         item->drm_fourcc == drm_fourcc &&
         item->drm_modifier == drm_modifier;
}

bool kido_vk_coh_cache_item_matches_subrect(const kido_vk_coh_cache_item_t *item,
                                            uint32_t width,
                                            uint32_t height,
                                            uint32_t stride,
                                            uint32_t drm_fourcc,
                                            uint64_t drm_modifier) {
  if (!item || width == 0u || height == 0u) return false;
  return width <= item->width &&
         height <= item->height &&
         item->stride == stride &&
         item->drm_fourcc == drm_fourcc &&
         item->drm_modifier == drm_modifier;
}

static size_t cache_pick_lru_victim(const kido_vk_coh_cache_t *cache) {
  size_t best_idle = cache->count;
  uint64_t best_idle_ts = UINT64_MAX;
  size_t best_any = 0u;
  uint64_t best_any_ts = UINT64_MAX;
  for (size_t i = 0u; i < cache->count; i++) {
    const kido_vk_coh_cache_item_t *it = cache->items[i];
    if (!it) return i;
    if (it->last_used < best_any_ts) {
      best_any_ts = it->last_used;
      best_any = i;
    }
    if (it->ref_count <= 1u && it->last_used < best_idle_ts) {
      best_idle_ts = it->last_used;
      best_idle = i;
    }
  }
  return (best_idle < cache->count) ? best_idle : best_any;
}

kido_vk_coh_cache_item_t *kido_vk_coh_cache_insert(kido_vk_coh_cache_t *cache,
                                                   uint64_t client_id,
                                                   uint64_t cookie,
                                                   uint32_t width,
                                                   uint32_t height,
                                                   uint32_t stride,
                                                   uint32_t drm_fourcc,
                                                   uint64_t drm_modifier,
                                                   void *user_data) {
  if (!cache || !cache->items || client_id == 0ULL || cookie == 0ULL || !user_data) return NULL;

  kido_vk_coh_cache_item_t *item = (kido_vk_coh_cache_item_t *)calloc(1u, sizeof(*item));
  if (!item) return NULL;
  item->client_id = client_id;
  item->cookie = cookie;
  item->width = width;
  item->height = height;
  item->stride = stride;
  item->drm_fourcc = drm_fourcc;
  item->drm_modifier = drm_modifier;
  item->user_data = user_data;
  item->last_used = ++cache->lru_clock;
  item->ref_count = 1u;

  /* Replace existing entry for the same (client_id, cookie) (deferred destroy if in flight). */
  for (size_t i = 0u; i < cache->count; i++) {
    if (cache->items[i] && cache->items[i]->client_id == client_id &&
        cache->items[i]->cookie == cookie) {
      kido_vk_coh_cache_item_t *old = cache->items[i];
      cache->items[i] = item;
      kido_vk_coh_cache_item_release(cache, old);
      return item;
    }
  }

  /* Evict LRU entry if table is full (prefer idle ref_count == 1). */
  if (cache->count >= cache->max_entries) {
    size_t victim = cache_pick_lru_victim(cache);
    kido_vk_coh_cache_item_t *old = cache->items[victim];
    cache->items[victim] = item;
    kido_vk_coh_cache_item_release(cache, old);
    return item;
  }

  cache->items[cache->count++] = item;
  return item;
}

bool kido_vk_coh_cache_evict(kido_vk_coh_cache_t *cache, uint64_t client_id, uint64_t cookie) {
  if (!cache || !cache->items || client_id == 0ULL || cookie == 0ULL) return false;
  for (size_t i = 0u; i < cache->count; i++) {
    if (cache->items[i] && cache->items[i]->client_id == client_id &&
        cache->items[i]->cookie == cookie) {
      kido_vk_coh_cache_item_t *old = cache->items[i];
      if (i + 1u < cache->count) {
        cache->items[i] = cache->items[cache->count - 1u];
      }
      cache->items[cache->count - 1u] = NULL;
      cache->count--;
      kido_vk_coh_cache_item_release(cache, old);
      return true;
    }
  }
  return false;
}

size_t kido_vk_coh_cache_evict_client(kido_vk_coh_cache_t *cache, uint64_t client_id) {
  if (!cache || !cache->items || client_id == 0ULL) return 0u;
  size_t evicted = 0u;
  size_t i = 0u;
  while (i < cache->count) {
    if (cache->items[i] && cache->items[i]->client_id == client_id) {
      kido_vk_coh_cache_item_t *old = cache->items[i];
      if (i + 1u < cache->count) {
        cache->items[i] = cache->items[cache->count - 1u];
      }
      cache->items[cache->count - 1u] = NULL;
      cache->count--;
      kido_vk_coh_cache_item_release(cache, old);
      evicted++;
    } else {
      i++;
    }
  }
  return evicted;
}

#if defined(__linux__)

static bool build_sockaddr_un(const char *path, struct sockaddr_un *out_addr) {
  if (!path || path[0] == '\0' || !out_addr) return false;
  size_t len = strlen(path);
  if (len == 0u || len >= sizeof(out_addr->sun_path)) return false;
  memset(out_addr, 0, sizeof(*out_addr));
  out_addr->sun_family = AF_UNIX;
  memcpy(out_addr->sun_path, path, len + 1u);
  return true;
}

static int acquire_socket_lock(const char *path,
                               char *out_lock_path,
                               size_t out_lock_cap,
                               int *out_lock_fd,
                               dev_t *out_dev,
                               ino_t *out_ino) {
  *out_lock_fd = -1;
  int n = snprintf(out_lock_path, out_lock_cap, "%s.lock", path);
  if (n <= 0 || (size_t)n >= out_lock_cap) return -ENAMETOOLONG;

  for (int attempt = 0; attempt < 4; attempt++) {
    int lfd = open(out_lock_path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (lfd < 0) return -errno;

    struct stat fd_st;
    if (fstat(lfd, &fd_st) != 0 || !S_ISREG(fd_st.st_mode)) {
      int err = (errno != 0) ? errno : EEXIST;
      close(lfd);
      return -err;
    }

    if (flock(lfd, LOCK_EX | LOCK_NB) != 0) {
      int err = errno;
      close(lfd);
      return (err == EWOULDBLOCK || err == EAGAIN) ? -EADDRINUSE : -err;
    }

    /* Verify lock_path still refers to the inode we locked (guards unlink race). */
    struct stat path_st;
    if (lstat(out_lock_path, &path_st) != 0 || path_st.st_dev != fd_st.st_dev ||
        path_st.st_ino != fd_st.st_ino) {
      close(lfd);
      continue;
    }

    *out_lock_fd = lfd;
    *out_dev = fd_st.st_dev;
    *out_ino = fd_st.st_ino;
    return 0;
  }
  return -EAGAIN;
}

static void release_socket_lock(const char *lock_path,
                                int lock_fd,
                                dev_t lock_dev,
                                ino_t lock_ino) {
  if (lock_fd < 0) return;
  if (lock_path && lock_path[0] != '\0') {
    struct stat lst;
    if (lstat(lock_path, &lst) == 0 && S_ISREG(lst.st_mode) &&
        lst.st_dev == lock_dev && lst.st_ino == lock_ino) {
      (void)unlink(lock_path);
    }
  }
  close(lock_fd);
}

int kido_vk_coh_bind_socket_ex(const char *path, kido_vk_coh_sock_t *out_sock) {
  if (!out_sock) return -EINVAL;
  memset(out_sock, 0, sizeof(*out_sock));
  out_sock->listen_fd = -1;
  out_sock->lock_fd = -1;

  struct sockaddr_un addr;
  if (!build_sockaddr_un(path, &addr)) return -EINVAL;

  int lock_fd = -1;
  dev_t lock_dev = 0;
  ino_t lock_ino = 0;
  char lock_path[KIDO_SEAMLESS_LOCK_PATH_MAX];
  int lrc = acquire_socket_lock(path, lock_path, sizeof(lock_path), &lock_fd, &lock_dev, &lock_ino);
  if (lrc != 0) return lrc;

  struct stat st;
  if (lstat(path, &st) == 0) {
    if (!S_ISSOCK(st.st_mode)) {
      release_socket_lock(lock_path, lock_fd, lock_dev, lock_ino);
      return -EEXIST;
    }
    int probe = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (probe < 0) {
      /* Fail closed: never unlink an existing socket when liveness probe cannot run. */
      int perr = errno;
      release_socket_lock(lock_path, lock_fd, lock_dev, lock_ino);
      return -perr;
    }
    int crc = connect(probe, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));
    int cerr = errno;
    close(probe);
    if (crc == 0 || cerr == EAGAIN || cerr == EINPROGRESS) {
      release_socket_lock(lock_path, lock_fd, lock_dev, lock_ino);
      return -EADDRINUSE;
    }
    if (cerr != ECONNREFUSED && cerr != ENOENT) {
      release_socket_lock(lock_path, lock_fd, lock_dev, lock_ino);
      return -cerr;
    }
    if (unlink(path) != 0 && errno != ENOENT) {
      int uerr = errno;
      release_socket_lock(lock_path, lock_fd, lock_dev, lock_ino);
      return -uerr;
    }
  } else if (errno != ENOENT) {
    int serr = errno;
    release_socket_lock(lock_path, lock_fd, lock_dev, lock_ino);
    return -serr;
  }

  int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    int err = errno;
    release_socket_lock(lock_path, lock_fd, lock_dev, lock_ino);
    return -err;
  }

  mode_t old_umask = umask(0177);
  int brc = bind(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));
  int berr = errno;
  umask(old_umask);
  if (brc != 0) {
    close(fd);
    release_socket_lock(lock_path, lock_fd, lock_dev, lock_ino);
    return -berr;
  }

  if (chmod(path, 0600) != 0) {
    int err = errno;
    (void)unlink(path);
    close(fd);
    release_socket_lock(lock_path, lock_fd, lock_dev, lock_ino);
    return -err;
  }

  struct stat bound_st;
  if (lstat(path, &bound_st) != 0 || !S_ISSOCK(bound_st.st_mode)) {
    int err = (errno != 0) ? errno : EIO;
    close(fd);
    release_socket_lock(lock_path, lock_fd, lock_dev, lock_ino);
    return -err;
  }

  if (listen(fd, 16) != 0) {
    int err = errno;
    struct stat cur_st;
    if (lstat(path, &cur_st) == 0 && S_ISSOCK(cur_st.st_mode) &&
        cur_st.st_dev == bound_st.st_dev && cur_st.st_ino == bound_st.st_ino) {
      (void)unlink(path);
    }
    close(fd);
    release_socket_lock(lock_path, lock_fd, lock_dev, lock_ino);
    return -err;
  }

  out_sock->listen_fd = fd;
  out_sock->lock_fd = lock_fd;
  out_sock->sock_dev = bound_st.st_dev;
  out_sock->sock_ino = bound_st.st_ino;
  out_sock->lock_dev = lock_dev;
  out_sock->lock_ino = lock_ino;
  out_sock->bound = true;
  snprintf(out_sock->sock_path, sizeof(out_sock->sock_path), "%s", path);
  snprintf(out_sock->lock_path, sizeof(out_sock->lock_path), "%s", lock_path);
  return 0;
}

void kido_vk_coh_close_socket(kido_vk_coh_sock_t *sock) {
  if (!sock) return;

  /* Unlink the socket inode BEFORE closing listen_fd while still holding lock_fd. */
  if (sock->bound && sock->sock_path[0] != '\0') {
    struct stat st;
    if (lstat(sock->sock_path, &st) == 0 && S_ISSOCK(st.st_mode) &&
        st.st_dev == sock->sock_dev && st.st_ino == sock->sock_ino) {
      (void)unlink(sock->sock_path);
    }
    sock->bound = false;
  }
  if (sock->listen_fd >= 0) {
    close(sock->listen_fd);
    sock->listen_fd = -1;
  }
  if (sock->lock_fd >= 0) {
    if (sock->lock_path[0] != '\0') {
      struct stat lst;
      if (lstat(sock->lock_path, &lst) == 0 && S_ISREG(lst.st_mode) &&
          lst.st_dev == sock->lock_dev && lst.st_ino == sock->lock_ino) {
        (void)unlink(sock->lock_path);
      }
    }
    close(sock->lock_fd);
    sock->lock_fd = -1;
  }
  sock->sock_dev = 0;
  sock->sock_ino = 0;
  sock->lock_dev = 0;
  sock->lock_ino = 0;
  sock->sock_path[0] = '\0';
  sock->lock_path[0] = '\0';
}

int kido_vk_coh_validate_dmabuf_fd(int fd, uint64_t *out_size) {
  if (out_size) *out_size = 0ULL;
  if (fd < 0) return -EINVAL;

  off_t end_off = lseek(fd, 0, SEEK_END);
  if (end_off <= 0) return -EINVAL;
  (void)lseek(fd, 0, SEEK_SET);

  /*
   * Strictly non-blocking DMA-BUF verification:
   * 1. Confirm the FD resides on Linux's dmabuf pseudofs (DMA_BUF_MAGIC).
   * 2. Probe DMA_BUF_IOCTL_SYNC with flags=0, which dma_buf_ioctl() rejects
   *    immediately with -EINVAL before dma_buf_begin_cpu_access() or any
   *    dma_resv fence wait, while non-dmabuf FDs return -ENOTTY/-EOPNOTSUPP.
   */
  struct statfs sfs;
  memset(&sfs, 0, sizeof(sfs));
  if (fstatfs(fd, &sfs) != 0 || (uint64_t)sfs.f_type != (uint64_t)DMA_BUF_MAGIC) {
    return -EINVAL;
  }

  struct dma_buf_sync probe_sync = {.flags = 0ULL};
  int rc = ioctl(fd, DMA_BUF_IOCTL_SYNC, &probe_sync);
  if (rc == 0 || errno != EINVAL) {
    return -EINVAL;
  }

  if (out_size) *out_size = (uint64_t)end_off;
  return 0;
}

bool kido_vk_coh_check_peercred(int fd, uid_t expected_uid) {
  if (fd < 0) return false;
  struct ucred cred;
  socklen_t len = (socklen_t)sizeof(cred);
  memset(&cred, 0, sizeof(cred));
  if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) return false;
  if (len != (socklen_t)sizeof(cred)) return false;
  if (cred.pid <= 0) return false;
  return cred.uid == expected_uid;
}

int kido_vk_coh_accept_client(int listen_fd, uid_t expected_uid, int *out_cfd) {
  if (out_cfd) *out_cfd = -1;
  if (listen_fd < 0 || !out_cfd) return -EINVAL;

  int cfd = -1;
  do {
    cfd = accept4(listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
  } while (cfd < 0 && errno == EINTR);
  if (cfd < 0) return -errno;

  if (!kido_vk_coh_check_peercred(cfd, expected_uid)) {
    close(cfd);
    return -EACCES;
  }

  *out_cfd = cfd;
  return 0;
}

int kido_vk_coh_recv_packet(int fd, kido_vk_coh_packet_t *out_pkt, int *out_fd) {
  if (out_fd) *out_fd = -1;
  if (fd < 0 || !out_pkt || !out_fd) return -EINVAL;

  uint8_t buf[sizeof(kido_vk_seamless_matte_req_t) + 1u];
  union {
    struct cmsghdr align;
    uint8_t buf[CMSG_SPACE(sizeof(int) * KIDO_SEAMLESS_MAX_SCM_FDS_DRAIN)];
  } ctrl;
  memset(&ctrl, 0, sizeof(ctrl));

  struct iovec iov = {.iov_base = buf, .iov_len = sizeof(buf)};
  struct msghdr msg;
  memset(&msg, 0, sizeof(msg));
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1u;
  msg.msg_control = ctrl.buf;
  msg.msg_controllen = sizeof(ctrl.buf);

  ssize_t n = -1;
  do {
    n = recvmsg(fd, &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
  } while (n < 0 && errno == EINTR);

  if (n < 0) {
    if (errno == EAGAIN || errno == EWOULDBLOCK) return -EAGAIN;
    return -errno;
  }

  int received_fd = -1;
  bool too_many_fds = false;
  for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL; cm = CMSG_NXTHDR(&msg, cm)) {
    if (cm->cmsg_level != SOL_SOCKET || cm->cmsg_type != SCM_RIGHTS) continue;
    size_t data_len = (cm->cmsg_len >= CMSG_LEN(0)) ? ((size_t)cm->cmsg_len - CMSG_LEN(0)) : 0u;
    size_t n_fds = data_len / sizeof(int);
    const uint8_t *p = (const uint8_t *)CMSG_DATA(cm);
    for (size_t i = 0u; i < n_fds; i++) {
      int rfd = -1;
      memcpy(&rfd, p + i * sizeof(int), sizeof(rfd));
      if (rfd < 0) continue;
      if (received_fd < 0) {
        (void)fcntl(rfd, F_SETFD, FD_CLOEXEC);
        received_fd = rfd;
      } else {
        close(rfd);
        too_many_fds = true;
      }
    }
  }

  if (n == 0) {
    if (received_fd >= 0) close(received_fd);
    return 0;
  }

  memset(out_pkt, 0, sizeof(*out_pkt));
  bool size_ok = false;
  if (!too_many_fds && (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) == 0) {
    if (n == (ssize_t)sizeof(kido_vk_coh_req_t)) {
      memcpy(&out_pkt->base, buf, sizeof(kido_vk_coh_req_t));
      size_ok = (out_pkt->base.op != KIDO_SEAMLESS_OP_BLIT_MATTE);
    } else if (n == (ssize_t)sizeof(kido_vk_seamless_matte_req_t)) {
      memcpy(&out_pkt->matte, buf, sizeof(kido_vk_seamless_matte_req_t));
      size_ok = (out_pkt->base.op == KIDO_SEAMLESS_OP_BLIT_MATTE);
    }
  }

  if (!size_ok) {
    if (received_fd >= 0) close(received_fd);
    memset(out_pkt, 0, sizeof(*out_pkt));
    if (n >= (ssize_t)offsetof(kido_vk_coh_req_t, flags)) {
      kido_vk_coh_req_t hdr_tmp;
      memset(&hdr_tmp, 0, sizeof(hdr_tmp));
      memcpy(&hdr_tmp, buf, offsetof(kido_vk_coh_req_t, flags));
      if (hdr_tmp.magic == KIDO_SEAMLESS_MAGIC) {
        out_pkt->base.magic = hdr_tmp.magic;
        out_pkt->base.version = hdr_tmp.version;
        out_pkt->base.op = hdr_tmp.op;
        out_pkt->base.seq = hdr_tmp.seq;
      }
    }
    return -EINVAL;
  }

  *out_fd = received_fd;
  return 1;
}

bool kido_vk_coh_send_resp(int fd, const kido_vk_coh_resp_t *resp, int sync_fd) {
  if (fd < 0 || !resp) return false;

  struct iovec iov = {.iov_base = (void *)resp, .iov_len = sizeof(*resp)};
  union {
    struct cmsghdr align;
    uint8_t buf[CMSG_SPACE(sizeof(int))];
  } ctrl;
  memset(&ctrl, 0, sizeof(ctrl));

  struct msghdr msg;
  memset(&msg, 0, sizeof(msg));
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1u;
  if (sync_fd >= 0) {
    msg.msg_control = ctrl.buf;
    msg.msg_controllen = sizeof(ctrl.buf);
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &sync_fd, sizeof(sync_fd));
  }

  ssize_t sent = -1;
  do {
    sent = sendmsg(fd, &msg, MSG_DONTWAIT | MSG_NOSIGNAL);
  } while (sent < 0 && errno == EINTR);
  return sent == (ssize_t)sizeof(*resp);
}

#else /* Non-Linux host unit-test stubs */

int kido_vk_coh_bind_socket_ex(const char *path, kido_vk_coh_sock_t *out_sock) {
  (void)path;
  if (out_sock) {
    memset(out_sock, 0, sizeof(*out_sock));
    out_sock->listen_fd = -1;
    out_sock->lock_fd = -1;
  }
  return -ENOTSUP;
}

void kido_vk_coh_close_socket(kido_vk_coh_sock_t *sock) {
  (void)sock;
}

int kido_vk_coh_validate_dmabuf_fd(int fd, uint64_t *out_size) {
  (void)fd;
  if (out_size) *out_size = 0ULL;
  return -ENOTSUP;
}

bool kido_vk_coh_check_peercred(int fd, uid_t expected_uid) {
  (void)fd;
  (void)expected_uid;
  return false;
}

int kido_vk_coh_accept_client(int listen_fd, uid_t expected_uid, int *out_cfd) {
  (void)listen_fd;
  (void)expected_uid;
  if (out_cfd) *out_cfd = -1;
  return -ENOTSUP;
}

int kido_vk_coh_recv_packet(int fd, kido_vk_coh_packet_t *out_pkt, int *out_fd) {
  (void)fd;
  (void)out_pkt;
  if (out_fd) *out_fd = -1;
  return -ENOTSUP;
}

bool kido_vk_coh_send_resp(int fd, const kido_vk_coh_resp_t *resp, int sync_fd) {
  (void)fd;
  (void)resp;
  (void)sync_fd;
  return false;
}

#endif
