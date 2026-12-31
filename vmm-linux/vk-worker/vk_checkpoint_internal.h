#ifndef KIDO_VK_CHECKPOINT_INTERNAL_H
#define KIDO_VK_CHECKPOINT_INTERNAL_H

/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Shared internal helpers for KMST v1 GPU checkpoint save & restore.
 */
#include "vk_worker_internal.h"

#define KMST_SINK_BUF_BYTES 65536u
#define KMST_MAX_TEX_SUBIMGS 65536u
#define RST_MAX_PROBE_LEN 1024u

typedef struct {
  uint32_t aspect_code; /* 0=color, 1=depth, 2=stencil */
  VkImageAspectFlags vk_aspect;
  uint32_t w, h, d;
  uint32_t block_w, block_h;
  uint64_t bw, bh;
  uint64_t bpr, bpi, total_bytes;
} ckpt_subimg_t;

typedef struct {
  uint8_t key[KMST_SHA256_LEN];
  uint32_t idx_plus1;
} rst_sha_slot_t;

typedef struct {
  rst_sha_slot_t *slots;
  size_t cap;
  size_t count;
  uint64_t seed;
} rst_sha_map_t;

typedef struct {
  uint64_t k0;
  uint64_t k1;
  uint64_t val;
  bool used;
} rst_pair_slot_t;

typedef struct {
  rst_pair_slot_t *slots;
  size_t cap;
  size_t count;
  uint64_t seed;
} rst_pair_map_t;

static inline uint64_t rst_mix64(uint64_t seed, uint64_t x) {
  x ^= seed;
  x += 0x9e3779b97f4a7c15ULL;
  x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
  x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
  return x ^ (x >> 31);
}

static inline uint64_t rst_hash_pair(uint64_t seed, uint64_t k0, uint64_t k1) {
  return rst_mix64(seed, rst_mix64(seed ^ 0x517cc1b727220a95ULL, k0) ^
                         rst_mix64(seed ^ 0x2545f4914f6cdd1dULL, k1));
}

bool ckpt_compute_subimg(uint32_t mtl_tex_type,
                         uint32_t base_w,
                         uint32_t base_h,
                         uint32_t base_d,
                         const kido_vk_pixfmt_t *pf,
                         uint32_t mip,
                         uint32_t aspect_idx,
                         ckpt_subimg_t *out);
bool ckpt_tex_xfer_slab(worker_t *w,
                        vk_image_backing_t *bk,
                        uint32_t abs_slice,
                        uint32_t mip,
                        VkImageAspectFlags aspect,
                        uint32_t y_off,
                        uint32_t y_ext,
                        uint32_t z_off,
                        uint32_t z_ext,
                        uint32_t w_ext,
                        VkBuffer xfer_buf,
                        bool is_upload,
                        bool *out_gpu_fatal);

void rst_sha_map_free(rst_sha_map_t *m);
bool rst_sha_map_find(const rst_sha_map_t *m,
                      const uint8_t sha[KMST_SHA256_LEN],
                      size_t *out_idx);
bool rst_sha_map_put(rst_sha_map_t *m,
                     const uint8_t sha[KMST_SHA256_LEN],
                     size_t idx);

void rst_pair_map_free(rst_pair_map_t *m);
bool rst_pair_map_find(const rst_pair_map_t *m,
                       uint64_t k0,
                       uint64_t k1,
                       uint64_t *out_val);
bool rst_pair_map_put(rst_pair_map_t *m,
                      uint64_t k0,
                      uint64_t k1,
                      uint64_t val,
                      bool allow_dup);

#endif /* KIDO_VK_CHECKPOINT_INTERNAL_H */
