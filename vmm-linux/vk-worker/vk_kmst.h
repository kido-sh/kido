/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Portable C11 codec for metal-state.kmst v1 TLV GPU checkpoints (wire-compatible
 * with macOS vmm/metal_checkpoint.{h,m}) plus minimal FIPS 180-4 SHA-256.
 */
#ifndef KIDO_VK_KMST_H
#define KIDO_VK_KMST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KMST_MAGIC            0x54534D4Bu /* "KMST" */
#define KMST_VERSION          1u
#define KMST_SHA256_LEN       32u
#define KMST_MAX_SECTIONS     256u
#define KMST_MAX_STR_LEN      65536u

#define KMST_HDR_HAS_DISPLAY  (1u << 0)
#define KMST_HDR_DORMANT      (1u << 1)

enum {
  KMST_LIB_SOURCE = 1u,
  KMST_LIB_DATA   = 2u,
};

enum {
  KMST_DATA_NONE = 0u,
  KMST_DATA_ZERO = 1u,
  KMST_DATA_RAW  = 2u,
};

enum {
  KMST_SEC_SLOTS        = 1u,
  KMST_SEC_CLIENTS      = 2u,
  KMST_SEC_LIB_BLOBS    = 3u,
  KMST_SEC_FN_SPECS     = 4u,
  KMST_SEC_LIBRARIES    = 5u,
  KMST_SEC_FUNCTIONS    = 6u,
  KMST_SEC_COMPUTE_PSOS = 7u,
  KMST_SEC_QUEUES       = 8u,
  KMST_SEC_BUFFERS      = 9u,
  KMST_SEC_TEXTURES     = 10u,
  KMST_SEC_SAMPLERS     = 11u,
  KMST_SEC_DEPTH_STENC  = 12u,
  KMST_SEC_RENDER_PSOS  = 13u,
  KMST_SEC_SURFACES     = 14u,
  KMST_SEC_EVENTS       = 15u,
  KMST_SEC_DISPLAY      = 16u,
  KMST_SEC_IOSURFACES   = 17u,
  /* Forward-compatible Linux Vulkan extension TLV sections. */
  KMST_SEC_VK_SPIRV     = 101u,
  KMST_SEC_VK_BUF_META  = 102u,
  KMST_SEC_VK_SLOT_NEXT = 103u,
};

enum {
  KMST_TEX_FLAG_DETACH        = 1u,
  KMST_TEX_FLAG_ALIAS         = 2u,
  KMST_TEX_FLAG_SW_BC_DECODED = 4u,
};

typedef struct {
  uint32_t magic;
  uint32_t version;
  uint32_t flags;
  uint32_t host_page_size;
  uint64_t shm_limit_bytes;
  uint64_t next_handle;
  uint64_t next_session_tok;
  uint64_t topology_epoch;
  uint32_t hotplug_next_gen;
  uint32_t hotplug_max_slots;
  uint32_t section_count;
  uint32_t reserved;
} kmst_header_t;

typedef struct {
  uint32_t type;
  uint32_t count;
  uint64_t payload_bytes;
} kmst_sec_hdr_t;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(kmst_header_t) == 64u, "kmst_header_t wire size");
_Static_assert(sizeof(kmst_sec_hdr_t) == 16u, "kmst_sec_hdr_t wire size");
#endif

typedef struct {
  uint8_t *data;
  size_t len;
  size_t cap;
  bool oom;
} kmst_buf_t;

typedef struct {
  const uint8_t *base;
  size_t len;
  size_t pos;
} kmst_rd_t;

typedef struct {
  uint32_t state[8];
  uint64_t bitcount;
  uint8_t buf[64];
  size_t buf_len;
} kmst_sha256_ctx_t;

void kmst_buf_init(kmst_buf_t *b);
void kmst_buf_free(kmst_buf_t *b);
bool kmst_buf_reserve(kmst_buf_t *b, size_t extra);
bool kmst_w_bytes(kmst_buf_t *b, const void *src, size_t n);
bool kmst_w_u8(kmst_buf_t *b, uint8_t v);
bool kmst_w_u32(kmst_buf_t *b, uint32_t v);
bool kmst_w_u64(kmst_buf_t *b, uint64_t v);
bool kmst_w_str(kmst_buf_t *b, const char *s);
bool kmst_append_sec(kmst_buf_t *dst, uint32_t type, uint32_t count, const kmst_buf_t *sec,
                     uint32_t *sec_count_io);

void kmst_rd_init(kmst_rd_t *r, const uint8_t *base, size_t len);
bool kmst_r_bytes(kmst_rd_t *r, void *dst, size_t n);
bool kmst_r_u8(kmst_rd_t *r, uint8_t *out);
bool kmst_r_u32(kmst_rd_t *r, uint32_t *out);
bool kmst_r_u64(kmst_rd_t *r, uint64_t *out);
bool kmst_r_slice(kmst_rd_t *r, size_t n, const uint8_t **out_ptr);
bool kmst_r_str_copy(kmst_rd_t *r, char *dst, size_t dst_cap);

void kmst_sha256_init(kmst_sha256_ctx_t *ctx);
void kmst_sha256_update(kmst_sha256_ctx_t *ctx, const void *data, size_t len);
void kmst_sha256_final(kmst_sha256_ctx_t *ctx, uint8_t out[KMST_SHA256_LEN]);
void kmst_sha256_tagged(uint32_t tag, const void *data, size_t len, uint8_t out[KMST_SHA256_LEN]);

typedef struct {
  kmst_sha256_ctx_t inner;
  uint8_t opad[64];
} kmst_hmac_sha256_ctx_t;

void kmst_hmac_sha256_init(kmst_hmac_sha256_ctx_t *ctx, const uint8_t *key, size_t key_len);
void kmst_hmac_sha256_update(kmst_hmac_sha256_ctx_t *ctx, const void *data, size_t len);
void kmst_hmac_sha256_final(kmst_hmac_sha256_ctx_t *ctx, uint8_t out[KMST_SHA256_LEN]);
bool kmst_ct_eq(const uint8_t *a, const uint8_t *b, size_t len);
void kmst_compute_spirv_mac(const uint8_t key[KMST_SHA256_LEN],
                            const uint8_t fn_sha[KMST_SHA256_LEN],
                            uint32_t fn_type,
                            uint8_t is_binary,
                            uint32_t binding_mask,
                            uint32_t readonly_mask,
                            const void *spirv,
                            size_t spirv_bytes,
                            uint8_t out[KMST_SHA256_LEN]);

bool kmst_is_all_zero(const uint8_t *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* KIDO_VK_KMST_H */
