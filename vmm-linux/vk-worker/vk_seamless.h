/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Opt-in zero-copy IOSurface-to-DMA-BUF seamless blit server for
 * kido-vk-worker (--seamless-sock <unix_path>).
 *
 * Exposes a same-UID AF_UNIX SOCK_SEQPACKET server that blits exported guest
 * IOSurface VkImages into client-owned AR24/XR24 DMA-BUF buffers (imported via
 * VK_EXT_image_drm_format_modifier and cached per client by dmabuf_cookie) and
 * returns an explicit SYNC_FD fence when supported.
 *
 * Synchronization contract for DMA-BUF reuse: the client must wait for any
 * external compositor release fence (or rotate double/triple buffers) before
 * issuing a new BLIT_IOSURFACE targeting the same dmabuf_cookie.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#if defined(__linux__) && !defined(KIDO_VK_SEAMLESS_NO_VULKAN)
#include <poll.h>
#include <vulkan/vulkan.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define KIDO_SEAMLESS_MAGIC 0x43484F4Bu /* "KOHC" little-endian */
#define KIDO_SEAMLESS_VERSION 1u

#define KIDO_SEAMLESS_OP_BLIT_IOSURFACE 1u
#define KIDO_SEAMLESS_OP_EVICT_DMABUF 2u
#define KIDO_SEAMLESS_OP_PING 3u
#define KIDO_SEAMLESS_OP_POLL_DISPLAY 4u
#define KIDO_SEAMLESS_OP_BLIT_MATTE 5u
#define KIDO_SEAMLESS_OP_REGISTER_DMABUF 6u

#define KIDO_SEAMLESS_MATTE_SRC_REENCODE_SRGB (1u << 0)
#define KIDO_SEAMLESS_MATTE_CONTINUOUS_CORNER (1u << 1)
#define KIDO_SEAMLESS_MATTE_SWAP_RB (1u << 2)
#define KIDO_SEAMLESS_MATTE_SRC_A_IS_SHADOW (1u << 3)
#define KIDO_SEAMLESS_MATTE_SRC_LINEAR_BLEND (1u << 4)
#define KIDO_SEAMLESS_MATTE_CLIENT_FLAGS \
  (KIDO_SEAMLESS_MATTE_CONTINUOUS_CORNER | KIDO_SEAMLESS_MATTE_SRC_A_IS_SHADOW)
#define KIDO_SEAMLESS_MATTE_VALID_FLAGS \
  (KIDO_SEAMLESS_MATTE_SRC_REENCODE_SRGB | KIDO_SEAMLESS_MATTE_CONTINUOUS_CORNER | \
   KIDO_SEAMLESS_MATTE_SWAP_RB | KIDO_SEAMLESS_MATTE_SRC_A_IS_SHADOW | \
   KIDO_SEAMLESS_MATTE_SRC_LINEAR_BLEND)

#define KIDO_SEAMLESS_REQ_FLAG_HAS_CROP_RECT (1u << 0)
#define KIDO_SEAMLESS_REQ_FLAG_SRC_DISPLAY (1u << 1)
#define KIDO_SEAMLESS_REQ_FLAG_ROUNDED_MASK (1u << 2)
#define KIDO_SEAMLESS_REQ_FLAG_VALID_BITS \
  (KIDO_SEAMLESS_REQ_FLAG_HAS_CROP_RECT | KIDO_SEAMLESS_REQ_FLAG_SRC_DISPLAY | \
   KIDO_SEAMLESS_REQ_FLAG_ROUNDED_MASK)
#define KIDO_SEAMLESS_REQ_CORNER_RADIUS_SHIFT 16u
#define KIDO_SEAMLESS_REQ_CORNER_RADIUS_MASK 0xFFFF0000u
#define KIDO_SEAMLESS_MAX_CORNER_RADIUS 512u

#define KIDO_SEAMLESS_RESP_FLAG_HAS_SYNC_FD (1u << 0)
#define KIDO_SEAMLESS_RESP_FLAG_HAS_DISPLAY_SEQ (1u << 1)

static inline uint16_t kido_vk_coh_req_corner_radius(uint32_t flags) {
  return (uint16_t)((flags & KIDO_SEAMLESS_REQ_CORNER_RADIUS_MASK) >>
                    KIDO_SEAMLESS_REQ_CORNER_RADIUS_SHIFT);
}

static inline uint32_t kido_vk_coh_pack_corner_radius(uint16_t radius_px) {
  return ((uint32_t)radius_px << KIDO_SEAMLESS_REQ_CORNER_RADIUS_SHIFT);
}

#define KIDO_SEAMLESS_DRM_FORMAT_ARGB8888 0x34325241u /* 'A','R','2','4' */
#define KIDO_SEAMLESS_DRM_FORMAT_XRGB8888 0x34325258u /* 'X','R','2','4' */
#define KIDO_SEAMLESS_DRM_MOD_LINEAR 0ULL
#define KIDO_SEAMLESS_DRM_MOD_INVALID 0x00ffffffffffffffULL

#define KIDO_SEAMLESS_TOKEN_LEN 16u
#define KIDO_SEAMLESS_MAX_CACHED_DMABUFS 128u
#define KIDO_SEAMLESS_MAX_CLIENTS 16u
#define KIDO_SEAMLESS_BLIT_SLOTS 8u
#define KIDO_SEAMLESS_MAX_POLL_FDS (2u + KIDO_SEAMLESS_MAX_CLIENTS)
#define KIDO_SEAMLESS_MAX_DIM 16384u
#define KIDO_SEAMLESS_MAX_IMAGE_BYTES (256ULL << 20)
#define KIDO_SEAMLESS_SOCK_PATH_MAX 108u
#define KIDO_SEAMLESS_LOCK_PATH_MAX (KIDO_SEAMLESS_SOCK_PATH_MAX + 8u)

/* Wire request (72 bytes LE) + optional 1 SCM_RIGHTS dst_dmabuf_fd. */
typedef struct {
  uint32_t magic;
  uint16_t version;
  uint16_t op;
  uint32_t seq;
  uint32_t flags;
  uint8_t iosurface_token[KIDO_SEAMLESS_TOKEN_LEN];
  uint64_t dmabuf_cookie;
  uint32_t dst_width;
  uint32_t dst_height;
  uint32_t dst_stride;
  uint32_t drm_fourcc;
  uint64_t drm_modifier;
  uint16_t src_x;
  uint16_t src_y;
  uint16_t src_w;
  uint16_t src_h;
} kido_vk_coh_req_t;

/* Extended wire request (128 bytes LE) for KIDO_SEAMLESS_OP_BLIT_MATTE. */
typedef struct {
  kido_vk_coh_req_t base;
  uint32_t body_x;
  uint32_t body_y;
  uint32_t body_w;
  uint32_t body_h;
  float r_tl;
  float r_tr;
  float r_br;
  float r_bl;
  float apron_r;
  float apron_g;
  float apron_b;
  uint32_t matte_flags;
  uint32_t reserved[2];
} kido_vk_seamless_matte_req_t;

/* 72-byte std430 push constants consumed by vk_seamless_matte.spvasm. */
typedef struct {
  uint32_t src_x;
  uint32_t src_y;
  uint32_t src_w;
  uint32_t src_h;
  uint32_t dst_w;
  uint32_t dst_h;
  uint32_t body_x;
  uint32_t body_y;
  uint32_t body_w;
  uint32_t body_h;
  float r_tl;
  float r_tr;
  float r_br;
  float r_bl;
  float apron_r;
  float apron_g;
  float apron_b;
  uint32_t flags;
} kido_vk_seamless_matte_pc_t;

typedef union {
  kido_vk_coh_req_t base;
  kido_vk_seamless_matte_req_t matte;
} kido_vk_coh_packet_t;

/* Wire response (32 bytes LE) + optional 1 SCM_RIGHTS sync_fd. */
typedef struct {
  uint32_t magic;
  uint16_t version;
  uint16_t op;
  uint32_t seq;
  int32_t status;
  uint32_t src_width;
  uint32_t src_height;
  uint32_t blit_us;
  uint32_t flags;
} kido_vk_coh_resp_t;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(kido_vk_coh_req_t) == 72u, "kido_vk_coh_req_t must be 72 bytes");
_Static_assert(offsetof(kido_vk_coh_req_t, magic) == 0u, "req.magic offset");
_Static_assert(offsetof(kido_vk_coh_req_t, version) == 4u, "req.version offset");
_Static_assert(offsetof(kido_vk_coh_req_t, op) == 6u, "req.op offset");
_Static_assert(offsetof(kido_vk_coh_req_t, seq) == 8u, "req.seq offset");
_Static_assert(offsetof(kido_vk_coh_req_t, flags) == 12u, "req.flags offset");
_Static_assert(offsetof(kido_vk_coh_req_t, iosurface_token) == 16u, "req.iosurface_token offset");
_Static_assert(offsetof(kido_vk_coh_req_t, dmabuf_cookie) == 32u, "req.dmabuf_cookie offset");
_Static_assert(offsetof(kido_vk_coh_req_t, dst_width) == 40u, "req.dst_width offset");
_Static_assert(offsetof(kido_vk_coh_req_t, dst_height) == 44u, "req.dst_height offset");
_Static_assert(offsetof(kido_vk_coh_req_t, dst_stride) == 48u, "req.dst_stride offset");
_Static_assert(offsetof(kido_vk_coh_req_t, drm_fourcc) == 52u, "req.drm_fourcc offset");
_Static_assert(offsetof(kido_vk_coh_req_t, drm_modifier) == 56u, "req.drm_modifier offset");
_Static_assert(offsetof(kido_vk_coh_req_t, src_x) == 64u, "req.src_x offset");
_Static_assert(offsetof(kido_vk_coh_req_t, src_y) == 66u, "req.src_y offset");
_Static_assert(offsetof(kido_vk_coh_req_t, src_w) == 68u, "req.src_w offset");
_Static_assert(offsetof(kido_vk_coh_req_t, src_h) == 70u, "req.src_h offset");

_Static_assert(sizeof(kido_vk_coh_resp_t) == 32u, "kido_vk_coh_resp_t must be 32 bytes");
_Static_assert(offsetof(kido_vk_coh_resp_t, magic) == 0u, "resp.magic offset");
_Static_assert(offsetof(kido_vk_coh_resp_t, version) == 4u, "resp.version offset");
_Static_assert(offsetof(kido_vk_coh_resp_t, op) == 6u, "resp.op offset");
_Static_assert(offsetof(kido_vk_coh_resp_t, seq) == 8u, "resp.seq offset");
_Static_assert(offsetof(kido_vk_coh_resp_t, status) == 12u, "resp.status offset");
_Static_assert(offsetof(kido_vk_coh_resp_t, src_width) == 16u, "resp.src_width offset");
_Static_assert(offsetof(kido_vk_coh_resp_t, src_height) == 20u, "resp.src_height offset");
_Static_assert(offsetof(kido_vk_coh_resp_t, blit_us) == 24u, "resp.blit_us offset");
_Static_assert(offsetof(kido_vk_coh_resp_t, flags) == 28u, "resp.flags offset");

_Static_assert(sizeof(kido_vk_seamless_matte_req_t) == 128u, "kido_vk_seamless_matte_req_t must be 128 bytes");
_Static_assert(offsetof(kido_vk_seamless_matte_req_t, base) == 0u, "matte_req.base offset");
_Static_assert(offsetof(kido_vk_seamless_matte_req_t, body_x) == 72u, "matte_req.body_x offset");
_Static_assert(offsetof(kido_vk_seamless_matte_req_t, body_y) == 76u, "matte_req.body_y offset");
_Static_assert(offsetof(kido_vk_seamless_matte_req_t, body_w) == 80u, "matte_req.body_w offset");
_Static_assert(offsetof(kido_vk_seamless_matte_req_t, body_h) == 84u, "matte_req.body_h offset");
_Static_assert(offsetof(kido_vk_seamless_matte_req_t, r_tl) == 88u, "matte_req.r_tl offset");
_Static_assert(offsetof(kido_vk_seamless_matte_req_t, r_tr) == 92u, "matte_req.r_tr offset");
_Static_assert(offsetof(kido_vk_seamless_matte_req_t, r_br) == 96u, "matte_req.r_br offset");
_Static_assert(offsetof(kido_vk_seamless_matte_req_t, r_bl) == 100u, "matte_req.r_bl offset");
_Static_assert(offsetof(kido_vk_seamless_matte_req_t, apron_r) == 104u, "matte_req.apron_r offset");
_Static_assert(offsetof(kido_vk_seamless_matte_req_t, apron_g) == 108u, "matte_req.apron_g offset");
_Static_assert(offsetof(kido_vk_seamless_matte_req_t, apron_b) == 112u, "matte_req.apron_b offset");
_Static_assert(offsetof(kido_vk_seamless_matte_req_t, matte_flags) == 116u, "matte_req.matte_flags offset");
_Static_assert(offsetof(kido_vk_seamless_matte_req_t, reserved) == 120u, "matte_req.reserved offset");

_Static_assert(sizeof(kido_vk_seamless_matte_pc_t) == 72u, "kido_vk_seamless_matte_pc_t must be 72 bytes");
_Static_assert(offsetof(kido_vk_seamless_matte_pc_t, src_x) == 0u, "matte_pc.src_x offset");
_Static_assert(offsetof(kido_vk_seamless_matte_pc_t, dst_w) == 16u, "matte_pc.dst_w offset");
_Static_assert(offsetof(kido_vk_seamless_matte_pc_t, body_w) == 32u, "matte_pc.body_w offset");
_Static_assert(offsetof(kido_vk_seamless_matte_pc_t, r_tl) == 40u, "matte_pc.r_tl offset");
_Static_assert(offsetof(kido_vk_seamless_matte_pc_t, r_br) == 48u, "matte_pc.r_br offset");
_Static_assert(offsetof(kido_vk_seamless_matte_pc_t, apron_r) == 56u, "matte_pc.apron_r offset");
_Static_assert(offsetof(kido_vk_seamless_matte_pc_t, apron_b) == 64u, "matte_pc.apron_b offset");
_Static_assert(offsetof(kido_vk_seamless_matte_pc_t, flags) == 68u, "matte_pc.flags offset");
#endif

typedef struct {
  uint32_t x;
  uint32_t y;
  uint32_t w;
  uint32_t h;
} kido_vk_coh_rect_t;

typedef void (*kido_vk_coh_item_destroy_fn)(void *user_data, void *ctx);

typedef struct {
  uint64_t client_id;
  uint64_t cookie;
  uint32_t width;
  uint32_t height;
  uint32_t stride;
  uint32_t drm_fourcc;
  uint64_t drm_modifier;
  void *user_data;
  uint64_t last_used;
  uint32_t ref_count;
} kido_vk_coh_cache_item_t;

typedef struct {
  kido_vk_coh_cache_item_t **items;
  size_t count;
  size_t max_entries;
  uint64_t lru_clock;
  kido_vk_coh_item_destroy_fn destroy_fn;
  void *destroy_ctx;
} kido_vk_coh_cache_t;

typedef struct {
  int listen_fd;
  int lock_fd;
  dev_t sock_dev;
  ino_t sock_ino;
  dev_t lock_dev;
  ino_t lock_ino;
  bool bound;
  char sock_path[KIDO_SEAMLESS_SOCK_PATH_MAX];
  char lock_path[KIDO_SEAMLESS_LOCK_PATH_MAX];
} kido_vk_coh_sock_t;

/* Pure wire validation, crop, matte, and slot selection helpers (vk_seamless_core.c). */
int32_t kido_vk_coh_validate_req(const kido_vk_coh_req_t *req, bool has_fd);
int32_t kido_vk_coh_validate_matte_req(const kido_vk_seamless_matte_req_t *req);
bool kido_vk_seamless_matte_prepare(kido_vk_seamless_matte_pc_t *pc);

bool kido_vk_coh_resolve_crop(const kido_vk_coh_req_t *req,
                              uint32_t src_width,
                              uint32_t src_height,
                              kido_vk_coh_rect_t *out_rect);

void kido_vk_coh_init_resp(kido_vk_coh_resp_t *resp,
                           uint16_t op,
                           uint32_t seq,
                           int32_t status);

bool kido_vk_coh_fourcc_supported(uint32_t drm_fourcc);

/* Returns idle slot index in [0, slot_count) or -EAGAIN when all slots are busy. */
int kido_vk_coh_pick_idle_slot(const bool *slot_busy, uint32_t slot_count, uint32_t *io_next);

/* Refcounted bounded LRU DMA-BUF cache keyed by (client_id, cookie) (vk_seamless_core.c). */
bool kido_vk_coh_cache_init(kido_vk_coh_cache_t *cache,
                            size_t max_entries,
                            kido_vk_coh_item_destroy_fn destroy_fn,
                            void *destroy_ctx);

void kido_vk_coh_cache_destroy(kido_vk_coh_cache_t *cache);

kido_vk_coh_cache_item_t *kido_vk_coh_cache_lookup(kido_vk_coh_cache_t *cache,
                                                   uint64_t client_id,
                                                   uint64_t cookie);

bool kido_vk_coh_cache_item_matches(const kido_vk_coh_cache_item_t *item,
                                    uint32_t width,
                                    uint32_t height,
                                    uint32_t stride,
                                    uint32_t drm_fourcc,
                                    uint64_t drm_modifier);

bool kido_vk_coh_cache_item_matches_subrect(const kido_vk_coh_cache_item_t *item,
                                            uint32_t width,
                                            uint32_t height,
                                            uint32_t stride,
                                            uint32_t drm_fourcc,
                                            uint64_t drm_modifier);

kido_vk_coh_cache_item_t *kido_vk_coh_cache_insert(kido_vk_coh_cache_t *cache,
                                                   uint64_t client_id,
                                                   uint64_t cookie,
                                                   uint32_t width,
                                                   uint32_t height,
                                                   uint32_t stride,
                                                   uint32_t drm_fourcc,
                                                   uint64_t drm_modifier,
                                                   void *user_data);

bool kido_vk_coh_cache_evict(kido_vk_coh_cache_t *cache, uint64_t client_id, uint64_t cookie);

size_t kido_vk_coh_cache_evict_client(kido_vk_coh_cache_t *cache, uint64_t client_id);

void kido_vk_coh_cache_item_retain(kido_vk_coh_cache_item_t *item);

void kido_vk_coh_cache_item_release(kido_vk_coh_cache_t *cache, kido_vk_coh_cache_item_t *item);

/* Unix SOCK_SEQPACKET + lockfile + inode-checked unlink + SO_PEERCRED + SCM_RIGHTS helpers. */
int kido_vk_coh_bind_socket_ex(const char *path, kido_vk_coh_sock_t *out_sock);
void kido_vk_coh_close_socket(kido_vk_coh_sock_t *sock);
int kido_vk_coh_validate_dmabuf_fd(int fd, uint64_t *out_size);
bool kido_vk_coh_check_peercred(int fd, uid_t expected_uid);
int kido_vk_coh_accept_client(int listen_fd, uid_t expected_uid, int *out_cfd);
int kido_vk_coh_recv_packet(int fd, kido_vk_coh_packet_t *out_pkt, int *out_fd);
bool kido_vk_coh_send_resp(int fd, const kido_vk_coh_resp_t *resp, int sync_fd);

#if defined(__linux__) && !defined(KIDO_VK_SEAMLESS_NO_VULKAN)

typedef struct {
  uint64_t modifier;
  uint32_t max_width;
  uint32_t max_height;
  bool can_blit_dst;
  bool can_storage_dst;
  uint32_t storage_max_width;
  uint32_t storage_max_height;
  bool importable;
} kido_vk_coh_mod_info_t;

typedef struct {
  VkImage image;
  VkImageView storage_view;
  VkDeviceMemory memory;
  VkImageLayout layout;
  bool released_to_external;
  bool can_blit_dst;
  uint32_t width;
  uint32_t height;
  uint32_t stride;
  uint32_t drm_fourcc;
  uint64_t drm_modifier;
} kido_vk_coh_dst_t;

typedef struct {
  VkImageView view;
  void *backing;
  uint32_t mip;
  uint32_t layer;
  uint32_t ref_count;
} kido_vk_coh_src_view_t;

typedef struct {
  int fd;
  uint64_t client_id;
  uint32_t deferred_reply_count;
} kido_vk_coh_client_t;

typedef struct {
  VkCommandBuffer cmd_buf;
  VkFence fence;
  VkSemaphore sync_sem;
  VkDescriptorSet round_desc_set;
  bool fence_submitted;
  bool sync_sem_needs_recreate;
  bool used_unorm_mid;
  bool used_srgb_mid;
  bool used_mask_mid;
  bool reply_pending;
  uint64_t reply_client_id;
  uint64_t submit_start_ns;
  kido_vk_coh_resp_t pending_resp;
  void *pinned_src_backing;
  kido_vk_coh_src_view_t *pinned_src_view;
  kido_vk_coh_cache_item_t *pinned_dst_item;
  int32_t pinned_display_snap_idx;
} kido_vk_coh_slot_t;

typedef struct {
  VkImage image;
  VkImageView view;
  VkDeviceMemory mem;
  VkImageLayout layout;
  VkFormat vk_format;
  bool is_srgb;
  uint32_t width;
  uint32_t height;
  uint64_t alloc_bytes;
  VkCommandBuffer copy_cb;
  VkFence copy_fence;
  bool copy_submitted;
  void *copy_src_backing;
  uint32_t active_blit_refs;
} kido_vk_coh_display_snap_t;

typedef struct {
  bool enabled;
  bool device_lost;
  bool quarantine_vk;
  bool has_sync_fd;
  kido_vk_coh_sock_t sock;
  kido_vk_coh_client_t clients[KIDO_SEAMLESS_MAX_CLIENTS];
  size_t client_count;
  uint64_t next_client_id;

  kido_vk_coh_mod_info_t *mods;
  size_t mod_count;
  bool linear_fallback_importable;
  bool linear_fallback_blit_dst;
  bool linear_fallback_storage_dst;
  uint32_t linear_fallback_max_w;
  uint32_t linear_fallback_max_h;
  uint32_t linear_fallback_storage_max_w;
  uint32_t linear_fallback_storage_max_h;

  kido_vk_coh_cache_t cache;
  kido_vk_coh_slot_t slots[KIDO_SEAMLESS_BLIT_SLOTS];
  uint32_t slot_next;
  uint32_t inflight_count;
  uint32_t deferred_reply_slots;

  /* Latest guest display scanout presented via KMTL_OP/CMD_PRESENT_DRAWABLE. */
  void *display_backing;
  uint32_t display_mip;
  uint32_t display_layer;
  uint32_t display_width;
  uint32_t display_height;
  uint32_t display_present_seq;
  kido_vk_coh_display_snap_t display_snaps[2];
  int32_t display_snap_active;
  bool display_snap_pending;

  /* Pre-compiled SPIR-V rounded-rect and keyed shadow matte compute pipelines. */
  VkDescriptorSetLayout round_dsl;
  VkDescriptorPool round_dp;
  VkPipelineLayout round_pl;
  VkPipeline round_pipe_unknown;
  VkPipeline round_pipe_rgba8;
  bool round_is_push;
  bool round_init_tried;

  VkPipelineLayout matte_pl;
  VkPipeline matte_pipe_unknown;
  VkPipeline matte_pipe_rgba8;
  bool matte_init_tried;

  VkImage unorm_mid_img;
  VkDeviceMemory unorm_mid_mem;
  VkImageLayout unorm_mid_layout;
  uint32_t unorm_mid_w;
  uint32_t unorm_mid_h;
  uint64_t unorm_mid_alloc_bytes;

  VkImage srgb_mid_img;
  VkDeviceMemory srgb_mid_mem;
  VkImageLayout srgb_mid_layout;
  uint32_t srgb_mid_w;
  uint32_t srgb_mid_h;
  uint64_t srgb_mid_alloc_bytes;

  VkImage mask_mid_img;
  VkImageView mask_mid_view;
  VkDeviceMemory mask_mid_mem;
  uint32_t mask_mid_w;
  uint32_t mask_mid_h;
  uint64_t mask_mid_alloc_bytes;

  uint64_t blit_count;
  uint64_t display_blits;
  uint64_t rounded_direct_blits;
  uint64_t rounded_mid_blits;
  uint64_t matte_direct_blits;
  uint64_t matte_mid_blits;
  uint64_t cache_hits;
  uint64_t cache_misses;
  uint64_t sync_fd_exports;
  uint64_t fence_waits;
} kido_vk_seamless_t;

#endif /* __linux__ && !KIDO_VK_SEAMLESS_NO_VULKAN */

#ifdef __cplusplus
}
#endif
