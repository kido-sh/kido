/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef KIDO_VK_CACHE_H
#define KIDO_VK_CACHE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <vulkan/vulkan.h>

#define KIDO_VK_CACHE_MAGIC 0x4B565043u /* "KVPC" */
#define KIDO_VK_CACHE_VERSION 1u
#define KIDO_VK_CACHE_MAX_BYTES (64u * 1024u * 1024u) /* 64 MiB hard cap */
#define KIDO_VK_CACHE_HDR_BYTES 56u
#define KIDO_VK_CACHE_DEFAULT_DEBOUNCE_NS (5ULL * 1000000000ULL)

typedef struct {
  uint32_t vendor_id;
  uint32_t device_id;
  uint32_t driver_version;
  uint32_t air2_abi_tag;
  uint8_t pipeline_cache_uuid[VK_UUID_SIZE];
} kido_vk_cache_key_t;

typedef struct {
  VkPipelineCache handle;
  kido_vk_cache_key_t key;
  char dir_path[4096];
  char file_path[4096];
  bool enabled;
  bool loaded_from_disk;
  bool dirty;
  uint64_t dirty_since_ns;
  uint64_t last_flush_ns;
  uint64_t debounce_ns;
  size_t loaded_bytes;
  size_t last_saved_bytes;
  uint32_t last_saved_crc32;
  uint64_t save_seq;
} kido_vk_cache_t;

/* Compute standard IEEE 802.3 CRC-32. */
uint32_t kido_vk_cache_crc32(const void *data, size_t len);

/*
 * Resolve cache directory from override_dir (if non-NULL), else KIDO_VK_CACHE_DIR,
 * else $XDG_CACHE_HOME/kido/vk-cache, else $HOME/.cache/kido/vk-cache.
 * Returns false if disabled ("none" or "0") or no valid directory is available.
 */
bool kido_vk_cache_resolve_dir(const char *override_dir, char *out_dir, size_t out_cap);

/* Build deterministic cache file path inside dir for key. */
bool kido_vk_cache_build_path(const char *dir,
                              const kido_vk_cache_key_t *key,
                              char *out_path,
                              size_t out_cap);

/*
 * Read and strictly validate an on-disk cache blob (O_NOFOLLOW, regular file,
 * <= 64 MiB, header magic/version/CRC32, exact key match, payload CRC32).
 * On success allocates *out_data (caller frees) and sets *out_len.
 * On missing/corrupt/stale/oversize file, returns false cleanly.
 */
bool kido_vk_cache_read_blob(const char *path,
                             const kido_vk_cache_key_t *expected_key,
                             uint8_t **out_data,
                             size_t *out_len,
                             uint32_t *out_crc32);

/*
 * Atomically write cache blob to path using a temp file in dir + fsync + rename
 * with O_NOFOLLOW protection. Rejects blobs larger than KIDO_VK_CACHE_MAX_BYTES.
 */
bool kido_vk_cache_write_blob(const char *dir,
                              const char *path,
                              const kido_vk_cache_key_t *key,
                              const uint8_t *data,
                              size_t len,
                              uint64_t seq,
                              uint32_t *out_crc32);

/* Open/load persistent VkPipelineCache for device. Never fails fatally on corrupt disk state. */
bool kido_vk_cache_open(kido_vk_cache_t *c,
                        VkDevice device,
                        const kido_vk_cache_key_t *key,
                        const char *override_dir);

/* Return the VkPipelineCache handle (or VK_NULL_HANDLE if disabled/uninitialized). */
static inline VkPipelineCache kido_vk_cache_handle(const kido_vk_cache_t *c) {
  return c ? c->handle : VK_NULL_HANDLE;
}

/* Mark cache dirty after creating a new compute or graphics pipeline. */
void kido_vk_cache_mark_dirty(kido_vk_cache_t *c, uint64_t now_ns);

/* Flush dirty cache to disk if debounce interval has elapsed. Call only outside hot paths. */
bool kido_vk_cache_maybe_flush(kido_vk_cache_t *c, VkDevice device, uint64_t now_ns);

/* Force flush of dirty cache to disk (e.g., clean worker shutdown). */
bool kido_vk_cache_flush(kido_vk_cache_t *c, VkDevice device);

/* Flush if dirty and destroy VkPipelineCache handle cleanly. */
void kido_vk_cache_close(kido_vk_cache_t *c, VkDevice device);

#endif /* KIDO_VK_CACHE_H */
