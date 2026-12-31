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

#include "../gpu-worker/core/kmtl_core_cache.h"

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(VK_UUID_SIZE == KMTL_CACHE_UUID_SIZE, "VK_UUID_SIZE must match KMTL_CACHE_UUID_SIZE");
#endif

#define KIDO_VK_CACHE_MAGIC KMTL_CACHE_MAGIC
#define KIDO_VK_CACHE_VERSION KMTL_CACHE_VERSION
#define KIDO_VK_CACHE_MAX_BYTES KMTL_CACHE_MAX_BYTES
#define KIDO_VK_CACHE_MALI_SOFT_MAX_BYTES (8u * 1024u * 1024u)
#define KIDO_VK_CACHE_CODEGEN_EPOCH 2u
#define KIDO_VK_CACHE_HDR_BYTES KMTL_CACHE_HDR_BYTES
#define KIDO_VK_CACHE_DEFAULT_DEBOUNCE_NS KMTL_CACHE_DEFAULT_DEBOUNCE_NS

typedef kmtl_cache_key_t kido_vk_cache_key_t;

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
  size_t max_bytes;
  size_t loaded_bytes;
  size_t last_saved_bytes;
  uint32_t last_saved_crc32;
  uint64_t save_seq;
} kido_vk_cache_t;

/* Pure Vulkan-free helpers delegated to libkmtl_worker_core. */
uint32_t kido_vk_cache_crc32(const void *data, size_t len);
bool kido_vk_cache_resolve_dir(const char *override_dir, char *out_dir, size_t out_cap);
bool kido_vk_cache_build_path(const char *dir,
                              const kido_vk_cache_key_t *key,
                              char *out_path,
                              size_t out_cap);
bool kido_vk_cache_read_blob(const char *path,
                             const kido_vk_cache_key_t *expected_key,
                             uint8_t **out_data,
                             size_t *out_len,
                             uint32_t *out_crc32);
bool kido_vk_cache_write_blob(const char *dir,
                              const char *path,
                              const kido_vk_cache_key_t *key,
                              const uint8_t *data,
                              size_t len,
                              uint64_t seq,
                              uint32_t *out_crc32);

/* Vulkan VkPipelineCache lifecycle helpers. */
bool kido_vk_cache_open_capped(kido_vk_cache_t *c,
                               VkDevice device,
                               const kido_vk_cache_key_t *key,
                               const char *override_dir,
                               size_t max_bytes);
bool kido_vk_cache_open(kido_vk_cache_t *c,
                        VkDevice device,
                        const kido_vk_cache_key_t *key,
                        const char *override_dir);

static inline VkPipelineCache kido_vk_cache_handle(const kido_vk_cache_t *c) {
  return c ? c->handle : VK_NULL_HANDLE;
}

void kido_vk_cache_mark_dirty(kido_vk_cache_t *c, uint64_t now_ns);
bool kido_vk_cache_maybe_flush(kido_vk_cache_t *c, VkDevice device, uint64_t now_ns);
bool kido_vk_cache_flush(kido_vk_cache_t *c, VkDevice device);
void kido_vk_cache_close(kido_vk_cache_t *c, VkDevice device);

#endif /* KIDO_VK_CACHE_H */
