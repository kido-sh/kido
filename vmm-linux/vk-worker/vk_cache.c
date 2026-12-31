/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "vk_cache.h"

#include <stdlib.h>
#include <string.h>

uint32_t kido_vk_cache_crc32(const void *data, size_t len) {
  return kmtl_cache_crc32(data, len);
}

bool kido_vk_cache_resolve_dir(const char *override_dir, char *out_dir, size_t out_cap) {
  return kmtl_cache_resolve_dir(override_dir, out_dir, out_cap);
}

bool kido_vk_cache_build_path(const char *dir,
                              const kido_vk_cache_key_t *key,
                              char *out_path,
                              size_t out_cap) {
  return kmtl_cache_build_path(dir, key, out_path, out_cap);
}

bool kido_vk_cache_read_blob(const char *path,
                             const kido_vk_cache_key_t *expected_key,
                             uint8_t **out_data,
                             size_t *out_len,
                             uint32_t *out_crc32) {
  return kmtl_cache_read_blob(path, expected_key, out_data, out_len, out_crc32);
}

bool kido_vk_cache_write_blob(const char *dir,
                              const char *path,
                              const kido_vk_cache_key_t *key,
                              const uint8_t *data,
                              size_t len,
                              uint64_t seq,
                              uint32_t *out_crc32) {
  return kmtl_cache_write_blob(dir, path, key, data, len, seq, out_crc32);
}

static size_t effective_cache_max_bytes(size_t requested) {
  if (requested == 0 || requested > KIDO_VK_CACHE_MAX_BYTES) {
    return KIDO_VK_CACHE_MAX_BYTES;
  }
  return requested;
}

bool kido_vk_cache_open_capped(kido_vk_cache_t *c,
                               VkDevice device,
                               const kido_vk_cache_key_t *key,
                               const char *override_dir,
                               size_t max_bytes) {
  if (!c || device == VK_NULL_HANDLE || !key) return false;
  memset(c, 0, sizeof(*c));
  c->handle = VK_NULL_HANDLE;
  c->key = *key;
  c->debounce_ns = KIDO_VK_CACHE_DEFAULT_DEBOUNCE_NS;
  c->max_bytes = effective_cache_max_bytes(max_bytes);

  if (!kmtl_cache_resolve_dir(override_dir, c->dir_path, sizeof(c->dir_path))) {
    c->enabled = false;
    return true;
  }
  if (!kmtl_cache_build_path(c->dir_path, key, c->file_path, sizeof(c->file_path))) {
    c->enabled = false;
    return true;
  }
  c->enabled = true;

  uint8_t *blob = NULL;
  size_t blob_len = 0;
  uint32_t blob_crc = 0;
  bool loaded = kmtl_cache_read_blob_capped(c->file_path, key, c->max_bytes,
                                            &blob, &blob_len, &blob_crc);

  VkPipelineCacheCreateInfo pcci = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_CACHE_CREATE_INFO,
      .initialDataSize = loaded ? blob_len : 0,
      .pInitialData = loaded ? blob : NULL,
  };
  VkResult vr = vkCreatePipelineCache(device, &pcci, NULL, &c->handle);
  if (vr != VK_SUCCESS && loaded) {
    pcci.initialDataSize = 0;
    pcci.pInitialData = NULL;
    loaded = false;
    vr = vkCreatePipelineCache(device, &pcci, NULL, &c->handle);
  }
  free(blob);

  if (vr != VK_SUCCESS) {
    c->handle = VK_NULL_HANDLE;
    c->enabled = false;
    return false;
  }

  c->loaded_from_disk = loaded;
  if (loaded) {
    c->loaded_bytes = blob_len;
    c->last_saved_bytes = blob_len;
    c->last_saved_crc32 = blob_crc;
  }
  return true;
}

bool kido_vk_cache_open(kido_vk_cache_t *c,
                        VkDevice device,
                        const kido_vk_cache_key_t *key,
                        const char *override_dir) {
  return kido_vk_cache_open_capped(c, device, key, override_dir, KIDO_VK_CACHE_MAX_BYTES);
}

void kido_vk_cache_mark_dirty(kido_vk_cache_t *c, uint64_t now_ns) {
  if (!c || !c->enabled || c->handle == VK_NULL_HANDLE) return;
  if (!c->dirty) {
    c->dirty = true;
    c->dirty_since_ns = now_ns;
  }
}

bool kido_vk_cache_flush(kido_vk_cache_t *c, VkDevice device) {
  if (!c || !c->enabled || c->handle == VK_NULL_HANDLE || device == VK_NULL_HANDLE) {
    return false;
  }
  if (!c->dirty) return true;

  size_t max_bytes = effective_cache_max_bytes(c->max_bytes);
  size_t sz = 0;
  if (vkGetPipelineCacheData(device, c->handle, &sz, NULL) != VK_SUCCESS) {
    return false;
  }
  if (sz == 0 || sz > max_bytes) {
    c->dirty = false;
    return false;
  }

  uint8_t *buf = malloc(sz);
  if (!buf) return false;
  VkResult vr = vkGetPipelineCacheData(device, c->handle, &sz, buf);
  if ((vr != VK_SUCCESS && vr != VK_INCOMPLETE) || sz == 0 || sz > max_bytes) {
    free(buf);
    return false;
  }

  uint32_t crc = kmtl_cache_crc32(buf, sz);
  if (sz == c->last_saved_bytes && crc == c->last_saved_crc32) {
    free(buf);
    c->dirty = false;
    return true;
  }

  uint32_t written_crc = 0;
  bool ok = kmtl_cache_write_blob(c->dir_path, c->file_path, &c->key, buf, sz,
                                  ++c->save_seq, &written_crc);
  free(buf);
  if (ok) {
    c->dirty = false;
    c->last_saved_bytes = sz;
    c->last_saved_crc32 = written_crc;
  }
  return ok;
}

bool kido_vk_cache_maybe_flush(kido_vk_cache_t *c, VkDevice device, uint64_t now_ns) {
  if (!c || !c->enabled || !c->dirty || c->handle == VK_NULL_HANDLE) return false;
  if (now_ns >= c->dirty_since_ns && (now_ns - c->dirty_since_ns) >= c->debounce_ns) {
    bool ok = kido_vk_cache_flush(c, device);
    c->last_flush_ns = now_ns;
    return ok;
  }
  return false;
}

void kido_vk_cache_close(kido_vk_cache_t *c, VkDevice device) {
  if (!c) return;
  if (c->enabled && c->dirty && c->handle != VK_NULL_HANDLE && device != VK_NULL_HANDLE) {
    (void)kido_vk_cache_flush(c, device);
  }
  if (c->handle != VK_NULL_HANDLE && device != VK_NULL_HANDLE) {
    vkDestroyPipelineCache(device, c->handle, NULL);
  }
  c->handle = VK_NULL_HANDLE;
  c->enabled = false;
  c->dirty = false;
}
