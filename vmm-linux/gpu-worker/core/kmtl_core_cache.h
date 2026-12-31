/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Vulkan-free persistent pipeline cache blob storage (CRC-32 integrity,
 * O_NOFOLLOW regular-file checks, atomic temp + fsync + rename).
 */
#ifndef KIDO_KMTL_CORE_CACHE_H
#define KIDO_KMTL_CORE_CACHE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KMTL_CACHE_UUID_SIZE 16u
#define KMTL_CACHE_MAGIC 0x4B565043u /* "KVPC" */
#define KMTL_CACHE_VERSION 1u
#define KMTL_CACHE_MAX_BYTES (64u * 1024u * 1024u) /* 64 MiB hard cap */
#define KMTL_CACHE_HDR_BYTES 56u
#define KMTL_CACHE_DEFAULT_DEBOUNCE_NS (5ULL * 1000000000ULL)

typedef struct {
  uint32_t vendor_id;
  uint32_t device_id;
  uint32_t driver_version;
  uint32_t air2_abi_tag;
  uint8_t pipeline_cache_uuid[KMTL_CACHE_UUID_SIZE];
} kmtl_cache_key_t;

/* Compute standard IEEE 802.3 CRC-32. */
uint32_t kmtl_cache_crc32(const void *data, size_t len);

/* ASCII case-insensitive equality helper shared across cache config parsers. */
bool kmtl_cache_ascii_ieq(const char *a, const char *b);

/* Return true if s is a cache kill-switch token ("none", "0", "off", "false", "disabled"). */
bool kmtl_cache_is_disabled_token(const char *s);

/*
 * Generic cache directory resolver shared across Vulkan pipeline cache and AIR shader cache:
 *   1. override_dir (if non-NULL and non-empty), else getenv(env_var)
 *   2. If disabled token ("none"/"0"/"off"/"false"/"disabled") -> returns false
 *   3. If explicit non-empty value -> must be an absolute path starting with '/'
 *   4. If unset and fallback_default is true -> $XDG_CACHE_HOME/<default_subdir>,
 *      else $HOME/.cache/<default_subdir>.
 */
bool kmtl_cache_resolve_dir_ex(const char *override_dir,
                               const char *env_var,
                               const char *default_subdir,
                               bool fallback_default,
                               char *out_dir,
                               size_t out_cap);

/*
 * Resolve cache directory from override_dir (if non-NULL), else KIDO_VK_CACHE_DIR,
 * else $XDG_CACHE_HOME/kido/vk-cache, else $HOME/.cache/kido/vk-cache.
 * Returns false if disabled ("none" or "0") or no valid directory is available.
 */
bool kmtl_cache_resolve_dir(const char *override_dir, char *out_dir, size_t out_cap);

/* Build deterministic cache file path inside dir for key. */
bool kmtl_cache_build_path(const char *dir,
                           const kmtl_cache_key_t *key,
                           char *out_path,
                           size_t out_cap);

/*
 * Read and strictly validate an on-disk cache blob (O_NOFOLLOW, regular file,
 * <= max_bytes (clamped to 64 MiB), header magic/version/CRC32, exact key
 * match, payload CRC32) before allocating payload memory.
 */
bool kmtl_cache_read_blob_capped(const char *path,
                                 const kmtl_cache_key_t *expected_key,
                                 size_t max_bytes,
                                 uint8_t **out_data,
                                 size_t *out_len,
                                 uint32_t *out_crc32);

bool kmtl_cache_read_blob(const char *path,
                          const kmtl_cache_key_t *expected_key,
                          uint8_t **out_data,
                          size_t *out_len,
                          uint32_t *out_crc32);

/*
 * Atomically write cache blob to path using a temp file in dir + fsync + rename
 * with O_NOFOLLOW protection. Rejects blobs larger than KMTL_CACHE_MAX_BYTES.
 */
bool kmtl_cache_write_blob(const char *dir,
                           const char *path,
                           const kmtl_cache_key_t *key,
                           const uint8_t *data,
                           size_t len,
                           uint64_t seq,
                           uint32_t *out_crc32);

#ifdef __cplusplus
}
#endif

#endif /* KIDO_KMTL_CORE_CACHE_H */
