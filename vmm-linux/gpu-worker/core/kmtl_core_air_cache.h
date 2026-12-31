/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Vulkan/DRM/Mesa-free persistent AIR compilation cache bridge for KMTL GPU
 * workers. Harmonizes environment/CLI directory resolution with kmtl_core_cache
 * and dispatches storage/validation to libair2's air2_cache_* C99 ABI through a
 * thin function-pointer vtable (supporting static link, runtime dlopen, and
 * hermetic mock tests with zero duplicated serialization logic).
 */
#ifndef KIDO_KMTL_CORE_AIR_CACHE_H
#define KIDO_KMTL_CORE_AIR_CACHE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kmtl_core_cache.h"

#ifdef __cplusplus
extern "C" {
#endif

#define KMTL_AIR_CACHE_ABI_VERSION 1u
#define KMTL_AIR_CACHE_DEFAULT_MAX_BYTES (256ULL * 1024ULL * 1024ULL)
#define KMTL_AIR_CACHE_MAX_BYTECODE_BYTES (32u * 1024u * 1024u)
#define KMTL_AIR_CACHE_OPT_PASSES_EXPLICIT 0x80000000u

#define KMTL_AIR_TARGET_SPIRV     1u
#define KMTL_AIR_TARGET_WGSL      2u
#define KMTL_AIR_TARGET_GLSL      3u
#define KMTL_AIR_TARGET_AIRN      4u
#define KMTL_AIR_TARGET_SPIRV_BDA 5u

/* Matches air2_cache_mode_t in air2/include/air2.h. */
typedef enum {
  KMTL_AIR_CACHE_OFF = 0,
  KMTL_AIR_CACHE_RO = 1,
  KMTL_AIR_CACHE_RW = 2,
} kmtl_air_cache_mode_t;

/* ABI-exact mirrors of air2/include/air2.h cache and reflection structs. */
typedef struct kmtl_air2_cache_handle kmtl_air2_cache_handle_t;

typedef struct {
  uint32_t struct_size;
  uint32_t abi_version;
  uint32_t mode;
  uint32_t max_entry_bytes;
  uint64_t max_bytes;
  const char *dir;
  bool fsync_writes;
  uint8_t _pad[3];
  uint32_t touch_interval_secs;
  uint32_t reserved[4];
} kmtl_air2_cache_config_t;

typedef struct {
  uint32_t struct_size;
  uint32_t abi_version;
  uint32_t input_format;
  uint32_t target_format;
  const uint8_t *input;
  size_t input_len;
  const char *entry_point;
  const void *caps; /* const air2_target_caps_t * (84 bytes) */
  const void *fc;   /* const air2_func_const_t * (16 bytes each) */
  size_t num_fc;
  const uint8_t *extra_opts;
  size_t extra_opts_len;
  const char *compiler_version;
  uint64_t quirk_flags;
  uint32_t dynamic_tg_bytes;
  uint32_t opt_passes_bits;
  uint8_t input_digest[32];
  bool has_input_digest;
  uint8_t _digest_pad[3];
  uint32_t reserved[3];
} kmtl_air2_cache_key_desc_t;

typedef struct {
  uint32_t struct_size;
  uint32_t abi_version;
  uint64_t hits;
  uint64_t misses;
  uint64_t puts;
  uint64_t evictions;
  uint64_t corruptions;
  uint64_t io_errors;
  uint64_t bytes_read;
  uint64_t bytes_written;
  uint64_t estimated_bytes;
} kmtl_air2_cache_stats_t;

typedef struct {
  uint8_t *data;
  size_t data_len;
  uint32_t target_format;
  uint32_t binding_mask;
  uint32_t readonly_mask;
  uint32_t workgroup_size[3];
  char *entry_point;
} kmtl_air2_compile_result_t;

typedef struct {
  uint32_t struct_size;
  uint32_t abi_version;
  uint8_t fn_type;
  uint8_t _pad[3];
  uint32_t bind_group;
  uint32_t texture_mask;
  uint32_t sampler_mask;
  uint32_t vertex_input_mask;
  uint32_t color_output_mask;
  uint32_t varying_count;
  bool writes_depth;
  bool early_fragment_tests;
  bool writes_stencil;
  bool uses_layer;
  uint32_t immediate_slot;
  uint32_t immediate_size;
  uint32_t accel_struct_mask;
  uint32_t color_input_mask;
  uint32_t num_tg_slots;
  uint32_t tg_slot_mask;
  uint32_t push_ssbo_mask;
  uint32_t shader_flags;
} kmtl_air2_graphics_info_t;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(kmtl_air2_cache_stats_t) == 80u, "kmtl_air2_cache_stats_t ABI size");
_Static_assert(sizeof(kmtl_air2_graphics_info_t) == 72u, "kmtl_air2_graphics_info_t ABI size");
#if defined(__LP64__) || defined(_WIN64) || defined(__x86_64__) || defined(__aarch64__)
_Static_assert(sizeof(kmtl_air2_cache_config_t) == 56u, "kmtl_air2_cache_config_t ABI size");
_Static_assert(sizeof(kmtl_air2_cache_key_desc_t) == 152u, "kmtl_air2_cache_key_desc_t ABI size");
_Static_assert(sizeof(kmtl_air2_compile_result_t) == 48u, "kmtl_air2_compile_result_t ABI size");
#endif
#endif

/* Function-pointer vtable matching libair2's air2_cache_* C99 ABI. */
typedef int (*kmtl_pfn_air2_cache_hash_input_t)(const uint8_t *input,
                                                size_t input_len,
                                                uint8_t out_digest[32]);
typedef int (*kmtl_pfn_air2_cache_config_init_t)(kmtl_air2_cache_config_t *cfg,
                                                 uint32_t mode,
                                                 const char *dir);
typedef int (*kmtl_pfn_air2_cache_open_t)(const kmtl_air2_cache_config_t *cfg,
                                          kmtl_air2_cache_handle_t **out_cache,
                                          char *err_buf,
                                          size_t err_cap);
typedef void (*kmtl_pfn_air2_cache_close_t)(kmtl_air2_cache_handle_t *cache);
typedef int (*kmtl_pfn_air2_cache_get_t)(kmtl_air2_cache_handle_t *cache,
                                         const kmtl_air2_cache_key_desc_t *key,
                                         kmtl_air2_compile_result_t *out,
                                         char *err_buf,
                                         size_t err_cap);
typedef int (*kmtl_pfn_air2_cache_put_t)(kmtl_air2_cache_handle_t *cache,
                                         const kmtl_air2_cache_key_desc_t *key,
                                         const kmtl_air2_compile_result_t *res,
                                         const kmtl_air2_graphics_info_t *gfx_info,
                                         const void *tg_slots,
                                         size_t num_tg_slots,
                                         char *err_buf,
                                         size_t err_cap);
typedef int (*kmtl_pfn_air2_cache_stats_t)(const kmtl_air2_cache_handle_t *cache,
                                           kmtl_air2_cache_stats_t *out_stats);
typedef int (*kmtl_pfn_air2_cache_purge_t)(kmtl_air2_cache_handle_t *cache,
                                           uint64_t *out_removed,
                                           char *err_buf,
                                           size_t err_cap);
typedef void (*kmtl_pfn_air2_result_free_t)(kmtl_air2_compile_result_t *res);
typedef int (*kmtl_pfn_air2_result_get_gfx_t)(const kmtl_air2_compile_result_t *res,
                                              kmtl_air2_graphics_info_t *out);

typedef struct {
  kmtl_pfn_air2_cache_hash_input_t hash_input; /* optional */
  kmtl_pfn_air2_cache_config_init_t config_init;
  kmtl_pfn_air2_cache_open_t open;
  kmtl_pfn_air2_cache_close_t close;
  kmtl_pfn_air2_cache_get_t get;
  kmtl_pfn_air2_cache_put_t put;
  kmtl_pfn_air2_cache_stats_t stats;
  kmtl_pfn_air2_cache_purge_t purge;
  kmtl_pfn_air2_result_free_t result_free;
  kmtl_pfn_air2_result_get_gfx_t result_get_gfx_info;
} kmtl_air_cache_vtable_t;

typedef struct {
  kmtl_air_cache_vtable_t vt;
  kmtl_air2_cache_handle_t *handle;
  kmtl_air_cache_mode_t mode;
  char dir_path[4096];
  size_t max_bytecode_bytes;
  bool enabled;
  bool degraded;
  char degraded_reason[256];
} kmtl_core_air_cache_t;

/* Parse mode string ("off"/"0"/"none", "ro"/"readonly", "rw"/"readwrite"/"1"/"on"). */
bool kmtl_air_cache_parse_mode(const char *s, kmtl_air_cache_mode_t *out_mode);

/*
 * Resolve persistent AIR cache mode & directory from CLI overrides and
 * KIDO_AIR_CACHE / KIDO_AIR_CACHE_DIR (default OFF when both are unset).
 * Reuses kmtl_cache_resolve_dir_ex() for path & kill-switch validation.
 * Returns false only on malformed mode syntax; valid OFF returns true with
 * *out_mode == KMTL_AIR_CACHE_OFF.
 */
bool kmtl_air_cache_resolve_config(const char *override_mode,
                                   const char *override_dir,
                                   kmtl_air_cache_mode_t *out_mode,
                                   char *out_dir,
                                   size_t out_dir_cap);

/* Return true when all required vtable pointers are non-NULL. */
bool kmtl_air_cache_vtable_valid(const kmtl_air_cache_vtable_t *vt);

/*
 * Open the persistent AIR cache in mode/dir using vt.
 * - KMTL_AIR_CACHE_OFF: zero I/O, zero vtable calls, enabled = false.
 * - Missing vtable or open error (permissions/Landlock/symlink/unsupported):
 *   degrades cleanly to bypass (enabled = false, degraded = true) so shader
 *   compilation never fails.
 */
void kmtl_core_air_cache_open(kmtl_core_air_cache_t *c,
                              const kmtl_air_cache_vtable_t *vt,
                              kmtl_air_cache_mode_t mode,
                              const char *dir,
                              uint64_t max_bytes,
                              bool fsync_writes);

/* Close and release cache resources safely (idempotent). */
void kmtl_core_air_cache_close(kmtl_core_air_cache_t *c);

/* Compute domain-separated input digest via libair2 when hash_input is bound. */
bool kmtl_core_air_cache_hash_input(const kmtl_core_air_cache_t *c,
                                    const uint8_t *input,
                                    size_t input_len,
                                    uint8_t out_digest[32]);

/*
 * Look up a compiled shader + reflection metadata.
 * On hit, allocates caller-owned *out_bytes via malloc() and returns true.
 * Performs strict bytecode sanity checks (SPIR-V/AIRN magic, alignment, cap)
 * before returning true. Always returns false with zero I/O when disabled.
 */
bool kmtl_core_air_cache_lookup(kmtl_core_air_cache_t *c,
                                const kmtl_air2_cache_key_desc_t *key,
                                uint8_t **out_bytes,
                                size_t *out_len,
                                uint32_t *out_binding_mask,
                                uint32_t *out_readonly_mask,
                                uint32_t out_wg[3],
                                char *out_entry,
                                size_t out_entry_cap,
                                kmtl_air2_graphics_info_t *out_gfx_info,
                                bool *out_has_gfx_info);

/*
 * Store compiled bytecode + optional reflection metadata and tg_slots into the cache.
 * No-op unless enabled in KMTL_AIR_CACHE_RW mode and !seccomp_active.
 * Never propagates disk I/O errors as fatal compilation failures.
 */
bool kmtl_core_air_cache_store(kmtl_core_air_cache_t *c,
                               const kmtl_air2_cache_key_desc_t *key,
                               const uint8_t *bytes,
                               size_t len,
                               uint32_t target_format,
                               uint32_t binding_mask,
                               uint32_t readonly_mask,
                               const uint32_t wg[3],
                               const char *entry_point,
                               const kmtl_air2_graphics_info_t *gfx_info,
                               const void *tg_slots,
                               size_t num_tg_slots,
                               bool seccomp_active);

/* Query cumulative counters (returns false when disabled). */
bool kmtl_core_air_cache_stats(const kmtl_core_air_cache_t *c,
                               kmtl_air2_cache_stats_t *out_stats);

/* Purge entries in the active epoch directory (no-op unless RW). */
bool kmtl_core_air_cache_purge(kmtl_core_air_cache_t *c, uint64_t *out_removed);

#ifdef __cplusplus
}
#endif

#endif /* KIDO_KMTL_CORE_AIR_CACHE_H */
