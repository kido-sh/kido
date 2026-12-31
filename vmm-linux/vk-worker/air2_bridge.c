/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "air2_bridge.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef KIDO_HAVE_AIR2
#include <dlfcn.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define KIDO_SPIRV_MAGIC 0x07230203u
#define KIDO_FN_VERTEX   1u
#define KIDO_FN_FRAGMENT 2u
#define KIDO_FN_KERNEL   3u

/* --- Direct vs. optional dlopen() ABI v1 dispatch --- */

typedef uint32_t (*fn_abi_version_t)(void);
typedef air2_status_t (*fn_caps_init_t)(air2_target_caps_t *, air2_profile_t);
typedef air2_status_t (*fn_resolve_gpu_quirks_t)(const air2_gpu_device_desc_t *,
                                                 air2_gpu_quirk_result_t *,
                                                 char *,
                                                 size_t);
typedef air2_status_t (*fn_caps_apply_quirks_t)(air2_target_caps_t *, uint64_t);
typedef air2_status_t (*fn_mlib_inspect_t)(const uint8_t *, size_t, air2_metallib_index_t *, char *, size_t);
typedef air2_status_t (*fn_msl_inspect_t)(const char *, size_t, bool, air2_metallib_index_t *, char *, size_t);
typedef void (*fn_index_free_t)(air2_metallib_index_t *);
typedef air2_status_t (*fn_compile_msl_t)(const char *, size_t, const air2_msl_macro_t *, size_t,
                                          const char *, uint32_t, const air2_target_caps_t *,
                                          air2_compile_result_t *, char *, size_t);
typedef void (*fn_result_free_t)(air2_compile_result_t *);
typedef air2_status_t (*fn_get_gfx_info_t)(const air2_compile_result_t *, air2_graphics_info_t *);
typedef air2_context_t *(*fn_ctx_create_t)(void);
typedef void (*fn_ctx_destroy_t)(air2_context_t *);
typedef air2_status_t (*fn_ctx_compile_t)(air2_context_t *, const uint8_t *, size_t, uint32_t,
                                          uint32_t, const char *, const air2_target_caps_t *,
                                          air2_compile_result_t *, char *, size_t);
typedef air2_status_t (*fn_compile_with_fc_t)(air2_context_t *, const uint8_t *, size_t, uint32_t,
                                              uint32_t, const char *, const air2_func_const_t *,
                                              size_t, const air2_target_caps_t *,
                                              air2_compile_result_t *, char *, size_t);

typedef struct {
  bool ready;
  bool cache_ready;
  fn_abi_version_t abi_version;
  fn_caps_init_t caps_init_preset;
  fn_resolve_gpu_quirks_t resolve_gpu_quirks;
  fn_caps_apply_quirks_t caps_apply_gpu_quirks;
  fn_mlib_inspect_t metallib_inspect;
  fn_msl_inspect_t msl_inspect;
  fn_index_free_t index_free;
  fn_compile_msl_t compile_msl;
  fn_result_free_t result_free;
  fn_get_gfx_info_t result_get_graphics_info;
  fn_ctx_create_t context_create;
  fn_ctx_destroy_t context_destroy;
  fn_ctx_compile_t context_compile;
  fn_compile_with_fc_t compile_with_fc;
  kmtl_air_cache_vtable_t cache_vt;
} air2_api_t;

static air2_api_t g_air2;
static pthread_once_t g_air2_once = PTHREAD_ONCE_INIT;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(air2_target_caps_t) == 84u, "air2_target_caps_t ABI size drift");
_Static_assert(sizeof(air2_func_const_t) == 16u, "air2_func_const_t ABI size drift");
_Static_assert(sizeof(air2_graphics_info_t) == 72u, "air2_graphics_info_t ABI size drift");
_Static_assert(sizeof(air2_gpu_quirk_result_t) == 48u, "air2_gpu_quirk_result_t ABI size drift");
#endif

#if defined(KIDO_HAVE_AIR2) && defined(AIR2_CACHE_SCHEMA_VERSION)
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(KMTL_AIR_CACHE_ABI_VERSION == AIR2_ABI_VERSION, "AIR cache ABI version drift");
_Static_assert(sizeof(kmtl_air2_cache_config_t) == sizeof(air2_cache_config_t),
               "kmtl_air2_cache_config_t ABI drift");
_Static_assert(sizeof(kmtl_air2_cache_key_desc_t) == sizeof(air2_cache_key_desc_t),
               "kmtl_air2_cache_key_desc_t ABI drift");
_Static_assert(sizeof(kmtl_air2_cache_stats_t) == sizeof(air2_cache_stats_t),
               "kmtl_air2_cache_stats_t ABI drift");
_Static_assert(sizeof(kmtl_air2_compile_result_t) == sizeof(air2_compile_result_t),
               "kmtl_air2_compile_result_t ABI drift");
_Static_assert(sizeof(kmtl_air2_graphics_info_t) == sizeof(air2_graphics_info_t),
               "kmtl_air2_graphics_info_t ABI drift");
#endif
static int bridge_cache_hash_input(const uint8_t *input, size_t input_len, uint8_t out_digest[32]) {
  return (int)air2_cache_hash_input(input, input_len, out_digest);
}
static int bridge_cache_config_init(kmtl_air2_cache_config_t *cfg, uint32_t mode, const char *dir) {
  return (int)air2_cache_config_init((air2_cache_config_t *)cfg, (air2_cache_mode_t)mode, dir);
}
static int bridge_cache_open(const kmtl_air2_cache_config_t *cfg,
                             kmtl_air2_cache_handle_t **out_cache,
                             char *err_buf,
                             size_t err_cap) {
  return (int)air2_cache_open((const air2_cache_config_t *)cfg, (air2_cache_t **)out_cache,
                              err_buf, err_cap);
}
static void bridge_cache_close(kmtl_air2_cache_handle_t *cache) {
  air2_cache_close((air2_cache_t *)cache);
}
static int bridge_cache_get(kmtl_air2_cache_handle_t *cache,
                            const kmtl_air2_cache_key_desc_t *key,
                            kmtl_air2_compile_result_t *out,
                            char *err_buf,
                            size_t err_cap) {
  return (int)air2_cache_get((air2_cache_t *)cache, (const air2_cache_key_desc_t *)key,
                             (air2_compile_result_t *)out, err_buf, err_cap);
}
static int bridge_cache_put(kmtl_air2_cache_handle_t *cache,
                            const kmtl_air2_cache_key_desc_t *key,
                            const kmtl_air2_compile_result_t *res,
                            const kmtl_air2_graphics_info_t *gfx_info,
                            const void *tg_slots,
                            size_t num_tg_slots,
                            char *err_buf,
                            size_t err_cap) {
  return (int)air2_cache_put((air2_cache_t *)cache, (const air2_cache_key_desc_t *)key,
                             (const air2_compile_result_t *)res,
                             (const air2_graphics_info_t *)gfx_info,
                             (const air2_tg_slot_info_t *)tg_slots, num_tg_slots, err_buf,
                             err_cap);
}
static int bridge_cache_stats(const kmtl_air2_cache_handle_t *cache,
                              kmtl_air2_cache_stats_t *out_stats) {
  return (int)air2_cache_stats((const air2_cache_t *)cache, (air2_cache_stats_t *)out_stats);
}
static int bridge_cache_purge(kmtl_air2_cache_handle_t *cache,
                              uint64_t *out_removed,
                              char *err_buf,
                              size_t err_cap) {
  return (int)air2_cache_purge((air2_cache_t *)cache, out_removed, err_buf, err_cap);
}
static void bridge_result_free(kmtl_air2_compile_result_t *res) {
  air2_result_free((air2_compile_result_t *)res);
}
static int bridge_result_get_gfx(const kmtl_air2_compile_result_t *res,
                                 kmtl_air2_graphics_info_t *out) {
  return (int)air2_result_get_graphics_info((const air2_compile_result_t *)res,
                                            (air2_graphics_info_t *)out);
}
#endif

static void init_air2_api_once(void) {
#ifdef KIDO_HAVE_AIR2
  g_air2.abi_version = air2_abi_version;
  g_air2.caps_init_preset = air2_caps_init_preset;
  g_air2.resolve_gpu_quirks = air2_resolve_gpu_quirks;
  g_air2.caps_apply_gpu_quirks = air2_caps_apply_gpu_quirks;
  g_air2.metallib_inspect = air2_metallib_inspect;
  g_air2.msl_inspect = air2_msl_inspect;
  g_air2.index_free = air2_index_free;
  g_air2.compile_msl = air2_compile_msl;
  g_air2.result_free = air2_result_free;
  g_air2.result_get_graphics_info = air2_result_get_graphics_info;
  g_air2.context_create = air2_context_create;
  g_air2.context_destroy = air2_context_destroy;
  g_air2.context_compile = air2_context_compile;
  g_air2.compile_with_fc = air2_compile_with_fc;
#if defined(AIR2_CACHE_SCHEMA_VERSION)
  g_air2.cache_vt.hash_input = bridge_cache_hash_input;
  g_air2.cache_vt.config_init = bridge_cache_config_init;
  g_air2.cache_vt.open = bridge_cache_open;
  g_air2.cache_vt.close = bridge_cache_close;
  g_air2.cache_vt.get = bridge_cache_get;
  g_air2.cache_vt.put = bridge_cache_put;
  g_air2.cache_vt.stats = bridge_cache_stats;
  g_air2.cache_vt.purge = bridge_cache_purge;
  g_air2.cache_vt.result_free = bridge_result_free;
  g_air2.cache_vt.result_get_gfx_info = bridge_result_get_gfx;
#endif
  g_air2.ready = (g_air2.abi_version() == AIR2_ABI_VERSION);
  g_air2.cache_ready = g_air2.ready && kmtl_air_cache_vtable_valid(&g_air2.cache_vt);
#else
#ifdef __APPLE__
  const char *cands[5] = {
      getenv("KIDO_AIR2_LIB"),
      getenv("AIR2_LIB"),
      "/usr/local/lib/libair2.dylib",
      "/opt/homebrew/lib/libair2.dylib",
      "libair2.dylib",
  };
#else
  char exe_sibling[4096];
  const char *sibling_cand = NULL;
  ssize_t exe_len = readlink("/proc/self/exe", exe_sibling, sizeof(exe_sibling) - 1);
  if (exe_len > 0 && (size_t)exe_len < sizeof(exe_sibling)) {
    exe_sibling[exe_len] = '\0';
    char *slash = strrchr(exe_sibling, '/');
    if (slash) {
      size_t dir_len = (size_t)(slash - exe_sibling);
      static const char kLib[] = "/libair2.so";
      if (dir_len + sizeof(kLib) <= sizeof(exe_sibling)) {
        memcpy(slash, kLib, sizeof(kLib));
        struct stat st;
        if (lstat(exe_sibling, &st) == 0 && S_ISREG(st.st_mode) &&
            (st.st_mode & 0022) == 0) {
          sibling_cand = exe_sibling;
        }
      }
    }
  }
  const char *cands[7] = {
      getenv("KIDO_AIR2_LIB"),
      getenv("AIR2_LIB"),
      sibling_cand,
      "/usr/local/lib/libair2.so",
      "/usr/lib/libair2.so",
      "/usr/lib/aarch64-linux-gnu/libair2.so",
      "libair2.so",
  };
#endif
  size_t ncands = sizeof(cands) / sizeof(cands[0]);
  void *h = NULL;
  for (size_t i = 0; i < ncands; i++) {
    if (!cands[i] || cands[i][0] == '\0') continue;
    h = dlopen(cands[i], RTLD_NOW | RTLD_LOCAL);
    if (h) break;
  }
  if (!h) return;
  air2_api_t tmp;
  memset(&tmp, 0, sizeof(tmp));
  *(void **)(&tmp.abi_version) = dlsym(h, "air2_abi_version");
  *(void **)(&tmp.caps_init_preset) = dlsym(h, "air2_caps_init_preset");
  *(void **)(&tmp.resolve_gpu_quirks) = dlsym(h, "air2_resolve_gpu_quirks");
  *(void **)(&tmp.caps_apply_gpu_quirks) = dlsym(h, "air2_caps_apply_gpu_quirks");
  *(void **)(&tmp.metallib_inspect) = dlsym(h, "air2_metallib_inspect");
  *(void **)(&tmp.msl_inspect) = dlsym(h, "air2_msl_inspect");
  *(void **)(&tmp.index_free) = dlsym(h, "air2_index_free");
  *(void **)(&tmp.compile_msl) = dlsym(h, "air2_compile_msl");
  *(void **)(&tmp.result_free) = dlsym(h, "air2_result_free");
  *(void **)(&tmp.result_get_graphics_info) = dlsym(h, "air2_result_get_graphics_info");
  *(void **)(&tmp.context_create) = dlsym(h, "air2_context_create");
  *(void **)(&tmp.context_destroy) = dlsym(h, "air2_context_destroy");
  *(void **)(&tmp.context_compile) = dlsym(h, "air2_context_compile");
  *(void **)(&tmp.compile_with_fc) = dlsym(h, "air2_compile_with_fc");
  *(void **)(&tmp.cache_vt.hash_input) = dlsym(h, "air2_cache_hash_input");
  *(void **)(&tmp.cache_vt.config_init) = dlsym(h, "air2_cache_config_init");
  *(void **)(&tmp.cache_vt.open) = dlsym(h, "air2_cache_open");
  *(void **)(&tmp.cache_vt.close) = dlsym(h, "air2_cache_close");
  *(void **)(&tmp.cache_vt.get) = dlsym(h, "air2_cache_get");
  *(void **)(&tmp.cache_vt.put) = dlsym(h, "air2_cache_put");
  *(void **)(&tmp.cache_vt.stats) = dlsym(h, "air2_cache_stats");
  *(void **)(&tmp.cache_vt.purge) = dlsym(h, "air2_cache_purge");
  tmp.cache_vt.result_free = (kmtl_pfn_air2_result_free_t)tmp.result_free;
  tmp.cache_vt.result_get_gfx_info = (kmtl_pfn_air2_result_get_gfx_t)tmp.result_get_graphics_info;
  if (!tmp.abi_version || !tmp.caps_init_preset || !tmp.metallib_inspect || !tmp.msl_inspect ||
      !tmp.index_free || !tmp.compile_msl || !tmp.result_free || !tmp.result_get_graphics_info ||
      !tmp.context_create || !tmp.context_destroy || !tmp.context_compile ||
      tmp.abi_version() != AIR2_ABI_VERSION) {
    dlclose(h);
    return;
  }
  tmp.ready = true;
  tmp.cache_ready = kmtl_air_cache_vtable_valid(&tmp.cache_vt);
  g_air2 = tmp;
#endif
}

static const air2_api_t *load_air2_api(void) {
  (void)pthread_once(&g_air2_once, init_air2_api_once);
  return g_air2.ready ? &g_air2 : NULL;
}

bool kido_air2_available(void) {
  return load_air2_api() != NULL;
}

bool kido_air2_bind_cache_vtable(kmtl_air_cache_vtable_t *out_vt) {
  if (!out_vt) return false;
  memset(out_vt, 0, sizeof(*out_vt));
  const air2_api_t *api = load_air2_api();
  if (!api || !api->cache_ready) return false;
  *out_vt = api->cache_vt;
  return true;
}

static void set_err(char *err_buf, size_t err_cap, const char *msg) {
  if (err_buf && err_cap > 0) {
    snprintf(err_buf, err_cap, "%s", msg ? msg : "air2 error");
  }
}

static uint32_t sanitize_pow2_align(uint32_t v) {
  if (v <= 1u) return v;
  if ((v & (v - 1u)) == 0u) return v;
  uint32_t p = 1u;
  while (p <= (v >> 1)) {
    p <<= 1;
  }
  return p;
}

void kido_air2_eval_coop_matrix_modes(const kido_air2_coop_mode_t *modes,
                                      size_t count,
                                      bool has_fp16_storage,
                                      bool *out_fp16_8x8,
                                      bool *out_fp32_8x8) {
  bool fp16_f16 = false;
  bool fp16_f32 = false;
  bool fp32_f32 = false;

  if (modes) {
    for (size_t i = 0; i < count; i++) {
      const kido_air2_coop_mode_t *m = &modes[i];
      if (!m->all_float || !m->is_subgroup_scope || m->saturating_accum) continue;
      if (m->m_size != 8u || m->n_size != 8u || m->k_size != 8u) continue;
      if (m->a_bits == 16u && m->b_bits == 16u && m->c_bits == 16u && m->result_bits == 16u) {
        fp16_f16 = true;
      } else if (m->a_bits == 16u && m->b_bits == 16u && m->c_bits == 32u && m->result_bits == 32u) {
        fp16_f32 = true;
      } else if (m->a_bits == 32u && m->b_bits == 32u && m->c_bits == 32u && m->result_bits == 32u) {
        fp32_f32 = true;
      }
    }
  }

  if (out_fp16_8x8) *out_fp16_8x8 = has_fp16_storage && fp16_f16 && fp16_f32;
  if (out_fp32_8x8) *out_fp32_8x8 = fp32_f32;
}

uint32_t kido_air2_effective_immediate_bytes(uint32_t dev_max_push_bytes,
                                             uint32_t requested_cap) {
  if (requested_cap == 0u || dev_max_push_bytes < 128u) return 0u;
  uint32_t eff = (requested_cap < dev_max_push_bytes) ? requested_cap : dev_max_push_bytes;
  if (eff > KIDO_AIR2_MAX_IMMEDIATE_BYTES) eff = KIDO_AIR2_MAX_IMMEDIATE_BYTES;
  eff &= ~3u;
  return (eff >= 4u) ? eff : 0u;
}

bool kido_air2_build_caps(const kido_air2_hw_info_t *hw, air2_target_caps_t *out_caps) {
  const air2_api_t *api = load_air2_api();
  if (!api || !hw || !out_caps) return false;
  if (api->abi_version() != AIR2_ABI_VERSION) return false;

  if (api->caps_init_preset(out_caps, AIR2_PROFILE_VULKAN_GENERIC) != AIR2_OK) {
    return false;
  }

  out_caps->local_size_spec_id_base = KIDO_AIR2_LOCAL_SIZE_SPEC_ID_BASE;
  out_caps->has_float16 = hw->has_float16;
  out_caps->has_bfloat16 = hw->has_bfloat16;
  out_caps->has_int16 = hw->has_int16;
  out_caps->has_int8 = hw->has_int8;
  out_caps->has_storage_16bit = hw->has_storage_16bit;
  out_caps->has_storage_8bit = hw->has_storage_8bit;
  out_caps->has_int64 = hw->has_int64;
  out_caps->has_coop_matrix_fp16_8x8 =
      hw->has_coop_matrix_fp16_8x8 && hw->has_float16 && hw->has_storage_16bit;
  out_caps->has_coop_matrix_fp32_8x8 = hw->has_coop_matrix_fp32_8x8;
  out_caps->has_ray_query = hw->has_ray_query;
  out_caps->has_subgroup_extended_types = hw->has_subgroup_extended_types;
  out_caps->has_stencil_export = hw->has_stencil_export;
  out_caps->has_robust_buffer_access2 = hw->has_robust_buffer_access2;
  out_caps->has_storage_image_read_without_format = hw->has_storage_image_read_without_format;
  out_caps->has_clip_distance = hw->has_clip_distance;
  out_caps->has_vertex_stores_and_atomics = hw->has_vertex_stores_and_atomics;
  if (hw->max_workgroup_memory > 0u) {
    out_caps->max_workgroup_memory = hw->max_workgroup_memory;
  }
  out_caps->subgroup_ops = hw->subgroup_ops;
  out_caps->subgroup_size = hw->subgroup_size ? hw->subgroup_size : 16u;
  out_caps->ssbo_offset_align = sanitize_pow2_align(hw->ssbo_offset_align);
  out_caps->max_immediate_bytes =
      kido_air2_effective_immediate_bytes(KIDO_AIR2_MAX_IMMEDIATE_BYTES, hw->max_immediate_bytes);
  out_caps->max_storage_buffer_range = hw->max_storage_buffer_range;
  out_caps->quirk_flags_lo = (uint32_t)(hw->quirk_flags & 0xFFFFFFFFu);
  out_caps->quirk_flags_hi = (uint32_t)(hw->quirk_flags >> 32);
  if (hw->quirk_flags != 0ULL && api->caps_apply_gpu_quirks) {
    if (api->caps_apply_gpu_quirks(out_caps, hw->quirk_flags) != AIR2_OK) {
      return false;
    }
  }
  return true;
}

bool kido_air2_resolve_gpu_quirks(uint32_t vendor_id,
                                  uint32_t driver_id,
                                  const char *device_name,
                                  const char *driver_version_str,
                                  uint64_t *out_quirk_flags) {
  if (out_quirk_flags) *out_quirk_flags = 0ULL;
  const air2_api_t *api = load_air2_api();
  if (!api || !api->resolve_gpu_quirks || !out_quirk_flags) return false;

  air2_gpu_device_desc_t desc;
  memset(&desc, 0, sizeof(desc));
  desc.struct_size = (uint32_t)sizeof(desc);
  desc.abi_version = AIR2_ABI_VERSION;
  desc.vendor_id = vendor_id;
  desc.driver_id = driver_id;
  if (device_name && device_name[0] != '\0') {
    size_t n = strlen(device_name);
    if (n > 256u) n = 256u;
    desc.device_name = device_name;
    desc.device_name_len = n;
  }
  if (driver_version_str && driver_version_str[0] != '\0') {
    size_t n = strlen(driver_version_str);
    if (n > 64u) n = 64u;
    desc.driver_version_str = driver_version_str;
    desc.driver_version_str_len = n;
  }

  air2_gpu_quirk_result_t qres;
  memset(&qres, 0, sizeof(qres));
  qres.struct_size = (uint32_t)sizeof(qres);
  qres.abi_version = AIR2_ABI_VERSION;
  if (api->resolve_gpu_quirks(&desc, &qres, NULL, 0u) != AIR2_OK) {
    return false;
  }
  *out_quirk_flags = qres.quirk_flags;
  return true;
}

static uint32_t f16_bits_to_f32_bits(uint16_t h) {
  uint32_t sign = (uint32_t)(h & 0x8000u) << 16;
  uint32_t exp = (uint32_t)((h >> 10) & 0x1Fu);
  uint32_t mant = (uint32_t)(h & 0x03FFu);
  if (exp == 0u) {
    if (mant == 0u) return sign;
    exp = 127u - 14u;
    while ((mant & 0x0400u) == 0u) {
      mant <<= 1;
      exp--;
    }
    mant &= 0x03FFu;
    return sign | (exp << 23) | (mant << 13);
  }
  if (exp == 31u) {
    return sign | 0x7F800000u | (mant << 13);
  }
  return sign | ((exp + (127u - 15u)) << 23) | (mant << 13);
}

bool kido_air2_convert_func_const(uint32_t index,
                                  uint32_t mtl_data_type,
                                  const uint8_t *value,
                                  uint32_t value_len,
                                  air2_func_const_t *out_fc) {
  if (!value || !out_fc || index > AIR2_MAX_FC_SPEC_ID) return false;
  memset(out_fc, 0, sizeof(*out_fc));
  out_fc->index = index;

  switch (mtl_data_type) {
  case 53u: /* MTLDataTypeBool */
    if (value_len != 1u) return false;
    out_fc->type = AIR2_FC_TYPE_BOOL;
    out_fc->value_bits = value[0] ? 1ULL : 0ULL;
    return true;
  case 45u: { /* MTLDataTypeChar */
    if (value_len != 1u) return false;
    int8_t sv = 0;
    memcpy(&sv, value, 1u);
    int32_t s32 = (int32_t)sv;
    uint32_t u32 = 0u;
    memcpy(&u32, &s32, 4u);
    out_fc->type = AIR2_FC_TYPE_I32;
    out_fc->value_bits = (uint64_t)u32;
    return true;
  }
  case 49u: /* MTLDataTypeUChar */
    if (value_len != 1u) return false;
    out_fc->type = AIR2_FC_TYPE_U32;
    out_fc->value_bits = (uint64_t)value[0];
    return true;
  case 37u: { /* MTLDataTypeShort */
    if (value_len != 2u) return false;
    int16_t sv = 0;
    memcpy(&sv, value, 2u);
    int32_t s32 = (int32_t)sv;
    uint32_t u32 = 0u;
    memcpy(&u32, &s32, 4u);
    out_fc->type = AIR2_FC_TYPE_I32;
    out_fc->value_bits = (uint64_t)u32;
    return true;
  }
  case 41u: { /* MTLDataTypeUShort */
    if (value_len != 2u) return false;
    uint16_t uv = 0u;
    memcpy(&uv, value, 2u);
    out_fc->type = AIR2_FC_TYPE_U32;
    out_fc->value_bits = (uint64_t)uv;
    return true;
  }
  case 16u: { /* MTLDataTypeHalf */
    if (value_len != 2u) return false;
    uint16_t hv = 0u;
    memcpy(&hv, value, 2u);
    out_fc->type = AIR2_FC_TYPE_F32;
    out_fc->value_bits = (uint64_t)f16_bits_to_f32_bits(hv);
    return true;
  }
  case 121u: { /* MTLDataTypeBFloat */
    if (value_len != 2u) return false;
    uint16_t bv = 0u;
    memcpy(&bv, value, 2u);
    out_fc->type = AIR2_FC_TYPE_F32;
    out_fc->value_bits = ((uint64_t)bv) << 16;
    return true;
  }
  case 29u: { /* MTLDataTypeInt */
    if (value_len != 4u) return false;
    uint32_t u32 = 0u;
    memcpy(&u32, value, 4u);
    out_fc->type = AIR2_FC_TYPE_I32;
    out_fc->value_bits = (uint64_t)u32;
    return true;
  }
  case 33u: { /* MTLDataTypeUInt */
    if (value_len != 4u) return false;
    uint32_t u32 = 0u;
    memcpy(&u32, value, 4u);
    out_fc->type = AIR2_FC_TYPE_U32;
    out_fc->value_bits = (uint64_t)u32;
    return true;
  }
  case 3u: { /* MTLDataTypeFloat */
    if (value_len != 4u) return false;
    uint32_t u32 = 0u;
    memcpy(&u32, value, 4u);
    out_fc->type = AIR2_FC_TYPE_F32;
    out_fc->value_bits = (uint64_t)u32;
    return true;
  }
  case 81u: { /* MTLDataTypeLong */
    if (value_len != 8u) return false;
    uint64_t u64 = 0ULL;
    memcpy(&u64, value, 8u);
    out_fc->type = AIR2_FC_TYPE_I64;
    out_fc->value_bits = u64;
    return true;
  }
  case 85u: { /* MTLDataTypeULong */
    if (value_len != 8u) return false;
    uint64_t u64 = 0ULL;
    memcpy(&u64, value, 8u);
    out_fc->type = AIR2_FC_TYPE_U64;
    out_fc->value_bits = u64;
    return true;
  }
  default:
    return false;
  }
}

uint32_t kido_air2_fn_type_to_mtl(uint8_t air2_fn_type) {
  switch (air2_fn_type) {
  case AIR2_FN_VERTEX:
    return KIDO_FN_VERTEX;
  case AIR2_FN_FRAGMENT:
    return KIDO_FN_FRAGMENT;
  case AIR2_FN_COMPUTE:
    return KIDO_FN_KERNEL;
  default:
    return 0u;
  }
}

size_t kido_air2_encode_all_names(const air2_metallib_index_t *idx,
                                  bool include_graphics,
                                  char *out_buf,
                                  size_t out_cap) {
  if (!idx) return 0;
  if (out_buf && out_cap == 0) return 0;

  size_t pos = 0;
  for (size_t i = 0; i < idx->count; i++) {
    uint8_t ft = idx->funcs[i].fn_type;
    if (include_graphics) {
      if (ft != AIR2_FN_COMPUTE && ft != AIR2_FN_VERTEX && ft != AIR2_FN_FRAGMENT) continue;
    } else {
      if (ft != AIR2_FN_COMPUTE) continue;
    }
    const char *name = idx->funcs[i].name;
    if (!name) continue;
    size_t nlen = strlen(name);
    if (nlen == 0) continue;
    if (out_buf) {
      if (nlen + 1u > out_cap - pos) break;
      memcpy(out_buf + pos, name, nlen + 1u);
    }
    pos += nlen + 1u;
  }
  return pos;
}

size_t kido_air2_encode_compute_names(const air2_metallib_index_t *idx,
                                      char *out_buf,
                                      size_t out_cap) {
  return kido_air2_encode_all_names(idx, false, out_buf, out_cap);
}

#define KIDO_AIR2_MAX_INDEX_NAME_LEN 512u

size_t kido_air2_encode_typed_index(const air2_metallib_index_t *idx,
                                    uint8_t *out_buf,
                                    size_t out_cap,
                                    bool *out_truncated) {
  if (out_truncated) *out_truncated = false;
  if (!idx) return 0u;
  if (out_buf && out_cap == 0u) {
    if (out_truncated && idx->count > 0u) *out_truncated = true;
    return 0u;
  }

  size_t pos = 0u;
  for (size_t i = 0u; i < idx->count; i++) {
    const char *name = idx->funcs[i].name;
    if (!name) {
      if (out_truncated) *out_truncated = true;
      continue;
    }
    size_t nlen = strlen(name);
    if (nlen == 0u || nlen > KIDO_AIR2_MAX_INDEX_NAME_LEN) {
      if (out_truncated) *out_truncated = true;
      continue;
    }
    size_t rec_len = 3u + nlen;
    if (out_buf) {
      if (rec_len > out_cap - pos) {
        if (out_truncated) *out_truncated = true;
        break;
      }
      uint32_t mft = kido_air2_fn_type_to_mtl(idx->funcs[i].fn_type);
      out_buf[pos] = (uint8_t)(mft & 0xFFu);
      out_buf[pos + 1u] = (uint8_t)(nlen & 0xFFu);
      out_buf[pos + 2u] = (uint8_t)((nlen >> 8) & 0xFFu);
      memcpy(out_buf + pos + 3u, name, nlen);
    } else if (rec_len > SIZE_MAX - pos) {
      if (out_truncated) *out_truncated = true;
      break;
    }
    pos += rec_len;
  }
  return pos;
}

bool kido_air2_inspect_metallib_typed_index(const uint8_t *mlib,
                                            size_t mlib_len,
                                            uint8_t **out_blob,
                                            size_t *out_blob_len,
                                            size_t max_bytes,
                                            bool *out_truncated,
                                            char *err_buf,
                                            size_t err_cap) {
  if (out_blob) *out_blob = NULL;
  if (out_blob_len) *out_blob_len = 0u;
  if (out_truncated) *out_truncated = false;
  if (err_buf && err_cap > 0u) err_buf[0] = '\0';

  const air2_api_t *api = load_air2_api();
  if (!api) {
    set_err(err_buf, err_cap, "libair2 is unavailable");
    return false;
  }
  if (!mlib || mlib_len == 0u || mlib_len > KIDO_METALLIB_MAX_BYTES ||
      !out_blob || !out_blob_len) {
    set_err(err_buf, err_cap, "metallib payload empty or oversized");
    return false;
  }

  air2_metallib_index_t idx;
  memset(&idx, 0, sizeof(idx));
  air2_status_t st = api->metallib_inspect(mlib, mlib_len, &idx, err_buf, err_cap);
  if (st != AIR2_OK) {
    if (err_buf && err_cap > 0u && err_buf[0] == '\0') {
      set_err(err_buf, err_cap, "failed to inspect metallib archive");
    }
    api->index_free(&idx);
    return false;
  }

  bool measure_trunc = false;
  size_t need = kido_air2_encode_typed_index(&idx, NULL, 0u, &measure_trunc);
  bool cap_trunc = (need > max_bytes);
  size_t alloc_len = cap_trunc ? max_bytes : need;
  uint8_t *buf = NULL;
  size_t written = 0u;
  bool enc_trunc = false;
  if (alloc_len > 0u) {
    buf = (uint8_t *)malloc(alloc_len);
    if (!buf) {
      api->index_free(&idx);
      set_err(err_buf, err_cap, "host OOM allocating typed metallib function index");
      return false;
    }
    written = kido_air2_encode_typed_index(&idx, buf, alloc_len, &enc_trunc);
  }
  api->index_free(&idx);
  *out_blob = buf;
  *out_blob_len = written;
  if (out_truncated) *out_truncated = measure_trunc || cap_trunc || enc_trunc;
  return true;
}

bool kido_air2_typed_index_to_names(const uint8_t *blob,
                                    size_t blob_len,
                                    bool include_graphics,
                                    char **out_names,
                                    size_t *out_names_len,
                                    size_t max_names_bytes) {
  if (out_names) *out_names = NULL;
  if (out_names_len) *out_names_len = 0u;
  if (!out_names || !out_names_len) return false;
  if (blob_len == 0u) return true;
  if (!blob) return false;

  size_t need = 0u;
  bool names_full = false;
  size_t pos = 0u;
  while (pos < blob_len) {
    if (blob_len - pos < 3u) return false;
    uint32_t mft = blob[pos];
    size_t nlen = (size_t)blob[pos + 1u] | ((size_t)blob[pos + 2u] << 8);
    pos += 3u;
    if (nlen == 0u || nlen > KIDO_AIR2_MAX_INDEX_NAME_LEN || nlen > blob_len - pos) return false;
    if (memchr(blob + pos, '\0', nlen) != NULL) return false;
    bool keep = include_graphics
                    ? (mft == KIDO_FN_KERNEL || mft == KIDO_FN_VERTEX || mft == KIDO_FN_FRAGMENT)
                    : (mft == KIDO_FN_KERNEL);
    if (keep && !names_full) {
      if (nlen + 1u <= max_names_bytes - need) {
        need += nlen + 1u;
      } else {
        names_full = true;
      }
    }
    pos += nlen;
  }

  if (need == 0u) return true;
  char *buf = (char *)malloc(need);
  if (!buf) return false;

  size_t wpos = 0u;
  pos = 0u;
  while (pos < blob_len) {
    uint32_t mft = blob[pos];
    size_t nlen = (size_t)blob[pos + 1u] | ((size_t)blob[pos + 2u] << 8);
    pos += 3u;
    bool keep = include_graphics
                    ? (mft == KIDO_FN_KERNEL || mft == KIDO_FN_VERTEX || mft == KIDO_FN_FRAGMENT)
                    : (mft == KIDO_FN_KERNEL);
    if (keep) {
      if (nlen + 1u > need - wpos) break;
      memcpy(buf + wpos, blob + pos, nlen);
      buf[wpos + nlen] = '\0';
      wpos += nlen + 1u;
    }
    pos += nlen;
  }
  *out_names = buf;
  *out_names_len = wpos;
  return true;
}

static int fn_entry_cmp(const void *a, const void *b) {
  const kido_air2_fn_entry_t *ea = (const kido_air2_fn_entry_t *)a;
  const kido_air2_fn_entry_t *eb = (const kido_air2_fn_entry_t *)b;
  return strcmp(ea->name, eb->name);
}

bool kido_air2_fn_table_parse(const uint8_t *blob,
                              size_t blob_len,
                              bool complete,
                              kido_air2_fn_table_t *out) {
  if (!out) return false;
  memset(out, 0, sizeof(*out));
  if (blob_len == 0u) {
    out->complete = complete;
    return true;
  }
  if (!blob) return false;

  size_t count = 0u;
  size_t arena_bytes = 0u;
  size_t pos = 0u;
  while (pos < blob_len) {
    if (blob_len - pos < 3u) return false;
    size_t nlen = (size_t)blob[pos + 1u] | ((size_t)blob[pos + 2u] << 8);
    pos += 3u;
    if (nlen == 0u || nlen > KIDO_AIR2_MAX_INDEX_NAME_LEN || nlen > blob_len - pos) return false;
    if (memchr(blob + pos, '\0', nlen) != NULL) return false;
    if (nlen + 1u > SIZE_MAX - arena_bytes) return false;
    arena_bytes += nlen + 1u;
    count++;
    pos += nlen;
  }
  if (count == 0u) {
    out->complete = complete;
    return true;
  }
  if (count > SIZE_MAX / sizeof(kido_air2_fn_entry_t)) return false;

  kido_air2_fn_entry_t *entries = (kido_air2_fn_entry_t *)malloc(count * sizeof(*entries));
  char *arena = (char *)malloc(arena_bytes);
  if (!entries || !arena) {
    free(entries);
    free(arena);
    return false;
  }

  size_t ei = 0u;
  size_t apos = 0u;
  pos = 0u;
  while (pos < blob_len) {
    uint32_t mft = blob[pos];
    size_t nlen = (size_t)blob[pos + 1u] | ((size_t)blob[pos + 2u] << 8);
    pos += 3u;
    memcpy(arena + apos, blob + pos, nlen);
    arena[apos + nlen] = '\0';
    entries[ei].name = arena + apos;
    entries[ei].fn_type = mft;
    ei++;
    apos += nlen + 1u;
    pos += nlen;
  }

  qsort(entries, count, sizeof(*entries), fn_entry_cmp);
  out->entries = entries;
  out->names_arena = arena;
  out->count = count;
  out->complete = complete;
  return true;
}

bool kido_air2_fn_table_find(const kido_air2_fn_table_t *tbl,
                             const char *fn_name,
                             uint32_t *out_mtl_fn_type) {
  if (out_mtl_fn_type) *out_mtl_fn_type = 0u;
  if (!tbl || !fn_name || fn_name[0] == '\0' || tbl->count == 0u || !tbl->entries) {
    return false;
  }
  size_t lo = 0u;
  size_t hi = tbl->count;
  while (lo < hi) {
    size_t mid = lo + ((hi - lo) >> 1);
    int c = strcmp(tbl->entries[mid].name, fn_name);
    if (c == 0) {
      if (out_mtl_fn_type) *out_mtl_fn_type = tbl->entries[mid].fn_type;
      return true;
    }
    if (c < 0) lo = mid + 1u;
    else hi = mid;
  }
  return false;
}

void kido_air2_fn_table_free(kido_air2_fn_table_t *tbl) {
  if (!tbl) return;
  free(tbl->entries);
  free(tbl->names_arena);
  memset(tbl, 0, sizeof(*tbl));
}

static bool encode_index_to_alloc(const air2_metallib_index_t *idx,
                                  bool include_graphics,
                                  char **out_names,
                                  size_t *out_names_len,
                                  size_t max_names_bytes,
                                  char *err_buf,
                                  size_t err_cap) {
  size_t need_names = kido_air2_encode_all_names(idx, include_graphics, NULL, 0);
  size_t names_cap = (need_names < max_names_bytes) ? need_names : max_names_bytes;
  char *names_buf = NULL;
  size_t names_len = 0;
  if (names_cap > 0) {
    names_buf = (char *)malloc(names_cap);
    if (!names_buf) {
      set_err(err_buf, err_cap, "host OOM allocating shader function name list");
      return false;
    }
    names_len = kido_air2_encode_all_names(idx, include_graphics, names_buf, names_cap);
  }
  *out_names = names_buf;
  *out_names_len = names_len;
  return true;
}

bool kido_air2_inspect_metallib_names_ex(const uint8_t *mlib,
                                         size_t mlib_len,
                                         bool include_graphics,
                                         char **out_names,
                                         size_t *out_names_len,
                                         size_t max_names_bytes,
                                         char *err_buf,
                                         size_t err_cap) {
  if (out_names) *out_names = NULL;
  if (out_names_len) *out_names_len = 0;
  if (err_buf && err_cap > 0) err_buf[0] = '\0';

  const air2_api_t *api = load_air2_api();
  if (!api) {
    set_err(err_buf, err_cap, "libair2 is unavailable");
    return false;
  }
  if (!mlib || mlib_len == 0 || mlib_len > KIDO_METALLIB_MAX_BYTES || !out_names || !out_names_len) {
    set_err(err_buf, err_cap, "metallib payload empty or oversized");
    return false;
  }

  air2_metallib_index_t idx;
  memset(&idx, 0, sizeof(idx));
  air2_status_t st = api->metallib_inspect(mlib, mlib_len, &idx, err_buf, err_cap);
  if (st != AIR2_OK) {
    if (err_buf && err_cap > 0 && err_buf[0] == '\0') {
      set_err(err_buf, err_cap, "failed to inspect metallib archive");
    }
    api->index_free(&idx);
    return false;
  }

  bool ok = encode_index_to_alloc(&idx, include_graphics, out_names, out_names_len,
                                  max_names_bytes, err_buf, err_cap);
  api->index_free(&idx);
  return ok;
}

bool kido_air2_inspect_metallib_names(const uint8_t *mlib,
                                      size_t mlib_len,
                                      char **out_names,
                                      size_t *out_names_len,
                                      size_t max_names_bytes,
                                      char *err_buf,
                                      size_t err_cap) {
  return kido_air2_inspect_metallib_names_ex(mlib, mlib_len, false, out_names, out_names_len,
                                             max_names_bytes, err_buf, err_cap);
}

bool kido_air2_inspect_msl_names(const char *src,
                                 size_t src_len,
                                 bool include_graphics,
                                 char **out_names,
                                 size_t *out_names_len,
                                 size_t max_names_bytes,
                                 char *err_buf,
                                 size_t err_cap) {
  if (out_names) *out_names = NULL;
  if (out_names_len) *out_names_len = 0;
  if (err_buf && err_cap > 0) err_buf[0] = '\0';

  const air2_api_t *api = load_air2_api();
  if (!api) {
    set_err(err_buf, err_cap, "libair2 is unavailable");
    return false;
  }
  if (!src || src_len == 0 || !out_names || !out_names_len) {
    set_err(err_buf, err_cap, "invalid MSL inspection request");
    return false;
  }

  air2_metallib_index_t idx;
  memset(&idx, 0, sizeof(idx));
  air2_status_t st = api->msl_inspect(src, src_len, include_graphics, &idx, err_buf, err_cap);
  if (st != AIR2_OK) {
    if (err_buf && err_cap > 0 && err_buf[0] == '\0') {
      set_err(err_buf, err_cap, "failed to inspect MSL source");
    }
    api->index_free(&idx);
    return false;
  }

  bool ok = encode_index_to_alloc(&idx, include_graphics, out_names, out_names_len,
                                  max_names_bytes, err_buf, err_cap);
  api->index_free(&idx);
  return ok;
}

bool kido_air2_find_metallib_fn_type(const uint8_t *mlib,
                                     size_t mlib_len,
                                     const char *fn_name,
                                     uint32_t *out_mtl_fn_type,
                                     char *err_buf,
                                     size_t err_cap) {
  if (out_mtl_fn_type) *out_mtl_fn_type = 0u;
  if (err_buf && err_cap > 0) err_buf[0] = '\0';

  const air2_api_t *api = load_air2_api();
  if (!api) {
    set_err(err_buf, err_cap, "libair2 is unavailable");
    return false;
  }
  if (!mlib || mlib_len == 0 || mlib_len > KIDO_METALLIB_MAX_BYTES || !fn_name ||
      fn_name[0] == '\0' || !out_mtl_fn_type) {
    set_err(err_buf, err_cap, "invalid metallib function lookup request");
    return false;
  }

  air2_metallib_index_t idx;
  memset(&idx, 0, sizeof(idx));
  air2_status_t st = api->metallib_inspect(mlib, mlib_len, &idx, err_buf, err_cap);
  if (st != AIR2_OK) {
    if (err_buf && err_cap > 0 && err_buf[0] == '\0') {
      set_err(err_buf, err_cap, "failed to inspect metallib archive");
    }
    api->index_free(&idx);
    return false;
  }

  bool found = false;
  for (size_t i = 0; i < idx.count; i++) {
    if (idx.funcs[i].name && strcmp(idx.funcs[i].name, fn_name) == 0) {
      *out_mtl_fn_type = kido_air2_fn_type_to_mtl(idx.funcs[i].fn_type);
      found = (*out_mtl_fn_type != 0u);
      break;
    }
  }
  api->index_free(&idx);
  if (!found) {
    set_err(err_buf, err_cap, "function not found in metallib archive");
    return false;
  }
  return true;
}

bool kido_air2_session_init(kido_air2_session_t *sess) {
  if (!sess) return false;
  sess->ctx = NULL;
  const air2_api_t *api = load_air2_api();
  if (!api) return false;
  sess->ctx = api->context_create();
  return sess->ctx != NULL;
}

void kido_air2_session_destroy(kido_air2_session_t *sess) {
  if (!sess) return;
  if (sess->ctx) {
    const air2_api_t *api = load_air2_api();
    if (api) api->context_destroy(sess->ctx);
    sess->ctx = NULL;
  }
}

static bool extract_spirv_result(const air2_api_t *api,
                                 air2_compile_result_t *res,
                                 kido_air2_spirv_t *out,
                                 char *err_buf,
                                 size_t err_cap) {
  if (res->target_format != AIR2_TARGET_SPIRV || !res->data || res->data_len < 20u ||
      (res->data_len & 3u) != 0u || res->data_len > KIDO_AIR2_MAX_SPIRV_BYTES) {
    api->result_free(res);
    set_err(err_buf, err_cap, "air2 returned invalid SPIR-V output");
    return false;
  }

  uint32_t magic = 0;
  memcpy(&magic, res->data, sizeof(magic));
  if (magic != KIDO_SPIRV_MAGIC) {
    api->result_free(res);
    set_err(err_buf, err_cap, "air2 returned output with invalid SPIR-V magic");
    return false;
  }

  if ((res->binding_mask & ~KIDO_AIR2_VALID_BUF_SLOT_MASK) != 0u) {
    api->result_free(res);
    set_err(err_buf, err_cap, "air2 shader uses buffer binding slot >= 31");
    return false;
  }

  air2_graphics_info_t ginfo;
  memset(&ginfo, 0, sizeof(ginfo));
  uint32_t mtl_fn_type = 0u;
  uint32_t imm_slot = 0u;
  uint32_t imm_size = 0u;
  uint32_t accel_mask = 0u;
  if (api->result_get_graphics_info(res, &ginfo) == AIR2_OK) {
    mtl_fn_type = kido_air2_fn_type_to_mtl(ginfo.fn_type);
    if ((ginfo.accel_struct_mask & ~KIDO_AIR2_VALID_BUF_SLOT_MASK) != 0u) {
      api->result_free(res);
      set_err(err_buf, err_cap, "air2 shader uses acceleration structure binding slot >= 31");
      return false;
    }
    accel_mask = ginfo.accel_struct_mask;
    if (ginfo.immediate_size != 0u) {
      if (ginfo.immediate_size < 4u || ginfo.immediate_size > KIDO_AIR2_MAX_IMMEDIATE_BYTES ||
          (ginfo.immediate_size & 3u) != 0u || ginfo.immediate_slot >= 31u ||
          (res->binding_mask & (1u << ginfo.immediate_slot)) != 0u) {
        api->result_free(res);
        set_err(err_buf, err_cap, "air2 returned invalid immediate push constant metadata");
        return false;
      }
      imm_slot = ginfo.immediate_slot;
      imm_size = ginfo.immediate_size;
    }
  }

  uint32_t *words = (uint32_t *)malloc(res->data_len);
  if (!words) {
    api->result_free(res);
    set_err(err_buf, err_cap, "host OOM copying compiled SPIR-V");
    return false;
  }
  memcpy(words, res->data, res->data_len);

  out->words = words;
  out->bytes = res->data_len;
  out->binding_mask = res->binding_mask;
  out->readonly_mask = res->readonly_mask & res->binding_mask;
  out->mtl_fn_type = mtl_fn_type;
  out->immediate_slot = imm_slot;
  out->immediate_size = imm_size;
  out->accel_struct_mask = accel_mask;
  api->result_free(res);
  return true;
}

static bool compile_air_input(kido_air2_session_t *sess,
                              const uint8_t *input,
                              size_t input_len,
                              uint32_t input_format,
                              const char *fn_name,
                              const air2_func_const_t *fc,
                              size_t num_fc,
                              const air2_target_caps_t *caps,
                              kido_air2_spirv_t *out,
                              char *err_buf,
                              size_t err_cap) {
  if (out) memset(out, 0, sizeof(*out));
  if (err_buf && err_cap > 0) err_buf[0] = '\0';

  const air2_api_t *api = load_air2_api();
  if (!api) {
    set_err(err_buf, err_cap, "libair2 is unavailable");
    return false;
  }
  if (!sess || !sess->ctx || !input || input_len == 0 || input_len > KIDO_METALLIB_MAX_BYTES ||
      !fn_name || fn_name[0] == '\0' || !caps || !out || (num_fc > 0u && !fc)) {
    set_err(err_buf, err_cap, "invalid air2 compile request");
    return false;
  }

  air2_compile_result_t res;
  memset(&res, 0, sizeof(res));
  air2_status_t st;
  if (num_fc > 0u) {
    if (!api->compile_with_fc) {
      set_err(err_buf, err_cap, "loaded libair2 lacks air2_compile_with_fc for function constants");
      return false;
    }
    st = api->compile_with_fc(sess->ctx, input, input_len, input_format, AIR2_TARGET_SPIRV, fn_name,
                              fc, num_fc, caps, &res, err_buf, err_cap);
  } else {
    st = api->context_compile(sess->ctx, input, input_len, input_format, AIR2_TARGET_SPIRV, fn_name,
                              caps, &res, err_buf, err_cap);
  }
  if (st != AIR2_OK) {
    api->result_free(&res);
    if (err_buf && err_cap > 0 && err_buf[0] == '\0') {
      set_err(err_buf, err_cap, "air2 SPIR-V compilation failed");
    }
    return false;
  }

  return extract_spirv_result(api, &res, out, err_buf, err_cap);
}

bool kido_air2_compile_metallib_with_fc(kido_air2_session_t *sess,
                                        const uint8_t *mlib,
                                        size_t mlib_len,
                                        const char *fn_name,
                                        const air2_func_const_t *fc,
                                        size_t num_fc,
                                        const air2_target_caps_t *caps,
                                        kido_air2_spirv_t *out,
                                        char *err_buf,
                                        size_t err_cap) {
  uint32_t mtl_fn_type = 0u;
  (void)kido_air2_find_metallib_fn_type(mlib, mlib_len, fn_name, &mtl_fn_type, NULL, 0);
  if (!compile_air_input(sess, mlib, mlib_len, AIR2_INPUT_METALLIB, fn_name, fc, num_fc, caps, out,
                         err_buf, err_cap)) {
    return false;
  }
  if (mtl_fn_type != 0u) out->mtl_fn_type = mtl_fn_type;
  return true;
}

bool kido_air2_compile_metallib(kido_air2_session_t *sess,
                                const uint8_t *mlib,
                                size_t mlib_len,
                                const char *fn_name,
                                const air2_target_caps_t *caps,
                                kido_air2_spirv_t *out,
                                char *err_buf,
                                size_t err_cap) {
  return kido_air2_compile_metallib_with_fc(sess, mlib, mlib_len, fn_name, NULL, 0u, caps, out,
                                            err_buf, err_cap);
}

bool kido_air2_compile_bitcode(kido_air2_session_t *sess,
                               const uint8_t *bc,
                               size_t bc_len,
                               const char *fn_name,
                               const air2_target_caps_t *caps,
                               kido_air2_spirv_t *out,
                               char *err_buf,
                               size_t err_cap) {
  return compile_air_input(sess, bc, bc_len, AIR2_INPUT_AIR_BITCODE, fn_name, NULL, 0u, caps, out,
                           err_buf, err_cap);
}

bool kido_air2_compile_metallib_wgsl(kido_air2_session_t *sess,
                                     const uint8_t *mlib,
                                     size_t mlib_len,
                                     const char *fn_name,
                                     const air2_target_caps_t *caps,
                                     char **out_wgsl,
                                     size_t *out_len,
                                     char *err_buf,
                                     size_t err_cap) {
  if (out_wgsl) *out_wgsl = NULL;
  if (out_len) *out_len = 0u;
  if (err_buf && err_cap > 0) err_buf[0] = '\0';

  const air2_api_t *api = load_air2_api();
  if (!api) {
    set_err(err_buf, err_cap, "libair2 is unavailable");
    return false;
  }
  if (!sess || !sess->ctx || !mlib || mlib_len == 0u || mlib_len > KIDO_METALLIB_MAX_BYTES ||
      !fn_name || fn_name[0] == '\0' || !caps || !out_wgsl || !out_len) {
    set_err(err_buf, err_cap, "invalid air2 WGSL compile request");
    return false;
  }

  air2_compile_result_t res;
  memset(&res, 0, sizeof(res));
  air2_status_t st = api->context_compile(sess->ctx, mlib, mlib_len, AIR2_INPUT_METALLIB,
                                          AIR2_TARGET_WGSL, fn_name, caps, &res, err_buf, err_cap);
  if (st != AIR2_OK) {
    api->result_free(&res);
    if (err_buf && err_cap > 0 && err_buf[0] == '\0') {
      set_err(err_buf, err_cap, "air2 WGSL compilation failed");
    }
    return false;
  }
  if (res.target_format != AIR2_TARGET_WGSL || !res.data || res.data_len == 0u ||
      res.data_len > KIDO_AIR2_MAX_WGSL_BYTES) {
    api->result_free(&res);
    set_err(err_buf, err_cap, "air2 returned invalid WGSL output");
    return false;
  }

  char *wgsl = (char *)malloc(res.data_len + 1u);
  if (!wgsl) {
    api->result_free(&res);
    set_err(err_buf, err_cap, "host OOM copying compiled WGSL");
    return false;
  }
  memcpy(wgsl, res.data, res.data_len);
  wgsl[res.data_len] = '\0';
  *out_wgsl = wgsl;
  *out_len = res.data_len;
  api->result_free(&res);
  return true;
}

bool kido_air2_compile_msl_glsl(kido_air2_session_t *sess,
                                const char *src,
                                size_t src_len,
                                const air2_msl_macro_t *macros,
                                size_t num_macros,
                                const char *fn_name,
                                bool allow_graphics,
                                const air2_target_caps_t *caps,
                                kido_air2_glsl_t *out,
                                char *err_buf,
                                size_t err_cap) {
  if (out) memset(out, 0, sizeof(*out));
  if (err_buf && err_cap > 0) err_buf[0] = '\0';

  const air2_api_t *api = load_air2_api();
  if (!api) {
    set_err(err_buf, err_cap, "libair2 is unavailable");
    return false;
  }
  if (!src || src_len == 0 || !fn_name || fn_name[0] == '\0' || !out) {
    set_err(err_buf, err_cap, "invalid MSL compile request");
    return false;
  }

  air2_compile_result_t res;
  memset(&res, 0, sizeof(res));
  air2_status_t st;
  if (num_macros == 0 && sess && sess->ctx) {
    st = api->context_compile(sess->ctx, (const uint8_t *)src, src_len, AIR2_INPUT_MSL_SOURCE,
                              AIR2_TARGET_GLSL, fn_name, caps, &res, err_buf, err_cap);
  } else {
    st = api->compile_msl(src, src_len, macros, num_macros, fn_name, AIR2_TARGET_GLSL, caps, &res,
                          err_buf, err_cap);
  }
  if (st != AIR2_OK) {
    api->result_free(&res);
    if (err_buf && err_cap > 0 && err_buf[0] == '\0') {
      set_err(err_buf, err_cap, "air2 MSL-to-GLSL compilation failed");
    }
    return false;
  }

  if (res.target_format != AIR2_TARGET_GLSL || !res.data || res.data_len == 0 ||
      res.data_len > KIDO_AIR2_MAX_GLSL_BYTES) {
    api->result_free(&res);
    set_err(err_buf, err_cap, "air2 returned invalid GLSL output");
    return false;
  }

  air2_graphics_info_t ginfo;
  memset(&ginfo, 0, sizeof(ginfo));
  uint32_t mtl_fn_type = KIDO_FN_KERNEL;
  if (api->result_get_graphics_info(&res, &ginfo) == AIR2_OK) {
    uint32_t mapped = kido_air2_fn_type_to_mtl(ginfo.fn_type);
    if (mapped != 0u) mtl_fn_type = mapped;
  }

  if (!allow_graphics && mtl_fn_type != KIDO_FN_KERNEL) {
    api->result_free(&res);
    set_err(err_buf, err_cap, "graphics functions disabled on compute-only worker");
    return false;
  }

  if ((res.binding_mask & ~KIDO_AIR2_VALID_BUF_SLOT_MASK) != 0u) {
    api->result_free(&res);
    set_err(err_buf, err_cap, "air2 MSL shader uses buffer binding slot >= 31");
    return false;
  }

  char *glsl = (char *)malloc(res.data_len + 1u);
  if (!glsl) {
    api->result_free(&res);
    set_err(err_buf, err_cap, "host OOM copying compiled GLSL");
    return false;
  }
  memcpy(glsl, res.data, res.data_len);
  glsl[res.data_len] = '\0';

  out->glsl = glsl;
  out->bytes = res.data_len;
  out->binding_mask = res.binding_mask;
  out->readonly_mask = res.readonly_mask & res.binding_mask;
  out->mtl_fn_type = mtl_fn_type;
  out->ginfo = ginfo;
  api->result_free(&res);
  return true;
}

void kido_air2_spirv_free(kido_air2_spirv_t *spv) {
  if (!spv) return;
  free(spv->words);
  memset(spv, 0, sizeof(*spv));
}

void kido_air2_glsl_free(kido_air2_glsl_t *glsl) {
  if (!glsl) return;
  free(glsl->glsl);
  memset(glsl, 0, sizeof(*glsl));
}
