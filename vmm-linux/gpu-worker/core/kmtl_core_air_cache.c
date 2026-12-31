/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */

#include "kmtl_core_air_cache.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KMTL_SPIRV_MAGIC 0x07230203u
#define KMTL_AIRN_MAGIC  0x4E524941u

bool kmtl_air_cache_parse_mode(const char *s, kmtl_air_cache_mode_t *out_mode) {
  if (!s || s[0] == '\0' || !out_mode) return false;
  if (kmtl_cache_is_disabled_token(s)) {
    *out_mode = KMTL_AIR_CACHE_OFF;
    return true;
  }
  if (kmtl_cache_ascii_ieq(s, "ro") || kmtl_cache_ascii_ieq(s, "readonly") ||
      kmtl_cache_ascii_ieq(s, "read-only") || kmtl_cache_ascii_ieq(s, "read_only")) {
    *out_mode = KMTL_AIR_CACHE_RO;
    return true;
  }
  if (kmtl_cache_ascii_ieq(s, "rw") || kmtl_cache_ascii_ieq(s, "readwrite") ||
      kmtl_cache_ascii_ieq(s, "read-write") || kmtl_cache_ascii_ieq(s, "read_write") ||
      kmtl_cache_ascii_ieq(s, "1") || kmtl_cache_ascii_ieq(s, "on") ||
      kmtl_cache_ascii_ieq(s, "true")) {
    *out_mode = KMTL_AIR_CACHE_RW;
    return true;
  }
  return false;
}

bool kmtl_air_cache_resolve_config(const char *override_mode,
                                   const char *override_dir,
                                   kmtl_air_cache_mode_t *out_mode,
                                   char *out_dir,
                                   size_t out_dir_cap) {
  if (!out_mode || !out_dir || out_dir_cap == 0u) return false;
  *out_mode = KMTL_AIR_CACHE_OFF;
  out_dir[0] = '\0';

  const char *env_mode = getenv("KIDO_AIR_CACHE");
  const char *raw_mode = (override_mode && override_mode[0] != '\0')
                             ? override_mode
                             : ((env_mode && env_mode[0] != '\0') ? env_mode : NULL);
  const char *env_dir = getenv("KIDO_AIR_CACHE_DIR");
  const char *raw_dir = (override_dir && override_dir[0] != '\0')
                            ? override_dir
                            : ((env_dir && env_dir[0] != '\0') ? env_dir : NULL);

  kmtl_air_cache_mode_t mode = KMTL_AIR_CACHE_OFF;
  if (raw_mode) {
    if (!kmtl_air_cache_parse_mode(raw_mode, &mode)) {
      return false;
    }
  } else if (raw_dir && !kmtl_cache_is_disabled_token(raw_dir)) {
    mode = KMTL_AIR_CACHE_RW;
  } else {
    mode = KMTL_AIR_CACHE_OFF;
  }

  if (mode == KMTL_AIR_CACHE_OFF) {
    *out_mode = KMTL_AIR_CACHE_OFF;
    return true;
  }

  /* Reuse kmtl_core_cache path validation and XDG/HOME fallback resolution. */
  if (!kmtl_cache_resolve_dir_ex(override_dir, "KIDO_AIR_CACHE_DIR", "kido/air-cache", true,
                                 out_dir, out_dir_cap)) {
    *out_mode = KMTL_AIR_CACHE_OFF;
    out_dir[0] = '\0';
    return true;
  }

  *out_mode = mode;
  return true;
}

bool kmtl_air_cache_vtable_valid(const kmtl_air_cache_vtable_t *vt) {
  return vt && vt->config_init && vt->open && vt->close && vt->get && vt->put && vt->stats &&
         vt->result_free;
}

static bool validate_cached_bytecode(uint32_t target_format,
                                     const uint8_t *data,
                                     size_t len,
                                     size_t max_bytes) {
  if (!data || len == 0u || len > max_bytes) return false;
  if (target_format == KMTL_AIR_TARGET_SPIRV || target_format == KMTL_AIR_TARGET_SPIRV_BDA) {
    if (len < 20u || (len & 3u) != 0u) return false;
    uint32_t magic = 0u;
    memcpy(&magic, data, sizeof(magic));
    return magic == KMTL_SPIRV_MAGIC;
  }
  if (target_format == KMTL_AIR_TARGET_AIRN) {
    if (len < 64u || (len & 3u) != 0u) return false;
    uint32_t magic = 0u;
    memcpy(&magic, data, sizeof(magic));
    return magic == KMTL_AIRN_MAGIC;
  }
  return true;
}

void kmtl_core_air_cache_open(kmtl_core_air_cache_t *c,
                              const kmtl_air_cache_vtable_t *vt,
                              kmtl_air_cache_mode_t mode,
                              const char *dir,
                              uint64_t max_bytes,
                              bool fsync_writes) {
  if (!c) return;
  memset(c, 0, sizeof(*c));
  c->mode = mode;
  c->max_bytecode_bytes = KMTL_AIR_CACHE_MAX_BYTECODE_BYTES;

  /* Strict OFF kill-switch: zero vtable calls, zero filesystem I/O. */
  if (mode == KMTL_AIR_CACHE_OFF) {
    return;
  }

  if (!kmtl_air_cache_vtable_valid(vt)) {
    c->degraded = true;
    snprintf(c->degraded_reason, sizeof(c->degraded_reason),
             "libair2 cache ABI symbols unavailable");
    c->mode = KMTL_AIR_CACHE_OFF;
    return;
  }
  if (!dir || dir[0] != '/') {
    c->degraded = true;
    snprintf(c->degraded_reason, sizeof(c->degraded_reason),
             "invalid or relative AIR cache directory");
    c->mode = KMTL_AIR_CACHE_OFF;
    return;
  }

  kmtl_air2_cache_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  if (vt->config_init(&cfg, (uint32_t)mode, dir) != 0) {
    c->degraded = true;
    snprintf(c->degraded_reason, sizeof(c->degraded_reason),
             "air2_cache_config_init failed");
    c->mode = KMTL_AIR_CACHE_OFF;
    return;
  }
  if (max_bytes > 0ULL) cfg.max_bytes = max_bytes;
  cfg.fsync_writes = (mode == KMTL_AIR_CACHE_RW) ? fsync_writes : false;

  kmtl_air2_cache_handle_t *h = NULL;
  char err[256] = {0};
  if (vt->open(&cfg, &h, err, sizeof(err)) != 0 || !h) {
    c->degraded = true;
    snprintf(c->degraded_reason, sizeof(c->degraded_reason), "%s",
             err[0] != '\0' ? err : "air2_cache_open failed");
    c->mode = KMTL_AIR_CACHE_OFF;
    return;
  }

  c->vt = *vt;
  c->handle = h;
  c->enabled = true;
  snprintf(c->dir_path, sizeof(c->dir_path), "%s", dir);
}

void kmtl_core_air_cache_close(kmtl_core_air_cache_t *c) {
  if (!c) return;
  if (c->handle && c->vt.close) {
    c->vt.close(c->handle);
  }
  c->handle = NULL;
  c->enabled = false;
  c->mode = KMTL_AIR_CACHE_OFF;
}

bool kmtl_core_air_cache_hash_input(const kmtl_core_air_cache_t *c,
                                    const uint8_t *input,
                                    size_t input_len,
                                    uint8_t out_digest[32]) {
  if (!c || !c->enabled || !c->vt.hash_input || !input || input_len == 0u || !out_digest) {
    return false;
  }
  return c->vt.hash_input(input, input_len, out_digest) == 0;
}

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
                                bool *out_has_gfx_info) {
  if (out_bytes) *out_bytes = NULL;
  if (out_len) *out_len = 0u;
  if (out_binding_mask) *out_binding_mask = 0u;
  if (out_readonly_mask) *out_readonly_mask = 0u;
  if (out_wg) {
    out_wg[0] = 0u;
    out_wg[1] = 0u;
    out_wg[2] = 0u;
  }
  if (out_entry && out_entry_cap > 0u) out_entry[0] = '\0';
  if (out_gfx_info) memset(out_gfx_info, 0, sizeof(*out_gfx_info));
  if (out_has_gfx_info) *out_has_gfx_info = false;

  if (!c || !c->enabled || !c->handle || !key || !out_bytes || !out_len) {
    return false;
  }

  kmtl_air2_compile_result_t res;
  memset(&res, 0, sizeof(res));
  if (c->vt.get(c->handle, key, &res, NULL, 0u) != 0) {
    c->vt.result_free(&res);
    return false;
  }

  if (res.target_format != key->target_format ||
      !validate_cached_bytecode(res.target_format, res.data, res.data_len,
                                c->max_bytecode_bytes)) {
    c->vt.result_free(&res);
    return false;
  }

  uint8_t *copy = (uint8_t *)malloc(res.data_len);
  if (!copy) {
    c->vt.result_free(&res);
    return false;
  }
  memcpy(copy, res.data, res.data_len);

  if (out_gfx_info && c->vt.result_get_gfx_info) {
    kmtl_air2_graphics_info_t gi;
    memset(&gi, 0, sizeof(gi));
    gi.struct_size = (uint32_t)sizeof(gi);
    gi.abi_version = KMTL_AIR_CACHE_ABI_VERSION;
    if (c->vt.result_get_gfx_info(&res, &gi) == 0) {
      *out_gfx_info = gi;
      if (out_has_gfx_info) *out_has_gfx_info = true;
    }
  }

  *out_bytes = copy;
  *out_len = res.data_len;
  if (out_binding_mask) *out_binding_mask = res.binding_mask;
  if (out_readonly_mask) *out_readonly_mask = res.readonly_mask;
  if (out_wg) {
    out_wg[0] = res.workgroup_size[0];
    out_wg[1] = res.workgroup_size[1];
    out_wg[2] = res.workgroup_size[2];
  }
  if (out_entry && out_entry_cap > 0u) {
    snprintf(out_entry, out_entry_cap, "%s",
             (res.entry_point && res.entry_point[0] != '\0') ? res.entry_point : "main");
  }
  c->vt.result_free(&res);
  return true;
}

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
                               bool seccomp_active) {
  if (!c || !c->enabled || !c->handle || c->mode != KMTL_AIR_CACHE_RW || seccomp_active ||
      !key || !bytes || len == 0u) {
    return false;
  }
  if (!validate_cached_bytecode(target_format, bytes, len, c->max_bytecode_bytes)) {
    return false;
  }

  kmtl_air2_compile_result_t res;
  memset(&res, 0, sizeof(res));
  /* air2_cache_put treats res->data and res->entry_point strictly read-only. */
  res.data = (uint8_t *)(uintptr_t)bytes;
  res.data_len = len;
  res.target_format = target_format;
  res.binding_mask = binding_mask;
  res.readonly_mask = readonly_mask;
  if (wg) {
    res.workgroup_size[0] = wg[0];
    res.workgroup_size[1] = wg[1];
    res.workgroup_size[2] = wg[2];
  }
  res.entry_point = (char *)(uintptr_t)((entry_point && entry_point[0] != '\0')
                                            ? entry_point
                                            : "main");

  return c->vt.put(c->handle, key, &res, gfx_info, tg_slots, num_tg_slots, NULL, 0u) == 0;
}

bool kmtl_core_air_cache_stats(const kmtl_core_air_cache_t *c,
                               kmtl_air2_cache_stats_t *out_stats) {
  if (!c || !c->enabled || !c->handle || !out_stats) return false;
  memset(out_stats, 0, sizeof(*out_stats));
  out_stats->struct_size = (uint32_t)sizeof(*out_stats);
  out_stats->abi_version = KMTL_AIR_CACHE_ABI_VERSION;
  return c->vt.stats(c->handle, out_stats) == 0;
}

bool kmtl_core_air_cache_purge(kmtl_core_air_cache_t *c, uint64_t *out_removed) {
  if (out_removed) *out_removed = 0ULL;
  if (!c || !c->enabled || !c->handle || c->mode != KMTL_AIR_CACHE_RW || !c->vt.purge) {
    return false;
  }
  return c->vt.purge(c->handle, out_removed, NULL, 0u) == 0;
}
