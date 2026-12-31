/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * ASan+UBSan unit tests for kmtl_core_air_cache (mode/env/kill-switch
 * resolution, zero-I/O OFF guarantee, graceful degradation, seccomp write
 * gating, and SPIR-V validation on cache hits).
 */
#define _GNU_SOURCE

#include "kmtl_core_air_cache.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
  int open_calls;
  int close_calls;
  int get_calls;
  int put_calls;
  int stats_calls;
  int purge_calls;
  bool fail_open;
  bool return_bad_magic;
  uint8_t stored[1024];
  size_t stored_len;
  uint32_t stored_fmt;
  uint32_t stored_bmask;
  uint32_t stored_rmask;
  kmtl_air2_graphics_info_t stored_gi;
  bool has_stored;
} mock_air_cache_state_t;

static mock_air_cache_state_t g_mock;

static int mock_config_init(kmtl_air2_cache_config_t *cfg, uint32_t mode, const char *dir) {
  memset(cfg, 0, sizeof(*cfg));
  cfg->struct_size = (uint32_t)sizeof(*cfg);
  cfg->abi_version = KMTL_AIR_CACHE_ABI_VERSION;
  cfg->mode = mode;
  cfg->dir = dir;
  return 0;
}

static int mock_open(const kmtl_air2_cache_config_t *cfg,
                     kmtl_air2_cache_handle_t **out_cache,
                     char *err_buf,
                     size_t err_cap) {
  (void)cfg;
  g_mock.open_calls++;
  if (g_mock.fail_open) {
    if (err_buf && err_cap > 0u) snprintf(err_buf, err_cap, "simulated EACCES");
    return 9;
  }
  *out_cache = (kmtl_air2_cache_handle_t *)(uintptr_t)0x1234u;
  return 0;
}

static void mock_close(kmtl_air2_cache_handle_t *cache) {
  (void)cache;
  g_mock.close_calls++;
}

static int mock_get(kmtl_air2_cache_handle_t *cache,
                    const kmtl_air2_cache_key_desc_t *key,
                    kmtl_air2_compile_result_t *out,
                    char *err_buf,
                    size_t err_cap) {
  (void)cache;
  (void)key;
  (void)err_buf;
  (void)err_cap;
  g_mock.get_calls++;
  if (!g_mock.has_stored) return 3; /* AIR2_ERR_NOT_FOUND */
  uint8_t *buf = (uint8_t *)malloc(g_mock.stored_len);
  assert(buf != NULL);
  memcpy(buf, g_mock.stored, g_mock.stored_len);
  if (g_mock.return_bad_magic && g_mock.stored_len >= 4u) {
    buf[0] ^= 0xFFu;
  }
  out->data = buf;
  out->data_len = g_mock.stored_len;
  out->target_format = g_mock.stored_fmt;
  out->binding_mask = g_mock.stored_bmask;
  out->readonly_mask = g_mock.stored_rmask;
  out->workgroup_size[0] = 64u;
  out->workgroup_size[1] = 1u;
  out->workgroup_size[2] = 1u;
  out->entry_point = strdup("test_entry");
  return 0;
}

static int mock_put(kmtl_air2_cache_handle_t *cache,
                    const kmtl_air2_cache_key_desc_t *key,
                    const kmtl_air2_compile_result_t *res,
                    const kmtl_air2_graphics_info_t *gfx_info,
                    const void *tg_slots,
                    size_t num_tg_slots,
                    char *err_buf,
                    size_t err_cap) {
  (void)cache;
  (void)key;
  (void)tg_slots;
  (void)num_tg_slots;
  (void)err_buf;
  (void)err_cap;
  g_mock.put_calls++;
  assert(res->data_len <= sizeof(g_mock.stored));
  memcpy(g_mock.stored, res->data, res->data_len);
  g_mock.stored_len = res->data_len;
  g_mock.stored_fmt = res->target_format;
  g_mock.stored_bmask = res->binding_mask;
  g_mock.stored_rmask = res->readonly_mask;
  if (gfx_info) g_mock.stored_gi = *gfx_info;
  g_mock.has_stored = true;
  return 0;
}

static int mock_stats(const kmtl_air2_cache_handle_t *cache, kmtl_air2_cache_stats_t *out_stats) {
  (void)cache;
  g_mock.stats_calls++;
  out_stats->hits = (uint64_t)g_mock.get_calls;
  out_stats->puts = (uint64_t)g_mock.put_calls;
  return 0;
}

static int mock_purge(kmtl_air2_cache_handle_t *cache,
                      uint64_t *out_removed,
                      char *err_buf,
                      size_t err_cap) {
  (void)cache;
  (void)err_buf;
  (void)err_cap;
  g_mock.purge_calls++;
  g_mock.has_stored = false;
  if (out_removed) *out_removed = 1ULL;
  return 0;
}

static void mock_result_free(kmtl_air2_compile_result_t *res) {
  free(res->data);
  free(res->entry_point);
  memset(res, 0, sizeof(*res));
}

static int mock_result_get_gfx(const kmtl_air2_compile_result_t *res,
                               kmtl_air2_graphics_info_t *out) {
  (void)res;
  *out = g_mock.stored_gi;
  return 0;
}

static kmtl_air_cache_vtable_t make_mock_vtable(void) {
  kmtl_air_cache_vtable_t vt = {
      .config_init = mock_config_init,
      .open = mock_open,
      .close = mock_close,
      .get = mock_get,
      .put = mock_put,
      .stats = mock_stats,
      .purge = mock_purge,
      .result_free = mock_result_free,
      .result_get_gfx_info = mock_result_get_gfx,
  };
  return vt;
}

static void test_mode_and_env_resolution(void) {
  kmtl_air_cache_mode_t mode = KMTL_AIR_CACHE_RW;
  char dir[4096];

  unsetenv("KIDO_AIR_CACHE");
  unsetenv("KIDO_AIR_CACHE_DIR");
  setenv("XDG_CACHE_HOME", "/tmp/kido-xdg-test", 1);

  /* Default when unset: strictly OFF. */
  assert(kmtl_air_cache_resolve_config(NULL, NULL, &mode, dir, sizeof(dir)));
  assert(mode == KMTL_AIR_CACHE_OFF && dir[0] == '\0');

  /* Explicit KIDO_AIR_CACHE_DIR without mode -> RW. */
  setenv("KIDO_AIR_CACHE_DIR", "/tmp/custom-air-cache", 1);
  assert(kmtl_air_cache_resolve_config(NULL, NULL, &mode, dir, sizeof(dir)));
  assert(mode == KMTL_AIR_CACHE_RW && strcmp(dir, "/tmp/custom-air-cache") == 0);

  /* Kill-switch KIDO_AIR_CACHE=0 overrides explicit dir! */
  setenv("KIDO_AIR_CACHE", "0", 1);
  assert(kmtl_air_cache_resolve_config(NULL, "/tmp/override-dir", &mode, dir, sizeof(dir)));
  assert(mode == KMTL_AIR_CACHE_OFF && dir[0] == '\0');

  /* CLI override --air-cache=ro overrides KIDO_AIR_CACHE=0 and resolves XDG fallback. */
  unsetenv("KIDO_AIR_CACHE_DIR");
  assert(kmtl_air_cache_resolve_config("ro", NULL, &mode, dir, sizeof(dir)));
  assert(mode == KMTL_AIR_CACHE_RO && strcmp(dir, "/tmp/kido-xdg-test/kido/air-cache") == 0);

  /* Invalid mode string fails cleanly. */
  assert(!kmtl_air_cache_resolve_config("bogus", NULL, &mode, dir, sizeof(dir)));

  /* Relative and '..' paths rejected cleanly (degrading to OFF). */
  unsetenv("KIDO_AIR_CACHE");
  assert(kmtl_air_cache_resolve_config("rw", "relative/cache", &mode, dir, sizeof(dir)));
  assert(mode == KMTL_AIR_CACHE_OFF);
  assert(kmtl_air_cache_resolve_config("rw", "/tmp/a/../b", &mode, dir, sizeof(dir)));
  assert(mode == KMTL_AIR_CACHE_OFF);

  printf("  [PASS] air cache mode, env kill-switch, and dir resolution\n");
}

static void test_off_degraded_ro_and_rw_lifecycle(void) {
  kmtl_air_cache_vtable_t vt = make_mock_vtable();
  kmtl_core_air_cache_t cache;

  /* 1. OFF mode invokes zero vtable calls. */
  memset(&g_mock, 0, sizeof(g_mock));
  kmtl_core_air_cache_open(&cache, &vt, KMTL_AIR_CACHE_OFF, "/nonexistent", 0ULL, true);
  assert(!cache.enabled && !cache.degraded);
  assert(g_mock.open_calls == 0);

  uint32_t spv_words[6] = {0x07230203u, 0x00010600u, 0u, 8u, 0u, 0x00010000u};
  kmtl_air2_cache_key_desc_t key;
  memset(&key, 0, sizeof(key));
  key.struct_size = (uint32_t)sizeof(key);
  key.abi_version = KMTL_AIR_CACHE_ABI_VERSION;
  key.input_format = 1u;
  key.target_format = KMTL_AIR_TARGET_SPIRV;
  key.input = (const uint8_t *)"air";
  key.input_len = 3u;
  key.entry_point = "vec_add";

  uint8_t *out_buf = NULL;
  size_t out_len = 0u;
  assert(!kmtl_core_air_cache_lookup(&cache, &key, &out_buf, &out_len, NULL, NULL, NULL, NULL, 0u,
                                     NULL, NULL));
  assert(!kmtl_core_air_cache_store(&cache, &key, (const uint8_t *)spv_words, sizeof(spv_words),
                                    KMTL_AIR_TARGET_SPIRV, 0x3u, 0x1u, NULL, "main", NULL, NULL,
                                    0u, false));
  assert(g_mock.get_calls == 0 && g_mock.put_calls == 0);
  kmtl_core_air_cache_close(&cache);

  /* 2. Open failure degrades cleanly to bypass without crashing. */
  memset(&g_mock, 0, sizeof(g_mock));
  g_mock.fail_open = true;
  kmtl_core_air_cache_open(&cache, &vt, KMTL_AIR_CACHE_RW, "/tmp/unwritable", 0ULL, true);
  assert(!cache.enabled && cache.degraded);
  assert(strstr(cache.degraded_reason, "EACCES") != NULL);

  /* 3. RW round-trip, seccomp write-block, bad SPIR-V magic rejection, and purge. */
  memset(&g_mock, 0, sizeof(g_mock));
  kmtl_core_air_cache_open(&cache, &vt, KMTL_AIR_CACHE_RW, "/tmp/valid-air-cache", 0ULL, false);
  assert(cache.enabled && !cache.degraded && g_mock.open_calls == 1);

  /* Seccomp-active store must be blocked cleanly. */
  assert(!kmtl_core_air_cache_store(&cache, &key, (const uint8_t *)spv_words, sizeof(spv_words),
                                    KMTL_AIR_TARGET_SPIRV, 0x3u, 0x1u, NULL, "main", NULL, NULL,
                                    0u, true));
  assert(g_mock.put_calls == 0);

  kmtl_air2_graphics_info_t gi_in;
  memset(&gi_in, 0, sizeof(gi_in));
  gi_in.struct_size = (uint32_t)sizeof(gi_in);
  gi_in.abi_version = KMTL_AIR_CACHE_ABI_VERSION;
  gi_in.fn_type = 2u;
  gi_in.immediate_slot = 4u;
  gi_in.immediate_size = 64u;
  assert(kmtl_core_air_cache_store(&cache, &key, (const uint8_t *)spv_words, sizeof(spv_words),
                                   KMTL_AIR_TARGET_SPIRV, 0x7u, 0x3u, NULL, "test_entry", &gi_in,
                                   NULL, 0u, false));
  assert(g_mock.put_calls == 1);

  uint32_t bmask = 0u, rmask = 0u, wg[3] = {0};
  char ep[64] = {0};
  kmtl_air2_graphics_info_t gi_out;
  bool has_gi = false;
  assert(kmtl_core_air_cache_lookup(&cache, &key, &out_buf, &out_len, &bmask, &rmask, wg, ep,
                                    sizeof(ep), &gi_out, &has_gi));
  assert(out_len == sizeof(spv_words) && memcmp(out_buf, spv_words, sizeof(spv_words)) == 0);
  assert(bmask == 0x7u && rmask == 0x3u && wg[0] == 64u);
  assert(strcmp(ep, "test_entry") == 0);
  assert(has_gi && gi_out.immediate_slot == 4u && gi_out.immediate_size == 64u);
  free(out_buf);

  /* Poisoned SPIR-V magic from cache must be rejected cleanly. */
  g_mock.return_bad_magic = true;
  assert(!kmtl_core_air_cache_lookup(&cache, &key, &out_buf, &out_len, NULL, NULL, NULL, NULL, 0u,
                                     NULL, NULL));
  assert(out_buf == NULL);
  g_mock.return_bad_magic = false;

  kmtl_air2_cache_stats_t stats;
  assert(kmtl_core_air_cache_stats(&cache, &stats));
  assert(stats.puts == 1u && stats.hits >= 2u);

  uint64_t removed = 0u;
  assert(kmtl_core_air_cache_purge(&cache, &removed));
  assert(removed == 1u);

  kmtl_core_air_cache_close(&cache);
  assert(g_mock.close_calls == 1);

  /* 4. RO mode blocks store and purge cleanly. */
  memset(&g_mock, 0, sizeof(g_mock));
  kmtl_core_air_cache_open(&cache, &vt, KMTL_AIR_CACHE_RO, "/tmp/golden-ro", 0ULL, false);
  assert(cache.enabled && cache.mode == KMTL_AIR_CACHE_RO);
  assert(!kmtl_core_air_cache_store(&cache, &key, (const uint8_t *)spv_words, sizeof(spv_words),
                                    KMTL_AIR_TARGET_SPIRV, 0x3u, 0x1u, NULL, "main", NULL, NULL,
                                    0u, false));
  assert(!kmtl_core_air_cache_purge(&cache, &removed));
  assert(g_mock.put_calls == 0 && g_mock.purge_calls == 0);
  kmtl_core_air_cache_close(&cache);

  printf("  [PASS] OFF zero-I/O, graceful degradation, RO/RW lifecycle, seccomp & magic checks\n");
}

int main(void) {
  printf("kmtl_core_air_cache_test: running...\n");
  test_mode_and_env_resolution();
  test_off_degraded_ro_and_rw_lifecycle();
  printf("kmtl_core_air_cache_test: ALL TESTS PASSED\n");
  return 0;
}
