/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "vk_iosurface.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
  uint32_t id;
  uint32_t ref_count;
  uint32_t dropped;
} mock_backing_t;

static void mock_drop_backing(void *ptr, void *ctx) {
  uint32_t *total_drops = (uint32_t *)ctx;
  mock_backing_t *bk = (mock_backing_t *)ptr;
  assert(bk != NULL);
  assert(bk->ref_count > 0u);
  bk->ref_count--;
  if (bk->ref_count == 0u) {
    bk->dropped++;
  }
  if (total_drops) (*total_drops)++;
}

static void test_export_import_sharing_and_refcount(void) {
  kido_vk_iosurf_table_t tbl;
  assert(kido_vk_iosurf_table_init(&tbl, 16u, 8u));

  uint32_t drops = 0u;
  mock_backing_t bk1 = {.id = 1u, .ref_count = 1u, .dropped = 0u};
  kido_vk_iosurf_meta_t meta = {
      .width = 1920u,
      .height = 1080u,
      .depth = 1u,
      .mip_levels = 1u,
      .sample_count = 1u,
      .array_length = 1u,
      .pixel_format = 80u,
      .bytes_per_row = kido_vk_iosurf_compute_bpr(1920u, 1u, 4u, 0u),
      .texture_type = 2u,
      .storage_mode = KMTL_STORAGE_MODE_SHARED,
      .usage = 0x5u,
      .flags = 0u,
  };
  assert(meta.bytes_per_row == 1920u * 4u);

  /* Client 1 exports handle 100 backed by bk1. */
  kido_vk_iosurf_entry_t *e1 = NULL;
  bool took_ref = false;
  assert(kido_vk_iosurf_export(&tbl, 100u, 1u, &bk1, &meta, &e1, &took_ref) == KMTL_OK);
  assert(e1 != NULL);
  assert(took_ref);
  bk1.ref_count++; /* registry ref */
  assert(bk1.ref_count == 2u);

  struct kmtl_iosurface_info info;
  kido_vk_iosurf_fill_info(e1, &info);
  assert(sizeof(info) == 48u);
  assert(info.width == 1920u && info.height == 1080u);
  assert(info.pixel_format == 80u && info.bytes_per_row == 7680u);
  uint8_t tok_copy[KMTL_IOSURFACE_TOKEN_LEN];
  memcpy(tok_copy, info.token, sizeof(tok_copy));

  /* Re-exporting the same backing returns the exact same token without double-refing. */
  kido_vk_iosurf_entry_t *e1_dup = NULL;
  bool took_ref2 = true;
  assert(kido_vk_iosurf_export(&tbl, 100u, 1u, &bk1, &meta, &e1_dup, &took_ref2) == KMTL_OK);
  assert(e1_dup == e1);
  assert(!took_ref2);
  assert(memcmp(e1_dup->token, tok_copy, KMTL_IOSURFACE_TOKEN_LEN) == 0);
  assert(bk1.ref_count == 2u);

  /* Re-exporting the same backing under a second handle attaches without changing token. */
  kido_vk_iosurf_entry_t *e1_alias = NULL;
  assert(kido_vk_iosurf_export(&tbl, 101u, 1u, &bk1, &meta, &e1_alias, &took_ref2) == KMTL_OK);
  assert(e1_alias == e1);
  assert(!took_ref2);
  assert(kido_vk_iosurf_count_client(&tbl, 1u) == 2u);

  /* Client 2 imports via token -> shares the exact same backing pointer. */
  kido_vk_iosurf_entry_t *found = kido_vk_iosurf_lookup_token(&tbl, tok_copy);
  assert(found == e1);
  assert(found->backing == &bk1);
  assert(kido_vk_iosurf_attach_holder(&tbl, found, 200u, 2u) == KMTL_OK);
  bk1.ref_count++; /* handle 200 ref */
  assert(kido_vk_iosurf_count_client(&tbl, 2u) == 1u);

  /* Client 1 destroys both of its handles while Client 2 still holds handle 200. */
  kido_vk_iosurf_release_handle(&tbl, 100u, mock_drop_backing, &drops);
  kido_vk_iosurf_release_handle(&tbl, 101u, mock_drop_backing, &drops);
  bk1.ref_count--; /* handle 100 destroyed */
  assert(drops == 0u);
  assert(bk1.dropped == 0u);
  assert(kido_vk_iosurf_count_client(&tbl, 1u) == 0u);
  assert(kido_vk_iosurf_count_client(&tbl, 2u) == 1u);

  /* Token must remain resolvable for Client 3 while Client 2 still holds handle 200. */
  kido_vk_iosurf_entry_t *still_alive = kido_vk_iosurf_lookup_token(&tbl, tok_copy);
  assert(still_alive != NULL && still_alive->backing == &bk1);
  assert(kido_vk_iosurf_attach_holder(&tbl, still_alive, 300u, 3u) == KMTL_OK);
  bk1.ref_count++; /* handle 300 ref */

  /* Client 2 closes -> Client 3 still keeps backing alive. */
  kido_vk_iosurf_release_client(&tbl, 2u, mock_drop_backing, &drops);
  bk1.ref_count--; /* handle 200 destroyed */
  assert(drops == 0u);
  assert(kido_vk_iosurf_lookup_token(&tbl, tok_copy) != NULL);

  /* Client 3 releases last handle -> registry drops its ref and removes token. */
  kido_vk_iosurf_release_handle(&tbl, 300u, mock_drop_backing, &drops);
  assert(drops == 1u);
  assert(bk1.ref_count == 1u); /* handle 300 still releasing its own ref */
  bk1.ref_count--;
  assert(bk1.ref_count == 0u);
  assert(kido_vk_iosurf_lookup_token(&tbl, tok_copy) == NULL);

  kido_vk_iosurf_table_destroy(&tbl, mock_drop_backing, &drops);
  assert(drops == 1u);
  printf("[PASS] test_export_import_sharing_and_refcount\n");
}

static void test_forged_and_zero_tokens_rejected(void) {
  kido_vk_iosurf_table_t tbl;
  assert(kido_vk_iosurf_table_init(&tbl, 8u, 8u));

  uint8_t zeros[KMTL_IOSURFACE_TOKEN_LEN] = {0};
  assert(kido_vk_iosurf_lookup_token(&tbl, zeros) == NULL);
  assert(kido_vk_iosurf_lookup_token(&tbl, NULL) == NULL);

  mock_backing_t bk = {.id = 2u, .ref_count = 1u, .dropped = 0u};
  kido_vk_iosurf_meta_t meta = {.width = 64u, .height = 64u, .pixel_format = 80u, .bytes_per_row = 256u};
  kido_vk_iosurf_entry_t *e = NULL;
  bool took_ref = false;
  assert(kido_vk_iosurf_export(&tbl, 10u, 1u, &bk, &meta, &e, &took_ref) == KMTL_OK);
  assert(took_ref);
  bk.ref_count++;

  /* Flip every single bit of the 128-bit token and verify fail-closed rejection. */
  uint8_t forged[KMTL_IOSURFACE_TOKEN_LEN];
  for (size_t byte_i = 0u; byte_i < KMTL_IOSURFACE_TOKEN_LEN; byte_i++) {
    for (uint8_t bit = 0u; bit < 8u; bit++) {
      memcpy(forged, e->token, sizeof(forged));
      forged[byte_i] ^= (uint8_t)(1u << bit);
      assert(kido_vk_iosurf_lookup_token(&tbl, forged) == NULL);
    }
  }
  assert(kido_vk_iosurf_lookup_token(&tbl, zeros) == NULL);
  assert(kido_vk_iosurf_lookup_token(&tbl, e->token) == e);

  uint32_t drops = 0u;
  kido_vk_iosurf_table_destroy(&tbl, mock_drop_backing, &drops);
  assert(drops == 1u);
  assert(bk.ref_count == 1u);
  printf("[PASS] test_forged_and_zero_tokens_rejected\n");
}

static void test_quotas_and_bpr_alignment(void) {
  assert(kido_vk_iosurf_compute_bpr(1u, 1u, 4u, 0u) == 16u);
  assert(kido_vk_iosurf_compute_bpr(5u, 1u, 4u, 0u) == 32u);
  assert(kido_vk_iosurf_compute_bpr(1920u, 1u, 8u, 0u) == 15360u);
  assert(kido_vk_iosurf_compute_bpr(1920u, 1u, 4u, 8192u) == 8192u);
  assert(kido_vk_iosurf_compute_bpr(1920u, 1u, 4u, 128u) == 7680u);

  kido_vk_iosurf_table_t tbl;
  assert(kido_vk_iosurf_table_init(&tbl, 3u, 2u));
  mock_backing_t bks[4];
  kido_vk_iosurf_meta_t meta = {.width = 32u, .height = 32u, .pixel_format = 80u, .bytes_per_row = 128u};
  for (uint32_t i = 0u; i < 4u; i++) {
    bks[i].id = i + 1u;
    bks[i].ref_count = 1u;
    bks[i].dropped = 0u;
  }

  kido_vk_iosurf_entry_t *e = NULL;
  bool took_ref = false;
  assert(kido_vk_iosurf_export(&tbl, 1u, 10u, &bks[0], &meta, &e, &took_ref) == KMTL_OK && took_ref);
  bks[0].ref_count++;
  assert(kido_vk_iosurf_export(&tbl, 2u, 10u, &bks[1], &meta, &e, &took_ref) == KMTL_OK && took_ref);
  bks[1].ref_count++;
  /* Per-client quota (2) hit for client 10. */
  assert(kido_vk_iosurf_export(&tbl, 3u, 10u, &bks[2], &meta, &e, &took_ref) == KMTL_ERR_NOMEM);

  /* Client 20 can still export up to global quota (3). */
  assert(kido_vk_iosurf_export(&tbl, 4u, 20u, &bks[2], &meta, &e, &took_ref) == KMTL_OK && took_ref);
  bks[2].ref_count++;
  assert(kido_vk_iosurf_export(&tbl, 5u, 20u, &bks[3], &meta, &e, &took_ref) == KMTL_ERR_NOMEM);

  uint32_t drops = 0u;
  kido_vk_iosurf_table_clear(&tbl, mock_drop_backing, &drops);
  assert(drops == 3u);
  assert(tbl.count == 0u);
  kido_vk_iosurf_table_destroy(&tbl, mock_drop_backing, &drops);
  printf("[PASS] test_quotas_and_bpr_alignment\n");
}

static void test_checkpoint_restore_entry_and_validation(void) {
  kido_vk_iosurf_table_t tbl;
  assert(kido_vk_iosurf_table_init(&tbl, 8u, 4u));

  mock_backing_t bk = {.id = 42u, .ref_count = 1u, .dropped = 0u};
  kido_vk_iosurf_meta_t meta = {
      .width = 640u,
      .height = 480u,
      .pixel_format = 80u,
      .bytes_per_row = 2560u,
      .texture_type = 2u,
      .storage_mode = KMTL_STORAGE_MODE_SHARED,
      .usage = 0x5u,
      .flags = 0x3u,
  };
  uint8_t tok[KMTL_IOSURFACE_TOKEN_LEN];
  for (uint32_t i = 0u; i < KMTL_IOSURFACE_TOKEN_LEN; i++) tok[i] = (uint8_t)(0xa0u + i);
  uint8_t zero_tok[KMTL_IOSURFACE_TOKEN_LEN] = {0};

  kido_vk_iosurf_holder_t holders[2] = {
      {.handle = 500u, .client_id = 1u},
      {.handle = 600u, .client_id = 2u},
  };
  bool took_ref = false;

  /* All-zero token and empty holder list must fail closed. */
  assert(kido_vk_iosurf_restore_entry(&tbl, zero_tok, &bk, &meta, holders, 2u, &took_ref) ==
         KMTL_ERR_INVAL);
  assert(!took_ref);
  assert(kido_vk_iosurf_restore_entry(&tbl, tok, &bk, &meta, holders, 0u, &took_ref) ==
         KMTL_ERR_INVAL);

  /* Valid restore succeeds and preserves exact 128-bit token and both holders. */
  assert(kido_vk_iosurf_restore_entry(&tbl, tok, &bk, &meta, holders, 2u, &took_ref) == KMTL_OK);
  assert(took_ref);
  bk.ref_count++;

  /* Duplicate token fails closed. */
  took_ref = false;
  assert(kido_vk_iosurf_restore_entry(&tbl, tok, &bk, &meta, holders, 1u, &took_ref) ==
         KMTL_ERR_INVAL);
  assert(!took_ref);

  /* Duplicate backing under a distinct token and holder fails closed. */
  uint8_t tok2[KMTL_IOSURFACE_TOKEN_LEN];
  for (uint32_t i = 0u; i < KMTL_IOSURFACE_TOKEN_LEN; i++) tok2[i] = (uint8_t)(0xb0u + i);
  kido_vk_iosurf_holder_t fresh_holder = {.handle = 700u, .client_id = 3u};
  assert(kido_vk_iosurf_restore_entry(&tbl, tok2, &bk, &meta, &fresh_holder, 1u, &took_ref) ==
         KMTL_ERR_INVAL);
  assert(!took_ref);

  /* Already-registered holder handle under a distinct backing fails closed. */
  mock_backing_t bk2 = {.id = 43u, .ref_count = 1u, .dropped = 0u};
  kido_vk_iosurf_holder_t dup_existing = {.handle = 500u, .client_id = 3u};
  assert(kido_vk_iosurf_restore_entry(&tbl, tok2, &bk2, &meta, &dup_existing, 1u, &took_ref) ==
         KMTL_ERR_INVAL);
  assert(!took_ref);

  /* Duplicate holder handle within a single restore entry fails closed. */
  kido_vk_iosurf_holder_t dup_within[2] = {
      {.handle = 701u, .client_id = 3u},
      {.handle = 701u, .client_id = 3u},
  };
  assert(kido_vk_iosurf_restore_entry(&tbl, tok2, &bk2, &meta, dup_within, 2u, &took_ref) ==
         KMTL_ERR_INVAL);
  assert(!took_ref);

  kido_vk_iosurf_entry_t *found = kido_vk_iosurf_lookup_token(&tbl, tok);
  assert(found != NULL && found->backing == &bk && found->holder_count == 2u);
  assert(found->meta.bytes_per_row == 2560u && found->meta.flags == 0x3u);

  uint32_t drops = 0u;
  kido_vk_iosurf_release_handle(&tbl, 500u, mock_drop_backing, &drops);
  assert(drops == 0u);
  kido_vk_iosurf_release_handle(&tbl, 600u, mock_drop_backing, &drops);
  assert(drops == 1u && bk.ref_count == 1u);
  kido_vk_iosurf_table_destroy(&tbl, mock_drop_backing, &drops);
  printf("[PASS] test_checkpoint_restore_entry_and_validation\n");
}

static void test_grant_attenuation_and_scoped_token_reuse(void) {
  uint32_t eff = 0u;
  /* Zero override inherits grant verbatim. */
  assert(kido_vk_iosurf_attenuate_usage(0x5u, 0u, &eff) && eff == 0x5u);
  /* Strict subset attenuates grant. */
  assert(kido_vk_iosurf_attenuate_usage(0x5u, 0x1u, &eff) && eff == 0x1u);
  assert(kido_vk_iosurf_attenuate_usage(0x5u, 0x5u, &eff) && eff == 0x5u);
  /* Attempting to widen grant fails closed (never bitwise-ORs). */
  assert(!kido_vk_iosurf_attenuate_usage(0x1u, 0x5u, &eff));
  assert(!kido_vk_iosurf_attenuate_usage(0x1u, 0x2u, &eff));
  assert(!kido_vk_iosurf_attenuate_usage(0x0u, 0x1u, &eff));

  kido_vk_iosurf_table_t tbl;
  assert(kido_vk_iosurf_table_init(&tbl, 8u, 8u));
  mock_backing_t bk = {.id = 99u, .ref_count = 1u, .dropped = 0u};
  kido_vk_iosurf_meta_t wide = {
      .width = 64u, .height = 64u, .depth = 1u, .mip_levels = 1u, .sample_count = 1u,
      .array_length = 1u, .pixel_format = 80u, .bytes_per_row = 256u,
      .texture_type = 2u, .storage_mode = KMTL_STORAGE_MODE_SHARED,
      .usage = 0x5u, .base_level = 0u, .level_count = 1u, .base_slice = 0u, .slice_count = 1u,
  };
  kido_vk_iosurf_entry_t *e_wide = NULL;
  bool took1 = false;
  assert(kido_vk_iosurf_export(&tbl, 10u, 1u, &bk, &wide, &e_wide, &took1) == KMTL_OK && took1);
  bk.ref_count++;

  /* A narrower imported handle re-exported MUST get a distinct grant/token (cannot recover wide). */
  kido_vk_iosurf_meta_t narrow = wide;
  narrow.usage = 0x1u;
  kido_vk_iosurf_entry_t *e_narrow = NULL;
  bool took2 = false;
  assert(kido_vk_iosurf_export(&tbl, 20u, 2u, &bk, &narrow, &e_narrow, &took2) == KMTL_OK && took2);
  bk.ref_count++;
  assert(e_narrow != e_wide);
  assert(memcmp(e_narrow->token, e_wide->token, KMTL_IOSURFACE_TOKEN_LEN) != 0);
  assert(e_narrow->meta.usage == 0x1u);

  /* Different view range on same backing also gets a distinct token. */
  kido_vk_iosurf_meta_t subview = wide;
  subview.base_level = 1u;
  kido_vk_iosurf_entry_t *e_sub = NULL;
  bool took3 = false;
  assert(kido_vk_iosurf_export(&tbl, 30u, 1u, &bk, &subview, &e_sub, &took3) == KMTL_OK && took3);
  bk.ref_count++;
  assert(e_sub != e_wide && e_sub != e_narrow);

  uint32_t drops = 0u;
  kido_vk_iosurf_table_destroy(&tbl, mock_drop_backing, &drops);
  assert(drops == 3u);
  assert(bk.ref_count == 1u);
  printf("[PASS] test_grant_attenuation_and_scoped_token_reuse\n");
}

int main(void) {
  test_export_import_sharing_and_refcount();
  test_forged_and_zero_tokens_rejected();
  test_quotas_and_bpr_alignment();
  test_checkpoint_restore_entry_and_validation();
  test_grant_attenuation_and_scoped_token_reuse();
  printf("vk_iosurface_test: ALL PASSED\n");
  return 0;
}
