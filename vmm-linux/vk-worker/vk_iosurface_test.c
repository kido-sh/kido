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

int main(void) {
  test_export_import_sharing_and_refcount();
  test_forged_and_zero_tokens_rejected();
  test_quotas_and_bpr_alignment();
  printf("vk_iosurface_test: ALL PASSED\n");
  return 0;
}
