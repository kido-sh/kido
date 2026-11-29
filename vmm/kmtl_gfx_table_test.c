/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "kmtl_gfx_table.h"
#include <assert.h>
#include <stdio.h>

static uint32_t g_released_count = 0;

static void test_release(kmtl_handle_entry_t *e) {
  if (e->obj) {
    free(e->obj);
    e->obj = NULL;
  }
  g_released_count++;
}

int main(void) {
  kmtl_handle_table_t t;
  assert(kmtl_ht_init(&t, 64, test_release));

  /* Insert 2000 handles across 4 clients (triggers multiple resizes). */
  for (uint64_t h = 1; h <= 2000; h++) {
    uint64_t *payload = (uint64_t *)malloc(sizeof(uint64_t));
    assert(payload != NULL);
    *payload = h * 7ULL;
    kmtl_handle_entry_t e = {
      .handle = h,
      .client_id = (uint32_t)((h % 4ULL) + 1ULL),
      .flags = 0,
      .obj = payload,
      .aux0 = h,
      .aux1 = h * 2ULL,
    };
    assert(kmtl_ht_insert(&t, e));
  }
  assert(t.count == 2000);
  assert(kmtl_ht_count_client(&t, 1) == 500);
  assert(kmtl_ht_count_client(&t, 2) == 500);

  /* Lookup every handle and verify payload integrity. */
  for (uint64_t h = 1; h <= 2000; h++) {
    kmtl_handle_entry_t *e = kmtl_ht_find(&t, h);
    assert(e != NULL);
    assert(e->handle == h);
    assert(*(uint64_t *)e->obj == h * 7ULL);
  }

  /* Wrong client_id cannot remove handle. */
  assert(!kmtl_ht_remove(&t, 1, 99));
  assert(t.count == 2000);

  /* Remove every odd handle via backward-shift deletion. */
  for (uint64_t h = 1; h <= 2000; h += 2) {
    uint32_t cid = (uint32_t)((h % 4ULL) + 1ULL);
    assert(kmtl_ht_remove(&t, h, cid));
  }
  assert(t.count == 1000);
  assert(g_released_count == 1000);

  /* Verify all odd handles are gone and all even handles remain reachable. */
  for (uint64_t h = 1; h <= 2000; h++) {
    kmtl_handle_entry_t *e = kmtl_ht_find(&t, h);
    if (h & 1ULL) {
      assert(e == NULL);
    } else {
      assert(e != NULL);
      assert(e->handle == h);
      assert(*(uint64_t *)e->obj == h * 7ULL);
    }
  }

  /* Remove client 3 completely. */
  uint32_t c3_removed = kmtl_ht_remove_client(&t, 3);
  assert(c3_removed == 500);
  assert(t.count == 500);
  assert(kmtl_ht_count_client(&t, 3) == 0);
  assert(kmtl_ht_count_client(&t, 1) == 500);

  /* Remaining handles for client 1 (h % 4 == 0) must still all be found. */
  for (uint64_t h = 4; h <= 2000; h += 4) {
    kmtl_handle_entry_t *e = kmtl_ht_find(&t, h);
    assert(e != NULL && e->client_id == 1 && *(uint64_t *)e->obj == h * 7ULL);
  }

  /* Re-insert handles and stress probe chains. */
  for (uint64_t h = 5000; h < 6500; h++) {
    uint64_t *payload = (uint64_t *)malloc(sizeof(uint64_t));
    assert(payload != NULL);
    *payload = h;
    kmtl_handle_entry_t e = {
      .handle = h,
      .client_id = 7,
      .flags = 0,
      .obj = payload,
      .aux0 = h,
      .aux1 = 0,
    };
    assert(kmtl_ht_insert(&t, e));
  }
  assert(t.count == 2000);
  assert(kmtl_ht_count_client(&t, 7) == 1500);

  /* Destroy releases every remaining object cleanly (ASan verifies 0 leaks). */
  kmtl_ht_destroy(&t);
  assert(g_released_count == 3500);
  printf("kmtl_gfx_table_test: ok\n");
  return 0;
}
