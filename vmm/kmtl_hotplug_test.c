/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "kmtl_hotplug.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

_Static_assert(sizeof(struct kmtl_device_config) == KMTL_DEV_CFG_LEN, "kmtl_device_config must be 80 bytes");
_Static_assert(sizeof(struct kmtl_device_info) == 256, "kmtl_device_info must be 256 bytes");
_Static_assert(sizeof(struct kmtl_list_devices_hdr) == 16, "kmtl_list_devices_hdr must be 16 bytes");
_Static_assert(sizeof(struct kmtl_device_slot_info) == 304, "kmtl_device_slot_info must be 304 bytes");

int main(void) {
  kmtl_hotplug_mgr_t mgr;
  assert(kmtl_hotplug_init(&mgr, 32));
  assert(kmtl_hotplug_is_dormant(&mgr));
  assert(mgr.topology_epoch == 0);

  struct kmtl_device_info dev0;
  memset(&dev0, 0, sizeof(dev0));
  strlcpy(dev0.name, "Apple M4 Max", sizeof(dev0.name));
  dev0.max_buffer_length = 64ULL << 30;
  dev0.recommended_max_working_set_size = 128ULL << 30;
  dev0.flags = KMTL_FEAT_UNIFIED_MEMORY | KMTL_FEAT_MULTI_DEVICE;

  struct kmtl_device_info dev1;
  memset(&dev1, 0, sizeof(dev1));
  strlcpy(dev1.name, "Remote PB Pool", sizeof(dev1.name));
  /* PB-scale 64-bit metadata (2 PB private VRAM, 0 BAR4 bytes). */
  uint64_t two_pb = 2ULL << 50;
  dev1.max_buffer_length = 128ULL << 40;
  dev1.recommended_max_working_set_size = two_pb;
  dev1.flags = KMTL_FEAT_MULTI_DEVICE;

  /* 1. Reject lease_min < 5 ms hard protocol floor. */
  uint64_t t = 1000000000ULL;
  uint32_t s0 = 0, g0 = 0;
  assert(kmtl_hotplug_attach(&mgr, t, false, 0, 1000000ULL, 0, 512ULL << 20, 0, 0, "local", &dev0, &s0, &g0) ==
         KMTL_ERR_INVAL);

  /* 2. State transition 0 -> 1 -> 2, including high slot_id > 16 (no 16-slot protocol cap). */
  assert(kmtl_hotplug_attach(&mgr, t, false, 0, KMTL_MIN_LEASE_NS, 0, 512ULL << 20, 64ULL << 30, 0, "local", &dev0,
                             &s0, &g0) == KMTL_OK);
  assert(s0 == 0 && g0 == 1);
  assert(!kmtl_hotplug_is_dormant(&mgr));
  assert(kmtl_hotplug_active_count(&mgr) == 1);
  assert(mgr.topology_epoch == 1);

  uint32_t s1 = 0, g1 = 0;
  assert(kmtl_hotplug_attach(&mgr, t, true, 1000, 10ULL * 1000ULL * 1000ULL, KMTL_SHM_OFFSET_NONE, 0, two_pb,
                             KMTL_SLOT_FLAG_REMOTE, "kari:pb", &dev1, &s1, &g1) == KMTL_OK);
  assert(s1 == 1000 && g1 == 2);
  assert(kmtl_hotplug_active_count(&mgr) == 2);
  assert(mgr.topology_epoch == 2);

  /* 3. Verify LIST_DEVICES encodes PB-scale 64-bit VRAM and zero-BAR4 private offset cleanly. */
  uint8_t list_buf[1024];
  size_t n = kmtl_hotplug_encode_list(&mgr, 0, list_buf, sizeof(list_buf));
  assert(n == sizeof(struct kmtl_list_devices_hdr) + 2 * sizeof(struct kmtl_device_slot_info));
  struct kmtl_list_devices_hdr hdr;
  memcpy(&hdr, list_buf, sizeof(hdr));
  assert(hdr.topology_epoch == 2 && hdr.count == 2 && hdr.total_count == 2);
  struct kmtl_device_slot_info e0, e1;
  memcpy(&e0, list_buf + sizeof(hdr), sizeof(e0));
  memcpy(&e1, list_buf + sizeof(hdr) + sizeof(e0), sizeof(e1));
  assert(e0.slot_id == 0 && e0.bar4_size == (512ULL << 20));
  assert(e1.slot_id == 1000 && e1.bar4_offset == KMTL_SHM_OFFSET_NONE && e1.bar4_size == 0);
  assert(e1.private_vram_bytes == two_pb);

  /* 4. Hard minimum lease floor blocks premature detach (< 5 ms / < 10 ms). */
  assert(kmtl_hotplug_begin_detach(&mgr, 0, t + 4000000ULL, false) == KMTL_ERR_BUSY);
  assert(kmtl_hotplug_begin_detach(&mgr, 1000, t + 9000000ULL, false) == KMTL_ERR_BUSY);

  /* 5. After lease floor expires: detach 2 -> 1 -> 0 with VRAM zeroization recorded. */
  t += 10000000ULL;
  assert(kmtl_hotplug_begin_detach(&mgr, 1000, t, false) == KMTL_OK);
  assert(kmtl_hotplug_find_slot(&mgr, 1000)->state == KMTL_SLOT_STATE_REMOVAL_REQUESTED);
  assert(mgr.topology_epoch == 3);
  assert(kmtl_hotplug_finish_detach(&mgr, 1000, 128ULL << 20) == KMTL_OK);
  assert(kmtl_hotplug_active_count(&mgr) == 1);
  assert(!kmtl_hotplug_is_dormant(&mgr));
  assert(mgr.topology_epoch == 4);

  assert(kmtl_hotplug_begin_detach(&mgr, 0, t, false) == KMTL_OK);
  assert(kmtl_hotplug_finish_detach(&mgr, 0, 512ULL << 20) == KMTL_OK);
  assert(kmtl_hotplug_active_count(&mgr) == 0);
  assert(kmtl_hotplug_is_dormant(&mgr));
  assert(mgr.total_zeroize_passes == 2);
  assert(mgr.total_zeroized_bytes == (640ULL << 20));

  /* 6. Token-bucket rate limiter rejects rapid thrashing beyond burst=4 with EBUSY. */
  /* Already consumed 4 tokens (2 attaches + 2 detaches) at ~t; next immediate attach must return KMTL_ERR_BUSY. */
  assert(kmtl_hotplug_attach(&mgr, t, false, 0, KMTL_MIN_LEASE_NS, 0, 64ULL << 20, 0, 0, "local", &dev0, &s0, &g0) ==
         KMTL_ERR_BUSY);

  /* Advance 1 second (+2 tokens at 2/sec) -> attach succeeds again with fresh generation! */
  t += 1000000000ULL;
  assert(kmtl_hotplug_attach(&mgr, t, false, 0, KMTL_MIN_LEASE_NS, 0, 64ULL << 20, 0, 0, "local", &dev0, &s0, &g0) ==
         KMTL_OK);
  assert(s0 == 0 && g0 == 3);

  kmtl_hotplug_destroy(&mgr);
  printf("kmtl_hotplug_test: ok\n");
  return 0;
}
