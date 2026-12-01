/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "kmtl_hotplug.h"

#include <assert.h>
#include <math.h>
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
  strlcpy(dev0.name, "Kido Virtual GPU", sizeof(dev0.name));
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

  /* 6a. Explicit token-bucket rate limiter rejects rapid thrashing beyond burst=4 with EBUSY. */
  kmtl_hotplug_set_rate_limit(&mgr, 2.0, 4.0);
  uint32_t rs = 0, rg = 0;
  for (uint32_t bi = 0; bi < 4; bi++) {
    assert(kmtl_hotplug_attach(&mgr, t, true, 100 + bi, KMTL_MIN_LEASE_NS, 0, 64ULL << 20, 0, 0, "local", &dev0, &rs,
                               &rg) == KMTL_OK);
  }
  /* 5th immediate attach in same instant exceeds burst=4 -> KMTL_ERR_BUSY. */
  assert(kmtl_hotplug_attach(&mgr, t, false, 0, KMTL_MIN_LEASE_NS, 0, 64ULL << 20, 0, 0, "local", &dev0, &s0, &g0) ==
         KMTL_ERR_BUSY);

  /* Advance 1 second (+2 tokens at 2/sec) -> attach succeeds again with fresh generation! */
  t += 1000000000ULL;
  assert(kmtl_hotplug_attach(&mgr, t, false, 0, KMTL_MIN_LEASE_NS, 0, 64ULL << 20, 0, 0, "local", &dev0, &s0, &g0) ==
         KMTL_OK);
  assert(s0 == 0 && g0 == 7);

  kmtl_hotplug_destroy(&mgr);

  /* 6b. Unlimited OSS default (max_slots=0, rate=0, burst=0) allows >16 slots & instant burst,
         while explicit max_slots cap still returns KMTL_ERR_NOSPC. */
  {
    kmtl_hotplug_mgr_t umgr;
    assert(kmtl_hotplug_init(&umgr, 0));
    assert(umgr.max_slots == 0 && umgr.limiter.rate_per_sec == 0.0 && umgr.limiter.burst == 0.0);
    uint64_t ut = 5000000000ULL;
    for (uint32_t i = 0; i < 32; i++) {
      uint32_t us = 0, ug = 0;
      assert(kmtl_hotplug_attach(&umgr, ut, false, 0, KMTL_MIN_LEASE_NS, KMTL_SHM_OFFSET_NONE, 0, 64ULL << 20, 0,
                                 "local", &dev0, &us, &ug) == KMTL_OK);
    }
    assert(kmtl_hotplug_active_count(&umgr) == 32);

    /* Enforcing an explicit slot quota rejects the 33rd attach with NOSPC. */
    kmtl_hotplug_set_max_slots(&umgr, 32);
    uint32_t us = 0, ug = 0;
    assert(kmtl_hotplug_attach(&umgr, ut, false, 0, KMTL_MIN_LEASE_NS, KMTL_SHM_OFFSET_NONE, 0, 64ULL << 20, 0,
                               "local", &dev0, &us, &ug) == KMTL_ERR_NOSPC);
    /* Restoring unlimited (0) allows further attaches immediately. */
    kmtl_hotplug_set_max_slots(&umgr, 0);
    assert(kmtl_hotplug_attach(&umgr, ut, false, 0, KMTL_MIN_LEASE_NS, KMTL_SHM_OFFSET_NONE, 0, 64ULL << 20, 0,
                               "local", &dev0, &us, &ug) == KMTL_OK);
    assert(kmtl_hotplug_active_count(&umgr) == 33);

    /* Non-finite (NAN/INFINITY) rate/burst inputs must never poison token-bucket math. */
    kmtl_hotplug_set_rate_limit(&umgr, (double)NAN, (double)NAN);
    assert(umgr.limiter.rate_per_sec == 0.0 && umgr.limiter.burst == 0.0);
    assert(kmtl_hotplug_attach(&umgr, ut, false, 0, KMTL_MIN_LEASE_NS, KMTL_SHM_OFFSET_NONE, 0, 64ULL << 20, 0,
                               "local", &dev0, &us, &ug) == KMTL_OK);
    kmtl_hotplug_set_rate_limit(&umgr, (double)INFINITY, (double)INFINITY);
    assert(umgr.limiter.rate_per_sec == 0.0 && umgr.limiter.burst == 0.0);
    kmtl_hotplug_set_rate_limit(&umgr, 2.0, (double)NAN);
    assert(umgr.limiter.rate_per_sec == 2.0 && umgr.limiter.burst == 1.0);
    kmtl_hotplug_destroy(&umgr);
  }

  /* 7. GPU capability profile parsing, contradiction validation, hardware matching, and monotonic capping. */
  {
    uint32_t mode = 0, metal = 0, fam = 0;
    assert(kmtl_profile_parse_mode("", &mode) && mode == KMTL_GPU_MODE_AUTO);
    assert(kmtl_profile_parse_mode("AUTO", &mode) && mode == KMTL_GPU_MODE_AUTO);
    assert(kmtl_profile_parse_mode(" compute ", &mode) && mode == KMTL_GPU_MODE_COMPUTE);
    assert(kmtl_profile_parse_mode("graphics", &mode) && mode == KMTL_GPU_MODE_GRAPHICS);
    assert(!kmtl_profile_parse_mode("invalid", &mode));

    assert(kmtl_profile_parse_metal("", &metal) && metal == 0);
    assert(kmtl_profile_parse_metal("2", &metal) && metal == 2);
    assert(kmtl_profile_parse_metal("metal2", &metal) && metal == 2);
    assert(kmtl_profile_parse_metal("3", &metal) && metal == 3);
    assert(kmtl_profile_parse_metal("METAL3", &metal) && metal == 3);
    assert(kmtl_profile_parse_metal("4", &metal) && metal == 4);
    assert(kmtl_profile_parse_metal("metal4", &metal) && metal == 4);
    assert(!kmtl_profile_parse_metal("0", &metal));
    assert(!kmtl_profile_parse_metal("1", &metal));
    assert(!kmtl_profile_parse_metal("5", &metal));

    assert(kmtl_profile_parse_family("", &fam) && fam == KMTL_GPU_FAMILY_NONE);
    assert(kmtl_profile_parse_family("apple1", &fam) && fam == KMTL_GPU_FAMILY_APPLE1);
    assert(kmtl_profile_parse_family("Apple7", &fam) && fam == KMTL_GPU_FAMILY_APPLE7);
    assert(kmtl_profile_parse_family("APPLE10", &fam) && fam == KMTL_GPU_FAMILY_APPLE10);
    assert(kmtl_profile_parse_family("common3", &fam) && fam == KMTL_GPU_FAMILY_COMMON3);
    assert(kmtl_profile_parse_family("mac2", &fam) && fam == KMTL_GPU_FAMILY_MAC2);
    assert(!kmtl_profile_parse_family("apple11", &fam));
    assert(!kmtl_profile_parse_family("mac1", &fam));

    char err[256] = {0};
    kmtl_gpu_profile_t bad1 = {.min_metal = 4, .max_metal = 3};
    assert(!kmtl_profile_validate_config(&bad1, err, sizeof(err)));
    assert(strstr(err, "exceeds") != NULL);

    kmtl_gpu_profile_t bad2 = {.min_family = KMTL_GPU_FAMILY_APPLE9, .max_family = KMTL_GPU_FAMILY_APPLE7};
    assert(!kmtl_profile_validate_config(&bad2, err, sizeof(err)));
    assert(strstr(err, "exceeds") != NULL);

    kmtl_gpu_profile_t bad3 = {.min_metal = 4, .max_family = KMTL_GPU_FAMILY_APPLE7};
    assert(!kmtl_profile_validate_config(&bad3, err, sizeof(err)));
    assert(strstr(err, "incompatible") != NULL);

    kmtl_gpu_profile_t bad4 = {.min_metal = 3, .max_family = KMTL_GPU_FAMILY_APPLE6};
    assert(!kmtl_profile_validate_config(&bad4, err, sizeof(err)));
    assert(strstr(err, "incompatible") != NULL);

    kmtl_gpu_profile_t bad5 = {.min_family = KMTL_GPU_FAMILY_APPLE7, .max_family = KMTL_GPU_FAMILY_COMMON3};
    assert(!kmtl_profile_validate_config(&bad5, err, sizeof(err)));
    assert(strstr(err, "incompatible") != NULL);

    /* Simulate graphics-capable Apple Silicon GPU hardware capabilities. */
    uint64_t m5_feat = KMTL_FEAT_UNIFIED_MEMORY | KMTL_FEAT_NATIVE_METALLIB | KMTL_FEAT_BFLOAT16 |
                       KMTL_FEAT_SIMDGROUP_MATRIX | KMTL_FEAT_MULTI_DEVICE | KMTL_FEAT_GRAPHICS;
    uint64_t m5_fam = KMTL_FAM_APPLE1 | KMTL_FAM_APPLE2 | KMTL_FAM_APPLE3 | KMTL_FAM_APPLE4 |
                      KMTL_FAM_APPLE5 | KMTL_FAM_APPLE6 | KMTL_FAM_APPLE7 | KMTL_FAM_APPLE8 |
                      KMTL_FAM_APPLE9 | KMTL_FAM_APPLE10 | KMTL_FAM_COMMON1 | KMTL_FAM_COMMON2 |
                      KMTL_FAM_COMMON3 | KMTL_FAM_MAC2 | KMTL_FAM_METAL3 | KMTL_FAM_METAL4;

    /* Compute-only + Metal 3 + Apple 7 cap (M1 simulation) on graphics-capable host GPU. */
    kmtl_gpu_profile_t m1_compute = {
        .mode = KMTL_GPU_MODE_COMPUTE,
        .max_metal = 3,
        .max_family = KMTL_GPU_FAMILY_APPLE7,
    };
    assert(kmtl_profile_validate(&m1_compute, m5_feat, m5_fam, err, sizeof(err)));
    uint64_t eff_feat = 0, eff_fam = 0;
    kmtl_profile_apply(&m1_compute, m5_feat, m5_fam, &eff_feat, &eff_fam);
    assert((eff_feat & KMTL_FEAT_GRAPHICS) == 0);
    assert((eff_feat & KMTL_FEAT_BFLOAT16) == 0);
    assert((eff_feat & KMTL_FEAT_SIMDGROUP_MATRIX) != 0);
    assert((eff_fam & KMTL_FAM_APPLE7) != 0);
    assert((eff_fam & (KMTL_FAM_APPLE8 | KMTL_FAM_APPLE9 | KMTL_FAM_APPLE10)) == 0);
    assert((eff_fam & KMTL_FAM_METAL3) != 0);
    assert((eff_fam & KMTL_FAM_METAL4) == 0);
    assert(strcmp(kmtl_profile_format_mode(eff_feat), "compute") == 0);
    assert(strcmp(kmtl_profile_format_api(eff_fam), "metal3") == 0);
    assert(strcmp(kmtl_profile_format_family(eff_fam), "apple7") == 0);

    /* Cap below Apple7 clears SIMDGROUP_MATRIX, BFLOAT16, METAL3, METAL4. */
    kmtl_gpu_profile_t a6_cap = {.max_family = KMTL_GPU_FAMILY_APPLE6};
    kmtl_profile_apply(&a6_cap, m5_feat, m5_fam, &eff_feat, &eff_fam);
    assert((eff_feat & (KMTL_FEAT_SIMDGROUP_MATRIX | KMTL_FEAT_BFLOAT16)) == 0);
    assert((eff_fam & (KMTL_FAM_METAL3 | KMTL_FAM_METAL4 | KMTL_FAM_APPLE7 | KMTL_FAM_APPLE10)) == 0);
    assert(strcmp(kmtl_profile_format_api(eff_fam), "metal2") == 0);
    assert(strcmp(kmtl_profile_format_family(eff_fam), "apple6") == 0);

    /* Cap at Apple9 clears Apple10 while keeping BF16 and allowing Metal 4 unless max_metal caps it. */
    kmtl_gpu_profile_t a9_cap = {.max_family = KMTL_GPU_FAMILY_APPLE9};
    kmtl_profile_apply(&a9_cap, m5_feat, m5_fam, &eff_feat, &eff_fam);
    assert((eff_fam & KMTL_FAM_APPLE10) == 0 && (eff_fam & KMTL_FAM_APPLE9) != 0);
    assert((eff_fam & KMTL_FAM_METAL4) != 0 && (eff_feat & KMTL_FEAT_BFLOAT16) != 0);
    assert(strcmp(kmtl_profile_format_family(eff_fam), "apple9") == 0);

    /* Cap at max_metal=2 clears Metal 3 and Metal 4. */
    kmtl_gpu_profile_t m2_cap = {.max_metal = 2};
    kmtl_profile_apply(&m2_cap, m5_feat, m5_fam, &eff_feat, &eff_fam);
    assert((eff_fam & (KMTL_FAM_METAL3 | KMTL_FAM_METAL4)) == 0);
    assert(strcmp(kmtl_profile_format_api(eff_fam), "metal2") == 0);

    /* Compute-only GPU rejects mode=graphics cleanly. */
    uint64_t comp_feat = KMTL_FEAT_UNIFIED_MEMORY | KMTL_FEAT_MULTI_DEVICE;
    uint64_t comp_fam = KMTL_FAM_COMMON1 | KMTL_FAM_COMMON2 | KMTL_FAM_COMMON3 | KMTL_FAM_METAL3;
    kmtl_gpu_profile_t req_gfx = {.mode = KMTL_GPU_MODE_GRAPHICS};
    assert(!kmtl_profile_validate(&req_gfx, comp_feat, comp_fam, err, sizeof(err)));
    assert(strstr(err, "KMTL_FEAT_GRAPHICS") != NULL);

    kmtl_gpu_profile_t req_a7 = {.min_family = KMTL_GPU_FAMILY_APPLE7};
    assert(!kmtl_profile_validate(&req_a7, comp_feat, comp_fam, err, sizeof(err)));
    assert(strstr(err, "apple7") != NULL);

    kmtl_gpu_profile_t req_m4 = {.min_metal = 4};
    assert(!kmtl_profile_validate(&req_m4, comp_feat, comp_fam, err, sizeof(err)));
    assert(strstr(err, "metal4") != NULL);

    /* Verify graphics opcode and command stream gating helpers. */
    assert(kmtl_is_graphics_opcode(KMTL_OP_CREATE_TEXTURE));
    assert(kmtl_is_graphics_opcode(KMTL_OP_DESTROY_RENDER_PIPELINE));
    assert(!kmtl_is_graphics_opcode(KMTL_OP_CREATE_BUFFER));
    assert(!kmtl_is_graphics_opcode(KMTL_OP_COMMIT_COMMAND_BUFFER));
    assert(kmtl_is_graphics_cmd_op(KMTL_CMD_BEGIN_RENDER_PASS));
    assert(kmtl_is_graphics_cmd_op(KMTL_CMD_DRAW_PRIMITIVES));
    assert(kmtl_is_graphics_cmd_op(KMTL_CMD_SET_COMPUTE_TEXTURE));
    assert(!kmtl_is_graphics_cmd_op(KMTL_CMD_BEGIN_COMPUTE));
    assert(!kmtl_is_graphics_cmd_op(KMTL_CMD_DISPATCH_THREADGROUPS));
    assert(!kmtl_is_graphics_cmd_op(KMTL_CMD_BLIT_FILL_BUFFER));

    /* Verify effective_features and effective_family_mask persist on attached slot and encode into LIST_DEVICES. */
    kmtl_hotplug_mgr_t pmgr;
    assert(kmtl_hotplug_init(&pmgr, 8));
    struct kmtl_device_info masked = dev0;
    kmtl_profile_apply(&m1_compute, m5_feat, m5_fam, &eff_feat, &eff_fam);
    masked.flags = (uint32_t)eff_feat;
    masked.gpu_family_mask = eff_fam;
    uint32_t ps = 0, pg = 0;
    assert(kmtl_hotplug_attach(&pmgr, 1000000000ULL, true, 0, KMTL_MIN_LEASE_NS, 0, 256ULL << 20, 64ULL << 30, 0,
                               "local", &masked, &ps, &pg) == KMTL_OK);
    const kmtl_hotplug_slot_t *slot0 = kmtl_hotplug_find_slot_const(&pmgr, 0);
    assert(slot0 != NULL);
    assert(slot0->effective_features == eff_feat);
    assert(slot0->effective_family_mask == eff_fam);
    uint8_t pbuf[512];
    size_t pn = kmtl_hotplug_encode_list(&pmgr, 0, pbuf, sizeof(pbuf));
    assert(pn == sizeof(struct kmtl_list_devices_hdr) + sizeof(struct kmtl_device_slot_info));
    struct kmtl_device_slot_info pe;
    memcpy(&pe, pbuf + sizeof(struct kmtl_list_devices_hdr), sizeof(pe));
    assert(pe.info.flags == (uint32_t)eff_feat);
    assert(pe.info.gpu_family_mask == eff_fam);
    kmtl_hotplug_destroy(&pmgr);
  }

  printf("kmtl_hotplug_test: ok\n");
  return 0;
}
