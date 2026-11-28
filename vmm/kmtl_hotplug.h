/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include "kmtl_proto.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KMTL_HOTPLUG_DEFAULT_MAX_SLOTS 16u
#define KMTL_HOTPLUG_DEFAULT_RATE_PER_SEC 2.0
#define KMTL_HOTPLUG_DEFAULT_BURST 4.0

typedef struct {
  double rate_per_sec;
  double burst;
  double tokens;
  uint64_t last_ns;
  bool initialized;
} kmtl_rate_limiter_t;

typedef struct {
  bool in_use;
  uint32_t slot_id;
  uint32_t generation;
  uint32_t state; /* enum kmtl_slot_state */
  uint32_t flags;
  uint64_t bar4_offset;
  uint64_t bar4_size;
  uint64_t private_vram_bytes;
  uint64_t lease_min_ns;
  uint64_t attached_at_ns;
  uint64_t zeroized_bytes;
  uint64_t zeroize_passes;
  char spec[128];
  struct kmtl_device_info info;
} kmtl_hotplug_slot_t;

typedef struct {
  kmtl_hotplug_slot_t *slots;
  size_t count;
  size_t cap;
  uint32_t max_slots;
  uint32_t next_generation;
  uint64_t topology_epoch;
  uint64_t total_zeroize_passes;
  uint64_t total_zeroized_bytes;
  kmtl_rate_limiter_t limiter;
} kmtl_hotplug_mgr_t;

bool kmtl_hotplug_init(kmtl_hotplug_mgr_t *mgr, uint32_t max_slots);
void kmtl_hotplug_destroy(kmtl_hotplug_mgr_t *mgr);

/* Configure token-bucket anti-DoS rate limiter (transitions/sec, burst). */
void kmtl_hotplug_set_rate_limit(kmtl_hotplug_mgr_t *mgr, double rate_per_sec, double burst);

/* Returns true iff zero logical GPUs are attached (snapshot/fork eligible). */
bool kmtl_hotplug_is_dormant(const kmtl_hotplug_mgr_t *mgr);
uint32_t kmtl_hotplug_active_count(const kmtl_hotplug_mgr_t *mgr);

/* Attach a logical GPU slot (supports arbitrary uint32_t slot_id, no 16-slot protocol cap). */
int32_t kmtl_hotplug_attach(kmtl_hotplug_mgr_t *mgr,
                            uint64_t now_ns,
                            bool has_explicit_slot,
                            uint32_t explicit_slot_id,
                            uint64_t lease_min_ns,
                            uint64_t bar4_offset,
                            uint64_t bar4_size,
                            uint64_t private_vram_bytes,
                            uint32_t slot_flags,
                            const char *spec,
                            const struct kmtl_device_info *info,
                            uint32_t *out_slot_id,
                            uint32_t *out_generation);

/* Request graceful detach: enforces rate limit + >=5ms lease floor, moves to REMOVAL_REQUESTED. */
int32_t kmtl_hotplug_begin_detach(kmtl_hotplug_mgr_t *mgr,
                                  uint32_t slot_id,
                                  uint64_t now_ns,
                                  bool bypass_rate_limit);

/* Complete detach (graceful or forced timeout escalation): records zeroization, removes slot. */
int32_t kmtl_hotplug_finish_detach(kmtl_hotplug_mgr_t *mgr,
                                   uint32_t slot_id,
                                   uint64_t zeroized_bytes);

kmtl_hotplug_slot_t *kmtl_hotplug_find_slot(kmtl_hotplug_mgr_t *mgr, uint32_t slot_id);
const kmtl_hotplug_slot_t *kmtl_hotplug_find_slot_const(const kmtl_hotplug_mgr_t *mgr, uint32_t slot_id);

/* Serialize online/draining slots into KMTL_OP_LIST_DEVICES response payload. */
size_t kmtl_hotplug_encode_list(const kmtl_hotplug_mgr_t *mgr,
                                uint64_t start_index,
                                void *out_buf,
                                size_t out_cap);
