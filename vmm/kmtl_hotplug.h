/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include "kmtl_proto.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Unrestricted OSS defaults (0 = unlimited slots and rate unless explicitly configured). */
#define KMTL_HOTPLUG_DEFAULT_MAX_SLOTS 0u
#define KMTL_HOTPLUG_DEFAULT_RATE_PER_SEC 0.0
#define KMTL_HOTPLUG_DEFAULT_BURST 0.0

enum kmtl_gpu_mode {
  KMTL_GPU_MODE_AUTO = 0,
  KMTL_GPU_MODE_COMPUTE = 1,
  KMTL_GPU_MODE_GRAPHICS = 2,
};

enum kmtl_gpu_family {
  KMTL_GPU_FAMILY_NONE = 0,
  KMTL_GPU_FAMILY_APPLE1 = 1,
  KMTL_GPU_FAMILY_APPLE2 = 2,
  KMTL_GPU_FAMILY_APPLE3 = 3,
  KMTL_GPU_FAMILY_APPLE4 = 4,
  KMTL_GPU_FAMILY_APPLE5 = 5,
  KMTL_GPU_FAMILY_APPLE6 = 6,
  KMTL_GPU_FAMILY_APPLE7 = 7,
  KMTL_GPU_FAMILY_APPLE8 = 8,
  KMTL_GPU_FAMILY_APPLE9 = 9,
  KMTL_GPU_FAMILY_APPLE10 = 10,
  KMTL_GPU_FAMILY_COMMON1 = 11,
  KMTL_GPU_FAMILY_COMMON2 = 12,
  KMTL_GPU_FAMILY_COMMON3 = 13,
  KMTL_GPU_FAMILY_MAC2 = 14,
};

typedef struct {
  uint32_t mode;       /* enum kmtl_gpu_mode */
  uint32_t min_metal;  /* 0 (unset), 2, 3, or 4 */
  uint32_t max_metal;  /* 0 (unset), 2, 3, or 4 */
  uint32_t min_family; /* enum kmtl_gpu_family */
  uint32_t max_family; /* enum kmtl_gpu_family */
} kmtl_gpu_profile_t;

bool kmtl_is_graphics_opcode(uint32_t opcode);
bool kmtl_is_graphics_cmd_op(uint16_t op);

bool kmtl_profile_parse_mode(const char *s, uint32_t *out_mode);
bool kmtl_profile_parse_metal(const char *s, uint32_t *out_metal);
bool kmtl_profile_parse_family(const char *s, uint32_t *out_family);
const char *kmtl_profile_mode_name(uint32_t mode);
const char *kmtl_profile_metal_name(uint32_t metal);
const char *kmtl_profile_family_name(uint32_t family);
uint64_t kmtl_profile_family_bit(uint32_t family);

bool kmtl_profile_validate_config(const kmtl_gpu_profile_t *prof, char *err_buf, size_t err_cap);
bool kmtl_profile_validate(const kmtl_gpu_profile_t *prof,
                           uint64_t hw_features,
                           uint64_t hw_family_mask,
                           char *err_buf,
                           size_t err_cap);
void kmtl_profile_apply(const kmtl_gpu_profile_t *prof,
                        uint64_t hw_features,
                        uint64_t hw_family_mask,
                        uint64_t *out_features,
                        uint64_t *out_family_mask);
const char *kmtl_profile_format_mode(uint64_t effective_features);
const char *kmtl_profile_format_api(uint64_t effective_family_mask);
const char *kmtl_profile_format_family(uint64_t effective_family_mask);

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
  uint64_t effective_features;
  uint64_t effective_family_mask;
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

/* Configure optional slot cap (0 = unlimited) and token-bucket rate limiter (rate <= 0 = unlimited). */
void kmtl_hotplug_set_max_slots(kmtl_hotplug_mgr_t *mgr, uint32_t max_slots);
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
