/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Generic SPIR-V control-flow header specialization pass.
 * Detects large shaders whose discrete control-flow selectors (OpSwitch and
 * integer OpBranchConditional) trace to constant 32-bit integer offsets of
 * NonWritable buffer bindings and rewrites those loads to OpSpecConstant so
 * drivers can dead-code-eliminate inactive branches at pipeline compile time.
 */
#ifndef KIDO_VK_SPEC_CONST_H
#define KIDO_VK_SPEC_CONST_H

#include "kmtl_proto.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIDO_VK_SPEC_MAX_WORDS 32u
#define KIDO_VK_SPEC_MAX_HEADER_BYTES 256u
#define KIDO_VK_SPEC_MIN_BLOCKS 200u
#define KIDO_VK_SPEC_MIN_SWITCHES 10u

typedef struct {
  uint8_t binding;
  uint16_t word_idx;
  uint32_t spec_id;
} kido_vk_header_spec_entry_t;

typedef struct {
  uint32_t num_entries;
  kido_vk_header_spec_entry_t entries[KIDO_VK_SPEC_MAX_WORDS];
  uint32_t binding_mask;
  uint32_t min_bytes_by_binding[KMTL_MAX_BUFFER_SLOTS];
} kido_vk_header_spec_plan_t;

/*
 * Analyze a SPIR-V module for target_set and, if it exceeds the uber-shader
 * complexity threshold (blocks >= KIDO_VK_SPEC_MIN_BLOCKS or switches >=
 * KIDO_VK_SPEC_MIN_SWITCHES) and has discrete integer control-flow selectors
 * loaded from constant offsets of NonWritable buffer bindings, rewrite those
 * loads to OpSpecConstant.
 *
 * If force_analyze is true, skips the complexity threshold (useful for unit tests).
 * Returns true if specialization was applied (*out_words owned by caller, free()).
 * Returns false if not eligible or no safe selectors were found.
 */
bool kido_vk_spv_specialize_header_selectors(const uint32_t *in_words,
                                             size_t in_bytes,
                                             uint32_t target_set,
                                             bool force_analyze,
                                             kido_vk_header_spec_plan_t *out_plan,
                                             uint32_t **out_words,
                                             size_t *out_bytes);

#endif /* KIDO_VK_SPEC_CONST_H */
