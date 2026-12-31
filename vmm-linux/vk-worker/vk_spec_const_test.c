/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "vk_spec_const.h"
#include "vk_gfx_util.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void push_w(uint32_t *buf, size_t *n, uint32_t w) {
  buf[(*n)++] = w;
}

/*
 * Build a minimal SPIR-V fragment shader reading a NonWritable StorageBuffer
 * (set=1, binding=0) uint32[] at:
 *   - word 0 -> bitfield extract -> OpSwitch (discrete selector: MUST specialize)
 *   - word 1 -> OpULessThan -> OpBranchConditional (loop/branch count: MUST specialize)
 *   - word 2 -> OpBitcast float32 (continuous float uniform: MUST NOT specialize)
 */
static size_t build_test_uber_frag_spv(uint32_t *w, bool non_writable) {
  size_t n = 0u;
  /* Header: bound = 40 */
  push_w(w, &n, 0x07230203u);
  push_w(w, &n, 0x00010300u);
  push_w(w, &n, 0u);
  push_w(w, &n, 40u);
  push_w(w, &n, 0u);

  /* OpCapability Shader */
  push_w(w, &n, (2u << 16) | 17u); push_w(w, &n, 1u);
  /* OpMemoryModel Logical GLSL450 */
  push_w(w, &n, (3u << 16) | 14u); push_w(w, &n, 0u); push_w(w, &n, 1u);
  /* OpEntryPoint Fragment %1 "main" */
  push_w(w, &n, (5u << 16) | 15u); push_w(w, &n, 4u); push_w(w, &n, 1u);
  push_w(w, &n, 0x6E69616Du); push_w(w, &n, 0u);

  /* Annotations: ArrayStride 4 on %7, Block on %8, MemberOffset 0 on %8, Set=1 Binding=0 on %10 */
  push_w(w, &n, (4u << 16) | 71u); push_w(w, &n, 7u); push_w(w, &n, 6u); push_w(w, &n, 4u);
  push_w(w, &n, (3u << 16) | 71u); push_w(w, &n, 8u); push_w(w, &n, 2u);
  push_w(w, &n, (5u << 16) | 72u); push_w(w, &n, 8u); push_w(w, &n, 0u); push_w(w, &n, 35u); push_w(w, &n, 0u);
  push_w(w, &n, (4u << 16) | 71u); push_w(w, &n, 10u); push_w(w, &n, 34u); push_w(w, &n, 1u);
  push_w(w, &n, (4u << 16) | 71u); push_w(w, &n, 10u); push_w(w, &n, 33u); push_w(w, &n, 0u);
  if (non_writable) {
    push_w(w, &n, (3u << 16) | 71u); push_w(w, &n, 10u); push_w(w, &n, 24u);
  }

  /* Types: %2=void, %3=fn(), %4=u32, %5=f32, %6=bool, %7=rt_arr<u32>, %8=struct{%7}, %9=ptr SB %8, %11=ptr SB %4 */
  push_w(w, &n, (2u << 16) | 19u); push_w(w, &n, 2u);
  push_w(w, &n, (3u << 16) | 33u); push_w(w, &n, 3u); push_w(w, &n, 2u);
  push_w(w, &n, (4u << 16) | 21u); push_w(w, &n, 4u); push_w(w, &n, 32u); push_w(w, &n, 0u);
  push_w(w, &n, (3u << 16) | 22u); push_w(w, &n, 5u); push_w(w, &n, 32u);
  push_w(w, &n, (2u << 16) | 20u); push_w(w, &n, 6u);
  push_w(w, &n, (3u << 16) | 29u); push_w(w, &n, 7u); push_w(w, &n, 4u);
  push_w(w, &n, (3u << 16) | 30u); push_w(w, &n, 8u); push_w(w, &n, 7u);
  push_w(w, &n, (4u << 16) | 32u); push_w(w, &n, 9u); push_w(w, &n, 12u); push_w(w, &n, 8u);
  push_w(w, &n, (4u << 16) | 32u); push_w(w, &n, 11u); push_w(w, &n, 12u); push_w(w, &n, 4u);

  /* Global SSBO %10 */
  push_w(w, &n, (4u << 16) | 59u); push_w(w, &n, 9u); push_w(w, &n, 10u); push_w(w, &n, 12u);

  /* Constants: %12=0, %13=1, %14=2, %15=4 */
  push_w(w, &n, (4u << 16) | 43u); push_w(w, &n, 4u); push_w(w, &n, 12u); push_w(w, &n, 0u);
  push_w(w, &n, (4u << 16) | 43u); push_w(w, &n, 4u); push_w(w, &n, 13u); push_w(w, &n, 1u);
  push_w(w, &n, (4u << 16) | 43u); push_w(w, &n, 4u); push_w(w, &n, 14u); push_w(w, &n, 2u);
  push_w(w, &n, (4u << 16) | 43u); push_w(w, &n, 4u); push_w(w, &n, 15u); push_w(w, &n, 4u);

  /* Function %1 */
  push_w(w, &n, (5u << 16) | 54u); push_w(w, &n, 2u); push_w(w, &n, 1u); push_w(w, &n, 0u); push_w(w, &n, 3u);
  push_w(w, &n, (2u << 16) | 248u); push_w(w, &n, 20u); /* entry label */

  /* Word 0 -> %21=ptr, %22=load, %23=BitFieldUExtract(%22, 0, 4) -> OpSwitch */
  push_w(w, &n, (6u << 16) | 65u); push_w(w, &n, 11u); push_w(w, &n, 21u); push_w(w, &n, 10u); push_w(w, &n, 12u); push_w(w, &n, 12u);
  push_w(w, &n, (4u << 16) | 61u); push_w(w, &n, 4u); push_w(w, &n, 22u); push_w(w, &n, 21u);
  push_w(w, &n, (6u << 16) | 203u); push_w(w, &n, 4u); push_w(w, &n, 23u); push_w(w, &n, 22u); push_w(w, &n, 12u); push_w(w, &n, 15u);

  /* Word 1 -> %24=ptr, %25=load, %26=ULessThan(%12, %25) -> OpBranchConditional */
  push_w(w, &n, (6u << 16) | 65u); push_w(w, &n, 11u); push_w(w, &n, 24u); push_w(w, &n, 10u); push_w(w, &n, 12u); push_w(w, &n, 13u);
  push_w(w, &n, (4u << 16) | 61u); push_w(w, &n, 4u); push_w(w, &n, 25u); push_w(w, &n, 24u);
  push_w(w, &n, (5u << 16) | 176u); push_w(w, &n, 6u); push_w(w, &n, 26u); push_w(w, &n, 12u); push_w(w, &n, 25u);

  /* Word 2 -> %27=ptr, %28=load, %29=Bitcast f32(%28) (float uniform: NOT control flow) */
  push_w(w, &n, (6u << 16) | 65u); push_w(w, &n, 11u); push_w(w, &n, 27u); push_w(w, &n, 10u); push_w(w, &n, 12u); push_w(w, &n, 14u);
  push_w(w, &n, (4u << 16) | 61u); push_w(w, &n, 4u); push_w(w, &n, 28u); push_w(w, &n, 27u);
  push_w(w, &n, (4u << 16) | 124u); push_w(w, &n, 5u); push_w(w, &n, 29u); push_w(w, &n, 28u);

  /* OpSwitch %23 default=%30 case 1 -> %31 */
  push_w(w, &n, (5u << 16) | 251u); push_w(w, &n, 23u); push_w(w, &n, 30u); push_w(w, &n, 1u); push_w(w, &n, 31u);
  push_w(w, &n, (2u << 16) | 248u); push_w(w, &n, 31u);
  push_w(w, &n, (4u << 16) | 250u); push_w(w, &n, 26u); push_w(w, &n, 30u); push_w(w, &n, 30u);
  push_w(w, &n, (2u << 16) | 248u); push_w(w, &n, 30u);
  push_w(w, &n, (1u << 16) | 253u);
  push_w(w, &n, (1u << 16) | 56u);
  return n;
}

static void test_selector_detection_and_rewrite(void) {
  uint32_t spv[256];
  size_t nw = build_test_uber_frag_spv(spv, true);

  /* Below complexity threshold with force_analyze=false -> skipped cleanly. */
  kido_vk_header_spec_plan_t plan;
  uint32_t *out_w = NULL;
  size_t out_b = 0u;
  assert(!kido_vk_spv_specialize_header_selectors(spv, nw * 4u, 1u, false, &plan, &out_w, &out_b));
  assert(out_w == NULL);

  /* With force_analyze=true -> specializes words 0 and 1, ignores float word 2! */
  assert(kido_vk_spv_specialize_header_selectors(spv, nw * 4u, 1u, true, &plan, &out_w, &out_b));
  assert(out_w != NULL && out_b > nw * 4u);
  assert(plan.num_entries == 2u);
  assert(plan.entries[0].binding == 0u && plan.entries[0].word_idx == 0u && plan.entries[0].spec_id == 2000u);
  assert(plan.entries[1].binding == 0u && plan.entries[1].word_idx == 1u && plan.entries[1].spec_id == 2001u);
  assert(plan.binding_mask == (1u << 0));
  assert(plan.min_bytes_by_binding[0] == 8u);

  /* Rewritten SPIR-V must pass kido_spirv_reflect cleanly. */
  kido_spv_info_t info;
  assert(kido_spirv_reflect(out_w, out_b, &info));
  assert(info.mtl_fn_type == KMTL_FN_TYPE_FRAGMENT);
  assert(info.buf_mask[1] == (1u << 0));

  /* Verify 2 OpSpecConstants emitted, 2 OpCopyObjects replaced word 0/1 loads, word 2 OpLoad untouched. */
  size_t on = out_b / 4u;
  uint32_t n_spec_dec = 0u, n_spec_const = 0u, n_copy = 0u, n_load = 0u;
  for (size_t i = 5u; i < on; ) {
    uint32_t wc = out_w[i] >> 16;
    uint32_t op = out_w[i] & 0xFFFFu;
    assert(wc > 0u && wc <= on - i);
    if (op == 71u && wc == 4u && out_w[i + 2u] == 1u) n_spec_dec++;
    else if (op == 50u) n_spec_const++;
    else if (op == 83u) n_copy++;
    else if (op == 61u) n_load++;
    i += wc;
  }
  assert(n_spec_dec == 2u);
  assert(n_spec_const == 2u);
  assert(n_copy == 2u);
  assert(n_load == 1u);
  free(out_w);

  /* Writable SSBO (no NonWritable decoration) MUST NOT be specialized! */
  nw = build_test_uber_frag_spv(spv, false);
  assert(!kido_vk_spv_specialize_header_selectors(spv, nw * 4u, 1u, true, &plan, &out_w, &out_b));
  assert(out_w == NULL);
}

/*
 * Verify taint propagates through OpCompositeConstruct -> local Function array
 * OpVariable -> OpStore -> OpAccessChain -> OpLoad -> OpFunctionCall -> OpSwitch
 * inside a helper function (matching multi-stage opcode dispatch arrays).
 */
static void test_local_array_helper_call_switch(void) {
  uint32_t w[256];
  size_t n = 0u;
  /* Header: bound = 50 */
  push_w(w, &n, 0x07230203u);
  push_w(w, &n, 0x00010300u);
  push_w(w, &n, 0u);
  push_w(w, &n, 50u);
  push_w(w, &n, 0u);

  /* OpCapability Shader; OpMemoryModel Logical GLSL450; OpEntryPoint Fragment %1 "main" */
  push_w(w, &n, (2u << 16) | 17u); push_w(w, &n, 1u);
  push_w(w, &n, (3u << 16) | 14u); push_w(w, &n, 0u); push_w(w, &n, 1u);
  push_w(w, &n, (5u << 16) | 15u); push_w(w, &n, 4u); push_w(w, &n, 1u);
  push_w(w, &n, 0x6E69616Du); push_w(w, &n, 0u);

  /* Annotations on SSBO %10 (NonWritable, set=1, binding=0) */
  push_w(w, &n, (4u << 16) | 71u); push_w(w, &n, 7u); push_w(w, &n, 6u); push_w(w, &n, 4u);
  push_w(w, &n, (3u << 16) | 71u); push_w(w, &n, 8u); push_w(w, &n, 2u);
  push_w(w, &n, (5u << 16) | 72u); push_w(w, &n, 8u); push_w(w, &n, 0u); push_w(w, &n, 35u); push_w(w, &n, 0u);
  push_w(w, &n, (4u << 16) | 71u); push_w(w, &n, 10u); push_w(w, &n, 34u); push_w(w, &n, 1u);
  push_w(w, &n, (4u << 16) | 71u); push_w(w, &n, 10u); push_w(w, &n, 33u); push_w(w, &n, 0u);
  push_w(w, &n, (3u << 16) | 71u); push_w(w, &n, 10u); push_w(w, &n, 24u);

  /* Types: %2=void, %3=fn(), %4=u32, %7=rt_arr<u32>, %8=struct{%7}, %9=ptr SB %8, %11=ptr SB %4 */
  push_w(w, &n, (2u << 16) | 19u); push_w(w, &n, 2u);
  push_w(w, &n, (3u << 16) | 33u); push_w(w, &n, 3u); push_w(w, &n, 2u);
  push_w(w, &n, (4u << 16) | 21u); push_w(w, &n, 4u); push_w(w, &n, 32u); push_w(w, &n, 0u);
  push_w(w, &n, (3u << 16) | 29u); push_w(w, &n, 7u); push_w(w, &n, 4u);
  push_w(w, &n, (3u << 16) | 30u); push_w(w, &n, 8u); push_w(w, &n, 7u);
  push_w(w, &n, (4u << 16) | 32u); push_w(w, &n, 9u); push_w(w, &n, 12u); push_w(w, &n, 8u);
  push_w(w, &n, (4u << 16) | 32u); push_w(w, &n, 11u); push_w(w, &n, 12u); push_w(w, &n, 4u);
  /* Constants: %12=0, %13=1, %14=2 */
  push_w(w, &n, (4u << 16) | 43u); push_w(w, &n, 4u); push_w(w, &n, 12u); push_w(w, &n, 0u);
  push_w(w, &n, (4u << 16) | 43u); push_w(w, &n, 4u); push_w(w, &n, 13u); push_w(w, &n, 1u);
  push_w(w, &n, (4u << 16) | 43u); push_w(w, &n, 4u); push_w(w, &n, 14u); push_w(w, &n, 2u);
  /* %15=arr<u32, 2>, %16=ptr Func %15, %17=ptr Func %4, %18=fn(u32)->void */
  push_w(w, &n, (4u << 16) | 28u); push_w(w, &n, 15u); push_w(w, &n, 4u); push_w(w, &n, 14u);
  push_w(w, &n, (4u << 16) | 32u); push_w(w, &n, 16u); push_w(w, &n, 7u); push_w(w, &n, 15u);
  push_w(w, &n, (4u << 16) | 32u); push_w(w, &n, 17u); push_w(w, &n, 7u); push_w(w, &n, 4u);
  push_w(w, &n, (4u << 16) | 33u); push_w(w, &n, 18u); push_w(w, &n, 2u); push_w(w, &n, 4u);
  /* Global SSBO %10 */
  push_w(w, &n, (4u << 16) | 59u); push_w(w, &n, 9u); push_w(w, &n, 10u); push_w(w, &n, 12u);

  /* Helper function %20(u32 %21) -> OpSwitch %21 */
  push_w(w, &n, (5u << 16) | 54u); push_w(w, &n, 2u); push_w(w, &n, 20u); push_w(w, &n, 0u); push_w(w, &n, 18u);
  push_w(w, &n, (3u << 16) | 55u); push_w(w, &n, 4u); push_w(w, &n, 21u);
  push_w(w, &n, (2u << 16) | 248u); push_w(w, &n, 22u);
  push_w(w, &n, (5u << 16) | 251u); push_w(w, &n, 21u); push_w(w, &n, 23u); push_w(w, &n, 1u); push_w(w, &n, 23u);
  push_w(w, &n, (2u << 16) | 248u); push_w(w, &n, 23u);
  push_w(w, &n, (1u << 16) | 253u);
  push_w(w, &n, (1u << 16) | 56u);

  /* Main %1: load word 1 -> OpCompositeConstruct %15 -> OpStore %30 -> OpAccessChain -> OpLoad -> Call %20 */
  push_w(w, &n, (5u << 16) | 54u); push_w(w, &n, 2u); push_w(w, &n, 1u); push_w(w, &n, 0u); push_w(w, &n, 3u);
  push_w(w, &n, (2u << 16) | 248u); push_w(w, &n, 29u);
  push_w(w, &n, (4u << 16) | 59u); push_w(w, &n, 16u); push_w(w, &n, 30u); push_w(w, &n, 7u);
  push_w(w, &n, (6u << 16) | 65u); push_w(w, &n, 11u); push_w(w, &n, 31u); push_w(w, &n, 10u); push_w(w, &n, 12u); push_w(w, &n, 13u);
  push_w(w, &n, (4u << 16) | 61u); push_w(w, &n, 4u); push_w(w, &n, 32u); push_w(w, &n, 31u);
  push_w(w, &n, (5u << 16) | 80u); push_w(w, &n, 15u); push_w(w, &n, 33u); push_w(w, &n, 32u); push_w(w, &n, 12u);
  push_w(w, &n, (3u << 16) | 62u); push_w(w, &n, 30u); push_w(w, &n, 33u);
  push_w(w, &n, (5u << 16) | 65u); push_w(w, &n, 17u); push_w(w, &n, 34u); push_w(w, &n, 30u); push_w(w, &n, 12u);
  push_w(w, &n, (4u << 16) | 61u); push_w(w, &n, 4u); push_w(w, &n, 35u); push_w(w, &n, 34u);
  push_w(w, &n, (5u << 16) | 57u); push_w(w, &n, 2u); push_w(w, &n, 36u); push_w(w, &n, 20u); push_w(w, &n, 35u);
  push_w(w, &n, (1u << 16) | 253u);
  push_w(w, &n, (1u << 16) | 56u);

  kido_vk_header_spec_plan_t plan;
  uint32_t *out_w = NULL;
  size_t out_b = 0u;
  assert(kido_vk_spv_specialize_header_selectors(w, n * 4u, 1u, true, &plan, &out_w, &out_b));
  assert(out_w != NULL);
  assert(plan.num_entries == 1u);
  assert(plan.entries[0].binding == 0u && plan.entries[0].word_idx == 1u);
  free(out_w);
}

int main(void) {
  test_selector_detection_and_rewrite();
  test_local_array_helper_call_switch();
  printf("vk_spec_const_test: PASS\n");
  return 0;
}
