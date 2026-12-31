/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "vk_spv_link.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t spv_op(uint32_t wc, uint32_t op) {
  return (wc << 16) | op;
}

static void test_draw_params_cap_injection(void) {
  /* Minimal SPIR-V using BuiltIn BaseInstance (4425) without OpCapability DrawParameters (4427). */
  const uint32_t mod_missing[] = {
      0x07230203u, 0x00010500u, 0u, 8u, 0u,
      spv_op(2u, 17u), 1u,                    /* OpCapability Shader */
      spv_op(3u, 14u), 0u, 1u,                /* OpMemoryModel Logical GLSL450 */
      spv_op(4u, 71u), 3u, 11u, 4425u,        /* OpDecorate %3 BuiltIn BaseInstance */
  };
  uint32_t *patched = NULL;
  size_t patched_bytes = 0u;
  assert(kido_vk_spv_ensure_draw_params_cap(mod_missing, sizeof(mod_missing),
                                            &patched, &patched_bytes));
  assert(patched != NULL);
  assert(patched_bytes == sizeof(mod_missing) + 8u);
  assert(patched[0] == 0x07230203u);
  assert(patched[5] == spv_op(2u, 17u));
  assert(patched[6] == 4427u);
  assert(patched[7] == spv_op(2u, 17u));
  assert(patched[8] == 1u);

  /* Idempotent: already has DrawParameters -> returns false and does not re-inject. */
  uint32_t *patched2 = NULL;
  size_t patched2_bytes = 0u;
  assert(!kido_vk_spv_ensure_draw_params_cap(patched, patched_bytes, &patched2, &patched2_bytes));
  assert(patched2 == NULL && patched2_bytes == 0u);
  free(patched);

  /* Shader without BaseVertex/BaseInstance/DrawIndex -> returns false. */
  const uint32_t mod_plain[] = {
      0x07230203u, 0x00010500u, 0u, 8u, 0u,
      spv_op(2u, 17u), 1u,
      spv_op(4u, 71u), 3u, 11u, 0u,           /* OpDecorate %3 BuiltIn Position */
  };
  assert(!kido_vk_spv_uses_draw_params(mod_plain, sizeof(mod_plain)));
  assert(kido_vk_spv_uses_draw_params(mod_missing, sizeof(mod_missing)));
  assert(!kido_vk_spv_ensure_draw_params_cap(mod_plain, sizeof(mod_plain), &patched2, &patched2_bytes));
  assert(patched2 == NULL);

  /* Malformed SPIR-V (zero word count and truncated instruction) rejected cleanly. */
  const uint32_t mod_zero_wc[] = {
      0x07230203u, 0x00010500u, 0u, 8u, 0u,
      spv_op(0u, 17u), 1u,
  };
  const uint32_t mod_oob_wc[] = {
      0x07230203u, 0x00010500u, 0u, 8u, 0u,
      spv_op(9u, 71u), 3u, 11u, 4425u,
  };
  assert(!kido_vk_spv_uses_draw_params(mod_zero_wc, sizeof(mod_zero_wc)));
  assert(!kido_vk_spv_uses_draw_params(mod_oob_wc, sizeof(mod_oob_wc)));
  assert(!kido_vk_spv_ensure_draw_params_cap(mod_zero_wc, sizeof(mod_zero_wc), &patched2, &patched2_bytes));
  assert(!kido_vk_spv_ensure_draw_params_cap(mod_oob_wc, sizeof(mod_oob_wc), &patched2, &patched2_bytes));
  assert(!kido_vk_spv_has_input_locations(mod_zero_wc, sizeof(mod_zero_wc)));
  assert(!kido_vk_spv_has_input_locations(mod_oob_wc, sizeof(mod_oob_wc)));
}

static void test_explicit_locations_and_unresolved_rejects(void) {
  /* Explicit [[user(locnN)]] takes priority over swapped field names. */
  kido_vk_varying_list_t vs_exp = {0}, fs_exp = {0};
  vs_exp.count = 2u;
  vs_exp.has_explicit_locations = true;
  vs_exp.items[0] = (kido_vk_varying_t){.location = 0u, .name = "m_9", .type_str = "vec4<f32>"};
  vs_exp.items[1] = (kido_vk_varying_t){.location = 1u, .name = "m_26", .type_str = "vec4<f32>"};
  fs_exp.count = 2u;
  fs_exp.has_explicit_locations = true;
  fs_exp.items[0] = (kido_vk_varying_t){.location = 0u, .name = "m_26", .type_str = "vec4<f32>"};
  fs_exp.items[1] = (kido_vk_varying_t){.location = 1u, .name = "m_9", .type_str = "vec4<f32>"};
  uint32_t loc_map[32];
  bool changed = true;
  assert(kido_vk_compute_varying_remap(&vs_exp, &fs_exp, loc_map, 32u, &changed));
  assert(!changed && loc_map[0] == 0u && loc_map[1] == 1u);

  /* Unmatched FS input colliding with mapped target must fail rather than invent loc 0. */
  kido_vk_varying_list_t vs_gap = {0}, fs_bad = {0};
  vs_gap.count = 2u;
  vs_gap.has_explicit_locations = true;
  vs_gap.items[0] = (kido_vk_varying_t){.location = 1u, .name = "a", .type_str = "vec4<f32>"};
  vs_gap.items[1] = (kido_vk_varying_t){.location = 3u, .name = "b", .type_str = "vec4<f32>"};
  fs_bad.count = 2u;
  fs_bad.items[0] = (kido_vk_varying_t){.location = 0u, .name = "a", .type_str = "vec4<f32>"};
  fs_bad.items[1] = (kido_vk_varying_t){.location = 1u, .name = "unmatched", .type_str = "vec4<f32>"};
  assert(!kido_vk_compute_varying_remap(&vs_gap, &fs_bad, loc_map, 32u, &changed));

  /* Incompatible type on name match is rejected. */
  kido_vk_varying_list_t vs_ty = {0}, fs_ty = {0};
  vs_ty.count = 1u;
  vs_ty.items[0] = (kido_vk_varying_t){.location = 0u, .name = "uv", .type_str = "vec2<f32>"};
  fs_ty.count = 1u;
  fs_ty.items[0] = (kido_vk_varying_t){.location = 0u, .name = "uv", .type_str = "vec4<f32>"};
  assert(!kido_vk_compute_varying_remap(&vs_ty, &fs_ty, loc_map, 32u, &changed));

  /* Component narrowing (vec4<f32> -> vec2<f32>) is accepted per Vulkan spec. */
  vs_ty.items[0] = (kido_vk_varying_t){.location = 1u, .name = "uv", .type_str = "vec4<f32>"};
  fs_ty.items[0] = (kido_vk_varying_t){.location = 0u, .name = "uv", .type_str = "vec2<f32>"};
  changed = false;
  assert(kido_vk_compute_varying_remap(&vs_ty, &fs_ty, loc_map, 32u, &changed));
  assert(changed && loc_map[0] == 1u);
}

static void test_spv_struct_member_and_shared_struct_remap(void) {
  /* Struct %4 is Input-only (member 0 loc 0 -> 2); struct %5 is shared by Input and Output
     (member 0 loc 1 MUST remain 1 so Output is not corrupted). */
  const uint32_t mod[] = {
      0x07230203u, 0x00010500u, 0u, 32u, 0u,
      spv_op(2u, 17u), 1u,                  /* OpCapability Shader */
      spv_op(5u, 72u), 4u, 0u, 30u, 0u,     /* OpMemberDecorate %4 0 Location 0 -> 2 */
      spv_op(5u, 72u), 5u, 0u, 30u, 1u,     /* OpMemberDecorate %5 0 Location 1 -> STAY 1 */
      spv_op(3u, 22u), 1u, 32u,             /* %1 = OpTypeFloat 32 */
      spv_op(3u, 30u), 4u, 1u,              /* %4 = OpTypeStruct %1 (Input only) */
      spv_op(3u, 30u), 5u, 1u,              /* %5 = OpTypeStruct %1 (Input + Output) */
      spv_op(4u, 32u), 6u, 1u, 4u,          /* %6 = OpTypePointer Input %4 */
      spv_op(4u, 32u), 7u, 1u, 5u,          /* %7 = OpTypePointer Input %5 */
      spv_op(4u, 32u), 8u, 3u, 5u,          /* %8 = OpTypePointer Output %5 */
      spv_op(4u, 59u), 6u, 10u, 1u,         /* %10 = OpVariable %6 Input */
      spv_op(4u, 59u), 7u, 11u, 1u,         /* %11 = OpVariable %7 Input */
      spv_op(4u, 59u), 8u, 12u, 3u,         /* %12 = OpVariable %8 Output */
  };
  assert(kido_vk_spv_has_input_locations(mod, sizeof(mod)));
  uint32_t loc_map[4] = {2u, 3u, 2u, 3u};
  uint32_t *remapped = NULL;
  size_t remapped_bytes = 0u;
  assert(kido_vk_spv_remap_frag_input_locations(mod, sizeof(mod), loc_map, 4u,
                                                &remapped, &remapped_bytes));
  assert(remapped != NULL && remapped_bytes == sizeof(mod));
  assert(remapped[11] == 2u); /* Input-only struct %4 member 0 remapped 0 -> 2 */
  assert(remapped[16] == 1u); /* Shared Input/Output struct %5 member 0 preserved at 1 */
  free(remapped);
}

static void test_wgsl_parse_and_varying_remap(void) {
  const char *vs_wgsl =
      "struct main0_Output {\n"
      "    @location(0) _uv_position: vec4<f32>,\n"
      "    @location(1) _uv_texCoord: vec2<f32>,\n"
      "    @location(2) @interpolate(perspective, center) _uv_normal: vec3<f32>,\n"
      "    @location(3) _uv_surfaceToLight: vec3<f32>,\n"
      "    @location(4) @interpolate(flat) _uv_surfaceToView: vec3<f32>,\n"
      "    @builtin(position) position: vec4<f32>,\n"
      "}\n"
      "@vertex\n"
      "fn main0(@location(0) a_pos: vec4<f32>, @location(1) a_norm: vec3<f32>) -> main0_Output {\n"
      "    var out: main0_Output;\n"
      "    return out;\n"
      "}\n";

  const char *fs_wgsl =
      "@fragment\n"
      "fn main0(\n"
      "    @builtin(position) frag_coord: vec4<f32>,\n"
      "    @location(0) in__uv_texCoord: vec2<f32>,\n"
      "    @location(1) in__uv_normal: vec3<f32>,\n"
      "    @location(2) in__uv_surfaceToLight: vec3<f32>,\n"
      "    @location(3) @interpolate(flat) in__uv_surfaceToView: vec3<f32>\n"
      ") -> @location(0) vec4<f32> {\n"
      "    return vec4<f32>(1.0);\n"
      "}\n";

  kido_vk_varying_list_t vs_out, fs_in;
  assert(kido_vk_wgsl_parse_varyings(vs_wgsl, strlen(vs_wgsl), true, &vs_out));
  assert(vs_out.count == 5u);
  assert(vs_out.items[0].location == 0u && strcmp(vs_out.items[0].name, "_uv_position") == 0);
  assert(vs_out.items[1].location == 1u && strcmp(vs_out.items[1].name, "_uv_texCoord") == 0);
  assert(vs_out.items[2].location == 2u && strcmp(vs_out.items[2].name, "_uv_normal") == 0);
  assert(vs_out.items[3].location == 3u && strcmp(vs_out.items[3].name, "_uv_surfaceToLight") == 0);
  assert(vs_out.items[4].location == 4u && strcmp(vs_out.items[4].name, "_uv_surfaceToView") == 0);

  assert(kido_vk_wgsl_parse_varyings(fs_wgsl, strlen(fs_wgsl), false, &fs_in));
  assert(fs_in.count == 4u);
  assert(fs_in.items[0].location == 0u && strcmp(fs_in.items[0].name, "_uv_texCoord") == 0);
  assert(fs_in.items[1].location == 1u && strcmp(fs_in.items[1].name, "_uv_normal") == 0);
  assert(fs_in.items[2].location == 2u && strcmp(fs_in.items[2].name, "_uv_surfaceToLight") == 0);
  assert(fs_in.items[3].location == 3u && strcmp(fs_in.items[3].name, "_uv_surfaceToView") == 0);

  uint32_t loc_map[32];
  bool changed = false;
  assert(kido_vk_compute_varying_remap(&vs_out, &fs_in, loc_map, 32u, &changed));
  assert(changed);
  assert(loc_map[0] == 1u);
  assert(loc_map[1] == 2u);
  assert(loc_map[2] == 3u);
  assert(loc_map[3] == 4u);

  /* Identical locations -> changed == false. */
  kido_vk_varying_list_t aligned_fs = vs_out;
  bool changed2 = true;
  assert(kido_vk_compute_varying_remap(&vs_out, &aligned_fs, loc_map, 32u, &changed2));
  assert(!changed2);
}

static void test_spv_frag_input_location_remap(void) {
  /* Fragment SPIR-V with 4 Input variables (locs 0..3) and 1 Output variable (loc 0). */
  const uint32_t frag_mod[] = {
      0x07230203u, 0x00010500u, 0u, 32u, 0u,
      spv_op(2u, 17u), 1u,                  /* OpCapability Shader */
      spv_op(4u, 71u), 10u, 30u, 0u,        /* Input %10 Location 0 -> 1 */
      spv_op(4u, 71u), 11u, 30u, 1u,        /* Input %11 Location 1 -> 2 */
      spv_op(4u, 71u), 12u, 30u, 2u,        /* Input %12 Location 2 -> 3 */
      spv_op(4u, 71u), 13u, 30u, 3u,        /* Input %13 Location 3 -> 4 */
      spv_op(4u, 71u), 20u, 30u, 0u,        /* Output %20 Location 0 -> MUST STAY 0 */
      spv_op(3u, 22u), 1u, 32u,             /* %1 = OpTypeFloat 32 */
      spv_op(4u, 32u), 2u, 1u, 1u,          /* %2 = OpTypePointer Input %1 */
      spv_op(4u, 32u), 3u, 3u, 1u,          /* %3 = OpTypePointer Output %1 */
      spv_op(4u, 59u), 2u, 10u, 1u,         /* %10 = OpVariable %2 Input */
      spv_op(4u, 59u), 2u, 11u, 1u,         /* %11 = OpVariable %2 Input */
      spv_op(4u, 59u), 2u, 12u, 1u,         /* %12 = OpVariable %2 Input */
      spv_op(4u, 59u), 2u, 13u, 1u,         /* %13 = OpVariable %2 Input */
      spv_op(4u, 59u), 3u, 20u, 3u,         /* %20 = OpVariable %3 Output */
  };

  assert(kido_vk_spv_has_input_locations(frag_mod, sizeof(frag_mod)));

  uint32_t loc_map[8] = {1u, 2u, 3u, 4u, 4u, 5u, 6u, 7u};
  uint32_t *remapped = NULL;
  size_t remapped_bytes = 0u;
  assert(kido_vk_spv_remap_frag_input_locations(frag_mod, sizeof(frag_mod),
                                                loc_map, 8u,
                                                &remapped, &remapped_bytes));
  assert(remapped != NULL && remapped_bytes == sizeof(frag_mod));
  /* Verify Input locations shifted 0..3 -> 1..4 while Output %20 stays 0. */
  assert(remapped[10] == 1u);
  assert(remapped[14] == 2u);
  assert(remapped[18] == 3u);
  assert(remapped[22] == 4u);
  assert(remapped[26] == 0u);
  /* Verify original input buffer was never mutated. */
  assert(frag_mod[10] == 0u);
  free(remapped);
}

int main(void) {
  test_draw_params_cap_injection();
  test_wgsl_parse_and_varying_remap();
  test_explicit_locations_and_unresolved_rejects();
  test_spv_frag_input_location_remap();
  test_spv_struct_member_and_shared_struct_remap();
  printf("vk_spv_link_test: ALL PASSED\n");
  return 0;
}
