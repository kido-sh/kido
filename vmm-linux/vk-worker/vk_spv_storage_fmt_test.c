/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "vk_spv_storage_fmt.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void push_w(uint32_t *buf, size_t *n, uint32_t w) {
  buf[(*n)++] = w;
}

static void test_format_mapping(void) {
  uint32_t spv_fmt = 0u;
  bool ext = false, swap_rb = false;

  assert(kido_vk_format_to_spv_image_format(VK_FORMAT_R8G8B8A8_UNORM, &spv_fmt, &ext, &swap_rb));
  assert(spv_fmt == 4u && !ext && !swap_rb);

  assert(kido_vk_format_to_spv_image_format(VK_FORMAT_B8G8R8A8_UNORM, &spv_fmt, &ext, &swap_rb));
  assert(spv_fmt == 4u && !ext && swap_rb);

  assert(kido_vk_format_to_spv_image_format(VK_FORMAT_R16G16B16A16_SFLOAT, &spv_fmt, &ext, &swap_rb));
  assert(spv_fmt == 2u && !ext && !swap_rb);

  assert(kido_vk_format_to_spv_image_format(VK_FORMAT_R8_UNORM, &spv_fmt, &ext, &swap_rb));
  assert(spv_fmt == 15u && ext && !swap_rb);

  assert(!kido_vk_format_to_spv_image_format(VK_FORMAT_D24_UNORM_S8_UINT, &spv_fmt, &ext, &swap_rb));
}

/* Build a minimal SPIR-V compute module with TWO storage image variables sharing one OpTypeImage(Unknown). */
static size_t build_shared_storage_image_spv(uint32_t *w) {
  size_t n = 0u;
  /* Header: magic, ver 1.3, gen, bound=20, schema */
  push_w(w, &n, 0x07230203u);
  push_w(w, &n, 0x00010300u);
  push_w(w, &n, 0u);
  push_w(w, &n, 20u);
  push_w(w, &n, 0u);

  /* OpCapability Shader (1), StorageImageWriteWithoutFormat (56), StorageImageReadWithoutFormat (55) */
  push_w(w, &n, (2u << 16) | 17u); push_w(w, &n, 1u);
  push_w(w, &n, (2u << 16) | 17u); push_w(w, &n, 56u);
  push_w(w, &n, (2u << 16) | 17u); push_w(w, &n, 55u);
  /* OpMemoryModel Logical GLSL450 */
  push_w(w, &n, (3u << 16) | 14u); push_w(w, &n, 0u); push_w(w, &n, 1u);
  /* OpEntryPoint GLCompute %1 "main" */
  push_w(w, &n, (5u << 16) | 15u); push_w(w, &n, 5u); push_w(w, &n, 1u);
  push_w(w, &n, 0x6E69616Du); push_w(w, &n, 0u);

  /* Decorate %10 (slot 0 -> binding 32) and %11 (slot 1 -> binding 33) */
  push_w(w, &n, (4u << 16) | 71u); push_w(w, &n, 10u); push_w(w, &n, 34u); push_w(w, &n, 0u);
  push_w(w, &n, (4u << 16) | 71u); push_w(w, &n, 10u); push_w(w, &n, 33u); push_w(w, &n, 32u);
  push_w(w, &n, (4u << 16) | 71u); push_w(w, &n, 11u); push_w(w, &n, 34u); push_w(w, &n, 0u);
  push_w(w, &n, (4u << 16) | 71u); push_w(w, &n, 11u); push_w(w, &n, 33u); push_w(w, &n, 33u);

  /* Types: %2=void, %3=fn(), %4=f32, %5=v4f32, %6=u32, %7=v2u32 */
  push_w(w, &n, (2u << 16) | 19u); push_w(w, &n, 2u);
  push_w(w, &n, (3u << 16) | 33u); push_w(w, &n, 3u); push_w(w, &n, 2u);
  push_w(w, &n, (3u << 16) | 22u); push_w(w, &n, 4u); push_w(w, &n, 32u);
  push_w(w, &n, (4u << 16) | 23u); push_w(w, &n, 5u); push_w(w, &n, 4u); push_w(w, &n, 4u);
  push_w(w, &n, (4u << 16) | 21u); push_w(w, &n, 6u); push_w(w, &n, 32u); push_w(w, &n, 0u);
  push_w(w, &n, (4u << 16) | 23u); push_w(w, &n, 7u); push_w(w, &n, 6u); push_w(w, &n, 2u);

  /* Shared %8 = OpTypeImage %4 2D(1) 0 0 0 2 Unknown(0) */
  push_w(w, &n, (9u << 16) | 25u); push_w(w, &n, 8u); push_w(w, &n, 4u);
  push_w(w, &n, 1u); push_w(w, &n, 0u); push_w(w, &n, 0u); push_w(w, &n, 0u);
  push_w(w, &n, 2u); push_w(w, &n, 0u);
  /* Shared %9 = OpTypePointer UniformConstant(0) %8 */
  push_w(w, &n, (4u << 16) | 32u); push_w(w, &n, 9u); push_w(w, &n, 0u); push_w(w, &n, 8u);

  /* Two variables sharing %9: %10 (slot 0) and %11 (slot 1) */
  push_w(w, &n, (4u << 16) | 59u); push_w(w, &n, 9u); push_w(w, &n, 10u); push_w(w, &n, 0u);
  push_w(w, &n, (4u << 16) | 59u); push_w(w, &n, 9u); push_w(w, &n, 11u); push_w(w, &n, 0u);

  /* %12 = OpConstantNull %7 (coord), %13 = OpConstantNull %5 (texel) */
  push_w(w, &n, (3u << 16) | 46u); push_w(w, &n, 7u); push_w(w, &n, 12u);
  push_w(w, &n, (3u << 16) | 46u); push_w(w, &n, 5u); push_w(w, &n, 13u);

  /* Function %1: load %10 -> %14, read %14 -> %15, load %11 -> %16, write %16 %12 %15 */
  push_w(w, &n, (5u << 16) | 54u); push_w(w, &n, 2u); push_w(w, &n, 1u); push_w(w, &n, 0u); push_w(w, &n, 3u);
  push_w(w, &n, (2u << 16) | 248u); push_w(w, &n, 17u);
  push_w(w, &n, (4u << 16) | 61u); push_w(w, &n, 8u); push_w(w, &n, 14u); push_w(w, &n, 10u);
  push_w(w, &n, (5u << 16) | 98u); push_w(w, &n, 5u); push_w(w, &n, 15u); push_w(w, &n, 14u); push_w(w, &n, 12u);
  push_w(w, &n, (4u << 16) | 61u); push_w(w, &n, 8u); push_w(w, &n, 16u); push_w(w, &n, 11u);
  push_w(w, &n, (4u << 16) | 99u); push_w(w, &n, 16u); push_w(w, &n, 12u); push_w(w, &n, 15u);
  push_w(w, &n, (1u << 16) | 253u);
  push_w(w, &n, (1u << 16) | 56u);
  return n;
}

static void test_clone_and_bgra_swizzle(void) {
  uint32_t in_spv[256];
  size_t nw = build_shared_storage_image_spv(in_spv);

  VkFormat fmts[KMTL_VK_MAX_GFX_TEXTURES];
  memset(fmts, 0, sizeof(fmts));
  fmts[0] = VK_FORMAT_R16G16B16A16_SFLOAT; /* Rgba16f (2) */
  fmts[1] = VK_FORMAT_B8G8R8A8_UNORM;      /* Rgba8 (4) + swap_rb */

  uint32_t *out_w = NULL;
  size_t out_b = 0u;
  uint32_t swap_mask = 0u;
  assert(kido_vk_spv_specialize_storage_images(
      in_spv, nw * 4u, 0u, fmts, true, true, true, &out_w, &out_b, &swap_mask));
  assert(out_w != NULL && out_b > nw * 4u);
  assert(swap_mask == (1u << 1));

  /* Verify reflected output is valid SPIR-V and has no WithoutFormat caps left. */
  kido_spv_info_t info;
  assert(kido_spirv_reflect(out_w, out_b, &info));
  assert(info.storage_tex_mask[0] == ((1u << 0) | (1u << 1)));

  /* Inspect instructions: cap 55/56 stripped, 2 cloned OpTypeImage (fmts 2 and 4), 1 OpVectorShuffle. */
  size_t on = out_b / 4u;
  uint32_t found_rgba16f = 0u, found_rgba8 = 0u, found_shuf = 0u;
  for (size_t i = 5u; i < on; ) {
    uint32_t wc = out_w[i] >> 16;
    uint32_t op = out_w[i] & 0xFFFFu;
    assert(wc > 0u && wc <= on - i);
    if (op == 17u) {
      assert(out_w[i + 1u] != 55u && out_w[i + 1u] != 56u);
    } else if (op == 25u) {
      if (out_w[i + 8u] == 2u) found_rgba16f++;
      if (out_w[i + 8u] == 4u) found_rgba8++;
    } else if (op == 79u) {
      assert(out_w[i + 5u] == 2u && out_w[i + 6u] == 1u &&
             out_w[i + 7u] == 0u && out_w[i + 8u] == 3u);
      found_shuf++;
    }
    i += wc;
  }
  assert(found_rgba16f == 1u);
  assert(found_rgba8 == 1u);
  assert(found_shuf == 1u);
  free(out_w);

  /* Extended format required when device lacks shaderStorageImageExtendedFormats -> must fail cleanly. */
  fmts[0] = VK_FORMAT_R8_UNORM;
  assert(!kido_vk_spv_specialize_storage_images(
      in_spv, nw * 4u, 0u, fmts, false, true, true, &out_w, &out_b, &swap_mask));
  assert(out_w == NULL);

  /* Extended format succeeds when device supports shaderStorageImageExtendedFormats and emits cap 49. */
  assert(kido_vk_spv_specialize_storage_images(
      in_spv, nw * 4u, 0u, fmts, true, true, true, &out_w, &out_b, &swap_mask));
  bool saw_ext_cap = false;
  on = out_b / 4u;
  for (size_t i = 5u; i < on; ) {
    uint32_t wc = out_w[i] >> 16;
    uint32_t op = out_w[i] & 0xFFFFu;
    if (op == 17u && out_w[i + 1u] == 49u) saw_ext_cap = true;
    i += wc;
  }
  assert(saw_ext_cap);
  free(out_w);
}

/* Build a fragment SPIR-V module with an explicit-format storage image (set 1, binding 32)
 * AND a SubpassData input attachment (set 1, binding 64, InputAttachmentIndex 0). */
static size_t build_frag_explicit_storage_and_subpass_spv(uint32_t *w, uint32_t init_fmt) {
  size_t n = 0u;
  /* Header: magic, ver 1.3, gen, bound=24, schema */
  push_w(w, &n, 0x07230203u);
  push_w(w, &n, 0x00010300u);
  push_w(w, &n, 0u);
  push_w(w, &n, 24u);
  push_w(w, &n, 0u);

  /* OpCapability Shader (1), InputAttachment (40) */
  push_w(w, &n, (2u << 16) | 17u); push_w(w, &n, 1u);
  push_w(w, &n, (2u << 16) | 17u); push_w(w, &n, 40u);
  /* OpMemoryModel Logical GLSL450 */
  push_w(w, &n, (3u << 16) | 14u); push_w(w, &n, 0u); push_w(w, &n, 1u);
  /* OpEntryPoint Fragment(4) %1 "main" */
  push_w(w, &n, (5u << 16) | 15u); push_w(w, &n, 4u); push_w(w, &n, 1u);
  push_w(w, &n, 0x6E69616Du); push_w(w, &n, 0u);

  /* Decorate %10 (storage image: set 1, binding 32) */
  push_w(w, &n, (4u << 16) | 71u); push_w(w, &n, 10u); push_w(w, &n, 34u); push_w(w, &n, 1u);
  push_w(w, &n, (4u << 16) | 71u); push_w(w, &n, 10u); push_w(w, &n, 33u); push_w(w, &n, 32u);
  /* Decorate %11 (SubpassData input attachment: set 1, binding 64, InputAttachmentIndex 0) */
  push_w(w, &n, (4u << 16) | 71u); push_w(w, &n, 11u); push_w(w, &n, 34u); push_w(w, &n, 1u);
  push_w(w, &n, (4u << 16) | 71u); push_w(w, &n, 11u); push_w(w, &n, 33u); push_w(w, &n, 64u);
  push_w(w, &n, (4u << 16) | 71u); push_w(w, &n, 11u); push_w(w, &n, 43u); push_w(w, &n, 0u);

  /* Types: %2=void, %3=fn(), %4=f32, %5=v4f32, %6=u32, %7=v2u32 */
  push_w(w, &n, (2u << 16) | 19u); push_w(w, &n, 2u);
  push_w(w, &n, (3u << 16) | 33u); push_w(w, &n, 3u); push_w(w, &n, 2u);
  push_w(w, &n, (3u << 16) | 22u); push_w(w, &n, 4u); push_w(w, &n, 32u);
  push_w(w, &n, (4u << 16) | 23u); push_w(w, &n, 5u); push_w(w, &n, 4u); push_w(w, &n, 4u);
  push_w(w, &n, (4u << 16) | 21u); push_w(w, &n, 6u); push_w(w, &n, 32u); push_w(w, &n, 0u);
  push_w(w, &n, (4u << 16) | 23u); push_w(w, &n, 7u); push_w(w, &n, 6u); push_w(w, &n, 2u);

  /* %8 = OpTypeImage %4 2D(1) 0 0 0 2 init_fmt */
  push_w(w, &n, (9u << 16) | 25u); push_w(w, &n, 8u); push_w(w, &n, 4u);
  push_w(w, &n, 1u); push_w(w, &n, 0u); push_w(w, &n, 0u); push_w(w, &n, 0u);
  push_w(w, &n, 2u); push_w(w, &n, init_fmt);
  /* %9 = OpTypePointer UniformConstant(0) %8 */
  push_w(w, &n, (4u << 16) | 32u); push_w(w, &n, 9u); push_w(w, &n, 0u); push_w(w, &n, 8u);

  /* %18 = OpTypeImage %4 SubpassData(6) 0 0 0 2 Unknown(0) */
  push_w(w, &n, (9u << 16) | 25u); push_w(w, &n, 18u); push_w(w, &n, 4u);
  push_w(w, &n, 6u); push_w(w, &n, 0u); push_w(w, &n, 0u); push_w(w, &n, 0u);
  push_w(w, &n, 2u); push_w(w, &n, 0u);
  /* %19 = OpTypePointer UniformConstant(0) %18 */
  push_w(w, &n, (4u << 16) | 32u); push_w(w, &n, 19u); push_w(w, &n, 0u); push_w(w, &n, 18u);

  /* %10 (storage image) and %11 (SubpassData) */
  push_w(w, &n, (4u << 16) | 59u); push_w(w, &n, 9u); push_w(w, &n, 10u); push_w(w, &n, 0u);
  push_w(w, &n, (4u << 16) | 59u); push_w(w, &n, 19u); push_w(w, &n, 11u); push_w(w, &n, 0u);

  /* %12 = OpConstantNull %7 (coord) */
  push_w(w, &n, (3u << 16) | 46u); push_w(w, &n, 7u); push_w(w, &n, 12u);

  /* Function %1: read %10 -> %15, write %10 %12 %15 */
  push_w(w, &n, (5u << 16) | 54u); push_w(w, &n, 2u); push_w(w, &n, 1u); push_w(w, &n, 0u); push_w(w, &n, 3u);
  push_w(w, &n, (2u << 16) | 248u); push_w(w, &n, 17u);
  push_w(w, &n, (4u << 16) | 61u); push_w(w, &n, 8u); push_w(w, &n, 14u); push_w(w, &n, 10u);
  push_w(w, &n, (5u << 16) | 98u); push_w(w, &n, 5u); push_w(w, &n, 15u); push_w(w, &n, 14u); push_w(w, &n, 12u);
  push_w(w, &n, (4u << 16) | 99u); push_w(w, &n, 14u); push_w(w, &n, 12u); push_w(w, &n, 15u);
  push_w(w, &n, (1u << 16) | 253u);
  push_w(w, &n, (1u << 16) | 56u);
  return n;
}

static void test_explicit_placeholder_specialization_and_subpass_skip(void) {
  uint32_t in_spv[256];
  /* Placeholder Rgba32f (1) emitted when device lacks StorageImageReadWithoutFormat. */
  size_t nw = build_frag_explicit_storage_and_subpass_spv(in_spv, 1u);

  kido_spv_info_t in_info;
  assert(kido_spirv_reflect(in_spv, nw * 4u, &in_info));
  assert(in_info.mtl_fn_type == KMTL_FN_TYPE_FRAGMENT);
  assert(in_info.storage_tex_mask[1] == (1u << 0));
  assert(in_info.storage_readable_tex_mask[1] == (1u << 0));
  assert(in_info.storage_writable_tex_mask[1] == (1u << 0));
  assert(in_info.input_att_mask == (1u << 0));
  assert(!in_info.uses_storage_img_read_no_fmt);

  /* Specializing set 1 slot 0 to BGRA8_UNORM must rewrite Rgba32f -> Rgba8 (4) + swap_rb,
   * while leaving the SubpassData OpTypeImage format as Unknown (0). */
  VkFormat fmts[KMTL_VK_MAX_GFX_TEXTURES];
  memset(fmts, 0, sizeof(fmts));
  fmts[0] = VK_FORMAT_B8G8R8A8_UNORM;

  uint32_t *out_w = NULL;
  size_t out_b = 0u;
  uint32_t swap_mask = 0u;
  assert(kido_vk_spv_specialize_storage_images(
      in_spv, nw * 4u, 1u, fmts, true, false, true, &out_w, &out_b, &swap_mask));
  assert(out_w != NULL && swap_mask == (1u << 0));

  uint32_t seen_2d_rgba8 = 0u, seen_subpass_unknown = 0u;
  size_t on = out_b / 4u;
  for (size_t i = 5u; i < on; ) {
    uint32_t wc = out_w[i] >> 16;
    uint32_t op = out_w[i] & 0xFFFFu;
    assert(wc > 0u && wc <= on - i);
    if (op == 25u && wc >= 9u) {
      if (out_w[i + 3u] == 1u && out_w[i + 8u] == 4u) seen_2d_rgba8++;
      if (out_w[i + 3u] == 6u && out_w[i + 8u] == 0u) seen_subpass_unknown++;
    }
    i += wc;
  }
  assert(seen_2d_rgba8 == 1u);
  assert(seen_subpass_unknown == 1u);
  free(out_w);

  /* When bound format is VK_FORMAT_UNDEFINED on an already-explicit storage image,
   * the existing placeholder format (Rgba32f = 1) is preserved cleanly. */
  memset(fmts, 0, sizeof(fmts));
  assert(kido_vk_spv_specialize_storage_images(
      in_spv, nw * 4u, 1u, fmts, true, false, true, &out_w, &out_b, &swap_mask));
  assert(out_w != NULL && swap_mask == 0u);
  uint32_t seen_2d_rgba32f = 0u;
  on = out_b / 4u;
  for (size_t i = 5u; i < on; ) {
    uint32_t wc = out_w[i] >> 16;
    uint32_t op = out_w[i] & 0xFFFFu;
    if (op == 25u && wc >= 9u && out_w[i + 3u] == 1u && out_w[i + 8u] == 1u) {
      seen_2d_rgba32f++;
    }
    i += wc;
  }
  assert(seen_2d_rgba32f == 1u);
  free(out_w);
}

static size_t build_vertex_storage_probe_spv(uint32_t *w,
                                             bool buf_nonwritable,
                                             bool add_atomic,
                                             bool add_storage_img,
                                             bool img_nonwritable,
                                             bool img_nonreadable) {
  size_t n = 0u;
  push_w(w, &n, 0x07230203u);
  push_w(w, &n, 0x00010300u);
  push_w(w, &n, 0u);
  push_w(w, &n, 32u);
  push_w(w, &n, 0u);

  push_w(w, &n, (2u << 16) | 17u); push_w(w, &n, 1u); /* OpCapability Shader */
  push_w(w, &n, (3u << 16) | 14u); push_w(w, &n, 0u); push_w(w, &n, 1u);
  /* OpEntryPoint Vertex(0) %1 "main" */
  push_w(w, &n, (5u << 16) | 15u); push_w(w, &n, 0u); push_w(w, &n, 1u);
  push_w(w, &n, 0x6E69616Du); push_w(w, &n, 0u);

  /* Buffer %10 at set 0, binding 0 */
  push_w(w, &n, (4u << 16) | 71u); push_w(w, &n, 10u); push_w(w, &n, 34u); push_w(w, &n, 0u);
  push_w(w, &n, (4u << 16) | 71u); push_w(w, &n, 10u); push_w(w, &n, 33u); push_w(w, &n, 0u);
  if (buf_nonwritable) {
    push_w(w, &n, (3u << 16) | 71u); push_w(w, &n, 10u); push_w(w, &n, 24u); /* NonWritable */
  }
  if (add_storage_img) {
    /* Storage image %14 at set 0, binding 32 (slot 0) */
    push_w(w, &n, (4u << 16) | 71u); push_w(w, &n, 14u); push_w(w, &n, 34u); push_w(w, &n, 0u);
    push_w(w, &n, (4u << 16) | 71u); push_w(w, &n, 14u); push_w(w, &n, 33u); push_w(w, &n, 32u);
    if (img_nonwritable) {
      push_w(w, &n, (3u << 16) | 71u); push_w(w, &n, 14u); push_w(w, &n, 24u);
    }
    if (img_nonreadable) {
      push_w(w, &n, (3u << 16) | 71u); push_w(w, &n, 14u); push_w(w, &n, 25u);
    }
  }

  /* Types: %2=void, %3=fn(), %4=u32, %5=RuntimeArray(%4), %6=Struct(%5), %7=Ptr(StorageBuffer, %6) */
  push_w(w, &n, (2u << 16) | 19u); push_w(w, &n, 2u);
  push_w(w, &n, (3u << 16) | 33u); push_w(w, &n, 3u); push_w(w, &n, 2u);
  push_w(w, &n, (4u << 16) | 21u); push_w(w, &n, 4u); push_w(w, &n, 32u); push_w(w, &n, 0u);
  push_w(w, &n, (3u << 16) | 29u); push_w(w, &n, 5u); push_w(w, &n, 4u);
  push_w(w, &n, (3u << 16) | 30u); push_w(w, &n, 6u); push_w(w, &n, 5u);
  push_w(w, &n, (4u << 16) | 32u); push_w(w, &n, 7u); push_w(w, &n, 12u); push_w(w, &n, 6u);
  push_w(w, &n, (4u << 16) | 59u); push_w(w, &n, 7u); push_w(w, &n, 10u); push_w(w, &n, 12u);

  if (add_storage_img) {
    push_w(w, &n, (9u << 16) | 25u); push_w(w, &n, 12u); push_w(w, &n, 4u);
    push_w(w, &n, 1u); push_w(w, &n, 0u); push_w(w, &n, 0u); push_w(w, &n, 0u);
    push_w(w, &n, 2u); push_w(w, &n, 30u); /* Rgba32ui */
    push_w(w, &n, (4u << 16) | 32u); push_w(w, &n, 13u); push_w(w, &n, 0u); push_w(w, &n, 12u);
    push_w(w, &n, (4u << 16) | 59u); push_w(w, &n, 13u); push_w(w, &n, 14u); push_w(w, &n, 0u);
  }

  push_w(w, &n, (5u << 16) | 54u); push_w(w, &n, 2u); push_w(w, &n, 1u); push_w(w, &n, 0u); push_w(w, &n, 3u);
  push_w(w, &n, (2u << 16) | 248u); push_w(w, &n, 20u);
  if (add_atomic) {
    /* OpAtomicIAdd (234) */
    push_w(w, &n, (7u << 16) | 234u); push_w(w, &n, 4u); push_w(w, &n, 21u);
    push_w(w, &n, 10u); push_w(w, &n, 4u); push_w(w, &n, 4u); push_w(w, &n, 4u);
  }
  push_w(w, &n, (1u << 16) | 253u);
  push_w(w, &n, (1u << 16) | 56u);
  return n;
}

static void test_vertex_stores_and_atomics_reflection(void) {
  uint32_t spv[256];
  kido_spv_info_t info;

  /* Read-only SSBO only -> does NOT require vertexPipelineStoresAndAtomics. */
  size_t nw = build_vertex_storage_probe_spv(spv, true, false, false, false, false);
  assert(kido_spirv_reflect(spv, nw * 4u, &info));
  assert(info.mtl_fn_type == KMTL_FN_TYPE_VERTEX);
  assert(!info.uses_atomics);
  assert(!kido_spv_uses_storage_stores_or_atomics(&info, 0u));

  /* Writable SSBO -> requires vertexPipelineStoresAndAtomics. */
  nw = build_vertex_storage_probe_spv(spv, false, false, false, false, false);
  assert(kido_spirv_reflect(spv, nw * 4u, &info));
  assert(kido_spv_uses_storage_stores_or_atomics(&info, 0u));

  /* Read-only SSBO + OpAtomicIAdd -> requires vertexPipelineStoresAndAtomics. */
  nw = build_vertex_storage_probe_spv(spv, true, true, false, false, false);
  assert(kido_spirv_reflect(spv, nw * 4u, &info));
  assert(info.uses_atomics);
  assert(kido_spv_uses_storage_stores_or_atomics(&info, 0u));

  /* Read-only SSBO + NonWritable storage image -> readable only, does NOT require vertex stores. */
  nw = build_vertex_storage_probe_spv(spv, true, false, true, true, false);
  assert(kido_spirv_reflect(spv, nw * 4u, &info));
  assert(info.storage_readable_tex_mask[0] == (1u << 0));
  assert(info.storage_writable_tex_mask[0] == 0u);
  assert(!kido_spv_uses_storage_stores_or_atomics(&info, 0u));

  /* Read-only SSBO + NonReadable (write-only) storage image -> requires vertex stores. */
  nw = build_vertex_storage_probe_spv(spv, true, false, true, false, true);
  assert(kido_spirv_reflect(spv, nw * 4u, &info));
  assert(info.storage_readable_tex_mask[0] == 0u);
  assert(info.storage_writable_tex_mask[0] == (1u << 0));
  assert(kido_spv_uses_storage_stores_or_atomics(&info, 0u));
}

static void test_d24s8_fallback_and_conversion(void) {
  kido_vk_pixfmt_t pf;
  /* Native D32_SFLOAT stays native even when D32S8/S8 fallback flags are active. */
  uint32_t v3d_flags = KIDO_VK_FMT_FALLBACK_D24S8 | KIDO_VK_FMT_FALLBACK_S8_TO_D24S8;
  assert(kido_vk_map_pixel_format_ex(252u, v3d_flags, &pf));
  assert(pf.vk_format == VK_FORMAT_D32_SFLOAT && !pf.is_d32s8_fallback_d24s8);

  /* Depth32Float_Stencil8 -> D24_UNORM_S8_UINT fallback. */
  assert(kido_vk_map_pixel_format_ex(260u, v3d_flags, &pf));
  assert(pf.vk_format == VK_FORMAT_D24_UNORM_S8_UINT && pf.is_depth && pf.is_stencil &&
         pf.is_d32s8_fallback_d24s8 && pf.block_bytes == 4u);

  /* Stencil8 -> D24_UNORM_S8_UINT fallback (stencil aspect only, depth disabled). */
  assert(kido_vk_map_pixel_format_ex(253u, v3d_flags, &pf));
  assert(pf.vk_format == VK_FORMAT_D24_UNORM_S8_UINT && !pf.is_depth && pf.is_stencil &&
         pf.is_s8_fallback_d24s8 && pf.aspect_mask == VK_IMAGE_ASPECT_STENCIL_BIT &&
         pf.block_bytes == 1u);

  /* Float32 <-> D24_UNORM round-trip conversion + clamping. */
  float src[5] = {0.0f, 0.5f, 1.0f, -0.25f, 1.75f};
  uint32_t d24[5] = {0};
  float dst[5] = {0};
  kido_vk_f32_to_d24_unorm((const uint8_t *)src, (uint8_t *)d24, 5u);
  assert(d24[0] == 0u);
  assert(d24[2] == 0x00FFFFFFu);
  assert(d24[3] == 0u);
  assert(d24[4] == 0x00FFFFFFu);
  /* Simulate undefined top 8 bits on readback. */
  d24[1] |= 0xAB000000u;
  kido_vk_d24_unorm_to_f32((const uint8_t *)d24, (uint8_t *)dst, 5u);
  assert(dst[0] == 0.0f && dst[2] == 1.0f);
  assert(dst[1] > 0.499999f && dst[1] < 0.500001f);
}

static void assert_no_duplicate_op_type_image(const uint32_t *words, size_t n_words) {
  typedef struct {
    uint32_t wc;
    uint32_t ops[10];
  } img_sig_t;
  img_sig_t seen[64];
  size_t n_seen = 0u;
  for (size_t i = 5u; i < n_words; ) {
    uint32_t wc = words[i] >> 16;
    uint32_t op = words[i] & 0xFFFFu;
    assert(wc > 0u && wc <= n_words - i);
    if (op == 25u) {
      assert(wc >= 9u && wc <= 12u);
      for (size_t k = 0u; k < n_seen; k++) {
        if (seen[k].wc == wc &&
            memcmp(seen[k].ops, &words[i + 2u], (size_t)(wc - 2u) * sizeof(uint32_t)) == 0) {
          fprintf(stderr, "duplicate OpTypeImage detected at word %zu\n", i);
          assert(0);
        }
      }
      assert(n_seen < 64u);
      seen[n_seen].wc = wc;
      memcpy(seen[n_seen].ops, &words[i + 2u], (size_t)(wc - 2u) * sizeof(uint32_t));
      n_seen++;
    }
    i += wc;
  }
}

static void test_op_type_image_interning_and_bgra_fallback_predicate(void) {
  /* Case 1: Two bindings specializing to identical SPIR-V format (RGBA8 + BGRA8 -> both Rgba8)
   * must share one interned OpTypeImage while preserving per-binding swap_rb shuffles. */
  uint32_t in_spv[256];
  size_t nw = build_shared_storage_image_spv(in_spv);
  VkFormat fmts[KMTL_VK_MAX_GFX_TEXTURES];
  memset(fmts, 0, sizeof(fmts));
  fmts[0] = VK_FORMAT_B8G8R8A8_UNORM; /* Rgba8 + swap_rb on read */
  fmts[1] = VK_FORMAT_R8G8B8A8_UNORM; /* Rgba8, NO swap_rb on write */

  uint32_t *out_w = NULL;
  size_t out_b = 0u;
  uint32_t swap_mask = 0u;
  assert(kido_vk_spv_specialize_storage_images(
      in_spv, nw * 4u, 0u, fmts, true, true, true, &out_w, &out_b, &swap_mask));
  assert(out_w != NULL && swap_mask == (1u << 0));
  assert_no_duplicate_op_type_image(out_w, out_b / 4u);

  uint32_t n_rgba8_ty = 0u, n_shuf = 0u;
  for (size_t i = 5u; i < out_b / 4u; ) {
    uint32_t wc = out_w[i] >> 16;
    uint32_t op = out_w[i] & 0xFFFFu;
    if (op == 25u && out_w[i + 8u] == 4u) n_rgba8_ty++;
    if (op == 79u) n_shuf++;
    i += wc;
  }
  assert(n_rgba8_ty == 1u);
  assert(n_shuf == 1u); /* Only binding 0 (BGRA8 read) gets R/B shuffle; binding 1 (RGBA8 write) does not. */
  free(out_w);

  /* Case 2: Already-formatted Rgba32f (1) bound to R32G32B32A32_SFLOAT must reuse the existing
   * OpTypeImage without emitting a duplicate. */
  uint32_t frag_spv[256];
  size_t fnw = build_frag_explicit_storage_and_subpass_spv(frag_spv, 1u);
  memset(fmts, 0, sizeof(fmts));
  fmts[0] = VK_FORMAT_R32G32B32A32_SFLOAT;
  assert(kido_vk_spv_specialize_storage_images(
      frag_spv, fnw * 4u, 1u, fmts, true, false, true, &out_w, &out_b, &swap_mask));
  assert(out_w != NULL && swap_mask == 0u);
  assert_no_duplicate_op_type_image(out_w, out_b / 4u);
  uint32_t n_rgba32f_ty = 0u;
  for (size_t i = 5u; i < out_b / 4u; ) {
    uint32_t wc = out_w[i] >> 16;
    uint32_t op = out_w[i] & 0xFFFFu;
    if (op == 25u && out_w[i + 3u] == 1u && out_w[i + 8u] == 1u) n_rgba32f_ty++;
    i += wc;
  }
  assert(n_rgba32f_ty == 1u);
  free(out_w);

  /* Case 3: BGRA8 -> RGBA8 storage fallback predicate across all (write, read) feature combos. */
  assert(!kido_vk_bgra8_needs_rgba8_storage_fallback(VK_FORMAT_B8G8R8A8_UNORM, true, true));
  assert(kido_vk_bgra8_needs_rgba8_storage_fallback(VK_FORMAT_B8G8R8A8_UNORM, true, false));
  assert(kido_vk_bgra8_needs_rgba8_storage_fallback(VK_FORMAT_B8G8R8A8_UNORM, false, true));
  assert(kido_vk_bgra8_needs_rgba8_storage_fallback(VK_FORMAT_B8G8R8A8_UNORM, false, false));
  assert(!kido_vk_bgra8_needs_rgba8_storage_fallback(VK_FORMAT_R8G8B8A8_UNORM, false, false));
}

int main(void) {
  test_format_mapping();
  test_clone_and_bgra_swizzle();
  test_explicit_placeholder_specialization_and_subpass_skip();
  test_op_type_image_interning_and_bgra_fallback_predicate();
  test_vertex_stores_and_atomics_reflection();
  test_d24s8_fallback_and_conversion();
  printf("vk_spv_storage_fmt_test: PASS\n");
  return 0;
}
