/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#elif defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "vk_common_gfx_util.h"

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/syscall.h>
#endif

bool kido_vk_map_pixel_format_ex(uint32_t mtl_format, uint32_t fmt_flags, kido_vk_pixfmt_t *out) {
  bool fallback_d32s8 = (fmt_flags & KIDO_VK_FMT_FALLBACK_D32S8) != 0u;
  bool fallback_d24s8 = (fmt_flags & KIDO_VK_FMT_FALLBACK_D24S8) != 0u;
  bool fallback_s8_to_d24s8 = (fmt_flags & KIDO_VK_FMT_FALLBACK_S8_TO_D24S8) != 0u;
  memset(out, 0, sizeof(*out));
  out->mtl_format = mtl_format;
  out->block_w = 1;
  out->block_h = 1;
  out->aspect_mask = VK_IMAGE_ASPECT_COLOR_BIT;

  switch (mtl_format) {
  /* 8-bit formats */
  case MTL_FMT_A8_UNORM: /* MTLPixelFormatA8Unorm (backed by RGBA8 with alpha in channel 3) */
    out->vk_format = VK_FORMAT_R8G8B8A8_UNORM;
    out->block_bytes = 1;
    out->is_a8_swizzle = true;
    return true;
  case 10u: /* R8Unorm */
    out->vk_format = VK_FORMAT_R8_UNORM;
    out->block_bytes = 1;
    return true;
  case 11u: /* R8Unorm_sRGB */
    out->vk_format = VK_FORMAT_R8_SRGB;
    out->block_bytes = 1;
    out->is_srgb = true;
    return true;
  case 12u: /* R8Snorm */
    out->vk_format = VK_FORMAT_R8_SNORM;
    out->block_bytes = 1;
    return true;
  case MTL_FMT_R8_UINT:
    out->vk_format = VK_FORMAT_R8_UINT;
    out->block_bytes = 1;
    out->is_uint = true;
    return true;
  case MTL_FMT_R8_SINT:
    out->vk_format = VK_FORMAT_R8_SINT;
    out->block_bytes = 1;
    out->is_sint = true;
    return true;

  /* 16-bit formats */
  case 20u: /* R16Unorm */
    out->vk_format = VK_FORMAT_R16_UNORM;
    out->block_bytes = 2;
    return true;
  case 22u: /* R16Snorm */
    out->vk_format = VK_FORMAT_R16_SNORM;
    out->block_bytes = 2;
    return true;
  case MTL_FMT_R16_UINT:
    out->vk_format = VK_FORMAT_R16_UINT;
    out->block_bytes = 2;
    out->is_uint = true;
    return true;
  case MTL_FMT_R16_SINT:
    out->vk_format = VK_FORMAT_R16_SINT;
    out->block_bytes = 2;
    out->is_sint = true;
    return true;
  case 25u: /* R16Float */
    out->vk_format = VK_FORMAT_R16_SFLOAT;
    out->block_bytes = 2;
    return true;
  case 30u: /* RG8Unorm */
    out->vk_format = VK_FORMAT_R8G8_UNORM;
    out->block_bytes = 2;
    return true;
  case 31u: /* RG8Unorm_sRGB */
    out->vk_format = VK_FORMAT_R8G8_SRGB;
    out->block_bytes = 2;
    out->is_srgb = true;
    return true;
  case 32u: /* RG8Snorm */
    out->vk_format = VK_FORMAT_R8G8_SNORM;
    out->block_bytes = 2;
    return true;
  case MTL_FMT_RG8_UINT:
    out->vk_format = VK_FORMAT_R8G8_UINT;
    out->block_bytes = 2;
    out->is_uint = true;
    return true;
  case MTL_FMT_RG8_SINT:
    out->vk_format = VK_FORMAT_R8G8_SINT;
    out->block_bytes = 2;
    out->is_sint = true;
    return true;
  case 40u: /* B5G6R5Unorm */
    out->vk_format = VK_FORMAT_R5G6B5_UNORM_PACK16;
    out->block_bytes = 2;
    return true;
  case 43u: /* BGR5A1Unorm */
    out->vk_format = VK_FORMAT_A1R5G5B5_UNORM_PACK16;
    out->block_bytes = 2;
    return true;

  /* 32-bit formats */
  case MTL_FMT_R32_UINT:
    out->vk_format = VK_FORMAT_R32_UINT;
    out->block_bytes = 4;
    out->is_uint = true;
    return true;
  case MTL_FMT_R32_SINT:
    out->vk_format = VK_FORMAT_R32_SINT;
    out->block_bytes = 4;
    out->is_sint = true;
    return true;
  case 55u: /* R32Float */
    out->vk_format = VK_FORMAT_R32_SFLOAT;
    out->block_bytes = 4;
    return true;
  case 60u: /* RG16Unorm */
    out->vk_format = VK_FORMAT_R16G16_UNORM;
    out->block_bytes = 4;
    return true;
  case 62u: /* RG16Snorm */
    out->vk_format = VK_FORMAT_R16G16_SNORM;
    out->block_bytes = 4;
    return true;
  case MTL_FMT_RG16_UINT:
    out->vk_format = VK_FORMAT_R16G16_UINT;
    out->block_bytes = 4;
    out->is_uint = true;
    return true;
  case MTL_FMT_RG16_SINT:
    out->vk_format = VK_FORMAT_R16G16_SINT;
    out->block_bytes = 4;
    out->is_sint = true;
    return true;
  case 65u: /* RG16Float */
    out->vk_format = VK_FORMAT_R16G16_SFLOAT;
    out->block_bytes = 4;
    return true;
  case MTL_FMT_RGBA8_UNORM:
    out->vk_format = VK_FORMAT_R8G8B8A8_UNORM;
    out->block_bytes = 4;
    return true;
  case MTL_FMT_RGBA8_SRGB:
    out->vk_format = VK_FORMAT_R8G8B8A8_SRGB;
    out->block_bytes = 4;
    out->is_srgb = true;
    return true;
  case 72u: /* RGBA8Snorm */
    out->vk_format = VK_FORMAT_R8G8B8A8_SNORM;
    out->block_bytes = 4;
    return true;
  case MTL_FMT_RGBA8_UINT:
    out->vk_format = VK_FORMAT_R8G8B8A8_UINT;
    out->block_bytes = 4;
    out->is_uint = true;
    return true;
  case MTL_FMT_RGBA8_SINT:
    out->vk_format = VK_FORMAT_R8G8B8A8_SINT;
    out->block_bytes = 4;
    out->is_sint = true;
    return true;
  case MTL_FMT_BGRA8_UNORM:
    out->vk_format = VK_FORMAT_B8G8R8A8_UNORM;
    out->block_bytes = 4;
    return true;
  case 81u: /* BGRA8Unorm_sRGB */
    out->vk_format = VK_FORMAT_B8G8R8A8_SRGB;
    out->block_bytes = 4;
    out->is_srgb = true;
    return true;
  case 90u: /* RGB10A2Unorm */
    out->vk_format = VK_FORMAT_A2B10G10R10_UNORM_PACK32;
    out->block_bytes = 4;
    return true;
  case MTL_FMT_RGB10A2_UINT:
    out->vk_format = VK_FORMAT_A2B10G10R10_UINT_PACK32;
    out->block_bytes = 4;
    out->is_uint = true;
    return true;
  case 92u: /* RG11B10Float */
    out->vk_format = VK_FORMAT_B10G11R11_UFLOAT_PACK32;
    out->block_bytes = 4;
    return true;
  case MTL_FMT_RGB9E5_FLOAT:
    out->vk_format = VK_FORMAT_E5B9G9R9_UFLOAT_PACK32;
    out->block_bytes = 4;
    return true;
  case MTL_FMT_BGR10A2_UNORM:
    out->vk_format = VK_FORMAT_A2R10G10B10_UNORM_PACK32;
    out->block_bytes = 4;
    return true;

  /* 64-bit formats */
  case MTL_FMT_RG32_UINT:
    out->vk_format = VK_FORMAT_R32G32_UINT;
    out->block_bytes = 8;
    out->is_uint = true;
    return true;
  case MTL_FMT_RG32_SINT:
    out->vk_format = VK_FORMAT_R32G32_SINT;
    out->block_bytes = 8;
    out->is_sint = true;
    return true;
  case 105u: /* RG32Float */
    out->vk_format = VK_FORMAT_R32G32_SFLOAT;
    out->block_bytes = 8;
    return true;
  case 110u: /* RGBA16Unorm */
    out->vk_format = VK_FORMAT_R16G16B16A16_UNORM;
    out->block_bytes = 8;
    return true;
  case 112u: /* RGBA16Snorm */
    out->vk_format = VK_FORMAT_R16G16B16A16_SNORM;
    out->block_bytes = 8;
    return true;
  case MTL_FMT_RGBA16_UINT:
    out->vk_format = VK_FORMAT_R16G16B16A16_UINT;
    out->block_bytes = 8;
    out->is_uint = true;
    return true;
  case MTL_FMT_RGBA16_SINT:
    out->vk_format = VK_FORMAT_R16G16B16A16_SINT;
    out->block_bytes = 8;
    out->is_sint = true;
    return true;
  case MTL_FMT_RGBA16_FLOAT:
    out->vk_format = VK_FORMAT_R16G16B16A16_SFLOAT;
    out->block_bytes = 8;
    return true;

  /* 128-bit formats */
  case MTL_FMT_RGBA32_UINT:
    out->vk_format = VK_FORMAT_R32G32B32A32_UINT;
    out->block_bytes = 16;
    out->is_uint = true;
    return true;
  case MTL_FMT_RGBA32_SINT:
    out->vk_format = VK_FORMAT_R32G32B32A32_SINT;
    out->block_bytes = 16;
    out->is_sint = true;
    return true;
  case 125u: /* RGBA32Float */
    out->vk_format = VK_FORMAT_R32G32B32A32_SFLOAT;
    out->block_bytes = 16;
    return true;

  /* Compressed formats (BC, EAC, ASTC) */
  case 130u: /* BC1_RGBA */
    out->vk_format = VK_FORMAT_BC1_RGBA_UNORM_BLOCK;
    out->block_w = 4; out->block_h = 4; out->block_bytes = 8; out->is_compressed = true;
    return true;
  case 131u: /* BC1_RGBA_sRGB */
    out->vk_format = VK_FORMAT_BC1_RGBA_SRGB_BLOCK;
    out->block_w = 4; out->block_h = 4; out->block_bytes = 8; out->is_compressed = true; out->is_srgb = true;
    return true;
  case 132u: /* BC2_RGBA */
    out->vk_format = VK_FORMAT_BC2_UNORM_BLOCK;
    out->block_w = 4; out->block_h = 4; out->block_bytes = 16; out->is_compressed = true;
    return true;
  case 133u: /* BC2_RGBA_sRGB */
    out->vk_format = VK_FORMAT_BC2_SRGB_BLOCK;
    out->block_w = 4; out->block_h = 4; out->block_bytes = 16; out->is_compressed = true; out->is_srgb = true;
    return true;
  case 134u: /* BC3_RGBA */
    out->vk_format = VK_FORMAT_BC3_UNORM_BLOCK;
    out->block_w = 4; out->block_h = 4; out->block_bytes = 16; out->is_compressed = true;
    return true;
  case 135u: /* BC3_RGBA_sRGB */
    out->vk_format = VK_FORMAT_BC3_SRGB_BLOCK;
    out->block_w = 4; out->block_h = 4; out->block_bytes = 16; out->is_compressed = true; out->is_srgb = true;
    return true;
  case 140u: /* BC4_RUnorm */
    out->vk_format = VK_FORMAT_BC4_UNORM_BLOCK;
    out->block_w = 4; out->block_h = 4; out->block_bytes = 8; out->is_compressed = true;
    return true;
  case 141u: /* BC4_RSnorm */
    out->vk_format = VK_FORMAT_BC4_SNORM_BLOCK;
    out->block_w = 4; out->block_h = 4; out->block_bytes = 8; out->is_compressed = true;
    return true;
  case 142u: /* BC5_RGUnorm */
    out->vk_format = VK_FORMAT_BC5_UNORM_BLOCK;
    out->block_w = 4; out->block_h = 4; out->block_bytes = 16; out->is_compressed = true;
    return true;
  case 143u: /* BC5_RGSnorm */
    out->vk_format = VK_FORMAT_BC5_SNORM_BLOCK;
    out->block_w = 4; out->block_h = 4; out->block_bytes = 16; out->is_compressed = true;
    return true;
  case 150u: /* BC6H_RGBFloat */
    out->vk_format = VK_FORMAT_BC6H_SFLOAT_BLOCK;
    out->block_w = 4; out->block_h = 4; out->block_bytes = 16; out->is_compressed = true;
    return true;
  case 151u: /* BC6H_RGBUfloat */
    out->vk_format = VK_FORMAT_BC6H_UFLOAT_BLOCK;
    out->block_w = 4; out->block_h = 4; out->block_bytes = 16; out->is_compressed = true;
    return true;
  case 152u: /* BC7_RGBAUnorm */
    out->vk_format = VK_FORMAT_BC7_UNORM_BLOCK;
    out->block_w = 4; out->block_h = 4; out->block_bytes = 16; out->is_compressed = true;
    return true;
  case 153u: /* BC7_RGBAUnorm_sRGB */
    out->vk_format = VK_FORMAT_BC7_SRGB_BLOCK;
    out->block_w = 4; out->block_h = 4; out->block_bytes = 16; out->is_compressed = true; out->is_srgb = true;
    return true;
  case 178u: /* EAC_RGBA8 */
    out->vk_format = VK_FORMAT_ETC2_R8G8B8A8_UNORM_BLOCK;
    out->block_w = 4; out->block_h = 4; out->block_bytes = 16; out->is_compressed = true;
    return true;
  case 179u: /* EAC_RGBA8_sRGB */
    out->vk_format = VK_FORMAT_ETC2_R8G8B8A8_SRGB_BLOCK;
    out->block_w = 4; out->block_h = 4; out->block_bytes = 16; out->is_compressed = true; out->is_srgb = true;
    return true;
  /* All 14 ASTC 2D LDR/sRGB footprints (note Apple MTLPixelFormat gaps at 191 and 209). */
  case 186u: /* ASTC_4x4_sRGB */
    out->vk_format = VK_FORMAT_ASTC_4x4_SRGB_BLOCK;
    out->block_w = 4; out->block_h = 4; out->block_bytes = 16; out->is_compressed = true; out->is_srgb = true;
    return true;
  case 187u: /* ASTC_5x4_sRGB */
    out->vk_format = VK_FORMAT_ASTC_5x4_SRGB_BLOCK;
    out->block_w = 5; out->block_h = 4; out->block_bytes = 16; out->is_compressed = true; out->is_srgb = true;
    return true;
  case 188u: /* ASTC_5x5_sRGB */
    out->vk_format = VK_FORMAT_ASTC_5x5_SRGB_BLOCK;
    out->block_w = 5; out->block_h = 5; out->block_bytes = 16; out->is_compressed = true; out->is_srgb = true;
    return true;
  case 189u: /* ASTC_6x5_sRGB */
    out->vk_format = VK_FORMAT_ASTC_6x5_SRGB_BLOCK;
    out->block_w = 6; out->block_h = 5; out->block_bytes = 16; out->is_compressed = true; out->is_srgb = true;
    return true;
  case 190u: /* ASTC_6x6_sRGB */
    out->vk_format = VK_FORMAT_ASTC_6x6_SRGB_BLOCK;
    out->block_w = 6; out->block_h = 6; out->block_bytes = 16; out->is_compressed = true; out->is_srgb = true;
    return true;
  case 192u: /* ASTC_8x5_sRGB */
    out->vk_format = VK_FORMAT_ASTC_8x5_SRGB_BLOCK;
    out->block_w = 8; out->block_h = 5; out->block_bytes = 16; out->is_compressed = true; out->is_srgb = true;
    return true;
  case 193u: /* ASTC_8x6_sRGB */
    out->vk_format = VK_FORMAT_ASTC_8x6_SRGB_BLOCK;
    out->block_w = 8; out->block_h = 6; out->block_bytes = 16; out->is_compressed = true; out->is_srgb = true;
    return true;
  case 194u: /* ASTC_8x8_sRGB */
    out->vk_format = VK_FORMAT_ASTC_8x8_SRGB_BLOCK;
    out->block_w = 8; out->block_h = 8; out->block_bytes = 16; out->is_compressed = true; out->is_srgb = true;
    return true;
  case 195u: /* ASTC_10x5_sRGB */
    out->vk_format = VK_FORMAT_ASTC_10x5_SRGB_BLOCK;
    out->block_w = 10; out->block_h = 5; out->block_bytes = 16; out->is_compressed = true; out->is_srgb = true;
    return true;
  case 196u: /* ASTC_10x6_sRGB */
    out->vk_format = VK_FORMAT_ASTC_10x6_SRGB_BLOCK;
    out->block_w = 10; out->block_h = 6; out->block_bytes = 16; out->is_compressed = true; out->is_srgb = true;
    return true;
  case 197u: /* ASTC_10x8_sRGB */
    out->vk_format = VK_FORMAT_ASTC_10x8_SRGB_BLOCK;
    out->block_w = 10; out->block_h = 8; out->block_bytes = 16; out->is_compressed = true; out->is_srgb = true;
    return true;
  case 198u: /* ASTC_10x10_sRGB */
    out->vk_format = VK_FORMAT_ASTC_10x10_SRGB_BLOCK;
    out->block_w = 10; out->block_h = 10; out->block_bytes = 16; out->is_compressed = true; out->is_srgb = true;
    return true;
  case 199u: /* ASTC_12x10_sRGB */
    out->vk_format = VK_FORMAT_ASTC_12x10_SRGB_BLOCK;
    out->block_w = 12; out->block_h = 10; out->block_bytes = 16; out->is_compressed = true; out->is_srgb = true;
    return true;
  case 200u: /* ASTC_12x12_sRGB */
    out->vk_format = VK_FORMAT_ASTC_12x12_SRGB_BLOCK;
    out->block_w = 12; out->block_h = 12; out->block_bytes = 16; out->is_compressed = true; out->is_srgb = true;
    return true;
  case 204u: /* ASTC_4x4_LDR */
    out->vk_format = VK_FORMAT_ASTC_4x4_UNORM_BLOCK;
    out->block_w = 4; out->block_h = 4; out->block_bytes = 16; out->is_compressed = true;
    return true;
  case 205u: /* ASTC_5x4_LDR */
    out->vk_format = VK_FORMAT_ASTC_5x4_UNORM_BLOCK;
    out->block_w = 5; out->block_h = 4; out->block_bytes = 16; out->is_compressed = true;
    return true;
  case 206u: /* ASTC_5x5_LDR */
    out->vk_format = VK_FORMAT_ASTC_5x5_UNORM_BLOCK;
    out->block_w = 5; out->block_h = 5; out->block_bytes = 16; out->is_compressed = true;
    return true;
  case 207u: /* ASTC_6x5_LDR */
    out->vk_format = VK_FORMAT_ASTC_6x5_UNORM_BLOCK;
    out->block_w = 6; out->block_h = 5; out->block_bytes = 16; out->is_compressed = true;
    return true;
  case 208u: /* ASTC_6x6_LDR */
    out->vk_format = VK_FORMAT_ASTC_6x6_UNORM_BLOCK;
    out->block_w = 6; out->block_h = 6; out->block_bytes = 16; out->is_compressed = true;
    return true;
  case 210u: /* ASTC_8x5_LDR */
    out->vk_format = VK_FORMAT_ASTC_8x5_UNORM_BLOCK;
    out->block_w = 8; out->block_h = 5; out->block_bytes = 16; out->is_compressed = true;
    return true;
  case 211u: /* ASTC_8x6_LDR */
    out->vk_format = VK_FORMAT_ASTC_8x6_UNORM_BLOCK;
    out->block_w = 8; out->block_h = 6; out->block_bytes = 16; out->is_compressed = true;
    return true;
  case 212u: /* ASTC_8x8_LDR */
    out->vk_format = VK_FORMAT_ASTC_8x8_UNORM_BLOCK;
    out->block_w = 8; out->block_h = 8; out->block_bytes = 16; out->is_compressed = true;
    return true;
  case 213u: /* ASTC_10x5_LDR */
    out->vk_format = VK_FORMAT_ASTC_10x5_UNORM_BLOCK;
    out->block_w = 10; out->block_h = 5; out->block_bytes = 16; out->is_compressed = true;
    return true;
  case 214u: /* ASTC_10x6_LDR */
    out->vk_format = VK_FORMAT_ASTC_10x6_UNORM_BLOCK;
    out->block_w = 10; out->block_h = 6; out->block_bytes = 16; out->is_compressed = true;
    return true;
  case 215u: /* ASTC_10x8_LDR */
    out->vk_format = VK_FORMAT_ASTC_10x8_UNORM_BLOCK;
    out->block_w = 10; out->block_h = 8; out->block_bytes = 16; out->is_compressed = true;
    return true;
  case 216u: /* ASTC_10x10_LDR */
    out->vk_format = VK_FORMAT_ASTC_10x10_UNORM_BLOCK;
    out->block_w = 10; out->block_h = 10; out->block_bytes = 16; out->is_compressed = true;
    return true;
  case 217u: /* ASTC_12x10_LDR */
    out->vk_format = VK_FORMAT_ASTC_12x10_UNORM_BLOCK;
    out->block_w = 12; out->block_h = 10; out->block_bytes = 16; out->is_compressed = true;
    return true;
  case 218u: /* ASTC_12x12_LDR */
    out->vk_format = VK_FORMAT_ASTC_12x12_UNORM_BLOCK;
    out->block_w = 12; out->block_h = 12; out->block_bytes = 16; out->is_compressed = true;
    return true;

  /* Depth & Stencil formats */
  case 250u: /* Depth16Unorm */
    out->vk_format = VK_FORMAT_D16_UNORM;
    out->block_bytes = 2;
    out->aspect_mask = VK_IMAGE_ASPECT_DEPTH_BIT;
    out->is_depth = true;
    return true;
  case 252u: /* Depth32Float */
    out->vk_format = VK_FORMAT_D32_SFLOAT;
    out->block_bytes = 4;
    out->aspect_mask = VK_IMAGE_ASPECT_DEPTH_BIT;
    out->is_depth = true;
    return true;
  case 253u: /* Stencil8 */
    out->vk_format = fallback_s8_to_d24s8 ? VK_FORMAT_D24_UNORM_S8_UINT : VK_FORMAT_S8_UINT;
    out->block_bytes = 1;
    out->aspect_mask = VK_IMAGE_ASPECT_STENCIL_BIT;
    out->is_stencil = true;
    out->is_s8_fallback_d24s8 = fallback_s8_to_d24s8;
    return true;
  case 255u: /* Depth24Unorm_Stencil8 */
    out->vk_format = fallback_d32s8 ? VK_FORMAT_D32_SFLOAT_S8_UINT : VK_FORMAT_D24_UNORM_S8_UINT;
    out->block_bytes = fallback_d32s8 ? 8 : 4;
    out->aspect_mask = VK_IMAGE_ASPECT_DEPTH_BIT | VK_IMAGE_ASPECT_STENCIL_BIT;
    out->is_depth = true;
    out->is_stencil = true;
    return true;
  case 260u: /* Depth32Float_Stencil8 */
    out->vk_format = fallback_d24s8 ? VK_FORMAT_D24_UNORM_S8_UINT : VK_FORMAT_D32_SFLOAT_S8_UINT;
    out->block_bytes = fallback_d24s8 ? 4 : 8;
    out->aspect_mask = VK_IMAGE_ASPECT_DEPTH_BIT | VK_IMAGE_ASPECT_STENCIL_BIT;
    out->is_depth = true;
    out->is_stencil = true;
    out->is_d32s8_fallback_d24s8 = fallback_d24s8;
    return true;

  /* Apple XR10 extended-range sRGB formats (backed by RGBA16_SFLOAT stand-in). */
  case MTL_FMT_BGRA10_XR:
    out->vk_format = VK_FORMAT_R16G16B16A16_SFLOAT;
    out->block_bytes = 8;
    out->is_xr10 = true;
    return true;
  case MTL_FMT_BGRA10_XR_SRGB:
    out->vk_format = VK_FORMAT_R16G16B16A16_SFLOAT;
    out->block_bytes = 8;
    out->is_srgb = true;
    out->is_xr10 = true;
    return true;
  case MTL_FMT_BGR10_XR:
    out->vk_format = VK_FORMAT_R16G16B16A16_SFLOAT;
    out->block_bytes = 4;
    out->is_xr10 = true;
    return true;
  case MTL_FMT_BGR10_XR_SRGB:
    out->vk_format = VK_FORMAT_R16G16B16A16_SFLOAT;
    out->block_bytes = 4;
    out->is_srgb = true;
    out->is_xr10 = true;
    return true;

  /* 2-plane YCbCr 4:2:0 formats (per-plane R8/RG8 or R16/RG16 backing). */
  case MTL_FMT_YCBCR8_420_2P:
    out->vk_format = VK_FORMAT_R8_UNORM;
    out->block_bytes = 1;
    out->is_ycbcr_2p = true;
    out->plane1_vk_format = VK_FORMAT_R8G8_UNORM;
    out->plane1_block_bytes = 2;
    return true;
  case MTL_FMT_YCBCR10_420_2P:
    out->vk_format = VK_FORMAT_R16_UNORM;
    out->block_bytes = 2;
    out->is_ycbcr_2p = true;
    out->plane1_vk_format = VK_FORMAT_R16G16_UNORM;
    out->plane1_block_bytes = 4;
    return true;
  default:
    return false;
  }
}

bool kido_vk_map_pixel_format(uint32_t mtl_format, bool fallback_d32s8, kido_vk_pixfmt_t *out) {
  return kido_vk_map_pixel_format_ex(mtl_format,
                                     fallback_d32s8 ? KIDO_VK_FMT_FALLBACK_D32S8 : 0u,
                                     out);
}

void kido_vk_f32_to_d24_unorm(const uint8_t *src_f32, uint8_t *dst_d24, uint32_t count) {
  for (uint32_t i = 0u; i < count; i++) {
    float f = 0.0f;
    memcpy(&f, src_f32 + (size_t)i * 4u, 4u);
    if (!isfinite(f) || f <= 0.0f) {
      f = 0.0f;
    } else if (f >= 1.0f) {
      f = 1.0f;
    }
    uint32_t d24 = (uint32_t)((double)f * 16777215.0 + 0.5);
    if (d24 > 0x00FFFFFFu) d24 = 0x00FFFFFFu;
    memcpy(dst_d24 + (size_t)i * 4u, &d24, 4u);
  }
}

void kido_vk_d24_unorm_to_f32(const uint8_t *src_d24, uint8_t *dst_f32, uint32_t count) {
  for (uint32_t i = 0u; i < count; i++) {
    uint32_t raw = 0u;
    memcpy(&raw, src_d24 + (size_t)i * 4u, 4u);
    float f = (float)(raw & 0x00FFFFFFu) / 16777215.0f;
    memcpy(dst_f32 + (size_t)i * 4u, &f, 4u);
  }
}

bool kido_vk_map_vertex_format(uint32_t mtl_vfmt, VkFormat *out) {
  switch (mtl_vfmt) {
  case 1u:  *out = VK_FORMAT_R8G8_UINT; return true;
  case 2u:  *out = VK_FORMAT_R8G8B8_UINT; return true;
  case 3u:  *out = VK_FORMAT_R8G8B8A8_UINT; return true;
  case 4u:  *out = VK_FORMAT_R8G8_SINT; return true;
  case 5u:  *out = VK_FORMAT_R8G8B8_SINT; return true;
  case 6u:  *out = VK_FORMAT_R8G8B8A8_SINT; return true;
  case 7u:  *out = VK_FORMAT_R8G8_UNORM; return true;
  case 8u:  *out = VK_FORMAT_R8G8B8_UNORM; return true;
  case 9u:  *out = VK_FORMAT_R8G8B8A8_UNORM; return true;
  case 10u: *out = VK_FORMAT_R8G8_SNORM; return true;
  case 11u: *out = VK_FORMAT_R8G8B8_SNORM; return true;
  case 12u: *out = VK_FORMAT_R8G8B8A8_SNORM; return true;
  case 13u: *out = VK_FORMAT_R16G16_UINT; return true;
  case 14u: *out = VK_FORMAT_R16G16B16_UINT; return true;
  case 15u: *out = VK_FORMAT_R16G16B16A16_UINT; return true;
  case 16u: *out = VK_FORMAT_R16G16_SINT; return true;
  case 17u: *out = VK_FORMAT_R16G16B16_SINT; return true;
  case 18u: *out = VK_FORMAT_R16G16B16A16_SINT; return true;
  case 19u: *out = VK_FORMAT_R16G16_UNORM; return true;
  case 20u: *out = VK_FORMAT_R16G16B16_UNORM; return true;
  case 21u: *out = VK_FORMAT_R16G16B16A16_UNORM; return true;
  case 22u: *out = VK_FORMAT_R16G16_SNORM; return true;
  case 23u: *out = VK_FORMAT_R16G16B16_SNORM; return true;
  case 24u: *out = VK_FORMAT_R16G16B16A16_SNORM; return true;
  case 25u: *out = VK_FORMAT_R16G16_SFLOAT; return true;
  case 26u: *out = VK_FORMAT_R16G16B16_SFLOAT; return true;
  case 27u: *out = VK_FORMAT_R16G16B16A16_SFLOAT; return true;
  case 28u: *out = VK_FORMAT_R32_SFLOAT; return true;
  case 29u: *out = VK_FORMAT_R32G32_SFLOAT; return true;
  case 30u: *out = VK_FORMAT_R32G32B32_SFLOAT; return true;
  case 31u: *out = VK_FORMAT_R32G32B32A32_SFLOAT; return true;
  case 32u: *out = VK_FORMAT_R32_SINT; return true;
  case 33u: *out = VK_FORMAT_R32G32_SINT; return true;
  case 34u: *out = VK_FORMAT_R32G32B32_SINT; return true;
  case 35u: *out = VK_FORMAT_R32G32B32A32_SINT; return true;
  case 36u: *out = VK_FORMAT_R32_UINT; return true;
  case 37u: *out = VK_FORMAT_R32G32_UINT; return true;
  case 38u: *out = VK_FORMAT_R32G32B32_UINT; return true;
  case 39u: *out = VK_FORMAT_R32G32B32A32_UINT; return true;
  case 40u: *out = VK_FORMAT_A2B10G10R10_SNORM_PACK32; return true;
  case 41u: *out = VK_FORMAT_A2B10G10R10_UNORM_PACK32; return true;
  case 42u: *out = VK_FORMAT_B8G8R8A8_UNORM; return true;
  case 45u: *out = VK_FORMAT_R8_UINT; return true;
  case 46u: *out = VK_FORMAT_R8_SINT; return true;
  case 47u: *out = VK_FORMAT_R8_UNORM; return true;
  case 48u: *out = VK_FORMAT_R8_SNORM; return true;
  case 49u: *out = VK_FORMAT_R16_UINT; return true;
  case 50u: *out = VK_FORMAT_R16_SINT; return true;
  case 51u: *out = VK_FORMAT_R16_UNORM; return true;
  case 52u: *out = VK_FORMAT_R16_SNORM; return true;
  case 53u: *out = VK_FORMAT_R16_SFLOAT; return true;
  case 54u: *out = VK_FORMAT_B10G11R11_UFLOAT_PACK32; return true;
  case 55u: *out = VK_FORMAT_E5B9G9R9_UFLOAT_PACK32; return true;
  default:
    return false;
  }
}

uint32_t kido_vk_vertex_format_size(uint32_t mtl_vfmt) {
  switch (mtl_vfmt) {
  case 45u: case 46u: case 47u: case 48u:
    return 1u;
  case 1u: case 4u: case 7u: case 10u:
  case 49u: case 50u: case 51u: case 52u: case 53u:
    return 2u;
  case 2u: case 5u: case 8u: case 11u:
    return 3u;
  case 3u: case 6u: case 9u: case 12u:
  case 13u: case 16u: case 19u: case 22u: case 25u:
  case 28u: case 32u: case 36u:
  case 40u: case 41u: case 42u: case 54u: case 55u:
    return 4u;
  case 14u: case 17u: case 20u: case 23u: case 26u:
    return 6u;
  case 15u: case 18u: case 21u: case 24u: case 27u:
  case 29u: case 33u: case 37u:
    return 8u;
  case 30u: case 34u: case 38u:
    return 12u;
  case 31u: case 35u: case 39u:
    return 16u;
  default:
    return 0u;
  }
}

uint32_t kido_vk_aspect_block_bytes(const kido_vk_pixfmt_t *pf, VkImageAspectFlags aspect) {
  if (!pf) return 0u;
  if (pf->is_depth && pf->is_stencil) {
    if (aspect == VK_IMAGE_ASPECT_STENCIL_BIT) return 1u;
    if (aspect == VK_IMAGE_ASPECT_DEPTH_BIT) return 4u;
  } else if (pf->is_stencil) {
    return 1u;
  }
  return pf->block_bytes;
}

uint32_t kido_vk_backing_block_bytes(const kido_vk_pixfmt_t *pf) {
  if (!pf) return 0u;
  if (pf->is_a8_swizzle) return 4u;
  if (pf->is_xr10) return 8u;
  return pf->block_bytes;
}

VkComponentMapping kido_vk_a8_swizzle(void) {
  VkComponentMapping m = {
      .r = VK_COMPONENT_SWIZZLE_ZERO,
      .g = VK_COMPONENT_SWIZZLE_ZERO,
      .b = VK_COMPONENT_SWIZZLE_ZERO,
      .a = VK_COMPONENT_SWIZZLE_A,
  };
  return m;
}

static uint32_t spv_compressed_format_class(VkFormat fmt) {
  switch (fmt) {
  case VK_FORMAT_BC1_RGBA_UNORM_BLOCK:
  case VK_FORMAT_BC1_RGBA_SRGB_BLOCK:
    return 1u;
  case VK_FORMAT_BC2_UNORM_BLOCK:
  case VK_FORMAT_BC2_SRGB_BLOCK:
    return 2u;
  case VK_FORMAT_BC3_UNORM_BLOCK:
  case VK_FORMAT_BC3_SRGB_BLOCK:
    return 3u;
  case VK_FORMAT_BC4_UNORM_BLOCK:
  case VK_FORMAT_BC4_SNORM_BLOCK:
    return 4u;
  case VK_FORMAT_BC5_UNORM_BLOCK:
  case VK_FORMAT_BC5_SNORM_BLOCK:
    return 5u;
  case VK_FORMAT_BC6H_SFLOAT_BLOCK:
  case VK_FORMAT_BC6H_UFLOAT_BLOCK:
    return 6u;
  case VK_FORMAT_BC7_UNORM_BLOCK:
  case VK_FORMAT_BC7_SRGB_BLOCK:
    return 7u;
  case VK_FORMAT_ETC2_R8G8B8A8_UNORM_BLOCK:
  case VK_FORMAT_ETC2_R8G8B8A8_SRGB_BLOCK:
    return 8u;
  case VK_FORMAT_ASTC_4x4_UNORM_BLOCK:
  case VK_FORMAT_ASTC_4x4_SRGB_BLOCK:
    return 9u;
  case VK_FORMAT_ASTC_8x8_UNORM_BLOCK:
  case VK_FORMAT_ASTC_8x8_SRGB_BLOCK:
    return 10u;
  case VK_FORMAT_ASTC_5x4_UNORM_BLOCK:
  case VK_FORMAT_ASTC_5x4_SRGB_BLOCK:
    return 11u;
  case VK_FORMAT_ASTC_5x5_UNORM_BLOCK:
  case VK_FORMAT_ASTC_5x5_SRGB_BLOCK:
    return 12u;
  case VK_FORMAT_ASTC_6x5_UNORM_BLOCK:
  case VK_FORMAT_ASTC_6x5_SRGB_BLOCK:
    return 13u;
  case VK_FORMAT_ASTC_6x6_UNORM_BLOCK:
  case VK_FORMAT_ASTC_6x6_SRGB_BLOCK:
    return 14u;
  case VK_FORMAT_ASTC_8x5_UNORM_BLOCK:
  case VK_FORMAT_ASTC_8x5_SRGB_BLOCK:
    return 15u;
  case VK_FORMAT_ASTC_8x6_UNORM_BLOCK:
  case VK_FORMAT_ASTC_8x6_SRGB_BLOCK:
    return 16u;
  case VK_FORMAT_ASTC_10x5_UNORM_BLOCK:
  case VK_FORMAT_ASTC_10x5_SRGB_BLOCK:
    return 17u;
  case VK_FORMAT_ASTC_10x6_UNORM_BLOCK:
  case VK_FORMAT_ASTC_10x6_SRGB_BLOCK:
    return 18u;
  case VK_FORMAT_ASTC_10x8_UNORM_BLOCK:
  case VK_FORMAT_ASTC_10x8_SRGB_BLOCK:
    return 19u;
  case VK_FORMAT_ASTC_10x10_UNORM_BLOCK:
  case VK_FORMAT_ASTC_10x10_SRGB_BLOCK:
    return 20u;
  case VK_FORMAT_ASTC_12x10_UNORM_BLOCK:
  case VK_FORMAT_ASTC_12x10_SRGB_BLOCK:
    return 21u;
  case VK_FORMAT_ASTC_12x12_UNORM_BLOCK:
  case VK_FORMAT_ASTC_12x12_SRGB_BLOCK:
    return 22u;
  default:
    return 0u;
  }
}

bool kido_vk_formats_view_compatible(const kido_vk_pixfmt_t *parent, const kido_vk_pixfmt_t *view) {
  if (!parent || !view) return false;
  if (parent->is_a8_swizzle != view->is_a8_swizzle) return false;
  if (parent->vk_format == view->vk_format) return true;
  if (parent->is_depth || parent->is_stencil || view->is_depth || view->is_stencil) return false;
  if (parent->is_compressed != view->is_compressed) return false;
  if (parent->is_compressed) {
    uint32_t pc = spv_compressed_format_class(parent->vk_format);
    uint32_t vc = spv_compressed_format_class(view->vk_format);
    return pc != 0u && pc == vc;
  }
  return parent->block_w == 1u && parent->block_h == 1u &&
         view->block_w == 1u && view->block_h == 1u &&
         parent->block_bytes == view->block_bytes && parent->block_bytes > 0u;
}

bool kido_vk_iosurf_alias_compatible(const kido_vk_pixfmt_t *backing_pf,
                                     VkImageType backing_img_type,
                                     bool backing_cube_compat,
                                     bool backing_mutable_format,
                                     uint32_t backing_array_layers,
                                     uint32_t backing_sample_count,
                                     bool has_image_cube_array,
                                     uint32_t backing_sw_bc,
                                     uint32_t backing_sw_astc,
                                     const kido_vk_pixfmt_t *alias_pf,
                                     VkImageType alias_img_type,
                                     VkImageViewType alias_view_type,
                                     uint32_t alias_sw_bc,
                                     uint32_t alias_sw_astc) {
  if (!backing_pf || !alias_pf) return false;
  if (alias_img_type != backing_img_type) return false;
  uint32_t layers = backing_array_layers ? backing_array_layers : 1u;
  uint32_t samples = backing_sample_count ? backing_sample_count : 1u;
  if (samples > 1u &&
      alias_view_type != VK_IMAGE_VIEW_TYPE_2D &&
      alias_view_type != VK_IMAGE_VIEW_TYPE_2D_ARRAY) {
    return false;
  }
  switch (alias_view_type) {
  case VK_IMAGE_VIEW_TYPE_1D:
    if (backing_img_type != VK_IMAGE_TYPE_1D || layers != 1u) return false;
    break;
  case VK_IMAGE_VIEW_TYPE_1D_ARRAY:
    if (backing_img_type != VK_IMAGE_TYPE_1D) return false;
    break;
  case VK_IMAGE_VIEW_TYPE_2D:
    if (backing_img_type != VK_IMAGE_TYPE_2D || layers != 1u) return false;
    break;
  case VK_IMAGE_VIEW_TYPE_2D_ARRAY:
    if (backing_img_type != VK_IMAGE_TYPE_2D) return false;
    break;
  case VK_IMAGE_VIEW_TYPE_3D:
    if (backing_img_type != VK_IMAGE_TYPE_3D || layers != 1u) return false;
    break;
  case VK_IMAGE_VIEW_TYPE_CUBE:
    if (backing_img_type != VK_IMAGE_TYPE_2D || !backing_cube_compat || layers != 6u) {
      return false;
    }
    break;
  case VK_IMAGE_VIEW_TYPE_CUBE_ARRAY:
    if (backing_img_type != VK_IMAGE_TYPE_2D || !backing_cube_compat ||
        !has_image_cube_array || layers < 6u || (layers % 6u) != 0u) {
      return false;
    }
    break;
  default:
    return false;
  }
  if (alias_sw_bc != backing_sw_bc || alias_sw_astc != backing_sw_astc) return false;
  if (alias_pf->is_ycbcr_2p != backing_pf->is_ycbcr_2p ||
      alias_pf->is_xr10 != backing_pf->is_xr10 ||
      alias_pf->is_depth != backing_pf->is_depth ||
      alias_pf->is_stencil != backing_pf->is_stencil ||
      alias_pf->is_d32s8_fallback_d24s8 != backing_pf->is_d32s8_fallback_d24s8 ||
      alias_pf->is_s8_fallback_d24s8 != backing_pf->is_s8_fallback_d24s8) {
    return false;
  }
  if (alias_pf->vk_format != backing_pf->vk_format && !backing_mutable_format) {
    return false;
  }
  return kido_vk_formats_view_compatible(backing_pf, alias_pf);
}

uint64_t kido_vk_random_u64(void) {
  uint64_t val = 0ULL;
  bool got = false;
#if defined(__APPLE__)
  arc4random_buf(&val, sizeof(val));
  got = true;
#elif defined(__linux__) && defined(SYS_getrandom)
  uint8_t *p = (uint8_t *)&val;
  size_t done = 0u;
  while (done < sizeof(val)) {
    long r = syscall(SYS_getrandom, p + done, sizeof(val) - done, 0u);
    if (r < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (r == 0) break;
    done += (size_t)r;
  }
  got = (done == sizeof(val));
#endif
  if (!got) {
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
      uint8_t *p = (uint8_t *)&val;
      size_t done = 0u;
      while (done < sizeof(val)) {
        ssize_t r = read(fd, p + done, sizeof(val) - done);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        done += (size_t)r;
      }
      close(fd);
      got = (done == sizeof(val));
    }
  }
  if (!got) {
    struct timespec ts = {0, 0};
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t x = ((uint64_t)ts.tv_sec << 32) ^ (uint64_t)ts.tv_nsec ^
                 ((uint64_t)(uintptr_t)&val) ^ ((uint64_t)getpid() << 16);
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    val = x ^ (x >> 31);
  }
  return val ? val : 0x9e3779b97f4a7c15ULL;
}


bool kido_vk_map_texture_type(uint32_t mtl_type, VkImageType *out_img_type, VkImageViewType *out_view_type) {
  switch (mtl_type) {
  case 0u: /* 1D */
    *out_img_type = VK_IMAGE_TYPE_1D;
    *out_view_type = VK_IMAGE_VIEW_TYPE_1D;
    return true;
  case 1u: /* 1DArray */
    *out_img_type = VK_IMAGE_TYPE_1D;
    *out_view_type = VK_IMAGE_VIEW_TYPE_1D_ARRAY;
    return true;
  case 2u: /* 2D */
  case 4u: /* 2DMultisample */
    *out_img_type = VK_IMAGE_TYPE_2D;
    *out_view_type = VK_IMAGE_VIEW_TYPE_2D;
    return true;
  case 3u: /* 2DArray */
  case 8u: /* 2DMultisampleArray */
    *out_img_type = VK_IMAGE_TYPE_2D;
    *out_view_type = VK_IMAGE_VIEW_TYPE_2D_ARRAY;
    return true;
  case 5u: /* Cube */
    *out_img_type = VK_IMAGE_TYPE_2D;
    *out_view_type = VK_IMAGE_VIEW_TYPE_CUBE;
    return true;
  case 6u: /* CubeArray */
    *out_img_type = VK_IMAGE_TYPE_2D;
    *out_view_type = VK_IMAGE_VIEW_TYPE_CUBE_ARRAY;
    return true;
  case 7u: /* 3D */
    *out_img_type = VK_IMAGE_TYPE_3D;
    *out_view_type = VK_IMAGE_VIEW_TYPE_3D;
    return true;
  default:
    return false;
  }
}

VkComponentSwizzle kido_vk_map_swizzle(uint8_t mtl_swizzle) {
  switch (mtl_swizzle) {
  case 0u: return VK_COMPONENT_SWIZZLE_ZERO;
  case 1u: return VK_COMPONENT_SWIZZLE_ONE;
  case 2u: return VK_COMPONENT_SWIZZLE_R;
  case 3u: return VK_COMPONENT_SWIZZLE_G;
  case 4u: return VK_COMPONENT_SWIZZLE_B;
  case 5u: return VK_COMPONENT_SWIZZLE_A;
  default: return VK_COMPONENT_SWIZZLE_IDENTITY;
  }
}

static VkComponentSwizzle resolve_swizzle_channel(VkComponentMapping parent,
                                                  VkComponentSwizzle ch,
                                                  VkComponentSwizzle slot_id) {
  if (ch == VK_COMPONENT_SWIZZLE_IDENTITY) ch = slot_id;
  switch (ch) {
  case VK_COMPONENT_SWIZZLE_ZERO: return VK_COMPONENT_SWIZZLE_ZERO;
  case VK_COMPONENT_SWIZZLE_ONE:  return VK_COMPONENT_SWIZZLE_ONE;
  case VK_COMPONENT_SWIZZLE_R:
    return (parent.r == VK_COMPONENT_SWIZZLE_IDENTITY) ? VK_COMPONENT_SWIZZLE_R : parent.r;
  case VK_COMPONENT_SWIZZLE_G:
    return (parent.g == VK_COMPONENT_SWIZZLE_IDENTITY) ? VK_COMPONENT_SWIZZLE_G : parent.g;
  case VK_COMPONENT_SWIZZLE_B:
    return (parent.b == VK_COMPONENT_SWIZZLE_IDENTITY) ? VK_COMPONENT_SWIZZLE_B : parent.b;
  case VK_COMPONENT_SWIZZLE_A:
    return (parent.a == VK_COMPONENT_SWIZZLE_IDENTITY) ? VK_COMPONENT_SWIZZLE_A : parent.a;
  default:
    return slot_id;
  }
}

VkComponentMapping kido_vk_compose_swizzle(VkComponentMapping parent, VkComponentMapping child) {
  VkComponentMapping out;
  out.r = resolve_swizzle_channel(parent, child.r, VK_COMPONENT_SWIZZLE_R);
  out.g = resolve_swizzle_channel(parent, child.g, VK_COMPONENT_SWIZZLE_G);
  out.b = resolve_swizzle_channel(parent, child.b, VK_COMPONENT_SWIZZLE_B);
  out.a = resolve_swizzle_channel(parent, child.a, VK_COMPONENT_SWIZZLE_A);
  return out;
}

bool kido_vk_swizzle_is_identity(VkComponentMapping m) {
  return (m.r == VK_COMPONENT_SWIZZLE_IDENTITY || m.r == VK_COMPONENT_SWIZZLE_R) &&
         (m.g == VK_COMPONENT_SWIZZLE_IDENTITY || m.g == VK_COMPONENT_SWIZZLE_G) &&
         (m.b == VK_COMPONENT_SWIZZLE_IDENTITY || m.b == VK_COMPONENT_SWIZZLE_B) &&
         (m.a == VK_COMPONENT_SWIZZLE_IDENTITY || m.a == VK_COMPONENT_SWIZZLE_A);
}

static uint16_t kido_f32_to_f16(float f) {
  uint32_t u = 0u;
  memcpy(&u, &f, 4u);
  uint32_t sign = (u >> 16) & 0x8000u;
  uint32_t exp = (u >> 23) & 0xFFu;
  uint32_t frac = u & 0x007FFFFFu;
  if (exp == 0xFFu) {
    if (frac != 0u) return (uint16_t)(sign | 0x7E00u | (frac >> 13));
    return (uint16_t)(sign | 0x7C00u);
  }
  int32_t hexp = (int32_t)exp - 127 + 15;
  if (hexp >= 31) return (uint16_t)(sign | 0x7C00u);
  if (hexp <= 0) {
    if (hexp < -10) return (uint16_t)sign;
    uint32_t mant = frac | 0x00800000u;
    uint32_t shift = (uint32_t)(14 - hexp);
    uint32_t half_bit = 1u << (shift - 1u);
    uint32_t out_f = mant >> shift;
    if ((mant & (half_bit - 1u)) != 0u || (out_f & 1u) != 0u) {
      if (mant & half_bit) out_f++;
    }
    return (uint16_t)(sign | out_f);
  }
  uint32_t round_bits = frac & 0x1FFFu;
  uint32_t out_f = frac >> 13;
  if (round_bits > 0x1000u || (round_bits == 0x1000u && (out_f & 1u) != 0u)) {
    out_f++;
    if (out_f == 0x0400u) {
      out_f = 0u;
      hexp++;
      if (hexp >= 31) return (uint16_t)(sign | 0x7C00u);
    }
  }
  return (uint16_t)(sign | ((uint32_t)hexp << 10) | out_f);
}

static float kido_f16_to_f32(uint16_t h) {
  uint32_t sign = ((uint32_t)h & 0x8000u) << 16;
  uint32_t exp = (h >> 10) & 0x1Fu;
  uint32_t frac = h & 0x03FFu;
  uint32_t u = 0u;
  if (exp == 0u) {
    if (frac == 0u) {
      u = sign;
    } else {
      int32_t e = -14;
      while ((frac & 0x0400u) == 0u) {
        frac <<= 1;
        e--;
      }
      frac &= 0x03FFu;
      u = sign | ((uint32_t)(e + 127) << 23) | (frac << 13);
    }
  } else if (exp == 31u) {
    u = sign | 0x7F800000u | (frac << 13);
  } else {
    u = sign | ((exp + 112u) << 23) | (frac << 13);
  }
  float f = 0.0f;
  memcpy(&f, &u, 4u);
  return f;
}

static float xr10_srgb_to_linear(float v) {
  float a = fabsf(v);
  float lin = (a <= 0.04045f) ? (a / 12.92f) : powf((a + 0.055f) / 1.055f, 2.4f);
  return (v < 0.0f) ? -lin : lin;
}

static float xr10_linear_to_srgb(float v) {
  float a = fabsf(v);
  float s = (a <= 0.0031308f) ? (a * 12.92f) : (1.055f * powf(a, 1.0f / 2.4f) - 0.055f);
  return (v < 0.0f) ? -s : s;
}

static inline float xr10_raw_to_float(uint32_t raw10, bool is_srgb) {
  float v = ((float)raw10 - 384.0f) / 510.0f;
  return is_srgb ? xr10_srgb_to_linear(v) : v;
}

static inline uint32_t xr10_float_to_raw(float v, bool is_srgb) {
  if (!isfinite(v)) v = 0.0f;
  float enc = is_srgb ? xr10_linear_to_srgb(v) : v;
  float scaled = enc * 510.0f + 384.0f;
  if (scaled <= 0.0f) return 0u;
  if (scaled >= 1023.0f) return 1023u;
  return (uint32_t)(scaled + 0.5f);
}

void kido_vk_xr10_to_rgba16f(uint32_t mtl_format,
                             const uint8_t *src,
                             uint16_t *dst_rgba16f,
                             uint32_t pixel_count) {
  bool is_srgb = (mtl_format == MTL_FMT_BGR10_XR_SRGB || mtl_format == MTL_FMT_BGRA10_XR_SRGB);
  bool is_bgra = (mtl_format == MTL_FMT_BGRA10_XR || mtl_format == MTL_FMT_BGRA10_XR_SRGB);
  for (uint32_t i = 0u; i < pixel_count; i++) {
    float r = 0.0f, g = 0.0f, b = 0.0f, a = 1.0f;
    if (is_bgra) {
      uint16_t raw[4];
      memcpy(raw, src + (size_t)i * 8u, 8u);
      b = xr10_raw_to_float((uint32_t)(raw[0] >> 6) & 0x3FFu, is_srgb);
      g = xr10_raw_to_float((uint32_t)(raw[1] >> 6) & 0x3FFu, is_srgb);
      r = xr10_raw_to_float((uint32_t)(raw[2] >> 6) & 0x3FFu, is_srgb);
      a = xr10_raw_to_float((uint32_t)(raw[3] >> 6) & 0x3FFu, false);
    } else {
      uint32_t px = 0u;
      memcpy(&px, src + (size_t)i * 4u, 4u);
      b = xr10_raw_to_float(px & 0x3FFu, is_srgb);
      g = xr10_raw_to_float((px >> 10) & 0x3FFu, is_srgb);
      r = xr10_raw_to_float((px >> 20) & 0x3FFu, is_srgb);
      a = 1.0f;
    }
    dst_rgba16f[i * 4u + 0u] = kido_f32_to_f16(r);
    dst_rgba16f[i * 4u + 1u] = kido_f32_to_f16(g);
    dst_rgba16f[i * 4u + 2u] = kido_f32_to_f16(b);
    dst_rgba16f[i * 4u + 3u] = kido_f32_to_f16(a);
  }
}

void kido_vk_rgba16f_to_xr10(uint32_t mtl_format,
                             const uint16_t *src_rgba16f,
                             uint8_t *dst,
                             uint32_t pixel_count) {
  bool is_srgb = (mtl_format == MTL_FMT_BGR10_XR_SRGB || mtl_format == MTL_FMT_BGRA10_XR_SRGB);
  bool is_bgra = (mtl_format == MTL_FMT_BGRA10_XR || mtl_format == MTL_FMT_BGRA10_XR_SRGB);
  for (uint32_t i = 0u; i < pixel_count; i++) {
    float r = kido_f16_to_f32(src_rgba16f[i * 4u + 0u]);
    float g = kido_f16_to_f32(src_rgba16f[i * 4u + 1u]);
    float b = kido_f16_to_f32(src_rgba16f[i * 4u + 2u]);
    float a = kido_f16_to_f32(src_rgba16f[i * 4u + 3u]);
    uint32_t rb = xr10_float_to_raw(b, is_srgb);
    uint32_t rg = xr10_float_to_raw(g, is_srgb);
    uint32_t rr = xr10_float_to_raw(r, is_srgb);
    if (is_bgra) {
      uint32_t ra = xr10_float_to_raw(a, false);
      uint16_t raw[4] = {
          (uint16_t)(rb << 6),
          (uint16_t)(rg << 6),
          (uint16_t)(rr << 6),
          (uint16_t)(ra << 6),
      };
      memcpy(dst + (size_t)i * 8u, raw, 8u);
    } else {
      uint32_t px = (rb & 0x3FFu) | ((rg & 0x3FFu) << 10) | ((rr & 0x3FFu) << 20) | (0x3u << 30);
      memcpy(dst + (size_t)i * 4u, &px, 4u);
    }
  }
}

