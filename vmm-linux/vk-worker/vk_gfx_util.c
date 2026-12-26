/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#elif defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "vk_gfx_util.h"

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

#define SPV_MAGIC 0x07230203u
#define SPV_OP_EXTENSION 10u
#define SPV_OP_EXT_INST_IMPORT 11u
#define SPV_OP_MEMORY_MODEL 14u
#define SPV_OP_ENTRY_POINT 15u
#define SPV_OP_CAPABILITY 17u
#define SPV_OP_TYPE_IMAGE 25u
#define SPV_OP_TYPE_SAMPLER 26u
#define SPV_OP_TYPE_SAMPLED_IMAGE 27u
#define SPV_OP_TYPE_STRUCT 30u
#define SPV_OP_TYPE_POINTER 32u
#define SPV_OP_TYPE_FORWARD_POINTER 39u
#define SPV_OP_VARIABLE 59u
#define SPV_OP_DECORATE 71u
#define SPV_OP_MEMBER_DECORATE 72u
#define SPV_OP_DECORATION_GROUP 73u
#define SPV_OP_GROUP_DECORATE 74u
#define SPV_OP_GROUP_MEMBER_DECORATE 75u

#define SPV_EXEC_VERTEX 0u
#define SPV_EXEC_FRAGMENT 4u
#define SPV_EXEC_GLCOMPUTE 5u

#define SPV_ADDR_LOGICAL 0u
#define SPV_MEM_GLSL450 1u
#define SPV_MEM_VULKAN 3u

#define SPV_SC_UNIFORM_CONSTANT 0u
#define SPV_SC_INPUT 1u
#define SPV_SC_UNIFORM 2u
#define SPV_SC_OUTPUT 3u
#define SPV_SC_WORKGROUP 4u
#define SPV_SC_PRIVATE 6u
#define SPV_SC_FUNCTION 7u
#define SPV_SC_PUSH_CONSTANT 9u
#define SPV_SC_IMAGE 11u
#define SPV_SC_STORAGE_BUFFER 12u

#define SPV_DEC_BLOCK 2u
#define SPV_DEC_BUFFER_BLOCK 3u
#define SPV_DEC_NON_WRITABLE 24u
#define SPV_DEC_BINDING 33u
#define SPV_DEC_DESCRIPTOR_SET 34u
#define SPV_DEC_INPUT_ATT_INDEX 43u

#define SPV_CAP_SHADER 1u
#define SPV_CAP_CLIP_DISTANCE 32u
#define SPV_CAP_SAMPLE_RATE_SHADING 35u
#define SPV_CAP_INPUT_ATTACHMENT 40u
#define SPV_CAP_SHADER_LAYER 69u
#define SPV_CAP_STENCIL_EXPORT_EXT 5013u

#define SPV_MAX_TRACKED_IDS 131072u
#define SPV_MAX_PROBE_LEN 1024u

bool kido_vk_map_pixel_format(uint32_t mtl_format, bool fallback_d32s8, kido_vk_pixfmt_t *out) {
  memset(out, 0, sizeof(*out));
  out->mtl_format = mtl_format;
  out->block_w = 1;
  out->block_h = 1;
  out->aspect_mask = VK_IMAGE_ASPECT_COLOR_BIT;

  switch (mtl_format) {
  /* 8-bit formats */
  case 1u: /* MTLPixelFormatA8Unorm */
    out->vk_format = VK_FORMAT_R8_UNORM;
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
  case 186u: /* ASTC_4x4_sRGB */
    out->vk_format = VK_FORMAT_ASTC_4x4_SRGB_BLOCK;
    out->block_w = 4; out->block_h = 4; out->block_bytes = 16; out->is_compressed = true; out->is_srgb = true;
    return true;
  case 204u: /* ASTC_4x4_LDR */
    out->vk_format = VK_FORMAT_ASTC_4x4_UNORM_BLOCK;
    out->block_w = 4; out->block_h = 4; out->block_bytes = 16; out->is_compressed = true;
    return true;
  case 194u: /* ASTC_8x8_sRGB */
    out->vk_format = VK_FORMAT_ASTC_8x8_SRGB_BLOCK;
    out->block_w = 8; out->block_h = 8; out->block_bytes = 16; out->is_compressed = true; out->is_srgb = true;
    return true;
  case 212u: /* ASTC_8x8_LDR */
    out->vk_format = VK_FORMAT_ASTC_8x8_UNORM_BLOCK;
    out->block_w = 8; out->block_h = 8; out->block_bytes = 16; out->is_compressed = true;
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
    out->vk_format = VK_FORMAT_S8_UINT;
    out->block_bytes = 1;
    out->aspect_mask = VK_IMAGE_ASPECT_STENCIL_BIT;
    out->is_stencil = true;
    return true;
  case 255u: /* Depth24Unorm_Stencil8 */
    out->vk_format = fallback_d32s8 ? VK_FORMAT_D32_SFLOAT_S8_UINT : VK_FORMAT_D24_UNORM_S8_UINT;
    out->block_bytes = fallback_d32s8 ? 8 : 4;
    out->aspect_mask = VK_IMAGE_ASPECT_DEPTH_BIT | VK_IMAGE_ASPECT_STENCIL_BIT;
    out->is_depth = true;
    out->is_stencil = true;
    return true;
  case 260u: /* Depth32Float_Stencil8 */
    out->vk_format = VK_FORMAT_D32_SFLOAT_S8_UINT;
    out->block_bytes = 8;
    out->aspect_mask = VK_IMAGE_ASPECT_DEPTH_BIT | VK_IMAGE_ASPECT_STENCIL_BIT;
    out->is_depth = true;
    out->is_stencil = true;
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
  default:
    return 0u;
  }
}

bool kido_vk_formats_view_compatible(const kido_vk_pixfmt_t *parent, const kido_vk_pixfmt_t *view) {
  if (!parent || !view) return false;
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

bool kido_vk_validate_vertex_desc_limits(const struct kmtl_vertex_attr_desc *attrs,
                                           uint32_t num_attrs,
                                           const struct kmtl_vertex_layout_desc *layouts,
                                           uint32_t num_layouts,
                                           const VkPhysicalDeviceLimits *limits,
                                           uint32_t *out_input_buf_mask) {
  if (out_input_buf_mask) *out_input_buf_mask = 0u;
  if (num_attrs > KMTL_MAX_VERTEX_ATTRS || num_layouts > KMTL_MAX_VERTEX_LAYOUTS) {
    return false;
  }
  if (limits) {
    if (limits->maxVertexInputAttributes > 0u && num_attrs > limits->maxVertexInputAttributes) {
      return false;
    }
    if (limits->maxVertexInputBindings > 0u && num_layouts > limits->maxVertexInputBindings) {
      return false;
    }
  }
  if ((num_attrs > 0u && !attrs) || (num_layouts > 0u && !layouts)) {
    return false;
  }
  uint32_t attr_mask = 0u;
  for (uint32_t i = 0; i < num_attrs; i++) {
    VkFormat vf = VK_FORMAT_UNDEFINED;
    uint32_t fsz = kido_vk_vertex_format_size(attrs[i].format);
    if (attrs[i].attr_index >= KMTL_MAX_VERTEX_ATTRS ||
        attrs[i].buffer_index >= KMTL_MAX_BUFFER_SLOTS ||
        !kido_vk_map_vertex_format(attrs[i].format, &vf) ||
        fsz == 0u ||
        attrs[i].offset > UINT32_MAX - fsz) {
      return false;
    }
    if (limits) {
      if (limits->maxVertexInputAttributes > 0u &&
          attrs[i].attr_index >= limits->maxVertexInputAttributes) {
        return false;
      }
      if (limits->maxVertexInputAttributeOffset > 0u &&
          attrs[i].offset > limits->maxVertexInputAttributeOffset) {
        return false;
      }
    }
    uint32_t abit = 1u << attrs[i].attr_index;
    if ((attr_mask & abit) != 0u) return false;
    attr_mask |= abit;
  }
  uint32_t layout_mask = 0u;
  for (uint32_t i = 0; i < num_layouts; i++) {
    uint32_t li = layouts[i].layout_index;
    if (li >= KMTL_MAX_VERTEX_LAYOUTS || li >= KMTL_MAX_BUFFER_SLOTS ||
        layouts[i].step_function > 2u) {
      return false;
    }
    if (limits) {
      if (limits->maxVertexInputBindings > 0u && li >= limits->maxVertexInputBindings) {
        return false;
      }
      uint32_t eff_stride =
          (layouts[i].stride == KMTL_VERTEX_STRIDE_DYNAMIC || layouts[i].step_function == 0u)
              ? 0u
              : layouts[i].stride;
      if (limits->maxVertexInputBindingStride > 0u &&
          eff_stride > limits->maxVertexInputBindingStride) {
        return false;
      }
    }
    uint32_t lbit = 1u << li;
    if ((layout_mask & lbit) != 0u) return false;
    layout_mask |= lbit;
  }
  for (uint32_t i = 0; i < num_attrs; i++) {
    if ((layout_mask & (1u << attrs[i].buffer_index)) == 0u) {
      return false;
    }
  }
  if (out_input_buf_mask) *out_input_buf_mask = layout_mask;
  return true;
}

bool kido_vk_validate_vertex_desc(const struct kmtl_vertex_attr_desc *attrs,
                                    uint32_t num_attrs,
                                    const struct kmtl_vertex_layout_desc *layouts,
                                    uint32_t num_layouts,
                                    uint32_t *out_input_buf_mask) {
  return kido_vk_validate_vertex_desc_limits(attrs, num_attrs, layouts, num_layouts, NULL,
                                               out_input_buf_mask);
}

bool kido_vk_validate_draw_bounds(const struct kmtl_vertex_attr_desc *attrs,
                                    uint32_t num_attrs,
                                    const struct kmtl_vertex_layout_desc *layouts,
                                    uint32_t num_layouts,
                                    const uint64_t *slot_buf_len,
                                    const uint64_t *slot_buf_off,
                                    const bool *slot_bound,
                                    bool is_indexed,
                                    uint64_t vertex_start,
                                    uint64_t vertex_count,
                                    int64_t base_vertex,
                                    uint64_t base_instance,
                                    uint64_t instance_count) {
  if (instance_count == 0u || instance_count > UINT32_MAX ||
      base_instance > UINT32_MAX || vertex_count > UINT32_MAX ||
      vertex_start > UINT32_MAX) {
    return false;
  }
  if (base_instance > (uint64_t)UINT32_MAX - instance_count) {
    return false;
  }
  if (!is_indexed && vertex_start > (uint64_t)UINT32_MAX - vertex_count) {
    return false;
  }
  if (is_indexed && (base_vertex < INT32_MIN || base_vertex > INT32_MAX)) {
    return false;
  }
  if (num_layouts > KMTL_MAX_VERTEX_LAYOUTS || num_attrs > KMTL_MAX_VERTEX_ATTRS) {
    return false;
  }
  if (num_layouts == 0u) return true;
  if (!layouts || !slot_buf_len || !slot_buf_off || !slot_bound) return false;
  if (num_attrs > 0u && !attrs) return false;

  for (uint32_t i = 0; i < num_layouts; i++) {
    uint32_t bslot = layouts[i].layout_index;
    if (bslot >= KMTL_MAX_BUFFER_SLOTS || !slot_bound[bslot]) return false;
    uint64_t blen = slot_buf_len[bslot];
    uint64_t boff = slot_buf_off[bslot];
    if (boff >= blen) return false;
    uint64_t avail = blen - boff;

    uint64_t max_end = 0u;
    for (uint32_t a = 0; a < num_attrs; a++) {
      if (attrs[a].buffer_index != bslot) continue;
      uint32_t fsz = kido_vk_vertex_format_size(attrs[a].format);
      if (fsz == 0u) return false;
      uint64_t aoff = (uint64_t)attrs[a].offset;
      uint64_t end = aoff + (uint64_t)fsz;
      if (end < aoff) return false;
      if (end > max_end) max_end = end;
    }

    if (vertex_count == 0u) continue;
    uint32_t sf = layouts[i].step_function;
    bool is_const = (sf == 0u);
    uint64_t stride =
        (layouts[i].stride == KMTL_VERTEX_STRIDE_DYNAMIC || is_const) ? 0ULL : (uint64_t)layouts[i].stride;

    if (is_const) {
      if (max_end > avail) return false;
    } else if (sf == 2u) {
      uint64_t last_inst = base_instance + (instance_count - 1ULL);
      if (stride > 0ULL && last_inst > avail / stride) return false;
      uint64_t span = last_inst * stride;
      if (max_end > avail - span) return false;
    } else if (sf == 1u) {
      if (!is_indexed) {
        uint64_t last_v = vertex_start + (vertex_count - 1ULL);
        if (stride > 0ULL && last_v > avail / stride) return false;
        uint64_t span = last_v * stride;
        if (max_end > avail - span) return false;
      } else if (base_vertex >= 0 && max_end > 0u) {
        uint64_t bv = (uint64_t)base_vertex;
        if (stride > 0ULL && bv > avail / stride) return false;
        uint64_t span = bv * stride;
        if (max_end > avail - span) return false;
      }
    } else {
      return false;
    }
  }
  return true;
}

bool kido_vk_validate_attachment_coords(uint32_t mtl_tex_type,
                                          uint32_t view_mip_levels,
                                          uint32_t view_total_slices,
                                          uint32_t view_depth,
                                          uint32_t base_level,
                                          uint32_t base_slice,
                                          uint32_t bk_mip_levels,
                                          uint32_t bk_array_layers,
                                          uint32_t bk_depth,
                                          uint32_t level,
                                          uint32_t slice,
                                          uint32_t depth_plane,
                                          uint32_t *out_abs_mip,
                                          uint32_t *out_abs_layer) {
  if (level >= view_mip_levels) return false;
  uint64_t abs_mip = (uint64_t)base_level + (uint64_t)level;
  if (abs_mip >= (uint64_t)bk_mip_levels || abs_mip >= 32ULL) return false;
  uint64_t abs_layer = 0ULL;
  if (mtl_tex_type == 7u) {
    if (slice != 0u || base_slice != 0u) return false;
    uint32_t view_mip_d = (level < 32u) ? (view_depth >> level) : 0u;
    if (view_mip_d == 0u) view_mip_d = 1u;
    uint32_t bk_mip_d = bk_depth >> (uint32_t)abs_mip;
    if (bk_mip_d == 0u) bk_mip_d = 1u;
    if (depth_plane >= view_mip_d || depth_plane >= bk_mip_d) return false;
    abs_layer = (uint64_t)depth_plane;
  } else {
    if (depth_plane != 0u) return false;
    if (slice >= view_total_slices) return false;
    abs_layer = (uint64_t)base_slice + (uint64_t)slice;
    if (abs_layer >= (uint64_t)bk_array_layers) return false;
  }
  if (abs_layer > UINT32_MAX) return false;
  if (out_abs_mip) *out_abs_mip = (uint32_t)abs_mip;
  if (out_abs_layer) *out_abs_layer = (uint32_t)abs_layer;
  return true;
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

VkResolveModeFlagBits kido_vk_map_depth_resolve_mode(uint32_t mtl_filter,
                                                     VkResolveModeFlags supported) {
  VkResolveModeFlagBits want = VK_RESOLVE_MODE_SAMPLE_ZERO_BIT;
  if (mtl_filter == 1u) want = VK_RESOLVE_MODE_MIN_BIT;
  else if (mtl_filter == 2u) want = VK_RESOLVE_MODE_MAX_BIT;
  if (supported & want) return want;
  return VK_RESOLVE_MODE_SAMPLE_ZERO_BIT;
}

VkResolveModeFlagBits kido_vk_map_stencil_resolve_mode(uint32_t mtl_filter,
                                                       VkResolveModeFlagBits depth_mode,
                                                       VkResolveModeFlags supported,
                                                       bool independent_resolve) {
  VkResolveModeFlagBits want =
      (mtl_filter == 1u && depth_mode != VK_RESOLVE_MODE_NONE)
          ? depth_mode
          : VK_RESOLVE_MODE_SAMPLE_ZERO_BIT;
  if (!independent_resolve && depth_mode != VK_RESOLVE_MODE_NONE && (supported & depth_mode)) {
    return depth_mode;
  }
  if (supported & want) return want;
  return VK_RESOLVE_MODE_SAMPLE_ZERO_BIT;
}

VkColorComponentFlags kido_vk_map_color_write_mask(uint32_t mtl_mask) {
  /* Metal MTLColorWriteMask: Red=0x8, Green=0x4, Blue=0x2, Alpha=0x1 (reversed vs Vulkan). */
  VkColorComponentFlags out = 0;
  if (mtl_mask & (1u << 3)) out |= VK_COLOR_COMPONENT_R_BIT;
  if (mtl_mask & (1u << 2)) out |= VK_COLOR_COMPONENT_G_BIT;
  if (mtl_mask & (1u << 1)) out |= VK_COLOR_COMPONENT_B_BIT;
  if (mtl_mask & (1u << 0)) out |= VK_COLOR_COMPONENT_A_BIT;
  return out;
}

bool kido_vk_map_blend_factor(uint8_t mtl_factor, VkBlendFactor *out) {
  static const VkBlendFactor kMap[19] = {
      VK_BLEND_FACTOR_ZERO,
      VK_BLEND_FACTOR_ONE,
      VK_BLEND_FACTOR_SRC_COLOR,
      VK_BLEND_FACTOR_ONE_MINUS_SRC_COLOR,
      VK_BLEND_FACTOR_SRC_ALPHA,
      VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA,
      VK_BLEND_FACTOR_DST_COLOR,
      VK_BLEND_FACTOR_ONE_MINUS_DST_COLOR,
      VK_BLEND_FACTOR_DST_ALPHA,
      VK_BLEND_FACTOR_ONE_MINUS_DST_ALPHA,
      VK_BLEND_FACTOR_SRC_ALPHA_SATURATE,
      VK_BLEND_FACTOR_CONSTANT_COLOR,
      VK_BLEND_FACTOR_ONE_MINUS_CONSTANT_COLOR,
      VK_BLEND_FACTOR_CONSTANT_ALPHA,
      VK_BLEND_FACTOR_ONE_MINUS_CONSTANT_ALPHA,
      VK_BLEND_FACTOR_SRC1_COLOR,
      VK_BLEND_FACTOR_ONE_MINUS_SRC1_COLOR,
      VK_BLEND_FACTOR_SRC1_ALPHA,
      VK_BLEND_FACTOR_ONE_MINUS_SRC1_ALPHA,
  };
  if (mtl_factor > 18u) return false;
  *out = kMap[mtl_factor];
  return true;
}

bool kido_vk_map_blend_op(uint8_t mtl_op, VkBlendOp *out) {
  static const VkBlendOp kMap[5] = {
      VK_BLEND_OP_ADD,
      VK_BLEND_OP_SUBTRACT,
      VK_BLEND_OP_REVERSE_SUBTRACT,
      VK_BLEND_OP_MIN,
      VK_BLEND_OP_MAX,
  };
  if (mtl_op > 4u) return false;
  *out = kMap[mtl_op];
  return true;
}

bool kido_vk_map_compare_op(uint32_t mtl_cmp, VkCompareOp *out) {
  static const VkCompareOp kMap[8] = {
      VK_COMPARE_OP_NEVER,
      VK_COMPARE_OP_LESS,
      VK_COMPARE_OP_EQUAL,
      VK_COMPARE_OP_LESS_OR_EQUAL,
      VK_COMPARE_OP_GREATER,
      VK_COMPARE_OP_NOT_EQUAL,
      VK_COMPARE_OP_GREATER_OR_EQUAL,
      VK_COMPARE_OP_ALWAYS,
  };
  if (mtl_cmp > 7u) return false;
  *out = kMap[mtl_cmp];
  return true;
}

bool kido_vk_map_stencil_op(uint32_t mtl_op, VkStencilOp *out) {
  static const VkStencilOp kMap[8] = {
      VK_STENCIL_OP_KEEP,
      VK_STENCIL_OP_ZERO,
      VK_STENCIL_OP_REPLACE,
      VK_STENCIL_OP_INCREMENT_AND_CLAMP,
      VK_STENCIL_OP_DECREMENT_AND_CLAMP,
      VK_STENCIL_OP_INVERT,
      VK_STENCIL_OP_INCREMENT_AND_WRAP,
      VK_STENCIL_OP_DECREMENT_AND_WRAP,
  };
  if (mtl_op > 7u) return false;
  *out = kMap[mtl_op];
  return true;
}

bool kido_vk_map_primitive_type(uint32_t mtl_pt, VkPrimitiveTopology *out) {
  switch (mtl_pt) {
  case 0u: *out = VK_PRIMITIVE_TOPOLOGY_POINT_LIST; return true;
  case 1u: *out = VK_PRIMITIVE_TOPOLOGY_LINE_LIST; return true;
  case 2u: *out = VK_PRIMITIVE_TOPOLOGY_LINE_STRIP; return true;
  case 3u: *out = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST; return true;
  case 4u: *out = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_STRIP; return true;
  default: return false;
  }
}

uint32_t kido_vk_topology_class(VkPrimitiveTopology topo) {
  switch (topo) {
  case VK_PRIMITIVE_TOPOLOGY_POINT_LIST:
    return 0u;
  case VK_PRIMITIVE_TOPOLOGY_LINE_LIST:
  case VK_PRIMITIVE_TOPOLOGY_LINE_STRIP:
    return 1u;
  default:
    return 2u;
  }
}

bool kido_vk_map_load_op(uint16_t mtl_load, VkAttachmentLoadOp *out) {
  switch (mtl_load) {
  case 0u: *out = VK_ATTACHMENT_LOAD_OP_DONT_CARE; return true;
  case 1u: *out = VK_ATTACHMENT_LOAD_OP_LOAD; return true;
  case 2u: *out = VK_ATTACHMENT_LOAD_OP_CLEAR; return true;
  default: return false;
  }
}

bool kido_vk_map_store_op(uint16_t mtl_store, VkAttachmentStoreOp *out_store, bool *out_resolve) {
  *out_resolve = false;
  switch (mtl_store) {
  case 0u: /* DontCare */
    *out_store = VK_ATTACHMENT_STORE_OP_DONT_CARE;
    return true;
  case 1u: /* Store */
  case 4u: /* Unknown */
  case 5u: /* CustomSampleDepthStore */
    *out_store = VK_ATTACHMENT_STORE_OP_STORE;
    return true;
  case 2u: /* MultisampleResolve */
    *out_store = VK_ATTACHMENT_STORE_OP_DONT_CARE;
    *out_resolve = true;
    return true;
  case 3u: /* StoreAndMultisampleResolve */
    *out_store = VK_ATTACHMENT_STORE_OP_STORE;
    *out_resolve = true;
    return true;
  default:
    return false;
  }
}

bool kido_vk_map_address_mode(uint32_t mtl_mode, bool has_mirror_clamp, VkSamplerAddressMode *out) {
  switch (mtl_mode) {
  case 0u: /* ClampToEdge */
    *out = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE;
    return true;
  case 1u: /* MirrorClampToEdge */
    *out = has_mirror_clamp ? VK_SAMPLER_ADDRESS_MODE_MIRROR_CLAMP_TO_EDGE
                            : VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE;
    return true;
  case 2u: /* Repeat */
    *out = VK_SAMPLER_ADDRESS_MODE_REPEAT;
    return true;
  case 3u: /* MirrorRepeat */
    *out = VK_SAMPLER_ADDRESS_MODE_MIRRORED_REPEAT;
    return true;
  case 4u: /* ClampToZero */
  case 5u: /* ClampToBorderColor */
    *out = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_BORDER;
    return true;
  default:
    return false;
  }
}

bool kido_vk_map_border_color(uint32_t mtl_border, VkBorderColor *out) {
  switch (mtl_border) {
  case 0u: *out = VK_BORDER_COLOR_FLOAT_TRANSPARENT_BLACK; return true;
  case 1u: *out = VK_BORDER_COLOR_FLOAT_OPAQUE_BLACK; return true;
  case 2u: *out = VK_BORDER_COLOR_FLOAT_OPAQUE_WHITE; return true;
  default: return false;
  }
}

bool kido_vk_map_sample_count(uint32_t samples, VkSampleCountFlagBits *out) {
  switch (samples) {
  case 1u:  *out = VK_SAMPLE_COUNT_1_BIT; return true;
  case 2u:  *out = VK_SAMPLE_COUNT_2_BIT; return true;
  case 4u:  *out = VK_SAMPLE_COUNT_4_BIT; return true;
  case 8u:  *out = VK_SAMPLE_COUNT_8_BIT; return true;
  case 16u: *out = VK_SAMPLE_COUNT_16_BIT; return true;
  default:  return false;
  }
}

bool kido_vk_validate_tex_region(uint32_t tex_w,
                                 uint32_t tex_h,
                                 uint32_t tex_d,
                                 uint32_t mip_count,
                                 uint32_t total_slices,
                                 const kido_vk_pixfmt_t *pf,
                                 const struct kmtl_tex_region_req *r,
                                 uint64_t buf_len,
                                 uint64_t *out_min_row_bytes) {
  if (!pf || !r || r->width == 0 || r->height == 0 || r->depth == 0) return false;
  if (r->mipmap_level >= mip_count || r->slice >= total_slices) return false;

  uint64_t mip_w = (uint64_t)tex_w >> r->mipmap_level;
  uint64_t mip_h = (uint64_t)tex_h >> r->mipmap_level;
  uint64_t mip_d = (uint64_t)tex_d >> r->mipmap_level;
  if (mip_w == 0) mip_w = 1;
  if (mip_h == 0) mip_h = 1;
  if (mip_d == 0) mip_d = 1;

  if (r->x > mip_w || r->width > mip_w - r->x) return false;
  if (r->y > mip_h || r->height > mip_h - r->y) return false;
  if (r->z > mip_d || r->depth > mip_d - r->z) return false;

  if (pf->block_w == 0u || pf->block_h == 0u || pf->block_bytes == 0u) return false;
  if (pf->block_w > 1u || pf->block_h > 1u) {
    if ((r->x % pf->block_w) != 0u || (r->y % pf->block_h) != 0u) return false;
    if ((uint64_t)r->x + (uint64_t)r->width < mip_w && (r->width % pf->block_w) != 0u) return false;
    if ((uint64_t)r->y + (uint64_t)r->height < mip_h && (r->height % pf->block_h) != 0u) return false;
  }

  uint64_t blocks_w = ((uint64_t)r->width + pf->block_w - 1ULL) / pf->block_w;
  uint64_t blocks_h = ((uint64_t)r->height + pf->block_h - 1ULL) / pf->block_h;
  if (blocks_w > UINT64_MAX / pf->block_bytes) return false;
  uint64_t min_row = blocks_w * pf->block_bytes;
  if (out_min_row_bytes) *out_min_row_bytes = min_row;

  uint64_t eff_bpr = r->bytes_per_row;
  if (blocks_h > 1) {
    if (eff_bpr < min_row) return false;
  } else {
    if (eff_bpr > 0 && eff_bpr < min_row) return false;
  }
  if (blocks_h > 1 && eff_bpr > UINT64_MAX / (blocks_h - 1ULL)) return false;
  uint64_t img_need = (blocks_h > 1 ? (blocks_h - 1ULL) * eff_bpr : 0ULL);
  if (img_need > UINT64_MAX - min_row) return false;
  img_need += min_row;

  uint64_t total_need = img_need;
  if (r->depth > 1) {
    if (r->bytes_per_image < img_need) return false;
    if (r->bytes_per_image > UINT64_MAX / ((uint64_t)r->depth - 1ULL)) return false;
    uint64_t prior = ((uint64_t)r->depth - 1ULL) * r->bytes_per_image;
    if (prior > UINT64_MAX - img_need) return false;
    total_need = prior + img_need;
  }
  return total_need <= buf_len;
}

#define SPV_CAP_RAY_QUERY_KHR 4472u
#define SPV_OP_TYPE_ACCEL_STRUCT_KHR 5341u

typedef enum {
  SPV_ID_NONE = 0,
  SPV_ID_EXT_INST,
  SPV_ID_STRUCT,
  SPV_ID_IMAGE,
  SPV_ID_SAMPLER,
  SPV_ID_SAMPLED_IMAGE,
  SPV_ID_ACCEL_STRUCT,
  SPV_ID_POINTER,
  SPV_ID_VARIABLE,
} spv_id_kind_t;

typedef struct {
  uint32_t id;             /* 0 = empty hash slot */
  spv_id_kind_t kind;
  uint32_t type_id;        /* pointee for POINTER, image for SAMPLED_IMAGE, ptr_type for VARIABLE */
  uint32_t storage_class;
  uint32_t dim;            /* for OpTypeImage */
  uint32_t sampled;        /* for OpTypeImage */
  uint32_t member_count;   /* for OpTypeStruct */
  uint64_t member_nw_mask; /* bit i = member i decorated NonWritable (i < 64) */
  bool is_block;
  bool is_buffer_block;
  bool non_writable;
  bool has_set;
  bool has_binding;
  bool has_input_att_idx;
  uint32_t set;
  uint32_t binding;
  uint32_t input_att_idx;
} spv_id_meta_t;

typedef struct {
  spv_id_meta_t *slots;
  size_t cap;   /* power of 2 */
  size_t count;
  uint64_t seed;
} spv_id_map_t;

static inline size_t spv_hash_id(uint64_t seed, uint32_t id) {
  uint64_t x = (uint64_t)id ^ seed;
  x += 0x9e3779b97f4a7c15ULL;
  x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
  x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
  x ^= (x >> 31);
  return (size_t)x;
}

static bool spv_map_grow(spv_id_map_t *m) {
  size_t ncap = m->cap ? m->cap * 2u : 64u;
  if (ncap > SPV_MAX_TRACKED_IDS * 2u || ncap > SIZE_MAX / sizeof(*m->slots)) {
    return false;
  }
  spv_id_meta_t *ns = (spv_id_meta_t *)calloc(ncap, sizeof(*ns));
  if (!ns) return false;
  size_t mask = ncap - 1u;
  for (size_t i = 0; i < m->cap; i++) {
    if (m->slots[i].id == 0u) continue;
    size_t pos = spv_hash_id(m->seed, m->slots[i].id) & mask;
    size_t probes = 0u;
    while (ns[pos].id != 0u) {
      if (++probes > SPV_MAX_PROBE_LEN) {
        free(ns);
        return false;
      }
      pos = (pos + 1u) & mask;
    }
    ns[pos] = m->slots[i];
  }
  free(m->slots);
  m->slots = ns;
  m->cap = ncap;
  return true;
}

static spv_id_meta_t *spv_map_get_or_insert(spv_id_map_t *m, uint32_t id) {
  if (id == 0u) return NULL;
  if (m->cap == 0u || (m->count + 1u) * 2u > m->cap) {
    if (m->count >= SPV_MAX_TRACKED_IDS || !spv_map_grow(m)) return NULL;
  }
  size_t mask = m->cap - 1u;
  size_t pos = spv_hash_id(m->seed, id) & mask;
  size_t probes = 0u;
  while (m->slots[pos].id != 0u) {
    if (m->slots[pos].id == id) return &m->slots[pos];
    if (++probes > SPV_MAX_PROBE_LEN) return NULL;
    pos = (pos + 1u) & mask;
  }
  m->slots[pos].id = id;
  m->count++;
  return &m->slots[pos];
}

static const spv_id_meta_t *spv_map_find(const spv_id_map_t *m, uint32_t id) {
  if (id == 0u || m->cap == 0u) return NULL;
  size_t mask = m->cap - 1u;
  size_t pos = spv_hash_id(m->seed, id) & mask;
  size_t probes = 0u;
  while (m->slots[pos].id != 0u) {
    if (m->slots[pos].id == id) return &m->slots[pos];
    if (++probes > SPV_MAX_PROBE_LEN) return NULL;
    pos = (pos + 1u) & mask;
  }
  return NULL;
}

/* Strict capability allowlist matching features enabled in Vulkan device init. */
static bool spv_is_allowed_capability(uint32_t cap) {
  switch (cap) {
  case 0u:    /* Matrix */
  case 1u:    /* Shader */
  case 9u:    /* Float16 */
  case 11u:   /* Int64 */
  case 22u:   /* Int16 */
  case 25u:   /* ImageGatherExtended */
  case 32u:   /* ClipDistance */
  case 33u:   /* CullDistance */
  case 34u:   /* ImageCubeArray */
  case 35u:   /* SampleRateShading */
  case 36u:   /* ImageRect */
  case 37u:   /* SampledRect */
  case 39u:   /* Int8 */
  case SPV_CAP_INPUT_ATTACHMENT: /* InputAttachment */
  case 42u:   /* MinLod */
  case 43u:   /* Sampled1D */
  case 44u:   /* Image1D */
  case 45u:   /* SampledCubeArray */
  case 48u:   /* ImageMSArray */
  case 49u:   /* StorageImageExtendedFormats */
  case 50u:   /* ImageQuery */
  case 51u:   /* DerivativeControl */
  case 55u:   /* StorageImageReadWithoutFormat */
  case 56u:   /* StorageImageWriteWithoutFormat */
  case 57u:   /* MultiViewport */
  case 61u:   /* GroupNonUniform */
  case 62u:   /* GroupNonUniformVote */
  case 63u:   /* GroupNonUniformArithmetic */
  case 64u:   /* GroupNonUniformBallot */
  case 65u:   /* GroupNonUniformShuffle */
  case 66u:   /* GroupNonUniformShuffleRelative */
  case 67u:   /* GroupNonUniformClustered */
  case 68u:   /* GroupNonUniformQuad */
  case 69u:   /* ShaderLayer */
  case 70u:   /* ShaderViewportIndex */
  case 4427u: /* DrawParameters */
  case 4433u: /* StorageBuffer16BitAccess */
  case 4434u: /* StorageUniform16 */
  case 4435u: /* StoragePushConstant16 */
  case 4436u: /* StorageInputOutput16 */
  case 4448u: /* StorageBuffer8BitAccess */
  case 4449u: /* UniformAndStorageBuffer8BitAccess */
  case 4450u: /* StoragePushConstant8 */
  case 4464u: /* DenormPreserve */
  case 4465u: /* DenormFlushToZero */
  case 4466u: /* SignedZeroInfNanPreserve */
  case SPV_CAP_RAY_QUERY_KHR: /* RayQueryKHR */
  case SPV_CAP_STENCIL_EXPORT_EXT: /* StencilExportEXT */
  case 5116u: /* BFloat16TypeKHR */
  case 5117u: /* BFloat16DotProductKHR */
  case 5118u: /* BFloat16CooperativeMatrixKHR */
  case 5345u: /* VulkanMemoryModel */
  case 5346u: /* VulkanMemoryModelDeviceScope */
  case 5379u: /* DemoteToHelperInvocation */
  case 6019u: /* DotProduct */
  case 6022u: /* CooperativeMatrixKHR */
  case 6025u: /* BitInstructions */
    return true;
  default:
    return false;
  }
}

static bool spv_is_allowed_extension(const char *ext) {
  static const char *const k_allowed[] = {
      "SPV_KHR_storage_buffer_storage_class",
      "SPV_KHR_16bit_storage",
      "SPV_KHR_8bit_storage",
      "SPV_KHR_shader_draw_parameters",
      "SPV_KHR_float_controls",
      "SPV_KHR_vulkan_memory_model",
      "SPV_KHR_cooperative_matrix",
      "SPV_KHR_bfloat16",
      "SPV_KHR_integer_dot_product",
      "SPV_KHR_bit_instructions",
      "SPV_KHR_no_integer_wrap_decoration",
      "SPV_KHR_subgroup_vote",
      "SPV_KHR_subgroup_ballot",
      "SPV_KHR_ray_query",
      "SPV_EXT_demote_to_helper_invocation",
      "SPV_EXT_shader_stencil_export",
  };
  for (size_t i = 0; i < sizeof(k_allowed) / sizeof(k_allowed[0]); i++) {
    if (strcmp(ext, k_allowed[i]) == 0) return true;
  }
  return false;
}

static bool spv_is_allowed_storage_class(uint32_t sc) {
  switch (sc) {
  case SPV_SC_UNIFORM_CONSTANT:
  case SPV_SC_INPUT:
  case SPV_SC_UNIFORM:
  case SPV_SC_OUTPUT:
  case SPV_SC_WORKGROUP:
  case SPV_SC_PRIVATE:
  case SPV_SC_FUNCTION:
  case SPV_SC_PUSH_CONSTANT:
  case SPV_SC_IMAGE:
  case SPV_SC_STORAGE_BUFFER:
    return true;
  default:
    return false;
  }
}

bool kido_spirv_reflect(const uint32_t *words, size_t bytes, kido_spv_info_t *out) {
  if (!out) return false;
  memset(out, 0, sizeof(*out));
  if (!words || bytes < 20u || (bytes & 3u) != 0u || bytes > KIDO_VK_MAX_SPIRV_BYTES) {
    return false;
  }
  if (words[0] != SPV_MAGIC) return false;
  uint32_t ver = words[1];
  uint32_t major = (ver >> 16) & 0xFFu;
  uint32_t minor = (ver >> 8) & 0xFFu;
  if ((ver & 0xFF0000FFu) != 0u || major != 1u || minor > 6u) return false;
  uint32_t bound = words[3];
  if (bound == 0u || bound > 1048576u) return false;
  if (words[4] != 0u) return false;

  spv_id_map_t map = {0};
  map.seed = kido_vk_random_u64();
  size_t n = bytes / 4u;
  size_t i = 5u;
  bool ok = true;
  bool has_shader_cap = false;
  uint32_t mem_model_count = 0u;
  uint32_t entry_count = 0u;

  while (i < n) {
    uint32_t hdr = words[i];
    uint32_t wc = hdr >> 16;
    uint32_t op = hdr & 0xFFFFu;
    if (wc == 0u || wc > n - i) {
      ok = false;
      break;
    }

    switch (op) {
    case SPV_OP_CAPABILITY:
      if (wc != 2u || !spv_is_allowed_capability(words[i + 1u])) {
        ok = false;
      } else if (words[i + 1u] == SPV_CAP_SHADER) {
        has_shader_cap = true;
      } else if (words[i + 1u] == SPV_CAP_RAY_QUERY_KHR) {
        out->uses_ray_query = true;
      } else if (words[i + 1u] == SPV_CAP_CLIP_DISTANCE) {
        out->uses_clip_distance = true;
      } else if (words[i + 1u] == SPV_CAP_SHADER_LAYER) {
        out->uses_shader_layer = true;
      } else if (words[i + 1u] == SPV_CAP_STENCIL_EXPORT_EXT) {
        out->uses_stencil_export = true;
      } else if (words[i + 1u] == SPV_CAP_SAMPLE_RATE_SHADING) {
        out->uses_sample_shading = true;
      }
      break;

    case SPV_OP_EXTENSION: {
      if (wc < 2u) { ok = false; break; }
      const char *ext = (const char *)&words[i + 1u];
      size_t max_bytes = (size_t)(wc - 1u) * 4u;
      if (memchr(ext, '\0', max_bytes) == NULL || !spv_is_allowed_extension(ext)) {
        ok = false;
      }
      break;
    }

    case SPV_OP_EXT_INST_IMPORT: {
      if (wc < 3u || words[i + 1u] == 0u || words[i + 1u] >= bound) { ok = false; break; }
      const char *imp = (const char *)&words[i + 2u];
      size_t max_bytes = (size_t)(wc - 2u) * 4u;
      if (memchr(imp, '\0', max_bytes) == NULL || strcmp(imp, "GLSL.std.450") != 0) {
        ok = false;
        break;
      }
      spv_id_meta_t *m = spv_map_get_or_insert(&map, words[i + 1u]);
      if (!m || m->kind != SPV_ID_NONE) { ok = false; break; }
      m->kind = SPV_ID_EXT_INST;
      break;
    }

    case SPV_OP_TYPE_FORWARD_POINTER:
    case SPV_OP_DECORATION_GROUP:
    case SPV_OP_GROUP_DECORATE:
    case SPV_OP_GROUP_MEMBER_DECORATE:
      ok = false;
      break;

    case SPV_OP_MEMORY_MODEL:
      if (wc != 3u || mem_model_count != 0u || words[i + 1u] != SPV_ADDR_LOGICAL ||
          (words[i + 2u] != SPV_MEM_GLSL450 && words[i + 2u] != SPV_MEM_VULKAN)) {
        ok = false;
      } else {
        mem_model_count++;
      }
      break;

    case SPV_OP_ENTRY_POINT: {
      if (entry_count != 0u || wc < 4u || words[i + 2u] == 0u || words[i + 2u] >= bound) {
        ok = false;
        break;
      }
      uint32_t em = words[i + 1u];
      uint32_t ftype = KMTL_FN_TYPE_UNKNOWN;
      if (em == SPV_EXEC_VERTEX) ftype = KMTL_FN_TYPE_VERTEX;
      else if (em == SPV_EXEC_FRAGMENT) ftype = KMTL_FN_TYPE_FRAGMENT;
      else if (em == SPV_EXEC_GLCOMPUTE) ftype = KMTL_FN_TYPE_KERNEL;
      else {
        ok = false;
        break;
      }
      const char *ename = (const char *)&words[i + 3u];
      size_t max_bytes = (size_t)(wc - 3u) * 4u;
      const void *nul = memchr(ename, '\0', max_bytes);
      if (!nul) {
        ok = false;
        break;
      }
      size_t elen = (size_t)((const char *)nul - ename);
      if (elen == 0u || elen >= sizeof(out->entry_name)) {
        ok = false;
        break;
      }
      out->mtl_fn_type = ftype;
      memcpy(out->entry_name, ename, elen);
      out->entry_name[elen] = '\0';
      entry_count++;
      break;
    }

    case SPV_OP_TYPE_IMAGE: {
      if (wc < 9u || wc > 10u || words[i + 1u] == 0u || words[i + 1u] >= bound ||
          words[i + 2u] == 0u || words[i + 2u] >= bound) {
        ok = false;
        break;
      }
      uint32_t dim = words[i + 3u];
      uint32_t sampled = words[i + 7u];
      /* Allow 1D(0), 2D(1), 3D(2), Cube(3), Rect(4) with Sampled in {1, 2},
         and SubpassData(6) with Sampled == 2 (input attachment). */
      bool valid_img = (dim < 5u && (sampled == 1u || sampled == 2u)) ||
                       (dim == 6u && sampled == 2u);
      if (!valid_img) {
        ok = false;
        break;
      }
      spv_id_meta_t *m = spv_map_get_or_insert(&map, words[i + 1u]);
      if (!m || m->kind != SPV_ID_NONE) { ok = false; break; }
      m->kind = SPV_ID_IMAGE;
      m->dim = dim;
      m->sampled = sampled;
      break;
    }

    case SPV_OP_TYPE_SAMPLER: {
      if (wc != 2u || words[i + 1u] == 0u || words[i + 1u] >= bound) { ok = false; break; }
      spv_id_meta_t *m = spv_map_get_or_insert(&map, words[i + 1u]);
      if (!m || m->kind != SPV_ID_NONE) { ok = false; break; }
      m->kind = SPV_ID_SAMPLER;
      break;
    }

    case SPV_OP_TYPE_ACCEL_STRUCT_KHR: {
      if (wc != 2u || words[i + 1u] == 0u || words[i + 1u] >= bound) { ok = false; break; }
      spv_id_meta_t *m = spv_map_get_or_insert(&map, words[i + 1u]);
      if (!m || m->kind != SPV_ID_NONE) { ok = false; break; }
      m->kind = SPV_ID_ACCEL_STRUCT;
      break;
    }

    case SPV_OP_TYPE_SAMPLED_IMAGE: {
      if (wc != 3u || words[i + 1u] == 0u || words[i + 1u] >= bound ||
          words[i + 2u] == 0u || words[i + 2u] >= bound) {
        ok = false;
        break;
      }
      spv_id_meta_t *m = spv_map_get_or_insert(&map, words[i + 1u]);
      if (!m || m->kind != SPV_ID_NONE) { ok = false; break; }
      m->kind = SPV_ID_SAMPLED_IMAGE;
      m->type_id = words[i + 2u];
      break;
    }

    case SPV_OP_TYPE_STRUCT: {
      if (wc < 2u || words[i + 1u] == 0u || words[i + 1u] >= bound) { ok = false; break; }
      spv_id_meta_t *m = spv_map_get_or_insert(&map, words[i + 1u]);
      if (!m || m->kind != SPV_ID_NONE) { ok = false; break; }
      m->kind = SPV_ID_STRUCT;
      m->member_count = wc - 2u;
      break;
    }

    case SPV_OP_TYPE_POINTER: {
      if (wc != 4u || words[i + 1u] == 0u || words[i + 1u] >= bound ||
          words[i + 3u] == 0u || words[i + 3u] >= bound ||
          !spv_is_allowed_storage_class(words[i + 2u])) {
        ok = false;
        break;
      }
      spv_id_meta_t *m = spv_map_get_or_insert(&map, words[i + 1u]);
      if (!m || m->kind != SPV_ID_NONE) { ok = false; break; }
      m->kind = SPV_ID_POINTER;
      m->storage_class = words[i + 2u];
      m->type_id = words[i + 3u];
      break;
    }

    case SPV_OP_VARIABLE: {
      if (wc < 4u || words[i + 1u] == 0u || words[i + 1u] >= bound ||
          words[i + 2u] == 0u || words[i + 2u] >= bound ||
          !spv_is_allowed_storage_class(words[i + 3u])) {
        ok = false;
        break;
      }
      uint32_t sc = words[i + 3u];
      if (sc == SPV_SC_PUSH_CONSTANT) {
        out->has_push_constants = true;
      } else if (sc == SPV_SC_STORAGE_BUFFER || sc == SPV_SC_UNIFORM || sc == SPV_SC_UNIFORM_CONSTANT) {
        spv_id_meta_t *m = spv_map_get_or_insert(&map, words[i + 2u]);
        if (!m || m->kind != SPV_ID_NONE) { ok = false; break; }
        m->kind = SPV_ID_VARIABLE;
        m->type_id = words[i + 1u];
        m->storage_class = sc;
      }
      break;
    }

    case SPV_OP_DECORATE: {
      if (wc < 3u || words[i + 1u] == 0u || words[i + 1u] >= bound) { ok = false; break; }
      uint32_t dec = words[i + 2u];
      if (dec == SPV_DEC_BLOCK || dec == SPV_DEC_BUFFER_BLOCK || dec == SPV_DEC_NON_WRITABLE ||
          dec == SPV_DEC_DESCRIPTOR_SET || dec == SPV_DEC_BINDING || dec == SPV_DEC_INPUT_ATT_INDEX) {
        if ((dec == SPV_DEC_DESCRIPTOR_SET || dec == SPV_DEC_BINDING ||
             dec == SPV_DEC_INPUT_ATT_INDEX) && wc != 4u) {
          ok = false;
          break;
        }
        spv_id_meta_t *m = spv_map_get_or_insert(&map, words[i + 1u]);
        if (!m) { ok = false; break; }
        if (dec == SPV_DEC_BLOCK) m->is_block = true;
        else if (dec == SPV_DEC_BUFFER_BLOCK) m->is_buffer_block = true;
        else if (dec == SPV_DEC_NON_WRITABLE) m->non_writable = true;
        else if (dec == SPV_DEC_DESCRIPTOR_SET) {
          if (m->has_set) { ok = false; break; }
          m->has_set = true;
          m->set = words[i + 3u];
        } else if (dec == SPV_DEC_BINDING) {
          if (m->has_binding) { ok = false; break; }
          m->has_binding = true;
          m->binding = words[i + 3u];
        } else if (dec == SPV_DEC_INPUT_ATT_INDEX) {
          if (m->has_input_att_idx) { ok = false; break; }
          m->has_input_att_idx = true;
          m->input_att_idx = words[i + 3u];
        }
      }
      break;
    }

    case SPV_OP_MEMBER_DECORATE: {
      if (wc < 4u || words[i + 1u] == 0u || words[i + 1u] >= bound) { ok = false; break; }
      uint32_t member_idx = words[i + 2u];
      uint32_t dec = words[i + 3u];
      if (dec == SPV_DEC_NON_WRITABLE && member_idx < 64u) {
        spv_id_meta_t *m = spv_map_get_or_insert(&map, words[i + 1u]);
        if (!m) { ok = false; break; }
        m->member_nw_mask |= (1ULL << member_idx);
      }
      break;
    }

    default:
      break;
    }

    if (!ok) break;
    i += wc;
  }

  if (ok && (!has_shader_cap || mem_model_count != 1u || entry_count != 1u ||
             out->mtl_fn_type == KMTL_FN_TYPE_UNKNOWN)) {
    ok = false;
  }

  if (ok) {
    for (size_t s = 0; s < map.cap; s++) {
      const spv_id_meta_t *v = &map.slots[s];
      if (v->id == 0u || v->kind != SPV_ID_VARIABLE) continue;
      /* Every StorageBuffer / Uniform / UniformConstant interface variable must declare a binding. */
      if (!v->has_binding) { ok = false; break; }
      uint32_t set = v->has_set ? v->set : 0u;
      if (set > 1u) { ok = false; break; }
      uint32_t b = v->binding;
      for (uint32_t dup = 0u; dup < out->num_bindings; dup++) {
        if (out->bindings[dup].set == set && out->bindings[dup].binding == b) {
          ok = false;
          break;
        }
      }
      if (!ok) break;
      const spv_id_meta_t *pt = spv_map_find(&map, v->type_id);
      if (!pt || pt->kind != SPV_ID_POINTER || pt->storage_class != v->storage_class) {
        ok = false;
        break;
      }
      const spv_id_meta_t *inner = spv_map_find(&map, pt->type_id);
      if (!inner) { ok = false; break; }

      VkDescriptorType dtype = VK_DESCRIPTOR_TYPE_MAX_ENUM;
      uint32_t img_dim = 1u;
      bool struct_all_nw = false;
      if (inner->kind == SPV_ID_STRUCT && inner->member_count > 0u && inner->member_count <= 64u) {
        uint64_t all_bits = (inner->member_count == 64u) ? ~0ULL : ((1ULL << inner->member_count) - 1ULL);
        struct_all_nw = ((inner->member_nw_mask & all_bits) == all_bits);
      }
      bool readonly = v->non_writable || inner->non_writable || struct_all_nw;

      if (v->storage_class == SPV_SC_STORAGE_BUFFER) {
        if (inner->kind != SPV_ID_STRUCT) { ok = false; break; }
        dtype = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
      } else if (v->storage_class == SPV_SC_UNIFORM) {
        if (inner->kind != SPV_ID_STRUCT) { ok = false; break; }
        if (inner->is_buffer_block) {
          dtype = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        } else {
          dtype = VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER;
          readonly = true;
        }
      } else if (v->storage_class == SPV_SC_UNIFORM_CONSTANT) {
        if (inner->kind == SPV_ID_SAMPLER) {
          dtype = VK_DESCRIPTOR_TYPE_SAMPLER;
          readonly = true;
        } else if (inner->kind == SPV_ID_SAMPLED_IMAGE) {
          const spv_id_meta_t *img = spv_map_find(&map, inner->type_id);
          if (!img || img->kind != SPV_ID_IMAGE || img->sampled != 1u) { ok = false; break; }
          img_dim = img->dim;
          dtype = VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER;
          readonly = true;
        } else if (inner->kind == SPV_ID_IMAGE) {
          img_dim = inner->dim;
          if (inner->dim == 6u && inner->sampled == 2u) {
            dtype = VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT;
            readonly = true;
          } else if (inner->sampled == 2u) {
            dtype = VK_DESCRIPTOR_TYPE_STORAGE_IMAGE;
          } else if (inner->sampled == 1u) {
            dtype = VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE;
            readonly = true;
          }
        } else if (inner->kind == SPV_ID_ACCEL_STRUCT) {
          dtype = VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR;
          readonly = true;
        }
      }

      if (dtype == VK_DESCRIPTOR_TYPE_MAX_ENUM) { ok = false; break; }
      if (out->num_bindings >= KMTL_VK_MAX_SPV_BINDINGS) { ok = false; break; }

      if (dtype == VK_DESCRIPTOR_TYPE_STORAGE_BUFFER || dtype == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER) {
        if (b >= KMTL_MAX_BUFFER_SLOTS) { ok = false; break; }
        out->buf_mask[set] |= (1u << b);
        if (readonly) out->buf_readonly_mask[set] |= (1u << b);
      } else if (dtype == VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR) {
        if (b >= KMTL_MAX_BUFFER_SLOTS) { ok = false; break; }
        out->accel_mask[set] |= (1u << b);
      } else if (dtype == VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE || dtype == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE) {
        if (b < KMTL_VK_TEX_BINDING_BASE ||
            b >= KMTL_VK_TEX_BINDING_BASE + KMTL_VK_MAX_GFX_TEXTURES) {
          ok = false;
          break;
        }
        uint32_t tslot = b - KMTL_VK_TEX_BINDING_BASE;
        out->tex_mask[set] |= (1u << tslot);
        if (dtype == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE) out->storage_tex_mask[set] |= (1u << tslot);
      } else if (dtype == VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER) {
        if (b < KMTL_VK_TEX_BINDING_BASE ||
            b >= KMTL_VK_TEX_BINDING_BASE + KMTL_VK_MAX_GFX_TEXTURES) {
          ok = false;
          break;
        }
        uint32_t tslot = b - KMTL_VK_TEX_BINDING_BASE;
        if (tslot >= KMTL_VK_MAX_GFX_SAMPLERS) { ok = false; break; }
        out->tex_mask[set] |= (1u << tslot);
        out->samp_mask[set] |= (1u << tslot);
      } else if (dtype == VK_DESCRIPTOR_TYPE_SAMPLER) {
        if (b < KMTL_VK_SAMP_BINDING_BASE ||
            b >= KMTL_VK_SAMP_BINDING_BASE + KMTL_VK_MAX_GFX_SAMPLERS) {
          ok = false;
          break;
        }
        uint32_t sslot = b - KMTL_VK_SAMP_BINDING_BASE;
        out->samp_mask[set] |= (1u << sslot);
      } else if (dtype == VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT) {
        if (set != 1u || !v->has_input_att_idx || v->input_att_idx >= KMTL_VK_MAX_INPUT_ATT ||
            b != KMTL_VK_INPUT_ATT_BINDING_BASE + v->input_att_idx) {
          ok = false;
          break;
        }
        out->input_att_mask |= (1u << v->input_att_idx);
      }

      out->bindings[out->num_bindings++] = (kido_spv_binding_t){
          .set = set,
          .binding = b,
          .desc_type = dtype,
          .readonly = readonly,
          .input_att_index = (dtype == VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT) ? v->input_att_idx : 0u,
          .image_dim = img_dim,
      };
    }

    /* Keep reflected bindings sorted deterministically by (set, binding). */
    for (uint32_t a = 1u; a < out->num_bindings; a++) {
      kido_spv_binding_t key = out->bindings[a];
      uint32_t j = a;
      while (j > 0u && (out->bindings[j - 1u].set > key.set ||
                        (out->bindings[j - 1u].set == key.set &&
                         out->bindings[j - 1u].binding > key.binding))) {
        out->bindings[j] = out->bindings[j - 1u];
        j--;
      }
      out->bindings[j] = key;
    }
  }

  free(map.slots);
  if (!ok) memset(out, 0, sizeof(*out));
  return ok;
}

bool kido_vk_pack_immediate_push_data(uint32_t imm_size,
                                      uint32_t max_push_bytes,
                                      bool is_bytes,
                                      const uint8_t *bytes_src,
                                      uint32_t bytes_len,
                                      const uint8_t *buf_mapped,
                                      uint64_t buf_len,
                                      uint64_t buf_off,
                                      bool buf_gpu_dirty,
                                      uint8_t *out_dst,
                                      size_t out_cap) {
  if (!out_dst || imm_size < 4u || imm_size > 256u || (imm_size & 3u) != 0u) return false;
  if (imm_size > max_push_bytes || (size_t)imm_size > out_cap) return false;

  memset(out_dst, 0, imm_size);
  if (is_bytes) {
    if (!bytes_src || bytes_len == 0u) return false;
    uint32_t copy_len = (bytes_len < imm_size) ? bytes_len : imm_size;
    memcpy(out_dst, bytes_src, copy_len);
    return true;
  }

  if (!buf_mapped || buf_gpu_dirty || buf_off >= buf_len) return false;
  uint64_t avail = buf_len - buf_off;
  if (avail < (uint64_t)imm_size) return false;
  memcpy(out_dst, buf_mapped + buf_off, imm_size);
  return true;
}
