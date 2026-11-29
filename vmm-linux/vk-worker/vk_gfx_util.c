/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "vk_gfx_util.h"

#include <stdlib.h>
#include <string.h>

#define SPV_MAGIC 0x07230203u
#define SPV_OP_ENTRY_POINT 15u
#define SPV_OP_TYPE_IMAGE 25u
#define SPV_OP_TYPE_SAMPLER 26u
#define SPV_OP_TYPE_SAMPLED_IMAGE 27u
#define SPV_OP_TYPE_STRUCT 30u
#define SPV_OP_TYPE_POINTER 32u
#define SPV_OP_VARIABLE 59u
#define SPV_OP_DECORATE 71u
#define SPV_OP_MEMBER_DECORATE 72u

#define SPV_EXEC_VERTEX 0u
#define SPV_EXEC_FRAGMENT 4u
#define SPV_EXEC_GLCOMPUTE 5u

#define SPV_SC_UNIFORM_CONSTANT 0u
#define SPV_SC_UNIFORM 2u
#define SPV_SC_PUSH_CONSTANT 9u
#define SPV_SC_STORAGE_BUFFER 12u

#define SPV_DEC_BLOCK 2u
#define SPV_DEC_BUFFER_BLOCK 3u
#define SPV_DEC_NON_WRITABLE 24u
#define SPV_DEC_BINDING 33u
#define SPV_DEC_DESCRIPTOR_SET 34u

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

typedef enum {
  SPV_ID_NONE = 0,
  SPV_ID_STRUCT,
  SPV_ID_IMAGE,
  SPV_ID_SAMPLER,
  SPV_ID_SAMPLED_IMAGE,
  SPV_ID_POINTER,
  SPV_ID_VARIABLE,
} spv_id_kind_t;

typedef struct {
  spv_id_kind_t kind;
  uint32_t type_id;       /* pointee for POINTER, ptr_type for VARIABLE */
  uint32_t storage_class;
  uint32_t sampled;       /* for OpTypeImage */
  bool is_block;
  bool is_buffer_block;
  bool non_writable;
  bool has_member_dec;
  bool all_members_non_writable;
  bool has_set;
  bool has_binding;
  uint32_t set;
  uint32_t binding;
} spv_id_meta_t;

bool kido_spirv_reflect(const uint32_t *words, size_t bytes, kido_spv_info_t *out) {
  memset(out, 0, sizeof(*out));
  if (!words || bytes < 20u || (bytes & 3u) != 0u) return false;
  if (words[0] != SPV_MAGIC) return false;
  uint32_t bound = words[3];
  if (bound == 0u || bound > 1048576u) return false;

  spv_id_meta_t *meta = calloc(bound, sizeof(*meta));
  if (!meta) return false;

  size_t n = bytes / 4u;
  size_t i = 5u;
  bool ok = true;
  while (i < n) {
    uint32_t hdr = words[i];
    uint32_t wc = hdr >> 16;
    uint32_t op = hdr & 0xFFFFu;
    if (wc == 0u || i + wc > n) {
      ok = false;
      break;
    }

    switch (op) {
    case SPV_OP_ENTRY_POINT:
      if (wc >= 4u && out->mtl_fn_type == KMTL_FN_TYPE_UNKNOWN) {
        uint32_t em = words[i + 1u];
        if (em == SPV_EXEC_VERTEX) out->mtl_fn_type = KMTL_FN_TYPE_VERTEX;
        else if (em == SPV_EXEC_FRAGMENT) out->mtl_fn_type = KMTL_FN_TYPE_FRAGMENT;
        else if (em == SPV_EXEC_GLCOMPUTE) out->mtl_fn_type = KMTL_FN_TYPE_KERNEL;

        const char *ename = (const char *)&words[i + 3u];
        size_t max_bytes = (wc - 3u) * 4u;
        size_t elen = 0;
        while (elen < max_bytes && ename[elen] != '\0') elen++;
        if (elen >= sizeof(out->entry_name)) elen = sizeof(out->entry_name) - 1u;
        memcpy(out->entry_name, ename, elen);
        out->entry_name[elen] = '\0';
      }
      break;

    case SPV_OP_TYPE_IMAGE:
      if (wc >= 8u && words[i + 1u] < bound) {
        spv_id_meta_t *m = &meta[words[i + 1u]];
        m->kind = SPV_ID_IMAGE;
        m->sampled = words[i + 7u];
      }
      break;

    case SPV_OP_TYPE_SAMPLER:
      if (wc >= 2u && words[i + 1u] < bound) {
        meta[words[i + 1u]].kind = SPV_ID_SAMPLER;
      }
      break;

    case SPV_OP_TYPE_SAMPLED_IMAGE:
      if (wc >= 3u && words[i + 1u] < bound) {
        meta[words[i + 1u]].kind = SPV_ID_SAMPLED_IMAGE;
      }
      break;

    case SPV_OP_TYPE_STRUCT:
      if (wc >= 2u && words[i + 1u] < bound) {
        spv_id_meta_t *m = &meta[words[i + 1u]];
        m->kind = SPV_ID_STRUCT;
        m->all_members_non_writable = (wc > 2u);
      }
      break;

    case SPV_OP_TYPE_POINTER:
      if (wc >= 4u && words[i + 1u] < bound) {
        spv_id_meta_t *m = &meta[words[i + 1u]];
        m->kind = SPV_ID_POINTER;
        m->storage_class = words[i + 2u];
        m->type_id = words[i + 3u];
      }
      break;

    case SPV_OP_VARIABLE:
      if (wc >= 4u && words[i + 2u] < bound) {
        spv_id_meta_t *m = &meta[words[i + 2u]];
        m->kind = SPV_ID_VARIABLE;
        m->type_id = words[i + 1u];
        m->storage_class = words[i + 3u];
        if (m->storage_class == SPV_SC_PUSH_CONSTANT) {
          out->has_push_constants = true;
        }
      }
      break;

    case SPV_OP_DECORATE:
      if (wc >= 3u && words[i + 1u] < bound) {
        spv_id_meta_t *m = &meta[words[i + 1u]];
        uint32_t dec = words[i + 2u];
        if (dec == SPV_DEC_BLOCK) m->is_block = true;
        else if (dec == SPV_DEC_BUFFER_BLOCK) m->is_buffer_block = true;
        else if (dec == SPV_DEC_NON_WRITABLE) m->non_writable = true;
        else if (dec == SPV_DEC_DESCRIPTOR_SET && wc >= 4u) {
          m->has_set = true;
          m->set = words[i + 3u];
        } else if (dec == SPV_DEC_BINDING && wc >= 4u) {
          m->has_binding = true;
          m->binding = words[i + 3u];
        }
      }
      break;

    case SPV_OP_MEMBER_DECORATE:
      if (wc >= 4u && words[i + 1u] < bound) {
        spv_id_meta_t *m = &meta[words[i + 1u]];
        uint32_t dec = words[i + 3u];
        if (dec == SPV_DEC_NON_WRITABLE) {
          m->has_member_dec = true;
        }
      }
      break;

    default:
      break;
    }

    i += wc;
  }

  if (ok) {
    if (out->entry_name[0] == '\0') {
      memcpy(out->entry_name, "main", 5);
    }
    for (uint32_t id = 0; id < bound; id++) {
      const spv_id_meta_t *v = &meta[id];
      if (v->kind != SPV_ID_VARIABLE || !v->has_binding) continue;
      uint32_t set = v->has_set ? v->set : 0u;
      if (set > 1u) continue;
      uint32_t b = v->binding;
      if (v->type_id >= bound) continue;
      const spv_id_meta_t *pt = &meta[v->type_id];
      if (pt->kind != SPV_ID_POINTER || pt->type_id >= bound) continue;
      const spv_id_meta_t *inner = &meta[pt->type_id];

      VkDescriptorType dtype = VK_DESCRIPTOR_TYPE_MAX_ENUM;
      bool readonly = v->non_writable || inner->non_writable || inner->has_member_dec;

      if (v->storage_class == SPV_SC_STORAGE_BUFFER) {
        dtype = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
      } else if (v->storage_class == SPV_SC_UNIFORM) {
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
          dtype = VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER;
          readonly = true;
        } else if (inner->kind == SPV_ID_IMAGE) {
          if (inner->sampled == 2u) {
            dtype = VK_DESCRIPTOR_TYPE_STORAGE_IMAGE;
          } else {
            dtype = VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE;
            readonly = true;
          }
        }
      }

      if (dtype == VK_DESCRIPTOR_TYPE_MAX_ENUM) continue;
      if (out->num_bindings < KMTL_VK_MAX_SPV_BINDINGS) {
        out->bindings[out->num_bindings++] = (kido_spv_binding_t){
            .set = set,
            .binding = b,
            .desc_type = dtype,
            .readonly = readonly,
        };
      }
      if ((dtype == VK_DESCRIPTOR_TYPE_STORAGE_BUFFER || dtype == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER) &&
          b < KMTL_MAX_BUFFER_SLOTS) {
        out->buf_mask[set] |= (1u << b);
        if (readonly) out->buf_readonly_mask[set] |= (1u << b);
      } else if ((dtype == VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE || dtype == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE) &&
                 b >= KMTL_VK_TEX_BINDING_BASE && b < KMTL_VK_TEX_BINDING_BASE + KMTL_VK_MAX_GFX_TEXTURES) {
        uint32_t tslot = b - KMTL_VK_TEX_BINDING_BASE;
        out->tex_mask[set] |= (1u << tslot);
        if (dtype == VK_DESCRIPTOR_TYPE_STORAGE_IMAGE) out->storage_tex_mask[set] |= (1u << tslot);
      } else if (dtype == VK_DESCRIPTOR_TYPE_SAMPLER &&
                 b >= KMTL_VK_SAMP_BINDING_BASE && b < KMTL_VK_SAMP_BINDING_BASE + KMTL_VK_MAX_GFX_SAMPLERS) {
        uint32_t sslot = b - KMTL_VK_SAMP_BINDING_BASE;
        out->samp_mask[set] |= (1u << sslot);
      }
    }
  }

  free(meta);
  return ok;
}
