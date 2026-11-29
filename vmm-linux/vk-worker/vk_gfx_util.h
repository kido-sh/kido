/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Metal-to-Vulkan format/enum translation tables and SPIR-V descriptor
 * reflection utilities for kido-vk-worker Stage G3 graphics.
 */
#pragma once

#include "../../vmm/kmtl_proto.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <vulkan/vulkan.h>

/* Matches Apple MTLFunctionType numeric values (MTLLibrary.h). */
#define KMTL_FN_TYPE_UNKNOWN 0u
#define KMTL_FN_TYPE_VERTEX 1u
#define KMTL_FN_TYPE_FRAGMENT 2u
#define KMTL_FN_TYPE_KERNEL 3u

/* Shared Stage G3 Descriptor Binding ABI constants. */
#define KMTL_VK_TEX_BINDING_BASE 32u
#define KMTL_VK_SAMP_BINDING_BASE 48u
#define KMTL_VK_MAX_GFX_TEXTURES 16u
#define KMTL_VK_MAX_GFX_SAMPLERS 16u
#define KMTL_VK_MAX_SPV_BINDINGS 64u

#define MTL_FMT_R8_UINT 13u
#define MTL_FMT_R8_SINT 14u
#define MTL_FMT_R16_UINT 23u
#define MTL_FMT_R16_SINT 24u
#define MTL_FMT_RG8_UINT 33u
#define MTL_FMT_RG8_SINT 34u
#define MTL_FMT_R32_UINT 53u
#define MTL_FMT_R32_SINT 54u
#define MTL_FMT_RG16_UINT 63u
#define MTL_FMT_RG16_SINT 64u
#define MTL_FMT_RGBA8_UNORM 70u
#define MTL_FMT_RGBA8_SRGB 71u
#define MTL_FMT_RGBA8_UINT 73u
#define MTL_FMT_RGBA8_SINT 74u
#define MTL_FMT_BGRA8_UNORM 80u
#define MTL_FMT_RGB10A2_UINT 91u
#define MTL_FMT_RGB9E5_FLOAT 93u
#define MTL_FMT_BGR10A2_UNORM 94u
#define MTL_FMT_RG32_UINT 103u
#define MTL_FMT_RG32_SINT 104u
#define MTL_FMT_RGBA16_UINT 113u
#define MTL_FMT_RGBA16_SINT 114u
#define MTL_FMT_RGBA16_FLOAT 115u
#define MTL_FMT_RGBA32_UINT 123u
#define MTL_FMT_RGBA32_SINT 124u

typedef struct {
  uint32_t mtl_format;
  VkFormat vk_format;
  uint32_t block_w;
  uint32_t block_h;
  uint32_t block_bytes;
  VkImageAspectFlags aspect_mask;
  bool is_depth;
  bool is_stencil;
  bool is_compressed;
  bool is_srgb;
  bool is_a8_swizzle;
  bool is_uint;
  bool is_sint;
} kido_vk_pixfmt_t;

typedef struct {
  uint32_t set;
  uint32_t binding;
  VkDescriptorType desc_type;
  bool readonly;
} kido_spv_binding_t;

typedef struct {
  uint32_t mtl_fn_type; /* KMTL_FN_TYPE_{VERTEX,FRAGMENT,KERNEL} */
  char entry_name[128];
  bool has_push_constants;
  uint32_t num_bindings;
  kido_spv_binding_t bindings[KMTL_VK_MAX_SPV_BINDINGS];
  uint32_t buf_mask[2];          /* set 0 / set 1: bits 0..30 for [[buffer(i)]] */
  uint32_t buf_readonly_mask[2]; /* readonly subset of buf_mask */
  uint32_t tex_mask[2];          /* set 0 / set 1: bits 0..15 for [[texture(i)]] */
  uint32_t storage_tex_mask[2];  /* storage image subset of tex_mask */
  uint32_t samp_mask[2];         /* set 0 / set 1: bits 0..15 for [[sampler(i)]] */
} kido_spv_info_t;

/* Map Metal MTLPixelFormat -> Vulkan format and layout metadata.
 * If fallback_d32s8 is true, Depth24Unorm_Stencil8 maps to D32_SFLOAT_S8_UINT. */
bool kido_vk_map_pixel_format(uint32_t mtl_format, bool fallback_d32s8, kido_vk_pixfmt_t *out);

/* Map Metal MTLVertexFormat -> VkFormat. */
bool kido_vk_map_vertex_format(uint32_t mtl_vfmt, VkFormat *out);

/* Map Metal MTLTextureType -> VkImageType + VkImageViewType. */
bool kido_vk_map_texture_type(uint32_t mtl_type, VkImageType *out_img_type, VkImageViewType *out_view_type);

/* Map Metal MTLTextureSwizzle (0..5) -> VkComponentSwizzle. */
VkComponentSwizzle kido_vk_map_swizzle(uint8_t mtl_swizzle);

/* Map Metal MTLColorWriteMask (Red=8, Green=4, Blue=2, Alpha=1) -> VkColorComponentFlags. */
VkColorComponentFlags kido_vk_map_color_write_mask(uint32_t mtl_mask);

/* Map Metal MTLBlendFactor (0..18) -> VkBlendFactor. */
bool kido_vk_map_blend_factor(uint8_t mtl_factor, VkBlendFactor *out);

/* Map Metal MTLBlendOperation (0..4) -> VkBlendOp. */
bool kido_vk_map_blend_op(uint8_t mtl_op, VkBlendOp *out);

/* Map Metal MTLCompareFunction (0..7) -> VkCompareOp. */
bool kido_vk_map_compare_op(uint32_t mtl_cmp, VkCompareOp *out);

/* Map Metal MTLStencilOperation (0..7) -> VkStencilOp. */
bool kido_vk_map_stencil_op(uint32_t mtl_op, VkStencilOp *out);

/* Map Metal MTLPrimitiveType (0..4) -> VkPrimitiveTopology. */
bool kido_vk_map_primitive_type(uint32_t mtl_pt, VkPrimitiveTopology *out);

/* Return canonical topology class (0=point, 1=line, 2=triangle) for a VkPrimitiveTopology. */
uint32_t kido_vk_topology_class(VkPrimitiveTopology topo);

/* Map Metal MTLLoadAction (0..2) -> VkAttachmentLoadOp. */
bool kido_vk_map_load_op(uint16_t mtl_load, VkAttachmentLoadOp *out);

/* Map Metal MTLStoreAction (0..5) -> VkAttachmentStoreOp + resolve flag. */
bool kido_vk_map_store_op(uint16_t mtl_store, VkAttachmentStoreOp *out_store, bool *out_resolve);

/* Map Metal MTLSamplerAddressMode (0..5) -> VkSamplerAddressMode. */
bool kido_vk_map_address_mode(uint32_t mtl_mode, bool has_mirror_clamp, VkSamplerAddressMode *out);

/* Map Metal MTLSamplerBorderColor (0..2) -> VkBorderColor. */
bool kido_vk_map_border_color(uint32_t mtl_border, VkBorderColor *out);

/* Map Metal sample count (1,2,4,8,16) -> VkSampleCountFlagBits. */
bool kido_vk_map_sample_count(uint32_t samples, VkSampleCountFlagBits *out);

/* Validate texture region coordinates and client buffer byte size. */
bool kido_vk_validate_tex_region(uint32_t tex_w,
                                 uint32_t tex_h,
                                 uint32_t tex_d,
                                 uint32_t mip_count,
                                 uint32_t total_slices,
                                 const kido_vk_pixfmt_t *pf,
                                 const struct kmtl_tex_region_req *r,
                                 uint64_t buf_len,
                                 uint64_t *out_min_row_bytes);

/* Reflect execution model, entry point name, push constants, and set 0/1 bindings from SPIR-V. */
bool kido_spirv_reflect(const uint32_t *words, size_t bytes, kido_spv_info_t *out);
