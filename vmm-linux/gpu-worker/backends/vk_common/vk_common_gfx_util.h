/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Metal-to-Vulkan format/enum translation tables and SPIR-V descriptor
 * reflection utilities for kido-vk-worker Vulkan 1.3 graphics.
 */
#pragma once

#include "kmtl_proto.h"
#include "vk_common_a8_alias.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <vulkan/vulkan.h>

/* Matches Apple MTLFunctionType numeric values (MTLLibrary.h). */
#define KMTL_FN_TYPE_UNKNOWN 0u
#define KMTL_FN_TYPE_VERTEX 1u
#define KMTL_FN_TYPE_FRAGMENT 2u
#define KMTL_FN_TYPE_KERNEL 3u

/* Shared Vulkan 1.3 Descriptor Binding ABI constants. */
#define KMTL_VK_TEX_BINDING_BASE 32u
#define KMTL_VK_SAMP_BINDING_BASE 48u
#define KMTL_VK_INPUT_ATT_BINDING_BASE 64u
#define KMTL_VK_MAX_GFX_TEXTURES 16u
#define KMTL_VK_MAX_GFX_SAMPLERS 16u
#define KMTL_VK_MAX_INPUT_ATT 8u
#define KMTL_VK_MAX_SPV_BINDINGS 64u
#define KIDO_VK_MAX_SPIRV_BYTES (8u * 1024u * 1024u)

#define MTL_FMT_A8_UNORM 1u
#define MTL_FMT_R8_UNORM 10u
#define MTL_FMT_R8_UINT 13u
#define MTL_FMT_R8_SINT 14u
#define MTL_FMT_R16_UNORM 20u
#define MTL_FMT_R16_UINT 23u
#define MTL_FMT_R16_SINT 24u
#define MTL_FMT_RG8_UNORM 30u
#define MTL_FMT_RG8_UINT 33u
#define MTL_FMT_RG8_SINT 34u
#define MTL_FMT_R32_UINT 53u
#define MTL_FMT_R32_SINT 54u
#define MTL_FMT_RG16_UNORM 60u
#define MTL_FMT_RG16_UINT 63u
#define MTL_FMT_RG16_SINT 64u
#define MTL_FMT_RGBA8_UNORM 70u
#define MTL_FMT_RGBA8_SRGB 71u
#define MTL_FMT_RGBA8_UINT 73u
#define MTL_FMT_RGBA8_SINT 74u
#define MTL_FMT_BGRA8_UNORM 80u
#define MTL_FMT_BGRA8_SRGB 81u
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
#define MTL_FMT_RGBA32_FLOAT 125u
#define MTL_FMT_DEPTH32_FLOAT 252u
#define MTL_FMT_DEPTH32_STENCIL8 260u
#define MTL_FMT_YCBCR8_420_2P 500u
#define MTL_FMT_YCBCR10_420_2P 505u
#define MTL_FMT_BGRA10_XR 552u
#define MTL_FMT_BGRA10_XR_SRGB 553u
#define MTL_FMT_BGR10_XR 554u
#define MTL_FMT_BGR10_XR_SRGB 555u

#define KIDO_VK_FMT_FALLBACK_D32S8       (1u << 0)
#define KIDO_VK_FMT_FALLBACK_D24S8       (1u << 1)
#define KIDO_VK_FMT_FALLBACK_S8_TO_D24S8 (1u << 2)

typedef struct {
  uint32_t mtl_format;
  VkFormat vk_format;
  uint32_t block_w;
  uint32_t block_h;
  uint32_t block_bytes;
  VkImageAspectFlags aspect_mask;
  bool is_depth;
  bool is_stencil;
  bool is_d32s8_fallback_d24s8;
  bool is_s8_fallback_d24s8;
  bool is_compressed;
  bool is_srgb;
  bool is_a8_swizzle;
  bool is_uint;
  bool is_sint;
  bool is_xr10;
  bool is_ycbcr_2p;
  VkFormat plane1_vk_format;
  uint32_t plane1_block_bytes;
} kido_vk_pixfmt_t;

typedef struct {
  uint32_t set;
  uint32_t binding;
  VkDescriptorType desc_type;
  bool readonly;
  uint32_t input_att_index;
  uint32_t image_dim; /* SPIR-V Dim: 0=1D, 1=2D, 2=3D, 3=Cube */
} kido_spv_binding_t;

typedef struct {
  uint32_t mtl_fn_type; /* KMTL_FN_TYPE_{VERTEX,FRAGMENT,KERNEL} */
  char entry_name[128];
  bool has_push_constants;
  bool uses_ray_query;
  bool uses_clip_distance;
  bool uses_shader_layer;
  bool uses_stencil_export;
  bool uses_sample_shading;
  bool uses_storage_img_read_no_fmt;
  bool uses_storage_img_write_no_fmt;
  bool uses_atomics;
  uint32_t num_bindings;
  kido_spv_binding_t bindings[KMTL_VK_MAX_SPV_BINDINGS];
  uint32_t buf_mask[2];          /* set 0 / set 1: bits 0..30 for [[buffer(i)]] */
  uint32_t buf_readonly_mask[2]; /* readonly subset of buf_mask */
  uint32_t accel_mask[2];        /* set 0 / set 1: bits 0..30 for acceleration_structure */
  uint32_t tex_mask[2];          /* set 0 / set 1: bits 0..15 for [[texture(i)]] */
  uint32_t storage_tex_mask[2];  /* storage image subset of tex_mask */
  uint32_t storage_readable_tex_mask[2]; /* storage images without NonReadable */
  uint32_t storage_writable_tex_mask[2]; /* storage images without NonWritable */
  uint32_t samp_mask[2];         /* set 0 / set 1: bits 0..15 for [[sampler(i)]] */
  uint32_t input_att_mask;       /* set 1: bits 0..7 for fragment [[color(i)]] input attachments */
} kido_spv_info_t;

static inline bool kido_spv_uses_storage_stores_or_atomics(const kido_spv_info_t *info,
                                                           uint32_t set) {
  if (!info || set >= 2u) return false;
  return info->uses_atomics ||
         ((info->buf_mask[set] & ~info->buf_readonly_mask[set]) != 0u) ||
         (info->storage_writable_tex_mask[set] != 0u);
}

/* Map Metal MTLPixelFormat -> Vulkan format and layout metadata.
 * fmt_flags selects capability-gated depth/stencil fallbacks (KIDO_VK_FMT_FALLBACK_*). */
bool kido_vk_map_pixel_format_ex(uint32_t mtl_format, uint32_t fmt_flags, kido_vk_pixfmt_t *out);

/* Legacy wrapper: if fallback_d32s8 is true, Depth24Unorm_Stencil8 maps to D32_SFLOAT_S8_UINT. */
bool kido_vk_map_pixel_format(uint32_t mtl_format, bool fallback_d32s8, kido_vk_pixfmt_t *out);

/* Convert between float32 depth pixels and Vulkan D24_UNORM_S8_UINT depth aspect (24-bit low UNORM). */
void kido_vk_f32_to_d24_unorm(const uint8_t *src_f32, uint8_t *dst_d24, uint32_t count);
void kido_vk_d24_unorm_to_f32(const uint8_t *src_d24, uint8_t *dst_f32, uint32_t count);

/* Map Metal MTLVertexFormat -> VkFormat. */
bool kido_vk_map_vertex_format(uint32_t mtl_vfmt, VkFormat *out);

/* Return byte size for a supported MTLVertexFormat, or 0 if unsupported. */
uint32_t kido_vk_vertex_format_size(uint32_t mtl_vfmt);

/* Return Vulkan aspect-exact guest block byte size for buffer-image transfers. */
uint32_t kido_vk_aspect_block_bytes(const kido_vk_pixfmt_t *pf, VkImageAspectFlags aspect);

/* Return Vulkan backing image texel/block byte size (e.g. 4 for A8Unorm->RGBA8, 8 for XR10->RGBA16F). */
uint32_t kido_vk_backing_block_bytes(const kido_vk_pixfmt_t *pf);

/* Return canonical sampled-view component swizzle for A8Unorm backed by RGBA8: (0, 0, 0, A). */
VkComponentMapping kido_vk_a8_swizzle(void);

/* Check whether a texture view pixel format is Vulkan format-compatibility-class compatible with its parent. */
bool kido_vk_formats_view_compatible(const kido_vk_pixfmt_t *parent, const kido_vk_pixfmt_t *view);

/* Check whether an IOSurface texture alias matches its backing format, image type, and layout invariants. */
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
                                     uint32_t alias_sw_astc);

/* Return a 64-bit unpredictable hash seed from OS CSPRNG (getrandom / arc4random_buf / urandom). */
uint64_t kido_vk_random_u64(void);

/* Validate vertex attribute and buffer layout descriptors (plus optional VkPhysicalDeviceLimits). */
bool kido_vk_validate_vertex_desc_limits(const struct kmtl_vertex_attr_desc *attrs,
                                         uint32_t num_attrs,
                                         const struct kmtl_vertex_layout_desc *layouts,
                                         uint32_t num_layouts,
                                         const VkPhysicalDeviceLimits *limits,
                                         uint32_t *out_input_buf_mask);

/* Validate vertex attribute and buffer layout descriptors and build layout bitmask. */
bool kido_vk_validate_vertex_desc(const struct kmtl_vertex_attr_desc *attrs,
                                  uint32_t num_attrs,
                                  const struct kmtl_vertex_layout_desc *layouts,
                                  uint32_t num_layouts,
                                  uint32_t *out_input_buf_mask);

/* Overflow-safe bounds validation for vertex/instance draw ranges against bound buffers. */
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
                                  uint64_t instance_count);

/* Overflow-safe render-pass attachment mip/slice/depth_plane validation. */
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
                                        uint32_t *out_abs_layer);

/* Map Metal MTLTextureType -> VkImageType + VkImageViewType. */
bool kido_vk_map_texture_type(uint32_t mtl_type, VkImageType *out_img_type, VkImageViewType *out_view_type);

/* Map Metal MTLTextureSwizzle (0..5) -> VkComponentSwizzle. */
VkComponentSwizzle kido_vk_map_swizzle(uint8_t mtl_swizzle);

/* Compose parent and child VkComponentMapping swizzles for chained texture views. */
VkComponentMapping kido_vk_compose_swizzle(VkComponentMapping parent, VkComponentMapping child);

/* Return true when all four swizzle channels are identity (required for render attachments). */
bool kido_vk_swizzle_is_identity(VkComponentMapping m);

/* Convert Apple XR10 (552..555) pixels to/from RGBA16F stand-in backing pixels. */
void kido_vk_xr10_to_rgba16f(uint32_t mtl_format,
                             const uint8_t *src,
                             uint16_t *dst_rgba16f,
                             uint32_t pixel_count);
void kido_vk_rgba16f_to_xr10(uint32_t mtl_format,
                             const uint16_t *src_rgba16f,
                             uint8_t *dst,
                             uint32_t pixel_count);

/* Map Metal depth/stencil resolve filters to supported Vulkan VkResolveModeFlagBits. */
VkResolveModeFlagBits kido_vk_map_depth_resolve_mode(uint32_t mtl_filter,
                                                     VkResolveModeFlags supported);
VkResolveModeFlagBits kido_vk_map_stencil_resolve_mode(uint32_t mtl_filter,
                                                       VkResolveModeFlagBits depth_mode,
                                                       VkResolveModeFlags supported,
                                                       bool independent_resolve);

/* Map Metal MTLColorWriteMask (Red=8, Green=4, Blue=2, Alpha=1) -> VkColorComponentFlags. */
VkColorComponentFlags kido_vk_map_color_write_mask(uint32_t mtl_mask);

/* Map Metal MTLColorWriteMask for a specific target format (restricts A8Unorm->RGBA8 to Alpha). */
VkColorComponentFlags kido_vk_map_color_write_mask_for_format(const kido_vk_pixfmt_t *pf,
                                                              uint32_t mtl_mask);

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

/*
 * Pack push-constant bytes for a promoted AddressSpace::Immediate buffer slot.
 * Validates 4..=256B size, 4-byte alignment, device maxPushConstantsSize, and
 * source bounds; zero-pads short setBytes slices and rejects unmapped/dirty buffers.
 */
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
                                      size_t out_cap);
