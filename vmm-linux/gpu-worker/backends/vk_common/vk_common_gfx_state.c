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
  return (VkColorComponentFlags)kido_vk_a8_map_write_mask(mtl_mask, false);
}

VkColorComponentFlags kido_vk_map_color_write_mask_for_format(const kido_vk_pixfmt_t *pf,
                                                              uint32_t mtl_mask) {
  return (VkColorComponentFlags)kido_vk_a8_map_write_mask(mtl_mask, pf && pf->is_a8_swizzle);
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

