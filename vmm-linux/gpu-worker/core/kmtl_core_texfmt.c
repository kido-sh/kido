/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Backend-agnostic Metal pixel format sizing, aspect enumeration, and checked
 * texture transfer layout validation for libkmtl_worker_core.a (0 VK/DRM/Mesa).
 */
#include "kmtl_core_state.h"

#include <string.h>

static bool pixfmt_block_info(uint32_t fmt,
                              uint32_t *out_bw,
                              uint32_t *out_bh,
                              uint32_t *out_bb,
                              bool *out_compressed) {
  *out_bw = 1u;
  *out_bh = 1u;
  *out_bb = 0u;
  *out_compressed = false;
  switch (fmt) {
  /* 8-bit */
  case 1u:   /* A8Unorm */
  case 10u:  /* R8Unorm */
  case 11u:  /* R8Unorm_sRGB */
  case 12u:  /* R8Snorm */
  case 13u:  /* R8Uint */
  case 14u:  /* R8Sint */
  case 253u: /* Stencil8 */
  case 500u: /* YCbCr8_420_2P (plane 0 = 1B) */
    *out_bb = 1u;
    return true;
  /* 16-bit */
  case 20u:  /* R16Unorm */
  case 22u:  /* R16Snorm */
  case 23u:  /* R16Uint */
  case 24u:  /* R16Sint */
  case 25u:  /* R16Float */
  case 30u:  /* RG8Unorm */
  case 31u:  /* RG8Unorm_sRGB */
  case 32u:  /* RG8Snorm */
  case 33u:  /* RG8Uint */
  case 34u:  /* RG8Sint */
  case 40u:  /* B5G6R5Unorm */
  case 43u:  /* BGR5A1Unorm */
  case 250u: /* Depth16Unorm */
  case 505u: /* YCbCr10_420_2P (plane 0 = 2B) */
    *out_bb = 2u;
    return true;
  /* 32-bit */
  case 53u:  /* R32Uint */
  case 54u:  /* R32Sint */
  case 55u:  /* R32Float */
  case 60u:  /* RG16Unorm */
  case 62u:  /* RG16Snorm */
  case 63u:  /* RG16Uint */
  case 64u:  /* RG16Sint */
  case 65u:  /* RG16Float */
  case 70u:  /* RGBA8Unorm */
  case 71u:  /* RGBA8Unorm_sRGB */
  case 72u:  /* RGBA8Snorm */
  case 73u:  /* RGBA8Uint */
  case 74u:  /* RGBA8Sint */
  case 80u:  /* BGRA8Unorm */
  case 81u:  /* BGRA8Unorm_sRGB */
  case 90u:  /* RGB10A2Unorm */
  case 91u:  /* RGB10A2Uint */
  case 92u:  /* RG11B10Float */
  case 93u:  /* RGB9E5Float */
  case 94u:  /* BGR10A2Unorm */
  case 252u: /* Depth32Float */
  case 255u: /* Depth24Unorm_Stencil8 */
  case 554u: /* BGR10_XR */
  case 555u: /* BGR10_XR_sRGB */
    *out_bb = 4u;
    return true;
  /* 64-bit */
  case 103u: /* RG32Uint */
  case 104u: /* RG32Sint */
  case 105u: /* RG32Float */
  case 110u: /* RGBA16Unorm */
  case 112u: /* RGBA16Snorm */
  case 113u: /* RGBA16Uint */
  case 114u: /* RGBA16Sint */
  case 115u: /* RGBA16Float */
  case 260u: /* Depth32Float_Stencil8 */
  case 552u: /* BGRA10_XR */
  case 553u: /* BGRA10_XR_sRGB */
    *out_bb = 8u;
    return true;
  /* 128-bit */
  case 123u: /* RGBA32Uint */
  case 124u: /* RGBA32Sint */
  case 125u: /* RGBA32Float */
    *out_bb = 16u;
    return true;
  /* 4x4 8B compressed (BC1, BC4) */
  case 130u: /* BC1_RGBA */
  case 131u: /* BC1_RGBA_sRGB */
  case 140u: /* BC4_RUnorm */
  case 141u: /* BC4_RSnorm */
    *out_bw = 4u;
    *out_bh = 4u;
    *out_bb = 8u;
    *out_compressed = true;
    return true;
  /* 4x4 16B compressed (BC2, BC3, BC5, BC6H, BC7, EAC, ASTC 4x4) */
  case 132u: /* BC2_RGBA */
  case 133u: /* BC2_RGBA_sRGB */
  case 134u: /* BC3_RGBA */
  case 135u: /* BC3_RGBA_sRGB */
  case 142u: /* BC5_RGUnorm */
  case 143u: /* BC5_RGSnorm */
  case 150u: /* BC6H_RGBFloat */
  case 151u: /* BC6H_RGBUfloat */
  case 152u: /* BC7_RGBAUnorm */
  case 153u: /* BC7_RGBAUnorm_sRGB */
  case 178u: /* EAC_RGBA8 */
  case 179u: /* EAC_RGBA8_sRGB */
  case 186u: /* ASTC_4x4_sRGB */
  case 204u: /* ASTC_4x4_LDR */
    *out_bw = 4u; *out_bh = 4u; *out_bb = 16u; *out_compressed = true;
    return true;
  /* ASTC 2D LDR/sRGB footprints 5x4 .. 12x12 (16B per block; note gaps at 191 and 209) */
  case 187u: case 205u: /* ASTC_5x4 */
    *out_bw = 5u; *out_bh = 4u; *out_bb = 16u; *out_compressed = true;
    return true;
  case 188u: case 206u: /* ASTC_5x5 */
    *out_bw = 5u; *out_bh = 5u; *out_bb = 16u; *out_compressed = true;
    return true;
  case 189u: case 207u: /* ASTC_6x5 */
    *out_bw = 6u; *out_bh = 5u; *out_bb = 16u; *out_compressed = true;
    return true;
  case 190u: case 208u: /* ASTC_6x6 */
    *out_bw = 6u; *out_bh = 6u; *out_bb = 16u; *out_compressed = true;
    return true;
  case 192u: case 210u: /* ASTC_8x5 */
    *out_bw = 8u; *out_bh = 5u; *out_bb = 16u; *out_compressed = true;
    return true;
  case 193u: case 211u: /* ASTC_8x6 */
    *out_bw = 8u; *out_bh = 6u; *out_bb = 16u; *out_compressed = true;
    return true;
  case 194u: case 212u: /* ASTC_8x8 */
    *out_bw = 8u; *out_bh = 8u; *out_bb = 16u; *out_compressed = true;
    return true;
  case 195u: case 213u: /* ASTC_10x5 */
    *out_bw = 10u; *out_bh = 5u; *out_bb = 16u; *out_compressed = true;
    return true;
  case 196u: case 214u: /* ASTC_10x6 */
    *out_bw = 10u; *out_bh = 6u; *out_bb = 16u; *out_compressed = true;
    return true;
  case 197u: case 215u: /* ASTC_10x8 */
    *out_bw = 10u; *out_bh = 8u; *out_bb = 16u; *out_compressed = true;
    return true;
  case 198u: case 216u: /* ASTC_10x10 */
    *out_bw = 10u; *out_bh = 10u; *out_bb = 16u; *out_compressed = true;
    return true;
  case 199u: case 217u: /* ASTC_12x10 */
    *out_bw = 12u; *out_bh = 10u; *out_bb = 16u; *out_compressed = true;
    return true;
  case 200u: case 218u: /* ASTC_12x12 */
    *out_bw = 12u; *out_bh = 12u; *out_bb = 16u; *out_compressed = true;
    return true;
  default:
    return false;
  }
}

uint32_t kmtl_pixfmt_bytes_per_pixel(uint32_t fmt) {
  uint32_t bw = 1u, bh = 1u, bb = 0u;
  bool comp = false;
  if (!pixfmt_block_info(fmt, &bw, &bh, &bb, &comp)) return 0u;
  return bb;
}

bool kmtl_pixfmt_aspect_info(uint32_t mtl_pixel_format, kmtl_tex_aspect_info_t *out) {
  if (!out) return false;
  memset(out, 0, sizeof(*out));
  out->block_w = 1u;
  out->block_h = 1u;
  switch (mtl_pixel_format) {
  case 250u: /* Depth16Unorm */
    out->aspect_count = 1u;
    out->aspect_codes[0] = 1u;
    out->aspect_bpp[0] = 2u;
    out->is_depth = true;
    return true;
  case 252u: /* Depth32Float */
    out->aspect_count = 1u;
    out->aspect_codes[0] = 1u;
    out->aspect_bpp[0] = 4u;
    out->is_depth = true;
    return true;
  case 253u: /* Stencil8 */
    out->aspect_count = 1u;
    out->aspect_codes[0] = 2u;
    out->aspect_bpp[0] = 1u;
    out->is_stencil = true;
    return true;
  case 255u: /* Depth24Unorm_Stencil8 */
  case 260u: /* Depth32Float_Stencil8 */
    out->aspect_count = 2u;
    out->aspect_codes[0] = 1u;
    out->aspect_bpp[0] = 4u;
    out->aspect_codes[1] = 2u;
    out->aspect_bpp[1] = 1u;
    out->is_depth = true;
    out->is_stencil = true;
    return true;
  default: {
    uint32_t bw = 1u, bh = 1u, bb = 0u;
    bool comp = false;
    if (!pixfmt_block_info(mtl_pixel_format, &bw, &bh, &bb, &comp)) return false;
    out->aspect_count = 1u;
    out->aspect_codes[0] = 0u;
    out->aspect_bpp[0] = bb;
    out->block_w = bw;
    out->block_h = bh;
    out->is_compressed = comp;
    out->is_a8 = (mtl_pixel_format == 1u);
    out->is_ycbcr_2p = (mtl_pixel_format == 500u || mtl_pixel_format == 505u);
    return true;
  }
  }
}

uint32_t kmtl_texture_resolve_xfer_aspect(uint32_t mtl_pixel_format,
                                          uint32_t region_flags,
                                          uint32_t *out_bpp) {
  kmtl_tex_aspect_info_t ai;
  if (!kmtl_pixfmt_aspect_info(mtl_pixel_format, &ai)) {
    if (out_bpp) *out_bpp = 0u;
    return 0u;
  }
  if (ai.is_depth && ai.is_stencil) {
    if ((region_flags & 2u) != 0u) {
      if (out_bpp) *out_bpp = ai.aspect_bpp[1];
      return ai.aspect_codes[1]; /* 2 = stencil */
    }
    if (out_bpp) *out_bpp = ai.aspect_bpp[0];
    return ai.aspect_codes[0]; /* 1 = depth */
  }
  if (out_bpp) *out_bpp = ai.aspect_bpp[0];
  return ai.aspect_codes[0];
}

uint32_t kmtl_texture_slice_count(const struct kmtl_texture_desc *desc) {
  if (!desc) return 0u;
  if (desc->texture_type == 7u) return 1u; /* MTLTextureType3D */
  uint32_t arr = desc->array_length ? desc->array_length : 1u;
  if (desc->texture_type == 5u || desc->texture_type == 6u) { /* Cube / CubeArray */
    if (arr > UINT32_MAX / 6u) return 0u;
    return arr * 6u;
  }
  return arr;
}

bool kmtl_texture_compute_total_bytes(const struct kmtl_texture_desc *desc,
                                      uint32_t *out_bpp,
                                      uint64_t *out_total_bytes) {
  if (!desc || !out_total_bytes) return false;
  kmtl_tex_aspect_info_t ai;
  if (!kmtl_pixfmt_aspect_info(desc->pixel_format, &ai)) return false;
  uint32_t bpp = kmtl_pixfmt_bytes_per_pixel(desc->pixel_format);
  if (bpp == 0u) return false;
  uint32_t base_w = desc->width;
  uint32_t base_h = (desc->texture_type == 0u || desc->texture_type == 1u) ? 1u : desc->height;
  uint32_t base_d = (desc->texture_type == 7u) ? (desc->depth ? desc->depth : 1u) : 1u;
  if (base_w == 0u || base_h == 0u || base_d == 0u) return false;
  if (base_w > 16384u || base_h > 16384u || base_d > 2048u) return false;
  if ((desc->texture_type == 5u || desc->texture_type == 6u) && base_w != base_h) return false;
  uint32_t mips = desc->mipmap_level_count ? desc->mipmap_level_count : 1u;
  uint32_t slices = kmtl_texture_slice_count(desc);
  uint32_t samples = desc->sample_count ? desc->sample_count : 1u;
  if (mips > 16u || slices == 0u || slices > 2048u || samples > 16u) return false;

  uint32_t aspect_sum_bpp = 0u;
  for (uint32_t a = 0u; a < ai.aspect_count; a++) aspect_sum_bpp += ai.aspect_bpp[a];
  uint32_t eff_bpp = aspect_sum_bpp > bpp ? aspect_sum_bpp : bpp;

  uint64_t total = 0ULL;
  uint32_t mw = base_w;
  uint32_t mh = base_h;
  uint32_t md = base_d;
  for (uint32_t m = 0u; m < mips; m++) {
    uint64_t bx = ((uint64_t)mw + (uint64_t)ai.block_w - 1ULL) / (uint64_t)ai.block_w;
    uint64_t by = ((uint64_t)mh + (uint64_t)ai.block_h - 1ULL) / (uint64_t)ai.block_h;
    uint64_t units = bx * by;
    if (units > UINT64_MAX / (uint64_t)md) return false;
    units *= (uint64_t)md;
    if (units > UINT64_MAX / (uint64_t)eff_bpp) return false;
    uint64_t level_bytes = units * (uint64_t)eff_bpp;
    if (ai.is_ycbcr_2p) {
      /* 4:2:0 plane 1 adds (ceil(mw/2) * ceil(mh/2) * 2 * eff_bpp) = ~0.5x plane 0. */
      uint64_t cw = ((uint64_t)mw + 1ULL) / 2ULL;
      uint64_t ch = ((uint64_t)mh + 1ULL) / 2ULL;
      uint64_t p1 = cw * ch * (uint64_t)(eff_bpp * 2u);
      if (p1 > UINT64_MAX - level_bytes) return false;
      level_bytes += p1;
    }
    if (level_bytes > UINT64_MAX / (uint64_t)slices) return false;
    uint64_t slice_bytes = level_bytes * (uint64_t)slices;
    if (slice_bytes > UINT64_MAX / (uint64_t)samples) return false;
    slice_bytes *= (uint64_t)samples;
    if (slice_bytes > UINT64_MAX - total) return false;
    total += slice_bytes;
    if (mw > 1u) mw >>= 1;
    if (mh > 1u) mh >>= 1;
    if (md > 1u) md >>= 1;
  }
  if (out_bpp) *out_bpp = bpp;
  *out_total_bytes = total;
  return true;
}

bool kmtl_texture_validate_xfer_layout(const struct kmtl_texture_desc *desc,
                                       uint32_t aspect_bpp,
                                       uint32_t slice,
                                       uint32_t level,
                                       uint32_t ox,
                                       uint32_t oy,
                                       uint32_t oz,
                                       uint32_t w,
                                       uint32_t h,
                                       uint32_t d,
                                       uint64_t bpr_in,
                                       uint64_t bpi_in,
                                       uint64_t host_len,
                                       uint64_t *out_bpr,
                                       uint64_t *out_bpi,
                                       uint64_t *out_need_host) {
  if (!desc || aspect_bpp == 0u || w == 0u || h == 0u || d == 0u) return false;
  kmtl_tex_aspect_info_t ai;
  if (!kmtl_pixfmt_aspect_info(desc->pixel_format, &ai)) return false;
  uint32_t mips = desc->mipmap_level_count ? desc->mipmap_level_count : 1u;
  uint32_t slices = ai.is_ycbcr_2p ? 2u : kmtl_texture_slice_count(desc);
  if (mips > 16u || slices == 0u || level >= mips || slice >= slices) return false;

  uint32_t mw = desc->width >> level;
  uint32_t base_h = (desc->texture_type == 0u || desc->texture_type == 1u) ? 1u : desc->height;
  uint32_t mh = base_h >> level;
  uint32_t base_d = (desc->texture_type == 7u) ? (desc->depth ? desc->depth : 1u) : 1u;
  uint32_t md = (desc->texture_type == 7u) ? (base_d >> level) : 1u;
  if (ai.is_ycbcr_2p && slice == 1u) {
    mw = (mw + 1u) / 2u;
    mh = (mh + 1u) / 2u;
    aspect_bpp = (desc->pixel_format == 505u) ? 4u : 2u;
  }
  if (mw == 0u) mw = 1u;
  if (mh == 0u) mh = 1u;
  if (md == 0u) md = 1u;

  if (ox > mw || w > mw - ox || oy > mh || h > mh - oy || oz > md || d > md - oz) {
    return false;
  }
  if (ai.is_compressed) {
    if ((ox % ai.block_w) != 0u || (oy % ai.block_h) != 0u) return false;
    if ((ox + w < mw && (w % ai.block_w) != 0u) || (oy + h < mh && (h % ai.block_h) != 0u)) {
      return false;
    }
  }

  uint64_t bx = ((uint64_t)w + (uint64_t)ai.block_w - 1ULL) / (uint64_t)ai.block_w;
  uint64_t by = ((uint64_t)h + (uint64_t)ai.block_h - 1ULL) / (uint64_t)ai.block_h;
  if (bx > UINT64_MAX / (uint64_t)aspect_bpp) return false;
  uint64_t row_bytes = bx * (uint64_t)aspect_bpp;
  uint64_t bpr = bpr_in ? bpr_in : row_bytes;
  if (bpr < row_bytes) return false;
  if (bpr > UINT64_MAX / by) return false;
  uint64_t min_bpi = bpr * by;
  uint64_t bpi = bpi_in ? bpi_in : min_bpi;
  if (d > 1u && bpi < min_bpi) return false;

  uint64_t rows_span = (by - 1ULL) * bpr;
  if (row_bytes > UINT64_MAX - rows_span) return false;
  uint64_t plane_tail = rows_span + row_bytes;
  uint64_t need_host = plane_tail;
  if (d > 1u) {
    uint64_t z_cnt = (uint64_t)(d - 1u);
    if (bpi > (UINT64_MAX - plane_tail) / z_cnt) return false;
    need_host = z_cnt * bpi + plane_tail;
  }
  if (need_host > host_len) return false;

  if (out_bpr) *out_bpr = bpr;
  if (out_bpi) *out_bpi = bpi;
  if (out_need_host) *out_need_host = need_host;
  return true;
}

static bool tex_type_compat_view(uint32_t parent_type, uint32_t view_type) {
  switch (parent_type) {
  case 0u:
  case 1u:
    return view_type == 0u || view_type == 1u;
  case 2u:
  case 3u:
  case 5u:
  case 6u:
    return view_type == 2u || view_type == 3u || view_type == 5u || view_type == 6u;
  case 4u:
  case 8u:
    return view_type == 4u || view_type == 8u;
  case 7u:
    return view_type == 7u;
  default:
    return false;
  }
}

bool kmtl_texture_validate_view_desc(const struct kmtl_texture_desc *parent_desc,
                                     struct kmtl_texture_desc *view_desc) {
  if (!parent_desc || !view_desc) return false;
  if (!tex_type_compat_view(parent_desc->texture_type, view_desc->texture_type)) return false;
  if (kmtl_pixfmt_bytes_per_pixel(view_desc->pixel_format) == 0u) return false;

  kmtl_tex_aspect_info_t pai;
  bool parent_ycbcr = kmtl_pixfmt_aspect_info(parent_desc->pixel_format, &pai) && pai.is_ycbcr_2p;
  uint32_t pmips = parent_desc->mipmap_level_count ? parent_desc->mipmap_level_count : 1u;
  uint32_t pslices = parent_ycbcr ? 2u : kmtl_texture_slice_count(parent_desc);
  if (pmips == 0u || pslices == 0u) return false;

  uint32_t vlc = view_desc->level_count;
  if (vlc == 0u) {
    vlc = view_desc->mipmap_level_count
              ? view_desc->mipmap_level_count
              : (pmips > view_desc->base_level ? pmips - view_desc->base_level : 0u);
  }
  uint32_t vsc = view_desc->slice_count;
  if (vsc == 0u) {
    vsc = pslices > view_desc->base_slice ? pslices - view_desc->base_slice : 0u;
  }
  if (vlc == 0u || vsc == 0u ||
      view_desc->base_level > pmips || vlc > pmips - view_desc->base_level ||
      view_desc->base_slice > pslices || vsc > pslices - view_desc->base_slice) {
    return false;
  }

  uint32_t vw = (view_desc->base_level < 32u) ? (parent_desc->width >> view_desc->base_level) : 0u;
  uint32_t vh = (view_desc->base_level < 32u) ? (parent_desc->height >> view_desc->base_level) : 0u;
  if (parent_ycbcr && view_desc->base_slice == 1u) {
    vw = (vw + 1u) / 2u;
    vh = (vh + 1u) / 2u;
  }
  if (vw == 0u) vw = 1u;
  if (vh == 0u) vh = 1u;
  uint32_t vd = 1u;
  if (parent_desc->texture_type == 7u) {
    vd = (view_desc->base_level < 32u) ? (parent_desc->depth >> view_desc->base_level) : 0u;
    if (vd == 0u) vd = 1u;
  }

  uint32_t arr_len = 1u;
  if (view_desc->texture_type == 5u) {
    if (vsc != 6u || vw != vh) return false;
    arr_len = 1u;
  } else if (view_desc->texture_type == 6u) {
    if (vsc < 6u || (vsc % 6u) != 0u || vw != vh) return false;
    arr_len = vsc / 6u;
  } else if (view_desc->texture_type == 0u || view_desc->texture_type == 2u ||
             view_desc->texture_type == 4u || view_desc->texture_type == 7u) {
    if (vsc != 1u) return false;
    arr_len = 1u;
  } else {
    arr_len = vsc;
  }

  view_desc->width = vw;
  view_desc->height = (view_desc->texture_type == 0u || view_desc->texture_type == 1u) ? 1u : vh;
  view_desc->depth = vd;
  view_desc->mipmap_level_count = vlc;
  view_desc->level_count = vlc;
  view_desc->slice_count = vsc;
  view_desc->array_length = arr_len;
  view_desc->sample_count = parent_desc->sample_count ? parent_desc->sample_count : 1u;
  view_desc->storage_mode = parent_desc->storage_mode;
  return true;
}

static bool core_validate_attach_coords(const kmtl_cmd_tex_info_t *ti,
                                        uint32_t level,
                                        uint32_t slice,
                                        uint32_t depth_plane,
                                        uint32_t rp_layers) {
  if (!ti) return false;
  uint32_t tmips = ti->desc.mipmap_level_count ? ti->desc.mipmap_level_count : 1u;
  uint32_t tslices = kmtl_texture_slice_count(&ti->desc);
  if (level >= tmips) return false;
  if (ti->abs_base_level > UINT32_MAX - level ||
      ti->abs_base_level + level >= ti->backing_mips) {
    return false;
  }
  if (ti->desc.texture_type == 7u) {
    if (slice != 0u) return false;
    uint32_t md = (level < 32u) ? (ti->desc.depth >> level) : 0u;
    if (md == 0u) md = 1u;
    if (depth_plane >= md || rp_layers > md - depth_plane) return false;
    uint32_t bmd = (ti->abs_base_level + level < 32u)
                       ? (ti->backing_depth >> (ti->abs_base_level + level))
                       : 0u;
    if (bmd == 0u) bmd = 1u;
    if (depth_plane >= bmd || rp_layers > bmd - depth_plane) return false;
  } else {
    if (depth_plane != 0u) return false;
    if (slice >= tslices || rp_layers > tslices - slice) return false;
    if (ti->abs_base_slice > UINT32_MAX - slice) return false;
    uint32_t eff_layer = ti->abs_base_slice + slice;
    if (eff_layer >= ti->backing_layers || rp_layers > ti->backing_layers - eff_layer) {
      return false;
    }
  }
  return true;
}

static bool core_valid_load_store(uint32_t load_action, uint32_t store_action, bool *out_resolve) {
  if (load_action > 2u || store_action > 4u) return false;
  if (out_resolve) *out_resolve = (store_action == 2u || store_action == 3u);
  return true;
}

int32_t kmtl_validate_render_pass_cmd(const struct kmtl_cmd_begin_render_pass *rp,
                                      const struct kmtl_rp_color_attach *colors,
                                      const kmtl_cmd_lookup_t *lookup) {
  if (!rp || !lookup || !lookup->tex_info_lookup) return KMTL_OK;
  uint32_t rt_w = rp->rt_width;
  uint32_t rt_h = rp->rt_height;
  uint32_t rp_layers = (rp->rt_array_length > 1u) ? rp->rt_array_length : 1u;
  uint32_t rp_samples = 0u;

  for (uint32_t i = 0u; i < rp->color_count; i++) {
    const struct kmtl_rp_color_attach *ca = &colors[i];
    if (ca->tex_handle == 0ULL) continue;
    bool does_resolve = false;
    if (!core_valid_load_store(ca->load_action, ca->store_action, &does_resolve)) {
      return KMTL_ERR_INVAL;
    }
    kmtl_cmd_tex_info_t ti;
    if (!lookup->tex_info_lookup(lookup->ctx, lookup->client_id, ca->tex_handle, &ti)) {
      return KMTL_ERR_INVALID_HANDLE;
    }
    if (ti.is_iosurf_import && ti.grant_usage_mask != 0u && (ti.grant_usage_mask & 0x04u) == 0u) {
      return KMTL_ERR_PERM;
    }
    kmtl_tex_aspect_info_t ai;
    if (!kmtl_pixfmt_aspect_info(ti.desc.pixel_format, &ai) ||
        ai.is_depth || ai.is_stencil || ai.is_compressed || ai.is_ycbcr_2p || ti.is_sw_bc) {
      return KMTL_ERR_INVAL;
    }
    if (!core_validate_attach_coords(&ti, ca->level, ca->slice, ca->depth_plane, rp_layers)) {
      return KMTL_ERR_INVAL;
    }
    uint32_t sc = ti.desc.sample_count ? ti.desc.sample_count : 1u;
    if (rp_samples == 0u) rp_samples = sc;
    else if (rp_samples != sc) return KMTL_ERR_INVAL;

    uint32_t mw = (ca->level < 32u) ? (ti.desc.width >> ca->level) : 0u;
    uint32_t mh = (ca->level < 32u) ? (ti.desc.height >> ca->level) : 0u;
    if (mw == 0u) mw = 1u;
    if (mh == 0u) mh = 1u;
    if (rt_w == 0u) rt_w = mw;
    if (rt_h == 0u) rt_h = mh;
    if (rt_w > mw || rt_h > mh) return KMTL_ERR_INVAL;

    if (ca->resolve_tex_handle != 0ULL) {
      kmtl_cmd_tex_info_t rti;
      if (!lookup->tex_info_lookup(lookup->ctx, lookup->client_id, ca->resolve_tex_handle, &rti)) {
        return KMTL_ERR_INVALID_HANDLE;
      }
      if (rti.is_iosurf_import && rti.grant_usage_mask != 0u &&
          (rti.grant_usage_mask & 0x04u) == 0u) {
        return KMTL_ERR_PERM;
      }
      if (!core_validate_attach_coords(&rti, ca->resolve_level, ca->resolve_slice,
                                       ca->resolve_depth_plane, rp_layers)) {
        return KMTL_ERR_INVAL;
      }
      if (does_resolve && sc > 1u) {
        uint32_t rsc = rti.desc.sample_count ? rti.desc.sample_count : 1u;
        uint32_t rmw = (ca->resolve_level < 32u) ? (rti.desc.width >> ca->resolve_level) : 0u;
        uint32_t rmh = (ca->resolve_level < 32u) ? (rti.desc.height >> ca->resolve_level) : 0u;
        if (rmw == 0u) rmw = 1u;
        if (rmh == 0u) rmh = 1u;
        if (rsc != 1u || rti.desc.pixel_format != ti.desc.pixel_format ||
            rt_w > rmw || rt_h > rmh) {
          return KMTL_ERR_INVAL;
        }
      }
    }
  }

  kmtl_cmd_tex_info_t dti, sti;
  bool has_d = false, has_s = false;

  if (rp->depth.tex_handle != 0ULL) {
    bool does_resolve = false;
    if (!core_valid_load_store(rp->depth.load_action, rp->depth.store_action, &does_resolve) ||
        rp->depth.resolve_filter > 2u) {
      return KMTL_ERR_INVAL;
    }
    if (!lookup->tex_info_lookup(lookup->ctx, lookup->client_id, rp->depth.tex_handle, &dti)) {
      return KMTL_ERR_INVALID_HANDLE;
    }
    has_d = true;
    if (dti.is_iosurf_import && dti.grant_usage_mask != 0u &&
        (dti.grant_usage_mask & 0x04u) == 0u) {
      return KMTL_ERR_PERM;
    }
    kmtl_tex_aspect_info_t ai;
    if (!kmtl_pixfmt_aspect_info(dti.desc.pixel_format, &ai) || !ai.is_depth ||
        !core_validate_attach_coords(&dti, rp->depth.level, rp->depth.slice,
                                     rp->depth.depth_plane, rp_layers)) {
      return KMTL_ERR_INVAL;
    }
    uint32_t sc = dti.desc.sample_count ? dti.desc.sample_count : 1u;
    if (rp_samples == 0u) rp_samples = sc;
    else if (rp_samples != sc) return KMTL_ERR_INVAL;
    uint32_t mw = (rp->depth.level < 32u) ? (dti.desc.width >> rp->depth.level) : 0u;
    uint32_t mh = (rp->depth.level < 32u) ? (dti.desc.height >> rp->depth.level) : 0u;
    if (mw == 0u) mw = 1u;
    if (mh == 0u) mh = 1u;
    if (rt_w == 0u) rt_w = mw;
    if (rt_h == 0u) rt_h = mh;
    if (rt_w > mw || rt_h > mh) return KMTL_ERR_INVAL;

    if (rp->depth.resolve_tex_handle != 0ULL) {
      kmtl_cmd_tex_info_t rti;
      if (!lookup->tex_info_lookup(lookup->ctx, lookup->client_id,
                                   rp->depth.resolve_tex_handle, &rti)) {
        return KMTL_ERR_INVALID_HANDLE;
      }
      if (rti.is_iosurf_import && rti.grant_usage_mask != 0u &&
          (rti.grant_usage_mask & 0x04u) == 0u) {
        return KMTL_ERR_PERM;
      }
      if (!core_validate_attach_coords(&rti, rp->depth.resolve_level, rp->depth.resolve_slice,
                                       rp->depth.resolve_depth_plane, rp_layers)) {
        return KMTL_ERR_INVAL;
      }
      if (does_resolve && sc > 1u) {
        uint32_t rsc = rti.desc.sample_count ? rti.desc.sample_count : 1u;
        uint32_t rmw = (rp->depth.resolve_level < 32u)
                           ? (rti.desc.width >> rp->depth.resolve_level)
                           : 0u;
        uint32_t rmh = (rp->depth.resolve_level < 32u)
                           ? (rti.desc.height >> rp->depth.resolve_level)
                           : 0u;
        if (rmw == 0u) rmw = 1u;
        if (rmh == 0u) rmh = 1u;
        if (rsc != 1u || rti.desc.pixel_format != dti.desc.pixel_format ||
            rt_w > rmw || rt_h > rmh) {
          return KMTL_ERR_INVAL;
        }
      }
    }
  }

  if (rp->stencil.tex_handle != 0ULL) {
    bool does_resolve = false;
    if (!core_valid_load_store(rp->stencil.load_action, rp->stencil.store_action, &does_resolve) ||
        rp->stencil.resolve_filter > 1u) {
      return KMTL_ERR_INVAL;
    }
    if (!lookup->tex_info_lookup(lookup->ctx, lookup->client_id, rp->stencil.tex_handle, &sti)) {
      return KMTL_ERR_INVALID_HANDLE;
    }
    has_s = true;
    if (sti.is_iosurf_import && sti.grant_usage_mask != 0u &&
        (sti.grant_usage_mask & 0x04u) == 0u) {
      return KMTL_ERR_PERM;
    }
    kmtl_tex_aspect_info_t ai;
    if (!kmtl_pixfmt_aspect_info(sti.desc.pixel_format, &ai) || !ai.is_stencil ||
        !core_validate_attach_coords(&sti, rp->stencil.level, rp->stencil.slice,
                                     rp->stencil.depth_plane, rp_layers)) {
      return KMTL_ERR_INVAL;
    }
    uint32_t sc = sti.desc.sample_count ? sti.desc.sample_count : 1u;
    if (rp_samples == 0u) rp_samples = sc;
    else if (rp_samples != sc) return KMTL_ERR_INVAL;
    uint32_t mw = (rp->stencil.level < 32u) ? (sti.desc.width >> rp->stencil.level) : 0u;
    uint32_t mh = (rp->stencil.level < 32u) ? (sti.desc.height >> rp->stencil.level) : 0u;
    if (mw == 0u) mw = 1u;
    if (mh == 0u) mh = 1u;
    if (rt_w == 0u) rt_w = mw;
    if (rt_h == 0u) rt_h = mh;
    if (rt_w > mw || rt_h > mh) return KMTL_ERR_INVAL;

    if (rp->stencil.resolve_tex_handle != 0ULL) {
      kmtl_cmd_tex_info_t rti;
      if (!lookup->tex_info_lookup(lookup->ctx, lookup->client_id,
                                   rp->stencil.resolve_tex_handle, &rti)) {
        return KMTL_ERR_INVALID_HANDLE;
      }
      if (rti.is_iosurf_import && rti.grant_usage_mask != 0u &&
          (rti.grant_usage_mask & 0x04u) == 0u) {
        return KMTL_ERR_PERM;
      }
      if (!core_validate_attach_coords(&rti, rp->stencil.resolve_level, rp->stencil.resolve_slice,
                                       rp->stencil.resolve_depth_plane, rp_layers)) {
        return KMTL_ERR_INVAL;
      }
      if (does_resolve && sc > 1u) {
        uint32_t rsc = rti.desc.sample_count ? rti.desc.sample_count : 1u;
        uint32_t rmw = (rp->stencil.resolve_level < 32u)
                           ? (rti.desc.width >> rp->stencil.resolve_level)
                           : 0u;
        uint32_t rmh = (rp->stencil.resolve_level < 32u)
                           ? (rti.desc.height >> rp->stencil.resolve_level)
                           : 0u;
        if (rmw == 0u) rmw = 1u;
        if (rmh == 0u) rmh = 1u;
        if (rsc != 1u || rti.desc.pixel_format != sti.desc.pixel_format ||
            rt_w > rmw || rt_h > rmh) {
          return KMTL_ERR_INVAL;
        }
      }
    }
  }

  if (has_d && has_s) {
    if (dti.backing_id != sti.backing_id ||
        dti.abs_base_level + rp->depth.level != sti.abs_base_level + rp->stencil.level ||
        dti.abs_base_slice + rp->depth.slice != sti.abs_base_slice + rp->stencil.slice ||
        rp->depth.depth_plane != rp->stencil.depth_plane) {
      return KMTL_ERR_UNSUPP;
    }
  }

  return KMTL_OK;
}
