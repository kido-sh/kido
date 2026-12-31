/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#import "metal_graphics.h"
#import "metal_iosurface.h"
#import "kmtl_surface.h"

#if defined(__MAC_27_0)

#import <CoreFoundation/CoreFoundation.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
  KMTL_TEX_MAX_DEPTH = 2048,
  KMTL_TEX_MAX_ARRAY = 2048,
  KMTL_TEX_MAX_MIPS = 16,
  KMTL_TEX_MAX_SAMPLES = 16,
};

static void kmtl_release_cf_entry(kmtl_handle_entry_t *e) {
  if (e->obj) {
    CFRelease(e->obj);
    e->obj = NULL;
  }
}

bool kmtl_gfx_init(kmtl_gfx_state_t *g) {
  memset(g, 0, sizeof(*g));
  if (!kmtl_ht_init(&g->textures, 128, kmtl_release_cf_entry)) goto fail;
  if (!kmtl_ht_init(&g->samplers, 64, kmtl_release_cf_entry)) goto fail;
  if (!kmtl_ht_init(&g->depth_stencils, 64, kmtl_release_cf_entry)) goto fail;
  if (!kmtl_ht_init(&g->render_pipelines, 64, kmtl_release_cf_entry)) goto fail;
  if (!kmtl_ht_init(&g->accel_structs, 64, kmtl_release_cf_entry)) goto fail;
  if (!kmtl_ht_init(&g->fast_buffers, 256, NULL)) goto fail;
  if (!kmtl_ht_init(&g->fast_clients, 64, NULL)) goto fail;
  if (!kmtl_ht_init(&g->fast_queues, 64, NULL)) goto fail;
  if (!kmtl_ht_init(&g->fast_pipelines, 256, NULL)) goto fail;
  return true;
fail:
  kmtl_gfx_destroy(g);
  return false;
}

void kmtl_gfx_destroy(kmtl_gfx_state_t *g) {
  if (!g) return;
  kmtl_ht_destroy(&g->textures);
  kmtl_ht_destroy(&g->samplers);
  kmtl_ht_destroy(&g->depth_stencils);
  kmtl_ht_destroy(&g->render_pipelines);
  kmtl_ht_destroy(&g->accel_structs);
  kmtl_ht_destroy(&g->fast_buffers);
  kmtl_ht_destroy(&g->fast_clients);
  kmtl_ht_destroy(&g->fast_queues);
  kmtl_ht_destroy(&g->fast_pipelines);
}

void kmtl_gfx_clear_all(kmtl_gfx_state_t *g) {
  if (!g) return;
  kmtl_ht_clear(&g->textures);
  kmtl_ht_clear(&g->samplers);
  kmtl_ht_clear(&g->depth_stencils);
  kmtl_ht_clear(&g->render_pipelines);
  kmtl_ht_clear(&g->accel_structs);
  kmtl_ht_clear(&g->fast_buffers);
  kmtl_ht_clear(&g->fast_clients);
  kmtl_ht_clear(&g->fast_queues);
  kmtl_ht_clear(&g->fast_pipelines);
}

void kmtl_gfx_close_client(kmtl_gfx_state_t *g, uint32_t client_id) {
  if (!g) return;
  kmtl_ht_remove_client(&g->textures, client_id);
  kmtl_ht_remove_client(&g->samplers, client_id);
  kmtl_ht_remove_client(&g->depth_stencils, client_id);
  kmtl_ht_remove_client(&g->render_pipelines, client_id);
  kmtl_ht_remove_client(&g->accel_structs, client_id);
  kmtl_ht_remove_client(&g->fast_buffers, client_id);
  kmtl_ht_remove_client(&g->fast_queues, client_id);
  kmtl_ht_remove_client(&g->fast_pipelines, client_id);
}

void kmtl_gfx_register_buffer(kmtl_gfx_state_t *g,
                              uint64_t handle,
                              uint32_t client_id,
                              KidoMetalBufferSlot *slot) {
  if (!g || !slot || handle == 0) return;
  kmtl_handle_entry_t e = {
    .handle = handle,
    .client_id = client_id,
    .flags = 0,
    .obj = (__bridge void *)slot,
    .aux0 = slot.alignedLen,
    .aux1 = (uint64_t)(uintptr_t)(__bridge void *)slot.mtlBuffer,
  };
  (void)kmtl_ht_insert(&g->fast_buffers, e);
}

void kmtl_gfx_unregister_buffer(kmtl_gfx_state_t *g, uint64_t handle) {
  if (!g || handle == 0) return;
  (void)kmtl_ht_remove(&g->fast_buffers, handle, 0);
}

API_AVAILABLE(macos(27.0))
void kmtl_gfx_register_client(kmtl_gfx_state_t *g, uint32_t client_id, KidoMetalClientState *cs) {
  if (!g || !cs || client_id == 0) return;
  kmtl_handle_entry_t e = {
    .handle = (uint64_t)client_id,
    .client_id = client_id,
    .flags = 0,
    .obj = (__bridge void *)cs,
    .aux0 = 0,
    .aux1 = 0,
  };
  (void)kmtl_ht_insert(&g->fast_clients, e);
}

void kmtl_gfx_unregister_client(kmtl_gfx_state_t *g, uint32_t client_id) {
  if (!g || client_id == 0) return;
  (void)kmtl_ht_remove(&g->fast_clients, (uint64_t)client_id, 0);
}

API_AVAILABLE(macos(27.0))
void kmtl_gfx_register_queue(kmtl_gfx_state_t *g,
                             uint64_t handle,
                             uint32_t client_id,
                             KidoMetalQueueState *qs) {
  if (!g || !qs || handle == 0) return;
  kmtl_handle_entry_t e = {
    .handle = handle,
    .client_id = client_id,
    .flags = 0,
    .obj = (__bridge void *)qs,
    .aux0 = 0,
    .aux1 = 0,
  };
  (void)kmtl_ht_insert(&g->fast_queues, e);
}

void kmtl_gfx_unregister_queue(kmtl_gfx_state_t *g, uint64_t handle) {
  if (!g || handle == 0) return;
  (void)kmtl_ht_remove(&g->fast_queues, handle, 0);
}

void kmtl_gfx_register_pipeline(kmtl_gfx_state_t *g,
                                uint64_t handle,
                                uint32_t client_id,
                                KidoMetalObjEntry *entry,
                                id<MTLComputePipelineState> pso) {
  if (!g || !entry || !pso || handle == 0) return;
  kmtl_handle_entry_t e = {
    .handle = handle,
    .client_id = client_id,
    .flags = 0,
    .obj = (__bridge void *)entry,
    .aux0 = 0,
    .aux1 = (uint64_t)(uintptr_t)(__bridge void *)pso,
  };
  (void)kmtl_ht_insert(&g->fast_pipelines, e);
}

void kmtl_gfx_unregister_pipeline(kmtl_gfx_state_t *g, uint64_t handle) {
  if (!g || handle == 0) return;
  (void)kmtl_ht_remove(&g->fast_pipelines, handle, 0);
}

bool kmtl_pixel_format_layout(uint32_t fmt, kmtl_pixfmt_info_t *out) {
  out->block_w = 1;
  out->block_h = 1;
  switch ((MTLPixelFormat)fmt) {
  case MTLPixelFormatA8Unorm:
  case MTLPixelFormatR8Unorm:
  case MTLPixelFormatR8Unorm_sRGB:
  case MTLPixelFormatR8Snorm:
  case MTLPixelFormatR8Uint:
  case MTLPixelFormatR8Sint:
  case MTLPixelFormatStencil8:
    out->block_bytes = 1;
    return true;
  case MTLPixelFormatR16Unorm:
  case MTLPixelFormatR16Snorm:
  case MTLPixelFormatR16Uint:
  case MTLPixelFormatR16Sint:
  case MTLPixelFormatR16Float:
  case MTLPixelFormatRG8Unorm:
  case MTLPixelFormatRG8Unorm_sRGB:
  case MTLPixelFormatRG8Snorm:
  case MTLPixelFormatRG8Uint:
  case MTLPixelFormatRG8Sint:
  case MTLPixelFormatB5G6R5Unorm:
  case MTLPixelFormatA1BGR5Unorm:
  case MTLPixelFormatABGR4Unorm:
  case MTLPixelFormatBGR5A1Unorm:
  case MTLPixelFormatDepth16Unorm:
    out->block_bytes = 2;
    return true;
  case MTLPixelFormatR32Uint:
  case MTLPixelFormatR32Sint:
  case MTLPixelFormatR32Float:
  case MTLPixelFormatRG16Unorm:
  case MTLPixelFormatRG16Snorm:
  case MTLPixelFormatRG16Uint:
  case MTLPixelFormatRG16Sint:
  case MTLPixelFormatRG16Float:
  case MTLPixelFormatRGBA8Unorm:
  case MTLPixelFormatRGBA8Unorm_sRGB:
  case MTLPixelFormatRGBA8Snorm:
  case MTLPixelFormatRGBA8Uint:
  case MTLPixelFormatRGBA8Sint:
  case MTLPixelFormatBGRA8Unorm:
  case MTLPixelFormatBGRA8Unorm_sRGB:
  case MTLPixelFormatRGB10A2Unorm:
  case MTLPixelFormatRGB10A2Uint:
  case MTLPixelFormatRG11B10Float:
  case MTLPixelFormatRGB9E5Float:
  case MTLPixelFormatBGR10A2Unorm:
  case MTLPixelFormatBGR10_XR:
  case MTLPixelFormatBGR10_XR_sRGB:
  case MTLPixelFormatDepth32Float:
  case MTLPixelFormatDepth24Unorm_Stencil8:
  case MTLPixelFormatX24_Stencil8:
    out->block_bytes = 4;
    return true;
  case MTLPixelFormatRG32Uint:
  case MTLPixelFormatRG32Sint:
  case MTLPixelFormatRG32Float:
  case MTLPixelFormatRGBA16Unorm:
  case MTLPixelFormatRGBA16Snorm:
  case MTLPixelFormatRGBA16Uint:
  case MTLPixelFormatRGBA16Sint:
  case MTLPixelFormatRGBA16Float:
  case MTLPixelFormatBGRA10_XR:
  case MTLPixelFormatBGRA10_XR_sRGB:
  case MTLPixelFormatDepth32Float_Stencil8:
  case MTLPixelFormatX32_Stencil8:
    out->block_bytes = 8;
    return true;
  case MTLPixelFormatRGBA32Uint:
  case MTLPixelFormatRGBA32Sint:
  case MTLPixelFormatRGBA32Float:
    out->block_bytes = 16;
    return true;
  case MTLPixelFormatBC1_RGBA:
  case MTLPixelFormatBC1_RGBA_sRGB:
  case MTLPixelFormatBC4_RUnorm:
  case MTLPixelFormatBC4_RSnorm:
  case MTLPixelFormatEAC_R11Unorm:
  case MTLPixelFormatEAC_R11Snorm:
  case MTLPixelFormatETC2_RGB8:
  case MTLPixelFormatETC2_RGB8_sRGB:
  case MTLPixelFormatETC2_RGB8A1:
  case MTLPixelFormatETC2_RGB8A1_sRGB:
    out->block_w = 4;
    out->block_h = 4;
    out->block_bytes = 8;
    return true;
  case MTLPixelFormatBC2_RGBA:
  case MTLPixelFormatBC2_RGBA_sRGB:
  case MTLPixelFormatBC3_RGBA:
  case MTLPixelFormatBC3_RGBA_sRGB:
  case MTLPixelFormatBC5_RGUnorm:
  case MTLPixelFormatBC5_RGSnorm:
  case MTLPixelFormatBC6H_RGBFloat:
  case MTLPixelFormatBC6H_RGBUfloat:
  case MTLPixelFormatBC7_RGBAUnorm:
  case MTLPixelFormatBC7_RGBAUnorm_sRGB:
  case MTLPixelFormatEAC_RG11Unorm:
  case MTLPixelFormatEAC_RG11Snorm:
  case MTLPixelFormatEAC_RGBA8:
  case MTLPixelFormatEAC_RGBA8_sRGB:
  case MTLPixelFormatASTC_4x4_sRGB:
  case MTLPixelFormatASTC_4x4_LDR:
  case MTLPixelFormatASTC_4x4_HDR:
    out->block_w = 4;
    out->block_h = 4;
    out->block_bytes = 16;
    return true;
  case MTLPixelFormatASTC_5x4_sRGB:
  case MTLPixelFormatASTC_5x4_LDR:
  case MTLPixelFormatASTC_5x4_HDR:
    out->block_w = 5;
    out->block_h = 4;
    out->block_bytes = 16;
    return true;
  case MTLPixelFormatASTC_5x5_sRGB:
  case MTLPixelFormatASTC_5x5_LDR:
  case MTLPixelFormatASTC_5x5_HDR:
    out->block_w = 5;
    out->block_h = 5;
    out->block_bytes = 16;
    return true;
  case MTLPixelFormatASTC_6x5_sRGB:
  case MTLPixelFormatASTC_6x5_LDR:
  case MTLPixelFormatASTC_6x5_HDR:
    out->block_w = 6;
    out->block_h = 5;
    out->block_bytes = 16;
    return true;
  case MTLPixelFormatASTC_6x6_sRGB:
  case MTLPixelFormatASTC_6x6_LDR:
  case MTLPixelFormatASTC_6x6_HDR:
    out->block_w = 6;
    out->block_h = 6;
    out->block_bytes = 16;
    return true;
  case MTLPixelFormatASTC_8x5_sRGB:
  case MTLPixelFormatASTC_8x5_LDR:
  case MTLPixelFormatASTC_8x5_HDR:
    out->block_w = 8;
    out->block_h = 5;
    out->block_bytes = 16;
    return true;
  case MTLPixelFormatASTC_8x6_sRGB:
  case MTLPixelFormatASTC_8x6_LDR:
  case MTLPixelFormatASTC_8x6_HDR:
    out->block_w = 8;
    out->block_h = 6;
    out->block_bytes = 16;
    return true;
  case MTLPixelFormatASTC_8x8_sRGB:
  case MTLPixelFormatASTC_8x8_LDR:
  case MTLPixelFormatASTC_8x8_HDR:
    out->block_w = 8;
    out->block_h = 8;
    out->block_bytes = 16;
    return true;
  case MTLPixelFormatASTC_10x5_sRGB:
  case MTLPixelFormatASTC_10x5_LDR:
  case MTLPixelFormatASTC_10x5_HDR:
    out->block_w = 10;
    out->block_h = 5;
    out->block_bytes = 16;
    return true;
  case MTLPixelFormatASTC_10x6_sRGB:
  case MTLPixelFormatASTC_10x6_LDR:
  case MTLPixelFormatASTC_10x6_HDR:
    out->block_w = 10;
    out->block_h = 6;
    out->block_bytes = 16;
    return true;
  case MTLPixelFormatASTC_10x8_sRGB:
  case MTLPixelFormatASTC_10x8_LDR:
  case MTLPixelFormatASTC_10x8_HDR:
    out->block_w = 10;
    out->block_h = 8;
    out->block_bytes = 16;
    return true;
  case MTLPixelFormatASTC_10x10_sRGB:
  case MTLPixelFormatASTC_10x10_LDR:
  case MTLPixelFormatASTC_10x10_HDR:
    out->block_w = 10;
    out->block_h = 10;
    out->block_bytes = 16;
    return true;
  case MTLPixelFormatASTC_12x10_sRGB:
  case MTLPixelFormatASTC_12x10_LDR:
  case MTLPixelFormatASTC_12x10_HDR:
    out->block_w = 12;
    out->block_h = 10;
    out->block_bytes = 16;
    return true;
  case MTLPixelFormatASTC_12x12_sRGB:
  case MTLPixelFormatASTC_12x12_LDR:
  case MTLPixelFormatASTC_12x12_HDR:
    out->block_w = 12;
    out->block_h = 12;
    out->block_bytes = 16;
    return true;
  default:
    /* Conservative fallback for uncommon formats: let Metal validate, require >= 1 B/px. */
    out->block_bytes = 1;
    return fmt != 0;
  }
}

static bool kmtl_validate_tex_region_bytes(id<MTLTexture> tex,
                                           const struct kmtl_tex_region_req *r,
                                           uint64_t buf_len) {
  if (r->width == 0 || r->height == 0 || r->depth == 0) return false;
  if (r->mipmap_level >= tex.mipmapLevelCount) return false;
  uint64_t totalSlices = (uint64_t)tex.arrayLength;
  if (tex.textureType == MTLTextureTypeCube || tex.textureType == MTLTextureTypeCubeArray) {
    totalSlices *= 6ULL;
  }
  if (r->slice >= totalSlices) return false;

  uint64_t mipW = (uint64_t)tex.width >> r->mipmap_level;
  uint64_t mipH = (uint64_t)tex.height >> r->mipmap_level;
  uint64_t mipD = (uint64_t)tex.depth >> r->mipmap_level;
  if (mipW == 0) mipW = 1;
  if (mipH == 0) mipH = 1;
  if (mipD == 0) mipD = 1;

  if (r->x > mipW || r->width > mipW - r->x) return false;
  if (r->y > mipH || r->height > mipH - r->y) return false;
  if (r->z > mipD || r->depth > mipD - r->z) return false;

  kmtl_pixfmt_info_t pf;
  if (!kmtl_pixel_format_layout((uint32_t)tex.pixelFormat, &pf)) return false;

  uint64_t blocksW = ((uint64_t)r->width + pf.block_w - 1ULL) / pf.block_w;
  uint64_t blocksH = ((uint64_t)r->height + pf.block_h - 1ULL) / pf.block_h;
  if (blocksW > UINT64_MAX / pf.block_bytes) return false;
  uint64_t minRowBytes = blocksW * pf.block_bytes;

  uint64_t effBpr = r->bytes_per_row;
  if (blocksH > 1) {
    if (effBpr < minRowBytes) return false;
  } else {
    if (effBpr > 0 && effBpr < minRowBytes) return false;
  }
  if (blocksH > 1 && effBpr > UINT64_MAX / (blocksH - 1ULL)) return false;
  uint64_t imgNeeded = (blocksH > 1 ? (blocksH - 1ULL) * effBpr : 0ULL);
  if (imgNeeded > UINT64_MAX - minRowBytes) return false;
  imgNeeded += minRowBytes;

  uint64_t totalNeeded = imgNeeded;
  if (r->depth > 1) {
    if (r->bytes_per_image < imgNeeded) return false;
    if (r->bytes_per_image > UINT64_MAX / ((uint64_t)r->depth - 1ULL)) return false;
    uint64_t priorSlices = ((uint64_t)r->depth - 1ULL) * r->bytes_per_image;
    if (priorSlices > UINT64_MAX - imgNeeded) return false;
    totalNeeded = priorSlices + imgNeeded;
  }
  return totalNeeded <= buf_len;
}

static bool kmtl_valid_blend_op(uint8_t op) {
  return op <= (uint8_t)MTLBlendOperationMax;
}

static bool kmtl_valid_blend_factor(uint8_t f) {
  return f <= (uint8_t)MTLBlendFactorOneMinusSource1Alpha;
}

static bool kmtl_valid_compare(uint32_t fn) {
  return fn <= (uint32_t)MTLCompareFunctionAlways;
}

static bool kmtl_valid_stencil_op(uint32_t op) {
  return op <= (uint32_t)MTLStencilOperationDecrementWrap;
}

static bool kmtl_valid_load_action(uint16_t a) {
  return a <= (uint16_t)MTLLoadActionClear;
}

static bool kmtl_valid_store_action(uint16_t a) {
  return a <= (uint16_t)MTLStoreActionCustomSampleDepthStore;
}

static bool kmtl_valid_primitive_type(uint32_t pt) {
  return pt <= (uint32_t)MTLPrimitiveTypeTriangleStrip;
}

API_AVAILABLE(macos(27.0))
MTLTextureDescriptor *_Nullable kmtl_build_mtl_texture_desc(id<MTLDevice> dev,
                                                            const struct kmtl_texture_desc *td) {
  if (!dev || !td) return nil;
  if (td->texture_type > (uint32_t)MTLTextureTypeTextureBuffer ||
      td->pixel_format == 0 ||
      td->width == 0 || td->width > KMTL_SURFACE_MAX_DIM ||
      td->height == 0 || td->height > KMTL_SURFACE_MAX_DIM ||
      td->depth == 0 || td->depth > KMTL_TEX_MAX_DEPTH ||
      td->array_length == 0 || td->array_length > KMTL_TEX_MAX_ARRAY ||
      td->mipmap_level_count == 0 || td->mipmap_level_count > KMTL_TEX_MAX_MIPS ||
      td->sample_count == 0 || td->sample_count > KMTL_TEX_MAX_SAMPLES ||
      td->storage_mode > KMTL_STORAGE_MODE_MEMORYLESS) {
    return nil;
  }
  if (td->sample_count > 1 && ![dev supportsTextureSampleCount:td->sample_count]) return nil;

  MTLTextureDescriptor *desc = [[MTLTextureDescriptor alloc] init];
  desc.textureType = (MTLTextureType)td->texture_type;
  desc.pixelFormat = (MTLPixelFormat)td->pixel_format;
  desc.width = td->width;
  desc.height = td->height;
  desc.depth = td->depth;
  desc.mipmapLevelCount = td->mipmap_level_count;
  desc.sampleCount = td->sample_count;
  desc.arrayLength = td->array_length;
  if (td->storage_mode == KMTL_STORAGE_MODE_PRIVATE) {
    desc.storageMode = MTLStorageModePrivate;
  } else if (td->storage_mode == KMTL_STORAGE_MODE_MEMORYLESS) {
    desc.storageMode = MTLStorageModeMemoryless;
  } else if (td->storage_mode == KMTL_STORAGE_MODE_MANAGED && !dev.hasUnifiedMemory) {
    desc.storageMode = MTLStorageModeManaged;
  } else {
    desc.storageMode = MTLStorageModeShared;
  }
  MTLTextureUsage usage = (MTLTextureUsage)td->usage;
  if (usage == MTLTextureUsageUnknown) {
    usage = (desc.storageMode == MTLStorageModeMemoryless)
                ? MTLTextureUsageRenderTarget
                : MTLTextureUsageShaderRead;
  }
  desc.usage = usage;
  desc.allowGPUOptimizedContents = (td->allow_gpu_optimized != 0);
  if (td->flags & KMTL_TEX_DESC_FLAG_SWIZZLE) {
    desc.swizzle = MTLTextureSwizzleChannelsMake(
        (MTLTextureSwizzle)td->swizzle[0], (MTLTextureSwizzle)td->swizzle[1],
        (MTLTextureSwizzle)td->swizzle[2], (MTLTextureSwizzle)td->swizzle[3]);
  }
  return desc;
}

API_AVAILABLE(macos(27.0))
MTLSamplerDescriptor *_Nullable kmtl_build_mtl_sampler_desc(const struct kmtl_sampler_desc *sd) {
  if (!sd) return nil;
  if (sd->min_filter > 2u ||
      sd->mag_filter > 2u ||
      sd->mip_filter > (uint32_t)MTLSamplerMipFilterLinear ||
      sd->s_address_mode > (uint32_t)MTLSamplerAddressModeClampToBorderColor ||
      sd->t_address_mode > (uint32_t)MTLSamplerAddressModeClampToBorderColor ||
      sd->r_address_mode > (uint32_t)MTLSamplerAddressModeClampToBorderColor ||
      sd->border_color > (uint32_t)MTLSamplerBorderColorOpaqueWhite ||
      !kmtl_valid_compare(sd->compare_function) ||
      sd->max_anisotropy == 0 || sd->max_anisotropy > 16u) {
    return nil;
  }
  MTLSamplerDescriptor *desc = [[MTLSamplerDescriptor alloc] init];
  desc.minFilter = (MTLSamplerMinMagFilter)sd->min_filter;
  desc.magFilter = (MTLSamplerMinMagFilter)sd->mag_filter;
  desc.mipFilter = (MTLSamplerMipFilter)sd->mip_filter;
  desc.maxAnisotropy = sd->max_anisotropy;
  desc.sAddressMode = (MTLSamplerAddressMode)sd->s_address_mode;
  desc.tAddressMode = (MTLSamplerAddressMode)sd->t_address_mode;
  desc.rAddressMode = (MTLSamplerAddressMode)sd->r_address_mode;
  desc.borderColor = (MTLSamplerBorderColor)sd->border_color;
  desc.normalizedCoordinates = (sd->normalized_coordinates != 0);
  desc.compareFunction = (MTLCompareFunction)sd->compare_function;
  desc.lodMinClamp = isnan(sd->lod_min_clamp) ? 0.0f : sd->lod_min_clamp;
  desc.lodMaxClamp = isnan(sd->lod_max_clamp) ? FLT_MAX : sd->lod_max_clamp;
  desc.lodAverage = (sd->lod_average != 0);
  desc.supportArgumentBuffers = (sd->support_argument_buffers != 0);
  return desc;
}

static MTLStencilDescriptor *kmtl_build_stencil_desc(const struct kmtl_stencil_desc *s) {
  MTLStencilDescriptor *d = [[MTLStencilDescriptor alloc] init];
  d.stencilCompareFunction = (MTLCompareFunction)s->stencil_compare_function;
  d.stencilFailureOperation = (MTLStencilOperation)s->stencil_failure_operation;
  d.depthFailureOperation = (MTLStencilOperation)s->depth_failure_operation;
  d.depthStencilPassOperation = (MTLStencilOperation)s->depth_stencil_pass_operation;
  d.readMask = s->read_mask;
  d.writeMask = s->write_mask;
  return d;
}

static bool kmtl_validate_stencil_desc(const struct kmtl_stencil_desc *s) {
  return kmtl_valid_compare(s->stencil_compare_function) &&
         kmtl_valid_stencil_op(s->stencil_failure_operation) &&
         kmtl_valid_stencil_op(s->depth_failure_operation) &&
         kmtl_valid_stencil_op(s->depth_stencil_pass_operation);
}

API_AVAILABLE(macos(27.0))
MTLDepthStencilDescriptor *_Nullable kmtl_build_mtl_depth_stencil_desc(const struct kmtl_depth_stencil_desc *dsd) {
  if (!dsd) return nil;
  if (!kmtl_valid_compare(dsd->depth_compare_function) ||
      (dsd->has_front_stencil && !kmtl_validate_stencil_desc(&dsd->front_stencil)) ||
      (dsd->has_back_stencil && !kmtl_validate_stencil_desc(&dsd->back_stencil))) {
    return nil;
  }
  MTLDepthStencilDescriptor *desc = [[MTLDepthStencilDescriptor alloc] init];
  desc.depthCompareFunction = (MTLCompareFunction)dsd->depth_compare_function;
  desc.depthWriteEnabled = (dsd->depth_write_enabled != 0);
  if (dsd->has_front_stencil) desc.frontFaceStencil = kmtl_build_stencil_desc(&dsd->front_stencil);
  if (dsd->has_back_stencil) desc.backFaceStencil = kmtl_build_stencil_desc(&dsd->back_stencil);
  return desc;
}

API_AVAILABLE(macos(27.0))
MTLRenderPipelineDescriptor *_Nullable kmtl_build_mtl_render_pso_desc(id<MTLDevice> dev,
                                                                      id<MTLFunction> vtxFn,
                                                                      id<MTLFunction> _Nullable fragFn,
                                                                      NSData *payload,
                                                                      NSString *_Nullable *_Nullable errOut) {
  if (!dev || !vtxFn || payload.length < sizeof(struct kmtl_render_pipeline_desc)) {
    if (errOut) *errOut = @"invalid render pipeline descriptor size";
    return nil;
  }
  const uint8_t *bytes = (const uint8_t *)payload.bytes;
  struct kmtl_render_pipeline_desc rpd;
  memcpy(&rpd, bytes, sizeof(rpd));
  if (rpd.num_vertex_attrs > KMTL_MAX_VERTEX_ATTRS ||
      rpd.num_vertex_layouts > KMTL_MAX_VERTEX_LAYOUTS ||
      rpd.label_len > 1024u ||
      rpd.input_primitive_topology > (uint32_t)MTLPrimitiveTopologyClassTriangle) {
    if (errOut) *errOut = @"invalid render pipeline descriptor counts";
    return nil;
  }
  size_t need = sizeof(rpd) +
                (size_t)rpd.num_vertex_attrs * sizeof(struct kmtl_vertex_attr_desc) +
                (size_t)rpd.num_vertex_layouts * sizeof(struct kmtl_vertex_layout_desc) +
                (size_t)rpd.label_len;
  if (need > payload.length) {
    if (errOut) *errOut = @"truncated render pipeline descriptor";
    return nil;
  }
  NSUInteger samples = rpd.raster_sample_count > 0 ? rpd.raster_sample_count : 1;
  if (samples > 1 && ![dev supportsTextureSampleCount:samples]) {
    if (errOut) *errOut = @"unsupported rasterSampleCount";
    return nil;
  }
  MTLRenderPipelineDescriptor *desc = [[MTLRenderPipelineDescriptor alloc] init];
  desc.vertexFunction = vtxFn;
  desc.fragmentFunction = fragFn;
  desc.rasterSampleCount = samples;
  desc.alphaToCoverageEnabled = (rpd.flags & KMTL_RPSO_FLAG_ALPHA_TO_COVERAGE) != 0;
  desc.alphaToOneEnabled = (rpd.flags & KMTL_RPSO_FLAG_ALPHA_TO_ONE) != 0;
  desc.rasterizationEnabled = (rpd.flags & KMTL_RPSO_FLAG_RASTER_ENABLED) != 0;
  desc.inputPrimitiveTopology = (MTLPrimitiveTopologyClass)rpd.input_primitive_topology;
  desc.depthAttachmentPixelFormat = (MTLPixelFormat)rpd.depth_pixel_format;
  desc.stencilAttachmentPixelFormat = (MTLPixelFormat)rpd.stencil_pixel_format;

  for (uint32_t i = 0; i < KMTL_MAX_COLOR_ATTACHMENTS; i++) {
    const struct kmtl_render_color_attach_desc *ca = &rpd.color_attachments[i];
    if (ca->pixel_format == 0 && !ca->blending_enabled && ca->write_mask == 0) continue;
    if (!kmtl_valid_blend_op(ca->rgb_blend_op) || !kmtl_valid_blend_op(ca->alpha_blend_op) ||
        !kmtl_valid_blend_factor(ca->src_rgb_blend) || !kmtl_valid_blend_factor(ca->dst_rgb_blend) ||
        !kmtl_valid_blend_factor(ca->src_alpha_blend) || !kmtl_valid_blend_factor(ca->dst_alpha_blend)) {
      if (errOut) *errOut = @"invalid color attachment blend settings";
      return nil;
    }
    MTLRenderPipelineColorAttachmentDescriptor *outCa = desc.colorAttachments[i];
    outCa.pixelFormat = (MTLPixelFormat)ca->pixel_format;
    outCa.writeMask = (MTLColorWriteMask)(ca->write_mask & 0xfu);
    outCa.blendingEnabled = (ca->blending_enabled != 0);
    outCa.rgbBlendOperation = (MTLBlendOperation)ca->rgb_blend_op;
    outCa.alphaBlendOperation = (MTLBlendOperation)ca->alpha_blend_op;
    outCa.sourceRGBBlendFactor = (MTLBlendFactor)ca->src_rgb_blend;
    outCa.destinationRGBBlendFactor = (MTLBlendFactor)ca->dst_rgb_blend;
    outCa.sourceAlphaBlendFactor = (MTLBlendFactor)ca->src_alpha_blend;
    outCa.destinationAlphaBlendFactor = (MTLBlendFactor)ca->dst_alpha_blend;
  }

  size_t pos = sizeof(rpd);
  if (rpd.num_vertex_attrs > 0 || rpd.num_vertex_layouts > 0) {
    MTLVertexDescriptor *vd = [MTLVertexDescriptor vertexDescriptor];
    for (uint32_t i = 0; i < rpd.num_vertex_attrs; i++) {
      struct kmtl_vertex_attr_desc va;
      memcpy(&va, bytes + pos, sizeof(va));
      pos += sizeof(va);
      if (va.attr_index >= KMTL_MAX_VERTEX_ATTRS || va.buffer_index >= KMTL_MAX_BUFFER_SLOTS) {
        if (errOut) *errOut = @"vertex attribute index out of range";
        return nil;
      }
      vd.attributes[va.attr_index].format = (MTLVertexFormat)va.format;
      vd.attributes[va.attr_index].offset = va.offset;
      vd.attributes[va.attr_index].bufferIndex = va.buffer_index;
    }
    for (uint32_t i = 0; i < rpd.num_vertex_layouts; i++) {
      struct kmtl_vertex_layout_desc vl;
      memcpy(&vl, bytes + pos, sizeof(vl));
      pos += sizeof(vl);
      if (vl.layout_index >= KMTL_MAX_VERTEX_LAYOUTS ||
          vl.step_function > (uint32_t)MTLVertexStepFunctionPerPatchControlPoint) {
        if (errOut) *errOut = @"vertex layout index or stepFunction invalid";
        return nil;
      }
      vd.layouts[vl.layout_index].stride =
          (vl.stride == KMTL_VERTEX_STRIDE_DYNAMIC) ? MTLBufferLayoutStrideDynamic : vl.stride;
      vd.layouts[vl.layout_index].stepFunction = (MTLVertexStepFunction)vl.step_function;
      vd.layouts[vl.layout_index].stepRate = vl.step_rate;
    }
    desc.vertexDescriptor = vd;
  }

  if (rpd.label_len > 0) {
    NSString *labelStr = [[NSString alloc] initWithBytes:bytes + pos length:rpd.label_len encoding:NSUTF8StringEncoding];
    if (labelStr) desc.label = labelStr;
  }
  return desc;
}

API_AVAILABLE(macos(27.0))
@implementation KidoMetalDevice (Graphics)

- (BOOL)handleGraphicsOpcode:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  if (!kmtl_is_graphics_opcode(req.opcode)) return NO;
  KidoMetalClientState *cs = self.clients[@(req.client_id)];
  if (!cs) {
    kmtl_reply_error_now(elem, KMTL_ERR_PERM, @"unknown client");
    return YES;
  }
  if (cs.removed) {
    kmtl_reply_error_now(elem, KMTL_ERR_DEV_REMOVED, @"GPU device removed");
    return YES;
  }
  const kmtl_hotplug_slot_t *hs = kmtl_hotplug_find_slot_const(&self->_hotplug, cs.slotId);
  if (!hs || !(hs->effective_features & KMTL_FEAT_GRAPHICS)) {
    kmtl_reply_error_now(elem, KMTL_ERR_UNSUPP, @"graphics opcodes disabled on compute-only GPU slot");
    return YES;
  }

  switch (req.opcode) {
  case KMTL_OP_CREATE_TEXTURE:
    [self handleCreateTexture:req element:elem];
    return YES;
  case KMTL_OP_DESTROY_TEXTURE:
    [self handleDestroyTexture:req element:elem];
    return YES;
  case KMTL_OP_TEXTURE_REPLACE_REGION:
    [self handleTextureReplaceRegion:req element:elem];
    return YES;
  case KMTL_OP_TEXTURE_GET_BYTES:
    [self handleTextureGetBytes:req element:elem];
    return YES;
  case KMTL_OP_CREATE_SAMPLER:
    [self handleCreateSampler:req element:elem];
    return YES;
  case KMTL_OP_DESTROY_SAMPLER:
    [self handleDestroySampler:req element:elem];
    return YES;
  case KMTL_OP_CREATE_DEPTH_STENCIL:
    [self handleCreateDepthStencil:req element:elem];
    return YES;
  case KMTL_OP_DESTROY_DEPTH_STENCIL:
    [self handleDestroyDepthStencil:req element:elem];
    return YES;
  case KMTL_OP_CREATE_RENDER_PIPELINE:
    [self handleCreateRenderPipeline:req element:elem];
    return YES;
  case KMTL_OP_DESTROY_RENDER_PIPELINE:
    [self handleDestroyRenderPipeline:req element:elem];
    return YES;
  default:
    return NO;
  }
}

#pragma mark - Textures

- (void)handleCreateTexture:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  KidoMetalClientState *cs = self.clients[@(req.client_id)];
  if (!cs) {
    kmtl_reply_error_now(elem, KMTL_ERR_PERM, @"unknown client");
    return;
  }
  if (cs.removed) {
    kmtl_reply_error_now(elem, KMTL_ERR_DEV_REMOVED, @"GPU device removed");
    return;
  }
  id<MTLDevice> dev = self.slotGPUs[@(cs.slotId)] ?: self.gpu;
  if (!dev) {
    kmtl_reply_error_now(elem, KMTL_ERR_DEV_REMOVED, @"GPU device unavailable");
    return;
  }
  if (self.quotas.max_tex_client > 0 &&
      kmtl_ht_count_client(&self->_gfx.textures, req.client_id) >= self.quotas.max_tex_client) {
    kmtl_reply_error_now(elem, KMTL_ERR_NOMEM, @"texture limit reached");
    return;
  }
  NSUInteger avail = elem.readBuffersAvailableByteCount;
  if (avail != sizeof(struct kmtl_texture_desc)) {
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"invalid texture descriptor size");
    return;
  }
  NSError *err = nil;
  struct kmtl_texture_desc td;
  if (![elem readBytesIntoBuffer:&td exactLength:sizeof(td) error:&err]) {
    kmtl_reply_error_now(elem, KMTL_ERR_IO, err.localizedDescription);
    return;
  }

  id<MTLTexture> tex = nil;
  id<MTLTexture> viewParentTex = nil;
  KidoMetalTexJournal *viewParentJournal = nil;
  if (td.flags & KMTL_TEX_DESC_FLAG_VIEW) {
    kmtl_handle_entry_t *pe = kmtl_ht_find(&self->_gfx.textures, td.parent_handle);
    if (!pe || pe->client_id != req.client_id || !pe->obj) {
      kmtl_reply_error_now(elem, KMTL_ERR_NOENT, @"unknown parent texture handle");
      return;
    }
    id<MTLTexture> parent = (__bridge id<MTLTexture>)pe->obj;
    viewParentTex = parent;
    viewParentJournal = self.textureJournals[@(td.parent_handle)];
    uint64_t parentSlices = (uint64_t)parent.arrayLength;
    if (parent.textureType == MTLTextureTypeCube || parent.textureType == MTLTextureTypeCubeArray) {
      parentSlices *= 6ULL;
    }
    if (td.texture_type > (uint32_t)MTLTextureTypeTextureBuffer ||
        td.level_count == 0 || td.slice_count == 0 ||
        (uint64_t)td.base_level + td.level_count > parent.mipmapLevelCount ||
        (uint64_t)td.base_slice + td.slice_count > parentSlices) {
      kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"invalid texture view range");
      return;
    }
    @try {
      if (td.flags & KMTL_TEX_DESC_FLAG_SWIZZLE) {
        MTLTextureSwizzleChannels sw = MTLTextureSwizzleChannelsMake(
            (MTLTextureSwizzle)td.swizzle[0], (MTLTextureSwizzle)td.swizzle[1],
            (MTLTextureSwizzle)td.swizzle[2], (MTLTextureSwizzle)td.swizzle[3]);
        tex = [parent newTextureViewWithPixelFormat:(MTLPixelFormat)td.pixel_format
                                        textureType:(MTLTextureType)td.texture_type
                                             levels:NSMakeRange(td.base_level, td.level_count)
                                             slices:NSMakeRange(td.base_slice, td.slice_count)
                                            swizzle:sw];
      } else {
        tex = [parent newTextureViewWithPixelFormat:(MTLPixelFormat)td.pixel_format
                                        textureType:(MTLTextureType)td.texture_type
                                             levels:NSMakeRange(td.base_level, td.level_count)
                                             slices:NSMakeRange(td.base_slice, td.slice_count)];
      }
    } @catch (NSException *ex) {
      kmtl_reply_error_now(elem, KMTL_ERR_INVAL, ex.reason ?: @"newTextureView rejected");
      return;
    }
  } else {
    if (td.texture_type > (uint32_t)MTLTextureTypeTextureBuffer ||
        td.pixel_format == 0 ||
        td.width == 0 || td.width > KMTL_SURFACE_MAX_DIM ||
        td.height == 0 || td.height > KMTL_SURFACE_MAX_DIM ||
        td.depth == 0 || td.depth > KMTL_TEX_MAX_DEPTH ||
        td.array_length == 0 || td.array_length > KMTL_TEX_MAX_ARRAY ||
        td.mipmap_level_count == 0 || td.mipmap_level_count > KMTL_TEX_MAX_MIPS ||
        td.sample_count == 0 || td.sample_count > KMTL_TEX_MAX_SAMPLES) {
      kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"invalid texture dimensions or format");
      return;
    }
    if (td.sample_count > 1 && ![dev supportsTextureSampleCount:td.sample_count]) {
      kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"unsupported texture sampleCount");
      return;
    }
    if (td.storage_mode > KMTL_STORAGE_MODE_MEMORYLESS) {
      kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"invalid texture storageMode");
      return;
    }

    MTLTextureDescriptor *desc = [[MTLTextureDescriptor alloc] init];
    desc.textureType = (MTLTextureType)td.texture_type;
    desc.pixelFormat = (MTLPixelFormat)td.pixel_format;
    desc.width = td.width;
    desc.height = td.height;
    desc.depth = td.depth;
    desc.mipmapLevelCount = td.mipmap_level_count;
    desc.sampleCount = td.sample_count;
    desc.arrayLength = td.array_length;
    if (td.storage_mode == KMTL_STORAGE_MODE_PRIVATE) {
      desc.storageMode = MTLStorageModePrivate;
    } else if (td.storage_mode == KMTL_STORAGE_MODE_MEMORYLESS) {
      desc.storageMode = MTLStorageModeMemoryless;
    } else if (td.storage_mode == KMTL_STORAGE_MODE_MANAGED && !dev.hasUnifiedMemory) {
      desc.storageMode = MTLStorageModeManaged;
    } else {
      desc.storageMode = MTLStorageModeShared;
    }
    MTLTextureUsage usage = (MTLTextureUsage)td.usage;
    if (usage == MTLTextureUsageUnknown) {
      usage = (desc.storageMode == MTLStorageModeMemoryless)
                  ? MTLTextureUsageRenderTarget
                  : MTLTextureUsageShaderRead;
    }
    desc.usage = usage;
    desc.allowGPUOptimizedContents = (td.allow_gpu_optimized != 0);
    if (td.flags & KMTL_TEX_DESC_FLAG_SWIZZLE) {
      desc.swizzle = MTLTextureSwizzleChannelsMake(
          (MTLTextureSwizzle)td.swizzle[0], (MTLTextureSwizzle)td.swizzle[1],
          (MTLTextureSwizzle)td.swizzle[2], (MTLTextureSwizzle)td.swizzle[3]);
    }

    @try {
      tex = [dev newTextureWithDescriptor:desc];
    } @catch (NSException *ex) {
      kmtl_reply_error_now(elem, KMTL_ERR_INVAL, ex.reason ?: @"newTextureWithDescriptor rejected");
      return;
    }
  }

  if (!tex) {
    kido_vmm_logf("CREATE_TEXTURE nil: cid=%u flags=0x%x tt=%u pf=%u %ux%ux%u mips=%u samp=%u arr=%u sm=%u u=0x%x opt=%u par=%llu bl=%u lc=%u bs=%u sc=%u swz=%u,%u,%u,%u",
                  req.client_id, td.flags, td.texture_type, td.pixel_format, td.width, td.height, td.depth,
                  td.mipmap_level_count, td.sample_count, td.array_length, td.storage_mode, td.usage,
                  td.allow_gpu_optimized, (unsigned long long)td.parent_handle, td.base_level, td.level_count,
                  td.base_slice, td.slice_count, td.swizzle[0], td.swizzle[1], td.swizzle[2], td.swizzle[3]);
    kmtl_reply_error_now(elem, KMTL_ERR_NOMEM, @"texture allocation failed");
    return;
  }

  uint64_t h = self.nextHandle++;
  kmtl_handle_entry_t entry = {
    .handle = h,
    .client_id = req.client_id,
    .flags = (uint32_t)tex.storageMode,
    .obj = (__bridge_retained void *)tex,
    .aux0 = ((uint64_t)tex.width & 0xFFFFFFFFULL) | (((uint64_t)tex.height & 0xFFFFFFFFULL) << 32),
    .aux1 = (uint64_t)tex.allocatedSize,
  };
  if (!kmtl_ht_insert(&self->_gfx.textures, entry)) {
    CFRelease(entry.obj);
    kmtl_reply_error_now(elem, KMTL_ERR_NOMEM, @"texture table insert failed");
    return;
  }
  KidoMetalTexJournal *tj = [KidoMetalTexJournal new];
  tj.desc = td;
  tj.parentTex = viewParentTex;
  tj.parentJournal = viewParentJournal;
  self.textureJournals[@(h)] = tj;

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = h;
  resp.arg0 = (uint64_t)tex.allocatedSize;
  resp.arg1 = ((uint64_t)tex.mipmapLevelCount & 0xFFFFFFFFULL) |
              (((uint64_t)tex.sampleCount & 0xFFFFFFFFULL) << 32);
  kmtl_reply_elem_now(elem, resp, NULL, 0);
}

- (void)handleDestroyTexture:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  kmtl_handle_entry_t *e = kmtl_ht_find(&self->_gfx.textures, req.handle);
  if (!e || e->client_id != req.client_id) {
    kmtl_reply_error_now(elem, KMTL_ERR_NOENT, @"unknown texture handle");
    return;
  }
  if ((e->flags & KMTL_TEX_ENTRY_FLAG_SWAPCHAIN) != 0) {
    kmtl_reply_error_now(elem, KMTL_ERR_PERM, @"cannot manually destroy swapchain-owned texture");
    return;
  }
  if (!kmtl_ht_remove(&self->_gfx.textures, req.handle, req.client_id)) {
    kmtl_reply_error_now(elem, KMTL_ERR_NOENT, @"unknown texture handle");
    return;
  }
  [self.iosurfaceRegistry releaseHandle:req.handle];
  [self.textureJournals removeObjectForKey:@(req.handle)];
  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  kmtl_reply_elem_now(elem, resp, NULL, 0);
}

- (void)handleTextureReplaceRegion:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  kmtl_handle_entry_t *e = kmtl_ht_find(&self->_gfx.textures, req.handle);
  if (!e || e->client_id != req.client_id || !e->obj) {
    kmtl_reply_error_now(elem, KMTL_ERR_NOENT, @"unknown texture handle");
    return;
  }
  id<MTLTexture> tex = (__bridge id<MTLTexture>)e->obj;
  if (tex.storageMode == MTLStorageModePrivate || tex.storageMode == MTLStorageModeMemoryless) {
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"replaceRegion is not permitted on private or memoryless textures");
    return;
  }
  NSUInteger avail = elem.readBuffersAvailableByteCount;
  if (avail < sizeof(struct kmtl_tex_region_req) || avail > KMTL_MAX_IN_PAYLOAD) {
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"invalid replaceRegion payload size");
    return;
  }
  NSError *err = nil;
  NSData *payload = [elem readBytesWithExactLength:avail error:&err];
  if (!payload) {
    kmtl_reply_error_now(elem, KMTL_ERR_IO, err.localizedDescription);
    return;
  }
  const uint8_t *bytes = (const uint8_t *)payload.bytes;
  struct kmtl_tex_region_req rr;
  memcpy(&rr, bytes, sizeof(rr));
  uint64_t dataAvail = (uint64_t)payload.length - sizeof(rr);
  if (rr.data_len > dataAvail || !kmtl_validate_tex_region_bytes(tex, &rr, rr.data_len)) {
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"replaceRegion bounds exceed texture or payload");
    return;
  }
  @try {
    MTLRegion region = MTLRegionMake3D(rr.x, rr.y, rr.z, rr.width, rr.height, rr.depth);
    [tex replaceRegion:region
           mipmapLevel:rr.mipmap_level
                 slice:rr.slice
             withBytes:bytes + sizeof(rr)
           bytesPerRow:(NSUInteger)rr.bytes_per_row
         bytesPerImage:(NSUInteger)rr.bytes_per_image];
  } @catch (NSException *ex) {
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, ex.reason ?: @"replaceRegion rejected");
    return;
  }
  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  kmtl_reply_elem_now(elem, resp, NULL, 0);
}

- (void)handleTextureGetBytes:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  kmtl_handle_entry_t *e = kmtl_ht_find(&self->_gfx.textures, req.handle);
  if (!e || e->client_id != req.client_id || !e->obj) {
    kmtl_reply_error_now(elem, KMTL_ERR_NOENT, @"unknown texture handle");
    return;
  }
  id<MTLTexture> tex = (__bridge id<MTLTexture>)e->obj;
  if (tex.storageMode == MTLStorageModePrivate || tex.storageMode == MTLStorageModeMemoryless) {
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"getBytes is not permitted on private or memoryless textures");
    return;
  }
  NSUInteger avail = elem.readBuffersAvailableByteCount;
  if (avail != sizeof(struct kmtl_tex_region_req)) {
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"invalid getBytes request size");
    return;
  }
  NSError *err = nil;
  struct kmtl_tex_region_req rr;
  if (![elem readBytesIntoBuffer:&rr exactLength:sizeof(rr) error:&err]) {
    kmtl_reply_error_now(elem, KMTL_ERR_IO, err.localizedDescription);
    return;
  }
  uint32_t maxExtra = kmtl_max_extra_bytes(elem);
  if (rr.data_len == 0 || rr.data_len > maxExtra || !kmtl_validate_tex_region_bytes(tex, &rr, rr.data_len)) {
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"getBytes region or output buffer invalid");
    return;
  }
  uint8_t *outBuf = (uint8_t *)calloc(1, (size_t)rr.data_len);
  if (!outBuf) {
    kmtl_reply_error_now(elem, KMTL_ERR_NOMEM, @"out of memory");
    return;
  }
  @try {
    MTLRegion region = MTLRegionMake3D(rr.x, rr.y, rr.z, rr.width, rr.height, rr.depth);
    [tex getBytes:outBuf
          bytesPerRow:(NSUInteger)rr.bytes_per_row
        bytesPerImage:(NSUInteger)rr.bytes_per_image
           fromRegion:region
          mipmapLevel:rr.mipmap_level
                slice:rr.slice];
  } @catch (NSException *ex) {
    free(outBuf);
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, ex.reason ?: @"getBytes rejected");
    return;
  }
  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  kmtl_reply_elem_now(elem, resp, outBuf, (uint32_t)rr.data_len);
  free(outBuf);
}

#pragma mark - Samplers & Depth-Stencil States

- (void)handleCreateSampler:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  KidoMetalClientState *cs = self.clients[@(req.client_id)];
  if (!cs) {
    kmtl_reply_error_now(elem, KMTL_ERR_PERM, @"unknown client");
    return;
  }
  if (cs.removed) {
    kmtl_reply_error_now(elem, KMTL_ERR_DEV_REMOVED, @"GPU device removed");
    return;
  }
  id<MTLDevice> dev = self.slotGPUs[@(cs.slotId)] ?: self.gpu;
  if (!dev) {
    kmtl_reply_error_now(elem, KMTL_ERR_DEV_REMOVED, @"GPU device unavailable");
    return;
  }
  if (self.quotas.max_samplers_client > 0 &&
      kmtl_ht_count_client(&self->_gfx.samplers, req.client_id) >= self.quotas.max_samplers_client) {
    kmtl_reply_error_now(elem, KMTL_ERR_NOMEM, @"sampler limit reached");
    return;
  }
  if (elem.readBuffersAvailableByteCount != sizeof(struct kmtl_sampler_desc)) {
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"invalid sampler descriptor size");
    return;
  }
  NSError *err = nil;
  struct kmtl_sampler_desc sd;
  if (![elem readBytesIntoBuffer:&sd exactLength:sizeof(sd) error:&err]) {
    kmtl_reply_error_now(elem, KMTL_ERR_IO, err.localizedDescription);
    return;
  }
  if (sd.min_filter > 2u ||
      sd.mag_filter > 2u ||
      sd.mip_filter > (uint32_t)MTLSamplerMipFilterLinear ||
      sd.s_address_mode > (uint32_t)MTLSamplerAddressModeClampToBorderColor ||
      sd.t_address_mode > (uint32_t)MTLSamplerAddressModeClampToBorderColor ||
      sd.r_address_mode > (uint32_t)MTLSamplerAddressModeClampToBorderColor ||
      sd.border_color > (uint32_t)MTLSamplerBorderColorOpaqueWhite ||
      !kmtl_valid_compare(sd.compare_function) ||
      sd.max_anisotropy == 0 || sd.max_anisotropy > 16u) {
    kido_vmm_logf("CREATE_SAMPLER inval: cid=%u min=%u mag=%u mip=%u aniso=%u str=(%u,%u,%u) border=%u norm=%u cmp=%u",
                  req.client_id, sd.min_filter, sd.mag_filter, sd.mip_filter, sd.max_anisotropy,
                  sd.s_address_mode, sd.t_address_mode, sd.r_address_mode, sd.border_color,
                  sd.normalized_coordinates, sd.compare_function);
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"invalid sampler descriptor fields");
    return;
  }

  MTLSamplerDescriptor *desc = [[MTLSamplerDescriptor alloc] init];
  desc.minFilter = (MTLSamplerMinMagFilter)sd.min_filter;
  desc.magFilter = (MTLSamplerMinMagFilter)sd.mag_filter;
  desc.mipFilter = (MTLSamplerMipFilter)sd.mip_filter;
  desc.maxAnisotropy = sd.max_anisotropy;
  desc.sAddressMode = (MTLSamplerAddressMode)sd.s_address_mode;
  desc.tAddressMode = (MTLSamplerAddressMode)sd.t_address_mode;
  desc.rAddressMode = (MTLSamplerAddressMode)sd.r_address_mode;
  desc.borderColor = (MTLSamplerBorderColor)sd.border_color;
  desc.normalizedCoordinates = (sd.normalized_coordinates != 0);
  desc.compareFunction = (MTLCompareFunction)sd.compare_function;
  desc.lodMinClamp = isnan(sd.lod_min_clamp) ? 0.0f : sd.lod_min_clamp;
  desc.lodMaxClamp = isnan(sd.lod_max_clamp) ? FLT_MAX : sd.lod_max_clamp;
  desc.lodAverage = (sd.lod_average != 0);
  desc.supportArgumentBuffers = (sd.support_argument_buffers != 0);

  id<MTLSamplerState> samp = nil;
  @try {
    samp = [dev newSamplerStateWithDescriptor:desc];
  } @catch (NSException *ex) {
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, ex.reason ?: @"newSamplerState rejected");
    return;
  }
  if (!samp) {
    kmtl_reply_error_now(elem, KMTL_ERR_NOMEM, @"sampler creation failed");
    return;
  }
  uint64_t h = self.nextHandle++;
  kmtl_handle_entry_t entry = {
    .handle = h,
    .client_id = req.client_id,
    .flags = 0,
    .obj = (__bridge_retained void *)samp,
    .aux0 = 0,
    .aux1 = 0,
  };
  if (!kmtl_ht_insert(&self->_gfx.samplers, entry)) {
    CFRelease(entry.obj);
    kmtl_reply_error_now(elem, KMTL_ERR_NOMEM, @"sampler table insert failed");
    return;
  }
  self.samplerJournals[@(h)] = [NSData dataWithBytes:&sd length:sizeof(sd)];
  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = h;
  kmtl_reply_elem_now(elem, resp, NULL, 0);
}

- (void)handleDestroySampler:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  if (!kmtl_ht_remove(&self->_gfx.samplers, req.handle, req.client_id)) {
    kmtl_reply_error_now(elem, KMTL_ERR_NOENT, @"unknown sampler handle");
    return;
  }
  [self.samplerJournals removeObjectForKey:@(req.handle)];
  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  kmtl_reply_elem_now(elem, resp, NULL, 0);
}

static MTLStencilDescriptor *buildStencilDesc(const struct kmtl_stencil_desc *s) {
  MTLStencilDescriptor *d = [[MTLStencilDescriptor alloc] init];
  d.stencilCompareFunction = (MTLCompareFunction)s->stencil_compare_function;
  d.stencilFailureOperation = (MTLStencilOperation)s->stencil_failure_operation;
  d.depthFailureOperation = (MTLStencilOperation)s->depth_failure_operation;
  d.depthStencilPassOperation = (MTLStencilOperation)s->depth_stencil_pass_operation;
  d.readMask = s->read_mask;
  d.writeMask = s->write_mask;
  return d;
}

static bool validateStencilDesc(const struct kmtl_stencil_desc *s) {
  return kmtl_valid_compare(s->stencil_compare_function) &&
         kmtl_valid_stencil_op(s->stencil_failure_operation) &&
         kmtl_valid_stencil_op(s->depth_failure_operation) &&
         kmtl_valid_stencil_op(s->depth_stencil_pass_operation);
}

- (void)handleCreateDepthStencil:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  KidoMetalClientState *cs = self.clients[@(req.client_id)];
  if (!cs) {
    kmtl_reply_error_now(elem, KMTL_ERR_PERM, @"unknown client");
    return;
  }
  if (cs.removed) {
    kmtl_reply_error_now(elem, KMTL_ERR_DEV_REMOVED, @"GPU device removed");
    return;
  }
  id<MTLDevice> dev = self.slotGPUs[@(cs.slotId)] ?: self.gpu;
  if (!dev) {
    kmtl_reply_error_now(elem, KMTL_ERR_DEV_REMOVED, @"GPU device unavailable");
    return;
  }
  if (self.quotas.max_ds_client > 0 &&
      kmtl_ht_count_client(&self->_gfx.depth_stencils, req.client_id) >= self.quotas.max_ds_client) {
    kmtl_reply_error_now(elem, KMTL_ERR_NOMEM, @"depth-stencil state limit reached");
    return;
  }
  if (elem.readBuffersAvailableByteCount != sizeof(struct kmtl_depth_stencil_desc)) {
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"invalid depth-stencil descriptor size");
    return;
  }
  NSError *err = nil;
  struct kmtl_depth_stencil_desc dsd;
  if (![elem readBytesIntoBuffer:&dsd exactLength:sizeof(dsd) error:&err]) {
    kmtl_reply_error_now(elem, KMTL_ERR_IO, err.localizedDescription);
    return;
  }
  if (!kmtl_valid_compare(dsd.depth_compare_function) ||
      (dsd.has_front_stencil && !validateStencilDesc(&dsd.front_stencil)) ||
      (dsd.has_back_stencil && !validateStencilDesc(&dsd.back_stencil))) {
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"invalid depth-stencil descriptor fields");
    return;
  }

  MTLDepthStencilDescriptor *desc = [[MTLDepthStencilDescriptor alloc] init];
  desc.depthCompareFunction = (MTLCompareFunction)dsd.depth_compare_function;
  desc.depthWriteEnabled = (dsd.depth_write_enabled != 0);
  if (dsd.has_front_stencil) desc.frontFaceStencil = buildStencilDesc(&dsd.front_stencil);
  if (dsd.has_back_stencil) desc.backFaceStencil = buildStencilDesc(&dsd.back_stencil);

  id<MTLDepthStencilState> state = nil;
  @try {
    state = [dev newDepthStencilStateWithDescriptor:desc];
  } @catch (NSException *ex) {
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, ex.reason ?: @"newDepthStencilState rejected");
    return;
  }
  if (!state) {
    kmtl_reply_error_now(elem, KMTL_ERR_NOMEM, @"depth-stencil state creation failed");
    return;
  }

  uint64_t h = self.nextHandle++;
  kmtl_handle_entry_t entry = {
    .handle = h,
    .client_id = req.client_id,
    .flags = 0,
    .obj = (__bridge_retained void *)state,
    .aux0 = 0,
    .aux1 = 0,
  };
  if (!kmtl_ht_insert(&self->_gfx.depth_stencils, entry)) {
    CFRelease(entry.obj);
    kmtl_reply_error_now(elem, KMTL_ERR_NOMEM, @"depth-stencil table insert failed");
    return;
  }
  self.depthStencilJournals[@(h)] = [NSData dataWithBytes:&dsd length:sizeof(dsd)];
  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = h;
  kmtl_reply_elem_now(elem, resp, NULL, 0);
}

- (void)handleDestroyDepthStencil:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  if (!kmtl_ht_remove(&self->_gfx.depth_stencils, req.handle, req.client_id)) {
    kmtl_reply_error_now(elem, KMTL_ERR_NOENT, @"unknown depth-stencil handle");
    return;
  }
  [self.depthStencilJournals removeObjectForKey:@(req.handle)];
  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  kmtl_reply_elem_now(elem, resp, NULL, 0);
}

#pragma mark - Render Pipelines

- (void)handleCreateRenderPipeline:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  KidoMetalClientState *cs = self.clients[@(req.client_id)];
  if (!cs) {
    kmtl_reply_error_now(elem, KMTL_ERR_PERM, @"unknown client");
    return;
  }
  if (cs.removed) {
    kmtl_reply_error_now(elem, KMTL_ERR_DEV_REMOVED, @"GPU device removed");
    return;
  }
  id<MTLDevice> dev = self.slotGPUs[@(cs.slotId)] ?: self.gpu;
  if (!dev) {
    kmtl_reply_error_now(elem, KMTL_ERR_DEV_REMOVED, @"GPU device unavailable");
    return;
  }
  if (self.quotas.max_rpsos_client > 0 &&
      kmtl_ht_count_client(&self->_gfx.render_pipelines, req.client_id) + cs.pendingRenderPipelines >=
          self.quotas.max_rpsos_client) {
    kmtl_reply_error_now(elem, KMTL_ERR_NOMEM, @"render pipeline limit reached");
    return;
  }
  if (self.quotas.max_active_compiles > 0 && self.activeCompiles >= self.quotas.max_active_compiles) {
    kmtl_reply_error_now(elem, KMTL_ERR_NOMEM, @"too many concurrent shader compilations");
    return;
  }
  NSUInteger avail = elem.readBuffersAvailableByteCount;
  if (avail < sizeof(struct kmtl_render_pipeline_desc) || avail > 65536u) {
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"invalid render pipeline descriptor size");
    return;
  }
  NSError *err = nil;
  NSData *payload = [elem readBytesWithExactLength:avail error:&err];
  if (!payload) {
    kmtl_reply_error_now(elem, KMTL_ERR_IO, err.localizedDescription);
    return;
  }
  const uint8_t *bytes = (const uint8_t *)payload.bytes;
  struct kmtl_render_pipeline_desc rpd;
  memcpy(&rpd, bytes, sizeof(rpd));
  if (rpd.num_vertex_attrs > KMTL_MAX_VERTEX_ATTRS ||
      rpd.num_vertex_layouts > KMTL_MAX_VERTEX_LAYOUTS ||
      rpd.label_len > 1024u ||
      rpd.input_primitive_topology > (uint32_t)MTLPrimitiveTopologyClassTriangle) {
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"invalid render pipeline descriptor counts");
    return;
  }
  size_t need = sizeof(rpd) +
                (size_t)rpd.num_vertex_attrs * sizeof(struct kmtl_vertex_attr_desc) +
                (size_t)rpd.num_vertex_layouts * sizeof(struct kmtl_vertex_layout_desc) +
                (size_t)rpd.label_len;
  if (need > payload.length) {
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"truncated render pipeline descriptor");
    return;
  }

  KidoMetalObjEntry *vtxEntry = self.functions[@(rpd.vertex_fn_handle)];
  if (!vtxEntry || vtxEntry.clientId != req.client_id) {
    kmtl_reply_error_now(elem, KMTL_ERR_NOENT, @"unknown vertex function handle");
    return;
  }
  id<MTLFunction> vtxFn = (id<MTLFunction>)vtxEntry.obj;
  if (vtxFn.functionType != MTLFunctionTypeVertex) {
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"vertexFunction is not a vertex shader");
    return;
  }

  id<MTLFunction> fragFn = nil;
  KidoMetalObjEntry *fragEntry = nil;
  if (rpd.fragment_fn_handle != 0) {
    fragEntry = self.functions[@(rpd.fragment_fn_handle)];
    if (!fragEntry || fragEntry.clientId != req.client_id) {
      kmtl_reply_error_now(elem, KMTL_ERR_NOENT, @"unknown fragment function handle");
      return;
    }
    fragFn = (id<MTLFunction>)fragEntry.obj;
    if (fragFn.functionType != MTLFunctionTypeFragment) {
      kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"fragmentFunction is not a fragment shader");
      return;
    }
  }

  NSUInteger samples = rpd.raster_sample_count > 0 ? rpd.raster_sample_count : 1;
  if (samples > 1 && ![dev supportsTextureSampleCount:samples]) {
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"unsupported rasterSampleCount");
    return;
  }

  MTLRenderPipelineDescriptor *desc = [[MTLRenderPipelineDescriptor alloc] init];
  desc.vertexFunction = vtxFn;
  desc.fragmentFunction = fragFn;
  if (vtxEntry.linkedFunctions) desc.vertexLinkedFunctions = vtxEntry.linkedFunctions;
  if (fragEntry && fragEntry.linkedFunctions) desc.fragmentLinkedFunctions = fragEntry.linkedFunctions;
  desc.rasterSampleCount = samples;
  desc.alphaToCoverageEnabled = (rpd.flags & KMTL_RPSO_FLAG_ALPHA_TO_COVERAGE) != 0;
  desc.alphaToOneEnabled = (rpd.flags & KMTL_RPSO_FLAG_ALPHA_TO_ONE) != 0;
  desc.rasterizationEnabled = (rpd.flags & KMTL_RPSO_FLAG_RASTER_ENABLED) != 0;
  desc.inputPrimitiveTopology = (MTLPrimitiveTopologyClass)rpd.input_primitive_topology;
  desc.depthAttachmentPixelFormat = (MTLPixelFormat)rpd.depth_pixel_format;
  desc.stencilAttachmentPixelFormat = (MTLPixelFormat)rpd.stencil_pixel_format;

  for (uint32_t i = 0; i < KMTL_MAX_COLOR_ATTACHMENTS; i++) {
    const struct kmtl_render_color_attach_desc *ca = &rpd.color_attachments[i];
    if (ca->pixel_format == 0 && !ca->blending_enabled && ca->write_mask == 0) continue;
    if (!kmtl_valid_blend_op(ca->rgb_blend_op) || !kmtl_valid_blend_op(ca->alpha_blend_op) ||
        !kmtl_valid_blend_factor(ca->src_rgb_blend) || !kmtl_valid_blend_factor(ca->dst_rgb_blend) ||
        !kmtl_valid_blend_factor(ca->src_alpha_blend) || !kmtl_valid_blend_factor(ca->dst_alpha_blend)) {
      kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"invalid color attachment blend settings");
      return;
    }
    MTLRenderPipelineColorAttachmentDescriptor *outCa = desc.colorAttachments[i];
    outCa.pixelFormat = (MTLPixelFormat)ca->pixel_format;
    outCa.writeMask = (MTLColorWriteMask)(ca->write_mask & 0xfu);
    outCa.blendingEnabled = (ca->blending_enabled != 0);
    outCa.rgbBlendOperation = (MTLBlendOperation)ca->rgb_blend_op;
    outCa.alphaBlendOperation = (MTLBlendOperation)ca->alpha_blend_op;
    outCa.sourceRGBBlendFactor = (MTLBlendFactor)ca->src_rgb_blend;
    outCa.destinationRGBBlendFactor = (MTLBlendFactor)ca->dst_rgb_blend;
    outCa.sourceAlphaBlendFactor = (MTLBlendFactor)ca->src_alpha_blend;
    outCa.destinationAlphaBlendFactor = (MTLBlendFactor)ca->dst_alpha_blend;
  }

  size_t pos = sizeof(rpd);
  if (rpd.num_vertex_attrs > 0 || rpd.num_vertex_layouts > 0) {
    MTLVertexDescriptor *vd = [MTLVertexDescriptor vertexDescriptor];
    for (uint32_t i = 0; i < rpd.num_vertex_attrs; i++) {
      struct kmtl_vertex_attr_desc va;
      memcpy(&va, bytes + pos, sizeof(va));
      pos += sizeof(va);
      if (va.attr_index >= KMTL_MAX_VERTEX_ATTRS || va.buffer_index >= KMTL_MAX_BUFFER_SLOTS) {
        kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"vertex attribute index out of range");
        return;
      }
      vd.attributes[va.attr_index].format = (MTLVertexFormat)va.format;
      vd.attributes[va.attr_index].offset = va.offset;
      vd.attributes[va.attr_index].bufferIndex = va.buffer_index;
    }
    for (uint32_t i = 0; i < rpd.num_vertex_layouts; i++) {
      struct kmtl_vertex_layout_desc vl;
      memcpy(&vl, bytes + pos, sizeof(vl));
      pos += sizeof(vl);
      if (vl.layout_index >= KMTL_MAX_VERTEX_LAYOUTS ||
          vl.step_function > (uint32_t)MTLVertexStepFunctionPerPatchControlPoint) {
        kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"vertex layout index or stepFunction invalid");
        return;
      }
      vd.layouts[vl.layout_index].stride =
          (vl.stride == KMTL_VERTEX_STRIDE_DYNAMIC) ? MTLBufferLayoutStrideDynamic : vl.stride;
      vd.layouts[vl.layout_index].stepFunction = (MTLVertexStepFunction)vl.step_function;
      vd.layouts[vl.layout_index].stepRate = vl.step_rate;
    }
    desc.vertexDescriptor = vd;
  }

  NSString *labelStr = nil;
  if (rpd.label_len > 0) {
    labelStr = [[NSString alloc] initWithBytes:bytes + pos length:rpd.label_len encoding:NSUTF8StringEncoding];
    if (labelStr) desc.label = labelStr;
  }

  uint32_t cid = req.client_id;
  uint64_t sessionToken = cs.sessionToken;
  uint64_t gen = self.deviceGeneration;
  uint64_t vtxHandle = rpd.vertex_fn_handle;
  KidoMetalFnJournal *vtxFnJournal =
      [vtxEntry.journal isKindOfClass:[KidoMetalFnJournal class]] ? (KidoMetalFnJournal *)vtxEntry.journal : nil;
  KidoMetalFnJournal *fragFnJournal =
      [fragEntry.journal isKindOfClass:[KidoMetalFnJournal class]] ? (KidoMetalFnJournal *)fragEntry.journal : nil;
  KidoMetalRenderPSOJournal *rpsoJournal =
      vtxFnJournal ? [[KidoMetalRenderPSOJournal alloc] initWithVtxFn:vtxFnJournal
                                                               fragFn:fragFnJournal
                                                              payload:payload]
                   : nil;
  NSString *traceLabel = self->_tracer ? (labelStr ?: vtxEntry.debugName ?: vtxFn.name) : nil;
  uint64_t compileStartNs = self->_tracer ? kmtl_trace_now_ns() : 0;
  NSArray<id<MTLBinaryArchive>> *binArchs = [[KidoMetalPipelineCache sharedCache] binaryArchivesForDevice:dev];
  if (binArchs.count > 0) {
    desc.binaryArchives = binArchs;
    id<MTLRenderPipelineState> hitPSO = nil;
    @try {
      hitPSO = [dev newRenderPipelineStateWithDescriptor:desc
                                                 options:MTLPipelineOptionFailOnBinaryArchiveMiss
                                              reflection:nil
                                                   error:nil];
    } @catch (NSException *ex) {
      (void)ex;
    }
    if (hitPSO) {
      uint64_t h = self.nextHandle++;
      kmtl_handle_entry_t entry = {
        .handle = h,
        .client_id = cid,
        .flags = 0,
        .obj = (__bridge_retained void *)hitPSO,
        .aux0 = 0,
        .aux1 = 0,
      };
      if (!kmtl_ht_insert(&self->_gfx.render_pipelines, entry)) {
        CFRelease(entry.obj);
        kmtl_reply_error_now(elem, KMTL_ERR_NOMEM, @"render pipeline table full");
        return;
      }
      if (rpsoJournal) {
        self.renderPSOJournals[@(h)] = rpsoJournal;
        [[KidoMetalPipelineCache sharedCache] storeRenderPSO:hitPSO forDevice:dev journal:rpsoJournal];
      }
      if (self->_tracer) {
        kmtl_tracer_record_compile(self->_tracer, "CREATE_RENDER_PIPELINE",
                                   "compile_render_pipeline", traceLabel.UTF8String,
                                   cid, h, vtxHandle, 0, 0, compileStartNs,
                                   kmtl_trace_now_ns(), true, NULL);
      }
      struct kmtl_resp_hdr resp = {0};
      resp.status = KMTL_OK;
      resp.handle = h;
      kmtl_reply_elem_now(elem, resp, NULL, 0);
      return;
    }
  }
  MTLRenderPipelineDescriptor *archiveDesc =
      [[KidoMetalPipelineCache sharedCache] binaryArchiveForDevice:dev] ? [desc copy] : nil;

  cs.pendingRenderPipelines++;
  self.activeCompiles++;
  KidoMetalPendingElem *pe = [self trackPendingElem:elem clientId:cid sessionToken:sessionToken];

  @try {
    [dev newRenderPipelineStateWithDescriptor:desc
                            completionHandler:^(id<MTLRenderPipelineState> _Nullable pso, NSError *_Nullable psoErr) {
                              dispatch_async(self.deviceQueue, ^{
                                if (cs.pendingRenderPipelines > 0) cs.pendingRenderPipelines--;
                                if (self.activeCompiles > 0) self.activeCompiles--;
                                if (![self isSessionValid:cid token:sessionToken generation:gen]) {
                                  [self failPendingElem:pe status:KMTL_ERR_IO message:@"client closed"];
                                  return;
                                }
                                if (!pso) {
                                  NSString *msg = psoErr.localizedDescription ?: @"render pipeline compile failed";
                                  if (self->_tracer) {
                                    kmtl_tracer_record_compile(self->_tracer, "CREATE_RENDER_PIPELINE",
                                                               "compile_render_pipeline", traceLabel.UTF8String,
                                                               cid, 0, vtxHandle, 0, 0, compileStartNs,
                                                               kmtl_trace_now_ns(), false, msg.UTF8String);
                                  }
                                  [self failPendingElem:pe status:KMTL_ERR_COMPILE message:msg];
                                  return;
                                }
                                uint64_t h = self.nextHandle++;
                                kmtl_handle_entry_t entry = {
                                  .handle = h,
                                  .client_id = cid,
                                  .flags = 0,
                                  .obj = (__bridge_retained void *)pso,
                                  .aux0 = 0,
                                  .aux1 = 0,
                                };
                                if (!kmtl_ht_insert(&self->_gfx.render_pipelines, entry)) {
                                  CFRelease(entry.obj);
                                  [self failPendingElem:pe status:KMTL_ERR_NOMEM message:@"render pipeline table full"];
                                  return;
                                }
                                if (rpsoJournal) {
                                  self.renderPSOJournals[@(h)] = rpsoJournal;
                                  [[KidoMetalPipelineCache sharedCache] storeRenderPSO:pso forDevice:dev journal:rpsoJournal];
                                }
                                if (archiveDesc) {
                                  [[KidoMetalPipelineCache sharedCache] recordRenderDescriptor:archiveDesc forDevice:dev];
                                }
                                if (self->_tracer) {
                                  kmtl_tracer_record_compile(self->_tracer, "CREATE_RENDER_PIPELINE",
                                                             "compile_render_pipeline", traceLabel.UTF8String,
                                                             cid, h, vtxHandle, 0, 0, compileStartNs,
                                                             kmtl_trace_now_ns(), true, NULL);
                                }
                                struct kmtl_resp_hdr resp = {0};
                                resp.status = KMTL_OK;
                                resp.handle = h;
                                [self completePendingElem:pe resp:resp extra:NULL extraLen:0];
                              });
                            }];
  } @catch (NSException *ex) {
    if (cs.pendingRenderPipelines > 0) cs.pendingRenderPipelines--;
    if (self.activeCompiles > 0) self.activeCompiles--;
    [self failPendingElem:pe status:KMTL_ERR_INVAL message:ex.reason ?: @"render pipeline descriptor invalid"];
  }
}

- (void)handleDestroyRenderPipeline:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  if (!kmtl_ht_remove(&self->_gfx.render_pipelines, req.handle, req.client_id)) {
    kmtl_reply_error_now(elem, KMTL_ERR_NOENT, @"unknown render pipeline handle");
    return;
  }
  [self.renderPSOJournals removeObjectForKey:@(req.handle)];
  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  kmtl_reply_elem_now(elem, resp, NULL, 0);
}

#pragma mark - Hot-Path Command Stream Decoder (O(1) C Tables, Zero Boxing)

static inline id<MTLTexture> _Nullable lookupTexture(const kmtl_gfx_state_t *g, uint64_t h, uint32_t cid) {
  kmtl_handle_entry_t *e = kmtl_ht_find(&g->textures, h);
  if (__builtin_expect(!e || e->client_id != cid || !e->obj, 0)) return nil;
  return (__bridge id<MTLTexture>)e->obj;
}

static inline id<MTLSamplerState> _Nullable lookupSampler(const kmtl_gfx_state_t *g, uint64_t h, uint32_t cid) {
  kmtl_handle_entry_t *e = kmtl_ht_find(&g->samplers, h);
  if (__builtin_expect(!e || e->client_id != cid || !e->obj, 0)) return nil;
  return (__bridge id<MTLSamplerState>)e->obj;
}

static inline KidoMetalBufferSlot *_Nullable lookupBufferFast(const kmtl_gfx_state_t *g,
                                                              uint64_t h,
                                                              uint32_t cid,
                                                              uint64_t *outAlignedLen,
                                                              id<MTLBuffer> __unsafe_unretained _Nullable *outBuf) {
  kmtl_handle_entry_t *e = kmtl_ht_find(&g->fast_buffers, h);
  if (__builtin_expect(!e || e->client_id != cid || !e->obj, 0)) return nil;
  KidoMetalBufferSlot *slot = (__bridge KidoMetalBufferSlot *)e->obj;
  if (__builtin_expect(slot.destroyed, 0)) return nil;
  if (outAlignedLen) *outAlignedLen = e->aux0;
  if (outBuf) *outBuf = (__bridge id<MTLBuffer>)(void *)(uintptr_t)e->aux1;
  return slot;
}

- (BOOL)execGraphicsCommand:(struct kmtl_cmd_hdr)hdr
                     record:(const uint8_t *)rec
                   clientId:(uint32_t)clientId
              commandBuffer:(id<MTLCommandBuffer>)cb
             computeEncoder:(id<MTLComputeCommandEncoder> _Nullable)compEnc
                blitEncoder:(id<MTLBlitCommandEncoder> _Nullable)blitEnc
              renderEncoder:(id<MTLRenderCommandEncoder> _Nullable *_Nonnull)renderEncOut
                   encState:(kmtl_gfx_enc_state_t *)st
                       pins:(kmtl_pin_list_t *)pins
                   overflow:(NSMutableSet<KidoMetalBufferSlot *> *_Nullable *_Nonnull)overflowOut
                    traceCB:(kmtl_trace_cb_t *_Nullable)traceCB
                  badReason:(NSString *_Nonnull *_Nonnull)badReasonOut {
  const kmtl_gfx_state_t *g = &self->_gfx;
  id<MTLRenderCommandEncoder> renderEnc = *renderEncOut;

  switch (hdr.op) {
  /* --- Compute texture & sampler bindings --- */
  case KMTL_CMD_SET_COMPUTE_TEXTURE: {
    if (!compEnc || hdr.size < sizeof(struct kmtl_cmd_set_texture)) return NO;
    struct kmtl_cmd_set_texture c;
    memcpy(&c, rec, sizeof(c));
    if (c.index >= KMTL_MAX_TEXTURE_SLOTS) return NO;
    if (c.tex_handle == 0) {
      [compEnc setTexture:nil atIndex:c.index];
    } else {
      id<MTLTexture> tex = lookupTexture(g, c.tex_handle, clientId);
      if (!tex) return NO;
      [compEnc setTexture:tex atIndex:c.index];
    }
    return YES;
  }

  case KMTL_CMD_SET_COMPUTE_SAMPLER: {
    if (!compEnc || hdr.size < sizeof(struct kmtl_cmd_set_sampler)) return NO;
    struct kmtl_cmd_set_sampler c;
    memcpy(&c, rec, sizeof(c));
    if (c.index >= KMTL_MAX_SAMPLER_SLOTS) return NO;
    id<MTLSamplerState> s = nil;
    if (c.sampler_handle != 0) {
      s = lookupSampler(g, c.sampler_handle, clientId);
      if (!s) return NO;
    }
    if (c.flags & KMTL_CMD_SAMPLER_FLAG_LOD_CLAMP) {
      [compEnc setSamplerState:s lodMinClamp:c.lod_min lodMaxClamp:c.lod_max atIndex:c.index];
    } else {
      [compEnc setSamplerState:s atIndex:c.index];
    }
    return YES;
  }

  /* --- Blit texture operations (zero-copy with BAR4 MTLBuffer) --- */
  case KMTL_CMD_BLIT_COPY_BUFFER_TO_TEXTURE: {
    if (!blitEnc || hdr.size < sizeof(struct kmtl_cmd_blit_buf_tex)) return NO;
    struct kmtl_cmd_blit_buf_tex c;
    memcpy(&c, rec, sizeof(c));
    uint64_t alignedLen = 0;
    id<MTLBuffer> __unsafe_unretained mtlBuf = nil;
    KidoMetalBufferSlot *slot = lookupBufferFast(g, c.buf_handle, clientId, &alignedLen, &mtlBuf);
    id<MTLTexture> tex = lookupTexture(g, c.tex_handle, clientId);
    if (!slot || !mtlBuf || !tex || c.buf_offset > alignedLen || c.w == 0 || c.h == 0 || c.d == 0) return NO;
    [blitEnc copyFromBuffer:mtlBuf
               sourceOffset:(NSUInteger)c.buf_offset
          sourceBytesPerRow:(NSUInteger)c.bytes_per_row
        sourceBytesPerImage:(NSUInteger)c.bytes_per_image
                 sourceSize:MTLSizeMake(c.w, c.h, c.d)
                  toTexture:tex
           destinationSlice:c.slice
           destinationLevel:c.level
          destinationOrigin:MTLOriginMake(c.ox, c.oy, c.oz)
                    options:(MTLBlitOption)c.options];
    kmtl_pin_buffer_ro(pins, overflowOut, slot);
    if (traceCB) traceCB->blit_count++;
    return YES;
  }

  case KMTL_CMD_BLIT_COPY_TEXTURE_TO_BUFFER: {
    if (!blitEnc || hdr.size < sizeof(struct kmtl_cmd_blit_buf_tex)) return NO;
    struct kmtl_cmd_blit_buf_tex c;
    memcpy(&c, rec, sizeof(c));
    uint64_t alignedLen = 0;
    id<MTLBuffer> __unsafe_unretained mtlBuf = nil;
    KidoMetalBufferSlot *slot = lookupBufferFast(g, c.buf_handle, clientId, &alignedLen, &mtlBuf);
    id<MTLTexture> tex = lookupTexture(g, c.tex_handle, clientId);
    if (!slot || !mtlBuf || !tex || c.buf_offset > alignedLen || c.w == 0 || c.h == 0 || c.d == 0) return NO;
    [blitEnc copyFromTexture:tex
                 sourceSlice:c.slice
                 sourceLevel:c.level
                sourceOrigin:MTLOriginMake(c.ox, c.oy, c.oz)
                  sourceSize:MTLSizeMake(c.w, c.h, c.d)
                    toBuffer:mtlBuf
           destinationOffset:(NSUInteger)c.buf_offset
      destinationBytesPerRow:(NSUInteger)c.bytes_per_row
    destinationBytesPerImage:(NSUInteger)c.bytes_per_image
                     options:(MTLBlitOption)c.options];
    kmtl_pin_buffer(pins, overflowOut, slot);
    if (traceCB) traceCB->blit_count++;
    return YES;
  }

  case KMTL_CMD_BLIT_COPY_TEXTURE_TO_TEXTURE: {
    if (!blitEnc || hdr.size < sizeof(struct kmtl_cmd_blit_tex_tex)) return NO;
    struct kmtl_cmd_blit_tex_tex c;
    memcpy(&c, rec, sizeof(c));
    id<MTLTexture> src = lookupTexture(g, c.src_handle, clientId);
    id<MTLTexture> dst = lookupTexture(g, c.dst_handle, clientId);
    if (!src || !dst || c.w == 0 || c.h == 0 || c.d == 0) return NO;
    [blitEnc copyFromTexture:src
                 sourceSlice:c.src_slice
                 sourceLevel:c.src_level
                sourceOrigin:MTLOriginMake(c.src_x, c.src_y, c.src_z)
                  sourceSize:MTLSizeMake(c.w, c.h, c.d)
                   toTexture:dst
            destinationSlice:c.dst_slice
            destinationLevel:c.dst_level
           destinationOrigin:MTLOriginMake(c.dst_x, c.dst_y, c.dst_z)];
    if (traceCB) traceCB->blit_count++;
    return YES;
  }

  case KMTL_CMD_BLIT_GENERATE_MIPMAPS: {
    if (!blitEnc || hdr.size < sizeof(struct kmtl_cmd_blit_gen_mipmaps)) return NO;
    struct kmtl_cmd_blit_gen_mipmaps c;
    memcpy(&c, rec, sizeof(c));
    id<MTLTexture> tex = lookupTexture(g, c.tex_handle, clientId);
    if (!tex) return NO;
    [blitEnc generateMipmapsForTexture:tex];
    if (traceCB) traceCB->blit_count++;
    return YES;
  }

  /* --- Render pass creation --- */
  case KMTL_CMD_BEGIN_RENDER_PASS: {
    if (compEnc || blitEnc || renderEnc || hdr.size < sizeof(struct kmtl_cmd_begin_render_pass)) return NO;
    struct kmtl_cmd_begin_render_pass rp;
    memcpy(&rp, rec, sizeof(rp));
    if (rp.color_count > KMTL_MAX_COLOR_ATTACHMENTS) return NO;
    size_t need = sizeof(rp) + (size_t)rp.color_count * sizeof(struct kmtl_rp_color_attach);
    if (hdr.size < need) return NO;

    MTLRenderPassDescriptor *rpd = [MTLRenderPassDescriptor renderPassDescriptor];
    const uint8_t *caPtr = rec + sizeof(rp);
    for (uint32_t i = 0; i < rp.color_count; i++) {
      struct kmtl_rp_color_attach ca;
      memcpy(&ca, caPtr + (size_t)i * sizeof(ca), sizeof(ca));
      if (ca.tex_handle == 0) continue;
      if (!kmtl_valid_load_action(ca.load_action) || !kmtl_valid_store_action(ca.store_action)) return NO;
      id<MTLTexture> tex = lookupTexture(g, ca.tex_handle, clientId);
      if (!tex) return NO;
      MTLRenderPassColorAttachmentDescriptor *dst = rpd.colorAttachments[i];
      dst.texture = tex;
      dst.level = ca.level;
      dst.slice = ca.slice;
      dst.depthPlane = ca.depth_plane;
      dst.loadAction = (MTLLoadAction)ca.load_action;
      dst.storeAction = (MTLStoreAction)ca.store_action;
      dst.storeActionOptions = (MTLStoreActionOptions)ca.store_action_options;
      dst.clearColor = MTLClearColorMake(ca.clear_r, ca.clear_g, ca.clear_b, ca.clear_a);
      if (ca.resolve_tex_handle != 0) {
        id<MTLTexture> rtex = lookupTexture(g, ca.resolve_tex_handle, clientId);
        if (!rtex) return NO;
        dst.resolveTexture = rtex;
        dst.resolveLevel = ca.resolve_level;
        dst.resolveSlice = ca.resolve_slice;
        dst.resolveDepthPlane = ca.resolve_depth_plane;
      }
    }

    if (rp.depth.tex_handle != 0) {
      if (!kmtl_valid_load_action(rp.depth.load_action) || !kmtl_valid_store_action(rp.depth.store_action) ||
          rp.depth.resolve_filter > (uint32_t)MTLMultisampleDepthResolveFilterMax) {
        return NO;
      }
      id<MTLTexture> dtex = lookupTexture(g, rp.depth.tex_handle, clientId);
      if (!dtex) return NO;
      MTLRenderPassDepthAttachmentDescriptor *da = rpd.depthAttachment;
      da.texture = dtex;
      da.level = rp.depth.level;
      da.slice = rp.depth.slice;
      da.depthPlane = rp.depth.depth_plane;
      da.loadAction = (MTLLoadAction)rp.depth.load_action;
      da.storeAction = (MTLStoreAction)rp.depth.store_action;
      da.clearDepth = rp.depth.clear_depth;
      da.depthResolveFilter = (MTLMultisampleDepthResolveFilter)rp.depth.resolve_filter;
      if (rp.depth.resolve_tex_handle != 0) {
        id<MTLTexture> rtex = lookupTexture(g, rp.depth.resolve_tex_handle, clientId);
        if (!rtex) return NO;
        da.resolveTexture = rtex;
        da.resolveLevel = rp.depth.resolve_level;
        da.resolveSlice = rp.depth.resolve_slice;
        da.resolveDepthPlane = rp.depth.resolve_depth_plane;
      }
    }

    if (rp.stencil.tex_handle != 0) {
      if (!kmtl_valid_load_action(rp.stencil.load_action) || !kmtl_valid_store_action(rp.stencil.store_action) ||
          rp.stencil.resolve_filter > (uint32_t)MTLMultisampleStencilResolveFilterDepthResolvedSample) {
        return NO;
      }
      id<MTLTexture> stex = lookupTexture(g, rp.stencil.tex_handle, clientId);
      if (!stex) return NO;
      MTLRenderPassStencilAttachmentDescriptor *sa = rpd.stencilAttachment;
      sa.texture = stex;
      sa.level = rp.stencil.level;
      sa.slice = rp.stencil.slice;
      sa.depthPlane = rp.stencil.depth_plane;
      sa.loadAction = (MTLLoadAction)rp.stencil.load_action;
      sa.storeAction = (MTLStoreAction)rp.stencil.store_action;
      sa.clearStencil = rp.stencil.clear_stencil;
      sa.stencilResolveFilter = (MTLMultisampleStencilResolveFilter)rp.stencil.resolve_filter;
      if (rp.stencil.resolve_tex_handle != 0) {
        id<MTLTexture> rtex = lookupTexture(g, rp.stencil.resolve_tex_handle, clientId);
        if (!rtex) return NO;
        sa.resolveTexture = rtex;
        sa.resolveLevel = rp.stencil.resolve_level;
        sa.resolveSlice = rp.stencil.resolve_slice;
        sa.resolveDepthPlane = rp.stencil.resolve_depth_plane;
      }
    }

    if (rp.rt_width > 0) rpd.renderTargetWidth = rp.rt_width;
    if (rp.rt_height > 0) rpd.renderTargetHeight = rp.rt_height;
    if (rp.rt_array_length > 0) rpd.renderTargetArrayLength = rp.rt_array_length;
    if (rp.default_sample_count > 0) rpd.defaultRasterSampleCount = rp.default_sample_count;

    renderEnc = [cb renderCommandEncoderWithDescriptor:rpd];
    if (!renderEnc) {
      *badReasonOut = @"renderCommandEncoderWithDescriptor failed";
      return NO;
    }
    *renderEncOut = renderEnc;
    memset(st, 0, sizeof(*st));
    st->render_enc = renderEnc;
    if (traceCB) traceCB->render_pass_count++;
    return YES;
  }

  /* --- Render pipeline & fixed-function state --- */
  case KMTL_CMD_SET_RENDER_PIPELINE: {
    if (!renderEnc || hdr.size < sizeof(struct kmtl_cmd_set_state)) return NO;
    struct kmtl_cmd_set_state c;
    memcpy(&c, rec, sizeof(c));
    kmtl_handle_entry_t *pe = kmtl_ht_find(&g->render_pipelines, c.state_handle);
    if (!pe || pe->client_id != clientId || !pe->obj) return NO;
    id<MTLRenderPipelineState> pso = (__bridge id<MTLRenderPipelineState>)pe->obj;
    st->current_render_pso = pso;
    [renderEnc setRenderPipelineState:pso];
    return YES;
  }

  case KMTL_CMD_SET_VIEWPORT: {
    if (!renderEnc || hdr.size < sizeof(struct kmtl_cmd_set_viewport)) return NO;
    struct kmtl_cmd_set_viewport c;
    memcpy(&c, rec, sizeof(c));
    MTLViewport vp = {c.vp.origin_x, c.vp.origin_y, c.vp.width, c.vp.height, c.vp.znear, c.vp.zfar};
    [renderEnc setViewport:vp];
    return YES;
  }

  case KMTL_CMD_SET_VIEWPORTS: {
    if (!renderEnc || hdr.size < sizeof(struct kmtl_cmd_set_viewports)) return NO;
    struct kmtl_cmd_set_viewports c;
    memcpy(&c, rec, sizeof(c));
    if (c.count == 0 || c.count > KMTL_MAX_VIEWPORTS ||
        hdr.size < sizeof(c) + (size_t)c.count * sizeof(struct kmtl_viewport_data)) {
      return NO;
    }
    MTLViewport vps[KMTL_MAX_VIEWPORTS];
    const uint8_t *p = rec + sizeof(c);
    for (uint32_t i = 0; i < c.count; i++) {
      struct kmtl_viewport_data d;
      memcpy(&d, p + (size_t)i * sizeof(d), sizeof(d));
      vps[i] = (MTLViewport){d.origin_x, d.origin_y, d.width, d.height, d.znear, d.zfar};
    }
    [renderEnc setViewports:vps count:c.count];
    return YES;
  }

  case KMTL_CMD_SET_SCISSOR_RECT: {
    if (!renderEnc || hdr.size < sizeof(struct kmtl_cmd_set_scissor)) return NO;
    struct kmtl_cmd_set_scissor c;
    memcpy(&c, rec, sizeof(c));
    MTLScissorRect sr = {(NSUInteger)c.rect.x, (NSUInteger)c.rect.y,
                         (NSUInteger)c.rect.width, (NSUInteger)c.rect.height};
    [renderEnc setScissorRect:sr];
    return YES;
  }

  case KMTL_CMD_SET_SCISSOR_RECTS: {
    if (!renderEnc || hdr.size < sizeof(struct kmtl_cmd_set_scissors)) return NO;
    struct kmtl_cmd_set_scissors c;
    memcpy(&c, rec, sizeof(c));
    if (c.count == 0 || c.count > KMTL_MAX_SCISSORS ||
        hdr.size < sizeof(c) + (size_t)c.count * sizeof(struct kmtl_scissor_data)) {
      return NO;
    }
    MTLScissorRect srs[KMTL_MAX_SCISSORS];
    const uint8_t *p = rec + sizeof(c);
    for (uint32_t i = 0; i < c.count; i++) {
      struct kmtl_scissor_data d;
      memcpy(&d, p + (size_t)i * sizeof(d), sizeof(d));
      srs[i] = (MTLScissorRect){(NSUInteger)d.x, (NSUInteger)d.y,
                                (NSUInteger)d.width, (NSUInteger)d.height};
    }
    [renderEnc setScissorRects:srs count:c.count];
    return YES;
  }

  case KMTL_CMD_SET_CULL_MODE: {
    if (!renderEnc || hdr.size < sizeof(struct kmtl_cmd_set_u32)) return NO;
    struct kmtl_cmd_set_u32 c;
    memcpy(&c, rec, sizeof(c));
    if (c.value > (uint32_t)MTLCullModeBack) return NO;
    [renderEnc setCullMode:(MTLCullMode)c.value];
    return YES;
  }

  case KMTL_CMD_SET_FRONT_FACING_WINDING: {
    if (!renderEnc || hdr.size < sizeof(struct kmtl_cmd_set_u32)) return NO;
    struct kmtl_cmd_set_u32 c;
    memcpy(&c, rec, sizeof(c));
    if (c.value > (uint32_t)MTLWindingCounterClockwise) return NO;
    [renderEnc setFrontFacingWinding:(MTLWinding)c.value];
    return YES;
  }

  case KMTL_CMD_SET_TRIANGLE_FILL_MODE: {
    if (!renderEnc || hdr.size < sizeof(struct kmtl_cmd_set_u32)) return NO;
    struct kmtl_cmd_set_u32 c;
    memcpy(&c, rec, sizeof(c));
    if (c.value > (uint32_t)MTLTriangleFillModeLines) return NO;
    [renderEnc setTriangleFillMode:(MTLTriangleFillMode)c.value];
    return YES;
  }

  case KMTL_CMD_SET_DEPTH_STENCIL_STATE: {
    if (!renderEnc || hdr.size < sizeof(struct kmtl_cmd_set_state)) return NO;
    struct kmtl_cmd_set_state c;
    memcpy(&c, rec, sizeof(c));
    if (c.state_handle == 0) {
      [renderEnc setDepthStencilState:nil];
    } else {
      kmtl_handle_entry_t *de = kmtl_ht_find(&g->depth_stencils, c.state_handle);
      if (!de || de->client_id != clientId || !de->obj) return NO;
      [renderEnc setDepthStencilState:(__bridge id<MTLDepthStencilState>)de->obj];
    }
    return YES;
  }

  case KMTL_CMD_SET_DEPTH_BIAS: {
    if (!renderEnc || hdr.size < sizeof(struct kmtl_cmd_set_depth_bias)) return NO;
    struct kmtl_cmd_set_depth_bias c;
    memcpy(&c, rec, sizeof(c));
    [renderEnc setDepthBias:c.depth_bias slopeScale:c.slope_scale clamp:c.clamp];
    return YES;
  }

  case KMTL_CMD_SET_DEPTH_CLIP_MODE: {
    if (!renderEnc || hdr.size < sizeof(struct kmtl_cmd_set_u32)) return NO;
    struct kmtl_cmd_set_u32 c;
    memcpy(&c, rec, sizeof(c));
    if (c.value > (uint32_t)MTLDepthClipModeClamp) return NO;
    [renderEnc setDepthClipMode:(MTLDepthClipMode)c.value];
    return YES;
  }

  case KMTL_CMD_SET_STENCIL_REF: {
    if (!renderEnc || hdr.size < sizeof(struct kmtl_cmd_set_u32)) return NO;
    struct kmtl_cmd_set_u32 c;
    memcpy(&c, rec, sizeof(c));
    if (hdr.flags & 1u) {
      [renderEnc setStencilFrontReferenceValue:c.value backReferenceValue:c.aux];
    } else {
      [renderEnc setStencilReferenceValue:c.value];
    }
    return YES;
  }

  case KMTL_CMD_SET_BLEND_COLOR: {
    if (!renderEnc || hdr.size < sizeof(struct kmtl_cmd_set_blend_color)) return NO;
    struct kmtl_cmd_set_blend_color c;
    memcpy(&c, rec, sizeof(c));
    [renderEnc setBlendColorRed:c.r green:c.g blue:c.b alpha:c.a];
    return YES;
  }

  /* --- Vertex stage resource bindings --- */
  case KMTL_CMD_SET_VERTEX_BUFFER: {
    if (!renderEnc || hdr.size < sizeof(struct kmtl_cmd_set_buffer)) return NO;
    struct kmtl_cmd_set_buffer c;
    memcpy(&c, rec, sizeof(c));
    if (c.index >= KMTL_MAX_BUFFER_SLOTS) return NO;
    if (c.buf_handle == 0) {
      st->vtx_bufs[c.index] = nil;
      [renderEnc setVertexBuffer:nil offset:0 atIndex:c.index];
    } else {
      uint64_t alignedLen = 0;
      id<MTLBuffer> __unsafe_unretained mtlBuf = nil;
      KidoMetalBufferSlot *slot = lookupBufferFast(g, c.buf_handle, clientId, &alignedLen, &mtlBuf);
      if (!slot || !mtlBuf || c.offset > alignedLen) return NO;
      st->vtx_bufs[c.index] = slot;
      [renderEnc setVertexBuffer:mtlBuf offset:(NSUInteger)c.offset atIndex:c.index];
      kmtl_pin_buffer(pins, overflowOut, slot);
    }
    return YES;
  }

  case KMTL_CMD_SET_VERTEX_BUFFER_OFFSET: {
    if (!renderEnc || hdr.size < sizeof(struct kmtl_cmd_set_buffer_offset)) return NO;
    struct kmtl_cmd_set_buffer_offset c;
    memcpy(&c, rec, sizeof(c));
    if (c.index >= KMTL_MAX_BUFFER_SLOTS) return NO;
    KidoMetalBufferSlot *bound = st->vtx_bufs[c.index];
    if (!bound || bound.destroyed || c.offset > bound.alignedLen) return NO;
    [renderEnc setVertexBufferOffset:(NSUInteger)c.offset atIndex:c.index];
    return YES;
  }

  case KMTL_CMD_SET_VERTEX_BYTES: {
    if (!renderEnc || hdr.size < sizeof(struct kmtl_cmd_set_bytes)) return NO;
    struct kmtl_cmd_set_bytes c;
    memcpy(&c, rec, sizeof(c));
    if (c.index >= KMTL_MAX_BUFFER_SLOTS || c.length == 0 || c.length > KMTL_MAX_SET_BYTES ||
        sizeof(c) + c.length > hdr.size) {
      return NO;
    }
    st->vtx_bufs[c.index] = nil;
    [renderEnc setVertexBytes:rec + sizeof(c) length:c.length atIndex:c.index];
    return YES;
  }

  case KMTL_CMD_SET_VERTEX_TEXTURE: {
    if (!renderEnc || hdr.size < sizeof(struct kmtl_cmd_set_texture)) return NO;
    struct kmtl_cmd_set_texture c;
    memcpy(&c, rec, sizeof(c));
    if (c.index >= KMTL_MAX_TEXTURE_SLOTS) return NO;
    if (c.tex_handle == 0) {
      [renderEnc setVertexTexture:nil atIndex:c.index];
    } else {
      id<MTLTexture> tex = lookupTexture(g, c.tex_handle, clientId);
      if (!tex) return NO;
      [renderEnc setVertexTexture:tex atIndex:c.index];
    }
    return YES;
  }

  case KMTL_CMD_SET_VERTEX_SAMPLER: {
    if (!renderEnc || hdr.size < sizeof(struct kmtl_cmd_set_sampler)) return NO;
    struct kmtl_cmd_set_sampler c;
    memcpy(&c, rec, sizeof(c));
    if (c.index >= KMTL_MAX_SAMPLER_SLOTS) return NO;
    id<MTLSamplerState> s = nil;
    if (c.sampler_handle != 0) {
      s = lookupSampler(g, c.sampler_handle, clientId);
      if (!s) return NO;
    }
    if (c.flags & KMTL_CMD_SAMPLER_FLAG_LOD_CLAMP) {
      [renderEnc setVertexSamplerState:s lodMinClamp:c.lod_min lodMaxClamp:c.lod_max atIndex:c.index];
    } else {
      [renderEnc setVertexSamplerState:s atIndex:c.index];
    }
    return YES;
  }

  /* --- Fragment stage resource bindings --- */
  case KMTL_CMD_SET_FRAGMENT_BUFFER: {
    if (!renderEnc || hdr.size < sizeof(struct kmtl_cmd_set_buffer)) return NO;
    struct kmtl_cmd_set_buffer c;
    memcpy(&c, rec, sizeof(c));
    if (c.index >= KMTL_MAX_BUFFER_SLOTS) return NO;
    if (c.buf_handle == 0) {
      st->frag_bufs[c.index] = nil;
      [renderEnc setFragmentBuffer:nil offset:0 atIndex:c.index];
    } else {
      uint64_t alignedLen = 0;
      id<MTLBuffer> __unsafe_unretained mtlBuf = nil;
      KidoMetalBufferSlot *slot = lookupBufferFast(g, c.buf_handle, clientId, &alignedLen, &mtlBuf);
      if (!slot || !mtlBuf || c.offset > alignedLen) return NO;
      st->frag_bufs[c.index] = slot;
      [renderEnc setFragmentBuffer:mtlBuf offset:(NSUInteger)c.offset atIndex:c.index];
      kmtl_pin_buffer(pins, overflowOut, slot);
    }
    return YES;
  }

  case KMTL_CMD_SET_FRAGMENT_BUFFER_OFFSET: {
    if (!renderEnc || hdr.size < sizeof(struct kmtl_cmd_set_buffer_offset)) return NO;
    struct kmtl_cmd_set_buffer_offset c;
    memcpy(&c, rec, sizeof(c));
    if (c.index >= KMTL_MAX_BUFFER_SLOTS) return NO;
    KidoMetalBufferSlot *bound = st->frag_bufs[c.index];
    if (!bound || bound.destroyed || c.offset > bound.alignedLen) return NO;
    [renderEnc setFragmentBufferOffset:(NSUInteger)c.offset atIndex:c.index];
    return YES;
  }

  case KMTL_CMD_SET_FRAGMENT_BYTES: {
    if (!renderEnc || hdr.size < sizeof(struct kmtl_cmd_set_bytes)) return NO;
    struct kmtl_cmd_set_bytes c;
    memcpy(&c, rec, sizeof(c));
    if (c.index >= KMTL_MAX_BUFFER_SLOTS || c.length == 0 || c.length > KMTL_MAX_SET_BYTES ||
        sizeof(c) + c.length > hdr.size) {
      return NO;
    }
    st->frag_bufs[c.index] = nil;
    [renderEnc setFragmentBytes:rec + sizeof(c) length:c.length atIndex:c.index];
    return YES;
  }

  case KMTL_CMD_SET_FRAGMENT_TEXTURE: {
    if (!renderEnc || hdr.size < sizeof(struct kmtl_cmd_set_texture)) return NO;
    struct kmtl_cmd_set_texture c;
    memcpy(&c, rec, sizeof(c));
    if (c.index >= KMTL_MAX_TEXTURE_SLOTS) return NO;
    if (c.tex_handle == 0) {
      [renderEnc setFragmentTexture:nil atIndex:c.index];
    } else {
      id<MTLTexture> tex = lookupTexture(g, c.tex_handle, clientId);
      if (!tex) return NO;
      [renderEnc setFragmentTexture:tex atIndex:c.index];
    }
    return YES;
  }

  case KMTL_CMD_SET_FRAGMENT_SAMPLER: {
    if (!renderEnc || hdr.size < sizeof(struct kmtl_cmd_set_sampler)) return NO;
    struct kmtl_cmd_set_sampler c;
    memcpy(&c, rec, sizeof(c));
    if (c.index >= KMTL_MAX_SAMPLER_SLOTS) return NO;
    id<MTLSamplerState> s = nil;
    if (c.sampler_handle != 0) {
      s = lookupSampler(g, c.sampler_handle, clientId);
      if (!s) return NO;
    }
    if (c.flags & KMTL_CMD_SAMPLER_FLAG_LOD_CLAMP) {
      [renderEnc setFragmentSamplerState:s lodMinClamp:c.lod_min lodMaxClamp:c.lod_max atIndex:c.index];
    } else {
      [renderEnc setFragmentSamplerState:s atIndex:c.index];
    }
    return YES;
  }

  /* --- Draw calls (zero-allocation hot path) --- */
  case KMTL_CMD_DRAW_PRIMITIVES: {
    if (!renderEnc || !st->current_render_pso || hdr.size < sizeof(struct kmtl_cmd_draw_primitives)) return NO;
    struct kmtl_cmd_draw_primitives c;
    memcpy(&c, rec, sizeof(c));
    if (!kmtl_valid_primitive_type(c.primitive_type) || c.instance_count == 0) return NO;
    [renderEnc drawPrimitives:(MTLPrimitiveType)c.primitive_type
                  vertexStart:(NSUInteger)c.vertex_start
                  vertexCount:(NSUInteger)c.vertex_count
                instanceCount:(NSUInteger)c.instance_count
                 baseInstance:(NSUInteger)c.base_instance];
    if (traceCB) traceCB->draw_count++;
    return YES;
  }

  case KMTL_CMD_DRAW_INDEXED_PRIMITIVES: {
    if (!renderEnc || !st->current_render_pso || hdr.size < sizeof(struct kmtl_cmd_draw_indexed)) return NO;
    struct kmtl_cmd_draw_indexed c;
    memcpy(&c, rec, sizeof(c));
    if (!kmtl_valid_primitive_type(c.primitive_type) ||
        (c.index_type != (uint32_t)MTLIndexTypeUInt16 && c.index_type != (uint32_t)MTLIndexTypeUInt32) ||
        c.instance_count == 0) {
      return NO;
    }
    uint64_t alignedLen = 0;
    id<MTLBuffer> __unsafe_unretained idxBuf = nil;
    KidoMetalBufferSlot *slot = lookupBufferFast(g, c.index_buf_handle, clientId, &alignedLen, &idxBuf);
    if (!slot || !idxBuf) return NO;
    uint64_t elemSize = (c.index_type == (uint32_t)MTLIndexTypeUInt16) ? 2ULL : 4ULL;
    if ((c.index_buf_offset & (elemSize - 1ULL)) != 0 ||
        c.index_buf_offset > alignedLen ||
        c.index_count > (alignedLen - c.index_buf_offset) / elemSize) {
      return NO;
    }
    [renderEnc drawIndexedPrimitives:(MTLPrimitiveType)c.primitive_type
                          indexCount:(NSUInteger)c.index_count
                           indexType:(MTLIndexType)c.index_type
                         indexBuffer:idxBuf
                   indexBufferOffset:(NSUInteger)c.index_buf_offset
                       instanceCount:(NSUInteger)c.instance_count
                          baseVertex:(NSInteger)c.base_vertex
                        baseInstance:(NSUInteger)c.base_instance];
    kmtl_pin_buffer_ro(pins, overflowOut, slot);
    if (traceCB) traceCB->draw_count++;
    return YES;
  }

  case KMTL_CMD_DRAW_PRIMITIVES_INDIRECT: {
    if (!renderEnc || !st->current_render_pso || hdr.size < sizeof(struct kmtl_cmd_draw_indirect)) return NO;
    struct kmtl_cmd_draw_indirect c;
    memcpy(&c, rec, sizeof(c));
    if (!kmtl_valid_primitive_type(c.primitive_type)) return NO;
    uint64_t alignedLen = 0;
    id<MTLBuffer> __unsafe_unretained indBuf = nil;
    KidoMetalBufferSlot *slot = lookupBufferFast(g, c.buf_handle, clientId, &alignedLen, &indBuf);
    if (!slot || !indBuf || (c.buf_offset & 3ULL) != 0 ||
        c.buf_offset > alignedLen || alignedLen - c.buf_offset < 16ULL) {
      return NO;
    }
    [renderEnc drawPrimitives:(MTLPrimitiveType)c.primitive_type
               indirectBuffer:indBuf
         indirectBufferOffset:(NSUInteger)c.buf_offset];
    kmtl_pin_buffer_ro(pins, overflowOut, slot);
    if (traceCB) traceCB->draw_count++;
    return YES;
  }

  case KMTL_CMD_DRAW_INDEXED_PRIMITIVES_INDIRECT: {
    if (!renderEnc || !st->current_render_pso || hdr.size < sizeof(struct kmtl_cmd_draw_indexed_indirect)) return NO;
    struct kmtl_cmd_draw_indexed_indirect c;
    memcpy(&c, rec, sizeof(c));
    if (!kmtl_valid_primitive_type(c.primitive_type) ||
        (c.index_type != (uint32_t)MTLIndexTypeUInt16 && c.index_type != (uint32_t)MTLIndexTypeUInt32)) {
      return NO;
    }
    uint64_t idxAlignedLen = 0;
    id<MTLBuffer> __unsafe_unretained idxBuf = nil;
    KidoMetalBufferSlot *idxSlot = lookupBufferFast(g, c.index_buf_handle, clientId, &idxAlignedLen, &idxBuf);
    uint64_t indAlignedLen = 0;
    id<MTLBuffer> __unsafe_unretained indBuf = nil;
    KidoMetalBufferSlot *indSlot = lookupBufferFast(g, c.indirect_buf_handle, clientId, &indAlignedLen, &indBuf);
    uint64_t elemSize = (c.index_type == (uint32_t)MTLIndexTypeUInt16) ? 2ULL : 4ULL;
    if (!idxSlot || !idxBuf || !indSlot || !indBuf ||
        (c.index_buf_offset & (elemSize - 1ULL)) != 0 || c.index_buf_offset > idxAlignedLen ||
        (c.indirect_buf_offset & 3ULL) != 0 || c.indirect_buf_offset > indAlignedLen ||
        indAlignedLen - c.indirect_buf_offset < 20ULL) {
      return NO;
    }
    [renderEnc drawIndexedPrimitives:(MTLPrimitiveType)c.primitive_type
                           indexType:(MTLIndexType)c.index_type
                         indexBuffer:idxBuf
                   indexBufferOffset:(NSUInteger)c.index_buf_offset
                      indirectBuffer:indBuf
                indirectBufferOffset:(NSUInteger)c.indirect_buf_offset];
    kmtl_pin_buffer_ro(pins, overflowOut, idxSlot);
    kmtl_pin_buffer_ro(pins, overflowOut, indSlot);
    if (traceCB) traceCB->draw_count++;
    return YES;
  }

  default:
    return NO;
  }
}

@end

#endif
