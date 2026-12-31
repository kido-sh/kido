/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Zero-dependency pure-C99 Khronos Data Format Specification v1.3
 * ASTC 2D LDR/sRGB block texture decoder (all 14 standard footprints),
 * fast RGBA8-to-BC7 transcoder, and compact compressed shadow buffer.
 */
#ifndef KIDO_VK_ASTC_DECODE_H
#define KIDO_VK_ASTC_DECODE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Metal MTLPixelFormat constants for uncompressed/BC7 targets. */
#ifndef KIDO_MTL_FMT_RGBA8_UNORM
#define KIDO_MTL_FMT_RGBA8_UNORM      70u
#endif
#ifndef KIDO_MTL_FMT_RGBA8_SRGB
#define KIDO_MTL_FMT_RGBA8_SRGB       71u
#endif
#ifndef KIDO_MTL_FMT_BC7_RGBA_UNORM
#define KIDO_MTL_FMT_BC7_RGBA_UNORM   152u
#endif
#ifndef KIDO_MTL_FMT_BC7_RGBA_SRGB
#define KIDO_MTL_FMT_BC7_RGBA_SRGB    153u
#endif

/* Metal MTLPixelFormat constants for all 14 ASTC 2D sRGB formats (note gap at 191). */
#define KIDO_MTL_FMT_ASTC_4x4_SRGB    186u
#define KIDO_MTL_FMT_ASTC_5x4_SRGB    187u
#define KIDO_MTL_FMT_ASTC_5x5_SRGB    188u
#define KIDO_MTL_FMT_ASTC_6x5_SRGB    189u
#define KIDO_MTL_FMT_ASTC_6x6_SRGB    190u
#define KIDO_MTL_FMT_ASTC_8x5_SRGB    192u
#define KIDO_MTL_FMT_ASTC_8x6_SRGB    193u
#define KIDO_MTL_FMT_ASTC_8x8_SRGB    194u
#define KIDO_MTL_FMT_ASTC_10x5_SRGB   195u
#define KIDO_MTL_FMT_ASTC_10x6_SRGB   196u
#define KIDO_MTL_FMT_ASTC_10x8_SRGB   197u
#define KIDO_MTL_FMT_ASTC_10x10_SRGB  198u
#define KIDO_MTL_FMT_ASTC_12x10_SRGB  199u
#define KIDO_MTL_FMT_ASTC_12x12_SRGB  200u

/* Metal MTLPixelFormat constants for all 14 ASTC 2D LDR linear formats (note gap at 209). */
#define KIDO_MTL_FMT_ASTC_4x4_LDR     204u
#define KIDO_MTL_FMT_ASTC_5x4_LDR     205u
#define KIDO_MTL_FMT_ASTC_5x5_LDR     206u
#define KIDO_MTL_FMT_ASTC_6x5_LDR     207u
#define KIDO_MTL_FMT_ASTC_6x6_LDR     208u
#define KIDO_MTL_FMT_ASTC_8x5_LDR     210u
#define KIDO_MTL_FMT_ASTC_8x6_LDR     211u
#define KIDO_MTL_FMT_ASTC_8x8_LDR     212u
#define KIDO_MTL_FMT_ASTC_10x5_LDR    213u
#define KIDO_MTL_FMT_ASTC_10x6_LDR    214u
#define KIDO_MTL_FMT_ASTC_10x8_LDR    215u
#define KIDO_MTL_FMT_ASTC_10x10_LDR   216u
#define KIDO_MTL_FMT_ASTC_12x10_LDR   217u
#define KIDO_MTL_FMT_ASTC_12x12_LDR   218u

#define KIDO_ASTC_BLOCK_BYTES         16u
#define KIDO_ASTC_MAX_BLOCK_PIXELS    144u /* 12x12 */
#define KIDO_ASTC_MAX_SHADOW_BYTES    (384ULL * 1024ULL * 1024ULL)
#define KIDO_ASTC_SHADOW_NO_LIMIT     UINT64_MAX

/* Returns true if mtl_format is one of the 28 Metal ASTC 2D LDR/sRGB formats. */
bool kido_astc_is_format(uint32_t mtl_format);

/* Returns true if mtl_format is an ASTC 2D sRGB format. */
bool kido_astc_is_srgb(uint32_t mtl_format);

/* Writes block footprint width and height (4..12), returning false if not ASTC 2D LDR/sRGB. */
bool kido_astc_block_dims(uint32_t mtl_format, uint32_t *out_bw, uint32_t *out_bh);

/* Returns RGBA8_UNORM (70) or RGBA8_SRGB (71) for an ASTC format, or 0 if not ASTC. */
uint32_t kido_astc_decoded_mtl_format(uint32_t astc_mtl_format);

/* Returns BC7_RGBA_UNORM (152) or BC7_RGBA_SRGB (153) for an ASTC format, or 0 if not ASTC. */
uint32_t kido_astc_bc7_mtl_format(uint32_t astc_mtl_format);

/* Returns true iff both formats are ASTC 2D LDR/sRGB formats with identical block footprint. */
bool kido_astc_formats_view_compatible(uint32_t fmt_a, uint32_t fmt_b);

/*
 * Decode a single 16-byte ASTC 2D LDR/sRGB block into row-major RGBA8 pixels.
 * out_rgba must hold at least block_w * block_h * 4 bytes.
 * Illegal or HDR encodings produce Khronos error color (255, 0, 255, 255).
 */
void kido_astc_decode_block(const uint8_t block[16],
                            uint32_t block_w,
                            uint32_t block_h,
                            bool is_srgb,
                            uint8_t *out_rgba);

/*
 * Decode a 2D or 3D ASTC LDR/sRGB compressed region into an RGBA8 pixel buffer.
 * Supports non-multiple-of-block-size edge dimensions, arbitrary row/image strides
 * (0 selects tightly packed default), and strict overflow/bounds validation.
 */
bool kido_astc_decode_region(uint32_t astc_mtl_format,
                             const uint8_t *src,
                             size_t src_bytes,
                             uint64_t src_bytes_per_row,
                             uint64_t src_bytes_per_image,
                             uint8_t *dst,
                             size_t dst_bytes,
                             uint64_t dst_bytes_per_row,
                             uint64_t dst_bytes_per_image,
                             uint32_t width,
                             uint32_t height,
                             uint32_t depth);

/*
 * Encode a 4x4 RGBA8 pixel block (64 bytes, row-major) into a 16-byte Khronos BC7 block.
 * Solid blocks use Mode 5 (exact for every RGBA8 value); general blocks use
 * Mode 6 with least-squares refinement and adaptive Mode 5 / Mode 1 / Mode 7 fallback.
 */
void kido_astc_encode_bc7_block(const uint8_t rgba[64], uint8_t out_bc7[16]);

/*
 * Transcode a 2D or 3D ASTC LDR/sRGB compressed region directly into 4x4 BC7 blocks.
 * Edge texels beyond (width, height) are clamp-replicated inside partial trailing 4x4 BC7 blocks
 * so padding does not cost endpoint precision.
 */
bool kido_astc_transcode_region_bc7(uint32_t astc_mtl_format,
                                    const uint8_t *src,
                                    size_t src_bytes,
                                    uint64_t src_bytes_per_row,
                                    uint64_t src_bytes_per_image,
                                    uint8_t *dst_bc7,
                                    size_t dst_bytes,
                                    uint64_t dst_bytes_per_row,
                                    uint64_t dst_bytes_per_image,
                                    uint32_t width,
                                    uint32_t height,
                                    uint32_t depth);

/*
 * Compact compressed ASTC shadow store attached to a software-ASTC texture backing.
 * Allocates per-(slice, mip) subimages lazily on first write, preserves exact original
 * ASTC blocks for getBytes / copyTextureToBuffer / compressed blits / KMST checkpoints,
 * and tracks per-subimage dirty state for lazy GPU decode after fork/restore.
 */
typedef struct kido_astc_shadow kido_astc_shadow_t;

kido_astc_shadow_t *kido_astc_shadow_create(uint32_t astc_mtl_format,
                                            uint32_t width,
                                            uint32_t height,
                                            uint32_t depth,
                                            uint32_t mip_levels,
                                            uint32_t array_layers,
                                            bool is_3d);

void kido_astc_shadow_destroy(kido_astc_shadow_t *sh);

uint64_t kido_astc_shadow_allocated_bytes(const kido_astc_shadow_t *sh);

uint32_t kido_astc_shadow_dirty_mip_mask(const kido_astc_shadow_t *sh);

bool kido_astc_shadow_subimg_dims(const kido_astc_shadow_t *sh,
                                  uint32_t mip,
                                  uint32_t *out_w,
                                  uint32_t *out_h,
                                  uint32_t *out_d,
                                  uint64_t *out_bpr,
                                  uint64_t *out_bpi,
                                  uint64_t *out_total_bytes);

bool kido_astc_shadow_write_region(kido_astc_shadow_t *sh,
                                   uint32_t slice,
                                   uint32_t mip,
                                   uint32_t ox,
                                   uint32_t oy,
                                   uint32_t oz,
                                   uint32_t w,
                                   uint32_t h,
                                   uint32_t d,
                                   const uint8_t *src,
                                   size_t src_bytes,
                                   uint64_t src_bpr,
                                   uint64_t src_bpi,
                                   uint64_t max_total_bytes,
                                   uint64_t *out_delta_bytes);

bool kido_astc_shadow_read_region(const kido_astc_shadow_t *sh,
                                  uint32_t slice,
                                  uint32_t mip,
                                  uint32_t ox,
                                  uint32_t oy,
                                  uint32_t oz,
                                  uint32_t w,
                                  uint32_t h,
                                  uint32_t d,
                                  uint8_t *dst,
                                  size_t dst_bytes,
                                  uint64_t dst_bpr,
                                  uint64_t dst_bpi);

bool kido_astc_shadow_copy_region(kido_astc_shadow_t *dst,
                                  uint32_t dst_slice,
                                  uint32_t dst_mip,
                                  uint32_t dx,
                                  uint32_t dy,
                                  uint32_t dz,
                                  const kido_astc_shadow_t *src,
                                  uint32_t src_slice,
                                  uint32_t src_mip,
                                  uint32_t sx,
                                  uint32_t sy,
                                  uint32_t sz,
                                  uint32_t w,
                                  uint32_t h,
                                  uint32_t d,
                                  uint64_t max_total_bytes,
                                  uint64_t *out_delta_bytes);

const uint8_t *kido_astc_shadow_get_subimg(const kido_astc_shadow_t *sh,
                                           uint32_t slice,
                                           uint32_t mip,
                                           uint64_t *out_bytes,
                                           uint64_t *out_bpr,
                                           uint64_t *out_bpi,
                                           bool *out_dirty);

bool kido_astc_shadow_subimg_has_unwritten(const kido_astc_shadow_t *sh,
                                           uint32_t slice,
                                           uint32_t mip);

/* Copy full subimage replacing unwritten blocks with transparent-black void-extent blocks
 * (0xFC 0xFD 0xFF*6 0x00*8) while preserving explicitly written 0x00*16 error blocks. */
bool kido_astc_shadow_copy_subimg_for_hw(const kido_astc_shadow_t *sh,
                                         uint32_t slice,
                                         uint32_t mip,
                                         uint8_t *dst,
                                         size_t dst_bytes);

bool kido_astc_shadow_set_subimg_dirty(kido_astc_shadow_t *sh,
                                       uint32_t slice,
                                       uint32_t mip,
                                       bool dirty);

bool kido_astc_shadow_decode_subrect_rgba8(const kido_astc_shadow_t *sh,
                                           uint32_t slice,
                                           uint32_t mip,
                                           uint32_t ox,
                                           uint32_t oy,
                                           uint32_t oz,
                                           uint32_t w,
                                           uint32_t h,
                                           uint32_t d,
                                           uint8_t *dst,
                                           size_t dst_bytes,
                                           uint64_t dst_bpr,
                                           uint64_t dst_bpi);

bool kido_astc_shadow_transcode_subrect_bc7(const kido_astc_shadow_t *sh,
                                            uint32_t slice,
                                            uint32_t mip,
                                            uint32_t ox,
                                            uint32_t oy,
                                            uint32_t oz,
                                            uint32_t w,
                                            uint32_t h,
                                            uint32_t d,
                                            uint8_t *dst_bc7,
                                            size_t dst_bytes,
                                            uint64_t dst_bpr,
                                            uint64_t dst_bpi);

#ifdef __cplusplus
}
#endif

#endif /* KIDO_VK_ASTC_DECODE_H */
