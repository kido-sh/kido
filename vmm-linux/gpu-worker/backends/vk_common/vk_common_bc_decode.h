/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Zero-dependency pure-C99 Khronos Data Format Specification v1.3
 * BC1..BC7 (S3TC / RGTC / BPTC) 4x4 block texture decoder.
 */
#ifndef KIDO_VK_BC_DECODE_H
#define KIDO_VK_BC_DECODE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Metal MTLPixelFormat constants for BC1..BC7 and their uncompressed targets. */
#define KIDO_MTL_FMT_R8_UNORM         10u
#define KIDO_MTL_FMT_R8_SNORM         12u
#define KIDO_MTL_FMT_RG8_UNORM        30u
#define KIDO_MTL_FMT_RG8_SNORM        32u
#define KIDO_MTL_FMT_RGBA8_UNORM      70u
#define KIDO_MTL_FMT_RGBA8_SRGB       71u
#define KIDO_MTL_FMT_RGBA16_FLOAT     115u

#define KIDO_MTL_FMT_BC1_RGBA         130u
#define KIDO_MTL_FMT_BC1_RGBA_SRGB    131u
#define KIDO_MTL_FMT_BC2_RGBA         132u
#define KIDO_MTL_FMT_BC2_RGBA_SRGB    133u
#define KIDO_MTL_FMT_BC3_RGBA         134u
#define KIDO_MTL_FMT_BC3_RGBA_SRGB    135u
#define KIDO_MTL_FMT_BC4_R_UNORM      140u
#define KIDO_MTL_FMT_BC4_R_SNORM      141u
#define KIDO_MTL_FMT_BC5_RG_UNORM     142u
#define KIDO_MTL_FMT_BC5_RG_SNORM     143u
#define KIDO_MTL_FMT_BC6H_RGB_FLOAT   150u
#define KIDO_MTL_FMT_BC6H_RGB_UFLOAT  151u
#define KIDO_MTL_FMT_BC7_RGBA_UNORM   152u
#define KIDO_MTL_FMT_BC7_RGBA_SRGB    153u

/* Returns true if mtl_format is one of the 14 Metal BC1..BC7 formats. */
bool kido_bc_is_format(uint32_t mtl_format);

/* Returns the uncompressed Metal pixel format for a BC format, or 0 if not BC. */
uint32_t kido_bc_decoded_mtl_format(uint32_t bc_mtl_format);

/* Returns compressed 4x4 block byte size (8 or 16), or 0 if not BC. */
uint32_t kido_bc_block_bytes(uint32_t bc_mtl_format);

/* Returns decoded uncompressed texel byte size (1, 2, 4, or 8), or 0 if not BC. */
uint32_t kido_bc_decoded_pixel_bytes(uint32_t bc_mtl_format);

/* Single 4x4 block decoders (row-major pixel order, 16 pixels per block). */
void kido_bc1_decode_block(const uint8_t block[8], uint8_t out_rgba[64]);
void kido_bc2_decode_block(const uint8_t block[16], uint8_t out_rgba[64]);
void kido_bc3_decode_block(const uint8_t block[16], uint8_t out_rgba[64]);
void kido_bc4_decode_block_unorm(const uint8_t block[8], uint8_t out_r[16]);
void kido_bc4_decode_block_snorm(const uint8_t block[8], int8_t out_r[16]);
void kido_bc5_decode_block_unorm(const uint8_t block[16], uint8_t out_rg[32]);
void kido_bc5_decode_block_snorm(const uint8_t block[16], int8_t out_rg[32]);
void kido_bc6h_decode_block(const uint8_t block[16], bool is_signed, uint16_t out_rgba16f[64]);
void kido_bc7_decode_block(const uint8_t block[16], uint8_t out_rgba[64]);

/*
 * Decode a 2D or 3D BC1..BC7 compressed region into an uncompressed pixel buffer.
 * Supports non-multiple-of-4 edge dimensions (e.g. 1x1, 2x2, 3x5), arbitrary row/image
 * strides (0 selects tightly packed default), and enforces strict overflow/bounds checks.
 */
bool kido_bc_decode_region(uint32_t bc_mtl_format,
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

#ifdef __cplusplus
}
#endif

#endif /* KIDO_VK_BC_DECODE_H */
