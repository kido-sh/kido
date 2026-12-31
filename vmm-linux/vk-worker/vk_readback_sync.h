/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host-cache coherency and present readback format-selection helpers for
 * display readback buffers. Kept Vulkan-free so both vk-worker and standalone
 * host unit tests share the exact same contracts.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Portable DMA-BUF sync flag values matching <linux/dma-buf.h>. */
#define KIDO_DMABUF_SYNC_READ  (1ULL << 0)
#define KIDO_DMABUF_SYNC_WRITE (2ULL << 0)
#define KIDO_DMABUF_SYNC_RW    (KIDO_DMABUF_SYNC_READ | KIDO_DMABUF_SYNC_WRITE)
#define KIDO_DMABUF_SYNC_START (0ULL << 2)
#define KIDO_DMABUF_SYNC_END   (1ULL << 2)

/* Portable 4bpp color Metal pixel format values matching vk_common_gfx_util.h. */
#define KIDO_MTL_FMT_RGBA8_UNORM 70u
#define KIDO_MTL_FMT_RGBA8_SRGB  71u
#define KIDO_MTL_FMT_BGRA8_UNORM 80u
#define KIDO_MTL_FMT_BGRA8_SRGB  81u

/*
 * Returns true when display readback can copy 4bpp texels directly via
 * vkCmdCopyImageToBuffer under the view's mtl_pixel_format (including
 * format-compatible 4-byte views such as RGBA8_UNORM over R8G8B8A8_UINT or
 * BGRA8_UNORM).
 */
static inline bool kido_vk_present_can_direct_4bpp(uint32_t view_mtl_pf,
                                                   bool view_is_a8_swizzle,
                                                   bool view_is_xr10,
                                                   uint32_t backing_block_bytes) {
  if (view_is_a8_swizzle || view_is_xr10 || backing_block_bytes != 4u) return false;
  return view_mtl_pf == KIDO_MTL_FMT_RGBA8_UNORM ||
         view_mtl_pf == KIDO_MTL_FMT_RGBA8_SRGB ||
         view_mtl_pf == KIDO_MTL_FMT_BGRA8_UNORM ||
         view_mtl_pf == KIDO_MTL_FMT_BGRA8_SRGB;
}

/*
 * Returns true when falling back to vkCmdBlitImage into VK_FORMAT_R8G8B8A8_UNORM
 * is valid for the backing image. Integer (UINT/SINT) backings must never be
 * blitted to a normalized RGBA8_UNORM target (VUID-vkCmdBlitImage-srcImage-00229/00230).
 */
static inline bool kido_vk_present_allow_rgba8_blit(bool direct_4bpp,
                                                    bool backing_is_uint,
                                                    bool backing_is_sint) {
  return !direct_4bpp && !backing_is_uint && !backing_is_sint;
}

typedef int (*kido_rb_dmabuf_sync_fn)(int fd, uint64_t flags, void *ctx);
typedef void (*kido_rb_dcache_flush_fn)(const void *ptr, size_t len, void *ctx);

/*
 * Finishes initial CPU zero-fill coherency after kido_vk_zc_alloc_udmabuf().
 * - On AArch64 (`is_aarch64=true`), flushes dirty cache lines to PoC when
 *   `!dma_coherent`.
 * - On non-AArch64 (`is_aarch64=false`), closes the DMA_BUF_SYNC_START|RW
 *   bracket opened by kido_vk_zc_alloc_udmabuf() via DMA_BUF_SYNC_END|RW,
 *   returning false if the ioctl fails so the caller falls back cleanly.
 */
static inline bool kido_vk_readback_finish_init_sync(bool is_aarch64,
                                                     bool dma_coherent,
                                                     int dmabuf_fd,
                                                     const void *ptr,
                                                     size_t len,
                                                     kido_rb_dcache_flush_fn flush_fn,
                                                     kido_rb_dmabuf_sync_fn sync_fn,
                                                     void *ctx) {
  if (is_aarch64) {
    if (!dma_coherent && ptr && len > 0u) {
      if (!flush_fn) return false;
      flush_fn(ptr, len, ctx);
    }
    return true;
  }
  if (dmabuf_fd < 0 || !sync_fn) return false;
  return sync_fn(dmabuf_fd, KIDO_DMABUF_SYNC_END | KIDO_DMABUF_SYNC_RW, ctx) == 0;
}

/*
 * Prepares a cached udmabuf display readback buffer for CPU reading after the
 * GPU transfer fence signals. Returns false if DMA-BUF sync fails so the
 * caller skips publishing stale/incoherent pixels.
 */
static inline bool kido_vk_readback_cpu_begin(bool is_aarch64,
                                              bool is_dmabuf,
                                              bool dma_coherent,
                                              int dmabuf_fd,
                                              const void *ptr,
                                              size_t len,
                                              kido_rb_dcache_flush_fn flush_fn,
                                              kido_rb_dmabuf_sync_fn sync_fn,
                                              void *ctx) {
  if (!is_dmabuf || dma_coherent || !ptr || len == 0u) return true;
  if (is_aarch64) {
    if (!flush_fn) return false;
    flush_fn(ptr, len, ctx);
    return true;
  }
  if (dmabuf_fd < 0 || !sync_fn) return false;
  return sync_fn(dmabuf_fd, KIDO_DMABUF_SYNC_START | KIDO_DMABUF_SYNC_READ, ctx) == 0;
}

/*
 * Completes the CPU read bracket for a cached udmabuf display readback buffer.
 * Returns false if DMA-BUF end-sync fails so the caller can log the error.
 */
static inline bool kido_vk_readback_cpu_end(bool is_aarch64,
                                            bool is_dmabuf,
                                            bool dma_coherent,
                                            int dmabuf_fd,
                                            kido_rb_dmabuf_sync_fn sync_fn,
                                            void *ctx) {
  if (!is_dmabuf || dma_coherent || is_aarch64) return true;
  if (dmabuf_fd < 0 || !sync_fn) return false;
  return sync_fn(dmabuf_fd, KIDO_DMABUF_SYNC_END | KIDO_DMABUF_SYNC_READ, ctx) == 0;
}
