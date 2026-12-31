/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Non-coherent guest DMA-BUF coherency and drain state machine.
 * Kept Vulkan-free so both vk-worker and standalone host unit tests share
 * the exact same synchronization contracts and START/END bracket invariants.
 */
#pragma once

#include "vk_readback_sync.h"

#include <stdbool.h>
#include <stdint.h>

typedef enum {
  KIDO_VK_DMABUF_DRAIN_NONE = 0,
  KIDO_VK_DMABUF_DRAIN_WRITES = 1,
  KIDO_VK_DMABUF_DRAIN_ALL = 2,
} kido_vk_dmabuf_drain_mode_t;

/*
 * Tracks DMA_BUF_IOCTL_SYNC bracket ownership and GPU write dirty state for a
 * non-coherent guest-pages DMA-BUF buffer:
 *   - gpu_synced == false: CPU access bracket is open (#START - #END == 1).
 *   - gpu_synced == true:  CPU access bracket is closed (#START == #END).
 *   - gpu_written == true: GPU executed a write since the last CPU-invalidation
 *                          DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW.
 */
typedef struct {
  bool gpu_synced;
  bool gpu_written;
} kido_vk_dmabuf_sync_state_t;

/*
 * Determine whether prior in-flight GPU work referencing a non-coherent
 * guest-dmabuf buffer must be drained before issuing pre-submit cache
 * maintenance:
 *   - Read-read overlap (inflight_write_refs == 0 && !new_access_writes) never
 *     requires draining, preserving multi-slot GPU command pipelining.
 *   - New GPU write while any GPU slot references the buffer requires draining
 *     all GPU references so clean+invalidate does not race in-flight DMA.
 *   - New GPU read while an in-flight GPU write is active requires draining
 *     prior writers so CPU clean does not race active GPU writes.
 */
static inline kido_vk_dmabuf_drain_mode_t kido_vk_dmabuf_drain_mode(
    uint32_t gpu_inflight_refs,
    uint32_t inflight_write_refs,
    bool new_access_writes) {
  if (new_access_writes && gpu_inflight_refs > 0u) {
    return KIDO_VK_DMABUF_DRAIN_ALL;
  }
  if (inflight_write_refs > 0u) {
    return KIDO_VK_DMABUF_DRAIN_WRITES;
  }
  return KIDO_VK_DMABUF_DRAIN_NONE;
}

/*
 * Open the initial CPU access bracket immediately after DMA-BUF import on
 * non-coherent GPUs (ensuring exporters such as Linux udmabuf initialize their
 * scatterlist before the first DMA_BUF_SYNC_END).
 */
static inline bool kido_vk_dmabuf_init_open(kido_vk_dmabuf_sync_state_t *st,
                                            bool needs_init_sync,
                                            int fd,
                                            kido_rb_dmabuf_sync_fn sync_fn,
                                            void *ctx) {
  if (!st) return false;
  st->gpu_synced = !needs_init_sync;
  st->gpu_written = false;
  if (!needs_init_sync || fd < 0) return true;
  if (!sync_fn) return false;
  if (sync_fn(fd, KIDO_DMABUF_SYNC_START | KIDO_DMABUF_SYNC_RW, ctx) != 0) {
    st->gpu_synced = true;
    return false;
  }
  st->gpu_synced = false;
  return true;
}

/*
 * Synchronize CPU caches to the GPU before submitting a command buffer or
 * auxiliary transfer referencing a guest-pages DMA-BUF:
 *   - Read-only GPU access performs a CPU-to-GPU clean only (DMA_BUF_SYNC_END |
 *     DMA_BUF_SYNC_WRITE), preserving clean CPU cache lines and permitting
 *     concurrent in-flight GPU reads.
 *   - GPU write access performs clean+invalidate (DMA_BUF_SYNC_END |
 *     DMA_BUF_SYNC_RW) so stale CPU cache lines cannot shadow GPU output.
 *   - When the CPU bracket is already closed (for example after a read-only
 *     retire or during read-read pipelining), re-opens with DMA_BUF_SYNC_START
 *     | DMA_BUF_SYNC_WRITE (a cache no-op on ARM64 that preserves dirty guest
 *     writes) before closing with END so START/END remain strictly balanced.
 */
static inline bool kido_vk_dmabuf_prepare_gpu(kido_vk_dmabuf_sync_state_t *st,
                                              bool dma_coherent,
                                              int fd,
                                              bool gpu_will_write,
                                              kido_rb_dmabuf_sync_fn sync_fn,
                                              void *ctx) {
  if (!st) return false;
  if (dma_coherent || fd < 0) return true;
  if (!sync_fn) return false;

  if (st->gpu_synced) {
    if (sync_fn(fd, KIDO_DMABUF_SYNC_START | KIDO_DMABUF_SYNC_WRITE, ctx) != 0) {
      return false;
    }
    st->gpu_synced = false;
  }

  uint64_t end_flags =
      KIDO_DMABUF_SYNC_END | (gpu_will_write ? KIDO_DMABUF_SYNC_RW : KIDO_DMABUF_SYNC_WRITE);
  if (sync_fn(fd, end_flags, ctx) != 0) {
    return false;
  }
  st->gpu_synced = true;
  return true;
}

/*
 * Complete post-GPU coherency on slot retirement (or auxiliary GPU write):
 *   - Only GPU-written buffers require CPU cache invalidation
 *     (DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW) once no GPU slot remains in flight.
 *   - Read-only buffers skip DMA_BUF_SYNC_START entirely on retire, avoiding a
 *     redundant full-buffer cache walk while keeping gpu_synced == true so the
 *     next commit maintains strict START/END balance.
 */
static inline bool kido_vk_dmabuf_finish_gpu_retire(kido_vk_dmabuf_sync_state_t *st,
                                                    bool dma_coherent,
                                                    int fd,
                                                    uint32_t gpu_inflight_refs,
                                                    bool defer_chunk_part,
                                                    kido_rb_dmabuf_sync_fn sync_fn,
                                                    void *ctx) {
  if (!st) return false;
  if (dma_coherent || fd < 0 || gpu_inflight_refs > 0u || defer_chunk_part) return true;
  if (!st->gpu_written) return true;
  if (!sync_fn) return false;

  if (st->gpu_synced) {
    if (sync_fn(fd, KIDO_DMABUF_SYNC_START | KIDO_DMABUF_SYNC_RW, ctx) != 0) {
      return false;
    }
    st->gpu_synced = false;
  }
  st->gpu_written = false;
  return true;
}

/*
 * Restore CPU access ownership on a commit that failed or completed as a no-op
 * without pushing a final GPU slot onto the in-flight queue.
 *   - If an earlier chunk of this commit already wrote to the buffer on the
 *     GPU (gpu_written == true), invalidates CPU caches via START | RW.
 *   - Otherwise re-opens the bracket via START | WRITE (no cache invalidation).
 */
static inline bool kido_vk_dmabuf_rollback_unsubmitted(kido_vk_dmabuf_sync_state_t *st,
                                                       bool dma_coherent,
                                                       int fd,
                                                       uint32_t gpu_inflight_refs,
                                                       kido_rb_dmabuf_sync_fn sync_fn,
                                                       void *ctx) {
  if (!st) return false;
  if (dma_coherent || fd < 0 || gpu_inflight_refs > 0u || !st->gpu_synced) return true;
  if (!sync_fn) return false;

  uint64_t start_flags =
      KIDO_DMABUF_SYNC_START | (st->gpu_written ? KIDO_DMABUF_SYNC_RW : KIDO_DMABUF_SYNC_WRITE);
  if (sync_fn(fd, start_flags, ctx) != 0) {
    return false;
  }
  st->gpu_synced = false;
  st->gpu_written = false;
  return true;
}
