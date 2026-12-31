#ifndef KIDO_VK_GPU_PROFILE_H
#define KIDO_VK_GPU_PROFILE_H

/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Vulkan adapter over libkmtl_worker_core's Vulkan-free GPU profile classifier.
 */
#include <stdbool.h>
#include <stdint.h>
#include <vulkan/vulkan.h>

#include "../gpu-worker/core/kmtl_core_gpu_profile.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
  const VkPhysicalDeviceProperties *props;
  const VkPhysicalDeviceMemoryProperties *mem_props;
  VkDriverId driver_id;
  uint32_t host_page_size;
  uint64_t shm_size;
  uint64_t probed_buf_extra_pad;
  bool has_dmabuf_ext;
  bool has_host_ptr_ext;
  bool is_arm64;
  fw_dma_coh_t fw_dma_coh;
  VkMemoryPropertyFlags import_mem_flags;
  const char *dma_coherent_env;
} kmtl_gpu_profile_input_t;

uint64_t vk_compute_default_vram_budget(const VkPhysicalDeviceProperties *p,
                                        const VkPhysicalDeviceMemoryProperties *mp,
                                        uint64_t shm_size);

bool vk_is_small_gpu(const VkPhysicalDeviceProperties *p,
                     const VkPhysicalDeviceMemoryProperties *mp);

bool vk_should_probe_dma_coherency(fw_dma_coh_t fw_coh,
                                   VkMemoryPropertyFlags import_flags,
                                   const char *env_override,
                                   bool is_arm64);

uint32_t vk_profile_compute_tail_guard_bytes(kmtl_gpu_vendor_t vendor_kind,
                                             uint64_t probed_pad,
                                             uint32_t host_page_size);

bool vk_build_gpu_profile(const kmtl_gpu_profile_input_t *in, kmtl_gpu_profile_t *out);

#ifdef __cplusplus
}
#endif

#endif /* KIDO_VK_GPU_PROFILE_H */
