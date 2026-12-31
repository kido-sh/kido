/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Shared Vulkan zero-copy BAR4 SHM buffer import (Linux udmabuf +
 * VK_KHR_external_memory_fd with guard-page padding,
 * VK_EXT_external_memory_host fallback, firmware DMA coherency detection,
 * and empirical 4-round L1-hot GPU coherency verification).
 */
#ifndef KIDO_VK_COMMON_ZEROCOPY_H
#define KIDO_VK_COMMON_ZEROCOPY_H

#include "kmtl_core_gpu_profile.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <vulkan/vulkan.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
  VkDevice device;
  const VkPhysicalDeviceMemoryProperties *mem_props;
  PFN_vkGetMemoryFdPropertiesKHR pfn_get_mem_fd_props;
  PFN_vkGetMemoryHostPointerPropertiesEXT pfn_get_mem_host_ptr_props;
  uint8_t *shm_base;
  uint64_t shm_size;
  int shm_fd, udmabuf_fd, guard_memfd; /* guard_memfd >= 0: pre-sealed zero guard */
  uint64_t guard_memfd_size;
  bool allow_ephemeral_guard;
  uint64_t host_page_size, host_ptr_base_align, host_ptr_align;
  bool has_dmabuf_ext, has_host_ptr_ext, use_device_address;
  VkBufferUsageFlags buf_usage;
  const char *log_prefix, *extra_no_dmabuf_env, *extra_no_host_ptr_env;
} kido_vk_zc_ctx_t;

typedef struct {
  bool has_pci_bus_info;
  uint32_t pci_domain, pci_bus, pci_device, pci_function;
  bool has_drm_props;
  int64_t drm_render_major, drm_render_minor, drm_primary_major, drm_primary_minor;
  bool check_nvhost_fallback;
} kido_vk_zc_fw_id_t;

int kido_vk_zc_find_memory_type(const VkPhysicalDeviceMemoryProperties *mp, uint32_t type_bits,
                                VkMemoryPropertyFlags req);
int kido_vk_zc_select_host_ptr_memory_type(const VkPhysicalDeviceMemoryProperties *mp,
                                           uint32_t valid_bits, bool allow_host_cached_fallback);
uint64_t kido_vk_zc_host_ptr_eff_align(uint64_t base_align, uint64_t host_ptr_align);
bool kido_vk_zc_linux_udmabuf_thp_bug_active(const char *extra_allow_env, char *release_out,
                                             size_t release_cap, const char **mode_out);
int kido_vk_zc_create_guard_memfd(const char *name, uint64_t size);
int kido_vk_zc_dmabuf_sync(int fd, uint64_t flags);
uint64_t kido_vk_zc_probe_buf_extra_pad(VkDevice device, uint64_t host_page_size,
                                        bool has_dmabuf_ext, bool has_host_ptr_ext,
                                        VkBufferUsageFlags buf_usage);
bool kido_vk_zc_alloc_udmabuf(const kido_vk_zc_ctx_t *zc, uint64_t shm_offset, uint64_t buf_len,
                              uint64_t shm_len, VkBuffer *out_buf, VkDeviceMemory *out_mem,
                              VkDeviceAddress *out_va, int *out_dmabuf_fd,
                              uint64_t *out_need_shm_len, uint64_t *io_buf_extra_pad,
                              bool *io_logged_fallback, VkMemoryPropertyFlags *out_mem_flags);
bool kido_vk_zc_alloc_host_ptr(const kido_vk_zc_ctx_t *zc, uint64_t shm_offset, uint64_t buf_len,
                               uint64_t shm_len, VkBuffer *out_buf, VkDeviceMemory *out_mem,
                               VkDeviceAddress *out_va, VkMemoryPropertyFlags *out_mem_flags);
fw_dma_coh_t kido_vk_zc_detect_fw_dma_coherent(const kido_vk_zc_fw_id_t *id);
bool kido_vk_zc_run_coherency_probe(VkDevice device, VkQueue queue, VkCommandBuffer cmd_buf,
                                    VkFence fence, VkBuffer buf, uint8_t *shm_base,
                                    uint64_t probe_bytes, bool insert_host_barriers,
                                    bool *out_coherent, bool *out_gpu_wedged);
#if defined(__aarch64__)
uint64_t kido_vk_zc_arm64_dcache_line_size(void);
void kido_vk_zc_arm64_flush_poc(const void *ptr, size_t len, bool invalidate);
#endif

#ifdef __cplusplus
}
#endif

#endif /* KIDO_VK_COMMON_ZEROCOPY_H */
