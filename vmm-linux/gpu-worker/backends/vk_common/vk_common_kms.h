/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Zero-libdrm Linux Atomic KMS direct scanout module for kido-vk-worker.
 * Negotiates shared DRM plane IN_FORMATS and Vulkan DRM format modifiers
 * (linear or compressed), exports/imports triple-buffered scanout images via
 * DMA-BUF into DRM framebuffers, and presents GPU frames using
 * DRM_IOCTL_MODE_ATOMIC with Vulkan SYNC_FD IN_FENCE_FD synchronization.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kmtl_core_kms.h"

#if defined(__linux__) && !defined(KIDO_VK_KMS_NO_VULKAN)
#include <vulkan/vulkan.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__linux__) && !defined(KIDO_VK_KMS_NO_VULKAN)

typedef struct {
  VkImage image;
  VkDeviceMemory memory;
  VkCommandBuffer cmd_buf;
  VkFence fence;
  VkSemaphore render_done_sem;
  VkImageLayout layout;
  bool fence_submitted;
  bool is_dumb_bo;
  bool released_to_external;
  int dmabuf_fd;
  uint32_t gem_handle;
  uint32_t fb_id;
  uint32_t stride;
  uint32_t offset;
  uint64_t modifier;
} kido_vk_kms_slot_t;

typedef struct {
  bool enabled;
  int drm_fd;
  char card_path[KIDO_KMS_CARD_MAX];
  char connector_name[KIDO_KMS_CONN_MAX];
  uint32_t width;
  uint32_t height;
  uint32_t refresh_hz;

  uint32_t conn_id;
  uint32_t crtc_id;
  uint32_t crtc_idx;
  uint32_t plane_id;
  uint32_t plane_type;
  uint32_t drm_format;
  uint64_t drm_modifier;
  kido_vk_kms_mod_choice_t mod_choice;
  uint32_t mode_blob_id;

  uint32_t prop_conn_crtc_id;
  uint32_t prop_crtc_active;
  uint32_t prop_crtc_mode_id;
  uint32_t prop_plane_fb_id;
  uint32_t prop_plane_crtc_id;
  uint32_t prop_plane_src_x;
  uint32_t prop_plane_src_y;
  uint32_t prop_plane_src_w;
  uint32_t prop_plane_src_h;
  uint32_t prop_plane_crtc_x;
  uint32_t prop_plane_crtc_y;
  uint32_t prop_plane_crtc_w;
  uint32_t prop_plane_crtc_h;
  uint32_t prop_plane_in_fence_fd;
  bool has_in_fence_prop;
  bool has_drm_mod;
  bool has_sync_fd;
  bool modeset_done;
  bool device_lost;

  VkPhysicalDevice phys_dev;
  VkDevice device;
  VkQueue queue;
  uint32_t queue_family;
  VkCommandPool cmd_pool;
  PFN_vkGetMemoryFdKHR pfn_get_mem_fd;
  PFN_vkGetMemoryFdPropertiesKHR pfn_get_mem_fd_props;
  PFN_vkGetSemaphoreFdKHR pfn_get_sem_fd;
  PFN_vkGetImageDrmFormatModifierPropertiesEXT pfn_get_img_drm_mod_props;

  bool linear_blit_dst;
  VkImage mid_image;
  VkDeviceMemory mid_memory;
  VkImageLayout mid_layout;
  VkImage srgb_mid_image;
  VkDeviceMemory srgb_mid_memory;
  VkImageLayout srgb_mid_layout;
  VkPhysicalDeviceMemoryProperties mem_props;

  kido_vk_kms_slot_t slots[KIDO_KMS_SLOTS];
  kido_vk_kms_ring_t ring;
  kido_vk_kms_slot_refs_t slot_refs;

  uint64_t present_count;
  uint64_t exact_copy_count;
  uint64_t nearest_blit_count;
  uint64_t linear_blit_count;
  uint64_t flip_errors;
  uint64_t present_ns_total;
  uint64_t present_ns_max;
  uint64_t first_flip_ns;
  uint64_t last_flip_ns;
  uint64_t win_start_ns;
  uint64_t win_flips;
  uint64_t win_lat_ns[256];
  uint32_t win_lat_count;
} kido_vk_kms_t;

size_t kido_vk_kms_query_vk_modifiers(VkPhysicalDevice phys_dev,
                                      bool has_drm_mod,
                                      bool can_export,
                                      kido_vk_kms_vk_mod_t *out_mods,
                                      size_t max_mods);

bool kido_vk_kms_get_plane_modifiers(int drm_fd,
                                     uint32_t plane_id,
                                     uint32_t fourcc,
                                     uint64_t *out_mods,
                                     size_t max_mods,
                                     size_t *out_count);

bool kido_vk_kms_init(kido_vk_kms_t *kms,
                      const char *spec,
                      VkPhysicalDevice phys_dev,
                      VkDevice device,
                      VkQueue queue,
                      uint32_t queue_family,
                      VkCommandPool cmd_pool,
                      const VkPhysicalDeviceMemoryProperties *mem_props,
                      bool has_drm_mod,
                      bool has_sync_fd,
                      PFN_vkGetMemoryFdKHR pfn_get_mem_fd,
                      PFN_vkGetMemoryFdPropertiesKHR pfn_get_mem_fd_props,
                      PFN_vkGetSemaphoreFdKHR pfn_get_sem_fd);

void kido_vk_kms_set_release_cb(kido_vk_kms_t *kms,
                                kido_vk_kms_release_cb release_cb,
                                void *release_ctx);

bool kido_vk_kms_present(kido_vk_kms_t *kms,
                         VkImage src_image,
                         VkFormat src_format,
                         uint32_t src_w,
                         uint32_t src_h,
                         VkImageLayout *io_src_layout,
                         void *src_backing,
                         bool use_sync2,
                         PFN_vkCmdPipelineBarrier2 pfn_barrier2,
                         uint64_t timeout_ns);

void kido_vk_kms_poll_events(kido_vk_kms_t *kms);

void kido_vk_kms_drain(kido_vk_kms_t *kms, uint64_t timeout_ns);

void kido_vk_kms_destroy(kido_vk_kms_t *kms);

#endif /* __linux__ && !KIDO_VK_KMS_NO_VULKAN */

#ifdef __cplusplus
}
#endif
