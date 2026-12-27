/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Zero-libdrm Linux Atomic KMS direct scanout module for kido-vk-worker.
 * Exports triple-buffered linear Vulkan scanout images via DMA-BUF into DRM
 * framebuffers (XR24) and presents GPU frames using DRM_IOCTL_MODE_ATOMIC with
 * Vulkan SYNC_FD IN_FENCE_FD synchronization.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if defined(__linux__) && !defined(KIDO_VK_KMS_NO_VULKAN)
#include <vulkan/vulkan.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define KIDO_KMS_SLOTS 3u
#define KIDO_KMS_CARD_MAX 64u
#define KIDO_KMS_CONN_MAX 32u

typedef struct {
  bool auto_card;
  char card_path[KIDO_KMS_CARD_MAX];
  char connector[KIDO_KMS_CONN_MAX];
  uint32_t width;
  uint32_t height;
  uint32_t refresh_hz;
} kido_vk_kms_spec_t;

#define KIDO_KMS_MODE_TYPE_PREFERRED (1u << 3)

typedef struct {
  uint32_t width;
  uint32_t height;
  uint32_t refresh_hz;
  uint32_t type;
} kido_vk_kms_mode_t;

typedef enum {
  KIDO_KMS_SLOT_FREE = 0,
  KIDO_KMS_SLOT_PENDING = 1,
  KIDO_KMS_SLOT_ON_SCREEN = 2,
} kido_vk_kms_slot_state_t;

typedef struct {
  kido_vk_kms_slot_state_t state[KIDO_KMS_SLOTS];
  bool has_pending;
  uint32_t pending_slot;
  bool has_on_screen;
  uint32_t on_screen_slot;
  uint32_t next_cursor;
  uint64_t flips_submitted;
  uint64_t flips_completed;
} kido_vk_kms_ring_t;

/* Pure portable spec parsing, mode selection, and 3-slot ring state machine. */
bool kido_vk_kms_parse_spec(const char *raw, kido_vk_kms_spec_t *out);
int kido_vk_kms_select_mode(const kido_vk_kms_mode_t *modes,
                            size_t count,
                            const kido_vk_kms_spec_t *spec);

void kido_vk_kms_ring_init(kido_vk_kms_ring_t *r);
int kido_vk_kms_ring_acquire(kido_vk_kms_ring_t *r);
bool kido_vk_kms_ring_mark_pending(kido_vk_kms_ring_t *r, uint32_t slot, bool sync_modeset);
bool kido_vk_kms_ring_complete_flip(kido_vk_kms_ring_t *r, uint32_t slot);
void kido_vk_kms_ring_abort_pending(kido_vk_kms_ring_t *r, uint32_t slot);

/* Explicit ARM64 data cache clean to PoC for CPU-written scanout buffers on non-coherent DPUs. */
void kido_vk_kms_clean_cpu_scanout(const void *ptr, size_t len);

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
  int dmabuf_fd;
  uint32_t gem_handle;
  uint32_t fb_id;
  uint32_t stride;
  uint32_t offset;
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

  VkPhysicalDevice phys_dev;
  VkDevice device;
  VkQueue queue;
  uint32_t queue_family;
  VkCommandPool cmd_pool;
  PFN_vkGetMemoryFdKHR pfn_get_mem_fd;
  PFN_vkGetMemoryFdPropertiesKHR pfn_get_mem_fd_props;
  PFN_vkGetSemaphoreFdKHR pfn_get_sem_fd;

  bool linear_blit_dst;
  VkImage mid_image;
  VkDeviceMemory mid_memory;
  VkImageLayout mid_layout;

  kido_vk_kms_slot_t slots[KIDO_KMS_SLOTS];
  kido_vk_kms_ring_t ring;

  uint64_t present_count;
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

bool kido_vk_kms_present(kido_vk_kms_t *kms,
                         VkImage src_image,
                         VkFormat src_format,
                         uint32_t src_w,
                         uint32_t src_h,
                         VkImageLayout *io_src_layout,
                         bool use_sync2,
                         PFN_vkCmdPipelineBarrier2 pfn_barrier2,
                         uint64_t timeout_ns);

void kido_vk_kms_poll_events(kido_vk_kms_t *kms);

void kido_vk_kms_destroy(kido_vk_kms_t *kms);

#endif /* __linux__ && !KIDO_VK_KMS_NO_VULKAN */

#ifdef __cplusplus
}
#endif
