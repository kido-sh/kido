/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE
#include "vk_common_kms_internal.h"

typedef int kido_vk_kms_scan_tu_nonempty_t;

#if defined(__linux__) && !defined(KIDO_VK_KMS_NO_VULKAN)

static void kms_drain_events_nonblock(kido_vk_kms_t *kms) {
  if (!kms || kms->drm_fd < 0) return;
  uint8_t ev_buf[1024];
  for (;;) {
    struct pollfd pfd = {.fd = kms->drm_fd, .events = POLLIN, .revents = 0};
    if (poll(&pfd, 1, 0) <= 0 || !(pfd.revents & POLLIN)) break;
    ssize_t n = read(kms->drm_fd, ev_buf, sizeof(ev_buf));
    if (n <= 0) break;
    size_t off = 0u;
    while (off + sizeof(struct drm_event) <= (size_t)n) {
      struct drm_event hdr;
      memcpy(&hdr, ev_buf + off, sizeof(hdr));
      if (hdr.length < sizeof(hdr) || off + hdr.length > (size_t)n) break;
      if (hdr.type == DRM_EVENT_FLIP_COMPLETE && hdr.length >= sizeof(struct drm_event_vblank)) {
        struct drm_event_vblank vb;
        memcpy(&vb, ev_buf + off, sizeof(vb));
        uint32_t slot = (uint32_t)vb.user_data;
        if (kido_vk_kms_ring_complete_flip(&kms->ring, slot)) {
          uint64_t now = kms_monotonic_ns();
          if (kms->first_flip_ns == 0ULL) kms->first_flip_ns = now;
          kms->last_flip_ns = now;
        }
      }
      off += hdr.length;
    }
  }
}

static void kms_wait_pending_flip(kido_vk_kms_t *kms, int timeout_ms) {
  if (!kms || kms->drm_fd < 0 || !kms->ring.has_pending) return;
  kms_drain_events_nonblock(kms);
  if (!kms->ring.has_pending) return;
  uint64_t deadline = kms_monotonic_ns() + (uint64_t)timeout_ms * 1000000ULL;
  while (kms->ring.has_pending) {
    uint64_t now = kms_monotonic_ns();
    if (now >= deadline) break;
    int rem_ms = (int)((deadline - now + 999999ULL) / 1000000ULL);
    if (rem_ms < 1) rem_ms = 1;
    struct pollfd pfd = {.fd = kms->drm_fd, .events = POLLIN, .revents = 0};
    int pr = poll(&pfd, 1, rem_ms);
    if (pr > 0) {
      kms_drain_events_nonblock(kms);
    } else if (pr == 0) {
      break;
    } else if (errno != EINTR) {
      break;
    }
  }
}

void kido_vk_kms_set_release_cb(kido_vk_kms_t *kms,
                                kido_vk_kms_release_cb release_cb,
                                void *release_ctx) {
  if (!kms) return;
  kido_vk_kms_slot_refs_init(&kms->slot_refs, release_cb, release_ctx);
}

static void kms_reap_completed_fences(kido_vk_kms_t *kms) {
  if (!kms || !kms->device) return;
  for (uint32_t i = 0u; i < KIDO_KMS_SLOTS; i++) {
    kido_vk_kms_slot_t *s = &kms->slots[i];
    if (s->fence_submitted) {
      if (s->fence == VK_NULL_HANDLE) {
        s->fence_submitted = false;
        kido_vk_kms_slot_refs_release(&kms->slot_refs, i);
      } else {
        VkResult fst = vkGetFenceStatus(kms->device, s->fence);
        if (fst == VK_SUCCESS) {
          s->fence_submitted = false;
          kido_vk_kms_slot_refs_release(&kms->slot_refs, i);
        } else if (fst == VK_ERROR_DEVICE_LOST) {
          kms->device_lost = true;
        }
      }
    } else if (kms->slot_refs.slot_backing[i] != NULL) {
      kido_vk_kms_slot_refs_release(&kms->slot_refs, i);
    }
  }
}

void kido_vk_kms_poll_events(kido_vk_kms_t *kms) {
  if (!kms || !kms->enabled) return;
  kms_drain_events_nonblock(kms);
  kms_reap_completed_fences(kms);
}

void kido_vk_kms_drain(kido_vk_kms_t *kms, uint64_t timeout_ns) {
  if (!kms || !kms->device) return;
  for (uint32_t i = 0u; i < KIDO_KMS_SLOTS; i++) {
    kido_vk_kms_slot_t *s = &kms->slots[i];
    if (s->fence_submitted && s->fence != VK_NULL_HANDLE) {
      VkResult wr = vkWaitForFences(kms->device, 1u, &s->fence, VK_TRUE, timeout_ns);
      if (wr == VK_SUCCESS) {
        s->fence_submitted = false;
        kido_vk_kms_slot_refs_release(&kms->slot_refs, i);
      } else if (wr == VK_ERROR_DEVICE_LOST || wr == VK_TIMEOUT) {
        kms->device_lost = true;
      }
    } else if (!s->fence_submitted) {
      kido_vk_kms_slot_refs_release(&kms->slot_refs, i);
    }
  }
}

static void kms_cmd_barrier(VkCommandBuffer cb,
                            VkImage img,
                            VkImageLayout old_l,
                            VkImageLayout new_l,
                            uint32_t src_qf,
                            uint32_t dst_qf,
                            VkPipelineStageFlags2 src_stage,
                            VkAccessFlags2 src_acc,
                            VkPipelineStageFlags2 dst_stage,
                            VkAccessFlags2 dst_acc,
                            bool use_sync2,
                            PFN_vkCmdPipelineBarrier2 pfn_barrier2) {
  if (use_sync2 && pfn_barrier2) {
    VkImageMemoryBarrier2 imb = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER_2,
        .srcStageMask = src_stage,
        .srcAccessMask = src_acc,
        .dstStageMask = dst_stage,
        .dstAccessMask = dst_acc,
        .oldLayout = old_l,
        .newLayout = new_l,
        .srcQueueFamilyIndex = src_qf,
        .dstQueueFamilyIndex = dst_qf,
        .image = img,
        .subresourceRange = {
            .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
            .baseMipLevel = 0u,
            .levelCount = 1u,
            .baseArrayLayer = 0u,
            .layerCount = 1u,
        },
    };
    VkDependencyInfo dep = {
        .sType = VK_STRUCTURE_TYPE_DEPENDENCY_INFO,
        .imageMemoryBarrierCount = 1u,
        .pImageMemoryBarriers = &imb,
    };
    pfn_barrier2(cb, &dep);
  } else {
    VkImageMemoryBarrier imb = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,
        .srcAccessMask = VK_ACCESS_MEMORY_WRITE_BIT,
        .dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT | VK_ACCESS_TRANSFER_WRITE_BIT,
        .oldLayout = old_l,
        .newLayout = new_l,
        .srcQueueFamilyIndex = src_qf,
        .dstQueueFamilyIndex = dst_qf,
        .image = img,
        .subresourceRange = {
            .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
            .baseMipLevel = 0u,
            .levelCount = 1u,
            .baseArrayLayer = 0u,
            .layerCount = 1u,
        },
    };
    vkCmdPipelineBarrier(cb,
                         VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                         VK_PIPELINE_STAGE_TRANSFER_BIT | VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT,
                         0u, 0u, NULL, 0u, NULL, 1u, &imb);
  }
}

static bool kms_atomic_commit(kido_vk_kms_t *kms,
                              uint32_t slot_idx,
                              uint32_t fb_id,
                              int in_fence_fd,
                              bool do_modeset) {
  uint32_t objs[3];
  uint32_t count_props[3];
  uint32_t props[16];
  uint64_t values[16];
  uint32_t n_objs = 0u;
  uint32_t n_props = 0u;

  if (do_modeset) {
    objs[n_objs] = kms->conn_id;
    count_props[n_objs++] = 1u;
    props[n_props] = kms->prop_conn_crtc_id;
    values[n_props++] = (uint64_t)kms->crtc_id;

    objs[n_objs] = kms->crtc_id;
    count_props[n_objs++] = 2u;
    props[n_props] = kms->prop_crtc_active;
    values[n_props++] = 1ULL;
    props[n_props] = kms->prop_crtc_mode_id;
    values[n_props++] = (uint64_t)kms->mode_blob_id;

    objs[n_objs] = kms->plane_id;
    uint32_t plane_start = n_props;
    props[n_props] = kms->prop_plane_fb_id;     values[n_props++] = (uint64_t)fb_id;
    props[n_props] = kms->prop_plane_crtc_id;   values[n_props++] = (uint64_t)kms->crtc_id;
    props[n_props] = kms->prop_plane_src_x;     values[n_props++] = 0ULL;
    props[n_props] = kms->prop_plane_src_y;     values[n_props++] = 0ULL;
    props[n_props] = kms->prop_plane_src_w;     values[n_props++] = ((uint64_t)kms->width) << 16;
    props[n_props] = kms->prop_plane_src_h;     values[n_props++] = ((uint64_t)kms->height) << 16;
    props[n_props] = kms->prop_plane_crtc_x;    values[n_props++] = 0ULL;
    props[n_props] = kms->prop_plane_crtc_y;    values[n_props++] = 0ULL;
    props[n_props] = kms->prop_plane_crtc_w;    values[n_props++] = (uint64_t)kms->width;
    props[n_props] = kms->prop_plane_crtc_h;    values[n_props++] = (uint64_t)kms->height;
    if (in_fence_fd >= 0 && kms->has_in_fence_prop) {
      props[n_props] = kms->prop_plane_in_fence_fd;
      values[n_props++] = (uint64_t)(int64_t)in_fence_fd;
    }
    count_props[n_objs++] = n_props - plane_start;
  } else {
    objs[n_objs] = kms->plane_id;
    uint32_t plane_start = n_props;
    props[n_props] = kms->prop_plane_fb_id;
    values[n_props++] = (uint64_t)fb_id;
    if (in_fence_fd >= 0 && kms->has_in_fence_prop) {
      props[n_props] = kms->prop_plane_in_fence_fd;
      values[n_props++] = (uint64_t)(int64_t)in_fence_fd;
    }
    count_props[n_objs++] = n_props - plane_start;
  }

  struct drm_mode_atomic atomic;
  memset(&atomic, 0, sizeof(atomic));
  atomic.flags = do_modeset
                     ? DRM_MODE_ATOMIC_ALLOW_MODESET
                     : (DRM_MODE_ATOMIC_NONBLOCK | DRM_MODE_PAGE_FLIP_EVENT);
  atomic.count_objs = n_objs;
  atomic.objs_ptr = (uint64_t)(uintptr_t)objs;
  atomic.count_props_ptr = (uint64_t)(uintptr_t)count_props;
  atomic.props_ptr = (uint64_t)(uintptr_t)props;
  atomic.prop_values_ptr = (uint64_t)(uintptr_t)values;
  atomic.user_data = (uint64_t)slot_idx;

  int r = ioctl(kms->drm_fd, DRM_IOCTL_MODE_ATOMIC, &atomic);
  if (r != 0 && errno == EINTR) {
    r = ioctl(kms->drm_fd, DRM_IOCTL_MODE_ATOMIC, &atomic);
  }
  for (int attempt = 0; r != 0 && !do_modeset && errno == EBUSY && attempt < 4; attempt++) {
    kms_drain_events_nonblock(kms);
    struct pollfd pfd = {.fd = kms->drm_fd, .events = POLLIN, .revents = 0};
    (void)poll(&pfd, 1, 2);
    kms_drain_events_nonblock(kms);
    r = ioctl(kms->drm_fd, DRM_IOCTL_MODE_ATOMIC, &atomic);
    if (r != 0 && errno == EINTR) {
      r = ioctl(kms->drm_fd, DRM_IOCTL_MODE_ATOMIC, &atomic);
    }
  }
  if (r != 0) {
    kms->flip_errors++;
    if (kms->flip_errors <= 8u) {
      fprintf(stderr, "kido-vk-worker: kms atomic commit (modeset=%u slot=%u fb=%u fence=%d) failed: %s\n",
              do_modeset ? 1u : 0u, slot_idx, fb_id, in_fence_fd, strerror(errno));
    }
    return false;
  }
  return true;
}

static bool kms_ensure_srgb_mid_image(kido_vk_kms_t *kms) {
  if (kms->srgb_mid_image != VK_NULL_HANDLE) return true;
  VkImageCreateInfo mici = {
      .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
      .imageType = VK_IMAGE_TYPE_2D,
      .format = VK_FORMAT_B8G8R8A8_SRGB,
      .extent = {kms->width, kms->height, 1u},
      .mipLevels = 1u,
      .arrayLayers = 1u,
      .samples = VK_SAMPLE_COUNT_1_BIT,
      .tiling = VK_IMAGE_TILING_OPTIMAL,
      .usage = VK_IMAGE_USAGE_TRANSFER_SRC_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT,
      .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
      .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED,
  };
  if (vkCreateImage(kms->device, &mici, NULL, &kms->srgb_mid_image) != VK_SUCCESS) {
    kms->srgb_mid_image = VK_NULL_HANDLE;
    return false;
  }
  VkMemoryRequirements mmr;
  vkGetImageMemoryRequirements(kms->device, kms->srgb_mid_image, &mmr);
  int mtype = kms_find_mem_type(&kms->mem_props, mmr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
  if (mtype < 0) mtype = kms_find_mem_type(&kms->mem_props, mmr.memoryTypeBits, 0u);
  if (mtype < 0) {
    vkDestroyImage(kms->device, kms->srgb_mid_image, NULL);
    kms->srgb_mid_image = VK_NULL_HANDLE;
    return false;
  }
  VkMemoryAllocateInfo mmai = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
      .allocationSize = mmr.size,
      .memoryTypeIndex = (uint32_t)mtype,
  };
  if (vkAllocateMemory(kms->device, &mmai, NULL, &kms->srgb_mid_memory) != VK_SUCCESS ||
      vkBindImageMemory(kms->device, kms->srgb_mid_image, kms->srgb_mid_memory, 0ULL) != VK_SUCCESS) {
    if (kms->srgb_mid_memory) {
      vkFreeMemory(kms->device, kms->srgb_mid_memory, NULL);
      kms->srgb_mid_memory = VK_NULL_HANDLE;
    }
    vkDestroyImage(kms->device, kms->srgb_mid_image, NULL);
    kms->srgb_mid_image = VK_NULL_HANDLE;
    return false;
  }
  kms->srgb_mid_layout = VK_IMAGE_LAYOUT_UNDEFINED;
  return true;
}

bool kido_vk_kms_present(kido_vk_kms_t *kms,
                         VkImage src_image,
                         VkFormat src_format,
                         uint32_t src_w,
                         uint32_t src_h,
                         VkImageLayout *io_src_layout,
                         void *src_backing,
                         bool use_sync2,
                         PFN_vkCmdPipelineBarrier2 pfn_barrier2,
                         uint64_t timeout_ns) {
  if (!kms || !kms->enabled || kms->device_lost || src_image == VK_NULL_HANDLE || src_w == 0u ||
      src_h == 0u) {
    if (kms && src_backing && kms->slot_refs.release_cb) {
      kms->slot_refs.release_cb(src_backing, kms->slot_refs.release_ctx);
    }
    return false;
  }

  uint64_t t_start = kms_monotonic_ns();
  kms_drain_events_nonblock(kms);
  kms_reap_completed_fences(kms);
  if (kms->device_lost) goto fail_release;
  if (kms->ring.has_pending) {
    kms_wait_pending_flip(kms, 50);
    kms_reap_completed_fences(kms);
    if (kms->device_lost) goto fail_release;
  }
  if (kms->ring.has_pending) {
    /* Previous flip still pending past timeout; drop this frame without stalling VM. */
    goto fail_release;
  }

  int sidx = kido_vk_kms_ring_acquire(&kms->ring);
  if (sidx < 0) goto fail_release;
  kido_vk_kms_slot_t *slot = &kms->slots[sidx];

  /* Ensure prior GPU blit into this free ring slot has completed before reusing cmd/image. */
  if (slot->fence_submitted) {
    VkResult wr = vkWaitForFences(kms->device, 1u, &slot->fence, VK_TRUE, timeout_ns);
    if (wr != VK_SUCCESS) {
      if (wr == VK_ERROR_DEVICE_LOST || wr == VK_TIMEOUT) kms->device_lost = true;
      goto fail_release;
    }
    slot->fence_submitted = false;
    kido_vk_kms_slot_refs_release(&kms->slot_refs, (uint32_t)sidx);
  }
  VkResult rf = vkResetFences(kms->device, 1u, &slot->fence);
  VkResult rc = (rf == VK_SUCCESS) ? vkResetCommandBuffer(slot->cmd_buf, 0u) : rf;
  if (rc != VK_SUCCESS) {
    if (rc == VK_ERROR_DEVICE_LOST) kms->device_lost = true;
    goto fail_release;
  }

  VkCommandBuffer cb = slot->cmd_buf;
  VkCommandBufferBeginInfo cbbi = {
      .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
      .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
  };
  VkResult brc = vkBeginCommandBuffer(cb, &cbbi);
  if (brc != VK_SUCCESS) {
    if (brc == VK_ERROR_DEVICE_LOST) kms->device_lost = true;
    goto fail_release;
  }

  VkImageLayout src_cur = io_src_layout ? *io_src_layout : VK_IMAGE_LAYOUT_GENERAL;
  kms_cmd_barrier(cb, src_image, src_cur, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                  VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED,
                  VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT, VK_ACCESS_2_MEMORY_WRITE_BIT,
                  VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_READ_BIT,
                  use_sync2, pfn_barrier2);

  bool src_is_bgra8 =
      (src_format == VK_FORMAT_B8G8R8A8_UNORM || src_format == VK_FORMAT_B8G8R8A8_SRGB);
  bool exact_copy =
      kido_vk_kms_can_exact_copy(src_w, src_h, kms->width, kms->height, src_is_bgra8);
  bool scaled_srgb = (!exact_copy && src_format == VK_FORMAT_B8G8R8A8_SRGB &&
                      kms_ensure_srgb_mid_image(kms));
  VkFilter blit_filter =
      (src_w == kms->width && src_h == kms->height) ? VK_FILTER_NEAREST : VK_FILTER_LINEAR;
  uint32_t acq_src_qf = slot->released_to_external ? VK_QUEUE_FAMILY_EXTERNAL : VK_QUEUE_FAMILY_IGNORED;
  uint32_t acq_dst_qf = slot->released_to_external ? kms->queue_family : VK_QUEUE_FAMILY_IGNORED;

  if (scaled_srgb) {
    /* Blit sRGB -> sRGB intermediate to preserve gamma encoding, then raw-copy bytes to UNORM scanout. */
    kms_cmd_barrier(cb, kms->srgb_mid_image, kms->srgb_mid_layout, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                    VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED,
                    VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_READ_BIT,
                    VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT,
                    use_sync2, pfn_barrier2);
    VkImageBlit blit = {
        .srcSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
        .srcOffsets = {{0, 0, 0}, {(int32_t)src_w, (int32_t)src_h, 1}},
        .dstSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
        .dstOffsets = {{0, 0, 0}, {(int32_t)kms->width, (int32_t)kms->height, 1}},
    };
    vkCmdBlitImage(cb, src_image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                   kms->srgb_mid_image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                   1u, &blit, blit_filter);
    kms_cmd_barrier(cb, kms->srgb_mid_image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                    VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                    VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED,
                    VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT,
                    VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_READ_BIT,
                    use_sync2, pfn_barrier2);
    kms->srgb_mid_layout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;

    kms_cmd_barrier(cb, slot->image, slot->layout, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                    acq_src_qf, acq_dst_qf,
                    VK_PIPELINE_STAGE_2_TOP_OF_PIPE_BIT, 0ULL,
                    VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT,
                    use_sync2, pfn_barrier2);
    VkImageCopy reg = {
        .srcSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
        .dstSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
        .extent = {kms->width, kms->height, 1u},
    };
    vkCmdCopyImage(cb, kms->srgb_mid_image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                   slot->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &reg);
  } else if (exact_copy || kms->linear_blit_dst) {
    kms_cmd_barrier(cb, slot->image, slot->layout, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                    acq_src_qf, acq_dst_qf,
                    VK_PIPELINE_STAGE_2_TOP_OF_PIPE_BIT, 0ULL,
                    VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT,
                    use_sync2, pfn_barrier2);
    if (exact_copy) {
      VkImageCopy reg = {
          .srcSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
          .dstSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
          .extent = {kms->width, kms->height, 1u},
      };
      vkCmdCopyImage(cb, src_image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                     slot->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &reg);
    } else {
      VkImageBlit blit = {
          .srcSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
          .srcOffsets = {{0, 0, 0}, {(int32_t)src_w, (int32_t)src_h, 1}},
          .dstSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
          .dstOffsets = {{0, 0, 0}, {(int32_t)kms->width, (int32_t)kms->height, 1}},
      };
      vkCmdBlitImage(cb, src_image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                     slot->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                     1u, &blit, blit_filter);
    }
  } else {
    /* Blit into optimal intermediate image, then copy into scanout image. */
    kms_cmd_barrier(cb, kms->mid_image, kms->mid_layout, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                    VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED,
                    VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_READ_BIT,
                    VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT,
                    use_sync2, pfn_barrier2);
    VkImageBlit blit = {
        .srcSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
        .srcOffsets = {{0, 0, 0}, {(int32_t)src_w, (int32_t)src_h, 1}},
        .dstSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
        .dstOffsets = {{0, 0, 0}, {(int32_t)kms->width, (int32_t)kms->height, 1}},
    };
    vkCmdBlitImage(cb, src_image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                   kms->mid_image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                   1u, &blit, blit_filter);
    kms_cmd_barrier(cb, kms->mid_image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                    VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                    VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED,
                    VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT,
                    VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_READ_BIT,
                    use_sync2, pfn_barrier2);
    kms->mid_layout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;

    kms_cmd_barrier(cb, slot->image, slot->layout, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                    acq_src_qf, acq_dst_qf,
                    VK_PIPELINE_STAGE_2_TOP_OF_PIPE_BIT, 0ULL,
                    VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT,
                    use_sync2, pfn_barrier2);
    VkImageCopy reg = {
        .srcSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
        .dstSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
        .extent = {kms->width, kms->height, 1u},
    };
    vkCmdCopyImage(cb, kms->mid_image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                   slot->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &reg);
  }

  kms_cmd_barrier(cb, slot->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, VK_IMAGE_LAYOUT_GENERAL,
                  kms->queue_family, VK_QUEUE_FAMILY_EXTERNAL,
                  VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT,
                  VK_PIPELINE_STAGE_2_BOTTOM_OF_PIPE_BIT, 0ULL,
                  use_sync2, pfn_barrier2);

  VkResult erc = vkEndCommandBuffer(cb);
  if (erc != VK_SUCCESS) {
    if (erc == VK_ERROR_DEVICE_LOST) kms->device_lost = true;
    goto fail_release;
  }

  bool want_sync_fd = (slot->render_done_sem != VK_NULL_HANDLE && kms->pfn_get_sem_fd != NULL);
  VkSubmitInfo si = {
      .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
      .commandBufferCount = 1u,
      .pCommandBuffers = &cb,
      .signalSemaphoreCount = want_sync_fd ? 1u : 0u,
      .pSignalSemaphores = want_sync_fd ? &slot->render_done_sem : NULL,
  };
  VkResult src = vkQueueSubmit(kms->queue, 1u, &si, slot->fence);
  if (src != VK_SUCCESS) {
    if (src == VK_ERROR_DEVICE_LOST) kms->device_lost = true;
    goto fail_release;
  }
  slot->layout = VK_IMAGE_LAYOUT_GENERAL;
  slot->released_to_external = true;
  if (io_src_layout) *io_src_layout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
  slot->fence_submitted = true;
  kido_vk_kms_slot_refs_bind(&kms->slot_refs, (uint32_t)sidx, src_backing);
  src_backing = NULL;

  int sync_fd = -1;
  if (want_sync_fd) {
    VkSemaphoreGetFdInfoKHR sfi = {
        .sType = VK_STRUCTURE_TYPE_SEMAPHORE_GET_FD_INFO_KHR,
        .semaphore = slot->render_done_sem,
        .handleType = VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_SYNC_FD_BIT,
    };
    if (kms->pfn_get_sem_fd(kms->device, &sfi, &sync_fd) != VK_SUCCESS) {
      sync_fd = -1;
    }
  }
  if (sync_fd < 0) {
    /* Fallback without SYNC_FD: wait for GPU blit completion before flipping DPU. */
    VkResult wr = vkWaitForFences(kms->device, 1u, &slot->fence, VK_TRUE, timeout_ns);
    if (wr != VK_SUCCESS) {
      if (wr == VK_ERROR_DEVICE_LOST || wr == VK_TIMEOUT) kms->device_lost = true;
      return false;
    }
    slot->fence_submitted = false;
    kido_vk_kms_slot_refs_release(&kms->slot_refs, (uint32_t)sidx);
  }

  bool do_modeset = !kms->modeset_done;
  bool ok = kms_atomic_commit(kms, (uint32_t)sidx, slot->fb_id, sync_fd, do_modeset);
  if (sync_fd >= 0) close(sync_fd);
  if (!ok) return false;

  (void)kido_vk_kms_ring_mark_pending(&kms->ring, (uint32_t)sidx, do_modeset);
  if (do_modeset) {
    kms->modeset_done = true;
    uint64_t now = kms_monotonic_ns();
    if (kms->first_flip_ns == 0ULL) kms->first_flip_ns = now;
    kms->last_flip_ns = now;
  }

  uint64_t elapsed = kms_monotonic_ns() - t_start;
  kms->present_count++;
  if (exact_copy) {
    kms->exact_copy_count++;
  } else if (blit_filter == VK_FILTER_NEAREST) {
    kms->nearest_blit_count++;
  } else {
    kms->linear_blit_count++;
  }
  kms->present_ns_total += elapsed;
  if (elapsed > kms->present_ns_max) kms->present_ns_max = elapsed;
  if (kms->win_start_ns == 0ULL) kms->win_start_ns = t_start;
  kms->win_flips++;
  if (kms->win_lat_count < 256u) {
    kms->win_lat_ns[kms->win_lat_count++] = elapsed;
  }
  uint64_t now_win = kms_monotonic_ns();
  if (now_win - kms->win_start_ns >= 2000000000ULL && kms->win_flips >= 2u) {
    /* Insertion sort small sample buffer for exact p50/p99 present latency. */
    for (uint32_t i = 1u; i < kms->win_lat_count; i++) {
      uint64_t v = kms->win_lat_ns[i];
      uint32_t j = i;
      while (j > 0u && kms->win_lat_ns[j - 1u] > v) {
        kms->win_lat_ns[j] = kms->win_lat_ns[j - 1u];
        j--;
      }
      kms->win_lat_ns[j] = v;
    }
    double wsec = (double)(now_win - kms->win_start_ns) / 1e9;
    double wfps = (double)kms->win_flips / wsec;
    double p50 = kms->win_lat_count ? (double)kms->win_lat_ns[kms->win_lat_count / 2u] / 1e6 : 0.0;
    double p99 = kms->win_lat_count
                     ? (double)kms->win_lat_ns[(kms->win_lat_count * 99u) / 100u] / 1e6
                     : 0.0;
    fprintf(stderr,
            "kido-vk-worker: kms window (%ux%u@%uHz): flips=%llu/%.2fs (%.2f FPS) "
            "present p50=%.2fms p99=%.2fms errors=%llu\n",
            kms->width, kms->height, kms->refresh_hz,
            (unsigned long long)kms->win_flips, wsec, wfps, p50, p99,
            (unsigned long long)kms->flip_errors);
    kms->win_start_ns = now_win;
    kms->win_flips = 0u;
    kms->win_lat_count = 0u;
  }
  return true;

fail_release:
  if (src_backing && kms->slot_refs.release_cb) {
    kms->slot_refs.release_cb(src_backing, kms->slot_refs.release_ctx);
  }
  return false;
}

void kido_vk_kms_destroy(kido_vk_kms_t *kms) {
  if (!kms) return;
  if (kms->enabled && kms->present_count > 0u) {
    double elapsed_s = (kms->last_flip_ns > kms->first_flip_ns)
                           ? (double)(kms->last_flip_ns - kms->first_flip_ns) / 1e9
                           : 0.0;
    double fps = (elapsed_s > 0.05 && kms->ring.flips_completed > 1u)
                     ? (double)(kms->ring.flips_completed - 1u) / elapsed_s
                     : 0.0;
    double avg_ms = (double)kms->present_ns_total / ((double)kms->present_count * 1e6);
    double max_ms = (double)kms->present_ns_max / 1e6;
    fprintf(stderr,
            "kido-vk-worker: kms summary (%s:%s %ux%u@%uHz): presents=%llu flips=%llu errors=%llu "
            "exact_copy=%llu nearest_blit=%llu linear_blit=%llu avg_present=%.2fms max_present=%.2fms elapsed=%.2fs fps=%.2f\n",
            kms->card_path, kms->connector_name, kms->width, kms->height, kms->refresh_hz,
            (unsigned long long)kms->present_count, (unsigned long long)kms->ring.flips_completed,
            (unsigned long long)kms->flip_errors,
            (unsigned long long)kms->exact_copy_count, (unsigned long long)kms->nearest_blit_count,
            (unsigned long long)kms->linear_blit_count, avg_ms, max_ms, elapsed_s, fps);
  }
  if (kms->drm_fd >= 0 && kms->ring.has_pending) {
    kms_wait_pending_flip(kms, 50);
  }
  if (kms->device) {
    VkResult idle_res = kms->device_lost ? VK_ERROR_DEVICE_LOST : vkDeviceWaitIdle(kms->device);
    if (idle_res != VK_SUCCESS) {
      /*
       * Device wait failed (e.g. VK_ERROR_DEVICE_LOST): hardware scanout or
       * copy DMA may still reference slot backings and DRM framebuffers.
       * Quarantine them until process teardown instead of freeing live DMA refs.
       */
      fprintf(stderr,
              "kido-vk-worker: kms destroy vkDeviceWaitIdle failed (%d); "
              "quarantining scanout resources\n",
              (int)idle_res);
    } else {
      kido_vk_kms_slot_refs_release_all(&kms->slot_refs);
      for (uint32_t i = 0u; i < KIDO_KMS_SLOTS; i++) {
        kido_vk_kms_slot_t *s = &kms->slots[i];
        if (s->fb_id != 0u && kms->drm_fd >= 0) {
          uint32_t fbid = s->fb_id;
          (void)drm_ioctl_retry(kms->drm_fd, DRM_IOCTL_MODE_RMFB, &fbid);
        }
        if (s->gem_handle != 0u && kms->drm_fd >= 0) {
          if (s->is_dumb_bo) {
            struct drm_mode_destroy_dumb dd = {.handle = s->gem_handle};
            (void)drm_ioctl_retry(kms->drm_fd, DRM_IOCTL_MODE_DESTROY_DUMB, &dd);
          } else {
            struct drm_gem_close gc = {.handle = s->gem_handle, .pad = 0u};
            (void)drm_ioctl_retry(kms->drm_fd, DRM_IOCTL_GEM_CLOSE, &gc);
          }
        }
        if (s->dmabuf_fd >= 0) close(s->dmabuf_fd);
        if (s->render_done_sem) vkDestroySemaphore(kms->device, s->render_done_sem, NULL);
        if (s->fence) vkDestroyFence(kms->device, s->fence, NULL);
        if (s->cmd_buf && kms->cmd_pool) vkFreeCommandBuffers(kms->device, kms->cmd_pool, 1u, &s->cmd_buf);
        if (s->image) vkDestroyImage(kms->device, s->image, NULL);
        if (s->memory) vkFreeMemory(kms->device, s->memory, NULL);
      }
      if (kms->mid_image) vkDestroyImage(kms->device, kms->mid_image, NULL);
      if (kms->mid_memory) vkFreeMemory(kms->device, kms->mid_memory, NULL);
      if (kms->srgb_mid_image) vkDestroyImage(kms->device, kms->srgb_mid_image, NULL);
      if (kms->srgb_mid_memory) vkFreeMemory(kms->device, kms->srgb_mid_memory, NULL);
    }
  }
  if (kms->drm_fd >= 0) {
    if (kms->mode_blob_id != 0u) {
      struct drm_mode_destroy_blob db = {.blob_id = kms->mode_blob_id};
      (void)drm_ioctl_retry(kms->drm_fd, DRM_IOCTL_MODE_DESTROYPROPBLOB, &db);
    }
    (void)drm_ioctl_retry(kms->drm_fd, DRM_IOCTL_DROP_MASTER, NULL);
    close(kms->drm_fd);
  }
  memset(kms, 0, sizeof(*kms));
  kms->drm_fd = -1;
}

#endif /* __linux__ && !KIDO_VK_KMS_NO_VULKAN */
