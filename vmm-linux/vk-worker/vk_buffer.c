/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "vk_worker_internal.h"
#include "kmtl_chunk_hash.h"
#include "vk_common_zerocopy.h"

static VkBufferUsageFlags vk_worker_zc_buf_usage(const worker_t *w) {
  VkBufferUsageFlags usage =
      VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
      VK_BUFFER_USAGE_TRANSFER_DST_BIT | VK_BUFFER_USAGE_INDIRECT_BUFFER_BIT |
      VK_BUFFER_USAGE_VERTEX_BUFFER_BIT | VK_BUFFER_USAGE_INDEX_BUFFER_BIT |
      VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT;
  if (w->has_raytracing) {
    usage |= VK_BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT |
             VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_BUILD_INPUT_READ_ONLY_BIT_KHR;
  }
  return usage;
}

static void vk_worker_fill_zc_ctx(const worker_t *w, kido_vk_zc_ctx_t *out) {
  memset(out, 0, sizeof(*out));
  out->device = w->device;
  out->mem_props = &w->mem_props;
  out->pfn_get_mem_fd_props = w->pfn_get_mem_fd_props;
  out->pfn_get_mem_host_ptr_props = w->pfn_get_mem_host_ptr_props;
  out->shm_base = w->shm_base;
  out->shm_size = w->shm_size;
  out->shm_fd = w->shm_fd;
  out->udmabuf_fd = w->udmabuf_fd;
  out->guard_memfd = -1;
  out->allow_ephemeral_guard = true;
  out->host_page_size = w->host_page_size;
  out->host_ptr_base_align = w->host_page_size;
  out->host_ptr_align = w->host_ptr_align;
  out->has_dmabuf_ext = w->has_dmabuf_ext;
  out->has_host_ptr_ext = w->has_host_ptr_ext;
  out->buf_usage = vk_worker_zc_buf_usage(w);
  out->use_device_address = w->has_raytracing;
  out->log_prefix = "kido-vk-worker";
}

int find_memory_type(const VkPhysicalDeviceMemoryProperties *mp, uint32_t type_bits, VkMemoryPropertyFlags req) {
  return kido_vk_zc_find_memory_type(mp, type_bits, req);
}

int select_host_ptr_memory_type(const VkPhysicalDeviceMemoryProperties *mp,
                                uint32_t valid_bits,
                                bool allow_host_cached_fallback) {
  return kido_vk_zc_select_host_ptr_memory_type(mp, valid_bits, allow_host_cached_fallback);
}

uint64_t vk_max_private_buffer_length(const worker_t *w) {
  if (!w) return 0ULL;
  uint64_t cap = w->max_vram_bytes > 0ULL ? w->max_vram_bytes : w->shm_size;
  if (w->props.limits.maxStorageBufferRange > 0u &&
      (uint64_t)w->props.limits.maxStorageBufferRange < cap) {
    cap = (uint64_t)w->props.limits.maxStorageBufferRange;
  }
  if (w->max_mem_alloc_size > 0ULL && w->max_mem_alloc_size < cap) {
    cap = w->max_mem_alloc_size;
  }
  return cap;
}



bool alloc_staging_vk_buffer(worker_t *w,
                                    uint64_t bytes,
                                    VkBuffer *out_buf,
                                    VkDeviceMemory *out_mem,
                                    uint8_t **out_ptr) {
  *out_buf = VK_NULL_HANDLE;
  *out_mem = VK_NULL_HANDLE;
  *out_ptr = NULL;
  VkBufferCreateInfo bci = {
      .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
      .size = bytes,
      .usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
               VK_BUFFER_USAGE_TRANSFER_DST_BIT | VK_BUFFER_USAGE_VERTEX_BUFFER_BIT |
               VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT,
      .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
  };
  VkBuffer buf = VK_NULL_HANDLE;
  if (vkCreateBuffer(w->device, &bci, NULL, &buf) != VK_SUCCESS) return false;
  VkMemoryRequirements mr;
  vkGetBufferMemoryRequirements(w->device, buf, &mr);
  int mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits,
                               VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                   VK_MEMORY_PROPERTY_HOST_COHERENT_BIT |
                                   VK_MEMORY_PROPERTY_HOST_CACHED_BIT);
  if (mtype < 0) {
    mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits,
                             VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                 VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
  }
  if (mtype < 0) {
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }
  VkMemoryAllocateInfo mai = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
      .allocationSize = mr.size,
      .memoryTypeIndex = (uint32_t)mtype,
  };
  VkDeviceMemory mem = VK_NULL_HANDLE;
  if (vkAllocateMemory(w->device, &mai, NULL, &mem) != VK_SUCCESS) {
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }
  void *mapped = NULL;
  if (vkBindBufferMemory(w->device, buf, mem, 0) != VK_SUCCESS ||
      vkMapMemory(w->device, mem, 0, bytes, 0, &mapped) != VK_SUCCESS) {
    vkFreeMemory(w->device, mem, NULL);
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }
  memset(mapped, 0, (size_t)bytes);
  *out_buf = buf;
  *out_mem = mem;
  *out_ptr = (uint8_t *)mapped;
  return true;
}



void destroy_buffer_slot_now(worker_t *w, vk_buffer_t *b) {
  if (!b->active) return;
  if (b->flush_deferred) {
    b->flush_deferred = false;
    if (w->deferred_flush_count > 0) w->deferred_flush_count--;
  }
  if (b->gpu_dirty) {
    b->gpu_dirty = false;
    if (w->gpu_dirty_count > 0) w->gpu_dirty_count--;
  }
  if (b->backing == KMTL_BACKING_PRIVATE_VRAM) {
    uint64_t vlen = b->vram_bytes ? b->vram_bytes : b->aligned_len;
    if (w->private_buf_vram_bytes >= vlen) w->private_buf_vram_bytes -= vlen;
    else w->private_buf_vram_bytes = 0ULL;
  } else if (b->backing == KMTL_BACKING_BAR4) {
    uint64_t freelen = b->shm_len ? b->shm_len : b->aligned_len;
    if (w->used_bytes >= freelen) w->used_bytes -= freelen;
    else w->used_bytes = 0;
    kmtl_shm_free(&w->shm_alloc, b->shm_offset, freelen);
  }
  if (b->mapped && b->memory) {
    vkUnmapMemory(w->device, b->memory);
    b->mapped = NULL;
  }
  if (b->buffer) vkDestroyBuffer(w->device, b->buffer, NULL);
  if (b->memory) vkFreeMemory(w->device, b->memory, NULL);
  if (b->dmabuf_fd >= 0) close(b->dmabuf_fd);
  memset(b, 0, sizeof(*b));
  b->dmabuf_fd = -1;
}

void destroy_buffer_slot(worker_t *w, vk_buffer_t *b) {
  if (!b->active) return;
  if (b->inflight_refs > 0) {
    /* Keep slot pinned and client_id charged to quota until in-flight GPU work retires. */
    b->pending_destroy = true;
    return;
  }
  destroy_buffer_slot_now(w, b);
}


ptrdiff_t find_buffer_idx(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return -1;
  uint32_t bkt = kido_handle_cache_bucket(h, cid, 1023u);
  uint32_t *ways = w->buf_idx_cache[bkt];
  for (uint32_t way = 0u; way < 2u; way++) {
    uint32_t ent = ways[way];
    if (ent == 0u) continue;
    size_t idx = (size_t)(ent - 1u);
    if (idx < w->buffers_cap && w->buffers[idx].active &&
        (!w->buffers[idx].pending_destroy || w->recording_deferred_cb) &&
        w->buffers[idx].handle == h && w->buffers[idx].client_id == cid) {
      if (way == 1u) {
        ways[1] = ways[0];
        ways[0] = ent;
      }
      return (ptrdiff_t)idx;
    }
  }
  for (size_t i = 0; i < w->buffers_cap; i++) {
    if (w->buffers[i].active &&
        (!w->buffers[i].pending_destroy || w->recording_deferred_cb) &&
        w->buffers[i].handle == h && w->buffers[i].client_id == cid) {
      if (i < (size_t)(UINT32_MAX - 1u)) {
        ways[1] = ways[0];
        ways[0] = (uint32_t)(i + 1u);
      }
      return (ptrdiff_t)i;
    }
  }
  return -1;
}

vk_buffer_t *find_buffer(worker_t *w, uint64_t h, uint32_t cid) {
  ptrdiff_t idx = find_buffer_idx(w, h, cid);
  return idx >= 0 ? &w->buffers[idx] : NULL;
}


size_t count_client_buffers(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->buffers_cap; i++)
    if (w->buffers[i].active && w->buffers[i].client_id == cid) n++;
  return n;
}


int dmabuf_sync(int fd, uint64_t flags) {
  return kido_vk_zc_dmabuf_sync(fd, flags);
}

bool try_alloc_dmabuf_vk_buffer(worker_t *w,
                                uint64_t shm_offset,
                                uint64_t buf_len,
                                uint64_t shm_len,
                                VkBuffer *out_buf,
                                VkDeviceMemory *out_mem,
                                int *out_dmabuf_fd,
                                uint64_t *out_need_shm_len) {
  kido_vk_zc_ctx_t zc;
  vk_worker_fill_zc_ctx(w, &zc);
  uint64_t prev_pad = w->buf_extra_pad;
  bool ok = kido_vk_zc_alloc_udmabuf(&zc, shm_offset, buf_len, shm_len, out_buf, out_mem, NULL,
                                     out_dmabuf_fd, out_need_shm_len, &w->buf_extra_pad,
                                     &w->logged_dmabuf_fallback, &w->last_import_mem_flags);
  if (w->buf_extra_pad != prev_pad) {
    w->profile.dmabuf_tail_guard_bytes = vk_profile_compute_tail_guard_bytes(
        w->profile.vendor_kind, w->buf_extra_pad, w->host_page_size);
  }
  return ok;
}

bool try_alloc_host_ptr_vk_buffer(worker_t *w,
                                  uint64_t shm_offset,
                                  uint64_t buf_len,
                                  uint64_t shm_len,
                                  VkBuffer *out_buf,
                                  VkDeviceMemory *out_mem) {
  kido_vk_zc_ctx_t zc;
  vk_worker_fill_zc_ctx(w, &zc);
  return kido_vk_zc_alloc_host_ptr(&zc, shm_offset, buf_len, shm_len, out_buf, out_mem, NULL,
                                   &w->last_import_mem_flags);
}

bool probe_gpu_dma_coherency(worker_t *w) {
  w->buf_tier = KMTL_BUF_TIER_STAGING;
  w->profile.dma_coherent = false;
  w->profile.vmm_dma_coherent = true;
  w->profile.needs_dmabuf_init_sync = !w->profile.is_software;
  w->last_import_mem_flags = 0;
  if (!w->shm_base || w->shm_size < 65536u) return true;
  if (w->profile.prefer_staging_tier) return true;

  const uint64_t probe_bytes = 65536u;
  uint64_t probe_shm_dmabuf = align_up(probe_bytes + w->buf_extra_pad, w->host_page_size);
  if (probe_shm_dmabuf == 0 || probe_shm_dmabuf > w->shm_size) probe_shm_dmabuf = probe_bytes;

  uint64_t hp_align = kido_vk_zc_host_ptr_eff_align(w->host_page_size, w->host_ptr_align);
  uint64_t probe_shm_hp = hp_align ? align_up(probe_bytes + w->buf_extra_pad, hp_align) : 0;
  if (probe_shm_hp > w->shm_size) probe_shm_hp = 0;

  VkBuffer buf = VK_NULL_HANDLE;
  VkDeviceMemory mem = VK_NULL_HANDLE;
  int dfd = -1;
  if (try_alloc_dmabuf_vk_buffer(w, 0, probe_bytes, probe_shm_dmabuf, &buf, &mem, &dfd, NULL)) {
    w->buf_tier = KMTL_BUF_TIER_DMABUF;
    w->profile.vmm_dma_coherent = false;
  } else if (probe_shm_hp >= probe_bytes &&
             try_alloc_host_ptr_vk_buffer(w, 0, probe_bytes, probe_shm_hp, &buf, &mem)) {
    w->buf_tier = KMTL_BUF_TIER_HOST_PTR;
    w->profile.vmm_dma_coherent = false;
  } else {
    /* Staging fallback uses CPU memcpy between shm_base and Vulkan HOST_COHERENT memory,
       so guest-to-host CPU visibility is always hardware-coherent without VMM PoC flushes. */
    w->buf_tier = KMTL_BUF_TIER_STAGING;
    w->profile.dma_coherent = false;
    w->profile.vmm_dma_coherent = true;
    w->profile.needs_dmabuf_init_sync = true;
    return true;
  }

  const char *env = getenv("KIDO_VK_DMA_COHERENT");
  kido_vk_zc_fw_id_t fw_id = {
      .has_pci_bus_info = w->has_pci_bus_info,
      .pci_domain = w->pci_domain,
      .pci_bus = w->pci_bus,
      .pci_device = w->pci_device,
      .pci_function = w->pci_function,
      .has_drm_props = w->has_drm_props,
      .drm_render_major = w->drm_render_major,
      .drm_render_minor = w->drm_render_minor,
      .drm_primary_major = w->drm_primary_major,
      .drm_primary_minor = w->drm_primary_minor,
      .check_nvhost_fallback = true,
  };
  fw_dma_coh_t fw_coh = kido_vk_zc_detect_fw_dma_coherent(&fw_id);
#if defined(__aarch64__)
  const bool is_arm64 = true;
#else
  const bool is_arm64 = false;
#endif
  if (vk_should_probe_dma_coherency(fw_coh, w->last_import_mem_flags, env, is_arm64)) {
    bool all_ok = false;
    bool gpu_wedged = false;
    if (!kido_vk_zc_run_coherency_probe(w->device, w->queue, w->aux_cmd_buf, w->aux_fence, buf,
                                        w->shm_base, probe_bytes, false, &all_ok, &gpu_wedged)) {
      if (gpu_wedged) return false;
    } else if (all_ok) {
      w->profile.dma_coherent = true;
      w->profile.vmm_dma_coherent = true;
      w->profile.needs_dmabuf_init_sync = false;
    } else {
      fprintf(stderr, "kido-vk-worker: live hardware coherency probe failed; using explicit PoC cache sync\n");
      w->profile.dma_coherent = false;
      w->profile.vmm_dma_coherent = false;
      w->profile.needs_dmabuf_init_sync = true;
    }
  }

#if !defined(__aarch64__)
  /* On non-ARM64 hosts there is no explicit host_ptr PoC flush; fall back to staging if non-coherent. */
  if (w->buf_tier == KMTL_BUF_TIER_HOST_PTR && !w->profile.dma_coherent) {
    w->buf_tier = KMTL_BUF_TIER_STAGING;
    w->profile.vmm_dma_coherent = true;
  }
#endif
  vkDestroyBuffer(w->device, buf, NULL);
  vkFreeMemory(w->device, mem, NULL);
  if (dfd >= 0) close(dfd);
  return true;
}

bool alloc_host_visible_vk_buffer(worker_t *w,
                                         uint64_t aligned_len,
                                         VkBuffer *out_buf,
                                         VkDeviceMemory *out_mem,
                                         void **out_mapped) {
  VkBufferUsageFlags hv_usage =
      VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
      VK_BUFFER_USAGE_TRANSFER_DST_BIT | VK_BUFFER_USAGE_INDIRECT_BUFFER_BIT |
      VK_BUFFER_USAGE_VERTEX_BUFFER_BIT | VK_BUFFER_USAGE_INDEX_BUFFER_BIT |
      VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT;
  if (w->has_raytracing) {
    hv_usage |= VK_BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT |
                VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_BUILD_INPUT_READ_ONLY_BIT_KHR;
  }
  VkBufferCreateInfo bci = {
      .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
      .size = aligned_len,
      .usage = hv_usage,
      .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
  };
  VkBuffer buf = VK_NULL_HANDLE;
  if (vkCreateBuffer(w->device, &bci, NULL, &buf) != VK_SUCCESS) return false;
  VkMemoryRequirements mr;
  vkGetBufferMemoryRequirements(w->device, buf, &mr);
  int mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits,
                               VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                   VK_MEMORY_PROPERTY_HOST_COHERENT_BIT |
                                   VK_MEMORY_PROPERTY_HOST_CACHED_BIT);
  if (mtype < 0) {
    mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits,
                             VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                 VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
  }
  if (mtype < 0) {
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }
  VkMemoryAllocateFlagsInfo hv_afi = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_FLAGS_INFO,
      .flags = VK_MEMORY_ALLOCATE_DEVICE_ADDRESS_BIT,
  };
  VkMemoryAllocateInfo mai = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
      .pNext = w->has_raytracing ? &hv_afi : NULL,
      .allocationSize = mr.size,
      .memoryTypeIndex = (uint32_t)mtype,
  };
  VkDeviceMemory mem = VK_NULL_HANDLE;
  if (vkAllocateMemory(w->device, &mai, NULL, &mem) != VK_SUCCESS) {
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }
  if (vkBindBufferMemory(w->device, buf, mem, 0) != VK_SUCCESS) {
    vkFreeMemory(w->device, mem, NULL);
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }
  void *ptr = NULL;
  if (vkMapMemory(w->device, mem, 0, aligned_len, 0, &ptr) != VK_SUCCESS) {
    vkFreeMemory(w->device, mem, NULL);
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }
  memset(ptr, 0, (size_t)aligned_len);
  *out_buf = buf;
  *out_mem = mem;
  *out_mapped = ptr;
  return true;
}

#ifdef __linux__
_Static_assert(KIDO_DMABUF_SYNC_READ == (uint64_t)DMA_BUF_SYNC_READ, "DMA_BUF_SYNC_READ mismatch");
_Static_assert(KIDO_DMABUF_SYNC_WRITE == (uint64_t)DMA_BUF_SYNC_WRITE, "DMA_BUF_SYNC_WRITE mismatch");
_Static_assert(KIDO_DMABUF_SYNC_RW == (uint64_t)DMA_BUF_SYNC_RW, "DMA_BUF_SYNC_RW mismatch");
_Static_assert(KIDO_DMABUF_SYNC_START == (uint64_t)DMA_BUF_SYNC_START, "DMA_BUF_SYNC_START mismatch");
_Static_assert(KIDO_DMABUF_SYNC_END == (uint64_t)DMA_BUF_SYNC_END, "DMA_BUF_SYNC_END mismatch");
#endif

static int rb_dmabuf_sync_cb(int fd, uint64_t flags, void *ctx) {
  (void)ctx;
  return dmabuf_sync(fd, flags);
}

#if defined(__aarch64__)
static void rb_dcache_flush_cb(const void *ptr, size_t len, void *ctx) {
  (void)ctx;
  arm64_clean_inv_dcache_poc(ptr, len);
}
#endif

bool alloc_cached_readback_vk_buffer(worker_t *w,
                                     uint64_t aligned_len,
                                     vk_readback_buf_t *rb) {
  if (!rb) return false;
  vk_readback_buf_init(rb);
  if (!w || aligned_len == 0ULL) return false;

  /* Prefer a native HOST_CACHED Vulkan memory type supported by transfer buffers. */
  VkBufferCreateInfo bci = {
      .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
      .size = aligned_len,
      .usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT,
      .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
  };
  VkBuffer probe_buf = VK_NULL_HANDLE;
  int cached_mt = -1;
  VkMemoryRequirements probe_mr = {0};
  if (vkCreateBuffer(w->device, &bci, NULL, &probe_buf) == VK_SUCCESS) {
    vkGetBufferMemoryRequirements(w->device, probe_buf, &probe_mr);
    cached_mt = find_memory_type(&w->mem_props, probe_mr.memoryTypeBits,
                                 VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                     VK_MEMORY_PROPERTY_HOST_COHERENT_BIT |
                                     VK_MEMORY_PROPERTY_HOST_CACHED_BIT);
    if (cached_mt >= 0) {
      VkMemoryAllocateInfo mai = {
          .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
          .allocationSize = probe_mr.size,
          .memoryTypeIndex = (uint32_t)cached_mt,
      };
      VkDeviceMemory mem = VK_NULL_HANDLE;
      void *mapped = NULL;
      if (vkAllocateMemory(w->device, &mai, NULL, &mem) == VK_SUCCESS &&
          vkBindBufferMemory(w->device, probe_buf, mem, 0) == VK_SUCCESS &&
          vkMapMemory(w->device, mem, 0, aligned_len, 0, &mapped) == VK_SUCCESS) {
        memset(mapped, 0, (size_t)aligned_len);
        rb->buf = probe_buf;
        rb->mem = mem;
        rb->ptr = (uint8_t *)mapped;
        rb->cap = aligned_len;
        rb->map_len = aligned_len;
        return true;
      }
      vkDestroyBuffer(w->device, probe_buf, NULL);
      probe_buf = VK_NULL_HANDLE;
      if (mem != VK_NULL_HANDLE) vkFreeMemory(w->device, mem, NULL);
    }
    if (probe_buf != VK_NULL_HANDLE) vkDestroyBuffer(w->device, probe_buf, NULL);
  }

#ifdef __linux__
  /* On UMA drivers that only expose uncached Write-Combined host-visible memory
   * for transfer buffers (such as Broadcom V3DV), reading back a 1080p/4K display
   * frame over WC stalls the CPU at ~400-500 MB/s. Backing the readback buffer
   * with a cacheable sealed memfd imported via udmabuf enables full write-back
   * cache speed with explicit PoC / DMA-BUF coherency handoff before CPU reads. */
  if (cached_mt < 0 && w->buf_tier == KMTL_BUF_TIER_DMABUF && w->udmabuf_fd >= 0 &&
      w->has_dmabuf_ext && w->pfn_get_mem_fd_props) {
    uint64_t page = w->host_page_size ? (uint64_t)w->host_page_size : 4096ULL;
    uint64_t req_len = align_up(aligned_len, page);
    uint64_t map_len = (req_len > 0ULL && w->buf_extra_pad <= UINT64_MAX - req_len)
                           ? align_up(req_len + w->buf_extra_pad, page)
                           : 0ULL;
    if (req_len > 0ULL && map_len >= req_len) {
      int mfd = (int)syscall(SYS_memfd_create, "kido-vk-rb",
                             (unsigned int)(MFD_CLOEXEC | MFD_ALLOW_SEALING));
      if (mfd >= 0) {
        if (ftruncate(mfd, (off_t)map_len) == 0 &&
            fcntl(mfd, F_ADD_SEALS, F_SEAL_SHRINK) == 0) {
          void *mapped = mmap(NULL, (size_t)map_len, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
          if (mapped != MAP_FAILED) {
            kido_vk_zc_ctx_t zc;
            vk_worker_fill_zc_ctx(w, &zc);
            zc.shm_base = (uint8_t *)mapped;
            zc.shm_size = map_len;
            zc.shm_fd = mfd;
            zc.buf_usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT;
            zc.use_device_address = false;

            VkBuffer buf = VK_NULL_HANDLE;
            VkDeviceMemory mem = VK_NULL_HANDLE;
            int dfd = -1;
            uint64_t prev_pad = w->buf_extra_pad;
            bool zc_ok = kido_vk_zc_alloc_udmabuf(&zc, 0ULL, req_len, map_len, &buf, &mem, NULL,
                                                  &dfd, NULL, &w->buf_extra_pad,
                                                  &w->logged_dmabuf_fallback, NULL);
            if (w->buf_extra_pad != prev_pad) {
              w->profile.dmabuf_tail_guard_bytes = vk_profile_compute_tail_guard_bytes(
                  w->profile.vendor_kind, w->buf_extra_pad, w->host_page_size);
            }
            if (zc_ok) {
              memset(mapped, 0, (size_t)req_len);
              errno = 0;
#if defined(__aarch64__)
              bool init_sync_ok = kido_vk_readback_finish_init_sync(
                  true, w->profile.dma_coherent, dfd, mapped, (size_t)req_len,
                  rb_dcache_flush_cb, rb_dmabuf_sync_cb, NULL);
#else
              bool init_sync_ok = kido_vk_readback_finish_init_sync(
                  false, w->profile.dma_coherent, dfd, mapped, (size_t)req_len,
                  NULL, rb_dmabuf_sync_cb, NULL);
#endif
              if (init_sync_ok) {
                rb->buf = buf;
                rb->mem = mem;
                rb->ptr = (uint8_t *)mapped;
                rb->cap = aligned_len;
                rb->map_len = map_len;
                rb->memfd = mfd;
                rb->dmabuf_fd = dfd;
                rb->is_dmabuf = true;
                return true;
              }
              fprintf(stderr,
                      "kido-vk-worker: cached readback init dmabuf sync failed (%s); falling back\n",
                      errno ? strerror(errno) : "invalid dmabuf fd");
              vkDestroyBuffer(w->device, buf, NULL);
              vkFreeMemory(w->device, mem, NULL);
              if (dfd >= 0) close(dfd);
            }
            munmap(mapped, (size_t)map_len);
          }
        }
        close(mfd);
      }
    }
  }
#endif

  void *mapped = NULL;
  if (!alloc_host_visible_vk_buffer(w, aligned_len, &rb->buf, &rb->mem, &mapped)) {
    vk_readback_buf_init(rb);
    return false;
  }
  rb->ptr = (uint8_t *)mapped;
  rb->cap = aligned_len;
  rb->map_len = aligned_len;
  return true;
}

void free_cached_readback_vk_buffer(worker_t *w, vk_readback_buf_t *rb) {
  if (!w || !rb) return;
  if (rb->is_dmabuf) {
    if (rb->ptr && rb->map_len > 0ULL) {
      munmap(rb->ptr, (size_t)rb->map_len);
    }
    if (rb->buf) vkDestroyBuffer(w->device, rb->buf, NULL);
    if (rb->mem) vkFreeMemory(w->device, rb->mem, NULL);
    if (rb->dmabuf_fd >= 0) close(rb->dmabuf_fd);
    if (rb->memfd >= 0) close(rb->memfd);
  } else {
    if (rb->ptr && rb->mem) {
      vkUnmapMemory(w->device, rb->mem);
    }
    if (rb->buf) vkDestroyBuffer(w->device, rb->buf, NULL);
    if (rb->mem) vkFreeMemory(w->device, rb->mem, NULL);
  }
  vk_readback_buf_init(rb);
}

bool sync_cached_readback_for_cpu(worker_t *w, const vk_readback_buf_t *rb, size_t len) {
  if (!w || !rb) return false;
  errno = 0;
#if defined(__aarch64__)
  bool ok = kido_vk_readback_cpu_begin(true, rb->is_dmabuf, w->profile.dma_coherent,
                                       rb->dmabuf_fd, rb->ptr, len,
                                       rb_dcache_flush_cb, rb_dmabuf_sync_cb, NULL);
#else
  bool ok = kido_vk_readback_cpu_begin(false, rb->is_dmabuf, w->profile.dma_coherent,
                                       rb->dmabuf_fd, rb->ptr, len,
                                       NULL, rb_dmabuf_sync_cb, NULL);
#endif
  if (!ok) {
    fprintf(stderr, "kido-vk-worker: cached readback CPU start sync failed (%s)\n",
            errno ? strerror(errno) : "invalid dmabuf fd");
  }
  return ok;
}

bool finish_cached_readback_cpu(worker_t *w, const vk_readback_buf_t *rb) {
  if (!w || !rb) return false;
  errno = 0;
#if defined(__aarch64__)
  bool ok = kido_vk_readback_cpu_end(true, rb->is_dmabuf, w->profile.dma_coherent,
                                     rb->dmabuf_fd, rb_dmabuf_sync_cb, NULL);
#else
  bool ok = kido_vk_readback_cpu_end(false, rb->is_dmabuf, w->profile.dma_coherent,
                                     rb->dmabuf_fd, rb_dmabuf_sync_cb, NULL);
#endif
  if (!ok) {
    fprintf(stderr, "kido-vk-worker: cached readback CPU end sync failed (%s)\n",
            errno ? strerror(errno) : "invalid dmabuf fd");
  }
  return ok;
}

bool alloc_private_vk_buffer(worker_t *w,
                             uint64_t aligned_len,
                             VkBuffer *out_buf,
                             VkDeviceMemory *out_mem,
                             uint64_t *out_vram_bytes,
                             bool *out_is_device_local) {
  *out_buf = VK_NULL_HANDLE;
  *out_mem = VK_NULL_HANDLE;
  if (out_vram_bytes) *out_vram_bytes = 0ULL;
  if (out_is_device_local) *out_is_device_local = false;

  VkBufferUsageFlags usage =
      VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
      VK_BUFFER_USAGE_TRANSFER_DST_BIT | VK_BUFFER_USAGE_INDIRECT_BUFFER_BIT |
      VK_BUFFER_USAGE_VERTEX_BUFFER_BIT | VK_BUFFER_USAGE_INDEX_BUFFER_BIT |
      VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT;
  if (w->has_raytracing) {
    usage |= VK_BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT |
             VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_BUILD_INPUT_READ_ONLY_BIT_KHR;
  }
  VkBufferCreateInfo bci = {
      .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
      .size = aligned_len,
      .usage = usage,
      .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
  };
  VkBuffer buf = VK_NULL_HANDLE;
  if (vkCreateBuffer(w->device, &bci, NULL, &buf) != VK_SUCCESS) return false;

  VkMemoryRequirements mr;
  vkGetBufferMemoryRequirements(w->device, buf, &mr);
  if (mr.size == 0ULL || !vram_budget_allows(w, mr.size)) {
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }

  int mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
  if (mtype < 0) {
    mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits,
                             VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
  }
  if (mtype < 0) {
    mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits, 0u);
  }
  if (mtype < 0) {
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }

  VkMemoryAllocateFlagsInfo afi = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_FLAGS_INFO,
      .flags = VK_MEMORY_ALLOCATE_DEVICE_ADDRESS_BIT,
  };
  VkMemoryAllocateInfo mai = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
      .pNext = w->has_raytracing ? &afi : NULL,
      .allocationSize = mr.size,
      .memoryTypeIndex = (uint32_t)mtype,
  };
  VkDeviceMemory mem = VK_NULL_HANDLE;
  if (vkAllocateMemory(w->device, &mai, NULL, &mem) != VK_SUCCESS) {
    int fb = find_memory_type(&w->mem_props, mr.memoryTypeBits,
                              VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
    if (fb >= 0 && fb != mtype) {
      mtype = fb;
      mai.memoryTypeIndex = (uint32_t)mtype;
      if (vkAllocateMemory(w->device, &mai, NULL, &mem) != VK_SUCCESS) {
        vkDestroyBuffer(w->device, buf, NULL);
        return false;
      }
    } else {
      vkDestroyBuffer(w->device, buf, NULL);
      return false;
    }
  }
  if (vkBindBufferMemory(w->device, buf, mem, 0) != VK_SUCCESS) {
    vkFreeMemory(w->device, mem, NULL);
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }
  *out_buf = buf;
  *out_mem = mem;
  if (out_vram_bytes) *out_vram_bytes = mr.size;
  if (out_is_device_local) {
    *out_is_device_local =
        (w->mem_props.memoryTypes[mtype].propertyFlags & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT) != 0u;
  }
  return true;
}

static bool alloc_overflow_shared_vk_buffer(worker_t *w,
                                            uint64_t aligned_len,
                                            VkBuffer *out_buf,
                                            VkDeviceMemory *out_mem,
                                            void **out_mapped,
                                            bool *out_mapped_is_cached,
                                            uint64_t *out_vram_bytes,
                                            bool *out_is_device_local) {
  *out_buf = VK_NULL_HANDLE;
  *out_mem = VK_NULL_HANDLE;
  *out_mapped = NULL;
  if (out_mapped_is_cached) *out_mapped_is_cached = false;
  if (out_vram_bytes) *out_vram_bytes = 0ULL;
  if (out_is_device_local) *out_is_device_local = false;

  VkBufferUsageFlags usage =
      VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
      VK_BUFFER_USAGE_TRANSFER_DST_BIT | VK_BUFFER_USAGE_INDIRECT_BUFFER_BIT |
      VK_BUFFER_USAGE_VERTEX_BUFFER_BIT | VK_BUFFER_USAGE_INDEX_BUFFER_BIT |
      VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT;
  if (w->has_raytracing) {
    usage |= VK_BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT |
             VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_BUILD_INPUT_READ_ONLY_BIT_KHR;
  }
  VkBufferCreateInfo bci = {
      .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
      .size = aligned_len,
      .usage = usage,
      .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
  };
  VkBuffer buf = VK_NULL_HANDLE;
  if (vkCreateBuffer(w->device, &bci, NULL, &buf) != VK_SUCCESS) return false;

  VkMemoryRequirements mr;
  vkGetBufferMemoryRequirements(w->device, buf, &mr);
  if (mr.size == 0ULL || !vram_budget_allows(w, mr.size)) {
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }

  /* Prefer host-visible coherent device-local memory (UMA / ReBAR) for direct CPU transfers. */
  int mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits,
                               VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT |
                                   VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                   VK_MEMORY_PROPERTY_HOST_COHERENT_BIT |
                                   VK_MEMORY_PROPERTY_HOST_CACHED_BIT);
  if (mtype < 0) {
    mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits,
                             VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT |
                                 VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                 VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
  }
  if (mtype < 0) {
    vkDestroyBuffer(w->device, buf, NULL);
    return alloc_private_vk_buffer(w, aligned_len, out_buf, out_mem, out_vram_bytes,
                                   out_is_device_local);
  }

  VkMemoryAllocateFlagsInfo afi = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_FLAGS_INFO,
      .flags = VK_MEMORY_ALLOCATE_DEVICE_ADDRESS_BIT,
  };
  VkMemoryAllocateInfo mai = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
      .pNext = w->has_raytracing ? &afi : NULL,
      .allocationSize = mr.size,
      .memoryTypeIndex = (uint32_t)mtype,
  };
  VkDeviceMemory mem = VK_NULL_HANDLE;
  if (vkAllocateMemory(w->device, &mai, NULL, &mem) != VK_SUCCESS) {
    vkDestroyBuffer(w->device, buf, NULL);
    return alloc_private_vk_buffer(w, aligned_len, out_buf, out_mem, out_vram_bytes,
                                   out_is_device_local);
  }
  if (vkBindBufferMemory(w->device, buf, mem, 0) != VK_SUCCESS) {
    vkFreeMemory(w->device, mem, NULL);
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }
  void *mapped = NULL;
  if (vkMapMemory(w->device, mem, 0, aligned_len, 0, &mapped) != VK_SUCCESS) {
    /* Fall back to unmapped device-local transfer path if host map fails. */
    mapped = NULL;
  }
  *out_buf = buf;
  *out_mem = mem;
  *out_mapped = mapped;
  if (out_mapped_is_cached) {
    *out_mapped_is_cached =
        mapped != NULL &&
        (w->mem_props.memoryTypes[mtype].propertyFlags & VK_MEMORY_PROPERTY_HOST_CACHED_BIT) != 0u;
  }
  if (out_vram_bytes) *out_vram_bytes = mr.size;
  if (out_is_device_local) *out_is_device_local = true;
  return true;
}

static bool vk_aux_begin_cmd(worker_t *w,
                             VkCommandBuffer *out_cb,
                             VkFence *out_fence,
                             bool *out_gpu_fatal) {
  if (w->aux_gpu_fault) {
    if (out_gpu_fatal) *out_gpu_fatal = true;
    return false;
  }
  VkCommandBuffer cb = w->aux_cmd_buf;
  VkFence fence = w->aux_fence;
  vkResetCommandBuffer(cb, 0);
  VkCommandBufferBeginInfo cbbi = {
      .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
      .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
  };
  if (vkBeginCommandBuffer(cb, &cbbi) != VK_SUCCESS) return false;
  *out_cb = cb;
  *out_fence = fence;
  return true;
}

void vk_aux_mem_barrier(const worker_t *w,
                               VkCommandBuffer cb,
                               VkPipelineStageFlags2 src_stage2,
                               VkAccessFlags2 src_access2,
                               VkPipelineStageFlags2 dst_stage2,
                               VkAccessFlags2 dst_access2,
                               VkPipelineStageFlags src_stage1,
                               VkAccessFlags src_access1,
                               VkPipelineStageFlags dst_stage1,
                               VkAccessFlags dst_access1) {
  if (w->has_sync2 && w->pfn_cmd_pipeline_barrier2) {
    VkMemoryBarrier2 mb = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER_2,
        .srcStageMask = src_stage2,
        .srcAccessMask = src_access2,
        .dstStageMask = dst_stage2,
        .dstAccessMask = dst_access2,
    };
    VkDependencyInfo dep = {
        .sType = VK_STRUCTURE_TYPE_DEPENDENCY_INFO,
        .memoryBarrierCount = 1u,
        .pMemoryBarriers = &mb,
    };
    w->pfn_cmd_pipeline_barrier2(cb, &dep);
  } else {
    VkMemoryBarrier mb = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
        .srcAccessMask = src_access1,
        .dstAccessMask = dst_access1,
    };
    vkCmdPipelineBarrier(cb, src_stage1, dst_stage1, 0, 1u, &mb, 0u, NULL, 0u, NULL);
  }
}

bool vk_aux_xfer_buffer(worker_t *w,
                        VkBuffer dev_buf,
                        uint64_t dev_off,
                        VkBuffer stg_buf,
                        uint64_t size,
                        bool to_device,
                        bool *out_gpu_fatal) {
  if (!w || size == 0ULL) return true;
  VkCommandBuffer cb = VK_NULL_HANDLE;
  VkFence fence = VK_NULL_HANDLE;
  if (!vk_aux_begin_cmd(w, &cb, &fence, out_gpu_fatal)) return false;

  VkBufferCopy region = {
      .srcOffset = to_device ? 0ULL : dev_off,
      .dstOffset = to_device ? dev_off : 0ULL,
      .size = size,
  };
  if (to_device) {
    vk_aux_mem_barrier(
        w, cb,
        VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT,
        VK_ACCESS_2_MEMORY_READ_BIT | VK_ACCESS_2_MEMORY_WRITE_BIT,
        VK_PIPELINE_STAGE_2_TRANSFER_BIT,
        VK_ACCESS_2_TRANSFER_WRITE_BIT,
        VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
        VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT,
        VK_PIPELINE_STAGE_TRANSFER_BIT,
        VK_ACCESS_TRANSFER_WRITE_BIT);
    vkCmdCopyBuffer(cb, stg_buf, dev_buf, 1u, &region);
    vk_aux_mem_barrier(
        w, cb,
        VK_PIPELINE_STAGE_2_TRANSFER_BIT,
        VK_ACCESS_2_TRANSFER_WRITE_BIT,
        VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT,
        VK_ACCESS_2_MEMORY_READ_BIT | VK_ACCESS_2_MEMORY_WRITE_BIT,
        VK_PIPELINE_STAGE_TRANSFER_BIT,
        VK_ACCESS_TRANSFER_WRITE_BIT,
        VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
        VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT);
  } else {
    vk_aux_mem_barrier(
        w, cb,
        VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT,
        VK_ACCESS_2_MEMORY_WRITE_BIT,
        VK_PIPELINE_STAGE_2_TRANSFER_BIT,
        VK_ACCESS_2_TRANSFER_READ_BIT,
        VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
        VK_ACCESS_MEMORY_WRITE_BIT,
        VK_PIPELINE_STAGE_TRANSFER_BIT,
        VK_ACCESS_TRANSFER_READ_BIT);
    vkCmdCopyBuffer(cb, dev_buf, stg_buf, 1u, &region);
    vk_aux_mem_barrier(
        w, cb,
        VK_PIPELINE_STAGE_2_TRANSFER_BIT,
        VK_ACCESS_2_TRANSFER_WRITE_BIT,
        VK_PIPELINE_STAGE_2_HOST_BIT,
        VK_ACCESS_2_HOST_READ_BIT,
        VK_PIPELINE_STAGE_TRANSFER_BIT,
        VK_ACCESS_TRANSFER_WRITE_BIT,
        VK_PIPELINE_STAGE_HOST_BIT,
        VK_ACCESS_HOST_READ_BIT);
  }
  if (!submit_oneshot_sync_cmd(w, cb, fence)) {
    if (out_gpu_fatal) *out_gpu_fatal = true;
    return false;
  }
  w->stats.staging_copy_bytes += size;
  return true;
}

bool vk_aux_readback_buffer_slice(worker_t *w,
                                  VkBuffer dev_buf,
                                  uint64_t dev_off,
                                  void *dst,
                                  uint64_t size,
                                  bool *out_gpu_fatal) {
  if (!w || size == 0ULL) return true;
  if (!dst || !w->xfer_staging_ptr || w->slot_staging_bytes == 0ULL) return false;
  uint8_t *out = (uint8_t *)dst;
  uint64_t done = 0ULL;
  uint64_t max_touched = 0ULL;
  bool gpu_fatal = false;
  bool ok = true;
  while (done < size) {
    uint64_t chunk = size - done;
    if (chunk > w->slot_staging_bytes) chunk = w->slot_staging_bytes;
    if (!vk_aux_xfer_buffer(w, dev_buf, dev_off + done, w->xfer_staging_buf, chunk, false,
                            &gpu_fatal)) {
      ok = false;
      break;
    }
    memcpy(out + done, w->xfer_staging_ptr, (size_t)chunk);
    if (chunk > max_touched) max_touched = chunk;
    done += chunk;
  }
  if (gpu_fatal && out_gpu_fatal) *out_gpu_fatal = true;
  if (max_touched > 0ULL &&
      ((!gpu_fatal && !w->aux_gpu_fault) || vkDeviceWaitIdle(w->device) == VK_SUCCESS)) {
    memset(w->xfer_staging_ptr, 0, (size_t)max_touched);
  }
  return ok;
}

bool vk_aux_fill_buffer_zero(worker_t *w,
                             VkBuffer dev_buf,
                             uint64_t dev_off,
                             uint64_t size,
                             bool *out_gpu_fatal) {
  if (!w || size == 0ULL) return true;
  VkCommandBuffer cb = VK_NULL_HANDLE;
  VkFence fence = VK_NULL_HANDLE;
  if (!vk_aux_begin_cmd(w, &cb, &fence, out_gpu_fatal)) return false;

  vk_aux_mem_barrier(
      w, cb,
      VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT,
      VK_ACCESS_2_MEMORY_READ_BIT | VK_ACCESS_2_MEMORY_WRITE_BIT,
      VK_PIPELINE_STAGE_2_TRANSFER_BIT,
      VK_ACCESS_2_TRANSFER_WRITE_BIT,
      VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
      VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT,
      VK_PIPELINE_STAGE_TRANSFER_BIT,
      VK_ACCESS_TRANSFER_WRITE_BIT);
  vkCmdFillBuffer(cb, dev_buf, dev_off, size, 0u);
  vk_aux_mem_barrier(
      w, cb,
      VK_PIPELINE_STAGE_2_TRANSFER_BIT,
      VK_ACCESS_2_TRANSFER_WRITE_BIT,
      VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT,
      VK_ACCESS_2_MEMORY_READ_BIT | VK_ACCESS_2_MEMORY_WRITE_BIT,
      VK_PIPELINE_STAGE_TRANSFER_BIT,
      VK_ACCESS_TRANSFER_WRITE_BIT,
      VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
      VK_ACCESS_MEMORY_READ_BIT | VK_ACCESS_MEMORY_WRITE_BIT);
  if (!submit_oneshot_sync_cmd(w, cb, fence)) {
    if (out_gpu_fatal) *out_gpu_fatal = true;
    return false;
  }
  return true;
}


#if defined(__aarch64__)
void arm64_clean_dcache_poc(const void *ptr, size_t len) {
  kido_vk_zc_arm64_flush_poc(ptr, len, false);
}

void arm64_clean_inv_dcache_poc(const void *ptr, size_t len) {
  kido_vk_zc_arm64_flush_poc(ptr, len, true);
}

typedef struct {
  flush_pool_t *pool;
  uint32_t idx;
} flush_helper_arg_t;

static void arm64_flush_lines(uintptr_t start_addr, size_t first_line, size_t end_line, uint64_t line, bool inv) {
  uintptr_t cur = start_addr + first_line * (uintptr_t)line;
  uintptr_t end = start_addr + end_line * (uintptr_t)line;
  if (inv) {
    for (; cur < end; cur += line) {
      __asm__ volatile("dc civac, %0" : : "r"(cur) : "memory");
    }
  } else {
    for (; cur < end; cur += line) {
      __asm__ volatile("dc cvac, %0" : : "r"(cur) : "memory");
    }
  }
  __asm__ volatile("dsb sy" : : : "memory");
}

static void *flush_helper_main(void *opaque) {
  flush_helper_arg_t *arg = (flush_helper_arg_t *)opaque;
  flush_pool_t *p = arg->pool;
  uint32_t my_idx = arg->idx;
  free(arg);

  uint64_t seen_gen = 0;
  for (;;) {
    pthread_mutex_lock(&p->mu);
    while (!p->stop && p->gen == seen_gen) {
      pthread_cond_wait(&p->cv_start, &p->mu);
    }
    if (p->stop) {
      pthread_mutex_unlock(&p->mu);
      return NULL;
    }
    seen_gen = p->gen;
    uintptr_t start_addr = p->start_addr;
    size_t total_lines = p->total_lines;
    uint64_t line_size = p->line_size;
    bool inv = p->invalidate;
    uint32_t chunks = p->n_threads + 1u;
    pthread_mutex_unlock(&p->mu);

    size_t l0 = (total_lines * (size_t)(my_idx + 1u)) / (size_t)chunks;
    size_t l1 = (total_lines * (size_t)(my_idx + 2u)) / (size_t)chunks;
    if (l1 > l0) {
      arm64_flush_lines(start_addr, l0, l1, line_size, inv);
    }

    pthread_mutex_lock(&p->mu);
    p->done++;
    if (p->done == p->n_threads) {
      pthread_cond_signal(&p->cv_done);
    }
    pthread_mutex_unlock(&p->mu);
  }
}

static void flush_pool_ensure_init(worker_t *w) {
  flush_pool_t *p = &w->flush_pool;
  if (p->initialized || p->init_failed) return;
  if (pthread_mutex_init(&p->mu, NULL) != 0) {
    p->init_failed = true;
    return;
  }
  if (pthread_cond_init(&p->cv_start, NULL) != 0) {
    pthread_mutex_destroy(&p->mu);
    p->init_failed = true;
    return;
  }
  if (pthread_cond_init(&p->cv_done, NULL) != 0) {
    pthread_cond_destroy(&p->cv_start);
    pthread_mutex_destroy(&p->mu);
    p->init_failed = true;
    return;
  }
  p->initialized = true;
  long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
  uint32_t want = 0u;
  if (ncpu > 1) {
    want = (uint32_t)(ncpu - 1);
    if (want > KMTL_FLUSH_MAX_HELPERS) want = KMTL_FLUSH_MAX_HELPERS;
  }
  if (want > 0) {
    p->threads = calloc(want, sizeof(*p->threads));
    if (!p->threads) want = 0u;
  }
  for (uint32_t i = 0; i < want; i++) {
    flush_helper_arg_t *arg = malloc(sizeof(*arg));
    if (!arg) break;
    arg->pool = p;
    arg->idx = i;
    if (pthread_create(&p->threads[p->n_threads], NULL, flush_helper_main, arg) != 0) {
      free(arg);
      break;
    }
#ifdef __linux__
    if (w->has_orig_cpu_mask) {
      (void)pthread_setaffinity_np(p->threads[p->n_threads], sizeof(w->orig_cpu_mask),
                                   &w->orig_cpu_mask);
    }
#endif
    p->n_threads++;
  }
}

void flush_pool_destroy(worker_t *w) {
  flush_pool_t *p = &w->flush_pool;
  if (!p->initialized) return;
  if (p->n_threads > 0) {
    pthread_mutex_lock(&p->mu);
    p->stop = true;
    pthread_cond_broadcast(&p->cv_start);
    pthread_mutex_unlock(&p->mu);
    for (uint32_t i = 0; i < p->n_threads; i++) {
      pthread_join(p->threads[i], NULL);
    }
    p->n_threads = 0;
  }
  free(p->threads);
  p->threads = NULL;
  pthread_cond_destroy(&p->cv_done);
  pthread_cond_destroy(&p->cv_start);
  pthread_mutex_destroy(&p->mu);
  p->stop = false;
  p->initialized = false;
}

void arm64_flush_poc_parallel(worker_t *w, const void *ptr, size_t len, bool invalidate) {
  if (len == 0) return;
  if (len < KMTL_FLUSH_PAR_MIN_BYTES) {
    if (invalidate) arm64_clean_inv_dcache_poc(ptr, len);
    else arm64_clean_dcache_poc(ptr, len);
    return;
  }
  flush_pool_ensure_init(w);
  flush_pool_t *p = &w->flush_pool;
  if (p->n_threads == 0) {
    if (invalidate) arm64_clean_inv_dcache_poc(ptr, len);
    else arm64_clean_dcache_poc(ptr, len);
    return;
  }
  uint64_t line = kido_vk_zc_arm64_dcache_line_size();
  uintptr_t start = (uintptr_t)ptr & ~(uintptr_t)(line - 1);
  uintptr_t end = ((uintptr_t)ptr + len + (uintptr_t)(line - 1)) & ~(uintptr_t)(line - 1);
  if (end <= start) return;
  size_t total_lines = (size_t)((end - start) / line);
  uint32_t chunks = p->n_threads + 1u;

  pthread_mutex_lock(&p->mu);
  p->start_addr = start;
  p->total_lines = total_lines;
  p->line_size = line;
  p->invalidate = invalidate;
  p->done = 0;
  p->gen++;
  pthread_cond_broadcast(&p->cv_start);
  pthread_mutex_unlock(&p->mu);

  size_t l1 = total_lines / (size_t)chunks;
  if (l1 > 0) {
    arm64_flush_lines(start, 0, l1, line, invalidate);
  }

  pthread_mutex_lock(&p->mu);
  while (p->done < p->n_threads) {
    pthread_cond_wait(&p->cv_done, &p->mu);
  }
  pthread_mutex_unlock(&p->mu);
}
#endif


bool flush_gpu_dirty_buffers(worker_t *w, uint32_t cid) {
#if defined(__aarch64__)
  if (w->profile.dma_coherent || w->gpu_dirty_count == 0 || !w->shm_base) return true;
  /* If any gpu_dirty buffer for cid also has a newer in-flight GPU write, drain first to avoid racing DMA. */
  bool need_drain = false;
  for (size_t i = 0; i < w->buffers_cap; i++) {
    vk_buffer_t *b = &w->buffers[i];
    if (b->active && b->gpu_dirty && b->inflight_write_refs > 0 && (cid == 0 || b->client_id == cid)) {
      need_drain = true;
      break;
    }
  }
  if (need_drain && !drain_all_inflight(w)) return false;
  for (size_t i = 0; i < w->buffers_cap; i++) {
    vk_buffer_t *b = &w->buffers[i];
    if (!b->active || !b->gpu_dirty) continue;
    if (cid != 0 && b->client_id != cid) continue;
    b->gpu_dirty = false;
    if (w->gpu_dirty_count > 0) w->gpu_dirty_count--;
    if (!b->pending_destroy && vk_buf_has_bar4(b) && (b->is_dmabuf || b->is_host_ptr)) {
      arm64_flush_poc_parallel(w, w->shm_base + b->shm_offset, (size_t)b->aligned_len, true);
    }
  }
#else
  (void)w;
  (void)cid;
#endif
  return true;
}


static bool alloc_offbar_buffer_slot(worker_t *w,
                                     uint32_t client_id,
                                     uint64_t req_len,
                                     uint64_t aligned_len,
                                     uint64_t resource_options,
                                     uint32_t out_cap,
                                     bool is_overflow_shared) {
  uint64_t max_priv = vk_max_private_buffer_length(w);
  if (aligned_len == 0ULL || (max_priv > 0ULL && aligned_len > max_priv)) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM,
                    is_overflow_shared ? "shared buffer exceeds GPU VRAM limit"
                                       : "private buffer exceeds GPU VRAM limit",
                    out_cap);
  }
  if (!vram_budget_allows(w, aligned_len) && w->slots_in_flight > 0) {
    if (!drain_all_inflight(w)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
      return false;
    }
  }
  if (!vram_budget_allows(w, aligned_len)) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "GPU VRAM memory quota exhausted", out_cap);
  }

  VkBuffer buf = VK_NULL_HANDLE;
  VkDeviceMemory mem = VK_NULL_HANDLE;
  void *mapped = NULL;
  bool mapped_is_cached = false;
  uint64_t vram_bytes = 0ULL;
  bool is_dev_local = false;
  bool alloc_ok = is_overflow_shared
                      ? alloc_overflow_shared_vk_buffer(w, aligned_len, &buf, &mem, &mapped,
                                                        &mapped_is_cached, &vram_bytes,
                                                        &is_dev_local)
                      : alloc_private_vk_buffer(w, aligned_len, &buf, &mem, &vram_bytes,
                                                &is_dev_local);
  if (!alloc_ok) {
    if (w->slots_in_flight > 0) {
      if (!drain_all_inflight(w)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        return false;
      }
      alloc_ok = is_overflow_shared
                     ? alloc_overflow_shared_vk_buffer(w, aligned_len, &buf, &mem, &mapped,
                                                       &mapped_is_cached, &vram_bytes,
                                                       &is_dev_local)
                     : alloc_private_vk_buffer(w, aligned_len, &buf, &mem, &vram_bytes,
                                               &is_dev_local);
      if (!alloc_ok) {
        return send_err(w->sock_fd, KMTL_ERR_NOMEM, "Vulkan device-memory buffer allocation failed", out_cap);
      }
    } else {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "Vulkan device-memory buffer allocation failed", out_cap);
    }
  }
  if (!vram_budget_allows(w, vram_bytes)) {
    if (mapped) vkUnmapMemory(w->device, mem);
    vkDestroyBuffer(w->device, buf, NULL);
    vkFreeMemory(w->device, mem, NULL);
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "GPU VRAM memory quota exhausted", out_cap);
  }
  if (!is_overflow_shared && !w->logged_priv_buf_mode) {
    w->logged_priv_buf_mode = true;
    fprintf(stderr, "kido-vk-worker: private buffer mode = %s (max_vram_mib=%llu)\n",
            is_dev_local ? "DEVICE_LOCAL VkDeviceMemory" : "HOST_VISIBLE VkDeviceMemory fallback",
            (unsigned long long)(w->max_vram_bytes >> 20));
  } else if (is_overflow_shared && !w->logged_overflow_buf_mode) {
    w->logged_overflow_buf_mode = true;
    fprintf(stderr, "kido-vk-worker: shared BAR4-overflow fallback = %s (max_vram_mib=%llu)\n",
            mapped ? "DEVICE_LOCAL+HOST_VISIBLE VkDeviceMemory (direct)"
                   : (is_dev_local ? "DEVICE_LOCAL VkDeviceMemory"
                                   : "HOST_VISIBLE VkDeviceMemory fallback"),
            (unsigned long long)(w->max_vram_bytes >> 20));
  }

  size_t idx = w->buffers_cap;
  for (size_t i = 0; i < w->buffers_cap; i++) {
    if (!w->buffers[i].active) { idx = i; break; }
  }
  if (idx == w->buffers_cap) {
    size_t ncap = 0u;
    vk_buffer_t *nb = (vk_buffer_t *)safe_grow_array(w->buffers, w->buffers_cap, 64u, sizeof(*nb), &ncap, true);
    if (!nb) {
      if (mapped) vkUnmapMemory(w->device, mem);
      vkDestroyBuffer(w->device, buf, NULL);
      vkFreeMemory(w->device, mem, NULL);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
    }
    for (size_t k = w->buffers_cap; k < ncap; k++) nb[k].dmabuf_fd = -1;
    w->buffers = nb;
    w->buffers_cap = ncap;
  }

  uint64_t handle = 0u;
  if (!alloc_handle(w, true, &handle)) {
    if (mapped) vkUnmapMemory(w->device, mem);
    vkDestroyBuffer(w->device, buf, NULL);
    vkFreeMemory(w->device, mem, NULL);
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "buffer handle space exhausted", out_cap);
  }
  vk_buffer_t *slot = &w->buffers[idx];
  memset(slot, 0, sizeof(*slot));
  slot->active = true;
  slot->handle = handle;
  slot->client_id = client_id;
  slot->resource_options = resource_options;
  slot->backing = KMTL_BACKING_PRIVATE_VRAM;
  slot->shm_offset = KMTL_SHM_OFFSET_NONE;
  slot->shm_len = 0ULL;
  slot->vram_bytes = vram_bytes;
  slot->aligned_len = aligned_len;
  slot->requested_len = req_len;
  slot->is_private = true;
  slot->needs_clear = true;
  slot->gpu_write_gen = 1ULL;
  slot->dmabuf_fd = -1;
  slot->buffer = buf;
  slot->memory = mem;
  slot->mapped = mapped;
  slot->mapped_is_cached = mapped_is_cached;
  w->private_buf_vram_bytes += vram_bytes;

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = handle;
  resp.arg0 = KMTL_SHM_OFFSET_NONE;
  resp.arg1 = aligned_len;
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

bool handle_write_buffer(worker_t *w,
                                const struct kmtl_req_hdr *req,
                                const uint8_t *in_payload,
                                uint32_t in_len,
                                uint32_t out_cap) {
  if (!has_client(w, req->client_id)) {
    return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
  }
  ptrdiff_t bidx = find_buffer_idx(w, req->handle, req->client_id);
  vk_buffer_t *b = (bidx >= 0) ? &w->buffers[bidx] : NULL;
  if (!b || b->pending_destroy) {
    return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown buffer handle", out_cap);
  }
  uint32_t sm = (uint32_t)((b->resource_options & KMTL_RESOURCE_STORAGE_MODE_MASK) >>
                           KMTL_RESOURCE_STORAGE_MODE_SHIFT);
  if (sm == KMTL_STORAGE_MODE_PRIVATE || sm == KMTL_STORAGE_MODE_MEMORYLESS) {
    return send_err(w->sock_fd, KMTL_ERR_PERM, "buffer is not CPU-writable", out_cap);
  }
  uint64_t offset = req->arg0;
  uint64_t len = req->arg1;
  if (len != (uint64_t)in_len || len > KMTL_MAX_IN_PAYLOAD ||
      offset > b->aligned_len || len > b->aligned_len - offset ||
      (len > 0ULL && !in_payload)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid write_buffer offset or length", out_cap);
  }
  if (len == 0ULL) {
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }
  if (w->deferred_cb_len > 0u) {
    if (!drain_all_inflight(w)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
      return false;
    }
  } else if (b->inflight_refs > 0u) {
    if (!drain_inflight_for_buf_any(w, (size_t)bidx)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
      return false;
    }
  }
  b = find_buffer(w, req->handle, req->client_id);
  if (!b || b->pending_destroy) {
    return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown buffer handle", out_cap);
  }
  if (vk_buf_has_bar4(b)) {
    if (w->shm_base && b->shm_offset != KMTL_SHM_OFFSET_NONE) {
      memcpy(w->shm_base + b->shm_offset + offset, in_payload, (size_t)len);
#if defined(__aarch64__)
      if (!w->profile.dma_coherent && (b->is_dmabuf || b->is_host_ptr)) {
        arm64_flush_poc_parallel(w, w->shm_base + b->shm_offset + offset, (size_t)len, false);
      }
#endif
    }
    if (b->mapped) {
      memcpy((uint8_t *)b->mapped + offset, in_payload, (size_t)len);
    }
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }
  if (b->mapped != NULL) {
    if (b->needs_clear) {
      if (offset > 0ULL || len < b->aligned_len) {
        memset(b->mapped, 0, (size_t)b->aligned_len);
      }
      b->needs_clear = false;
    }
    memcpy((uint8_t *)b->mapped + offset, in_payload, (size_t)len);
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  if (!w->xfer_staging_ptr || w->slot_staging_bytes == 0ULL) {
    return send_err(w->sock_fd, KMTL_ERR_IO, "staging buffer unavailable for write_buffer", out_cap);
  }
  bool need_gdma_sync = vk_buf_is_guest_dmabuf(b) && !w->profile.dma_coherent && b->dmabuf_fd >= 0;
  if (need_gdma_sync &&
      !kido_vk_dmabuf_prepare_gpu(&b->dmabuf_sync_st, false, b->dmabuf_fd, true,
                                  rb_dmabuf_sync_cb, NULL)) {
    return send_err(w->sock_fd, KMTL_ERR_IO, "DMA_BUF_SYNC_END failed before write_buffer", out_cap);
  }
  bool gpu_fatal = false;
  if (b->needs_clear && (offset > 0ULL || len < b->aligned_len)) {
    if (vk_buf_is_guest_dmabuf(b)) b->dmabuf_sync_st.gpu_written = true;
    if (!vk_aux_fill_buffer_zero(w, b->buffer, 0ULL, b->aligned_len, &gpu_fatal)) {
      if (need_gdma_sync && !gpu_fatal) {
        (void)kido_vk_dmabuf_finish_gpu_retire(&b->dmabuf_sync_st, false, b->dmabuf_fd, 0u, false,
                                               rb_dmabuf_sync_cb, NULL);
      }
      if (gpu_fatal) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "GPU zero-init failed before write_buffer", out_cap);
        return false;
      }
      return send_err(w->sock_fd, KMTL_ERR_IO, "zero-init failed before write_buffer", out_cap);
    }
    b->needs_clear = false;
  }

  uint64_t done = 0ULL;
  uint64_t max_touched = 0ULL;
  bool ok = true;
  while (done < len) {
    uint64_t chunk = len - done;
    if (chunk > w->slot_staging_bytes) chunk = w->slot_staging_bytes;
    memcpy(w->xfer_staging_ptr, in_payload + done, (size_t)chunk);
    if (chunk > max_touched) max_touched = chunk;
    if (vk_buf_is_guest_dmabuf(b)) b->dmabuf_sync_st.gpu_written = true;
    if (!vk_aux_xfer_buffer(w, b->buffer, offset + done, w->xfer_staging_buf, chunk, true,
                            &gpu_fatal)) {
      ok = false;
      break;
    }
    done += chunk;
  }
  if (max_touched > 0ULL &&
      ((!gpu_fatal && !w->aux_gpu_fault) || vkDeviceWaitIdle(w->device) == VK_SUCCESS)) {
    memset(w->xfer_staging_ptr, 0, (size_t)max_touched);
  }
  bool sync_start_ok = true;
  if (need_gdma_sync && ((!gpu_fatal && !w->aux_gpu_fault) || vkDeviceWaitIdle(w->device) == VK_SUCCESS)) {
    sync_start_ok = kido_vk_dmabuf_finish_gpu_retire(&b->dmabuf_sync_st, false, b->dmabuf_fd, 0u,
                                                     false, rb_dmabuf_sync_cb, NULL);
  }
  if (!ok || !sync_start_ok) {
    if (gpu_fatal || !sync_start_ok) {
      send_err(w->sock_fd, KMTL_ERR_GPU,
               !sync_start_ok ? "DMA_BUF_SYNC_START failed after write_buffer"
                              : "GPU transfer failed during write_buffer",
               out_cap);
      return false;
    }
    return send_err(w->sock_fd, KMTL_ERR_IO, "transfer failed during write_buffer", out_cap);
  }
  if (offset == 0ULL && len == b->aligned_len) {
    b->needs_clear = false;
  }
  worker_bump_sync_epoch(w);
  struct kmtl_resp_hdr resp = {0};
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

bool handle_read_buffer(worker_t *w,
                               const struct kmtl_req_hdr *req,
                               uint32_t out_cap) {
  if (!has_client(w, req->client_id)) {
    return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
  }
  ptrdiff_t bidx = find_buffer_idx(w, req->handle, req->client_id);
  vk_buffer_t *b = (bidx >= 0) ? &w->buffers[bidx] : NULL;
  if (!b || b->pending_destroy) {
    return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown buffer handle", out_cap);
  }
  uint32_t sm = (uint32_t)((b->resource_options & KMTL_RESOURCE_STORAGE_MODE_MASK) >>
                           KMTL_RESOURCE_STORAGE_MODE_SHIFT);
  if (sm == KMTL_STORAGE_MODE_PRIVATE || sm == KMTL_STORAGE_MODE_MEMORYLESS) {
    return send_err(w->sock_fd, KMTL_ERR_PERM, "buffer is not CPU-readable", out_cap);
  }
  uint64_t offset = req->arg0;
  uint64_t len = req->arg1;
  if (len > (uint64_t)out_cap || len > KMTL_MAX_OUT_PAYLOAD ||
      offset > b->aligned_len || len > b->aligned_len - offset) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid read_buffer offset or length", out_cap);
  }
  if (len == 0ULL) {
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }
  if (w->deferred_cb_len > 0u || b->deferred_write_refs > 0u) {
    if (!drain_all_inflight(w)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
      return false;
    }
  } else if (b->inflight_write_refs > 0u) {
    if (!drain_inflight_for_buf(w, (size_t)bidx)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
      return false;
    }
  }
  b = find_buffer(w, req->handle, req->client_id);
  if (!b || b->pending_destroy) {
    return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown buffer handle", out_cap);
  }
  uint8_t *tmp = (uint8_t *)malloc((size_t)len);
  if (!tmp) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM allocating read_buffer payload", out_cap);
  }
  if (vk_buf_has_bar4(b)) {
    if (b->gpu_dirty && !flush_gpu_dirty_buffers(w, req->client_id)) {
      free(tmp);
      send_err(w->sock_fd, KMTL_ERR_GPU, "failed flushing GPU-dirty buffer for read_buffer", out_cap);
      return false;
    }
    if (w->shm_base && b->shm_offset != KMTL_SHM_OFFSET_NONE) {
      memcpy(tmp, w->shm_base + b->shm_offset + offset, (size_t)len);
    } else if (b->mapped) {
      memcpy(tmp, (const uint8_t *)b->mapped + offset, (size_t)len);
    } else {
      memset(tmp, 0, (size_t)len);
    }
  } else if (b->needs_clear) {
    memset(tmp, 0, (size_t)len);
  } else if (b->mapped != NULL && b->mapped_is_cached) {
    memcpy(tmp, (const uint8_t *)b->mapped + offset, (size_t)len);
  } else {
    if (vk_buf_is_guest_dmabuf(b) &&
        !kido_vk_dmabuf_prepare_gpu(&b->dmabuf_sync_st, w->profile.dma_coherent, b->dmabuf_fd,
                                    false, rb_dmabuf_sync_cb, NULL)) {
      free(tmp);
      return send_err(w->sock_fd, KMTL_ERR_IO, "DMA_BUF_SYNC_END failed before read_buffer", out_cap);
    }
    bool gpu_fatal = false;
    bool rb_ok = vk_aux_readback_buffer_slice(w, b->buffer, offset, tmp, len, &gpu_fatal);
    if (!rb_ok) {
      free(tmp);
      if (gpu_fatal) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "GPU readback failed during read_buffer", out_cap);
        return false;
      }
      return send_err(w->sock_fd, KMTL_ERR_IO, "readback failed during read_buffer", out_cap);
    }
  }
  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  bool sent = send_resp(w->sock_fd, resp, tmp, (uint32_t)len, out_cap);
  free(tmp);
  return sent;
}

bool handle_diff_buffer(worker_t *w,
                               const struct kmtl_req_hdr *req,
                               const uint8_t *in_payload,
                               uint32_t in_len,
                               uint32_t out_cap) {
  if (!has_client(w, req->client_id)) {
    return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
  }
  ptrdiff_t bidx = find_buffer_idx(w, req->handle, req->client_id);
  vk_buffer_t *b = (bidx >= 0) ? &w->buffers[bidx] : NULL;
  if (!b || b->pending_destroy) {
    return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown buffer handle", out_cap);
  }
  uint32_t sm = (uint32_t)((b->resource_options & KMTL_RESOURCE_STORAGE_MODE_MASK) >>
                           KMTL_RESOURCE_STORAGE_MODE_SHIFT);
  if (sm == KMTL_STORAGE_MODE_PRIVATE || sm == KMTL_STORAGE_MODE_MEMORYLESS) {
    return send_err(w->sock_fd, KMTL_ERR_PERM, "buffer is not CPU-readable", out_cap);
  }
  if (!in_payload || in_len < sizeof(struct kmtl_buf_diff_req)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "truncated diff_buffer request", out_cap);
  }
  struct kmtl_buf_diff_req dreq;
  memcpy(&dreq, in_payload, sizeof(dreq));
  if (dreq.chunk_bytes != KMTL_BUF_HASH_CHUNK_BYTES ||
      dreq.offset > b->aligned_len || dreq.length > b->aligned_len - dreq.offset) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid diff_buffer range or chunk size", out_cap);
  }
  if (dreq.length == 0ULL) {
    if (dreq.chunk_count != 0u || in_len != sizeof(dreq)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid empty diff_buffer request", out_cap);
    }
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.arg0 = 0ULL;
    resp.arg1 = b->gpu_write_gen;
    return send_resp(w->sock_fd, resp, NULL, 0u, out_cap);
  }
  uint64_t expected_chunks =
      (dreq.length + (uint64_t)dreq.chunk_bytes - 1ULL) / (uint64_t)dreq.chunk_bytes;
  if (expected_chunks == 0ULL || expected_chunks > KMTL_BUF_DIFF_MAX_CHUNKS ||
      dreq.chunk_count != (uint32_t)expected_chunks) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid diff_buffer chunk count", out_cap);
  }
  uint64_t expected_in = (uint64_t)sizeof(dreq) + expected_chunks * sizeof(uint64_t);
  if (expected_in > KMTL_MAX_IN_PAYLOAD || (uint64_t)in_len != expected_in) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid diff_buffer payload length", out_cap);
  }
  uint64_t bitmap_bytes64 = (expected_chunks + 7ULL) / 8ULL;
  if (bitmap_bytes64 > (uint64_t)out_cap || bitmap_bytes64 > KMTL_MAX_OUT_PAYLOAD) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "diff_buffer output buffer too small", out_cap);
  }
  uint32_t bitmap_bytes = (uint32_t)bitmap_bytes64;

  if (w->deferred_cb_len > 0u || b->deferred_write_refs > 0u) {
    if (!drain_all_inflight(w)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
      return false;
    }
  } else if (b->inflight_write_refs > 0u) {
    if (!drain_inflight_for_buf(w, (size_t)bidx)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
      return false;
    }
  }
  b = find_buffer(w, req->handle, req->client_id);
  if (!b || b->pending_destroy) {
    return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown buffer handle", out_cap);
  }

  /* Zero-readback fast path when no GPU write occurred since the guest's last sync. */
  if (dreq.known_write_gen != 0ULL && b->gpu_write_gen == dreq.known_write_gen) {
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.arg0 = 0ULL;
    resp.arg1 = b->gpu_write_gen;
    return send_resp(w->sock_fd, resp, NULL, 0u, out_cap);
  }

  uint8_t *bitmap = (uint8_t *)calloc(bitmap_bytes, 1u);
  if (!bitmap) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM allocating diff_buffer bitmap", out_cap);
  }

  const uint8_t *exp_hashes = in_payload + sizeof(dreq);
  uint64_t dirty_count = 0ULL;

  if (vk_buf_has_bar4(b)) {
    if (b->gpu_dirty && !flush_gpu_dirty_buffers(w, req->client_id)) {
      free(bitmap);
      send_err(w->sock_fd, KMTL_ERR_GPU, "failed flushing GPU-dirty buffer for diff_buffer", out_cap);
      return false;
    }
    const uint8_t *src_base =
        (w->shm_base && b->shm_offset != KMTL_SHM_OFFSET_NONE)
            ? (w->shm_base + b->shm_offset)
            : (b->mapped ? (const uint8_t *)b->mapped : NULL);
    for (uint64_t ci = 0ULL; ci < expected_chunks; ci++) {
      uint64_t coff = ci * (uint64_t)KMTL_BUF_HASH_CHUNK_BYTES;
      uint64_t clen = dreq.length - coff;
      if (clen > (uint64_t)KMTL_BUF_HASH_CHUNK_BYTES) clen = (uint64_t)KMTL_BUF_HASH_CHUNK_BYTES;
      uint64_t exp_h = 0ULL;
      memcpy(&exp_h, exp_hashes + ci * sizeof(uint64_t), sizeof(exp_h));
      uint64_t cur_h = src_base ? vk_chunk_hash64(src_base + dreq.offset + coff, (size_t)clen)
                                : vk_zero_chunk_hash64((size_t)clen);
      if (cur_h != exp_h) {
        bitmap[ci >> 3] |= (uint8_t)(1u << (ci & 7u));
        dirty_count++;
      }
    }
  } else if (b->needs_clear) {
    for (uint64_t ci = 0ULL; ci < expected_chunks; ci++) {
      uint64_t coff = ci * (uint64_t)KMTL_BUF_HASH_CHUNK_BYTES;
      uint64_t clen = dreq.length - coff;
      if (clen > (uint64_t)KMTL_BUF_HASH_CHUNK_BYTES) clen = (uint64_t)KMTL_BUF_HASH_CHUNK_BYTES;
      uint64_t exp_h = 0ULL;
      memcpy(&exp_h, exp_hashes + ci * sizeof(uint64_t), sizeof(exp_h));
      if (vk_zero_chunk_hash64((size_t)clen) != exp_h) {
        bitmap[ci >> 3] |= (uint8_t)(1u << (ci & 7u));
        dirty_count++;
      }
    }
  } else if (b->mapped != NULL && b->mapped_is_cached) {
    const uint8_t *src_base = (const uint8_t *)b->mapped;
    for (uint64_t ci = 0ULL; ci < expected_chunks; ci++) {
      uint64_t coff = ci * (uint64_t)KMTL_BUF_HASH_CHUNK_BYTES;
      uint64_t clen = dreq.length - coff;
      if (clen > (uint64_t)KMTL_BUF_HASH_CHUNK_BYTES) clen = (uint64_t)KMTL_BUF_HASH_CHUNK_BYTES;
      uint64_t exp_h = 0ULL;
      memcpy(&exp_h, exp_hashes + ci * sizeof(uint64_t), sizeof(exp_h));
      uint64_t cur_h = vk_chunk_hash64(src_base + dreq.offset + coff, (size_t)clen);
      if (cur_h != exp_h) {
        bitmap[ci >> 3] |= (uint8_t)(1u << (ci & 7u));
        dirty_count++;
      }
    }
  } else {
    if (!w->xfer_staging_ptr || w->slot_staging_bytes < (uint64_t)KMTL_BUF_HASH_CHUNK_BYTES) {
      free(bitmap);
      return send_err(w->sock_fd, KMTL_ERR_IO, "staging buffer unavailable for diff_buffer", out_cap);
    }
    if (vk_buf_is_guest_dmabuf(b) &&
        !kido_vk_dmabuf_prepare_gpu(&b->dmabuf_sync_st, w->profile.dma_coherent, b->dmabuf_fd,
                                    false, rb_dmabuf_sync_cb, NULL)) {
      free(bitmap);
      return send_err(w->sock_fd, KMTL_ERR_IO, "DMA_BUF_SYNC_END failed before diff_buffer", out_cap);
    }
    uint64_t slab_bytes =
        (w->slot_staging_bytes / (uint64_t)KMTL_BUF_HASH_CHUNK_BYTES) *
        (uint64_t)KMTL_BUF_HASH_CHUNK_BYTES;
    uint64_t done = 0ULL;
    uint64_t max_touched = 0ULL;
    uint64_t ci = 0ULL;
    bool gpu_fatal = false;
    bool ok = true;
    while (done < dreq.length) {
      uint64_t step = dreq.length - done;
      if (step > slab_bytes) step = slab_bytes;
      if (!vk_aux_xfer_buffer(w, b->buffer, dreq.offset + done, w->xfer_staging_buf, step, false,
                              &gpu_fatal)) {
        ok = false;
        break;
      }
      if (step > max_touched) max_touched = step;
      uint64_t sub = 0ULL;
      while (sub < step) {
        uint64_t clen = step - sub;
        if (clen > (uint64_t)KMTL_BUF_HASH_CHUNK_BYTES) clen = (uint64_t)KMTL_BUF_HASH_CHUNK_BYTES;
        uint64_t exp_h = 0ULL;
        memcpy(&exp_h, exp_hashes + ci * sizeof(uint64_t), sizeof(exp_h));
        uint64_t cur_h = vk_chunk_hash64(w->xfer_staging_ptr + sub, (size_t)clen);
        if (cur_h != exp_h) {
          bitmap[ci >> 3] |= (uint8_t)(1u << (ci & 7u));
          dirty_count++;
        }
        sub += clen;
        ci++;
      }
      done += step;
    }
    if (max_touched > 0ULL &&
        ((!gpu_fatal && !w->aux_gpu_fault) || vkDeviceWaitIdle(w->device) == VK_SUCCESS)) {
      memset(w->xfer_staging_ptr, 0, (size_t)max_touched);
    }
    if (!ok) {
      free(bitmap);
      if (gpu_fatal) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "GPU readback failed during diff_buffer", out_cap);
        return false;
      }
      return send_err(w->sock_fd, KMTL_ERR_IO, "readback failed during diff_buffer", out_cap);
    }
  }

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.arg0 = dirty_count;
  resp.arg1 = b->gpu_write_gen;
  bool sent = send_resp(w->sock_fd, resp, dirty_count > 0ULL ? bitmap : NULL,
                        dirty_count > 0ULL ? bitmap_bytes : 0u, out_cap);
  free(bitmap);
  return sent;
}


bool handle_create_buffer(worker_t *w,
                          const struct kmtl_req_hdr *req,
                          uint32_t out_cap) {
  if (!has_client(w, req->client_id)) return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
  if (!poll_retire_completed(w)) {
    send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
    return false;
  }
  if (w->max_buffers_per_client > 0) {
    if (count_client_buffers(w, req->client_id) >= w->max_buffers_per_client && w->slots_in_flight > 0) {
      if (!drain_all_inflight(w)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        return false;
      }
    }
    if (count_client_buffers(w, req->client_id) >= w->max_buffers_per_client) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "buffer handle limit reached", out_cap);
    }
  }
  uint64_t req_len = req->arg0 ? req->arg0 : 1;
  uint64_t aligned_len = align_up(req_len, w->host_page_size);
  uint32_t storage_mode = (uint32_t)((req->arg1 & KMTL_RESOURCE_STORAGE_MODE_MASK) >>
                                     KMTL_RESOURCE_STORAGE_MODE_SHIFT);
  bool is_private = (storage_mode == KMTL_STORAGE_MODE_PRIVATE);

  if (is_private) {
    return alloc_offbar_buffer_slot(w, req->client_id, req_len, aligned_len, req->arg1, out_cap, false);
  }

  if (aligned_len == 0ULL) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "buffer exceeds GPU memory limit", out_cap);
  }
  uint64_t shm_off = 0ULL;
  uint64_t shm_len = aligned_len;
  bool alloc_ok = false;
  if (aligned_len <= w->shm_size && aligned_len <= w->props.limits.maxStorageBufferRange) {
    uint64_t buf_align = w->host_page_size;
    if (w->buf_tier == KMTL_BUF_TIER_HOST_PTR) {
      uint64_t hp_a = kido_vk_zc_host_ptr_eff_align(w->host_page_size, w->host_ptr_align);
      if (hp_a > buf_align) buf_align = hp_a;
    }
    shm_len = align_up(aligned_len, buf_align);
    if (shm_len == 0 || shm_len > w->shm_size) shm_len = aligned_len;
    bool can_zero_copy = (w->buf_tier != KMTL_BUF_TIER_STAGING);
    if (w->buf_extra_pad > 0 && can_zero_copy && w->buf_extra_pad < w->shm_size &&
        aligned_len <= w->shm_size - w->buf_extra_pad) {
      uint64_t padded = align_up(aligned_len + w->buf_extra_pad, buf_align);
      if (padded != 0 && padded <= w->shm_size) {
        shm_len = padded;
      }
    }
    if ((w->used_bytes > w->shm_size - shm_len || !vram_budget_allows(w, shm_len)) &&
        w->slots_in_flight > 0) {
      if (!drain_all_inflight(w)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        return false;
      }
    }
    bool fits_shm = (w->used_bytes <= w->shm_size - shm_len && vram_budget_allows(w, shm_len));
    if (!fits_shm && shm_len > aligned_len &&
        w->used_bytes <= w->shm_size - aligned_len && vram_budget_allows(w, aligned_len)) {
      shm_len = aligned_len;
      fits_shm = true;
    }
    if (fits_shm) {
      alloc_ok = kmtl_shm_alloc(&w->shm_alloc, shm_len, &shm_off);
      if (!alloc_ok && w->slots_in_flight > 0) {
        /* Reclaim SHM pinned by pending-destroy buffers from in-flight command buffers. */
        if (!drain_all_inflight(w)) {
          send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
          return false;
        }
        alloc_ok = kmtl_shm_alloc(&w->shm_alloc, shm_len, &shm_off);
      }
      if (!alloc_ok && shm_len > aligned_len && w->used_bytes <= w->shm_size - aligned_len &&
          vram_budget_allows(w, aligned_len) &&
          kmtl_shm_alloc(&w->shm_alloc, aligned_len, &shm_off)) {
        shm_len = aligned_len;
        alloc_ok = true;
      }
    }
  }
  if (!alloc_ok) {
    vk_client_t *cl = find_client(w, req->client_id);
    if (!cl || (cl->client_caps & KMTL_CLIENT_CAP_SHARED_OVERFLOW) == 0ULL) {
      return send_err(w->sock_fd, KMTL_ERR_NOSPC, "GPU SHM aperture exhausted", out_cap);
    }
    /* BAR4 SHM window is full, fragmented, or smaller than request: spill Shared/Managed
     * buffer into host VkDeviceMemory (KMTL_SHM_OFFSET_NONE) under w->max_vram_bytes. */
    return alloc_offbar_buffer_slot(w, req->client_id, req_len, aligned_len, req->arg1, out_cap, true);
  }

  if (w->shm_base) memset(w->shm_base + shm_off, 0, (size_t)shm_len);

  VkBuffer buf = VK_NULL_HANDLE;
  VkDeviceMemory mem = VK_NULL_HANDLE;
  void *mapped = NULL;
  int dmabuf_fd = -1;
  /* Strictly honor the probed w->buf_tier; never upgrade to an unprobed zero-copy path. */
  bool is_dmabuf = false;
  bool is_host_ptr = false;
  if (w->buf_tier == KMTL_BUF_TIER_DMABUF) {
    uint64_t need_shm_len = 0;
    is_dmabuf = try_alloc_dmabuf_vk_buffer(w, shm_off, aligned_len, shm_len, &buf, &mem,
                                           &dmabuf_fd, &need_shm_len);
    if (!is_dmabuf && need_shm_len > shm_len) {
      /* Driver required more tail padding than pre-probed (e.g. Broadcom v3dv +256B TMU pad).
         First try re-allocating a contiguous padded SHM range; if SHM is tight, fall back to
         UDMABUF_CREATE_LIST with an isolated zero guard memfd so exact page multiples stay zero-copy. */
      if (need_shm_len <= w->shm_size && w->used_bytes <= w->shm_size - need_shm_len &&
          vram_budget_allows(w, need_shm_len)) {
        kmtl_shm_free(&w->shm_alloc, shm_off, shm_len);
        uint64_t retry_off = 0;
        if (kmtl_shm_alloc(&w->shm_alloc, need_shm_len, &retry_off)) {
          shm_off = retry_off;
          shm_len = need_shm_len;
          if (w->shm_base) memset(w->shm_base + shm_off, 0, (size_t)shm_len);
        } else {
          /* Reclaim original slice if padded re-alloc fragmented. */
          if (!kmtl_shm_alloc(&w->shm_alloc, shm_len, &shm_off)) {
            return send_err(w->sock_fd, KMTL_ERR_NOSPC, "GPU SHM aperture fragmented", out_cap);
          }
        }
      }
      is_dmabuf = try_alloc_dmabuf_vk_buffer(w, shm_off, aligned_len, shm_len, &buf, &mem,
                                             &dmabuf_fd, NULL);
    }
  } else if (w->buf_tier == KMTL_BUF_TIER_HOST_PTR) {
    is_host_ptr = try_alloc_host_ptr_vk_buffer(w, shm_off, aligned_len, shm_len, &buf, &mem);
  }
  if (!is_dmabuf && !is_host_ptr) {
    if (!alloc_host_visible_vk_buffer(w, aligned_len, &buf, &mem, &mapped)) {
      kmtl_shm_free(&w->shm_alloc, shm_off, shm_len);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "Vulkan buffer allocation failed", out_cap);
    }
  }
#if defined(__aarch64__)
  else if (!w->profile.dma_coherent && w->shm_base) {
    /* Host memset(0) does not mark KVM Stage-2 dirty pages; publish zeroed pages to PoC once. */
    arm64_flush_poc_parallel(w, w->shm_base + shm_off, (size_t)shm_len, true);
  }
#endif
  if (!w->logged_buf_mode) {
    w->logged_buf_mode = true;
    fprintf(stderr, "kido-vk-worker: buffer mode = %s (dma_coherent=%d)\n",
            is_dmabuf      ? "ZERO-COPY udmabuf + VK_EXT_external_memory_dma_buf"
            : is_host_ptr  ? "ZERO-COPY VK_EXT_external_memory_host"
                           : "HOST_VISIBLE | HOST_COHERENT sync",
            w->profile.dma_coherent ? 1 : 0);
  }

  size_t idx = w->buffers_cap;
  for (size_t i = 0; i < w->buffers_cap; i++) {
    if (!w->buffers[i].active) { idx = i; break; }
  }
  if (idx == w->buffers_cap) {
    size_t ncap = 0u;
    vk_buffer_t *nb = (vk_buffer_t *)safe_grow_array(w->buffers, w->buffers_cap, 64u, sizeof(*nb), &ncap, true);
    if (!nb) {
      if (mapped) vkUnmapMemory(w->device, mem);
      vkDestroyBuffer(w->device, buf, NULL);
      vkFreeMemory(w->device, mem, NULL);
      if (dmabuf_fd >= 0) close(dmabuf_fd);
      kmtl_shm_free(&w->shm_alloc, shm_off, shm_len);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
    }
    for (size_t k = w->buffers_cap; k < ncap; k++) nb[k].dmabuf_fd = -1;
    w->buffers = nb;
    w->buffers_cap = ncap;
  }

  uint64_t handle = 0u;
  if (!alloc_handle(w, true, &handle)) {
    if (mapped) vkUnmapMemory(w->device, mem);
    vkDestroyBuffer(w->device, buf, NULL);
    vkFreeMemory(w->device, mem, NULL);
    if (dmabuf_fd >= 0) close(dmabuf_fd);
    kmtl_shm_free(&w->shm_alloc, shm_off, shm_len);
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "buffer handle space exhausted", out_cap);
  }
  vk_buffer_t *slot = &w->buffers[idx];
  memset(slot, 0, sizeof(*slot));
  slot->active = true;
  slot->pending_destroy = false;
  slot->handle = handle;
  slot->client_id = req->client_id;
  slot->resource_options = req->arg1;
  slot->backing = KMTL_BACKING_BAR4;
  slot->shm_offset = shm_off;
  slot->shm_len = shm_len;
  slot->aligned_len = aligned_len;
  slot->requested_len = req_len;
  slot->is_dmabuf = is_dmabuf;
  slot->is_host_ptr = is_host_ptr;
  slot->dmabuf_fd = dmabuf_fd;
  slot->inflight_refs = 0;
  slot->inflight_write_refs = 0;
  slot->deferred_write_refs = 0;
  slot->gpu_write_gen = 1ULL;
  slot->buffer = buf;
  slot->memory = mem;
  slot->mapped = mapped;
  w->used_bytes += shm_len;

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = handle;
  resp.arg0 = shm_off;
  resp.arg1 = aligned_len;
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

bool handle_create_buffer_guest_pages(worker_t *w,
                                      const struct kmtl_req_hdr *req,
                                      const uint8_t *in_payload,
                                      uint32_t in_len,
                                      uint32_t out_cap,
                                      int *passed_fd) {
  vk_client_t *cl = find_client(w, req->client_id);
  if (!cl) return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
  if ((cl->client_caps & KMTL_CLIENT_CAP_GUEST_DMABUF) == 0ULL ||
      !w->has_dmabuf_ext || !w->pfn_get_mem_fd_props ||
      getenv("KIDO_VK_NO_DMABUF") != NULL) {
    return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "guest-pages dmabuf unsupported", out_cap);
  }
  if (!passed_fd || *passed_fd < 0) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "missing guest-pages dmabuf fd", out_cap);
  }
  if (!in_payload || in_len < sizeof(struct kmtl_create_buffer_guest_pages_req)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "truncated guest-pages buffer request", out_cap);
  }
  if (!poll_retire_completed(w)) {
    send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
    return false;
  }
  if (w->max_buffers_per_client > 0) {
    if (count_client_buffers(w, req->client_id) >= w->max_buffers_per_client && w->slots_in_flight > 0) {
      if (!drain_all_inflight(w)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        return false;
      }
    }
    if (count_client_buffers(w, req->client_id) >= w->max_buffers_per_client) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "buffer handle limit reached", out_cap);
    }
  }

  struct kmtl_create_buffer_guest_pages_req greq;
  memcpy(&greq, in_payload, sizeof(greq));
  uint32_t storage_mode = (uint32_t)((greq.options & KMTL_RESOURCE_STORAGE_MODE_MASK) >>
                                     KMTL_RESOURCE_STORAGE_MODE_SHIFT);
  if (greq.reserved != 0u || greq.length == 0ULL ||
      (greq.page_size != 4096u && greq.page_size != 16384u) ||
      greq.page_offset >= greq.page_size ||
      storage_mode == KMTL_STORAGE_MODE_PRIVATE ||
      storage_mode == KMTL_STORAGE_MODE_MEMORYLESS) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid guest-pages buffer descriptor", out_cap);
  }

  uint64_t mapped_bytes = req->arg0;
  uint64_t guard_bytes = req->arg1;
  if (mapped_bytes == 0ULL ||
      greq.length > UINT64_MAX - (uint64_t)greq.page_offset ||
      mapped_bytes < (uint64_t)greq.page_offset + greq.length ||
      guard_bytes > UINT64_MAX - mapped_bytes) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid guest-pages dmabuf size", out_cap);
  }
  uint64_t alloc_size = mapped_bytes + guard_bytes;
  uint64_t buf_size = mapped_bytes - (uint64_t)greq.page_offset;
  if (buf_size == 0ULL ||
      (w->props.limits.maxStorageBufferRange > 0u &&
       buf_size > (uint64_t)w->props.limits.maxStorageBufferRange) ||
      (w->max_mem_alloc_size > 0ULL && alloc_size > w->max_mem_alloc_size)) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "guest-pages buffer exceeds Vulkan limits", out_cap);
  }

  VkExternalMemoryBufferCreateInfo ext_bci = {
      .sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO,
      .handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT,
  };
  VkBufferUsageFlags buf_usage =
      VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
      VK_BUFFER_USAGE_TRANSFER_DST_BIT | VK_BUFFER_USAGE_INDIRECT_BUFFER_BIT |
      VK_BUFFER_USAGE_VERTEX_BUFFER_BIT | VK_BUFFER_USAGE_INDEX_BUFFER_BIT |
      VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT;
  if (w->has_raytracing) {
    buf_usage |= VK_BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT |
                 VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_BUILD_INPUT_READ_ONLY_BIT_KHR;
  }
  VkBufferCreateInfo bci = {
      .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
      .pNext = &ext_bci,
      .size = buf_size,
      .usage = buf_usage,
      .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
  };
  VkBuffer buf = VK_NULL_HANDLE;
  if (vkCreateBuffer(w->device, &bci, NULL, &buf) != VK_SUCCESS) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "vkCreateBuffer failed for guest-pages dmabuf", out_cap);
  }

  VkMemoryRequirements mr;
  vkGetBufferMemoryRequirements(w->device, buf, &mr);
  if ((mr.alignment > 0ULL && ((uint64_t)greq.page_offset % mr.alignment) != 0ULL) ||
      mr.size > alloc_size - (uint64_t)greq.page_offset) {
    vkDestroyBuffer(w->device, buf, NULL);
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "guest-pages dmabuf alignment or tail guard mismatch", out_cap);
  }

  int dfd = *passed_fd;
  VkMemoryFdPropertiesKHR fd_props = {.sType = VK_STRUCTURE_TYPE_MEMORY_FD_PROPERTIES_KHR};
  if (w->pfn_get_mem_fd_props(w->device, VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT, dfd, &fd_props) !=
      VK_SUCCESS) {
    vkDestroyBuffer(w->device, buf, NULL);
    return send_err(w->sock_fd, KMTL_ERR_IO, "vkGetMemoryFdPropertiesKHR failed for guest-pages dmabuf", out_cap);
  }

  uint32_t valid_bits = mr.memoryTypeBits & fd_props.memoryTypeBits;
  int mtype = find_memory_type(&w->mem_props, valid_bits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
  if (mtype < 0) mtype = find_memory_type(&w->mem_props, valid_bits, 0);
  if (mtype < 0) {
    vkDestroyBuffer(w->device, buf, NULL);
    return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "no compatible Vulkan memory type for guest-pages dmabuf", out_cap);
  }

  int sync_fd = -1;
  if (!w->profile.dma_coherent) {
    sync_fd = fcntl(dfd, F_DUPFD_CLOEXEC, 0);
    if (sync_fd < 0) {
      vkDestroyBuffer(w->device, buf, NULL);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "failed duping dmabuf sync fd", out_cap);
    }
  }

  VkMemoryAllocateFlagsInfo afi = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_FLAGS_INFO,
      .flags = VK_MEMORY_ALLOCATE_DEVICE_ADDRESS_BIT,
  };
  VkMemoryDedicatedAllocateInfo ded = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO,
      .pNext = w->has_raytracing ? &afi : NULL,
      .buffer = (greq.page_offset == 0u) ? buf : VK_NULL_HANDLE,
  };
  VkImportMemoryFdInfoKHR imp = {
      .sType = VK_STRUCTURE_TYPE_IMPORT_MEMORY_FD_INFO_KHR,
      .pNext = (greq.page_offset == 0u) ? (void *)&ded : (w->has_raytracing ? (void *)&afi : NULL),
      .handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT,
      .fd = dfd,
  };
  VkMemoryAllocateInfo mai = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
      .pNext = &imp,
      .allocationSize = alloc_size,
      .memoryTypeIndex = (uint32_t)mtype,
  };
  VkDeviceMemory mem = VK_NULL_HANDLE;
  if (vkAllocateMemory(w->device, &mai, NULL, &mem) != VK_SUCCESS) {
    if (sync_fd >= 0) close(sync_fd);
    vkDestroyBuffer(w->device, buf, NULL);
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "vkAllocateMemory dmabuf import failed", out_cap);
  }
  /* Vulkan took ownership of dfd on successful import. */
  *passed_fd = -1;

  if (vkBindBufferMemory(w->device, buf, mem, (VkDeviceSize)greq.page_offset) != VK_SUCCESS) {
    vkFreeMemory(w->device, mem, NULL);
    vkDestroyBuffer(w->device, buf, NULL);
    if (sync_fd >= 0) close(sync_fd);
    return send_err(w->sock_fd, KMTL_ERR_IO, "vkBindBufferMemory failed for guest-pages dmabuf", out_cap);
  }

  /* On non-coherent GPUs (e.g. Broadcom V3D), open the CPU access bracket immediately
     after import so the first DMA_BUF_SYNC_END before Round 0 GPU submit flushes caches. */
  kido_vk_dmabuf_sync_state_t dmabuf_sync_st;
  if (!kido_vk_dmabuf_init_open(&dmabuf_sync_st, w->profile.needs_dmabuf_init_sync, sync_fd,
                                rb_dmabuf_sync_cb, NULL)) {
    vkDestroyBuffer(w->device, buf, NULL);
    vkFreeMemory(w->device, mem, NULL);
    if (sync_fd >= 0) close(sync_fd);
    return send_err(w->sock_fd, KMTL_ERR_IO, "initial DMA_BUF_SYNC_START failed", out_cap);
  }

  size_t idx = w->buffers_cap;
  for (size_t i = 0; i < w->buffers_cap; i++) {
    if (!w->buffers[i].active) { idx = i; break; }
  }
  if (idx == w->buffers_cap) {
    size_t ncap = 0u;
    vk_buffer_t *nb = (vk_buffer_t *)safe_grow_array(w->buffers, w->buffers_cap, 64u, sizeof(*nb), &ncap, true);
    if (!nb) {
      vkDestroyBuffer(w->device, buf, NULL);
      vkFreeMemory(w->device, mem, NULL);
      if (sync_fd >= 0) close(sync_fd);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
    }
    for (size_t k = w->buffers_cap; k < ncap; k++) nb[k].dmabuf_fd = -1;
    w->buffers = nb;
    w->buffers_cap = ncap;
  }

  uint64_t handle = 0u;
  if (!alloc_handle(w, true, &handle)) {
    vkDestroyBuffer(w->device, buf, NULL);
    vkFreeMemory(w->device, mem, NULL);
    if (sync_fd >= 0) close(sync_fd);
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "buffer handle space exhausted", out_cap);
  }

  vk_buffer_t *slot = &w->buffers[idx];
  memset(slot, 0, sizeof(*slot));
  slot->active = true;
  slot->pending_destroy = false;
  slot->handle = handle;
  slot->client_id = req->client_id;
  slot->resource_options = greq.options;
  slot->backing = KMTL_BACKING_GUEST_DMABUF;
  slot->guest_page_offset = greq.page_offset;
  slot->guest_mapped_bytes = mapped_bytes;
  slot->shm_offset = KMTL_SHM_OFFSET_NONE;
  slot->shm_len = 0ULL;
  slot->vram_bytes = 0ULL;
  slot->aligned_len = buf_size;
  slot->requested_len = greq.length;
  slot->is_private = false;
  slot->is_dmabuf = true;
  slot->dmabuf_sync_st = dmabuf_sync_st;
  slot->dmabuf_fd = sync_fd;
  slot->gpu_write_gen = 1ULL;
  slot->buffer = buf;
  slot->memory = mem;
  slot->mapped = NULL;

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = handle;
  resp.arg0 = KMTL_SHM_OFFSET_NONE;
  resp.arg1 = buf_size;
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

bool handle_destroy_buffer(worker_t *w,
                           const struct kmtl_req_hdr *req,
                           uint32_t out_cap) {
  ptrdiff_t bidx = find_buffer_idx(w, req->handle, req->client_id);
  vk_buffer_t *b = (bidx >= 0) ? &w->buffers[bidx] : NULL;
  if (!b) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown buffer handle", out_cap);
  if (vk_buf_is_guest_dmabuf(b) && (b->inflight_refs > 0u || w->deferred_cb_len > 0u)) {
    /* Guest kernel unpins IOMemoryDescriptor immediately upon DESTROY_BUFFER reply;
       retire in-flight GPU fences referencing this buffer before dropping dmabuf handles. */
    bool ok = (w->deferred_cb_len > 0u) ? drain_all_inflight(w)
                                        : drain_inflight_for_buf_any(w, (size_t)bidx);
    if (!ok) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
      return false;
    }
    b = find_buffer(w, req->handle, req->client_id);
    if (!b) {
      struct kmtl_resp_hdr resp = {0};
      return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
    }
  }
  destroy_buffer_slot(w, b);
  struct kmtl_resp_hdr resp = {0};
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}
