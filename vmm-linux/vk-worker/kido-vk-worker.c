/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "vk_worker_internal.h"

bool read_full(int fd, void *buf, size_t n) {
  uint8_t *p = (uint8_t *)buf;
  size_t done = 0;
  while (done < n) {
    ssize_t r = read(fd, p + done, n - done);
    if (r < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (r == 0) return false;
    done += (size_t)r;
  }
  return true;
}


bool read_full_incremental(int fd, size_t total_len, uint64_t timeout_ms, uint8_t **out_buf) {
  *out_buf = NULL;
  if (total_len == 0u) return true;
  bool has_deadline = (timeout_ms > 0ULL);
  uint64_t deadline = 0ULL;
  if (has_deadline) {
    uint64_t now = monotonic_ns();
    uint64_t add = (timeout_ms > UINT64_MAX / 1000000ULL) ? UINT64_MAX : (timeout_ms * 1000000ULL);
    deadline = (add > UINT64_MAX - now) ? UINT64_MAX : (now + add);
  }
  size_t cap = (total_len < KMTL_RPC_INIT_READ_CAP) ? total_len : (size_t)KMTL_RPC_INIT_READ_CAP;
  uint8_t *buf = (uint8_t *)malloc(cap);
  if (!buf) return false;
  size_t done = 0u;
  while (done < total_len) {
    if (has_deadline) {
      uint64_t now = monotonic_ns();
      if (now >= deadline) {
        free(buf);
        return false;
      }
      uint64_t rem_ms = (deadline - now) / 1000000ULL;
      int wait_ms = (rem_ms > (uint64_t)INT_MAX) ? INT_MAX : (int)rem_ms;
      if (wait_ms < 1) wait_ms = 1;
      struct pollfd pfd = {.fd = fd, .events = POLLIN};
      int pr = poll(&pfd, 1, wait_ms);
      if (pr < 0) {
        if (errno == EINTR) continue;
        free(buf);
        return false;
      }
      if (pr == 0) {
        if (monotonic_ns() >= deadline) {
          free(buf);
          return false;
        }
        continue;
      }
    }
    if (done == cap) {
      size_t ncap = (cap > SIZE_MAX / 2u) ? total_len : (cap * 2u);
      if (ncap > total_len) ncap = total_len;
      uint8_t *nb = (uint8_t *)realloc(buf, ncap);
      if (!nb) {
        free(buf);
        return false;
      }
      buf = nb;
      cap = ncap;
    }
    ssize_t r = read(fd, buf + done, cap - done);
    if (r < 0) {
      if (errno == EINTR) continue;
      free(buf);
      return false;
    }
    if (r == 0) {
      free(buf);
      return false;
    }
    done += (size_t)r;
  }
  *out_buf = buf;
  return true;
}

bool pread_full(int fd, void *buf, size_t n, uint64_t off) {
  uint8_t *p = (uint8_t *)buf;
  size_t done = 0u;
  while (done < n) {
    if (done > (uint64_t)INT64_MAX || off > (uint64_t)INT64_MAX - done) return false;
    ssize_t r = pread(fd, p + done, n - done, (off_t)(off + done));
    if (r < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (r == 0) return false;
    done += (size_t)r;
  }
  return true;
}

void *safe_grow_array(void *ptr, size_t cur_cap, size_t init_cap, size_t elem_sz,
                             size_t *out_ncap, bool zero_tail) {
  if (elem_sz == 0u || !out_ncap) return NULL;
  if (cur_cap > SIZE_MAX / 2u) return NULL;
  size_t ncap = cur_cap ? (cur_cap * 2u) : init_cap;
  if (ncap <= cur_cap || ncap > SIZE_MAX / elem_sz) return NULL;
  void *np = realloc(ptr, ncap * elem_sz);
  if (!np) return NULL;
  if (zero_tail) {
    memset((uint8_t *)np + cur_cap * elem_sz, 0, (ncap - cur_cap) * elem_sz);
  }
  *out_ncap = ncap;
  return np;
}


bool handle_in_use(const worker_t *w, uint64_t h) {
  if (h == 0u) return true;
  for (size_t i = 0; i < w->buffers_cap; i++)
    if (w->buffers[i].active && w->buffers[i].handle == h) return true;
  for (size_t i = 0; i < w->libraries_cap; i++)
    if (w->libraries[i].active && w->libraries[i].handle == h) return true;
  for (size_t i = 0; i < w->functions_cap; i++)
    if (w->functions[i].active && w->functions[i].handle == h) return true;
  for (size_t i = 0; i < w->pipelines_cap; i++)
    if (w->pipelines[i].active && w->pipelines[i].handle == h) return true;
  for (size_t i = 0; i < w->queues_cap; i++)
    if (w->queues[i].active && w->queues[i].handle == h) return true;
  for (size_t i = 0; i < w->textures_cap; i++)
    if (w->textures[i].active && w->textures[i].handle == h) return true;
  for (size_t i = 0; i < w->samplers_cap; i++)
    if (w->samplers[i].active && w->samplers[i].handle == h) return true;
  for (size_t i = 0; i < w->depth_stencils_cap; i++)
    if (w->depth_stencils[i].active && w->depth_stencils[i].handle == h) return true;
  for (size_t i = 0; i < w->render_pipelines_cap; i++)
    if (w->render_pipelines[i].active && w->render_pipelines[i].handle == h) return true;
  for (size_t i = 0; i < w->accel_structs_cap; i++)
    if (w->accel_structs[i].active && w->accel_structs[i].handle == h) return true;
  if (w->surfaces_init && kmtl_surface_find((kmtl_surface_table_t *)&w->surfaces, h, 0u) != NULL) {
    return true;
  }
  return false;
}

bool alloc_handle(worker_t *w, bool require_buf_tag_safe, uint64_t *out_handle) {
  if (!w || !out_handle) return false;
  const uint64_t buf_limit = (uint64_t)(KMTL_PTR_TAG_BYTES - 1u);
  const uint64_t gen_limit = UINT64_MAX - 2ULL;
  if (w->next_handle == 0ULL) w->next_handle = 1ULL;
  if (w->next_buf_handle == 0ULL) w->next_buf_handle = 1ULL;

  if (!require_buf_tag_safe) {
    if (!w->handles_wrapped && w->next_handle <= gen_limit) {
      uint64_t cand = w->next_handle;
      w->next_handle = (cand >= gen_limit) ? 1ULL : (cand + 1ULL);
      if (w->next_handle == 1ULL) w->handles_wrapped = true;
      *out_handle = cand;
      return true;
    }
    for (uint32_t probe = 0; probe < 4096u; probe++) {
      uint64_t cand = w->next_handle;
      if (cand == 0ULL || cand > gen_limit) {
        cand = 1ULL;
        w->handles_wrapped = true;
      }
      w->next_handle = (cand >= gen_limit) ? 1ULL : (cand + 1ULL);
      if (w->next_handle == 1ULL) w->handles_wrapped = true;
      if (!handle_in_use(w, cand)) {
        *out_handle = cand;
        return true;
      }
    }
    return false;
  }

  /* Buffer handles must stay strictly below KMTL_PTR_TAG_BYTES (0x80000000). */
  if (!w->handles_wrapped && w->next_handle <= buf_limit) {
    uint64_t cand = w->next_handle;
    w->next_handle = cand + 1ULL;
    w->next_buf_handle = (cand < buf_limit) ? (cand + 1ULL) : 1ULL;
    *out_handle = cand;
    return true;
  }
  for (uint32_t probe = 0; probe < 4096u; probe++) {
    uint64_t cand = w->next_buf_handle;
    if (cand == 0ULL || cand > buf_limit) cand = 1ULL;
    w->next_buf_handle = (cand >= buf_limit) ? 1ULL : (cand + 1ULL);
    if (!handle_in_use(w, cand)) {
      if (w->next_handle <= cand && cand < gen_limit) w->next_handle = cand + 1ULL;
      *out_handle = cand;
      return true;
    }
  }
  return false;
}

bool write_full(int fd, const void *buf, size_t n) {
  const uint8_t *p = (const uint8_t *)buf;
  size_t done = 0;
  while (done < n) {
    ssize_t w = write(fd, p + done, n - done);
    if (w < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    done += (size_t)w;
  }
  return true;
}

bool pwrite_full(int fd, const void *buf, size_t n, uint64_t off) {
  const uint8_t *p = (const uint8_t *)buf;
  size_t done = 0;
  while (done < n) {
    if (done > (uint64_t)INT64_MAX || off > (uint64_t)INT64_MAX - done) return false;
    ssize_t w = pwrite(fd, p + done, n - done, (off_t)(off + done));
    if (w < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (w == 0) return false;
    done += (size_t)w;
  }
  return true;
}

bool ftruncate_retry(int fd, off_t len) {
  int r;
  do {
    r = ftruncate(fd, len);
  } while (r < 0 && errno == EINTR);
  return r == 0;
}

static bool recv_frame_header(int fd, void *buf, size_t len, int *out_fd) {
  uint8_t *p = (uint8_t *)buf;
  size_t done = 0;
  int got_fd = -1;
  bool cmsg_trunc = false;
  while (done < len) {
    struct iovec iov = {.iov_base = p + done, .iov_len = len - done};
    union {
      struct cmsghdr align;
      uint8_t raw[CMSG_SPACE(sizeof(int) * 8u)];
    } cbuf;
    memset(&cbuf, 0, sizeof(cbuf));
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.raw;
    msg.msg_controllen = sizeof(cbuf.raw);
    ssize_t r = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
    if (r < 0) {
      if (errno == EINTR) continue;
      if (got_fd >= 0) close(got_fd);
      return false;
    }
    if ((msg.msg_flags & MSG_CTRUNC) != 0) cmsg_trunc = true;
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
      if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
        size_t payload = (cmsg->cmsg_len >= CMSG_LEN(0)) ? (size_t)(cmsg->cmsg_len - CMSG_LEN(0)) : 0u;
        size_t nfds = payload / sizeof(int);
        const uint8_t *fd_bytes = (const uint8_t *)CMSG_DATA(cmsg);
        for (size_t i = 0; i < nfds; i++) {
          int f = -1;
          memcpy(&f, fd_bytes + i * sizeof(int), sizeof(int));
          if (f < 0) continue;
          if (got_fd < 0 && !cmsg_trunc) {
            got_fd = f;
          } else {
            close(f);
          }
        }
      }
    }
    if (cmsg_trunc && got_fd >= 0) {
      close(got_fd);
      got_fd = -1;
    }
    if (r == 0) {
      if (got_fd >= 0) close(got_fd);
      return false;
    }
    done += (size_t)r;
  }
  if (out_fd) {
    *out_fd = got_fd;
  } else if (got_fd >= 0) {
    close(got_fd);
  }
  return true;
}

bool send_resp(int fd, struct kmtl_resp_hdr resp, const void *extra, uint32_t extra_len, uint32_t out_cap) {
  if (extra_len > out_cap) extra_len = out_cap;
  if (extra_len > KMTL_MAX_OUT_PAYLOAD) extra_len = KMTL_MAX_OUT_PAYLOAD;
  resp.extra_len = extra ? extra_len : 0;
  if (!write_full(fd, &resp, sizeof(resp))) return false;
  if (resp.extra_len > 0 && !write_full(fd, extra, resp.extra_len)) return false;
  return true;
}

bool send_vmm_blob_resp(int fd, struct kmtl_resp_hdr resp, const void *extra, uint32_t extra_len,
                               uint32_t out_cap) {
  uint32_t max_len = (out_cap > 0 && out_cap < KMTL_MAX_IN_PAYLOAD) ? out_cap : KMTL_MAX_IN_PAYLOAD;
  if (extra_len > max_len) {
    struct kmtl_resp_hdr err = {0};
    err.status = KMTL_ERR_NOMEM;
    return write_full(fd, &err, sizeof(err));
  }
  resp.extra_len = extra ? extra_len : 0;
  if (!write_full(fd, &resp, sizeof(resp))) return false;
  if (resp.extra_len > 0 && !write_full(fd, extra, resp.extra_len)) return false;
  return true;
}

bool send_err(int fd, int32_t status, const char *msg, uint32_t out_cap) {
  struct kmtl_resp_hdr resp;
  memset(&resp, 0, sizeof(resp));
  resp.status = status;
  uint32_t len = msg ? (uint32_t)strlen(msg) : 0;
  return send_resp(fd, resp, msg, len, out_cap);
}

int find_memory_type(const VkPhysicalDeviceMemoryProperties *mp, uint32_t type_bits, VkMemoryPropertyFlags req) {
  for (uint32_t i = 0; i < mp->memoryTypeCount; i++) {
    if ((type_bits & (1u << i)) && (mp->memoryTypes[i].propertyFlags & req) == req) {
      return (int)i;
    }
  }
  return -1;
}

static int select_host_ptr_memory_type(const VkPhysicalDeviceMemoryProperties *mp,
                                       uint32_t valid_bits,
                                       bool allow_host_cached_fallback) {
  int mtype = find_memory_type(mp, valid_bits,
                               VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
  if (mtype < 0) {
    mtype = find_memory_type(mp, valid_bits, VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
  }
  if (mtype < 0 && allow_host_cached_fallback) {
    mtype = find_memory_type(mp, valid_bits,
                             VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                 VK_MEMORY_PROPERTY_HOST_CACHED_BIT);
    if (mtype < 0) {
      mtype = find_memory_type(mp, valid_bits,
                               VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_CACHED_BIT);
    }
  }
  return mtype;
}

static uint64_t vk_device_local_bytes(const VkPhysicalDeviceMemoryProperties *mp) {
  uint64_t total = 0;
  for (uint32_t i = 0; i < mp->memoryHeapCount && i < VK_MAX_MEMORY_HEAPS; i++) {
    if (mp->memoryHeaps[i].flags & VK_MEMORY_HEAP_DEVICE_LOCAL_BIT) {
      if (mp->memoryHeaps[i].size > UINT64_MAX - total) return UINT64_MAX;
      total += mp->memoryHeaps[i].size;
    }
  }
  return total;
}

static bool vk_is_small_gpu(const VkPhysicalDeviceProperties *p,
                            const VkPhysicalDeviceMemoryProperties *mp) {
  if (p->vendorID == PCI_VID_BROADCOM) return true;
  if (p->limits.maxComputeWorkGroupInvocations > 256u) return false;
  if (p->deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU) return false;
  if (p->vendorID == PCI_VID_APPLE) return false;
  if (p->deviceType == VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU &&
      vk_device_local_bytes(mp) >= KMTL_DESKTOP_VRAM_BYTES) {
    return false;
  }
  return true;
}


static bool vk_should_probe_dma_coherency(fw_dma_coh_t fw_coh,
                                          VkMemoryPropertyFlags import_flags,
                                          const char *env_override,
                                          bool is_arm64) {
  if (env_override && strcmp(env_override, "0") == 0) return false;
  if (env_override && strcmp(env_override, "1") == 0) return true;
  if (!is_arm64) return true;
  if (fw_coh == FW_DMA_COH_NO) return false;
  if (fw_coh == FW_DMA_COH_YES) return true;
  /* DT omitted both dma-coherent and dma-noncoherent (e.g. Apple Silicon UMA):
     allow empirical L1-hot hardware coherency verification when Vulkan reports
     cache-coherent UMA memory (HOST_COHERENT | HOST_CACHED). Non-coherent GPUs
     like Broadcom V3D (0x7, no HOST_CACHED) stay safely on PoC cache sync. */
  const VkMemoryPropertyFlags uma_coh_bits =
      VK_MEMORY_PROPERTY_HOST_COHERENT_BIT | VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
  return (import_flags & uma_coh_bits) == uma_coh_bits;
}


static bool try_alloc_dmabuf_vk_buffer(worker_t *w,
                                       uint64_t shm_offset,
                                       uint64_t buf_len,
                                       uint64_t shm_len,
                                       VkBuffer *out_buf,
                                       VkDeviceMemory *out_mem,
                                       int *out_dmabuf_fd,
                                       uint64_t *out_need_shm_len);
static bool try_alloc_host_ptr_vk_buffer(worker_t *w,
                                         uint64_t shm_offset,
                                         uint64_t buf_len,
                                         uint64_t shm_len,
                                         VkBuffer *out_buf,
                                         VkDeviceMemory *out_mem);
static bool probe_gpu_dma_coherency(worker_t *w);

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
                               VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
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


bool slot_ensure_staging(worker_t *w, vk_cmd_slot_t *s) {
  if (s->staging_ptr) return true;
  if (!vram_budget_allows(w, w->slot_staging_bytes)) return false;
  if (!alloc_staging_vk_buffer(w, w->slot_staging_bytes, &s->staging_buf, &s->staging_mem, &s->staging_ptr)) {
    return false;
  }
  s->staging_hwm = 0ULL;
  w->staging_vram_bytes += w->slot_staging_bytes;
  return true;
}

static bool create_vk_desc_pool(worker_t *w, VkDescriptorPool *out_pool) {
  VkDescriptorPoolSize pool_szs[8] = {
      {.type = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, .descriptorCount = VK_POOL_SSBO_CAP},
      {.type = VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, .descriptorCount = VK_POOL_UBO_CAP},
      {.type = VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE, .descriptorCount = VK_POOL_TEX_CAP},
      {.type = VK_DESCRIPTOR_TYPE_STORAGE_IMAGE, .descriptorCount = VK_POOL_IMG_CAP},
      {.type = VK_DESCRIPTOR_TYPE_SAMPLER, .descriptorCount = VK_POOL_SAMP_CAP},
      {.type = VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER, .descriptorCount = VK_POOL_COMB_CAP},
      {.type = VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT, .descriptorCount = 1024u},
      {.type = VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR, .descriptorCount = 512u},
  };
  VkDescriptorPoolCreateInfo dpci = {
      .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO,
      .maxSets = VK_POOL_MAX_SETS,
      .poolSizeCount = w->has_raytracing ? 8u : 7u,
      .pPoolSizes = pool_szs,
  };
  return vkCreateDescriptorPool(w->device, &dpci, NULL, out_pool) == VK_SUCCESS;
}

static bool slot_append_desc_pool(worker_t *w, vk_cmd_slot_t *s) {
  if (s->n_desc_pools == s->cap_desc_pools) {
    if (s->cap_desc_pools > SIZE_MAX / 2u) return false;
    size_t ncap = s->cap_desc_pools ? s->cap_desc_pools * 2u : 4u;
    if (ncap > SIZE_MAX / sizeof(*s->desc_pools)) return false;
    vk_desc_pool_chunk_t *np = realloc(s->desc_pools, ncap * sizeof(*np));
    if (!np) return false;
    s->desc_pools = np;
    s->cap_desc_pools = ncap;
  }
  VkDescriptorPool pool = VK_NULL_HANDLE;
  if (!create_vk_desc_pool(w, &pool)) return false;
  s->desc_pools[s->n_desc_pools++] = (vk_desc_pool_chunk_t){.pool = pool, .sets_used = 0u};
  return true;
}

void slot_reset_desc_pools(worker_t *w, vk_cmd_slot_t *s) {
  for (size_t i = 0; i < s->n_desc_pools; i++) {
    if (s->desc_pools[i].pool) vkResetDescriptorPool(w->device, s->desc_pools[i].pool, 0);
    s->desc_pools[i].sets_used = 0u;
  }
  s->cur_desc_pool = 0;
}

static void slot_trim_desc_pools(worker_t *w, vk_cmd_slot_t *s) {
  if (s->n_desc_pools > 1u) {
    for (size_t i = 1u; i < s->n_desc_pools; i++) {
      if (s->desc_pools[i].pool) vkDestroyDescriptorPool(w->device, s->desc_pools[i].pool, NULL);
    }
    s->n_desc_pools = 1u;
  }
  if (s->n_desc_pools > 0 && s->desc_pools[0].pool) {
    vkResetDescriptorPool(w->device, s->desc_pools[0].pool, 0);
    s->desc_pools[0].sets_used = 0u;
  }
  s->cur_desc_pool = 0;
}

bool slot_alloc_desc_set(worker_t *w,
                                vk_cmd_slot_t *s,
                                VkDescriptorSetLayout ds_layout,
                                VkDescriptorSet *out_set) {
  if (s->n_desc_pools == 0) {
    if (!slot_append_desc_pool(w, s)) return false;
    s->cur_desc_pool = 0;
  }
  bool created_fresh = false;
  for (;;) {
    vk_desc_pool_chunk_t *cur = &s->desc_pools[s->cur_desc_pool];
    if (cur->sets_used < VK_POOL_MAX_SETS) {
      VkDescriptorSetAllocateInfo dsai = {
          .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO,
          .descriptorPool = cur->pool,
          .descriptorSetCount = 1,
          .pSetLayouts = &ds_layout,
      };
      VkResult vr = vkAllocateDescriptorSets(w->device, &dsai, out_set);
      if (vr == VK_SUCCESS) {
        cur->sets_used++;
        return true;
      }
      if (vr != VK_ERROR_OUT_OF_POOL_MEMORY && vr != VK_ERROR_FRAGMENTED_POOL) {
        return false;
      }
    }
    if (s->cur_desc_pool + 1u < s->n_desc_pools) {
      s->cur_desc_pool++;
      continue;
    }
    if (created_fresh) return false;
    if (!slot_append_desc_pool(w, s)) return false;
    s->cur_desc_pool = s->n_desc_pools - 1u;
    created_fresh = true;
  }
}

bool slot_push_touched_buf(vk_cmd_slot_t *s, size_t bidx, bool written, size_t *out_pos) {
  if (s->n_touched == s->cap_touched) {
    if (s->cap_touched > SIZE_MAX / 2u) return false;
    size_t ncap = s->cap_touched ? s->cap_touched * 2u : 32u;
    if (ncap > SIZE_MAX / sizeof(*s->touched_idx)) return false;
    size_t *nidx = realloc(s->touched_idx, ncap * sizeof(*nidx));
    if (!nidx) return false;
    s->touched_idx = nidx;
    bool *nwr = realloc(s->touched_written, ncap * sizeof(*nwr));
    if (!nwr) return false;
    s->touched_written = nwr;
    s->cap_touched = ncap;
  }
  size_t pos = s->n_touched++;
  s->touched_idx[pos] = bidx;
  s->touched_written[pos] = written;
  if (out_pos) *out_pos = pos;
  return true;
}

bool slot_push_size(size_t **arr, size_t *len, size_t *cap, size_t val) {
  if (*len == *cap) {
    if (*cap > SIZE_MAX / 2u) return false;
    size_t ncap = *cap ? *cap * 2u : 32u;
    if (ncap > SIZE_MAX / sizeof(**arr)) return false;
    size_t *na = realloc(*arr, ncap * sizeof(*na));
    if (!na) return false;
    *arr = na;
    *cap = ncap;
  }
  (*arr)[(*len)++] = val;
  return true;
}

bool slot_push_deferred_pipe(vk_cmd_slot_t *s, VkPipeline pipe) {
  if (s->n_deferred_pipes == s->cap_deferred_pipes) {
    if (s->cap_deferred_pipes > SIZE_MAX / 2u) return false;
    size_t ncap = s->cap_deferred_pipes ? s->cap_deferred_pipes * 2u : 16u;
    if (ncap > SIZE_MAX / sizeof(*s->deferred_pipes)) return false;
    VkPipeline *np = realloc(s->deferred_pipes, ncap * sizeof(*np));
    if (!np) return false;
    s->deferred_pipes = np;
    s->cap_deferred_pipes = ncap;
  }
  s->deferred_pipes[s->n_deferred_pipes++] = pipe;
  return true;
}

bool slot_push_deferred_view(vk_cmd_slot_t *s, VkImageView view) {
  if (s->n_deferred_views == s->cap_deferred_views) {
    if (s->cap_deferred_views > SIZE_MAX / 2u) return false;
    size_t ncap = s->cap_deferred_views ? s->cap_deferred_views * 2u : 16u;
    if (ncap > SIZE_MAX / sizeof(*s->deferred_views)) return false;
    VkImageView *nv = realloc(s->deferred_views, ncap * sizeof(*nv));
    if (!nv) return false;
    s->deferred_views = nv;
    s->cap_deferred_views = ncap;
  }
  s->deferred_views[s->n_deferred_views++] = view;
  return true;
}

bool slot_push_deferred_rp(vk_cmd_slot_t *s, VkRenderPass rp) {
  if (s->n_deferred_rps == s->cap_deferred_rps) {
    if (s->cap_deferred_rps > SIZE_MAX / 2u) return false;
    size_t ncap = s->cap_deferred_rps ? s->cap_deferred_rps * 2u : 8u;
    if (ncap > SIZE_MAX / sizeof(*s->deferred_rps)) return false;
    VkRenderPass *nr = realloc(s->deferred_rps, ncap * sizeof(*nr));
    if (!nr) return false;
    s->deferred_rps = nr;
    s->cap_deferred_rps = ncap;
  }
  s->deferred_rps[s->n_deferred_rps++] = rp;
  return true;
}

bool slot_push_deferred_fb(vk_cmd_slot_t *s, VkFramebuffer fb) {
  if (s->n_deferred_fbs == s->cap_deferred_fbs) {
    if (s->cap_deferred_fbs > SIZE_MAX / 2u) return false;
    size_t ncap = s->cap_deferred_fbs ? s->cap_deferred_fbs * 2u : 8u;
    if (ncap > SIZE_MAX / sizeof(*s->deferred_fbs)) return false;
    VkFramebuffer *nf = realloc(s->deferred_fbs, ncap * sizeof(*nf));
    if (!nf) return false;
    s->deferred_fbs = nf;
    s->cap_deferred_fbs = ncap;
  }
  s->deferred_fbs[s->n_deferred_fbs++] = fb;
  return true;
}

void slot_clear_tracking(vk_cmd_slot_t *s) {
  s->n_touched = 0;
  s->n_used_psos = 0;
  s->n_used_texs = 0;
  s->n_used_samps = 0;
  s->n_used_rpsos = 0;
  s->n_used_as = 0;
  s->n_saved_tex_layouts = 0;
  s->n_saved_buf_sync = 0;
}

bool slot_snapshot_tex_layouts(const worker_t *w, vk_cmd_slot_t *s) {
  s->n_saved_tex_layouts = 0u;
  s->n_saved_buf_sync = 0u;
  if (s->n_used_texs > 0u) {
    if (s->n_used_texs > s->cap_saved_tex_layouts) {
      if (s->n_used_texs > SIZE_MAX / sizeof(*s->saved_tex_layouts) ||
          s->n_used_texs > SIZE_MAX / sizeof(*s->saved_tex_sync) ||
          s->n_used_texs > SIZE_MAX / sizeof(*s->saved_tex_clear_masks)) {
        return false;
      }
      VkImageLayout (*nl)[16] = realloc(s->saved_tex_layouts, s->n_used_texs * sizeof(*nl));
      if (!nl) return false;
      s->saved_tex_layouts = nl;
      vk_sync_state_t (*ns)[16] = realloc(s->saved_tex_sync, s->n_used_texs * sizeof(*ns));
      if (!ns) return false;
      s->saved_tex_sync = ns;
      uint32_t *nc = realloc(s->saved_tex_clear_masks, s->n_used_texs * sizeof(*nc));
      if (!nc) return false;
      s->saved_tex_clear_masks = nc;
      s->cap_saved_tex_layouts = s->n_used_texs;
    }
    for (size_t i = 0; i < s->n_used_texs; i++) {
      size_t tidx = s->used_tex_idx[i];
      if (tidx < w->textures_cap && w->textures[tidx].active && w->textures[tidx].backing) {
        memcpy(s->saved_tex_layouts[i], w->textures[tidx].backing->mip_layouts, sizeof(s->saved_tex_layouts[i]));
        memcpy(s->saved_tex_sync[i], w->textures[tidx].backing->mip_sync, sizeof(s->saved_tex_sync[i]));
        s->saved_tex_clear_masks[i] = w->textures[tidx].backing->needs_clear_mip_mask;
      } else {
        for (uint32_t m = 0; m < 16u; m++) s->saved_tex_layouts[i][m] = VK_IMAGE_LAYOUT_UNDEFINED;
        memset(s->saved_tex_sync[i], 0, sizeof(s->saved_tex_sync[i]));
        s->saved_tex_clear_masks[i] = 0u;
      }
    }
    s->n_saved_tex_layouts = s->n_used_texs;
  }
  if (s->n_touched > 0u) {
    if (s->n_touched > s->cap_saved_buf_sync) {
      if (s->n_touched > SIZE_MAX / sizeof(*s->saved_buf_sync)) return false;
      vk_sync_state_t *nb = realloc(s->saved_buf_sync, s->n_touched * sizeof(*nb));
      if (!nb) return false;
      s->saved_buf_sync = nb;
      s->cap_saved_buf_sync = s->n_touched;
    }
    for (size_t i = 0; i < s->n_touched; i++) {
      size_t bidx = s->touched_idx[i];
      if (bidx < w->buffers_cap && w->buffers[bidx].active) {
        s->saved_buf_sync[i] = w->buffers[bidx].sync;
      } else {
        memset(&s->saved_buf_sync[i], 0, sizeof(s->saved_buf_sync[i]));
      }
    }
    s->n_saved_buf_sync = s->n_touched;
  }
  return true;
}

void slot_restore_tex_layouts(worker_t *w, const vk_cmd_slot_t *s) {
  for (size_t i = 0; i < s->n_saved_tex_layouts && i < s->n_used_texs; i++) {
    size_t tidx = s->used_tex_idx[i];
    if (tidx < w->textures_cap && w->textures[tidx].active && w->textures[tidx].backing) {
      memcpy(w->textures[tidx].backing->mip_layouts, s->saved_tex_layouts[i], sizeof(s->saved_tex_layouts[i]));
      memcpy(w->textures[tidx].backing->mip_sync, s->saved_tex_sync[i], sizeof(s->saved_tex_sync[i]));
      w->textures[tidx].backing->needs_clear_mip_mask = s->saved_tex_clear_masks[i];
    }
  }
  for (size_t i = 0; i < s->n_saved_buf_sync && i < s->n_touched; i++) {
    size_t bidx = s->touched_idx[i];
    if (bidx < w->buffers_cap && w->buffers[bidx].active) {
      w->buffers[bidx].sync = s->saved_buf_sync[i];
    }
  }
}

void slot_destroy_deferred(worker_t *w, vk_cmd_slot_t *s) {
  for (size_t i = 0; i < s->n_deferred_pipes; i++) {
    vkDestroyPipeline(w->device, s->deferred_pipes[i], NULL);
  }
  s->n_deferred_pipes = 0;
  for (size_t i = 0; i < s->n_deferred_fbs; i++) {
    vkDestroyFramebuffer(w->device, s->deferred_fbs[i], NULL);
  }
  s->n_deferred_fbs = 0;
  for (size_t i = 0; i < s->n_deferred_rps; i++) {
    vkDestroyRenderPass(w->device, s->deferred_rps[i], NULL);
  }
  s->n_deferred_rps = 0;
  for (size_t i = 0; i < s->n_deferred_views; i++) {
    vkDestroyImageView(w->device, s->deferred_views[i], NULL);
  }
  s->n_deferred_views = 0;
}

static void cmd_slot_destroy(worker_t *w, vk_cmd_slot_t *s) {
  if (!s) return;
  if (w->device) {
    slot_destroy_deferred(w, s);
    if (s->staging_ptr && s->staging_mem) {
      slot_scrub_staging(w, s);
      vkUnmapMemory(w->device, s->staging_mem);
      s->staging_ptr = NULL;
    }
    if (s->staging_buf) vkDestroyBuffer(w->device, s->staging_buf, NULL);
    if (s->staging_mem) {
      vkFreeMemory(w->device, s->staging_mem, NULL);
      if (w->staging_vram_bytes >= w->slot_staging_bytes) w->staging_vram_bytes -= w->slot_staging_bytes;
      else w->staging_vram_bytes = 0ULL;
    }
    if (s->present_ptr && s->present_mem) {
      vkUnmapMemory(w->device, s->present_mem);
      s->present_ptr = NULL;
    }
    if (s->present_buf) vkDestroyBuffer(w->device, s->present_buf, NULL);
    if (s->present_mem) vkFreeMemory(w->device, s->present_mem, NULL);
    s->present_buf = VK_NULL_HANDLE;
    s->present_mem = VK_NULL_HANDLE;
    s->present_cap = 0ULL;
    if (s->query_pool) vkDestroyQueryPool(w->device, s->query_pool, NULL);
    if (s->occ_query_pool) vkDestroyQueryPool(w->device, s->occ_query_pool, NULL);
    for (size_t i = 0; i < s->n_desc_pools; i++) {
      if (s->desc_pools[i].pool) vkDestroyDescriptorPool(w->device, s->desc_pools[i].pool, NULL);
    }
    if (s->fence) vkDestroyFence(w->device, s->fence, NULL);
    if (s->cmd_buf && w->cmd_pool) vkFreeCommandBuffers(w->device, w->cmd_pool, 1, &s->cmd_buf);
  }
  free(s->desc_pools);
  free(s->touched_idx);
  free(s->touched_written);
  free(s->used_pso_idx);
  free(s->used_tex_idx);
  free(s->used_samp_idx);
  free(s->saved_tex_layouts);
  free(s->saved_tex_sync);
  free(s->saved_tex_clear_masks);
  free(s->saved_buf_sync);
  free(s->used_rpso_idx);
  free(s->used_as_idx);
  free(s->deferred_pipes);
  free(s->deferred_views);
  free(s->deferred_rps);
  free(s->deferred_fbs);
  free(s);
}

bool inflight_reserve(worker_t *w, size_t need) {
  if (need <= w->inflight_cap) return true;
  size_t ncap = w->inflight_cap ? w->inflight_cap : KMTL_INIT_CMD_SLOTS;
  while (ncap < need) {
    if (ncap > SIZE_MAX / 2u) return false;
    ncap *= 2u;
  }
  if (ncap > SIZE_MAX / sizeof(*w->inflight)) return false;
  vk_cmd_slot_t **nr = malloc(ncap * sizeof(*nr));
  if (!nr) return false;
  for (size_t k = 0; k < w->slots_in_flight; k++) {
    nr[k] = w->inflight[(w->slot_head + k) % w->inflight_cap];
  }
  free(w->inflight);
  w->inflight = nr;
  w->inflight_cap = ncap;
  w->slot_head = 0;
  w->slot_tail = w->slots_in_flight;
  return true;
}

static vk_cmd_slot_t *cmd_slot_create(worker_t *w, bool disable_ts_on_fail) {
  if (w->all_slots_len == w->all_slots_cap) {
    if (w->all_slots_cap > SIZE_MAX / 2u) return NULL;
    size_t ncap = w->all_slots_cap ? w->all_slots_cap * 2u : KMTL_INIT_CMD_SLOTS;
    if (ncap > SIZE_MAX / sizeof(*w->all_slots)) return NULL;
    vk_cmd_slot_t **na = realloc(w->all_slots, ncap * sizeof(*na));
    if (!na) return NULL;
    w->all_slots = na;
    w->all_slots_cap = ncap;
  }
  if (w->free_slots_cap < w->all_slots_len + 1u) {
    size_t ncap = w->free_slots_cap ? w->free_slots_cap : KMTL_INIT_CMD_SLOTS;
    while (ncap < w->all_slots_len + 1u) {
      if (ncap > SIZE_MAX / 2u) return NULL;
      ncap *= 2u;
    }
    if (ncap > SIZE_MAX / sizeof(*w->free_slots)) return NULL;
    vk_cmd_slot_t **nf = realloc(w->free_slots, ncap * sizeof(*nf));
    if (!nf) return NULL;
    w->free_slots = nf;
    w->free_slots_cap = ncap;
  }

  vk_cmd_slot_t *s = calloc(1, sizeof(*s));
  if (!s) return NULL;
  VkCommandBufferAllocateInfo cbai = {
      .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
      .commandPool = w->cmd_pool,
      .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
      .commandBufferCount = 1,
  };
  if (vkAllocateCommandBuffers(w->device, &cbai, &s->cmd_buf) != VK_SUCCESS) {
    cmd_slot_destroy(w, s);
    return NULL;
  }
  VkFenceCreateInfo fci = {.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO};
  if (vkCreateFence(w->device, &fci, NULL, &s->fence) != VK_SUCCESS) {
    cmd_slot_destroy(w, s);
    return NULL;
  }
  if (!slot_append_desc_pool(w, s)) {
    cmd_slot_destroy(w, s);
    return NULL;
  }
  if (w->has_timestamps) {
    VkQueryPoolCreateInfo qpci = {
        .sType = VK_STRUCTURE_TYPE_QUERY_POOL_CREATE_INFO,
        .queryType = VK_QUERY_TYPE_TIMESTAMP,
        .queryCount = 2,
    };
    if (vkCreateQueryPool(w->device, &qpci, NULL, &s->query_pool) != VK_SUCCESS) {
      s->query_pool = VK_NULL_HANDLE;
      if (disable_ts_on_fail) {
        w->has_timestamps = false;
        for (size_t j = 0; j < w->all_slots_len; j++) {
          if (w->all_slots[j]->query_pool) {
            vkDestroyQueryPool(w->device, w->all_slots[j]->query_pool, NULL);
            w->all_slots[j]->query_pool = VK_NULL_HANDLE;
          }
        }
      }
    }
  }
  if (w->has_graphics) {
    VkQueryPoolCreateInfo oqpci = {
        .sType = VK_STRUCTURE_TYPE_QUERY_POOL_CREATE_INFO,
        .queryType = VK_QUERY_TYPE_OCCLUSION,
        .queryCount = KMTL_OCC_QUERY_CAP,
    };
    if (vkCreateQueryPool(w->device, &oqpci, NULL, &s->occ_query_pool) != VK_SUCCESS) {
      s->occ_query_pool = VK_NULL_HANDLE;
    }
  }
  w->all_slots[w->all_slots_len++] = s;
  return s;
}

void cmd_slot_release_idle(worker_t *w, vk_cmd_slot_t *s) {
  if (!s) return;
  slot_scrub_staging(w, s);
  slot_clear_tracking(s);
  s->in_flight = false;
  s->has_gpu_cmd = false;
  s->had_timestamps = false;
  w->free_slots[w->free_slots_len++] = s;
}

vk_cmd_slot_t *cmd_slot_acquire(worker_t *w) {
  if (!inflight_reserve(w, w->slots_in_flight + 1u)) return NULL;
  if (w->free_slots_len > 0) {
    return w->free_slots[--w->free_slots_len];
  }
  return cmd_slot_create(w, false);
}

void inflight_push(worker_t *w, vk_cmd_slot_t *s) {
  w->inflight[w->slot_tail] = s;
  w->slot_tail = (w->slot_tail + 1u) % w->inflight_cap;
  w->slots_in_flight++;
}

static vk_cmd_slot_t *inflight_pop(worker_t *w) {
  vk_cmd_slot_t *s = w->inflight[w->slot_head];
  w->inflight[w->slot_head] = NULL;
  w->slot_head = (w->slot_head + 1u) % w->inflight_cap;
  w->slots_in_flight--;
  return s;
}

static void cmd_slot_trim_idle(worker_t *w, size_t keep_max) {
  if (w->slots_in_flight != 0) return;
  size_t keep = (w->all_slots_len < keep_max) ? w->all_slots_len : keep_max;
  for (size_t i = keep; i < w->all_slots_len; i++) {
    cmd_slot_destroy(w, w->all_slots[i]);
    w->all_slots[i] = NULL;
  }
  w->all_slots_len = keep;
  w->free_slots_len = 0;
  for (size_t i = 0; i < keep; i++) {
    vk_cmd_slot_t *s = w->all_slots[i];
    slot_destroy_deferred(w, s);
    slot_clear_tracking(s);
    slot_trim_desc_pools(w, s);
    s->in_flight = false;
    s->has_gpu_cmd = false;
    s->had_timestamps = false;
    w->free_slots[w->free_slots_len++] = s;
  }
  if (w->inflight && w->inflight_cap > 0) {
    memset(w->inflight, 0, w->inflight_cap * sizeof(*w->inflight));
  }
  w->slot_head = 0;
  w->slot_tail = 0;
}

static vk_client_t *alloc_client_slot(worker_t *w, uint32_t cid, bool *out_quota_hit) {
  if (out_quota_hit) *out_quota_hit = false;
  if (w->max_clients > 0 && w->active_clients >= w->max_clients) {
    if (out_quota_hit) *out_quota_hit = true;
    return NULL;
  }
  size_t idx = w->clients_cap;
  for (size_t i = 0; i < w->clients_cap; i++) {
    if (!w->clients[i].active) {
      idx = i;
      break;
    }
  }
  if (idx == w->clients_cap) {
    if (w->clients_cap > SIZE_MAX / 2u) return NULL;
    size_t ncap = w->clients_cap ? w->clients_cap * 2u : 32u;
    if (ncap > SIZE_MAX / sizeof(*w->clients)) return NULL;
    vk_client_t *nc = realloc(w->clients, ncap * sizeof(*nc));
    if (!nc) return NULL;
    memset(nc + w->clients_cap, 0, (ncap - w->clients_cap) * sizeof(*nc));
    w->clients = nc;
    w->clients_cap = ncap;
  }
  vk_client_t *c = &w->clients[idx];
  memset(c, 0, sizeof(*c));
  c->active = true;
  c->client_id = cid;
  w->active_clients++;
  return c;
}

static bool linux_udmabuf_thp_bug_active(char *release_out, size_t release_cap,
                                         const char **mode_out) {
  /* Linux 6.11..7.1 udmabuf 2 MiB shmem THP folio scatterlist bug (commit 5bf888673e0d).
     If shmem THP is globally forced ([always]/[force]) on an affected kernel, disable udmabuf
     and fall back cleanly to host-ptr/staging unless explicitly overridden. */
  if (getenv("KIDO_VK_ALLOW_UNSAFE_THP_UDMABUF") != NULL) return false;
  struct utsname uts;
  if (uname(&uts) != 0) return false;
  int kmaj = 0, kmin = 0;
  if (sscanf(uts.release, "%d.%d", &kmaj, &kmin) != 2) return false;
  if (!((kmaj == 6 && kmin >= 11) || (kmaj == 7 && kmin <= 1))) return false;
  FILE *tf = fopen("/sys/kernel/mm/transparent_hugepage/shmem_enabled", "r");
  if (!tf) return false;
  char tbuf[128] = {0};
  bool forced = false;
  if (fgets(tbuf, sizeof(tbuf), tf) != NULL) {
    if (strstr(tbuf, "[always]") != NULL) {
      forced = true;
      if (mode_out) *mode_out = "[always]";
    } else if (strstr(tbuf, "[force]") != NULL) {
      forced = true;
      if (mode_out) *mode_out = "[force]";
    }
  }
  fclose(tf);
  if (forced && release_out && release_cap > 0u) {
    snprintf(release_out, release_cap, "%s", uts.release);
  }
  return forced;
}

static bool vk_init(worker_t *w) {
  VkApplicationInfo app = {
      .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO,
      .pApplicationName = "kido-vk-worker",
      .applicationVersion = VK_MAKE_VERSION(0, 1, 0),
      .pEngineName = "kido",
      .engineVersion = VK_MAKE_VERSION(0, 1, 0),
      .apiVersion = VK_API_VERSION_1_3,
  };
  VkInstanceCreateInfo ici = {
      .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
      .pApplicationInfo = &app,
  };
  VkResult vr = vkCreateInstance(&ici, NULL, &w->instance);
  if (vr != VK_SUCCESS) {
    fprintf(stderr, "kido-vk-worker: vkCreateInstance failed (%d)\n", vr);
    return false;
  }

  uint32_t dev_count = 0;
  vkEnumeratePhysicalDevices(w->instance, &dev_count, NULL);
  if (dev_count == 0) {
    fprintf(stderr, "kido-vk-worker: no Vulkan physical devices found\n");
    return false;
  }
  VkPhysicalDevice *devs = calloc(dev_count, sizeof(*devs));
  if (!devs) return false;
  vkEnumeratePhysicalDevices(w->instance, &dev_count, devs);

  int best_idx = -1;
  int best_score = -1;
  uint32_t best_qf = 0;
  uint32_t best_ts_bits = 0;
  bool best_has_gfx = false;
  for (uint32_t i = 0; i < dev_count; i++) {
    VkPhysicalDeviceProperties p;
    vkGetPhysicalDeviceProperties(devs[i], &p);
    uint32_t qcount = 0;
    vkGetPhysicalDeviceQueueFamilyProperties(devs[i], &qcount, NULL);
    VkQueueFamilyProperties *qprops = calloc(qcount ? qcount : 1, sizeof(*qprops));
    if (!qprops) continue;
    vkGetPhysicalDeviceQueueFamilyProperties(devs[i], &qcount, qprops);
    int qf = -1;
    uint32_t qf_ts_bits = 0;
    bool qf_has_gfx = false;
    /* Prefer a queue family with both GRAPHICS and COMPUTE; fall back to COMPUTE-only. */
    for (uint32_t q = 0; q < qcount; q++) {
      VkQueueFlags req = VK_QUEUE_GRAPHICS_BIT | VK_QUEUE_COMPUTE_BIT;
      if ((qprops[q].queueFlags & req) == req) {
        qf = (int)q;
        qf_ts_bits = qprops[q].timestampValidBits;
        qf_has_gfx = true;
        break;
      }
    }
    if (qf < 0) {
      for (uint32_t q = 0; q < qcount; q++) {
        if (qprops[q].queueFlags & VK_QUEUE_COMPUTE_BIT) {
          qf = (int)q;
          qf_ts_bits = qprops[q].timestampValidBits;
          break;
        }
      }
    }
    free(qprops);
    if (qf < 0) continue;

    int score = 2;
    if (p.deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU) score = 200;
    else if (p.deviceType == VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU) score = 160;
    else if (p.deviceType == VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU) score = 80;
    else if (p.deviceType == VK_PHYSICAL_DEVICE_TYPE_CPU) score = 10;
    if (qf_has_gfx) score += 1;
    if (score > best_score) {
      best_score = score;
      best_idx = (int)i;
      best_qf = (uint32_t)qf;
      best_ts_bits = qf_ts_bits;
      best_has_gfx = qf_has_gfx;
    }
  }
  if (best_idx < 0) {
    free(devs);
    fprintf(stderr, "kido-vk-worker: no Vulkan compute-capable GPU found\n");
    return false;
  }
  w->phys_dev = devs[best_idx];
  w->queue_family = best_qf;
  w->queue_has_graphics = best_has_gfx;
  free(devs);

  vkGetPhysicalDeviceProperties(w->phys_dev, &w->props);
  vkGetPhysicalDeviceMemoryProperties(w->phys_dev, &w->mem_props);

  if (best_ts_bits > 0 && best_ts_bits <= 64 &&
      w->props.limits.timestampPeriod > 0.0f && w->props.limits.timestampPeriod < 1e9f) {
    w->has_timestamps = true;
    w->timestamp_period_ns = (double)w->props.limits.timestampPeriod;
    w->timestamp_mask = (best_ts_bits == 64) ? ~0ULL : ((1ULL << best_ts_bits) - 1ULL);
  }

  bool dev_is_vk13 = (w->props.apiVersion >= VK_API_VERSION_1_3);
  uint32_t ext_count = 0;
  vkEnumerateDeviceExtensionProperties(w->phys_dev, NULL, &ext_count, NULL);
  VkExtensionProperties *exts = calloc(ext_count ? ext_count : 1, sizeof(*exts));
  bool has_ext_mem_fd = false;
  bool has_ext_dmabuf = false;
  bool has_ext_drm_mod = false;
  bool has_ext_img_fmt_list = false;
  bool has_ext_sem_fd = false;
  bool has_ext_host_ptr = false;
  bool has_ext_pci = false;
  bool has_ext_drm = false;
  bool has_ext_bf16 = false;
  bool has_ext_coop_mat = false;
  bool has_ext_dyn_render = false;
  bool has_ext_sync2 = false;
  bool has_ext_eds = false;
  bool has_ext_eds2 = false;
  bool has_ext_robust2 = false;
  bool has_ext_img_robust = false;
  bool has_ext_accel_struct = false;
  bool has_ext_ray_query = false;
  bool has_ext_deferred_host = false;
  bool has_ext_buf_dev_addr = false;
  bool has_ext_local_read = false;
  bool has_ext_raster_order = false;
  bool has_arm_raster_order = false;
  bool has_ext_fb_loop = false;
  bool has_ext_push_desc = false;
  bool has_ext_stencil_export = false;
  bool has_ext_sg_size_ctrl = false;
  if (exts && ext_count > 0) {
    vkEnumerateDeviceExtensionProperties(w->phys_dev, NULL, &ext_count, exts);
    for (uint32_t i = 0; i < ext_count; i++) {
      if (strcmp(exts[i].extensionName, VK_KHR_EXTERNAL_MEMORY_FD_EXTENSION_NAME) == 0) has_ext_mem_fd = true;
      if (strcmp(exts[i].extensionName, VK_EXT_EXTERNAL_MEMORY_DMA_BUF_EXTENSION_NAME) == 0) has_ext_dmabuf = true;
      if (strcmp(exts[i].extensionName, VK_EXT_IMAGE_DRM_FORMAT_MODIFIER_EXTENSION_NAME) == 0) has_ext_drm_mod = true;
      if (strcmp(exts[i].extensionName, VK_KHR_IMAGE_FORMAT_LIST_EXTENSION_NAME) == 0) has_ext_img_fmt_list = true;
      if (strcmp(exts[i].extensionName, VK_KHR_EXTERNAL_SEMAPHORE_FD_EXTENSION_NAME) == 0) has_ext_sem_fd = true;
      if (strcmp(exts[i].extensionName, VK_EXT_EXTERNAL_MEMORY_HOST_EXTENSION_NAME) == 0) has_ext_host_ptr = true;
      if (strcmp(exts[i].extensionName, VK_EXT_PCI_BUS_INFO_EXTENSION_NAME) == 0) has_ext_pci = true;
      if (strcmp(exts[i].extensionName, VK_EXT_PHYSICAL_DEVICE_DRM_EXTENSION_NAME) == 0) has_ext_drm = true;
      if (strcmp(exts[i].extensionName, VK_KHR_DYNAMIC_RENDERING_EXTENSION_NAME) == 0) has_ext_dyn_render = true;
      if (strcmp(exts[i].extensionName, VK_KHR_SYNCHRONIZATION_2_EXTENSION_NAME) == 0) has_ext_sync2 = true;
      if (strcmp(exts[i].extensionName, VK_EXT_EXTENDED_DYNAMIC_STATE_EXTENSION_NAME) == 0) has_ext_eds = true;
      if (strcmp(exts[i].extensionName, VK_EXT_EXTENDED_DYNAMIC_STATE_2_EXTENSION_NAME) == 0) has_ext_eds2 = true;
#ifdef VK_EXT_ROBUSTNESS_2_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_EXT_ROBUSTNESS_2_EXTENSION_NAME) == 0) has_ext_robust2 = true;
#endif
#ifdef VK_EXT_IMAGE_ROBUSTNESS_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_EXT_IMAGE_ROBUSTNESS_EXTENSION_NAME) == 0) has_ext_img_robust = true;
#endif
#ifdef VK_KHR_SHADER_BFLOAT16_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_KHR_SHADER_BFLOAT16_EXTENSION_NAME) == 0) has_ext_bf16 = true;
#endif
#ifdef VK_KHR_COOPERATIVE_MATRIX_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_KHR_COOPERATIVE_MATRIX_EXTENSION_NAME) == 0) has_ext_coop_mat = true;
#endif
#ifdef VK_KHR_ACCELERATION_STRUCTURE_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_KHR_ACCELERATION_STRUCTURE_EXTENSION_NAME) == 0) has_ext_accel_struct = true;
#endif
#ifdef VK_KHR_RAY_QUERY_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_KHR_RAY_QUERY_EXTENSION_NAME) == 0) has_ext_ray_query = true;
#endif
#ifdef VK_KHR_DEFERRED_HOST_OPERATIONS_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_KHR_DEFERRED_HOST_OPERATIONS_EXTENSION_NAME) == 0) has_ext_deferred_host = true;
#endif
#ifdef VK_KHR_BUFFER_DEVICE_ADDRESS_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_KHR_BUFFER_DEVICE_ADDRESS_EXTENSION_NAME) == 0) has_ext_buf_dev_addr = true;
#endif
      if (strcmp(exts[i].extensionName, VK_KHR_DYNAMIC_RENDERING_LOCAL_READ_EXTENSION_NAME) == 0) {
        has_ext_local_read = true;
      }
      if (strcmp(exts[i].extensionName, VK_EXT_RASTERIZATION_ORDER_ATTACHMENT_ACCESS_EXTENSION_NAME) == 0) {
        has_ext_raster_order = true;
      }
      if (strcmp(exts[i].extensionName, VK_ARM_RASTERIZATION_ORDER_ATTACHMENT_ACCESS_EXTENSION_NAME) == 0) {
        has_arm_raster_order = true;
      }
      if (strcmp(exts[i].extensionName, VK_EXT_ATTACHMENT_FEEDBACK_LOOP_LAYOUT_EXTENSION_NAME) == 0) {
        has_ext_fb_loop = true;
      }
      if (strcmp(exts[i].extensionName, VK_KHR_PUSH_DESCRIPTOR_EXTENSION_NAME) == 0) {
        has_ext_push_desc = true;
      }
      if (strcmp(exts[i].extensionName, VK_EXT_SHADER_STENCIL_EXPORT_EXTENSION_NAME) == 0) {
        has_ext_stencil_export = true;
      }
#ifdef VK_EXT_SUBGROUP_SIZE_CONTROL_EXTENSION_NAME
      if (strcmp(exts[i].extensionName, VK_EXT_SUBGROUP_SIZE_CONTROL_EXTENSION_NAME) == 0) {
        has_ext_sg_size_ctrl = true;
      }
#endif
    }
  }
  free(exts);
  (void)has_ext_bf16;
  (void)has_ext_coop_mat;
  (void)has_ext_robust2;
  (void)has_ext_img_robust;
  (void)has_ext_accel_struct;
  (void)has_ext_ray_query;
  (void)has_ext_deferred_host;
  (void)has_ext_buf_dev_addr;
  (void)has_ext_local_read;
  (void)has_ext_stencil_export;
  (void)has_ext_sg_size_ctrl;

  VkPhysicalDeviceSubgroupProperties sg_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SUBGROUP_PROPERTIES,
  };
  VkPhysicalDeviceSubgroupSizeControlProperties sg_ctrl_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SUBGROUP_SIZE_CONTROL_PROPERTIES,
  };
  VkPhysicalDeviceDepthStencilResolveProperties ds_resolve_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DEPTH_STENCIL_RESOLVE_PROPERTIES,
      .pNext = &sg_props,
  };
  VkPhysicalDeviceExternalMemoryHostPropertiesEXT host_mem_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_MEMORY_HOST_PROPERTIES_EXT,
  };
  VkPhysicalDevicePCIBusInfoPropertiesEXT pci_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PCI_BUS_INFO_PROPERTIES_EXT,
  };
  VkPhysicalDeviceDrmPropertiesEXT drm_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRM_PROPERTIES_EXT,
  };
  VkPhysicalDevicePushDescriptorPropertiesKHR push_desc_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PUSH_DESCRIPTOR_PROPERTIES_KHR,
  };
#ifdef VK_KHR_COOPERATIVE_MATRIX_EXTENSION_NAME
  VkPhysicalDeviceCooperativeMatrixPropertiesKHR coop_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_COOPERATIVE_MATRIX_PROPERTIES_KHR,
  };
#endif
#ifdef VK_KHR_ACCELERATION_STRUCTURE_EXTENSION_NAME
  VkPhysicalDeviceAccelerationStructurePropertiesKHR as_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ACCELERATION_STRUCTURE_PROPERTIES_KHR,
  };
#endif
  void *props_chain = &ds_resolve_props;
  if (dev_is_vk13 || has_ext_sg_size_ctrl) {
    sg_ctrl_props.pNext = props_chain;
    props_chain = &sg_ctrl_props;
  }
  if (has_ext_host_ptr) {
    host_mem_props.pNext = props_chain;
    props_chain = &host_mem_props;
  }
  if (has_ext_pci) {
    pci_props.pNext = props_chain;
    props_chain = &pci_props;
  }
  if (has_ext_drm) {
    drm_props.pNext = props_chain;
    props_chain = &drm_props;
  }
  if (has_ext_push_desc) {
    push_desc_props.pNext = props_chain;
    props_chain = &push_desc_props;
  }
#ifdef VK_KHR_COOPERATIVE_MATRIX_EXTENSION_NAME
  if (has_ext_coop_mat) {
    coop_props.pNext = props_chain;
    props_chain = &coop_props;
  }
#endif
#ifdef VK_KHR_ACCELERATION_STRUCTURE_EXTENSION_NAME
  if (has_ext_accel_struct) {
    as_props.pNext = props_chain;
    props_chain = &as_props;
  }
#endif
  VkPhysicalDeviceProperties2 props2 = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2,
      .pNext = props_chain,
  };
  vkGetPhysicalDeviceProperties2(w->phys_dev, &props2);
  w->subgroup_size = sg_props.subgroupSize ? sg_props.subgroupSize : 16;
  if (dev_is_vk13 || has_ext_sg_size_ctrl) {
    w->min_subgroup_size = sg_ctrl_props.minSubgroupSize;
    w->max_subgroup_size = sg_ctrl_props.maxSubgroupSize;
    w->max_compute_workgroup_subgroups = sg_ctrl_props.maxComputeWorkgroupSubgroups;
    w->required_subgroup_size_stages = sg_ctrl_props.requiredSubgroupSizeStages;
  }
  w->supported_depth_resolve_modes = ds_resolve_props.supportedDepthResolveModes;
  w->supported_stencil_resolve_modes = ds_resolve_props.supportedStencilResolveModes;
  w->independent_ds_resolve = ds_resolve_props.independentResolve != VK_FALSE;
  w->independent_ds_resolve_none = ds_resolve_props.independentResolveNone != VK_FALSE;
  w->subgroup_ops = 0;
  if (sg_props.supportedStages & VK_SHADER_STAGE_COMPUTE_BIT) {
    if (sg_props.supportedOperations & VK_SUBGROUP_FEATURE_BASIC_BIT) w->subgroup_ops |= (1u << 0);
    if (sg_props.supportedOperations & VK_SUBGROUP_FEATURE_VOTE_BIT) w->subgroup_ops |= (1u << 1);
    if (sg_props.supportedOperations & VK_SUBGROUP_FEATURE_ARITHMETIC_BIT) w->subgroup_ops |= (1u << 2);
    if (sg_props.supportedOperations & VK_SUBGROUP_FEATURE_BALLOT_BIT) w->subgroup_ops |= (1u << 3);
    if (sg_props.supportedOperations & VK_SUBGROUP_FEATURE_SHUFFLE_BIT) w->subgroup_ops |= (1u << 4);
    if (sg_props.supportedOperations & VK_SUBGROUP_FEATURE_SHUFFLE_RELATIVE_BIT) w->subgroup_ops |= (1u << 5);
    if (sg_props.supportedOperations & VK_SUBGROUP_FEATURE_CLUSTERED_BIT) w->subgroup_ops |= (1u << 6);
  }
  if (has_ext_host_ptr) {
    w->host_ptr_align = host_mem_props.minImportedHostPointerAlignment;
  }
  if (has_ext_push_desc) {
    w->max_push_descriptors = push_desc_props.maxPushDescriptors;
  }
  if (has_ext_pci) {
    w->has_pci_bus_info = true;
    w->pci_domain = pci_props.pciDomain;
    w->pci_bus = pci_props.pciBus;
    w->pci_device = pci_props.pciDevice;
    w->pci_function = pci_props.pciFunction;
  }
  w->drm_primary_major = -1;
  w->drm_primary_minor = -1;
  w->drm_render_major = -1;
  w->drm_render_minor = -1;
  if (has_ext_drm) {
    w->has_drm_props = true;
    if (drm_props.hasPrimary) {
      w->drm_primary_major = drm_props.primaryMajor;
      w->drm_primary_minor = drm_props.primaryMinor;
    }
    if (drm_props.hasRender) {
      w->drm_render_major = drm_props.renderMajor;
      w->drm_render_minor = drm_props.renderMinor;
    }
  }

  void *feat12_avail_next = NULL;
  VkPhysicalDeviceVulkan13Features feat13_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_FEATURES,
  };
  VkPhysicalDeviceDynamicRenderingFeatures dyn_render_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DYNAMIC_RENDERING_FEATURES,
  };
  VkPhysicalDeviceSynchronization2Features sync2_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SYNCHRONIZATION_2_FEATURES,
  };
  VkPhysicalDeviceExtendedDynamicStateFeaturesEXT eds_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTENDED_DYNAMIC_STATE_FEATURES_EXT,
  };
  VkPhysicalDeviceExtendedDynamicState2FeaturesEXT eds2_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTENDED_DYNAMIC_STATE_2_FEATURES_EXT,
  };
  VkPhysicalDeviceSubgroupSizeControlFeatures sg_ctrl_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SUBGROUP_SIZE_CONTROL_FEATURES,
  };
  if (dev_is_vk13) {
    feat13_avail.pNext = feat12_avail_next;
    feat12_avail_next = &feat13_avail;
  } else {
    if (has_ext_dyn_render) {
      dyn_render_avail.pNext = feat12_avail_next;
      feat12_avail_next = &dyn_render_avail;
    }
    if (has_ext_sync2) {
      sync2_avail.pNext = feat12_avail_next;
      feat12_avail_next = &sync2_avail;
    }
    if (has_ext_eds) {
      eds_avail.pNext = feat12_avail_next;
      feat12_avail_next = &eds_avail;
    }
    if (has_ext_eds2) {
      eds2_avail.pNext = feat12_avail_next;
      feat12_avail_next = &eds2_avail;
    }
    if (has_ext_sg_size_ctrl) {
      sg_ctrl_avail.pNext = feat12_avail_next;
      feat12_avail_next = &sg_ctrl_avail;
    }
  }
#ifdef VK_KHR_SHADER_BFLOAT16_EXTENSION_NAME
  VkPhysicalDeviceShaderBfloat16FeaturesKHR bf16_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_BFLOAT16_FEATURES_KHR,
  };
  if (has_ext_bf16) {
    bf16_avail.pNext = feat12_avail_next;
    feat12_avail_next = &bf16_avail;
  }
#endif
#ifdef VK_KHR_COOPERATIVE_MATRIX_EXTENSION_NAME
  VkPhysicalDeviceCooperativeMatrixFeaturesKHR coop_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_COOPERATIVE_MATRIX_FEATURES_KHR,
  };
  if (has_ext_coop_mat) {
    coop_avail.pNext = feat12_avail_next;
    feat12_avail_next = &coop_avail;
  }
#endif
#if defined(VK_KHR_ACCELERATION_STRUCTURE_EXTENSION_NAME) && defined(VK_KHR_RAY_QUERY_EXTENSION_NAME)
  VkPhysicalDeviceAccelerationStructureFeaturesKHR as_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ACCELERATION_STRUCTURE_FEATURES_KHR,
  };
  VkPhysicalDeviceRayQueryFeaturesKHR rq_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_RAY_QUERY_FEATURES_KHR,
  };
  if (has_ext_accel_struct && has_ext_ray_query && has_ext_deferred_host) {
    as_avail.pNext = feat12_avail_next;
    feat12_avail_next = &as_avail;
    rq_avail.pNext = feat12_avail_next;
    feat12_avail_next = &rq_avail;
  }
#endif
#ifdef VK_EXT_ROBUSTNESS_2_EXTENSION_NAME
  VkPhysicalDeviceRobustness2FeaturesEXT robust2_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ROBUSTNESS_2_FEATURES_EXT,
  };
  if (has_ext_robust2) {
    robust2_avail.pNext = feat12_avail_next;
    feat12_avail_next = &robust2_avail;
  }
#endif
#ifdef VK_EXT_IMAGE_ROBUSTNESS_EXTENSION_NAME
  VkPhysicalDeviceImageRobustnessFeaturesEXT img_robust_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_ROBUSTNESS_FEATURES_EXT,
  };
  if (!dev_is_vk13 && has_ext_img_robust) {
    img_robust_avail.pNext = feat12_avail_next;
    feat12_avail_next = &img_robust_avail;
  }
#endif
  VkPhysicalDeviceDynamicRenderingLocalReadFeaturesKHR local_read_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DYNAMIC_RENDERING_LOCAL_READ_FEATURES_KHR,
  };
  if (has_ext_local_read) {
    local_read_avail.pNext = feat12_avail_next;
    feat12_avail_next = &local_read_avail;
  }
  VkPhysicalDeviceRasterizationOrderAttachmentAccessFeaturesEXT raster_order_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_RASTERIZATION_ORDER_ATTACHMENT_ACCESS_FEATURES_EXT,
  };
  if (has_ext_raster_order || has_arm_raster_order) {
    raster_order_avail.pNext = feat12_avail_next;
    feat12_avail_next = &raster_order_avail;
  }
  VkPhysicalDeviceAttachmentFeedbackLoopLayoutFeaturesEXT fb_loop_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ATTACHMENT_FEEDBACK_LOOP_LAYOUT_FEATURES_EXT,
  };
  if (has_ext_fb_loop) {
    fb_loop_avail.pNext = feat12_avail_next;
    feat12_avail_next = &fb_loop_avail;
  }
  VkPhysicalDeviceVulkan12Features feat12_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES,
      .pNext = feat12_avail_next,
  };
  VkPhysicalDeviceVulkan11Features feat11_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_1_FEATURES,
      .pNext = &feat12_avail,
  };
  VkPhysicalDeviceFeatures2 feat2_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2,
      .pNext = &feat11_avail,
  };
  vkGetPhysicalDeviceFeatures2(w->phys_dev, &feat2_avail);

  w->has_fp16 = feat12_avail.shaderFloat16 && feat11_avail.storageBuffer16BitAccess;
  w->has_int16 = feat2_avail.features.shaderInt16 != VK_FALSE;
  w->has_int8 = feat12_avail.shaderInt8 != VK_FALSE;
  w->has_storage_16bit = feat11_avail.storageBuffer16BitAccess != VK_FALSE;
  w->has_storage_8bit = feat12_avail.storageBuffer8BitAccess != VK_FALSE;
  w->has_int64 = feat2_avail.features.shaderInt64 != VK_FALSE;
  w->has_subgroup_extended_types = feat12_avail.shaderSubgroupExtendedTypes != VK_FALSE;
  w->has_mirror_clamp = feat12_avail.samplerMirrorClampToEdge != VK_FALSE;
  w->has_anisotropy = feat2_avail.features.samplerAnisotropy != VK_FALSE;
  w->has_fill_mode_non_solid = feat2_avail.features.fillModeNonSolid != VK_FALSE;
  w->has_depth_clamp = feat2_avail.features.depthClamp != VK_FALSE;
  w->has_depth_bias_clamp = feat2_avail.features.depthBiasClamp != VK_FALSE;
  w->has_independent_blend = feat2_avail.features.independentBlend != VK_FALSE;
  w->has_multi_viewport = feat2_avail.features.multiViewport != VK_FALSE;
  w->has_dual_src_blend = feat2_avail.features.dualSrcBlend != VK_FALSE;
  w->has_image_cube_array = feat2_avail.features.imageCubeArray != VK_FALSE;
  w->has_shader_output_layer = feat12_avail.shaderOutputLayer != VK_FALSE;
  w->has_shader_clip_distance = feat2_avail.features.shaderClipDistance != VK_FALSE;
  w->has_sample_rate_shading = feat2_avail.features.sampleRateShading != VK_FALSE;
  w->has_occlusion_query_precise = feat2_avail.features.occlusionQueryPrecise != VK_FALSE;
  {
    const char *sw_bc_env = getenv("KIDO_VK_FORCE_SW_BC");
    w->force_sw_bc = (sw_bc_env && strcmp(sw_bc_env, "1") == 0);
    w->has_texture_compression_bc =
        (feat2_avail.features.textureCompressionBC != VK_FALSE) && !w->force_sw_bc;
  }

  VkFormatProperties d24_props;
  vkGetPhysicalDeviceFormatProperties(w->phys_dev, VK_FORMAT_D24_UNORM_S8_UINT, &d24_props);
  w->fallback_d32s8 = (d24_props.optimalTilingFeatures & VK_FORMAT_FEATURE_DEPTH_STENCIL_ATTACHMENT_BIT) == 0;

#ifdef VK_KHR_COOPERATIVE_MATRIX_EXTENSION_NAME
  if (has_ext_coop_mat && coop_avail.cooperativeMatrix &&
      (coop_props.cooperativeMatrixSupportedStages & VK_SHADER_STAGE_COMPUTE_BIT) &&
      feat12_avail.vulkanMemoryModel && feat12_avail.vulkanMemoryModelDeviceScope) {
    PFN_vkGetPhysicalDeviceCooperativeMatrixPropertiesKHR pfn_coop =
        (PFN_vkGetPhysicalDeviceCooperativeMatrixPropertiesKHR)vkGetInstanceProcAddr(
            w->instance, "vkGetPhysicalDeviceCooperativeMatrixPropertiesKHR");
    if (pfn_coop) {
      uint32_t cm_count = 0;
      if (pfn_coop(w->phys_dev, &cm_count, NULL) == VK_SUCCESS && cm_count > 0) {
        VkCooperativeMatrixPropertiesKHR *cm_props = calloc(cm_count, sizeof(*cm_props));
        if (cm_props) {
          for (uint32_t i = 0; i < cm_count; i++) {
            cm_props[i].sType = VK_STRUCTURE_TYPE_COOPERATIVE_MATRIX_PROPERTIES_KHR;
          }
          VkResult cmr = pfn_coop(w->phys_dev, &cm_count, cm_props);
          if (cmr == VK_SUCCESS || cmr == VK_INCOMPLETE) {
            bool fp16_f16 = false;
            bool fp16_f32 = false;
            bool fp32_f32 = false;
            for (uint32_t i = 0; i < cm_count; i++) {
              const VkCooperativeMatrixPropertiesKHR *m = &cm_props[i];
              if (m->scope != VK_SCOPE_SUBGROUP_KHR || m->saturatingAccumulation) continue;
              if (m->MSize != 8u || m->NSize != 8u || m->KSize != 8u) continue;
              if (m->AType == VK_COMPONENT_TYPE_FLOAT16_KHR &&
                  m->BType == VK_COMPONENT_TYPE_FLOAT16_KHR &&
                  m->CType == VK_COMPONENT_TYPE_FLOAT16_KHR &&
                  m->ResultType == VK_COMPONENT_TYPE_FLOAT16_KHR) {
                fp16_f16 = true;
              } else if (m->AType == VK_COMPONENT_TYPE_FLOAT16_KHR &&
                         m->BType == VK_COMPONENT_TYPE_FLOAT16_KHR &&
                         m->CType == VK_COMPONENT_TYPE_FLOAT32_KHR &&
                         m->ResultType == VK_COMPONENT_TYPE_FLOAT32_KHR) {
                fp16_f32 = true;
              } else if (m->AType == VK_COMPONENT_TYPE_FLOAT32_KHR &&
                         m->BType == VK_COMPONENT_TYPE_FLOAT32_KHR &&
                         m->CType == VK_COMPONENT_TYPE_FLOAT32_KHR &&
                         m->ResultType == VK_COMPONENT_TYPE_FLOAT32_KHR) {
                fp32_f32 = true;
              }
            }
            w->has_coop_matrix_fp16_8x8 = w->has_fp16 && fp16_f16 && fp16_f32;
            w->has_coop_matrix_fp32_8x8 = fp32_f32;
          }
          free(cm_props);
        }
      }
    }
  }
#endif

  const char *enabled_exts[32];
  uint32_t enabled_ext_count = 0;
  if (has_ext_mem_fd && has_ext_dmabuf) {
    enabled_exts[enabled_ext_count++] = VK_KHR_EXTERNAL_MEMORY_FD_EXTENSION_NAME;
    enabled_exts[enabled_ext_count++] = VK_EXT_EXTERNAL_MEMORY_DMA_BUF_EXTENSION_NAME;
    w->has_dmabuf_ext = true;
    if (has_ext_drm_mod) {
      if (has_ext_img_fmt_list) {
        enabled_exts[enabled_ext_count++] = VK_KHR_IMAGE_FORMAT_LIST_EXTENSION_NAME;
      }
      enabled_exts[enabled_ext_count++] = VK_EXT_IMAGE_DRM_FORMAT_MODIFIER_EXTENSION_NAME;
      w->has_drm_mod_ext = true;
    }
  }
  if (has_ext_sem_fd) {
    enabled_exts[enabled_ext_count++] = VK_KHR_EXTERNAL_SEMAPHORE_FD_EXTENSION_NAME;
    w->has_ext_sem_fd = true;
  }
  if (has_ext_host_ptr) {
    enabled_exts[enabled_ext_count++] = VK_EXT_EXTERNAL_MEMORY_HOST_EXTENSION_NAME;
    w->has_host_ptr_ext = true;
  }

  void *feat12_en_next = NULL;
  VkPhysicalDeviceVulkan13Features feat13_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_FEATURES,
  };
  VkPhysicalDeviceDynamicRenderingFeatures dyn_render_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DYNAMIC_RENDERING_FEATURES,
  };
  VkPhysicalDeviceSynchronization2Features sync2_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SYNCHRONIZATION_2_FEATURES,
  };
  VkPhysicalDeviceExtendedDynamicStateFeaturesEXT eds_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTENDED_DYNAMIC_STATE_FEATURES_EXT,
  };
  VkPhysicalDeviceExtendedDynamicState2FeaturesEXT eds2_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTENDED_DYNAMIC_STATE_2_FEATURES_EXT,
  };
  VkPhysicalDeviceSubgroupSizeControlFeatures sg_ctrl_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SUBGROUP_SIZE_CONTROL_FEATURES,
  };
  if (dev_is_vk13) {
    if (feat13_avail.dynamicRendering) {
      feat13_en.dynamicRendering = VK_TRUE;
      w->has_dynamic_rendering = true;
    }
    if (feat13_avail.synchronization2) {
      feat13_en.synchronization2 = VK_TRUE;
      w->has_sync2 = true;
    }
    if (feat13_avail.maintenance4) {
      feat13_en.maintenance4 = VK_TRUE;
    }
    if (feat13_avail.robustImageAccess) {
      feat13_en.robustImageAccess = VK_TRUE;
      w->has_robust_image_access = true;
    }
    if (feat13_avail.subgroupSizeControl) {
      feat13_en.subgroupSizeControl = VK_TRUE;
      w->has_subgroup_size_control = true;
    }
    feat13_en.pNext = feat12_en_next;
    feat12_en_next = &feat13_en;
  } else {
    if (has_ext_dyn_render && dyn_render_avail.dynamicRendering) {
      enabled_exts[enabled_ext_count++] = VK_KHR_DYNAMIC_RENDERING_EXTENSION_NAME;
      dyn_render_en.dynamicRendering = VK_TRUE;
      dyn_render_en.pNext = feat12_en_next;
      feat12_en_next = &dyn_render_en;
      w->has_dynamic_rendering = true;
    }
    if (has_ext_sync2 && sync2_avail.synchronization2) {
      enabled_exts[enabled_ext_count++] = VK_KHR_SYNCHRONIZATION_2_EXTENSION_NAME;
      sync2_en.synchronization2 = VK_TRUE;
      sync2_en.pNext = feat12_en_next;
      feat12_en_next = &sync2_en;
      w->has_sync2 = true;
    }
    if (has_ext_eds && eds_avail.extendedDynamicState) {
      enabled_exts[enabled_ext_count++] = VK_EXT_EXTENDED_DYNAMIC_STATE_EXTENSION_NAME;
      eds_en.extendedDynamicState = VK_TRUE;
      eds_en.pNext = feat12_en_next;
      feat12_en_next = &eds_en;
    }
    if (has_ext_eds2 && eds2_avail.extendedDynamicState2) {
      enabled_exts[enabled_ext_count++] = VK_EXT_EXTENDED_DYNAMIC_STATE_2_EXTENSION_NAME;
      eds2_en.extendedDynamicState2 = VK_TRUE;
      eds2_en.pNext = feat12_en_next;
      feat12_en_next = &eds2_en;
    }
#ifdef VK_EXT_SUBGROUP_SIZE_CONTROL_EXTENSION_NAME
    if (has_ext_sg_size_ctrl && sg_ctrl_avail.subgroupSizeControl) {
      enabled_exts[enabled_ext_count++] = VK_EXT_SUBGROUP_SIZE_CONTROL_EXTENSION_NAME;
      sg_ctrl_en.subgroupSizeControl = VK_TRUE;
      sg_ctrl_en.pNext = feat12_en_next;
      feat12_en_next = &sg_ctrl_en;
      w->has_subgroup_size_control = true;
    }
#endif
  }
#ifdef VK_KHR_SHADER_BFLOAT16_EXTENSION_NAME
  VkPhysicalDeviceShaderBfloat16FeaturesKHR bf16_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_BFLOAT16_FEATURES_KHR,
  };
  if (has_ext_bf16 && bf16_avail.shaderBFloat16Type) {
    enabled_exts[enabled_ext_count++] = VK_KHR_SHADER_BFLOAT16_EXTENSION_NAME;
    bf16_en.shaderBFloat16Type = VK_TRUE;
    bf16_en.pNext = feat12_en_next;
    feat12_en_next = &bf16_en;
    w->has_bf16 = true;
  }
#endif
#ifdef VK_KHR_COOPERATIVE_MATRIX_EXTENSION_NAME
  VkPhysicalDeviceCooperativeMatrixFeaturesKHR coop_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_COOPERATIVE_MATRIX_FEATURES_KHR,
  };
  if (w->has_coop_matrix_fp16_8x8 || w->has_coop_matrix_fp32_8x8) {
    enabled_exts[enabled_ext_count++] = VK_KHR_COOPERATIVE_MATRIX_EXTENSION_NAME;
    coop_en.cooperativeMatrix = VK_TRUE;
    coop_en.pNext = feat12_en_next;
    feat12_en_next = &coop_en;
  }
#endif
#if defined(VK_KHR_ACCELERATION_STRUCTURE_EXTENSION_NAME) && defined(VK_KHR_RAY_QUERY_EXTENSION_NAME) && \
    defined(VK_KHR_DEFERRED_HOST_OPERATIONS_EXTENSION_NAME)
  VkPhysicalDeviceAccelerationStructureFeaturesKHR as_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ACCELERATION_STRUCTURE_FEATURES_KHR,
  };
  VkPhysicalDeviceRayQueryFeaturesKHR rq_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_RAY_QUERY_FEATURES_KHR,
  };
  bool rt_disabled_env = (getenv("KIDO_VK_NO_RAYTRACING") != NULL);
  if (!rt_disabled_env && has_ext_accel_struct && has_ext_ray_query && has_ext_deferred_host &&
      feat12_avail.bufferDeviceAddress && as_avail.accelerationStructure && rq_avail.rayQuery) {
    enabled_exts[enabled_ext_count++] = VK_KHR_ACCELERATION_STRUCTURE_EXTENSION_NAME;
    enabled_exts[enabled_ext_count++] = VK_KHR_RAY_QUERY_EXTENSION_NAME;
    enabled_exts[enabled_ext_count++] = VK_KHR_DEFERRED_HOST_OPERATIONS_EXTENSION_NAME;
    if (has_ext_buf_dev_addr && !dev_is_vk13) {
      enabled_exts[enabled_ext_count++] = VK_KHR_BUFFER_DEVICE_ADDRESS_EXTENSION_NAME;
    }
    as_en.accelerationStructure = VK_TRUE;
    as_en.pNext = feat12_en_next;
    feat12_en_next = &as_en;
    rq_en.rayQuery = VK_TRUE;
    rq_en.pNext = feat12_en_next;
    feat12_en_next = &rq_en;
    w->has_raytracing = true;
    w->rt_limits.min_scratch_align =
        as_props.minAccelerationStructureScratchOffsetAlignment
            ? as_props.minAccelerationStructureScratchOffsetAlignment
            : 64u;
    w->rt_limits.max_geometry_count = as_props.maxGeometryCount;
    w->rt_limits.max_instance_count = as_props.maxInstanceCount;
    w->rt_limits.max_primitive_count = as_props.maxPrimitiveCount;
  }
#endif

#ifdef VK_EXT_IMAGE_ROBUSTNESS_EXTENSION_NAME
  VkPhysicalDeviceImageRobustnessFeaturesEXT img_robust_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_ROBUSTNESS_FEATURES_EXT,
  };
  if (!dev_is_vk13 && has_ext_img_robust && img_robust_avail.robustImageAccess) {
    enabled_exts[enabled_ext_count++] = VK_EXT_IMAGE_ROBUSTNESS_EXTENSION_NAME;
    img_robust_en.robustImageAccess = VK_TRUE;
    img_robust_en.pNext = feat12_en_next;
    feat12_en_next = &img_robust_en;
    w->has_robust_image_access = true;
  }
#endif
#ifdef VK_EXT_ROBUSTNESS_2_EXTENSION_NAME
  VkPhysicalDeviceRobustness2FeaturesEXT robust2_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ROBUSTNESS_2_FEATURES_EXT,
  };
  if (has_ext_robust2 && (robust2_avail.robustBufferAccess2 || robust2_avail.robustImageAccess2)) {
    enabled_exts[enabled_ext_count++] = VK_EXT_ROBUSTNESS_2_EXTENSION_NAME;
    robust2_en.robustBufferAccess2 = robust2_avail.robustBufferAccess2;
    robust2_en.robustImageAccess2 = robust2_avail.robustImageAccess2;
    robust2_en.nullDescriptor = VK_FALSE;
    robust2_en.pNext = feat12_en_next;
    feat12_en_next = &robust2_en;
    w->has_robust_buffer_access2 = robust2_avail.robustBufferAccess2 != VK_FALSE;
    w->has_robust_image_access2 = robust2_avail.robustImageAccess2 != VK_FALSE;
  }
#endif

  if (!feat2_avail.features.robustBufferAccess && !w->unsafe_allow_no_robust_buffer_access) {
    fprintf(stderr,
            "kido-vk-worker: GPU %s lacks required robustBufferAccess (pass --unsafe-no-robust-buffer-access only for local dev)\n",
            w->props.deviceName);
    return false;
  }
  w->has_robust_buffer_access = feat2_avail.features.robustBufferAccess != VK_FALSE;

  VkPhysicalDeviceDynamicRenderingLocalReadFeaturesKHR local_read_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DYNAMIC_RENDERING_LOCAL_READ_FEATURES_KHR,
  };
  bool no_local_read_env = (getenv("KIDO_VK_NO_LOCAL_READ") != NULL);
  if (!no_local_read_env && w->has_dynamic_rendering && has_ext_local_read &&
      local_read_avail.dynamicRenderingLocalRead) {
    enabled_exts[enabled_ext_count++] = VK_KHR_DYNAMIC_RENDERING_LOCAL_READ_EXTENSION_NAME;
    local_read_en.dynamicRenderingLocalRead = VK_TRUE;
    local_read_en.pNext = feat12_en_next;
    feat12_en_next = &local_read_en;
    w->has_dynamic_rendering_local_read = true;
  }
  VkPhysicalDeviceRasterizationOrderAttachmentAccessFeaturesEXT raster_order_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_RASTERIZATION_ORDER_ATTACHMENT_ACCESS_FEATURES_EXT,
  };
  if ((has_ext_raster_order || has_arm_raster_order) &&
      raster_order_avail.rasterizationOrderColorAttachmentAccess) {
    enabled_exts[enabled_ext_count++] =
        has_ext_raster_order ? VK_EXT_RASTERIZATION_ORDER_ATTACHMENT_ACCESS_EXTENSION_NAME
                             : VK_ARM_RASTERIZATION_ORDER_ATTACHMENT_ACCESS_EXTENSION_NAME;
    raster_order_en.rasterizationOrderColorAttachmentAccess = VK_TRUE;
    raster_order_en.pNext = feat12_en_next;
    feat12_en_next = &raster_order_en;
    w->has_raster_order_color_access = true;
  }
  VkPhysicalDeviceAttachmentFeedbackLoopLayoutFeaturesEXT fb_loop_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ATTACHMENT_FEEDBACK_LOOP_LAYOUT_FEATURES_EXT,
  };
  if (has_ext_fb_loop && fb_loop_avail.attachmentFeedbackLoopLayout) {
    enabled_exts[enabled_ext_count++] = VK_EXT_ATTACHMENT_FEEDBACK_LOOP_LAYOUT_EXTENSION_NAME;
    fb_loop_en.attachmentFeedbackLoopLayout = VK_TRUE;
    fb_loop_en.pNext = feat12_en_next;
    feat12_en_next = &fb_loop_en;
    w->has_att_feedback_loop = true;
  }
  bool no_push_desc_env = (getenv("KIDO_VK_NO_PUSH_DESC") != NULL);
  if (!no_push_desc_env && has_ext_push_desc && w->max_push_descriptors > 0u) {
    enabled_exts[enabled_ext_count++] = VK_KHR_PUSH_DESCRIPTOR_EXTENSION_NAME;
    w->has_push_descriptors = true;
  }
  if (has_ext_stencil_export) {
    enabled_exts[enabled_ext_count++] = VK_EXT_SHADER_STENCIL_EXPORT_EXTENSION_NAME;
    w->has_stencil_export = true;
  }

  bool enable_vk_mem_model = w->has_coop_matrix_fp16_8x8 || w->has_coop_matrix_fp32_8x8;
  VkPhysicalDeviceVulkan12Features feat12_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES,
      .pNext = feat12_en_next,
      .shaderFloat16 = feat12_avail.shaderFloat16,
      .shaderInt8 = feat12_avail.shaderInt8,
      .storageBuffer8BitAccess = feat12_avail.storageBuffer8BitAccess,
      .shaderSubgroupExtendedTypes = feat12_avail.shaderSubgroupExtendedTypes,
      .samplerMirrorClampToEdge = feat12_avail.samplerMirrorClampToEdge,
      .shaderOutputLayer = feat12_avail.shaderOutputLayer,
      .bufferDeviceAddress = w->has_raytracing ? VK_TRUE : VK_FALSE,
      .vulkanMemoryModel = enable_vk_mem_model ? VK_TRUE : VK_FALSE,
      .vulkanMemoryModelDeviceScope = enable_vk_mem_model ? VK_TRUE : VK_FALSE,
  };
  VkPhysicalDeviceVulkan11Features feat11_en = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_1_FEATURES,
      .pNext = &feat12_en,
      .storageBuffer16BitAccess = feat11_avail.storageBuffer16BitAccess,
      .uniformAndStorageBuffer16BitAccess = feat11_avail.uniformAndStorageBuffer16BitAccess,
  };
  VkPhysicalDeviceFeatures feat10_en = {
      .robustBufferAccess = w->has_robust_buffer_access ? VK_TRUE : VK_FALSE,
      .shaderInt16 = feat2_avail.features.shaderInt16,
      .shaderInt64 = feat2_avail.features.shaderInt64,
      .shaderClipDistance = feat2_avail.features.shaderClipDistance,
      .sampleRateShading = feat2_avail.features.sampleRateShading,
      .occlusionQueryPrecise = feat2_avail.features.occlusionQueryPrecise,
      .samplerAnisotropy = feat2_avail.features.samplerAnisotropy,
      .fillModeNonSolid = feat2_avail.features.fillModeNonSolid,
      .depthClamp = feat2_avail.features.depthClamp,
      .depthBiasClamp = feat2_avail.features.depthBiasClamp,
      .independentBlend = feat2_avail.features.independentBlend,
      .multiViewport = feat2_avail.features.multiViewport,
      .dualSrcBlend = feat2_avail.features.dualSrcBlend,
      .imageCubeArray = feat2_avail.features.imageCubeArray,
      .fragmentStoresAndAtomics = feat2_avail.features.fragmentStoresAndAtomics,
      .vertexPipelineStoresAndAtomics = feat2_avail.features.vertexPipelineStoresAndAtomics,
      .textureCompressionBC = w->has_texture_compression_bc ? VK_TRUE : VK_FALSE,
      .textureCompressionASTC_LDR = feat2_avail.features.textureCompressionASTC_LDR,
      .textureCompressionETC2 = feat2_avail.features.textureCompressionETC2,
  };

  float prio = 1.0f;
  VkDeviceQueueCreateInfo qci = {
      .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
      .queueFamilyIndex = w->queue_family,
      .queueCount = 1,
      .pQueuePriorities = &prio,
  };
  VkDeviceCreateInfo dci = {
      .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
      .pNext = &feat11_en,
      .queueCreateInfoCount = 1,
      .pQueueCreateInfos = &qci,
      .enabledExtensionCount = enabled_ext_count,
      .ppEnabledExtensionNames = enabled_exts,
      .pEnabledFeatures = &feat10_en,
  };
  vr = vkCreateDevice(w->phys_dev, &dci, NULL, &w->device);
  if (vr != VK_SUCCESS) {
    fprintf(stderr, "kido-vk-worker: vkCreateDevice(%s) failed (%d)\n", w->props.deviceName, vr);
    return false;
  }
  vkGetDeviceQueue(w->device, w->queue_family, 0, &w->queue);
  w->sync_epoch = 1ULL;

  {
    kido_vk_cache_key_t cache_key;
    memset(&cache_key, 0, sizeof(cache_key));
    cache_key.vendor_id = w->props.vendorID;
    cache_key.device_id = w->props.deviceID;
    cache_key.driver_version = w->props.driverVersion;
    cache_key.air2_abi_tag = ((uint32_t)KMTL_PROTO_VERSION << 16) ^
                             ((uint32_t)(AIR2_LOCAL_SIZE_ID_BASE & 0xFFFFu)) ^
                             ((w->subgroup_size & 0xFFu) << 8) ^
                             (w->has_subgroup_size_control ? 1u : 0u);
    memcpy(cache_key.pipeline_cache_uuid, w->props.pipelineCacheUUID, VK_UUID_SIZE);
    (void)kido_vk_cache_open(&w->pipe_cache, w->device, &cache_key, NULL);
  }

  if (w->has_dmabuf_ext) {
    w->pfn_get_mem_fd_props = (PFN_vkGetMemoryFdPropertiesKHR)vkGetDeviceProcAddr(
        w->device, "vkGetMemoryFdPropertiesKHR");
    w->pfn_get_mem_fd = (PFN_vkGetMemoryFdKHR)vkGetDeviceProcAddr(
        w->device, "vkGetMemoryFdKHR");
    if (!w->pfn_get_mem_fd_props) w->has_dmabuf_ext = false;
  }
  if (w->has_ext_sem_fd) {
    w->pfn_get_sem_fd = (PFN_vkGetSemaphoreFdKHR)vkGetDeviceProcAddr(
        w->device, "vkGetSemaphoreFdKHR");
    if (!w->pfn_get_sem_fd) w->has_ext_sem_fd = false;
  }
  if (w->has_host_ptr_ext) {
    w->pfn_get_mem_host_ptr_props = (PFN_vkGetMemoryHostPointerPropertiesEXT)vkGetDeviceProcAddr(
        w->device, "vkGetMemoryHostPointerPropertiesEXT");
    if (!w->pfn_get_mem_host_ptr_props) w->has_host_ptr_ext = false;
  }
  if (w->has_raytracing) {
    if (!vk_rt_load_funcs(w->device, &w->rt_fn)) {
      w->has_raytracing = false;
    }
  }

  /* Resolve Vulkan 1.3 core (or 1.2 KHR/EXT fallback) dynamic rendering & sync2 entry points. */
  if (w->has_dynamic_rendering) {
    w->pfn_cmd_begin_rendering = (PFN_vkCmdBeginRendering)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdBeginRendering" : "vkCmdBeginRenderingKHR");
    w->pfn_cmd_end_rendering = (PFN_vkCmdEndRendering)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdEndRendering" : "vkCmdEndRenderingKHR");
    if (!w->pfn_cmd_begin_rendering || !w->pfn_cmd_end_rendering) w->has_dynamic_rendering = false;
  }
  if (w->has_sync2) {
    w->pfn_cmd_pipeline_barrier2 = (PFN_vkCmdPipelineBarrier2)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdPipelineBarrier2" : "vkCmdPipelineBarrier2KHR");
    if (!w->pfn_cmd_pipeline_barrier2) w->has_sync2 = false;
  }
  if (w->has_push_descriptors) {
    w->pfn_cmd_push_descriptor_set = (PFN_vkCmdPushDescriptorSetKHR)vkGetDeviceProcAddr(
        w->device, "vkCmdPushDescriptorSetKHR");
    if (!w->pfn_cmd_push_descriptor_set) w->has_push_descriptors = false;
  }
  if (dev_is_vk13 || (eds_en.extendedDynamicState && eds2_en.extendedDynamicState2)) {
    w->pfn_cmd_set_viewport_with_count = (PFN_vkCmdSetViewportWithCount)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetViewportWithCount" : "vkCmdSetViewportWithCountEXT");
    w->pfn_cmd_set_scissor_with_count = (PFN_vkCmdSetScissorWithCount)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetScissorWithCount" : "vkCmdSetScissorWithCountEXT");
    w->pfn_cmd_set_cull_mode = (PFN_vkCmdSetCullMode)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetCullMode" : "vkCmdSetCullModeEXT");
    w->pfn_cmd_set_front_face = (PFN_vkCmdSetFrontFace)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetFrontFace" : "vkCmdSetFrontFaceEXT");
    w->pfn_cmd_set_primitive_topology = (PFN_vkCmdSetPrimitiveTopology)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetPrimitiveTopology" : "vkCmdSetPrimitiveTopologyEXT");
    w->pfn_cmd_set_depth_test_enable = (PFN_vkCmdSetDepthTestEnable)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetDepthTestEnable" : "vkCmdSetDepthTestEnableEXT");
    w->pfn_cmd_set_depth_write_enable = (PFN_vkCmdSetDepthWriteEnable)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetDepthWriteEnable" : "vkCmdSetDepthWriteEnableEXT");
    w->pfn_cmd_set_depth_compare_op = (PFN_vkCmdSetDepthCompareOp)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetDepthCompareOp" : "vkCmdSetDepthCompareOpEXT");
    w->pfn_cmd_set_stencil_test_enable = (PFN_vkCmdSetStencilTestEnable)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetStencilTestEnable" : "vkCmdSetStencilTestEnableEXT");
    w->pfn_cmd_set_stencil_op = (PFN_vkCmdSetStencilOp)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetStencilOp" : "vkCmdSetStencilOpEXT");
    w->pfn_cmd_set_depth_bias_enable = (PFN_vkCmdSetDepthBiasEnable)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetDepthBiasEnable" : "vkCmdSetDepthBiasEnableEXT");
    w->pfn_cmd_set_primitive_restart_enable = (PFN_vkCmdSetPrimitiveRestartEnable)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdSetPrimitiveRestartEnable" : "vkCmdSetPrimitiveRestartEnableEXT");
    w->pfn_cmd_bind_vertex_buffers2 = (PFN_vkCmdBindVertexBuffers2)vkGetDeviceProcAddr(
        w->device, dev_is_vk13 ? "vkCmdBindVertexBuffers2" : "vkCmdBindVertexBuffers2EXT");
    w->has_ext_dyn_state =
        w->pfn_cmd_set_viewport_with_count && w->pfn_cmd_set_scissor_with_count &&
        w->pfn_cmd_set_cull_mode && w->pfn_cmd_set_front_face &&
        w->pfn_cmd_set_primitive_topology && w->pfn_cmd_set_depth_test_enable &&
        w->pfn_cmd_set_depth_write_enable && w->pfn_cmd_set_depth_compare_op &&
        w->pfn_cmd_set_stencil_test_enable && w->pfn_cmd_set_stencil_op &&
        w->pfn_cmd_set_depth_bias_enable && w->pfn_cmd_bind_vertex_buffers2;
  }
  w->has_graphics = w->queue_has_graphics && w->has_dynamic_rendering && w->has_sync2 &&
                    w->has_ext_dyn_state && (getenv("KIDO_VK_COMPUTE_ONLY") == NULL);

  {
    uint32_t req_imm = 0u;
    const char *imm_bytes_env = getenv("KIDO_VK_IMMEDIATE_BYTES");
    if (imm_bytes_env && imm_bytes_env[0] != '\0') {
      char *end = NULL;
      unsigned long v = strtoul(imm_bytes_env, &end, 10);
      if (end && *end == '\0' && v <= KIDO_AIR2_MAX_IMMEDIATE_BYTES) {
        req_imm = (uint32_t)v;
      }
    } else {
      const char *imm_env = getenv("KIDO_VK_IMMEDIATE");
      if (imm_env && strcmp(imm_env, "1") == 0) {
        req_imm = KIDO_AIR2_MAX_IMMEDIATE_BYTES;
      }
    }
    w->max_immediate_bytes =
        kido_air2_effective_immediate_bytes(w->props.limits.maxPushConstantsSize, req_imm);
  }

  VkCommandPoolCreateInfo cpci = {
      .sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
      .flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT,
      .queueFamilyIndex = w->queue_family,
  };
  if (vkCreateCommandPool(w->device, &cpci, NULL, &w->cmd_pool) != VK_SUCCESS) return false;

  VkCommandBufferAllocateInfo aux_cbai = {
      .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
      .commandPool = w->cmd_pool,
      .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
      .commandBufferCount = 1,
  };
  if (vkAllocateCommandBuffers(w->device, &aux_cbai, &w->aux_cmd_buf) != VK_SUCCESS) return false;
  VkFenceCreateInfo fci = {.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO};
  if (vkCreateFence(w->device, &fci, NULL, &w->aux_fence) != VK_SUCCESS) return false;

  w->staging_align = w->props.limits.minStorageBufferOffsetAlignment;
  if (w->staging_align < 16) w->staging_align = 16;

  uint64_t slot_staging = KMTL_STAGING_BYTES;
  for (int attempt = 0; attempt < 2; attempt++) {
    if (alloc_staging_vk_buffer(w, slot_staging, &w->xfer_staging_buf, &w->xfer_staging_mem,
                                &w->xfer_staging_ptr)) {
      w->slot_staging_bytes = slot_staging;
      break;
    }
    slot_staging = KMTL_STAGING_FALLBACK_BYTES;
  }
  if (!w->xfer_staging_ptr) return false;

  uint32_t init_slots = KMTL_INIT_CMD_SLOTS;
  if (w->max_inflight_cmds > 0 && w->max_inflight_cmds < init_slots) {
    init_slots = w->max_inflight_cmds;
  }
  if (!inflight_reserve(w, init_slots)) return false;
  for (uint32_t i = 0; i < init_slots; i++) {
    vk_cmd_slot_t *s = cmd_slot_create(w, true);
    if (!s) return false;
    cmd_slot_release_idle(w, s);
  }

  w->udmabuf_fd = open("/dev/udmabuf", O_RDWR | O_CLOEXEC);
  if (w->shm_base && w->shm_size > 0u) {
    (void)madvise(w->shm_base, (size_t)w->shm_size, MADV_NOHUGEPAGE);
  }
  if (w->udmabuf_fd >= 0) {
    char krel[128] = {0};
    const char *thp_mode = NULL;
    if (linux_udmabuf_thp_bug_active(krel, sizeof(krel), &thp_mode)) {
      fprintf(stderr,
              "kido-vk-worker: WARNING: Linux %s has shmem THP %s; disabling udmabuf to avoid "
              "THP folio scatterlist corruption (commit 5bf888673e0d)\n",
              krel, thp_mode ? thp_mode : "[forced]");
      close(w->udmabuf_fd);
      w->udmabuf_fd = -1;
    }
  }
  if (w->has_dmabuf_ext || w->has_host_ptr_ext) {
    VkExternalMemoryHandleTypeFlags probe_types[2];
    size_t n_probe_types = 0;
    if (w->has_dmabuf_ext) probe_types[n_probe_types++] = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT;
    if (w->has_host_ptr_ext) probe_types[n_probe_types++] = VK_EXTERNAL_MEMORY_HANDLE_TYPE_HOST_ALLOCATION_BIT_EXT;
    const uint64_t probe_sizes[3] = {w->host_page_size, 65536u, 1048576u};
    for (size_t pt = 0; pt < n_probe_types; pt++) {
      for (size_t ps = 0; ps < 3; ps++) {
        uint64_t psz = probe_sizes[ps];
        if (psz < w->host_page_size) psz = w->host_page_size;
        VkExternalMemoryBufferCreateInfo probe_ext = {
            .sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO,
            .handleTypes = probe_types[pt],
        };
        VkBufferCreateInfo probe_bci = {
            .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
            .pNext = &probe_ext,
            .size = psz,
            .usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
                     VK_BUFFER_USAGE_TRANSFER_DST_BIT | VK_BUFFER_USAGE_INDIRECT_BUFFER_BIT |
                     VK_BUFFER_USAGE_VERTEX_BUFFER_BIT | VK_BUFFER_USAGE_INDEX_BUFFER_BIT |
                     VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT,
            .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
        };
        VkBuffer probe_buf = VK_NULL_HANDLE;
        if (vkCreateBuffer(w->device, &probe_bci, NULL, &probe_buf) == VK_SUCCESS) {
          VkMemoryRequirements mr;
          vkGetBufferMemoryRequirements(w->device, probe_buf, &mr);
          if (mr.size > psz) {
            uint64_t pad = mr.size - psz;
            if (pad > w->buf_extra_pad) w->buf_extra_pad = pad;
          }
          vkDestroyBuffer(w->device, probe_buf, NULL);
        }
      }
    }
  }

  if (!probe_gpu_dma_coherency(w)) {
    fprintf(stderr, "kido-vk-worker: GPU coherency probe timed out; aborting init\n");
    return false;
  }

  /* Create fallback zero buffer, default linear/clamp sampler, and 1x1 2D/3D zero
     textures so uber-shaders (e.g. CoreAnimation) with statically-unused unbound
     descriptor slots execute cleanly like Apple Metal. */
  {
    VkSamplerCreateInfo dsci = {
        .sType = VK_STRUCTURE_TYPE_SAMPLER_CREATE_INFO,
        .magFilter = VK_FILTER_LINEAR,
        .minFilter = VK_FILTER_LINEAR,
        .mipmapMode = VK_SAMPLER_MIPMAP_MODE_LINEAR,
        .addressModeU = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE,
        .addressModeV = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE,
        .addressModeW = VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE,
        .maxLod = 32.0f,
    };
    (void)vkCreateSampler(w->device, &dsci, NULL, &w->dummy_sampler);

    VkBufferCreateInfo dbci = {
        .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
        .size = 4096u,
        .usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT,
        .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
    };
    if (vkCreateBuffer(w->device, &dbci, NULL, &w->dummy_buf) == VK_SUCCESS) {
      VkMemoryRequirements dmr;
      vkGetBufferMemoryRequirements(w->device, w->dummy_buf, &dmr);
      int mt = find_memory_type(&w->mem_props, dmr.memoryTypeBits,
                                VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                    VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
      if (mt < 0) mt = find_memory_type(&w->mem_props, dmr.memoryTypeBits,
                                        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT);
      if (mt >= 0) {
        VkMemoryAllocateInfo dmai = {
            .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
            .allocationSize = dmr.size,
            .memoryTypeIndex = (uint32_t)mt,
        };
        if (vkAllocateMemory(w->device, &dmai, NULL, &w->dummy_buf_mem) == VK_SUCCESS &&
            vkBindBufferMemory(w->device, w->dummy_buf, w->dummy_buf_mem, 0) == VK_SUCCESS) {
          void *p = NULL;
          if (vkMapMemory(w->device, w->dummy_buf_mem, 0, 4096u, 0, &p) == VK_SUCCESS) {
            memset(p, 0, 4096u);
            vkUnmapMemory(w->device, w->dummy_buf_mem);
          }
        } else {
          vkDestroyBuffer(w->device, w->dummy_buf, NULL);
          w->dummy_buf = VK_NULL_HANDLE;
          if (w->dummy_buf_mem) {
            vkFreeMemory(w->device, w->dummy_buf_mem, NULL);
            w->dummy_buf_mem = VK_NULL_HANDLE;
          }
        }
      }
    }

    for (int is3d = 0; is3d < 2; is3d++) {
      VkImageCreateInfo dici = {
          .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
          .imageType = is3d ? VK_IMAGE_TYPE_3D : VK_IMAGE_TYPE_2D,
          .format = VK_FORMAT_R8G8B8A8_UNORM,
          .extent = {1, 1, 1},
          .mipLevels = 1,
          .arrayLayers = 1,
          .samples = VK_SAMPLE_COUNT_1_BIT,
          .tiling = VK_IMAGE_TILING_OPTIMAL,
          .usage = VK_IMAGE_USAGE_SAMPLED_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT,
          .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
          .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED,
      };
      VkImage img = VK_NULL_HANDLE;
      VkDeviceMemory mem = VK_NULL_HANDLE;
      VkImageView view = VK_NULL_HANDLE;
      if (vkCreateImage(w->device, &dici, NULL, &img) == VK_SUCCESS) {
        VkMemoryRequirements imr;
        vkGetImageMemoryRequirements(w->device, img, &imr);
        int mt = find_memory_type(&w->mem_props, imr.memoryTypeBits,
                                  VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
        if (mt < 0) mt = find_memory_type(&w->mem_props, imr.memoryTypeBits, 0);
        if (mt >= 0) {
          VkMemoryAllocateInfo imai = {
              .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
              .allocationSize = imr.size,
              .memoryTypeIndex = (uint32_t)mt,
          };
          if (vkAllocateMemory(w->device, &imai, NULL, &mem) == VK_SUCCESS &&
              vkBindImageMemory(w->device, img, mem, 0) == VK_SUCCESS) {
            VkImageViewCreateInfo ivci = {
                .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
                .image = img,
                .viewType = is3d ? VK_IMAGE_VIEW_TYPE_3D : VK_IMAGE_VIEW_TYPE_2D,
                .format = VK_FORMAT_R8G8B8A8_UNORM,
                .subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1},
            };
            if (vkCreateImageView(w->device, &ivci, NULL, &view) == VK_SUCCESS) {
              if (is3d) {
                w->dummy_img_3d = img;
                w->dummy_img_3d_mem = mem;
                w->dummy_view_3d = view;
              } else {
                w->dummy_img_2d = img;
                w->dummy_img_2d_mem = mem;
                w->dummy_view_2d = view;
              }
              img = VK_NULL_HANDLE;
              mem = VK_NULL_HANDLE;
              view = VK_NULL_HANDLE;
            }
          }
        }
      }
      if (view) vkDestroyImageView(w->device, view, NULL);
      if (img) vkDestroyImage(w->device, img, NULL);
      if (mem) vkFreeMemory(w->device, mem, NULL);
    }

    if ((w->dummy_img_2d || w->dummy_img_3d) && w->aux_cmd_buf && w->aux_fence) {
      vkResetFences(w->device, 1, &w->aux_fence);
      vkResetCommandBuffer(w->aux_cmd_buf, 0);
      VkCommandBufferBeginInfo bi = {
          .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
          .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
      };
      if (vkBeginCommandBuffer(w->aux_cmd_buf, &bi) == VK_SUCCESS) {
        VkImage imgs[2] = {w->dummy_img_2d, w->dummy_img_3d};
        VkClearColorValue zero_col = {{0.0f, 0.0f, 0.0f, 0.0f}};
        VkImageSubresourceRange srr = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
        for (int k = 0; k < 2; k++) {
          if (!imgs[k]) continue;
          VkImageMemoryBarrier b1 = {
              .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,
              .dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
              .oldLayout = VK_IMAGE_LAYOUT_UNDEFINED,
              .newLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
              .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
              .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
              .image = imgs[k],
              .subresourceRange = srr,
          };
          vkCmdPipelineBarrier(w->aux_cmd_buf, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT,
                               VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, NULL, 0, NULL, 1, &b1);
          vkCmdClearColorImage(w->aux_cmd_buf, imgs[k], VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                               &zero_col, 1, &srr);
          VkImageMemoryBarrier b2 = {
              .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,
              .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
              .dstAccessMask = VK_ACCESS_SHADER_READ_BIT,
              .oldLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
              .newLayout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
              .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
              .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
              .image = imgs[k],
              .subresourceRange = srr,
          };
          vkCmdPipelineBarrier(w->aux_cmd_buf, VK_PIPELINE_STAGE_TRANSFER_BIT,
                               VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, 0, 0, NULL, 0, NULL, 1, &b2);
        }
        if (vkEndCommandBuffer(w->aux_cmd_buf) == VK_SUCCESS) {
          VkSubmitInfo si = {
              .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
              .commandBufferCount = 1,
              .pCommandBuffers = &w->aux_cmd_buf,
          };
          if (vkQueueSubmit(w->queue, 1, &si, w->aux_fence) == VK_SUCCESS) {
            (void)vkWaitForFences(w->device, 1, &w->aux_fence, VK_TRUE, 5000000000ULL);
          }
        }
      }
    }
  }

  /* Split compute/gfx chunks only on probed non-preemptive small GPUs (e.g. Broadcom V3D)
     or when an explicit control-plane quota flag is configured; preemptive GPUs run uncapped. */
  w->small_gpu = vk_is_small_gpu(&w->props, &w->mem_props);
  w->max_chunk_dispatches =
      w->cfg_chunk_dispatches > 0 ? w->cfg_chunk_dispatches : (w->small_gpu ? KMTL_CHUNK_MAX_DISP_SM : 0u);
  w->max_chunk_workgroups =
      w->cfg_chunk_workgroups > 0 ? w->cfg_chunk_workgroups : (w->small_gpu ? KMTL_CHUNK_MAX_WG_SM : 0ULL);

  const char *tier_name = (w->buf_tier == KMTL_BUF_TIER_DMABUF)     ? "dmabuf"
                          : (w->buf_tier == KMTL_BUF_TIER_HOST_PTR) ? "host_ptr"
                                                                    : "staging";
  fprintf(stderr,
          "kido-vk-worker: GPU=%s (graphics=%d subgroup=%u fp16=%d bf16=%d coop16=%d coop32=%d bc=%s tier=%s dma_coherent=%d vmm_coherent=%d small_gpu=%d timestamps=%d init_slots=%u max_inflight=%u chunk_disp=%u chunk_wg=%llu pad=%llu)\n",
          w->props.deviceName, w->has_graphics ? 1 : 0, w->subgroup_size, w->has_fp16 ? 1 : 0,
          w->has_bf16 ? 1 : 0, w->has_coop_matrix_fp16_8x8 ? 1 : 0,
          w->has_coop_matrix_fp32_8x8 ? 1 : 0,
          w->has_texture_compression_bc ? "hw" : (w->force_sw_bc ? "sw-forced" : "sw"),
          tier_name, w->dma_coherent ? 1 : 0,
          w->vmm_dma_coherent ? 1 : 0, w->small_gpu ? 1 : 0, w->has_timestamps ? 1 : 0,
          init_slots, w->max_inflight_cmds, w->max_chunk_dispatches,
          (unsigned long long)w->max_chunk_workgroups, (unsigned long long)w->buf_extra_pad);
  return true;
}

static void vk_destroy_device_objects(worker_t *w) {
  if (w->device) {
    if (w->slots_in_flight > 0) drain_all_inflight(w);
    vkDeviceWaitIdle(w->device);
    if (w->dummy_view_3d) {
      vkDestroyImageView(w->device, w->dummy_view_3d, NULL);
      w->dummy_view_3d = VK_NULL_HANDLE;
    }
    if (w->dummy_img_3d) {
      vkDestroyImage(w->device, w->dummy_img_3d, NULL);
      w->dummy_img_3d = VK_NULL_HANDLE;
    }
    if (w->dummy_img_3d_mem) {
      vkFreeMemory(w->device, w->dummy_img_3d_mem, NULL);
      w->dummy_img_3d_mem = VK_NULL_HANDLE;
    }
    if (w->dummy_view_2d) {
      vkDestroyImageView(w->device, w->dummy_view_2d, NULL);
      w->dummy_view_2d = VK_NULL_HANDLE;
    }
    if (w->dummy_img_2d) {
      vkDestroyImage(w->device, w->dummy_img_2d, NULL);
      w->dummy_img_2d = VK_NULL_HANDLE;
    }
    if (w->dummy_img_2d_mem) {
      vkFreeMemory(w->device, w->dummy_img_2d_mem, NULL);
      w->dummy_img_2d_mem = VK_NULL_HANDLE;
    }
    if (w->dummy_buf) {
      vkDestroyBuffer(w->device, w->dummy_buf, NULL);
      w->dummy_buf = VK_NULL_HANDLE;
    }
    if (w->dummy_buf_mem) {
      vkFreeMemory(w->device, w->dummy_buf_mem, NULL);
      w->dummy_buf_mem = VK_NULL_HANDLE;
    }
    if (w->dummy_sampler) {
      vkDestroySampler(w->device, w->dummy_sampler, NULL);
      w->dummy_sampler = VK_NULL_HANDLE;
    }
    if (w->xfer_staging_ptr && w->xfer_staging_mem) {
      vkUnmapMemory(w->device, w->xfer_staging_mem);
      w->xfer_staging_ptr = NULL;
    }
    if (w->xfer_staging_buf) {
      vkDestroyBuffer(w->device, w->xfer_staging_buf, NULL);
      w->xfer_staging_buf = VK_NULL_HANDLE;
    }
    if (w->xfer_staging_mem) {
      vkFreeMemory(w->device, w->xfer_staging_mem, NULL);
      w->xfer_staging_mem = VK_NULL_HANDLE;
    }
    for (size_t i = 0; i < w->all_slots_len; i++) {
      cmd_slot_destroy(w, w->all_slots[i]);
    }
    free(w->all_slots);
    free(w->free_slots);
    free(w->inflight);
    w->all_slots = NULL;
    w->all_slots_len = 0;
    w->all_slots_cap = 0;
    w->free_slots = NULL;
    w->free_slots_len = 0;
    w->free_slots_cap = 0;
    w->inflight = NULL;
    w->inflight_cap = 0;
    w->slot_head = 0;
    w->slot_tail = 0;
    w->slots_in_flight = 0;
    if (w->aux_fence) {
      vkDestroyFence(w->device, w->aux_fence, NULL);
      w->aux_fence = VK_NULL_HANDLE;
    }
    if (w->aux_cmd_buf && w->cmd_pool) {
      vkFreeCommandBuffers(w->device, w->cmd_pool, 1, &w->aux_cmd_buf);
      w->aux_cmd_buf = VK_NULL_HANDLE;
    }
    if (w->cmd_pool) {
      vkDestroyCommandPool(w->device, w->cmd_pool, NULL);
      w->cmd_pool = VK_NULL_HANDLE;
    }
    kido_vk_cache_close(&w->pipe_cache, w->device);
    vkDestroyDevice(w->device, NULL);
    w->device = VK_NULL_HANDLE;
  }
  if (w->instance) {
    vkDestroyInstance(w->instance, NULL);
    w->instance = VK_NULL_HANDLE;
  }
}

vk_client_t *find_client(worker_t *w, uint32_t cid) {
  if (cid == 0) return NULL;
  for (size_t i = 0; i < w->clients_cap; i++) {
    if (w->clients[i].active && w->clients[i].client_id == cid) return &w->clients[i];
  }
  return NULL;
}

bool has_client(worker_t *w, uint32_t cid) {
  return find_client(w, cid) != NULL;
}

struct kmtl_queue_completion *queue_comp_slot(worker_t *w, const vk_queue_t *q) {
  if (!w->shm_base || !q || q->comp_slot_idx == 0) return NULL;
  vk_client_t *c = find_client(w, q->client_id);
  if (!c || c->comp_len == 0 || q->comp_slot_idx > c->comp_slot_count) return NULL;
  return ((struct kmtl_queue_completion *)(w->shm_base + c->comp_shm_off)) + (q->comp_slot_idx - 1u);
}

static void release_queue_comp_slot(worker_t *w, vk_queue_t *q, int32_t err_status) {
  if (!q || q->comp_slot_idx == 0) return;
  vk_client_t *c = find_client(w, q->client_id);
  if (c && c->comp_len > 0 && w->shm_base && q->comp_slot_idx <= c->comp_slot_count) {
    uint32_t idx = q->comp_slot_idx - 1u;
    struct kmtl_queue_completion *cslot =
        ((struct kmtl_queue_completion *)(w->shm_base + c->comp_shm_off)) + idx;
    if (err_status != KMTL_OK) {
      __atomic_store_n(&cslot->last_error, err_status, __ATOMIC_RELAXED);
    }
    __atomic_store_n(&cslot->generation, 0u, __ATOMIC_RELEASE);
    if (idx < KMTL_MAX_COMPLETION_SLOTS) {
      c->comp_used_mask &= ~(1ULL << idx);
    }
  }
  q->comp_slot_idx = 0;
  q->comp_gen = 0;
  q->published_seq = 0;
}

static void release_client_comp_page(worker_t *w, vk_client_t *c) {
  if (!c || c->comp_len == 0) return;
  if (w->shm_base && c->comp_shm_off <= w->shm_size && c->comp_len <= w->shm_size - c->comp_shm_off) {
    struct kmtl_queue_completion *slots = (struct kmtl_queue_completion *)(w->shm_base + c->comp_shm_off);
    for (uint32_t i = 0; i < c->comp_slot_count; i++) {
      __atomic_store_n(&slots[i].last_error, KMTL_ERR_IO, __ATOMIC_RELAXED);
      __atomic_store_n(&slots[i].generation, 0u, __ATOMIC_RELEASE);
    }
  }
  kmtl_shm_free(&w->shm_alloc, c->comp_shm_off, c->comp_len);
  if (w->used_bytes >= c->comp_len) w->used_bytes -= c->comp_len;
  else w->used_bytes = 0;
  c->comp_shm_off = 0;
  c->comp_len = 0;
  c->comp_slot_count = 0;
  c->comp_used_mask = 0;
  memset(c->comp_slot_gen, 0, sizeof(c->comp_slot_gen));
}

void publish_queue_scheduled(worker_t *w, vk_queue_t *q, uint64_t seq) {
  struct kmtl_queue_completion *cslot = queue_comp_slot(w, q);
  if (!cslot || seq == 0) return;
  uint64_t prev = __atomic_load_n(&cslot->scheduled_seq, __ATOMIC_RELAXED);
  if (seq > prev) {
    __atomic_store_n(&cslot->scheduled_seq, seq, __ATOMIC_RELEASE);
  }
}

void publish_queue_completed(worker_t *w, vk_queue_t *q) {
  struct kmtl_queue_completion *cslot = queue_comp_slot(w, q);
  if (!cslot || q->completed_seq <= q->published_seq) return;
  __atomic_store_n(&cslot->gpu_start_ns, q->last_start_ns, __ATOMIC_RELAXED);
  __atomic_store_n(&cslot->gpu_end_ns, q->last_end_ns, __ATOMIC_RELAXED);
  uint64_t prev_sched = __atomic_load_n(&cslot->scheduled_seq, __ATOMIC_RELAXED);
  if (q->completed_seq > prev_sched) {
    __atomic_store_n(&cslot->scheduled_seq, q->completed_seq, __ATOMIC_RELAXED);
  }
  __atomic_store_n(&cslot->completed_seq, q->completed_seq, __ATOMIC_RELEASE);
  q->published_seq = q->completed_seq;
}

void publish_queue_error(worker_t *w, vk_queue_t *q, uint64_t seq, int32_t err_status) {
  struct kmtl_queue_completion *cslot = queue_comp_slot(w, q);
  if (!cslot) return;
  __atomic_store_n(&cslot->last_error, err_status, __ATOMIC_RELAXED);
  uint64_t prev_err_seq = __atomic_load_n(&cslot->error_seq, __ATOMIC_RELAXED);
  if (seq > 0 && (prev_err_seq == 0 || seq < prev_err_seq)) {
    __atomic_store_n(&cslot->error_seq, seq, __ATOMIC_RELAXED);
  }
  uint64_t prev_comp = __atomic_load_n(&cslot->completed_seq, __ATOMIC_RELAXED);
  if (seq > prev_comp) {
    __atomic_store_n(&cslot->completed_seq, seq, __ATOMIC_RELEASE);
  } else {
    __atomic_thread_fence(__ATOMIC_RELEASE);
  }
}

static void publish_all_pending_completions(worker_t *w) {
  if (w->deferred_flush_count > 0) return;
  for (size_t i = 0; i < w->queues_cap; i++) {
    vk_queue_t *q = &w->queues[i];
    if (q->active && q->comp_slot_idx > 0 && q->completed_seq > q->published_seq) {
      publish_queue_completed(w, q);
    }
  }
}

static void destroy_buffer_slot_now(worker_t *w, vk_buffer_t *b) {
  if (!b->active) return;
  if (b->flush_deferred) {
    b->flush_deferred = false;
    if (w->deferred_flush_count > 0) w->deferred_flush_count--;
  }
  if (b->gpu_dirty) {
    b->gpu_dirty = false;
    if (w->gpu_dirty_count > 0) w->gpu_dirty_count--;
  }
  if (b->mapped && b->memory) {
    vkUnmapMemory(w->device, b->memory);
    b->mapped = NULL;
  }
  if (b->buffer) vkDestroyBuffer(w->device, b->buffer, NULL);
  if (b->memory) vkFreeMemory(w->device, b->memory, NULL);
  if (b->dmabuf_fd >= 0) close(b->dmabuf_fd);
  uint64_t freelen = b->shm_len ? b->shm_len : b->aligned_len;
  if (w->used_bytes >= freelen) w->used_bytes -= freelen;
  else w->used_bytes = 0;
  kmtl_shm_free(&w->shm_alloc, b->shm_offset, freelen);
  memset(b, 0, sizeof(*b));
  b->dmabuf_fd = -1;
}

static void destroy_buffer_slot(worker_t *w, vk_buffer_t *b) {
  if (!b->active) return;
  if (b->inflight_refs > 0) {
    /* Keep slot pinned and client_id charged to quota until in-flight GPU work retires. */
    b->pending_destroy = true;
    b->handle = 0;
    return;
  }
  destroy_buffer_slot_now(w, b);
}

void surface_drop_tex_cb(uint64_t tex_handle, void *ctx) {
  worker_t *w = (worker_t *)ctx;
  if (!w || tex_handle == 0u) return;
  for (size_t i = 0; i < w->textures_cap; i++) {
    if (w->textures[i].active && !w->textures[i].pending_destroy &&
        w->textures[i].handle == tex_handle) {
      destroy_texture_slot(w, &w->textures[i]);
      return;
    }
  }
}

static bool close_client(worker_t *w, uint32_t cid, bool already_drained) {
  if (!already_drained) {
    if (!drain_client_inflight(w, cid)) return false;
  }
  if (w->surfaces_init) {
    kmtl_surface_close_client(&w->surfaces, cid, surface_drop_tex_cb, w);
  }
  if (w->air_sb_pid > 0 && (cid == 0u || w->air_sb_client_id == cid)) {
    air_sandbox_kill(w);
  }
  for (size_t i = 0; i < w->queues_cap; i++) {
    if (w->queues[i].active && w->queues[i].client_id == cid) {
      release_queue_comp_slot(w, &w->queues[i], KMTL_ERR_IO);
      memset(&w->queues[i], 0, sizeof(w->queues[i]));
    }
  }
  for (size_t i = 0; i < w->clients_cap; i++) {
    if (w->clients[i].active && w->clients[i].client_id == cid) {
      release_client_comp_page(w, &w->clients[i]);
      memset(&w->clients[i], 0, sizeof(w->clients[i]));
      if (w->active_clients > 0) w->active_clients--;
    }
  }
  for (size_t i = 0; i < w->render_pipelines_cap; i++) {
    if (w->render_pipelines[i].active && w->render_pipelines[i].client_id == cid) {
      destroy_render_pipeline_slot(w, &w->render_pipelines[i]);
    }
  }
  for (size_t i = 0; i < w->accel_structs_cap; i++) {
    if (w->accel_structs[i].active && w->accel_structs[i].client_id == cid) {
      if (w->accel_structs[i].inflight_refs > 0) {
        w->accel_structs[i].pending_destroy = true;
      } else {
        vk_rt_destroy_accel_struct(w->device, &w->rt_fn, &w->accel_structs[i]);
      }
    }
  }
  for (size_t i = 0; i < w->depth_stencils_cap; i++) {
    if (w->depth_stencils[i].active && w->depth_stencils[i].client_id == cid) {
      destroy_depth_stencil_slot(&w->depth_stencils[i]);
    }
  }
  for (size_t i = 0; i < w->samplers_cap; i++) {
    if (w->samplers[i].active && w->samplers[i].client_id == cid) {
      destroy_sampler_slot(w, &w->samplers[i]);
    }
  }
  for (size_t i = 0; i < w->textures_cap; i++) {
    if (w->textures[i].active && w->textures[i].client_id == cid) {
      destroy_texture_slot(w, &w->textures[i]);
    }
  }
  for (size_t i = 0; i < w->pipelines_cap; i++) {
    if (w->pipelines[i].active && w->pipelines[i].client_id == cid) destroy_pipeline_slot(w, &w->pipelines[i]);
  }
  for (size_t i = 0; i < w->functions_cap; i++) {
    if (w->functions[i].active && w->functions[i].client_id == cid) destroy_function_slot(w, &w->functions[i]);
  }
  for (size_t i = 0; i < w->libraries_cap; i++) {
    if (w->libraries[i].active && w->libraries[i].client_id == cid) destroy_library_slot(w, &w->libraries[i]);
  }
  for (size_t i = 0; i < w->buffers_cap; i++) {
    if (w->buffers[i].active && w->buffers[i].client_id == cid) destroy_buffer_slot(w, &w->buffers[i]);
  }
  return true;
}

static bool reset_all(worker_t *w) {
  if (w->aux_gpu_fault) {
    if (!w->device || vkDeviceWaitIdle(w->device) != VK_SUCCESS) {
      return false;
    }
    w->aux_gpu_fault = false;
  }
  bool drained = drain_all_inflight(w);
  bool idle_ok = !w->device || (vkDeviceWaitIdle(w->device) == VK_SUCCESS);
  if (!drained && !idle_ok) {
    return false;
  }
  if (!drained && idle_ok) {
    /* GPU is confirmed idle after vkDeviceWaitIdle; safely reclaim orphaned slots. */
    w->slot_head = 0;
    w->slot_tail = 0;
    w->slots_in_flight = 0;
    w->deferred_flush_count = 0;
    w->gpu_dirty_count = 0;
  }
  if (idle_ok && w->device) {
    cmd_slot_trim_idle(w, KMTL_INIT_CMD_SLOTS);
  }
  for (size_t i = 0; i < w->clients_cap; i++) {
    if (w->clients[i].active) close_client(w, w->clients[i].client_id, true);
  }
  if (w->surfaces_init) {
    kmtl_surface_table_clear(&w->surfaces);
  }
  if (w->iosurfaces.initialized) {
    kido_vk_iosurf_table_clear(&w->iosurfaces, iosurf_drop_backing_cb, w);
  }
  for (size_t i = 0; i < w->render_pipelines_cap; i++) {
    if (w->render_pipelines[i].active) {
      w->render_pipelines[i].inflight_refs = 0;
      destroy_render_pipeline_slot_now(w, &w->render_pipelines[i]);
    }
  }
  for (size_t i = 0; i < w->accel_structs_cap; i++) {
    if (w->accel_structs[i].active) {
      w->accel_structs[i].inflight_refs = 0;
      vk_rt_destroy_accel_struct(w->device, &w->rt_fn, &w->accel_structs[i]);
    }
  }
  for (size_t i = 0; i < w->depth_stencils_cap; i++) {
    if (w->depth_stencils[i].active) destroy_depth_stencil_slot(&w->depth_stencils[i]);
  }
  for (size_t i = 0; i < w->samplers_cap; i++) {
    if (w->samplers[i].active) {
      w->samplers[i].inflight_refs = 0;
      destroy_sampler_slot_now(w, &w->samplers[i]);
    }
  }
  for (size_t i = 0; i < w->textures_cap; i++) {
    if (w->textures[i].active) {
      w->textures[i].inflight_refs = 0;
      destroy_texture_slot_now(w, &w->textures[i]);
    }
  }
  for (size_t i = 0; i < w->pipelines_cap; i++) {
    if (w->pipelines[i].active) {
      w->pipelines[i].inflight_refs = 0;
      destroy_pipeline_slot_now(w, &w->pipelines[i]);
    }
  }
  for (size_t i = 0; i < w->buffers_cap; i++) {
    if (w->buffers[i].active) {
      w->buffers[i].inflight_refs = 0;
      w->buffers[i].inflight_write_refs = 0;
      destroy_buffer_slot_now(w, &w->buffers[i]);
    }
  }
  for (size_t i = 0; i < w->all_slots_len; i++) {
    slot_scrub_staging(w, w->all_slots[i]);
  }
  w->tex_vram_bytes = 0ULL;
  w->used_bytes = 0ULL;
  w->next_buf_handle = 1ULL;
  w->handles_wrapped = false;
  return true;
}

ptrdiff_t find_texture_idx(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return -1;
  for (size_t i = 0; i < w->textures_cap; i++) {
    if (w->textures[i].active && !w->textures[i].pending_destroy &&
        w->textures[i].handle == h && w->textures[i].client_id == cid) {
      return (ptrdiff_t)i;
    }
  }
  return -1;
}

vk_texture_t *find_texture(worker_t *w, uint64_t h, uint32_t cid) {
  ptrdiff_t idx = find_texture_idx(w, h, cid);
  return idx >= 0 ? &w->textures[idx] : NULL;
}

ptrdiff_t find_sampler_idx(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return -1;
  for (size_t i = 0; i < w->samplers_cap; i++) {
    if (w->samplers[i].active && !w->samplers[i].pending_destroy &&
        w->samplers[i].handle == h && w->samplers[i].client_id == cid) {
      return (ptrdiff_t)i;
    }
  }
  return -1;
}

vk_sampler_t *find_sampler(worker_t *w, uint64_t h, uint32_t cid) {
  ptrdiff_t idx = find_sampler_idx(w, h, cid);
  return idx >= 0 ? &w->samplers[idx] : NULL;
}

vk_depth_stencil_t *find_depth_stencil(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return NULL;
  for (size_t i = 0; i < w->depth_stencils_cap; i++) {
    if (w->depth_stencils[i].active && w->depth_stencils[i].handle == h &&
        w->depth_stencils[i].client_id == cid) {
      return &w->depth_stencils[i];
    }
  }
  return NULL;
}

ptrdiff_t find_render_pipeline_idx(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return -1;
  for (size_t i = 0; i < w->render_pipelines_cap; i++) {
    if (w->render_pipelines[i].active && !w->render_pipelines[i].pending_destroy &&
        w->render_pipelines[i].handle == h && w->render_pipelines[i].client_id == cid) {
      return (ptrdiff_t)i;
    }
  }
  return -1;
}

vk_render_pipeline_t *find_render_pipeline(worker_t *w, uint64_t h, uint32_t cid) {
  ptrdiff_t idx = find_render_pipeline_idx(w, h, cid);
  return idx >= 0 ? &w->render_pipelines[idx] : NULL;
}

ptrdiff_t find_buffer_idx(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return -1;
  for (size_t i = 0; i < w->buffers_cap; i++) {
    if (w->buffers[i].active && !w->buffers[i].pending_destroy &&
        w->buffers[i].handle == h && w->buffers[i].client_id == cid) {
      return (ptrdiff_t)i;
    }
  }
  return -1;
}

vk_buffer_t *find_buffer(worker_t *w, uint64_t h, uint32_t cid) {
  ptrdiff_t idx = find_buffer_idx(w, h, cid);
  return idx >= 0 ? &w->buffers[idx] : NULL;
}

vk_library_t *find_library(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return NULL;
  for (size_t i = 0; i < w->libraries_cap; i++) {
    if (w->libraries[i].active && w->libraries[i].handle == h && w->libraries[i].client_id == cid)
      return &w->libraries[i];
  }
  return NULL;
}

vk_function_t *find_function(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return NULL;
  for (size_t i = 0; i < w->functions_cap; i++) {
    if (w->functions[i].active && w->functions[i].handle == h && w->functions[i].client_id == cid)
      return &w->functions[i];
  }
  return NULL;
}

ptrdiff_t find_pipeline_idx(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return -1;
  for (size_t i = 0; i < w->pipelines_cap; i++) {
    if (w->pipelines[i].active && !w->pipelines[i].pending_destroy &&
        w->pipelines[i].handle == h && w->pipelines[i].client_id == cid) {
      return (ptrdiff_t)i;
    }
  }
  return -1;
}

vk_pipeline_t *find_pipeline(worker_t *w, uint64_t h, uint32_t cid) {
  ptrdiff_t idx = find_pipeline_idx(w, h, cid);
  return idx >= 0 ? &w->pipelines[idx] : NULL;
}

vk_queue_t *find_queue(worker_t *w, uint64_t h, uint32_t cid) {
  if (h == 0 || cid == 0) return NULL;
  for (size_t i = 0; i < w->queues_cap; i++) {
    if (w->queues[i].active && w->queues[i].handle == h && w->queues[i].client_id == cid)
      return &w->queues[i];
  }
  return NULL;
}

#if !defined(__aarch64__)
void dmabuf_sync(int fd, uint64_t flags) {
  if (fd < 0) return;
  struct dma_buf_sync s = {.flags = flags};
  while (ioctl(fd, DMA_BUF_IOCTL_SYNC, &s) < 0 && errno == EINTR) {}
}
#endif

static int create_udmabuf_with_guard(int udmabuf_fd,
                                     int shm_fd,
                                     uint64_t shm_offset,
                                     uint64_t shm_len,
                                     uint64_t guard_len) {
  if (guard_len == 0) {
    struct udmabuf_create uc = {
        .memfd = (uint32_t)shm_fd,
        .flags = UDMABUF_FLAGS_CLOEXEC,
        .offset = shm_offset,
        .size = shm_len,
    };
    return ioctl(udmabuf_fd, UDMABUF_CREATE, &uc);
  }

  /* Append an isolated zero guard page (never mapped into guest BAR4) so drivers
     with TMU tail padding (e.g. Broadcom v3dv +256B) stay 100% zero-copy even for
     exact page-multiple buffers without over-allocating guest SHM aperture. */
  int guard_fd = memfd_create("kido-vk-guard", MFD_CLOEXEC | MFD_ALLOW_SEALING);
  if (guard_fd < 0) return -1;
  if (ftruncate(guard_fd, (off_t)guard_len) != 0) {
    close(guard_fd);
    return -1;
  }
  if (fcntl(guard_fd, F_ADD_SEALS, F_SEAL_SHRINK) != 0) {
    close(guard_fd);
    return -1;
  }

  struct {
    struct udmabuf_create_list hdr;
    struct udmabuf_create_item items[2];
  } req;
  memset(&req, 0, sizeof(req));
  req.hdr.flags = UDMABUF_FLAGS_CLOEXEC;
  req.hdr.count = 2;
  req.items[0].memfd = (uint32_t)shm_fd;
  req.items[0].offset = shm_offset;
  req.items[0].size = shm_len;
  req.items[1].memfd = (uint32_t)guard_fd;
  req.items[1].offset = 0;
  req.items[1].size = guard_len;

  int dfd = ioctl(udmabuf_fd, UDMABUF_CREATE_LIST, &req);
  close(guard_fd);
  return dfd;
}

static bool try_alloc_dmabuf_vk_buffer(worker_t *w,
                                       uint64_t shm_offset,
                                       uint64_t buf_len,
                                       uint64_t shm_len,
                                       VkBuffer *out_buf,
                                       VkDeviceMemory *out_mem,
                                       int *out_dmabuf_fd,
                                       uint64_t *out_need_shm_len) {
  if (out_need_shm_len) *out_need_shm_len = 0;
  if (getenv("KIDO_VK_NO_DMABUF") != NULL) return false;
  if (w->udmabuf_fd < 0 || !w->has_dmabuf_ext || w->shm_fd < 0) return false;
  if (shm_len < buf_len) return false;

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
      .size = buf_len,
      .usage = buf_usage,
      .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
  };
  VkBuffer buf = VK_NULL_HANDLE;
  if (vkCreateBuffer(w->device, &bci, NULL, &buf) != VK_SUCCESS) {
    return false;
  }

  VkMemoryRequirements mr;
  vkGetBufferMemoryRequirements(w->device, buf, &mr);
  if (mr.size > buf_len) {
    uint64_t pad = mr.size - buf_len;
    if (pad > w->buf_extra_pad) w->buf_extra_pad = pad;
  }

  uint64_t need_len = align_up(mr.size > buf_len ? mr.size : buf_len, w->host_page_size);
  if (need_len == 0) {
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }

  uint64_t alloc_size = shm_len;
  uint64_t guard_len = 0;
  if (need_len > shm_len) {
    if (out_need_shm_len != NULL) {
      *out_need_shm_len = need_len;
      vkDestroyBuffer(w->device, buf, NULL);
      return false;
    }
    guard_len = need_len - shm_len;
    alloc_size = need_len;
  }

  int dfd = create_udmabuf_with_guard(w->udmabuf_fd, w->shm_fd, shm_offset, shm_len, guard_len);
  if (dfd < 0) {
    if (!w->logged_dmabuf_fallback) {
      w->logged_dmabuf_fallback = true;
      fprintf(stderr,
              "kido-vk-worker: WARNING: UDMABUF_CREATE failed for %llu MiB buffer (%s); "
              "falling back to staging copies (check /sys/module/udmabuf/parameters/size_limit_mb)\n",
              (unsigned long long)(alloc_size >> 20), strerror(errno));
    }
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }

  VkMemoryFdPropertiesKHR fd_props = {.sType = VK_STRUCTURE_TYPE_MEMORY_FD_PROPERTIES_KHR};
  if (w->pfn_get_mem_fd_props(w->device, VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT, dfd, &fd_props) !=
      VK_SUCCESS) {
    vkDestroyBuffer(w->device, buf, NULL);
    close(dfd);
    return false;
  }

  uint32_t valid_bits = mr.memoryTypeBits & fd_props.memoryTypeBits;
  int mtype = find_memory_type(&w->mem_props, valid_bits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
  if (mtype < 0) mtype = find_memory_type(&w->mem_props, valid_bits, 0);
  if (mtype < 0 || mr.size > alloc_size) {
    vkDestroyBuffer(w->device, buf, NULL);
    close(dfd);
    return false;
  }

  int import_fd = fcntl(dfd, F_DUPFD_CLOEXEC, 0);
  if (import_fd < 0) {
    vkDestroyBuffer(w->device, buf, NULL);
    close(dfd);
    return false;
  }

  VkMemoryAllocateFlagsInfo afi = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_FLAGS_INFO,
      .flags = VK_MEMORY_ALLOCATE_DEVICE_ADDRESS_BIT,
  };
  VkMemoryDedicatedAllocateInfo ded = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO,
      .pNext = w->has_raytracing ? &afi : NULL,
      .buffer = buf,
  };
  VkImportMemoryFdInfoKHR imp = {
      .sType = VK_STRUCTURE_TYPE_IMPORT_MEMORY_FD_INFO_KHR,
      .pNext = &ded,
      .handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT,
      .fd = import_fd,
  };
  VkMemoryAllocateInfo mai = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
      .pNext = &imp,
      .allocationSize = alloc_size,
      .memoryTypeIndex = (uint32_t)mtype,
  };
  VkDeviceMemory mem = VK_NULL_HANDLE;
  if (vkAllocateMemory(w->device, &mai, NULL, &mem) != VK_SUCCESS) {
    close(import_fd);
    vkDestroyBuffer(w->device, buf, NULL);
    close(dfd);
    return false;
  }
  if (vkBindBufferMemory(w->device, buf, mem, 0) != VK_SUCCESS) {
    vkFreeMemory(w->device, mem, NULL);
    vkDestroyBuffer(w->device, buf, NULL);
    close(dfd);
    return false;
  }
#if !defined(__aarch64__)
  dmabuf_sync(dfd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW);
#endif
  w->last_import_mem_flags = w->mem_props.memoryTypes[mtype].propertyFlags;
  *out_buf = buf;
  *out_mem = mem;
  *out_dmabuf_fd = dfd;
  return true;
}

static uint64_t host_ptr_eff_align(const worker_t *w) {
  uint64_t a = w->host_page_size;
  if (w->host_ptr_align > a) {
    /* Only accept valid power-of-two alignments up to 64 KiB. */
    if ((w->host_ptr_align & (w->host_ptr_align - 1u)) != 0 || w->host_ptr_align > 65536u) {
      return 0;
    }
    a = w->host_ptr_align;
  }
  return a;
}

static bool try_alloc_host_ptr_vk_buffer(worker_t *w,
                                         uint64_t shm_offset,
                                         uint64_t buf_len,
                                         uint64_t shm_len,
                                         VkBuffer *out_buf,
                                         VkDeviceMemory *out_mem) {
  if (getenv("KIDO_VK_NO_HOST_PTR") != NULL) return false;
  if (!w->has_host_ptr_ext || !w->pfn_get_mem_host_ptr_props || !w->shm_base) return false;
  if (shm_len < buf_len || shm_offset > w->shm_size || shm_len > w->shm_size - shm_offset) return false;

  uint64_t align = host_ptr_eff_align(w);
  if (align == 0 || (shm_offset % align) != 0 || (shm_len % align) != 0 ||
      (((uintptr_t)w->shm_base) % align) != 0) {
    return false;
  }

  VkExternalMemoryBufferCreateInfo ext_bci = {
      .sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO,
      .handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_HOST_ALLOCATION_BIT_EXT,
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
      .size = buf_len,
      .usage = buf_usage,
      .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
  };
  VkBuffer buf = VK_NULL_HANDLE;
  if (vkCreateBuffer(w->device, &bci, NULL, &buf) != VK_SUCCESS) return false;

  VkMemoryRequirements mr;
  vkGetBufferMemoryRequirements(w->device, buf, &mr);
  if (mr.size > shm_len) {
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }

  void *host_ptr = w->shm_base + shm_offset;
  VkMemoryHostPointerPropertiesEXT hp_props = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_HOST_POINTER_PROPERTIES_EXT,
  };
  if (w->pfn_get_mem_host_ptr_props(w->device, VK_EXTERNAL_MEMORY_HANDLE_TYPE_HOST_ALLOCATION_BIT_EXT,
                                    host_ptr, &hp_props) != VK_SUCCESS) {
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }

  uint32_t valid_bits = mr.memoryTypeBits & hp_props.memoryTypeBits;
#if defined(__aarch64__)
  /* On ARM64 UMA drivers (e.g. Mali-G720) that only expose HOST_VISIBLE | HOST_CACHED
     for VK_EXT_external_memory_host, allow fallback here because probe_gpu_dma_coherency()
     verifies hardware coherency or activates explicit ARM64 PoC cache sync. */
  const bool allow_host_cached = true;
#else
  /* Require HOST_COHERENT so GPU-side visibility is guaranteed across submit/fence boundaries. */
  const bool allow_host_cached = false;
#endif
  int mtype = select_host_ptr_memory_type(&w->mem_props, valid_bits, allow_host_cached);
  if (mtype < 0) {
    vkDestroyBuffer(w->device, buf, NULL);
    return false;
  }

  VkImportMemoryHostPointerInfoEXT imp = {
      .sType = VK_STRUCTURE_TYPE_IMPORT_MEMORY_HOST_POINTER_INFO_EXT,
      .handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_HOST_ALLOCATION_BIT_EXT,
      .pHostPointer = host_ptr,
  };
  VkMemoryAllocateFlagsInfo hp_afi = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_FLAGS_INFO,
      .flags = VK_MEMORY_ALLOCATE_DEVICE_ADDRESS_BIT,
  };
  if (w->has_raytracing) imp.pNext = &hp_afi;
  VkMemoryAllocateInfo mai = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
      .pNext = &imp,
      .allocationSize = shm_len,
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
  w->last_import_mem_flags = w->mem_props.memoryTypes[mtype].propertyFlags;
  *out_buf = buf;
  *out_mem = mem;
  return true;
}

#if defined(__aarch64__)
static bool path_exists(const char *p) {
  struct stat st;
  return stat(p, &st) == 0;
}

static fw_dma_coh_t check_of_node_dma_coherent(const char *dev_path, bool *out_found_of_node) {
  *out_found_of_node = false;
  char sys_cur[PATH_MAX];
  char of_link[PATH_MAX];
  char cur[PATH_MAX];
  if (!realpath(dev_path, sys_cur)) return FW_DMA_COH_UNKNOWN;

  /* Check device of_node directly, then walk up parent sysfs devices (e.g. PCIe host bridge). */
  bool resolved_of = false;
  for (int up = 0; up < 8; up++) {
    if (snprintf(of_link, sizeof(of_link), "%s/of_node", sys_cur) < (int)sizeof(of_link) &&
        realpath(of_link, cur) != NULL) {
      resolved_of = true;
      break;
    }
    if (strcmp(sys_cur, "/sys/devices") == 0 || strcmp(sys_cur, "/sys") == 0 || strcmp(sys_cur, "/") == 0) break;
    char *slash = strrchr(sys_cur, '/');
    if (!slash || slash == sys_cur) break;
    *slash = '\0';
  }
  if (!resolved_of) return FW_DMA_COH_UNKNOWN;

  *out_found_of_node = true;
  for (int depth = 0; depth < 16; depth++) {
    char prop[PATH_MAX];
    if (snprintf(prop, sizeof(prop), "%s/dma-noncoherent", cur) < (int)sizeof(prop) && path_exists(prop)) {
      return FW_DMA_COH_NO;
    }
    if (snprintf(prop, sizeof(prop), "%s/dma-coherent", cur) < (int)sizeof(prop) && path_exists(prop)) {
      return FW_DMA_COH_YES;
    }
    if (strcmp(cur, "/sys/firmware/devicetree/base") == 0 || strcmp(cur, "/") == 0) break;
    char *slash = strrchr(cur, '/');
    if (!slash || slash == cur) break;
    *slash = '\0';
  }
  return FW_DMA_COH_UNKNOWN;
}

static fw_dma_coh_t detect_fw_dma_coherent(const worker_t *w) {
  char dev_path[PATH_MAX];
  dev_path[0] = '\0';
  if (w->has_pci_bus_info) {
    snprintf(dev_path, sizeof(dev_path), "/sys/bus/pci/devices/%04x:%02x:%02x.%u",
             w->pci_domain, w->pci_bus, w->pci_device, w->pci_function);
  } else if (w->has_drm_props && w->drm_render_major >= 0) {
    snprintf(dev_path, sizeof(dev_path), "/sys/dev/char/%lld:%lld/device",
             (long long)w->drm_render_major, (long long)w->drm_render_minor);
  } else if (w->has_drm_props && w->drm_primary_major >= 0) {
    snprintf(dev_path, sizeof(dev_path), "/sys/dev/char/%lld:%lld/device",
             (long long)w->drm_primary_major, (long long)w->drm_primary_minor);
  }
  if (dev_path[0] != '\0') {
    bool found_of = false;
    fw_dma_coh_t dt_coh = check_of_node_dma_coherent(dev_path, &found_of);
    if (found_of) return dt_coh;
  }
  /* ARM64 ACPI server/workstation without DT (e.g. Grace Blackwell/Hopper, Graviton, Ampere):
     candidate for empirical L1-hot hardware coherency verification below. */
  if (!path_exists("/sys/firmware/devicetree/base") && path_exists("/sys/firmware/acpi")) {
    return FW_DMA_COH_YES;
  }
  return FW_DMA_COH_UNKNOWN;
}
#endif

static bool probe_gpu_dma_coherency(worker_t *w) {
  w->buf_tier = KMTL_BUF_TIER_STAGING;
  w->dma_coherent = false;
  w->vmm_dma_coherent = true;
  w->last_import_mem_flags = 0;
  if (!w->shm_base || w->shm_size < 65536u) return true;

  const uint64_t probe_bytes = 65536u;
  uint64_t probe_shm_dmabuf = align_up(probe_bytes + w->buf_extra_pad, w->host_page_size);
  if (probe_shm_dmabuf == 0 || probe_shm_dmabuf > w->shm_size) probe_shm_dmabuf = probe_bytes;

  uint64_t hp_align = host_ptr_eff_align(w);
  uint64_t probe_shm_hp = hp_align ? align_up(probe_bytes + w->buf_extra_pad, hp_align) : 0;
  if (probe_shm_hp > w->shm_size) probe_shm_hp = 0;

  uint64_t probe_shm = probe_shm_dmabuf;
  (void)probe_shm;
  VkBuffer buf = VK_NULL_HANDLE;
  VkDeviceMemory mem = VK_NULL_HANDLE;
  int dfd = -1;
  uint8_t *saved_shm = NULL;
  bool touched_shm = false;
  if (try_alloc_dmabuf_vk_buffer(w, 0, probe_bytes, probe_shm_dmabuf, &buf, &mem, &dfd, NULL)) {
    w->buf_tier = KMTL_BUF_TIER_DMABUF;
    probe_shm = probe_shm_dmabuf;
    w->vmm_dma_coherent = false;
  } else if (probe_shm_hp >= probe_bytes &&
             try_alloc_host_ptr_vk_buffer(w, 0, probe_bytes, probe_shm_hp, &buf, &mem)) {
    w->buf_tier = KMTL_BUF_TIER_HOST_PTR;
    probe_shm = probe_shm_hp;
    w->vmm_dma_coherent = false;
  } else {
    /* Staging fallback uses CPU memcpy between shm_base and Vulkan HOST_COHERENT memory,
       so guest-to-host CPU visibility is always hardware-coherent without VMM PoC flushes. */
    w->buf_tier = KMTL_BUF_TIER_STAGING;
    w->dma_coherent = false;
    w->vmm_dma_coherent = true;
    return true;
  }

  const char *env = getenv("KIDO_VK_DMA_COHERENT");
  fw_dma_coh_t fw_coh = FW_DMA_COH_YES;
  bool is_arm64 = false;
#if defined(__aarch64__)
  fw_coh = detect_fw_dma_coherent(w);
  is_arm64 = true;
#endif
  if (!vk_should_probe_dma_coherency(fw_coh, w->last_import_mem_flags, env, is_arm64)) {
    goto cleanup;
  }

  /* Save original SHM bytes before writing probe patterns so pre-populated restored BAR4
     SHM (e.g. live GPU checkpoint/fork) is preserved byte-for-byte. */
  saved_shm = malloc((size_t)probe_bytes);
  if (!saved_shm) {
    goto cleanup;
  }
  memcpy(saved_shm, w->shm_base, (size_t)probe_bytes);
  touched_shm = true;

  /* Live 4-round L1-hot GPU coherency self-test: ZERO dc civac, only Outer Shareable dmb osh.
     src (32 KiB) and dst (32 KiB) both stay dirty+hot in L1 D-cache; a non-coherent GPU
     reads stale DRAM for src and CPU reads stale sentinel from L1 for dst, failing immediately. */
  bool all_ok = true;
  bool gpu_wedged = false;
  volatile uint32_t *src = (volatile uint32_t *)(w->shm_base);
  volatile uint32_t *dst = (volatile uint32_t *)(w->shm_base + 32768u);
  const size_t nwords = 32768u / sizeof(uint32_t);
  VkCommandBuffer cb = w->aux_cmd_buf;
  VkFence fence = w->aux_fence;

  for (uint32_t r = 0; r < 4 && all_ok; r++) {
    uint32_t sentinel = 0xDEADBEE0u ^ (r * 0x11111111u);
    uint32_t seed = 0xA5A55A50u ^ (r * 0x01010101u);
    for (size_t i = 0; i < nwords; i++) {
      dst[i] = sentinel;
      src[i] = seed ^ ((uint32_t)i * 0x9E3779B1u);
    }
#if defined(__aarch64__)
    __asm__ volatile("dmb osh" ::: "memory");
#else
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
#endif
    vkResetCommandBuffer(cb, 0);
    VkCommandBufferBeginInfo cbbi = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
        .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
    };
    if (vkBeginCommandBuffer(cb, &cbbi) != VK_SUCCESS) { all_ok = false; break; }
    VkBufferCopy region = {.srcOffset = 0, .dstOffset = 32768u, .size = 32768u};
    vkCmdCopyBuffer(cb, buf, buf, 1, &region);
    if (vkEndCommandBuffer(cb) != VK_SUCCESS) { all_ok = false; break; }
    vkResetFences(w->device, 1, &fence);
    VkSubmitInfo si = {
        .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
        .commandBufferCount = 1,
        .pCommandBuffers = &cb,
    };
    if (vkQueueSubmit(w->queue, 1, &si, fence) != VK_SUCCESS) {
      all_ok = false;
      break;
    }
    if (vkWaitForFences(w->device, 1, &fence, VK_TRUE, 5000000000ULL) != VK_SUCCESS) {
      if (vkDeviceWaitIdle(w->device) != VK_SUCCESS) {
        /* GPU may still be referencing buf/mem and slots[0].cmd_buf; abort init safely. */
        gpu_wedged = true;
      }
      all_ok = false;
      break;
    }
#if defined(__aarch64__)
    __asm__ volatile("dmb osh" ::: "memory");
#else
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
#endif
    for (size_t i = 0; i < nwords; i++) {
      uint32_t want = seed ^ ((uint32_t)i * 0x9E3779B1u);
      if (dst[i] != want) {
        all_ok = false;
        break;
      }
    }
  }

  if (gpu_wedged) {
    free(saved_shm);
    return false;
  }
  vkResetCommandBuffer(cb, 0);

  if (all_ok) {
    w->dma_coherent = true;
    w->vmm_dma_coherent = true;
  } else {
    fprintf(stderr, "kido-vk-worker: live hardware coherency probe failed; using explicit PoC cache sync\n");
    w->dma_coherent = false;
    w->vmm_dma_coherent = false;
  }

cleanup:
#if !defined(__aarch64__)
  /* On non-ARM64 hosts there is no explicit host_ptr PoC flush; fall back to staging if non-coherent. */
  if (w->buf_tier == KMTL_BUF_TIER_HOST_PTR && !w->dma_coherent) {
    w->buf_tier = KMTL_BUF_TIER_STAGING;
    w->vmm_dma_coherent = true;
  }
#endif
  vkDestroyBuffer(w->device, buf, NULL);
  vkFreeMemory(w->device, mem, NULL);
  if (dfd >= 0) close(dfd);
  if (touched_shm && saved_shm) {
    memcpy(w->shm_base, saved_shm, (size_t)probe_bytes);
#if defined(__aarch64__)
    if (!w->dma_coherent) arm64_clean_inv_dcache_poc(w->shm_base, (size_t)probe_shm);
#endif
  }
  free(saved_shm);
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
                               VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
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

void worker_bump_sync_epoch(worker_t *w) {
  if (!w) return;
  w->sync_epoch++;
  if (w->sync_epoch == 0ULL) {
    for (size_t i = 0; i < w->buffers_cap; i++) {
      if (w->buffers[i].active) memset(&w->buffers[i].sync, 0, sizeof(w->buffers[i].sync));
    }
    for (size_t i = 0; i < w->textures_cap; i++) {
      if (w->textures[i].active && w->textures[i].backing) {
        memset(w->textures[i].backing->mip_sync, 0, sizeof(w->textures[i].backing->mip_sync));
      }
    }
    w->sync_epoch = 1ULL;
  }
}

#if defined(__aarch64__)
static uint64_t arm64_dcache_line_size(void) {
  static uint64_t line = 0;
  if (line == 0) {
    uint64_t ctr = 0;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    uint64_t dmin = (ctr >> 16) & 0xfu;
    line = 4ULL << dmin;
    if (line < 16 || line > 256) line = 64;
  }
  return line;
}

void arm64_clean_dcache_poc(const void *ptr, size_t len) {
  if (len == 0) return;
  uint64_t line = arm64_dcache_line_size();
  uintptr_t cur = (uintptr_t)ptr & ~(uintptr_t)(line - 1);
  uintptr_t end = (uintptr_t)ptr + len;
  for (; cur < end; cur += line) {
    __asm__ volatile("dc cvac, %0" : : "r"(cur) : "memory");
  }
  __asm__ volatile("dsb sy" : : : "memory");
}

void arm64_clean_inv_dcache_poc(const void *ptr, size_t len) {
  if (len == 0) return;
  uint64_t line = arm64_dcache_line_size();
  uintptr_t cur = (uintptr_t)ptr & ~(uintptr_t)(line - 1);
  uintptr_t end = (uintptr_t)ptr + len;
  for (; cur < end; cur += line) {
    __asm__ volatile("dc civac, %0" : : "r"(cur) : "memory");
  }
  __asm__ volatile("dsb sy" : : : "memory");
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
    p->n_threads++;
  }
}

static void flush_pool_destroy(worker_t *w) {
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
  uint64_t line = arm64_dcache_line_size();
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

size_t count_client_buffers(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->buffers_cap; i++)
    if (w->buffers[i].active && w->buffers[i].client_id == cid) n++;
  return n;
}

size_t count_client_libraries(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->libraries_cap; i++)
    if (w->libraries[i].active && w->libraries[i].client_id == cid) n++;
  return n;
}

size_t count_client_functions(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->functions_cap; i++)
    if (w->functions[i].active && w->functions[i].client_id == cid) n++;
  return n;
}

size_t count_client_pipelines(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->pipelines_cap; i++)
    if (w->pipelines[i].active && w->pipelines[i].client_id == cid) n++;
  return n;
}

size_t count_client_queues(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->queues_cap; i++)
    if (w->queues[i].active && w->queues[i].client_id == cid) n++;
  return n;
}

size_t count_client_textures(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->textures_cap; i++)
    if (w->textures[i].active && w->textures[i].client_id == cid) n++;
  return n;
}

size_t count_client_samplers(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->samplers_cap; i++)
    if (w->samplers[i].active && w->samplers[i].client_id == cid) n++;
  return n;
}

size_t count_client_depth_stencils(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->depth_stencils_cap; i++)
    if (w->depth_stencils[i].active && w->depth_stencils[i].client_id == cid) n++;
  return n;
}

size_t count_client_render_pipelines(worker_t *w, uint32_t cid) {
  size_t n = 0;
  for (size_t i = 0; i < w->render_pipelines_cap; i++)
    if (w->render_pipelines[i].active && w->render_pipelines[i].client_id == cid) n++;
  return n;
}

static bool retire_oldest_slot_deadline(worker_t *w,
                                        bool *out_had_deferred_flush,
                                        bool has_deadline,
                                        uint64_t deadline_ns,
                                        bool *out_timed_out) {
  if (out_timed_out) *out_timed_out = false;
  if (w->slots_in_flight == 0) return true;
  vk_cmd_slot_t *s = w->inflight[w->slot_head];

  if (s->has_gpu_cmd) {
    uint64_t wait_ns = worker_fence_timeout_ns(w);
    if (has_deadline) {
      uint64_t now = monotonic_ns();
      if (now >= deadline_ns) {
        VkResult sr = vkGetFenceStatus(w->device, s->fence);
        if (sr == VK_NOT_READY) {
          if (out_timed_out) *out_timed_out = true;
          return false;
        }
        if (sr != VK_SUCCESS) {
          vk_queue_t *eq = find_queue(w, s->queue_handle, s->client_id);
          if (eq) publish_queue_error(w, eq, s->queue_seq, KMTL_ERR_GPU);
          return false;
        }
        wait_ns = 0;
      } else {
        uint64_t rem = deadline_ns - now;
        if (rem < wait_ns) wait_ns = rem;
      }
    }
    if (wait_ns > 0 || !has_deadline) {
      VkResult vr = vkWaitForFences(w->device, 1, &s->fence, VK_TRUE, wait_ns);
      if (vr == VK_TIMEOUT && has_deadline) {
        if (out_timed_out) *out_timed_out = true;
        return false;
      }
      if (vr != VK_SUCCESS) {
        /* Never reuse or destroy Vulkan objects while GPU execution may still be in flight. */
        vk_queue_t *eq = find_queue(w, s->queue_handle, s->client_id);
        if (eq) publish_queue_error(w, eq, s->queue_seq, KMTL_ERR_GPU);
        return false;
      }
    }
  }

  uint64_t now = monotonic_ns();
  uint64_t t0 = s->submit_ns;
  uint64_t t1 = now;
  if (s->has_gpu_cmd && s->had_timestamps && s->query_pool) {
    uint64_t ts[2] = {0, 0};
    VkResult qr = vkGetQueryPoolResults(w->device, s->query_pool, 0, 2, sizeof(ts), ts, sizeof(uint64_t),
                                        VK_QUERY_RESULT_64_BIT | VK_QUERY_RESULT_WAIT_BIT);
    if (qr == VK_SUCCESS) {
      uint64_t ticks = (ts[1] - ts[0]) & w->timestamp_mask;
      double dur_d = (double)ticks * w->timestamp_period_ns;
      uint64_t wall_ns = (now >= s->submit_ns) ? (now - s->submit_ns) : 0;
      if (dur_d >= 1.0 && dur_d <= (double)wall_ns + 1e9) {
        uint64_t dur_ns = (uint64_t)dur_d;
        t1 = now;
        t0 = (now >= dur_ns) ? (now - dur_ns) : 0;
      }
    }
  }

  slot_destroy_deferred(w, s);
  slot_reset_desc_pools(w, s);

  for (size_t i = 0; i < s->n_used_psos; i++) {
    size_t pidx = s->used_pso_idx[i];
    if (pidx < w->pipelines_cap) {
      vk_pipeline_t *p = &w->pipelines[pidx];
      if (p->inflight_refs > 0) p->inflight_refs--;
      if (p->inflight_refs == 0 && p->pending_destroy) {
        destroy_pipeline_slot_now(w, p);
      }
    }
  }
  s->n_used_psos = 0;

  for (size_t i = 0; i < s->n_used_rpsos; i++) {
    size_t ridx = s->used_rpso_idx[i];
    if (ridx < w->render_pipelines_cap) {
      vk_render_pipeline_t *rp = &w->render_pipelines[ridx];
      if (rp->inflight_refs > 0) rp->inflight_refs--;
      if (rp->inflight_refs == 0 && rp->pending_destroy) {
        destroy_render_pipeline_slot_now(w, rp);
      }
    }
  }
  s->n_used_rpsos = 0;

  for (size_t i = 0; i < s->n_used_as; i++) {
    size_t aidx = s->used_as_idx[i];
    if (aidx < w->accel_structs_cap) {
      vk_accel_struct_t *as = &w->accel_structs[aidx];
      if (as->inflight_refs > 0) as->inflight_refs--;
      if (as->inflight_refs == 0 && as->pending_destroy) {
        vk_rt_destroy_accel_struct(w->device, &w->rt_fn, as);
      }
    }
  }
  s->n_used_as = 0;

  for (size_t i = 0; i < s->n_used_samps; i++) {
    size_t sidx = s->used_samp_idx[i];
    if (sidx < w->samplers_cap) {
      vk_sampler_t *sp = &w->samplers[sidx];
      if (sp->inflight_refs > 0) sp->inflight_refs--;
      if (sp->inflight_refs == 0 && sp->pending_destroy) {
        destroy_sampler_slot_now(w, sp);
      }
    }
  }
  s->n_used_samps = 0;

  for (size_t i = 0; i < s->n_used_texs; i++) {
    size_t tidx = s->used_tex_idx[i];
    if (tidx < w->textures_cap) {
      vk_texture_t *tx = &w->textures[tidx];
      if (tx->inflight_refs > 0) tx->inflight_refs--;
      if (tx->inflight_refs == 0 && tx->pending_destroy) {
        destroy_texture_slot_now(w, tx);
      }
    }
  }
  s->n_used_texs = 0;

  /* Post-submit GPU->CPU coherency sync and deferred buffer teardown. */
  vk_client_t *slot_client = find_client(w, s->client_id);
  bool client_has_comp = (slot_client != NULL && slot_client->comp_len > 0);
  (void)client_has_comp;
  for (size_t i = 0; i < s->n_touched; i++) {
    size_t bidx = s->touched_idx[i];
    if (bidx >= w->buffers_cap) continue;
    vk_buffer_t *b = &w->buffers[bidx];
    bool written = s->touched_written[i];
    if (b->inflight_refs > 0) b->inflight_refs--;
    if (written && b->inflight_write_refs > 0) b->inflight_write_refs--;

    if (written && !b->pending_destroy) {
      if (b->inflight_write_refs > 0) {
        /* A later already-submitted command buffer is also writing this buffer; defer sync. */
        if (!b->flush_deferred) {
          b->flush_deferred = true;
          w->deferred_flush_count++;
        }
        if (out_had_deferred_flush) *out_had_deferred_flush = true;
      } else {
        if (b->flush_deferred) {
          b->flush_deferred = false;
          if (w->deferred_flush_count > 0) w->deferred_flush_count--;
        }
        if (b->is_dmabuf || b->is_host_ptr) {
          if (!w->dma_coherent) {
#if defined(__aarch64__)
            if (client_has_comp && w->shm_base) {
              /* Guest may observe completion locklessly via BAR4 completion page without WAIT_QUEUE,
                 so PoC-invalidate GPU-written pages BEFORE advancing completed_seq. */
              arm64_flush_poc_parallel(w, w->shm_base + b->shm_offset, (size_t)b->aligned_len, true);
              if (b->gpu_dirty) {
                b->gpu_dirty = false;
                if (w->gpu_dirty_count > 0) w->gpu_dirty_count--;
              }
            } else {
              /* Defer GPU->CPU PoC invalidation until client sync point (WAIT_COMPLETED / WAIT_QUEUE). */
              if (!b->gpu_dirty) {
                b->gpu_dirty = true;
                w->gpu_dirty_count++;
              }
            }
#endif
          }
        } else if (b->mapped && w->shm_base) {
          memcpy(w->shm_base + b->shm_offset, b->mapped, (size_t)b->aligned_len);
        }
      }
    }
#if !defined(__aarch64__)
    /* Keep DMA_BUF_IOCTL_SYNC balanced for both read-only and read-write dmabufs. */
    if (!b->pending_destroy && b->is_dmabuf && !w->dma_coherent && b->inflight_refs == 0) {
      dmabuf_sync(b->dmabuf_fd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW);
    }
#endif

    if (b->inflight_refs == 0 && b->pending_destroy) {
      destroy_buffer_slot_now(w, b);
    }
  }
  s->n_touched = 0;

  vk_queue_t *q = find_queue(w, s->queue_handle, s->client_id);
  if (q) {
    if (s->queue_seq > q->completed_seq) q->completed_seq = s->queue_seq;
    q->last_start_ns = t0;
    q->last_end_ns = t1;
    q->timings[s->queue_seq & 63u].seq = s->queue_seq;
    q->timings[s->queue_seq & 63u].gpu_start_ns = t0;
    q->timings[s->queue_seq & 63u].gpu_end_ns = t1;
  }

  if (s->has_present) {
    if (s->present_ptr && s->present_data_len > 0u) {
      (void)kido_vk_display_publish(&w->display,
                                    s->present_width,
                                    s->present_height,
                                    s->present_mtl_pf,
                                    s->present_bpr,
                                    s->present_ptr,
                                    (size_t)s->present_data_len,
                                    now / 1000ULL);
    }
    if (w->surfaces_init) {
      kmtl_surface_t *psurf = kmtl_surface_find(&w->surfaces, s->present_surface_handle, s->client_id);
      if (psurf) {
        (void)kmtl_surface_finish_present(psurf, s->present_slot_idx, s->present_slot_gen);
      }
    }
    s->has_present = false;
    s->present_data_len = 0u;
  }

  vk_cmd_slot_t *popped = inflight_pop(w);
  cmd_slot_release_idle(w, popped);
  if (w->slots_in_flight == 0) {
    w->deferred_flush_count = 0;
    worker_bump_sync_epoch(w);
  }
  publish_all_pending_completions(w);
  return true;
}

bool retire_oldest_slot(worker_t *w, bool *out_had_deferred_flush) {
  return retire_oldest_slot_deadline(w, out_had_deferred_flush, false, 0, NULL);
}

bool poll_retire_completed(worker_t *w) {
  while (w->slots_in_flight > 0) {
    vk_cmd_slot_t *s = w->inflight[w->slot_head];
    if (!s->has_gpu_cmd || vkGetFenceStatus(w->device, s->fence) == VK_SUCCESS) {
      if (!retire_oldest_slot(w, NULL)) return false;
    } else {
      break;
    }
  }
  return true;
}

bool drain_all_inflight_timeout(worker_t *w, uint64_t timeout_ms, bool *out_timed_out) {
  if (out_timed_out) *out_timed_out = false;
  if (w->slots_in_flight == 0) return true;
  bool has_deadline = (timeout_ms > 0);
  uint64_t deadline_ns = 0;
  if (has_deadline) {
    uint64_t now = monotonic_ns();
    uint64_t add = (timeout_ms > UINT64_MAX / 1000000ULL) ? UINT64_MAX : (timeout_ms * 1000000ULL);
    deadline_ns = (add > UINT64_MAX - now) ? UINT64_MAX : (now + add);
  }
  while (w->slots_in_flight > 0) {
    if (!retire_oldest_slot_deadline(w, NULL, has_deadline, deadline_ns, out_timed_out)) {
      return false;
    }
  }
  return true;
}

bool drain_all_inflight(worker_t *w) {
  return drain_all_inflight_timeout(w, 0, NULL);
}

bool drain_client_inflight(worker_t *w, uint32_t cid) {
  /* Retire FIFO slots up to the last in-flight slot belonging to cid. */
  size_t last_rel = 0;
  bool found = false;
  for (size_t k = 0; k < w->slots_in_flight; k++) {
    size_t idx = (w->slot_head + k) % w->inflight_cap;
    if (w->inflight[idx]->client_id == cid) {
      last_rel = k + 1u;
      found = true;
    }
  }
  if (!found) {
    if (w->deferred_flush_count > 0 && w->slots_in_flight > 0) return drain_all_inflight(w);
    return true;
  }
  bool had_def = false;
  for (size_t k = 0; k < last_rel; k++) {
    if (!retire_oldest_slot(w, &had_def)) return false;
  }
  if ((had_def || w->deferred_flush_count > 0) && w->slots_in_flight > 0) return drain_all_inflight(w);
  return true;
}

bool retire_up_to_queue_seq(worker_t *w, vk_queue_t *q, uint64_t target_seq) {
  bool had_deferred_flush = false;
  while (w->slots_in_flight > 0 && q->completed_seq < target_seq) {
    bool slot_def = false;
    if (!retire_oldest_slot(w, &slot_def)) return false;
    if (slot_def) had_deferred_flush = true;
  }
  if ((had_deferred_flush || w->deferred_flush_count > 0) && w->slots_in_flight > 0) {
    /* Ensure any buffer also written by a subsequent pipelined CB is fully flushed before return. */
    return drain_all_inflight(w);
  }
  return true;
}

bool flush_gpu_dirty_buffers(worker_t *w, uint32_t cid) {
#if defined(__aarch64__)
  if (w->dma_coherent || w->gpu_dirty_count == 0 || !w->shm_base) return true;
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
    if (!b->pending_destroy && (b->is_dmabuf || b->is_host_ptr)) {
      arm64_flush_poc_parallel(w, w->shm_base + b->shm_offset, (size_t)b->aligned_len, true);
    }
  }
#else
  (void)w;
  (void)cid;
#endif
  return true;
}

ptrdiff_t find_accel_struct_idx(const worker_t *w, uint64_t handle, uint32_t client_id) {
  if (!w || handle == 0u) return -1;
  for (size_t i = 0; i < w->accel_structs_cap; i++) {
    if (w->accel_structs[i].active && !w->accel_structs[i].pending_destroy &&
        w->accel_structs[i].handle == handle && w->accel_structs[i].client_id == client_id) {
      return (ptrdiff_t)i;
    }
  }
  return -1;
}

size_t count_client_accel_structs(const worker_t *w, uint32_t client_id) {
  size_t c = 0u;
  for (size_t i = 0; i < w->accel_structs_cap; i++) {
    if (w->accel_structs[i].active && !w->accel_structs[i].pending_destroy &&
        w->accel_structs[i].client_id == client_id) {
      c++;
    }
  }
  return c;
}

bool submit_oneshot_sync_cmd(worker_t *w, VkCommandBuffer cb, VkFence fence) {
  if (w->aux_gpu_fault) return false;
  if (vkEndCommandBuffer(cb) != VK_SUCCESS) return false;
  vkResetFences(w->device, 1, &fence);
  VkSubmitInfo si = {
      .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
      .commandBufferCount = 1,
      .pCommandBuffers = &cb,
  };
  if (vkQueueSubmit(w->queue, 1, &si, fence) != VK_SUCCESS) {
    w->aux_gpu_fault = true;
    return false;
  }
  if (vkWaitForFences(w->device, 1, &fence, VK_TRUE, worker_fence_timeout_ns(w)) != VK_SUCCESS) {
    w->aux_gpu_fault = true;
    return false;
  }
  if (w->slots_in_flight == 0u) {
    worker_bump_sync_epoch(w);
  }
  return true;
}

#include "vk_checkpoint_impl.h"

static bool handle_rpc(worker_t *w,
                       uint8_t frame_kind,
                       const struct kmtl_req_hdr *req,
                       const uint8_t *in_payload,
                       uint32_t in_len,
                       uint32_t out_cap,
                       int *passed_fd) {
  w->cur_rpc_client_id = (frame_kind == KMTL_FRAME_GUEST_RPC) ? req->client_id : 0u;
  if (frame_kind == KMTL_FRAME_VMM_RESET) {
    if (!reset_all(w)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "GPU reset failed", out_cap);
      return false;
    }
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }
  if (frame_kind == KMTL_FRAME_CHECKPOINT) {
    return handle_vmm_checkpoint(w, req, out_cap);
  }
  if (frame_kind == KMTL_FRAME_RESTORE) {
    return handle_vmm_restore(w, req, in_payload, in_len, out_cap);
  }
  if (frame_kind == KMTL_FRAME_CHECKPOINT_FD) {
    return handle_vmm_checkpoint_fd(w, req, out_cap, passed_fd);
  }
  if (frame_kind == KMTL_FRAME_RESTORE_FD) {
    return handle_vmm_restore_fd(w, req, out_cap, passed_fd);
  }
  if (frame_kind != KMTL_FRAME_GUEST_RPC && frame_kind != KMTL_FRAME_GUEST_RPC_PREFLUSHED) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "unknown frame kind", out_cap);
  }
  if (req->magic != KMTL_MAGIC || req->version != KMTL_PROTO_VERSION) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "bad magic or protocol version", out_cap);
  }
  if (frame_kind == KMTL_FRAME_GUEST_RPC_PREFLUSHED && req->opcode != KMTL_OP_COMMIT_COMMAND_BUFFER) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "preflushed frame only valid for commit", out_cap);
  }

  switch (req->opcode) {
  case KMTL_OP_GET_DEVICE_INFO: {
    struct kmtl_device_info info;
    memset(&info, 0, sizeof(info));
    snprintf(info.name, sizeof(info.name), "%.116s (Vulkan)", w->props.deviceName);
    info.registry_id = ((uint64_t)w->props.vendorID << 32) | (uint64_t)w->props.deviceID;
    uint64_t max_buf = w->props.limits.maxStorageBufferRange;
    if (max_buf == 0 || max_buf > w->shm_size) max_buf = w->shm_size;
    info.max_buffer_length = max_buf;
    info.recommended_max_working_set_size = w->shm_size;
    info.shm_aperture_bytes = w->shm_size;
    uint32_t sg_req = (1u << 0) | (1u << 2) | (1u << 4); /* basic + arithmetic + shuffle */
    info.gpu_family_mask = KMTL_FAM_COMMON1 | KMTL_FAM_COMMON2 | KMTL_FAM_COMMON3;
    if ((w->subgroup_ops & sg_req) == sg_req) {
      info.gpu_family_mask |= KMTL_FAM_METAL3;
    }
    info.max_threads_per_threadgroup[0] = w->props.limits.maxComputeWorkGroupSize[0];
    info.max_threads_per_threadgroup[1] = w->props.limits.maxComputeWorkGroupSize[1];
    info.max_threads_per_threadgroup[2] = w->props.limits.maxComputeWorkGroupSize[2];
    info.max_threadgroup_memory_length = w->props.limits.maxComputeSharedMemorySize;
    info.host_page_size = w->host_page_size;
    bool has_air2 = kido_air2_available();
    info.flags = KMTL_FEAT_UNIFIED_MEMORY
                 | (has_air2 ? KMTL_FEAT_NATIVE_METALLIB : 0u)
                 | ((has_air2 && (w->has_coop_matrix_fp16_8x8 || w->has_coop_matrix_fp32_8x8))
                        ? KMTL_FEAT_SIMDGROUP_MATRIX
                        : 0u)
                 | (w->has_bf16 ? KMTL_FEAT_BFLOAT16 : 0u)
                 | (w->vmm_dma_coherent ? KMTL_FEAT_DMA_COHERENT : 0u)
                 | (w->has_graphics ? (KMTL_FEAT_GRAPHICS | KMTL_FEAT_IOSURFACE) : 0u)
                 | ((w->display.enabled && w->has_graphics) ? KMTL_FEAT_DISPLAY : 0u)
                 | ((has_air2 && w->has_raytracing) ? KMTL_FEAT_RAYTRACING : 0u)
                 | ((w->shm_base && w->shm_size >= KMTL_DARWIN_PAGE_SIZE)
                        ? KMTL_FEAT_COMPLETION_PAGE
                        : 0u);
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, &info, (uint32_t)sizeof(info), out_cap);
  }

  case KMTL_OP_GET_COMPLETION_PAGE: {
    vk_client_t *c = find_client(w, req->client_id);
    if (!c) return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
    if (!w->shm_base) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "shared memory unavailable", out_cap);
    if (c->comp_len > 0) {
      struct kmtl_resp_hdr resp = {0};
      resp.status = KMTL_OK;
      resp.handle = c->comp_slot_count;
      resp.arg0 = c->comp_shm_off;
      resp.arg1 = c->comp_len;
      return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
    }
    uint64_t page_len = align_up(w->host_page_size, KMTL_DARWIN_PAGE_SIZE);
    uint32_t max_by_len = (uint32_t)(page_len / sizeof(struct kmtl_queue_completion));
    uint32_t slot_count = max_by_len < KMTL_MAX_COMPLETION_SLOTS ? max_by_len : KMTL_MAX_COMPLETION_SLOTS;
    if (page_len == 0 || slot_count == 0 || page_len > w->shm_size) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "invalid completion page size", out_cap);
    }
    if ((w->used_bytes > w->shm_size - page_len || !vram_budget_allows(w, page_len)) &&
        w->slots_in_flight > 0) {
      if (!drain_all_inflight(w)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        return false;
      }
    }
    if (w->used_bytes > w->shm_size - page_len || !vram_budget_allows(w, page_len)) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "GPU memory quota exhausted", out_cap);
    }
    uint64_t comp_off = 0;
    if (!kmtl_shm_alloc(&w->shm_alloc, page_len, &comp_off)) {
      if (w->slots_in_flight > 0 && !drain_all_inflight(w)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        return false;
      }
      if (!kmtl_shm_alloc(&w->shm_alloc, page_len, &comp_off)) {
        return send_err(w->sock_fd, KMTL_ERR_NOSPC, "GPU SHM aperture full", out_cap);
      }
    }
    memset(w->shm_base + comp_off, 0, (size_t)page_len);
    w->used_bytes += page_len;
    c->comp_shm_off = comp_off;
    c->comp_len = page_len;
    c->comp_slot_count = slot_count;
    c->comp_used_mask = 0;
    memset(c->comp_slot_gen, 0, sizeof(c->comp_slot_gen));

    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.handle = slot_count;
    resp.arg0 = comp_off;
    resp.arg1 = page_len;
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_CLIENT_OPEN: {
    if (req->client_id == 0) return send_err(w->sock_fd, KMTL_ERR_INVAL, "client_id must be non-zero", out_cap);
    if (has_client(w, req->client_id)) {
      if (!close_client(w, req->client_id, false)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        return false;
      }
    }
    bool quota_hit = false;
    vk_client_t *slot = alloc_client_slot(w, req->client_id, &quota_hit);
    if (!slot) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM,
                      quota_hit ? "client limit reached" : "host OOM allocating client slot", out_cap);
    }
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_CLIENT_CLOSE: {
    if (!close_client(w, req->client_id, false)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
      return false;
    }
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_CREATE_BUFFER: {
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
    if (aligned_len == 0 || aligned_len > w->shm_size || aligned_len > w->props.limits.maxStorageBufferRange) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "buffer exceeds GPU memory limit", out_cap);
    }
    uint64_t buf_align = w->host_page_size;
    if (w->buf_tier == KMTL_BUF_TIER_HOST_PTR) {
      uint64_t hp_a = host_ptr_eff_align(w);
      if (hp_a > buf_align) buf_align = hp_a;
    }
    uint64_t shm_len = align_up(aligned_len, buf_align);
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
    if (w->used_bytes > w->shm_size - shm_len || !vram_budget_allows(w, shm_len)) {
      if (shm_len > aligned_len && w->used_bytes <= w->shm_size - aligned_len &&
          vram_budget_allows(w, aligned_len)) {
        shm_len = aligned_len;
      } else {
        return send_err(w->sock_fd, KMTL_ERR_NOMEM, "GPU memory quota exhausted", out_cap);
      }
    }
    uint64_t shm_off = 0;
    bool alloc_ok = kmtl_shm_alloc(&w->shm_alloc, shm_len, &shm_off);
    if (!alloc_ok && w->slots_in_flight > 0) {
      /* Reclaim SHM pinned by pending-destroy buffers from in-flight command buffers. */
      if (!drain_all_inflight(w)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        return false;
      }
      alloc_ok = kmtl_shm_alloc(&w->shm_alloc, shm_len, &shm_off);
    }
    if (!alloc_ok) {
      if (shm_len > aligned_len && w->used_bytes <= w->shm_size - aligned_len &&
          kmtl_shm_alloc(&w->shm_alloc, aligned_len, &shm_off)) {
        shm_len = aligned_len;
      } else {
        return send_err(w->sock_fd, KMTL_ERR_NOSPC, "GPU SHM aperture full or fragmented", out_cap);
      }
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
    else if (!w->dma_coherent && w->shm_base) {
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
              w->dma_coherent ? 1 : 0);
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
    slot->active = true;
    slot->pending_destroy = false;
    slot->handle = handle;
    slot->client_id = req->client_id;
    slot->resource_options = req->arg1;
    slot->shm_offset = shm_off;
    slot->shm_len = shm_len;
    slot->aligned_len = aligned_len;
    slot->requested_len = req_len;
    slot->is_dmabuf = is_dmabuf;
    slot->is_host_ptr = is_host_ptr;
    slot->dmabuf_fd = dmabuf_fd;
    slot->inflight_refs = 0;
    slot->inflight_write_refs = 0;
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

  case KMTL_OP_DESTROY_BUFFER: {
    vk_buffer_t *b = find_buffer(w, req->handle, req->client_id);
    if (!b) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown buffer handle", out_cap);
    destroy_buffer_slot(w, b);
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_CREATE_LIBRARY_SOURCE:
    return handle_create_library_source(w, req, in_payload, in_len, out_cap);

  case KMTL_OP_CREATE_LIBRARY_DATA:
    return handle_create_library_data(w, req, in_payload, in_len, out_cap);

  case KMTL_OP_DESTROY_LIBRARY:
    return handle_destroy_library(w, req, out_cap);

  case KMTL_OP_CREATE_FUNCTION:
    return handle_create_function(w, req, in_payload, in_len, out_cap);

  case KMTL_OP_DESTROY_FUNCTION:
    return handle_destroy_function(w, req, out_cap);

  case KMTL_OP_CREATE_COMPUTE_PIPELINE:
    return handle_create_compute_pipeline(w, req, out_cap);

  case KMTL_OP_DESTROY_PIPELINE:
    return handle_destroy_pipeline(w, req, out_cap);

  case KMTL_OP_CREATE_QUEUE: {
    vk_client_t *c = find_client(w, req->client_id);
    if (!c) return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
    if (w->max_queues_per_client > 0 && count_client_queues(w, req->client_id) >= w->max_queues_per_client) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "queue limit reached", out_cap);
    }
    size_t idx = w->queues_cap;
    for (size_t i = 0; i < w->queues_cap; i++) {
      if (!w->queues[i].active) { idx = i; break; }
    }
    if (idx == w->queues_cap) {
      size_t ncap = 0u;
      vk_queue_t *nq = (vk_queue_t *)safe_grow_array(w->queues, w->queues_cap, 32u, sizeof(*nq), &ncap, true);
      if (!nq) return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
      w->queues = nq;
      w->queues_cap = ncap;
    }
    uint64_t handle = 0u;
    if (!alloc_handle(w, false, &handle)) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "queue handle space exhausted", out_cap);
    }
    vk_queue_t *q = &w->queues[idx];
    memset(q, 0, sizeof(*q));
    q->active = true;
    q->handle = handle;
    q->client_id = req->client_id;

    uint32_t comp_slot_idx = 0;
    uint32_t comp_gen = 0;
    if (c->comp_len > 0 && c->comp_slot_count > 0 && w->shm_base) {
      uint64_t free_mask = ~c->comp_used_mask;
      if (free_mask != 0) {
        uint32_t sidx = (uint32_t)__builtin_ctzll(free_mask);
        if (sidx < c->comp_slot_count && sidx < KMTL_MAX_COMPLETION_SLOTS) {
          c->comp_used_mask |= (1ULL << sidx);
          uint32_t gen = ++c->comp_slot_gen[sidx];
          if (gen == 0) gen = ++c->comp_slot_gen[sidx];
          struct kmtl_queue_completion *cslot =
              ((struct kmtl_queue_completion *)(w->shm_base + c->comp_shm_off)) + sidx;
          __atomic_store_n(&cslot->generation, 0u, __ATOMIC_RELEASE);
          __atomic_store_n(&cslot->completed_seq, 0ULL, __ATOMIC_RELAXED);
          __atomic_store_n(&cslot->scheduled_seq, 0ULL, __ATOMIC_RELAXED);
          __atomic_store_n(&cslot->last_error, KMTL_OK, __ATOMIC_RELAXED);
          __atomic_store_n(&cslot->gpu_start_ns, 0ULL, __ATOMIC_RELAXED);
          __atomic_store_n(&cslot->gpu_end_ns, 0ULL, __ATOMIC_RELAXED);
          __atomic_store_n(&cslot->error_seq, 0ULL, __ATOMIC_RELAXED);
          __atomic_store_n(&cslot->generation, gen, __ATOMIC_RELEASE);
          comp_slot_idx = sidx + 1u;
          comp_gen = gen;
          q->comp_slot_idx = comp_slot_idx;
          q->comp_gen = comp_gen;
        }
      }
    }

    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.handle = handle;
    resp.arg0 = comp_slot_idx;
    resp.arg1 = comp_gen;
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_DESTROY_QUEUE: {
    vk_queue_t *q = find_queue(w, req->handle, req->client_id);
    if (!q) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown queue handle", out_cap);
    if (q->completed_seq < q->submitted_seq || (w->deferred_flush_count > 0 && w->slots_in_flight > 0)) {
      if (!retire_up_to_queue_seq(w, q, q->submitted_seq)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "GPU command buffer failed while destroying queue", out_cap);
        return false;
      }
    }
    release_queue_comp_slot(w, q, KMTL_ERR_IO);
    memset(q, 0, sizeof(*q));
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_COMMIT_COMMAND_BUFFER:
    return handle_commit(w, req, in_payload, in_len, out_cap, frame_kind == KMTL_FRAME_GUEST_RPC_PREFLUSHED);

  case KMTL_OP_WAIT_QUEUE: {
    vk_queue_t *q = find_queue(w, req->handle, req->client_id);
    if (!has_client(w, req->client_id) || !q) {
      return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown queue handle", out_cap);
    }
    uint64_t target = req->arg0 ? req->arg0 : q->submitted_seq;
    if (target > q->submitted_seq) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "wait sequence exceeds submitted command buffers", out_cap);
    }
    if ((target > 0 && q->completed_seq < target) || (w->deferred_flush_count > 0 && w->slots_in_flight > 0)) {
      if (!retire_up_to_queue_seq(w, q, target)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "vkWaitForFences failed or timed out", out_cap);
        return false;
      }
    }
    if (!flush_gpu_dirty_buffers(w, req->client_id)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "vkWaitForFences failed or timed out", out_cap);
      return false;
    }
    publish_all_pending_completions(w);
    if (q->last_error != 0) {
      int32_t err = q->last_error;
      q->last_error = 0;
      return send_err(w->sock_fd, err, "asynchronous command buffer execution failed", out_cap);
    }
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    vk_seq_timing_t t = q->timings[target & 63u];
    if (target > 0 && t.seq == target) {
      resp.arg0 = t.gpu_start_ns;
      resp.arg1 = t.gpu_end_ns;
    } else {
      resp.arg0 = q->last_start_ns;
      resp.arg1 = q->last_end_ns;
    }
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_CREATE_TEXTURE:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_create_texture(w, req, in_payload, in_len, out_cap);

  case KMTL_OP_DESTROY_TEXTURE:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_destroy_texture(w, req, out_cap);

  case KMTL_OP_TEXTURE_REPLACE_REGION:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_texture_transfer(w, req, in_payload, in_len, out_cap, true);

  case KMTL_OP_TEXTURE_GET_BYTES:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_texture_transfer(w, req, in_payload, in_len, out_cap, false);

  case KMTL_OP_CREATE_SAMPLER:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_create_sampler(w, req, in_payload, in_len, out_cap);

  case KMTL_OP_DESTROY_SAMPLER:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_destroy_sampler(w, req, out_cap);

  case KMTL_OP_CREATE_DEPTH_STENCIL:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_create_depth_stencil(w, req, in_payload, in_len, out_cap);

  case KMTL_OP_DESTROY_DEPTH_STENCIL:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_destroy_depth_stencil(w, req, out_cap);

  case KMTL_OP_CREATE_RENDER_PIPELINE:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_create_render_pipeline(w, req, in_payload, in_len, out_cap);

  case KMTL_OP_DESTROY_RENDER_PIPELINE:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics not supported on compute-only worker", out_cap);
    return handle_destroy_render_pipeline(w, req, out_cap);

  case KMTL_OP_CREATE_SURFACE:
  case KMTL_OP_DESTROY_SURFACE:
  case KMTL_OP_CONFIGURE_SURFACE:
  case KMTL_OP_ACQUIRE_DRAWABLE:
  case KMTL_OP_PRESENT_DRAWABLE:
    return handle_display_rpc(w, req, in_payload, in_len, out_cap);

  case KMTL_OP_EXPORT_IOSURFACE:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "IOSurface export requires graphics", out_cap);
    return handle_export_iosurface(w, req, out_cap);

  case KMTL_OP_IMPORT_IOSURFACE:
    if (!w->has_graphics) return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "IOSurface import requires graphics", out_cap);
    return handle_import_iosurface(w, req, in_payload, in_len, out_cap);

  case KMTL_OP_GET_ACCEL_BUILD_SIZES: {
    if (!find_client(w, req->client_id)) {
      return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
    }
    if (!w->has_raytracing) {
      return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "hardware raytracing unsupported on this GPU", out_cap);
    }
    if (!in_payload || in_len < sizeof(struct kmtl_accel_build_desc)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "truncated accel build size request", out_cap);
    }
    struct kmtl_accel_build_desc desc;
    memcpy(&desc, in_payload, sizeof(desc));
    const struct kmtl_accel_tri_geom *geoms = NULL;
    struct kmtl_accel_tri_geom geom_copy[KMTL_MAX_AS_GEOMETRIES];
    if (desc.kind == KMTL_AS_KIND_BOTTOM) {
      if (desc.geometry_count == 0u || desc.geometry_count > KMTL_MAX_AS_GEOMETRIES ||
          in_len - sizeof(desc) < (size_t)desc.geometry_count * sizeof(struct kmtl_accel_tri_geom)) {
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid BLAS geometry array", out_cap);
      }
      memcpy(geom_copy, in_payload + sizeof(desc),
             (size_t)desc.geometry_count * sizeof(struct kmtl_accel_tri_geom));
      geoms = geom_copy;
    }
    struct kmtl_accel_sizes out_sizes;
    if (!vk_rt_get_build_sizes(w->device, &w->rt_fn, &w->rt_limits, &desc, geoms, &out_sizes)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "failed to compute accel struct build sizes", out_cap);
    }
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, &out_sizes, (uint32_t)sizeof(out_sizes), out_cap);
  }

  case KMTL_OP_CREATE_ACCEL_STRUCT: {
    if (!find_client(w, req->client_id)) {
      return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
    }
    if (!w->has_raytracing) {
      return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "hardware raytracing unsupported on this GPU", out_cap);
    }
    if (!poll_retire_completed(w)) {
      send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
      return false;
    }
    if (count_client_accel_structs(w, req->client_id) >= KMTL_MAX_ACCEL_STRUCTS_PER_CLIENT) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "acceleration structure limit reached", out_cap);
    }
    uint64_t req_size = req->arg0;
    uint32_t kind = (uint32_t)req->arg1;
    if (req_size == 0u || kind > KMTL_AS_KIND_GENERIC) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid accel struct size or kind", out_cap);
    }
    if (!vram_budget_allows(w, req_size)) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "GPU VRAM budget exhausted", out_cap);
    }
    vk_accel_struct_t as_tmp;
    if (!vk_rt_create_accel_struct(w->device, &w->mem_props, &w->rt_fn, req_size, kind, &as_tmp)) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "failed to allocate acceleration structure", out_cap);
    }
    uint64_t handle = 0u;
    if (!alloc_handle(w, false, &handle)) {
      vk_rt_destroy_accel_struct(w->device, &w->rt_fn, &as_tmp);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "handle space exhausted", out_cap);
    }
    as_tmp.handle = handle;
    as_tmp.client_id = req->client_id;

    size_t idx = w->accel_structs_cap;
    for (size_t i = 0; i < w->accel_structs_cap; i++) {
      if (!w->accel_structs[i].active) { idx = i; break; }
    }
    if (idx == w->accel_structs_cap) {
      size_t ncap = 0u;
      vk_accel_struct_t *na = (vk_accel_struct_t *)safe_grow_array(
          w->accel_structs, w->accel_structs_cap, 32u, sizeof(*na), &ncap, true);
      if (!na) {
        vk_rt_destroy_accel_struct(w->device, &w->rt_fn, &as_tmp);
        return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
      }
      w->accel_structs = na;
      w->accel_structs_cap = ncap;
    }
    w->accel_structs[idx] = as_tmp;
    struct kmtl_resp_hdr resp = {0};
    resp.handle = handle;
    resp.arg0 = as_tmp.dev_addr;
    resp.arg1 = as_tmp.size;
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  case KMTL_OP_DESTROY_ACCEL_STRUCT: {
    if (!find_client(w, req->client_id)) {
      return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
    }
    if (!w->has_raytracing) {
      return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "hardware raytracing unsupported on this GPU", out_cap);
    }
    ptrdiff_t idx = find_accel_struct_idx(w, req->handle, req->client_id);
    if (idx < 0) {
      return send_err(w->sock_fd, KMTL_ERR_INVALID_HANDLE, "unknown acceleration structure handle", out_cap);
    }
    if (w->accel_structs[idx].inflight_refs > 0u) {
      w->accel_structs[idx].pending_destroy = true;
    } else {
      vk_rt_destroy_accel_struct(w->device, &w->rt_fn, &w->accel_structs[idx]);
    }
    struct kmtl_resp_hdr resp = {0};
    return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
  }

  default:
    return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "unsupported opcode", out_cap);
  }
}

static uint8_t *mmap_aligned_shm(int fd, uint64_t bytes, uint64_t align) {
  if (align > 4096u && (align & (align - 1u)) == 0 && bytes <= SIZE_MAX - align) {
    size_t reserve = (size_t)bytes + (size_t)align;
    void *raw = mmap(NULL, reserve, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (raw != MAP_FAILED) {
      uintptr_t base = ((uintptr_t)raw + (uintptr_t)(align - 1u)) & ~(uintptr_t)(align - 1u);
      void *mapped = mmap((void *)base, (size_t)bytes, PROT_READ | PROT_WRITE,
                          MAP_SHARED | MAP_FIXED, fd, 0);
      if (mapped != MAP_FAILED) {
        size_t head = (size_t)(base - (uintptr_t)raw);
        if (head > 0) munmap(raw, head);
        size_t tail = reserve - head - (size_t)bytes;
        if (tail > 0) munmap((uint8_t *)mapped + bytes, tail);
        (void)madvise(mapped, (size_t)bytes, MADV_NOHUGEPAGE);
        return (uint8_t *)mapped;
      }
      munmap(raw, reserve);
    }
  }
  void *p = mmap(NULL, (size_t)bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (p == MAP_FAILED) return NULL;
  (void)madvise(p, (size_t)bytes, MADV_NOHUGEPAGE);
  return (uint8_t *)p;
}

static bool selftest_gpu_heuristics(void) {
  VkPhysicalDeviceProperties p;
  VkPhysicalDeviceMemoryProperties mp;

  /* Integrated Apple Silicon UMA GPU (15 GiB UMA, 256 max inv) */
  memset(&p, 0, sizeof(p));
  memset(&mp, 0, sizeof(mp));
  p.vendorID = PCI_VID_APPLE;
  p.deviceType = VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU;
  p.limits.maxComputeWorkGroupInvocations = 256u;
  mp.memoryHeapCount = 1;
  mp.memoryHeaps[0].size = 15ULL << 30;
  mp.memoryHeaps[0].flags = VK_MEMORY_HEAP_DEVICE_LOCAL_BIT;
  if (vk_is_small_gpu(&p, &mp)) return false;

  /* Desktop-class integrated GPU (non-Apple, 8 GiB VRAM, 256 max inv) */
  p.vendorID = 0x1002u;
  mp.memoryHeaps[0].size = 8ULL << 30;
  if (vk_is_small_gpu(&p, &mp)) return false;

  /* Broadcom V3D 7.1.10.2 (embedded UMA): must remain small_gpu=true */
  p.vendorID = PCI_VID_BROADCOM;
  p.limits.maxComputeWorkGroupInvocations = 256u;
  mp.memoryHeaps[0].size = 4ULL << 30;
  if (!vk_is_small_gpu(&p, &mp)) return false;

  /* Tiny embedded SBC GPU (< 4 GiB VRAM, 256 max inv): must remain small_gpu=true */
  p.vendorID = 0x13b5u;
  mp.memoryHeaps[0].size = 1ULL << 30;
  if (!vk_is_small_gpu(&p, &mp)) return false;

  /* Discrete GPU with 256 max inv: small_gpu=false */
  p.deviceType = VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU;
  if (vk_is_small_gpu(&p, &mp)) return false;

  /* UMA DMA coherency probe gating */
  const VkMemoryPropertyFlags uma_coh =
      VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
      VK_MEMORY_PROPERTY_HOST_COHERENT_BIT | VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
  const VkMemoryPropertyFlags v3d_wc =
      VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
      VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
  if (!vk_should_probe_dma_coherency(FW_DMA_COH_UNKNOWN, uma_coh, NULL, true)) return false;
  if (vk_should_probe_dma_coherency(FW_DMA_COH_UNKNOWN, v3d_wc, NULL, true)) return false;
  if (vk_should_probe_dma_coherency(FW_DMA_COH_NO, uma_coh, NULL, true)) return false;
  if (!vk_should_probe_dma_coherency(FW_DMA_COH_YES, v3d_wc, NULL, true)) return false;
  if (vk_should_probe_dma_coherency(FW_DMA_COH_YES, uma_coh, "0", true)) return false;
  if (!vk_should_probe_dma_coherency(FW_DMA_COH_NO, v3d_wc, "1", true)) return false;

  /* VK_EXT_external_memory_host memory type selection (ARM64 HOST_CACHED fallback) */
  VkPhysicalDeviceMemoryProperties hmp;
  memset(&hmp, 0, sizeof(hmp));
  hmp.memoryTypeCount = 3;
  hmp.memoryTypes[0].propertyFlags = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;
  hmp.memoryTypes[1].propertyFlags =
      VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
      VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
  hmp.memoryTypes[2].propertyFlags =
      VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
  /* Mali-G720 style mask exposing only memType[1] (no HOST_COHERENT): accepted on ARM64, rejected otherwise. */
  if (select_host_ptr_memory_type(&hmp, (1u << 1), true) != 1) return false;
  if (select_host_ptr_memory_type(&hmp, (1u << 1), false) != -1) return false;
  /* When HOST_COHERENT is available, prefer it over HOST_CACHED fallback. */
  if (select_host_ptr_memory_type(&hmp, (1u << 1) | (1u << 2), true) != 2) return false;
  /* Non-visible / non-cached type is always rejected. */
  if (select_host_ptr_memory_type(&hmp, (1u << 0), true) != -1) return false;
  return true;
}

static bool selftest_uncapped_structures(void) {
  if (KMTL_MAX_SHM_BYTES != (16ULL << 40)) return false;

  /* 1. Dynamic client table > 256 clients + configurable quota enforcement. */
  worker_t tw;
  memset(&tw, 0, sizeof(tw));
  for (uint32_t i = 1; i <= 320u; i++) {
    bool qhit = false;
    if (!alloc_client_slot(&tw, i, &qhit) || qhit) {
      free(tw.clients);
      return false;
    }
  }
  if (tw.active_clients != 320u || tw.clients_cap < 320u) {
    free(tw.clients);
    return false;
  }
  for (uint32_t i = 1; i <= 320u; i++) {
    if (!find_client(&tw, i)) {
      free(tw.clients);
      return false;
    }
  }
  tw.max_clients = 320u;
  bool qhit = false;
  if (alloc_client_slot(&tw, 321u, &qhit) != NULL || !qhit) {
    free(tw.clients);
    return false;
  }
  free(tw.clients);
  tw.clients = NULL;

  /* 2. Dynamic touched_bufs (>256), used_* (>256), deferred_pipes (>256), deferred_views (>128). */
  vk_cmd_slot_t ts;
  memset(&ts, 0, sizeof(ts));
  for (size_t i = 0; i < 512u; i++) {
    size_t pos = 0;
    if (!slot_push_touched_buf(&ts, i, (i & 1u) != 0, &pos) || pos != i) return false;
    if (!slot_push_size(&ts.used_pso_idx, &ts.n_used_psos, &ts.cap_used_psos, i)) return false;
    if (!slot_push_size(&ts.used_tex_idx, &ts.n_used_texs, &ts.cap_used_texs, i)) return false;
    if (!slot_push_size(&ts.used_samp_idx, &ts.n_used_samps, &ts.cap_used_samps, i)) return false;
    if (!slot_push_size(&ts.used_rpso_idx, &ts.n_used_rpsos, &ts.cap_used_rpsos, i)) return false;
  }
  for (size_t i = 0; i < 300u; i++) {
    if (!slot_push_deferred_pipe(&ts, VK_NULL_HANDLE)) return false;
    if (!slot_push_deferred_view(&ts, VK_NULL_HANDLE)) return false;
  }
  if (ts.n_touched != 512u || ts.n_used_psos != 512u || ts.n_deferred_pipes != 300u ||
      ts.n_deferred_views != 300u) {
    return false;
  }
  free(ts.touched_idx);
  free(ts.touched_written);
  free(ts.used_pso_idx);
  free(ts.used_tex_idx);
  free(ts.used_samp_idx);
  free(ts.used_rpso_idx);
  free(ts.deferred_pipes);
  free(ts.deferred_views);

  /* 3. Dynamic PSO specs (>16) and RPSO variants (>16). */
  vk_pipeline_t tp;
  memset(&tp, 0, sizeof(tp));
  for (uint32_t i = 1; i <= 40u; i++) {
    if (!pso_push_spec(&tp, i, 1u, 1u, VK_NULL_HANDLE)) { free(tp.specs); return false; }
  }
  bool pso_ok = (tp.num_specs == 40u && tp.specs[39].tx == 40u);
  free(tp.specs);
  if (!pso_ok) return false;

  vk_render_pipeline_t trp;
  memset(&trp, 0, sizeof(trp));
  for (uint32_t i = 0; i < 32u; i++) {
    if (!rpso_push_variant(&trp, i, i & 1u, (i >> 1) & 1u, false, VK_NULL_HANDLE)) {
      free(trp.variants);
      return false;
    }
  }
  bool rpso_ok = (trp.num_variants == 32u && trp.variants[31].topo_class == 31u);
  free(trp.variants);
  if (!rpso_ok) return false;

  /* 4. Dynamic inflight ring wrap-around & growth > 4. */
  memset(&tw, 0, sizeof(tw));
  vk_cmd_slot_t dummy[32];
  memset(dummy, 0, sizeof(dummy));
  if (!inflight_reserve(&tw, 4u)) return false;
  for (size_t i = 0; i < 4u; i++) inflight_push(&tw, &dummy[i]);
  if (inflight_pop(&tw) != &dummy[0] || inflight_pop(&tw) != &dummy[1]) {
    free(tw.inflight);
    return false;
  }
  for (size_t i = 4u; i < 20u; i++) {
    if (!inflight_reserve(&tw, tw.slots_in_flight + 1u)) { free(tw.inflight); return false; }
    inflight_push(&tw, &dummy[i]);
  }
  bool ring_ok = (tw.slots_in_flight == 18u);
  for (size_t i = 2u; i < 20u && ring_ok; i++) {
    if (inflight_pop(&tw) != &dummy[i]) ring_ok = false;
  }
  free(tw.inflight);
  return ring_ok && tw.slots_in_flight == 0u;
}

static void init_worker_default_quotas(worker_t *w) {
  w->max_inflight_cmds = KMTL_DEF_MAX_INFLIGHT_CMDS;
  w->max_clients = KMTL_DEF_MAX_CLIENTS;
  w->max_buffers_per_client = KMTL_DEF_MAX_BUFFERS_PER_CLIENT;
  w->max_libs_per_client = KMTL_DEF_MAX_LIBS_PER_CLIENT;
  w->max_fns_per_client = KMTL_DEF_MAX_FNS_PER_CLIENT;
  w->max_psos_per_client = KMTL_DEF_MAX_PSOS_PER_CLIENT;
  w->max_queues_per_client = KMTL_DEF_MAX_QUEUES_PER_CLIENT;
  w->max_textures_per_client = KMTL_DEF_MAX_TEXTURES_PER_CLIENT;
  w->max_samplers_per_client = KMTL_DEF_MAX_SAMPLERS_PER_CLIENT;
  w->max_ds_per_client = KMTL_DEF_MAX_DS_PER_CLIENT;
  w->max_rpsos_per_client = KMTL_DEF_MAX_RPSOS_PER_CLIENT;
  w->max_pso_specs = KMTL_DEF_MAX_PSO_SPECS;
  w->max_rpc_bytes = KMTL_DEF_MAX_RPC_BYTES;
  w->max_shm_bytes = KMTL_DEF_MAX_SHM_BYTES;
  w->max_vram_bytes = KMTL_DEF_MAX_VRAM_BYTES;
  w->drain_timeout_ms = KMTL_DEF_DRAIN_MS;
  w->fence_timeout_ms = KMTL_DEF_FENCE_MS;
  w->compile_timeout_ms = KMTL_DEF_COMPILE_MS;
}

static int run_selftest(void) {
  if (!selftest_gpu_heuristics()) {
    fprintf(stderr, "selftest: UMA coherency / small_gpu heuristics failed\n");
    return 1;
  }
  printf("selftest: UMA coherency + small_gpu heuristics PASS\n");
  if (!selftest_uncapped_structures()) {
    fprintf(stderr, "selftest: uncapped dynamic data structures failed\n");
    return 1;
  }
  printf("selftest: uncapped dynamic vectors/clients/specs/ring PASS\n");
  worker_t w;
  memset(&w, 0, sizeof(w));
  w.sock_fd = -1;
  w.udmabuf_fd = -1;
  init_worker_default_quotas(&w);
  w.host_page_size = KMTL_DARWIN_PAGE_SIZE;
  w.shm_size = 16u * 1024u * 1024u;
  w.shm_fd = memfd_create("kido-vk-selftest", MFD_CLOEXEC | MFD_ALLOW_SEALING);
  if (w.shm_fd < 0 || ftruncate(w.shm_fd, (off_t)w.shm_size) != 0) {
    perror("memfd_create");
    return 1;
  }
  fcntl(w.shm_fd, F_ADD_SEALS, F_SEAL_SHRINK);
  w.shm_base = mmap_aligned_shm(w.shm_fd, w.shm_size, 65536u);
  if (!w.shm_base) {
    perror("mmap");
    return 1;
  }
  if (!vk_init(&w)) return 1;

  const char *zc_str = (w.buf_tier == KMTL_BUF_TIER_DMABUF)     ? "YES (dmabuf)"
                       : (w.buf_tier == KMTL_BUF_TIER_HOST_PTR) ? "YES (host_ptr)"
                                                                : "NO (staging)";
  printf("selftest: GPU=%s zero_copy=%s dma_coherent=%s timestamps=%s init_slots=%zu small_gpu=%d chunk_disp=%u pad=%llu\n",
         w.props.deviceName, zc_str,
         w.dma_coherent ? "YES" : "NO",
         w.has_timestamps ? "YES" : "NO",
         w.all_slots_len,
         w.small_gpu ? 1 : 0,
         w.max_chunk_dispatches,
         (unsigned long long)w.buf_extra_pad);

  /* Verify dynamic command slot growth (> 8 initial / > 4 old cap) and chained VkDescriptorPool (> 2048 sets). */
  {
    vk_cmd_slot_t *held[12] = {0};
    for (size_t i = 0; i < 12u; i++) {
      held[i] = cmd_slot_acquire(&w);
      if (!held[i]) {
        fprintf(stderr, "selftest: dynamic cmd_slot_acquire failed at %zu\n", i);
        return 1;
      }
    }
    if (w.all_slots_len < 12u) {
      fprintf(stderr, "selftest: expected >=12 dynamic slots, got %zu\n", w.all_slots_len);
      return 1;
    }
    VkDescriptorSetLayoutBinding bnd = {
        .binding = 0,
        .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
        .descriptorCount = 1,
        .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
    };
    VkDescriptorSetLayoutCreateInfo dslci = {
        .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
        .bindingCount = 1,
        .pBindings = &bnd,
    };
    VkDescriptorSetLayout dsl = VK_NULL_HANDLE;
    if (vkCreateDescriptorSetLayout(w.device, &dslci, NULL, &dsl) != VK_SUCCESS) {
      fprintf(stderr, "selftest: vkCreateDescriptorSetLayout failed\n");
      return 1;
    }
    for (uint32_t i = 0; i < VK_POOL_MAX_SETS + 128u; i++) {
      VkDescriptorSet ds = VK_NULL_HANDLE;
      if (!slot_alloc_desc_set(&w, held[0], dsl, &ds)) {
        fprintf(stderr, "selftest: chained descriptor pool alloc failed at %u\n", i);
        vkDestroyDescriptorSetLayout(w.device, dsl, NULL);
        return 1;
      }
    }
    if (held[0]->n_desc_pools < 2u) {
      fprintf(stderr, "selftest: expected >=2 chained desc pools, got %zu\n", held[0]->n_desc_pools);
      vkDestroyDescriptorSetLayout(w.device, dsl, NULL);
      return 1;
    }
    slot_reset_desc_pools(&w, held[0]);
    vkDestroyDescriptorSetLayout(w.device, dsl, NULL);
    for (size_t i = 0; i < 12u; i++) cmd_slot_release_idle(&w, held[i]);
    cmd_slot_trim_idle(&w, KMTL_INIT_CMD_SLOTS);
    printf("selftest: dynamic >4 cmd slots (12) + chained VkDescriptorPool (%u sets) PASS\n",
           VK_POOL_MAX_SETS + 128u);
  }

  if (w.buf_tier == KMTL_BUF_TIER_DMABUF) {
    /* Verify exact page-multiple buffers (64 KiB and 1 MiB) stay 100% zero-copy udmabuf
       even when shm_len == buf_len (exercises UDMABUF_CREATE_LIST guard tail on v3dv). */
    const uint64_t test_lens[2] = {65536u, 1048576u};
    for (size_t i = 0; i < 2; i++) {
      VkBuffer tb = VK_NULL_HANDLE;
      VkDeviceMemory tm = VK_NULL_HANDLE;
      int tfd = -1;
      if (!try_alloc_dmabuf_vk_buffer(&w, 0, test_lens[i], test_lens[i], &tb, &tm, &tfd, NULL)) {
        fprintf(stderr, "selftest: exact-page zero-copy udmabuf failed for %llu B\n",
                (unsigned long long)test_lens[i]);
        return 1;
      }
      vkDestroyBuffer(w.device, tb, NULL);
      vkFreeMemory(w.device, tm, NULL);
      close(tfd);
    }
    printf("selftest: exact-page udmabuf zero-copy PASS (64 KiB, 1 MiB)\n");
  }

  const char *msl =
      "#include <metal_stdlib>\n"
      "using namespace metal;\n"
      "kernel void vadd(device const float *a [[buffer(0)]], device const float *b [[buffer(1)]],\n"
      "                 device float *c [[buffer(2)]], uint id [[thread_position_in_grid]]) {\n"
      "  c[id] = a[id] + b[id];\n"
      "}\n";
  kido_air2_glsl_t tr;
  char err[512];
  if (!kido_air2_available()) {
    printf("selftest: libair2 unavailable; skipping MSL -> SPIR-V test\n");
    vk_destroy_device_objects(&w);
    munmap(w.shm_base, w.shm_size);
    close(w.shm_fd);
    if (w.udmabuf_fd >= 0) close(w.udmabuf_fd);
    return 0;
  }
  air2_target_caps_t caps;
  if (!build_worker_air2_caps(&w, &caps)) {
    fprintf(stderr, "selftest: air2 caps init failed\n");
    return 1;
  }
  kido_air2_session_t sess;
  if (!kido_air2_session_init(&sess)) {
    fprintf(stderr, "selftest: air2 session init failed\n");
    return 1;
  }
  if (!kido_air2_compile_msl_glsl(&sess, msl, strlen(msl), NULL, 0, "vadd", false, &caps, &tr,
                                  err, sizeof(err))) {
    fprintf(stderr, "selftest translate failed: %s\n", err);
    kido_air2_session_destroy(&sess);
    return 1;
  }
  uint32_t *spv = NULL;
  size_t spv_len = 0;
  resolve_executable_in_path("glslangValidator", w.glslang_path, sizeof(w.glslang_path));
  if (!compile_glsl_to_spirv(w.glslang_path, tr.glsl, tr.bytes, KMTL_FN_TYPE_KERNEL, w.compile_timeout_ms,
                             &spv, &spv_len, err, sizeof(err))) {
    fprintf(stderr, "selftest spirv failed: %s\n", err);
    kido_air2_glsl_free(&tr);
    kido_air2_session_destroy(&sess);
    return 1;
  }
  printf("selftest: MSL -> air2 GLSL -> SPIR-V compiled (%zu bytes)\n", spv_len);
  free(spv);
  kido_air2_glsl_free(&tr);
  kido_air2_session_destroy(&sess);
  vk_destroy_device_objects(&w);
  munmap(w.shm_base, w.shm_size);
  close(w.shm_fd);
  if (w.udmabuf_fd >= 0) close(w.udmabuf_fd);
  return 0;
}

static int run_probe(void) {
  VkApplicationInfo app = {
      .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO,
      .pApplicationName = "kido-vk-worker",
      .applicationVersion = VK_MAKE_VERSION(0, 1, 0),
      .pEngineName = "kido",
      .engineVersion = VK_MAKE_VERSION(0, 1, 0),
      .apiVersion = VK_API_VERSION_1_3,
  };
  VkInstanceCreateInfo ici = {
      .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
      .pApplicationInfo = &app,
  };
  VkInstance instance = VK_NULL_HANDLE;
  if (vkCreateInstance(&ici, NULL, &instance) != VK_SUCCESS || instance == VK_NULL_HANDLE) {
    return 1;
  }

  uint32_t dev_count = 0;
  VkResult vr = vkEnumeratePhysicalDevices(instance, &dev_count, NULL);
  if ((vr != VK_SUCCESS && vr != VK_INCOMPLETE) || dev_count == 0) {
    vkDestroyInstance(instance, NULL);
    return 1;
  }

  VkPhysicalDevice *devs = calloc(dev_count, sizeof(*devs));
  if (!devs) {
    vkDestroyInstance(instance, NULL);
    return 1;
  }

  bool found_compute = false;
  vr = vkEnumeratePhysicalDevices(instance, &dev_count, devs);
  if (vr == VK_SUCCESS || vr == VK_INCOMPLETE) {
    for (uint32_t i = 0; i < dev_count && !found_compute; i++) {
      uint32_t qcount = 0;
      vkGetPhysicalDeviceQueueFamilyProperties(devs[i], &qcount, NULL);
      if (qcount == 0) continue;
      VkQueueFamilyProperties *qprops = calloc(qcount, sizeof(*qprops));
      if (!qprops) continue;
      vkGetPhysicalDeviceQueueFamilyProperties(devs[i], &qcount, qprops);
      for (uint32_t q = 0; q < qcount; q++) {
        if (qprops[q].queueFlags & VK_QUEUE_COMPUTE_BIT) {
          found_compute = true;
          break;
        }
      }
      free(qprops);
    }
  }

  free(devs);
  vkDestroyInstance(instance, NULL);
  return found_compute ? 0 : 1;
}

static bool wait_for_rpc_or_retire(worker_t *w) {
  while (w->slots_in_flight > 0) {
    if (!poll_retire_completed(w)) return false;
    if (w->kms.enabled) kido_vk_kms_poll_events(&w->kms);
    if (w->slots_in_flight == 0) break;

    struct pollfd pfd = {.fd = w->sock_fd, .events = POLLIN, .revents = 0};
    uint64_t now = monotonic_ns();
    uint64_t age_ns = (now >= w->last_submit_ns) ? (now - w->last_submit_ns) : 0;
    struct timespec ts;
    if (age_ns < 500000ULL) {
      ts.tv_sec = 0;
      ts.tv_nsec = 5000L; /* 5 us tight poll for lockless completion-page wakeup */
    } else if (age_ns < 5000000ULL) {
      ts.tv_sec = 0;
      ts.tv_nsec = 25000L; /* 25 us */
    } else if (age_ns < 25000000ULL) {
      ts.tv_sec = 0;
      ts.tv_nsec = 100000L; /* 100 us */
    } else {
      ts.tv_sec = 0;
      ts.tv_nsec = 1000000L; /* 1 ms */
    }
    int pr = ppoll(&pfd, 1, &ts, NULL);
    if (pr > 0) break;
    if (pr < 0 && errno != EINTR) break;
  }
  if (w->slots_in_flight == 0 && w->pipe_cache.dirty) {
    struct pollfd idle_pfd = {.fd = w->sock_fd, .events = POLLIN, .revents = 0};
    if (poll(&idle_pfd, 1, 0) == 0) {
      (void)kido_vk_cache_maybe_flush(&w->pipe_cache, w->device, monotonic_ns());
    }
  }
  return true;
}

static bool match_flag_val(int argc, char **argv, int *idx, const char *flag, const char **out_val) {
  const char *arg = argv[*idx];
  size_t flen = strlen(flag);
  if (strcmp(arg, flag) == 0) {
    if (*idx + 1 >= argc) return false;
    *out_val = argv[++(*idx)];
    return true;
  }
  if (strncmp(arg, flag, flen) == 0 && arg[flen] == '=') {
    *out_val = arg + flen + 1;
    return true;
  }
  return false;
}

static bool parse_u64_arg(const char *s, uint64_t *out) {
  if (!s || s[0] < '0' || s[0] > '9') return false;
  errno = 0;
  char *end = NULL;
  unsigned long long v = strtoull(s, &end, 10);
  if (errno != 0 || !end || *end != '\0') return false;
  *out = (uint64_t)v;
  return true;
}

static bool parse_u32_arg(const char *s, uint32_t *out) {
  uint64_t v = 0;
  if (!parse_u64_arg(s, &v) || v > UINT32_MAX) return false;
  *out = (uint32_t)v;
  return true;
}

static bool parse_fd_arg(const char *s, int *out) {
  if (!s || s[0] < '0' || s[0] > '9') return false;
  errno = 0;
  char *end = NULL;
  long v = strtol(s, &end, 10);
  if (errno != 0 || !end || *end != '\0' || v < 0 || v > INT_MAX) return false;
  *out = (int)v;
  return true;
}

static void print_usage(void) {
  fprintf(stderr,
          "usage: kido-vk-worker --sock-fd FD --shm-fd FD --shm-bytes N [options] | --probe | --selftest\n"
          "options (bounded non-zero defaults; explicit positive overrides capped safely):\n"
          "  --max-inflight-cmds N        --max-clients N             --max-shm-bytes N\n"
          "  --max-vram-bytes N           --max-rpc-bytes N           --max-pso-specs N\n"
          "  --max-buffers-per-client N   --max-libs-per-client N     --max-fns-per-client N\n"
          "  --max-psos-per-client N      --max-queues-per-client N   --max-textures-per-client N\n"
          "  --max-samplers-per-client N  --max-ds-per-client N       --max-rpsos-per-client N\n"
          "  --max-chunk-dispatches N     --max-chunk-workgroups N\n"
          "  --gpu-drain-timeout MS (default 30000 ms)\n"
          "  --gpu-fence-timeout MS (default 10000 ms)\n"
          "  --gpu-compile-timeout MS (default 15000 ms)\n"
          "  --kmst-hmac-key-fd FD (32-byte shared HMAC-SHA256 key for KMST SPIR-V cache)\n"
          "  --headless-display           --display-size WxH\n"
          "  --display-frame-fd FD        --display-notify-fd FD\n"
          "  --kms-display auto|CARD[:CONNECTOR[:WxH[@HZ]]]\n"
          "  --unsafe-no-robust-buffer-access (dev-only escape hatch when GPU lacks robustBufferAccess)\n"
          "  --unsafe-trust-unkeyed-kmst-spirv (dev-only: allow unkeyed KMST SPIR-V cache entries)\n");
}

static int parse_hex_nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

static bool init_worker_kmst_hmac_key(worker_t *w, int key_fd) {
  if (key_fd >= 0) {
    uint8_t kbuf[KMST_SHA256_LEN];
    uint8_t extra = 0u;
    bool ok = pread_full(key_fd, kbuf, sizeof(kbuf), 0ULL);
    if (ok) {
      ssize_t tail;
      do {
        tail = pread(key_fd, &extra, 1u, (off_t)sizeof(kbuf));
      } while (tail < 0 && errno == EINTR);
      if (tail != 0) ok = false;
    }
    close(key_fd);
    if (!ok) {
      volatile uint8_t *vp = (volatile uint8_t *)kbuf;
      for (size_t i = 0; i < sizeof(kbuf); i++) vp[i] = 0u;
      return false;
    }
    memcpy(w->kmst_hmac_key, kbuf, sizeof(kbuf));
    volatile uint8_t *vp = (volatile uint8_t *)kbuf;
    for (size_t i = 0; i < sizeof(kbuf); i++) vp[i] = 0u;
    w->kmst_hmac_key_external = true;
    unsetenv("KIDO_KMST_HMAC_KEY");
    return true;
  }
  const char *env_hex = getenv("KIDO_KMST_HMAC_KEY");
  if (env_hex && env_hex[0] != '\0') {
    if (strlen(env_hex) != KMST_SHA256_LEN * 2u) {
      unsetenv("KIDO_KMST_HMAC_KEY");
      return false;
    }
    uint8_t kbuf[KMST_SHA256_LEN];
    for (size_t i = 0; i < KMST_SHA256_LEN; i++) {
      int hi = parse_hex_nibble(env_hex[i * 2u]);
      int lo = parse_hex_nibble(env_hex[i * 2u + 1u]);
      if (hi < 0 || lo < 0) {
        volatile uint8_t *vp = (volatile uint8_t *)kbuf;
        for (size_t j = 0; j < sizeof(kbuf); j++) vp[j] = 0u;
        unsetenv("KIDO_KMST_HMAC_KEY");
        return false;
      }
      kbuf[i] = (uint8_t)((hi << 4) | lo);
    }
    memcpy(w->kmst_hmac_key, kbuf, sizeof(kbuf));
    volatile uint8_t *vp = (volatile uint8_t *)kbuf;
    for (size_t i = 0; i < sizeof(kbuf); i++) vp[i] = 0u;
    w->kmst_hmac_key_external = true;
    /* Scrub key from environment before any sandbox subprocess can be forked. */
    unsetenv("KIDO_KMST_HMAC_KEY");
    return true;
  }
  /* Generate fresh per-process ephemeral 256-bit key so foreign unkeyed caches are never trusted. */
  for (size_t i = 0; i < KMST_SHA256_LEN; i += 8u) {
    uint64_t r = kido_vk_random_u64();
    memcpy(w->kmst_hmac_key + i, &r, 8u);
  }
  w->kmst_hmac_key_external = false;
  return true;
}

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--air-sandbox") == 0) {
      int sb_fd = -1;
      for (int j = 1; j < argc; j++) {
        if (strcmp(argv[j], "--sandbox-fd") == 0 && j + 1 < argc) {
          if (!parse_fd_arg(argv[++j], &sb_fd)) return 2;
        }
      }
      return run_air_sandbox(sb_fd);
    }
  }

  worker_t w;
  memset(&w, 0, sizeof(w));
  w.sock_fd = -1;
  w.shm_fd = -1;
  w.udmabuf_fd = -1;
  w.air_sb_fd = -1;
  w.air_sb_pid = -1;
  init_worker_default_quotas(&w);

  int sock_fd = -1;
  int shm_fd = -1;
  int kmst_key_fd = -1;
  bool headless_display = false;
  uint32_t display_w = KMTL_DISP_DEF_W;
  uint32_t display_h = KMTL_DISP_DEF_H;
  int display_frame_fd = -1;
  int display_notify_fd = -1;
  uint64_t shm_bytes = 0;
  for (int i = 1; i < argc; i++) {
    const char *val = NULL;
    if (strcmp(argv[i], "--probe") == 0) return run_probe();
    if (strcmp(argv[i], "--selftest") == 0) return run_selftest();
    if (strcmp(argv[i], "--unsafe-no-robust-buffer-access") == 0) {
      w.unsafe_allow_no_robust_buffer_access = true;
    } else if (match_flag_val(argc, argv, &i, "--sock-fd", &val)) {
      if (!parse_fd_arg(val, &sock_fd)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--shm-fd", &val)) {
      if (!parse_fd_arg(val, &shm_fd)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--shm-bytes", &val)) {
      if (!parse_u64_arg(val, &shm_bytes)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-inflight-cmds", &val)) {
      if (!parse_u32_arg(val, &w.max_inflight_cmds) || w.max_inflight_cmds == 0u ||
          w.max_inflight_cmds > KMTL_CAP_MAX_INFLIGHT_CMDS) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-clients", &val)) {
      if (!parse_u32_arg(val, &w.max_clients) || w.max_clients == 0u ||
          w.max_clients > KMTL_CAP_MAX_CLIENTS) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-buffers-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_buffers_per_client) || w.max_buffers_per_client == 0u ||
          w.max_buffers_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-libs-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_libs_per_client) || w.max_libs_per_client == 0u ||
          w.max_libs_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-fns-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_fns_per_client) || w.max_fns_per_client == 0u ||
          w.max_fns_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-psos-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_psos_per_client) || w.max_psos_per_client == 0u ||
          w.max_psos_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-queues-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_queues_per_client) || w.max_queues_per_client == 0u ||
          w.max_queues_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-textures-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_textures_per_client) || w.max_textures_per_client == 0u ||
          w.max_textures_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-samplers-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_samplers_per_client) || w.max_samplers_per_client == 0u ||
          w.max_samplers_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-ds-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_ds_per_client) || w.max_ds_per_client == 0u ||
          w.max_ds_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-rpsos-per-client", &val)) {
      if (!parse_u32_arg(val, &w.max_rpsos_per_client) || w.max_rpsos_per_client == 0u ||
          w.max_rpsos_per_client > KMTL_CAP_MAX_OBJS_PER_CLIENT) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-pso-specs", &val)) {
      if (!parse_u32_arg(val, &w.max_pso_specs) || w.max_pso_specs == 0u ||
          w.max_pso_specs > KMTL_CAP_MAX_PSO_SPECS) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-rpc-bytes", &val)) {
      if (!parse_u32_arg(val, &w.max_rpc_bytes) || w.max_rpc_bytes == 0u ||
          w.max_rpc_bytes > KMTL_MAX_IN_PAYLOAD) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-chunk-dispatches", &val)) {
      if (!parse_u32_arg(val, &w.cfg_chunk_dispatches)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-chunk-workgroups", &val)) {
      if (!parse_u64_arg(val, &w.cfg_chunk_workgroups)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-shm-bytes", &val)) {
      if (!parse_u64_arg(val, &w.max_shm_bytes) || w.max_shm_bytes == 0ULL ||
          w.max_shm_bytes > KMTL_MAX_SHM_BYTES) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--max-vram-bytes", &val)) {
      if (!parse_u64_arg(val, &w.max_vram_bytes) || w.max_vram_bytes == 0ULL ||
          w.max_vram_bytes > KMTL_CAP_MAX_VRAM_BYTES) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--gpu-drain-timeout", &val)) {
      if (!parse_u64_arg(val, &w.drain_timeout_ms) || w.drain_timeout_ms == 0ULL ||
          w.drain_timeout_ms > KMTL_CAP_TIMEOUT_MS) { print_usage(); return 2; }
      w.drain_timeout_explicit = true;
    } else if (match_flag_val(argc, argv, &i, "--gpu-fence-timeout", &val)) {
      if (!parse_u64_arg(val, &w.fence_timeout_ms) || w.fence_timeout_ms == 0ULL ||
          w.fence_timeout_ms > KMTL_CAP_TIMEOUT_MS) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--gpu-compile-timeout", &val)) {
      if (!parse_u64_arg(val, &w.compile_timeout_ms) || w.compile_timeout_ms == 0ULL ||
          w.compile_timeout_ms > KMTL_CAP_TIMEOUT_MS) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--kmst-hmac-key-fd", &val)) {
      if (kmst_key_fd >= 0 || !parse_fd_arg(val, &kmst_key_fd)) { print_usage(); return 2; }
    } else if (strcmp(argv[i], "--headless-display") == 0) {
      headless_display = true;
    } else if (match_flag_val(argc, argv, &i, "--display-size", &val)) {
      if (!kmtl_display_parse_size(val, &display_w, &display_h)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--display-frame-fd", &val)) {
      if (display_frame_fd >= 0 || !parse_fd_arg(val, &display_frame_fd)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--display-notify-fd", &val)) {
      if (display_notify_fd >= 0 || !parse_fd_arg(val, &display_notify_fd)) { print_usage(); return 2; }
    } else if (match_flag_val(argc, argv, &i, "--kms-display", &val)) {
      if (!val || val[0] == '\0' || strlen(val) >= sizeof(w.kms_spec)) { print_usage(); return 2; }
      snprintf(w.kms_spec, sizeof(w.kms_spec), "%s", val);
    } else if (strcmp(argv[i], "--unsafe-trust-unkeyed-kmst-spirv") == 0) {
      w.unsafe_trust_unkeyed_kmst_spirv = true;
    } else {
      print_usage();
      return 2;
    }
  }
  uint64_t eff_max_shm = KMTL_MAX_SHM_BYTES;
  if (w.max_shm_bytes > 0 && w.max_shm_bytes < eff_max_shm) eff_max_shm = w.max_shm_bytes;
  if (eff_max_shm > (uint64_t)SIZE_MAX) eff_max_shm = (uint64_t)SIZE_MAX;
  if (sock_fd < 0 || shm_fd < 0 || shm_bytes < (64ULL << 20) ||
      shm_bytes > eff_max_shm || (shm_bytes & (KMTL_DARWIN_PAGE_SIZE - 1)) != 0) {
    print_usage();
    return 2;
  }

  /* Ensure sock_fd and shm_fd are never inherited by glslangValidator or AIR sandbox children. */
  fcntl(sock_fd, F_SETFD, FD_CLOEXEC);
  fcntl(shm_fd, F_SETFD, FD_CLOEXEC);
  /* Tighten timer slack so adaptive ppoll retires fences within microseconds. */
  prctl(PR_SET_TIMERSLACK, 1, 0, 0, 0);

  struct stat shm_st;
  if (fstat(shm_fd, &shm_st) != 0 || shm_st.st_size < 0 || (uint64_t)shm_st.st_size < shm_bytes) {
    fprintf(stderr, "kido-vk-worker: shm fd size mismatch\n");
    return 1;
  }

  w.sock_fd = sock_fd;
  w.shm_fd = shm_fd;
  w.shm_size = shm_bytes;
  w.display.frame_fd = -1;
  w.display.notify_fd = -1;
  if (headless_display) {
    if (!kido_vk_display_init(&w.display, display_w, display_h, display_frame_fd, display_notify_fd)) {
      fprintf(stderr, "kido-vk-worker: headless display init failed\n");
      return 2;
    }
  } else {
    if (display_frame_fd >= 0) close(display_frame_fd);
    if (display_notify_fd >= 0) close(display_notify_fd);
  }
  w.host_page_size = (uint32_t)getpagesize();
  if (w.host_page_size < KMTL_DARWIN_PAGE_SIZE) w.host_page_size = KMTL_DARWIN_PAGE_SIZE;
  if (!init_worker_kmst_hmac_key(&w, kmst_key_fd)) {
    fprintf(stderr, "kido-vk-worker: invalid KMST HMAC key\n");
    return 2;
  }
  w.next_handle = 1;
  w.next_buf_handle = 1;
  resolve_self_exe(w.self_exe, sizeof(w.self_exe));
  resolve_executable_in_path("glslangValidator", w.glslang_path, sizeof(w.glslang_path));

  w.shm_base = mmap_aligned_shm(shm_fd, shm_bytes, 65536u);
  if (!w.shm_base) {
    fprintf(stderr, "kido-vk-worker: mmap shm failed: %s\n", strerror(errno));
    return 1;
  }
  if (!kmtl_shm_init(&w.shm_alloc, shm_bytes)) {
    fprintf(stderr, "kido-vk-worker: shm allocator init failed\n");
    return 1;
  }
  if (!vk_init(&w)) {
    return 1;
  }
  if (w.kms_spec[0] != '\0') {
    if (!w.has_graphics || !w.has_dmabuf_ext || (!w.pfn_get_mem_fd && !w.pfn_get_mem_fd_props)) {
      fprintf(stderr, "kido-vk-worker: --kms-display requires Vulkan graphics and DMA-BUF support\n");
      return 1;
    }
    if (!kido_vk_kms_init(&w.kms, w.kms_spec, w.phys_dev, w.device, w.queue, w.queue_family,
                          w.cmd_pool, &w.mem_props, w.has_drm_mod_ext, w.has_ext_sem_fd,
                          w.pfn_get_mem_fd, w.pfn_get_mem_fd_props, w.pfn_get_sem_fd)) {
      return 1;
    }
    if (!w.display.enabled) {
      w.display.enabled = true;
      w.display.default_width = w.kms.width;
      w.display.default_height = w.kms.height;
    }
  }

  for (;;) {
    if (w.slots_in_flight > 0 && !wait_for_rpc_or_retire(&w)) break;
    uint8_t frame_hdr[1 + sizeof(struct kmtl_req_hdr) + 8];
    int passed_fd = -1;
    if (!recv_frame_header(sock_fd, frame_hdr, sizeof(frame_hdr), &passed_fd)) break;
    uint8_t frame_kind = frame_hdr[0];
    if (frame_kind != KMTL_FRAME_CHECKPOINT_FD && frame_kind != KMTL_FRAME_RESTORE_FD && passed_fd >= 0) {
      close(passed_fd);
      passed_fd = -1;
    }
    struct kmtl_req_hdr req;
    uint32_t in_len = 0, out_cap = 0;
    memcpy(&req, frame_hdr + 1, sizeof(req));
    memcpy(&in_len, frame_hdr + 1 + sizeof(req), 4);
    memcpy(&out_cap, frame_hdr + 1 + sizeof(req) + 4, 4);
    uint32_t max_in = (w.max_rpc_bytes > 0u && w.max_rpc_bytes < KMTL_MAX_IN_PAYLOAD)
                          ? w.max_rpc_bytes
                          : KMTL_MAX_IN_PAYLOAD;
    if (in_len > max_in) {
      if (passed_fd >= 0) close(passed_fd);
      fprintf(stderr, "kido-vk-worker: oversized in_len %u (limit %u)\n", in_len, max_in);
      break;
    }
    uint8_t *in_buf = NULL;
    if (in_len > 0) {
      if (!read_full_incremental(sock_fd, in_len, w.drain_timeout_ms, &in_buf)) {
        if (passed_fd >= 0) close(passed_fd);
        break;
      }
    }
    bool ok = handle_rpc(&w, frame_kind, &req, in_buf, in_len, out_cap, &passed_fd);
    free(in_buf);
    if (passed_fd >= 0) close(passed_fd);
    if (!ok) break;
  }

  bool clean_reset = reset_all(&w);
  air_sandbox_kill(&w);
  kido_air2_session_destroy(&w.air_sess);
#if defined(__aarch64__)
  flush_pool_destroy(&w);
#endif
  if (clean_reset) {
    kido_vk_kms_destroy(&w.kms);
    vk_destroy_device_objects(&w);
  }
  if (w.surfaces_init) {
    kmtl_surface_table_destroy(&w.surfaces);
    w.surfaces_init = false;
  }
  if (w.iosurfaces.initialized) {
    kido_vk_iosurf_table_destroy(&w.iosurfaces, iosurf_drop_backing_cb, &w);
  }
  kido_vk_display_destroy(&w.display);
  free(w.clients);
  free(w.buffers);
  free(w.libraries);
  free(w.functions);
  free(w.pipelines);
  free(w.queues);
  free(w.textures);
  free(w.samplers);
  free(w.depth_stencils);
  free(w.render_pipelines);
  free(w.accel_structs);
  kmtl_shm_destroy(&w.shm_alloc);
  munmap(w.shm_base, (size_t)w.shm_size);
  if (w.udmabuf_fd >= 0) close(w.udmabuf_fd);
  volatile uint8_t *kp = w.kmst_hmac_key;
  for (size_t i = 0; i < sizeof(w.kmst_hmac_key); i++) kp[i] = 0u;
  close(shm_fd);
  close(sock_fd);
  return 0;
}
