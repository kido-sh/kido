/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "vk_common_zerocopy.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/dma-buf.h>
#include <linux/udmabuf.h>
#include <sys/sysmacros.h>
#include <sys/utsname.h>
#endif

static uint64_t zc_align_up_u64(uint64_t val, uint64_t align) {
  if (align <= 1ULL) return val;
  uint64_t r = val % align;
  if (r == 0ULL) return val;
  return (val > UINT64_MAX - (align - r)) ? 0ULL : (val + (align - r));
}

static bool zc_env_set(const char *primary, const char *extra) {
  return (primary && getenv(primary) != NULL) || (extra && getenv(extra) != NULL);
}

static void zc_cpu_barrier(void) {
#if defined(__aarch64__)
  __asm__ volatile("dmb osh" ::: "memory");
#else
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
#endif
}

static bool zc_create_ext_buffer(VkDevice device, uint64_t size, VkBufferUsageFlags usage,
                                 VkExternalMemoryHandleTypeFlags handle_types,
                                 VkBuffer *out_buf, VkMemoryRequirements *out_mr) {
  VkExternalMemoryBufferCreateInfo ext = {
      .sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO, .handleTypes = handle_types};
  VkBufferCreateInfo bci = {.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
                            .pNext = &ext,
                            .size = size,
                            .usage = usage,
                            .sharingMode = VK_SHARING_MODE_EXCLUSIVE};
  if (vkCreateBuffer(device, &bci, NULL, out_buf) != VK_SUCCESS) return false;
  vkGetBufferMemoryRequirements(device, *out_buf, out_mr);
  return true;
}

static bool zc_alloc_and_bind(VkDevice device, VkBuffer buf, uint64_t alloc_size, uint32_t mtype,
                              const void *pnext, VkDeviceMemory *out_mem, VkDeviceAddress *out_va,
                              bool *out_mem_allocated) {
  *out_mem_allocated = false;
  VkMemoryAllocateInfo mai = {.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
                              .pNext = pnext,
                              .allocationSize = alloc_size,
                              .memoryTypeIndex = mtype};
  VkDeviceMemory mem = VK_NULL_HANDLE;
  if (vkAllocateMemory(device, &mai, NULL, &mem) != VK_SUCCESS) return false;
  *out_mem_allocated = true;
  if (vkBindBufferMemory(device, buf, mem, 0u) != VK_SUCCESS) {
    vkFreeMemory(device, mem, NULL);
    return false;
  }
  if (out_va != NULL) {
    VkBufferDeviceAddressInfo bdai = {.sType = VK_STRUCTURE_TYPE_BUFFER_DEVICE_ADDRESS_INFO,
                                      .buffer = buf};
    VkDeviceAddress va = vkGetBufferDeviceAddress(device, &bdai);
    if (va == 0ULL) { vkFreeMemory(device, mem, NULL); return false; }
    *out_va = va;
  }
  *out_mem = mem;
  return true;
}

int kido_vk_zc_find_memory_type(const VkPhysicalDeviceMemoryProperties *mp, uint32_t type_bits,
                                VkMemoryPropertyFlags req) {
  if (!mp) return -1;
  for (uint32_t i = 0u; i < mp->memoryTypeCount; i++) {
    if ((type_bits & (1u << i)) != 0u && (mp->memoryTypes[i].propertyFlags & req) == req) {
      return (int)i;
    }
  }
  return -1;
}

int kido_vk_zc_select_host_ptr_memory_type(const VkPhysicalDeviceMemoryProperties *mp,
                                           uint32_t valid_bits, bool allow_host_cached_fallback) {
  const VkMemoryPropertyFlags dev = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;
  const VkMemoryPropertyFlags coh = VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
  const VkMemoryPropertyFlags vis_cached =
      VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
  int mt = kido_vk_zc_find_memory_type(mp, valid_bits, dev | coh);
  if (mt < 0) mt = kido_vk_zc_find_memory_type(mp, valid_bits, coh);
  if (mt < 0 && allow_host_cached_fallback) {
    mt = kido_vk_zc_find_memory_type(mp, valid_bits, dev | vis_cached);
    if (mt < 0) mt = kido_vk_zc_find_memory_type(mp, valid_bits, vis_cached);
  }
  return mt;
}

uint64_t kido_vk_zc_host_ptr_eff_align(uint64_t base_align, uint64_t host_ptr_align) {
  uint64_t a = base_align;
  if (host_ptr_align > a) {
    if ((host_ptr_align & (host_ptr_align - 1ULL)) != 0ULL || host_ptr_align > 65536ULL) return 0ULL;
    a = host_ptr_align;
  }
  return a;
}

bool kido_vk_zc_linux_udmabuf_thp_bug_active(const char *extra_allow_env, char *release_out,
                                             size_t release_cap, const char **mode_out) {
#ifndef __linux__
  (void)extra_allow_env; (void)release_out; (void)release_cap; (void)mode_out;
  return false;
#else
  /* Linux 6.11..7.1 udmabuf 2 MiB shmem THP folio scatterlist bug (commit 5bf888673e0d). */
  if (zc_env_set("KIDO_VK_ALLOW_UNSAFE_THP_UDMABUF", extra_allow_env)) return false;
  struct utsname uts;
  int kmaj = 0, kmin = 0;
  if (uname(&uts) != 0 || sscanf(uts.release, "%d.%d", &kmaj, &kmin) != 2) return false;
  if (!((kmaj == 6 && kmin >= 11) || (kmaj == 7 && kmin <= 1))) return false;
  FILE *tf = fopen("/sys/kernel/mm/transparent_hugepage/shmem_enabled", "r");
  if (!tf) return false;
  char tbuf[128] = {0};
  bool forced = false;
  if (fgets(tbuf, sizeof(tbuf), tf) != NULL) {
    if (strstr(tbuf, "[always]") != NULL) { forced = true; if (mode_out) *mode_out = "[always]"; }
    else if (strstr(tbuf, "[force]") != NULL) { forced = true; if (mode_out) *mode_out = "[force]"; }
  }
  fclose(tf);
  if (forced && release_out && release_cap > 0u) snprintf(release_out, release_cap, "%s", uts.release);
  return forced;
#endif
}

int kido_vk_zc_create_guard_memfd(const char *name, uint64_t size) {
#ifndef __linux__
  (void)name; (void)size;
  return -1;
#else
  if (!name || size == 0ULL) return -1;
  int fd = memfd_create(name, MFD_CLOEXEC | MFD_ALLOW_SEALING);
  if (fd < 0) return -1;
  if (ftruncate(fd, (off_t)size) != 0 || fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK) != 0) {
    close(fd);
    return -1;
  }
  return fd;
#endif
}

int kido_vk_zc_dmabuf_sync(int fd, uint64_t flags) {
#ifndef __linux__
  (void)fd; (void)flags;
  return -ENOTSUP;
#else
  if (fd < 0) return -EBADF;
  struct dma_buf_sync s = {.flags = flags};
  for (unsigned tries = 0u;;) {
    if (ioctl(fd, DMA_BUF_IOCTL_SYNC, &s) == 0) return 0;
    int err = errno;
    if (err == EINTR) continue;
    if (err == EAGAIN && tries < 1000u) {
      if (++tries > 8u) {
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 50000};
        (void)nanosleep(&ts, NULL);
      }
      continue;
    }
    return -err;
  }
#endif
}

uint64_t kido_vk_zc_probe_buf_extra_pad(VkDevice device, uint64_t host_page_size,
                                        bool has_dmabuf_ext, bool has_host_ptr_ext,
                                        VkBufferUsageFlags buf_usage) {
  if (device == VK_NULL_HANDLE || (!has_dmabuf_ext && !has_host_ptr_ext)) return 0ULL;
  VkExternalMemoryHandleTypeFlags ptypes[2];
  size_t npt = 0u;
  if (has_dmabuf_ext) ptypes[npt++] = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT;
  if (has_host_ptr_ext) ptypes[npt++] = VK_EXTERNAL_MEMORY_HANDLE_TYPE_HOST_ALLOCATION_BIT_EXT;
  uint64_t page = host_page_size ? host_page_size : 4096ULL, max_pad = 0ULL;
  const uint64_t psizes[3] = {page, 65536ULL, 1048576ULL};
  for (size_t t = 0u; t < npt; t++) {
    for (size_t s = 0u; s < 3u; s++) {
      uint64_t psz = (psizes[s] < page) ? page : psizes[s];
      VkBuffer pbuf = VK_NULL_HANDLE;
      VkMemoryRequirements mr;
      if (zc_create_ext_buffer(device, psz, buf_usage, ptypes[t], &pbuf, &mr)) {
        if (mr.size > psz && (mr.size - psz) > max_pad) max_pad = mr.size - psz;
        vkDestroyBuffer(device, pbuf, NULL);
      }
    }
  }
  return max_pad;
}

#ifdef __linux__
static int create_udmabuf_with_guard(const kido_vk_zc_ctx_t *zc, uint64_t shm_offset,
                                     uint64_t shm_len, uint64_t guard_len) {
  if (guard_len == 0ULL) {
    struct udmabuf_create uc = {.memfd = (uint32_t)zc->shm_fd, .flags = UDMABUF_FLAGS_CLOEXEC,
                                .offset = shm_offset, .size = shm_len};
    return ioctl(zc->udmabuf_fd, UDMABUF_CREATE, &uc);
  }
  int guard_fd = -1;
  bool close_guard = false;
  if (zc->guard_memfd >= 0) {
    if (guard_len > zc->guard_memfd_size) return -1;
    guard_fd = zc->guard_memfd;
  } else if (zc->allow_ephemeral_guard) {
    guard_fd = kido_vk_zc_create_guard_memfd("kido-vk-guard", guard_len);
    if (guard_fd < 0) return -1;
    close_guard = true;
  } else {
    return -1;
  }
  struct { struct udmabuf_create_list hdr; struct udmabuf_create_item items[2]; } req;
  memset(&req, 0, sizeof(req));
  req.hdr.flags = UDMABUF_FLAGS_CLOEXEC;
  req.hdr.count = 2u;
  req.items[0] = (struct udmabuf_create_item){(uint32_t)zc->shm_fd, 0u, shm_offset, shm_len};
  req.items[1] = (struct udmabuf_create_item){(uint32_t)guard_fd, 0u, 0ULL, guard_len};
  int dfd = ioctl(zc->udmabuf_fd, UDMABUF_CREATE_LIST, &req);
  if (close_guard) close(guard_fd);
  return dfd;
}
#endif

bool kido_vk_zc_alloc_udmabuf(const kido_vk_zc_ctx_t *zc, uint64_t shm_offset, uint64_t buf_len,
                              uint64_t shm_len, VkBuffer *out_buf, VkDeviceMemory *out_mem,
                              VkDeviceAddress *out_va, int *out_dmabuf_fd,
                              uint64_t *out_need_shm_len, uint64_t *io_buf_extra_pad,
                              bool *io_logged_fallback, VkMemoryPropertyFlags *out_mem_flags) {
  if (out_buf) *out_buf = VK_NULL_HANDLE;
  if (out_mem) *out_mem = VK_NULL_HANDLE;
  if (out_va) *out_va = 0ULL;
  if (out_dmabuf_fd) *out_dmabuf_fd = -1;
  if (out_need_shm_len) *out_need_shm_len = 0ULL;
#ifndef __linux__
  (void)zc; (void)shm_offset; (void)buf_len; (void)shm_len;
  (void)io_buf_extra_pad; (void)io_logged_fallback; (void)out_mem_flags;
  return false;
#else
  if (!zc || !zc->mem_props || !out_buf || !out_mem || !out_dmabuf_fd) return false;
  if (zc_env_set("KIDO_VK_NO_DMABUF", zc->extra_no_dmabuf_env)) return false;
  if (zc->udmabuf_fd < 0 || !zc->has_dmabuf_ext || zc->shm_fd < 0 || !zc->pfn_get_mem_fd_props) {
    return false;
  }
  if (shm_len < buf_len ||
      (zc->shm_size > 0ULL && (shm_offset > zc->shm_size || shm_len > zc->shm_size - shm_offset))) {
    return false;
  }
  VkBuffer buf = VK_NULL_HANDLE;
  VkMemoryRequirements mr;
  if (!zc_create_ext_buffer(zc->device, buf_len, zc->buf_usage,
                            VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT, &buf, &mr)) {
    return false;
  }
  if (mr.size > buf_len && io_buf_extra_pad && (mr.size - buf_len) > *io_buf_extra_pad) {
    *io_buf_extra_pad = mr.size - buf_len;
  }
  uint64_t need_len = zc_align_up_u64(mr.size > buf_len ? mr.size : buf_len, zc->host_page_size);
  if (need_len == 0ULL) { vkDestroyBuffer(zc->device, buf, NULL); return false; }

  uint64_t alloc_size = shm_len, guard_len = 0ULL;
  if (need_len > shm_len) {
    if (out_need_shm_len != NULL) {
      *out_need_shm_len = need_len;
      vkDestroyBuffer(zc->device, buf, NULL);
      return false;
    }
    guard_len = need_len - shm_len;
    alloc_size = need_len;
  }
  int dfd = create_udmabuf_with_guard(zc, shm_offset, shm_len, guard_len);
  if (dfd < 0) {
    if (io_logged_fallback && !*io_logged_fallback) {
      *io_logged_fallback = true;
      fprintf(stderr,
              "%s: WARNING: UDMABUF_CREATE failed for %llu MiB buffer (%s); "
              "falling back to staging copies (check /sys/module/udmabuf/parameters/size_limit_mb)\n",
              zc->log_prefix ? zc->log_prefix : "kido-gpu-worker",
              (unsigned long long)(alloc_size >> 20), strerror(errno));
    }
    vkDestroyBuffer(zc->device, buf, NULL);
    return false;
  }
  VkMemoryFdPropertiesKHR fdp = {.sType = VK_STRUCTURE_TYPE_MEMORY_FD_PROPERTIES_KHR};
  if (zc->pfn_get_mem_fd_props(zc->device, VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT, dfd,
                               &fdp) != VK_SUCCESS) {
    vkDestroyBuffer(zc->device, buf, NULL);
    close(dfd);
    return false;
  }
  uint32_t valid_bits = mr.memoryTypeBits & fdp.memoryTypeBits;
  int mt = kido_vk_zc_find_memory_type(zc->mem_props, valid_bits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
  if (mt < 0) mt = kido_vk_zc_find_memory_type(zc->mem_props, valid_bits, 0u);
  int import_fd = (mt >= 0 && mr.size <= alloc_size) ? fcntl(dfd, F_DUPFD_CLOEXEC, 0) : -1;
  if (import_fd < 0) { vkDestroyBuffer(zc->device, buf, NULL); close(dfd); return false; }

  VkMemoryAllocateFlagsInfo afi = {.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_FLAGS_INFO,
                                   .flags = VK_MEMORY_ALLOCATE_DEVICE_ADDRESS_BIT};
  VkMemoryDedicatedAllocateInfo ded = {.sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO,
                                       .pNext = zc->use_device_address ? &afi : NULL,
                                       .buffer = buf};
  VkImportMemoryFdInfoKHR imp = {.sType = VK_STRUCTURE_TYPE_IMPORT_MEMORY_FD_INFO_KHR,
                                 .pNext = &ded,
                                 .handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT,
                                 .fd = import_fd};
  VkDeviceMemory mem = VK_NULL_HANDLE;
  VkDeviceAddress va = 0ULL;
  bool mem_alloc = false;
  if (!zc_alloc_and_bind(zc->device, buf, alloc_size, (uint32_t)mt, &imp, &mem,
                         out_va ? &va : NULL, &mem_alloc)) {
    if (!mem_alloc) close(import_fd);
    vkDestroyBuffer(zc->device, buf, NULL);
    close(dfd);
    return false;
  }
#if !defined(__aarch64__)
  if (kido_vk_zc_dmabuf_sync(dfd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW) != 0) {
    vkFreeMemory(zc->device, mem, NULL);
    vkDestroyBuffer(zc->device, buf, NULL);
    close(dfd);
    return false;
  }
#endif
  if (out_mem_flags) *out_mem_flags = zc->mem_props->memoryTypes[mt].propertyFlags;
  *out_buf = buf;
  *out_mem = mem;
  if (out_va) *out_va = va;
  *out_dmabuf_fd = dfd;
  return true;
#endif
}

bool kido_vk_zc_alloc_host_ptr(const kido_vk_zc_ctx_t *zc, uint64_t shm_offset, uint64_t buf_len,
                               uint64_t shm_len, VkBuffer *out_buf, VkDeviceMemory *out_mem,
                               VkDeviceAddress *out_va, VkMemoryPropertyFlags *out_mem_flags) {
  if (out_buf) *out_buf = VK_NULL_HANDLE;
  if (out_mem) *out_mem = VK_NULL_HANDLE;
  if (out_va) *out_va = 0ULL;
  if (!zc || !zc->mem_props || !out_buf || !out_mem) return false;
  if (zc_env_set("KIDO_VK_NO_HOST_PTR", zc->extra_no_host_ptr_env)) return false;
  if (!zc->has_host_ptr_ext || !zc->pfn_get_mem_host_ptr_props || !zc->shm_base) return false;
  if (shm_len < buf_len || shm_offset > zc->shm_size || shm_len > zc->shm_size - shm_offset) {
    return false;
  }
  uint64_t base_align = zc->host_ptr_base_align ? zc->host_ptr_base_align : zc->host_page_size;
  uint64_t align = kido_vk_zc_host_ptr_eff_align(base_align, zc->host_ptr_align);
  if (align == 0ULL || (shm_offset % align) != 0ULL || (shm_len % align) != 0ULL ||
      (((uintptr_t)zc->shm_base) % align) != 0ULL) {
    return false;
  }
  VkBuffer buf = VK_NULL_HANDLE;
  VkMemoryRequirements mr;
  if (!zc_create_ext_buffer(zc->device, buf_len, zc->buf_usage,
                            VK_EXTERNAL_MEMORY_HANDLE_TYPE_HOST_ALLOCATION_BIT_EXT, &buf, &mr)) {
    return false;
  }
  void *host_ptr = zc->shm_base + shm_offset;
  VkMemoryHostPointerPropertiesEXT hp = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_HOST_POINTER_PROPERTIES_EXT};
  if (mr.size > shm_len ||
      zc->pfn_get_mem_host_ptr_props(zc->device,
                                     VK_EXTERNAL_MEMORY_HANDLE_TYPE_HOST_ALLOCATION_BIT_EXT,
                                     host_ptr, &hp) != VK_SUCCESS) {
    vkDestroyBuffer(zc->device, buf, NULL);
    return false;
  }
#if defined(__aarch64__)
  const bool allow_host_cached = true;
#else
  const bool allow_host_cached = false;
#endif
  int mt = kido_vk_zc_select_host_ptr_memory_type(
      zc->mem_props, mr.memoryTypeBits & hp.memoryTypeBits, allow_host_cached);
  if (mt < 0) { vkDestroyBuffer(zc->device, buf, NULL); return false; }

  VkMemoryAllocateFlagsInfo afi = {.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_FLAGS_INFO,
                                   .flags = VK_MEMORY_ALLOCATE_DEVICE_ADDRESS_BIT};
  VkImportMemoryHostPointerInfoEXT imp = {
      .sType = VK_STRUCTURE_TYPE_IMPORT_MEMORY_HOST_POINTER_INFO_EXT,
      .pNext = zc->use_device_address ? &afi : NULL,
      .handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_HOST_ALLOCATION_BIT_EXT,
      .pHostPointer = host_ptr};
  VkDeviceMemory mem = VK_NULL_HANDLE;
  VkDeviceAddress va = 0ULL;
  bool mem_alloc = false;
  if (!zc_alloc_and_bind(zc->device, buf, shm_len, (uint32_t)mt, &imp, &mem,
                         out_va ? &va : NULL, &mem_alloc)) {
    vkDestroyBuffer(zc->device, buf, NULL);
    return false;
  }
  if (out_mem_flags) *out_mem_flags = zc->mem_props->memoryTypes[mt].propertyFlags;
  *out_buf = buf;
  *out_mem = mem;
  if (out_va) *out_va = va;
  return true;
}

#if defined(__aarch64__) && defined(__linux__)
static bool zc_path_exists(const char *p) { struct stat st; return stat(p, &st) == 0; }

static fw_dma_coh_t check_of_node_dma_coherent(const char *dev_path, bool *out_found_of_node) {
  *out_found_of_node = false;
  char sys_cur[PATH_MAX], of_link[PATH_MAX], cur[PATH_MAX];
  if (!realpath(dev_path, sys_cur)) return FW_DMA_COH_UNKNOWN;
  bool resolved = false;
  for (int up = 0; up < 8; up++) {
    if (snprintf(of_link, sizeof(of_link), "%s/of_node", sys_cur) < (int)sizeof(of_link) &&
        realpath(of_link, cur) != NULL) { resolved = true; break; }
    if (strcmp(sys_cur, "/sys/devices") == 0 || strcmp(sys_cur, "/sys") == 0 ||
        strcmp(sys_cur, "/") == 0) break;
    char *slash = strrchr(sys_cur, '/');
    if (!slash || slash == sys_cur) break;
    *slash = '\0';
  }
  if (!resolved) return FW_DMA_COH_UNKNOWN;
  *out_found_of_node = true;
  for (int depth = 0; depth < 16; depth++) {
    char prop[PATH_MAX];
    if (snprintf(prop, sizeof(prop), "%s/dma-noncoherent", cur) < (int)sizeof(prop) &&
        zc_path_exists(prop)) return FW_DMA_COH_NO;
    if (snprintf(prop, sizeof(prop), "%s/dma-coherent", cur) < (int)sizeof(prop) &&
        zc_path_exists(prop)) return FW_DMA_COH_YES;
    if (strcmp(cur, "/sys/firmware/devicetree/base") == 0 || strcmp(cur, "/") == 0) break;
    char *slash = strrchr(cur, '/');
    if (!slash || slash == cur) break;
    *slash = '\0';
  }
  return FW_DMA_COH_UNKNOWN;
}
#endif

fw_dma_coh_t kido_vk_zc_detect_fw_dma_coherent(const kido_vk_zc_fw_id_t *id) {
#if defined(__aarch64__) && defined(__linux__)
  if (!id) return FW_DMA_COH_UNKNOWN;
  char dev_path[PATH_MAX] = {0};
  if (id->has_pci_bus_info) {
    snprintf(dev_path, sizeof(dev_path), "/sys/bus/pci/devices/%04x:%02x:%02x.%u",
             id->pci_domain, id->pci_bus, id->pci_device, id->pci_function);
  } else if (id->has_drm_props && id->drm_render_major >= 0) {
    snprintf(dev_path, sizeof(dev_path), "/sys/dev/char/%lld:%lld/device",
             (long long)id->drm_render_major, (long long)id->drm_render_minor);
  } else if (id->has_drm_props && id->drm_primary_major >= 0) {
    snprintf(dev_path, sizeof(dev_path), "/sys/dev/char/%lld:%lld/device",
             (long long)id->drm_primary_major, (long long)id->drm_primary_minor);
  } else if (id->check_nvhost_fallback) {
    struct stat nv_st;
    if (stat("/dev/nvhost-gpu", &nv_st) == 0 && S_ISCHR(nv_st.st_mode)) {
      snprintf(dev_path, sizeof(dev_path), "/sys/dev/char/%u:%u/device",
               (unsigned)major(nv_st.st_rdev), (unsigned)minor(nv_st.st_rdev));
    }
  }
  if (dev_path[0] != '\0') {
    bool found_of = false;
    fw_dma_coh_t dt_coh = check_of_node_dma_coherent(dev_path, &found_of);
    if (found_of) return dt_coh;
  }
  return (!zc_path_exists("/sys/firmware/devicetree/base") &&
          zc_path_exists("/sys/firmware/acpi")) ? FW_DMA_COH_YES : FW_DMA_COH_UNKNOWN;
#else
  (void)id;
  return FW_DMA_COH_YES;
#endif
}

#if defined(__aarch64__)
uint64_t kido_vk_zc_arm64_dcache_line_size(void) {
  static uint64_t line = 0ULL;
  if (line == 0ULL) {
    uint64_t ctr = 0ULL;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    line = 4ULL << ((ctr >> 16) & 0xFu);
    if (line < 16ULL || line > 256ULL) line = 64ULL;
  }
  return line;
}

void kido_vk_zc_arm64_flush_poc(const void *ptr, size_t len, bool invalidate) {
  if (!ptr || len == 0u) return;
  uint64_t line = kido_vk_zc_arm64_dcache_line_size();
  uintptr_t cur = (uintptr_t)ptr & ~(uintptr_t)(line - 1ULL), end = (uintptr_t)ptr + len;
  if (invalidate) {
    for (; cur < end; cur += line) __asm__ volatile("dc civac, %0" :: "r"(cur) : "memory");
  } else {
    for (; cur < end; cur += line) __asm__ volatile("dc cvac, %0" :: "r"(cur) : "memory");
  }
  __asm__ volatile("dsb sy" ::: "memory");
}
#endif

bool kido_vk_zc_run_coherency_probe(VkDevice device, VkQueue queue, VkCommandBuffer cmd_buf,
                                    VkFence fence, VkBuffer buf, uint8_t *shm_base,
                                    uint64_t probe_bytes, bool insert_host_barriers,
                                    bool *out_coherent, bool *out_gpu_wedged) {
  if (out_coherent) *out_coherent = false;
  if (out_gpu_wedged) *out_gpu_wedged = false;
  if (device == VK_NULL_HANDLE || queue == VK_NULL_HANDLE || cmd_buf == VK_NULL_HANDLE ||
      fence == VK_NULL_HANDLE || buf == VK_NULL_HANDLE || !shm_base || probe_bytes < 65536ULL) {
    return false;
  }
  uint8_t *saved_shm = (uint8_t *)malloc((size_t)probe_bytes);
  if (!saved_shm) return false;
  memcpy(saved_shm, shm_base, (size_t)probe_bytes);

  bool all_ok = true, gpu_wedged = false;
  volatile uint32_t *src = (volatile uint32_t *)shm_base;
  volatile uint32_t *dst = (volatile uint32_t *)(shm_base + 32768u);
  const size_t nwords = 32768u / sizeof(uint32_t);
  for (uint32_t r = 0u; r < 4u && all_ok; r++) {
    uint32_t sentinel = 0xDEADBEE0u ^ (r * 0x11111111u), seed = 0xA5A55A50u ^ (r * 0x01010101u);
    for (size_t i = 0u; i < nwords; i++) {
      dst[i] = sentinel;
      src[i] = seed ^ ((uint32_t)i * 0x9E3779B1u);
    }
    zc_cpu_barrier();
    vkResetCommandBuffer(cmd_buf, 0u);
    VkCommandBufferBeginInfo bi = {.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
                                   .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT};
    if (vkBeginCommandBuffer(cmd_buf, &bi) != VK_SUCCESS) { all_ok = false; break; }
    if (insert_host_barriers) {
      VkMemoryBarrier pre = {.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
                             .srcAccessMask = VK_ACCESS_HOST_WRITE_BIT,
                             .dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT};
      vkCmdPipelineBarrier(cmd_buf, VK_PIPELINE_STAGE_HOST_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT,
                           0u, 1u, &pre, 0u, NULL, 0u, NULL);
    }
    VkBufferCopy region = {.srcOffset = 0u, .dstOffset = 32768u, .size = 32768u};
    vkCmdCopyBuffer(cmd_buf, buf, buf, 1u, &region);
    if (insert_host_barriers) {
      VkMemoryBarrier post = {.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
                              .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
                              .dstAccessMask = VK_ACCESS_HOST_READ_BIT};
      vkCmdPipelineBarrier(cmd_buf, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_HOST_BIT,
                           0u, 1u, &post, 0u, NULL, 0u, NULL);
    }
    if (vkEndCommandBuffer(cmd_buf) != VK_SUCCESS || vkResetFences(device, 1u, &fence) != VK_SUCCESS) {
      all_ok = false; break;
    }
    VkSubmitInfo si = {.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
                       .commandBufferCount = 1u, .pCommandBuffers = &cmd_buf};
    if (vkQueueSubmit(queue, 1u, &si, fence) != VK_SUCCESS) { all_ok = false; break; }
    if (vkWaitForFences(device, 1u, &fence, VK_TRUE, 5000000000ULL) != VK_SUCCESS) {
      if (vkDeviceWaitIdle(device) != VK_SUCCESS) gpu_wedged = true;
      all_ok = false; break;
    }
    zc_cpu_barrier();
    for (size_t i = 0u; i < nwords; i++) {
      if (dst[i] != (seed ^ ((uint32_t)i * 0x9E3779B1u))) { all_ok = false; break; }
    }
  }
  if (gpu_wedged) { free(saved_shm); if (out_gpu_wedged) *out_gpu_wedged = true; return false; }
  vkResetCommandBuffer(cmd_buf, 0u);
  memcpy(shm_base, saved_shm, (size_t)probe_bytes);
#if defined(__aarch64__)
  if (!all_ok) kido_vk_zc_arm64_flush_poc(shm_base, (size_t)probe_bytes, true);
#endif
  free(saved_shm);
  if (out_coherent) *out_coherent = all_ok;
  return true;
}
