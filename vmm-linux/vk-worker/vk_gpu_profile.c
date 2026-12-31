/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "vk_gpu_profile.h"

#include <stddef.h>
#include <string.h>

static uint64_t profile_device_local_bytes(const VkPhysicalDeviceMemoryProperties *mp) {
  if (!mp) return 0ULL;
  uint64_t total = 0ULL;
  for (uint32_t i = 0u; i < mp->memoryHeapCount && i < VK_MAX_MEMORY_HEAPS; i++) {
    if (mp->memoryHeaps[i].flags & VK_MEMORY_HEAP_DEVICE_LOCAL_BIT) {
      if (mp->memoryHeaps[i].size > UINT64_MAX - total) return UINT64_MAX;
      total += mp->memoryHeaps[i].size;
    }
  }
  return total;
}

static uint64_t profile_max_host_visible_vram_heap(const VkPhysicalDeviceMemoryProperties *mp) {
  if (!mp) return 0ULL;
  const VkMemoryPropertyFlags want =
      VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT;
  uint64_t best = 0ULL;
  for (uint32_t i = 0u; i < mp->memoryTypeCount && i < VK_MAX_MEMORY_TYPES; i++) {
    if ((mp->memoryTypes[i].propertyFlags & want) != want) continue;
    uint32_t hidx = mp->memoryTypes[i].heapIndex;
    if (hidx >= mp->memoryHeapCount || hidx >= VK_MAX_MEMORY_HEAPS) continue;
    if (mp->memoryHeaps[hidx].size > best) {
      best = mp->memoryHeaps[hidx].size;
    }
  }
  return best;
}

static VkMemoryPropertyFlags profile_infer_import_mem_flags(
    const VkPhysicalDeviceMemoryProperties *mp) {
  if (!mp) return 0u;
  const VkMemoryPropertyFlags uma_coh =
      VK_MEMORY_PROPERTY_HOST_COHERENT_BIT | VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
  VkMemoryPropertyFlags fallback = 0u;
  for (uint32_t i = 0u; i < mp->memoryTypeCount && i < VK_MAX_MEMORY_TYPES; i++) {
    VkMemoryPropertyFlags f = mp->memoryTypes[i].propertyFlags;
    if ((f & (VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT)) ==
        (VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT)) {
      if ((f & uma_coh) == uma_coh) return f;
      if (fallback == 0u) fallback = f;
    }
  }
  return fallback;
}

static kmtl_gpu_device_class_t vk_device_type_to_class(VkPhysicalDeviceType dt) {
  switch (dt) {
  case VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU: return KMTL_GPU_CLASS_INTEGRATED;
  case VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU: return KMTL_GPU_CLASS_DISCRETE;
  case VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU: return KMTL_GPU_CLASS_VIRTUAL;
  case VK_PHYSICAL_DEVICE_TYPE_CPU: return KMTL_GPU_CLASS_CPU;
  default: return KMTL_GPU_CLASS_OTHER;
  }
}

static bool vk_driver_is_software(VkDriverId driver_id) {
#ifdef VK_DRIVER_ID_MESA_LLVMPIPE
  if (driver_id == VK_DRIVER_ID_MESA_LLVMPIPE) return true;
#endif
#ifdef VK_DRIVER_ID_GOOGLE_SWIFTSHADER
  if (driver_id == VK_DRIVER_ID_GOOGLE_SWIFTSHADER) return true;
#endif
  (void)driver_id;
  return false;
}

static kmtl_gpu_vendor_t vk_driver_vendor_hint(VkDriverId driver_id) {
#ifdef VK_DRIVER_ID_ARM_PROPRIETARY
  if (driver_id == VK_DRIVER_ID_ARM_PROPRIETARY) return KMTL_GPU_VENDOR_MALI;
#endif
#ifdef VK_DRIVER_ID_MESA_PANVK
  if (driver_id == VK_DRIVER_ID_MESA_PANVK) return KMTL_GPU_VENDOR_MALI;
#endif
#ifdef VK_DRIVER_ID_MESA_V3DV
  if (driver_id == VK_DRIVER_ID_MESA_V3DV) return KMTL_GPU_VENDOR_V3D;
#endif
#ifdef VK_DRIVER_ID_MESA_RADV
  if (driver_id == VK_DRIVER_ID_MESA_RADV) return KMTL_GPU_VENDOR_AMD;
#endif
#ifdef VK_DRIVER_ID_AMD_PROPRIETARY
  if (driver_id == VK_DRIVER_ID_AMD_PROPRIETARY) return KMTL_GPU_VENDOR_AMD;
#endif
#ifdef VK_DRIVER_ID_AMD_OPEN_SOURCE
  if (driver_id == VK_DRIVER_ID_AMD_OPEN_SOURCE) return KMTL_GPU_VENDOR_AMD;
#endif
#ifdef VK_DRIVER_ID_NVIDIA_PROPRIETARY
  if (driver_id == VK_DRIVER_ID_NVIDIA_PROPRIETARY) return KMTL_GPU_VENDOR_NVIDIA;
#endif
#ifdef VK_DRIVER_ID_MESA_NVK
  if (driver_id == VK_DRIVER_ID_MESA_NVK) return KMTL_GPU_VENDOR_NVIDIA;
#endif
#ifdef VK_DRIVER_ID_QUALCOMM_PROPRIETARY
  if (driver_id == VK_DRIVER_ID_QUALCOMM_PROPRIETARY) return KMTL_GPU_VENDOR_ADRENO;
#endif
#ifdef VK_DRIVER_ID_MESA_TURNIP
  if (driver_id == VK_DRIVER_ID_MESA_TURNIP) return KMTL_GPU_VENDOR_ADRENO;
#endif
#ifdef VK_DRIVER_ID_INTEL_OPEN_SOURCE_MESA
  if (driver_id == VK_DRIVER_ID_INTEL_OPEN_SOURCE_MESA) return KMTL_GPU_VENDOR_INTEL;
#endif
#ifdef VK_DRIVER_ID_INTEL_PROPRIETARY_WINDOWS
  if (driver_id == VK_DRIVER_ID_INTEL_PROPRIETARY_WINDOWS) return KMTL_GPU_VENDOR_INTEL;
#endif
#ifdef VK_DRIVER_ID_MOLTENVK
  if (driver_id == VK_DRIVER_ID_MOLTENVK) return KMTL_GPU_VENDOR_APPLE;
#endif
#ifdef VK_DRIVER_ID_MESA_HONEYKRISP
  if (driver_id == VK_DRIVER_ID_MESA_HONEYKRISP) return KMTL_GPU_VENDOR_APPLE;
#endif
  (void)driver_id;
  return KMTL_GPU_VENDOR_GENERIC;
}

uint64_t vk_compute_default_vram_budget(const VkPhysicalDeviceProperties *p,
                                        const VkPhysicalDeviceMemoryProperties *mp,
                                        uint64_t shm_size) {
  kmtl_gpu_device_class_t cls = p ? vk_device_type_to_class(p->deviceType) : KMTL_GPU_CLASS_OTHER;
  uint64_t dev_local = mp ? profile_device_local_bytes(mp) : 0ULL;
  return kmtl_profile_compute_vram_budget(cls, dev_local, shm_size);
}

bool vk_is_small_gpu(const VkPhysicalDeviceProperties *p,
                     const VkPhysicalDeviceMemoryProperties *mp) {
  if (!p) return false;
  return kmtl_profile_is_small_gpu(p->vendorID, vk_device_type_to_class(p->deviceType),
                                   p->limits.maxComputeWorkGroupInvocations,
                                   profile_device_local_bytes(mp));
}

bool vk_should_probe_dma_coherency(fw_dma_coh_t fw_coh,
                                   VkMemoryPropertyFlags import_flags,
                                   const char *env_override,
                                   bool is_arm64) {
  const VkMemoryPropertyFlags uma_coh_bits =
      VK_MEMORY_PROPERTY_HOST_COHERENT_BIT | VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
  bool import_coh = (import_flags & uma_coh_bits) == uma_coh_bits;
  return kmtl_profile_should_probe_dma_coherency(fw_coh, import_coh, env_override, is_arm64);
}

uint32_t vk_profile_compute_tail_guard_bytes(kmtl_gpu_vendor_t vendor_kind,
                                             uint64_t probed_pad,
                                             uint32_t host_page_size) {
  return kmtl_profile_compute_tail_guard_bytes(vendor_kind, probed_pad, host_page_size);
}

bool vk_build_gpu_profile(const kmtl_gpu_profile_input_t *in, kmtl_gpu_profile_t *out) {
  if (!in || !in->props || !in->mem_props || !out) return false;
  const VkPhysicalDeviceProperties *p = in->props;
  const VkPhysicalDeviceMemoryProperties *mp = in->mem_props;
  VkMemoryPropertyFlags eff_flags =
      in->import_mem_flags ? in->import_mem_flags : profile_infer_import_mem_flags(mp);
  const VkMemoryPropertyFlags uma_coh_bits =
      VK_MEMORY_PROPERTY_HOST_COHERENT_BIT | VK_MEMORY_PROPERTY_HOST_CACHED_BIT;

  kmtl_gpu_profile_core_input_t cin = {
      .vendor_id = p->vendorID,
      .device_name = p->deviceName,
      .device_class = vk_device_type_to_class(p->deviceType),
      .driver_vendor_hint = vk_driver_vendor_hint(in->driver_id),
      .driver_is_software = vk_driver_is_software(in->driver_id),
      .max_compute_wg_invocations = p->limits.maxComputeWorkGroupInvocations,
      .device_local_bytes = profile_device_local_bytes(mp),
      .max_host_visible_vram_bytes = profile_max_host_visible_vram_heap(mp),
      .import_mem_coherent_cached = (eff_flags & uma_coh_bits) == uma_coh_bits,
      .host_page_size = in->host_page_size,
      .shm_size = in->shm_size,
      .probed_buf_extra_pad = in->probed_buf_extra_pad,
      .has_dmabuf_ext = in->has_dmabuf_ext,
      .has_host_ptr_ext = in->has_host_ptr_ext,
      .is_arm64 = in->is_arm64,
      .fw_dma_coh = in->fw_dma_coh,
      .dma_coherent_env = in->dma_coherent_env,
  };
  return kmtl_profile_build(&cin, out);
}
