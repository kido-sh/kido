/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "vk_worker_internal.h"
#include "vk_commit_internal.h"
#include "kmtl_chunk_hash.h"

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

  /* Default VRAM budget caps UMA conservatively (<= 2 GiB and <= 50% of DEVICE_LOCAL,
   * floored at shm_size) while allowing discrete GPUs 87.5% of dedicated VRAM. */
  VkPhysicalDeviceProperties dp;
  memset(&dp, 0, sizeof(dp));
  dp.deviceType = VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU;
  mp.memoryHeapCount = 1;
  mp.memoryHeaps[0].flags = VK_MEMORY_HEAP_DEVICE_LOCAL_BIT;
  mp.memoryHeaps[0].size = 16ULL << 30;
  if (vk_compute_default_vram_budget(&dp, &mp, 960ULL << 20) != KMTL_DEF_MAX_VRAM_BYTES) return false;
  if (vk_compute_default_vram_budget(&dp, &mp, 4ULL << 30) != (4ULL << 30)) return false;
  mp.memoryHeaps[0].size = 2ULL << 30;
  if (vk_compute_default_vram_budget(&dp, &mp, 512ULL << 20) != (1ULL << 30)) return false;
  dp.deviceType = VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU;
  mp.memoryHeaps[0].size = 24ULL << 30;
  if (vk_compute_default_vram_budget(&dp, &mp, 960ULL << 20) != (21ULL << 30)) return false;

  /* Private buffer VRAM accounting is included in vram_budget_allows without consuming SHM. */
  worker_t bw;
  memset(&bw, 0, sizeof(bw));
  bw.max_vram_bytes = 4ULL << 30;
  bw.used_bytes = 512ULL << 20;
  bw.private_buf_vram_bytes = 3ULL << 30;
  if (!vram_budget_allows(&bw, 512ULL << 20)) return false;
  if (vram_budget_allows(&bw, (512ULL << 20) + 1ULL)) return false;
  return true;
}

static bool selftest_gpu_profiles(void) {
  VkPhysicalDeviceProperties p;
  VkPhysicalDeviceMemoryProperties mp;
  kmtl_gpu_profile_input_t in;
  kmtl_gpu_profile_t prof;

  /* Reject NULL pointers cleanly. */
  if (vk_build_gpu_profile(NULL, &prof)) return false;
  memset(&in, 0, sizeof(in));
  if (vk_build_gpu_profile(&in, &prof)) return false;

  /* 1. ARM Mali-G720-Immortalis (ARM64 UMA, HW-coherent, 4 KiB pages, 16 GiB RAM). */
  memset(&p, 0, sizeof(p));
  memset(&mp, 0, sizeof(mp));
  memset(&in, 0, sizeof(in));
  snprintf(p.deviceName, sizeof(p.deviceName), "Mali-G720-Immortalis");
  p.vendorID = PCI_VID_ARM;
  p.deviceType = VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU;
  p.limits.maxComputeWorkGroupInvocations = 1024u;
  mp.memoryHeapCount = 1u;
  mp.memoryHeaps[0].size = 16ULL << 30;
  mp.memoryHeaps[0].flags = VK_MEMORY_HEAP_DEVICE_LOCAL_BIT;
  mp.memoryTypeCount = 1u;
  mp.memoryTypes[0].heapIndex = 0u;
  mp.memoryTypes[0].propertyFlags =
      VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
      VK_MEMORY_PROPERTY_HOST_COHERENT_BIT | VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
  in.props = &p;
  in.mem_props = &mp;
  in.driver_id = VK_DRIVER_ID_ARM_PROPRIETARY;
  in.host_page_size = 4096u;
  in.shm_size = 960ULL << 20;
  in.probed_buf_extra_pad = 0ULL;
  in.has_dmabuf_ext = true;
  in.has_host_ptr_ext = true;
  in.is_arm64 = true;
  in.fw_dma_coh = FW_DMA_COH_YES;
  if (!vk_build_gpu_profile(&in, &prof)) return false;
  if (prof.vendor_kind != KMTL_GPU_VENDOR_MALI ||
      !prof.is_uma || prof.is_software || prof.is_small_gpu ||
      !prof.dma_coherent || !prof.vmm_dma_coherent ||
      prof.dmabuf_tail_guard_bytes != 0u ||
      prof.needs_dmabuf_init_sync ||
      prof.rebar_host_visible_vram ||
      prof.vram_budget_bytes != KMTL_DEF_MAX_VRAM_BYTES ||
      prof.max_bar4_bytes != (8ULL << 30) ||
      prof.prefer_staging_tier ||
      prof.air2_quirk_flags != KMTL_AIR2_QUIRK_AVOID_LOGICAL_NOT_EQUAL) {
    return false;
  }

  /* 2. Broadcom V3D 7.1 (ARM64 UMA, non-coherent, 16 KiB pages, +256B TMU pad). */
  memset(&p, 0, sizeof(p));
  memset(&mp, 0, sizeof(mp));
  memset(&in, 0, sizeof(in));
  snprintf(p.deviceName, sizeof(p.deviceName), "V3D 7.1.10.2");
  p.vendorID = PCI_VID_BROADCOM;
  p.deviceType = VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU;
  p.limits.maxComputeWorkGroupInvocations = 256u;
  mp.memoryHeapCount = 1u;
  mp.memoryHeaps[0].size = 4ULL << 30;
  mp.memoryHeaps[0].flags = VK_MEMORY_HEAP_DEVICE_LOCAL_BIT;
  mp.memoryTypeCount = 1u;
  mp.memoryTypes[0].heapIndex = 0u;
  mp.memoryTypes[0].propertyFlags =
      VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
      VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
  in.props = &p;
  in.mem_props = &mp;
  in.driver_id = VK_DRIVER_ID_MESA_V3DV;
  in.host_page_size = 16384u;
  in.shm_size = 960ULL << 20;
  in.probed_buf_extra_pad = 256ULL;
  in.has_dmabuf_ext = true;
  in.has_host_ptr_ext = false;
  in.is_arm64 = true;
  in.fw_dma_coh = FW_DMA_COH_NO;
  if (!vk_build_gpu_profile(&in, &prof)) return false;
  if (prof.vendor_kind != KMTL_GPU_VENDOR_V3D ||
      !prof.is_uma || prof.is_software || !prof.is_small_gpu ||
      prof.dma_coherent || prof.vmm_dma_coherent ||
      prof.dmabuf_tail_guard_bytes != 16384u ||
      !prof.needs_dmabuf_init_sync ||
      prof.rebar_host_visible_vram ||
      prof.vram_budget_bytes != KMTL_DEF_MAX_VRAM_BYTES ||
      prof.max_bar4_bytes != (2ULL << 30) ||
      prof.prefer_staging_tier ||
      prof.air2_quirk_flags != KMTL_AIR2_QUIRK_HEADER_SPEC_OPT) {
    return false;
  }

  /* 3a. Discrete AMD RDNA without ReBAR (16 GiB VRAM + 256 MiB host-visible BAR). */
  memset(&p, 0, sizeof(p));
  memset(&mp, 0, sizeof(mp));
  memset(&in, 0, sizeof(in));
  snprintf(p.deviceName, sizeof(p.deviceName), "AMD Radeon RX 7800 XT (RADV NAVI32)");
  p.vendorID = PCI_VID_AMD;
  p.deviceType = VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU;
  p.limits.maxComputeWorkGroupInvocations = 1024u;
  mp.memoryHeapCount = 2u;
  mp.memoryHeaps[0].size = 16ULL << 30;
  mp.memoryHeaps[0].flags = VK_MEMORY_HEAP_DEVICE_LOCAL_BIT;
  mp.memoryHeaps[1].size = 256ULL << 20;
  mp.memoryHeaps[1].flags = VK_MEMORY_HEAP_DEVICE_LOCAL_BIT;
  mp.memoryTypeCount = 2u;
  mp.memoryTypes[0].heapIndex = 0u;
  mp.memoryTypes[0].propertyFlags = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;
  mp.memoryTypes[1].heapIndex = 1u;
  mp.memoryTypes[1].propertyFlags =
      VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
      VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
  in.props = &p;
  in.mem_props = &mp;
  in.driver_id = VK_DRIVER_ID_MESA_RADV;
  in.host_page_size = 4096u;
  in.shm_size = 1ULL << 30;
  in.has_dmabuf_ext = true;
  in.has_host_ptr_ext = true;
  in.is_arm64 = false;
  if (!vk_build_gpu_profile(&in, &prof)) return false;
  if (prof.vendor_kind != KMTL_GPU_VENDOR_AMD ||
      prof.is_uma || prof.is_software || prof.is_small_gpu ||
      !prof.dma_coherent || !prof.vmm_dma_coherent ||
      prof.dmabuf_tail_guard_bytes != 0u ||
      prof.needs_dmabuf_init_sync ||
      prof.rebar_host_visible_vram ||
      prof.max_bar4_bytes != KMTL_DEF_MAX_SHM_BYTES ||
      prof.prefer_staging_tier ||
      prof.air2_quirk_flags != KMTL_AIR2_QUIRK_NONE) {
    return false;
  }

  /* 3b. Discrete AMD RDNA with ReBAR (16 GiB DEVICE_LOCAL | HOST_VISIBLE VRAM). */
  memset(&mp, 0, sizeof(mp));
  mp.memoryHeapCount = 1u;
  mp.memoryHeaps[0].size = 16ULL << 30;
  mp.memoryHeaps[0].flags = VK_MEMORY_HEAP_DEVICE_LOCAL_BIT;
  mp.memoryTypeCount = 2u;
  mp.memoryTypes[0].heapIndex = 0u;
  mp.memoryTypes[0].propertyFlags = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;
  mp.memoryTypes[1].heapIndex = 0u;
  mp.memoryTypes[1].propertyFlags =
      VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
      VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
  if (!vk_build_gpu_profile(&in, &prof)) return false;
  if (prof.vendor_kind != KMTL_GPU_VENDOR_AMD ||
      prof.is_uma || prof.is_software || prof.is_small_gpu ||
      !prof.dma_coherent ||
      !prof.rebar_host_visible_vram ||
      prof.vram_budget_bytes != (14ULL << 30) ||
      prof.max_bar4_bytes != (16ULL << 30) ||
      prof.prefer_staging_tier ||
      prof.air2_quirk_flags != KMTL_AIR2_QUIRK_NONE) {
    return false;
  }

  /* 4. Discrete NVIDIA (24 GiB VRAM + 256 MiB host-visible BAR, no ReBAR). */
  memset(&p, 0, sizeof(p));
  memset(&mp, 0, sizeof(mp));
  memset(&in, 0, sizeof(in));
  snprintf(p.deviceName, sizeof(p.deviceName), "NVIDIA GeForce RTX 4090");
  p.vendorID = PCI_VID_NVIDIA;
  p.deviceType = VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU;
  p.limits.maxComputeWorkGroupInvocations = 1024u;
  mp.memoryHeapCount = 2u;
  mp.memoryHeaps[0].size = 24ULL << 30;
  mp.memoryHeaps[0].flags = VK_MEMORY_HEAP_DEVICE_LOCAL_BIT;
  mp.memoryHeaps[1].size = 256ULL << 20;
  mp.memoryHeaps[1].flags = VK_MEMORY_HEAP_DEVICE_LOCAL_BIT;
  mp.memoryTypeCount = 2u;
  mp.memoryTypes[0].heapIndex = 0u;
  mp.memoryTypes[0].propertyFlags = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;
  mp.memoryTypes[1].heapIndex = 1u;
  mp.memoryTypes[1].propertyFlags =
      VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
      VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
  in.props = &p;
  in.mem_props = &mp;
  in.driver_id = VK_DRIVER_ID_NVIDIA_PROPRIETARY;
  in.host_page_size = 4096u;
  in.shm_size = 1ULL << 30;
  in.has_dmabuf_ext = true;
  in.has_host_ptr_ext = true;
  in.is_arm64 = false;
  if (!vk_build_gpu_profile(&in, &prof)) return false;
  if (prof.vendor_kind != KMTL_GPU_VENDOR_NVIDIA ||
      prof.is_uma || prof.is_software || prof.is_small_gpu ||
      !prof.dma_coherent ||
      prof.dmabuf_tail_guard_bytes != 0u ||
      prof.needs_dmabuf_init_sync ||
      prof.rebar_host_visible_vram ||
      prof.vram_budget_bytes != (((24ULL << 30) + (256ULL << 20)) / 8ULL) * 7ULL ||
      prof.max_bar4_bytes != KMTL_DEF_MAX_SHM_BYTES ||
      prof.prefer_staging_tier ||
      prof.air2_quirk_flags != KMTL_AIR2_QUIRK_NONE) {
    return false;
  }

  /* 5. Qualcomm Adreno (ARM64 UMA, 8 GiB RAM, Mesa Turnip). */
  memset(&p, 0, sizeof(p));
  memset(&mp, 0, sizeof(mp));
  memset(&in, 0, sizeof(in));
  snprintf(p.deviceName, sizeof(p.deviceName), "Turnip Adreno (TM) 750");
  p.vendorID = PCI_VID_QUALCOMM;
  p.deviceType = VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU;
  p.limits.maxComputeWorkGroupInvocations = 1024u;
  mp.memoryHeapCount = 1u;
  mp.memoryHeaps[0].size = 8ULL << 30;
  mp.memoryHeaps[0].flags = VK_MEMORY_HEAP_DEVICE_LOCAL_BIT;
  mp.memoryTypeCount = 1u;
  mp.memoryTypes[0].heapIndex = 0u;
  mp.memoryTypes[0].propertyFlags =
      VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
      VK_MEMORY_PROPERTY_HOST_COHERENT_BIT | VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
  in.props = &p;
  in.mem_props = &mp;
  in.driver_id = VK_DRIVER_ID_MESA_TURNIP;
  in.host_page_size = 4096u;
  in.shm_size = 1ULL << 30;
  in.has_dmabuf_ext = true;
  in.has_host_ptr_ext = false;
  in.is_arm64 = true;
  in.fw_dma_coh = FW_DMA_COH_NO;
  if (!vk_build_gpu_profile(&in, &prof)) return false;
  if (prof.vendor_kind != KMTL_GPU_VENDOR_ADRENO ||
      !prof.is_uma || prof.is_software || prof.is_small_gpu ||
      prof.dma_coherent ||
      prof.dmabuf_tail_guard_bytes != 0u ||
      !prof.needs_dmabuf_init_sync ||
      prof.rebar_host_visible_vram ||
      prof.vram_budget_bytes != KMTL_DEF_MAX_VRAM_BYTES ||
      prof.max_bar4_bytes != (4ULL << 30) ||
      prof.prefer_staging_tier ||
      prof.air2_quirk_flags != KMTL_AIR2_QUIRK_NONE) {
    return false;
  }

  /* 6. Intel Arc discrete GPU (16 GiB ReBAR VRAM, Mesa ANV). */
  memset(&p, 0, sizeof(p));
  memset(&mp, 0, sizeof(mp));
  memset(&in, 0, sizeof(in));
  snprintf(p.deviceName, sizeof(p.deviceName), "Intel(R) Arc(tm) A770 Graphics (DG2)");
  p.vendorID = PCI_VID_INTEL;
  p.deviceType = VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU;
  p.limits.maxComputeWorkGroupInvocations = 1024u;
  mp.memoryHeapCount = 1u;
  mp.memoryHeaps[0].size = 16ULL << 30;
  mp.memoryHeaps[0].flags = VK_MEMORY_HEAP_DEVICE_LOCAL_BIT;
  mp.memoryTypeCount = 1u;
  mp.memoryTypes[0].heapIndex = 0u;
  mp.memoryTypes[0].propertyFlags =
      VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
      VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
  in.props = &p;
  in.mem_props = &mp;
  in.driver_id = VK_DRIVER_ID_INTEL_OPEN_SOURCE_MESA;
  in.host_page_size = 4096u;
  in.shm_size = 1ULL << 30;
  in.has_dmabuf_ext = true;
  in.has_host_ptr_ext = true;
  in.is_arm64 = false;
  if (!vk_build_gpu_profile(&in, &prof)) return false;
  if (prof.vendor_kind != KMTL_GPU_VENDOR_INTEL ||
      prof.is_uma || prof.is_software || prof.is_small_gpu ||
      !prof.dma_coherent ||
      prof.dmabuf_tail_guard_bytes != 0u ||
      prof.needs_dmabuf_init_sync ||
      !prof.rebar_host_visible_vram ||
      prof.vram_budget_bytes != (14ULL << 30) ||
      prof.max_bar4_bytes != (16ULL << 30) ||
      prof.prefer_staging_tier ||
      prof.air2_quirk_flags != KMTL_AIR2_QUIRK_NONE) {
    return false;
  }

  /* 7. Lavapipe software rasterizer (CPU device type). */
  memset(&p, 0, sizeof(p));
  memset(&mp, 0, sizeof(mp));
  memset(&in, 0, sizeof(in));
  snprintf(p.deviceName, sizeof(p.deviceName), "llvmpipe (LLVM 19.1.0, 256 bits)");
  p.vendorID = 0x10005u;
  p.deviceType = VK_PHYSICAL_DEVICE_TYPE_CPU;
  p.limits.maxComputeWorkGroupInvocations = 1024u;
  mp.memoryHeapCount = 1u;
  mp.memoryHeaps[0].size = 32ULL << 30;
  mp.memoryHeaps[0].flags = VK_MEMORY_HEAP_DEVICE_LOCAL_BIT;
  mp.memoryTypeCount = 1u;
  mp.memoryTypes[0].heapIndex = 0u;
  mp.memoryTypes[0].propertyFlags =
      VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
      VK_MEMORY_PROPERTY_HOST_COHERENT_BIT | VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
  in.props = &p;
  in.mem_props = &mp;
  in.driver_id = VK_DRIVER_ID_MESA_LLVMPIPE;
  in.host_page_size = 4096u;
  in.shm_size = 256ULL << 20;
  in.has_dmabuf_ext = false;
  in.has_host_ptr_ext = true;
  in.is_arm64 = false;
  if (!vk_build_gpu_profile(&in, &prof)) return false;
  if (prof.vendor_kind != KMTL_GPU_VENDOR_SOFTWARE ||
      prof.is_uma || !prof.is_software || prof.is_small_gpu ||
      !prof.dma_coherent || !prof.vmm_dma_coherent ||
      prof.dmabuf_tail_guard_bytes != 0u ||
      prof.needs_dmabuf_init_sync ||
      prof.rebar_host_visible_vram ||
      prof.vram_budget_bytes != KMTL_DEF_MAX_VRAM_BYTES ||
      prof.max_bar4_bytes != KMTL_DEF_MAX_SHM_BYTES ||
      !prof.prefer_staging_tier ||
      prof.air2_quirk_flags != KMTL_AIR2_QUIRK_NONE) {
    return false;
  }
  if (kmtl_profile_should_use_sync_fd_fence(prof.is_software, true, NULL) ||
      !kmtl_profile_should_use_sync_fd_fence(false, true, NULL) ||
      kmtl_profile_should_use_sync_fd_fence(false, true, "1") ||
      kmtl_profile_should_use_sync_fd_fence(false, false, NULL)) {
    return false;
  }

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

static bool selftest_deferred_drain_invariants(void) {
  worker_t tw;
  memset(&tw, 0, sizeof(tw));

  /* 1. Re-entry guard, stuck drain return value, and deferred_write_refs separation. */
  vk_render_pipeline_t rpsos[2];
  memset(rpsos, 0, sizeof(rpsos));
  rpsos[0].active = true;
  rpsos[0].pending_destroy = true;
  rpsos[0].internal_id = 101ULL;
  rpsos[0].inflight_refs = 1u;
  rpsos[0].async_compile_refs = 1u;
  rpsos[0].init_state = VK_PIPE_STATE_PENDING;
  rpsos[0].variants = calloc(1, sizeof(*rpsos[0].variants));
  if (!rpsos[0].variants) return false;
  rpsos[0].num_variants = 1u;
  rpsos[0].variants_cap = 1u;
  rpsos[0].variants[0].state = VK_PIPE_STATE_PENDING;

  rpsos[1].active = true;
  rpsos[1].pending_destroy = true;
  rpsos[1].internal_id = 102ULL;
  rpsos[1].inflight_refs = 0u;
  rpsos[1].async_compile_refs = 1u;
  rpsos[1].init_state = VK_PIPE_STATE_PENDING;
  rpsos[1].variants = calloc(1, sizeof(*rpsos[1].variants));
  if (!rpsos[1].variants) {
    free(rpsos[0].variants);
    return false;
  }
  rpsos[1].num_variants = 1u;
  rpsos[1].variants_cap = 1u;
  rpsos[1].variants[0].state = VK_PIPE_STATE_PENDING;

  uint32_t hdr_words[4] = {0x12345678u, 0u, 0u, 0u};
  vk_buffer_t bufs[1];
  memset(bufs, 0, sizeof(bufs));
  bufs[0].active = true;
  bufs[0].inflight_refs = 1u;
  bufs[0].inflight_write_refs = 2u;
  bufs[0].deferred_refs = 1u;
  bufs[0].deferred_write_refs = 1u;
  bufs[0].aligned_len = sizeof(hdr_words);
  bufs[0].mapped = hdr_words;

  tw.render_pipelines = rpsos;
  tw.render_pipelines_cap = 2u;
  tw.buffers = bufs;
  tw.buffers_cap = 1u;

  vk_deferred_cb_t *cb = calloc(1, sizeof(*cb));
  if (!cb) {
    free(rpsos[0].variants);
    free(rpsos[1].variants);
    return false;
  }
  cb->used_rpso_idx = calloc(1, sizeof(*cb->used_rpso_idx));
  cb->touched_idx = calloc(1, sizeof(*cb->touched_idx));
  cb->touched_written = calloc(1, sizeof(*cb->touched_written));
  if (!cb->used_rpso_idx || !cb->touched_idx || !cb->touched_written) {
    free(cb->used_rpso_idx);
    free(cb->touched_idx);
    free(cb->touched_written);
    free(cb);
    free(rpsos[0].variants);
    free(rpsos[1].variants);
    return false;
  }
  cb->used_rpso_idx[0] = 0u;
  cb->n_used_rpsos = 1u;
  cb->touched_idx[0] = 0u;
  cb->touched_written[0] = true;
  cb->n_touched = 1u;
  tw.deferred_cb_head = cb;
  tw.deferred_cb_tail = cb;
  tw.deferred_cb_len = 1u;

  bool ok = true;
  bool timed_out = false;

  /* Re-entry guard must return true without touching the deferred queue. */
  tw.executing_deferred_cb = true;
  if (!deferred_cb_drain_ready(&tw) || tw.deferred_cb_len != 1u) ok = false;
  if (!deferred_cb_drain_all(&tw, false, 0ULL, &timed_out) || timed_out || tw.deferred_cb_len != 1u) {
    ok = false;
  }
  tw.executing_deferred_cb = false;

  /* Unready deferred CB with no compile jobs must return false (never silent drop). */
  if (deferred_cb_drain_all(&tw, false, 0ULL, &timed_out) || timed_out || tw.deferred_cb_len != 1u) {
    ok = false;
  }

  /* Header specialization must treat deferred_write_refs > 0 as non-CPU-authoritative. */
  vk_render_pipeline_t spec_rp;
  memset(&spec_rp, 0, sizeof(spec_rp));
  spec_rp.has_header_spec = true;
  spec_rp.header_spec.num_entries = 1u;
  spec_rp.header_spec.binding_mask = 1u;
  spec_rp.header_spec.min_bytes_by_binding[0] = 4u;
  spec_rp.header_spec.entries[0].binding = 0u;
  spec_rp.header_spec.entries[0].word_idx = 0u;
  spec_rp.header_spec.entries[0].spec_id = 0u;
  ptrdiff_t bidx[KMTL_MAX_BUFFER_SLOTS];
  uint64_t boff[KMTL_MAX_BUFFER_SLOTS];
  bool is_b[KMTL_MAX_BUFFER_SLOTS];
  const uint8_t *bsrc[KMTL_MAX_BUFFER_SLOTS];
  uint32_t blen[KMTL_MAX_BUFFER_SLOTS];
  for (uint32_t i = 0; i < KMTL_MAX_BUFFER_SLOTS; i++) {
    bidx[i] = -1;
    boff[i] = 0ULL;
    is_b[i] = false;
    bsrc[i] = NULL;
    blen[i] = 0u;
  }
  bidx[0] = 0;
  uint32_t spec_vals[KIDO_VK_SPEC_MAX_WORDS] = {0};
  bufs[0].inflight_write_refs = 0u;
  if (extract_draw_header_spec_vals(&tw, &spec_rp, NULL, bidx, boff, is_b, bsrc, blen, spec_vals)) {
    ok = false;
  }
  bufs[0].inflight_write_refs = 2u;

  /* Reaping compiling RPSOs and compute PSOs marked pending_destroy:
     - pinned (inflight_refs > 0): updates state and stays alive until unpin
     - unpinned (inflight_refs == 0): destroys slot immediately */
  vk_pipeline_t psos[2];
  memset(psos, 0, sizeof(psos));
  psos[0].active = true;
  psos[0].pending_destroy = true;
  psos[0].internal_id = 201ULL;
  psos[0].inflight_refs = 1u;
  psos[0].async_compile_refs = 1u;
  psos[0].specs = calloc(1, sizeof(*psos[0].specs));
  psos[0].num_specs = 1u;
  psos[0].specs_cap = 1u;
  psos[1].active = true;
  psos[1].pending_destroy = true;
  psos[1].internal_id = 202ULL;
  psos[1].inflight_refs = 0u;
  psos[1].async_compile_refs = 1u;
  psos[1].specs = calloc(1, sizeof(*psos[1].specs));
  psos[1].num_specs = 1u;
  psos[1].specs_cap = 1u;
  if (!psos[0].specs || !psos[1].specs) {
    free(psos[0].specs);
    free(psos[1].specs);
    deferred_cb_drop_all(&tw);
    free(rpsos[0].variants);
    free(rpsos[1].variants);
    return false;
  }
  psos[0].specs[0].tx = 64u;
  psos[0].specs[0].ty = 1u;
  psos[0].specs[0].tz = 1u;
  psos[0].specs[0].state = VK_PIPE_STATE_PENDING;
  psos[1].specs[0].tx = 32u;
  psos[1].specs[0].ty = 1u;
  psos[1].specs[0].tz = 1u;
  psos[1].specs[0].state = VK_PIPE_STATE_PENDING;
  tw.pipelines = psos;
  tw.pipelines_cap = 2u;

  if (pthread_mutex_init(&tw.async_compiler.mu, NULL) != 0) {
    free(psos[0].specs);
    free(psos[1].specs);
    deferred_cb_drop_all(&tw);
    free(rpsos[0].variants);
    free(rpsos[1].variants);
    return false;
  }
  tw.async_compiler.initialized = true;
  tw.async_compiler.notify_fd = -1;
  vk_async_compile_job_t *j0 = calloc(1, sizeof(*j0));
  vk_async_compile_job_t *j1 = calloc(1, sizeof(*j1));
  vk_async_compile_job_t *j2 = calloc(1, sizeof(*j2));
  vk_async_compile_job_t *j3 = calloc(1, sizeof(*j3));
  if (!j0 || !j1 || !j2 || !j3) {
    free(j0);
    free(j1);
    free(j2);
    free(j3);
    pthread_mutex_destroy(&tw.async_compiler.mu);
    free(psos[0].specs);
    free(psos[1].specs);
    deferred_cb_drop_all(&tw);
    free(rpsos[0].variants);
    free(rpsos[1].variants);
    return false;
  }
  j0->kind = VK_ASYNC_JOB_RENDER;
  j0->rpso_internal_id = 101ULL;
  j0->is_init_variant = true;
  j0->result_ok = false;
  j0->result_pipe = VK_NULL_HANDLE;
  j1->kind = VK_ASYNC_JOB_RENDER;
  j1->rpso_internal_id = 102ULL;
  j1->is_init_variant = true;
  j1->result_ok = false;
  j1->result_pipe = VK_NULL_HANDLE;
  j2->kind = VK_ASYNC_JOB_COMPUTE;
  j2->pso_internal_id = 201ULL;
  j2->comp_desc.tx = 64u;
  j2->comp_desc.ty = 1u;
  j2->comp_desc.tz = 1u;
  j2->result_ok = false;
  j2->result_pipe = VK_NULL_HANDLE;
  j3->kind = VK_ASYNC_JOB_COMPUTE;
  j3->pso_internal_id = 202ULL;
  j3->comp_desc.tx = 32u;
  j3->comp_desc.ty = 1u;
  j3->comp_desc.tz = 1u;
  j3->result_ok = false;
  j3->result_pipe = VK_NULL_HANDLE;
  j0->next = j1;
  j1->next = j2;
  j2->next = j3;
  tw.async_compiler.done_head = j0;
  tw.async_compiler.done_tail = j3;
  tw.async_compiler.in_flight_count = 4u;

  if (!async_compiler_reap(&tw)) ok = false;
  if (!rpsos[0].active || rpsos[0].async_compile_refs != 0u ||
      rpsos[0].init_state != VK_PIPE_STATE_FAILED ||
      rpsos[0].variants[0].state != VK_PIPE_STATE_FAILED) {
    ok = false;
  }
  if (rpsos[1].active) ok = false;
  if (!psos[0].active || psos[0].async_compile_refs != 0u ||
      psos[0].specs[0].state != VK_PIPE_STATE_FAILED) {
    ok = false;
  }
  if (psos[1].active) ok = false;
  free(psos[0].specs);
  psos[0].specs = NULL;
  pthread_mutex_destroy(&tw.async_compiler.mu);
  tw.async_compiler.initialized = false;

  /* Unpinning deferred CB decrements deferred_write_refs (not inflight_write_refs)
     and destroys the pending_destroy RPSO on final unpin. */
  deferred_cb_drop_all(&tw);
  if (tw.deferred_cb_len != 0u || tw.deferred_cb_head != NULL) ok = false;
  if (bufs[0].deferred_refs != 0u || bufs[0].deferred_write_refs != 0u ||
      bufs[0].inflight_write_refs != 2u) {
    ok = false;
  }
  if (rpsos[0].active) ok = false;

  bufs[0].inflight_write_refs = 0u;
  if (!extract_draw_header_spec_vals(&tw, &spec_rp, NULL, bidx, boff, is_b, bsrc, blen, spec_vals) ||
      spec_vals[0] != 0x12345678u) {
    ok = false;
  }

  /* 2. In-flight ring growth when full with wrapped slot_head != 0 preserves FIFO order. */
  worker_t rw;
  memset(&rw, 0, sizeof(rw));
  vk_cmd_slot_t slots[16];
  memset(slots, 0, sizeof(slots));
  if (!inflight_reserve(&rw, 8u)) return false;
  for (size_t i = 0; i < 8u; i++) inflight_push(&rw, &slots[i]);
  if (inflight_pop(&rw) != &slots[0] || inflight_pop(&rw) != &slots[1]) ok = false;
  inflight_push(&rw, &slots[8]);
  inflight_push(&rw, &slots[9]);
  /* Ring is now full (8/8) with slot_head == 2; reserving 9 must grow and preserve order. */
  if (!inflight_reserve(&rw, rw.slots_in_flight + 1u)) ok = false;
  inflight_push(&rw, &slots[10]);
  if (rw.slots_in_flight != 9u) ok = false;
  for (size_t i = 2u; i <= 10u && ok; i++) {
    if (inflight_pop(&rw) != &slots[i]) ok = false;
  }
  free(rw.inflight);
  return ok && rw.slots_in_flight == 0u;
}


static bool selftest_staging_shm_coherency(void) {
  int sv[2] = {-1, -1};
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return false;

  const size_t kBufBytes = KMTL_BUF_HASH_CHUNK_BYTES;
  uint8_t *shm_mem = (uint8_t *)calloc(1u, kBufBytes);
  uint8_t *mapped_mem = (uint8_t *)calloc(1u, kBufBytes);
  if (!shm_mem || !mapped_mem) {
    free(shm_mem);
    free(mapped_mem);
    close(sv[0]);
    close(sv[1]);
    return false;
  }

  /* Simulate guest CPU updating BAR4 SHM after the last GPU commit, leaving staging b->mapped stale. */
  memset(mapped_mem, 0x11, kBufBytes);
  memset(shm_mem, 0x11, kBufBytes);
  shm_mem[0] = 0xAAu;
  shm_mem[1] = 0xBBu;
  shm_mem[2] = 0xCCu;
  shm_mem[3] = 0xDDu;

  worker_t w;
  memset(&w, 0, sizeof(w));
  w.sock_fd = sv[0];
  w.udmabuf_fd = -1;
  vk_readback_buf_init(&w.web_rb[0].rb);
  vk_readback_buf_init(&w.web_rb[1].rb);
  w.shm_base = shm_mem;
  w.shm_size = kBufBytes;

  bool ok = true;
  vk_buffer_t buf;
  memset(&buf, 0, sizeof(buf));
  buf.active = true;
  buf.handle = 101u;
  buf.client_id = 7u;
  buf.is_private = false;
  buf.shm_offset = 0ULL;
  buf.shm_len = kBufBytes;
  buf.aligned_len = kBufBytes;
  buf.requested_len = kBufBytes;
  buf.mapped = mapped_mem;
  buf.gpu_write_gen = 2ULL;
  w.buffers = &buf;
  w.buffers_cap = 1u;

  if (!alloc_client_slot(&w, 7u, NULL)) ok = false;

  /* 1. handle_read_buffer must prefer BAR4 SHM over stale staging b->mapped. */
  if (ok) {
    struct kmtl_req_hdr rreq = {0};
    rreq.opcode = KMTL_OP_READ_BUFFER;
    rreq.client_id = 7u;
    rreq.handle = 101u;
    rreq.arg0 = 0ULL;
    rreq.arg1 = 4ULL;
    struct kmtl_resp_hdr resp = {0};
    uint8_t out4[4] = {0};
    if (!handle_read_buffer(&w, &rreq, 64u) ||
        !read_full(sv[1], &resp, sizeof(resp)) ||
        resp.status != KMTL_OK || resp.extra_len != 4u ||
        !read_full(sv[1], out4, 4u) ||
        out4[0] != 0xAAu || out4[1] != 0xBBu || out4[2] != 0xCCu || out4[3] != 0xDDu) {
      ok = false;
    }
  }

  /* 2. handle_diff_buffer must hash BAR4 SHM (detecting diff against stale mapped_mem, matching shm_mem). */
  if (ok) {
    struct {
      struct kmtl_buf_diff_req hdr;
      uint64_t h0;
    } dpay;
    memset(&dpay, 0, sizeof(dpay));
    dpay.hdr.offset = 0ULL;
    dpay.hdr.length = kBufBytes;
    dpay.hdr.chunk_bytes = KMTL_BUF_HASH_CHUNK_BYTES;
    dpay.hdr.chunk_count = 1u;
    dpay.hdr.known_write_gen = 0ULL;
    dpay.h0 = vk_chunk_hash64(mapped_mem, kBufBytes);

    struct kmtl_req_hdr dreq = {0};
    dreq.opcode = KMTL_OP_DIFF_BUFFER;
    dreq.client_id = 7u;
    dreq.handle = 101u;

    struct kmtl_resp_hdr resp = {0};
    uint8_t bm = 0u;
    if (!handle_diff_buffer(&w, &dreq, (const uint8_t *)&dpay, (uint32_t)sizeof(dpay), 16u) ||
        !read_full(sv[1], &resp, sizeof(resp)) ||
        resp.status != KMTL_OK || resp.arg0 != 1ULL || resp.extra_len != 1u ||
        !read_full(sv[1], &bm, 1u) || bm != 0x01u) {
      ok = false;
    }

    dpay.h0 = vk_chunk_hash64(shm_mem, kBufBytes);
    memset(&resp, 0, sizeof(resp));
    if (ok &&
        (!handle_diff_buffer(&w, &dreq, (const uint8_t *)&dpay, (uint32_t)sizeof(dpay), 16u) ||
         !read_full(sv[1], &resp, sizeof(resp)) ||
         resp.status != KMTL_OK || resp.arg0 != 0ULL || resp.extra_len != 0u)) {
      ok = false;
    }
  }

  free(w.clients);
  free(shm_mem);
  free(mapped_mem);
  close(sv[0]);
  close(sv[1]);
  return ok;
}

typedef struct {
  uint32_t call_count;
  uint32_t n_buf;
  VkBufferMemoryBarrier2 buf[16];
  uint32_t n_img;
  VkImageMemoryBarrier2 img[16];
} selftest_barrier_rec_t;

static selftest_barrier_rec_t g_selftest_barrier_rec;

static void VKAPI_CALL selftest_record_barrier2(VkCommandBuffer cb,
                                                const VkDependencyInfo *dep) {
  (void)cb;
  if (!dep) return;
  g_selftest_barrier_rec.call_count++;
  for (uint32_t i = 0u; i < dep->bufferMemoryBarrierCount &&
                        g_selftest_barrier_rec.n_buf < 16u; i++) {
    g_selftest_barrier_rec.buf[g_selftest_barrier_rec.n_buf++] = dep->pBufferMemoryBarriers[i];
  }
  for (uint32_t i = 0u; i < dep->imageMemoryBarrierCount &&
                        g_selftest_barrier_rec.n_img < 16u; i++) {
    g_selftest_barrier_rec.img[g_selftest_barrier_rec.n_img++] = dep->pImageMemoryBarriers[i];
  }
}

static bool selftest_barrier_chaining_and_cartesian(worker_t *w) {
  PFN_vkCmdPipelineBarrier2 saved_pfn = w->pfn_cmd_pipeline_barrier2;
  bool saved_sync2 = w->has_sync2;
  w->has_sync2 = true;
  w->pfn_cmd_pipeline_barrier2 = selftest_record_barrier2;
  bool ok = true;

  /* 1. Duplicate buffer in same batch auto-flushes to preserve execution dependency chaining,
   *    and WAR barrier stays execution-only after a synchronized read. */
  memset(&g_selftest_barrier_rec, 0, sizeof(g_selftest_barrier_rec));
  vk_buffer_t dummy_b;
  memset(&dummy_b, 0, sizeof(dummy_b));
  dummy_b.active = true;
  dummy_b.buffer = w->dummy_buf;
  vk_barrier_batch_t bb;
  vk_barrier_batch_init(&bb);
  w->sync_epoch++;
  vk_barrier_buf_access(w, VK_NULL_HANDLE, &bb, &dummy_b,
                        VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT,
                        VK_ACCESS_2_SHADER_STORAGE_WRITE_BIT, true, 1u, false);
  vk_barrier_buf_access(w, VK_NULL_HANDLE, &bb, &dummy_b,
                        VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT,
                        VK_ACCESS_2_SHADER_STORAGE_READ_BIT, false, 1u, false);
  vk_barrier_buf_access(w, VK_NULL_HANDLE, &bb, &dummy_b,
                        VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT,
                        VK_ACCESS_2_SHADER_STORAGE_WRITE_BIT, true, 1u, false);
  vk_barrier_batch_flush(w, VK_NULL_HANDLE, &bb);
  if (g_selftest_barrier_rec.call_count != 2u ||
      g_selftest_barrier_rec.n_buf != 2u ||
      g_selftest_barrier_rec.buf[0].srcAccessMask != VK_ACCESS_2_SHADER_STORAGE_WRITE_BIT ||
      g_selftest_barrier_rec.buf[0].dstAccessMask != VK_ACCESS_2_SHADER_STORAGE_READ_BIT ||
      g_selftest_barrier_rec.buf[1].srcAccessMask != 0ULL ||
      g_selftest_barrier_rec.buf[1].dstAccessMask != 0ULL) {
    ok = false;
  }

  /* 2. Buffer Cartesian visibility widening:
   *    Compute Write -> Compute UBO Read -> Vertex SSBO Read -> Compute SSBO RMW. */
  if (ok) {
    memset(&g_selftest_barrier_rec, 0, sizeof(g_selftest_barrier_rec));
    memset(&dummy_b.sync, 0, sizeof(dummy_b.sync));
    vk_barrier_batch_init(&bb);
    w->sync_epoch++;
    vk_barrier_buf_access(w, VK_NULL_HANDLE, &bb, &dummy_b,
                          VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT,
                          VK_ACCESS_2_SHADER_STORAGE_WRITE_BIT, true, 1u, false);
    vk_barrier_buf_access(w, VK_NULL_HANDLE, &bb, &dummy_b,
                          VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT,
                          VK_ACCESS_2_UNIFORM_READ_BIT, false, 2u, false);
    vk_barrier_buf_access(w, VK_NULL_HANDLE, &bb, &dummy_b,
                          VK_PIPELINE_STAGE_2_VERTEX_SHADER_BIT,
                          VK_ACCESS_2_SHADER_STORAGE_READ_BIT, false, 3u, false);
    vk_barrier_buf_access(w, VK_NULL_HANDLE, &bb, &dummy_b,
                          VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT,
                          VK_ACCESS_2_SHADER_STORAGE_READ_BIT |
                              VK_ACCESS_2_SHADER_STORAGE_WRITE_BIT,
                          true, 4u, false);
    vk_barrier_batch_flush(w, VK_NULL_HANDLE, &bb);
    VkPipelineStageFlags2 exp_wide_st =
        VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT | VK_PIPELINE_STAGE_2_VERTEX_SHADER_BIT;
    VkAccessFlags2 exp_wide_acc =
        VK_ACCESS_2_UNIFORM_READ_BIT | VK_ACCESS_2_SHADER_STORAGE_READ_BIT;
    if (g_selftest_barrier_rec.call_count != 3u ||
        g_selftest_barrier_rec.n_buf != 3u ||
        g_selftest_barrier_rec.buf[0].dstStageMask != VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT ||
        g_selftest_barrier_rec.buf[0].dstAccessMask != VK_ACCESS_2_UNIFORM_READ_BIT ||
        g_selftest_barrier_rec.buf[1].srcStageMask != VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT ||
        g_selftest_barrier_rec.buf[1].srcAccessMask != 0ULL ||
        g_selftest_barrier_rec.buf[1].dstStageMask != exp_wide_st ||
        g_selftest_barrier_rec.buf[1].dstAccessMask != exp_wide_acc ||
        g_selftest_barrier_rec.buf[2].dstAccessMask != 0ULL) {
      ok = false;
    }
  }

  /* 3. Symmetric image Cartesian visibility widening in GENERAL layout:
   *    Compute Storage Write -> Compute Sampled Read -> Fragment Storage Read -> Compute Storage RMW. */
  if (ok) {
    memset(&g_selftest_barrier_rec, 0, sizeof(g_selftest_barrier_rec));
    vk_image_backing_t dummy_bk;
    memset(&dummy_bk, 0, sizeof(dummy_bk));
    dummy_bk.image = w->dummy_img_2d;
    dummy_bk.mip_levels = 1u;
    dummy_bk.array_layers = 1u;
    dummy_bk.aspect_mask = VK_IMAGE_ASPECT_COLOR_BIT;
    dummy_bk.mip_layouts[0] = VK_IMAGE_LAYOUT_GENERAL;
    vk_barrier_batch_init(&bb);
    w->sync_epoch++;
    vk_barrier_image_access(w, VK_NULL_HANDLE, &bb, &dummy_bk, 0u, 1u, VK_IMAGE_LAYOUT_GENERAL,
                            VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT,
                            VK_ACCESS_2_SHADER_STORAGE_WRITE_BIT, true, 1u, false);
    vk_barrier_image_access(w, VK_NULL_HANDLE, &bb, &dummy_bk, 0u, 1u, VK_IMAGE_LAYOUT_GENERAL,
                            VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT,
                            VK_ACCESS_2_SHADER_SAMPLED_READ_BIT, false, 2u, false);
    vk_barrier_image_access(w, VK_NULL_HANDLE, &bb, &dummy_bk, 0u, 1u, VK_IMAGE_LAYOUT_GENERAL,
                            VK_PIPELINE_STAGE_2_FRAGMENT_SHADER_BIT,
                            VK_ACCESS_2_SHADER_STORAGE_READ_BIT, false, 3u, false);
    vk_barrier_image_access(w, VK_NULL_HANDLE, &bb, &dummy_bk, 0u, 1u, VK_IMAGE_LAYOUT_GENERAL,
                            VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT,
                            VK_ACCESS_2_SHADER_STORAGE_READ_BIT |
                                VK_ACCESS_2_SHADER_STORAGE_WRITE_BIT,
                            true, 4u, false);
    vk_barrier_batch_flush(w, VK_NULL_HANDLE, &bb);
    VkPipelineStageFlags2 exp_wide_st =
        VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT | VK_PIPELINE_STAGE_2_FRAGMENT_SHADER_BIT;
    VkAccessFlags2 exp_wide_acc =
        VK_ACCESS_2_SHADER_SAMPLED_READ_BIT | VK_ACCESS_2_SHADER_STORAGE_READ_BIT;
    if (g_selftest_barrier_rec.call_count != 3u ||
        g_selftest_barrier_rec.n_img != 3u ||
        g_selftest_barrier_rec.img[0].dstStageMask != VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT ||
        g_selftest_barrier_rec.img[0].dstAccessMask != VK_ACCESS_2_SHADER_SAMPLED_READ_BIT ||
        g_selftest_barrier_rec.img[1].srcStageMask != VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT ||
        g_selftest_barrier_rec.img[1].srcAccessMask != 0ULL ||
        g_selftest_barrier_rec.img[1].dstStageMask != exp_wide_st ||
        g_selftest_barrier_rec.img[1].dstAccessMask != exp_wide_acc ||
        g_selftest_barrier_rec.img[2].dstAccessMask != 0ULL) {
      ok = false;
    }
  }

  w->has_sync2 = saved_sync2;
  w->pfn_cmd_pipeline_barrier2 = saved_pfn;
  return ok;
}

static bool selftest_overflow_host_read_barriers(worker_t *w) {
  worker_t tw;
  memset(&tw, 0, sizeof(tw));
  tw.sync_epoch = 7ULL;
  uint8_t dummy_mem[16] = {0};

  vk_buffer_t bufs[5];
  memset(bufs, 0, sizeof(bufs));
  for (size_t i = 0u; i < 5u; i++) {
    bufs[i].active = true;
    bufs[i].buffer = w->dummy_buf;
  }
  /* 0: Written directly-mapped private VRAM overflow buffer with active compute write sync. */
  bufs[0].backing = KMTL_BACKING_PRIVATE_VRAM;
  bufs[0].mapped = dummy_mem;
  bufs[0].mapped_is_cached = true;
  bufs[0].sync.epoch = tw.sync_epoch;
  bufs[0].sync.write_stage = VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT;
  bufs[0].sync.write_access = VK_ACCESS_2_SHADER_STORAGE_WRITE_BIT;
  /* 1: Read-only directly-mapped private VRAM overflow buffer (must be skipped). */
  bufs[1].backing = KMTL_BACKING_PRIVATE_VRAM;
  bufs[1].mapped = dummy_mem;
  bufs[1].mapped_is_cached = true;
  /* 2: Written unmapped device-local private VRAM buffer (must be skipped). */
  bufs[2].backing = KMTL_BACKING_PRIVATE_VRAM;
  bufs[2].mapped = NULL;
  /* 3: Written BAR4 buffer (must be skipped). */
  bufs[3].backing = KMTL_BACKING_BAR4;
  bufs[3].mapped = dummy_mem;
  /* 4: Written directly-mapped overflow buffer with stale sync epoch (fallback ALL_COMMANDS). */
  bufs[4].backing = KMTL_BACKING_PRIVATE_VRAM;
  bufs[4].mapped = dummy_mem;
  bufs[4].sync.epoch = 1ULL;

  tw.buffers = bufs;
  tw.buffers_cap = 5u;

  size_t touched_idx[5] = {0u, 1u, 2u, 3u, 4u};
  bool touched_wr[5] = {true, false, true, true, true};
  vk_cmd_slot_t slot;
  memset(&slot, 0, sizeof(slot));
  slot.touched_idx = touched_idx;
  slot.touched_written = touched_wr;
  slot.n_touched = 5u;

  vk_barrier_batch_t hb;
  vk_barrier_batch_init(&hb);
  size_t cursor = 0u;
  uint32_t added = vk_commit_collect_host_read_barriers(&tw, &slot, &cursor, &hb);
  if (added != 2u || hb.n_buf != 2u || cursor != 5u) return false;
  if (hb.buf[0].srcStageMask != VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT ||
      hb.buf[0].srcAccessMask != VK_ACCESS_2_SHADER_STORAGE_WRITE_BIT ||
      hb.buf[0].dstStageMask != VK_PIPELINE_STAGE_2_HOST_BIT ||
      hb.buf[0].dstAccessMask != VK_ACCESS_2_HOST_READ_BIT) {
    return false;
  }
  if (hb.buf[1].srcStageMask != VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT ||
      hb.buf[1].srcAccessMask != VK_ACCESS_2_MEMORY_WRITE_BIT ||
      hb.buf[1].dstStageMask != VK_PIPELINE_STAGE_2_HOST_BIT ||
      hb.buf[1].dstAccessMask != VK_ACCESS_2_HOST_READ_BIT) {
    return false;
  }

  /* Verify read-only first use of an untouched mapped overflow buffer: vk_commit_record_priv_clears
   * must mark touched_written[0] = true so submit increments inflight_write_refs and emits the
   * TRANSFER_WRITE -> HOST_READ barrier even if an intra-CB read barrier follows the clear. */
  VkBuffer fill_buf = VK_NULL_HANDLE;
  VkDeviceMemory fill_mem = VK_NULL_HANDLE;
  VkBufferCreateInfo bci = {
      .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
      .size = 4096ULL,
      .usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT | VK_BUFFER_USAGE_TRANSFER_SRC_BIT,
      .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
  };
  if (vkCreateBuffer(w->device, &bci, NULL, &fill_buf) != VK_SUCCESS) return false;
  VkMemoryRequirements mr;
  vkGetBufferMemoryRequirements(w->device, fill_buf, &mr);
  int mt = find_memory_type(&w->mem_props, mr.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT);
  if (mt < 0) mt = find_memory_type(&w->mem_props, mr.memoryTypeBits, 0u);
  if (mt < 0) {
    vkDestroyBuffer(w->device, fill_buf, NULL);
    return false;
  }
  VkMemoryAllocateInfo mai = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
      .allocationSize = mr.size,
      .memoryTypeIndex = (uint32_t)mt,
  };
  if (vkAllocateMemory(w->device, &mai, NULL, &fill_mem) != VK_SUCCESS ||
      vkBindBufferMemory(w->device, fill_buf, fill_mem, 0ULL) != VK_SUCCESS) {
    if (fill_mem != VK_NULL_HANDLE) vkFreeMemory(w->device, fill_mem, NULL);
    vkDestroyBuffer(w->device, fill_buf, NULL);
    return false;
  }
  vk_cmd_slot_t *rec_slot = cmd_slot_acquire(w);
  if (!rec_slot) {
    vkFreeMemory(w->device, fill_mem, NULL);
    vkDestroyBuffer(w->device, fill_buf, NULL);
    return false;
  }

  bool ok = false;
  VkCommandBufferBeginInfo cbbi = {
      .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
      .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
  };
  vkResetCommandBuffer(rec_slot->cmd_buf, 0u);
  if (vkBeginCommandBuffer(rec_slot->cmd_buf, &cbbi) == VK_SUCCESS) {
    worker_t cw;
    memset(&cw, 0, sizeof(cw));
    cw.sync_epoch = 11ULL;
    cw.has_sync2 = w->has_sync2;
    cw.pfn_cmd_pipeline_barrier2 = w->pfn_cmd_pipeline_barrier2;

    vk_buffer_t cbuf;
    memset(&cbuf, 0, sizeof(cbuf));
    cbuf.active = true;
    cbuf.is_private = true;
    cbuf.needs_clear = true;
    cbuf.backing = KMTL_BACKING_PRIVATE_VRAM;
    cbuf.buffer = fill_buf;
    cbuf.aligned_len = 4096ULL;
    cbuf.mapped = dummy_mem;
    cbuf.mapped_is_cached = true;
    cw.buffers = &cbuf;
    cw.buffers_cap = 1u;

    size_t cidx[1] = {0u};
    bool cwr[1] = {false};
    vk_cmd_slot_t cslot;
    memset(&cslot, 0, sizeof(cslot));
    cslot.touched_idx = cidx;
    cslot.touched_written = cwr;
    cslot.n_touched = 1u;

    bool cleared = vk_commit_record_priv_clears(&cw, rec_slot->cmd_buf, &cslot);
    ok = cleared && cwr[0];
    if (ok) {
      vk_barrier_batch_init(&hb);
      cursor = 0u;
      added = vk_commit_collect_host_read_barriers(&cw, &cslot, &cursor, &hb);
      VkPipelineStageFlags2 exp_st =
          cw.has_sync2 ? VK_PIPELINE_STAGE_2_TRANSFER_BIT : VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT;
      VkAccessFlags2 exp_acc =
          cw.has_sync2 ? VK_ACCESS_2_TRANSFER_WRITE_BIT : VK_ACCESS_2_MEMORY_WRITE_BIT;
      if (added != 1u || hb.n_buf != 1u || hb.buf[0].buffer != fill_buf ||
          hb.buf[0].srcStageMask != exp_st || hb.buf[0].srcAccessMask != exp_acc ||
          hb.buf[0].dstStageMask != VK_PIPELINE_STAGE_2_HOST_BIT ||
          hb.buf[0].dstAccessMask != VK_ACCESS_2_HOST_READ_BIT) {
        ok = false;
      }
    }
    if (ok && cw.has_sync2 && cw.pfn_cmd_pipeline_barrier2) {
      /* Simulate an intra-CB read barrier consuming the clear before end-of-CB host sync. */
      vk_barrier_batch_t rb;
      vk_barrier_batch_init(&rb);
      vk_barrier_buf_access(&cw, rec_slot->cmd_buf, &rb, &cbuf,
                            VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                            VK_ACCESS_2_TRANSFER_READ_BIT, false, 1u, false);
      vk_barrier_batch_flush(&cw, rec_slot->cmd_buf, &rb);
      vk_barrier_batch_init(&hb);
      cursor = 0u;
      added = vk_commit_collect_host_read_barriers(&cw, &cslot, &cursor, &hb);
      if (added != 1u || hb.n_buf != 1u ||
          hb.buf[0].srcStageMask != VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT ||
          hb.buf[0].srcAccessMask != VK_ACCESS_2_MEMORY_WRITE_BIT ||
          hb.buf[0].dstStageMask != VK_PIPELINE_STAGE_2_HOST_BIT ||
          hb.buf[0].dstAccessMask != VK_ACCESS_2_HOST_READ_BIT) {
        ok = false;
      }
    }
    (void)vkEndCommandBuffer(rec_slot->cmd_buf);
    vkResetCommandBuffer(rec_slot->cmd_buf, 0u);
  }

  cmd_slot_release_idle(w, rec_slot);
  vkFreeMemory(w->device, fill_mem, NULL);
  vkDestroyBuffer(w->device, fill_buf, NULL);
  return ok;
}

static bool selftest_ro_const_quota_and_double_buffer(worker_t *w) {
  const uint32_t cid = 909u;
  if (!alloc_client_slot(w, cid, NULL)) return false;
  vk_client_t *cl = find_client(w, cid);
  if (!cl) return false;

  vk_cmd_slot_t *s0 = cmd_slot_acquire(w);
  vk_cmd_slot_t *s1 = cmd_slot_acquire(w);
  if (!s0 || !s1) {
    if (s0) cmd_slot_release_idle(w, s0);
    if (s1) cmd_slot_release_idle(w, s1);
    return false;
  }
  s0->ro_const_half_mask = 0u;
  s1->ro_const_half_mask = 0u;

  bool ok = true;
  uint64_t saved_max_vram = w->max_vram_bytes;
  uint64_t orig_stg_vram = w->staging_vram_bytes;
  uint8_t item[KMTL_RO_CONST_MAX_ITEM];
  memset(item, 0x3Cu, sizeof(item));
  VkBuffer rbuf = VK_NULL_HANDLE;
  uint64_t roff = 0ULL;

  /* 1. Tight VRAM budget refuses allocation transiently without latching init_failed. */
  uint64_t cur_vram = w->used_bytes + w->private_buf_vram_bytes +
                      w->tex_vram_bytes + w->staging_vram_bytes;
  w->max_vram_bytes = cur_vram + 64u * 1024u;
  if (client_ro_const_stage(w, s0, cid, item, 64u, 64u, &rbuf, &roff) ||
      cl->ro_const.init_failed ||
      cl->ro_const.buf != VK_NULL_HANDLE ||
      w->staging_vram_bytes != orig_stg_vram) {
    ok = false;
  }

  /* 2. Restoring budget allows allocation and charges staging_vram_bytes accurately. */
  w->max_vram_bytes = saved_max_vram;
  if (ok) {
    if (!client_ro_const_stage(w, s0, cid, item, 64u, 64u, &rbuf, &roff) ||
        rbuf == VK_NULL_HANDLE || roff != 0ULL ||
        cl->ro_const.alloc_bytes < KMTL_RO_CONST_BYTES ||
        w->staging_vram_bytes != orig_stg_vram + cl->ro_const.alloc_bytes ||
        s0->ro_const_half_mask != 1u) {
      ok = false;
    }
  }

  /* 3. Double-buffered half-slab ping-pong while half 0 is pinned in flight,
   *    plus clean refusal when both halves are pinned and full. */
  if (ok) {
    cl->ro_const.half_inflight[0] = 1u;
    uint32_t max_items_half = KMTL_RO_CONST_HALF_BYTES / KMTL_RO_CONST_MAX_ITEM;
    for (uint32_t i = 0u; i < max_items_half && ok; i++) {
      memcpy(item, &i, sizeof(i));
      if (!client_ro_const_stage(w, s1, cid, item, KMTL_RO_CONST_MAX_ITEM, 64u, &rbuf, &roff)) {
        ok = false;
      }
    }
    if (ok) {
      uint32_t flip_id = 0x77777777u;
      memcpy(item, &flip_id, sizeof(flip_id));
      if (!client_ro_const_stage(w, s1, cid, item, KMTL_RO_CONST_MAX_ITEM, 64u, &rbuf, &roff) ||
          cl->ro_const.active_half != 1u ||
          roff < KMTL_RO_CONST_HALF_BYTES ||
          (s1->ro_const_half_mask & 2u) == 0u) {
        ok = false;
      }
    }
    if (ok) {
      cl->ro_const.half_inflight[1] = 1u;
      bool refused_when_both_busy = false;
      for (uint32_t i = 0u; i < max_items_half + 2u; i++) {
        uint32_t tag = 0x80000000u + i;
        memcpy(item, &tag, sizeof(tag));
        if (!client_ro_const_stage(w, s1, cid, item, KMTL_RO_CONST_MAX_ITEM, 64u, &rbuf, &roff)) {
          refused_when_both_busy = true;
          break;
        }
      }
      if (!refused_when_both_busy) ok = false;
    }
    cl->ro_const.half_inflight[0] = 0u;
    cl->ro_const.half_inflight[1] = 0u;
  }

  /* 4. Destroying ro_const returns staging_vram_bytes cleanly to baseline. */
  client_destroy_ro_const(w, cl);
  if (w->staging_vram_bytes != orig_stg_vram) ok = false;
  cl->active = false;
  cmd_slot_release_idle(w, s0);
  cmd_slot_release_idle(w, s1);
  return ok;
}

int run_selftest(void) {
  if (!selftest_gpu_heuristics()) {
    fprintf(stderr, "selftest: UMA coherency / small_gpu heuristics failed\n");
    return 1;
  }
  printf("selftest: UMA coherency + small_gpu heuristics PASS\n");
  if (!selftest_gpu_profiles()) {
    fprintf(stderr, "selftest: kmtl_gpu_profile vendor table tests failed\n");
    return 1;
  }
  printf("selftest: kmtl_gpu_profile vendor profiles PASS (Mali/V3D/AMD/NVIDIA/Adreno/Intel/Lavapipe)\n");
  if (!selftest_staging_shm_coherency()) {
    fprintf(stderr, "selftest: staging tier SHM read/diff coherency failed\n");
    return 1;
  }
  printf("selftest: staging tier SHM read/diff coherency PASS\n");
  if (!selftest_uncapped_structures()) {
    fprintf(stderr, "selftest: uncapped dynamic data structures failed\n");
    return 1;
  }
  printf("selftest: uncapped dynamic vectors/clients/specs/ring PASS\n");
  if (!selftest_deferred_drain_invariants()) {
    fprintf(stderr, "selftest: deferred command buffer drain invariants failed\n");
    return 1;
  }
  printf("selftest: deferred command buffer drain invariants PASS\n");
  worker_t w;
  memset(&w, 0, sizeof(w));
  w.sock_fd = -1;
  w.udmabuf_fd = -1;
  vk_readback_buf_init(&w.web_rb[0].rb);
  vk_readback_buf_init(&w.web_rb[1].rb);
  {
    /* Verify cached readback descriptor initialization and sync guards. */
    vk_readback_buf_t rb;
    vk_readback_buf_init(&rb);
    if (rb.memfd != -1 || rb.dmabuf_fd != -1 || rb.is_dmabuf || rb.ptr != NULL) {
      fprintf(stderr, "selftest: vk_readback_buf_init invariants failed\n");
      return 1;
    }
    if (!sync_cached_readback_for_cpu(&w, &rb, 64u) || !finish_cached_readback_cpu(&w, &rb)) {
      fprintf(stderr, "selftest: non-dmabuf readback sync must succeed\n");
      return 1;
    }
#if !defined(__aarch64__)
    uint8_t dummy[64] = {0};
    rb.is_dmabuf = true;
    rb.ptr = dummy;
    rb.dmabuf_fd = -1;
    w.profile.dma_coherent = false;
    if (sync_cached_readback_for_cpu(&w, &rb, sizeof(dummy)) ||
        finish_cached_readback_cpu(&w, &rb)) {
      fprintf(stderr, "selftest: invalid dmabuf_fd readback sync must fail closed\n");
      return 1;
    }
#endif
  }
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
  printf("selftest: GPU=%s vendor=%s zero_copy=%s dma_coherent=%s timestamps=%s init_slots=%zu small_gpu=%d chunk_disp=%u pad=%llu guard=%u\n",
         w.props.deviceName, kmtl_gpu_vendor_name(w.profile.vendor_kind), zc_str,
         w.profile.dma_coherent ? "YES" : "NO",
         w.has_timestamps ? "YES" : "NO",
         w.all_slots_len,
         w.profile.is_small_gpu ? 1 : 0,
         w.max_chunk_dispatches,
         (unsigned long long)w.buf_extra_pad,
         w.profile.dmabuf_tail_guard_bytes);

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

  /* Verify canonical compute layout sharing, A8 B2T pipeline, UBO mask, and staging caches. */
  {
    VkDescriptorSetLayout dsl1 = VK_NULL_HANDLE, dsl2 = VK_NULL_HANDLE, dsl3 = VK_NULL_HANDLE;
    VkPipelineLayout pl1 = VK_NULL_HANDLE, pl2 = VK_NULL_HANDLE, pl3 = VK_NULL_HANDLE;
    bool push1 = false, push2 = false, push3 = false;
    if (!worker_acquire_comp_layout(&w, 0x3u, NULL, 128u, &dsl1, &pl1, &push1) ||
        !worker_acquire_comp_layout(&w, 0x3u, NULL, 128u, &dsl2, &pl2, &push2) ||
        !worker_acquire_comp_layout(&w, 0x3u, NULL, 0u, &dsl3, &pl3, &push3) ||
        dsl1 != dsl2 || pl1 != pl2 || push1 != push2 || pl3 == pl1 ||
        w.comp_layouts_len != 2u || w.comp_layouts[0].ref_count != 2u) {
      fprintf(stderr, "selftest: canonical compute layout sharing failed\n");
      return 1;
    }
    worker_release_comp_layout(&w, dsl1, pl1);
    if (w.comp_layouts_len != 2u || w.comp_layouts[0].ref_count != 1u) {
      fprintf(stderr, "selftest: canonical compute layout refcount decrement failed\n");
      return 1;
    }
    worker_release_comp_layout(&w, dsl2, pl2);
    worker_release_comp_layout(&w, dsl3, pl3);
    if (w.comp_layouts_len != 0u) {
      fprintf(stderr, "selftest: canonical compute layout release failed\n");
      return 1;
    }

    if (w.has_sync2 && w.props.apiVersion >= VK_API_VERSION_1_1) {
      if (!worker_ensure_a8_b2t_pipeline(&w) || w.a8_b2t_pipe == VK_NULL_HANDLE ||
          w.a8_b2t_pl == VK_NULL_HANDLE || w.a8_b2t_dsl == VK_NULL_HANDLE ||
          !worker_ensure_a8_b2t_pipeline(&w)) {
        fprintf(stderr, "selftest: worker_ensure_a8_b2t_pipeline failed\n");
        return 1;
      }
    }
    {
      worker_t v10 = w;
      v10.props.apiVersion = VK_API_VERSION_1_0;
      v10.a8_b2t_pipe = VK_NULL_HANDLE;
      v10.a8_b2t_init_tried = false;
      if (worker_ensure_a8_b2t_pipeline(&v10)) {
        fprintf(stderr, "selftest: worker_ensure_a8_b2t_pipeline allowed Vulkan 1.0 device\n");
        return 1;
      }
    }

    kido_spv_info_t ubo_spv;
    memset(&ubo_spv, 0, sizeof(ubo_spv));
    ubo_spv.num_bindings = 3u;
    ubo_spv.bindings[0] = (kido_spv_binding_t){
        .set = 0u, .binding = 0u, .desc_type = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, .readonly = true};
    ubo_spv.bindings[1] = (kido_spv_binding_t){
        .set = 0u, .binding = 2u, .desc_type = VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, .readonly = true};
    ubo_spv.bindings[2] = (kido_spv_binding_t){
        .set = 1u, .binding = 4u, .desc_type = VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, .readonly = true};
    if (kido_spv_compute_ubo_buf_mask(&ubo_spv) != (1u << 2)) {
      fprintf(stderr, "selftest: kido_spv_compute_ubo_buf_mask mismatch\n");
      return 1;
    }
    /* Verify per-CB read-only setBytes staging cache hit, alignment filter, and reset. */
    {
      vk_sb_cache_t sbc;
      memset(&sbc, 0, sizeof(sbc));
      sb_cache_reset(&sbc);
      uint8_t stg[256];
      memset(stg, 0, sizeof(stg));
      const uint32_t k1[4] = {0x11223344u, 0x55667788u, 0x99aabbccu, 0xddeeff00u};
      const uint32_t k2[4] = {0xdeadbeefu, 0x55667788u, 0x99aabbccu, 0xddeeff00u};
      memcpy(stg + 16u, k1, sizeof(k1));
      uint64_t h1 = 0ULL, off = 999ULL;
      if (sb_cache_lookup(&sbc, stg, 64ULL, (const uint8_t *)k1, sizeof(k1), 16ULL, &h1, &off)) {
        fprintf(stderr, "selftest: sb_cache unexpected hit on empty cache\n");
        return 1;
      }
      sb_cache_insert(&sbc, h1, sizeof(k1), 16ULL);
      if (!sb_cache_lookup(&sbc, stg, 64ULL, (const uint8_t *)k1, sizeof(k1), 16ULL, NULL, &off) ||
          off != 16ULL) {
        fprintf(stderr, "selftest: sb_cache expected hit at offset 16\n");
        return 1;
      }
      if (sb_cache_lookup(&sbc, stg, 64ULL, (const uint8_t *)k1, sizeof(k1), 64ULL, NULL, &off)) {
        fprintf(stderr, "selftest: sb_cache violated 64-byte alignment requirement\n");
        return 1;
      }
      if (sb_cache_lookup(&sbc, stg, 64ULL, (const uint8_t *)k2, sizeof(k2), 16ULL, NULL, &off)) {
        fprintf(stderr, "selftest: sb_cache false positive on distinct payload\n");
        return 1;
      }
      sb_cache_reset(&sbc);
      if (sb_cache_lookup(&sbc, stg, 64ULL, (const uint8_t *)k1, sizeof(k1), 16ULL, NULL, &off)) {
        fprintf(stderr, "selftest: sb_cache returned stale entry after reset\n");
        return 1;
      }
    }
    /* Verify availability-chained barrier auto-flush and Cartesian visibility widening. */
    if (!selftest_barrier_chaining_and_cartesian(&w)) {
      fprintf(stderr, "selftest: barrier chaining / Cartesian visibility widening failed\n");
      return 1;
    }
    /* Verify host-domain visibility barrier collection for directly mapped overflow buffers. */
    if (!selftest_overflow_host_read_barriers(&w)) {
      fprintf(stderr, "selftest: overflow host-read barrier collection failed\n");
      return 1;
    }
    /* Verify per-client ro_const VRAM quota accounting and double-buffered half-slab reuse. */
    if (!selftest_ro_const_quota_and_double_buffer(&w)) {
      fprintf(stderr, "selftest: ro_const quota accounting / double-buffer failed\n");
      return 1;
    }
    /* Verify compute/graphics setBytes alignment satisfies both SSBO and UBO limits. */
    {
      uint64_t g_align = gfx_bytes_align(&w);
      if (g_align < 16ULL || g_align < w.staging_align ||
          g_align < w.props.limits.minUniformBufferOffsetAlignment) {
        fprintf(stderr, "selftest: gfx_bytes_align (%llu) below UBO/SSBO alignment\n",
                (unsigned long long)g_align);
        return 1;
      }
    }
    /* Verify heterogeneous fast-CPU subset selection including uint64 overflow safety. */
    {
      const uint32_t ids_hom[4] = {0u, 1u, 2u, 3u};
      const uint64_t caps_hom[4] = {1024ULL, 1024ULL, 1024ULL, 1024ULL};
      const uint32_t ids_het[5] = {0u, 2u, 3u, 4u, 5u};
      const uint64_t caps_het[5] = {1024ULL, 279ULL, 279ULL, 279ULL, 279ULL};
      const uint32_t ids_2t[4] = {0u, 1u, 2u, 3u};
      const uint64_t caps_2t[4] = {1024ULL, 984ULL, 500ULL, 500ULL};
      const uint64_t caps_zero[2] = {1024ULL, 0ULL};
      const uint32_t ids_huge[2] = {0u, 1u};
      const uint64_t caps_huge[2] = {UINT64_MAX, UINT64_MAX / 2ULL};
      uint32_t out[8] = {0};
      if (kido_select_fast_cpus(ids_hom, caps_hom, 4u, out, 8u) != 0u ||
          kido_select_fast_cpus(ids_het, caps_het, 5u, out, 8u) != 1u || out[0] != 0u ||
          kido_select_fast_cpus(ids_2t, caps_2t, 4u, out, 8u) != 2u || out[0] != 0u || out[1] != 1u ||
          kido_select_fast_cpus(ids_hom, caps_zero, 2u, out, 8u) != 0u ||
          kido_select_fast_cpus(ids_huge, caps_huge, 2u, out, 8u) != 1u || out[0] != 0u) {
        fprintf(stderr, "selftest: kido_select_fast_cpus mismatch\n");
        return 1;
      }
    }
    printf("selftest: compute layout + a8_b2t + sb_cache + barrier Cartesian + host-read + ro_const quota + fast-CPU PASS\n");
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

int run_probe(void) {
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

