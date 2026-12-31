/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "kmtl_core_gpu_profile.h"

#include <limits.h>
#include <stddef.h>
#include <string.h>

static uint64_t profile_align_up(uint64_t v, uint64_t align) {
  if (align <= 1ULL) return v;
  uint64_t r = v % align;
  if (r == 0ULL) return v;
  if (v > UINT64_MAX - (align - r)) return 0ULL;
  return v + (align - r);
}

static bool profile_is_software_device(const kmtl_gpu_profile_core_input_t *in) {
  if (!in) return false;
  if (in->device_class == KMTL_GPU_CLASS_CPU || in->driver_is_software) return true;
  if (in->device_name &&
      (strstr(in->device_name, "llvmpipe") != NULL ||
       strstr(in->device_name, "lavapipe") != NULL ||
       strstr(in->device_name, "SwiftShader") != NULL)) {
    return true;
  }
  return false;
}

static kmtl_gpu_vendor_t profile_classify_vendor(uint32_t vendor_id,
                                                 kmtl_gpu_vendor_t driver_hint,
                                                 bool is_software) {
  if (is_software) return KMTL_GPU_VENDOR_SOFTWARE;
  switch (vendor_id) {
  case PCI_VID_ARM: return KMTL_GPU_VENDOR_MALI;
  case PCI_VID_BROADCOM: return KMTL_GPU_VENDOR_V3D;
  case PCI_VID_AMD: return KMTL_GPU_VENDOR_AMD;
  case PCI_VID_NVIDIA: return KMTL_GPU_VENDOR_NVIDIA;
  case PCI_VID_QUALCOMM:
  case PCI_VID_QUALCOMM_PCIE: return KMTL_GPU_VENDOR_ADRENO;
  case PCI_VID_INTEL: return KMTL_GPU_VENDOR_INTEL;
  case PCI_VID_APPLE: return KMTL_GPU_VENDOR_APPLE;
  default: break;
  }
  if (driver_hint != KMTL_GPU_VENDOR_GENERIC) return driver_hint;
  return KMTL_GPU_VENDOR_GENERIC;
}

const char *kmtl_gpu_vendor_name(kmtl_gpu_vendor_t kind) {
  switch (kind) {
  case KMTL_GPU_VENDOR_MALI: return "mali";
  case KMTL_GPU_VENDOR_V3D: return "v3d";
  case KMTL_GPU_VENDOR_AMD: return "amd";
  case KMTL_GPU_VENDOR_NVIDIA: return "nvidia";
  case KMTL_GPU_VENDOR_ADRENO: return "adreno";
  case KMTL_GPU_VENDOR_INTEL: return "intel";
  case KMTL_GPU_VENDOR_APPLE: return "apple";
  case KMTL_GPU_VENDOR_SOFTWARE: return "software";
  case KMTL_GPU_VENDOR_GENERIC:
  default: return "generic";
  }
}

uint64_t kmtl_profile_compute_vram_budget(kmtl_gpu_device_class_t dev_class,
                                          uint64_t device_local_bytes,
                                          uint64_t shm_size) {
  uint64_t budget = KMTL_PROFILE_DEF_MAX_VRAM_BYTES;
  if (dev_class == KMTL_GPU_CLASS_DISCRETE && device_local_bytes > 0ULL) {
    budget = (device_local_bytes / 8ULL) * 7ULL;
    if (budget < KMTL_PROFILE_DEF_MAX_VRAM_BYTES) {
      budget = (device_local_bytes < KMTL_PROFILE_DEF_MAX_VRAM_BYTES)
                   ? device_local_bytes
                   : KMTL_PROFILE_DEF_MAX_VRAM_BYTES;
    }
  } else if (device_local_bytes > 0ULL) {
    uint64_t half_local = device_local_bytes / 2ULL;
    if (half_local > 0ULL && half_local < budget) budget = half_local;
  }
  if (shm_size > budget) budget = shm_size;
  if (budget > KMTL_PROFILE_CAP_MAX_VRAM_BYTES) budget = KMTL_PROFILE_CAP_MAX_VRAM_BYTES;
  return budget;
}

bool kmtl_profile_is_small_gpu(uint32_t vendor_id,
                               kmtl_gpu_device_class_t dev_class,
                               uint32_t max_compute_wg_invocations,
                               uint64_t device_local_bytes) {
  if (vendor_id == PCI_VID_BROADCOM) return true;
  if (max_compute_wg_invocations > 256u) return false;
  if (dev_class == KMTL_GPU_CLASS_DISCRETE) return false;
  if (vendor_id == PCI_VID_APPLE) return false;
  if (dev_class == KMTL_GPU_CLASS_INTEGRATED &&
      device_local_bytes >= KMTL_DESKTOP_VRAM_BYTES) {
    return false;
  }
  return true;
}

bool kmtl_profile_should_probe_dma_coherency(fw_dma_coh_t fw_coh,
                                             bool import_coherent_cached,
                                             const char *env_override,
                                             bool is_arm64) {
  if (env_override && strcmp(env_override, "0") == 0) return false;
  if (env_override && strcmp(env_override, "1") == 0) return true;
  if (!is_arm64) return true;
  if (fw_coh == FW_DMA_COH_NO) return false;
  if (fw_coh == FW_DMA_COH_YES) return true;
  return import_coherent_cached;
}

bool kmtl_profile_should_use_sync_fd_fence(bool is_software,
                                           bool has_ext_fence_fd,
                                           const char *no_fence_fd_env) {
  /* Mesa Lavapipe advertises SYNC_FD exportability but blocks in vkGetFenceFdKHR
   * waiting for completion before returning fd=-1 because CPU drivers lack kernel DRM sync_file FDs. */
  if (!has_ext_fence_fd || is_software || no_fence_fd_env != NULL) return false;
  return true;
}

uint32_t kmtl_profile_compute_tail_guard_bytes(kmtl_gpu_vendor_t vendor_kind,
                                               uint64_t probed_pad,
                                               uint32_t host_page_size) {
  uint32_t page = host_page_size ? host_page_size : 4096u;
  if (probed_pad > 0ULL) {
    uint64_t aligned = profile_align_up(probed_pad, (uint64_t)page);
    if (aligned > UINT32_MAX) return UINT32_MAX;
    return (uint32_t)aligned;
  }
  if (vendor_kind == KMTL_GPU_VENDOR_V3D) {
    return page;
  }
  return 0u;
}

bool kmtl_profile_build(const kmtl_gpu_profile_core_input_t *in, kmtl_gpu_profile_t *out) {
  if (!in || !out) return false;
  memset(out, 0, sizeof(*out));

  bool is_sw = profile_is_software_device(in);
  kmtl_gpu_vendor_t vendor = profile_classify_vendor(in->vendor_id, in->driver_vendor_hint, is_sw);
  bool is_discrete = (!is_sw && in->device_class == KMTL_GPU_CLASS_DISCRETE);
  bool is_uma = (!is_sw && in->device_class == KMTL_GPU_CLASS_INTEGRATED);
  uint64_t dev_local = in->device_local_bytes;
  uint64_t hv_vram = is_discrete ? in->max_host_visible_vram_bytes : 0ULL;
  bool rebar = is_discrete && (hv_vram > KMTL_REBAR_MIN_VRAM_BYTES);
  uint64_t vram_budget =
      kmtl_profile_compute_vram_budget(in->device_class, dev_local, in->shm_size);

  uint64_t max_bar4 = KMTL_PROFILE_DEF_MAX_SHM_BYTES;
  if (is_sw) {
    max_bar4 = (vram_budget > 0ULL && vram_budget < KMTL_PROFILE_DEF_MAX_SHM_BYTES)
                   ? vram_budget
                   : KMTL_PROFILE_DEF_MAX_SHM_BYTES;
  } else if (is_discrete && rebar) {
    max_bar4 = (hv_vram > KMTL_MAX_PCI_BAR4_BYTES) ? KMTL_MAX_PCI_BAR4_BYTES : hv_vram;
  } else if (is_discrete) {
    max_bar4 = KMTL_PROFILE_DEF_MAX_SHM_BYTES;
  } else if (dev_local > 0ULL) {
    uint64_t half_local = dev_local / 2ULL;
    max_bar4 = (half_local > KMTL_MAX_PCI_BAR4_BYTES) ? KMTL_MAX_PCI_BAR4_BYTES : half_local;
    if (max_bar4 == 0ULL) max_bar4 = vram_budget;
  } else {
    max_bar4 = vram_budget;
  }

  bool prefer_staging = is_sw || (!in->has_dmabuf_ext && !in->has_host_ptr_ext);

  bool dma_coh = false;
  if (is_sw) {
    dma_coh = true;
  } else {
    dma_coh = kmtl_profile_should_probe_dma_coherency(
        in->fw_dma_coh, in->import_mem_coherent_cached, in->dma_coherent_env, in->is_arm64);
  }

  uint32_t quirks = KMTL_AIR2_QUIRK_NONE;
  if (vendor == KMTL_GPU_VENDOR_MALI) {
    quirks |= KMTL_AIR2_QUIRK_AVOID_LOGICAL_NOT_EQUAL;
  }
  if (vendor == KMTL_GPU_VENDOR_V3D) {
    quirks |= KMTL_AIR2_QUIRK_HEADER_SPEC_OPT;
  }

  out->vendor_kind = vendor;
  out->is_uma = is_uma;
  out->is_software = is_sw;
  out->is_small_gpu = kmtl_profile_is_small_gpu(in->vendor_id, in->device_class,
                                                in->max_compute_wg_invocations, dev_local);
  out->dma_coherent = dma_coh;
  out->vmm_dma_coherent = dma_coh || prefer_staging;
  out->dmabuf_tail_guard_bytes =
      kmtl_profile_compute_tail_guard_bytes(vendor, in->probed_buf_extra_pad, in->host_page_size);
  out->needs_dmabuf_init_sync = !dma_coh;
  out->rebar_host_visible_vram = rebar;
  out->vram_budget_bytes = vram_budget;
  out->max_bar4_bytes = max_bar4;
  out->prefer_staging_tier = prefer_staging;
  out->air2_quirk_flags = quirks;
  return true;
}
