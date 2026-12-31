/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Vulkan/DRM-free GPU profile classification, VRAM/BAR4 budget derivation,
 * small-GPU detection, and DMA coherency policy.
 */
#ifndef KIDO_KMTL_CORE_GPU_PROFILE_H
#define KIDO_KMTL_CORE_GPU_PROFILE_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PCI_VID_AMD 0x1002u
#define PCI_VID_APPLE 0x106bu
#define PCI_VID_NVIDIA 0x10deu
#define PCI_VID_ARM 0x13b5u
#define PCI_VID_BROADCOM 0x14e4u
#define PCI_VID_QUALCOMM_PCIE 0x17cbu
#define PCI_VID_QUALCOMM 0x5143u
#define PCI_VID_INTEL 0x8086u

#define KMTL_DESKTOP_VRAM_BYTES (4ULL << 30)
#define KMTL_REBAR_MIN_VRAM_BYTES (256ULL << 20)
#define KMTL_MAX_PCI_BAR4_BYTES (64ULL << 30)
#define KMTL_PROFILE_DEF_MAX_SHM_BYTES (2ULL << 30)
#define KMTL_PROFILE_DEF_MAX_VRAM_BYTES (2ULL << 30)
#define KMTL_PROFILE_CAP_MAX_VRAM_BYTES (1ULL << 40)

typedef enum {
  FW_DMA_COH_UNKNOWN = 0,
  FW_DMA_COH_NO = 1,
  FW_DMA_COH_YES = 2,
} fw_dma_coh_t;

typedef enum {
  KMTL_GPU_VENDOR_GENERIC = 0,
  KMTL_GPU_VENDOR_MALI = 1,
  KMTL_GPU_VENDOR_V3D = 2,
  KMTL_GPU_VENDOR_AMD = 3,
  KMTL_GPU_VENDOR_NVIDIA = 4,
  KMTL_GPU_VENDOR_ADRENO = 5,
  KMTL_GPU_VENDOR_INTEL = 6,
  KMTL_GPU_VENDOR_APPLE = 7,
  KMTL_GPU_VENDOR_SOFTWARE = 8,
} kmtl_gpu_vendor_t;

typedef enum {
  KMTL_GPU_CLASS_OTHER = 0,
  KMTL_GPU_CLASS_INTEGRATED = 1,
  KMTL_GPU_CLASS_DISCRETE = 2,
  KMTL_GPU_CLASS_VIRTUAL = 3,
  KMTL_GPU_CLASS_CPU = 4,
} kmtl_gpu_device_class_t;

/* air2 shader-lowering and driver quirk bitmask. */
#define KMTL_AIR2_QUIRK_NONE 0u
#define KMTL_AIR2_QUIRK_AVOID_LOGICAL_NOT_EQUAL (1u << 0)
#define KMTL_AIR2_QUIRK_HEADER_SPEC_OPT (1u << 1)

typedef struct {
  uint32_t vendor_id;
  const char *device_name;
  kmtl_gpu_device_class_t device_class;
  kmtl_gpu_vendor_t driver_vendor_hint;
  bool driver_is_software;
  uint32_t max_compute_wg_invocations;
  uint64_t device_local_bytes;
  uint64_t max_host_visible_vram_bytes;
  bool import_mem_coherent_cached;
  uint32_t host_page_size;
  uint64_t shm_size;
  uint64_t probed_buf_extra_pad;
  bool has_dmabuf_ext;
  bool has_host_ptr_ext;
  bool is_arm64;
  fw_dma_coh_t fw_dma_coh;
  const char *dma_coherent_env;
} kmtl_gpu_profile_core_input_t;

typedef struct {
  kmtl_gpu_vendor_t vendor_kind;
  bool is_uma;
  bool is_software;
  bool is_small_gpu;
  bool dma_coherent;
  bool vmm_dma_coherent;
  uint32_t dmabuf_tail_guard_bytes;
  bool needs_dmabuf_init_sync;
  bool rebar_host_visible_vram;
  uint64_t vram_budget_bytes;
  uint64_t max_bar4_bytes;
  bool prefer_staging_tier;
  uint32_t air2_quirk_flags;
} kmtl_gpu_profile_t;

const char *kmtl_gpu_vendor_name(kmtl_gpu_vendor_t kind);

uint64_t kmtl_profile_compute_vram_budget(kmtl_gpu_device_class_t dev_class,
                                          uint64_t device_local_bytes,
                                          uint64_t shm_size);

bool kmtl_profile_is_small_gpu(uint32_t vendor_id,
                               kmtl_gpu_device_class_t dev_class,
                               uint32_t max_compute_wg_invocations,
                               uint64_t device_local_bytes);

bool kmtl_profile_should_probe_dma_coherency(fw_dma_coh_t fw_coh,
                                             bool import_coherent_cached,
                                             const char *env_override,
                                             bool is_arm64);

bool kmtl_profile_should_use_sync_fd_fence(bool is_software,
                                           bool has_ext_fence_fd,
                                           const char *no_fence_fd_env);

uint32_t kmtl_profile_compute_tail_guard_bytes(kmtl_gpu_vendor_t vendor_kind,
                                               uint64_t probed_pad,
                                               uint32_t host_page_size);

bool kmtl_profile_build(const kmtl_gpu_profile_core_input_t *in, kmtl_gpu_profile_t *out);

#ifdef __cplusplus
}
#endif

#endif /* KIDO_KMTL_CORE_GPU_PROFILE_H */
