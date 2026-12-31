/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Modular Vulkan hardware raytracing (VK_KHR_acceleration_structure +
 * VK_KHR_ray_query) validation, descriptor translation, BLAS/TLAS builders,
 * and descriptor binding helpers for kido-vk-worker.
 */
#pragma once

#include "kmtl_proto.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <vulkan/vulkan.h>

/* Metal MTLAttributeFormat values supported for BLAS triangle vertices. */
#define KMTL_ATTR_FMT_FLOAT2 29u
#define KMTL_ATTR_FMT_FLOAT3 30u
#define KMTL_ATTR_FMT_FLOAT4 31u

/* Metal instance descriptor byte sizes matching Apple ABI. */
#define KMTL_AS_INST_DESC_DEFAULT_BYTES 64u
#define KMTL_AS_INST_DESC_USER_ID_BYTES 68u

/* Per-geometry resolved buffer view passed into vk_rt_record_build. */
typedef struct {
  VkBuffer vertex_buf;
  uint64_t vertex_buf_len;
  VkBuffer index_buf;
  uint64_t index_buf_len;
  VkBuffer transform_buf;
  uint64_t transform_buf_len;
} kido_rt_geom_bufs_t;

/* Dynamically loaded Vulkan raytracing device entry points. */
typedef struct {
  PFN_vkGetBufferDeviceAddress get_buf_dev_addr;
  PFN_vkCreateAccelerationStructureKHR create_as;
  PFN_vkDestroyAccelerationStructureKHR destroy_as;
  PFN_vkGetAccelerationStructureBuildSizesKHR get_build_sizes;
  PFN_vkGetAccelerationStructureDeviceAddressKHR get_as_dev_addr;
  PFN_vkCmdBuildAccelerationStructuresKHR cmd_build_as;
} vk_rt_funcs_t;

/* Device limits queried from VkPhysicalDeviceAccelerationStructurePropertiesKHR. */
typedef struct {
  uint32_t min_scratch_align;
  uint64_t max_geometry_count;
  uint64_t max_instance_count;
  uint64_t max_primitive_count;
} vk_rt_limits_t;

/* Host-side acceleration structure object owned by a guest client. */
typedef struct {
  bool active;
  bool built;
  bool pending_destroy;
  uint64_t handle;
  uint32_t client_id;
  uint32_t kind; /* KMTL_AS_KIND_BOTTOM, KMTL_AS_KIND_TOP, or KMTL_AS_KIND_GENERIC */
  uint64_t size;
  uint32_t inflight_refs;
  uint32_t tlas_refs;
  size_t *tlas_blas_idx;
  uint32_t tlas_blas_cnt;
  uint64_t last_touch_gen;
  VkBuffer storage_buf;
  VkDeviceMemory storage_mem;
  VkAccelerationStructureKHR vk_as;
  VkDeviceAddress dev_addr;
  VkAccelerationStructureKHR *retired_as;
  uint32_t retired_as_cnt;
  uint32_t retired_as_cap;

  /* Internal translated VkAccelerationStructureInstanceKHR staging buffer (for TLAS). */
  VkBuffer inst_buf;
  VkDeviceMemory inst_mem;
  void *inst_mapped;
  uint64_t inst_cap;
  VkBuffer *retired_inst_bufs;
  VkDeviceMemory *retired_inst_mems;
  uint32_t retired_inst_cnt;
  uint32_t retired_inst_cap;

  /* Lazy 1-instance identity TLAS wrapper when a BLAS is bound directly as primitive AS. */
  bool wrapped_dirty;
  VkAccelerationStructureKHR wrapped_tlas;
  VkBuffer wrapped_buf;
  VkDeviceMemory wrapped_mem;
  VkBuffer wrapped_inst_buf;
  VkDeviceMemory wrapped_inst_mem;
  VkBuffer wrapped_scratch_buf;
  VkDeviceMemory wrapped_scratch_mem;
  uint64_t wrapped_scratch_cap;
} vk_accel_struct_t;

/* Pure helpers (unit-testable without Vulkan device). */

bool kido_rt_map_vertex_format(uint32_t mtl_fmt, VkFormat *out_vk_fmt, uint32_t *out_bytes);

VkBuildAccelerationStructureFlagsKHR kido_rt_map_build_flags(uint32_t usage_flags);

/*
 * Overflow-safe validation of one triangle geometry descriptor against its
 * backing buffer lengths. When require_buffers is false (size query), zero
 * buffer handles are permitted. Computes max_vertex (max index / vertex count - 1)
 * for Vulkan VkAccelerationStructureGeometryTrianglesDataKHR::maxVertex.
 */
bool kido_rt_validate_tri_geom(const struct kmtl_accel_tri_geom *g,
                               bool require_buffers,
                               uint64_t vbuf_len,
                               uint64_t ibuf_len,
                               uint64_t tbuf_len,
                               uint64_t max_primitive_count,
                               uint32_t *out_max_vertex);

/*
 * Validate and translate Metal instance descriptors (MTLAccelerationStructureInstanceDescriptor
 * or MTLAccelerationStructureUserIDInstanceDescriptor) into Vulkan
 * VkAccelerationStructureInstanceKHR entries, transposing column-major
 * MTLPackedFloat4x3 to row-major 3x4 VkTransformMatrixKHR and resolving BLAS
 * device addresses by index.
 */
bool kido_rt_translate_instances(const uint8_t *src_bytes,
                                 uint64_t src_len,
                                 uint64_t src_offset,
                                 uint32_t instance_count,
                                 uint32_t instance_stride,
                                 uint32_t instance_desc_type,
                                 const VkDeviceAddress *blas_addrs,
                                 uint32_t blas_count,
                                 VkAccelerationStructureInstanceKHR *out_vk_insts);

/* Vulkan device operations. */

bool vk_rt_load_funcs(VkDevice device, vk_rt_funcs_t *out);

bool vk_rt_get_build_sizes(VkDevice device,
                           const vk_rt_funcs_t *fn,
                           const vk_rt_limits_t *lim,
                           const struct kmtl_accel_build_desc *desc,
                           const struct kmtl_accel_tri_geom *geoms,
                           struct kmtl_accel_sizes *out_sizes);

bool vk_rt_create_accel_struct(VkDevice device,
                               const VkPhysicalDeviceMemoryProperties *mem_props,
                               const vk_rt_funcs_t *fn,
                               uint64_t size,
                               uint32_t kind,
                               vk_accel_struct_t *out_as);

void vk_rt_destroy_accel_struct(VkDevice device,
                                const vk_rt_funcs_t *fn,
                                vk_accel_struct_t *as);

bool vk_rt_record_build_blas(VkDevice device,
                             const vk_rt_funcs_t *fn,
                             const vk_rt_limits_t *lim,
                             VkCommandBuffer cmd_buf,
                             bool has_sync2,
                             PFN_vkCmdPipelineBarrier2 pfn_barrier2,
                             vk_accel_struct_t *dst_as,
                             VkBuffer scratch_buf,
                             uint64_t scratch_off,
                             uint64_t scratch_buf_len,
                             const struct kmtl_accel_build_desc *desc,
                             const struct kmtl_accel_tri_geom *geoms,
                             const kido_rt_geom_bufs_t *gbufs);

bool vk_rt_record_build_tlas(VkDevice device,
                             const VkPhysicalDeviceMemoryProperties *mem_props,
                             const vk_rt_funcs_t *fn,
                             const vk_rt_limits_t *lim,
                             VkCommandBuffer cmd_buf,
                             bool has_sync2,
                             PFN_vkCmdPipelineBarrier2 pfn_barrier2,
                             vk_accel_struct_t *dst_as,
                             VkBuffer scratch_buf,
                             uint64_t scratch_off,
                             uint64_t scratch_buf_len,
                             const struct kmtl_accel_build_desc *desc,
                             const uint8_t *inst_src_ptr,
                             uint64_t inst_src_len,
                             const VkDeviceAddress *blas_addrs,
                             uint32_t blas_count);

bool vk_rt_ensure_wrapped_tlas(VkDevice device,
                               const VkPhysicalDeviceMemoryProperties *mem_props,
                               const vk_rt_funcs_t *fn,
                               const vk_rt_limits_t *lim,
                               VkCommandBuffer cmd_buf,
                               bool has_sync2,
                               PFN_vkCmdPipelineBarrier2 pfn_barrier2,
                               vk_accel_struct_t *blas_as,
                               VkAccelerationStructureKHR *out_tlas);
