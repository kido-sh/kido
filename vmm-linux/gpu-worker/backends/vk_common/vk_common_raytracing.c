/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Modular Vulkan hardware raytracing (VK_KHR_acceleration_structure +
 * VK_KHR_ray_query) implementation for kido-vk-worker.
 */
#include "vk_common_raytracing.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

static uint64_t rt_align_up(uint64_t v, uint64_t a) {
  if (a <= 1u) return v;
  uint64_t rem = v % a;
  if (rem == 0u) return v;
  if (v > UINT64_MAX - (a - rem)) return 0u;
  return v + (a - rem);
}

static int rt_find_mem_type(const VkPhysicalDeviceMemoryProperties *mp,
                            uint32_t type_bits,
                            VkMemoryPropertyFlags req) {
  for (uint32_t i = 0; i < mp->memoryTypeCount; i++) {
    if ((type_bits & (1u << i)) && (mp->memoryTypes[i].propertyFlags & req) == req) {
      return (int)i;
    }
  }
  return -1;
}

static bool rt_alloc_dev_addr_buffer(VkDevice device,
                                     const VkPhysicalDeviceMemoryProperties *mem_props,
                                     uint64_t size,
                                     VkBufferUsageFlags usage,
                                     VkMemoryPropertyFlags mem_flags,
                                     VkBuffer *out_buf,
                                     VkDeviceMemory *out_mem,
                                     void **out_mapped) {
  if (size == 0u) return false;
  VkBufferCreateInfo bci = {
      .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
      .size = size,
      .usage = usage | VK_BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT,
      .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
  };
  VkBuffer buf = VK_NULL_HANDLE;
  if (vkCreateBuffer(device, &bci, NULL, &buf) != VK_SUCCESS) return false;

  VkMemoryRequirements mr;
  vkGetBufferMemoryRequirements(device, buf, &mr);
  int mtype = rt_find_mem_type(mem_props, mr.memoryTypeBits, mem_flags);
  if (mtype < 0 && (mem_flags & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT)) {
    mtype = rt_find_mem_type(mem_props, mr.memoryTypeBits,
                             mem_flags & ~VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
  }
  if (mtype < 0) {
    vkDestroyBuffer(device, buf, NULL);
    return false;
  }

  VkMemoryAllocateFlagsInfo afi = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_FLAGS_INFO,
      .flags = VK_MEMORY_ALLOCATE_DEVICE_ADDRESS_BIT,
  };
  VkMemoryAllocateInfo mai = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
      .pNext = &afi,
      .allocationSize = mr.size,
      .memoryTypeIndex = (uint32_t)mtype,
  };
  VkDeviceMemory mem = VK_NULL_HANDLE;
  if (vkAllocateMemory(device, &mai, NULL, &mem) != VK_SUCCESS) {
    vkDestroyBuffer(device, buf, NULL);
    return false;
  }
  if (vkBindBufferMemory(device, buf, mem, 0) != VK_SUCCESS) {
    vkFreeMemory(device, mem, NULL);
    vkDestroyBuffer(device, buf, NULL);
    return false;
  }

  if (out_mapped) {
    void *ptr = NULL;
    if (vkMapMemory(device, mem, 0, size, 0, &ptr) != VK_SUCCESS) {
      vkFreeMemory(device, mem, NULL);
      vkDestroyBuffer(device, buf, NULL);
      return false;
    }
    *out_mapped = ptr;
  }

  *out_buf = buf;
  *out_mem = mem;
  return true;
}

static void rt_emit_as_barrier(VkCommandBuffer cmd_buf,
                               bool has_sync2,
                               PFN_vkCmdPipelineBarrier2 pfn_barrier2,
                               bool pre_build) {
  if (has_sync2 && pfn_barrier2) {
    VkMemoryBarrier2 mb = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER_2,
        .srcStageMask = pre_build
                            ? (VK_PIPELINE_STAGE_2_HOST_BIT | VK_PIPELINE_STAGE_2_TRANSFER_BIT |
                               VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT |
                               VK_PIPELINE_STAGE_2_ACCELERATION_STRUCTURE_BUILD_BIT_KHR)
                            : VK_PIPELINE_STAGE_2_ACCELERATION_STRUCTURE_BUILD_BIT_KHR,
        .srcAccessMask = pre_build
                             ? (VK_ACCESS_2_HOST_WRITE_BIT | VK_ACCESS_2_TRANSFER_WRITE_BIT |
                                VK_ACCESS_2_SHADER_WRITE_BIT |
                                VK_ACCESS_2_ACCELERATION_STRUCTURE_WRITE_BIT_KHR)
                             : VK_ACCESS_2_ACCELERATION_STRUCTURE_WRITE_BIT_KHR,
        .dstStageMask = pre_build
                            ? VK_PIPELINE_STAGE_2_ACCELERATION_STRUCTURE_BUILD_BIT_KHR
                            : (VK_PIPELINE_STAGE_2_ACCELERATION_STRUCTURE_BUILD_BIT_KHR |
                               VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT),
        .dstAccessMask = pre_build
                             ? (VK_ACCESS_2_ACCELERATION_STRUCTURE_READ_BIT_KHR |
                                VK_ACCESS_2_ACCELERATION_STRUCTURE_WRITE_BIT_KHR |
                                VK_ACCESS_2_SHADER_READ_BIT)
                             : (VK_ACCESS_2_ACCELERATION_STRUCTURE_READ_BIT_KHR |
                                VK_ACCESS_2_SHADER_READ_BIT),
    };
    VkDependencyInfo dep = {
        .sType = VK_STRUCTURE_TYPE_DEPENDENCY_INFO,
        .memoryBarrierCount = 1,
        .pMemoryBarriers = &mb,
    };
    pfn_barrier2(cmd_buf, &dep);
  } else {
    VkMemoryBarrier mb = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
        .srcAccessMask = pre_build
                             ? (VK_ACCESS_HOST_WRITE_BIT | VK_ACCESS_TRANSFER_WRITE_BIT |
                                VK_ACCESS_SHADER_WRITE_BIT |
                                VK_ACCESS_ACCELERATION_STRUCTURE_WRITE_BIT_KHR)
                             : VK_ACCESS_ACCELERATION_STRUCTURE_WRITE_BIT_KHR,
        .dstAccessMask = pre_build
                             ? (VK_ACCESS_ACCELERATION_STRUCTURE_READ_BIT_KHR |
                                VK_ACCESS_ACCELERATION_STRUCTURE_WRITE_BIT_KHR |
                                VK_ACCESS_SHADER_READ_BIT)
                             : (VK_ACCESS_ACCELERATION_STRUCTURE_READ_BIT_KHR |
                                VK_ACCESS_SHADER_READ_BIT),
    };
    vkCmdPipelineBarrier(
        cmd_buf,
        pre_build ? (VK_PIPELINE_STAGE_HOST_BIT | VK_PIPELINE_STAGE_TRANSFER_BIT |
                     VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT |
                     VK_PIPELINE_STAGE_ACCELERATION_STRUCTURE_BUILD_BIT_KHR)
                  : VK_PIPELINE_STAGE_ACCELERATION_STRUCTURE_BUILD_BIT_KHR,
        pre_build ? VK_PIPELINE_STAGE_ACCELERATION_STRUCTURE_BUILD_BIT_KHR
                  : (VK_PIPELINE_STAGE_ACCELERATION_STRUCTURE_BUILD_BIT_KHR |
                     VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT),
        0, 1, &mb, 0, NULL, 0, NULL);
  }
}

bool kido_rt_map_vertex_format(uint32_t mtl_fmt, VkFormat *out_vk_fmt, uint32_t *out_bytes) {
  VkFormat vk_fmt = VK_FORMAT_UNDEFINED;
  uint32_t bytes = 0u;
  switch (mtl_fmt) {
  case KMTL_ATTR_FMT_FLOAT2:
    vk_fmt = VK_FORMAT_R32G32_SFLOAT;
    bytes = 8u;
    break;
  case KMTL_ATTR_FMT_FLOAT3:
    vk_fmt = VK_FORMAT_R32G32B32_SFLOAT;
    bytes = 12u;
    break;
  case KMTL_ATTR_FMT_FLOAT4:
    vk_fmt = VK_FORMAT_R32G32B32A32_SFLOAT;
    bytes = 16u;
    break;
  default:
    return false;
  }
  if (out_vk_fmt) *out_vk_fmt = vk_fmt;
  if (out_bytes) *out_bytes = bytes;
  return true;
}

VkBuildAccelerationStructureFlagsKHR kido_rt_map_build_flags(uint32_t usage_flags) {
  VkBuildAccelerationStructureFlagsKHR f = 0;
  if (usage_flags & KMTL_AS_USAGE_REFIT) {
    f |= VK_BUILD_ACCELERATION_STRUCTURE_ALLOW_UPDATE_BIT_KHR;
  }
  if (usage_flags & KMTL_AS_USAGE_PREFER_FAST_BUILD) {
    f |= VK_BUILD_ACCELERATION_STRUCTURE_PREFER_FAST_BUILD_BIT_KHR;
  } else {
    f |= VK_BUILD_ACCELERATION_STRUCTURE_PREFER_FAST_TRACE_BIT_KHR;
  }
  return f;
}

bool kido_rt_validate_tri_geom(const struct kmtl_accel_tri_geom *g,
                               bool require_buffers,
                               uint64_t vbuf_len,
                               uint64_t ibuf_len,
                               uint64_t tbuf_len,
                               uint64_t max_primitive_count,
                               uint32_t *out_max_vertex) {
  if (!g) return false;
  uint32_t fmt_bytes = 0u;
  if (!kido_rt_map_vertex_format(g->vertex_format, NULL, &fmt_bytes)) return false;
  if (g->triangle_count == 0u) return false;
  if (max_primitive_count > 0u && (uint64_t)g->triangle_count > max_primitive_count) return false;

  uint32_t stride = g->vertex_stride ? g->vertex_stride : fmt_bytes;
  if (stride < fmt_bytes || (stride & 3u) != 0u) return false;
  if (g->index_buf_handle != 0u && g->index_type > 1u) return false;

  uint32_t max_vtx = 0u;
  if (require_buffers) {
    if (g->vertex_buf_handle == 0u || vbuf_len == 0u) return false;
    if ((g->vertex_buf_offset & 3u) != 0u || g->vertex_buf_offset >= vbuf_len) return false;
    uint64_t v_avail = vbuf_len - g->vertex_buf_offset;
    if (v_avail < fmt_bytes) return false;
    uint64_t num_verts = 1ULL + (v_avail - fmt_bytes) / (uint64_t)stride;
    if (g->vertex_count > 0u && (uint64_t)g->vertex_count < num_verts) {
      num_verts = g->vertex_count;
    }

    if (g->index_buf_handle != 0u) {
      uint64_t idx_elem = (g->index_type == 0u) ? 2ULL : 4ULL;
      if ((g->index_buf_offset & (idx_elem - 1ULL)) != 0u || g->index_buf_offset >= ibuf_len) {
        return false;
      }
      uint64_t idx_count = (uint64_t)g->triangle_count * 3ULL;
      if (idx_count > UINT64_MAX / idx_elem) return false;
      uint64_t idx_bytes = idx_count * idx_elem;
      if (idx_bytes > ibuf_len - g->index_buf_offset) return false;
      if (num_verts == 0u) return false;
    } else {
      uint64_t need_verts = (uint64_t)g->triangle_count * 3ULL;
      if (num_verts < need_verts) return false;
      num_verts = need_verts;
    }

    if (g->transform_buf_handle != 0u) {
      if ((g->transform_buf_offset & 15u) != 0u || g->transform_buf_offset > tbuf_len ||
          tbuf_len - g->transform_buf_offset < sizeof(VkTransformMatrixKHR)) {
        return false;
      }
    }

    max_vtx = (num_verts > (uint64_t)UINT32_MAX) ? (UINT32_MAX - 1u) : (uint32_t)(num_verts - 1ULL);
  } else {
    uint64_t est = g->vertex_count ? (uint64_t)g->vertex_count : ((uint64_t)g->triangle_count * 3ULL);
    if (est == 0u) est = 3u;
    max_vtx = (est > (uint64_t)UINT32_MAX) ? (UINT32_MAX - 1u) : (uint32_t)(est - 1ULL);
  }

  if (out_max_vertex) *out_max_vertex = max_vtx;
  return true;
}

bool kido_rt_translate_instances(const uint8_t *src_bytes,
                                 uint64_t src_len,
                                 uint64_t src_offset,
                                 uint32_t instance_count,
                                 uint32_t instance_stride,
                                 uint32_t instance_desc_type,
                                 const VkDeviceAddress *blas_addrs,
                                 uint32_t blas_count,
                                 VkAccelerationStructureInstanceKHR *out_vk_insts) {
  if (instance_count == 0u) return true;
  if (!src_bytes || !out_vk_insts || !blas_addrs || blas_count == 0u) return false;
  if (instance_count > KMTL_MAX_AS_INSTANCES || blas_count > KMTL_MAX_AS_BLAS_REFS) return false;

  uint32_t min_stride = 0u;
  if (instance_desc_type == KMTL_AS_INST_DESC_DEFAULT) {
    min_stride = KMTL_AS_INST_DESC_DEFAULT_BYTES;
  } else if (instance_desc_type == KMTL_AS_INST_DESC_USER_ID) {
    min_stride = KMTL_AS_INST_DESC_USER_ID_BYTES;
  } else {
    return false;
  }

  uint32_t stride = instance_stride ? instance_stride : min_stride;
  if (stride < min_stride) return false;
  if (src_offset > src_len) return false;

  uint64_t avail = src_len - src_offset;
  if ((uint64_t)(instance_count - 1u) > UINT64_MAX / (uint64_t)stride) return false;
  uint64_t need = (uint64_t)(instance_count - 1u) * (uint64_t)stride + (uint64_t)min_stride;
  if (need > avail) return false;

  for (uint32_t i = 0; i < instance_count; i++) {
    const uint8_t *p = src_bytes + src_offset + (uint64_t)i * (uint64_t)stride;
    /* Metal MTLPackedFloat4x3: 4 columns of 3 floats (column-major). */
    float cols[4][3];
    memcpy(cols, p, 48u);
    uint32_t opts = 0u, mask = 0u, ift_off = 0u, as_idx = 0u, user_id = 0u;
    memcpy(&opts, p + 48u, 4u);
    memcpy(&mask, p + 52u, 4u);
    memcpy(&ift_off, p + 56u, 4u);
    memcpy(&as_idx, p + 60u, 4u);
    if (instance_desc_type == KMTL_AS_INST_DESC_USER_ID) {
      memcpy(&user_id, p + 64u, 4u);
    }

    if (as_idx >= blas_count || blas_addrs[as_idx] == 0u) return false;

    VkAccelerationStructureInstanceKHR dst;
    memset(&dst, 0, sizeof(dst));
    /* Transpose column-major MTLPackedFloat4x3 -> row-major VkTransformMatrixKHR[3][4]. */
    for (uint32_t r = 0; r < 3u; r++) {
      for (uint32_t c = 0; c < 4u; c++) {
        dst.transform.matrix[r][c] = cols[c][r];
      }
    }
    dst.instanceCustomIndex = user_id & 0x00FFFFFFu;
    dst.mask = mask & 0xFFu;
    dst.instanceShaderBindingTableRecordOffset = ift_off & 0x00FFFFFFu;

    uint32_t vk_flags = 0u;
    if (opts & KMTL_AS_INST_OPT_DISABLE_CULL) {
      vk_flags |= VK_GEOMETRY_INSTANCE_TRIANGLE_FACING_CULL_DISABLE_BIT_KHR;
    }
    if (opts & KMTL_AS_INST_OPT_FRONT_CCW) {
      vk_flags |= VK_GEOMETRY_INSTANCE_TRIANGLE_FLIP_FACING_BIT_KHR;
    }
    if (opts & KMTL_AS_INST_OPT_OPAQUE) {
      vk_flags |= VK_GEOMETRY_INSTANCE_FORCE_OPAQUE_BIT_KHR;
    } else if (opts & KMTL_AS_INST_OPT_NON_OPAQUE) {
      vk_flags |= VK_GEOMETRY_INSTANCE_FORCE_NO_OPAQUE_BIT_KHR;
    }
    dst.flags = vk_flags & 0xFFu;
    dst.accelerationStructureReference = blas_addrs[as_idx];
    out_vk_insts[i] = dst;
  }

  return true;
}

bool vk_rt_load_funcs(VkDevice device, vk_rt_funcs_t *out) {
  if (!device || !out) return false;
  memset(out, 0, sizeof(*out));
  out->get_buf_dev_addr =
      (PFN_vkGetBufferDeviceAddress)vkGetDeviceProcAddr(device, "vkGetBufferDeviceAddress");
  if (!out->get_buf_dev_addr) {
    out->get_buf_dev_addr = (PFN_vkGetBufferDeviceAddress)vkGetDeviceProcAddr(
        device, "vkGetBufferDeviceAddressKHR");
  }
  out->create_as = (PFN_vkCreateAccelerationStructureKHR)vkGetDeviceProcAddr(
      device, "vkCreateAccelerationStructureKHR");
  out->destroy_as = (PFN_vkDestroyAccelerationStructureKHR)vkGetDeviceProcAddr(
      device, "vkDestroyAccelerationStructureKHR");
  out->get_build_sizes = (PFN_vkGetAccelerationStructureBuildSizesKHR)vkGetDeviceProcAddr(
      device, "vkGetAccelerationStructureBuildSizesKHR");
  out->get_as_dev_addr = (PFN_vkGetAccelerationStructureDeviceAddressKHR)vkGetDeviceProcAddr(
      device, "vkGetAccelerationStructureDeviceAddressKHR");
  out->cmd_build_as = (PFN_vkCmdBuildAccelerationStructuresKHR)vkGetDeviceProcAddr(
      device, "vkCmdBuildAccelerationStructuresKHR");

  return out->get_buf_dev_addr && out->create_as && out->destroy_as && out->get_build_sizes &&
         out->get_as_dev_addr && out->cmd_build_as;
}

bool vk_rt_get_build_sizes(VkDevice device,
                           const vk_rt_funcs_t *fn,
                           const vk_rt_limits_t *lim,
                           const struct kmtl_accel_build_desc *desc,
                           const struct kmtl_accel_tri_geom *geoms,
                           struct kmtl_accel_sizes *out_sizes) {
  if (!device || !fn || !lim || !desc || !out_sizes) return false;
  memset(out_sizes, 0, sizeof(*out_sizes));

  VkAccelerationStructureBuildSizesInfoKHR sz_info = {
      .sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_BUILD_SIZES_INFO_KHR,
  };
  VkBuildAccelerationStructureFlagsKHR flags = kido_rt_map_build_flags(desc->usage_flags);

  if (desc->kind == KMTL_AS_KIND_BOTTOM) {
    if (!geoms || desc->geometry_count == 0u || desc->geometry_count > KMTL_MAX_AS_GEOMETRIES) {
      return false;
    }
    if (lim->max_geometry_count > 0u && desc->geometry_count > lim->max_geometry_count) {
      return false;
    }
    VkAccelerationStructureGeometryKHR vk_geoms[KMTL_MAX_AS_GEOMETRIES];
    uint32_t prim_counts[KMTL_MAX_AS_GEOMETRIES];
    memset(vk_geoms, 0, sizeof(vk_geoms));

    for (uint32_t i = 0; i < desc->geometry_count; i++) {
      uint32_t max_vtx = 0u;
      VkFormat vfmt = VK_FORMAT_UNDEFINED;
      uint32_t fmt_bytes = 0u;
      if (!kido_rt_map_vertex_format(geoms[i].vertex_format, &vfmt, &fmt_bytes)) return false;
      if (!kido_rt_validate_tri_geom(&geoms[i], false, 0, 0, 0, lim->max_primitive_count, &max_vtx)) {
        return false;
      }
      uint32_t stride = geoms[i].vertex_stride ? geoms[i].vertex_stride : fmt_bytes;
      vk_geoms[i].sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_KHR;
      vk_geoms[i].geometryType = VK_GEOMETRY_TYPE_TRIANGLES_KHR;
      vk_geoms[i].flags =
          ((geoms[i].geom_flags & KMTL_AS_GEOM_FLAG_OPAQUE) ? VK_GEOMETRY_OPAQUE_BIT_KHR : 0u) |
          ((geoms[i].geom_flags & KMTL_AS_GEOM_FLAG_NO_DUPLICATE_ANY_HIT)
               ? VK_GEOMETRY_NO_DUPLICATE_ANY_HIT_INVOCATION_BIT_KHR
               : 0u);
      vk_geoms[i].geometry.triangles = (VkAccelerationStructureGeometryTrianglesDataKHR){
          .sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_TRIANGLES_DATA_KHR,
          .vertexFormat = vfmt,
          .vertexStride = stride,
          .maxVertex = max_vtx,
          .indexType = (geoms[i].index_buf_handle != 0u)
                           ? ((geoms[i].index_type == 0u) ? VK_INDEX_TYPE_UINT16 : VK_INDEX_TYPE_UINT32)
                           : VK_INDEX_TYPE_NONE_KHR,
      };
      prim_counts[i] = geoms[i].triangle_count;
    }

    VkAccelerationStructureBuildGeometryInfoKHR bgi = {
        .sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_BUILD_GEOMETRY_INFO_KHR,
        .type = VK_ACCELERATION_STRUCTURE_TYPE_BOTTOM_LEVEL_KHR,
        .flags = flags,
        .mode = VK_BUILD_ACCELERATION_STRUCTURE_MODE_BUILD_KHR,
        .geometryCount = desc->geometry_count,
        .pGeometries = vk_geoms,
    };
    fn->get_build_sizes(device, VK_ACCELERATION_STRUCTURE_BUILD_TYPE_DEVICE_KHR, &bgi, prim_counts,
                        &sz_info);
  } else if (desc->kind == KMTL_AS_KIND_TOP) {
    if (desc->instance_count > KMTL_MAX_AS_INSTANCES) return false;
    if (lim->max_instance_count > 0u && desc->instance_count > lim->max_instance_count) {
      return false;
    }
    VkAccelerationStructureGeometryKHR vk_geom = {
        .sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_KHR,
        .geometryType = VK_GEOMETRY_TYPE_INSTANCES_KHR,
        .geometry.instances =
            {
                .sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_INSTANCES_DATA_KHR,
                .arrayOfPointers = VK_FALSE,
            },
    };
    VkAccelerationStructureBuildGeometryInfoKHR bgi = {
        .sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_BUILD_GEOMETRY_INFO_KHR,
        .type = VK_ACCELERATION_STRUCTURE_TYPE_TOP_LEVEL_KHR,
        .flags = flags,
        .mode = VK_BUILD_ACCELERATION_STRUCTURE_MODE_BUILD_KHR,
        .geometryCount = 1u,
        .pGeometries = &vk_geom,
    };
    uint32_t prim_count = desc->instance_count;
    fn->get_build_sizes(device, VK_ACCELERATION_STRUCTURE_BUILD_TYPE_DEVICE_KHR, &bgi, &prim_count,
                        &sz_info);
  } else {
    return false;
  }

  uint64_t scratch_align = lim->min_scratch_align ? (uint64_t)lim->min_scratch_align : 64ULL;
  uint64_t as_sz = rt_align_up(sz_info.accelerationStructureSize, 256ULL);
  uint64_t b_scr = rt_align_up(sz_info.buildScratchSize, scratch_align);
  uint64_t u_scr = rt_align_up(sz_info.updateScratchSize, scratch_align);
  if (as_sz == 0u) as_sz = 256ULL;
  if (b_scr == 0u) b_scr = scratch_align;

  out_sizes->acceleration_structure_size = as_sz;
  out_sizes->build_scratch_size = b_scr;
  out_sizes->refit_scratch_size = u_scr;
  out_sizes->reserved = 0u;
  return true;
}

bool vk_rt_create_accel_struct(VkDevice device,
                               const VkPhysicalDeviceMemoryProperties *mem_props,
                               const vk_rt_funcs_t *fn,
                               uint64_t size,
                               uint32_t kind,
                               vk_accel_struct_t *out_as) {
  if (!device || !mem_props || !fn || !out_as || size == 0u) return false;
  uint64_t aligned_sz = rt_align_up(size, 256ULL);
  if (aligned_sz == 0u || aligned_sz > (256ULL << 20)) return false;

  VkBuffer sbuf = VK_NULL_HANDLE;
  VkDeviceMemory smem = VK_NULL_HANDLE;
  if (!rt_alloc_dev_addr_buffer(device, mem_props, aligned_sz,
                                VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_STORAGE_BIT_KHR,
                                VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, &sbuf, &smem, NULL)) {
    return false;
  }

  VkBufferDeviceAddressInfo bdai = {
      .sType = VK_STRUCTURE_TYPE_BUFFER_DEVICE_ADDRESS_INFO,
      .buffer = sbuf,
  };
  VkDeviceAddress addr = fn->get_buf_dev_addr(device, &bdai);

  memset(out_as, 0, sizeof(*out_as));
  out_as->active = true;
  out_as->kind = kind;
  out_as->size = aligned_sz;
  out_as->storage_buf = sbuf;
  out_as->storage_mem = smem;
  out_as->dev_addr = addr;
  return true;
}

static void rt_destroy_wrapped_tlas(VkDevice device,
                                    const vk_rt_funcs_t *fn,
                                    vk_accel_struct_t *as) {
  if (as->wrapped_tlas && fn && fn->destroy_as) {
    fn->destroy_as(device, as->wrapped_tlas, NULL);
    as->wrapped_tlas = VK_NULL_HANDLE;
  }
  if (as->wrapped_buf) {
    vkDestroyBuffer(device, as->wrapped_buf, NULL);
    as->wrapped_buf = VK_NULL_HANDLE;
  }
  if (as->wrapped_mem) {
    vkFreeMemory(device, as->wrapped_mem, NULL);
    as->wrapped_mem = VK_NULL_HANDLE;
  }
  if (as->wrapped_inst_buf) {
    vkDestroyBuffer(device, as->wrapped_inst_buf, NULL);
    as->wrapped_inst_buf = VK_NULL_HANDLE;
  }
  if (as->wrapped_inst_mem) {
    vkFreeMemory(device, as->wrapped_inst_mem, NULL);
    as->wrapped_inst_mem = VK_NULL_HANDLE;
  }
  if (as->wrapped_scratch_buf) {
    vkDestroyBuffer(device, as->wrapped_scratch_buf, NULL);
    as->wrapped_scratch_buf = VK_NULL_HANDLE;
  }
  if (as->wrapped_scratch_mem) {
    vkFreeMemory(device, as->wrapped_scratch_mem, NULL);
    as->wrapped_scratch_mem = VK_NULL_HANDLE;
  }
  as->wrapped_scratch_cap = 0u;
  as->wrapped_dirty = false;
}

static bool rt_retire_buffer(vk_accel_struct_t *as, VkBuffer buf, VkDeviceMemory mem) {
  if (buf == VK_NULL_HANDLE && mem == VK_NULL_HANDLE) return true;
  if (as->retired_inst_cnt == as->retired_inst_cap) {
    uint32_t ncap = as->retired_inst_cap ? (as->retired_inst_cap * 2u) : 4u;
    if (ncap < as->retired_inst_cap || ncap > 4096u) return false;
    VkBuffer *nb = (VkBuffer *)realloc(as->retired_inst_bufs, (size_t)ncap * sizeof(*nb));
    VkDeviceMemory *nm =
        (VkDeviceMemory *)realloc(as->retired_inst_mems, (size_t)ncap * sizeof(*nm));
    if (!nb || !nm) {
      if (nb) as->retired_inst_bufs = nb;
      if (nm) as->retired_inst_mems = nm;
      return false;
    }
    as->retired_inst_bufs = nb;
    as->retired_inst_mems = nm;
    as->retired_inst_cap = ncap;
  }
  as->retired_inst_bufs[as->retired_inst_cnt] = buf;
  as->retired_inst_mems[as->retired_inst_cnt] = mem;
  as->retired_inst_cnt++;
  return true;
}

static bool rt_retire_vk_as(vk_accel_struct_t *as, VkAccelerationStructureKHR vk_as) {
  if (vk_as == VK_NULL_HANDLE) return true;
  if (as->retired_as_cnt == as->retired_as_cap) {
    uint32_t ncap = as->retired_as_cap ? (as->retired_as_cap * 2u) : 4u;
    if (ncap < as->retired_as_cap || ncap > 4096u) return false;
    VkAccelerationStructureKHR *na =
        (VkAccelerationStructureKHR *)realloc(as->retired_as, (size_t)ncap * sizeof(*na));
    if (!na) return false;
    as->retired_as = na;
    as->retired_as_cap = ncap;
  }
  as->retired_as[as->retired_as_cnt++] = vk_as;
  return true;
}

void vk_rt_destroy_accel_struct(VkDevice device,
                                const vk_rt_funcs_t *fn,
                                vk_accel_struct_t *as) {
  if (!as) return;
  rt_destroy_wrapped_tlas(device, fn, as);
  if (as->vk_as && fn && fn->destroy_as) {
    fn->destroy_as(device, as->vk_as, NULL);
    as->vk_as = VK_NULL_HANDLE;
  }
  for (uint32_t ra = 0u; ra < as->retired_as_cnt; ra++) {
    if (as->retired_as[ra] && fn && fn->destroy_as) {
      fn->destroy_as(device, as->retired_as[ra], NULL);
    }
  }
  free(as->retired_as);
  as->retired_as = NULL;
  as->retired_as_cnt = 0u;
  as->retired_as_cap = 0u;
  free(as->tlas_blas_idx);
  as->tlas_blas_idx = NULL;
  as->tlas_blas_cnt = 0u;
  as->tlas_refs = 0u;
  if (as->inst_buf) {
    vkDestroyBuffer(device, as->inst_buf, NULL);
    as->inst_buf = VK_NULL_HANDLE;
  }
  if (as->inst_mem) {
    vkFreeMemory(device, as->inst_mem, NULL);
    as->inst_mem = VK_NULL_HANDLE;
  }
  for (uint32_t ri = 0u; ri < as->retired_inst_cnt; ri++) {
    if (as->retired_inst_bufs[ri]) vkDestroyBuffer(device, as->retired_inst_bufs[ri], NULL);
    if (as->retired_inst_mems[ri]) vkFreeMemory(device, as->retired_inst_mems[ri], NULL);
  }
  free(as->retired_inst_bufs);
  free(as->retired_inst_mems);
  as->retired_inst_bufs = NULL;
  as->retired_inst_mems = NULL;
  as->retired_inst_cnt = 0u;
  as->retired_inst_cap = 0u;
  as->inst_mapped = NULL;
  as->inst_cap = 0u;
  if (as->storage_buf) {
    vkDestroyBuffer(device, as->storage_buf, NULL);
    as->storage_buf = VK_NULL_HANDLE;
  }
  if (as->storage_mem) {
    vkFreeMemory(device, as->storage_mem, NULL);
    as->storage_mem = VK_NULL_HANDLE;
  }
  as->active = false;
  as->built = false;
  as->pending_destroy = false;
  as->handle = 0u;
  as->dev_addr = 0u;
}

static bool rt_ensure_vk_as(VkDevice device,
                            const vk_rt_funcs_t *fn,
                            vk_accel_struct_t *as,
                            uint32_t target_kind,
                            uint64_t required_size) {
  if (required_size > as->size) return false;
  VkAccelerationStructureTypeKHR vk_type =
      (target_kind == KMTL_AS_KIND_TOP) ? VK_ACCELERATION_STRUCTURE_TYPE_TOP_LEVEL_KHR
                                        : VK_ACCELERATION_STRUCTURE_TYPE_BOTTOM_LEVEL_KHR;
  if (as->vk_as != VK_NULL_HANDLE && as->kind == target_kind) {
    return true;
  }
  if (as->vk_as != VK_NULL_HANDLE) {
    /* Never destroy an acceleration structure handle synchronously while recorded or in-flight GPU work may still reference it. */
    if (!rt_retire_vk_as(as, as->vk_as)) return false;
    as->vk_as = VK_NULL_HANDLE;
  }

  VkAccelerationStructureCreateInfoKHR asci = {
      .sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_CREATE_INFO_KHR,
      .buffer = as->storage_buf,
      .offset = 0u,
      .size = as->size,
      .type = vk_type,
  };
  if (fn->create_as(device, &asci, NULL, &as->vk_as) != VK_SUCCESS) {
    return false;
  }
  as->kind = target_kind;

  VkAccelerationStructureDeviceAddressInfoKHR adai = {
      .sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_DEVICE_ADDRESS_INFO_KHR,
      .accelerationStructure = as->vk_as,
  };
  as->dev_addr = fn->get_as_dev_addr(device, &adai);
  return as->dev_addr != 0u;
}

static bool rt_resolve_aligned_scratch(VkDevice device,
                                       const vk_rt_funcs_t *fn,
                                       const vk_rt_limits_t *lim,
                                       VkBuffer scratch_buf,
                                       uint64_t scratch_off,
                                       uint64_t scratch_buf_len,
                                       uint64_t need_scratch,
                                       VkDeviceAddress *out_addr) {
  if (!scratch_buf || scratch_off >= scratch_buf_len) return false;
  VkBufferDeviceAddressInfo bdai = {
      .sType = VK_STRUCTURE_TYPE_BUFFER_DEVICE_ADDRESS_INFO,
      .buffer = scratch_buf,
  };
  VkDeviceAddress base = fn->get_buf_dev_addr(device, &bdai);
  if (base == 0u || base > UINT64_MAX - scratch_off) return false;
  VkDeviceAddress raw_addr = base + scratch_off;
  uint64_t align = lim->min_scratch_align ? (uint64_t)lim->min_scratch_align : 64ULL;
  VkDeviceAddress aligned_addr = rt_align_up(raw_addr, align);
  if (aligned_addr < raw_addr) return false;
  uint64_t pad = aligned_addr - raw_addr;
  if (pad > scratch_buf_len - scratch_off) return false;
  if (need_scratch > (scratch_buf_len - scratch_off) - pad) return false;
  *out_addr = aligned_addr;
  return true;
}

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
                             const kido_rt_geom_bufs_t *gbufs) {
  if (!device || !fn || !lim || !cmd_buf || !dst_as || !dst_as->active || !desc || !geoms ||
      !gbufs) {
    return false;
  }
  if (desc->kind != KMTL_AS_KIND_BOTTOM || desc->geometry_count == 0u ||
      desc->geometry_count > KMTL_MAX_AS_GEOMETRIES) {
    return false;
  }
  if (lim->max_geometry_count > 0u && desc->geometry_count > lim->max_geometry_count) {
    return false;
  }

  VkAccelerationStructureGeometryKHR vk_geoms[KMTL_MAX_AS_GEOMETRIES];
  VkAccelerationStructureBuildRangeInfoKHR ranges[KMTL_MAX_AS_GEOMETRIES];
  uint32_t prim_counts[KMTL_MAX_AS_GEOMETRIES];
  memset(vk_geoms, 0, sizeof(vk_geoms));
  memset(ranges, 0, sizeof(ranges));

  for (uint32_t i = 0; i < desc->geometry_count; i++) {
    uint32_t max_vtx = 0u;
    VkFormat vfmt = VK_FORMAT_UNDEFINED;
    uint32_t fmt_bytes = 0u;
    if (!kido_rt_map_vertex_format(geoms[i].vertex_format, &vfmt, &fmt_bytes)) return false;
    if (!kido_rt_validate_tri_geom(&geoms[i], true, gbufs[i].vertex_buf_len, gbufs[i].index_buf_len,
                                   gbufs[i].transform_buf_len, lim->max_primitive_count, &max_vtx)) {
      return false;
    }

    VkBufferDeviceAddressInfo vbai = {
        .sType = VK_STRUCTURE_TYPE_BUFFER_DEVICE_ADDRESS_INFO,
        .buffer = gbufs[i].vertex_buf,
    };
    VkDeviceAddress vaddr = fn->get_buf_dev_addr(device, &vbai);
    if (vaddr == 0u) return false;
    vaddr += geoms[i].vertex_buf_offset;

    VkDeviceAddress iaddr = 0u;
    VkIndexType itype = VK_INDEX_TYPE_NONE_KHR;
    if (geoms[i].index_buf_handle != 0u) {
      VkBufferDeviceAddressInfo ibai = {
          .sType = VK_STRUCTURE_TYPE_BUFFER_DEVICE_ADDRESS_INFO,
          .buffer = gbufs[i].index_buf,
      };
      iaddr = fn->get_buf_dev_addr(device, &ibai);
      if (iaddr == 0u) return false;
      iaddr += geoms[i].index_buf_offset;
      itype = (geoms[i].index_type == 0u) ? VK_INDEX_TYPE_UINT16 : VK_INDEX_TYPE_UINT32;
    }

    VkDeviceAddress taddr = 0u;
    if (geoms[i].transform_buf_handle != 0u) {
      VkBufferDeviceAddressInfo tbai = {
          .sType = VK_STRUCTURE_TYPE_BUFFER_DEVICE_ADDRESS_INFO,
          .buffer = gbufs[i].transform_buf,
      };
      taddr = fn->get_buf_dev_addr(device, &tbai);
      if (taddr == 0u) return false;
      taddr += geoms[i].transform_buf_offset;
    }

    uint32_t stride = geoms[i].vertex_stride ? geoms[i].vertex_stride : fmt_bytes;
    vk_geoms[i].sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_KHR;
    vk_geoms[i].geometryType = VK_GEOMETRY_TYPE_TRIANGLES_KHR;
    vk_geoms[i].flags =
        ((geoms[i].geom_flags & KMTL_AS_GEOM_FLAG_OPAQUE) ? VK_GEOMETRY_OPAQUE_BIT_KHR : 0u) |
        ((geoms[i].geom_flags & KMTL_AS_GEOM_FLAG_NO_DUPLICATE_ANY_HIT)
             ? VK_GEOMETRY_NO_DUPLICATE_ANY_HIT_INVOCATION_BIT_KHR
             : 0u);
    vk_geoms[i].geometry.triangles = (VkAccelerationStructureGeometryTrianglesDataKHR){
        .sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_TRIANGLES_DATA_KHR,
        .vertexFormat = vfmt,
        .vertexData.deviceAddress = vaddr,
        .vertexStride = stride,
        .maxVertex = max_vtx,
        .indexType = itype,
        .indexData.deviceAddress = iaddr,
        .transformData.deviceAddress = taddr,
    };
    prim_counts[i] = geoms[i].triangle_count;
    ranges[i].primitiveCount = geoms[i].triangle_count;
  }

  VkAccelerationStructureBuildGeometryInfoKHR bgi = {
      .sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_BUILD_GEOMETRY_INFO_KHR,
      .type = VK_ACCELERATION_STRUCTURE_TYPE_BOTTOM_LEVEL_KHR,
      .flags = kido_rt_map_build_flags(desc->usage_flags),
      .mode = VK_BUILD_ACCELERATION_STRUCTURE_MODE_BUILD_KHR,
      .geometryCount = desc->geometry_count,
      .pGeometries = vk_geoms,
  };
  VkAccelerationStructureBuildSizesInfoKHR sz_info = {
      .sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_BUILD_SIZES_INFO_KHR,
  };
  fn->get_build_sizes(device, VK_ACCELERATION_STRUCTURE_BUILD_TYPE_DEVICE_KHR, &bgi, prim_counts,
                      &sz_info);

  if (!rt_ensure_vk_as(device, fn, dst_as, KMTL_AS_KIND_BOTTOM, sz_info.accelerationStructureSize)) {
    return false;
  }
  VkDeviceAddress scratch_addr = 0u;
  if (!rt_resolve_aligned_scratch(device, fn, lim, scratch_buf, scratch_off, scratch_buf_len,
                                  sz_info.buildScratchSize, &scratch_addr)) {
    return false;
  }

  bgi.dstAccelerationStructure = dst_as->vk_as;
  bgi.scratchData.deviceAddress = scratch_addr;
  const VkAccelerationStructureBuildRangeInfoKHR *p_ranges = ranges;

  rt_emit_as_barrier(cmd_buf, has_sync2, pfn_barrier2, true);
  fn->cmd_build_as(cmd_buf, 1u, &bgi, &p_ranges);
  rt_emit_as_barrier(cmd_buf, has_sync2, pfn_barrier2, false);

  dst_as->built = true;
  dst_as->wrapped_dirty = true;
  return true;
}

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
                             uint32_t blas_count) {
  if (!device || !mem_props || !fn || !lim || !cmd_buf || !dst_as || !dst_as->active || !desc) {
    return false;
  }
  if (desc->kind != KMTL_AS_KIND_TOP || desc->instance_count > KMTL_MAX_AS_INSTANCES) return false;
  if (lim->max_instance_count > 0u && desc->instance_count > lim->max_instance_count) return false;

  uint64_t inst_bytes =
      desc->instance_count
          ? ((uint64_t)desc->instance_count * sizeof(VkAccelerationStructureInstanceKHR))
          : sizeof(VkAccelerationStructureInstanceKHR);
  uint64_t need_cap = rt_align_up(inst_bytes, 64ULL);
  if (need_cap == 0u) return false;

  /* Never overwrite or destroy an instance buffer that an earlier TLAS build may still read. */
  if (dst_as->inst_buf != VK_NULL_HANDLE || dst_as->inst_mem != VK_NULL_HANDLE) {
    if (dst_as->inst_mapped && dst_as->inst_mem != VK_NULL_HANDLE) {
      vkUnmapMemory(device, dst_as->inst_mem);
    }
    if (!rt_retire_buffer(dst_as, dst_as->inst_buf, dst_as->inst_mem)) {
      dst_as->inst_mapped = NULL;
      return false;
    }
    dst_as->inst_buf = VK_NULL_HANDLE;
    dst_as->inst_mem = VK_NULL_HANDLE;
    dst_as->inst_mapped = NULL;
    dst_as->inst_cap = 0u;
  }
  if (!rt_alloc_dev_addr_buffer(
          device, mem_props, need_cap,
          VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_BUILD_INPUT_READ_ONLY_BIT_KHR,
          VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
          &dst_as->inst_buf, &dst_as->inst_mem, &dst_as->inst_mapped)) {
    return false;
  }
  dst_as->inst_cap = need_cap;

  if (desc->instance_count > 0u) {
    if (!kido_rt_translate_instances(inst_src_ptr, inst_src_len, desc->instance_buf_offset,
                                     desc->instance_count, desc->instance_stride,
                                     desc->instance_desc_type, blas_addrs, blas_count,
                                     (VkAccelerationStructureInstanceKHR *)dst_as->inst_mapped)) {
      return false;
    }
  }

  VkBufferDeviceAddressInfo ibai = {
      .sType = VK_STRUCTURE_TYPE_BUFFER_DEVICE_ADDRESS_INFO,
      .buffer = dst_as->inst_buf,
  };
  VkDeviceAddress inst_addr = fn->get_buf_dev_addr(device, &ibai);
  if (inst_addr == 0u) return false;

  VkAccelerationStructureGeometryKHR vk_geom = {
      .sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_KHR,
      .geometryType = VK_GEOMETRY_TYPE_INSTANCES_KHR,
      .geometry.instances =
          {
              .sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_INSTANCES_DATA_KHR,
              .arrayOfPointers = VK_FALSE,
              .data.deviceAddress = inst_addr,
          },
  };
  VkAccelerationStructureBuildGeometryInfoKHR bgi = {
      .sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_BUILD_GEOMETRY_INFO_KHR,
      .type = VK_ACCELERATION_STRUCTURE_TYPE_TOP_LEVEL_KHR,
      .flags = kido_rt_map_build_flags(desc->usage_flags),
      .mode = VK_BUILD_ACCELERATION_STRUCTURE_MODE_BUILD_KHR,
      .geometryCount = 1u,
      .pGeometries = &vk_geom,
  };
  uint32_t prim_count = desc->instance_count;
  VkAccelerationStructureBuildSizesInfoKHR sz_info = {
      .sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_BUILD_SIZES_INFO_KHR,
  };
  fn->get_build_sizes(device, VK_ACCELERATION_STRUCTURE_BUILD_TYPE_DEVICE_KHR, &bgi, &prim_count,
                      &sz_info);

  if (!rt_ensure_vk_as(device, fn, dst_as, KMTL_AS_KIND_TOP, sz_info.accelerationStructureSize)) {
    return false;
  }
  VkDeviceAddress scratch_addr = 0u;
  if (!rt_resolve_aligned_scratch(device, fn, lim, scratch_buf, scratch_off, scratch_buf_len,
                                  sz_info.buildScratchSize, &scratch_addr)) {
    return false;
  }

  VkAccelerationStructureBuildRangeInfoKHR range = {
      .primitiveCount = desc->instance_count,
  };
  const VkAccelerationStructureBuildRangeInfoKHR *p_range = &range;
  bgi.dstAccelerationStructure = dst_as->vk_as;
  bgi.scratchData.deviceAddress = scratch_addr;

  rt_emit_as_barrier(cmd_buf, has_sync2, pfn_barrier2, true);
  fn->cmd_build_as(cmd_buf, 1u, &bgi, &p_range);
  rt_emit_as_barrier(cmd_buf, has_sync2, pfn_barrier2, false);

  dst_as->built = true;
  return true;
}

bool vk_rt_ensure_wrapped_tlas(VkDevice device,
                               const VkPhysicalDeviceMemoryProperties *mem_props,
                               const vk_rt_funcs_t *fn,
                               const vk_rt_limits_t *lim,
                               VkCommandBuffer cmd_buf,
                               bool has_sync2,
                               PFN_vkCmdPipelineBarrier2 pfn_barrier2,
                               vk_accel_struct_t *blas_as,
                               VkAccelerationStructureKHR *out_tlas) {
  if (!device || !mem_props || !fn || !lim || !cmd_buf || !blas_as || !blas_as->active ||
      !blas_as->built || blas_as->kind != KMTL_AS_KIND_BOTTOM || blas_as->dev_addr == 0u ||
      !out_tlas) {
    return false;
  }

  if (blas_as->wrapped_tlas != VK_NULL_HANDLE && !blas_as->wrapped_dirty) {
    *out_tlas = blas_as->wrapped_tlas;
    return true;
  }

  /* Retire any previous wrapped-TLAS instance buffer instead of overwriting live GPU input in place. */
  if (blas_as->wrapped_inst_buf != VK_NULL_HANDLE || blas_as->wrapped_inst_mem != VK_NULL_HANDLE) {
    if (!rt_retire_buffer(blas_as, blas_as->wrapped_inst_buf, blas_as->wrapped_inst_mem)) {
      return false;
    }
    blas_as->wrapped_inst_buf = VK_NULL_HANDLE;
    blas_as->wrapped_inst_mem = VK_NULL_HANDLE;
  }
  void *inst_mapped = NULL;
  if (!rt_alloc_dev_addr_buffer(
          device, mem_props, sizeof(VkAccelerationStructureInstanceKHR),
          VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_BUILD_INPUT_READ_ONLY_BIT_KHR,
          VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,
          &blas_as->wrapped_inst_buf, &blas_as->wrapped_inst_mem, &inst_mapped)) {
    return false;
  }

  VkAccelerationStructureInstanceKHR inst;
  memset(&inst, 0, sizeof(inst));
  inst.transform.matrix[0][0] = 1.0f;
  inst.transform.matrix[1][1] = 1.0f;
  inst.transform.matrix[2][2] = 1.0f;
  inst.mask = 0xFFu;
  inst.accelerationStructureReference = blas_as->dev_addr;
  memcpy(inst_mapped, &inst, sizeof(inst));
  vkUnmapMemory(device, blas_as->wrapped_inst_mem);

  VkBufferDeviceAddressInfo ibai = {
      .sType = VK_STRUCTURE_TYPE_BUFFER_DEVICE_ADDRESS_INFO,
      .buffer = blas_as->wrapped_inst_buf,
  };
  VkDeviceAddress inst_addr = fn->get_buf_dev_addr(device, &ibai);
  if (inst_addr == 0u) return false;

  VkAccelerationStructureGeometryKHR vk_geom = {
      .sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_KHR,
      .geometryType = VK_GEOMETRY_TYPE_INSTANCES_KHR,
      .geometry.instances =
          {
              .sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_INSTANCES_DATA_KHR,
              .arrayOfPointers = VK_FALSE,
              .data.deviceAddress = inst_addr,
          },
  };
  VkAccelerationStructureBuildGeometryInfoKHR bgi = {
      .sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_BUILD_GEOMETRY_INFO_KHR,
      .type = VK_ACCELERATION_STRUCTURE_TYPE_TOP_LEVEL_KHR,
      .flags = VK_BUILD_ACCELERATION_STRUCTURE_PREFER_FAST_TRACE_BIT_KHR,
      .mode = VK_BUILD_ACCELERATION_STRUCTURE_MODE_BUILD_KHR,
      .geometryCount = 1u,
      .pGeometries = &vk_geom,
  };
  uint32_t prim_count = 1u;
  VkAccelerationStructureBuildSizesInfoKHR sz_info = {
      .sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_BUILD_SIZES_INFO_KHR,
  };
  fn->get_build_sizes(device, VK_ACCELERATION_STRUCTURE_BUILD_TYPE_DEVICE_KHR, &bgi, &prim_count,
                      &sz_info);

  if (blas_as->wrapped_tlas == VK_NULL_HANDLE) {
    uint64_t as_sz = rt_align_up(sz_info.accelerationStructureSize, 256ULL);
    if (!rt_alloc_dev_addr_buffer(device, mem_props, as_sz,
                                  VK_BUFFER_USAGE_ACCELERATION_STRUCTURE_STORAGE_BIT_KHR,
                                  VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, &blas_as->wrapped_buf,
                                  &blas_as->wrapped_mem, NULL)) {
      return false;
    }
    VkAccelerationStructureCreateInfoKHR asci = {
        .sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_CREATE_INFO_KHR,
        .buffer = blas_as->wrapped_buf,
        .offset = 0u,
        .size = as_sz,
        .type = VK_ACCELERATION_STRUCTURE_TYPE_TOP_LEVEL_KHR,
    };
    if (fn->create_as(device, &asci, NULL, &blas_as->wrapped_tlas) != VK_SUCCESS) return false;
  }

  uint64_t align = lim->min_scratch_align ? (uint64_t)lim->min_scratch_align : 64ULL;
  uint64_t need_scr = rt_align_up(sz_info.buildScratchSize, align) + align;
  if (blas_as->wrapped_scratch_cap < need_scr) {
    if (blas_as->wrapped_scratch_buf != VK_NULL_HANDLE ||
        blas_as->wrapped_scratch_mem != VK_NULL_HANDLE) {
      if (!rt_retire_buffer(blas_as, blas_as->wrapped_scratch_buf,
                            blas_as->wrapped_scratch_mem)) {
        return false;
      }
      blas_as->wrapped_scratch_buf = VK_NULL_HANDLE;
      blas_as->wrapped_scratch_mem = VK_NULL_HANDLE;
    }
    blas_as->wrapped_scratch_cap = 0u;
    if (!rt_alloc_dev_addr_buffer(device, mem_props, need_scr,
                                  VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
                                  VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT,
                                  &blas_as->wrapped_scratch_buf, &blas_as->wrapped_scratch_mem,
                                  NULL)) {
      return false;
    }
    blas_as->wrapped_scratch_cap = need_scr;
  }

  VkDeviceAddress scr_addr = 0u;
  if (!rt_resolve_aligned_scratch(device, fn, lim, blas_as->wrapped_scratch_buf, 0u,
                                  blas_as->wrapped_scratch_cap, sz_info.buildScratchSize,
                                  &scr_addr)) {
    return false;
  }

  VkAccelerationStructureBuildRangeInfoKHR range = {.primitiveCount = 1u};
  const VkAccelerationStructureBuildRangeInfoKHR *p_range = &range;
  bgi.dstAccelerationStructure = blas_as->wrapped_tlas;
  bgi.scratchData.deviceAddress = scr_addr;

  rt_emit_as_barrier(cmd_buf, has_sync2, pfn_barrier2, true);
  fn->cmd_build_as(cmd_buf, 1u, &bgi, &p_range);
  rt_emit_as_barrier(cmd_buf, has_sync2, pfn_barrier2, false);

  blas_as->wrapped_dirty = false;
  *out_tlas = blas_as->wrapped_tlas;
  return true;
}
