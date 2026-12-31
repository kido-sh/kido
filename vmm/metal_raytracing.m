/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Native macOS Apple Silicon Metal hardware raytracing backend
 * (MTLAccelerationStructure / KMTL_FEAT_RAYTRACING) for KidoMetalDevice.
 */
#import "metal_raytracing.h"

#if defined(__MAC_27_0)

#import <CoreFoundation/CoreFoundation.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(sizeof(struct kmtl_accel_tri_geom) == 72, "kmtl_accel_tri_geom ABI size");
_Static_assert(sizeof(struct kmtl_accel_build_desc) == 48, "kmtl_accel_build_desc ABI size");
_Static_assert(sizeof(struct kmtl_accel_sizes) == 32, "kmtl_accel_sizes ABI size");
_Static_assert(sizeof(struct kmtl_cmd_build_accel_struct) == 80, "kmtl_cmd_build_accel_struct ABI size");
_Static_assert(sizeof(struct kmtl_cmd_set_accel_struct) == 24, "kmtl_cmd_set_accel_struct ABI size");
_Static_assert(sizeof(MTLPackedFloat4x3) == 48, "MTLPackedFloat4x3 ABI size");
_Static_assert(sizeof(MTLAccelerationStructureInstanceDescriptor) == 64,
               "MTLAccelerationStructureInstanceDescriptor ABI size");
_Static_assert(sizeof(MTLAccelerationStructureUserIDInstanceDescriptor) == 68,
               "MTLAccelerationStructureUserIDInstanceDescriptor ABI size");
_Static_assert(offsetof(MTLAccelerationStructureInstanceDescriptor, accelerationStructureIndex) == 60,
               "default instance descriptor accelerationStructureIndex offset");
_Static_assert(offsetof(MTLAccelerationStructureUserIDInstanceDescriptor, accelerationStructureIndex) == 60,
               "userID instance descriptor accelerationStructureIndex offset");

enum {
  KMTL_RT_MAX_TRIANGLES_PER_GEOM = (1u << 28),
  KMTL_RT_RESIDENCY_STACK_CAP = 64u,
  KMTL_RT_INST_AS_INDEX_OFF = 60u,
};

@implementation KidoMetalAccelStructEntry
@end

@implementation KidoMetalRTBuildUpdate
@end

bool kmtl_rt_vertex_format_bytes(uint32_t mtl_fmt, uint32_t *out_bytes) {
  uint32_t bytes = 0u;
  switch ((MTLAttributeFormat)mtl_fmt) {
  case MTLAttributeFormatFloat2:
    bytes = 8u;
    break;
  case MTLAttributeFormatFloat3:
    bytes = 12u;
    break;
  case MTLAttributeFormatFloat4:
    bytes = 16u;
    break;
  default:
    return false;
  }
  if (out_bytes) *out_bytes = bytes;
  return true;
}

static MTLAccelerationStructureUsage kmtlMapAccelUsage(uint32_t usageFlags) {
  MTLAccelerationStructureUsage u = MTLAccelerationStructureUsageNone;
  if (usageFlags & KMTL_AS_USAGE_REFIT) {
    u |= MTLAccelerationStructureUsageRefit;
  }
  if (usageFlags & KMTL_AS_USAGE_PREFER_FAST_BUILD) {
    u |= MTLAccelerationStructureUsagePreferFastBuild;
  }
#if defined(__MAC_26_0)
  if (@available(macOS 26.0, *)) {
    if (usageFlags & KMTL_AS_USAGE_PREFER_FAST_TRACE) {
      u |= MTLAccelerationStructureUsagePreferFastIntersection;
    }
    if (usageFlags & KMTL_AS_USAGE_MINIMIZE_MEMORY) {
      u |= MTLAccelerationStructureUsageMinimizeMemory;
    }
  }
#endif
  return u;
}

static bool kmtlInstanceDescLayout(uint32_t descType,
                                   MTLAccelerationStructureInstanceDescriptorType *outMtlType,
                                   uint32_t *outMinStride) {
  switch (descType) {
  case KMTL_AS_INST_DESC_DEFAULT:
    if (outMtlType) *outMtlType = MTLAccelerationStructureInstanceDescriptorTypeDefault;
    if (outMinStride) *outMinStride = (uint32_t)sizeof(MTLAccelerationStructureInstanceDescriptor);
    return true;
  case KMTL_AS_INST_DESC_USER_ID:
    if (outMtlType) *outMtlType = MTLAccelerationStructureInstanceDescriptorTypeUserID;
    if (outMinStride) *outMinStride = (uint32_t)sizeof(MTLAccelerationStructureUserIDInstanceDescriptor);
    return true;
  default:
    return false;
  }
}

bool kmtl_rt_validate_tri_geom_bounds(const struct kmtl_accel_tri_geom *g,
                                      bool require_buffers,
                                      uint64_t vbuf_req_len,
                                      uint64_t ibuf_req_len,
                                      uint64_t tbuf_req_len) {
  if (!g) return false;
  uint32_t fmtBytes = 0u;
  if (!kmtl_rt_vertex_format_bytes(g->vertex_format, &fmtBytes)) return false;
  if (g->triangle_count == 0u || g->triangle_count > KMTL_RT_MAX_TRIANGLES_PER_GEOM) return false;

  uint32_t stride = g->vertex_stride ? g->vertex_stride : fmtBytes;
  if (stride < fmtBytes || (stride & 3u) != 0u) return false;
  if (g->index_buf_handle != 0u && g->index_type > 1u) return false;

  if (!require_buffers) {
    return true;
  }

  if (g->vertex_buf_handle == 0u || vbuf_req_len == 0u) return false;
  if ((g->vertex_buf_offset & 3u) != 0u || g->vertex_buf_offset >= vbuf_req_len) return false;
  uint64_t vAvail = vbuf_req_len - g->vertex_buf_offset;
  if (vAvail < fmtBytes) return false;

  if (g->index_buf_handle != 0u) {
    uint64_t idxElem = (g->index_type == 0u) ? 2ULL : 4ULL;
    if (ibuf_req_len == 0u || (g->index_buf_offset & (idxElem - 1ULL)) != 0u ||
        g->index_buf_offset >= ibuf_req_len) {
      return false;
    }
    uint64_t idxCount = (uint64_t)g->triangle_count * 3ULL;
    if (idxCount > UINT64_MAX / idxElem) return false;
    uint64_t idxBytes = idxCount * idxElem;
    if (idxBytes > ibuf_req_len - g->index_buf_offset) return false;
  } else {
    uint64_t needVerts = (uint64_t)g->triangle_count * 3ULL;
    if (needVerts - 1ULL > (UINT64_MAX - fmtBytes) / (uint64_t)stride) return false;
    uint64_t needBytes = (needVerts - 1ULL) * (uint64_t)stride + (uint64_t)fmtBytes;
    if (needBytes > vAvail) return false;
  }

  if (g->transform_buf_handle != 0u) {
    if ((g->transform_buf_offset & 3u) != 0u || g->transform_buf_offset > tbuf_req_len ||
        tbuf_req_len - g->transform_buf_offset < sizeof(MTLPackedFloat4x3)) {
      return false;
    }
  }

  return true;
}

bool kmtl_rt_validate_instance_buffer(const uint8_t *_Nullable inst_ptr,
                                      uint64_t inst_req_len,
                                      uint64_t inst_offset,
                                      uint32_t instance_count,
                                      uint32_t instance_stride,
                                      uint32_t instance_desc_type,
                                      uint32_t blas_count) {
  if (instance_count > KMTL_MAX_AS_INSTANCES || blas_count > KMTL_MAX_AS_BLAS_REFS) return false;
  uint32_t minStride = 0u;
  if (!kmtlInstanceDescLayout(instance_desc_type, NULL, &minStride)) return false;

  uint32_t stride = instance_stride ? instance_stride : minStride;
  if (stride < minStride || (stride & 3u) != 0u) return false;

  if (instance_count == 0u) return true;
  if (blas_count == 0u) return false;
  if ((inst_offset & 3u) != 0u || inst_offset > inst_req_len) return false;

  uint64_t avail = inst_req_len - inst_offset;
  if ((uint64_t)(instance_count - 1u) > (UINT64_MAX - minStride) / (uint64_t)stride) return false;
  uint64_t need = (uint64_t)(instance_count - 1u) * (uint64_t)stride + (uint64_t)minStride;
  if (need > avail) return false;

  if (inst_ptr != NULL) {
    const uint8_t *base = inst_ptr + inst_offset;
    for (uint32_t i = 0; i < instance_count; i++) {
      uint32_t asIdx = 0u;
      memcpy(&asIdx, base + (uint64_t)i * (uint64_t)stride + KMTL_RT_INST_AS_INDEX_OFF,
             sizeof(asIdx));
      if (asIdx >= blas_count) return false;
    }
  }
  return true;
}

API_AVAILABLE(macos(27.0))
static inline KidoMetalBufferSlot *_Nullable lookupClientBuffer(const kmtl_gfx_state_t *g,
                                                                uint64_t handle,
                                                                uint32_t clientId) {
  if (handle == 0u) return nil;
  kmtl_handle_entry_t *be = kmtl_ht_find(&g->fast_buffers, handle);
  if (!be || be->client_id != clientId || !be->obj) return nil;
  KidoMetalBufferSlot *slot = (__bridge KidoMetalBufferSlot *)be->obj;
  if (!slot || slot.destroyed || !slot.mtlBuffer) return nil;
  return slot;
}

API_AVAILABLE(macos(27.0))
static inline const uint8_t *_Nullable kmtlSlotCpuReadPtr(KidoMetalBufferSlot *slot) {
  if (!slot) return NULL;
  if (!slot.isPrivate && slot.hostPtr) return (const uint8_t *)slot.hostPtr;
  if (slot.mtlBuffer && slot.mtlBuffer.storageMode != MTLStorageModePrivate) {
    return (const uint8_t *)slot.mtlBuffer.contents;
  }
  return NULL;
}

API_AVAILABLE(macos(27.0))
static inline KidoMetalAccelStructEntry *_Nullable lookupClientAccelStruct(const kmtl_gfx_state_t *g,
                                                                           uint64_t handle,
                                                                           uint32_t clientId) {
  if (handle == 0u) return nil;
  kmtl_handle_entry_t *ae = kmtl_ht_find(&g->accel_structs, handle);
  if (!ae || ae->client_id != clientId || !ae->obj) return nil;
  return (__bridge KidoMetalAccelStructEntry *)ae->obj;
}

API_AVAILABLE(macos(27.0))
static BOOL effectiveAccelState(KidoMetalAccelStructEntry *entry,
                                NSMutableDictionary<NSNumber *, KidoMetalRTBuildUpdate *> *_Nullable pending,
                                uint32_t *outKind,
                                NSArray<id<MTLAccelerationStructure>> *_Nullable *_Nullable outBLASes) {
  KidoMetalRTBuildUpdate *upd = pending ? pending[@(entry.handle)] : nil;
  if (upd) {
    if (outKind) *outKind = upd.kind;
    if (outBLASes) *outBLASes = upd.instancedBLASes;
    return YES;
  }
  if (outKind) *outKind = entry.kind;
  if (outBLASes) *outBLASes = entry.instancedBLASes;
  return entry.built;
}

API_AVAILABLE(macos(27.0))
@implementation KidoMetalDevice (Raytracing)

- (nullable MTLAccelerationStructureDescriptor *)buildMTLAccelDescFromWire:(const struct kmtl_accel_build_desc *)desc
                                                                 extraPtr:(const uint8_t *_Nullable)extraPtr
                                                                 extraLen:(size_t)extraLen
                                                                 clientId:(uint32_t)clientId
                                                           requireBuffers:(BOOL)requireBuffers
                                                              dstASHandle:(uint64_t)dstASHandle
                                                           pendingUpdates:(NSMutableDictionary<NSNumber *, KidoMetalRTBuildUpdate *> *_Nullable)pendingUpdates
                                                                     pins:(kmtl_pin_list_t *_Nullable)pins
                                                                 overflow:(NSMutableSet<KidoMetalBufferSlot *> *_Nullable *_Nullable)overflowOut
                                                       outInstancedBLASes:(NSArray<id<MTLAccelerationStructure>> *_Nullable *_Nullable)outBLASes
                                                                badReason:(NSString *_Nonnull *_Nullable)badReasonOut {
  if (outBLASes) *outBLASes = nil;
  if (!desc) {
    if (badReasonOut) *badReasonOut = @"null acceleration structure descriptor";
    return nil;
  }

  if (desc->kind == KMTL_AS_KIND_BOTTOM) {
    if (desc->geometry_count == 0u || desc->geometry_count > KMTL_MAX_AS_GEOMETRIES) {
      if (badReasonOut) *badReasonOut = @"invalid BLAS geometry count";
      return nil;
    }
    size_t needExtra = (size_t)desc->geometry_count * sizeof(struct kmtl_accel_tri_geom);
    if (!extraPtr || extraLen < needExtra) {
      if (badReasonOut) *badReasonOut = @"truncated BLAS geometry array";
      return nil;
    }

    NSMutableArray<MTLAccelerationStructureGeometryDescriptor *> *geomDescs =
        [NSMutableArray arrayWithCapacity:desc->geometry_count];
    for (uint32_t i = 0; i < desc->geometry_count; i++) {
      struct kmtl_accel_tri_geom g;
      memcpy(&g, extraPtr + (size_t)i * sizeof(g), sizeof(g));

      KidoMetalBufferSlot *vSlot = nil;
      KidoMetalBufferSlot *iSlot = nil;
      KidoMetalBufferSlot *tSlot = nil;
      uint64_t vReqLen = 0u, iReqLen = 0u, tReqLen = 0u;

      if (requireBuffers) {
        vSlot = lookupClientBuffer(&self->_gfx, g.vertex_buf_handle, clientId);
        if (!vSlot) {
          if (badReasonOut) *badReasonOut = @"invalid BLAS vertex buffer handle";
          return nil;
        }
        vReqLen = vSlot.requestedLen;

        if (g.index_buf_handle != 0u) {
          iSlot = lookupClientBuffer(&self->_gfx, g.index_buf_handle, clientId);
          if (!iSlot) {
            if (badReasonOut) *badReasonOut = @"invalid BLAS index buffer handle";
            return nil;
          }
          iReqLen = iSlot.requestedLen;
        }
        if (g.transform_buf_handle != 0u) {
          tSlot = lookupClientBuffer(&self->_gfx, g.transform_buf_handle, clientId);
          if (!tSlot) {
            if (badReasonOut) *badReasonOut = @"invalid BLAS transform buffer handle";
            return nil;
          }
          tReqLen = tSlot.requestedLen;
        }
      }

      if (!kmtl_rt_validate_tri_geom_bounds(&g, requireBuffers ? true : false, vReqLen, iReqLen, tReqLen)) {
        if (badReasonOut) *badReasonOut = @"BLAS triangle geometry bounds or format invalid";
        return nil;
      }

      uint32_t fmtBytes = 0u;
      (void)kmtl_rt_vertex_format_bytes(g.vertex_format, &fmtBytes);
      uint32_t stride = g.vertex_stride ? g.vertex_stride : fmtBytes;

      MTLAccelerationStructureTriangleGeometryDescriptor *tg =
          [MTLAccelerationStructureTriangleGeometryDescriptor descriptor];
      tg.triangleCount = (NSUInteger)g.triangle_count;
      tg.vertexFormat = (MTLAttributeFormat)g.vertex_format;
      tg.vertexStride = (NSUInteger)stride;
      tg.indexType = (g.index_type == 0u) ? MTLIndexTypeUInt16 : MTLIndexTypeUInt32;
      tg.opaque = ((g.geom_flags & KMTL_AS_GEOM_FLAG_OPAQUE) != 0u);
      tg.allowDuplicateIntersectionFunctionInvocation =
          ((g.geom_flags & KMTL_AS_GEOM_FLAG_NO_DUPLICATE_ANY_HIT) == 0u);

      if (requireBuffers) {
        tg.vertexBuffer = vSlot.mtlBuffer;
        tg.vertexBufferOffset = (NSUInteger)g.vertex_buf_offset;
        if (pins && overflowOut) kmtl_pin_buffer(pins, overflowOut, vSlot);

        if (iSlot) {
          const uint8_t *idxCpuBase = kmtlSlotCpuReadPtr(iSlot);
          if (idxCpuBase) {
            uint64_t vAvail = vReqLen - g.vertex_buf_offset;
            uint64_t numVerts = 1ULL + (vAvail - fmtBytes) / (uint64_t)stride;
            uint64_t idxCount = (uint64_t)g.triangle_count * 3ULL;
            const uint8_t *iBase = idxCpuBase + g.index_buf_offset;
            if (g.index_type == 0u) {
              for (uint64_t k = 0; k < idxCount; k++) {
                uint16_t idx16 = 0u;
                memcpy(&idx16, iBase + k * 2ULL, sizeof(idx16));
                if ((uint64_t)idx16 >= numVerts) {
                  if (badReasonOut) *badReasonOut = @"BLAS uint16 index exceeds vertex buffer bounds";
                  return nil;
                }
              }
            } else {
              for (uint64_t k = 0; k < idxCount; k++) {
                uint32_t idx32 = 0u;
                memcpy(&idx32, iBase + k * 4ULL, sizeof(idx32));
                if ((uint64_t)idx32 >= numVerts) {
                  if (badReasonOut) *badReasonOut = @"BLAS uint32 index exceeds vertex buffer bounds";
                  return nil;
                }
              }
            }
          }
          tg.indexBuffer = iSlot.mtlBuffer;
          tg.indexBufferOffset = (NSUInteger)g.index_buf_offset;
          if (pins && overflowOut) kmtl_pin_buffer(pins, overflowOut, iSlot);
        }
        if (tSlot) {
          tg.transformationMatrixBuffer = tSlot.mtlBuffer;
          tg.transformationMatrixBufferOffset = (NSUInteger)g.transform_buf_offset;
          if (pins && overflowOut) kmtl_pin_buffer(pins, overflowOut, tSlot);
        }
      }
      [geomDescs addObject:tg];
    }

    MTLPrimitiveAccelerationStructureDescriptor *pdesc =
        [MTLPrimitiveAccelerationStructureDescriptor descriptor];
    pdesc.usage = kmtlMapAccelUsage(desc->usage_flags);
    pdesc.geometryDescriptors = geomDescs;
    return pdesc;
  }

  if (desc->kind == KMTL_AS_KIND_TOP) {
    if (desc->instance_count > KMTL_MAX_AS_INSTANCES) {
      if (badReasonOut) *badReasonOut = @"TLAS instance count exceeds limit";
      return nil;
    }
    MTLAccelerationStructureInstanceDescriptorType mtlInstType =
        MTLAccelerationStructureInstanceDescriptorTypeDefault;
    uint32_t minStride = 0u;
    if (!kmtlInstanceDescLayout(desc->instance_desc_type, &mtlInstType, &minStride)) {
      if (badReasonOut) *badReasonOut = @"unsupported TLAS instance descriptor type";
      return nil;
    }
    uint32_t stride = desc->instance_stride ? desc->instance_stride : minStride;
    if (stride < minStride || (stride & 3u) != 0u) {
      if (badReasonOut) *badReasonOut = @"invalid TLAS instance descriptor stride";
      return nil;
    }

    MTLInstanceAccelerationStructureDescriptor *idesc =
        [MTLInstanceAccelerationStructureDescriptor descriptor];
    idesc.usage = kmtlMapAccelUsage(desc->usage_flags);
    idesc.instanceCount = (NSUInteger)desc->instance_count;
    idesc.instanceDescriptorType = mtlInstType;
    idesc.instanceDescriptorStride = (NSUInteger)stride;

    if (requireBuffers) {
      if (desc->blas_count > KMTL_MAX_AS_BLAS_REFS) {
        if (badReasonOut) *badReasonOut = @"TLAS BLAS reference count exceeds limit";
        return nil;
      }
      size_t blasBytes = (size_t)desc->blas_count * sizeof(uint64_t);
      if (blasBytes > 0u && (!extraPtr || extraLen < blasBytes)) {
        if (badReasonOut) *badReasonOut = @"truncated TLAS BLAS handle list";
        return nil;
      }

      NSMutableArray<id<MTLAccelerationStructure>> *blasList =
          [NSMutableArray arrayWithCapacity:desc->blas_count];
      for (uint32_t i = 0; i < desc->blas_count; i++) {
        uint64_t bh = 0u;
        memcpy(&bh, extraPtr + (size_t)i * sizeof(uint64_t), sizeof(bh));
        if (bh == 0u || bh == dstASHandle) {
          if (badReasonOut) *badReasonOut = @"invalid or self-referencing BLAS handle in TLAS";
          return nil;
        }
        KidoMetalAccelStructEntry *be = lookupClientAccelStruct(&self->_gfx, bh, clientId);
        if (!be || !be.accelStruct) {
          if (badReasonOut) *badReasonOut = @"unknown BLAS handle in TLAS";
          return nil;
        }
        uint32_t effKind = KMTL_AS_KIND_GENERIC;
        BOOL effBuilt = effectiveAccelState(be, pendingUpdates, &effKind, NULL);
        if (!effBuilt || effKind != KMTL_AS_KIND_BOTTOM) {
          if (badReasonOut) *badReasonOut = @"TLAS references unbuilt or non-BLAS acceleration structure";
          return nil;
        }
        [blasList addObject:be.accelStruct];
      }

      if (desc->instance_count > 0u) {
        KidoMetalBufferSlot *instSlot = lookupClientBuffer(&self->_gfx, desc->instance_buf_handle, clientId);
        if (!instSlot) {
          if (badReasonOut) *badReasonOut = @"invalid TLAS instance descriptor buffer handle";
          return nil;
        }
        const uint8_t *hostInstPtr = kmtlSlotCpuReadPtr(instSlot);
        if (!kmtl_rt_validate_instance_buffer(hostInstPtr,
                                              instSlot.requestedLen,
                                              desc->instance_buf_offset,
                                              desc->instance_count,
                                              stride,
                                              desc->instance_desc_type,
                                              desc->blas_count)) {
          if (badReasonOut) *badReasonOut = @"TLAS instance descriptor buffer bounds or BLAS index invalid";
          return nil;
        }
        idesc.instanceDescriptorBuffer = instSlot.mtlBuffer;
        idesc.instanceDescriptorBufferOffset = (NSUInteger)desc->instance_buf_offset;
        if (pins && overflowOut) kmtl_pin_buffer(pins, overflowOut, instSlot);
      }

      idesc.instancedAccelerationStructures = blasList;
      if (outBLASes) *outBLASes = [blasList copy];
    }

    return idesc;
  }

  if (badReasonOut) *badReasonOut = @"unsupported acceleration structure kind";
  return nil;
}

- (BOOL)handleRaytracingOpcode:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  if (!kmtl_is_raytracing_opcode(req.opcode)) return NO;

  KidoMetalClientState *cs = self.clients[@(req.client_id)];
  if (!cs) {
    kmtl_reply_error_now(elem, KMTL_ERR_PERM, @"unknown client");
    return YES;
  }
  if (cs.removed) {
    kmtl_reply_error_now(elem, KMTL_ERR_DEV_REMOVED, @"GPU device removed");
    return YES;
  }
  id<MTLDevice> dev = cs.slotGpu ?: self.slotGPUs[@(cs.slotId)] ?: self.gpu;
  if (!dev) {
    kmtl_reply_error_now(elem, KMTL_ERR_DEV_REMOVED, @"GPU device unavailable");
    return YES;
  }
  if (!cs.allowRaytracing || ![dev supportsRaytracing]) {
    kmtl_reply_error_now(elem, KMTL_ERR_UNSUPP, @"hardware raytracing unsupported on this GPU");
    return YES;
  }

  switch (req.opcode) {
  case KMTL_OP_GET_ACCEL_BUILD_SIZES: {
    NSUInteger avail = elem.readBuffersAvailableByteCount;
    if (avail < sizeof(struct kmtl_accel_build_desc) || avail > KMTL_MAX_IN_PAYLOAD) {
      kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"invalid accel build size payload");
      return YES;
    }
    NSError *err = nil;
    NSData *payload = [elem readBytesWithExactLength:avail error:&err];
    if (!payload) {
      kmtl_reply_error_now(elem, KMTL_ERR_IO, err.localizedDescription);
      return YES;
    }
    struct kmtl_accel_build_desc desc;
    memcpy(&desc, payload.bytes, sizeof(desc));
    const uint8_t *extraPtr = (payload.length > sizeof(desc))
                                  ? ((const uint8_t *)payload.bytes + sizeof(desc))
                                  : NULL;
    size_t extraLen = payload.length - sizeof(desc);

    NSString *badReason = @"invalid acceleration structure descriptor";
    MTLAccelerationStructureDescriptor *mtlDesc =
        [self buildMTLAccelDescFromWire:&desc
                               extraPtr:extraPtr
                               extraLen:extraLen
                               clientId:req.client_id
                         requireBuffers:NO
                            dstASHandle:0u
                         pendingUpdates:nil
                                   pins:NULL
                               overflow:NULL
                     outInstancedBLASes:NULL
                              badReason:&badReason];
    if (!mtlDesc) {
      kmtl_reply_error_now(elem, KMTL_ERR_INVAL, badReason);
      return YES;
    }

    MTLAccelerationStructureSizes sizes = {0, 0, 0};
    @try {
      sizes = [dev accelerationStructureSizesWithDescriptor:mtlDesc];
    } @catch (NSException *ex) {
      kmtl_reply_error_now(elem, KMTL_ERR_INVAL, ex.reason ?: @"accelerationStructureSizesWithDescriptor rejected");
      return YES;
    }

    if (sizes.accelerationStructureSize == 0) {
      kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"acceleration structure size query returned zero");
      return YES;
    }

    struct kmtl_accel_sizes outSizes = {
      .acceleration_structure_size = (uint64_t)sizes.accelerationStructureSize,
      .build_scratch_size = (uint64_t)sizes.buildScratchBufferSize,
      .refit_scratch_size = (uint64_t)sizes.refitScratchBufferSize,
      .reserved = 0u,
    };
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    kmtl_reply_elem_now(elem, resp, &outSizes, (uint32_t)sizeof(outSizes));
    return YES;
  }

  case KMTL_OP_CREATE_ACCEL_STRUCT: {
    uint64_t reqSize = req.arg0;
    uint32_t kind = (uint32_t)req.arg1;
    uint64_t maxSize = KMTL_AS_MAX_SIZE_BYTES;
    if ((uint64_t)dev.maxBufferLength > 0u && (uint64_t)dev.maxBufferLength < maxSize) {
      maxSize = (uint64_t)dev.maxBufferLength;
    }
    if (reqSize == 0u || reqSize > maxSize || kind > KMTL_AS_KIND_GENERIC) {
      kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"invalid acceleration structure size or kind");
      return YES;
    }

    uint32_t maxPerClient = KMTL_MAX_ACCEL_STRUCTS_PER_CLIENT;
    uint32_t quotaCap = self.quotas.max_accel_structs_client;
    if (quotaCap > 0u && quotaCap < maxPerClient) {
      maxPerClient = quotaCap;
    }
    if (kmtl_ht_count_client(&self->_gfx.accel_structs, req.client_id) >= maxPerClient) {
      kmtl_reply_error_now(elem, KMTL_ERR_NOMEM, @"acceleration structure handle limit reached");
      return YES;
    }

    id<MTLAccelerationStructure> as = nil;
    @try {
      as = [dev newAccelerationStructureWithSize:(NSUInteger)reqSize];
    } @catch (NSException *ex) {
      kmtl_reply_error_now(elem, KMTL_ERR_INVAL, ex.reason ?: @"newAccelerationStructureWithSize rejected");
      return YES;
    }
    if (!as) {
      kmtl_reply_error_now(elem, KMTL_ERR_NOMEM, @"failed to allocate acceleration structure");
      return YES;
    }

    uint64_t h = self.nextHandle++;
    uint64_t allocSize = (as.size > 0) ? (uint64_t)as.size : reqSize;
    KidoMetalAccelStructEntry *entry = [KidoMetalAccelStructEntry new];
    entry.handle = h;
    entry.clientId = req.client_id;
    entry.kind = kind;
    entry.size = allocSize;
    entry.built = NO;
    entry.accelStruct = as;

    kmtl_handle_entry_t htEntry = {
      .handle = h,
      .client_id = req.client_id,
      .flags = kind,
      .obj = (__bridge_retained void *)entry,
      .aux0 = allocSize,
      .aux1 = (uint64_t)(uintptr_t)(__bridge void *)as,
    };
    if (!kmtl_ht_insert(&self->_gfx.accel_structs, htEntry)) {
      CFRelease(htEntry.obj);
      kmtl_reply_error_now(elem, KMTL_ERR_NOMEM, @"acceleration structure table insert failed");
      return YES;
    }

    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.handle = h;
    resp.arg0 = (uint64_t)as.gpuResourceID._impl;
    resp.arg1 = allocSize;
    kmtl_reply_elem_now(elem, resp, NULL, 0);
    return YES;
  }

  case KMTL_OP_DESTROY_ACCEL_STRUCT: {
    if (!kmtl_ht_remove(&self->_gfx.accel_structs, req.handle, req.client_id)) {
      kmtl_reply_error_now(elem, KMTL_ERR_INVALID_HANDLE, @"unknown acceleration structure handle");
      return YES;
    }
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    kmtl_reply_elem_now(elem, resp, NULL, 0);
    return YES;
  }

  default:
    return NO;
  }
}

- (BOOL)execRaytracingCommand:(struct kmtl_cmd_hdr)hdr
                       record:(const uint8_t *)rec
                     clientId:(uint32_t)clientId
                       device:(id<MTLDevice>)dev
              allowRaytracing:(BOOL)allowRaytracing
                commandBuffer:(id<MTLCommandBuffer>)cb
               computeEncoder:(id<MTLComputeCommandEncoder> _Nullable)compEnc
                  blitEncoder:(id<MTLBlitCommandEncoder> _Nullable)blitEnc
                renderEncoder:(id<MTLRenderCommandEncoder> _Nullable)renderEnc
                 boundBuffers:(KidoMetalBufferSlot *__strong _Nullable *_Nonnull)boundBuffers
                     accelEnc:(id<MTLAccelerationStructureCommandEncoder> _Nullable *_Nonnull)accelEncOut
                      rtState:(kmtl_rt_enc_state_t *)rtState
               pendingUpdates:(NSMutableDictionary<NSNumber *, KidoMetalRTBuildUpdate *> *_Nullable *_Nonnull)updatesOut
                         pins:(kmtl_pin_list_t *)pins
                     overflow:(NSMutableSet<KidoMetalBufferSlot *> *_Nullable *_Nonnull)overflowOut
                    badStatus:(int32_t *)badStatusOut
                    badReason:(NSString *_Nonnull *_Nonnull)badReasonOut {
  if (!allowRaytracing || ![dev supportsRaytracing]) {
    if (badStatusOut) *badStatusOut = KMTL_ERR_UNSUPP;
    *badReasonOut = @"hardware raytracing unsupported on this GPU";
    return NO;
  }

  switch (hdr.op) {
  case KMTL_CMD_BEGIN_ACCEL_STRUCT: {
    if (compEnc || blitEnc || renderEnc || *accelEncOut) {
      *badReasonOut = @"cannot begin acceleration structure encoder while another encoder is active";
      return NO;
    }
    id<MTLAccelerationStructureCommandEncoder> enc = [cb accelerationStructureCommandEncoder];
    if (!enc) {
      *badReasonOut = @"accelerationStructureCommandEncoder failed";
      return NO;
    }
    *accelEncOut = enc;
    rtState->accel_enc = enc;
    return YES;
  }

  case KMTL_CMD_BUILD_ACCEL_STRUCT: {
    id<MTLAccelerationStructureCommandEncoder> enc = *accelEncOut;
    if (!enc || hdr.size < sizeof(struct kmtl_cmd_build_accel_struct)) {
      *badReasonOut = @"invalid BUILD_ACCEL_STRUCT command or inactive encoder";
      return NO;
    }
    struct kmtl_cmd_build_accel_struct cmd;
    memcpy(&cmd, rec, sizeof(cmd));

    KidoMetalAccelStructEntry *dstEntry = lookupClientAccelStruct(&self->_gfx, cmd.dst_as_handle, clientId);
    if (!dstEntry || !dstEntry.accelStruct) {
      *badReasonOut = @"unknown destination acceleration structure handle";
      return NO;
    }

    KidoMetalBufferSlot *scratchSlot = lookupClientBuffer(&self->_gfx, cmd.scratch_buf_handle, clientId);
    if (!scratchSlot) {
      *badReasonOut = @"invalid acceleration structure scratch buffer handle";
      return NO;
    }
    if ((cmd.scratch_buf_offset & 3u) != 0u || cmd.scratch_buf_offset > scratchSlot.requestedLen) {
      *badReasonOut = @"acceleration structure scratch buffer offset out of bounds";
      return NO;
    }

    const uint8_t *extraPtr = (hdr.size > sizeof(cmd)) ? (rec + sizeof(cmd)) : NULL;
    size_t extraLen = hdr.size - sizeof(cmd);
    NSArray<id<MTLAccelerationStructure>> *instBLASes = nil;
    NSString *descReason = @"invalid acceleration structure build descriptor";
    MTLAccelerationStructureDescriptor *mtlDesc =
        [self buildMTLAccelDescFromWire:&cmd.desc
                               extraPtr:extraPtr
                               extraLen:extraLen
                               clientId:clientId
                         requireBuffers:YES
                            dstASHandle:cmd.dst_as_handle
                         pendingUpdates:*updatesOut
                                   pins:pins
                               overflow:overflowOut
                     outInstancedBLASes:&instBLASes
                              badReason:&descReason];
    if (!mtlDesc) {
      *badReasonOut = descReason;
      return NO;
    }

    MTLAccelerationStructureSizes need = [dev accelerationStructureSizesWithDescriptor:mtlDesc];
    if (need.accelerationStructureSize == 0 || need.accelerationStructureSize > dstEntry.size) {
      *badReasonOut = @"destination acceleration structure too small for build descriptor";
      return NO;
    }
    if (need.buildScratchBufferSize > scratchSlot.requestedLen - cmd.scratch_buf_offset) {
      *badReasonOut = @"scratch buffer too small for acceleration structure build";
      return NO;
    }

    kmtl_pin_buffer(pins, overflowOut, scratchSlot);
    [enc buildAccelerationStructure:dstEntry.accelStruct
                         descriptor:mtlDesc
                      scratchBuffer:scratchSlot.mtlBuffer
                scratchBufferOffset:(NSUInteger)cmd.scratch_buf_offset];

    if (!*updatesOut) {
      *updatesOut = [NSMutableDictionary dictionary];
      rtState->pending_updates = *updatesOut;
    }
    KidoMetalRTBuildUpdate *upd = [KidoMetalRTBuildUpdate new];
    upd.entry = dstEntry;
    upd.kind = cmd.desc.kind;
    upd.instancedBLASes = (cmd.desc.kind == KMTL_AS_KIND_TOP) ? instBLASes : nil;
    (*updatesOut)[@(dstEntry.handle)] = upd;
    return YES;
  }

  case KMTL_CMD_SET_COMPUTE_ACCEL_STRUCT: {
    if (!compEnc || hdr.size < sizeof(struct kmtl_cmd_set_accel_struct)) {
      *badReasonOut = @"invalid SET_COMPUTE_ACCEL_STRUCT command or inactive compute encoder";
      return NO;
    }
    struct kmtl_cmd_set_accel_struct cmd;
    memcpy(&cmd, rec, sizeof(cmd));
    if (cmd.index >= KMTL_MAX_BUFFER_SLOTS) {
      *badReasonOut = @"compute acceleration structure buffer slot out of bounds";
      return NO;
    }

    boundBuffers[cmd.index] = nil;
    if (cmd.as_handle == 0u) {
      [compEnc setAccelerationStructure:nil atBufferIndex:(NSUInteger)cmd.index];
      return YES;
    }

    KidoMetalAccelStructEntry *entry = lookupClientAccelStruct(&self->_gfx, cmd.as_handle, clientId);
    if (!entry || !entry.accelStruct) {
      *badReasonOut = @"unknown acceleration structure handle for compute binding";
      return NO;
    }

    NSArray<id<MTLAccelerationStructure>> *instBLASes = nil;
    BOOL effBuilt = effectiveAccelState(entry, *updatesOut, NULL, &instBLASes);
    if (!effBuilt) {
      *badReasonOut = @"cannot bind unbuilt acceleration structure";
      return NO;
    }

    [compEnc setAccelerationStructure:entry.accelStruct atBufferIndex:(NSUInteger)cmd.index];
    [compEnc useResource:entry.accelStruct usage:MTLResourceUsageRead];
    if (instBLASes.count > 0) {
      NSUInteger cnt = instBLASes.count;
      if (cnt <= KMTL_RT_RESIDENCY_STACK_CAP) {
        id<MTLResource> __unsafe_unretained stackRefs[KMTL_RT_RESIDENCY_STACK_CAP];
        for (NSUInteger i = 0; i < cnt; i++) {
          stackRefs[i] = instBLASes[i];
        }
        [compEnc useResources:stackRefs count:cnt usage:MTLResourceUsageRead];
      } else {
        id<MTLResource> __unsafe_unretained *heapRefs =
            (id<MTLResource> __unsafe_unretained *)calloc(cnt, sizeof(id<MTLResource>));
        if (!heapRefs) {
          if (badStatusOut) *badStatusOut = KMTL_ERR_NOMEM;
          *badReasonOut = @"out of memory binding instanced BLAS residency list";
          return NO;
        }
        for (NSUInteger i = 0; i < cnt; i++) {
          heapRefs[i] = instBLASes[i];
        }
        [compEnc useResources:heapRefs count:cnt usage:MTLResourceUsageRead];
        free(heapRefs);
      }
    }
    return YES;
  }

  default:
    return NO;
  }
}

- (void)commitRaytracingBuildUpdates:(NSMutableDictionary<NSNumber *, KidoMetalRTBuildUpdate *> *_Nullable)updates {
  if (!updates || updates.count == 0) return;
  for (NSNumber *key in updates) {
    KidoMetalRTBuildUpdate *upd = updates[key];
    upd.entry.kind = upd.kind;
    upd.entry.built = YES;
    upd.entry.instancedBLASes = upd.instancedBLASes;
  }
}

@end

#endif
