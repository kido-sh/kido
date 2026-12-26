/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#import "metal.h"

#if defined(__MAC_27_0)

#import "kmtl_proto.h"
#import "metal_graphics.h"
#import <Metal/Metal.h>

NS_ASSUME_NONNULL_BEGIN

#define KMTL_AS_MAX_SIZE_BYTES (256ULL << 20)

static inline bool kmtl_is_raytracing_opcode(uint32_t opcode) {
  return opcode >= KMTL_OP_GET_ACCEL_BUILD_SIZES && opcode <= KMTL_OP_DESTROY_ACCEL_STRUCT;
}

static inline bool kmtl_is_raytracing_cmd_op(uint16_t op) {
  return op >= KMTL_CMD_BEGIN_ACCEL_STRUCT && op <= KMTL_CMD_SET_COMPUTE_ACCEL_STRUCT;
}

@interface KidoMetalAccelStructEntry : NSObject
@property (nonatomic) uint64_t handle;
@property (nonatomic) uint32_t clientId;
@property (nonatomic) uint32_t kind;
@property (nonatomic) uint64_t size;
@property (nonatomic) BOOL built;
@property (nonatomic, strong) id<MTLAccelerationStructure> accelStruct;
@property (nonatomic, copy, nullable) NSArray<id<MTLAccelerationStructure>> *instancedBLASes;
@end

/*
 * Transactional per-command-buffer raytracing state. Build metadata mutations are
 * staged here during command stream decoding and committed to live entries only after
 * the entire command buffer validates cleanly.
 */
@interface KidoMetalRTBuildUpdate : NSObject
@property (nonatomic, strong) KidoMetalAccelStructEntry *entry;
@property (nonatomic) uint32_t kind;
@property (nonatomic, copy, nullable) NSArray<id<MTLAccelerationStructure>> *instancedBLASes;
@end

typedef struct {
  id<MTLAccelerationStructureCommandEncoder> __unsafe_unretained _Nullable accel_enc;
  NSMutableDictionary<NSNumber *, KidoMetalRTBuildUpdate *> *__unsafe_unretained _Nullable pending_updates;
} kmtl_rt_enc_state_t;

/* Pure validation helpers exposed for direct unit testing. */
bool kmtl_rt_vertex_format_bytes(uint32_t mtl_fmt, uint32_t *out_bytes);
bool kmtl_rt_validate_tri_geom_bounds(const struct kmtl_accel_tri_geom *g,
                                      bool require_buffers,
                                      uint64_t vbuf_req_len,
                                      uint64_t ibuf_req_len,
                                      uint64_t tbuf_req_len);
bool kmtl_rt_validate_instance_buffer(const uint8_t *_Nullable inst_ptr,
                                      uint64_t inst_req_len,
                                      uint64_t inst_offset,
                                      uint32_t instance_count,
                                      uint32_t instance_stride,
                                      uint32_t instance_desc_type,
                                      uint32_t blas_count);

API_AVAILABLE(macos(27.0))
@interface KidoMetalDevice (Raytracing)
- (BOOL)handleRaytracingOpcode:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem;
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
                    badReason:(NSString *_Nonnull *_Nonnull)badReasonOut;
- (void)commitRaytracingBuildUpdates:(NSMutableDictionary<NSNumber *, KidoMetalRTBuildUpdate *> *_Nullable)updates;
@end

NS_ASSUME_NONNULL_END

#endif
