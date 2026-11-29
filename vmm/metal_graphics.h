/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#import "metal.h"

#if defined(__MAC_27_0)

#import "kmtl_gfx_table.h"
#import "kmtl_hotplug.h"
#import "kmtl_proto.h"
#import "kmtl_shm.h"
#import "kmtl_surface.h"
#import "kmtl_trace.h"
#import "metal_checkpoint.h"
#import <Metal/Metal.h>
#include <os/lock.h>
#include <stdatomic.h>

NS_ASSUME_NONNULL_BEGIN

#define KMTL_TEX_ENTRY_FLAG_SWAPCHAIN (1u << 16)

@class KidoIOSurfaceRegistry;

enum {
  KMTL_MAX_CLIENTS = 256,
  KMTL_MAX_INFLIGHT_CMDS_PER_QUEUE = 256,
  KMTL_MAX_GLOBAL_INFLIGHT_CMDS = 1024,
  KMTL_MAX_ACTIVE_COMPILES = 64,
  KMTL_MAX_QUEUE_WAITERS = 64,
  KMTL_MAX_QUEUE_ERRORS = 64,
  KMTL_MAX_FUNC_CONST_INDEX = 65535,
  KMTL_PIN_STACK_CAP = 64,
};

typedef struct {
  uint64_t seq;
  uint64_t gpuStartNs;
  uint64_t gpuEndNs;
} kmtl_seq_timing_t;

API_AVAILABLE(macos(27.0))
@interface KidoMetalPendingElem : NSObject
@property (nonatomic, strong, nullable) VZVirtioQueueElement *elem;
@property (nonatomic) uint64_t generation;
@property (nonatomic) uint32_t clientId;
@property (nonatomic) uint64_t sessionToken;
@property (nonatomic) BOOL done;
@end

@interface KidoMetalCompletionPage : NSObject {
@public
  void *_Nullable _hostPtr;
  uint64_t _shmOffset;
  uint64_t _len;
  uint32_t _slotCount;
  uint64_t _usedMask;
  uint32_t _slotGen[KMTL_MAX_COMPLETION_SLOTS];
}
@property (nonatomic) uint32_t clientId;
@property (nonatomic) BOOL destroyed;
@property (nonatomic) BOOL unmapping;
@property (nonatomic) BOOL quarantined;
@property (nonatomic, strong, nullable) NSMutableArray<dispatch_group_t> *releaseGroups;
@end

API_AVAILABLE(macos(27.0))
@interface KidoMetalClientState : NSObject
@property (nonatomic) uint32_t clientId;
@property (nonatomic) uint32_t slotId;
@property (nonatomic) uint32_t slotGeneration;
@property (nonatomic) BOOL removed;
@property (nonatomic) BOOL allowGraphics;
@property (nonatomic) BOOL allowDisplay;
@property (nonatomic, strong, nullable) id<MTLDevice> slotGpu;
@property (nonatomic) uint64_t sessionToken;
@property (nonatomic) NSUInteger pendingBuffers;
@property (nonatomic) NSUInteger pendingLibraries;
@property (nonatomic) NSUInteger pendingFunctions;
@property (nonatomic) NSUInteger pendingPipelines;
@property (nonatomic) NSUInteger pendingRenderPipelines;
@property (nonatomic, strong) dispatch_group_t pendingMapsGroup;
@property (nonatomic, strong) dispatch_group_t pendingPresentsGroup;
@property (nonatomic, strong, nullable) KidoMetalCompletionPage *compPage;
@property (nonatomic) BOOL compPageMapping;
@property (nonatomic, strong, nullable) NSMutableArray<KidoMetalPendingElem *> *pendingCompElems;
@end

@interface KidoMetalBufferSlot : NSObject
@property (nonatomic) uint64_t handle;
@property (nonatomic) uint32_t clientId;
@property (nonatomic) uint32_t slotId;
@property (nonatomic) BOOL isPrivate;
@property (nonatomic) uint64_t shmOffset;
@property (nonatomic) uint64_t alignedLen;
@property (nonatomic) uint64_t requestedLen;
@property (nonatomic) uint64_t resourceOptions;
@property (nonatomic, nullable) void *hostPtr;
@property (nonatomic, strong, nullable) id<MTLBuffer> mtlBuffer;
@property (nonatomic) uint64_t inFlightRefs;
@property (nonatomic) BOOL destroyed;
@property (nonatomic) BOOL unmapping;
@property (nonatomic) BOOL quarantined;
@property (nonatomic, strong, nullable) NSMutableArray<dispatch_group_t> *releaseGroups;
@end

API_AVAILABLE(macos(27.0))
@interface KidoMetalQueueWaiter : NSObject
@property (nonatomic) uint64_t targetSeq;
@property (nonatomic, strong) KidoMetalPendingElem *pending;
@end

API_AVAILABLE(macos(27.0))
@interface KidoMetalQueueState : NSObject {
@public
  kmtl_seq_timing_t timings[64];
  os_unfair_lock _completionLock;
  uint64_t _fastSubmittedSeq;
  uint64_t _fastCompletedSeq;
  uint64_t _fastErrorSeq;
  uint64_t _fastDoneBits[4];
  uint64_t _devDoneBits[4];
  uint32_t _inFlightCount;
  struct kmtl_queue_completion *_Nullable _compSlot;
}
@property (nonatomic, strong) id<MTLCommandQueue> queue;
@property (nonatomic, strong, nullable) KidoMetalCompletionPage *compPage;
@property (nonatomic) uint32_t compSlotIndex;
@property (nonatomic) uint32_t compGeneration;
@property (nonatomic) uint64_t submittedSeq;
@property (nonatomic) uint64_t completedSeq;
@property (nonatomic) uint64_t lastGpuStartNs;
@property (nonatomic) uint64_t lastGpuEndNs;
@property (nonatomic, strong) NSMutableDictionary<NSNumber *, NSString *> *errors;
@property (nonatomic, strong) NSMutableArray<KidoMetalQueueWaiter *> *waiters;
@property (nonatomic, strong) NSMutableSet<KidoMetalPendingElem *> *commitWaiters;
- (instancetype)initWithQueue:(id<MTLCommandQueue>)queue;
@end

@interface KidoMetalObjEntry : NSObject
@property (nonatomic) uint64_t handle;
@property (nonatomic) uint32_t clientId;
@property (nonatomic, strong) id obj;
@property (nonatomic, copy, nullable) NSString *debugName;
@property (nonatomic, strong, nullable) id journal;
@end

typedef struct {
  kmtl_handle_table_t textures;
  kmtl_handle_table_t samplers;
  kmtl_handle_table_t depth_stencils;
  kmtl_handle_table_t render_pipelines;
  kmtl_handle_table_t fast_buffers;
  kmtl_handle_table_t fast_clients;
  kmtl_handle_table_t fast_queues;
  kmtl_handle_table_t fast_pipelines;
} kmtl_gfx_state_t;

typedef struct {
  KidoMetalBufferSlot *__unsafe_unretained _Nullable stack[KMTL_PIN_STACK_CAP];
  size_t stack_count;
  NSMutableSet<KidoMetalBufferSlot *> *__unsafe_unretained _Nullable overflow;
} kmtl_pin_list_t;

static inline void kmtl_pin_buffer(kmtl_pin_list_t *pl,
                                   NSMutableSet<KidoMetalBufferSlot *> *_Nullable *_Nonnull overflowOut,
                                   KidoMetalBufferSlot *slot) {
  for (size_t i = 0; i < pl->stack_count; i++) {
    if (pl->stack[i] == slot) return;
  }
  if (pl->stack_count < KMTL_PIN_STACK_CAP) {
    pl->stack[pl->stack_count++] = slot;
    return;
  }
  if (!*overflowOut) {
    *overflowOut = [NSMutableSet set];
    pl->overflow = *overflowOut;
  }
  [*overflowOut addObject:slot];
}

typedef struct {
  id<MTLRenderCommandEncoder> __unsafe_unretained _Nullable render_enc;
  id<MTLRenderPipelineState> __unsafe_unretained _Nullable current_render_pso;
  KidoMetalBufferSlot *__unsafe_unretained _Nullable vtx_bufs[KMTL_MAX_BUFFER_SLOTS];
  KidoMetalBufferSlot *__unsafe_unretained _Nullable frag_bufs[KMTL_MAX_BUFFER_SLOTS];
} kmtl_gfx_enc_state_t;

API_AVAILABLE(macos(27.0))
@interface KidoMetalDevice () {
@public
  kmtl_shm_alloc_t _shmAlloc;
  kmtl_hotplug_mgr_t _hotplug;
  kmtl_tracer_t *_tracer;
  kmtl_gfx_state_t _gfx;
  kmtl_surface_table_t _surfaces;
  BOOL _surfacesInitialized;
  BOOL _loggedDriverReady;
  atomic_uint _activeDeviceCount;
}
@property (nonatomic, strong, nullable) id<MTLDevice> gpu;
@property (nonatomic, strong, nullable) KidoMetalDisplay *display;
@property (nonatomic, strong) NSMutableDictionary<NSNumber *, id<MTLDevice>> *slotGPUs;
@property (nonatomic, strong) dispatch_queue_t deviceQueue;
@property (nonatomic, strong) dispatch_group_t inFlightGroup;
@property (nonatomic, strong, nullable) VZCustomVirtioDevice *virtioDevice;
@property (nonatomic, strong, nullable) VZVirtioSharedMemoryRegion *shmRegion;
@property (nonatomic) uint32_t hostPageSize;
@property (nonatomic) uint64_t memoryLimitBytes;
@property (nonatomic) uint64_t usedBytes;
@property (nonatomic) uint64_t nextHandle;
@property (nonatomic) uint64_t nextSessionToken;
@property (nonatomic) uint64_t deviceGeneration;
@property (nonatomic) NSUInteger globalInFlightCmds;
@property (nonatomic) NSUInteger activeCompiles;
@property (nonatomic) BOOL stopped;
@property (nonatomic) BOOL vmStopped;
@property (nonatomic) BOOL paused;
@property (nonatomic) int shmBackingFD;
@property (nonatomic, copy, nullable) NSString *shmBackingPath;
@property (nonatomic, copy, nullable) NSString *cacheDir;
@property (nonatomic, strong) NSMutableDictionary<NSNumber *, KidoMetalClientState *> *clients;
@property (nonatomic, strong) NSMutableSet<KidoMetalPendingElem *> *pendingElems;
@property (nonatomic, strong) NSMutableDictionary<NSNumber *, KidoMetalBufferSlot *> *buffers;
@property (nonatomic, strong) NSMutableSet<KidoMetalBufferSlot *> *drainingBuffers;
@property (nonatomic, strong) NSMutableSet<KidoMetalCompletionPage *> *drainingCompPages;
@property (nonatomic, strong) NSMutableDictionary<NSNumber *, KidoMetalObjEntry *> *libraries;
@property (nonatomic, strong) NSMutableDictionary<NSNumber *, KidoMetalObjEntry *> *functions;
@property (nonatomic, strong) NSMutableDictionary<NSNumber *, KidoMetalObjEntry *> *pipelines;
@property (nonatomic, strong) NSMutableDictionary<NSNumber *, KidoMetalObjEntry *> *queues;
@property (nonatomic, strong) NSMutableDictionary<NSNumber *, KidoMetalTexJournal *> *textureJournals;
@property (nonatomic, strong) NSMutableDictionary<NSNumber *, NSData *> *samplerJournals;
@property (nonatomic, strong) NSMutableDictionary<NSNumber *, NSData *> *depthStencilJournals;
@property (nonatomic, strong) NSMutableDictionary<NSNumber *, KidoMetalRenderPSOJournal *> *renderPSOJournals;
@property (nonatomic, strong) NSMutableDictionary<NSNumber *, KidoMetalEventEntry *> *events;
@property (nonatomic, strong) KidoIOSurfaceRegistry *iosurfaceRegistry;

- (KidoMetalPendingElem *)trackPendingElem:(VZVirtioQueueElement *)elem
                                  clientId:(uint32_t)clientId
                              sessionToken:(uint64_t)token;
- (void)completePendingElem:(KidoMetalPendingElem *)pe
                       resp:(struct kmtl_resp_hdr)resp
                      extra:(const void *_Nullable)extra
                   extraLen:(uint32_t)extraLen;
- (void)failPendingElem:(KidoMetalPendingElem *)pe status:(int32_t)status message:(NSString *_Nullable)msg;
- (BOOL)isSessionValid:(uint32_t)clientId token:(uint64_t)token generation:(uint64_t)gen;
@end

/* Shared reply and host-GPU helpers implemented in metal.m. */
API_AVAILABLE(macos(27.0))
uint32_t kmtl_max_extra_bytes(VZVirtioQueueElement *elem);
API_AVAILABLE(macos(27.0))
void kmtl_reply_elem_now(VZVirtioQueueElement *elem,
                         struct kmtl_resp_hdr resp,
                         const void *_Nullable extra,
                         uint32_t extraLen);
API_AVAILABLE(macos(27.0))
void kmtl_reply_error_now(VZVirtioQueueElement *elem, int32_t status, NSString *_Nullable msg);
API_AVAILABLE(macos(27.0))
id<MTLDevice> _Nullable kmtl_resolve_host_gpu_for_spec(NSString *spec);

typedef struct {
  uint32_t block_w;
  uint32_t block_h;
  uint32_t block_bytes;
} kmtl_pixfmt_info_t;

bool kmtl_pixel_format_layout(uint32_t fmt, kmtl_pixfmt_info_t *out);
API_AVAILABLE(macos(27.0))
MTLTextureDescriptor *_Nullable kmtl_build_mtl_texture_desc(id<MTLDevice> dev,
                                                            const struct kmtl_texture_desc *td);
API_AVAILABLE(macos(27.0))
MTLSamplerDescriptor *_Nullable kmtl_build_mtl_sampler_desc(const struct kmtl_sampler_desc *sd);
API_AVAILABLE(macos(27.0))
MTLDepthStencilDescriptor *_Nullable kmtl_build_mtl_depth_stencil_desc(const struct kmtl_depth_stencil_desc *dsd);
API_AVAILABLE(macos(27.0))
MTLRenderPipelineDescriptor *_Nullable kmtl_build_mtl_render_pso_desc(id<MTLDevice> dev,
                                                                      id<MTLFunction> vtxFn,
                                                                      id<MTLFunction> _Nullable fragFn,
                                                                      NSData *payload,
                                                                      NSString *_Nullable *_Nullable errOut);

/* Graphics state lifecycle (implemented in metal_graphics.m). */
bool kmtl_gfx_init(kmtl_gfx_state_t *g);
void kmtl_gfx_destroy(kmtl_gfx_state_t *g);
void kmtl_gfx_clear_all(kmtl_gfx_state_t *g);
void kmtl_gfx_close_client(kmtl_gfx_state_t *g, uint32_t client_id);
void kmtl_gfx_register_buffer(kmtl_gfx_state_t *g,
                              uint64_t handle,
                              uint32_t client_id,
                              KidoMetalBufferSlot *slot);
void kmtl_gfx_unregister_buffer(kmtl_gfx_state_t *g, uint64_t handle);
API_AVAILABLE(macos(27.0))
void kmtl_gfx_register_client(kmtl_gfx_state_t *g, uint32_t client_id, KidoMetalClientState *cs);
void kmtl_gfx_unregister_client(kmtl_gfx_state_t *g, uint32_t client_id);
API_AVAILABLE(macos(27.0))
void kmtl_gfx_register_queue(kmtl_gfx_state_t *g,
                             uint64_t handle,
                             uint32_t client_id,
                             KidoMetalQueueState *qs);
void kmtl_gfx_unregister_queue(kmtl_gfx_state_t *g, uint64_t handle);
void kmtl_gfx_register_pipeline(kmtl_gfx_state_t *g,
                                uint64_t handle,
                                uint32_t client_id,
                                KidoMetalObjEntry *entry,
                                id<MTLComputePipelineState> pso);
void kmtl_gfx_unregister_pipeline(kmtl_gfx_state_t *g, uint64_t handle);

API_AVAILABLE(macos(27.0))
@interface KidoMetalDevice (Graphics)
- (BOOL)handleGraphicsOpcode:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem;
- (BOOL)execGraphicsCommand:(struct kmtl_cmd_hdr)hdr
                     record:(const uint8_t *)rec
                   clientId:(uint32_t)clientId
              commandBuffer:(id<MTLCommandBuffer>)cb
             computeEncoder:(id<MTLComputeCommandEncoder> _Nullable)compEnc
                blitEncoder:(id<MTLBlitCommandEncoder> _Nullable)blitEnc
              renderEncoder:(id<MTLRenderCommandEncoder> _Nullable *_Nonnull)renderEncOut
                   encState:(kmtl_gfx_enc_state_t *)encState
                       pins:(kmtl_pin_list_t *)pins
                   overflow:(NSMutableSet<KidoMetalBufferSlot *> *_Nullable *_Nonnull)overflowOut
                    traceCB:(kmtl_trace_cb_t *_Nullable)traceCB
                  badReason:(NSString *_Nonnull *_Nonnull)badReasonOut;
@end

NS_ASSUME_NONNULL_END

#endif
