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
  KMTL_MAX_QUEUE_ERRORS = 64,
  KMTL_MAX_FUNC_CONST_INDEX = 65535,
  KMTL_PIN_STACK_CAP = 64,
  KMTL_DEF_COMPILES_MIN = 16,
  KMTL_DEF_COMPILES_MULT = 4,
  KMTL_DONE_INLINE_WORDS = 4,
  KMTL_DONE_INLINE_BITS = KMTL_DONE_INLINE_WORDS * 64,
  KMTL_DONE_MAX_WORDS = (1u << 20),
};

/*
 * Hybrid fast-path + dynamic completion tracker for arbitrary in-flight CB depth.
 * Keeps a 256-bit inline bitset for zero-allocation fast-path operation and seamlessly
 * promotes to a power-of-2 heap ring bitset when out-of-order delta exceeds 256.
 */
typedef struct {
  uint64_t inline_bits[KMTL_DONE_INLINE_WORDS];
  uint64_t *_Nullable heap_bits;
  uint32_t heap_words;
  uint32_t pending_bits;
} kmtl_done_tracker_t;

static inline void kmtl_done_init(kmtl_done_tracker_t *t) {
  memset(t, 0, sizeof(*t));
}

static inline void kmtl_done_destroy(kmtl_done_tracker_t *t) {
  if (!t) return;
  free(t->heap_bits);
  memset(t, 0, sizeof(*t));
}

static inline uint64_t kmtl_done_cap_bits(const kmtl_done_tracker_t *t) {
  return t->heap_bits ? ((uint64_t)t->heap_words * 64ULL) : (uint64_t)KMTL_DONE_INLINE_BITS;
}

static inline bool kmtl_done_ensure_cap(kmtl_done_tracker_t *t, uint64_t completed_seq, uint64_t target_seq) {
  if (target_seq <= completed_seq) return true;
  uint64_t delta = target_seq - completed_seq;
  if (delta <= kmtl_done_cap_bits(t)) return true;

  uint32_t old_words = t->heap_bits ? t->heap_words : (uint32_t)KMTL_DONE_INLINE_WORDS;
  uint32_t new_words = old_words;
  while ((uint64_t)new_words * 64ULL < delta) {
    if (new_words >= (uint32_t)KMTL_DONE_MAX_WORDS) return false;
    new_words <<= 1;
  }
  uint64_t *nb = (uint64_t *)calloc(new_words, sizeof(uint64_t));
  if (!nb) return false;

  if (t->pending_bits > 0) {
    const uint64_t *old_bits = t->heap_bits ? t->heap_bits : t->inline_bits;
    uint64_t old_cap = (uint64_t)old_words * 64ULL;
    uint64_t old_mask = old_cap - 1ULL;
    uint64_t lo = completed_seq + 1ULL;
    uint64_t rem = lo & old_mask;
    uint32_t new_word_mask = new_words - 1u;

    for (uint32_t wi = 0; wi < old_words; wi++) {
      uint64_t w = old_bits[wi];
      while (w != 0) {
        uint32_t b = (uint32_t)__builtin_ctzll(w);
        w &= (w - 1ULL);
        uint64_t pos = ((uint64_t)wi << 6) | (uint64_t)b;
        uint64_t off = (pos - rem) & old_mask;
        uint64_t s = lo + off;
        nb[(s >> 6) & new_word_mask] |= (1ULL << (s & 63u));
      }
    }
  }
  free(t->heap_bits);
  memset(t->inline_bits, 0, sizeof(t->inline_bits));
  t->heap_bits = nb;
  t->heap_words = new_words;
  return true;
}

static inline void kmtl_done_maybe_shrink(kmtl_done_tracker_t *t, uint64_t completed_seq, uint64_t submitted_seq) {
  if (t->heap_bits && t->pending_bits == 0) {
    uint64_t in_flight = (submitted_seq >= completed_seq) ? (submitted_seq - completed_seq) : 0ULL;
    /* Hysteresis (<= 128) avoids 256<->257 thrash and keeps ensure->submit safe under concurrency. */
    if (in_flight <= (uint64_t)(KMTL_DONE_INLINE_BITS / 2u)) {
      free(t->heap_bits);
      t->heap_bits = NULL;
      t->heap_words = 0;
    }
  }
}

static inline bool kmtl_done_mark_and_advance(kmtl_done_tracker_t *t,
                                              uint64_t seq,
                                              uint64_t *completed_seq,
                                              uint64_t submitted_seq) {
  uint64_t comp = *completed_seq;
  if (seq <= comp) return true;

  if (seq == comp + 1ULL && t->pending_bits == 0) {
    *completed_seq = seq;
    kmtl_done_maybe_shrink(t, seq, submitted_seq);
    return true;
  }

  if (!kmtl_done_ensure_cap(t, comp, seq)) {
    return false;
  }

  uint64_t *bits = t->heap_bits ? t->heap_bits : t->inline_bits;
  uint32_t word_mask = (t->heap_bits ? t->heap_words : (uint32_t)KMTL_DONE_INLINE_WORDS) - 1u;

  uint64_t sbit = 1ULL << (seq & 63u);
  uint32_t sw = (uint32_t)((seq >> 6) & word_mask);
  if ((bits[sw] & sbit) == 0) {
    bits[sw] |= sbit;
    t->pending_bits++;
  }

  while (comp < submitted_seq && t->pending_bits > 0) {
    uint64_t next_seq = comp + 1ULL;
    uint64_t nbit = 1ULL << (next_seq & 63u);
    uint32_t nw = (uint32_t)((next_seq >> 6) & word_mask);
    if ((bits[nw] & nbit) == 0) break;
    bits[nw] &= ~nbit;
    t->pending_bits--;
    comp = next_seq;
  }
  *completed_seq = comp;
  kmtl_done_maybe_shrink(t, comp, submitted_seq);
  return true;
}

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
@property (nonatomic) BOOL externalShm;
@property (nonatomic, strong, nullable) NSMutableArray<dispatch_group_t> *releaseGroups;
@property (nonatomic, strong, nullable) NSMutableArray<void (^)(void)> *idleWaiters;
@end

API_AVAILABLE(macos(27.0))
@interface KidoMetalClientState : NSObject
@property (nonatomic) uint32_t clientId;
@property (nonatomic) uint32_t slotId;
@property (nonatomic) uint32_t slotGeneration;
@property (nonatomic) BOOL removed;
@property (nonatomic) BOOL allowGraphics;
@property (nonatomic) BOOL allowDisplay;
@property (nonatomic) BOOL allowRaytracing;
@property (nonatomic) uint64_t clientCaps;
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
@property (nonatomic) BOOL overflowCharged;
@property (nonatomic) uint64_t shmOffset;
@property (nonatomic) uint64_t alignedLen;
@property (nonatomic) uint64_t requestedLen;
@property (nonatomic) uint64_t resourceOptions;
@property (nonatomic, nullable) void *hostPtr;
@property (nonatomic, strong, nullable) id<MTLBuffer> mtlBuffer;
@property (nonatomic) uint64_t inFlightRefs;
@property (nonatomic) uint64_t gpuWriteGen;
@property (nonatomic) BOOL destroyed;
@property (nonatomic) BOOL unmapping;
@property (nonatomic) BOOL quarantined;
@property (nonatomic) BOOL externalShm;
@property (nonatomic, strong, nullable) NSMutableArray<dispatch_group_t> *releaseGroups;
@property (nonatomic, strong, nullable) NSMutableArray<void (^)(void)> *idleWaiters;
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
  kmtl_done_tracker_t _fastDone;
  kmtl_done_tracker_t _devDone;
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
@property (nonatomic, strong, nullable) MTLLinkedFunctions *linkedFunctions;
@end

/* Build private MTLLinkedFunctions from sibling visible/intersection functions in a library. */
API_AVAILABLE(macos(27.0))
MTLLinkedFunctions *_Nullable kmtl_linked_functions_for_library(id<MTLLibrary> _Nullable lib,
                                                                NSString *_Nullable excludeName);

typedef struct {
  kmtl_handle_table_t textures;
  kmtl_handle_table_t samplers;
  kmtl_handle_table_t depth_stencils;
  kmtl_handle_table_t render_pipelines;
  kmtl_handle_table_t accel_structs;
  kmtl_handle_table_t fast_buffers;
  kmtl_handle_table_t fast_clients;
  kmtl_handle_table_t fast_queues;
  kmtl_handle_table_t fast_pipelines;
} kmtl_gfx_state_t;

typedef struct {
  KidoMetalBufferSlot *__unsafe_unretained _Nullable stack[KMTL_PIN_STACK_CAP];
  bool stack_written[KMTL_PIN_STACK_CAP];
  size_t stack_count;
  bool overflow_has_write;
  NSMutableSet<KidoMetalBufferSlot *> *__unsafe_unretained _Nullable overflow;
} kmtl_pin_list_t;

static inline void kmtl_bump_slot_write_gen(KidoMetalBufferSlot *slot) {
  if (!slot) return;
  uint64_t g = slot.gpuWriteGen + 1ULL;
  if (g < 2ULL) g = 2ULL;
  slot.gpuWriteGen = g;
}

static inline void kmtl_pin_buffer_ex(kmtl_pin_list_t *pl,
                                      NSMutableSet<KidoMetalBufferSlot *> *_Nullable *_Nonnull overflowOut,
                                      KidoMetalBufferSlot *slot,
                                      bool isWrite) {
  for (size_t i = 0; i < pl->stack_count; i++) {
    if (pl->stack[i] == slot) {
      if (isWrite) pl->stack_written[i] = true;
      return;
    }
  }
  if (pl->stack_count < KMTL_PIN_STACK_CAP) {
    pl->stack[pl->stack_count] = slot;
    pl->stack_written[pl->stack_count] = isWrite;
    pl->stack_count++;
    return;
  }
  if (!*overflowOut) {
    *overflowOut = [NSMutableSet set];
    pl->overflow = *overflowOut;
  }
  if (isWrite) pl->overflow_has_write = true;
  [*overflowOut addObject:slot];
}

static inline void kmtl_pin_buffer(kmtl_pin_list_t *pl,
                                   NSMutableSet<KidoMetalBufferSlot *> *_Nullable *_Nonnull overflowOut,
                                   KidoMetalBufferSlot *slot) {
  kmtl_pin_buffer_ex(pl, overflowOut, slot, true);
}

static inline void kmtl_pin_buffer_ro(kmtl_pin_list_t *pl,
                                      NSMutableSet<KidoMetalBufferSlot *> *_Nullable *_Nonnull overflowOut,
                                      KidoMetalBufferSlot *slot) {
  kmtl_pin_buffer_ex(pl, overflowOut, slot, false);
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
@property (nonatomic, nullable) void *externalShmBase;
@property (nonatomic) uint64_t lastPresentedTexHandle;
@property (nonatomic, strong, nullable) id<MTLEvent> producerSyncEvent;
@property (nonatomic) uint64_t producerSyncSeq;
@property (nonatomic) uint32_t hostPageSize;
@property (nonatomic) uint64_t memoryLimitBytes;
@property (nonatomic) uint64_t usedBytes;
@property (nonatomic) uint64_t overflowVramBytes;
@property (nonatomic) uint64_t nextHandle;
@property (nonatomic) uint64_t nextSessionToken;
@property (nonatomic) uint64_t deviceGeneration;
@property (nonatomic) NSUInteger globalInFlightCmds;
@property (nonatomic) NSUInteger activeCompiles;
@property (nonatomic) BOOL stopped;
@property (nonatomic) BOOL vmStopped;
@property (nonatomic) BOOL paused;
@property (nonatomic) BOOL drainingForSnapshot;
@property (nonatomic) BOOL hasExplicitHotplugSlots;
@property (nonatomic) uint32_t explicitHotplugSlots;
@property (nonatomic) double cfgHotplugRate;
@property (nonatomic) double cfgHotplugBurst;
@property (nonatomic) int shmBackingFD;
@property (nonatomic, copy, nullable) NSString *shmBackingPath;
@property (nonatomic, copy, nullable) NSString *cacheDir;
@property (nonatomic, copy, nullable) NSString *baseArchiveDir;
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
- (void)handleElement:(VZVirtioQueueElement *)elem;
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
