/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#import <Foundation/Foundation.h>
#import <Metal/Metal.h>

#if defined(__MAC_27_0)

#import "kmtl_input.h"
#import "kmtl_proto.h"
#import "kmtl_surface.h"
#import "metal_graphics.h"

NS_ASSUME_NONNULL_BEGIN

API_AVAILABLE(macos(27.0))
@interface KidoMetalDisplay : NSObject

@property (nonatomic, readonly) uint32_t initialWidth;
@property (nonatomic, readonly) uint32_t initialHeight;
@property (nonatomic, readonly) BOOL isClosed;
@property (nonatomic, readonly) BOOL isHeadless;
@property (nonatomic, readonly) BOOL isGCMouseActive;
@property (nonatomic, readonly) uint32_t gcMouseCount;

/* Must be called on the main thread after NSApplication is initialized. */
- (nullable instancetype)initWithDevice:(id<MTLDevice>)device
                                  width:(uint32_t)width
                                 height:(uint32_t)height
                                  title:(nullable NSString *)title
                            capturePath:(nullable NSString *)capturePath
                                  error:(NSError **)errorOut;

/* Headless Black-Hole offscreen display (no NSApplication, no NSWindow, no CAMetalLayer). */
- (nullable instancetype)initHeadlessWithDevice:(id<MTLDevice>)device
                                          width:(uint32_t)width
                                         height:(uint32_t)height
                                    capturePath:(nullable NSString *)capturePath
                                          error:(NSError **)errorOut;

- (void)showWindow;
- (void)quiesce;
- (BOOL)quiesceUntilUptimeNs:(uint64_t)deadlineNs hasDeadline:(BOOL)hasDeadline;
- (uint64_t)presentEventValue;
- (void)restorePresentEventValue:(uint64_t)value;

/* Lock-protected instant geometry query safe to call from any queue. */
- (void)getGeometryOutWidth:(uint32_t *_Nullable)backingW
                     height:(uint32_t *_Nullable)backingH
                windowWidth:(uint32_t *_Nullable)winW
               windowHeight:(uint32_t *_Nullable)winH
                 scaleMilli:(uint32_t *_Nullable)scaleMilli
                 stateFlags:(uint32_t *_Nullable)stateFlags;

- (void)clearResizedFlag;
- (void)setDisplaySyncEnabled:(BOOL)enabled;

/* Event-driven raw input ring (host AppKit / HID / synthetic -> guest). */
- (BOOL)pushInputEvent:(kmtl_input_event_t)ev;
- (uint32_t)pollInputEvents:(kmtl_input_event_t *_Nullable)outEvents
                   maxCount:(uint32_t)maxCount
                    outResp:(kmtl_input_poll_resp_t *_Nullable)outResp;
- (void)setInputCapsTier:(uint32_t)tier sourceMaxHz:(uint32_t)maxHz capFlags:(uint32_t)capFlags;

/*
 * Encodes an MTLSharedEvent signal on guestCB (if non-nil) and schedules zero-CPU-copyback
 * GPU blit/scale + present onto the host CAMetalLayer on a dedicated display queue.
 * Completion is always invoked once the host present CB finishes reading srcTex.
 */
- (void)presentTexture:(id<MTLTexture>)srcTex
       afterGuestCB:(nullable id<MTLCommandBuffer>)guestCB
        displaySync:(BOOL)displaySync
              flags:(uint32_t)presentFlags
       targetTimeNs:(uint64_t)targetTimeNs
      minDurationNs:(uint64_t)minDurationNs
         completion:(void (^)(uint64_t presentedTimeNs, uint32_t stateFlags))completion;

- (void)beginShutdown;
- (void)shutdown;

@end

typedef struct {
  uint64_t surface_handle;
  uint64_t drawable_id;
  uint32_t flags;
  uint64_t target_time_ns;
  uint64_t min_duration_ns;
} kmtl_pending_present_t;

enum {
  KMTL_INLINE_PRESENTS = 8,
};

typedef struct {
  kmtl_pending_present_t inline_items[KMTL_INLINE_PRESENTS];
  kmtl_pending_present_t *_Nullable heap_items;
  size_t count;
  size_t cap;
} kmtl_present_list_t;

static inline const kmtl_pending_present_t *kmtl_present_list_items(const kmtl_present_list_t *pl) {
  return pl->heap_items ? pl->heap_items : pl->inline_items;
}

static inline bool kmtl_present_list_push(kmtl_present_list_t *pl, kmtl_pending_present_t item) {
  if (!pl->heap_items && pl->count < (size_t)KMTL_INLINE_PRESENTS) {
    pl->inline_items[pl->count++] = item;
    return true;
  }
  if (pl->count >= pl->cap) {
    size_t nc = pl->cap ? (pl->cap * 2u) : (size_t)(KMTL_INLINE_PRESENTS * 2);
    if (nc < pl->cap || nc > SIZE_MAX / sizeof(kmtl_pending_present_t)) return false;
    kmtl_pending_present_t *ni = (kmtl_pending_present_t *)realloc(pl->heap_items, nc * sizeof(*ni));
    if (!ni) return false;
    if (!pl->heap_items && pl->count > 0) {
      memcpy(ni, pl->inline_items, pl->count * sizeof(*ni));
    }
    pl->heap_items = ni;
    pl->cap = nc;
  }
  pl->heap_items[pl->count++] = item;
  return true;
}

static inline void kmtl_present_list_destroy(kmtl_present_list_t *pl) {
  if (!pl) return;
  free(pl->heap_items);
  pl->heap_items = NULL;
  pl->count = 0;
  pl->cap = 0;
}

API_AVAILABLE(macos(27.0))
@interface KidoMetalDevice (Display)

- (BOOL)handleDisplayOpcode:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem;
- (int32_t)pollInputForClient:(uint32_t)clientId
                    maxEvents:(uint32_t)maxEvents
                    outEvents:(kmtl_input_event_t *_Nullable)outEvents
                      outResp:(kmtl_input_poll_resp_t *)outResp;

- (BOOL)validatePresentCommand:(struct kmtl_cmd_present_drawable)cmd
                      clientId:(uint32_t)clientId
                     badStatus:(int32_t *)badStatusOut
                     badReason:(NSString *_Nonnull *_Nonnull)badReasonOut;

- (void)dispatchPendingPresents:(const kmtl_pending_present_t *)presents
                          count:(size_t)count
                       clientId:(uint32_t)clientId
                    clientState:(KidoMetalClientState *)cs
                  commandBuffer:(id<MTLCommandBuffer>)cb;

- (void)cleanupDisplayForClient:(uint32_t)clientId;
- (void)cleanupAllDisplaySurfaces;
- (void)ensureSurfaceTableInit;
- (nullable id<MTLTexture>)allocateSwapchainTextureForDevice:(id<MTLDevice>)dev
                                                       width:(uint32_t)width
                                                      height:(uint32_t)height
                                                 pixelFormat:(MTLPixelFormat)pf
                                             framebufferOnly:(BOOL)framebufferOnly;
- (void)attachAuxToSurface:(kmtl_surface_t *)surface;

@end

NS_ASSUME_NONNULL_END

#endif
