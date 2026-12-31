/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <stdint.h>
#include <string.h>

#define KIDO_DISPLAY_INFO_MAGIC      0x5053444bu /* "KDSP" LE */
#define KIDO_DISPLAY_INFO_VERSION_V1 1u
#define KIDO_DISPLAY_INFO_VERSION_V2 2u
#define KIDO_DISPLAY_INFO_V1_LEN     88u
#define KIDO_DISPLAY_INFO_V2_LEN     108u
#define KIDO_DISPLAY_SCALE_1X        120u
#define KIDO_DISPLAY_SCALE_2X        240u
#define KIDO_DISPLAY_TRANSPORT_AUTO  0u
#define KIDO_DISPLAY_TRANSPORT_HDMI  1u
#define KIDO_DISPLAY_TRANSPORT_DP    2u
#define KIDO_DISPLAY_TRANSPORT_INT   3u

typedef struct {
  uint32_t magic;
  uint16_t version;
  uint16_t legacy_mfg_id;
  uint16_t product_id;
  uint16_t width_cm;
  uint16_t height_cm;
  uint16_t year;
  uint16_t week;
  uint16_t reserved;
  char     mfg_id[4];
  char     product_name[64];
  uint32_t preferred_w;
  uint32_t preferred_h;
  uint32_t preferred_refresh_mhz;
  uint32_t scale_120;
  uint32_t transport;
} kido_display_info_wire_v2_t;

_Static_assert(sizeof(kido_display_info_wire_v2_t) == KIDO_DISPLAY_INFO_V2_LEN,
               "kido_display_info_wire_v2_t must be 108 bytes");

static inline void kido_display_info_encode_v2(kido_display_info_wire_v2_t *_Nullable out,
                                               const char *_Nullable product_name,
                                               const char *_Nullable mfg_id,
                                               uint16_t legacy_mfg_id,
                                               uint16_t product_id,
                                               uint16_t width_cm,
                                               uint16_t height_cm,
                                               uint32_t preferred_w,
                                               uint32_t preferred_h,
                                               uint32_t preferred_refresh_mhz,
                                               uint32_t scale_120,
                                               uint32_t transport) {
  if (!out) return;
  memset(out, 0, sizeof(*out));
  out->magic = KIDO_DISPLAY_INFO_MAGIC;
  out->version = KIDO_DISPLAY_INFO_VERSION_V2;
  out->legacy_mfg_id = legacy_mfg_id ? legacy_mfg_id : 0x2c8fu;
  out->product_id = product_id ? product_id : 0x1090u;
  out->width_cm = width_cm ? width_cm : 60u;
  out->height_cm = height_cm ? height_cm : 34u;
  out->year = 2026u;
  out->week = 1u;
  if (mfg_id && mfg_id[0] && mfg_id[1] && mfg_id[2]) {
    out->mfg_id[0] = mfg_id[0];
    out->mfg_id[1] = mfg_id[1];
    out->mfg_id[2] = mfg_id[2];
  } else {
    out->mfg_id[0] = 'K';
    out->mfg_id[1] = 'D';
    out->mfg_id[2] = 'O';
  }
  out->mfg_id[3] = '\0';
  const char *name = (product_name && product_name[0]) ? product_name : "Kido Virtual Display";
  size_t nlen = strlen(name);
  if (nlen > sizeof(out->product_name) - 1u) {
    nlen = sizeof(out->product_name) - 1u;
    while (nlen > 0u && (((unsigned char)name[nlen]) & 0xc0u) == 0x80u) {
      nlen--;
    }
  }
  memcpy(out->product_name, name, nlen);
  out->product_name[nlen] = '\0';
  out->preferred_w = preferred_w;
  out->preferred_h = preferred_h;
  out->preferred_refresh_mhz = preferred_refresh_mhz;
  out->scale_120 = scale_120;
  out->transport = transport;
}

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
@property (nonatomic, readonly) uint32_t maxRefreshHz;
@property (nonatomic, readonly) BOOL isClosed;
@property (nonatomic, readonly) BOOL isHeadless;
@property (nonatomic, readonly) BOOL isGCMouseActive;
@property (nonatomic, readonly) uint32_t gcMouseCount;
/* Optional headless mailbox readback callbacks (used by kido-metal-worker for --web-display). */
@property (nonatomic, copy, nullable) BOOL (^shouldReadbackFrame)(uint64_t nowNs, BOOL *syncNeededOut);
@property (nonatomic, copy, nullable) void (^onReadbackPixels)(uint32_t width,
                                                           uint32_t height,
                                                           uint32_t mtlPixelFormat,
                                                           uint32_t bytesPerRow,
                                                           const uint8_t *pixels,
                                                           size_t dataLen,
                                                           uint64_t timestampUs);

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
- (void)setPreferredScale:(uint32_t)scaleFactor refreshHz:(uint32_t)refreshHz;
- (void)fillDisplayInfoV2:(kido_display_info_wire_v2_t *)outInfo;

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

- (void)presentTexture:(id<MTLTexture>)srcTex
       afterGuestCB:(nullable id<MTLCommandBuffer>)guestCB
         afterEvent:(nullable id<MTLEvent>)waitEvent
         eventValue:(uint64_t)waitValue
        displaySync:(BOOL)displaySync
              flags:(uint32_t)presentFlags
       targetTimeNs:(uint64_t)targetTimeNs
      minDurationNs:(uint64_t)minDurationNs
         completion:(void (^)(uint64_t presentedTimeNs, uint32_t stateFlags))completion;

- (void)beginShutdown;
- (void)shutdown;
/* Synchronously read back and publish one completed texture through onReadbackPixels. */
- (void)publishTextureNow:(id<MTLTexture>)srcTex;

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
