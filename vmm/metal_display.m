/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#import "metal_display.h"

#if defined(__MAC_27_0)

#import <AppKit/AppKit.h>
#import <CoreFoundation/CoreFoundation.h>
#import <GameController/GameController.h>
#import <QuartzCore/CAMetalLayer.h>
#include <mach/mach_time.h>
#include <math.h>
#include <os/lock.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum {
  KMTL_CAP_FIRST_FRAME = 1,
  KMTL_CAP_WARMUP_FRAME = 30,
  KMTL_CAP_DEF_EVERY = 120,
  KMTL_MB_SLOTS = 3,
  KMTL_TITLE_PERIOD_NS = 500000000ULL,
  KMTL_GC_SCROLL_WIN_NS = 50000000ULL,
};

static uint32_t kmtl_probe_max_tex_dim(id<MTLDevice> device) {
  if (!device) return KMTL_DISPLAY_MAX_DIM;
  if ([device supportsFamily:MTLGPUFamilyApple3] || [device supportsFamily:MTLGPUFamilyMac2]) {
    return KMTL_SURFACE_MAX_DIM;
  }
  return 8192u;
}

static uint64_t parseCaptureEveryEnv(void) {
  const char *raw = getenv("KIDO_DISPLAY_CAPTURE_EVERY");
  if (!raw || !raw[0]) return KMTL_CAP_DEF_EVERY;
  char *end = NULL;
  unsigned long long v = strtoull(raw, &end, 10);
  if (!end || *end != '\0' || v == 0) return KMTL_CAP_DEF_EVERY;
  return (uint64_t)v;
}

static uint64_t kmtl_display_now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t kmtl_display_uptime_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_UPTIME_RAW, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t kmtl_mach_continuous_ns(void) {
  static mach_timebase_info_data_t tb = {0, 0};
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    mach_timebase_info(&tb);
    if (tb.denom == 0) {
      tb.numer = 1;
      tb.denom = 1;
    }
  });
  uint64_t ticks = mach_continuous_time();
  return (uint64_t)(((__uint128_t)ticks * (__uint128_t)tb.numer) / (__uint128_t)tb.denom);
}

static NSString *const kKidoPresentShaderMSL =
    @"#include <metal_stdlib>\n"
     "using namespace metal;\n"
     "struct KidoPresentOut {\n"
     "  float4 position [[position]];\n"
     "  float2 uv;\n"
     "};\n"
     "struct KidoPresentUniforms {\n"
     "  float2 scale;\n"
     "  float2 offset;\n"
     "};\n"
     "vertex KidoPresentOut kido_present_vs(uint vid [[vertex_id]],\n"
     "                                      constant KidoPresentUniforms &u [[buffer(0)]]) {\n"
     "  float2 pos[3] = { float2(-1.0, -1.0), float2(3.0, -1.0), float2(-1.0, 3.0) };\n"
     "  float2 p = pos[vid];\n"
     "  KidoPresentOut out;\n"
     "  out.position = float4(p, 0.0, 1.0);\n"
     "  float2 uv = float2(p.x * 0.5 + 0.5, 0.5 - p.y * 0.5);\n"
     "  out.uv = (uv - u.offset) / u.scale;\n"
     "  return out;\n"
     "}\n"
     "fragment float4 kido_present_fs(KidoPresentOut in [[stage_in]],\n"
     "                                texture2d<float> tex [[texture(0)]],\n"
     "                                sampler samp [[sampler(0)]]) {\n"
     "  if (in.uv.x < 0.0 || in.uv.x > 1.0 || in.uv.y < 0.0 || in.uv.y > 1.0) {\n"
     "    return float4(0.0, 0.0, 0.0, 1.0);\n"
     "  }\n"
     "  return tex.sample(samp, in.uv);\n"
     "}\n";

typedef struct {
  float scale[2];
  float offset[2];
} kido_present_uniforms_t;

static kido_present_uniforms_t computeAspectFitUniforms(NSUInteger srcW,
                                                        NSUInteger srcH,
                                                        NSUInteger dstW,
                                                        NSUInteger dstH) {
  kido_present_uniforms_t u = {{1.0f, 1.0f}, {0.0f, 0.0f}};
  if (srcW == 0 || srcH == 0 || dstW == 0 || dstH == 0) return u;
  float srcAspect = (float)srcW / (float)srcH;
  float dstAspect = (float)dstW / (float)dstH;
  if (fabsf(srcAspect - dstAspect) < 1e-4f) return u;
  if (srcAspect > dstAspect) {
    float sy = dstAspect / srcAspect;
    u.scale[0] = 1.0f;
    u.scale[1] = sy;
    u.offset[0] = 0.0f;
    u.offset[1] = (1.0f - sy) * 0.5f;
  } else {
    float sx = srcAspect / dstAspect;
    u.scale[0] = sx;
    u.scale[1] = 1.0f;
    u.offset[0] = (1.0f - sx) * 0.5f;
    u.offset[1] = 0.0f;
  }
  return u;
}

static BOOL writeBGRA8TextureToPNG(id<MTLTexture> tex, NSString *path) {
  NSUInteger w = tex.width;
  NSUInteger h = tex.height;
  if (w == 0 || h == 0 || w > KMTL_SURFACE_MAX_DIM || h > KMTL_SURFACE_MAX_DIM) return NO;
  size_t bpr = (size_t)w * 4u;
  size_t total = bpr * (size_t)h;
  uint8_t *buf = (uint8_t *)malloc(total);
  if (!buf) return NO;
  [tex getBytes:buf bytesPerRow:bpr fromRegion:MTLRegionMake2D(0, 0, w, h) mipmapLevel:0];
  /* Convert BGRA8 -> RGBA8 in place for NSBitmapImageRep. */
  for (size_t i = 0; i < total; i += 4) {
    uint8_t b = buf[i];
    buf[i] = buf[i + 2];
    buf[i + 2] = b;
  }
  unsigned char *planes[1] = {buf};
  NSBitmapImageRep *rep = [[NSBitmapImageRep alloc] initWithBitmapDataPlanes:planes
                                                                  pixelsWide:(NSInteger)w
                                                                  pixelsHigh:(NSInteger)h
                                                               bitsPerSample:8
                                                             samplesPerPixel:4
                                                                    hasAlpha:YES
                                                                    isPlanar:NO
                                                              colorSpaceName:NSCalibratedRGBColorSpace
                                                                 bytesPerRow:(NSInteger)bpr
                                                                bitsPerPixel:32];
  NSData *png = [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
  free(buf);
  if (!png || png.length == 0) return NO;
  NSString *tmp = [path stringByAppendingString:@".tmp"];
  NSError *err = nil;
  if (![png writeToFile:tmp options:0 error:&err]) {
    kido_vmm_logf("virtio-metal display: capture write failed (%s): %s",
                  path.UTF8String, err.localizedDescription.UTF8String);
    return NO;
  }
  if (rename(tmp.fileSystemRepresentation, path.fileSystemRepresentation) != 0) {
    unlink(tmp.fileSystemRepresentation);
    return NO;
  }
  return YES;
}

/* --- Layer-hosting NSView backed by a real host CAMetalLayer --- */

static uint32_t kmtl_mods_from_nsevent(NSEventModifierFlags mf) {
  uint32_t f = 0;
  if (mf & NSEventModifierFlagShift) f |= KMTL_INPUT_MOD_SHIFT;
  if (mf & NSEventModifierFlagControl) f |= KMTL_INPUT_MOD_CTRL;
  if (mf & NSEventModifierFlagOption) f |= KMTL_INPUT_MOD_ALT;
  if (mf & NSEventModifierFlagCommand) f |= KMTL_INPUT_MOD_META;
  if (mf & NSEventModifierFlagCapsLock) f |= KMTL_INPUT_MOD_CAPS;
  return f;
}

API_AVAILABLE(macos(27.0))
@interface KidoMetalDisplayView : NSView {
  NSTrackingArea *_trackingArea;
  uint32_t _maxDrawableDim;
}
@property (nonatomic, readonly, strong) CAMetalLayer *metalLayer;
@property (nonatomic, copy, nullable) void (^onGeometryChange)(CGSize pointsSize, CGFloat scale);
@property (nonatomic, copy, nullable) void (^onInputEvent)(kmtl_input_event_t ev);
@end

@implementation KidoMetalDisplayView

- (instancetype)initWithFrame:(NSRect)frameRect device:(id<MTLDevice>)device scale:(CGFloat)scale {
  self = [super initWithFrame:frameRect];
  if (self) {
    _maxDrawableDim = kmtl_probe_max_tex_dim(device);
    self.wantsLayer = YES;
    self.layerContentsRedrawPolicy = NSViewLayerContentsRedrawDuringViewResize;
    self.allowedTouchTypes = NSTouchTypeMaskIndirect;
    CAMetalLayer *ml = (CAMetalLayer *)self.layer;
    ml.device = device;
    ml.pixelFormat = MTLPixelFormatBGRA8Unorm;
    ml.framebufferOnly = YES;
    ml.displaySyncEnabled = YES;
    ml.maximumDrawableCount = 3;
    ml.allowsNextDrawableTimeout = YES;
    ml.opaque = YES;
    if (scale < 1.0) scale = 1.0;
    if (scale > 4.0) scale = 4.0;
    ml.contentsScale = scale;
    CGFloat pw = MIN((CGFloat)_maxDrawableDim, MAX(1.0, round(frameRect.size.width * scale)));
    CGFloat ph = MIN((CGFloat)_maxDrawableDim, MAX(1.0, round(frameRect.size.height * scale)));
    ml.drawableSize = CGSizeMake(pw, ph);
  }
  return self;
}

- (BOOL)acceptsFirstResponder {
  return YES;
}

- (void)updateTrackingAreas {
  [super updateTrackingAreas];
  if (_trackingArea) {
    [self removeTrackingArea:_trackingArea];
    _trackingArea = nil;
  }
  NSTrackingAreaOptions opts = NSTrackingMouseMoved | NSTrackingActiveInKeyWindow |
                               NSTrackingInVisibleRect;
  _trackingArea = [[NSTrackingArea alloc] initWithRect:NSZeroRect options:opts owner:self userInfo:nil];
  [self addTrackingArea:_trackingArea];
}

- (void)emitInputType:(uint16_t)type
                 code:(uint16_t)code
                flags:(uint32_t)flags
            fromEvent:(NSEvent *)event
                   dx:(double)dx
                   dy:(double)dy {
  if (!self.onInputEvent) return;
  NSPoint pt = [self convertPoint:event.locationInWindow fromView:nil];
  double topY = (double)self.bounds.size.height - (double)pt.y;
  kmtl_input_event_t ev = {
    .timestamp_ns = kmtl_mach_continuous_ns(),
    .type = type,
    .code = code,
    .flags = flags | kmtl_mods_from_nsevent(event.modifierFlags),
    .x_q16 = kmtl_double_to_q16((double)pt.x),
    .y_q16 = kmtl_double_to_q16(topY),
    .dx_q16 = kmtl_double_to_q16(dx),
    .dy_q16 = kmtl_double_to_q16(dy),
  };
  self.onInputEvent(ev);
}

- (void)keyDown:(NSEvent *)event {
  uint32_t fl = event.isARepeat ? KMTL_INPUT_FLAG_REPEAT : 0u;
  [self emitInputType:KMTL_IN_EV_KEY_DOWN code:event.keyCode flags:fl fromEvent:event dx:0.0 dy:0.0];
}

- (void)keyUp:(NSEvent *)event {
  [self emitInputType:KMTL_IN_EV_KEY_UP code:event.keyCode flags:0u fromEvent:event dx:0.0 dy:0.0];
}

- (void)flagsChanged:(NSEvent *)event {
  [self emitInputType:KMTL_IN_EV_MODIFIERS code:event.keyCode flags:0u fromEvent:event dx:0.0 dy:0.0];
}

- (void)mouseMoved:(NSEvent *)event {
  [self emitInputType:KMTL_IN_EV_PTR_MOVE code:0u flags:0u fromEvent:event dx:event.deltaX dy:event.deltaY];
}

- (void)mouseDragged:(NSEvent *)event {
  [self emitInputType:KMTL_IN_EV_PTR_MOVE code:0u flags:0u fromEvent:event dx:event.deltaX dy:event.deltaY];
}

- (void)rightMouseDragged:(NSEvent *)event {
  [self emitInputType:KMTL_IN_EV_PTR_MOVE code:0u flags:0u fromEvent:event dx:event.deltaX dy:event.deltaY];
}

- (void)otherMouseDragged:(NSEvent *)event {
  [self emitInputType:KMTL_IN_EV_PTR_MOVE code:0u flags:0u fromEvent:event dx:event.deltaX dy:event.deltaY];
}

- (void)mouseDown:(NSEvent *)event {
  [self emitInputType:KMTL_IN_EV_BTN_DOWN code:(uint16_t)event.buttonNumber flags:0u fromEvent:event dx:0.0 dy:0.0];
}

- (void)mouseUp:(NSEvent *)event {
  [self emitInputType:KMTL_IN_EV_BTN_UP code:(uint16_t)event.buttonNumber flags:0u fromEvent:event dx:0.0 dy:0.0];
}

- (void)rightMouseDown:(NSEvent *)event {
  [self emitInputType:KMTL_IN_EV_BTN_DOWN code:(uint16_t)event.buttonNumber flags:0u fromEvent:event dx:0.0 dy:0.0];
}

- (void)rightMouseUp:(NSEvent *)event {
  [self emitInputType:KMTL_IN_EV_BTN_UP code:(uint16_t)event.buttonNumber flags:0u fromEvent:event dx:0.0 dy:0.0];
}

- (void)otherMouseDown:(NSEvent *)event {
  [self emitInputType:KMTL_IN_EV_BTN_DOWN code:(uint16_t)event.buttonNumber flags:0u fromEvent:event dx:0.0 dy:0.0];
}

- (void)otherMouseUp:(NSEvent *)event {
  [self emitInputType:KMTL_IN_EV_BTN_UP code:(uint16_t)event.buttonNumber flags:0u fromEvent:event dx:0.0 dy:0.0];
}

- (void)scrollWheel:(NSEvent *)event {
  uint32_t fl = event.hasPreciseScrollingDeltas ? KMTL_INPUT_FLAG_PRECISE : 0u;
  [self emitInputType:KMTL_IN_EV_SCROLL
                 code:0u
                flags:fl
            fromEvent:event
                   dx:event.scrollingDeltaX
                   dy:event.scrollingDeltaY];
}

- (void)magnifyWithEvent:(NSEvent *)event {
  [self emitInputType:KMTL_IN_EV_MAGNIFY code:0u flags:0u fromEvent:event dx:event.magnification dy:0.0];
}

- (void)emitTouches:(NSSet<NSTouch *> *)touches phaseType:(uint16_t)type event:(NSEvent *)event {
  if (!self.onInputEvent) return;
  uint64_t ts = kmtl_mach_continuous_ns();
  uint32_t mods = kmtl_mods_from_nsevent(event.modifierFlags);
  uint16_t idx = 0;
  for (NSTouch *t in touches) {
    NSPoint np = t.normalizedPosition;
    kmtl_input_event_t ev = {
      .timestamp_ns = ts,
      .type = type,
      .code = idx++,
      .flags = mods,
      .x_q16 = kmtl_double_to_q16((double)np.x),
      .y_q16 = kmtl_double_to_q16(1.0 - (double)np.y),
      .dx_q16 = 0,
      .dy_q16 = 0,
    };
    self.onInputEvent(ev);
  }
}

- (void)touchesBeganWithEvent:(NSEvent *)event {
  [self emitTouches:[event touchesMatchingPhase:NSTouchPhaseBegan inView:self]
          phaseType:KMTL_IN_EV_TOUCH_DOWN
              event:event];
}

- (void)touchesMovedWithEvent:(NSEvent *)event {
  [self emitTouches:[event touchesMatchingPhase:NSTouchPhaseMoved inView:self]
          phaseType:KMTL_IN_EV_TOUCH_MOVE
              event:event];
}

- (void)touchesEndedWithEvent:(NSEvent *)event {
  [self emitTouches:[event touchesMatchingPhase:NSTouchPhaseEnded inView:self]
          phaseType:KMTL_IN_EV_TOUCH_UP
              event:event];
}

- (void)touchesCancelledWithEvent:(NSEvent *)event {
  [self emitTouches:[event touchesMatchingPhase:NSTouchPhaseCancelled inView:self]
          phaseType:KMTL_IN_EV_TOUCH_UP
              event:event];
}

- (CALayer *)makeBackingLayer {
  return [CAMetalLayer layer];
}

- (BOOL)wantsUpdateLayer {
  return YES;
}

- (BOOL)isOpaque {
  return YES;
}

- (CAMetalLayer *)metalLayer {
  return (CAMetalLayer *)self.layer;
}

- (void)syncLayerGeometry {
  CGSize sz = self.bounds.size;
  CGFloat scale = self.window ? self.window.backingScaleFactor : self.metalLayer.contentsScale;
  if (scale < 1.0) scale = 1.0;
  if (scale > 4.0) scale = 4.0;
  CGFloat pw = MIN((CGFloat)(_maxDrawableDim ? _maxDrawableDim : KMTL_DISPLAY_MAX_DIM),
                   round(MAX(1.0, sz.width) * scale));
  CGFloat ph = MIN((CGFloat)(_maxDrawableDim ? _maxDrawableDim : KMTL_DISPLAY_MAX_DIM),
                   round(MAX(1.0, sz.height) * scale));
  CAMetalLayer *ml = self.metalLayer;
  ml.contentsScale = scale;
  ml.drawableSize = CGSizeMake(pw, ph);
  if (self.onGeometryChange) {
    self.onGeometryChange(sz, scale);
  }
}

- (void)setFrameSize:(NSSize)newSize {
  [super setFrameSize:newSize];
  [self syncLayerGeometry];
}

- (void)viewDidChangeBackingProperties {
  [super viewDidChangeBackingProperties];
  [self syncLayerGeometry];
}

@end

/* --- KidoMetalDisplay --- */

API_AVAILABLE(macos(27.0))
@interface KidoMetalDisplay () <NSWindowDelegate> {
  os_unfair_lock _geomLock;
  uint32_t _windowWidth;
  uint32_t _windowHeight;
  uint32_t _backingWidth;
  uint32_t _backingHeight;
  uint32_t _scaleMilli;
  uint32_t _maxRefreshHz;
  uint32_t _preferredScaleOverride;
  uint32_t _preferredRefreshOverride;
  uint16_t _physWidthCm;
  uint16_t _physHeightCm;
  uint16_t _legacyMfgId;
  uint16_t _productId;
  BOOL _windowClosed;
  BOOL _windowResized;
  BOOL _lastDisplaySync;
  BOOL _headless;

  atomic_bool _lastDisplaySyncAtomic;
  atomic_uint _stateFlagsAtomic;
  atomic_ullong _presentSeq;
  atomic_ullong _submittedFrames;
  atomic_bool _shuttingDown;
  atomic_bool _captureBusy;
  uint64_t _captureEvery;
  uint64_t _fpsWindowStartNs;
  uint64_t _lastTitleSubmitted;

  os_unfair_lock _mbLock;
  id<MTLTexture> _mbTex[KMTL_MB_SLOTS];
  uint64_t _mbSlotSeq[KMTL_MB_SLOTS];
  uintptr_t _mbSlotQueue[KMTL_MB_SLOTS];
  int _mbPresentingIdx;
  int _mbLatestIdx;
  uint64_t _mbLatestSeq;
  BOOL _mbDrainScheduled;

  os_unfair_lock _rbLock;
  NSMutableArray<id<MTLBuffer>> *_rbPool;
  NSUInteger _rbPoolBufLen;

  os_unfair_lock _inputLock;
  kmtl_input_ring_t _inputRing;
  kmtl_input_mux_t _inputMux;
  BOOL _inputRingInit;
  atomic_uint _lastModFlags;
  atomic_int _lastPtrXQ16;
  atomic_int _lastPtrYQ16;
  atomic_ullong _lastGCScrollNs;
  atomic_bool _gcActiveAtomic;
  atomic_uint _gcCountAtomic;
}
@property (nonatomic, strong) id<MTLDevice> device;
@property (nonatomic, strong) id<MTLCommandQueue> presentQueue;
@property (nonatomic, strong) id<MTLSharedEvent> presentEvent;
@property (nonatomic, strong, nullable) id<MTLRenderPipelineState> scalePSO;
@property (nonatomic, strong, nullable) id<MTLSamplerState> linearSampler;
@property (nonatomic, strong, nullable) id<MTLTexture> captureTex;
@property (nonatomic, strong) dispatch_queue_t displayQueue;
@property (nonatomic, strong) dispatch_queue_t captureQueue;
@property (nonatomic, strong, nullable) dispatch_queue_t inputQueue;
@property (nonatomic, strong) dispatch_group_t presentGroup;
@property (nonatomic, strong) dispatch_group_t captureGroup;
@property (nonatomic, strong, nullable) NSWindow *window;
@property (nonatomic, strong, nullable) KidoMetalDisplayView *displayView;
@property (nonatomic, strong, nullable) CAMetalLayer *metalLayer;
@property (nonatomic, strong, nullable) NSMutableSet<GCMouse *> *attachedMice;
@property (nonatomic, strong, nullable) id<NSObject> gcConnectObs;
@property (nonatomic, strong, nullable) id<NSObject> gcDisconnectObs;
@property (nonatomic, copy) NSString *baseTitle;
@property (nonatomic, copy) NSString *screenProductName;
@property (nonatomic, copy, nullable) NSString *capturePath;
@end

@implementation KidoMetalDisplay {
  BOOL (^_shouldReadbackFrame)(uint64_t nowNs, BOOL *syncNeededOut);
}

- (BOOL (^_Nullable)(uint64_t nowNs, BOOL *syncNeededOut))shouldReadbackFrame {
  os_unfair_lock_lock(&_geomLock);
  BOOL (^cb)(uint64_t, BOOL *) = _shouldReadbackFrame;
  os_unfair_lock_unlock(&_geomLock);
  return cb;
}

- (void)setShouldReadbackFrame:(BOOL (^_Nullable)(uint64_t nowNs, BOOL *syncNeededOut))block {
  os_unfair_lock_lock(&_geomLock);
  _shouldReadbackFrame = [block copy];
  [self syncStateFlagsLocked];
  os_unfair_lock_unlock(&_geomLock);
}

- (nullable instancetype)initWithDevice:(id<MTLDevice>)device
                                  width:(uint32_t)width
                                 height:(uint32_t)height
                                  title:(nullable NSString *)title
                            capturePath:(nullable NSString *)capturePath
                                  error:(NSError **)errorOut {
  self = [super init];
  if (!self) return nil;

  if (!device) {
    if (errorOut) {
      *errorOut = [NSError errorWithDomain:@"sh.kido.metal.display"
                                      code:1
                                  userInfo:@{NSLocalizedDescriptionKey : @"no Metal GPU device for display"}];
    }
    return nil;
  }

  uint32_t maxDim = kmtl_probe_max_tex_dim(device);
  if (width < KMTL_DISPLAY_MIN_DIM || width > maxDim ||
      height < KMTL_DISPLAY_MIN_DIM || height > maxDim) {
    width = KMTL_DISP_DEF_W;
    height = KMTL_DISP_DEF_H;
  }

  _geomLock = OS_UNFAIR_LOCK_INIT;
  _mbLock = OS_UNFAIR_LOCK_INIT;
  _rbLock = OS_UNFAIR_LOCK_INIT;
  _inputLock = OS_UNFAIR_LOCK_INIT;
  _rbPool = [NSMutableArray arrayWithCapacity:2];
  _mbPresentingIdx = -1;
  _mbLatestIdx = -1;
  _device = device;
  _initialWidth = width;
  _initialHeight = height;
  _baseTitle = (title.length > 0) ? [title copy] : @"Kido Metal Display";
  _capturePath = (capturePath.length > 0) ? [capturePath copy] : nil;
  _captureEvery = parseCaptureEveryEnv();
  _lastDisplaySync = YES;
  atomic_init(&_lastDisplaySyncAtomic, true);
  atomic_init(&_stateFlagsAtomic, 0u);
  atomic_init(&_lastModFlags, 0u);
  atomic_init(&_lastPtrXQ16, 0);
  atomic_init(&_lastPtrYQ16, 0);
  atomic_init(&_lastGCScrollNs, 0);
  atomic_init(&_gcActiveAtomic, false);
  atomic_init(&_gcCountAtomic, 0u);
  /*
   * Starts in KMTL_INPUT_TIER_FRAME_SYNC (AppKit NSEvent fallback) and dynamically upgrades
   * to KMTL_INPUT_TIER_RAW_HID whenever an active GCMouse is connected and window is focused.
   */
  uint32_t inCaps = KMTL_INPUT_CAP_REL_PTR | KMTL_INPUT_CAP_ABS_PTR |
                    KMTL_INPUT_CAP_SCROLL | KMTL_INPUT_CAP_GESTURE | KMTL_INPUT_CAP_TOUCH;
  kmtl_input_mux_init(&_inputMux, false, inCaps);
  _inputRingInit = kmtl_input_ring_init(&_inputRing, KMTL_IN_RING_DEF_CAP,
                                        KMTL_INPUT_TIER_FRAME_SYNC, 0u, inCaps);
  atomic_init(&_presentSeq, 0);
  atomic_init(&_submittedFrames, 0);
  atomic_init(&_shuttingDown, false);
  atomic_init(&_captureBusy, false);

  _presentQueue = [device newCommandQueue];
  _presentEvent = [device newSharedEvent];
  if (!_presentQueue || !_presentEvent) {
    if (errorOut) {
      *errorOut = [NSError errorWithDomain:@"sh.kido.metal.display"
                                      code:2
                                  userInfo:@{NSLocalizedDescriptionKey : @"failed to create host presentation queue"}];
    }
    return nil;
  }

  /* Compile fullscreen-triangle scaling pipeline once for resize / format-convert blits. */
  NSError *compileErr = nil;
  id<MTLLibrary> lib = [device newLibraryWithSource:kKidoPresentShaderMSL options:nil error:&compileErr];
  if (lib) {
    id<MTLFunction> vfn = [lib newFunctionWithName:@"kido_present_vs"];
    id<MTLFunction> ffn = [lib newFunctionWithName:@"kido_present_fs"];
    if (vfn && ffn) {
      MTLRenderPipelineDescriptor *rpd = [[MTLRenderPipelineDescriptor alloc] init];
      rpd.vertexFunction = vfn;
      rpd.fragmentFunction = ffn;
      rpd.colorAttachments[0].pixelFormat = MTLPixelFormatBGRA8Unorm;
      _scalePSO = [device newRenderPipelineStateWithDescriptor:rpd error:&compileErr];
    }
  }
  if (!_scalePSO) {
    kido_vmm_logf("virtio-metal display: scale pipeline compile warning: %s",
                  compileErr.localizedDescription.UTF8String ?: "unknown");
  }

  MTLSamplerDescriptor *sd = [[MTLSamplerDescriptor alloc] init];
  sd.minFilter = MTLSamplerMinMagFilterLinear;
  sd.magFilter = MTLSamplerMinMagFilterLinear;
  sd.mipFilter = MTLSamplerMipFilterNotMipmapped;
  sd.sAddressMode = MTLSamplerAddressModeClampToEdge;
  sd.tAddressMode = MTLSamplerAddressModeClampToEdge;
  _linearSampler = [device newSamplerStateWithDescriptor:sd];

  dispatch_queue_attr_t dqAttr =
      dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, QOS_CLASS_USER_INTERACTIVE, 0);
  _displayQueue = dispatch_queue_create("sh.kido.vmm.metal.display", dqAttr);
  _inputQueue = dispatch_queue_create("sh.kido.vmm.metal.input", dqAttr);
  dispatch_queue_attr_t cqAttr =
      dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, QOS_CLASS_UTILITY, 0);
  _captureQueue = dispatch_queue_create("sh.kido.vmm.metal.capture", cqAttr);
  _presentGroup = dispatch_group_create();
  _captureGroup = dispatch_group_create();

  /* Create native macOS NSWindow + CAMetalLayer-backed NSView on main thread. */
  NSRect rect = NSMakeRect(0, 0, (CGFloat)width, (CGFloat)height);
  NSWindowStyleMask style = NSWindowStyleMaskTitled | NSWindowStyleMaskClosable |
                            NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable;
  NSWindow *win = [[NSWindow alloc] initWithContentRect:rect
                                              styleMask:style
                                                backing:NSBackingStoreBuffered
                                                  defer:NO];
  if (!win) {
    if (errorOut) {
      *errorOut = [NSError errorWithDomain:@"sh.kido.metal.display"
                                      code:3
                                  userInfo:@{NSLocalizedDescriptionKey : @"failed to create macOS display window"}];
    }
    return nil;
  }

  CGFloat scale = win.backingScaleFactor;
  if (scale < 1.0) scale = NSScreen.mainScreen ? NSScreen.mainScreen.backingScaleFactor : 1.0;
  if (scale < 1.0) scale = 1.0;
  if (scale > 4.0) scale = 4.0;

  KidoMetalDisplayView *view = [[KidoMetalDisplayView alloc] initWithFrame:rect device:device scale:scale];
  __weak KidoMetalDisplay *weakSelf = self;
  view.onGeometryChange = ^(CGSize pointsSize, CGFloat newScale) {
    KidoMetalDisplay *strongSelf = weakSelf;
    if (!strongSelf) return;
    [strongSelf updateGeometryWithPoints:pointsSize scale:newScale markResized:YES];
  };
  view.onInputEvent = ^(kmtl_input_event_t ev) {
    KidoMetalDisplay *strongSelf = weakSelf;
    if (!strongSelf) return;
    [strongSelf handleNSEventInput:ev];
  };

  win.contentView = view;
  win.acceptsMouseMovedEvents = YES;
  [win makeFirstResponder:view];
  win.title = _baseTitle;
  win.releasedWhenClosed = NO;
  win.delegate = self;
  win.minSize = NSMakeSize(KMTL_DISPLAY_MIN_DIM, KMTL_DISPLAY_MIN_DIM);
  [win center];

  _window = win;
  _displayView = view;
  _metalLayer = view.metalLayer;

  [self probeHostScreen:win.screen ?: NSScreen.mainScreen];
  [self updateGeometryWithPoints:rect.size scale:scale markResized:NO];
  [self setupGCMouse];

  kido_vmm_logf("virtio-metal display ready: %ux%u pt (%ux%u px @ %.2fx, %uHz) title=\"%s\"%s%s",
                _windowWidth, _windowHeight, _backingWidth, _backingHeight,
                (double)_scaleMilli / 1000.0, _maxRefreshHz, _baseTitle.UTF8String,
                _capturePath ? " capture=" : "", _capturePath ? _capturePath.UTF8String : "");
  return self;
}

- (nullable instancetype)initHeadlessWithDevice:(id<MTLDevice>)device
                                          width:(uint32_t)width
                                         height:(uint32_t)height
                                    capturePath:(nullable NSString *)capturePath
                                          error:(NSError **)errorOut {
  self = [super init];
  if (!self) return nil;

  if (!device) {
    if (errorOut) {
      *errorOut = [NSError errorWithDomain:@"sh.kido.metal.display"
                                      code:1
                                  userInfo:@{NSLocalizedDescriptionKey : @"no Metal GPU device for headless display"}];
    }
    return nil;
  }

  uint32_t maxDim = kmtl_probe_max_tex_dim(device);
  if (width < KMTL_DISPLAY_MIN_DIM || width > maxDim ||
      height < KMTL_DISPLAY_MIN_DIM || height > maxDim) {
    width = KMTL_DISP_DEF_W;
    height = KMTL_DISP_DEF_H;
  }

  _geomLock = OS_UNFAIR_LOCK_INIT;
  _mbLock = OS_UNFAIR_LOCK_INIT;
  _rbLock = OS_UNFAIR_LOCK_INIT;
  _inputLock = OS_UNFAIR_LOCK_INIT;
  _rbPool = [NSMutableArray arrayWithCapacity:2];
  _mbPresentingIdx = -1;
  _mbLatestIdx = -1;
  _device = device;
  _initialWidth = width;
  _initialHeight = height;
  _baseTitle = @"Kido Headless Display";
  _capturePath = (capturePath.length > 0) ? [capturePath copy] : nil;
  _captureEvery = parseCaptureEveryEnv();
  _lastDisplaySync = NO;
  atomic_init(&_lastDisplaySyncAtomic, false);
  atomic_init(&_stateFlagsAtomic, KMTL_SURFACE_STATE_HIDDEN);
  atomic_init(&_lastModFlags, 0u);
  atomic_init(&_lastPtrXQ16, 0);
  atomic_init(&_lastPtrYQ16, 0);
  atomic_init(&_lastGCScrollNs, 0);
  atomic_init(&_gcActiveAtomic, false);
  atomic_init(&_gcCountAtomic, 0u);
  _headless = YES;
  uint32_t inCaps = KMTL_INPUT_CAP_REL_PTR | KMTL_INPUT_CAP_ABS_PTR |
                    KMTL_INPUT_CAP_SCROLL | KMTL_INPUT_CAP_GESTURE | KMTL_INPUT_CAP_TOUCH;
  kmtl_input_mux_init(&_inputMux, true, inCaps);
  _inputRingInit = kmtl_input_ring_init(&_inputRing, KMTL_IN_RING_DEF_CAP,
                                        KMTL_INPUT_TIER_FRAME_SYNC, 0u, inCaps);
  atomic_init(&_presentSeq, 0);
  atomic_init(&_submittedFrames, 0);
  atomic_init(&_shuttingDown, false);
  atomic_init(&_captureBusy, false);

  _presentQueue = [device newCommandQueue];
  _presentEvent = [device newSharedEvent];
  if (!_presentQueue || !_presentEvent) {
    if (errorOut) {
      *errorOut = [NSError errorWithDomain:@"sh.kido.metal.display"
                                      code:2
                                  userInfo:@{NSLocalizedDescriptionKey : @"failed to create headless presentation queue"}];
    }
    return nil;
  }

  if (_capturePath.length > 0) {
    NSError *compileErr = nil;
    id<MTLLibrary> lib = [device newLibraryWithSource:kKidoPresentShaderMSL options:nil error:&compileErr];
    if (lib) {
      id<MTLFunction> vfn = [lib newFunctionWithName:@"kido_present_vs"];
      id<MTLFunction> ffn = [lib newFunctionWithName:@"kido_present_fs"];
      if (vfn && ffn) {
        MTLRenderPipelineDescriptor *rpd = [[MTLRenderPipelineDescriptor alloc] init];
        rpd.vertexFunction = vfn;
        rpd.fragmentFunction = ffn;
        rpd.colorAttachments[0].pixelFormat = MTLPixelFormatBGRA8Unorm;
        _scalePSO = [device newRenderPipelineStateWithDescriptor:rpd error:&compileErr];
      }
    }
    MTLSamplerDescriptor *sd = [[MTLSamplerDescriptor alloc] init];
    sd.minFilter = MTLSamplerMinMagFilterLinear;
    sd.magFilter = MTLSamplerMinMagFilterLinear;
    sd.mipFilter = MTLSamplerMipFilterNotMipmapped;
    sd.sAddressMode = MTLSamplerAddressModeClampToEdge;
    sd.tAddressMode = MTLSamplerAddressModeClampToEdge;
    _linearSampler = [device newSamplerStateWithDescriptor:sd];
  }

  dispatch_queue_attr_t dqAttr =
      dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, QOS_CLASS_USER_INTERACTIVE, 0);
  _displayQueue = dispatch_queue_create("sh.kido.vmm.metal.display.headless", dqAttr);
  dispatch_queue_attr_t cqAttr =
      dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, QOS_CLASS_UTILITY, 0);
  _captureQueue = dispatch_queue_create("sh.kido.vmm.metal.capture.headless", cqAttr);
  _presentGroup = dispatch_group_create();
  _captureGroup = dispatch_group_create();

  _maxRefreshHz = 60u;
  _physWidthCm = (width >= 3840u) ? 60u : 53u;
  _physHeightCm = (width >= 3840u) ? 34u : 30u;
  _legacyMfgId = 0x2c8fu;
  _productId = 0x1090u;
  _screenProductName = @"Kido Headless Display";
  [self updateGeometryWithPoints:CGSizeMake(width, height) scale:1.0 markResized:NO];
  kido_vmm_logf("virtio-metal headless Black-Hole display ready: %ux%u px%s%s",
                _backingWidth, _backingHeight,
                _capturePath ? " capture=" : "", _capturePath ? _capturePath.UTF8String : "");
  return self;
}

- (void)probeHostScreen:(nullable NSScreen *)screen {
  uint32_t maxHz = 60u;
  uint16_t wCm = 60u;
  uint16_t hCm = 34u;
  uint16_t vendor = 0x2c8fu;
  uint16_t prod = 0x1090u;
  NSString *prodName = @"Host Display";

  if (screen) {
    NSInteger fps = screen.maximumFramesPerSecond;
    if (fps >= 24 && fps <= 360) {
      maxHz = (uint32_t)fps;
    }
    if (screen.localizedName.length > 0) {
      prodName = [screen.localizedName copy];
    }
    NSNumber *screenNum = screen.deviceDescription[@"NSScreenNumber"];
    if (screenNum) {
      CGDirectDisplayID did = (CGDirectDisplayID)screenNum.unsignedIntValue;
      CGSize mm = CGDisplayScreenSize(did);
      if (isfinite(mm.width) && mm.width >= 100.0 && isfinite(mm.height) && mm.height >= 100.0) {
        double wc = floor((mm.width + 5.0) / 10.0);
        double hc = floor((mm.height + 5.0) / 10.0);
        if (wc >= 10.0 && wc <= 65535.0) wCm = (uint16_t)wc;
        if (hc >= 10.0 && hc <= 65535.0) hCm = (uint16_t)hc;
      }
      uint32_t v = CGDisplayVendorNumber(did);
      uint32_t m = CGDisplayModelNumber(did);
      if (v != 0u) vendor = (uint16_t)(v & 0xffffu);
      if (m != 0u) prod = (uint16_t)(m & 0xffffu);
    }
  }

  os_unfair_lock_lock(&_geomLock);
  _maxRefreshHz = maxHz;
  _physWidthCm = wCm;
  _physHeightCm = hCm;
  _legacyMfgId = vendor;
  _productId = prod;
  _screenProductName = prodName;
  os_unfair_lock_unlock(&_geomLock);
}

- (uint32_t)maxRefreshHz {
  os_unfair_lock_lock(&_geomLock);
  uint32_t hz = _preferredRefreshOverride ? _preferredRefreshOverride : (_maxRefreshHz ? _maxRefreshHz : 60u);
  os_unfair_lock_unlock(&_geomLock);
  return hz;
}

- (void)setPreferredScale:(uint32_t)scaleFactor refreshHz:(uint32_t)refreshHz {
  os_unfair_lock_lock(&_geomLock);
  if (scaleFactor == 1u || scaleFactor == 2u) {
    _preferredScaleOverride = scaleFactor;
    uint32_t sm = scaleFactor * 1000u;
    _scaleMilli = sm;
    if (_headless) {
      uint32_t bw = _backingWidth ? _backingWidth : _initialWidth;
      uint32_t bh = _backingHeight ? _backingHeight : _initialHeight;
      _backingWidth = bw;
      _backingHeight = bh;
      _windowWidth = (bw >= scaleFactor) ? (bw / scaleFactor) : 1u;
      _windowHeight = (bh >= scaleFactor) ? (bh / scaleFactor) : 1u;
    }
  }
  if (refreshHz == 60u || refreshHz == 120u) {
    _preferredRefreshOverride = refreshHz;
  }
  os_unfair_lock_unlock(&_geomLock);
  if (!_headless && (scaleFactor == 1u || scaleFactor == 2u) && _metalLayer) {
    _metalLayer.contentsScale = (CGFloat)scaleFactor;
    [_displayView syncLayerGeometry];
  }
}

- (void)fillDisplayInfoV2:(kido_display_info_wire_v2_t *)outInfo {
  if (!outInfo) return;
  os_unfair_lock_lock(&_geomLock);
  uint32_t bw = _backingWidth ? _backingWidth : _initialWidth;
  uint32_t bh = _backingHeight ? _backingHeight : _initialHeight;
  uint32_t sm = _scaleMilli ? _scaleMilli : 1000u;
  uint32_t hz = _preferredRefreshOverride ? _preferredRefreshOverride : (_maxRefreshHz ? _maxRefreshHz : 60u);
  uint32_t scOverride = _preferredScaleOverride;
  uint16_t wCm = _physWidthCm ? _physWidthCm : 60u;
  uint16_t hCm = _physHeightCm ? _physHeightCm : 34u;
  uint16_t vendor = _legacyMfgId;
  uint16_t prod = _productId;
  NSString *name = _screenProductName ?: _baseTitle;
  os_unfair_lock_unlock(&_geomLock);

  uint32_t scale120 = 0u;
  if (scOverride == 2u) {
    scale120 = KIDO_DISPLAY_SCALE_2X;
  } else if (scOverride == 1u) {
    scale120 = KIDO_DISPLAY_SCALE_1X;
  } else if (sm >= 1500u || (bw >= 3840u && bh >= 2160u)) {
    scale120 = KIDO_DISPLAY_SCALE_2X;
  } else {
    scale120 = KIDO_DISPLAY_SCALE_1X;
  }

  const char mfg_app[3] = {'A', 'P', 'P'};
  const char mfg_kdo[3] = {'K', 'D', 'O'};
  const char *mfg = (vendor == 0x0610u) ? mfg_app : mfg_kdo;
  kido_display_info_encode_v2(outInfo,
                              name.UTF8String,
                              mfg,
                              vendor,
                              prod,
                              wCm,
                              hCm,
                              bw,
                              bh,
                              hz * 1000u,
                              scale120,
                              KIDO_DISPLAY_TRANSPORT_DP);
}

- (BOOL)isHeadless {
  return _headless;
}

- (BOOL)isGCMouseActive {
  return atomic_load_explicit(&_gcActiveAtomic, memory_order_acquire) ? YES : NO;
}

- (uint32_t)gcMouseCount {
  return atomic_load_explicit(&_gcCountAtomic, memory_order_acquire);
}

- (void)dealloc {
  if (_gcConnectObs) {
    [[NSNotificationCenter defaultCenter] removeObserver:_gcConnectObs];
    _gcConnectObs = nil;
  }
  if (_gcDisconnectObs) {
    [[NSNotificationCenter defaultCenter] removeObserver:_gcDisconnectObs];
    _gcDisconnectObs = nil;
  }
  if (_inputRingInit) {
    kmtl_input_ring_destroy(&_inputRing);
    _inputRingInit = NO;
  }
}

#pragma mark - GCMouse Raw Input & Input Multiplexer

- (void)syncInputMuxStateWithLog:(BOOL)logTransition {
  if (!_inputRingInit) return;
  uint64_t nowNs = kmtl_mach_continuous_ns();
  uint32_t mods = atomic_load_explicit(&_lastModFlags, memory_order_relaxed);
  int32_t px = atomic_load_explicit(&_lastPtrXQ16, memory_order_relaxed);
  int32_t py = atomic_load_explicit(&_lastPtrYQ16, memory_order_relaxed);

  os_unfair_lock_lock(&_inputLock);
  bool changed = kmtl_input_mux_sync(&_inputMux, &_inputRing, nowNs, mods, px, py);
  bool active = _inputMux.raw_active;
  uint32_t count = _inputMux.raw_mouse_count;
  bool focused = _inputMux.window_focused;
  os_unfair_lock_unlock(&_inputLock);

  atomic_store_explicit(&_gcActiveAtomic, active, memory_order_release);
  atomic_store_explicit(&_gcCountAtomic, count, memory_order_release);
  if (logTransition && changed) {
    kido_vmm_logf("virtio-metal input: tier=%s (GCMouse count=%u focused=%d)",
                  active ? "RAW_HID (GCMouse uncoalesced)" : "FRAME_SYNC (AppKit NSEvent)",
                  count, focused ? 1 : 0);
  }
}

- (void)setWindowFocused:(BOOL)focused {
  if (!_inputRingInit || _headless) return;
  uint64_t nowNs = kmtl_mach_continuous_ns();
  uint32_t mods = atomic_load_explicit(&_lastModFlags, memory_order_relaxed);
  int32_t px = atomic_load_explicit(&_lastPtrXQ16, memory_order_relaxed);
  int32_t py = atomic_load_explicit(&_lastPtrYQ16, memory_order_relaxed);

  os_unfair_lock_lock(&_inputLock);
  bool prevFocused = _inputMux.window_focused;
  _inputMux.window_focused = focused ? true : false;
  bool changed = kmtl_input_mux_sync(&_inputMux, &_inputRing, nowNs, mods, px, py);
  bool active = _inputMux.raw_active;
  uint32_t count = _inputMux.raw_mouse_count;
  if (prevFocused != _inputMux.window_focused) {
    kmtl_input_event_t fev = {
      .timestamp_ns = nowNs,
      .type = KMTL_IN_EV_FOCUS,
      .code = focused ? 1u : 0u,
      .flags = mods,
      .x_q16 = px,
      .y_q16 = py,
    };
    (void)kmtl_input_mux_push_live(&_inputMux, &_inputRing, fev);
  }
  os_unfair_lock_unlock(&_inputLock);

  atomic_store_explicit(&_gcActiveAtomic, active, memory_order_release);
  atomic_store_explicit(&_gcCountAtomic, count, memory_order_release);
  if (changed) {
    kido_vmm_logf("virtio-metal input: tier=%s (GCMouse count=%u focused=%d)",
                  active ? "RAW_HID (GCMouse uncoalesced)" : "FRAME_SYNC (AppKit NSEvent)",
                  count, focused ? 1 : 0);
  }
}

- (void)setGCMouseCount:(uint32_t)count {
  os_unfair_lock_lock(&_inputLock);
  _inputMux.raw_mouse_count = count;
  os_unfair_lock_unlock(&_inputLock);
  [self syncInputMuxStateWithLog:YES];
}

- (void)handleNSEventInput:(kmtl_input_event_t)ev {
  if (!_inputRingInit || atomic_load_explicit(&_shuttingDown, memory_order_acquire)) return;
  uint32_t mods = ev.flags & (KMTL_INPUT_MOD_SHIFT | KMTL_INPUT_MOD_CTRL |
                              KMTL_INPUT_MOD_ALT | KMTL_INPUT_MOD_META | KMTL_INPUT_MOD_CAPS);
  atomic_store_explicit(&_lastModFlags, mods, memory_order_relaxed);
  if (ev.type == KMTL_IN_EV_PTR_MOVE || ev.type == KMTL_IN_EV_BTN_DOWN ||
      ev.type == KMTL_IN_EV_BTN_UP || ev.type == KMTL_IN_EV_SCROLL) {
    atomic_store_explicit(&_lastPtrXQ16, ev.x_q16, memory_order_relaxed);
    atomic_store_explicit(&_lastPtrYQ16, ev.y_q16, memory_order_relaxed);
  }

  uint64_t nowNs = kmtl_mach_continuous_ns();
  ev.timestamp_ns = nowNs;
  bool preciseScroll = (ev.flags & KMTL_INPUT_FLAG_PRECISE) != 0;
  uint64_t lastGCScroll = (uint64_t)atomic_load_explicit(&_lastGCScrollNs, memory_order_relaxed);
  bool recentGCScroll = (lastGCScroll > 0 && nowNs >= lastGCScroll &&
                         (nowNs - lastGCScroll) < KMTL_GC_SCROLL_WIN_NS);

  os_unfair_lock_lock(&_inputLock);
  if (!kmtl_input_mux_suppress_os(&_inputMux, ev.type, preciseScroll, recentGCScroll)) {
    (void)kmtl_input_mux_push_live(&_inputMux, &_inputRing, ev);
  }
  os_unfair_lock_unlock(&_inputLock);
}

- (void)handleGCMouseMoveDX:(float)deltaX dy:(float)deltaY {
  if (!_inputRingInit || atomic_load_explicit(&_shuttingDown, memory_order_acquire)) return;
  if (deltaX == 0.0f && deltaY == 0.0f) return;
  uint64_t nowNs = kmtl_mach_continuous_ns();
  /* GCMouse deltaY is positive upward; flip to top-left screen coordinates (+down). */
  int32_t dxQ16 = kmtl_double_to_q16((double)deltaX);
  int32_t dyQ16 = kmtl_double_to_q16(-(double)deltaY);
  uint32_t mods = atomic_load_explicit(&_lastModFlags, memory_order_relaxed);
  int32_t px = atomic_load_explicit(&_lastPtrXQ16, memory_order_relaxed);
  int32_t py = atomic_load_explicit(&_lastPtrYQ16, memory_order_relaxed);

  os_unfair_lock_lock(&_inputLock);
  if (!_inputMux.raw_active) {
    os_unfair_lock_unlock(&_inputLock);
    return;
  }
  kmtl_input_event_t ev = {
    .timestamp_ns = nowNs,
    .type = KMTL_IN_EV_PTR_MOVE,
    .code = 0u,
    .flags = KMTL_INPUT_FLAG_RAW | mods,
    .x_q16 = px,
    .y_q16 = py,
    .dx_q16 = dxQ16,
    .dy_q16 = dyQ16,
  };
  (void)kmtl_input_mux_push_live(&_inputMux, &_inputRing, ev);
  os_unfair_lock_unlock(&_inputLock);
}

- (void)handleGCMouseButton:(uint16_t)code pressed:(BOOL)pressed {
  if (!_inputRingInit || atomic_load_explicit(&_shuttingDown, memory_order_acquire)) return;
  uint64_t nowNs = kmtl_mach_continuous_ns();
  uint32_t mods = atomic_load_explicit(&_lastModFlags, memory_order_relaxed);
  int32_t px = atomic_load_explicit(&_lastPtrXQ16, memory_order_relaxed);
  int32_t py = atomic_load_explicit(&_lastPtrYQ16, memory_order_relaxed);

  os_unfair_lock_lock(&_inputLock);
  if (!_inputMux.raw_active) {
    os_unfair_lock_unlock(&_inputLock);
    return;
  }
  kmtl_input_mux_note_btn(&_inputMux, code, pressed ? true : false);
  kmtl_input_event_t ev = {
    .timestamp_ns = nowNs,
    .type = pressed ? KMTL_IN_EV_BTN_DOWN : KMTL_IN_EV_BTN_UP,
    .code = code,
    .flags = KMTL_INPUT_FLAG_RAW | mods,
    .x_q16 = px,
    .y_q16 = py,
  };
  (void)kmtl_input_mux_push_live(&_inputMux, &_inputRing, ev);
  os_unfair_lock_unlock(&_inputLock);
}

- (void)handleGCMouseScrollX:(float)xValue y:(float)yValue {
  if (!_inputRingInit || atomic_load_explicit(&_shuttingDown, memory_order_acquire)) return;
  if (xValue == 0.0f && yValue == 0.0f) return;
  uint64_t nowNs = kmtl_mach_continuous_ns();
  uint32_t mods = atomic_load_explicit(&_lastModFlags, memory_order_relaxed);
  int32_t px = atomic_load_explicit(&_lastPtrXQ16, memory_order_relaxed);
  int32_t py = atomic_load_explicit(&_lastPtrYQ16, memory_order_relaxed);

  os_unfair_lock_lock(&_inputLock);
  if (!_inputMux.raw_active) {
    os_unfair_lock_unlock(&_inputLock);
    return;
  }
  atomic_store_explicit(&_lastGCScrollNs, nowNs, memory_order_relaxed);
  kmtl_input_event_t ev = {
    .timestamp_ns = nowNs,
    .type = KMTL_IN_EV_SCROLL,
    .code = 0u,
    .flags = KMTL_INPUT_FLAG_RAW | mods,
    .x_q16 = px,
    .y_q16 = py,
    .dx_q16 = kmtl_double_to_q16((double)xValue),
    .dy_q16 = kmtl_double_to_q16((double)yValue),
  };
  (void)kmtl_input_mux_push_live(&_inputMux, &_inputRing, ev);
  os_unfair_lock_unlock(&_inputLock);
}

- (void)bindGCButton:(nullable GCControllerButtonInput *)btn code:(uint16_t)code {
  if (!btn) return;
  __weak KidoMetalDisplay *weakSelf = self;
  btn.pressedChangedHandler = ^(GCControllerButtonInput *b, float value, BOOL pressed) {
    (void)b;
    (void)value;
    KidoMetalDisplay *strongSelf = weakSelf;
    if (!strongSelf) return;
    [strongSelf handleGCMouseButton:code pressed:pressed];
  };
}

- (void)clearGCMouseHandlers:(GCMouse *)mouse {
  GCMouseInput *mi = mouse.mouseInput;
  if (!mi) return;
  mi.mouseMovedHandler = nil;
  if (mi.scroll) mi.scroll.valueChangedHandler = nil;
  if (mi.leftButton) mi.leftButton.pressedChangedHandler = nil;
  if (mi.rightButton) mi.rightButton.pressedChangedHandler = nil;
  if (mi.middleButton) mi.middleButton.pressedChangedHandler = nil;
  for (GCControllerButtonInput *btn in mi.auxiliaryButtons) {
    btn.pressedChangedHandler = nil;
  }
}

- (void)attachGCMouse:(GCMouse *)mouse {
  if (!mouse || _headless || atomic_load_explicit(&_shuttingDown, memory_order_acquire)) return;
  if (!_attachedMice) _attachedMice = [NSMutableSet set];
  if ([_attachedMice containsObject:mouse]) return;
  [_attachedMice addObject:mouse];

  if (_inputQueue) {
    mouse.handlerQueue = _inputQueue;
  }
  GCMouseInput *mi = mouse.mouseInput;
  if (mi) {
    __weak KidoMetalDisplay *weakSelf = self;
    mi.mouseMovedHandler = ^(GCMouseInput *m, float deltaX, float deltaY) {
      (void)m;
      KidoMetalDisplay *strongSelf = weakSelf;
      if (!strongSelf) return;
      [strongSelf handleGCMouseMoveDX:deltaX dy:deltaY];
    };
    if (mi.scroll) {
      mi.scroll.valueChangedHandler = ^(GCControllerDirectionPad *dpad, float xValue, float yValue) {
        (void)dpad;
        if (xValue == 0.0f && yValue == 0.0f) return;
        KidoMetalDisplay *strongSelf = weakSelf;
        if (!strongSelf) return;
        [strongSelf handleGCMouseScrollX:xValue y:yValue];
      };
    }
    [self bindGCButton:mi.leftButton code:0u];
    [self bindGCButton:mi.rightButton code:1u];
    [self bindGCButton:mi.middleButton code:2u];
    NSArray<GCControllerButtonInput *> *aux = mi.auxiliaryButtons;
    for (NSUInteger i = 0; i < aux.count && (3u + i) < KMTL_IN_MAX_BTNS; i++) {
      [self bindGCButton:aux[i] code:(uint16_t)(3u + i)];
    }
  }

  uint32_t count = (uint32_t)_attachedMice.count;
  const char *vendor = (mouse.vendorName.length > 0) ? mouse.vendorName.UTF8String : "Generic HID Mouse";
  const char *cat = (mouse.productCategory.length > 0) ? mouse.productCategory.UTF8String : "Mouse";
  kido_vmm_logf("virtio-metal input: GCMouse connected (%s, category=%s, total=%u)",
                vendor, cat, count);
  [self setGCMouseCount:count];
}

- (void)detachGCMouse:(GCMouse *)mouse {
  if (!mouse || !_attachedMice || ![_attachedMice containsObject:mouse]) return;
  [self clearGCMouseHandlers:mouse];
  [_attachedMice removeObject:mouse];
  uint32_t count = (uint32_t)_attachedMice.count;
  const char *vendor = (mouse.vendorName.length > 0) ? mouse.vendorName.UTF8String : "Generic HID Mouse";
  kido_vmm_logf("virtio-metal input: GCMouse disconnected (%s, remaining=%u)", vendor, count);
  [self setGCMouseCount:count];
}

- (void)setupGCMouse {
  if (_headless) return;
  _attachedMice = [NSMutableSet set];
  __weak KidoMetalDisplay *weakSelf = self;
  NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
  NSOperationQueue *mainQ = [NSOperationQueue mainQueue];

  _gcConnectObs = [nc addObserverForName:GCMouseDidConnectNotification
                                  object:nil
                                   queue:mainQ
                              usingBlock:^(NSNotification *note) {
                                KidoMetalDisplay *strongSelf = weakSelf;
                                if (!strongSelf) return;
                                GCMouse *mouse = (GCMouse *)note.object;
                                if ([mouse isKindOfClass:[GCMouse class]]) {
                                  [strongSelf attachGCMouse:mouse];
                                }
                              }];
  _gcDisconnectObs = [nc addObserverForName:GCMouseDidDisconnectNotification
                                     object:nil
                                      queue:mainQ
                                 usingBlock:^(NSNotification *note) {
                                   KidoMetalDisplay *strongSelf = weakSelf;
                                   if (!strongSelf) return;
                                   GCMouse *mouse = (GCMouse *)note.object;
                                   if ([mouse isKindOfClass:[GCMouse class]]) {
                                     [strongSelf detachGCMouse:mouse];
                                   }
                                 }];

  NSArray<GCMouse *> *existing = [GCMouse mice];
  for (GCMouse *mouse in existing) {
    [self attachGCMouse:mouse];
  }
}

- (void)teardownGCMouse {
  if (_gcConnectObs) {
    [[NSNotificationCenter defaultCenter] removeObserver:_gcConnectObs];
    _gcConnectObs = nil;
  }
  if (_gcDisconnectObs) {
    [[NSNotificationCenter defaultCenter] removeObserver:_gcDisconnectObs];
    _gcDisconnectObs = nil;
  }
  if (_attachedMice.count > 0) {
    NSArray<GCMouse *> *mice = [_attachedMice allObjects];
    for (GCMouse *mouse in mice) {
      [self clearGCMouseHandlers:mouse];
    }
    [_attachedMice removeAllObjects];
  }
  os_unfair_lock_lock(&_inputLock);
  _inputMux.raw_mouse_count = 0;
  _inputMux.window_focused = false;
  if (_inputRingInit) {
    (void)kmtl_input_mux_sync(&_inputMux, &_inputRing, kmtl_mach_continuous_ns(), 0u, 0, 0);
  }
  os_unfair_lock_unlock(&_inputLock);
  atomic_store_explicit(&_gcActiveAtomic, false, memory_order_release);
  atomic_store_explicit(&_gcCountAtomic, 0u, memory_order_release);
}

- (BOOL)pushInputEvent:(kmtl_input_event_t)ev {
  if (!_inputRingInit) return NO;
  return kmtl_input_ring_push(&_inputRing, &ev) ? YES : NO;
}

- (uint32_t)pollInputEvents:(kmtl_input_event_t *_Nullable)outEvents
                   maxCount:(uint32_t)maxCount
                    outResp:(kmtl_input_poll_resp_t *_Nullable)outResp {
  if (!_inputRingInit) {
    if (outResp) memset(outResp, 0, sizeof(*outResp));
    return 0;
  }
  return kmtl_input_ring_poll(&_inputRing, outEvents, maxCount, outResp);
}

- (void)setInputCapsTier:(uint32_t)tier sourceMaxHz:(uint32_t)maxHz capFlags:(uint32_t)capFlags {
  if (!_inputRingInit) return;
  kmtl_input_ring_set_caps(&_inputRing, tier, maxHz, capFlags);
}

- (BOOL)quiesceUntilUptimeNs:(uint64_t)deadlineNs hasDeadline:(BOOL)hasDeadline {
  if (_presentGroup) {
    dispatch_time_t wt = DISPATCH_TIME_FOREVER;
    if (hasDeadline) {
      uint64_t now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
      if (now >= deadlineNs) return NO;
      uint64_t rem = deadlineNs - now;
      wt = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(rem > (uint64_t)INT64_MAX ? (uint64_t)INT64_MAX : rem));
    }
    if (dispatch_group_wait(_presentGroup, wt) != 0) return NO;
  }
  if (_captureGroup) {
    dispatch_time_t wt = DISPATCH_TIME_FOREVER;
    if (hasDeadline) {
      uint64_t now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
      if (now >= deadlineNs) return NO;
      uint64_t rem = deadlineNs - now;
      wt = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(rem > (uint64_t)INT64_MAX ? (uint64_t)INT64_MAX : rem));
    }
    if (dispatch_group_wait(_captureGroup, wt) != 0) return NO;
  }
  return YES;
}

- (void)quiesce {
  uint64_t dl = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) + 5ULL * NSEC_PER_SEC;
  (void)[self quiesceUntilUptimeNs:dl hasDeadline:YES];
}

- (uint64_t)presentEventValue {
  uint64_t seq = (uint64_t)atomic_load(&_presentSeq);
  uint64_t evVal = _presentEvent ? _presentEvent.signaledValue : 0;
  return evVal > seq ? evVal : seq;
}

- (void)restorePresentEventValue:(uint64_t)value {
  if (value > 0) {
    atomic_store(&_presentSeq, value);
    if (_presentEvent) _presentEvent.signaledValue = value;
  }
}

- (void)syncStateFlagsLocked {
  uint32_t sf = 0;
  if (_windowClosed) sf |= KMTL_SURFACE_STATE_CLOSED;
  if (_windowResized) sf |= KMTL_SURFACE_STATE_RESIZED;
  if (_headless && _shouldReadbackFrame == nil) sf |= KMTL_SURFACE_STATE_HIDDEN;
  atomic_store_explicit(&_stateFlagsAtomic, sf, memory_order_release);
}

- (void)updateGeometryWithPoints:(CGSize)pts scale:(CGFloat)scale markResized:(BOOL)markResized {
  os_unfair_lock_lock(&_geomLock);
  uint32_t scOverride = _preferredScaleOverride;
  os_unfair_lock_unlock(&_geomLock);
  if (scOverride == 1u || scOverride == 2u) {
    scale = (CGFloat)scOverride;
  }
  if (scale < 1.0) scale = 1.0;
  if (scale > 4.0) scale = 4.0;
  uint32_t ww = (uint32_t)lround(MAX(1.0, pts.width));
  uint32_t wh = (uint32_t)lround(MAX(1.0, pts.height));
  uint32_t bw = (uint32_t)lround(MAX(1.0, pts.width * scale));
  uint32_t bh = (uint32_t)lround(MAX(1.0, pts.height * scale));
  if (bw > KMTL_SURFACE_MAX_DIM) bw = KMTL_SURFACE_MAX_DIM;
  if (bh > KMTL_SURFACE_MAX_DIM) bh = KMTL_SURFACE_MAX_DIM;
  uint32_t sm = (uint32_t)lround(scale * 1000.0);

  os_unfair_lock_lock(&_geomLock);
  BOOL changed = (bw != _backingWidth || bh != _backingHeight || sm != _scaleMilli);
  _windowWidth = ww;
  _windowHeight = wh;
  _backingWidth = bw;
  _backingHeight = bh;
  _scaleMilli = sm;
  if (markResized && changed) {
    _windowResized = YES;
  }
  [self syncStateFlagsLocked];
  os_unfair_lock_unlock(&_geomLock);
}

- (void)showWindow {
  NSWindow *win = _window;
  if (!win) return;
  [win makeKeyAndOrderFront:nil];
  if (@available(macOS 14.0, *)) {
    [NSApp activate];
  }
  [self setWindowFocused:win.isKeyWindow];
}

- (BOOL)isClosed {
  return (atomic_load_explicit(&_stateFlagsAtomic, memory_order_acquire) & KMTL_SURFACE_STATE_CLOSED) != 0;
}

- (void)getGeometryOutWidth:(uint32_t *_Nullable)backingW
                     height:(uint32_t *_Nullable)backingH
                windowWidth:(uint32_t *_Nullable)winW
               windowHeight:(uint32_t *_Nullable)winH
                 scaleMilli:(uint32_t *_Nullable)scaleMilli
                 stateFlags:(uint32_t *_Nullable)stateFlags {
  if (!backingW && !backingH && !winW && !winH && !scaleMilli) {
    if (stateFlags) {
      *stateFlags = atomic_load_explicit(&_stateFlagsAtomic, memory_order_acquire);
    }
    return;
  }
  os_unfair_lock_lock(&_geomLock);
  if (backingW) *backingW = _backingWidth;
  if (backingH) *backingH = _backingHeight;
  if (winW) *winW = _windowWidth;
  if (winH) *winH = _windowHeight;
  if (scaleMilli) *scaleMilli = _scaleMilli;
  if (stateFlags) {
    uint32_t sf = 0;
    if (_windowClosed) sf |= KMTL_SURFACE_STATE_CLOSED;
    if (_windowResized) sf |= KMTL_SURFACE_STATE_RESIZED;
    if (_headless && _shouldReadbackFrame == nil) sf |= KMTL_SURFACE_STATE_HIDDEN;
    *stateFlags = sf;
  }
  os_unfair_lock_unlock(&_geomLock);
}

- (void)clearResizedFlag {
  os_unfair_lock_lock(&_geomLock);
  _windowResized = NO;
  [self syncStateFlagsLocked];
  os_unfair_lock_unlock(&_geomLock);
}

- (void)setDisplaySyncEnabled:(BOOL)enabled {
  if (atomic_load_explicit(&_lastDisplaySyncAtomic, memory_order_relaxed) == (bool)enabled) {
    return;
  }
  os_unfair_lock_lock(&_geomLock);
  BOOL changed = (_lastDisplaySync != enabled);
  _lastDisplaySync = enabled;
  atomic_store_explicit(&_lastDisplaySyncAtomic, (bool)enabled, memory_order_relaxed);
  os_unfair_lock_unlock(&_geomLock);
  if (!changed) return;

  CAMetalLayer *ml = _metalLayer;
  if (!ml) return;
  dispatch_async(dispatch_get_main_queue(), ^{
    ml.displaySyncEnabled = enabled;
  });
}

#pragma mark - NSWindowDelegate

- (void)windowDidResize:(NSNotification *)notification {
  (void)notification;
  [_displayView syncLayerGeometry];
}

- (void)windowDidChangeBackingProperties:(NSNotification *)notification {
  (void)notification;
  [self probeHostScreen:_window.screen ?: NSScreen.mainScreen];
  [_displayView syncLayerGeometry];
}

- (void)windowDidChangeScreen:(NSNotification *)notification {
  (void)notification;
  [self probeHostScreen:_window.screen ?: NSScreen.mainScreen];
  [_displayView syncLayerGeometry];
}

- (void)windowDidBecomeKey:(NSNotification *)notification {
  (void)notification;
  [self setWindowFocused:YES];
}

- (void)windowDidResignKey:(NSNotification *)notification {
  (void)notification;
  [self setWindowFocused:NO];
}

- (void)windowWillClose:(NSNotification *)notification {
  (void)notification;
  os_unfair_lock_lock(&_geomLock);
  _windowClosed = YES;
  [self syncStateFlagsLocked];
  os_unfair_lock_unlock(&_geomLock);
  [self setWindowFocused:NO];
  kido_vmm_logf("virtio-metal display: window closed by user");
}

#pragma mark - Presentation Pipeline

- (void)maybeUpdateTitleOnDisplayQueueWidth:(NSUInteger)sw height:(NSUInteger)sh closed:(BOOL)closed {
  if (closed || !_window) return;
  uint64_t nowNs = kmtl_display_now_ns();
  uint64_t total = (uint64_t)atomic_load_explicit(&_submittedFrames, memory_order_relaxed);
  if (_fpsWindowStartNs == 0) {
    _fpsWindowStartNs = nowNs;
    _lastTitleSubmitted = total;
    return;
  }
  uint64_t elapsedNs = nowNs - _fpsWindowStartNs;
  if (elapsedNs >= KMTL_TITLE_PERIOD_NS) {
    uint64_t delta = total >= _lastTitleSubmitted ? (total - _lastTitleSubmitted) : 0;
    double fps = (double)delta * 1e9 / (double)elapsedNs;
    NSString *newTitle = [NSString stringWithFormat:@"%@ - %.1f FPS (%lux%lu)",
                                                    _baseTitle, fps,
                                                    (unsigned long)sw, (unsigned long)sh];
    NSWindow *win = _window;
    dispatch_async(dispatch_get_main_queue(), ^{
      if (win && win.visible) win.title = newTitle;
    });
    _fpsWindowStartNs = nowNs;
    _lastTitleSubmitted = total;
  }
}

- (void)encodeBlitOrScaleFrom:(id<MTLTexture>)srcTex
                           to:(id<MTLTexture>)dstTex
                commandBuffer:(id<MTLCommandBuffer>)cb
                    aspectFit:(BOOL)aspectFit {
  if (srcTex.width == dstTex.width &&
      srcTex.height == dstTex.height &&
      srcTex.pixelFormat == dstTex.pixelFormat) {
    id<MTLBlitCommandEncoder> benc = [cb blitCommandEncoder];
    [benc copyFromTexture:srcTex
              sourceSlice:0
              sourceLevel:0
             sourceOrigin:MTLOriginMake(0, 0, 0)
               sourceSize:MTLSizeMake(srcTex.width, srcTex.height, 1)
                toTexture:dstTex
         destinationSlice:0
         destinationLevel:0
        destinationOrigin:MTLOriginMake(0, 0, 0)];
    [benc endEncoding];
    return;
  }

  if (!_scalePSO || !_linearSampler) return;
  MTLRenderPassDescriptor *rpd = [MTLRenderPassDescriptor renderPassDescriptor];
  rpd.colorAttachments[0].texture = dstTex;
  rpd.colorAttachments[0].loadAction = MTLLoadActionClear;
  rpd.colorAttachments[0].storeAction = MTLStoreActionStore;
  rpd.colorAttachments[0].clearColor = MTLClearColorMake(0.0, 0.0, 0.0, 1.0);

  id<MTLRenderCommandEncoder> renc = [cb renderCommandEncoderWithDescriptor:rpd];
  [renc setRenderPipelineState:_scalePSO];
  kido_present_uniforms_t u = aspectFit
                                  ? computeAspectFitUniforms(srcTex.width, srcTex.height, dstTex.width, dstTex.height)
                                  : (kido_present_uniforms_t){{1.0f, 1.0f}, {0.0f, 0.0f}};
  [renc setVertexBytes:&u length:sizeof(u) atIndex:0];
  [renc setFragmentTexture:srcTex atIndex:0];
  [renc setFragmentSamplerState:_linearSampler atIndex:0];
  [renc drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
  [renc endEncoding];
}

/*
 * Non-blocking mailbox consumer on _displayQueue for uncapped (displaySync=NO) frames.
 * Decouples guest render throughput from WindowServer CAMetalLayer nextDrawable pacing:
 * grabs the latest completed mailbox texture after nextDrawable wakes up so screen latency
 * stays minimal while the guest runs at 1000+ FPS without WindowServer stalls.
 */
- (void)drainMailboxOnDisplayQueue {
  @autoreleasepool {
    uint32_t sf = atomic_load_explicit(&_stateFlagsAtomic, memory_order_acquire);
    BOOL closed = ((sf & KMTL_SURFACE_STATE_CLOSED) != 0) ||
                  atomic_load_explicit(&_shuttingDown, memory_order_acquire);

    os_unfair_lock_lock(&_mbLock);
    if (closed || _mbLatestIdx < 0 || _mbPresentingIdx >= 0 || !_metalLayer) {
      if (_mbPresentingIdx < 0) {
        _mbDrainScheduled = NO;
        if (closed) _mbLatestIdx = -1;
        os_unfair_lock_unlock(&_mbLock);
        dispatch_group_leave(_presentGroup);
        return;
      }
      os_unfair_lock_unlock(&_mbLock);
      return;
    }
    int idx = _mbLatestIdx;
    uint64_t waitSeq = _mbLatestSeq;
    _mbLatestIdx = -1;
    _mbPresentingIdx = idx;
    id<MTLTexture> mbTex = _mbTex[idx];
    os_unfair_lock_unlock(&_mbLock);

    if (!mbTex) {
      os_unfair_lock_lock(&_mbLock);
      _mbPresentingIdx = -1;
      BOOL more = (_mbLatestIdx >= 0 && !atomic_load_explicit(&_shuttingDown, memory_order_acquire));
      if (!more) _mbDrainScheduled = NO;
      os_unfair_lock_unlock(&_mbLock);
      if (more) {
        dispatch_async(_displayQueue, ^{
          [self drainMailboxOnDisplayQueue];
        });
      } else {
        dispatch_group_leave(_presentGroup);
      }
      return;
    }

    id<CAMetalDrawable> hostDrawable = [_metalLayer nextDrawable];
    if (!hostDrawable || atomic_load_explicit(&_shuttingDown, memory_order_acquire)) {
      os_unfair_lock_lock(&_mbLock);
      _mbPresentingIdx = -1;
      _mbDrainScheduled = NO;
      os_unfair_lock_unlock(&_mbLock);
      dispatch_group_leave(_presentGroup);
      return;
    }

    /* Promote to any fresher frame that landed in the mailbox while nextDrawable waited. */
    os_unfair_lock_lock(&_mbLock);
    if (_mbLatestIdx >= 0 && _mbTex[_mbLatestIdx]) {
      idx = _mbLatestIdx;
      waitSeq = _mbLatestSeq;
      _mbLatestIdx = -1;
      _mbPresentingIdx = idx;
      mbTex = _mbTex[idx];
    }
    os_unfair_lock_unlock(&_mbLock);

    id<MTLCommandBuffer> pcb = [_presentQueue commandBuffer];
    if (waitSeq > 0) {
      [pcb encodeWaitForEvent:_presentEvent value:waitSeq];
    }
    [self encodeBlitOrScaleFrom:mbTex to:hostDrawable.texture commandBuffer:pcb aspectFit:YES];
    [pcb presentDrawable:hostDrawable];
    [self maybeUpdateTitleOnDisplayQueueWidth:mbTex.width height:mbTex.height closed:NO];

    [pcb addCompletedHandler:^(id<MTLCommandBuffer> done) {
      (void)done;
      os_unfair_lock_lock(&self->_mbLock);
      self->_mbPresentingIdx = -1;
      BOOL more = (self->_mbLatestIdx >= 0 &&
                   !atomic_load_explicit(&self->_shuttingDown, memory_order_acquire));
      if (!more) {
        self->_mbDrainScheduled = NO;
      }
      os_unfair_lock_unlock(&self->_mbLock);
      if (more) {
        dispatch_async(self->_displayQueue, ^{
          [self drainMailboxOnDisplayQueue];
        });
      } else {
        dispatch_group_leave(self->_presentGroup);
      }
    }];
    [pcb commit];
  }
}

- (nullable id<MTLBuffer>)borrowReadbackBufferOfLength:(NSUInteger)len {
  if (len == 0 || !_device) return nil;
  os_unfair_lock_lock(&_rbLock);
  if (_rbPoolBufLen != len) {
    [_rbPool removeAllObjects];
    _rbPoolBufLen = len;
  }
  id<MTLBuffer> buf = nil;
  if (_rbPool.count > 0) {
    buf = _rbPool.lastObject;
    [_rbPool removeLastObject];
  }
  os_unfair_lock_unlock(&_rbLock);
  if (!buf) {
    buf = [_device newBufferWithLength:len options:MTLResourceStorageModeShared];
  }
  return buf;
}

- (void)returnReadbackBuffer:(id<MTLBuffer>)buf {
  if (!buf) return;
  os_unfair_lock_lock(&_rbLock);
  if (buf.length == _rbPoolBufLen && _rbPool.count < 2) {
    [_rbPool addObject:buf];
  }
  os_unfair_lock_unlock(&_rbLock);
}

static BOOL kmtl_is_presentable_texture(id<MTLTexture> tex) {
  if (!tex) return NO;
  if (tex.textureType != MTLTextureType2D) return NO;
  if (tex.sampleCount != 1) return NO;
  if (tex.storageMode == MTLStorageModeMemoryless) return NO;
  if (!kmtl_surface_valid_pixel_format((uint32_t)tex.pixelFormat)) return NO;
  NSUInteger w = tex.width;
  NSUInteger h = tex.height;
  if (w == 0 || h == 0 || w > KMTL_SURFACE_MAX_DIM || h > KMTL_SURFACE_MAX_DIM) return NO;
  return YES;
}

static BOOL kmtl_validate_readback_texture(id<MTLTexture> srcTex,
                                           uint32_t *wOut,
                                           uint32_t *hOut,
                                           uint32_t *bprOut,
                                           uint64_t *totalBytesOut) {
  if (!kmtl_is_presentable_texture(srcTex)) return NO;
  kmtl_pixfmt_info_t pfi = {1, 1, 0};
  if (!kmtl_pixel_format_layout((uint32_t)srcTex.pixelFormat, &pfi)) return NO;
  if (pfi.block_w != 1 || pfi.block_h != 1 || pfi.block_bytes == 0) return NO;
  uint32_t w = (uint32_t)srcTex.width;
  uint32_t h = (uint32_t)srcTex.height;
  uint64_t rawRow = (uint64_t)w * (uint64_t)pfi.block_bytes;
  if (rawRow == 0 || rawRow > (uint64_t)UINT32_MAX - 255ULL) return NO;
  uint32_t bpr = (uint32_t)((rawRow + 255ULL) & ~255ULL);
  uint64_t totalBytes = (uint64_t)bpr * (uint64_t)h;
  if (totalBytes == 0 || totalBytes > (64ULL << 20)) return NO;
  if (wOut) *wOut = w;
  if (hOut) *hOut = h;
  if (bprOut) *bprOut = bpr;
  if (totalBytesOut) *totalBytesOut = totalBytes;
  return YES;
}

- (void)publishTextureNow:(id<MTLTexture>)srcTex {
  void (^onPixels)(uint32_t, uint32_t, uint32_t, uint32_t, const uint8_t *, size_t, uint64_t) =
      self.onReadbackPixels;
  if (!srcTex || !onPixels || !_presentQueue) return;
  uint32_t w = 0, h = 0, bpr = 0;
  uint64_t totalBytes = 0;
  if (!kmtl_validate_readback_texture(srcTex, &w, &h, &bpr, &totalBytes)) return;
  id<MTLBuffer> rbBuf = [self borrowReadbackBufferOfLength:(NSUInteger)totalBytes];
  if (!rbBuf) return;
  @autoreleasepool {
    id<MTLCommandBuffer> cb = [_presentQueue commandBuffer];
    id<MTLBlitCommandEncoder> benc = cb ? [cb blitCommandEncoder] : nil;
    if (!benc) {
      [self returnReadbackBuffer:rbBuf];
      return;
    }
    BOOL encoded = YES;
    @try {
      [benc copyFromTexture:srcTex
                sourceSlice:0
                sourceLevel:0
               sourceOrigin:MTLOriginMake(0, 0, 0)
                 sourceSize:MTLSizeMake(w, h, 1)
                   toBuffer:rbBuf
          destinationOffset:0
     destinationBytesPerRow:bpr
   destinationBytesPerImage:0];
    } @catch (NSException *ex) {
      kido_vmm_logf("virtio-metal display: publishTextureNow readback rejected: %s",
                    ex.reason.UTF8String ?: "exception");
      encoded = NO;
    } @finally {
      [benc endEncoding];
    }
    if (!encoded) {
      [self returnReadbackBuffer:rbBuf];
      return;
    }
    [cb commit];
    [cb waitUntilCompleted];
    if (cb.status == MTLCommandBufferStatusCompleted) {
      onPixels(w, h, (uint32_t)srcTex.pixelFormat, bpr,
               (const uint8_t *)rbBuf.contents, (size_t)totalBytes,
               kmtl_display_now_ns() / 1000ULL);
    }
    [self returnReadbackBuffer:rbBuf];
  }
}

- (void)presentTexture:(id<MTLTexture>)srcTex
          afterGuestCB:(nullable id<MTLCommandBuffer>)guestCB
           displaySync:(BOOL)displaySync
                 flags:(uint32_t)presentFlags
          targetTimeNs:(uint64_t)targetTimeNs
         minDurationNs:(uint64_t)minDurationNs
            completion:(void (^)(uint64_t presentedTimeNs, uint32_t stateFlags))completion {
  [self presentTexture:srcTex
          afterGuestCB:guestCB
            afterEvent:nil
            eventValue:0
           displaySync:displaySync
                 flags:presentFlags
          targetTimeNs:targetTimeNs
         minDurationNs:minDurationNs
            completion:completion];
}

- (void)presentTexture:(id<MTLTexture>)srcTex
          afterGuestCB:(nullable id<MTLCommandBuffer>)guestCB
            afterEvent:(nullable id<MTLEvent>)waitEvent
            eventValue:(uint64_t)waitValue
           displaySync:(BOOL)displaySync
                 flags:(uint32_t)presentFlags
          targetTimeNs:(uint64_t)targetTimeNs
         minDurationNs:(uint64_t)minDurationNs
            completion:(void (^)(uint64_t presentedTimeNs, uint32_t stateFlags))completion {
  if (!srcTex || atomic_load_explicit(&_shuttingDown, memory_order_acquire)) {
    uint32_t sf = atomic_load_explicit(&_stateFlagsAtomic, memory_order_acquire);
    if (completion) completion(kmtl_display_uptime_ns(), sf);
    return;
  }

  [self setDisplaySyncEnabled:displaySync];

  uint64_t frameIdx = atomic_fetch_add_explicit(&_submittedFrames, 1ULL, memory_order_relaxed) + 1ULL;
  BOOL wantCapture = (_capturePath.length > 0) &&
                     (frameIdx == KMTL_CAP_FIRST_FRAME || frameIdx == KMTL_CAP_WARMUP_FRAME ||
                      (frameIdx % _captureEvery == 0)) &&
                     !atomic_exchange(&_captureBusy, true);

  /* Headless mailbox readback path (used by kido-metal-worker for --web-display). */
  BOOL (^shouldRB)(uint64_t, BOOL *) = self.shouldReadbackFrame;
  void (^onPixels)(uint32_t, uint32_t, uint32_t, uint32_t, const uint8_t *, size_t, uint64_t) =
      self.onReadbackPixels;
  if (_headless && shouldRB != nil && onPixels != nil) {
    BOOL syncNeeded = NO;
    BOOL wantRB = shouldRB(kmtl_display_now_ns(), &syncNeeded);
    if (wantRB) {
      uint32_t w = 0, h = 0, bpr = 0;
      uint64_t totalBytes = 0;
      id<MTLBuffer> rbBuf =
          kmtl_validate_readback_texture(srcTex, &w, &h, &bpr, &totalBytes)
              ? [self borrowReadbackBufferOfLength:(NSUInteger)totalBytes]
              : nil;
      if (rbBuf) {
        id<MTLCommandBuffer> targetCB = guestCB ?: [_presentQueue commandBuffer];
        if (!guestCB && targetCB && waitEvent && waitValue > 0 &&
            targetCB.device == waitEvent.device) {
          [targetCB encodeWaitForEvent:waitEvent value:waitValue];
        }
        id<MTLBlitCommandEncoder> benc = targetCB ? [targetCB blitCommandEncoder] : nil;
        if (benc) {
          BOOL encoded = YES;
          @try {
            [benc copyFromTexture:srcTex
                      sourceSlice:0
                      sourceLevel:0
                     sourceOrigin:MTLOriginMake(0, 0, 0)
                       sourceSize:MTLSizeMake(w, h, 1)
                         toBuffer:rbBuf
                destinationOffset:0
           destinationBytesPerRow:bpr
         destinationBytesPerImage:0];
          } @catch (NSException *ex) {
            kido_vmm_logf("virtio-metal display: presentTexture readback rejected: %s",
                          ex.reason.UTF8String ?: "exception");
            encoded = NO;
          } @finally {
            [benc endEncoding];
          }
          if (encoded) {
            uint32_t pf = (uint32_t)srcTex.pixelFormat;
            dispatch_group_enter(_presentGroup);
            [targetCB addCompletedHandler:^(id<MTLCommandBuffer> done) {
              if (done.status == MTLCommandBufferStatusCompleted &&
                  !atomic_load_explicit(&self->_shuttingDown, memory_order_acquire)) {
                onPixels(w, h, pf, bpr,
                         (const uint8_t *)rbBuf.contents, (size_t)totalBytes,
                         kmtl_display_now_ns() / 1000ULL);
              }
              [self returnReadbackBuffer:rbBuf];
              uint32_t doneFlags = atomic_load_explicit(&self->_stateFlagsAtomic, memory_order_acquire);
              if (completion) completion(kmtl_display_uptime_ns(), doneFlags);
              dispatch_group_leave(self->_presentGroup);
            }];
            if (!guestCB) {
              [targetCB commit];
            }
            return;
          }
        }
        [self returnReadbackBuffer:rbBuf];
      }
    }
  }

  /* Headless fast path (no capture): avoid extra presentQueue syncCB round-trip. */
  if (_headless && !wantCapture) {
    if (guestCB) {
      [guestCB addCompletedHandler:^(id<MTLCommandBuffer> done) {
        (void)done;
        uint32_t doneFlags = atomic_load_explicit(&self->_stateFlagsAtomic, memory_order_acquire);
        if (completion) completion(kmtl_display_uptime_ns(), doneFlags);
      }];
    } else {
      uint32_t sf = atomic_load_explicit(&_stateFlagsAtomic, memory_order_acquire);
      if (completion) completion(kmtl_display_uptime_ns(), sf);
    }
    return;
  }

  BOOL isTimed = (presentFlags & (KMTL_PRESENT_FLAG_AT_TIME | KMTL_PRESENT_FLAG_AFTER_MIN_DUR)) != 0;
  BOOL useMailbox = (!displaySync && guestCB != nil && !wantCapture && !isTimed && _metalLayer != nil);
  if (useMailbox) {
    uint32_t sf = atomic_load_explicit(&_stateFlagsAtomic, memory_order_acquire);
    if ((sf & KMTL_SURFACE_STATE_CLOSED) != 0) {
      [guestCB addCompletedHandler:^(id<MTLCommandBuffer> done) {
        (void)done;
        uint32_t doneFlags = atomic_load_explicit(&self->_stateFlagsAtomic, memory_order_acquire);
        if (completion) completion(kmtl_display_uptime_ns(), doneFlags);
      }];
      return;
    }

    os_unfair_lock_lock(&_mbLock);
    int writeIdx = -1;
    for (int i = 0; i < KMTL_MB_SLOTS; i++) {
      if (i != _mbPresentingIdx && i != _mbLatestIdx) {
        writeIdx = i;
        break;
      }
    }
    uint64_t prevSlotSeq = (writeIdx >= 0) ? _mbSlotSeq[writeIdx] : 0;
    uintptr_t prevSlotQueue = (writeIdx >= 0) ? _mbSlotQueue[writeIdx] : 0;
    id<MTLTexture> mbTex = (writeIdx >= 0) ? _mbTex[writeIdx] : nil;
    os_unfair_lock_unlock(&_mbLock);

    if (writeIdx >= 0) {
      if (!mbTex || mbTex.width != srcTex.width || mbTex.height != srcTex.height ||
          mbTex.pixelFormat != srcTex.pixelFormat) {
        MTLTextureDescriptor *td =
            [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:srcTex.pixelFormat
                                                               width:srcTex.width
                                                              height:srcTex.height
                                                           mipmapped:NO];
        td.storageMode = MTLStorageModePrivate;
        td.usage = MTLTextureUsageShaderRead | MTLTextureUsageRenderTarget;
        mbTex = [_device newTextureWithDescriptor:td];
        os_unfair_lock_lock(&_mbLock);
        _mbTex[writeIdx] = mbTex;
        os_unfair_lock_unlock(&_mbLock);
      }

      if (mbTex) {
        uintptr_t curQueuePtr = (uintptr_t)(__bridge void *)guestCB.commandQueue;
        if (prevSlotSeq > 0 && prevSlotQueue != 0 && prevSlotQueue != curQueuePtr) {
          [guestCB encodeWaitForEvent:_presentEvent value:prevSlotSeq];
        }
        id<MTLBlitCommandEncoder> benc = [guestCB blitCommandEncoder];
        [benc copyFromTexture:srcTex
                  sourceSlice:0
                  sourceLevel:0
                 sourceOrigin:MTLOriginMake(0, 0, 0)
                   sourceSize:MTLSizeMake(srcTex.width, srcTex.height, 1)
                    toTexture:mbTex
             destinationSlice:0
             destinationLevel:0
            destinationOrigin:MTLOriginMake(0, 0, 0)];
        [benc endEncoding];

        uint64_t waitSeq = atomic_fetch_add_explicit(&_presentSeq, 1ULL, memory_order_relaxed) + 1ULL;
        [guestCB encodeSignalEvent:_presentEvent value:waitSeq];

        [guestCB addCompletedHandler:^(id<MTLCommandBuffer> done) {
          (void)done;
          uint32_t doneFlags = atomic_load_explicit(&self->_stateFlagsAtomic, memory_order_acquire);
          if (completion) completion(kmtl_display_uptime_ns(), doneFlags);
        }];

        BOOL shouldDispatch = NO;
        os_unfair_lock_lock(&_mbLock);
        _mbLatestIdx = writeIdx;
        _mbLatestSeq = waitSeq;
        _mbSlotSeq[writeIdx] = waitSeq;
        _mbSlotQueue[writeIdx] = curQueuePtr;
        if (!_mbDrainScheduled && !atomic_load_explicit(&_shuttingDown, memory_order_acquire)) {
          _mbDrainScheduled = YES;
          dispatch_group_enter(_presentGroup);
          shouldDispatch = YES;
        }
        os_unfair_lock_unlock(&_mbLock);

        if (shouldDispatch) {
          dispatch_async(_displayQueue, ^{
            [self drainMailboxOnDisplayQueue];
          });
        }
        return;
      }
    }
  }

  uint64_t waitSeq = 0;
  if (guestCB) {
    waitSeq = atomic_fetch_add_explicit(&_presentSeq, 1ULL, memory_order_relaxed) + 1ULL;
    [guestCB encodeSignalEvent:_presentEvent value:waitSeq];
  }

  dispatch_group_enter(_presentGroup);
  dispatch_async(_displayQueue, ^{
    @autoreleasepool {
      /* Drop any older uncapped mailbox frame so a VSync/timed/capture frame wins cleanly. */
      os_unfair_lock_lock(&self->_mbLock);
      self->_mbLatestIdx = -1;
      os_unfair_lock_unlock(&self->_mbLock);

      uint32_t sf = atomic_load_explicit(&self->_stateFlagsAtomic, memory_order_acquire);
      BOOL closed = ((sf & KMTL_SURFACE_STATE_CLOSED) != 0) ||
                    atomic_load_explicit(&self->_shuttingDown, memory_order_acquire);

      id<CAMetalDrawable> hostDrawable = nil;
      if (!closed && self->_metalLayer) {
        hostDrawable = [self->_metalLayer nextDrawable];
      }

      if (!hostDrawable && !wantCapture) {
        if (waitSeq > 0) {
          /* Wait on GPU event so srcTex is not recycled while guestCB still renders to it. */
          id<MTLCommandBuffer> syncCB = [self->_presentQueue commandBuffer];
          [syncCB encodeWaitForEvent:self->_presentEvent value:waitSeq];
          [syncCB addCompletedHandler:^(id<MTLCommandBuffer> done) {
            (void)done;
            uint32_t doneFlags = atomic_load_explicit(&self->_stateFlagsAtomic, memory_order_acquire);
            if (completion) completion(kmtl_display_uptime_ns(), doneFlags);
            dispatch_group_leave(self->_presentGroup);
          }];
          [syncCB commit];
        } else {
          if (completion) completion(kmtl_display_uptime_ns(), sf);
          dispatch_group_leave(self->_presentGroup);
        }
        return;
      }

      id<MTLCommandBuffer> pcb = [self->_presentQueue commandBuffer];
      if (waitSeq > 0) {
        [pcb encodeWaitForEvent:self->_presentEvent value:waitSeq];
      } else if (waitEvent && waitValue > 0 && pcb.device == waitEvent.device) {
        [pcb encodeWaitForEvent:waitEvent value:waitValue];
      }

      if (hostDrawable) {
        [self encodeBlitOrScaleFrom:srcTex to:hostDrawable.texture commandBuffer:pcb aspectFit:YES];
      }

      id<MTLTexture> capTex = nil;
      BOOL doCapture = wantCapture;
      if (doCapture) {
        if (!self->_captureTex || self->_captureTex.width != srcTex.width ||
            self->_captureTex.height != srcTex.height) {
          MTLTextureDescriptor *td =
              [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                                                 width:srcTex.width
                                                                height:srcTex.height
                                                             mipmapped:NO];
          td.storageMode = MTLStorageModeShared;
          td.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead;
          self->_captureTex = [self->_device newTextureWithDescriptor:td];
        }
        capTex = self->_captureTex;
        if (capTex) {
          [self encodeBlitOrScaleFrom:srcTex to:capTex commandBuffer:pcb aspectFit:NO];
        } else {
          atomic_store(&self->_captureBusy, false);
          doCapture = NO;
        }
      }

      if (hostDrawable) {
        if ((presentFlags & KMTL_PRESENT_FLAG_AT_TIME) && targetTimeNs > 0) {
          [pcb presentDrawable:hostDrawable atTime:(CFTimeInterval)targetTimeNs * 1e-9];
        } else if ((presentFlags & KMTL_PRESENT_FLAG_AFTER_MIN_DUR) && minDurationNs > 0) {
          [pcb presentDrawable:hostDrawable afterMinimumDuration:(CFTimeInterval)minDurationNs * 1e-9];
        } else {
          [pcb presentDrawable:hostDrawable];
        }
      }

      [self maybeUpdateTitleOnDisplayQueueWidth:srcTex.width height:srcTex.height closed:closed];

      NSString *capPath = doCapture ? [self->_capturePath copy] : nil;
      NSUInteger capFrame = (NSUInteger)frameIdx;
      [pcb addCompletedHandler:^(id<MTLCommandBuffer> done) {
        (void)done;
        if (doCapture && capTex && capPath) {
          dispatch_group_enter(self->_captureGroup);
          dispatch_async(self->_captureQueue, ^{
            @autoreleasepool {
              BOOL saved = writeBGRA8TextureToPNG(capTex, capPath);
              if (saved && (capFrame == 1 || capFrame == 30)) {
                kido_vmm_logf("virtio-metal display: captured frame %lu (%lux%lu) -> %s",
                              (unsigned long)capFrame,
                              (unsigned long)capTex.width,
                              (unsigned long)capTex.height,
                              capPath.UTF8String);
              }
              atomic_store(&self->_captureBusy, false);
              uint32_t doneFlags = atomic_load_explicit(&self->_stateFlagsAtomic, memory_order_acquire);
              if (completion) completion(kmtl_display_uptime_ns(), doneFlags);
              dispatch_group_leave(self->_presentGroup);
              dispatch_group_leave(self->_captureGroup);
            }
          });
          return;
        }
        uint32_t doneFlags = atomic_load_explicit(&self->_stateFlagsAtomic, memory_order_acquire);
        if (completion) completion(kmtl_display_uptime_ns(), doneFlags);
        dispatch_group_leave(self->_presentGroup);
      }];
      [pcb commit];
    }
  });
}

- (void)beginShutdown {
  atomic_store(&_shuttingDown, true);
}

- (void)shutdown {
  atomic_store(&_shuttingDown, true);
  if (_presentGroup) {
    dispatch_group_wait(_presentGroup, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC));
  }
  if (_captureGroup) {
    dispatch_group_wait(_captureGroup, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC));
  }
  os_unfair_lock_lock(&_mbLock);
  _mbLatestIdx = -1;
  if (_mbPresentingIdx < 0) {
    for (int i = 0; i < KMTL_MB_SLOTS; i++) {
      _mbTex[i] = nil;
      _mbSlotSeq[i] = 0;
      _mbSlotQueue[i] = 0;
    }
  }
  os_unfair_lock_unlock(&_mbLock);
  if (_window) {
    NSWindow *win = _window;
    _window = nil;
    _displayView = nil;
    _metalLayer = nil;
    if ([NSThread isMainThread]) {
      [self teardownGCMouse];
      win.delegate = nil;
      [win orderOut:nil];
      [win close];
    } else {
      dispatch_async(dispatch_get_main_queue(), ^{
        [self teardownGCMouse];
        win.delegate = nil;
        [win orderOut:nil];
        [win close];
      });
    }
  } else if (!_headless) {
    if ([NSThread isMainThread]) {
      [self teardownGCMouse];
    } else {
      dispatch_async(dispatch_get_main_queue(), ^{
        [self teardownGCMouse];
      });
    }
  }
}

@end

/* --- Surface Acquire Waiter Tracking (lives exclusively on KidoMetalDevice.deviceQueue) --- */

API_AVAILABLE(macos(27.0))
@interface KidoSurfaceWaiter : NSObject
@property (nonatomic, strong) KidoMetalPendingElem *pending;
@property (nonatomic) BOOL timedOut;
@end

@implementation KidoSurfaceWaiter
@end

API_AVAILABLE(macos(27.0))
@interface KidoSurfaceAux : NSObject
@property (nonatomic, strong) NSMutableArray<KidoSurfaceWaiter *> *waiters;
@end

@implementation KidoSurfaceAux
- (instancetype)init {
  self = [super init];
  if (self) {
    _waiters = [NSMutableArray array];
  }
  return self;
}
@end

static void kmtl_surface_release_aux(kmtl_surface_t *s) {
  if (s && s->user_data) {
    CFRelease(s->user_data);
    s->user_data = NULL;
  }
}

static void kmtl_drop_swapchain_tex_cb(uint64_t tex_handle, void *ctx) {
  kmtl_gfx_state_t *gfx = (kmtl_gfx_state_t *)ctx;
  if (gfx && tex_handle != 0) {
    (void)kmtl_ht_remove(&gfx->textures, tex_handle, 0);
  }
}

static bool kmtl_is_display_opcode(uint32_t op) {
  return (op >= KMTL_OP_CREATE_SURFACE && op <= KMTL_OP_PRESENT_DRAWABLE) ||
         op == KMTL_OP_POLL_INPUT;
}

API_AVAILABLE(macos(27.0))
@implementation KidoMetalDevice (Display)

- (void)ensureSurfaceTableInit {
  if (!self->_surfacesInitialized) {
    if (kmtl_surface_table_init(&self->_surfaces, kmtl_surface_release_aux)) {
      kmtl_surface_table_set_quota(&self->_surfaces, self.quotas.max_surfaces_client);
      self->_surfacesInitialized = YES;
    }
  }
}

- (void)fillSurfaceInfo:(struct kmtl_surface_info *)outInfo
             forSurface:(const kmtl_surface_t *)s {
  memset(outInfo, 0, sizeof(*outInfo));
  uint32_t bw = KMTL_DISP_DEF_W, bh = KMTL_DISP_DEF_H, ww = KMTL_DISP_DEF_W, wh = KMTL_DISP_DEF_H,
           sm = 1000, sf = 0;
  if (self.display) {
    [self.display getGeometryOutWidth:&bw height:&bh windowWidth:&ww windowHeight:&wh
                           scaleMilli:&sm stateFlags:&sf];
  }
  outInfo->width = s ? s->width : bw;
  outInfo->height = s ? s->height : bh;
  outInfo->window_width = ww;
  outInfo->window_height = wh;
  outInfo->scale_milli = sm;
  outInfo->pixel_format = s ? s->pixel_format : (uint32_t)MTLPixelFormatBGRA8Unorm;
  outInfo->drawable_count = s ? s->drawable_count : KMTL_SURFACE_DEFAULT_DRAWABLES;
  outInfo->state_flags = sf;
}

- (nullable id<MTLTexture>)allocateSwapchainTextureForDevice:(id<MTLDevice>)dev
                                                       width:(uint32_t)width
                                                      height:(uint32_t)height
                                                 pixelFormat:(MTLPixelFormat)pf
                                             framebufferOnly:(BOOL)framebufferOnly {
  MTLTextureDescriptor *td =
      [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:pf width:width height:height mipmapped:NO];
  /* Always keep ShaderRead so host scaling shader can sample even when guest requests framebufferOnly. */
  MTLTextureUsage usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead;
  if (!framebufferOnly) {
    usage |= MTLTextureUsageShaderWrite;
  }
  td.usage = usage;
  td.storageMode = framebufferOnly ? MTLStorageModePrivate : MTLStorageModeShared;
  @try {
    return [dev newTextureWithDescriptor:td];
  } @catch (NSException *_) {
    return nil;
  }
}

- (void)attachAuxToSurface:(kmtl_surface_t *)surface {
  if (!surface || surface->user_data) return;
  KidoSurfaceAux *aux = [KidoSurfaceAux new];
  surface->user_data = (__bridge_retained void *)aux;
}

- (BOOL)allocateSwapchainTexturesForDevice:(id<MTLDevice>)dev
                                  clientId:(uint32_t)clientId
                                     width:(uint32_t)width
                                    height:(uint32_t)height
                               pixelFormat:(MTLPixelFormat)pf
                             drawableCount:(uint32_t)count
                           framebufferOnly:(BOOL)framebufferOnly
                                handlesOut:(uint64_t *)handlesOut {
  uint32_t created = 0;
  for (uint32_t i = 0; i < count; i++) {
    id<MTLTexture> tex = [self allocateSwapchainTextureForDevice:dev
                                                           width:width
                                                          height:height
                                                     pixelFormat:pf
                                                 framebufferOnly:framebufferOnly];
    if (!tex) goto fail;

    uint64_t h = self.nextHandle++;
    kmtl_handle_entry_t entry = {
      .handle = h,
      .client_id = clientId,
      .flags = (uint32_t)tex.storageMode | KMTL_TEX_ENTRY_FLAG_SWAPCHAIN,
      .obj = (__bridge_retained void *)tex,
      .aux0 = ((uint64_t)tex.width & 0xFFFFFFFFULL) | (((uint64_t)tex.height & 0xFFFFFFFFULL) << 32),
      .aux1 = (uint64_t)tex.allocatedSize,
    };
    if (!kmtl_ht_insert(&self->_gfx.textures, entry)) {
      CFRelease(entry.obj);
      goto fail;
    }
    handlesOut[created++] = h;
  }
  return YES;

fail:
  for (uint32_t i = 0; i < created; i++) {
    (void)kmtl_ht_remove(&self->_gfx.textures, handlesOut[i], 0);
    handlesOut[i] = 0;
  }
  return NO;
}

- (void)failWaitersForSurface:(kmtl_surface_t *)s status:(int32_t)status message:(NSString *)msg {
  if (!s || !s->user_data) return;
  KidoSurfaceAux *aux = (__bridge KidoSurfaceAux *)s->user_data;
  NSArray<KidoSurfaceWaiter *> *list = [aux.waiters copy];
  [aux.waiters removeAllObjects];
  for (KidoSurfaceWaiter *w in list) {
    if (w.timedOut) continue;
    w.timedOut = YES;
    [self failPendingElem:w.pending status:status message:msg];
  }
}

- (void)wakeNextWaiterForSurface:(kmtl_surface_t *)s {
  if (!s || !s->user_data) return;
  KidoSurfaceAux *aux = (__bridge KidoSurfaceAux *)s->user_data;
  while (aux.waiters.count > 0) {
    KidoSurfaceWaiter *w = aux.waiters.firstObject;
    [aux.waiters removeObjectAtIndex:0];
    if (w.timedOut || w.pending.done) continue;

    uint32_t slotIdx = 0;
    uint64_t did = 0;
    uint64_t texHandle = 0;
    if (!kmtl_surface_acquire(s, &slotIdx, &did, &texHandle)) {
      /* Put waiter back at head if no slot is free. */
      [aux.waiters insertObject:w atIndex:0];
      return;
    }
    w.timedOut = YES;
    uint32_t sf = 0;
    if (self.display) {
      [self.display getGeometryOutWidth:NULL height:NULL windowWidth:NULL windowHeight:NULL
                             scaleMilli:NULL stateFlags:&sf];
    }
    struct kmtl_drawable_info dinfo = {
      .drawable_id = did,
      .texture_handle = texHandle,
      .width = s->width,
      .height = s->height,
      .pixel_format = s->pixel_format,
      .state_flags = sf,
    };
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.handle = did;
    resp.arg0 = texHandle;
    resp.arg1 = ((uint64_t)s->width & 0xFFFFFFFFULL) | (((uint64_t)s->height & 0xFFFFFFFFULL) << 32);
    [self completePendingElem:w.pending resp:resp extra:&dinfo extraLen:(uint32_t)sizeof(dinfo)];
    return;
  }
}

- (int32_t)pollInputForClient:(uint32_t)clientId
                    maxEvents:(uint32_t)maxEvents
                    outEvents:(kmtl_input_event_t *_Nullable)outEvents
                      outResp:(kmtl_input_poll_resp_t *)outResp {
  if (outResp) memset(outResp, 0, sizeof(*outResp));
  kmtl_handle_entry_t *ce = kmtl_ht_find(&self->_gfx.fast_clients, clientId);
  KidoMetalClientState *cs = (ce && ce->obj) ? (__bridge KidoMetalClientState *)ce->obj : nil;
  if (!cs) return KMTL_ERR_PERM;
  if (cs.removed) return KMTL_ERR_DEV_REMOVED;
  const kmtl_hotplug_slot_t *hs = kmtl_hotplug_find_slot_const(&self->_hotplug, cs.slotId);
  if (!hs || !(hs->effective_features & KMTL_FEAT_INPUT) || !self.display) {
    return KMTL_ERR_UNSUPP;
  }
  uint32_t capped = maxEvents > KMTL_MAX_INPUT_BATCH ? KMTL_MAX_INPUT_BATCH : maxEvents;
  (void)[self.display pollInputEvents:outEvents maxCount:capped outResp:outResp];
  return KMTL_OK;
}

- (void)handlePollInput:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  uint32_t maxExtra = kmtl_max_extra_bytes(elem);
  if (maxExtra < sizeof(kmtl_input_poll_resp_t)) {
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"output buffer too small for POLL_INPUT");
    return;
  }
  uint32_t reqMax = req.arg0 > KMTL_MAX_INPUT_BATCH ? KMTL_MAX_INPUT_BATCH : (uint32_t)req.arg0;
  uint32_t fitMax = (uint32_t)((maxExtra - sizeof(kmtl_input_poll_resp_t)) / sizeof(kmtl_input_event_t));
  if (reqMax > fitMax) reqMax = fitMax;

  kmtl_input_event_t evBuf[KMTL_MAX_INPUT_BATCH];
  kmtl_input_poll_resp_t presp;
  memset(&presp, 0, sizeof(presp));
  int32_t st = [self pollInputForClient:req.client_id
                              maxEvents:reqMax
                              outEvents:reqMax > 0 ? evBuf : NULL
                                outResp:&presp];
  if (st != KMTL_OK) {
    kmtl_reply_error_now(elem, st, @"input poll failed");
    return;
  }

  size_t totalBytes = sizeof(presp) + (size_t)presp.count * sizeof(kmtl_input_event_t);
  uint8_t outBuf[sizeof(kmtl_input_poll_resp_t) + KMTL_MAX_INPUT_BATCH * sizeof(kmtl_input_event_t)];
  memcpy(outBuf, &presp, sizeof(presp));
  if (presp.count > 0) {
    memcpy(outBuf + sizeof(presp), evBuf, (size_t)presp.count * sizeof(kmtl_input_event_t));
  }

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.arg0 = presp.count;
  resp.arg1 = presp.pending;
  kmtl_reply_elem_now(elem, resp, outBuf, (uint32_t)totalBytes);
}

- (BOOL)handleDisplayOpcode:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  if (!kmtl_is_display_opcode(req.opcode)) return NO;

  if (req.opcode == KMTL_OP_POLL_INPUT) {
    [self handlePollInput:req element:elem];
    return YES;
  }

  kmtl_handle_entry_t *ce = kmtl_ht_find(&self->_gfx.fast_clients, req.client_id);
  KidoMetalClientState *cs = (ce && ce->obj) ? (__bridge KidoMetalClientState *)ce->obj : nil;
  if (!cs) {
    kmtl_reply_error_now(elem, KMTL_ERR_PERM, @"unknown client");
    return YES;
  }
  if (cs.removed) {
    kmtl_reply_error_now(elem, KMTL_ERR_DEV_REMOVED, @"GPU device removed");
    return YES;
  }
  if (!cs.allowDisplay || !self.display) {
    kmtl_reply_error_now(elem, KMTL_ERR_UNSUPP, @"display presentation disabled on GPU slot");
    return YES;
  }

  [self ensureSurfaceTableInit];
  if (!self->_surfacesInitialized) {
    kmtl_reply_error_now(elem, KMTL_ERR_NOMEM, @"surface table unavailable");
    return YES;
  }

  switch (req.opcode) {
  case KMTL_OP_CREATE_SURFACE:
    [self handleCreateSurface:req clientState:cs element:elem];
    return YES;
  case KMTL_OP_DESTROY_SURFACE:
    [self handleDestroySurface:req element:elem];
    return YES;
  case KMTL_OP_CONFIGURE_SURFACE:
    [self handleConfigureSurface:req clientState:cs element:elem];
    return YES;
  case KMTL_OP_ACQUIRE_DRAWABLE:
    [self handleAcquireDrawable:req clientState:cs element:elem];
    return YES;
  case KMTL_OP_PRESENT_DRAWABLE:
    [self handlePresentDrawableStandalone:req clientState:cs element:elem];
    return YES;
  default:
    return NO;
  }
}

- (void)handleCreateSurface:(struct kmtl_req_hdr)req
                clientState:(KidoMetalClientState *)cs
                    element:(VZVirtioQueueElement *)elem {
  if (elem.readBuffersAvailableByteCount < sizeof(struct kmtl_surface_desc)) {
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"truncated surface descriptor");
    return;
  }
  NSError *err = nil;
  NSData *data = [elem readBytesWithExactLength:sizeof(struct kmtl_surface_desc) error:&err];
  if (!data) {
    kmtl_reply_error_now(elem, KMTL_ERR_IO, err.localizedDescription);
    return;
  }
  struct kmtl_surface_desc sd;
  memcpy(&sd, data.bytes, sizeof(sd));

  uint32_t bw = KMTL_DISP_DEF_W, bh = KMTL_DISP_DEF_H, ww = KMTL_DISP_DEF_W, wh = KMTL_DISP_DEF_H,
           sm = 1000, sf = 0;
  [self.display getGeometryOutWidth:&bw height:&bh windowWidth:&ww windowHeight:&wh
                         scaleMilli:&sm stateFlags:&sf];

  uint32_t w = sd.width > 0 ? sd.width : bw;
  uint32_t h = sd.height > 0 ? sd.height : bh;
  if (w == 0 || h == 0 || w > KMTL_SURFACE_MAX_DIM || h > KMTL_SURFACE_MAX_DIM) {
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"invalid surface dimensions");
    return;
  }
  uint32_t pf = sd.pixel_format ? sd.pixel_format : (uint32_t)MTLPixelFormatBGRA8Unorm;
  if (!kmtl_surface_valid_pixel_format(pf)) {
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"unsupported display surface pixel format");
    return;
  }
  uint32_t dcount = kmtl_surface_clamp_drawable_count(sd.drawable_count);
  BOOL fbOnly = (sd.flags & KMTL_SURFACE_FLAG_FRAMEBUFFER_ONLY) != 0;
  BOOL dispSync = (sd.flags & KMTL_SURFACE_FLAG_DISPLAY_SYNC) != 0;

  if (self.quotas.max_surfaces_client > 0 &&
      kmtl_surface_count_client(&self->_surfaces, req.client_id) >= self.quotas.max_surfaces_client) {
    kmtl_reply_error_now(elem, KMTL_ERR_NOMEM, @"surface limit reached");
    return;
  }

  id<MTLDevice> dev = cs.slotGpu ?: self.gpu;
  if (!dev) {
    kmtl_reply_error_now(elem, KMTL_ERR_DEV_REMOVED, @"GPU device unavailable");
    return;
  }

  uint64_t texHandles[KMTL_MAX_SWAPCHAIN_DRAWABLES] = {0};
  if (![self allocateSwapchainTexturesForDevice:dev
                                       clientId:req.client_id
                                          width:w
                                         height:h
                                    pixelFormat:(MTLPixelFormat)pf
                                  drawableCount:dcount
                                framebufferOnly:fbOnly
                                     handlesOut:texHandles]) {
    kmtl_reply_error_now(elem, KMTL_ERR_NOMEM, @"swapchain texture allocation failed");
    return;
  }

  uint64_t shandle = self.nextHandle++;
  kmtl_surface_t *s = kmtl_surface_create(&self->_surfaces, shandle, req.client_id,
                                          w, h, pf, dcount, fbOnly, dispSync, texHandles);
  if (!s) {
    for (uint32_t i = 0; i < dcount; i++) {
      (void)kmtl_ht_remove(&self->_gfx.textures, texHandles[i], 0);
    }
    kmtl_reply_error_now(elem, KMTL_ERR_NOMEM, @"surface table insert failed");
    return;
  }
  KidoSurfaceAux *aux = [KidoSurfaceAux new];
  s->user_data = (__bridge_retained void *)aux;

  [self.display clearResizedFlag];
  [self.display setDisplaySyncEnabled:dispSync];

  struct kmtl_surface_info sinfo;
  [self fillSurfaceInfo:&sinfo forSurface:s];

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = shandle;
  resp.arg0 = ((uint64_t)sinfo.width & 0xFFFFFFFFULL) | (((uint64_t)sinfo.height & 0xFFFFFFFFULL) << 32);
  resp.arg1 = ((uint64_t)sinfo.scale_milli & 0xFFFFFFFFULL) | (((uint64_t)sinfo.state_flags & 0xFFFFFFFFULL) << 32);
  uint32_t maxExtra = kmtl_max_extra_bytes(elem);
  if (maxExtra >= sizeof(sinfo)) {
    kmtl_reply_elem_now(elem, resp, &sinfo, (uint32_t)sizeof(sinfo));
  } else {
    kmtl_reply_elem_now(elem, resp, NULL, 0);
  }
}

- (void)handleDestroySurface:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  kmtl_surface_t *s = kmtl_surface_find(&self->_surfaces, req.handle, req.client_id);
  if (!s) {
    kmtl_reply_error_now(elem, KMTL_ERR_NOENT, @"unknown surface handle");
    return;
  }
  [self failWaitersForSurface:s status:KMTL_ERR_NOENT message:@"surface destroyed"];

  uint64_t oldTex[KMTL_MAX_SWAPCHAIN_DRAWABLES] = {0};
  uint32_t oldN = 0;
  if (!kmtl_surface_destroy(&self->_surfaces, req.handle, req.client_id, oldTex, &oldN)) {
    kmtl_reply_error_now(elem, KMTL_ERR_NOENT, @"unknown surface handle");
    return;
  }
  for (uint32_t i = 0; i < oldN; i++) {
    if (oldTex[i] != 0) (void)kmtl_ht_remove(&self->_gfx.textures, oldTex[i], 0);
  }
  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  kmtl_reply_elem_now(elem, resp, NULL, 0);
}

- (void)handleConfigureSurface:(struct kmtl_req_hdr)req
                   clientState:(KidoMetalClientState *)cs
                       element:(VZVirtioQueueElement *)elem {
  kmtl_surface_t *s = kmtl_surface_find(&self->_surfaces, req.handle, req.client_id);
  if (!s) {
    kmtl_reply_error_now(elem, KMTL_ERR_NOENT, @"unknown surface handle");
    return;
  }
  if (elem.readBuffersAvailableByteCount < sizeof(struct kmtl_surface_desc)) {
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"truncated surface configure descriptor");
    return;
  }
  NSError *err = nil;
  NSData *data = [elem readBytesWithExactLength:sizeof(struct kmtl_surface_desc) error:&err];
  if (!data) {
    kmtl_reply_error_now(elem, KMTL_ERR_IO, err.localizedDescription);
    return;
  }
  struct kmtl_surface_desc sd;
  memcpy(&sd, data.bytes, sizeof(sd));

  if ((sd.flags & KMTL_SURFACE_FLAG_QUERY_ONLY) == 0) {
    uint32_t bw = s->width, bh = s->height;
    [self.display getGeometryOutWidth:&bw height:&bh windowWidth:NULL windowHeight:NULL
                           scaleMilli:NULL stateFlags:NULL];
    uint32_t w = sd.width > 0 ? sd.width : bw;
    uint32_t h = sd.height > 0 ? sd.height : bh;
    if (w == 0 || h == 0 || w > KMTL_SURFACE_MAX_DIM || h > KMTL_SURFACE_MAX_DIM) {
      kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"invalid surface dimensions");
      return;
    }
    uint32_t pf = sd.pixel_format ? sd.pixel_format : s->pixel_format;
    if (!kmtl_surface_valid_pixel_format(pf)) {
      kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"unsupported display surface pixel format");
      return;
    }
    uint32_t dcount = sd.drawable_count ? kmtl_surface_clamp_drawable_count(sd.drawable_count) : s->drawable_count;
    BOOL fbOnly = (sd.flags & KMTL_SURFACE_FLAG_FRAMEBUFFER_ONLY) != 0;
    BOOL dispSync = (sd.flags & KMTL_SURFACE_FLAG_DISPLAY_SYNC) != 0;

    BOOL needRebuild = (w != s->width || h != s->height || pf != s->pixel_format ||
                        dcount != s->drawable_count || fbOnly != s->framebuffer_only);
    if (needRebuild) {
      id<MTLDevice> dev = cs.slotGpu ?: self.gpu;
      if (!dev) {
        kmtl_reply_error_now(elem, KMTL_ERR_DEV_REMOVED, @"GPU device unavailable");
        return;
      }
      uint64_t newTex[KMTL_MAX_SWAPCHAIN_DRAWABLES] = {0};
      if (![self allocateSwapchainTexturesForDevice:dev
                                           clientId:req.client_id
                                              width:w
                                             height:h
                                        pixelFormat:(MTLPixelFormat)pf
                                      drawableCount:dcount
                                    framebufferOnly:fbOnly
                                         handlesOut:newTex]) {
        kmtl_reply_error_now(elem, KMTL_ERR_NOMEM, @"swapchain resize allocation failed");
        return;
      }
      uint64_t oldTex[KMTL_MAX_SWAPCHAIN_DRAWABLES] = {0};
      uint32_t oldN = 0;
      kmtl_surface_reconfigure(s, w, h, pf, dcount, fbOnly, dispSync, newTex, oldTex, &oldN);
      for (uint32_t i = 0; i < oldN; i++) {
        if (oldTex[i] != 0) (void)kmtl_ht_remove(&self->_gfx.textures, oldTex[i], 0);
      }
      [self.display clearResizedFlag];
      [self wakeNextWaiterForSurface:s];
    } else {
      kmtl_surface_reconfigure(s, w, h, pf, dcount, fbOnly, dispSync, NULL, NULL, NULL);
    }
    [self.display setDisplaySyncEnabled:dispSync];
  }

  struct kmtl_surface_info sinfo;
  [self fillSurfaceInfo:&sinfo forSurface:s];

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = s->handle;
  resp.arg0 = ((uint64_t)sinfo.width & 0xFFFFFFFFULL) | (((uint64_t)sinfo.height & 0xFFFFFFFFULL) << 32);
  resp.arg1 = ((uint64_t)sinfo.scale_milli & 0xFFFFFFFFULL) | (((uint64_t)sinfo.state_flags & 0xFFFFFFFFULL) << 32);
  uint32_t maxExtra = kmtl_max_extra_bytes(elem);
  if (maxExtra >= sizeof(sinfo)) {
    kmtl_reply_elem_now(elem, resp, &sinfo, (uint32_t)sizeof(sinfo));
  } else {
    kmtl_reply_elem_now(elem, resp, NULL, 0);
  }
}

- (void)handleAcquireDrawable:(struct kmtl_req_hdr)req
                  clientState:(KidoMetalClientState *)cs
                      element:(VZVirtioQueueElement *)elem {
  kmtl_surface_t *s = kmtl_surface_find(&self->_surfaces, req.handle, req.client_id);
  if (!s) {
    kmtl_reply_error_now(elem, KMTL_ERR_NOENT, @"unknown surface handle");
    return;
  }

  uint32_t slotIdx = 0;
  uint64_t did = 0;
  uint64_t texHandle = 0;
  if (kmtl_surface_acquire(s, &slotIdx, &did, &texHandle)) {
    uint32_t sf = 0;
    [self.display getGeometryOutWidth:NULL height:NULL windowWidth:NULL windowHeight:NULL
                           scaleMilli:NULL stateFlags:&sf];
    struct kmtl_drawable_info dinfo = {
      .drawable_id = did,
      .texture_handle = texHandle,
      .width = s->width,
      .height = s->height,
      .pixel_format = s->pixel_format,
      .state_flags = sf,
    };
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.handle = did;
    resp.arg0 = texHandle;
    resp.arg1 = ((uint64_t)s->width & 0xFFFFFFFFULL) | (((uint64_t)s->height & 0xFFFFFFFFULL) << 32);
    uint32_t maxExtra = kmtl_max_extra_bytes(elem);
    if (maxExtra >= sizeof(dinfo)) {
      kmtl_reply_elem_now(elem, resp, &dinfo, (uint32_t)sizeof(dinfo));
    } else {
      kmtl_reply_elem_now(elem, resp, NULL, 0);
    }
    return;
  }

  /* If all slots are held ACQUIRED (none PRESENTING), guest exhausted ring without presenting. */
  if (!kmtl_surface_has_presenting(s)) {
    kmtl_reply_error_now(elem, KMTL_ERR_BUSY, @"all swapchain drawables are currently acquired");
    return;
  }

  /* At least one slot is PRESENTING: queue async waiter (non-blocking on deviceQueue). */
  KidoSurfaceAux *aux = s->user_data ? (__bridge KidoSurfaceAux *)s->user_data : nil;
  if (!aux || (self.quotas.max_queue_waiters > 0 && aux.waiters.count >= self.quotas.max_queue_waiters)) {
    kmtl_reply_error_now(elem, KMTL_ERR_BUSY, @"too many pending drawable waiters");
    return;
  }

  KidoSurfaceWaiter *waiter = [KidoSurfaceWaiter new];
  waiter.pending = [self trackPendingElem:elem clientId:req.client_id sessionToken:cs.sessionToken];
  [aux.waiters addObject:waiter];

  BOOL allowTimeout = (req.arg0 & KMTL_SURFACE_FLAG_ALLOW_TIMEOUT) != 0;
  if (allowTimeout) {
    uint64_t shandle = s->handle;
    uint32_t cid = req.client_id;
    uint64_t token = cs.sessionToken;
    uint64_t devGen = self.deviceGeneration;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 1 * NSEC_PER_SEC), self.deviceQueue, ^{
      if (waiter.timedOut || waiter.pending.done) return;
      waiter.timedOut = YES;
      if ([self isSessionValid:cid token:token generation:devGen]) {
        kmtl_surface_t *cur = kmtl_surface_find(&self->_surfaces, shandle, cid);
        if (cur && cur->user_data) {
          KidoSurfaceAux *caux = (__bridge KidoSurfaceAux *)cur->user_data;
          [caux.waiters removeObject:waiter];
        }
      }
      [self failPendingElem:waiter.pending status:KMTL_ERR_BUSY message:@"nextDrawable timed out"];
    });
  }
}

- (void)handlePresentDrawableStandalone:(struct kmtl_req_hdr)req
                            clientState:(KidoMetalClientState *)cs
                                element:(VZVirtioQueueElement *)elem {
  kmtl_surface_t *s = kmtl_surface_find(&self->_surfaces, req.handle, req.client_id);
  if (!s) {
    kmtl_reply_error_now(elem, KMTL_ERR_NOENT, @"unknown surface handle");
    return;
  }
  if (elem.readBuffersAvailableByteCount < sizeof(struct kmtl_present_req)) {
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"truncated present request");
    return;
  }
  NSError *err = nil;
  NSData *data = [elem readBytesWithExactLength:sizeof(struct kmtl_present_req) error:&err];
  if (!data) {
    kmtl_reply_error_now(elem, KMTL_ERR_IO, err.localizedDescription);
    return;
  }
  struct kmtl_present_req pr;
  memcpy(&pr, data.bytes, sizeof(pr));

  if ((pr.flags & KMTL_PRESENT_FLAG_DISCARD) != 0) {
    if (!kmtl_surface_discard(s, pr.drawable_id)) {
      kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"invalid drawable handle for discard");
      return;
    }
    [self wakeNextWaiterForSurface:s];
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    kmtl_reply_elem_now(elem, resp, NULL, 0);
    return;
  }

  BOOL directTex = (pr.drawable_id == 0 && req.arg0 != 0);
  uint32_t slotIdx = 0;
  uint64_t texHandle = 0;
  uint32_t slotGen = 0;
  if (directTex) {
    texHandle = req.arg0;
  } else {
    if (!kmtl_surface_begin_present(s, pr.drawable_id, &slotIdx, &texHandle, &slotGen)) {
      kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"invalid or already presented drawable");
      return;
    }
  }
  kmtl_handle_entry_t *te = kmtl_ht_find(&self->_gfx.textures, texHandle);
  id<MTLTexture> tex = (te && te->client_id == req.client_id && te->obj)
                           ? (__bridge id<MTLTexture>)te->obj
                           : nil;
  if (!tex) {
    if (!directTex) (void)kmtl_surface_finish_present(s, slotIdx, slotGen);
    kmtl_reply_error_now(elem, KMTL_ERR_NOENT, @"drawable texture missing");
    return;
  }
  if (directTex && !kmtl_is_presentable_texture(tex)) {
    kmtl_reply_error_now(elem, KMTL_ERR_INVAL, @"texture is not valid for direct display present");
    return;
  }

  uint64_t shandle = s->handle;
  uint32_t cid = req.client_id;
  uint64_t token = cs.sessionToken;
  uint64_t devGen = self.deviceGeneration;
  BOOL dispSync = s->display_sync;
  dispatch_group_t presentsGrp = cs.pendingPresentsGroup;
  KidoMetalPendingElem *pe = [self trackPendingElem:elem clientId:cid sessionToken:token];

  dispatch_group_enter(self.inFlightGroup);
  if (presentsGrp) dispatch_group_enter(presentsGrp);
  self.lastPresentedTexHandle = texHandle;

  [self.display presentTexture:tex
                  afterGuestCB:nil
                    afterEvent:self.producerSyncEvent
                    eventValue:self.producerSyncSeq
                   displaySync:dispSync
                         flags:pr.flags
                  targetTimeNs:pr.target_time_ns
                 minDurationNs:pr.min_duration_ns
                    completion:^(uint64_t presentedTimeNs, uint32_t stateFlags) {
                      dispatch_async(self.deviceQueue, ^{
                        if (!directTex && [self isSessionValid:cid token:token generation:devGen]) {
                          kmtl_surface_t *cur = kmtl_surface_find(&self->_surfaces, shandle, cid);
                          if (cur && kmtl_surface_finish_present(cur, slotIdx, slotGen)) {
                            [self wakeNextWaiterForSurface:cur];
                          }
                        }
                        struct kmtl_resp_hdr resp = {0};
                        resp.status = KMTL_OK;
                        resp.arg0 = presentedTimeNs;
                        resp.arg1 = stateFlags;
                        [self completePendingElem:pe resp:resp extra:NULL extraLen:0];
                        if (presentsGrp) dispatch_group_leave(presentsGrp);
                        dispatch_group_leave(self.inFlightGroup);
                      });
                    }];
}

- (BOOL)validatePresentCommand:(struct kmtl_cmd_present_drawable)cmd
                      clientId:(uint32_t)clientId
                     badStatus:(int32_t *)badStatusOut
                     badReason:(NSString *_Nonnull *_Nonnull)badReasonOut {
  if (!self.display) {
    if (badStatusOut) *badStatusOut = KMTL_ERR_UNSUPP;
    *badReasonOut = @"display presentation disabled on GPU slot";
    return NO;
  }
  [self ensureSurfaceTableInit];
  kmtl_surface_t *s = kmtl_surface_find(&self->_surfaces, cmd.surface_handle, clientId);
  if (!s) {
    if (badStatusOut) *badStatusOut = KMTL_ERR_NOENT;
    *badReasonOut = @"unknown surface handle in presentDrawable";
    return NO;
  }
  uint32_t slotIdx = 0;
  uint64_t texHandle = 0;
  if (!kmtl_surface_validate_present(s, cmd.drawable_id, &slotIdx, &texHandle)) {
    if (badStatusOut) *badStatusOut = KMTL_ERR_INVAL;
    *badReasonOut = @"invalid or already presented drawable in presentDrawable";
    return NO;
  }
  kmtl_handle_entry_t *te = kmtl_ht_find(&self->_gfx.textures, texHandle);
  if (!te || te->client_id != clientId || !te->obj) {
    if (badStatusOut) *badStatusOut = KMTL_ERR_NOENT;
    *badReasonOut = @"swapchain texture missing in presentDrawable";
    return NO;
  }
  return YES;
}

- (void)dispatchPendingPresents:(const kmtl_pending_present_t *)presents
                          count:(size_t)count
                       clientId:(uint32_t)clientId
                    clientState:(KidoMetalClientState *)cs
                  commandBuffer:(id<MTLCommandBuffer>)cb {
  if (!presents || count == 0 || !self.display || !cs) return;

  uint64_t token = cs.sessionToken;
  uint64_t devGen = self.deviceGeneration;
  dispatch_group_t presentsGrp = cs.pendingPresentsGroup;

  for (size_t i = 0; i < count; i++) {
    const kmtl_pending_present_t *p = &presents[i];
    kmtl_surface_t *s = kmtl_surface_find(&self->_surfaces, p->surface_handle, clientId);
    if (!s) continue;
    uint32_t slotIdx = 0;
    uint64_t texHandle = 0;
    uint32_t slotGen = 0;
    if (!kmtl_surface_begin_present(s, p->drawable_id, &slotIdx, &texHandle, &slotGen)) {
      continue;
    }
    kmtl_handle_entry_t *te = kmtl_ht_find(&self->_gfx.textures, texHandle);
    id<MTLTexture> tex = (te && te->client_id == clientId && te->obj)
                             ? (__bridge id<MTLTexture>)te->obj
                             : nil;
    if (!tex) {
      (void)kmtl_surface_finish_present(s, slotIdx, slotGen);
      continue;
    }

    uint64_t shandle = s->handle;
    BOOL dispSync = s->display_sync;
    dispatch_group_enter(self.inFlightGroup);
    if (presentsGrp) dispatch_group_enter(presentsGrp);
    self.lastPresentedTexHandle = texHandle;

    [self.display presentTexture:tex
                    afterGuestCB:cb
                     displaySync:dispSync
                           flags:p->flags
                    targetTimeNs:p->target_time_ns
                   minDurationNs:p->min_duration_ns
                      completion:^(uint64_t presentedTimeNs, uint32_t stateFlags) {
                        (void)presentedTimeNs;
                        (void)stateFlags;
                        dispatch_async(self.deviceQueue, ^{
                          if ([self isSessionValid:clientId token:token generation:devGen]) {
                            kmtl_surface_t *cur = kmtl_surface_find(&self->_surfaces, shandle, clientId);
                            if (cur && kmtl_surface_finish_present(cur, slotIdx, slotGen)) {
                              [self wakeNextWaiterForSurface:cur];
                            }
                          }
                          if (presentsGrp) dispatch_group_leave(presentsGrp);
                          dispatch_group_leave(self.inFlightGroup);
                        });
                      }];
  }
}

- (void)cleanupDisplayForClient:(uint32_t)clientId {
  if (!self->_surfacesInitialized) return;
  for (uint32_t i = 0; i < self->_surfaces.count; i++) {
    if (self->_surfaces.items[i].client_id == clientId) {
      [self failWaitersForSurface:&self->_surfaces.items[i]
                           status:KMTL_ERR_NOENT
                          message:@"client closed"];
    }
  }
  kmtl_surface_close_client(&self->_surfaces, clientId, kmtl_drop_swapchain_tex_cb, &self->_gfx);
}

- (void)cleanupAllDisplaySurfaces {
  if (!self->_surfacesInitialized) return;
  for (uint32_t i = 0; i < self->_surfaces.count; i++) {
    [self failWaitersForSurface:&self->_surfaces.items[i]
                         status:KMTL_ERR_IO
                        message:@"device stopped"];
  }
  kmtl_surface_table_clear(&self->_surfaces);
}

@end

#endif
