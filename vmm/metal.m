/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#import "metal.h"

#if defined(__MAC_27_0)

#import "metal_display.h"
#import "metal_graphics.h"
#import "metal_iosurface.h"
#import "metal_raytracing.h"
#include "kmtl_chunk_hash.h"

#include <CommonCrypto/CommonDigest.h>
#include <errno.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>

_Static_assert(KMTL_MAX_COMPLETION_SLOTS == 64u, "completion page usedMask requires 64 slots");

@implementation KidoMetalPendingElem
@end

@implementation KidoMetalCompletionPage
- (void)dealloc {
  if (_hostPtr && !_quarantined && !_externalShm) {
    munmap(_hostPtr, (size_t)_len);
    _hostPtr = NULL;
  }
}
@end

@implementation KidoMetalClientState
- (instancetype)init {
  self = [super init];
  if (self) {
    _pendingMapsGroup = dispatch_group_create();
    _pendingPresentsGroup = dispatch_group_create();
  }
  return self;
}
@end

@implementation KidoMetalBufferSlot
- (instancetype)init {
  self = [super init];
  if (self) {
    _gpuWriteGen = 1ULL;
  }
  return self;
}
@end

@implementation KidoMetalQueueWaiter
@end

@implementation KidoMetalQueueState
- (instancetype)initWithQueue:(id<MTLCommandQueue>)queue {
  self = [super init];
  if (self) {
    _queue = queue;
    _completionLock = OS_UNFAIR_LOCK_INIT;
    _errors = [NSMutableDictionary dictionary];
    _waiters = [NSMutableArray array];
    _commitWaiters = [NSMutableSet set];
    memset(timings, 0, sizeof(timings));
    kmtl_done_init(&_fastDone);
    kmtl_done_init(&_devDone);
  }
  return self;
}

- (void)dealloc {
  kmtl_done_destroy(&_fastDone);
  kmtl_done_destroy(&_devDone);
}
@end

@implementation KidoMetalObjEntry
@end

static uint64_t monotonicNowNs(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t alignUpU64(uint64_t v, uint64_t align) {
  if (align <= 1) return v;
  uint64_t rem = v % align;
  if (rem == 0) return v;
  if (v > UINT64_MAX - (align - rem)) return 0;
  return v + (align - rem);
}

static uint64_t secondsToNsSafe(double t) {
  if (!isfinite(t) || t <= 0.0) return 0;
  double ns = t * 1e9;
  if (!isfinite(ns) || ns >= (double)UINT64_MAX) return UINT64_MAX;
  return (uint64_t)ns;
}

static uint64_t probeGPUFamilyMask(id<MTLDevice> gpu) {
  /*
   * Advertise only Metal GPU families whose full feature contract is transported
   * by kmtl_proto.h (Common1..3 + Metal3, matching kido-vk-worker). Apple TBDR
   * families (Apple1..10), Mac2, and Metal4 imply tile shaders, imageblocks,
   * raster order groups, or Metal 4 encoders not present in kmtl_proto.h;
   * advertising them causes guest QuartzCore/WindowServer to select unsupported
   * Liquid Glass backdrop and corner-mask compositing paths. Compute host
   * capabilities (simdgroup_matrix, bfloat16, raytracing) are still probed and
   * advertised independently via KMTL_FEAT_* flags.
   */
  uint64_t m = 0;
  if ([gpu supportsFamily:MTLGPUFamilyCommon1]) m |= KMTL_FAM_COMMON1;
  if ([gpu supportsFamily:MTLGPUFamilyCommon2]) m |= KMTL_FAM_COMMON2;
  if ([gpu supportsFamily:MTLGPUFamilyCommon3]) m |= KMTL_FAM_COMMON3;
  if ([gpu supportsFamily:MTLGPUFamilyMetal3]) m |= KMTL_FAM_METAL3;
  return m;
}

API_AVAILABLE(macos(27.0))
uint32_t kmtl_max_extra_bytes(VZVirtioQueueElement *elem) {
  NSUInteger avail = elem.writeBuffersAvailableByteCount;
  if (avail <= sizeof(struct kmtl_resp_hdr)) return 0;
  NSUInteger maxExtra = avail - sizeof(struct kmtl_resp_hdr);
  if (maxExtra > KMTL_MAX_OUT_PAYLOAD) maxExtra = KMTL_MAX_OUT_PAYLOAD;
  return (uint32_t)maxExtra;
}

API_AVAILABLE(macos(27.0))
void kmtl_reply_elem_now(VZVirtioQueueElement *elem,
                         struct kmtl_resp_hdr resp,
                         const void *_Nullable extra,
                         uint32_t extraLen) {
  NSUInteger avail = elem.writeBuffersAvailableByteCount;
  if (avail < sizeof(resp)) {
    [elem returnToQueue];
    return;
  }
  uint32_t maxExtra = kmtl_max_extra_bytes(elem);
  if (extraLen > maxExtra) extraLen = maxExtra;
  resp.extra_len = extraLen;
  NSError *err = nil;
  [elem writeBuffer:&resp exactLength:sizeof(resp) error:&err];
  if (!err && extra && extraLen > 0) {
    [elem writeBuffer:(void *)extra exactLength:extraLen error:&err];
  }
  [elem returnToQueue];
}

API_AVAILABLE(macos(27.0))
void kmtl_reply_error_now(VZVirtioQueueElement *elem, int32_t status, NSString *_Nullable msg) {
  kido_vmm_logf("reply_error status=%d msg=%s", status, msg.UTF8String ?: "(null)");
  struct kmtl_resp_hdr resp = {0};
  resp.status = status;
  if (msg.length > 0) {
    NSData *d = [msg dataUsingEncoding:NSUTF8StringEncoding];
    uint32_t len = (uint32_t)MIN(d.length, (NSUInteger)65536);
    kmtl_reply_elem_now(elem, resp, d.bytes, len);
  } else {
    kmtl_reply_elem_now(elem, resp, NULL, 0);
  }
}

API_AVAILABLE(macos(27.0))
static inline uint32_t maxExtraBytesForElem(VZVirtioQueueElement *elem) {
  return kmtl_max_extra_bytes(elem);
}

API_AVAILABLE(macos(27.0))
static inline void replyElemNow(VZVirtioQueueElement *elem, struct kmtl_resp_hdr resp, const void *extra, uint32_t extraLen) {
  kmtl_reply_elem_now(elem, resp, extra, extraLen);
}

API_AVAILABLE(macos(27.0))
static inline void replyErrorNow(VZVirtioQueueElement *elem, int32_t status, NSString *_Nullable msg) {
  kmtl_reply_error_now(elem, status, msg);
}

API_AVAILABLE(macos(27.0))
MTLLinkedFunctions *_Nullable kmtl_linked_functions_for_library(id<MTLLibrary> _Nullable lib,
                                                                NSString *_Nullable excludeName) {
  if (!lib) return nil;
  NSArray<NSString *> *names = lib.functionNames;
  if (names.count <= 1) return nil;
  NSMutableArray<id<MTLFunction>> *priv = nil;
  for (NSString *n in names) {
    if (excludeName && [n isEqualToString:excludeName]) continue;
    id<MTLFunction> f = nil;
    @try {
      f = [lib newFunctionWithName:n];
    } @catch (NSException *ex) {
      (void)ex;
      continue;
    }
    if (!f) continue;
    if (f.functionType == MTLFunctionTypeVisible || f.functionType == MTLFunctionTypeIntersection) {
      if (!priv) priv = [NSMutableArray array];
      [priv addObject:f];
    }
  }
  if (priv.count == 0) return nil;
  MTLLinkedFunctions *lf = [MTLLinkedFunctions linkedFunctions];
  lf.privateFunctions = priv;
  return lf;
}

static NSData *_Nullable encodeFunctionNames(id<MTLLibrary> lib, uint32_t maxBytes) {
  if (maxBytes == 0) return nil;
  NSArray<NSString *> *names = lib.functionNames;
  if (names.count == 0) return nil;
  NSMutableData *buf = [NSMutableData dataWithCapacity:MIN(names.count * 32, (NSUInteger)maxBytes)];
  for (NSString *n in names) {
    NSData *d = [n dataUsingEncoding:NSUTF8StringEncoding];
    if (d.length == 0 || memchr(d.bytes, 0, d.length) != NULL) continue;
    if (d.length >= maxBytes || buf.length > (NSUInteger)maxBytes - d.length - 1) break;
    [buf appendData:d];
    uint8_t nul = 0;
    [buf appendBytes:&nul length:1];
  }
  return buf;
}

static uint32_t featureFlagsForGPU(id<MTLDevice> _Nullable gpu) {
  uint32_t f = KMTL_FEAT_MULTI_DEVICE;
  if (!gpu) return f;
  f |= KMTL_FEAT_NATIVE_METALLIB | KMTL_FEAT_GRAPHICS | KMTL_FEAT_COMPLETION_PAGE |
       KMTL_FEAT_IOSURFACE | KMTL_FEAT_SHARED_OVERFLOW;
  if (gpu.hasUnifiedMemory) f |= KMTL_FEAT_UNIFIED_MEMORY | KMTL_FEAT_DMA_COHERENT;
  if ([gpu supportsFamily:MTLGPUFamilyApple7]) f |= KMTL_FEAT_SIMDGROUP_MATRIX;
  if ([gpu supportsFamily:MTLGPUFamilyApple9] || [gpu supportsFamily:MTLGPUFamilyMetal3]) f |= KMTL_FEAT_BFLOAT16;
  if ([gpu supportsRaytracing]) f |= KMTL_FEAT_RAYTRACING;
  return f;
}

static struct kmtl_device_info buildDeviceInfoForGPU(id<MTLDevice> gpu, uint64_t shmBytes, uint32_t hostPageSize) {
  struct kmtl_device_info info = {0};
  strlcpy(info.name, gpu.name.UTF8String ?: "Apple Silicon GPU", sizeof(info.name));
  info.registry_id = gpu.registryID;
  uint64_t maxBuf = (uint64_t)gpu.maxBufferLength;
  info.max_buffer_length = maxBuf > 0 ? maxBuf : shmBytes;
  uint64_t recMax = (uint64_t)gpu.recommendedMaxWorkingSetSize;
  info.recommended_max_working_set_size = recMax > shmBytes ? recMax : shmBytes;
  info.shm_aperture_bytes = shmBytes;
  info.gpu_family_mask = probeGPUFamilyMask(gpu);
  MTLSize mt = gpu.maxThreadsPerThreadgroup;
  info.max_threads_per_threadgroup[0] = (uint32_t)mt.width;
  info.max_threads_per_threadgroup[1] = (uint32_t)mt.height;
  info.max_threads_per_threadgroup[2] = (uint32_t)mt.depth;
  info.max_threadgroup_memory_length = (uint32_t)gpu.maxThreadgroupMemoryLength;
  info.host_page_size = hostPageSize;
  info.flags = featureFlagsForGPU(gpu);
  return info;
}

API_AVAILABLE(macos(27.0))
id<MTLDevice> _Nullable kmtl_resolve_host_gpu_for_spec(NSString *spec) {
  NSArray<id<MTLDevice>> *all = MTLCopyAllDevices();
  if (spec.length == 0 || [spec isEqualToString:@"auto"] || [spec isEqualToString:@"local"] ||
      [spec isEqualToString:@"default"]) {
    return MTLCreateSystemDefaultDevice() ?: all.firstObject;
  }
  NSString *idxStr = nil;
  if ([spec hasPrefix:@"local:"]) idxStr = [spec substringFromIndex:6];
  else if ([spec hasPrefix:@"metal:"]) idxStr = [spec substringFromIndex:6];
  else if ([spec hasPrefix:@"apple:"]) idxStr = [spec substringFromIndex:6];
  if (idxStr) {
    char *end = NULL;
    unsigned long idx = strtoul(idxStr.UTF8String, &end, 10);
    if (end && end != idxStr.UTF8String && *end == '\0' && idx < all.count) {
      return all[idx];
    }
    return nil;
  }
  for (id<MTLDevice> d in all) {
    if ([d.name caseInsensitiveCompare:spec] == NSOrderedSame) return d;
  }
  return nil;
}

API_AVAILABLE(macos(27.0))
static id<MTLDevice> _Nullable resolveHostMetalGPUForSpec(NSString *spec) {
  return kmtl_resolve_host_gpu_for_spec(spec);
}

static const void *kMetalDevQueueKey = &kMetalDevQueueKey;

@implementation KidoMetalDevice
@synthesize quotas = _quotas;

- (nullable instancetype)initWithMemoryLimitBytes:(uint64_t)limitBytes
                                        tracePath:(nullable NSString *)tracePath
                                            error:(NSError **)errorOut {
  kmtl_gpu_profile_t zero = {0};
  return [self initWithMemoryLimitBytes:limitBytes dormant:NO profile:zero tracePath:tracePath error:errorOut];
}

- (nullable instancetype)initWithMemoryLimitBytes:(uint64_t)limitBytes
                                          dormant:(BOOL)dormant
                                        tracePath:(nullable NSString *)tracePath
                                            error:(NSError **)errorOut {
  kmtl_gpu_profile_t zero = {0};
  return [self initWithMemoryLimitBytes:limitBytes dormant:dormant profile:zero tracePath:tracePath error:errorOut];
}

- (nullable instancetype)initWithMemoryLimitBytes:(uint64_t)limitBytes
                                          dormant:(BOOL)dormant
                                          profile:(kmtl_gpu_profile_t)profile
                                        tracePath:(nullable NSString *)tracePath
                                            error:(NSError **)errorOut {
  return [self initWithMemoryLimitBytes:limitBytes
                                dormant:dormant
                                profile:profile
                                display:nil
                              tracePath:tracePath
                                  error:errorOut];
}

- (nullable instancetype)initWithMemoryLimitBytes:(uint64_t)limitBytes
                                          dormant:(BOOL)dormant
                                          profile:(kmtl_gpu_profile_t)profile
                                          display:(nullable KidoMetalDisplay *)display
                                        tracePath:(nullable NSString *)tracePath
                                            error:(NSError **)errorOut {
  self = [super init];
  if (!self) return nil;
  _display = display;

  char profErr[256] = {0};
  if (!kmtl_profile_validate_config(&profile, profErr, sizeof(profErr))) {
    if (errorOut) {
      *errorOut = [NSError errorWithDomain:@"sh.kido.metal"
                                      code:5
                                  userInfo:@{NSLocalizedDescriptionKey : @(profErr[0] ? profErr : "invalid GPU profile")}];
    }
    return nil;
  }

  id<MTLDevice> gpu = dormant ? nil : MTLCreateSystemDefaultDevice();
  if (!dormant && !gpu) {
    if (errorOut) {
      *errorOut = [NSError errorWithDomain:@"sh.kido.metal"
                                      code:1
                                  userInfo:@{NSLocalizedDescriptionKey : @"no Metal GPU device available on host"}];
    }
    return nil;
  }
  _gpu = gpu;
  _slotGPUs = [NSMutableDictionary dictionary];
  _hostPageSize = (uint32_t)getpagesize();
  if (_hostPageSize < 4096) _hostPageSize = 16384;

  uint64_t hostMem = 0;
  size_t hsz = sizeof(hostMem);
  if (sysctlbyname("hw.memsize", &hostMem, &hsz, NULL, 0) != 0) hostMem = 0;

  id<MTLDevice> probeGpu = gpu ?: MTLCreateSystemDefaultDevice();
  uint64_t recMax = probeGpu ? (uint64_t)probeGpu.recommendedMaxWorkingSetSize : 0;
  uint64_t baseMax = recMax > 0 ? recMax : (hostMem > 0 ? hostMem : (4ULL << 30));
  uint64_t defaultLimit = baseMax / 2;
  if (defaultLimit < (256ULL << 20)) defaultLimit = 256ULL << 20;

  uint64_t hardCap = hostMem > recMax ? hostMem : recMax;
  uint64_t lim = limitBytes > 0 ? limitBytes : defaultLimit;
  if (hardCap >= (64ULL << 20) && lim > hardCap) lim = hardCap;
  if (lim < (64ULL << 20)) lim = 64ULL << 20;
  lim = (lim / _hostPageSize) * _hostPageSize;
  _memoryLimitBytes = lim;
  _gpuDrainTimeoutMs = KMTL_DEF_DRAIN_MS;

  memset(&_quotas, 0, sizeof(_quotas));
  long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
  if (ncpu < 1) ncpu = 4;
  uint64_t defCompiles = (uint64_t)ncpu * (uint64_t)KMTL_DEF_COMPILES_MULT;
  if (defCompiles < (uint64_t)KMTL_DEF_COMPILES_MIN) defCompiles = (uint64_t)KMTL_DEF_COMPILES_MIN;
  if (defCompiles > UINT32_MAX) defCompiles = UINT32_MAX;
  _quotas.max_active_compiles = (uint32_t)defCompiles;

  if (!kmtl_shm_init(&_shmAlloc, _memoryLimitBytes)) {
    if (errorOut) {
      *errorOut = [NSError errorWithDomain:@"sh.kido.metal"
                                      code:2
                                  userInfo:@{NSLocalizedDescriptionKey : @"failed to initialize SHM allocator"}];
    }
    return nil;
  }

  if (!kmtl_gfx_init(&_gfx)) {
    kmtl_shm_destroy(&_shmAlloc);
    if (errorOut) {
      *errorOut = [NSError errorWithDomain:@"sh.kido.metal"
                                      code:4
                                  userInfo:@{NSLocalizedDescriptionKey : @"failed to initialize graphics resource tables"}];
    }
    return nil;
  }

  kmtl_hotplug_init(&_hotplug, KMTL_HOTPLUG_DEFAULT_MAX_SLOTS);
  if (!dormant && gpu) {
    struct kmtl_device_info info = buildDeviceInfoForGPU(gpu, _memoryLimitBytes, _hostPageSize);
    if (!kmtl_profile_validate(&profile, (uint64_t)info.flags, info.gpu_family_mask, profErr, sizeof(profErr))) {
      kmtl_hotplug_destroy(&_hotplug);
      kmtl_gfx_destroy(&_gfx);
      kmtl_shm_destroy(&_shmAlloc);
      if (errorOut) {
        *errorOut = [NSError errorWithDomain:@"sh.kido.metal"
                                        code:6
                                    userInfo:@{NSLocalizedDescriptionKey : @(profErr[0] ? profErr : "GPU does not satisfy requested profile")}];
      }
      return nil;
    }
    uint64_t effFeat = 0, effFam = 0;
    kmtl_profile_apply(&profile, (uint64_t)info.flags, info.gpu_family_mask, &effFeat, &effFam);
    if (display && (effFeat & KMTL_FEAT_GRAPHICS) != 0) {
      effFeat |= KMTL_FEAT_DISPLAY | KMTL_FEAT_INPUT;
    }
    info.flags = (uint32_t)effFeat;
    info.gpu_family_mask = effFam;
    uint64_t privVram = (uint64_t)gpu.recommendedMaxWorkingSetSize;
    uint32_t slotId = 0, gen = 0;
    kmtl_hotplug_attach(&_hotplug, monotonicNowNs(), true, 0, KMTL_MIN_LEASE_NS,
                        0, _memoryLimitBytes, privVram, 0, "local", &info, &slotId, &gen);
    _slotGPUs[@(slotId)] = gpu;
    atomic_store(&_activeDeviceCount, 1u);
    kido_vmm_logf("virtio-metal slot 0 profile: mode=%s api=%s family=%s features=0x%llx family_mask=0x%llx",
                  kmtl_profile_format_mode(effFeat),
                  kmtl_profile_format_api(effFam),
                  kmtl_profile_format_family(effFam),
                  (unsigned long long)effFeat,
                  (unsigned long long)effFam);
  } else {
    atomic_store(&_activeDeviceCount, 0u);
  }

  if (tracePath.length > 0) {
    char errBuf[256] = {0};
    _tracer = kmtl_tracer_open(tracePath.fileSystemRepresentation,
                               gpu ? (gpu.name.UTF8String ?: "Apple Silicon GPU") : "Dormant VirtioMetal",
                               errBuf,
                               sizeof(errBuf));
    if (!_tracer) {
      kmtl_hotplug_destroy(&_hotplug);
      kmtl_gfx_destroy(&_gfx);
      kmtl_shm_destroy(&_shmAlloc);
      if (errorOut) {
        NSString *msg = [NSString stringWithFormat:@"failed to open --gpu-trace %@: %s",
                                                   tracePath, errBuf[0] ? errBuf : "unknown error"];
        *errorOut = [NSError errorWithDomain:@"sh.kido.metal"
                                        code:3
                                    userInfo:@{NSLocalizedDescriptionKey : msg}];
      }
      return nil;
    }
    kido_vmm_logf("virtio-metal gpu-trace enabled: %s", tracePath.UTF8String);
  }

  dispatch_queue_attr_t qattr =
      dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, QOS_CLASS_USER_INTERACTIVE, 0);
  _deviceQueue = dispatch_queue_create("sh.kido.vmm.metal", qattr);
  dispatch_queue_set_specific(_deviceQueue, kMetalDevQueueKey, (__bridge void *)self, NULL);
  _inFlightGroup = dispatch_group_create();
  _nextHandle = 1;
  _nextSessionToken = 1;
  _deviceGeneration = 1;
  _shmBackingFD = -1;
  _clients = [NSMutableDictionary dictionary];
  _pendingElems = [NSMutableSet set];
  _buffers = [NSMutableDictionary dictionary];
  _drainingBuffers = [NSMutableSet set];
  _drainingCompPages = [NSMutableSet set];
  _libraries = [NSMutableDictionary dictionary];
  _functions = [NSMutableDictionary dictionary];
  _pipelines = [NSMutableDictionary dictionary];
  _queues = [NSMutableDictionary dictionary];
  _textureJournals = [NSMutableDictionary dictionary];
  _samplerJournals = [NSMutableDictionary dictionary];
  _depthStencilJournals = [NSMutableDictionary dictionary];
  _renderPSOJournals = [NSMutableDictionary dictionary];
  _events = [NSMutableDictionary dictionary];
  _iosurfaceRegistry = [KidoIOSurfaceRegistry new];
  return self;
}

- (void)dealloc {
  if (_shmBackingFD >= 0) {
    close(_shmBackingFD);
    _shmBackingFD = -1;
  }
  if (_tracer) {
    kmtl_tracer_close(_tracer);
    _tracer = NULL;
  }
  if (_surfacesInitialized) {
    kmtl_surface_table_destroy(&_surfaces);
    _surfacesInitialized = NO;
  }
  kmtl_hotplug_destroy(&_hotplug);
  kmtl_gfx_destroy(&_gfx);
  kmtl_shm_destroy(&_shmAlloc);
}

- (BOOL)isDormant {
  return atomic_load(&_activeDeviceCount) == 0;
}

- (void)setCacheDirectory:(nullable NSString *)dirPath {
  self.cacheDir = [dirPath copy];
  [[KidoMetalPipelineCache sharedCache] setCacheDirectory:dirPath];
}

- (void)setBaseArchiveDirectory:(nullable NSString *)dirPath {
  self.baseArchiveDir = [dirPath copy];
  [[KidoMetalPipelineCache sharedCache] setBaseArchiveDirectory:dirPath];
}

- (kmtl_quotas_t)quotas {
  if (_deviceQueue && dispatch_get_specific(kMetalDevQueueKey) != (__bridge void *)self) {
    __block kmtl_quotas_t out;
    dispatch_sync(_deviceQueue, ^{
      out = self->_quotas;
    });
    return out;
  }
  return _quotas;
}

- (void)setQuotas:(kmtl_quotas_t)quotas {
  void (^apply)(void) = ^{
    self->_quotas = quotas;
    if (self->_surfacesInitialized) {
      kmtl_surface_table_set_quota(&self->_surfaces, quotas.max_surfaces_client);
    }
    if (self->_iosurfaceRegistry) {
      self->_iosurfaceRegistry.maxGlobal = quotas.max_iosurf_global;
      self->_iosurfaceRegistry.maxPerClient = quotas.max_iosurf_client;
    }
  };
  if (_deviceQueue && dispatch_get_specific(kMetalDevQueueKey) != (__bridge void *)self) {
    dispatch_sync(_deviceQueue, apply);
  } else {
    apply();
  }
}

- (void)setHotplugMaxSlots:(uint32_t)maxSlots ratePerSec:(double)ratePerSec burst:(double)burst {
  void (^apply)(void) = ^{
    self.hasExplicitHotplugSlots = (maxSlots > 0);
    self.explicitHotplugSlots = maxSlots;
    self.cfgHotplugRate = (isfinite(ratePerSec) && ratePerSec > 0.0) ? ratePerSec : 0.0;
    self.cfgHotplugBurst = (self.cfgHotplugRate > 0.0)
                               ? ((isfinite(burst) && burst >= 1.0) ? burst : 1.0)
                               : 0.0;
    kmtl_hotplug_set_max_slots(&self->_hotplug, maxSlots);
    kmtl_hotplug_set_rate_limit(&self->_hotplug, self.cfgHotplugRate, self.cfgHotplugBurst);
  };
  if (_deviceQueue && dispatch_get_specific(kMetalDevQueueKey) != (__bridge void *)self) {
    dispatch_sync(_deviceQueue, apply);
  } else {
    apply();
  }
}

#pragma mark - Pending Element Tracking

- (KidoMetalPendingElem *)trackPendingElem:(VZVirtioQueueElement *)elem
                                  clientId:(uint32_t)clientId
                              sessionToken:(uint64_t)token {
  KidoMetalPendingElem *pe = [KidoMetalPendingElem new];
  pe.elem = elem;
  pe.generation = self.deviceGeneration;
  pe.clientId = clientId;
  pe.sessionToken = token;
  [self.pendingElems addObject:pe];
  return pe;
}

- (void)completePendingElem:(KidoMetalPendingElem *)pe
                       resp:(struct kmtl_resp_hdr)resp
                      extra:(const void *_Nullable)extra
                   extraLen:(uint32_t)extraLen {
  if (!pe || pe.done) return;
  pe.done = YES;
  [self.pendingElems removeObject:pe];
  VZVirtioQueueElement *elem = pe.elem;
  pe.elem = nil;
  if (!elem || pe.generation != self.deviceGeneration || self.vmStopped) return;
  replyElemNow(elem, resp, extra, extraLen);
}

- (void)failPendingElem:(KidoMetalPendingElem *)pe status:(int32_t)status message:(NSString *_Nullable)msg {
  if (!pe || pe.done) return;
  pe.done = YES;
  [self.pendingElems removeObject:pe];
  VZVirtioQueueElement *elem = pe.elem;
  pe.elem = nil;
  if (!elem || pe.generation != self.deviceGeneration || self.vmStopped) return;
  replyErrorNow(elem, status, msg);
}

- (void)failAllPendingElemsWithStatus:(int32_t)status message:(NSString *)msg returnToQueue:(BOOL)returnToQueue {
  NSArray<KidoMetalPendingElem *> *all = [self.pendingElems allObjects];
  [self.pendingElems removeAllObjects];
  for (KidoMetalPendingElem *pe in all) {
    if (pe.done) continue;
    pe.done = YES;
    VZVirtioQueueElement *elem = pe.elem;
    pe.elem = nil;
    if (elem && returnToQueue && !self.vmStopped) {
      replyErrorNow(elem, status, msg);
    }
  }
}

- (BOOL)isSessionValid:(uint32_t)clientId token:(uint64_t)token generation:(uint64_t)gen {
  if (self.stopped || self.vmStopped || gen != self.deviceGeneration) return NO;
  kmtl_handle_entry_t *ce = kmtl_ht_find(&self->_gfx.fast_clients, clientId);
  KidoMetalClientState *cs = (ce && ce->obj) ? (__bridge KidoMetalClientState *)ce->obj : nil;
  return cs != nil && cs.sessionToken == token;
}

#pragma mark - Configuration

- (uint32_t)featureFlags {
  return featureFlagsForGPU(_gpu);
}

- (struct kmtl_device_config)currentDeviceConfigLocked {
  struct kmtl_device_config devCfg = {0};
  devCfg.magic = KMTL_MAGIC;
  devCfg.version = KMTL_PROTO_VERSION;
  devCfg.host_page_size = _hostPageSize;
  devCfg.shm_aperture_bytes = _memoryLimitBytes;
  devCfg.topology_epoch = _hotplug.topology_epoch;
  devCfg.active_devices = kmtl_hotplug_active_count(&_hotplug);
  devCfg.max_slots = _hotplug.max_slots;

  const kmtl_hotplug_slot_t *primarySlot = NULL;
  for (size_t i = 0; i < _hotplug.count; i++) {
    if (_hotplug.slots[i].in_use && _hotplug.slots[i].state == KMTL_SLOT_STATE_ONLINE) {
      primarySlot = &_hotplug.slots[i];
      break;
    }
  }
  if (!primarySlot) {
    for (size_t i = 0; i < _hotplug.count; i++) {
      if (_hotplug.slots[i].in_use && _hotplug.slots[i].state == KMTL_SLOT_STATE_REMOVAL_REQUESTED) {
        primarySlot = &_hotplug.slots[i];
        break;
      }
    }
  }
  if (primarySlot) {
    devCfg.flags = (uint32_t)primarySlot->effective_features | KMTL_FEAT_MULTI_DEVICE;
    devCfg.max_buffer_length = primarySlot->info.max_buffer_length ?: _memoryLimitBytes;
    devCfg.recommended_max_working_set_size =
        primarySlot->info.recommended_max_working_set_size > _memoryLimitBytes
            ? primarySlot->info.recommended_max_working_set_size
            : _memoryLimitBytes;
    devCfg.max_threads_per_threadgroup[0] = primarySlot->info.max_threads_per_threadgroup[0];
    devCfg.max_threads_per_threadgroup[1] = primarySlot->info.max_threads_per_threadgroup[1];
    devCfg.max_threads_per_threadgroup[2] = primarySlot->info.max_threads_per_threadgroup[2];
    devCfg.max_threadgroup_memory_length = primarySlot->info.max_threadgroup_memory_length;
    devCfg.registry_id = primarySlot->info.registry_id;
  } else {
    devCfg.flags = KMTL_FEAT_MULTI_DEVICE;
    devCfg.max_threads_per_threadgroup[0] = 1024;
    devCfg.max_threads_per_threadgroup[1] = 1024;
    devCfg.max_threads_per_threadgroup[2] = 64;
    devCfg.max_threadgroup_memory_length = 32768;
  }
  return devCfg;
}

- (void)pushDeviceConfigUpdateLocked {
  atomic_store(&_activeDeviceCount, kmtl_hotplug_active_count(&_hotplug));
  if (!self.virtioDevice || self.vmStopped) return;
  struct kmtl_device_config devCfg = [self currentDeviceConfigLocked];
  NSData *cfgData = [NSData dataWithBytes:&devCfg length:sizeof(devCfg)];
  VZVirtioDeviceSpecificConfiguration *vcfg =
      [[VZVirtioDeviceSpecificConfiguration alloc] initWithConfigurationData:cfgData];
  [self.virtioDevice updateDeviceSpecificConfiguration:vcfg
                                     completionHandler:^(NSError *_Nullable err) {
                                       if (err) {
                                         kido_vmm_logf("virtio-metal: updateDeviceSpecificConfiguration failed: %s",
                                                       err.localizedDescription.UTF8String);
                                       }
                                     }];
}

- (VZCustomVirtioDeviceConfiguration *)makeConfiguration {
  VZCustomVirtioDeviceConfiguration *cfg = [[VZCustomVirtioDeviceConfiguration alloc] init];
  cfg.deviceID = KMTL_VIRTIO_DEVICE_ID;
  cfg.PCIClassID = KMTL_PCI_CLASS_ID;
  cfg.PCISubclassID = KMTL_PCI_SUBCLASS_ID;
  cfg.virtioQueueCount = 2;

  struct kmtl_device_config devCfg = [self currentDeviceConfigLocked];
  NSData *cfgData = [NSData dataWithBytes:&devCfg length:sizeof(devCfg)];
  cfg.deviceSpecificConfiguration = [[VZVirtioDeviceSpecificConfiguration alloc] initWithConfigurationData:cfgData];

  VZVirtioSharedMemoryRegionConfiguration *shm =
      [[VZVirtioSharedMemoryRegionConfiguration alloc] initWithRegionID:KMTL_SHM_REGION_ID size:_memoryLimitBytes];
  cfg.sharedMemoryRegions = @[ shm ];
  cfg.supportsSaveRestore = YES;
  cfg.provider = [[VZCustomVirtioDeviceDelegateProvider alloc] initWithDeviceQueue:_deviceQueue delegate:self];
  return cfg;
}

#pragma mark - VZCustomVirtioDeviceConfigurationDelegate

- (void)customVirtioConfiguration:(VZCustomVirtioDeviceConfiguration *)configuration
                  didCreateDevice:(VZCustomVirtioDevice *)device {
  self.virtioDevice = device;
  device.delegate = self;
  if (device.sharedMemoryRegions.count > 0) {
    self.shmRegion = device.sharedMemoryRegions[0];
  }
  kido_vmm_logf("virtio-metal ready: %s (shm %llu MiB, active_devices=%u)",
                _gpu ? _gpu.name.UTF8String : "dormant",
                (unsigned long long)(_memoryLimitBytes >> 20),
                kmtl_hotplug_active_count(&_hotplug));
}

#pragma mark - Multi-GPU Hot-Attach / Hot-Detach Control Plane

- (NSString *)listDevicesJSON {
  __block NSString *result = @"[]";
  dispatch_sync(_deviceQueue, ^{
    NSMutableArray *items = [NSMutableArray array];
    for (size_t i = 0; i < self->_hotplug.count; i++) {
      const kmtl_hotplug_slot_t *s = &self->_hotplug.slots[i];
      if (!s->in_use) continue;
      if (s->state != KMTL_SLOT_STATE_ONLINE && s->state != KMTL_SLOT_STATE_REMOVAL_REQUESTED) continue;
      NSUInteger activeClients = 0;
      for (NSNumber *cid in self.clients) {
        KidoMetalClientState *cs = self.clients[cid];
        if (!cs.removed && cs.slotId == s->slot_id && cs.slotGeneration == s->generation) {
          activeClients++;
        }
      }
      const char *stStr = (s->state == KMTL_SLOT_STATE_REMOVAL_REQUESTED) ? "removal_requested" : "online";
      [items addObject:@{
        @"slot_id" : @(s->slot_id),
        @"generation" : @(s->generation),
        @"name" : @(s->info.name),
        @"spec" : @(s->spec[0] ? s->spec : "local"),
        @"worker" : @"apple-metal",
        @"state" : @(stStr),
        @"mode" : @(kmtl_profile_format_mode(s->effective_features)),
        @"metal_api" : @(kmtl_profile_format_api(s->effective_family_mask)),
        @"family" : @(kmtl_profile_format_family(s->effective_family_mask)),
        @"features" : @(s->effective_features),
        @"gpu_family_mask" : @(s->effective_family_mask),
        @"bar4_offset" : @(s->bar4_offset),
        @"bar4_size" : @(s->bar4_size),
        @"private_vram_bytes" : @(s->private_vram_bytes),
        @"lease_min_ns" : @(s->lease_min_ns),
        @"lease_min_ms" : @(s->lease_min_ns / 1000000ULL),
        @"active_clients" : @(activeClients),
        @"topology_epoch" : @(self->_hotplug.topology_epoch),
      }];
    }
    NSData *d = [NSJSONSerialization dataWithJSONObject:items options:0 error:nil];
    if (d) {
      result = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] ?: @"[]";
    }
  });
  return result;
}

- (void)attachDeviceWithSpec:(NSString *)spec
                    memoryMB:(uint64_t)memoryMB
                  leaseMinMs:(uint64_t)leaseMinMs
             hasExplicitSlot:(BOOL)hasExplicitSlot
                explicitSlot:(uint32_t)explicitSlot
                     profile:(kmtl_gpu_profile_t)profile
                  completion:(void (^)(NSString *_Nullable okJSON, NSString *_Nullable errMsg))completion {
  dispatch_async(_deviceQueue, ^{
    if (self.stopped || self.vmStopped) {
      completion(nil, @"VM metal device is stopped");
      return;
    }
    char profErr[256] = {0};
    if (!kmtl_profile_validate_config(&profile, profErr, sizeof(profErr))) {
      completion(nil, [NSString stringWithFormat:@"EINVAL: %s", profErr[0] ? profErr : "invalid GPU profile"]);
      return;
    }
    id<MTLDevice> dev = resolveHostMetalGPUForSpec(spec);
    if (!dev) {
      completion(nil, [NSString stringWithFormat:@"no host Metal GPU matches spec '%@'", spec]);
      return;
    }
    uint64_t sliceBytes = memoryMB > 0 ? (memoryMB << 20) : self.memoryLimitBytes;
    if (sliceBytes > self.memoryLimitBytes) sliceBytes = self.memoryLimitBytes;
    uint64_t leaseNs = leaseMinMs > 0 ? (leaseMinMs * 1000000ULL) : KMTL_MIN_LEASE_NS;
    struct kmtl_device_info info = buildDeviceInfoForGPU(dev, sliceBytes, self.hostPageSize);
    if (!kmtl_profile_validate(&profile, (uint64_t)info.flags, info.gpu_family_mask, profErr, sizeof(profErr))) {
      completion(nil, @(profErr[0] ? profErr : "GPU does not satisfy requested profile"));
      return;
    }
    uint64_t effFeat = 0, effFam = 0;
    kmtl_profile_apply(&profile, (uint64_t)info.flags, info.gpu_family_mask, &effFeat, &effFam);
    info.flags = (uint32_t)effFeat;
    info.gpu_family_mask = effFam;
    uint64_t privVram = (uint64_t)dev.recommendedMaxWorkingSetSize;
    uint32_t outSlot = 0, outGen = 0;
    int32_t rc = kmtl_hotplug_attach(&self->_hotplug,
                                     monotonicNowNs(),
                                     hasExplicitSlot,
                                     explicitSlot,
                                     leaseNs,
                                     0,
                                     sliceBytes,
                                     privVram,
                                     0,
                                     spec.UTF8String ?: "local",
                                     &info,
                                     &outSlot,
                                     &outGen);
    if (rc == KMTL_ERR_BUSY) {
      completion(nil, @"EBUSY: gpu hotplug rate limit exceeded or slot busy");
      return;
    }
    if (rc == KMTL_ERR_INVAL) {
      completion(nil, @"EINVAL: invalid attach parameters (lease_min must be >= 5ms)");
      return;
    }
    if (rc == KMTL_ERR_NOSPC) {
      completion(nil, @"ENOSPC: maximum GPU slots reached");
      return;
    }
    if (rc != KMTL_OK) {
      completion(nil, [NSString stringWithFormat:@"attach failed (status=%d)", rc]);
      return;
    }
    self.slotGPUs[@(outSlot)] = dev;
    if (!self.gpu) self.gpu = dev;
    [self pushDeviceConfigUpdateLocked];
    const char *effModeStr = kmtl_profile_format_mode(effFeat);
    const char *effApiStr = kmtl_profile_format_api(effFam);
    const char *effFamStr = kmtl_profile_format_family(effFam);
    kido_vmm_logf("virtio-metal: attached slot %u gen=%u (%s, mode=%s api=%s family=%s, epoch=%llu)",
                  outSlot, outGen, dev.name.UTF8String, effModeStr, effApiStr, effFamStr,
                  (unsigned long long)self->_hotplug.topology_epoch);
    NSDictionary *reply = @{
      @"slot_id" : @(outSlot),
      @"generation" : @(outGen),
      @"spec" : spec.length > 0 ? spec : @"local",
      @"name" : dev.name ?: @"Apple Silicon GPU",
      @"state" : @"online",
      @"mode" : @(effModeStr),
      @"metal_api" : @(effApiStr),
      @"family" : @(effFamStr),
      @"features" : @(effFeat),
      @"gpu_family_mask" : @(effFam),
      @"bar4_offset" : @(0),
      @"bar4_size" : @(sliceBytes),
      @"private_vram_bytes" : @(privVram),
      @"lease_min_ns" : @(leaseNs),
      @"lease_min_ms" : @(leaseNs / 1000000ULL),
      @"topology_epoch" : @(self->_hotplug.topology_epoch),
    };
    NSData *d = [NSJSONSerialization dataWithJSONObject:reply options:0 error:nil];
    NSString *json = d ? [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] : @"{}";
    completion(json, nil);
  });
}

- (NSUInteger)activeClientsForSlotLocked:(uint32_t)slotId generation:(uint32_t)gen {
  NSUInteger count = 0;
  for (NSNumber *cid in self.clients) {
    KidoMetalClientState *cs = self.clients[cid];
    if (!cs.removed && cs.slotId == slotId && cs.slotGeneration == gen) {
      count++;
    }
  }
  return count;
}

- (void)completeSlotDetachLocked:(uint32_t)slotId
                      generation:(uint32_t)gen
                          forced:(BOOL)forced
                      completion:(void (^)(NSString *_Nullable okJSON, NSString *_Nullable errMsg))completion {
  id<MTLDevice> dev = self.slotGPUs[@(slotId)];
  NSMutableArray<KidoMetalBufferSlot *> *toZero = [NSMutableArray array];
  NSMutableArray<NSNumber *> *affectedClients = [NSMutableArray array];

  for (NSNumber *cid in self.clients) {
    KidoMetalClientState *cs = self.clients[cid];
    if (cs.slotId == slotId && cs.slotGeneration == gen) {
      cs.removed = YES;
      cs.slotGpu = nil;
      [affectedClients addObject:cid];
    }
  }

  /* Fail all in-flight queue waiters and pending elements cleanly with KMTL_ERR_DEV_REMOVED. */
  NSSet<NSNumber *> *cidSet = [NSSet setWithArray:affectedClients];
  NSMutableArray<NSNumber *> *dropQueues = [NSMutableArray array];
  for (NSNumber *qk in self.queues) {
    KidoMetalObjEntry *qe = self.queues[qk];
    if ([cidSet containsObject:@(qe.clientId)]) {
      KidoMetalQueueState *qs = (KidoMetalQueueState *)qe.obj;
      [self releaseQueueCompletionSlot:qs errorStatus:KMTL_ERR_DEV_REMOVED];
      [self failQueueWaiters:qs status:KMTL_ERR_DEV_REMOVED message:@"GPU device removed"];
      [dropQueues addObject:qk];
    }
  }
  [self.queues removeObjectsForKeys:dropQueues];

  for (KidoMetalPendingElem *pe in [self.pendingElems allObjects]) {
    if ([cidSet containsObject:@(pe.clientId)]) {
      [self failPendingElem:pe status:KMTL_ERR_DEV_REMOVED message:@"GPU device removed"];
    }
  }

  NSArray<NSMutableDictionary<NSNumber *, KidoMetalObjEntry *> *> *tables =
      @[ self.pipelines, self.functions, self.libraries ];
  for (NSMutableDictionary<NSNumber *, KidoMetalObjEntry *> *t in tables) {
    NSMutableArray<NSNumber *> *drop = [NSMutableArray array];
    for (NSNumber *k in t) {
      if ([cidSet containsObject:@(t[k].clientId)]) [drop addObject:k];
    }
    [t removeObjectsForKeys:drop];
  }

  for (NSNumber *cid in affectedClients) {
    [self purgeJournalsForClientLocked:cid.unsignedIntValue];
    kmtl_gfx_close_client(&self->_gfx, cid.unsignedIntValue);
  }

  uint64_t zeroBytes = 0;
  NSMutableArray<NSNumber *> *dropBufs = [NSMutableArray array];
  for (NSNumber *bk in self.buffers) {
    KidoMetalBufferSlot *bs = self.buffers[bk];
    if ([cidSet containsObject:@(bs.clientId)]) {
      [dropBufs addObject:bk];
      bs.destroyed = YES;
      if (bs.mtlBuffer && bs.alignedLen > 0) {
        [toZero addObject:bs];
        zeroBytes += bs.alignedLen;
      } else {
        [self maybeReleaseBufferSlot:bs];
      }
    }
  }
  [self.buffers removeObjectsForKeys:dropBufs];

  void (^finishReclaim)(void) = ^{
    for (KidoMetalBufferSlot *bs in toZero) {
      [self maybeReleaseBufferSlot:bs];
    }
    [self.slotGPUs removeObjectForKey:@(slotId)];
    if (self.gpu == dev) {
      self.gpu = self.slotGPUs.allValues.firstObject;
    }
    kmtl_hotplug_finish_detach(&self->_hotplug, slotId, zeroBytes);
    [self pushDeviceConfigUpdateLocked];
    uint32_t remActive = kmtl_hotplug_active_count(&self->_hotplug);
    kido_vmm_logf("virtio-metal: detached slot %u gen=%u (forced=%d, zeroized=%llu B, active=%u, epoch=%llu)",
                  slotId, gen, forced ? 1 : 0, (unsigned long long)zeroBytes, remActive,
                  (unsigned long long)self->_hotplug.topology_epoch);
    NSDictionary *reply = @{
      @"slot_id" : @(slotId),
      @"generation" : @(gen),
      @"forced" : @(forced),
      @"zeroized_bytes" : @(zeroBytes),
      @"active_devices" : @(remActive),
      @"topology_epoch" : @(self->_hotplug.topology_epoch),
    };
    NSData *d = [NSJSONSerialization dataWithJSONObject:reply options:0 error:nil];
    NSString *json = d ? [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] : @"{}";
    completion(json, nil);
  };

  /* Mandatory async GPU blit-fill-zero pass over all released VRAM before returning to pool. */
  if (dev && toZero.count > 0) {
    id<MTLCommandQueue> scrubQ = [dev newCommandQueue];
    id<MTLCommandBuffer> cb = scrubQ ? [scrubQ commandBuffer] : nil;
    id<MTLBlitCommandEncoder> blit = cb ? [cb blitCommandEncoder] : nil;
    if (blit) {
      for (KidoMetalBufferSlot *bs in toZero) {
        bs.inFlightRefs++;
        [blit fillBuffer:bs.mtlBuffer range:NSMakeRange(0, (NSUInteger)bs.alignedLen) value:0];
      }
      [blit endEncoding];
      [cb addCompletedHandler:^(id<MTLCommandBuffer> _Nonnull done) {
        (void)done;
        dispatch_async(self.deviceQueue, ^{
          for (KidoMetalBufferSlot *bs in toZero) {
            if (bs.inFlightRefs > 0) bs.inFlightRefs--;
          }
          finishReclaim();
        });
      }];
      [cb commit];
      return;
    }
  }
  finishReclaim();
}

- (void)detachDeviceWithSelector:(NSString *)selector
                       timeoutMs:(uint64_t)timeoutMs
                           force:(BOOL)force
                      completion:(void (^)(NSString *_Nullable okJSON, NSString *_Nullable errMsg))completion {
  dispatch_async(_deviceQueue, ^{
    NSString *sel = selector;
    if ([sel hasPrefix:@"slot:"]) sel = [sel substringFromIndex:5];
    else if ([sel hasPrefix:@"gpu:"]) sel = [sel substringFromIndex:4];
    else if ([sel hasPrefix:@"gpu"]) sel = [sel substringFromIndex:3];
    else if ([sel hasPrefix:@"slot"]) sel = [sel substringFromIndex:4];
    else if ([sel hasPrefix:@"metal"]) sel = [sel substringFromIndex:5];
    uint32_t targetSlot = 0;
    BOOL found = NO;
    char *end = NULL;
    unsigned long parsed = strtoul(sel.UTF8String, &end, 10);
    if (end && end != sel.UTF8String && *end == '\0' && parsed <= UINT32_MAX) {
      if (kmtl_hotplug_find_slot(&self->_hotplug, (uint32_t)parsed) != NULL) {
        targetSlot = (uint32_t)parsed;
        found = YES;
      }
    } else {
      for (size_t i = 0; i < self->_hotplug.count; i++) {
        kmtl_hotplug_slot_t *s = &self->_hotplug.slots[i];
        if (s->in_use && ([@(s->info.name) isEqualToString:sel] || [@(s->spec) isEqualToString:sel])) {
          targetSlot = s->slot_id;
          found = YES;
          break;
        }
      }
    }
    if (!found) {
      completion(nil, [NSString stringWithFormat:@"ENOENT: no attached GPU matches '%@'", selector]);
      return;
    }
    kmtl_hotplug_slot_t *slot = kmtl_hotplug_find_slot(&self->_hotplug, targetSlot);
    uint32_t gen = slot->generation;
    int32_t rc = kmtl_hotplug_begin_detach(&self->_hotplug, targetSlot, monotonicNowNs(), false);
    if (rc == KMTL_ERR_BUSY) {
      completion(nil, @"EBUSY: gpu hotplug rate limit or minimum lease floor active");
      return;
    }
    if (rc != KMTL_OK) {
      completion(nil, [NSString stringWithFormat:@"detach failed (status=%d)", rc]);
      return;
    }
    [self pushDeviceConfigUpdateLocked];

    if (force || timeoutMs == 0 || [self activeClientsForSlotLocked:targetSlot generation:gen] == 0) {
      BOOL wasForced = force || ([self activeClientsForSlotLocked:targetSlot generation:gen] > 0);
      [self completeSlotDetachLocked:targetSlot generation:gen forced:wasForced completion:completion];
      return;
    }

    uint64_t deadlineNs = monotonicNowNs() + timeoutMs * 1000000ULL;
    dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, self.deviceQueue);
    dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_MSEC), 10 * NSEC_PER_MSEC, 2 * NSEC_PER_MSEC);
    dispatch_source_set_event_handler(timer, ^{
      NSUInteger rem = [self activeClientsForSlotLocked:targetSlot generation:gen];
      if (rem == 0 || monotonicNowNs() >= deadlineNs || self.vmStopped) {
        dispatch_source_cancel(timer);
        [self completeSlotDetachLocked:targetSlot generation:gen forced:(rem > 0) completion:completion];
      }
    });
    dispatch_resume(timer);
  });
}

#pragma mark - Resource Teardown

- (void)signalBufferReleaseGroups:(KidoMetalBufferSlot *)slot {
  if (slot.releaseGroups.count == 0) return;
  NSArray<dispatch_group_t> *groups = [slot.releaseGroups copy];
  [slot.releaseGroups removeAllObjects];
  for (dispatch_group_t g in groups) {
    dispatch_group_leave(g);
  }
}

- (void)attachReleaseGroup:(dispatch_group_t)group toBufferSlot:(KidoMetalBufferSlot *)slot {
  if (!group || !slot || slot.quarantined) return;
  if (!slot.releaseGroups) slot.releaseGroups = [NSMutableArray array];
  dispatch_group_enter(group);
  [slot.releaseGroups addObject:group];
}

- (void)signalBufferIdleWaiters:(KidoMetalBufferSlot *)slot {
  if (!slot || slot.inFlightRefs > 0 || slot.idleWaiters.count == 0) return;
  NSArray<void (^)(void)> *waiters = [slot.idleWaiters copy];
  [slot.idleWaiters removeAllObjects];
  for (void (^blk)(void) in waiters) {
    blk();
  }
}

- (void)maybeReleaseBufferSlot:(KidoMetalBufferSlot *)slot {
  if (slot.inFlightRefs == 0) {
    [self signalBufferIdleWaiters:slot];
  }
  if (!slot.destroyed) return;
  if (slot.quarantined) {
    [self.drainingBuffers removeObject:slot];
    [self signalBufferReleaseGroups:slot];
    return;
  }
  if (slot.inFlightRefs > 0 || slot.unmapping) {
    [self.drainingBuffers addObject:slot];
    return;
  }
  slot.unmapping = YES;
  [self.drainingBuffers addObject:slot];
  if (slot.isPrivate) {
    if (slot.overflowCharged) {
      if (self.overflowVramBytes >= slot.alignedLen) self.overflowVramBytes -= slot.alignedLen;
      else self.overflowVramBytes = 0;
      slot.overflowCharged = NO;
    }
    slot.mtlBuffer = nil;
    [self.drainingBuffers removeObject:slot];
    [self signalBufferReleaseGroups:slot];
    return;
  }
  uint64_t off = slot.shmOffset;
  uint64_t len = slot.alignedLen;
  void *ptr = slot.hostPtr;
  slot.hostPtr = NULL;

  VZVirtioSharedMemoryRegion *shm = self.shmRegion;
  if (slot.externalShm) {
    slot.mtlBuffer = nil;
    [self.drainingBuffers removeObject:slot];
    if (self.usedBytes >= len) self.usedBytes -= len;
    else self.usedBytes = 0;
    kmtl_shm_free(&self->_shmAlloc, off, len);
    [self signalBufferReleaseGroups:slot];
  } else if (shm && !self.vmStopped) {
    [shm unmapMemoryAtOffset:off
                        size:len
           completionHandler:^(NSError *_Nullable err) {
             slot.mtlBuffer = nil;
             [self.drainingBuffers removeObject:slot];
             if (err) {
               /* Keep host mapping and SHM range quarantined so guest PTEs cannot alias freed memory. */
               slot.quarantined = YES;
               slot.hostPtr = ptr;
               kido_vmm_logf("virtio-metal: unmapMemory failed at 0x%llx (%llu B): %s",
                             (unsigned long long)off, (unsigned long long)len,
                             err.localizedDescription.UTF8String);
               [self signalBufferReleaseGroups:slot];
               return;
             }
             if (ptr) munmap(ptr, (size_t)len);
             if (self.usedBytes >= len) self.usedBytes -= len;
             else self.usedBytes = 0;
             kmtl_shm_free(&self->_shmAlloc, off, len);
             [self signalBufferReleaseGroups:slot];
           }];
  } else {
    slot.mtlBuffer = nil;
    [self.drainingBuffers removeObject:slot];
    if (ptr) munmap(ptr, (size_t)len);
    if (self.usedBytes >= len) self.usedBytes -= len;
    else self.usedBytes = 0;
    kmtl_shm_free(&self->_shmAlloc, off, len);
    [self signalBufferReleaseGroups:slot];
  }
}

- (void)signalCompPageReleaseGroups:(KidoMetalCompletionPage *)page {
  if (page.releaseGroups.count == 0) return;
  NSArray<dispatch_group_t> *groups = [page.releaseGroups copy];
  [page.releaseGroups removeAllObjects];
  for (dispatch_group_t g in groups) {
    dispatch_group_leave(g);
  }
}

- (void)attachReleaseGroup:(dispatch_group_t _Nullable)group toCompletionPage:(KidoMetalCompletionPage *)page {
  if (!group || !page || page.quarantined) return;
  if (!page.releaseGroups) page.releaseGroups = [NSMutableArray array];
  dispatch_group_enter(group);
  [page.releaseGroups addObject:group];
}

- (void)maybeReleaseCompletionPage:(KidoMetalCompletionPage *)page {
  if (!page || !page.destroyed) return;
  if (page.quarantined) {
    [self.drainingCompPages removeObject:page];
    [self signalCompPageReleaseGroups:page];
    return;
  }
  if (page.unmapping) {
    [self.drainingCompPages addObject:page];
    return;
  }
  page.unmapping = YES;
  [self.drainingCompPages addObject:page];
  uint64_t off = page->_shmOffset;
  uint64_t len = page->_len;
  VZVirtioSharedMemoryRegion *shm = self.shmRegion;
  if (page.externalShm) {
    [self.drainingCompPages removeObject:page];
    if (self.usedBytes >= len) self.usedBytes -= len;
    else self.usedBytes = 0;
    kmtl_shm_free(&self->_shmAlloc, off, len);
    [self signalCompPageReleaseGroups:page];
  } else if (shm && !self.vmStopped) {
    /* Strong ARC capture of page ensures munmap in dealloc runs strictly AFTER VZ unmap finishes. */
    [shm unmapMemoryAtOffset:off
                        size:len
           completionHandler:^(NSError *_Nullable err) {
             [self.drainingCompPages removeObject:page];
             if (err) {
               page.quarantined = YES;
               kido_vmm_logf("virtio-metal: completion page unmap failed at 0x%llx (%llu B): %s",
                             (unsigned long long)off, (unsigned long long)len,
                             err.localizedDescription.UTF8String);
               [self signalCompPageReleaseGroups:page];
               return;
             }
             if (self.usedBytes >= len) self.usedBytes -= len;
             else self.usedBytes = 0;
             kmtl_shm_free(&self->_shmAlloc, off, len);
             [self signalCompPageReleaseGroups:page];
           }];
  } else {
    [self.drainingCompPages removeObject:page];
    if (self.usedBytes >= len) self.usedBytes -= len;
    else self.usedBytes = 0;
    kmtl_shm_free(&self->_shmAlloc, off, len);
    [self signalCompPageReleaseGroups:page];
  }
}

- (void)releaseQueueCompletionSlot:(KidoMetalQueueState *)qs errorStatus:(int32_t)errStatus {
  if (!qs) return;
  os_unfair_lock_lock(&qs->_completionLock);
  struct kmtl_queue_completion *cslot = qs->_compSlot;
  if (cslot) {
    if (errStatus != KMTL_OK) {
      __atomic_store_n(&cslot->last_error, errStatus, __ATOMIC_RELAXED);
    }
    uint32_t nextGen = qs.compGeneration + 1u;
    if (nextGen == 0) nextGen = 1u;
    __atomic_store_n(&cslot->generation, nextGen, __ATOMIC_RELEASE);
    qs->_compSlot = NULL;
  }
  os_unfair_lock_unlock(&qs->_completionLock);

  KidoMetalCompletionPage *page = qs.compPage;
  uint32_t slotIdx = qs.compSlotIndex;
  if (page && slotIdx >= 1u && slotIdx <= page->_slotCount && slotIdx <= KMTL_MAX_COMPLETION_SLOTS) {
    page->_usedMask &= ~(1ULL << (slotIdx - 1u));
  }
  qs.compSlotIndex = 0;
  qs.compPage = nil;
}

- (void)failQueueWaiters:(KidoMetalQueueState *)qs status:(int32_t)status message:(NSString *)msg {
  if (!qs) return;
  if (qs.waiters.count > 0) {
    NSArray<KidoMetalQueueWaiter *> *list = [qs.waiters copy];
    [qs.waiters removeAllObjects];
    for (KidoMetalQueueWaiter *w in list) {
      [self failPendingElem:w.pending status:status message:msg];
    }
  }
  if (qs.commitWaiters.count > 0) {
    NSArray<KidoMetalPendingElem *> *clist = [qs.commitWaiters allObjects];
    [qs.commitWaiters removeAllObjects];
    for (KidoMetalPendingElem *pe in clist) {
      [self failPendingElem:pe status:status message:msg];
    }
  }
}

- (void)recordQueueError:(KidoMetalQueueState *)qs seq:(uint64_t)seq message:(NSString *)msg {
  if (qs.errors.count >= KMTL_MAX_QUEUE_ERRORS) {
    NSNumber *oldest = nil;
    for (NSNumber *k in qs.errors) {
      if (!oldest || k.unsignedLongLongValue < oldest.unsignedLongLongValue) oldest = k;
    }
    if (oldest) [qs.errors removeObjectForKey:oldest];
  }
  qs.errors[@(seq)] = msg;
}

- (void)replyQueueWaiterPending:(KidoMetalPendingElem *)pe
                          queue:(KidoMetalQueueState *)qs
                      targetSeq:(uint64_t)targetSeq {
  NSString *errMsg = qs.errors[@(targetSeq)];
  if (errMsg) {
    [self failPendingElem:pe status:KMTL_ERR_GPU message:errMsg];
    return;
  }
  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  uint64_t earliestErr = 0;
  for (NSNumber *k in qs.errors) {
    uint64_t s = k.unsignedLongLongValue;
    if (s > 0 && s <= targetSeq && (earliestErr == 0 || s < earliestErr)) {
      earliestErr = s;
    }
  }
  resp.handle = earliestErr;
  kmtl_seq_timing_t t = qs->timings[targetSeq & 63u];
  if (t.seq == targetSeq) {
    resp.arg0 = t.gpuStartNs;
    resp.arg1 = t.gpuEndNs;
  } else {
    resp.arg0 = qs.lastGpuStartNs;
    resp.arg1 = qs.lastGpuEndNs;
  }
  [self completePendingElem:pe resp:resp extra:NULL extraLen:0];
}

- (void)purgeJournalsForClientLocked:(uint32_t)clientId {
  for (uint32_t i = 0; i < self->_gfx.textures.cap; i++) {
    kmtl_handle_entry_t *e = &self->_gfx.textures.slots[i];
    if (e->handle != 0 && e->client_id == clientId) {
      [self.textureJournals removeObjectForKey:@(e->handle)];
    }
  }
  for (uint32_t i = 0; i < self->_gfx.samplers.cap; i++) {
    kmtl_handle_entry_t *e = &self->_gfx.samplers.slots[i];
    if (e->handle != 0 && e->client_id == clientId) {
      [self.samplerJournals removeObjectForKey:@(e->handle)];
    }
  }
  for (uint32_t i = 0; i < self->_gfx.depth_stencils.cap; i++) {
    kmtl_handle_entry_t *e = &self->_gfx.depth_stencils.slots[i];
    if (e->handle != 0 && e->client_id == clientId) {
      [self.depthStencilJournals removeObjectForKey:@(e->handle)];
    }
  }
  for (uint32_t i = 0; i < self->_gfx.render_pipelines.cap; i++) {
    kmtl_handle_entry_t *e = &self->_gfx.render_pipelines.slots[i];
    if (e->handle != 0 && e->client_id == clientId) {
      [self.renderPSOJournals removeObjectForKey:@(e->handle)];
    }
  }
  NSMutableArray<NSNumber *> *dropEvents = [NSMutableArray array];
  for (NSNumber *ek in self.events) {
    if (self.events[ek].clientId == clientId) [dropEvents addObject:ek];
  }
  [self.events removeObjectsForKeys:dropEvents];
}

- (void)closeClient:(uint32_t)clientId group:(dispatch_group_t _Nullable)group {
  KidoMetalClientState *cs = self.clients[@(clientId)];
  [self.clients removeObjectForKey:@(clientId)];
  kmtl_gfx_unregister_client(&self->_gfx, clientId);
  if (cs && cs.pendingCompElems.count > 0) {
    NSArray<KidoMetalPendingElem *> *pendingComp = [cs.pendingCompElems copy];
    [cs.pendingCompElems removeAllObjects];
    for (KidoMetalPendingElem *pe in pendingComp) {
      [self failPendingElem:pe status:KMTL_ERR_IO message:@"client closed"];
    }
  }
  if (cs && group && cs.pendingMapsGroup &&
      dispatch_group_wait(cs.pendingMapsGroup, DISPATCH_TIME_NOW) != 0) {
    dispatch_group_enter(group);
    dispatch_group_notify(cs.pendingMapsGroup, self.deviceQueue, ^{
      dispatch_group_leave(group);
    });
  }
  if (cs && group && cs.pendingPresentsGroup &&
      dispatch_group_wait(cs.pendingPresentsGroup, DISPATCH_TIME_NOW) != 0) {
    dispatch_group_enter(group);
    dispatch_group_notify(cs.pendingPresentsGroup, self.deviceQueue, ^{
      dispatch_group_leave(group);
    });
  }
  [self cleanupDisplayForClient:clientId];

  NSMutableArray<NSNumber *> *dropQueues = [NSMutableArray array];
  for (NSNumber *k in self.queues) {
    KidoMetalObjEntry *e = self.queues[k];
    if (e.clientId == clientId) {
      KidoMetalQueueState *qs = (KidoMetalQueueState *)e.obj;
      [self releaseQueueCompletionSlot:qs errorStatus:KMTL_ERR_IO];
      [self failQueueWaiters:qs status:KMTL_ERR_IO message:@"client closed"];
      [dropQueues addObject:k];
    }
  }
  [self.queues removeObjectsForKeys:dropQueues];

  if (group) {
    for (KidoMetalCompletionPage *dp in [self.drainingCompPages allObjects]) {
      if (dp.clientId == clientId) {
        [self attachReleaseGroup:group toCompletionPage:dp];
      }
    }
  }
  if (cs && cs.compPage) {
    KidoMetalCompletionPage *cp = cs.compPage;
    cs.compPage = nil;
    cp.destroyed = YES;
    [self attachReleaseGroup:group toCompletionPage:cp];
    [self maybeReleaseCompletionPage:cp];
  }

  NSArray<NSMutableDictionary<NSNumber *, KidoMetalObjEntry *> *> *tables =
      @[ self.pipelines, self.functions, self.libraries ];
  for (NSMutableDictionary<NSNumber *, KidoMetalObjEntry *> *t in tables) {
    NSMutableArray<NSNumber *> *drop = [NSMutableArray array];
    for (NSNumber *k in t) {
      if (t[k].clientId == clientId) [drop addObject:k];
    }
    [t removeObjectsForKeys:drop];
  }

  if (group) {
    for (KidoMetalBufferSlot *slot in [self.drainingBuffers allObjects]) {
      if (slot.clientId == clientId) {
        [self attachReleaseGroup:group toBufferSlot:slot];
      }
    }
  }

  NSMutableArray<NSNumber *> *dropBufs = [NSMutableArray array];
  for (NSNumber *k in self.buffers) {
    KidoMetalBufferSlot *slot = self.buffers[k];
    if (slot.clientId == clientId) {
      slot.destroyed = YES;
      [dropBufs addObject:k];
      [self attachReleaseGroup:group toBufferSlot:slot];
      [self maybeReleaseBufferSlot:slot];
    }
  }
  [self.buffers removeObjectsForKeys:dropBufs];
  [self.iosurfaceRegistry releaseClient:clientId];
  [self purgeJournalsForClientLocked:clientId];
  kmtl_gfx_close_client(&self->_gfx, clientId);
}

- (void)closeClient:(uint32_t)clientId {
  [self closeClient:clientId group:nil];
}

- (void)beginStopOnDeviceQueue {
  self.stopped = YES;
  self.vmStopped = YES;
  self.deviceGeneration++;
  [self failAllPendingElemsWithStatus:KMTL_ERR_IO message:@"device stopped" returnToQueue:NO];
  for (NSNumber *k in self.queues) {
    KidoMetalQueueState *qs = (KidoMetalQueueState *)self.queues[k].obj;
    [self releaseQueueCompletionSlot:qs errorStatus:KMTL_ERR_IO];
    [qs.waiters removeAllObjects];
    [qs.commitWaiters removeAllObjects];
  }
  [self.queues removeAllObjects];
  for (NSNumber *cid in self.clients) {
    KidoMetalClientState *cs = self.clients[cid];
    if (cs.compPage) {
      cs.compPage.destroyed = YES;
      [self signalCompPageReleaseGroups:cs.compPage];
      cs.compPage = nil;
    }
  }
  for (KidoMetalCompletionPage *dp in [self.drainingCompPages allObjects]) {
    dp.destroyed = YES;
    [self signalCompPageReleaseGroups:dp];
  }
  [self.drainingCompPages removeAllObjects];
  [self.clients removeAllObjects];
  [self.pipelines removeAllObjects];
  [self.functions removeAllObjects];
  [self.libraries removeAllObjects];
  [self.textureJournals removeAllObjects];
  [self.samplerJournals removeAllObjects];
  [self.depthStencilJournals removeAllObjects];
  [self.renderPSOJournals removeAllObjects];
  [self.events removeAllObjects];
  [self.iosurfaceRegistry removeAll];
  [self cleanupAllDisplaySurfaces];
  kmtl_gfx_clear_all(&self->_gfx);
  for (NSNumber *k in self.buffers) {
    KidoMetalBufferSlot *slot = self.buffers[k];
    slot.destroyed = YES;
    if (slot.inFlightRefs == 0 && !slot.unmapping) {
      slot.unmapping = YES;
      slot.mtlBuffer = nil;
      if (slot.hostPtr) {
        if (!slot.externalShm) munmap(slot.hostPtr, (size_t)slot.alignedLen);
        slot.hostPtr = NULL;
      }
      [self signalBufferReleaseGroups:slot];
    }
  }
  [self.buffers removeAllObjects];
  for (KidoMetalBufferSlot *slot in [self.drainingBuffers allObjects]) {
    if (slot.inFlightRefs == 0 && !slot.unmapping) {
      slot.unmapping = YES;
      slot.mtlBuffer = nil;
      if (slot.hostPtr) {
        if (!slot.externalShm) munmap(slot.hostPtr, (size_t)slot.alignedLen);
        slot.hostPtr = NULL;
      }
      [self signalBufferReleaseGroups:slot];
      [self.drainingBuffers removeObject:slot];
    }
  }
}

- (void)shutdown {
  [self.display beginShutdown];
  dispatch_sync(_deviceQueue, ^{
    [self beginStopOnDeviceQueue];
  });
  dispatch_group_wait(_inFlightGroup, dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC));
  dispatch_sync(_deviceQueue, ^{
    for (NSNumber *k in self.buffers) {
      KidoMetalBufferSlot *slot = self.buffers[k];
      slot.destroyed = YES;
      if (slot.inFlightRefs == 0 && !slot.unmapping) {
        slot.unmapping = YES;
        slot.mtlBuffer = nil;
        if (slot.hostPtr) {
          if (!slot.externalShm) munmap(slot.hostPtr, (size_t)slot.alignedLen);
          slot.hostPtr = NULL;
        }
        [self signalBufferReleaseGroups:slot];
      }
    }
    [self.buffers removeAllObjects];
    for (KidoMetalBufferSlot *slot in [self.drainingBuffers allObjects]) {
      if (slot.inFlightRefs == 0 && !slot.unmapping) {
        slot.unmapping = YES;
        slot.mtlBuffer = nil;
        if (slot.hostPtr) {
          if (!slot.externalShm) munmap(slot.hostPtr, (size_t)slot.alignedLen);
          slot.hostPtr = NULL;
        }
      }
      [self signalBufferReleaseGroups:slot];
    }
    [self.drainingBuffers removeAllObjects];
    [self.iosurfaceRegistry removeAll];
    if (self->_tracer) {
      kmtl_tracer_close(self->_tracer);
      self->_tracer = NULL;
    }
  });
  [self.display shutdown];
  self.display = nil;
}

#pragma mark - VZCustomVirtioDeviceDelegate

- (void)customVirtioDeviceDidAcceptDriverOk:(VZCustomVirtioDevice *)device {
  if (!self.vmStopped) self.stopped = NO;
  if (!_loggedDriverReady) {
    _loggedDriverReady = YES;
    kido_vmm_logf("virtio-metal guest driver ready");
  }
}

- (void)customVirtioDeviceWillReset:(VZCustomVirtioDevice *)device {
  [self failAllPendingElemsWithStatus:KMTL_ERR_IO message:@"device reset" returnToQueue:YES];
  self.deviceGeneration++;

  NSArray<NSNumber *> *allClients = [self.clients allKeys];
  for (NSNumber *cid in allClients) {
    [self closeClient:cid.unsignedIntValue];
  }
  for (NSNumber *k in self.queues) {
    KidoMetalQueueState *qs = (KidoMetalQueueState *)self.queues[k].obj;
    [self releaseQueueCompletionSlot:qs errorStatus:KMTL_ERR_IO];
    [self failQueueWaiters:qs status:KMTL_ERR_IO message:@"device reset"];
  }
  [self.queues removeAllObjects];
  [self.pipelines removeAllObjects];
  [self.functions removeAllObjects];
  [self.libraries removeAllObjects];
  [self.textureJournals removeAllObjects];
  [self.samplerJournals removeAllObjects];
  [self.depthStencilJournals removeAllObjects];
  [self.renderPSOJournals removeAllObjects];
  [self.events removeAllObjects];
  [self.iosurfaceRegistry removeAll];
  [self cleanupAllDisplaySurfaces];
  kmtl_gfx_clear_all(&self->_gfx);
  NSArray<NSNumber *> *remBufs = [self.buffers allKeys];
  for (NSNumber *k in remBufs) {
    KidoMetalBufferSlot *slot = self.buffers[k];
    slot.destroyed = YES;
    [self maybeReleaseBufferSlot:slot];
  }
  [self.buffers removeAllObjects];
  if (!self.vmStopped) self.stopped = NO;
}

- (void)customVirtioDeviceWillStop:(VZCustomVirtioDevice *)device {
  [self beginStopOnDeviceQueue];
}

- (void)customVirtioDeviceWillPause:(VZCustomVirtioDevice *)device {
  (void)device;
  self.paused = YES;
}

- (void)customVirtioDeviceWillResume:(VZCustomVirtioDevice *)device {
  self.paused = NO;
  if (!self.vmStopped) self.stopped = NO;
  _loggedDriverReady = YES;
  if (device.sharedMemoryRegions.count > 0 && !self.shmRegion) {
    self.shmRegion = device.sharedMemoryRegions[0];
  }
  VZVirtioQueue *vq0 = [device queueAtIndex:0];
  if (vq0) {
    VZVirtioQueueElement *elem;
    while ((elem = [vq0 nextElement]) != nil) {
      [self handleElement:elem];
    }
  }
}

- (nullable NSData *)customVirtioDeviceSaveStateForRestore:(VZCustomVirtioDevice *)device {
  (void)device;
  kmst_vz_state_t st = {
    .magic = KMST_VZ_MAGIC,
    .version = KMST_VZ_VERSION,
    .host_page_size = self.hostPageSize,
    .active_devices = kmtl_hotplug_active_count(&self->_hotplug),
    .shm_limit_bytes = self.memoryLimitBytes,
    .device_gen = self.deviceGeneration,
  };
  return [NSData dataWithBytes:&st length:sizeof(st)];
}

- (BOOL)customVirtioDeviceShouldRestore:(VZCustomVirtioDevice *)device saveState:(NSData *)saveState {
  if (saveState.length != sizeof(kmst_vz_state_t)) return NO;
  kmst_vz_state_t st = {0};
  [saveState getBytes:&st length:sizeof(st)];
  if (st.magic != KMST_VZ_MAGIC || st.version != KMST_VZ_VERSION) return NO;
  if (st.shm_limit_bytes != self.memoryLimitBytes) return NO;
  self.virtioDevice = device;
  if (device.sharedMemoryRegions.count > 0) {
    self.shmRegion = device.sharedMemoryRegions[0];
  }
  self.deviceGeneration = st.device_gen > 0 ? st.device_gen : 1;
  _loggedDriverReady = YES;
  return YES;
}

- (void)customVirtioDevice:(VZCustomVirtioDevice *)device didReceiveNotificationForQueue:(VZVirtioQueue *)queue {
  if (queue.queueIndex != 0) {
    VZVirtioQueueElement *e;
    while ((e = [queue nextElement]) != nil) [e returnToQueue];
    return;
  }
  VZVirtioQueueElement *elem;
  while ((elem = [queue nextElement]) != nil) {
    [self handleElement:elem];
  }
}

#pragma mark - RPC Dispatch

- (NSUInteger)countForClient:(uint32_t)clientId inTable:(NSDictionary<NSNumber *, KidoMetalObjEntry *> *)table {
  NSUInteger n = 0;
  for (NSNumber *k in table) {
    if (table[k].clientId == clientId) n++;
  }
  return n;
}

- (NSUInteger)bufferCountForClient:(uint32_t)clientId {
  NSUInteger n = 0;
  for (NSNumber *k in self.buffers) {
    if (self.buffers[k].clientId == clientId) n++;
  }
  return n;
}

- (void)handleElement:(VZVirtioQueueElement *)elem {
  if (self.stopped || self.vmStopped) {
    replyErrorNow(elem, KMTL_ERR_IO, @"device stopped");
    return;
  }
  struct kmtl_req_hdr req = {0};
  if (elem.readBuffersAvailableByteCount < sizeof(req)) {
    replyErrorNow(elem, KMTL_ERR_INVAL, @"truncated request header");
    return;
  }
  NSError *err = nil;
  if (![elem readBytesIntoBuffer:&req exactLength:sizeof(req) error:&err]) {
    replyErrorNow(elem, KMTL_ERR_IO, err.localizedDescription);
    return;
  }
  if (req.magic != KMTL_MAGIC || req.version != KMTL_PROTO_VERSION) {
    replyErrorNow(elem, KMTL_ERR_INVAL, @"bad magic or protocol version");
    return;
  }

  switch (req.opcode) {
  case KMTL_OP_LIST_DEVICES: {
    uint32_t maxExtra = maxExtraBytesForElem(elem);
    if (maxExtra < sizeof(struct kmtl_list_devices_hdr)) {
      replyErrorNow(elem, KMTL_ERR_INVAL, @"output buffer too small for LIST_DEVICES");
      return;
    }
    uint8_t *buf = malloc(maxExtra);
    if (!buf) {
      replyErrorNow(elem, KMTL_ERR_NOMEM, @"out of memory");
      return;
    }
    size_t written = kmtl_hotplug_encode_list(&_hotplug, req.arg0, buf, maxExtra);
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.arg0 = _hotplug.topology_epoch;
    resp.arg1 = kmtl_hotplug_active_count(&_hotplug);
    replyElemNow(elem, resp, buf, (uint32_t)written);
    free(buf);
    return;
  }

  case KMTL_OP_GET_DEVICE_INFO: {
    uint32_t slotId = 0;
    if (req.client_id != 0) {
      KidoMetalClientState *cs = self.clients[@(req.client_id)];
      if (cs && cs.removed) {
        replyErrorNow(elem, KMTL_ERR_DEV_REMOVED, @"GPU device removed");
        return;
      }
      if (cs) slotId = cs.slotId;
    } else {
      slotId = (uint32_t)req.arg0;
    }
    const kmtl_hotplug_slot_t *hs = kmtl_hotplug_find_slot_const(&_hotplug, slotId);
    if (!hs || hs->state == KMTL_SLOT_STATE_REMOVED || hs->state == KMTL_SLOT_STATE_OFFLINE) {
      replyErrorNow(elem, KMTL_ERR_NOENT, @"no GPU attached in slot");
      return;
    }
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    replyElemNow(elem, resp, &hs->info, (uint32_t)sizeof(hs->info));
    return;
  }

  case KMTL_OP_CLIENT_OPEN: {
    if (req.client_id == 0) {
      replyErrorNow(elem, KMTL_ERR_INVAL, @"client_id must be non-zero");
      return;
    }
    uint32_t slotId = (uint32_t)req.arg0;
    uint32_t expectedGen = (uint32_t)req.arg1;
    const kmtl_hotplug_slot_t *hs = kmtl_hotplug_find_slot_const(&_hotplug, slotId);
    if (!hs || hs->state == KMTL_SLOT_STATE_REMOVED || hs->state == KMTL_SLOT_STATE_OFFLINE) {
      replyErrorNow(elem, KMTL_ERR_DEV_REMOVED, @"GPU slot not online");
      return;
    }
    if (expectedGen != 0 && hs->generation != expectedGen) {
      replyErrorNow(elem, KMTL_ERR_DEV_REMOVED, @"GPU slot generation mismatch");
      return;
    }
    if (self->_quotas.max_clients > 0 && !self.clients[@(req.client_id)] &&
        self.clients.count >= self->_quotas.max_clients) {
      replyErrorNow(elem, KMTL_ERR_NOMEM, @"client limit reached");
      return;
    }
    if (self.clients[@(req.client_id)]) {
      [self closeClient:req.client_id];
    }
    KidoMetalClientState *cs = [KidoMetalClientState new];
    cs.clientId = req.client_id;
    cs.slotId = hs->slot_id;
    cs.slotGeneration = hs->generation;
    cs.allowGraphics = ((hs->effective_features & KMTL_FEAT_GRAPHICS) != 0);
    cs.allowDisplay = ((hs->effective_features & KMTL_FEAT_DISPLAY) != 0);
    cs.allowRaytracing = ((hs->effective_features & KMTL_FEAT_RAYTRACING) != 0);
    cs.clientCaps = req.handle;
    cs.slotGpu = self.slotGPUs[@(hs->slot_id)] ?: _gpu;
    cs.sessionToken = self.nextSessionToken++;
    self.clients[@(req.client_id)] = cs;
    kmtl_gfx_register_client(&self->_gfx, req.client_id, cs);
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.arg0 = hs->slot_id;
    resp.arg1 = hs->generation;
    replyElemNow(elem, resp, NULL, 0);
    return;
  }

  case KMTL_OP_GET_COMPLETION_PAGE: {
    [self handleGetCompletionPage:req element:elem];
    return;
  }

  case KMTL_OP_CLIENT_CLOSE: {
    dispatch_group_t closeGroup = dispatch_group_create();
    KidoMetalClientState *cs = self.clients[@(req.client_id)];
    uint64_t sessionToken = cs ? cs.sessionToken : 0;
    [self closeClient:req.client_id group:closeGroup];
    if (dispatch_group_wait(closeGroup, DISPATCH_TIME_NOW) == 0) {
      struct kmtl_resp_hdr resp = {0};
      resp.status = KMTL_OK;
      replyElemNow(elem, resp, NULL, 0);
    } else {
      KidoMetalPendingElem *pe =
          [self trackPendingElem:elem clientId:req.client_id sessionToken:sessionToken];
      dispatch_group_notify(closeGroup, self.deviceQueue, ^{
        struct kmtl_resp_hdr resp = {0};
        resp.status = KMTL_OK;
        [self completePendingElem:pe resp:resp extra:NULL extraLen:0];
      });
    }
    return;
  }

  default: {
    kmtl_handle_entry_t *ce = kmtl_ht_find(&self->_gfx.fast_clients, req.client_id);
    KidoMetalClientState *cs = (ce && ce->obj) ? (__bridge KidoMetalClientState *)ce->obj : nil;
    if (cs && cs.removed) {
      replyErrorNow(elem, KMTL_ERR_DEV_REMOVED, @"GPU device removed");
      return;
    }
    break;
  }
  }

  switch (req.opcode) {

  case KMTL_OP_CREATE_BUFFER: {
    [self handleCreateBuffer:req element:elem];
    return;
  }

  case KMTL_OP_DESTROY_BUFFER: {
    KidoMetalBufferSlot *slot = self.buffers[@(req.handle)];
    if (!slot || slot.clientId != req.client_id) {
      replyErrorNow(elem, KMTL_ERR_NOENT, @"unknown buffer handle");
      return;
    }
    [self.buffers removeObjectForKey:@(req.handle)];
    kmtl_gfx_unregister_buffer(&self->_gfx, req.handle);
    slot.destroyed = YES;
    [self maybeReleaseBufferSlot:slot];
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    replyElemNow(elem, resp, NULL, 0);
    return;
  }

  case KMTL_OP_WRITE_BUFFER: {
    [self handleWriteBuffer:req element:elem];
    return;
  }

  case KMTL_OP_READ_BUFFER: {
    [self handleReadBuffer:req element:elem];
    return;
  }

  case KMTL_OP_DIFF_BUFFER: {
    [self handleDiffBuffer:req element:elem];
    return;
  }

  case KMTL_OP_CREATE_LIBRARY_SOURCE: {
    [self handleCreateLibrarySource:req element:elem];
    return;
  }

  case KMTL_OP_CREATE_LIBRARY_DATA: {
    [self handleCreateLibraryData:req element:elem];
    return;
  }

  case KMTL_OP_DESTROY_LIBRARY: {
    KidoMetalObjEntry *e = self.libraries[@(req.handle)];
    if (!e || e.clientId != req.client_id) {
      replyErrorNow(elem, KMTL_ERR_NOENT, @"unknown library handle");
      return;
    }
    [self.libraries removeObjectForKey:@(req.handle)];
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    replyElemNow(elem, resp, NULL, 0);
    return;
  }

  case KMTL_OP_CREATE_FUNCTION: {
    [self handleCreateFunction:req element:elem];
    return;
  }

  case KMTL_OP_DESTROY_FUNCTION: {
    KidoMetalObjEntry *e = self.functions[@(req.handle)];
    if (!e || e.clientId != req.client_id) {
      replyErrorNow(elem, KMTL_ERR_NOENT, @"unknown function handle");
      return;
    }
    [self.functions removeObjectForKey:@(req.handle)];
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    replyElemNow(elem, resp, NULL, 0);
    return;
  }

  case KMTL_OP_CREATE_COMPUTE_PIPELINE: {
    [self handleCreateComputePipeline:req element:elem];
    return;
  }

  case KMTL_OP_DESTROY_PIPELINE: {
    KidoMetalObjEntry *e = self.pipelines[@(req.handle)];
    if (!e || e.clientId != req.client_id) {
      replyErrorNow(elem, KMTL_ERR_NOENT, @"unknown pipeline handle");
      return;
    }
    [self.pipelines removeObjectForKey:@(req.handle)];
    kmtl_gfx_unregister_pipeline(&self->_gfx, req.handle);
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    replyElemNow(elem, resp, NULL, 0);
    return;
  }

  case KMTL_OP_CREATE_QUEUE: {
    KidoMetalClientState *cs = self.clients[@(req.client_id)];
    if (!cs) {
      replyErrorNow(elem, KMTL_ERR_PERM, @"unknown client");
      return;
    }
    if (cs.removed) {
      replyErrorNow(elem, KMTL_ERR_DEV_REMOVED, @"GPU device removed");
      return;
    }
    id<MTLDevice> dev = cs.slotGpu ?: self.slotGPUs[@(cs.slotId)] ?: _gpu;
    if (!dev) {
      replyErrorNow(elem, KMTL_ERR_DEV_REMOVED, @"GPU device unavailable");
      return;
    }
    if (self->_quotas.max_queues_client > 0 &&
        [self countForClient:req.client_id inTable:self.queues] >= self->_quotas.max_queues_client) {
      replyErrorNow(elem, KMTL_ERR_NOMEM, @"queue limit reached");
      return;
    }
    id<MTLCommandQueue> q = [dev newCommandQueue];
    if (!q) {
      replyErrorNow(elem, KMTL_ERR_NOMEM, @"newCommandQueue failed");
      return;
    }
    uint64_t h = self.nextHandle++;
    KidoMetalQueueState *qs = [[KidoMetalQueueState alloc] initWithQueue:q];
    uint32_t compSlotIdx = 0;
    uint32_t compGen = 0;
    KidoMetalCompletionPage *cp = cs.compPage;
    if (cp && !cp.destroyed && cp->_hostPtr && cp->_slotCount > 0) {
      uint64_t freeMask = ~cp->_usedMask;
      if (freeMask != 0) {
        uint32_t idx = (uint32_t)__builtin_ctzll(freeMask);
        if (idx < cp->_slotCount && idx < KMTL_MAX_COMPLETION_SLOTS) {
          cp->_usedMask |= (1ULL << idx);
          uint32_t gen = ++cp->_slotGen[idx];
          if (gen == 0) gen = ++cp->_slotGen[idx];
          struct kmtl_queue_completion *cslot = (struct kmtl_queue_completion *)cp->_hostPtr + idx;
          __atomic_store_n(&cslot->generation, 0u, __ATOMIC_RELEASE);
          __atomic_store_n(&cslot->completed_seq, 0ULL, __ATOMIC_RELAXED);
          __atomic_store_n(&cslot->scheduled_seq, 0ULL, __ATOMIC_RELAXED);
          __atomic_store_n(&cslot->last_error, KMTL_OK, __ATOMIC_RELAXED);
          __atomic_store_n(&cslot->gpu_start_ns, 0ULL, __ATOMIC_RELAXED);
          __atomic_store_n(&cslot->gpu_end_ns, 0ULL, __ATOMIC_RELAXED);
          __atomic_store_n(&cslot->error_seq, 0ULL, __ATOMIC_RELAXED);
          __atomic_store_n(&cslot->generation, gen, __ATOMIC_RELEASE);
          qs.compPage = cp;
          qs.compSlotIndex = idx + 1u;
          qs.compGeneration = gen;
          qs->_compSlot = cslot;
          compSlotIdx = idx + 1u;
          compGen = gen;
        }
      }
    }
    KidoMetalObjEntry *entry = [KidoMetalObjEntry new];
    entry.handle = h;
    entry.clientId = req.client_id;
    entry.obj = qs;
    self.queues[@(h)] = entry;
    kmtl_gfx_register_queue(&self->_gfx, h, req.client_id, qs);
    if (_tracer) {
      kmtl_tracer_register_queue(_tracer, h);
    }
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.handle = h;
    resp.arg0 = (uint64_t)compSlotIdx;
    resp.arg1 = (uint64_t)compGen;
    replyElemNow(elem, resp, NULL, 0);
    return;
  }

  case KMTL_OP_DESTROY_QUEUE: {
    KidoMetalObjEntry *e = self.queues[@(req.handle)];
    if (!e || e.clientId != req.client_id) {
      replyErrorNow(elem, KMTL_ERR_NOENT, @"unknown queue handle");
      return;
    }
    KidoMetalQueueState *qs = (KidoMetalQueueState *)e.obj;
    [self releaseQueueCompletionSlot:qs errorStatus:KMTL_ERR_IO];
    [self failQueueWaiters:qs status:KMTL_ERR_IO message:@"queue destroyed"];
    [self.queues removeObjectForKey:@(req.handle)];
    kmtl_gfx_unregister_queue(&self->_gfx, req.handle);
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    replyElemNow(elem, resp, NULL, 0);
    return;
  }

  case KMTL_OP_COMMIT_COMMAND_BUFFER: {
    [self handleCommitCommandBuffer:req element:elem];
    return;
  }

  case KMTL_OP_WAIT_QUEUE: {
    [self handleWaitQueue:req element:elem];
    return;
  }

  default:
    if ([self handleGraphicsOpcode:req element:elem]) return;
    if ([self handleDisplayOpcode:req element:elem]) return;
    if ([self handleIOSurfaceOpcode:req element:elem]) return;
    if ([self handleRaytracingOpcode:req element:elem]) return;
    replyErrorNow(elem, KMTL_ERR_UNSUPP, @"unsupported opcode");
    return;
  }
}

#pragma mark - Per-Client Read-Only BAR4 Completion Page

- (void)handleGetCompletionPage:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  KidoMetalClientState *cs = self.clients[@(req.client_id)];
  if (!cs) {
    replyErrorNow(elem, KMTL_ERR_PERM, @"unknown client");
    return;
  }
  if (cs.removed) {
    replyErrorNow(elem, KMTL_ERR_DEV_REMOVED, @"GPU device removed");
    return;
  }
  if (!self.shmRegion && !self.externalShmBase) {
    replyErrorNow(elem, KMTL_ERR_UNSUPP, @"shared memory region unavailable");
    return;
  }
  if (cs.compPage && !cs.compPage.destroyed) {
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.handle = cs.compPage->_slotCount;
    resp.arg0 = cs.compPage->_shmOffset;
    resp.arg1 = cs.compPage->_len;
    replyElemNow(elem, resp, NULL, 0);
    return;
  }

  if (self.externalShmBase) {
    uint64_t len = (uint64_t)_hostPageSize;
    uint32_t maxByLen = (uint32_t)(len / sizeof(struct kmtl_queue_completion));
    uint32_t slotCount = maxByLen < KMTL_MAX_COMPLETION_SLOTS ? maxByLen : KMTL_MAX_COMPLETION_SLOTS;
    if (len == 0 || slotCount == 0 || self.usedBytes > _memoryLimitBytes - len) {
      replyErrorNow(elem, KMTL_ERR_NOMEM, @"GPU memory quota exhausted");
      return;
    }
    uint64_t shmOffset = 0;
    if (!kmtl_shm_alloc(&_shmAlloc, len, &shmOffset)) {
      replyErrorNow(elem, KMTL_ERR_NOSPC, @"GPU shared memory aperture full");
      return;
    }
    void *ptr = (uint8_t *)self.externalShmBase + shmOffset;
    memset(ptr, 0, (size_t)len);
    self.usedBytes += len;

    KidoMetalCompletionPage *page = [KidoMetalCompletionPage new];
    page.clientId = req.client_id;
    page.externalShm = YES;
    page->_hostPtr = ptr;
    page->_shmOffset = shmOffset;
    page->_len = len;
    page->_slotCount = slotCount;
    cs.compPage = page;

    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.handle = slotCount;
    resp.arg0 = shmOffset;
    resp.arg1 = len;
    replyElemNow(elem, resp, NULL, 0);
    return;
  }

  uint64_t sessionToken = cs.sessionToken;
  KidoMetalPendingElem *pe = [self trackPendingElem:elem clientId:req.client_id sessionToken:sessionToken];
  if (!cs.pendingCompElems) cs.pendingCompElems = [NSMutableArray array];
  [cs.pendingCompElems addObject:pe];
  if (cs.compPageMapping) {
    return;
  }

  uint64_t len = (uint64_t)_hostPageSize;
  uint32_t maxByLen = (uint32_t)(len / sizeof(struct kmtl_queue_completion));
  uint32_t slotCount = maxByLen < KMTL_MAX_COMPLETION_SLOTS ? maxByLen : KMTL_MAX_COMPLETION_SLOTS;
  if (len == 0 || slotCount == 0 || self.usedBytes > _memoryLimitBytes - len) {
    NSArray<KidoMetalPendingElem *> *waiters = [cs.pendingCompElems copy];
    [cs.pendingCompElems removeAllObjects];
    for (KidoMetalPendingElem *w in waiters) {
      [self failPendingElem:w status:KMTL_ERR_NOMEM message:@"GPU memory quota exhausted"];
    }
    return;
  }

  uint64_t shmOffset = 0;
  if (!kmtl_shm_alloc(&_shmAlloc, len, &shmOffset)) {
    NSArray<KidoMetalPendingElem *> *waiters = [cs.pendingCompElems copy];
    [cs.pendingCompElems removeAllObjects];
    for (KidoMetalPendingElem *w in waiters) {
      [self failPendingElem:w status:KMTL_ERR_NOSPC message:@"GPU shared memory aperture full"];
    }
    return;
  }

  void *ptr = mmap(NULL, (size_t)len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  if (ptr == MAP_FAILED) {
    kmtl_shm_free(&_shmAlloc, shmOffset, len);
    NSArray<KidoMetalPendingElem *> *waiters = [cs.pendingCompElems copy];
    [cs.pendingCompElems removeAllObjects];
    for (KidoMetalPendingElem *w in waiters) {
      [self failPendingElem:w status:KMTL_ERR_NOMEM message:@"completion page mmap failed"];
    }
    return;
  }

  self.usedBytes += len;
  cs.compPageMapping = YES;
  dispatch_group_t mapsGroup = cs.pendingMapsGroup;
  dispatch_group_enter(mapsGroup);
  uint64_t gen = self.deviceGeneration;
  uint32_t cid = req.client_id;

  [self.shmRegion mapMemory:ptr
                   atOffset:shmOffset
                       size:len
          completionHandler:^(NSError *_Nullable mapErr) {
            cs.compPageMapping = NO;
            NSArray<KidoMetalPendingElem *> *waiters = [cs.pendingCompElems copy];
            [cs.pendingCompElems removeAllObjects];
            BOOL sessionOk = [self isSessionValid:cid token:sessionToken generation:gen] && !cs.removed;
            if (mapErr || !sessionOk) {
              if (!mapErr && self.shmRegion && !self.vmStopped) {
                [self.shmRegion unmapMemoryAtOffset:shmOffset
                                               size:len
                                  completionHandler:^(NSError *_Nullable uerr) {
                                    if (!uerr) {
                                      munmap(ptr, (size_t)len);
                                      if (self.usedBytes >= len) self.usedBytes -= len;
                                      else self.usedBytes = 0;
                                      kmtl_shm_free(&self->_shmAlloc, shmOffset, len);
                                    }
                                    dispatch_group_leave(mapsGroup);
                                  }];
              } else {
                munmap(ptr, (size_t)len);
                if (self.usedBytes >= len) self.usedBytes -= len;
                else self.usedBytes = 0;
                kmtl_shm_free(&self->_shmAlloc, shmOffset, len);
                dispatch_group_leave(mapsGroup);
              }
              NSString *msg = mapErr ? mapErr.localizedDescription : @"client closed during completion map";
              for (KidoMetalPendingElem *w in waiters) {
                [self failPendingElem:w status:KMTL_ERR_IO message:msg];
              }
              return;
            }

            KidoMetalCompletionPage *page = [KidoMetalCompletionPage new];
            page.clientId = cid;
            page->_hostPtr = ptr;
            page->_shmOffset = shmOffset;
            page->_len = len;
            page->_slotCount = slotCount;
            cs.compPage = page;
            dispatch_group_leave(mapsGroup);

            struct kmtl_resp_hdr resp = {0};
            resp.status = KMTL_OK;
            resp.handle = slotCount;
            resp.arg0 = shmOffset;
            resp.arg1 = len;
            for (KidoMetalPendingElem *w in waiters) {
              [self completePendingElem:w resp:resp extra:NULL extraLen:0];
            }
          }];
}

#pragma mark - Buffer Allocation (Zero-Copy Unified Memory)

- (void)handleCreateBuffer:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  KidoMetalClientState *cs = self.clients[@(req.client_id)];
  if (!cs) {
    replyErrorNow(elem, KMTL_ERR_PERM, @"unknown client");
    return;
  }
  if (cs.removed) {
    replyErrorNow(elem, KMTL_ERR_DEV_REMOVED, @"GPU device removed");
    return;
  }
  id<MTLDevice> dev = self.slotGPUs[@(cs.slotId)] ?: _gpu;
  if (!dev) {
    replyErrorNow(elem, KMTL_ERR_DEV_REMOVED, @"GPU device unavailable");
    return;
  }
  if (self->_quotas.max_buffers_client > 0 &&
      [self bufferCountForClient:req.client_id] + cs.pendingBuffers >= self->_quotas.max_buffers_client) {
    replyErrorNow(elem, KMTL_ERR_NOMEM, @"buffer handle limit reached");
    return;
  }
  uint64_t reqLen = req.arg0;
  if (reqLen == 0) reqLen = 1;
  uint64_t alignedLen = alignUpU64(reqLen, _hostPageSize);
  uint32_t storageMode = (uint32_t)((req.arg1 & KMTL_RESOURCE_STORAGE_MODE_MASK) >> KMTL_RESOURCE_STORAGE_MODE_SHIFT);
  if (storageMode == KMTL_STORAGE_MODE_PRIVATE) {
    /* Zero-BAR4 MTLStorageModePrivate allocation: consumes 0 bytes of guest BAR4 SHM. */
    if (alignedLen == 0 || alignedLen > (uint64_t)dev.maxBufferLength) {
      replyErrorNow(elem, KMTL_ERR_NOMEM, @"private buffer exceeds GPU maxBufferLength");
      return;
    }
    id<MTLBuffer> pmb = [dev newBufferWithLength:(NSUInteger)alignedLen options:MTLResourceStorageModePrivate];
    if (!pmb) {
      replyErrorNow(elem, KMTL_ERR_NOMEM, @"private Metal buffer allocation failed");
      return;
    }
    uint64_t handle = self.nextHandle++;
    KidoMetalBufferSlot *slot = [KidoMetalBufferSlot new];
    slot.handle = handle;
    slot.clientId = req.client_id;
    slot.slotId = cs.slotId;
    slot.isPrivate = YES;
    slot.shmOffset = KMTL_SHM_OFFSET_NONE;
    slot.alignedLen = alignedLen;
    slot.requestedLen = reqLen;
    slot.resourceOptions = req.arg1;
    slot.hostPtr = NULL;
    slot.mtlBuffer = pmb;
    self.buffers[@(handle)] = slot;
    kmtl_gfx_register_buffer(&self->_gfx, handle, req.client_id, slot);

    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.handle = handle;
    resp.arg0 = KMTL_SHM_OFFSET_NONE;
    resp.arg1 = alignedLen;
    replyElemNow(elem, resp, NULL, 0);
    return;
  }
  if (alignedLen == 0 || alignedLen > (uint64_t)dev.maxBufferLength) {
    replyErrorNow(elem, KMTL_ERR_NOMEM, @"buffer exceeds GPU memory limit");
    return;
  }
  uint64_t maxVram = (uint64_t)dev.recommendedMaxWorkingSetSize;
  if (maxVram < _memoryLimitBytes) maxVram = _memoryLimitBytes;
  if (maxVram > 0 &&
      (self.usedBytes > maxVram ||
       self.overflowVramBytes > maxVram - self.usedBytes ||
       alignedLen > maxVram - self.usedBytes - self.overflowVramBytes)) {
    replyErrorNow(elem, KMTL_ERR_NOMEM, @"GPU memory quota exhausted");
    return;
  }

  uint64_t shmOffset = 0;
  BOOL canUseShm = (self.shmRegion != nil || self.externalShmBase != NULL) &&
                   alignedLen <= _memoryLimitBytes &&
                   self.usedBytes <= _memoryLimitBytes - alignedLen &&
                   kmtl_shm_alloc(&_shmAlloc, alignedLen, &shmOffset);

  if (!canUseShm) {
    /* Only spill Shared/Managed buffers to KMTL_SHM_OFFSET_NONE when the client
     * explicitly negotiated KMTL_CLIENT_CAP_SHARED_OVERFLOW at CLIENT_OPEN. */
    if ((cs.clientCaps & KMTL_CLIENT_CAP_SHARED_OVERFLOW) == 0ULL) {
      replyErrorNow(elem, KMTL_ERR_NOSPC, @"BAR4 SHM aperture exhausted");
      return;
    }
    /* BAR4 SHM window is full, fragmented, or smaller than request: spill Shared/Managed
     * buffer into host-side Metal buffer (KMTL_SHM_OFFSET_NONE) within VRAM budget. */
    id<MTLBuffer> omb = [dev newBufferWithLength:(NSUInteger)alignedLen options:MTLResourceStorageModeShared];
    if (!omb) {
      replyErrorNow(elem, KMTL_ERR_NOMEM, @"overflow shared Metal buffer allocation failed");
      return;
    }
    uint64_t handle = self.nextHandle++;
    if (handle > 0xFFFFFFFFULL) {
      omb = nil;
      replyErrorNow(elem, KMTL_ERR_NOMEM, @"buffer handle space exhausted");
      return;
    }
    self.overflowVramBytes += alignedLen;
    KidoMetalBufferSlot *slot = [KidoMetalBufferSlot new];
    slot.handle = handle;
    slot.clientId = req.client_id;
    slot.slotId = cs.slotId;
    slot.isPrivate = YES;
    slot.overflowCharged = YES;
    slot.shmOffset = KMTL_SHM_OFFSET_NONE;
    slot.alignedLen = alignedLen;
    slot.requestedLen = reqLen;
    slot.resourceOptions = req.arg1;
    slot.hostPtr = NULL;
    slot.mtlBuffer = omb;
    self.buffers[@(handle)] = slot;
    kmtl_gfx_register_buffer(&self->_gfx, handle, req.client_id, slot);

    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.handle = handle;
    resp.arg0 = KMTL_SHM_OFFSET_NONE;
    resp.arg1 = alignedLen;
    replyElemNow(elem, resp, NULL, 0);
    return;
  }

  if (self.externalShmBase) {
    void *ptr = (uint8_t *)self.externalShmBase + shmOffset;
    memset(ptr, 0, (size_t)alignedLen);
    id<MTLBuffer> mb = [dev newBufferWithBytesNoCopy:ptr
                                              length:(NSUInteger)alignedLen
                                             options:MTLResourceStorageModeShared
                                         deallocator:nil];
    if (!mb) {
      kmtl_shm_free(&_shmAlloc, shmOffset, alignedLen);
      replyErrorNow(elem, KMTL_ERR_NOMEM, @"newBufferWithBytesNoCopy failed");
      return;
    }
    uint64_t handle = self.nextHandle++;
    if (handle > 0xFFFFFFFFULL) {
      mb = nil;
      kmtl_shm_free(&_shmAlloc, shmOffset, alignedLen);
      replyErrorNow(elem, KMTL_ERR_NOMEM, @"buffer handle space exhausted");
      return;
    }
    self.usedBytes += alignedLen;
    KidoMetalBufferSlot *slot = [KidoMetalBufferSlot new];
    slot.handle = handle;
    slot.clientId = req.client_id;
    slot.slotId = cs.slotId;
    slot.externalShm = YES;
    slot.shmOffset = shmOffset;
    slot.alignedLen = alignedLen;
    slot.requestedLen = reqLen;
    slot.resourceOptions = req.arg1;
    slot.hostPtr = ptr;
    slot.mtlBuffer = mb;
    self.buffers[@(handle)] = slot;
    kmtl_gfx_register_buffer(&self->_gfx, handle, req.client_id, slot);

    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.handle = handle;
    resp.arg0 = shmOffset;
    resp.arg1 = alignedLen;
    replyElemNow(elem, resp, NULL, 0);
    return;
  }

  void *ptr = mmap(NULL, (size_t)alignedLen, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  if (ptr == MAP_FAILED) {
    kmtl_shm_free(&_shmAlloc, shmOffset, alignedLen);
    replyErrorNow(elem, KMTL_ERR_NOMEM, @"host mmap failed");
    return;
  }

  id<MTLBuffer> mb = [dev newBufferWithBytesNoCopy:ptr
                                            length:(NSUInteger)alignedLen
                                           options:MTLResourceStorageModeShared
                                       deallocator:nil];
  if (!mb) {
    munmap(ptr, (size_t)alignedLen);
    kmtl_shm_free(&_shmAlloc, shmOffset, alignedLen);
    replyErrorNow(elem, KMTL_ERR_NOMEM, @"newBufferWithBytesNoCopy failed");
    return;
  }

  uint64_t handle = self.nextHandle++;
  if (handle > 0xFFFFFFFFULL) {
    mb = nil;
    munmap(ptr, (size_t)alignedLen);
    kmtl_shm_free(&_shmAlloc, shmOffset, alignedLen);
    replyErrorNow(elem, KMTL_ERR_NOMEM, @"buffer handle space exhausted");
    return;
  }

  self.usedBytes += alignedLen;
  cs.pendingBuffers++;
  dispatch_group_t mapsGroup = cs.pendingMapsGroup;
  dispatch_group_enter(mapsGroup);
  uint64_t sessionToken = cs.sessionToken;
  uint64_t gen = self.deviceGeneration;
  KidoMetalPendingElem *pe = [self trackPendingElem:elem clientId:req.client_id sessionToken:sessionToken];

  __block id<MTLBuffer> mbBlock = mb;
  mb = nil;
  [self.shmRegion mapMemory:ptr
                   atOffset:shmOffset
                       size:alignedLen
          completionHandler:^(NSError *_Nullable mapErr) {
            if (cs.pendingBuffers > 0) cs.pendingBuffers--;
            BOOL sessionOk = [self isSessionValid:req.client_id token:sessionToken generation:gen];
            if (mapErr || !sessionOk) {
              mbBlock = nil;
              if (!mapErr && self.shmRegion && !self.vmStopped) {
                [self.shmRegion unmapMemoryAtOffset:shmOffset
                                               size:alignedLen
                                  completionHandler:^(NSError *_Nullable uerr) {
                                    if (uerr) {
                                      kido_vmm_logf("virtio-metal: rollback unmap failed at 0x%llx: %s",
                                                    (unsigned long long)shmOffset,
                                                    uerr.localizedDescription.UTF8String);
                                      dispatch_group_leave(mapsGroup);
                                      return;
                                    }
                                    munmap(ptr, (size_t)alignedLen);
                                    if (self.usedBytes >= alignedLen) self.usedBytes -= alignedLen;
                                    else self.usedBytes = 0;
                                    kmtl_shm_free(&self->_shmAlloc, shmOffset, alignedLen);
                                    dispatch_group_leave(mapsGroup);
                                  }];
              } else {
                munmap(ptr, (size_t)alignedLen);
                if (self.usedBytes >= alignedLen) self.usedBytes -= alignedLen;
                else self.usedBytes = 0;
                kmtl_shm_free(&self->_shmAlloc, shmOffset, alignedLen);
                dispatch_group_leave(mapsGroup);
              }
              [self failPendingElem:pe
                             status:KMTL_ERR_IO
                            message:mapErr ? mapErr.localizedDescription : @"client closed during buffer map"];
              return;
            }
            KidoMetalBufferSlot *slot = [KidoMetalBufferSlot new];
            slot.handle = handle;
            slot.clientId = req.client_id;
            slot.slotId = cs.slotId;
            slot.shmOffset = shmOffset;
            slot.alignedLen = alignedLen;
            slot.requestedLen = reqLen;
            slot.resourceOptions = req.arg1;
            slot.hostPtr = ptr;
            slot.mtlBuffer = mbBlock;
            mbBlock = nil;
            self.buffers[@(handle)] = slot;
            kmtl_gfx_register_buffer(&self->_gfx, handle, req.client_id, slot);
            dispatch_group_leave(mapsGroup);

            struct kmtl_resp_hdr resp = {0};
            resp.status = KMTL_OK;
            resp.handle = handle;
            resp.arg0 = shmOffset;
            resp.arg1 = alignedLen;
            [self completePendingElem:pe resp:resp extra:NULL extraLen:0];
          }];
}

- (void)handleWriteBuffer:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  KidoMetalClientState *cs = self.clients[@(req.client_id)];
  if (!cs) {
    replyErrorNow(elem, KMTL_ERR_PERM, @"unknown client");
    return;
  }
  KidoMetalBufferSlot *slot = self.buffers[@(req.handle)];
  if (!slot || slot.clientId != req.client_id || slot.destroyed) {
    replyErrorNow(elem, KMTL_ERR_NOENT, @"unknown buffer handle");
    return;
  }
  uint32_t sm = (uint32_t)((slot.resourceOptions & KMTL_RESOURCE_STORAGE_MODE_MASK) >>
                           KMTL_RESOURCE_STORAGE_MODE_SHIFT);
  if (sm == KMTL_STORAGE_MODE_PRIVATE || sm == KMTL_STORAGE_MODE_MEMORYLESS) {
    replyErrorNow(elem, KMTL_ERR_PERM, @"buffer is not CPU-writable");
    return;
  }
  uint64_t offset = req.arg0;
  uint64_t len = req.arg1;
  NSUInteger avail = elem.readBuffersAvailableByteCount;
  if (len != (uint64_t)avail || len > KMTL_MAX_IN_PAYLOAD ||
      offset > slot.alignedLen || len > slot.alignedLen - offset) {
    replyErrorNow(elem, KMTL_ERR_INVAL, @"invalid write_buffer offset or length");
    return;
  }
  if (len == 0) {
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    replyElemNow(elem, resp, NULL, 0);
    return;
  }
  NSError *err = nil;
  NSData *payload = [elem readBytesWithExactLength:(NSUInteger)len error:&err];
  if (!payload || payload.length != (NSUInteger)len) {
    replyErrorNow(elem, KMTL_ERR_IO, err.localizedDescription ?: @"truncated write_buffer payload");
    return;
  }
  if (slot.inFlightRefs == 0) {
    void *dstBase = slot.hostPtr ?: slot.mtlBuffer.contents;
    if (!dstBase) {
      replyErrorNow(elem, KMTL_ERR_IO, @"buffer backing unavailable");
      return;
    }
    memcpy((uint8_t *)dstBase + offset, payload.bytes, (size_t)len);
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    replyElemNow(elem, resp, NULL, 0);
    return;
  }
  uint64_t sessionToken = cs.sessionToken;
  uint64_t gen = self.deviceGeneration;
  KidoMetalPendingElem *pe = [self trackPendingElem:elem clientId:req.client_id sessionToken:sessionToken];
  if (!slot.idleWaiters) slot.idleWaiters = [NSMutableArray array];
  __weak KidoMetalDevice *weakSelf = self;
  __weak KidoMetalBufferSlot *weakSlot = slot;
  [slot.idleWaiters addObject:^{
    KidoMetalDevice *strongSelf = weakSelf;
    KidoMetalBufferSlot *strongSlot = weakSlot;
    if (!strongSelf) return;
    if (![strongSelf isSessionValid:req.client_id token:sessionToken generation:gen]) {
      [strongSelf failPendingElem:pe status:KMTL_ERR_DEV_REMOVED message:@"client closed during write_buffer"];
      return;
    }
    if (!strongSlot || strongSlot.destroyed) {
      [strongSelf failPendingElem:pe status:KMTL_ERR_NOENT message:@"buffer destroyed during write_buffer"];
      return;
    }
    void *dstBase = strongSlot.hostPtr ?: strongSlot.mtlBuffer.contents;
    if (!dstBase) {
      [strongSelf failPendingElem:pe status:KMTL_ERR_IO message:@"buffer backing unavailable"];
      return;
    }
    memcpy((uint8_t *)dstBase + offset, payload.bytes, (size_t)len);
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    [strongSelf completePendingElem:pe resp:resp extra:NULL extraLen:0];
  }];
}

- (void)handleReadBuffer:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  KidoMetalClientState *cs = self.clients[@(req.client_id)];
  if (!cs) {
    replyErrorNow(elem, KMTL_ERR_PERM, @"unknown client");
    return;
  }
  KidoMetalBufferSlot *slot = self.buffers[@(req.handle)];
  if (!slot || slot.clientId != req.client_id || slot.destroyed) {
    replyErrorNow(elem, KMTL_ERR_NOENT, @"unknown buffer handle");
    return;
  }
  uint32_t sm = (uint32_t)((slot.resourceOptions & KMTL_RESOURCE_STORAGE_MODE_MASK) >>
                           KMTL_RESOURCE_STORAGE_MODE_SHIFT);
  if (sm == KMTL_STORAGE_MODE_PRIVATE || sm == KMTL_STORAGE_MODE_MEMORYLESS) {
    replyErrorNow(elem, KMTL_ERR_PERM, @"buffer is not CPU-readable");
    return;
  }
  uint64_t offset = req.arg0;
  uint64_t len = req.arg1;
  uint32_t maxExtra = maxExtraBytesForElem(elem);
  if (len > (uint64_t)maxExtra || len > KMTL_MAX_OUT_PAYLOAD ||
      offset > slot.alignedLen || len > slot.alignedLen - offset) {
    replyErrorNow(elem, KMTL_ERR_INVAL, @"invalid read_buffer offset or length");
    return;
  }
  if (len == 0) {
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    replyElemNow(elem, resp, NULL, 0);
    return;
  }
  if (slot.inFlightRefs == 0) {
    const void *srcBase = slot.hostPtr ?: slot.mtlBuffer.contents;
    if (!srcBase) {
      replyErrorNow(elem, KMTL_ERR_IO, @"buffer backing unavailable");
      return;
    }
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    replyElemNow(elem, resp, (const uint8_t *)srcBase + offset, (uint32_t)len);
    return;
  }
  uint64_t sessionToken = cs.sessionToken;
  uint64_t gen = self.deviceGeneration;
  KidoMetalPendingElem *pe = [self trackPendingElem:elem clientId:req.client_id sessionToken:sessionToken];
  if (!slot.idleWaiters) slot.idleWaiters = [NSMutableArray array];
  __weak KidoMetalDevice *weakSelf = self;
  __weak KidoMetalBufferSlot *weakSlot = slot;
  [slot.idleWaiters addObject:^{
    KidoMetalDevice *strongSelf = weakSelf;
    KidoMetalBufferSlot *strongSlot = weakSlot;
    if (!strongSelf) return;
    if (![strongSelf isSessionValid:req.client_id token:sessionToken generation:gen]) {
      [strongSelf failPendingElem:pe status:KMTL_ERR_DEV_REMOVED message:@"client closed during read_buffer"];
      return;
    }
    if (!strongSlot || strongSlot.destroyed) {
      [strongSelf failPendingElem:pe status:KMTL_ERR_NOENT message:@"buffer destroyed during read_buffer"];
      return;
    }
    const void *srcBase = strongSlot.hostPtr ?: strongSlot.mtlBuffer.contents;
    if (!srcBase) {
      [strongSelf failPendingElem:pe status:KMTL_ERR_IO message:@"buffer backing unavailable"];
      return;
    }
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    [strongSelf completePendingElem:pe resp:resp extra:((const uint8_t *)srcBase + offset) extraLen:(uint32_t)len];
  }];
}

static uint64_t computeBufferChunkDiff(const uint8_t *srcBase,
                                       struct kmtl_buf_diff_req dreq,
                                       const uint8_t *expHashes,
                                       uint8_t *bitmap) {
  uint64_t dirty = 0ULL;
  uint64_t chunkCount = (uint64_t)dreq.chunk_count;
  for (uint64_t ci = 0ULL; ci < chunkCount; ci++) {
    uint64_t coff = ci * (uint64_t)KMTL_BUF_HASH_CHUNK_BYTES;
    uint64_t clen = dreq.length - coff;
    if (clen > (uint64_t)KMTL_BUF_HASH_CHUNK_BYTES) clen = (uint64_t)KMTL_BUF_HASH_CHUNK_BYTES;
    uint64_t expH = 0ULL;
    memcpy(&expH, expHashes + ci * sizeof(uint64_t), sizeof(expH));
    uint64_t curH = kmtl_chunk_hash64(srcBase + dreq.offset + coff, (size_t)clen);
    if (curH != expH) {
      bitmap[ci >> 3] |= (uint8_t)(1u << (ci & 7u));
      dirty++;
    }
  }
  return dirty;
}

- (void)handleDiffBuffer:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  KidoMetalClientState *cs = self.clients[@(req.client_id)];
  if (!cs) {
    replyErrorNow(elem, KMTL_ERR_PERM, @"unknown client");
    return;
  }
  KidoMetalBufferSlot *slot = self.buffers[@(req.handle)];
  if (!slot || slot.clientId != req.client_id || slot.destroyed) {
    replyErrorNow(elem, KMTL_ERR_NOENT, @"unknown buffer handle");
    return;
  }
  uint32_t sm = (uint32_t)((slot.resourceOptions & KMTL_RESOURCE_STORAGE_MODE_MASK) >>
                           KMTL_RESOURCE_STORAGE_MODE_SHIFT);
  if (sm == KMTL_STORAGE_MODE_PRIVATE || sm == KMTL_STORAGE_MODE_MEMORYLESS) {
    replyErrorNow(elem, KMTL_ERR_PERM, @"buffer is not CPU-readable");
    return;
  }
  NSUInteger avail = elem.readBuffersAvailableByteCount;
  if (avail < sizeof(struct kmtl_buf_diff_req) || avail > KMTL_MAX_IN_PAYLOAD) {
    replyErrorNow(elem, KMTL_ERR_INVAL, @"invalid diff_buffer payload size");
    return;
  }
  NSError *err = nil;
  NSData *payload = [elem readBytesWithExactLength:avail error:&err];
  if (!payload || payload.length != avail) {
    replyErrorNow(elem, KMTL_ERR_IO, err.localizedDescription ?: @"truncated diff_buffer payload");
    return;
  }
  struct kmtl_buf_diff_req dreq;
  memcpy(&dreq, payload.bytes, sizeof(dreq));
  if (dreq.chunk_bytes != KMTL_BUF_HASH_CHUNK_BYTES ||
      dreq.offset > slot.alignedLen || dreq.length > slot.alignedLen - dreq.offset) {
    replyErrorNow(elem, KMTL_ERR_INVAL, @"invalid diff_buffer range or chunk size");
    return;
  }
  if (dreq.length == 0ULL) {
    if (dreq.chunk_count != 0u || avail != sizeof(dreq)) {
      replyErrorNow(elem, KMTL_ERR_INVAL, @"invalid empty diff_buffer request");
      return;
    }
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.arg0 = 0ULL;
    resp.arg1 = slot.gpuWriteGen;
    replyElemNow(elem, resp, NULL, 0u);
    return;
  }
  uint64_t expectedChunks =
      (dreq.length + (uint64_t)dreq.chunk_bytes - 1ULL) / (uint64_t)dreq.chunk_bytes;
  if (expectedChunks == 0ULL || expectedChunks > KMTL_BUF_DIFF_MAX_CHUNKS ||
      dreq.chunk_count != (uint32_t)expectedChunks) {
    replyErrorNow(elem, KMTL_ERR_INVAL, @"invalid diff_buffer chunk count");
    return;
  }
  uint64_t expectedIn = (uint64_t)sizeof(dreq) + expectedChunks * sizeof(uint64_t);
  if (expectedIn > KMTL_MAX_IN_PAYLOAD || (uint64_t)avail != expectedIn) {
    replyErrorNow(elem, KMTL_ERR_INVAL, @"invalid diff_buffer payload length");
    return;
  }
  uint64_t bitmapBytes64 = (expectedChunks + 7ULL) / 8ULL;
  uint32_t maxExtra = maxExtraBytesForElem(elem);
  if (bitmapBytes64 > (uint64_t)maxExtra || bitmapBytes64 > KMTL_MAX_OUT_PAYLOAD) {
    replyErrorNow(elem, KMTL_ERR_INVAL, @"diff_buffer output buffer too small");
    return;
  }
  uint32_t bitmapBytes = (uint32_t)bitmapBytes64;

  if (slot.inFlightRefs == 0) {
    if (dreq.known_write_gen != 0ULL && slot.gpuWriteGen == dreq.known_write_gen) {
      struct kmtl_resp_hdr resp = {0};
      resp.status = KMTL_OK;
      resp.arg0 = 0ULL;
      resp.arg1 = slot.gpuWriteGen;
      replyElemNow(elem, resp, NULL, 0u);
      return;
    }
    const uint8_t *srcBase = (const uint8_t *)(slot.hostPtr ?: slot.mtlBuffer.contents);
    if (!srcBase) {
      replyErrorNow(elem, KMTL_ERR_IO, @"buffer backing unavailable");
      return;
    }
    uint8_t *bitmap = (uint8_t *)calloc(bitmapBytes, 1u);
    if (!bitmap) {
      replyErrorNow(elem, KMTL_ERR_NOMEM, @"out of memory allocating diff_buffer bitmap");
      return;
    }
    const uint8_t *expHashes = (const uint8_t *)payload.bytes + sizeof(dreq);
    uint64_t dirty = computeBufferChunkDiff(srcBase, dreq, expHashes, bitmap);
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.arg0 = dirty;
    resp.arg1 = slot.gpuWriteGen;
    replyElemNow(elem, resp, dirty > 0ULL ? bitmap : NULL, dirty > 0ULL ? bitmapBytes : 0u);
    free(bitmap);
    return;
  }

  uint64_t sessionToken = cs.sessionToken;
  uint64_t gen = self.deviceGeneration;
  KidoMetalPendingElem *pe = [self trackPendingElem:elem clientId:req.client_id sessionToken:sessionToken];
  if (!slot.idleWaiters) slot.idleWaiters = [NSMutableArray array];
  __weak KidoMetalDevice *weakSelf = self;
  __weak KidoMetalBufferSlot *weakSlot = slot;
  [slot.idleWaiters addObject:^{
    KidoMetalDevice *strongSelf = weakSelf;
    KidoMetalBufferSlot *strongSlot = weakSlot;
    if (!strongSelf) return;
    if (![strongSelf isSessionValid:req.client_id token:sessionToken generation:gen]) {
      [strongSelf failPendingElem:pe status:KMTL_ERR_DEV_REMOVED message:@"client closed during diff_buffer"];
      return;
    }
    if (!strongSlot || strongSlot.destroyed) {
      [strongSelf failPendingElem:pe status:KMTL_ERR_NOENT message:@"buffer destroyed during diff_buffer"];
      return;
    }
    if (dreq.known_write_gen != 0ULL && strongSlot.gpuWriteGen == dreq.known_write_gen) {
      struct kmtl_resp_hdr resp = {0};
      resp.status = KMTL_OK;
      resp.arg0 = 0ULL;
      resp.arg1 = strongSlot.gpuWriteGen;
      [strongSelf completePendingElem:pe resp:resp extra:NULL extraLen:0u];
      return;
    }
    const uint8_t *srcBase = (const uint8_t *)(strongSlot.hostPtr ?: strongSlot.mtlBuffer.contents);
    if (!srcBase) {
      [strongSelf failPendingElem:pe status:KMTL_ERR_IO message:@"buffer backing unavailable"];
      return;
    }
    uint8_t *bitmap = (uint8_t *)calloc(bitmapBytes, 1u);
    if (!bitmap) {
      [strongSelf failPendingElem:pe status:KMTL_ERR_NOMEM message:@"out of memory allocating diff_buffer bitmap"];
      return;
    }
    const uint8_t *expHashes = (const uint8_t *)payload.bytes + sizeof(dreq);
    uint64_t dirty = computeBufferChunkDiff(srcBase, dreq, expHashes, bitmap);
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.arg0 = dirty;
    resp.arg1 = strongSlot.gpuWriteGen;
    [strongSelf completePendingElem:pe
                               resp:resp
                              extra:(dirty > 0ULL ? bitmap : NULL)
                           extraLen:(dirty > 0ULL ? bitmapBytes : 0u)];
    free(bitmap);
  }];
}

#pragma mark - Shaders & Pipelines

- (void)handleCreateLibrarySource:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  KidoMetalClientState *cs = self.clients[@(req.client_id)];
  if (!cs) {
    replyErrorNow(elem, KMTL_ERR_PERM, @"unknown client");
    return;
  }
  if (self->_quotas.max_libs_client > 0 &&
      [self countForClient:req.client_id inTable:self.libraries] + cs.pendingLibraries >= self->_quotas.max_libs_client) {
    replyErrorNow(elem, KMTL_ERR_NOMEM, @"library limit reached");
    return;
  }
  if (self->_quotas.max_active_compiles > 0 && self.activeCompiles >= self->_quotas.max_active_compiles) {
    replyErrorNow(elem, KMTL_ERR_NOMEM, @"too many concurrent shader compilations");
    return;
  }
  NSUInteger avail = elem.readBuffersAvailableByteCount;
  if (avail < sizeof(struct kmtl_compile_opts) || avail > KMTL_MAX_IN_PAYLOAD) {
    replyErrorNow(elem, KMTL_ERR_INVAL, @"invalid library source payload size");
    return;
  }
  NSError *err = nil;
  NSData *payload = [elem readBytesWithExactLength:avail error:&err];
  if (!payload) {
    replyErrorNow(elem, KMTL_ERR_IO, err.localizedDescription);
    return;
  }
  const uint8_t *bytes = payload.bytes;
  struct kmtl_compile_opts co;
  memcpy(&co, bytes, sizeof(co));
  size_t pos = sizeof(co);
  if (co.source_len > payload.length - pos || co.num_macros > 1024 ||
      !kmtl_valid_language_version(co.language_version)) {
    replyErrorNow(elem, KMTL_ERR_INVAL, @"malformed compile options");
    return;
  }
  NSString *src = [[NSString alloc] initWithBytes:bytes + pos length:co.source_len encoding:NSUTF8StringEncoding];
  if (!src) {
    replyErrorNow(elem, KMTL_ERR_INVAL, @"shader source is not valid UTF-8");
    return;
  }
  pos += co.source_len;

  MTLCompileOptions *opts = [MTLCompileOptions new];
  if (@available(macOS 15.0, *)) {
    opts.mathMode = co.fast_math ? MTLMathModeFast : MTLMathModeSafe;
  }
  if (co.language_version != 0) {
    opts.languageVersion = (MTLLanguageVersion)co.language_version;
  }
  if (co.num_macros > 0) {
    NSMutableDictionary<NSString *, NSObject *> *macros = [NSMutableDictionary dictionaryWithCapacity:co.num_macros];
    for (uint32_t i = 0; i < co.num_macros; i++) {
      if (pos + sizeof(struct kmtl_macro_hdr) > payload.length) {
        replyErrorNow(elem, KMTL_ERR_INVAL, @"truncated macro header");
        return;
      }
      struct kmtl_macro_hdr mh;
      memcpy(&mh, bytes + pos, sizeof(mh));
      pos += sizeof(mh);
      if (mh.key_len == 0 || mh.key_len > payload.length - pos) {
        replyErrorNow(elem, KMTL_ERR_INVAL, @"invalid macro key");
        return;
      }
      if (memchr(bytes + pos, 0, mh.key_len) != NULL) {
        replyErrorNow(elem, KMTL_ERR_INVAL, @"NUL byte in macro key");
        return;
      }
      NSString *k = [[NSString alloc] initWithBytes:bytes + pos length:mh.key_len encoding:NSUTF8StringEncoding];
      pos += mh.key_len;
      if (mh.val_len > payload.length - pos) {
        replyErrorNow(elem, KMTL_ERR_INVAL, @"truncated macro value");
        return;
      }
      if (mh.val_len > 0 && memchr(bytes + pos, 0, mh.val_len) != NULL) {
        replyErrorNow(elem, KMTL_ERR_INVAL, @"NUL byte in macro value");
        return;
      }
      NSString *v = [[NSString alloc] initWithBytes:bytes + pos length:mh.val_len encoding:NSUTF8StringEncoding];
      pos += mh.val_len;
      if (!k || !v) {
        replyErrorNow(elem, KMTL_ERR_INVAL, @"macro is not valid UTF-8");
        return;
      }
      macros[k] = v;
    }
    opts.preprocessorMacros = macros;
  }

  uint32_t cid = req.client_id;
  uint64_t sessionToken = cs.sessionToken;
  uint64_t gen = self.deviceGeneration;
  uint32_t maxExtra = maxExtraBytesForElem(elem);
  uint64_t compileStartNs = _tracer ? kmtl_trace_now_ns() : 0;
  uint64_t srcBytes = co.source_len;
  uint32_t macroCount = co.num_macros;
  cs.pendingLibraries++;
  self.activeCompiles++;
  KidoMetalPendingElem *pe = [self trackPendingElem:elem clientId:cid sessionToken:sessionToken];

  id<MTLDevice> dev = self.slotGPUs[@(cs.slotId)] ?: _gpu;
  if (!dev) {
    if (cs.pendingLibraries > 0) cs.pendingLibraries--;
    if (self.activeCompiles > 0) self.activeCompiles--;
    [self failPendingElem:pe status:KMTL_ERR_DEV_REMOVED message:@"GPU device unavailable"];
    return;
  }
  KidoMetalLibJournal *libJournal = [[KidoMetalLibJournal alloc] initWithKind:KMST_LIB_SOURCE payload:payload];
  @try {
    [dev newLibraryWithSource:src
                       options:opts
             completionHandler:^(id<MTLLibrary> _Nullable lib, NSError *_Nullable compErr) {
               dispatch_async(self.deviceQueue, ^{
                 if (cs.pendingLibraries > 0) cs.pendingLibraries--;
                 if (self.activeCompiles > 0) self.activeCompiles--;
                 if (![self isSessionValid:cid token:sessionToken generation:gen]) {
                   [self failPendingElem:pe status:KMTL_ERR_IO message:@"client closed"];
                   return;
                 }
                 if (!lib) {
                   NSString *msg = compErr.localizedDescription ?: @"shader compile failed";
                   if (self->_tracer) {
                     kmtl_tracer_record_compile(self->_tracer, "CREATE_LIBRARY_SOURCE",
                                                "compile_library_source", NULL, cid, 0, 0,
                                                srcBytes, macroCount, compileStartNs,
                                                kmtl_trace_now_ns(), false, msg.UTF8String);
                   }
                   [self failPendingElem:pe status:KMTL_ERR_COMPILE message:msg];
                   return;
                 }
                 uint64_t h = self.nextHandle++;
                 KidoMetalObjEntry *entry = [KidoMetalObjEntry new];
                 entry.handle = h;
                 entry.clientId = cid;
                 entry.obj = lib;
                 entry.journal = libJournal;
                 self.libraries[@(h)] = entry;
                 [[KidoMetalPipelineCache sharedCache] storeLibrary:lib forDevice:dev journal:libJournal];
                 if (self->_tracer) {
                   kmtl_tracer_record_compile(self->_tracer, "CREATE_LIBRARY_SOURCE",
                                              "compile_library_source", NULL, cid, h, 0,
                                              srcBytes, macroCount, compileStartNs,
                                              kmtl_trace_now_ns(), true, NULL);
                 }
                 struct kmtl_resp_hdr resp = {0};
                 resp.status = KMTL_OK;
                 resp.handle = h;
                 NSData *fnData = encodeFunctionNames(lib, maxExtra);
                 [self completePendingElem:pe resp:resp extra:fnData.bytes extraLen:(uint32_t)fnData.length];
               });
             }];
  } @catch (NSException *ex) {
    if (cs.pendingLibraries > 0) cs.pendingLibraries--;
    if (self.activeCompiles > 0) self.activeCompiles--;
    NSString *msg = ex.reason ?: @"invalid compile options";
    if (_tracer) {
      kmtl_tracer_record_compile(_tracer, "CREATE_LIBRARY_SOURCE", "compile_library_source",
                                 NULL, cid, 0, 0, srcBytes, macroCount, compileStartNs,
                                 kmtl_trace_now_ns(), false, msg.UTF8String);
    }
    [self failPendingElem:pe status:KMTL_ERR_INVAL message:msg];
  }
}

static inline uint16_t kmtl_rd_le16(const uint8_t *p) {
  return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t kmtl_rd_le32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t kmtl_rd_le64(const uint8_t *p) {
  return (uint64_t)kmtl_rd_le32(p) | ((uint64_t)kmtl_rd_le32(p + 4) << 32);
}

static inline void kmtl_wr_le16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v & 0xFFu);
  p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static inline void kmtl_wr_le32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xFFu);
  p[1] = (uint8_t)((v >> 8) & 0xFFu);
  p[2] = (uint8_t)((v >> 16) & 0xFFu);
  p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void kmtl_wr_le64(uint8_t *p, uint64_t v) {
  kmtl_wr_le32(p, (uint32_t)(v & 0xFFFFFFFFULL));
  kmtl_wr_le32(p + 4, (uint32_t)(v >> 32));
}

/*
 * Repackage a minimal synthetic MTLB v1.x container (such as KidoVirtioMetal wrapping
 * QuartzCore runtime AIR bitcode) into a spec-compliant MTLB v2.7 container with
 * HASH/VERS tags, trailing function-list ENDT, and per-function pub/priv ENDT records
 * accepted natively by macOS 27+ Metal runtimes.
 */
NSData *_Nullable kmtl_upgrade_synthetic_mtlb_v1_to_v2(NSData *src) {
  if (!src || src.length < 88u) return nil;
  const uint8_t *b = (const uint8_t *)src.bytes;
  size_t len = src.length;
  if (memcmp(b, "MTLB", 4) != 0) return nil;
  if (kmtl_rd_le16(b + 6) != 1u) return nil;

  uint64_t fn_off = kmtl_rd_le64(b + 24);
  uint64_t fn_sz = kmtl_rd_le64(b + 32);
  uint64_t bc_off = kmtl_rd_le64(b + 72);
  uint64_t bc_sz = kmtl_rd_le64(b + 80);
  if (fn_off < 88u || fn_off > len - 4u || fn_sz > len - fn_off - 4u) return nil;
  if (bc_off > len || bc_sz > len - bc_off) return nil;

  uint32_t count = kmtl_rd_le32(b + fn_off);
  if (count == 0u || count > 256u) return nil;

  typedef struct {
    const uint8_t *name;
    uint16_t name_len;
    uint8_t type;
    uint64_t bc_rel;
    const uint8_t *bc;
    size_t bc_len;
    bool needs_wrapper;
    size_t wrapped_len;
    uint8_t hash[CC_SHA256_DIGEST_LENGTH];
  } mtlb_fn_rec_t;

  mtlb_fn_rec_t *recs = (mtlb_fn_rec_t *)calloc(count, sizeof(*recs));
  if (!recs) return nil;

  size_t p = (size_t)fn_off + 4u;
  size_t fn_end = (size_t)fn_off + 4u + (size_t)fn_sz;
  size_t new_fn_sz = 0u;
  size_t new_bc_sz = 0u;
  bool ok = true;

  for (uint32_t i = 0; i < count; i++) {
    if (p + 4u > fn_end) { ok = false; break; }
    uint32_t esz = kmtl_rd_le32(b + p);
    if (esz < 8u || esz > fn_end - p) { ok = false; break; }
    size_t q = p + 4u;
    size_t eend = p + esz;
    uint64_t bc_rel = 0, mdsz = 0;
    bool has_name = false, has_offt = false, has_mdsz = false;
    recs[i].type = 2u;
    while (q + 4u <= eend) {
      const uint8_t *tag = b + q;
      q += 4u;
      if (memcmp(tag, "ENDT", 4) == 0) break;
      if (q + 2u > eend) { ok = false; break; }
      uint16_t tlen = kmtl_rd_le16(b + q);
      q += 2u;
      if (tlen > eend - q) { ok = false; break; }
      if (memcmp(tag, "NAME", 4) == 0 && tlen > 1u) {
        recs[i].name = b + q;
        recs[i].name_len = tlen;
        has_name = true;
      } else if (memcmp(tag, "TYPE", 4) == 0 && tlen == 1u) {
        recs[i].type = b[q];
      } else if (memcmp(tag, "OFFT", 4) == 0 && tlen == 24u) {
        bc_rel = kmtl_rd_le64(b + q + 16u);
        has_offt = true;
      } else if (memcmp(tag, "MDSZ", 4) == 0 && tlen == 8u) {
        mdsz = kmtl_rd_le64(b + q);
        has_mdsz = true;
      }
      q += tlen;
    }
    if (!ok || !has_name || !has_offt || !has_mdsz || mdsz < 4u ||
        bc_rel > bc_sz || mdsz > bc_sz - bc_rel || mdsz > (uint64_t)(SIZE_MAX - 24u)) {
      ok = false;
      break;
    }
    /* Reject overlapping bitcode ranges to prevent OOM amplification across functions. */
    for (uint32_t j = 0; j < i; j++) {
      uint64_t a0 = bc_rel;
      uint64_t a1 = bc_rel + mdsz;
      uint64_t b0 = recs[j].bc_rel;
      uint64_t b1 = recs[j].bc_rel + (uint64_t)recs[j].bc_len;
      if (a0 < b1 && b0 < a1) {
        ok = false;
        break;
      }
    }
    if (!ok) break;
    recs[i].bc_rel = bc_rel;
    recs[i].bc = b + bc_off + bc_rel;
    recs[i].bc_len = (size_t)mdsz;
    bool is_wrapped = (recs[i].bc_len >= 20u && recs[i].bc[0] == 0xDEu && recs[i].bc[1] == 0xC0u &&
                       recs[i].bc[2] == 0x17u && recs[i].bc[3] == 0x0Bu);
    recs[i].needs_wrapper = !is_wrapped;
    size_t raw_total = is_wrapped ? recs[i].bc_len : (20u + recs[i].bc_len);
    recs[i].wrapped_len = (raw_total + 3u) & ~3u;
    size_t entry_sz = 4u + (6u + recs[i].name_len) + (6u + 1u) + (6u + 32u) +
                      (6u + 8u) + (6u + 24u) + (6u + 8u) + 4u;
    if (entry_sz > SIZE_MAX - new_fn_sz || recs[i].wrapped_len > SIZE_MAX - new_bc_sz) {
      ok = false;
      break;
    }
    new_fn_sz += entry_sz;
    new_bc_sz += recs[i].wrapped_len;
    p += esz;
  }

  size_t max_wrapped_bc = (bc_sz <= (uint64_t)(SIZE_MAX - (size_t)count * 24u))
                              ? ((size_t)bc_sz + (size_t)count * 24u)
                              : SIZE_MAX;
  if (!ok || new_bc_sz > max_wrapped_bc) {
    free(recs);
    return nil;
  }

  size_t new_fn_off = 88u;
  size_t new_pub_sz = (size_t)count * 8u;
  size_t new_priv_sz = (size_t)count * 8u;
  if (new_fn_sz > SIZE_MAX - (new_fn_off + 8u)) {
    free(recs);
    return nil;
  }
  size_t new_pub_off = new_fn_off + 4u + new_fn_sz + 4u;
  if (new_pub_sz > SIZE_MAX - new_pub_off || new_priv_sz > SIZE_MAX - (new_pub_off + new_pub_sz)) {
    free(recs);
    return nil;
  }
  size_t new_priv_off = new_pub_off + new_pub_sz;
  size_t new_bc_off = new_priv_off + new_priv_sz;
  if (new_bc_sz > SIZE_MAX - new_bc_off) {
    free(recs);
    return nil;
  }
  size_t total_sz = new_bc_off + new_bc_sz;
  if (total_sz > (size_t)KMTL_MAX_IN_PAYLOAD) {
    free(recs);
    return nil;
  }

  uint8_t *dst = (uint8_t *)calloc(1u, total_sz);
  if (!dst) {
    free(recs);
    return nil;
  }

  /* Write bitcode payloads first and compute exact SHA-256 hashes. */
  size_t cur_bc = 0u;
  for (uint32_t i = 0; i < count; i++) {
    uint8_t *bp = dst + new_bc_off + cur_bc;
    if (recs[i].needs_wrapper) {
      kmtl_wr_le32(bp + 0, 0x0B17C0DEu);
      kmtl_wr_le32(bp + 4, 0u);
      kmtl_wr_le32(bp + 8, 20u);
      kmtl_wr_le32(bp + 12, (uint32_t)recs[i].bc_len);
      kmtl_wr_le32(bp + 16, 0xFFFFFFFFu);
      memcpy(bp + 20, recs[i].bc, recs[i].bc_len);
    } else {
      memcpy(bp, recs[i].bc, recs[i].bc_len);
    }
    CC_SHA256(bp, (CC_LONG)recs[i].wrapped_len, recs[i].hash);
    cur_bc += recs[i].wrapped_len;
  }

  /* 88-byte MTLB v2.7 header */
  memcpy(dst, "MTLB", 4);
  kmtl_wr_le16(dst + 4, 0x8001u);
  kmtl_wr_le16(dst + 6, 2u);
  kmtl_wr_le16(dst + 8, 7u);
  dst[10] = 0u;
  dst[11] = 0x81u;
  kmtl_wr_le16(dst + 12, 15u);
  kmtl_wr_le16(dst + 14, 0u);
  kmtl_wr_le64(dst + 16, (uint64_t)total_sz);
  kmtl_wr_le64(dst + 24, (uint64_t)new_fn_off);
  kmtl_wr_le64(dst + 32, (uint64_t)new_fn_sz);
  kmtl_wr_le64(dst + 40, (uint64_t)new_pub_off);
  kmtl_wr_le64(dst + 48, (uint64_t)new_pub_sz);
  kmtl_wr_le64(dst + 56, (uint64_t)new_priv_off);
  kmtl_wr_le64(dst + 64, (uint64_t)new_priv_sz);
  kmtl_wr_le64(dst + 72, (uint64_t)new_bc_off);
  kmtl_wr_le64(dst + 80, (uint64_t)new_bc_sz);

  /* Function list */
  size_t wp = new_fn_off;
  kmtl_wr_le32(dst + wp, count); wp += 4u;
  cur_bc = 0u;
  for (uint32_t i = 0; i < count; i++) {
    size_t entry_sz = 4u + (6u + recs[i].name_len) + (6u + 1u) + (6u + 32u) +
                      (6u + 8u) + (6u + 24u) + (6u + 8u) + 4u;
    kmtl_wr_le32(dst + wp, (uint32_t)entry_sz); wp += 4u;

    memcpy(dst + wp, "NAME", 4); wp += 4u;
    kmtl_wr_le16(dst + wp, recs[i].name_len); wp += 2u;
    memcpy(dst + wp, recs[i].name, recs[i].name_len); wp += recs[i].name_len;

    memcpy(dst + wp, "TYPE", 4); wp += 4u;
    kmtl_wr_le16(dst + wp, 1u); wp += 2u;
    dst[wp++] = recs[i].type;

    memcpy(dst + wp, "HASH", 4); wp += 4u;
    kmtl_wr_le16(dst + wp, 32u); wp += 2u;
    memcpy(dst + wp, recs[i].hash, 32u); wp += 32u;

    memcpy(dst + wp, "MDSZ", 4); wp += 4u;
    kmtl_wr_le16(dst + wp, 8u); wp += 2u;
    kmtl_wr_le64(dst + wp, (uint64_t)recs[i].wrapped_len); wp += 8u;

    memcpy(dst + wp, "OFFT", 4); wp += 4u;
    kmtl_wr_le16(dst + wp, 24u); wp += 2u;
    kmtl_wr_le64(dst + wp, (uint64_t)i * 8ULL); wp += 8u;
    kmtl_wr_le64(dst + wp, (uint64_t)i * 8ULL); wp += 8u;
    kmtl_wr_le64(dst + wp, (uint64_t)cur_bc); wp += 8u;

    memcpy(dst + wp, "VERS", 4); wp += 4u;
    kmtl_wr_le16(dst + wp, 8u); wp += 2u;
    kmtl_wr_le16(dst + wp, 2u); wp += 2u;
    kmtl_wr_le16(dst + wp, 7u); wp += 2u;
    kmtl_wr_le16(dst + wp, 3u); wp += 2u;
    kmtl_wr_le16(dst + wp, 2u); wp += 2u;

    memcpy(dst + wp, "ENDT", 4); wp += 4u;
    cur_bc += recs[i].wrapped_len;
  }
  memcpy(dst + wp, "ENDT", 4); wp += 4u;

  /* Per-function empty pub & priv metadata records */
  for (uint32_t i = 0; i < count; i++) {
    kmtl_wr_le32(dst + new_pub_off + (size_t)i * 8u, 4u);
    memcpy(dst + new_pub_off + (size_t)i * 8u + 4u, "ENDT", 4);
    kmtl_wr_le32(dst + new_priv_off + (size_t)i * 8u, 4u);
    memcpy(dst + new_priv_off + (size_t)i * 8u + 4u, "ENDT", 4);
  }

  free(recs);
  NSData *out = [[NSData alloc] initWithBytesNoCopy:dst length:total_sz freeWhenDone:YES];
  if (!out) {
    free(dst);
    return nil;
  }
  return out;
}

- (void)handleCreateLibraryData:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  KidoMetalClientState *cs = self.clients[@(req.client_id)];
  if (!cs) {
    replyErrorNow(elem, KMTL_ERR_PERM, @"unknown client");
    return;
  }
  if (self->_quotas.max_libs_client > 0 &&
      [self countForClient:req.client_id inTable:self.libraries] + cs.pendingLibraries >= self->_quotas.max_libs_client) {
    replyErrorNow(elem, KMTL_ERR_NOMEM, @"library limit reached");
    return;
  }
  NSUInteger avail = elem.readBuffersAvailableByteCount;
  if (avail == 0 || avail > KMTL_MAX_IN_PAYLOAD) {
    replyErrorNow(elem, KMTL_ERR_INVAL, @"invalid metallib size");
    return;
  }
  NSError *err = nil;
  NSData *payload = [elem readBytesWithExactLength:avail error:&err];
  if (!payload) {
    replyErrorNow(elem, KMTL_ERR_IO, err.localizedDescription);
    return;
  }
  id<MTLDevice> dev = self.slotGPUs[@(cs.slotId)] ?: _gpu;
  if (!dev) {
    replyErrorNow(elem, KMTL_ERR_DEV_REMOVED, @"GPU device unavailable");
    return;
  }
  uint64_t compileStartNs = _tracer ? kmtl_trace_now_ns() : 0;
  id<MTLLibrary> lib = nil;
  NSData *effectivePayload = payload;
  @try {
    dispatch_data_t dd = dispatch_data_create(payload.bytes, payload.length, NULL, DISPATCH_DATA_DESTRUCTOR_DEFAULT);
    lib = [dev newLibraryWithData:dd error:&err];
    if (!lib) {
      NSData *upgraded = kmtl_upgrade_synthetic_mtlb_v1_to_v2(payload);
      if (upgraded) {
        NSError *retryErr = nil;
        dispatch_data_t rdd = dispatch_data_create(upgraded.bytes, upgraded.length, NULL, DISPATCH_DATA_DESTRUCTOR_DEFAULT);
        id<MTLLibrary> rlib = [dev newLibraryWithData:rdd error:&retryErr];
        if (rlib) {
          lib = rlib;
          err = nil;
          effectivePayload = upgraded;
        }
      }
    }
  } @catch (NSException *ex) {
    NSString *msg = ex.reason ?: @"newLibraryWithData threw exception";
    if (_tracer) {
      kmtl_tracer_record_compile(_tracer, "CREATE_LIBRARY_DATA", "load_library_metallib",
                                 NULL, req.client_id, 0, 0, (uint64_t)payload.length, 0,
                                 compileStartNs, kmtl_trace_now_ns(), false, msg.UTF8String);
    }
    replyErrorNow(elem, KMTL_ERR_COMPILE, msg);
    return;
  }
  if (!lib) {
    NSString *msg = err.localizedDescription ?: @"newLibraryWithData failed";
    if (_tracer) {
      kmtl_tracer_record_compile(_tracer, "CREATE_LIBRARY_DATA", "load_library_metallib",
                                 NULL, req.client_id, 0, 0, (uint64_t)payload.length, 0,
                                 compileStartNs, kmtl_trace_now_ns(), false, msg.UTF8String);
    }
    replyErrorNow(elem, KMTL_ERR_COMPILE, msg);
    return;
  }
  uint64_t h = self.nextHandle++;
  KidoMetalLibJournal *libJournal = [[KidoMetalLibJournal alloc] initWithKind:KMST_LIB_DATA payload:effectivePayload];
  KidoMetalObjEntry *entry = [KidoMetalObjEntry new];
  entry.handle = h;
  entry.clientId = req.client_id;
  entry.obj = lib;
  entry.journal = libJournal;
  self.libraries[@(h)] = entry;
  [[KidoMetalPipelineCache sharedCache] storeLibrary:lib forDevice:dev journal:libJournal];
  if (_tracer) {
    kmtl_tracer_record_compile(_tracer, "CREATE_LIBRARY_DATA", "load_library_metallib",
                               NULL, req.client_id, h, 0, (uint64_t)payload.length, 0,
                               compileStartNs, kmtl_trace_now_ns(), true, NULL);
  }
  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = h;
  NSData *fnData = encodeFunctionNames(lib, maxExtraBytesForElem(elem));
  replyElemNow(elem, resp, fnData.bytes, (uint32_t)fnData.length);
}

- (void)handleCreateFunction:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  KidoMetalClientState *cs = self.clients[@(req.client_id)];
  KidoMetalObjEntry *libEntry = self.libraries[@(req.handle)];
  if (!cs || !libEntry || libEntry.clientId != req.client_id) {
    replyErrorNow(elem, KMTL_ERR_NOENT, @"unknown library handle");
    return;
  }
  if (self->_quotas.max_fns_client > 0 &&
      [self countForClient:req.client_id inTable:self.functions] + cs.pendingFunctions >= self->_quotas.max_fns_client) {
    replyErrorNow(elem, KMTL_ERR_NOMEM, @"function limit reached");
    return;
  }
  NSUInteger avail = elem.readBuffersAvailableByteCount;
  if (avail < sizeof(struct kmtl_function_req) || avail > (1ULL << 20)) {
    replyErrorNow(elem, KMTL_ERR_INVAL, @"invalid function request size");
    return;
  }
  NSError *err = nil;
  NSData *payload = [elem readBytesWithExactLength:avail error:&err];
  if (!payload) {
    replyErrorNow(elem, KMTL_ERR_IO, err.localizedDescription);
    return;
  }
  const uint8_t *bytes = payload.bytes;
  struct kmtl_function_req fr;
  memcpy(&fr, bytes, sizeof(fr));
  size_t pos = sizeof(fr);
  if (fr.name_len == 0 || fr.name_len > payload.length - pos || fr.num_constants > 256) {
    replyErrorNow(elem, KMTL_ERR_INVAL, @"malformed function request");
    return;
  }
  if (memchr(bytes + pos, 0, fr.name_len) != NULL) {
    replyErrorNow(elem, KMTL_ERR_INVAL, @"NUL byte in function name");
    return;
  }
  NSString *fnName = [[NSString alloc] initWithBytes:bytes + pos length:fr.name_len encoding:NSUTF8StringEncoding];
  if (!fnName) {
    replyErrorNow(elem, KMTL_ERR_INVAL, @"function name is not valid UTF-8");
    return;
  }
  pos += fr.name_len;
  uint64_t alignedPos = alignUpU64((uint64_t)pos, 8);
  if (alignedPos == 0 || alignedPos > payload.length) {
    replyErrorNow(elem, KMTL_ERR_INVAL, @"truncated function request");
    return;
  }
  pos = (size_t)alignedPos;

  id<MTLLibrary> lib = (id<MTLLibrary>)libEntry.obj;
  KidoMetalLibJournal *parentLibJournal =
      [libEntry.journal isKindOfClass:[KidoMetalLibJournal class]] ? (KidoMetalLibJournal *)libEntry.journal : nil;
  KidoMetalFnJournal *fnJournal =
      parentLibJournal ? [[KidoMetalFnJournal alloc] initWithLibJournal:parentLibJournal payload:payload name:fnName]
                       : nil;
  id<MTLDevice> dev = self.slotGPUs[@(cs.slotId)] ?: _gpu;
  if (fr.num_constants == 0) {
    id<MTLFunction> fn = nil;
    @try {
      fn = [lib newFunctionWithName:fnName];
    } @catch (NSException *ex) {
      replyErrorNow(elem, KMTL_ERR_INVAL, ex.reason ?: @"newFunctionWithName failed");
      return;
    }
    if (!fn) {
      replyErrorNow(elem, KMTL_ERR_NOENT, [NSString stringWithFormat:@"function '%@' not found", fnName]);
      return;
    }
    uint64_t h = self.nextHandle++;
    KidoMetalObjEntry *entry = [KidoMetalObjEntry new];
    entry.handle = h;
    entry.clientId = req.client_id;
    entry.obj = fn;
    entry.journal = fnJournal;
    entry.linkedFunctions = kmtl_linked_functions_for_library(lib, fnName);
    if (_tracer) entry.debugName = fnName;
    self.functions[@(h)] = entry;
    if (dev && fnJournal) {
      [[KidoMetalPipelineCache sharedCache] storeFunction:fn forDevice:dev journal:fnJournal];
    }
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.handle = h;
    resp.arg0 = (uint64_t)fn.functionType;
    replyElemNow(elem, resp, NULL, 0);
    return;
  }

  if (self->_quotas.max_active_compiles > 0 && self.activeCompiles >= self->_quotas.max_active_compiles) {
    replyErrorNow(elem, KMTL_ERR_NOMEM, @"too many concurrent compilations");
    return;
  }

  MTLFunctionConstantValues *vals = [MTLFunctionConstantValues new];
  for (uint32_t i = 0; i < fr.num_constants; i++) {
    if (pos + sizeof(struct kmtl_func_const) > payload.length) {
      replyErrorNow(elem, KMTL_ERR_INVAL, @"truncated function constant");
      return;
    }
    struct kmtl_func_const fc;
    memcpy(&fc, bytes + pos, sizeof(fc));
    pos += sizeof(fc);
    uint32_t expectedLen = kmtl_func_const_size(fc.data_type);
    if (expectedLen == 0 || expectedLen > 64 || fc.index > KMTL_MAX_FUNC_CONST_INDEX ||
        fc.value_len < expectedLen || fc.value_len > 256 || fc.value_len > payload.length - pos) {
      replyErrorNow(elem, KMTL_ERR_INVAL, @"invalid function constant type or length");
      return;
    }
    uint64_t paddedVal = alignUpU64(fc.value_len, 8);
    if (paddedVal == 0 || paddedVal > payload.length - pos) {
      replyErrorNow(elem, KMTL_ERR_INVAL, @"truncated function constant padding");
      return;
    }
    _Alignas(16) uint8_t valBuf[64] = {0};
    memcpy(valBuf, bytes + pos, expectedLen);
    @try {
      [vals setConstantValue:valBuf type:(MTLDataType)fc.data_type atIndex:(NSUInteger)fc.index];
    } @catch (NSException *ex) {
      replyErrorNow(elem, KMTL_ERR_INVAL, ex.reason ?: @"invalid function constant");
      return;
    }
    pos += (size_t)paddedVal;
  }

  uint32_t cid = req.client_id;
  uint64_t sessionToken = cs.sessionToken;
  uint64_t gen = self.deviceGeneration;
  cs.pendingFunctions++;
  self.activeCompiles++;
  KidoMetalPendingElem *pe = [self trackPendingElem:elem clientId:cid sessionToken:sessionToken];

  @try {
    [lib newFunctionWithName:fnName
              constantValues:vals
           completionHandler:^(id<MTLFunction> _Nullable fn, NSError *_Nullable fnErr) {
             dispatch_async(self.deviceQueue, ^{
               if (cs.pendingFunctions > 0) cs.pendingFunctions--;
               if (self.activeCompiles > 0) self.activeCompiles--;
               if (![self isSessionValid:cid token:sessionToken generation:gen]) {
                 [self failPendingElem:pe status:KMTL_ERR_IO message:@"client closed"];
                 return;
               }
               if (!fn) {
                 [self failPendingElem:pe
                                status:KMTL_ERR_COMPILE
                               message:fnErr.localizedDescription ?: @"newFunctionWithName:constantValues failed"];
                 return;
               }
               uint64_t h = self.nextHandle++;
               KidoMetalObjEntry *entry = [KidoMetalObjEntry new];
               entry.handle = h;
               entry.clientId = cid;
               entry.obj = fn;
               entry.journal = fnJournal;
               entry.linkedFunctions = kmtl_linked_functions_for_library(lib, fnName);
               if (self->_tracer) entry.debugName = fnName;
               self.functions[@(h)] = entry;
               if (dev && fnJournal) {
                 [[KidoMetalPipelineCache sharedCache] storeFunction:fn forDevice:dev journal:fnJournal];
               }
               struct kmtl_resp_hdr resp = {0};
               resp.status = KMTL_OK;
               resp.handle = h;
               resp.arg0 = (uint64_t)fn.functionType;
               [self completePendingElem:pe resp:resp extra:NULL extraLen:0];
             });
           }];
  } @catch (NSException *ex) {
    if (cs.pendingFunctions > 0) cs.pendingFunctions--;
    if (self.activeCompiles > 0) self.activeCompiles--;
    [self failPendingElem:pe status:KMTL_ERR_INVAL message:ex.reason ?: @"function specialization threw exception"];
  }
}

- (void)handleCreateComputePipeline:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  KidoMetalClientState *cs = self.clients[@(req.client_id)];
  KidoMetalObjEntry *fnEntry = self.functions[@(req.handle)];
  if (!cs || !fnEntry || fnEntry.clientId != req.client_id) {
    replyErrorNow(elem, KMTL_ERR_NOENT, @"unknown function handle");
    return;
  }
  if (self->_quotas.max_psos_client > 0 &&
      [self countForClient:req.client_id inTable:self.pipelines] + cs.pendingPipelines >= self->_quotas.max_psos_client) {
    replyErrorNow(elem, KMTL_ERR_NOMEM, @"pipeline limit reached");
    return;
  }
  if (self->_quotas.max_active_compiles > 0 && self.activeCompiles >= self->_quotas.max_active_compiles) {
    replyErrorNow(elem, KMTL_ERR_NOMEM, @"too many concurrent compilations");
    return;
  }
  id<MTLFunction> fn = (id<MTLFunction>)fnEntry.obj;
  if (fn.functionType != MTLFunctionTypeKernel) {
    replyErrorNow(elem, KMTL_ERR_INVAL, @"function is not a compute kernel");
    return;
  }
  id<MTLDevice> dev = self.slotGPUs[@(cs.slotId)] ?: _gpu;
  if (!dev) {
    replyErrorNow(elem, KMTL_ERR_DEV_REMOVED, @"GPU device unavailable");
    return;
  }
  NSUInteger maxTG = dev.maxThreadsPerThreadgroup.width ?: 1024;
  if (req.arg0 > maxTG) {
    replyErrorNow(elem, KMTL_ERR_INVAL, @"maxTotalThreadsPerThreadgroup exceeds device limit");
    return;
  }

  MTLComputePipelineDescriptor *desc = [MTLComputePipelineDescriptor new];
  desc.computeFunction = fn;
  if (fnEntry.linkedFunctions) desc.linkedFunctions = fnEntry.linkedFunctions;
  if (req.arg0 > 0) desc.maxTotalThreadsPerThreadgroup = (NSUInteger)req.arg0;
  if (req.arg1 & 1ULL) desc.threadGroupSizeIsMultipleOfThreadExecutionWidth = YES;

  uint32_t cid = req.client_id;
  uint64_t sessionToken = cs.sessionToken;
  uint64_t gen = self.deviceGeneration;
  uint64_t fnHandle = req.handle;
  KidoMetalFnJournal *parentFnJournal =
      [fnEntry.journal isKindOfClass:[KidoMetalFnJournal class]] ? (KidoMetalFnJournal *)fnEntry.journal : nil;
  KidoMetalComputePSOJournal *psoJournal =
      parentFnJournal ? [[KidoMetalComputePSOJournal alloc] initWithFnJournal:parentFnJournal
                                                                        maxTG:req.arg0
                                                                        flags:req.arg1]
                      : nil;
  NSString *fnName = _tracer ? (fnEntry.debugName ?: fn.name) : nil;
  uint64_t compileStartNs = _tracer ? kmtl_trace_now_ns() : 0;
  NSArray<id<MTLBinaryArchive>> *binArchs = [[KidoMetalPipelineCache sharedCache] binaryArchivesForDevice:dev];
  if (binArchs.count > 0) {
    desc.binaryArchives = binArchs;
    id<MTLComputePipelineState> hitPSO = nil;
    @try {
      hitPSO = [dev newComputePipelineStateWithDescriptor:desc
                                                  options:MTLPipelineOptionFailOnBinaryArchiveMiss
                                               reflection:nil
                                                    error:nil];
    } @catch (NSException *ex) {
      (void)ex;
    }
    if (hitPSO) {
      uint64_t h = self.nextHandle++;
      KidoMetalObjEntry *entry = [KidoMetalObjEntry new];
      entry.handle = h;
      entry.clientId = cid;
      entry.obj = hitPSO;
      entry.journal = psoJournal;
      if (_tracer) {
        entry.debugName = fnName;
        char evName[160];
        if (fnName.length > 0) {
          snprintf(evName, sizeof(evName), "compile_pipeline:%s", fnName.UTF8String);
        } else {
          snprintf(evName, sizeof(evName), "compile_pipeline");
        }
        kmtl_tracer_record_compile(_tracer, "CREATE_COMPUTE_PIPELINE",
                                   evName, fnName.UTF8String, cid, h, fnHandle,
                                   0, 0, compileStartNs, kmtl_trace_now_ns(),
                                   true, NULL);
      }
      self.pipelines[@(h)] = entry;
      kmtl_gfx_register_pipeline(&_gfx, h, cid, entry, hitPSO);
      if (psoJournal) {
        [[KidoMetalPipelineCache sharedCache] storeComputePSO:hitPSO forDevice:dev journal:psoJournal];
      }
      struct kmtl_resp_hdr resp = {0};
      resp.status = KMTL_OK;
      resp.handle = h;
      resp.arg0 = ((uint64_t)hitPSO.maxTotalThreadsPerThreadgroup & 0xFFFFFFFFULL) |
                  (((uint64_t)hitPSO.threadExecutionWidth & 0xFFFFFFFFULL) << 32);
      resp.arg1 = (uint64_t)hitPSO.staticThreadgroupMemoryLength;
      kmtl_reply_elem_now(elem, resp, NULL, 0);
      return;
    }
  }
  MTLComputePipelineDescriptor *archiveDesc =
      [[KidoMetalPipelineCache sharedCache] binaryArchiveForDevice:dev] ? [desc copy] : nil;

  cs.pendingPipelines++;
  self.activeCompiles++;
  KidoMetalPendingElem *pe = [self trackPendingElem:elem clientId:cid sessionToken:sessionToken];

  @try {
    [dev newComputePipelineStateWithDescriptor:desc
                                        options:MTLPipelineOptionNone
                              completionHandler:^(id<MTLComputePipelineState> _Nullable pso,
                                                  MTLComputePipelineReflection *_Nullable refl,
                                                  NSError *_Nullable psoErr) {
                                (void)refl;
                                dispatch_async(self.deviceQueue, ^{
                                  if (cs.pendingPipelines > 0) cs.pendingPipelines--;
                                  if (self.activeCompiles > 0) self.activeCompiles--;
                                  if (![self isSessionValid:cid token:sessionToken generation:gen]) {
                                    [self failPendingElem:pe status:KMTL_ERR_IO message:@"client closed"];
                                    return;
                                  }
                                  if (!pso) {
                                    NSString *msg = psoErr.localizedDescription ?: @"pipeline failed";
                                    if (self->_tracer) {
                                      char evName[160];
                                      if (fnName.length > 0) {
                                        snprintf(evName, sizeof(evName), "compile_pipeline:%s", fnName.UTF8String);
                                      } else {
                                        snprintf(evName, sizeof(evName), "compile_pipeline");
                                      }
                                      kmtl_tracer_record_compile(self->_tracer, "CREATE_COMPUTE_PIPELINE",
                                                                 evName, fnName.UTF8String, cid, 0, fnHandle,
                                                                 0, 0, compileStartNs, kmtl_trace_now_ns(),
                                                                 false, msg.UTF8String);
                                    }
                                    [self failPendingElem:pe status:KMTL_ERR_COMPILE message:msg];
                                    return;
                                  }
                                  uint64_t h = self.nextHandle++;
                                  KidoMetalObjEntry *entry = [KidoMetalObjEntry new];
                                  entry.handle = h;
                                  entry.clientId = cid;
                                  entry.obj = pso;
                                  entry.journal = psoJournal;
                                  if (self->_tracer) {
                                    entry.debugName = fnName;
                                    char evName[160];
                                    if (fnName.length > 0) {
                                      snprintf(evName, sizeof(evName), "compile_pipeline:%s", fnName.UTF8String);
                                    } else {
                                      snprintf(evName, sizeof(evName), "compile_pipeline");
                                    }
                                    kmtl_tracer_record_compile(self->_tracer, "CREATE_COMPUTE_PIPELINE",
                                                               evName, fnName.UTF8String, cid, h, fnHandle,
                                                               0, 0, compileStartNs, kmtl_trace_now_ns(),
                                                               true, NULL);
                                  }
                                  self.pipelines[@(h)] = entry;
                                  kmtl_gfx_register_pipeline(&self->_gfx, h, cid, entry, pso);
                                  if (psoJournal) {
                                    [[KidoMetalPipelineCache sharedCache] storeComputePSO:pso forDevice:dev journal:psoJournal];
                                  }
                                  if (archiveDesc) {
                                    [[KidoMetalPipelineCache sharedCache] recordComputeDescriptor:archiveDesc forDevice:dev];
                                  }

                                  struct kmtl_resp_hdr resp = {0};
                                  resp.status = KMTL_OK;
                                  resp.handle = h;
                                  resp.arg0 = ((uint64_t)pso.maxTotalThreadsPerThreadgroup & 0xFFFFFFFFULL) |
                                              (((uint64_t)pso.threadExecutionWidth & 0xFFFFFFFFULL) << 32);
                                  resp.arg1 = (uint64_t)pso.staticThreadgroupMemoryLength;
                                  [self completePendingElem:pe resp:resp extra:NULL extraLen:0];
                                });
                              }];
  } @catch (NSException *ex) {
    if (cs.pendingPipelines > 0) cs.pendingPipelines--;
    if (self.activeCompiles > 0) self.activeCompiles--;
    NSString *msg = ex.reason ?: @"pipeline descriptor invalid";
    if (_tracer) {
      char evName[160];
      if (fnName.length > 0) {
        snprintf(evName, sizeof(evName), "compile_pipeline:%s", fnName.UTF8String);
      } else {
        snprintf(evName, sizeof(evName), "compile_pipeline");
      }
      kmtl_tracer_record_compile(_tracer, "CREATE_COMPUTE_PIPELINE", evName, fnName.UTF8String,
                                 cid, 0, fnHandle, 0, 0, compileStartNs, kmtl_trace_now_ns(),
                                 false, msg.UTF8String);
    }
    [self failPendingElem:pe status:KMTL_ERR_INVAL message:msg];
  }
}

#pragma mark - Batched Command Buffer Execution

static BOOL validateThreadgroupDims(id<MTLDevice> gpu,
                                    id<MTLComputePipelineState> pso,
                                    uint64_t tx,
                                    uint64_t ty,
                                    uint64_t tz) {
  MTLSize mt = gpu.maxThreadsPerThreadgroup;
  if (tx == 0 || ty == 0 || tz == 0) return NO;
  if (tx > mt.width || ty > mt.height || tz > mt.depth) return NO;
  uint64_t xy = tx * ty;
  uint64_t maxTotal = (uint64_t)pso.maxTotalThreadsPerThreadgroup;
  if (maxTotal == 0) maxTotal = 1024;
  if (xy > maxTotal || tz > maxTotal / xy) return NO;
  return YES;
}

- (void)handleCommitCommandBuffer:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  kmtl_handle_entry_t *ce = kmtl_ht_find(&self->_gfx.fast_clients, req.client_id);
  kmtl_handle_entry_t *qe = kmtl_ht_find(&self->_gfx.fast_queues, req.handle);
  KidoMetalClientState *cs = (ce && ce->obj) ? (__bridge KidoMetalClientState *)ce->obj : nil;
  KidoMetalQueueState *qs =
      (qe && qe->client_id == req.client_id && qe->obj) ? (__bridge KidoMetalQueueState *)qe->obj : nil;
  if (!cs || !qs) {
    replyErrorNow(elem, KMTL_ERR_NOENT, @"unknown queue handle");
    return;
  }
  if (self.drainingForSnapshot) {
    replyErrorNow(elem, KMTL_ERR_BUSY, @"GPU draining for snapshot");
    return;
  }
  if ((req.arg0 & ~(KMTL_COMMIT_WAIT_COMPLETED | KMTL_COMMIT_WAIT_SCHEDULED)) != 0) {
    replyErrorNow(elem, KMTL_ERR_INVAL, @"unsupported commit flags");
    return;
  }
  if (self->_quotas.max_inflight_queue > 0 &&
      (qs->_inFlightCount >= self->_quotas.max_inflight_queue ||
       (qs.submittedSeq - qs.completedSeq) >= self->_quotas.max_inflight_queue)) {
    replyErrorNow(elem, KMTL_ERR_NOMEM, @"per-queue in-flight command buffer quota reached");
    return;
  }
  if (self->_quotas.max_inflight_global > 0 &&
      self.globalInFlightCmds >= self->_quotas.max_inflight_global) {
    replyErrorNow(elem, KMTL_ERR_NOMEM, @"global in-flight command buffer quota reached");
    return;
  }
  NSUInteger avail = elem.readBuffersAvailableByteCount;
  if (avail > KMTL_MAX_CMD_PAYLOAD) {
    replyErrorNow(elem, KMTL_ERR_INVAL, @"command stream exceeds limit");
    return;
  }
  NSError *err = nil;
  uint8_t stackStream[4096];
  NSData *heapStream = nil;
  const uint8_t *bytes = NULL;
  size_t len = (size_t)avail;
  if (avail > 0) {
    if (avail <= sizeof(stackStream)) {
      if (![elem readBytesIntoBuffer:stackStream exactLength:avail error:&err]) {
        replyErrorNow(elem, KMTL_ERR_IO, err.localizedDescription);
        return;
      }
      bytes = stackStream;
    } else {
      heapStream = [elem readBytesWithExactLength:avail error:&err];
      if (!heapStream) {
        replyErrorNow(elem, KMTL_ERR_IO, err.localizedDescription);
        return;
      }
      bytes = (const uint8_t *)heapStream.bytes;
    }
  }

  id<MTLDevice> dev = cs.slotGpu ?: _gpu;
  if (!dev) {
    replyErrorNow(elem, KMTL_ERR_DEV_REMOVED, @"GPU device unavailable");
    return;
  }
  id<MTLCommandQueue> queue = qs.queue;
  id<MTLCommandBuffer> cb = [queue commandBuffer];
  if (!cb) {
    replyErrorNow(elem, KMTL_ERR_NOMEM, @"commandBuffer allocation failed");
    return;
  }

  kmtl_pin_list_t pinList = {0};
  NSMutableSet<KidoMetalBufferSlot *> *pinnedOverflow = nil;
  KidoMetalBufferSlot *boundBuffers[KMTL_MAX_BUFFER_SLOTS] = {nil};
  uint32_t tgMemLengths[KMTL_MAX_BUFFER_SLOTS] = {0};
  id<MTLComputeCommandEncoder> compEnc = nil;
  id<MTLBlitCommandEncoder> blitEnc = nil;
  id<MTLRenderCommandEncoder> renderEnc = nil;
  id<MTLAccelerationStructureCommandEncoder> accelEnc = nil;
  kmtl_gfx_enc_state_t gfxEncState = {0};
  kmtl_rt_enc_state_t rtEncState = {0};
  NSMutableDictionary<NSNumber *, KidoMetalRTBuildUpdate *> *rtBuildUpdates = nil;
  id<MTLComputePipelineState> currentPSO = nil;
  kmtl_trace_cb_t *traceCB = _tracer ? calloc(1, sizeof(*traceCB)) : NULL;
  NSString *currentPSOName = nil;
  uint64_t currentPSOHandle = 0;

  BOOL allowGraphics = cs.allowGraphics;
  BOOL allowDisplay = cs.allowDisplay;
  BOOL allowRaytracing = cs.allowRaytracing;
  kmtl_present_list_t pendingPresents = {0};

  size_t pos = 0;
  BOOL bad = NO;
  int32_t badStatus = KMTL_ERR_INVAL;
  NSString *badReason = @"invalid command record or buffer bounds";

  @autoreleasepool {
    @try {
      while (pos < len && !bad) {
        if (len - pos < sizeof(struct kmtl_cmd_hdr)) {
          bad = YES;
          break;
        }
        struct kmtl_cmd_hdr hdr;
        memcpy(&hdr, bytes + pos, sizeof(hdr));
        if (hdr.size < sizeof(hdr) || (hdr.size & 7u) != 0 || hdr.size > len - pos) {
          bad = YES;
          break;
        }

        const uint8_t *rec = bytes + pos;
        pos += hdr.size;

        switch (hdr.op) {
        case KMTL_CMD_BEGIN_COMPUTE: {
          if (compEnc || blitEnc || renderEnc || accelEnc) {
            bad = YES;
            break;
          }
          MTLDispatchType dtype = (hdr.flags == (uint16_t)MTLDispatchTypeConcurrent)
                                      ? MTLDispatchTypeConcurrent
                                      : MTLDispatchTypeSerial;
          compEnc = [cb computeCommandEncoderWithDispatchType:dtype];
          currentPSO = nil;
          currentPSOName = nil;
          currentPSOHandle = 0;
          for (uint32_t i = 0; i < KMTL_MAX_BUFFER_SLOTS; i++) {
            boundBuffers[i] = nil;
            tgMemLengths[i] = 0;
          }
          if (!compEnc) {
            bad = YES;
            badReason = @"computeCommandEncoder failed";
            break;
          }
          break;
        }

        case KMTL_CMD_BEGIN_BLIT: {
          if (compEnc || blitEnc || renderEnc || accelEnc) {
            bad = YES;
            break;
          }
          blitEnc = [cb blitCommandEncoder];
          if (!blitEnc) {
            bad = YES;
            badReason = @"blitCommandEncoder failed";
            break;
          }
          break;
        }

        case KMTL_CMD_END_ENCODER: {
          if (compEnc) {
            [compEnc endEncoding];
            compEnc = nil;
            currentPSO = nil;
            currentPSOName = nil;
            currentPSOHandle = 0;
            for (uint32_t i = 0; i < KMTL_MAX_BUFFER_SLOTS; i++) {
              boundBuffers[i] = nil;
              tgMemLengths[i] = 0;
            }
          } else if (blitEnc) {
            [blitEnc endEncoding];
            blitEnc = nil;
          } else if (renderEnc) {
            [renderEnc endEncoding];
            renderEnc = nil;
            memset(&gfxEncState, 0, sizeof(gfxEncState));
          } else if (accelEnc) {
            [accelEnc endEncoding];
            accelEnc = nil;
            rtEncState.accel_enc = nil;
          }
          break;
        }

        case KMTL_CMD_SET_PIPELINE: {
          if (!compEnc || hdr.size < sizeof(struct kmtl_cmd_set_pipeline)) {
            bad = YES;
            break;
          }
          struct kmtl_cmd_set_pipeline c;
          memcpy(&c, rec, sizeof(c));
          kmtl_handle_entry_t *pe = kmtl_ht_find(&self->_gfx.fast_pipelines, c.pso_handle);
          if (!pe || pe->client_id != req.client_id || !pe->aux1) {
            bad = YES;
            break;
          }
          currentPSO = (__bridge id<MTLComputePipelineState>)(void *)(uintptr_t)pe->aux1;
          if (traceCB && pe->obj) {
            KidoMetalObjEntry *oe = (__bridge KidoMetalObjEntry *)pe->obj;
            currentPSOName = oe.debugName;
            currentPSOHandle = c.pso_handle;
          }
          [compEnc setComputePipelineState:currentPSO];
          break;
        }

        case KMTL_CMD_SET_BUFFER: {
          if (!compEnc || hdr.size < sizeof(struct kmtl_cmd_set_buffer)) {
            bad = YES;
            break;
          }
          struct kmtl_cmd_set_buffer c;
          memcpy(&c, rec, sizeof(c));
          if (c.index >= KMTL_MAX_BUFFER_SLOTS) {
            bad = YES;
            break;
          }
          if (c.buf_handle == 0) {
            boundBuffers[c.index] = nil;
            [compEnc setBuffer:nil offset:0 atIndex:c.index];
          } else {
            kmtl_handle_entry_t *be = kmtl_ht_find(&self->_gfx.fast_buffers, c.buf_handle);
            KidoMetalBufferSlot *slot = (be && be->client_id == req.client_id && be->obj)
                                            ? (__bridge KidoMetalBufferSlot *)be->obj
                                            : nil;
            if (!slot || slot.destroyed || c.offset > be->aux0) {
              bad = YES;
              break;
            }
            boundBuffers[c.index] = slot;
            [compEnc setBuffer:(__bridge id<MTLBuffer>)(void *)(uintptr_t)be->aux1
                        offset:(NSUInteger)c.offset
                       atIndex:c.index];
            kmtl_pin_buffer(&pinList, &pinnedOverflow, slot);
          }
          break;
        }

        case KMTL_CMD_SET_BUFFER_OFFSET: {
          if (!compEnc || hdr.size < sizeof(struct kmtl_cmd_set_buffer_offset)) {
            bad = YES;
            break;
          }
          struct kmtl_cmd_set_buffer_offset c;
          memcpy(&c, rec, sizeof(c));
          if (c.index >= KMTL_MAX_BUFFER_SLOTS) {
            bad = YES;
            break;
          }
          KidoMetalBufferSlot *bound = boundBuffers[c.index];
          if (!bound || bound.destroyed || c.offset > bound.alignedLen) {
            bad = YES;
            break;
          }
          [compEnc setBufferOffset:(NSUInteger)c.offset atIndex:c.index];
          break;
        }

        case KMTL_CMD_SET_BYTES: {
          if (!compEnc || hdr.size < sizeof(struct kmtl_cmd_set_bytes)) {
            bad = YES;
            break;
          }
          struct kmtl_cmd_set_bytes c;
          memcpy(&c, rec, sizeof(c));
          if (c.index >= KMTL_MAX_BUFFER_SLOTS || c.length == 0 || c.length > KMTL_MAX_SET_BYTES ||
              sizeof(c) + c.length > hdr.size) {
            bad = YES;
            break;
          }
          boundBuffers[c.index] = nil;
          [compEnc setBytes:rec + sizeof(c) length:c.length atIndex:c.index];
          break;
        }

        case KMTL_CMD_SET_TG_MEM: {
          if (!compEnc || hdr.size < sizeof(struct kmtl_cmd_set_tg_mem)) {
            bad = YES;
            break;
          }
          struct kmtl_cmd_set_tg_mem c;
          memcpy(&c, rec, sizeof(c));
          uint64_t alignedTg = alignUpU64((uint64_t)c.length, 16ULL);
          if (c.index >= KMTL_MAX_BUFFER_SLOTS ||
              (c.length > 0u && alignedTg == 0ULL) ||
              alignedTg > dev.maxThreadgroupMemoryLength) {
            bad = YES;
            break;
          }
          uint64_t totalTg = 0;
          for (uint32_t i = 0; i < KMTL_MAX_BUFFER_SLOTS; i++) {
            uint64_t slotLen = (i == c.index) ? alignedTg : tgMemLengths[i];
            if (totalTg > UINT64_MAX - slotLen) {
              bad = YES;
              break;
            }
            totalTg += slotLen;
          }
          if (bad || totalTg > dev.maxThreadgroupMemoryLength) {
            bad = YES;
            break;
          }
          tgMemLengths[c.index] = (uint32_t)alignedTg;
          [compEnc setThreadgroupMemoryLength:(NSUInteger)alignedTg atIndex:c.index];
          break;
        }

        case KMTL_CMD_DISPATCH_THREADGROUPS: {
          if (!compEnc || !currentPSO || hdr.size < sizeof(struct kmtl_cmd_dispatch)) {
            bad = YES;
            break;
          }
          struct kmtl_cmd_dispatch c;
          memcpy(&c, rec, sizeof(c));
          if (c.gx == 0 || c.gy == 0 || c.gz == 0 ||
              c.gx > UINT32_MAX || c.gy > UINT32_MAX || c.gz > UINT32_MAX ||
              !validateThreadgroupDims(dev, currentPSO, c.tx, c.ty, c.tz)) {
            bad = YES;
            break;
          }
          [compEnc dispatchThreadgroups:MTLSizeMake((NSUInteger)c.gx, (NSUInteger)c.gy, (NSUInteger)c.gz)
                  threadsPerThreadgroup:MTLSizeMake((NSUInteger)c.tx, (NSUInteger)c.ty, (NSUInteger)c.tz)];
          if (traceCB) {
            if (traceCB->recorded_dispatches < KMTL_TRACE_MAX_DISPATCHES) {
              kmtl_trace_dispatch_t *d = &traceCB->dispatches[traceCB->recorded_dispatches++];
              if (currentPSOName.length > 0) {
                strlcpy(d->kernel, currentPSOName.UTF8String, sizeof(d->kernel));
              } else {
                snprintf(d->kernel, sizeof(d->kernel), "pipeline_%llu", (unsigned long long)currentPSOHandle);
              }
              d->mode = KMTL_DISPATCH_THREADGROUPS;
              d->gx = c.gx;
              d->gy = c.gy;
              d->gz = c.gz;
              d->tx = c.tx;
              d->ty = c.ty;
              d->tz = c.tz;
              uint64_t tgTotal = 0;
              for (uint32_t i = 0; i < KMTL_MAX_BUFFER_SLOTS; i++) tgTotal += tgMemLengths[i];
              d->tg_mem_bytes = tgTotal;
            }
            traceCB->dispatch_count++;
          }
          break;
        }

        case KMTL_CMD_DISPATCH_THREADS: {
          if (!compEnc || !currentPSO || hdr.size < sizeof(struct kmtl_cmd_dispatch)) {
            bad = YES;
            break;
          }
          struct kmtl_cmd_dispatch c;
          memcpy(&c, rec, sizeof(c));
          if (c.gx == 0 || c.gy == 0 || c.gz == 0 ||
              c.gx > UINT32_MAX || c.gy > UINT32_MAX || c.gz > UINT32_MAX ||
              !validateThreadgroupDims(dev, currentPSO, c.tx, c.ty, c.tz)) {
            bad = YES;
            break;
          }
          [compEnc dispatchThreads:MTLSizeMake((NSUInteger)c.gx, (NSUInteger)c.gy, (NSUInteger)c.gz)
             threadsPerThreadgroup:MTLSizeMake((NSUInteger)c.tx, (NSUInteger)c.ty, (NSUInteger)c.tz)];
          if (traceCB) {
            if (traceCB->recorded_dispatches < KMTL_TRACE_MAX_DISPATCHES) {
              kmtl_trace_dispatch_t *d = &traceCB->dispatches[traceCB->recorded_dispatches++];
              if (currentPSOName.length > 0) {
                strlcpy(d->kernel, currentPSOName.UTF8String, sizeof(d->kernel));
              } else {
                snprintf(d->kernel, sizeof(d->kernel), "pipeline_%llu", (unsigned long long)currentPSOHandle);
              }
              d->mode = KMTL_DISPATCH_THREADS;
              d->gx = c.gx;
              d->gy = c.gy;
              d->gz = c.gz;
              d->tx = c.tx;
              d->ty = c.ty;
              d->tz = c.tz;
              uint64_t tgTotal = 0;
              for (uint32_t i = 0; i < KMTL_MAX_BUFFER_SLOTS; i++) tgTotal += tgMemLengths[i];
              d->tg_mem_bytes = tgTotal;
            }
            traceCB->dispatch_count++;
          }
          break;
        }

        case KMTL_CMD_DISPATCH_INDIRECT: {
          if (!compEnc || !currentPSO || hdr.size < sizeof(struct kmtl_cmd_dispatch_indirect)) {
            bad = YES;
            break;
          }
          struct kmtl_cmd_dispatch_indirect c;
          memcpy(&c, rec, sizeof(c));
          kmtl_handle_entry_t *be = kmtl_ht_find(&self->_gfx.fast_buffers, c.buf_handle);
          KidoMetalBufferSlot *slot = (be && be->client_id == req.client_id && be->obj)
                                          ? (__bridge KidoMetalBufferSlot *)be->obj
                                          : nil;
          if (!slot || slot.destroyed || (c.offset & 3ULL) != 0 ||
              c.offset > be->aux0 || be->aux0 - c.offset < 12 ||
              !validateThreadgroupDims(dev, currentPSO, c.tx, c.ty, c.tz)) {
            bad = YES;
            break;
          }
          [compEnc dispatchThreadgroupsWithIndirectBuffer:(__bridge id<MTLBuffer>)(void *)(uintptr_t)be->aux1
                                     indirectBufferOffset:(NSUInteger)c.offset
                                    threadsPerThreadgroup:MTLSizeMake((NSUInteger)c.tx, (NSUInteger)c.ty, (NSUInteger)c.tz)];
          kmtl_pin_buffer_ro(&pinList, &pinnedOverflow, slot);
          if (traceCB) {
            if (traceCB->recorded_dispatches < KMTL_TRACE_MAX_DISPATCHES) {
              kmtl_trace_dispatch_t *d = &traceCB->dispatches[traceCB->recorded_dispatches++];
              if (currentPSOName.length > 0) {
                strlcpy(d->kernel, currentPSOName.UTF8String, sizeof(d->kernel));
              } else {
                snprintf(d->kernel, sizeof(d->kernel), "pipeline_%llu", (unsigned long long)currentPSOHandle);
              }
              d->mode = KMTL_DISPATCH_INDIRECT;
              d->gx = 0;
              d->gy = 0;
              d->gz = 0;
              d->tx = c.tx;
              d->ty = c.ty;
              d->tz = c.tz;
              uint64_t tgTotal = 0;
              for (uint32_t i = 0; i < KMTL_MAX_BUFFER_SLOTS; i++) tgTotal += tgMemLengths[i];
              d->tg_mem_bytes = tgTotal;
            }
            traceCB->dispatch_count++;
          }
          break;
        }

        case KMTL_CMD_MEMORY_BARRIER: {
          if (!compEnc || hdr.size < sizeof(struct kmtl_cmd_barrier)) {
            bad = YES;
            break;
          }
          struct kmtl_cmd_barrier c;
          memcpy(&c, rec, sizeof(c));
          uint32_t allowed = (uint32_t)(MTLBarrierScopeBuffers | MTLBarrierScopeTextures);
          if (c.scope == 0 || (c.scope & ~allowed) != 0) {
            bad = YES;
            break;
          }
          [compEnc memoryBarrierWithScope:(MTLBarrierScope)c.scope];
          break;
        }

        case KMTL_CMD_BLIT_COPY_BUFFER: {
          if (!blitEnc || hdr.size < sizeof(struct kmtl_cmd_blit_copy)) {
            bad = YES;
            break;
          }
          struct kmtl_cmd_blit_copy c;
          memcpy(&c, rec, sizeof(c));
          kmtl_handle_entry_t *se = kmtl_ht_find(&self->_gfx.fast_buffers, c.src_handle);
          kmtl_handle_entry_t *de = kmtl_ht_find(&self->_gfx.fast_buffers, c.dst_handle);
          KidoMetalBufferSlot *src = (se && se->client_id == req.client_id && se->obj)
                                         ? (__bridge KidoMetalBufferSlot *)se->obj
                                         : nil;
          KidoMetalBufferSlot *dst = (de && de->client_id == req.client_id && de->obj)
                                         ? (__bridge KidoMetalBufferSlot *)de->obj
                                         : nil;
          if (!src || !dst || src.destroyed || dst.destroyed || c.src_offset > se->aux0 || c.dst_offset > de->aux0 ||
              c.size > se->aux0 - c.src_offset || c.size > de->aux0 - c.dst_offset) {
            bad = YES;
            break;
          }
          if (c.size > 0) {
            [blitEnc copyFromBuffer:(__bridge id<MTLBuffer>)(void *)(uintptr_t)se->aux1
                       sourceOffset:(NSUInteger)c.src_offset
                           toBuffer:(__bridge id<MTLBuffer>)(void *)(uintptr_t)de->aux1
                  destinationOffset:(NSUInteger)c.dst_offset
                               size:(NSUInteger)c.size];
            kmtl_pin_buffer_ro(&pinList, &pinnedOverflow, src);
            kmtl_pin_buffer(&pinList, &pinnedOverflow, dst);
            if (traceCB) traceCB->blit_count++;
          }
          break;
        }

        case KMTL_CMD_BLIT_FILL_BUFFER: {
          if (!blitEnc || hdr.size < sizeof(struct kmtl_cmd_blit_fill)) {
            bad = YES;
            break;
          }
          struct kmtl_cmd_blit_fill c;
          memcpy(&c, rec, sizeof(c));
          kmtl_handle_entry_t *de = kmtl_ht_find(&self->_gfx.fast_buffers, c.dst_handle);
          KidoMetalBufferSlot *dst = (de && de->client_id == req.client_id && de->obj)
                                         ? (__bridge KidoMetalBufferSlot *)de->obj
                                         : nil;
          if (!dst || dst.destroyed || c.offset > de->aux0 || c.size > de->aux0 - c.offset) {
            bad = YES;
            break;
          }
          if (c.size > 0) {
            [blitEnc fillBuffer:(__bridge id<MTLBuffer>)(void *)(uintptr_t)de->aux1
                          range:NSMakeRange((NSUInteger)c.offset, (NSUInteger)c.size)
                          value:c.value];
            kmtl_pin_buffer(&pinList, &pinnedOverflow, dst);
            if (traceCB) traceCB->blit_count++;
          }
          break;
        }

        case KMTL_CMD_PRESENT_DRAWABLE: {
          if (!allowDisplay) {
            bad = YES;
            badStatus = KMTL_ERR_UNSUPP;
            badReason = @"display presentation disabled on GPU slot";
            break;
          }
          if (hdr.size < sizeof(struct kmtl_cmd_present_drawable)) {
            bad = YES;
            badReason = @"invalid presentDrawable command";
            break;
          }
          struct kmtl_cmd_present_drawable c;
          memcpy(&c, rec, sizeof(c));
          BOOL dup = NO;
          const kmtl_pending_present_t *items = kmtl_present_list_items(&pendingPresents);
          for (size_t pi = 0; pi < pendingPresents.count; pi++) {
            if (items[pi].surface_handle == c.surface_handle &&
                items[pi].drawable_id == c.drawable_id) {
              dup = YES;
              break;
            }
          }
          if (dup) {
            bad = YES;
            badReason = @"duplicate presentDrawable in same command buffer";
            break;
          }
          if (![self validatePresentCommand:c
                                   clientId:req.client_id
                                  badStatus:&badStatus
                                  badReason:&badReason]) {
            bad = YES;
            break;
          }
          kmtl_pending_present_t pitem = {
            .surface_handle = c.surface_handle,
            .drawable_id = c.drawable_id,
            .flags = c.flags,
            .target_time_ns = c.target_time_ns,
            .min_duration_ns = c.min_duration_ns,
          };
          if (!kmtl_present_list_push(&pendingPresents, pitem)) {
            bad = YES;
            badStatus = KMTL_ERR_NOMEM;
            badReason = @"out of memory tracking presentDrawable commands";
            break;
          }
          break;
        }

        default:
          if (kmtl_is_raytracing_cmd_op(hdr.op)) {
            if (![self execRaytracingCommand:hdr
                                      record:rec
                                    clientId:req.client_id
                                      device:dev
                             allowRaytracing:allowRaytracing
                               commandBuffer:cb
                              computeEncoder:compEnc
                                 blitEncoder:blitEnc
                               renderEncoder:renderEnc
                                boundBuffers:boundBuffers
                                    accelEnc:&accelEnc
                                     rtState:&rtEncState
                              pendingUpdates:&rtBuildUpdates
                                        pins:&pinList
                                    overflow:&pinnedOverflow
                                   badStatus:&badStatus
                                   badReason:&badReason]) {
              bad = YES;
            }
            break;
          }
          if (accelEnc && hdr.op == KMTL_CMD_BEGIN_RENDER_PASS) {
            bad = YES;
            badReason = @"cannot begin render pass while acceleration structure encoder is active";
            break;
          }
          if (!allowGraphics && kmtl_is_graphics_cmd_op(hdr.op)) {
            bad = YES;
            badStatus = KMTL_ERR_UNSUPP;
            badReason = @"graphics commands disabled on compute-only GPU slot";
            break;
          }
          if (![self execGraphicsCommand:hdr
                                  record:rec
                                clientId:req.client_id
                           commandBuffer:cb
                          computeEncoder:compEnc
                             blitEncoder:blitEnc
                           renderEncoder:&renderEnc
                                encState:&gfxEncState
                                    pins:&pinList
                                overflow:&pinnedOverflow
                                 traceCB:traceCB
                               badReason:&badReason]) {
            bad = YES;
          }
          break;
        }
      }

      if (compEnc) [compEnc endEncoding];
      if (blitEnc) [blitEnc endEncoding];
      if (renderEnc) [renderEnc endEncoding];
      if (accelEnc) [accelEnc endEncoding];
    } @catch (NSException *ex) {
      if (compEnc) @try { [compEnc endEncoding]; } @catch (NSException *_) {}
      if (blitEnc) @try { [blitEnc endEncoding]; } @catch (NSException *_) {}
      if (renderEnc) @try { [renderEnc endEncoding]; } @catch (NSException *_) {}
      if (accelEnc) @try { [accelEnc endEncoding]; } @catch (NSException *_) {}
      bad = YES;
      badReason = ex.reason ?: @"Metal encoder rejected command stream";
    }
  }

  if (bad) {
    kmtl_present_list_destroy(&pendingPresents);
    free(traceCB);
    replyErrorNow(elem, badStatus, badReason);
    return;
  }

  /* Ensure hybrid completion trackers can absorb this sequence before mutating queue state. */
  uint64_t nextSeqCheck = qs.submittedSeq + 1ULL;
  bool devTrackerOk = kmtl_done_ensure_cap(&qs->_devDone, qs.completedSeq, nextSeqCheck);
  os_unfair_lock_lock(&qs->_completionLock);
  bool fastTrackerOk = devTrackerOk && kmtl_done_ensure_cap(&qs->_fastDone, qs->_fastCompletedSeq, nextSeqCheck);
  os_unfair_lock_unlock(&qs->_completionLock);
  if (!fastTrackerOk) {
    kmtl_present_list_destroy(&pendingPresents);
    free(traceCB);
    replyErrorNow(elem, KMTL_ERR_NOMEM, @"completion tracker allocation failed");
    return;
  }

  [self commitRaytracingBuildUpdates:rtBuildUpdates];

  if (pendingPresents.count > 0) {
    [self dispatchPendingPresents:kmtl_present_list_items(&pendingPresents)
                            count:pendingPresents.count
                         clientId:req.client_id
                      clientState:cs
                    commandBuffer:cb];
  }
  kmtl_present_list_destroy(&pendingPresents);

  // Pin every unique referenced buffer across GPU execution to prevent use-after-unmap.
  // Fast inline capture for <= 4 buffers avoids NSMutableArray allocation on every commit.
  KidoMetalBufferSlot *pin0 = nil;
  KidoMetalBufferSlot *pin1 = nil;
  KidoMetalBufferSlot *pin2 = nil;
  KidoMetalBufferSlot *pin3 = nil;
  NSMutableArray<KidoMetalBufferSlot *> *pinnedBuffers = nil;
  size_t totalPinned = pinList.stack_count + pinnedOverflow.count;
  if (totalPinned > 0) {
    if (pinList.stack_count <= 4 && !pinnedOverflow) {
      for (size_t i = 0; i < pinList.stack_count; i++) {
        KidoMetalBufferSlot *slot = pinList.stack[i];
        slot.inFlightRefs++;
        if (pinList.stack_written[i]) kmtl_bump_slot_write_gen(slot);
        switch (i) {
        case 0: pin0 = slot; break;
        case 1: pin1 = slot; break;
        case 2: pin2 = slot; break;
        case 3: pin3 = slot; break;
        }
      }
    } else {
      pinnedBuffers = [NSMutableArray arrayWithCapacity:totalPinned];
      for (size_t i = 0; i < pinList.stack_count; i++) {
        KidoMetalBufferSlot *slot = pinList.stack[i];
        slot.inFlightRefs++;
        if (pinList.stack_written[i]) kmtl_bump_slot_write_gen(slot);
        [pinnedBuffers addObject:slot];
      }
      for (KidoMetalBufferSlot *slot in pinnedOverflow) {
        slot.inFlightRefs++;
        if (pinList.overflow_has_write) kmtl_bump_slot_write_gen(slot);
        [pinnedBuffers addObject:slot];
      }
    }
  }
  self.globalInFlightCmds++;
  dispatch_group_enter(_inFlightGroup);

  uint64_t seq = ++qs.submittedSeq;
  qs->_inFlightCount++;
  os_unfair_lock_lock(&qs->_completionLock);
  qs->_fastSubmittedSeq = seq;
  os_unfair_lock_unlock(&qs->_completionLock);

  if (traceCB) {
    traceCB->cb_seq = seq;
    traceCB->queue_id = req.handle;
    traceCB->client_id = req.client_id;
    traceCB->host_submit_ns = kmtl_trace_now_ns();
  }
  BOOL syncCompleted = (req.arg0 & KMTL_COMMIT_WAIT_COMPLETED) != 0;
  BOOL syncScheduled = !syncCompleted && ((req.arg0 & KMTL_COMMIT_WAIT_SCHEDULED) != 0);
  KidoMetalPendingElem *syncPE = nil;
  if (syncCompleted || syncScheduled) {
    syncPE = [self trackPendingElem:elem clientId:req.client_id sessionToken:cs.sessionToken];
    [qs.commitWaiters addObject:syncPE];
  }

  /* Strong ARC capture keeps completion page backing mapped until Metal handlers finish. */
  KidoMetalCompletionPage *compPage = qs.compPage;

  if (syncScheduled && syncPE) {
    [cb addScheduledHandler:^(id<MTLCommandBuffer> sched) {
      (void)sched;
      os_unfair_lock_lock(&qs->_completionLock);
      struct kmtl_queue_completion *cslot = qs->_compSlot;
      if (cslot) {
        uint64_t cur = __atomic_load_n(&cslot->scheduled_seq, __ATOMIC_RELAXED);
        if (seq > cur) {
          __atomic_store_n(&cslot->scheduled_seq, seq, __ATOMIC_RELEASE);
        }
      }
      os_unfair_lock_unlock(&qs->_completionLock);
      (void)compPage;
      dispatch_async(self.deviceQueue, ^{
        [qs.commitWaiters removeObject:syncPE];
        struct kmtl_resp_hdr resp = {0};
        resp.status = KMTL_OK;
        resp.arg0 = seq;
        [self completePendingElem:syncPE resp:resp extra:NULL extraLen:0];
      });
    }];
  }

  [cb addCompletedHandler:^(id<MTLCommandBuffer> done) {
    uint64_t hostDoneNs = traceCB ? kmtl_trace_now_ns() : 0;
    uint64_t startNs = secondsToNsSafe(done.GPUStartTime);
    uint64_t endNs = secondsToNsSafe(done.GPUEndTime);
    BOOL ok = (done.status == MTLCommandBufferStatusCompleted);

    /*
     * Immediately advance the lockless BAR4 completion slot directly on Metal's callback
     * thread BEFORE dispatching onto self.deviceQueue so spinning guests wake up in ~100-300 ns.
     */
    os_unfair_lock_lock(&qs->_completionLock);
    (void)kmtl_done_mark_and_advance(&qs->_fastDone, seq, &qs->_fastCompletedSeq, qs->_fastSubmittedSeq);
    if (!ok) {
      if (qs->_fastErrorSeq == 0 || seq < qs->_fastErrorSeq) {
        qs->_fastErrorSeq = seq;
      }
    }
    struct kmtl_queue_completion *cslot = qs->_compSlot;
    if (cslot) {
      if (!ok) {
        __atomic_store_n(&cslot->error_seq, qs->_fastErrorSeq, __ATOMIC_RELAXED);
        __atomic_store_n(&cslot->last_error, KMTL_ERR_GPU, __ATOMIC_RELAXED);
      }
      __atomic_store_n(&cslot->gpu_start_ns, startNs, __ATOMIC_RELAXED);
      __atomic_store_n(&cslot->gpu_end_ns, endNs, __ATOMIC_RELAXED);
      uint64_t curSched = __atomic_load_n(&cslot->scheduled_seq, __ATOMIC_RELAXED);
      if (qs->_fastCompletedSeq > curSched) {
        __atomic_store_n(&cslot->scheduled_seq, qs->_fastCompletedSeq, __ATOMIC_RELAXED);
      }
      __atomic_store_n(&cslot->completed_seq, qs->_fastCompletedSeq, __ATOMIC_RELEASE);
    }
    os_unfair_lock_unlock(&qs->_completionLock);
    (void)compPage;

    dispatch_async(self.deviceQueue, ^{
      if (pin0) {
        if (pin0.inFlightRefs > 0) pin0.inFlightRefs--;
        [self maybeReleaseBufferSlot:pin0];
      }
      if (pin1) {
        if (pin1.inFlightRefs > 0) pin1.inFlightRefs--;
        [self maybeReleaseBufferSlot:pin1];
      }
      if (pin2) {
        if (pin2.inFlightRefs > 0) pin2.inFlightRefs--;
        [self maybeReleaseBufferSlot:pin2];
      }
      if (pin3) {
        if (pin3.inFlightRefs > 0) pin3.inFlightRefs--;
        [self maybeReleaseBufferSlot:pin3];
      }
      if (pinnedBuffers) {
        for (KidoMetalBufferSlot *slot in pinnedBuffers) {
          if (slot.inFlightRefs > 0) slot.inFlightRefs--;
          [self maybeReleaseBufferSlot:slot];
        }
      }
      if (self.globalInFlightCmds > 0) self.globalInFlightCmds--;

      qs->timings[seq & 63u].seq = seq;
      qs->timings[seq & 63u].gpuStartNs = startNs;
      qs->timings[seq & 63u].gpuEndNs = endNs;
      qs.lastGpuStartNs = startNs;
      qs.lastGpuEndNs = endNs;

      NSString *errMsg = ok ? nil : (done.error.localizedDescription ?: @"GPU command buffer failed");
      if (traceCB) {
        traceCB->host_complete_ns = hostDoneNs;
        traceCB->gpu_start_ns = startNs;
        traceCB->gpu_end_ns = endNs;
        traceCB->kernel_start_ns = secondsToNsSafe(done.kernelStartTime);
        traceCB->kernel_end_ns = secondsToNsSafe(done.kernelEndTime);
        traceCB->ok = ok;
        if (!ok && errMsg.length > 0) {
          strlcpy(traceCB->error_msg, errMsg.UTF8String, sizeof(traceCB->error_msg));
        }
        if (self->_tracer) {
          kmtl_tracer_record_cb(self->_tracer, traceCB);
        }
        free(traceCB);
      }
      if (!ok) {
        kido_vmm_logf("GPU CB failed seq=%llu err=%s", (unsigned long long)seq, errMsg.UTF8String ?: "(null)");
      }
      if (!ok && !syncCompleted) {
        [self recordQueueError:qs seq:seq message:errMsg];
      }

      if (qs->_inFlightCount > 0) qs->_inFlightCount--;
      uint64_t devComp = qs.completedSeq;
      (void)kmtl_done_mark_and_advance(&qs->_devDone, seq, &devComp, qs.submittedSeq);
      qs.completedSeq = devComp;

      if (syncCompleted && syncPE) {
        [qs.commitWaiters removeObject:syncPE];
        if (ok) {
          struct kmtl_resp_hdr resp = {0};
          resp.status = KMTL_OK;
          resp.arg0 = startNs;
          resp.arg1 = endNs;
          [self completePendingElem:syncPE resp:resp extra:NULL extraLen:0];
        } else {
          [self failPendingElem:syncPE status:KMTL_ERR_GPU message:errMsg];
        }
      }

      if (qs.waiters.count > 0) {
        NSMutableArray<KidoMetalQueueWaiter *> *stillWaiting = nil;
        for (KidoMetalQueueWaiter *w in qs.waiters) {
          if (w.targetSeq <= qs.completedSeq) {
            [self replyQueueWaiterPending:w.pending queue:qs targetSeq:w.targetSeq];
          } else {
            if (!stillWaiting) stillWaiting = [NSMutableArray array];
            [stillWaiting addObject:w];
          }
        }
        if (stillWaiting) {
          [qs.waiters setArray:stillWaiting];
        } else {
          [qs.waiters removeAllObjects];
        }
      }

      dispatch_group_leave(self.inFlightGroup);
    });
  }];

  /*
   * For async commits, reply immediately before [cb commit] so the spinning guest overlaps
   * its kext return with the host Metal IOKit submission. self.deviceQueue is serial, so no
   * subsequent guest RPC can run on this device until [cb commit] finishes and returns.
   */
  if (!syncCompleted && !syncScheduled) {
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    resp.arg0 = seq;
    replyElemNow(elem, resp, NULL, 0);
  }
  if (!self.producerSyncEvent && cb.device) {
    self.producerSyncEvent = [cb.device newEvent];
  }
  if (self.producerSyncEvent && cb.device == self.producerSyncEvent.device) {
    self.producerSyncSeq += 1ULL;
    [cb encodeSignalEvent:self.producerSyncEvent value:self.producerSyncSeq];
  }
  [cb commit];
}

- (void)handleWaitQueue:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem {
  kmtl_handle_entry_t *ce = kmtl_ht_find(&self->_gfx.fast_clients, req.client_id);
  kmtl_handle_entry_t *qe = kmtl_ht_find(&self->_gfx.fast_queues, req.handle);
  KidoMetalClientState *cs = (ce && ce->obj) ? (__bridge KidoMetalClientState *)ce->obj : nil;
  KidoMetalQueueState *qs =
      (qe && qe->client_id == req.client_id && qe->obj) ? (__bridge KidoMetalQueueState *)qe->obj : nil;
  if (!cs || !qs) {
    replyErrorNow(elem, KMTL_ERR_NOENT, @"unknown queue handle");
    return;
  }
  uint64_t targetSeq = req.arg0 == 0 ? qs.submittedSeq : req.arg0;
  if (targetSeq == 0) {
    struct kmtl_resp_hdr resp = {0};
    resp.status = KMTL_OK;
    replyElemNow(elem, resp, NULL, 0);
    return;
  }
  if (targetSeq > qs.submittedSeq) {
    replyErrorNow(elem, KMTL_ERR_INVAL, @"wait sequence exceeds submitted command buffers");
    return;
  }
  if (targetSeq <= qs.completedSeq) {
    if (qs.errors.count == 0) {
      struct kmtl_resp_hdr resp = {0};
      resp.status = KMTL_OK;
      kmtl_seq_timing_t t = qs->timings[targetSeq & 63u];
      if (t.seq == targetSeq) {
        resp.arg0 = t.gpuStartNs;
        resp.arg1 = t.gpuEndNs;
      } else {
        resp.arg0 = qs.lastGpuStartNs;
        resp.arg1 = qs.lastGpuEndNs;
      }
      replyElemNow(elem, resp, NULL, 0);
      return;
    }
    KidoMetalPendingElem *pe = [self trackPendingElem:elem clientId:req.client_id sessionToken:cs.sessionToken];
    [self replyQueueWaiterPending:pe queue:qs targetSeq:targetSeq];
    return;
  }
  /* Also check lockless completion state in case Metal finished before deviceQueue drained. */
  if (qs.errors.count == 0) {
    os_unfair_lock_lock(&qs->_completionLock);
    uint64_t fastComp = qs->_fastCompletedSeq;
    uint64_t fastErr = qs->_fastErrorSeq;
    struct kmtl_queue_completion *cslot = qs->_compSlot;
    uint64_t g0 = cslot ? __atomic_load_n(&cslot->gpu_start_ns, __ATOMIC_RELAXED) : qs.lastGpuStartNs;
    uint64_t g1 = cslot ? __atomic_load_n(&cslot->gpu_end_ns, __ATOMIC_RELAXED) : qs.lastGpuEndNs;
    os_unfair_lock_unlock(&qs->_completionLock);
    if (fastErr == 0 && targetSeq <= fastComp) {
      struct kmtl_resp_hdr resp = {0};
      resp.status = KMTL_OK;
      resp.arg0 = g0;
      resp.arg1 = g1;
      replyElemNow(elem, resp, NULL, 0);
      return;
    }
  }
  if (self->_quotas.max_queue_waiters > 0 && qs.waiters.count >= self->_quotas.max_queue_waiters) {
    replyErrorNow(elem, KMTL_ERR_NOMEM, @"too many concurrent queue waiters");
    return;
  }
  KidoMetalQueueWaiter *w = [KidoMetalQueueWaiter new];
  w.targetSeq = targetSeq;
  w.pending = [self trackPendingElem:elem clientId:req.client_id sessionToken:cs.sessionToken];
  [qs.waiters addObject:w];
}

@end

#endif
