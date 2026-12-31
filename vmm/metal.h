/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#import <Foundation/Foundation.h>
#import <Virtualization/Virtualization.h>

#include "kmtl_hotplug.h"

NS_ASSUME_NONNULL_BEGIN

#define KMTL_DEF_DRAIN_MS 30000ULL

/* Optional control-plane quotas (0 = unlimited OSS default, except active compiles which auto-scale). */
typedef struct {
  uint32_t max_clients;
  uint32_t max_inflight_queue;
  uint32_t max_inflight_global;
  uint32_t max_active_compiles;
  uint32_t max_queue_waiters;
  uint32_t max_buffers_client;
  uint32_t max_libs_client;
  uint32_t max_fns_client;
  uint32_t max_psos_client;
  uint32_t max_queues_client;
  uint32_t max_tex_client;
  uint32_t max_samplers_client;
  uint32_t max_ds_client;
  uint32_t max_rpsos_client;
  uint32_t max_surfaces_client;
  uint32_t max_iosurf_client;
  uint32_t max_iosurf_global;
  uint32_t max_accel_structs_client;
} kmtl_quotas_t;

void kido_vmm_logf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
NSData *_Nullable kmtl_upgrade_synthetic_mtlb_v1_to_v2(NSData *src);

#if defined(__MAC_27_0)

@class KidoMetalDisplay;

// Configures and owns one VirtIO-Metal custom device (macOS 27+) attached to a VM.
// Supports dormant 0-device boot and runtime 0..N multi-GPU hot-attach / hot-detach.
API_AVAILABLE(macos(27.0))
@interface KidoMetalDevice : NSObject <VZCustomVirtioDeviceConfigurationDelegate, VZCustomVirtioDeviceDelegate>

/* Monotonic GPU drain timeout for checkpoint/snapshot quiesce (ms; 0 = unlimited). */
@property (atomic) uint64_t gpuDrainTimeoutMs;
/* Optional control-plane resource quotas (0 fields = unrestricted OSS default). */
@property (nonatomic) kmtl_quotas_t quotas;

- (nullable instancetype)initWithMemoryLimitBytes:(uint64_t)limitBytes
                                        tracePath:(nullable NSString *)tracePath
                                            error:(NSError **)errorOut;
- (nullable instancetype)initWithMemoryLimitBytes:(uint64_t)limitBytes
                                          dormant:(BOOL)dormant
                                        tracePath:(nullable NSString *)tracePath
                                            error:(NSError **)errorOut;
- (nullable instancetype)initWithMemoryLimitBytes:(uint64_t)limitBytes
                                          dormant:(BOOL)dormant
                                          profile:(kmtl_gpu_profile_t)profile
                                        tracePath:(nullable NSString *)tracePath
                                            error:(NSError **)errorOut;
- (nullable instancetype)initWithMemoryLimitBytes:(uint64_t)limitBytes
                                          dormant:(BOOL)dormant
                                          profile:(kmtl_gpu_profile_t)profile
                                          display:(nullable KidoMetalDisplay *)display
                                        tracePath:(nullable NSString *)tracePath
                                            error:(NSError **)errorOut;
- (VZCustomVirtioDeviceConfiguration *)makeConfiguration;
- (BOOL)isDormant;
- (void)setCacheDirectory:(nullable NSString *)dirPath;
- (void)setBaseArchiveDirectory:(nullable NSString *)dirPath;
- (void)setHotplugMaxSlots:(uint32_t)maxSlots ratePerSec:(double)ratePerSec burst:(double)burst;
- (NSString *)listDevicesJSON;
- (void)attachDeviceWithSpec:(NSString *)spec
                    memoryMB:(uint64_t)memoryMB
                  leaseMinMs:(uint64_t)leaseMinMs
             hasExplicitSlot:(BOOL)hasExplicitSlot
                explicitSlot:(uint32_t)explicitSlot
                     profile:(kmtl_gpu_profile_t)profile
                  completion:(void (^)(NSString *_Nullable okJSON, NSString *_Nullable errMsg))completion;
- (void)detachDeviceWithSelector:(NSString *)selector
                       timeoutMs:(uint64_t)timeoutMs
                           force:(BOOL)force
                      completion:(void (^)(NSString *_Nullable okJSON, NSString *_Nullable errMsg))completion;
- (void)shutdown;

@end

#endif

NS_ASSUME_NONNULL_END
