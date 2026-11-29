/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#import <Foundation/Foundation.h>
#import <Virtualization/Virtualization.h>

#include "kmtl_hotplug.h"

NS_ASSUME_NONNULL_BEGIN

void kido_vmm_logf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#if defined(__MAC_27_0)

@class KidoMetalDisplay;

// Configures and owns one VirtIO-Metal custom device (macOS 27+) attached to a VM.
// Supports dormant 0-device boot and runtime 0..N multi-GPU hot-attach / hot-detach.
API_AVAILABLE(macos(27.0))
@interface KidoMetalDevice : NSObject <VZCustomVirtioDeviceConfigurationDelegate, VZCustomVirtioDeviceDelegate>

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
