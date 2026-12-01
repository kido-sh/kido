/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#import <Foundation/Foundation.h>
#import <Metal/Metal.h>

#if defined(__MAC_27_0)

#import "kmtl_proto.h"
#import "metal_graphics.h"

NS_ASSUME_NONNULL_BEGIN

#define KMTL_TEX_FLAG_IOSURF (1u << 17)

API_AVAILABLE(macos(27.0))
@interface KidoIOSurfaceEntry : NSObject
@property (nonatomic, copy) NSData *tokenData;
@property (nonatomic, strong, nullable) id<MTLTexture> texture;
@property (nonatomic) uint32_t width;
@property (nonatomic) uint32_t height;
@property (nonatomic) uint32_t pixelFormat;
@property (nonatomic) uint32_t bytesPerRow;
@property (nonatomic) uint32_t textureType;
@property (nonatomic) uint32_t storageMode;
@property (nonatomic) uint32_t usage;
@property (nonatomic) uint32_t flags;
/* Maps @(texHandle) -> @(clientId) for every live holder across all guest clients. */
@property (nonatomic, strong) NSMutableDictionary<NSNumber *, NSNumber *> *holders;
- (void)fillInfo:(struct kmtl_iosurface_info *)outInfo;
@end

API_AVAILABLE(macos(27.0))
@interface KidoIOSurfaceRegistry : NSObject
@property (nonatomic) uint32_t maxGlobal;    /* 0 = unlimited OSS default */
@property (nonatomic) uint32_t maxPerClient; /* 0 = unlimited OSS default */
- (NSUInteger)count;
- (NSUInteger)countForClient:(uint32_t)clientId;
- (nullable KidoIOSurfaceEntry *)exportTexture:(id<MTLTexture>)tex
                                        handle:(uint64_t)handle
                                      clientId:(uint32_t)clientId
                               bytesPerRowHint:(uint32_t)bprHint
                                         flags:(uint32_t)flags
                                   errorStatus:(int32_t *_Nullable)statusOut;
- (nullable KidoIOSurfaceEntry *)lookupToken:(const uint8_t *)token;
- (nullable KidoIOSurfaceEntry *)entryForHandle:(uint64_t)handle;
- (void)attachHandle:(uint64_t)handle clientId:(uint32_t)clientId toEntry:(KidoIOSurfaceEntry *)entry;
- (void)releaseHandle:(uint64_t)handle;
- (void)releaseClient:(uint32_t)clientId;
- (NSArray<KidoIOSurfaceEntry *> *)allEntries;
- (BOOL)restoreEntryWithToken:(const uint8_t *)token
                      texture:(id<MTLTexture>)tex
                  bytesPerRow:(uint32_t)bpr
                        flags:(uint32_t)flags
                      holders:(NSDictionary<NSNumber *, NSNumber *> *)holders;
- (void)removeAll;
@end

API_AVAILABLE(macos(27.0))
@interface KidoMetalDevice (IOSurface)
- (BOOL)handleIOSurfaceOpcode:(struct kmtl_req_hdr)req element:(VZVirtioQueueElement *)elem;
- (int32_t)exportIOSurfaceTextureHandle:(uint64_t)texHandle
                               clientId:(uint32_t)clientId
                                  flags:(uint32_t)flags
                        bytesPerRowHint:(uint32_t)bprHint
                                outInfo:(struct kmtl_iosurface_info *)outInfo;
- (int32_t)importIOSurfaceToken:(const uint8_t *)token
                       clientId:(uint32_t)clientId
                  usageOverride:(uint32_t)usageOverride
                          flags:(uint32_t)flags
                      outHandle:(uint64_t *_Nullable)outHandle
                        outInfo:(struct kmtl_iosurface_info *_Nullable)outInfo;
@end

NS_ASSUME_NONNULL_END

#endif
