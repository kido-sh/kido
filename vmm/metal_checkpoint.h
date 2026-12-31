/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <stdbool.h>
#include <stdint.h>

#if defined(__MAC_27_0)

#import "kmtl_proto.h"
#import "metal.h"

NS_ASSUME_NONNULL_BEGIN

#define KMST_MAGIC            0x54534D4Bu /* "KMST" */
#define KMST_VERSION          1u
#define KMST_VZ_MAGIC         0x5A564D4Bu /* "KMVZ" */
#define KMST_VZ_VERSION       1u
#define KMST_SHA256_LEN       32u

#define KMST_HDR_HAS_DISPLAY  (1u << 0)
#define KMST_HDR_DORMANT      (1u << 1)

enum {
  KMST_LIB_SOURCE = 1u,
  KMST_LIB_DATA   = 2u,
};

enum {
  KMST_DATA_NONE = 0u,
  KMST_DATA_ZERO = 1u,
  KMST_DATA_RAW  = 2u,
};

enum {
  KMST_SEC_SLOTS        = 1u,
  KMST_SEC_CLIENTS      = 2u,
  KMST_SEC_LIB_BLOBS    = 3u,
  KMST_SEC_FN_SPECS     = 4u,
  KMST_SEC_LIBRARIES    = 5u,
  KMST_SEC_FUNCTIONS    = 6u,
  KMST_SEC_COMPUTE_PSOS = 7u,
  KMST_SEC_QUEUES       = 8u,
  KMST_SEC_BUFFERS      = 9u,
  KMST_SEC_TEXTURES     = 10u,
  KMST_SEC_SAMPLERS     = 11u,
  KMST_SEC_DEPTH_STENC  = 12u,
  KMST_SEC_RENDER_PSOS  = 13u,
  KMST_SEC_SURFACES     = 14u,
  KMST_SEC_EVENTS       = 15u,
  KMST_SEC_DISPLAY      = 16u,
  KMST_SEC_IOSURFACES   = 17u,
};

enum {
  KMST_TEX_FLAG_DETACH  = 1u,
  KMST_TEX_FLAG_ALIAS   = 2u,
};

typedef struct {
  uint32_t magic;
  uint32_t version;
  uint32_t flags;
  uint32_t host_page_size;
  uint64_t shm_limit_bytes;
  uint64_t next_handle;
  uint64_t next_session_tok;
  uint64_t topology_epoch;
  uint32_t hotplug_next_gen;
  uint32_t hotplug_max_slots;
  uint32_t section_count;
  uint32_t reserved;
} kmst_header_t;

typedef struct {
  uint32_t type;
  uint32_t count;
  uint64_t payload_bytes;
} kmst_sec_hdr_t;

typedef struct {
  uint32_t magic;
  uint32_t version;
  uint32_t host_page_size;
  uint32_t active_devices;
  uint64_t shm_limit_bytes;
  uint64_t device_gen;
} kmst_vz_state_t;

typedef struct {
  uint64_t quiesce_ns;
  uint64_t shm_write_ns;
  uint64_t blit_ns;
  uint64_t serialize_ns;
  uint64_t unmap_ns;
  uint64_t remap_ns;
  uint64_t restore_ns;
  uint64_t state_bytes;
  uint64_t shm_copied_bytes;
  uint64_t lib_cache_hits;
  uint64_t pso_cache_hits;
} kmst_stats_t;

/* Peek only the fixed 64-byte header of a metal-state.kmst file. */
bool kmst_peek_header(const char *path, kmst_header_t *out_hdr);

/* Compute SHA-256 of a tag byte followed by data bytes. */
void kmst_sha256_tagged(uint32_t tag, const void *_Nullable data, size_t len, uint8_t *_Nonnull out_hash);

/* Descriptor journal objects stored alongside live Metal handles. */

API_AVAILABLE(macos(27.0))
@interface KidoMetalLibJournal : NSObject {
@public
  uint8_t _sha256[KMST_SHA256_LEN];
}
@property (nonatomic) uint32_t kind;
@property (nonatomic, copy) NSData *payload;
- (instancetype)initWithKind:(uint32_t)kind payload:(NSData *)payload;
@end

API_AVAILABLE(macos(27.0))
@interface KidoMetalFnJournal : NSObject {
@public
  uint8_t _sha256[KMST_SHA256_LEN];
}
@property (nonatomic, strong) KidoMetalLibJournal *libJournal;
@property (nonatomic, copy) NSData *payload;
@property (nonatomic, copy) NSString *name;
- (instancetype)initWithLibJournal:(KidoMetalLibJournal *)libJournal
                           payload:(NSData *)payload
                              name:(NSString *)name;
@end

API_AVAILABLE(macos(27.0))
@interface KidoMetalComputePSOJournal : NSObject {
@public
  uint8_t _sha256[KMST_SHA256_LEN];
}
@property (nonatomic, strong) KidoMetalFnJournal *fnJournal;
@property (nonatomic) uint64_t maxTG;
@property (nonatomic) uint64_t flags;
- (instancetype)initWithFnJournal:(KidoMetalFnJournal *)fnJournal
                            maxTG:(uint64_t)maxTG
                            flags:(uint64_t)flags;
@end

API_AVAILABLE(macos(27.0))
@interface KidoMetalRenderPSOJournal : NSObject {
@public
  uint8_t _sha256[KMST_SHA256_LEN];
}
@property (nonatomic, strong) KidoMetalFnJournal *vtxFnJournal;
@property (nonatomic, strong, nullable) KidoMetalFnJournal *fragFnJournal;
@property (nonatomic, copy) NSData *payload;
- (instancetype)initWithVtxFn:(KidoMetalFnJournal *)vtxFn
                       fragFn:(nullable KidoMetalFnJournal *)fragFn
                      payload:(NSData *)payload;
@end

API_AVAILABLE(macos(27.0))
@interface KidoMetalTexJournal : NSObject
@property (nonatomic) struct kmtl_texture_desc desc;
@property (nonatomic) BOOL isSwapchain;
@property (nonatomic, strong, nullable) KidoMetalTexJournal *parentJournal;
@property (nonatomic, strong, nullable) id<MTLTexture> parentTex;
@end

API_AVAILABLE(macos(27.0))
@interface KidoMetalEventEntry : NSObject
@property (nonatomic) uint64_t handle;
@property (nonatomic) uint32_t clientId;
@property (nonatomic, strong) id<MTLSharedEvent> event;
@end

/* Content-addressed host cache for MTLLibrary, MTLFunction, and MTL*PipelineState. */
API_AVAILABLE(macos(27.0))
@interface KidoMetalPipelineCache : NSObject

+ (instancetype)sharedCache;

- (void)setCacheDirectory:(nullable NSString *)dirPath;
- (void)setBaseArchiveDirectory:(nullable NSString *)dirPath;
- (nullable id<MTLLibrary>)libraryForDevice:(id<MTLDevice>)dev
                                    journal:(KidoMetalLibJournal *)journal
                                   cacheHit:(BOOL *_Nullable)hitOut
                                      error:(NSError **)errorOut;
- (void)storeLibrary:(id<MTLLibrary>)lib
           forDevice:(id<MTLDevice>)dev
             journal:(KidoMetalLibJournal *)journal;
- (nullable id<MTLFunction>)functionForDevice:(id<MTLDevice>)dev
                                      journal:(KidoMetalFnJournal *)journal
                                     cacheHit:(BOOL *_Nullable)hitOut
                                        error:(NSError **)errorOut;
- (void)storeFunction:(id<MTLFunction>)fn
            forDevice:(id<MTLDevice>)dev
              journal:(KidoMetalFnJournal *)journal;
- (nullable id<MTLComputePipelineState>)computePSOForDevice:(id<MTLDevice>)dev
                                                    journal:(KidoMetalComputePSOJournal *)journal
                                                   cacheHit:(BOOL *_Nullable)hitOut
                                                      error:(NSError **)errorOut;
- (void)storeComputePSO:(id<MTLComputePipelineState>)pso
              forDevice:(id<MTLDevice>)dev
                journal:(KidoMetalComputePSOJournal *)journal;
- (nullable id<MTLRenderPipelineState>)renderPSOForDevice:(id<MTLDevice>)dev
                                                  journal:(KidoMetalRenderPSOJournal *)journal
                                                 cacheHit:(BOOL *_Nullable)hitOut
                                                    error:(NSError **)errorOut;
- (void)storeRenderPSO:(id<MTLRenderPipelineState>)pso
             forDevice:(id<MTLDevice>)dev
               journal:(KidoMetalRenderPSOJournal *)journal;
- (nullable id<MTLBinaryArchive>)binaryArchiveForDevice:(id<MTLDevice>)dev;
- (nullable id<MTLBinaryArchive>)baseBinaryArchiveForDevice:(id<MTLDevice>)dev;
- (NSArray<id<MTLBinaryArchive>> *)binaryArchivesForDevice:(id<MTLDevice>)dev;
- (void)recordComputeDescriptor:(MTLComputePipelineDescriptor *)desc
                      forDevice:(id<MTLDevice>)dev;
- (void)recordRenderDescriptor:(MTLRenderPipelineDescriptor *)desc
                     forDevice:(id<MTLDevice>)dev;
- (void)flushBinaryArchiveForDevice:(id<MTLDevice>)dev;
- (void)getStatsLibHits:(uint64_t *_Nullable)libHits
              libMisses:(uint64_t *_Nullable)libMisses
                psoHits:(uint64_t *_Nullable)psoHits
              psoMisses:(uint64_t *_Nullable)psoMisses;
- (void)reset;

@end

API_AVAILABLE(macos(27.0))
@interface KidoMetalDevice (Checkpoint)

- (void)prepareSnapshotToStatePath:(NSString *)statePath
                           shmPath:(NSString *)shmPath
                             stats:(kmst_stats_t *_Nullable)statsOut
                        completion:(void (^)(NSError *_Nullable err))completion;

- (void)finishSnapshotRemapWithStats:(kmst_stats_t *_Nullable)statsOut
                          completion:(void (^)(NSError *_Nullable err))completion;

- (void)restoreFromStatePath:(NSString *)statePath
                     shmPath:(NSString *)shmPath
                       stats:(kmst_stats_t *_Nullable)statsOut
                  completion:(void (^)(NSError *_Nullable err))completion;

- (BOOL)checkpointSyncToStatePath:(NSString *)statePath
                          shmPath:(NSString *)shmPath
                            stats:(kmst_stats_t *_Nullable)statsOut
                            error:(NSError **)errorOut;

- (BOOL)restoreSyncFromStatePath:(NSString *)statePath
                         shmPath:(NSString *)shmPath
                           stats:(kmst_stats_t *_Nullable)statsOut
                           error:(NSError **)errorOut;

/* External UDS worker lifecycle helpers (contiguous BAR4 SHM, FD-based KMST). */
- (BOOL)resetForWorkerWithError:(NSError **)errorOut;
- (BOOL)checkpointForWorkerFD:(int)fd
                       slotId:(uint32_t)slotId
                      slotGen:(uint32_t)slotGen
               drainTimeoutMs:(uint64_t)drainTimeoutMs
                        stats:(kmst_stats_t *_Nullable)statsOut
                        error:(NSError **)errorOut;
- (BOOL)restoreForWorkerFD:(int)fd
                    slotId:(uint32_t)slotId
                     stats:(kmst_stats_t *_Nullable)statsOut
                     error:(NSError **)errorOut;

/* Host-side shared event registration (persisted across checkpoint/restore). */
- (uint64_t)createHostEventForClient:(uint32_t)clientId
                        initialValue:(uint64_t)initialValue
                               error:(NSError **)errorOut;
- (nullable id<MTLSharedEvent>)hostEventForHandle:(uint64_t)handle clientId:(uint32_t)clientId;
- (BOOL)destroyHostEvent:(uint64_t)handle clientId:(uint32_t)clientId;

@end

NS_ASSUME_NONNULL_END

#endif
