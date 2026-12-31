/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host Metal GPU integration test (ASan+UBSan) for IOSurface sharing and raw input:
 * 1. Cross-process 0-byte-copy VirtioMetal IOSurface export/import (128-bit CSPRNG token)
 * 2. Invalid/forged/revoked token rejection (KMTL_ERR_INVALID_HANDLE)
 * 3. Live GPU Checkpoint & Restore preservation of shared texture identity & tokens
 * 4. Event-driven Host->Guest Raw Input Ring round-trip through KidoMetalDisplay + KidoMetalDevice
 */
#import "metal.h"
#import "metal_checkpoint.h"
#import "metal_display.h"
#import "metal_graphics.h"
#import "metal_iosurface.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void kido_vmm_logf(const char *fmt, ...) {
  (void)fmt;
}

#if defined(__MAC_27_0)

static void uploadPrivateTexRGBA(id<MTLDevice> dev,
                                 id<MTLCommandQueue> q,
                                 id<MTLTexture> tex,
                                 uint8_t r,
                                 uint8_t g,
                                 uint8_t b,
                                 uint8_t a) {
  size_t w = tex.width;
  size_t h = tex.height;
  size_t bpr = 256;
  uint8_t *buf = (uint8_t *)calloc(h, bpr);
  assert(buf != NULL);
  for (size_t y = 0; y < h; y++) {
    for (size_t x = 0; x < w; x++) {
      buf[y * bpr + x * 4 + 0] = r;
      buf[y * bpr + x * 4 + 1] = g;
      buf[y * bpr + x * 4 + 2] = b;
      buf[y * bpr + x * 4 + 3] = a;
    }
  }
  id<MTLBuffer> stg = [dev newBufferWithBytes:buf length:bpr * h options:MTLResourceStorageModeShared];
  free(buf);
  assert(stg != nil);
  id<MTLCommandBuffer> cb = [q commandBuffer];
  id<MTLBlitCommandEncoder> enc = [cb blitCommandEncoder];
  [enc copyFromBuffer:stg
         sourceOffset:0
    sourceBytesPerRow:bpr
  sourceBytesPerImage:0
           sourceSize:MTLSizeMake(w, h, 1)
            toTexture:tex
     destinationSlice:0
     destinationLevel:0
    destinationOrigin:MTLOriginMake(0, 0, 0)];
  [enc endEncoding];
  [cb commit];
  [cb waitUntilCompleted];
  assert(cb.status == MTLCommandBufferStatusCompleted);
}

static void readPrivateTexPixel(id<MTLDevice> dev,
                                id<MTLCommandQueue> q,
                                id<MTLTexture> tex,
                                uint8_t outRGBA[4]) {
  size_t bpr = 256;
  id<MTLBuffer> stg = [dev newBufferWithLength:bpr * tex.height options:MTLResourceStorageModeShared];
  assert(stg != nil);
  id<MTLCommandBuffer> cb = [q commandBuffer];
  id<MTLBlitCommandEncoder> enc = [cb blitCommandEncoder];
  [enc copyFromTexture:tex
           sourceSlice:0
           sourceLevel:0
          sourceOrigin:MTLOriginMake(0, 0, 0)
            sourceSize:MTLSizeMake(tex.width, tex.height, 1)
              toBuffer:stg
     destinationOffset:0
destinationBytesPerRow:bpr
destinationBytesPerImage:0];
  [enc endEncoding];
  [cb commit];
  [cb waitUntilCompleted];
  assert(cb.status == MTLCommandBufferStatusCompleted);
  memcpy(outRGBA, stg.contents, 4);
}

static void registerClientLocked(KidoMetalDevice *dev, id<MTLDevice> gpu, uint32_t cid) API_AVAILABLE(macos(27.0)) {
  const kmtl_hotplug_slot_t *hs = kmtl_hotplug_find_slot_const(&dev->_hotplug, 0);
  assert(hs != NULL);
  assert((hs->effective_features & KMTL_FEAT_IOSURFACE) != 0);
  assert((hs->effective_features & KMTL_FEAT_INPUT) != 0);

  KidoMetalClientState *cs = [KidoMetalClientState new];
  cs.clientId = cid;
  cs.slotId = hs->slot_id;
  cs.slotGeneration = hs->generation;
  cs.allowGraphics = YES;
  cs.allowDisplay = YES;
  cs.slotGpu = gpu;
  cs.sessionToken = dev.nextSessionToken++;
  dev.clients[@(cid)] = cs;
  kmtl_gfx_register_client(&dev->_gfx, cid, cs);
}

static int runTests(void) API_AVAILABLE(macos(27.0)) {
  id<MTLDevice> gpu = MTLCreateSystemDefaultDevice();
  if (!gpu) {
    printf("metal_iosurface_test: SKIP (no Metal GPU)\n");
    return 0;
  }

  char tmpTpl[] = "/tmp/kido-iosurf-test-XXXXXX";
  char *tmpDirC = mkdtemp(tmpTpl);
  assert(tmpDirC != NULL);
  NSString *tmpDir = @(tmpDirC);
  NSString *statePath = [tmpDir stringByAppendingPathComponent:@"metal-state.kmst"];
  NSString *shmPath = [tmpDir stringByAppendingPathComponent:@"metal-bar4.shm"];

  NSError *err = nil;
  KidoMetalDisplay *disp = [[KidoMetalDisplay alloc] initHeadlessWithDevice:gpu
                                                                      width:640
                                                                     height:480
                                                                capturePath:nil
                                                                      error:&err];
  assert(disp != nil && err == nil);

  kmtl_gpu_profile_t prof = {.mode = KMTL_GPU_MODE_GRAPHICS};
  KidoMetalDevice *parent = [[KidoMetalDevice alloc] initWithMemoryLimitBytes:(64ULL << 20)
                                                                      dormant:NO
                                                                      profile:prof
                                                                      display:disp
                                                                    tracePath:nil
                                                                        error:&err];
  assert(parent != nil && err == nil);

  id<MTLCommandQueue> hostQ = [gpu newCommandQueue];
  assert(hostQ != nil);

  typedef struct { uint8_t b[KMTL_IOSURFACE_TOKEN_LEN]; } tok16_t;
  __block uint64_t texA_H = 0;
  __block uint64_t texB_H = 0;
  __block tok16_t exportedToken = {{0}};

  dispatch_sync(parent.deviceQueue, ^{
    /* 1. Register two separate guest clients (Client A = app, Client B = compositor). */
    registerClientLocked(parent, gpu, 1u);
    registerClientLocked(parent, gpu, 2u);

    /* 2. Client A allocates a private 32x32 BGRA8 texture and fills pixels (0xDE,0xAD,0xBE,0xEF). */
    struct kmtl_texture_desc td = {0};
    td.texture_type = (uint32_t)MTLTextureType2D;
    td.pixel_format = (uint32_t)MTLPixelFormatRGBA8Unorm;
    td.width = 32;
    td.height = 32;
    td.depth = 1;
    td.mipmap_level_count = 1;
    td.sample_count = 1;
    td.array_length = 1;
    td.storage_mode = KMTL_STORAGE_MODE_PRIVATE;
    td.usage = (uint32_t)(MTLTextureUsageShaderRead | MTLTextureUsageRenderTarget);
    id<MTLTexture> texA = [gpu newTextureWithDescriptor:kmtl_build_mtl_texture_desc(gpu, &td)];
    assert(texA != nil);
    uploadPrivateTexRGBA(gpu, hostQ, texA, 0xDE, 0xAD, 0xBE, 0xEF);

    texA_H = parent.nextHandle++;
    assert(kmtl_ht_insert(&parent->_gfx.textures, (kmtl_handle_entry_t){
      .handle = texA_H,
      .client_id = 1u,
      .flags = (uint32_t)texA.storageMode,
      .obj = (__bridge_retained void *)texA,
      .aux0 = ((uint64_t)texA.width & 0xFFFFFFFFULL) | (((uint64_t)texA.height & 0xFFFFFFFFULL) << 32),
      .aux1 = (uint64_t)texA.allocatedSize,
    }));
    KidoMetalTexJournal *tj = [KidoMetalTexJournal new];
    tj.desc = td;
    parent.textureJournals[@(texA_H)] = tj;

    /* 3. Cross-client export attempt by Client B on Client A's handle must fail. */
    struct kmtl_iosurface_info badInfo = {0};
    assert([parent exportIOSurfaceTextureHandle:texA_H clientId:2u flags:0 bytesPerRowHint:0 outInfo:&badInfo] ==
           KMTL_ERR_INVALID_HANDLE);
    assert([parent exportIOSurfaceTextureHandle:999999ULL clientId:1u flags:0 bytesPerRowHint:0 outInfo:&badInfo] ==
           KMTL_ERR_INVALID_HANDLE);

    /* 4. Client A exports 128-bit CSPRNG IOSurface capability token. */
    struct kmtl_iosurface_info expInfo = {0};
    assert([parent exportIOSurfaceTextureHandle:texA_H clientId:1u flags:0 bytesPerRowHint:0 outInfo:&expInfo] ==
           KMTL_OK);
    assert(expInfo.width == 32 && expInfo.height == 32);
    assert(expInfo.pixel_format == (uint32_t)MTLPixelFormatRGBA8Unorm);
    assert(expInfo.bytes_per_row == 128);
    uint8_t zeroTok[KMTL_IOSURFACE_TOKEN_LEN] = {0};
    assert(memcmp(expInfo.token, zeroTok, sizeof(zeroTok)) != 0);
    memcpy(exportedToken.b, expInfo.token, KMTL_IOSURFACE_TOKEN_LEN);

    /* Re-exporting the same texture is idempotent and returns the same token. */
    struct kmtl_iosurface_info expInfo2 = {0};
    assert([parent exportIOSurfaceTextureHandle:texA_H clientId:1u flags:0 bytesPerRowHint:0 outInfo:&expInfo2] ==
           KMTL_OK);
    assert(memcmp(expInfo.token, expInfo2.token, KMTL_IOSURFACE_TOKEN_LEN) == 0);
    assert(parent.iosurfaceRegistry.count == 1);

    /* 5. Invalid / zero / forged / 1-bit-flipped tokens MUST be rejected with KMTL_ERR_INVALID_HANDLE. */
    uint64_t bogusH = 0;
    assert([parent importIOSurfaceToken:zeroTok clientId:2u usageOverride:0 flags:0 outHandle:&bogusH outInfo:NULL] ==
           KMTL_ERR_INVALID_HANDLE);
    uint8_t forged[KMTL_IOSURFACE_TOKEN_LEN];
    memcpy(forged, exportedToken.b, sizeof(forged));
    forged[0] ^= 0x01u;
    assert([parent importIOSurfaceToken:forged clientId:2u usageOverride:0 flags:0 outHandle:&bogusH outInfo:NULL] ==
           KMTL_ERR_INVALID_HANDLE);

    /* 6. Client B imports the valid token -> 0-byte copy, EXACT SAME host id<MTLTexture>! */
    struct kmtl_iosurface_info impInfo = {0};
    assert([parent importIOSurfaceToken:exportedToken.b clientId:2u usageOverride:0 flags:0
                              outHandle:&texB_H outInfo:&impInfo] == KMTL_OK);
    assert(texB_H != 0 && texB_H != texA_H);
    assert(impInfo.width == 32 && impInfo.height == 32 && impInfo.bytes_per_row == 128);

    kmtl_handle_entry_t *eA = kmtl_ht_find(&parent->_gfx.textures, texA_H);
    kmtl_handle_entry_t *eB = kmtl_ht_find(&parent->_gfx.textures, texB_H);
    assert(eA != NULL && eB != NULL);
    assert(eA->obj == eB->obj); /* TRUE 0-byte copy: identical host id<MTLTexture>! */

    uint8_t pxB[4] = {0};
    readPrivateTexPixel(gpu, hostQ, (__bridge id<MTLTexture>)eB->obj, pxB);
    assert(pxB[0] == 0xDE && pxB[1] == 0xAD && pxB[2] == 0xBE && pxB[3] == 0xEF);

    /* Live cross-process update: Client A writes new pixels, Client B sees them instantly with 0 copy! */
    uploadPrivateTexRGBA(gpu, hostQ, (__bridge id<MTLTexture>)eA->obj, 0x11, 0x22, 0x33, 0xFF);
    readPrivateTexPixel(gpu, hostQ, (__bridge id<MTLTexture>)eB->obj, pxB);
    assert(pxB[0] == 0x11 && pxB[1] == 0x22 && pxB[2] == 0x33 && pxB[3] == 0xFF);
  });

  /* 7. Live GPU Checkpoint & Restore: verify shared texture identity & token survive fork! */
  kmst_stats_t ckStats = {0};
  assert([parent checkpointSyncToStatePath:statePath shmPath:shmPath stats:&ckStats error:&err] && err == nil);

  KidoMetalDevice *child = [[KidoMetalDevice alloc] initWithMemoryLimitBytes:(64ULL << 20)
                                                                     dormant:NO
                                                                     profile:prof
                                                                     display:nil
                                                                   tracePath:nil
                                                                       error:&err];
  assert(child != nil && err == nil);
  kmst_stats_t rsStats = {0};
  assert([child restoreSyncFromStatePath:statePath shmPath:shmPath stats:&rsStats error:&err] && err == nil);

  dispatch_sync(child.deviceQueue, ^{
    kmtl_handle_entry_t *cA = kmtl_ht_find(&child->_gfx.textures, texA_H);
    kmtl_handle_entry_t *cB = kmtl_ht_find(&child->_gfx.textures, texB_H);
    assert(cA != NULL && cB != NULL);
    assert(cA->client_id == 1u && cB->client_id == 2u);
    assert(cA->obj == cB->obj); /* Shared identity preserved across checkpoint/restore! */

    uint8_t px[4] = {0};
    readPrivateTexPixel(gpu, hostQ, (__bridge id<MTLTexture>)cB->obj, px);
    assert(px[0] == 0x11 && px[1] == 0x22 && px[2] == 0x33 && px[3] == 0xFF);

    /* Client A mutates child texture -> Client B sees it immediately (parent stays isolated!). */
    uploadPrivateTexRGBA(gpu, hostQ, (__bridge id<MTLTexture>)cA->obj, 0x77, 0x88, 0x99, 0xFF);
    readPrivateTexPixel(gpu, hostQ, (__bridge id<MTLTexture>)cB->obj, px);
    assert(px[0] == 0x77 && px[1] == 0x88 && px[2] == 0x99 && px[3] == 0xFF);

    /* Client C joins after restore and imports the pre-checkpoint token! */
    registerClientLocked(child, gpu, 3u);
    uint64_t texC_H = 0;
    assert([child importIOSurfaceToken:exportedToken.b clientId:3u usageOverride:0 flags:0
                             outHandle:&texC_H outInfo:NULL] == KMTL_OK);
    kmtl_handle_entry_t *cC = kmtl_ht_find(&child->_gfx.textures, texC_H);
    assert(cC != NULL && cC->obj == cA->obj);

    /* Ref-counted revocation: drop Client A -> Client B & C keep token alive. */
    [child.iosurfaceRegistry releaseHandle:texA_H];
    assert(kmtl_ht_remove(&child->_gfx.textures, texA_H, 1u));
    assert(child.iosurfaceRegistry.count == 1);
    assert([child.iosurfaceRegistry lookupToken:exportedToken.b] != nil);

    /* Drop remaining holders (Client B & Client C) -> token is immediately revoked! */
    [child.iosurfaceRegistry releaseClient:2u];
    [child.iosurfaceRegistry releaseClient:3u];
    assert(child.iosurfaceRegistry.count == 0);
    uint64_t afterRevokeH = 0;
    assert([child importIOSurfaceToken:exportedToken.b clientId:3u usageOverride:0 flags:0
                             outHandle:&afterRevokeH outInfo:NULL] == KMTL_ERR_INVALID_HANDLE);
  });

  /* Confirm parent texture stayed isolated from child mutation. */
  dispatch_sync(parent.deviceQueue, ^{
    kmtl_handle_entry_t *pA = kmtl_ht_find(&parent->_gfx.textures, texA_H);
    assert(pA != NULL);
    uint8_t pxP[4] = {0};
    readPrivateTexPixel(gpu, hostQ, (__bridge id<MTLTexture>)pA->obj, pxP);
    assert(pxP[0] == 0x11 && pxP[1] == 0x22 && pxP[2] == 0x33 && pxP[3] == 0xFF);
  });

  /* 8. End-to-End Host->Guest Raw Input Ring at 2500 Hz (400,000 ns spacing) via KidoMetalDisplay. */
  dispatch_sync(parent.deviceQueue, ^{
    kmtl_input_poll_resp_t qresp = {0};
    assert([parent pollInputForClient:1u maxEvents:0 outEvents:NULL outResp:&qresp] == KMTL_OK);
    assert(qresp.caps.tier == KMTL_INPUT_TIER_FRAME_SYNC);
    assert(qresp.caps.source_max_hz == 0);
    assert(qresp.pending == 0);

    uint64_t ts = 100000000ULL;
    uint32_t pushedKeys = 0, pushedMoves = 0, pushedScrolls = 0;
    uint32_t gotKeys = 0, gotMoves = 0, gotScrolls = 0;
    uint64_t lastTs = 0;

    for (uint32_t i = 0; i < 2500; i++) {
      ts += 400000ULL; /* 2500 Hz monotonic nanosecond spacing */
      kmtl_input_event_t ev = {0};
      ev.timestamp_ns = ts;
      if (i % 100 == 0) {
        ev.type = KMTL_IN_EV_KEY_DOWN;
        ev.code = (uint16_t)(i / 100u);
        ev.flags = KMTL_INPUT_FLAG_RAW;
        pushedKeys++;
      } else if (i % 100 == 50) {
        ev.type = KMTL_IN_EV_SCROLL;
        ev.flags = KMTL_INPUT_FLAG_PRECISE;
        ev.dy_q16 = kmtl_double_to_q16(-3.5);
        pushedScrolls++;
      } else {
        ev.type = KMTL_IN_EV_PTR_MOVE;
        ev.flags = KMTL_INPUT_FLAG_RAW;
        ev.x_q16 = kmtl_double_to_q16((double)(i % 640));
        ev.y_q16 = kmtl_double_to_q16((double)(i % 480));
        ev.dx_q16 = kmtl_double_to_q16(1.0);
        ev.dy_q16 = kmtl_double_to_q16(0.5);
        pushedMoves++;
      }
      assert([disp pushInputEvent:ev]);

      if ((i + 1) % 250 == 0) {
        kmtl_input_event_t batch[KMTL_MAX_INPUT_BATCH];
        kmtl_input_poll_resp_t presp = {0};
        assert([parent pollInputForClient:1u maxEvents:KMTL_MAX_INPUT_BATCH
                                outEvents:batch outResp:&presp] == KMTL_OK);
        assert(presp.count == 250);
        assert(presp.dropped_count == 0);
        for (uint32_t k = 0; k < presp.count; k++) {
          assert(batch[k].timestamp_ns > lastTs);
          lastTs = batch[k].timestamp_ns;
          if (batch[k].type == KMTL_IN_EV_KEY_DOWN) gotKeys++;
          else if (batch[k].type == KMTL_IN_EV_PTR_MOVE) gotMoves++;
          else if (batch[k].type == KMTL_IN_EV_SCROLL) gotScrolls++;
        }
      }
    }
    assert(gotKeys == pushedKeys && gotKeys == 25);
    assert(gotScrolls == pushedScrolls && gotScrolls == 25);
    assert(gotMoves == pushedMoves && gotMoves == 2450);
  });

  /* 9. Verify IOSurface OSS unlimited defaults and explicit control-plane quota enforcement. */
  dispatch_sync(child.deviceQueue, ^{
    assert(child.iosurfaceRegistry.maxGlobal == 0);
    assert(child.iosurfaceRegistry.maxPerClient == 0);
    kmtl_quotas_t q = child.quotas;
    q.max_iosurf_client = 2;
    q.max_iosurf_global = 3;
    child.quotas = q;
    assert(child.iosurfaceRegistry.maxPerClient == 2);
    assert(child.iosurfaceRegistry.maxGlobal == 3);

    MTLTextureDescriptor *td = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatRGBA8Unorm
                                                                                  width:16
                                                                                 height:16
                                                                              mipmapped:NO];
    td.storageMode = MTLStorageModePrivate;
    td.usage = MTLTextureUsageShaderRead | MTLTextureUsageRenderTarget;
    uint64_t hs[4] = {0};
    for (int i = 0; i < 4; i++) {
      id<MTLTexture> t = [gpu newTextureWithDescriptor:td];
      assert(t != nil);
      uint64_t h = child.nextHandle++;
      kmtl_handle_entry_t e = {
        .handle = h,
        .client_id = (i < 3) ? 1u : 2u,
        .flags = (uint32_t)t.storageMode,
        .obj = (__bridge_retained void *)t,
      };
      assert(kmtl_ht_insert(&child->_gfx.textures, e));
      hs[i] = h;
    }
    struct kmtl_iosurface_info info = {0};
    assert([child exportIOSurfaceTextureHandle:hs[0] clientId:1u flags:0 bytesPerRowHint:0 outInfo:&info] == KMTL_OK);
    assert([child exportIOSurfaceTextureHandle:hs[1] clientId:1u flags:0 bytesPerRowHint:0 outInfo:&info] == KMTL_OK);
    /* 3rd export on client 1 hits max_iosurf_client=2 */
    assert([child exportIOSurfaceTextureHandle:hs[2] clientId:1u flags:0 bytesPerRowHint:0 outInfo:&info] ==
           KMTL_ERR_NOMEM);
    /* Client 2 can still export 1 (global total = 3) */
    assert([child exportIOSurfaceTextureHandle:hs[3] clientId:2u flags:0 bytesPerRowHint:0 outInfo:&info] == KMTL_OK);
    /* Raising client cap while keeping global=3 still enforces global=3 */
    q.max_iosurf_client = 0;
    child.quotas = q;
    assert([child exportIOSurfaceTextureHandle:hs[2] clientId:1u flags:0 bytesPerRowHint:0 outInfo:&info] ==
           KMTL_ERR_NOMEM);
    /* Restoring OSS unlimited (0, 0) lets export proceed immediately */
    q.max_iosurf_global = 0;
    child.quotas = q;
    assert([child exportIOSurfaceTextureHandle:hs[2] clientId:1u flags:0 bytesPerRowHint:0 outInfo:&info] == KMTL_OK);
    assert(child.iosurfaceRegistry.count == 4);
    assert([child.iosurfaceRegistry countForClient:1u] == 3);
    assert([child.iosurfaceRegistry countForClient:2u] == 1);
  });

  /* 10. Verify KDSP v2 4K@120Hz HiDPI wire encoding and KidoMetalDisplay metadata fill. */
  {
    kido_display_info_wire_v2_t wire = {0};
    const char mfg[3] = {'A', 'P', 'P'};
    kido_display_info_encode_v2(&wire, "Studio Display", mfg, 0x0610u, 0xae32u,
                                60u, 34u, 3840u, 2160u, 120000u,
                                KIDO_DISPLAY_SCALE_2X, KIDO_DISPLAY_TRANSPORT_DP);
    assert(wire.magic == KIDO_DISPLAY_INFO_MAGIC);
    assert(wire.version == KIDO_DISPLAY_INFO_VERSION_V2);
    assert(wire.preferred_w == 3840u && wire.preferred_h == 2160u);
    assert(wire.preferred_refresh_mhz == 120000u);
    assert(wire.scale_120 == KIDO_DISPLAY_SCALE_2X);
    assert(wire.transport == KIDO_DISPLAY_TRANSPORT_DP);
    assert(strcmp(wire.mfg_id, "APP") == 0);
    assert(strcmp(wire.product_name, "Studio Display") == 0);

    KidoMetalDisplay *disp4k = [[KidoMetalDisplay alloc] initHeadlessWithDevice:gpu
                                                                          width:3840
                                                                         height:2160
                                                                    capturePath:nil
                                                                          error:&err];
    assert(disp4k != nil);
    [disp4k setPreferredScale:2u refreshHz:120u];
    assert(disp4k.maxRefreshHz == 120u);
    uint32_t bw4k = 0u, bh4k = 0u, ww4k = 0u, wh4k = 0u, sm4k = 0u;
    [disp4k getGeometryOutWidth:&bw4k height:&bh4k windowWidth:&ww4k windowHeight:&wh4k
                     scaleMilli:&sm4k stateFlags:NULL];
    assert(bw4k == 3840u && bh4k == 2160u);
    assert(ww4k == 1920u && wh4k == 1080u);
    assert(sm4k == 2000u);
    kido_display_info_wire_v2_t filled = {0};
    [disp4k fillDisplayInfoV2:&filled];
    assert(filled.magic == KIDO_DISPLAY_INFO_MAGIC);
    assert(filled.version == KIDO_DISPLAY_INFO_VERSION_V2);
    assert(filled.preferred_w == 3840u && filled.preferred_h == 2160u);
    assert(filled.preferred_refresh_mhz == 120000u);
    assert(filled.scale_120 == KIDO_DISPLAY_SCALE_2X);
    assert(filled.transport == KIDO_DISPLAY_TRANSPORT_DP);
    assert(strcmp(filled.mfg_id, "KDO") == 0);
    [disp4k shutdown];
  }

  [child shutdown];
  [parent shutdown];
  [[NSFileManager defaultManager] removeItemAtPath:tmpDir error:nil];

  printf("metal_iosurface_test: PASS (0-copy=OK forged=REJECTED ckpt_restore=%.2fms input_2500Hz=OK)\n",
         (double)rsStats.restore_ns / 1e6);
  return 0;
}

#endif

int main(void) {
  @autoreleasepool {
#if defined(__MAC_27_0)
    if (@available(macOS 27.0, *)) {
      return runTests();
    }
#endif
    printf("metal_iosurface_test: SKIP (requires macOS 27 SDK)\n");
    return 0;
  }
}
