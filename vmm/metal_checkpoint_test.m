/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#import "metal.h"
#import "metal_checkpoint.h"
#import "metal_display.h"
#import "metal_graphics.h"
#include "kmtl_chunk_hash.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/clonefile.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>

void kido_vmm_logf(const char *fmt, ...) {
  (void)fmt;
}

#if defined(__MAC_27_0)

static const char *kTestShaderMSL =
    "#include <metal_stdlib>\n"
    "using namespace metal;\n"
    "constant uint kMul [[function_constant(0)]];\n"
    "kernel void add_val(device uint32_t *buf [[buffer(0)]],\n"
    "                    constant uint32_t &delta [[buffer(1)]],\n"
    "                    uint tid [[thread_position_in_grid]]) {\n"
    "  buf[tid] += delta;\n"
    "}\n"
    "kernel void mul_const(device uint32_t *buf [[buffer(0)]],\n"
    "                      uint tid [[thread_position_in_grid]]) {\n"
    "  buf[tid] *= kMul;\n"
    "}\n"
    "struct VOut { float4 pos [[position]]; float2 uv; };\n"
    "vertex VOut vs_tri(uint vid [[vertex_id]]) {\n"
    "  float2 p[3] = { float2(-1, -1), float2(3, -1), float2(-1, 3) };\n"
    "  VOut o; o.pos = float4(p[vid], 0.5, 1.0); o.uv = p[vid] * 0.5 + 0.5; return o;\n"
    "}\n"
    "fragment float4 fs_tri(VOut in [[stage_in]],\n"
    "                       texture2d<float> tex [[texture(0)]],\n"
    "                       sampler samp [[sampler(0)]]) {\n"
    "  return tex.sample(samp, in.uv);\n"
    "}\n";

static uint64_t now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static NSData *makeCompilePayload(const char *src) {
  struct kmtl_compile_opts co = {0};
  co.fast_math = 1;
  co.language_version = 0;
  co.source_len = (uint32_t)strlen(src);
  co.num_macros = 0;
  NSMutableData *d = [NSMutableData dataWithBytes:&co length:sizeof(co)];
  [d appendBytes:src length:co.source_len];
  return d;
}

static NSData *makeFunctionPayload(const char *name, bool hasConst, uint32_t constVal) {
  struct kmtl_function_req fr = {0};
  fr.name_len = (uint32_t)strlen(name);
  fr.num_constants = hasConst ? 1u : 0u;
  NSMutableData *d = [NSMutableData dataWithBytes:&fr length:sizeof(fr)];
  [d appendBytes:name length:fr.name_len];
  while ((d.length & 7u) != 0) {
    uint8_t z = 0;
    [d appendBytes:&z length:1];
  }
  if (hasConst) {
    struct kmtl_func_const fc = {0};
    fc.index = 0;
    fc.data_type = (uint32_t)MTLDataTypeUInt;
    fc.value_len = sizeof(uint32_t);
    [d appendBytes:&fc length:sizeof(fc)];
    [d appendBytes:&constVal length:sizeof(constVal)];
    uint32_t pad = 0;
    [d appendBytes:&pad length:sizeof(pad)];
  }
  return d;
}

static void runAddDispatch(id<MTLCommandQueue> q, id<MTLComputePipelineState> pso, id<MTLBuffer> buf, uint32_t delta) {
  id<MTLCommandBuffer> cb = [q commandBuffer];
  id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
  [enc setComputePipelineState:pso];
  [enc setBuffer:buf offset:0 atIndex:0];
  [enc setBytes:&delta length:sizeof(delta) atIndex:1];
  [enc dispatchThreads:MTLSizeMake(256, 1, 1) threadsPerThreadgroup:MTLSizeMake(64, 1, 1)];
  [enc endEncoding];
  [cb commit];
  [cb waitUntilCompleted];
  assert(cb.status == MTLCommandBufferStatusCompleted);
}

static void runMulDispatch(id<MTLCommandQueue> q, id<MTLComputePipelineState> pso, id<MTLBuffer> buf) {
  id<MTLCommandBuffer> cb = [q commandBuffer];
  id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
  [enc setComputePipelineState:pso];
  [enc setBuffer:buf offset:0 atIndex:0];
  [enc dispatchThreads:MTLSizeMake(256, 1, 1) threadsPerThreadgroup:MTLSizeMake(64, 1, 1)];
  [enc endEncoding];
  [cb commit];
  [cb waitUntilCompleted];
  assert(cb.status == MTLCommandBufferStatusCompleted);
}

static uint8_t readPrivateBufByte(id<MTLDevice> dev, id<MTLCommandQueue> q, id<MTLBuffer> privBuf, size_t idx) {
  id<MTLBuffer> stg = [dev newBufferWithLength:privBuf.length options:MTLResourceStorageModeShared];
  assert(stg != nil);
  id<MTLCommandBuffer> cb = [q commandBuffer];
  id<MTLBlitCommandEncoder> b = [cb blitCommandEncoder];
  [b copyFromBuffer:privBuf sourceOffset:0 toBuffer:stg destinationOffset:0 size:privBuf.length];
  [b endEncoding];
  [cb commit];
  [cb waitUntilCompleted];
  assert(cb.status == MTLCommandBufferStatusCompleted);
  return ((const uint8_t *)stg.contents)[idx];
}

static void fillPrivateBuf(id<MTLCommandQueue> q, id<MTLBuffer> privBuf, uint8_t val) {
  id<MTLCommandBuffer> cb = [q commandBuffer];
  id<MTLBlitCommandEncoder> b = [cb blitCommandEncoder];
  [b fillBuffer:privBuf range:NSMakeRange(0, privBuf.length) value:val];
  [b endEncoding];
  [cb commit];
  [cb waitUntilCompleted];
  assert(cb.status == MTLCommandBufferStatusCompleted);
}

static void readPrivateTexPixel(id<MTLDevice> dev, id<MTLCommandQueue> q, id<MTLTexture> tex, uint8_t outRGBA[4]) {
  size_t bpr = 256;
  id<MTLBuffer> stg = [dev newBufferWithLength:bpr * tex.height options:MTLResourceStorageModeShared];
  assert(stg != nil);
  id<MTLCommandBuffer> cb = [q commandBuffer];
  id<MTLBlitCommandEncoder> b = [cb blitCommandEncoder];
  [b copyFromTexture:tex
         sourceSlice:0
         sourceLevel:0
        sourceOrigin:MTLOriginMake(0, 0, 0)
          sourceSize:MTLSizeMake(tex.width, tex.height, 1)
            toBuffer:stg
   destinationOffset:0
destinationBytesPerRow:bpr
destinationBytesPerImage:0];
  [b endEncoding];
  [cb commit];
  [cb waitUntilCompleted];
  assert(cb.status == MTLCommandBufferStatusCompleted);
  memcpy(outRGBA, stg.contents, 4);
}

static int runTests(void) API_AVAILABLE(macos(27.0)) {
  id<MTLDevice> gpu = MTLCreateSystemDefaultDevice();
  if (!gpu) {
    printf("metal_checkpoint_test: SKIP (no Metal GPU)\n");
    return 0;
  }

  char tmpTpl[] = "/tmp/kido-mckpt-test-XXXXXX";
  char *tmpDirC = mkdtemp(tmpTpl);
  assert(tmpDirC != NULL);
  NSString *tmpDir = @(tmpDirC);
  NSString *cacheDir = [tmpDir stringByAppendingPathComponent:@"cache"];
  NSString *statePath = [tmpDir stringByAppendingPathComponent:@"metal-state.kmst"];
  NSString *snapShm = [tmpDir stringByAppendingPathComponent:@"metal-bar4.shm"];
  NSString *childShm = [tmpDir stringByAppendingPathComponent:@"child-bar4.shm"];

  [[KidoMetalPipelineCache sharedCache] reset];

  NSError *err = nil;
  KidoMetalDisplay *parentDisp = [[KidoMetalDisplay alloc] initHeadlessWithDevice:gpu
                                                                            width:128
                                                                           height:128
                                                                      capturePath:nil
                                                                            error:&err];
  assert(parentDisp != nil && parentDisp.isHeadless);

  kmtl_gpu_profile_t prof = {.mode = KMTL_GPU_MODE_GRAPHICS};
  KidoMetalDevice *parent = [[KidoMetalDevice alloc] initWithMemoryLimitBytes:(64ULL << 20)
                                                                      dormant:NO
                                                                      profile:prof
                                                                      display:parentDisp
                                                                    tracePath:nil
                                                                        error:&err];
  assert(parent != nil && err == nil);
  [parent setCacheDirectory:cacheDir];

  /* Populate parent device with rich live GPU state on deviceQueue. */
  __block uint32_t cid = 1;
  __block uint64_t qH = 0, bufSharedH = 0, bufPrivH = 0, cpsoAddH = 0, cpsoMulH = 0;
  __block uint64_t privTexH = 0, sharedTexH = 0, viewTexH = 0, dsTexH = 0;
  __block uint64_t sampH = 0, dsStateH = 0, rpsoH = 0, surfH = 0, acquiredDrawId = 0, acquiredTexH = 0;

  dispatch_sync(parent.deviceQueue, ^{
    /* 1. Client + completion page */
    const kmtl_hotplug_slot_t *hs = kmtl_hotplug_find_slot_const(&parent->_hotplug, 0);
    assert(hs != NULL);
    KidoMetalClientState *cs = [KidoMetalClientState new];
    cs.clientId = cid;
    cs.slotId = hs->slot_id;
    cs.slotGeneration = hs->generation;
    cs.allowGraphics = YES;
    cs.allowDisplay = YES;
    cs.slotGpu = gpu;
    cs.sessionToken = parent.nextSessionToken++;

    uint64_t cpOff = 0;
    uint64_t cpLen = parent.hostPageSize;
    assert(kmtl_shm_alloc(&parent->_shmAlloc, cpLen, &cpOff));
    void *cpPtr = mmap(NULL, (size_t)cpLen, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    assert(cpPtr != MAP_FAILED);
    parent.usedBytes += cpLen;
    KidoMetalCompletionPage *cp = [KidoMetalCompletionPage new];
    cp.clientId = cid;
    cp->_hostPtr = cpPtr;
    cp->_shmOffset = cpOff;
    cp->_len = cpLen;
    cp->_slotCount = KMTL_MAX_COMPLETION_SLOTS;
    cp->_usedMask = 1ULL;
    cp->_slotGen[0] = 3u;
    cs.compPage = cp;
    parent.clients[@(cid)] = cs;
    kmtl_gfx_register_client(&parent->_gfx, cid, cs);

    /* 2. Command queue bound to completion slot 1 */
    id<MTLCommandQueue> q = [gpu newCommandQueue];
    assert(q != nil);
    qH = parent.nextHandle++;
    KidoMetalQueueState *qs = [[KidoMetalQueueState alloc] initWithQueue:q];
    qs.compPage = cp;
    qs.compSlotIndex = 1;
    qs.compGeneration = 3u;
    qs->_compSlot = (struct kmtl_queue_completion *)cpPtr;
    qs.submittedSeq = 5;
    qs.completedSeq = 5;
    qs->_fastSubmittedSeq = 5;
    qs->_fastCompletedSeq = 5;
    qs->_compSlot->completed_seq = 5;
    qs->_compSlot->scheduled_seq = 5;
    qs->_compSlot->generation = 3u;
    KidoMetalObjEntry *qEnt = [KidoMetalObjEntry new];
    qEnt.handle = qH; qEnt.clientId = cid; qEnt.obj = qs;
    parent.queues[@(qH)] = qEnt;
    kmtl_gfx_register_queue(&parent->_gfx, qH, cid, qs);

    /* 3. Shared BAR4 buffer + Private GPU buffer */
    uint64_t bLen = 64 * 1024;
    uint64_t bOff = 0;
    assert(kmtl_shm_alloc(&parent->_shmAlloc, bLen, &bOff));
    void *bPtr = mmap(NULL, (size_t)bLen, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    assert(bPtr != MAP_FAILED);
    uint32_t *u = (uint32_t *)bPtr;
    for (uint32_t i = 0; i < 256; i++) u[i] = 100u + i;
    id<MTLBuffer> mbShared = [gpu newBufferWithBytesNoCopy:bPtr length:(NSUInteger)bLen
                                                   options:MTLResourceStorageModeShared deallocator:nil];
    assert(mbShared != nil);
    parent.usedBytes += bLen;
    bufSharedH = parent.nextHandle++;
    KidoMetalBufferSlot *sSlot = [KidoMetalBufferSlot new];
    sSlot.handle = bufSharedH; sSlot.clientId = cid; sSlot.slotId = 0;
    sSlot.isPrivate = NO; sSlot.shmOffset = bOff; sSlot.alignedLen = bLen; sSlot.requestedLen = 1024;
    sSlot.hostPtr = bPtr; sSlot.mtlBuffer = mbShared;
    parent.buffers[@(bufSharedH)] = sSlot;
    kmtl_gfx_register_buffer(&parent->_gfx, bufSharedH, cid, sSlot);

    id<MTLBuffer> mbPriv = [gpu newBufferWithLength:32768 options:MTLResourceStorageModePrivate];
    assert(mbPriv != nil);
    fillPrivateBuf(q, mbPriv, 0x5A);
    bufPrivH = parent.nextHandle++;
    KidoMetalBufferSlot *pSlot = [KidoMetalBufferSlot new];
    pSlot.handle = bufPrivH; pSlot.clientId = cid; pSlot.slotId = 0;
    pSlot.isPrivate = YES; pSlot.shmOffset = KMTL_SHM_OFFSET_NONE; pSlot.alignedLen = 32768; pSlot.requestedLen = 32768;
    pSlot.resourceOptions = (KMTL_STORAGE_MODE_PRIVATE << KMTL_RESOURCE_STORAGE_MODE_SHIFT);
    pSlot.mtlBuffer = mbPriv;
    parent.buffers[@(bufPrivH)] = pSlot;
    kmtl_gfx_register_buffer(&parent->_gfx, bufPrivH, cid, pSlot);

    /* 4. Library + Functions (incl. function constant!) + Compute PSOs; then orphan PSOs by dropping lib/fn! */
    NSData *libPayload = makeCompilePayload(kTestShaderMSL);
    KidoMetalLibJournal *lj = [[KidoMetalLibJournal alloc] initWithKind:KMST_LIB_SOURCE payload:libPayload];
    NSError *cerr = nil;
    id<MTLLibrary> lib = [[KidoMetalPipelineCache sharedCache] libraryForDevice:gpu journal:lj cacheHit:NULL error:&cerr];
    assert(lib != nil && cerr == nil);

    KidoMetalFnJournal *fjAdd = [[KidoMetalFnJournal alloc] initWithLibJournal:lj
                                                                       payload:makeFunctionPayload("add_val", false, 0)
                                                                          name:@"add_val"];
    KidoMetalFnJournal *fjMul = [[KidoMetalFnJournal alloc] initWithLibJournal:lj
                                                                       payload:makeFunctionPayload("mul_const", true, 3)
                                                                          name:@"mul_const"];
    KidoMetalFnJournal *fjVS = [[KidoMetalFnJournal alloc] initWithLibJournal:lj
                                                                      payload:makeFunctionPayload("vs_tri", false, 0)
                                                                         name:@"vs_tri"];
    KidoMetalFnJournal *fjFS = [[KidoMetalFnJournal alloc] initWithLibJournal:lj
                                                                      payload:makeFunctionPayload("fs_tri", false, 0)
                                                                         name:@"fs_tri"];

    KidoMetalComputePSOJournal *pjAdd = [[KidoMetalComputePSOJournal alloc] initWithFnJournal:fjAdd maxTG:256 flags:0];
    id<MTLComputePipelineState> psoAdd =
        [[KidoMetalPipelineCache sharedCache] computePSOForDevice:gpu journal:pjAdd cacheHit:NULL error:&cerr];
    assert(psoAdd != nil && cerr == nil);
    cpsoAddH = parent.nextHandle++;
    KidoMetalObjEntry *pAddEnt = [KidoMetalObjEntry new];
    pAddEnt.handle = cpsoAddH; pAddEnt.clientId = cid; pAddEnt.obj = psoAdd;
    pAddEnt.debugName = @"add_val"; pAddEnt.journal = pjAdd;
    parent.pipelines[@(cpsoAddH)] = pAddEnt;
    kmtl_gfx_register_pipeline(&parent->_gfx, cpsoAddH, cid, pAddEnt, psoAdd);

    KidoMetalComputePSOJournal *pjMul = [[KidoMetalComputePSOJournal alloc] initWithFnJournal:fjMul maxTG:0 flags:0];
    id<MTLComputePipelineState> psoMul =
        [[KidoMetalPipelineCache sharedCache] computePSOForDevice:gpu journal:pjMul cacheHit:NULL error:&cerr];
    assert(psoMul != nil && cerr == nil);
    cpsoMulH = parent.nextHandle++;
    KidoMetalObjEntry *pMulEnt = [KidoMetalObjEntry new];
    pMulEnt.handle = cpsoMulH; pMulEnt.clientId = cid; pMulEnt.obj = psoMul;
    pMulEnt.debugName = @"mul_const"; pMulEnt.journal = pjMul;
    parent.pipelines[@(cpsoMulH)] = pMulEnt;
    kmtl_gfx_register_pipeline(&parent->_gfx, cpsoMulH, cid, pMulEnt, psoMul);
    /* Intentionally DO NOT insert lib or fn into parent.libraries / parent.functions -> tests orphan PSO survival! */

    /* Dispatch #1 on parent: bufShared += 10 -> [110..365] */
    runAddDispatch(q, psoAdd, mbShared, 10);
    assert(u[0] == 110 && u[255] == 365);

    /* 5. Textures: private RGBA8 (with pixel upload), shared RGBA8, texture view, Depth32Float_Stencil8 */
    struct kmtl_texture_desc tdPriv = {0};
    tdPriv.texture_type = (uint32_t)MTLTextureType2D;
    tdPriv.pixel_format = (uint32_t)MTLPixelFormatRGBA8Unorm;
    tdPriv.width = 16; tdPriv.height = 16; tdPriv.depth = 1;
    tdPriv.mipmap_level_count = 1; tdPriv.sample_count = 1; tdPriv.array_length = 1;
    tdPriv.storage_mode = KMTL_STORAGE_MODE_PRIVATE;
    tdPriv.usage = (uint32_t)(MTLTextureUsageShaderRead | MTLTextureUsageRenderTarget);
    id<MTLTexture> privTex = [gpu newTextureWithDescriptor:kmtl_build_mtl_texture_desc(gpu, &tdPriv)];
    assert(privTex != nil);
    /* Upload deterministic RGBA pixels (R=0x12, G=0x34, B=0x56, A=0xFF) via staging blit */
    uint8_t pxRow[256 * 16];
    memset(pxRow, 0, sizeof(pxRow));
    for (int y = 0; y < 16; y++) {
      for (int x = 0; x < 16; x++) {
        pxRow[y * 256 + x * 4 + 0] = 0x12;
        pxRow[y * 256 + x * 4 + 1] = 0x34;
        pxRow[y * 256 + x * 4 + 2] = 0x56;
        pxRow[y * 256 + x * 4 + 3] = 0xFF;
      }
    }
    id<MTLBuffer> texStg = [gpu newBufferWithBytes:pxRow length:sizeof(pxRow) options:MTLResourceStorageModeShared];
    id<MTLCommandBuffer> tcb = [q commandBuffer];
    id<MTLBlitCommandEncoder> tb = [tcb blitCommandEncoder];
    [tb copyFromBuffer:texStg sourceOffset:0 sourceBytesPerRow:256 sourceBytesPerImage:0
            sourceSize:MTLSizeMake(16, 16, 1) toTexture:privTex destinationSlice:0 destinationLevel:0
     destinationOrigin:MTLOriginMake(0, 0, 0)];
    [tb endEncoding];
    [tcb commit];
    [tcb waitUntilCompleted];
    assert(tcb.status == MTLCommandBufferStatusCompleted);

    privTexH = parent.nextHandle++;
    assert(kmtl_ht_insert(&parent->_gfx.textures, (kmtl_handle_entry_t){
      .handle = privTexH, .client_id = cid, .flags = (uint32_t)privTex.storageMode,
      .obj = (__bridge_retained void *)privTex,
    }));
    KidoMetalTexJournal *tjPriv = [KidoMetalTexJournal new];
    tjPriv.desc = tdPriv;
    parent.textureJournals[@(privTexH)] = tjPriv;

    /* Texture view aliasing privTex */
    struct kmtl_texture_desc tdView = {0};
    tdView.texture_type = (uint32_t)MTLTextureType2D;
    tdView.pixel_format = (uint32_t)MTLPixelFormatRGBA8Unorm;
    tdView.parent_handle = privTexH;
    tdView.base_level = 0; tdView.level_count = 1;
    tdView.base_slice = 0; tdView.slice_count = 1;
    tdView.flags = KMTL_TEX_DESC_FLAG_VIEW;
    id<MTLTexture> viewTex = [privTex newTextureViewWithPixelFormat:MTLPixelFormatRGBA8Unorm
                                                        textureType:MTLTextureType2D
                                                             levels:NSMakeRange(0, 1)
                                                             slices:NSMakeRange(0, 1)];
    assert(viewTex != nil);
    viewTexH = parent.nextHandle++;
    assert(kmtl_ht_insert(&parent->_gfx.textures, (kmtl_handle_entry_t){
      .handle = viewTexH, .client_id = cid, .flags = (uint32_t)viewTex.storageMode,
      .obj = (__bridge_retained void *)viewTex,
    }));
    KidoMetalTexJournal *tjView = [KidoMetalTexJournal new];
    tjView.desc = tdView; tjView.parentJournal = tjPriv; tjView.parentTex = privTex;
    parent.textureJournals[@(viewTexH)] = tjView;

    /* Shared texture */
    struct kmtl_texture_desc tdSh = tdPriv;
    tdSh.storage_mode = KMTL_STORAGE_MODE_SHARED;
    id<MTLTexture> shTex = [gpu newTextureWithDescriptor:kmtl_build_mtl_texture_desc(gpu, &tdSh)];
    assert(shTex != nil);
    [shTex replaceRegion:MTLRegionMake2D(0, 0, 16, 16) mipmapLevel:0 withBytes:pxRow bytesPerRow:256];
    sharedTexH = parent.nextHandle++;
    assert(kmtl_ht_insert(&parent->_gfx.textures, (kmtl_handle_entry_t){
      .handle = sharedTexH, .client_id = cid, .flags = (uint32_t)shTex.storageMode,
      .obj = (__bridge_retained void *)shTex,
    }));
    KidoMetalTexJournal *tjSh = [KidoMetalTexJournal new];
    tjSh.desc = tdSh;
    parent.textureJournals[@(sharedTexH)] = tjSh;

    /* Depth32Float_Stencil8 private texture (exercises split depth+stencil blit!) */
    struct kmtl_texture_desc tdDS = tdPriv;
    tdDS.pixel_format = (uint32_t)MTLPixelFormatDepth32Float_Stencil8;
    tdDS.usage = (uint32_t)MTLTextureUsageRenderTarget;
    id<MTLTexture> dsTex = [gpu newTextureWithDescriptor:kmtl_build_mtl_texture_desc(gpu, &tdDS)];
    assert(dsTex != nil);
    dsTexH = parent.nextHandle++;
    assert(kmtl_ht_insert(&parent->_gfx.textures, (kmtl_handle_entry_t){
      .handle = dsTexH, .client_id = cid, .flags = (uint32_t)dsTex.storageMode,
      .obj = (__bridge_retained void *)dsTex,
    }));
    KidoMetalTexJournal *tjDS = [KidoMetalTexJournal new];
    tjDS.desc = tdDS;
    parent.textureJournals[@(dsTexH)] = tjDS;

    /* 6. Sampler + DepthStencilState + RenderPipelineState */
    struct kmtl_sampler_desc sd = {0};
    sd.min_filter = (uint32_t)MTLSamplerMinMagFilterLinear;
    sd.mag_filter = (uint32_t)MTLSamplerMinMagFilterLinear;
    sd.mip_filter = (uint32_t)MTLSamplerMipFilterNotMipmapped;
    sd.max_anisotropy = 1;
    sd.normalized_coordinates = 1;
    sd.lod_max_clamp = FLT_MAX;
    id<MTLSamplerState> samp = [gpu newSamplerStateWithDescriptor:kmtl_build_mtl_sampler_desc(&sd)];
    assert(samp != nil);
    sampH = parent.nextHandle++;
    assert(kmtl_ht_insert(&parent->_gfx.samplers, (kmtl_handle_entry_t){
      .handle = sampH, .client_id = cid, .obj = (__bridge_retained void *)samp,
    }));
    parent.samplerJournals[@(sampH)] = [NSData dataWithBytes:&sd length:sizeof(sd)];

    struct kmtl_depth_stencil_desc dsd = {0};
    dsd.depth_compare_function = (uint32_t)MTLCompareFunctionLess;
    dsd.depth_write_enabled = 1;
    id<MTLDepthStencilState> dsState = [gpu newDepthStencilStateWithDescriptor:kmtl_build_mtl_depth_stencil_desc(&dsd)];
    assert(dsState != nil);
    dsStateH = parent.nextHandle++;
    assert(kmtl_ht_insert(&parent->_gfx.depth_stencils, (kmtl_handle_entry_t){
      .handle = dsStateH, .client_id = cid, .obj = (__bridge_retained void *)dsState,
    }));
    parent.depthStencilJournals[@(dsStateH)] = [NSData dataWithBytes:&dsd length:sizeof(dsd)];

    struct kmtl_render_pipeline_desc rpd = {0};
    rpd.raster_sample_count = 1;
    rpd.flags = KMTL_RPSO_FLAG_RASTER_ENABLED;
    rpd.color_attachments[0].pixel_format = (uint32_t)MTLPixelFormatBGRA8Unorm;
    rpd.color_attachments[0].write_mask = 0xfu;
    NSData *rpdData = [NSData dataWithBytes:&rpd length:sizeof(rpd)];
    KidoMetalRenderPSOJournal *rj = [[KidoMetalRenderPSOJournal alloc] initWithVtxFn:fjVS fragFn:fjFS payload:rpdData];
    id<MTLRenderPipelineState> rpso =
        [[KidoMetalPipelineCache sharedCache] renderPSOForDevice:gpu journal:rj cacheHit:NULL error:&cerr];
    assert(rpso != nil && cerr == nil);
    rpsoH = parent.nextHandle++;
    assert(kmtl_ht_insert(&parent->_gfx.render_pipelines, (kmtl_handle_entry_t){
      .handle = rpsoH, .client_id = cid, .obj = (__bridge_retained void *)rpso,
    }));
    parent.renderPSOJournals[@(rpsoH)] = rj;

    /* 7. Display surface with 1 acquired drawable mid-frame. */
    [parent ensureSurfaceTableInit];
    uint64_t swapTexH[3] = {0};
    for (int i = 0; i < 3; i++) {
      id<MTLTexture> st = [parent allocateSwapchainTextureForDevice:gpu width:64 height:64
                                                        pixelFormat:MTLPixelFormatBGRA8Unorm
                                                    framebufferOnly:YES];
      assert(st != nil);
      uint64_t th = parent.nextHandle++;
      assert(kmtl_ht_insert(&parent->_gfx.textures, (kmtl_handle_entry_t){
        .handle = th, .client_id = cid,
        .flags = (uint32_t)st.storageMode | KMTL_TEX_ENTRY_FLAG_SWAPCHAIN,
        .obj = (__bridge_retained void *)st,
      }));
      swapTexH[i] = th;
    }
    surfH = parent.nextHandle++;
    kmtl_surface_t *sf = kmtl_surface_create(&parent->_surfaces, surfH, cid, 64, 64,
                                             (uint32_t)MTLPixelFormatBGRA8Unorm, 3, true, false, swapTexH);
    assert(sf != NULL);
    [parent attachAuxToSurface:sf];
    uint32_t acqSlot = 0;
    assert(kmtl_surface_acquire(sf, &acqSlot, &acquiredDrawId, &acquiredTexH));
  });

  /* 8. Host MTLSharedEvent counter */
  uint64_t evH = [parent createHostEventForClient:cid initialValue:42 error:&err];
  assert(evH != 0 && err == nil);
  id<MTLSharedEvent> parentEv = [parent hostEventForHandle:evH clientId:cid];
  assert(parentEv != nil && parentEv.signaledValue == 42);
  parentEv.signaledValue = 77;

  /* 9. Checkpoint parent -> statePath + snapShm */
  kmst_stats_t ckptStats = {0};
  assert([parent checkpointSyncToStatePath:statePath shmPath:snapShm stats:&ckptStats error:&err]);
  assert(err == nil);

  /* Verify header peek */
  kmst_header_t peek = {0};
  assert(kmst_peek_header(statePath.fileSystemRepresentation, &peek));
  assert(peek.magic == KMST_MAGIC && peek.version == KMST_VERSION);
  assert(peek.shm_limit_bytes == (64ULL << 20));
  assert((peek.flags & KMST_HDR_HAS_DISPLAY) != 0);

  /* 10. APFS CoW clone snapShm -> childShm (measure ms!) */
  uint64_t tc0 = now_ns();
  assert(clonefile(snapShm.fileSystemRepresentation, childShm.fileSystemRepresentation, 0) == 0);
  uint64_t tc1 = now_ns();

  /* 11. Restore into fresh child device with Black-Hole headless display */
  KidoMetalDevice *child = [[KidoMetalDevice alloc] initWithMemoryLimitBytes:(64ULL << 20)
                                                                     dormant:YES
                                                                     profile:prof
                                                                     display:nil
                                                                   tracePath:nil
                                                                       error:&err];
  assert(child != nil && err == nil);
  [child setCacheDirectory:cacheDir];

  kmst_stats_t restStats = {0};
  assert([child restoreSyncFromStatePath:statePath shmPath:childShm stats:&restStats error:&err]);
  assert(err == nil);
  /* Content-addressed cache MUST have hit all 3 pipelines (add, mul, render)! */
  assert(restStats.pso_cache_hits == 3);
  /* Child auto-rebound surface to Black-Hole headless display without popping up a window! */
  assert(child.display != nil && child.display.isHeadless);

  /* 12. Verify numerically identical handles, buffer CoW isolation, events, textures, render, surface! */
  dispatch_sync(child.deviceQueue, ^{
    assert(child.nextHandle == parent.nextHandle);
    assert(child.clients[@(cid)] != nil);
    KidoMetalClientState *ccs = child.clients[@(cid)];
    assert(ccs.compPage != nil && ccs.compPage->_hostPtr != NULL);

    KidoMetalObjEntry *cqEnt = child.queues[@(qH)];
    assert(cqEnt != nil);
    KidoMetalQueueState *cqs = (KidoMetalQueueState *)cqEnt.obj;
    assert(cqs.completedSeq == 5 && cqs.submittedSeq == 5);
    assert(cqs->_compSlot != NULL && cqs->_compSlot->completed_seq == 5 && cqs->_compSlot->generation == 3u);

    KidoMetalBufferSlot *cShared = child.buffers[@(bufSharedH)];
    KidoMetalBufferSlot *cPriv = child.buffers[@(bufPrivH)];
    assert(cShared != nil && !cShared.isPrivate && cShared.hostPtr != NULL);
    assert(cPriv != nil && cPriv.isPrivate && cPriv.mtlBuffer != nil);
    uint32_t *cu = (uint32_t *)cShared.hostPtr;
    assert(cu[0] == 110 && cu[255] == 365);

    /* Post-restore compute dispatches on child: +1000 then *3 (specialized function constant!) */
    id<MTLComputePipelineState> cPsoAdd = (id<MTLComputePipelineState>)child.pipelines[@(cpsoAddH)].obj;
    id<MTLComputePipelineState> cPsoMul = (id<MTLComputePipelineState>)child.pipelines[@(cpsoMulH)].obj;
    assert(cPsoAdd != nil && cPsoMul != nil);
    runAddDispatch(cqs.queue, cPsoAdd, cShared.mtlBuffer, 1000);
    assert(cu[0] == 1110 && cu[255] == 1365);
    runMulDispatch(cqs.queue, cPsoMul, cShared.mtlBuffer);
    assert(cu[0] == 3330 && cu[255] == 4095);

    /* Private buffer contents survived + child mutation stays isolated */
    assert(readPrivateBufByte(gpu, cqs.queue, cPriv.mtlBuffer, 0) == 0x5A);
    assert(readPrivateBufByte(gpu, cqs.queue, cPriv.mtlBuffer, 32767) == 0x5A);
    fillPrivateBuf(cqs.queue, cPriv.mtlBuffer, 0x33);
    assert(readPrivateBufByte(gpu, cqs.queue, cPriv.mtlBuffer, 0) == 0x33);

    /* Textures (private, shared, view, depth-stencil) survived with exact pixels */
    kmtl_handle_entry_t *tePriv = kmtl_ht_find(&child->_gfx.textures, privTexH);
    kmtl_handle_entry_t *teView = kmtl_ht_find(&child->_gfx.textures, viewTexH);
    kmtl_handle_entry_t *teSh = kmtl_ht_find(&child->_gfx.textures, sharedTexH);
    kmtl_handle_entry_t *teDS = kmtl_ht_find(&child->_gfx.textures, dsTexH);
    assert(tePriv && tePriv->obj && teView && teView->obj && teSh && teSh->obj && teDS && teDS->obj);
    uint8_t px[4] = {0};
    readPrivateTexPixel(gpu, cqs.queue, (__bridge id<MTLTexture>)tePriv->obj, px);
    assert(px[0] == 0x12 && px[1] == 0x34 && px[2] == 0x56 && px[3] == 0xFF);
    uint8_t vpx[4] = {0};
    readPrivateTexPixel(gpu, cqs.queue, (__bridge id<MTLTexture>)teView->obj, vpx);
    assert(vpx[0] == 0x12 && vpx[1] == 0x34 && vpx[2] == 0x56 && vpx[3] == 0xFF);
    uint8_t spx[4] = {0};
    [(__bridge id<MTLTexture>)teSh->obj getBytes:spx bytesPerRow:64 fromRegion:MTLRegionMake2D(0, 0, 1, 1) mipmapLevel:0];
    assert(spx[0] == 0x12 && spx[1] == 0x34 && spx[2] == 0x56 && spx[3] == 0xFF);

    /* Render pass using restored render PSO + sampler + texture into restored ACQUIRED swapchain drawable! */
    kmtl_handle_entry_t *rpE = kmtl_ht_find(&child->_gfx.render_pipelines, rpsoH);
    kmtl_handle_entry_t *saE = kmtl_ht_find(&child->_gfx.samplers, sampH);
    kmtl_handle_entry_t *dsE = kmtl_ht_find(&child->_gfx.depth_stencils, dsStateH);
    kmtl_handle_entry_t *acTexE = kmtl_ht_find(&child->_gfx.textures, acquiredTexH);
    assert(rpE && rpE->obj && saE && saE->obj && dsE && dsE->obj && acTexE && acTexE->obj);

    kmtl_surface_t *csf = kmtl_surface_find(&child->_surfaces, surfH, cid);
    assert(csf != NULL);
    uint32_t pSlotIdx = 0, pSlotGen = 0;
    uint64_t pTexH = 0;
    assert(kmtl_surface_begin_present(csf, acquiredDrawId, &pSlotIdx, &pTexH, &pSlotGen));
    assert(pTexH == acquiredTexH);

    id<MTLTexture> targetTex = (__bridge id<MTLTexture>)acTexE->obj;
    MTLRenderPassDescriptor *rpass = [MTLRenderPassDescriptor renderPassDescriptor];
    rpass.colorAttachments[0].texture = targetTex;
    rpass.colorAttachments[0].loadAction = MTLLoadActionClear;
    rpass.colorAttachments[0].storeAction = MTLStoreActionStore;
    rpass.colorAttachments[0].clearColor = MTLClearColorMake(0, 0, 0, 1);

    id<MTLCommandBuffer> rcb = [cqs.queue commandBuffer];
    id<MTLRenderCommandEncoder> renc = [rcb renderCommandEncoderWithDescriptor:rpass];
    [renc setRenderPipelineState:(__bridge id<MTLRenderPipelineState>)rpE->obj];
    [renc setFragmentTexture:(__bridge id<MTLTexture>)tePriv->obj atIndex:0];
    [renc setFragmentSamplerState:(__bridge id<MTLSamplerState>)saE->obj atIndex:0];
    [renc drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
    [renc endEncoding];

    dispatch_semaphore_t presSem = dispatch_semaphore_create(0);
    __block uint32_t presFlags = 0;
    [child.display presentTexture:targetTex
                     afterGuestCB:rcb
                      displaySync:NO
                            flags:0
                     targetTimeNs:0
                    minDurationNs:0
                       completion:^(uint64_t ts, uint32_t sfFlags) {
                         (void)ts;
                         presFlags = sfFlags;
                         dispatch_semaphore_signal(presSem);
                       }];
    [rcb commit];
    assert(dispatch_semaphore_wait(presSem, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)) == 0);
    assert((presFlags & KMTL_SURFACE_STATE_HIDDEN) != 0);
    assert((presFlags & KMTL_SURFACE_STATE_CLOSED) == 0);
    assert(kmtl_surface_finish_present(csf, pSlotIdx, pSlotGen));
  });

  /* Verify event continuity & isolation */
  id<MTLSharedEvent> childEv = [child hostEventForHandle:evH clientId:cid];
  assert(childEv != nil && childEv.signaledValue == 77);
  childEv.signaledValue = 99;
  assert(parentEv.signaledValue == 77);

  /* Verify parent buffers were 100% isolated from child's GPU writes! */
  dispatch_sync(parent.deviceQueue, ^{
    KidoMetalBufferSlot *pShared = parent.buffers[@(bufSharedH)];
    KidoMetalBufferSlot *pPriv = parent.buffers[@(bufPrivH)];
    KidoMetalQueueState *pqs = (KidoMetalQueueState *)parent.queues[@(qH)].obj;
    id<MTLComputePipelineState> pPsoAdd = (id<MTLComputePipelineState>)parent.pipelines[@(cpsoAddH)].obj;
    uint32_t *pu = (uint32_t *)pShared.hostPtr;
    assert(pu[0] == 110 && pu[255] == 365);
    runAddDispatch(pqs.queue, pPsoAdd, pShared.mtlBuffer, 1);
    assert(pu[0] == 111 && pu[255] == 366);
    assert(readPrivateBufByte(gpu, pqs.queue, pPriv.mtlBuffer, 0) == 0x5A);
  });

  /* 13. Corrupt / truncated checkpoint rejection */
  NSString *badPath = [tmpDir stringByAppendingPathComponent:@"bad.kmst"];
  [@"KXXX" writeToFile:badPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
  assert(!kmst_peek_header(badPath.fileSystemRepresentation, &peek));
  NSError *badErr = nil;
  assert(![child restoreSyncFromStatePath:badPath shmPath:childShm stats:NULL error:&badErr]);
  assert(badErr != nil);

  [parent shutdown];
  [child shutdown];
  [[NSFileManager defaultManager] removeItemAtPath:tmpDir error:nil];

  printf("metal_checkpoint_test: PASS (quiesce=%.2fms blit=%.2fms ser=%.2fms cow_clone=%.2fms restore=%.2fms pso_hits=%llu state=%lluB)\n",
         (double)ckptStats.quiesce_ns / 1e6,
         (double)ckptStats.blit_ns / 1e6,
         (double)ckptStats.serialize_ns / 1e6,
         (double)(tc1 - tc0) / 1e6,
         (double)restStats.restore_ns / 1e6,
         (unsigned long long)restStats.pso_cache_hits,
         (unsigned long long)ckptStats.state_bytes);
  return 0;
}

static uint8_t readPrivateBufByteAt(id<MTLDevice> dev, id<MTLCommandQueue> q, id<MTLBuffer> privBuf, size_t offset) {
  size_t aligned = offset & ~3ULL;
  size_t rem = offset - aligned;
  id<MTLBuffer> stg = [dev newBufferWithLength:4 options:MTLResourceStorageModeShared];
  assert(stg != nil);
  id<MTLCommandBuffer> cb = [q commandBuffer];
  id<MTLBlitCommandEncoder> b = [cb blitCommandEncoder];
  [b copyFromBuffer:privBuf sourceOffset:aligned toBuffer:stg destinationOffset:0 size:4];
  [b endEncoding];
  [cb commit];
  [cb waitUntilCompleted];
  assert(cb.status == MTLCommandBufferStatusCompleted);
  return ((const uint8_t *)stg.contents)[rem];
}

static void writeSyntheticSectionsKMST(NSString *path, uint64_t shmLimit, uint32_t secCount) {
  int fd = open(path.fileSystemRepresentation, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  assert(fd >= 0);
  kmst_header_t hdr = {0};
  hdr.magic = KMST_MAGIC;
  hdr.version = KMST_VERSION;
  hdr.host_page_size = (uint32_t)getpagesize();
  hdr.shm_limit_bytes = shmLimit;
  hdr.section_count = secCount;
  hdr.next_handle = 1;
  hdr.next_session_tok = 1;
  hdr.hotplug_next_gen = 1;
  assert(write(fd, &hdr, sizeof(hdr)) == (ssize_t)sizeof(hdr));
  kmst_sec_hdr_t sh = {.type = 0x7F00u, .count = 0, .payload_bytes = 0};
  for (uint32_t i = 0; i < secCount; i++) {
    assert(write(fd, &sh, sizeof(sh)) == (ssize_t)sizeof(sh));
  }
  close(fd);
}

static void testUncappedRuntimeAndStreaming(id<MTLDevice> gpu) API_AVAILABLE(macos(27.0)) {
  /* A. Hybrid completion tracker: 0-heap inline fast path + dynamic >1024 out-of-order + shrink. */
  {
    kmtl_done_tracker_t dt;
    kmtl_done_init(&dt);
    assert(dt.heap_bits == NULL && kmtl_done_cap_bits(&dt) == KMTL_DONE_INLINE_BITS);
    uint64_t comp = 0;
    uint64_t sub = 255;
    for (uint64_t s = 255; s >= 2; s--) {
      assert(kmtl_done_mark_and_advance(&dt, s, &comp, sub));
      assert(comp == 0);
    }
    assert(dt.heap_bits == NULL);
    assert(kmtl_done_mark_and_advance(&dt, 1, &comp, sub));
    assert(comp == 255);

    /* Promote dynamically beyond 256 & 1024 in-flight CBs. */
    sub = 255 + 1200;
    assert(kmtl_done_ensure_cap(&dt, comp, sub));
    assert(dt.heap_bits != NULL && kmtl_done_cap_bits(&dt) >= 1200);
    for (uint64_t s = sub; s >= 257; s--) {
      assert(kmtl_done_mark_and_advance(&dt, s, &comp, sub));
      assert(comp == 255);
    }
    assert(kmtl_done_mark_and_advance(&dt, 256, &comp, sub));
    assert(comp == sub);
    kmtl_done_maybe_shrink(&dt, comp, sub);
    assert(dt.heap_bits == NULL && kmtl_done_cap_bits(&dt) == KMTL_DONE_INLINE_BITS);

    /* Non-zero base wrap-around test across 1500 scrambled completions. */
    comp = 50000;
    sub = 51500;
    assert(kmtl_done_ensure_cap(&dt, comp, sub));
    for (uint64_t s = 50001; s <= 51500; s += 2) {
      assert(kmtl_done_mark_and_advance(&dt, s, &comp, sub));
    }
    assert(comp == 50001);
    for (uint64_t s = 51500; s >= 50002; s -= 2) {
      assert(kmtl_done_mark_and_advance(&dt, s, &comp, sub));
    }
    assert(comp == 51500);
    kmtl_done_maybe_shrink(&dt, comp, sub);
    assert(dt.heap_bits == NULL);

    /* Shrink hysteresis: stays on heap for in_flight > 128 (e.g. 200, 129), shrinks at <= 128. */
    comp = 0;
    sub = 300;
    assert(kmtl_done_ensure_cap(&dt, comp, sub));
    assert(dt.heap_bits != NULL);
    kmtl_done_maybe_shrink(&dt, 100, sub); /* in_flight = 200 > 128 */
    assert(dt.heap_bits != NULL);
    kmtl_done_maybe_shrink(&dt, 171, sub); /* in_flight = 129 > 128 */
    assert(dt.heap_bits != NULL);
    kmtl_done_maybe_shrink(&dt, 172, sub); /* in_flight = 128 <= 128 */
    assert(dt.heap_bits == NULL && kmtl_done_cap_bits(&dt) == KMTL_DONE_INLINE_BITS);
    kmtl_done_destroy(&dt);
  }

  /* B. Real Metal queue executing >300 concurrent CBs through hybrid tracker. */
  {
    id<MTLCommandQueue> mq = [gpu newCommandQueue];
    assert(mq != nil);
    KidoMetalQueueState *qs = [[KidoMetalQueueState alloc] initWithQueue:mq];
    dispatch_group_t grp = dispatch_group_create();
    const uint64_t totalCBs = 320;
    os_unfair_lock_lock(&qs->_completionLock);
    assert(kmtl_done_ensure_cap(&qs->_fastDone, 0, totalCBs));
    qs->_fastSubmittedSeq = totalCBs;
    os_unfair_lock_unlock(&qs->_completionLock);
    for (uint64_t seq = 1; seq <= totalCBs; seq++) {
      dispatch_group_enter(grp);
      id<MTLCommandBuffer> cb = [mq commandBuffer];
      assert(cb != nil);
      [cb addCompletedHandler:^(id<MTLCommandBuffer> cbuf) {
        (void)cbuf;
        os_unfair_lock_lock(&qs->_completionLock);
        (void)kmtl_done_mark_and_advance(&qs->_fastDone, seq, &qs->_fastCompletedSeq, qs->_fastSubmittedSeq);
        kmtl_done_maybe_shrink(&qs->_fastDone, qs->_fastCompletedSeq, qs->_fastSubmittedSeq);
        os_unfair_lock_unlock(&qs->_completionLock);
        dispatch_group_leave(grp);
      }];
      [cb commit];
    }
    assert(dispatch_group_wait(grp, dispatch_time(DISPATCH_TIME_NOW, 15 * NSEC_PER_SEC)) == 0);
    assert(qs->_fastCompletedSeq == totalCBs);
    assert(qs->_fastDone.heap_bits == NULL);
  }

  /* C. Dynamic pending presents list (>8 per CB) & lifted display dimension (>7680). */
  {
    kmtl_present_list_t pl = {0};
    for (uint32_t i = 0; i < 24; i++) {
      kmtl_pending_present_t item = {
        .surface_handle = 100 + i,
        .drawable_id = 1000 + i,
        .flags = 0,
        .target_time_ns = 0,
        .min_duration_ns = 0,
      };
      assert(kmtl_present_list_push(&pl, item));
    }
    assert(pl.count == 24 && pl.heap_items != NULL);
    const kmtl_pending_present_t *items = kmtl_present_list_items(&pl);
    for (uint32_t i = 0; i < 24; i++) {
      assert(items[i].surface_handle == 100 + i && items[i].drawable_id == 1000 + i);
    }
    kmtl_present_list_destroy(&pl);

    assert(KMTL_DISPLAY_MAX_DIM == KMTL_SURFACE_MAX_DIM);
    NSError *dErr = nil;
    KidoMetalDisplay *disp8k = [[KidoMetalDisplay alloc] initHeadlessWithDevice:gpu
                                                                          width:8192
                                                                         height:4320
                                                                    capturePath:nil
                                                                          error:&dErr];
    assert(disp8k != nil && dErr == nil);
    uint32_t bw = 0, bh = 0;
    [disp8k getGeometryOutWidth:&bw height:&bh windowWidth:NULL windowHeight:NULL scaleMilli:NULL stateFlags:NULL];
    assert(bw == 8192 && bh == 4320);
    [disp8k shutdown];
  }

  /* D. Uncapped default GPU memory limit (> 8 GiB on hosts with >16 GiB RAM). */
  {
    NSError *uErr = nil;
    kmtl_gpu_profile_t prof = {.mode = KMTL_GPU_MODE_GRAPHICS};
    KidoMetalDevice *defDev = [[KidoMetalDevice alloc] initWithMemoryLimitBytes:0
                                                                        dormant:NO
                                                                        profile:prof
                                                                        display:nil
                                                                      tracePath:nil
                                                                          error:&uErr];
    assert(defDev != nil && uErr == nil);
    assert(defDev.gpuDrainTimeoutMs == KMTL_DEF_DRAIN_MS);
    assert(defDev.quotas.max_clients == 0);
    assert(defDev.quotas.max_inflight_queue == 0);
    assert(defDev.quotas.max_inflight_global == 0);
    assert(defDev.quotas.max_queues_client == 0);
    assert(defDev.quotas.max_buffers_client == 0);
    assert(defDev.quotas.max_surfaces_client == 0);
    assert(defDev.quotas.max_active_compiles >= 16);

    uint64_t hostRam = 0;
    size_t sz = sizeof(hostRam);
    if (sysctlbyname("hw.memsize", &hostRam, &sz, NULL, 0) == 0 &&
        hostRam > (16ULL << 30) && gpu.recommendedMaxWorkingSetSize > (8ULL << 30)) {
      assert(defDev.memoryLimitBytes > (8ULL << 30));
    }
    [defDev shutdown];
  }

  /* E. Streaming checkpoint + mmap restore of >16 MiB private buffers, >64 queues,
        70 vs 257 section limits, and monotonic --gpu-drain-timeout EBUSY. */
  {
    char tmpTpl[] = "/tmp/kido-uncap-ckpt-XXXXXX";
    char *tmpDirC = mkdtemp(tmpTpl);
    assert(tmpDirC != NULL);
    NSString *tmpDir = @(tmpDirC);
    NSString *statePath = [tmpDir stringByAppendingPathComponent:@"stream.kmst"];
    NSString *shmPath = [tmpDir stringByAppendingPathComponent:@"stream.shm"];

    NSError *err = nil;
    kmtl_gpu_profile_t prof = {.mode = KMTL_GPU_MODE_GRAPHICS};
    const uint64_t lim = 64ULL << 20;
    KidoMetalDevice *src = [[KidoMetalDevice alloc] initWithMemoryLimitBytes:lim
                                                                     dormant:NO
                                                                     profile:prof
                                                                     display:nil
                                                                   tracePath:nil
                                                                       error:&err];
    assert(src != nil && err == nil);

    __block uint64_t bigNonZeroH = 0, bigZeroH = 0;
    uint64_t queueHandlesBuf[80] = {0};
    uint64_t *queueHandles = queueHandlesBuf;
    const uint64_t bigLen = 20ULL << 20; /* > KMST_STAGING_CHUNK (16 MiB) -> forces chunked streaming! */
    const uint32_t cid = 1;

    dispatch_sync(src.deviceQueue, ^{
      const kmtl_hotplug_slot_t *hs = kmtl_hotplug_find_slot_const(&src->_hotplug, 0);
      assert(hs != NULL);
      KidoMetalClientState *cs = [KidoMetalClientState new];
      cs.clientId = cid;
      cs.slotId = hs->slot_id;
      cs.slotGeneration = hs->generation;
      cs.allowGraphics = YES;
      cs.allowDisplay = YES;
      cs.slotGpu = gpu;
      cs.sessionToken = src.nextSessionToken++;

      uint64_t cpLen = src.hostPageSize;
      uint64_t cpOff = 0;
      assert(kmtl_shm_alloc(&src->_shmAlloc, cpLen, &cpOff));
      void *cpPtr = mmap(NULL, (size_t)cpLen, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
      assert(cpPtr != MAP_FAILED);
      KidoMetalCompletionPage *cp = [KidoMetalCompletionPage new];
      cp.clientId = cid;
      cp->_hostPtr = cpPtr;
      cp->_shmOffset = cpOff;
      cp->_len = cpLen;
      cp->_slotCount = KMTL_MAX_COMPLETION_SLOTS;
      cp->_usedMask = 0;
      cs.compPage = cp;
      src.clients[@(cid)] = cs;
      kmtl_gfx_register_client(&src->_gfx, cid, cs);

      /* Register 80 queues on 1 client (>64 completion slots): slots 1..64 get fast slots, 65..80 get 0. */
      for (uint32_t qi = 0; qi < 80; qi++) {
        id<MTLCommandQueue> q = [gpu newCommandQueue];
        assert(q != nil);
        KidoMetalQueueState *qs = [[KidoMetalQueueState alloc] initWithQueue:q];
        uint64_t qh = src.nextHandle++;
        if (qi < KMTL_MAX_COMPLETION_SLOTS) {
          cp->_usedMask |= (1ULL << qi);
          cp->_slotGen[qi] = 1u;
          qs.compPage = cp;
          qs.compSlotIndex = qi + 1u;
          qs.compGeneration = 1u;
          qs->_compSlot = (struct kmtl_queue_completion *)cp->_hostPtr + qi;
        }
        KidoMetalObjEntry *qe = [KidoMetalObjEntry new];
        qe.handle = qh;
        qe.clientId = cid;
        qe.obj = qs;
        src.queues[@(qh)] = qe;
        kmtl_gfx_register_queue(&src->_gfx, qh, cid, qs);
        queueHandles[qi] = qh;
      }
      assert(cp->_usedMask == UINT64_MAX);

      /* Allocate 20 MiB patterned private buffer + 20 MiB all-zero private buffer. */
      id<MTLCommandQueue> bq = [gpu newCommandQueue];
      id<MTLBuffer> p1 = [gpu newBufferWithLength:(NSUInteger)bigLen options:MTLResourceStorageModePrivate];
      id<MTLBuffer> p2 = [gpu newBufferWithLength:(NSUInteger)bigLen options:MTLResourceStorageModePrivate];
      assert(p1 != nil && p2 != nil);
      id<MTLCommandBuffer> cb = [bq commandBuffer];
      id<MTLBlitCommandEncoder> b = [cb blitCommandEncoder];
      [b fillBuffer:p1 range:NSMakeRange(0, (NSUInteger)(16ULL << 20)) value:0xA1];
      [b fillBuffer:p1 range:NSMakeRange((NSUInteger)(16ULL << 20), (NSUInteger)(4ULL << 20)) value:0xB2];
      [b fillBuffer:p2 range:NSMakeRange(0, (NSUInteger)bigLen) value:0x00];
      [b endEncoding];
      [cb commit];
      [cb waitUntilCompleted];
      assert(cb.status == MTLCommandBufferStatusCompleted);

      bigNonZeroH = src.nextHandle++;
      KidoMetalBufferSlot *s1 = [KidoMetalBufferSlot new];
      s1.handle = bigNonZeroH;
      s1.clientId = cid;
      s1.slotId = hs->slot_id;
      s1.isPrivate = YES;
      s1.resourceOptions = MTLResourceStorageModePrivate;
      s1.alignedLen = bigLen;
      s1.requestedLen = bigLen;
      s1.mtlBuffer = p1;
      src.buffers[@(bigNonZeroH)] = s1;
      kmtl_gfx_register_buffer(&src->_gfx, bigNonZeroH, cid, s1);

      bigZeroH = src.nextHandle++;
      KidoMetalBufferSlot *s2 = [KidoMetalBufferSlot new];
      s2.handle = bigZeroH;
      s2.clientId = cid;
      s2.slotId = hs->slot_id;
      s2.isPrivate = YES;
      s2.resourceOptions = MTLResourceStorageModePrivate;
      s2.alignedLen = bigLen;
      s2.requestedLen = bigLen;
      s2.mtlBuffer = p2;
      src.buffers[@(bigZeroH)] = s2;
      kmtl_gfx_register_buffer(&src->_gfx, bigZeroH, cid, s2);
    });

    /* Verify monotonic --gpu-drain-timeout returns EBUSY promptly under a single deadline. */
    src.gpuDrainTimeoutMs = 80;
    dispatch_group_enter(src.inFlightGroup);
    uint64_t dt0 = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
    NSError *busyErr = nil;
    BOOL busyOk = [src checkpointSyncToStatePath:statePath shmPath:shmPath stats:NULL error:&busyErr];
    uint64_t dtElapsedMs = (clock_gettime_nsec_np(CLOCK_UPTIME_RAW) - dt0) / 1000000ULL;
    dispatch_group_leave(src.inFlightGroup);
    assert(!busyOk && busyErr != nil && busyErr.code == EBUSY);
    assert(dtElapsedMs >= 70 && dtElapsedMs < 1500);
    dispatch_sync(src.deviceQueue, ^{
      assert(!src.drainingForSnapshot);
    });

    /* Verify concurrent drainingForSnapshot fails fast with EBUSY without clobbering active drain. */
    src.gpuDrainTimeoutMs = 2000;
    dispatch_group_enter(src.inFlightGroup);
    dispatch_semaphore_t firstDone = dispatch_semaphore_create(0);
    __block BOOL firstOk = NO;
    __block NSError *firstErr = nil;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
      firstOk = [src checkpointSyncToStatePath:statePath shmPath:shmPath stats:NULL error:&firstErr];
      dispatch_semaphore_signal(firstDone);
    });
    for (int w = 0; w < 200; w++) {
      __block BOOL isD = NO;
      dispatch_sync(src.deviceQueue, ^{ isD = src.drainingForSnapshot; });
      if (isD) break;
      usleep(2000);
    }
    uint64_t ct0 = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
    NSError *concErr = nil;
    BOOL concOk = [src checkpointSyncToStatePath:statePath shmPath:shmPath stats:NULL error:&concErr];
    uint64_t concMs = (clock_gettime_nsec_np(CLOCK_UPTIME_RAW) - ct0) / 1000000ULL;
    assert(!concOk && concErr != nil && concErr.code == EBUSY && concMs < 200);
    /* Active snapshot's drainingForSnapshot flag MUST still be YES (not clobbered!). */
    dispatch_sync(src.deviceQueue, ^{
      assert(src.drainingForSnapshot);
    });
    dispatch_group_leave(src.inFlightGroup);
    assert(dispatch_semaphore_wait(firstDone, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)) == 0);
    assert(firstOk && firstErr == nil);
    dispatch_sync(src.deviceQueue, ^{
      assert(!src.drainingForSnapshot);
    });

    /* Now restore normal drain timeout and perform streaming checkpoint. */
    src.gpuDrainTimeoutMs = KMTL_DEF_DRAIN_MS;
    kmst_stats_t sStats = {0};
    assert([src checkpointSyncToStatePath:statePath shmPath:shmPath stats:&sStats error:&err] && err == nil);
    /* 20 MiB non-zero streamed + 20 MiB zero compacted -> state_bytes in [20 MiB, 25 MiB). */
    assert(sStats.state_bytes >= bigLen && sStats.state_bytes < (25ULL << 20));

    /* kmst_peek_header rejects directories and non-regular files cleanly. */
    kmst_header_t dirPeek = {0};
    assert(!kmst_peek_header(tmpDir.fileSystemRepresentation, &dirPeek));

    KidoMetalDevice *dst = [[KidoMetalDevice alloc] initWithMemoryLimitBytes:lim
                                                                     dormant:NO
                                                                     profile:prof
                                                                     display:nil
                                                                   tracePath:nil
                                                                       error:&err];
    assert(dst != nil && err == nil);
    /* Operator-configured hotplug quotas and rate limiter must survive restore. */
    [dst setHotplugMaxSlots:12 ratePerSec:3.5 burst:5.0];
    kmst_stats_t rStats = {0};
    assert([dst restoreSyncFromStatePath:statePath shmPath:shmPath stats:&rStats error:&err] && err == nil);
    assert(rStats.state_bytes == sStats.state_bytes);

    dispatch_sync(dst.deviceQueue, ^{
      assert(dst->_hotplug.max_slots == 12u);
      assert(dst->_hotplug.limiter.rate_per_sec == 3.5);
      assert(dst->_hotplug.limiter.burst == 5.0);
      assert(dst.queues.count == 80);
      for (uint32_t qi = 0; qi < 80; qi++) {
        KidoMetalObjEntry *qe = dst.queues[@(queueHandles[qi])];
        assert(qe != nil);
        KidoMetalQueueState *qs = (KidoMetalQueueState *)qe.obj;
        if (qi < KMTL_MAX_COMPLETION_SLOTS) {
          assert(qs.compSlotIndex == qi + 1u && qs->_compSlot != NULL);
        } else {
          assert(qs.compSlotIndex == 0u && qs->_compSlot == NULL);
        }
      }
      id<MTLCommandQueue> vq = [gpu newCommandQueue];
      KidoMetalBufferSlot *rs1 = dst.buffers[@(bigNonZeroH)];
      KidoMetalBufferSlot *rs2 = dst.buffers[@(bigZeroH)];
      assert(rs1 != nil && rs1.mtlBuffer != nil && rs2 != nil && rs2.mtlBuffer != nil);
      assert(readPrivateBufByteAt(gpu, vq, rs1.mtlBuffer, 0) == 0xA1);
      assert(readPrivateBufByteAt(gpu, vq, rs1.mtlBuffer, (16ULL << 20) - 1) == 0xA1);
      assert(readPrivateBufByteAt(gpu, vq, rs1.mtlBuffer, (16ULL << 20)) == 0xB2);
      assert(readPrivateBufByteAt(gpu, vq, rs1.mtlBuffer, bigLen - 1) == 0xB2);
      assert(readPrivateBufByteAt(gpu, vq, rs2.mtlBuffer, 0) == 0x00);
      assert(readPrivateBufByteAt(gpu, vq, rs2.mtlBuffer, bigLen - 1) == 0x00);
    });

    /* Section count limit: 70 sections accepted, 257 sections (>256 ceiling) rejected. */
    NSString *sec70 = [tmpDir stringByAppendingPathComponent:@"sec70.kmst"];
    NSString *sec257 = [tmpDir stringByAppendingPathComponent:@"sec257.kmst"];
    writeSyntheticSectionsKMST(sec70, lim, 70);
    writeSyntheticSectionsKMST(sec257, lim, 257);
    /* Verify clearing explicit slot cap adopts hdr.hotplug_max_slots while preserving rate/burst. */
    [dst setHotplugMaxSlots:0 ratePerSec:2.0 burst:4.0];
    NSError *sErr = nil;
    assert([dst restoreSyncFromStatePath:sec70 shmPath:shmPath stats:NULL error:&sErr] && sErr == nil);
    dispatch_sync(dst.deviceQueue, ^{
      assert(dst->_hotplug.max_slots == 0u);
      assert(dst->_hotplug.limiter.rate_per_sec == 2.0);
      assert(dst->_hotplug.limiter.burst == 4.0);
    });
    sErr = nil;
    assert(![dst restoreSyncFromStatePath:sec257 shmPath:shmPath stats:NULL error:&sErr] && sErr != nil);

    [src shutdown];
    [dst shutdown];
    [[NSFileManager defaultManager] removeItemAtPath:tmpDir error:nil];
  }
}

API_AVAILABLE(macos(27.0))
static void testReadOnlyBaseAndTenantArchives(id<MTLDevice> gpu) {
  @autoreleasepool {
    NSString *tmpDir = [NSTemporaryDirectory()
        stringByAppendingPathComponent:[NSString stringWithFormat:@"kido-metal-base-tenant-%d-%llu",
                                                                  getpid(), (unsigned long long)now_ns()]];
    NSFileManager *fm = [NSFileManager defaultManager];
    assert([fm createDirectoryAtPath:tmpDir withIntermediateDirectories:YES attributes:nil error:nil]);
    NSString *baseDir = [tmpDir stringByAppendingPathComponent:@"base-ro"];
    NSString *tenantADir = [tmpDir stringByAppendingPathComponent:@"tenant-a"];
    NSString *tenantBDir = [tmpDir stringByAppendingPathComponent:@"tenant-b"];
    NSString *symBase = [tmpDir stringByAppendingPathComponent:@"sym-base"];
    NSString *symCache = [tmpDir stringByAppendingPathComponent:@"sym-cache"];

    NSString *mtlaName = [NSString stringWithFormat:@"pipelines-%llx.mtla", (unsigned long long)gpu.registryID];
    NSString *baseMtla = [baseDir stringByAppendingPathComponent:mtlaName];
    NSString *tenantAMtla = [tenantADir stringByAppendingPathComponent:mtlaName];
    NSString *tenantBMtla = [tenantBDir stringByAppendingPathComponent:mtlaName];

    KidoMetalPipelineCache *cache = [KidoMetalPipelineCache sharedCache];
    [cache reset];
    [cache setBaseArchiveDirectory:nil];
    [cache setCacheDirectory:baseDir];

    KidoMetalLibJournal *baseLibJ = [[KidoMetalLibJournal alloc] initWithKind:KMST_LIB_SOURCE
                                                                      payload:makeCompilePayload(kTestShaderMSL)];
    KidoMetalFnJournal *baseFnJ = [[KidoMetalFnJournal alloc] initWithLibJournal:baseLibJ
                                                                         payload:makeFunctionPayload("add_val", false, 0)
                                                                            name:@"add_val"];
    KidoMetalComputePSOJournal *basePsoJ = [[KidoMetalComputePSOJournal alloc] initWithFnJournal:baseFnJ maxTG:0 flags:0];

    NSError *err = nil;
    BOOL hit = NO;
    id<MTLComputePipelineState> psoBase = [cache computePSOForDevice:gpu journal:basePsoJ cacheHit:&hit error:&err];
    assert(psoBase != nil && err == nil && !hit);
    [cache flushBinaryArchiveForDevice:gpu];
    assert([fm fileExistsAtPath:baseMtla]);

    /* Freeze base archive directory and file read-only so any write attempt would fail. */
    assert(chmod(baseMtla.fileSystemRepresentation, 0400) == 0);
    assert(chmod(baseDir.fileSystemRepresentation, 0500) == 0);
    struct stat baseBefore;
    assert(lstat(baseMtla.fileSystemRepresentation, &baseBefore) == 0);

    /* Tenant A: hits base archive on add_val without duplicating into tenantA dir. */
    [cache reset];
    [cache setBaseArchiveDirectory:baseDir];
    [cache setCacheDirectory:tenantADir];
    hit = NO;
    id<MTLComputePipelineState> pA = [cache computePSOForDevice:gpu journal:basePsoJ cacheHit:&hit error:&err];
    assert(pA != nil && err == nil && hit);
    [cache flushBinaryArchiveForDevice:gpu];
    assert(![fm fileExistsAtPath:tenantAMtla]);

    /* Tenant A compiles a private shader: persisted only into tenantA dir, never baseDir. */
    const char *tenantAMSL =
        "#include <metal_stdlib>\n"
        "using namespace metal;\n"
        "kernel void tenant_xor(device uint32_t *buf [[buffer(0)]], uint tid [[thread_position_in_grid]]) {\n"
        "  buf[tid] ^= 0x55aau;\n"
        "}\n";
    KidoMetalLibJournal *tLibJ = [[KidoMetalLibJournal alloc] initWithKind:KMST_LIB_SOURCE
                                                                   payload:makeCompilePayload(tenantAMSL)];
    KidoMetalFnJournal *tFnJ = [[KidoMetalFnJournal alloc] initWithLibJournal:tLibJ
                                                                      payload:makeFunctionPayload("tenant_xor", false, 0)
                                                                         name:@"tenant_xor"];
    KidoMetalComputePSOJournal *tPsoJ = [[KidoMetalComputePSOJournal alloc] initWithFnJournal:tFnJ maxTG:0 flags:0];
    hit = NO;
    id<MTLComputePipelineState> pPrivA = [cache computePSOForDevice:gpu journal:tPsoJ cacheHit:&hit error:&err];
    assert(pPrivA != nil && err == nil && !hit);
    [cache flushBinaryArchiveForDevice:gpu];
    assert([fm fileExistsAtPath:tenantAMtla]);
    struct stat tASt;
    assert(lstat(tenantADir.fileSystemRepresentation, &tASt) == 0 && (tASt.st_mode & 0777) == 0700);

    /* Tenant A fork 2 (fresh cache state, same tenantADir + baseDir) hits BOTH base and tenant shaders! */
    [cache reset];
    [cache setBaseArchiveDirectory:baseDir];
    [cache setCacheDirectory:tenantADir];
    hit = NO;
    assert([cache computePSOForDevice:gpu journal:basePsoJ cacheHit:&hit error:&err] != nil && hit);
    hit = NO;
    assert([cache computePSOForDevice:gpu journal:tPsoJ cacheHit:&hit error:&err] != nil && hit);

    /* Tenant B (isolated tenantBDir + shared RO baseDir) hits base shader, misses Tenant A's private shader! */
    [cache reset];
    [cache setBaseArchiveDirectory:baseDir];
    [cache setCacheDirectory:tenantBDir];
    hit = NO;
    assert([cache computePSOForDevice:gpu journal:basePsoJ cacheHit:&hit error:&err] != nil && hit);
    hit = NO;
    assert([cache computePSOForDevice:gpu journal:tPsoJ cacheHit:&hit error:&err] != nil && !hit);
    assert(![fm fileExistsAtPath:tenantBMtla]);

    /* Base archive file remained byte-untouched and read-only throughout. */
    struct stat baseAfter;
    assert(lstat(baseMtla.fileSystemRepresentation, &baseAfter) == 0);
    assert(baseAfter.st_size == baseBefore.st_size);
    assert(baseAfter.st_ino == baseBefore.st_ino);

    /* Symlink rejection (including trailing-slash symlinks) on both baseArchiveDir and writable cacheDir. */
    assert(symlink(baseDir.fileSystemRepresentation, symBase.fileSystemRepresentation) == 0);
    assert(symlink(tenantADir.fileSystemRepresentation, symCache.fileSystemRepresentation) == 0);
    [cache reset];
    [cache setBaseArchiveDirectory:symBase];
    [cache setCacheDirectory:symCache];
    assert([cache baseBinaryArchiveForDevice:gpu] == nil);
    assert([cache binaryArchiveForDevice:gpu] == nil);
    assert([cache binaryArchivesForDevice:gpu].count == 0);

    [cache reset];
    [cache setBaseArchiveDirectory:[symBase stringByAppendingString:@"/"]];
    [cache setCacheDirectory:[symCache stringByAppendingString:@"/"]];
    assert([cache baseBinaryArchiveForDevice:gpu] == nil);
    assert([cache binaryArchiveForDevice:gpu] == nil);

    /* Reject aliasing writable cache directory to the 0500 RO base archive without mutating its mode. */
    [cache reset];
    [cache setBaseArchiveDirectory:baseDir];
    [cache setCacheDirectory:baseDir];
    assert([cache baseBinaryArchiveForDevice:gpu] != nil);
    assert([cache binaryArchiveForDevice:gpu] == nil);
    struct stat baseDirAfterAlias;
    assert(lstat(baseDir.fileSystemRepresentation, &baseDirAfterAlias) == 0);
    assert((baseDirAfterAlias.st_mode & 0777) == 0500);

    [cache setBaseArchiveDirectory:nil];
    [cache setCacheDirectory:nil];
    [cache reset];
    chmod(baseDir.fileSystemRepresentation, 0700);
    chmod(baseMtla.fileSystemRepresentation, 0600);
    [fm removeItemAtPath:tmpDir error:nil];
  }
}
static NSData *buildSyntheticMtlbV1(const char *const *names,
                                     const uint64_t *bcRels,
                                     const uint64_t *bcSizes,
                                     uint32_t fnCount,
                                     size_t bcAreaSize) {
  NSMutableData *fnEntries = [NSMutableData data];
  for (uint32_t i = 0; i < fnCount; i++) {
    NSMutableData *ent = [NSMutableData data];
    uint32_t placeholder = 0;
    [ent appendBytes:&placeholder length:4];
    const char *nm = names[i];
    uint16_t nlen = (uint16_t)(strlen(nm) + 1u);
    [ent appendBytes:"NAME" length:4];
    [ent appendBytes:&nlen length:2];
    [ent appendBytes:nm length:nlen];
    uint16_t t1 = 1u;
    uint8_t ftype = 2u;
    [ent appendBytes:"TYPE" length:4];
    [ent appendBytes:&t1 length:2];
    [ent appendBytes:&ftype length:1];
    uint16_t t24 = 24u;
    uint8_t offt[24] = {0};
    memcpy(offt + 16, &bcRels[i], 8);
    [ent appendBytes:"OFFT" length:4];
    [ent appendBytes:&t24 length:2];
    [ent appendBytes:offt length:24];
    uint16_t t8 = 8u;
    [ent appendBytes:"MDSZ" length:4];
    [ent appendBytes:&t8 length:2];
    [ent appendBytes:&bcSizes[i] length:8];
    [ent appendBytes:"ENDT" length:4];
    uint32_t esz = (uint32_t)ent.length;
    [ent replaceBytesInRange:NSMakeRange(0, 4) withBytes:&esz];
    [fnEntries appendData:ent];
  }

  uint64_t fnOff = 88u;
  uint64_t fnSz = (uint64_t)fnEntries.length;
  uint64_t bcOff = fnOff + 4u + fnSz;
  uint64_t bcSz = (uint64_t)bcAreaSize;
  NSMutableData *out = [NSMutableData dataWithLength:(NSUInteger)(bcOff + bcSz)];
  uint8_t *dst = (uint8_t *)out.mutableBytes;
  memcpy(dst, "MTLB", 4);
  uint16_t ver = 1u;
  memcpy(dst + 6, &ver, 2);
  memcpy(dst + 24, &fnOff, 8);
  memcpy(dst + 32, &fnSz, 8);
  memcpy(dst + 72, &bcOff, 8);
  memcpy(dst + 80, &bcSz, 8);
  memcpy(dst + fnOff, &fnCount, 4);
  memcpy(dst + fnOff + 4u, fnEntries.bytes, fnEntries.length);
  memset(dst + bcOff, 0x42, (size_t)bcSz);
  return out;
}

static void testMtlbV1UpgradeOverlapAndSizeCap(void) {
  const char *names[2] = {"fn_a", "fn_b"};
  uint64_t disjointRels[2] = {0u, 16u};
  uint64_t disjointSizes[2] = {16u, 16u};
  NSData *good = buildSyntheticMtlbV1(names, disjointRels, disjointSizes, 2u, 32u);
  NSData *upgraded = kmtl_upgrade_synthetic_mtlb_v1_to_v2(good);
  assert(upgraded != nil && upgraded.length > 88u);
  const uint8_t *ub = (const uint8_t *)upgraded.bytes;
  assert(memcmp(ub, "MTLB", 4) == 0 && ub[6] == 2u && ub[7] == 0u);

  /* Identical overlapping ranges (OOM amplification pattern) must be rejected. */
  uint64_t sameRels[2] = {0u, 0u};
  uint64_t sameSizes[2] = {16u, 16u};
  NSData *dup = buildSyntheticMtlbV1(names, sameRels, sameSizes, 2u, 32u);
  assert(kmtl_upgrade_synthetic_mtlb_v1_to_v2(dup) == nil);

  /* Partially overlapping ranges must also be rejected. */
  uint64_t partRels[2] = {0u, 8u};
  uint64_t partSizes[2] = {16u, 16u};
  NSData *part = buildSyntheticMtlbV1(names, partRels, partSizes, 2u, 32u);
  assert(kmtl_upgrade_synthetic_mtlb_v1_to_v2(part) == nil);
}

static void testWideGamutLayoutAndDisplayReadback(id<MTLDevice> gpu) API_AVAILABLE(macos(27.0)) {
  kmtl_pixfmt_info_t info = {0};
  assert(kmtl_pixel_format_layout((uint32_t)MTLPixelFormatBGRA10_XR, &info) && info.block_bytes == 8);
  assert(kmtl_pixel_format_layout((uint32_t)MTLPixelFormatBGRA10_XR_sRGB, &info) && info.block_bytes == 8);
  assert(kmtl_pixel_format_layout((uint32_t)MTLPixelFormatBGR10_XR, &info) && info.block_bytes == 4);
  assert(kmtl_pixel_format_layout((uint32_t)MTLPixelFormatBGR10_XR_sRGB, &info) && info.block_bytes == 4);

  NSError *err = nil;
  KidoMetalDisplay *disp = [[KidoMetalDisplay alloc] initHeadlessWithDevice:gpu
                                                                      width:64
                                                                     height:64
                                                                capturePath:nil
                                                                      error:&err];
  assert(disp != nil && err == nil);

  /* Fast stateFlags query (NULL geometry out-pointers) must reflect HIDDEN until readback attaches. */
  uint32_t sf = 0;
  [disp getGeometryOutWidth:NULL height:NULL windowWidth:NULL windowHeight:NULL scaleMilli:NULL stateFlags:&sf];
  assert((sf & KMTL_SURFACE_STATE_HIDDEN) != 0);

  __block uint32_t cbCount = 0;
  __block uint32_t cbBpr = 0;
  __block size_t cbLen = 0;
  disp.shouldReadbackFrame = ^BOOL(uint64_t nowNs, BOOL *syncNeededOut) {
    (void)nowNs;
    if (syncNeededOut) *syncNeededOut = NO;
    return YES;
  };
  disp.onReadbackPixels = ^(uint32_t w, uint32_t h, uint32_t pf, uint32_t bpr,
                            const uint8_t *px, size_t len, uint64_t tsUs) {
    (void)w; (void)h; (void)pf; (void)px; (void)tsUs;
    cbCount++;
    cbBpr = bpr;
    cbLen = len;
  };
  [disp getGeometryOutWidth:NULL height:NULL windowWidth:NULL windowHeight:NULL scaleMilli:NULL stateFlags:&sf];
  assert((sf & KMTL_SURFACE_STATE_HIDDEN) == 0);

  /* BGRA10_XR (8 Bpp) 16x16 texture readback uses 256B aligned stride and 4096B total size. */
  MTLTextureDescriptor *xrDesc = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA10_XR
                                                                                    width:16
                                                                                   height:16
                                                                                mipmapped:NO];
  xrDesc.storageMode = MTLStorageModePrivate;
  xrDesc.usage = MTLTextureUsageShaderRead | MTLTextureUsageRenderTarget;
  id<MTLTexture> xrTex = [gpu newTextureWithDescriptor:xrDesc];
  assert(xrTex != nil);
  [disp publishTextureNow:xrTex];
  assert(cbCount == 1 && cbBpr == 256 && cbLen == 256u * 16u);

  /* Invalid textures (Depth32Float, MSAA, Memoryless, 3D) must be rejected without throwing. */
  MTLTextureDescriptor *depthDesc = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatDepth32Float
                                                                                       width:16
                                                                                      height:16
                                                                                   mipmapped:NO];
  depthDesc.storageMode = MTLStorageModePrivate;
  depthDesc.usage = MTLTextureUsageRenderTarget;
  id<MTLTexture> depthTex = [gpu newTextureWithDescriptor:depthDesc];
  assert(depthTex != nil);
  [disp publishTextureNow:depthTex];
  assert(cbCount == 1);

  MTLTextureDescriptor *msaaDesc = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                                                                      width:16
                                                                                     height:16
                                                                                  mipmapped:NO];
  msaaDesc.textureType = MTLTextureType2DMultisample;
  msaaDesc.sampleCount = 4;
  msaaDesc.storageMode = MTLStorageModePrivate;
  msaaDesc.usage = MTLTextureUsageRenderTarget;
  id<MTLTexture> msaaTex = [gpu newTextureWithDescriptor:msaaDesc];
  assert(msaaTex != nil);
  [disp publishTextureNow:msaaTex];
  assert(cbCount == 1);

  MTLTextureDescriptor *mlDesc = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                                                                    width:16
                                                                                   height:16
                                                                                mipmapped:NO];
  mlDesc.storageMode = MTLStorageModeMemoryless;
  mlDesc.usage = MTLTextureUsageRenderTarget;
  id<MTLTexture> mlTex = [gpu newTextureWithDescriptor:mlDesc];
  assert(mlTex != nil);
  [disp publishTextureNow:mlTex];
  assert(cbCount == 1);

  [disp shutdown];
}

static void testMultiSlotFilterIdleSwapchainAndAlignment(id<MTLDevice> gpu) API_AVAILABLE(macos(27.0)) {
  char tmpTpl[] = "/tmp/kido-mckpt-multi-XXXXXX";
  char *tmpDirC = mkdtemp(tmpTpl);
  assert(tmpDirC != NULL);
  NSString *tmpDir = @(tmpDirC);
  NSString *statePath = [tmpDir stringByAppendingPathComponent:@"multi.kmst"];
  NSString *shmPath = [tmpDir stringByAppendingPathComponent:@"multi.shm"];
  NSString *idleStatePath = [tmpDir stringByAppendingPathComponent:@"idle.kmst"];
  NSString *idleShmPath = [tmpDir stringByAppendingPathComponent:@"idle.shm"];

  /* 1. Multi-slot checkpoint filtered to slot 1 into an external-SHM worker with max_slots = 1. */
  NSError *err = nil;
  kmtl_gpu_profile_t prof = {.mode = KMTL_GPU_MODE_GRAPHICS};
  KidoMetalDevice *src = [[KidoMetalDevice alloc] initWithMemoryLimitBytes:(64ULL << 20)
                                                                   dormant:NO
                                                                   profile:prof
                                                                   display:nil
                                                                 tracePath:nil
                                                                     error:&err];
  assert(src != nil && err == nil);

  __block uint64_t tex0H = 0, tex1H = 0, samp0H = 0, samp1H = 0, q0H = 0, q1H = 0, ev0H = 0, ev1H = 0;
  dispatch_sync(src.deviceQueue, ^{
    const kmtl_hotplug_slot_t *s0 = kmtl_hotplug_find_slot_const(&src->_hotplug, 0u);
    assert(s0 != NULL);
    uint32_t outSid = 0, outGen = 0;
    int32_t arc = kmtl_hotplug_attach(&src->_hotplug, 1000000000ULL, true, 1u, KMTL_MIN_LEASE_NS,
                                      (32ULL << 20), (32ULL << 20), 0u, 0u, s0->spec, &s0->info,
                                      &outSid, &outGen);
    assert(arc == KMTL_OK && outSid == 1u);
    src.slotGPUs[@(1u)] = gpu;

    /* Client 1 on slot 0, Client 2 on slot 1 (with allowRaytracing = YES). */
    for (uint32_t cid = 1u; cid <= 2u; cid++) {
      uint32_t sid = cid - 1u;
      const kmtl_hotplug_slot_t *hs = kmtl_hotplug_find_slot_const(&src->_hotplug, sid);
      KidoMetalClientState *cs = [KidoMetalClientState new];
      cs.clientId = cid;
      cs.slotId = sid;
      cs.slotGeneration = hs->generation;
      cs.allowGraphics = YES;
      cs.allowDisplay = YES;
      cs.allowRaytracing = (cid == 2u);
      cs.slotGpu = gpu;
      cs.sessionToken = src.nextSessionToken++;
      src.clients[@(cid)] = cs;
      kmtl_gfx_register_client(&src->_gfx, cid, cs);

      id<MTLCommandQueue> q = [gpu newCommandQueue];
      KidoMetalQueueState *qs = [[KidoMetalQueueState alloc] initWithQueue:q];
      uint64_t qh = src.nextHandle++;
      KidoMetalObjEntry *qe = [KidoMetalObjEntry new];
      qe.handle = qh; qe.clientId = cid; qe.obj = qs;
      src.queues[@(qh)] = qe;
      kmtl_gfx_register_queue(&src->_gfx, qh, cid, qs);
      if (cid == 1u) q0H = qh; else q1H = qh;

      struct kmtl_texture_desc td = {0};
      td.texture_type = (uint32_t)MTLTextureType2D;
      td.pixel_format = (uint32_t)MTLPixelFormatBGRA8Unorm;
      td.width = 8; td.height = 8; td.depth = 1;
      td.mipmap_level_count = 1; td.sample_count = 1; td.array_length = 1;
      td.storage_mode = KMTL_STORAGE_MODE_PRIVATE;
      td.usage = (uint32_t)MTLTextureUsageShaderRead;
      id<MTLTexture> t = [gpu newTextureWithDescriptor:kmtl_build_mtl_texture_desc(gpu, &td)];
      assert(t != nil);
      uint64_t th = src.nextHandle++;
      assert(kmtl_ht_insert(&src->_gfx.textures, (kmtl_handle_entry_t){
        .handle = th, .client_id = cid, .flags = (uint32_t)t.storageMode,
        .obj = (__bridge_retained void *)t,
      }));
      KidoMetalTexJournal *tj = [KidoMetalTexJournal new];
      tj.desc = td;
      src.textureJournals[@(th)] = tj;
      if (cid == 1u) tex0H = th; else tex1H = th;

      struct kmtl_sampler_desc sd = {0};
      sd.max_anisotropy = 1; sd.normalized_coordinates = 1; sd.lod_max_clamp = FLT_MAX;
      id<MTLSamplerState> sp = [gpu newSamplerStateWithDescriptor:kmtl_build_mtl_sampler_desc(&sd)];
      uint64_t sh = src.nextHandle++;
      assert(kmtl_ht_insert(&src->_gfx.samplers, (kmtl_handle_entry_t){
        .handle = sh, .client_id = cid, .obj = (__bridge_retained void *)sp,
      }));
      src.samplerJournals[@(sh)] = [NSData dataWithBytes:&sd length:sizeof(sd)];
      if (cid == 1u) samp0H = sh; else samp1H = sh;
    }
  });
  ev0H = [src createHostEventForClient:1u initialValue:11 error:&err];
  ev1H = [src createHostEventForClient:2u initialValue:22 error:&err];
  assert(ev0H != 0 && ev1H != 0);
  assert([src checkpointSyncToStatePath:statePath shmPath:shmPath stats:NULL error:&err]);

  /* Restore ONLY targetSlotId=1 into an external-SHM worker with max_slots=1. */
  size_t extLen = 64ULL << 20;
  void *extShm = mmap(NULL, extLen, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  assert(extShm != MAP_FAILED);
  KidoMetalDevice *worker = [[KidoMetalDevice alloc] initWithMemoryLimitBytes:extLen
                                                                      dormant:NO
                                                                      profile:prof
                                                                      display:nil
                                                                    tracePath:nil
                                                                        error:&err];
  assert(worker != nil && err == nil);
  worker.externalShmBase = extShm;
  [worker setHotplugMaxSlots:1u ratePerSec:0.0 burst:0.0];

  int ckptFD = open(statePath.fileSystemRepresentation, O_RDONLY | O_CLOEXEC);
  assert(ckptFD >= 0);
  assert([worker restoreForWorkerFD:ckptFD slotId:1u stats:NULL error:&err]);
  close(ckptFD);

  dispatch_sync(worker.deviceQueue, ^{
    assert(worker.clients[@(1u)] == nil);
    KidoMetalClientState *c2 = worker.clients[@(2u)];
    assert(c2 != nil && c2.slotId == 0u && c2.allowRaytracing == YES);
    assert(kmtl_hotplug_find_slot_const(&worker->_hotplug, 0u) != NULL);
    assert(kmtl_hotplug_find_slot_const(&worker->_hotplug, 1u) == NULL);
    assert(worker.queues[@(q0H)] == nil && worker.queues[@(q1H)] != nil);
    assert(kmtl_ht_find(&worker->_gfx.textures, tex0H) == NULL);
    assert(kmtl_ht_find(&worker->_gfx.textures, tex1H) != NULL);
    assert(kmtl_ht_find(&worker->_gfx.samplers, samp0H) == NULL);
    assert(kmtl_ht_find(&worker->_gfx.samplers, samp1H) != NULL);
    assert(worker.events[@(ev0H)] == nil && worker.events[@(ev1H)] != nil);
  });

  [worker shutdown];
  [src shutdown];

  /* 2. Idle swapchain desktop (lastPresentedTexHandle in FREE slot) restores exact pixels. */
  KidoMetalDisplay *dispSrc = [[KidoMetalDisplay alloc] initHeadlessWithDevice:gpu
                                                                         width:16
                                                                        height:16
                                                                   capturePath:nil
                                                                         error:&err];
  assert(dispSrc != nil);
  KidoMetalDevice *idleSrc = [[KidoMetalDevice alloc] initWithMemoryLimitBytes:(64ULL << 20)
                                                                       dormant:NO
                                                                       profile:prof
                                                                       display:dispSrc
                                                                     tracePath:nil
                                                                         error:&err];
  assert(idleSrc != nil);
  dispatch_sync(idleSrc.deviceQueue, ^{
    const kmtl_hotplug_slot_t *s0 = kmtl_hotplug_find_slot_const(&idleSrc->_hotplug, 0u);
    KidoMetalClientState *cs = [KidoMetalClientState new];
    cs.clientId = 1u; cs.slotId = 0u; cs.slotGeneration = s0->generation;
    cs.allowGraphics = YES; cs.allowDisplay = YES; cs.slotGpu = gpu;
    cs.sessionToken = idleSrc.nextSessionToken++;
    idleSrc.clients[@(1u)] = cs;
    kmtl_gfx_register_client(&idleSrc->_gfx, 1u, cs);

    [idleSrc ensureSurfaceTableInit];
    uint64_t swapH[2] = {0};
    id<MTLTexture> swap0 = nil;
    for (int i = 0; i < 2; i++) {
      id<MTLTexture> st = [idleSrc allocateSwapchainTextureForDevice:gpu width:16 height:16
                                                         pixelFormat:MTLPixelFormatBGRA8Unorm
                                                     framebufferOnly:YES];
      assert(st != nil);
      if (i == 0) swap0 = st;
      uint64_t th = idleSrc.nextHandle++;
      assert(kmtl_ht_insert(&idleSrc->_gfx.textures, (kmtl_handle_entry_t){
        .handle = th, .client_id = 1u,
        .flags = (uint32_t)st.storageMode | KMTL_TEX_ENTRY_FLAG_SWAPCHAIN,
        .obj = (__bridge_retained void *)st,
      }));
      swapH[i] = th;
    }
    /* Upload deterministic BGRA bytes (0x44, 0x88, 0xCC, 0xFF) into swap0, then finish present -> FREE! */
    uint8_t pxData[256 * 16];
    for (int y = 0; y < 16; y++) {
      for (int x = 0; x < 16; x++) {
        pxData[y * 256 + x * 4 + 0] = 0x44;
        pxData[y * 256 + x * 4 + 1] = 0x88;
        pxData[y * 256 + x * 4 + 2] = 0xCC;
        pxData[y * 256 + x * 4 + 3] = 0xFF;
      }
    }
    id<MTLCommandQueue> q = [gpu newCommandQueue];
    id<MTLBuffer> stg = [gpu newBufferWithBytes:pxData length:sizeof(pxData) options:MTLResourceStorageModeShared];
    id<MTLCommandBuffer> cb = [q commandBuffer];
    id<MTLBlitCommandEncoder> b = [cb blitCommandEncoder];
    [b copyFromBuffer:stg sourceOffset:0 sourceBytesPerRow:256 sourceBytesPerImage:0
           sourceSize:MTLSizeMake(16, 16, 1) toTexture:swap0 destinationSlice:0 destinationLevel:0
    destinationOrigin:MTLOriginMake(0, 0, 0)];
    [b endEncoding];
    [cb commit];
    [cb waitUntilCompleted];
    assert(cb.status == MTLCommandBufferStatusCompleted);

    uint64_t sh = idleSrc.nextHandle++;
    kmtl_surface_t *sf = kmtl_surface_create(&idleSrc->_surfaces, sh, 1u, 16, 16,
                                             (uint32_t)MTLPixelFormatBGRA8Unorm, 2, true, false, swapH);
    assert(sf != NULL);
    [idleSrc attachAuxToSurface:sf];
    uint32_t acqSlot = 0, pSlot = 0, pGen = 0;
    uint64_t drawId = 0, acqTex = 0, pTex = 0;
    assert(kmtl_surface_acquire(sf, &acqSlot, &drawId, &acqTex));
    assert(kmtl_surface_begin_present(sf, drawId, &pSlot, &pTex, &pGen));
    idleSrc.lastPresentedTexHandle = pTex;
    assert(kmtl_surface_finish_present(sf, pSlot, pGen));
    assert(sf->slots[pSlot].state == KMTL_SWAP_SLOT_FREE);
  });
  assert([idleSrc checkpointSyncToStatePath:idleStatePath shmPath:idleShmPath stats:NULL error:&err]);

  KidoMetalDisplay *dispDst = [[KidoMetalDisplay alloc] initHeadlessWithDevice:gpu
                                                                         width:16
                                                                        height:16
                                                                   capturePath:nil
                                                                         error:&err];
  assert(dispDst != nil);
  uint8_t restoredPxBuf[4] = {0};
  uint8_t *restoredPx = restoredPxBuf;
  __block BOOL gotFrame = NO;
  dispDst.shouldReadbackFrame = ^BOOL(uint64_t nowNs, BOOL *syncNeededOut) {
    (void)nowNs;
    if (syncNeededOut) *syncNeededOut = NO;
    return YES;
  };
  dispDst.onReadbackPixels = ^(uint32_t w, uint32_t h, uint32_t pf, uint32_t bpr,
                               const uint8_t *px, size_t len, uint64_t tsUs) {
    (void)w; (void)h; (void)pf; (void)bpr; (void)tsUs;
    if (len >= 4) {
      memcpy(restoredPx, px, 4);
      gotFrame = YES;
    }
  };
  KidoMetalDevice *idleDst = [[KidoMetalDevice alloc] initWithMemoryLimitBytes:extLen
                                                                       dormant:NO
                                                                       profile:prof
                                                                       display:dispDst
                                                                     tracePath:nil
                                                                         error:&err];
  assert(idleDst != nil);
  idleDst.externalShmBase = extShm;
  int idleFD = open(idleStatePath.fileSystemRepresentation, O_RDONLY | O_CLOEXEC);
  assert(idleFD >= 0);
  assert([idleDst restoreForWorkerFD:idleFD slotId:0u stats:NULL error:&err]);
  close(idleFD);
  assert(gotFrame && restoredPx[0] == 0x44 && restoredPx[1] == 0x88 &&
         restoredPx[2] == 0xCC && restoredPx[3] == 0xFF);

  /* 3. Unaligned external SHM completion-page and shared-buffer offsets must fail closed. */
  {
    NSString *badCpPath = [tmpDir stringByAppendingPathComponent:@"unaligned-cp.kmst"];
    NSMutableData *buf = [NSMutableData data];
    kmst_header_t hdr = {0};
    hdr.magic = KMST_MAGIC;
    hdr.version = KMST_VERSION;
    hdr.host_page_size = (uint32_t)getpagesize();
    hdr.shm_limit_bytes = extLen;
    hdr.section_count = 1u;
    hdr.next_handle = 1u;
    hdr.next_session_tok = 1u;
    hdr.hotplug_next_gen = 1u;
    [buf appendBytes:&hdr length:sizeof(hdr)];

    NSMutableData *sec = [NSMutableData data];
    uint32_t cid = 1u, sid = 0u, sgen = 1u, cflags = 8u;
    uint64_t tok = 1u, cpOff = 64u, cpLen = (uint64_t)getpagesize(), usedMask = 0u;
    uint32_t slotCnt = 1u;
    uint32_t slotGenArr[KMTL_MAX_COMPLETION_SLOTS] = {0};
    [sec appendBytes:&cid length:4];
    [sec appendBytes:&sid length:4];
    [sec appendBytes:&sgen length:4];
    [sec appendBytes:&cflags length:4];
    [sec appendBytes:&tok length:8];
    [sec appendBytes:&cpOff length:8];
    [sec appendBytes:&cpLen length:8];
    [sec appendBytes:&slotCnt length:4];
    [sec appendBytes:&usedMask length:8];
    [sec appendBytes:slotGenArr length:sizeof(slotGenArr)];
    kmst_sec_hdr_t sh = {.type = KMST_SEC_CLIENTS, .count = 1u, .payload_bytes = (uint64_t)sec.length};
    [buf appendBytes:&sh length:sizeof(sh)];
    [buf appendData:sec];
    assert([buf writeToFile:badCpPath atomically:YES]);

    int badFD = open(badCpPath.fileSystemRepresentation, O_RDONLY | O_CLOEXEC);
    assert(badFD >= 0);
    NSError *alignErr = nil;
    assert(![idleDst restoreForWorkerFD:badFD slotId:0u stats:NULL error:&alignErr]);
    assert(alignErr != nil);
    close(badFD);
  }
  {
    NSString *badBufPath = [tmpDir stringByAppendingPathComponent:@"unaligned-buf.kmst"];
    NSMutableData *buf = [NSMutableData data];
    kmst_header_t hdr = {0};
    hdr.magic = KMST_MAGIC;
    hdr.version = KMST_VERSION;
    hdr.host_page_size = (uint32_t)getpagesize();
    hdr.shm_limit_bytes = extLen;
    hdr.section_count = 2u;
    hdr.next_handle = 2u;
    hdr.next_session_tok = 1u;
    hdr.hotplug_next_gen = 1u;
    [buf appendBytes:&hdr length:sizeof(hdr)];

    /* Client 1 */
    NSMutableData *csec = [NSMutableData data];
    uint32_t cid = 1u, sid = 0u, sgen = 1u, cflags = 0u;
    uint64_t tok = 1u;
    [csec appendBytes:&cid length:4];
    [csec appendBytes:&sid length:4];
    [csec appendBytes:&sgen length:4];
    [csec appendBytes:&cflags length:4];
    [csec appendBytes:&tok length:8];
    kmst_sec_hdr_t csh = {.type = KMST_SEC_CLIENTS, .count = 1u, .payload_bytes = (uint64_t)csec.length};
    [buf appendBytes:&csh length:sizeof(csh)];
    [buf appendData:csec];

    /* Shared buffer with unaligned shmOff = 64 */
    NSMutableData *bsec = [NSMutableData data];
    uint64_t bh = 1u, resOpts = 0u, shmOff = 64u, alignedLen = (uint64_t)getpagesize(), reqLen = 256u, dataLen = 0u;
    uint32_t isPriv = 0u;
    uint8_t dataKind = KMST_DATA_NONE;
    [bsec appendBytes:&bh length:8];
    [bsec appendBytes:&cid length:4];
    [bsec appendBytes:&sid length:4];
    [bsec appendBytes:&isPriv length:4];
    [bsec appendBytes:&resOpts length:8];
    [bsec appendBytes:&shmOff length:8];
    [bsec appendBytes:&alignedLen length:8];
    [bsec appendBytes:&reqLen length:8];
    [bsec appendBytes:&dataKind length:1];
    [bsec appendBytes:&dataLen length:8];
    kmst_sec_hdr_t bsh = {.type = KMST_SEC_BUFFERS, .count = 1u, .payload_bytes = (uint64_t)bsec.length};
    [buf appendBytes:&bsh length:sizeof(bsh)];
    [buf appendData:bsec];
    assert([buf writeToFile:badBufPath atomically:YES]);

    int badFD = open(badBufPath.fileSystemRepresentation, O_RDONLY | O_CLOEXEC);
    assert(badFD >= 0);
    NSError *alignErr = nil;
    assert(![idleDst restoreForWorkerFD:badFD slotId:0u stats:NULL error:&alignErr]);
    assert(alignErr != nil);
    close(badFD);
  }

  [idleDst shutdown];
  [idleSrc shutdown];
  munmap(extShm, extLen);
  [[NSFileManager defaultManager] removeItemAtPath:tmpDir error:nil];
}

API_AVAILABLE(macos(27.0))
static void testCompositorCapabilitiesBicubicAndLinkedFunctions(id<MTLDevice> gpu) {
  /* 1. Advertised GPU family mask must stay within kmtl_proto.h wire-supported families. */
  NSError *err = nil;
  kmtl_gpu_profile_t prof = {.mode = KMTL_GPU_MODE_GRAPHICS};
  KidoMetalDevice *dev = [[KidoMetalDevice alloc] initWithMemoryLimitBytes:(64ULL << 20)
                                                                   dormant:NO
                                                                   profile:prof
                                                                   display:nil
                                                                 tracePath:nil
                                                                     error:&err];
  assert(dev != nil && err == nil);
  const kmtl_hotplug_slot_t *s0 = kmtl_hotplug_find_slot_const(&dev->_hotplug, 0u);
  assert(s0 != NULL);
  uint64_t fam = s0->info.gpu_family_mask;
  uint64_t unsupportedMask = KMTL_FAM_APPLE1 | KMTL_FAM_APPLE2 | KMTL_FAM_APPLE3 | KMTL_FAM_APPLE4 |
                             KMTL_FAM_APPLE5 | KMTL_FAM_APPLE6 | KMTL_FAM_APPLE7 | KMTL_FAM_APPLE8 |
                             KMTL_FAM_APPLE9 | KMTL_FAM_APPLE10 | KMTL_FAM_MAC2 | KMTL_FAM_METAL4;
  assert((fam & unsupportedMask) == 0ULL);
  assert((fam & (KMTL_FAM_COMMON1 | KMTL_FAM_COMMON2 | KMTL_FAM_COMMON3 | KMTL_FAM_METAL3)) ==
         (KMTL_FAM_COMMON1 | KMTL_FAM_COMMON2 | KMTL_FAM_COMMON3 | KMTL_FAM_METAL3));
  assert((s0->info.flags & (KMTL_FEAT_GRAPHICS | KMTL_FEAT_IOSURFACE | KMTL_FEAT_NATIVE_METALLIB)) ==
         (KMTL_FEAT_GRAPHICS | KMTL_FEAT_IOSURFACE | KMTL_FEAT_NATIVE_METALLIB));
  [dev shutdown];

  /* 2. Bicubic sampler filter (2) must validate, create on host GPU, and reject > 2. */
  struct kmtl_sampler_desc sd = {0};
  sd.min_filter = 2u;
  sd.mag_filter = 2u;
  sd.mip_filter = (uint32_t)MTLSamplerMipFilterNotMipmapped;
  sd.max_anisotropy = 1u;
  sd.normalized_coordinates = 1u;
  sd.lod_max_clamp = FLT_MAX;
  MTLSamplerDescriptor *sdesc = kmtl_build_mtl_sampler_desc(&sd);
  assert(sdesc != nil);
  assert((uint32_t)sdesc.minFilter == 2u && (uint32_t)sdesc.magFilter == 2u);
  id<MTLSamplerState> samp = [gpu newSamplerStateWithDescriptor:sdesc];
  assert(samp != nil);
  sd.min_filter = 3u;
  assert(kmtl_build_mtl_sampler_desc(&sd) == nil);

  /* 3. Sibling [[visible]] functions in a library must attach as private linkedFunctions. */
  NSString *src =
      @"#include <metal_stdlib>\n"
       "using namespace metal;\n"
       "[[visible]] float4 tint_helper(float4 c) { return c * float4(0.5, 1.0, 0.75, 1.0); }\n"
       "vertex float4 linked_vs(uint vid [[vertex_id]]) {\n"
       "  float2 p = float2((vid == 1) ? 3.0 : -1.0, (vid == 2) ? 3.0 : -1.0);\n"
       "  return float4(p, 0.0, 1.0);\n"
       "}\n"
       "fragment float4 linked_fs() { return float4(1.0, 0.5, 0.25, 1.0); }\n";
  id<MTLLibrary> lib = [gpu newLibraryWithSource:src options:nil error:&err];
  assert(lib != nil && err == nil);
  MTLLinkedFunctions *lf = kmtl_linked_functions_for_library(lib, @"linked_fs");
  assert(lf != nil);
  assert(lf.privateFunctions.count == 1);
  assert([lf.privateFunctions.firstObject.name isEqualToString:@"tint_helper"]);
  assert(lf.privateFunctions.firstObject.functionType == MTLFunctionTypeVisible);

  /* Single-function library fast path returns nil. */
  NSString *singleSrc =
      @"#include <metal_stdlib>\n"
       "using namespace metal;\n"
       "kernel void solo_k(device uint *p [[buffer(0)]], uint i [[thread_position_in_grid]]) { p[i] = i; }\n";
  id<MTLLibrary> soloLib = [gpu newLibraryWithSource:singleSrc options:nil error:&err];
  assert(soloLib != nil && err == nil);
  assert(kmtl_linked_functions_for_library(soloLib, @"solo_k") == nil);

  /* KidoMetalPipelineCache renderPSOForDevice: restores pipeline with linked visible functions. */
  struct kmtl_compile_opts co = {0};
  NSData *srcUtf8 = [src dataUsingEncoding:NSUTF8StringEncoding];
  co.source_len = (uint32_t)srcUtf8.length;
  NSMutableData *libPayload = [NSMutableData dataWithBytes:&co length:sizeof(co)];
  [libPayload appendData:srcUtf8];
  KidoMetalLibJournal *lj = [[KidoMetalLibJournal alloc] initWithKind:KMST_LIB_SOURCE payload:libPayload];

  struct kmtl_function_req vfr = {.name_len = 9u, .num_constants = 0u};
  NSMutableData *vfp = [NSMutableData dataWithBytes:&vfr length:sizeof(vfr)];
  [vfp appendBytes:"linked_vs" length:9];
  while (vfp.length % 8 != 0) { uint8_t z = 0; [vfp appendBytes:&z length:1]; }
  KidoMetalFnJournal *vfj = [[KidoMetalFnJournal alloc] initWithLibJournal:lj payload:vfp name:@"linked_vs"];

  struct kmtl_function_req ffr = {.name_len = 9u, .num_constants = 0u};
  NSMutableData *ffp = [NSMutableData dataWithBytes:&ffr length:sizeof(ffr)];
  [ffp appendBytes:"linked_fs" length:9];
  while (ffp.length % 8 != 0) { uint8_t z = 0; [ffp appendBytes:&z length:1]; }
  KidoMetalFnJournal *ffj = [[KidoMetalFnJournal alloc] initWithLibJournal:lj payload:ffp name:@"linked_fs"];

  struct kmtl_render_pipeline_desc rpd = {0};
  rpd.raster_sample_count = 1u;
  rpd.flags = KMTL_RPSO_FLAG_RASTER_ENABLED;
  rpd.color_attachments[0].pixel_format = (uint32_t)MTLPixelFormatBGRA8Unorm;
  rpd.color_attachments[0].write_mask = 0xfu;
  NSData *rpdData = [NSData dataWithBytes:&rpd length:sizeof(rpd)];
  KidoMetalRenderPSOJournal *rj = [[KidoMetalRenderPSOJournal alloc] initWithVtxFn:vfj fragFn:ffj payload:rpdData];

  [[KidoMetalPipelineCache sharedCache] reset];
  id<MTLRenderPipelineState> rpso =
      [[KidoMetalPipelineCache sharedCache] renderPSOForDevice:gpu journal:rj cacheHit:NULL error:&err];
  assert(rpso != nil && err == nil);
  [[KidoMetalPipelineCache sharedCache] reset];
}
API_AVAILABLE(macos(27.0))
@interface KidoTestRPCElem : NSObject {
@public
  NSMutableData *_readBuf;
  NSUInteger _readPos;
  NSMutableData *_writeData;
  NSUInteger _writeCap;
  dispatch_semaphore_t _doneSem;
}
- (instancetype)initWithReq:(const struct kmtl_req_hdr *)req
                    payload:(const void *)payload
                 payloadLen:(uint32_t)payloadLen
                   writeCap:(NSUInteger)writeCap;
@end

@implementation KidoTestRPCElem
- (instancetype)initWithReq:(const struct kmtl_req_hdr *)req
                    payload:(const void *)payload
                 payloadLen:(uint32_t)payloadLen
                   writeCap:(NSUInteger)writeCap {
  self = [super init];
  if (self) {
    _readBuf = [NSMutableData dataWithLength:sizeof(*req) + payloadLen];
    uint8_t *dst = (uint8_t *)_readBuf.mutableBytes;
    memcpy(dst, req, sizeof(*req));
    if (payload && payloadLen > 0) memcpy(dst + sizeof(*req), payload, payloadLen);
    _readPos = 0;
    _writeCap = writeCap;
    _writeData = [NSMutableData dataWithCapacity:MIN(writeCap, (NSUInteger)4096)];
    _doneSem = dispatch_semaphore_create(0);
  }
  return self;
}
- (NSUInteger)readBuffersAvailableByteCount {
  return (_readPos <= _readBuf.length) ? (_readBuf.length - _readPos) : 0;
}
- (BOOL)readBytesIntoBuffer:(void *)buf exactLength:(NSUInteger)length error:(NSError **)errOut {
  if (length > [self readBuffersAvailableByteCount]) {
    if (errOut) *errOut = [NSError errorWithDomain:@"test" code:EINVAL userInfo:nil];
    return NO;
  }
  if (length > 0) {
    memcpy(buf, (const uint8_t *)_readBuf.bytes + _readPos, length);
    _readPos += length;
  }
  return YES;
}
- (NSData *)readBytesWithExactLength:(NSUInteger)length error:(NSError **)errOut {
  if (length > [self readBuffersAvailableByteCount]) {
    if (errOut) *errOut = [NSError errorWithDomain:@"test" code:EINVAL userInfo:nil];
    return nil;
  }
  NSData *d = [NSData dataWithBytes:(const uint8_t *)_readBuf.bytes + _readPos length:length];
  _readPos += length;
  return d;
}
- (NSUInteger)writeBuffersAvailableByteCount {
  return (_writeData.length <= _writeCap) ? (_writeCap - _writeData.length) : 0;
}
- (BOOL)writeBuffer:(const void *)buf exactLength:(NSUInteger)length error:(NSError **)errOut {
  if (length > [self writeBuffersAvailableByteCount]) {
    if (errOut) *errOut = [NSError errorWithDomain:@"test" code:ENOSPC userInfo:nil];
    return NO;
  }
  if (length > 0) [_writeData appendBytes:buf length:length];
  return YES;
}
- (void)returnToQueue {
  dispatch_semaphore_signal(_doneSem);
}
@end

API_AVAILABLE(macos(27.0))
static struct kmtl_resp_hdr testDevRPC(KidoMetalDevice *dev,
                                       uint32_t opcode,
                                       uint32_t cid,
                                       uint64_t handle,
                                       uint64_t arg0,
                                       uint64_t arg1,
                                       const void *inData,
                                       uint32_t inLen,
                                       void *outBuf,
                                       uint32_t outCap) {
  struct kmtl_req_hdr req = {0};
  req.magic = KMTL_MAGIC;
  req.version = KMTL_PROTO_VERSION;
  req.opcode = opcode;
  req.client_id = cid;
  req.handle = handle;
  req.arg0 = arg0;
  req.arg1 = arg1;
  NSUInteger wcap = sizeof(struct kmtl_resp_hdr) + (NSUInteger)(outCap > 0 ? outCap : 1024u);
  KidoTestRPCElem *elem = [[KidoTestRPCElem alloc] initWithReq:&req
                                                       payload:inData
                                                    payloadLen:inLen
                                                      writeCap:wcap];
  dispatch_async(dev.deviceQueue, ^{
    [dev handleElement:(VZVirtioQueueElement *)elem];
  });
  assert(dispatch_semaphore_wait(elem->_doneSem, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC)) == 0);
  struct kmtl_resp_hdr resp = {0};
  assert(elem->_writeData.length >= sizeof(resp));
  memcpy(&resp, elem->_writeData.bytes, sizeof(resp));
  if (resp.extra_len > 0 && outBuf && outCap > 0) {
    uint32_t copyLen = resp.extra_len < outCap ? resp.extra_len : outCap;
    assert(elem->_writeData.length >= sizeof(resp) + copyLen);
    memcpy(outBuf, (const uint8_t *)elem->_writeData.bytes + sizeof(resp), copyLen);
  }
  return resp;
}

API_AVAILABLE(macos(27.0))
static void testThreadgroupMemoryAlignmentAndSharedBufferOverflow(id<MTLDevice> gpu) {
  (void)gpu;
  NSError *err = nil;
  /* 64 MiB BAR4 SHM window so a 48 MiB + 32 MiB shared allocation overflows BAR4 cleanly. */
  const uint64_t shmLimit = 64ULL << 20;
  KidoMetalDevice *dev = [[KidoMetalDevice alloc] initWithMemoryLimitBytes:shmLimit
                                                                   dormant:NO
                                                                 tracePath:nil
                                                                     error:&err];
  assert(dev != nil && err == nil);
  void *extShm = mmap(NULL, (size_t)shmLimit, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  assert(extShm != MAP_FAILED);
  dev.externalShmBase = extShm;

  /* Verify KMTL_FEAT_SHARED_OVERFLOW is advertised and legacy clients (caps=0) get KMTL_ERR_NOSPC. */
  struct kmtl_device_info dinfo = {0};
  struct kmtl_resp_hdr r = testDevRPC(dev, KMTL_OP_GET_DEVICE_INFO, 0, 0, 0, 0, NULL, 0, &dinfo, sizeof(dinfo));
  assert(r.status == KMTL_OK && (dinfo.flags & KMTL_FEAT_SHARED_OVERFLOW) != 0);

  const uint32_t legacyCid = 76u;
  r = testDevRPC(dev, KMTL_OP_CLIENT_OPEN, legacyCid, 0, 0, 0, NULL, 0, NULL, 0);
  assert(r.status == KMTL_OK);
  r = testDevRPC(dev, KMTL_OP_CREATE_BUFFER, legacyCid, 0, 48ULL << 20, 0, NULL, 0, NULL, 0);
  assert(r.status == KMTL_OK && r.arg0 != KMTL_SHM_OFFSET_NONE);
  uint64_t legacyShmH = r.handle;
  r = testDevRPC(dev, KMTL_OP_CREATE_BUFFER, legacyCid, 0, 32ULL << 20, 0, NULL, 0, NULL, 0);
  assert(r.status == KMTL_ERR_NOSPC);
  r = testDevRPC(dev, KMTL_OP_DESTROY_BUFFER, legacyCid, legacyShmH, 0, 0, NULL, 0, NULL, 0);
  assert(r.status == KMTL_OK);
  r = testDevRPC(dev, KMTL_OP_CLIENT_CLOSE, legacyCid, 0, 0, 0, NULL, 0, NULL, 0);
  assert(r.status == KMTL_OK);

  const uint32_t cid = 77u;
  r = testDevRPC(dev, KMTL_OP_CLIENT_OPEN, cid, KMTL_CLIENT_CAP_SHARED_OVERFLOW, 0, 0, NULL, 0, NULL, 0);
  assert(r.status == KMTL_OK);
  r = testDevRPC(dev, KMTL_OP_CREATE_QUEUE, cid, 0, 16, 0, NULL, 0, NULL, 0);
  assert(r.status == KMTL_OK && r.handle != 0);
  uint64_t qh = r.handle;

  /* 1. Compile compute kernel using a 4-byte threadgroup(1) atomic<int> and dispatch with
   *    unaligned KMTL_CMD_SET_TG_MEM length=4. */
  const char *tgSrc =
      "#include <metal_stdlib>\n"
      "using namespace metal;\n"
      "kernel void tg_atomic_max(device const uint *in_vals [[buffer(0)]],\n"
      "                          device uint *out_val [[buffer(1)]],\n"
      "                          threadgroup atomic_int *local_max [[threadgroup(1)]],\n"
      "                          uint lid [[thread_index_in_threadgroup]]) {\n"
      "  if (lid == 0) atomic_store_explicit(local_max, 0, memory_order_relaxed);\n"
      "  threadgroup_barrier(mem_flags::mem_threadgroup);\n"
      "  atomic_fetch_max_explicit(local_max, (int)in_vals[lid], memory_order_relaxed);\n"
      "  threadgroup_barrier(mem_flags::mem_threadgroup);\n"
      "  if (lid == 0) out_val[0] = (uint)atomic_load_explicit(local_max, memory_order_relaxed);\n"
      "}\n";
  struct kmtl_compile_opts co = {0};
  co.source_len = (uint32_t)strlen(tgSrc);
  NSMutableData *libPay = [NSMutableData dataWithBytes:&co length:sizeof(co)];
  [libPay appendBytes:tgSrc length:co.source_len];
  r = testDevRPC(dev, KMTL_OP_CREATE_LIBRARY_SOURCE, cid, 0, 0, 0, libPay.bytes, (uint32_t)libPay.length, NULL, 0);
  assert(r.status == KMTL_OK && r.handle != 0);
  uint64_t libH = r.handle;

  struct kmtl_function_req fr = {.name_len = 13u, .num_constants = 0u};
  NSMutableData *fnPay = [NSMutableData dataWithBytes:&fr length:sizeof(fr)];
  [fnPay appendBytes:"tg_atomic_max" length:13];
  while (fnPay.length % 8 != 0) { uint8_t z = 0; [fnPay appendBytes:&z length:1]; }
  r = testDevRPC(dev, KMTL_OP_CREATE_FUNCTION, cid, libH, 0, 0, fnPay.bytes, (uint32_t)fnPay.length, NULL, 0);
  assert(r.status == KMTL_OK && r.handle != 0);
  uint64_t fnH = r.handle;

  r = testDevRPC(dev, KMTL_OP_CREATE_COMPUTE_PIPELINE, cid, fnH, 0, 0, NULL, 0, NULL, 0);
  assert(r.status == KMTL_OK && r.handle != 0);
  uint64_t psoH = r.handle;

  /* 2. Fill 48 MiB of the 64 MiB BAR4 SHM window, then allocate a 32 MiB Shared buffer
   *    that must spill cleanly to KMTL_SHM_OFFSET_NONE. */
  const uint64_t shmFillLen = 48ULL << 20;
  r = testDevRPC(dev, KMTL_OP_CREATE_BUFFER, cid, 0, shmFillLen, 0, NULL, 0, NULL, 0);
  assert(r.status == KMTL_OK && r.handle != 0 && r.arg0 != KMTL_SHM_OFFSET_NONE);
  uint64_t shmBufH = r.handle;

  const uint64_t overflowLen = 32ULL << 20;
  r = testDevRPC(dev, KMTL_OP_CREATE_BUFFER, cid, 0, overflowLen, 0, NULL, 0, NULL, 0);
  assert(r.status == KMTL_OK && r.handle != 0 && r.arg0 == KMTL_SHM_OFFSET_NONE && r.arg1 == overflowLen);
  uint64_t ovInH = r.handle;
  assert(dev.overflowVramBytes == overflowLen);

  r = testDevRPC(dev, KMTL_OP_CREATE_BUFFER, cid, 0, overflowLen, 0, NULL, 0, NULL, 0);
  assert(r.status == KMTL_OK && r.handle != 0 && r.arg0 == KMTL_SHM_OFFSET_NONE);
  uint64_t ovOutH = r.handle;
  assert(dev.overflowVramBytes == 2ULL * overflowLen);

  /* Private buffer must reject KMTL_OP_WRITE_BUFFER and KMTL_OP_READ_BUFFER with KMTL_ERR_PERM. */
  uint64_t privOpts = (uint64_t)KMTL_STORAGE_MODE_PRIVATE << KMTL_RESOURCE_STORAGE_MODE_SHIFT;
  r = testDevRPC(dev, KMTL_OP_CREATE_BUFFER, cid, 0, 16384u, privOpts, NULL, 0, NULL, 0);
  assert(r.status == KMTL_OK && r.arg0 == KMTL_SHM_OFFSET_NONE);
  uint64_t privH = r.handle;
  uint32_t dummyWord = 0x12345678u;
  r = testDevRPC(dev, KMTL_OP_WRITE_BUFFER, cid, privH, 0, sizeof(dummyWord), &dummyWord, sizeof(dummyWord), NULL, 0);
  assert(r.status == KMTL_ERR_PERM);
  r = testDevRPC(dev, KMTL_OP_READ_BUFFER, cid, privH, 0, sizeof(dummyWord), NULL, 0, &dummyWord, sizeof(dummyWord));
  assert(r.status == KMTL_ERR_PERM);

  /* Write input array via KMTL_OP_WRITE_BUFFER into overflow buffer and verify out-of-bounds rejection. */
  uint32_t vals[32];
  for (uint32_t i = 0; i < 32u; i++) vals[i] = 100u + i * 7u;
  vals[19] = 424242u;
  r = testDevRPC(dev, KMTL_OP_WRITE_BUFFER, cid, ovInH, 0, sizeof(vals), vals, sizeof(vals), NULL, 0);
  assert(r.status == KMTL_OK);
  r = testDevRPC(dev, KMTL_OP_WRITE_BUFFER, cid, ovInH, overflowLen - 2u, 4u, &dummyWord, 4u, NULL, 0);
  assert(r.status == KMTL_ERR_INVAL);
  r = testDevRPC(dev, KMTL_OP_READ_BUFFER, cid, ovInH, overflowLen - 2u, 4u, NULL, 0, &dummyWord, 4u);
  assert(r.status == KMTL_ERR_INVAL);

  /* Execute tg_atomic_max with KMTL_CMD_SET_TG_MEM length=4 on overflow buffers. */
  NSMutableData *stream = [NSMutableData data];
  struct kmtl_cmd_hdr beg = {.op = KMTL_CMD_BEGIN_COMPUTE, .size = sizeof(beg)};
  struct kmtl_cmd_set_pipeline sp = {.hdr = {KMTL_CMD_SET_PIPELINE, 0, sizeof(sp)}, .pso_handle = psoH};
  struct kmtl_cmd_set_buffer sb0 = {.hdr = {KMTL_CMD_SET_BUFFER, 0, sizeof(sb0)}, .index = 0u, .buf_handle = ovInH, .offset = 0u};
  struct kmtl_cmd_set_buffer sb1 = {.hdr = {KMTL_CMD_SET_BUFFER, 0, sizeof(sb1)}, .index = 1u, .buf_handle = ovOutH, .offset = 0u};
  struct kmtl_cmd_set_tg_mem tg4 = {.hdr = {KMTL_CMD_SET_TG_MEM, 0, sizeof(tg4)}, .index = 1u, .length = 4u};
  struct kmtl_cmd_dispatch dp = {.hdr = {KMTL_CMD_DISPATCH_THREADGROUPS, 0, sizeof(dp)}, .gx = 1, .gy = 1, .gz = 1, .tx = 32, .ty = 1, .tz = 1};
  struct kmtl_cmd_hdr end = {.op = KMTL_CMD_END_ENCODER, .size = sizeof(end)};
  [stream appendBytes:&beg length:sizeof(beg)];
  [stream appendBytes:&sp length:sizeof(sp)];
  [stream appendBytes:&sb0 length:sizeof(sb0)];
  [stream appendBytes:&sb1 length:sizeof(sb1)];
  [stream appendBytes:&tg4 length:sizeof(tg4)];
  [stream appendBytes:&dp length:sizeof(dp)];
  [stream appendBytes:&end length:sizeof(end)];

  r = testDevRPC(dev, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, qh, KMTL_COMMIT_WAIT_COMPLETED, 0,
                 stream.bytes, (uint32_t)stream.length, NULL, 0);
  assert(r.status == KMTL_OK);

  uint32_t outMax = 0u;
  r = testDevRPC(dev, KMTL_OP_READ_BUFFER, cid, ovOutH, 0, sizeof(outMax), NULL, 0, &outMax, sizeof(outMax));
  assert(r.status == KMTL_OK && outMax == 424242u);

  /* 3. Verify hardware vs software dual-CRC32 chunk hash parity across edge lengths. */
  {
    static const size_t kEdgeLens[] = {0u, 1u, 7u, 8u, 15u, 16u, 63u, 4097u, 65535u, 65536u};
    uint8_t *sample = (uint8_t *)malloc(65536u);
    assert(sample != NULL);
    for (size_t i = 0; i < 65536u; i++) sample[i] = (uint8_t)((i * 37u + 11u) & 0xFFu);
    for (size_t k = 0; k < sizeof(kEdgeLens) / sizeof(kEdgeLens[0]); k++) {
      assert(kmtl_chunk_hash64(sample, kEdgeLens[k]) == kmtl_chunk_hash_sw64(sample, kEdgeLens[k]));
    }
    memset(sample, 0, 65536u);
    assert(kmtl_zero_chunk_hash64(65536u) == kmtl_chunk_hash_sw64(sample, 65536u));
    assert(kmtl_zero_chunk_hash64(12345u) == kmtl_chunk_hash_sw64(sample, 12345u));
    free(sample);
  }

  /* 4. Verify KMTL_OP_DIFF_BUFFER: private reject, invalid args reject, single dirty chunk
   *    detection on GPU-written overflow buffer, and known_write_gen zero-readback fast skip. */
  {
    const uint32_t kNumChunks = (uint32_t)(overflowLen / KMTL_BUF_HASH_CHUNK_BYTES); /* 512 chunks */
    const uint32_t kBitmapBytes = (kNumChunks + 7u) / 8u;
    size_t diffInLen = sizeof(struct kmtl_buf_diff_req) + (size_t)kNumChunks * sizeof(uint64_t);
    uint8_t *diffIn = (uint8_t *)malloc(diffInLen);
    uint8_t *bitmap = (uint8_t *)malloc(kBitmapBytes);
    assert(diffIn != NULL && bitmap != NULL);

    /* Private buffer must reject KMTL_OP_DIFF_BUFFER with KMTL_ERR_PERM. */
    struct kmtl_buf_diff_req privReq = {
        .offset = 0ULL,
        .length = 16384ULL,
        .chunk_bytes = KMTL_BUF_HASH_CHUNK_BYTES,
        .chunk_count = 1u,
        .known_write_gen = 0ULL,
    };
    uint64_t zero16k = kmtl_zero_chunk_hash64(16384u);
    uint8_t privPay[sizeof(privReq) + sizeof(uint64_t)];
    memcpy(privPay, &privReq, sizeof(privReq));
    memcpy(privPay + sizeof(privReq), &zero16k, sizeof(zero16k));
    uint8_t bm1 = 0u;
    r = testDevRPC(dev, KMTL_OP_DIFF_BUFFER, cid, privH, 0, 0, privPay, (uint32_t)sizeof(privPay), &bm1, 1u);
    assert(r.status == KMTL_ERR_PERM);

    /* Bad chunk_bytes must reject with KMTL_ERR_INVAL. */
    struct kmtl_buf_diff_req badReq = {
        .offset = 0ULL,
        .length = overflowLen,
        .chunk_bytes = 4096u,
        .chunk_count = kNumChunks,
        .known_write_gen = 0ULL,
    };
    memcpy(diffIn, &badReq, sizeof(badReq));
    r = testDevRPC(dev, KMTL_OP_DIFF_BUFFER, cid, ovOutH, 0, 0, diffIn, (uint32_t)diffInLen, bitmap, kBitmapBytes);
    assert(r.status == KMTL_ERR_INVAL);

    /* ovOutH had only chunk 0 written by tg_atomic_max; passing all-zero hashes must flag ONLY chunk 0. */
    struct kmtl_buf_diff_req dreq = {
        .offset = 0ULL,
        .length = overflowLen,
        .chunk_bytes = KMTL_BUF_HASH_CHUNK_BYTES,
        .chunk_count = kNumChunks,
        .known_write_gen = 0ULL,
    };
    memcpy(diffIn, &dreq, sizeof(dreq));
    uint64_t z64 = kmtl_zero_chunk_hash64(KMTL_BUF_HASH_CHUNK_BYTES);
    uint64_t *hashes = (uint64_t *)(diffIn + sizeof(dreq));
    for (uint32_t i = 0u; i < kNumChunks; i++) hashes[i] = z64;

    memset(bitmap, 0xAA, kBitmapBytes);
    r = testDevRPC(dev, KMTL_OP_DIFF_BUFFER, cid, ovOutH, 0, 0, diffIn, (uint32_t)diffInLen, bitmap, kBitmapBytes);
    assert(r.status == KMTL_OK && r.arg0 == 1ULL && r.arg1 >= 2ULL && r.extra_len == kBitmapBytes);
    assert(bitmap[0] == 0x01u);
    for (uint32_t i = 1u; i < kBitmapBytes; i++) assert(bitmap[i] == 0u);
    uint64_t syncedGen = r.arg1;

    /* Read back chunk 0, update hashes[0], and verify subsequent diff returns 0 dirty chunks and 0 extra bytes. */
    uint8_t *chunk0 = (uint8_t *)malloc(KMTL_BUF_HASH_CHUNK_BYTES);
    assert(chunk0 != NULL);
    r = testDevRPC(dev, KMTL_OP_READ_BUFFER, cid, ovOutH, 0, KMTL_BUF_HASH_CHUNK_BYTES, NULL, 0,
                   chunk0, KMTL_BUF_HASH_CHUNK_BYTES);
    assert(r.status == KMTL_OK);
    hashes[0] = kmtl_chunk_hash64(chunk0, KMTL_BUF_HASH_CHUNK_BYTES);
    free(chunk0);

    dreq.known_write_gen = 0ULL; /* force full hash comparison */
    memcpy(diffIn, &dreq, sizeof(dreq));
    r = testDevRPC(dev, KMTL_OP_DIFF_BUFFER, cid, ovOutH, 0, 0, diffIn, (uint32_t)diffInLen, bitmap, kBitmapBytes);
    assert(r.status == KMTL_OK && r.arg0 == 0ULL && r.arg1 == syncedGen && r.extra_len == 0u);

    /* Read-only blit from ovOutH -> shmBufH must NOT increment ovOutH.gpuWriteGen; known_write_gen fast-skips. */
    NSMutableData *roBlit = [NSMutableData data];
    struct kmtl_cmd_hdr bbeg = {.op = KMTL_CMD_BEGIN_BLIT, .size = sizeof(bbeg)};
    struct kmtl_cmd_blit_copy bcp = {
        .hdr = {KMTL_CMD_BLIT_COPY_BUFFER, 0, sizeof(bcp)},
        .src_handle = ovOutH,
        .dst_handle = shmBufH,
        .src_offset = 0u,
        .dst_offset = 0u,
        .size = 256u,
    };
    [roBlit appendBytes:&bbeg length:sizeof(bbeg)];
    [roBlit appendBytes:&bcp length:sizeof(bcp)];
    [roBlit appendBytes:&end length:sizeof(end)];
    r = testDevRPC(dev, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, qh, KMTL_COMMIT_WAIT_COMPLETED, 0,
                   roBlit.bytes, (uint32_t)roBlit.length, NULL, 0);
    assert(r.status == KMTL_OK);

    /* Even with deliberately stale hash[0], matching known_write_gen proves 0 GPU writes occurred. */
    hashes[0] ^= 0x12345678ULL;
    dreq.known_write_gen = syncedGen;
    memcpy(diffIn, &dreq, sizeof(dreq));
    r = testDevRPC(dev, KMTL_OP_DIFF_BUFFER, cid, ovOutH, 0, 0, diffIn, (uint32_t)diffInLen, bitmap, kBitmapBytes);
    assert(r.status == KMTL_OK && r.arg0 == 0ULL && r.arg1 == syncedGen && r.extra_len == 0u);

    /* Blit-fill chunk 19 of ovOutH: gpuWriteGen must advance and DIFF_BUFFER must flag ONLY chunk 19. */
    hashes[0] ^= 0x12345678ULL; /* restore true chunk 0 hash */
    NSMutableData *wrBlit = [NSMutableData data];
    struct kmtl_cmd_blit_fill bfl = {
        .hdr = {KMTL_CMD_BLIT_FILL_BUFFER, 0, sizeof(bfl)},
        .dst_handle = ovOutH,
        .offset = 19ULL * KMTL_BUF_HASH_CHUNK_BYTES + 128ULL,
        .size = 64ULL,
        .value = 0x5Au,
    };
    [wrBlit appendBytes:&bbeg length:sizeof(bbeg)];
    [wrBlit appendBytes:&bfl length:sizeof(bfl)];
    [wrBlit appendBytes:&end length:sizeof(end)];
    r = testDevRPC(dev, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, qh, KMTL_COMMIT_WAIT_COMPLETED, 0,
                   wrBlit.bytes, (uint32_t)wrBlit.length, NULL, 0);
    assert(r.status == KMTL_OK);

    dreq.known_write_gen = syncedGen;
    memcpy(diffIn, &dreq, sizeof(dreq));
    memset(bitmap, 0, kBitmapBytes);
    r = testDevRPC(dev, KMTL_OP_DIFF_BUFFER, cid, ovOutH, 0, 0, diffIn, (uint32_t)diffInLen, bitmap, kBitmapBytes);
    assert(r.status == KMTL_OK && r.arg0 == 1ULL && r.arg1 > syncedGen && r.extra_len == kBitmapBytes);
    for (uint32_t i = 0u; i < kNumChunks; i++) {
      int bit = (bitmap[i >> 3] >> (i & 7u)) & 1;
      assert(bit == (i == 19u ? 1 : 0));
    }

    free(bitmap);
    free(diffIn);
  }

  /* Oversized KMTL_CMD_SET_TG_MEM (including uint32 wrap near UINT32_MAX) must still reject. */
  NSMutableData *badStream = [NSMutableData data];
  struct kmtl_cmd_set_tg_mem tgBad = {.hdr = {KMTL_CMD_SET_TG_MEM, 0, sizeof(tgBad)}, .index = 1u, .length = UINT32_MAX - 3u};
  [badStream appendBytes:&beg length:sizeof(beg)];
  [badStream appendBytes:&tgBad length:sizeof(tgBad)];
  [badStream appendBytes:&end length:sizeof(end)];
  r = testDevRPC(dev, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, qh, KMTL_COMMIT_WAIT_COMPLETED, 0,
                 badStream.bytes, (uint32_t)badStream.length, NULL, 0);
  assert(r.status == KMTL_ERR_INVAL);

  /* KMST checkpoint/restore preserves overflow shared buffer contents and CPU-readability. */
  char tmpPath[] = "/tmp/kido-ov-kmst-XXXXXX";
  int cfd = mkstemp(tmpPath);
  assert(cfd >= 0);
  unlink(tmpPath);
  assert([dev checkpointForWorkerFD:cfd slotId:0 slotGen:1 drainTimeoutMs:5000 stats:NULL error:&err]);

  KidoMetalDevice *dev2 = [[KidoMetalDevice alloc] initWithMemoryLimitBytes:shmLimit
                                                                    dormant:NO
                                                                  tracePath:nil
                                                                      error:&err];
  assert(dev2 != nil && err == nil);
  void *extShm2 = mmap(NULL, (size_t)shmLimit, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  assert(extShm2 != MAP_FAILED);
  memcpy(extShm2, extShm, (size_t)shmLimit);
  dev2.externalShmBase = extShm2;
  assert([dev2 restoreForWorkerFD:cfd slotId:0 stats:NULL error:&err]);
  close(cfd);

  uint32_t restoredMax = 0u;
  r = testDevRPC(dev2, KMTL_OP_READ_BUFFER, cid, ovOutH, 0, sizeof(restoredMax), NULL, 0, &restoredMax, sizeof(restoredMax));
  assert(r.status == KMTL_OK && restoredMax == 424242u);

  /* Destroy overflow buffers and confirm overflow VRAM accounting drops back to 0. */
  r = testDevRPC(dev, KMTL_OP_DESTROY_BUFFER, cid, ovInH, 0, 0, NULL, 0, NULL, 0);
  assert(r.status == KMTL_OK);
  r = testDevRPC(dev, KMTL_OP_DESTROY_BUFFER, cid, ovOutH, 0, 0, NULL, 0, NULL, 0);
  assert(r.status == KMTL_OK);
  r = testDevRPC(dev, KMTL_OP_DESTROY_BUFFER, cid, privH, 0, 0, NULL, 0, NULL, 0);
  assert(r.status == KMTL_OK);
  r = testDevRPC(dev, KMTL_OP_DESTROY_BUFFER, cid, shmBufH, 0, 0, NULL, 0, NULL, 0);
  assert(r.status == KMTL_OK);
  assert(dev.overflowVramBytes == 0ULL);

  [dev2 shutdown];
  [dev shutdown];
  munmap(extShm2, (size_t)shmLimit);
  munmap(extShm, (size_t)shmLimit);
}

API_AVAILABLE(macos(27.0))
static void testGraphicsWriteGenCombinedQuotaAndOverflowRT(id<MTLDevice> gpu) {
  NSError *err = nil;
  const uint64_t shmLimit = 64ULL << 20;
  kmtl_gpu_profile_t prof = {.mode = KMTL_GPU_MODE_GRAPHICS};
  KidoMetalDevice *dev = [[KidoMetalDevice alloc] initWithMemoryLimitBytes:shmLimit
                                                                   dormant:NO
                                                                   profile:prof
                                                                   display:nil
                                                                 tracePath:nil
                                                                     error:&err];
  assert(dev != nil && err == nil);
  void *extShm = mmap(NULL, (size_t)shmLimit, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  assert(extShm != MAP_FAILED);
  dev.externalShmBase = extShm;

  const uint32_t cid = 88u;
  struct kmtl_resp_hdr r = testDevRPC(dev, KMTL_OP_CLIENT_OPEN, cid, KMTL_CLIENT_CAP_SHARED_OVERFLOW, 0, 0, NULL, 0, NULL, 0);
  assert(r.status == KMTL_OK);
  r = testDevRPC(dev, KMTL_OP_CREATE_QUEUE, cid, 0, 16, 0, NULL, 0, NULL, 0);
  assert(r.status == KMTL_OK && r.handle != 0);
  uint64_t qh = r.handle;

  /* Fill 48 MiB of BAR4 so subsequent 32 MiB Shared allocations spill to overflow VRAM. */
  r = testDevRPC(dev, KMTL_OP_CREATE_BUFFER, cid, 0, 48ULL << 20, 0, NULL, 0, NULL, 0);
  assert(r.status == KMTL_OK && r.arg0 != KMTL_SHM_OFFSET_NONE);
  (void)r.handle;

  const uint64_t ovLen = 32ULL << 20;
  r = testDevRPC(dev, KMTL_OP_CREATE_BUFFER, cid, 0, ovLen, 0, NULL, 0, NULL, 0);
  assert(r.status == KMTL_OK && r.arg0 == KMTL_SHM_OFFSET_NONE);
  uint64_t ovTexDstH = r.handle;

  r = testDevRPC(dev, KMTL_OP_CREATE_BUFFER, cid, 0, ovLen, 0, NULL, 0, NULL, 0);
  assert(r.status == KMTL_OK && r.arg0 == KMTL_SHM_OFFSET_NONE);
  uint64_t ovVtxOutH = r.handle;

  r = testDevRPC(dev, KMTL_OP_CREATE_BUFFER, cid, 0, ovLen, 0, NULL, 0, NULL, 0);
  assert(r.status == KMTL_OK && r.arg0 == KMTL_SHM_OFFSET_NONE);
  uint64_t ovFragOutH = r.handle;

  r = testDevRPC(dev, KMTL_OP_CREATE_BUFFER, cid, 0, ovLen, 0, NULL, 0, NULL, 0);
  assert(r.status == KMTL_OK && r.arg0 == KMTL_SHM_OFFSET_NONE);
  uint64_t ovRoIdxH = r.handle;

  /* Create 16x16 RGBA8 render target texture. */
  struct kmtl_texture_desc tdesc = {0};
  tdesc.texture_type = (uint32_t)MTLTextureType2D;
  tdesc.pixel_format = (uint32_t)MTLPixelFormatRGBA8Unorm;
  tdesc.width = 16u;
  tdesc.height = 16u;
  tdesc.depth = 1u;
  tdesc.mipmap_level_count = 1u;
  tdesc.sample_count = 1u;
  tdesc.array_length = 1u;
  tdesc.storage_mode = (uint32_t)MTLStorageModePrivate;
  tdesc.usage = (uint32_t)(MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead);
  r = testDevRPC(dev, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &tdesc, (uint32_t)sizeof(tdesc), NULL, 0);
  assert(r.status == KMTL_OK && r.handle != 0);
  uint64_t texH = r.handle;

  /* Compile vertex/fragment shaders that write to vertex buffer(0) and fragment buffer(0). */
  const char *gfxSrc =
      "#include <metal_stdlib>\n"
      "using namespace metal;\n"
      "vertex float4 vs_write(uint vid [[vertex_id]], device uint *vout [[buffer(0)]]) {\n"
      "  float2 p[3] = { float2(-1, -1), float2(3, -1), float2(-1, 3) };\n"
      "  if (vid == 0) vout[0] = 0xCAFE1111u;\n"
      "  return float4(p[vid], 0.0, 1.0);\n"
      "}\n"
      "fragment float4 fs_write(device uint *fout [[buffer(0)]]) {\n"
      "  fout[0] = 0xBEEF2222u;\n"
      "  return float4(1.0, 0.5, 0.25, 1.0);\n"
      "}\n";
  NSData *libPay = makeCompilePayload(gfxSrc);
  r = testDevRPC(dev, KMTL_OP_CREATE_LIBRARY_SOURCE, cid, 0, 0, 0,
                 libPay.bytes, (uint32_t)libPay.length, NULL, 0);
  assert(r.status == KMTL_OK && r.handle != 0);
  uint64_t libH = r.handle;

  NSData *vfnPay = makeFunctionPayload("vs_write", false, 0);
  r = testDevRPC(dev, KMTL_OP_CREATE_FUNCTION, cid, libH, 0, 0,
                 vfnPay.bytes, (uint32_t)vfnPay.length, NULL, 0);
  assert(r.status == KMTL_OK && r.handle != 0);
  uint64_t vfnH = r.handle;

  NSData *ffnPay = makeFunctionPayload("fs_write", false, 0);
  r = testDevRPC(dev, KMTL_OP_CREATE_FUNCTION, cid, libH, 0, 0,
                 ffnPay.bytes, (uint32_t)ffnPay.length, NULL, 0);
  assert(r.status == KMTL_OK && r.handle != 0);
  uint64_t ffnH = r.handle;

  struct kmtl_render_pipeline_desc rpd = {0};
  rpd.vertex_fn_handle = vfnH;
  rpd.fragment_fn_handle = ffnH;
  rpd.raster_sample_count = 1u;
  rpd.flags = KMTL_RPSO_FLAG_RASTER_ENABLED;
  rpd.color_attachments[0].pixel_format = (uint32_t)MTLPixelFormatRGBA8Unorm;
  rpd.color_attachments[0].write_mask = (uint32_t)MTLColorWriteMaskAll;
  r = testDevRPC(dev, KMTL_OP_CREATE_RENDER_PIPELINE, cid, 0, 0, 0,
                 &rpd, (uint32_t)sizeof(rpd), NULL, 0);
  assert(r.status == KMTL_OK && r.handle != 0);
  uint64_t rpsoH = r.handle;

  /* Write valid indices [0, 1, 2] to ovRoIdxH. */
  uint16_t triIdx[4] = {0u, 1u, 2u, 0u};
  r = testDevRPC(dev, KMTL_OP_WRITE_BUFFER, cid, ovRoIdxH, 0, sizeof(triIdx), triIdx, sizeof(triIdx), NULL, 0);
  assert(r.status == KMTL_OK);

  /* Helper to query DIFF_BUFFER on chunk 0 (64 KiB) with a given expected hash and known_write_gen. */
  uint64_t z64 = kmtl_zero_chunk_hash64(KMTL_BUF_HASH_CHUNK_BYTES);
  struct {
    struct kmtl_buf_diff_req hdr;
    uint64_t h0;
  } diffPay;
  memset(&diffPay, 0, sizeof(diffPay));
  diffPay.hdr.offset = 0ULL;
  diffPay.hdr.length = KMTL_BUF_HASH_CHUNK_BYTES;
  diffPay.hdr.chunk_bytes = KMTL_BUF_HASH_CHUNK_BYTES;
  diffPay.hdr.chunk_count = 1u;
  diffPay.h0 = z64;

  /* Capture baseline gpuWriteGen for each buffer. */
  uint8_t bm = 0u;
  r = testDevRPC(dev, KMTL_OP_DIFF_BUFFER, cid, ovTexDstH, 0, 0, &diffPay, (uint32_t)sizeof(diffPay), &bm, 1u);
  assert(r.status == KMTL_OK && r.arg0 == 0ULL);
  uint64_t texDstGen0 = r.arg1;

  r = testDevRPC(dev, KMTL_OP_DIFF_BUFFER, cid, ovVtxOutH, 0, 0, &diffPay, (uint32_t)sizeof(diffPay), &bm, 1u);
  assert(r.status == KMTL_OK && r.arg0 == 0ULL);
  uint64_t vtxGen0 = r.arg1;

  r = testDevRPC(dev, KMTL_OP_DIFF_BUFFER, cid, ovFragOutH, 0, 0, &diffPay, (uint32_t)sizeof(diffPay), &bm, 1u);
  assert(r.status == KMTL_OK && r.arg0 == 0ULL);
  uint64_t fragGen0 = r.arg1;

  r = testDevRPC(dev, KMTL_OP_DIFF_BUFFER, cid, ovRoIdxH, 0, 0, &diffPay, (uint32_t)sizeof(diffPay), &bm, 1u);
  assert(r.status == KMTL_OK);
  uint64_t roIdxGen0 = r.arg1;

  /* 1. Render pass: binds ovVtxOutH (vertex), ovFragOutH (fragment), ovRoIdxH (RO index),
   *    then blit-copies rendered texture -> ovTexDstH (write) and ovRoIdxH -> texH (RO). */
  NSMutableData *stream = [NSMutableData data];
  struct kmtl_cmd_begin_render_pass brp = {0};
  brp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
  brp.hdr.size = (uint32_t)(sizeof(brp) + sizeof(struct kmtl_rp_color_attach));
  brp.color_count = 1u;
  brp.rt_width = 16u;
  brp.rt_height = 16u;
  struct kmtl_rp_color_attach ca = {0};
  ca.tex_handle = texH;
  ca.load_action = (uint32_t)MTLLoadActionClear;
  ca.store_action = (uint32_t)MTLStoreActionStore;
  ca.clear_r = 1.0;
  ca.clear_a = 1.0;
  struct kmtl_cmd_set_state sps = {.hdr = {KMTL_CMD_SET_RENDER_PIPELINE, 0, sizeof(sps)}, .state_handle = rpsoH};
  struct kmtl_cmd_set_buffer svb = {.hdr = {KMTL_CMD_SET_VERTEX_BUFFER, 0, sizeof(svb)}, .index = 0u, .buf_handle = ovVtxOutH, .offset = 0u};
  struct kmtl_cmd_set_buffer sfb = {.hdr = {KMTL_CMD_SET_FRAGMENT_BUFFER, 0, sizeof(sfb)}, .index = 0u, .buf_handle = ovFragOutH, .offset = 0u};
  struct kmtl_cmd_draw_indexed di = {
      .hdr = {KMTL_CMD_DRAW_INDEXED_PRIMITIVES, 0, sizeof(di)},
      .primitive_type = (uint32_t)MTLPrimitiveTypeTriangle,
      .index_count = 3u,
      .index_type = (uint32_t)MTLIndexTypeUInt16,
      .instance_count = 1u,
      .index_buf_handle = ovRoIdxH,
      .index_buf_offset = 0u,
  };
  struct kmtl_cmd_hdr endEnc = {.op = KMTL_CMD_END_ENCODER, .size = sizeof(endEnc)};
  struct kmtl_cmd_hdr begBlit = {.op = KMTL_CMD_BEGIN_BLIT, .size = sizeof(begBlit)};
  struct kmtl_cmd_blit_buf_tex t2b = {
      .hdr = {KMTL_CMD_BLIT_COPY_TEXTURE_TO_BUFFER, 0, sizeof(t2b)},
      .buf_handle = ovTexDstH,
      .buf_offset = 0u,
      .bytes_per_row = 256u,
      .bytes_per_image = 256u * 16u,
      .tex_handle = texH,
      .w = 16u,
      .h = 16u,
      .d = 1u,
  };
  struct kmtl_cmd_blit_buf_tex b2t = {
      .hdr = {KMTL_CMD_BLIT_COPY_BUFFER_TO_TEXTURE, 0, sizeof(b2t)},
      .buf_handle = ovRoIdxH,
      .buf_offset = 0u,
      .bytes_per_row = 256u,
      .bytes_per_image = 256u * 16u,
      .tex_handle = texH,
      .w = 16u,
      .h = 16u,
      .d = 1u,
  };
  [stream appendBytes:&brp length:sizeof(brp)];
  [stream appendBytes:&ca length:sizeof(ca)];
  [stream appendBytes:&sps length:sizeof(sps)];
  [stream appendBytes:&svb length:sizeof(svb)];
  [stream appendBytes:&sfb length:sizeof(sfb)];
  [stream appendBytes:&di length:sizeof(di)];
  [stream appendBytes:&endEnc length:sizeof(endEnc)];
  [stream appendBytes:&begBlit length:sizeof(begBlit)];
  [stream appendBytes:&t2b length:sizeof(t2b)];
  [stream appendBytes:&b2t length:sizeof(b2t)];
  [stream appendBytes:&endEnc length:sizeof(endEnc)];

  r = testDevRPC(dev, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, qh, KMTL_COMMIT_WAIT_COMPLETED, 0,
                 stream.bytes, (uint32_t)stream.length, NULL, 0);
  assert(r.status == KMTL_OK);

  /* Vertex, fragment, and texture-to-buffer destinations MUST advance gpuWriteGen and fail fast-skip. */
  diffPay.hdr.known_write_gen = vtxGen0;
  bm = 0u;
  r = testDevRPC(dev, KMTL_OP_DIFF_BUFFER, cid, ovVtxOutH, 0, 0, &diffPay, (uint32_t)sizeof(diffPay), &bm, 1u);
  assert(r.status == KMTL_OK && r.arg0 == 1ULL && r.arg1 > vtxGen0 && bm == 1u);
  uint32_t vword = 0u;
  r = testDevRPC(dev, KMTL_OP_READ_BUFFER, cid, ovVtxOutH, 0, sizeof(vword), NULL, 0, &vword, sizeof(vword));
  assert(r.status == KMTL_OK && vword == 0xCAFE1111u);

  diffPay.hdr.known_write_gen = fragGen0;
  bm = 0u;
  r = testDevRPC(dev, KMTL_OP_DIFF_BUFFER, cid, ovFragOutH, 0, 0, &diffPay, (uint32_t)sizeof(diffPay), &bm, 1u);
  assert(r.status == KMTL_OK && r.arg0 == 1ULL && r.arg1 > fragGen0 && bm == 1u);
  uint32_t fword = 0u;
  r = testDevRPC(dev, KMTL_OP_READ_BUFFER, cid, ovFragOutH, 0, sizeof(fword), NULL, 0, &fword, sizeof(fword));
  assert(r.status == KMTL_OK && fword == 0xBEEF2222u);

  diffPay.hdr.known_write_gen = texDstGen0;
  bm = 0u;
  r = testDevRPC(dev, KMTL_OP_DIFF_BUFFER, cid, ovTexDstH, 0, 0, &diffPay, (uint32_t)sizeof(diffPay), &bm, 1u);
  assert(r.status == KMTL_OK && r.arg0 == 1ULL && r.arg1 > texDstGen0 && bm == 1u);
  uint8_t px[4] = {0};
  r = testDevRPC(dev, KMTL_OP_READ_BUFFER, cid, ovTexDstH, 0, sizeof(px), NULL, 0, px, sizeof(px));
  assert(r.status == KMTL_OK && px[0] == 255u && px[3] == 255u);

  /* Read-only index + buffer-to-texture source MUST NOT advance gpuWriteGen and MUST fast-skip. */
  diffPay.hdr.known_write_gen = roIdxGen0;
  diffPay.h0 = z64 ^ 0xDEADBEEFULL;
  r = testDevRPC(dev, KMTL_OP_DIFF_BUFFER, cid, ovRoIdxH, 0, 0, &diffPay, (uint32_t)sizeof(diffPay), &bm, 1u);
  assert(r.status == KMTL_OK && r.arg0 == 0ULL && r.arg1 == roIdxGen0 && r.extra_len == 0u);

  /* 2. Combined usedBytes + overflowVramBytes quota must reject BAR4 Shared allocations too. */
  __block uint64_t savedOverflow = 0;
  uint64_t maxVram = (uint64_t)gpu.recommendedMaxWorkingSetSize;
  if (maxVram < shmLimit) maxVram = shmLimit;
  if (maxVram > 0) {
    dispatch_sync(dev.deviceQueue, ^{
      savedOverflow = dev.overflowVramBytes;
      dev.overflowVramBytes = (maxVram > dev.usedBytes) ? (maxVram - dev.usedBytes) : 0ULL;
    });
    r = testDevRPC(dev, KMTL_OP_CREATE_BUFFER, cid, 0, 16384u, 0, NULL, 0, NULL, 0);
    assert(r.status == KMTL_ERR_NOMEM);
    dispatch_sync(dev.deviceQueue, ^{
      dev.overflowVramBytes = savedOverflow;
    });
  }

  /* 3. Raytracing BLAS index + TLAS instance validation must inspect overflow Shared buffers. */
  if ([gpu supportsRaytracing]) {
    dispatch_sync(dev.deviceQueue, ^{
      KidoMetalClientState *cs = dev.clients[@(cid)];
      if (cs) cs.allowRaytracing = YES;
    });

    /* Build geometry buffers in overflow Shared storage (48 MiB BAR4 already occupied, so 32 MiB spills). */
    float verts[9] = {0.f, 0.f, 0.f, 1.f, 0.f, 0.f, 0.f, 1.f, 0.f};
    r = testDevRPC(dev, KMTL_OP_WRITE_BUFFER, cid, ovTexDstH, 0, sizeof(verts), verts, sizeof(verts), NULL, 0);
    assert(r.status == KMTL_OK);

    /* Deliberately out-of-bounds vertex index (9999999 >= numVerts) in overflow Shared index buffer. */
    uint32_t badIdx32[3] = {0u, 1u, 9999999u};
    r = testDevRPC(dev, KMTL_OP_WRITE_BUFFER, cid, ovRoIdxH, 0, sizeof(badIdx32), badIdx32, sizeof(badIdx32), NULL, 0);
    assert(r.status == KMTL_OK);

    struct {
      struct kmtl_accel_build_desc desc;
      struct kmtl_accel_tri_geom geom;
    } blasSizeReq;
    memset(&blasSizeReq, 0, sizeof(blasSizeReq));
    blasSizeReq.desc.kind = KMTL_AS_KIND_BOTTOM;
    blasSizeReq.desc.geometry_count = 1u;
    blasSizeReq.geom.vertex_buf_handle = ovTexDstH;
    blasSizeReq.geom.vertex_stride = 12u;
    blasSizeReq.geom.vertex_format = (uint32_t)MTLAttributeFormatFloat3;
    blasSizeReq.geom.triangle_count = 1u;
    blasSizeReq.geom.index_type = 1u; /* UInt32 */
    blasSizeReq.geom.index_buf_handle = ovRoIdxH;
    blasSizeReq.geom.vertex_count = 3u;

    struct kmtl_accel_sizes sizes = {0};
    r = testDevRPC(dev, KMTL_OP_GET_ACCEL_BUILD_SIZES, cid, 0, 0, 0,
                   &blasSizeReq, (uint32_t)sizeof(blasSizeReq), &sizes, (uint32_t)sizeof(sizes));
    assert(r.status == KMTL_OK && sizes.acceleration_structure_size > 0);

    r = testDevRPC(dev, KMTL_OP_CREATE_ACCEL_STRUCT, cid, 0, sizes.acceleration_structure_size, 0, NULL, 0, NULL, 0);
    assert(r.status == KMTL_OK && r.handle != 0);
    uint64_t blasH = r.handle;

    uint64_t scratchLen = sizes.build_scratch_size > 16384u ? sizes.build_scratch_size : 16384u;
    uint64_t privOpts = (uint64_t)KMTL_STORAGE_MODE_PRIVATE << KMTL_RESOURCE_STORAGE_MODE_SHIFT;
    r = testDevRPC(dev, KMTL_OP_CREATE_BUFFER, cid, 0, scratchLen, privOpts, NULL, 0, NULL, 0);
    assert(r.status == KMTL_OK && r.handle != 0);
    uint64_t scratchH = r.handle;

    /* Bad index in overflow Shared buffer must be rejected at encode validation time. */
    NSMutableData *badBlasStream = [NSMutableData data];
    struct kmtl_cmd_hdr begAS = {.op = KMTL_CMD_BEGIN_ACCEL_STRUCT, .size = sizeof(begAS)};
    struct kmtl_cmd_build_accel_struct buildCmd = {0};
    buildCmd.hdr.op = KMTL_CMD_BUILD_ACCEL_STRUCT;
    buildCmd.hdr.size = (uint32_t)(sizeof(buildCmd) + sizeof(blasSizeReq.geom));
    buildCmd.dst_as_handle = blasH;
    buildCmd.scratch_buf_handle = scratchH;
    buildCmd.desc = blasSizeReq.desc;
    [badBlasStream appendBytes:&begAS length:sizeof(begAS)];
    [badBlasStream appendBytes:&buildCmd length:sizeof(buildCmd)];
    [badBlasStream appendBytes:&blasSizeReq.geom length:sizeof(blasSizeReq.geom)];
    [badBlasStream appendBytes:&endEnc length:sizeof(endEnc)];
    r = testDevRPC(dev, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, qh, KMTL_COMMIT_WAIT_COMPLETED, 0,
                   badBlasStream.bytes, (uint32_t)badBlasStream.length, NULL, 0);
    assert(r.status == KMTL_ERR_INVAL);

    /* Fix index to [0, 1, 2], build BLAS cleanly, then verify TLAS rejects bad BLAS index in overflow Shared buffer. */
    uint32_t goodIdx32[3] = {0u, 1u, 2u};
    r = testDevRPC(dev, KMTL_OP_WRITE_BUFFER, cid, ovRoIdxH, 0, sizeof(goodIdx32), goodIdx32, sizeof(goodIdx32), NULL, 0);
    assert(r.status == KMTL_OK);
    r = testDevRPC(dev, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, qh, KMTL_COMMIT_WAIT_COMPLETED, 0,
                   badBlasStream.bytes, (uint32_t)badBlasStream.length, NULL, 0);
    assert(r.status == KMTL_OK);

    struct kmtl_accel_build_desc tlasDesc = {0};
    tlasDesc.kind = KMTL_AS_KIND_TOP;
    tlasDesc.instance_count = 1u;
    tlasDesc.instance_buf_handle = ovVtxOutH;
    tlasDesc.instance_desc_type = KMTL_AS_INST_DESC_DEFAULT;
    tlasDesc.blas_count = 1u;
    struct kmtl_accel_sizes tlasSizes = {0};
    r = testDevRPC(dev, KMTL_OP_GET_ACCEL_BUILD_SIZES, cid, 0, 0, 0,
                   &tlasDesc, (uint32_t)sizeof(tlasDesc), &tlasSizes, (uint32_t)sizeof(tlasSizes));
    assert(r.status == KMTL_OK && tlasSizes.acceleration_structure_size > 0);
    r = testDevRPC(dev, KMTL_OP_CREATE_ACCEL_STRUCT, cid, 0, tlasSizes.acceleration_structure_size, 0, NULL, 0, NULL, 0);
    assert(r.status == KMTL_OK && r.handle != 0);
    uint64_t tlasH = r.handle;

    /* Populate default MTLAccelerationStructureInstanceDescriptor (64B) with out-of-bounds BLAS index 7. */
    MTLAccelerationStructureInstanceDescriptor badInst = {0};
    badInst.mask = 0xFFu;
    badInst.accelerationStructureIndex = 7u; /* >= blas_count (1) */
    r = testDevRPC(dev, KMTL_OP_WRITE_BUFFER, cid, ovVtxOutH, 0, sizeof(badInst), &badInst, sizeof(badInst), NULL, 0);
    assert(r.status == KMTL_OK);

    NSMutableData *badTlasStream = [NSMutableData data];
    struct kmtl_cmd_build_accel_struct tlasCmd = {0};
    tlasCmd.hdr.op = KMTL_CMD_BUILD_ACCEL_STRUCT;
    tlasCmd.hdr.size = (uint32_t)(sizeof(tlasCmd) + sizeof(uint64_t));
    tlasCmd.dst_as_handle = tlasH;
    tlasCmd.scratch_buf_handle = scratchH;
    tlasCmd.desc = tlasDesc;
    [badTlasStream appendBytes:&begAS length:sizeof(begAS)];
    [badTlasStream appendBytes:&tlasCmd length:sizeof(tlasCmd)];
    [badTlasStream appendBytes:&blasH length:sizeof(blasH)];
    [badTlasStream appendBytes:&endEnc length:sizeof(endEnc)];
    r = testDevRPC(dev, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, qh, KMTL_COMMIT_WAIT_COMPLETED, 0,
                   badTlasStream.bytes, (uint32_t)badTlasStream.length, NULL, 0);
    assert(r.status == KMTL_ERR_INVAL);
  }

  [dev shutdown];
  munmap(extShm, (size_t)shmLimit);
}
#endif

int main(void) {
  @autoreleasepool {
#if defined(__MAC_27_0)
    if (@available(macOS 27.0, *)) {
      int rc = runTests();
      if (rc == 0) {
        id<MTLDevice> gpu = MTLCreateSystemDefaultDevice();
        if (gpu) {
          testUncappedRuntimeAndStreaming(gpu);
          printf("metal_checkpoint_test (uncapped+streaming+ebusy): PASS\n");
          testReadOnlyBaseAndTenantArchives(gpu);
          printf("metal_checkpoint_test (ro-base+per-tenant-archive+symlink-guard): PASS\n");
          testMtlbV1UpgradeOverlapAndSizeCap();
          printf("metal_checkpoint_test (mtlb-v1-upgrade-overlap): PASS\n");
          testWideGamutLayoutAndDisplayReadback(gpu);
          printf("metal_checkpoint_test (xr-layout+display-readback+state-flags): PASS\n");
          testMultiSlotFilterIdleSwapchainAndAlignment(gpu);
          printf("metal_checkpoint_test (multislot-filter+idle-swapchain+shm-align): PASS\n");
          testCompositorCapabilitiesBicubicAndLinkedFunctions(gpu);
          printf("metal_checkpoint_test (compositor-caps+bicubic+linked-fns): PASS\n");
          testThreadgroupMemoryAlignmentAndSharedBufferOverflow(gpu);
          printf("metal_checkpoint_test (tgmem-align+shared-overflow+rw-rpc+kmst): PASS\n");
          testGraphicsWriteGenCombinedQuotaAndOverflowRT(gpu);
          printf("metal_checkpoint_test (gfx-writegen+combined-quota+overflow-rt): PASS\n");
        }
      }
      return rc;
    }
#endif
    printf("metal_checkpoint_test: SKIP (requires macOS 27)\n");
    return 0;
  }
}
