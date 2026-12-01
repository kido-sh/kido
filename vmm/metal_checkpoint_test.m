/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#import "metal.h"
#import "metal_checkpoint.h"
#import "metal_display.h"
#import "metal_graphics.h"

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
#endif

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
        }
      }
      return rc;
    }
#endif
    printf("metal_checkpoint_test: SKIP (requires macOS 27)\n");
    return 0;
  }
}
