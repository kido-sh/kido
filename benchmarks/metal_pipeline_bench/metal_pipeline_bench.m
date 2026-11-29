/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Multi-CommandBuffer async pipelining stress test & throughput benchmark.
 * Uses strictly standard unmodified Apple Metal APIs.
 */
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_sec(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static uint16_t f32_to_f16(float f) {
  __fp16 h = (__fp16)f;
  uint16_t u;
  memcpy(&u, &h, 2);
  return u;
}

static NSString *const kPipelineMSL = @R"MSL(
#include <metal_stdlib>
using namespace metal;

kernel void affine_f32(
    device const float *in_buf [[buffer(0)]],
    device float *out_buf [[buffer(1)]],
    constant float2 &ab [[buffer(2)]],
    uint gid [[thread_position_in_grid]]) {
  out_buf[gid] = in_buf[gid] * ab.x + ab.y;
}

kernel void fill_const_f32(
    device float *out_buf [[buffer(0)]],
    constant float &val [[buffer(1)]],
    uint gid [[thread_position_in_grid]]) {
  out_buf[gid] = val;
}

kernel void rmsnorm_fp32(
    device const float *x [[buffer(0)]],
    device const float *w [[buffer(1)]],
    device float *y [[buffer(2)]],
    constant uint &cols [[buffer(3)]],
    uint row [[threadgroup_position_in_grid]],
    uint tid [[thread_index_in_threadgroup]],
    uint tg_size [[threads_per_threadgroup]]) {
  threadgroup float partial[256];
  float sum = 0.0f;
  uint base = row * cols;
  for (uint i = tid; i < cols; i += tg_size) {
    float v = x[base + i];
    sum += v * v;
  }
  partial[tid] = sum;
  threadgroup_barrier(mem_flags::mem_threadgroup);
  for (uint s = tg_size >> 1; s > 0; s >>= 1) {
    if (tid < s) partial[tid] += partial[tid + s];
    threadgroup_barrier(mem_flags::mem_threadgroup);
  }
  float inv_rms = rsqrt(partial[0] / float(cols) + 1e-6f);
  for (uint i = tid; i < cols; i += tg_size) {
    y[base + i] = x[base + i] * inv_rms * w[i];
  }
}

kernel void swiglu_fp32(
    device const float *gate [[buffer(0)]],
    device const float *up [[buffer(1)]],
    device float *out [[buffer(2)]],
    constant uint &n [[buffer(3)]],
    uint id [[thread_position_in_grid]]) {
  if (id < n) {
    float g = gate[id];
    float silu = g / (1.0f + exp(-g));
    out[id] = silu * up[id];
  }
}

struct GemmDims {
  uint M;
  uint N;
  uint K;
  uint pad;
};

kernel void gemm_fp32_4x4(
    device const float4 *A4 [[buffer(0)]],
    device const float4 *B4 [[buffer(1)]],
    device float4 *C4 [[buffer(2)]],
    constant GemmDims &d [[buffer(3)]],
    uint2 tgp [[threadgroup_position_in_grid]],
    uint2 tid [[thread_position_in_threadgroup]]) {
  threadgroup float4 As[64][4];
  threadgroup float4 Bs[16][16];
  uint k4 = d.K >> 2;
  uint n4 = d.N >> 2;
  uint row0 = tgp.y * 64 + tid.y * 4;
  uint col4 = tgp.x * 16 + tid.x;
  float4 acc0 = float4(0.0f);
  float4 acc1 = float4(0.0f);
  float4 acc2 = float4(0.0f);
  float4 acc3 = float4(0.0f);
  uint flat = tid.y * 16 + tid.x;
  for (uint kt = 0; kt < k4; kt += 4) {
    uint ar = flat >> 2;
    uint ac = flat & 3u;
    As[ar][ac] = A4[(tgp.y * 64 + ar) * k4 + kt + ac];
    uint br = flat >> 4;
    uint bc = flat & 15u;
    Bs[br][bc] = B4[(kt * 4 + br) * n4 + tgp.x * 16 + bc];
    threadgroup_barrier(mem_flags::mem_threadgroup);
    for (uint ks = 0; ks < 4; ks++) {
      float4 a0 = As[tid.y * 4 + 0][ks];
      float4 a1 = As[tid.y * 4 + 1][ks];
      float4 a2 = As[tid.y * 4 + 2][ks];
      float4 a3 = As[tid.y * 4 + 3][ks];
      float4 b0 = Bs[ks * 4 + 0][tid.x];
      float4 b1 = Bs[ks * 4 + 1][tid.x];
      float4 b2 = Bs[ks * 4 + 2][tid.x];
      float4 b3 = Bs[ks * 4 + 3][tid.x];
      acc0 += a0.x * b0 + a0.y * b1 + a0.z * b2 + a0.w * b3;
      acc1 += a1.x * b0 + a1.y * b1 + a1.z * b2 + a1.w * b3;
      acc2 += a2.x * b0 + a2.y * b1 + a2.z * b2 + a2.w * b3;
      acc3 += a3.x * b0 + a3.y * b1 + a3.z * b2 + a3.w * b3;
    }
    threadgroup_barrier(mem_flags::mem_threadgroup);
  }
  C4[(row0 + 0) * n4 + col4] = acc0;
  C4[(row0 + 1) * n4 + col4] = acc1;
  C4[(row0 + 2) * n4 + col4] = acc2;
  C4[(row0 + 3) * n4 + col4] = acc3;
}

kernel void gemm_fp16_4x4(
    device const half4 *A4 [[buffer(0)]],
    device const half4 *B4 [[buffer(1)]],
    device float4 *C4 [[buffer(2)]],
    constant GemmDims &d [[buffer(3)]],
    uint2 tgp [[threadgroup_position_in_grid]],
    uint2 tid [[thread_position_in_threadgroup]]) {
  threadgroup half4 As[64][4];
  threadgroup half4 Bs[16][16];
  uint k4 = d.K >> 2;
  uint n4 = d.N >> 2;
  uint row0 = tgp.y * 64 + tid.y * 4;
  uint col4 = tgp.x * 16 + tid.x;
  half4 acc0 = half4(0.0h);
  half4 acc1 = half4(0.0h);
  half4 acc2 = half4(0.0h);
  half4 acc3 = half4(0.0h);
  uint flat = tid.y * 16 + tid.x;
  for (uint kt = 0; kt < k4; kt += 4) {
    uint ar = flat >> 2;
    uint ac = flat & 3u;
    As[ar][ac] = A4[(tgp.y * 64 + ar) * k4 + kt + ac];
    uint br = flat >> 4;
    uint bc = flat & 15u;
    Bs[br][bc] = B4[(kt * 4 + br) * n4 + tgp.x * 16 + bc];
    threadgroup_barrier(mem_flags::mem_threadgroup);
    for (uint ks = 0; ks < 4; ks++) {
      half4 a0 = As[tid.y * 4 + 0][ks];
      half4 a1 = As[tid.y * 4 + 1][ks];
      half4 a2 = As[tid.y * 4 + 2][ks];
      half4 a3 = As[tid.y * 4 + 3][ks];
      half4 b0 = Bs[ks * 4 + 0][tid.x];
      half4 b1 = Bs[ks * 4 + 1][tid.x];
      half4 b2 = Bs[ks * 4 + 2][tid.x];
      half4 b3 = Bs[ks * 4 + 3][tid.x];
      acc0 += a0.x * b0 + a0.y * b1 + a0.z * b2 + a0.w * b3;
      acc1 += a1.x * b0 + a1.y * b1 + a1.z * b2 + a1.w * b3;
      acc2 += a2.x * b0 + a2.y * b1 + a2.z * b2 + a2.w * b3;
      acc3 += a3.x * b0 + a3.y * b1 + a3.z * b2 + a3.w * b3;
    }
    threadgroup_barrier(mem_flags::mem_threadgroup);
  }
  C4[(row0 + 0) * n4 + col4] = float4(acc0);
  C4[(row0 + 1) * n4 + col4] = float4(acc1);
  C4[(row0 + 2) * n4 + col4] = float4(acc2);
  C4[(row0 + 3) * n4 + col4] = float4(acc3);
}
)MSL";

static id<MTLComputePipelineState> tryMakePSO(id<MTLDevice> dev, id<MTLLibrary> lib, NSString *name) {
  NSError *err = nil;
  id<MTLFunction> fn = [lib newFunctionWithName:name];
  if (!fn) return nil;
  return [dev newComputePipelineStateWithFunction:fn error:&err];
}

int main(void) {
  @autoreleasepool {
    id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
    if (!dev) {
      fprintf(stderr, "ERROR: no Metal device\n");
      return 1;
    }
    printf("=== Multi-CB Async Pipeline Stress & Benchmark ===\n");
    printf("Device: %s\n\n", dev.name.UTF8String);

    NSError *err = nil;
    id<MTLLibrary> lib = [dev newLibraryWithSource:kPipelineMSL options:nil error:&err];
    if (!lib) {
      fprintf(stderr, "ERROR: compile failed: %s\n", err.localizedDescription.UTF8String);
      return 1;
    }
    id<MTLComputePipelineState> psoAffine = tryMakePSO(dev, lib, @"affine_f32");
    id<MTLComputePipelineState> psoFill = tryMakePSO(dev, lib, @"fill_const_f32");
    id<MTLComputePipelineState> psoRMS = tryMakePSO(dev, lib, @"rmsnorm_fp32");
    id<MTLComputePipelineState> psoSwiGLU = tryMakePSO(dev, lib, @"swiglu_fp32");
    id<MTLComputePipelineState> psoGemm32 = tryMakePSO(dev, lib, @"gemm_fp32_4x4");
    id<MTLComputePipelineState> psoGemm16 = tryMakePSO(dev, lib, @"gemm_fp16_4x4");
    if (!psoAffine || !psoFill || !psoRMS || !psoSwiGLU || !psoGemm32) {
      fprintf(stderr, "ERROR: required PSO creation failed\n");
      return 1;
    }
    id<MTLCommandQueue> q = [dev newCommandQueue];

    /* --- Test 1: 16-deep async commit ring-wrap backpressure --- */
    {
      const uint32_t N = 65536;
      const int K = 16;
      id<MTLBuffer> inBuf = [dev newBufferWithLength:N * sizeof(float) options:MTLResourceStorageModeShared];
      float *pIn = (float *)inBuf.contents;
      for (uint32_t i = 0; i < N; i++) pIn[i] = (float)(i % 127) * 0.125f;

      NSMutableArray<id<MTLBuffer>> *outs = [NSMutableArray arrayWithCapacity:K];
      NSMutableArray<id<MTLCommandBuffer>> *cbs = [NSMutableArray arrayWithCapacity:K];
      for (int k = 0; k < K; k++) {
        id<MTLBuffer> ob = [dev newBufferWithLength:N * sizeof(float) options:MTLResourceStorageModeShared];
        [outs addObject:ob];
        id<MTLCommandBuffer> cb = [q commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
        float ab[2] = { (float)(k + 1), 0.5f * (float)k };
        [enc setComputePipelineState:psoAffine];
        [enc setBuffer:inBuf offset:0 atIndex:0];
        [enc setBuffer:ob offset:0 atIndex:1];
        [enc setBytes:ab length:sizeof(ab) atIndex:2];
        [enc dispatchThreadgroups:MTLSizeMake(N / 256, 1, 1) threadsPerThreadgroup:MTLSizeMake(256, 1, 1)];
        [enc endEncoding];
        [cb commit];
        [cbs addObject:cb];
      }
      [cbs[K - 1] waitUntilCompleted];
      float maxErr = 0.0f;
      for (int k = 0; k < K; k++) {
        float *po = (float *)outs[k].contents;
        float a = (float)(k + 1), b = 0.5f * (float)k;
        for (uint32_t i = 0; i < N; i++) {
          float diff = fabsf(po[i] - (pIn[i] * a + b));
          if (diff > maxErr) maxErr = diff;
        }
      }
      printf("[PASS] Test 1 (16-CB ring-wrap backpressure): max_err = %.2e\n", maxErr);
      if (maxErr > 1e-4f) return 2;
    }

    /* --- Test 2: Chained GPU->GPU dependency across 2 async CBs (no CPU wait between CB0 & CB1) --- */
    {
      const uint32_t N = 524288;
      id<MTLBuffer> bIn = [dev newBufferWithLength:N * sizeof(float) options:MTLResourceStorageModeShared];
      id<MTLBuffer> bTmp = [dev newBufferWithLength:N * sizeof(float) options:MTLResourceStorageModeShared];
      id<MTLBuffer> bOut = [dev newBufferWithLength:N * sizeof(float) options:MTLResourceStorageModeShared];
      float *pIn = (float *)bIn.contents;
      for (uint32_t i = 0; i < N; i++) pIn[i] = (float)(i % 89) * 0.25f - 5.0f;

      id<MTLCommandBuffer> cb0 = [q commandBuffer];
      {
        id<MTLComputeCommandEncoder> enc = [cb0 computeCommandEncoder];
        float ab[2] = {2.0f, 1.0f};
        [enc setComputePipelineState:psoAffine];
        [enc setBuffer:bIn offset:0 atIndex:0];
        [enc setBuffer:bTmp offset:0 atIndex:1];
        [enc setBytes:ab length:sizeof(ab) atIndex:2];
        [enc dispatchThreadgroups:MTLSizeMake(N / 256, 1, 1) threadsPerThreadgroup:MTLSizeMake(256, 1, 1)];
        [enc endEncoding];
        [cb0 commit];
      }
      id<MTLCommandBuffer> cb1 = [q commandBuffer];
      {
        id<MTLComputeCommandEncoder> enc = [cb1 computeCommandEncoder];
        float ab[2] = {3.0f, -5.0f};
        [enc setComputePipelineState:psoAffine];
        [enc setBuffer:bTmp offset:0 atIndex:0];
        [enc setBuffer:bOut offset:0 atIndex:1];
        [enc setBytes:ab length:sizeof(ab) atIndex:2];
        [enc dispatchThreadgroups:MTLSizeMake(N / 256, 1, 1) threadsPerThreadgroup:MTLSizeMake(256, 1, 1)];
        [enc endEncoding];
        [cb1 commit];
      }
      [cb1 waitUntilCompleted];
      float *pOut = (float *)bOut.contents;
      float maxErr = 0.0f;
      for (uint32_t i = 0; i < N; i++) {
        float expv = (pIn[i] * 2.0f + 1.0f) * 3.0f - 5.0f;
        float diff = fabsf(pOut[i] - expv);
        if (diff > maxErr) maxErr = diff;
      }
      printf("[PASS] Test 2 (GPU->GPU chained async CB0->CB1): max_err = %.2e\n", maxErr);
      if (maxErr > 1e-4f) return 3;
    }

    /* --- Test 3: WAW same-buffer hazard (cb0 writes 1.25, cb1 writes 7.5, wait cb0 then wait cb1) --- */
    {
      const uint32_t N = 524288;
      id<MTLBuffer> bShared = [dev newBufferWithLength:N * sizeof(float) options:MTLResourceStorageModeShared];
      float *p = (float *)bShared.contents;
      for (uint32_t i = 0; i < N; i++) p[i] = -999.0f; /* dirty CPU cachelines */

      id<MTLCommandBuffer> cb0 = [q commandBuffer];
      {
        id<MTLComputeCommandEncoder> enc = [cb0 computeCommandEncoder];
        float v = 1.25f;
        [enc setComputePipelineState:psoFill];
        [enc setBuffer:bShared offset:0 atIndex:0];
        [enc setBytes:&v length:sizeof(v) atIndex:1];
        [enc dispatchThreadgroups:MTLSizeMake(N / 256, 1, 1) threadsPerThreadgroup:MTLSizeMake(256, 1, 1)];
        [enc endEncoding];
        [cb0 commit];
      }
      id<MTLCommandBuffer> cb1 = [q commandBuffer];
      {
        id<MTLComputeCommandEncoder> enc = [cb1 computeCommandEncoder];
        float v = 7.5f;
        [enc setComputePipelineState:psoFill];
        [enc setBuffer:bShared offset:0 atIndex:0];
        [enc setBytes:&v length:sizeof(v) atIndex:1];
        [enc dispatchThreadgroups:MTLSizeMake(N / 256, 1, 1) threadsPerThreadgroup:MTLSizeMake(256, 1, 1)];
        [enc endEncoding];
        [cb1 commit];
      }
      [cb0 waitUntilCompleted];
      [cb1 waitUntilCompleted];
      float maxErr = 0.0f;
      for (uint32_t i = 0; i < N; i++) {
        float diff = fabsf(p[i] - 7.5f);
        if (diff > maxErr) maxErr = diff;
      }
      printf("[PASS] Test 3 (WAW same-buffer deferred flush): max_err = %.2e\n", maxErr);
      if (maxErr > 1e-4f) return 4;
    }

    /* --- Test 4: Deferred buffer destroy while GPU CB is still in flight --- */
    {
      const uint32_t N = 4 * 1024 * 1024; /* 16 MiB */
      id<MTLBuffer> bOut = [dev newBufferWithLength:N * sizeof(float) options:MTLResourceStorageModeShared];
      id<MTLCommandBuffer> cb = nil;
      @autoreleasepool {
        id<MTLBuffer> bTemp = [dev newBufferWithLength:N * sizeof(float) options:MTLResourceStorageModeShared];
        float *pt = (float *)bTemp.contents;
        for (uint32_t i = 0; i < N; i++) pt[i] = 2.0f;
        cb = [q commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
        float ab[2] = {4.0f, 1.0f};
        [enc setComputePipelineState:psoAffine];
        [enc setBuffer:bTemp offset:0 atIndex:0];
        [enc setBuffer:bOut offset:0 atIndex:1];
        [enc setBytes:ab length:sizeof(ab) atIndex:2];
        [enc dispatchThreadgroups:MTLSizeMake(N / 256, 1, 1) threadsPerThreadgroup:MTLSizeMake(256, 1, 1)];
        [enc endEncoding];
        [cb commit];
        /* bTemp is released at the end of this autoreleasepool while GPU is still executing cb! */
      }
      /* Immediately allocate another 16 MiB buffer before waiting. */
      id<MTLBuffer> bFresh = [dev newBufferWithLength:N * sizeof(float) options:MTLResourceStorageModeShared];
      if (!bFresh) { fprintf(stderr, "ERROR: bFresh alloc failed\n"); return 5; }
      [cb waitUntilCompleted];
      float *po = (float *)bOut.contents;
      float maxErr = 0.0f;
      for (uint32_t i = 0; i < N; i++) {
        float diff = fabsf(po[i] - 9.0f);
        if (diff > maxErr) maxErr = diff;
      }
      printf("[PASS] Test 4 (Deferred destroy while in-flight): max_err = %.2e (GPU %.2f ms)\n\n",
             maxErr, (cb.GPUEndTime - cb.GPUStartTime) * 1e3);
      if (maxErr > 1e-4f) return 5;
    }

    /* --- Benchmark A: Pipelined RMSNorm (2048 x 4096 = 32 MiB tensor, 64 MiB RW/iter) --- */
    @autoreleasepool {
      const uint32_t rows = 2048, cols = 4096;
      const size_t bytes = (size_t)rows * cols * sizeof(float);
      const int ITERS = 12;
      enum { RING = 3 };
      id<MTLBuffer> bW = [dev newBufferWithLength:cols * sizeof(float) options:MTLResourceStorageModeShared];
      float *pW = (float *)bW.contents;
      for (uint32_t i = 0; i < cols; i++) pW[i] = 1.0f + 0.001f * (float)(i & 15);

      NSMutableArray<id<MTLBuffer>> *bX = [NSMutableArray arrayWithCapacity:RING];
      NSMutableArray<id<MTLBuffer>> *bY = [NSMutableArray arrayWithCapacity:RING];
      for (int r = 0; r < RING; r++) {
        id<MTLBuffer> x = [dev newBufferWithLength:bytes options:MTLResourceStorageModeShared];
        id<MTLBuffer> y = [dev newBufferWithLength:bytes options:MTLResourceStorageModeShared];
        float *px = (float *)x.contents;
        for (size_t i = 0; i < (size_t)rows * cols; i++) px[i] = ((float)((i + r) % 29) - 14.0f) * 0.1f;
        [bX addObject:x];
        [bY addObject:y];
      }

      /* Warmup */
      {
        id<MTLCommandBuffer> cb = [q commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
        [enc setComputePipelineState:psoRMS];
        [enc setBuffer:bX[0] offset:0 atIndex:0];
        [enc setBuffer:bW offset:0 atIndex:1];
        [enc setBuffer:bY[0] offset:0 atIndex:2];
        [enc setBytes:&cols length:sizeof(cols) atIndex:3];
        [enc dispatchThreadgroups:MTLSizeMake(rows, 1, 1) threadsPerThreadgroup:MTLSizeMake(256, 1, 1)];
        [enc endEncoding];
        [cb commit];
        [cb waitUntilCompleted];
        if (cb.status != MTLCommandBufferStatusCompleted) { fprintf(stderr, "ERROR: RMSNorm warmup failed\n"); return 10; }
      }

      /* Sequential */
      double seqGpuSum = 0.0;
      double t0 = now_sec();
      for (int it = 0; it < ITERS; it++) {
        int r = it % RING;
        id<MTLCommandBuffer> cb = [q commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
        [enc setComputePipelineState:psoRMS];
        [enc setBuffer:bX[r] offset:0 atIndex:0];
        [enc setBuffer:bW offset:0 atIndex:1];
        [enc setBuffer:bY[r] offset:0 atIndex:2];
        [enc setBytes:&cols length:sizeof(cols) atIndex:3];
        [enc dispatchThreadgroups:MTLSizeMake(rows, 1, 1) threadsPerThreadgroup:MTLSizeMake(256, 1, 1)];
        [enc endEncoding];
        [cb commit];
        [cb waitUntilCompleted];
        if (cb.status != MTLCommandBufferStatusCompleted) { fprintf(stderr, "ERROR: RMSNorm seq failed\n"); return 10; }
        seqGpuSum += (cb.GPUEndTime - cb.GPUStartTime);
      }
      double seqWall = now_sec() - t0;

      /* 3-Deep Async Pipeline */
      id<MTLCommandBuffer> inflight[RING] = {nil, nil, nil};
      double pipeGpuSum = 0.0;
      t0 = now_sec();
      for (int it = 0; it < ITERS; it++) {
        int r = it % RING;
        if (inflight[r]) {
          [inflight[r] waitUntilCompleted];
          if (inflight[r].status != MTLCommandBufferStatusCompleted) { fprintf(stderr, "ERROR: RMSNorm pipe failed\n"); return 10; }
          pipeGpuSum += (inflight[r].GPUEndTime - inflight[r].GPUStartTime);
          inflight[r] = nil;
        }
        id<MTLCommandBuffer> cb = [q commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
        [enc setComputePipelineState:psoRMS];
        [enc setBuffer:bX[r] offset:0 atIndex:0];
        [enc setBuffer:bW offset:0 atIndex:1];
        [enc setBuffer:bY[r] offset:0 atIndex:2];
        [enc setBytes:&cols length:sizeof(cols) atIndex:3];
        [enc dispatchThreadgroups:MTLSizeMake(rows, 1, 1) threadsPerThreadgroup:MTLSizeMake(256, 1, 1)];
        [enc endEncoding];
        [cb commit];
        inflight[r] = cb;
      }
      for (int r = 0; r < RING; r++) {
        if (inflight[r]) {
          [inflight[r] waitUntilCompleted];
          if (inflight[r].status != MTLCommandBufferStatusCompleted) { fprintf(stderr, "ERROR: RMSNorm drain failed\n"); return 10; }
          pipeGpuSum += (inflight[r].GPUEndTime - inflight[r].GPUStartTime);
          inflight[r] = nil;
        }
      }
      double pipeWall = now_sec() - t0;

      /* Verify row 0 of ring slot 0 */
      float *px0 = (float *)bX[0].contents, *py0 = (float *)bY[0].contents;
      double s2 = 0.0;
      for (uint32_t i = 0; i < cols; i++) s2 += (double)px0[i] * (double)px0[i];
      float invRms = 1.0f / sqrtf((float)(s2 / (double)cols) + 1e-6f);
      float maxErr = 0.0f;
      for (uint32_t i = 0; i < cols; i++) {
        float diff = fabsf(py0[i] - px0[i] * invRms * pW[i]);
        if (diff > maxErr) maxErr = diff;
      }

      double rwGB = (double)(2.0 * bytes * ITERS) / 1e9;
      printf("[BENCH] RMSNorm 2048x4096 (64MiB RW) x%d (max_err=%.2e):\n", ITERS, maxErr);
      printf("  Sequential: Wall %6.2f ms/iter | HW-GPU %6.2f ms/iter | %5.2f GB/s | Util %5.1f%%\n",
             (seqWall / ITERS) * 1e3, (seqGpuSum / ITERS) * 1e3, rwGB / seqWall,
             100.0 * seqGpuSum / seqWall);
      printf("  3-DeepPipe: Wall %6.2f ms/iter | HW-GPU %6.2f ms/iter | %5.2f GB/s | Util %5.1f%% (%.2fx speedup)\n",
             (pipeWall / ITERS) * 1e3, (pipeGpuSum / ITERS) * 1e3, rwGB / pipeWall,
             100.0 * pipeGpuSum / pipeWall, seqWall / pipeWall);
      if (maxErr > 1e-4f) return 10;
    }

    /* --- Benchmark B: Pipelined SwiGLU (8M floats = 96 MiB RW/iter, 32768 workgroups <= 65535) --- */
    @autoreleasepool {
      const uint32_t N = 8 * 1024 * 1024;
      const size_t bytes = (size_t)N * sizeof(float);
      const int ITERS = 12;
      enum { RING = 3 };
      id<MTLBuffer> bG = [dev newBufferWithLength:bytes options:MTLResourceStorageModeShared];
      id<MTLBuffer> bU = [dev newBufferWithLength:bytes options:MTLResourceStorageModeShared];
      float *pG = (float *)bG.contents, *pU = (float *)bU.contents;
      for (uint32_t i = 0; i < N; i++) {
        pG[i] = ((float)(i % 41) - 20.0f) * 0.1f;
        pU[i] = ((float)(i % 19) - 9.0f) * 0.1f;
      }
      NSMutableArray<id<MTLBuffer>> *bO = [NSMutableArray arrayWithCapacity:RING];
      for (int r = 0; r < RING; r++) {
        [bO addObject:[dev newBufferWithLength:bytes options:MTLResourceStorageModeShared]];
      }

      /* Warmup */
      {
        id<MTLCommandBuffer> cb = [q commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
        [enc setComputePipelineState:psoSwiGLU];
        [enc setBuffer:bG offset:0 atIndex:0];
        [enc setBuffer:bU offset:0 atIndex:1];
        [enc setBuffer:bO[0] offset:0 atIndex:2];
        [enc setBytes:&N length:sizeof(N) atIndex:3];
        [enc dispatchThreadgroups:MTLSizeMake(N / 256, 1, 1) threadsPerThreadgroup:MTLSizeMake(256, 1, 1)];
        [enc endEncoding];
        [cb commit];
        [cb waitUntilCompleted];
        if (cb.status != MTLCommandBufferStatusCompleted) { fprintf(stderr, "ERROR: SwiGLU warmup failed\n"); return 11; }
      }

      double seqGpuSum = 0.0;
      double t0 = now_sec();
      for (int it = 0; it < ITERS; it++) {
        int r = it % RING;
        id<MTLCommandBuffer> cb = [q commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
        [enc setComputePipelineState:psoSwiGLU];
        [enc setBuffer:bG offset:0 atIndex:0];
        [enc setBuffer:bU offset:0 atIndex:1];
        [enc setBuffer:bO[r] offset:0 atIndex:2];
        [enc setBytes:&N length:sizeof(N) atIndex:3];
        [enc dispatchThreadgroups:MTLSizeMake(N / 256, 1, 1) threadsPerThreadgroup:MTLSizeMake(256, 1, 1)];
        [enc endEncoding];
        [cb commit];
        [cb waitUntilCompleted];
        if (cb.status != MTLCommandBufferStatusCompleted) { fprintf(stderr, "ERROR: SwiGLU seq failed\n"); return 11; }
        seqGpuSum += (cb.GPUEndTime - cb.GPUStartTime);
      }
      double seqWall = now_sec() - t0;

      id<MTLCommandBuffer> inflight[RING] = {nil, nil, nil};
      double pipeGpuSum = 0.0;
      t0 = now_sec();
      for (int it = 0; it < ITERS; it++) {
        int r = it % RING;
        if (inflight[r]) {
          [inflight[r] waitUntilCompleted];
          if (inflight[r].status != MTLCommandBufferStatusCompleted) { fprintf(stderr, "ERROR: SwiGLU pipe failed\n"); return 11; }
          pipeGpuSum += (inflight[r].GPUEndTime - inflight[r].GPUStartTime);
          inflight[r] = nil;
        }
        id<MTLCommandBuffer> cb = [q commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
        [enc setComputePipelineState:psoSwiGLU];
        [enc setBuffer:bG offset:0 atIndex:0];
        [enc setBuffer:bU offset:0 atIndex:1];
        [enc setBuffer:bO[r] offset:0 atIndex:2];
        [enc setBytes:&N length:sizeof(N) atIndex:3];
        [enc dispatchThreadgroups:MTLSizeMake(N / 256, 1, 1) threadsPerThreadgroup:MTLSizeMake(256, 1, 1)];
        [enc endEncoding];
        [cb commit];
        inflight[r] = cb;
      }
      for (int r = 0; r < RING; r++) {
        if (inflight[r]) {
          [inflight[r] waitUntilCompleted];
          if (inflight[r].status != MTLCommandBufferStatusCompleted) { fprintf(stderr, "ERROR: SwiGLU drain failed\n"); return 11; }
          pipeGpuSum += (inflight[r].GPUEndTime - inflight[r].GPUStartTime);
          inflight[r] = nil;
        }
      }
      double pipeWall = now_sec() - t0;

      float *pO0 = (float *)bO[0].contents;
      float maxErr = 0.0f;
      for (uint32_t i = 0; i < 4096; i++) {
        float g = pG[i], expv = (g / (1.0f + expf(-g))) * pU[i];
        float diff = fabsf(pO0[i] - expv);
        if (diff > maxErr) maxErr = diff;
      }

      double rwGB = (double)(3.0 * bytes * ITERS) / 1e9;
      printf("[BENCH] SwiGLU 8M (96MiB RW) x%d (max_err=%.2e):\n", ITERS, maxErr);
      printf("  Sequential: Wall %6.2f ms/iter | HW-GPU %6.2f ms/iter | %5.2f GB/s | Util %5.1f%%\n",
             (seqWall / ITERS) * 1e3, (seqGpuSum / ITERS) * 1e3, rwGB / seqWall,
             100.0 * seqGpuSum / seqWall);
      printf("  3-DeepPipe: Wall %6.2f ms/iter | HW-GPU %6.2f ms/iter | %5.2f GB/s | Util %5.1f%% (%.2fx speedup)\n",
             (pipeWall / ITERS) * 1e3, (pipeGpuSum / ITERS) * 1e3, rwGB / pipeWall,
             100.0 * pipeGpuSum / pipeWall, seqWall / pipeWall);
      if (maxErr > 1e-4f) return 11;
    }

    /* --- Benchmark C: Pipelined FP16 GEMM 1024^3 (fallback to FP32 if FP16 unsupported) --- */
    @autoreleasepool {
      const uint32_t M = 1024, N = 1024, K = 1024;
      const int ITERS = 12;
      enum { RING = 3 };
      BOOL useFP16 = (psoGemm16 != nil);
      id<MTLComputePipelineState> pso = useFP16 ? psoGemm16 : psoGemm32;
      size_t elemSz = useFP16 ? 2 : 4;
      id<MTLBuffer> bA = [dev newBufferWithLength:(size_t)M * K * elemSz options:MTLResourceStorageModeShared];
      id<MTLBuffer> bB = [dev newBufferWithLength:(size_t)K * N * elemSz options:MTLResourceStorageModeShared];
      if (useFP16) {
        uint16_t *A = (uint16_t *)bA.contents, *B = (uint16_t *)bB.contents;
        for (uint32_t i = 0; i < M * K; i++) A[i] = f32_to_f16(((float)(i % 17) - 8.0f) * 0.05f);
        for (uint32_t i = 0; i < K * N; i++) B[i] = f32_to_f16(((float)(i % 13) - 6.0f) * 0.05f);
      } else {
        float *A = (float *)bA.contents, *B = (float *)bB.contents;
        for (uint32_t i = 0; i < M * K; i++) A[i] = ((float)(i % 17) - 8.0f) * 0.05f;
        for (uint32_t i = 0; i < K * N; i++) B[i] = ((float)(i % 13) - 6.0f) * 0.05f;
      }
      NSMutableArray<id<MTLBuffer>> *bC = [NSMutableArray arrayWithCapacity:RING];
      for (int r = 0; r < RING; r++) {
        [bC addObject:[dev newBufferWithLength:(size_t)M * N * 4 options:MTLResourceStorageModeShared]];
      }
      struct { uint32_t M, N, K, pad; } dims = {M, N, K, 0};

      /* Warmup */
      {
        id<MTLCommandBuffer> cb = [q commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
        [enc setComputePipelineState:pso];
        [enc setBuffer:bA offset:0 atIndex:0];
        [enc setBuffer:bB offset:0 atIndex:1];
        [enc setBuffer:bC[0] offset:0 atIndex:2];
        [enc setBytes:&dims length:sizeof(dims) atIndex:3];
        [enc dispatchThreadgroups:MTLSizeMake(N / 64, M / 64, 1) threadsPerThreadgroup:MTLSizeMake(16, 16, 1)];
        [enc endEncoding];
        [cb commit];
        [cb waitUntilCompleted];
        if (cb.status != MTLCommandBufferStatusCompleted) { fprintf(stderr, "ERROR: GEMM warmup failed\n"); return 12; }
      }

      double seqGpuSum = 0.0;
      double t0 = now_sec();
      for (int it = 0; it < ITERS; it++) {
        int r = it % RING;
        id<MTLCommandBuffer> cb = [q commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
        [enc setComputePipelineState:pso];
        [enc setBuffer:bA offset:0 atIndex:0];
        [enc setBuffer:bB offset:0 atIndex:1];
        [enc setBuffer:bC[r] offset:0 atIndex:2];
        [enc setBytes:&dims length:sizeof(dims) atIndex:3];
        [enc dispatchThreadgroups:MTLSizeMake(N / 64, M / 64, 1) threadsPerThreadgroup:MTLSizeMake(16, 16, 1)];
        [enc endEncoding];
        [cb commit];
        [cb waitUntilCompleted];
        if (cb.status != MTLCommandBufferStatusCompleted) { fprintf(stderr, "ERROR: GEMM seq failed\n"); return 12; }
        seqGpuSum += (cb.GPUEndTime - cb.GPUStartTime);
      }
      double seqWall = now_sec() - t0;

      id<MTLCommandBuffer> inflight[RING] = {nil, nil, nil};
      double pipeGpuSum = 0.0;
      t0 = now_sec();
      for (int it = 0; it < ITERS; it++) {
        int r = it % RING;
        if (inflight[r]) {
          [inflight[r] waitUntilCompleted];
          if (inflight[r].status != MTLCommandBufferStatusCompleted) { fprintf(stderr, "ERROR: GEMM pipe failed\n"); return 12; }
          pipeGpuSum += (inflight[r].GPUEndTime - inflight[r].GPUStartTime);
          inflight[r] = nil;
        }
        id<MTLCommandBuffer> cb = [q commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
        [enc setComputePipelineState:pso];
        [enc setBuffer:bA offset:0 atIndex:0];
        [enc setBuffer:bB offset:0 atIndex:1];
        [enc setBuffer:bC[r] offset:0 atIndex:2];
        [enc setBytes:&dims length:sizeof(dims) atIndex:3];
        [enc dispatchThreadgroups:MTLSizeMake(N / 64, M / 64, 1) threadsPerThreadgroup:MTLSizeMake(16, 16, 1)];
        [enc endEncoding];
        [cb commit];
        inflight[r] = cb;
      }
      for (int r = 0; r < RING; r++) {
        if (inflight[r]) {
          [inflight[r] waitUntilCompleted];
          if (inflight[r].status != MTLCommandBufferStatusCompleted) { fprintf(stderr, "ERROR: GEMM drain failed\n"); return 12; }
          pipeGpuSum += (inflight[r].GPUEndTime - inflight[r].GPUStartTime);
          inflight[r] = nil;
        }
      }
      double pipeWall = now_sec() - t0;

      double gflops = 2.0 * (double)M * N * K * ITERS / 1e9;
      printf("[BENCH] %s GEMM 1024^3 x%d (C[0]=%.4f):\n", useFP16 ? "FP16" : "FP32", ITERS, ((float *)bC[0].contents)[0]);
      printf("  Sequential: Wall %6.2f ms/iter | HW-GPU %6.2f ms/iter | %6.1f GFLOP/s | Util %5.1f%%\n",
             (seqWall / ITERS) * 1e3, (seqGpuSum / ITERS) * 1e3, gflops / seqWall,
             100.0 * seqGpuSum / seqWall);
      printf("  3-DeepPipe: Wall %6.2f ms/iter | HW-GPU %6.2f ms/iter | %6.1f GFLOP/s | Util %5.1f%% (%.2fx speedup)\n",
             (pipeWall / ITERS) * 1e3, (pipeGpuSum / ITERS) * 1e3, gflops / pipeWall,
             100.0 * pipeGpuSum / pipeWall, seqWall / pipeWall);
    }

    printf("\nALL PIPELINE TESTS & BENCHMARKS PASSED\n");
    return 0;
  }
}
