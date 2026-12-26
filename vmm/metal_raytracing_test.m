/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Native macOS Apple Silicon host Metal raytracing (MTLAccelerationStructure /
 * KMTL_FEAT_RAYTRACING) unit tests, wire-protocol E2E tests with real Metal 3.2/4.0
 * metallib archives, fail-closed security & checkpoint tests, and MRays/s benchmark.
 */
#import "metal.h"
#import "metal_checkpoint.h"
#import "metal_graphics.h"
#import "metal_raytracing.h"

#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

void kido_vmm_logf(const char *fmt, ...) {
  (void)fmt;
}

#if defined(__MAC_27_0)

/* --- Pure Unit Tests (no GPU required) --- */

static void testValidationUnit(void) {
  uint32_t fmtBytes = 0;
  assert(kmtl_rt_vertex_format_bytes((uint32_t)MTLAttributeFormatFloat2, &fmtBytes) && fmtBytes == 8u);
  assert(kmtl_rt_vertex_format_bytes((uint32_t)MTLAttributeFormatFloat3, &fmtBytes) && fmtBytes == 12u);
  assert(kmtl_rt_vertex_format_bytes((uint32_t)MTLAttributeFormatFloat4, &fmtBytes) && fmtBytes == 16u);
  assert(!kmtl_rt_vertex_format_bytes((uint32_t)MTLAttributeFormatFloat, &fmtBytes));
  assert(!kmtl_rt_vertex_format_bytes(0u, &fmtBytes));
  assert(!kmtl_rt_vertex_format_bytes(99u, &fmtBytes));

  struct kmtl_accel_tri_geom g = {0};
  g.vertex_buf_handle = 1u;
  g.vertex_buf_offset = 0u;
  g.vertex_stride = 12u;
  g.vertex_format = (uint32_t)MTLAttributeFormatFloat3;
  g.triangle_count = 2u;
  g.geom_flags = KMTL_AS_GEOM_FLAG_OPAQUE;

  /* Exact non-indexed 2 triangles = 6 * 12 = 72 bytes. */
  assert(kmtl_rt_validate_tri_geom_bounds(&g, true, 72u, 0u, 0u));
  assert(!kmtl_rt_validate_tri_geom_bounds(&g, true, 68u, 0u, 0u));

  /* Unaligned offset, small stride, unaligned stride, zero/overflow triangles. */
  g.vertex_buf_offset = 2u;
  assert(!kmtl_rt_validate_tri_geom_bounds(&g, true, 128u, 0u, 0u));
  g.vertex_buf_offset = 0u;
  g.vertex_stride = 8u;
  assert(!kmtl_rt_validate_tri_geom_bounds(&g, true, 128u, 0u, 0u));
  g.vertex_stride = 14u;
  assert(!kmtl_rt_validate_tri_geom_bounds(&g, true, 128u, 0u, 0u));
  g.vertex_stride = 12u;
  g.triangle_count = 0u;
  assert(!kmtl_rt_validate_tri_geom_bounds(&g, true, 128u, 0u, 0u));
  g.triangle_count = (1u << 29);
  assert(!kmtl_rt_validate_tri_geom_bounds(&g, true, 1ULL << 40, 0u, 0u));
  g.triangle_count = 2u;

  /* Indexed uint16 geometry + 48-byte transform matrix. */
  g.index_buf_handle = 2u;
  g.index_type = 0u; /* uint16 */
  g.index_buf_offset = 0u;
  g.transform_buf_handle = 3u;
  g.transform_buf_offset = 0u;
  assert(kmtl_rt_validate_tri_geom_bounds(&g, true, 48u, 12u, 48u));
  assert(!kmtl_rt_validate_tri_geom_bounds(&g, true, 48u, 10u, 48u));
  assert(!kmtl_rt_validate_tri_geom_bounds(&g, true, 48u, 12u, 44u));
  g.index_buf_offset = 1u;
  assert(!kmtl_rt_validate_tri_geom_bounds(&g, true, 48u, 64u, 48u));
  g.index_buf_offset = 0u;
  g.transform_buf_offset = 2u;
  assert(!kmtl_rt_validate_tri_geom_bounds(&g, true, 48u, 12u, 64u));

  /* Instance descriptor buffer bounds + accelerationStructureIndex validation. */
  MTLAccelerationStructureUserIDInstanceDescriptor inst = {0};
  inst.mask = 0xFFu;
  inst.accelerationStructureIndex = 1u;
  inst.userID = 42u;
  assert(kmtl_rt_validate_instance_buffer((const uint8_t *)&inst, sizeof(inst), 0u, 1u,
                                          sizeof(inst), KMTL_AS_INST_DESC_USER_ID, 2u));
  assert(!kmtl_rt_validate_instance_buffer((const uint8_t *)&inst, sizeof(inst) - 4u, 0u, 1u,
                                           sizeof(inst), KMTL_AS_INST_DESC_USER_ID, 2u));
  inst.accelerationStructureIndex = 2u;
  assert(!kmtl_rt_validate_instance_buffer((const uint8_t *)&inst, sizeof(inst), 0u, 1u,
                                           sizeof(inst), KMTL_AS_INST_DESC_USER_ID, 2u));
  inst.accelerationStructureIndex = 0u;
  assert(!kmtl_rt_validate_instance_buffer((const uint8_t *)&inst, sizeof(inst), 0u, 1u,
                                           sizeof(inst), 99u, 2u));
  assert(kmtl_rt_validate_instance_buffer(NULL, 0u, 0u, 0u, 0u, KMTL_AS_INST_DESC_DEFAULT, 0u));
  assert(!kmtl_rt_validate_instance_buffer(NULL, 128u, 0u, 1u, 64u, KMTL_AS_INST_DESC_DEFAULT, 0u));

  printf("metal_raytracing_test: unit validation OK\n");
}

/* --- Mock VZVirtioQueueElement & VZVirtioSharedMemoryRegion for Real Wire RPC --- */

@interface KidoMockSHMRegion : NSObject
@property (nonatomic, strong) NSMutableDictionary<NSNumber *, NSValue *> *mappings;
@property (nonatomic, strong) NSMutableDictionary<NSNumber *, NSNumber *> *sizes;
- (nullable void *)pointerForOffset:(uint64_t)offset;
@end

@implementation KidoMockSHMRegion
- (instancetype)init {
  self = [super init];
  if (self) {
    _mappings = [NSMutableDictionary dictionary];
    _sizes = [NSMutableDictionary dictionary];
  }
  return self;
}

- (void)mapMemory:(void *)memory
         atOffset:(uint64_t)offset
             size:(uint64_t)size
completionHandler:(void (^)(NSError *_Nullable err))completionHandler {
  self.mappings[@(offset)] = [NSValue valueWithPointer:memory];
  self.sizes[@(offset)] = @(size);
  completionHandler(nil);
}

- (void)unmapMemoryAtOffset:(uint64_t)offset
                       size:(uint64_t)size
          completionHandler:(void (^)(NSError *_Nullable err))completionHandler {
  (void)size;
  [self.mappings removeObjectForKey:@(offset)];
  [self.sizes removeObjectForKey:@(offset)];
  completionHandler(nil);
}

- (nullable void *)pointerForOffset:(uint64_t)offset {
  NSValue *v = self.mappings[@(offset)];
  return v ? v.pointerValue : NULL;
}
@end

@interface KidoMockVirtioElem : NSObject {
@public
  NSData *_readData;
  NSUInteger _readPos;
  NSMutableData *_writeData;
  NSUInteger _writeCap;
  dispatch_semaphore_t _doneSem;
}
- (instancetype)initWithReadData:(NSData *)readData writeCap:(NSUInteger)writeCap;
@end

@implementation KidoMockVirtioElem
- (instancetype)initWithReadData:(NSData *)readData writeCap:(NSUInteger)writeCap {
  self = [super init];
  if (self) {
    _readData = [readData copy];
    _readPos = 0;
    _writeData = [NSMutableData dataWithCapacity:writeCap];
    _writeCap = writeCap;
    _doneSem = dispatch_semaphore_create(0);
  }
  return self;
}

- (NSUInteger)readBuffersAvailableByteCount {
  return (_readPos <= _readData.length) ? (_readData.length - _readPos) : 0;
}

- (BOOL)readBytesIntoBuffer:(void *)buf exactLength:(NSUInteger)length error:(NSError **)errOut {
  if (length > [self readBuffersAvailableByteCount]) {
    if (errOut) *errOut = [NSError errorWithDomain:@"mock" code:1 userInfo:nil];
    return NO;
  }
  if (length > 0) {
    memcpy(buf, (const uint8_t *)_readData.bytes + _readPos, length);
    _readPos += length;
  }
  return YES;
}

- (nullable NSData *)readBytesWithExactLength:(NSUInteger)length error:(NSError **)errOut {
  if (length > [self readBuffersAvailableByteCount]) {
    if (errOut) *errOut = [NSError errorWithDomain:@"mock" code:1 userInfo:nil];
    return nil;
  }
  NSData *sub = [_readData subdataWithRange:NSMakeRange(_readPos, length)];
  _readPos += length;
  return sub;
}

- (NSUInteger)writeBuffersAvailableByteCount {
  return (_writeData.length <= _writeCap) ? (_writeCap - _writeData.length) : 0;
}

- (BOOL)writeBuffer:(const void *)buf exactLength:(NSUInteger)length error:(NSError **)errOut {
  if (length > [self writeBuffersAvailableByteCount]) {
    if (errOut) *errOut = [NSError errorWithDomain:@"mock" code:2 userInfo:nil];
    return NO;
  }
  if (length > 0) {
    [_writeData appendBytes:buf length:length];
  }
  return YES;
}

- (void)returnToQueue {
  dispatch_semaphore_signal(_doneSem);
}
@end

API_AVAILABLE(macos(27.0))
static struct kmtl_resp_hdr rpcCall(KidoMetalDevice *dev,
                                    uint32_t opcode,
                                    uint32_t clientId,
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
  req.client_id = clientId;
  req.handle = handle;
  req.arg0 = arg0;
  req.arg1 = arg1;

  NSMutableData *rd = [NSMutableData dataWithCapacity:sizeof(req) + inLen];
  [rd appendBytes:&req length:sizeof(req)];
  if (inData && inLen > 0) [rd appendBytes:inData length:inLen];

  NSUInteger wcap = sizeof(struct kmtl_resp_hdr) + outCap;
  KidoMockVirtioElem *elem = [[KidoMockVirtioElem alloc] initWithReadData:rd writeCap:wcap];
  dispatch_async(dev.deviceQueue, ^{
    [dev handleElement:(VZVirtioQueueElement *)elem];
  });
  long w = dispatch_semaphore_wait(elem->_doneSem, dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC));
  assert(w == 0);
  assert(elem->_writeData.length >= sizeof(struct kmtl_resp_hdr));

  struct kmtl_resp_hdr resp = {0};
  memcpy(&resp, elem->_writeData.bytes, sizeof(resp));
  if (resp.extra_len > 0 && outBuf && outCap > 0) {
    uint32_t copyLen = resp.extra_len < outCap ? resp.extra_len : outCap;
    assert(elem->_writeData.length >= sizeof(resp) + copyLen);
    memcpy(outBuf, (const uint8_t *)elem->_writeData.bytes + sizeof(resp), copyLen);
  }
  return resp;
}

API_AVAILABLE(macos(27.0))
static struct kmtl_resp_hdr rpcOK(KidoMetalDevice *dev,
                                  uint32_t opcode,
                                  uint32_t clientId,
                                  uint64_t handle,
                                  uint64_t arg0,
                                  uint64_t arg1,
                                  const void *inData,
                                  uint32_t inLen,
                                  void *outBuf,
                                  uint32_t outCap) {
  char errMsg[1024] = {0};
  void *dst = outBuf ? outBuf : errMsg;
  uint32_t cap = outBuf ? outCap : (uint32_t)(sizeof(errMsg) - 1u);
  struct kmtl_resp_hdr r = rpcCall(dev, opcode, clientId, handle, arg0, arg1, inData, inLen, dst, cap);
  if (r.status != KMTL_OK) {
    fprintf(stderr, "RPC op=%u failed: status=%d msg=%.*s\n", opcode, r.status,
            (int)(outBuf ? 0 : r.extra_len), errMsg);
    abort();
  }
  return r;
}

/* --- Command Stream Builder --- */

typedef struct {
  uint8_t *buf;
  size_t len;
  size_t cap;
} cmd_stream_t;

static void csPush(cmd_stream_t *cs, const void *data, size_t n) {
  size_t aligned = (n + 7u) & ~7u;
  if (cs->len + aligned > cs->cap) {
    size_t ncap = cs->cap ? cs->cap * 2u : 4096u;
    while (ncap < cs->len + aligned) ncap *= 2u;
    cs->buf = (uint8_t *)realloc(cs->buf, ncap);
    assert(cs->buf != NULL);
    cs->cap = ncap;
  }
  memcpy(cs->buf + cs->len, data, n);
  if (aligned > n) memset(cs->buf + cs->len + n, 0, aligned - n);
  cs->len += aligned;
}

static void csHdr(cmd_stream_t *cs, uint16_t op, uint16_t flags) {
  struct kmtl_cmd_hdr h = {.op = op, .flags = flags, .size = 8u};
  csPush(cs, &h, sizeof(h));
}

/* --- Test Buffers & Pipelines --- */

typedef struct {
  uint64_t handle;
  uint64_t shmOff;
  uint64_t reqLen;
  uint8_t *ptr;
} test_buf_t;

API_AVAILABLE(macos(27.0))
static test_buf_t createSharedBuf(KidoMetalDevice *dev, KidoMockSHMRegion *shm, uint32_t cid, uint64_t reqLen) {
  struct kmtl_resp_hdr r = rpcOK(dev, KMTL_OP_CREATE_BUFFER, cid, 0, reqLen, 0, NULL, 0, NULL, 0);
  void *ptr = [shm pointerForOffset:r.arg0];
  assert(ptr != NULL);
  memset(ptr, 0, (size_t)reqLen);
  test_buf_t b = {.handle = r.handle, .shmOff = r.arg0, .reqLen = reqLen, .ptr = (uint8_t *)ptr};
  return b;
}

API_AVAILABLE(macos(27.0))
static uint64_t createPrivateBuf(KidoMetalDevice *dev, uint32_t cid, uint64_t reqLen) {
  uint64_t opts = (uint64_t)KMTL_STORAGE_MODE_PRIVATE << KMTL_RESOURCE_STORAGE_MODE_SHIFT;
  struct kmtl_resp_hdr r = rpcOK(dev, KMTL_OP_CREATE_BUFFER, cid, 0, reqLen, opts, NULL, 0, NULL, 0);
  assert(r.arg0 == KMTL_SHM_OFFSET_NONE);
  return r.handle;
}

API_AVAILABLE(macos(27.0))
static uint64_t createComputePSO(KidoMetalDevice *dev, uint32_t cid, uint64_t lib, const char *name) {
  struct kmtl_function_req freq = {0};
  freq.name_len = (uint32_t)strlen(name);
  size_t alignedName = (freq.name_len + 7u) & ~7u;
  size_t tot = sizeof(freq) + alignedName;
  uint8_t *pay = (uint8_t *)calloc(1, tot);
  assert(pay != NULL);
  memcpy(pay, &freq, sizeof(freq));
  memcpy(pay + sizeof(freq), name, freq.name_len);
  struct kmtl_resp_hdr fr = rpcOK(dev, KMTL_OP_CREATE_FUNCTION, cid, lib, 0, 0, pay, (uint32_t)tot, NULL, 0);
  free(pay);
  struct kmtl_resp_hdr pr = rpcOK(dev, KMTL_OP_CREATE_COMPUTE_PIPELINE, cid, fr.handle, 0, 0, NULL, 0, NULL, 0);
  rpcOK(dev, KMTL_OP_DESTROY_FUNCTION, cid, fr.handle, 0, 0, NULL, 0, NULL, 0);
  return pr.handle;
}

/* Fallback MSL matching real_metal40_raytracing.metallib / real_metal32_raytracing.metallib. */
static const char *kFallbackRTShaderMSL =
    "#include <metal_stdlib>\n"
    "#include <metal_raytracing>\n"
    "using namespace metal;\n"
    "using namespace metal::raytracing;\n"
    "struct RayInput { packed_float3 origin; float tmin; packed_float3 direction; float tmax; };\n"
    "struct HitOutput {\n"
    "  uint type; uint primitive_id; uint instance_id; uint front_facing;\n"
    "  float distance; float bary_u; float bary_v; uint user_instance_id;\n"
    "};\n"
    "struct CameraParams { uint width; uint height; float origin_z; float fov_scale; };\n"
    "kernel void rt_trace_instances(\n"
    "    instance_acceleration_structure accel [[buffer(0)]],\n"
    "    device const RayInput *rays [[buffer(1)]],\n"
    "    device HitOutput *hits [[buffer(2)]],\n"
    "    uint tid [[thread_position_in_grid]]) {\n"
    "  intersector<triangle_data, instancing> inter;\n"
    "  inter.assume_geometry_type(geometry_type::triangle);\n"
    "  inter.force_opacity(forced_opacity::opaque);\n"
    "  ray r(rays[tid].origin, rays[tid].direction, rays[tid].tmin, rays[tid].tmax);\n"
    "  auto res = inter.intersect(r, accel, 0xFF);\n"
    "  HitOutput o = {0,0,0,0,0.0f,0.0f,0.0f,0};\n"
    "  if (res.type == intersection_type::triangle) {\n"
    "    o.type = 1; o.primitive_id = res.primitive_id; o.instance_id = res.instance_id;\n"
    "    o.front_facing = res.triangle_front_facing ? 1u : 0u; o.distance = res.distance;\n"
    "    o.bary_u = res.triangle_barycentric_coord.x; o.bary_v = res.triangle_barycentric_coord.y;\n"
    "    o.user_instance_id = res.user_instance_id;\n"
    "  }\n"
    "  hits[tid] = o;\n"
    "}\n"
    "kernel void rt_trace_primitive(\n"
    "    primitive_acceleration_structure accel [[buffer(0)]],\n"
    "    device const RayInput *rays [[buffer(1)]],\n"
    "    device HitOutput *hits [[buffer(2)]],\n"
    "    uint tid [[thread_position_in_grid]]) {\n"
    "  intersector<triangle_data> inter;\n"
    "  inter.assume_geometry_type(geometry_type::triangle);\n"
    "  inter.force_opacity(forced_opacity::opaque);\n"
    "  ray r(rays[tid].origin, rays[tid].direction, rays[tid].tmin, rays[tid].tmax);\n"
    "  auto res = inter.intersect(r, accel);\n"
    "  HitOutput o = {0,0,0,0,0.0f,0.0f,0.0f,0};\n"
    "  if (res.type == intersection_type::triangle) {\n"
    "    o.type = 1; o.primitive_id = res.primitive_id;\n"
    "    o.front_facing = res.triangle_front_facing ? 1u : 0u; o.distance = res.distance;\n"
    "    o.bary_u = res.triangle_barycentric_coord.x; o.bary_v = res.triangle_barycentric_coord.y;\n"
    "  }\n"
    "  hits[tid] = o;\n"
    "}\n"
    "kernel void rt_trace_any_hit(\n"
    "    instance_acceleration_structure accel [[buffer(0)]],\n"
    "    device const RayInput *rays [[buffer(1)]],\n"
    "    device uint *occluded [[buffer(2)]],\n"
    "    uint tid [[thread_position_in_grid]]) {\n"
    "  intersector<triangle_data, instancing> inter;\n"
    "  inter.assume_geometry_type(geometry_type::triangle);\n"
    "  inter.force_opacity(forced_opacity::opaque);\n"
    "  inter.accept_any_intersection(true);\n"
    "  ray r(rays[tid].origin, rays[tid].direction, rays[tid].tmin, rays[tid].tmax);\n"
    "  auto res = inter.intersect(r, accel, 0xFF);\n"
    "  occluded[tid] = (res.type != intersection_type::none) ? 1u : 0u;\n"
    "}\n"
    "kernel void rt_intersection_query(\n"
    "    instance_acceleration_structure accel [[buffer(0)]],\n"
    "    device const RayInput *rays [[buffer(1)]],\n"
    "    device HitOutput *hits [[buffer(2)]],\n"
    "    uint tid [[thread_position_in_grid]]) {\n"
    "  intersection_query<triangle_data, instancing> q;\n"
    "  intersection_params p;\n"
    "  p.assume_geometry_type(geometry_type::triangle);\n"
    "  p.force_opacity(forced_opacity::opaque);\n"
    "  ray r(rays[tid].origin, rays[tid].direction, rays[tid].tmin, rays[tid].tmax);\n"
    "  q.reset(r, accel, 0xFF, p);\n"
    "  while (q.next()) {\n"
    "    if (q.get_candidate_intersection_type() == intersection_type::triangle) {\n"
    "      q.commit_triangle_intersection();\n"
    "    }\n"
    "  }\n"
    "  HitOutput o = {0,0,0,0,0.0f,0.0f,0.0f,0};\n"
    "  if (q.get_committed_intersection_type() == intersection_type::triangle) {\n"
    "    o.type = 1; o.primitive_id = q.get_committed_primitive_id();\n"
    "    o.instance_id = q.get_committed_instance_id();\n"
    "    o.front_facing = q.is_committed_triangle_front_facing() ? 1u : 0u;\n"
    "    o.distance = q.get_committed_distance();\n"
    "    float2 b = q.get_committed_triangle_barycentric_coord();\n"
    "    o.bary_u = b.x; o.bary_v = b.y;\n"
    "    o.user_instance_id = q.get_committed_user_instance_id();\n"
    "  }\n"
    "  hits[tid] = o;\n"
    "}\n"
    "kernel void rt_camera_grid(\n"
    "    instance_acceleration_structure accel [[buffer(0)]],\n"
    "    constant CameraParams &cam [[buffer(1)]],\n"
    "    device uint *out_pixels [[buffer(2)]],\n"
    "    uint2 gid [[thread_position_in_grid]]) {\n"
    "  if (gid.x >= cam.width || gid.y >= cam.height) return;\n"
    "  float u = ((float(gid.x) + 0.5f) / float(cam.width) * 2.0f - 1.0f) * cam.fov_scale;\n"
    "  float v = ((float(gid.y) + 0.5f) / float(cam.height) * 2.0f - 1.0f) * cam.fov_scale;\n"
    "  ray r(float3(u, v, cam.origin_z), float3(0.0f, 0.0f, 1.0f), 0.001f, 100.0f);\n"
    "  intersector<triangle_data, instancing> inter;\n"
    "  inter.assume_geometry_type(geometry_type::triangle);\n"
    "  inter.force_opacity(forced_opacity::opaque);\n"
    "  auto res = inter.intersect(r, accel, 0xFF);\n"
    "  uint idx = gid.y * cam.width + gid.x;\n"
    "  if (res.type == intersection_type::triangle) {\n"
    "    out_pixels[idx] = 1u | ((res.instance_id & 0xFFu) << 8) | ((res.primitive_id & 0xFFu) << 16);\n"
    "  } else {\n"
    "    out_pixels[idx] = 0u;\n"
    "  }\n"
    "}\n";

typedef struct {
  float ox, oy, oz, tmin;
  float dx, dy, dz, tmax;
} ray_input_t;

typedef struct {
  uint32_t type;
  uint32_t primitive_id;
  uint32_t instance_id;
  uint32_t front_facing;
  float distance;
  float bary_u;
  float bary_v;
  uint32_t user_instance_id;
} hit_output_t;

typedef struct {
  uint32_t width;
  uint32_t height;
  float origin_z;
  float fov_scale;
} camera_params_t;

static int cmpDouble(const void *a, const void *b) {
  double da = *(const double *)a;
  double db = *(const double *)b;
  return (da > db) - (da < db);
}

static double nowSec(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void assertNear(float got, float want, float tol, const char *label) {
  if (fabsf(got - want) > tol) {
    fprintf(stderr, "MISMATCH [%s]: got=%.6f want=%.6f tol=%.6f\n", label, got, want, tol);
    abort();
  }
}

API_AVAILABLE(macos(27.0))
static void dispatchRays(KidoMetalDevice *dev,
                         uint32_t cid,
                         uint64_t q,
                         uint64_t pso,
                         uint64_t asHandle,
                         uint64_t raysBuf,
                         uint64_t hitsBuf,
                         uint32_t rayCount) {
  cmd_stream_t cs = {0};
  csHdr(&cs, KMTL_CMD_BEGIN_COMPUTE, 0);
  struct kmtl_cmd_set_pipeline sp = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(sp)}, pso};
  csPush(&cs, &sp, sizeof(sp));
  struct kmtl_cmd_set_accel_struct sa = {{KMTL_CMD_SET_COMPUTE_ACCEL_STRUCT, 0, sizeof(sa)},
                                         0u, 0u, asHandle};
  csPush(&cs, &sa, sizeof(sa));
  struct kmtl_cmd_set_buffer sb1 = {{KMTL_CMD_SET_BUFFER, 0, sizeof(sb1)}, 1u, 0u, raysBuf, 0u};
  csPush(&cs, &sb1, sizeof(sb1));
  struct kmtl_cmd_set_buffer sb2 = {{KMTL_CMD_SET_BUFFER, 0, sizeof(sb2)}, 2u, 0u, hitsBuf, 0u};
  csPush(&cs, &sb2, sizeof(sb2));
  struct kmtl_cmd_dispatch dp = {
      {KMTL_CMD_DISPATCH_THREADS, 0, sizeof(dp)}, rayCount, 1u, 1u, 16u, 1u, 1u};
  csPush(&cs, &dp, sizeof(dp));
  csHdr(&cs, KMTL_CMD_END_ENCODER, 0);
  rpcOK(dev, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, cs.buf,
        (uint32_t)cs.len, NULL, 0);
  free(cs.buf);
}

API_AVAILABLE(macos(27.0))
static uint64_t loadLibraryForTest(KidoMetalDevice *dev, uint32_t cid, const char *metallibPath, const char **modeOut) {
  if (metallibPath && access(metallibPath, R_OK) == 0) {
    NSData *mlib = [NSData dataWithContentsOfFile:@(metallibPath)];
    assert(mlib.length > 0);
    char fnNames[4096] = {0};
    struct kmtl_resp_hdr r = rpcOK(dev, KMTL_OP_CREATE_LIBRARY_DATA, cid, 0, 0, 0,
                                   mlib.bytes, (uint32_t)mlib.length, fnNames, sizeof(fnNames));
    if (modeOut) *modeOut = metallibPath;
    return r.handle;
  }

  size_t srcLen = strlen(kFallbackRTShaderMSL);
  struct kmtl_compile_opts co = {0};
  co.fast_math = 1u;
  co.source_len = (uint32_t)srcLen;
  NSMutableData *pay = [NSMutableData dataWithCapacity:sizeof(co) + srcLen];
  [pay appendBytes:&co length:sizeof(co)];
  [pay appendBytes:kFallbackRTShaderMSL length:srcLen];
  char fnNames[4096] = {0};
  struct kmtl_resp_hdr r = rpcOK(dev, KMTL_OP_CREATE_LIBRARY_SOURCE, cid, 0, 0, 0,
                                 pay.bytes, (uint32_t)pay.length, fnNames, sizeof(fnNames));
  if (modeOut) *modeOut = "inline-MSL-fallback";
  return r.handle;
}

API_AVAILABLE(macos(27.0))
static int runE2E(const char *metallibPath, BOOL runBench) {
  id<MTLDevice> gpu = MTLCreateSystemDefaultDevice();
  if (!gpu) {
    printf("metal_raytracing_test: SKIP (no Metal GPU)\n");
    return 0;
  }

  NSError *err = nil;
  kmtl_gpu_profile_t prof = {.mode = KMTL_GPU_MODE_GRAPHICS};
  KidoMetalDevice *dev = [[KidoMetalDevice alloc] initWithMemoryLimitBytes:(64ULL << 20)
                                                                   dormant:NO
                                                                   profile:prof
                                                                   display:nil
                                                                 tracePath:nil
                                                                     error:&err];
  assert(dev != nil && err == nil);
  KidoMockSHMRegion *shm = [KidoMockSHMRegion new];
  dev.shmRegion = (VZVirtioSharedMemoryRegion *)shm;

  /* 1. Verify KMTL_FEAT_RAYTRACING matches [gpu supportsRaytracing] truthfully. */
  struct kmtl_device_info dinfo = {0};
  rpcOK(dev, KMTL_OP_GET_DEVICE_INFO, 0, 0, 0, 0, NULL, 0, &dinfo, sizeof(dinfo));
  BOOL hwRT = [gpu supportsRaytracing];
  BOOL wireRT = ((dinfo.flags & KMTL_FEAT_RAYTRACING) != 0);
  assert(hwRT == wireRT);
  printf("metal_raytracing_test: device='%s' flags=0x%x supportsRaytracing=%d\n",
         dinfo.name, dinfo.flags, hwRT ? 1 : 0);

  const uint32_t cid = 1u;
  const uint32_t cid2 = 2u;
  rpcOK(dev, KMTL_OP_CLIENT_OPEN, cid, 0, 0, 0, NULL, 0, NULL, 0);
  rpcOK(dev, KMTL_OP_CLIENT_OPEN, cid2, 0, 0, 0, NULL, 0, NULL, 0);
  uint64_t q = rpcOK(dev, KMTL_OP_CREATE_QUEUE, cid, 0, 0, 0, NULL, 0, NULL, 0).handle;

  if (!hwRT) {
    struct kmtl_accel_build_desc bdesc = {.kind = KMTL_AS_KIND_TOP, .instance_count = 1u};
    assert(rpcCall(dev, KMTL_OP_GET_ACCEL_BUILD_SIZES, cid, 0, 0, 0, &bdesc, sizeof(bdesc), NULL, 0).status ==
           KMTL_ERR_UNSUPP);
    assert(rpcCall(dev, KMTL_OP_CREATE_ACCEL_STRUCT, cid, 0, 4096u, KMTL_AS_KIND_BOTTOM, NULL, 0, NULL, 0).status ==
           KMTL_ERR_UNSUPP);
    assert(rpcCall(dev, KMTL_OP_DESTROY_ACCEL_STRUCT, cid, 999u, 0, 0, NULL, 0, NULL, 0).status == KMTL_ERR_UNSUPP);
    [dev shutdown];
    printf("metal_raytracing_test: fail-closed check PASSED (no hardware raytracing)\n");
    return 0;
  }

  /* 2. Load real Metal 4.0 / 3.2 raytracing metallib (or MSL fallback) & compile all 5 kernels. */
  const char *libMode = NULL;
  uint64_t lib = loadLibraryForTest(dev, cid, metallibPath, &libMode);
  printf("metal_raytracing_test: loaded shader library (%s)\n", libMode);

  uint64_t psoInst = createComputePSO(dev, cid, lib, "rt_trace_instances");
  uint64_t psoPrim = createComputePSO(dev, cid, lib, "rt_trace_primitive");
  uint64_t psoAny  = createComputePSO(dev, cid, lib, "rt_trace_any_hit");
  uint64_t psoIQ   = createComputePSO(dev, cid, lib, "rt_intersection_query");
  uint64_t psoCam  = createComputePSO(dev, cid, lib, "rt_camera_grid");

  /* 3. Build 2-triangle BLAS + 2-instance transformed TLAS.
   * Tri 0 at z=0: (-1,-1,0), (+1,-1,0), (-1,+1,0)
   * Tri 1 at z=0: (+3,-1,0), (+3,+1,0), (+5,-1,0) (opposite winding!) */
  const float verts[18] = {
      -1.0f, -1.0f, 0.0f, +1.0f, -1.0f, 0.0f, -1.0f, +1.0f, 0.0f,
      +3.0f, -1.0f, 0.0f, +3.0f, +1.0f, 0.0f, +5.0f, -1.0f, 0.0f,
  };
  /* Exact requested length = 72 bytes (smaller than 16 KiB page!) to prove requestedLen bounds checking. */
  test_buf_t vbuf = createSharedBuf(dev, shm, cid, 72u);
  memcpy(vbuf.ptr, verts, sizeof(verts));

  struct {
    struct kmtl_accel_build_desc desc;
    struct kmtl_accel_tri_geom geom;
  } blasQ;
  memset(&blasQ, 0, sizeof(blasQ));
  blasQ.desc.kind = KMTL_AS_KIND_BOTTOM;
  blasQ.desc.usage_flags = KMTL_AS_USAGE_PREFER_FAST_TRACE;
  blasQ.desc.geometry_count = 1u;
  blasQ.geom.vertex_buf_handle = vbuf.handle;
  blasQ.geom.vertex_buf_offset = 0u;
  blasQ.geom.vertex_stride = 12u;
  blasQ.geom.vertex_format = (uint32_t)MTLAttributeFormatFloat3;
  blasQ.geom.triangle_count = 2u;
  blasQ.geom.vertex_count = 6u;
  blasQ.geom.geom_flags = KMTL_AS_GEOM_FLAG_OPAQUE;

  struct kmtl_accel_sizes blasSz = {0};
  rpcOK(dev, KMTL_OP_GET_ACCEL_BUILD_SIZES, cid, 0, 0, 0, &blasQ, sizeof(blasQ), &blasSz, sizeof(blasSz));
  assert(blasSz.acceleration_structure_size > 0 && blasSz.build_scratch_size > 0);
  struct kmtl_resp_hdr blasResp = rpcOK(dev, KMTL_OP_CREATE_ACCEL_STRUCT, cid, 0,
                                        blasSz.acceleration_structure_size, KMTL_AS_KIND_BOTTOM, NULL, 0, NULL, 0);
  uint64_t blas = blasResp.handle;
  assert(blas != 0 && blasResp.arg1 >= blasSz.acceleration_structure_size);

  struct kmtl_accel_build_desc tlasDesc = {0};
  tlasDesc.kind = KMTL_AS_KIND_TOP;
  tlasDesc.usage_flags = KMTL_AS_USAGE_PREFER_FAST_TRACE;
  tlasDesc.instance_count = 2u;
  tlasDesc.instance_desc_type = KMTL_AS_INST_DESC_USER_ID;
  tlasDesc.instance_stride = (uint32_t)sizeof(MTLAccelerationStructureUserIDInstanceDescriptor);

  struct kmtl_accel_sizes tlasSz = {0};
  rpcOK(dev, KMTL_OP_GET_ACCEL_BUILD_SIZES, cid, 0, 0, 0, &tlasDesc, sizeof(tlasDesc), &tlasSz, sizeof(tlasSz));
  assert(tlasSz.acceleration_structure_size > 0 && tlasSz.build_scratch_size > 0);
  uint64_t tlas = rpcOK(dev, KMTL_OP_CREATE_ACCEL_STRUCT, cid, 0,
                        tlasSz.acceleration_structure_size, KMTL_AS_KIND_TOP, NULL, 0, NULL, 0).handle;

  /* Test private scratch buffer allocation (zero BAR4 footprint) sized to max build scratch. */
  uint64_t scratchReqLen = blasSz.build_scratch_size > tlasSz.build_scratch_size
                               ? blasSz.build_scratch_size
                               : tlasSz.build_scratch_size;
  uint64_t scratchHandle = createPrivateBuf(dev, cid, scratchReqLen);

  /* 2 transformed instances:
   * Inst 0 (userID=101): identity (z=0)
   * Inst 1 (userID=202): translate (+0.5, 0, +2.0) */
  MTLAccelerationStructureUserIDInstanceDescriptor insts[2];
  memset(insts, 0, sizeof(insts));
  insts[0].transformationMatrix.columns[0] = MTLPackedFloat3Make(1.0f, 0.0f, 0.0f);
  insts[0].transformationMatrix.columns[1] = MTLPackedFloat3Make(0.0f, 1.0f, 0.0f);
  insts[0].transformationMatrix.columns[2] = MTLPackedFloat3Make(0.0f, 0.0f, 1.0f);
  insts[0].transformationMatrix.columns[3] = MTLPackedFloat3Make(0.0f, 0.0f, 0.0f);
  insts[0].mask = 0xFFu;
  insts[0].accelerationStructureIndex = 0u;
  insts[0].userID = 101u;

  insts[1].transformationMatrix.columns[0] = MTLPackedFloat3Make(1.0f, 0.0f, 0.0f);
  insts[1].transformationMatrix.columns[1] = MTLPackedFloat3Make(0.0f, 1.0f, 0.0f);
  insts[1].transformationMatrix.columns[2] = MTLPackedFloat3Make(0.0f, 0.0f, 1.0f);
  insts[1].transformationMatrix.columns[3] = MTLPackedFloat3Make(0.5f, 0.0f, 2.0f);
  insts[1].mask = 0xFFu;
  insts[1].accelerationStructureIndex = 0u;
  insts[1].userID = 202u;

  test_buf_t ibuf = createSharedBuf(dev, shm, cid, sizeof(insts));
  memcpy(ibuf.ptr, insts, sizeof(insts));

  /* Negative check BEFORE build: binding unbuilt AS must fail closed! */
  {
    test_buf_t tmpR = createSharedBuf(dev, shm, cid, 64u);
    test_buf_t tmpH = createSharedBuf(dev, shm, cid, 64u);
    cmd_stream_t cs = {0};
    csHdr(&cs, KMTL_CMD_BEGIN_COMPUTE, 0);
    struct kmtl_cmd_set_pipeline sp = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(sp)}, psoInst};
    csPush(&cs, &sp, sizeof(sp));
    struct kmtl_cmd_set_accel_struct sa = {{KMTL_CMD_SET_COMPUTE_ACCEL_STRUCT, 0, sizeof(sa)}, 0u, 0u, tlas};
    csPush(&cs, &sa, sizeof(sa));
    csHdr(&cs, KMTL_CMD_END_ENCODER, 0);
    assert(rpcCall(dev, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
                   cs.buf, (uint32_t)cs.len, NULL, 0).status == KMTL_ERR_INVAL);
    free(cs.buf);
    rpcOK(dev, KMTL_OP_DESTROY_BUFFER, cid, tmpH.handle, 0, 0, NULL, 0, NULL, 0);
    rpcOK(dev, KMTL_OP_DESTROY_BUFFER, cid, tmpR.handle, 0, 0, NULL, 0, NULL, 0);
  }

  /* Build BLAS + TLAS in a single command buffer. */
  {
    cmd_stream_t cs = {0};
    csHdr(&cs, KMTL_CMD_BEGIN_ACCEL_STRUCT, 0);

    struct {
      struct kmtl_cmd_build_accel_struct cmd;
      struct kmtl_accel_tri_geom geom;
    } bcmd;
    memset(&bcmd, 0, sizeof(bcmd));
    bcmd.cmd.hdr.op = KMTL_CMD_BUILD_ACCEL_STRUCT;
    bcmd.cmd.hdr.size = (uint32_t)sizeof(bcmd);
    bcmd.cmd.dst_as_handle = blas;
    bcmd.cmd.scratch_buf_handle = scratchHandle;
    bcmd.cmd.scratch_buf_offset = 0u;
    bcmd.cmd.desc = blasQ.desc;
    bcmd.geom = blasQ.geom;
    csPush(&cs, &bcmd, sizeof(bcmd));

    struct {
      struct kmtl_cmd_build_accel_struct cmd;
      uint64_t blas_handles[1];
    } tcmd;
    memset(&tcmd, 0, sizeof(tcmd));
    tcmd.cmd.hdr.op = KMTL_CMD_BUILD_ACCEL_STRUCT;
    tcmd.cmd.hdr.size = (uint32_t)sizeof(tcmd);
    tcmd.cmd.dst_as_handle = tlas;
    tcmd.cmd.scratch_buf_handle = scratchHandle;
    tcmd.cmd.scratch_buf_offset = 0u;
    tcmd.cmd.desc = tlasDesc;
    tcmd.cmd.desc.instance_buf_handle = ibuf.handle;
    tcmd.cmd.desc.instance_buf_offset = 0u;
    tcmd.cmd.desc.blas_count = 1u;
    tcmd.blas_handles[0] = blas;
    csPush(&cs, &tcmd, sizeof(tcmd));

    csHdr(&cs, KMTL_CMD_END_ENCODER, 0);
    rpcOK(dev, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
          cs.buf, (uint32_t)cs.len, NULL, 0);
    free(cs.buf);
  }
  printf("metal_raytracing_test: BLAS (%lluB) + TLAS (%lluB) built on GPU\n",
         (unsigned long long)blasSz.acceleration_structure_size,
         (unsigned long long)tlasSz.acceleration_structure_size);

  /* 4. Exact 6-ray intersection tests across all 4 ray shaders. */
  const ray_input_t rays[6] = {
      {-0.5f, -0.5f, -2.0f, 0.001f, 0.0f, 0.0f, +1.0f, 100.0f},
      {+0.25f, 0.0f, -2.0f, 0.001f, 0.0f, 0.0f, +1.0f, 100.0f},
      {+3.5f, -0.5f, -2.0f, 0.001f, 0.0f, 0.0f, +1.0f, 100.0f},
      {-0.25f, -0.5f, +5.0f, 0.001f, 0.0f, 0.0f, -1.0f, 100.0f},
      {10.0f, 10.0f, -2.0f, 0.001f, 0.0f, 0.0f, +1.0f, 100.0f},
      {-0.5f, -0.5f, -2.0f, 0.001f, 0.0f, 0.0f, +1.0f, 1.0f},
  };
  test_buf_t rayBuf = createSharedBuf(dev, shm, cid, 4096u);
  test_buf_t hitBuf = createSharedBuf(dev, shm, cid, 4096u);
  memcpy(rayBuf.ptr, rays, sizeof(rays));

  /* 4a. rt_trace_instances */
  dispatchRays(dev, cid, q, psoInst, tlas, rayBuf.handle, hitBuf.handle, 6u);
  hit_output_t hInst[6];
  memcpy(hInst, hitBuf.ptr, sizeof(hInst));

  assert(hInst[0].type == 1u && hInst[0].primitive_id == 0u && hInst[0].instance_id == 0u &&
         hInst[0].user_instance_id == 101u);
  assertNear(hInst[0].distance, 2.0f, 1e-4f, "ray0.t");
  assertNear(hInst[0].bary_u, 0.25f, 1e-4f, "ray0.u");
  assertNear(hInst[0].bary_v, 0.25f, 1e-4f, "ray0.v");

  assert(hInst[1].type == 1u && hInst[1].primitive_id == 0u && hInst[1].instance_id == 1u &&
         hInst[1].user_instance_id == 202u);
  assertNear(hInst[1].distance, 4.0f, 1e-4f, "ray1.t");
  assertNear(hInst[1].bary_u, 0.375f, 1e-4f, "ray1.u");
  assertNear(hInst[1].bary_v, 0.50f, 1e-4f, "ray1.v");

  assert(hInst[2].type == 1u && hInst[2].primitive_id == 1u && hInst[2].instance_id == 0u &&
         hInst[2].user_instance_id == 101u);
  assertNear(hInst[2].distance, 2.0f, 1e-4f, "ray2.t");
  assertNear(hInst[2].bary_u, 0.25f, 1e-4f, "ray2.u");
  assertNear(hInst[2].bary_v, 0.25f, 1e-4f, "ray2.v");
  assert(hInst[2].front_facing != hInst[0].front_facing);

  assert(hInst[3].type == 1u && hInst[3].primitive_id == 0u && hInst[3].instance_id == 1u &&
         hInst[3].user_instance_id == 202u);
  assertNear(hInst[3].distance, 3.0f, 1e-4f, "ray3.t");
  assert(hInst[3].front_facing != hInst[0].front_facing);

  assert(hInst[4].type == 0u);
  assert(hInst[5].type == 0u);
  printf("metal_raytracing_test: rt_trace_instances PASSED (front_face tri0=%u tri1=%u back=%u)\n",
         hInst[0].front_facing, hInst[2].front_facing, hInst[3].front_facing);

  /* 4b. rt_intersection_query (must match rt_trace_instances bit-for-bit) */
  memset(hitBuf.ptr, 0, sizeof(hInst));
  dispatchRays(dev, cid, q, psoIQ, tlas, rayBuf.handle, hitBuf.handle, 6u);
  hit_output_t hIQ[6];
  memcpy(hIQ, hitBuf.ptr, sizeof(hIQ));
  for (int i = 0; i < 6; i++) {
    assert(hIQ[i].type == hInst[i].type);
    if (hIQ[i].type == 1u) {
      assert(hIQ[i].primitive_id == hInst[i].primitive_id);
      assert(hIQ[i].instance_id == hInst[i].instance_id);
      assert(hIQ[i].user_instance_id == hInst[i].user_instance_id);
      assert(hIQ[i].front_facing == hInst[i].front_facing);
      assertNear(hIQ[i].distance, hInst[i].distance, 1e-4f, "iq.t");
      assertNear(hIQ[i].bary_u, hInst[i].bary_u, 1e-4f, "iq.u");
      assertNear(hIQ[i].bary_v, hInst[i].bary_v, 1e-4f, "iq.v");
    }
  }
  printf("metal_raytracing_test: rt_intersection_query PASSED\n");

  /* 4c. rt_trace_any_hit */
  memset(hitBuf.ptr, 0, 64u);
  dispatchRays(dev, cid, q, psoAny, tlas, rayBuf.handle, hitBuf.handle, 6u);
  uint32_t occ[6];
  memcpy(occ, hitBuf.ptr, sizeof(occ));
  assert(occ[0] == 1u && occ[1] == 1u && occ[2] == 1u && occ[3] == 1u && occ[4] == 0u && occ[5] == 0u);
  printf("metal_raytracing_test: rt_trace_any_hit PASSED\n");

  /* 4d. rt_trace_primitive (direct BLAS binding) */
  memset(hitBuf.ptr, 0, sizeof(hInst));
  dispatchRays(dev, cid, q, psoPrim, blas, rayBuf.handle, hitBuf.handle, 6u);
  hit_output_t hPrim[6];
  memcpy(hPrim, hitBuf.ptr, sizeof(hPrim));
  assert(hPrim[0].type == 1u && hPrim[0].primitive_id == 0u);
  assertNear(hPrim[0].distance, 2.0f, 1e-4f, "prim.ray0.t");
  assert(hPrim[1].type == 0u);
  assert(hPrim[2].type == 1u && hPrim[2].primitive_id == 1u);
  assertNear(hPrim[2].distance, 2.0f, 1e-4f, "prim.ray2.t");
  assert(hPrim[2].front_facing != hPrim[0].front_facing);
  assert(hPrim[4].type == 0u && hPrim[5].type == 0u);
  printf("metal_raytracing_test: rt_trace_primitive PASSED\n");

  /* 4e. Indexed triangle BLAS + transformationMatrixBuffer test */
  {
    const float quadVerts[12] = {
        -1.0f, -1.0f, 0.0f,
        +1.0f, -1.0f, 0.0f,
        -1.0f, +1.0f, 0.0f,
        +1.0f, +1.0f, 0.0f,
    };
    const uint16_t quadIdx[6] = {0, 1, 2, 1, 3, 2};
    MTLPackedFloat4x3 xform;
    xform.columns[0] = MTLPackedFloat3Make(1.0f, 0.0f, 0.0f);
    xform.columns[1] = MTLPackedFloat3Make(0.0f, 1.0f, 0.0f);
    xform.columns[2] = MTLPackedFloat3Make(0.0f, 0.0f, 1.0f);
    xform.columns[3] = MTLPackedFloat3Make(0.0f, 0.0f, 1.5f); /* Shift triangle to z=+1.5 */

    test_buf_t qv = createSharedBuf(dev, shm, cid, sizeof(quadVerts));
    test_buf_t qi = createSharedBuf(dev, shm, cid, sizeof(quadIdx));
    test_buf_t qt = createSharedBuf(dev, shm, cid, sizeof(xform));
    memcpy(qv.ptr, quadVerts, sizeof(quadVerts));
    memcpy(qi.ptr, quadIdx, sizeof(quadIdx));
    memcpy(qt.ptr, &xform, sizeof(xform));

    struct {
      struct kmtl_accel_build_desc desc;
      struct kmtl_accel_tri_geom geom;
    } idxQ;
    memset(&idxQ, 0, sizeof(idxQ));
    idxQ.desc.kind = KMTL_AS_KIND_BOTTOM;
    idxQ.desc.geometry_count = 1u;
    idxQ.geom.vertex_buf_handle = qv.handle;
    idxQ.geom.vertex_stride = 12u;
    idxQ.geom.vertex_format = (uint32_t)MTLAttributeFormatFloat3;
    idxQ.geom.triangle_count = 2u;
    idxQ.geom.index_type = 0u; /* uint16 */
    idxQ.geom.index_buf_handle = qi.handle;
    idxQ.geom.transform_buf_handle = qt.handle;
    idxQ.geom.geom_flags = KMTL_AS_GEOM_FLAG_OPAQUE;

    struct kmtl_accel_sizes idxSz = {0};
    rpcOK(dev, KMTL_OP_GET_ACCEL_BUILD_SIZES, cid, 0, 0, 0, &idxQ, sizeof(idxQ), &idxSz, sizeof(idxSz));
    uint64_t idxBlas = rpcOK(dev, KMTL_OP_CREATE_ACCEL_STRUCT, cid, 0,
                             idxSz.acceleration_structure_size, KMTL_AS_KIND_BOTTOM, NULL, 0, NULL, 0).handle;
    uint64_t idxScratch = createPrivateBuf(dev, cid, idxSz.build_scratch_size);

    cmd_stream_t cs = {0};
    csHdr(&cs, KMTL_CMD_BEGIN_ACCEL_STRUCT, 0);
    struct {
      struct kmtl_cmd_build_accel_struct cmd;
      struct kmtl_accel_tri_geom geom;
    } bcmd;
    memset(&bcmd, 0, sizeof(bcmd));
    bcmd.cmd.hdr.op = KMTL_CMD_BUILD_ACCEL_STRUCT;
    bcmd.cmd.hdr.size = (uint32_t)sizeof(bcmd);
    bcmd.cmd.dst_as_handle = idxBlas;
    bcmd.cmd.scratch_buf_handle = idxScratch;
    bcmd.cmd.desc = idxQ.desc;
    bcmd.geom = idxQ.geom;
    csPush(&cs, &bcmd, sizeof(bcmd));
    csHdr(&cs, KMTL_CMD_END_ENCODER, 0);
    rpcOK(dev, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
          cs.buf, (uint32_t)cs.len, NULL, 0);
    free(cs.buf);

    memset(hitBuf.ptr, 0, sizeof(hPrim));
    dispatchRays(dev, cid, q, psoPrim, idxBlas, rayBuf.handle, hitBuf.handle, 6u);
    memcpy(hPrim, hitBuf.ptr, sizeof(hPrim));
    /* Ray 0 from z=-2 along +Z hits transformed z=+1.5 quad at t=3.5! */
    assert(hPrim[0].type == 1u && hPrim[0].primitive_id == 0u);
    assertNear(hPrim[0].distance, 3.5f, 1e-4f, "idx_xform.ray0.t");
    /* Ray 1 at (+0.25, 0, -2) hits Tri 1 of quad at t=3.5! */
    assert(hPrim[1].type == 1u && hPrim[1].primitive_id == 1u);
    assertNear(hPrim[1].distance, 3.5f, 1e-4f, "idx_xform.ray1.t");

    /* Reject OOB vertex index inside shared uint16 index buffer (index 99 >= 4 vertices) */
    {
      const uint16_t badIdx[6] = {0, 1, 99, 1, 3, 2};
      memcpy(qi.ptr, badIdx, sizeof(badIdx));
      cmd_stream_t badCs = {0};
      csHdr(&badCs, KMTL_CMD_BEGIN_ACCEL_STRUCT, 0);
      csPush(&badCs, &bcmd, sizeof(bcmd));
      csHdr(&badCs, KMTL_CMD_END_ENCODER, 0);
      assert(rpcCall(dev, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
                     badCs.buf, (uint32_t)badCs.len, NULL, 0).status == KMTL_ERR_INVAL);
      free(badCs.buf);
    }

    rpcOK(dev, KMTL_OP_DESTROY_ACCEL_STRUCT, cid, idxBlas, 0, 0, NULL, 0, NULL, 0);
    rpcOK(dev, KMTL_OP_DESTROY_BUFFER, cid, idxScratch, 0, 0, NULL, 0, NULL, 0);
    rpcOK(dev, KMTL_OP_DESTROY_BUFFER, cid, qt.handle, 0, 0, NULL, 0, NULL, 0);
    rpcOK(dev, KMTL_OP_DESTROY_BUFFER, cid, qi.handle, 0, 0, NULL, 0, NULL, 0);
    rpcOK(dev, KMTL_OP_DESTROY_BUFFER, cid, qv.handle, 0, 0, NULL, 0, NULL, 0);
    printf("metal_raytracing_test: indexed uint16 + transform BLAS PASSED\n");
  }

  /* 5. Exhaustive Security & Negative Fail-Closed Tests */
  {
    /* 5a. OOB vertex offset against requestedLen (72B), well inside 16 KiB alignedLen! */
    cmd_stream_t cs = {0};
    csHdr(&cs, KMTL_CMD_BEGIN_ACCEL_STRUCT, 0);
    struct {
      struct kmtl_cmd_build_accel_struct cmd;
      struct kmtl_accel_tri_geom geom;
    } badV;
    memset(&badV, 0, sizeof(badV));
    badV.cmd.hdr.op = KMTL_CMD_BUILD_ACCEL_STRUCT;
    badV.cmd.hdr.size = (uint32_t)sizeof(badV);
    badV.cmd.dst_as_handle = blas;
    badV.cmd.scratch_buf_handle = scratchHandle;
    badV.cmd.desc = blasQ.desc;
    badV.geom = blasQ.geom;
    badV.geom.vertex_buf_offset = 12u; /* 12 + 72 > 72 requestedLen! */
    csPush(&cs, &badV, sizeof(badV));
    csHdr(&cs, KMTL_CMD_END_ENCODER, 0);
    assert(rpcCall(dev, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
                   cs.buf, (uint32_t)cs.len, NULL, 0).status == KMTL_ERR_INVAL);
    free(cs.buf);
  }
  {
    /* 5b. OOB scratch offset against requestedLen (even inside 16 KiB alignedLen!) */
    cmd_stream_t cs = {0};
    csHdr(&cs, KMTL_CMD_BEGIN_ACCEL_STRUCT, 0);
    struct {
      struct kmtl_cmd_build_accel_struct cmd;
      struct kmtl_accel_tri_geom geom;
    } badS;
    memset(&badS, 0, sizeof(badS));
    badS.cmd.hdr.op = KMTL_CMD_BUILD_ACCEL_STRUCT;
    badS.cmd.hdr.size = (uint32_t)sizeof(badS);
    badS.cmd.dst_as_handle = blas;
    badS.cmd.scratch_buf_handle = scratchHandle;
    badS.cmd.scratch_buf_offset = scratchReqLen; /* OOB against requestedLen! */
    badS.cmd.desc = blasQ.desc;
    badS.geom = blasQ.geom;
    csPush(&cs, &badS, sizeof(badS));
    csHdr(&cs, KMTL_CMD_END_ENCODER, 0);
    assert(rpcCall(dev, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
                   cs.buf, (uint32_t)cs.len, NULL, 0).status == KMTL_ERR_INVAL);
    free(cs.buf);
  }
  {
    /* 5b2. Destination AS too small for build descriptor -> KMTL_ERR_INVAL */
    if (blasSz.acceleration_structure_size > 64u) {
      uint64_t tinyAS = rpcOK(dev, KMTL_OP_CREATE_ACCEL_STRUCT, cid, 0, 64u,
                              KMTL_AS_KIND_BOTTOM, NULL, 0, NULL, 0).handle;
      cmd_stream_t cs = {0};
      csHdr(&cs, KMTL_CMD_BEGIN_ACCEL_STRUCT, 0);
      struct {
        struct kmtl_cmd_build_accel_struct cmd;
        struct kmtl_accel_tri_geom geom;
      } badTiny;
      memset(&badTiny, 0, sizeof(badTiny));
      badTiny.cmd.hdr.op = KMTL_CMD_BUILD_ACCEL_STRUCT;
      badTiny.cmd.hdr.size = (uint32_t)sizeof(badTiny);
      badTiny.cmd.dst_as_handle = tinyAS;
      badTiny.cmd.scratch_buf_handle = scratchHandle;
      badTiny.cmd.desc = blasQ.desc;
      badTiny.geom = blasQ.geom;
      csPush(&cs, &badTiny, sizeof(badTiny));
      csHdr(&cs, KMTL_CMD_END_ENCODER, 0);
      assert(rpcCall(dev, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
                     cs.buf, (uint32_t)cs.len, NULL, 0).status == KMTL_ERR_INVAL);
      free(cs.buf);
      rpcOK(dev, KMTL_OP_DESTROY_ACCEL_STRUCT, cid, tinyAS, 0, 0, NULL, 0, NULL, 0);
    }
    /* 5c. Out-of-bounds accelerationStructureIndex in TLAS instance buffer */
    test_buf_t badIBuf = createSharedBuf(dev, shm, cid, sizeof(insts[0]));
    MTLAccelerationStructureUserIDInstanceDescriptor badInst = insts[0];
    badInst.accelerationStructureIndex = 7u; /* >= blas_count (1) */
    memcpy(badIBuf.ptr, &badInst, sizeof(badInst));

    cmd_stream_t cs = {0};
    csHdr(&cs, KMTL_CMD_BEGIN_ACCEL_STRUCT, 0);
    struct {
      struct kmtl_cmd_build_accel_struct cmd;
      uint64_t blas_handles[1];
    } badT;
    memset(&badT, 0, sizeof(badT));
    badT.cmd.hdr.op = KMTL_CMD_BUILD_ACCEL_STRUCT;
    badT.cmd.hdr.size = (uint32_t)sizeof(badT);
    badT.cmd.dst_as_handle = tlas;
    badT.cmd.scratch_buf_handle = scratchHandle;
    badT.cmd.desc = tlasDesc;
    badT.cmd.desc.instance_count = 1u;
    badT.cmd.desc.instance_buf_handle = badIBuf.handle;
    badT.cmd.desc.blas_count = 1u;
    badT.blas_handles[0] = blas;
    csPush(&cs, &badT, sizeof(badT));
    csHdr(&cs, KMTL_CMD_END_ENCODER, 0);
    assert(rpcCall(dev, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
                   cs.buf, (uint32_t)cs.len, NULL, 0).status == KMTL_ERR_INVAL);
    free(cs.buf);
    rpcOK(dev, KMTL_OP_DESTROY_BUFFER, cid, badIBuf.handle, 0, 0, NULL, 0, NULL, 0);
  }
  {
    /* 5d. Self-referencing TLAS and nested TLAS-in-TLAS rejected */
    cmd_stream_t cs = {0};
    csHdr(&cs, KMTL_CMD_BEGIN_ACCEL_STRUCT, 0);
    struct {
      struct kmtl_cmd_build_accel_struct cmd;
      uint64_t blas_handles[1];
    } selfT;
    memset(&selfT, 0, sizeof(selfT));
    selfT.cmd.hdr.op = KMTL_CMD_BUILD_ACCEL_STRUCT;
    selfT.cmd.hdr.size = (uint32_t)sizeof(selfT);
    selfT.cmd.dst_as_handle = tlas;
    selfT.cmd.scratch_buf_handle = scratchHandle;
    selfT.cmd.desc = tlasDesc;
    selfT.cmd.desc.instance_count = 1u;
    selfT.cmd.desc.instance_buf_handle = ibuf.handle;
    selfT.cmd.desc.blas_count = 1u;
    selfT.blas_handles[0] = tlas; /* self-ref */
    csPush(&cs, &selfT, sizeof(selfT));
    csHdr(&cs, KMTL_CMD_END_ENCODER, 0);
    assert(rpcCall(dev, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
                   cs.buf, (uint32_t)cs.len, NULL, 0).status == KMTL_ERR_INVAL);
    free(cs.buf);
  }
  {
    /* 5e. Cross-client isolation: Client 2 cannot destroy or bind Client 1's AS handles */
    assert(rpcCall(dev, KMTL_OP_DESTROY_ACCEL_STRUCT, cid2, tlas, 0, 0, NULL, 0, NULL, 0).status ==
           KMTL_ERR_INVALID_HANDLE);
    uint64_t q2 = rpcOK(dev, KMTL_OP_CREATE_QUEUE, cid2, 0, 0, 0, NULL, 0, NULL, 0).handle;
    cmd_stream_t cs = {0};
    csHdr(&cs, KMTL_CMD_BEGIN_COMPUTE, 0);
    struct kmtl_cmd_set_accel_struct sa = {{KMTL_CMD_SET_COMPUTE_ACCEL_STRUCT, 0, sizeof(sa)}, 0u, 0u, tlas};
    csPush(&cs, &sa, sizeof(sa));
    csHdr(&cs, KMTL_CMD_END_ENCODER, 0);
    assert(rpcCall(dev, KMTL_OP_COMMIT_COMMAND_BUFFER, cid2, q2, KMTL_COMMIT_WAIT_COMPLETED, 0,
                   cs.buf, (uint32_t)cs.len, NULL, 0).status == KMTL_ERR_INVAL);
    free(cs.buf);
    rpcOK(dev, KMTL_OP_DESTROY_QUEUE, cid2, q2, 0, 0, NULL, 0, NULL, 0);
  }
  {
    /* 5f. Invalid CREATE_ACCEL_STRUCT size/kind & quota cap */
    assert(rpcCall(dev, KMTL_OP_CREATE_ACCEL_STRUCT, cid, 0, 0u, KMTL_AS_KIND_BOTTOM, NULL, 0, NULL, 0).status ==
           KMTL_ERR_INVAL);
    assert(rpcCall(dev, KMTL_OP_CREATE_ACCEL_STRUCT, cid, 0, KMTL_AS_MAX_SIZE_BYTES + 1ULL,
                   KMTL_AS_KIND_BOTTOM, NULL, 0, NULL, 0).status == KMTL_ERR_INVAL);
    assert(rpcCall(dev, KMTL_OP_CREATE_ACCEL_STRUCT, cid, 0, 4096u, 99u, NULL, 0, NULL, 0).status ==
           KMTL_ERR_INVAL);

    kmtl_quotas_t oldQ = dev.quotas;
    kmtl_quotas_t tightQ = oldQ;
    tightQ.max_accel_structs_client = 2u; /* cid already owns blas + tlas */
    dev.quotas = tightQ;
    assert(rpcCall(dev, KMTL_OP_CREATE_ACCEL_STRUCT, cid, 0, 4096u, KMTL_AS_KIND_BOTTOM, NULL, 0, NULL, 0).status ==
           KMTL_ERR_NOMEM);
    dev.quotas = oldQ;
  }
  {
    /* 5g. Client with allowRaytracing=NO gets KMTL_ERR_UNSUPP on all RT opcodes and commands */
    dispatch_sync(dev.deviceQueue, ^{
      KidoMetalClientState *cs2 = dev.clients[@(cid2)];
      assert(cs2 != nil);
      cs2.allowRaytracing = NO;
    });
    assert(rpcCall(dev, KMTL_OP_GET_ACCEL_BUILD_SIZES, cid2, 0, 0, 0, &tlasDesc, sizeof(tlasDesc), NULL, 0).status ==
           KMTL_ERR_UNSUPP);
    assert(rpcCall(dev, KMTL_OP_CREATE_ACCEL_STRUCT, cid2, 0, 4096u, KMTL_AS_KIND_BOTTOM, NULL, 0, NULL, 0).status ==
           KMTL_ERR_UNSUPP);
    assert(rpcCall(dev, KMTL_OP_DESTROY_ACCEL_STRUCT, cid2, 123u, 0, 0, NULL, 0, NULL, 0).status == KMTL_ERR_UNSUPP);

    uint64_t q2 = rpcOK(dev, KMTL_OP_CREATE_QUEUE, cid2, 0, 0, 0, NULL, 0, NULL, 0).handle;
    cmd_stream_t cs = {0};
    csHdr(&cs, KMTL_CMD_BEGIN_ACCEL_STRUCT, 0);
    csHdr(&cs, KMTL_CMD_END_ENCODER, 0);
    assert(rpcCall(dev, KMTL_OP_COMMIT_COMMAND_BUFFER, cid2, q2, KMTL_COMMIT_WAIT_COMPLETED, 0,
                   cs.buf, (uint32_t)cs.len, NULL, 0).status == KMTL_ERR_UNSUPP);
    free(cs.buf);
    rpcOK(dev, KMTL_OP_DESTROY_QUEUE, cid2, q2, 0, 0, NULL, 0, NULL, 0);
  }
  {
    /* 5h. Live GPU .kmst checkpoint MUST fail closed while any AS handle is active! */
    char tmpTpl[] = "/tmp/kido-rt-ckpt-XXXXXX";
    char *tmpDirC = mkdtemp(tmpTpl);
    assert(tmpDirC != NULL);
    NSString *tmpDir = @(tmpDirC);
    NSString *statePath = [tmpDir stringByAppendingPathComponent:@"metal-state.kmst"];
    NSString *shmPath = [tmpDir stringByAppendingPathComponent:@"metal-bar4.shm"];

    NSError *ckErr = nil;
    kmst_stats_t ckStats = {0};
    BOOL ckOk = [dev checkpointSyncToStatePath:statePath shmPath:shmPath stats:&ckStats error:&ckErr];
    assert(!ckOk && ckErr != nil);
    assert(access(statePath.fileSystemRepresentation, F_OK) != 0);
    assert(access(shmPath.fileSystemRepresentation, F_OK) != 0);
    [[NSFileManager defaultManager] removeItemAtPath:tmpDir error:nil];
  }
  printf("metal_raytracing_test: security, OOB, isolation & checkpoint fail-closed PASSED\n");

  /* 6. Camera-grid raytracing verification (and sustained MRays/s benchmark when --bench). */
  const uint32_t grids[2] = {256u, 512u};
  const int gridCount = runBench ? 2 : 1;
  test_buf_t camBuf = createSharedBuf(dev, shm, cid, 4096u);
  test_buf_t outBuf = createSharedBuf(dev, shm, cid, 512u * 512u * sizeof(uint32_t));

  for (int gi = 0; gi < gridCount; gi++) {
    uint32_t dim = grids[gi];
    camera_params_t cam = {.width = dim, .height = dim, .origin_z = -2.0f, .fov_scale = 2.0f};
    memcpy(camBuf.ptr, &cam, sizeof(cam));

    cmd_stream_t cs = {0};
    csHdr(&cs, KMTL_CMD_BEGIN_COMPUTE, 0);
    struct kmtl_cmd_set_pipeline sp = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(sp)}, psoCam};
    csPush(&cs, &sp, sizeof(sp));
    struct kmtl_cmd_set_accel_struct sa = {{KMTL_CMD_SET_COMPUTE_ACCEL_STRUCT, 0, sizeof(sa)}, 0u, 0u, tlas};
    csPush(&cs, &sa, sizeof(sa));
    struct kmtl_cmd_set_buffer sb1 = {{KMTL_CMD_SET_BUFFER, 0, sizeof(sb1)}, 1u, 0u, camBuf.handle, 0u};
    csPush(&cs, &sb1, sizeof(sb1));
    struct kmtl_cmd_set_buffer sb2 = {{KMTL_CMD_SET_BUFFER, 0, sizeof(sb2)}, 2u, 0u, outBuf.handle, 0u};
    csPush(&cs, &sb2, sizeof(sb2));
    struct kmtl_cmd_dispatch dp = {
        {KMTL_CMD_DISPATCH_THREADS, 0, sizeof(dp)}, dim, dim, 1u, 8u, 8u, 1u};
    csPush(&cs, &dp, sizeof(dp));
    csHdr(&cs, KMTL_CMD_END_ENCODER, 0);

    int warmups = runBench ? 10 : 1;
    int iters = runBench ? 50 : 3;
    for (int w = 0; w < warmups; w++) {
      rpcOK(dev, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
            cs.buf, (uint32_t)cs.len, NULL, 0);
    }

    double timesMs[50];
    double gpuTimesMs[50];
    for (int it = 0; it < iters; it++) {
      double t0 = nowSec();
      struct kmtl_resp_hdr cr = rpcOK(dev, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q,
                                      KMTL_COMMIT_WAIT_COMPLETED, 0, cs.buf, (uint32_t)cs.len, NULL, 0);
      double t1 = nowSec();
      timesMs[it] = (t1 - t0) * 1000.0;
      gpuTimesMs[it] = (cr.arg1 > cr.arg0) ? ((double)(cr.arg1 - cr.arg0) / 1e6) : 0.0;
    }
    free(cs.buf);

    const uint32_t *pix = (const uint32_t *)outBuf.ptr;
    uint32_t hits0 = 0, hits1 = 0, total = dim * dim;
    for (uint32_t i = 0; i < total; i++) {
      if (pix[i] & 1u) {
        uint32_t iid = (pix[i] >> 8) & 0xFFu;
        if (iid == 0u) hits0++;
        else if (iid == 1u) hits1++;
      }
    }
    if (dim == 256u) {
      /* Exact interior count is 8128/3568; inclusive diagonal edge tie-breaking adds 128/32 -> 8256/3600. */
      assert(hits0 >= 8128u && hits0 <= 8256u && hits1 >= 3568u && hits1 <= 3600u);
    } else if (dim == 512u) {
      assert(hits0 >= 32640u && hits0 <= 32896u && hits1 >= 14304u && hits1 <= 14368u);
    }

    qsort(timesMs, (size_t)iters, sizeof(double), cmpDouble);
    qsort(gpuTimesMs, (size_t)iters, sizeof(double), cmpDouble);
    double p50Ms = timesMs[iters / 2];
    double p99Ms = timesMs[iters - 1];
    double gpuP50Ms = gpuTimesMs[iters / 2];
    double wallMRays = ((double)total / 1e6) / (p50Ms / 1000.0);
    double gpuMRays = (gpuP50Ms > 0.0) ? (((double)total / 1e6) / (gpuP50Ms / 1000.0)) : 0.0;
    printf("metal_raytracing_test: grid %ux%u (%u rays, hits=%u [i0=%u i1=%u]): "
           "wall p50=%.3f ms p99=%.3f ms (%.2f MRays/s) | gpu p50=%.3f ms (%.2f MRays/s)\n",
           dim, dim, total, hits0 + hits1, hits0, hits1, p50Ms, p99Ms, wallMRays, gpuP50Ms, gpuMRays);
  }

  /* 7. Verify nil AS unbind (as_handle == 0), then destroy all ASes and verify .kmst checkpoint succeeds! */
  {
    cmd_stream_t cs = {0};
    csHdr(&cs, KMTL_CMD_BEGIN_COMPUTE, 0);
    struct kmtl_cmd_set_accel_struct sa = {{KMTL_CMD_SET_COMPUTE_ACCEL_STRUCT, 0, sizeof(sa)}, 0u, 0u, 0u};
    csPush(&cs, &sa, sizeof(sa));
    csHdr(&cs, KMTL_CMD_END_ENCODER, 0);
    rpcOK(dev, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
          cs.buf, (uint32_t)cs.len, NULL, 0);
    free(cs.buf);
  }
  rpcOK(dev, KMTL_OP_DESTROY_ACCEL_STRUCT, cid, tlas, 0, 0, NULL, 0, NULL, 0);
  rpcOK(dev, KMTL_OP_DESTROY_ACCEL_STRUCT, cid, blas, 0, 0, NULL, 0, NULL, 0);
  assert(rpcCall(dev, KMTL_OP_DESTROY_ACCEL_STRUCT, cid, tlas, 0, 0, NULL, 0, NULL, 0).status ==
         KMTL_ERR_INVALID_HANDLE);

  /* Verify client-close automatically cleans up live AS handles so checkpoint succeeds cleanly. */
  {
    const uint32_t cid3 = 3u;
    rpcOK(dev, KMTL_OP_CLIENT_OPEN, cid3, 0, 0, 0, NULL, 0, NULL, 0);
    uint64_t leakAS = rpcOK(dev, KMTL_OP_CREATE_ACCEL_STRUCT, cid3, 0, 4096u,
                            KMTL_AS_KIND_BOTTOM, NULL, 0, NULL, 0).handle;
    assert(leakAS != 0);
    rpcOK(dev, KMTL_OP_CLIENT_CLOSE, cid3, 0, 0, 0, NULL, 0, NULL, 0);
  }

  {
    char tmpTpl[] = "/tmp/kido-rt-ckpt-ok-XXXXXX";
    char *tmpDirC = mkdtemp(tmpTpl);
    assert(tmpDirC != NULL);
    NSString *tmpDir = @(tmpDirC);
    NSString *statePath = [tmpDir stringByAppendingPathComponent:@"metal-state.kmst"];
    NSString *shmPath = [tmpDir stringByAppendingPathComponent:@"metal-bar4.shm"];

    NSError *ckErr = nil;
    kmst_stats_t ckStats = {0};
    assert([dev checkpointSyncToStatePath:statePath shmPath:shmPath stats:&ckStats error:&ckErr] && ckErr == nil);
    [[NSFileManager defaultManager] removeItemAtPath:tmpDir error:nil];
    printf("metal_raytracing_test: checkpoint succeeds cleanly after AS destroy\n");
  }

  /* 8. Full resource cleanup & client close. */
  rpcOK(dev, KMTL_OP_DESTROY_BUFFER, cid, outBuf.handle, 0, 0, NULL, 0, NULL, 0);
  rpcOK(dev, KMTL_OP_DESTROY_BUFFER, cid, camBuf.handle, 0, 0, NULL, 0, NULL, 0);
  rpcOK(dev, KMTL_OP_DESTROY_BUFFER, cid, hitBuf.handle, 0, 0, NULL, 0, NULL, 0);
  rpcOK(dev, KMTL_OP_DESTROY_BUFFER, cid, rayBuf.handle, 0, 0, NULL, 0, NULL, 0);
  rpcOK(dev, KMTL_OP_DESTROY_BUFFER, cid, ibuf.handle, 0, 0, NULL, 0, NULL, 0);
  rpcOK(dev, KMTL_OP_DESTROY_BUFFER, cid, scratchHandle, 0, 0, NULL, 0, NULL, 0);
  rpcOK(dev, KMTL_OP_DESTROY_BUFFER, cid, vbuf.handle, 0, 0, NULL, 0, NULL, 0);
  rpcOK(dev, KMTL_OP_DESTROY_PIPELINE, cid, psoCam, 0, 0, NULL, 0, NULL, 0);
  rpcOK(dev, KMTL_OP_DESTROY_PIPELINE, cid, psoIQ, 0, 0, NULL, 0, NULL, 0);
  rpcOK(dev, KMTL_OP_DESTROY_PIPELINE, cid, psoAny, 0, 0, NULL, 0, NULL, 0);
  rpcOK(dev, KMTL_OP_DESTROY_PIPELINE, cid, psoPrim, 0, 0, NULL, 0, NULL, 0);
  rpcOK(dev, KMTL_OP_DESTROY_PIPELINE, cid, psoInst, 0, 0, NULL, 0, NULL, 0);
  rpcOK(dev, KMTL_OP_DESTROY_LIBRARY, cid, lib, 0, 0, NULL, 0, NULL, 0);
  rpcOK(dev, KMTL_OP_DESTROY_QUEUE, cid, q, 0, 0, NULL, 0, NULL, 0);
  rpcOK(dev, KMTL_OP_CLIENT_CLOSE, cid2, 0, 0, 0, NULL, 0, NULL, 0);
  rpcOK(dev, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);

  [dev shutdown];
  return 0;
}

#endif

int main(int argc, char **argv) {
  @autoreleasepool {
#if defined(__MAC_27_0)
    if (@available(macOS 27.0, *)) {
      testValidationUnit();
      const char *mlibPath = "../air2/crates/air2-naga/tests/fixtures/real_metal40_raytracing.metallib";
      BOOL runBench = NO;
      for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--bench") == 0) {
          runBench = YES;
        } else {
          mlibPath = argv[i];
        }
      }
      int rc = runE2E(mlibPath, runBench);
      if (rc == 0) printf("metal_raytracing_test: ALL TESTS PASSED\n");
      return rc;
    }
#endif
    printf("metal_raytracing_test: SKIP (requires macOS 27 SDK)\n");
    return 0;
  }
}
