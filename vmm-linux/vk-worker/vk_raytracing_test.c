/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Hardware raytracing (VK_KHR_acceleration_structure + VK_KHR_ray_query)
 * unit tests, end-to-end Metal AIR shader execution tests, fail-closed
 * validation tests, and camera-grid ray throughput benchmark for kido-vk-worker.
 */
#define _GNU_SOURCE
#include "kmtl_proto.h"
#include "vk_gfx_util.h"
#include "vk_raytracing.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define KMTL_FRAME_GUEST_RPC 0u

/* --- Pure Unit Tests (always run, no GPU required) --- */

static void test_rt_validation_and_translation(void) {
  VkFormat vk_fmt = VK_FORMAT_UNDEFINED;
  uint32_t fmt_bytes = 0;
  assert(kido_rt_map_vertex_format(KMTL_ATTR_FMT_FLOAT2, &vk_fmt, &fmt_bytes));
  assert(vk_fmt == VK_FORMAT_R32G32_SFLOAT && fmt_bytes == 8u);
  assert(kido_rt_map_vertex_format(KMTL_ATTR_FMT_FLOAT3, &vk_fmt, &fmt_bytes));
  assert(vk_fmt == VK_FORMAT_R32G32B32_SFLOAT && fmt_bytes == 12u);
  assert(kido_rt_map_vertex_format(KMTL_ATTR_FMT_FLOAT4, &vk_fmt, &fmt_bytes));
  assert(vk_fmt == VK_FORMAT_R32G32B32A32_SFLOAT && fmt_bytes == 16u);
  assert(!kido_rt_map_vertex_format(0u, &vk_fmt, &fmt_bytes));
  assert(!kido_rt_map_vertex_format(99u, &vk_fmt, &fmt_bytes));

  assert(kido_rt_map_build_flags(KMTL_AS_USAGE_PREFER_FAST_TRACE) ==
         VK_BUILD_ACCELERATION_STRUCTURE_PREFER_FAST_TRACE_BIT_KHR);
  assert(kido_rt_map_build_flags(KMTL_AS_USAGE_PREFER_FAST_BUILD) ==
         VK_BUILD_ACCELERATION_STRUCTURE_PREFER_FAST_BUILD_BIT_KHR);
  assert(kido_rt_map_build_flags(KMTL_AS_USAGE_REFIT) ==
         (VK_BUILD_ACCELERATION_STRUCTURE_ALLOW_UPDATE_BIT_KHR |
          VK_BUILD_ACCELERATION_STRUCTURE_PREFER_FAST_TRACE_BIT_KHR));

  /* Valid non-indexed triangle geometry. */
  struct kmtl_accel_tri_geom g = {0};
  g.vertex_buf_handle = 1u;
  g.vertex_buf_offset = 0u;
  g.vertex_stride = 12u;
  g.vertex_format = KMTL_ATTR_FMT_FLOAT3;
  g.triangle_count = 2u;
  g.index_type = 0u;
  g.geom_flags = KMTL_AS_GEOM_FLAG_OPAQUE;
  uint32_t max_v = 0;
  assert(kido_rt_validate_tri_geom(&g, true, 72u, 0u, 0u, 1024u, &max_v));
  assert(max_v == 5u);

  /* Reject short vertex buffer, unaligned offset, small stride, zero triangles, overflow. */
  assert(!kido_rt_validate_tri_geom(&g, true, 68u, 0u, 0u, 1024u, &max_v));
  g.vertex_buf_offset = 2u;
  assert(!kido_rt_validate_tri_geom(&g, true, 128u, 0u, 0u, 1024u, &max_v));
  g.vertex_buf_offset = 0u;
  g.vertex_stride = 8u;
  assert(!kido_rt_validate_tri_geom(&g, true, 128u, 0u, 0u, 1024u, &max_v));
  g.vertex_stride = 12u;
  g.triangle_count = 0u;
  assert(!kido_rt_validate_tri_geom(&g, true, 128u, 0u, 0u, 1024u, &max_v));
  g.triangle_count = 2048u;
  assert(!kido_rt_validate_tri_geom(&g, true, 100000u, 0u, 0u, 1024u, &max_v));
  g.triangle_count = 2u;

  /* Valid indexed uint16 geometry + transform matrix check. */
  g.index_type = 0u; /* MTLIndexTypeUInt16 */
  g.index_buf_handle = 2u;
  g.index_buf_offset = 0u;
  g.vertex_count = 4u;
  g.transform_buf_handle = 3u;
  g.transform_buf_offset = 0u;
  assert(kido_rt_validate_tri_geom(&g, true, 48u, 12u, 48u, 1024u, &max_v));
  assert(max_v == 3u);
  /* Reject unaligned transform offset or short transform buffer. */
  g.transform_buf_offset = 4u;
  assert(!kido_rt_validate_tri_geom(&g, true, 48u, 12u, 64u, 1024u, &max_v));
  g.transform_buf_offset = 0u;
  assert(!kido_rt_validate_tri_geom(&g, true, 48u, 12u, 44u, 1024u, &max_v));
  /* Reject short index buffer. */
  assert(!kido_rt_validate_tri_geom(&g, true, 48u, 10u, 48u, 1024u, &max_v));

  /* Test Metal column-major MTLPackedFloat4x3 -> Vulkan row-major VkTransformMatrixKHR. */
  struct {
    float cols[4][3];
    uint32_t options;
    uint32_t mask;
    uint32_t sbt_off;
    uint32_t as_idx;
    uint32_t user_id;
  } mtl_inst = {
      .cols =
          {
              {1.0f, 2.0f, 3.0f},    /* col 0 */
              {4.0f, 5.0f, 6.0f},    /* col 1 */
              {7.0f, 8.0f, 9.0f},    /* col 2 */
              {10.0f, 11.0f, 12.0f}, /* col 3 (translation) */
          },
      .options = KMTL_AS_INST_OPT_OPAQUE | KMTL_AS_INST_OPT_DISABLE_CULL,
      .mask = 0xAAu,
      .sbt_off = 3u,
      .as_idx = 1u,
      .user_id = 0x12345u,
  };
  const VkDeviceAddress blas_addrs[2] = {0x100000ULL, 0x200000ULL};
  VkAccelerationStructureInstanceKHR vk_inst;
  memset(&vk_inst, 0, sizeof(vk_inst));
  assert(kido_rt_translate_instances((const uint8_t *)&mtl_inst, sizeof(mtl_inst), 0u, 1u,
                                     KMTL_AS_INST_DESC_USER_ID_BYTES, KMTL_AS_INST_DESC_USER_ID,
                                     blas_addrs, 2u, &vk_inst));
  assert(vk_inst.transform.matrix[0][0] == 1.0f && vk_inst.transform.matrix[0][1] == 4.0f &&
         vk_inst.transform.matrix[0][2] == 7.0f && vk_inst.transform.matrix[0][3] == 10.0f);
  assert(vk_inst.transform.matrix[1][0] == 2.0f && vk_inst.transform.matrix[1][1] == 5.0f &&
         vk_inst.transform.matrix[1][2] == 8.0f && vk_inst.transform.matrix[1][3] == 11.0f);
  assert(vk_inst.transform.matrix[2][0] == 3.0f && vk_inst.transform.matrix[2][1] == 6.0f &&
         vk_inst.transform.matrix[2][2] == 9.0f && vk_inst.transform.matrix[2][3] == 12.0f);
  assert(vk_inst.instanceCustomIndex == 0x12345u);
  assert(vk_inst.mask == 0xAAu);
  assert(vk_inst.instanceShaderBindingTableRecordOffset == 3u);
  assert(vk_inst.flags ==
         (VK_GEOMETRY_INSTANCE_FORCE_OPAQUE_BIT_KHR |
          VK_GEOMETRY_INSTANCE_TRIANGLE_FACING_CULL_DISABLE_BIT_KHR));
  assert(vk_inst.accelerationStructureReference == 0x200000ULL);

  /* Reject out-of-bounds accelerationStructureIndex and short source buffer. */
  mtl_inst.as_idx = 2u;
  assert(!kido_rt_translate_instances((const uint8_t *)&mtl_inst, sizeof(mtl_inst), 0u, 1u,
                                      KMTL_AS_INST_DESC_USER_ID_BYTES, KMTL_AS_INST_DESC_USER_ID,
                                      blas_addrs, 2u, &vk_inst));
  mtl_inst.as_idx = 0u;
  assert(!kido_rt_translate_instances((const uint8_t *)&mtl_inst, sizeof(mtl_inst) - 4u, 0u, 1u,
                                      KMTL_AS_INST_DESC_USER_ID_BYTES, KMTL_AS_INST_DESC_USER_ID,
                                      blas_addrs, 2u, &vk_inst));

  /* Verify SPIR-V reflection recognizes OpCapability RayQueryKHR & OpTypeAccelerationStructureKHR. */
  const uint32_t rt_spv[] = {
      0x07230203u, 0x00010400u, 0u, 16u, 0u,
      (2u << 16) | 17u, 1u,    /* OpCapability Shader */
      (2u << 16) | 17u, 4472u, /* OpCapability RayQueryKHR */
      (6u << 16) | 10u,        /* OpExtension "SPV_KHR_ray_query" */
      0x5f565053u, 0x5f52484bu, 0x5f796172u, 0x72657571u, 0x00000079u,
      (3u << 16) | 14u, 0u, 1u,            /* OpMemoryModel Logical GLSL450 */
      (5u << 16) | 15u, 5u, 1u, 0x6e69616du, 0u, /* OpEntryPoint GLCompute %1 "main" */
      (4u << 16) | 71u, 5u, 34u, 0u,       /* OpDecorate %5 DescriptorSet 0 */
      (4u << 16) | 71u, 5u, 33u, 0u,       /* OpDecorate %5 Binding 0 */
      (2u << 16) | 5341u, 3u,              /* %3 = OpTypeAccelerationStructureKHR */
      (4u << 16) | 32u, 4u, 0u, 3u,        /* %4 = OpTypePointer UniformConstant %3 */
      (4u << 16) | 59u, 4u, 5u, 0u,        /* %5 = OpVariable %4 UniformConstant */
  };
  kido_spv_info_t sinfo;
  assert(kido_spirv_reflect(rt_spv, sizeof(rt_spv), &sinfo));
  assert(sinfo.uses_ray_query);
  assert(sinfo.accel_mask[0] == (1u << 0));
  assert(sinfo.num_bindings == 1u);
  assert(sinfo.bindings[0].desc_type == VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR);

  printf("vk_raytracing_test: unit validation, transposition & SPIR-V reflection OK\n");
}

/* --- Wire Harness for Forked kido-vk-worker --- */

typedef struct {
  pid_t pid;
  int sock_fd;
  int shm_fd;
  int err_fd;
  uint8_t *shm;
  size_t shm_size;
} test_worker_t;

static bool read_all(int fd, void *buf, size_t n) {
  uint8_t *p = (uint8_t *)buf;
  size_t done = 0;
  while (done < n) {
    ssize_t r = read(fd, p + done, n - done);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return false;
    done += (size_t)r;
  }
  return true;
}

static bool write_all(int fd, const void *buf, size_t n) {
  const uint8_t *p = (const uint8_t *)buf;
  size_t done = 0;
  while (done < n) {
    ssize_t w = write(fd, p + done, n - done);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) return false;
    done += (size_t)w;
  }
  return true;
}

static void spawn_worker(test_worker_t *tw) {
  memset(tw, 0, sizeof(*tw));
  tw->shm_size = 64u * 1024u * 1024u;
  tw->shm_fd = memfd_create("kido-vk-rt-shm", 0);
  assert(tw->shm_fd >= 0);
  assert(ftruncate(tw->shm_fd, (off_t)tw->shm_size) == 0);
  tw->shm = mmap(NULL, tw->shm_size, PROT_READ | PROT_WRITE, MAP_SHARED, tw->shm_fd, 0);
  assert(tw->shm != MAP_FAILED);

  int sv[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  int err_pipe[2];
  assert(pipe(err_pipe) == 0);

  pid_t pid = fork();
  assert(pid >= 0);
  if (pid == 0) {
    close(sv[0]);
    close(err_pipe[0]);
    dup2(err_pipe[1], STDOUT_FILENO);
    dup2(err_pipe[1], STDERR_FILENO);
    close(err_pipe[1]);
    unsetenv("KIDO_VK_COMPUTE_ONLY");
    char sfd[32], mfd[32], msz[32];
    snprintf(sfd, sizeof(sfd), "%d", sv[1]);
    snprintf(mfd, sizeof(mfd), "%d", tw->shm_fd);
    snprintf(msz, sizeof(msz), "%zu", tw->shm_size);
    const char *worker_bin = getenv("KIDO_TEST_WORKER");
    if (!worker_bin || worker_bin[0] == '\0') worker_bin = "./kido-vk-worker";
    char *argv[] = {(char *)worker_bin, "--sock-fd", sfd, "--shm-fd", mfd, "--shm-bytes", msz, NULL};
    execv(worker_bin, argv);
    perror("execv worker");
    _exit(127);
  }
  close(sv[1]);
  close(err_pipe[1]);
  fcntl(sv[0], F_SETFD, FD_CLOEXEC);
  fcntl(err_pipe[0], F_SETFD, FD_CLOEXEC);
  fcntl(tw->shm_fd, F_SETFD, FD_CLOEXEC);
  tw->pid = pid;
  tw->sock_fd = sv[0];
  tw->err_fd = err_pipe[0];
}

static void shutdown_worker_check_validation(test_worker_t *tw, const char *label) {
  close(tw->sock_fd);
  tw->sock_fd = -1;

  char log[65536];
  size_t len = 0;
  for (;;) {
    ssize_t r = read(tw->err_fd, log + len, sizeof(log) - 1u - len);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) break;
    len += (size_t)r;
    if (len >= sizeof(log) - 1u) break;
  }
  log[len] = '\0';
  close(tw->err_fd);

  int st = 0;
  assert(waitpid(tw->pid, &st, 0) == tw->pid);
  munmap(tw->shm, tw->shm_size);
  close(tw->shm_fd);

  if (strstr(log, "Validation Error") != NULL || strstr(log, "VUID-") != NULL ||
      strstr(log, "UNASSIGNED-") != NULL) {
    fprintf(stderr, "FAIL [%s]: Vulkan validation layer reported errors:\n%s\n", label, log);
    abort();
  }
  if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
    fprintf(stderr, "FAIL [%s]: worker exited abnormally (status=%d):\n%s\n", label, st, log);
    abort();
  }
  printf("vk_raytracing_test: [%s] worker exited cleanly (0 validation errors)\n", label);
}

static struct kmtl_resp_hdr rpc_call(test_worker_t *tw,
                                     uint32_t opcode,
                                     uint32_t client_id,
                                     uint64_t handle,
                                     uint64_t arg0,
                                     uint64_t arg1,
                                     const void *in_data,
                                     uint32_t in_len,
                                     void *out_buf,
                                     uint32_t out_cap) {
  struct kmtl_req_hdr req = {0};
  req.magic = KMTL_MAGIC;
  req.version = KMTL_PROTO_VERSION;
  req.opcode = opcode;
  req.client_id = client_id;
  req.handle = handle;
  req.arg0 = arg0;
  req.arg1 = arg1;

  uint8_t frame[1 + sizeof(req) + 8];
  frame[0] = KMTL_FRAME_GUEST_RPC;
  memcpy(frame + 1, &req, sizeof(req));
  memcpy(frame + 1 + sizeof(req), &in_len, 4);
  memcpy(frame + 1 + sizeof(req) + 4, &out_cap, 4);
  assert(write_all(tw->sock_fd, frame, sizeof(frame)));
  if (in_len > 0) assert(write_all(tw->sock_fd, in_data, in_len));

  struct kmtl_resp_hdr resp = {0};
  assert(read_all(tw->sock_fd, &resp, sizeof(resp)));
  assert(resp.extra_len <= out_cap);
  if (resp.extra_len > 0) {
    if (out_buf) {
      assert(read_all(tw->sock_fd, out_buf, resp.extra_len));
    } else {
      uint8_t *sink = malloc(resp.extra_len);
      assert(sink && read_all(tw->sock_fd, sink, resp.extra_len));
      free(sink);
    }
  }
  return resp;
}

static struct kmtl_resp_hdr rpc_ok(test_worker_t *tw,
                                   uint32_t opcode,
                                   uint32_t client_id,
                                   uint64_t handle,
                                   uint64_t arg0,
                                   uint64_t arg1,
                                   const void *in_data,
                                   uint32_t in_len,
                                   void *out_buf,
                                   uint32_t out_cap) {
  char err[1024] = {0};
  void *dst = out_buf ? out_buf : err;
  uint32_t cap = out_buf ? out_cap : (uint32_t)(sizeof(err) - 1u);
  struct kmtl_resp_hdr r =
      rpc_call(tw, opcode, client_id, handle, arg0, arg1, in_data, in_len, dst, cap);
  if (r.status != KMTL_OK) {
    fprintf(stderr, "RPC op=%u failed: status=%d msg=%.*s\n", opcode, r.status,
            (int)(out_buf ? 0 : r.extra_len), err);
    abort();
  }
  return r;
}

typedef struct {
  uint8_t *buf;
  size_t len;
  size_t cap;
} cmd_stream_t;

static void cs_push(cmd_stream_t *cs, const void *data, size_t n) {
  size_t aligned = (n + 7u) & ~7u;
  if (cs->len + aligned > cs->cap) {
    size_t ncap = cs->cap ? cs->cap * 2u : 4096u;
    while (ncap < cs->len + aligned) ncap *= 2u;
    cs->buf = realloc(cs->buf, ncap);
    assert(cs->buf != NULL);
    cs->cap = ncap;
  }
  memcpy(cs->buf + cs->len, data, n);
  if (aligned > n) memset(cs->buf + cs->len + n, 0, aligned - n);
  cs->len += aligned;
}

static void cs_hdr(cmd_stream_t *cs, uint16_t op, uint16_t flags) {
  struct kmtl_cmd_hdr h = {.op = op, .flags = flags, .size = 8u};
  cs_push(cs, &h, sizeof(h));
}

static uint8_t *read_file_bytes(const char *path, size_t *out_len) {
  FILE *f = fopen(path, "rb");
  if (!f) {
    fprintf(stderr, "Cannot open metallib '%s': %s\n", path, strerror(errno));
    abort();
  }
  assert(fseek(f, 0, SEEK_END) == 0);
  long sz = ftell(f);
  assert(sz > 0);
  assert(fseek(f, 0, SEEK_SET) == 0);
  uint8_t *buf = malloc((size_t)sz);
  assert(buf != NULL);
  assert(fread(buf, 1, (size_t)sz, f) == (size_t)sz);
  fclose(f);
  *out_len = (size_t)sz;
  return buf;
}

typedef struct {
  uint64_t handle;
  uint64_t shm_off;
  uint64_t size;
} test_buf_t;

static test_buf_t create_shared_buf(test_worker_t *tw, uint32_t cid, uint64_t size) {
  struct kmtl_resp_hdr r = rpc_ok(tw, KMTL_OP_CREATE_BUFFER, cid, 0, size, 0, NULL, 0, NULL, 0);
  test_buf_t b = {.handle = r.handle, .shm_off = r.arg0, .size = size};
  memset(tw->shm + b.shm_off, 0, (size_t)size);
  return b;
}

static struct kmtl_resp_hdr create_fn_raw(test_worker_t *tw,
                                          uint32_t cid,
                                          uint64_t lib,
                                          const char *name) {
  struct kmtl_function_req freq = {0};
  freq.name_len = (uint32_t)strlen(name);
  size_t aligned_name = (freq.name_len + 7u) & ~7u;
  size_t tot = sizeof(freq) + aligned_name;
  uint8_t *pay = calloc(1, tot);
  assert(pay != NULL);
  memcpy(pay, &freq, sizeof(freq));
  memcpy(pay + sizeof(freq), name, freq.name_len);
  char err[1024] = {0};
  struct kmtl_resp_hdr r =
      rpc_call(tw, KMTL_OP_CREATE_FUNCTION, cid, lib, 0, 0, pay, (uint32_t)tot, err, sizeof(err) - 1u);
  free(pay);
  return r;
}

static uint64_t create_compute_pso(test_worker_t *tw, uint32_t cid, uint64_t lib, const char *name) {
  struct kmtl_resp_hdr fr = create_fn_raw(tw, cid, lib, name);
  if (fr.status != KMTL_OK) {
    fprintf(stderr, "CREATE_FUNCTION '%s' failed with status=%d\n", name, fr.status);
    abort();
  }
  struct kmtl_resp_hdr pr =
      rpc_ok(tw, KMTL_OP_CREATE_COMPUTE_PIPELINE, cid, fr.handle, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(tw, KMTL_OP_DESTROY_FUNCTION, cid, fr.handle, 0, 0, NULL, 0, NULL, 0);
  return pr.handle;
}

/* Shader struct layouts matching real_metal40_raytracing.metallib. */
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

typedef struct {
  float cols[4][3];
  uint32_t options;
  uint32_t mask;
  uint32_t sbt_offset;
  uint32_t as_index;
  uint32_t user_id;
} mtl_user_id_instance_t;

static int cmp_double(const void *a, const void *b) {
  double da = *(const double *)a;
  double db = *(const double *)b;
  return (da > db) - (da < db);
}

static double now_sec(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void assert_near(float got, float want, float tol, const char *label) {
  if (fabsf(got - want) > tol) {
    fprintf(stderr, "MISMATCH [%s]: got=%.6f want=%.6f tol=%.6f\n", label, got, want, tol);
    abort();
  }
}

static void run_dispatch_rays(test_worker_t *tw,
                              uint32_t cid,
                              uint64_t q,
                              uint64_t pso,
                              uint64_t as_handle,
                              uint64_t rays_buf,
                              uint64_t hits_buf,
                              uint32_t ray_count) {
  cmd_stream_t cs = {0};
  cs_hdr(&cs, KMTL_CMD_BEGIN_COMPUTE, 0);
  struct kmtl_cmd_set_pipeline sp = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(sp)}, pso};
  cs_push(&cs, &sp, sizeof(sp));
  struct kmtl_cmd_set_accel_struct sa = {{KMTL_CMD_SET_COMPUTE_ACCEL_STRUCT, 0, sizeof(sa)},
                                         0u, 0u, as_handle};
  cs_push(&cs, &sa, sizeof(sa));
  struct kmtl_cmd_set_buffer sb1 = {{KMTL_CMD_SET_BUFFER, 0, sizeof(sb1)}, 1u, 0u, rays_buf, 0u};
  cs_push(&cs, &sb1, sizeof(sb1));
  struct kmtl_cmd_set_buffer sb2 = {{KMTL_CMD_SET_BUFFER, 0, sizeof(sb2)}, 2u, 0u, hits_buf, 0u};
  cs_push(&cs, &sb2, sizeof(sb2));
  struct kmtl_cmd_dispatch dp = {
      {KMTL_CMD_DISPATCH_THREADS, 0, sizeof(dp)}, ray_count, 1u, 1u, 16u, 1u, 1u};
  cs_push(&cs, &dp, sizeof(dp));
  cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
  rpc_ok(tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, cs.buf,
         (uint32_t)cs.len, NULL, 0);
  free(cs.buf);
}

static void run_e2e_raytracing(const char *metallib_path) {
  test_worker_t tw;
  spawn_worker(&tw);

  struct kmtl_device_info dinfo = {0};
  rpc_ok(&tw, KMTL_OP_GET_DEVICE_INFO, 0, 0, 0, 0, NULL, 0, &dinfo, sizeof(dinfo));
  bool has_rt = (dinfo.flags & KMTL_FEAT_RAYTRACING) != 0;
  printf("vk_raytracing_test: device='%s' flags=0x%x KMTL_FEAT_RAYTRACING=%d\n", dinfo.name,
         dinfo.flags, has_rt ? 1 : 0);

  const uint32_t cid = 1u;
  rpc_ok(&tw, KMTL_OP_CLIENT_OPEN, cid, 0, 0, 0, NULL, 0, NULL, 0);
  uint64_t q = rpc_ok(&tw, KMTL_OP_CREATE_QUEUE, cid, 0, 0, 0, NULL, 0, NULL, 0).handle;

  size_t mlib_len = 0;
  uint8_t *mlib_bytes = read_file_bytes(metallib_path, &mlib_len);
  char fn_names[4096] = {0};
  uint64_t lib = rpc_ok(&tw, KMTL_OP_CREATE_LIBRARY_DATA, cid, 0, 0, 0, mlib_bytes,
                        (uint32_t)mlib_len, fn_names, sizeof(fn_names))
                     .handle;
  free(mlib_bytes);

  if (!has_rt) {
    /* Fail-closed verification on GPUs without VK_KHR_ray_query / VK_KHR_acceleration_structure. */
    struct kmtl_accel_build_desc bdesc = {0};
    bdesc.kind = KMTL_AS_KIND_TOP;
    bdesc.instance_count = 1u;
    assert(rpc_call(&tw, KMTL_OP_GET_ACCEL_BUILD_SIZES, cid, 0, 0, 0, &bdesc, sizeof(bdesc), NULL,
                    0)
               .status == KMTL_ERR_UNSUPP);
    assert(rpc_call(&tw, KMTL_OP_CREATE_ACCEL_STRUCT, cid, 0, 4096u, KMTL_AS_KIND_BOTTOM, NULL, 0,
                    NULL, 0)
               .status == KMTL_ERR_UNSUPP);
    assert(rpc_call(&tw, KMTL_OP_DESTROY_ACCEL_STRUCT, cid, 999u, 0, 0, NULL, 0, NULL, 0).status ==
           KMTL_ERR_UNSUPP);

    /* Raytracing shader compilation must fail closed when device lacks KMTL_FEAT_RAYTRACING. */
    struct kmtl_resp_hdr fr = create_fn_raw(&tw, cid, lib, "rt_trace_instances");
    if (fr.status == KMTL_OK) {
      struct kmtl_resp_hdr pr =
          rpc_call(&tw, KMTL_OP_CREATE_COMPUTE_PIPELINE, cid, fr.handle, 0, 0, NULL, 0, NULL, 0);
      assert(pr.status == KMTL_ERR_UNSUPP || pr.status == KMTL_ERR_COMPILE);
      rpc_ok(&tw, KMTL_OP_DESTROY_FUNCTION, cid, fr.handle, 0, 0, NULL, 0, NULL, 0);
    } else {
      assert(fr.status == KMTL_ERR_UNSUPP || fr.status == KMTL_ERR_COMPILE);
    }

    /* Verify worker remains healthy after rejected RT RPCs. */
    struct kmtl_device_info dinfo2 = {0};
    rpc_ok(&tw, KMTL_OP_GET_DEVICE_INFO, 0, 0, 0, 0, NULL, 0, &dinfo2, sizeof(dinfo2));
    assert((dinfo2.flags & KMTL_FEAT_RAYTRACING) == 0);

    rpc_ok(&tw, KMTL_OP_DESTROY_LIBRARY, cid, lib, 0, 0, NULL, 0, NULL, 0);
    rpc_ok(&tw, KMTL_OP_DESTROY_QUEUE, cid, q, 0, 0, NULL, 0, NULL, 0);
    rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
    shutdown_worker_check_validation(&tw, "fail-closed-no-rt");
    printf("vk_raytracing_test: fail-closed check PASSED (KMTL_FEAT_RAYTRACING == 0)\n");
    return;
  }

  /* --- Hardware Raytracing E2E Verification --- */
  uint64_t pso_inst = create_compute_pso(&tw, cid, lib, "rt_trace_instances");
  uint64_t pso_prim = create_compute_pso(&tw, cid, lib, "rt_trace_primitive");
  uint64_t pso_any = create_compute_pso(&tw, cid, lib, "rt_trace_any_hit");
  uint64_t pso_iq = create_compute_pso(&tw, cid, lib, "rt_intersection_query");
  uint64_t pso_cam = create_compute_pso(&tw, cid, lib, "rt_camera_grid");

  /* 2 triangles in BLAS:
   * Tri 0 at z=0: (-1,-1,0), (+1,-1,0), (-1,+1,0)
   * Tri 1 at z=0: (+3,-1,0), (+3,+1,0), (+5,-1,0) (opposite winding!) */
  const float verts[18] = {
      -1.0f, -1.0f, 0.0f, +1.0f, -1.0f, 0.0f, -1.0f, +1.0f, 0.0f,
      +3.0f, -1.0f, 0.0f, +3.0f, +1.0f, 0.0f, +5.0f, -1.0f, 0.0f,
  };
  test_buf_t vbuf = create_shared_buf(&tw, cid, 4096u);
  memcpy(tw.shm + vbuf.shm_off, verts, sizeof(verts));

  /* Query BLAS build sizes. */
  struct {
    struct kmtl_accel_build_desc desc;
    struct kmtl_accel_tri_geom geom;
  } blas_q;
  memset(&blas_q, 0, sizeof(blas_q));
  blas_q.desc.kind = KMTL_AS_KIND_BOTTOM;
  blas_q.desc.usage_flags = KMTL_AS_USAGE_PREFER_FAST_TRACE;
  blas_q.desc.geometry_count = 1u;
  blas_q.geom.vertex_buf_handle = vbuf.handle;
  blas_q.geom.vertex_buf_offset = 0u;
  blas_q.geom.vertex_stride = 12u;
  blas_q.geom.vertex_format = KMTL_ATTR_FMT_FLOAT3;
  blas_q.geom.triangle_count = 2u;
  blas_q.geom.vertex_count = 6u;
  blas_q.geom.geom_flags = KMTL_AS_GEOM_FLAG_OPAQUE;

  struct kmtl_accel_sizes blas_sz = {0};
  rpc_ok(&tw, KMTL_OP_GET_ACCEL_BUILD_SIZES, cid, 0, 0, 0, &blas_q, sizeof(blas_q), &blas_sz,
         sizeof(blas_sz));
  assert(blas_sz.acceleration_structure_size > 0 && blas_sz.build_scratch_size > 0);
  uint64_t blas = rpc_ok(&tw, KMTL_OP_CREATE_ACCEL_STRUCT, cid, 0,
                         blas_sz.acceleration_structure_size, KMTL_AS_KIND_BOTTOM, NULL, 0, NULL, 0)
                      .handle;

  /* Query TLAS build sizes (2 instances). */
  struct kmtl_accel_build_desc tlas_desc = {0};
  tlas_desc.kind = KMTL_AS_KIND_TOP;
  tlas_desc.usage_flags = KMTL_AS_USAGE_PREFER_FAST_TRACE;
  tlas_desc.instance_count = 2u;
  struct kmtl_accel_sizes tlas_sz = {0};
  rpc_ok(&tw, KMTL_OP_GET_ACCEL_BUILD_SIZES, cid, 0, 0, 0, &tlas_desc, sizeof(tlas_desc), &tlas_sz,
         sizeof(tlas_sz));
  assert(tlas_sz.acceleration_structure_size > 0 && tlas_sz.build_scratch_size > 0);
  uint64_t tlas = rpc_ok(&tw, KMTL_OP_CREATE_ACCEL_STRUCT, cid, 0,
                         tlas_sz.acceleration_structure_size, KMTL_AS_KIND_TOP, NULL, 0, NULL, 0)
                      .handle;

  uint64_t scratch_len = blas_sz.build_scratch_size > tlas_sz.build_scratch_size
                             ? blas_sz.build_scratch_size
                             : tlas_sz.build_scratch_size;
  scratch_len = (scratch_len + 4095u) & ~4095ULL;
  test_buf_t scratch = create_shared_buf(&tw, cid, scratch_len);

  /* Populate 2-instance buffer (column-major MTLPackedFloat4x3):
   * Inst 0 (user_id=101): identity (z=0)
   * Inst 1 (user_id=202): translate (+0.5, 0, +2.0) */
  test_buf_t ibuf = create_shared_buf(&tw, cid, 4096u);
  mtl_user_id_instance_t insts[2];
  memset(insts, 0, sizeof(insts));
  insts[0].cols[0][0] = 1.0f;
  insts[0].cols[1][1] = 1.0f;
  insts[0].cols[2][2] = 1.0f;
  insts[0].mask = 0xFFu;
  insts[0].as_index = 0u;
  insts[0].user_id = 101u;

  insts[1].cols[0][0] = 1.0f;
  insts[1].cols[1][1] = 1.0f;
  insts[1].cols[2][2] = 1.0f;
  insts[1].cols[3][0] = 0.5f;
  insts[1].cols[3][2] = 2.0f;
  insts[1].mask = 0xFFu;
  insts[1].as_index = 0u;
  insts[1].user_id = 202u;
  memcpy(tw.shm + ibuf.shm_off, insts, sizeof(insts));

  /* Build BLAS + TLAS in one command buffer. */
  {
    cmd_stream_t cs = {0};
    cs_hdr(&cs, KMTL_CMD_BEGIN_ACCEL_STRUCT, 0);

    struct {
      struct kmtl_cmd_build_accel_struct cmd;
      struct kmtl_accel_tri_geom geom;
    } bcmd;
    memset(&bcmd, 0, sizeof(bcmd));
    bcmd.cmd.hdr.op = KMTL_CMD_BUILD_ACCEL_STRUCT;
    bcmd.cmd.hdr.size = sizeof(bcmd);
    bcmd.cmd.dst_as_handle = blas;
    bcmd.cmd.scratch_buf_handle = scratch.handle;
    bcmd.cmd.scratch_buf_offset = 0u;
    bcmd.cmd.desc = blas_q.desc;
    bcmd.geom = blas_q.geom;
    cs_push(&cs, &bcmd, sizeof(bcmd));

    struct {
      struct kmtl_cmd_build_accel_struct cmd;
      uint64_t blas_handles[1];
    } tcmd;
    memset(&tcmd, 0, sizeof(tcmd));
    tcmd.cmd.hdr.op = KMTL_CMD_BUILD_ACCEL_STRUCT;
    tcmd.cmd.hdr.size = sizeof(tcmd);
    tcmd.cmd.dst_as_handle = tlas;
    tcmd.cmd.scratch_buf_handle = scratch.handle;
    tcmd.cmd.scratch_buf_offset = 0u;
    tcmd.cmd.desc.kind = KMTL_AS_KIND_TOP;
    tcmd.cmd.desc.usage_flags = KMTL_AS_USAGE_PREFER_FAST_TRACE;
    tcmd.cmd.desc.instance_count = 2u;
    tcmd.cmd.desc.instance_buf_handle = ibuf.handle;
    tcmd.cmd.desc.instance_buf_offset = 0u;
    tcmd.cmd.desc.instance_stride = sizeof(mtl_user_id_instance_t);
    tcmd.cmd.desc.instance_desc_type = KMTL_AS_INST_DESC_USER_ID;
    tcmd.cmd.desc.blas_count = 1u;
    tcmd.blas_handles[0] = blas;
    cs_push(&cs, &tcmd, sizeof(tcmd));

    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
    rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, cs.buf,
           (uint32_t)cs.len, NULL, 0);
    free(cs.buf);
  }
  printf("vk_raytracing_test: BLAS (%lluB) + TLAS (%lluB) built on GPU\n",
         (unsigned long long)blas_sz.acceleration_structure_size,
         (unsigned long long)tlas_sz.acceleration_structure_size);

  /* Prepare 6 test rays:
   * 0: (-0.5, -0.5, -2) +Z -> hits Inst 0 Tri 0 at t=2.0, bary=(0.25, 0.25)
   * 1: (+0.25, 0.0, -2) +Z -> misses Inst 0, hits Inst 1 Tri 0 at t=4.0, bary=(0.375, 0.50)
   * 2: (+3.5, -0.5, -2) +Z -> hits Inst 0 Tri 1 at t=2.0, bary=(0.25, 0.25), opposite front_facing
   * 3: (-0.25, -0.5, +5) -Z -> hits Inst 1 Tri 0 at t=3.0 (occludes Inst 0 at t=5.0), flipped face
   * 4: (10.0, 10.0, -2) +Z -> miss
   * 5: (-0.5, -0.5, -2) +Z tmax=1.0 -> clipped miss */
  const ray_input_t rays[6] = {
      {-0.5f, -0.5f, -2.0f, 0.001f, 0.0f, 0.0f, +1.0f, 100.0f},
      {+0.25f, 0.0f, -2.0f, 0.001f, 0.0f, 0.0f, +1.0f, 100.0f},
      {+3.5f, -0.5f, -2.0f, 0.001f, 0.0f, 0.0f, +1.0f, 100.0f},
      {-0.25f, -0.5f, +5.0f, 0.001f, 0.0f, 0.0f, -1.0f, 100.0f},
      {10.0f, 10.0f, -2.0f, 0.001f, 0.0f, 0.0f, +1.0f, 100.0f},
      {-0.5f, -0.5f, -2.0f, 0.001f, 0.0f, 0.0f, +1.0f, 1.0f},
  };
  test_buf_t ray_buf = create_shared_buf(&tw, cid, 4096u);
  test_buf_t hit_buf = create_shared_buf(&tw, cid, 4096u);
  memcpy(tw.shm + ray_buf.shm_off, rays, sizeof(rays));

  /* 1. rt_trace_instances */
  run_dispatch_rays(&tw, cid, q, pso_inst, tlas, ray_buf.handle, hit_buf.handle, 6u);
  hit_output_t h_inst[6];
  memcpy(h_inst, tw.shm + hit_buf.shm_off, sizeof(h_inst));

  assert(h_inst[0].type == 1u && h_inst[0].primitive_id == 0u && h_inst[0].instance_id == 0u &&
         h_inst[0].user_instance_id == 101u);
  assert_near(h_inst[0].distance, 2.0f, 1e-4f, "ray0.t");
  assert_near(h_inst[0].bary_u, 0.25f, 1e-4f, "ray0.u");
  assert_near(h_inst[0].bary_v, 0.25f, 1e-4f, "ray0.v");

  assert(h_inst[1].type == 1u && h_inst[1].primitive_id == 0u && h_inst[1].instance_id == 1u &&
         h_inst[1].user_instance_id == 202u);
  assert_near(h_inst[1].distance, 4.0f, 1e-4f, "ray1.t");
  assert_near(h_inst[1].bary_u, 0.375f, 1e-4f, "ray1.u");
  assert_near(h_inst[1].bary_v, 0.50f, 1e-4f, "ray1.v");

  assert(h_inst[2].type == 1u && h_inst[2].primitive_id == 1u && h_inst[2].instance_id == 0u &&
         h_inst[2].user_instance_id == 101u);
  assert_near(h_inst[2].distance, 2.0f, 1e-4f, "ray2.t");
  assert_near(h_inst[2].bary_u, 0.25f, 1e-4f, "ray2.u");
  assert_near(h_inst[2].bary_v, 0.25f, 1e-4f, "ray2.v");
  assert(h_inst[2].front_facing != h_inst[0].front_facing);

  assert(h_inst[3].type == 1u && h_inst[3].primitive_id == 0u && h_inst[3].instance_id == 1u &&
         h_inst[3].user_instance_id == 202u);
  assert_near(h_inst[3].distance, 3.0f, 1e-4f, "ray3.t");
  assert(h_inst[3].front_facing != h_inst[0].front_facing);

  assert(h_inst[4].type == 0u);
  assert(h_inst[5].type == 0u);
  printf("vk_raytracing_test: rt_trace_instances PASSED (front_face tri0=%u tri1=%u back=%u)\n",
         h_inst[0].front_facing, h_inst[2].front_facing, h_inst[3].front_facing);

  /* 2. rt_intersection_query (must match rt_trace_instances identically) */
  memset(tw.shm + hit_buf.shm_off, 0, sizeof(h_inst));
  run_dispatch_rays(&tw, cid, q, pso_iq, tlas, ray_buf.handle, hit_buf.handle, 6u);
  hit_output_t h_iq[6];
  memcpy(h_iq, tw.shm + hit_buf.shm_off, sizeof(h_iq));
  for (int i = 0; i < 6; i++) {
    assert(h_iq[i].type == h_inst[i].type);
    if (h_iq[i].type == 1u) {
      assert(h_iq[i].primitive_id == h_inst[i].primitive_id);
      assert(h_iq[i].instance_id == h_inst[i].instance_id);
      assert(h_iq[i].user_instance_id == h_inst[i].user_instance_id);
      assert(h_iq[i].front_facing == h_inst[i].front_facing);
      assert_near(h_iq[i].distance, h_inst[i].distance, 1e-4f, "iq.t");
      assert_near(h_iq[i].bary_u, h_inst[i].bary_u, 1e-4f, "iq.u");
      assert_near(h_iq[i].bary_v, h_inst[i].bary_v, 1e-4f, "iq.v");
    }
  }
  printf("vk_raytracing_test: rt_intersection_query PASSED\n");

  /* 3. rt_trace_any_hit */
  memset(tw.shm + hit_buf.shm_off, 0, 64u);
  run_dispatch_rays(&tw, cid, q, pso_any, tlas, ray_buf.handle, hit_buf.handle, 6u);
  uint32_t occ[6];
  memcpy(occ, tw.shm + hit_buf.shm_off, sizeof(occ));
  assert(occ[0] == 1u && occ[1] == 1u && occ[2] == 1u && occ[3] == 1u && occ[4] == 0u &&
         occ[5] == 0u);
  printf("vk_raytracing_test: rt_trace_any_hit PASSED\n");

  /* 4. rt_trace_primitive (bind BLAS directly -> exercises lazy wrapped TLAS) */
  memset(tw.shm + hit_buf.shm_off, 0, sizeof(h_inst));
  run_dispatch_rays(&tw, cid, q, pso_prim, blas, ray_buf.handle, hit_buf.handle, 6u);
  hit_output_t h_prim[6];
  memcpy(h_prim, tw.shm + hit_buf.shm_off, sizeof(h_prim));
  assert(h_prim[0].type == 1u && h_prim[0].primitive_id == 0u);
  assert_near(h_prim[0].distance, 2.0f, 1e-4f, "prim.ray0.t");
  assert(h_prim[1].type == 0u); /* Inst 1 does not exist in standalone BLAS */
  assert(h_prim[2].type == 1u && h_prim[2].primitive_id == 1u);
  assert_near(h_prim[2].distance, 2.0f, 1e-4f, "prim.ray2.t");
  assert(h_prim[2].front_facing != h_prim[0].front_facing);
  assert(h_prim[4].type == 0u && h_prim[5].type == 0u);
  printf("vk_raytracing_test: rt_trace_primitive (BLAS direct bind) PASSED\n");

  /* 5. Negative / malformed input fail-closed checks */
  {
    /* OOB vertex offset in BLAS build */
    cmd_stream_t cs = {0};
    cs_hdr(&cs, KMTL_CMD_BEGIN_ACCEL_STRUCT, 0);
    struct {
      struct kmtl_cmd_build_accel_struct cmd;
      struct kmtl_accel_tri_geom geom;
    } bad_b;
    memset(&bad_b, 0, sizeof(bad_b));
    bad_b.cmd.hdr.op = KMTL_CMD_BUILD_ACCEL_STRUCT;
    bad_b.cmd.hdr.size = sizeof(bad_b);
    bad_b.cmd.dst_as_handle = blas;
    bad_b.cmd.scratch_buf_handle = scratch.handle;
    bad_b.cmd.desc = blas_q.desc;
    bad_b.geom = blas_q.geom;
    bad_b.geom.vertex_buf_offset = 4096u; /* OOB */
    cs_push(&cs, &bad_b, sizeof(bad_b));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
    assert(rpc_call(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
                    cs.buf, (uint32_t)cs.len, NULL, 0)
               .status == KMTL_ERR_INVAL);
    free(cs.buf);
  }
  {
    /* OOB scratch offset */
    cmd_stream_t cs = {0};
    cs_hdr(&cs, KMTL_CMD_BEGIN_ACCEL_STRUCT, 0);
    struct {
      struct kmtl_cmd_build_accel_struct cmd;
      struct kmtl_accel_tri_geom geom;
    } bad_s;
    memset(&bad_s, 0, sizeof(bad_s));
    bad_s.cmd.hdr.op = KMTL_CMD_BUILD_ACCEL_STRUCT;
    bad_s.cmd.hdr.size = sizeof(bad_s);
    bad_s.cmd.dst_as_handle = blas;
    bad_s.cmd.scratch_buf_handle = scratch.handle;
    bad_s.cmd.scratch_buf_offset = scratch_len; /* OOB */
    bad_s.cmd.desc = blas_q.desc;
    bad_s.geom = blas_q.geom;
    cs_push(&cs, &bad_s, sizeof(bad_s));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
    assert(rpc_call(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
                    cs.buf, (uint32_t)cs.len, NULL, 0)
               .status == KMTL_ERR_INVAL);
    free(cs.buf);
  }
  {
    /* Missing AS binding at compute dispatch */
    cmd_stream_t cs = {0};
    cs_hdr(&cs, KMTL_CMD_BEGIN_COMPUTE, 0);
    struct kmtl_cmd_set_pipeline sp = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(sp)}, pso_inst};
    cs_push(&cs, &sp, sizeof(sp));
    struct kmtl_cmd_set_buffer sb1 = {{KMTL_CMD_SET_BUFFER, 0, sizeof(sb1)}, 1u, 0u, ray_buf.handle, 0u};
    cs_push(&cs, &sb1, sizeof(sb1));
    struct kmtl_cmd_set_buffer sb2 = {{KMTL_CMD_SET_BUFFER, 0, sizeof(sb2)}, 2u, 0u, hit_buf.handle, 0u};
    cs_push(&cs, &sb2, sizeof(sb2));
    struct kmtl_cmd_dispatch dp = {{KMTL_CMD_DISPATCH_THREADS, 0, sizeof(dp)}, 1u, 1u, 1u, 1u, 1u, 1u};
    cs_push(&cs, &dp, sizeof(dp));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
    assert(rpc_call(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
                    cs.buf, (uint32_t)cs.len, NULL, 0)
               .status == KMTL_ERR_INVAL);
    free(cs.buf);
  }
  {
    /* Out-of-bounds accelerationStructureIndex in TLAS instance buffer */
    test_buf_t bad_ibuf = create_shared_buf(&tw, cid, 4096u);
    mtl_user_id_instance_t bad_inst = insts[0];
    bad_inst.as_index = 7u; /* >= blas_count (1) */
    memcpy(tw.shm + bad_ibuf.shm_off, &bad_inst, sizeof(bad_inst));
    cmd_stream_t cs = {0};
    cs_hdr(&cs, KMTL_CMD_BEGIN_ACCEL_STRUCT, 0);
    struct {
      struct kmtl_cmd_build_accel_struct cmd;
      uint64_t blas_handles[1];
    } bad_t;
    memset(&bad_t, 0, sizeof(bad_t));
    bad_t.cmd.hdr.op = KMTL_CMD_BUILD_ACCEL_STRUCT;
    bad_t.cmd.hdr.size = sizeof(bad_t);
    bad_t.cmd.dst_as_handle = tlas;
    bad_t.cmd.scratch_buf_handle = scratch.handle;
    bad_t.cmd.desc.kind = KMTL_AS_KIND_TOP;
    bad_t.cmd.desc.instance_count = 1u;
    bad_t.cmd.desc.instance_buf_handle = bad_ibuf.handle;
    bad_t.cmd.desc.instance_stride = sizeof(mtl_user_id_instance_t);
    bad_t.cmd.desc.instance_desc_type = KMTL_AS_INST_DESC_USER_ID;
    bad_t.cmd.desc.blas_count = 1u;
    bad_t.blas_handles[0] = blas;
    cs_push(&cs, &bad_t, sizeof(bad_t));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
    assert(rpc_call(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
                    cs.buf, (uint32_t)cs.len, NULL, 0)
               .status == KMTL_ERR_INVAL);
    free(cs.buf);
    rpc_ok(&tw, KMTL_OP_DESTROY_BUFFER, cid, bad_ibuf.handle, 0, 0, NULL, 0, NULL, 0);
  }
  printf("vk_raytracing_test: negative / OOB fail-closed checks PASSED\n");

  /* 6. Camera-grid ray throughput benchmark (256x256 and 512x512). */
  const uint32_t grids[2] = {256u, 512u};
  test_buf_t cam_buf = create_shared_buf(&tw, cid, 4096u);
  test_buf_t out_buf = create_shared_buf(&tw, cid, 512u * 512u * sizeof(uint32_t));
  for (int gi = 0; gi < 2; gi++) {
    uint32_t dim = grids[gi];
    camera_params_t cam = {.width = dim, .height = dim, .origin_z = -2.0f, .fov_scale = 2.0f};
    memcpy(tw.shm + cam_buf.shm_off, &cam, sizeof(cam));

    cmd_stream_t cs = {0};
    cs_hdr(&cs, KMTL_CMD_BEGIN_COMPUTE, 0);
    struct kmtl_cmd_set_pipeline sp = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(sp)}, pso_cam};
    cs_push(&cs, &sp, sizeof(sp));
    struct kmtl_cmd_set_accel_struct sa = {{KMTL_CMD_SET_COMPUTE_ACCEL_STRUCT, 0, sizeof(sa)},
                                           0u, 0u, tlas};
    cs_push(&cs, &sa, sizeof(sa));
    struct kmtl_cmd_set_buffer sb1 = {{KMTL_CMD_SET_BUFFER, 0, sizeof(sb1)}, 1u, 0u, cam_buf.handle, 0u};
    cs_push(&cs, &sb1, sizeof(sb1));
    struct kmtl_cmd_set_buffer sb2 = {{KMTL_CMD_SET_BUFFER, 0, sizeof(sb2)}, 2u, 0u, out_buf.handle, 0u};
    cs_push(&cs, &sb2, sizeof(sb2));
    struct kmtl_cmd_dispatch dp = {
        {KMTL_CMD_DISPATCH_THREADS, 0, sizeof(dp)}, dim, dim, 1u, 8u, 8u, 1u};
    cs_push(&cs, &dp, sizeof(dp));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);

    for (int w = 0; w < 5; w++) {
      rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, cs.buf,
             (uint32_t)cs.len, NULL, 0);
    }

    const int iters = 25;
    double times_ms[25];
    for (int it = 0; it < iters; it++) {
      double t0 = now_sec();
      rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, cs.buf,
             (uint32_t)cs.len, NULL, 0);
      double t1 = now_sec();
      times_ms[it] = (t1 - t0) * 1000.0;
    }
    free(cs.buf);

    /* Verify non-trivial hit distribution across both instances. */
    const uint32_t *pix = (const uint32_t *)(tw.shm + out_buf.shm_off);
    uint32_t hits0 = 0, hits1 = 0, total = dim * dim;
    for (uint32_t i = 0; i < total; i++) {
      if (pix[i] & 1u) {
        uint32_t iid = (pix[i] >> 8) & 0xFFu;
        if (iid == 0u) hits0++;
        else if (iid == 1u) hits1++;
      }
    }
    assert(hits0 > 0 && hits1 > 0 && (hits0 + hits1) < total);

    qsort(times_ms, (size_t)iters, sizeof(double), cmp_double);
    double p50_ms = times_ms[iters / 2];
    double p99_ms = times_ms[iters - 1];
    double mrays_s = ((double)total / 1e6) / (p50_ms / 1000.0);
    printf("vk_raytracing_test: bench %ux%u (%u rays, hits=%u [i0=%u i1=%u]): "
           "p50=%.3f ms p99=%.3f ms => %.2f MRays/s\n",
           dim, dim, total, hits0 + hits1, hits0, hits1, p50_ms, p99_ms, mrays_s);
  }

  /* Cleanup all resources cleanly. */
  rpc_ok(&tw, KMTL_OP_DESTROY_BUFFER, cid, out_buf.handle, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&tw, KMTL_OP_DESTROY_BUFFER, cid, cam_buf.handle, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&tw, KMTL_OP_DESTROY_BUFFER, cid, hit_buf.handle, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&tw, KMTL_OP_DESTROY_BUFFER, cid, ray_buf.handle, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&tw, KMTL_OP_DESTROY_BUFFER, cid, ibuf.handle, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&tw, KMTL_OP_DESTROY_BUFFER, cid, scratch.handle, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&tw, KMTL_OP_DESTROY_BUFFER, cid, vbuf.handle, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&tw, KMTL_OP_DESTROY_ACCEL_STRUCT, cid, tlas, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&tw, KMTL_OP_DESTROY_ACCEL_STRUCT, cid, blas, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&tw, KMTL_OP_DESTROY_PIPELINE, cid, pso_cam, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&tw, KMTL_OP_DESTROY_PIPELINE, cid, pso_iq, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&tw, KMTL_OP_DESTROY_PIPELINE, cid, pso_any, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&tw, KMTL_OP_DESTROY_PIPELINE, cid, pso_prim, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&tw, KMTL_OP_DESTROY_PIPELINE, cid, pso_inst, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&tw, KMTL_OP_DESTROY_LIBRARY, cid, lib, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&tw, KMTL_OP_DESTROY_QUEUE, cid, q, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);

  shutdown_worker_check_validation(&tw, "hw-raytracing-e2e");
}

int main(int argc, char **argv) {
  test_rt_validation_and_translation();
  const char *metallib_path =
      (argc > 1) ? argv[1] : "../../../air2/crates/air2-naga/tests/fixtures/real_metal40_raytracing.metallib";
  run_e2e_raytracing(metallib_path);
  printf("vk_raytracing_test: ALL TESTS PASSED\n");
  return 0;
}
