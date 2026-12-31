/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * End-to-end test suite verifying data-plane uncapping, FD-streamed KMST
 * checkpoint/restore, chunked large texture streaming (>128 MiB), dynamic
 * >4 in-flight CBs, >256 touched buffers, >16 PSO specs, >256 clients,
 * >64 queues completion-slot bounds safety, chained VkDescriptorPool (>2048),
 * single monotonic --gpu-drain-timeout EBUSY semantics, and control-plane quotas.
 */
#define _GNU_SOURCE
#include "kmtl_proto.h"
#include "kmtl_chunk_hash.h"
#include "vk_kmst.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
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
#define KMTL_FRAME_VMM_RESET 1u
#define KMTL_FRAME_CHECKPOINT 3u
#define KMTL_FRAME_RESTORE 4u
#define KMTL_FRAME_CHECKPOINT_FD 5u
#define KMTL_FRAME_RESTORE_FD 6u
#define KMTL_FN_TYPE_KERNEL 3u
#ifndef KMTL_OP_WRITE_BUFFER
#define KMTL_OP_WRITE_BUFFER 12u
#endif
#ifndef KMTL_OP_READ_BUFFER
#define KMTL_OP_READ_BUFFER 13u
#endif
#ifndef KMTL_OP_DIFF_BUFFER
#define KMTL_OP_DIFF_BUFFER 14u
#define KMTL_BUF_HASH_CHUNK_BYTES (64u * 1024u)
#define KMTL_BUF_DIFF_MAX_CHUNKS (1024u * 1024u)
struct kmtl_buf_diff_req {
  uint64_t offset;
  uint64_t length;
  uint32_t chunk_bytes;
  uint32_t chunk_count;
  uint64_t known_write_gen;
};
#endif

static uint64_t now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static bool write_all(int fd, const void *buf, size_t n) {
  const uint8_t *p = (const uint8_t *)buf;
  size_t done = 0;
  while (done < n) {
    ssize_t w = write(fd, p + done, n - done);
    if (w < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    done += (size_t)w;
  }
  return true;
}

static bool read_all(int fd, void *buf, size_t n) {
  uint8_t *p = (uint8_t *)buf;
  size_t done = 0;
  while (done < n) {
    ssize_t r = read(fd, p + done, n - done);
    if (r < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (r == 0) return false;
    done += (size_t)r;
  }
  return true;
}

static bool send_hdr_with_fds(int sock, const void *hdr, size_t hdr_len, const int *fds, size_t nfds) {
  if (nfds == 0) return write_all(sock, hdr, hdr_len);
  struct iovec iov = {.iov_base = (void *)hdr, .iov_len = hdr_len};
  size_t cspace = CMSG_SPACE(sizeof(int) * nfds);
  uint8_t *cbuf = calloc(1, cspace);
  assert(cbuf != NULL);
  struct msghdr msg;
  memset(&msg, 0, sizeof(msg));
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cbuf;
  msg.msg_controllen = cspace;
  struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
  cmsg->cmsg_level = SOL_SOCKET;
  cmsg->cmsg_type = SCM_RIGHTS;
  cmsg->cmsg_len = CMSG_LEN(sizeof(int) * nfds);
  memcpy(CMSG_DATA(cmsg), fds, sizeof(int) * nfds);
  ssize_t s = -1;
  do {
    s = sendmsg(sock, &msg, MSG_NOSIGNAL);
  } while (s < 0 && errno == EINTR);
  free(cbuf);
  if (s <= 0) return false;
  if ((size_t)s < hdr_len) {
    return write_all(sock, (const uint8_t *)hdr + s, hdr_len - (size_t)s);
  }
  return true;
}

static const uint8_t k_uncap_kmst_key[KMST_SHA256_LEN] = {
    0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
    0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
    0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78,
    0x89, 0x9a, 0xab, 0xbc, 0xcd, 0xde, 0xef, 0xf0,
};
static const char *k_uncap_kmst_key_hex =
    "102132435465768798a9bacbdcedfe0f0112233445566778899aabbccddeeff0";

typedef struct {
  pid_t pid;
  int sock;
  int shm_fd;
  uint8_t *shm;
  uint64_t shm_size;
} test_worker_t;

static void start_worker_ex(test_worker_t *tw,
                            const char *worker_bin,
                            uint64_t shm_size,
                            int existing_shm_fd,
                            const char *const *extra_args,
                            size_t n_extra) {
  memset(tw, 0, sizeof(*tw));
  int sv[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  if (existing_shm_fd >= 0) {
    tw->shm_fd = dup(existing_shm_fd);
    assert(tw->shm_fd >= 0);
  } else {
    tw->shm_fd = memfd_create("vk-uncap-shm", MFD_ALLOW_SEALING);
    assert(tw->shm_fd >= 0);
    assert(ftruncate(tw->shm_fd, (off_t)shm_size) == 0);
    assert(fcntl(tw->shm_fd, F_ADD_SEALS, F_SEAL_SHRINK) == 0);
  }
  tw->shm_size = shm_size;
  tw->shm = mmap(NULL, (size_t)shm_size, PROT_READ | PROT_WRITE, MAP_SHARED, tw->shm_fd, 0);
  assert(tw->shm != MAP_FAILED);

  pid_t pid = fork();
  assert(pid >= 0);
  if (pid == 0) {
    close(sv[0]);
    char sfd_s[32], mfd_s[32], msz_s[64];
    snprintf(sfd_s, sizeof(sfd_s), "%d", sv[1]);
    snprintf(mfd_s, sizeof(mfd_s), "%d", tw->shm_fd);
    snprintf(msz_s, sizeof(msz_s), "%llu", (unsigned long long)shm_size);
    const char **argv = calloc(8u + n_extra, sizeof(*argv));
    assert(argv != NULL);
    size_t k = 0;
    argv[k++] = worker_bin;
    argv[k++] = "--sock-fd";
    argv[k++] = sfd_s;
    argv[k++] = "--shm-fd";
    argv[k++] = mfd_s;
    argv[k++] = "--shm-bytes";
    argv[k++] = msz_s;
    for (size_t i = 0; i < n_extra; i++) argv[k++] = extra_args[i];
    argv[k] = NULL;
    setenv("KIDO_KMST_HMAC_KEY", k_uncap_kmst_key_hex, 1);
    execv(worker_bin, (char *const *)argv);
    perror("execv kido-vk-worker");
    _exit(127);
  }
  close(sv[1]);
  tw->pid = pid;
  tw->sock = sv[0];
}

static void stop_worker(test_worker_t *tw) {
  if (tw->sock >= 0) close(tw->sock);
  int st = 0;
  if (tw->pid > 0) waitpid(tw->pid, &st, 0);
  if (tw->shm && tw->shm != MAP_FAILED) munmap(tw->shm, (size_t)tw->shm_size);
  if (tw->shm_fd >= 0) close(tw->shm_fd);
  memset(tw, 0, sizeof(*tw));
  tw->sock = -1;
  tw->shm_fd = -1;
}

static struct kmtl_resp_hdr send_frame_raw(test_worker_t *tw,
                                           uint8_t frame_kind,
                                           uint32_t opcode,
                                           uint32_t cid,
                                           uint64_t handle,
                                           uint64_t arg0,
                                           uint64_t arg1,
                                           const void *in_buf,
                                           uint32_t in_len,
                                           void *out_buf,
                                           uint32_t out_cap,
                                           const int *fds,
                                           size_t nfds) {
  struct kmtl_req_hdr req = {
      .magic = KMTL_MAGIC,
      .version = KMTL_PROTO_VERSION,
      .opcode = opcode,
      .client_id = cid,
      .handle = handle,
      .arg0 = arg0,
      .arg1 = arg1,
  };
  uint8_t fh[1 + sizeof(req) + 8];
  fh[0] = frame_kind;
  memcpy(fh + 1, &req, sizeof(req));
  memcpy(fh + 1 + sizeof(req), &in_len, 4);
  memcpy(fh + 1 + sizeof(req) + 4, &out_cap, 4);
  assert(send_hdr_with_fds(tw->sock, fh, sizeof(fh), fds, nfds));
  if (in_len > 0) assert(write_all(tw->sock, in_buf, in_len));

  struct kmtl_resp_hdr resp;
  assert(read_all(tw->sock, &resp, sizeof(resp)));
  if (resp.extra_len > 0) {
    if (out_buf && resp.extra_len <= out_cap) {
      assert(read_all(tw->sock, out_buf, resp.extra_len));
    } else {
      uint8_t *discard = malloc(resp.extra_len);
      assert(discard != NULL);
      assert(read_all(tw->sock, discard, resp.extra_len));
      if (out_buf && out_cap > 0) {
        size_t cp = (resp.extra_len < out_cap) ? resp.extra_len : out_cap;
        memcpy(out_buf, discard, cp);
      }
      free(discard);
    }
  }
  return resp;
}

static struct kmtl_resp_hdr rpc_call(test_worker_t *tw,
                                     uint32_t opcode,
                                     uint32_t cid,
                                     uint64_t handle,
                                     uint64_t arg0,
                                     uint64_t arg1,
                                     const void *in_buf,
                                     uint32_t in_len,
                                     void *out_buf,
                                     uint32_t out_cap) {
  return send_frame_raw(tw, KMTL_FRAME_GUEST_RPC, opcode, cid, handle, arg0, arg1, in_buf, in_len,
                        out_buf, out_cap, NULL, 0);
}

static struct kmtl_resp_hdr rpc_ok(test_worker_t *tw,
                                   uint32_t opcode,
                                   uint32_t cid,
                                   uint64_t handle,
                                   uint64_t arg0,
                                   uint64_t arg1,
                                   const void *in_buf,
                                   uint32_t in_len,
                                   void *out_buf,
                                   uint32_t out_cap) {
  char err[512] = {0};
  struct kmtl_resp_hdr r = rpc_call(tw, opcode, cid, handle, arg0, arg1, in_buf, in_len,
                                    out_buf ? out_buf : err, out_buf ? out_cap : (uint32_t)(sizeof(err) - 1));
  if (r.status != KMTL_OK) {
    fprintf(stderr, "RPC op=%u failed status=%d msg=%s\n", opcode, r.status, out_buf ? "" : err);
    abort();
  }
  return r;
}

typedef struct {
  uint8_t *buf;
  size_t len;
  size_t cap;
} cs_t;

static void cs_push(cs_t *cs, const void *data, size_t n) {
  if (cs->len + n > cs->cap) {
    size_t ncap = cs->cap ? cs->cap * 2u : 4096u;
    while (ncap < cs->len + n) ncap *= 2u;
    cs->buf = realloc(cs->buf, ncap);
    assert(cs->buf != NULL);
    cs->cap = ncap;
  }
  memcpy(cs->buf + cs->len, data, n);
  cs->len += n;
}

static void cs_hdr(cs_t *cs, uint16_t op, uint16_t flags) {
  struct kmtl_cmd_hdr h = {.op = op, .flags = flags, .size = sizeof(h)};
  cs_push(cs, &h, sizeof(h));
}

/* Compile GLSL compute shader to SPIR-V using glslangValidator. */
static uint8_t *compile_glsl_comp(const char *glsl, size_t *out_len) {
  char tmpl[] = "/tmp/vk-uncap-spv-XXXXXX";
  char *dir = mkdtemp(tmpl);
  assert(dir != NULL);
  char in_path[256], out_path[256];
  snprintf(in_path, sizeof(in_path), "%s/sh.comp", dir);
  snprintf(out_path, sizeof(out_path), "%s/sh.spv", dir);

  int fd = open(in_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  assert(fd >= 0);
  assert(write_all(fd, glsl, strlen(glsl)));
  close(fd);

  char cmd[700];
  snprintf(cmd, sizeof(cmd), "glslangValidator -V --target-env vulkan1.3 -S comp -o '%s' '%s' >/dev/null",
           out_path, in_path);
  int rc = system(cmd);
  assert(rc == 0);

  int sfd = open(out_path, O_RDONLY);
  assert(sfd >= 0);
  struct stat st;
  assert(fstat(sfd, &st) == 0 && st.st_size >= 20);
  uint8_t *bytes = malloc((size_t)st.st_size);
  assert(bytes != NULL);
  assert(read_all(sfd, bytes, (size_t)st.st_size));
  close(sfd);
  unlink(in_path);
  unlink(out_path);
  rmdir(dir);
  *out_len = (size_t)st.st_size;
  return bytes;
}

/* Build a minimal valid KMST v1 checkpoint file containing 1 client, 1 queue, and 1 compute PSO
   backed by pre-compiled SPIR-V (injected via KMST_SEC_VK_SPIRV + KMTL_FRAME_RESTORE_FD). */
static int build_spirv_seed_kmst_fd(uint32_t cid,
                                    uint64_t q_handle,
                                    uint64_t pso_handle,
                                    uint32_t binding_mask,
                                    const uint8_t *spv,
                                    size_t spv_len,
                                    uint64_t shm_size,
                                    uint64_t *out_bytes) {
  uint8_t lib_sha[KMST_SHA256_LEN];
  uint8_t fn_sha[KMST_SHA256_LEN];
  uint8_t spv_sha[KMST_SHA256_LEN];
  const char *dummy_src = "kernel void k(){}";
  kmst_sha256_tagged(KMST_LIB_SOURCE, dummy_src, strlen(dummy_src), lib_sha);
  kmst_sha256_ctx_t fctx;
  uint32_t ftag = 0x10u;
  kmst_sha256_init(&fctx);
  kmst_sha256_update(&fctx, &ftag, sizeof(ftag));
  kmst_sha256_update(&fctx, lib_sha, KMST_SHA256_LEN);
  kmst_sha256_final(&fctx, fn_sha);
  kmst_compute_spirv_mac(k_uncap_kmst_key, fn_sha, KMTL_FN_TYPE_KERNEL, 0u,
                         binding_mask, 0u, spv, spv_len, spv_sha);

  kmst_buf_t out, sec;
  kmst_buf_init(&out);
  kmst_buf_init(&sec);

  kmst_header_t hdr;
  memset(&hdr, 0, sizeof(hdr));
  hdr.magic = KMST_MAGIC;
  hdr.version = KMST_VERSION;
  hdr.host_page_size = 16384u;
  hdr.shm_limit_bytes = shm_size;
  hdr.next_handle = 100u;
  assert(kmst_w_bytes(&out, &hdr, sizeof(hdr)));
  uint32_t sc = 0;

  /* KMST_SEC_CLIENTS */
  sec.len = 0;
  assert(kmst_w_u32(&sec, cid) && kmst_w_u32(&sec, 0u) && kmst_w_u32(&sec, 1u) &&
         kmst_w_u32(&sec, 2u) && kmst_w_u64(&sec, 0u));
  assert(kmst_append_sec(&out, KMST_SEC_CLIENTS, 1u, &sec, &sc));

  /* KMST_SEC_VK_SPIRV */
  sec.len = 0;
  assert(kmst_w_bytes(&sec, fn_sha, KMST_SHA256_LEN) &&
         kmst_w_bytes(&sec, spv_sha, KMST_SHA256_LEN) &&
         kmst_w_u32(&sec, KMTL_FN_TYPE_KERNEL) &&
         kmst_w_u8(&sec, 0u) &&
         kmst_w_u32(&sec, binding_mask) &&
         kmst_w_u32(&sec, 0u) &&
         kmst_w_u64(&sec, (uint64_t)spv_len) &&
         kmst_w_bytes(&sec, spv, spv_len));
  assert(kmst_append_sec(&out, KMST_SEC_VK_SPIRV, 1u, &sec, &sc));

  /* KMST_SEC_FN_SPECS */
  sec.len = 0;
  assert(kmst_w_bytes(&sec, fn_sha, KMST_SHA256_LEN) &&
         kmst_w_bytes(&sec, lib_sha, KMST_SHA256_LEN) &&
         kmst_w_str(&sec, "k") &&
         kmst_w_u64(&sec, 0ULL));
  assert(kmst_append_sec(&out, KMST_SEC_FN_SPECS, 1u, &sec, &sc));

  /* KMST_SEC_COMPUTE_PSOS */
  sec.len = 0;
  assert(kmst_w_u64(&sec, pso_handle) &&
         kmst_w_u32(&sec, cid) &&
         kmst_w_bytes(&sec, fn_sha, KMST_SHA256_LEN) &&
         kmst_w_u64(&sec, 256ULL) &&
         kmst_w_u64(&sec, 0ULL) &&
         kmst_w_str(&sec, "k"));
  assert(kmst_append_sec(&out, KMST_SEC_COMPUTE_PSOS, 1u, &sec, &sc));

  /* KMST_SEC_QUEUES */
  sec.len = 0;
  uint8_t zero_timings[64 * 24] = {0};
  assert(kmst_w_u64(&sec, q_handle) &&
         kmst_w_u32(&sec, cid) &&
         kmst_w_u32(&sec, 0u) &&
         kmst_w_u32(&sec, 0u) &&
         kmst_w_u64(&sec, 0ULL) &&
         kmst_w_u64(&sec, 0ULL) &&
         kmst_w_u64(&sec, 0ULL) &&
         kmst_w_u64(&sec, 0ULL) &&
         kmst_w_u64(&sec, 0ULL) &&
         kmst_w_bytes(&sec, zero_timings, sizeof(zero_timings)) &&
         kmst_w_u32(&sec, 0u));
  assert(kmst_append_sec(&out, KMST_SEC_QUEUES, 1u, &sec, &sc));

  hdr.section_count = sc;
  memcpy(out.data, &hdr, sizeof(hdr));

  int fd = memfd_create("vk-uncap-seed", MFD_CLOEXEC);
  assert(fd >= 0);
  assert(write_all(fd, out.data, out.len));
  *out_bytes = (uint64_t)out.len;
  kmst_buf_free(&sec);
  kmst_buf_free(&out);
  return fd;
}

static uint64_t create_buf(test_worker_t *tw, uint32_t cid, uint64_t bytes, uint64_t *out_off) {
  struct kmtl_resp_hdr r = rpc_ok(tw, KMTL_OP_CREATE_BUFFER, cid, 0, bytes, 0, NULL, 0, NULL, 0);
  if (out_off) *out_off = r.arg0;
  return r.handle;
}

static uint64_t create_tex_2d(test_worker_t *tw, uint32_t cid, uint32_t fmt, uint32_t w, uint32_t h) {
  struct kmtl_texture_desc td;
  memset(&td, 0, sizeof(td));
  td.texture_type = 2u; /* 2D */
  td.pixel_format = fmt;
  td.width = w;
  td.height = h;
  td.depth = 1u;
  td.mipmap_level_count = 1u;
  td.sample_count = 1u;
  td.array_length = 1u;
  td.storage_mode = KMTL_STORAGE_MODE_SHARED;
  td.usage = 0x1u | 0x4u;
  return rpc_ok(tw, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &td, sizeof(td), NULL, 0).handle;
}

static void tex_replace_band(test_worker_t *tw,
                             uint32_t cid,
                             uint64_t tex,
                             uint32_t y,
                             uint32_t w,
                             uint32_t h,
                             uint32_t bpp,
                             const uint8_t *pixels) {
  uint64_t bpr = (uint64_t)w * bpp;
  uint64_t dlen = bpr * h;
  struct kmtl_tex_region_req rr;
  memset(&rr, 0, sizeof(rr));
  rr.x = 0;
  rr.y = y;
  rr.z = 0;
  rr.width = w;
  rr.height = h;
  rr.depth = 1;
  rr.bytes_per_row = bpr;
  rr.bytes_per_image = dlen;
  rr.data_len = dlen;
  size_t plen = sizeof(rr) + (size_t)dlen;
  uint8_t *buf = malloc(plen);
  assert(buf != NULL);
  memcpy(buf, &rr, sizeof(rr));
  memcpy(buf + sizeof(rr), pixels, (size_t)dlen);
  rpc_ok(tw, KMTL_OP_TEXTURE_REPLACE_REGION, cid, tex, 0, 0, buf, (uint32_t)plen, NULL, 0);
  free(buf);
}

static void tex_get_band(test_worker_t *tw,
                         uint32_t cid,
                         uint64_t tex,
                         uint32_t y,
                         uint32_t w,
                         uint32_t h,
                         uint32_t bpp,
                         uint8_t *out_pixels) {
  uint64_t bpr = (uint64_t)w * bpp;
  uint64_t dlen = bpr * h;
  struct kmtl_tex_region_req rr;
  memset(&rr, 0, sizeof(rr));
  rr.x = 0;
  rr.y = y;
  rr.z = 0;
  rr.width = w;
  rr.height = h;
  rr.depth = 1;
  rr.bytes_per_row = bpr;
  rr.bytes_per_image = dlen;
  rr.data_len = dlen;
  rpc_ok(tw, KMTL_OP_TEXTURE_GET_BYTES, cid, tex, 0, 0, &rr, sizeof(rr), out_pixels, (uint32_t)dlen);
}

/* Test 1: >256 dynamic clients, >64 queues completion-slot safety, configurable quotas. */
static void test_clients_queues_and_quotas(const char *worker_bin) {
  test_worker_t tw;
  start_worker_ex(&tw, worker_bin, 64ULL << 20, -1, NULL, 0);

  for (uint32_t c = 1; c <= 300u; c++) {
    rpc_ok(&tw, KMTL_OP_CLIENT_OPEN, c, 0, 0, 0, NULL, 0, NULL, 0);
  }
  /* Allocate completion page on client 1 and create 80 queues (> 64 KMTL_MAX_COMPLETION_SLOTS). */
  struct kmtl_resp_hdr cp = rpc_ok(&tw, KMTL_OP_GET_COMPLETION_PAGE, 1u, 0, 0, 0, NULL, 0, NULL, 0);
  uint32_t max_slots = (uint32_t)cp.handle;
  assert(max_slots > 0 && max_slots <= KMTL_MAX_COMPLETION_SLOTS);

  uint64_t qhandles[80] = {0};
  uint64_t seen_mask = 0;
  for (uint32_t i = 0; i < 80u; i++) {
    struct kmtl_resp_hdr qr = rpc_ok(&tw, KMTL_OP_CREATE_QUEUE, 1u, 0, 0, 0, NULL, 0, NULL, 0);
    qhandles[i] = qr.handle;
    if (i < max_slots) {
      assert(qr.arg0 >= 1u && qr.arg0 <= max_slots);
      uint64_t bit = 1ULL << (qr.arg0 - 1u);
      assert((seen_mask & bit) == 0);
      seen_mask |= bit;
    } else {
      assert(qr.arg0 == 0u && qr.arg1 == 0u);
    }
  }
  /* Submit an empty CB on queue 75 (beyond 64 completion slots) and wait cleanly. */
  rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, 1u, qhandles[75], KMTL_COMMIT_WAIT_COMPLETED, 0, NULL, 0, NULL, 0);
  for (uint32_t i = 0; i < 80u; i++) {
    rpc_ok(&tw, KMTL_OP_DESTROY_QUEUE, 1u, qhandles[i], 0, 0, NULL, 0, NULL, 0);
  }
  for (uint32_t c = 1; c <= 300u; c++) {
    rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, c, 0, 0, 0, NULL, 0, NULL, 0);
  }
  stop_worker(&tw);

  /* Verify control-plane quotas (--max-clients, --max-queues-per-client, --max-shm-bytes). */
  const char *qargs[] = {"--max-clients=3", "--max-queues-per-client", "2", "--max-shm-bytes", "67108864"};
  start_worker_ex(&tw, worker_bin, 64ULL << 20, -1, qargs, 5);
  for (uint32_t c = 1; c <= 3u; c++) {
    rpc_ok(&tw, KMTL_OP_CLIENT_OPEN, c, 0, 0, 0, NULL, 0, NULL, 0);
  }
  struct kmtl_resp_hdr r4 = rpc_call(&tw, KMTL_OP_CLIENT_OPEN, 4u, 0, 0, 0, NULL, 0, NULL, 0);
  assert(r4.status == KMTL_ERR_NOMEM);
  rpc_ok(&tw, KMTL_OP_CREATE_QUEUE, 1u, 0, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&tw, KMTL_OP_CREATE_QUEUE, 1u, 0, 0, 0, NULL, 0, NULL, 0);
  struct kmtl_resp_hdr q3 = rpc_call(&tw, KMTL_OP_CREATE_QUEUE, 1u, 0, 0, 0, NULL, 0, NULL, 0);
  assert(q3.status == KMTL_ERR_NOMEM);
  stop_worker(&tw);

  /* Verify --max-shm-bytes rejects oversized shm_bytes cleanly with exit code 2. */
  int sp[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
  int mfd = memfd_create("vk-uncap-shm-cap", 0);
  assert(mfd >= 0 && ftruncate(mfd, (off_t)(128ULL << 20)) == 0);
  pid_t pid = fork();
  assert(pid >= 0);
  if (pid == 0) {
    close(sp[0]);
    char sfd[16], shfd[16], shsz[32];
    snprintf(sfd, sizeof(sfd), "%d", sp[1]);
    snprintf(shfd, sizeof(shfd), "%d", mfd);
    snprintf(shsz, sizeof(shsz), "%llu", (unsigned long long)(128ULL << 20));
    execl(worker_bin, worker_bin, "--sock-fd", sfd, "--shm-fd", shfd, "--shm-bytes", shsz,
          "--max-shm-bytes", "67108864", (char *)NULL);
    _exit(127);
  }
  close(sp[1]);
  close(sp[0]);
  close(mfd);
  int st = 0;
  assert(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 2);

  /* Verify strict CLI parsing rejects non-numeric fd and leading-space numeric flags with exit 2. */
  for (int tc = 0; tc < 2; tc++) {
    pid_t bpid = fork();
    assert(bpid >= 0);
    if (bpid == 0) {
      if (tc == 0) {
        execl(worker_bin, worker_bin, "--sock-fd", "abc", "--shm-fd", "3", "--shm-bytes", "67108864", (char *)NULL);
      } else {
        execl(worker_bin, worker_bin, "--sock-fd", "3", "--shm-fd", "4", "--shm-bytes", "67108864",
              "--max-clients", " 3", (char *)NULL);
      }
      _exit(127);
    }
    int bst = 0;
    assert(waitpid(bpid, &bst, 0) == bpid && WIFEXITED(bst) && WEXITSTATUS(bst) == 2);
  }

  printf("vk_uncap_test: Test 1 (>256 clients, >64 queues comp-slot safety, CLI quotas) PASS\n");
}

/* Test 2, 3, 4, 5: Dynamic >4 in-flight CBs, >256 touched buffers, >16 PSO specs, >2048 chained desc sets. */
static void test_compute_uncapping(const char *worker_bin, bool is_small_gpu) {
  /* Compute shader writing workgroup size + accumulating count into buffer 0.
     AIR2_LOCAL_SIZE_ID_BASE = 65536 (x=65536, y=65537, z=65538). */
  const char *glsl_add =
      "#version 450\n"
      "layout(local_size_x_id = 65536, local_size_y_id = 65537, local_size_z_id = 65538) in;\n"
      "layout(set = 0, binding = 0) buffer OutBuf { uint data[]; } out_buf;\n"
      "void main() {\n"
      "  if (gl_GlobalInvocationID.x == 0u) {\n"
      "    out_buf.data[0] += 1u;\n"
      "    out_buf.data[1] = gl_WorkGroupSize.x;\n"
      "  }\n"
      "}\n";
  size_t spv_len = 0;
  uint8_t *spv = compile_glsl_comp(glsl_add, &spv_len);

  const uint64_t shm_size = 64ULL << 20;
  test_worker_t tw;
  start_worker_ex(&tw, worker_bin, shm_size, -1, NULL, 0);

  uint64_t seed_bytes = 0;
  int seed_fd = build_spirv_seed_kmst_fd(1u, 10u, 20u, 1u /* binding 0 */, spv, spv_len, shm_size, &seed_bytes);
  struct kmtl_resp_hdr rst = send_frame_raw(&tw, KMTL_FRAME_RESTORE_FD, 0, 0, 0, UINT64_MAX, seed_bytes,
                                            NULL, 0, NULL, 0, &seed_fd, 1);
  close(seed_fd);
  assert(rst.status == KMTL_OK && rst.arg1 == 1u /* 1 SPIR-V cache hit */);

  /* Test 2: 16 async in-flight command buffers simultaneously (> 4 old cap). */
  uint64_t bufs16[16], offs16[16];
  uint64_t last_seq = 0;
  for (uint32_t i = 0; i < 16u; i++) {
    bufs16[i] = create_buf(&tw, 1u, 16384u, &offs16[i]);
    cs_t cs = {0};
    cs_hdr(&cs, KMTL_CMD_BEGIN_COMPUTE, 0);
    struct kmtl_cmd_set_pipeline sp = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(sp)}, 20u};
    cs_push(&cs, &sp, sizeof(sp));
    struct kmtl_cmd_set_buffer sb = {
        .hdr = {KMTL_CMD_SET_BUFFER, 0, sizeof(sb)},
        .index = 0u,
        .buf_handle = bufs16[i],
        .offset = 0u,
    };
    cs_push(&cs, &sb, sizeof(sb));
    struct kmtl_cmd_dispatch dp = {{KMTL_CMD_DISPATCH_THREADGROUPS, 0, sizeof(dp)}, 1, 1, 1, i + 1u, 1, 1};
    cs_push(&cs, &dp, sizeof(dp));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
    struct kmtl_resp_hdr cr = rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, 1u, 10u, 0, 0,
                                     cs.buf, (uint32_t)cs.len, NULL, 0);
    last_seq = cr.arg0;
    free(cs.buf);
  }
  rpc_ok(&tw, KMTL_OP_WAIT_QUEUE, 1u, 10u, last_seq, 0, NULL, 0, NULL, 0);
  for (uint32_t i = 0; i < 16u; i++) {
    uint32_t out0 = 0, out1 = 0;
    memcpy(&out0, tw.shm + offs16[i], 4);
    memcpy(&out1, tw.shm + offs16[i] + 4, 4);
    assert(out0 == 1u && out1 == i + 1u);
    rpc_ok(&tw, KMTL_OP_DESTROY_BUFFER, 1u, bufs16[i], 0, 0, NULL, 0, NULL, 0);
  }
  printf("vk_uncap_test: Test 2 (16 simultaneous async in-flight CBs > old 4 cap) PASS\n");

  /* Test 3: 320 distinct buffers touched in ONE command buffer (> 256 old KMTL_MAX_TOUCHED_BUFS). */
  uint64_t bufs320[320], offs320[320];
  cs_t cs_touch = {0};
  cs_hdr(&cs_touch, KMTL_CMD_BEGIN_BLIT, 0);
  for (uint32_t i = 0; i < 320u; i++) {
    bufs320[i] = create_buf(&tw, 1u, 16384u, &offs320[i]);
    struct kmtl_cmd_blit_fill bf = {
        .hdr = {KMTL_CMD_BLIT_FILL_BUFFER, 0, sizeof(bf)},
        .dst_handle = bufs320[i],
        .offset = 0,
        .size = 64u,
        .value = (uint8_t)((i % 251u) + 1u),
    };
    cs_push(&cs_touch, &bf, sizeof(bf));
  }
  cs_hdr(&cs_touch, KMTL_CMD_END_ENCODER, 0);
  rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, 1u, 10u, KMTL_COMMIT_WAIT_COMPLETED, 0,
         cs_touch.buf, (uint32_t)cs_touch.len, NULL, 0);
  free(cs_touch.buf);
  for (uint32_t i = 0; i < 320u; i++) {
    uint8_t want = (uint8_t)((i % 251u) + 1u);
    assert(tw.shm[offs320[i]] == want && tw.shm[offs320[i] + 63u] == want);
    rpc_ok(&tw, KMTL_OP_DESTROY_BUFFER, 1u, bufs320[i], 0, 0, NULL, 0, NULL, 0);
  }
  printf("vk_uncap_test: Test 3 (320 distinct touched buffers in 1 CB > old 256 cap) PASS\n");

  /* Test 4: 24 distinct PSO threadgroup specializations (> 16 old KMTL_MAX_PSO_SPECS). */
  uint64_t bufs24[24], offs24[24];
  cs_t cs_specs = {0};
  cs_hdr(&cs_specs, KMTL_CMD_BEGIN_COMPUTE, 0);
  struct kmtl_cmd_set_pipeline sp24 = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(sp24)}, 20u};
  cs_push(&cs_specs, &sp24, sizeof(sp24));
  for (uint32_t i = 0; i < 24u; i++) {
    bufs24[i] = create_buf(&tw, 1u, 16384u, &offs24[i]);
    struct kmtl_cmd_set_buffer sb = {
        .hdr = {KMTL_CMD_SET_BUFFER, 0, sizeof(sb)},
        .index = 0u,
        .buf_handle = bufs24[i],
        .offset = 0u,
    };
    cs_push(&cs_specs, &sb, sizeof(sb));
    struct kmtl_cmd_dispatch dp = {{KMTL_CMD_DISPATCH_THREADGROUPS, 0, sizeof(dp)}, 1, 1, 1, i + 1u, 1, 1};
    cs_push(&cs_specs, &dp, sizeof(dp));
  }
  cs_hdr(&cs_specs, KMTL_CMD_END_ENCODER, 0);
  rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, 1u, 10u, KMTL_COMMIT_WAIT_COMPLETED, 0,
         cs_specs.buf, (uint32_t)cs_specs.len, NULL, 0);
  /* Run a second time to verify all 24 specs hit cache without eviction. */
  rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, 1u, 10u, KMTL_COMMIT_WAIT_COMPLETED, 0,
         cs_specs.buf, (uint32_t)cs_specs.len, NULL, 0);
  free(cs_specs.buf);
  for (uint32_t i = 0; i < 24u; i++) {
    uint32_t cnt = 0, wg = 0;
    memcpy(&cnt, tw.shm + offs24[i], 4);
    memcpy(&wg, tw.shm + offs24[i] + 4, 4);
    assert(cnt == 2u && wg == i + 1u);
    rpc_ok(&tw, KMTL_OP_DESTROY_BUFFER, 1u, bufs24[i], 0, 0, NULL, 0, NULL, 0);
  }
  printf("vk_uncap_test: Test 4 (24 distinct PSO TG specs > old 16 cap, 0 eviction) PASS\n");

  /* Test 5: 2,200 compute dispatches in ONE CB (> 2048 VK_POOL_MAX_SETS, > 256 old chunk split). */
  uint64_t acc_off = 0;
  uint64_t acc_buf = create_buf(&tw, 1u, 16384u, &acc_off);
  const uint32_t n_dispatches = is_small_gpu ? 200u : 2200u;
  cs_t cs_many = {0};
  cs_hdr(&cs_many, KMTL_CMD_BEGIN_COMPUTE, 0);
  struct kmtl_cmd_set_pipeline spm = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(spm)}, 20u};
  cs_push(&cs_many, &spm, sizeof(spm));
  struct kmtl_cmd_set_buffer sbm = {
      .hdr = {KMTL_CMD_SET_BUFFER, 0, sizeof(sbm)},
      .index = 0u,
      .buf_handle = acc_buf,
      .offset = 0u,
  };
  cs_push(&cs_many, &sbm, sizeof(sbm));
  for (uint32_t i = 0; i < n_dispatches; i++) {
    struct kmtl_cmd_dispatch dp = {{KMTL_CMD_DISPATCH_THREADGROUPS, 0, sizeof(dp)}, 1, 1, 1, 1, 1, 1};
    cs_push(&cs_many, &dp, sizeof(dp));
  }
  cs_hdr(&cs_many, KMTL_CMD_END_ENCODER, 0);
  rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, 1u, 10u, KMTL_COMMIT_WAIT_COMPLETED, 0,
         cs_many.buf, (uint32_t)cs_many.len, NULL, 0);
  free(cs_many.buf);
  uint32_t acc_val = 0;
  memcpy(&acc_val, tw.shm + acc_off, 4);
  assert(acc_val == n_dispatches);
  rpc_ok(&tw, KMTL_OP_DESTROY_BUFFER, 1u, acc_buf, 0, 0, NULL, 0, NULL, 0);
  printf("vk_uncap_test: Test 5 (%u dispatches in 1 CB, chained VkDescriptorPool + uncapped chunks) PASS\n",
         n_dispatches);

  stop_worker(&tw);

  /* Also verify --max-inflight-cmds 2 backpressure retires cleanly over 8 async CBs. */
  const char *cap_args[] = {"--max-inflight-cmds", "2"};
  start_worker_ex(&tw, worker_bin, shm_size, -1, cap_args, 2);
  seed_fd = build_spirv_seed_kmst_fd(1u, 10u, 20u, 1u, spv, spv_len, shm_size, &seed_bytes);
  rst = send_frame_raw(&tw, KMTL_FRAME_RESTORE_FD, 0, 0, 0, UINT64_MAX, seed_bytes,
                       NULL, 0, NULL, 0, &seed_fd, 1);
  close(seed_fd);
  assert(rst.status == KMTL_OK);
  uint64_t bp_off = 0;
  uint64_t bp_buf = create_buf(&tw, 1u, 16384u, &bp_off);
  cs_t cs_bp = {0};
  cs_hdr(&cs_bp, KMTL_CMD_BEGIN_COMPUTE, 0);
  struct kmtl_cmd_set_pipeline sp_bp = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(sp_bp)}, 20u};
  cs_push(&cs_bp, &sp_bp, sizeof(sp_bp));
  struct kmtl_cmd_set_buffer sb_bp = {
      .hdr = {KMTL_CMD_SET_BUFFER, 0, sizeof(sb_bp)},
      .index = 0u,
      .buf_handle = bp_buf,
      .offset = 0u,
  };
  cs_push(&cs_bp, &sb_bp, sizeof(sb_bp));
  struct kmtl_cmd_dispatch dp_bp = {{KMTL_CMD_DISPATCH_THREADGROUPS, 0, sizeof(dp_bp)}, 1, 1, 1, 4, 1, 1};
  cs_push(&cs_bp, &dp_bp, sizeof(dp_bp));
  cs_hdr(&cs_bp, KMTL_CMD_END_ENCODER, 0);
  uint64_t bp_seq = 0;
  for (int i = 0; i < 8; i++) {
    struct kmtl_resp_hdr r = rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, 1u, 10u, 0, 0,
                                    cs_bp.buf, (uint32_t)cs_bp.len, NULL, 0);
    bp_seq = r.arg0;
  }
  free(cs_bp.buf);
  rpc_ok(&tw, KMTL_OP_WAIT_QUEUE, 1u, 10u, bp_seq, 0, NULL, 0, NULL, 0);
  uint32_t bp_cnt = 0, bp_wg = 0;
  memcpy(&bp_cnt, tw.shm + bp_off, 4);
  memcpy(&bp_wg, tw.shm + bp_off + 4, 4);
  assert(bp_cnt == 8u && bp_wg == 4u);
  stop_worker(&tw);
  printf("vk_uncap_test: Test 5b (--max-inflight-cmds 2 backpressure over 8 async CBs) PASS\n");

  free(spv);
}

/* Test 6: FD-streamed KMST checkpoint (5) & restore (6) with >128 MiB chunked texture + legacy compat. */
static void test_fd_checkpoint_and_large_texture(const char *worker_bin, bool test_256m) {
  const uint64_t shm_size = 64ULL << 20;
  test_worker_t w1;
  start_worker_ex(&w1, worker_bin, shm_size, -1, NULL, 0);

  rpc_ok(&w1, KMTL_OP_CLIENT_OPEN, 7u, 0, 0, 0, NULL, 0, NULL, 0);
  uint64_t boff = 0;
  uint64_t b = create_buf(&w1, 7u, 65536u, &boff);
  memset(w1.shm + boff, 0x5A, 65536u);

  /* Texture A: 2048x2048 RGBA8 = 16 MiB (> 4 MiB staging slab, forces row-chunked streaming!). */
  const uint32_t tw_a = 2048u, th_a = 2048u;
  uint64_t tex_a = create_tex_2d(&w1, 7u, 70u /* RGBA8Unorm */, tw_a, th_a);
  uint8_t *band = malloc(tw_a * 4u * 4u);
  assert(band != NULL);
  for (size_t i = 0; i < tw_a * 4u * 4u; i++) band[i] = (uint8_t)((i * 13u + 7u) & 0xFFu);
  tex_replace_band(&w1, 7u, tex_a, 0u, tw_a, 4u, 4u, band);
  tex_replace_band(&w1, 7u, tex_a, th_a / 2u, tw_a, 4u, 4u, band);
  tex_replace_band(&w1, 7u, tex_a, th_a - 4u, tw_a, 4u, 4u, band);

  /* Texture B: all-zero 2048x2048 RGBA8 = 16 MiB (must stream as KMST_DATA_ZERO with 0 raw bytes!). */
  uint64_t tex_z = create_tex_2d(&w1, 7u, 70u, 2048u, 2048u);
  uint8_t *zrow = calloc(1, 2048u * 4u);
  assert(zrow != NULL);
  tex_replace_band(&w1, 7u, tex_z, 0u, 2048u, 1u, 4u, zrow); /* transitions from UNDEFINED -> zeroed */
  free(zrow);

  /* Texture C (when host RAM allows, e.g. Lavapipe): 4096x4096 RGBA16Float = 128 MiB * 2 = 256 MiB
     Wait: RGBA32Float (125) 4096x4096 = 256 MiB (> 128 MiB old cap!). */
  uint64_t tex_big = 0;
  const uint32_t bw = 4096u, bh = 4096u;
  uint8_t *big_band = NULL;
  if (test_256m) {
    tex_big = create_tex_2d(&w1, 7u, 125u /* RGBA32Float = 16 B/px -> 256 MiB */, bw, bh);
    big_band = malloc((size_t)bw * 16u);
    assert(big_band != NULL);
    for (size_t i = 0; i < (size_t)bw * 16u; i++) big_band[i] = (uint8_t)((i * 29u + 3u) & 0xFFu);
    tex_replace_band(&w1, 7u, tex_big, 0u, bw, 1u, 16u, big_band);
    tex_replace_band(&w1, 7u, tex_big, bh - 1u, bw, 1u, 16u, big_band);
  }

  /* Checkpoint via KMTL_FRAME_CHECKPOINT_FD (5), passing extra unexpected FD to test leak-free closing. */
  int ckpt_fd = memfd_create("vk-uncap-ckpt", MFD_CLOEXEC);
  assert(ckpt_fd >= 0);
  int dummy_fd = memfd_create("vk-uncap-extra", MFD_CLOEXEC);
  assert(dummy_fd >= 0);
  int pass_fds[2] = {ckpt_fd, dummy_fd};
  struct kmtl_resp_hdr cr = send_frame_raw(&w1, KMTL_FRAME_CHECKPOINT_FD, 0, 0, 0, 0, 2u,
                                           NULL, 0, NULL, 0, pass_fds, 2);
  close(dummy_fd);
  assert(cr.status == KMTL_OK && cr.extra_len == 0u && cr.arg0 > sizeof(kmst_header_t));

  struct stat st;
  assert(fstat(ckpt_fd, &st) == 0 && (uint64_t)st.st_size == cr.arg0);
  if (test_256m) {
    assert(cr.arg0 > (256ULL << 20)); /* Proves > 256 MiB KMST_MAX_WORKER_BLOB lifted! */
  }
  /* Verify all-zero tex_z did NOT add 16 MiB raw bytes when !test_256m. */
  if (!test_256m) {
    assert(cr.arg0 > (16ULL << 20) && cr.arg0 < (20ULL << 20));
  }

  /* Verify header magic & version at offset 0. */
  kmst_header_t hdr;
  assert(pread(ckpt_fd, &hdr, sizeof(hdr), 0) == (ssize_t)sizeof(hdr));
  assert(hdr.magic == KMST_MAGIC && hdr.version == KMST_VERSION && hdr.section_count > 0);

  /* Spawn fresh worker #2 with copied SHM and test KMTL_FRAME_RESTORE_FD (6). */
  test_worker_t w2;
  start_worker_ex(&w2, worker_bin, shm_size, w1.shm_fd, NULL, 0);

  /* Mismatched expected size (arg1) MUST fail cleanly with KMTL_ERR_INVAL. */
  struct kmtl_resp_hdr bad_rst = send_frame_raw(&w2, KMTL_FRAME_RESTORE_FD, 0, 0, 0, 0, cr.arg0 + 1u,
                                                NULL, 0, NULL, 0, &ckpt_fd, 1);
  assert(bad_rst.status == KMTL_ERR_INVAL);

  /* Exact size restore MUST succeed. */
  struct kmtl_resp_hdr ok_rst = send_frame_raw(&w2, KMTL_FRAME_RESTORE_FD, 0, 0, 0, 0, cr.arg0,
                                               NULL, 0, NULL, 0, &ckpt_fd, 1);
  assert(ok_rst.status == KMTL_OK && ok_rst.arg0 >= 3u);
  /* Verify restored BAR4 buffer handle b is live on worker #2. */
  assert(w2.shm[boff] == 0x5Au && w2.shm[boff + 65535u] == 0x5Au);
  rpc_ok(&w2, KMTL_OP_DESTROY_BUFFER, 7u, b, 0, 0, NULL, 0, NULL, 0);

  /* Verify restored Texture A pixels at top, middle, and bottom bands. */
  uint8_t *got = malloc(tw_a * 4u * 4u);
  assert(got != NULL);
  tex_get_band(&w2, 7u, tex_a, 0u, tw_a, 4u, 4u, got);
  assert(memcmp(got, band, tw_a * 4u * 4u) == 0);
  tex_get_band(&w2, 7u, tex_a, th_a / 2u, tw_a, 4u, 4u, got);
  assert(memcmp(got, band, tw_a * 4u * 4u) == 0);
  tex_get_band(&w2, 7u, tex_a, th_a - 4u, tw_a, 4u, 4u, got);
  assert(memcmp(got, band, tw_a * 4u * 4u) == 0);
  free(got);
  free(band);

  if (test_256m) {
    uint8_t *bgot = malloc((size_t)bw * 16u);
    assert(bgot != NULL);
    tex_get_band(&w2, 7u, tex_big, 0u, bw, 1u, 16u, bgot);
    assert(memcmp(bgot, big_band, (size_t)bw * 16u) == 0);
    tex_get_band(&w2, 7u, tex_big, bh - 1u, bw, 1u, 16u, bgot);
    assert(memcmp(bgot, big_band, (size_t)bw * 16u) == 0);
    free(bgot);
    free(big_band);
  }

  /* Verify legacy KMTL_FRAME_CHECKPOINT (3) + KMTL_FRAME_RESTORE (4) backward compatibility. */
  rpc_ok(&w1, KMTL_OP_DESTROY_TEXTURE, 7u, tex_a, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&w1, KMTL_OP_DESTROY_TEXTURE, 7u, tex_z, 0, 0, NULL, 0, NULL, 0);
  if (test_256m) rpc_ok(&w1, KMTL_OP_DESTROY_TEXTURE, 7u, tex_big, 0, 0, NULL, 0, NULL, 0);
  uint8_t *leg_blob = malloc(1u << 20);
  assert(leg_blob != NULL);
  struct kmtl_resp_hdr lcr = send_frame_raw(&w1, KMTL_FRAME_CHECKPOINT, 0, 0, 0, 0, 2u,
                                            NULL, 0, leg_blob, 1u << 20, NULL, 0);
  assert(lcr.status == KMTL_OK && lcr.extra_len > sizeof(kmst_header_t));
  struct kmtl_resp_hdr lrr = send_frame_raw(&w2, KMTL_FRAME_RESTORE, 0, 0, 0, 0, 0,
                                            leg_blob, lcr.extra_len, NULL, 0, NULL, 0);
  assert(lrr.status == KMTL_OK);
  free(leg_blob);

  close(ckpt_fd);
  stop_worker(&w2);
  stop_worker(&w1);
  printf("vk_uncap_test: Test 6 (FD-streamed KMST ckpt/restore, chunked %s texture, legacy compat) PASS\n",
         test_256m ? "256 MiB >128M" : "16 MiB >4M");
}

/* Test 7: Single monotonic --gpu-drain-timeout failing fast with KMTL_ERR_BUSY (-16), worker stays alive. */
static void test_monotonic_drain_timeout(const char *worker_bin) {
  /* Heavy compute shader doing non-linear bitwise+multiply work seeded from the buffer so
   * LLVM SCEV cannot fold the loop to O(1) and Lavapipe takes comfortably > 20 ms across 6 CBs. */
  const char *glsl_spin =
      "#version 450\n"
      "layout(local_size_x_id = 65536, local_size_y_id = 65537, local_size_z_id = 65538) in;\n"
      "layout(set = 0, binding = 0) buffer OutBuf { uint data[]; } out_buf;\n"
      "void main() {\n"
      "  uint id = gl_GlobalInvocationID.x;\n"
      "  uint x = out_buf.data[id] ^ (id * 0x9e3779b9u + 0x7f4a7c15u);\n"
      "  for (uint i = 0u; i < 2000000u; i++) {\n"
      "    x ^= x >> 13u;\n"
      "    x = x * 0x45d9f3bu + 0x9e3779b9u;\n"
      "    x ^= x >> 16u;\n"
      "  }\n"
      "  out_buf.data[id] = x | 1u;\n"
      "}\n";
  size_t spv_len = 0;
  uint8_t *spv = compile_glsl_comp(glsl_spin, &spv_len);

  const uint64_t shm_size = 64ULL << 20;
  const char *args[] = {"--gpu-drain-timeout", "20"};
  test_worker_t tw;
  start_worker_ex(&tw, worker_bin, shm_size, -1, args, 2);

  uint64_t seed_bytes = 0;
  int seed_fd = build_spirv_seed_kmst_fd(1u, 10u, 20u, 1u, spv, spv_len, shm_size, &seed_bytes);
  struct kmtl_resp_hdr rst = send_frame_raw(&tw, KMTL_FRAME_RESTORE_FD, 0, 0, 0, UINT64_MAX, seed_bytes,
                                            NULL, 0, NULL, 0, &seed_fd, 1);
  close(seed_fd);
  assert(rst.status == KMTL_OK);

  /* Allocate 6 distinct output buffers so tier=staging never hits the per-buffer
   * inflight staging-memcpy hazard drain inside rpc_ok(), keeping all 6 CBs genuinely in flight. */
  uint64_t boffs[6] = {0};
  uint64_t bufs[6] = {0};
  struct kmtl_cmd_set_pipeline sp = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(sp)}, 20u};
  struct kmtl_cmd_dispatch dp = {{KMTL_CMD_DISPATCH_THREADGROUPS, 0, sizeof(dp)}, 16, 1, 1, 16, 1, 1};
  for (int i = 0; i < 6; i++) {
    bufs[i] = create_buf(&tw, 1u, 65536u, &boffs[i]);
    memset(tw.shm + boffs[i], 0, 65536u);
  }

  /* Enqueue 6 heavy CBs asynchronously on distinct buffers so total drain time is >> 20 ms. */
  for (int i = 0; i < 6; i++) {
    cs_t cs = {0};
    cs_hdr(&cs, KMTL_CMD_BEGIN_COMPUTE, 0);
    cs_push(&cs, &sp, sizeof(sp));
    struct kmtl_cmd_set_buffer sb = {
        .hdr = {KMTL_CMD_SET_BUFFER, 0, sizeof(sb)},
        .index = 0u,
        .buf_handle = bufs[i],
        .offset = 0u,
    };
    cs_push(&cs, &sb, sizeof(sb));
    cs_push(&cs, &dp, sizeof(dp));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
    rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, 1u, 10u, 0, 0, cs.buf, (uint32_t)cs.len, NULL, 0);
    free(cs.buf);
  }

  int ckpt_fd = memfd_create("vk-uncap-busy", MFD_CLOEXEC);
  assert(ckpt_fd >= 0);
  uint64_t t0 = now_ms();
  /* 1) Explicit CLI --gpu-drain-timeout=20 + req.handle=0 -> EBUSY in ~20 ms! */
  struct kmtl_resp_hdr r_busy = send_frame_raw(&tw, KMTL_FRAME_CHECKPOINT_FD, 0, 0, 0, 0, 2u,
                                               NULL, 0, NULL, 0, &ckpt_fd, 1);
  uint64_t elapsed_busy = now_ms() - t0;
  if (r_busy.status != KMTL_ERR_BUSY) {
    fprintf(stderr, "Test 7a: expected KMTL_ERR_BUSY (-16), got %d (elapsed=%llu ms)\n",
            r_busy.status, (unsigned long long)elapsed_busy);
    abort();
  }
  /* 2) Explicit unlimited override req.handle=UINT64_MAX overrides CLI 20 ms and succeeds! */
  struct kmtl_resp_hdr r_ok = send_frame_raw(&tw, KMTL_FRAME_CHECKPOINT_FD, 0, 0, UINT64_MAX, 0, 2u,
                                             NULL, 0, NULL, 0, &ckpt_fd, 1);
  assert(r_ok.status == KMTL_OK && r_ok.arg0 > sizeof(kmst_header_t));
  for (int i = 0; i < 6; i++) {
    uint32_t word0 = 0;
    memcpy(&word0, tw.shm + boffs[i], 4);
    assert(word0 != 0u);
    rpc_ok(&tw, KMTL_OP_DESTROY_BUFFER, 1u, bufs[i], 0, 0, NULL, 0, NULL, 0);
  }
  stop_worker(&tw);

  /* 3) Worker started WITHOUT --gpu-drain-timeout: per-request req.handle=20 -> EBUSY, handle=0 -> unlimited OK! */
  start_worker_ex(&tw, worker_bin, shm_size, -1, NULL, 0);
  seed_fd = build_spirv_seed_kmst_fd(1u, 10u, 20u, 1u, spv, spv_len, shm_size, &seed_bytes);
  rst = send_frame_raw(&tw, KMTL_FRAME_RESTORE_FD, 0, 0, 0, UINT64_MAX, seed_bytes,
                       NULL, 0, NULL, 0, &seed_fd, 1);
  close(seed_fd);
  assert(rst.status == KMTL_OK);
  uint64_t boffs2[6] = {0};
  uint64_t bufs2[6] = {0};
  for (int i = 0; i < 6; i++) {
    bufs2[i] = create_buf(&tw, 1u, 65536u, &boffs2[i]);
    memset(tw.shm + boffs2[i], 0, 65536u);
  }
  for (int i = 0; i < 6; i++) {
    cs_t cs2 = {0};
    cs_hdr(&cs2, KMTL_CMD_BEGIN_COMPUTE, 0);
    cs_push(&cs2, &sp, sizeof(sp));
    struct kmtl_cmd_set_buffer sb2 = {
        .hdr = {KMTL_CMD_SET_BUFFER, 0, sizeof(sb2)},
        .index = 0u,
        .buf_handle = bufs2[i],
        .offset = 0u,
    };
    cs_push(&cs2, &sb2, sizeof(sb2));
    cs_push(&cs2, &dp, sizeof(dp));
    cs_hdr(&cs2, KMTL_CMD_END_ENCODER, 0);
    rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, 1u, 10u, 0, 0, cs2.buf, (uint32_t)cs2.len, NULL, 0);
    free(cs2.buf);
  }

  uint64_t t1 = now_ms();
  struct kmtl_resp_hdr r_req_busy = send_frame_raw(&tw, KMTL_FRAME_CHECKPOINT_FD, 0, 0, 20ULL, 0, 2u,
                                                   NULL, 0, NULL, 0, &ckpt_fd, 1);
  uint64_t elapsed_req = now_ms() - t1;
  if (r_req_busy.status != KMTL_ERR_BUSY) {
    fprintf(stderr, "Test 7b: expected KMTL_ERR_BUSY (-16), got %d (elapsed=%llu ms)\n",
            r_req_busy.status, (unsigned long long)elapsed_req);
    abort();
  }
  /* Without CLI override, req.handle=0 means unlimited drain (matches VMM metal.rs)! */
  struct kmtl_resp_hdr r_unlim = send_frame_raw(&tw, KMTL_FRAME_CHECKPOINT_FD, 0, 0, 0ULL, 0, 2u,
                                                NULL, 0, NULL, 0, &ckpt_fd, 1);
  assert(r_unlim.status == KMTL_OK && r_unlim.arg0 > sizeof(kmst_header_t));
  for (int i = 0; i < 6; i++) {
    uint32_t word0 = 0;
    memcpy(&word0, tw.shm + boffs2[i], 4);
    assert(word0 != 0u);
    rpc_ok(&tw, KMTL_OP_DESTROY_BUFFER, 1u, bufs2[i], 0, 0, NULL, 0, NULL, 0);
  }

  close(ckpt_fd);
  stop_worker(&tw);
  free(spv);
  printf("vk_uncap_test: Test 7 (drain timeout: CLI=%llu ms, req=%llu ms, handle=UINT64_MAX & default handle=0 OK) PASS\n",
         (unsigned long long)elapsed_busy, (unsigned long long)elapsed_req);
}

static int write_kmst_memfd(const kmst_buf_t *b, uint64_t *out_len) {
  int fd = memfd_create("vk-uncap-bad-kmst", MFD_CLOEXEC);
  assert(fd >= 0);
  assert(write_all(fd, b->data, b->len));
  *out_len = (uint64_t)b->len;
  return fd;
}

/* Test 8: Malformed KMST bounds rejection & legacy checkpoint out_cap non-truncation. */
static void test_malformed_kmst_and_legacy_cap(const char *worker_bin) {
  const uint64_t shm_size = 64ULL << 20;
  test_worker_t tw;
  start_worker_ex(&tw, worker_bin, shm_size, -1, NULL, 0);

  /* 8a: Legacy KMTL_FRAME_CHECKPOINT (3) MUST reject with KMTL_ERR_NOMEM when > out_cap (never truncate). */
  rpc_ok(&tw, KMTL_OP_CLIENT_OPEN, 1u, 0, 0, 0, NULL, 0, NULL, 0);
  uint8_t tiny[64];
  struct kmtl_resp_hdr lsmall = send_frame_raw(&tw, KMTL_FRAME_CHECKPOINT, 0, 0, 0, 0, 2u,
                                               NULL, 0, tiny, sizeof(tiny), NULL, 0);
  assert(lsmall.status == KMTL_ERR_NOMEM);
  /* Worker must remain healthy after legacy out_cap rejection. */
  uint64_t ok_off = 0;
  uint64_t ok_b = create_buf(&tw, 1u, 16384u, &ok_off);
  rpc_ok(&tw, KMTL_OP_DESTROY_BUFFER, 1u, ok_b, 0, 0, NULL, 0, NULL, 0);

  /* 8b: Malformed KMST with OOB mip level (m=40) in texture subimage MUST fail cleanly. */
  {
    kmst_buf_t out, sec;
    kmst_buf_init(&out);
    kmst_buf_init(&sec);
    kmst_header_t hdr = {.magic = KMST_MAGIC, .version = KMST_VERSION, .host_page_size = 16384u,
                         .shm_limit_bytes = shm_size, .next_handle = 100u};
    assert(kmst_w_bytes(&out, &hdr, sizeof(hdr)));
    uint32_t sc = 0;
    assert(kmst_w_u32(&sec, 1u) && kmst_w_u32(&sec, 0u) && kmst_w_u32(&sec, 1u) &&
           kmst_w_u32(&sec, 2u) && kmst_w_u64(&sec, 0u));
    assert(kmst_append_sec(&out, KMST_SEC_CLIENTS, 1u, &sec, &sc));

    sec.len = 0;
    struct kmtl_texture_desc td;
    memset(&td, 0, sizeof(td));
    td.texture_type = 2u;
    td.pixel_format = 70u;
    td.width = 16u;
    td.height = 16u;
    td.depth = 1u;
    td.mipmap_level_count = 1u;
    td.sample_count = 1u;
    td.array_length = 1u;
    td.storage_mode = KMTL_STORAGE_MODE_SHARED;
    td.usage = 1u;
    assert(kmst_w_u64(&sec, 50u) && kmst_w_u32(&sec, 1u) && kmst_w_u32(&sec, 0u) &&
           kmst_w_bytes(&sec, &td, sizeof(td)) && kmst_w_u32(&sec, 1u) &&
           kmst_w_u32(&sec, 0u) && kmst_w_u32(&sec, 40u /* OOB mip! */) && kmst_w_u32(&sec, 0u) &&
           kmst_w_u32(&sec, 16u) && kmst_w_u32(&sec, 16u) && kmst_w_u32(&sec, 1u) &&
           kmst_w_u64(&sec, 64u) && kmst_w_u64(&sec, 1024u) &&
           kmst_w_u8(&sec, (uint8_t)KMST_DATA_ZERO) && kmst_w_u64(&sec, 0u));
    assert(kmst_append_sec(&out, KMST_SEC_TEXTURES, 1u, &sec, &sc));
    hdr.section_count = sc;
    memcpy(out.data, &hdr, sizeof(hdr));
    uint64_t blen = 0;
    int fd = write_kmst_memfd(&out, &blen);
    struct kmtl_resp_hdr rr = send_frame_raw(&tw, KMTL_FRAME_RESTORE_FD, 0, 0, 0, UINT64_MAX, blen,
                                             NULL, 0, NULL, 0, &fd, 1);
    close(fd);
    assert(rr.status == KMTL_ERR_IO);
    kmst_buf_free(&sec);
    kmst_buf_free(&out);
  }

  /* 8c: Malformed KMST with invalid completion page (comp_len < comp_cnt * sizeof(kmtl_queue_completion)). */
  for (int bad_cp = 0; bad_cp < 2; bad_cp++) {
    kmst_buf_t out, sec;
    kmst_buf_init(&out);
    kmst_buf_init(&sec);
    kmst_header_t hdr = {.magic = KMST_MAGIC, .version = KMST_VERSION, .host_page_size = 16384u,
                         .shm_limit_bytes = shm_size, .next_handle = 100u};
    assert(kmst_w_bytes(&out, &hdr, sizeof(hdr)));
    uint32_t sc = 0;
    uint32_t cgen[KMTL_MAX_COMPLETION_SLOTS] = {0};
    uint64_t coff = (bad_cp == 0) ? 0ULL : 3ULL; /* 0 = valid align, 3 = unaligned */
    uint64_t clen = (bad_cp == 0) ? 16ULL : 16384ULL; /* 16 < 10 * sizeof(entry) */
    uint32_t ccnt = 10u;
    assert(kmst_w_u32(&sec, 1u) && kmst_w_u32(&sec, 0u) && kmst_w_u32(&sec, 1u) &&
           kmst_w_u32(&sec, 2u | 8u) && kmst_w_u64(&sec, 0u) &&
           kmst_w_u64(&sec, coff) && kmst_w_u64(&sec, clen) &&
           kmst_w_u32(&sec, ccnt) && kmst_w_u64(&sec, 0ULL) &&
           kmst_w_bytes(&sec, cgen, sizeof(cgen)));
    assert(kmst_append_sec(&out, KMST_SEC_CLIENTS, 1u, &sec, &sc));
    hdr.section_count = sc;
    memcpy(out.data, &hdr, sizeof(hdr));
    uint64_t blen = 0;
    int fd = write_kmst_memfd(&out, &blen);
    struct kmtl_resp_hdr rr = send_frame_raw(&tw, KMTL_FRAME_RESTORE_FD, 0, 0, 0, UINT64_MAX, blen,
                                             NULL, 0, NULL, 0, &fd, 1);
    close(fd);
    assert(rr.status == KMTL_ERR_IO);
    kmst_buf_free(&sec);
    kmst_buf_free(&out);
  }

  /* 8d: Malformed KMST with OOB texture view range (base_level + level_count > parent_mips). */
  {
    kmst_buf_t out, sec;
    kmst_buf_init(&out);
    kmst_buf_init(&sec);
    kmst_header_t hdr = {.magic = KMST_MAGIC, .version = KMST_VERSION, .host_page_size = 16384u,
                         .shm_limit_bytes = shm_size, .next_handle = 100u};
    assert(kmst_w_bytes(&out, &hdr, sizeof(hdr)));
    uint32_t sc = 0;
    assert(kmst_w_u32(&sec, 1u) && kmst_w_u32(&sec, 0u) && kmst_w_u32(&sec, 1u) &&
           kmst_w_u32(&sec, 2u) && kmst_w_u64(&sec, 0u));
    assert(kmst_append_sec(&out, KMST_SEC_CLIENTS, 1u, &sec, &sc));

    sec.len = 0;
    struct kmtl_texture_desc par, vw;
    memset(&par, 0, sizeof(par));
    par.texture_type = 2u;
    par.pixel_format = 70u;
    par.width = 16u;
    par.height = 16u;
    par.depth = 1u;
    par.mipmap_level_count = 1u;
    par.sample_count = 1u;
    par.array_length = 1u;
    par.storage_mode = KMTL_STORAGE_MODE_SHARED;
    par.usage = 1u;
    memset(&vw, 0, sizeof(vw));
    vw.texture_type = 2u;
    vw.pixel_format = 70u;
    vw.flags = KMTL_TEX_DESC_FLAG_VIEW;
    vw.parent_handle = 50u;
    vw.base_level = 0u;
    vw.level_count = 4u; /* > parent's 1 mip! */
    vw.base_slice = 0u;
    vw.slice_count = 1u;
    assert(kmst_w_u64(&sec, 50u) && kmst_w_u32(&sec, 1u) && kmst_w_u32(&sec, 0u) &&
           kmst_w_bytes(&sec, &par, sizeof(par)) && kmst_w_u32(&sec, 0u));
    assert(kmst_w_u64(&sec, 51u) && kmst_w_u32(&sec, 1u) && kmst_w_u32(&sec, 0u) &&
           kmst_w_bytes(&sec, &vw, sizeof(vw)) && kmst_w_u32(&sec, 0u));
    assert(kmst_append_sec(&out, KMST_SEC_TEXTURES, 2u, &sec, &sc));
    hdr.section_count = sc;
    memcpy(out.data, &hdr, sizeof(hdr));
    uint64_t blen = 0;
    int fd = write_kmst_memfd(&out, &blen);
    struct kmtl_resp_hdr rr = send_frame_raw(&tw, KMTL_FRAME_RESTORE_FD, 0, 0, 0, UINT64_MAX, blen,
                                             NULL, 0, NULL, 0, &fd, 1);
    close(fd);
    assert(rr.status == KMTL_ERR_IO);
    kmst_buf_free(&sec);
    kmst_buf_free(&out);
  }

  stop_worker(&tw);
  printf("vk_uncap_test: Test 8 (legacy >out_cap NOMEM, malformed KMST OOB mip/view/comp_page rejected) PASS\n");
}

/* Test 9: MTLStorageModePrivate buffers use DEVICE_LOCAL VkDeviceMemory without consuming BAR4 SHM,
 * support blit fill/copy roundtrips, zero-initialization, and survive FD-streamed KMST checkpoint/restore. */
static void test_private_vram_buffers_and_kmst(const char *worker_bin) {
  const uint64_t shm_size = 64ULL << 20;
  const uint64_t priv_opts = (uint64_t)KMTL_STORAGE_MODE_PRIVATE << KMTL_RESOURCE_STORAGE_MODE_SHIFT;
  const char *extra_args[] = {"--max-vram-bytes", "536870912"}; /* 512 MiB explicit VRAM quota */

  test_worker_t w1;
  start_worker_ex(&w1, worker_bin, shm_size, -1, extra_args, 2);

  struct kmtl_device_info dinfo;
  memset(&dinfo, 0, sizeof(dinfo));
  rpc_ok(&w1, KMTL_OP_GET_DEVICE_INFO, 0, 0, 0, 0, NULL, 0, &dinfo, sizeof(dinfo));
  assert(dinfo.shm_aperture_bytes == shm_size);
  assert(dinfo.recommended_max_working_set_size == (512ULL << 20));
  assert(dinfo.max_buffer_length >= (64ULL << 20));

  rpc_ok(&w1, KMTL_OP_CLIENT_OPEN, 9u, 0, 0, 0, NULL, 0, NULL, 0);
  uint64_t q = rpc_ok(&w1, KMTL_OP_CREATE_QUEUE, 9u, 0, 0, 0, NULL, 0, NULL, 0).handle;

  /* Allocate two 64 MiB private buffers (128 MiB total > 64 MiB BAR4 SHM aperture). */
  const uint64_t big_priv_len = 64ULL << 20;
  struct kmtl_resp_hdr rp1 =
      rpc_ok(&w1, KMTL_OP_CREATE_BUFFER, 9u, 0, big_priv_len, priv_opts, NULL, 0, NULL, 0);
  struct kmtl_resp_hdr rp2 =
      rpc_ok(&w1, KMTL_OP_CREATE_BUFFER, 9u, 0, big_priv_len, priv_opts, NULL, 0, NULL, 0);
  assert(rp1.handle != 0 && rp1.arg0 == KMTL_SHM_OFFSET_NONE && rp1.arg1 == big_priv_len);
  assert(rp2.handle != 0 && rp2.arg0 == KMTL_SHM_OFFSET_NONE && rp2.arg1 == big_priv_len);

  /* BAR4 SHM aperture must still have room for a 48 MiB shared buffer! */
  uint64_t sh_off = 0;
  uint64_t sh_big = create_buf(&w1, 9u, 48ULL << 20, &sh_off);
  assert(sh_big != 0 && sh_off != KMTL_SHM_OFFSET_NONE);
  rpc_ok(&w1, KMTL_OP_DESTROY_BUFFER, 9u, sh_big, 0, 0, NULL, 0, NULL, 0);

  /* Create 1 MiB shared src/dst + 1 MiB untouched private zero buffer for blit & KMST checks. */
  const uint64_t test_len = 1ULL << 20;
  uint64_t src_off = 0, dst_off = 0, zout_off = 0;
  uint64_t src_sh = create_buf(&w1, 9u, test_len, &src_off);
  uint64_t dst_sh = create_buf(&w1, 9u, test_len, &dst_off);
  uint64_t zout_sh = create_buf(&w1, 9u, test_len, &zout_off);
  struct kmtl_resp_hdr rp_zero =
      rpc_ok(&w1, KMTL_OP_CREATE_BUFFER, 9u, 0, test_len, priv_opts, NULL, 0, NULL, 0);
  assert(rp_zero.arg0 == KMTL_SHM_OFFSET_NONE);

  for (size_t i = 0; i < (size_t)test_len; i++) {
    w1.shm[src_off + i] = (uint8_t)((i * 37u + 11u) & 0xFFu);
  }
  memset(w1.shm + zout_off, 0xCC, (size_t)test_len);

  /* Blit: fill rp1 tail with 0xA5, copy src_sh -> rp1[0..1MiB] -> rp2[0..1MiB] -> dst_sh,
   * and copy untouched rp_zero -> zout_sh to verify deferred GPU zero-init. */
  cs_t cs = {0};
  cs_hdr(&cs, KMTL_CMD_BEGIN_BLIT, 0);
  struct kmtl_cmd_blit_fill bf = {
      .hdr = {KMTL_CMD_BLIT_FILL_BUFFER, 0, sizeof(bf)},
      .dst_handle = rp1.handle,
      .offset = big_priv_len - 4096u,
      .size = 4096u,
      .value = 0xA5u,
  };
  cs_push(&cs, &bf, sizeof(bf));
  struct kmtl_cmd_blit_copy cp1 = {
      .hdr = {KMTL_CMD_BLIT_COPY_BUFFER, 0, sizeof(cp1)},
      .src_handle = src_sh,
      .dst_handle = rp1.handle,
      .src_offset = 0u,
      .dst_offset = 0u,
      .size = test_len,
  };
  cs_push(&cs, &cp1, sizeof(cp1));
  struct kmtl_cmd_blit_copy cp2 = {
      .hdr = {KMTL_CMD_BLIT_COPY_BUFFER, 0, sizeof(cp2)},
      .src_handle = rp1.handle,
      .dst_handle = rp2.handle,
      .src_offset = 0u,
      .dst_offset = 0u,
      .size = test_len,
  };
  cs_push(&cs, &cp2, sizeof(cp2));
  struct kmtl_cmd_blit_copy cp3 = {
      .hdr = {KMTL_CMD_BLIT_COPY_BUFFER, 0, sizeof(cp3)},
      .src_handle = rp2.handle,
      .dst_handle = dst_sh,
      .src_offset = 0u,
      .dst_offset = 0u,
      .size = test_len,
  };
  cs_push(&cs, &cp3, sizeof(cp3));
  struct kmtl_cmd_blit_copy cpz = {
      .hdr = {KMTL_CMD_BLIT_COPY_BUFFER, 0, sizeof(cpz)},
      .src_handle = rp_zero.handle,
      .dst_handle = zout_sh,
      .src_offset = 0u,
      .dst_offset = 0u,
      .size = test_len,
  };
  cs_push(&cs, &cpz, sizeof(cpz));
  cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
  rpc_ok(&w1, KMTL_OP_COMMIT_COMMAND_BUFFER, 9u, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
         cs.buf, (uint32_t)cs.len, NULL, 0);
  free(cs.buf);

  assert(memcmp(w1.shm + src_off, w1.shm + dst_off, (size_t)test_len) == 0);
  for (size_t i = 0; i < (size_t)test_len; i++) {
    assert(w1.shm[zout_off + i] == 0u);
  }

  /* Destroy the 64 MiB rp2 so KMST streams the remaining 64 MiB rp1 (with 1 MiB head + 4K tail)
   * and untouched/zeroed rp_zero cleanly, then restore into worker #2 and verify bit-exact! */
  rpc_ok(&w1, KMTL_OP_DESTROY_BUFFER, 9u, rp2.handle, 0, 0, NULL, 0, NULL, 0);

  int ckpt_fd = memfd_create("vk-priv-ckpt", MFD_CLOEXEC);
  assert(ckpt_fd >= 0);
  struct kmtl_resp_hdr cr = send_frame_raw(&w1, KMTL_FRAME_CHECKPOINT_FD, 0, 0, 0, 0, 2u,
                                           NULL, 0, NULL, 0, &ckpt_fd, 1);
  assert(cr.status == KMTL_OK && cr.arg0 > (64ULL << 20));

  test_worker_t w2;
  start_worker_ex(&w2, worker_bin, shm_size, w1.shm_fd, extra_args, 2);
  memset(w2.shm + dst_off, 0x00, (size_t)test_len);
  struct kmtl_resp_hdr rr = send_frame_raw(&w2, KMTL_FRAME_RESTORE_FD, 0, 0, 0, UINT64_MAX, cr.arg0,
                                           NULL, 0, NULL, 0, &ckpt_fd, 1);
  assert(rr.status == KMTL_OK);
  close(ckpt_fd);

  /* Copy restored rp1 head (1 MiB) and tail (4 KiB filled with 0xA5) into dst_sh and verify. */
  cs_t cs2 = {0};
  cs_hdr(&cs2, KMTL_CMD_BEGIN_BLIT, 0);
  struct kmtl_cmd_blit_copy rcp_head = {
      .hdr = {KMTL_CMD_BLIT_COPY_BUFFER, 0, sizeof(rcp_head)},
      .src_handle = rp1.handle,
      .dst_handle = dst_sh,
      .src_offset = 0u,
      .dst_offset = 0u,
      .size = test_len,
  };
  cs_push(&cs2, &rcp_head, sizeof(rcp_head));
  struct kmtl_cmd_blit_copy rcp_tail = {
      .hdr = {KMTL_CMD_BLIT_COPY_BUFFER, 0, sizeof(rcp_tail)},
      .src_handle = rp1.handle,
      .dst_handle = zout_sh,
      .src_offset = big_priv_len - 4096u,
      .dst_offset = 0u,
      .size = 4096u,
  };
  cs_push(&cs2, &rcp_tail, sizeof(rcp_tail));
  cs_hdr(&cs2, KMTL_CMD_END_ENCODER, 0);
  rpc_ok(&w2, KMTL_OP_COMMIT_COMMAND_BUFFER, 9u, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
         cs2.buf, (uint32_t)cs2.len, NULL, 0);
  free(cs2.buf);

  assert(memcmp(w2.shm + src_off, w2.shm + dst_off, (size_t)test_len) == 0);
  for (size_t i = 0; i < 4096u; i++) {
    assert(w2.shm[zout_off + i] == 0xA5u);
  }
  /* Reject KMST_DATA_NONE for MTLStorageModePrivate buffers (must be ZERO or RAW). */
  {
    kmst_buf_t out, sec;
    kmst_buf_init(&out);
    kmst_buf_init(&sec);
    kmst_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = KMST_MAGIC;
    hdr.version = KMST_VERSION;
    hdr.host_page_size = 16384u;
    hdr.shm_limit_bytes = shm_size;
    hdr.next_handle = 100u;
    assert(kmst_w_bytes(&out, &hdr, sizeof(hdr)));
    uint32_t sc = 0;
    assert(kmst_w_u32(&sec, 9u) && kmst_w_u32(&sec, 0u) && kmst_w_u32(&sec, 1u) &&
           kmst_w_u32(&sec, 2u) && kmst_w_u64(&sec, 0ULL));
    assert(kmst_append_sec(&out, KMST_SEC_CLIENTS, 1u, &sec, &sc));
    sec.len = 0;
    assert(kmst_w_u64(&sec, 42u) && kmst_w_u32(&sec, 9u) && kmst_w_u32(&sec, 0u) &&
           kmst_w_u32(&sec, 1u) && kmst_w_u64(&sec, priv_opts) &&
           kmst_w_u64(&sec, KMTL_SHM_OFFSET_NONE) && kmst_w_u64(&sec, 65536ULL) &&
           kmst_w_u64(&sec, 65536ULL) && kmst_w_u8(&sec, (uint8_t)KMST_DATA_NONE) &&
           kmst_w_u64(&sec, 0ULL));
    assert(kmst_append_sec(&out, KMST_SEC_BUFFERS, 1u, &sec, &sc));
    hdr.section_count = sc;
    memcpy(out.data, &hdr, sizeof(hdr));
    uint64_t blen = 0;
    int bad_fd = write_kmst_memfd(&out, &blen);
    struct kmtl_resp_hdr br = send_frame_raw(&w2, KMTL_FRAME_RESTORE_FD, 0, 0, 0, UINT64_MAX, blen,
                                             NULL, 0, NULL, 0, &bad_fd, 1);
    close(bad_fd);
    assert(br.status == KMTL_ERR_IO);
    kmst_buf_free(&sec);
    kmst_buf_free(&out);
  }

  stop_worker(&w2);
  stop_worker(&w1);
  printf("vk_uncap_test: Test 9 (MTLStorageModePrivate DEVICE_LOCAL >BAR4 + blit + zero-init + KMST) PASS\n");
}

/* Test 10: FD-streamed KMST checkpoint/restore of a >512 MiB non-zero private VRAM buffer. */
static void test_private_vram_streaming_kmst_over_512m(const char *worker_bin) {
  const uint64_t shm_size = 64ULL << 20;
  const uint64_t priv_len = 520ULL << 20;
  const uint64_t priv_opts = (uint64_t)KMTL_STORAGE_MODE_PRIVATE << KMTL_RESOURCE_STORAGE_MODE_SHIFT;
  const char *extra_args[] = {"--max-vram-bytes", "1073741824"}; /* 1 GiB explicit VRAM quota */

  test_worker_t w1;
  start_worker_ex(&w1, worker_bin, shm_size, -1, extra_args, 2);
  rpc_ok(&w1, KMTL_OP_CLIENT_OPEN, 10u, 0, 0, 0, NULL, 0, NULL, 0);
  uint64_t q = rpc_ok(&w1, KMTL_OP_CREATE_QUEUE, 10u, 0, 0, 0, NULL, 0, NULL, 0).handle;

  struct kmtl_resp_hdr rp =
      rpc_ok(&w1, KMTL_OP_CREATE_BUFFER, 10u, 0, priv_len, priv_opts, NULL, 0, NULL, 0);
  assert(rp.handle != 0 && rp.arg0 == KMTL_SHM_OFFSET_NONE && rp.arg1 == priv_len);

  uint64_t out_off = 0;
  uint64_t out_sh = create_buf(&w1, 10u, 16384ULL, &out_off);

  /* Stamp non-zero markers at head (0), mid (260 MiB), and tail (520 MiB - 4 KiB) so the
   * streamed KMST file exceeds 512 MiB and exercises slab-by-slab pread restore. */
  cs_t cs = {0};
  cs_hdr(&cs, KMTL_CMD_BEGIN_BLIT, 0);
  struct kmtl_cmd_blit_fill f_head = {
      .hdr = {KMTL_CMD_BLIT_FILL_BUFFER, 0, sizeof(f_head)},
      .dst_handle = rp.handle,
      .offset = 0u,
      .size = 4096u,
      .value = 0x3Cu,
  };
  struct kmtl_cmd_blit_fill f_mid = {
      .hdr = {KMTL_CMD_BLIT_FILL_BUFFER, 0, sizeof(f_mid)},
      .dst_handle = rp.handle,
      .offset = 260ULL << 20,
      .size = 4096u,
      .value = 0x5Au,
  };
  struct kmtl_cmd_blit_fill f_tail = {
      .hdr = {KMTL_CMD_BLIT_FILL_BUFFER, 0, sizeof(f_tail)},
      .dst_handle = rp.handle,
      .offset = priv_len - 4096u,
      .size = 4096u,
      .value = 0x96u,
  };
  cs_push(&cs, &f_head, sizeof(f_head));
  cs_push(&cs, &f_mid, sizeof(f_mid));
  cs_push(&cs, &f_tail, sizeof(f_tail));
  cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
  rpc_ok(&w1, KMTL_OP_COMMIT_COMMAND_BUFFER, 10u, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
         cs.buf, (uint32_t)cs.len, NULL, 0);
  free(cs.buf);

  int ckpt_fd = memfd_create("vk-priv-520m-ckpt", MFD_CLOEXEC);
  assert(ckpt_fd >= 0);
  struct kmtl_resp_hdr cr = send_frame_raw(&w1, KMTL_FRAME_CHECKPOINT_FD, 0, 0, 0, 0, 2u,
                                           NULL, 0, NULL, 0, &ckpt_fd, 1);
  assert(cr.status == KMTL_OK && cr.arg0 > (512ULL << 20));

  test_worker_t w2;
  start_worker_ex(&w2, worker_bin, shm_size, w1.shm_fd, extra_args, 2);
  struct kmtl_resp_hdr rr = send_frame_raw(&w2, KMTL_FRAME_RESTORE_FD, 0, 0, 0, UINT64_MAX, cr.arg0,
                                           NULL, 0, NULL, 0, &ckpt_fd, 1);
  assert(rr.status == KMTL_OK);
  close(ckpt_fd);

  memset(w2.shm + out_off, 0x00, 16384u);
  cs_t cs2 = {0};
  cs_hdr(&cs2, KMTL_CMD_BEGIN_BLIT, 0);
  struct kmtl_cmd_blit_copy c_head = {
      .hdr = {KMTL_CMD_BLIT_COPY_BUFFER, 0, sizeof(c_head)},
      .src_handle = rp.handle,
      .dst_handle = out_sh,
      .src_offset = 0u,
      .dst_offset = 0u,
      .size = 4096u,
  };
  struct kmtl_cmd_blit_copy c_mid = {
      .hdr = {KMTL_CMD_BLIT_COPY_BUFFER, 0, sizeof(c_mid)},
      .src_handle = rp.handle,
      .dst_handle = out_sh,
      .src_offset = 260ULL << 20,
      .dst_offset = 4096u,
      .size = 4096u,
  };
  struct kmtl_cmd_blit_copy c_tail = {
      .hdr = {KMTL_CMD_BLIT_COPY_BUFFER, 0, sizeof(c_tail)},
      .src_handle = rp.handle,
      .dst_handle = out_sh,
      .src_offset = priv_len - 4096u,
      .dst_offset = 8192u,
      .size = 4096u,
  };
  cs_push(&cs2, &c_head, sizeof(c_head));
  cs_push(&cs2, &c_mid, sizeof(c_mid));
  cs_push(&cs2, &c_tail, sizeof(c_tail));
  cs_hdr(&cs2, KMTL_CMD_END_ENCODER, 0);
  rpc_ok(&w2, KMTL_OP_COMMIT_COMMAND_BUFFER, 10u, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
         cs2.buf, (uint32_t)cs2.len, NULL, 0);
  free(cs2.buf);

  for (size_t i = 0; i < 4096u; i++) {
    assert(w2.shm[out_off + i] == 0x3Cu);
    assert(w2.shm[out_off + 4096u + i] == 0x5Au);
    assert(w2.shm[out_off + 8192u + i] == 0x96u);
  }
  stop_worker(&w2);
  stop_worker(&w1);
  printf("vk_uncap_test: Test 10 (FD-streamed KMST >512 MiB private VRAM buffer restore) PASS\n");
}

/* Test 11: Unaligned 4-byte KMTL_CMD_SET_TG_MEM validation + Shared BAR4-overflow fallback,
 * KMTL_OP_WRITE_BUFFER / KMTL_OP_READ_BUFFER chunked sync, VRAM quota, and KMST restore. */
static void test_tgmem_alignment_and_shared_overflow(const char *worker_bin) {
  const uint64_t shm_size = 64ULL << 20;
  const uint64_t fill_shm_len = 48ULL << 20;
  const uint64_t ov_len = 32ULL << 20;
  const uint64_t priv_opts = (uint64_t)KMTL_STORAGE_MODE_PRIVATE << KMTL_RESOURCE_STORAGE_MODE_SHIFT;
  const char *extra_args[] = {"--max-vram-bytes", "167772160"}; /* 160 MiB VRAM budget */

  test_worker_t w1;
  start_worker_ex(&w1, worker_bin, shm_size, -1, extra_args, 2);

  /* Verify KMTL_FEAT_SHARED_OVERFLOW advertised and legacy client (caps=0) gets KMTL_ERR_NOSPC. */
  struct kmtl_device_info dinfo;
  memset(&dinfo, 0, sizeof(dinfo));
  struct kmtl_resp_hdr di =
      rpc_ok(&w1, KMTL_OP_GET_DEVICE_INFO, 0u, 0, 0, 0, NULL, 0, &dinfo, sizeof(dinfo));
  assert(di.extra_len >= sizeof(dinfo) && (dinfo.flags & KMTL_FEAT_SHARED_OVERFLOW) != 0u);
  rpc_ok(&w1, KMTL_OP_CLIENT_OPEN, 10u, 0, 0, 0, NULL, 0, NULL, 0);
  uint64_t leg_off = 0;
  uint64_t leg_buf = create_buf(&w1, 10u, fill_shm_len, &leg_off);
  assert(leg_buf != 0 && leg_off != KMTL_SHM_OFFSET_NONE);
  struct kmtl_resp_hdr leg_nospc =
      rpc_call(&w1, KMTL_OP_CREATE_BUFFER, 10u, 0, ov_len, 0u, NULL, 0, NULL, 0);
  assert(leg_nospc.status == KMTL_ERR_NOSPC);
  rpc_ok(&w1, KMTL_OP_DESTROY_BUFFER, 10u, leg_buf, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&w1, KMTL_OP_CLIENT_CLOSE, 10u, 0, 0, 0, NULL, 0, NULL, 0);

  rpc_ok(&w1, KMTL_OP_CLIENT_OPEN, 11u, KMTL_CLIENT_CAP_SHARED_OVERFLOW, 0, 0, NULL, 0, NULL, 0);
  uint64_t q = rpc_ok(&w1, KMTL_OP_CREATE_QUEUE, 11u, 0, 0, 0, NULL, 0, NULL, 0).handle;

  /* 1. Unaligned 4-byte KMTL_CMD_SET_TG_MEM must validate and round up to 16 bytes;
   *    wraparound / oversized threadgroup memory must still fail with KMTL_ERR_INVAL. */
  cs_t tg_ok = {0};
  cs_hdr(&tg_ok, KMTL_CMD_BEGIN_COMPUTE, 0);
  struct kmtl_cmd_set_tg_mem tg4 = {
      .hdr = {KMTL_CMD_SET_TG_MEM, 0, sizeof(tg4)},
      .index = 1u,
      .length = 4u,
  };
  cs_push(&tg_ok, &tg4, sizeof(tg4));
  cs_hdr(&tg_ok, KMTL_CMD_END_ENCODER, 0);
  rpc_ok(&w1, KMTL_OP_COMMIT_COMMAND_BUFFER, 11u, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
         tg_ok.buf, (uint32_t)tg_ok.len, NULL, 0);
  free(tg_ok.buf);

  cs_t tg_bad = {0};
  cs_hdr(&tg_bad, KMTL_CMD_BEGIN_COMPUTE, 0);
  struct kmtl_cmd_set_tg_mem tg_wrap = {
      .hdr = {KMTL_CMD_SET_TG_MEM, 0, sizeof(tg_wrap)},
      .index = 1u,
      .length = UINT32_MAX - 3u,
  };
  cs_push(&tg_bad, &tg_wrap, sizeof(tg_wrap));
  cs_hdr(&tg_bad, KMTL_CMD_END_ENCODER, 0);
  struct kmtl_resp_hdr tg_bad_r = rpc_call(&w1, KMTL_OP_COMMIT_COMMAND_BUFFER, 11u, q,
                                           KMTL_COMMIT_WAIT_COMPLETED, 0,
                                           tg_bad.buf, (uint32_t)tg_bad.len, NULL, 0);
  assert(tg_bad_r.status == KMTL_ERR_INVAL);
  free(tg_bad.buf);

  /* 2. Occupy 48 MiB of the 64 MiB BAR4 SHM window, then allocate two 32 MiB Shared buffers
   *    that overflow BAR4 cleanly into off-BAR4 VkDeviceMemory (KMTL_SHM_OFFSET_NONE). */
  uint64_t shm_off = 0;
  uint64_t shm_buf = create_buf(&w1, 11u, fill_shm_len, &shm_off);
  assert(shm_buf != 0 && shm_off != KMTL_SHM_OFFSET_NONE);

  struct kmtl_resp_hdr ov1 =
      rpc_ok(&w1, KMTL_OP_CREATE_BUFFER, 11u, 0, ov_len, 0u, NULL, 0, NULL, 0);
  assert(ov1.handle != 0 && ov1.arg0 == KMTL_SHM_OFFSET_NONE && ov1.arg1 == ov_len);

  struct kmtl_resp_hdr ov2 =
      rpc_ok(&w1, KMTL_OP_CREATE_BUFFER, 11u, 0, ov_len, 0u, NULL, 0, NULL, 0);
  assert(ov2.handle != 0 && ov2.arg0 == KMTL_SHM_OFFSET_NONE && ov2.arg1 == ov_len);

  /* Exceeding --max-vram-bytes (160 MiB) must still fail closed with KMTL_ERR_NOMEM. */
  struct kmtl_resp_hdr ov_oom =
      rpc_call(&w1, KMTL_OP_CREATE_BUFFER, 11u, 0, 96ULL << 20, 0u, NULL, 0, NULL, 0);
  assert(ov_oom.status == KMTL_ERR_NOMEM);

  /* Private buffer must reject KMTL_OP_WRITE_BUFFER / KMTL_OP_READ_BUFFER with KMTL_ERR_PERM. */
  struct kmtl_resp_hdr priv =
      rpc_ok(&w1, KMTL_OP_CREATE_BUFFER, 11u, 0, 16384ULL, priv_opts, NULL, 0, NULL, 0);
  uint8_t probe[64] = {0x42};
  assert(rpc_call(&w1, KMTL_OP_WRITE_BUFFER, 11u, priv.handle, 0u, sizeof(probe),
                  probe, sizeof(probe), NULL, 0).status == KMTL_ERR_PERM);
  assert(rpc_call(&w1, KMTL_OP_READ_BUFFER, 11u, priv.handle, 0u, sizeof(probe),
                  NULL, 0, probe, sizeof(probe)).status == KMTL_ERR_PERM);

  /* Untouched overflow buffer reads back all zeros via needs_clear fast path. */
  uint8_t zero_chk[4096];
  memset(zero_chk, 0xEE, sizeof(zero_chk));
  rpc_ok(&w1, KMTL_OP_READ_BUFFER, 11u, ov1.handle, 0u, sizeof(zero_chk),
         NULL, 0, zero_chk, sizeof(zero_chk));
  for (size_t i = 0; i < sizeof(zero_chk); i++) assert(zero_chk[i] == 0u);

  /* Partial write at non-zero offset must zero-init the rest and preserve written bytes. */
  uint8_t pat[4096];
  for (size_t i = 0; i < sizeof(pat); i++) pat[i] = (uint8_t)((i * 13u + 7u) & 0xFFu);
  rpc_ok(&w1, KMTL_OP_WRITE_BUFFER, 11u, ov1.handle, 8192u, sizeof(pat),
         pat, sizeof(pat), NULL, 0);

  /* Out-of-bounds write/read must fail with KMTL_ERR_INVAL. */
  assert(rpc_call(&w1, KMTL_OP_WRITE_BUFFER, 11u, ov1.handle, ov_len - 16u, 32u,
                  pat, 32u, NULL, 0).status == KMTL_ERR_INVAL);
  assert(rpc_call(&w1, KMTL_OP_READ_BUFFER, 11u, ov1.handle, ov_len - 16u, 32u,
                  NULL, 0, zero_chk, 32u).status == KMTL_ERR_INVAL);

  /* GPU blit from ov1 (including untouched head + written middle) into ov2, then readback ov2. */
  cs_t bcs = {0};
  cs_hdr(&bcs, KMTL_CMD_BEGIN_BLIT, 0);
  struct kmtl_cmd_blit_copy bcp = {
      .hdr = {KMTL_CMD_BLIT_COPY_BUFFER, 0, sizeof(bcp)},
      .src_handle = ov1.handle,
      .dst_handle = ov2.handle,
      .src_offset = 0u,
      .dst_offset = 0u,
      .size = 16384u,
  };
  cs_push(&bcs, &bcp, sizeof(bcp));
  cs_hdr(&bcs, KMTL_CMD_END_ENCODER, 0);
  rpc_ok(&w1, KMTL_OP_COMMIT_COMMAND_BUFFER, 11u, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
         bcs.buf, (uint32_t)bcs.len, NULL, 0);
  free(bcs.buf);

  uint8_t rb[16384];
  memset(rb, 0xCC, sizeof(rb));
  rpc_ok(&w1, KMTL_OP_READ_BUFFER, 11u, ov2.handle, 0u, sizeof(rb), NULL, 0, rb, sizeof(rb));
  for (size_t i = 0; i < 8192u; i++) assert(rb[i] == 0u);
  assert(memcmp(rb + 8192u, pat, sizeof(pat)) == 0);
  for (size_t i = 12288u; i < 16384u; i++) assert(rb[i] == 0u);

  /* KMTL_OP_DIFF_BUFFER: hash parity, private rejection, single-chunk dirty bitmap, and
   * read-only known_write_gen fast-skip on DEVICE_LOCAL overflow buffers. */
  {
    const uint32_t nchunks = (uint32_t)(ov_len / KMTL_BUF_HASH_CHUNK_BYTES); /* 512 chunks */
    const uint32_t bm_bytes = (nchunks + 7u) / 8u;
    size_t diff_in_len = sizeof(struct kmtl_buf_diff_req) + (size_t)nchunks * sizeof(uint64_t);
    uint8_t *diff_in = (uint8_t *)malloc(diff_in_len);
    uint8_t *bm = (uint8_t *)malloc(bm_bytes);
    assert(diff_in != NULL && bm != NULL);

    /* Verify HW vs SW dual-CRC32 parity. */
    assert(vk_chunk_hash64(pat, sizeof(pat)) == vk_chunk_hash_sw64(pat, sizeof(pat)));
    assert(vk_chunk_hash64(pat, 7u) == vk_chunk_hash_sw64(pat, 7u));

    /* Private buffer rejects KMTL_OP_DIFF_BUFFER with KMTL_ERR_PERM. */
    struct kmtl_buf_diff_req preq = {0ULL, 16384ULL, KMTL_BUF_HASH_CHUNK_BYTES, 1u, 0ULL};
    uint64_t z16k = vk_zero_chunk_hash64(16384u);
    uint8_t ppay[sizeof(preq) + sizeof(uint64_t)];
    memcpy(ppay, &preq, sizeof(preq));
    memcpy(ppay + sizeof(preq), &z16k, sizeof(z16k));
    uint8_t bm1 = 0u;
    assert(rpc_call(&w1, KMTL_OP_DIFF_BUFFER, 11u, priv.handle, 0u, 0u,
                    ppay, (uint32_t)sizeof(ppay), &bm1, 1u).status == KMTL_ERR_PERM);

    /* ov1 was only written via WRITE_BUFFER + read by blit src -> gpu_write_gen is still 1! */
    struct kmtl_buf_diff_req dreq = {0ULL, ov_len, KMTL_BUF_HASH_CHUNK_BYTES, nchunks, 1ULL};
    memcpy(diff_in, &dreq, sizeof(dreq));
    uint64_t z64 = vk_zero_chunk_hash64(KMTL_BUF_HASH_CHUNK_BYTES);
    uint64_t *hashes = (uint64_t *)(diff_in + sizeof(dreq));
    for (uint32_t i = 0u; i < nchunks; i++) hashes[i] = z64;
    struct kmtl_resp_hdr dr = rpc_ok(&w1, KMTL_OP_DIFF_BUFFER, 11u, ov1.handle, 0u, 0u,
                                     diff_in, (uint32_t)diff_in_len, bm, bm_bytes);
    assert(dr.arg0 == 0ULL && dr.arg1 == 1ULL && dr.extra_len == 0u);

    /* ov2 was written by blit dst in chunk 0 -> gpu_write_gen >= 2, ONLY chunk 0 is dirty. */
    dreq.known_write_gen = 1ULL;
    memcpy(diff_in, &dreq, sizeof(dreq));
    memset(bm, 0xAA, bm_bytes);
    dr = rpc_ok(&w1, KMTL_OP_DIFF_BUFFER, 11u, ov2.handle, 0u, 0u,
                diff_in, (uint32_t)diff_in_len, bm, bm_bytes);
    assert(dr.arg0 == 1ULL && dr.arg1 >= 2ULL && dr.extra_len == bm_bytes);
    assert(bm[0] == 0x01u);
    for (uint32_t i = 1u; i < bm_bytes; i++) assert(bm[i] == 0u);
    uint64_t ov2_gen = dr.arg1;

    /* Update chunk 0 hash to match ov2, verify forced compare returns 0 dirty chunks. */
    uint8_t *c0 = (uint8_t *)calloc(1u, KMTL_BUF_HASH_CHUNK_BYTES);
    assert(c0 != NULL);
    memcpy(c0 + 8192u, pat, sizeof(pat));
    hashes[0] = vk_chunk_hash64(c0, KMTL_BUF_HASH_CHUNK_BYTES);
    free(c0);

    dreq.known_write_gen = 0ULL;
    memcpy(diff_in, &dreq, sizeof(dreq));
    dr = rpc_ok(&w1, KMTL_OP_DIFF_BUFFER, 11u, ov2.handle, 0u, 0u,
                diff_in, (uint32_t)diff_in_len, bm, bm_bytes);
    assert(dr.arg0 == 0ULL && dr.arg1 == ov2_gen && dr.extra_len == 0u);

    /* Blit-fill chunk 17 of ov2: DIFF_BUFFER must flag ONLY bit 17 and bump gpu_write_gen. */
    cs_t fcs = {0};
    cs_hdr(&fcs, KMTL_CMD_BEGIN_BLIT, 0);
    struct kmtl_cmd_blit_fill bfl = {
        .hdr = {KMTL_CMD_BLIT_FILL_BUFFER, 0, sizeof(bfl)},
        .dst_handle = ov2.handle,
        .offset = 17ULL * KMTL_BUF_HASH_CHUNK_BYTES + 256ULL,
        .size = 64ULL,
        .value = 0x3Cu,
    };
    cs_push(&fcs, &bfl, sizeof(bfl));
    cs_hdr(&fcs, KMTL_CMD_END_ENCODER, 0);
    rpc_ok(&w1, KMTL_OP_COMMIT_COMMAND_BUFFER, 11u, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
           fcs.buf, (uint32_t)fcs.len, NULL, 0);
    free(fcs.buf);

    dreq.known_write_gen = ov2_gen;
    memcpy(diff_in, &dreq, sizeof(dreq));
    memset(bm, 0, bm_bytes);
    dr = rpc_ok(&w1, KMTL_OP_DIFF_BUFFER, 11u, ov2.handle, 0u, 0u,
                diff_in, (uint32_t)diff_in_len, bm, bm_bytes);
    assert(dr.arg0 == 1ULL && dr.arg1 > ov2_gen && dr.extra_len == bm_bytes);
    for (uint32_t i = 0u; i < nchunks; i++) {
      int bit = (bm[i >> 3] >> (i & 7u)) & 1;
      assert(bit == (i == 17u ? 1 : 0));
    }

    free(bm);
    free(diff_in);
  }

  /* KMST checkpoint/restore preserves overflow Shared buffer contents and readback. */
  int ckpt_fd = memfd_create("vk-shared-ov-ckpt", MFD_CLOEXEC);
  assert(ckpt_fd >= 0);
  struct kmtl_resp_hdr cr = send_frame_raw(&w1, KMTL_FRAME_CHECKPOINT_FD, 0, 0, 0, 0, 2u,
                                           NULL, 0, NULL, 0, &ckpt_fd, 1);
  assert(cr.status == KMTL_OK && cr.arg0 > 0u);

  test_worker_t w2;
  start_worker_ex(&w2, worker_bin, shm_size, w1.shm_fd, extra_args, 2);
  struct kmtl_resp_hdr rr = send_frame_raw(&w2, KMTL_FRAME_RESTORE_FD, 0, 0, 0, UINT64_MAX, cr.arg0,
                                           NULL, 0, NULL, 0, &ckpt_fd, 1);
  assert(rr.status == KMTL_OK);
  close(ckpt_fd);

  uint8_t rb2[4096];
  memset(rb2, 0, sizeof(rb2));
  rpc_ok(&w2, KMTL_OP_READ_BUFFER, 11u, ov2.handle, 8192u, sizeof(rb2), NULL, 0, rb2, sizeof(rb2));
  assert(memcmp(rb2, pat, sizeof(pat)) == 0);

  /* Destroy overflow buffers and verify VRAM quota is reclaimed cleanly. */
  rpc_ok(&w1, KMTL_OP_DESTROY_BUFFER, 11u, ov1.handle, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&w1, KMTL_OP_DESTROY_BUFFER, 11u, ov2.handle, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&w1, KMTL_OP_DESTROY_BUFFER, 11u, priv.handle, 0, 0, NULL, 0, NULL, 0);
  struct kmtl_resp_hdr ov_reclaimed =
      rpc_ok(&w1, KMTL_OP_CREATE_BUFFER, 11u, 0, 64ULL << 20, 0u, NULL, 0, NULL, 0);
  assert(ov_reclaimed.handle != 0 && ov_reclaimed.arg0 == KMTL_SHM_OFFSET_NONE);
  rpc_ok(&w1, KMTL_OP_DESTROY_BUFFER, 11u, ov_reclaimed.handle, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&w1, KMTL_OP_DESTROY_BUFFER, 11u, shm_buf, 0, 0, NULL, 0, NULL, 0);

  stop_worker(&w2);
  stop_worker(&w1);
  printf("vk_uncap_test: Test 11 (4B SET_TG_MEM + Shared BAR4-overflow + WRITE/READ_BUFFER + KMST) PASS\n");
}

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  const char *worker_bin = (argc > 1) ? argv[1] : "./kido-vk-worker";
  bool is_small_gpu = (getenv("VK_UNCAP_SMALL_GPU") != NULL);
  bool test_256m = !is_small_gpu && (getenv("VK_UNCAP_SKIP_256M") == NULL);

  test_clients_queues_and_quotas(worker_bin);
  test_compute_uncapping(worker_bin, is_small_gpu);
  test_fd_checkpoint_and_large_texture(worker_bin, test_256m);
  if (!is_small_gpu) {
    test_monotonic_drain_timeout(worker_bin);
  }
  test_malformed_kmst_and_legacy_cap(worker_bin);
  test_private_vram_buffers_and_kmst(worker_bin);
  test_tgmem_alignment_and_shared_overflow(worker_bin);
  if (test_256m) {
    test_private_vram_streaming_kmst_over_512m(worker_bin);
  }
  printf("vk_uncap_test: ALL TESTS PASSED!\n");
  return 0;
}
