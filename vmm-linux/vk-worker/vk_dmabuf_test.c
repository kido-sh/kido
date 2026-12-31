/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "kmtl_proto.h"
#include "kmtl_chunk_hash.h"
#include "vk_kmst.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/udmabuf.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define KMTL_FRAME_GUEST_RPC 0u
#define KMTL_FRAME_CHECKPOINT 3u
#define KMTL_FRAME_RESTORE_FD 6u
#define KMTL_FRAME_GUEST_RPC_FD 7u
#define KMTL_FRAME_VMM_QUIESCE 8u
#define KMTL_BLIT_FILL_FLAG_VRAM_ZEROIZE (1u << 0)
#define KMTL_FN_TYPE_KERNEL 3u

static const uint8_t k_test_kmst_key[KMST_SHA256_LEN] = {
    0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
    0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
    0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78,
    0x89, 0x9a, 0xab, 0xbc, 0xcd, 0xde, 0xef, 0xf0,
};
static const char *k_test_kmst_key_hex =
    "102132435465768798a9bacbdcedfe0f0112233445566778899aabbccddeeff0";

static uint64_t now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static bool write_all(int fd, const void *buf, size_t len) {
  const uint8_t *p = (const uint8_t *)buf;
  while (len > 0) {
    ssize_t n = write(fd, p, len);
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (n == 0) return false;
    p += (size_t)n;
    len -= (size_t)n;
  }
  return true;
}

static bool read_all(int fd, void *buf, size_t len) {
  uint8_t *p = (uint8_t *)buf;
  while (len > 0) {
    ssize_t n = read(fd, p, len);
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (n == 0) return false;
    p += (size_t)n;
    len -= (size_t)n;
  }
  return true;
}

static bool send_frame_hdr_with_fd(int sock, const uint8_t *hdr, size_t hdr_len, int fd) {
  union {
    struct cmsghdr align;
    uint8_t buf[CMSG_SPACE(sizeof(int))];
  } ctrl;
  memset(&ctrl, 0, sizeof(ctrl));
  struct iovec iov = {.iov_base = (void *)hdr, .iov_len = hdr_len};
  struct msghdr msg;
  memset(&msg, 0, sizeof(msg));
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = ctrl.buf;
  msg.msg_controllen = sizeof(ctrl.buf);
  struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
  cmsg->cmsg_level = SOL_SOCKET;
  cmsg->cmsg_type = SCM_RIGHTS;
  cmsg->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(cmsg), &fd, sizeof(fd));

  ssize_t sent = -1;
  do {
    sent = sendmsg(sock, &msg, MSG_NOSIGNAL);
  } while (sent < 0 && errno == EINTR);
  if (sent <= 0) return false;
  if ((size_t)sent < hdr_len) {
    return write_all(sock, hdr + sent, hdr_len - (size_t)sent);
  }
  return true;
}

typedef struct {
  pid_t pid;
  int sock;
  int shm_fd;
  uint8_t *shm_base;
  uint64_t shm_size;
} worker_proc_t;

static void start_worker(worker_proc_t *wp, const char *worker_bin, uint64_t shm_size) {
  memset(wp, 0, sizeof(*wp));
  wp->shm_size = shm_size;
  int sv[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0);
  int shm_fd = memfd_create("kido-dmabuf-test-shm", MFD_CLOEXEC | MFD_ALLOW_SEALING);
  assert(shm_fd >= 0);
  assert(ftruncate(shm_fd, (off_t)shm_size) == 0);
  assert(fcntl(shm_fd, F_ADD_SEALS, F_SEAL_SHRINK) == 0);
  void *base = mmap(NULL, (size_t)shm_size, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
  assert(base != MAP_FAILED);

  pid_t pid = fork();
  assert(pid >= 0);
  if (pid == 0) {
    close(sv[0]);
    int csock = fcntl(sv[1], F_DUPFD, 3);
    int cshm = fcntl(shm_fd, F_DUPFD, 4);
    assert(csock >= 0 && cshm >= 0);
    close(sv[1]);
    close(shm_fd);
    char s_sock[32], s_shm[32], s_bytes[32];
    snprintf(s_sock, sizeof(s_sock), "%d", csock);
    snprintf(s_shm, sizeof(s_shm), "%d", cshm);
    snprintf(s_bytes, sizeof(s_bytes), "%llu", (unsigned long long)shm_size);
    setenv("KIDO_KMST_HMAC_KEY", k_test_kmst_key_hex, 1);
    execl(worker_bin, worker_bin, "--sock-fd", s_sock, "--shm-fd", s_shm,
          "--shm-bytes", s_bytes, (char *)NULL);
    perror("execl kido-vk-worker");
    _exit(127);
  }
  close(sv[1]);
  wp->pid = pid;
  wp->sock = sv[0];
  wp->shm_fd = shm_fd;
  wp->shm_base = (uint8_t *)base;
}

static void stop_worker(worker_proc_t *wp) {
  if (wp->sock >= 0) close(wp->sock);
  if (wp->pid > 0) {
    int status = 0;
    waitpid(wp->pid, &status, 0);
  }
  if (wp->shm_base) munmap(wp->shm_base, (size_t)wp->shm_size);
  if (wp->shm_fd >= 0) close(wp->shm_fd);
}

static struct kmtl_resp_hdr rpc_ex(worker_proc_t *wp,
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
                                   int pass_fd) {
  struct kmtl_req_hdr req;
  memset(&req, 0, sizeof(req));
  req.magic = KMTL_MAGIC;
  req.version = KMTL_PROTO_VERSION;
  req.opcode = opcode;
  req.client_id = cid;
  req.handle = handle;
  req.arg0 = arg0;
  req.arg1 = arg1;

  uint8_t fhdr[1 + sizeof(req) + 8];
  fhdr[0] = frame_kind;
  memcpy(fhdr + 1, &req, sizeof(req));
  memcpy(fhdr + 1 + sizeof(req), &in_len, 4);
  memcpy(fhdr + 1 + sizeof(req) + 4, &out_cap, 4);

  if (pass_fd >= 0) {
    assert(send_frame_hdr_with_fd(wp->sock, fhdr, sizeof(fhdr), pass_fd));
  } else {
    assert(write_all(wp->sock, fhdr, sizeof(fhdr)));
  }
  if (in_len > 0) {
    assert(write_all(wp->sock, in_buf, in_len));
  }

  struct kmtl_resp_hdr resp;
  assert(read_all(wp->sock, &resp, sizeof(resp)));
  assert(resp.extra_len <= out_cap);
  if (resp.extra_len > 0) {
    uint8_t *dst = (uint8_t *)out_buf;
    uint8_t *scratch = NULL;
    if (!dst) {
      scratch = (uint8_t *)malloc(resp.extra_len);
      assert(scratch != NULL);
      dst = scratch;
    }
    assert(read_all(wp->sock, dst, resp.extra_len));
    free(scratch);
  }
  return resp;
}

static int count_open_fds(pid_t pid) {
  char path[64];
  snprintf(path, sizeof(path), "/proc/%d/fd", (int)pid);
  DIR *d = opendir(path);
  if (!d) return -1;
  int n = 0;
  struct dirent *de;
  while ((de = readdir(d)) != NULL) {
    if (de->d_name[0] != '.') n++;
  }
  closedir(d);
  return n;
}

static uint64_t read_sysfs_u64(const char *path, uint64_t fallback) {
  FILE *f = fopen(path, "r");
  if (!f) return fallback;
  unsigned long long v = fallback;
  if (fscanf(f, "%llu", &v) != 1) v = fallback;
  fclose(f);
  return (uint64_t)v;
}

static int mint_scattered_udmabuf(int udmabuf_fd,
                                  int guest_memfd,
                                  int guard_fd,
                                  const uint64_t *offsets,
                                  const uint64_t *sizes,
                                  uint32_t count,
                                  uint64_t guard_bytes,
                                  uint64_t host_page) {
  uint32_t guard_pages = (guard_bytes > 0) ? (uint32_t)((guard_bytes + host_page - 1) / host_page) : 0u;
  uint32_t total = count + guard_pages;
  size_t req_bytes = sizeof(struct udmabuf_create_list) + (size_t)total * sizeof(struct udmabuf_create_item);
  struct udmabuf_create_list *list = (struct udmabuf_create_list *)calloc(1, req_bytes);
  assert(list != NULL);
  list->flags = UDMABUF_FLAGS_CLOEXEC;
  list->count = total;
  for (uint32_t i = 0; i < count; i++) {
    list->list[i].memfd = (uint32_t)guest_memfd;
    list->list[i].offset = offsets[i];
    list->list[i].size = sizes[i];
  }
  for (uint32_t g = 0; g < guard_pages; g++) {
    list->list[count + g].memfd = (uint32_t)guard_fd;
    list->list[count + g].offset = 0;
    list->list[count + g].size = host_page;
  }
  int dfd = ioctl(udmabuf_fd, UDMABUF_CREATE_LIST, list);
  int saved_errno = errno;
  free(list);
  errno = saved_errno;
  return dfd;
}

static uint8_t *compile_glsl_comp(const char *glsl, size_t *out_len) {
  char tmpl[] = "/tmp/vk-dmabuf-spv-XXXXXX";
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
  snprintf(cmd, sizeof(cmd),
           "glslangValidator -V --target-env vulkan1.3 -S comp -o '%s' '%s' >/dev/null",
           out_path, in_path);
  int rc = system(cmd);
  assert(rc == 0);

  int sfd = open(out_path, O_RDONLY);
  assert(sfd >= 0);
  struct stat st;
  assert(fstat(sfd, &st) == 0 && st.st_size >= 20);
  uint8_t *bytes = (uint8_t *)malloc((size_t)st.st_size);
  assert(bytes != NULL);
  assert(read_all(sfd, bytes, (size_t)st.st_size));
  close(sfd);
  unlink(in_path);
  unlink(out_path);
  rmdir(dir);
  *out_len = (size_t)st.st_size;
  return bytes;
}

static void seed_rmw_client(worker_proc_t *wp,
                            uint32_t cid,
                            uint64_t q_handle,
                            uint64_t pso_handle) {
  const char *glsl =
      "#version 450\n"
      "layout(local_size_x_id = 65536, local_size_y_id = 65537, local_size_z_id = 65538) in;\n"
      "layout(set = 0, binding = 0) buffer DataBuf { uint data[]; } buf0;\n"
      "layout(set = 0, binding = 1) readonly buffer ParamBuf { uint salt; uint n_words; } p;\n"
      "void main() {\n"
      "  uint stride = gl_NumWorkGroups.x * gl_WorkGroupSize.x;\n"
      "  for (uint i = gl_GlobalInvocationID.x; i < p.n_words; i += stride) {\n"
      "    buf0.data[i] = (buf0.data[i] ^ 0xA5A55A5Au) + p.salt;\n"
      "  }\n"
      "}\n";
  size_t spv_len = 0;
  uint8_t *spv = compile_glsl_comp(glsl, &spv_len);

  uint8_t lib_sha[KMST_SHA256_LEN];
  uint8_t fn_sha[KMST_SHA256_LEN];
  uint8_t spv_sha[KMST_SHA256_LEN];
  const char *dummy_src = "kernel void rmw_xor(){}";
  kmst_sha256_tagged(KMST_LIB_SOURCE, dummy_src, strlen(dummy_src), lib_sha);
  kmst_sha256_ctx_t fctx;
  uint32_t ftag = 0x10u;
  kmst_sha256_init(&fctx);
  kmst_sha256_update(&fctx, &ftag, sizeof(ftag));
  kmst_sha256_update(&fctx, lib_sha, KMST_SHA256_LEN);
  kmst_sha256_final(&fctx, fn_sha);
  uint32_t binding_mask = 0x3u;
  uint32_t readonly_mask = 0x2u; /* binding 1 is readonly ParamBuf */
  kmst_compute_spirv_mac(k_test_kmst_key, fn_sha, KMTL_FN_TYPE_KERNEL, 1u,
                         binding_mask, readonly_mask, spv, spv_len, spv_sha);

  kmst_buf_t out, sec;
  kmst_buf_init(&out);
  kmst_buf_init(&sec);

  kmst_header_t hdr;
  memset(&hdr, 0, sizeof(hdr));
  hdr.magic = KMST_MAGIC;
  hdr.version = KMST_VERSION;
  hdr.host_page_size = 16384u;
  hdr.shm_limit_bytes = wp->shm_size;
  hdr.next_handle = 100u;
  assert(kmst_w_bytes(&out, &hdr, sizeof(hdr)));
  uint32_t sc = 0;

  /* KMST_SEC_CLIENTS: bit 1 (allow_gfx), bit 5 (SHARED_OVERFLOW), bit 6 (GUEST_DMABUF) */
  sec.len = 0;
  assert(kmst_w_u32(&sec, cid) && kmst_w_u32(&sec, 0u) && kmst_w_u32(&sec, 1u) &&
         kmst_w_u32(&sec, 2u | 32u | 64u) && kmst_w_u64(&sec, 0u));
  assert(kmst_append_sec(&out, KMST_SEC_CLIENTS, 1u, &sec, &sc));

  /* KMST_SEC_VK_SPIRV */
  sec.len = 0;
  assert(kmst_w_bytes(&sec, fn_sha, KMST_SHA256_LEN) &&
         kmst_w_bytes(&sec, spv_sha, KMST_SHA256_LEN) &&
         kmst_w_u32(&sec, KMTL_FN_TYPE_KERNEL) &&
         kmst_w_u8(&sec, 1u) &&
         kmst_w_u32(&sec, binding_mask) &&
         kmst_w_u32(&sec, readonly_mask) &&
         kmst_w_u64(&sec, (uint64_t)spv_len) &&
         kmst_w_bytes(&sec, spv, spv_len));
  assert(kmst_append_sec(&out, KMST_SEC_VK_SPIRV, 1u, &sec, &sc));

  /* KMST_SEC_FN_SPECS */
  sec.len = 0;
  assert(kmst_w_bytes(&sec, fn_sha, KMST_SHA256_LEN) &&
         kmst_w_bytes(&sec, lib_sha, KMST_SHA256_LEN) &&
         kmst_w_str(&sec, "rmw_xor") &&
         kmst_w_u64(&sec, 0ULL));
  assert(kmst_append_sec(&out, KMST_SEC_FN_SPECS, 1u, &sec, &sc));

  /* KMST_SEC_COMPUTE_PSOS */
  sec.len = 0;
  assert(kmst_w_u64(&sec, pso_handle) &&
         kmst_w_u32(&sec, cid) &&
         kmst_w_bytes(&sec, fn_sha, KMST_SHA256_LEN) &&
         kmst_w_u64(&sec, 256ULL) &&
         kmst_w_u64(&sec, 0ULL) &&
         kmst_w_str(&sec, "rmw_xor"));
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

  int sfd = memfd_create("vk-dmabuf-seed", MFD_CLOEXEC);
  assert(sfd >= 0);
  assert(write_all(sfd, out.data, out.len));
  struct kmtl_resp_hdr r = rpc_ex(wp, KMTL_FRAME_RESTORE_FD, 0, 0, 0, UINT64_MAX,
                                  (uint64_t)out.len, NULL, 0, NULL, 4096, sfd);
  close(sfd);
  assert(r.status == KMTL_OK && r.arg1 == 1u);
  kmst_buf_free(&sec);
  kmst_buf_free(&out);
  free(spv);
}

static void dispatch_rmw(worker_proc_t *wp,
                         uint32_t cid,
                         uint64_t qh,
                         uint64_t pso_h,
                         uint64_t buf_h,
                         uint32_t n_words,
                         uint32_t salt) {
  uint8_t cs[512];
  size_t pos = 0;

  struct kmtl_cmd_hdr beg = {KMTL_CMD_BEGIN_COMPUTE, 0, sizeof(beg)};
  memcpy(cs + pos, &beg, sizeof(beg)); pos += sizeof(beg);

  struct kmtl_cmd_set_pipeline sp = {.hdr = {KMTL_CMD_SET_PIPELINE, 0, sizeof(sp)}, .pso_handle = pso_h};
  memcpy(cs + pos, &sp, sizeof(sp)); pos += sizeof(sp);

  struct kmtl_cmd_set_buffer sb = {.hdr = {KMTL_CMD_SET_BUFFER, 0, sizeof(sb)}, .index = 0, .buf_handle = buf_h, .offset = 0};
  memcpy(cs + pos, &sb, sizeof(sb)); pos += sizeof(sb);

  struct {
    struct kmtl_cmd_set_bytes hdr;
    uint32_t salt;
    uint32_t n_words;
  } sby = {.hdr = {.hdr = {KMTL_CMD_SET_BYTES, 0, sizeof(sby)}, .index = 1, .length = 8},
           .salt = salt, .n_words = n_words};
  memcpy(cs + pos, &sby, sizeof(sby)); pos += sizeof(sby);

  uint32_t tg = 256u;
  uint32_t ng = (n_words + tg - 1u) / tg;
  if (ng > 4096u) ng = 4096u;
  if (ng == 0u) ng = 1u;
  struct kmtl_cmd_dispatch disp = {
      .hdr = {KMTL_CMD_DISPATCH_THREADGROUPS, 0, sizeof(disp)},
      .gx = ng, .gy = 1, .gz = 1,
      .tx = tg, .ty = 1, .tz = 1,
  };
  memcpy(cs + pos, &disp, sizeof(disp)); pos += sizeof(disp);

  struct kmtl_cmd_hdr end = {KMTL_CMD_END_ENCODER, 0, sizeof(end)};
  memcpy(cs + pos, &end, sizeof(end)); pos += sizeof(end);

  struct kmtl_resp_hdr r = rpc_ex(wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_COMMIT_COMMAND_BUFFER,
                                  cid, qh, KMTL_COMMIT_WAIT_COMPLETED, 0,
                                  cs, (uint32_t)pos, NULL, 4096, -1);
  assert(r.status == KMTL_OK);
}

int main(int argc, char **argv) {
  const char *worker_bin = (argc > 1) ? argv[1] : "./kido-vk-worker";
  uint64_t host_page = (uint64_t)getpagesize();
  assert(host_page >= 4096u);

  int udmabuf_fd = open("/dev/udmabuf", O_RDWR | O_CLOEXEC);
  if (udmabuf_fd < 0) {
    fprintf(stderr, "vk_dmabuf_test: /dev/udmabuf unavailable (%s); skipping\n", strerror(errno));
    return 77;
  }

  int guard_fd = memfd_create("kido-test-guard", MFD_CLOEXEC | MFD_ALLOW_SEALING);
  assert(guard_fd >= 0);
  assert(ftruncate(guard_fd, (off_t)host_page) == 0);
  assert(fcntl(guard_fd, F_ADD_SEALS, F_SEAL_SHRINK) == 0);

  worker_proc_t wp;
  start_worker(&wp, worker_bin, 64ULL << 20);

  /* 1. Verify device info flags and guard bytes. */
  struct kmtl_device_info dinfo;
  memset(&dinfo, 0, sizeof(dinfo));
  struct kmtl_resp_hdr r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_GET_DEVICE_INFO,
                                  0, 0, 0, 0, NULL, 0, &dinfo, sizeof(dinfo), -1);
  assert(r.status == KMTL_OK && r.extra_len >= sizeof(dinfo));
  bool dma_coherent = (dinfo.flags & KMTL_FEAT_DMA_COHERENT) != 0u;
  uint64_t guard_bytes = dinfo.dmabuf_guard_bytes;
  if (guard_bytes == 0ULL && !dma_coherent) guard_bytes = host_page;
  printf("vk_dmabuf_test: gpu='%s' page=%llu dma_coherent=%d guard=%llu flags=0x%x\n",
         dinfo.name, (unsigned long long)host_page, dma_coherent ? 1 : 0,
         (unsigned long long)guard_bytes, dinfo.flags);
  assert((dinfo.flags & KMTL_FEAT_SHARED_OVERFLOW) != 0u);
  assert((dinfo.flags & KMTL_FEAT_GUEST_DMABUF) != 0u);

  /* 2. Legacy client BAR4-overflow rejection (caps == 0). */
  r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_CLIENT_OPEN, 1u, 0ULL, 0, 0, NULL, 0, NULL, 0, -1);
  assert(r.status == KMTL_OK);
  r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_CREATE_BUFFER, 1u, 0, 48ULL << 20, 0, NULL, 0, NULL, 0, -1);
  assert(r.status == KMTL_OK && r.arg0 != KMTL_SHM_OFFSET_NONE);
  uint64_t leg_h = r.handle;
  r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_CREATE_BUFFER, 1u, 0, 32ULL << 20, 0, NULL, 0, NULL, 0, -1);
  assert(r.status == KMTL_ERR_NOSPC);
  r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_DESTROY_BUFFER, 1u, leg_h, 0, 0, NULL, 0, NULL, 0, -1);
  assert(r.status == KMTL_OK);
  r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_CLIENT_CLOSE, 1u, 0, 0, 0, NULL, 0, NULL, 0, -1);
  assert(r.status == KMTL_OK);

  /* 3. Seed guest-dmabuf capable client with SPIR-V RMW compute kernel. */
  const uint32_t cid = 2u;
  const uint64_t qh = 10u;
  const uint64_t pso_h = 20u;
  seed_rmw_client(&wp, cid, qh, pso_h);

  /* 4. Multi-round scattered guest-GPA zero-copy compute RMW (verifies Round 0..3 bit-exact!). */
  const uint32_t n_slices = 16u;
  const uint64_t slice_bytes = (host_page < 16384u) ? 16384ULL : host_page;
  const uint64_t total_ram = (uint64_t)n_slices * slice_bytes * 2ULL;
  int guest_ram_fd = memfd_create("kido-test-guest-ram", MFD_CLOEXEC | MFD_ALLOW_SEALING);
  assert(guest_ram_fd >= 0);
  assert(ftruncate(guest_ram_fd, (off_t)total_ram) == 0);
  assert(fcntl(guest_ram_fd, F_ADD_SEALS, F_SEAL_SHRINK) == 0);
  uint8_t *guest_ram = (uint8_t *)mmap(NULL, (size_t)total_ram, PROT_READ | PROT_WRITE,
                                       MAP_SHARED, guest_ram_fd, 0);
  assert(guest_ram != MAP_FAILED);

  uint64_t offsets[16], sizes[16];
  for (uint32_t i = 0; i < n_slices; i++) {
    /* Non-contiguous reverse-strided pages inside simulated guest RAM! */
    offsets[i] = (uint64_t)(n_slices - 1u - i) * 2ULL * slice_bytes;
    sizes[i] = slice_bytes;
  }
  uint64_t buf_bytes = (uint64_t)n_slices * slice_bytes;
  uint32_t n_words = (uint32_t)(buf_bytes / 4ULL);

  int baseline_fds = count_open_fds(wp.pid);
  int dfd = mint_scattered_udmabuf(udmabuf_fd, guest_ram_fd, guard_fd,
                                   offsets, sizes, n_slices, guard_bytes, host_page);
  assert(dfd >= 0);

  struct kmtl_create_buffer_guest_pages_req greq = {
      .length = buf_bytes,
      .options = 0ULL,
      .page_size = (uint32_t)slice_bytes,
      .extent_count = n_slices,
      .page_offset = 0u,
      .reserved = 0u,
  };
  r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC_FD, KMTL_OP_CREATE_BUFFER_GUEST_PAGES,
             cid, 0, buf_bytes, guard_bytes, &greq, sizeof(greq), NULL, 4096, dfd);
  close(dfd);
  assert(r.status == KMTL_OK && r.handle != 0 && r.arg0 == KMTL_SHM_OFFSET_NONE && r.arg1 == buf_bytes);
  uint64_t gbuf_h = r.handle;

  /* Checkpoint must fail with KMTL_ERR_BUSY while guest-dmabuf buffer is active. */
  r = rpc_ex(&wp, KMTL_FRAME_CHECKPOINT, 0, 0, 1000ULL, 0, 0, NULL, 0, NULL, 4096, -1);
  assert(r.status == KMTL_ERR_BUSY);

  /* Seed scattered guest RAM directly from CPU and run 4 consecutive GPU RMW rounds. */
  uint32_t words_per_slice = (uint32_t)(slice_bytes / 4ULL);
  for (uint32_t s = 0; s < n_slices; s++) {
    uint32_t *sp = (uint32_t *)(guest_ram + offsets[s]);
    for (uint32_t w = 0; w < words_per_slice; w++) {
      uint32_t gid = s * words_per_slice + w;
      sp[w] = 0x10000000u + gid * 3u;
    }
  }
  for (uint32_t round = 0; round < 4u; round++) {
    uint32_t salt = 0x11110000u + round * 17u;
    dispatch_rmw(&wp, cid, qh, pso_h, gbuf_h, n_words, salt);
    uint64_t mismatches = 0;
    for (uint32_t s = 0; s < n_slices; s++) {
      uint32_t *sp = (uint32_t *)(guest_ram + offsets[s]);
      for (uint32_t w = 0; w < words_per_slice; w++) {
        uint32_t gid = s * words_per_slice + w;
        uint32_t exp = 0x10000000u + gid * 3u;
        for (uint32_t k = 0; k <= round; k++) {
          exp = (exp ^ 0xA5A55A5Au) + (0x11110000u + k * 17u);
        }
        if (sp[w] != exp) {
          if (mismatches < 4) {
            fprintf(stderr, "round %u mismatch at gid=%u: got=0x%08x exp=0x%08x\n",
                    round, gid, sp[w], exp);
          }
          mismatches++;
        }
      }
    }
    assert(mismatches == 0);
  }
  printf("vk_dmabuf_test: scattered 16-slice 4-round RMW bit-exact PASS (0 mismatches)\n");

  /* 4b. Defensive VRAM zeroize refusal on GUEST_DMABUF. */
  {
    uint32_t saved_word0 = ((uint32_t *)(guest_ram + offsets[0]))[0];
    uint8_t zcs[128];
    size_t zpos = 0;
    struct kmtl_cmd_hdr beg = {KMTL_CMD_BEGIN_BLIT, 0, sizeof(beg)};
    struct kmtl_cmd_blit_fill zfill = {
        .hdr = {KMTL_CMD_BLIT_FILL_BUFFER, KMTL_BLIT_FILL_FLAG_VRAM_ZEROIZE, sizeof(zfill)},
        .dst_handle = gbuf_h,
        .offset = 0,
        .size = 4096,
        .value = 0,
    };
    struct kmtl_cmd_hdr end = {KMTL_CMD_END_ENCODER, 0, sizeof(end)};
    memcpy(zcs + zpos, &beg, sizeof(beg)); zpos += sizeof(beg);
    memcpy(zcs + zpos, &zfill, sizeof(zfill)); zpos += sizeof(zfill);
    memcpy(zcs + zpos, &end, sizeof(end)); zpos += sizeof(end);
    r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_COMMIT_COMMAND_BUFFER,
               cid, qh, KMTL_COMMIT_WAIT_COMPLETED, 0, zcs, (uint32_t)zpos, NULL, 4096, -1);
    assert(r.status == KMTL_ERR_PERM);
    assert(((uint32_t *)(guest_ram + offsets[0]))[0] == saved_word0);
    printf("vk_dmabuf_test: VRAM zeroize refusal on GUEST_DMABUF PASS\n");
  }

  /* 4c. Auxiliary WRITE_BUFFER / READ_BUFFER / DIFF_BUFFER coherence on GUEST_DMABUF. */
  {
    const uint32_t aux_len = 2u * KMTL_BUF_HASH_CHUNK_BYTES; /* 128 KiB = 2 full 64 KiB hash chunks */
    assert(aux_len <= buf_bytes);
    uint8_t *expected_aux = (uint8_t *)malloc(aux_len);
    uint8_t *rb_buf = (uint8_t *)malloc(aux_len);
    uint8_t *wr_pat = (uint8_t *)malloc(aux_len);
    assert(expected_aux && rb_buf && wr_pat);

    uint32_t aux_slices = aux_len / (uint32_t)slice_bytes;
    for (uint32_t si = 0; si < aux_slices; si++) {
      uint32_t *sp_p = (uint32_t *)(guest_ram + offsets[si]);
      uint32_t *ep_p = (uint32_t *)(expected_aux + si * slice_bytes);
      for (uint32_t wi = 0; wi < words_per_slice; wi++) {
        uint32_t v = 0x55AA0000u ^ ((si * words_per_slice + wi) * 0x9E3779B9u);
        sp_p[wi] = v;
        ep_p[wi] = v;
      }
    }
    memset(rb_buf, 0, aux_len);
    r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_READ_BUFFER,
               cid, gbuf_h, 0ULL, aux_len, NULL, 0, rb_buf, aux_len, -1);
    assert(r.status == KMTL_OK && r.extra_len == aux_len);
    assert(memcmp(rb_buf, expected_aux, aux_len) == 0);

    struct {
      struct kmtl_buf_diff_req hdr;
      uint64_t hashes[2];
    } dreq;
    dreq.hdr.offset = 0ULL;
    dreq.hdr.length = aux_len;
    dreq.hdr.chunk_bytes = KMTL_BUF_HASH_CHUNK_BYTES;
    dreq.hdr.chunk_count = 2u;
    dreq.hdr.known_write_gen = 0ULL;
    for (uint32_t ci = 0; ci < 2u; ci++) {
      dreq.hashes[ci] = vk_chunk_hash64(expected_aux + ci * KMTL_BUF_HASH_CHUNK_BYTES,
                                        KMTL_BUF_HASH_CHUNK_BYTES);
    }
    uint8_t dmap[8] = {0};
    r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_DIFF_BUFFER,
               cid, gbuf_h, 0, 0, &dreq, sizeof(dreq), dmap, sizeof(dmap), -1);
    assert(r.status == KMTL_OK && r.arg0 == 0ULL);

    dreq.hashes[0] ^= 1ULL;
    r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_DIFF_BUFFER,
               cid, gbuf_h, 0, 0, &dreq, sizeof(dreq), dmap, sizeof(dmap), -1);
    assert(r.status == KMTL_OK && r.arg0 == 1ULL && (dmap[0] & 1u) == 1u);

    for (uint32_t i = 0; i < aux_len / 4u; i++) {
      ((uint32_t *)wr_pat)[i] = 0xCC330000u + i * 7u;
    }
    r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_WRITE_BUFFER,
               cid, gbuf_h, 0ULL, aux_len, wr_pat, aux_len, NULL, 4096, -1);
    assert(r.status == KMTL_OK);
    /* Direct guest CPU read immediately after WRITE_BUFFER must see fresh GPU-written data. */
    for (uint32_t si = 0; si < aux_slices; si++) {
      assert(memcmp(guest_ram + offsets[si], wr_pat + si * slice_bytes, (size_t)slice_bytes) == 0);
    }
    free(expected_aux);
    free(rb_buf);
    free(wr_pat);
    printf("vk_dmabuf_test: auxiliary WRITE/READ/DIFF_BUFFER coherence PASS\n");
  }

  /* 4d. Unaligned SSBO offset (+4B) + render vertex buffer on GUEST_DMABUF. */
  {
    int pfd = memfd_create("kido-test-unalign-param", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    assert(pfd >= 0);
    assert(ftruncate(pfd, (off_t)slice_bytes) == 0);
    assert(fcntl(pfd, F_ADD_SEALS, F_SEAL_SHRINK) == 0);
    uint32_t *pram = (uint32_t *)mmap(NULL, (size_t)slice_bytes, PROT_READ | PROT_WRITE,
                                      MAP_SHARED, pfd, 0);
    assert(pram != MAP_FAILED);
    pram[0] = 0xDEADBEEFu;
    pram[1] = 0x00007777u; /* salt at byte offset +4 */
    pram[2] = 64u;         /* n_words at byte offset +8 */

    uint64_t poff = 0ULL;
    int pdfd = mint_scattered_udmabuf(udmabuf_fd, pfd, guard_fd,
                                      &poff, &slice_bytes, 1u, guard_bytes, host_page);
    assert(pdfd >= 0);
    struct kmtl_create_buffer_guest_pages_req pgreq = {
        .length = slice_bytes, .options = 0ULL, .page_size = (uint32_t)slice_bytes,
        .extent_count = 1u, .page_offset = 0u, .reserved = 0u,
    };
    r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC_FD, KMTL_OP_CREATE_BUFFER_GUEST_PAGES,
               cid, 0, slice_bytes, guard_bytes, &pgreq, sizeof(pgreq), NULL, 4096, pdfd);
    close(pdfd);
    assert(r.status == KMTL_OK && r.handle != 0);
    uint64_t pbuf_h = r.handle;

    uint32_t *s0 = (uint32_t *)(guest_ram + offsets[0]);
    for (uint32_t i = 0; i < 64u; i++) s0[i] = 0x20000000u + i;

    uint8_t ucs[256];
    size_t upos = 0;
    struct kmtl_cmd_hdr beg = {KMTL_CMD_BEGIN_COMPUTE, 0, sizeof(beg)};
    struct kmtl_cmd_set_pipeline sp = {.hdr = {KMTL_CMD_SET_PIPELINE, 0, sizeof(sp)}, .pso_handle = pso_h};
    struct kmtl_cmd_set_buffer sb0 = {.hdr = {KMTL_CMD_SET_BUFFER, 0, sizeof(sb0)}, .index = 0, .buf_handle = gbuf_h, .offset = 0};
    struct kmtl_cmd_set_buffer sb1 = {.hdr = {KMTL_CMD_SET_BUFFER, 0, sizeof(sb1)}, .index = 1, .buf_handle = pbuf_h, .offset = 4};
    struct kmtl_cmd_dispatch disp = {.hdr = {KMTL_CMD_DISPATCH_THREADGROUPS, 0, sizeof(disp)}, .gx = 1, .gy = 1, .gz = 1, .tx = 64, .ty = 1, .tz = 1};
    struct kmtl_cmd_hdr end = {KMTL_CMD_END_ENCODER, 0, sizeof(end)};
    memcpy(ucs + upos, &beg, sizeof(beg)); upos += sizeof(beg);
    memcpy(ucs + upos, &sp, sizeof(sp)); upos += sizeof(sp);
    memcpy(ucs + upos, &sb0, sizeof(sb0)); upos += sizeof(sb0);
    memcpy(ucs + upos, &sb1, sizeof(sb1)); upos += sizeof(sb1);
    memcpy(ucs + upos, &disp, sizeof(disp)); upos += sizeof(disp);
    memcpy(ucs + upos, &end, sizeof(end)); upos += sizeof(end);
    r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_COMMIT_COMMAND_BUFFER,
               cid, qh, KMTL_COMMIT_WAIT_COMPLETED, 0, ucs, (uint32_t)upos, NULL, 4096, -1);
    assert(r.status == KMTL_OK);
    for (uint32_t i = 0; i < 64u; i++) {
      uint32_t exp = ((0x20000000u + i) ^ 0xA5A55A5Au) + 0x00007777u;
      assert(s0[i] == exp);
    }
    printf("vk_dmabuf_test: unaligned (+4B) GUEST_DMABUF SSBO binding PASS\n");

    /* If worker has MSL/air2 + graphics enabled, also exercise render vertex binding
       and MSL compute immediate push-constant binding from a GUEST_DMABUF buffer. */
    const char *msl_src =
        "#include <metal_stdlib>\n"
        "using namespace metal;\n"
        "struct VOut { float4 pos [[position]]; float4 col; };\n"
        "vertex VOut vs_tri(device const float4 *verts [[buffer(0)]], uint vid [[vertex_id]]) {\n"
        "  VOut o; o.pos = verts[vid]; o.col = float4(0.0, 1.0, 0.0, 1.0); return o;\n"
        "}\n"
        "fragment float4 fs_tri(VOut in [[stage_in]]) { return in.col; }\n";
    r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_CREATE_LIBRARY_SOURCE,
               cid, 0, 0, 0, msl_src, (uint32_t)strlen(msl_src), NULL, 4096, -1);
    if (r.status == KMTL_OK && r.handle != 0 && (dinfo.flags & KMTL_FEAT_GRAPHICS) != 0u) {
      uint64_t lib_h = r.handle;
      r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_CREATE_FUNCTION,
                 cid, lib_h, 0, 0, "vs_tri", 6u, NULL, 4096, -1);
      assert(r.status == KMTL_OK && r.handle != 0);
      uint64_t vs_h = r.handle;
      r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_CREATE_FUNCTION,
                 cid, lib_h, 0, 0, "fs_tri", 6u, NULL, 4096, -1);
      assert(r.status == KMTL_OK && r.handle != 0);
      uint64_t fs_h = r.handle;

      struct kmtl_render_pipeline_desc rpd;
      memset(&rpd, 0, sizeof(rpd));
      rpd.vertex_fn_handle = vs_h;
      rpd.fragment_fn_handle = fs_h;
      rpd.raster_sample_count = 1u;
      rpd.flags = KMTL_RPSO_FLAG_RASTER_ENABLED;
      rpd.color_attachments[0].pixel_format = 70u; /* MTLPixelFormatRGBA8Unorm */
      rpd.color_attachments[0].write_mask = 0xFu;
      r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_CREATE_RENDER_PIPELINE,
                 cid, 0, 0, 0, &rpd, sizeof(rpd), NULL, 4096, -1);
      assert(r.status == KMTL_OK && r.handle != 0);
      uint64_t rpso_h = r.handle;

      struct kmtl_texture_desc td;
      memset(&td, 0, sizeof(td));
      td.texture_type = 2u; /* MTLTextureType2D */
      td.pixel_format = 70u; /* MTLPixelFormatRGBA8Unorm */
      td.width = 16u;
      td.height = 16u;
      td.depth = 1u;
      td.mipmap_level_count = 1u;
      td.sample_count = 1u;
      td.array_length = 1u;
      td.usage = 4u | 1u; /* RenderTarget | ShaderRead */
      r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_CREATE_TEXTURE,
                 cid, 0, 0, 0, &td, sizeof(td), NULL, 4096, -1);
      assert(r.status == KMTL_OK && r.handle != 0);
      uint64_t rt_h = r.handle;

      /* Place fullscreen triangle vertices in GUEST_DMABUF pbuf_h at unaligned +4B offset! */
      float *fv = (float *)(((uint8_t *)pram) + 4u);
      fv[0] = -1.0f; fv[1] = -1.0f; fv[2] = 0.0f; fv[3] = 1.0f;
      fv[4] =  3.0f; fv[5] = -1.0f; fv[6] = 0.0f; fv[7] = 1.0f;
      fv[8] = -1.0f; fv[9] =  3.0f; fv[10] = 0.0f; fv[11] = 1.0f;

      uint8_t rcs[1024];
      size_t rpos = 0;
      struct kmtl_cmd_begin_render_pass brp;
      memset(&brp, 0, sizeof(brp));
      struct kmtl_rp_color_attach ca;
      memset(&ca, 0, sizeof(ca));
      brp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
      brp.hdr.size = (uint32_t)(sizeof(brp) + sizeof(ca));
      brp.color_count = 1u;
      brp.rt_width = 16u;
      brp.rt_height = 16u;
      brp.rt_array_length = 1u;
      brp.default_sample_count = 1u;
      ca.tex_handle = rt_h;
      ca.load_action = 2u;  /* MTLLoadActionClear */
      ca.store_action = 1u; /* MTLStoreActionStore */
      ca.clear_r = 1.0;
      ca.clear_a = 1.0;
      struct kmtl_cmd_set_state srp = {
          .hdr = {KMTL_CMD_SET_RENDER_PIPELINE, 0, sizeof(srp)}, .state_handle = rpso_h};
      struct kmtl_cmd_set_buffer svb = {
          .hdr = {KMTL_CMD_SET_VERTEX_BUFFER, 0, sizeof(svb)},
          .index = 0, .buf_handle = pbuf_h, .offset = 4};
      struct kmtl_cmd_draw_primitives drw = {
          .hdr = {KMTL_CMD_DRAW_PRIMITIVES, 0, sizeof(drw)},
          .primitive_type = 3u, /* MTLPrimitiveTypeTriangle */
          .vertex_start = 0, .vertex_count = 3, .instance_count = 1, .base_instance = 0};
      memcpy(rcs + rpos, &brp, sizeof(brp)); rpos += sizeof(brp);
      memcpy(rcs + rpos, &ca, sizeof(ca)); rpos += sizeof(ca);
      memcpy(rcs + rpos, &srp, sizeof(srp)); rpos += sizeof(srp);
      memcpy(rcs + rpos, &svb, sizeof(svb)); rpos += sizeof(svb);
      memcpy(rcs + rpos, &drw, sizeof(drw)); rpos += sizeof(drw);
      memcpy(rcs + rpos, &end, sizeof(end)); rpos += sizeof(end);
      r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_COMMIT_COMMAND_BUFFER,
                 cid, qh, KMTL_COMMIT_WAIT_COMPLETED, 0, rcs, (uint32_t)rpos, NULL, 4096, -1);
      assert(r.status == KMTL_OK);

      struct kmtl_tex_region_req gr;
      memset(&gr, 0, sizeof(gr));
      gr.width = 16u; gr.height = 16u; gr.depth = 1u;
      gr.bytes_per_row = 16u * 4u;
      gr.bytes_per_image = 16u * 16u * 4u;
      gr.data_len = 16u * 16u * 4u;
      uint8_t px[16 * 16 * 4];
      memset(px, 0, sizeof(px));
      r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_TEXTURE_GET_BYTES,
                 cid, rt_h, 0, 0, &gr, sizeof(gr), px, sizeof(px), -1);
      assert(r.status == KMTL_OK && r.extra_len == sizeof(px));
      /* Center pixel (8,8) must be green (0, 255, 0, 255) from GUEST_DMABUF vertex buffer. */
      size_t p8 = (8u * 16u + 8u) * 4u;
      assert(px[p8 + 0] == 0u && px[p8 + 1] == 255u && px[p8 + 2] == 0u && px[p8 + 3] == 255u);

      (void)rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_DESTROY_TEXTURE, cid, rt_h, 0, 0, NULL, 0, NULL, 0, -1);
      (void)rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_DESTROY_RENDER_PIPELINE, cid, rpso_h, 0, 0, NULL, 0, NULL, 0, -1);
      (void)rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_DESTROY_FUNCTION, cid, vs_h, 0, 0, NULL, 0, NULL, 0, -1);
      (void)rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_DESTROY_FUNCTION, cid, fs_h, 0, 0, NULL, 0, NULL, 0, -1);
      (void)rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_DESTROY_LIBRARY, cid, lib_h, 0, 0, NULL, 0, NULL, 0, -1);
      printf("vk_dmabuf_test: render unaligned (+4B) GUEST_DMABUF vertex buffer PASS\n");
    }

    r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_DESTROY_BUFFER, cid, pbuf_h, 0, 0, NULL, 0, NULL, 0, -1);
    assert(r.status == KMTL_OK);
    munmap(pram, (size_t)slice_bytes);
    close(pfd);
  }

  /* 4e. KMTL_FRAME_VMM_QUIESCE async drain + failed-commit DMA_BUF_SYNC_START recovery. */
  {
    uint32_t *s0 = (uint32_t *)(guest_ram + offsets[0]);
    for (uint32_t i = 0; i < 64u; i++) s0[i] = 0x30000000u + i;
    uint8_t acs[256];
    size_t apos = 0;
    struct kmtl_cmd_hdr beg = {KMTL_CMD_BEGIN_COMPUTE, 0, sizeof(beg)};
    struct kmtl_cmd_set_pipeline sp = {.hdr = {KMTL_CMD_SET_PIPELINE, 0, sizeof(sp)}, .pso_handle = pso_h};
    struct kmtl_cmd_set_buffer sb0 = {.hdr = {KMTL_CMD_SET_BUFFER, 0, sizeof(sb0)}, .index = 0, .buf_handle = gbuf_h, .offset = 0};
    struct {
      struct kmtl_cmd_set_bytes hdr;
      uint32_t salt;
      uint32_t n_words;
    } sby = {.hdr = {.hdr = {KMTL_CMD_SET_BYTES, 0, sizeof(sby)}, .index = 1, .length = 8},
             .salt = 0x42u, .n_words = 64u};
    struct kmtl_cmd_dispatch disp = {.hdr = {KMTL_CMD_DISPATCH_THREADGROUPS, 0, sizeof(disp)}, .gx = 1, .gy = 1, .gz = 1, .tx = 64, .ty = 1, .tz = 1};
    struct kmtl_cmd_hdr end = {KMTL_CMD_END_ENCODER, 0, sizeof(end)};
    memcpy(acs + apos, &beg, sizeof(beg)); apos += sizeof(beg);
    memcpy(acs + apos, &sp, sizeof(sp)); apos += sizeof(sp);
    memcpy(acs + apos, &sb0, sizeof(sb0)); apos += sizeof(sb0);
    memcpy(acs + apos, &sby, sizeof(sby)); apos += sizeof(sby);
    memcpy(acs + apos, &disp, sizeof(disp)); apos += sizeof(disp);
    memcpy(acs + apos, &end, sizeof(end)); apos += sizeof(end);
    r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_COMMIT_COMMAND_BUFFER,
               cid, qh, 0ULL, 0, acs, (uint32_t)apos, NULL, 4096, -1);
    assert(r.status == KMTL_OK);
    r = rpc_ex(&wp, KMTL_FRAME_VMM_QUIESCE, 0, 0, 0, 0, 0, NULL, 0, NULL, 4096, -1);
    assert(r.status == KMTL_OK);
    for (uint32_t i = 0; i < 64u; i++) {
      assert(s0[i] == (((0x30000000u + i) ^ 0xA5A55A5Au) + 0x42u));
    }

    /* Trigger Pass-3 failure after Pass-2 DMA_BUF_SYNC_END: create an 8 MiB GUEST_DMABUF
       (> 4 MiB slot_staging_bytes) and bind it unaligned (+4B) alongside gbuf_h. Pass 1
       validates both and Pass 2 calls DMA_BUF_SYNC_END on both; Pass 3 align_cache fails
       (ctx->bad = true) without pushing to inflight. Must restore DMA_BUF_SYNC_START! */
    uint64_t big_sz = 8ULL << 20;
    int big_fd = memfd_create("kido-test-fail-sync", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    assert(big_fd >= 0);
    assert(ftruncate(big_fd, (off_t)big_sz) == 0);
    assert(fcntl(big_fd, F_ADD_SEALS, F_SEAL_SHRINK) == 0);
    uint64_t boff = 0ULL;
    int bdfd = mint_scattered_udmabuf(udmabuf_fd, big_fd, guard_fd,
                                      &boff, &big_sz, 1u, guard_bytes, host_page);
    assert(bdfd >= 0);
    struct kmtl_create_buffer_guest_pages_req bgreq = {
        .length = big_sz, .options = 0ULL, .page_size = (uint32_t)slice_bytes,
        .extent_count = 1u, .page_offset = 0u, .reserved = 0u,
    };
    r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC_FD, KMTL_OP_CREATE_BUFFER_GUEST_PAGES,
               cid, 0, big_sz, guard_bytes, &bgreq, sizeof(bgreq), NULL, 4096, bdfd);
    close(bdfd);
    assert(r.status == KMTL_OK && r.handle != 0);
    uint64_t big_h = r.handle;

    uint8_t fcs[4096];
    size_t fpos = 0;
    memcpy(fcs + fpos, &beg, sizeof(beg)); fpos += sizeof(beg);
    memcpy(fcs + fpos, &sp, sizeof(sp)); fpos += sizeof(sp);
    memcpy(fcs + fpos, &sb0, sizeof(sb0)); fpos += sizeof(sb0);
    /* 34 distinct 128 KiB-strided unaligned (+4B) windows exceed 4 MiB slot_staging_bytes in Pass 3. */
    for (uint32_t k = 0; k < 34u; k++) {
      struct kmtl_cmd_set_buffer sb1_fail = {
          .hdr = {KMTL_CMD_SET_BUFFER, 0, sizeof(sb1_fail)},
          .index = 1,
          .buf_handle = big_h,
          .offset = (uint64_t)k * (128ULL << 10) + 4ULL,
      };
      memcpy(fcs + fpos, &sb1_fail, sizeof(sb1_fail)); fpos += sizeof(sb1_fail);
      memcpy(fcs + fpos, &disp, sizeof(disp)); fpos += sizeof(disp);
    }
    memcpy(fcs + fpos, &end, sizeof(end)); fpos += sizeof(end);
    r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_COMMIT_COMMAND_BUFFER,
               cid, qh, KMTL_COMMIT_WAIT_COMPLETED, 0, fcs, (uint32_t)fpos, NULL, 4096, -1);
    assert(r.status != KMTL_OK);

    r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_DESTROY_BUFFER, cid, big_h, 0, 0, NULL, 0, NULL, 0, -1);
    assert(r.status == KMTL_OK);
    close(big_fd);

    /* Write fresh CPU data directly to guest_ram and run a normal GPU RMW round.
       On non-coherent V3D 7.1, this ONLY passes if the failed commit restored DMA_BUF_SYNC_START. */
    for (uint32_t s = 0; s < n_slices; s++) {
      uint32_t *sp_p = (uint32_t *)(guest_ram + offsets[s]);
      for (uint32_t w_i = 0; w_i < words_per_slice; w_i++) {
        sp_p[w_i] = 0x77000000u + (s * words_per_slice + w_i);
      }
    }
    dispatch_rmw(&wp, cid, qh, pso_h, gbuf_h, n_words, 0x99u);
    for (uint32_t s = 0; s < n_slices; s++) {
      uint32_t *sp_p = (uint32_t *)(guest_ram + offsets[s]);
      for (uint32_t w_i = 0; w_i < words_per_slice; w_i++) {
        uint32_t exp = ((0x77000000u + (s * words_per_slice + w_i)) ^ 0xA5A55A5Au) + 0x99u;
        assert(sp_p[w_i] == exp);
      }
    }
    printf("vk_dmabuf_test: VMM_QUIESCE + failed-commit DMA_BUF_SYNC_START recovery PASS\n");
  }

  r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_DESTROY_BUFFER, cid, gbuf_h, 0, 0, NULL, 0, NULL, 0, -1);
  assert(r.status == KMTL_OK);

  /* 5. Repeated create/dispatch/destroy cycle FD leak verification. */
  for (int iter = 0; iter < 32; iter++) {
    int idfd = mint_scattered_udmabuf(udmabuf_fd, guest_ram_fd, guard_fd,
                                      offsets, sizes, n_slices, guard_bytes, host_page);
    assert(idfd >= 0);
    r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC_FD, KMTL_OP_CREATE_BUFFER_GUEST_PAGES,
               cid, 0, buf_bytes, guard_bytes, &greq, sizeof(greq), NULL, 4096, idfd);
    close(idfd);
    assert(r.status == KMTL_OK && r.handle != 0);
    uint64_t h = r.handle;
    dispatch_rmw(&wp, cid, qh, pso_h, h, n_words, (uint32_t)iter);
    r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_DESTROY_BUFFER, cid, h, 0, 0, NULL, 0, NULL, 0, -1);
    assert(r.status == KMTL_OK);
  }
  int after_fds = count_open_fds(wp.pid);
  printf("vk_dmabuf_test: worker open FDs baseline=%d after_32_cycles=%d\n", baseline_fds, after_fds);
  assert(baseline_fds < 0 || after_fds <= baseline_fds + 1);

  munmap(guest_ram, (size_t)total_ram);
  close(guest_ram_fd);

  /* 6. Throughput benchmarks at 64 MiB and (if sysfs permits) 547 MiB. */
  uint64_t size_lim_mb = read_sysfs_u64("/sys/module/udmabuf/parameters/size_limit_mb", 64ULL);
  const uint64_t bench_sizes[2] = {64ULL << 20, 547ULL << 20};
  for (int bi = 0; bi < 2; bi++) {
    uint64_t bsz = bench_sizes[bi];
    if (dinfo.max_buffer_length > 0ULL && bsz > dinfo.max_buffer_length) {
      printf("vk_dmabuf_test: skip %llu MiB bench (GPU max_buffer_length=%llu MiB)\n",
             (unsigned long long)(bsz >> 20), (unsigned long long)(dinfo.max_buffer_length >> 20));
      continue;
    }
    uint64_t need_mb = (bsz + guard_bytes + (1ULL << 20) - 1ULL) >> 20;
    if (need_mb > size_lim_mb) {
      printf("vk_dmabuf_test: skip %llu MiB bench (udmabuf size_limit_mb=%llu)\n",
             (unsigned long long)(bsz >> 20), (unsigned long long)size_lim_mb);
      continue;
    }
    int bfd = memfd_create("kido-test-bench-ram", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    assert(bfd >= 0);
    assert(ftruncate(bfd, (off_t)bsz) == 0);
    assert(fcntl(bfd, F_ADD_SEALS, F_SEAL_SHRINK) == 0);
    uint32_t *bram = (uint32_t *)mmap(NULL, (size_t)bsz, PROT_READ | PROT_WRITE, MAP_SHARED, bfd, 0);
    assert(bram != MAP_FAILED);
    uint32_t bw = (uint32_t)(bsz / 4ULL);
    bram[0] = 0x12345678u;
    bram[bw / 2u] = 0xCAFEBABEu;
    bram[bw - 1u] = 0x87654321u;

    uint64_t boff = 0ULL;
    uint64_t t0 = now_ns();
    int bdfd = mint_scattered_udmabuf(udmabuf_fd, bfd, guard_fd, &boff, &bsz, 1u, guard_bytes, host_page);
    assert(bdfd >= 0);
    struct kmtl_create_buffer_guest_pages_req bgreq = {
        .length = bsz, .options = 0ULL, .page_size = (uint32_t)slice_bytes,
        .extent_count = 1u, .page_offset = 0u, .reserved = 0u,
    };
    r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC_FD, KMTL_OP_CREATE_BUFFER_GUEST_PAGES,
               cid, 0, bsz, guard_bytes, &bgreq, sizeof(bgreq), NULL, 4096, bdfd);
    close(bdfd);
    uint64_t t1 = now_ns();
    assert(r.status == KMTL_OK && r.handle != 0);
    uint64_t bh = r.handle;

    /* Warmup + timed GPU compute RMW over the full buffer (2x bsz total R+W traffic). */
    dispatch_rmw(&wp, cid, qh, pso_h, bh, bw, 1u);
    uint64_t t2 = now_ns();
    dispatch_rmw(&wp, cid, qh, pso_h, bh, bw, 2u);
    uint64_t t3 = now_ns();

    uint32_t exp0 = (((0x12345678u ^ 0xA5A55A5Au) + 1u) ^ 0xA5A55A5Au) + 2u;
    uint32_t expm = (((0xCAFEBABEu ^ 0xA5A55A5Au) + 1u) ^ 0xA5A55A5Au) + 2u;
    uint32_t expl = (((0x87654321u ^ 0xA5A55A5Au) + 1u) ^ 0xA5A55A5Au) + 2u;
    assert(bram[0] == exp0 && bram[bw / 2u] == expm && bram[bw - 1u] == expl);

    r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_DESTROY_BUFFER, cid, bh, 0, 0, NULL, 0, NULL, 0, -1);
    assert(r.status == KMTL_OK);
    double create_ms = (double)(t1 - t0) / 1e6;
    double rmw_ms = (double)(t3 - t2) / 1e6;
    double rw_gbs = (2.0 * (double)bsz / 1e9) / (rmw_ms / 1e3);
    printf("vk_dmabuf_test: %llu MiB bench PASS (create=%.2f ms, rmw=%.2f ms, %.2f GB/s R+W)\n",
           (unsigned long long)(bsz >> 20), create_ms, rmw_ms, rw_gbs);

    munmap(bram, (size_t)bsz);
    close(bfd);
  }

  r = rpc_ex(&wp, KMTL_FRAME_GUEST_RPC, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0, -1);
  assert(r.status == KMTL_OK);
  stop_worker(&wp);
  close(guard_fd);
  close(udmabuf_fd);
  printf("vk_dmabuf_test: ALL TESTS PASSED\n");
  return 0;
}
