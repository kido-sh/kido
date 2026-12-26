/*
 * Copyright (c) 2026 The kido and Hikari Linux contributors
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * End-to-end VirtioNPU worker test suite covering:
 *   - SHM allocator coalescing and integer-overflow bounds
 *   - Standalone UDS mode (--socket) with sync/async completion page
 *   - VMM attached-SHM socketpair mode (--fd + KNPU_OPEN_ATTACH_SHM) with
 *     session close/reopen lifecycle
 *   - Negative security/bounds checks (OOB SHM, page 0 overlap, bad handles,
 *     invalid flags, unsupported model formats)
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include "knpu_proto.h"
#include "knpu_shm.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static void test_shm_allocator(void) {
  knpu_shm_alloc_t a;
  assert(knpu_shm_init(&a, 1024u * 1024u, 4096u));
  assert(knpu_shm_reserve(&a, 0u, 4096u));

  /* Overflow checks */
  assert(knpu_align_up_u64(UINT64_MAX, 4096u) == 0u);
  assert(!knpu_range_within(UINT64_MAX - 8u, 16u, UINT64_MAX));
  assert(!knpu_range_within(0u, 0u, 4096u));

  uint64_t o1 = 0, o2 = 0, o3 = 0;
  assert(knpu_shm_alloc(&a, 100u, &o1));
  assert(o1 == 4096u);
  assert(knpu_shm_alloc(&a, 8192u, &o2));
  assert(o2 == 8192u);
  assert(knpu_shm_alloc(&a, 4096u, &o3));
  assert(o3 == 16384u);

  /* Free middle then neighbors to verify 3-way coalescing. */
  assert(knpu_shm_free(&a, o2, 8192u));
  assert(knpu_shm_free(&a, o1, 100u));
  assert(knpu_shm_free(&a, o3, 4096u));
  assert(a.count == 1u);
  assert(a.spans[0].offset == 4096u);
  assert(a.spans[0].length == 1024u * 1024u - 4096u);

  /* Double free rejected. */
  assert(!knpu_shm_free(&a, o1, 100u));
  knpu_shm_destroy(&a);
}

static int rpc_fd(int sock, uint32_t cid, uint32_t op, uint64_t handle,
                  uint64_t arg0, uint64_t arg1, const void *in_buf,
                  uint32_t in_len, int in_fd, struct knpu_resp_hdr *resp,
                  void *out_buf, uint32_t out_cap, int *out_fd) {
  struct knpu_req_hdr req;
  memset(&req, 0, sizeof(req));
  req.magic = KNPU_MAGIC;
  req.version = KNPU_PROTO_VERSION;
  req.opcode = op;
  req.client_id = cid;
  req.handle = handle;
  req.arg0 = arg0;
  req.arg1 = arg1;
  if (knpu_ipc_send(sock, &req, (uint32_t)sizeof(req), in_buf, in_len, in_fd) !=
      0) {
    return -1;
  }
  uint32_t got = 0u;
  return knpu_ipc_recv(sock, resp, (uint32_t)sizeof(*resp), out_buf, out_cap,
                       &got, out_fd);
}

static int rpc(int sock, uint32_t cid, uint32_t op, uint64_t handle,
               uint64_t arg0, uint64_t arg1, const void *in_buf,
               uint32_t in_len, struct knpu_resp_hdr *resp, void *out_buf,
               uint32_t out_cap, int *out_fd) {
  return rpc_fd(sock, cid, op, handle, arg0, arg1, in_buf, in_len, -1, resp,
                out_buf, out_cap, out_fd);
}

static void test_e2e_sim_worker(const char *worker_bin) {
  char sock_path[96];
  snprintf(sock_path, sizeof(sock_path), "/tmp/knpu-e2e-%ld.sock",
           (long)getpid());
  unlink(sock_path);

  pid_t pid = fork();
  assert(pid >= 0);
  if (pid == 0) {
    execl(worker_bin, worker_bin, "--socket", sock_path, "--backend", "sim",
          "--shm-mb", "8", "--once", (char *)NULL);
    _exit(127);
  }

  int fd = -1;
  for (int attempt = 0; attempt < 100; attempt++) {
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(fd >= 0);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
      break;
    }
    close(fd);
    fd = -1;
    usleep(20000);
  }
  assert(fd >= 0);

  struct knpu_resp_hdr resp;
  int shm_fd = -1;
  assert(rpc(fd, 0u, KNPU_OP_CLIENT_OPEN, 0u, 0u, 0u, NULL, 0u, &resp, NULL, 0u,
             &shm_fd) == 0);
  assert(resp.status == KNPU_OK);
  assert(shm_fd >= 0);
  uint32_t cid = (uint32_t)resp.handle;
  uint64_t shm_bytes = resp.arg0;
  uint8_t *shm = (uint8_t *)mmap(NULL, (size_t)shm_bytes,
                                 PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
  assert(shm != MAP_FAILED);

  /* 1. Query caps */
  struct knpu_caps caps;
  assert(rpc(fd, cid, KNPU_OP_QUERY_CAPS, 0u, 0u, 0u, NULL, 0u, &resp, &caps,
             (uint32_t)sizeof(caps), NULL) == 0);
  assert(resp.status == KNPU_OK);
  assert(caps.backend_family == KNPU_FAM_CPU_SIM);
  assert((caps.model_fmt_mask & KNPU_FMT_BIT(KNPU_FMT_SIM_GRAPH)) != 0u);
  assert((caps.features & KNPU_FEAT_COMP_PAGE) != 0u);

  /* 2. Completion page mapping */
  assert(rpc(fd, cid, KNPU_OP_GET_COMP_PAGE, 0u, 0u, 0u, NULL, 0u, &resp, NULL,
             0u, NULL) == 0);
  assert(resp.status == KNPU_OK);
  struct knpu_comp_slot *comp =
      (struct knpu_comp_slot *)(shm + resp.arg0 +
                                resp.arg1 * KNPU_COMP_SLOT_SIZE);
  assert(comp->generation == 1u);

  /* 3. Negative tests: unsupported model format, page0 overlap, OOB offset */
  struct knpu_load_model_req bad_lreq;
  memset(&bad_lreq, 0, sizeof(bad_lreq));
  bad_lreq.model_fmt = KNPU_FMT_HAILO_HEF;
  bad_lreq.flags = KNPU_LOAD_INLINE;
  bad_lreq.byte_size = 4u;
  uint8_t bad_payload[sizeof(bad_lreq) + 4u];
  memcpy(bad_payload, &bad_lreq, sizeof(bad_lreq));
  memcpy(bad_payload + sizeof(bad_lreq), "HEF!", 4u);
  assert(rpc(fd, cid, KNPU_OP_LOAD_MODEL, 0u, 0u, 0u, bad_payload,
             (uint32_t)sizeof(bad_payload), &resp, NULL, 0u, NULL) == 0);
  assert(resp.status == KNPU_ERR_FORMAT);

  struct knpu_load_model_req pg0_lreq = {
      .model_fmt = KNPU_FMT_SIM_GRAPH,
      .flags = KNPU_LOAD_FROM_SHM,
      .shm_offset = 0u,
      .byte_size = sizeof(struct knpu_sim_graph),
  };
  assert(rpc(fd, cid, KNPU_OP_LOAD_MODEL, 0u, 0u, 0u, &pg0_lreq,
             (uint32_t)sizeof(pg0_lreq), &resp, NULL, 0u, NULL) == 0);
  assert(resp.status == KNPU_ERR_INVAL);

  struct knpu_load_model_req oob_lreq = {
      .model_fmt = KNPU_FMT_SIM_GRAPH,
      .flags = KNPU_LOAD_FROM_SHM,
      .shm_offset = shm_bytes - 8u,
      .byte_size = 64u,
  };
  assert(rpc(fd, cid, KNPU_OP_LOAD_MODEL, 0u, 0u, 0u, &oob_lreq,
             (uint32_t)sizeof(oob_lreq), &resp, NULL, 0u, NULL) == 0);
  assert(resp.status == KNPU_ERR_INVAL);

  /* 4. Load SIM_GRAPH via SHM zero-copy (ADD_BIAS +13 on 1024 uint8s) */
  struct knpu_tensor_desc md, md_out;
  memset(&md, 0, sizeof(md));
  md.byte_size = sizeof(struct knpu_sim_graph);
  md.dtype = KNPU_DTYPE_RAW;
  assert(rpc(fd, cid, KNPU_OP_ALLOC_TENSOR, 0u, 0u, 0u, &md,
             (uint32_t)sizeof(md), &resp, &md_out, (uint32_t)sizeof(md_out),
             NULL) == 0);
  assert(resp.status == KNPU_OK);
  uint64_t m_stage_h = resp.handle;

  struct knpu_sim_graph g1 = {
      .magic = KNPU_SIM_MAGIC,
      .sim_op = KNPU_SIM_OP_ADD_BIAS,
      .elem_count = 1024u,
      .dtype = KNPU_DTYPE_UINT8,
      .param0 = 13u,
  };
  memcpy(shm + md_out.shm_offset, &g1, sizeof(g1));

  struct knpu_load_model_req lreq = {
      .model_fmt = KNPU_FMT_SIM_GRAPH,
      .flags = KNPU_LOAD_FROM_SHM,
      .shm_offset = md_out.shm_offset,
      .byte_size = sizeof(g1),
  };
  struct knpu_model_info minfo;
  assert(rpc(fd, cid, KNPU_OP_LOAD_MODEL, 0u, 0u, 0u, &lreq,
             (uint32_t)sizeof(lreq), &resp, &minfo, (uint32_t)sizeof(minfo),
             NULL) == 0);
  assert(resp.status == KNPU_OK);
  uint64_t model1_h = resp.handle;
  assert(minfo.num_inputs == 1u && minfo.num_outputs == 1u);
  assert(rpc(fd, cid, KNPU_OP_FREE_TENSOR, m_stage_h, 0u, 0u, NULL, 0u, &resp,
             NULL, 0u, NULL) == 0);
  assert(resp.status == KNPU_OK);

  /* 5. Query IO specs */
  struct knpu_tensor_spec specs[8];
  assert(rpc(fd, cid, KNPU_OP_GET_MODEL_IO, model1_h, 0u, 0u, NULL, 0u, &resp,
             specs, (uint32_t)sizeof(specs), NULL) == 0);
  assert(resp.status == KNPU_OK && resp.arg0 == 2u);
  assert(specs[0].byte_size == 1024u && specs[1].byte_size == 1024u);

  /* 6. Allocate input/output tensors and run SYNC inference */
  struct knpu_tensor_desc td = {
      .byte_size = 1024u,
      .dtype = KNPU_DTYPE_UINT8,
      .layout = KNPU_LAY_LINEAR,
      .flags = KNPU_TBUF_SHM | KNPU_TBUF_DIR_H2D,
      .rank = 1u,
      .dims = {1024u},
  };
  struct knpu_tensor_desc in_d, out_d;
  assert(rpc(fd, cid, KNPU_OP_ALLOC_TENSOR, 0u, 0u, 0u, &td,
             (uint32_t)sizeof(td), &resp, &in_d, (uint32_t)sizeof(in_d),
             NULL) == 0);
  uint64_t in_h = resp.handle;
  td.flags = KNPU_TBUF_SHM | KNPU_TBUF_DIR_D2H;
  assert(rpc(fd, cid, KNPU_OP_ALLOC_TENSOR, 0u, 0u, 0u, &td,
             (uint32_t)sizeof(td), &resp, &out_d, (uint32_t)sizeof(out_d),
             NULL) == 0);
  uint64_t out_h = resp.handle;

  for (uint32_t i = 0; i < 1024u; i++) {
    shm[in_d.shm_offset + i] = (uint8_t)(i & 0xffu);
  }
  uint8_t infer_buf[sizeof(struct knpu_infer_req) + 2u * sizeof(uint64_t)];
  struct knpu_infer_req ireq = {
      .flags = KNPU_INFER_SYNC,
      .num_inputs = 1u,
      .num_outputs = 1u,
      .batch_size = 1u,
  };
  memcpy(infer_buf, &ireq, sizeof(ireq));
  memcpy(infer_buf + sizeof(ireq), &in_h, sizeof(uint64_t));
  memcpy(infer_buf + sizeof(ireq) + sizeof(uint64_t), &out_h, sizeof(uint64_t));

  struct knpu_infer_resp iresp;
  assert(rpc(fd, cid, KNPU_OP_INFER, model1_h, 0u, 0u, infer_buf,
             (uint32_t)sizeof(infer_buf), &resp, &iresp,
             (uint32_t)sizeof(iresp), NULL) == 0);
  assert(resp.status == KNPU_OK && iresp.fence_seq == 1u);
  assert(__atomic_load_n(&comp->completed_seq, __ATOMIC_ACQUIRE) == 1u);
  for (uint32_t i = 0; i < 1024u; i++) {
    assert(shm[out_d.shm_offset + i] == (uint8_t)((i + 13u) & 0xffu));
  }

  /* 7. Run ASYNC burst + lockless completion page poll + WAIT_FENCE */
  for (uint32_t i = 0; i < 1024u; i++) {
    shm[in_d.shm_offset + i] = (uint8_t)((i * 3u) & 0xffu);
  }
  ireq.flags = KNPU_INFER_ASYNC;
  memcpy(infer_buf, &ireq, sizeof(ireq));
  for (uint32_t b = 0; b < 8u; b++) {
    assert(rpc(fd, cid, KNPU_OP_INFER, model1_h, 0u, 0u, infer_buf,
               (uint32_t)sizeof(infer_buf), &resp, &iresp,
               (uint32_t)sizeof(iresp), NULL) == 0);
    assert(resp.status == KNPU_OK && iresp.fence_seq == 2u + b);
  }
  assert(rpc(fd, cid, KNPU_OP_WAIT_FENCE, 0u, 9u, 2000u, NULL, 0u, &resp,
             &iresp, (uint32_t)sizeof(iresp), NULL) == 0);
  assert(resp.status == KNPU_OK);
  assert(__atomic_load_n(&comp->completed_seq, __ATOMIC_ACQUIRE) >= 9u);
  for (uint32_t i = 0; i < 1024u; i++) {
    assert(shm[out_d.shm_offset + i] == (uint8_t)((i * 3u + 13u) & 0xffu));
  }

  /* 8. Negative tests: invalid handle & undersized tensor shape */
  assert(rpc(fd, cid, KNPU_OP_INFER, 999999u, 0u, 0u, infer_buf,
             (uint32_t)sizeof(infer_buf), &resp, NULL, 0u, NULL) == 0);
  assert(resp.status == KNPU_ERR_HANDLE);

  struct knpu_tensor_desc small_td = {.byte_size = 16u, .dtype = KNPU_DTYPE_UINT8};
  struct knpu_tensor_desc small_out;
  assert(rpc(fd, cid, KNPU_OP_ALLOC_TENSOR, 0u, 0u, 0u, &small_td,
             (uint32_t)sizeof(small_td), &resp, &small_out,
             (uint32_t)sizeof(small_out), NULL) == 0);
  uint64_t small_h = resp.handle;
  ireq.flags = KNPU_INFER_SYNC;
  memcpy(infer_buf, &ireq, sizeof(ireq));
  memcpy(infer_buf + sizeof(ireq), &small_h, sizeof(uint64_t));
  assert(rpc(fd, cid, KNPU_OP_INFER, model1_h, 0u, 0u, infer_buf,
             (uint32_t)sizeof(infer_buf), &resp, NULL, 0u, NULL) == 0);
  assert(resp.status == KNPU_ERR_SHAPE);

  /* 9. Telemetry check */
  struct knpu_telemetry telem;
  assert(rpc(fd, cid, KNPU_OP_TELEMETRY, 0u, 0u, 0u, NULL, 0u, &resp, &telem,
             (uint32_t)sizeof(telem), NULL) == 0);
  assert(resp.status == KNPU_OK);
  assert(telem.infer_count == 9u);
  assert(telem.infer_err_count == 1u);
  assert(telem.active_models == 1u);

  /* 10. Clean teardown */
  assert(rpc(fd, cid, KNPU_OP_FREE_TENSOR, small_h, 0u, 0u, NULL, 0u, &resp,
             NULL, 0u, NULL) == 0);
  assert(rpc(fd, cid, KNPU_OP_FREE_TENSOR, in_h, 0u, 0u, NULL, 0u, &resp, NULL,
             0u, NULL) == 0);
  assert(rpc(fd, cid, KNPU_OP_FREE_TENSOR, out_h, 0u, 0u, NULL, 0u, &resp, NULL,
             0u, NULL) == 0);
  assert(rpc(fd, cid, KNPU_OP_UNLOAD_MODEL, model1_h, 0u, 0u, NULL, 0u, &resp,
             NULL, 0u, NULL) == 0);
  assert(rpc(fd, cid, KNPU_OP_CLIENT_CLOSE, 0u, 0u, 0u, NULL, 0u, &resp, NULL,
             0u, NULL) == 0);

  munmap(shm, (size_t)shm_bytes);
  close(shm_fd);
  close(fd);

  int status = 0;
  waitpid(pid, &status, 0);
  assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  unlink(sock_path);
}

static void test_vmm_attached_shm_mode(const char *worker_bin) {
  int sv[2] = {-1, -1};
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

  uint64_t shm_bytes = 4u * 1024u * 1024u;
  int shm_fd = knpu_create_shm_fd("knpu-vmm-test", shm_bytes);
  assert(shm_fd >= 0);
  uint8_t *shm = (uint8_t *)mmap(NULL, (size_t)shm_bytes,
                                 PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
  assert(shm != MAP_FAILED);

  pid_t pid = fork();
  assert(pid >= 0);
  if (pid == 0) {
    close(sv[0]);
    close(shm_fd);
    char fd_str[32];
    snprintf(fd_str, sizeof(fd_str), "%d", sv[1]);
    execl(worker_bin, worker_bin, "--fd", fd_str, "--backend", "sim",
          (char *)NULL);
    _exit(127);
  }
  close(sv[1]);

  struct knpu_resp_hdr resp;
  /* VMM bootstrap attaches BAR4 memfd via SCM_RIGHTS. */
  assert(rpc_fd(sv[0], 0u, KNPU_OP_CLIENT_OPEN, 0u, shm_bytes,
                KNPU_OPEN_ATTACH_SHM, NULL, 0u, shm_fd, &resp, NULL, 0u,
                NULL) == 0);
  assert(resp.status == KNPU_OK);
  assert(resp.arg0 == shm_bytes);

  /* Guest session 1 opens, closes, then guest session 2 re-opens cleanly. */
  assert(rpc(sv[0], 0u, KNPU_OP_CLIENT_OPEN, 0u, 0u, 0u, NULL, 0u, &resp, NULL,
             0u, NULL) == 0);
  assert(resp.status == KNPU_OK);
  struct knpu_comp_slot *comp = (struct knpu_comp_slot *)shm;
  assert(comp->generation >= 2u);

  assert(rpc(sv[0], 1u, KNPU_OP_CLIENT_CLOSE, 0u, 0u, 0u, NULL, 0u, &resp, NULL,
             0u, NULL) == 0);
  assert(resp.status == KNPU_OK);

  assert(rpc(sv[0], 0u, KNPU_OP_CLIENT_OPEN, 0u, 0u, 0u, NULL, 0u, &resp, NULL,
             0u, NULL) == 0);
  assert(resp.status == KNPU_OK);

  /* Close socketpair -> worker exits cleanly with status 0. */
  close(sv[0]);
  munmap(shm, (size_t)shm_bytes);
  close(shm_fd);

  int status = 0;
  waitpid(pid, &status, 0);
  assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

int main(int argc, char **argv) {
  const char *worker_bin = (argc > 1) ? argv[1] : "./build/kido-npu-worker";
  test_shm_allocator();
  test_e2e_sim_worker(worker_bin);
  test_vmm_attached_shm_mode(worker_bin);
  printf("knpu_e2e_test: ALL SHM + UDS + VMM --fd + async + negative tests PASSED\n");
  return 0;
}
