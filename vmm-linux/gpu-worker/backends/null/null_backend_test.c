/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Exhaustive ASan+UBSan conformance suite for libkmtl_worker_core,
 * kmtl_gpu_backend_ops_t, backends/null, KMST v1 canonicalized save/restore,
 * and kmtl-replay command-stream capture/replay.
 */
#define _GNU_SOURCE

#include "kmtl_core_cache.h"
#include "kmtl_core_capture.h"
#include "kmtl_core_gpu_profile.h"
#include "kmtl_core_kms.h"
#include "kmtl_core_kmst.h"
#include "kmtl_core_state.h"
#include "kmtl_core_wire.h"
#include "kmtl_core_worker.h"
#include "kmtl_gpu_backend.h"
#include "null_backend.h"
#include "kmtl_chunk_hash.h"

#include <assert.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int make_temp_shm(uint64_t bytes, uint8_t **out_base) {
  char tmpl[] = "/tmp/kido-null-test-shm-XXXXXX";
  int fd = mkstemp(tmpl);
  assert(fd >= 0);
  assert(unlink(tmpl) == 0);
  assert(kmtl_ftruncate_retry(fd, (off_t)bytes));
  void *p = mmap(NULL, (size_t)bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  assert(p != MAP_FAILED);
  *out_base = (uint8_t *)p;
  return fd;
}

static struct kmtl_req_hdr make_req(uint32_t op, uint32_t cid, uint64_t h, uint64_t a0,
                                    uint64_t a1) {
  struct kmtl_req_hdr r;
  memset(&r, 0, sizeof(r));
  r.magic = KMTL_MAGIC;
  r.version = KMTL_PROTO_VERSION;
  r.opcode = op;
  r.client_id = cid;
  r.handle = h;
  r.arg0 = a0;
  r.arg1 = a1;
  return r;
}

static struct kmtl_resp_hdr call_rpc(kmtl_core_worker_t *w,
                                     uint8_t kind,
                                     const struct kmtl_req_hdr *req,
                                     const void *in_buf,
                                     uint32_t in_len,
                                     uint32_t out_cap,
                                     int pass_fd,
                                     uint8_t **out_extra,
                                     size_t *out_extra_len) {
  struct kmtl_resp_hdr resp;
  uint8_t *ex = NULL;
  size_t ex_len = 0u;
  int fd_copy = pass_fd;
  bool ok = kmtl_core_worker_dispatch(w, kind, req, (const uint8_t *)in_buf, in_len, out_cap,
                                      &fd_copy, &resp, &ex, &ex_len);
  assert(ok);
  if (out_extra) {
    *out_extra = ex;
    if (out_extra_len) *out_extra_len = ex_len;
  } else {
    free(ex);
  }
  return resp;
}

static void test_backend_abi_validation(void) {
  const kmtl_gpu_backend_ops_t *ops = kmtl_null_backend_ops();
  assert(kmtl_gpu_backend_ops_validate(ops));
  assert(!kmtl_gpu_backend_ops_validate(NULL));

  kmtl_gpu_backend_ops_t bad = *ops;
  bad.struct_size = KMTL_GPU_BACKEND_OPS_V1_MIN_SIZE - 8u;
  assert(!kmtl_gpu_backend_ops_validate(&bad));

  /* Backward-compatible v1 ops tables without optional trailing hooks remain valid. */
  kmtl_gpu_backend_ops_t v1_min = *ops;
  v1_min.struct_size = KMTL_GPU_BACKEND_OPS_V1_MIN_SIZE;
  assert(kmtl_gpu_backend_ops_validate(&v1_min));
  assert(!kmtl_gpu_backend_ops_has_pso_info(&v1_min));
  assert(kmtl_gpu_backend_ops_has_pso_info(ops));
  assert(kmtl_gpu_backend_ops_has_runtime_info(ops));

  bad = *ops;
  bad.abi_version = 99u;
  assert(!kmtl_gpu_backend_ops_validate(&bad));

  bad = *ops;
  bad.name = "";
  assert(!kmtl_gpu_backend_ops_validate(&bad));

  bad = *ops;
  bad.submit_cb = NULL;
  assert(!kmtl_gpu_backend_ops_validate(&bad));

  kmtl_gpu_probe_info_t info;
  assert(ops->probe(NULL, &info) == KMTL_OK);
  assert((info.feature_flags & KMTL_FEAT_COMPLETION_PAGE) != 0u);
  assert((info.artifact_format_mask & KMTL_ARTIFACT_NULL) != 0u);
  printf("[PASS] test_backend_abi_validation\n");
}

static void test_core_split_modules(void) {
  /* Core cache blob write/read/corrupt test. */
  char dir[] = "/tmp/kido-core-cache-XXXXXX";
  assert(mkdtemp(dir) != NULL);
  kmtl_cache_key_t key = {
      .vendor_id = PCI_VID_AMD,
      .device_id = 0x744cu,
      .driver_version = 0x01020304u,
      .air2_abi_tag = 0x20261229u,
      .pipeline_cache_uuid = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
  };
  char path[4096];
  assert(kmtl_cache_build_path(dir, &key, path, sizeof(path)));
  const uint8_t payload[] = "kmtl-core-cache-test-blob-bytes";
  uint32_t wcrc = 0u;
  assert(kmtl_cache_write_blob(dir, path, &key, payload, sizeof(payload), 1ULL, &wcrc));

  uint8_t *rd = NULL;
  size_t rd_len = 0u;
  uint32_t rcrc = 0u;
  assert(kmtl_cache_read_blob(path, &key, &rd, &rd_len, &rcrc));
  assert(rd_len == sizeof(payload));
  assert(memcmp(rd, payload, sizeof(payload)) == 0);
  assert(rcrc == wcrc);
  free(rd);

  key.driver_version++;
  assert(!kmtl_cache_read_blob(path, &key, &rd, &rd_len, &rcrc));
  assert(unlink(path) == 0);
  assert(rmdir(dir) == 0);

  /* Core GPU profile classification test. */
  kmtl_gpu_profile_core_input_t pin;
  memset(&pin, 0, sizeof(pin));
  pin.vendor_id = PCI_VID_BROADCOM;
  pin.device_name = "V3D 7.1";
  pin.device_class = KMTL_GPU_CLASS_INTEGRATED;
  pin.max_compute_wg_invocations = 256u;
  pin.device_local_bytes = 8ULL << 30;
  pin.host_page_size = 16384u;
  pin.shm_size = 512ULL << 20;
  pin.has_dmabuf_ext = true;
  pin.is_arm64 = true;
  pin.fw_dma_coh = FW_DMA_COH_NO;
  kmtl_gpu_profile_t prof;
  assert(kmtl_profile_build(&pin, &prof));
  assert(prof.vendor_kind == KMTL_GPU_VENDOR_V3D);
  assert(prof.is_small_gpu);
  assert(!prof.dma_coherent);
  assert(prof.dmabuf_tail_guard_bytes == 16384u);
  assert((prof.air2_quirk_flags & KMTL_AIR2_QUIRK_HEADER_SPEC_OPT) != 0u);
  assert(kmtl_profile_should_use_sync_fd_fence(prof.is_software, true, NULL));
  assert(!kmtl_profile_should_use_sync_fd_fence(prof.is_software, true, "1"));
  assert(!kmtl_profile_should_use_sync_fd_fence(prof.is_software, false, NULL));

  kmtl_gpu_profile_core_input_t sw_pin;
  memset(&sw_pin, 0, sizeof(sw_pin));
  sw_pin.vendor_id = 0x10005u;
  sw_pin.device_name = "llvmpipe (LLVM 22.1.2, 256 bits)";
  sw_pin.device_class = KMTL_GPU_CLASS_CPU;
  sw_pin.driver_is_software = true;
  sw_pin.host_page_size = 4096u;
  sw_pin.shm_size = 256ULL << 20;
  kmtl_gpu_profile_t sw_prof;
  assert(kmtl_profile_build(&sw_pin, &sw_prof));
  assert(sw_prof.is_software);
  assert(sw_prof.prefer_staging_tier);
  assert(!kmtl_profile_should_use_sync_fd_fence(sw_prof.is_software, true, NULL));

  /* Core KMS spec + ring test. */
  kido_vk_kms_spec_t kspec;
  assert(kido_vk_kms_parse_spec("auto:1920x1080@60", &kspec));
  assert(kspec.auto_card && kspec.width == 1920u && kspec.height == 1080u && kspec.refresh_hz == 60u);
  kido_vk_kms_ring_t ring;
  kido_vk_kms_ring_init(&ring);
  int sl = kido_vk_kms_ring_acquire(&ring);
  assert(sl == 0);
  assert(kido_vk_kms_ring_mark_pending(&ring, (uint32_t)sl, false));
  assert(kido_vk_kms_ring_complete_flip(&ring, (uint32_t)sl));

  /* Core KMST canonicalized sections 102/103 + skippable cache envelopes. */
  assert(kmst_sec_is_skippable_cache(KMST_SEC_VK_SPIRV));
  assert(kmst_sec_is_skippable_cache(KMST_SEC_CACHE_ENVELOPE));
  assert(!kmst_sec_is_skippable_cache(KMST_SEC_BUF_SHM_META));
  assert(!kmst_sec_is_skippable_cache(KMST_SEC_SLOT_NEXT_HANDLE));

  printf("[PASS] test_core_split_modules\n");
}

static void append_cmd(uint8_t *dst, size_t *pos, size_t cap, const void *cmd, size_t sz) {
  assert(*pos + sz <= cap);
  memcpy(dst + *pos, cmd, sz);
  *pos += sz;
}

static void test_protocol_and_kmst_roundtrip(void) {
  const uint64_t shm_bytes = 64ULL << 20;
  uint8_t *shm_base = NULL;
  int shm_fd = make_temp_shm(shm_bytes, &shm_base);

  kmtl_core_worker_cfg_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.shm_base = shm_base;
  cfg.shm_size = shm_bytes;
  cfg.shm_fd = shm_fd;
  cfg.host_page_size = 16384u;
  cfg.capture_path = "";
  kmtl_worker_quotas_init_defaults(&cfg.quotas);
  cfg.quotas.max_buffers_per_client = 8u;

  kmtl_core_worker_t w;
  assert(kmtl_core_worker_init(&w, &cfg, kmtl_null_backend_ops()));

  /* 1. Device info + two clients + completion page. */
  struct kmtl_req_hdr req = make_req(KMTL_OP_GET_DEVICE_INFO, 0u, 0ULL, 0ULL, 0ULL);
  uint8_t *ex = NULL;
  size_t ex_len = 0u;
  struct kmtl_resp_hdr resp =
      call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 1024u, -1, &ex, &ex_len);
  assert(resp.status == KMTL_OK && ex_len == sizeof(struct kmtl_device_info));
  struct kmtl_device_info dinfo;
  memcpy(&dinfo, ex, sizeof(dinfo));
  free(ex);
  assert(strstr(dinfo.name, "Null") != NULL);

  req = make_req(KMTL_OP_CLIENT_OPEN, 1u, 0ULL, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);
  req = make_req(KMTL_OP_CLIENT_OPEN, 2u, 0ULL, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);

  req = make_req(KMTL_OP_GET_COMPLETION_PAGE, 1u, 0ULL, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK && resp.handle == KMTL_MAX_COMPLETION_SLOTS &&
         resp.arg1 >= 16384ULL);
  uint64_t comp_off = resp.arg0;

  /* 2. Shared BAR4 buffer + Private VRAM buffer (verify zero-init, write/read/diff). */
  req = make_req(KMTL_OP_CREATE_BUFFER, 1u, 0ULL, 4096ULL,
                 (uint64_t)KMTL_STORAGE_MODE_SHARED << KMTL_RESOURCE_STORAGE_MODE_SHIFT);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK && resp.handle != 0ULL && resp.arg0 != KMTL_SHM_OFFSET_NONE);
  uint64_t h_shared = resp.handle;
  uint64_t shared_shm_off = resp.arg0;

  req = make_req(KMTL_OP_CREATE_BUFFER, 1u, 0ULL, 4096ULL,
                 (uint64_t)KMTL_STORAGE_MODE_PRIVATE << KMTL_RESOURCE_STORAGE_MODE_SHIFT);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK && resp.handle != 0ULL && resp.arg0 == KMTL_SHM_OFFSET_NONE);
  uint64_t h_priv = resp.handle;

  /* Verify newly created private buffer is strictly zero-initialized. */
  req = make_req(KMTL_OP_READ_BUFFER, 1u, h_priv, 0ULL, 256ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 256u, -1, &ex, &ex_len);
  assert(resp.status == KMTL_OK && ex_len == 256u && kmst_is_all_zero(ex, ex_len));
  free(ex);

  /* OOB write and cross-client handle injection must fail closed (private buf aligns to 16KiB). */
  uint8_t pattern[64];
  memset(pattern, 0x5Au, sizeof(pattern));
  req = make_req(KMTL_OP_WRITE_BUFFER, 1u, h_priv, 16380ULL, sizeof(pattern));
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, pattern, sizeof(pattern), 0u, -1, NULL, NULL).status ==
         KMTL_ERR_INVAL);
  req = make_req(KMTL_OP_WRITE_BUFFER, 2u, h_priv, 0ULL, sizeof(pattern));
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, pattern, sizeof(pattern), 0u, -1, NULL, NULL).status ==
         KMTL_ERR_INVALID_HANDLE);

  /* Valid write + readback + diff. */
  req = make_req(KMTL_OP_WRITE_BUFFER, 1u, h_priv, 0ULL, sizeof(pattern));
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, pattern, sizeof(pattern), 0u, -1, NULL, NULL).status ==
         KMTL_OK);
  req = make_req(KMTL_OP_READ_BUFFER, 1u, h_priv, 0ULL, sizeof(pattern));
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, sizeof(pattern), -1, &ex, &ex_len);
  assert(resp.status == KMTL_OK && ex_len == sizeof(pattern) && memcmp(ex, pattern, sizeof(pattern)) == 0);
  free(ex);

  /* 3. Library, Function, Compute PSO, Render PSO, Sampler, DepthStencil, Texture, IOSurface. */
  const char *msl = "kernel void noop(device uint *a [[buffer(0)]]) { a[0] = 1; }";
  req = make_req(KMTL_OP_CREATE_LIBRARY_SOURCE, 1u, 0ULL, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, msl, (uint32_t)strlen(msl), 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK);
  uint64_t h_lib = resp.handle;

  uint8_t fn_buf[64];
  memset(fn_buf, 0, sizeof(fn_buf));
  struct kmtl_function_req freq = {.name_len = 4u, .num_constants = 0u};
  memcpy(fn_buf, &freq, sizeof(freq));
  memcpy(fn_buf + sizeof(freq), "noop", 4u);
  req = make_req(KMTL_OP_CREATE_FUNCTION, 1u, h_lib, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, fn_buf, (uint32_t)(sizeof(freq) + 4u), 0u, -1,
                  NULL, NULL);
  assert(resp.status == KMTL_OK && resp.arg0 == 3ULL); /* KMTL_FN_TYPE_KERNEL */
  uint64_t h_fn = resp.handle;

  req = make_req(KMTL_OP_CREATE_COMPUTE_PIPELINE, 1u, h_fn, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK && (resp.arg0 & 0xFFFFFFFFULL) == 1024ULL &&
         (resp.arg0 >> 32) == 32ULL && resp.arg1 == 0ULL);
  uint64_t h_pso = resp.handle;

  struct kmtl_render_pipeline_desc rpd;
  memset(&rpd, 0, sizeof(rpd));
  rpd.vertex_fn_handle = h_fn;
  rpd.fragment_fn_handle = h_fn;
  rpd.raster_sample_count = 1u;
  rpd.color_attachments[0].pixel_format = 80u;
  req = make_req(KMTL_OP_CREATE_RENDER_PIPELINE, 1u, 0ULL, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &rpd, (uint32_t)sizeof(rpd), 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK);
  uint64_t h_rpso = resp.handle;

  struct kmtl_sampler_desc sdesc;
  memset(&sdesc, 0, sizeof(sdesc));
  sdesc.min_filter = 1u;
  sdesc.mag_filter = 1u;
  req = make_req(KMTL_OP_CREATE_SAMPLER, 1u, 0ULL, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &sdesc, (uint32_t)sizeof(sdesc), 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK);
  uint64_t h_samp = resp.handle;

  struct kmtl_depth_stencil_desc dsdesc;
  memset(&dsdesc, 0, sizeof(dsdesc));
  dsdesc.depth_write_enabled = 1u;
  req = make_req(KMTL_OP_CREATE_DEPTH_STENCIL, 1u, 0ULL, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &dsdesc, (uint32_t)sizeof(dsdesc), 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK);
  uint64_t h_ds = resp.handle;
  (void)h_samp;
  (void)h_ds;

  struct kmtl_texture_desc tdesc;
  memset(&tdesc, 0, sizeof(tdesc));
  tdesc.texture_type = 2u; /* 2D */
  tdesc.pixel_format = 80u; /* BGRA8Unorm */
  tdesc.width = 8u;
  tdesc.height = 8u;
  tdesc.depth = 1u;
  tdesc.mipmap_level_count = 1u;
  tdesc.sample_count = 1u;
  tdesc.array_length = 1u;
  req = make_req(KMTL_OP_CREATE_TEXTURE, 1u, 0ULL, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &tdesc, (uint32_t)sizeof(tdesc), 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK && resp.arg0 == 256ULL &&
         (resp.arg1 & 0xFFFFFFFFULL) == 1ULL && (resp.arg1 >> 32) == 1ULL);
  uint64_t h_tex = resp.handle;

  uint8_t tex_req[sizeof(struct kmtl_tex_region_req) + 8u * 8u * 4u];
  struct kmtl_tex_region_req rreq;
  memset(&rreq, 0, sizeof(rreq));
  rreq.width = 8u;
  rreq.height = 8u;
  rreq.depth = 1u;
  rreq.bytes_per_row = 32u;
  rreq.bytes_per_image = 256u;
  rreq.data_len = 256u;
  memcpy(tex_req, &rreq, sizeof(rreq));
  for (size_t i = 0u; i < 256u; i++) tex_req[sizeof(rreq) + i] = (uint8_t)(i ^ 0xA5u);
  req = make_req(KMTL_OP_TEXTURE_REPLACE_REGION, 1u, h_tex, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, tex_req, (uint32_t)sizeof(tex_req), 0u, -1,
                  NULL, NULL).status == KMTL_OK);

  /* Export IOSurface from client 1 (arg0=flags, arg1=bpr_hint) and import into client 2. */
  req = make_req(KMTL_OP_EXPORT_IOSURFACE, 1u, h_tex, 0ULL, 32ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 256u, -1, &ex, &ex_len);
  assert(resp.status == KMTL_OK && resp.handle == h_tex &&
         (resp.arg0 & 0xFFFFFFFFULL) == 8ULL && (resp.arg0 >> 32) == 8ULL &&
         (resp.arg1 & 0xFFFFFFFFULL) == 80ULL && (resp.arg1 >> 32) == 32ULL &&
         ex_len == sizeof(struct kmtl_iosurface_info));
  struct kmtl_iosurface_info ios_info;
  memcpy(&ios_info, ex, sizeof(ios_info));
  free(ex);

  struct kmtl_iosurface_import_req imp;
  memset(&imp, 0, sizeof(imp));
  memcpy(imp.token, ios_info.token, KMTL_IOSURFACE_TOKEN_LEN);
  req = make_req(KMTL_OP_IMPORT_IOSURFACE, 2u, 0ULL, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &imp, (uint32_t)sizeof(imp), 256u, -1, &ex, &ex_len);
  assert(resp.status == KMTL_OK && resp.handle != 0ULL && resp.arg0 == 256ULL &&
         (resp.arg1 & 0xFFFFFFFFULL) == 1ULL && (resp.arg1 >> 32) == 1ULL);
  uint64_t h_tex_c2 = resp.handle;
  free(ex);

  /* Client 2 reads exact pixel contents uploaded by Client 1! */
  req = make_req(KMTL_OP_TEXTURE_GET_BYTES, 2u, h_tex_c2, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &rreq, (uint32_t)sizeof(rreq), 256u, -1,
                  &ex, &ex_len);
  assert(resp.status == KMTL_OK && ex_len == 256u &&
         memcmp(ex, tex_req + sizeof(rreq), 256u) == 0);
  free(ex);

  /* 4. Queue + Command Buffer (blit fill -> blit copy -> compute -> render) + completion page. */
  req = make_req(KMTL_OP_CREATE_QUEUE, 1u, 0ULL, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK);
  uint64_t h_queue = resp.handle;
  uint32_t comp_slot_idx = (uint32_t)resp.arg0;
  uint32_t comp_gen = (uint32_t)resp.arg1;
  assert(comp_slot_idx >= 1u && comp_slot_idx <= KMTL_MAX_COMPLETION_SLOTS);

  uint8_t cmd_buf[2048];
  size_t cpos = 0u;
  struct kmtl_cmd_hdr begin_blit = {.op = KMTL_CMD_BEGIN_BLIT, .size = sizeof(struct kmtl_cmd_hdr)};
  struct kmtl_cmd_blit_fill fill = {
      .hdr = {.op = KMTL_CMD_BLIT_FILL_BUFFER, .size = sizeof(struct kmtl_cmd_blit_fill)},
      .dst_handle = h_priv,
      .offset = 64ULL,
      .size = 128ULL,
      .value = 0x3Cu,
  };
  struct kmtl_cmd_blit_copy copy = {
      .hdr = {.op = KMTL_CMD_BLIT_COPY_BUFFER, .size = sizeof(struct kmtl_cmd_blit_copy)},
      .src_handle = h_priv,
      .src_offset = 0ULL,
      .dst_handle = h_shared,
      .dst_offset = 0ULL,
      .size = 192ULL,
  };
  struct kmtl_cmd_hdr end_enc = {.op = KMTL_CMD_END_ENCODER, .size = sizeof(struct kmtl_cmd_hdr)};
  struct kmtl_cmd_hdr begin_comp = {.op = KMTL_CMD_BEGIN_COMPUTE, .size = sizeof(struct kmtl_cmd_hdr)};
  struct kmtl_cmd_set_pipeline set_pso = {
      .hdr = {.op = KMTL_CMD_SET_PIPELINE, .size = sizeof(struct kmtl_cmd_set_pipeline)},
      .pso_handle = h_pso,
  };
  struct kmtl_cmd_set_buffer set_buf = {
      .hdr = {.op = KMTL_CMD_SET_BUFFER, .size = sizeof(struct kmtl_cmd_set_buffer)},
      .index = 0u,
      .buf_handle = h_shared,
      .offset = 0ULL,
  };
  struct kmtl_cmd_dispatch disp = {
      .hdr = {.op = KMTL_CMD_DISPATCH_THREADGROUPS, .size = sizeof(struct kmtl_cmd_dispatch)},
      .gx = 4ULL, .gy = 1ULL, .gz = 1ULL, .tx = 32ULL, .ty = 1ULL, .tz = 1ULL,
  };
  struct kmtl_cmd_barrier bar = {
      .hdr = {.op = KMTL_CMD_MEMORY_BARRIER, .size = sizeof(struct kmtl_cmd_barrier)},
      .scope = 1u,
  };
  struct kmtl_cmd_begin_render_pass brp;
  memset(&brp, 0, sizeof(brp));
  brp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
  brp.hdr.size = sizeof(brp) + sizeof(struct kmtl_rp_color_attach);
  brp.color_count = 1u;
  brp.rt_width = 8u;
  brp.rt_height = 8u;
  struct kmtl_rp_color_attach ca;
  memset(&ca, 0, sizeof(ca));
  ca.tex_handle = h_tex;
  struct kmtl_cmd_set_pipeline set_rpso = {
      .hdr = {.op = KMTL_CMD_SET_RENDER_PIPELINE, .size = sizeof(struct kmtl_cmd_set_pipeline)},
      .pso_handle = h_rpso,
  };
  struct kmtl_cmd_draw_primitives draw = {
      .hdr = {.op = KMTL_CMD_DRAW_PRIMITIVES, .size = sizeof(struct kmtl_cmd_draw_primitives)},
      .primitive_type = 3u, .vertex_start = 0ULL, .vertex_count = 3ULL, .instance_count = 1ULL,
  };

  append_cmd(cmd_buf, &cpos, sizeof(cmd_buf), &begin_blit, sizeof(begin_blit));
  append_cmd(cmd_buf, &cpos, sizeof(cmd_buf), &fill, sizeof(fill));
  append_cmd(cmd_buf, &cpos, sizeof(cmd_buf), &copy, sizeof(copy));
  append_cmd(cmd_buf, &cpos, sizeof(cmd_buf), &end_enc, sizeof(end_enc));
  append_cmd(cmd_buf, &cpos, sizeof(cmd_buf), &begin_comp, sizeof(begin_comp));
  append_cmd(cmd_buf, &cpos, sizeof(cmd_buf), &set_pso, sizeof(set_pso));
  append_cmd(cmd_buf, &cpos, sizeof(cmd_buf), &set_buf, sizeof(set_buf));
  append_cmd(cmd_buf, &cpos, sizeof(cmd_buf), &disp, sizeof(disp));
  append_cmd(cmd_buf, &cpos, sizeof(cmd_buf), &bar, sizeof(bar));
  append_cmd(cmd_buf, &cpos, sizeof(cmd_buf), &end_enc, sizeof(end_enc));
  append_cmd(cmd_buf, &cpos, sizeof(cmd_buf), &brp, sizeof(brp));
  append_cmd(cmd_buf, &cpos, sizeof(cmd_buf), &ca, sizeof(ca));
  append_cmd(cmd_buf, &cpos, sizeof(cmd_buf), &set_rpso, sizeof(set_rpso));
  append_cmd(cmd_buf, &cpos, sizeof(cmd_buf), &draw, sizeof(draw));
  append_cmd(cmd_buf, &cpos, sizeof(cmd_buf), &end_enc, sizeof(end_enc));

  req = make_req(KMTL_OP_COMMIT_COMMAND_BUFFER, 1u, h_queue, KMTL_COMMIT_WAIT_COMPLETED, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, cmd_buf, (uint32_t)cpos, 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK && resp.arg0 > 0ULL && resp.arg1 >= resp.arg0);

  /* WAIT_QUEUE returns exact GPU timestamps and rejects unsubmitted sequence > submitted_seq. */
  req = make_req(KMTL_OP_WAIT_QUEUE, 1u, h_queue, 1ULL, 0ULL);
  struct kmtl_resp_hdr wresp =
      call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL);
  assert(wresp.status == KMTL_OK && wresp.arg0 == resp.arg0 && wresp.arg1 == resp.arg1);
  req = make_req(KMTL_OP_WAIT_QUEUE, 1u, h_queue, 99ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status ==
         KMTL_ERR_INVAL);

  /* Verify deterministic BAR4 copy results & completion page slot update (1-based index). */
  for (size_t i = 0u; i < 64u; i++) assert(shm_base[shared_shm_off + i] == 0x5Au);
  for (size_t i = 64u; i < 192u; i++) assert(shm_base[shared_shm_off + i] == 0x3Cu);
  struct kmtl_queue_completion *cslot =
      (struct kmtl_queue_completion *)(shm_base + comp_off +
                                       (uint64_t)(comp_slot_idx - 1u) * KMTL_COMPLETION_SLOT_SIZE);
  uint64_t cseq = atomic_load_explicit((_Atomic uint64_t *)&cslot->completed_seq,
                                       memory_order_acquire);
  assert(cseq == 1ULL && cslot->last_error == KMTL_OK && cslot->generation == comp_gen);

  /* Capture pre-restore DIFF_BUFFER generation for h_priv. */
  uint8_t diff_in[sizeof(struct kmtl_buf_diff_req) + 4u * sizeof(uint64_t)];
  memset(diff_in, 0, sizeof(diff_in));
  struct kmtl_buf_diff_req dreq = {
      .offset = 0ULL,
      .length = 4096ULL,
      .chunk_bytes = 1024u,
      .chunk_count = 4u,
      .known_write_gen = 0ULL,
  };
  memcpy(diff_in, &dreq, sizeof(dreq));
  req = make_req(KMTL_OP_DIFF_BUFFER, 1u, h_priv, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, diff_in, (uint32_t)sizeof(diff_in), 4096u,
                  -1, &ex, &ex_len);
  assert(resp.status == KMTL_OK && resp.arg0 > 0ULL);
  uint64_t pre_write_gen = resp.arg1;
  free(ex);

  kmtl_gpu_stats_t bstats;
  assert(w.ops->get_stats(w.backend_ctx, &bstats) == KMTL_OK);
  assert(bstats.blit_ops == 2ULL && bstats.compute_dispatches == 1ULL &&
         bstats.compute_barriers == 1ULL && bstats.render_draws == 1ULL &&
         bstats.queue_submits == 1ULL);

  /* Negative command stream validation (unclosed encoder & OOB blit). */
  req = make_req(KMTL_OP_COMMIT_COMMAND_BUFFER, 1u, h_queue, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &begin_blit, (uint32_t)sizeof(begin_blit),
                  0u, -1, NULL, NULL).status == KMTL_ERR_INVAL);

  /* 5. KMST v1 Checkpoint Save (arg0=slot_id, arg1=(slot_gen<<32)|allow_graphics) ->
   * verify active client cflags bit0==0 -> inject legacy 101/104 cache sections -> Reset -> Restore. */
  req = make_req(0u, 0u, 0ULL, 0ULL, (1ULL << 32) | 2ULL);
  uint8_t *ckpt_blob = NULL;
  size_t ckpt_len = 0u;
  resp = call_rpc(&w, KMTL_FRAME_CHECKPOINT, &req, NULL, 0u, 1024u * 1024u, -1,
                  &ckpt_blob, &ckpt_len);
  assert(resp.status == KMTL_OK && ckpt_len >= sizeof(kmst_header_t));

  kmst_header_t khdr;
  kmst_sec_view_t ksecs[KMST_MAX_SECTIONS];
  uint32_t knsecs = 0u;
  assert(kmst_parse_blob(ckpt_blob, ckpt_len, &khdr, ksecs, &knsecs));
  bool saw_102 = false, saw_103 = false, saw_clients = false;
  for (uint32_t i = 0u; i < knsecs; i++) {
    if (ksecs[i].type == KMST_SEC_BUF_SHM_META) saw_102 = true;
    if (ksecs[i].type == KMST_SEC_SLOT_NEXT_HANDLE) saw_103 = true;
    if (ksecs[i].type == KMST_SEC_CLIENTS) {
      saw_clients = true;
      kmst_rd_t cr;
      kmst_rd_init(&cr, ksecs[i].data, ksecs[i].len);
      uint32_t cid = 0u, sid = 0u, sgen = 0u, cflags = 0u;
      assert(kmst_r_u32(&cr, &cid) && kmst_r_u32(&cr, &sid) &&
             kmst_r_u32(&cr, &sgen) && kmst_r_u32(&cr, &cflags));
      assert(sid == 0u && sgen == 1u);
      assert((cflags & 1u) == 0u); /* bit 0 must be 0 (not removed) */
      assert((cflags & 2u) != 0u); /* bit 1 = allow_graphics */
    }
  }
  assert(saw_102 && saw_103 && saw_clients);

  /* Append synthetic skippable legacy 101 (VK SPIR-V) and 104 (cache envelope) sections. */
  kmst_buf_t aug;
  kmst_buf_init(&aug);
  khdr.section_count += 2u;
  assert(kmst_w_bytes(&aug, &khdr, sizeof(khdr)));
  assert(kmst_w_bytes(&aug, ckpt_blob + sizeof(khdr), ckpt_len - sizeof(khdr)));
  kmst_sec_hdr_t s101 = {.type = KMST_SEC_VK_SPIRV, .count = 1u, .payload_bytes = 8u};
  uint64_t dummy101 = 0xDEADBEEFULL;
  assert(kmst_w_bytes(&aug, &s101, sizeof(s101)) && kmst_w_bytes(&aug, &dummy101, 8u));
  kmst_sec_hdr_t s104 = {.type = KMST_SEC_CACHE_ENVELOPE, .count = 1u, .payload_bytes = 8u};
  uint64_t dummy104 = 0xCAFEBABEULL;
  assert(kmst_w_bytes(&aug, &s104, sizeof(s104)) && kmst_w_bytes(&aug, &dummy104, 8u));
  free(ckpt_blob);

  /* Reset and restore via KMST_FRAME_RESTORE_FD using a real file descriptor! */
  req = make_req(0u, 0u, 0ULL, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_VMM_RESET, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);

  char kmst_tmp[] = "/tmp/kido-null-kmst-XXXXXX";
  int kfd = mkstemp(kmst_tmp);
  assert(kfd >= 0);
  assert(unlink(kmst_tmp) == 0);
  assert(kmtl_pwrite_full(kfd, aug.data, aug.len, 0ULL));

  req = make_req(0u, 0u, 0ULL, 0ULL, (uint64_t)aug.len);
  resp = call_rpc(&w, KMTL_FRAME_RESTORE_FD, &req, NULL, 0u, 256u, kfd, NULL, NULL);
  assert(resp.status == KMTL_OK);
  close(kfd);
  kmst_buf_free(&aug);

  /* Verify restored Private VRAM bytes, Texture pixels, IOSurface sharing, and next_handle! */
  req = make_req(KMTL_OP_READ_BUFFER, 1u, h_priv, 0ULL, 192ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 192u, -1, &ex, &ex_len);
  assert(resp.status == KMTL_OK && ex_len == 192u);
  for (size_t i = 0u; i < 64u; i++) assert(ex[i] == 0x5Au);
  for (size_t i = 64u; i < 192u; i++) assert(ex[i] == 0x3Cu);
  free(ex);

  req = make_req(KMTL_OP_TEXTURE_GET_BYTES, 2u, h_tex_c2, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &rreq, (uint32_t)sizeof(rreq), 256u, -1,
                  &ex, &ex_len);
  assert(resp.status == KMTL_OK && ex_len == 256u &&
         memcmp(ex, tex_req + sizeof(rreq), 256u) == 0);
  free(ex);

  /* Post-restore DIFF_BUFFER must NOT collide with pre-restore gpu_write_gen! */
  dreq.known_write_gen = pre_write_gen;
  memcpy(diff_in, &dreq, sizeof(dreq));
  req = make_req(KMTL_OP_DIFF_BUFFER, 1u, h_priv, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, diff_in, (uint32_t)sizeof(diff_in), 4096u,
                  -1, &ex, &ex_len);
  assert(resp.status == KMTL_OK && resp.arg1 != pre_write_gen &&
         (resp.arg1 & (1ULL << 63)) != 0ULL && resp.arg0 > 0ULL && ex_len > 0u);
  free(ex);

  /* New handle allocation must be >= saved next_handle (no collision with restored handles). */
  req = make_req(KMTL_OP_CREATE_BUFFER, 1u, 0ULL, 512ULL,
                 (uint64_t)KMTL_STORAGE_MODE_PRIVATE << KMTL_RESOURCE_STORAGE_MODE_SHIFT);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK && resp.handle > h_tex_c2);

  kmtl_core_worker_destroy(&w);
  munmap(shm_base, (size_t)shm_bytes);
  close(shm_fd);

  printf("[PASS] test_protocol_and_kmst_v1_roundtrip\n");
}

static void test_kmtl_replay_roundtrip(const char *null_worker_bin, const char *replay_bin) {
  if (!replay_bin || replay_bin[0] == '\0') return;

  const uint64_t shm_bytes = 64ULL << 20;
  uint8_t *shm_base = NULL;
  int shm_fd = make_temp_shm(shm_bytes, &shm_base);

  char cap_path[] = "/tmp/kido-null-cap-XXXXXX";
  int cap_tmp_fd = mkstemp(cap_path);
  assert(cap_tmp_fd >= 0);
  close(cap_tmp_fd);

  kmtl_core_worker_cfg_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.shm_base = shm_base;
  cfg.shm_size = shm_bytes;
  cfg.shm_fd = shm_fd;
  cfg.host_page_size = 16384u;
  cfg.capture_path = cap_path;
  kmtl_worker_quotas_init_defaults(&cfg.quotas);

  kmtl_core_worker_t w;
  assert(kmtl_core_worker_init(&w, &cfg, kmtl_null_backend_ops()));

  struct kmtl_req_hdr req = make_req(KMTL_OP_GET_DEVICE_INFO, 0u, 0ULL, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 1024u, -1, NULL, NULL).status == KMTL_OK);

  req = make_req(KMTL_OP_CLIENT_OPEN, 1u, 0ULL, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);

  req = make_req(KMTL_OP_GET_COMPLETION_PAGE, 1u, 0ULL, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);

  req = make_req(KMTL_OP_CREATE_BUFFER, 1u, 0ULL, 4096ULL,
                 (uint64_t)KMTL_STORAGE_MODE_SHARED << KMTL_RESOURCE_STORAGE_MODE_SHIFT);
  struct kmtl_resp_hdr resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK);
  uint64_t h_shared = resp.handle;
  uint64_t shared_off = resp.arg0;
  memset(shm_base + shared_off, 0x77u, 256u);

  req = make_req(KMTL_OP_CREATE_BUFFER, 1u, 0ULL, 4096ULL,
                 (uint64_t)KMTL_STORAGE_MODE_PRIVATE << KMTL_RESOURCE_STORAGE_MODE_SHIFT);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK);
  uint64_t h_priv = resp.handle;

  const char *msl = "kernel void k(device uint *a [[buffer(0)]]) { a[0] = 7; }";
  req = make_req(KMTL_OP_CREATE_LIBRARY_SOURCE, 1u, 0ULL, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, msl, (uint32_t)strlen(msl), 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK);
  uint64_t h_lib = resp.handle;

  uint8_t fn_buf[32] = {0};
  struct kmtl_function_req freq = {.name_len = 1u, .num_constants = 0u};
  memcpy(fn_buf, &freq, sizeof(freq));
  fn_buf[sizeof(freq)] = 'k';
  req = make_req(KMTL_OP_CREATE_FUNCTION, 1u, h_lib, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, fn_buf, (uint32_t)(sizeof(freq) + 1u), 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK);
  uint64_t h_fn = resp.handle;

  req = make_req(KMTL_OP_CREATE_COMPUTE_PIPELINE, 1u, h_fn, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK);
  uint64_t h_pso = resp.handle;

  req = make_req(KMTL_OP_CREATE_QUEUE, 1u, 0ULL, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK);
  uint64_t h_queue = resp.handle;

  uint8_t cmd_buf[512];
  size_t cpos = 0u;
  struct kmtl_cmd_hdr begin_blit = {.op = KMTL_CMD_BEGIN_BLIT, .size = sizeof(struct kmtl_cmd_hdr)};
  struct kmtl_cmd_blit_copy copy = {
      .hdr = {.op = KMTL_CMD_BLIT_COPY_BUFFER, .size = sizeof(struct kmtl_cmd_blit_copy)},
      .src_handle = h_shared, .src_offset = 0ULL, .dst_handle = h_priv, .dst_offset = 0ULL, .size = 256ULL,
  };
  struct kmtl_cmd_hdr end_enc = {.op = KMTL_CMD_END_ENCODER, .size = sizeof(struct kmtl_cmd_hdr)};
  struct kmtl_cmd_hdr begin_comp = {.op = KMTL_CMD_BEGIN_COMPUTE, .size = sizeof(struct kmtl_cmd_hdr)};
  struct kmtl_cmd_set_pipeline set_pso = {
      .hdr = {.op = KMTL_CMD_SET_PIPELINE, .size = sizeof(struct kmtl_cmd_set_pipeline)},
      .pso_handle = h_pso,
  };
  struct kmtl_cmd_set_buffer set_buf = {
      .hdr = {.op = KMTL_CMD_SET_BUFFER, .size = sizeof(struct kmtl_cmd_set_buffer)},
      .index = 0u, .buf_handle = h_priv, .offset = 0ULL,
  };
  struct kmtl_cmd_dispatch disp = {
      .hdr = {.op = KMTL_CMD_DISPATCH_THREADGROUPS, .size = sizeof(struct kmtl_cmd_dispatch)},
      .gx = 8ULL, .gy = 1ULL, .gz = 1ULL, .tx = 32ULL, .ty = 1ULL, .tz = 1ULL,
  };
  append_cmd(cmd_buf, &cpos, sizeof(cmd_buf), &begin_blit, sizeof(begin_blit));
  append_cmd(cmd_buf, &cpos, sizeof(cmd_buf), &copy, sizeof(copy));
  append_cmd(cmd_buf, &cpos, sizeof(cmd_buf), &end_enc, sizeof(end_enc));
  append_cmd(cmd_buf, &cpos, sizeof(cmd_buf), &begin_comp, sizeof(begin_comp));
  append_cmd(cmd_buf, &cpos, sizeof(cmd_buf), &set_pso, sizeof(set_pso));
  append_cmd(cmd_buf, &cpos, sizeof(cmd_buf), &set_buf, sizeof(set_buf));
  append_cmd(cmd_buf, &cpos, sizeof(cmd_buf), &disp, sizeof(disp));
  append_cmd(cmd_buf, &cpos, sizeof(cmd_buf), &end_enc, sizeof(end_enc));

  req = make_req(KMTL_OP_COMMIT_COMMAND_BUFFER, 1u, h_queue, KMTL_COMMIT_WAIT_COMPLETED, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, cmd_buf, (uint32_t)cpos, 0u, -1, NULL, NULL).status == KMTL_OK);

  req = make_req(KMTL_OP_WAIT_QUEUE, 1u, h_queue, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);

  req = make_req(KMTL_OP_READ_BUFFER, 1u, h_priv, 0ULL, 256ULL);
  uint8_t *ex = NULL;
  size_t ex_len = 0u;
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 256u, -1, &ex, &ex_len);
  assert(resp.status == KMTL_OK && ex_len == 256u && ex[0] == 0x77u && ex[255] == 0x77u);
  free(ex);

  kmtl_core_worker_destroy(&w);
  munmap(shm_base, (size_t)shm_bytes);
  close(shm_fd);

  char cmd[1024];
  int n = snprintf(cmd, sizeof(cmd),
                   "%s --input %s --backend null --iterations 5 --warmup 1 --verify-status --json",
                   replay_bin, cap_path);
  assert(n > 0 && (size_t)n < sizeof(cmd));
  int rc = system(cmd);
  assert(WIFEXITED(rc) && WEXITSTATUS(rc) == 0);

  if (null_worker_bin && null_worker_bin[0] != '\0') {
    n = snprintf(cmd, sizeof(cmd), "%s --probe", null_worker_bin);
    assert(n > 0 && (size_t)n < sizeof(cmd));
    rc = system(cmd);
    assert(WIFEXITED(rc) && WEXITSTATUS(rc) == 0);

    n = snprintf(cmd, sizeof(cmd),
                 "%s --input %s --backend worker --worker %s --iterations 3 --verify-status",
                 replay_bin, cap_path, null_worker_bin);
    assert(n > 0 && (size_t)n < sizeof(cmd));
    rc = system(cmd);
    assert(WIFEXITED(rc) && WEXITSTATUS(rc) == 0);
  }

  (void)unlink(cap_path);
  printf("[PASS] test_kmtl_replay_null_and_external_worker\n");
}

static void build_minimal_kmst_blob(kmst_buf_t *out, uint32_t extra_sec_type,
                                    uint32_t extra_sec_count, const void *extra_data,
                                    size_t extra_len) {
  kmst_buf_init(out);
  kmst_buf_t secs;
  kmst_buf_init(&secs);
  uint32_t sc = 0u;
  kmst_buf_t s;
  kmst_buf_init(&s);
  if (extra_len > 0u) assert(kmst_w_bytes(&s, extra_data, extra_len));
  assert(kmst_append_sec(&secs, extra_sec_type, extra_sec_count, &s, &sc));
  kmst_buf_free(&s);

  kmst_header_t hdr;
  memset(&hdr, 0, sizeof(hdr));
  hdr.magic = KMST_MAGIC;
  hdr.version = KMST_VERSION;
  hdr.host_page_size = 16384u;
  hdr.shm_limit_bytes = 64ULL << 20;
  hdr.next_handle = 100ULL;
  hdr.section_count = sc;
  assert(kmst_w_bytes(out, &hdr, sizeof(hdr)));
  assert(kmst_w_bytes(out, secs.data, secs.len));
  kmst_buf_free(&secs);
}

static void test_kmst_edge_cases_and_cmd_validation(void) {
  const uint64_t shm_bytes = 64ULL << 20;
  uint8_t *shm_base = NULL;
  int shm_fd = make_temp_shm(shm_bytes, &shm_base);

  kmtl_core_worker_cfg_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.shm_base = shm_base;
  cfg.shm_size = shm_bytes;
  cfg.shm_fd = shm_fd;
  cfg.host_page_size = 16384u;
  cfg.capture_path = "";
  kmtl_worker_quotas_init_defaults(&cfg.quotas);
  cfg.quotas.max_buffers_per_client = 64u;
  cfg.quotas.max_queues_per_client = 32u;

  kmtl_core_worker_t w;
  assert(kmtl_core_worker_init(&w, &cfg, kmtl_null_backend_ops()));

  /* 1. O(N) bulk restore test (>40 buffers + 24 queues), released-MTLFunction PSO survival,
   *    and destroyed-exporter IOSurface alias survival. */
  struct kmtl_req_hdr req = make_req(KMTL_OP_CLIENT_OPEN, 1u, 0ULL, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);
  req = make_req(KMTL_OP_CLIENT_OPEN, 2u, 0ULL, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);
  req = make_req(KMTL_OP_GET_COMPLETION_PAGE, 1u, 0ULL, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);

  uint64_t bulk_bufs[44];
  for (size_t i = 0u; i < 44u; i++) {
    req = make_req(KMTL_OP_CREATE_BUFFER, 1u, 0ULL, 4096ULL,
                   (uint64_t)KMTL_STORAGE_MODE_PRIVATE << KMTL_RESOURCE_STORAGE_MODE_SHIFT);
    struct kmtl_resp_hdr r = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL);
    assert(r.status == KMTL_OK);
    bulk_bufs[i] = r.handle;
    uint8_t tag[8];
    memset(tag, (int)(0x10u + i), sizeof(tag));
    req = make_req(KMTL_OP_WRITE_BUFFER, 1u, bulk_bufs[i], 0ULL, sizeof(tag));
    assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, tag, sizeof(tag), 0u, -1, NULL, NULL).status ==
           KMTL_OK);
  }
  uint64_t bulk_queues[24];
  for (size_t i = 0u; i < 24u; i++) {
    req = make_req(KMTL_OP_CREATE_QUEUE, 1u, 0ULL, 0ULL, 0ULL);
    struct kmtl_resp_hdr r = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL);
    assert(r.status == KMTL_OK && r.arg0 == (uint64_t)(i + 1u));
    bulk_queues[i] = r.handle;
  }

  /* Released MTLFunction after PSO creation. */
  const char *msl = "kernel void k(device uint *a [[buffer(0)]]) { a[0] = 9; }";
  req = make_req(KMTL_OP_CREATE_LIBRARY_SOURCE, 1u, 0ULL, 0ULL, 0ULL);
  struct kmtl_resp_hdr resp =
      call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, msl, (uint32_t)strlen(msl), 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK);
  uint64_t h_lib = resp.handle;

  uint8_t fn_buf[32] = {0};
  struct kmtl_function_req freq = {.name_len = 1u, .num_constants = 0u};
  memcpy(fn_buf, &freq, sizeof(freq));
  fn_buf[sizeof(freq)] = 'k';
  req = make_req(KMTL_OP_CREATE_FUNCTION, 1u, h_lib, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, fn_buf, (uint32_t)(sizeof(freq) + 1u), 0u, -1,
                  NULL, NULL);
  assert(resp.status == KMTL_OK);
  uint64_t h_fn = resp.handle;

  req = make_req(KMTL_OP_CREATE_COMPUTE_PIPELINE, 1u, h_fn, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK);
  uint64_t h_cpso = resp.handle;

  struct kmtl_render_pipeline_desc rpd;
  memset(&rpd, 0, sizeof(rpd));
  rpd.vertex_fn_handle = h_fn;
  rpd.fragment_fn_handle = h_fn;
  rpd.raster_sample_count = 1u;
  rpd.color_attachments[0].pixel_format = 80u;
  req = make_req(KMTL_OP_CREATE_RENDER_PIPELINE, 1u, 0ULL, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &rpd, (uint32_t)sizeof(rpd), 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK);
  uint64_t h_rpso = resp.handle;

  /* Destroy BOTH the MTLFunction AND MTLLibrary handles while both PSOs remain live! */
  req = make_req(KMTL_OP_DESTROY_FUNCTION, 1u, h_fn, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);
  req = make_req(KMTL_OP_DESTROY_LIBRARY, 1u, h_lib, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);

  /* Destroyed IOSurface exporter while imported alias in client 2 remains live! */
  struct kmtl_texture_desc td;
  memset(&td, 0, sizeof(td));
  td.texture_type = 2u;
  td.pixel_format = 80u;
  td.width = 4u;
  td.height = 4u;
  td.depth = 1u;
  td.mipmap_level_count = 1u;
  td.sample_count = 1u;
  td.array_length = 1u;
  req = make_req(KMTL_OP_CREATE_TEXTURE, 1u, 0ULL, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &td, (uint32_t)sizeof(td), 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK);
  uint64_t h_tex_c1 = resp.handle;

  uint8_t tx_upload[sizeof(struct kmtl_tex_region_req) + 64u];
  struct kmtl_tex_region_req tr;
  memset(&tr, 0, sizeof(tr));
  tr.width = 4u;
  tr.height = 4u;
  tr.depth = 1u;
  tr.bytes_per_row = 16u;
  tr.bytes_per_image = 64u;
  tr.data_len = 64u;
  memcpy(tx_upload, &tr, sizeof(tr));
  for (size_t i = 0u; i < 64u; i++) tx_upload[sizeof(tr) + i] = (uint8_t)(0xC0u ^ i);
  req = make_req(KMTL_OP_TEXTURE_REPLACE_REGION, 1u, h_tex_c1, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, tx_upload, (uint32_t)sizeof(tx_upload), 0u, -1,
                  NULL, NULL).status == KMTL_OK);

  uint8_t *ex = NULL;
  size_t ex_len = 0u;
  req = make_req(KMTL_OP_EXPORT_IOSURFACE, 1u, h_tex_c1, 0ULL, 16ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 256u, -1, &ex, &ex_len);
  assert(resp.status == KMTL_OK && ex_len == sizeof(struct kmtl_iosurface_info));
  struct kmtl_iosurface_info ios_info;
  memcpy(&ios_info, ex, sizeof(ios_info));
  free(ex);

  struct kmtl_iosurface_import_req imp;
  memset(&imp, 0, sizeof(imp));
  memcpy(imp.token, ios_info.token, KMTL_IOSURFACE_TOKEN_LEN);
  req = make_req(KMTL_OP_IMPORT_IOSURFACE, 2u, 0ULL, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &imp, (uint32_t)sizeof(imp), 256u, -1, &ex, &ex_len);
  assert(resp.status == KMTL_OK);
  uint64_t h_tex_c2 = resp.handle;
  free(ex);

  /* Client 1 destroys its exporter texture handle before checkpoint! */
  req = make_req(KMTL_OP_DESTROY_TEXTURE, 1u, h_tex_c1, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);

  /* Save -> Reset -> Restore and verify all 44 buffers, 24 queues, PSOs, and alias pixels. */
  req = make_req(0u, 0u, 0ULL, 0ULL, (1ULL << 32) | 2ULL);
  uint8_t *blob = NULL;
  size_t blob_len = 0u;
  resp = call_rpc(&w, KMTL_FRAME_CHECKPOINT, &req, NULL, 0u, 2u * 1024u * 1024u, -1,
                  &blob, &blob_len);
  assert(resp.status == KMTL_OK && blob_len > sizeof(kmst_header_t));

  req = make_req(0u, 0u, 0ULL, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_VMM_RESET, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);

  char err[256] = {0};
  assert(kmtl_core_kmst_restore(&w, 0u, blob, blob_len, err, sizeof(err)));
  free(blob);

  for (size_t i = 0u; i < 44u; i++) {
    req = make_req(KMTL_OP_READ_BUFFER, 1u, bulk_bufs[i], 0ULL, 8ULL);
    resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 8u, -1, &ex, &ex_len);
    assert(resp.status == KMTL_OK && ex_len == 8u && ex[0] == (uint8_t)(0x10u + i));
    free(ex);
  }
  assert(kmtl_core_find_pipeline(&w, h_cpso, 1u) != NULL);
  assert(kmtl_core_find_rpso(&w, h_rpso, 1u) != NULL);

  req = make_req(KMTL_OP_TEXTURE_GET_BYTES, 2u, h_tex_c2, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &tr, (uint32_t)sizeof(tr), 64u, -1, &ex, &ex_len);
  assert(resp.status == KMTL_OK && ex_len == 64u &&
         memcmp(ex, tx_upload + sizeof(tr), 64u) == 0);
  free(ex);

  /* Imported IOSurface alias works directly inside GPU blit command buffers even after exporter destroy! */
  req = make_req(KMTL_OP_CREATE_QUEUE, 2u, 0ULL, 0ULL, 0ULL);
  uint64_t h_q_c2 = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).handle;
  req = make_req(KMTL_OP_CREATE_TEXTURE, 2u, 0ULL, 0ULL, 0ULL);
  uint64_t h_dst_c2 = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &td, (uint32_t)sizeof(td), 0u, -1, NULL, NULL).handle;
  uint8_t alias_cmd[256];
  size_t apos = 0u;
  struct kmtl_cmd_hdr ab = {.op = KMTL_CMD_BEGIN_BLIT, .size = sizeof(ab)};
  struct kmtl_cmd_blit_tex_tex ac = {
      .hdr = {.op = KMTL_CMD_BLIT_COPY_TEXTURE_TO_TEXTURE, .size = sizeof(ac)},
      .src_handle = h_tex_c2, .dst_handle = h_dst_c2, .w = 4u, .h = 4u, .d = 1u,
  };
  struct kmtl_cmd_hdr ae = {.op = KMTL_CMD_END_ENCODER, .size = sizeof(ae)};
  append_cmd(alias_cmd, &apos, sizeof(alias_cmd), &ab, sizeof(ab));
  append_cmd(alias_cmd, &apos, sizeof(alias_cmd), &ac, sizeof(ac));
  append_cmd(alias_cmd, &apos, sizeof(alias_cmd), &ae, sizeof(ae));
  req = make_req(KMTL_OP_COMMIT_COMMAND_BUFFER, 2u, h_q_c2, KMTL_COMMIT_WAIT_COMPLETED, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, alias_cmd, (uint32_t)apos, 0u, -1, NULL, NULL).status == KMTL_OK);
  req = make_req(KMTL_OP_TEXTURE_GET_BYTES, 2u, h_dst_c2, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &tr, (uint32_t)sizeof(tr), 64u, -1, &ex, &ex_len);
  assert(resp.status == KMTL_OK && ex_len == 64u && memcmp(ex, tx_upload + sizeof(tr), 64u) == 0);
  free(ex);

  /* 2. Command validator edge cases: SET_VERTEX_BUFFER_OFFSET, invalid resolve/stencil,
   *    and indirect draw buffer validation + hazard tracking. */
  uint8_t bad_cmd[512];
  size_t pos = 0u;
  struct kmtl_cmd_begin_render_pass brp;
  memset(&brp, 0, sizeof(brp));
  brp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
  brp.hdr.size = sizeof(brp) + sizeof(struct kmtl_rp_color_attach);
  brp.color_count = 1u;
  brp.rt_width = 4u;
  brp.rt_height = 4u;
  struct kmtl_rp_color_attach ca;
  memset(&ca, 0, sizeof(ca));
  ca.tex_handle = h_tex_c2;
  ca.resolve_tex_handle = 0x99999ULL; /* invalid resolve texture */
  struct kmtl_cmd_hdr end_enc = {.op = KMTL_CMD_END_ENCODER, .size = sizeof(struct kmtl_cmd_hdr)};
  append_cmd(bad_cmd, &pos, sizeof(bad_cmd), &brp, sizeof(brp));
  append_cmd(bad_cmd, &pos, sizeof(bad_cmd), &ca, sizeof(ca));
  append_cmd(bad_cmd, &pos, sizeof(bad_cmd), &end_enc, sizeof(end_enc));
  req = make_req(KMTL_OP_COMMIT_COMMAND_BUFFER, 1u, bulk_queues[0], 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, bad_cmd, (uint32_t)pos, 0u, -1, NULL, NULL).status !=
         KMTL_OK);

  /* Unbound SET_VERTEX_BUFFER_OFFSET and OOB offset must fail. */
  req = make_req(KMTL_OP_CREATE_TEXTURE, 1u, 0ULL, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &td, (uint32_t)sizeof(td), 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK);
  uint64_t h_rt_c1 = resp.handle;

  pos = 0u;
  memset(&ca, 0, sizeof(ca));
  ca.tex_handle = h_rt_c1;
  struct kmtl_cmd_set_buffer_offset sbo = {
      .hdr = {.op = KMTL_CMD_SET_VERTEX_BUFFER_OFFSET, .size = sizeof(sbo)},
      .index = 0u,
      .offset = 16ULL,
  };
  append_cmd(bad_cmd, &pos, sizeof(bad_cmd), &brp, sizeof(brp));
  append_cmd(bad_cmd, &pos, sizeof(bad_cmd), &ca, sizeof(ca));
  append_cmd(bad_cmd, &pos, sizeof(bad_cmd), &sbo, sizeof(sbo));
  append_cmd(bad_cmd, &pos, sizeof(bad_cmd), &end_enc, sizeof(end_enc));
  req = make_req(KMTL_OP_COMMIT_COMMAND_BUFFER, 1u, bulk_queues[0], 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, bad_cmd, (uint32_t)pos, 0u, -1, NULL, NULL).status ==
         KMTL_ERR_INVAL);

  /* Indirect draw with unknown buffer fails; with valid buffer succeeds. */
  pos = 0u;
  struct kmtl_cmd_set_pipeline set_rpso = {
      .hdr = {.op = KMTL_CMD_SET_RENDER_PIPELINE, .size = sizeof(set_rpso)},
      .pso_handle = h_rpso,
  };
  struct kmtl_cmd_draw_indirect dind = {
      .hdr = {.op = KMTL_CMD_DRAW_PRIMITIVES_INDIRECT, .size = sizeof(dind)},
      .primitive_type = 3u,
      .buf_handle = 0x77777ULL,
      .buf_offset = 0ULL,
  };
  append_cmd(bad_cmd, &pos, sizeof(bad_cmd), &brp, sizeof(brp));
  append_cmd(bad_cmd, &pos, sizeof(bad_cmd), &ca, sizeof(ca));
  append_cmd(bad_cmd, &pos, sizeof(bad_cmd), &set_rpso, sizeof(set_rpso));
  append_cmd(bad_cmd, &pos, sizeof(bad_cmd), &dind, sizeof(dind));
  append_cmd(bad_cmd, &pos, sizeof(bad_cmd), &end_enc, sizeof(end_enc));
  req = make_req(KMTL_OP_COMMIT_COMMAND_BUFFER, 1u, bulk_queues[0], 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, bad_cmd, (uint32_t)pos, 0u, -1, NULL, NULL).status ==
         KMTL_ERR_INVALID_HANDLE);

  pos = 0u;
  dind.buf_handle = bulk_bufs[0];
  append_cmd(bad_cmd, &pos, sizeof(bad_cmd), &brp, sizeof(brp));
  append_cmd(bad_cmd, &pos, sizeof(bad_cmd), &ca, sizeof(ca));
  append_cmd(bad_cmd, &pos, sizeof(bad_cmd), &set_rpso, sizeof(set_rpso));
  append_cmd(bad_cmd, &pos, sizeof(bad_cmd), &dind, sizeof(dind));
  append_cmd(bad_cmd, &pos, sizeof(bad_cmd), &end_enc, sizeof(end_enc));
  req = make_req(KMTL_OP_COMMIT_COMMAND_BUFFER, 1u, bulk_queues[0], KMTL_COMMIT_WAIT_COMPLETED, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, bad_cmd, (uint32_t)pos, 0u, -1, NULL, NULL).status ==
         KMTL_OK);

  /* 3. Fail-closed malformed/unsupported KMST blobs. */
  kmst_buf_t crafted;
  /* Non-empty KMST_SEC_SURFACES must fail closed. */
  uint64_t dummy = 1ULL;
  build_minimal_kmst_blob(&crafted, KMST_SEC_SURFACES, 1u, &dummy, sizeof(dummy));
  assert(!kmtl_core_kmst_restore(&w, 0u, crafted.data, crafted.len, err, sizeof(err)));
  kmst_buf_free(&crafted);

  /* Non-empty KMST_SEC_EVENTS must fail closed. */
  build_minimal_kmst_blob(&crafted, KMST_SEC_EVENTS, 1u, &dummy, sizeof(dummy));
  assert(!kmtl_core_kmst_restore(&w, 0u, crafted.data, crafted.len, err, sizeof(err)));
  kmst_buf_free(&crafted);

  /* Active KMST_SEC_DISPLAY (has_disp = 1) must fail closed. */
  uint32_t active_disp = 1u;
  build_minimal_kmst_blob(&crafted, KMST_SEC_DISPLAY, 1u, &active_disp, sizeof(active_disp));
  assert(!kmtl_core_kmst_restore(&w, 0u, crafted.data, crafted.len, err, sizeof(err)));
  kmst_buf_free(&crafted);

  /* Crafted OOB completion page slot count (comp_sc = 128 > KMTL_MAX_COMPLETION_SLOTS) fails closed. */
  kmst_buf_t bad_cl;
  kmst_buf_init(&bad_cl);
  uint32_t dummy_gen[KMTL_MAX_COMPLETION_SLOTS] = {0};
  assert(kmst_w_u32(&bad_cl, 1u) && kmst_w_u32(&bad_cl, 0u) && kmst_w_u32(&bad_cl, 1u) &&
         kmst_w_u32(&bad_cl, 8u) && kmst_w_u64(&bad_cl, 0ULL) &&
         kmst_w_u64(&bad_cl, 0ULL) && kmst_w_u64(&bad_cl, 16384ULL) &&
         kmst_w_u32(&bad_cl, 128u) && kmst_w_u64(&bad_cl, 0ULL) &&
         kmst_w_bytes(&bad_cl, dummy_gen, sizeof(dummy_gen)));
  build_minimal_kmst_blob(&crafted, KMST_SEC_CLIENTS, 1u, bad_cl.data, bad_cl.len);
  assert(!kmtl_core_kmst_restore(&w, 0u, crafted.data, crafted.len, err, sizeof(err)));
  kmst_buf_free(&crafted);
  kmst_buf_free(&bad_cl);

  /* Removed client (cflags bit 0 = 1) is cleanly skipped on restore, while active client restores. */
  kmst_buf_t mix_cl;
  kmst_buf_init(&mix_cl);
  /* Client 10: removed (cflags=1), Client 20: active slot 1 (cflags=2), Client 30: active slot 0 (cflags=2). */
  assert(kmst_w_u32(&mix_cl, 10u) && kmst_w_u32(&mix_cl, 0u) && kmst_w_u32(&mix_cl, 1u) &&
         kmst_w_u32(&mix_cl, 1u) && kmst_w_u64(&mix_cl, 0ULL));
  assert(kmst_w_u32(&mix_cl, 20u) && kmst_w_u32(&mix_cl, 1u) && kmst_w_u32(&mix_cl, 1u) &&
         kmst_w_u32(&mix_cl, 2u) && kmst_w_u64(&mix_cl, 0ULL));
  assert(kmst_w_u32(&mix_cl, 30u) && kmst_w_u32(&mix_cl, 0u) && kmst_w_u32(&mix_cl, 1u) &&
         kmst_w_u32(&mix_cl, 2u) && kmst_w_u64(&mix_cl, 0ULL));
  kmst_buf_t multi_secs;
  kmst_buf_init(&multi_secs);
  uint32_t msc = 0u;
  kmst_buf_t slots_sec;
  kmst_buf_init(&slots_sec);
  assert(kmst_append_sec(&multi_secs, KMST_SEC_SLOTS, 0u, &slots_sec, &msc));
  kmst_buf_free(&slots_sec);
  assert(kmst_append_sec(&multi_secs, KMST_SEC_CLIENTS, 3u, &mix_cl, &msc));
  kmst_buf_free(&mix_cl);
  kmst_buf_init(&crafted);
  kmst_header_t mhdr;
  memset(&mhdr, 0, sizeof(mhdr));
  mhdr.magic = KMST_MAGIC;
  mhdr.version = KMST_VERSION;
  mhdr.host_page_size = 16384u;
  mhdr.shm_limit_bytes = shm_bytes;
  mhdr.next_handle = 100ULL;
  mhdr.section_count = msc;
  assert(kmst_w_bytes(&crafted, &mhdr, sizeof(mhdr)));
  assert(kmst_w_bytes(&crafted, multi_secs.data, multi_secs.len));
  kmst_buf_free(&multi_secs);
  assert(kmtl_core_kmst_restore(&w, 0u, crafted.data, crafted.len, err, sizeof(err)));
  assert(kmtl_core_find_client(&w, 10u) == NULL); /* removed */
  assert(kmtl_core_find_client(&w, 20u) == NULL); /* slot 1 filtered out when restoring slot 0 */
  assert(kmtl_core_find_client(&w, 30u) != NULL); /* active slot 0 restored */
  kmst_buf_free(&crafted);

  kmtl_core_worker_destroy(&w);
  munmap(shm_base, (size_t)shm_bytes);
  close(shm_fd);

  printf("[PASS] test_kmst_edge_cases_and_cmd_validation\n");
}

static void test_tex_layout_and_wire_parity(void) {
  const uint64_t shm_bytes = 64ULL << 20;
  uint8_t *shm_base = NULL;
  int shm_fd = make_temp_shm(shm_bytes, &shm_base);

  kmtl_core_worker_cfg_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.shm_base = shm_base;
  cfg.shm_size = shm_bytes;
  cfg.shm_fd = shm_fd;
  cfg.host_page_size = 16384u;
  cfg.capture_path = "";
  kmtl_worker_quotas_init_defaults(&cfg.quotas);

  kmtl_core_worker_t w;
  assert(kmtl_core_worker_init(&w, &cfg, kmtl_null_backend_ops()));

  struct kmtl_req_hdr req = make_req(KMTL_OP_CLIENT_OPEN, 1u, 0ULL, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);

  /* Texture view creation with missing parent fails closed with KMTL_ERR_INVALID_HANDLE. */
  struct kmtl_texture_desc vtd;
  memset(&vtd, 0, sizeof(vtd));
  vtd.texture_type = 2u;
  vtd.pixel_format = 80u;
  vtd.width = 4u;
  vtd.height = 4u;
  vtd.depth = 1u;
  vtd.mipmap_level_count = 1u;
  vtd.sample_count = 1u;
  vtd.array_length = 1u;
  vtd.flags = KMTL_TEX_DESC_FLAG_VIEW;
  req = make_req(KMTL_OP_CREATE_TEXTURE, 1u, 0ULL, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &vtd, (uint32_t)sizeof(vtd), 0u, -1,
                  NULL, NULL).status == KMTL_ERR_INVALID_HANDLE);

  /* Wraparound bytes_per_row rejected + GET_BYTES zero-fills padded rows and tail. */
  vtd.flags = 0u;
  struct kmtl_resp_hdr resp =
      call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &vtd, (uint32_t)sizeof(vtd), 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK);
  uint64_t h_tex = resp.handle;

  uint8_t wrap_in[sizeof(struct kmtl_tex_region_req) + 64u];
  memset(wrap_in, 0xAA, sizeof(wrap_in));
  struct kmtl_tex_region_req wr;
  memset(&wr, 0, sizeof(wr));
  wr.width = 4u;
  wr.height = 2u;
  wr.depth = 1u;
  wr.bytes_per_row = UINT64_MAX - 16ULL + 1ULL; /* wraps bpr*(h-1)+row_bytes to 0 */
  wr.data_len = 64u;
  memcpy(wrap_in, &wr, sizeof(wr));
  req = make_req(KMTL_OP_TEXTURE_REPLACE_REGION, 1u, h_tex, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, wrap_in, (uint32_t)sizeof(wrap_in), 0u, -1,
                  NULL, NULL).status == KMTL_ERR_INVAL);

  /* Padded GET_BYTES must return strictly zeroed padding & trailing bytes. */
  struct kmtl_tex_region_req pad_r;
  memset(&pad_r, 0, sizeof(pad_r));
  pad_r.width = 1u;
  pad_r.height = 2u;
  pad_r.depth = 1u;
  pad_r.bytes_per_row = 32u;
  pad_r.data_len = 128u;
  uint8_t *ex = NULL;
  size_t ex_len = 0u;
  req = make_req(KMTL_OP_TEXTURE_GET_BYTES, 1u, h_tex, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &pad_r, (uint32_t)sizeof(pad_r), 256u, -1,
                  &ex, &ex_len);
  assert(resp.status == KMTL_OK && ex_len == 128u && kmst_is_all_zero(ex, ex_len));
  free(ex);

  /* Cube (6 faces) + Depth32Float_Stencil8 (aspect 1 depth + aspect 2 stencil) KMST roundtrip. */
  struct kmtl_texture_desc ctd;
  memset(&ctd, 0, sizeof(ctd));
  ctd.texture_type = 5u; /* Cube */
  ctd.pixel_format = 80u;
  ctd.width = 4u;
  ctd.height = 4u;
  ctd.depth = 1u;
  ctd.mipmap_level_count = 1u;
  ctd.sample_count = 1u;
  ctd.array_length = 1u;
  req = make_req(KMTL_OP_CREATE_TEXTURE, 1u, 0ULL, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &ctd, (uint32_t)sizeof(ctd), 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK);
  uint64_t h_cube = resp.handle;

  uint8_t face_up[sizeof(struct kmtl_tex_region_req) + 64u];
  struct kmtl_tex_region_req fr;
  memset(&fr, 0, sizeof(fr));
  fr.width = 4u; fr.height = 4u; fr.depth = 1u; fr.slice = 5u;
  fr.bytes_per_row = 16u; fr.bytes_per_image = 64u; fr.data_len = 64u;
  memcpy(face_up, &fr, sizeof(fr));
  memset(face_up + sizeof(fr), 0x5Fu, 64u);
  req = make_req(KMTL_OP_TEXTURE_REPLACE_REGION, 1u, h_cube, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, face_up, (uint32_t)sizeof(face_up), 0u, -1,
                  NULL, NULL).status == KMTL_OK);

  struct kmtl_texture_desc dtd;
  memset(&dtd, 0, sizeof(dtd));
  dtd.texture_type = 2u;
  dtd.pixel_format = 260u; /* Depth32Float_Stencil8 */
  dtd.width = 4u; dtd.height = 4u; dtd.depth = 1u;
  dtd.mipmap_level_count = 1u; dtd.sample_count = 1u; dtd.array_length = 1u;
  req = make_req(KMTL_OP_CREATE_TEXTURE, 1u, 0ULL, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &dtd, (uint32_t)sizeof(dtd), 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK);
  uint64_t h_ds = resp.handle;

  /* Upload depth plane (flags=0 -> aspect 1, 4 bpp) and stencil plane (flags=2 -> aspect 2, 1 bpp). */
  uint8_t depth_up[sizeof(struct kmtl_tex_region_req) + 64u];
  struct kmtl_tex_region_req dr;
  memset(&dr, 0, sizeof(dr));
  dr.width = 4u; dr.height = 4u; dr.depth = 1u;
  dr.bytes_per_row = 16u; dr.bytes_per_image = 64u; dr.data_len = 64u; dr.flags = 0u;
  memcpy(depth_up, &dr, sizeof(dr));
  memset(depth_up + sizeof(dr), 0x3Du, 64u);
  req = make_req(KMTL_OP_TEXTURE_REPLACE_REGION, 1u, h_ds, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, depth_up, (uint32_t)sizeof(depth_up), 0u, -1,
                  NULL, NULL).status == KMTL_OK);

  uint8_t sten_up[sizeof(struct kmtl_tex_region_req) + 16u];
  struct kmtl_tex_region_req sr;
  memset(&sr, 0, sizeof(sr));
  sr.width = 4u; sr.height = 4u; sr.depth = 1u;
  sr.bytes_per_row = 4u; sr.bytes_per_image = 16u; sr.data_len = 16u; sr.flags = 2u;
  memcpy(sten_up, &sr, sizeof(sr));
  memset(sten_up + sizeof(sr), 0x7Eu, 16u);
  req = make_req(KMTL_OP_TEXTURE_REPLACE_REGION, 1u, h_ds, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, sten_up, (uint32_t)sizeof(sten_up), 0u, -1,
                  NULL, NULL).status == KMTL_OK);

  /* DISPATCH_INDIRECT must bump bound compute buffer gpu_write_gen. */
  req = make_req(KMTL_OP_CREATE_BUFFER, 1u, 0ULL, 256ULL,
                 (uint64_t)KMTL_STORAGE_MODE_PRIVATE << KMTL_RESOURCE_STORAGE_MODE_SHIFT);
  uint64_t h_data = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).handle;
  uint64_t h_ind = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).handle;
  /* Multi-function MSL classifier must NOT confuse preceding [[vertex_id]] with kernel k_ok. */
  const char *msl = "vertex float4 vs(uint vid [[vertex_id]]) { return float4(0); }\n"
                    "kernel void f(device uint *a [[buffer(0)]]) { a[0] = 1; }";
  req = make_req(KMTL_OP_CREATE_LIBRARY_SOURCE, 1u, 0ULL, 0ULL, 0ULL);
  uint64_t h_lib = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, msl, (uint32_t)strlen(msl), 0u, -1, NULL, NULL).handle;
  uint8_t fb[32] = {0};
  struct kmtl_function_req fnr = {.name_len = 1u};
  memcpy(fb, &fnr, sizeof(fnr));
  fb[sizeof(fnr)] = 'f';
  req = make_req(KMTL_OP_CREATE_FUNCTION, 1u, h_lib, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, fb, (uint32_t)(sizeof(fnr) + 1u), 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK && resp.arg0 == 3ULL); /* KMTL_FN_TYPE_KERNEL */
  uint64_t h_fn = resp.handle;
  /* Verify function SHA matches vk-worker tag 0x10 || lib_sha || payload. */
  kmtl_core_library_t *lp = kmtl_core_find_library(&w, h_lib, 1u);
  kmtl_core_function_t *fp = kmtl_core_find_function(&w, h_fn, 1u);
  assert(lp && lp->lib_blob && fp);
  uint8_t want_sha[KMST_SHA256_LEN];
  uint32_t tag = 0x10u;
  kmst_sha256_ctx_t sc;
  kmst_sha256_init(&sc);
  kmst_sha256_update(&sc, &tag, sizeof(tag));
  kmst_sha256_update(&sc, lp->lib_blob->sha256, KMST_SHA256_LEN);
  kmst_sha256_update(&sc, fb, sizeof(fnr) + 1u);
  kmst_sha256_final(&sc, want_sha);
  assert(memcmp(fp->sha256, want_sha, KMST_SHA256_LEN) == 0);

  /* CREATE_COMPUTE_PIPELINE honors req->arg0=max_tg cap and rejects > device max_tg. */
  req = make_req(KMTL_OP_CREATE_COMPUTE_PIPELINE, 1u, h_fn, 99999ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status ==
         KMTL_ERR_INVAL);
  req = make_req(KMTL_OP_CREATE_COMPUTE_PIPELINE, 1u, h_fn, 64ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL);
  assert(resp.status == KMTL_OK && (resp.arg0 & 0xFFFFFFFFULL) == 64ULL &&
         (resp.arg0 >> 32) == 32ULL && resp.arg1 == 0ULL);
  uint64_t h_pso = resp.handle;
  req = make_req(KMTL_OP_CREATE_QUEUE, 1u, 0ULL, 0ULL, 0ULL);
  uint64_t h_q = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).handle;
  uint64_t gen_before = kmtl_core_find_buffer(&w, h_data, 1u)->gpu_write_gen;

  uint8_t icmd[256];
  size_t ipos = 0u;
  struct kmtl_cmd_hdr bc = {.op = KMTL_CMD_BEGIN_COMPUTE, .size = sizeof(bc)};
  struct kmtl_cmd_set_pipeline sp = {.hdr = {.op = KMTL_CMD_SET_PIPELINE, .size = sizeof(sp)}, .pso_handle = h_pso};
  struct kmtl_cmd_set_buffer sb = {.hdr = {.op = KMTL_CMD_SET_BUFFER, .size = sizeof(sb)}, .index = 0u, .buf_handle = h_data};
  struct kmtl_cmd_dispatch_indirect di = {.hdr = {.op = KMTL_CMD_DISPATCH_INDIRECT, .size = sizeof(di)}, .buf_handle = h_ind};
  struct kmtl_cmd_hdr ee = {.op = KMTL_CMD_END_ENCODER, .size = sizeof(ee)};
  append_cmd(icmd, &ipos, sizeof(icmd), &bc, sizeof(bc));
  append_cmd(icmd, &ipos, sizeof(icmd), &sp, sizeof(sp));
  append_cmd(icmd, &ipos, sizeof(icmd), &sb, sizeof(sb));
  append_cmd(icmd, &ipos, sizeof(icmd), &di, sizeof(di));
  append_cmd(icmd, &ipos, sizeof(icmd), &ee, sizeof(ee));
  req = make_req(KMTL_OP_COMMIT_COMMAND_BUFFER, 1u, h_q, KMTL_COMMIT_WAIT_COMPLETED, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, icmd, (uint32_t)ipos, 0u, -1, NULL, NULL).status == KMTL_OK);
  assert(kmtl_core_find_buffer(&w, h_data, 1u)->gpu_write_gen > gen_before);

  /* KMST save -> reset -> restore verifies cube face 5 + depth + stencil survive! */
  req = make_req(0u, 0u, 0ULL, 0ULL, (1ULL << 32) | 2ULL);
  uint8_t *blob = NULL;
  size_t blob_len = 0u;
  resp = call_rpc(&w, KMTL_FRAME_CHECKPOINT, &req, NULL, 0u, 1024u * 1024u, -1, &blob, &blob_len);
  assert(resp.status == KMTL_OK);

  req = make_req(0u, 0u, 0ULL, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_VMM_RESET, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);
  char err[256] = {0};
  assert(kmtl_core_kmst_restore(&w, 0u, blob, blob_len, err, sizeof(err)));
  free(blob);

  req = make_req(KMTL_OP_TEXTURE_GET_BYTES, 1u, h_cube, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &fr, (uint32_t)sizeof(fr), 64u, -1, &ex, &ex_len);
  assert(resp.status == KMTL_OK && ex_len == 64u && ex[0] == 0x5Fu && ex[63] == 0x5Fu);
  free(ex);

  req = make_req(KMTL_OP_TEXTURE_GET_BYTES, 1u, h_ds, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &dr, (uint32_t)sizeof(dr), 64u, -1, &ex, &ex_len);
  assert(resp.status == KMTL_OK && ex_len == 64u && ex[0] == 0x3Du && ex[63] == 0x3Du);
  free(ex);

  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &sr, (uint32_t)sizeof(sr), 16u, -1, &ex, &ex_len);
  assert(resp.status == KMTL_OK && ex_len == 16u && ex[0] == 0x7Eu && ex[15] == 0x7Eu);
  free(ex);

  /* Depth32Float_Stencil8 tex-to-tex blit copies BOTH depth and stencil aspects! */
  req = make_req(KMTL_OP_CREATE_TEXTURE, 1u, 0ULL, 0ULL, 0ULL);
  uint64_t h_ds2 = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &dtd, (uint32_t)sizeof(dtd), 0u, -1, NULL, NULL).handle;
  uint8_t dscmd[256];
  size_t dpos = 0u;
  struct kmtl_cmd_hdr dbb = {.op = KMTL_CMD_BEGIN_BLIT, .size = sizeof(dbb)};
  struct kmtl_cmd_blit_tex_tex dbc = {
      .hdr = {.op = KMTL_CMD_BLIT_COPY_TEXTURE_TO_TEXTURE, .size = sizeof(dbc)},
      .src_handle = h_ds, .dst_handle = h_ds2, .w = 4u, .h = 4u, .d = 1u,
  };
  append_cmd(dscmd, &dpos, sizeof(dscmd), &dbb, sizeof(dbb));
  append_cmd(dscmd, &dpos, sizeof(dscmd), &dbc, sizeof(dbc));
  append_cmd(dscmd, &dpos, sizeof(dscmd), &ee, sizeof(ee));
  req = make_req(KMTL_OP_COMMIT_COMMAND_BUFFER, 1u, h_q, KMTL_COMMIT_WAIT_COMPLETED, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, dscmd, (uint32_t)dpos, 0u, -1, NULL, NULL).status == KMTL_OK);
  req = make_req(KMTL_OP_TEXTURE_GET_BYTES, 1u, h_ds2, 0ULL, 0ULL);
  resp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &sr, (uint32_t)sizeof(sr), 16u, -1, &ex, &ex_len);
  assert(resp.status == KMTL_OK && ex_len == 16u && ex[0] == 0x7Eu && ex[15] == 0x7Eu);
  free(ex);

  /* Private buffer aligned_len is a multiple of host_page_size (cross-backend VK parity). */
  kmtl_core_buffer_t *pb = kmtl_core_find_buffer(&w, h_data, 1u);
  assert(pb && (pb->aligned_len % w.host_page_size) == 0ULL);

  /* Restore enforces per-client destination object quotas (e.g. max_queues_per_client). */
  req = make_req(KMTL_OP_CREATE_QUEUE, 1u, 0ULL, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);
  req = make_req(0u, 0u, 0ULL, 0ULL, (1ULL << 32) | 2ULL);
  uint8_t *qblob = NULL;
  size_t qblob_len = 0u;
  assert(call_rpc(&w, KMTL_FRAME_CHECKPOINT, &req, NULL, 0u, 1024u * 1024u, -1,
                  &qblob, &qblob_len).status == KMTL_OK);
  w.quotas.max_queues_per_client = 1u;
  assert(!kmtl_core_kmst_restore(&w, 0u, qblob, qblob_len, err, sizeof(err)));
  free(qblob);

  kmtl_core_worker_destroy(&w);
  munmap(shm_base, (size_t)shm_bytes);
  close(shm_fd);
  printf("[PASS] test_tex_layout_and_wire_parity\n");
}

typedef struct {
  void *inner;
  bool fail_quiesce;
  bool fail_next_submit;
  bool defer_completions;
  kmtl_gpu_completion_t held_comp;
  bool has_held_comp;
} mock_core_ctx_t;

static int32_t mock_open(const kmtl_gpu_open_cfg_t *cfg, void **out_ctx) {
  mock_core_ctx_t *mc = (mock_core_ctx_t *)calloc(1u, sizeof(*mc));
  if (!mc) return KMTL_ERR_NOMEM;
  int32_t rc = kmtl_null_backend_ops()->open(cfg, &mc->inner);
  if (rc != KMTL_OK) { free(mc); return rc; }
  *out_ctx = mc;
  return KMTL_OK;
}
static void mock_close(void *vctx) {
  mock_core_ctx_t *mc = (mock_core_ctx_t *)vctx;
  if (!mc) return;
  kmtl_null_backend_ops()->close(mc->inner);
  free(mc);
}
static uint32_t mock_af(void *v) { return kmtl_null_backend_ops()->artifact_formats(((mock_core_ctx_t *)v)->inner); }
static int32_t mock_bc(void *v, const kmtl_gpu_buf_desc_t *d, void **o) {
  return kmtl_null_backend_ops()->buf_create(((mock_core_ctx_t *)v)->inner, d, o);
}
static void mock_bd(void *v, void *b) { kmtl_null_backend_ops()->buf_destroy(((mock_core_ctx_t *)v)->inner, b); }
static int32_t mock_bs(void *v, void *b, kmtl_gpu_sync_dir_t d, uint64_t o, uint64_t l, void *p) {
  return kmtl_null_backend_ops()->buf_sync(((mock_core_ctx_t *)v)->inner, b, d, o, l, p);
}
static int32_t mock_tc(void *v, const kmtl_gpu_tex_desc_t *d, void **o) {
  return kmtl_null_backend_ops()->tex_create(((mock_core_ctx_t *)v)->inner, d, o);
}
static void mock_td(void *v, void *t) { kmtl_null_backend_ops()->tex_destroy(((mock_core_ctx_t *)v)->inner, t); }
static int32_t mock_tx(void *v, void *t, const kmtl_gpu_tex_xfer_t *x) {
  return kmtl_null_backend_ops()->tex_xfer(((mock_core_ctx_t *)v)->inner, t, x);
}
static int32_t mock_pc(void *v, const kmtl_gpu_pso_desc_t *d, void **o) {
  return kmtl_null_backend_ops()->pso_create(((mock_core_ctx_t *)v)->inner, d, o);
}
static void mock_pd(void *v, void *p) { kmtl_null_backend_ops()->pso_destroy(((mock_core_ctx_t *)v)->inner, p); }
static int32_t mock_submit(void *v, const kmtl_gpu_submit_batch_t *b) {
  mock_core_ctx_t *mc = (mock_core_ctx_t *)v;
  if (mc->fail_next_submit) {
    mc->fail_next_submit = false;
    return KMTL_ERR_GPU;
  }
  int32_t rc = kmtl_null_backend_ops()->submit_cb(mc->inner, b);
  if (rc == KMTL_OK && mc->defer_completions) {
    size_t n = 0u;
    (void)kmtl_null_backend_ops()->poll_completions(mc->inner, &mc->held_comp, 1u, &n);
    mc->has_held_comp = (n == 1u);
  }
  return rc;
}
static int32_t mock_poll(void *v, kmtl_gpu_completion_t *out, size_t maxc, size_t *cnt) {
  mock_core_ctx_t *mc = (mock_core_ctx_t *)v;
  if (mc->defer_completions) { *cnt = 0u; return KMTL_OK; }
  if (mc->has_held_comp && maxc > 0u) {
    out[0] = mc->held_comp;
    mc->has_held_comp = false;
    *cnt = 1u;
    return KMTL_OK;
  }
  return kmtl_null_backend_ops()->poll_completions(mc->inner, out, maxc, cnt);
}
static int32_t mock_exp(void *v, void *r, bool t, int *fd, uint64_t *m, uint32_t *s) {
  return kmtl_null_backend_ops()->export_dmabuf(((mock_core_ctx_t *)v)->inner, r, t, fd, m, s);
}
static int32_t mock_quiesce(void *v, uint64_t ms) {
  mock_core_ctx_t *mc = (mock_core_ctx_t *)v;
  if (mc->fail_quiesce) return KMTL_ERR_GPU;
  mc->defer_completions = false;
  return kmtl_null_backend_ops()->quiesce_drain(mc->inner, ms);
}
static int32_t mock_stats(void *v, kmtl_gpu_stats_t *s) {
  return kmtl_null_backend_ops()->get_stats(((mock_core_ctx_t *)v)->inner, s);
}
static int32_t mock_pso_info(void *v, void *p, kmtl_gpu_pso_info_t *out) {
  (void)v; (void)p;
  out->thread_execution_width = 16u;
  out->max_total_threads_per_threadgroup = 512u;
  out->static_threadgroup_memory_length = 4096u;
  out->reserved = 0u;
  return KMTL_OK;
}

static void test_core_hardening_and_async_contracts(void) {
  const uint64_t shm_bytes = 16ULL << 20;
  uint8_t *shm_base = NULL;
  int shm_fd = make_temp_shm(shm_bytes, &shm_base);

  kmtl_gpu_backend_ops_t mops = *kmtl_null_backend_ops();
  mops.open = mock_open;
  mops.close = mock_close;
  mops.artifact_formats = mock_af;
  mops.buf_create = mock_bc;
  mops.buf_destroy = mock_bd;
  mops.buf_sync = mock_bs;
  mops.tex_create = mock_tc;
  mops.tex_destroy = mock_td;
  mops.tex_xfer = mock_tx;
  mops.pso_create = mock_pc;
  mops.pso_destroy = mock_pd;
  mops.submit_cb = mock_submit;
  mops.poll_completions = mock_poll;
  mops.export_dmabuf = mock_exp;
  mops.quiesce_drain = mock_quiesce;
  mops.get_stats = mock_stats;
  mops.pso_info = mock_pso_info;

  kmtl_core_worker_cfg_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.shm_base = shm_base;
  cfg.shm_size = shm_bytes;
  cfg.shm_fd = shm_fd;
  cfg.host_page_size = 16384u;
  cfg.capture_path = "";
  kmtl_worker_quotas_init_defaults(&cfg.quotas);
  assert(cfg.quotas.max_rpc_bytes == KMTL_MAX_IN_PAYLOAD);
  cfg.quotas.max_lib_source_bytes = 1024u;
  cfg.quotas.max_total_lib_source_bytes = 1500u;
  cfg.quotas.max_total_lib_binary_bytes = 2048u;
  cfg.quotas.max_total_fn_bytes = 256u;

  kmtl_core_worker_t w;
  assert(kmtl_core_worker_init(&w, &cfg, &mops));
  mock_core_ctx_t *mc = (mock_core_ctx_t *)w.backend_ctx;

  struct kmtl_req_hdr req = make_req(KMTL_OP_CLIENT_OPEN, 1u, 0ULL, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);

  /* 1. Per-client library source/binary and function byte quotas. */
  uint8_t big_src[1200];
  memset(big_src, 'a', sizeof(big_src));
  req = make_req(KMTL_OP_CREATE_LIBRARY_SOURCE, 1u, 0ULL, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, big_src, sizeof(big_src), 0u, -1, NULL, NULL)
             .status == KMTL_ERR_NOSPC);
  struct kmtl_resp_hdr r1 = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, big_src, 800u, 0u, -1, NULL, NULL);
  assert(r1.status == KMTL_OK);
  /* Second 800B source exceeds 1500B total source quota. */
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, big_src, 800u, 0u, -1, NULL, NULL).status ==
         KMTL_ERR_NOSPC);
  req = make_req(KMTL_OP_CREATE_LIBRARY_DATA, 1u, 0ULL, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, big_src, 1200u, 0u, -1, NULL, NULL).status ==
         KMTL_OK);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, big_src, 1000u, 0u, -1, NULL, NULL).status ==
         KMTL_ERR_NOSPC);

  /* 2. Custom backend pso_info reported in CREATE_COMPUTE_PIPELINE reply + PSO fn quota. */
  struct {
    struct kmtl_function_req hdr;
    char name[4];
    uint8_t pad[100];
  } freq;
  memset(&freq, 0, sizeof(freq));
  freq.hdr.name_len = 4u;
  memcpy(freq.name, "main", 4u);
  req = make_req(KMTL_OP_CREATE_FUNCTION, 1u, r1.handle, 0ULL, 0ULL);
  struct kmtl_resp_hdr rfn =
      call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &freq, (uint32_t)sizeof(freq), 0u, -1, NULL, NULL);
  assert(rfn.status == KMTL_OK);
  req = make_req(KMTL_OP_CREATE_COMPUTE_PIPELINE, 1u, rfn.handle, 0ULL, 0ULL);
  struct kmtl_resp_hdr rpso =
      call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL);
  assert(rpso.status == KMTL_OK);
  assert((uint32_t)(rpso.arg0 & 0xFFFFFFFFULL) == 512u);
  assert((uint32_t)(rpso.arg0 >> 32) == 16u);
  assert(rpso.arg1 == 4096ULL);
  /* Second PSO copy pushes total fn+PSO payload bytes over 256B cap -> KMTL_ERR_NOSPC. */
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status ==
         KMTL_ERR_NOSPC);

  /* 3. Deduplicated and bounded per-CB hazard set + overlapping same-buffer copy rejection. */
  req = make_req(KMTL_OP_CREATE_BUFFER, 1u, 0ULL, 3ULL << 20, 0ULL);
  struct kmtl_resp_hdr rb0 =
      call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL);
  assert(rb0.status == KMTL_OK);
  req = make_req(KMTL_OP_CREATE_BUFFER, 1u, 0ULL, 65536ULL, 0ULL);
  struct kmtl_resp_hdr rb1 =
      call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL);
  assert(rb1.status == KMTL_OK);

  kmtl_gpu_hazard_set_t hs;
  kmtl_hazard_set_init(&hs);
  for (uint32_t i = 0u; i < 500u; i++) {
    assert(kmtl_hazard_set_add(&hs, rb0.handle, false, (uint64_t)i * 64ULL, 64ULL,
                               KMTL_STAGE_COMPUTE, false));
  }
  assert(hs.count == 1u);
  assert(hs.entries[0].offset == 0ULL && hs.entries[0].length == 500ULL * 64ULL);
  kmtl_hazard_set_free(&hs);

  kmtl_hazard_set_init(&hs);
  for (uint32_t i = 1u; i <= KMTL_CORE_MAX_CB_HAZARDS; i++) {
    assert(kmtl_hazard_set_add(&hs, (uint64_t)i, false, 0ULL, 64ULL, KMTL_STAGE_COMPUTE, true));
  }
  assert(!kmtl_hazard_set_add(&hs, (uint64_t)KMTL_CORE_MAX_CB_HAZARDS + 1u, false, 0ULL, 64ULL,
                              KMTL_STAGE_COMPUTE, true));
  kmtl_hazard_set_free(&hs);

  /* 4. Streaming DIFF_BUFFER across > 2 MiB buffer (exceeds 1 MiB scratch window). */
  memset(shm_base + rb0.arg0, 0, 3u << 20);
  shm_base[rb0.arg0 + (2u << 20) + 123u] = 0x5Au;
  uint64_t zhash = kmtl_zero_chunk_hash64(65536u);
  const uint32_t nchunks = (3u << 20) / 65536u;
  size_t dreq_len = sizeof(struct kmtl_buf_diff_req) + (size_t)nchunks * sizeof(uint64_t);
  uint8_t *dreq_buf = (uint8_t *)malloc(dreq_len);
  assert(dreq_buf != NULL);
  struct kmtl_buf_diff_req dr = {
      .offset = 0ULL, .length = 3ULL << 20, .chunk_bytes = 65536u, .chunk_count = nchunks,
      .known_write_gen = 0ULL,
  };
  memcpy(dreq_buf, &dr, sizeof(dr));
  for (uint32_t ci = 0u; ci < nchunks; ci++) {
    memcpy(dreq_buf + sizeof(dr) + (size_t)ci * sizeof(uint64_t), &zhash, sizeof(zhash));
  }
  uint8_t *bmap = NULL;
  size_t bmap_len = 0u;
  req = make_req(KMTL_OP_DIFF_BUFFER, 1u, rb0.handle, 0ULL, 0ULL);
  struct kmtl_resp_hdr rdiff =
      call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, dreq_buf, (uint32_t)dreq_len, 4096u, -1,
               &bmap, &bmap_len);
  free(dreq_buf);
  assert(rdiff.status == KMTL_OK && rdiff.arg0 == 1ULL && bmap != NULL);
  uint32_t dirty_chunk = (2u << 20) / 65536u;
  assert((bmap[dirty_chunk >> 3] & (1u << (dirty_chunk & 7u))) != 0u);
  free(bmap);

  /* 5. Failed submit_cb does not poison the next good WAIT_COMPLETED commit. */
  req = make_req(KMTL_OP_GET_COMPLETION_PAGE, 1u, 0ULL, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);
  req = make_req(KMTL_OP_CREATE_QUEUE, 1u, 0ULL, 0ULL, 0ULL);
  struct kmtl_resp_hdr rq = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL);
  assert(rq.status == KMTL_OK && rq.arg0 == 1ULL);

  uint8_t cb[128];
  size_t cpos = 0u;
  struct kmtl_cmd_hdr cb_beg = {.op = KMTL_CMD_BEGIN_BLIT, .size = sizeof(cb_beg)};
  struct kmtl_cmd_blit_fill cb_fill = {
      .hdr = {.op = KMTL_CMD_BLIT_FILL_BUFFER, .size = sizeof(cb_fill)},
      .dst_handle = rb1.handle, .offset = 0ULL, .size = 64ULL, .value = 0x33u,
  };
  struct kmtl_cmd_hdr cb_end = {.op = KMTL_CMD_END_ENCODER, .size = sizeof(cb_end)};
  append_cmd(cb, &cpos, sizeof(cb), &cb_beg, sizeof(cb_beg));
  append_cmd(cb, &cpos, sizeof(cb), &cb_fill, sizeof(cb_fill));
  append_cmd(cb, &cpos, sizeof(cb), &cb_end, sizeof(cb_end));

  mc->fail_next_submit = true;
  req = make_req(KMTL_OP_COMMIT_COMMAND_BUFFER, 1u, rq.handle, KMTL_COMMIT_WAIT_COMPLETED, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, cb, (uint32_t)cpos, 0u, -1, NULL, NULL).status ==
         KMTL_ERR_GPU);
  /* Next commit must succeed cleanly with zero stale error. */
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, cb, (uint32_t)cpos, 0u, -1, NULL, NULL).status ==
         KMTL_OK);
  /* Overlapping same-buffer blit copy violates VUID-vkCmdCopyBuffer-pRegions-00117 -> INVAL. */
  uint8_t ov_cb[128];
  size_t ov_pos = 0u;
  struct kmtl_cmd_blit_copy ov_cp = {
      .hdr = {.op = KMTL_CMD_BLIT_COPY_BUFFER, .size = sizeof(ov_cp)},
      .src_handle = rb1.handle, .dst_handle = rb1.handle,
      .src_offset = 0ULL, .dst_offset = 4ULL, .size = 8ULL,
  };
  append_cmd(ov_cb, &ov_pos, sizeof(ov_cb), &cb_beg, sizeof(cb_beg));
  append_cmd(ov_cb, &ov_pos, sizeof(ov_cb), &ov_cp, sizeof(ov_cp));
  append_cmd(ov_cb, &ov_pos, sizeof(ov_cb), &cb_end, sizeof(cb_end));
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, ov_cb, (uint32_t)ov_pos, 0u, -1, NULL, NULL)
             .status == KMTL_ERR_INVAL);

  /* 6. Deferred SHM free pins destroyed shared buffer range until async completion retires. */
  mc->defer_completions = true;
  req = make_req(KMTL_OP_COMMIT_COMMAND_BUFFER, 1u, rq.handle, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, cb, (uint32_t)cpos, 0u, -1, NULL, NULL).status ==
         KMTL_OK);
  assert(w.inflight_count == 1u);
  req = make_req(KMTL_OP_DESTROY_BUFFER, 1u, rb1.handle, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);
  assert(w.deferred_shm_count == 1u);
  mc->defer_completions = false;
  req = make_req(KMTL_OP_WAIT_QUEUE, 1u, rq.handle, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);
  assert(w.inflight_count == 0u && w.deferred_shm_count == 0u);

  /* 7. KMST restore reconciles comp_used_mask from restored queues even if serialized mask = 0. */
  uint8_t *blob = NULL;
  size_t blob_len = 0u;
  req = make_req(0u, 0u, 0ULL, 0ULL, 1ULL << 32);
  assert(call_rpc(&w, KMTL_FRAME_CHECKPOINT, &req, NULL, 0u, 1u << 20, -1, &blob, &blob_len)
             .status == KMTL_OK);
  /* Tamper serialized KMST_SEC_CLIENTS comp_used_mask to 0 to verify queue-driven reconciliation. */
  kmst_header_t thdr;
  kmst_sec_view_t tsecs[KMST_MAX_SECTIONS];
  uint32_t tnsecs = 0u;
  assert(kmst_parse_blob(blob, blob_len, &thdr, tsecs, &tnsecs));
  for (uint32_t si = 0u; si < tnsecs; si++) {
    if (tsecs[si].type == KMST_SEC_CLIENTS && tsecs[si].len >= 24u + 20u + 8u) {
      size_t off = (size_t)(tsecs[si].data - blob) + 24u + 20u;
      memset(blob + off, 0, 8u);
    }
  }
  char err[256] = {0};
  assert(kmtl_core_kmst_restore(&w, 0u, blob, blob_len, err, sizeof(err)));
  /* Destroy library handle while function retains the 800B source blob, checkpoint, and verify
   * restore rejects the blob when max_total_lib_source_bytes is lowered to 512B. */
  req = make_req(KMTL_OP_DESTROY_LIBRARY, 1u, r1.handle, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);
  uint8_t *blob2 = NULL;
  size_t blob2_len = 0u;
  req = make_req(0u, 0u, 0ULL, 0ULL, 1ULL << 32);
  assert(call_rpc(&w, KMTL_FRAME_CHECKPOINT, &req, NULL, 0u, 1u << 20, -1, &blob2, &blob2_len)
             .status == KMTL_OK);
  uint64_t saved_src_cap = w.quotas.max_total_lib_source_bytes;
  w.quotas.max_total_lib_source_bytes = 512u;
  assert(!kmtl_core_kmst_restore(&w, 0u, blob2, blob2_len, err, sizeof(err)));
  w.quotas.max_total_lib_source_bytes = saved_src_cap;
  assert(kmtl_core_kmst_restore(&w, 0u, blob, blob_len, err, sizeof(err)));
  free(blob2);
  /* Dual-source render PSO: two distinct 700B sources exceed per_src=1024B when summed,
   * but each <= 1024B and 1400B <= total=1500B, so restore must succeed cleanly. */
  {
    assert(kmtl_core_kmst_restore(&w, 0u, blob, blob_len, err, sizeof(err)));
    req = make_req(KMTL_OP_DESTROY_PIPELINE, 1u, rpso.handle, 0ULL, 0ULL);
    assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);
    req = make_req(KMTL_OP_DESTROY_FUNCTION, 1u, rfn.handle, 0ULL, 0ULL);
    assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);
    req = make_req(KMTL_OP_DESTROY_LIBRARY, 1u, r1.handle, 0ULL, 0ULL);
    assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);
    uint8_t s1[700], s2[700];
    memset(s1, 'v', sizeof(s1));
    memset(s2, 'f', sizeof(s2));
    req = make_req(KMTL_OP_CREATE_LIBRARY_SOURCE, 1u, 0ULL, 0ULL, 0ULL);
    struct kmtl_resp_hdr vl = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, s1, sizeof(s1), 0u, -1, NULL, NULL);
    struct kmtl_resp_hdr fl = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, s2, sizeof(s2), 0u, -1, NULL, NULL);
    assert(vl.status == KMTL_OK && fl.status == KMTL_OK);
    struct { struct kmtl_function_req hdr; char name[4]; } vf = {.hdr = {.name_len = 4u}, .name = {'v','s','_','0'}};
    struct { struct kmtl_function_req hdr; char name[4]; } ff = {.hdr = {.name_len = 4u}, .name = {'f','s','_','0'}};
    req = make_req(KMTL_OP_CREATE_FUNCTION, 1u, vl.handle, 0ULL, 0ULL);
    struct kmtl_resp_hdr vfh = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &vf, (uint32_t)sizeof(vf), 0u, -1, NULL, NULL);
    req = make_req(KMTL_OP_CREATE_FUNCTION, 1u, fl.handle, 0ULL, 0ULL);
    struct kmtl_resp_hdr ffh = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &ff, (uint32_t)sizeof(ff), 0u, -1, NULL, NULL);
    assert(vfh.status == KMTL_OK && ffh.status == KMTL_OK);
    struct kmtl_render_pipeline_desc rdesc;
    memset(&rdesc, 0, sizeof(rdesc));
    rdesc.vertex_fn_handle = vfh.handle;
    rdesc.fragment_fn_handle = ffh.handle;
    rdesc.raster_sample_count = 1u;
    rdesc.color_attachments[0].pixel_format = 80u;
    req = make_req(KMTL_OP_CREATE_RENDER_PIPELINE, 1u, 0ULL, 0ULL, 0ULL);
    assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &rdesc, (uint32_t)sizeof(rdesc), 0u, -1, NULL, NULL).status == KMTL_OK);
    /* Destroy both libraries & functions so render PSO is sole owner of both fresh source blobs. */
    req = make_req(KMTL_OP_DESTROY_FUNCTION, 1u, vfh.handle, 0ULL, 0ULL);
    assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);
    req = make_req(KMTL_OP_DESTROY_FUNCTION, 1u, ffh.handle, 0ULL, 0ULL);
    assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);
    req = make_req(KMTL_OP_DESTROY_LIBRARY, 1u, vl.handle, 0ULL, 0ULL);
    assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);
    req = make_req(KMTL_OP_DESTROY_LIBRARY, 1u, fl.handle, 0ULL, 0ULL);
    assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);
    uint8_t *rblob = NULL;
    size_t rblob_len = 0u;
    req = make_req(0u, 0u, 0ULL, 0ULL, 1ULL << 32);
    assert(call_rpc(&w, KMTL_FRAME_CHECKPOINT, &req, NULL, 0u, 1u << 20, -1, &rblob, &rblob_len).status == KMTL_OK);
    assert(kmtl_core_kmst_restore(&w, 0u, rblob, rblob_len, err, sizeof(err)));
    /* Lower aggregate cap to 1200B -> 700 + 700 = 1400 > 1200 must reject cleanly. */
    w.quotas.max_total_lib_source_bytes = 1200u;
    assert(!kmtl_core_kmst_restore(&w, 0u, rblob, rblob_len, err, sizeof(err)));
    w.quotas.max_total_lib_source_bytes = saved_src_cap;
    free(rblob);
    assert(kmtl_core_kmst_restore(&w, 0u, blob, blob_len, err, sizeof(err)));
  }
  free(blob);
  kmtl_core_client_t *cl = kmtl_core_find_client(&w, 1u);
  assert(cl != NULL && cl->comp_used_mask == 1ULL);
  req = make_req(KMTL_OP_CREATE_QUEUE, 1u, 0ULL, 0ULL, 0ULL);
  struct kmtl_resp_hdr rq2 = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL);
  assert(rq2.status == KMTL_OK && rq2.arg0 == 2ULL);

  /* 8. Oversized RPC drains cleanly over UDS and returns KMTL_ERR_INVAL without worker exit. */
  int sv[2] = {-1, -1};
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  pid_t cpid = fork();
  assert(cpid >= 0);
  if (cpid == 0) {
    close(sv[0]);
    w.quotas.max_rpc_bytes = 1024u;
    (void)kmtl_core_worker_serve_fd(&w, sv[1]);
    close(sv[1]);
    _exit(0);
  }
  close(sv[1]);
  uint8_t big_rpc[2048];
  memset(big_rpc, 0x42, sizeof(big_rpc));
  struct kmtl_req_hdr oreq = make_req(KMTL_OP_CREATE_LIBRARY_DATA, 1u, 0ULL, 0ULL, 0ULL);
  assert(kmtl_send_req_frame(sv[0], KMTL_FRAME_GUEST_RPC, &oreq, big_rpc, sizeof(big_rpc), 0u, -1));
  struct kmtl_resp_hdr oresp;
  assert(kmtl_recv_resp_frame(sv[0], &oresp, NULL, 0u));
  assert(oresp.status == KMTL_ERR_INVAL);
  /* Worker stays alive and serves subsequent valid RPC cleanly. */
  struct kmtl_req_hdr info_req = make_req(KMTL_OP_GET_DEVICE_INFO, 0u, 0ULL, 0ULL, 0ULL);
  assert(kmtl_send_req_frame(sv[0], KMTL_FRAME_GUEST_RPC, &info_req, NULL, 0u,
                             (uint32_t)sizeof(struct kmtl_device_info), -1));
  uint8_t *info_ex = NULL;
  assert(kmtl_recv_resp_frame(sv[0], &oresp, &info_ex, sizeof(struct kmtl_device_info)));
  assert(oresp.status == KMTL_OK && info_ex != NULL);
  free(info_ex);
  close(sv[0]);
  int wst = 0;
  assert(waitpid(cpid, &wst, 0) == cpid && WIFEXITED(wst) && WEXITSTATUS(wst) == 0);

  /* 9. Unquiesced GPU submit failure pins hazard SHM ranges fail-closed on buffer destroy. */
  req = make_req(KMTL_OP_CREATE_BUFFER, 1u, 0ULL, 65536ULL, 0ULL);
  struct kmtl_resp_hdr rb2 =
      call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL);
  assert(rb2.status == KMTL_OK);
  cpos = 0u;
  cb_fill.dst_handle = rb2.handle;
  append_cmd(cb, &cpos, sizeof(cb), &cb_beg, sizeof(cb_beg));
  append_cmd(cb, &cpos, sizeof(cb), &cb_fill, sizeof(cb_fill));
  append_cmd(cb, &cpos, sizeof(cb), &cb_end, sizeof(cb_end));
  mc->fail_next_submit = true;
  mc->fail_quiesce = true;
  req = make_req(KMTL_OP_COMMIT_COMMAND_BUFFER, 1u, rq.handle, KMTL_COMMIT_WAIT_COMPLETED, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, cb, (uint32_t)cpos, 0u, -1, NULL, NULL).status ==
         KMTL_ERR_GPU);
  req = make_req(KMTL_OP_DESTROY_BUFFER, 1u, rb2.handle, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);
  assert(w.deferred_shm_count >= 1u);

  /* 10. Failed quiesce_drain on VMM_RESET propagates KMTL_ERR_GPU and latches fatal_error. */
  req = make_req(0u, 0u, 0ULL, 0ULL, 0ULL);
  struct kmtl_resp_hdr rrst = call_rpc(&w, KMTL_FRAME_VMM_RESET, &req, NULL, 0u, 0u, -1, NULL, NULL);
  assert(rrst.status == KMTL_ERR_GPU && w.fatal_error);
  mc->fail_quiesce = false;

  kmtl_core_worker_destroy(&w);
  munmap(shm_base, (size_t)shm_bytes);
  close(shm_fd);
  printf("[PASS] test_core_hardening_and_async_contracts\n");
}

static uint32_t g_render_pso_frag_seen = 0u;
static int32_t mock_render_pso_create(void *v,
                                      const kmtl_gpu_pso_desc_t *vtx,
                                      const kmtl_gpu_pso_desc_t *frag,
                                      const void *rpd_wire,
                                      size_t rpd_wire_len,
                                      void **out_pso) {
  (void)rpd_wire;
  (void)rpd_wire_len;
  if (frag && frag->entry_name && strcmp(frag->entry_name, "fs_main") == 0) {
    g_render_pso_frag_seen++;
  }
  return kmtl_null_backend_ops()->pso_create(((mock_core_ctx_t *)v)->inner, vtx, out_pso);
}

static void test_va_views_surfaces_iosurface_and_transactional_kmst(void) {
  const uint64_t shm_bytes = 16ULL << 20;
  uint8_t *shm_base = NULL;
  int shm_fd = make_temp_shm(shm_bytes, &shm_base);

  kmtl_gpu_backend_ops_t mops = *kmtl_null_backend_ops();
  mops.struct_size = (uint32_t)sizeof(mops);
  mops.open = mock_open;
  mops.close = mock_close;
  mops.artifact_formats = mock_af;
  mops.buf_create = mock_bc;
  mops.buf_destroy = mock_bd;
  mops.buf_sync = mock_bs;
  mops.tex_create = mock_tc;
  mops.tex_destroy = mock_td;
  mops.tex_xfer = mock_tx;
  mops.pso_create = mock_pc;
  mops.pso_destroy = mock_pd;
  mops.submit_cb = mock_submit;
  mops.poll_completions = mock_poll;
  mops.export_dmabuf = mock_exp;
  mops.quiesce_drain = mock_quiesce;
  mops.get_stats = mock_stats;
  mops.render_pso_create = mock_render_pso_create;

  kmtl_core_worker_cfg_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.shm_base = shm_base;
  cfg.shm_size = shm_bytes;
  cfg.shm_fd = shm_fd;
  cfg.host_page_size = 16384u;
  cfg.headless_display = true;
  cfg.display_width = 320u;
  cfg.display_height = 240u;
  cfg.capture_path = "";
  kmtl_worker_quotas_init_defaults(&cfg.quotas);
  cfg.quotas.max_buffers_per_client = 2048u;

  kmtl_core_worker_t w;
  assert(kmtl_core_worker_init(&w, &cfg, &mops));

  /* Open client 1 (with KMTL_CLIENT_CAP_GPU_ADDRESS) and client 2. */
  struct kmtl_req_hdr req = make_req(KMTL_OP_CLIENT_OPEN, 1u, KMTL_CLIENT_CAP_GPU_ADDRESS, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);
  req = make_req(KMTL_OP_CLIENT_OPEN, 2u, KMTL_CLIENT_CAP_GPU_ADDRESS, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);

  /* 1. Monotonic non-recycling guest_va + 16B extra response on CREATE_BUFFER. */
  uint8_t *ex = NULL;
  size_t ex_len = 0u;
  req = make_req(KMTL_OP_CREATE_BUFFER, 1u, 0ULL, 100ULL, 0ULL);
  struct kmtl_resp_hdr rb1 = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u,
                                      (uint32_t)sizeof(struct kmtl_gpu_address_resp), -1,
                                      &ex, &ex_len);
  assert(rb1.status == KMTL_OK && ex_len == sizeof(struct kmtl_gpu_address_resp));
  struct kmtl_gpu_address_resp gva1;
  memcpy(&gva1, ex, sizeof(gva1));
  free(ex);
  ex = NULL;
  assert(gva1.guest_va == KMTL_CORE_GUEST_VA_BASE);
  uint32_t sentinel = 0xCAFEBABEu;
  memcpy(shm_base + rb1.arg0, &sentinel, sizeof(sentinel));

  /* Destroy and allocate again: VA must strictly advance by align_up(100,4096)+4096 = 8192. */
  req = make_req(KMTL_OP_CREATE_BUFFER, 1u, 0ULL, 4096ULL, 0ULL);
  struct kmtl_resp_hdr rb2 = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u,
                                      (uint32_t)sizeof(struct kmtl_gpu_address_resp), -1,
                                      &ex, &ex_len);
  assert(rb2.status == KMTL_OK && ex_len == sizeof(struct kmtl_gpu_address_resp));
  struct kmtl_gpu_address_resp gva2;
  memcpy(&gva2, ex, sizeof(gva2));
  free(ex);
  ex = NULL;
  assert(gva2.guest_va == gva1.guest_va + 8192ULL);
  req = make_req(KMTL_OP_DESTROY_BUFFER, 1u, rb2.handle, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);
  req = make_req(KMTL_OP_CREATE_BUFFER, 1u, 0ULL, 64ULL, 0ULL);
  struct kmtl_resp_hdr rb3 = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u,
                                      (uint32_t)sizeof(struct kmtl_gpu_address_resp), -1,
                                      &ex, &ex_len);
  assert(rb3.status == KMTL_OK && ex_len == sizeof(struct kmtl_gpu_address_resp));
  struct kmtl_gpu_address_resp gva3;
  memcpy(&gva3, ex, sizeof(gva3));
  free(ex);
  ex = NULL;
  assert(gva3.guest_va == gva2.guest_va + 8192ULL);

  /* 2. KMTL_CMD_USE_RESOURCE admission + per-encoder cap + fail-closed USE_HEAP. */
  req = make_req(KMTL_OP_CREATE_QUEUE, 1u, 0ULL, 0ULL, 0ULL);
  struct kmtl_resp_hdr rq = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL);
  assert(rq.status == KMTL_OK);
  uint8_t cb_buf[64 * 1024];
  size_t cpos = 0u;
  struct kmtl_cmd_hdr beg = {.op = KMTL_CMD_BEGIN_COMPUTE, .size = sizeof(beg)};
  struct kmtl_cmd_use_resource ures = {
      .hdr = {.op = KMTL_CMD_USE_RESOURCE, .size = sizeof(ures)},
      .handle = rb1.handle,
      .kind = KMTL_RES_KIND_BUFFER,
      .usage = KMTL_RES_USAGE_READ,
      .stages = KMTL_RES_STAGE_COMPUTE,
  };
  struct kmtl_cmd_hdr end = {.op = KMTL_CMD_END_ENCODER, .size = sizeof(end)};
  append_cmd(cb_buf, &cpos, sizeof(cb_buf), &beg, sizeof(beg));
  append_cmd(cb_buf, &cpos, sizeof(cb_buf), &ures, sizeof(ures));
  append_cmd(cb_buf, &cpos, sizeof(cb_buf), &end, sizeof(end));
  req = make_req(KMTL_OP_COMMIT_COMMAND_BUFFER, 1u, rq.handle, KMTL_COMMIT_WAIT_COMPLETED, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, cb_buf, (uint32_t)cpos, 0u, -1, NULL, NULL)
             .status == KMTL_OK);
  /* USE_HEAP must fail closed with KMTL_ERR_UNSUPP. */
  cpos = 0u;
  struct kmtl_cmd_use_resource uheap = ures;
  uheap.hdr.op = KMTL_CMD_USE_HEAP;
  append_cmd(cb_buf, &cpos, sizeof(cb_buf), &beg, sizeof(beg));
  append_cmd(cb_buf, &cpos, sizeof(cb_buf), &uheap, sizeof(uheap));
  append_cmd(cb_buf, &cpos, sizeof(cb_buf), &end, sizeof(end));
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, cb_buf, (uint32_t)cpos, 0u, -1, NULL, NULL)
             .status == KMTL_ERR_UNSUPP);
  /* Exceeding 1024 distinct USE_RESOURCE views in a single encoder fails with KMTL_ERR_NOSPC. */
  uint64_t many_bufs[KMTL_MAX_USE_RESOURCES_PER_ENC + 1u];
  for (uint32_t i = 0u; i < KMTL_MAX_USE_RESOURCES_PER_ENC + 1u; i++) {
    req = make_req(KMTL_OP_CREATE_BUFFER, 1u, 0ULL, 64ULL,
                   ((uint64_t)KMTL_STORAGE_MODE_PRIVATE) << KMTL_RESOURCE_STORAGE_MODE_SHIFT);
    struct kmtl_resp_hdr rmb =
        call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL);
    assert(rmb.status == KMTL_OK);
    many_bufs[i] = rmb.handle;
  }
  cpos = 0u;
  append_cmd(cb_buf, &cpos, sizeof(cb_buf), &beg, sizeof(beg));
  for (uint32_t i = 0u; i < KMTL_MAX_USE_RESOURCES_PER_ENC + 1u; i++) {
    ures.handle = many_bufs[i];
    append_cmd(cb_buf, &cpos, sizeof(cb_buf), &ures, sizeof(ures));
  }
  append_cmd(cb_buf, &cpos, sizeof(cb_buf), &end, sizeof(end));
  req = make_req(KMTL_OP_COMMIT_COMMAND_BUFFER, 1u, rq.handle, KMTL_COMMIT_WAIT_COMPLETED, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, cb_buf, (uint32_t)cpos, 0u, -1, NULL, NULL)
             .status == KMTL_ERR_NOSPC);
  for (uint32_t i = 0u; i < KMTL_MAX_USE_RESOURCES_PER_ENC + 1u; i++) {
    req = make_req(KMTL_OP_DESTROY_BUFFER, 1u, many_bufs[i], 0ULL, 0ULL);
    assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);
  }

  /* 3. IOSurface usage attenuation + texture views (including usage subset enforcement). */
  struct kmtl_texture_desc td;
  memset(&td, 0, sizeof(td));
  td.texture_type = 2u;
  td.pixel_format = 80u;
  td.width = 16u;
  td.height = 16u;
  td.depth = 1u;
  td.mipmap_level_count = 3u;
  td.sample_count = 1u;
  td.array_length = 1u;
  td.usage = 1u; /* ShaderRead ONLY */
  req = make_req(KMTL_OP_CREATE_TEXTURE, 1u, 0ULL, 0ULL, 0ULL);
  struct kmtl_resp_hdr rt =
      call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &td, (uint32_t)sizeof(td), 0u, -1, NULL, NULL);
  assert(rt.status == KMTL_OK);

  /* Valid sub-mip texture view succeeds; usage widening fails with KMTL_ERR_PERM. */
  struct kmtl_texture_desc vtd = td;
  vtd.flags = KMTL_TEX_DESC_FLAG_VIEW;
  vtd.parent_handle = rt.handle;
  vtd.base_level = 1u;
  vtd.level_count = 2u;
  vtd.base_slice = 0u;
  vtd.slice_count = 1u;
  vtd.usage = 4u; /* RenderTarget widening */
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &vtd, (uint32_t)sizeof(vtd), 0u, -1, NULL, NULL)
             .status == KMTL_ERR_PERM);
  vtd.usage = 1u;
  struct kmtl_resp_hdr rv =
      call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &vtd, (uint32_t)sizeof(vtd), 0u, -1, NULL, NULL);
  assert(rv.status == KMTL_OK);

  /* Export IOSurface (usage=1); cross-client import widening to usage=4 fails KMTL_ERR_PERM. */
  req = make_req(KMTL_OP_EXPORT_IOSURFACE, 1u, rt.handle, 0ULL, 0ULL);
  struct kmtl_resp_hdr rexp = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u,
                                       (uint32_t)sizeof(struct kmtl_iosurface_info), -1,
                                       &ex, &ex_len);
  assert(rexp.status == KMTL_OK && ex_len == sizeof(struct kmtl_iosurface_info));
  struct kmtl_iosurface_info is_info;
  memcpy(&is_info, ex, sizeof(is_info));
  free(ex);
  ex = NULL;
  struct kmtl_iosurface_import_req ireq;
  memset(&ireq, 0, sizeof(ireq));
  memcpy(ireq.token, is_info.token, sizeof(ireq.token));
  ireq.usage_override = 4u;
  req = make_req(KMTL_OP_IMPORT_IOSURFACE, 2u, 0ULL, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &ireq, (uint32_t)sizeof(ireq), 0u, -1,
                  NULL, NULL).status == KMTL_ERR_PERM);
  ireq.usage_override = 0u;
  struct kmtl_resp_hdr rimp =
      call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &ireq, (uint32_t)sizeof(ireq), 0u, -1, NULL, NULL);
  assert(rimp.status == KMTL_OK);

  /* Read-only IOSurface alias rejects REPLACE_REGION, write USE_RESOURCE, and render-pass write. */
  uint8_t ro_up[sizeof(struct kmtl_tex_region_req) + 16u];
  memset(ro_up, 0, sizeof(ro_up));
  struct kmtl_tex_region_req ro_tr = {
      .width = 2u, .height = 2u, .depth = 1u,
      .bytes_per_row = 8u, .bytes_per_image = 16u, .data_len = 16u,
  };
  memcpy(ro_up, &ro_tr, sizeof(ro_tr));
  req = make_req(KMTL_OP_TEXTURE_REPLACE_REGION, 2u, rimp.handle, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, ro_up, (uint32_t)sizeof(ro_up), 0u, -1,
                  NULL, NULL).status == KMTL_ERR_PERM);

  req = make_req(KMTL_OP_CREATE_QUEUE, 2u, 0ULL, 0ULL, 0ULL);
  struct kmtl_resp_hdr rq2 =
      call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL);
  assert(rq2.status == KMTL_OK);
  cpos = 0u;
  struct kmtl_cmd_use_resource ures_w = {
      .hdr = {.op = KMTL_CMD_USE_RESOURCE, .size = sizeof(ures_w)},
      .handle = rimp.handle,
      .kind = KMTL_RES_KIND_TEXTURE,
      .usage = KMTL_RES_USAGE_WRITE,
      .stages = KMTL_RES_STAGE_COMPUTE,
  };
  append_cmd(cb_buf, &cpos, sizeof(cb_buf), &beg, sizeof(beg));
  append_cmd(cb_buf, &cpos, sizeof(cb_buf), &ures_w, sizeof(ures_w));
  append_cmd(cb_buf, &cpos, sizeof(cb_buf), &end, sizeof(end));
  req = make_req(KMTL_OP_COMMIT_COMMAND_BUFFER, 2u, rq2.handle, KMTL_COMMIT_WAIT_COMPLETED, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, cb_buf, (uint32_t)cpos, 0u, -1, NULL, NULL)
             .status == KMTL_ERR_PERM);

  cpos = 0u;
  struct kmtl_cmd_begin_render_pass ro_rp;
  memset(&ro_rp, 0, sizeof(ro_rp));
  ro_rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
  ro_rp.hdr.size = sizeof(ro_rp) + sizeof(struct kmtl_rp_color_attach);
  ro_rp.color_count = 1u;
  ro_rp.rt_width = 16u;
  ro_rp.rt_height = 16u;
  struct kmtl_rp_color_attach ro_ca;
  memset(&ro_ca, 0, sizeof(ro_ca));
  ro_ca.tex_handle = rimp.handle;
  append_cmd(cb_buf, &cpos, sizeof(cb_buf), &ro_rp, sizeof(ro_rp));
  append_cmd(cb_buf, &cpos, sizeof(cb_buf), &ro_ca, sizeof(ro_ca));
  append_cmd(cb_buf, &cpos, sizeof(cb_buf), &end, sizeof(end));
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, cb_buf, (uint32_t)cpos, 0u, -1, NULL, NULL)
             .status == KMTL_ERR_PERM);

  /* Cube view with slice_count != 6 must fail validation; valid nested view of rv succeeds. */
  struct kmtl_texture_desc bad_cube_v = td;
  bad_cube_v.flags = KMTL_TEX_DESC_FLAG_VIEW;
  bad_cube_v.parent_handle = rt.handle;
  bad_cube_v.texture_type = 5u; /* Cube */
  bad_cube_v.base_level = 0u;
  bad_cube_v.level_count = 1u;
  bad_cube_v.base_slice = 0u;
  bad_cube_v.slice_count = 1u; /* must be 6 */
  req = make_req(KMTL_OP_CREATE_TEXTURE, 1u, 0ULL, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &bad_cube_v, (uint32_t)sizeof(bad_cube_v),
                  0u, -1, NULL, NULL).status == KMTL_ERR_INVAL);

  struct kmtl_texture_desc nested_v = vtd;
  nested_v.parent_handle = rv.handle;
  nested_v.base_level = 1u; /* relative to rv (abs level 2) */
  nested_v.level_count = 1u;
  nested_v.width = 4u;
  nested_v.height = 4u;
  struct kmtl_resp_hdr rnv =
      call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &nested_v, (uint32_t)sizeof(nested_v), 0u, -1,
               NULL, NULL);
  assert(rnv.status == KMTL_OK);

  /* Render-pass OOB level/slice/area rejected on a writable render target. */
  struct kmtl_texture_desc rt_td = td;
  rt_td.usage = 4u;
  struct kmtl_resp_hdr rrt =
      call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &rt_td, (uint32_t)sizeof(rt_td), 0u, -1, NULL, NULL);
  assert(rrt.status == KMTL_OK);
  cpos = 0u;
  ro_ca.tex_handle = rrt.handle;
  ro_ca.level = 5u; /* OOB: mipmap_level_count == 3 */
  append_cmd(cb_buf, &cpos, sizeof(cb_buf), &ro_rp, sizeof(ro_rp));
  append_cmd(cb_buf, &cpos, sizeof(cb_buf), &ro_ca, sizeof(ro_ca));
  append_cmd(cb_buf, &cpos, sizeof(cb_buf), &end, sizeof(end));
  req = make_req(KMTL_OP_COMMIT_COMMAND_BUFFER, 1u, rq.handle, KMTL_COMMIT_WAIT_COMPLETED, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, cb_buf, (uint32_t)cpos, 0u, -1, NULL, NULL)
             .status == KMTL_ERR_INVAL);

  /* 4. Dual-stage render PSO preserves fragment shader on create AND KMST restore. */
  const char *msl = "vertex float4 vs_main() { return float4(0); } fragment float4 fs_main() { return float4(1); }";
  req = make_req(KMTL_OP_CREATE_LIBRARY_SOURCE, 1u, 0ULL, 0ULL, 0ULL);
  struct kmtl_resp_hdr rlib =
      call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, msl, (uint32_t)strlen(msl), 0u, -1, NULL, NULL);
  assert(rlib.status == KMTL_OK);
  struct { struct kmtl_function_req hdr; char name[8]; } vf;
  struct { struct kmtl_function_req hdr; char name[8]; } ff;
  memset(&vf, 0, sizeof(vf));
  memset(&ff, 0, sizeof(ff));
  vf.hdr.name_len = 7u;
  memcpy(vf.name, "vs_main", 7u);
  ff.hdr.name_len = 7u;
  memcpy(ff.name, "fs_main", 7u);
  req = make_req(KMTL_OP_CREATE_FUNCTION, 1u, rlib.handle, 0ULL, 0ULL);
  struct kmtl_resp_hdr rvf =
      call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &vf, (uint32_t)sizeof(vf), 0u, -1, NULL, NULL);
  struct kmtl_resp_hdr rff =
      call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &ff, (uint32_t)sizeof(ff), 0u, -1, NULL, NULL);
  assert(rvf.status == KMTL_OK && rff.status == KMTL_OK);
  struct kmtl_render_pipeline_desc rpd;
  memset(&rpd, 0, sizeof(rpd));
  rpd.vertex_fn_handle = rvf.handle;
  rpd.fragment_fn_handle = rff.handle;
  rpd.color_attachments[0].pixel_format = 80u;
  g_render_pso_frag_seen = 0u;
  req = make_req(KMTL_OP_CREATE_RENDER_PIPELINE, 1u, 0ULL, 0ULL, 0ULL);
  struct kmtl_resp_hdr rrpso =
      call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &rpd, (uint32_t)sizeof(rpd), 0u, -1, NULL, NULL);
  assert(rrpso.status == KMTL_OK && g_render_pso_frag_seen == 1u);

  /* 5. Display surface (<64px) create/acquire/view-of-drawable + full KMST roundtrip. */
  struct kmtl_surface_desc sd;
  memset(&sd, 0, sizeof(sd));
  sd.width = 32u;
  sd.height = 32u;
  sd.pixel_format = 80u;
  sd.drawable_count = 3u;
  req = make_req(KMTL_OP_CREATE_SURFACE, 1u, 0ULL, 0ULL, 0ULL);
  struct kmtl_resp_hdr rsf = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &sd, (uint32_t)sizeof(sd),
                                      (uint32_t)sizeof(struct kmtl_surface_info), -1, &ex, &ex_len);
  assert(rsf.status == KMTL_OK);
  free(ex);
  ex = NULL;
  req = make_req(KMTL_OP_ACQUIRE_DRAWABLE, 1u, rsf.handle, 0ULL, 0ULL);
  struct kmtl_resp_hdr racq = call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u,
                                       (uint32_t)sizeof(struct kmtl_drawable_info), -1,
                                       &ex, &ex_len);
  assert(racq.status == KMTL_OK && racq.arg0 != 0ULL);
  free(ex);
  ex = NULL;
  /* Destroying a swapchain-owned drawable texture must fail closed with KMTL_ERR_BUSY. */
  req = make_req(KMTL_OP_DESTROY_TEXTURE, 1u, racq.arg0, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status ==
         KMTL_ERR_BUSY);

  struct kmtl_texture_desc dv_td;
  memset(&dv_td, 0, sizeof(dv_td));
  dv_td.texture_type = 2u;
  dv_td.pixel_format = 80u;
  dv_td.width = 32u;
  dv_td.height = 32u;
  dv_td.depth = 1u;
  dv_td.mipmap_level_count = 1u;
  dv_td.sample_count = 1u;
  dv_td.array_length = 1u;
  dv_td.flags = KMTL_TEX_DESC_FLAG_VIEW;
  dv_td.parent_handle = racq.arg0;
  dv_td.level_count = 1u;
  dv_td.slice_count = 1u;
  req = make_req(KMTL_OP_CREATE_TEXTURE, 1u, 0ULL, 0ULL, 0ULL);
  struct kmtl_resp_hdr rdv =
      call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &dv_td, (uint32_t)sizeof(dv_td), 0u, -1, NULL, NULL);
  assert(rdv.status == KMTL_OK);

  kmst_buf_t saved;
  kmst_buf_init(&saved);
  assert(kmtl_core_kmst_save(&w, 0u, 1u, true, 5000ULL, 64ULL << 20, &saved) == KMTL_OK);

  /* 6. Transactional KMST preflight: forged cross-client alias without IOSurface grant fails
   * AND leaves live worker state (rb1 sentinel + surfaces + buffers) 100% untouched! */
  kmst_header_t thdr;
  kmst_sec_view_t tsecs[KMST_MAX_SECTIONS];
  uint32_t tnsecs = 0u;
  assert(kmst_parse_blob(saved.data, saved.len, &thdr, tsecs, &tnsecs));
  kmst_buf_t forged;
  kmst_buf_init(&forged);
  kmst_buf_t fsecs;
  kmst_buf_init(&fsecs);
  uint32_t fsc = 0u;
  for (uint32_t si = 0u; si < tnsecs; si++) {
    if (tsecs[si].type == KMST_SEC_IOSURFACES ||
        tsecs[si].type == KMST_SEC_IOSURF_GRANTS) continue; /* strip IOSurface grant! */
    kmst_buf_t one;
    kmst_buf_init(&one);
    assert(kmst_w_bytes(&one, tsecs[si].data, tsecs[si].len));
    assert(kmst_append_sec(&fsecs, tsecs[si].type, tsecs[si].count, &one, &fsc));
    kmst_buf_free(&one);
  }
  thdr.section_count = fsc;
  assert(kmst_w_bytes(&forged, &thdr, sizeof(thdr)) &&
         kmst_w_bytes(&forged, fsecs.data, fsecs.len));
  kmst_buf_free(&fsecs);

  char err[256] = {0};
  assert(!kmtl_core_kmst_restore(&w, 0u, forged.data, forged.len, err, sizeof(err)));
  assert(strstr(err, "IOSurface grant") != NULL);
  kmst_buf_free(&forged);
  /* Verify live worker state was NOT reset or clobbered! */
  kmtl_core_buffer_t *live_b1 = kmtl_core_find_buffer(&w, rb1.handle, 1u);
  assert(live_b1 != NULL && live_b1->guest_va == gva1.guest_va);
  uint32_t readback = 0u;
  memcpy(&readback, shm_base + live_b1->shm_offset, sizeof(readback));
  assert(readback == sentinel);

  /* 7. Valid restore succeeds and preserves VA, dual-stage fragment shader, views, & surfaces! */
  assert(kmtl_core_kmst_restore(&w, 0u, saved.data, saved.len, err, sizeof(err)));
  assert(g_render_pso_frag_seen == 2u);
  kmtl_core_buffer_t *rst_b1 = kmtl_core_find_buffer(&w, rb1.handle, 1u);
  assert(rst_b1 != NULL && rst_b1->guest_va == gva1.guest_va);
  assert(w.va_next > gva3.guest_va);
  assert(kmtl_core_find_texture(&w, rv.handle, 1u) != NULL);
  assert(kmtl_core_find_texture(&w, rnv.handle, 1u) != NULL);
  assert(kmtl_core_find_texture(&w, rnv.handle, 1u)->abs_base_level == 2u);
  assert(kmtl_core_find_texture(&w, rdv.handle, 1u) != NULL);
  assert(kmtl_surface_find(&w.surfaces, rsf.handle, 1u) != NULL);
  kmst_buf_free(&saved);

  /* 8. Cross-client view created from an imported IOSurface + destroyed original root survives KMST! */
  struct kmtl_texture_desc imp_vtd = td;
  imp_vtd.flags = KMTL_TEX_DESC_FLAG_VIEW;
  imp_vtd.parent_handle = rimp.handle;
  imp_vtd.base_level = 1u;
  imp_vtd.level_count = 1u;
  imp_vtd.base_slice = 0u;
  imp_vtd.slice_count = 1u;
  imp_vtd.usage = 1u;
  req = make_req(KMTL_OP_CREATE_TEXTURE, 2u, 0ULL, 0ULL, 0ULL);
  struct kmtl_resp_hdr rimp_v =
      call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, &imp_vtd, (uint32_t)sizeof(imp_vtd), 0u, -1,
               NULL, NULL);
  assert(rimp_v.status == KMTL_OK);
  /* Destroy original root texture (client 1) while client 2's import & view stay live. */
  req = make_req(KMTL_OP_DESTROY_TEXTURE, 1u, rt.handle, 0ULL, 0ULL);
  assert(call_rpc(&w, KMTL_FRAME_GUEST_RPC, &req, NULL, 0u, 0u, -1, NULL, NULL).status == KMTL_OK);
  kmst_buf_t saved_det;
  kmst_buf_init(&saved_det);
  assert(kmtl_core_kmst_save(&w, 0u, 2u, true, 5000ULL, 64ULL << 20, &saved_det) == KMTL_OK);
  assert(kmtl_core_kmst_restore(&w, 0u, saved_det.data, saved_det.len, err, sizeof(err)));
  assert(kmtl_core_find_texture(&w, rimp.handle, 2u) != NULL);
  assert(kmtl_core_find_texture(&w, rimp_v.handle, 2u) != NULL);
  kmst_buf_free(&saved_det);

  kmtl_core_worker_destroy(&w);
  munmap(shm_base, (size_t)shm_bytes);
  close(shm_fd);
  printf("[PASS] test_va_views_surfaces_iosurface_and_transactional_kmst\n");
}

int main(int argc, char **argv) {
#if defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
  (void)g_kmtl_has_arm64_crc32;
#endif
  const char *null_worker = (argc > 1) ? argv[1] : NULL;
  const char *replay_bin = (argc > 2) ? argv[2] : NULL;
  test_backend_abi_validation();
  test_core_split_modules();
  test_protocol_and_kmst_roundtrip();
  test_kmst_edge_cases_and_cmd_validation();
  test_tex_layout_and_wire_parity();
  test_core_hardening_and_async_contracts();
  test_va_views_surfaces_iosurface_and_transactional_kmst();
  test_kmtl_replay_roundtrip(null_worker, replay_bin);
  printf("null_backend_test: ALL PASSED\n");
  return 0;
}
