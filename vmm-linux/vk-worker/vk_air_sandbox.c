/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * kido-vk-worker AIR2 compiler sandbox client/server protocol built on the
 * shared vk_common_compiler_sandbox and vk_common_compiler_seccomp modules.
 * Maintains a bounded per-client LRU pool of isolated --air-sandbox child
 * processes and a bounded per-sandbox LRU cache of resident binary metallib
 * archives referenced by library ID.
 */
#define _GNU_SOURCE

#include "vk_common_compiler_sandbox.h"
#include "vk_worker_internal.h"

typedef enum {
  AIR_SB_OP_COMPILE_METALLIB = 1u,
  AIR_SB_OP_INSPECT_METALLIB = 2u,
  AIR_SB_OP_INSPECT_MSL = 3u,
  AIR_SB_OP_FIND_METALLIB_FN = 4u,
  AIR_SB_OP_COMPILE_MSL_GLSL = 5u,
  AIR_SB_OP_COMPILE_METALLIB_WGSL = 6u,
  AIR_SB_OP_UNLOAD_METALLIB = 7u,
} air_sb_op_t;

#define AIR_SB_FLAG_GRAPHICS    (1u << 0)
#define AIR_SB_FLAG_TYPED_INDEX (1u << 1)
#define AIR_SB_FLAG_CACHE_LIB   (1u << 2)

#define AIR_SB_RESP_FLAG_LIB_CACHED      (1u << 0)
#define AIR_SB_RESP_FLAG_INDEX_TRUNCATED (1u << 1)

#define AIR_SB_ERR_NONE           0u
#define AIR_SB_ERR_LIB_NOT_CACHED 1u

#define AIR_SB_MAX_MACROS_BYTES (8u * 1024u * 1024u)
#define AIR_SB_MAX_FUNC_CONSTS  256u
#define AIR_SB_MAX_TYPED_INDEX  (4u * 1024u * 1024u)

typedef struct {
  uint32_t op;
  uint32_t flags;
  uint32_t data_len;
  uint32_t name_len;
  uint32_t num_macros;
  uint32_t macros_len;
  uint32_t num_fc;
  uint32_t fc_len;
  uint32_t max_out_len;
  uint32_t timeout_ms;
  uint64_t lib_id;
  air2_target_caps_t caps;
} air_sb_req_t;

typedef struct {
  int32_t ok;
  uint32_t binding_mask;
  uint32_t readonly_mask;
  uint32_t mtl_fn_type;
  uint32_t payload_len;
  uint32_t immediate_slot;
  uint32_t immediate_size;
  uint32_t resp_flags;
  uint32_t err_code;
  uint32_t reserved;
} air_sb_resp_t;

void resolve_executable_in_path(const char *name, char *out, size_t out_cap) {
  kido_sb_resolve_executable_in_path(name, out, out_cap);
}

void resolve_self_exe(char *out, size_t out_cap) {
  kido_sb_resolve_self_exe(out, out_cap);
}

void air_sandbox_init_pool(worker_t *w) {
  if (!w) return;
  for (size_t i = 0u; i < KIDO_AIR_SB_POOL_CAP; i++) {
    w->air_sb_pool[i].fd = -1;
    w->air_sb_pool[i].pid = -1;
    w->air_sb_pool[i].client_id = 0u;
    w->air_sb_pool[i].last_use_seq = 0ULL;
    w->air_sb_pool[i].gen = 0ULL;
  }
}

static void air_sandbox_kill_slot(vk_air_sb_slot_t *s) {
  if (!s) return;
  if (s->fd >= 0) {
    close(s->fd);
    s->fd = -1;
  }
  if (s->pid > 0) {
    kido_sb_reap_child_bounded(s->pid, true);
    s->pid = -1;
  }
  s->client_id = 0u;
  s->last_use_seq = 0ULL;
  s->gen = 0ULL;
}

void air_sandbox_kill_client(worker_t *w, uint32_t cid) {
  if (!w) return;
  for (size_t i = 0u; i < KIDO_AIR_SB_POOL_CAP; i++) {
    vk_air_sb_slot_t *s = &w->air_sb_pool[i];
    if ((s->fd >= 0 || s->pid > 0) && s->client_id == cid) {
      air_sandbox_kill_slot(s);
    }
  }
}

void air_sandbox_kill(worker_t *w) {
  if (!w) return;
  for (size_t i = 0u; i < KIDO_AIR_SB_POOL_CAP; i++) {
    air_sandbox_kill_slot(&w->air_sb_pool[i]);
  }
}

static vk_air_sb_slot_t *air_sandbox_ensure_slot(worker_t *w, char *err_buf, size_t err_cap) {
  kido_sb_pool_meta_t meta[KIDO_AIR_SB_POOL_CAP];
  for (size_t i = 0u; i < KIDO_AIR_SB_POOL_CAP; i++) {
    meta[i].alive = (w->air_sb_pool[i].fd >= 0 && w->air_sb_pool[i].pid > 0);
    meta[i].client_id = w->air_sb_pool[i].client_id;
    meta[i].last_used = w->air_sb_pool[i].last_use_seq;
  }
  bool reuse = false;
  bool evict = false;
  size_t idx =
      kido_sb_pool_select_slot(meta, KIDO_AIR_SB_POOL_CAP, w->cur_rpc_client_id, &reuse, &evict);
  vk_air_sb_slot_t *slot = &w->air_sb_pool[idx];
  if (reuse) {
    slot->last_use_seq = ++w->air_sb_use_clock;
    return slot;
  }
  if (evict) {
    air_sandbox_kill_slot(slot);
  }
  if (w->self_exe[0] == '\0') {
    snprintf(err_buf, err_cap, "unable to resolve self executable for AIR sandbox");
    return NULL;
  }
  static const char *const k_air_sb_env_allowlist[] = {
      "KIDO_AIR2_LIB",
      "AIR2_LIB",
      "PATH",
      "TMPDIR",
      "KIDO_VK_DEBUG_SHADER",
  };
  char *sb_envp[(sizeof(k_air_sb_env_allowlist) / sizeof(k_air_sb_env_allowlist[0])) + 1u];
  kido_sb_build_allowlisted_envp(k_air_sb_env_allowlist,
                                 sizeof(k_air_sb_env_allowlist) / sizeof(k_air_sb_env_allowlist[0]),
                                 sb_envp,
                                 sizeof(sb_envp) / sizeof(sb_envp[0]));
  if (!kido_sb_spawn_reexec_child(w->self_exe, "--air-sandbox", sb_envp, true, &slot->pid,
                                  &slot->fd)) {
    slot->pid = -1;
    slot->fd = -1;
    snprintf(err_buf, err_cap, "failed spawning AIR compiler sandbox");
    return NULL;
  }
  slot->client_id = w->cur_rpc_client_id;
  slot->last_use_seq = ++w->air_sb_use_clock;
  slot->gen = ++w->air_sb_gen_clock;
  if (slot->gen == 0ULL) slot->gen = ++w->air_sb_gen_clock;
  return slot;
}

static bool air_sandbox_rpc_slot(worker_t *w,
                                 vk_air_sb_slot_t *slot,
                                 const air_sb_req_t *req_in,
                                 const void *data,
                                 const char *fn_name,
                                 const void *macros_blob,
                                 const air2_func_const_t *fc,
                                 size_t max_resp_bytes,
                                 uint64_t override_timeout_ms,
                                 air_sb_resp_t *out_resp,
                                 uint8_t **out_payload,
                                 char *err_buf,
                                 size_t err_cap) {
  memset(out_resp, 0, sizeof(*out_resp));
  if (out_payload) *out_payload = NULL;
  if (!slot || slot->fd < 0 || slot->pid <= 0) {
    snprintf(err_buf, err_cap, "AIR compiler sandbox unavailable");
    return false;
  }

  air_sb_req_t req = *req_in;
  uint64_t timeout_ms = override_timeout_ms
                            ? override_timeout_ms
                            : (w->compile_timeout_ms ? w->compile_timeout_ms : KMTL_DEF_COMPILE_MS);
  req.timeout_ms = (timeout_ms > UINT32_MAX) ? UINT32_MAX : (uint32_t)timeout_ms;
  uint64_t deadline = kido_sb_deadline_from_ms(timeout_ms);

  if (!kido_sb_send_all_deadline(slot->fd, &req, sizeof(req), true, deadline) ||
      (req.data_len > 0u &&
       !kido_sb_send_all_deadline(slot->fd, data, req.data_len, true, deadline)) ||
      (req.name_len > 0u &&
       !kido_sb_send_all_deadline(slot->fd, fn_name, req.name_len, true, deadline)) ||
      (req.macros_len > 0u &&
       !kido_sb_send_all_deadline(slot->fd, macros_blob, req.macros_len, true, deadline)) ||
      (req.fc_len > 0u &&
       !kido_sb_send_all_deadline(slot->fd, fc, req.fc_len, true, deadline))) {
    air_sandbox_kill_slot(slot);
    snprintf(err_buf, err_cap, "AIR compiler sandbox timed out or crashed while sending input");
    return false;
  }

  air_sb_resp_t resp;
  memset(&resp, 0, sizeof(resp));
  if (!kido_sb_recv_all_deadline(slot->fd, &resp, sizeof(resp), true, deadline)) {
    air_sandbox_kill_slot(slot);
    snprintf(err_buf, err_cap, "AIR compiler sandbox crashed, exceeded memory limit, or timed out");
    return false;
  }

  if (!resp.ok) {
    size_t elen = resp.payload_len;
    if (elen > 4096u) {
      air_sandbox_kill_slot(slot);
      snprintf(err_buf, err_cap, "AIR compiler sandbox protocol error");
      return false;
    }
    char tmp[4097];
    if (elen > 0u && !kido_sb_recv_all_deadline(slot->fd, tmp, elen, true, deadline)) {
      air_sandbox_kill_slot(slot);
      snprintf(err_buf, err_cap, "AIR compiler sandbox truncated error");
      return false;
    }
    tmp[elen] = '\0';
    out_resp->err_code = resp.err_code;
    snprintf(err_buf, err_cap, "%s", elen > 0u ? tmp : "AIR sandbox operation failed");
    return false;
  }

  if (resp.payload_len > max_resp_bytes) {
    air_sandbox_kill_slot(slot);
    snprintf(err_buf, err_cap, "AIR compiler sandbox returned oversized payload");
    return false;
  }
  uint8_t *buf = NULL;
  if (resp.payload_len > 0u) {
    buf = (uint8_t *)malloc((size_t)resp.payload_len + 1u);
    if (!buf) {
      air_sandbox_kill_slot(slot);
      snprintf(err_buf, err_cap, "host OOM receiving payload from AIR sandbox");
      return false;
    }
    if (!kido_sb_recv_all_deadline(slot->fd, buf, resp.payload_len, true, deadline)) {
      free(buf);
      air_sandbox_kill_slot(slot);
      snprintf(err_buf, err_cap, "AIR compiler sandbox truncated response payload");
      return false;
    }
    buf[resp.payload_len] = '\0';
  }
  *out_resp = resp;
  if (out_payload) {
    *out_payload = buf;
  } else {
    free(buf);
  }
  return true;
}

static bool air_sandbox_rpc(worker_t *w,
                            const air_sb_req_t *req_in,
                            const void *data,
                            const char *fn_name,
                            const void *macros_blob,
                            const air2_func_const_t *fc,
                            size_t max_resp_bytes,
                            air_sb_resp_t *out_resp,
                            uint8_t **out_payload,
                            vk_air_sb_slot_t **out_slot,
                            char *err_buf,
                            size_t err_cap) {
  vk_air_sb_slot_t *slot = air_sandbox_ensure_slot(w, err_buf, err_cap);
  if (out_slot) *out_slot = slot;
  if (!slot) return false;
  return air_sandbox_rpc_slot(w, slot, req_in, data, fn_name, macros_blob, fc, max_resp_bytes, 0ULL,
                              out_resp, out_payload, err_buf, err_cap);
}

void air_sandbox_unload_lib(worker_t *w, vk_lib_blob_t *blob) {
  if (!w || !blob || blob->sb_lib_id == 0ULL || blob->sb_cached_slot_gen == 0ULL) return;
  for (size_t i = 0u; i < KIDO_AIR_SB_POOL_CAP; i++) {
    vk_air_sb_slot_t *s = &w->air_sb_pool[i];
    if (s->fd >= 0 && s->pid > 0 && s->gen == blob->sb_cached_slot_gen &&
        s->client_id == blob->sb_cached_client_id) {
      air_sb_req_t req;
      memset(&req, 0, sizeof(req));
      req.op = AIR_SB_OP_UNLOAD_METALLIB;
      req.lib_id = blob->sb_lib_id;
      air_sb_resp_t resp;
      char err[128] = {0};
      (void)air_sandbox_rpc_slot(w, s, &req, NULL, NULL, NULL, NULL, 0u, 1000ULL, &resp, NULL,
                                 err, sizeof(err));
      break;
    }
  }
  blob->sb_cached_slot_gen = 0ULL;
  blob->sb_cached_client_id = 0u;
}

bool inspect_metallib_index_sandboxed(worker_t *w,
                                      const uint8_t *mlib,
                                      size_t mlib_len,
                                      uint64_t sb_lib_id,
                                      bool include_graphics,
                                      size_t max_names_bytes,
                                      kido_air2_fn_table_t *out_table,
                                      char **out_names,
                                      size_t *out_names_len,
                                      bool *out_lib_cached,
                                      uint64_t *out_slot_gen,
                                      uint32_t *out_slot_cid,
                                      char *err_buf,
                                      size_t err_cap) {
  if (out_table) memset(out_table, 0, sizeof(*out_table));
  if (out_names) *out_names = NULL;
  if (out_names_len) *out_names_len = 0u;
  if (out_lib_cached) *out_lib_cached = false;
  if (out_slot_gen) *out_slot_gen = 0ULL;
  if (out_slot_cid) *out_slot_cid = 0u;

  if (!mlib || mlib_len == 0u || mlib_len > KIDO_METALLIB_MAX_BYTES) {
    snprintf(err_buf, err_cap, "metallib payload empty or oversized");
    return false;
  }
  size_t lim = AIR_SB_MAX_TYPED_INDEX;
  if (lim > KMTL_MAX_OUT_PAYLOAD) lim = KMTL_MAX_OUT_PAYLOAD;
  air_sb_req_t req;
  memset(&req, 0, sizeof(req));
  req.op = AIR_SB_OP_INSPECT_METALLIB;
  req.flags = AIR_SB_FLAG_TYPED_INDEX | (include_graphics ? AIR_SB_FLAG_GRAPHICS : 0u) |
              (sb_lib_id != 0ULL ? AIR_SB_FLAG_CACHE_LIB : 0u);
  req.data_len = (uint32_t)mlib_len;
  req.max_out_len = (uint32_t)lim;
  req.lib_id = sb_lib_id;

  air_sb_resp_t resp;
  uint8_t *pay = NULL;
  vk_air_sb_slot_t *slot = NULL;
  if (!air_sandbox_rpc(w, &req, mlib, NULL, NULL, NULL, lim, &resp, &pay, &slot, err_buf,
                       err_cap)) {
    return false;
  }

  bool truncated = (resp.resp_flags & AIR_SB_RESP_FLAG_INDEX_TRUNCATED) != 0u;
  if (out_names && out_names_len) {
    size_t nlim = (max_names_bytes > KMTL_MAX_OUT_PAYLOAD) ? KMTL_MAX_OUT_PAYLOAD : max_names_bytes;
    if (!kido_air2_typed_index_to_names(pay, resp.payload_len, include_graphics, out_names,
                                        out_names_len, nlim)) {
      free(pay);
      air_sandbox_kill_slot(slot);
      snprintf(err_buf, err_cap, "AIR compiler sandbox returned malformed function index");
      return false;
    }
  }
  if (out_table) {
    if (!kido_air2_fn_table_parse(pay, resp.payload_len, !truncated, out_table)) {
      if (out_names) {
        free(*out_names);
        *out_names = NULL;
      }
      if (out_names_len) *out_names_len = 0u;
      free(pay);
      air_sandbox_kill_slot(slot);
      snprintf(err_buf, err_cap, "AIR compiler sandbox returned malformed function index");
      return false;
    }
  }
  free(pay);
  if (out_lib_cached) *out_lib_cached = (resp.resp_flags & AIR_SB_RESP_FLAG_LIB_CACHED) != 0u;
  if (out_slot_gen && slot) *out_slot_gen = slot->gen;
  if (out_slot_cid && slot) *out_slot_cid = slot->client_id;
  return true;
}

bool inspect_metallib_names_sandboxed(worker_t *w,
                                      const uint8_t *mlib,
                                      size_t mlib_len,
                                      bool include_graphics,
                                      char **out_names,
                                      size_t *out_names_len,
                                      size_t max_names_bytes,
                                      char *err_buf,
                                      size_t err_cap) {
  *out_names = NULL;
  *out_names_len = 0u;
  if (!mlib || mlib_len == 0u || mlib_len > KIDO_METALLIB_MAX_BYTES) {
    snprintf(err_buf, err_cap, "metallib payload empty or oversized");
    return false;
  }
  size_t lim = (max_names_bytes > KMTL_MAX_OUT_PAYLOAD) ? KMTL_MAX_OUT_PAYLOAD : max_names_bytes;
  air_sb_req_t req;
  memset(&req, 0, sizeof(req));
  req.op = AIR_SB_OP_INSPECT_METALLIB;
  req.flags = include_graphics ? AIR_SB_FLAG_GRAPHICS : 0u;
  req.data_len = (uint32_t)mlib_len;
  req.max_out_len = (uint32_t)lim;
  air_sb_resp_t resp;
  uint8_t *pay = NULL;
  if (!air_sandbox_rpc(w, &req, mlib, NULL, NULL, NULL, lim, &resp, &pay, NULL, err_buf, err_cap)) {
    return false;
  }
  *out_names = (char *)pay;
  *out_names_len = resp.payload_len;
  return true;
}

bool inspect_msl_names_sandboxed(worker_t *w,
                                 const char *src,
                                 size_t src_len,
                                 bool include_graphics,
                                 char **out_names,
                                 size_t *out_names_len,
                                 size_t max_names_bytes,
                                 char *err_buf,
                                 size_t err_cap) {
  *out_names = NULL;
  *out_names_len = 0u;
  if (!src || src_len == 0u || src_len > KMTL_MAX_LIB_SOURCE_BYTES) {
    snprintf(err_buf, err_cap, "invalid MSL inspection request");
    return false;
  }
  size_t lim = (max_names_bytes > KMTL_MAX_OUT_PAYLOAD) ? KMTL_MAX_OUT_PAYLOAD : max_names_bytes;
  air_sb_req_t req;
  memset(&req, 0, sizeof(req));
  req.op = AIR_SB_OP_INSPECT_MSL;
  req.flags = include_graphics ? AIR_SB_FLAG_GRAPHICS : 0u;
  req.data_len = (uint32_t)src_len;
  req.max_out_len = (uint32_t)lim;
  air_sb_resp_t resp;
  uint8_t *pay = NULL;
  if (!air_sandbox_rpc(w, &req, src, NULL, NULL, NULL, lim, &resp, &pay, NULL, err_buf, err_cap)) {
    return false;
  }
  *out_names = (char *)pay;
  *out_names_len = resp.payload_len;
  return true;
}

bool find_metallib_fn_type_sandboxed(worker_t *w,
                                     const uint8_t *mlib,
                                     size_t mlib_len,
                                     const char *fn_name,
                                     uint32_t *out_mtl_fn_type,
                                     char *err_buf,
                                     size_t err_cap) {
  *out_mtl_fn_type = KMTL_FN_TYPE_UNKNOWN;
  size_t name_len = fn_name ? strlen(fn_name) : 0u;
  if (!mlib || mlib_len == 0u || mlib_len > KIDO_METALLIB_MAX_BYTES ||
      name_len == 0u || name_len > KMTL_MAX_FN_NAME_LEN) {
    snprintf(err_buf, err_cap, "invalid metallib function lookup request");
    return false;
  }
  air_sb_req_t req;
  memset(&req, 0, sizeof(req));
  req.op = AIR_SB_OP_FIND_METALLIB_FN;
  req.data_len = (uint32_t)mlib_len;
  req.name_len = (uint32_t)name_len;
  air_sb_resp_t resp;
  if (!air_sandbox_rpc(w, &req, mlib, fn_name, NULL, NULL, 0u, &resp, NULL, NULL, err_buf,
                       err_cap)) {
    return false;
  }
  *out_mtl_fn_type = resp.mtl_fn_type;
  return resp.mtl_fn_type != KMTL_FN_TYPE_UNKNOWN;
}

bool compile_msl_glsl_sandboxed(worker_t *w,
                                const char *src,
                                size_t src_len,
                                const air2_msl_macro_t *macros,
                                size_t num_macros,
                                const char *fn_name,
                                bool allow_graphics,
                                const air2_target_caps_t *caps,
                                kido_air2_glsl_t *out,
                                char *err_buf,
                                size_t err_cap) {
  memset(out, 0, sizeof(*out));
  size_t name_len = fn_name ? strlen(fn_name) : 0u;
  if (!src || src_len == 0u || src_len > KMTL_MAX_LIB_SOURCE_BYTES ||
      name_len == 0u || name_len > KMTL_MAX_FN_NAME_LEN || num_macros > 1024u || !caps) {
    snprintf(err_buf, err_cap, "invalid MSL compile request");
    return false;
  }
  size_t mbytes = 0u;
  for (size_t i = 0u; i < num_macros; i++) {
    if (!macros || macros[i].key_len == 0u || macros[i].key_len > 128u || macros[i].val_len > 4096u) {
      snprintf(err_buf, err_cap, "invalid MSL macro descriptor");
      return false;
    }
    size_t ent = 8u + macros[i].key_len + macros[i].val_len;
    if (ent > AIR_SB_MAX_MACROS_BYTES - mbytes) {
      snprintf(err_buf, err_cap, "MSL macros exceed sandbox limit");
      return false;
    }
    mbytes += ent;
  }
  uint8_t *mblob = NULL;
  if (mbytes > 0u) {
    mblob = (uint8_t *)malloc(mbytes);
    if (!mblob) {
      snprintf(err_buf, err_cap, "host OOM serializing MSL macros");
      return false;
    }
    size_t off = 0u;
    for (size_t i = 0u; i < num_macros; i++) {
      uint32_t kl = (uint32_t)macros[i].key_len;
      uint32_t vl = (uint32_t)macros[i].val_len;
      memcpy(mblob + off, &kl, 4u);
      memcpy(mblob + off + 4u, &vl, 4u);
      off += 8u;
      memcpy(mblob + off, macros[i].key, kl);
      off += kl;
      if (vl > 0u) {
        memcpy(mblob + off, macros[i].val, vl);
        off += vl;
      }
    }
  }
  air_sb_req_t req;
  memset(&req, 0, sizeof(req));
  req.op = AIR_SB_OP_COMPILE_MSL_GLSL;
  req.flags = allow_graphics ? AIR_SB_FLAG_GRAPHICS : 0u;
  req.data_len = (uint32_t)src_len;
  req.name_len = (uint32_t)name_len;
  req.num_macros = (uint32_t)num_macros;
  req.macros_len = (uint32_t)mbytes;
  req.caps = *caps;

  air_sb_resp_t resp;
  uint8_t *pay = NULL;
  vk_air_sb_slot_t *slot = NULL;
  bool ok = air_sandbox_rpc(w, &req, src, fn_name, mblob, NULL, KIDO_AIR2_MAX_GLSL_BYTES,
                            &resp, &pay, &slot, err_buf, err_cap);
  free(mblob);
  if (!ok) return false;
  if (!pay || resp.payload_len == 0u) {
    free(pay);
    snprintf(err_buf, err_cap, "AIR compiler sandbox returned empty GLSL");
    return false;
  }
  if ((resp.binding_mask & ~KMTL_VALID_BUF_SLOT_MASK) != 0u) {
    free(pay);
    air_sandbox_kill_slot(slot);
    snprintf(err_buf, err_cap, "AIR compiler sandbox returned invalid buffer binding mask");
    return false;
  }
  out->glsl = (char *)pay;
  out->bytes = resp.payload_len;
  out->binding_mask = resp.binding_mask;
  out->readonly_mask = resp.readonly_mask & resp.binding_mask;
  out->mtl_fn_type = resp.mtl_fn_type;
  return true;
}

bool compile_metallib_sandboxed_with_fc_blob(worker_t *w,
                                             vk_lib_blob_t *blob,
                                             const uint8_t *mlib,
                                             size_t mlib_len,
                                             const char *fn_name,
                                             const air2_func_const_t *fc,
                                             size_t num_fc,
                                             const air2_target_caps_t *caps,
                                             kido_air2_spirv_t *out,
                                             char *err_buf,
                                             size_t err_cap) {
  memset(out, 0, sizeof(*out));
  size_t name_len = fn_name ? strlen(fn_name) : 0u;
  if (!mlib || mlib_len == 0u || mlib_len > KIDO_METALLIB_MAX_BYTES ||
      name_len == 0u || name_len > KMTL_MAX_FN_NAME_LEN || !caps ||
      num_fc > AIR_SB_MAX_FUNC_CONSTS || (num_fc > 0u && !fc)) {
    snprintf(err_buf, err_cap, "invalid metallib compile request");
    return false;
  }

  vk_air_sb_slot_t *slot = air_sandbox_ensure_slot(w, err_buf, err_cap);
  if (!slot) return false;

  air_sb_req_t req;
  memset(&req, 0, sizeof(req));
  req.op = AIR_SB_OP_COMPILE_METALLIB;
  req.flags = w->has_graphics ? AIR_SB_FLAG_GRAPHICS : 0u;
  req.caps = *caps;
  req.name_len = (uint32_t)name_len;
  req.num_fc = (uint32_t)num_fc;
  req.fc_len = (uint32_t)(num_fc * sizeof(air2_func_const_t));

  uint64_t lib_id = (blob && blob->sb_lib_id != 0ULL) ? blob->sb_lib_id : 0ULL;
  bool try_cached = (lib_id != 0ULL &&
                     blob->sb_cached_slot_gen == slot->gen &&
                     blob->sb_cached_client_id == slot->client_id);

  air_sb_resp_t resp;
  uint8_t *pay = NULL;
  bool ok = false;

  if (try_cached) {
    req.lib_id = lib_id;
    req.data_len = 0u;
    ok = air_sandbox_rpc_slot(w, slot, &req, NULL, fn_name, NULL, fc, KIDO_AIR2_MAX_SPIRV_BYTES,
                              0ULL, &resp, &pay, err_buf, err_cap);
    if (!ok && resp.err_code == AIR_SB_ERR_LIB_NOT_CACHED) {
      blob->sb_cached_slot_gen = 0ULL;
      blob->sb_cached_client_id = 0u;
      try_cached = false;
    }
  }

  if (!ok && !try_cached) {
    if (slot->fd < 0 || slot->pid <= 0) {
      slot = air_sandbox_ensure_slot(w, err_buf, err_cap);
      if (!slot) return false;
    }
    req.lib_id = lib_id;
    req.flags = (w->has_graphics ? AIR_SB_FLAG_GRAPHICS : 0u) |
                (lib_id != 0ULL ? AIR_SB_FLAG_CACHE_LIB : 0u);
    req.data_len = (uint32_t)mlib_len;
    ok = air_sandbox_rpc_slot(w, slot, &req, mlib, fn_name, NULL, fc, KIDO_AIR2_MAX_SPIRV_BYTES,
                              0ULL, &resp, &pay, err_buf, err_cap);
  }

  if (!ok) return false;

  if (blob && lib_id != 0ULL && (resp.resp_flags & AIR_SB_RESP_FLAG_LIB_CACHED) != 0u) {
    blob->sb_cached_slot_gen = slot->gen;
    blob->sb_cached_client_id = slot->client_id;
  }

  if (!pay || resp.payload_len < 20u || (resp.payload_len & 3u) != 0u) {
    free(pay);
    air_sandbox_kill_slot(slot);
    snprintf(err_buf, err_cap, "AIR compiler sandbox returned invalid SPIR-V size");
    return false;
  }
  if ((resp.binding_mask & ~KMTL_VALID_BUF_SLOT_MASK) != 0u) {
    free(pay);
    air_sandbox_kill_slot(slot);
    snprintf(err_buf, err_cap, "AIR compiler sandbox returned invalid buffer binding mask");
    return false;
  }
  if (resp.immediate_size != 0u &&
      (resp.immediate_size < 4u || resp.immediate_size > KIDO_AIR2_MAX_IMMEDIATE_BYTES ||
       (resp.immediate_size & 3u) != 0u || resp.immediate_slot >= KMTL_MAX_BUFFER_SLOTS ||
       (resp.binding_mask & (1u << resp.immediate_slot)) != 0u)) {
    free(pay);
    air_sandbox_kill_slot(slot);
    snprintf(err_buf, err_cap, "AIR compiler sandbox returned invalid immediate push constant metadata");
    return false;
  }
  out->words = (uint32_t *)pay;
  out->bytes = resp.payload_len;
  out->binding_mask = resp.binding_mask;
  out->readonly_mask = resp.readonly_mask & resp.binding_mask;
  out->mtl_fn_type = resp.mtl_fn_type;
  out->immediate_slot = resp.immediate_slot;
  out->immediate_size = resp.immediate_size;
  return true;
}

bool compile_metallib_sandboxed_with_fc(worker_t *w,
                                        const uint8_t *mlib,
                                        size_t mlib_len,
                                        const char *fn_name,
                                        const air2_func_const_t *fc,
                                        size_t num_fc,
                                        const air2_target_caps_t *caps,
                                        kido_air2_spirv_t *out,
                                        char *err_buf,
                                        size_t err_cap) {
  return compile_metallib_sandboxed_with_fc_blob(w, NULL, mlib, mlib_len, fn_name, fc, num_fc, caps,
                                                 out, err_buf, err_cap);
}

bool compile_metallib_sandboxed(worker_t *w,
                                const uint8_t *mlib,
                                size_t mlib_len,
                                const char *fn_name,
                                const air2_target_caps_t *caps,
                                kido_air2_spirv_t *out,
                                char *err_buf,
                                size_t err_cap) {
  return compile_metallib_sandboxed_with_fc_blob(w, NULL, mlib, mlib_len, fn_name, NULL, 0u, caps,
                                                 out, err_buf, err_cap);
}

bool compile_metallib_wgsl_sandboxed(worker_t *w,
                                     const uint8_t *mlib,
                                     size_t mlib_len,
                                     const char *fn_name,
                                     const air2_target_caps_t *caps,
                                     char **out_wgsl,
                                     size_t *out_len,
                                     char *err_buf,
                                     size_t err_cap) {
  if (out_wgsl) *out_wgsl = NULL;
  if (out_len) *out_len = 0u;
  size_t name_len = fn_name ? strlen(fn_name) : 0u;
  if (!mlib || mlib_len == 0u || mlib_len > KIDO_METALLIB_MAX_BYTES ||
      name_len == 0u || name_len > KMTL_MAX_FN_NAME_LEN || !caps || !out_wgsl || !out_len) {
    snprintf(err_buf, err_cap, "invalid metallib WGSL compile request");
    return false;
  }
  air_sb_req_t req;
  memset(&req, 0, sizeof(req));
  req.op = AIR_SB_OP_COMPILE_METALLIB_WGSL;
  req.flags = w->has_graphics ? AIR_SB_FLAG_GRAPHICS : 0u;
  req.caps = *caps;
  req.data_len = (uint32_t)mlib_len;
  req.name_len = (uint32_t)name_len;

  air_sb_resp_t resp;
  uint8_t *pay = NULL;
  if (!air_sandbox_rpc(w, &req, mlib, fn_name, NULL, NULL, KIDO_AIR2_MAX_WGSL_BYTES,
                       &resp, &pay, NULL, err_buf, err_cap)) {
    return false;
  }
  if (!pay || resp.payload_len == 0u) {
    free(pay);
    snprintf(err_buf, err_cap, "AIR compiler sandbox returned empty WGSL");
    return false;
  }
  *out_wgsl = (char *)pay;
  *out_len = resp.payload_len;
  return true;
}

static bool sb_send_err_code(int fd, uint32_t err_code, const char *err) {
  const char *msg = (err && err[0] != '\0') ? err : "AIR sandbox error";
  size_t elen = strlen(msg);
  if (elen > 4096u) elen = 4096u;
  air_sb_resp_t resp;
  memset(&resp, 0, sizeof(resp));
  resp.ok = 0;
  resp.err_code = err_code;
  resp.payload_len = (uint32_t)elen;
  return write_full(fd, &resp, sizeof(resp)) && (elen == 0u || write_full(fd, msg, elen));
}

static bool sb_send_err(int fd, const char *err) {
  return sb_send_err_code(fd, AIR_SB_ERR_NONE, err);
}

static bool sb_op_supports_cached_lib(uint32_t op) {
  return op == AIR_SB_OP_COMPILE_METALLIB || op == AIR_SB_OP_INSPECT_METALLIB ||
         op == AIR_SB_OP_FIND_METALLIB_FN || op == AIR_SB_OP_COMPILE_METALLIB_WGSL;
}

int run_air_sandbox(int fd) {
  if (fd < 0) return 2;
  if (fd != 3) {
    int moved = kido_sb_move_fd_above(fd, 4);
    kido_sb_dup2_or_exit(moved, 3);
    close(moved);
    fd = 3;
  }
  kido_sb_close_fds_from(4);
  if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
    close(fd);
    return 126;
  }
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
    close(fd);
    return 126;
  }
  kido_air2_session_t sess;
  if (!kido_air2_session_init(&sess)) {
    close(fd);
    return 1;
  }
  /* Close any stray FDs opened during dlopen and enforce strict rlimits + confinement. */
  kido_sb_close_fds_from(4);
  if (!kido_sb_apply_compiler_rlimits(0ULL, 0ULL, 16ULL) ||
      !kido_sb_install_compiler_confinement(true)) {
    kido_air2_session_destroy(&sess);
    close(fd);
    return 126;
  }

  kido_sb_lib_cache_t lib_cache;
  kido_sb_lib_cache_init(&lib_cache, KIDO_AIR_SB_LIB_CACHE_MAX_BYTES);

  for (;;) {
    air_sb_req_t req;
    if (!read_full(fd, &req, sizeof(req))) break;

    if (req.op == AIR_SB_OP_UNLOAD_METALLIB) {
      if (req.data_len != 0u || req.name_len != 0u || req.macros_len != 0u || req.fc_len != 0u) {
        break;
      }
      (void)kido_sb_lib_cache_remove(&lib_cache, req.lib_id);
      air_sb_resp_t resp;
      memset(&resp, 0, sizeof(resp));
      resp.ok = 1;
      if (!write_full(fd, &resp, sizeof(resp))) break;
      continue;
    }

    bool allow_cached = (req.data_len == 0u && req.lib_id != 0ULL &&
                         sb_op_supports_cached_lib(req.op));
    if ((!allow_cached && req.data_len == 0u) || req.data_len > KIDO_METALLIB_MAX_BYTES ||
        req.name_len > KMTL_MAX_FN_NAME_LEN || req.num_macros > 1024u ||
        req.macros_len > AIR_SB_MAX_MACROS_BYTES || req.num_fc > AIR_SB_MAX_FUNC_CONSTS ||
        req.fc_len != req.num_fc * (uint32_t)sizeof(air2_func_const_t)) {
      break;
    }
    if ((req.op == AIR_SB_OP_INSPECT_MSL || req.op == AIR_SB_OP_COMPILE_MSL_GLSL) &&
        req.data_len > KMTL_MAX_LIB_SOURCE_BYTES) {
      break;
    }

    uint8_t *owned_data = NULL;
    if (req.data_len > 0u) {
      owned_data = (uint8_t *)malloc((size_t)req.data_len + 1u);
      if (!owned_data) break;
    }
    char fn_name[KMTL_MAX_FN_NAME_LEN + 1u];
    fn_name[0] = '\0';
    uint8_t *mblob = NULL;
    if (req.macros_len > 0u) {
      mblob = (uint8_t *)malloc(req.macros_len);
      if (!mblob) {
        free(owned_data);
        break;
      }
    }
    air2_func_const_t *fcs = NULL;
    if (req.fc_len > 0u) {
      fcs = (air2_func_const_t *)malloc(req.fc_len);
      if (!fcs) {
        free(mblob);
        free(owned_data);
        break;
      }
    }
    if ((req.data_len > 0u && !read_full(fd, owned_data, req.data_len)) ||
        (req.name_len > 0u && !read_full(fd, fn_name, req.name_len)) ||
        (req.macros_len > 0u && !read_full(fd, mblob, req.macros_len)) ||
        (req.fc_len > 0u && !read_full(fd, fcs, req.fc_len))) {
      free(fcs);
      free(mblob);
      free(owned_data);
      break;
    }
    if (owned_data) owned_data[req.data_len] = '\0';
    fn_name[req.name_len] = '\0';

    const uint8_t *use_data = owned_data;
    size_t use_len = req.data_len;
    bool from_cache = false;
    if (allow_cached) {
      use_data = kido_sb_lib_cache_get(&lib_cache, req.lib_id, &use_len);
      if (!use_data) {
        bool cont_miss = sb_send_err_code(fd, AIR_SB_ERR_LIB_NOT_CACHED,
                                          "metallib not cached in sandbox");
        free(fcs);
        free(mblob);
        free(owned_data);
        if (!cont_miss) break;
        continue;
      }
      from_cache = true;
    }

    unsigned int alarm_secs = 15u;
    if (req.timeout_ms > 0u) {
      uint64_t s = ((uint64_t)req.timeout_ms + 999ULL) / 1000ULL;
      if (s < 1ULL) s = 1ULL;
      if (s > 3600ULL) s = 3600ULL;
      alarm_secs = (unsigned int)s;
    }
    alarm(alarm_secs);

    char err[1024] = {0};
    bool allow_gfx = (req.flags & AIR_SB_FLAG_GRAPHICS) != 0u;
    bool want_cache = ((req.flags & AIR_SB_FLAG_CACHE_LIB) != 0u &&
                       req.lib_id != 0ULL && owned_data != NULL);
    bool cont = true;

    if (req.op == AIR_SB_OP_COMPILE_METALLIB) {
      if (req.name_len == 0u) {
        cont = sb_send_err(fd, "missing function name");
      } else {
        kido_air2_spirv_t ar = {0};
        bool ok = kido_air2_compile_metallib_with_fc(&sess, use_data, use_len, fn_name,
                                                     fcs, req.num_fc, &req.caps, &ar, err,
                                                     sizeof(err));
        if (ok && ar.bytes >= 20u && (ar.bytes & 3u) == 0u &&
            ar.bytes <= KIDO_AIR2_MAX_SPIRV_BYTES) {
          bool lib_cached = from_cache;
          if (want_cache) {
            lib_cached = kido_sb_lib_cache_put_owned(&lib_cache, req.lib_id, &owned_data,
                                                     req.data_len);
          }
          air_sb_resp_t resp;
          memset(&resp, 0, sizeof(resp));
          resp.ok = 1;
          resp.binding_mask = ar.binding_mask;
          resp.readonly_mask = ar.readonly_mask;
          resp.mtl_fn_type = ar.mtl_fn_type;
          resp.immediate_slot = ar.immediate_slot;
          resp.immediate_size = ar.immediate_size;
          resp.resp_flags = lib_cached ? AIR_SB_RESP_FLAG_LIB_CACHED : 0u;
          resp.payload_len = (uint32_t)ar.bytes;
          cont = write_full(fd, &resp, sizeof(resp)) && write_full(fd, ar.words, ar.bytes);
          kido_air2_spirv_free(&ar);
        } else {
          if (ok) {
            kido_air2_spirv_free(&ar);
            snprintf(err, sizeof(err), "AIR SPIR-V output exceeded size limit");
          }
          cont = sb_send_err(fd, err);
        }
      }
    } else if (req.op == AIR_SB_OP_INSPECT_METALLIB &&
               (req.flags & AIR_SB_FLAG_TYPED_INDEX) != 0u) {
      size_t max_out = req.max_out_len;
      if (max_out > AIR_SB_MAX_TYPED_INDEX) max_out = AIR_SB_MAX_TYPED_INDEX;
      if (max_out > KMTL_MAX_OUT_PAYLOAD) max_out = KMTL_MAX_OUT_PAYLOAD;
      uint8_t *tblob = NULL;
      size_t tlen = 0u;
      bool truncated = false;
      bool ok = kido_air2_inspect_metallib_typed_index(use_data, use_len, &tblob, &tlen, max_out,
                                                       &truncated, err, sizeof(err));
      if (ok && tlen <= max_out) {
        bool lib_cached = from_cache;
        if (want_cache) {
          lib_cached = kido_sb_lib_cache_put_owned(&lib_cache, req.lib_id, &owned_data,
                                                   req.data_len);
        }
        air_sb_resp_t resp;
        memset(&resp, 0, sizeof(resp));
        resp.ok = 1;
        resp.resp_flags = (lib_cached ? AIR_SB_RESP_FLAG_LIB_CACHED : 0u) |
                          (truncated ? AIR_SB_RESP_FLAG_INDEX_TRUNCATED : 0u);
        resp.payload_len = (uint32_t)tlen;
        cont = write_full(fd, &resp, sizeof(resp)) &&
               (tlen == 0u || write_full(fd, tblob, tlen));
      } else {
        cont = sb_send_err(fd, ok ? "typed function index exceeded limit" : err);
      }
      free(tblob);
    } else if (req.op == AIR_SB_OP_INSPECT_METALLIB || req.op == AIR_SB_OP_INSPECT_MSL) {
      size_t max_names =
          (req.max_out_len > KMTL_MAX_OUT_PAYLOAD) ? KMTL_MAX_OUT_PAYLOAD : req.max_out_len;
      char *names_buf = NULL;
      size_t names_len = 0u;
      bool ok = (req.op == AIR_SB_OP_INSPECT_METALLIB)
                    ? kido_air2_inspect_metallib_names_ex(use_data, use_len, allow_gfx,
                                                          &names_buf, &names_len, max_names, err,
                                                          sizeof(err))
                    : kido_air2_inspect_msl_names((const char *)use_data, use_len, allow_gfx,
                                                  &names_buf, &names_len, max_names, err,
                                                  sizeof(err));
      if (ok && names_len <= max_names) {
        air_sb_resp_t resp;
        memset(&resp, 0, sizeof(resp));
        resp.ok = 1;
        resp.payload_len = (uint32_t)names_len;
        cont = write_full(fd, &resp, sizeof(resp)) &&
               (names_len == 0u || write_full(fd, names_buf, names_len));
      } else {
        cont = sb_send_err(fd, ok ? "function name list exceeded limit" : err);
      }
      free(names_buf);
    } else if (req.op == AIR_SB_OP_FIND_METALLIB_FN) {
      uint32_t ft = KMTL_FN_TYPE_UNKNOWN;
      if (req.name_len > 0u &&
          kido_air2_find_metallib_fn_type(use_data, use_len, fn_name, &ft, err, sizeof(err))) {
        air_sb_resp_t resp;
        memset(&resp, 0, sizeof(resp));
        resp.ok = 1;
        resp.mtl_fn_type = ft;
        cont = write_full(fd, &resp, sizeof(resp));
      } else {
        cont = sb_send_err(fd, err);
      }
    } else if (req.op == AIR_SB_OP_COMPILE_MSL_GLSL) {
      air2_msl_macro_t *macros = NULL;
      bool mok = true;
      if (req.num_macros > 0u) {
        macros = (air2_msl_macro_t *)calloc(req.num_macros, sizeof(*macros));
        if (!macros) mok = false;
        size_t off = 0u;
        for (uint32_t i = 0u; i < req.num_macros && mok; i++) {
          if (off + 8u > req.macros_len) {
            mok = false;
            break;
          }
          uint32_t kl = 0u, vl = 0u;
          memcpy(&kl, mblob + off, 4u);
          memcpy(&vl, mblob + off + 4u, 4u);
          off += 8u;
          if (kl == 0u || kl > 128u || vl > 4096u ||
              kl > req.macros_len - off || vl > req.macros_len - off - kl) {
            mok = false;
            break;
          }
          macros[i].key = (const char *)(mblob + off);
          macros[i].key_len = kl;
          off += kl;
          macros[i].val = (const char *)(mblob + off);
          macros[i].val_len = vl;
          off += vl;
        }
        if (off != req.macros_len) mok = false;
      } else if (req.macros_len != 0u) {
        mok = false;
      }
      if (!mok || req.name_len == 0u) {
        cont = sb_send_err(fd, "malformed MSL macro request");
      } else {
        kido_air2_glsl_t glsl = {0};
        bool ok = kido_air2_compile_msl_glsl(&sess, (const char *)use_data, use_len,
                                             macros, req.num_macros, fn_name, allow_gfx,
                                             &req.caps, &glsl, err, sizeof(err));
        if (ok && glsl.bytes > 0u && glsl.bytes <= KIDO_AIR2_MAX_GLSL_BYTES) {
          air_sb_resp_t resp;
          memset(&resp, 0, sizeof(resp));
          resp.ok = 1;
          resp.binding_mask = glsl.binding_mask;
          resp.readonly_mask = glsl.readonly_mask;
          resp.mtl_fn_type = glsl.mtl_fn_type;
          resp.payload_len = (uint32_t)glsl.bytes;
          cont = write_full(fd, &resp, sizeof(resp)) && write_full(fd, glsl.glsl, glsl.bytes);
          kido_air2_glsl_free(&glsl);
        } else {
          if (ok) {
            kido_air2_glsl_free(&glsl);
            snprintf(err, sizeof(err), "AIR GLSL output exceeded size limit");
          }
          cont = sb_send_err(fd, err);
        }
      }
      free(macros);
    } else if (req.op == AIR_SB_OP_COMPILE_METALLIB_WGSL) {
      if (req.name_len == 0u) {
        cont = sb_send_err(fd, "missing function name");
      } else {
        char *wgsl = NULL;
        size_t wgsl_len = 0u;
        bool ok = kido_air2_compile_metallib_wgsl(&sess, use_data, use_len, fn_name,
                                                  &req.caps, &wgsl, &wgsl_len, err, sizeof(err));
        if (ok && wgsl_len > 0u && wgsl_len <= KIDO_AIR2_MAX_WGSL_BYTES) {
          air_sb_resp_t resp;
          memset(&resp, 0, sizeof(resp));
          resp.ok = 1;
          resp.payload_len = (uint32_t)wgsl_len;
          cont = write_full(fd, &resp, sizeof(resp)) && write_full(fd, wgsl, wgsl_len);
        } else {
          if (ok) snprintf(err, sizeof(err), "AIR WGSL output exceeded size limit");
          cont = sb_send_err(fd, err);
        }
        free(wgsl);
      }
    } else {
      cont = false;
    }

    alarm(0u);
    free(fcs);
    free(mblob);
    free(owned_data);
    if (!cont) break;
  }

  kido_sb_lib_cache_destroy(&lib_cache);
  kido_air2_session_destroy(&sess);
  close(fd);
  return 0;
}

bool build_worker_air2_caps_for_stage(const worker_t *w,
                                      uint32_t fn_type,
                                      air2_target_caps_t *out_caps) {
  /*
   * Vulkan vertex and fragment stages share PushConstant offset space [0..maxPushConstantsSize).
   * Only promote vertex and compute stages to PushConstant at offset 0 so render pipelines never
   * collide between vertex and fragment push-constant ranges.
   */
  uint32_t stage_imm_bytes =
      (fn_type == KMTL_FN_TYPE_VERTEX || fn_type == KMTL_FN_TYPE_KERNEL)
          ? w->max_immediate_bytes
          : 0u;
  kido_air2_hw_info_t hw = {
      .has_float16 = w->has_fp16,
      .has_bfloat16 = w->has_bf16,
      .has_int16 = w->has_int16,
      .has_int8 = w->has_int8,
      .has_storage_16bit = w->has_storage_16bit,
      .has_storage_8bit = w->has_storage_8bit,
      .has_int64 = w->has_int64,
      .has_coop_matrix_fp16_8x8 = w->has_coop_matrix_fp16_8x8,
      .has_coop_matrix_fp32_8x8 = w->has_coop_matrix_fp32_8x8,
      .has_ray_query = w->has_raytracing,
      .has_subgroup_extended_types = w->has_subgroup_extended_types,
      .has_stencil_export = w->has_stencil_export,
      .has_robust_buffer_access2 = w->has_robust_buffer_access2,
      .has_storage_image_read_without_format = w->has_storage_image_read_without_format,
      .has_clip_distance = w->has_shader_clip_distance,
      .has_vertex_stores_and_atomics = w->has_vertex_stores_and_atomics,
      .max_workgroup_memory = w->props.limits.maxComputeSharedMemorySize,
      .subgroup_ops = w->subgroup_ops,
      .subgroup_size = w->subgroup_size,
      .ssbo_offset_align = (uint32_t)w->staging_align,
      .max_immediate_bytes = stage_imm_bytes,
      .max_storage_buffer_range = w->props.limits.maxStorageBufferRange,
      .quirk_flags = w->air2_quirk_flags,
  };
  return kido_air2_build_caps(&hw, out_caps);
}

bool build_worker_air2_caps(const worker_t *w, air2_target_caps_t *out_caps) {
  return build_worker_air2_caps_for_stage(w, KMTL_FN_TYPE_UNKNOWN, out_caps);
}

bool compile_glsl_to_spirv(const char *glslang_path,
                           const char *glsl,
                           size_t glsl_len,
                           uint32_t fn_type,
                           uint64_t compile_timeout_ms,
                           uint32_t **out_words,
                           size_t *out_bytes,
                           char *err_buf,
                           size_t err_cap) {
  return kido_sb_compile_glsl_to_spirv(glslang_path, glsl, glsl_len, fn_type, compile_timeout_ms,
                                       out_words, out_bytes, err_buf, err_cap);
}
