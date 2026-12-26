/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#define _GNU_SOURCE

#include "vk_worker_internal.h"

vk_lib_blob_t *lib_blob_create(worker_t *w, uint32_t kind, const uint8_t *payload, size_t payload_len) {
  if (kind == KMST_LIB_DATA) {
    if (payload_len == 0u || payload_len > KIDO_METALLIB_MAX_BYTES) return NULL;
    if (w && (payload_len > KMTL_MAX_TOTAL_LIB_BINARY_BYTES ||
              w->total_lib_binary_bytes > KMTL_MAX_TOTAL_LIB_BINARY_BYTES - payload_len)) {
      return NULL;
    }
  } else if (kind == KMST_LIB_SOURCE) {
    if (w && (payload_len > KMTL_MAX_TOTAL_LIB_SOURCE_BYTES ||
              w->total_lib_blob_source_bytes > KMTL_MAX_TOTAL_LIB_SOURCE_BYTES - payload_len)) {
      return NULL;
    }
  } else {
    return NULL;
  }
  vk_lib_blob_t *b = calloc(1, sizeof(*b));
  if (!b) return NULL;
  if (payload_len > 0) {
    b->payload = malloc(payload_len);
    if (!b->payload) {
      free(b);
      return NULL;
    }
    memcpy(b->payload, payload, payload_len);
  }
  b->ref_count = 1u;
  b->kind = kind;
  b->payload_len = payload_len;
  kmst_sha256_tagged(kind, b->payload, b->payload_len, b->sha256);
  if (w) {
    if (kind == KMST_LIB_DATA) w->total_lib_binary_bytes += payload_len;
    else w->total_lib_blob_source_bytes += payload_len;
  }
  return b;
}

vk_lib_blob_t *lib_blob_retain(vk_lib_blob_t *b) {
  if (!b) return NULL;
  if (b->ref_count == UINT32_MAX) return NULL;
  b->ref_count++;
  return b;
}

void lib_blob_release(worker_t *w, vk_lib_blob_t *b) {
  if (!b) return;
  if (b->ref_count > 1u) {
    b->ref_count--;
    return;
  }
  if (w) {
    if (b->kind == KMST_LIB_DATA) {
      if (w->total_lib_binary_bytes >= b->payload_len) w->total_lib_binary_bytes -= b->payload_len;
      else w->total_lib_binary_bytes = 0u;
    } else if (b->kind == KMST_LIB_SOURCE) {
      if (w->total_lib_blob_source_bytes >= b->payload_len) w->total_lib_blob_source_bytes -= b->payload_len;
      else w->total_lib_blob_source_bytes = 0u;
    }
  }
  free(b->payload);
  free(b);
}

bool fn_spec_charge_bytes(worker_t *w, size_t extra) {
  if (!w || extra == 0u) return true;
  if (extra > KMTL_MAX_TOTAL_FN_SPIRV_BYTES ||
      w->total_fn_spirv_bytes > KMTL_MAX_TOTAL_FN_SPIRV_BYTES - extra) {
    return false;
  }
  w->total_fn_spirv_bytes += extra;
  return true;
}

void fn_spec_uncharge_bytes(worker_t *w, size_t amt) {
  if (!w || amt == 0u) return;
  if (w->total_fn_spirv_bytes >= amt) w->total_fn_spirv_bytes -= amt;
  else w->total_fn_spirv_bytes = 0u;
}

vk_fn_spec_t *fn_spec_create(worker_t *w,
                                    vk_lib_blob_t *lib_blob,
                                    const uint8_t *lib_sha_override,
                                    const char *name,
                                    const uint8_t *payload,
                                    size_t payload_len,
                                    uint32_t fn_type,
                                    bool is_binary,
                                    uint32_t binding_mask,
                                    uint32_t readonly_mask,
                                    uint32_t immediate_slot,
                                    uint32_t immediate_size,
                                    const uint32_t *spirv,
                                    size_t spirv_bytes) {
  if (payload_len > SIZE_MAX - spirv_bytes) return NULL;
  size_t charge = payload_len + (spirv ? spirv_bytes : 0u);
  if (!fn_spec_charge_bytes(w, charge)) return NULL;
  if (lib_blob && lib_blob->ref_count == UINT32_MAX) {
    fn_spec_uncharge_bytes(w, charge);
    return NULL;
  }
  vk_fn_spec_t *s = calloc(1, sizeof(*s));
  if (!s) {
    fn_spec_uncharge_bytes(w, charge);
    return NULL;
  }
  if (payload_len > 0) {
    s->payload = malloc(payload_len);
    if (!s->payload) {
      free(s);
      fn_spec_uncharge_bytes(w, charge);
      return NULL;
    }
    memcpy(s->payload, payload, payload_len);
  }
  if (spirv && spirv_bytes > 0) {
    s->spirv = malloc(spirv_bytes);
    if (!s->spirv) {
      free(s->payload);
      free(s);
      fn_spec_uncharge_bytes(w, charge);
      return NULL;
    }
    memcpy(s->spirv, spirv, spirv_bytes);
  }
  s->ref_count = 1u;
  s->lib_blob = lib_blob_retain(lib_blob);
  snprintf(s->name, sizeof(s->name), "%s", name ? name : "");
  s->payload_len = payload_len;
  s->fn_type = fn_type;
  s->is_binary = is_binary;
  s->binding_mask = binding_mask;
  s->readonly_mask = readonly_mask;
  s->immediate_slot = immediate_slot;
  s->immediate_size = immediate_size;
  s->spirv_bytes = spirv ? spirv_bytes : 0u;
  kmst_sha256_ctx_t ctx;
  uint32_t tag = 0x10u;
  uint8_t zero_h[KMST_SHA256_LEN] = {0};
  const uint8_t *lsha = lib_blob ? lib_blob->sha256 : (lib_sha_override ? lib_sha_override : zero_h);
  kmst_sha256_init(&ctx);
  kmst_sha256_update(&ctx, &tag, sizeof(tag));
  kmst_sha256_update(&ctx, lsha, KMST_SHA256_LEN);
  if (s->payload && s->payload_len > 0) kmst_sha256_update(&ctx, s->payload, s->payload_len);
  kmst_sha256_final(&ctx, s->sha256);
  return s;
}

vk_fn_spec_t *fn_spec_retain(vk_fn_spec_t *s) {
  if (!s) return NULL;
  if (s->ref_count == UINT32_MAX) return NULL;
  s->ref_count++;
  return s;
}

void fn_spec_release(worker_t *w, vk_fn_spec_t *s) {
  if (!s) return;
  if (s->ref_count > 1u) {
    s->ref_count--;
    return;
  }
  size_t uncharge = s->payload_len + (s->spirv ? s->spirv_bytes : 0u);
  fn_spec_uncharge_bytes(w, uncharge);
  lib_blob_release(w, s->lib_blob);
  free(s->payload);
  free(s->spirv);
  free(s);
}

bool pso_push_spec_lru(vk_pipeline_t *p,
                              uint32_t tx,
                              uint32_t ty,
                              uint32_t tz,
                              VkPipeline pipe,
                              size_t max_specs,
                              vk_cmd_slot_t *slot) {
  if (max_specs == 0u) max_specs = KMTL_DEF_MAX_PSO_SPECS;
  uint64_t stamp = ++p->spec_use_clock;
  if (p->num_specs >= max_specs) {
    if (!slot || p->num_specs == 0u) return false;
    size_t lru = 0u;
    for (size_t i = 1u; i < p->num_specs; i++) {
      if (p->specs[i].last_used < p->specs[lru].last_used) lru = i;
    }
    VkPipeline old_pipe = p->specs[lru].pipeline;
    if (old_pipe != VK_NULL_HANDLE && !slot_push_deferred_pipe(slot, old_pipe)) {
      return false;
    }
    p->specs[lru] = (vk_pso_spec_t){
        .tx = tx,
        .ty = ty,
        .tz = tz,
        .last_used = stamp,
        .pipeline = pipe,
    };
    return true;
  }
  if (p->num_specs == p->specs_cap) {
    size_t ncap = 0u;
    vk_pso_spec_t *ns = (vk_pso_spec_t *)safe_grow_array(p->specs, p->specs_cap, 8u, sizeof(*ns), &ncap, false);
    if (!ns) return false;
    p->specs = ns;
    p->specs_cap = ncap;
  }
  p->specs[p->num_specs++] = (vk_pso_spec_t){
      .tx = tx,
      .ty = ty,
      .tz = tz,
      .last_used = stamp,
      .pipeline = pipe,
  };
  return true;
}

bool pso_push_spec(vk_pipeline_t *p, uint32_t tx, uint32_t ty, uint32_t tz, VkPipeline pipe) {
  return pso_push_spec_lru(p, tx, ty, tz, pipe, KMTL_DEF_MAX_PSO_SPECS, NULL);
}

bool rpso_push_variant(vk_render_pipeline_t *rp,
                              uint32_t topo_class,
                              uint32_t fill_mode,
                              uint32_t depth_clamp,
                              bool uses_legacy_rp,
                              VkPipeline pipe) {
  if (rp->num_variants >= KMTL_DEF_MAX_RPSO_VARIANTS) return false;
  if (rp->num_variants == rp->variants_cap) {
    size_t ncap = 0u;
    vk_rpso_variant_t *nv = (vk_rpso_variant_t *)safe_grow_array(
        rp->variants, rp->variants_cap, 8u, sizeof(*nv), &ncap, false);
    if (!nv) return false;
    rp->variants = nv;
    rp->variants_cap = ncap;
  }
  rp->variants[rp->num_variants++] = (vk_rpso_variant_t){
      .topo_class = topo_class,
      .fill_mode = fill_mode,
      .depth_clamp = depth_clamp,
      .uses_legacy_rp = uses_legacy_rp,
      .pipeline = pipe,
  };
  return true;
}

void destroy_library_slot(worker_t *w, vk_library_t *l) {
  if (!l->active) return;
  if (l->is_binary) {
    /* Binary payload is owned by refcounted l->blob; quota releases on final blob release. */
    if (!l->blob || l->binary != l->blob->payload) {
      free(l->binary);
    }
  } else {
    size_t src_charge = l->source_len + l->macro_bytes;
    if (w->total_lib_source_bytes >= src_charge) w->total_lib_source_bytes -= src_charge;
    else w->total_lib_source_bytes = 0;
    free(l->source);
  }
  for (size_t i = 0; i < l->num_macros; i++) {
    free(l->macro_keys[i]);
    free(l->macro_vals[i]);
  }
  free(l->macro_keys);
  free(l->macro_vals);
  free(l->macros);
  lib_blob_release(w, l->blob);
  memset(l, 0, sizeof(*l));
}

void destroy_function_slot(worker_t *w, vk_function_t *f) {
  if (!f->active) return;
  /* SPIR-V words are owned by refcounted f->spec; quota releases on final spec release. */
  if (!f->spec || f->spirv != f->spec->spirv) {
    free(f->spirv);
  }
  free(f->consts);
  fn_spec_release(w, f->spec);
  memset(f, 0, sizeof(*f));
}

void destroy_pipeline_slot_now(worker_t *w, vk_pipeline_t *p) {
  if (!p->active) return;
  for (size_t i = 0; i < p->num_specs; i++) {
    if (p->specs[i].pipeline) vkDestroyPipeline(w->device, p->specs[i].pipeline, NULL);
  }
  free(p->specs);
  if (p->pipe_layout) vkDestroyPipelineLayout(w->device, p->pipe_layout, NULL);
  if (p->ds_layout) vkDestroyDescriptorSetLayout(w->device, p->ds_layout, NULL);
  if (p->shader) vkDestroyShaderModule(w->device, p->shader, NULL);
  free(p->consts);
  fn_spec_release(w, p->fn_spec);
  memset(p, 0, sizeof(*p));
}

void destroy_pipeline_slot(worker_t *w, vk_pipeline_t *p) {
  if (!p->active) return;
  if (p->inflight_refs > 0) {
    /* Keep client_id charged to quota until in-flight GPU work retires. */
    p->pending_destroy = true;
    p->handle = 0;
    return;
  }
  destroy_pipeline_slot_now(w, p);
}

void destroy_render_pipeline_slot_now(worker_t *w, vk_render_pipeline_t *rp) {
  if (!rp->active) return;
  for (size_t i = 0; i < rp->num_variants; i++) {
    if (rp->variants[i].pipeline) vkDestroyPipeline(w->device, rp->variants[i].pipeline, NULL);
  }
  free(rp->variants);
  if (rp->pipe_layout) vkDestroyPipelineLayout(w->device, rp->pipe_layout, NULL);
  if (rp->compat_render_pass) vkDestroyRenderPass(w->device, rp->compat_render_pass, NULL);
  for (uint32_t i = 0; i < 2; i++) {
    if (rp->ds_layouts[i]) vkDestroyDescriptorSetLayout(w->device, rp->ds_layouts[i], NULL);
  }
  if (rp->vtx_shader) vkDestroyShaderModule(w->device, rp->vtx_shader, NULL);
  if (rp->frag_shader) vkDestroyShaderModule(w->device, rp->frag_shader, NULL);
  free(rp->vtx_consts);
  free(rp->frag_consts);
  fn_spec_release(w, rp->vtx_spec);
  fn_spec_release(w, rp->frag_spec);
  free(rp->desc_payload);
  memset(rp, 0, sizeof(*rp));
}

void destroy_render_pipeline_slot(worker_t *w, vk_render_pipeline_t *rp) {
  if (!rp->active) return;
  if (rp->inflight_refs > 0) {
    rp->pending_destroy = true;
    rp->handle = 0;
    return;
  }
  destroy_render_pipeline_slot_now(w, rp);
}

void resolve_executable_in_path(const char *name, char *out, size_t out_cap) {
  out[0] = '\0';
  const char *path_env = getenv("PATH");
  if (!path_env || !*path_env) path_env = "/usr/local/bin:/usr/bin:/bin";
  const char *p = path_env;
  while (*p) {
    const char *colon = strchr(p, ':');
    size_t dlen = colon ? (size_t)(colon - p) : strlen(p);
    if (dlen > 0 && dlen + 1 + strlen(name) + 1 <= out_cap) {
      memcpy(out, p, dlen);
      out[dlen] = '/';
      strcpy(out + dlen + 1, name);
      if (access(out, X_OK) == 0) return;
    }
    if (!colon) break;
    p = colon + 1;
  }
  out[0] = '\0';
}

#if !defined(SYS_close_range)
#if defined(__NR_close_range)
#define SYS_close_range __NR_close_range
#elif defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
#define SYS_close_range 436
#endif
#endif

static bool parse_decimal_fd_name(const char *name, size_t max_len, int *out_fd) {
  if (!name || max_len == 0 || name[0] == '\0') return false;
  uint32_t val = 0;
  size_t i = 0;
  for (; i < max_len && name[i] != '\0'; i++) {
    unsigned char c = (unsigned char)name[i];
    if (c < '0' || c > '9') return false;
    uint32_t digit = (uint32_t)(c - '0');
    if (val > (UINT32_MAX - digit) / 10u) return false;
    val = val * 10u + digit;
  }
  if (i == 0 || i == max_len || val > (uint32_t)INT_MAX) return false;
  *out_fd = (int)val;
  return true;
}

static bool close_fds_via_proc_self_fd(int min_fd) {
#ifdef SYS_getdents64
  enum { DIRENT64_RECLEN_OFF = 16, DIRENT64_NAME_OFF = 19 };
  int dir_fd = open("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dir_fd < 0) return false;
  union {
    uint64_t align;
    unsigned char bytes[4096];
  } buf;
  bool ok = true;
  for (;;) {
    long nread = syscall(SYS_getdents64, dir_fd, buf.bytes, sizeof(buf.bytes));
    if (nread < 0) {
      if (errno == EINTR) continue;
      ok = false;
      break;
    }
    if (nread == 0) break;
    size_t total = (size_t)nread;
    if (total > sizeof(buf.bytes)) {
      ok = false;
      break;
    }
    size_t off = 0;
    while (off + DIRENT64_NAME_OFF <= total) {
      uint16_t reclen = 0;
      memcpy(&reclen, buf.bytes + off + DIRENT64_RECLEN_OFF, sizeof(reclen));
      if (reclen <= DIRENT64_NAME_OFF || off + reclen > total) {
        ok = false;
        break;
      }
      const char *name_ptr = (const char *)(buf.bytes + off + DIRENT64_NAME_OFF);
      size_t name_cap = (size_t)reclen - DIRENT64_NAME_OFF;
      if (memchr(name_ptr, '\0', name_cap) == NULL) {
        ok = false;
        break;
      }
      int fd = -1;
      if (parse_decimal_fd_name(name_ptr, name_cap, &fd)) {
        if (fd >= min_fd && fd != dir_fd) {
          close(fd);
        }
      }
      off += reclen;
    }
    if (off != total) ok = false;
    if (!ok) break;
  }
  close(dir_fd);
  return ok;
#else
  (void)min_fd;
  return false;
#endif
}

static void close_fds_from(int min_fd) {
  if (min_fd < 0) min_fd = 0;
#ifdef SYS_close_range
  if (syscall(SYS_close_range, (unsigned int)min_fd, ~0U, 0U) == 0) return;
#endif
  if (close_fds_via_proc_self_fd(min_fd)) return;
  long max_fd = sysconf(_SC_OPEN_MAX);
  if (max_fd < 0 || max_fd > 65536) max_fd = 65536;
  for (int fd = min_fd; fd < (int)max_fd; fd++) {
    close(fd);
  }
}

/* Builds a minimal NULL-terminated envp pointing at existing environ strings matching
 * allowlist (first occurrence wins). Must be called before fork() with no heap allocation. */
static void build_allowlisted_envp(const char *const *allowlist,
                                   size_t allow_count,
                                   char **out_envp,
                                   size_t out_cap) {
  if (!out_envp || out_cap == 0) return;
  size_t out_len = 0;
  if (environ != NULL && allowlist != NULL) {
    for (char **ep = environ; *ep != NULL && out_len + 1 < out_cap; ep++) {
      char *entry = *ep;
      for (size_t i = 0; i < allow_count; i++) {
        const char *key = allowlist[i];
        if (!key || key[0] == '\0') continue;
        size_t klen = strlen(key);
        if (strncmp(entry, key, klen) == 0 && entry[klen] == '=') {
          bool dup = false;
          for (size_t j = 0; j < out_len; j++) {
            if (strncmp(out_envp[j], key, klen) == 0 && out_envp[j][klen] == '=') {
              dup = true;
              break;
            }
          }
          if (!dup) {
            out_envp[out_len++] = entry;
          }
          break;
        }
      }
    }
  }
  out_envp[out_len] = NULL;
}

static int move_fd_above(int fd, int min_target) {
  if (fd >= min_target) return fd;
  int moved = fcntl(fd, F_DUPFD_CLOEXEC, min_target);
  if (moved < 0) _exit(126);
  return moved;
}

static void dup2_retry_or_exit(int oldfd, int newfd) {
  for (;;) {
    if (dup2(oldfd, newfd) >= 0) return;
    if (errno != EINTR) _exit(126);
  }
}

void resolve_self_exe(char *out, size_t out_cap) {
  out[0] = '\0';
  ssize_t n = readlink("/proc/self/exe", out, out_cap - 1);
  if (n > 0 && (size_t)n < out_cap) {
    out[n] = '\0';
  } else {
    out[0] = '\0';
  }
}

#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif
#ifndef SECCOMP_RET_KILL_THREAD
#define SECCOMP_RET_KILL_THREAD 0x00000000U
#endif

static bool apply_seccomp_filter(struct sock_filter *prog, size_t n, bool retry_kill_thread) {
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
  if (!prog || n == 0u || n > 0xFFFFu) return false;
  struct sock_fprog fprog = {
      .len = (unsigned short)n,
      .filter = prog,
  };
  if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog, 0, 0) == 0) {
    return true;
  }
  if (retry_kill_thread && errno == EINVAL) {
    for (size_t i = 0; i < n; i++) {
      if (prog[i].code == (BPF_RET | BPF_K) && prog[i].k == SECCOMP_RET_KILL_PROCESS) {
        prog[i].k = SECCOMP_RET_KILL_THREAD;
      }
    }
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog, 0, 0) == 0) {
      return true;
    }
  }
  return false;
#else
  (void)prog;
  (void)n;
  (void)retry_kill_thread;
  return false;
#endif
}

static bool install_air_sandbox_seccomp(void) {
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__)) && \
    defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#if defined(__x86_64__)
  const uint32_t expected_arch = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
  const uint32_t expected_arch = AUDIT_ARCH_AARCH64;
#endif
  struct sock_filter prog[256];
  size_t n = 0u;

  #define SB_STMT(CODE, K) do {                                         \
    if (n >= sizeof(prog) / sizeof(prog[0])) return false;              \
    prog[n++] = (struct sock_filter)BPF_STMT((CODE), (K));              \
  } while (0)
  #define SB_JUMP(CODE, K, JT, JF) do {                                 \
    if (n >= sizeof(prog) / sizeof(prog[0])) return false;              \
    prog[n++] = (struct sock_filter)BPF_JUMP((CODE), (K), (JT), (JF));  \
  } while (0)
  #define SB_ALLOW(NR) do {                                             \
    SB_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(NR), 0, 1);           \
    SB_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);                        \
  } while (0)
  #define SB_ERRNO(NR, ERR) do {                                        \
    SB_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(NR), 0, 1);           \
    SB_STMT(BPF_RET | BPF_K,                                            \
            SECCOMP_RET_ERRNO | ((uint32_t)(ERR) & SECCOMP_RET_DATA));  \
  } while (0)

  /* Validate architecture and reject x32 ABI. */
  SB_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, arch));
  SB_JUMP(BPF_JMP | BPF_JEQ | BPF_K, expected_arch, 1, 0);
  SB_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);

  SB_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr));
#if defined(__x86_64__)
  SB_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000u, 0, 1);
  SB_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
#endif

  /* Enforce W^X: verify upper 32 bits of prot == 0 and reject PROT_EXEC on mmap/mprotect. */
#ifdef __NR_mmap
  SB_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_mmap, 0, 6);
  SB_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)(offsetof(struct seccomp_data, args[2]) + 4u));
  SB_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0u, 0, 3);
  SB_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, args[2]));
  SB_JUMP(BPF_JMP | BPF_JSET | BPF_K, (uint32_t)PROT_EXEC, 1, 0);
  SB_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
  SB_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ((uint32_t)EPERM & SECCOMP_RET_DATA));
#endif
#ifdef __NR_mprotect
  SB_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)__NR_mprotect, 0, 6);
  SB_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)(offsetof(struct seccomp_data, args[2]) + 4u));
  SB_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0u, 0, 3);
  SB_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, args[2]));
  SB_JUMP(BPF_JMP | BPF_JSET | BPF_K, (uint32_t)PROT_EXEC, 1, 0);
  SB_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
  SB_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ((uint32_t)EPERM & SECCOMP_RET_DATA));
#endif

  /* Strict allowlist for pure in-memory shader inspection & compilation over FD 3. */
#ifdef __NR_read
  SB_ALLOW(__NR_read);
#endif
#ifdef __NR_write
  SB_ALLOW(__NR_write);
#endif
#ifdef __NR_readv
  SB_ALLOW(__NR_readv);
#endif
#ifdef __NR_writev
  SB_ALLOW(__NR_writev);
#endif
#ifdef __NR_recvfrom
  SB_ALLOW(__NR_recvfrom);
#endif
#ifdef __NR_sendto
  SB_ALLOW(__NR_sendto);
#endif
#ifdef __NR_poll
  SB_ALLOW(__NR_poll);
#endif
#ifdef __NR_ppoll
  SB_ALLOW(__NR_ppoll);
#endif
#ifdef __NR_close
  SB_ALLOW(__NR_close);
#endif
#ifdef __NR_fstat
  SB_ALLOW(__NR_fstat);
#endif
#ifdef __NR_lseek
  SB_ALLOW(__NR_lseek);
#endif
#ifdef __NR_munmap
  SB_ALLOW(__NR_munmap);
#endif
#ifdef __NR_mremap
  SB_ALLOW(__NR_mremap);
#endif
#ifdef __NR_brk
  SB_ALLOW(__NR_brk);
#endif
#ifdef __NR_madvise
  SB_ALLOW(__NR_madvise);
#endif
#ifdef __NR_futex
  SB_ALLOW(__NR_futex);
#endif
#ifdef __NR_rt_sigaction
  SB_ALLOW(__NR_rt_sigaction);
#endif
#ifdef __NR_rt_sigprocmask
  SB_ALLOW(__NR_rt_sigprocmask);
#endif
#ifdef __NR_rt_sigreturn
  SB_ALLOW(__NR_rt_sigreturn);
#endif
#ifdef __NR_sigaltstack
  SB_ALLOW(__NR_sigaltstack);
#endif
#ifdef __NR_restart_syscall
  SB_ALLOW(__NR_restart_syscall);
#endif
#ifdef __NR_set_tid_address
  SB_ALLOW(__NR_set_tid_address);
#endif
#ifdef __NR_set_robust_list
  SB_ALLOW(__NR_set_robust_list);
#endif
#ifdef __NR_rseq
  SB_ALLOW(__NR_rseq);
#endif
#ifdef __NR_getpid
  SB_ALLOW(__NR_getpid);
#endif
#ifdef __NR_gettid
  SB_ALLOW(__NR_gettid);
#endif
#ifdef __NR_getuid
  SB_ALLOW(__NR_getuid);
#endif
#ifdef __NR_geteuid
  SB_ALLOW(__NR_geteuid);
#endif
#ifdef __NR_getgid
  SB_ALLOW(__NR_getgid);
#endif
#ifdef __NR_getegid
  SB_ALLOW(__NR_getegid);
#endif
#ifdef __NR_sched_yield
  SB_ALLOW(__NR_sched_yield);
#endif
#ifdef __NR_sched_getaffinity
  SB_ALLOW(__NR_sched_getaffinity);
#endif
#ifdef __NR_sysinfo
  SB_ALLOW(__NR_sysinfo);
#endif
#ifdef __NR_uname
  SB_ALLOW(__NR_uname);
#endif
#ifdef __NR_clock_gettime
  SB_ALLOW(__NR_clock_gettime);
#endif
#ifdef __NR_gettimeofday
  SB_ALLOW(__NR_gettimeofday);
#endif
#ifdef __NR_nanosleep
  SB_ALLOW(__NR_nanosleep);
#endif
#ifdef __NR_clock_nanosleep
  SB_ALLOW(__NR_clock_nanosleep);
#endif
#ifdef __NR_getrandom
  SB_ALLOW(__NR_getrandom);
#endif
#ifdef __NR_setitimer
  SB_ALLOW(__NR_setitimer);
#endif
#ifdef __NR_alarm
  SB_ALLOW(__NR_alarm);
#endif
#ifdef __NR_exit
  SB_ALLOW(__NR_exit);
#endif
#ifdef __NR_exit_group
  SB_ALLOW(__NR_exit_group);
#endif

  /* Deny benign runtime probes cleanly without granting FS/net/proc access. */
#ifdef __NR_openat
  SB_ERRNO(__NR_openat, EACCES);
#endif
#ifdef __NR_open
  SB_ERRNO(__NR_open, EACCES);
#endif
#ifdef __NR_openat2
  SB_ERRNO(__NR_openat2, ENOSYS);
#endif
#ifdef __NR_statx
  SB_ERRNO(__NR_statx, EACCES);
#endif
#ifdef __NR_newfstatat
  SB_ERRNO(__NR_newfstatat, EACCES);
#endif
#ifdef __NR_stat
  SB_ERRNO(__NR_stat, EACCES);
#endif
#ifdef __NR_lstat
  SB_ERRNO(__NR_lstat, EACCES);
#endif
#ifdef __NR_access
  SB_ERRNO(__NR_access, EACCES);
#endif
#ifdef __NR_faccessat
  SB_ERRNO(__NR_faccessat, EACCES);
#endif
#ifdef __NR_faccessat2
  SB_ERRNO(__NR_faccessat2, EACCES);
#endif
#ifdef __NR_readlink
  SB_ERRNO(__NR_readlink, EACCES);
#endif
#ifdef __NR_readlinkat
  SB_ERRNO(__NR_readlinkat, EACCES);
#endif
#ifdef __NR_getcwd
  SB_ERRNO(__NR_getcwd, EACCES);
#endif
#ifdef __NR_ioctl
  SB_ERRNO(__NR_ioctl, ENOTTY);
#endif
#ifdef __NR_fcntl
  SB_ERRNO(__NR_fcntl, EPERM);
#endif
#ifdef __NR_prctl
  SB_ERRNO(__NR_prctl, EPERM);
#endif
#ifdef __NR_clone3
  SB_ERRNO(__NR_clone3, ENOSYS);
#endif
#ifdef __NR_clone
  SB_ERRNO(__NR_clone, EPERM);
#endif
#ifdef __NR_socket
  SB_ERRNO(__NR_socket, EPERM);
#endif
#ifdef __NR_socketpair
  SB_ERRNO(__NR_socketpair, EPERM);
#endif
#ifdef __NR_connect
  SB_ERRNO(__NR_connect, EPERM);
#endif

  SB_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
  #undef SB_STMT
  #undef SB_JUMP
  #undef SB_ALLOW
  #undef SB_ERRNO

  return apply_seccomp_filter(prog, n, true);
#else
  return false;
#endif
}

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#endif
#ifndef __NR_landlock_add_rule
#define __NR_landlock_add_rule 445
#endif
#ifndef __NR_landlock_restrict_self
#define __NR_landlock_restrict_self 446
#endif

typedef struct {
  uint64_t handled_access_fs;
} vk_ll_ruleset_attr_t;

typedef struct __attribute__((packed)) {
  uint64_t allowed_access;
  int32_t parent_fd;
} vk_ll_path_beneath_t;

static void ll_allow_path(int ruleset_fd, const char *path, uint64_t access_mask, bool is_dir_only) {
  if (!path || path[0] == '\0' || access_mask == 0ULL) return;
  int fd = open(path, O_PATH | O_CLOEXEC);
  if (fd < 0) return;
  struct stat st;
  if (fstat(fd, &st) == 0) {
    uint64_t eff = access_mask;
    if (!S_ISDIR(st.st_mode)) {
      if (is_dir_only) {
        close(fd);
        return;
      }
      /* Strip directory-only Landlock rights for regular files (required by kernel ABI). */
      eff &= (1ULL << 0) | (1ULL << 1) | (1ULL << 2) | (1ULL << 14);
    }
    if (eff != 0ULL) {
      vk_ll_path_beneath_t pb = {.allowed_access = eff, .parent_fd = fd};
      (void)syscall(__NR_landlock_add_rule, ruleset_fd, 1 /* PATH_BENEATH */, &pb, 0);
    }
  }
  close(fd);
}

static bool install_glslang_landlock(const char *glslang_path, const char *tmp_dir) {
  long abi = syscall(__NR_landlock_create_ruleset, NULL, 0, 1u /* VERSION */);
  if (abi < 1) {
    return (errno == ENOSYS || errno == EOPNOTSUPP);
  }
  uint64_t all_fs = (1ULL << 13) - 1ULL; /* ABI v1 bits 0..12 */
  if (abi >= 2) all_fs |= (1ULL << 13);  /* LANDLOCK_ACCESS_FS_REFER */
  if (abi >= 3) all_fs |= (1ULL << 14);  /* LANDLOCK_ACCESS_FS_TRUNCATE */
  if (abi >= 5) all_fs |= (1ULL << 15);  /* LANDLOCK_ACCESS_FS_IOCTL_DEV */
  vk_ll_ruleset_attr_t attr = {.handled_access_fs = all_fs};
  int rfd = (int)syscall(__NR_landlock_create_ruleset, &attr, sizeof(attr), 0u);
  if (rfd < 0) {
    return (errno == ENOSYS || errno == EOPNOTSUPP);
  }
  uint64_t ro_exec = (1ULL << 0) | (1ULL << 2) | (1ULL << 3); /* EXEC | READ_FILE | READ_DIR */
  uint64_t rw_tmp = (1ULL << 1) | (1ULL << 2) | (1ULL << 3) | (1ULL << 5) | (1ULL << 8);
  if (abi >= 3) rw_tmp |= (1ULL << 14);

  ll_allow_path(rfd, glslang_path, ro_exec, false);
  char resolved[PATH_MAX];
  if (glslang_path && realpath(glslang_path, resolved)) {
    ll_allow_path(rfd, resolved, ro_exec, false);
  }
  static const char *const k_ro_lib_dirs[] = {
      "/lib", "/lib64", "/usr/lib", "/usr/lib64", "/usr/local/lib",
  };
  for (size_t i = 0; i < sizeof(k_ro_lib_dirs) / sizeof(k_ro_lib_dirs[0]); i++) {
    ll_allow_path(rfd, k_ro_lib_dirs[i], ro_exec, false);
  }
  static const char *const k_ro_cfg[] = {
      "/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d",
      "/etc/ld-musl-aarch64.path", "/etc/ld-musl-x86_64.path",
  };
  for (size_t i = 0; i < sizeof(k_ro_cfg) / sizeof(k_ro_cfg[0]); i++) {
    ll_allow_path(rfd, k_ro_cfg[i], (1ULL << 2) | (1ULL << 3), false);
  }
  ll_allow_path(rfd, "/dev/null", (1ULL << 1) | (1ULL << 2), false);
  ll_allow_path(rfd, tmp_dir, rw_tmp, true);

  long rc = syscall(__NR_landlock_restrict_self, rfd, 0u);
  close(rfd);
  return rc == 0;
}
#endif

static bool validate_glsl_no_includes(const char *glsl, size_t len) {
  if (!glsl || len == 0u || len > KIDO_AIR2_MAX_GLSL_BYTES) return false;
  if (memchr(glsl, '\0', len) != NULL) return false;
  /* Reject GLSL include extension tokens anywhere in the text. */
  static const char *const k_bad_tokens[] = {
      "GL_GOOGLE_include_directive",
      "GL_GOOGLE_cpp_style_line_directive",
      "GL_ARB_shading_language_include",
      "include_directive",
  };
  for (size_t ti = 0; ti < sizeof(k_bad_tokens) / sizeof(k_bad_tokens[0]); ti++) {
    const char *tok = k_bad_tokens[ti];
    size_t tlen = strlen(tok);
    if (tlen <= len) {
      for (size_t pos = 0; pos <= len - tlen; pos++) {
        if (glsl[pos] == tok[0] && memcmp(glsl + pos, tok, tlen) == 0) return false;
      }
    }
  }
  /* Reject any preprocessor #include directive or quoted #line directive. */
  size_t i = 0u;
  while (i < len) {
    while (i < len && (glsl[i] == ' ' || glsl[i] == '\t' || glsl[i] == '\r')) i++;
    if (i < len && glsl[i] == '#') {
      i++;
      while (i < len && (glsl[i] == ' ' || glsl[i] == '\t')) i++;
      if (len - i >= 7u && memcmp(glsl + i, "include", 7u) == 0) {
        size_t after = i + 7u;
        if (after == len || glsl[after] == ' ' || glsl[after] == '\t' ||
            glsl[after] == '"' || glsl[after] == '<' || glsl[after] == '\r' ||
            glsl[after] == '\n') {
          return false;
        }
      }
      if (len - i >= 4u && memcmp(glsl + i, "line", 4u) == 0) {
        size_t j = i + 4u;
        if (j < len && (glsl[j] == ' ' || glsl[j] == '\t')) {
          while (j < len && glsl[j] != '\n') {
            if (glsl[j] == '"') return false;
            j++;
          }
        }
      }
    }
    while (i < len && glsl[i] != '\n') i++;
    if (i < len && glsl[i] == '\n') i++;
  }
  return true;
}

static bool install_glslang_seccomp(void) {
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
#if defined(__x86_64__)
  const uint32_t expected_arch = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
  const uint32_t expected_arch = AUDIT_ARCH_AARCH64;
#endif
  struct sock_filter prog[256];
  size_t n = 0u;

  #define GL_STMT(CODE, K) do {                                         \
    if (n >= sizeof(prog) / sizeof(prog[0])) return false;              \
    prog[n++] = (struct sock_filter)BPF_STMT((CODE), (K));              \
  } while (0)
  #define GL_JUMP(CODE, K, JT, JF) do {                                 \
    if (n >= sizeof(prog) / sizeof(prog[0])) return false;              \
    prog[n++] = (struct sock_filter)BPF_JUMP((CODE), (K), (JT), (JF));  \
  } while (0)
  #define GL_ALLOW(NR) do {                                             \
    GL_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(NR), 0, 1);           \
    GL_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);                        \
  } while (0)
  #define GL_ERRNO(NR, ERR) do {                                        \
    GL_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(NR), 0, 1);           \
    GL_STMT(BPF_RET | BPF_K,                                            \
            SECCOMP_RET_ERRNO | ((uint32_t)(ERR) & SECCOMP_RET_DATA));  \
  } while (0)

  GL_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, arch));
  GL_JUMP(BPF_JMP | BPF_JEQ | BPF_K, expected_arch, 1, 0);
  GL_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);

  GL_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr));
#if defined(__x86_64__)
  GL_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000u, 0, 1);
  GL_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
#endif

  /* Default-deny allowlist for execve(glslangValidator) + dynamic loader + single-threaded compile. */
#ifdef __NR_execve
  GL_ALLOW(__NR_execve);
#endif
#ifdef __NR_read
  GL_ALLOW(__NR_read);
#endif
#ifdef __NR_write
  GL_ALLOW(__NR_write);
#endif
#ifdef __NR_readv
  GL_ALLOW(__NR_readv);
#endif
#ifdef __NR_writev
  GL_ALLOW(__NR_writev);
#endif
#ifdef __NR_pread64
  GL_ALLOW(__NR_pread64);
#endif
#ifdef __NR_pwrite64
  GL_ALLOW(__NR_pwrite64);
#endif
#ifdef __NR_lseek
  GL_ALLOW(__NR_lseek);
#endif
#ifdef __NR_close
  GL_ALLOW(__NR_close);
#endif
#ifdef __NR_openat
  GL_ALLOW(__NR_openat);
#endif
#ifdef __NR_open
  GL_ALLOW(__NR_open);
#endif
#ifdef __NR_fstat
  GL_ALLOW(__NR_fstat);
#endif
#ifdef __NR_newfstatat
  GL_ALLOW(__NR_newfstatat);
#endif
#ifdef __NR_statx
  GL_ALLOW(__NR_statx);
#endif
#ifdef __NR_stat
  GL_ALLOW(__NR_stat);
#endif
#ifdef __NR_lstat
  GL_ALLOW(__NR_lstat);
#endif
#ifdef __NR_faccessat
  GL_ALLOW(__NR_faccessat);
#endif
#ifdef __NR_faccessat2
  GL_ALLOW(__NR_faccessat2);
#endif
#ifdef __NR_access
  GL_ALLOW(__NR_access);
#endif
#ifdef __NR_readlinkat
  GL_ALLOW(__NR_readlinkat);
#endif
#ifdef __NR_readlink
  GL_ALLOW(__NR_readlink);
#endif
#ifdef __NR_fcntl
  GL_ALLOW(__NR_fcntl);
#endif
#ifdef __NR_ftruncate
  GL_ALLOW(__NR_ftruncate);
#endif
#ifdef __NR_dup
  GL_ALLOW(__NR_dup);
#endif
#ifdef __NR_dup2
  GL_ALLOW(__NR_dup2);
#endif
#ifdef __NR_dup3
  GL_ALLOW(__NR_dup3);
#endif
#ifdef __NR_getcwd
  GL_ALLOW(__NR_getcwd);
#endif
#ifdef __NR_brk
  GL_ALLOW(__NR_brk);
#endif
#ifdef __NR_mmap
  GL_ALLOW(__NR_mmap);
#endif
#ifdef __NR_munmap
  GL_ALLOW(__NR_munmap);
#endif
#ifdef __NR_mremap
  GL_ALLOW(__NR_mremap);
#endif
#ifdef __NR_mprotect
  GL_ALLOW(__NR_mprotect);
#endif
#ifdef __NR_madvise
  GL_ALLOW(__NR_madvise);
#endif
#ifdef __NR_arch_prctl
  GL_ALLOW(__NR_arch_prctl);
#endif
#ifdef __NR_set_tid_address
  GL_ALLOW(__NR_set_tid_address);
#endif
#ifdef __NR_set_robust_list
  GL_ALLOW(__NR_set_robust_list);
#endif
#ifdef __NR_futex
  GL_ALLOW(__NR_futex);
#endif
#ifdef __NR_getpid
  GL_ALLOW(__NR_getpid);
#endif
#ifdef __NR_gettid
  GL_ALLOW(__NR_gettid);
#endif
#ifdef __NR_getuid
  GL_ALLOW(__NR_getuid);
#endif
#ifdef __NR_geteuid
  GL_ALLOW(__NR_geteuid);
#endif
#ifdef __NR_getgid
  GL_ALLOW(__NR_getgid);
#endif
#ifdef __NR_getegid
  GL_ALLOW(__NR_getegid);
#endif
#ifdef __NR_getrandom
  GL_ALLOW(__NR_getrandom);
#endif
#ifdef __NR_clock_gettime
  GL_ALLOW(__NR_clock_gettime);
#endif
#ifdef __NR_gettimeofday
  GL_ALLOW(__NR_gettimeofday);
#endif
#ifdef __NR_uname
  GL_ALLOW(__NR_uname);
#endif
#ifdef __NR_sysinfo
  GL_ALLOW(__NR_sysinfo);
#endif
#ifdef __NR_sched_getaffinity
  GL_ALLOW(__NR_sched_getaffinity);
#endif
#ifdef __NR_rt_sigaction
  GL_ALLOW(__NR_rt_sigaction);
#endif
#ifdef __NR_rt_sigprocmask
  GL_ALLOW(__NR_rt_sigprocmask);
#endif
#ifdef __NR_rt_sigreturn
  GL_ALLOW(__NR_rt_sigreturn);
#endif
#ifdef __NR_sigaltstack
  GL_ALLOW(__NR_sigaltstack);
#endif
#ifdef __NR_exit
  GL_ALLOW(__NR_exit);
#endif
#ifdef __NR_exit_group
  GL_ALLOW(__NR_exit_group);
#endif

  /* Benign libc startup probes denied cleanly with ERRNO. */
#ifdef __NR_ioctl
  GL_ERRNO(__NR_ioctl, ENOTTY);
#endif
#ifdef __NR_rseq
  GL_ERRNO(__NR_rseq, ENOSYS);
#endif
#ifdef __NR_prctl
  GL_ERRNO(__NR_prctl, EPERM);
#endif
#ifdef __NR_clone3
  GL_ERRNO(__NR_clone3, ENOSYS);
#endif
#ifdef __NR_clone
  GL_ERRNO(__NR_clone, EPERM);
#endif
#ifdef __NR_prlimit64
  GL_ERRNO(__NR_prlimit64, EPERM);
#endif
#ifdef __NR_getrlimit
  GL_ERRNO(__NR_getrlimit, EPERM);
#endif
#ifdef __NR_statfs
  GL_ERRNO(__NR_statfs, EACCES);
#endif
#ifdef __NR_fstatfs
  GL_ERRNO(__NR_fstatfs, EACCES);
#endif

  GL_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
  #undef GL_STMT
  #undef GL_JUMP
  #undef GL_ALLOW
  #undef GL_ERRNO

  return apply_seccomp_filter(prog, n, true);
#else
  return false;
#endif
}

typedef enum {
  AIR_SB_OP_COMPILE_METALLIB = 1u,
  AIR_SB_OP_INSPECT_METALLIB = 2u,
  AIR_SB_OP_INSPECT_MSL = 3u,
  AIR_SB_OP_FIND_METALLIB_FN = 4u,
  AIR_SB_OP_COMPILE_MSL_GLSL = 5u,
} air_sb_op_t;

#define AIR_SB_FLAG_GRAPHICS (1u << 0)
#define AIR_SB_MAX_MACROS_BYTES (8u * 1024u * 1024u)

typedef struct {
  uint32_t op;
  uint32_t flags;
  uint32_t data_len;
  uint32_t name_len;
  uint32_t num_macros;
  uint32_t macros_len;
  uint32_t max_out_len;
  uint32_t timeout_ms;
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
  uint32_t reserved;
} air_sb_resp_t;

void air_sandbox_kill(worker_t *w) {
  if (w->air_sb_fd >= 0) {
    close(w->air_sb_fd);
    w->air_sb_fd = -1;
  }
  if (w->air_sb_pid > 0) {
    kill(w->air_sb_pid, SIGKILL);
    int st = 0;
    while (waitpid(w->air_sb_pid, &st, 0) < 0 && errno == EINTR) {}
    w->air_sb_pid = -1;
  }
  w->air_sb_client_id = 0u;
}

static bool sb_send_all_deadline(int fd, const void *buf, size_t len, bool has_deadline, uint64_t deadline) {
  const uint8_t *p = (const uint8_t *)buf;
  size_t done = 0;
  while (done < len) {
    int rem_ms = -1;
    if (has_deadline) {
      uint64_t now = monotonic_ns();
      if (now >= deadline) return false;
      uint64_t diff_ms = (deadline - now) / 1000000ULL;
      rem_ms = (diff_ms > (uint64_t)INT_MAX) ? INT_MAX : (int)diff_ms;
      if (rem_ms < 1) rem_ms = 1;
    }
    struct pollfd pfd = {.fd = fd, .events = POLLOUT};
    int pr = poll(&pfd, 1, rem_ms);
    if (pr < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (pr == 0) {
      if (has_deadline && monotonic_ns() >= deadline) return false;
      continue;
    }
    ssize_t n = send(fd, p + done, len - done, MSG_NOSIGNAL | MSG_DONTWAIT);
    if (n < 0) {
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
      return false;
    }
    if (n == 0) return false;
    done += (size_t)n;
  }
  return true;
}

static bool sb_recv_all_deadline(int fd, void *buf, size_t len, bool has_deadline, uint64_t deadline) {
  uint8_t *p = (uint8_t *)buf;
  size_t done = 0;
  while (done < len) {
    int rem_ms = -1;
    if (has_deadline) {
      uint64_t now = monotonic_ns();
      if (now >= deadline) return false;
      uint64_t diff_ms = (deadline - now) / 1000000ULL;
      rem_ms = (diff_ms > (uint64_t)INT_MAX) ? INT_MAX : (int)diff_ms;
      if (rem_ms < 1) rem_ms = 1;
    }
    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    int pr = poll(&pfd, 1, rem_ms);
    if (pr < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (pr == 0) {
      if (has_deadline && monotonic_ns() >= deadline) return false;
      continue;
    }
    ssize_t n = recv(fd, p + done, len - done, MSG_DONTWAIT);
    if (n < 0) {
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
      return false;
    }
    if (n == 0) return false;
    done += (size_t)n;
  }
  return true;
}

static bool air_sandbox_ensure_started(worker_t *w, char *err_buf, size_t err_cap) {
  /* Isolate --air-sandbox across clients and across unowned checkpoint fallback compiles. */
  if (w->air_sb_fd >= 0 && w->air_sb_pid > 0) {
    if (w->cur_rpc_client_id != 0u && w->air_sb_client_id == w->cur_rpc_client_id) {
      return true;
    }
    air_sandbox_kill(w);
  }
  if (w->self_exe[0] == '\0') {
    snprintf(err_buf, err_cap, "unable to resolve self executable for AIR sandbox");
    return false;
  }
  int sv[2];
  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
    snprintf(err_buf, err_cap, "socketpair for AIR sandbox failed");
    return false;
  }
  static const char *const k_air_sb_env_allowlist[] = {
      "KIDO_AIR2_LIB",
      "AIR2_LIB",
      "PATH",
      "TMPDIR",
      "KIDO_VK_DEBUG_SHADER",
  };
  char *sb_envp[(sizeof(k_air_sb_env_allowlist) / sizeof(k_air_sb_env_allowlist[0])) + 1];
  build_allowlisted_envp(k_air_sb_env_allowlist,
                         sizeof(k_air_sb_env_allowlist) / sizeof(k_air_sb_env_allowlist[0]),
                         sb_envp,
                         sizeof(sb_envp) / sizeof(sb_envp[0]));
  pid_t parent_pid = getpid();
  pid_t pid = fork();
  if (pid < 0) {
    close(sv[0]);
    close(sv[1]);
    snprintf(err_buf, err_cap, "fork for AIR sandbox failed");
    return false;
  }
  if (pid == 0) {
    close(sv[0]);
    if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0) _exit(126);
    if (getppid() != parent_pid) _exit(1);
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) _exit(126);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(126);
    int sock_src = move_fd_above(sv[1], 4);
    int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (devnull < 0) _exit(126);
    int dn_src = move_fd_above(devnull, 4);
    dup2_retry_or_exit(dn_src, STDIN_FILENO);
    dup2_retry_or_exit(dn_src, STDOUT_FILENO);
    dup2_retry_or_exit(dn_src, STDERR_FILENO);
    /* Pin sandbox IPC socket to FD 3 and close all higher FDs (GPU/DRM/SHM/control). */
    dup2_retry_or_exit(sock_src, 3);
    if (fcntl(3, F_SETFD, 0) < 0) _exit(126);
    close_fds_from(4);
    struct rlimit rl_as = {2048ULL << 20, 2048ULL << 20};
    struct rlimit rl_fsize = {0, 0};
    struct rlimit rl_core = {0, 0};
    struct rlimit rl_nofile = {64, 64};
    if (setrlimit(RLIMIT_AS, &rl_as) != 0) _exit(126);
    if (setrlimit(RLIMIT_FSIZE, &rl_fsize) != 0) _exit(126);
    if (setrlimit(RLIMIT_CORE, &rl_core) != 0) _exit(126);
    if (setrlimit(RLIMIT_NOFILE, &rl_nofile) != 0) _exit(126);
    char *argv[] = {w->self_exe, "--air-sandbox", "--sandbox-fd", "3", NULL};
    execve(w->self_exe, argv, sb_envp);
    _exit(127);
  }
  close(sv[1]);
  w->air_sb_fd = sv[0];
  w->air_sb_pid = pid;
  w->air_sb_client_id = w->cur_rpc_client_id;
  return true;
}

static bool air_sandbox_rpc(worker_t *w,
                            const air_sb_req_t *req_in,
                            const void *data,
                            const char *fn_name,
                            const void *macros_blob,
                            size_t max_resp_bytes,
                            air_sb_resp_t *out_resp,
                            uint8_t **out_payload,
                            char *err_buf,
                            size_t err_cap) {
  memset(out_resp, 0, sizeof(*out_resp));
  if (out_payload) *out_payload = NULL;
  if (!air_sandbox_ensure_started(w, err_buf, err_cap)) return false;

  air_sb_req_t req = *req_in;
  uint64_t timeout_ms = w->compile_timeout_ms ? w->compile_timeout_ms : KMTL_DEF_COMPILE_MS;
  req.timeout_ms = (timeout_ms > UINT32_MAX) ? UINT32_MAX : (uint32_t)timeout_ms;

  uint64_t now = monotonic_ns();
  uint64_t add = (timeout_ms > UINT64_MAX / 1000000ULL) ? UINT64_MAX : (timeout_ms * 1000000ULL);
  uint64_t deadline = (add > UINT64_MAX - now) ? UINT64_MAX : (now + add);

  if (!sb_send_all_deadline(w->air_sb_fd, &req, sizeof(req), true, deadline) ||
      (req.data_len > 0u && !sb_send_all_deadline(w->air_sb_fd, data, req.data_len, true, deadline)) ||
      (req.name_len > 0u && !sb_send_all_deadline(w->air_sb_fd, fn_name, req.name_len, true, deadline)) ||
      (req.macros_len > 0u && !sb_send_all_deadline(w->air_sb_fd, macros_blob, req.macros_len, true, deadline))) {
    air_sandbox_kill(w);
    snprintf(err_buf, err_cap, "AIR compiler sandbox timed out or crashed while sending input");
    return false;
  }

  air_sb_resp_t resp;
  memset(&resp, 0, sizeof(resp));
  if (!sb_recv_all_deadline(w->air_sb_fd, &resp, sizeof(resp), true, deadline)) {
    air_sandbox_kill(w);
    snprintf(err_buf, err_cap, "AIR compiler sandbox crashed, exceeded memory limit, or timed out");
    return false;
  }

  if (!resp.ok) {
    size_t elen = resp.payload_len;
    if (elen > 4096u) {
      air_sandbox_kill(w);
      snprintf(err_buf, err_cap, "AIR compiler sandbox protocol error");
      return false;
    }
    char tmp[4097];
    if (elen > 0u && !sb_recv_all_deadline(w->air_sb_fd, tmp, elen, true, deadline)) {
      air_sandbox_kill(w);
      snprintf(err_buf, err_cap, "AIR compiler sandbox truncated error");
      return false;
    }
    tmp[elen] = '\0';
    snprintf(err_buf, err_cap, "%s", elen > 0u ? tmp : "AIR sandbox operation failed");
    return false;
  }

  if (resp.payload_len > max_resp_bytes) {
    air_sandbox_kill(w);
    snprintf(err_buf, err_cap, "AIR compiler sandbox returned oversized payload");
    return false;
  }
  uint8_t *buf = NULL;
  if (resp.payload_len > 0u) {
    size_t alloc_sz = resp.payload_len + 1u;
    buf = (uint8_t *)malloc(alloc_sz);
    if (!buf) {
      air_sandbox_kill(w);
      snprintf(err_buf, err_cap, "host OOM receiving payload from AIR sandbox");
      return false;
    }
    if (!sb_recv_all_deadline(w->air_sb_fd, buf, resp.payload_len, true, deadline)) {
      free(buf);
      air_sandbox_kill(w);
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
  if (!air_sandbox_rpc(w, &req, mlib, NULL, NULL, lim, &resp, &pay, err_buf, err_cap)) {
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
  if (!air_sandbox_rpc(w, &req, src, NULL, NULL, lim, &resp, &pay, err_buf, err_cap)) {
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
  if (!air_sandbox_rpc(w, &req, mlib, fn_name, NULL, 0u, &resp, NULL, err_buf, err_cap)) {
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
  for (size_t i = 0; i < num_macros; i++) {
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
    for (size_t i = 0; i < num_macros; i++) {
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
  bool ok = air_sandbox_rpc(w, &req, src, fn_name, mblob, KIDO_AIR2_MAX_GLSL_BYTES,
                            &resp, &pay, err_buf, err_cap);
  free(mblob);
  if (!ok) return false;
  if (!pay || resp.payload_len == 0u) {
    free(pay);
    snprintf(err_buf, err_cap, "AIR compiler sandbox returned empty GLSL");
    return false;
  }
  out->glsl = (char *)pay;
  out->bytes = resp.payload_len;
  out->binding_mask = resp.binding_mask;
  out->readonly_mask = resp.readonly_mask;
  out->mtl_fn_type = resp.mtl_fn_type;
  return true;
}

bool compile_metallib_sandboxed(worker_t *w,
                                       const uint8_t *mlib,
                                       size_t mlib_len,
                                       const char *fn_name,
                                       const air2_target_caps_t *caps,
                                       kido_air2_spirv_t *out,
                                       char *err_buf,
                                       size_t err_cap) {
  memset(out, 0, sizeof(*out));
  size_t name_len = fn_name ? strlen(fn_name) : 0u;
  if (!mlib || mlib_len == 0u || mlib_len > KIDO_METALLIB_MAX_BYTES ||
      name_len == 0u || name_len > KMTL_MAX_FN_NAME_LEN || !caps) {
    snprintf(err_buf, err_cap, "invalid metallib compile request");
    return false;
  }
  air_sb_req_t req;
  memset(&req, 0, sizeof(req));
  req.op = AIR_SB_OP_COMPILE_METALLIB;
  req.flags = w->has_graphics ? AIR_SB_FLAG_GRAPHICS : 0u;
  req.caps = *caps;
  req.data_len = (uint32_t)mlib_len;
  req.name_len = (uint32_t)name_len;

  air_sb_resp_t resp;
  uint8_t *pay = NULL;
  if (!air_sandbox_rpc(w, &req, mlib, fn_name, NULL, KIDO_AIR2_MAX_SPIRV_BYTES,
                       &resp, &pay, err_buf, err_cap)) {
    return false;
  }
  if (!pay || resp.payload_len < 20u || (resp.payload_len & 3u) != 0u) {
    free(pay);
    air_sandbox_kill(w);
    snprintf(err_buf, err_cap, "AIR compiler sandbox returned invalid SPIR-V size");
    return false;
  }
  if (resp.immediate_size != 0u &&
      (resp.immediate_size < 4u || resp.immediate_size > KIDO_AIR2_MAX_IMMEDIATE_BYTES ||
       (resp.immediate_size & 3u) != 0u || resp.immediate_slot >= KMTL_MAX_BUFFER_SLOTS ||
       (resp.binding_mask & (1u << resp.immediate_slot)) != 0u)) {
    free(pay);
    air_sandbox_kill(w);
    snprintf(err_buf, err_cap, "AIR compiler sandbox returned invalid immediate push constant metadata");
    return false;
  }
  out->words = (uint32_t *)pay;
  out->bytes = resp.payload_len;
  out->binding_mask = resp.binding_mask;
  out->readonly_mask = resp.readonly_mask;
  out->mtl_fn_type = resp.mtl_fn_type;
  out->immediate_slot = resp.immediate_slot;
  out->immediate_size = resp.immediate_size;
  return true;
}

static bool sb_send_err(int fd, const char *err) {
  const char *msg = (err && err[0] != '\0') ? err : "AIR sandbox error";
  size_t elen = strlen(msg);
  if (elen > 4096u) elen = 4096u;
  air_sb_resp_t resp;
  memset(&resp, 0, sizeof(resp));
  resp.ok = 0;
  resp.payload_len = (uint32_t)elen;
  return write_full(fd, &resp, sizeof(resp)) && (elen == 0u || write_full(fd, msg, elen));
}

int run_air_sandbox(int fd) {
  if (fd < 0) return 2;
  if (fd != 3) {
    int moved = move_fd_above(fd, 4);
    dup2_retry_or_exit(moved, 3);
    close(moved);
    fd = 3;
  }
  close_fds_from(4);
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
  /* Close any stray FDs opened during dlopen and enforce strict rlimits + seccomp. */
  close_fds_from(4);
  struct rlimit rl_nofile = {16, 16};
  struct rlimit rl_core = {0, 0};
  struct rlimit rl_fsize = {0, 0};
  if (setrlimit(RLIMIT_CORE, &rl_core) != 0 ||
      setrlimit(RLIMIT_FSIZE, &rl_fsize) != 0 ||
      setrlimit(RLIMIT_NOFILE, &rl_nofile) != 0) {
    kido_air2_session_destroy(&sess);
    close(fd);
    return 126;
  }
  if (!install_air_sandbox_seccomp()) {
    kido_air2_session_destroy(&sess);
    close(fd);
    return 126;
  }

  for (;;) {
    air_sb_req_t req;
    if (!read_full(fd, &req, sizeof(req))) break;
    if (req.data_len == 0u || req.data_len > KIDO_METALLIB_MAX_BYTES ||
        req.name_len > KMTL_MAX_FN_NAME_LEN || req.num_macros > 1024u ||
        req.macros_len > AIR_SB_MAX_MACROS_BYTES) {
      break;
    }
    if ((req.op == AIR_SB_OP_INSPECT_MSL || req.op == AIR_SB_OP_COMPILE_MSL_GLSL) &&
        req.data_len > KMTL_MAX_LIB_SOURCE_BYTES) {
      break;
    }
    uint8_t *data = (uint8_t *)malloc((size_t)req.data_len + 1u);
    if (!data) break;
    char fn_name[KMTL_MAX_FN_NAME_LEN + 1u];
    fn_name[0] = '\0';
    uint8_t *mblob = NULL;
    if (req.macros_len > 0u) {
      mblob = (uint8_t *)malloc(req.macros_len);
      if (!mblob) {
        free(data);
        break;
      }
    }
    if (!read_full(fd, data, req.data_len) ||
        (req.name_len > 0u && !read_full(fd, fn_name, req.name_len)) ||
        (req.macros_len > 0u && !read_full(fd, mblob, req.macros_len))) {
      free(mblob);
      free(data);
      break;
    }
    data[req.data_len] = '\0';
    fn_name[req.name_len] = '\0';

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
    bool cont = true;

    if (req.op == AIR_SB_OP_COMPILE_METALLIB) {
      if (req.name_len == 0u) {
        cont = sb_send_err(fd, "missing function name");
      } else {
        kido_air2_spirv_t ar = {0};
        bool ok = kido_air2_compile_metallib(&sess, data, req.data_len, fn_name,
                                               &req.caps, &ar, err, sizeof(err));
        if (ok && ar.bytes >= 20u && (ar.bytes & 3u) == 0u && ar.bytes <= KIDO_AIR2_MAX_SPIRV_BYTES) {
          air_sb_resp_t resp;
          memset(&resp, 0, sizeof(resp));
          resp.ok = 1;
          resp.binding_mask = ar.binding_mask;
          resp.readonly_mask = ar.readonly_mask;
          resp.mtl_fn_type = ar.mtl_fn_type;
          resp.immediate_slot = ar.immediate_slot;
          resp.immediate_size = ar.immediate_size;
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
    } else if (req.op == AIR_SB_OP_INSPECT_METALLIB || req.op == AIR_SB_OP_INSPECT_MSL) {
      size_t max_names = (req.max_out_len > KMTL_MAX_OUT_PAYLOAD) ? KMTL_MAX_OUT_PAYLOAD : req.max_out_len;
      char *names_buf = NULL;
      size_t names_len = 0u;
      bool ok = (req.op == AIR_SB_OP_INSPECT_METALLIB)
                    ? kido_air2_inspect_metallib_names_ex(data, req.data_len, allow_gfx,
                                                            &names_buf, &names_len, max_names, err, sizeof(err))
                    : kido_air2_inspect_msl_names((const char *)data, req.data_len, allow_gfx,
                                                    &names_buf, &names_len, max_names, err, sizeof(err));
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
          kido_air2_find_metallib_fn_type(data, req.data_len, fn_name, &ft, err, sizeof(err))) {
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
        for (uint32_t i = 0; i < req.num_macros && mok; i++) {
          if (off + 8u > req.macros_len) { mok = false; break; }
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
        bool ok = kido_air2_compile_msl_glsl(&sess, (const char *)data, req.data_len,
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
    } else {
      cont = false;
    }

    alarm(0u);
    free(mblob);
    free(data);
    if (!cont) break;
  }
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
      .max_workgroup_memory = w->props.limits.maxComputeSharedMemorySize,
      .subgroup_ops = w->subgroup_ops,
      .subgroup_size = w->subgroup_size,
      .ssbo_offset_align = (uint32_t)w->staging_align,
      .max_immediate_bytes = stage_imm_bytes,
  };
  return kido_air2_build_caps(&hw, out_caps);
}

bool build_worker_air2_caps(const worker_t *w, air2_target_caps_t *out_caps) {
  return build_worker_air2_caps_for_stage(w, KMTL_FN_TYPE_UNKNOWN, out_caps);
}

static bool make_vk_temp_dir(char *out, size_t out_cap) {
  const char *base = getenv("TMPDIR");
  if (!base || base[0] != '/') base = "/tmp";
  size_t blen = strlen(base);
  while (blen > 1 && base[blen - 1] == '/') blen--;
  int n = (blen == 1 && base[0] == '/')
              ? snprintf(out, out_cap, "/kido-vk-XXXXXX")
              : snprintf(out, out_cap, "%.*s/kido-vk-XXXXXX", (int)blen, base);
  if (n <= 0 || (size_t)n >= out_cap) {
    errno = ENAMETOOLONG;
    return false;
  }
  return mkdtemp(out) != NULL;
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
  if (!glslang_path || glslang_path[0] == '\0') {
    snprintf(err_buf, err_cap, "glslangValidator not found in PATH");
    return false;
  }
  if (!validate_glsl_no_includes(glsl, glsl_len)) {
    snprintf(err_buf, err_cap, "GLSL contains forbidden preprocessor directive");
    return false;
  }
  const char *stage_flag = "comp";
  const char *ext = "comp";
  if (fn_type == KMTL_FN_TYPE_VERTEX) {
    stage_flag = "vert";
    ext = "vert";
  } else if (fn_type == KMTL_FN_TYPE_FRAGMENT) {
    stage_flag = "frag";
    ext = "frag";
  }
  char tmp_dir[PATH_MAX];
  if (!make_vk_temp_dir(tmp_dir, sizeof(tmp_dir))) {
    snprintf(err_buf, err_cap, "mkdtemp failed: %s", strerror(errno));
    return false;
  }

  char comp_path[PATH_MAX];
  char spv_path[PATH_MAX];
  int cn = snprintf(comp_path, sizeof(comp_path), "%s/in.%s", tmp_dir, ext);
  int sn = snprintf(spv_path, sizeof(spv_path), "%s/out.spv", tmp_dir);
  if (cn <= 0 || (size_t)cn >= sizeof(comp_path) || sn <= 0 || (size_t)sn >= sizeof(spv_path)) {
    rmdir(tmp_dir);
    snprintf(err_buf, err_cap, "temp shader path exceeds PATH_MAX");
    return false;
  }

  int cfd = open(comp_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (cfd < 0) {
    rmdir(tmp_dir);
    snprintf(err_buf, err_cap, "open(in.comp) failed: %s", strerror(errno));
    return false;
  }
  bool wok = write_full(cfd, glsl, glsl_len);
  close(cfd);
  if (!wok) {
    unlink(comp_path);
    rmdir(tmp_dir);
    snprintf(err_buf, err_cap, "failed writing GLSL temp file");
    return false;
  }

  int pfd[2];
  if (pipe2(pfd, O_CLOEXEC) != 0) {
    unlink(comp_path);
    rmdir(tmp_dir);
    snprintf(err_buf, err_cap, "pipe2 failed");
    return false;
  }

  static const char *const k_glsl_env_allowlist[] = {
      "PATH",
      "TMPDIR",
  };
  char *glsl_envp[(sizeof(k_glsl_env_allowlist) / sizeof(k_glsl_env_allowlist[0])) + 1];
  build_allowlisted_envp(k_glsl_env_allowlist,
                         sizeof(k_glsl_env_allowlist) / sizeof(k_glsl_env_allowlist[0]),
                         glsl_envp,
                         sizeof(glsl_envp) / sizeof(glsl_envp[0]));
  pid_t parent_pid = getpid();
  pid_t pid = fork();
  if (pid < 0) {
    close(pfd[0]);
    close(pfd[1]);
    unlink(comp_path);
    rmdir(tmp_dir);
    snprintf(err_buf, err_cap, "fork(glslangValidator) failed");
    return false;
  }
  if (pid == 0) {
    close(pfd[0]);
    if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0) _exit(126);
    if (getppid() != parent_pid) _exit(1);
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) _exit(126);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(126);
    int out_src = move_fd_above(pfd[1], 3);
    int devnull = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (devnull < 0) _exit(126);
    int dn_src = move_fd_above(devnull, 3);
    dup2_retry_or_exit(dn_src, STDIN_FILENO);
    dup2_retry_or_exit(out_src, STDOUT_FILENO);
    dup2_retry_or_exit(out_src, STDERR_FILENO);
    close_fds_from(3);
    uint64_t eff_ms = compile_timeout_ms ? compile_timeout_ms : KMTL_DEF_COMPILE_MS;
    uint64_t secs = (eff_ms / 1000ULL) + ((eff_ms % 1000ULL) ? 1ULL : 0ULL);
    if (secs < (uint64_t)RLIM_INFINITY) {
      struct rlimit rl_cpu = {(rlim_t)secs, (rlim_t)secs};
      if (setrlimit(RLIMIT_CPU, &rl_cpu) != 0) _exit(126);
    }
    struct rlimit rl_as = {512ULL << 20, 512ULL << 20};
    struct rlimit rl_fsize = {32ULL << 20, 32ULL << 20};
    struct rlimit rl_core = {0, 0};
    struct rlimit rl_nofile = {64, 64};
    if (setrlimit(RLIMIT_AS, &rl_as) != 0) _exit(126);
    if (setrlimit(RLIMIT_FSIZE, &rl_fsize) != 0) _exit(126);
    if (setrlimit(RLIMIT_CORE, &rl_core) != 0) _exit(126);
    if (setrlimit(RLIMIT_NOFILE, &rl_nofile) != 0) _exit(126);
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
    if (!install_glslang_landlock(glslang_path, tmp_dir)) _exit(126);
#endif
    if (!install_glslang_seccomp()) _exit(126);
    char *argv[] = {(char *)glslang_path, "-V", "--target-env", "vulkan1.3", "-S", (char *)stage_flag, "-o", spv_path,
                    comp_path, NULL};
    execve(glslang_path, argv, glsl_envp);
    _exit(127);
  }

  close(pfd[1]);
  bool has_deadline = (compile_timeout_ms > 0);
  uint64_t deadline = 0;
  if (has_deadline) {
    uint64_t now = monotonic_ns();
    uint64_t add = (compile_timeout_ms > UINT64_MAX / 1000000ULL) ? UINT64_MAX : (compile_timeout_ms * 1000000ULL);
    deadline = (add > UINT64_MAX - now) ? UINT64_MAX : (now + add);
  }
  bool timed_out = false;
  for (;;) {
    int rem_ms = -1;
    if (has_deadline) {
      uint64_t now = monotonic_ns();
      if (now >= deadline) {
        timed_out = true;
        break;
      }
      uint64_t diff_ms = (deadline - now) / 1000000ULL;
      rem_ms = (diff_ms > (uint64_t)INT_MAX) ? INT_MAX : (int)diff_ms;
      if (rem_ms < 1) rem_ms = 1;
    }
    struct pollfd p = {.fd = pfd[0], .events = POLLIN};
    int pr = poll(&p, 1, rem_ms);
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (pr == 0 && has_deadline) {
      if (monotonic_ns() >= deadline) {
        timed_out = true;
        break;
      }
      continue;
    }
    char chunk[512];
    ssize_t r = read(pfd[0], chunk, sizeof(chunk));
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) break;
  }
  close(pfd[0]);

  int status = 0;
  if (timed_out) {
    kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
  } else if (has_deadline) {
    for (;;) {
      pid_t wr = waitpid(pid, &status, WNOHANG);
      if (wr == pid) break;
      if (wr < 0) {
        if (errno == EINTR) continue;
        kill(pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        break;
      }
      if (monotonic_ns() >= deadline) {
        timed_out = true;
        kill(pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        break;
      }
      (void)poll(NULL, 0, 1);
    }
  } else {
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
  }
  unlink(comp_path);

  if (timed_out) {
    unlink(spv_path);
    rmdir(tmp_dir);
    snprintf(err_buf, err_cap, "glslangValidator timed out");
    return false;
  }
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    unlink(spv_path);
    rmdir(tmp_dir);
    /* Omit raw compiler stdout/stderr so host paths and source echoes are never reflected. */
    if (WIFSIGNALED(status)) {
      snprintf(err_buf, err_cap, "glslangValidator terminated by signal %d", WTERMSIG(status));
    } else if (WIFEXITED(status)) {
      snprintf(err_buf, err_cap, "glslangValidator failed (exit %d)", WEXITSTATUS(status));
    } else {
      snprintf(err_buf, err_cap, "glslangValidator failed");
    }
    return false;
  }

  int sfd = open(spv_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  unlink(spv_path);
  rmdir(tmp_dir);
  if (sfd < 0) {
    snprintf(err_buf, err_cap, "failed to open compiled SPIR-V");
    return false;
  }
  struct stat st;
  if (fstat(sfd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 20 ||
      (st.st_size & 3) != 0 || (size_t)st.st_size > KIDO_AIR2_MAX_SPIRV_BYTES) {
    close(sfd);
    snprintf(err_buf, err_cap, "invalid SPIR-V output size");
    return false;
  }
  uint32_t *words = malloc((size_t)st.st_size);
  if (!words || !read_full(sfd, words, (size_t)st.st_size)) {
    free(words);
    close(sfd);
    snprintf(err_buf, err_cap, "failed reading SPIR-V bytes");
    return false;
  }
  close(sfd);
  *out_words = words;
  *out_bytes = (size_t)st.st_size;
  return true;
}

VkPipeline get_or_create_vk_pipeline(worker_t *w,
                                            vk_cmd_slot_t *slot,
                                            vk_pipeline_t *p,
                                            uint32_t tx,
                                            uint32_t ty,
                                            uint32_t tz) {
  for (size_t i = 0; i < p->num_specs; i++) {
    if (p->specs[i].tx == tx && p->specs[i].ty == ty && p->specs[i].tz == tz) {
      p->specs[i].last_used = ++p->spec_use_clock;
      return p->specs[i].pipeline;
    }
  }

  uint32_t n_entries = 3 + p->num_consts;
  VkSpecializationMapEntry *entries = calloc(n_entries, sizeof(*entries));
  size_t data_cap = 12 + (size_t)p->num_consts * 64;
  uint8_t *sdata = calloc(1, data_cap);
  if (!entries || !sdata) {
    free(entries);
    free(sdata);
    return VK_NULL_HANDLE;
  }

  uint32_t off = 0;
  uint32_t dims[3] = {tx, ty, tz};
  for (uint32_t d = 0; d < 3; d++) {
    entries[d].constantID = AIR2_LOCAL_SIZE_ID_BASE + d;
    entries[d].offset = off;
    entries[d].size = 4;
    memcpy(sdata + off, &dims[d], 4);
    off += 4;
  }
  for (uint32_t i = 0; i < p->num_consts; i++) {
    entries[3 + i].constantID = p->consts[i].index;
    entries[3 + i].offset = off;
    if (p->consts[i].data_type == 53u) {
      VkBool32 bv = p->consts[i].value[0] ? VK_TRUE : VK_FALSE;
      entries[3 + i].size = 4;
      memcpy(sdata + off, &bv, 4);
      off += 4;
    } else {
      entries[3 + i].size = p->consts[i].value_len;
      memcpy(sdata + off, p->consts[i].value, p->consts[i].value_len);
      off += p->consts[i].value_len;
    }
  }

  VkSpecializationInfo sinfo = {
      .mapEntryCount = n_entries,
      .pMapEntries = entries,
      .dataSize = off,
      .pData = sdata,
  };
  VkPipelineShaderStageRequiredSubgroupSizeCreateInfo sg_req = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_REQUIRED_SUBGROUP_SIZE_CREATE_INFO,
  };
  void *stage_pnext = NULL;
  if (w->has_subgroup_size_control &&
      (w->required_subgroup_size_stages & VK_SHADER_STAGE_COMPUTE_BIT)) {
    uint32_t req_sg = w->subgroup_size;
    bool pow2 = req_sg > 0u && (req_sg & (req_sg - 1u)) == 0u;
    bool in_range = req_sg >= w->min_subgroup_size && req_sg <= w->max_subgroup_size;
    bool fits_subgroups = true;
    if (w->max_compute_workgroup_subgroups > 0u && pow2) {
      uint64_t inv = (uint64_t)tx * (uint64_t)ty;
      if (tz > 0u && inv > UINT64_MAX / (uint64_t)tz) {
        fits_subgroups = false;
      } else {
        inv *= (uint64_t)tz;
        fits_subgroups = inv <= (uint64_t)req_sg * (uint64_t)w->max_compute_workgroup_subgroups;
      }
    }
    if (pow2 && in_range && fits_subgroups) {
      sg_req.requiredSubgroupSize = req_sg;
      stage_pnext = &sg_req;
    }
  }

  VkComputePipelineCreateInfo cpci = {
      .sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO,
      .stage = {
          .sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
          .pNext = stage_pnext,
          .stage = VK_SHADER_STAGE_COMPUTE_BIT,
          .module = p->shader,
          .pName = p->spv_info.entry_name[0] ? p->spv_info.entry_name : "main",
          .pSpecializationInfo = &sinfo,
      },
      .layout = p->pipe_layout,
  };
  VkPipeline pipe = VK_NULL_HANDLE;
  VkResult vr = vkCreateComputePipelines(w->device, kido_vk_cache_handle(&w->pipe_cache), 1, &cpci,
                                         NULL, &pipe);
  free(entries);
  free(sdata);
  if (vr != VK_SUCCESS) return VK_NULL_HANDLE;
  kido_vk_cache_mark_dirty(&w->pipe_cache, monotonic_ns());

  if (!pso_push_spec_lru(p, tx, ty, tz, pipe, w->max_pso_specs, slot)) {
    vkDestroyPipeline(w->device, pipe, NULL);
    return VK_NULL_HANDLE;
  }
  return pipe;
}

bool build_fn_spec_info(const vk_func_const_t *consts,
                               uint32_t num_consts,
                               VkSpecializationMapEntry **out_entries,
                               uint8_t **out_data,
                               VkSpecializationInfo *out_info) {
  *out_entries = NULL;
  *out_data = NULL;
  memset(out_info, 0, sizeof(*out_info));
  if (num_consts == 0 || !consts) return true;

  VkSpecializationMapEntry *entries = calloc(num_consts, sizeof(*entries));
  uint8_t *sdata = calloc(1, (size_t)num_consts * 64u);
  if (!entries || !sdata) {
    free(entries);
    free(sdata);
    return false;
  }
  uint32_t off = 0;
  for (uint32_t i = 0; i < num_consts; i++) {
    entries[i].constantID = consts[i].index;
    entries[i].offset = off;
    if (consts[i].data_type == 53u) {
      VkBool32 bv = consts[i].value[0] ? VK_TRUE : VK_FALSE;
      entries[i].size = 4;
      memcpy(sdata + off, &bv, 4);
      off += 4;
    } else {
      entries[i].size = consts[i].value_len;
      memcpy(sdata + off, consts[i].value, consts[i].value_len);
      off += consts[i].value_len;
    }
  }
  out_info->mapEntryCount = num_consts;
  out_info->pMapEntries = entries;
  out_info->dataSize = off;
  out_info->pData = sdata;
  *out_entries = entries;
  *out_data = sdata;
  return true;
}

VkPipeline create_vk_render_pipeline_variant(worker_t *w,
                                                    const vk_render_pipeline_t *rp,
                                                    uint32_t topo_class,
                                                    uint32_t fill_mode,
                                                    uint32_t depth_clamp,
                                                    VkRenderPass legacy_rp) {
  VkSpecializationMapEntry *v_entries = NULL, *f_entries = NULL;
  uint8_t *v_data = NULL, *f_data = NULL;
  VkSpecializationInfo v_sinfo = {0}, f_sinfo = {0};
  if (!build_fn_spec_info(rp->vtx_consts, rp->vtx_num_consts, &v_entries, &v_data, &v_sinfo) ||
      !build_fn_spec_info(rp->frag_consts, rp->frag_num_consts, &f_entries, &f_data, &f_sinfo)) {
    free(v_entries); free(v_data); free(f_entries); free(f_data);
    return VK_NULL_HANDLE;
  }

  VkPipelineShaderStageCreateInfo stages[2];
  uint32_t n_stages = 0;
  stages[n_stages++] = (VkPipelineShaderStageCreateInfo){
      .sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
      .stage = VK_SHADER_STAGE_VERTEX_BIT,
      .module = rp->vtx_shader,
      .pName = rp->vtx_entry[0] ? rp->vtx_entry : "main",
      .pSpecializationInfo = (rp->vtx_num_consts > 0) ? &v_sinfo : NULL,
  };
  if (rp->has_frag && rp->frag_shader != VK_NULL_HANDLE) {
    stages[n_stages++] = (VkPipelineShaderStageCreateInfo){
        .sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
        .stage = VK_SHADER_STAGE_FRAGMENT_BIT,
        .module = rp->frag_shader,
        .pName = rp->frag_entry[0] ? rp->frag_entry : "main",
        .pSpecializationInfo = (rp->frag_num_consts > 0) ? &f_sinfo : NULL,
    };
  }

  if (!kido_vk_validate_vertex_desc_limits(rp->vtx_attrs, rp->num_vtx_attrs,
                                             rp->vtx_layouts, rp->num_vtx_layouts,
                                             &w->props.limits, NULL)) {
    free(v_entries); free(v_data); free(f_entries); free(f_data);
    return VK_NULL_HANDLE;
  }
  VkVertexInputBindingDescription vbindings[KMTL_MAX_VERTEX_LAYOUTS];
  for (uint32_t i = 0; i < rp->num_vtx_layouts; i++) {
    const struct kmtl_vertex_layout_desc *vl = &rp->vtx_layouts[i];
    if (vl->layout_index >= KMTL_MAX_VERTEX_LAYOUTS || vl->layout_index >= KMTL_MAX_BUFFER_SLOTS ||
        vl->step_function > 2u) {
      free(v_entries); free(v_data); free(f_entries); free(f_data);
      return VK_NULL_HANDLE;
    }
    bool is_const = (vl->step_function == 0u);
    bool is_inst = (vl->step_function == 2u || is_const);
    uint32_t stride = (vl->stride == KMTL_VERTEX_STRIDE_DYNAMIC || is_const) ? 0u : vl->stride;
    vbindings[i] = (VkVertexInputBindingDescription){
        .binding = vl->layout_index,
        .stride = stride,
        .inputRate = is_inst ? VK_VERTEX_INPUT_RATE_INSTANCE : VK_VERTEX_INPUT_RATE_VERTEX,
    };
  }

  VkVertexInputAttributeDescription vattrs[KMTL_MAX_VERTEX_ATTRS];
  for (uint32_t i = 0; i < rp->num_vtx_attrs; i++) {
    VkFormat vf = VK_FORMAT_UNDEFINED;
    if (rp->vtx_attrs[i].attr_index >= KMTL_MAX_VERTEX_ATTRS ||
        rp->vtx_attrs[i].buffer_index >= KMTL_MAX_BUFFER_SLOTS ||
        !kido_vk_map_vertex_format(rp->vtx_attrs[i].format, &vf)) {
      free(v_entries); free(v_data); free(f_entries); free(f_data);
      return VK_NULL_HANDLE;
    }
    vattrs[i] = (VkVertexInputAttributeDescription){
        .location = rp->vtx_attrs[i].attr_index,
        .binding = rp->vtx_attrs[i].buffer_index,
        .format = vf,
        .offset = rp->vtx_attrs[i].offset,
    };
  }

  VkPipelineVertexInputStateCreateInfo vi = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO,
      .vertexBindingDescriptionCount = rp->num_vtx_layouts,
      .pVertexBindingDescriptions = rp->num_vtx_layouts ? vbindings : NULL,
      .vertexAttributeDescriptionCount = rp->num_vtx_attrs,
      .pVertexAttributeDescriptions = rp->num_vtx_attrs ? vattrs : NULL,
  };

  VkPrimitiveTopology base_topo = (topo_class == 0u)   ? VK_PRIMITIVE_TOPOLOGY_POINT_LIST
                                  : (topo_class == 1u) ? VK_PRIMITIVE_TOPOLOGY_LINE_LIST
                                                       : VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST;
  VkPipelineInputAssemblyStateCreateInfo ia = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO,
      .topology = base_topo,
      .primitiveRestartEnable = VK_FALSE,
  };

  /* Dynamic viewport & scissor with count require viewportCount = 0 and scissorCount = 0. */
  VkPipelineViewportStateCreateInfo vp = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO,
      .viewportCount = 0,
      .pViewports = NULL,
      .scissorCount = 0,
      .pScissors = NULL,
  };

  VkPolygonMode poly_mode = (fill_mode == 1u && w->has_fill_mode_non_solid)
                                ? VK_POLYGON_MODE_LINE
                                : VK_POLYGON_MODE_FILL;
  VkPipelineRasterizationStateCreateInfo rs = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO,
      .depthClampEnable = (depth_clamp != 0u && w->has_depth_clamp) ? VK_TRUE : VK_FALSE,
      .rasterizerDiscardEnable = rp->raster_enabled ? VK_FALSE : VK_TRUE,
      .polygonMode = poly_mode,
      .cullMode = VK_CULL_MODE_NONE,
      .frontFace = VK_FRONT_FACE_CLOCKWISE,
      .depthBiasEnable = VK_FALSE,
      .lineWidth = 1.0f,
  };

  VkSampleCountFlagBits sc = VK_SAMPLE_COUNT_1_BIT;
  (void)kido_vk_map_sample_count(rp->sample_count ? rp->sample_count : 1u, &sc);
  VkPipelineMultisampleStateCreateInfo ms = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO,
      .rasterizationSamples = sc,
      .sampleShadingEnable = VK_FALSE,
      .alphaToCoverageEnable = rp->alpha_to_coverage ? VK_TRUE : VK_FALSE,
      .alphaToOneEnable = rp->alpha_to_one ? VK_TRUE : VK_FALSE,
  };

  VkPipelineDepthStencilStateCreateInfo ds = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_DEPTH_STENCIL_STATE_CREATE_INFO,
      .depthTestEnable = VK_FALSE,
      .depthWriteEnable = VK_FALSE,
      .depthCompareOp = VK_COMPARE_OP_ALWAYS,
      .depthBoundsTestEnable = VK_FALSE,
      .stencilTestEnable = VK_FALSE,
  };

  VkPipelineColorBlendStateCreateInfo cb = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO,
      .flags = (rp->has_frag && rp->frag_spv.input_att_mask != 0u && w->has_raster_order_color_access)
                   ? VK_PIPELINE_COLOR_BLEND_STATE_CREATE_RASTERIZATION_ORDER_ATTACHMENT_ACCESS_BIT_EXT
                   : 0u,
      .logicOpEnable = VK_FALSE,
      .attachmentCount = rp->color_count,
      .pAttachments = rp->color_count ? rp->color_blends : NULL,
  };

  static const VkDynamicState kDynStates[] = {
      VK_DYNAMIC_STATE_VIEWPORT_WITH_COUNT,
      VK_DYNAMIC_STATE_SCISSOR_WITH_COUNT,
      VK_DYNAMIC_STATE_CULL_MODE,
      VK_DYNAMIC_STATE_FRONT_FACE,
      VK_DYNAMIC_STATE_PRIMITIVE_TOPOLOGY,
      VK_DYNAMIC_STATE_DEPTH_TEST_ENABLE,
      VK_DYNAMIC_STATE_DEPTH_WRITE_ENABLE,
      VK_DYNAMIC_STATE_DEPTH_COMPARE_OP,
      VK_DYNAMIC_STATE_STENCIL_TEST_ENABLE,
      VK_DYNAMIC_STATE_STENCIL_OP,
      VK_DYNAMIC_STATE_STENCIL_COMPARE_MASK,
      VK_DYNAMIC_STATE_STENCIL_WRITE_MASK,
      VK_DYNAMIC_STATE_STENCIL_REFERENCE,
      VK_DYNAMIC_STATE_DEPTH_BIAS,
      VK_DYNAMIC_STATE_DEPTH_BIAS_ENABLE,
      VK_DYNAMIC_STATE_BLEND_CONSTANTS,
      VK_DYNAMIC_STATE_PRIMITIVE_RESTART_ENABLE,
  };
  uint32_t dyn_count = (uint32_t)(sizeof(kDynStates) / sizeof(kDynStates[0]));
  if (!w->pfn_cmd_set_primitive_restart_enable) dyn_count--;
  VkPipelineDynamicStateCreateInfo dyn = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_DYNAMIC_STATE_CREATE_INFO,
      .dynamicStateCount = dyn_count,
      .pDynamicStates = kDynStates,
  };

  VkPipelineRenderingCreateInfo rend = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_RENDERING_CREATE_INFO,
      .colorAttachmentCount = rp->color_count,
      .pColorAttachmentFormats = rp->color_count ? rp->color_formats : NULL,
      .depthAttachmentFormat = rp->depth_format,
      .stencilAttachmentFormat = rp->stencil_format,
  };

  VkGraphicsPipelineCreateInfo gpci = {
      .sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO,
      .pNext = (legacy_rp != VK_NULL_HANDLE) ? NULL : &rend,
      .flags = (rp->has_frag && rp->frag_spv.input_att_mask != 0u && w->has_att_feedback_loop)
                   ? VK_PIPELINE_CREATE_COLOR_ATTACHMENT_FEEDBACK_LOOP_BIT_EXT
                   : 0u,
      .stageCount = n_stages,
      .pStages = stages,
      .pVertexInputState = &vi,
      .pInputAssemblyState = &ia,
      .pViewportState = &vp,
      .pRasterizationState = &rs,
      .pMultisampleState = &ms,
      .pDepthStencilState = &ds,
      .pColorBlendState = &cb,
      .pDynamicState = &dyn,
      .layout = rp->pipe_layout,
      .renderPass = legacy_rp,
      .subpass = 0,
  };

  VkPipeline pipe = VK_NULL_HANDLE;
  VkResult vr = vkCreateGraphicsPipelines(w->device, kido_vk_cache_handle(&w->pipe_cache), 1, &gpci,
                                          NULL, &pipe);
  free(v_entries);
  free(v_data);
  free(f_entries);
  free(f_data);
  if (vr != VK_SUCCESS) return VK_NULL_HANDLE;
  kido_vk_cache_mark_dirty(&w->pipe_cache, monotonic_ns());
  return pipe;
}

VkPipeline get_or_create_render_variant(worker_t *w,
                                               vk_render_pipeline_t *rp,
                                               uint32_t topo_class,
                                               uint32_t fill_mode,
                                               uint32_t depth_clamp,
                                               bool uses_legacy_rp) {
  for (size_t i = 0; i < rp->num_variants; i++) {
    if (rp->variants[i].topo_class == topo_class &&
        rp->variants[i].fill_mode == fill_mode &&
        rp->variants[i].depth_clamp == depth_clamp &&
        rp->variants[i].uses_legacy_rp == uses_legacy_rp) {
      return rp->variants[i].pipeline;
    }
  }
  VkRenderPass use_rp = VK_NULL_HANDLE;
  if (uses_legacy_rp) {
    if (rp->compat_render_pass == VK_NULL_HANDLE) {
      rp->compat_render_pass = create_fbfetch_render_pass(
          w, rp->color_count, rp->color_formats, NULL, NULL, rp->depth_format,
          VK_ATTACHMENT_LOAD_OP_LOAD, VK_ATTACHMENT_STORE_OP_STORE, rp->stencil_format,
          VK_ATTACHMENT_LOAD_OP_LOAD, VK_ATTACHMENT_STORE_OP_STORE, rp->sample_count);
      if (rp->compat_render_pass == VK_NULL_HANDLE) return VK_NULL_HANDLE;
    }
    use_rp = rp->compat_render_pass;
  }
  VkPipeline pipe =
      create_vk_render_pipeline_variant(w, rp, topo_class, fill_mode, depth_clamp, use_rp);
  if (pipe == VK_NULL_HANDLE) return VK_NULL_HANDLE;
  if (!rpso_push_variant(rp, topo_class, fill_mode, depth_clamp, uses_legacy_rp, pipe)) {
    vkDestroyPipeline(w->device, pipe, NULL);
    return VK_NULL_HANDLE;
  }
  return pipe;
}

bool validate_tg_dims(const worker_t *w, const vk_pipeline_t *pso, uint64_t tx, uint64_t ty, uint64_t tz) {
  if (tx == 0 || ty == 0 || tz == 0) return false;
  if (tx > w->props.limits.maxComputeWorkGroupSize[0] ||
      ty > w->props.limits.maxComputeWorkGroupSize[1] ||
      tz > w->props.limits.maxComputeWorkGroupSize[2]) {
    return false;
  }
  uint64_t max_inv = pso->max_tg ? pso->max_tg : w->props.limits.maxComputeWorkGroupInvocations;
  uint64_t xy = tx * ty;
  if (xy > max_inv || tz > max_inv / xy) return false;
  return true;
}

bool create_stage_dsl(worker_t *w,
                             const kido_spv_info_t *spv,
                             uint32_t target_set,
                             VkShaderStageFlags stage_flags,
                             bool allow_push,
                             VkDescriptorSetLayout *out_dsl,
                             bool *out_is_push) {
  VkDescriptorSetLayoutBinding bindings[KMTL_VK_MAX_SPV_BINDINGS];
  uint32_t nb = 0;
  bool has_as = false;
  if (spv) {
    for (uint32_t i = 0; i < spv->num_bindings && nb < KMTL_VK_MAX_SPV_BINDINGS; i++) {
      if (spv->bindings[i].set != target_set) continue;
      /* Deduplicate identical binding indices cleanly. */
      bool dup = false;
      for (uint32_t j = 0; j < nb; j++) {
        if (bindings[j].binding == spv->bindings[i].binding) { dup = true; break; }
      }
      if (dup) continue;
      if (spv->bindings[i].desc_type == VK_DESCRIPTOR_TYPE_ACCELERATION_STRUCTURE_KHR) {
        has_as = true;
      }
      bindings[nb++] = (VkDescriptorSetLayoutBinding){
          .binding = spv->bindings[i].binding,
          .descriptorType = spv->bindings[i].desc_type,
          .descriptorCount = 1,
          .stageFlags = stage_flags,
      };
    }
  }
  bool use_push = allow_push && w->has_push_descriptors && !has_as && nb > 0u &&
                  nb <= w->max_push_descriptors;
  VkDescriptorSetLayoutCreateInfo dslci = {
      .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
      .flags = use_push ? VK_DESCRIPTOR_SET_LAYOUT_CREATE_PUSH_DESCRIPTOR_BIT_KHR : 0u,
      .bindingCount = nb,
      .pBindings = nb ? bindings : NULL,
  };
  if (out_is_push) *out_is_push = use_push;
  return vkCreateDescriptorSetLayout(w->device, &dslci, NULL, out_dsl) == VK_SUCCESS;
}

bool handle_create_render_pipeline(worker_t *w,
                                          const struct kmtl_req_hdr *req,
                                          const uint8_t *in_payload,
                                          uint32_t in_len,
                                          uint32_t out_cap) {
  if (!has_client(w, req->client_id)) return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
  if (!poll_retire_completed(w)) {
    send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
    return false;
  }
  if (w->max_rpsos_per_client > 0) {
    if (count_client_render_pipelines(w, req->client_id) >= w->max_rpsos_per_client && w->slots_in_flight > 0) {
      if (!drain_all_inflight(w)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        return false;
      }
    }
    if (count_client_render_pipelines(w, req->client_id) >= w->max_rpsos_per_client) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "render pipeline limit reached", out_cap);
    }
  }
  if (in_len < sizeof(struct kmtl_render_pipeline_desc) || in_len > 65536u) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid render pipeline descriptor size", out_cap);
  }
  struct kmtl_render_pipeline_desc rpd;
  memcpy(&rpd, in_payload, sizeof(rpd));
  if (rpd.num_vertex_attrs > KMTL_MAX_VERTEX_ATTRS ||
      rpd.num_vertex_layouts > KMTL_MAX_VERTEX_LAYOUTS ||
      rpd.label_len > 1024u ||
      rpd.input_primitive_topology > 3u) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid render pipeline descriptor counts", out_cap);
  }
  size_t need = sizeof(rpd) +
                (size_t)rpd.num_vertex_attrs * sizeof(struct kmtl_vertex_attr_desc) +
                (size_t)rpd.num_vertex_layouts * sizeof(struct kmtl_vertex_layout_desc) +
                (size_t)rpd.label_len;
  if (need != in_len) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "malformed render pipeline descriptor length", out_cap);
  }

  vk_function_t *vtx_fn = find_function(w, rpd.vertex_fn_handle, req->client_id);
  if (!vtx_fn) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown vertex function handle", out_cap);
  if (vtx_fn->fn_type != KMTL_FN_TYPE_VERTEX) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "vertexFunction is not a vertex shader", out_cap);
  }
  vk_function_t *frag_fn = NULL;
  if (rpd.fragment_fn_handle != 0) {
    frag_fn = find_function(w, rpd.fragment_fn_handle, req->client_id);
    if (!frag_fn) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown fragment function handle", out_cap);
    if (frag_fn->fn_type != KMTL_FN_TYPE_FRAGMENT) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "fragmentFunction is not a fragment shader", out_cap);
    }
  }

  uint32_t samples = rpd.raster_sample_count ? rpd.raster_sample_count : 1u;
  VkSampleCountFlagBits vk_samples = VK_SAMPLE_COUNT_1_BIT;
  if (!kido_vk_map_sample_count(samples, &vk_samples)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "unsupported rasterSampleCount", out_cap);
  }

  vk_render_pipeline_t tmp;
  memset(&tmp, 0, sizeof(tmp));
  tmp.sample_count = samples;
  tmp.alpha_to_coverage = (rpd.flags & KMTL_RPSO_FLAG_ALPHA_TO_COVERAGE) != 0;
  tmp.alpha_to_one = (rpd.flags & KMTL_RPSO_FLAG_ALPHA_TO_ONE) != 0;
  tmp.raster_enabled = (rpd.flags & KMTL_RPSO_FLAG_RASTER_ENABLED) != 0;
  tmp.default_topo_class = (rpd.input_primitive_topology == 1u)   ? 0u
                           : (rpd.input_primitive_topology == 2u) ? 1u
                                                                  : 2u;

  /* Parse color attachments & blend states. */
  uint32_t color_count = 0;
  for (uint32_t i = 0; i < KMTL_MAX_COLOR_ATTACHMENTS; i++) {
    const struct kmtl_render_color_attach_desc *ca = &rpd.color_attachments[i];
    tmp.color_formats[i] = VK_FORMAT_UNDEFINED;
    tmp.color_blends[i] = (VkPipelineColorBlendAttachmentState){
        .blendEnable = VK_FALSE,
        .colorWriteMask = VK_COLOR_COMPONENT_R_BIT | VK_COLOR_COMPONENT_G_BIT |
                          VK_COLOR_COMPONENT_B_BIT | VK_COLOR_COMPONENT_A_BIT,
    };
    if (ca->pixel_format == 0 && !ca->blending_enabled && ca->write_mask == 0) continue;
    if (ca->pixel_format != 0) {
      kido_vk_pixfmt_t pf;
      if (!kido_vk_map_pixel_format(ca->pixel_format, w->fallback_d32s8, &pf) || pf.is_depth || pf.is_stencil) {
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid color attachment pixel format", out_cap);
      }
      tmp.color_formats[i] = pf.vk_format;
      color_count = i + 1u;
    }
    VkBlendOp rgb_op, alpha_op;
    VkBlendFactor src_rgb, dst_rgb, src_a, dst_a;
    if (!kido_vk_map_blend_op(ca->rgb_blend_op, &rgb_op) ||
        !kido_vk_map_blend_op(ca->alpha_blend_op, &alpha_op) ||
        !kido_vk_map_blend_factor(ca->src_rgb_blend, &src_rgb) ||
        !kido_vk_map_blend_factor(ca->dst_rgb_blend, &dst_rgb) ||
        !kido_vk_map_blend_factor(ca->src_alpha_blend, &src_a) ||
        !kido_vk_map_blend_factor(ca->dst_alpha_blend, &dst_a)) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid color attachment blend settings", out_cap);
    }
    tmp.color_blends[i] = (VkPipelineColorBlendAttachmentState){
        .blendEnable = (ca->blending_enabled != 0) ? VK_TRUE : VK_FALSE,
        .srcColorBlendFactor = src_rgb,
        .dstColorBlendFactor = dst_rgb,
        .colorBlendOp = rgb_op,
        .srcAlphaBlendFactor = src_a,
        .dstAlphaBlendFactor = dst_a,
        .alphaBlendOp = alpha_op,
        .colorWriteMask = kido_vk_map_color_write_mask(ca->write_mask),
    };
  }
  tmp.color_count = color_count;

  tmp.depth_format = VK_FORMAT_UNDEFINED;
  tmp.stencil_format = VK_FORMAT_UNDEFINED;
  if (rpd.depth_pixel_format != 0) {
    kido_vk_pixfmt_t dpf;
    if (!kido_vk_map_pixel_format(rpd.depth_pixel_format, w->fallback_d32s8, &dpf) || !dpf.is_depth) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid depth attachment pixel format", out_cap);
    }
    tmp.depth_format = dpf.vk_format;
  }
  if (rpd.stencil_pixel_format != 0) {
    kido_vk_pixfmt_t spf;
    if (!kido_vk_map_pixel_format(rpd.stencil_pixel_format, w->fallback_d32s8, &spf) || !spf.is_stencil) {
      return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid stencil attachment pixel format", out_cap);
    }
    tmp.stencil_format = spf.vk_format;
  }

  /* Parse and validate vertex attributes & vertex buffer layouts. */
  size_t pos = sizeof(rpd);
  tmp.num_vtx_attrs = rpd.num_vertex_attrs;
  for (uint32_t i = 0; i < rpd.num_vertex_attrs; i++) {
    memcpy(&tmp.vtx_attrs[i], in_payload + pos, sizeof(struct kmtl_vertex_attr_desc));
    pos += sizeof(struct kmtl_vertex_attr_desc);
  }
  tmp.num_vtx_layouts = rpd.num_vertex_layouts;
  for (uint32_t i = 0; i < rpd.num_vertex_layouts; i++) {
    memcpy(&tmp.vtx_layouts[i], in_payload + pos, sizeof(struct kmtl_vertex_layout_desc));
    pos += sizeof(struct kmtl_vertex_layout_desc);
  }
  if (!kido_vk_validate_vertex_desc_limits(tmp.vtx_attrs, tmp.num_vtx_attrs,
                                             tmp.vtx_layouts, tmp.num_vtx_layouts,
                                             &w->props.limits, &tmp.vtx_input_buf_mask)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid vertex attribute or layout descriptor", out_cap);
  }

  if ((vtx_fn->spv_info.uses_clip_distance && !w->has_shader_clip_distance) ||
      (frag_fn && frag_fn->spv_info.uses_clip_distance && !w->has_shader_clip_distance)) {
    return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "shader uses ClipDistance unsupported on this GPU", out_cap);
  }
  if ((vtx_fn->spv_info.uses_shader_layer && !w->has_shader_output_layer) ||
      (frag_fn && frag_fn->spv_info.uses_shader_layer && !w->has_shader_output_layer)) {
    return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "shader uses ShaderLayer unsupported on this GPU", out_cap);
  }
  if (frag_fn && frag_fn->spv_info.uses_stencil_export && !w->has_stencil_export) {
    return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "shader uses StencilExportEXT unsupported on this GPU", out_cap);
  }
  if (frag_fn && frag_fn->spv_info.uses_sample_shading && !w->has_sample_rate_shading) {
    return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "shader uses SampleRateShading unsupported on this GPU", out_cap);
  }

  VkShaderModuleCreateInfo vsmci = {
      .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
      .codeSize = vtx_fn->spirv_bytes,
      .pCode = vtx_fn->spirv,
  };
  if (vkCreateShaderModule(w->device, &vsmci, NULL, &tmp.vtx_shader) != VK_SUCCESS) {
    return send_err(w->sock_fd, KMTL_ERR_COMPILE, "vkCreateShaderModule(vertex) failed", out_cap);
  }
  snprintf(tmp.vtx_entry, sizeof(tmp.vtx_entry), "%s",
           vtx_fn->spv_info.entry_name[0] ? vtx_fn->spv_info.entry_name : "main");
  tmp.vtx_spv = vtx_fn->spv_info;
  tmp.vtx_is_binary = vtx_fn->is_binary;

  if (frag_fn) {
    VkShaderModuleCreateInfo fsmci = {
        .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
        .codeSize = frag_fn->spirv_bytes,
        .pCode = frag_fn->spirv,
    };
    if (vkCreateShaderModule(w->device, &fsmci, NULL, &tmp.frag_shader) != VK_SUCCESS) {
      vkDestroyShaderModule(w->device, tmp.vtx_shader, NULL);
      return send_err(w->sock_fd, KMTL_ERR_COMPILE, "vkCreateShaderModule(fragment) failed", out_cap);
    }
    tmp.has_frag = true;
    snprintf(tmp.frag_entry, sizeof(tmp.frag_entry), "%s",
             frag_fn->spv_info.entry_name[0] ? frag_fn->spv_info.entry_name : "main");
    tmp.frag_spv = frag_fn->spv_info;
    tmp.frag_is_binary = frag_fn->is_binary;
  }

  /* At most one set layout per VkPipelineLayout may use push descriptors; prefer fragment (set 1). */
  if (!create_stage_dsl(w, tmp.has_frag ? &tmp.frag_spv : NULL, 1u, VK_SHADER_STAGE_FRAGMENT_BIT,
                        true, &tmp.ds_layouts[1], &tmp.ds_is_push[1]) ||
      !create_stage_dsl(w, &tmp.vtx_spv, 0u, VK_SHADER_STAGE_VERTEX_BIT,
                        !tmp.ds_is_push[1], &tmp.ds_layouts[0], &tmp.ds_is_push[0])) {
    if (tmp.ds_layouts[0]) vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[0], NULL);
    if (tmp.ds_layouts[1]) vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[1], NULL);
    if (tmp.frag_shader) vkDestroyShaderModule(w->device, tmp.frag_shader, NULL);
    vkDestroyShaderModule(w->device, tmp.vtx_shader, NULL);
    return send_err(w->sock_fd, KMTL_ERR_COMPILE, "vkCreateDescriptorSetLayout(render) failed", out_cap);
  }

  if (frag_fn && frag_fn->immediate_size > 0u) {
    vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[0], NULL);
    vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[1], NULL);
    if (tmp.frag_shader) vkDestroyShaderModule(w->device, tmp.frag_shader, NULL);
    vkDestroyShaderModule(w->device, tmp.vtx_shader, NULL);
    return send_err(w->sock_fd, KMTL_ERR_COMPILE,
                    "fragment immediate push constants unsupported in render pipeline", out_cap);
  }
  if (vtx_fn->immediate_size > 0u) {
    if ((tmp.has_frag && tmp.frag_spv.has_push_constants) ||
        vtx_fn->immediate_size > w->props.limits.maxPushConstantsSize ||
        (vtx_fn->immediate_size & 3u) != 0u) {
      vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[0], NULL);
      vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[1], NULL);
      if (tmp.frag_shader) vkDestroyShaderModule(w->device, tmp.frag_shader, NULL);
      vkDestroyShaderModule(w->device, tmp.vtx_shader, NULL);
      return send_err(w->sock_fd, KMTL_ERR_COMPILE,
                      "incompatible vertex immediate push constant layout", out_cap);
    }
    tmp.vtx_immediate_slot = vtx_fn->immediate_slot;
    tmp.vtx_immediate_size = vtx_fn->immediate_size;
  }
  tmp.has_push_constants = tmp.vtx_spv.has_push_constants ||
                           (tmp.has_frag && tmp.frag_spv.has_push_constants) ||
                           (tmp.vtx_immediate_size > 0u);
  VkPushConstantRange pcr = {
      .stageFlags = (tmp.vtx_immediate_size > 0u)
                        ? VK_SHADER_STAGE_VERTEX_BIT
                        : (VK_SHADER_STAGE_VERTEX_BIT | VK_SHADER_STAGE_FRAGMENT_BIT),
      .offset = 0,
      .size = (tmp.vtx_immediate_size > 0u) ? tmp.vtx_immediate_size : 128u,
  };
  VkPipelineLayoutCreateInfo plci = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
      .setLayoutCount = 2,
      .pSetLayouts = tmp.ds_layouts,
      .pushConstantRangeCount = tmp.has_push_constants ? 1u : 0u,
      .pPushConstantRanges = tmp.has_push_constants ? &pcr : NULL,
  };
  if (vkCreatePipelineLayout(w->device, &plci, NULL, &tmp.pipe_layout) != VK_SUCCESS) {
    vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[0], NULL);
    vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[1], NULL);
    if (tmp.frag_shader) vkDestroyShaderModule(w->device, tmp.frag_shader, NULL);
    vkDestroyShaderModule(w->device, tmp.vtx_shader, NULL);
    return send_err(w->sock_fd, KMTL_ERR_COMPILE, "vkCreatePipelineLayout(render) failed", out_cap);
  }

  if (vtx_fn->num_consts > 0) {
    tmp.vtx_consts = malloc(vtx_fn->num_consts * sizeof(*tmp.vtx_consts));
    if (!tmp.vtx_consts) goto rpso_oom;
    memcpy(tmp.vtx_consts, vtx_fn->consts, vtx_fn->num_consts * sizeof(*tmp.vtx_consts));
    tmp.vtx_num_consts = vtx_fn->num_consts;
  }
  if (frag_fn && frag_fn->num_consts > 0) {
    tmp.frag_consts = malloc(frag_fn->num_consts * sizeof(*tmp.frag_consts));
    if (!tmp.frag_consts) goto rpso_oom;
    memcpy(tmp.frag_consts, frag_fn->consts, frag_fn->num_consts * sizeof(*tmp.frag_consts));
    tmp.frag_num_consts = frag_fn->num_consts;
  }

  if (tmp.has_frag && tmp.frag_spv.input_att_mask != 0u && !w->has_dynamic_rendering_local_read) {
    tmp.compat_render_pass = create_fbfetch_render_pass(
        w, tmp.color_count, tmp.color_formats, NULL, NULL, tmp.depth_format,
        VK_ATTACHMENT_LOAD_OP_LOAD, VK_ATTACHMENT_STORE_OP_STORE, tmp.stencil_format,
        VK_ATTACHMENT_LOAD_OP_LOAD, VK_ATTACHMENT_STORE_OP_STORE, tmp.sample_count);
    if (tmp.compat_render_pass == VK_NULL_HANDLE) {
      free(tmp.vtx_consts);
      free(tmp.frag_consts);
      vkDestroyPipelineLayout(w->device, tmp.pipe_layout, NULL);
      vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[0], NULL);
      vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[1], NULL);
      if (tmp.frag_shader) vkDestroyShaderModule(w->device, tmp.frag_shader, NULL);
      vkDestroyShaderModule(w->device, tmp.vtx_shader, NULL);
      return send_err(w->sock_fd, KMTL_ERR_COMPILE, "failed creating compat render pass for framebuffer fetch", out_cap);
    }
  }

  bool init_legacy = (tmp.compat_render_pass != VK_NULL_HANDLE);
  VkPipeline init_pipe = create_vk_render_pipeline_variant(
      w, &tmp, tmp.default_topo_class, 0u, 0u, tmp.compat_render_pass);
  if (init_pipe == VK_NULL_HANDLE) {
    free(tmp.vtx_consts);
    free(tmp.frag_consts);
    if (tmp.compat_render_pass) vkDestroyRenderPass(w->device, tmp.compat_render_pass, NULL);
    vkDestroyPipelineLayout(w->device, tmp.pipe_layout, NULL);
    vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[0], NULL);
    vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[1], NULL);
    if (tmp.frag_shader) vkDestroyShaderModule(w->device, tmp.frag_shader, NULL);
    vkDestroyShaderModule(w->device, tmp.vtx_shader, NULL);
    return send_err(w->sock_fd, KMTL_ERR_COMPILE, "vkCreateGraphicsPipelines failed", out_cap);
  }
  if (!rpso_push_variant(&tmp, tmp.default_topo_class, 0u, 0u, init_legacy, init_pipe)) {
    vkDestroyPipeline(w->device, init_pipe, NULL);
    goto rpso_oom;
  }

  size_t idx = w->render_pipelines_cap;
  for (size_t i = 0; i < w->render_pipelines_cap; i++) {
    if (!w->render_pipelines[i].active) { idx = i; break; }
  }
  if (idx == w->render_pipelines_cap) {
    size_t ncap = 0u;
    vk_render_pipeline_t *nrp = (vk_render_pipeline_t *)safe_grow_array(
        w->render_pipelines, w->render_pipelines_cap, 32u, sizeof(*nrp), &ncap, true);
    if (!nrp) {
      goto rpso_oom;
    }
    w->render_pipelines = nrp;
    w->render_pipelines_cap = ncap;
  }

  tmp.desc_payload = malloc(in_len);
  if (!tmp.desc_payload) goto rpso_oom;
  memcpy(tmp.desc_payload, in_payload, in_len);
  tmp.desc_len = in_len;

  if ((vtx_fn->spec && vtx_fn->spec->ref_count == UINT32_MAX) ||
      (frag_fn && frag_fn->spec && frag_fn->spec->ref_count == UINT32_MAX)) {
    free(tmp.desc_payload);
    tmp.desc_payload = NULL;
    goto rpso_oom;
  }
  uint64_t handle = 0u;
  if (!alloc_handle(w, false, &handle)) {
    free(tmp.desc_payload);
    tmp.desc_payload = NULL;
    goto rpso_oom;
  }
  tmp.active = true;
  tmp.handle = handle;
  tmp.client_id = req->client_id;
  tmp.vtx_spec = fn_spec_retain(vtx_fn->spec);
  tmp.frag_spec = frag_fn ? fn_spec_retain(frag_fn->spec) : NULL;
  w->render_pipelines[idx] = tmp;

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = handle;
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);

rpso_oom:
  for (size_t vi = 0; vi < tmp.num_variants; vi++) {
    if (tmp.variants[vi].pipeline) vkDestroyPipeline(w->device, tmp.variants[vi].pipeline, NULL);
  }
  free(tmp.variants);
  free(tmp.vtx_consts);
  free(tmp.frag_consts);
  if (tmp.compat_render_pass) vkDestroyRenderPass(w->device, tmp.compat_render_pass, NULL);
  vkDestroyPipelineLayout(w->device, tmp.pipe_layout, NULL);
  vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[0], NULL);
  vkDestroyDescriptorSetLayout(w->device, tmp.ds_layouts[1], NULL);
  if (tmp.frag_shader) vkDestroyShaderModule(w->device, tmp.frag_shader, NULL);
  vkDestroyShaderModule(w->device, tmp.vtx_shader, NULL);
  return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
}

bool handle_destroy_render_pipeline(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap) {
  vk_render_pipeline_t *rp = find_render_pipeline(w, req->handle, req->client_id);
  if (!rp) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown render pipeline handle", out_cap);
  destroy_render_pipeline_slot(w, rp);
  struct kmtl_resp_hdr resp = {0};
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

bool handle_create_library_source(worker_t *w, const struct kmtl_req_hdr *req,
                                  const uint8_t *in_payload, uint32_t in_len, uint32_t out_cap) {
  if (!has_client(w, req->client_id)) return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
  if (w->max_libs_per_client > 0 && count_client_libraries(w, req->client_id) >= w->max_libs_per_client) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "library limit reached", out_cap);
  }
  if (in_len < sizeof(struct kmtl_compile_opts)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "truncated compile options", out_cap);
  }
  struct kmtl_compile_opts co;
  memcpy(&co, in_payload, sizeof(co));
  size_t pos = sizeof(co);
  if (co.source_len == 0 || co.source_len > in_len - pos || co.source_len > KMTL_MAX_LIB_SOURCE_BYTES ||
      co.num_macros > 1024 || !kmtl_valid_language_version(co.language_version)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "malformed or oversized compile options", out_cap);
  }
  if (w->total_lib_source_bytes > KMTL_MAX_TOTAL_LIB_SOURCE_BYTES - co.source_len) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "shader library source memory quota exhausted", out_cap);
  }
  if (memchr(in_payload + pos, 0, co.source_len) != NULL) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "embedded NUL byte in MSL source", out_cap);
  }

  char *src = malloc(co.source_len + 1);
  if (!src) return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
  memcpy(src, in_payload + pos, co.source_len);
  src[co.source_len] = '\0';
  pos += co.source_len;

  air2_msl_macro_t *macros = NULL;
  char **mkeys = NULL;
  char **mvals = NULL;
  size_t macro_bytes = 0u;
  if (co.num_macros > 0) {
    macros = calloc(co.num_macros, sizeof(*macros));
    mkeys = calloc(co.num_macros, sizeof(*mkeys));
    mvals = calloc(co.num_macros, sizeof(*mvals));
    if (!macros || !mkeys || !mvals) {
      free(src); free(macros); free(mkeys); free(mvals);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
    }
    for (uint32_t i = 0; i < co.num_macros; i++) {
      if (pos + sizeof(struct kmtl_macro_hdr) > in_len) goto bad_macros;
      struct kmtl_macro_hdr mh;
      memcpy(&mh, in_payload + pos, sizeof(mh));
      pos += sizeof(mh);
      if (mh.key_len == 0 || mh.key_len > 128 || mh.key_len > in_len - pos) goto bad_macros;
      if (memchr(in_payload + pos, 0, mh.key_len) || memchr(in_payload + pos, '\n', mh.key_len) ||
          memchr(in_payload + pos, '\r', mh.key_len))
        goto bad_macros;
      mkeys[i] = malloc(mh.key_len + 1);
      if (!mkeys[i]) goto bad_macros;
      memcpy(mkeys[i], in_payload + pos, mh.key_len);
      mkeys[i][mh.key_len] = '\0';
      pos += mh.key_len;
      if (mh.val_len > 4096 || mh.val_len > in_len - pos) goto bad_macros;
      if (mh.val_len > 0 && (memchr(in_payload + pos, 0, mh.val_len) ||
                             memchr(in_payload + pos, '\n', mh.val_len) ||
                             memchr(in_payload + pos, '\r', mh.val_len)))
        goto bad_macros;
      mvals[i] = malloc(mh.val_len + 1);
      if (!mvals[i]) goto bad_macros;
      if (mh.val_len > 0) memcpy(mvals[i], in_payload + pos, mh.val_len);
      mvals[i][mh.val_len] = '\0';
      pos += mh.val_len;
      macro_bytes += (size_t)mh.key_len + (size_t)mh.val_len;
      macros[i].key = mkeys[i];
      macros[i].key_len = mh.key_len;
      macros[i].val = mvals[i];
      macros[i].val_len = mh.val_len;
    }
  }
  if (pos != in_len) goto bad_macros;
  if (macro_bytes > KMTL_MAX_TOTAL_LIB_SOURCE_BYTES ||
      co.source_len > KMTL_MAX_TOTAL_LIB_SOURCE_BYTES - macro_bytes ||
      w->total_lib_source_bytes > KMTL_MAX_TOTAL_LIB_SOURCE_BYTES - (co.source_len + macro_bytes)) {
    goto bad_macros_nomem;
  }

  size_t idx = w->libraries_cap;
  for (size_t i = 0; i < w->libraries_cap; i++) {
    if (!w->libraries[i].active) { idx = i; break; }
  }
  if (idx == w->libraries_cap) {
    size_t ncap = 0u;
    vk_library_t *nl = (vk_library_t *)safe_grow_array(
        w->libraries, w->libraries_cap, 32u, sizeof(*nl), &ncap, true);
    if (!nl) goto bad_macros_nomem;
    w->libraries = nl;
    w->libraries_cap = ncap;
  }

  vk_lib_blob_t *blob = lib_blob_create(w, KMST_LIB_SOURCE, in_payload, in_len);
  if (!blob) goto bad_macros_nomem;

  uint64_t handle = 0u;
  if (!alloc_handle(w, false, &handle)) {
    lib_blob_release(w, blob);
    goto bad_macros_nomem;
  }
  vk_library_t *lib = &w->libraries[idx];
  memset(lib, 0, sizeof(*lib));
  lib->active = true;
  lib->handle = handle;
  lib->client_id = req->client_id;
  lib->source = src;
  lib->source_len = co.source_len;
  lib->macros = macros;
  lib->macro_keys = mkeys;
  lib->macro_vals = mvals;
  lib->num_macros = co.num_macros;
  lib->macro_bytes = macro_bytes;
  lib->blob = blob;
  w->total_lib_source_bytes += co.source_len + macro_bytes;

  size_t max_names = (out_cap < KMTL_MAX_OUT_PAYLOAD) ? (size_t)out_cap : (size_t)KMTL_MAX_OUT_PAYLOAD;
  char *names_buf = NULL;
  size_t names_len = 0;
  char perr[512] = {0};
  if (kido_air2_available()) {
    /* Inspect MSL strictly inside the isolated --air-sandbox subprocess. */
    (void)inspect_msl_names_sandboxed(w, src, co.source_len, w->has_graphics, &names_buf, &names_len,
                                      max_names, perr, sizeof(perr));
  }

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = handle;
  bool ok = send_resp(w->sock_fd, resp, names_buf, (uint32_t)names_len, out_cap);
  free(names_buf);
  return ok;

bad_macros_nomem:
  free(src);
  if (mkeys) { for (uint32_t i = 0; i < co.num_macros; i++) free(mkeys[i]); }
  if (mvals) { for (uint32_t i = 0; i < co.num_macros; i++) free(mvals[i]); }
  free(mkeys); free(mvals); free(macros);
  return send_err(w->sock_fd, KMTL_ERR_NOMEM, "shader library source memory quota exhausted", out_cap);

bad_macros:
  free(src);
  if (mkeys) { for (uint32_t i = 0; i < co.num_macros; i++) free(mkeys[i]); }
  if (mvals) { for (uint32_t i = 0; i < co.num_macros; i++) free(mvals[i]); }
  free(mkeys); free(mvals); free(macros);
  return send_err(w->sock_fd, KMTL_ERR_INVAL, "malformed compile macros", out_cap);
}

bool handle_create_library_data(worker_t *w, const struct kmtl_req_hdr *req,
                                const uint8_t *in_payload, uint32_t in_len, uint32_t out_cap) {
  if (!kido_air2_available()) {
    return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "Vulkan backend missing libair2 support", out_cap);
  }
  if (!has_client(w, req->client_id)) return send_err(w->sock_fd, KMTL_ERR_PERM, "unknown client", out_cap);
  if (w->max_libs_per_client > 0 && count_client_libraries(w, req->client_id) >= w->max_libs_per_client) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "library limit reached", out_cap);
  }
  if (!in_payload || in_len == 0 || in_len > KIDO_METALLIB_MAX_BYTES) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "metallib payload empty or oversized", out_cap);
  }
  if (in_len > KMTL_MAX_TOTAL_LIB_BINARY_BYTES ||
      w->total_lib_binary_bytes > KMTL_MAX_TOTAL_LIB_BINARY_BYTES - in_len) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "binary library memory quota exhausted", out_cap);
  }
  size_t max_names = (out_cap < KMTL_MAX_OUT_PAYLOAD) ? (size_t)out_cap : (size_t)KMTL_MAX_OUT_PAYLOAD;
  char *names_buf = NULL;
  size_t names_len = 0;
  char perr[512] = {0};
  if (!inspect_metallib_names_sandboxed(w, in_payload, in_len, w->has_graphics,
                                        &names_buf, &names_len, max_names, perr, sizeof(perr))) {
    return send_err(w->sock_fd, KMTL_ERR_COMPILE, perr, out_cap);
  }

  size_t idx = w->libraries_cap;
  for (size_t i = 0; i < w->libraries_cap; i++) {
    if (!w->libraries[i].active) { idx = i; break; }
  }
  if (idx == w->libraries_cap) {
    size_t ncap = 0u;
    vk_library_t *nl = (vk_library_t *)safe_grow_array(
        w->libraries, w->libraries_cap, 32u, sizeof(*nl), &ncap, true);
    if (!nl) {
      free(names_buf);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
    }
    w->libraries = nl;
    w->libraries_cap = ncap;
  }

  vk_lib_blob_t *blob = lib_blob_create(w, KMST_LIB_DATA, in_payload, in_len);
  if (!blob) {
    free(names_buf);
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "binary library memory quota exhausted", out_cap);
  }
  uint64_t handle = 0u;
  if (!alloc_handle(w, false, &handle)) {
    lib_blob_release(w, blob);
    free(names_buf);
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "library handle space exhausted", out_cap);
  }
  vk_library_t *lib = &w->libraries[idx];
  memset(lib, 0, sizeof(*lib));
  lib->active = true;
  lib->handle = handle;
  lib->client_id = req->client_id;
  lib->is_binary = true;
  lib->binary = blob->payload;
  lib->binary_len = blob->payload_len;
  lib->blob = blob;

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = handle;
  bool ok = send_resp(w->sock_fd, resp, names_buf, (uint32_t)names_len, out_cap);
  free(names_buf);
  return ok;
}

bool handle_destroy_library(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap) {
  vk_library_t *l = find_library(w, req->handle, req->client_id);
  if (!l) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown library handle", out_cap);
  destroy_library_slot(w, l);
  struct kmtl_resp_hdr resp = {0};
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

bool handle_create_function(worker_t *w, const struct kmtl_req_hdr *req,
                            const uint8_t *in_payload, uint32_t in_len, uint32_t out_cap) {
  vk_library_t *lib = find_library(w, req->handle, req->client_id);
  if (!has_client(w, req->client_id) || !lib) {
    return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown library handle", out_cap);
  }
  if (w->max_fns_per_client > 0 && count_client_functions(w, req->client_id) >= w->max_fns_per_client) {
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "function limit reached", out_cap);
  }
  if (in_len < sizeof(struct kmtl_function_req)) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "truncated function request", out_cap);
  }
  struct kmtl_function_req fr;
  memcpy(&fr, in_payload, sizeof(fr));
  size_t pos = sizeof(fr);
  if (fr.name_len == 0 || fr.name_len > KMTL_MAX_FN_NAME_LEN || fr.name_len > in_len - pos || fr.num_constants > 256 ||
      memchr(in_payload + pos, 0, fr.name_len) != NULL) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "malformed function request", out_cap);
  }
  char fn_name[KMTL_MAX_FN_NAME_LEN + 1u];
  memcpy(fn_name, in_payload + pos, fr.name_len);
  fn_name[fr.name_len] = '\0';
  pos = (size_t)align_up(pos + fr.name_len, 8);
  if (pos > in_len) return send_err(w->sock_fd, KMTL_ERR_INVAL, "truncated function request", out_cap);

  vk_func_const_t *consts = NULL;
  if (fr.num_constants > 0) {
    consts = calloc(fr.num_constants, sizeof(*consts));
    if (!consts) return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
    for (uint32_t i = 0; i < fr.num_constants; i++) {
      if (pos + sizeof(struct kmtl_func_const) > in_len) {
        free(consts);
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "truncated function constant", out_cap);
      }
      struct kmtl_func_const fc;
      memcpy(&fc, in_payload + pos, sizeof(fc));
      pos += sizeof(fc);
      uint32_t exp_len = kmtl_func_const_size(fc.data_type);
      uint64_t pad_len = align_up(fc.value_len, 8);
      if (exp_len == 0 || exp_len > 64 || fc.value_len < exp_len || pad_len > in_len - pos ||
          fc.index > 65535u) {
        free(consts);
        return send_err(w->sock_fd, KMTL_ERR_INVAL, "invalid function constant", out_cap);
      }
      for (uint32_t j = 0; j < i; j++) {
        if (consts[j].index == fc.index) {
          free(consts);
          return send_err(w->sock_fd, KMTL_ERR_INVAL, "duplicate function constant index", out_cap);
        }
      }
      consts[i].index = fc.index;
      consts[i].data_type = fc.data_type;
      consts[i].value_len = exp_len;
      memcpy(consts[i].value, in_payload + pos, exp_len);
      pos += (size_t)pad_len;
    }
  }
  if (pos != in_len) {
    free(consts);
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "trailing bytes in function request", out_cap);
  }

  uint32_t *spirv = NULL;
  size_t spirv_bytes = 0;
  uint32_t binding_mask = 0;
  uint32_t readonly_mask = 0;
  uint32_t immediate_slot = 0;
  uint32_t immediate_size = 0;
  uint32_t fn_type = KMTL_FN_TYPE_KERNEL;
  char err[1024] = {0};

  if (lib->is_binary) {
    if (!kido_air2_available()) {
      free(consts);
      return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "binary metallib requires libair2", out_cap);
    }
    uint32_t lib_fn_type = KMTL_FN_TYPE_UNKNOWN;
    if (find_metallib_fn_type_sandboxed(w, lib->binary, lib->binary_len, fn_name,
                                        &lib_fn_type, err, sizeof(err))) {
      if (!w->has_graphics && lib_fn_type != KMTL_FN_TYPE_KERNEL) {
        free(consts);
        return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics functions disabled on compute-only worker", out_cap);
      }
      fn_type = lib_fn_type;
    }
    air2_target_caps_t caps;
    if (!build_worker_air2_caps_for_stage(w, lib_fn_type, &caps)) {
      free(consts);
      return send_err(w->sock_fd, KMTL_ERR_COMPILE, "failed to initialize air2 target capabilities", out_cap);
    }
    kido_air2_spirv_t ar = {0};
    if (!compile_metallib_sandboxed(w, lib->binary, lib->binary_len, fn_name, &caps, &ar, err, sizeof(err))) {
      fprintf(stderr, "kido-vk-worker: AIR compile error for %s: %.512s\n", fn_name, err);
      free(consts);
      return send_err(w->sock_fd, KMTL_ERR_COMPILE, err, out_cap);
    }
    spirv = ar.words;
    spirv_bytes = ar.bytes;
    binding_mask = ar.binding_mask;
    readonly_mask = ar.readonly_mask;
    immediate_slot = ar.immediate_slot;
    immediate_size = ar.immediate_size;
    if (ar.mtl_fn_type != KMTL_FN_TYPE_UNKNOWN) fn_type = ar.mtl_fn_type;
  } else {
    if (!kido_air2_available()) {
      free(consts);
      return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "MSL compilation requires libair2", out_cap);
    }
    air2_target_caps_t caps;
    if (!build_worker_air2_caps(w, &caps)) {
      free(consts);
      return send_err(w->sock_fd, KMTL_ERR_COMPILE, "failed to initialize air2 target capabilities", out_cap);
    }
    kido_air2_glsl_t tr;
    if (!compile_msl_glsl_sandboxed(w, lib->source, lib->source_len, lib->macros,
                                    lib->num_macros, fn_name, w->has_graphics, &caps, &tr, err,
                                    sizeof(err))) {
      free(consts);
      int32_t code = (strstr(err, "disabled on compute-only") != NULL) ? KMTL_ERR_UNSUPP : KMTL_ERR_COMPILE;
      return send_err(w->sock_fd, code, err, out_cap);
    }
    fn_type = tr.mtl_fn_type ? tr.mtl_fn_type : KMTL_FN_TYPE_KERNEL;
    if (!compile_glsl_to_spirv(w->glslang_path, tr.glsl, tr.bytes, fn_type, w->compile_timeout_ms,
                               &spirv, &spirv_bytes, err, sizeof(err))) {
      fprintf(stderr, "kido-vk-worker: GLSL compile error for %s: %.512s\n", fn_name, err);
      if (getenv("KIDO_VK_DEBUG_SHADER") != NULL) {
        fprintf(stderr, "--- GLSL ---\n%.4096s\n", tr.glsl);
      }
      kido_air2_glsl_free(&tr);
      free(consts);
      return send_err(w->sock_fd, KMTL_ERR_COMPILE, err, out_cap);
    }
    binding_mask = tr.binding_mask;
    readonly_mask = tr.readonly_mask;
    kido_air2_glsl_free(&tr);
  }

  kido_spv_info_t spv_info;
  memset(&spv_info, 0, sizeof(spv_info));
  if (!kido_spirv_reflect(spirv, spirv_bytes, &spv_info)) {
    free(spirv);
    free(consts);
    return send_err(w->sock_fd, KMTL_ERR_COMPILE, "SPIR-V validation or reflection failed", out_cap);
  }
  fn_type = spv_info.mtl_fn_type;
  uint32_t set_idx = (fn_type == KMTL_FN_TYPE_FRAGMENT) ? 1u : 0u;
  uint32_t orig_bmask = binding_mask;
  binding_mask |= spv_info.buf_mask[set_idx];
  readonly_mask = (orig_bmask == 0u && readonly_mask == 0u)
                      ? spv_info.buf_readonly_mask[set_idx]
                      : (readonly_mask & spv_info.buf_readonly_mask[set_idx]);
  if (!w->has_graphics && fn_type != KMTL_FN_TYPE_KERNEL) {
    free(spirv);
    free(consts);
    return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "graphics functions disabled on compute-only worker", out_cap);
  }
  if (spv_info.uses_ray_query && !w->has_raytracing) {
    free(spirv);
    free(consts);
    return send_err(w->sock_fd, KMTL_ERR_UNSUPP, "ray query shaders unsupported on this GPU", out_cap);
  }
  if (immediate_size > 0u &&
      (!spv_info.has_push_constants || fn_type == KMTL_FN_TYPE_FRAGMENT ||
       immediate_slot >= KMTL_MAX_BUFFER_SLOTS || immediate_size < 4u ||
       immediate_size > w->max_immediate_bytes ||
       immediate_size > w->props.limits.maxPushConstantsSize ||
       (immediate_size & 3u) != 0u || (binding_mask & (1u << immediate_slot)) != 0u)) {
    free(spirv);
    free(consts);
    return send_err(w->sock_fd, KMTL_ERR_COMPILE,
                    "compiled shader has invalid immediate push constant layout", out_cap);
  }

  vk_fn_spec_t *spec = fn_spec_create(w, lib->blob, NULL, fn_name, in_payload, in_len, fn_type,
                                      lib->is_binary, binding_mask, readonly_mask,
                                      immediate_slot, immediate_size, spirv, spirv_bytes);
  free(spirv);
  if (!spec) {
    free(consts);
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "compiled function SPIR-V memory quota exhausted", out_cap);
  }

  size_t idx = w->functions_cap;
  for (size_t i = 0; i < w->functions_cap; i++) {
    if (!w->functions[i].active) { idx = i; break; }
  }
  if (idx == w->functions_cap) {
    size_t ncap = 0u;
    vk_function_t *nf = (vk_function_t *)safe_grow_array(
        w->functions, w->functions_cap, 64u, sizeof(*nf), &ncap, true);
    if (!nf) {
      fn_spec_release(w, spec);
      free(consts);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
    }
    w->functions = nf;
    w->functions_cap = ncap;
  }

  uint64_t handle = 0u;
  if (!alloc_handle(w, false, &handle)) {
    fn_spec_release(w, spec);
    free(consts);
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "function handle space exhausted", out_cap);
  }
  vk_function_t *fn = &w->functions[idx];
  memset(fn, 0, sizeof(*fn));
  fn->active = true;
  fn->handle = handle;
  fn->client_id = req->client_id;
  fn->fn_type = fn_type;
  snprintf(fn->name, sizeof(fn->name), "%s", fn_name);
  fn->spirv = spec->spirv;
  fn->spirv_bytes = spec->spirv_bytes;
  fn->binding_mask = binding_mask;
  fn->readonly_mask = readonly_mask;
  fn->immediate_slot = immediate_slot;
  fn->immediate_size = immediate_size;
  fn->spv_info = spv_info;
  fn->consts = consts;
  fn->num_consts = fr.num_constants;
  fn->is_binary = lib->is_binary;
  fn->spec = spec;

  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = handle;
  resp.arg0 = (uint64_t)fn_type;
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

bool handle_destroy_function(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap) {
  vk_function_t *f = find_function(w, req->handle, req->client_id);
  if (!f) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown function handle", out_cap);
  destroy_function_slot(w, f);
  struct kmtl_resp_hdr resp = {0};
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

bool handle_create_compute_pipeline(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap) {
  vk_function_t *fn = find_function(w, req->handle, req->client_id);
  if (!has_client(w, req->client_id) || !fn) {
    return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown function handle", out_cap);
  }
  if (fn->fn_type != KMTL_FN_TYPE_KERNEL) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "compute pipeline requires a kernel function", out_cap);
  }
  if (!poll_retire_completed(w)) {
    send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
    return false;
  }
  if (w->max_psos_per_client > 0) {
    if (count_client_pipelines(w, req->client_id) >= w->max_psos_per_client && w->slots_in_flight > 0) {
      if (!drain_all_inflight(w)) {
        send_err(w->sock_fd, KMTL_ERR_GPU, "in-flight GPU command buffer failed", out_cap);
        return false;
      }
    }
    if (count_client_pipelines(w, req->client_id) >= w->max_psos_per_client) {
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "pipeline limit reached", out_cap);
    }
  }
  uint32_t dev_max_tg = w->props.limits.maxComputeWorkGroupInvocations;
  if (req->arg0 > dev_max_tg) {
    return send_err(w->sock_fd, KMTL_ERR_INVAL, "maxTotalThreadsPerThreadgroup exceeds device limit", out_cap);
  }
  uint32_t max_tg = req->arg0 ? (uint32_t)req->arg0 : dev_max_tg;

  VkShaderModuleCreateInfo smci = {
      .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
      .codeSize = fn->spirv_bytes,
      .pCode = fn->spirv,
  };
  VkShaderModule shader = VK_NULL_HANDLE;
  if (vkCreateShaderModule(w->device, &smci, NULL, &shader) != VK_SUCCESS) {
    return send_err(w->sock_fd, KMTL_ERR_COMPILE, "vkCreateShaderModule failed", out_cap);
  }

  VkDescriptorSetLayoutBinding bindings[KMTL_VK_MAX_SPV_BINDINGS];
  uint32_t nb = 0;
  for (uint32_t s = 0; s < KMTL_MAX_BUFFER_SLOTS; s++) {
    if (!(fn->binding_mask & (1u << s))) continue;
    bindings[nb++] = (VkDescriptorSetLayoutBinding){
        .binding = s,
        .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
        .descriptorCount = 1,
        .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
    };
  }
  for (uint32_t i = 0; i < fn->spv_info.num_bindings && nb < KMTL_VK_MAX_SPV_BINDINGS; i++) {
    if (fn->spv_info.bindings[i].set != 0u) continue;
    uint32_t b = fn->spv_info.bindings[i].binding;
    if (b < KMTL_MAX_BUFFER_SLOTS && (fn->binding_mask & (1u << b))) continue;
    bindings[nb++] = (VkDescriptorSetLayoutBinding){
        .binding = b,
        .descriptorType = fn->spv_info.bindings[i].desc_type,
        .descriptorCount = 1,
        .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
    };
  }
  VkDescriptorSetLayoutCreateInfo dslci = {
      .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
      .bindingCount = nb,
      .pBindings = bindings,
  };
  VkDescriptorSetLayout dsl = VK_NULL_HANDLE;
  if (vkCreateDescriptorSetLayout(w->device, &dslci, NULL, &dsl) != VK_SUCCESS) {
    vkDestroyShaderModule(w->device, shader, NULL);
    return send_err(w->sock_fd, KMTL_ERR_COMPILE, "vkCreateDescriptorSetLayout failed", out_cap);
  }

  uint32_t pcr_size = (fn->immediate_size > 0u) ? fn->immediate_size : 128u;
  if (pcr_size > w->props.limits.maxPushConstantsSize || (pcr_size & 3u) != 0u) {
    vkDestroyDescriptorSetLayout(w->device, dsl, NULL);
    vkDestroyShaderModule(w->device, shader, NULL);
    return send_err(w->sock_fd, KMTL_ERR_COMPILE,
                    "push constant range exceeds device maxPushConstantsSize", out_cap);
  }
  VkPushConstantRange pcr = {
      .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
      .offset = 0,
      .size = pcr_size,
  };
  VkPipelineLayoutCreateInfo plci = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
      .setLayoutCount = 1,
      .pSetLayouts = &dsl,
      .pushConstantRangeCount = 1,
      .pPushConstantRanges = &pcr,
  };
  VkPipelineLayout pl = VK_NULL_HANDLE;
  if (vkCreatePipelineLayout(w->device, &plci, NULL, &pl) != VK_SUCCESS) {
    vkDestroyDescriptorSetLayout(w->device, dsl, NULL);
    vkDestroyShaderModule(w->device, shader, NULL);
    return send_err(w->sock_fd, KMTL_ERR_COMPILE, "vkCreatePipelineLayout failed", out_cap);
  }

  vk_func_const_t *consts_copy = NULL;
  if (fn->num_consts > 0) {
    consts_copy = malloc(fn->num_consts * sizeof(*consts_copy));
    if (!consts_copy) {
      vkDestroyPipelineLayout(w->device, pl, NULL);
      vkDestroyDescriptorSetLayout(w->device, dsl, NULL);
      vkDestroyShaderModule(w->device, shader, NULL);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
    }
    memcpy(consts_copy, fn->consts, fn->num_consts * sizeof(*consts_copy));
  }

  size_t idx = w->pipelines_cap;
  for (size_t i = 0; i < w->pipelines_cap; i++) {
    if (!w->pipelines[i].active) { idx = i; break; }
  }
  if (idx == w->pipelines_cap) {
    size_t ncap = 0u;
    vk_pipeline_t *np = (vk_pipeline_t *)safe_grow_array(
        w->pipelines, w->pipelines_cap, 64u, sizeof(*np), &ncap, true);
    if (!np) {
      free(consts_copy);
      vkDestroyPipelineLayout(w->device, pl, NULL);
      vkDestroyDescriptorSetLayout(w->device, dsl, NULL);
      vkDestroyShaderModule(w->device, shader, NULL);
      return send_err(w->sock_fd, KMTL_ERR_NOMEM, "host OOM", out_cap);
    }
    w->pipelines = np;
    w->pipelines_cap = ncap;
  }

  uint64_t handle = 0u;
  if ((fn->spec && fn->spec->ref_count == UINT32_MAX) || !alloc_handle(w, false, &handle)) {
    free(consts_copy);
    vkDestroyPipelineLayout(w->device, pl, NULL);
    vkDestroyDescriptorSetLayout(w->device, dsl, NULL);
    vkDestroyShaderModule(w->device, shader, NULL);
    return send_err(w->sock_fd, KMTL_ERR_NOMEM, "pipeline handle or refcount limit reached", out_cap);
  }
  vk_pipeline_t *p = &w->pipelines[idx];
  memset(p, 0, sizeof(*p));
  p->active = true;
  p->pending_destroy = false;
  p->inflight_refs = 0;
  p->handle = handle;
  p->client_id = req->client_id;
  p->shader = shader;
  p->ds_layout = dsl;
  p->pipe_layout = pl;
  p->binding_mask = fn->binding_mask;
  p->readonly_mask = fn->readonly_mask;
  p->immediate_slot = fn->immediate_slot;
  p->immediate_size = fn->immediate_size;
  p->spv_info = fn->spv_info;
  p->max_tg = max_tg;
  p->pso_flags = req->arg1;
  p->is_binary = fn->is_binary;
  p->consts = consts_copy;
  p->num_consts = fn->num_consts;
  p->fn_spec = fn_spec_retain(fn->spec);

  uint32_t eff_sg = (fn->is_binary && w->subgroup_size != 32u) ? 32u : w->subgroup_size;
  struct kmtl_resp_hdr resp = {0};
  resp.status = KMTL_OK;
  resp.handle = handle;
  resp.arg0 = ((uint64_t)max_tg & 0xFFFFFFFFULL) | (((uint64_t)eff_sg & 0xFFFFFFFFULL) << 32);
  resp.arg1 = 0;
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

bool handle_destroy_pipeline(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap) {
  vk_pipeline_t *p = find_pipeline(w, req->handle, req->client_id);
  if (!p) return send_err(w->sock_fd, KMTL_ERR_NOENT, "unknown pipeline handle", out_cap);
  destroy_pipeline_slot(w, p);
  struct kmtl_resp_hdr resp = {0};
  return send_resp(w->sock_fd, resp, NULL, 0, out_cap);
}

