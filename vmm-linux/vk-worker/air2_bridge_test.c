/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * C99 integration tests for air2_bridge linking against kido-sh/air2 (libair2.a).
 */
#define _POSIX_C_SOURCE 200809L

#include "air2_bridge.h"

#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define SPV_MAGIC 0x07230203u
#define SPV_OP_EXTENSION 10u
#define SPV_OP_MEMORY_MODEL 14u
#define SPV_OP_CAPABILITY 17u
#define SPV_OP_DECORATE 71u
#define SPV_CAP_INT64 11u
#define SPV_CAP_VULKAN_MEMORY_MODEL 5345u
#define SPV_CAP_COOP_MATRIX_KHR 6022u
#define SPV_DEC_SPEC_ID 1u
#define SPV_MEM_MODEL_GLSL450 1u
#define SPV_MEM_MODEL_VULKAN 3u

static void write_le16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v & 0xFFu);
  p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void write_le32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xFFu);
  p[1] = (uint8_t)((v >> 8) & 0xFFu);
  p[2] = (uint8_t)((v >> 16) & 0xFFu);
  p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void write_le64(uint8_t *p, uint64_t v) {
  write_le32(p, (uint32_t)(v & 0xFFFFFFFFu));
  write_le32(p + 4, (uint32_t)(v >> 32));
}

static void write_be32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)((v >> 24) & 0xFFu);
  p[1] = (uint8_t)((v >> 16) & 0xFFu);
  p[2] = (uint8_t)((v >> 8) & 0xFFu);
  p[3] = (uint8_t)(v & 0xFFu);
}

static bool spirv_has_spec_id(const uint32_t *words, size_t bytes, uint32_t target_id) {
  assert(words != NULL && bytes >= 20u && (bytes & 3u) == 0u);
  assert(words[0] == SPV_MAGIC);
  size_t n = bytes / 4u;
  size_t i = 5u;
  while (i < n) {
    uint32_t hdr = words[i];
    uint32_t wc = hdr >> 16;
    uint32_t op = hdr & 0xFFFFu;
    assert(wc >= 1u && i + wc <= n);
    if (op == SPV_OP_DECORATE && wc >= 4u && words[i + 2u] == SPV_DEC_SPEC_ID &&
        words[i + 3u] == target_id) {
      return true;
    }
    i += wc;
  }
  return false;
}

static bool spirv_has_capability(const uint32_t *words, size_t bytes, uint32_t cap) {
  size_t n = bytes / 4u;
  size_t i = 5u;
  while (i < n) {
    uint32_t hdr = words[i];
    uint32_t wc = hdr >> 16;
    uint32_t op = hdr & 0xFFFFu;
    assert(wc >= 1u && i + wc <= n);
    if (op == SPV_OP_CAPABILITY && wc >= 2u && words[i + 1u] == cap) {
      return true;
    }
    i += wc;
  }
  return false;
}

static bool spirv_has_extension(const uint32_t *words, size_t bytes, const char *ext_name) {
  size_t n = bytes / 4u;
  size_t i = 5u;
  while (i < n) {
    uint32_t hdr = words[i];
    uint32_t wc = hdr >> 16;
    uint32_t op = hdr & 0xFFFFu;
    assert(wc >= 1u && i + wc <= n);
    if (op == SPV_OP_EXTENSION && wc >= 2u) {
      char buf[128];
      size_t blen = (wc - 1u) * 4u;
      if (blen >= sizeof(buf)) blen = sizeof(buf) - 1u;
      memcpy(buf, &words[i + 1u], blen);
      buf[blen] = '\0';
      if (strcmp(buf, ext_name) == 0) return true;
    }
    i += wc;
  }
  return false;
}

static uint32_t spirv_memory_model(const uint32_t *words, size_t bytes) {
  size_t n = bytes / 4u;
  size_t i = 5u;
  while (i < n) {
    uint32_t hdr = words[i];
    uint32_t wc = hdr >> 16;
    uint32_t op = hdr & 0xFFFFu;
    assert(wc >= 1u && i + wc <= n);
    if (op == SPV_OP_MEMORY_MODEL && wc >= 3u) {
      return words[i + 2u];
    }
    i += wc;
  }
  return 0u;
}

static bool resolve_llvm_as(char *out, size_t out_cap) {
  const char *env_as = getenv("LLVM_AS");
  if (env_as && env_as[0] != '\0' && access(env_as, X_OK) == 0) {
    snprintf(out, out_cap, "%s", env_as);
    return true;
  }
  const char *cfg_vars[2] = {"AIR2_LLVM_CONFIG", "LLVM_CONFIG"};
  for (size_t i = 0; i < 2; i++) {
    const char *cfg = getenv(cfg_vars[i]);
    if (!cfg || cfg[0] == '\0') continue;
    const char *slash = strrchr(cfg, '/');
    if (slash) {
      size_t dlen = (size_t)(slash - cfg);
      if (dlen + 9u < out_cap) {
        memcpy(out, cfg, dlen);
        snprintf(out + dlen, out_cap - dlen, "/llvm-as");
        if (access(out, X_OK) == 0) return true;
      }
    }
  }
  const char *std_paths[2] = {
      "/opt/homebrew/opt/llvm/bin/llvm-as",
      "/usr/local/opt/llvm/bin/llvm-as",
  };
  for (size_t i = 0; i < 2; i++) {
    if (access(std_paths[i], X_OK) == 0) {
      snprintf(out, out_cap, "%s", std_paths[i]);
      return true;
    }
  }
  const char *names[6] = {"llvm-as-23", "llvm-as-22", "llvm-as-21",
                          "llvm-as-20", "llvm-as-19", "llvm-as"};
  const char *path = getenv("PATH");
  if (!path) return false;
  for (size_t n = 0; n < 6; n++) {
    const char *p = path;
    while (*p) {
      const char *colon = strchr(p, ':');
      size_t dlen = colon ? (size_t)(colon - p) : strlen(p);
      if (dlen > 0 && dlen + 1u + strlen(names[n]) + 1u < out_cap) {
        memcpy(out, p, dlen);
        out[dlen] = '/';
        strcpy(out + dlen + 1u, names[n]);
        if (access(out, X_OK) == 0) return true;
      }
      if (!colon) break;
      p = colon + 1;
    }
  }
  return false;
}

static uint8_t *assemble_llvm_ir(const char *llvm_as, const char *ir, size_t *out_len) {
  int in_pipe[2];
  int out_pipe[2];
  assert(pipe(in_pipe) == 0);
  assert(pipe(out_pipe) == 0);

  pid_t pid = fork();
  assert(pid >= 0);
  if (pid == 0) {
    close(in_pipe[1]);
    close(out_pipe[0]);
    dup2(in_pipe[0], STDIN_FILENO);
    dup2(out_pipe[1], STDOUT_FILENO);
    close(in_pipe[0]);
    close(out_pipe[1]);
    execl(llvm_as, llvm_as, "-o", "-", (char *)NULL);
    _exit(127);
  }

  close(in_pipe[0]);
  close(out_pipe[1]);

  size_t ir_len = strlen(ir);
  size_t written = 0;
  while (written < ir_len) {
    ssize_t w = write(in_pipe[1], ir + written, ir_len - written);
    if (w < 0 && errno == EINTR) continue;
    assert(w > 0);
    written += (size_t)w;
  }
  close(in_pipe[1]);

  size_t cap = 4096u;
  size_t len = 0u;
  uint8_t *buf = (uint8_t *)malloc(cap);
  assert(buf != NULL);
  for (;;) {
    if (len == cap) {
      cap *= 2u;
      buf = (uint8_t *)realloc(buf, cap);
      assert(buf != NULL);
    }
    ssize_t r = read(out_pipe[0], buf + len, cap - len);
    if (r < 0 && errno == EINTR) continue;
    assert(r >= 0);
    if (r == 0) break;
    len += (size_t)r;
  }
  close(out_pipe[0]);

  int status = 0;
  while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
  assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  assert(len >= 4u);
  *out_len = len;
  return buf;
}

typedef struct {
  const char *name;
  uint8_t fn_type;
  const uint8_t *bc;
  size_t bc_len;
} synth_fn_t;

static uint8_t *build_synth_metallib(const synth_fn_t *fns, size_t count, size_t *out_len) {
  size_t fn_list_bytes = 0;
  size_t bc_total_bytes = 0;
  for (size_t i = 0; i < count; i++) {
    size_t nlen = strlen(fns[i].name) + 1u;
    size_t entry_sz = 4u + (4u + 2u + nlen) + (4u + 2u + 1u) + (4u + 2u + 24u) +
                      (4u + 2u + 8u) + 4u;
    fn_list_bytes += entry_sz;
    bc_total_bytes += fns[i].bc_len;
  }

  const uint64_t hdr_sz = 88u;
  const uint64_t fn_off = hdr_sz;
  const uint64_t bc_off = fn_off + 4u + fn_list_bytes;
  const uint64_t total_sz = bc_off + bc_total_bytes;

  uint8_t *buf = (uint8_t *)calloc(1, (size_t)total_sz);
  assert(buf != NULL);

  memcpy(buf, "MTLB", 4);
  write_le16(buf + 4, 2u);
  write_le16(buf + 6, 7u);
  write_le64(buf + 16, total_sz);
  write_le64(buf + 24, fn_off);
  write_le64(buf + 32, fn_list_bytes);
  write_le64(buf + 72, bc_off);
  write_le64(buf + 80, bc_total_bytes);

  write_le32(buf + fn_off, (uint32_t)count);
  size_t pos = (size_t)fn_off + 4u;
  uint64_t bc_rel = 0;

  for (size_t i = 0; i < count; i++) {
    size_t nlen = strlen(fns[i].name) + 1u;
    size_t entry_sz = 4u + (4u + 2u + nlen) + (4u + 2u + 1u) + (4u + 2u + 24u) +
                      (4u + 2u + 8u) + 4u;
    write_le32(buf + pos, (uint32_t)entry_sz);
    pos += 4u;

    memcpy(buf + pos, "NAME", 4);
    pos += 4u;
    write_le16(buf + pos, (uint16_t)nlen);
    pos += 2u;
    memcpy(buf + pos, fns[i].name, nlen);
    pos += nlen;

    memcpy(buf + pos, "TYPE", 4);
    pos += 4u;
    write_le16(buf + pos, 1u);
    pos += 2u;
    buf[pos++] = fns[i].fn_type;

    memcpy(buf + pos, "OFFT", 4);
    pos += 4u;
    write_le16(buf + pos, 24u);
    pos += 2u;
    write_le64(buf + pos + 16u, bc_rel);
    pos += 24u;

    memcpy(buf + pos, "MDSZ", 4);
    pos += 4u;
    write_le16(buf + pos, 8u);
    pos += 2u;
    write_le64(buf + pos, (uint64_t)fns[i].bc_len);
    pos += 8u;

    memcpy(buf + pos, "ENDT", 4);
    pos += 4u;

    memcpy(buf + bc_off + bc_rel, fns[i].bc, fns[i].bc_len);
    bc_rel += fns[i].bc_len;
  }

  assert(pos == (size_t)bc_off);
  *out_len = (size_t)total_sz;
  return buf;
}

static uint8_t *wrap_macho_fat(const uint8_t *slice, size_t slice_len, size_t *out_len) {
  const uint32_t data_off = 32u;
  size_t total = data_off + slice_len;
  uint8_t *buf = (uint8_t *)calloc(1, total);
  assert(buf != NULL);
  write_be32(buf + 0, 0xCAFEBABEu);
  write_be32(buf + 4, 1u);
  write_be32(buf + 16, data_off);
  write_be32(buf + 20, (uint32_t)slice_len);
  memcpy(buf + data_off, slice, slice_len);
  *out_len = total;
  return buf;
}

static uint8_t *read_file_all(const char *path, size_t *out_len) {
  FILE *f = fopen(path, "rb");
  assert(f != NULL);
  assert(fseek(f, 0, SEEK_END) == 0);
  long sz = ftell(f);
  assert(sz > 0);
  assert(fseek(f, 0, SEEK_SET) == 0);
  uint8_t *buf = (uint8_t *)malloc((size_t)sz);
  assert(buf != NULL);
  assert(fread(buf, 1, (size_t)sz, f) == (size_t)sz);
  fclose(f);
  *out_len = (size_t)sz;
  return buf;
}

static void test_coop_mode_evaluation(void) {
  bool fp16 = true;
  bool fp32 = true;

  /* Empty table yields false for both modes. */
  kido_air2_eval_coop_matrix_modes(NULL, 0, true, &fp16, &fp32);
  assert(!fp16 && !fp32);

  /* Only homogeneous FP16 without mixed FP16+FP32 must keep fp16 disabled. */
  kido_air2_coop_mode_t partial_fp16[2] = {
      {8, 8, 8, 16, 16, 16, 16, true, true, false},
      {16, 16, 16, 16, 16, 32, 32, true, true, false},
  };
  kido_air2_eval_coop_matrix_modes(partial_fp16, 2, true, &fp16, &fp32);
  assert(!fp16 && !fp32);

  /* Saturating accumulation or non-subgroup scope must be ignored. */
  kido_air2_coop_mode_t bad_flags[3] = {
      {8, 8, 8, 16, 16, 16, 16, true, true, false},
      {8, 8, 8, 16, 16, 32, 32, true, true, true},
      {8, 8, 8, 32, 32, 32, 32, true, false, false},
  };
  kido_air2_eval_coop_matrix_modes(bad_flags, 3, true, &fp16, &fp32);
  assert(!fp16 && !fp32);

  /* Full 8x8x8 subgroup FP16+FP16, FP16+FP32, and FP32+FP32 modes. */
  kido_air2_coop_mode_t full_modes[3] = {
      {8, 8, 8, 16, 16, 16, 16, true, true, false},
      {8, 8, 8, 16, 16, 32, 32, true, true, false},
      {8, 8, 8, 32, 32, 32, 32, true, true, false},
  };
  kido_air2_eval_coop_matrix_modes(full_modes, 3, true, &fp16, &fp32);
  assert(fp16 && fp32);

  /* Without FP16 storage support, FP16 coop matrix stays off while FP32 stays on. */
  kido_air2_eval_coop_matrix_modes(full_modes, 3, false, &fp16, &fp32);
  assert(!fp16 && fp32);
}

static void test_caps_builder(void) {
  kido_air2_hw_info_t hw;
  memset(&hw, 0, sizeof(hw));
  hw.has_float16 = true;
  hw.has_bfloat16 = true;
  hw.has_int16 = true;
  hw.has_int8 = true;
  hw.has_storage_16bit = true;
  hw.has_storage_8bit = true;
  hw.has_int64 = false;
  hw.has_coop_matrix_fp16_8x8 = true;
  hw.has_coop_matrix_fp32_8x8 = true;
  hw.has_subgroup_extended_types = true;
  hw.max_workgroup_memory = 49152u;
  hw.subgroup_ops = AIR2_SUBGROUP_ALL | AIR2_SUBGROUP_CLUSTERED;
  hw.subgroup_size = 32u;
  hw.ssbo_offset_align = 48u; /* Non-power-of-two sanitized to 32. */

  air2_target_caps_t caps;
  assert(kido_air2_build_caps(&hw, &caps));
  assert(caps.struct_size == sizeof(air2_target_caps_t));
  assert(caps.abi_version == AIR2_ABI_VERSION);
  assert(caps.local_size_spec_id_base == 65536u);
  assert(caps.max_workgroup_memory == 49152u);
  assert(caps.has_float16);
  assert(caps.has_bfloat16);
  assert(!caps.has_int64);
  assert(caps.has_coop_matrix_fp16_8x8);
  assert(caps.has_coop_matrix_fp32_8x8);
  assert(caps.has_subgroup_extended_types);
  assert((caps.subgroup_ops & AIR2_SUBGROUP_CLUSTERED) != 0u);
  assert(caps.subgroup_size == 32u);
  assert(caps.ssbo_offset_align == 32u);

  /* Disabling storage_16bit forces has_coop_matrix_fp16_8x8 off. */
  hw.has_storage_16bit = false;
  hw.subgroup_size = 0u;
  assert(kido_air2_build_caps(&hw, &caps));
  assert(!caps.has_coop_matrix_fp16_8x8);
  assert(caps.has_coop_matrix_fp32_8x8);
  assert(caps.subgroup_size == 16u);

  assert(!kido_air2_build_caps(NULL, &caps));
  assert(!kido_air2_build_caps(&hw, NULL));
}

static const char *kIrVecAdd =
    "target datalayout = \"e-p:64:64:64-i1:8:8-i32:32:32-i64:64:64-f32:32:32\"\n"
    "define void @vec_add(ptr addrspace(1) readonly %a,\n"
    "                     ptr addrspace(1) readonly %b,\n"
    "                     ptr addrspace(1) writeonly %c,\n"
    "                     i32 %gid) {\n"
    "entry:\n"
    "  %g64 = zext i32 %gid to i64\n"
    "  %pa = getelementptr inbounds float, ptr addrspace(1) %a, i64 %g64\n"
    "  %pb = getelementptr inbounds float, ptr addrspace(1) %b, i64 %g64\n"
    "  %pc = getelementptr inbounds float, ptr addrspace(1) %c, i64 %g64\n"
    "  %va = load float, ptr addrspace(1) %pa, align 4\n"
    "  %vb = load float, ptr addrspace(1) %pb, align 4\n"
    "  %sum = fadd float %va, %vb\n"
    "  store float %sum, ptr addrspace(1) %pc, align 4\n"
    "  ret void\n"
    "}\n"
    "!air.kernel = !{!0}\n"
    "!0 = !{ptr @vec_add, !1, !2}\n"
    "!1 = !{}\n"
    "!2 = !{!3, !4, !5, !6}\n"
    "!3 = !{i32 0, !\"air.buffer\", !\"air.location_index\", i32 0, i32 1, !\"air.read\", !\"air.address_space\", i32 1}\n"
    "!4 = !{i32 1, !\"air.buffer\", !\"air.location_index\", i32 1, i32 1, !\"air.read\", !\"air.address_space\", i32 1}\n"
    "!5 = !{i32 2, !\"air.buffer\", !\"air.location_index\", i32 2, i32 1, !\"air.read_write\", !\"air.address_space\", i32 1}\n"
    "!6 = !{i32 3, !\"air.thread_position_in_grid\"}\n";

static const char *kIrTg48k =
    "target datalayout = \"e-p:64:64:64-i1:8:8-i32:32:32-i64:64:64-f32:32:32\"\n"
    "@tile = internal unnamed_addr addrspace(3) global [12288 x float] undef, align 4\n"
    "define void @tg_48k(ptr addrspace(1) writeonly %out, i32 %tid) {\n"
    "entry:\n"
    "  %idx = and i32 %tid, 1023\n"
    "  %p = getelementptr inbounds [12288 x float], ptr addrspace(3) @tile, i32 0, i32 %idx\n"
    "  store float 1.000000e+00, ptr addrspace(3) %p, align 4\n"
    "  %v = load float, ptr addrspace(3) %p, align 4\n"
    "  %po = getelementptr inbounds float, ptr addrspace(1) %out, i32 %tid\n"
    "  store float %v, ptr addrspace(1) %po, align 4\n"
    "  ret void\n"
    "}\n"
    "!air.kernel = !{!0}\n"
    "!0 = !{ptr @tg_48k, !1, !2}\n"
    "!1 = !{}\n"
    "!2 = !{!3, !4}\n"
    "!3 = !{i32 0, !\"air.buffer\", !\"air.location_index\", i32 0, i32 1, !\"air.read_write\", !\"air.address_space\", i32 1}\n"
    "!4 = !{i32 1, !\"air.thread_index_in_threadgroup\"}\n";

static const char *kIrCoopFp16 =
    "target datalayout = \"e-p:64:64:64-i1:8:8-i16:16:16-i32:32:32-i64:64:64-f16:16:16-f32:32:32\"\n"
    "declare <2 x half> @air.simdgroup_matrix_8x8_create.v2f16(half)\n"
    "declare <2 x half> @air.simdgroup_matrix_8x8_load.v2f16.p1(ptr addrspace(1), i64, i1)\n"
    "declare <2 x half> @air.simdgroup_matrix_8x8_multiply_accumulate.v2f16(<2 x half>, <2 x half>, <2 x half>)\n"
    "declare void @air.simdgroup_matrix_8x8_store.v2f16.p1(<2 x half>, ptr addrspace(1), i64, i1)\n"
    "define void @gemm_fp16_8x8(ptr addrspace(1) readonly %a,\n"
    "                           ptr addrspace(1) readonly %b,\n"
    "                           ptr addrspace(1) writeonly %d) {\n"
    "entry:\n"
    "  %acc0 = call <2 x half> @air.simdgroup_matrix_8x8_create.v2f16(half 0xH0000)\n"
    "  %ma = call <2 x half> @air.simdgroup_matrix_8x8_load.v2f16.p1(ptr addrspace(1) %a, i64 8, i1 false)\n"
    "  %mb = call <2 x half> @air.simdgroup_matrix_8x8_load.v2f16.p1(ptr addrspace(1) %b, i64 8, i1 false)\n"
    "  %acc1 = call <2 x half> @air.simdgroup_matrix_8x8_multiply_accumulate.v2f16(<2 x half> %ma, <2 x half> %mb, <2 x half> %acc0)\n"
    "  call void @air.simdgroup_matrix_8x8_store.v2f16.p1(<2 x half> %acc1, ptr addrspace(1) %d, i64 8, i1 false)\n"
    "  ret void\n"
    "}\n"
    "!air.kernel = !{!0}\n"
    "!0 = !{ptr @gemm_fp16_8x8, !1, !2}\n"
    "!1 = !{}\n"
    "!2 = !{!3, !4, !5}\n"
    "!3 = !{i32 0, !\"air.buffer\", !\"air.location_index\", i32 0, i32 1, !\"air.read\", !\"air.address_space\", i32 1}\n"
    "!4 = !{i32 1, !\"air.buffer\", !\"air.location_index\", i32 1, i32 1, !\"air.read\", !\"air.address_space\", i32 1}\n"
    "!5 = !{i32 2, !\"air.buffer\", !\"air.location_index\", i32 2, i32 1, !\"air.read_write\", !\"air.address_space\", i32 1}\n";

static const char *kIrCoopFp32 =
    "target datalayout = \"e-p:64:64:64-i1:8:8-i32:32:32-i64:64:64-f32:32:32\"\n"
    "declare <2 x float> @air.simdgroup_matrix_8x8_load.v2f32.p1(ptr addrspace(1), i64, i1)\n"
    "declare <2 x float> @air.simdgroup_matrix_8x8_multiply.v2f32(<2 x float>, <2 x float>)\n"
    "declare void @air.simdgroup_matrix_8x8_store.v2f32.p1(<2 x float>, ptr addrspace(1), i64, i1)\n"
    "define void @gemm_fp32_8x8(ptr addrspace(1) readonly %a,\n"
    "                           ptr addrspace(1) readonly %b,\n"
    "                           ptr addrspace(1) writeonly %d) {\n"
    "entry:\n"
    "  %ma = call <2 x float> @air.simdgroup_matrix_8x8_load.v2f32.p1(ptr addrspace(1) %a, i64 8, i1 false)\n"
    "  %mb = call <2 x float> @air.simdgroup_matrix_8x8_load.v2f32.p1(ptr addrspace(1) %b, i64 8, i1 true)\n"
    "  %md = call <2 x float> @air.simdgroup_matrix_8x8_multiply.v2f32(<2 x float> %ma, <2 x float> %mb)\n"
    "  call void @air.simdgroup_matrix_8x8_store.v2f32.p1(<2 x float> %md, ptr addrspace(1) %d, i64 8, i1 false)\n"
    "  ret void\n"
    "}\n"
    "!air.kernel = !{!0}\n"
    "!0 = !{ptr @gemm_fp32_8x8, !1, !2}\n"
    "!1 = !{}\n"
    "!2 = !{!3, !4, !5}\n"
    "!3 = !{i32 0, !\"air.buffer\", !\"air.location_index\", i32 0, i32 1, !\"air.read\", !\"air.address_space\", i32 1}\n"
    "!4 = !{i32 1, !\"air.buffer\", !\"air.location_index\", i32 1, i32 1, !\"air.read\", !\"air.address_space\", i32 1}\n"
    "!5 = !{i32 2, !\"air.buffer\", !\"air.location_index\", i32 2, i32 1, !\"air.read_write\", !\"air.address_space\", i32 1}\n";

static void test_msl_frontend_via_air2(void) {
  static const char *kMslSrc =
      "#include <metal_stdlib>\n"
      "using namespace metal;\n"
      "struct VIn { float3 pos [[attribute(0)]]; float2 uv [[attribute(1)]]; };\n"
      "struct VOut { float4 pos [[position]]; float2 uv; };\n"
      "vertex VOut vs_main(VIn in [[stage_in]], constant float4x4 &mvp [[buffer(1)]]) {\n"
      "  VOut o; o.pos = mvp * float4(in.pos, 1.0f); o.uv = in.uv; return o;\n"
      "}\n"
      "fragment float4 fs_main(VOut in [[stage_in]], texture2d<float> t [[texture(0)]],\n"
      "                        sampler s [[sampler(0)]]) {\n"
      "  return t.sample(s, in.uv);\n"
      "}\n"
      "kernel void tg_vec4(device float4 *out [[buffer(0)]],\n"
      "                    threadgroup float4 *smem [[threadgroup(0)]],\n"
      "                    uint tid [[thread_index_in_threadgroup]]) {\n"
      "  smem[tid] = float4(SCALE_K * float(tid));\n"
      "  threadgroup_barrier(mem_flags::mem_threadgroup);\n"
      "  out[tid] = smem[tid];\n"
      "}\n";

  char err[512] = {0};
  char *names = NULL;
  size_t names_len = 0;

  /* Compute-only inspection returns only tg_vec4. */
  assert(kido_air2_inspect_msl_names(kMslSrc, strlen(kMslSrc), false, &names, &names_len, 4096u,
                                     err, sizeof(err)));
  const char exp_comp[] = "tg_vec4";
  assert(names_len == sizeof(exp_comp));
  assert(memcmp(names, exp_comp, sizeof(exp_comp)) == 0);
  free(names);

  /* Graphics-enabled inspection returns all 3 stages. */
  names = NULL;
  names_len = 0;
  assert(kido_air2_inspect_msl_names(kMslSrc, strlen(kMslSrc), true, &names, &names_len, 4096u,
                                     err, sizeof(err)));
  const char exp_all[] = "vs_main\0fs_main\0tg_vec4";
  assert(names_len == sizeof(exp_all));
  assert(memcmp(names, exp_all, sizeof(exp_all)) == 0);
  free(names);

  kido_air2_session_t sess;
  assert(kido_air2_session_init(&sess));

  kido_air2_hw_info_t hw;
  memset(&hw, 0, sizeof(hw));
  hw.max_workgroup_memory = 16384u; /* Broadcom V3D 16 KiB budget */
  hw.subgroup_size = 16u;
  hw.ssbo_offset_align = 64u;
  air2_target_caps_t caps16;
  assert(kido_air2_build_caps(&hw, &caps16));

  /* Macros + 16 KiB dynamic threadgroup sizing. */
  air2_msl_macro_t mac = {.key = "SCALE_K", .key_len = 7u, .val = "2.5f", .val_len = 4u};
  kido_air2_glsl_t glsl;
  assert(kido_air2_compile_msl_glsl(&sess, kMslSrc, strlen(kMslSrc), &mac, 1u, "tg_vec4", true,
                                    &caps16, &glsl, err, sizeof(err)));
  assert(glsl.mtl_fn_type == 3u);
  assert(glsl.binding_mask == 0x1u);
  assert(strstr(glsl.glsl, "#define SCALE_K 2.5f") != NULL);
  assert(strstr(glsl.glsl, "shared vec4 _kmtl_tg0[1024];") != NULL);
  assert(strstr(glsl.glsl, "local_size_x_id = 65536") != NULL);
  kido_air2_glsl_free(&glsl);

  /* 32 KiB budget scales dynamic threadgroup array to 2048 vec4s. */
  hw.max_workgroup_memory = 32768u;
  air2_target_caps_t caps32;
  assert(kido_air2_build_caps(&hw, &caps32));
  assert(kido_air2_compile_msl_glsl(&sess, kMslSrc, strlen(kMslSrc), &mac, 1u, "tg_vec4", true,
                                    &caps32, &glsl, err, sizeof(err)));
  assert(strstr(glsl.glsl, "shared vec4 _kmtl_tg0[2048];") != NULL);
  kido_air2_glsl_free(&glsl);

  /* Vertex & fragment stages via session AIR2_INPUT_MSL_SOURCE + compute-only rejection. */
  assert(!kido_air2_compile_msl_glsl(&sess, kMslSrc, strlen(kMslSrc), NULL, 0u, "vs_main", false,
                                     &caps16, &glsl, err, sizeof(err)));
  assert(glsl.glsl == NULL && err[0] != '\0');

  assert(kido_air2_compile_msl_glsl(&sess, kMslSrc, strlen(kMslSrc), NULL, 0u, "vs_main", true,
                                    &caps16, &glsl, err, sizeof(err)));
  assert(glsl.mtl_fn_type == 1u);
  assert(glsl.binding_mask == (1u << 1));
  assert(glsl.ginfo.vertex_input_mask == 0x3u);
  assert(strstr(glsl.glsl, "set = 0, binding = 1") != NULL);
  kido_air2_glsl_free(&glsl);

  assert(kido_air2_compile_msl_glsl(&sess, kMslSrc, strlen(kMslSrc), NULL, 0u, "fs_main", true,
                                    &caps16, &glsl, err, sizeof(err)));
  assert(glsl.mtl_fn_type == 2u);
  assert(glsl.ginfo.texture_mask == 0x1u);
  assert(glsl.ginfo.sampler_mask == 0x1u);
  assert(strstr(glsl.glsl, "set = 1, binding = 32") != NULL);
  assert(strstr(glsl.glsl, "set = 1, binding = 48") != NULL);
  kido_air2_glsl_free(&glsl);

  /* Security guard: arbitrary #include rejected. */
  const char *bad = "#include \"/etc/passwd\"\nkernel void k(uint i [[thread_position_in_grid]]) {}\n";
  assert(!kido_air2_compile_msl_glsl(&sess, bad, strlen(bad), NULL, 0u, "k", true, &caps16, &glsl,
                                     err, sizeof(err)));
  assert(glsl.glsl == NULL && err[0] != '\0');

  kido_air2_session_destroy(&sess);
}

int main(int argc, char **argv) {
  assert(kido_air2_available());
  assert(air2_abi_version() == AIR2_ABI_VERSION);

  test_coop_mode_evaluation();
  test_caps_builder();
  test_msl_frontend_via_air2();

  char llvm_as[4096] = {0};
  if (!resolve_llvm_as(llvm_as, sizeof(llvm_as))) {
    printf("air2_bridge_test: llvm-as unavailable; skipped LLVM IR metallib checks (MSL+caps PASS)\n");
    return 0;
  }

  size_t bc_vec_len = 0, bc_tg_len = 0, bc_fp16_len = 0, bc_fp32_len = 0;
  uint8_t *bc_vec = assemble_llvm_ir(llvm_as, kIrVecAdd, &bc_vec_len);
  uint8_t *bc_tg = assemble_llvm_ir(llvm_as, kIrTg48k, &bc_tg_len);
  uint8_t *bc_fp16 = assemble_llvm_ir(llvm_as, kIrCoopFp16, &bc_fp16_len);
  uint8_t *bc_fp32 = assemble_llvm_ir(llvm_as, kIrCoopFp32, &bc_fp32_len);

  /* Build a synthetic .metallib containing vertex, fragment, and compute functions. */
  synth_fn_t synth_fns[6] = {
      {"skip_vertex", AIR2_FN_VERTEX, bc_vec, bc_vec_len},
      {"frag_main", AIR2_FN_FRAGMENT, bc_vec, bc_vec_len},
      {"vec_add", AIR2_FN_COMPUTE, bc_vec, bc_vec_len},
      {"tg_48k", AIR2_FN_COMPUTE, bc_tg, bc_tg_len},
      {"gemm_fp16_8x8", AIR2_FN_COMPUTE, bc_fp16, bc_fp16_len},
      {"gemm_fp32_8x8", AIR2_FN_COMPUTE, bc_fp32, bc_fp32_len},
  };
  size_t mlib_len = 0;
  uint8_t *mlib = build_synth_metallib(synth_fns, 6, &mlib_len);
  size_t fat_len = 0;
  uint8_t *fat_mlib = wrap_macho_fat(mlib, mlib_len, &fat_len);

  /* 1. Metallib inspection (MTLB and Mach-O FAT), compute-only vs all-stage name encoding. */
  assert(kido_air2_fn_type_to_mtl(AIR2_FN_VERTEX) == 1u);
  assert(kido_air2_fn_type_to_mtl(AIR2_FN_FRAGMENT) == 2u);
  assert(kido_air2_fn_type_to_mtl(AIR2_FN_COMPUTE) == 3u);
  assert(kido_air2_fn_type_to_mtl(99u) == 0u);

  char err[512] = {0};
  char *names = NULL;
  size_t names_len = 0;
  assert(kido_air2_inspect_metallib_names(mlib, mlib_len, &names, &names_len, 4096u, err,
                                          sizeof(err)));
  const char expected_names[] = "vec_add\0tg_48k\0gemm_fp16_8x8\0gemm_fp32_8x8";
  assert(names_len == sizeof(expected_names));
  assert(memcmp(names, expected_names, sizeof(expected_names)) == 0);
  free(names);

  names = NULL;
  names_len = 0;
  assert(kido_air2_inspect_metallib_names_ex(mlib, mlib_len, true, &names, &names_len, 4096u, err,
                                             sizeof(err)));
  const char expected_all_names[] = "skip_vertex\0frag_main\0vec_add\0tg_48k\0gemm_fp16_8x8\0gemm_fp32_8x8";
  assert(names_len == sizeof(expected_all_names));
  assert(memcmp(names, expected_all_names, sizeof(expected_all_names)) == 0);
  free(names);

  uint32_t mtl_ft = 0u;
  assert(kido_air2_find_metallib_fn_type(fat_mlib, fat_len, "skip_vertex", &mtl_ft, err, sizeof(err)));
  assert(mtl_ft == 1u);
  assert(kido_air2_find_metallib_fn_type(fat_mlib, fat_len, "frag_main", &mtl_ft, err, sizeof(err)));
  assert(mtl_ft == 2u);
  assert(kido_air2_find_metallib_fn_type(fat_mlib, fat_len, "vec_add", &mtl_ft, err, sizeof(err)));
  assert(mtl_ft == 3u);
  assert(!kido_air2_find_metallib_fn_type(fat_mlib, fat_len, "missing_fn", &mtl_ft, err, sizeof(err)));
  assert(mtl_ft == 0u);

  names = NULL;
  names_len = 0;
  assert(kido_air2_inspect_metallib_names(fat_mlib, fat_len, &names, &names_len, 4096u, err,
                                          sizeof(err)));
  assert(names_len == sizeof(expected_names));
  assert(memcmp(names, expected_names, sizeof(expected_names)) == 0);
  free(names);

  /* Truncated or corrupt metallib must fail cleanly. */
  assert(!kido_air2_inspect_metallib_names(mlib, 16u, &names, &names_len, 4096u, err, sizeof(err)));
  assert(names == NULL && names_len == 0 && err[0] != '\0');
  const uint8_t garbage[16] = "NOT_A_METALLIB!";
  assert(!kido_air2_inspect_metallib_names(garbage, sizeof(garbage), &names, &names_len, 4096u, err,
                                           sizeof(err)));
  assert(names == NULL && names_len == 0 && err[0] != '\0');

  /* 2. Session lifecycle and VulkanGeneric compilation (SpecId 65536..65538, Int64 off/on). */
  kido_air2_session_t sess;
  assert(kido_air2_session_init(&sess));

  kido_air2_hw_info_t hw;
  memset(&hw, 0, sizeof(hw));
  hw.has_float16 = true;
  hw.has_bfloat16 = false;
  hw.has_int16 = true;
  hw.has_int8 = true;
  hw.has_storage_16bit = true;
  hw.has_storage_8bit = true;
  hw.has_int64 = false;
  hw.max_workgroup_memory = 49152u;
  hw.subgroup_ops = AIR2_SUBGROUP_ALL;
  hw.subgroup_size = 32u;
  hw.ssbo_offset_align = 64u;

  air2_target_caps_t caps;
  assert(kido_air2_build_caps(&hw, &caps));

  kido_air2_spirv_t spv;
  assert(kido_air2_compile_metallib(&sess, fat_mlib, fat_len, "vec_add", &caps, &spv, err,
                                    sizeof(err)));
  assert(spv.binding_mask == 0x7u);
  assert(spv.readonly_mask == 0x3u);
  assert(spirv_has_spec_id(spv.words, spv.bytes, 65536u));
  assert(spirv_has_spec_id(spv.words, spv.bytes, 65537u));
  assert(spirv_has_spec_id(spv.words, spv.bytes, 65538u));
  assert(!spirv_has_capability(spv.words, spv.bytes, SPV_CAP_INT64));
  assert(spirv_memory_model(spv.words, spv.bytes) == SPV_MEM_MODEL_GLSL450);
  kido_air2_spirv_free(&spv);
  assert(spv.words == NULL && spv.bytes == 0);
  kido_air2_spirv_free(&spv); /* Idempotent free */

  /* 3. Verify real maxComputeSharedMemorySize propagation (48 KiB succeeds vs 32 KiB fails). */
  assert(kido_air2_compile_metallib(&sess, mlib, mlib_len, "tg_48k", &caps, &spv, err,
                                    sizeof(err)));
  assert(spirv_has_spec_id(spv.words, spv.bytes, 65536u));
  kido_air2_spirv_free(&spv);

  kido_air2_hw_info_t hw_32k = hw;
  hw_32k.max_workgroup_memory = 32768u;
  air2_target_caps_t caps_32k;
  assert(kido_air2_build_caps(&hw_32k, &caps_32k));
  assert(!kido_air2_compile_metallib(&sess, mlib, mlib_len, "tg_48k", &caps_32k, &spv, err,
                                     sizeof(err)));
  assert(spv.words == NULL && err[0] != '\0');

  /* 4. Cooperative matrix capability toggling: FP16 8x8 ON vs OFF. */
  kido_air2_hw_info_t hw_cm = hw;
  hw_cm.has_int64 = true;
  hw_cm.has_coop_matrix_fp16_8x8 = true;
  hw_cm.has_coop_matrix_fp32_8x8 = true;
  air2_target_caps_t caps_cm;
  assert(kido_air2_build_caps(&hw_cm, &caps_cm));

  assert(kido_air2_compile_metallib(&sess, mlib, mlib_len, "gemm_fp16_8x8", &caps_cm, &spv, err,
                                    sizeof(err)));
  assert(spv.binding_mask == 0x7u);
  assert(spv.readonly_mask == 0x3u);
  assert(spirv_has_spec_id(spv.words, spv.bytes, 65536u));
  assert(spirv_has_capability(spv.words, spv.bytes, SPV_CAP_COOP_MATRIX_KHR));
  assert(spirv_has_capability(spv.words, spv.bytes, SPV_CAP_VULKAN_MEMORY_MODEL));
  assert(spirv_has_extension(spv.words, spv.bytes, "SPV_KHR_cooperative_matrix"));
  assert(spirv_memory_model(spv.words, spv.bytes) == SPV_MEM_MODEL_VULKAN);
  kido_air2_spirv_free(&spv);

  /* With cooperative matrix OFF, falls back cleanly to GLSL450 subgroup path. */
  assert(kido_air2_compile_metallib(&sess, mlib, mlib_len, "gemm_fp16_8x8", &caps, &spv, err,
                                    sizeof(err)));
  assert(spirv_has_spec_id(spv.words, spv.bytes, 65536u));
  assert(!spirv_has_capability(spv.words, spv.bytes, SPV_CAP_COOP_MATRIX_KHR));
  assert(spirv_memory_model(spv.words, spv.bytes) == SPV_MEM_MODEL_GLSL450);
  kido_air2_spirv_free(&spv);

  /* 5. Cooperative matrix capability toggling: FP32 8x8 ON vs OFF (direct bitcode path). */
  assert(kido_air2_compile_bitcode(&sess, bc_fp32, bc_fp32_len, "gemm_fp32_8x8", &caps_cm, &spv,
                                   err, sizeof(err)));
  assert(spirv_has_spec_id(spv.words, spv.bytes, 65536u));
  assert(spirv_has_capability(spv.words, spv.bytes, SPV_CAP_COOP_MATRIX_KHR));
  assert(spirv_memory_model(spv.words, spv.bytes) == SPV_MEM_MODEL_VULKAN);
  kido_air2_spirv_free(&spv);

  assert(kido_air2_compile_bitcode(&sess, bc_fp32, bc_fp32_len, "gemm_fp32_8x8", &caps, &spv, err,
                                   sizeof(err)));
  assert(!spirv_has_capability(spv.words, spv.bytes, SPV_CAP_COOP_MATRIX_KHR));
  assert(spirv_memory_model(spv.words, spv.bytes) == SPV_MEM_MODEL_GLSL450);
  kido_air2_spirv_free(&spv);

  /* 6. Error handling: missing kernel, bad caps struct_size, bad bitcode, null args. */
  assert(!kido_air2_compile_metallib(&sess, mlib, mlib_len, "does_not_exist", &caps, &spv, err,
                                     sizeof(err)));
  assert(spv.words == NULL && err[0] != '\0');

  air2_target_caps_t bad_caps = caps;
  bad_caps.struct_size = 8u;
  assert(!kido_air2_compile_metallib(&sess, mlib, mlib_len, "vec_add", &bad_caps, &spv, err,
                                     sizeof(err)));
  assert(spv.words == NULL && err[0] != '\0');

  assert(!kido_air2_compile_bitcode(&sess, garbage, sizeof(garbage), "vec_add", &caps, &spv, err,
                                    sizeof(err)));
  assert(spv.words == NULL && err[0] != '\0');

  assert(!kido_air2_compile_metallib(NULL, mlib, mlib_len, "vec_add", &caps, &spv, err,
                                     sizeof(err)));

  /* 6b. PushConstant / AddressSpace::Immediate capability clamping & Metal 4.1 promotion. */
  assert(kido_air2_effective_immediate_bytes(256u, 0u) == 0u);
  assert(kido_air2_effective_immediate_bytes(64u, 256u) == 0u);
  assert(kido_air2_effective_immediate_bytes(128u, 256u) == 128u);
  assert(kido_air2_effective_immediate_bytes(256u, 256u) == 256u);
  assert(kido_air2_effective_immediate_bytes(512u, 512u) == 256u);
  assert(kido_air2_effective_immediate_bytes(256u, 131u) == 128u);
  assert(kido_air2_effective_immediate_bytes(128u, 64u) == 64u);

  kido_air2_hw_info_t hw_imm = hw;
  hw_imm.max_immediate_bytes = 128u;
  air2_target_caps_t caps_imm128;
  assert(kido_air2_build_caps(&hw_imm, &caps_imm128));
  assert(caps_imm128.max_immediate_bytes == 128u);
  hw_imm.max_immediate_bytes = 512u;
  air2_target_caps_t caps_imm256;
  assert(kido_air2_build_caps(&hw_imm, &caps_imm256));
  assert(caps_imm256.max_immediate_bytes == 256u);
  hw_imm.max_immediate_bytes = 64u;
  air2_target_caps_t caps_imm64;
  assert(kido_air2_build_caps(&hw_imm, &caps_imm64));
  assert(caps_imm64.max_immediate_bytes == 64u);

  const char *m41_fixture = "../../../air2/crates/air2-naga/tests/fixtures/real_metal41_shaders.metallib";
  if (access(m41_fixture, R_OK) == 0) {
    size_t m41_len = 0;
    uint8_t *m41_mlib = read_file_all(m41_fixture, &m41_len);

    /* Default caps (max_immediate_bytes = 0): zero immediate promotion. */
    assert(kido_air2_compile_metallib(&sess, m41_mlib, m41_len, "add_small_uniform", &caps, &spv,
                                      err, sizeof(err)));
    assert(spv.immediate_size == 0u);
    assert((spv.binding_mask & (1u << 2)) != 0u);
    kido_air2_spirv_free(&spv);

    /* Opt-in 256B: small 32B uniform promotes to Immediate; 288B oversized falls back. */
    assert(kido_air2_compile_metallib(&sess, m41_mlib, m41_len, "add_small_uniform", &caps_imm256,
                                      &spv, err, sizeof(err)));
    assert(spv.immediate_slot == 2u && spv.immediate_size == 32u);
    assert((spv.binding_mask & (1u << 2)) == 0u);
    assert(spirv_has_spec_id(spv.words, spv.bytes, 65536u));
    kido_air2_spirv_free(&spv);

    assert(kido_air2_compile_metallib(&sess, m41_mlib, m41_len, "add_oversized_uniform",
                                      &caps_imm256, &spv, err, sizeof(err)));
    assert(spv.immediate_size == 0u);
    assert((spv.binding_mask & (1u << 2)) != 0u);
    kido_air2_spirv_free(&spv);

    /* Opt-in 128B on vertex shader: 96B FrameUniforms promotes, binding_mask becomes 0. */
    assert(kido_air2_compile_metallib(&sess, m41_mlib, m41_len, "render_vs", &caps_imm128, &spv,
                                      err, sizeof(err)));
    assert(spv.mtl_fn_type == 1u);
    assert(spv.immediate_slot == 0u && spv.immediate_size == 96u);
    assert(spv.binding_mask == 0u);
    kido_air2_spirv_free(&spv);

    /* Lower cap (64B < 96B) falls back cleanly to standard descriptor binding. */
    assert(kido_air2_compile_metallib(&sess, m41_mlib, m41_len, "render_vs", &caps_imm64, &spv,
                                      err, sizeof(err)));
    assert(spv.immediate_size == 0u);
    assert(spv.binding_mask == 1u);
    kido_air2_spirv_free(&spv);

    free(m41_mlib);
    printf("air2_bridge_test: Metal 4.1 immediate push-constant promotion & fallback OK\n");
  }

  /* 7. Optional real .metallib verification when passed on argv[1]. */
  if (argc > 1) {
    size_t real_len = 0;
    uint8_t *real_mlib = read_file_all(argv[1], &real_len);
    char *real_names = NULL;
    size_t real_names_len = 0;
    assert(kido_air2_inspect_metallib_names(real_mlib, real_len, &real_names, &real_names_len,
                                            65536u, err, sizeof(err)));
    assert(real_names != NULL && real_names_len > 0);
    size_t off = 0;
    size_t compiled_count = 0;
    while (off < real_names_len) {
      const char *kname = real_names + off;
      size_t klen = strlen(kname);
      assert(klen > 0);
      if (!kido_air2_compile_metallib(&sess, real_mlib, real_len, kname, &caps, &spv, err,
                                      sizeof(err))) {
        fprintf(stderr, "air2_bridge_test: failed compiling '%s': %s\n", kname, err);
        assert(false);
      }
      assert(spirv_has_spec_id(spv.words, spv.bytes, 65536u));
      assert(spirv_has_spec_id(spv.words, spv.bytes, 65537u));
      assert(spirv_has_spec_id(spv.words, spv.bytes, 65538u));
      kido_air2_spirv_free(&spv);
      compiled_count++;
      off += klen + 1u;
    }
    assert(compiled_count > 0);
    free(real_names);
    free(real_mlib);
    printf("air2_bridge_test: compiled %zu real kernels from %s\n", compiled_count, argv[1]);
  }

  kido_air2_session_destroy(&sess);
  free(fat_mlib);
  free(mlib);
  free(bc_vec);
  free(bc_tg);
  free(bc_fp16);
  free(bc_fp32);

  printf("air2_bridge_test: all checks passed\n");
  return 0;
}
