/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Standalone unit tests for SPIR-V dynamic Workgroup array specialization
 * (vk_tg_spec.c): canonical slot name matching, shared OpConstant/OpTypeArray
 * isolation, OpTypePointer decoration cloning, element type and struct Offset
 * sizing, integer length width/signedness validation, function-body pointer use
 * auditing, unresolved static Workgroup fail-closed handling, and malformed
 * SPIR-V rejection.
 */
#include "vk_tg_spec.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SPV_MAGIC 0x07230203u
#define SPV_OP_NAME 5u
#define SPV_OP_EXT_INST 12u
#define SPV_OP_MEMORY_MODEL 14u
#define SPV_OP_ENTRY_POINT 15u
#define SPV_OP_CAPABILITY 17u
#define SPV_OP_TYPE_VOID 19u
#define SPV_OP_TYPE_BOOL 20u
#define SPV_OP_TYPE_INT 21u
#define SPV_OP_TYPE_FLOAT 22u
#define SPV_OP_TYPE_VECTOR 23u
#define SPV_OP_TYPE_ARRAY 28u
#define SPV_OP_TYPE_STRUCT 30u
#define SPV_OP_TYPE_POINTER 32u
#define SPV_OP_TYPE_FUNCTION 33u
#define SPV_OP_CONSTANT 43u
#define SPV_OP_CONSTANT_NULL 46u
#define SPV_OP_SPEC_CONSTANT 50u
#define SPV_OP_FUNCTION 54u
#define SPV_OP_FUNCTION_END 56u
#define SPV_OP_VARIABLE 59u
#define SPV_OP_LOAD 61u
#define SPV_OP_COPY_MEMORY 63u
#define SPV_OP_COPY_MEMORY_SIZED 64u
#define SPV_OP_ACCESS_CHAIN 65u
#define SPV_OP_PTR_ACCESS_CHAIN 67u
#define SPV_OP_IN_BOUNDS_PTR_ACCESS_CHAIN 70u
#define SPV_OP_DECORATE 71u
#define SPV_OP_MEMBER_DECORATE 72u
#define SPV_OP_COMPOSITE_EXTRACT 81u
#define SPV_OP_IMUL 132u
#define SPV_OP_ATOMIC_STORE 228u
#define SPV_OP_LABEL 248u
#define SPV_OP_RETURN 253u
#define SPV_OP_LIFETIME_START 256u

#define SPV_SC_WORKGROUP 4u
#define SPV_SC_PRIVATE 6u
#define SPV_DEC_ARRAY_STRIDE 6u
#define SPV_DEC_COHERENT 24u
#define SPV_DEC_OFFSET 35u

typedef struct {
  uint32_t words[2048];
  size_t len;
} spv_builder_t;

static void b_init(spv_builder_t *b, uint32_t bound) {
  b->len = 0u;
  b->words[b->len++] = SPV_MAGIC;
  b->words[b->len++] = 0x00010500u;
  b->words[b->len++] = 28u;
  b->words[b->len++] = bound;
  b->words[b->len++] = 0u;
}

static void b_op(spv_builder_t *b, uint32_t op, const uint32_t *args, uint32_t nargs) {
  uint32_t wc = 1u + nargs;
  assert(b->len + wc <= sizeof(b->words) / sizeof(b->words[0]));
  b->words[b->len++] = (wc << 16) | op;
  for (uint32_t i = 0; i < nargs; i++) b->words[b->len++] = args[i];
}

static void b_name(spv_builder_t *b, uint32_t tid, const char *s) {
  size_t slen = strlen(s) + 1u;
  uint32_t nw = (uint32_t)((slen + 3u) / 4u);
  uint32_t args[32];
  assert(nw + 1u <= 32u);
  memset(args, 0, sizeof(args));
  args[0] = tid;
  memcpy(&args[1], s, slen);
  b_op(b, SPV_OP_NAME, args, 1u + nw);
}

static bool find_constant_val(const uint32_t *w, size_t n, uint32_t cid, uint32_t *out_val) {
  size_t i = 5u;
  while (i < n) {
    uint32_t wc = w[i] >> 16;
    uint32_t op = w[i] & 0xFFFFu;
    assert(wc > 0u && wc <= n - i);
    if (op == SPV_OP_CONSTANT && (wc == 4u || wc == 5u) && w[i + 2u] == cid) {
      if (wc == 5u) assert(w[i + 4u] == 0u);
      *out_val = w[i + 3u];
      return true;
    }
    i += wc;
  }
  return false;
}

static bool find_decoration(const uint32_t *w, size_t n, uint32_t tid, uint32_t dec) {
  size_t i = 5u;
  while (i < n) {
    uint32_t wc = w[i] >> 16;
    uint32_t op = w[i] & 0xFFFFu;
    assert(wc > 0u && wc <= n - i);
    if (op == SPV_OP_DECORATE && wc >= 3u && w[i + 1u] == tid && w[i + 2u] == dec) {
      return true;
    }
    i += wc;
  }
  return false;
}

static bool find_var_array_len(const uint32_t *w,
                               size_t n,
                               uint32_t var_id,
                               uint32_t *out_elems,
                               uint32_t *out_arr_id,
                               uint32_t *out_len_const_id,
                               uint32_t *out_ptr_id) {
  uint32_t ptr_ty = 0u;
  uint32_t arr_ty = 0u;
  uint32_t len_id = 0u;
  size_t i = 5u;
  while (i < n) {
    uint32_t wc = w[i] >> 16;
    uint32_t op = w[i] & 0xFFFFu;
    assert(wc > 0u && wc <= n - i);
    if (op == SPV_OP_VARIABLE && wc >= 4u && w[i + 2u] == var_id) ptr_ty = w[i + 1u];
    i += wc;
  }
  if (!ptr_ty) return false;

  i = 5u;
  while (i < n) {
    uint32_t wc = w[i] >> 16;
    uint32_t op = w[i] & 0xFFFFu;
    if (op == SPV_OP_TYPE_POINTER && wc == 4u && w[i + 1u] == ptr_ty) arr_ty = w[i + 3u];
    i += wc;
  }
  if (!arr_ty) return false;

  i = 5u;
  while (i < n) {
    uint32_t wc = w[i] >> 16;
    uint32_t op = w[i] & 0xFFFFu;
    if (op == SPV_OP_TYPE_ARRAY && wc == 4u && w[i + 1u] == arr_ty) len_id = w[i + 3u];
    i += wc;
  }
  if (!len_id) return false;

  uint32_t elems = 0u;
  if (!find_constant_val(w, n, len_id, &elems)) return false;
  if (out_elems) *out_elems = elems;
  if (out_arr_id) *out_arr_id = arr_ty;
  if (out_len_const_id) *out_len_const_id = len_id;
  if (out_ptr_id) *out_ptr_id = ptr_ty;
  return true;
}

/* Verify SPIR-V def-before-use ordering for constants, types, and global variables. */
static void assert_spv_def_before_use(const uint32_t *w, size_t n) {
  assert(n >= 5u && w[0] == SPV_MAGIC);
  uint32_t bound = w[3];
  assert(bound > 0u && bound <= 1048576u);
  uint8_t *defined = (uint8_t *)calloc(bound, 1u);
  assert(defined != NULL);

  size_t i = 5u;
  while (i < n) {
    uint32_t wc = w[i] >> 16;
    uint32_t op = w[i] & 0xFFFFu;
    assert(wc > 0u && wc <= n - i);
    if (op == SPV_OP_TYPE_INT || op == SPV_OP_TYPE_FLOAT || op == SPV_OP_TYPE_VOID ||
        op == SPV_OP_TYPE_BOOL) {
      uint32_t rid = w[i + 1u];
      assert(rid > 0u && rid < bound && !defined[rid]);
      defined[rid] = 1u;
    } else if (op == SPV_OP_TYPE_VECTOR) {
      uint32_t rid = w[i + 1u];
      assert(rid > 0u && rid < bound && !defined[rid] && defined[w[i + 2u]]);
      defined[rid] = 1u;
    } else if (op == SPV_OP_TYPE_STRUCT) {
      uint32_t rid = w[i + 1u];
      for (uint32_t k = 2u; k < wc; k++) assert(defined[w[i + k]]);
      assert(rid > 0u && rid < bound && !defined[rid]);
      defined[rid] = 1u;
    } else if (op == SPV_OP_CONSTANT) {
      uint32_t ty = w[i + 1u];
      uint32_t rid = w[i + 2u];
      assert(ty > 0u && ty < bound && defined[ty]);
      assert(rid > 0u && rid < bound && !defined[rid]);
      defined[rid] = 1u;
    } else if (op == SPV_OP_TYPE_ARRAY) {
      uint32_t rid = w[i + 1u];
      uint32_t ety = w[i + 2u];
      uint32_t lid = w[i + 3u];
      assert(ety > 0u && ety < bound && defined[ety]);
      assert(lid > 0u && lid < bound && defined[lid]);
      assert(rid > 0u && rid < bound && !defined[rid]);
      defined[rid] = 1u;
    } else if (op == SPV_OP_TYPE_POINTER) {
      uint32_t rid = w[i + 1u];
      uint32_t pte = w[i + 3u];
      assert(pte > 0u && pte < bound && defined[pte]);
      assert(rid > 0u && rid < bound && !defined[rid]);
      defined[rid] = 1u;
    } else if (op == SPV_OP_VARIABLE) {
      uint32_t pty = w[i + 1u];
      uint32_t rid = w[i + 2u];
      assert(pty > 0u && pty < bound && defined[pty]);
      assert(rid > 0u && rid < bound && !defined[rid]);
      defined[rid] = 1u;
    }
    i += wc;
  }
  free(defined);
}

static void test_quantize_and_clamp(void) {
  assert(kido_vk_tg_spec_quantize_bytes(0u, 32768u) == 0u);
  assert(kido_vk_tg_spec_quantize_bytes(64u, 8u) == 0u);

  assert(kido_vk_tg_spec_quantize_bytes(1u, 32768u) == 256u);
  assert(kido_vk_tg_spec_quantize_bytes(16u, 32768u) == 256u);
  assert(kido_vk_tg_spec_quantize_bytes(256u, 32768u) == 256u);
  assert(kido_vk_tg_spec_quantize_bytes(257u, 32768u) == 512u);
  assert(kido_vk_tg_spec_quantize_bytes(512u, 32768u) == 512u);
  assert(kido_vk_tg_spec_quantize_bytes(513u, 32768u) == 768u);
  assert(kido_vk_tg_spec_quantize_bytes(769u, 32768u) == 1024u);
  assert(kido_vk_tg_spec_quantize_bytes(1024u, 32768u) == 1024u);
  assert(kido_vk_tg_spec_quantize_bytes(1025u, 32768u) == 2048u);
  assert(kido_vk_tg_spec_quantize_bytes(2049u, 32768u) == 4096u);
  assert(kido_vk_tg_spec_quantize_bytes(4097u, 32768u) == 8192u);
  assert(kido_vk_tg_spec_quantize_bytes(8193u, 32768u) == 16384u);
  assert(kido_vk_tg_spec_quantize_bytes(16385u, 32768u) == 32768u);
  assert(kido_vk_tg_spec_quantize_bytes(65536u, 32768u) == 32768u);

  /* Non-power-of-two device limit (48 KiB) clamps cleanly without overflowing. */
  assert(kido_vk_tg_spec_quantize_bytes(40000u, 49152u) == 49152u);
  /* Very small device limit (< 256 B) clamps to max_wg_bytes. */
  assert(kido_vk_tg_spec_quantize_bytes(64u, 128u) == 128u);
}

static void test_shared_constant_and_shared_array_isolation(void) {
  /*
   * Build a module where %c4096 (4096u) AND %arr_shared (OpTypeArray %u32 %c4096) are
   * shared across:
   *   - %var_wg0 ("tg_dyn_slot_0") -> patched to 512 B (128 u32s)
   *   - %var_wg1 ("tg_dyn_slot_1") -> patched to 2048 B (512 u32s)
   *   - %var_priv ("priv_scratch", Private storage class) -> MUST stay 4096 u32s!
   *   - OpIMul in main using %c4096 directly -> %c4096 MUST stay 4096u!
   * Also decorate %ptr_wg_arr (%7) to verify OpDecorate cloning for cloned pointers.
   */
  spv_builder_t b;
  b_init(&b, 30u);

  uint32_t cap = 1u;
  b_op(&b, SPV_OP_CAPABILITY, &cap, 1u);
  uint32_t mm[2] = {0u, 1u};
  b_op(&b, SPV_OP_MEMORY_MODEL, mm, 2u);
  uint32_t ep[5] = {5u, 20u, 0x6E69616Du, 0u, 11u}; /* GLCompute %20 "main" %11 */
  b_op(&b, SPV_OP_ENTRY_POINT, ep, 5u);

  b_name(&b, 11u, "tg_dyn_slot_0");
  b_name(&b, 12u, "tg_dyn_slot_1");
  b_name(&b, 14u, "priv_scratch");

  uint32_t dec_stride[3] = {6u, SPV_DEC_ARRAY_STRIDE, 4u}; /* OpDecorate %6 ArrayStride 4 */
  b_op(&b, SPV_OP_DECORATE, dec_stride, 3u);
  uint32_t dec_ptr[2] = {7u, SPV_DEC_COHERENT}; /* OpDecorate %7 Coherent */
  b_op(&b, SPV_OP_DECORATE, dec_ptr, 2u);

  uint32_t void_ty = 1u;
  b_op(&b, SPV_OP_TYPE_VOID, &void_ty, 1u);
  uint32_t fn_ty[2] = {2u, 1u};
  b_op(&b, SPV_OP_TYPE_FUNCTION, fn_ty, 2u);
  uint32_t u32_ty[3] = {3u, 32u, 0u};
  b_op(&b, SPV_OP_TYPE_INT, u32_ty, 3u);
  uint32_t c0[3] = {3u, 4u, 0u};
  b_op(&b, SPV_OP_CONSTANT, c0, 3u);
  uint32_t c4096[3] = {3u, 5u, 4096u};
  b_op(&b, SPV_OP_CONSTANT, c4096, 3u);
  uint32_t arr_shared[3] = {6u, 3u, 5u}; /* %6 = OpTypeArray %u32 %c4096 */
  b_op(&b, SPV_OP_TYPE_ARRAY, arr_shared, 3u);
  uint32_t ptr_wg_arr[3] = {7u, SPV_SC_WORKGROUP, 6u};
  b_op(&b, SPV_OP_TYPE_POINTER, ptr_wg_arr, 3u);
  uint32_t ptr_wg_u32[3] = {8u, SPV_SC_WORKGROUP, 3u};
  b_op(&b, SPV_OP_TYPE_POINTER, ptr_wg_u32, 3u);
  uint32_t ptr_priv_arr[3] = {9u, SPV_SC_PRIVATE, 6u};
  b_op(&b, SPV_OP_TYPE_POINTER, ptr_priv_arr, 3u);

  uint32_t v_wg0[3] = {7u, 11u, SPV_SC_WORKGROUP};
  b_op(&b, SPV_OP_VARIABLE, v_wg0, 3u);
  uint32_t v_wg1[3] = {7u, 12u, SPV_SC_WORKGROUP};
  b_op(&b, SPV_OP_VARIABLE, v_wg1, 3u);
  uint32_t v_priv[3] = {9u, 14u, SPV_SC_PRIVATE};
  b_op(&b, SPV_OP_VARIABLE, v_priv, 3u);

  uint32_t fn_decl[4] = {1u, 20u, 0u, 2u};
  b_op(&b, SPV_OP_FUNCTION, fn_decl, 4u);
  uint32_t lbl = 21u;
  b_op(&b, SPV_OP_LABEL, &lbl, 1u);
  uint32_t ac0[4] = {8u, 22u, 11u, 4u};
  b_op(&b, SPV_OP_ACCESS_CHAIN, ac0, 4u);
  uint32_t ac1[4] = {8u, 23u, 12u, 4u};
  b_op(&b, SPV_OP_ACCESS_CHAIN, ac1, 4u);
  uint32_t mul[4] = {3u, 24u, 5u, 5u}; /* Uses %c4096 directly! */
  b_op(&b, SPV_OP_IMUL, mul, 4u);
  /* OpExtInst whose instruction literal (11) numerically equals %var_wg0 (11) must NOT block patching. */
  uint32_t ext[5] = {3u, 25u, 1u, 11u, 4u};
  b_op(&b, SPV_OP_EXT_INST, ext, 5u);
  /* OpCompositeExtract whose index literal (12) numerically equals %var_wg1 (12) must NOT block patching. */
  uint32_t ce[4] = {3u, 26u, 25u, 12u};
  b_op(&b, SPV_OP_COMPOSITE_EXTRACT, ce, 4u);
  b_op(&b, SPV_OP_RETURN, NULL, 0u);
  b_op(&b, SPV_OP_FUNCTION_END, NULL, 0u);

  kido_vk_tg_spec_plan_t plan;
  assert(kido_vk_tg_spec_inspect(b.words, b.len * 4u, &plan));
  assert(!plan.has_unresolved_static_wg);
  assert(plan.num_vars == 2u);
  assert(plan.vars[0].slot_index == 0u && plan.vars[0].elem_bytes == 4u &&
         plan.vars[0].orig_elems == 4096u && plan.vars[0].orig_bytes == 16384u);
  assert(plan.vars[1].slot_index == 1u && plan.vars[1].elem_bytes == 4u &&
         plan.vars[1].orig_elems == 4096u && plan.vars[1].orig_bytes == 16384u);

  uint32_t req[KMTL_MAX_TG_MEM_SLOTS] = {0};
  req[0] = 500u;  /* Quantizes to 512 B -> 128 u32 */
  req[1] = 1500u; /* Quantizes to 2048 B -> 512 u32 */
  assert(!kido_vk_tg_spec_needs_growth(&plan, req));
  uint32_t eff[KMTL_MAX_TG_MEM_SLOTS] = {0};
  bool need = false;
  kido_vk_tg_spec_resolve_key(&plan, req, 32768u, eff, &need);
  assert(need);
  assert(eff[0] == 512u && eff[1] == 2048u);

  uint32_t *out = NULL;
  size_t out_bytes = 0u;
  assert(kido_vk_spv_specialize_tg_mem(b.words, b.len * 4u, &plan, eff, 32768u, &out, &out_bytes));
  assert(out != NULL && (out_bytes & 3u) == 0u);
  size_t out_n = out_bytes / 4u;
  assert_spv_def_before_use(out, out_n);

  /* Original %c4096 (id 5) MUST remain 4096u for OpIMul and Private array! */
  uint32_t c5_val = 0u;
  assert(find_constant_val(out, out_n, 5u, &c5_val) && c5_val == 4096u);

  /* Private variable %14 MUST keep original 4096 length and original array type %6! */
  uint32_t priv_elems = 0u, priv_arr = 0u, priv_lid = 0u;
  assert(find_var_array_len(out, out_n, 14u, &priv_elems, &priv_arr, &priv_lid, NULL));
  assert(priv_elems == 4096u && priv_arr == 6u && priv_lid == 5u);

  /* Workgroup var %11 ("tg_dyn_slot_0") MUST be 128 u32s with cloned array & pointer decorations. */
  uint32_t wg0_elems = 0u, wg0_arr = 0u, wg0_lid = 0u, wg0_ptr = 0u;
  assert(find_var_array_len(out, out_n, 11u, &wg0_elems, &wg0_arr, &wg0_lid, &wg0_ptr));
  assert(wg0_elems == 128u && wg0_arr != 6u && wg0_lid != 5u && wg0_ptr != 7u);
  assert(find_decoration(out, out_n, wg0_arr, SPV_DEC_ARRAY_STRIDE));
  assert(find_decoration(out, out_n, wg0_ptr, SPV_DEC_COHERENT));

  /* Workgroup var %12 ("tg_dyn_slot_1") MUST be 512 u32s with its own distinct cloned types. */
  uint32_t wg1_elems = 0u, wg1_arr = 0u, wg1_lid = 0u, wg1_ptr = 0u;
  assert(find_var_array_len(out, out_n, 12u, &wg1_elems, &wg1_arr, &wg1_lid, &wg1_ptr));
  assert(wg1_elems == 512u && wg1_arr != 6u && wg1_arr != wg0_arr && wg1_lid != 5u &&
         wg1_lid != wg0_lid && wg1_ptr != 7u && wg1_ptr != wg0_ptr);
  assert(find_decoration(out, out_n, wg1_arr, SPV_DEC_ARRAY_STRIDE));
  assert(find_decoration(out, out_n, wg1_ptr, SPV_DEC_COHERENT));

  free(out);
}

static void test_non_positional_slot_names_and_ambiguous_rejection(void) {
  /*
   * Declare tg_dyn_slot_1 BEFORE tg_dyn_slot_0 to verify slot matching uses
   * explicit Metal slot indices rather than SPIR-V declaration order.
   */
  spv_builder_t b;
  b_init(&b, 30u);

  b_name(&b, 10u, "tg_dyn_slot_1");
  b_name(&b, 11u, "tg_dyn_slot_0");

  uint32_t u32_ty[3] = {1u, 32u, 0u};
  b_op(&b, SPV_OP_TYPE_INT, u32_ty, 3u);
  uint32_t c4k[3] = {1u, 2u, 4096u};
  b_op(&b, SPV_OP_CONSTANT, c4k, 3u);
  uint32_t arr0[3] = {3u, 1u, 2u};
  b_op(&b, SPV_OP_TYPE_ARRAY, arr0, 3u);
  uint32_t arr1[3] = {4u, 1u, 2u};
  b_op(&b, SPV_OP_TYPE_ARRAY, arr1, 3u);
  uint32_t p0[3] = {5u, SPV_SC_WORKGROUP, 3u};
  b_op(&b, SPV_OP_TYPE_POINTER, p0, 3u);
  uint32_t p1[3] = {6u, SPV_SC_WORKGROUP, 4u};
  b_op(&b, SPV_OP_TYPE_POINTER, p1, 3u);
  uint32_t v_slot1[3] = {5u, 10u, SPV_SC_WORKGROUP};
  b_op(&b, SPV_OP_VARIABLE, v_slot1, 3u);
  uint32_t v_slot0[3] = {6u, 11u, SPV_SC_WORKGROUP};
  b_op(&b, SPV_OP_VARIABLE, v_slot0, 3u);

  kido_vk_tg_spec_plan_t plan;
  assert(kido_vk_tg_spec_inspect(b.words, b.len * 4u, &plan));
  assert(plan.num_vars == 2u);
  assert(plan.vars[0].var_id == 10u && plan.vars[0].slot_index == 1u);
  assert(plan.vars[1].var_id == 11u && plan.vars[1].slot_index == 0u);

  uint32_t req[KMTL_MAX_TG_MEM_SLOTS] = {0};
  req[0] = 256u;  /* Slot 0 -> %11 gets 64 u32s */
  req[1] = 8192u; /* Slot 1 -> %10 gets 2048 u32s */
  uint32_t eff[KMTL_MAX_TG_MEM_SLOTS] = {0};
  bool need = false;
  kido_vk_tg_spec_resolve_key(&plan, req, 32768u, eff, &need);
  assert(need && eff[0] == 256u && eff[1] == 8192u);

  uint32_t *out = NULL;
  size_t out_bytes = 0u;
  assert(kido_vk_spv_specialize_tg_mem(b.words, b.len * 4u, &plan, eff, 32768u, &out, &out_bytes));
  size_t out_n = out_bytes / 4u;
  assert_spv_def_before_use(out, out_n);

  uint32_t e_slot1 = 0u, e_slot0 = 0u;
  assert(find_var_array_len(out, out_n, 10u, &e_slot1, NULL, NULL, NULL) && e_slot1 == 2048u);
  assert(find_var_array_len(out, out_n, 11u, &e_slot0, NULL, NULL, NULL) && e_slot0 == 64u);
  free(out);

  /* Ambiguous positional names (tg_dyn_0, tg_mem_0) must NOT match as dynamic slots. */
  spv_builder_t b_ambig;
  b_init(&b_ambig, 20u);
  b_name(&b_ambig, 8u, "tg_dyn_0");
  b_name(&b_ambig, 9u, "tg_mem_1");
  b_op(&b_ambig, SPV_OP_TYPE_INT, u32_ty, 3u);
  b_op(&b_ambig, SPV_OP_CONSTANT, c4k, 3u);
  b_op(&b_ambig, SPV_OP_TYPE_ARRAY, arr0, 3u);
  b_op(&b_ambig, SPV_OP_TYPE_POINTER, p0, 3u);
  uint32_t va0[3] = {5u, 8u, SPV_SC_WORKGROUP};
  uint32_t va1[3] = {5u, 9u, SPV_SC_WORKGROUP};
  b_op(&b_ambig, SPV_OP_VARIABLE, va0, 3u);
  b_op(&b_ambig, SPV_OP_VARIABLE, va1, 3u);
  assert(kido_vk_tg_spec_inspect(b_ambig.words, b_ambig.len * 4u, &plan));
  assert(plan.num_vars == 0u);
  assert(!plan.has_unresolved_static_wg);
  assert(plan.static_wg_bytes == 32768u);

  /* Duplicate slot indices across two Workgroup variables must fail closed (num_vars == 0). */
  spv_builder_t b_dup;
  b_init(&b_dup, 20u);
  b_name(&b_dup, 8u, "tg_dyn_slot_0");
  b_name(&b_dup, 9u, "_kmtl_tg0");
  b_op(&b_dup, SPV_OP_TYPE_INT, u32_ty, 3u);
  b_op(&b_dup, SPV_OP_CONSTANT, c4k, 3u);
  b_op(&b_dup, SPV_OP_TYPE_ARRAY, arr0, 3u);
  b_op(&b_dup, SPV_OP_TYPE_POINTER, p0, 3u);
  b_op(&b_dup, SPV_OP_VARIABLE, va0, 3u);
  b_op(&b_dup, SPV_OP_VARIABLE, va1, 3u);
  assert(kido_vk_tg_spec_inspect(b_dup.words, b_dup.len * 4u, &plan));
  assert(plan.num_vars == 0u);
  assert(plan.slot_mask == 0u);
}

static void test_unnamed_static_16k_array_untouched(void) {
  /*
   * Stripped SPIR-V with zero OpName instructions and a 16 KiB Workgroup array
   * must be treated as static Workgroup memory (num_vars == 0), never shrunk.
   */
  spv_builder_t b;
  b_init(&b, 20u);

  uint32_t u32_ty[3] = {1u, 32u, 0u};
  b_op(&b, SPV_OP_TYPE_INT, u32_ty, 3u);
  uint32_t c4k[3] = {1u, 2u, 4096u};
  b_op(&b, SPV_OP_CONSTANT, c4k, 3u);
  uint32_t c256[3] = {1u, 3u, 256u};
  b_op(&b, SPV_OP_CONSTANT, c256, 3u);
  uint32_t arr_16k[3] = {4u, 1u, 2u};
  b_op(&b, SPV_OP_TYPE_ARRAY, arr_16k, 3u);
  uint32_t arr_1k[3] = {5u, 1u, 3u};
  b_op(&b, SPV_OP_TYPE_ARRAY, arr_1k, 3u);
  uint32_t p_16k[3] = {6u, SPV_SC_WORKGROUP, 4u};
  b_op(&b, SPV_OP_TYPE_POINTER, p_16k, 3u);
  uint32_t p_1k[3] = {7u, SPV_SC_WORKGROUP, 5u};
  b_op(&b, SPV_OP_TYPE_POINTER, p_1k, 3u);
  uint32_t v_16k[3] = {6u, 8u, SPV_SC_WORKGROUP};
  b_op(&b, SPV_OP_VARIABLE, v_16k, 3u);
  uint32_t v_1k[3] = {7u, 9u, SPV_SC_WORKGROUP};
  b_op(&b, SPV_OP_VARIABLE, v_1k, 3u);

  kido_vk_tg_spec_plan_t plan;
  assert(kido_vk_tg_spec_inspect(b.words, b.len * 4u, &plan));
  assert(plan.num_vars == 0u);
  assert(!plan.has_unresolved_static_wg);
  assert(plan.static_wg_bytes == 17408u);

  uint32_t req[KMTL_MAX_TG_MEM_SLOTS] = {0};
  req[0] = 256u;
  uint32_t eff[KMTL_MAX_TG_MEM_SLOTS] = {0};
  bool need = false;
  kido_vk_tg_spec_resolve_key(&plan, req, 32768u, eff, &need);
  assert(!need);
}

static void test_element_types_u8_f32_vec4_and_canonical_names(void) {
  /*
   * Test 4 distinct element types + canonical naming conventions:
   *   slot 0: "tg_dyn_slot_0" u8        (1 B)  -> 300 B requested -> 300 elems
   *   slot 1: "tg_dyn_slot_1" f32       (4 B)  -> 256 B requested -> 64 elems
   *   slot 2: "_kmtl_tg2"     vec4<f32> (16 B) -> 256 B requested -> 16 elems
   *   slot 3: "tg_dyn_slot_3" u32       (4 B)  -> 18 B requested (ceil 18/4 = 5 elems)
   */
  spv_builder_t b;
  b_init(&b, 40u);

  b_name(&b, 20u, "tg_dyn_slot_0");
  b_name(&b, 21u, "tg_dyn_slot_1");
  b_name(&b, 22u, "_kmtl_tg2");
  b_name(&b, 23u, "tg_dyn_slot_3");
  b_name(&b, 24u, "tg_0"); /* Static Workgroup global (1024 B): MUST NOT be patched! */

  uint32_t u8_ty[3] = {1u, 8u, 0u};
  b_op(&b, SPV_OP_TYPE_INT, u8_ty, 3u);
  uint32_t f32_ty[2] = {2u, 32u};
  b_op(&b, SPV_OP_TYPE_FLOAT, f32_ty, 2u);
  uint32_t v4f_ty[3] = {3u, 2u, 4u};
  b_op(&b, SPV_OP_TYPE_VECTOR, v4f_ty, 3u);
  uint32_t u32_ty[3] = {4u, 32u, 0u};
  b_op(&b, SPV_OP_TYPE_INT, u32_ty, 3u);

  uint32_t c16k[3] = {4u, 5u, 16384u};
  b_op(&b, SPV_OP_CONSTANT, c16k, 3u);
  uint32_t c4k[3] = {4u, 6u, 4096u};
  b_op(&b, SPV_OP_CONSTANT, c4k, 3u);
  uint32_t c1k[3] = {4u, 7u, 1024u};
  b_op(&b, SPV_OP_CONSTANT, c1k, 3u);
  uint32_t c256[3] = {4u, 8u, 256u};
  b_op(&b, SPV_OP_CONSTANT, c256, 3u);

  uint32_t arr_u8[3] = {10u, 1u, 5u};
  b_op(&b, SPV_OP_TYPE_ARRAY, arr_u8, 3u);
  uint32_t arr_f32[3] = {11u, 2u, 6u};
  b_op(&b, SPV_OP_TYPE_ARRAY, arr_f32, 3u);
  uint32_t arr_v4f[3] = {12u, 3u, 7u};
  b_op(&b, SPV_OP_TYPE_ARRAY, arr_v4f, 3u);
  uint32_t arr_u32[3] = {13u, 4u, 6u};
  b_op(&b, SPV_OP_TYPE_ARRAY, arr_u32, 3u);
  uint32_t arr_stat[3] = {14u, 4u, 8u};
  b_op(&b, SPV_OP_TYPE_ARRAY, arr_stat, 3u);

  uint32_t p0[3] = {15u, SPV_SC_WORKGROUP, 10u};
  b_op(&b, SPV_OP_TYPE_POINTER, p0, 3u);
  uint32_t p1[3] = {16u, SPV_SC_WORKGROUP, 11u};
  b_op(&b, SPV_OP_TYPE_POINTER, p1, 3u);
  uint32_t p2[3] = {17u, SPV_SC_WORKGROUP, 12u};
  b_op(&b, SPV_OP_TYPE_POINTER, p2, 3u);
  uint32_t p3[3] = {18u, SPV_SC_WORKGROUP, 13u};
  b_op(&b, SPV_OP_TYPE_POINTER, p3, 3u);
  uint32_t p4[3] = {19u, SPV_SC_WORKGROUP, 14u};
  b_op(&b, SPV_OP_TYPE_POINTER, p4, 3u);

  uint32_t v0[3] = {15u, 20u, SPV_SC_WORKGROUP};
  b_op(&b, SPV_OP_VARIABLE, v0, 3u);
  uint32_t v1[3] = {16u, 21u, SPV_SC_WORKGROUP};
  b_op(&b, SPV_OP_VARIABLE, v1, 3u);
  uint32_t v2[3] = {17u, 22u, SPV_SC_WORKGROUP};
  b_op(&b, SPV_OP_VARIABLE, v2, 3u);
  uint32_t v3[3] = {18u, 23u, SPV_SC_WORKGROUP};
  b_op(&b, SPV_OP_VARIABLE, v3, 3u);
  uint32_t v4[3] = {19u, 24u, SPV_SC_WORKGROUP};
  b_op(&b, SPV_OP_VARIABLE, v4, 3u);

  kido_vk_tg_spec_plan_t plan;
  assert(kido_vk_tg_spec_inspect(b.words, b.len * 4u, &plan));
  assert(plan.num_vars == 4u);
  assert(plan.static_wg_bytes == 1024u);
  assert(plan.vars[0].elem_bytes == 1u && plan.vars[0].orig_bytes == 16384u);
  assert(plan.vars[1].elem_bytes == 4u && plan.vars[1].orig_bytes == 16384u);
  assert(plan.vars[2].elem_bytes == 16u && plan.vars[2].orig_bytes == 16384u);
  assert(plan.vars[3].elem_bytes == 4u && plan.vars[3].orig_bytes == 16384u);

  uint32_t targets[KMTL_MAX_TG_MEM_SLOTS] = {0};
  targets[0] = 300u;
  targets[1] = 256u;
  targets[2] = 256u;
  targets[3] = 18u;

  uint32_t *out = NULL;
  size_t out_bytes = 0u;
  assert(kido_vk_spv_specialize_tg_mem(b.words, b.len * 4u, &plan, targets, 32768u, &out, &out_bytes));
  size_t out_n = out_bytes / 4u;
  assert_spv_def_before_use(out, out_n);

  uint32_t e0 = 0u, e1 = 0u, e2 = 0u, e3 = 0u, e4 = 0u;
  assert(find_var_array_len(out, out_n, 20u, &e0, NULL, NULL, NULL) && e0 == 300u);
  assert(find_var_array_len(out, out_n, 21u, &e1, NULL, NULL, NULL) && e1 == 64u);
  assert(find_var_array_len(out, out_n, 22u, &e2, NULL, NULL, NULL) && e2 == 16u);
  assert(find_var_array_len(out, out_n, 23u, &e3, NULL, NULL, NULL) && e3 == 5u);
  assert(find_var_array_len(out, out_n, 24u, &e4, NULL, NULL, NULL) && e4 == 256u);

  /* Exceeding max_wg_bytes (1024 static + targets > 1500) must fail closed. */
  uint32_t *fail_out = NULL;
  size_t fail_bytes = 0u;
  assert(!kido_vk_spv_specialize_tg_mem(b.words, b.len * 4u, &plan, targets, 1500u, &fail_out, &fail_bytes));
  assert(fail_out == NULL);

  /* Growth detection check. */
  uint32_t grow_req[KMTL_MAX_TG_MEM_SLOTS] = {0};
  grow_req[1] = 24576u;
  assert(kido_vk_tg_spec_needs_growth(&plan, grow_req));

  free(out);
}

static void build_base_single_dyn_module(spv_builder_t *b, bool with_initializer) {
  b_init(b, 30u);
  b_name(b, 8u, "tg_dyn_slot_0");

  uint32_t u32_ty[3] = {1u, 32u, 0u};
  b_op(b, SPV_OP_TYPE_INT, u32_ty, 3u);
  uint32_t c0[3] = {1u, 2u, 0u};
  b_op(b, SPV_OP_CONSTANT, c0, 3u);
  uint32_t c4k[3] = {1u, 3u, 4096u};
  b_op(b, SPV_OP_CONSTANT, c4k, 3u);
  uint32_t arr_dyn[3] = {4u, 1u, 3u};
  b_op(b, SPV_OP_TYPE_ARRAY, arr_dyn, 3u);
  uint32_t p_dyn[3] = {5u, SPV_SC_WORKGROUP, 4u};
  b_op(b, SPV_OP_TYPE_POINTER, p_dyn, 3u);
  uint32_t p_u32[3] = {6u, SPV_SC_WORKGROUP, 1u};
  b_op(b, SPV_OP_TYPE_POINTER, p_u32, 3u);
  uint32_t cnull[2] = {4u, 7u};
  b_op(b, SPV_OP_CONSTANT_NULL, cnull, 2u);
  if (with_initializer) {
    uint32_t v_dyn_init[4] = {5u, 8u, SPV_SC_WORKGROUP, 7u};
    b_op(b, SPV_OP_VARIABLE, v_dyn_init, 4u);
  } else {
    uint32_t v_dyn[3] = {5u, 8u, SPV_SC_WORKGROUP};
    b_op(b, SPV_OP_VARIABLE, v_dyn, 3u);
  }
  uint32_t v_other[3] = {5u, 9u, SPV_SC_WORKGROUP};
  b_op(b, SPV_OP_VARIABLE, v_other, 3u);
}

static void append_fn_with_single_body_op(spv_builder_t *b,
                                          uint32_t body_op,
                                          const uint32_t *args,
                                          uint32_t nargs) {
  uint32_t void_ty = 10u;
  b_op(b, SPV_OP_TYPE_VOID, &void_ty, 1u);
  uint32_t fn_ty[2] = {11u, 10u};
  b_op(b, SPV_OP_TYPE_FUNCTION, fn_ty, 2u);
  uint32_t fn_decl[4] = {10u, 12u, 0u, 11u};
  b_op(b, SPV_OP_FUNCTION, fn_decl, 4u);
  uint32_t lbl = 13u;
  b_op(b, SPV_OP_LABEL, &lbl, 1u);
  b_op(b, body_op, args, nargs);
  b_op(b, SPV_OP_RETURN, NULL, 0u);
  b_op(b, SPV_OP_FUNCTION_END, NULL, 0u);
}

static void test_unsafe_function_body_uses_and_initialized_var_rejected(void) {
  uint32_t eff[KMTL_MAX_TG_MEM_SLOTS] = {0};
  eff[0] = 512u;

  /* 1. Whole-array OpLoad rejected fail-closed. */
  {
    spv_builder_t b;
    build_base_single_dyn_module(&b, false);
    uint32_t whole_ld[3] = {4u, 14u, 8u};
    append_fn_with_single_body_op(&b, SPV_OP_LOAD, whole_ld, 3u);
    kido_vk_tg_spec_plan_t plan;
    assert(kido_vk_tg_spec_inspect(b.words, b.len * 4u, &plan) && plan.num_vars == 1u);
    uint32_t *out = NULL;
    size_t out_bytes = 0u;
    assert(!kido_vk_spv_specialize_tg_mem(b.words, b.len * 4u, &plan, eff, 32768u, &out, &out_bytes));
    assert(out == NULL);
  }

  /* 2. OpCopyMemory (non-result op with pointer operands at words 1 and 2) rejected. */
  {
    spv_builder_t b;
    build_base_single_dyn_module(&b, false);
    uint32_t cp[2] = {9u, 8u}; /* OpCopyMemory %v_other %v_dyn */
    append_fn_with_single_body_op(&b, SPV_OP_COPY_MEMORY, cp, 2u);
    kido_vk_tg_spec_plan_t plan;
    assert(kido_vk_tg_spec_inspect(b.words, b.len * 4u, &plan) && plan.num_vars == 1u);
    uint32_t *out = NULL;
    size_t out_bytes = 0u;
    assert(!kido_vk_spv_specialize_tg_mem(b.words, b.len * 4u, &plan, eff, 32768u, &out, &out_bytes));
    assert(out == NULL);
  }

  /* 3. OpCopyMemorySized targeting %v_dyn at word 1 rejected. */
  {
    spv_builder_t b;
    build_base_single_dyn_module(&b, false);
    uint32_t cps[3] = {8u, 9u, 3u}; /* OpCopyMemorySized %v_dyn %v_other %c4k */
    append_fn_with_single_body_op(&b, SPV_OP_COPY_MEMORY_SIZED, cps, 3u);
    kido_vk_tg_spec_plan_t plan;
    assert(kido_vk_tg_spec_inspect(b.words, b.len * 4u, &plan) && plan.num_vars == 1u);
    uint32_t *out = NULL;
    size_t out_bytes = 0u;
    assert(!kido_vk_spv_specialize_tg_mem(b.words, b.len * 4u, &plan, eff, 32768u, &out, &out_bytes));
    assert(out == NULL);
  }

  /* 4. OpAtomicStore (non-result op with pointer at word 1) rejected. */
  {
    spv_builder_t b;
    build_base_single_dyn_module(&b, false);
    uint32_t astore[4] = {8u, 2u, 2u, 2u}; /* OpAtomicStore %v_dyn %scope %sem %val */
    append_fn_with_single_body_op(&b, SPV_OP_ATOMIC_STORE, astore, 4u);
    kido_vk_tg_spec_plan_t plan;
    assert(kido_vk_tg_spec_inspect(b.words, b.len * 4u, &plan) && plan.num_vars == 1u);
    uint32_t *out = NULL;
    size_t out_bytes = 0u;
    assert(!kido_vk_spv_specialize_tg_mem(b.words, b.len * 4u, &plan, eff, 32768u, &out, &out_bytes));
    assert(out == NULL);
  }

  /* 5. OpLifetimeStart (non-result op with pointer at word 1) rejected. */
  {
    spv_builder_t b;
    build_base_single_dyn_module(&b, false);
    uint32_t lts[2] = {8u, 16384u};
    append_fn_with_single_body_op(&b, SPV_OP_LIFETIME_START, lts, 2u);
    kido_vk_tg_spec_plan_t plan;
    assert(kido_vk_tg_spec_inspect(b.words, b.len * 4u, &plan) && plan.num_vars == 1u);
    uint32_t *out = NULL;
    size_t out_bytes = 0u;
    assert(!kido_vk_spv_specialize_tg_mem(b.words, b.len * 4u, &plan, eff, 32768u, &out, &out_bytes));
    assert(out == NULL);
  }

  /* 6. Zero-index OpAccessChain (wc == 4) rejected. */
  {
    spv_builder_t b;
    build_base_single_dyn_module(&b, false);
    uint32_t ac0[3] = {5u, 14u, 8u}; /* OpAccessChain %p_dyn %14 %v_dyn (0 indexes!) */
    append_fn_with_single_body_op(&b, SPV_OP_ACCESS_CHAIN, ac0, 3u);
    kido_vk_tg_spec_plan_t plan;
    assert(kido_vk_tg_spec_inspect(b.words, b.len * 4u, &plan) && plan.num_vars == 1u);
    uint32_t *out = NULL;
    size_t out_bytes = 0u;
    assert(!kido_vk_spv_specialize_tg_mem(b.words, b.len * 4u, &plan, eff, 32768u, &out, &out_bytes));
    assert(out == NULL);
  }

  /* 7. OpPtrAccessChain and OpInBoundsPtrAccessChain rejected. */
  {
    spv_builder_t b;
    build_base_single_dyn_module(&b, false);
    uint32_t pac[5] = {6u, 14u, 8u, 2u, 2u};
    append_fn_with_single_body_op(&b, SPV_OP_PTR_ACCESS_CHAIN, pac, 5u);
    kido_vk_tg_spec_plan_t plan;
    assert(kido_vk_tg_spec_inspect(b.words, b.len * 4u, &plan) && plan.num_vars == 1u);
    uint32_t *out = NULL;
    size_t out_bytes = 0u;
    assert(!kido_vk_spv_specialize_tg_mem(b.words, b.len * 4u, &plan, eff, 32768u, &out, &out_bytes));
    assert(out == NULL);
  }
  {
    spv_builder_t b;
    build_base_single_dyn_module(&b, false);
    uint32_t ibpac[5] = {6u, 14u, 8u, 2u, 2u};
    append_fn_with_single_body_op(&b, SPV_OP_IN_BOUNDS_PTR_ACCESS_CHAIN, ibpac, 5u);
    kido_vk_tg_spec_plan_t plan;
    assert(kido_vk_tg_spec_inspect(b.words, b.len * 4u, &plan) && plan.num_vars == 1u);
    uint32_t *out = NULL;
    size_t out_bytes = 0u;
    assert(!kido_vk_spv_specialize_tg_mem(b.words, b.len * 4u, &plan, eff, 32768u, &out, &out_bytes));
    assert(out == NULL);
  }

  /* 8. Target OpVariable with initializer (wc == 5) rejected in inspect and specialize. */
  {
    spv_builder_t b;
    build_base_single_dyn_module(&b, true);
    kido_vk_tg_spec_plan_t plan;
    assert(kido_vk_tg_spec_inspect(b.words, b.len * 4u, &plan));
    assert(plan.num_vars == 0u);

    /* Even with a synthetic plan, direct specialize_tg_mem must also reject wc >= 5. */
    plan.num_vars = 1u;
    plan.slot_mask = 1u;
    plan.vars[0] = (kido_vk_tg_var_info_t){
        .slot_index = 0u,
        .var_id = 8u,
        .ptr_ty_id = 5u,
        .arr_ty_id = 4u,
        .elem_ty_id = 1u,
        .len_const_id = 3u,
        .elem_bytes = 4u,
        .orig_elems = 4096u,
        .orig_bytes = 16384u,
        .len_int_width = 32u,
        .len_int_signedness = 0u,
    };
    uint32_t *out = NULL;
    size_t out_bytes = 0u;
    assert(!kido_vk_spv_specialize_tg_mem(b.words, b.len * 4u, &plan, eff, 32768u, &out, &out_bytes));
    assert(out == NULL);
  }
}

static void test_constant_integer_width_signedness_validation(void) {
  /* 1. u16 length constant: growing past 65535 elements (u8 array -> 65536 B) rejected! */
  {
    spv_builder_t b;
    b_init(&b, 20u);
    b_name(&b, 7u, "tg_dyn_slot_0");
    uint32_t u8_ty[3] = {1u, 8u, 0u};
    b_op(&b, SPV_OP_TYPE_INT, u8_ty, 3u);
    uint32_t u16_ty[3] = {2u, 16u, 0u};
    b_op(&b, SPV_OP_TYPE_INT, u16_ty, 3u);
    uint32_t c16k[3] = {2u, 3u, 16384u};
    b_op(&b, SPV_OP_CONSTANT, c16k, 3u);
    uint32_t arr[3] = {4u, 1u, 3u};
    b_op(&b, SPV_OP_TYPE_ARRAY, arr, 3u);
    uint32_t ptr[3] = {5u, SPV_SC_WORKGROUP, 4u};
    b_op(&b, SPV_OP_TYPE_POINTER, ptr, 3u);
    uint32_t var[3] = {5u, 7u, SPV_SC_WORKGROUP};
    b_op(&b, SPV_OP_VARIABLE, var, 3u);

    kido_vk_tg_spec_plan_t plan;
    assert(kido_vk_tg_spec_inspect(b.words, b.len * 4u, &plan) && plan.num_vars == 1u);
    assert(plan.vars[0].len_int_width == 16u && plan.vars[0].len_int_signedness == 0u);

    uint32_t req_ovf[KMTL_MAX_TG_MEM_SLOTS] = {0};
    req_ovf[0] = 65536u; /* Overflows u16 (max 65535)! */
    uint32_t eff[KMTL_MAX_TG_MEM_SLOTS] = {0};
    bool need = false;
    kido_vk_tg_spec_resolve_key(&plan, req_ovf, 131072u, eff, &need);
    assert(!need);

    uint32_t *out = NULL;
    size_t out_bytes = 0u;
    assert(!kido_vk_spv_specialize_tg_mem(b.words, b.len * 4u, &plan, req_ovf, 131072u, &out,
                                          &out_bytes));
    assert(out == NULL);

    /* Within u16 max (32768 <= 65535) succeeds cleanly. */
    uint32_t req_ok[KMTL_MAX_TG_MEM_SLOTS] = {0};
    req_ok[0] = 32768u;
    kido_vk_tg_spec_resolve_key(&plan, req_ok, 131072u, eff, &need);
    assert(need && eff[0] == 32768u);
    assert(kido_vk_spv_specialize_tg_mem(b.words, b.len * 4u, &plan, eff, 131072u, &out,
                                         &out_bytes));
    uint32_t elems = 0u;
    assert(find_var_array_len(out, out_bytes / 4u, 7u, &elems, NULL, NULL, NULL) &&
           elems == 32768u);
    free(out);
  }

  /* 2. i16 length constant: growing past 32767 elements rejected; negative orig_elems rejected. */
  {
    spv_builder_t b;
    b_init(&b, 20u);
    b_name(&b, 7u, "tg_dyn_slot_0");
    uint32_t u8_ty[3] = {1u, 8u, 0u};
    b_op(&b, SPV_OP_TYPE_INT, u8_ty, 3u);
    uint32_t i16_ty[3] = {2u, 16u, 1u};
    b_op(&b, SPV_OP_TYPE_INT, i16_ty, 3u);
    uint32_t c16k[3] = {2u, 3u, 16384u};
    b_op(&b, SPV_OP_CONSTANT, c16k, 3u);
    uint32_t arr[3] = {4u, 1u, 3u};
    b_op(&b, SPV_OP_TYPE_ARRAY, arr, 3u);
    uint32_t ptr[3] = {5u, SPV_SC_WORKGROUP, 4u};
    b_op(&b, SPV_OP_TYPE_POINTER, ptr, 3u);
    uint32_t var[3] = {5u, 7u, SPV_SC_WORKGROUP};
    b_op(&b, SPV_OP_VARIABLE, var, 3u);

    kido_vk_tg_spec_plan_t plan;
    assert(kido_vk_tg_spec_inspect(b.words, b.len * 4u, &plan) && plan.num_vars == 1u);
    assert(plan.vars[0].len_int_width == 16u && plan.vars[0].len_int_signedness == 1u);

    uint32_t req_ovf[KMTL_MAX_TG_MEM_SLOTS] = {0};
    req_ovf[0] = 32768u; /* Overflows i16 (max 32767)! */
    uint32_t *out = NULL;
    size_t out_bytes = 0u;
    assert(!kido_vk_spv_specialize_tg_mem(b.words, b.len * 4u, &plan, req_ovf, 65536u, &out,
                                          &out_bytes));
    assert(out == NULL);
  }

  /* 3. Negative i32 orig_elems rejected during inspect. */
  {
    spv_builder_t b;
    b_init(&b, 20u);
    b_name(&b, 7u, "tg_dyn_slot_0");
    uint32_t i32_ty[3] = {1u, 32u, 1u};
    b_op(&b, SPV_OP_TYPE_INT, i32_ty, 3u);
    uint32_t cneg[3] = {1u, 2u, 0xFFFFFFFFu}; /* -1 as i32 */
    b_op(&b, SPV_OP_CONSTANT, cneg, 3u);
    uint32_t arr[3] = {3u, 1u, 2u};
    b_op(&b, SPV_OP_TYPE_ARRAY, arr, 3u);
    uint32_t ptr[3] = {4u, SPV_SC_WORKGROUP, 3u};
    b_op(&b, SPV_OP_TYPE_POINTER, ptr, 3u);
    uint32_t var[3] = {4u, 7u, SPV_SC_WORKGROUP};
    b_op(&b, SPV_OP_VARIABLE, var, 3u);

    kido_vk_tg_spec_plan_t plan;
    assert(kido_vk_tg_spec_inspect(b.words, b.len * 4u, &plan));
    assert(plan.num_vars == 0u);
  }

  /* 4. u64 length constant (wc == 5) specializes cleanly with 64-bit constant encoding. */
  {
    spv_builder_t b;
    b_init(&b, 20u);
    b_name(&b, 7u, "tg_dyn_slot_0");
    uint32_t u32_ty[3] = {1u, 32u, 0u};
    b_op(&b, SPV_OP_TYPE_INT, u32_ty, 3u);
    uint32_t u64_ty[3] = {2u, 64u, 0u};
    b_op(&b, SPV_OP_TYPE_INT, u64_ty, 3u);
    uint32_t c4k_64[4] = {2u, 3u, 4096u, 0u}; /* wc == 5 */
    b_op(&b, SPV_OP_CONSTANT, c4k_64, 4u);
    uint32_t arr[3] = {4u, 1u, 3u};
    b_op(&b, SPV_OP_TYPE_ARRAY, arr, 3u);
    uint32_t ptr[3] = {5u, SPV_SC_WORKGROUP, 4u};
    b_op(&b, SPV_OP_TYPE_POINTER, ptr, 3u);
    uint32_t var[3] = {5u, 7u, SPV_SC_WORKGROUP};
    b_op(&b, SPV_OP_VARIABLE, var, 3u);

    kido_vk_tg_spec_plan_t plan;
    assert(kido_vk_tg_spec_inspect(b.words, b.len * 4u, &plan) && plan.num_vars == 1u);
    assert(plan.vars[0].len_int_width == 64u && plan.vars[0].len_int_signedness == 0u);

    uint32_t req[KMTL_MAX_TG_MEM_SLOTS] = {0};
    req[0] = 1024u;
    uint32_t *out = NULL;
    size_t out_bytes = 0u;
    assert(kido_vk_spv_specialize_tg_mem(b.words, b.len * 4u, &plan, req, 32768u, &out, &out_bytes));
    size_t out_n = out_bytes / 4u;
    assert_spv_def_before_use(out, out_n);
    uint32_t elems = 0u;
    assert(find_var_array_len(out, out_n, 7u, &elems, NULL, NULL, NULL) && elems == 256u);
    free(out);
  }
}

static void test_static_wg_struct_offset_and_unresolved_fail_closed(void) {
  /*
   * 1. Static Workgroup struct with explicit OpMemberDecorate Offset padding:
   *    struct Padded { u32 a @ 0; u32 b @ 16; } -> size 20 B (aligned to 4 B).
   *    Array of 256 Padded -> 5120 B static Workgroup memory.
   */
  {
    spv_builder_t b;
    b_init(&b, 30u);
    b_name(&b, 15u, "tg_dyn_slot_0");
    b_name(&b, 16u, "static_padded");

    uint32_t md0[4] = {4u, 0u, SPV_DEC_OFFSET, 0u};
    b_op(&b, SPV_OP_MEMBER_DECORATE, md0, 4u);
    uint32_t md1[4] = {4u, 1u, SPV_DEC_OFFSET, 16u};
    b_op(&b, SPV_OP_MEMBER_DECORATE, md1, 4u);

    uint32_t u32_ty[3] = {1u, 32u, 0u};
    b_op(&b, SPV_OP_TYPE_INT, u32_ty, 3u);
    uint32_t c4k[3] = {1u, 2u, 4096u};
    b_op(&b, SPV_OP_CONSTANT, c4k, 3u);
    uint32_t c256[3] = {1u, 3u, 256u};
    b_op(&b, SPV_OP_CONSTANT, c256, 3u);
    uint32_t st_ty[3] = {4u, 1u, 1u}; /* struct { u32, u32 } with Offset 0, 16 -> 20 B */
    b_op(&b, SPV_OP_TYPE_STRUCT, st_ty, 3u);
    uint32_t arr_dyn[3] = {5u, 1u, 2u};
    b_op(&b, SPV_OP_TYPE_ARRAY, arr_dyn, 3u);
    uint32_t arr_stat[3] = {6u, 4u, 3u}; /* 256 * 20 = 5120 B */
    b_op(&b, SPV_OP_TYPE_ARRAY, arr_stat, 3u);
    uint32_t p_dyn[3] = {7u, SPV_SC_WORKGROUP, 5u};
    b_op(&b, SPV_OP_TYPE_POINTER, p_dyn, 3u);
    uint32_t p_stat[3] = {8u, SPV_SC_WORKGROUP, 6u};
    b_op(&b, SPV_OP_TYPE_POINTER, p_stat, 3u);
    uint32_t v_dyn[3] = {7u, 15u, SPV_SC_WORKGROUP};
    b_op(&b, SPV_OP_VARIABLE, v_dyn, 3u);
    uint32_t v_stat[3] = {8u, 16u, SPV_SC_WORKGROUP};
    b_op(&b, SPV_OP_VARIABLE, v_stat, 3u);

    kido_vk_tg_spec_plan_t plan;
    assert(kido_vk_tg_spec_inspect(b.words, b.len * 4u, &plan));
    assert(!plan.has_unresolved_static_wg);
    assert(plan.num_vars == 1u);
    assert(plan.static_wg_bytes == 5120u);

    /* With 5120 B static + 32768 B dynamic > 32768 limit, resolve_key must reject growth. */
    uint32_t req_over[KMTL_MAX_TG_MEM_SLOTS] = {0};
    req_over[0] = 28672u; /* 5120 + 28672 = 33792 > 32768 */
    uint32_t eff[KMTL_MAX_TG_MEM_SLOTS] = {0};
    bool need = false;
    kido_vk_tg_spec_resolve_key(&plan, req_over, 32768u, eff, &need);
    assert(!need);
    assert(kido_vk_tg_spec_needs_growth(&plan, req_over));
  }

  /*
   * 2. Static Workgroup array sized by OpSpecConstant must set has_unresolved_static_wg
   *    and fail closed (num_vars == 0).
   */
  {
    spv_builder_t b;
    b_init(&b, 30u);
    b_name(&b, 15u, "tg_dyn_slot_0");
    b_name(&b, 16u, "static_spec");

    uint32_t u32_ty[3] = {1u, 32u, 0u};
    b_op(&b, SPV_OP_TYPE_INT, u32_ty, 3u);
    uint32_t c4k[3] = {1u, 2u, 4096u};
    b_op(&b, SPV_OP_CONSTANT, c4k, 3u);
    uint32_t sc_len[3] = {1u, 3u, 512u}; /* OpSpecConstant %u32 %3 512 */
    b_op(&b, SPV_OP_SPEC_CONSTANT, sc_len, 3u);
    uint32_t arr_dyn[3] = {4u, 1u, 2u};
    b_op(&b, SPV_OP_TYPE_ARRAY, arr_dyn, 3u);
    uint32_t arr_spec[3] = {5u, 1u, 3u};
    b_op(&b, SPV_OP_TYPE_ARRAY, arr_spec, 3u);
    uint32_t p_dyn[3] = {6u, SPV_SC_WORKGROUP, 4u};
    b_op(&b, SPV_OP_TYPE_POINTER, p_dyn, 3u);
    uint32_t p_spec[3] = {7u, SPV_SC_WORKGROUP, 5u};
    b_op(&b, SPV_OP_TYPE_POINTER, p_spec, 3u);
    uint32_t v_dyn[3] = {6u, 15u, SPV_SC_WORKGROUP};
    b_op(&b, SPV_OP_VARIABLE, v_dyn, 3u);
    uint32_t v_spec[3] = {7u, 16u, SPV_SC_WORKGROUP};
    b_op(&b, SPV_OP_VARIABLE, v_spec, 3u);

    kido_vk_tg_spec_plan_t plan;
    assert(kido_vk_tg_spec_inspect(b.words, b.len * 4u, &plan));
    assert(plan.has_unresolved_static_wg);
    assert(plan.num_vars == 0u);
    assert(plan.slot_mask == 0u);
  }

  /*
   * 3. Static Workgroup variable of OpTypeBool must also fail closed.
   */
  {
    spv_builder_t b;
    b_init(&b, 30u);
    b_name(&b, 15u, "tg_dyn_slot_0");
    b_name(&b, 16u, "static_bool");

    uint32_t u32_ty[3] = {1u, 32u, 0u};
    b_op(&b, SPV_OP_TYPE_INT, u32_ty, 3u);
    uint32_t bool_ty = 2u;
    b_op(&b, SPV_OP_TYPE_BOOL, &bool_ty, 1u);
    uint32_t c4k[3] = {1u, 3u, 4096u};
    b_op(&b, SPV_OP_CONSTANT, c4k, 3u);
    uint32_t arr_dyn[3] = {4u, 1u, 3u};
    b_op(&b, SPV_OP_TYPE_ARRAY, arr_dyn, 3u);
    uint32_t p_dyn[3] = {5u, SPV_SC_WORKGROUP, 4u};
    b_op(&b, SPV_OP_TYPE_POINTER, p_dyn, 3u);
    uint32_t p_bool[3] = {6u, SPV_SC_WORKGROUP, 2u};
    b_op(&b, SPV_OP_TYPE_POINTER, p_bool, 3u);
    uint32_t v_dyn[3] = {5u, 15u, SPV_SC_WORKGROUP};
    b_op(&b, SPV_OP_VARIABLE, v_dyn, 3u);
    uint32_t v_bool[3] = {6u, 16u, SPV_SC_WORKGROUP};
    b_op(&b, SPV_OP_VARIABLE, v_bool, 3u);

    kido_vk_tg_spec_plan_t plan;
    assert(kido_vk_tg_spec_inspect(b.words, b.len * 4u, &plan));
    assert(plan.has_unresolved_static_wg);
    assert(plan.num_vars == 0u);
  }

  /*
   * 4. Element-rounded actual_bytes budget check in resolve_key:
   *    48-byte struct elements with tight max_wg_bytes so unrounded eff fits
   *    but rounded actual_bytes exceeds max_wg_bytes -> resolve_key returns need=false.
   */
  {
    spv_builder_t b;
    b_init(&b, 30u);
    b_name(&b, 15u, "tg_dyn_slot_0");

    uint32_t f32_ty[2] = {1u, 32u};
    b_op(&b, SPV_OP_TYPE_FLOAT, f32_ty, 2u);
    uint32_t v4_ty[3] = {2u, 1u, 4u}; /* 16 B */
    b_op(&b, SPV_OP_TYPE_VECTOR, v4_ty, 3u);
    uint32_t st48[4] = {3u, 2u, 2u, 2u}; /* 48 B struct */
    b_op(&b, SPV_OP_TYPE_STRUCT, st48, 4u);
    uint32_t u32_ty[3] = {4u, 32u, 0u};
    b_op(&b, SPV_OP_TYPE_INT, u32_ty, 3u);
    uint32_t c100[3] = {4u, 5u, 100u};
    b_op(&b, SPV_OP_CONSTANT, c100, 3u);
    uint32_t arr[3] = {6u, 3u, 5u};
    b_op(&b, SPV_OP_TYPE_ARRAY, arr, 3u);
    uint32_t ptr[3] = {7u, SPV_SC_WORKGROUP, 6u};
    b_op(&b, SPV_OP_TYPE_POINTER, ptr, 3u);
    uint32_t var[3] = {7u, 15u, SPV_SC_WORKGROUP};
    b_op(&b, SPV_OP_VARIABLE, var, 3u);

    kido_vk_tg_spec_plan_t plan;
    assert(kido_vk_tg_spec_inspect(b.words, b.len * 4u, &plan) && plan.num_vars == 1u);
    assert(plan.vars[0].elem_bytes == 48u && plan.vars[0].orig_bytes == 4800u);

    /* Request 64 B (rounds to 2 * 48 = 96 B), max_wg_bytes = 80 B: 64 <= 80 but 96 > 80. */
    uint32_t req[KMTL_MAX_TG_MEM_SLOTS] = {0};
    req[0] = 64u;
    uint32_t eff[KMTL_MAX_TG_MEM_SLOTS] = {0};
    bool need = false;
    kido_vk_tg_spec_resolve_key(&plan, req, 80u, eff, &need);
    assert(!need);
  }
}

static void test_corrupt_spirv_rejection(void) {
  kido_vk_tg_spec_plan_t plan;
  uint32_t *out = NULL;
  size_t out_bytes = 0u;
  uint32_t targets[KMTL_MAX_TG_MEM_SLOTS] = {256u};

  /* Null, short, unaligned, bad magic, zero/huge bound. */
  assert(!kido_vk_tg_spec_inspect(NULL, 20u, &plan));
  uint32_t tiny[4] = {SPV_MAGIC, 0x00010500u, 0u, 10u};
  assert(!kido_vk_tg_spec_inspect(tiny, sizeof(tiny), &plan));
  uint32_t bad_magic[5] = {0xDEADBEEFu, 0x00010500u, 0u, 10u, 0u};
  assert(!kido_vk_tg_spec_inspect(bad_magic, sizeof(bad_magic), &plan));
  assert(!kido_vk_tg_spec_inspect(bad_magic, 19u, &plan));
  uint32_t zero_bound[5] = {SPV_MAGIC, 0x00010500u, 0u, 0u, 0u};
  assert(!kido_vk_tg_spec_inspect(zero_bound, sizeof(zero_bound), &plan));
  uint32_t huge_bound[5] = {SPV_MAGIC, 0x00010500u, 0u, 2000000u, 0u};
  assert(!kido_vk_tg_spec_inspect(huge_bound, sizeof(huge_bound), &plan));

  /* Truncated instruction word count (wc exceeds remaining words). */
  uint32_t trunc_inst[6] = {SPV_MAGIC, 0x00010500u, 0u, 10u, 0u, (99u << 16) | SPV_OP_TYPE_INT};
  assert(!kido_vk_tg_spec_inspect(trunc_inst, sizeof(trunc_inst), &plan));

  /* Zero word-count instruction (infinite loop guard). */
  uint32_t zero_wc[6] = {SPV_MAGIC, 0x00010500u, 0u, 10u, 0u, SPV_OP_TYPE_INT};
  assert(!kido_vk_tg_spec_inspect(zero_wc, sizeof(zero_wc), &plan));

  /* Unterminated OpName string. */
  uint32_t bad_name[8] = {
      SPV_MAGIC, 0x00010500u, 0u, 10u, 0u,
      (3u << 16) | SPV_OP_NAME, 5u, 0x41414141u,
  };
  assert(!kido_vk_tg_spec_inspect(bad_name, sizeof(bad_name), &plan));

  /* Direct specialize call on corrupt input must also fail cleanly without OOB reads. */
  memset(&plan, 0, sizeof(plan));
  plan.num_vars = 1u;
  plan.vars[0].var_id = 1u;
  plan.vars[0].ptr_ty_id = 2u;
  plan.vars[0].arr_ty_id = 3u;
  plan.vars[0].len_const_id = 4u;
  plan.vars[0].elem_bytes = 4u;
  assert(!kido_vk_spv_specialize_tg_mem(trunc_inst, sizeof(trunc_inst), &plan, targets, 32768u,
                                        &out, &out_bytes));
  assert(out == NULL);
}

static void test_exclusive_array_with_shared_constant_isolation(void) {
  /*
   * Workgroup OpTypeArray (%6) is exclusive to %var_wg (%10), while its length
   * OpConstant (%5 = 4096u) is shared with a Private OpTypeArray (%7) and an OpIMul.
   * Patching %var_wg must allocate a fresh constant ID for %6 without mutating %5.
   */
  spv_builder_t b;
  b_init(&b, 25u);

  b_name(&b, 10u, "tg_dyn_slot_0");
  b_name(&b, 11u, "priv_arr");

  uint32_t void_ty = 1u;
  b_op(&b, SPV_OP_TYPE_VOID, &void_ty, 1u);
  uint32_t fn_ty[2] = {2u, 1u};
  b_op(&b, SPV_OP_TYPE_FUNCTION, fn_ty, 2u);
  uint32_t u32_ty[3] = {3u, 32u, 0u};
  b_op(&b, SPV_OP_TYPE_INT, u32_ty, 3u);
  uint32_t f32_ty[2] = {4u, 32u};
  b_op(&b, SPV_OP_TYPE_FLOAT, f32_ty, 2u);
  uint32_t c4096[3] = {3u, 5u, 4096u};
  b_op(&b, SPV_OP_CONSTANT, c4096, 3u);
  uint32_t arr_wg[3] = {6u, 3u, 5u};   /* Exclusive to Workgroup var %10 */
  b_op(&b, SPV_OP_TYPE_ARRAY, arr_wg, 3u);
  uint32_t arr_priv[3] = {7u, 4u, 5u}; /* Shares %5 (4096u) with arr_wg! */
  b_op(&b, SPV_OP_TYPE_ARRAY, arr_priv, 3u);
  uint32_t p_wg[3] = {8u, SPV_SC_WORKGROUP, 6u};
  b_op(&b, SPV_OP_TYPE_POINTER, p_wg, 3u);
  uint32_t p_priv[3] = {9u, SPV_SC_PRIVATE, 7u};
  b_op(&b, SPV_OP_TYPE_POINTER, p_priv, 3u);
  uint32_t v_wg[3] = {8u, 10u, SPV_SC_WORKGROUP};
  b_op(&b, SPV_OP_VARIABLE, v_wg, 3u);
  uint32_t v_priv[3] = {9u, 11u, SPV_SC_PRIVATE};
  b_op(&b, SPV_OP_VARIABLE, v_priv, 3u);

  kido_vk_tg_spec_plan_t plan;
  assert(kido_vk_tg_spec_inspect(b.words, b.len * 4u, &plan));
  assert(plan.num_vars == 1u);

  uint32_t targets[KMTL_MAX_TG_MEM_SLOTS] = {0};
  targets[0] = 1024u; /* 256 u32 elements */
  uint32_t *out = NULL;
  size_t out_bytes = 0u;
  assert(kido_vk_spv_specialize_tg_mem(b.words, b.len * 4u, &plan, targets, 32768u, &out, &out_bytes));
  size_t out_n = out_bytes / 4u;
  assert_spv_def_before_use(out, out_n);

  uint32_t c5_val = 0u;
  assert(find_constant_val(out, out_n, 5u, &c5_val) && c5_val == 4096u);

  uint32_t wg_elems = 0u, wg_arr = 0u, wg_lid = 0u;
  assert(find_var_array_len(out, out_n, 10u, &wg_elems, &wg_arr, &wg_lid, NULL));
  assert(wg_elems == 256u && wg_arr == 6u && wg_lid != 5u);

  uint32_t priv_elems = 0u, priv_arr = 0u, priv_lid = 0u;
  assert(find_var_array_len(out, out_n, 11u, &priv_elems, &priv_arr, &priv_lid, NULL));
  assert(priv_elems == 4096u && priv_arr == 7u && priv_lid == 5u);

  free(out);
}

int main(void) {
  test_quantize_and_clamp();
  test_shared_constant_and_shared_array_isolation();
  test_exclusive_array_with_shared_constant_isolation();
  test_non_positional_slot_names_and_ambiguous_rejection();
  test_unnamed_static_16k_array_untouched();
  test_element_types_u8_f32_vec4_and_canonical_names();
  test_unsafe_function_body_uses_and_initialized_var_rejected();
  test_constant_integer_width_signedness_validation();
  test_static_wg_struct_offset_and_unresolved_fail_closed();
  test_corrupt_spirv_rejection();
  printf("vk_tg_spec_test: all assertions passed\n");
  return 0;
}
