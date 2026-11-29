/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "msl2glsl.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *kTestMSL =
    "#include <metal_stdlib>\n"
    "using namespace metal;\n"
    "constant float SCALE [[function_constant(0)]];\n"
    "constant bool ADD_BIAS [[function_constant(1)]];\n"
    "struct Dims { uint rows; uint cols; };\n"
    "kernel void saxpy(\n"
    "    device const float *x [[buffer(0)]],\n"
    "    device float *y [[buffer(1)]],\n"
    "    constant float &alpha [[buffer(2)]],\n"
    "    uint2 gid [[thread_position_in_grid]]) {\n"
    "  uint id = gid.x;\n"
    "  float v = alpha * x[id] * SCALE;\n"
    "  if (ADD_BIAS) v += 1.0f;\n"
    "  y[id] = v;\n"
    "}\n"
    "kernel void rmsnorm_fp32(\n"
    "    device const float *x [[buffer(0)]],\n"
    "    device const float *w [[buffer(1)]],\n"
    "    device float *y [[buffer(2)]],\n"
    "    constant uint &cols [[buffer(3)]],\n"
    "    uint row [[threadgroup_position_in_grid]],\n"
    "    uint tid [[thread_index_in_threadgroup]],\n"
    "    uint tg_size [[threads_per_threadgroup]]) {\n"
    "  threadgroup float partial[256];\n"
    "  float sum = 0.0f;\n"
    "  uint base = row * cols;\n"
    "  for (uint i = tid; i < cols; i += tg_size) {\n"
    "    float v = x[base + i];\n"
    "    sum += v * v;\n"
    "  }\n"
    "  partial[tid] = sum;\n"
    "  threadgroup_barrier(mem_flags::mem_threadgroup);\n"
    "  float inv = rsqrt(partial[0] / float(cols) + 1e-6f);\n"
    "  for (uint i = tid; i < cols; i += tg_size) y[base + i] = x[base + i] * inv * w[i];\n"
    "}\n"
    "kernel void gemv_fp16(\n"
    "    device const half4 *W [[buffer(0)]],\n"
    "    device const half4 *x [[buffer(1)]],\n"
    "    device float *y [[buffer(2)]],\n"
    "    constant Dims &d [[buffer(3)]],\n"
    "    uint row [[threadgroup_position_in_grid]],\n"
    "    uint tid [[thread_index_in_threadgroup]],\n"
    "    uint tg_size [[threads_per_threadgroup]]) {\n"
    "  threadgroup float partial[256];\n"
    "  uint cols4 = d.cols >> 2;\n"
    "  float acc = 0.0f;\n"
    "  for (uint i = tid; i < cols4; i += tg_size) {\n"
    "    acc += dot(float4(W[row * cols4 + i]), float4(x[i]));\n"
    "  }\n"
    "  partial[tid] = acc;\n"
    "  threadgroup_barrier(mem_flags::mem_threadgroup);\n"
    "  if (tid == 0) y[row] = partial[0];\n"
    "}\n";

int main(void) {
  char names[512];
  size_t needed = msl_extract_kernel_names(kTestMSL, strlen(kTestMSL), NULL, 0);
  size_t nlen = msl_extract_kernel_names(kTestMSL, strlen(kTestMSL), names, sizeof(names));
  assert(needed > 0 && needed == nlen);
  assert(strcmp(names, "saxpy") == 0);

  msl_translate_result_t res;
  char err[256];

  assert(msl_translate_kernel(kTestMSL, strlen(kTestMSL), NULL, 0, "saxpy", &res, err, sizeof(err)));
  assert(res.binding_mask == 0x7u);
  assert(res.readonly_mask == 0x5u);
  assert(strstr(res.glsl, "gid.x") != NULL);
  assert(strstr(res.glsl, "_kmtl_buf0.data[id]") != NULL);
  assert(strstr(res.glsl, "layout(constant_id = 0) const float SCALE") != NULL);
  assert(strstr(res.glsl, "layout(constant_id = 1) const bool ADD_BIAS") != NULL);
  free(res.glsl);

  /* Reserved GLSL keywords escaped safely */
  const char *kw_msl =
      "#include <metal_stdlib>\nusing namespace metal;\n"
      "kernel void kw_test(device const float *input [[buffer(0)]], device float *output [[buffer(1)]],\n"
      "                    uint flat [[thread_position_in_grid]]) {\n"
      "  float out = input[flat] * 2.0f;\n"
      "  output[flat] = out;\n"
      "}\n";
  assert(msl_translate_kernel(kw_msl, strlen(kw_msl), NULL, 0, "kw_test", &res, err, sizeof(err)));
  assert(strstr(res.glsl, "uint _msl_flat = gl_GlobalInvocationID.x;") != NULL);
  assert(strstr(res.glsl, "float _msl_out = _kmtl_buf0.data[_msl_flat]") != NULL);
  free(res.glsl);

  assert(msl_translate_kernel(kTestMSL, strlen(kTestMSL), NULL, 0, "rmsnorm_fp32", &res, err, sizeof(err)));
  assert(res.binding_mask == 0xfu);
  assert(strstr(res.glsl, "shared  float partial[256];") != NULL);
  assert(strstr(res.glsl, "barrier();") != NULL);
  assert(strstr(res.glsl, "inversesqrt(") != NULL);
  free(res.glsl);

  assert(msl_translate_kernel(kTestMSL, strlen(kTestMSL), NULL, 0, "gemv_fp16", &res, err, sizeof(err)));
  assert(res.binding_mask == 0xfu);
  assert(strstr(res.glsl, "GL_EXT_shader_explicit_arithmetic_types_float16") != NULL);
  assert(strstr(res.glsl, "f16vec4 data[]") != NULL);
  assert(strstr(res.glsl, "vec4(_kmtl_buf0.data[") != NULL);
  assert(strstr(res.glsl, "local_size_x_id = 65536, local_size_y_id = 65537, local_size_z_id = 65538") != NULL);
  free(res.glsl);

  /* Atomics translation: atomic_uint, atomic_int, fetch_*, exchange */
  const char *atomics_msl =
      "#include <metal_stdlib>\n"
      "using namespace metal;\n"
      "kernel void atomic_ops(\n"
      "    device atomic_uint *u_buf [[buffer(0)]],\n"
      "    device atomic_int *i_buf [[buffer(1)]],\n"
      "    device uint *out [[buffer(2)]],\n"
      "    uint id [[thread_position_in_grid]]) {\n"
      "  threadgroup atomic_uint shared_ctr;\n"
      "  uint a = atomic_fetch_add_explicit(&u_buf[id], 3u, memory_order_relaxed);\n"
      "  uint b = atomic_fetch_sub_explicit(u_buf, 1u, memory_order_relaxed);\n"
      "  int c = atomic_fetch_min_explicit(&i_buf[id], -5, memory_order_relaxed);\n"
      "  int d = atomic_fetch_max_explicit(&i_buf[id], 9, memory_order_relaxed);\n"
      "  uint e = atomic_fetch_and_explicit(&u_buf[id], 0xffu, memory_order_relaxed);\n"
      "  uint f = atomic_fetch_or_explicit(&u_buf[id], 0x10u, memory_order_relaxed);\n"
      "  uint g = atomic_fetch_xor_explicit(&u_buf[id], 0x01u, memory_order_relaxed);\n"
      "  uint h = atomic_exchange_explicit(&shared_ctr, 7u, memory_order_relaxed);\n"
      "  out[id] = a + b + uint(c + d) + e + f + g + h;\n"
      "}\n";
  assert(msl_translate_kernel(atomics_msl, strlen(atomics_msl), NULL, 0, "atomic_ops", &res, err, sizeof(err)));
  assert(strstr(res.glsl, "uint data[];") != NULL);
  assert(strstr(res.glsl, "int data[];") != NULL);
  assert(strstr(res.glsl, "shared  uint shared_ctr;") != NULL);
  assert(strstr(res.glsl, "atomicAdd(_kmtl_buf0.data[id], 3u)") != NULL);
  assert(strstr(res.glsl, "atomicAdd(_kmtl_buf0.data[0], -(1u))") != NULL);
  assert(strstr(res.glsl, "atomicMin(_kmtl_buf1.data[id], -5)") != NULL);
  assert(strstr(res.glsl, "atomicMax(_kmtl_buf1.data[id], 9)") != NULL);
  assert(strstr(res.glsl, "atomicAnd(_kmtl_buf0.data[id], 0xffu)") != NULL);
  assert(strstr(res.glsl, "atomicOr(_kmtl_buf0.data[id], 0x10u)") != NULL);
  assert(strstr(res.glsl, "atomicXor(_kmtl_buf0.data[id], 0x01u)") != NULL);
  assert(strstr(res.glsl, "atomicExchange(shared_ctr, 7u)") != NULL);
  assert(strstr(res.glsl, "local_size_x_id = 65536, local_size_y_id = 65537, local_size_z_id = 65538") != NULL);
  free(res.glsl);

  /* Subgroup operations: shuffle_{xor,down,up}, prefix sums, ballot, simd_vote::vote_t */
  const char *subgroup_msl =
      "#include <metal_stdlib>\n"
      "using namespace metal;\n"
      "kernel void subgroup_ops(\n"
      "    device const float *in [[buffer(0)]],\n"
      "    device float *out [[buffer(1)]],\n"
      "    device uint *mask_out [[buffer(2)]],\n"
      "    uint id [[thread_position_in_grid]]) {\n"
      "  float v = in[id];\n"
      "  v += simd_shuffle_xor(v, 1u);\n"
      "  v += simd_shuffle_down(v, 2u);\n"
      "  v += simd_shuffle_up(v, 1u);\n"
      "  v += simd_prefix_exclusive_sum(v);\n"
      "  v += simd_prefix_inclusive_sum(v);\n"
      "  simd_vote vote = simd_ballot(v > 0.0f);\n"
      "  mask_out[id] = uint(simd_vote::vote_t(vote));\n"
      "  out[id] = v;\n"
      "}\n";
  assert(msl_translate_kernel(subgroup_msl, strlen(subgroup_msl), NULL, 0, "subgroup_ops", &res, err, sizeof(err)));
  assert(strstr(res.glsl, "#extension GL_KHR_shader_subgroup_basic : enable") != NULL);
  assert(strstr(res.glsl, "#extension GL_KHR_shader_subgroup_arithmetic : enable") != NULL);
  assert(strstr(res.glsl, "#extension GL_KHR_shader_subgroup_ballot : enable") != NULL);
  assert(strstr(res.glsl, "#extension GL_KHR_shader_subgroup_shuffle : enable") != NULL);
  assert(strstr(res.glsl, "#extension GL_KHR_shader_subgroup_shuffle_relative : enable") != NULL);
  assert(strstr(res.glsl, "subgroupShuffleXor(v, 1u)") != NULL);
  assert(strstr(res.glsl, "subgroupShuffleDown(v, 2u)") != NULL);
  assert(strstr(res.glsl, "subgroupShuffleUp(v, 1u)") != NULL);
  assert(strstr(res.glsl, "subgroupExclusiveAdd(v)") != NULL);
  assert(strstr(res.glsl, "subgroupInclusiveAdd(v)") != NULL);
  assert(strstr(res.glsl, "uvec4 vote = subgroupBallot(v > 0.0f);") != NULL);
  assert(strstr(res.glsl, "((vote).x)") != NULL);
  assert(strstr(res.glsl, "local_size_x_id = 65536, local_size_y_id = 65537, local_size_z_id = 65538") != NULL);
  free(res.glsl);

  /* Security regression: reject #extension, #include "/etc/passwd", bare CR, \f/\v, multi-backslash splice */
  const char *bad_shaders[] = {
      "#extension GL_GOOGLE_include_directive : enable\nkernel void k(uint i [[thread_position_in_grid]]) {}\n",
      "  #include \"/etc/passwd\"\nkernel void k(uint i [[thread_position_in_grid]]) {}\n",
      "#\\\ninclude \"/etc/passwd\"\nkernel void k(uint i [[thread_position_in_grid]]) {}\n",
      "kernel void k(uint i [[thread_position_in_grid]]) {\n#include \"/etc/passwd\"\n}\n",
      "constant uint X [[function_constant(65536)]];\nkernel void k(uint i [[thread_position_in_grid]]) {}\n",
      "kernel void k(device float *a [[buffer(abc)]]) {}\n",
      "int x;\r#extension GL_ARB_shading_language_include : enable\r#include \"/etc/passwd\"\nkernel void k(uint i [[thread_position_in_grid]]) {}\n",
      "\f#extension GL_ARB_shading_language_include : enable\nkernel void k(uint i [[thread_position_in_grid]]) {}\n",
      "\v#include \"/etc/passwd\"\nkernel void k(uint i [[thread_position_in_grid]]) {}\n",
      "int GL_GOO\\\\\n\nGLE_include_directive;\nkernel void k(uint i [[thread_position_in_grid]]) {}\n",
  };
  for (size_t i = 0; i < sizeof(bad_shaders) / sizeof(bad_shaders[0]); i++) {
    assert(!msl_translate_kernel(bad_shaders[i], strlen(bad_shaders[i]), NULL, 0, "k", &res, err, sizeof(err)));
  }

  /* Security regression: reject bad macros */
  msl_macro_t bad_macro = {.key = "FOO BAR", .key_len = 7, .val = "1", .val_len = 1};
  assert(!msl_translate_kernel(kTestMSL, strlen(kTestMSL), &bad_macro, 1, "saxpy", &res, err, sizeof(err)));
  msl_macro_t bad_macro2 = {.key = "FOO", .key_len = 3, .val = "1\\", .val_len = 2};
  assert(!msl_translate_kernel(kTestMSL, strlen(kTestMSL), &bad_macro2, 1, "saxpy", &res, err, sizeof(err)));

  /* Comment-only & unterminated block comment edge cases */
  const char *only_comment = "/* only comment */";
  assert(msl_extract_kernel_names(only_comment, strlen(only_comment), names, sizeof(names)) == 0);
  const char *unterm = "/* unterminated";
  assert(msl_extract_kernel_names(unterm, strlen(unterm), names, sizeof(names)) == 0);

  /* DoS regression: repeated `threadgroup ` with no semicolon must remain linear */
  size_t reps = 5000;
  size_t dlen = 128 + reps * 12;
  char *dos = malloc(dlen);
  assert(dos != NULL);
  size_t pos = (size_t)snprintf(dos, dlen, "kernel void k(uint i [[thread_position_in_grid]]) {");
  for (size_t r = 0; r < reps; r++) {
    memcpy(dos + pos, "threadgroup ", 12);
    pos += 12;
  }
  dos[pos++] = '}';
  dos[pos] = '\0';
  assert(msl_translate_kernel(dos, pos, NULL, 0, "k", &res, err, sizeof(err)));
  assert(res.glsl_len < pos * 2);
  free(res.glsl);
  free(dos);

  /* Stage G3 graphics: vertex + fragment shaders, stage_in, varyings, textures, samplers, MRT */
  const char *gfx_msl =
      "#include <metal_stdlib>\n"
      "using namespace metal;\n"
      "struct VertexIn {\n"
      "  float3 pos [[attribute(0)]];\n"
      "  float4 color [[attribute(1)]];\n"
      "  float2 uv [[attribute(2)]];\n"
      "};\n"
      "struct VertexOut {\n"
      "  float4 position [[position]];\n"
      "  float4 color;\n"
      "  float2 uv;\n"
      "  uint tag;\n"
      "};\n"
      "struct Uniforms {\n"
      "  float4x4 mvp;\n"
      "};\n"
      "struct FragOut {\n"
      "  float4 color0 [[color(0)]];\n"
      "  float4 color1 [[color(1)]];\n"
      "};\n"
      "vertex VertexOut vs_main(\n"
      "    VertexIn in [[stage_in]],\n"
      "    constant Uniforms &u [[buffer(1)]],\n"
      "    uint vid [[vertex_id]],\n"
      "    uint iid [[instance_id]]) {\n"
      "  VertexOut out;\n"
      "  out.position = u.mvp * float4(in.pos, 1.0f);\n"
      "  out.color = in.color;\n"
      "  out.uv = in.uv;\n"
      "  out.tag = vid + iid;\n"
      "  return out;\n"
      "}\n"
      "fragment float4 fs_textured(\n"
      "    VertexOut in [[stage_in]],\n"
      "    texture2d<float> tex [[texture(0)]],\n"
      "    sampler samp [[sampler(0)]],\n"
      "    constant float4 &tint [[buffer(0)]]) {\n"
      "  float4 s = tex.sample(samp, in.uv);\n"
      "  if (s.a < 0.01f) discard_fragment();\n"
      "  return saturate(s * in.color * tint);\n"
      "}\n"
      "fragment FragOut fs_mrt(VertexOut in [[stage_in]]) {\n"
      "  FragOut o;\n"
      "  o.color0 = in.color;\n"
      "  o.color1 = float4(in.uv, 0.0f, 1.0f);\n"
      "  return o;\n"
      "}\n";

  /* Compute-only extraction skips vertex/fragment; graphics-enabled extraction includes them. */
  assert(msl_extract_kernel_names(gfx_msl, strlen(gfx_msl), names, sizeof(names)) == 0);
  size_t gfn_len = msl_extract_function_names(gfx_msl, strlen(gfx_msl), true, names, sizeof(names));
  const char expected_gfx_names[] = "vs_main\0fs_textured\0fs_mrt";
  assert(gfn_len == sizeof(expected_gfx_names));
  assert(memcmp(names, expected_gfx_names, sizeof(expected_gfx_names)) == 0);

  /* Compute-only mode must reject vertex/fragment functions. */
  assert(!msl_translate_function(gfx_msl, strlen(gfx_msl), NULL, 0, "vs_main", false, &res, err, sizeof(err)));
  assert(!msl_translate_function(gfx_msl, strlen(gfx_msl), NULL, 0, "fs_textured", false, &res, err, sizeof(err)));

  /* Vertex shader translation (set = 0, locations 0..2, gl_Position, flat uint varying). */
  assert(msl_translate_function(gfx_msl, strlen(gfx_msl), NULL, 0, "vs_main", true, &res, err, sizeof(err)));
  assert(res.stage == MSL_STAGE_VERTEX);
  assert(res.binding_mask == (1u << 1));
  assert(res.readonly_mask == (1u << 1));
  assert(strstr(res.glsl, "layout(std430, set = 0, binding = 1) readonly buffer") != NULL);
  assert(strstr(res.glsl, "layout(location = 0) in vec3 _kmtl_attr_0;") != NULL);
  assert(strstr(res.glsl, "layout(location = 1) in vec4 _kmtl_attr_1;") != NULL);
  assert(strstr(res.glsl, "layout(location = 2) in vec2 _kmtl_attr_2;") != NULL);
  assert(strstr(res.glsl, "layout(location = 0) out vec4 _kmtl_vout_0;") != NULL);
  assert(strstr(res.glsl, "layout(location = 1) out vec2 _kmtl_vout_1;") != NULL);
  assert(strstr(res.glsl, "layout(location = 2) flat out uint _kmtl_vout_2;") != NULL);
  assert(strstr(res.glsl, "gl_Position = _kmtl_ret.position;") != NULL);
  assert(strstr(res.glsl, "uint(gl_VertexIndex)") != NULL);
  assert(strstr(res.glsl, "uint(gl_InstanceIndex)") != NULL);
  assert(strstr(res.glsl, "mat4 mvp;") != NULL);
  assert(strstr(res.glsl, "local_size_x_id") == NULL);
  free(res.glsl);

  /* Fragment shader translation (set = 1, binding 0 buffer, binding 32 texture, binding 48 sampler). */
  assert(msl_translate_function(gfx_msl, strlen(gfx_msl), NULL, 0, "fs_textured", true, &res, err, sizeof(err)));
  assert(res.stage == MSL_STAGE_FRAGMENT);
  assert(res.binding_mask == (1u << 0));
  assert(res.texture_mask == (1u << 0));
  assert(res.sampler_mask == (1u << 0));
  assert(strstr(res.glsl, "layout(std430, set = 1, binding = 0) readonly buffer") != NULL);
  assert(strstr(res.glsl, "layout(set = 1, binding = 32) uniform texture2D _kmtl_tex0;") != NULL);
  assert(strstr(res.glsl, "layout(set = 1, binding = 48) uniform sampler _kmtl_samp0;") != NULL);
  assert(strstr(res.glsl, "texture(sampler2D(_kmtl_tex0, _kmtl_samp0), _msl_in.uv)") != NULL);
  assert(strstr(res.glsl, "discard;") != NULL);
  assert(strstr(res.glsl, "clamp((") != NULL);
  assert(strstr(res.glsl, "layout(location = 0) out vec4 _kmtl_color_0;") != NULL);
  free(res.glsl);

  /* MRT fragment shader translation (color(0) + color(1)). */
  assert(msl_translate_function(gfx_msl, strlen(gfx_msl), NULL, 0, "fs_mrt", true, &res, err, sizeof(err)));
  assert(res.stage == MSL_STAGE_FRAGMENT);
  assert(strstr(res.glsl, "layout(location = 0) out vec4 _kmtl_color_0;") != NULL);
  assert(strstr(res.glsl, "layout(location = 1) out vec4 _kmtl_color_1;") != NULL);
  assert(strstr(res.glsl, "_kmtl_color_0 = _kmtl_ret.color0;") != NULL);
  assert(strstr(res.glsl, "_kmtl_color_1 = _kmtl_ret.color1;") != NULL);
  free(res.glsl);

  /* Compute shader reading a texture via texelFetch / texture.read() + sampler. */
  const char *comp_tex_msl =
      "#include <metal_stdlib>\n"
      "using namespace metal;\n"
      "kernel void sample_tex(\n"
      "    texture2d<float> img [[texture(0)]],\n"
      "    sampler s [[sampler(0)]],\n"
      "    device float4 *out [[buffer(0)]],\n"
      "    uint2 gid [[thread_position_in_grid]]) {\n"
      "  uint w = img.get_width();\n"
      "  float4 a = img.read(gid);\n"
      "  float4 b = img.sample(s, float2(gid) / float(w));\n"
      "  out[gid.y * w + gid.x] = a + b;\n"
      "}\n";
  assert(msl_translate_function(comp_tex_msl, strlen(comp_tex_msl), NULL, 0, "sample_tex", true, &res, err, sizeof(err)));
  assert(res.stage == MSL_STAGE_COMPUTE);
  assert(res.binding_mask == 1u);
  assert(res.texture_mask == 1u);
  assert(res.sampler_mask == 1u);
  assert(strstr(res.glsl, "GL_EXT_samplerless_texture_functions") != NULL);
  assert(strstr(res.glsl, "layout(set = 0, binding = 32) uniform texture2D _kmtl_tex0;") != NULL);
  assert(strstr(res.glsl, "layout(set = 0, binding = 48) uniform sampler _kmtl_samp0;") != NULL);
  assert(strstr(res.glsl, "texelFetch(_kmtl_tex0, ivec2(gid), 0)") != NULL);
  free(res.glsl);

  /* Dynamic [[threadgroup(N)]] array sizing fits device shared-memory budget (V3DV 16 KiB safe). */
  const char *tg_msl =
      "#include <metal_stdlib>\n"
      "using namespace metal;\n"
      "kernel void tg_vec4(\n"
      "    device float4 *out [[buffer(0)]],\n"
      "    threadgroup float4 *smem [[threadgroup(0)]],\n"
      "    uint tid [[thread_index_in_threadgroup]]) {\n"
      "  smem[tid] = float4(float(tid));\n"
      "  threadgroup_barrier(mem_flags::mem_threadgroup);\n"
      "  out[tid] = smem[tid];\n"
      "}\n"
      "kernel void tg_dual(\n"
      "    device float4 *out [[buffer(0)]],\n"
      "    threadgroup float4 *a [[threadgroup(0)]],\n"
      "    threadgroup float4 *b [[threadgroup(1)]],\n"
      "    uint tid [[thread_index_in_threadgroup]]) {\n"
      "  a[tid] = float4(1.0f);\n"
      "  b[tid] = float4(2.0f);\n"
      "  threadgroup_barrier(mem_flags::mem_threadgroup);\n"
      "  out[tid] = a[tid] + b[tid];\n"
      "}\n"
      "kernel void tg_mixed(\n"
      "    device float4 *out [[buffer(0)]],\n"
      "    threadgroup float4 *dyn [[threadgroup(0)]],\n"
      "    uint tid [[thread_index_in_threadgroup]]) {\n"
      "  threadgroup float scratch[256];\n"
      "  scratch[tid] = float(tid);\n"
      "  dyn[tid] = float4(scratch[tid]);\n"
      "  threadgroup_barrier(mem_flags::mem_threadgroup);\n"
      "  out[tid] = dyn[tid];\n"
      "}\n"
      "kernel void tg_half(\n"
      "    device half *out [[buffer(0)]],\n"
      "    threadgroup half *hmem [[threadgroup(0)]],\n"
      "    uint tid [[thread_index_in_threadgroup]]) {\n"
      "  hmem[tid] = half(tid);\n"
      "  out[tid] = hmem[tid];\n"
      "}\n";

  /* Default 16 KiB budget: vec4 (16B) -> 1024 elements (16 KiB, never 64 KiB!). */
  assert(msl_translate_kernel(tg_msl, strlen(tg_msl), NULL, 0, "tg_vec4", &res, err, sizeof(err)));
  assert(strstr(res.glsl, "shared vec4 _kmtl_tg0[1024];") != NULL);
  free(res.glsl);

  /* Explicit 32 KiB budget: vec4 (16B) -> 2048 elements. */
  assert(msl_translate_function_ex(tg_msl, strlen(tg_msl), NULL, 0, "tg_vec4", false, 32768u, &res, err, sizeof(err)));
  assert(strstr(res.glsl, "shared vec4 _kmtl_tg0[2048];") != NULL);
  free(res.glsl);

  /* Two threadgroup params on 16 KiB GPU split evenly: 8 KiB / 16B = 512 each. */
  assert(msl_translate_function_ex(tg_msl, strlen(tg_msl), NULL, 0, "tg_dual", false, 16384u, &res, err, sizeof(err)));
  assert(strstr(res.glsl, "shared vec4 _kmtl_tg0[512];") != NULL);
  assert(strstr(res.glsl, "shared vec4 _kmtl_tg1[512];") != NULL);
  free(res.glsl);

  /* Mixed body threadgroup float[256] (1 KiB) + param vec4 on 16 KiB GPU -> 15 KiB / 16B = 960. */
  assert(msl_translate_function_ex(tg_msl, strlen(tg_msl), NULL, 0, "tg_mixed", false, 16384u, &res, err, sizeof(err)));
  assert(strstr(res.glsl, "shared vec4 _kmtl_tg0[960];") != NULL);
  free(res.glsl);

  /* Half (2B) on 16 KiB GPU -> 8192 elements. */
  assert(msl_translate_function_ex(tg_msl, strlen(tg_msl), NULL, 0, "tg_half", false, 16384u, &res, err, sizeof(err)));
  assert(strstr(res.glsl, "shared float16_t _kmtl_tg0[8192];") != NULL);
  free(res.glsl);

  printf("msl2glsl_test: all checks passed\n");
  return 0;
}
