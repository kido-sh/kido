/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "vk_worker_internal.h"
#include "vk_seamless_matte_spv.h"

#if defined(__linux__)

#ifndef VK_QUEUE_FAMILY_FOREIGN_EXT
#define VK_QUEUE_FAMILY_FOREIGN_EXT (~2u)
#endif

enum {
  KIDO_SEAMLESS_MAX_MODS_QUERY = 1024u,
  KIDO_SEAMLESS_MAX_BATCH_REQS = 16u,
  KIDO_SEAMLESS_ROUND_PC_LINEAR_TO_SRGB = (1u << 0),
  KIDO_SEAMLESS_ROUND_PC_FORCE_OPAQUE = (1u << 1),
};

typedef struct {
  uint32_t src_x;
  uint32_t src_y;
  uint32_t src_w;
  uint32_t src_h;
  uint32_t dst_w;
  uint32_t dst_h;
  float radius_px;
  uint32_t flags;
} kido_vk_coh_round_pc_t;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(kido_vk_coh_round_pc_t) == 32u,
               "kido_vk_coh_round_pc_t must be 32 bytes");
#endif

/*
 * Pre-compiled SPIR-V 1.3 compute shader (LocalSize 16x8x1, binding 0 = sampled
 * 2D image, binding 1 = writeonly storage 2D image, 32B push constants): crops
 * (src_x, src_y, src_w, src_h) into (dst_w, dst_h), optionally encodes linear
 * to sRGB and forces opaque interior alpha, applies an exact 1px-antialiased
 * rounded-rectangle SDF mask (radius_px), and writes premultiplied AR24.
 * Validated with spirv-val across vulkan1.1, vulkan1.2, and vulkan1.3.
 */
static const uint32_t k_coh_rounded_unknown_spv[] = {
    0x07230203u, 0x00010300u, 0x00070000u, 0x000000a2u, 0x00000000u, 0x00020011u, 0x00000001u, 0x00020011u,
    0x00000038u, 0x0006000bu, 0x00000001u, 0x4c534c47u, 0x6474732eu, 0x3035342eu, 0x00000000u, 0x0003000eu,
    0x00000000u, 0x00000001u, 0x0006000fu, 0x00000005u, 0x00000002u, 0x6e69616du, 0x00000000u, 0x00000003u,
    0x00060010u, 0x00000002u, 0x00000011u, 0x00000010u, 0x00000008u, 0x00000001u, 0x00040047u, 0x00000003u,
    0x0000000bu, 0x0000001cu, 0x00040047u, 0x00000004u, 0x00000022u, 0x00000000u, 0x00040047u, 0x00000004u,
    0x00000021u, 0x00000000u, 0x00040047u, 0x00000005u, 0x00000022u, 0x00000000u, 0x00040047u, 0x00000005u,
    0x00000021u, 0x00000001u, 0x00030047u, 0x00000005u, 0x00000019u, 0x00050048u, 0x00000006u, 0x00000000u,
    0x00000023u, 0x00000000u, 0x00050048u, 0x00000006u, 0x00000001u, 0x00000023u, 0x00000004u, 0x00050048u,
    0x00000006u, 0x00000002u, 0x00000023u, 0x00000008u, 0x00050048u, 0x00000006u, 0x00000003u, 0x00000023u,
    0x0000000cu, 0x00050048u, 0x00000006u, 0x00000004u, 0x00000023u, 0x00000010u, 0x00050048u, 0x00000006u,
    0x00000005u, 0x00000023u, 0x00000014u, 0x00050048u, 0x00000006u, 0x00000006u, 0x00000023u, 0x00000018u,
    0x00050048u, 0x00000006u, 0x00000007u, 0x00000023u, 0x0000001cu, 0x00030047u, 0x00000006u, 0x00000002u,
    0x00020013u, 0x00000007u, 0x00030021u, 0x00000008u, 0x00000007u, 0x00040015u, 0x00000009u, 0x00000020u,
    0x00000000u, 0x00040015u, 0x0000000au, 0x00000020u, 0x00000001u, 0x00030016u, 0x0000000bu, 0x00000020u,
    0x00020014u, 0x0000000cu, 0x00040017u, 0x0000000du, 0x0000000au, 0x00000002u, 0x00040017u, 0x0000000eu,
    0x0000000bu, 0x00000002u, 0x00040017u, 0x0000000fu, 0x0000000bu, 0x00000003u, 0x00040017u, 0x00000010u,
    0x0000000bu, 0x00000004u, 0x00040017u, 0x00000011u, 0x0000000cu, 0x00000003u, 0x00040017u, 0x00000012u,
    0x00000009u, 0x00000003u, 0x00040020u, 0x00000013u, 0x00000001u, 0x00000012u, 0x00040020u, 0x00000014u,
    0x00000001u, 0x00000009u, 0x00090019u, 0x00000015u, 0x0000000bu, 0x00000001u, 0x00000000u, 0x00000000u,
    0x00000000u, 0x00000001u, 0x00000000u, 0x00090019u, 0x00000016u, 0x0000000bu, 0x00000001u, 0x00000000u,
    0x00000000u, 0x00000000u, 0x00000002u, 0x00000000u, 0x00040020u, 0x00000017u, 0x00000000u, 0x00000015u,
    0x00040020u, 0x00000018u, 0x00000000u, 0x00000016u, 0x000a001eu, 0x00000006u, 0x00000009u, 0x00000009u,
    0x00000009u, 0x00000009u, 0x00000009u, 0x00000009u, 0x0000000bu, 0x00000009u, 0x00040020u, 0x00000019u,
    0x00000009u, 0x00000006u, 0x00040020u, 0x0000001au, 0x00000009u, 0x00000009u, 0x00040020u, 0x0000001bu,
    0x00000009u, 0x0000000bu, 0x0004002bu, 0x0000000au, 0x0000001cu, 0x00000000u, 0x0004002bu, 0x0000000au,
    0x0000001du, 0x00000001u, 0x0004002bu, 0x0000000au, 0x0000001eu, 0x00000002u, 0x0004002bu, 0x0000000au,
    0x0000001fu, 0x00000003u, 0x0004002bu, 0x0000000au, 0x00000020u, 0x00000004u, 0x0004002bu, 0x0000000au,
    0x00000021u, 0x00000005u, 0x0004002bu, 0x0000000au, 0x00000022u, 0x00000006u, 0x0004002bu, 0x0000000au,
    0x00000023u, 0x00000007u, 0x0004002bu, 0x00000009u, 0x00000024u, 0x00000000u, 0x0004002bu, 0x00000009u,
    0x00000025u, 0x00000001u, 0x0004002bu, 0x00000009u, 0x00000026u, 0x00000002u, 0x0004002bu, 0x0000000bu,
    0x00000027u, 0x00000000u, 0x0004002bu, 0x0000000bu, 0x00000028u, 0x3f000000u, 0x0004002bu, 0x0000000bu,
    0x00000029u, 0x3f800000u, 0x0004002bu, 0x0000000bu, 0x0000002au, 0x3b4d2e1cu, 0x0004002bu, 0x0000000bu,
    0x0000002bu, 0x414eb852u, 0x0004002bu, 0x0000000bu, 0x0000002cu, 0x3f870a3du, 0x0004002bu, 0x0000000bu,
    0x0000002du, 0x3d6147aeu, 0x0004002bu, 0x0000000bu, 0x0000002eu, 0x3ed55555u, 0x0005002cu, 0x0000000eu,
    0x0000002fu, 0x00000027u, 0x00000027u, 0x0006002cu, 0x0000000fu, 0x00000030u, 0x00000027u, 0x00000027u,
    0x00000027u, 0x0006002cu, 0x0000000fu, 0x00000031u, 0x00000029u, 0x00000029u, 0x00000029u, 0x0006002cu,
    0x0000000fu, 0x00000032u, 0x0000002au, 0x0000002au, 0x0000002au, 0x0006002cu, 0x0000000fu, 0x00000033u,
    0x0000002du, 0x0000002du, 0x0000002du, 0x0006002cu, 0x0000000fu, 0x00000034u, 0x0000002eu, 0x0000002eu,
    0x0000002eu, 0x0004003bu, 0x00000013u, 0x00000003u, 0x00000001u, 0x0004003bu, 0x00000017u, 0x00000004u,
    0x00000000u, 0x0004003bu, 0x00000018u, 0x00000005u, 0x00000000u, 0x0004003bu, 0x00000019u, 0x00000035u,
    0x00000009u, 0x00050036u, 0x00000007u, 0x00000002u, 0x00000000u, 0x00000008u, 0x000200f8u, 0x00000036u,
    0x00050041u, 0x00000014u, 0x00000037u, 0x00000003u, 0x00000024u, 0x0004003du, 0x00000009u, 0x00000038u,
    0x00000037u, 0x00050041u, 0x00000014u, 0x00000039u, 0x00000003u, 0x00000025u, 0x0004003du, 0x00000009u,
    0x0000003au, 0x00000039u, 0x00050041u, 0x0000001au, 0x0000003bu, 0x00000035u, 0x00000020u, 0x0004003du,
    0x00000009u, 0x0000003cu, 0x0000003bu, 0x00050041u, 0x0000001au, 0x0000003du, 0x00000035u, 0x00000021u,
    0x0004003du, 0x00000009u, 0x0000003eu, 0x0000003du, 0x000500aeu, 0x0000000cu, 0x0000003fu, 0x00000038u,
    0x0000003cu, 0x000500aeu, 0x0000000cu, 0x00000040u, 0x0000003au, 0x0000003eu, 0x000500a6u, 0x0000000cu,
    0x00000041u, 0x0000003fu, 0x00000040u, 0x000300f7u, 0x00000042u, 0x00000000u, 0x000400fau, 0x00000041u,
    0x00000043u, 0x00000042u, 0x000200f8u, 0x00000043u, 0x000100fdu, 0x000200f8u, 0x00000042u, 0x00050041u,
    0x0000001au, 0x00000044u, 0x00000035u, 0x0000001cu, 0x0004003du, 0x00000009u, 0x00000045u, 0x00000044u,
    0x00050041u, 0x0000001au, 0x00000046u, 0x00000035u, 0x0000001du, 0x0004003du, 0x00000009u, 0x00000047u,
    0x00000046u, 0x00050041u, 0x0000001au, 0x00000048u, 0x00000035u, 0x0000001eu, 0x0004003du, 0x00000009u,
    0x00000049u, 0x00000048u, 0x00050041u, 0x0000001au, 0x0000004au, 0x00000035u, 0x0000001fu, 0x0004003du,
    0x00000009u, 0x0000004bu, 0x0000004au, 0x00050041u, 0x0000001bu, 0x0000004cu, 0x00000035u, 0x00000022u,
    0x0004003du, 0x0000000bu, 0x0000004du, 0x0000004cu, 0x00050041u, 0x0000001au, 0x0000004eu, 0x00000035u,
    0x00000023u, 0x0004003du, 0x00000009u, 0x0000004fu, 0x0000004eu, 0x00040070u, 0x0000000bu, 0x00000050u,
    0x00000038u, 0x00040070u, 0x0000000bu, 0x00000051u, 0x0000003au, 0x00050081u, 0x0000000bu, 0x00000052u,
    0x00000050u, 0x00000028u, 0x00050081u, 0x0000000bu, 0x00000053u, 0x00000051u, 0x00000028u, 0x00040070u,
    0x0000000bu, 0x00000054u, 0x00000049u, 0x00040070u, 0x0000000bu, 0x00000055u, 0x0000004bu, 0x00040070u,
    0x0000000bu, 0x00000056u, 0x0000003cu, 0x00040070u, 0x0000000bu, 0x00000057u, 0x0000003eu, 0x00050085u,
    0x0000000bu, 0x00000058u, 0x00000052u, 0x00000054u, 0x00050088u, 0x0000000bu, 0x00000059u, 0x00000058u,
    0x00000056u, 0x00050085u, 0x0000000bu, 0x0000005au, 0x00000053u, 0x00000055u, 0x00050088u, 0x0000000bu,
    0x0000005bu, 0x0000005au, 0x00000057u, 0x0004006eu, 0x0000000au, 0x0000005cu, 0x00000059u, 0x0004006eu,
    0x0000000au, 0x0000005du, 0x0000005bu, 0x0004007cu, 0x0000000au, 0x0000005eu, 0x00000049u, 0x0004007cu,
    0x0000000au, 0x0000005fu, 0x0000004bu, 0x00050082u, 0x0000000au, 0x00000060u, 0x0000005eu, 0x0000001du,
    0x00050082u, 0x0000000au, 0x00000061u, 0x0000005fu, 0x0000001du, 0x0008000cu, 0x0000000au, 0x00000062u,
    0x00000001u, 0x0000002du, 0x0000005cu, 0x0000001cu, 0x00000060u, 0x0008000cu, 0x0000000au, 0x00000063u,
    0x00000001u, 0x0000002du, 0x0000005du, 0x0000001cu, 0x00000061u, 0x0004007cu, 0x0000000au, 0x00000064u,
    0x00000045u, 0x0004007cu, 0x0000000au, 0x00000065u, 0x00000047u, 0x00050080u, 0x0000000au, 0x00000066u,
    0x00000064u, 0x00000062u, 0x00050080u, 0x0000000au, 0x00000067u, 0x00000065u, 0x00000063u, 0x00050050u,
    0x0000000du, 0x00000068u, 0x00000066u, 0x00000067u, 0x0004003du, 0x00000015u, 0x00000069u, 0x00000004u,
    0x0007005fu, 0x00000010u, 0x0000006au, 0x00000069u, 0x00000068u, 0x00000002u, 0x0000001cu, 0x0008004fu,
    0x0000000fu, 0x0000006bu, 0x0000006au, 0x0000006au, 0x00000000u, 0x00000001u, 0x00000002u, 0x0008000cu,
    0x0000000fu, 0x0000006cu, 0x00000001u, 0x0000002bu, 0x0000006bu, 0x00000030u, 0x00000031u, 0x00050051u,
    0x0000000bu, 0x0000006du, 0x0000006au, 0x00000003u, 0x0008000cu, 0x0000000bu, 0x0000006eu, 0x00000001u,
    0x0000002bu, 0x0000006du, 0x00000027u, 0x00000029u, 0x000500c7u, 0x00000009u, 0x0000006fu, 0x0000004fu,
    0x00000026u, 0x000500abu, 0x0000000cu, 0x00000070u, 0x0000006fu, 0x00000024u, 0x000600a9u, 0x0000000bu,
    0x00000071u, 0x00000070u, 0x00000029u, 0x0000006eu, 0x000500c7u, 0x00000009u, 0x00000072u, 0x0000004fu,
    0x00000025u, 0x000500abu, 0x0000000cu, 0x00000073u, 0x00000072u, 0x00000024u, 0x000300f7u, 0x00000074u,
    0x00000000u, 0x000400fau, 0x00000073u, 0x00000075u, 0x00000074u, 0x000200f8u, 0x00000075u, 0x0005008eu,
    0x0000000fu, 0x00000076u, 0x0000006cu, 0x0000002bu, 0x0007000cu, 0x0000000fu, 0x00000077u, 0x00000001u,
    0x00000028u, 0x0000006cu, 0x00000032u, 0x0007000cu, 0x0000000fu, 0x00000078u, 0x00000001u, 0x0000001au,
    0x00000077u, 0x00000034u, 0x0005008eu, 0x0000000fu, 0x00000079u, 0x00000078u, 0x0000002cu, 0x00050083u,
    0x0000000fu, 0x0000007au, 0x00000079u, 0x00000033u, 0x000500bcu, 0x00000011u, 0x0000007bu, 0x0000006cu,
    0x00000032u, 0x000600a9u, 0x0000000fu, 0x0000007cu, 0x0000007bu, 0x00000076u, 0x0000007au, 0x0008000cu,
    0x0000000fu, 0x0000007du, 0x00000001u, 0x0000002bu, 0x0000007cu, 0x00000030u, 0x00000031u, 0x000200f9u,
    0x00000074u, 0x000200f8u, 0x00000074u, 0x000700f5u, 0x0000000fu, 0x0000007eu, 0x0000006cu, 0x00000042u,
    0x0000007du, 0x00000075u, 0x000500bau, 0x0000000cu, 0x0000007fu, 0x0000004du, 0x00000027u, 0x000300f7u,
    0x00000080u, 0x00000000u, 0x000400fau, 0x0000007fu, 0x00000081u, 0x00000080u, 0x000200f8u, 0x00000081u,
    0x00050085u, 0x0000000bu, 0x00000082u, 0x00000056u, 0x00000028u, 0x00050085u, 0x0000000bu, 0x00000083u,
    0x00000057u, 0x00000028u, 0x0007000cu, 0x0000000bu, 0x00000084u, 0x00000001u, 0x00000025u, 0x00000082u,
    0x00000083u, 0x0007000cu, 0x0000000bu, 0x00000085u, 0x00000001u, 0x00000025u, 0x0000004du, 0x00000084u,
    0x00050083u, 0x0000000bu, 0x00000086u, 0x00000052u, 0x00000082u, 0x00050083u, 0x0000000bu, 0x00000087u,
    0x00000053u, 0x00000083u, 0x0006000cu, 0x0000000bu, 0x00000088u, 0x00000001u, 0x00000004u, 0x00000086u,
    0x0006000cu, 0x0000000bu, 0x00000089u, 0x00000001u, 0x00000004u, 0x00000087u, 0x00050083u, 0x0000000bu,
    0x0000008au, 0x00000082u, 0x00000085u, 0x00050083u, 0x0000000bu, 0x0000008bu, 0x00000083u, 0x00000085u,
    0x00050083u, 0x0000000bu, 0x0000008cu, 0x00000088u, 0x0000008au, 0x00050083u, 0x0000000bu, 0x0000008du,
    0x00000089u, 0x0000008bu, 0x00050050u, 0x0000000eu, 0x0000008eu, 0x0000008cu, 0x0000008du, 0x0007000cu,
    0x0000000eu, 0x0000008fu, 0x00000001u, 0x00000028u, 0x0000008eu, 0x0000002fu, 0x0006000cu, 0x0000000bu,
    0x00000090u, 0x00000001u, 0x00000042u, 0x0000008fu, 0x0007000cu, 0x0000000bu, 0x00000091u, 0x00000001u,
    0x00000028u, 0x0000008cu, 0x0000008du, 0x0007000cu, 0x0000000bu, 0x00000092u, 0x00000001u, 0x00000025u,
    0x00000091u, 0x00000027u, 0x00050081u, 0x0000000bu, 0x00000093u, 0x00000090u, 0x00000092u, 0x00050083u,
    0x0000000bu, 0x00000094u, 0x00000093u, 0x00000085u, 0x00050083u, 0x0000000bu, 0x00000095u, 0x00000028u,
    0x00000094u, 0x0008000cu, 0x0000000bu, 0x00000096u, 0x00000001u, 0x0000002bu, 0x00000095u, 0x00000027u,
    0x00000029u, 0x000200f9u, 0x00000080u, 0x000200f8u, 0x00000080u, 0x000700f5u, 0x0000000bu, 0x00000097u,
    0x00000029u, 0x00000074u, 0x00000096u, 0x00000081u, 0x0005008eu, 0x0000000fu, 0x00000098u, 0x0000007eu,
    0x00000097u, 0x00050085u, 0x0000000bu, 0x00000099u, 0x00000071u, 0x00000097u, 0x00050051u, 0x0000000bu,
    0x0000009au, 0x00000098u, 0x00000000u, 0x00050051u, 0x0000000bu, 0x0000009bu, 0x00000098u, 0x00000001u,
    0x00050051u, 0x0000000bu, 0x0000009cu, 0x00000098u, 0x00000002u, 0x00070050u, 0x00000010u, 0x0000009du,
    0x0000009au, 0x0000009bu, 0x0000009cu, 0x00000099u, 0x0004007cu, 0x0000000au, 0x0000009eu, 0x00000038u,
    0x0004007cu, 0x0000000au, 0x0000009fu, 0x0000003au, 0x00050050u, 0x0000000du, 0x000000a0u, 0x0000009eu,
    0x0000009fu, 0x0004003du, 0x00000016u, 0x000000a1u, 0x00000005u, 0x00040063u, 0x000000a1u, 0x000000a0u,
    0x0000009du, 0x000100fdu, 0x00010038u,
};

static const uint32_t k_coh_rounded_rgba8_spv[] = {
    0x07230203u, 0x00010300u, 0x00070000u, 0x000000a2u, 0x00000000u, 0x00020011u, 0x00000001u, 0x0006000bu,
    0x00000001u, 0x4c534c47u, 0x6474732eu, 0x3035342eu, 0x00000000u, 0x0003000eu, 0x00000000u, 0x00000001u,
    0x0006000fu, 0x00000005u, 0x00000002u, 0x6e69616du, 0x00000000u, 0x00000003u, 0x00060010u, 0x00000002u,
    0x00000011u, 0x00000010u, 0x00000008u, 0x00000001u, 0x00040047u, 0x00000003u, 0x0000000bu, 0x0000001cu,
    0x00040047u, 0x00000004u, 0x00000022u, 0x00000000u, 0x00040047u, 0x00000004u, 0x00000021u, 0x00000000u,
    0x00040047u, 0x00000005u, 0x00000022u, 0x00000000u, 0x00040047u, 0x00000005u, 0x00000021u, 0x00000001u,
    0x00030047u, 0x00000005u, 0x00000019u, 0x00050048u, 0x00000006u, 0x00000000u, 0x00000023u, 0x00000000u,
    0x00050048u, 0x00000006u, 0x00000001u, 0x00000023u, 0x00000004u, 0x00050048u, 0x00000006u, 0x00000002u,
    0x00000023u, 0x00000008u, 0x00050048u, 0x00000006u, 0x00000003u, 0x00000023u, 0x0000000cu, 0x00050048u,
    0x00000006u, 0x00000004u, 0x00000023u, 0x00000010u, 0x00050048u, 0x00000006u, 0x00000005u, 0x00000023u,
    0x00000014u, 0x00050048u, 0x00000006u, 0x00000006u, 0x00000023u, 0x00000018u, 0x00050048u, 0x00000006u,
    0x00000007u, 0x00000023u, 0x0000001cu, 0x00030047u, 0x00000006u, 0x00000002u, 0x00020013u, 0x00000007u,
    0x00030021u, 0x00000008u, 0x00000007u, 0x00040015u, 0x00000009u, 0x00000020u, 0x00000000u, 0x00040015u,
    0x0000000au, 0x00000020u, 0x00000001u, 0x00030016u, 0x0000000bu, 0x00000020u, 0x00020014u, 0x0000000cu,
    0x00040017u, 0x0000000du, 0x0000000au, 0x00000002u, 0x00040017u, 0x0000000eu, 0x0000000bu, 0x00000002u,
    0x00040017u, 0x0000000fu, 0x0000000bu, 0x00000003u, 0x00040017u, 0x00000010u, 0x0000000bu, 0x00000004u,
    0x00040017u, 0x00000011u, 0x0000000cu, 0x00000003u, 0x00040017u, 0x00000012u, 0x00000009u, 0x00000003u,
    0x00040020u, 0x00000013u, 0x00000001u, 0x00000012u, 0x00040020u, 0x00000014u, 0x00000001u, 0x00000009u,
    0x00090019u, 0x00000015u, 0x0000000bu, 0x00000001u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000001u,
    0x00000000u, 0x00090019u, 0x00000016u, 0x0000000bu, 0x00000001u, 0x00000000u, 0x00000000u, 0x00000000u,
    0x00000002u, 0x00000004u, 0x00040020u, 0x00000017u, 0x00000000u, 0x00000015u, 0x00040020u, 0x00000018u,
    0x00000000u, 0x00000016u, 0x000a001eu, 0x00000006u, 0x00000009u, 0x00000009u, 0x00000009u, 0x00000009u,
    0x00000009u, 0x00000009u, 0x0000000bu, 0x00000009u, 0x00040020u, 0x00000019u, 0x00000009u, 0x00000006u,
    0x00040020u, 0x0000001au, 0x00000009u, 0x00000009u, 0x00040020u, 0x0000001bu, 0x00000009u, 0x0000000bu,
    0x0004002bu, 0x0000000au, 0x0000001cu, 0x00000000u, 0x0004002bu, 0x0000000au, 0x0000001du, 0x00000001u,
    0x0004002bu, 0x0000000au, 0x0000001eu, 0x00000002u, 0x0004002bu, 0x0000000au, 0x0000001fu, 0x00000003u,
    0x0004002bu, 0x0000000au, 0x00000020u, 0x00000004u, 0x0004002bu, 0x0000000au, 0x00000021u, 0x00000005u,
    0x0004002bu, 0x0000000au, 0x00000022u, 0x00000006u, 0x0004002bu, 0x0000000au, 0x00000023u, 0x00000007u,
    0x0004002bu, 0x00000009u, 0x00000024u, 0x00000000u, 0x0004002bu, 0x00000009u, 0x00000025u, 0x00000001u,
    0x0004002bu, 0x00000009u, 0x00000026u, 0x00000002u, 0x0004002bu, 0x0000000bu, 0x00000027u, 0x00000000u,
    0x0004002bu, 0x0000000bu, 0x00000028u, 0x3f000000u, 0x0004002bu, 0x0000000bu, 0x00000029u, 0x3f800000u,
    0x0004002bu, 0x0000000bu, 0x0000002au, 0x3b4d2e1cu, 0x0004002bu, 0x0000000bu, 0x0000002bu, 0x414eb852u,
    0x0004002bu, 0x0000000bu, 0x0000002cu, 0x3f870a3du, 0x0004002bu, 0x0000000bu, 0x0000002du, 0x3d6147aeu,
    0x0004002bu, 0x0000000bu, 0x0000002eu, 0x3ed55555u, 0x0005002cu, 0x0000000eu, 0x0000002fu, 0x00000027u,
    0x00000027u, 0x0006002cu, 0x0000000fu, 0x00000030u, 0x00000027u, 0x00000027u, 0x00000027u, 0x0006002cu,
    0x0000000fu, 0x00000031u, 0x00000029u, 0x00000029u, 0x00000029u, 0x0006002cu, 0x0000000fu, 0x00000032u,
    0x0000002au, 0x0000002au, 0x0000002au, 0x0006002cu, 0x0000000fu, 0x00000033u, 0x0000002du, 0x0000002du,
    0x0000002du, 0x0006002cu, 0x0000000fu, 0x00000034u, 0x0000002eu, 0x0000002eu, 0x0000002eu, 0x0004003bu,
    0x00000013u, 0x00000003u, 0x00000001u, 0x0004003bu, 0x00000017u, 0x00000004u, 0x00000000u, 0x0004003bu,
    0x00000018u, 0x00000005u, 0x00000000u, 0x0004003bu, 0x00000019u, 0x00000035u, 0x00000009u, 0x00050036u,
    0x00000007u, 0x00000002u, 0x00000000u, 0x00000008u, 0x000200f8u, 0x00000036u, 0x00050041u, 0x00000014u,
    0x00000037u, 0x00000003u, 0x00000024u, 0x0004003du, 0x00000009u, 0x00000038u, 0x00000037u, 0x00050041u,
    0x00000014u, 0x00000039u, 0x00000003u, 0x00000025u, 0x0004003du, 0x00000009u, 0x0000003au, 0x00000039u,
    0x00050041u, 0x0000001au, 0x0000003bu, 0x00000035u, 0x00000020u, 0x0004003du, 0x00000009u, 0x0000003cu,
    0x0000003bu, 0x00050041u, 0x0000001au, 0x0000003du, 0x00000035u, 0x00000021u, 0x0004003du, 0x00000009u,
    0x0000003eu, 0x0000003du, 0x000500aeu, 0x0000000cu, 0x0000003fu, 0x00000038u, 0x0000003cu, 0x000500aeu,
    0x0000000cu, 0x00000040u, 0x0000003au, 0x0000003eu, 0x000500a6u, 0x0000000cu, 0x00000041u, 0x0000003fu,
    0x00000040u, 0x000300f7u, 0x00000042u, 0x00000000u, 0x000400fau, 0x00000041u, 0x00000043u, 0x00000042u,
    0x000200f8u, 0x00000043u, 0x000100fdu, 0x000200f8u, 0x00000042u, 0x00050041u, 0x0000001au, 0x00000044u,
    0x00000035u, 0x0000001cu, 0x0004003du, 0x00000009u, 0x00000045u, 0x00000044u, 0x00050041u, 0x0000001au,
    0x00000046u, 0x00000035u, 0x0000001du, 0x0004003du, 0x00000009u, 0x00000047u, 0x00000046u, 0x00050041u,
    0x0000001au, 0x00000048u, 0x00000035u, 0x0000001eu, 0x0004003du, 0x00000009u, 0x00000049u, 0x00000048u,
    0x00050041u, 0x0000001au, 0x0000004au, 0x00000035u, 0x0000001fu, 0x0004003du, 0x00000009u, 0x0000004bu,
    0x0000004au, 0x00050041u, 0x0000001bu, 0x0000004cu, 0x00000035u, 0x00000022u, 0x0004003du, 0x0000000bu,
    0x0000004du, 0x0000004cu, 0x00050041u, 0x0000001au, 0x0000004eu, 0x00000035u, 0x00000023u, 0x0004003du,
    0x00000009u, 0x0000004fu, 0x0000004eu, 0x00040070u, 0x0000000bu, 0x00000050u, 0x00000038u, 0x00040070u,
    0x0000000bu, 0x00000051u, 0x0000003au, 0x00050081u, 0x0000000bu, 0x00000052u, 0x00000050u, 0x00000028u,
    0x00050081u, 0x0000000bu, 0x00000053u, 0x00000051u, 0x00000028u, 0x00040070u, 0x0000000bu, 0x00000054u,
    0x00000049u, 0x00040070u, 0x0000000bu, 0x00000055u, 0x0000004bu, 0x00040070u, 0x0000000bu, 0x00000056u,
    0x0000003cu, 0x00040070u, 0x0000000bu, 0x00000057u, 0x0000003eu, 0x00050085u, 0x0000000bu, 0x00000058u,
    0x00000052u, 0x00000054u, 0x00050088u, 0x0000000bu, 0x00000059u, 0x00000058u, 0x00000056u, 0x00050085u,
    0x0000000bu, 0x0000005au, 0x00000053u, 0x00000055u, 0x00050088u, 0x0000000bu, 0x0000005bu, 0x0000005au,
    0x00000057u, 0x0004006eu, 0x0000000au, 0x0000005cu, 0x00000059u, 0x0004006eu, 0x0000000au, 0x0000005du,
    0x0000005bu, 0x0004007cu, 0x0000000au, 0x0000005eu, 0x00000049u, 0x0004007cu, 0x0000000au, 0x0000005fu,
    0x0000004bu, 0x00050082u, 0x0000000au, 0x00000060u, 0x0000005eu, 0x0000001du, 0x00050082u, 0x0000000au,
    0x00000061u, 0x0000005fu, 0x0000001du, 0x0008000cu, 0x0000000au, 0x00000062u, 0x00000001u, 0x0000002du,
    0x0000005cu, 0x0000001cu, 0x00000060u, 0x0008000cu, 0x0000000au, 0x00000063u, 0x00000001u, 0x0000002du,
    0x0000005du, 0x0000001cu, 0x00000061u, 0x0004007cu, 0x0000000au, 0x00000064u, 0x00000045u, 0x0004007cu,
    0x0000000au, 0x00000065u, 0x00000047u, 0x00050080u, 0x0000000au, 0x00000066u, 0x00000064u, 0x00000062u,
    0x00050080u, 0x0000000au, 0x00000067u, 0x00000065u, 0x00000063u, 0x00050050u, 0x0000000du, 0x00000068u,
    0x00000066u, 0x00000067u, 0x0004003du, 0x00000015u, 0x00000069u, 0x00000004u, 0x0007005fu, 0x00000010u,
    0x0000006au, 0x00000069u, 0x00000068u, 0x00000002u, 0x0000001cu, 0x0008004fu, 0x0000000fu, 0x0000006bu,
    0x0000006au, 0x0000006au, 0x00000000u, 0x00000001u, 0x00000002u, 0x0008000cu, 0x0000000fu, 0x0000006cu,
    0x00000001u, 0x0000002bu, 0x0000006bu, 0x00000030u, 0x00000031u, 0x00050051u, 0x0000000bu, 0x0000006du,
    0x0000006au, 0x00000003u, 0x0008000cu, 0x0000000bu, 0x0000006eu, 0x00000001u, 0x0000002bu, 0x0000006du,
    0x00000027u, 0x00000029u, 0x000500c7u, 0x00000009u, 0x0000006fu, 0x0000004fu, 0x00000026u, 0x000500abu,
    0x0000000cu, 0x00000070u, 0x0000006fu, 0x00000024u, 0x000600a9u, 0x0000000bu, 0x00000071u, 0x00000070u,
    0x00000029u, 0x0000006eu, 0x000500c7u, 0x00000009u, 0x00000072u, 0x0000004fu, 0x00000025u, 0x000500abu,
    0x0000000cu, 0x00000073u, 0x00000072u, 0x00000024u, 0x000300f7u, 0x00000074u, 0x00000000u, 0x000400fau,
    0x00000073u, 0x00000075u, 0x00000074u, 0x000200f8u, 0x00000075u, 0x0005008eu, 0x0000000fu, 0x00000076u,
    0x0000006cu, 0x0000002bu, 0x0007000cu, 0x0000000fu, 0x00000077u, 0x00000001u, 0x00000028u, 0x0000006cu,
    0x00000032u, 0x0007000cu, 0x0000000fu, 0x00000078u, 0x00000001u, 0x0000001au, 0x00000077u, 0x00000034u,
    0x0005008eu, 0x0000000fu, 0x00000079u, 0x00000078u, 0x0000002cu, 0x00050083u, 0x0000000fu, 0x0000007au,
    0x00000079u, 0x00000033u, 0x000500bcu, 0x00000011u, 0x0000007bu, 0x0000006cu, 0x00000032u, 0x000600a9u,
    0x0000000fu, 0x0000007cu, 0x0000007bu, 0x00000076u, 0x0000007au, 0x0008000cu, 0x0000000fu, 0x0000007du,
    0x00000001u, 0x0000002bu, 0x0000007cu, 0x00000030u, 0x00000031u, 0x000200f9u, 0x00000074u, 0x000200f8u,
    0x00000074u, 0x000700f5u, 0x0000000fu, 0x0000007eu, 0x0000006cu, 0x00000042u, 0x0000007du, 0x00000075u,
    0x000500bau, 0x0000000cu, 0x0000007fu, 0x0000004du, 0x00000027u, 0x000300f7u, 0x00000080u, 0x00000000u,
    0x000400fau, 0x0000007fu, 0x00000081u, 0x00000080u, 0x000200f8u, 0x00000081u, 0x00050085u, 0x0000000bu,
    0x00000082u, 0x00000056u, 0x00000028u, 0x00050085u, 0x0000000bu, 0x00000083u, 0x00000057u, 0x00000028u,
    0x0007000cu, 0x0000000bu, 0x00000084u, 0x00000001u, 0x00000025u, 0x00000082u, 0x00000083u, 0x0007000cu,
    0x0000000bu, 0x00000085u, 0x00000001u, 0x00000025u, 0x0000004du, 0x00000084u, 0x00050083u, 0x0000000bu,
    0x00000086u, 0x00000052u, 0x00000082u, 0x00050083u, 0x0000000bu, 0x00000087u, 0x00000053u, 0x00000083u,
    0x0006000cu, 0x0000000bu, 0x00000088u, 0x00000001u, 0x00000004u, 0x00000086u, 0x0006000cu, 0x0000000bu,
    0x00000089u, 0x00000001u, 0x00000004u, 0x00000087u, 0x00050083u, 0x0000000bu, 0x0000008au, 0x00000082u,
    0x00000085u, 0x00050083u, 0x0000000bu, 0x0000008bu, 0x00000083u, 0x00000085u, 0x00050083u, 0x0000000bu,
    0x0000008cu, 0x00000088u, 0x0000008au, 0x00050083u, 0x0000000bu, 0x0000008du, 0x00000089u, 0x0000008bu,
    0x00050050u, 0x0000000eu, 0x0000008eu, 0x0000008cu, 0x0000008du, 0x0007000cu, 0x0000000eu, 0x0000008fu,
    0x00000001u, 0x00000028u, 0x0000008eu, 0x0000002fu, 0x0006000cu, 0x0000000bu, 0x00000090u, 0x00000001u,
    0x00000042u, 0x0000008fu, 0x0007000cu, 0x0000000bu, 0x00000091u, 0x00000001u, 0x00000028u, 0x0000008cu,
    0x0000008du, 0x0007000cu, 0x0000000bu, 0x00000092u, 0x00000001u, 0x00000025u, 0x00000091u, 0x00000027u,
    0x00050081u, 0x0000000bu, 0x00000093u, 0x00000090u, 0x00000092u, 0x00050083u, 0x0000000bu, 0x00000094u,
    0x00000093u, 0x00000085u, 0x00050083u, 0x0000000bu, 0x00000095u, 0x00000028u, 0x00000094u, 0x0008000cu,
    0x0000000bu, 0x00000096u, 0x00000001u, 0x0000002bu, 0x00000095u, 0x00000027u, 0x00000029u, 0x000200f9u,
    0x00000080u, 0x000200f8u, 0x00000080u, 0x000700f5u, 0x0000000bu, 0x00000097u, 0x00000029u, 0x00000074u,
    0x00000096u, 0x00000081u, 0x0005008eu, 0x0000000fu, 0x00000098u, 0x0000007eu, 0x00000097u, 0x00050085u,
    0x0000000bu, 0x00000099u, 0x00000071u, 0x00000097u, 0x00050051u, 0x0000000bu, 0x0000009au, 0x00000098u,
    0x00000000u, 0x00050051u, 0x0000000bu, 0x0000009bu, 0x00000098u, 0x00000001u, 0x00050051u, 0x0000000bu,
    0x0000009cu, 0x00000098u, 0x00000002u, 0x00070050u, 0x00000010u, 0x0000009du, 0x0000009au, 0x0000009bu,
    0x0000009cu, 0x00000099u, 0x0004007cu, 0x0000000au, 0x0000009eu, 0x00000038u, 0x0004007cu, 0x0000000au,
    0x0000009fu, 0x0000003au, 0x00050050u, 0x0000000du, 0x000000a0u, 0x0000009eu, 0x0000009fu, 0x0004003du,
    0x00000016u, 0x000000a1u, 0x00000005u, 0x00040063u, 0x000000a1u, 0x000000a0u, 0x0000009du, 0x000100fdu,
    0x00010038u,
};

static volatile sig_atomic_t g_coh_stop_requested = 0;
static int g_coh_sig_pipe[2] = {-1, -1};

static void coh_sig_handler(int signo) {
  (void)signo;
  int saved_errno = errno;
  g_coh_stop_requested = 1;
  int wfd = g_coh_sig_pipe[1];
  if (wfd >= 0) {
    uint8_t byte = 1u;
    ssize_t r = write(wfd, &byte, 1u);
    (void)r;
  }
  errno = saved_errno;
}

bool kido_vk_seamless_stop_requested(void) {
  return g_coh_stop_requested != 0;
}

static void coh_dst_destroy_cb(void *user_data, void *ctx) {
  worker_t *w = (worker_t *)ctx;
  kido_vk_coh_dst_t *dst = (kido_vk_coh_dst_t *)user_data;
  if (!dst) return;
  if (w && w->device && !w->seamless.device_lost && !w->seamless.quarantine_vk) {
    if (dst->storage_view != VK_NULL_HANDLE) {
      vkDestroyImageView(w->device, dst->storage_view, NULL);
    }
    if (dst->image != VK_NULL_HANDLE) {
      vkDestroyImage(w->device, dst->image, NULL);
    }
    if (dst->memory != VK_NULL_HANDLE) {
      vkFreeMemory(w->device, dst->memory, NULL);
    }
  }
  free(dst);
}

static kido_vk_coh_src_view_t *coh_src_view_create(worker_t *w,
                                                   vk_image_backing_t *bk,
                                                   uint32_t mip,
                                                   uint32_t layer) {
  if (!w || !w->device || !bk || bk->image == VK_NULL_HANDLE) return NULL;
  if ((bk->vk_usage & VK_IMAGE_USAGE_SAMPLED_BIT) == 0u) return NULL;
  VkImageViewUsageCreateInfo usage_ci = {
      .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_USAGE_CREATE_INFO,
      .usage = VK_IMAGE_USAGE_SAMPLED_BIT,
  };
  VkImageViewCreateInfo ivci = {
      .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
      .pNext = &usage_ci,
      .image = bk->image,
      .viewType = VK_IMAGE_VIEW_TYPE_2D,
      .format = bk->vk_format,
      .components = {
          .r = VK_COMPONENT_SWIZZLE_IDENTITY,
          .g = VK_COMPONENT_SWIZZLE_IDENTITY,
          .b = VK_COMPONENT_SWIZZLE_IDENTITY,
          .a = VK_COMPONENT_SWIZZLE_IDENTITY,
      },
      .subresourceRange = {
          .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
          .baseMipLevel = mip,
          .levelCount = 1u,
          .baseArrayLayer = layer,
          .layerCount = 1u,
      },
  };
  VkImageView view = VK_NULL_HANDLE;
  if (vkCreateImageView(w->device, &ivci, NULL, &view) != VK_SUCCESS || view == VK_NULL_HANDLE) {
    return NULL;
  }
  kido_vk_coh_src_view_t *sv = (kido_vk_coh_src_view_t *)calloc(1u, sizeof(*sv));
  if (!sv) {
    vkDestroyImageView(w->device, view, NULL);
    return NULL;
  }
  sv->view = view;
  sv->backing = bk;
  sv->mip = mip;
  sv->layer = layer;
  sv->ref_count = 1u;
  return sv;
}

static bool coh_snapshot_display_backing(worker_t *w);

static void coh_src_view_release(worker_t *w, kido_vk_coh_src_view_t *sv) {
  if (!sv) return;
  if (sv->ref_count > 1u) {
    sv->ref_count--;
    return;
  }
  sv->ref_count = 0u;
  if (w && w->device && !w->seamless.device_lost && !w->seamless.quarantine_vk &&
      sv->view != VK_NULL_HANDLE) {
    vkDestroyImageView(w->device, sv->view, NULL);
  }
  free(sv);
}

void kido_vk_seamless_clear_display_present(worker_t *w) {
  if (!w) return;
  kido_vk_seamless_t *coh = &w->seamless;
  if (coh->display_backing) {
    if (!coh->device_lost && !coh->quarantine_vk) {
      backing_release(w, (vk_image_backing_t *)coh->display_backing);
    }
    coh->display_backing = NULL;
  }
  coh->display_snap_active = -1;
  coh->display_snap_pending = false;
  coh->display_mip = 0u;
  coh->display_layer = 0u;
  coh->display_width = 0u;
  coh->display_height = 0u;
}

void kido_vk_seamless_record_display_present(worker_t *w, const vk_texture_t *tx) {
  if (!w || !w->seamless.enabled || w->seamless.device_lost || w->seamless.quarantine_vk ||
      !tx || !tx->active || !tx->backing) {
    return;
  }
  vk_image_backing_t *bk = tx->backing;
  if (bk->image == VK_NULL_HANDLE || bk->img_type != VK_IMAGE_TYPE_2D ||
      bk->sample_count != 1u || bk->aspect_mask != VK_IMAGE_ASPECT_COLOR_BIT) {
    return;
  }
  /* Reject swizzled, format-reinterpreted, or non-color-normalized display views. */
  if (!kido_vk_swizzle_is_identity(tx->user_swizzle) || tx->a8_over_r8_view ||
      tx->pixfmt.is_a8_swizzle || tx->pixfmt.vk_format != bk->vk_format ||
      (tx->mtl_pixel_format != 0u && tx->mtl_pixel_format != bk->pixfmt.mtl_format) ||
      bk->pixfmt.is_depth || bk->pixfmt.is_stencil || bk->pixfmt.is_compressed ||
      bk->pixfmt.is_ycbcr_2p || bk->pixfmt.is_uint || bk->pixfmt.is_sint) {
    return;
  }
  if (tx->base_level >= bk->mip_levels || tx->base_level >= 16u ||
      tx->base_slice >= bk->array_layers || tx->width == 0u || tx->height == 0u) {
    return;
  }
  kido_vk_seamless_t *coh = &w->seamless;
  if (coh->display_backing != bk || coh->display_mip != tx->base_level ||
      coh->display_layer != tx->base_slice) {
    if (bk != (vk_image_backing_t *)coh->display_backing) {
      if (bk->ref_count == UINT32_MAX) return;
      bk->ref_count++;
    }
    if (coh->display_backing && coh->display_backing != bk) {
      if (!coh->device_lost && !coh->quarantine_vk) {
        backing_release(w, (vk_image_backing_t *)coh->display_backing);
      }
    }
    coh->display_backing = bk;
    coh->display_mip = tx->base_level;
    coh->display_layer = tx->base_slice;
  }
  coh->display_width = tx->width;
  coh->display_height = tx->height;

  /* Freeze-protect published pixels via immutable GPU snapshot strictly while clients are attached. */
  if (coh->client_count > 0u) {
    if (!coh_snapshot_display_backing(w)) {
      /* Preserve any prior immutable snapshot; retry in service_nonblock once GPU/CBs drain. */
      coh->display_snap_pending = true;
      return;
    }
  }
  coh->display_snap_pending = false;
  coh->display_present_seq++;
  if (coh->display_present_seq == 0u) coh->display_present_seq = 1u;
}

static bool coh_probe_storage_importable(worker_t *w,
                                         const VkPhysicalDeviceImageFormatInfo2 *base_ifi,
                                         uint32_t *out_max_w,
                                         uint32_t *out_max_h) {
  VkPhysicalDeviceImageFormatInfo2 sifi = *base_ifi;
  sifi.usage = VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_STORAGE_BIT;
  VkExternalImageFormatProperties seifp;
  memset(&seifp, 0, sizeof(seifp));
  seifp.sType = VK_STRUCTURE_TYPE_EXTERNAL_IMAGE_FORMAT_PROPERTIES;
  VkImageFormatProperties2 sifp2;
  memset(&sifp2, 0, sizeof(sifp2));
  sifp2.sType = VK_STRUCTURE_TYPE_IMAGE_FORMAT_PROPERTIES_2;
  sifp2.pNext = &seifp;
  if (vkGetPhysicalDeviceImageFormatProperties2(w->phys_dev, &sifi, &sifp2) != VK_SUCCESS ||
      (seifp.externalMemoryProperties.externalMemoryFeatures &
       VK_EXTERNAL_MEMORY_FEATURE_IMPORTABLE_BIT) == 0u) {
    return false;
  }
  *out_max_w = sifp2.imageFormatProperties.maxExtent.width;
  *out_max_h = sifp2.imageFormatProperties.maxExtent.height;
  return true;
}

static void coh_query_modifiers(worker_t *w, kido_vk_seamless_t *coh) {
  bool has_ff2 = (w->props.apiVersion >= VK_API_VERSION_1_3);
  if (!w->has_drm_mod_ext) {
    VkFormatFeatureFlags2 lin_feats = 0ULL;
    if (has_ff2) {
      VkFormatProperties3 fp3;
      memset(&fp3, 0, sizeof(fp3));
      fp3.sType = VK_STRUCTURE_TYPE_FORMAT_PROPERTIES_3;
      VkFormatProperties2 fp2;
      memset(&fp2, 0, sizeof(fp2));
      fp2.sType = VK_STRUCTURE_TYPE_FORMAT_PROPERTIES_2;
      fp2.pNext = &fp3;
      vkGetPhysicalDeviceFormatProperties2(w->phys_dev, VK_FORMAT_B8G8R8A8_UNORM, &fp2);
      lin_feats = fp3.linearTilingFeatures;
    } else {
      VkFormatProperties fp;
      memset(&fp, 0, sizeof(fp));
      vkGetPhysicalDeviceFormatProperties(w->phys_dev, VK_FORMAT_B8G8R8A8_UNORM, &fp);
      lin_feats = (VkFormatFeatureFlags2)fp.linearTilingFeatures;
    }
    if ((lin_feats & VK_FORMAT_FEATURE_2_TRANSFER_DST_BIT) == 0ULL) {
      return;
    }
    VkPhysicalDeviceExternalImageFormatInfo ext_info = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO,
        .handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT,
    };
    VkPhysicalDeviceImageFormatInfo2 ifi = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_FORMAT_INFO_2,
        .pNext = &ext_info,
        .format = VK_FORMAT_B8G8R8A8_UNORM,
        .type = VK_IMAGE_TYPE_2D,
        .tiling = VK_IMAGE_TILING_LINEAR,
        .usage = VK_IMAGE_USAGE_TRANSFER_DST_BIT,
    };
    VkExternalImageFormatProperties eifp;
    memset(&eifp, 0, sizeof(eifp));
    eifp.sType = VK_STRUCTURE_TYPE_EXTERNAL_IMAGE_FORMAT_PROPERTIES;
    VkImageFormatProperties2 ifp2;
    memset(&ifp2, 0, sizeof(ifp2));
    ifp2.sType = VK_STRUCTURE_TYPE_IMAGE_FORMAT_PROPERTIES_2;
    ifp2.pNext = &eifp;
    if (vkGetPhysicalDeviceImageFormatProperties2(w->phys_dev, &ifi, &ifp2) != VK_SUCCESS) {
      return;
    }
    if ((eifp.externalMemoryProperties.externalMemoryFeatures &
         VK_EXTERNAL_MEMORY_FEATURE_IMPORTABLE_BIT) == 0u) {
      return;
    }
    coh->linear_fallback_importable = true;
    coh->linear_fallback_blit_dst = (lin_feats & VK_FORMAT_FEATURE_2_BLIT_DST_BIT) != 0ULL;
    coh->linear_fallback_max_w = ifp2.imageFormatProperties.maxExtent.width;
    coh->linear_fallback_max_h = ifp2.imageFormatProperties.maxExtent.height;
    VkFormatFeatureFlags2 need_storage =
        has_ff2 ? (VK_FORMAT_FEATURE_2_STORAGE_IMAGE_BIT |
                   VK_FORMAT_FEATURE_2_STORAGE_WRITE_WITHOUT_FORMAT_BIT)
                : VK_FORMAT_FEATURE_2_STORAGE_IMAGE_BIT;
    if ((lin_feats & need_storage) == need_storage) {
      coh->linear_fallback_storage_dst = coh_probe_storage_importable(
          w, &ifi, &coh->linear_fallback_storage_max_w, &coh->linear_fallback_storage_max_h);
    }
    return;
  }

  uint32_t prop_count = 0u;
  VkDrmFormatModifierPropertiesEXT *props1 = NULL;
  VkDrmFormatModifierProperties2EXT *props2 = NULL;
  bool use_mod_list2 = has_ff2;

  VkFormatProperties2 fp2;
  memset(&fp2, 0, sizeof(fp2));
  fp2.sType = VK_STRUCTURE_TYPE_FORMAT_PROPERTIES_2;

  VkDrmFormatModifierPropertiesList2EXT mod_list2;
  memset(&mod_list2, 0, sizeof(mod_list2));
  mod_list2.sType = VK_STRUCTURE_TYPE_DRM_FORMAT_MODIFIER_PROPERTIES_LIST_2_EXT;
  VkDrmFormatModifierPropertiesListEXT mod_list1;
  memset(&mod_list1, 0, sizeof(mod_list1));
  mod_list1.sType = VK_STRUCTURE_TYPE_DRM_FORMAT_MODIFIER_PROPERTIES_LIST_EXT;

  if (use_mod_list2) {
    fp2.pNext = &mod_list2;
    vkGetPhysicalDeviceFormatProperties2(w->phys_dev, VK_FORMAT_B8G8R8A8_UNORM, &fp2);
    prop_count = mod_list2.drmFormatModifierCount;
  } else {
    fp2.pNext = &mod_list1;
    vkGetPhysicalDeviceFormatProperties2(w->phys_dev, VK_FORMAT_B8G8R8A8_UNORM, &fp2);
    prop_count = mod_list1.drmFormatModifierCount;
  }
  if (prop_count == 0u) return;
  if (prop_count > KIDO_SEAMLESS_MAX_MODS_QUERY) prop_count = KIDO_SEAMLESS_MAX_MODS_QUERY;

  if (use_mod_list2) {
    props2 = (VkDrmFormatModifierProperties2EXT *)calloc(prop_count, sizeof(*props2));
    if (!props2) return;
    mod_list2.drmFormatModifierCount = prop_count;
    mod_list2.pDrmFormatModifierProperties = props2;
    vkGetPhysicalDeviceFormatProperties2(w->phys_dev, VK_FORMAT_B8G8R8A8_UNORM, &fp2);
    prop_count = mod_list2.drmFormatModifierCount;
  } else {
    props1 = (VkDrmFormatModifierPropertiesEXT *)calloc(prop_count, sizeof(*props1));
    if (!props1) return;
    mod_list1.drmFormatModifierCount = prop_count;
    mod_list1.pDrmFormatModifierProperties = props1;
    vkGetPhysicalDeviceFormatProperties2(w->phys_dev, VK_FORMAT_B8G8R8A8_UNORM, &fp2);
    prop_count = mod_list1.drmFormatModifierCount;
  }

  kido_vk_coh_mod_info_t *mods = (kido_vk_coh_mod_info_t *)calloc(prop_count, sizeof(*mods));
  if (!mods) {
    free(props1);
    free(props2);
    return;
  }

  VkFormatFeatureFlags2 need_storage =
      use_mod_list2 ? (VK_FORMAT_FEATURE_2_STORAGE_IMAGE_BIT |
                       VK_FORMAT_FEATURE_2_STORAGE_WRITE_WITHOUT_FORMAT_BIT)
                    : VK_FORMAT_FEATURE_2_STORAGE_IMAGE_BIT;

  size_t out_n = 0u;
  for (uint32_t i = 0u; i < prop_count; i++) {
    uint64_t mod_val = 0ULL;
    uint32_t plane_count = 0u;
    VkFormatFeatureFlags2 feats = 0ULL;
    if (use_mod_list2) {
      mod_val = props2[i].drmFormatModifier;
      plane_count = props2[i].drmFormatModifierPlaneCount;
      feats = props2[i].drmFormatModifierTilingFeatures;
    } else {
      mod_val = props1[i].drmFormatModifier;
      plane_count = props1[i].drmFormatModifierPlaneCount;
      feats = (VkFormatFeatureFlags2)props1[i].drmFormatModifierTilingFeatures;
    }
    if (plane_count != 1u || (feats & VK_FORMAT_FEATURE_2_TRANSFER_DST_BIT) == 0ULL ||
        mod_val == KIDO_SEAMLESS_DRM_MOD_INVALID) {
      continue;
    }

    VkPhysicalDeviceImageDrmFormatModifierInfoEXT mod_info = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_DRM_FORMAT_MODIFIER_INFO_EXT,
        .drmFormatModifier = mod_val,
        .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
    };
    VkPhysicalDeviceExternalImageFormatInfo ext_info = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO,
        .pNext = &mod_info,
        .handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT,
    };
    VkPhysicalDeviceImageFormatInfo2 ifi = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_FORMAT_INFO_2,
        .pNext = &ext_info,
        .format = VK_FORMAT_B8G8R8A8_UNORM,
        .type = VK_IMAGE_TYPE_2D,
        .tiling = VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT,
        .usage = VK_IMAGE_USAGE_TRANSFER_DST_BIT,
    };
    VkExternalImageFormatProperties eifp;
    memset(&eifp, 0, sizeof(eifp));
    eifp.sType = VK_STRUCTURE_TYPE_EXTERNAL_IMAGE_FORMAT_PROPERTIES;
    VkImageFormatProperties2 ifp2;
    memset(&ifp2, 0, sizeof(ifp2));
    ifp2.sType = VK_STRUCTURE_TYPE_IMAGE_FORMAT_PROPERTIES_2;
    ifp2.pNext = &eifp;
    if (vkGetPhysicalDeviceImageFormatProperties2(w->phys_dev, &ifi, &ifp2) != VK_SUCCESS ||
        (eifp.externalMemoryProperties.externalMemoryFeatures &
         VK_EXTERNAL_MEMORY_FEATURE_IMPORTABLE_BIT) == 0u) {
      continue;
    }

    mods[out_n].modifier = mod_val;
    mods[out_n].max_width = ifp2.imageFormatProperties.maxExtent.width;
    mods[out_n].max_height = ifp2.imageFormatProperties.maxExtent.height;
    mods[out_n].can_blit_dst = (feats & VK_FORMAT_FEATURE_2_BLIT_DST_BIT) != 0ULL;
    if ((feats & need_storage) == need_storage) {
      mods[out_n].can_storage_dst = coh_probe_storage_importable(
          w, &ifi, &mods[out_n].storage_max_width, &mods[out_n].storage_max_height);
    }
    mods[out_n].importable = true;
    out_n++;
  }

  free(props1);
  free(props2);
  coh->mods = mods;
  coh->mod_count = out_n;
}

static const kido_vk_coh_mod_info_t *coh_find_modifier(const kido_vk_seamless_t *coh,
                                                       uint64_t modifier) {
  if (!coh || !coh->mods) return NULL;
  for (size_t i = 0u; i < coh->mod_count; i++) {
    if (coh->mods[i].modifier == modifier && coh->mods[i].importable) {
      return &coh->mods[i];
    }
  }
  return NULL;
}

static bool coh_check_sync_fd_support(worker_t *w) {
  if (!w->has_ext_sem_fd || !w->pfn_get_sem_fd) return false;
  VkPhysicalDeviceExternalSemaphoreInfo esi = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_SEMAPHORE_INFO,
      .handleType = VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_SYNC_FD_BIT,
  };
  VkExternalSemaphoreProperties esp;
  memset(&esp, 0, sizeof(esp));
  esp.sType = VK_STRUCTURE_TYPE_EXTERNAL_SEMAPHORE_PROPERTIES;
  vkGetPhysicalDeviceExternalSemaphoreProperties(w->phys_dev, &esi, &esp);
  return (esp.externalSemaphoreFeatures & VK_EXTERNAL_SEMAPHORE_FEATURE_EXPORTABLE_BIT) != 0u;
}

static VkSemaphore coh_create_sync_sem(VkDevice device) {
  VkExportSemaphoreCreateInfo esci = {
      .sType = VK_STRUCTURE_TYPE_EXPORT_SEMAPHORE_CREATE_INFO,
      .handleTypes = VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_SYNC_FD_BIT,
  };
  VkSemaphoreCreateInfo sci = {
      .sType = VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO,
      .pNext = &esci,
  };
  VkSemaphore sem = VK_NULL_HANDLE;
  if (vkCreateSemaphore(device, &sci, NULL, &sem) != VK_SUCCESS) {
    return VK_NULL_HANDLE;
  }
  return sem;
}

static void coh_close_client_at(worker_t *w, size_t idx);

static void coh_finish_retired_slot(worker_t *w, kido_vk_coh_slot_t *slot) {
  kido_vk_seamless_t *coh = &w->seamless;

  if (slot->fence_submitted) {
    slot->fence_submitted = false;
    if (coh->inflight_count > 0u) coh->inflight_count--;
  }

  if (slot->pinned_src_view) {
    coh_src_view_release(w, slot->pinned_src_view);
    slot->pinned_src_view = NULL;
  }
  if (slot->pinned_src_backing) {
    backing_release(w, (vk_image_backing_t *)slot->pinned_src_backing);
    slot->pinned_src_backing = NULL;
  }
  if (slot->pinned_dst_item) {
    kido_vk_coh_cache_item_release(&coh->cache, slot->pinned_dst_item);
    slot->pinned_dst_item = NULL;
  }
  if (slot->pinned_display_snap_idx >= 0 && slot->pinned_display_snap_idx < 2) {
    kido_vk_coh_display_snap_t *snap = &coh->display_snaps[slot->pinned_display_snap_idx];
    if (snap->active_blit_refs > 0u) snap->active_blit_refs--;
    slot->pinned_display_snap_idx = -1;
  }
  slot->used_unorm_mid = false;
  slot->used_srgb_mid = false;
  slot->used_mask_mid = false;

  if (slot->sync_sem_needs_recreate && w->device && !coh->device_lost && !coh->quarantine_vk) {
    if (slot->sync_sem != VK_NULL_HANDLE) {
      vkDestroySemaphore(w->device, slot->sync_sem, NULL);
    }
    slot->sync_sem = coh->has_sync_fd ? coh_create_sync_sem(w->device) : VK_NULL_HANDLE;
    slot->sync_sem_needs_recreate = false;
  }

  if (slot->reply_pending) {
    uint64_t cid = slot->reply_client_id;
    kido_vk_coh_resp_t resp = slot->pending_resp;
    uint64_t elapsed_us = (monotonic_ns() - slot->submit_start_ns) / 1000ULL;
    if (elapsed_us > (uint64_t)UINT32_MAX) elapsed_us = (uint64_t)UINT32_MAX;
    resp.blit_us = (uint32_t)elapsed_us;

    slot->reply_pending = false;
    slot->reply_client_id = 0ULL;
    if (coh->deferred_reply_slots > 0u) coh->deferred_reply_slots--;

    for (size_t i = 0u; i < coh->client_count; i++) {
      if (coh->clients[i].client_id == cid) {
        if (coh->clients[i].deferred_reply_count > 0u) {
          coh->clients[i].deferred_reply_count--;
        }
        if (!kido_vk_coh_send_resp(coh->clients[i].fd, &resp, -1)) {
          coh_close_client_at(w, i);
        }
        break;
      }
    }
  }
}

static void coh_cmd_image_barrier(const worker_t *w,
                                  VkCommandBuffer cb,
                                  VkImage img,
                                  VkImageLayout old_l,
                                  VkImageLayout new_l,
                                  uint32_t src_qf,
                                  uint32_t dst_qf,
                                  VkPipelineStageFlags2 src_stage,
                                  VkAccessFlags2 src_acc,
                                  VkPipelineStageFlags2 dst_stage,
                                  VkAccessFlags2 dst_acc) {
  if (w->has_sync2 && w->pfn_cmd_pipeline_barrier2) {
    VkImageMemoryBarrier2 imb = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER_2,
        .srcStageMask = src_stage,
        .srcAccessMask = src_acc,
        .dstStageMask = dst_stage,
        .dstAccessMask = dst_acc,
        .oldLayout = old_l,
        .newLayout = new_l,
        .srcQueueFamilyIndex = src_qf,
        .dstQueueFamilyIndex = dst_qf,
        .image = img,
        .subresourceRange = {
            .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
            .baseMipLevel = 0u,
            .levelCount = 1u,
            .baseArrayLayer = 0u,
            .layerCount = 1u,
        },
    };
    VkDependencyInfo dep = {
        .sType = VK_STRUCTURE_TYPE_DEPENDENCY_INFO,
        .imageMemoryBarrierCount = 1u,
        .pImageMemoryBarriers = &imb,
    };
    w->pfn_cmd_pipeline_barrier2(cb, &dep);
  } else {
    VkAccessFlags sa = 0u;
    if (src_acc & VK_ACCESS_2_SHADER_STORAGE_WRITE_BIT) sa |= VK_ACCESS_SHADER_WRITE_BIT;
    if (src_acc & VK_ACCESS_2_TRANSFER_WRITE_BIT) sa |= VK_ACCESS_TRANSFER_WRITE_BIT;
    if (src_acc & VK_ACCESS_2_TRANSFER_READ_BIT) sa |= VK_ACCESS_TRANSFER_READ_BIT;
    if (src_acc & VK_ACCESS_2_SHADER_READ_BIT) sa |= VK_ACCESS_SHADER_READ_BIT;
    VkAccessFlags da = 0u;
    if (dst_acc & VK_ACCESS_2_SHADER_STORAGE_WRITE_BIT) da |= VK_ACCESS_SHADER_WRITE_BIT;
    if (dst_acc & VK_ACCESS_2_TRANSFER_WRITE_BIT) da |= VK_ACCESS_TRANSFER_WRITE_BIT;
    if (dst_acc & VK_ACCESS_2_TRANSFER_READ_BIT) da |= VK_ACCESS_TRANSFER_READ_BIT;
    if (dst_acc & VK_ACCESS_2_SHADER_READ_BIT) da |= VK_ACCESS_SHADER_READ_BIT;
    VkImageMemoryBarrier imb = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,
        .srcAccessMask = sa,
        .dstAccessMask = da,
        .oldLayout = old_l,
        .newLayout = new_l,
        .srcQueueFamilyIndex = src_qf,
        .dstQueueFamilyIndex = dst_qf,
        .image = img,
        .subresourceRange = {
            .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
            .baseMipLevel = 0u,
            .levelCount = 1u,
            .baseArrayLayer = 0u,
            .layerCount = 1u,
        },
    };
    VkPipelineStageFlags s1 = 0u;
    if (src_stage & VK_PIPELINE_STAGE_2_TOP_OF_PIPE_BIT) s1 |= VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT;
    if (src_stage & VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT) s1 |= VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT;
    if (src_stage & VK_PIPELINE_STAGE_2_TRANSFER_BIT) s1 |= VK_PIPELINE_STAGE_TRANSFER_BIT;
    if (src_stage & VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT) s1 |= VK_PIPELINE_STAGE_ALL_COMMANDS_BIT;
    if (s1 == 0u) s1 = VK_PIPELINE_STAGE_ALL_COMMANDS_BIT;
    VkPipelineStageFlags d1 = 0u;
    if (dst_stage & VK_PIPELINE_STAGE_2_BOTTOM_OF_PIPE_BIT) d1 |= VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT;
    if (dst_stage & VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT) d1 |= VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT;
    if (dst_stage & VK_PIPELINE_STAGE_2_TRANSFER_BIT) d1 |= VK_PIPELINE_STAGE_TRANSFER_BIT;
    if (dst_stage & VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT) d1 |= VK_PIPELINE_STAGE_ALL_COMMANDS_BIT;
    if (d1 == 0u) d1 = VK_PIPELINE_STAGE_ALL_COMMANDS_BIT;
    vkCmdPipelineBarrier(cb, s1, d1, 0u, 0u, NULL, 0u, NULL, 1u, &imb);
  }
}

static bool coh_wait_slot_timeout(worker_t *w,
                                  kido_vk_coh_slot_t *slot,
                                  uint64_t wait_ns,
                                  bool *out_timed_out) {
  if (out_timed_out) *out_timed_out = false;
  if (!slot->fence_submitted) return true;
  if (slot->fence == VK_NULL_HANDLE) {
    coh_finish_retired_slot(w, slot);
    return true;
  }
  VkResult wr = vkWaitForFences(w->device, 1u, &slot->fence, VK_TRUE, wait_ns);
  if (wr == VK_SUCCESS) {
    coh_finish_retired_slot(w, slot);
    return true;
  }
  if (wr == VK_ERROR_DEVICE_LOST) {
    w->seamless.device_lost = true;
  } else if (wr == VK_TIMEOUT) {
    if (out_timed_out) *out_timed_out = true;
  }
  return false;
}

static void coh_release_mid_vram(worker_t *w, uint64_t *p_bytes) {
  if (!p_bytes || *p_bytes == 0ULL) return;
  if (w->tex_vram_bytes >= *p_bytes) {
    w->tex_vram_bytes -= *p_bytes;
  } else {
    w->tex_vram_bytes = 0ULL;
  }
  *p_bytes = 0ULL;
}

static int32_t coh_ensure_mid_image(worker_t *w,
                                    bool is_srgb,
                                    uint32_t need_w,
                                    uint32_t need_h) {
  kido_vk_seamless_t *coh = &w->seamless;
  VkImage *p_img = is_srgb ? &coh->srgb_mid_img : &coh->unorm_mid_img;
  VkDeviceMemory *p_mem = is_srgb ? &coh->srgb_mid_mem : &coh->unorm_mid_mem;
  VkImageLayout *p_lay = is_srgb ? &coh->srgb_mid_layout : &coh->unorm_mid_layout;
  uint32_t *p_w = is_srgb ? &coh->srgb_mid_w : &coh->unorm_mid_w;
  uint32_t *p_h = is_srgb ? &coh->srgb_mid_h : &coh->unorm_mid_h;
  uint64_t *p_bytes = is_srgb ? &coh->srgb_mid_alloc_bytes : &coh->unorm_mid_alloc_bytes;

  /* Grow-only reuse avoids alloc/EAGAIN thrash across mixed window sizes. */
  if (*p_img != VK_NULL_HANDLE && *p_w >= need_w && *p_h >= need_h) {
    return 0;
  }

  /* Never stall the main worker loop waiting on an in-flight mid-image; ask client to retry. */
  for (uint32_t i = 0u; i < KIDO_SEAMLESS_BLIT_SLOTS; i++) {
    kido_vk_coh_slot_t *s = &coh->slots[i];
    if (s->fence_submitted && ((is_srgb && s->used_srgb_mid) || (!is_srgb && s->used_unorm_mid))) {
      return -EAGAIN;
    }
  }

  uint32_t alloc_w = (need_w > *p_w) ? need_w : *p_w;
  uint32_t alloc_h = (need_h > *p_h) ? need_h : *p_h;

  VkImage img = VK_NULL_HANDLE;
  VkMemoryRequirements mr;
  memset(&mr, 0, sizeof(mr));
  for (int attempt = 0; attempt < 2; attempt++) {
    uint32_t try_w = (attempt == 0) ? alloc_w : need_w;
    uint32_t try_h = (attempt == 0) ? alloc_h : need_h;
    if (attempt == 1 && try_w == alloc_w && try_h == alloc_h) break;
    VkImageCreateInfo ici = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
        .imageType = VK_IMAGE_TYPE_2D,
        .format = is_srgb ? VK_FORMAT_B8G8R8A8_SRGB : VK_FORMAT_B8G8R8A8_UNORM,
        .extent = {try_w, try_h, 1u},
        .mipLevels = 1u,
        .arrayLayers = 1u,
        .samples = VK_SAMPLE_COUNT_1_BIT,
        .tiling = VK_IMAGE_TILING_OPTIMAL,
        .usage = VK_IMAGE_USAGE_TRANSFER_SRC_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT,
        .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
        .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED,
    };
    if (vkCreateImage(w->device, &ici, NULL, &img) != VK_SUCCESS) {
      img = VK_NULL_HANDLE;
      continue;
    }
    vkGetImageMemoryRequirements(w->device, img, &mr);
    uint64_t net_add = (mr.size > *p_bytes) ? (mr.size - *p_bytes) : 0ULL;
    if (vram_budget_allows(w, net_add)) {
      alloc_w = try_w;
      alloc_h = try_h;
      break;
    }
    vkDestroyImage(w->device, img, NULL);
    img = VK_NULL_HANDLE;
  }
  if (img == VK_NULL_HANDLE) return -ENOMEM;

  int mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
  if (mtype < 0) mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits, 0u);
  if (mtype < 0) {
    vkDestroyImage(w->device, img, NULL);
    return -ENOMEM;
  }

  /* Release prior mid-image before allocating replacement to stay within physical VRAM headroom. */
  if (*p_img != VK_NULL_HANDLE) {
    vkDestroyImage(w->device, *p_img, NULL);
    *p_img = VK_NULL_HANDLE;
  }
  if (*p_mem != VK_NULL_HANDLE) {
    vkFreeMemory(w->device, *p_mem, NULL);
    *p_mem = VK_NULL_HANDLE;
  }
  coh_release_mid_vram(w, p_bytes);
  *p_w = 0u;
  *p_h = 0u;
  *p_lay = VK_IMAGE_LAYOUT_UNDEFINED;

  VkMemoryAllocateInfo mai = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
      .allocationSize = mr.size,
      .memoryTypeIndex = (uint32_t)mtype,
  };
  VkDeviceMemory mem = VK_NULL_HANDLE;
  if (vkAllocateMemory(w->device, &mai, NULL, &mem) != VK_SUCCESS ||
      vkBindImageMemory(w->device, img, mem, 0ULL) != VK_SUCCESS) {
    if (mem != VK_NULL_HANDLE) vkFreeMemory(w->device, mem, NULL);
    vkDestroyImage(w->device, img, NULL);
    return -ENOMEM;
  }

  *p_img = img;
  *p_mem = mem;
  *p_w = alloc_w;
  *p_h = alloc_h;
  *p_lay = VK_IMAGE_LAYOUT_UNDEFINED;
  *p_bytes = mr.size;
  w->tex_vram_bytes += mr.size;
  return 0;
}

static VkPipeline coh_create_compute_pipe(worker_t *w,
                                          VkPipelineLayout pl,
                                          const uint32_t *code,
                                          size_t code_bytes) {
  VkShaderModule sm = VK_NULL_HANDLE;
  VkShaderModuleCreateInfo smci = {
      .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
      .codeSize = code_bytes,
      .pCode = code,
  };
  if (vkCreateShaderModule(w->device, &smci, NULL, &sm) != VK_SUCCESS || sm == VK_NULL_HANDLE) {
    return VK_NULL_HANDLE;
  }
  VkComputePipelineCreateInfo cpci = {
      .sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO,
      .stage = {
          .sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
          .stage = VK_SHADER_STAGE_COMPUTE_BIT,
          .module = sm,
          .pName = "main",
      },
      .layout = pl,
  };
  VkPipeline pipe = VK_NULL_HANDLE;
  VkResult vr = vkCreateComputePipelines(w->device, kido_vk_cache_handle(&w->pipe_cache), 1u,
                                         &cpci, NULL, &pipe);
  vkDestroyShaderModule(w->device, sm, NULL);
  return (vr == VK_SUCCESS) ? pipe : VK_NULL_HANDLE;
}

static bool coh_ensure_compute_desc_layout(worker_t *w) {
  kido_vk_seamless_t *coh = &w->seamless;
  if (coh->round_dsl != VK_NULL_HANDLE) return true;
  if (w->props.apiVersion < VK_API_VERSION_1_1 ||
      w->props.limits.maxComputeWorkGroupInvocations < 128u ||
      w->props.limits.maxComputeWorkGroupSize[0] < 16u ||
      w->props.limits.maxComputeWorkGroupSize[1] < 8u) {
    return false;
  }

  bool use_push = w->has_push_descriptors && w->pfn_cmd_push_descriptor_set != NULL &&
                  w->max_push_descriptors >= 2u;
  VkDescriptorSetLayoutBinding bnds[2] = {
      {
          .binding = 0u,
          .descriptorType = VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE,
          .descriptorCount = 1u,
          .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
      },
      {
          .binding = 1u,
          .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_IMAGE,
          .descriptorCount = 1u,
          .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
      },
  };
  VkDescriptorSetLayoutCreateInfo dslci = {
      .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
      .flags = use_push ? VK_DESCRIPTOR_SET_LAYOUT_CREATE_PUSH_DESCRIPTOR_BIT_KHR : 0u,
      .bindingCount = 2u,
      .pBindings = bnds,
  };
  VkDescriptorSetLayout dsl = VK_NULL_HANDLE;
  if (vkCreateDescriptorSetLayout(w->device, &dslci, NULL, &dsl) != VK_SUCCESS) {
    return false;
  }

  VkDescriptorPool dp = VK_NULL_HANDLE;
  if (!use_push) {
    VkDescriptorPoolSize sizes[2] = {
        {.type = VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE, .descriptorCount = KIDO_SEAMLESS_BLIT_SLOTS},
        {.type = VK_DESCRIPTOR_TYPE_STORAGE_IMAGE, .descriptorCount = KIDO_SEAMLESS_BLIT_SLOTS},
    };
    VkDescriptorPoolCreateInfo dpci = {
        .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO,
        .maxSets = KIDO_SEAMLESS_BLIT_SLOTS,
        .poolSizeCount = 2u,
        .pPoolSizes = sizes,
    };
    if (vkCreateDescriptorPool(w->device, &dpci, NULL, &dp) != VK_SUCCESS) {
      vkDestroyDescriptorSetLayout(w->device, dsl, NULL);
      return false;
    }
    VkDescriptorSetLayout layouts[KIDO_SEAMLESS_BLIT_SLOTS];
    VkDescriptorSet sets[KIDO_SEAMLESS_BLIT_SLOTS];
    for (uint32_t i = 0u; i < KIDO_SEAMLESS_BLIT_SLOTS; i++) {
      layouts[i] = dsl;
      sets[i] = VK_NULL_HANDLE;
    }
    VkDescriptorSetAllocateInfo dsai = {
        .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO,
        .descriptorPool = dp,
        .descriptorSetCount = KIDO_SEAMLESS_BLIT_SLOTS,
        .pSetLayouts = layouts,
    };
    if (vkAllocateDescriptorSets(w->device, &dsai, sets) != VK_SUCCESS) {
      vkDestroyDescriptorPool(w->device, dp, NULL);
      vkDestroyDescriptorSetLayout(w->device, dsl, NULL);
      return false;
    }
    for (uint32_t i = 0u; i < KIDO_SEAMLESS_BLIT_SLOTS; i++) {
      coh->slots[i].round_desc_set = sets[i];
    }
  }

  coh->round_dsl = dsl;
  coh->round_dp = dp;
  coh->round_is_push = use_push;
  return true;
}

static bool coh_ensure_compute_pair(worker_t *w,
                                    uint32_t pc_bytes,
                                    const uint32_t *spv_unk,
                                    size_t spv_unk_bytes,
                                    const uint32_t *spv_rgba8,
                                    size_t spv_rgba8_bytes,
                                    VkPipelineLayout *out_pl,
                                    VkPipeline *out_unk,
                                    VkPipeline *out_rgba8,
                                    bool *io_tried) {
  if (!w || !w->device) return false;
  if (*out_rgba8 != VK_NULL_HANDLE || *out_unk != VK_NULL_HANDLE) return true;
  if (*io_tried) return false;
  *io_tried = true;

  if (!coh_ensure_compute_desc_layout(w)) {
    return false;
  }

  VkPushConstantRange pcr = {
      .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
      .offset = 0u,
      .size = pc_bytes,
  };
  VkPipelineLayoutCreateInfo plci = {
      .sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
      .setLayoutCount = 1u,
      .pSetLayouts = &w->seamless.round_dsl,
      .pushConstantRangeCount = 1u,
      .pPushConstantRanges = &pcr,
  };
  VkPipelineLayout pl = VK_NULL_HANDLE;
  if (vkCreatePipelineLayout(w->device, &plci, NULL, &pl) != VK_SUCCESS) return false;

  VkPipeline p_unk = VK_NULL_HANDLE;
  if (w->has_storage_image_write_without_format) {
    p_unk = coh_create_compute_pipe(w, pl, spv_unk, spv_unk_bytes);
  }
  VkPipeline p_rgba8 = coh_create_compute_pipe(w, pl, spv_rgba8, spv_rgba8_bytes);
  if (p_unk == VK_NULL_HANDLE && p_rgba8 == VK_NULL_HANDLE) {
    vkDestroyPipelineLayout(w->device, pl, NULL);
    return false;
  }

  *out_pl = pl;
  *out_unk = p_unk;
  *out_rgba8 = p_rgba8;
  return true;
}

static bool coh_ensure_rounded_pipeline(worker_t *w) {
  kido_vk_seamless_t *coh = &w->seamless;
  return coh_ensure_compute_pair(w, (uint32_t)sizeof(kido_vk_coh_round_pc_t),
                                 k_coh_rounded_unknown_spv, sizeof(k_coh_rounded_unknown_spv),
                                 k_coh_rounded_rgba8_spv, sizeof(k_coh_rounded_rgba8_spv),
                                 &coh->round_pl, &coh->round_pipe_unknown,
                                 &coh->round_pipe_rgba8, &coh->round_init_tried);
}

static bool coh_ensure_matte_pipeline(worker_t *w) {
  kido_vk_seamless_t *coh = &w->seamless;
  return coh_ensure_compute_pair(w, (uint32_t)sizeof(kido_vk_seamless_matte_pc_t),
                                 k_seamless_matte_unknown_spv, sizeof(k_seamless_matte_unknown_spv),
                                 k_seamless_matte_rgba8_spv, sizeof(k_seamless_matte_rgba8_spv),
                                 &coh->matte_pl, &coh->matte_pipe_unknown,
                                 &coh->matte_pipe_rgba8, &coh->matte_init_tried);
}

static int32_t coh_ensure_mask_mid_image(worker_t *w, uint32_t need_w, uint32_t need_h) {
  kido_vk_seamless_t *coh = &w->seamless;

  /* Always reuse any fitting intermediate to avoid alloc/EAGAIN thrash across mixed window sizes. */
  if (coh->mask_mid_img != VK_NULL_HANDLE && coh->mask_mid_view != VK_NULL_HANDLE &&
      coh->mask_mid_w >= need_w && coh->mask_mid_h >= need_h) {
    return 0;
  }

  for (uint32_t i = 0u; i < KIDO_SEAMLESS_BLIT_SLOTS; i++) {
    if (coh->slots[i].fence_submitted && coh->slots[i].used_mask_mid) {
      return -EAGAIN;
    }
  }

  uint32_t alloc_w = (need_w > coh->mask_mid_w) ? need_w : coh->mask_mid_w;
  uint32_t alloc_h = (need_h > coh->mask_mid_h) ? need_h : coh->mask_mid_h;

  VkImage img = VK_NULL_HANDLE;
  VkMemoryRequirements mr;
  memset(&mr, 0, sizeof(mr));
  for (int attempt = 0; attempt < 2; attempt++) {
    uint32_t try_w = (attempt == 0) ? alloc_w : need_w;
    uint32_t try_h = (attempt == 0) ? alloc_h : need_h;
    if (attempt == 1 && try_w == alloc_w && try_h == alloc_h) break;
    VkImageCreateInfo ici = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
        .imageType = VK_IMAGE_TYPE_2D,
        .format = VK_FORMAT_R8G8B8A8_UNORM,
        .extent = {try_w, try_h, 1u},
        .mipLevels = 1u,
        .arrayLayers = 1u,
        .samples = VK_SAMPLE_COUNT_1_BIT,
        .tiling = VK_IMAGE_TILING_OPTIMAL,
        .usage = VK_IMAGE_USAGE_STORAGE_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT,
        .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
        .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED,
    };
    if (vkCreateImage(w->device, &ici, NULL, &img) != VK_SUCCESS) {
      img = VK_NULL_HANDLE;
      continue;
    }
    vkGetImageMemoryRequirements(w->device, img, &mr);
    uint64_t net_add =
        (mr.size > coh->mask_mid_alloc_bytes) ? (mr.size - coh->mask_mid_alloc_bytes) : 0ULL;
    if (vram_budget_allows(w, net_add)) {
      alloc_w = try_w;
      alloc_h = try_h;
      break;
    }
    vkDestroyImage(w->device, img, NULL);
    img = VK_NULL_HANDLE;
  }
  if (img == VK_NULL_HANDLE) return -ENOMEM;

  int mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
  if (mtype < 0) mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits, 0u);
  if (mtype < 0) {
    vkDestroyImage(w->device, img, NULL);
    return -ENOMEM;
  }

  if (coh->mask_mid_view != VK_NULL_HANDLE) {
    vkDestroyImageView(w->device, coh->mask_mid_view, NULL);
    coh->mask_mid_view = VK_NULL_HANDLE;
  }
  if (coh->mask_mid_img != VK_NULL_HANDLE) {
    vkDestroyImage(w->device, coh->mask_mid_img, NULL);
    coh->mask_mid_img = VK_NULL_HANDLE;
  }
  if (coh->mask_mid_mem != VK_NULL_HANDLE) {
    vkFreeMemory(w->device, coh->mask_mid_mem, NULL);
    coh->mask_mid_mem = VK_NULL_HANDLE;
  }
  coh_release_mid_vram(w, &coh->mask_mid_alloc_bytes);
  coh->mask_mid_w = 0u;
  coh->mask_mid_h = 0u;

  VkMemoryAllocateInfo mai = {
      .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
      .allocationSize = mr.size,
      .memoryTypeIndex = (uint32_t)mtype,
  };
  VkDeviceMemory mem = VK_NULL_HANDLE;
  if (vkAllocateMemory(w->device, &mai, NULL, &mem) != VK_SUCCESS ||
      vkBindImageMemory(w->device, img, mem, 0ULL) != VK_SUCCESS) {
    if (mem != VK_NULL_HANDLE) vkFreeMemory(w->device, mem, NULL);
    vkDestroyImage(w->device, img, NULL);
    return -ENOMEM;
  }

  VkImageViewCreateInfo ivci = {
      .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
      .image = img,
      .viewType = VK_IMAGE_VIEW_TYPE_2D,
      .format = VK_FORMAT_R8G8B8A8_UNORM,
      .subresourceRange = {
          .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
          .baseMipLevel = 0u,
          .levelCount = 1u,
          .baseArrayLayer = 0u,
          .layerCount = 1u,
      },
  };
  VkImageView view = VK_NULL_HANDLE;
  if (vkCreateImageView(w->device, &ivci, NULL, &view) != VK_SUCCESS || view == VK_NULL_HANDLE) {
    vkFreeMemory(w->device, mem, NULL);
    vkDestroyImage(w->device, img, NULL);
    return -ENOMEM;
  }

  coh->mask_mid_img = img;
  coh->mask_mid_view = view;
  coh->mask_mid_mem = mem;
  coh->mask_mid_w = alloc_w;
  coh->mask_mid_h = alloc_h;
  coh->mask_mid_alloc_bytes = mr.size;
  w->tex_vram_bytes += mr.size;
  return 0;
}

static void coh_destroy_display_snap_image(worker_t *w, kido_vk_coh_display_snap_t *snap) {
  if (!w || !snap) return;
  if (w->device && !w->seamless.device_lost && !w->seamless.quarantine_vk) {
    if (snap->view != VK_NULL_HANDLE) vkDestroyImageView(w->device, snap->view, NULL);
    if (snap->image != VK_NULL_HANDLE) vkDestroyImage(w->device, snap->image, NULL);
    if (snap->mem != VK_NULL_HANDLE) vkFreeMemory(w->device, snap->mem, NULL);
  }
  snap->view = VK_NULL_HANDLE;
  snap->image = VK_NULL_HANDLE;
  snap->mem = VK_NULL_HANDLE;
  snap->layout = VK_IMAGE_LAYOUT_UNDEFINED;
  snap->vk_format = VK_FORMAT_UNDEFINED;
  snap->width = 0u;
  snap->height = 0u;
  coh_release_mid_vram(w, &snap->alloc_bytes);
}

static void coh_finish_display_snap_copy(worker_t *w, kido_vk_coh_display_snap_t *snap) {
  if (!w || !snap) return;
  snap->copy_submitted = false;
  if (snap->copy_src_backing) {
    if (!w->seamless.device_lost && !w->seamless.quarantine_vk) {
      backing_release(w, (vk_image_backing_t *)snap->copy_src_backing);
    }
    snap->copy_src_backing = NULL;
  }
}

static bool coh_wait_display_snap_copy(worker_t *w,
                                       kido_vk_coh_display_snap_t *snap,
                                       uint64_t wait_ns,
                                       bool *out_timed_out) {
  if (out_timed_out) *out_timed_out = false;
  if (!snap || !snap->copy_submitted) return true;
  VkResult wr = vkWaitForFences(w->device, 1u, &snap->copy_fence, VK_TRUE, wait_ns);
  if (wr == VK_SUCCESS) {
    coh_finish_display_snap_copy(w, snap);
    return true;
  }
  if (wr == VK_ERROR_DEVICE_LOST) {
    w->seamless.device_lost = true;
  } else if (wr == VK_TIMEOUT && out_timed_out) {
    *out_timed_out = true;
  }
  return false;
}

static bool coh_deferred_cb_targets_backing(const worker_t *w, const vk_image_backing_t *bk);

static bool coh_snapshot_display_backing(worker_t *w) {
  if (!w || !w->device || !w->seamless.enabled ||
      w->seamless.device_lost || w->seamless.quarantine_vk || w->aux_gpu_fault) {
    return false;
  }
  kido_vk_seamless_t *coh = &w->seamless;
  vk_image_backing_t *bk = (vk_image_backing_t *)coh->display_backing;
  if (!bk || bk->image == VK_NULL_HANDLE || bk->ref_count == UINT32_MAX ||
      coh->display_width == 0u || coh->display_height == 0u ||
      (bk->vk_usage & VK_IMAGE_USAGE_TRANSFER_SRC_BIT) == 0u) {
    return false;
  }
  if (coh->display_mip >= bk->mip_levels || coh->display_mip >= 16u ||
      coh->display_layer >= bk->array_layers) {
    return false;
  }
  if (w->deferred_cb_len > 0u && coh_deferred_cb_targets_backing(w, bk)) {
    return false;
  }
  uint32_t mip_w = bk->width >> coh->display_mip;
  uint32_t mip_h = bk->height >> coh->display_mip;
  if (mip_w == 0u) mip_w = 1u;
  if (mip_h == 0u) mip_h = 1u;
  uint32_t snap_w = (coh->display_width <= mip_w) ? coh->display_width : mip_w;
  uint32_t snap_h = (coh->display_height <= mip_h) ? coh->display_height : mip_h;

  kido_vk_seamless_poll_retire(w);
  if (coh->device_lost) return false;

  int32_t tidx = (coh->display_snap_active == 0) ? 1 : 0;
  kido_vk_coh_display_snap_t *snap = &coh->display_snaps[tidx];
  if (snap->copy_cb == VK_NULL_HANDLE || snap->copy_fence == VK_NULL_HANDLE) return false;

  uint64_t wait_ns = worker_fence_timeout_ns(w);
  if (!coh_wait_display_snap_copy(w, snap, wait_ns, NULL)) return false;

  if (snap->image == VK_NULL_HANDLE || snap->view == VK_NULL_HANDLE ||
      snap->vk_format != bk->vk_format || snap->width != snap_w || snap->height != snap_h) {
    /* Wait for in-flight blits referencing this snapshot only before destroying its VkImage. */
    for (uint32_t i = 0u; i < KIDO_SEAMLESS_BLIT_SLOTS && snap->active_blit_refs > 0u; i++) {
      kido_vk_coh_slot_t *s = &coh->slots[i];
      if (s->fence_submitted && s->pinned_display_snap_idx == tidx) {
        if (!coh_wait_slot_timeout(w, s, wait_ns, NULL)) return false;
      }
    }
    if (snap->active_blit_refs > 0u) return false;

    VkImageCreateInfo ici = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
        .imageType = VK_IMAGE_TYPE_2D,
        .format = bk->vk_format,
        .extent = {snap_w, snap_h, 1u},
        .mipLevels = 1u,
        .arrayLayers = 1u,
        .samples = VK_SAMPLE_COUNT_1_BIT,
        .tiling = VK_IMAGE_TILING_OPTIMAL,
        .usage = VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT |
                 VK_IMAGE_USAGE_SAMPLED_BIT,
        .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
        .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED,
    };
    VkImage img = VK_NULL_HANDLE;
    if (vkCreateImage(w->device, &ici, NULL, &img) != VK_SUCCESS) return false;

    VkMemoryRequirements mr;
    vkGetImageMemoryRequirements(w->device, img, &mr);
    uint64_t net_add = (mr.size > snap->alloc_bytes) ? (mr.size - snap->alloc_bytes) : 0ULL;
    if (!vram_budget_allows(w, net_add)) {
      vkDestroyImage(w->device, img, NULL);
      return false;
    }
    int mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits,
                                 VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
    if (mtype < 0) mtype = find_memory_type(&w->mem_props, mr.memoryTypeBits, 0u);
    if (mtype < 0) {
      vkDestroyImage(w->device, img, NULL);
      return false;
    }

    coh_destroy_display_snap_image(w, snap);

    VkMemoryAllocateInfo mai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = mr.size,
        .memoryTypeIndex = (uint32_t)mtype,
    };
    VkDeviceMemory mem = VK_NULL_HANDLE;
    if (vkAllocateMemory(w->device, &mai, NULL, &mem) != VK_SUCCESS ||
        vkBindImageMemory(w->device, img, mem, 0ULL) != VK_SUCCESS) {
      if (mem != VK_NULL_HANDLE) vkFreeMemory(w->device, mem, NULL);
      vkDestroyImage(w->device, img, NULL);
      return false;
    }

    VkImageViewUsageCreateInfo uci = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_USAGE_CREATE_INFO,
        .usage = VK_IMAGE_USAGE_SAMPLED_BIT,
    };
    VkImageViewCreateInfo ivci = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
        .pNext = (w->props.apiVersion >= VK_API_VERSION_1_1) ? (const void *)&uci : NULL,
        .image = img,
        .viewType = VK_IMAGE_VIEW_TYPE_2D,
        .format = bk->vk_format,
        .subresourceRange = {
            .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
            .baseMipLevel = 0u,
            .levelCount = 1u,
            .baseArrayLayer = 0u,
            .layerCount = 1u,
        },
    };
    VkImageView view = VK_NULL_HANDLE;
    if (vkCreateImageView(w->device, &ivci, NULL, &view) != VK_SUCCESS || view == VK_NULL_HANDLE) {
      vkFreeMemory(w->device, mem, NULL);
      vkDestroyImage(w->device, img, NULL);
      return false;
    }

    snap->image = img;
    snap->view = view;
    snap->mem = mem;
    snap->layout = VK_IMAGE_LAYOUT_UNDEFINED;
    snap->vk_format = bk->vk_format;
    snap->width = snap_w;
    snap->height = snap_h;
    snap->alloc_bytes = mr.size;
    w->tex_vram_bytes += mr.size;
  }

  if (vkResetFences(w->device, 1u, &snap->copy_fence) != VK_SUCCESS ||
      vkResetCommandBuffer(snap->copy_cb, 0u) != VK_SUCCESS) {
    return false;
  }

  uint32_t mip = coh->display_mip;
  VkImageLayout orig_bk_lay = bk->mip_layouts[mip];
  vk_sync_state_t orig_bk_sync = bk->mip_sync[mip];
  uint32_t orig_clear_mask = bk->needs_clear_mip_mask;

  VkCommandBuffer cb = snap->copy_cb;
  VkCommandBufferBeginInfo cbbi = {
      .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
      .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
  };
  if (vkBeginCommandBuffer(cb, &cbbi) != VK_SUCCESS) return false;

  if (!cmd_ensure_backing_cleared(w, cb, bk, mip, 1u, NULL)) {
    (void)vkEndCommandBuffer(cb);
    goto fail_restore;
  }

  cmd_transition_image(w, cb, bk, mip, 1u, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL);
  coh_cmd_image_barrier(w, cb, snap->image, VK_IMAGE_LAYOUT_UNDEFINED,
                        VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                        VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED,
                        VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT, 0ULL,
                        VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT);

  VkImageCopy reg = {
      .srcSubresource = {
          .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
          .mipLevel = mip,
          .baseArrayLayer = coh->display_layer,
          .layerCount = 1u,
      },
      .srcOffset = {0, 0, 0},
      .dstSubresource = {
          .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
          .mipLevel = 0u,
          .baseArrayLayer = 0u,
          .layerCount = 1u,
      },
      .dstOffset = {0, 0, 0},
      .extent = {snap_w, snap_h, 1u},
  };
  vkCmdCopyImage(cb, bk->image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                 snap->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &reg);

  coh_cmd_image_barrier(w, cb, snap->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                        VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
                        VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED,
                        VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT,
                        VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT | VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                        VK_ACCESS_2_SHADER_READ_BIT | VK_ACCESS_2_TRANSFER_READ_BIT);

  if (vkEndCommandBuffer(cb) != VK_SUCCESS) goto fail_restore;

  VkSubmitInfo si = {
      .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
      .commandBufferCount = 1u,
      .pCommandBuffers = &cb,
  };
  VkResult sres = vkQueueSubmit(w->queue, 1u, &si, snap->copy_fence);
  if (sres != VK_SUCCESS) {
    if (sres == VK_ERROR_DEVICE_LOST) coh->device_lost = true;
    goto fail_restore;
  }

  w->stats.queue_submits++;
  bk->ref_count++;
  snap->copy_src_backing = bk;
  snap->layout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
  snap->is_srgb = bk->pixfmt.is_srgb;
  snap->copy_submitted = true;
  coh->display_snap_active = tidx;
  coh->display_snap_pending = false;
  if (coh->display_present_seq == 0u) coh->display_present_seq = 1u;
  return true;

fail_restore:
  bk->mip_layouts[mip] = orig_bk_lay;
  bk->mip_sync[mip] = orig_bk_sync;
  bk->needs_clear_mip_mask = orig_clear_mask;
  return false;
}

/*
 * Imports a DMA-BUF FD into a VkImage/VkDeviceMemory.
 * Always takes ownership of *io_fd (either consumed by Vulkan or closed on error).
 */
static int32_t coh_import_dmabuf(worker_t *w,
                                 int *io_fd,
                                 uint32_t width,
                                 uint32_t height,
                                 uint32_t stride,
                                 uint32_t drm_fourcc,
                                 uint64_t drm_modifier,
                                 kido_vk_coh_dst_t **out_dst) {
  *out_dst = NULL;
  if (!io_fd || *io_fd < 0) return -EINVAL;
  int fd = *io_fd;

  uint64_t dmabuf_bytes = 0ULL;
  if (kido_vk_coh_validate_dmabuf_fd(fd, &dmabuf_bytes) != 0) {
    close(fd);
    *io_fd = -1;
    return -EINVAL;
  }

  kido_vk_seamless_t *coh = &w->seamless;
  bool can_blit_dst = false;
  bool can_storage_dst = false;
  bool use_drm_mod = false;
  uint32_t max_w = 0u;
  uint32_t max_h = 0u;
  uint32_t storage_max_w = 0u;
  uint32_t storage_max_h = 0u;

  if (w->has_drm_mod_ext) {
    const kido_vk_coh_mod_info_t *mi = coh_find_modifier(coh, drm_modifier);
    if (!mi) {
      close(fd);
      *io_fd = -1;
      return -EINVAL;
    }
    can_blit_dst = mi->can_blit_dst;
    can_storage_dst = mi->can_storage_dst;
    max_w = mi->max_width;
    max_h = mi->max_height;
    storage_max_w = mi->storage_max_width;
    storage_max_h = mi->storage_max_height;
    use_drm_mod = true;
  } else {
    if (drm_modifier != KIDO_SEAMLESS_DRM_MOD_LINEAR || !coh->linear_fallback_importable) {
      close(fd);
      *io_fd = -1;
      return -EINVAL;
    }
    can_blit_dst = coh->linear_fallback_blit_dst;
    can_storage_dst = coh->linear_fallback_storage_dst;
    max_w = coh->linear_fallback_max_w;
    max_h = coh->linear_fallback_max_h;
    storage_max_w = coh->linear_fallback_storage_max_w;
    storage_max_h = coh->linear_fallback_storage_max_h;
    use_drm_mod = false;
  }

  if (width > max_w || height > max_h) {
    close(fd);
    *io_fd = -1;
    return -EINVAL;
  }

  bool try_storage = can_storage_dst && w->has_storage_image_write_without_format &&
                     width <= storage_max_w && height <= storage_max_h;

  VkExternalMemoryImageCreateInfo emici = {
      .sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO,
      .handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT,
  };
  VkSubresourceLayout plane0 = {
      .offset = 0ULL,
      .size = 0ULL,
      .rowPitch = stride,
      .arrayPitch = 0ULL,
      .depthPitch = 0ULL,
  };
  VkImageDrmFormatModifierExplicitCreateInfoEXT mod_exp = {
      .sType = VK_STRUCTURE_TYPE_IMAGE_DRM_FORMAT_MODIFIER_EXPLICIT_CREATE_INFO_EXT,
      .pNext = &emici,
      .drmFormatModifier = drm_modifier,
      .drmFormatModifierPlaneCount = 1u,
      .pPlaneLayouts = &plane0,
  };
  VkImageCreateInfo ici = {
      .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
      .pNext = use_drm_mod ? (const void *)&mod_exp : (const void *)&emici,
      .imageType = VK_IMAGE_TYPE_2D,
      .format = VK_FORMAT_B8G8R8A8_UNORM,
      .extent = {width, height, 1u},
      .mipLevels = 1u,
      .arrayLayers = 1u,
      .samples = VK_SAMPLE_COUNT_1_BIT,
      .tiling = use_drm_mod ? VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT : VK_IMAGE_TILING_LINEAR,
      .usage = VK_IMAGE_USAGE_TRANSFER_DST_BIT | (try_storage ? VK_IMAGE_USAGE_STORAGE_BIT : 0u),
      .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
      .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED,
  };

  VkImage img = VK_NULL_HANDLE;
  VkMemoryRequirements mr;
  memset(&mr, 0, sizeof(mr));
  int mtype = -1;
  VkDeviceMemory mem = VK_NULL_HANDLE;
  int32_t last_err = -EINVAL;

  /* Retry without optional STORAGE_BIT if creation, layout pitch, size, memory type, or alloc fails. */
  for (int attempt = 0; attempt < 2; attempt++) {
    if (attempt == 1) {
      if (!try_storage) break;
      try_storage = false;
      ici.usage = VK_IMAGE_USAGE_TRANSFER_DST_BIT;
    }

    VkResult vr = vkCreateImage(w->device, &ici, NULL, &img);
    if (vr != VK_SUCCESS) {
      last_err = (vr == VK_ERROR_OUT_OF_HOST_MEMORY || vr == VK_ERROR_OUT_OF_DEVICE_MEMORY)
                     ? -ENOMEM
                     : -EINVAL;
      continue;
    }

    if (!use_drm_mod) {
      VkImageSubresource sub = {
          .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
          .mipLevel = 0u,
          .arrayLayer = 0u,
      };
      VkSubresourceLayout slayout;
      memset(&slayout, 0, sizeof(slayout));
      vkGetImageSubresourceLayout(w->device, img, &sub, &slayout);
      if (slayout.offset != 0ULL || slayout.rowPitch != (VkDeviceSize)stride) {
        vkDestroyImage(w->device, img, NULL);
        img = VK_NULL_HANDLE;
        last_err = -EINVAL;
        continue;
      }
    }

    vkGetImageMemoryRequirements(w->device, img, &mr);
    uint64_t need_min = (uint64_t)stride * (uint64_t)height;
    if (dmabuf_bytes < mr.size ||
        (drm_modifier == KIDO_SEAMLESS_DRM_MOD_LINEAR && dmabuf_bytes < need_min)) {
      vkDestroyImage(w->device, img, NULL);
      img = VK_NULL_HANDLE;
      last_err = -EINVAL;
      continue;
    }

    VkMemoryFdPropertiesKHR fdp;
    memset(&fdp, 0, sizeof(fdp));
    fdp.sType = VK_STRUCTURE_TYPE_MEMORY_FD_PROPERTIES_KHR;
    if (w->pfn_get_mem_fd_props(w->device, VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT,
                                fd, &fdp) != VK_SUCCESS) {
      vkDestroyImage(w->device, img, NULL);
      img = VK_NULL_HANDLE;
      last_err = -EINVAL;
      break;
    }

    uint32_t valid_bits = mr.memoryTypeBits & fdp.memoryTypeBits;
    mtype = find_memory_type(&w->mem_props, valid_bits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
    if (mtype < 0) mtype = find_memory_type(&w->mem_props, valid_bits, 0u);
    if (mtype < 0) {
      vkDestroyImage(w->device, img, NULL);
      img = VK_NULL_HANDLE;
      last_err = -EINVAL;
      continue;
    }

    VkMemoryDedicatedAllocateInfo dai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO,
        .image = img,
    };
    VkImportMemoryFdInfoKHR imfi = {
        .sType = VK_STRUCTURE_TYPE_IMPORT_MEMORY_FD_INFO_KHR,
        .pNext = &dai,
        .handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT,
        .fd = fd,
    };
    VkMemoryAllocateInfo mai = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .pNext = &imfi,
        .allocationSize = mr.size,
        .memoryTypeIndex = (uint32_t)mtype,
    };

    vr = vkAllocateMemory(w->device, &mai, NULL, &mem);
    if (vr != VK_SUCCESS) {
      /* Vulkan did not take ownership of fd on failure. */
      vkDestroyImage(w->device, img, NULL);
      img = VK_NULL_HANDLE;
      mem = VK_NULL_HANDLE;
      last_err = (vr == VK_ERROR_OUT_OF_HOST_MEMORY || vr == VK_ERROR_OUT_OF_DEVICE_MEMORY)
                     ? -ENOMEM
                     : -EIO;
      continue;
    }
    /* Vulkan took ownership of fd on VK_SUCCESS. */
    *io_fd = -1;
    last_err = 0;
    break;
  }

  if (last_err != 0 || img == VK_NULL_HANDLE || mem == VK_NULL_HANDLE) {
    if (*io_fd >= 0) {
      close(*io_fd);
      *io_fd = -1;
    }
    return last_err != 0 ? last_err : -EINVAL;
  }

  if (vkBindImageMemory(w->device, img, mem, 0ULL) != VK_SUCCESS) {
    vkFreeMemory(w->device, mem, NULL);
    vkDestroyImage(w->device, img, NULL);
    return -EIO;
  }

  VkImageView storage_view = VK_NULL_HANDLE;
  if (try_storage) {
    VkImageViewUsageCreateInfo sv_usage = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_USAGE_CREATE_INFO,
        .usage = VK_IMAGE_USAGE_STORAGE_BIT,
    };
    VkImageViewCreateInfo svci = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
        .pNext = (w->props.apiVersion >= VK_API_VERSION_1_1) ? (const void *)&sv_usage : NULL,
        .image = img,
        .viewType = VK_IMAGE_VIEW_TYPE_2D,
        .format = VK_FORMAT_B8G8R8A8_UNORM,
        .subresourceRange = {
            .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
            .baseMipLevel = 0u,
            .levelCount = 1u,
            .baseArrayLayer = 0u,
            .layerCount = 1u,
        },
    };
    if (vkCreateImageView(w->device, &svci, NULL, &storage_view) != VK_SUCCESS) {
      storage_view = VK_NULL_HANDLE;
      try_storage = false;
    }
  }

  kido_vk_coh_dst_t *dst = (kido_vk_coh_dst_t *)calloc(1u, sizeof(*dst));
  if (!dst) {
    if (storage_view != VK_NULL_HANDLE) vkDestroyImageView(w->device, storage_view, NULL);
    vkFreeMemory(w->device, mem, NULL);
    vkDestroyImage(w->device, img, NULL);
    return -ENOMEM;
  }
  dst->image = img;
  dst->storage_view = storage_view;
  dst->memory = mem;
  dst->layout = VK_IMAGE_LAYOUT_UNDEFINED;
  dst->released_to_external = false;
  dst->can_blit_dst = can_blit_dst;
  dst->width = width;
  dst->height = height;
  dst->stride = stride;
  dst->drm_fourcc = drm_fourcc;
  dst->drm_modifier = drm_modifier;
  *out_dst = dst;
  return 0;
}

static bool coh_src_backing_is_blittable(const worker_t *w,
                                         const vk_image_backing_t *bk,
                                         bool need_blit,
                                         bool *out_can_linear_filter) {
  if (out_can_linear_filter) *out_can_linear_filter = false;
  if (!bk || bk->image == VK_NULL_HANDLE) return false;
  if (bk->img_type != VK_IMAGE_TYPE_2D || bk->sample_count != 1u) return false;
  if (bk->aspect_mask != VK_IMAGE_ASPECT_COLOR_BIT) return false;
  if (bk->pixfmt.is_depth || bk->pixfmt.is_stencil || bk->pixfmt.is_compressed ||
      bk->pixfmt.is_ycbcr_2p || bk->pixfmt.is_uint || bk->pixfmt.is_sint) {
    return false;
  }
  if ((bk->vk_usage & VK_IMAGE_USAGE_TRANSFER_SRC_BIT) == 0u) return false;

  VkFormatProperties sp;
  memset(&sp, 0, sizeof(sp));
  vkGetPhysicalDeviceFormatProperties(w->phys_dev, bk->vk_format, &sp);
  if (out_can_linear_filter) {
    *out_can_linear_filter =
        (sp.optimalTilingFeatures & VK_FORMAT_FEATURE_SAMPLED_IMAGE_FILTER_LINEAR_BIT) != 0u;
  }
  if (need_blit && (sp.optimalTilingFeatures & VK_FORMAT_FEATURE_BLIT_SRC_BIT) == 0u) {
    return false;
  }
  return true;
}

static bool coh_deferred_cb_targets_backing(const worker_t *w, const vk_image_backing_t *bk) {
  for (const vk_deferred_cb_t *dcb = w->deferred_cb_head; dcb != NULL; dcb = dcb->next) {
    for (size_t ti = 0u; ti < dcb->n_used_texs; ti++) {
      size_t tidx = dcb->used_tex_idx[ti];
      if (tidx < w->textures_cap && w->textures[tidx].active && w->textures[tidx].backing == bk) {
        return true;
      }
    }
  }
  return false;
}

/*
 * Handles BLIT_IOSURFACE. Sets *out_deferred = true when the reply is deferred
 * until fence retirement (non-SYNC_FD path) so the caller sends nothing now.
 */
static bool coh_find_client_idx(const kido_vk_seamless_t *coh, uint64_t cid, size_t *out_idx) {
  if (!coh || cid == 0ULL) return false;
  for (size_t i = 0u; i < coh->client_count; i++) {
    if (coh->clients[i].client_id == cid) {
      if (out_idx) *out_idx = i;
      return true;
    }
  }
  return false;
}

typedef struct {
  vk_image_backing_t *bk;
  kido_vk_coh_display_snap_t *snap;
  int32_t snap_idx;
  VkImage image;
  VkFormat vk_format;
  bool is_srgb;
  bool is_display;
  uint32_t mip;
  uint32_t layer;
  uint32_t width;
  uint32_t height;
} coh_src_info_t;

static int32_t coh_resolve_src(worker_t *w, const kido_vk_coh_req_t *req, coh_src_info_t *out) {
  memset(out, 0, sizeof(*out));
  out->snap_idx = -1;
  kido_vk_seamless_t *coh = &w->seamless;

  if ((req->flags & KIDO_SEAMLESS_REQ_FLAG_SRC_DISPLAY) != 0u) {
    out->is_display = true;
    if (coh->display_snap_active < 0 && coh->display_backing != NULL &&
        coh->display_width > 0u && coh->display_height > 0u) {
      (void)coh_snapshot_display_backing(w);
    }
    if (coh->display_snap_active >= 0 && coh->display_snap_active < 2) {
      kido_vk_coh_display_snap_t *cand = &coh->display_snaps[coh->display_snap_active];
      if (cand->image != VK_NULL_HANDLE && cand->view != VK_NULL_HANDLE &&
          cand->width > 0u && cand->height > 0u) {
        out->snap_idx = coh->display_snap_active;
        out->snap = cand;
        out->image = cand->image;
        out->vk_format = cand->vk_format;
        out->is_srgb = cand->is_srgb;
        out->width = cand->width;
        out->height = cand->height;
        return 0;
      }
    }
    return (!coh->display_backing || coh->display_width == 0u || coh->display_height == 0u)
               ? -ENOENT
               : -EAGAIN;
  }

  if (!w->iosurfaces.initialized) return -ENOENT;
  kido_vk_iosurf_entry_t *entry = kido_vk_iosurf_lookup_token(&w->iosurfaces, req->iosurface_token);
  if (!entry || !entry->backing) return -ENOENT;

  vk_image_backing_t *bk = (vk_image_backing_t *)entry->backing;
  if (entry->meta.has_swizzle ||
      (entry->meta.pixel_format != 0u && entry->meta.pixel_format != bk->pixfmt.mtl_format)) {
    return -EINVAL;
  }
  if (w->deferred_cb_len > 0u && coh_deferred_cb_targets_backing(w, bk)) {
    return -EAGAIN;
  }

  uint32_t mip = entry->meta.base_level;
  uint32_t layer = entry->meta.base_slice;
  if (mip >= bk->mip_levels || mip >= 16u || layer >= bk->array_layers) {
    return -EINVAL;
  }
  if (bk->ref_count == UINT32_MAX) return -ENOMEM;

  uint32_t bk_mip_w = bk->width >> mip;
  uint32_t bk_mip_h = bk->height >> mip;
  if (bk_mip_w == 0u) bk_mip_w = 1u;
  if (bk_mip_h == 0u) bk_mip_h = 1u;
  uint32_t src_w = entry->meta.width ? entry->meta.width : bk_mip_w;
  uint32_t src_h = entry->meta.height ? entry->meta.height : bk_mip_h;
  if (src_w > bk_mip_w) src_w = bk_mip_w;
  if (src_h > bk_mip_h) src_h = bk_mip_h;

  out->bk = bk;
  out->image = bk->image;
  out->vk_format = bk->vk_format;
  out->is_srgb = bk->pixfmt.is_srgb;
  out->mip = mip;
  out->layer = layer;
  out->width = src_w;
  out->height = src_h;
  return 0;
}

static bool coh_src_supports_compute_sample(const coh_src_info_t *src) {
  if (src->snap != NULL) return true;
  const vk_image_backing_t *bk = src->bk;
  return bk && (bk->vk_usage & VK_IMAGE_USAGE_SAMPLED_BIT) != 0u &&
         bk->img_type == VK_IMAGE_TYPE_2D && bk->sample_count == 1u &&
         bk->aspect_mask == VK_IMAGE_ASPECT_COLOR_BIT &&
         !bk->pixfmt.is_depth && !bk->pixfmt.is_stencil && !bk->pixfmt.is_compressed &&
         !bk->pixfmt.is_ycbcr_2p && !bk->pixfmt.is_uint && !bk->pixfmt.is_sint;
}

static int32_t coh_acquire_slot_and_dst(worker_t *w,
                                        uint64_t client_id,
                                        const kido_vk_coh_req_t *req,
                                        int *io_fd,
                                        kido_vk_coh_slot_t **out_slot,
                                        uint32_t *out_next_cand,
                                        kido_vk_coh_cache_item_t **out_item) {
  kido_vk_seamless_t *coh = &w->seamless;
  kido_vk_seamless_poll_retire(w);

  bool slot_busy[KIDO_SEAMLESS_BLIT_SLOTS];
  for (uint32_t i = 0u; i < KIDO_SEAMLESS_BLIT_SLOTS; i++) {
    slot_busy[i] = coh->slots[i].fence_submitted;
  }
  uint32_t next_slot_cand = coh->slot_next;
  int sidx_res = kido_vk_coh_pick_idle_slot(slot_busy, KIDO_SEAMLESS_BLIT_SLOTS, &next_slot_cand);
  if (sidx_res < 0) return -EAGAIN;

  kido_vk_coh_cache_item_t *item = NULL;
  if (*io_fd >= 0) {
    kido_vk_coh_dst_t *new_dst = NULL;
    int32_t irc = coh_import_dmabuf(w, io_fd, req->dst_width, req->dst_height, req->dst_stride,
                                    req->drm_fourcc, req->drm_modifier, &new_dst);
    if (irc != 0) return irc;
    item = kido_vk_coh_cache_insert(&coh->cache, client_id, req->dmabuf_cookie,
                                    req->dst_width, req->dst_height, req->dst_stride,
                                    req->drm_fourcc, req->drm_modifier, new_dst);
    if (!item) {
      coh_dst_destroy_cb(new_dst, w);
      return -ENOMEM;
    }
    coh->cache_misses++;
  } else {
    item = kido_vk_coh_cache_lookup(&coh->cache, client_id, req->dmabuf_cookie);
    if (!item || !item->user_data) return -ENOENT;
    if (!kido_vk_coh_cache_item_matches_subrect(item, req->dst_width, req->dst_height,
                                                req->dst_stride, req->drm_fourcc,
                                                req->drm_modifier)) {
      return -EINVAL;
    }
    coh->cache_hits++;
  }

  *out_slot = &coh->slots[sidx_res];
  *out_next_cand = next_slot_cand;
  *out_item = item;
  return 0;
}

static void coh_bind_compute_descriptors(worker_t *w,
                                         VkCommandBuffer cb,
                                         VkPipelineLayout pl,
                                         kido_vk_coh_slot_t *slot,
                                         VkImageView src_view,
                                         VkImageView dst_view) {
  kido_vk_seamless_t *coh = &w->seamless;
  VkDescriptorImageInfo img_infos[2] = {
      {
          .sampler = VK_NULL_HANDLE,
          .imageView = src_view,
          .imageLayout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
      },
      {
          .sampler = VK_NULL_HANDLE,
          .imageView = dst_view,
          .imageLayout = VK_IMAGE_LAYOUT_GENERAL,
      },
  };
  VkWriteDescriptorSet writes[2] = {
      {
          .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
          .dstSet = coh->round_is_push ? VK_NULL_HANDLE : slot->round_desc_set,
          .dstBinding = 0u,
          .descriptorCount = 1u,
          .descriptorType = VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE,
          .pImageInfo = &img_infos[0],
      },
      {
          .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
          .dstSet = coh->round_is_push ? VK_NULL_HANDLE : slot->round_desc_set,
          .dstBinding = 1u,
          .descriptorCount = 1u,
          .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_IMAGE,
          .pImageInfo = &img_infos[1],
      },
  };
  if (coh->round_is_push && w->pfn_cmd_push_descriptor_set != NULL) {
    w->pfn_cmd_push_descriptor_set(cb, VK_PIPELINE_BIND_POINT_COMPUTE, pl, 0u, 2u, writes);
  } else {
    vkUpdateDescriptorSets(w->device, 2u, writes, 0u, NULL);
    vkCmdBindDescriptorSets(cb, VK_PIPELINE_BIND_POINT_COMPUTE, pl, 0u, 1u,
                            &slot->round_desc_set, 0u, NULL);
  }
}

static bool coh_submit_and_reply(worker_t *w,
                                 uint64_t client_id,
                                 const kido_vk_coh_req_t *req,
                                 const coh_src_info_t *src,
                                 kido_vk_coh_slot_t *slot,
                                 uint32_t next_slot_cand,
                                 kido_vk_coh_cache_item_t *item,
                                 kido_vk_coh_src_view_t *src_view,
                                 bool use_unorm_mid,
                                 bool use_srgb_mid,
                                 bool use_mask_mid,
                                 uint64_t t_start,
                                 kido_vk_coh_resp_t *resp,
                                 int *out_sync_fd,
                                 bool *out_deferred) {
  kido_vk_seamless_t *coh = &w->seamless;
  VkCommandBuffer cb = slot->cmd_buf;
  VkResult erc = vkEndCommandBuffer(cb);
  if (erc != VK_SUCCESS) {
    if (erc == VK_ERROR_DEVICE_LOST) coh->device_lost = true;
    return false;
  }

  bool want_sync_fd = (coh->has_sync_fd && slot->sync_sem != VK_NULL_HANDLE &&
                       !slot->sync_sem_needs_recreate && w->pfn_get_sem_fd != NULL);
  VkSubmitInfo si = {
      .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
      .commandBufferCount = 1u,
      .pCommandBuffers = &cb,
      .signalSemaphoreCount = want_sync_fd ? 1u : 0u,
      .pSignalSemaphores = want_sync_fd ? &slot->sync_sem : NULL,
  };
  VkResult sres = vkQueueSubmit(w->queue, 1u, &si, slot->fence);
  if (sres != VK_SUCCESS) {
    if (sres == VK_ERROR_DEVICE_LOST) coh->device_lost = true;
    return false;
  }

  kido_vk_coh_dst_t *dst = (kido_vk_coh_dst_t *)item->user_data;
  coh->slot_next = next_slot_cand;
  w->stats.queue_submits++;
  dst->layout = VK_IMAGE_LAYOUT_GENERAL;
  dst->released_to_external = true;
  kido_vk_coh_cache_item_retain(item);
  if (src->snap) {
    slot->pinned_src_backing = NULL;
    slot->pinned_display_snap_idx = src->snap_idx;
    src->snap->active_blit_refs++;
  } else {
    src->bk->ref_count++;
    slot->pinned_src_backing = src->bk;
    slot->pinned_display_snap_idx = -1;
  }
  slot->pinned_src_view = src_view;
  slot->pinned_dst_item = item;
  slot->used_unorm_mid = use_unorm_mid;
  slot->used_srgb_mid = use_srgb_mid;
  slot->used_mask_mid = use_mask_mid;
  slot->fence_submitted = true;
  coh->inflight_count++;
  coh->blit_count++;
  if (src->is_display) coh->display_blits++;

  int sync_fd = -1;
  if (want_sync_fd) {
    VkSemaphoreGetFdInfoKHR sfi = {
        .sType = VK_STRUCTURE_TYPE_SEMAPHORE_GET_FD_INFO_KHR,
        .semaphore = slot->sync_sem,
        .handleType = VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_SYNC_FD_BIT,
    };
    if (w->pfn_get_sem_fd(w->device, &sfi, &sync_fd) == VK_SUCCESS && sync_fd >= 0) {
      (void)fcntl(sync_fd, F_SETFD, FD_CLOEXEC);
      coh->sync_fd_exports++;
    } else {
      sync_fd = -1;
      slot->sync_sem_needs_recreate = true;
    }
  }

  if (sync_fd < 0) {
    size_t cidx = 0u;
    if (coh_find_client_idx(coh, client_id, &cidx)) {
      kido_vk_coh_init_resp(&slot->pending_resp, req->op, req->seq, 0);
      slot->pending_resp.src_width = src->width;
      slot->pending_resp.src_height = src->height;
      slot->reply_pending = true;
      slot->reply_client_id = client_id;
      slot->submit_start_ns = t_start;
      coh->clients[cidx].deferred_reply_count++;
      coh->deferred_reply_slots++;
    }
    coh->fence_waits++;
    *out_deferred = true;
    kido_vk_seamless_poll_retire(w);
    return true;
  }

  uint64_t elapsed_us = (monotonic_ns() - t_start) / 1000ULL;
  if (elapsed_us > (uint64_t)UINT32_MAX) elapsed_us = (uint64_t)UINT32_MAX;

  kido_vk_coh_init_resp(resp, req->op, req->seq, 0);
  resp->src_width = src->width;
  resp->src_height = src->height;
  resp->blit_us = (uint32_t)elapsed_us;
  resp->flags = KIDO_SEAMLESS_RESP_FLAG_HAS_SYNC_FD;
  *out_sync_fd = sync_fd;
  return true;
}

static void coh_handle_register_dmabuf(worker_t *w,
                                       uint64_t client_id,
                                       const kido_vk_coh_req_t *req,
                                       int *io_fd,
                                       kido_vk_coh_resp_t *resp) {
  kido_vk_seamless_t *coh = &w->seamless;
  if (coh->device_lost || w->aux_gpu_fault) {
    kido_vk_coh_init_resp(resp, req->op, req->seq, -EIO);
    return;
  }
  kido_vk_coh_dst_t *new_dst = NULL;
  int32_t irc = coh_import_dmabuf(w, io_fd, req->dst_width, req->dst_height, req->dst_stride,
                                  req->drm_fourcc, req->drm_modifier, &new_dst);
  if (irc != 0) {
    kido_vk_coh_init_resp(resp, req->op, req->seq, irc);
    return;
  }
  kido_vk_coh_cache_item_t *item = kido_vk_coh_cache_insert(
      &coh->cache, client_id, req->dmabuf_cookie, req->dst_width, req->dst_height,
      req->dst_stride, req->drm_fourcc, req->drm_modifier, new_dst);
  if (!item) {
    coh_dst_destroy_cb(new_dst, w);
    kido_vk_coh_init_resp(resp, req->op, req->seq, -ENOMEM);
    return;
  }
  coh->cache_misses++;
  kido_vk_coh_init_resp(resp, req->op, req->seq, 0);
}

typedef struct {
  VkImageLayout src_layout;
  vk_sync_state_t src_sync;
  uint32_t clear_mask;
  VkImageLayout mid_layout;
} coh_cb_undo_t;

static int32_t coh_begin_slot_cb(worker_t *w,
                                 kido_vk_coh_slot_t *slot,
                                 const coh_src_info_t *src,
                                 coh_cb_undo_t *undo,
                                 bool *out_cb_begun) {
  if (vkResetFences(w->device, 1u, &slot->fence) != VK_SUCCESS ||
      vkResetCommandBuffer(slot->cmd_buf, 0u) != VK_SUCCESS) {
    return -EIO;
  }
  undo->src_layout = src->snap ? src->snap->layout : src->bk->mip_layouts[src->mip];
  if (!src->snap) {
    undo->src_sync = src->bk->mip_sync[src->mip];
    undo->clear_mask = src->bk->needs_clear_mip_mask;
  }
  VkCommandBufferBeginInfo cbbi = {
      .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
      .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
  };
  if (vkBeginCommandBuffer(slot->cmd_buf, &cbbi) != VK_SUCCESS) return -EIO;
  *out_cb_begun = true;
  if (!src->snap && !cmd_ensure_backing_cleared(w, slot->cmd_buf, src->bk, src->mip, 1u, NULL)) {
    (void)vkEndCommandBuffer(slot->cmd_buf);
    return -EIO;
  }
  return 0;
}

static void coh_restore_src_on_fail(const coh_src_info_t *src, const coh_cb_undo_t *undo) {
  if (src->snap) {
    src->snap->layout = undo->src_layout;
  } else if (src->bk) {
    src->bk->mip_layouts[src->mip] = undo->src_layout;
    src->bk->mip_sync[src->mip] = undo->src_sync;
    src->bk->needs_clear_mip_mask = undo->clear_mask;
  }
}

static void coh_record_compute_src_dst_acquire(worker_t *w,
                                               VkCommandBuffer cb,
                                               const coh_src_info_t *src,
                                               const kido_vk_coh_dst_t *dst,
                                               bool direct,
                                               uint32_t acq_src_qf,
                                               uint32_t acq_dst_qf) {
  if (src->snap) {
    if (src->snap->layout != VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL) {
      coh_cmd_image_barrier(w, cb, src->snap->image, src->snap->layout,
                            VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
                            VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED,
                            VK_PIPELINE_STAGE_2_TRANSFER_BIT, 0ULL,
                            VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT,
                            VK_ACCESS_2_SHADER_READ_BIT);
      src->snap->layout = VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL;
    }
  } else {
    cmd_transition_image(w, cb, src->bk, src->mip, 1u, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL);
  }
  if (direct) {
    coh_cmd_image_barrier(w, cb, dst->image, dst->layout, VK_IMAGE_LAYOUT_GENERAL,
                          acq_src_qf, acq_dst_qf,
                          VK_PIPELINE_STAGE_2_TOP_OF_PIPE_BIT, 0ULL,
                          VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT,
                          VK_ACCESS_2_SHADER_STORAGE_WRITE_BIT);
  } else {
    coh_cmd_image_barrier(w, cb, w->seamless.mask_mid_img, VK_IMAGE_LAYOUT_UNDEFINED,
                          VK_IMAGE_LAYOUT_GENERAL,
                          VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED,
                          VK_PIPELINE_STAGE_2_TRANSFER_BIT, 0ULL,
                          VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT,
                          VK_ACCESS_2_SHADER_STORAGE_WRITE_BIT);
  }
}

static void coh_record_compute_dst_release(worker_t *w,
                                           VkCommandBuffer cb,
                                           const kido_vk_coh_dst_t *dst,
                                           bool direct,
                                           bool use_blit_swizzle,
                                           uint32_t blit_w,
                                           uint32_t blit_h,
                                           uint32_t acq_src_qf,
                                           uint32_t acq_dst_qf,
                                           uint32_t ext_qf) {
  if (direct) {
    coh_cmd_image_barrier(w, cb, dst->image, VK_IMAGE_LAYOUT_GENERAL, VK_IMAGE_LAYOUT_GENERAL,
                          w->queue_family, ext_qf,
                          VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT,
                          VK_ACCESS_2_SHADER_STORAGE_WRITE_BIT,
                          VK_PIPELINE_STAGE_2_BOTTOM_OF_PIPE_BIT, 0ULL);
    return;
  }
  coh_cmd_image_barrier(w, cb, w->seamless.mask_mid_img, VK_IMAGE_LAYOUT_GENERAL,
                        VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                        VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED,
                        VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT,
                        VK_ACCESS_2_SHADER_STORAGE_WRITE_BIT,
                        VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_READ_BIT);
  coh_cmd_image_barrier(w, cb, dst->image, dst->layout, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                        acq_src_qf, acq_dst_qf,
                        VK_PIPELINE_STAGE_2_TOP_OF_PIPE_BIT, 0ULL,
                        VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT);
  if (use_blit_swizzle) {
    VkImageBlit blit = {
        .srcSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
        .srcOffsets = {{0, 0, 0}, {(int32_t)blit_w, (int32_t)blit_h, 1}},
        .dstSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
        .dstOffsets = {{0, 0, 0}, {(int32_t)blit_w, (int32_t)blit_h, 1}},
    };
    vkCmdBlitImage(cb, w->seamless.mask_mid_img, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                   dst->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &blit, VK_FILTER_NEAREST);
  } else {
    VkImageCopy reg = {
        .srcSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
        .dstSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
        .extent = {blit_w, blit_h, 1u},
    };
    vkCmdCopyImage(cb, w->seamless.mask_mid_img, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                   dst->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &reg);
  }
  coh_cmd_image_barrier(w, cb, dst->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                        VK_IMAGE_LAYOUT_GENERAL,
                        w->queue_family, ext_qf,
                        VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT,
                        VK_PIPELINE_STAGE_2_BOTTOM_OF_PIPE_BIT, 0ULL);
}

static void coh_handle_blit(worker_t *w,
                            uint64_t client_id,
                            const kido_vk_coh_req_t *req,
                            int *io_fd,
                            kido_vk_coh_resp_t *resp,
                            int *out_sync_fd,
                            bool *out_deferred) {
  *out_sync_fd = -1;
  *out_deferred = false;
  uint64_t t_start = monotonic_ns();
  kido_vk_seamless_t *coh = &w->seamless;

  int32_t err = -EIO;
  coh_src_info_t src;
  memset(&src, 0, sizeof(src));
  src.snap_idx = -1;
  kido_vk_coh_src_view_t *src_view = NULL;
  bool cb_begun = false;
  bool use_srgb_mid = false;
  bool use_unorm_mid = false;
  coh_cb_undo_t undo;
  memset(&undo, 0, sizeof(undo));

  if (coh->device_lost || w->aux_gpu_fault) goto fail;
  if (w->deferred_cb_len > 0u && !deferred_cb_drain_ready(w)) goto fail;

  err = coh_resolve_src(w, req, &src);
  if (err != 0) goto fail;

  kido_vk_coh_rect_t crop;
  if (!kido_vk_coh_resolve_crop(req, src.width, src.height, &crop)) {
    err = -EINVAL;
    goto fail;
  }

  uint16_t corner_radius = kido_vk_coh_req_corner_radius(req->flags);
  bool want_rounded = (req->flags & KIDO_SEAMLESS_REQ_FLAG_ROUNDED_MASK) != 0u;
  bool src_is_bgra8 =
      (src.vk_format == VK_FORMAT_B8G8R8A8_UNORM || src.vk_format == VK_FORMAT_B8G8R8A8_SRGB);
  uint32_t blit_w = req->dst_width;
  uint32_t blit_h = req->dst_height;
  bool same_size = (crop.w == blit_w && crop.h == blit_h);
  bool crop_is_interior = (crop.x > 0u || crop.y > 0u ||
                           crop.x + crop.w < src.width || crop.y + crop.h < src.height);

  bool use_rounded = want_rounded;
  bool prefer_copy = (!use_rounded && src_is_bgra8 && same_size &&
                      (src.is_srgb || w->driver_id != VK_DRIVER_ID_ARM_PROPRIETARY));
  bool src_can_linear_filter = false;
  if (use_rounded) {
    if (!coh_src_supports_compute_sample(&src) || !coh_ensure_rounded_pipeline(w)) {
      err = -EINVAL;
      goto fail;
    }
  } else if (src.snap) {
    VkFormatProperties sp;
    memset(&sp, 0, sizeof(sp));
    vkGetPhysicalDeviceFormatProperties(w->phys_dev, src.snap->vk_format, &sp);
    src_can_linear_filter =
        (sp.optimalTilingFeatures & VK_FORMAT_FEATURE_SAMPLED_IMAGE_FILTER_LINEAR_BIT) != 0u;
    if (!prefer_copy && (sp.optimalTilingFeatures & VK_FORMAT_FEATURE_BLIT_SRC_BIT) == 0u) {
      if (src_is_bgra8 && same_size) {
        prefer_copy = true;
      } else {
        err = -EINVAL;
        goto fail;
      }
    }
  } else if (!coh_src_backing_is_blittable(w, src.bk, !prefer_copy, &src_can_linear_filter)) {
    if (src_is_bgra8 && same_size &&
        coh_src_backing_is_blittable(w, src.bk, false, &src_can_linear_filter)) {
      prefer_copy = true;
    } else {
      err = -EINVAL;
      goto fail;
    }
  }

  kido_vk_coh_slot_t *slot = NULL;
  uint32_t next_slot_cand = 0u;
  kido_vk_coh_cache_item_t *item = NULL;
  err = coh_acquire_slot_and_dst(w, client_id, req, io_fd, &slot, &next_slot_cand, &item);
  if (err != 0) goto fail;

  kido_vk_coh_dst_t *dst = (kido_vk_coh_dst_t *)item->user_data;
  bool direct_round = use_rounded && dst->storage_view != VK_NULL_HANDLE &&
                      coh->round_pipe_unknown != VK_NULL_HANDLE;
  bool use_mask_mid = use_rounded && !direct_round;
  bool exact_copy = !use_rounded && (prefer_copy || (src_is_bgra8 && same_size && !dst->can_blit_dst));
  use_srgb_mid = (!use_rounded && !exact_copy && src.is_srgb);
  use_unorm_mid = (!use_rounded && !exact_copy && !src.is_srgb && !dst->can_blit_dst);

  if (use_mask_mid) {
    if (!dst->can_blit_dst ||
        (coh->round_pipe_rgba8 == VK_NULL_HANDLE && coh->round_pipe_unknown == VK_NULL_HANDLE)) {
      err = -EINVAL;
      goto fail;
    }
    err = coh_ensure_mask_mid_image(w, blit_w, blit_h);
    if (err != 0) goto fail;
  }
  if (use_srgb_mid) {
    err = coh_ensure_mid_image(w, true, blit_w, blit_h);
    if (err != 0) goto fail;
  }
  if (use_unorm_mid) {
    err = coh_ensure_mid_image(w, false, blit_w, blit_h);
    if (err != 0) goto fail;
  }

  VkImageView round_src_vk_view = VK_NULL_HANDLE;
  if (use_rounded) {
    if (src.snap) {
      round_src_vk_view = src.snap->view;
    } else {
      src_view = coh_src_view_create(w, src.bk, src.mip, src.layer);
      if (!src_view) {
        err = -ENOMEM;
        goto fail;
      }
      round_src_vk_view = src_view->view;
    }
  }

  undo.mid_layout = use_srgb_mid ? coh->srgb_mid_layout
                                 : (use_unorm_mid ? coh->unorm_mid_layout
                                                  : VK_IMAGE_LAYOUT_UNDEFINED);
  err = coh_begin_slot_cb(w, slot, &src, &undo, &cb_begun);
  if (err != 0) goto fail;
  VkCommandBuffer cb = slot->cmd_buf;

  uint32_t ext_qf = w->has_queue_family_foreign ? VK_QUEUE_FAMILY_FOREIGN_EXT
                                                : VK_QUEUE_FAMILY_EXTERNAL;
  uint32_t acq_src_qf = dst->released_to_external ? ext_qf : VK_QUEUE_FAMILY_IGNORED;
  uint32_t acq_dst_qf = dst->released_to_external ? w->queue_family : VK_QUEUE_FAMILY_IGNORED;
  VkPipelineStageFlags2 acq_src_stage = VK_PIPELINE_STAGE_2_TOP_OF_PIPE_BIT;
  VkAccessFlags2 acq_src_acc = 0ULL;

  if (use_rounded) {
    coh_record_compute_src_dst_acquire(w, cb, &src, dst, direct_round, acq_src_qf, acq_dst_qf);

    kido_vk_coh_round_pc_t pc = {
        .src_x = crop.x,
        .src_y = crop.y,
        .src_w = crop.w,
        .src_h = crop.h,
        .dst_w = blit_w,
        .dst_h = blit_h,
        .radius_px = (float)corner_radius,
        .flags = (src.is_srgb ? KIDO_SEAMLESS_ROUND_PC_LINEAR_TO_SRGB : 0u) |
                 (src.is_display ? KIDO_SEAMLESS_ROUND_PC_FORCE_OPAQUE : 0u),
    };
    VkImageView compute_dst_view = direct_round ? dst->storage_view : coh->mask_mid_view;
    VkPipeline compute_pipe = direct_round
                                  ? coh->round_pipe_unknown
                                  : (coh->round_pipe_rgba8 != VK_NULL_HANDLE
                                         ? coh->round_pipe_rgba8
                                         : coh->round_pipe_unknown);
    vkCmdBindPipeline(cb, VK_PIPELINE_BIND_POINT_COMPUTE, compute_pipe);
    coh_bind_compute_descriptors(w, cb, coh->round_pl, slot, round_src_vk_view, compute_dst_view);
    vkCmdPushConstants(cb, coh->round_pl, VK_SHADER_STAGE_COMPUTE_BIT, 0u,
                       (uint32_t)sizeof(pc), &pc);
    vkCmdDispatch(cb, (blit_w + 15u) / 16u, (blit_h + 7u) / 8u, 1u);
    coh_record_compute_dst_release(w, cb, dst, direct_round, true, blit_w, blit_h,
                                   acq_src_qf, acq_dst_qf, ext_qf);
  } else {
    if (src.snap) {
      if (src.snap->layout != VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL) {
        coh_cmd_image_barrier(w, cb, src.snap->image, src.snap->layout,
                              VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                              VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED,
                              VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT |
                                  VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                              0ULL,
                              VK_PIPELINE_STAGE_2_TRANSFER_BIT,
                              VK_ACCESS_2_TRANSFER_READ_BIT);
        src.snap->layout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
      }
    } else {
      cmd_transition_image(w, cb, src.bk, src.mip, 1u, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL);
    }

    VkFilter blit_filter =
        (same_size || !src_can_linear_filter || crop_is_interior) ? VK_FILTER_NEAREST
                                                                  : VK_FILTER_LINEAR;

    if (exact_copy) {
      coh_cmd_image_barrier(w, cb, dst->image, dst->layout, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                            acq_src_qf, acq_dst_qf,
                            acq_src_stage, acq_src_acc,
                            VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT);
      VkImageCopy reg = {
          .srcSubresource = {
              .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
              .mipLevel = src.mip,
              .baseArrayLayer = src.layer,
              .layerCount = 1u,
          },
          .srcOffset = {(int32_t)crop.x, (int32_t)crop.y, 0},
          .dstSubresource = {
              .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
              .mipLevel = 0u,
              .baseArrayLayer = 0u,
              .layerCount = 1u,
          },
          .dstOffset = {0, 0, 0},
          .extent = {blit_w, blit_h, 1u},
      };
      vkCmdCopyImage(cb, src.image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                     dst->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &reg);
    } else if (use_srgb_mid || use_unorm_mid) {
      VkImage mid_img = use_srgb_mid ? coh->srgb_mid_img : coh->unorm_mid_img;
      VkImageLayout *mid_lay = use_srgb_mid ? &coh->srgb_mid_layout : &coh->unorm_mid_layout;
      coh_cmd_image_barrier(w, cb, mid_img, *mid_lay, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                            VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED,
                            VK_PIPELINE_STAGE_2_TRANSFER_BIT, 0ULL,
                            VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT);
      VkImageBlit blit = {
          .srcSubresource = {
              .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
              .mipLevel = src.mip,
              .baseArrayLayer = src.layer,
              .layerCount = 1u,
          },
          .srcOffsets = {
              {(int32_t)crop.x, (int32_t)crop.y, 0},
              {(int32_t)(crop.x + crop.w), (int32_t)(crop.y + crop.h), 1},
          },
          .dstSubresource = {
              .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
              .mipLevel = 0u,
              .baseArrayLayer = 0u,
              .layerCount = 1u,
          },
          .dstOffsets = {{0, 0, 0}, {(int32_t)blit_w, (int32_t)blit_h, 1}},
      };
      vkCmdBlitImage(cb, src.image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                     mid_img, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &blit, blit_filter);
      coh_cmd_image_barrier(w, cb, mid_img, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                            VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                            VK_QUEUE_FAMILY_IGNORED, VK_QUEUE_FAMILY_IGNORED,
                            VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT,
                            VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_READ_BIT);
      *mid_lay = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;

      coh_cmd_image_barrier(w, cb, dst->image, dst->layout, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                            acq_src_qf, acq_dst_qf,
                            acq_src_stage, acq_src_acc,
                            VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT);
      VkImageCopy reg = {
          .srcSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
          .dstSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1u},
          .extent = {blit_w, blit_h, 1u},
      };
      vkCmdCopyImage(cb, mid_img, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                     dst->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &reg);
    } else {
      coh_cmd_image_barrier(w, cb, dst->image, dst->layout, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                            acq_src_qf, acq_dst_qf,
                            acq_src_stage, acq_src_acc,
                            VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT);
      VkImageBlit blit = {
          .srcSubresource = {
              .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
              .mipLevel = src.mip,
              .baseArrayLayer = src.layer,
              .layerCount = 1u,
          },
          .srcOffsets = {
              {(int32_t)crop.x, (int32_t)crop.y, 0},
              {(int32_t)(crop.x + crop.w), (int32_t)(crop.y + crop.h), 1},
          },
          .dstSubresource = {
              .aspectMask = VK_IMAGE_ASPECT_COLOR_BIT,
              .mipLevel = 0u,
              .baseArrayLayer = 0u,
              .layerCount = 1u,
          },
          .dstOffsets = {{0, 0, 0}, {(int32_t)blit_w, (int32_t)blit_h, 1}},
      };
      vkCmdBlitImage(cb, src.image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                     dst->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1u, &blit, blit_filter);
    }

    coh_cmd_image_barrier(w, cb, dst->image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                          VK_IMAGE_LAYOUT_GENERAL,
                          w->queue_family, ext_qf,
                          VK_PIPELINE_STAGE_2_TRANSFER_BIT, VK_ACCESS_2_TRANSFER_WRITE_BIT,
                          VK_PIPELINE_STAGE_2_BOTTOM_OF_PIPE_BIT, 0ULL);
  }

  if (!coh_submit_and_reply(w, client_id, req, &src, slot, next_slot_cand, item, src_view,
                            use_unorm_mid, use_srgb_mid, use_mask_mid, t_start, resp,
                            out_sync_fd, out_deferred)) {
    err = -EIO;
    goto fail;
  }
  if (direct_round) coh->rounded_direct_blits++;
  if (use_mask_mid) coh->rounded_mid_blits++;
  return;

fail:
  if (src_view) coh_src_view_release(w, src_view);
  if (cb_begun) {
    coh_restore_src_on_fail(&src, &undo);
    if (use_srgb_mid) coh->srgb_mid_layout = undo.mid_layout;
    if (use_unorm_mid) coh->unorm_mid_layout = undo.mid_layout;
  }
  kido_vk_coh_init_resp(resp, req->op, req->seq, err);
  resp->src_width = src.width;
  resp->src_height = src.height;
}

static void coh_handle_matte_blit(worker_t *w,
                                  uint64_t client_id,
                                  const kido_vk_seamless_matte_req_t *mreq,
                                  int *io_fd,
                                  kido_vk_coh_resp_t *resp,
                                  int *out_sync_fd,
                                  bool *out_deferred) {
  *out_sync_fd = -1;
  *out_deferred = false;
  uint64_t t_start = monotonic_ns();
  kido_vk_seamless_t *coh = &w->seamless;
  const kido_vk_coh_req_t *req = &mreq->base;

  int32_t err = -EIO;
  coh_src_info_t src;
  memset(&src, 0, sizeof(src));
  src.snap_idx = -1;
  kido_vk_coh_src_view_t *src_view = NULL;
  bool cb_begun = false;
  coh_cb_undo_t undo;
  memset(&undo, 0, sizeof(undo));

  if (coh->device_lost || w->aux_gpu_fault) goto fail;
  if (w->deferred_cb_len > 0u && !deferred_cb_drain_ready(w)) goto fail;

  err = coh_resolve_src(w, req, &src);
  if (err != 0) goto fail;
  if (!coh_src_supports_compute_sample(&src) || !coh_ensure_matte_pipeline(w)) {
    err = -EINVAL;
    goto fail;
  }

  /* Explicitly classify supported source pixel formats (linear FP vs sRGB). */
  uint32_t fmt_flags = 0u;
  switch (src.vk_format) {
  case VK_FORMAT_B8G8R8A8_UNORM:
  case VK_FORMAT_R8G8B8A8_UNORM:
    fmt_flags = 0u;
    break;
  case VK_FORMAT_B8G8R8A8_SRGB:
  case VK_FORMAT_R8G8B8A8_SRGB:
    fmt_flags = KIDO_SEAMLESS_MATTE_SRC_REENCODE_SRGB;
    break;
  case VK_FORMAT_R16G16B16A16_SFLOAT:
  case VK_FORMAT_R32G32B32A32_SFLOAT:
    fmt_flags = KIDO_SEAMLESS_MATTE_SRC_LINEAR_BLEND;
    break;
  default:
    err = -EINVAL;
    goto fail;
  }

  kido_vk_coh_rect_t crop;
  if (!kido_vk_coh_resolve_crop(req, src.width, src.height, &crop)) {
    err = -EINVAL;
    goto fail;
  }

  uint32_t blit_w = req->dst_width;
  uint32_t blit_h = req->dst_height;
  kido_vk_seamless_matte_pc_t pc = {
      .src_x = crop.x,
      .src_y = crop.y,
      .src_w = crop.w,
      .src_h = crop.h,
      .dst_w = blit_w,
      .dst_h = blit_h,
      .body_x = mreq->body_x,
      .body_y = mreq->body_y,
      .body_w = mreq->body_w,
      .body_h = mreq->body_h,
      .r_tl = mreq->r_tl,
      .r_tr = mreq->r_tr,
      .r_br = mreq->r_br,
      .r_bl = mreq->r_bl,
      .apron_r = mreq->apron_r,
      .apron_g = mreq->apron_g,
      .apron_b = mreq->apron_b,
      .flags = (mreq->matte_flags & KIDO_SEAMLESS_MATTE_CLIENT_FLAGS) | fmt_flags,
  };
  if (!kido_vk_seamless_matte_prepare(&pc)) {
    err = -EINVAL;
    goto fail;
  }

  kido_vk_coh_slot_t *slot = NULL;
  uint32_t next_slot_cand = 0u;
  kido_vk_coh_cache_item_t *item = NULL;
  err = coh_acquire_slot_and_dst(w, client_id, req, io_fd, &slot, &next_slot_cand, &item);
  if (err != 0) goto fail;

  kido_vk_coh_dst_t *dst = (kido_vk_coh_dst_t *)item->user_data;
  bool direct_matte = (dst->storage_view != VK_NULL_HANDLE &&
                       coh->matte_pipe_unknown != VK_NULL_HANDLE);
  bool use_mask_mid = !direct_matte;
  if (use_mask_mid) {
    if (coh->matte_pipe_rgba8 == VK_NULL_HANDLE && coh->matte_pipe_unknown == VK_NULL_HANDLE) {
      err = -EINVAL;
      goto fail;
    }
    err = coh_ensure_mask_mid_image(w, blit_w, blit_h);
    if (err != 0) goto fail;
    /* Staging image is R8G8B8A8_UNORM copied raw into B8G8R8A8_UNORM dst; swizzle RB in shader. */
    pc.flags |= KIDO_SEAMLESS_MATTE_SWAP_RB;
  }

  VkImageView src_vk_view = VK_NULL_HANDLE;
  if (src.snap) {
    src_vk_view = src.snap->view;
  } else {
    src_view = coh_src_view_create(w, src.bk, src.mip, src.layer);
    if (!src_view) {
      err = -ENOMEM;
      goto fail;
    }
    src_vk_view = src_view->view;
  }

  err = coh_begin_slot_cb(w, slot, &src, &undo, &cb_begun);
  if (err != 0) goto fail;
  VkCommandBuffer cb = slot->cmd_buf;

  uint32_t ext_qf = w->has_queue_family_foreign ? VK_QUEUE_FAMILY_FOREIGN_EXT
                                                : VK_QUEUE_FAMILY_EXTERNAL;
  uint32_t acq_src_qf = dst->released_to_external ? ext_qf : VK_QUEUE_FAMILY_IGNORED;
  uint32_t acq_dst_qf = dst->released_to_external ? w->queue_family : VK_QUEUE_FAMILY_IGNORED;
  coh_record_compute_src_dst_acquire(w, cb, &src, dst, direct_matte, acq_src_qf, acq_dst_qf);

  VkImageView compute_dst_view = direct_matte ? dst->storage_view : coh->mask_mid_view;
  VkPipeline compute_pipe = direct_matte
                                ? coh->matte_pipe_unknown
                                : (coh->matte_pipe_rgba8 != VK_NULL_HANDLE
                                       ? coh->matte_pipe_rgba8
                                       : coh->matte_pipe_unknown);
  vkCmdBindPipeline(cb, VK_PIPELINE_BIND_POINT_COMPUTE, compute_pipe);
  coh_bind_compute_descriptors(w, cb, coh->matte_pl, slot, src_vk_view, compute_dst_view);
  vkCmdPushConstants(cb, coh->matte_pl, VK_SHADER_STAGE_COMPUTE_BIT, 0u,
                     (uint32_t)sizeof(pc), &pc);
  vkCmdDispatch(cb, (blit_w + 15u) / 16u, (blit_h + 7u) / 8u, 1u);
  coh_record_compute_dst_release(w, cb, dst, direct_matte, false, blit_w, blit_h,
                                 acq_src_qf, acq_dst_qf, ext_qf);

  if (!coh_submit_and_reply(w, client_id, req, &src, slot, next_slot_cand, item, src_view,
                            false, false, use_mask_mid, t_start, resp,
                            out_sync_fd, out_deferred)) {
    err = -EIO;
    goto fail;
  }
  if (direct_matte) {
    coh->matte_direct_blits++;
  } else {
    coh->matte_mid_blits++;
  }
  return;

fail:
  if (src_view) coh_src_view_release(w, src_view);
  if (cb_begun) coh_restore_src_on_fail(&src, &undo);
  kido_vk_coh_init_resp(resp, req->op, req->seq, err);
  resp->src_width = src.width;
  resp->src_height = src.height;
}

static void coh_close_client_at(worker_t *w, size_t idx) {
  kido_vk_seamless_t *coh = &w->seamless;
  if (idx >= coh->client_count) return;
  uint64_t cid = coh->clients[idx].client_id;
  if (coh->clients[idx].fd >= 0) {
    close(coh->clients[idx].fd);
  }
  if (idx + 1u < coh->client_count) {
    coh->clients[idx] = coh->clients[coh->client_count - 1u];
  }
  coh->clients[coh->client_count - 1u] = (kido_vk_coh_client_t){.fd = -1, .client_id = 0ULL};
  coh->client_count--;

  if (cid != 0ULL) {
    for (uint32_t i = 0u; i < KIDO_SEAMLESS_BLIT_SLOTS; i++) {
      if (coh->slots[i].reply_pending && coh->slots[i].reply_client_id == cid) {
        coh->slots[i].reply_pending = false;
        coh->slots[i].reply_client_id = 0ULL;
        if (coh->deferred_reply_slots > 0u) coh->deferred_reply_slots--;
      }
    }
    (void)kido_vk_coh_cache_evict_client(&coh->cache, cid);
  }
  if (coh->client_count == 0u) {
    coh->display_snap_active = -1;
    coh->display_snap_pending = false;
  }
}

bool kido_vk_seamless_init(worker_t *w, const char *sock_path) {
  if (!w || !sock_path || sock_path[0] == '\0') return false;
  kido_vk_seamless_t *coh = &w->seamless;
  memset(coh, 0, sizeof(*coh));
  coh->sock.listen_fd = -1;
  coh->sock.lock_fd = -1;
  coh->display_snap_active = -1;
  for (size_t i = 0u; i < KIDO_SEAMLESS_MAX_CLIENTS; i++) {
    coh->clients[i].fd = -1;
    coh->clients[i].client_id = 0ULL;
  }
  for (uint32_t i = 0u; i < KIDO_SEAMLESS_BLIT_SLOTS; i++) {
    coh->slots[i].pinned_display_snap_idx = -1;
  }

  if (!w->has_graphics || !w->has_dmabuf_ext || !w->pfn_get_mem_fd_props) {
    fprintf(stderr,
            "kido-vk-worker: --seamless-sock requires Vulkan graphics and DMA-BUF import support\n");
    return false;
  }

  size_t plen = strlen(sock_path);
  if (plen == 0u || plen >= KIDO_SEAMLESS_SOCK_PATH_MAX) {
    fprintf(stderr, "kido-vk-worker: --seamless-sock path length invalid\n");
    return false;
  }

  if (!kido_vk_coh_cache_init(&coh->cache, KIDO_SEAMLESS_MAX_CACHED_DMABUFS, coh_dst_destroy_cb, w)) {
    fprintf(stderr, "kido-vk-worker: seamless cache init failed\n");
    return false;
  }

  coh_query_modifiers(w, coh);
  if ((w->has_drm_mod_ext && coh->mod_count == 0u) ||
      (!w->has_drm_mod_ext && !coh->linear_fallback_importable)) {
    fprintf(stderr, "kido-vk-worker: seamless found no importable AR24 DMA-BUF format support\n");
    kido_vk_coh_cache_destroy(&coh->cache);
    return false;
  }
  coh->has_sync_fd = coh_check_sync_fd_support(w);

  for (uint32_t i = 0u; i < KIDO_SEAMLESS_BLIT_SLOTS; i++) {
    kido_vk_coh_slot_t *s = &coh->slots[i];
    VkCommandBufferAllocateInfo cbai = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
        .commandPool = w->cmd_pool,
        .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
        .commandBufferCount = 1u,
    };
    VkFenceCreateInfo fci = {
        .sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO,
        .flags = VK_FENCE_CREATE_SIGNALED_BIT,
    };
    if (vkAllocateCommandBuffers(w->device, &cbai, &s->cmd_buf) != VK_SUCCESS ||
        vkCreateFence(w->device, &fci, NULL, &s->fence) != VK_SUCCESS) {
      fprintf(stderr, "kido-vk-worker: seamless failed to allocate blit slot %u\n", i);
      kido_vk_seamless_destroy(w, true);
      return false;
    }
    if (coh->has_sync_fd) {
      s->sync_sem = coh_create_sync_sem(w->device);
      if (s->sync_sem == VK_NULL_HANDLE) {
        coh->has_sync_fd = false;
      }
    }
  }

  for (uint32_t i = 0u; i < 2u; i++) {
    kido_vk_coh_display_snap_t *ds = &coh->display_snaps[i];
    VkCommandBufferAllocateInfo cbai = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
        .commandPool = w->cmd_pool,
        .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
        .commandBufferCount = 1u,
    };
    VkFenceCreateInfo fci = {
        .sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO,
        .flags = VK_FENCE_CREATE_SIGNALED_BIT,
    };
    if (vkAllocateCommandBuffers(w->device, &cbai, &ds->copy_cb) != VK_SUCCESS ||
        vkCreateFence(w->device, &fci, NULL, &ds->copy_fence) != VK_SUCCESS) {
      fprintf(stderr, "kido-vk-worker: seamless failed to allocate display snapshot slot %u\n", i);
      kido_vk_seamless_destroy(w, true);
      return false;
    }
  }

  if (pipe2(g_coh_sig_pipe, O_NONBLOCK | O_CLOEXEC) != 0) {
    fprintf(stderr, "kido-vk-worker: seamless signal pipe creation failed: %s\n", strerror(errno));
    kido_vk_seamless_destroy(w, true);
    return false;
  }

  int brc = kido_vk_coh_bind_socket_ex(sock_path, &coh->sock);
  if (brc != 0) {
    fprintf(stderr, "kido-vk-worker: --seamless-sock bind(%s) failed: %s\n",
            sock_path, strerror(-brc));
    kido_vk_seamless_destroy(w, true);
    return false;
  }

  coh->enabled = true;

  g_coh_stop_requested = 0;
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = coh_sig_handler;
  sa.sa_flags = SA_RESETHAND;
  (void)sigaction(SIGTERM, &sa, NULL);
  (void)sigaction(SIGINT, &sa, NULL);

  size_t storage_mods = 0u;
  for (size_t i = 0u; i < coh->mod_count; i++) {
    if (coh->mods[i].can_storage_dst) storage_mods++;
  }
  fprintf(stderr,
          "kido-vk-worker: seamless DMA-BUF server active on %s "
          "(drm_mod=%u mods=%zu storage_mods=%zu foreign_qf=%u sync_fd=%u cache_cap=%u)\n",
          coh->sock.sock_path, w->has_drm_mod_ext ? 1u : 0u, coh->mod_count, storage_mods,
          w->has_queue_family_foreign ? 1u : 0u, coh->has_sync_fd ? 1u : 0u,
          KIDO_SEAMLESS_MAX_CACHED_DMABUFS);
  return true;
}

bool kido_vk_seamless_has_inflight_backing(const worker_t *w, const vk_image_backing_t *bk) {
  if (!w || !bk || !w->seamless.enabled) return false;
  const kido_vk_seamless_t *coh = &w->seamless;
  for (uint32_t i = 0u; i < KIDO_SEAMLESS_BLIT_SLOTS; i++) {
    if (coh->slots[i].fence_submitted && coh->slots[i].pinned_src_backing == bk) {
      return true;
    }
  }
  for (uint32_t i = 0u; i < 2u; i++) {
    if (coh->display_snaps[i].copy_submitted && coh->display_snaps[i].copy_src_backing == bk) {
      return true;
    }
  }
  return false;
}

bool kido_vk_seamless_drain_backing(worker_t *w, const vk_image_backing_t *bk) {
  if (!w || !bk || !w->seamless.enabled || !w->device) return true;
  kido_vk_seamless_poll_retire(w);
  kido_vk_seamless_t *coh = &w->seamless;
  if (coh->device_lost) return false;
  uint64_t wait_ns = worker_fence_timeout_ns(w);
  for (uint32_t i = 0u; i < KIDO_SEAMLESS_BLIT_SLOTS; i++) {
    kido_vk_coh_slot_t *s = &coh->slots[i];
    if (s->fence_submitted && s->pinned_src_backing == bk) {
      if (!coh_wait_slot_timeout(w, s, wait_ns, NULL)) {
        return false;
      }
    }
  }
  for (uint32_t i = 0u; i < 2u; i++) {
    kido_vk_coh_display_snap_t *ds = &coh->display_snaps[i];
    if (ds->copy_submitted && ds->copy_src_backing == bk) {
      if (!coh_wait_display_snap_copy(w, ds, wait_ns, NULL)) {
        return false;
      }
    }
  }
  return !coh->device_lost;
}

static void coh_fail_deferred_reply(worker_t *w, kido_vk_coh_slot_t *slot, int32_t err_status) {
  if (!w || !slot || !slot->reply_pending) return;
  kido_vk_seamless_t *coh = &w->seamless;
  uint64_t cid = slot->reply_client_id;
  kido_vk_coh_resp_t resp = slot->pending_resp;
  resp.status = err_status;
  resp.flags = 0u;
  resp.blit_us = 0u;

  slot->reply_pending = false;
  slot->reply_client_id = 0ULL;
  if (coh->deferred_reply_slots > 0u) coh->deferred_reply_slots--;

  size_t cidx = 0u;
  if (coh_find_client_idx(coh, cid, &cidx)) {
    if (coh->clients[cidx].deferred_reply_count > 0u) {
      coh->clients[cidx].deferred_reply_count--;
    }
    if (!kido_vk_coh_send_resp(coh->clients[cidx].fd, &resp, -1)) {
      coh_close_client_at(w, cidx);
    }
  }
}

void kido_vk_seamless_poll_retire(worker_t *w) {
  if (!w || !w->seamless.enabled || !w->device) return;
  kido_vk_seamless_t *coh = &w->seamless;
  bool any_snap_copy = coh->display_snaps[0].copy_submitted || coh->display_snaps[1].copy_submitted;
  if (coh->inflight_count == 0u && coh->deferred_reply_slots == 0u && !any_snap_copy) return;

  for (uint32_t i = 0u; i < KIDO_SEAMLESS_BLIT_SLOTS; i++) {
    kido_vk_coh_slot_t *s = &coh->slots[i];
    if (coh->device_lost) {
      /* Preserve Vulkan pins on lost device, but never strand deferred replies. */
      if (s->reply_pending) {
        coh_fail_deferred_reply(w, s, -EIO);
      }
      continue;
    }
    if (!s->fence_submitted) continue;
    if (s->fence == VK_NULL_HANDLE) {
      coh_finish_retired_slot(w, s);
      continue;
    }
    VkResult fst = vkGetFenceStatus(w->device, s->fence);
    if (fst == VK_SUCCESS) {
      coh_finish_retired_slot(w, s);
    } else if (fst == VK_ERROR_DEVICE_LOST) {
      coh->device_lost = true;
      for (uint32_t j = 0u; j < KIDO_SEAMLESS_BLIT_SLOTS; j++) {
        if (coh->slots[j].reply_pending) {
          coh_fail_deferred_reply(w, &coh->slots[j], -EIO);
        }
      }
      break;
    }
  }
  if (!coh->device_lost) {
    for (uint32_t i = 0u; i < 2u; i++) {
      kido_vk_coh_display_snap_t *ds = &coh->display_snaps[i];
      if (!ds->copy_submitted) continue;
      VkResult fst = vkGetFenceStatus(w->device, ds->copy_fence);
      if (fst == VK_SUCCESS) {
        coh_finish_display_snap_copy(w, ds);
      } else if (fst == VK_ERROR_DEVICE_LOST) {
        coh->device_lost = true;
        for (uint32_t j = 0u; j < KIDO_SEAMLESS_BLIT_SLOTS; j++) {
          if (coh->slots[j].reply_pending) {
            coh_fail_deferred_reply(w, &coh->slots[j], -EIO);
          }
        }
        break;
      }
    }
  }
}

bool kido_vk_seamless_drain_timeout(worker_t *w, uint64_t timeout_ms, bool *out_timed_out) {
  if (out_timed_out) *out_timed_out = false;
  if (!w || !w->seamless.enabled || !w->device) return true;
  kido_vk_seamless_t *coh = &w->seamless;

  kido_vk_seamless_poll_retire(w);
  if (coh->device_lost) return false;

  bool has_deadline = (timeout_ms > 0ULL);
  uint64_t deadline_ns = 0ULL;
  if (has_deadline) {
    uint64_t now = monotonic_ns();
    uint64_t add = (timeout_ms > UINT64_MAX / 1000000ULL) ? UINT64_MAX
                                                          : (timeout_ms * 1000000ULL);
    deadline_ns = (add > UINT64_MAX - now) ? UINT64_MAX : (now + add);
  }

  for (uint32_t i = 0u; i < KIDO_SEAMLESS_BLIT_SLOTS; i++) {
    kido_vk_coh_slot_t *s = &coh->slots[i];
    if (!s->fence_submitted) {
      if (s->pinned_src_backing || s->pinned_src_view || s->pinned_dst_item ||
          s->pinned_display_snap_idx >= 0 || s->reply_pending || s->sync_sem_needs_recreate) {
        coh_finish_retired_slot(w, s);
      }
      continue;
    }
    uint64_t wait_ns = worker_fence_timeout_ns(w);
    if (has_deadline) {
      uint64_t now = monotonic_ns();
      if (now >= deadline_ns) {
        if (out_timed_out) *out_timed_out = true;
        return false;
      }
      wait_ns = deadline_ns - now;
    }
    if (!coh_wait_slot_timeout(w, s, wait_ns, out_timed_out)) {
      return false;
    }
  }
  for (uint32_t i = 0u; i < 2u; i++) {
    kido_vk_coh_display_snap_t *ds = &coh->display_snaps[i];
    if (!ds->copy_submitted) {
      if (ds->copy_src_backing) coh_finish_display_snap_copy(w, ds);
      continue;
    }
    uint64_t wait_ns = worker_fence_timeout_ns(w);
    if (has_deadline) {
      uint64_t now = monotonic_ns();
      if (now >= deadline_ns) {
        if (out_timed_out) *out_timed_out = true;
        return false;
      }
      wait_ns = deadline_ns - now;
    }
    if (!coh_wait_display_snap_copy(w, ds, wait_ns, out_timed_out)) {
      return false;
    }
  }
  return !coh->device_lost && coh->inflight_count == 0u &&
         !coh->display_snaps[0].copy_submitted && !coh->display_snaps[1].copy_submitted;
}

bool kido_vk_seamless_drain(worker_t *w) {
  if (!w || !w->seamless.enabled) return true;
  uint64_t ms = (w->fence_timeout_ms > 0ULL) ? w->fence_timeout_ms : KMTL_DEF_FENCE_MS;
  return kido_vk_seamless_drain_timeout(w, ms, NULL);
}

nfds_t kido_vk_seamless_fill_pollfds(const worker_t *w, struct pollfd *pfds, nfds_t cap) {
  if (!w || !w->seamless.enabled || !pfds || cap == 0u) return 0u;
  const kido_vk_seamless_t *coh = &w->seamless;
  nfds_t n = 0u;
  if (g_coh_sig_pipe[0] >= 0 && n < cap) {
    pfds[n++] = (struct pollfd){.fd = g_coh_sig_pipe[0], .events = POLLIN, .revents = 0};
  }
  if (coh->sock.listen_fd >= 0 && n < cap) {
    pfds[n++] = (struct pollfd){.fd = coh->sock.listen_fd, .events = POLLIN, .revents = 0};
  }
  for (size_t i = 0u; i < coh->client_count && n < cap; i++) {
    if (coh->clients[i].fd >= 0 && coh->clients[i].deferred_reply_count == 0u) {
      pfds[n++] = (struct pollfd){.fd = coh->clients[i].fd, .events = POLLIN, .revents = 0};
    }
  }
  return n;
}

void kido_vk_seamless_service_nonblock(worker_t *w) {
  if (!w || !w->seamless.enabled) return;
  kido_vk_seamless_t *coh = &w->seamless;
  kido_vk_seamless_poll_retire(w);

  /* Retry any deferred display snapshot once prior CBs/fences settle so burst tail frames are never lost. */
  if (coh->display_snap_pending && coh->client_count > 0u &&
      coh->display_backing != NULL && !coh->device_lost && !coh->quarantine_vk &&
      !w->aux_gpu_fault) {
    if (w->deferred_cb_len > 0u) (void)deferred_cb_drain_ready(w);
    if (coh_snapshot_display_backing(w)) {
      coh->display_present_seq++;
      if (coh->display_present_seq == 0u) coh->display_present_seq = 1u;
    }
  }

  /* Accept pending connections with strict same-UID SO_PEERCRED verification. */
  if (coh->sock.listen_fd >= 0) {
    uid_t my_uid = geteuid();
    for (uint32_t acc = 0u; acc < KIDO_SEAMLESS_MAX_CLIENTS; acc++) {
      int cfd = -1;
      int arc = kido_vk_coh_accept_client(coh->sock.listen_fd, my_uid, &cfd);
      if (arc == -EAGAIN || arc == -EWOULDBLOCK) break;
      if (arc == -EACCES) continue;
      if (arc != 0 || cfd < 0) break;
      if (coh->client_count >= KIDO_SEAMLESS_MAX_CLIENTS) {
        close(cfd);
        continue;
      }
      uint64_t cid = ++coh->next_client_id;
      if (cid == 0ULL) cid = ++coh->next_client_id;
      coh->clients[coh->client_count++] = (kido_vk_coh_client_t){
          .fd = cfd,
          .client_id = cid,
          .deferred_reply_count = 0u,
      };
      if (coh->display_backing != NULL && coh->display_snap_active < 0) {
        (void)coh_snapshot_display_backing(w);
      }
    }
  }

  /* Service ready client messages (bounded per pass to avoid starving VMM RPCs). */
  uint32_t budget = KIDO_SEAMLESS_MAX_BATCH_REQS;
  size_t i = 0u;
  while (i < coh->client_count && budget > 0u) {
    kido_vk_coh_client_t *cli = &coh->clients[i];
    if (cli->deferred_reply_count > 0u) {
      i++;
      continue;
    }
    uint64_t cli_id = cli->client_id;
    bool drop_client = false;
    while (budget > 0u) {
      if (i >= coh->client_count || coh->clients[i].client_id != cli_id ||
          coh->clients[i].deferred_reply_count > 0u) {
        break;
      }
      cli = &coh->clients[i];
      kido_vk_coh_packet_t pkt;
      int passed_fd = -1;
      int rrc = kido_vk_coh_recv_packet(cli->fd, &pkt, &passed_fd);
      if (rrc == -EAGAIN) break;
      if (rrc == 0 || (rrc < 0 && rrc != -EINVAL)) {
        drop_client = true;
        break;
      }
      budget--;

      kido_vk_coh_resp_t resp;
      int sync_fd = -1;
      bool deferred = false;
      if (rrc == -EINVAL) {
        kido_vk_coh_init_resp(&resp, pkt.base.op, pkt.base.seq, -EINVAL);
      } else if (pkt.base.op == KIDO_SEAMLESS_OP_BLIT_MATTE) {
        int32_t vrc = kido_vk_coh_validate_matte_req(&pkt.matte);
        if (vrc != 0) {
          kido_vk_coh_init_resp(&resp, pkt.base.op, pkt.base.seq, vrc);
        } else {
          coh_handle_matte_blit(w, cli_id, &pkt.matte, &passed_fd, &resp, &sync_fd, &deferred);
        }
      } else {
        int32_t vrc = kido_vk_coh_validate_req(&pkt.base, passed_fd >= 0);
        if (vrc != 0) {
          kido_vk_coh_init_resp(&resp, pkt.base.op, pkt.base.seq, vrc);
        } else if (pkt.base.op == KIDO_SEAMLESS_OP_PING || pkt.base.op == KIDO_SEAMLESS_OP_POLL_DISPLAY) {
          kido_vk_coh_init_resp(&resp, pkt.base.op, pkt.base.seq, 0);
          if (coh->display_snap_active < 0 && coh->display_backing != NULL &&
              coh->display_width > 0u && coh->display_height > 0u) {
            (void)coh_snapshot_display_backing(w);
          }
          if (coh->display_snap_active >= 0 && coh->display_snap_active < 2 &&
              coh->display_present_seq != 0u) {
            const kido_vk_coh_display_snap_t *ds = &coh->display_snaps[coh->display_snap_active];
            if (ds->width > 0u && ds->height > 0u) {
              resp.src_width = ds->width;
              resp.src_height = ds->height;
              resp.blit_us = coh->display_present_seq;
              resp.flags = KIDO_SEAMLESS_RESP_FLAG_HAS_DISPLAY_SEQ;
            }
          }
        } else if (pkt.base.op == KIDO_SEAMLESS_OP_EVICT_DMABUF) {
          bool evicted = kido_vk_coh_cache_evict(&coh->cache, cli->client_id, pkt.base.dmabuf_cookie);
          kido_vk_coh_init_resp(&resp, pkt.base.op, pkt.base.seq, evicted ? 0 : -ENOENT);
        } else if (pkt.base.op == KIDO_SEAMLESS_OP_REGISTER_DMABUF) {
          coh_handle_register_dmabuf(w, cli_id, &pkt.base, &passed_fd, &resp);
        } else {
          coh_handle_blit(w, cli_id, &pkt.base, &passed_fd, &resp, &sync_fd, &deferred);
        }
      }
      if (passed_fd >= 0) {
        close(passed_fd);
        passed_fd = -1;
      }

      if (!deferred) {
        size_t send_idx = 0u;
        if (!coh_find_client_idx(coh, cli_id, &send_idx)) {
          if (sync_fd >= 0) close(sync_fd);
          break;
        }
        bool sent = kido_vk_coh_send_resp(coh->clients[send_idx].fd, &resp, sync_fd);
        if (sync_fd >= 0) close(sync_fd);
        if (!sent) {
          drop_client = true;
          break;
        }
      }
    }
    if (drop_client) {
      size_t drop_idx = 0u;
      if (coh_find_client_idx(coh, cli_id, &drop_idx)) {
        coh_close_client_at(w, drop_idx);
      }
    } else if (i < coh->client_count && coh->clients[i].client_id == cli_id) {
      i++;
    }
  }
}

bool kido_vk_seamless_wait_until_rpc_ready(worker_t *w) {
  if (!w || !w->seamless.enabled) return true;
  for (;;) {
    if (g_coh_stop_requested) return false;
    kido_vk_seamless_service_nonblock(w);
    if (g_coh_stop_requested) return false;

    struct pollfd pfds[1u + KIDO_SEAMLESS_MAX_POLL_FDS];
    nfds_t nfds = 0u;
    pfds[nfds++] = (struct pollfd){.fd = w->sock_fd, .events = POLLIN, .revents = 0};
    nfds += kido_vk_seamless_fill_pollfds(w, pfds + nfds, (nfds_t)KIDO_SEAMLESS_MAX_POLL_FDS);

    struct timespec ts;
    struct timespec *pts = NULL;
    if (w->seamless.deferred_reply_slots > 0u) {
      ts.tv_sec = 0;
      ts.tv_nsec = 250000L; /* 250 us wakeup for non-SYNC_FD deferred reply retirement */
      pts = &ts;
    } else if (w->seamless.inflight_count > 0u) {
      ts.tv_sec = 0;
      ts.tv_nsec = 50000000L; /* 50 ms wakeup to reap in-flight backing pins */
      pts = &ts;
    }

    int pr = ppoll(pfds, nfds, pts, NULL);
    if (pr < 0) {
      if (errno == EINTR) {
        if (g_coh_stop_requested) return false;
        continue;
      }
      return false;
    }
    if (g_coh_stop_requested) return false;
    if (pr == 0) {
      kido_vk_seamless_poll_retire(w);
      continue;
    }

    bool coh_ready = false;
    for (nfds_t i = 1u; i < nfds; i++) {
      if (pfds[i].revents != 0) {
        coh_ready = true;
        break;
      }
    }
    if (coh_ready) {
      kido_vk_seamless_service_nonblock(w);
      if (g_coh_stop_requested) return false;
    }
    if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
      return true;
    }
  }
}

void kido_vk_seamless_destroy(worker_t *w, bool clean_vk) {
  if (!w) return;
  kido_vk_seamless_t *coh = &w->seamless;

  if (coh->enabled && coh->blit_count > 0u) {
    fprintf(stderr,
            "kido-vk-worker: seamless summary (%s): blits=%llu display=%llu "
            "round_direct=%llu round_mid=%llu matte_direct=%llu matte_mid=%llu "
            "cache_hits=%llu cache_misses=%llu sync_fd=%llu fence_waits=%llu\n",
            coh->sock.sock_path, (unsigned long long)coh->blit_count,
            (unsigned long long)coh->display_blits,
            (unsigned long long)coh->rounded_direct_blits,
            (unsigned long long)coh->rounded_mid_blits,
            (unsigned long long)coh->matte_direct_blits,
            (unsigned long long)coh->matte_mid_blits,
            (unsigned long long)coh->cache_hits, (unsigned long long)coh->cache_misses,
            (unsigned long long)coh->sync_fd_exports, (unsigned long long)coh->fence_waits);
  }

  /* Restore default signal handlers before closing signal self-pipe. */
  if (coh->enabled) {
    struct sigaction sa_dfl;
    memset(&sa_dfl, 0, sizeof(sa_dfl));
    sa_dfl.sa_handler = SIG_DFL;
    (void)sigaction(SIGTERM, &sa_dfl, NULL);
    (void)sigaction(SIGINT, &sa_dfl, NULL);
  }
  if (g_coh_sig_pipe[1] >= 0) {
    int wfd = g_coh_sig_pipe[1];
    g_coh_sig_pipe[1] = -1;
    close(wfd);
  }
  if (g_coh_sig_pipe[0] >= 0) {
    int rfd = g_coh_sig_pipe[0];
    g_coh_sig_pipe[0] = -1;
    close(rfd);
  }

  /* Determine whether Vulkan child objects can be safely destroyed before evicting clients. */
  bool can_free_vk = (clean_vk && !coh->device_lost && w->device != VK_NULL_HANDLE);
  if (can_free_vk && coh->enabled) {
    bool drain_ok = kido_vk_seamless_drain(w);
    can_free_vk = drain_ok && !coh->device_lost;
  }
  coh->quarantine_vk = !can_free_vk;

  kido_vk_seamless_clear_display_present(w);

  while (coh->client_count > 0u) {
    coh_close_client_at(w, coh->client_count - 1u);
  }

  /* Unlink socket inode before closing listen_fd while still holding lockfile. */
  kido_vk_coh_close_socket(&coh->sock);

  if (can_free_vk) {
    for (uint32_t i = 0u; i < KIDO_SEAMLESS_BLIT_SLOTS; i++) {
      kido_vk_coh_slot_t *s = &coh->slots[i];
      if (s->sync_sem != VK_NULL_HANDLE) vkDestroySemaphore(w->device, s->sync_sem, NULL);
      if (s->fence != VK_NULL_HANDLE) vkDestroyFence(w->device, s->fence, NULL);
      if (s->cmd_buf != VK_NULL_HANDLE && w->cmd_pool != VK_NULL_HANDLE) {
        vkFreeCommandBuffers(w->device, w->cmd_pool, 1u, &s->cmd_buf);
      }
    }
    if (coh->matte_pipe_unknown != VK_NULL_HANDLE) {
      vkDestroyPipeline(w->device, coh->matte_pipe_unknown, NULL);
    }
    if (coh->matte_pipe_rgba8 != VK_NULL_HANDLE) {
      vkDestroyPipeline(w->device, coh->matte_pipe_rgba8, NULL);
    }
    if (coh->matte_pl != VK_NULL_HANDLE) vkDestroyPipelineLayout(w->device, coh->matte_pl, NULL);
    if (coh->round_pipe_unknown != VK_NULL_HANDLE) {
      vkDestroyPipeline(w->device, coh->round_pipe_unknown, NULL);
    }
    if (coh->round_pipe_rgba8 != VK_NULL_HANDLE) {
      vkDestroyPipeline(w->device, coh->round_pipe_rgba8, NULL);
    }
    if (coh->round_pl != VK_NULL_HANDLE) vkDestroyPipelineLayout(w->device, coh->round_pl, NULL);
    if (coh->round_dp != VK_NULL_HANDLE) vkDestroyDescriptorPool(w->device, coh->round_dp, NULL);
    if (coh->round_dsl != VK_NULL_HANDLE) {
      vkDestroyDescriptorSetLayout(w->device, coh->round_dsl, NULL);
    }
    if (coh->mask_mid_view != VK_NULL_HANDLE) {
      vkDestroyImageView(w->device, coh->mask_mid_view, NULL);
    }
    if (coh->mask_mid_img != VK_NULL_HANDLE) vkDestroyImage(w->device, coh->mask_mid_img, NULL);
    if (coh->mask_mid_mem != VK_NULL_HANDLE) vkFreeMemory(w->device, coh->mask_mid_mem, NULL);
    coh_release_mid_vram(w, &coh->mask_mid_alloc_bytes);
    if (coh->unorm_mid_img != VK_NULL_HANDLE) vkDestroyImage(w->device, coh->unorm_mid_img, NULL);
    if (coh->unorm_mid_mem != VK_NULL_HANDLE) vkFreeMemory(w->device, coh->unorm_mid_mem, NULL);
    coh_release_mid_vram(w, &coh->unorm_mid_alloc_bytes);
    if (coh->srgb_mid_img != VK_NULL_HANDLE) vkDestroyImage(w->device, coh->srgb_mid_img, NULL);
    if (coh->srgb_mid_mem != VK_NULL_HANDLE) vkFreeMemory(w->device, coh->srgb_mid_mem, NULL);
    coh_release_mid_vram(w, &coh->srgb_mid_alloc_bytes);
    for (uint32_t i = 0u; i < 2u; i++) {
      kido_vk_coh_display_snap_t *ds = &coh->display_snaps[i];
      coh_finish_display_snap_copy(w, ds);
      coh_destroy_display_snap_image(w, ds);
      if (ds->copy_fence != VK_NULL_HANDLE) vkDestroyFence(w->device, ds->copy_fence, NULL);
      if (ds->copy_cb != VK_NULL_HANDLE && w->cmd_pool != VK_NULL_HANDLE) {
        vkFreeCommandBuffers(w->device, w->cmd_pool, 1u, &ds->copy_cb);
      }
    }
  }

  kido_vk_coh_cache_destroy(&coh->cache);
  free(coh->mods);
  memset(coh, 0, sizeof(*coh));
  coh->sock.listen_fd = -1;
  coh->sock.lock_fd = -1;
  coh->display_snap_active = -1;
  for (uint32_t i = 0u; i < KIDO_SEAMLESS_BLIT_SLOTS; i++) {
    coh->slots[i].pinned_display_snap_idx = -1;
  }
  for (size_t i = 0u; i < KIDO_SEAMLESS_MAX_CLIENTS; i++) {
    coh->clients[i].fd = -1;
    coh->clients[i].client_id = 0ULL;
  }
}

#endif /* __linux__ */
