/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Graphics unit + end-to-end Lavapipe Vulkan 1.3 Dynamic Rendering test suite.
 * Drives kido-vk-worker over a real socketpair + memfd using graphics wire RPCs
 * and asserts pixel-exact 3D rendering, depth testing, texture sampling/mipmaps,
 * negative viewport Y-up NDC, winding/culling, compute-only gating, and zero
 * Vulkan validation errors.
 */
#define _GNU_SOURCE
#include "vk_display.h"
#include "vk_gfx_util.h"
#include "vk_kmst.h"
#include "kmtl_chunk_hash.h"
#include "kmtl_proto.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define KMTL_FRAME_GUEST_RPC 0u

/* --- Unit Tests for vk_gfx_util & SPIR-V Reflection --- */

static void test_vk_gfx_util_tables(void) {
  kido_vk_pixfmt_t pf;
  assert(kido_vk_map_pixel_format(70u, false, &pf));
  assert(pf.vk_format == VK_FORMAT_R8G8B8A8_UNORM && pf.block_bytes == 4u && !pf.is_depth);
  assert(kido_vk_map_pixel_format(MTL_FMT_BGRA8_UNORM, false, &pf));
  assert(pf.vk_format == VK_FORMAT_B8G8R8A8_UNORM && !pf.is_uint && !pf.is_sint);
  assert(kido_vk_map_pixel_format(MTL_FMT_R8_UINT, false, &pf));
  assert(pf.vk_format == VK_FORMAT_R8_UINT && pf.is_uint && !pf.is_sint);
  assert(kido_vk_map_pixel_format(MTL_FMT_RGBA8_SINT, false, &pf));
  assert(pf.vk_format == VK_FORMAT_R8G8B8A8_SINT && !pf.is_uint && pf.is_sint);
  assert(kido_vk_map_pixel_format(MTL_FMT_RGB10A2_UINT, false, &pf));
  assert(pf.vk_format == VK_FORMAT_A2B10G10R10_UINT_PACK32 && pf.is_uint && !pf.is_sint);
  assert(kido_vk_map_pixel_format(MTL_FMT_RGB9E5_FLOAT, false, &pf));
  assert(pf.vk_format == VK_FORMAT_E5B9G9R9_UFLOAT_PACK32 && !pf.is_uint && !pf.is_sint);
  assert(kido_vk_map_pixel_format(MTL_FMT_BGR10A2_UNORM, false, &pf));
  assert(pf.vk_format == VK_FORMAT_A2R10G10B10_UNORM_PACK32 && !pf.is_uint && !pf.is_sint);
  assert(kido_vk_map_pixel_format(71u, false, &pf));
  assert(pf.vk_format == VK_FORMAT_R8G8B8A8_SRGB && pf.is_srgb);
  assert(kido_vk_map_pixel_format(115u, false, &pf));
  assert(pf.vk_format == VK_FORMAT_R16G16B16A16_SFLOAT && pf.block_bytes == 8u);
  assert(kido_vk_map_pixel_format(125u, false, &pf));
  assert(pf.vk_format == VK_FORMAT_R32G32B32A32_SFLOAT && pf.block_bytes == 16u);
  assert(kido_vk_map_pixel_format(252u, false, &pf));
  assert(pf.vk_format == VK_FORMAT_D32_SFLOAT && pf.is_depth && !pf.is_stencil);
  assert(kido_vk_map_pixel_format(260u, false, &pf));
  assert(pf.vk_format == VK_FORMAT_D32_SFLOAT_S8_UINT && pf.is_depth && pf.is_stencil);
  assert(kido_vk_map_pixel_format(255u, false, &pf));
  assert(pf.vk_format == VK_FORMAT_D24_UNORM_S8_UINT && pf.is_depth && pf.is_stencil);
  assert(kido_vk_map_pixel_format(255u, true, &pf));
  assert(pf.vk_format == VK_FORMAT_D32_SFLOAT_S8_UINT && pf.is_depth && pf.is_stencil);
  assert(kido_vk_map_pixel_format(253u, false, &pf));
  assert(pf.vk_format == VK_FORMAT_S8_UINT && !pf.is_depth && pf.is_stencil);
  assert(kido_vk_map_pixel_format(90u, false, &pf));
  assert(pf.vk_format == VK_FORMAT_A2B10G10R10_UNORM_PACK32);
  assert(kido_vk_map_pixel_format(92u, false, &pf));
  assert(pf.vk_format == VK_FORMAT_B10G11R11_UFLOAT_PACK32);
  assert(kido_vk_map_pixel_format(1u, false, &pf));
  assert(pf.vk_format == VK_FORMAT_R8G8B8A8_UNORM && pf.block_bytes == 1u && pf.is_a8_swizzle);
  assert(kido_vk_backing_block_bytes(&pf) == 4u);

  /* All 28 Metal ASTC 2D LDR/sRGB formats plus enum gaps 191 and 209. */
  {
    const struct { uint32_t srgb, ldr, bw, bh; } astc_tbl[14] = {
        {186u, 204u, 4u, 4u},   {187u, 205u, 5u, 4u},   {188u, 206u, 5u, 5u},
        {189u, 207u, 6u, 5u},   {190u, 208u, 6u, 6u},   {192u, 210u, 8u, 5u},
        {193u, 211u, 8u, 6u},   {194u, 212u, 8u, 8u},   {195u, 213u, 10u, 5u},
        {196u, 214u, 10u, 6u},  {197u, 215u, 10u, 8u},  {198u, 216u, 10u, 10u},
        {199u, 217u, 12u, 10u}, {200u, 218u, 12u, 12u},
    };
    kido_vk_pixfmt_t apf;
    for (size_t i = 0; i < 14u; i++) {
      assert(kido_vk_map_pixel_format(astc_tbl[i].srgb, false, &apf));
      assert(apf.is_compressed && apf.block_bytes == 16u &&
             apf.block_w == astc_tbl[i].bw && apf.block_h == astc_tbl[i].bh);
      assert(kido_vk_map_pixel_format(astc_tbl[i].ldr, false, &apf));
      assert(apf.is_compressed && apf.block_bytes == 16u &&
             apf.block_w == astc_tbl[i].bw && apf.block_h == astc_tbl[i].bh);
    }
    assert(!kido_vk_map_pixel_format(191u, false, &apf));
    assert(!kido_vk_map_pixel_format(209u, false, &apf));
  }
  {
    VkComponentMapping a8_sw = kido_vk_a8_swizzle();
    assert(a8_sw.r == VK_COMPONENT_SWIZZLE_ZERO && a8_sw.g == VK_COMPONENT_SWIZZLE_ZERO &&
           a8_sw.b == VK_COMPONENT_SWIZZLE_ZERO && a8_sw.a == VK_COMPONENT_SWIZZLE_A);
    assert(kido_vk_map_color_write_mask_for_format(&pf, 0xFu) == VK_COLOR_COMPONENT_A_BIT);
    assert(kido_vk_map_color_write_mask_for_format(&pf, 0x1u) == VK_COLOR_COMPONENT_A_BIT);
    assert(kido_vk_map_color_write_mask_for_format(&pf, 0xEu) == 0u);
    kido_vk_pixfmt_t pf_r8, pf_rgba8_chk;
    assert(kido_vk_map_pixel_format(MTL_FMT_R8_UNORM, false, &pf_r8));
    assert(kido_vk_map_pixel_format(MTL_FMT_RGBA8_UNORM, false, &pf_rgba8_chk));
    assert(kido_vk_formats_view_compatible(&pf, &pf));
    assert(!kido_vk_formats_view_compatible(&pf, &pf_r8));
    assert(!kido_vk_formats_view_compatible(&pf, &pf_rgba8_chk));
    assert(!kido_vk_formats_view_compatible(&pf_rgba8_chk, &pf));
  }
  assert(!kido_vk_map_pixel_format(0u, false, &pf));
  assert(!kido_vk_map_pixel_format(9999u, false, &pf));

  /* MTLColorWriteMask has REVERSED bits compared to Vulkan (Red=8, Green=4, Blue=2, Alpha=1). */
  assert(kido_vk_map_color_write_mask(0x0u) == 0u);
  assert(kido_vk_map_color_write_mask(0x8u) == VK_COLOR_COMPONENT_R_BIT);
  assert(kido_vk_map_color_write_mask(0x4u) == VK_COLOR_COMPONENT_G_BIT);
  assert(kido_vk_map_color_write_mask(0x2u) == VK_COLOR_COMPONENT_B_BIT);
  assert(kido_vk_map_color_write_mask(0x1u) == VK_COLOR_COMPONENT_A_BIT);
  assert(kido_vk_map_color_write_mask(0xFu) ==
         (VK_COLOR_COMPONENT_R_BIT | VK_COLOR_COMPONENT_G_BIT | VK_COLOR_COMPONENT_B_BIT |
          VK_COLOR_COMPONENT_A_BIT));

  VkFormat vf = VK_FORMAT_UNDEFINED;
  assert(kido_vk_map_vertex_format(28u, &vf) && vf == VK_FORMAT_R32_SFLOAT);
  assert(kido_vk_map_vertex_format(29u, &vf) && vf == VK_FORMAT_R32G32_SFLOAT);
  assert(kido_vk_map_vertex_format(30u, &vf) && vf == VK_FORMAT_R32G32B32_SFLOAT);
  assert(kido_vk_map_vertex_format(31u, &vf) && vf == VK_FORMAT_R32G32B32A32_SFLOAT);
  assert(kido_vk_map_vertex_format(9u, &vf) && vf == VK_FORMAT_R8G8B8A8_UNORM);
  assert(!kido_vk_map_vertex_format(0u, &vf));

  VkImageType it;
  VkImageViewType ivt;
  assert(kido_vk_map_texture_type(2u, &it, &ivt) && it == VK_IMAGE_TYPE_2D && ivt == VK_IMAGE_VIEW_TYPE_2D);
  assert(kido_vk_map_texture_type(5u, &it, &ivt) && it == VK_IMAGE_TYPE_2D && ivt == VK_IMAGE_VIEW_TYPE_CUBE);
  assert(kido_vk_map_texture_type(7u, &it, &ivt) && it == VK_IMAGE_TYPE_3D && ivt == VK_IMAGE_VIEW_TYPE_3D);

  VkCompareOp cmp;
  assert(kido_vk_map_compare_op(1u, &cmp) && cmp == VK_COMPARE_OP_LESS);
  assert(kido_vk_map_compare_op(7u, &cmp) && cmp == VK_COMPARE_OP_ALWAYS);
  assert(!kido_vk_map_compare_op(8u, &cmp));

  VkAttachmentLoadOp lop;
  VkAttachmentStoreOp sop;
  bool res = false;
  assert(kido_vk_map_load_op(2u, &lop) && lop == VK_ATTACHMENT_LOAD_OP_CLEAR);
  assert(kido_vk_map_store_op(1u, &sop, &res) && sop == VK_ATTACHMENT_STORE_OP_STORE && !res);
  assert(kido_vk_map_store_op(2u, &sop, &res) && sop == VK_ATTACHMENT_STORE_OP_DONT_CARE && res);
  assert(kido_vk_map_store_op(3u, &sop, &res) && sop == VK_ATTACHMENT_STORE_OP_STORE && res);

  /* Validate texture region bounds checks. */
  assert(kido_vk_map_pixel_format(70u, false, &pf));
  struct kmtl_tex_region_req rr = {
      .x = 0, .y = 0, .z = 0, .width = 4, .height = 4, .depth = 1,
      .mipmap_level = 0, .slice = 0, .bytes_per_row = 16, .bytes_per_image = 64, .data_len = 64,
  };
  uint64_t min_row = 0;
  assert(kido_vk_validate_tex_region(4, 4, 1, 3, 1, &pf, &rr, 64, &min_row));
  assert(min_row == 16u);
  rr.width = 5;
  assert(!kido_vk_validate_tex_region(4, 4, 1, 3, 1, &pf, &rr, 64, &min_row));
  rr.width = 4;
  rr.bytes_per_row = 12; /* smaller than min_row=16 */
  assert(!kido_vk_validate_tex_region(4, 4, 1, 3, 1, &pf, &rr, 64, &min_row));

  /* Validate SPIR-V reflection preserves non-"main" compute entry point names. */
  const uint32_t compute_spv[] = {
      0x07230203u, 0x00010500u, 0u, 8u, 0u,
      (2u << 16) | 17u, /* OpCapability (wc=2) */
      1u,               /* Shader */
      (3u << 16) | 14u, /* OpMemoryModel (wc=3) */
      0u,               /* Logical */
      1u,               /* GLSL450 */
      (7u << 16) | 15u, /* OpEntryPoint (wc=7) */
      5u,               /* ExecutionModel GLCompute */
      1u,               /* Entry point ID */
      0x5f636576u,      /* "vec_" */
      0x5f646461u,      /* "add_" */
      0x6e72656bu,      /* "kern" */
      0x00006c65u,      /* "el\0\0" */
  };
  kido_spv_info_t spv_info;
  assert(kido_spirv_reflect(compute_spv, sizeof(compute_spv), &spv_info));
  assert(spv_info.mtl_fn_type == KMTL_FN_TYPE_KERNEL);
  assert(strcmp(spv_info.entry_name, "vec_add_kernel") == 0);

  /* SPIR-V reflection must reject modules missing OpCapability Shader / OpMemoryModel,
     disallowed capabilities/extensions, or decoration groups. */
  const uint32_t missing_hdr_ops_spv[] = {
      0x07230203u, 0x00010500u, 0u, 8u, 0u,
      (7u << 16) | 15u, 5u, 1u,
      0x5f636576u, 0x5f646461u, 0x6e72656bu, 0x00006c65u,
  };
  assert(!kido_spirv_reflect(missing_hdr_ops_spv, sizeof(missing_hdr_ops_spv), &spv_info));

  const uint32_t bad_cap_spv[] = {
      0x07230203u, 0x00010500u, 0u, 8u, 0u,
      (2u << 16) | 17u, 1u,       /* Shader */
      (2u << 16) | 17u, 5314u,    /* PhysicalStorageBufferAddresses (disallowed) */
      (3u << 16) | 14u, 0u, 1u,   /* Logical GLSL450 */
      (5u << 16) | 15u, 5u, 1u, 0x6e69616du, 0u,
  };
  assert(!kido_spirv_reflect(bad_cap_spv, sizeof(bad_cap_spv), &spv_info));

  const uint32_t bad_ext_spv[] = {
      0x07230203u, 0x00010500u, 0u, 8u, 0u,
      (2u << 16) | 17u, 1u,
      (4u << 16) | 10u, 0x5f565053u, 0x5f444142u, 0x00545845u, /* "SPV_BAD_EXT" */
      (3u << 16) | 14u, 0u, 1u,
      (5u << 16) | 15u, 5u, 1u, 0x6e69616du, 0u,
  };
  assert(!kido_spirv_reflect(bad_ext_spv, sizeof(bad_ext_spv), &spv_info));

  const uint32_t bad_dec_group_spv[] = {
      0x07230203u, 0x00010500u, 0u, 8u, 0u,
      (2u << 16) | 17u, 1u,
      (3u << 16) | 14u, 0u, 1u,
      (5u << 16) | 15u, 5u, 1u, 0x6e69616du, 0u,
      (2u << 16) | 73u, 2u, /* OpDecorationGroup (disallowed) */
  };
  assert(!kido_spirv_reflect(bad_dec_group_spv, sizeof(bad_dec_group_spv), &spv_info));

  /* Validate vertex format sizes, aspect block sizes, view format compatibility, and CSPRNG seed. */
  assert(kido_vk_vertex_format_size(28u) == 4u);
  assert(kido_vk_vertex_format_size(31u) == 16u);
  assert(kido_vk_vertex_format_size(45u) == 1u);
  assert(kido_vk_vertex_format_size(0u) == 0u);

  kido_vk_pixfmt_t pf_d24s8, pf_rgba8, pf_rgba8_srgb, pf_rgba16f;
  assert(kido_vk_map_pixel_format(255u, false, &pf_d24s8));
  assert(kido_vk_aspect_block_bytes(&pf_d24s8, VK_IMAGE_ASPECT_DEPTH_BIT) == 4u);
  assert(kido_vk_aspect_block_bytes(&pf_d24s8, VK_IMAGE_ASPECT_STENCIL_BIT) == 1u);
  assert(kido_vk_map_pixel_format(70u, false, &pf_rgba8));
  assert(kido_vk_map_pixel_format(71u, false, &pf_rgba8_srgb));
  assert(kido_vk_map_pixel_format(115u, false, &pf_rgba16f));
  assert(kido_vk_formats_view_compatible(&pf_rgba8, &pf_rgba8_srgb));
  assert(!kido_vk_formats_view_compatible(&pf_rgba8, &pf_rgba16f));
  assert(!kido_vk_formats_view_compatible(&pf_rgba8, &pf_d24s8));
  assert(kido_vk_random_u64() != 0ULL);

  /* Validate vertex descriptor and draw bounds checks. */
  struct kmtl_vertex_attr_desc vattrs[1] = {{.attr_index = 0u, .format = 30u, .offset = 0u, .buffer_index = 0u}};
  struct kmtl_vertex_layout_desc vlayouts[1] = {{.layout_index = 0u, .stride = 12u, .step_function = 1u, .step_rate = 1u}};
  uint32_t vmask = 0u;
  assert(kido_vk_validate_vertex_desc(vattrs, 1u, vlayouts, 1u, &vmask) && vmask == 1u);
  uint64_t slot_len[KMTL_MAX_BUFFER_SLOTS] = {36ULL};
  uint64_t slot_off[KMTL_MAX_BUFFER_SLOTS] = {0ULL};
  bool slot_bound[KMTL_MAX_BUFFER_SLOTS] = {true};
  assert(kido_vk_validate_draw_bounds(vattrs, 1u, vlayouts, 1u, slot_len, slot_off, slot_bound,
                                      false, 0ULL, 3ULL, 0, 0ULL, 1ULL));
  assert(!kido_vk_validate_draw_bounds(vattrs, 1u, vlayouts, 1u, slot_len, slot_off, slot_bound,
                                       false, 0ULL, 4ULL, 0, 0ULL, 1ULL));

  /* Validate attachment coordinates overflow and depth-plane checks. */
  uint32_t amip = 0u, alay = 0u;
  assert(kido_vk_validate_attachment_coords(2u, 3u, 2u, 1u, 1u, 1u, 5u, 4u, 1u, 2u, 1u, 0u, &amip, &alay));
  assert(amip == 3u && alay == 2u);
  assert(!kido_vk_validate_attachment_coords(2u, 3u, 2u, 1u, 1u, 1u, 5u, 4u, 1u, 2u, 1u, 1u, &amip, &alay));
  assert(kido_vk_validate_attachment_coords(7u, 3u, 1u, 8u, 0u, 0u, 3u, 1u, 8u, 1u, 0u, 3u, &amip, &alay));
  assert(amip == 1u && alay == 3u);
  assert(!kido_vk_validate_attachment_coords(7u, 3u, 1u, 8u, 0u, 0u, 3u, 1u, 8u, 1u, 0u, 4u, &amip, &alay));

  /* Validate AddressSpace::Immediate push-constant packing and bounds guards. */
  {
    const uint8_t src_bytes[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    uint8_t dst[256];
    memset(dst, 0xAA, sizeof(dst));
    /* Short setBytes payload zero-pads trailing bytes up to imm_size. */
    assert(kido_vk_pack_immediate_push_data(16u, 128u, true, src_bytes, 10u, NULL, 0u, 0u, false,
                                            dst, sizeof(dst)));
    assert(memcmp(dst, src_bytes, 10u) == 0);
    for (size_t i = 10u; i < 16u; i++) assert(dst[i] == 0u);
    /* Oversized setBytes copies prefix cleanly. */
    assert(kido_vk_pack_immediate_push_data(8u, 128u, true, src_bytes, 16u, NULL, 0u, 0u, false,
                                            dst, sizeof(dst)));
    assert(memcmp(dst, src_bytes, 8u) == 0);
    /* Coherent host-mapped buffer copy with non-zero offset. */
    assert(kido_vk_pack_immediate_push_data(8u, 128u, false, NULL, 0u, src_bytes, 16u, 4u, false,
                                            dst, sizeof(dst)));
    assert(memcmp(dst, src_bytes + 4u, 8u) == 0);
    /* Reject invalid sizes, device cap overflow, unmapped, dirty, or short buffers. */
    assert(!kido_vk_pack_immediate_push_data(0u, 128u, true, src_bytes, 8u, NULL, 0u, 0u, false,
                                             dst, sizeof(dst)));
    assert(!kido_vk_pack_immediate_push_data(10u, 128u, true, src_bytes, 10u, NULL, 0u, 0u, false,
                                             dst, sizeof(dst)));
    assert(!kido_vk_pack_immediate_push_data(260u, 512u, true, src_bytes, 16u, NULL, 0u, 0u, false,
                                             dst, sizeof(dst)));
    assert(!kido_vk_pack_immediate_push_data(160u, 128u, true, src_bytes, 16u, NULL, 0u, 0u, false,
                                             dst, sizeof(dst)));
    assert(!kido_vk_pack_immediate_push_data(8u, 128u, true, NULL, 8u, NULL, 0u, 0u, false,
                                             dst, sizeof(dst)));
    assert(!kido_vk_pack_immediate_push_data(8u, 128u, false, NULL, 0u, NULL, 16u, 0u, false,
                                             dst, sizeof(dst)));
    assert(!kido_vk_pack_immediate_push_data(8u, 128u, false, NULL, 0u, src_bytes, 16u, 0u, true,
                                             dst, sizeof(dst)));
    assert(!kido_vk_pack_immediate_push_data(8u, 128u, false, NULL, 0u, src_bytes, 16u, 12u, false,
                                             dst, sizeof(dst)));
  }

  printf("vk_graphics_test: vk_gfx_util tables OK\n");
}

/* --- Wire Harness for Forked kido-vk-worker --- */

typedef struct {
  pid_t pid;
  int sock_fd;
  int shm_fd;
  int err_fd;
  uint8_t *shm;
  size_t shm_size;
} test_worker_t;

static bool read_all(int fd, void *buf, size_t n) {
  uint8_t *p = (uint8_t *)buf;
  size_t done = 0;
  while (done < n) {
    ssize_t r = read(fd, p + done, n - done);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return false;
    done += (size_t)r;
  }
  return true;
}

static bool write_all(int fd, const void *buf, size_t n) {
  const uint8_t *p = (const uint8_t *)buf;
  size_t done = 0;
  while (done < n) {
    ssize_t w = write(fd, p + done, n - done);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) return false;
    done += (size_t)w;
  }
  return true;
}

static void spawn_worker_with_shm(test_worker_t *tw,
                                  bool compute_only,
                                  const void *init_shm,
                                  size_t init_len) {
  memset(tw, 0, sizeof(*tw));
  tw->shm_size = 64u * 1024u * 1024u;
  tw->shm_fd = memfd_create("kido-vk-test-shm", 0);
  assert(tw->shm_fd >= 0);
  assert(ftruncate(tw->shm_fd, (off_t)tw->shm_size) == 0);
  tw->shm = mmap(NULL, tw->shm_size, PROT_READ | PROT_WRITE, MAP_SHARED, tw->shm_fd, 0);
  assert(tw->shm != MAP_FAILED);
  (void)madvise(tw->shm, tw->shm_size, MADV_NOHUGEPAGE);
  if (init_shm && init_len > 0) {
    assert(init_len <= tw->shm_size);
    memcpy(tw->shm, init_shm, init_len);
  }

  int sv[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  int err_pipe[2];
  assert(pipe(err_pipe) == 0);

  pid_t pid = fork();
  assert(pid >= 0);
  if (pid == 0) {
    close(sv[0]);
    close(err_pipe[0]);
    dup2(err_pipe[1], STDOUT_FILENO);
    dup2(err_pipe[1], STDERR_FILENO);
    close(err_pipe[1]);
    if (compute_only) {
      setenv("KIDO_VK_COMPUTE_ONLY", "1", 1);
    } else {
      unsetenv("KIDO_VK_COMPUTE_ONLY");
    }
    setenv("VK_INSTANCE_LAYERS", "VK_LAYER_KHRONOS_validation", 1);
    char sfd[32], mfd[32], msz[32];
    snprintf(sfd, sizeof(sfd), "%d", sv[1]);
    snprintf(mfd, sizeof(mfd), "%d", tw->shm_fd);
    snprintf(msz, sizeof(msz), "%zu", tw->shm_size);
    const char *worker_bin = getenv("KIDO_TEST_WORKER");
    if (!worker_bin || worker_bin[0] == '\0') worker_bin = "./kido-vk-worker";
    char *argv[] = {(char *)worker_bin, "--sock-fd", sfd, "--shm-fd", mfd, "--shm-bytes", msz, NULL};
    execv(worker_bin, argv);
    perror("execv worker");
    _exit(127);
  }
  close(sv[1]);
  close(err_pipe[1]);
  fcntl(sv[0], F_SETFD, FD_CLOEXEC);
  fcntl(err_pipe[0], F_SETFD, FD_CLOEXEC);
  fcntl(tw->shm_fd, F_SETFD, FD_CLOEXEC);
  tw->pid = pid;
  tw->sock_fd = sv[0];
  tw->err_fd = err_pipe[0];
}

static void spawn_worker(test_worker_t *tw, bool compute_only) {
  spawn_worker_with_shm(tw, compute_only, NULL, 0);
}

static void shutdown_worker_check_validation(test_worker_t *tw, const char *label) {
  close(tw->sock_fd);
  tw->sock_fd = -1;

  char log[65536];
  size_t len = 0;
  for (;;) {
    ssize_t r = read(tw->err_fd, log + len, sizeof(log) - 1 - len);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) break;
    len += (size_t)r;
    if (len >= sizeof(log) - 1) break;
  }
  log[len] = '\0';
  close(tw->err_fd);

  int st = 0;
  assert(waitpid(tw->pid, &st, 0) == tw->pid);
  munmap(tw->shm, tw->shm_size);
  close(tw->shm_fd);

  if (strstr(log, "Validation Error") != NULL || strstr(log, "VUID-") != NULL ||
      strstr(log, "UNASSIGNED-") != NULL) {
    fprintf(stderr, "FAIL [%s]: Vulkan validation layer reported errors:\n%s\n", label, log);
    abort();
  }
  if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
    fprintf(stderr, "FAIL [%s]: worker exited abnormally (status=%d):\n%s\n", label, st, log);
    abort();
  }
  printf("vk_graphics_test: [%s] worker exited cleanly with ZERO validation errors\n", label);
}

static struct kmtl_resp_hdr rpc_call(test_worker_t *tw,
                                     uint32_t opcode,
                                     uint32_t client_id,
                                     uint64_t handle,
                                     uint64_t arg0,
                                     uint64_t arg1,
                                     const void *in_data,
                                     uint32_t in_len,
                                     void *out_buf,
                                     uint32_t out_cap) {
  struct kmtl_req_hdr req = {0};
  req.magic = KMTL_MAGIC;
  req.version = KMTL_PROTO_VERSION;
  req.opcode = opcode;
  req.client_id = client_id;
  req.handle = handle;
  req.arg0 = arg0;
  req.arg1 = arg1;

  uint8_t frame[1 + sizeof(req) + 8];
  frame[0] = KMTL_FRAME_GUEST_RPC;
  memcpy(frame + 1, &req, sizeof(req));
  memcpy(frame + 1 + sizeof(req), &in_len, 4);
  memcpy(frame + 1 + sizeof(req) + 4, &out_cap, 4);
  assert(write_all(tw->sock_fd, frame, sizeof(frame)));
  if (in_len > 0) assert(write_all(tw->sock_fd, in_data, in_len));

  struct kmtl_resp_hdr resp = {0};
  assert(read_all(tw->sock_fd, &resp, sizeof(resp)));
  assert(resp.extra_len <= out_cap);
  if (resp.extra_len > 0) {
    if (out_buf) {
      assert(read_all(tw->sock_fd, out_buf, resp.extra_len));
    } else {
      uint8_t *sink = malloc(resp.extra_len);
      assert(sink && read_all(tw->sock_fd, sink, resp.extra_len));
      free(sink);
    }
  }
  return resp;
}

static struct kmtl_resp_hdr rpc_ok(test_worker_t *tw,
                                   uint32_t opcode,
                                   uint32_t client_id,
                                   uint64_t handle,
                                   uint64_t arg0,
                                   uint64_t arg1,
                                   const void *in_data,
                                   uint32_t in_len,
                                   void *out_buf,
                                   uint32_t out_cap) {
  char err[1024] = {0};
  void *dst = out_buf ? out_buf : err;
  uint32_t cap = out_buf ? out_cap : (uint32_t)(sizeof(err) - 1);
  struct kmtl_resp_hdr r = rpc_call(tw, opcode, client_id, handle, arg0, arg1, in_data, in_len, dst, cap);
  if (r.status != KMTL_OK) {
    fprintf(stderr, "RPC op=%u failed: status=%d msg=%.*s\n", opcode, r.status,
            (int)(out_buf ? 0 : r.extra_len), err);
    abort();
  }
  return r;
}

typedef struct {
  uint8_t *buf;
  size_t len;
  size_t cap;
} cmd_stream_t;

static void cs_push(cmd_stream_t *cs, const void *data, size_t n) {
  size_t aligned = (n + 7u) & ~7u;
  if (cs->len + aligned > cs->cap) {
    size_t ncap = cs->cap ? cs->cap * 2 : 4096;
    while (ncap < cs->len + aligned) ncap *= 2;
    cs->buf = realloc(cs->buf, ncap);
    assert(cs->buf != NULL);
    cs->cap = ncap;
  }
  memcpy(cs->buf + cs->len, data, n);
  if (aligned > n) memset(cs->buf + cs->len + n, 0, aligned - n);
  cs->len += aligned;
}

static void cs_hdr(cmd_stream_t *cs, uint16_t op, uint16_t flags) {
  struct kmtl_cmd_hdr h = {.op = op, .flags = flags, .size = 8};
  cs_push(cs, &h, sizeof(h));
}

static uint64_t create_lib_src(test_worker_t *tw, uint32_t cid, const char *msl) {
  struct kmtl_compile_opts lreq = {0};
  lreq.source_len = (uint32_t)strlen(msl);
  size_t tot = sizeof(lreq) + lreq.source_len;
  uint8_t *pay = malloc(tot);
  assert(pay != NULL);
  memcpy(pay, &lreq, sizeof(lreq));
  memcpy(pay + sizeof(lreq), msl, lreq.source_len);
  char names[4096];
  struct kmtl_resp_hdr r =
      rpc_ok(tw, KMTL_OP_CREATE_LIBRARY_SOURCE, cid, 0, 0, 0, pay, (uint32_t)tot, names, sizeof(names));
  free(pay);
  return r.handle;
}

static struct kmtl_resp_hdr create_fn_raw(test_worker_t *tw, uint32_t cid, uint64_t lib, const char *name) {
  struct kmtl_function_req freq = {0};
  freq.name_len = (uint32_t)strlen(name);
  size_t aligned_name = (freq.name_len + 7u) & ~7u;
  size_t tot = sizeof(freq) + aligned_name;
  uint8_t *pay = calloc(1, tot);
  assert(pay != NULL);
  memcpy(pay, &freq, sizeof(freq));
  memcpy(pay + sizeof(freq), name, freq.name_len);
  char err[1024] = {0};
  struct kmtl_resp_hdr r =
      rpc_call(tw, KMTL_OP_CREATE_FUNCTION, cid, lib, 0, 0, pay, (uint32_t)tot, err, sizeof(err) - 1);
  free(pay);
  return r;
}

static uint64_t create_tex_2d(test_worker_t *tw,
                              uint32_t cid,
                              uint32_t fmt,
                              uint32_t w,
                              uint32_t h,
                              uint32_t mips,
                              uint32_t usage) {
  struct kmtl_texture_desc td = {0};
  td.texture_type = 2u; /* Texture2D */
  td.pixel_format = fmt;
  td.width = w;
  td.height = h;
  td.depth = 1u;
  td.mipmap_level_count = mips;
  td.sample_count = 1u;
  td.array_length = 1u;
  td.storage_mode = KMTL_STORAGE_MODE_SHARED;
  td.usage = usage;
  struct kmtl_resp_hdr r =
      rpc_ok(tw, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &td, sizeof(td), NULL, 0);
  return r.handle;
}

static void tex_get_rgba8(test_worker_t *tw,
                          uint32_t cid,
                          uint64_t tex,
                          uint32_t mip,
                          uint32_t w,
                          uint32_t h,
                          uint8_t *out_rgba) {
  struct kmtl_tex_region_req rr = {
      .x = 0, .y = 0, .z = 0, .width = w, .height = h, .depth = 1,
      .mipmap_level = mip, .slice = 0, .bytes_per_row = (uint64_t)w * 4u,
      .bytes_per_image = (uint64_t)w * h * 4u, .data_len = (uint64_t)w * h * 4u,
  };
  rpc_ok(tw, KMTL_OP_TEXTURE_GET_BYTES, cid, tex, 0, 0, &rr, sizeof(rr), out_rgba, w * h * 4u);
}

static void tex_put_rgba8(test_worker_t *tw,
                          uint32_t cid,
                          uint64_t tex,
                          uint32_t mip,
                          uint32_t w,
                          uint32_t h,
                          const uint8_t *rgba) {
  uint32_t nbytes = w * h * 4u;
  struct kmtl_tex_region_req rr = {
      .x = 0, .y = 0, .z = 0, .width = w, .height = h, .depth = 1,
      .mipmap_level = mip, .slice = 0, .bytes_per_row = (uint64_t)w * 4u,
      .bytes_per_image = nbytes, .data_len = nbytes,
  };
  uint8_t *pay = malloc(sizeof(rr) + nbytes);
  assert(pay != NULL);
  memcpy(pay, &rr, sizeof(rr));
  memcpy(pay + sizeof(rr), rgba, nbytes);
  rpc_ok(tw, KMTL_OP_TEXTURE_REPLACE_REGION, cid, tex, 0, 0, pay, (uint32_t)(sizeof(rr) + nbytes), NULL, 0);
  free(pay);
}

static void assert_pixel_near(const uint8_t *img,
                              uint32_t w,
                              uint32_t x,
                              uint32_t y,
                              uint8_t r,
                              uint8_t g,
                              uint8_t b,
                              uint8_t a,
                              int tol,
                              const char *tag) {
  const uint8_t *p = img + ((size_t)y * w + x) * 4u;
  if (abs((int)p[0] - (int)r) > tol || abs((int)p[1] - (int)g) > tol ||
      abs((int)p[2] - (int)b) > tol || abs((int)p[3] - (int)a) > tol) {
    fprintf(stderr, "PIXEL MISMATCH [%s] at (%u,%u): got (%u,%u,%u,%u) want (%u,%u,%u,%u) tol=%d\n",
            tag, x, y, p[0], p[1], p[2], p[3], r, g, b, a, tol);
    abort();
  }
}

/* --- End-to-End Lavapipe Vulkan 1.3 Graphics & Compute Suite --- */

static void test_e2e_lavapipe_graphics(void) {
  test_worker_t tw;
  spawn_worker(&tw, false);

  /* 1. Device info: KMTL_FEAT_GRAPHICS set, KMTL_FEAT_DISPLAY clear. */
  struct kmtl_device_info dinfo = {0};
  rpc_ok(&tw, KMTL_OP_GET_DEVICE_INFO, 0, 0, 0, 0, NULL, 0, &dinfo, sizeof(dinfo));
  printf("vk_graphics_test: device='%s' flags=0x%x\n", dinfo.name, dinfo.flags);
  assert((dinfo.flags & KMTL_FEAT_GRAPHICS) != 0);
  assert((dinfo.flags & KMTL_FEAT_IOSURFACE) != 0);
  assert((dinfo.flags & KMTL_FEAT_DISPLAY) == 0);

  const uint32_t cid = 1u;
  rpc_ok(&tw, KMTL_OP_CLIENT_OPEN, cid, 0, 0, 0, NULL, 0, NULL, 0);
  uint64_t q = rpc_ok(&tw, KMTL_OP_CREATE_QUEUE, cid, 0, 0, 0, NULL, 0, NULL, 0).handle;

  /* Display opcodes & commands must return KMTL_ERR_UNSUPP on Linux worker. */
  for (uint32_t dop = KMTL_OP_CREATE_SURFACE; dop <= KMTL_OP_PRESENT_DRAWABLE; dop++) {
    assert(rpc_call(&tw, dop, cid, 0, 0, 0, NULL, 0, NULL, 0).status == KMTL_ERR_UNSUPP);
  }
  {
    cmd_stream_t pcs = {0};
    struct kmtl_cmd_hdr ph = {.op = KMTL_CMD_PRESENT_DRAWABLE, .flags = 0, .size = 16};
    uint64_t pad = 0;
    uint8_t prec[16];
    memcpy(prec, &ph, 8);
    memcpy(prec + 8, &pad, 8);
    cs_push(&pcs, prec, sizeof(prec));
    assert(rpc_call(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, pcs.buf,
                    (uint32_t)pcs.len, NULL, 0).status == KMTL_ERR_UNSUPP);
    free(pcs.buf);
  }

  /* Compile shared MSL library covering triangle, depth, textured quad, and compute vadd. */
  const char *msl =
      "#include <metal_stdlib>\n"
      "using namespace metal;\n"
      "struct TriOut {\n"
      "  float4 position [[position]];\n"
      "  float4 color;\n"
      "};\n"
      "struct TriParams {\n"
      "  float4 color;\n"
      "  float zval;\n"
      "  float scale;\n"
      "};\n"
      "vertex TriOut vs_tri(constant TriParams &p [[buffer(0)]], uint vid [[vertex_id]]) {\n"
      "  TriOut out;\n"
      "  float2 pos;\n"
      "  if (vid == 0u) pos = float2(0.0f, 0.6f);\n"
      "  else if (vid == 1u) pos = float2(0.6f, -0.4f);\n"
      "  else pos = float2(-0.6f, -0.4f);\n"
      "  out.position = float4(pos * p.scale, p.zval, 1.0f);\n"
      "  out.color = p.color;\n"
      "  return out;\n"
      "}\n"
      "vertex TriOut vs_full(constant TriParams &p [[buffer(0)]], uint vid [[vertex_id]]) {\n"
      "  TriOut out;\n"
      "  float2 pos;\n"
      "  if (vid == 0u) pos = float2(-1.0f, 3.0f);\n"
      "  else if (vid == 1u) pos = float2(3.0f, -1.0f);\n"
      "  else pos = float2(-1.0f, -1.0f);\n"
      "  out.position = float4(pos, p.zval, 1.0f);\n"
      "  out.color = p.color;\n"
      "  return out;\n"
      "}\n"
      "fragment float4 fs_color(TriOut in [[stage_in]]) {\n"
      "  return in.color;\n"
      "}\n"
      "struct QuadIn {\n"
      "  float2 pos [[attribute(0)]];\n"
      "  float2 uv [[attribute(1)]];\n"
      "};\n"
      "struct QuadOut {\n"
      "  float4 position [[position]];\n"
      "  float2 uv;\n"
      "};\n"
      "vertex QuadOut vs_quad(QuadIn in [[stage_in]]) {\n"
      "  QuadOut out;\n"
      "  out.position = float4(in.pos, 0.5f, 1.0f);\n"
      "  out.uv = in.uv;\n"
      "  return out;\n"
      "}\n"
      "fragment float4 fs_tex(QuadOut in [[stage_in]],\n"
      "                       texture2d<float> tex [[texture(0)]],\n"
      "                       sampler samp [[sampler(0)]]) {\n"
      "  return tex.sample(samp, in.uv);\n"
      "}\n"
      "kernel void vadd(device const float *a [[buffer(0)]],\n"
      "                 device const float *b [[buffer(1)]],\n"
      "                 device float *c [[buffer(2)]],\n"
      "                 uint tid [[thread_position_in_grid]]) {\n"
      "  c[tid] = a[tid] + b[tid];\n"
      "}\n"
      "kernel void k_sample(texture2d<float> img [[texture(0)]],\n"
      "                     sampler s [[sampler(0)]],\n"
      "                     device float4 *out [[buffer(0)]],\n"
      "                     uint tid [[thread_position_in_grid]]) {\n"
      "  if (tid == 0u) out[0] = img.sample(s, float2(0.5f, 0.5f));\n"
      "}\n";

  uint64_t lib = create_lib_src(&tw, cid, msl);

  struct kmtl_resp_hdr r_vs_tri = create_fn_raw(&tw, cid, lib, "vs_tri");
  if ((dinfo.flags & KMTL_FEAT_NATIVE_METALLIB) == 0) {
    assert(r_vs_tri.status == KMTL_ERR_UNSUPP);
    printf("vk_graphics_test: SKIP MSL graphics draw/compute tests (libair2 unavailable)\n");
    rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
    shutdown_worker_check_validation(&tw, "graphics-lavapipe-no-air2");
    return;
  }
  assert(r_vs_tri.status == KMTL_OK && r_vs_tri.arg0 == KMTL_FN_TYPE_VERTEX);
  struct kmtl_resp_hdr r_vs_full = create_fn_raw(&tw, cid, lib, "vs_full");
  assert(r_vs_full.status == KMTL_OK && r_vs_full.arg0 == KMTL_FN_TYPE_VERTEX);
  struct kmtl_resp_hdr r_fs_col = create_fn_raw(&tw, cid, lib, "fs_color");
  assert(r_fs_col.status == KMTL_OK && r_fs_col.arg0 == KMTL_FN_TYPE_FRAGMENT);
  struct kmtl_resp_hdr r_vs_quad = create_fn_raw(&tw, cid, lib, "vs_quad");
  assert(r_vs_quad.status == KMTL_OK && r_vs_quad.arg0 == KMTL_FN_TYPE_VERTEX);
  struct kmtl_resp_hdr r_fs_tex = create_fn_raw(&tw, cid, lib, "fs_tex");
  assert(r_fs_tex.status == KMTL_OK && r_fs_tex.arg0 == KMTL_FN_TYPE_FRAGMENT);
  struct kmtl_resp_hdr r_vadd = create_fn_raw(&tw, cid, lib, "vadd");
  assert(r_vadd.status == KMTL_OK && r_vadd.arg0 == KMTL_FN_TYPE_KERNEL);

  /* --- Test A: Colored 3D Triangle + Negative Viewport Y-up NDC + Winding/Culling + WriteMask --- */
  uint64_t rt_col = create_tex_2d(&tw, cid, 70u, 64u, 64u, 1u, 0x5u); /* ShaderRead | RenderTarget */
  struct kmtl_render_pipeline_desc rpd = {0};
  rpd.vertex_fn_handle = r_vs_tri.handle;
  rpd.fragment_fn_handle = r_fs_col.handle;
  rpd.raster_sample_count = 1u;
  rpd.flags = KMTL_RPSO_FLAG_RASTER_ENABLED;
  rpd.color_attachments[0].pixel_format = 70u;
  rpd.color_attachments[0].write_mask = 0xFu;
  uint64_t rpso_tri = rpc_ok(&tw, KMTL_OP_CREATE_RENDER_PIPELINE, cid, 0, 0, 0, &rpd, sizeof(rpd), NULL, 0).handle;

  /* Helper struct matching MSL TriParams (24 bytes). */
  struct { float r, g, b, a, zval, scale; } tri_params = {1.0f, 0.0f, 0.0f, 1.0f, 0.5f, 1.0f};

  /* Pass A1: Back-face culling + CW front face -> CW triangle must be VISIBLE and Y-up! */
  {
    cmd_stream_t cs = {0};
    struct {
      struct kmtl_cmd_begin_render_pass rp;
      struct kmtl_rp_color_attach ca;
    } brp;
    memset(&brp, 0, sizeof(brp));
    brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
    brp.rp.hdr.size = sizeof(brp);
    brp.rp.color_count = 1u;
    brp.ca.tex_handle = rt_col;
    brp.ca.load_action = 2u;  /* Clear */
    brp.ca.store_action = 1u; /* Store */
    brp.ca.clear_b = 1.0;
    brp.ca.clear_a = 1.0;
    cs_push(&cs, &brp, sizeof(brp));

    struct kmtl_cmd_set_state sp = {{KMTL_CMD_SET_RENDER_PIPELINE, 0, sizeof(sp)}, rpso_tri};
    cs_push(&cs, &sp, sizeof(sp));
    struct kmtl_cmd_set_u32 cull = {{KMTL_CMD_SET_CULL_MODE, 0, sizeof(cull)}, 2u /* Back */, 0};
    cs_push(&cs, &cull, sizeof(cull));
    struct kmtl_cmd_set_u32 wind = {{KMTL_CMD_SET_FRONT_FACING_WINDING, 0, sizeof(wind)}, 0u /* CW */, 0};
    cs_push(&cs, &wind, sizeof(wind));
    struct {
      struct kmtl_cmd_set_bytes sb;
      float data[6];
    } vb = {{{KMTL_CMD_SET_VERTEX_BYTES, 0, sizeof(vb)}, 0u, sizeof(tri_params)},
            {tri_params.r, tri_params.g, tri_params.b, tri_params.a, tri_params.zval, tri_params.scale}};
    cs_push(&cs, &vb, sizeof(vb));
    struct kmtl_cmd_draw_primitives dr = {
        {KMTL_CMD_DRAW_PRIMITIVES, 0, sizeof(dr)}, 3u /* Triangle */, 0, 0, 3, 1, 0};
    cs_push(&cs, &dr, sizeof(dr));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);

    rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, cs.buf, (uint32_t)cs.len,
           NULL, 0);
    free(cs.buf);

    uint8_t img[64 * 64 * 4];
    tex_get_rgba8(&tw, cid, rt_col, 0, 64, 64, img);
    /* Metal Y-up: top apex at y=+0.6 -> framebuffer y=12.8; base at y=-0.4 -> framebuffer y=44.8. */
    assert_pixel_near(img, 64, 32, 16, 255, 0, 0, 255, 0, "A1-yup-top-apex");
    assert_pixel_near(img, 64, 32, 32, 255, 0, 0, 255, 0, "A1-center");
    assert_pixel_near(img, 64, 32, 56, 0, 0, 255, 255, 0, "A1-below-base-blue");
    assert_pixel_near(img, 64, 2, 2, 0, 0, 255, 255, 0, "A1-corner-blue");
    printf("vk_graphics_test: Test A1 (colored triangle + Y-up negative viewport + CW front) OK\n");
  }

  /* Pass A2: Same triangle with Back-face culling + CCW front face -> MUST be 100% culled! */
  {
    cmd_stream_t cs = {0};
    struct {
      struct kmtl_cmd_begin_render_pass rp;
      struct kmtl_rp_color_attach ca;
    } brp;
    memset(&brp, 0, sizeof(brp));
    brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
    brp.rp.hdr.size = sizeof(brp);
    brp.rp.color_count = 1u;
    brp.ca.tex_handle = rt_col;
    brp.ca.load_action = 2u;
    brp.ca.store_action = 1u;
    brp.ca.clear_b = 1.0;
    brp.ca.clear_a = 1.0;
    cs_push(&cs, &brp, sizeof(brp));

    struct kmtl_cmd_set_state sp = {{KMTL_CMD_SET_RENDER_PIPELINE, 0, sizeof(sp)}, rpso_tri};
    cs_push(&cs, &sp, sizeof(sp));
    struct kmtl_cmd_set_u32 cull = {{KMTL_CMD_SET_CULL_MODE, 0, sizeof(cull)}, 2u /* Back */, 0};
    cs_push(&cs, &cull, sizeof(cull));
    struct kmtl_cmd_set_u32 wind = {{KMTL_CMD_SET_FRONT_FACING_WINDING, 0, sizeof(wind)}, 1u /* CCW */, 0};
    cs_push(&cs, &wind, sizeof(wind));
    struct {
      struct kmtl_cmd_set_bytes sb;
      float data[6];
    } vb = {{{KMTL_CMD_SET_VERTEX_BYTES, 0, sizeof(vb)}, 0u, sizeof(tri_params)},
            {1.0f, 0.0f, 0.0f, 1.0f, 0.5f, 1.0f}};
    cs_push(&cs, &vb, sizeof(vb));
    struct kmtl_cmd_draw_primitives dr = {
        {KMTL_CMD_DRAW_PRIMITIVES, 0, sizeof(dr)}, 3u, 0, 0, 3, 1, 0};
    cs_push(&cs, &dr, sizeof(dr));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);

    rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, cs.buf, (uint32_t)cs.len,
           NULL, 0);
    free(cs.buf);

    uint8_t img[64 * 64 * 4];
    tex_get_rgba8(&tw, cid, rt_col, 0, 64, 64, img);
    assert_pixel_near(img, 64, 32, 16, 0, 0, 255, 255, 0, "A2-culled-apex");
    assert_pixel_near(img, 64, 32, 32, 0, 0, 255, 255, 0, "A2-culled-center");
    printf("vk_graphics_test: Test A2 (CCW winding back-face culling under negative viewport) OK\n");
  }

  /* Pass A3: Verify reversed MTLColorWriteMask (Green = 0x4 in Metal -> G bit in Vulkan). */
  {
    struct kmtl_render_pipeline_desc rpd_g = rpd;
    rpd_g.color_attachments[0].write_mask = 0x4u; /* MTLColorWriteMaskGreen */
    uint64_t rpso_g =
        rpc_ok(&tw, KMTL_OP_CREATE_RENDER_PIPELINE, cid, 0, 0, 0, &rpd_g, sizeof(rpd_g), NULL, 0).handle;

    cmd_stream_t cs = {0};
    struct {
      struct kmtl_cmd_begin_render_pass rp;
      struct kmtl_rp_color_attach ca;
    } brp;
    memset(&brp, 0, sizeof(brp));
    brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
    brp.rp.hdr.size = sizeof(brp);
    brp.rp.color_count = 1u;
    brp.ca.tex_handle = rt_col;
    brp.ca.load_action = 2u;
    brp.ca.store_action = 1u;
    brp.ca.clear_b = 1.0;
    brp.ca.clear_a = 1.0;
    cs_push(&cs, &brp, sizeof(brp));
    struct kmtl_cmd_set_state sp = {{KMTL_CMD_SET_RENDER_PIPELINE, 0, sizeof(sp)}, rpso_g};
    cs_push(&cs, &sp, sizeof(sp));
    struct {
      struct kmtl_cmd_set_bytes sb;
      float data[6];
    } vb = {{{KMTL_CMD_SET_VERTEX_BYTES, 0, sizeof(vb)}, 0u, sizeof(tri_params)},
            {1.0f, 1.0f, 1.0f, 1.0f, 0.5f, 1.0f}};
    cs_push(&cs, &vb, sizeof(vb));
    struct kmtl_cmd_draw_primitives dr = {
        {KMTL_CMD_DRAW_PRIMITIVES, 0, sizeof(dr)}, 3u, 0, 0, 3, 1, 0};
    cs_push(&cs, &dr, sizeof(dr));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
    rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, cs.buf, (uint32_t)cs.len,
           NULL, 0);
    free(cs.buf);

    uint8_t img[64 * 64 * 4];
    tex_get_rgba8(&tw, cid, rt_col, 0, 64, 64, img);
    assert_pixel_near(img, 64, 32, 32, 0, 255, 255, 255, 0, "A3-green-write-mask-cyan");
    rpc_ok(&tw, KMTL_OP_DESTROY_RENDER_PIPELINE, cid, rpso_g, 0, 0, NULL, 0, NULL, 0);
    printf("vk_graphics_test: Test A3 (MTLColorWriteMask bit-order reversal) OK\n");
  }

  /* --- Test B: Depth-Tested Overlapping Triangles (Near GREEN first, Far RED second) --- */
  {
    uint64_t rt_depth = create_tex_2d(&tw, cid, 252u /* Depth32Float */, 64u, 64u, 1u, 0x4u);
    struct kmtl_depth_stencil_desc dsd = {0};
    dsd.depth_compare_function = 1u; /* MTLCompareFunctionLess */
    dsd.depth_write_enabled = 1u;
    uint64_t ds_less =
        rpc_ok(&tw, KMTL_OP_CREATE_DEPTH_STENCIL, cid, 0, 0, 0, &dsd, sizeof(dsd), NULL, 0).handle;

    struct kmtl_render_pipeline_desc rpd_d = rpd;
    rpd_d.depth_pixel_format = 252u;
    uint64_t rpso_near =
        rpc_ok(&tw, KMTL_OP_CREATE_RENDER_PIPELINE, cid, 0, 0, 0, &rpd_d, sizeof(rpd_d), NULL, 0).handle;
    rpd_d.vertex_fn_handle = r_vs_full.handle;
    uint64_t rpso_far =
        rpc_ok(&tw, KMTL_OP_CREATE_RENDER_PIPELINE, cid, 0, 0, 0, &rpd_d, sizeof(rpd_d), NULL, 0).handle;

    cmd_stream_t cs = {0};
    struct {
      struct kmtl_cmd_begin_render_pass rp;
      struct kmtl_rp_color_attach ca;
    } brp;
    memset(&brp, 0, sizeof(brp));
    brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
    brp.rp.hdr.size = sizeof(brp);
    brp.rp.color_count = 1u;
    brp.ca.tex_handle = rt_col;
    brp.ca.load_action = 2u;
    brp.ca.store_action = 1u;
    brp.ca.clear_a = 1.0;
    brp.rp.depth.tex_handle = rt_depth;
    brp.rp.depth.load_action = 2u;
    brp.rp.depth.store_action = 0u; /* DontCare */
    brp.rp.depth.clear_depth = 1.0;
    cs_push(&cs, &brp, sizeof(brp));

    struct kmtl_cmd_set_state sds = {{KMTL_CMD_SET_DEPTH_STENCIL_STATE, 0, sizeof(sds)}, ds_less};
    cs_push(&cs, &sds, sizeof(sds));

    /* Draw 1: Near GREEN triangle at z=0.25. */
    struct kmtl_cmd_set_state sp1 = {{KMTL_CMD_SET_RENDER_PIPELINE, 0, sizeof(sp1)}, rpso_near};
    cs_push(&cs, &sp1, sizeof(sp1));
    struct {
      struct kmtl_cmd_set_bytes sb;
      float data[6];
    } vb1 = {{{KMTL_CMD_SET_VERTEX_BYTES, 0, sizeof(vb1)}, 0u, sizeof(tri_params)},
             {0.0f, 1.0f, 0.0f, 1.0f, 0.25f, 1.0f}};
    cs_push(&cs, &vb1, sizeof(vb1));
    struct kmtl_cmd_draw_primitives dr = {{KMTL_CMD_DRAW_PRIMITIVES, 0, sizeof(dr)}, 3u, 0, 0, 3, 1, 0};
    cs_push(&cs, &dr, sizeof(dr));

    /* Draw 2: Far RED fullscreen triangle at z=0.75 (must NOT overwrite center GREEN!). */
    struct kmtl_cmd_set_state sp2 = {{KMTL_CMD_SET_RENDER_PIPELINE, 0, sizeof(sp2)}, rpso_far};
    cs_push(&cs, &sp2, sizeof(sp2));
    struct {
      struct kmtl_cmd_set_bytes sb;
      float data[6];
    } vb2 = {{{KMTL_CMD_SET_VERTEX_BYTES, 0, sizeof(vb2)}, 0u, sizeof(tri_params)},
             {1.0f, 0.0f, 0.0f, 1.0f, 0.75f, 1.0f}};
    cs_push(&cs, &vb2, sizeof(vb2));
    cs_push(&cs, &dr, sizeof(dr));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);

    rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, cs.buf, (uint32_t)cs.len,
           NULL, 0);
    free(cs.buf);

    uint8_t img[64 * 64 * 4];
    tex_get_rgba8(&tw, cid, rt_col, 0, 64, 64, img);
    assert_pixel_near(img, 64, 32, 32, 0, 255, 0, 255, 0, "B-near-green-wins-depth");
    assert_pixel_near(img, 64, 4, 4, 255, 0, 0, 255, 0, "B-far-red-corner");

    rpc_ok(&tw, KMTL_OP_DESTROY_RENDER_PIPELINE, cid, rpso_near, 0, 0, NULL, 0, NULL, 0);
    rpc_ok(&tw, KMTL_OP_DESTROY_RENDER_PIPELINE, cid, rpso_far, 0, 0, NULL, 0, NULL, 0);
    rpc_ok(&tw, KMTL_OP_DESTROY_DEPTH_STENCIL, cid, ds_less, 0, 0, NULL, 0, NULL, 0);
    rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, rt_depth, 0, 0, NULL, 0, NULL, 0);
    printf("vk_graphics_test: Test B (depth-tested overlapping triangles) OK\n");
  }

  /* --- Test C: Textured Indexed Quad + MTLVertexDescriptor + Mipmap Gen + Blit Tex->Buf --- */
  {
    /* 4x4 4-quadrant texture with 3 mip levels (4x4, 2x2, 1x1). */
    uint64_t src_tex = create_tex_2d(&tw, cid, 70u, 4u, 4u, 3u, 0x1u);
    uint8_t checker[4 * 4 * 4];
    for (uint32_t y = 0; y < 4; y++) {
      for (uint32_t x = 0; x < 4; x++) {
        uint8_t *p = checker + (y * 4u + x) * 4u;
        if (y < 2 && x < 2) { p[0] = 255; p[1] = 0; p[2] = 0; p[3] = 255; }       /* Top-left: RED */
        else if (y < 2 && x >= 2) { p[0] = 0; p[1] = 255; p[2] = 0; p[3] = 255; } /* Top-right: GREEN */
        else if (y >= 2 && x < 2) { p[0] = 0; p[1] = 0; p[2] = 255; p[3] = 255; } /* Bottom-left: BLUE */
        else { p[0] = 255; p[1] = 255; p[2] = 0; p[3] = 255; }                    /* Bottom-right: YELLOW */
      }
    }
    tex_put_rgba8(&tw, cid, src_tex, 0, 4, 4, checker);

    /* Generate mipmaps via blit command and check 1x1 average mip2. */
    {
      cmd_stream_t cs = {0};
      cs_hdr(&cs, KMTL_CMD_BEGIN_BLIT, 0);
      struct kmtl_cmd_blit_gen_mipmaps gm = {{KMTL_CMD_BLIT_GENERATE_MIPMAPS, 0, sizeof(gm)}, src_tex};
      cs_push(&cs, &gm, sizeof(gm));
      cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
      rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, cs.buf, (uint32_t)cs.len,
             NULL, 0);
      free(cs.buf);
      uint8_t mip2[4];
      tex_get_rgba8(&tw, cid, src_tex, 2, 1, 1, mip2);
      /* Avg of (255,0,0), (0,255,0), (0,0,255), (255,255,0) = (127.5, 127.5, 63.75, 255). */
      assert_pixel_near(mip2, 1, 0, 0, 128, 128, 64, 255, 2, "C-mipmap-1x1-avg");
    }

    struct kmtl_sampler_desc sd = {0};
    sd.min_filter = 0u; /* Nearest */
    sd.mag_filter = 0u;
    sd.mip_filter = 0u; /* NotMipmapped */
    sd.max_anisotropy = 1u;
    sd.s_address_mode = 0u; /* ClampToEdge */
    sd.t_address_mode = 0u;
    sd.r_address_mode = 0u;
    sd.normalized_coordinates = 1u;
    uint64_t samp = rpc_ok(&tw, KMTL_OP_CREATE_SAMPLER, cid, 0, 0, 0, &sd, sizeof(sd), NULL, 0).handle;

    /* Create vertex buffer (4 vertices: pos.xy, uv.xy) and uint16 index buffer (6 indices). */
    struct kmtl_resp_hdr r_vb = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 4096, 0, NULL, 0, NULL, 0);
    struct kmtl_resp_hdr r_ib = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 4096, 0, NULL, 0, NULL, 0);
    struct kmtl_resp_hdr r_rb = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 64 * 64 * 4, 0, NULL, 0, NULL, 0);
    const float verts[4 * 4] = {
        /* pos.x, pos.y (Metal Y-up NDC), uv.x, uv.y (Metal top-left UV 0,0) */
        -1.0f,  1.0f,  0.0f, 0.0f, /* top-left */
         1.0f,  1.0f,  1.0f, 0.0f, /* top-right */
         1.0f, -1.0f,  1.0f, 1.0f, /* bottom-right */
        -1.0f, -1.0f,  0.0f, 1.0f, /* bottom-left */
    };
    const uint16_t idxs[6] = {0, 1, 2, 0, 2, 3};
    memcpy(tw.shm + r_vb.arg0, verts, sizeof(verts));
    memcpy(tw.shm + r_ib.arg0, idxs, sizeof(idxs));

    /* Build render pipeline descriptor with 2 vertex attrs + 1 vertex layout. */
    struct {
      struct kmtl_render_pipeline_desc desc;
      struct kmtl_vertex_attr_desc attrs[2];
      struct kmtl_vertex_layout_desc layout;
    } qpipe;
    memset(&qpipe, 0, sizeof(qpipe));
    qpipe.desc.vertex_fn_handle = r_vs_quad.handle;
    qpipe.desc.fragment_fn_handle = r_fs_tex.handle;
    qpipe.desc.raster_sample_count = 1u;
    qpipe.desc.flags = KMTL_RPSO_FLAG_RASTER_ENABLED;
    qpipe.desc.num_vertex_attrs = 2u;
    qpipe.desc.num_vertex_layouts = 1u;
    qpipe.desc.color_attachments[0].pixel_format = 70u;
    qpipe.desc.color_attachments[0].write_mask = 0xFu;
    qpipe.attrs[0] = (struct kmtl_vertex_attr_desc){.attr_index = 0, .format = 29u /* Float2 */, .offset = 0, .buffer_index = 0};
    qpipe.attrs[1] = (struct kmtl_vertex_attr_desc){.attr_index = 1, .format = 29u /* Float2 */, .offset = 8, .buffer_index = 0};
    qpipe.layout = (struct kmtl_vertex_layout_desc){.layout_index = 0, .stride = 16, .step_function = 1u /* PerVertex */, .step_rate = 1};
    uint64_t rpso_quad =
        rpc_ok(&tw, KMTL_OP_CREATE_RENDER_PIPELINE, cid, 0, 0, 0, &qpipe, sizeof(qpipe), NULL, 0).handle;

    cmd_stream_t cs = {0};
    struct {
      struct kmtl_cmd_begin_render_pass rp;
      struct kmtl_rp_color_attach ca;
    } brp;
    memset(&brp, 0, sizeof(brp));
    brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
    brp.rp.hdr.size = sizeof(brp);
    brp.rp.color_count = 1u;
    brp.ca.tex_handle = rt_col;
    brp.ca.load_action = 2u;
    brp.ca.store_action = 1u;
    brp.ca.clear_a = 1.0;
    cs_push(&cs, &brp, sizeof(brp));

    struct kmtl_cmd_set_state sp = {{KMTL_CMD_SET_RENDER_PIPELINE, 0, sizeof(sp)}, rpso_quad};
    cs_push(&cs, &sp, sizeof(sp));
    struct kmtl_cmd_set_buffer svb = {{KMTL_CMD_SET_VERTEX_BUFFER, 0, sizeof(svb)}, 0u, 0u, r_vb.handle, 0u};
    cs_push(&cs, &svb, sizeof(svb));
    struct kmtl_cmd_set_texture sft = {{KMTL_CMD_SET_FRAGMENT_TEXTURE, 0, sizeof(sft)}, 0u, 0u, src_tex};
    cs_push(&cs, &sft, sizeof(sft));
    struct kmtl_cmd_set_sampler sfs = {{KMTL_CMD_SET_FRAGMENT_SAMPLER, 0, sizeof(sfs)}, 0u, 0u, samp, 0.0f, 0.0f};
    cs_push(&cs, &sfs, sizeof(sfs));
    struct kmtl_cmd_draw_indexed di = {
        {KMTL_CMD_DRAW_INDEXED_PRIMITIVES, 0, sizeof(di)},
        3u /* Triangle */, 0u /* UInt16 */, 6u, r_ib.handle, 0u, 1u, 0, 0u};
    cs_push(&cs, &di, sizeof(di));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);

    /* Also blit rt_col -> readback buffer in the same command buffer! */
    cs_hdr(&cs, KMTL_CMD_BEGIN_BLIT, 0);
    struct kmtl_cmd_blit_buf_tex t2b = {
        {KMTL_CMD_BLIT_COPY_TEXTURE_TO_BUFFER, 0, sizeof(t2b)},
        r_rb.handle, 0u, 64u * 4u, 64u * 64u * 4u, rt_col, 0u, 0u, 0u, 0u, 0u, 64u, 64u, 1u, 0u, 0u};
    cs_push(&cs, &t2b, sizeof(t2b));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);

    rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, cs.buf, (uint32_t)cs.len,
           NULL, 0);
    free(cs.buf);

    uint8_t img[64 * 64 * 4];
    tex_get_rgba8(&tw, cid, rt_col, 0, 64, 64, img);
    const uint8_t *rb = tw.shm + r_rb.arg0;
    assert(memcmp(img, rb, sizeof(img)) == 0);
    assert_pixel_near(img, 64, 16, 16, 255, 0, 0, 255, 0, "C-quad-TL-red");
    assert_pixel_near(img, 64, 48, 16, 0, 255, 0, 255, 0, "C-quad-TR-green");
    assert_pixel_near(img, 64, 16, 48, 0, 0, 255, 255, 0, "C-quad-BL-blue");
    assert_pixel_near(img, 64, 48, 48, 255, 255, 0, 255, 0, "C-quad-BR-yellow");

    rpc_ok(&tw, KMTL_OP_DESTROY_RENDER_PIPELINE, cid, rpso_quad, 0, 0, NULL, 0, NULL, 0);
    rpc_ok(&tw, KMTL_OP_DESTROY_SAMPLER, cid, samp, 0, 0, NULL, 0, NULL, 0);
    rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, src_tex, 0, 0, NULL, 0, NULL, 0);
    rpc_ok(&tw, KMTL_OP_DESTROY_BUFFER, cid, r_vb.handle, 0, 0, NULL, 0, NULL, 0);
    rpc_ok(&tw, KMTL_OP_DESTROY_BUFFER, cid, r_ib.handle, 0, 0, NULL, 0, NULL, 0);
    rpc_ok(&tw, KMTL_OP_DESTROY_BUFFER, cid, r_rb.handle, 0, 0, NULL, 0, NULL, 0);
    printf("vk_graphics_test: Test C (textured indexed quad + vertex desc + mipmaps + blit t2b) OK\n");
  }

  /* --- Test D: Alpha Blending + Scissor Rect --- */
  {
    struct kmtl_render_pipeline_desc rpd_b = {0};
    rpd_b.vertex_fn_handle = r_vs_full.handle;
    rpd_b.fragment_fn_handle = r_fs_col.handle;
    rpd_b.raster_sample_count = 1u;
    rpd_b.flags = KMTL_RPSO_FLAG_RASTER_ENABLED;
    rpd_b.color_attachments[0].pixel_format = 70u;
    rpd_b.color_attachments[0].write_mask = 0xFu;
    rpd_b.color_attachments[0].blending_enabled = 1u;
    rpd_b.color_attachments[0].rgb_blend_op = 0u;     /* Add */
    rpd_b.color_attachments[0].alpha_blend_op = 0u;   /* Add */
    rpd_b.color_attachments[0].src_rgb_blend = 4u;    /* SourceAlpha */
    rpd_b.color_attachments[0].dst_rgb_blend = 5u;    /* OneMinusSourceAlpha */
    rpd_b.color_attachments[0].src_alpha_blend = 1u;  /* One */
    rpd_b.color_attachments[0].dst_alpha_blend = 5u;  /* OneMinusSourceAlpha */
    uint64_t rpso_blend =
        rpc_ok(&tw, KMTL_OP_CREATE_RENDER_PIPELINE, cid, 0, 0, 0, &rpd_b, sizeof(rpd_b), NULL, 0).handle;

    cmd_stream_t cs = {0};
    struct {
      struct kmtl_cmd_begin_render_pass rp;
      struct kmtl_rp_color_attach ca;
    } brp;
    memset(&brp, 0, sizeof(brp));
    brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
    brp.rp.hdr.size = sizeof(brp);
    brp.rp.color_count = 1u;
    brp.ca.tex_handle = rt_col;
    brp.ca.load_action = 2u;
    brp.ca.store_action = 1u;
    brp.ca.clear_a = 1.0;
    cs_push(&cs, &brp, sizeof(brp));

    struct kmtl_cmd_set_state sp = {{KMTL_CMD_SET_RENDER_PIPELINE, 0, sizeof(sp)}, rpso_blend};
    cs_push(&cs, &sp, sizeof(sp));
    struct kmtl_cmd_set_scissor sc = {{KMTL_CMD_SET_SCISSOR_RECT, 0, sizeof(sc)}, {16u, 16u, 32u, 32u}};
    cs_push(&cs, &sc, sizeof(sc));
    struct {
      struct kmtl_cmd_set_bytes sb;
      float data[6];
    } vb = {{{KMTL_CMD_SET_VERTEX_BYTES, 0, sizeof(vb)}, 0u, sizeof(tri_params)},
            {1.0f, 0.0f, 0.0f, 0.5f, 0.5f, 1.0f}};
    cs_push(&cs, &vb, sizeof(vb));
    struct kmtl_cmd_draw_primitives dr = {{KMTL_CMD_DRAW_PRIMITIVES, 0, sizeof(dr)}, 3u, 0, 0, 3, 1, 0};
    cs_push(&cs, &dr, sizeof(dr));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);

    rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, cs.buf, (uint32_t)cs.len,
           NULL, 0);
    free(cs.buf);

    uint8_t img[64 * 64 * 4];
    tex_get_rgba8(&tw, cid, rt_col, 0, 64, 64, img);
    assert_pixel_near(img, 64, 32, 32, 128, 0, 0, 255, 2, "D-inside-scissor-blended");
    assert_pixel_near(img, 64, 4, 4, 0, 0, 0, 255, 0, "D-outside-scissor-clear");

    rpc_ok(&tw, KMTL_OP_DESTROY_RENDER_PIPELINE, cid, rpso_blend, 0, 0, NULL, 0, NULL, 0);
    printf("vk_graphics_test: Test D (alpha blending + scissor rect) OK\n");
  }

  /* --- Test E: Compute Regression on Graphics-Capable Worker --- */
  {
    uint64_t cpso =
        rpc_ok(&tw, KMTL_OP_CREATE_COMPUTE_PIPELINE, cid, r_vadd.handle, 0, 0, NULL, 0, NULL, 0).handle;
    struct kmtl_resp_hdr ba = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 4096, 0, NULL, 0, NULL, 0);
    struct kmtl_resp_hdr bb = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 4096, 0, NULL, 0, NULL, 0);
    struct kmtl_resp_hdr bc = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 4096, 0, NULL, 0, NULL, 0);
    float *pa = (float *)(tw.shm + ba.arg0);
    float *pb = (float *)(tw.shm + bb.arg0);
    float *pc = (float *)(tw.shm + bc.arg0);
    for (int i = 0; i < 64; i++) { pa[i] = (float)i; pb[i] = (float)(i * 2); pc[i] = -1.0f; }

    cmd_stream_t cs = {0};
    cs_hdr(&cs, KMTL_CMD_BEGIN_COMPUTE, 0);
    struct kmtl_cmd_set_pipeline sp = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(sp)}, cpso};
    cs_push(&cs, &sp, sizeof(sp));
    struct kmtl_cmd_set_buffer sb0 = {{KMTL_CMD_SET_BUFFER, 0, sizeof(sb0)}, 0, 0, ba.handle, 0};
    struct kmtl_cmd_set_buffer sb1 = {{KMTL_CMD_SET_BUFFER, 0, sizeof(sb1)}, 1, 0, bb.handle, 0};
    struct kmtl_cmd_set_buffer sb2 = {{KMTL_CMD_SET_BUFFER, 0, sizeof(sb2)}, 2, 0, bc.handle, 0};
    cs_push(&cs, &sb0, sizeof(sb0));
    cs_push(&cs, &sb1, sizeof(sb1));
    cs_push(&cs, &sb2, sizeof(sb2));
    struct kmtl_cmd_dispatch dp = {{KMTL_CMD_DISPATCH_THREADS, 0, sizeof(dp)}, 64, 1, 1, 16, 1, 1};
    cs_push(&cs, &dp, sizeof(dp));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);

    rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, cs.buf, (uint32_t)cs.len,
           NULL, 0);
    free(cs.buf);
    for (int i = 0; i < 64; i++) {
      assert(fabsf(pc[i] - (float)(i * 3)) < 1e-5f);
    }
    printf("vk_graphics_test: Test E (compute regression on graphics worker) OK\n");
  }

  /* --- Test F: MSAA 4x Hardware Resolve + Swizzled Texture View + Compute Texture Sampling --- */
  {
    struct kmtl_texture_desc msaa_td = {0};
    msaa_td.texture_type = 4u; /* Texture2DMultisample */
    msaa_td.pixel_format = 70u;
    msaa_td.width = 32u;
    msaa_td.height = 32u;
    msaa_td.depth = 1u;
    msaa_td.mipmap_level_count = 1u;
    msaa_td.sample_count = 4u;
    msaa_td.array_length = 1u;
    msaa_td.storage_mode = KMTL_STORAGE_MODE_PRIVATE;
    msaa_td.usage = 0x4u; /* RenderTarget */
    uint64_t msaa_tex =
        rpc_ok(&tw, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &msaa_td, sizeof(msaa_td), NULL, 0).handle;
    uint64_t res_tex = create_tex_2d(&tw, cid, 70u, 32u, 32u, 1u, 0x5u);

    struct kmtl_render_pipeline_desc rpd_ms = {0};
    rpd_ms.vertex_fn_handle = r_vs_full.handle;
    rpd_ms.fragment_fn_handle = r_fs_col.handle;
    rpd_ms.raster_sample_count = 4u;
    rpd_ms.flags = KMTL_RPSO_FLAG_RASTER_ENABLED;
    rpd_ms.color_attachments[0].pixel_format = 70u;
    rpd_ms.color_attachments[0].write_mask = 0xFu;
    uint64_t rpso_ms =
        rpc_ok(&tw, KMTL_OP_CREATE_RENDER_PIPELINE, cid, 0, 0, 0, &rpd_ms, sizeof(rpd_ms), NULL, 0).handle;

    cmd_stream_t cs = {0};
    struct {
      struct kmtl_cmd_begin_render_pass rp;
      struct kmtl_rp_color_attach ca;
    } brp;
    memset(&brp, 0, sizeof(brp));
    brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
    brp.rp.hdr.size = sizeof(brp);
    brp.rp.color_count = 1u;
    brp.ca.tex_handle = msaa_tex;
    brp.ca.resolve_tex_handle = res_tex;
    brp.ca.load_action = 2u;  /* Clear */
    brp.ca.store_action = 2u; /* MultisampleResolve */
    brp.ca.clear_a = 1.0;
    cs_push(&cs, &brp, sizeof(brp));
    struct kmtl_cmd_set_state sp = {{KMTL_CMD_SET_RENDER_PIPELINE, 0, sizeof(sp)}, rpso_ms};
    cs_push(&cs, &sp, sizeof(sp));
    struct {
      struct kmtl_cmd_set_bytes sb;
      float data[6];
    } vb = {{{KMTL_CMD_SET_VERTEX_BYTES, 0, sizeof(vb)}, 0u, sizeof(tri_params)},
            {1.0f, 0.0f, 0.0f, 1.0f, 0.5f, 1.0f}};
    cs_push(&cs, &vb, sizeof(vb));
    struct kmtl_cmd_draw_primitives dr = {{KMTL_CMD_DRAW_PRIMITIVES, 0, sizeof(dr)}, 3u, 0, 0, 3, 1, 0};
    cs_push(&cs, &dr, sizeof(dr));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
    rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, cs.buf, (uint32_t)cs.len,
           NULL, 0);
    free(cs.buf);

    uint8_t img[32 * 32 * 4];
    tex_get_rgba8(&tw, cid, res_tex, 0, 32, 32, img);
    assert_pixel_near(img, 32, 16, 16, 255, 0, 0, 255, 0, "F-msaa4x-resolve-red");

    /* Create a BGRA-swizzled texture view of res_tex (RED -> BLUE) and sample it from compute! */
    struct kmtl_texture_desc vtd = {0};
    vtd.texture_type = 2u;
    vtd.pixel_format = 70u;
    vtd.parent_handle = res_tex;
    vtd.base_level = 0u;
    vtd.level_count = 1u;
    vtd.base_slice = 0u;
    vtd.slice_count = 1u;
    vtd.swizzle[0] = 4u; /* Blue -> R */
    vtd.swizzle[1] = 3u; /* Green -> G */
    vtd.swizzle[2] = 2u; /* Red -> B */
    vtd.swizzle[3] = 5u; /* Alpha -> A */
    vtd.flags = KMTL_TEX_DESC_FLAG_VIEW | KMTL_TEX_DESC_FLAG_SWIZZLE;
    uint64_t view_tex =
        rpc_ok(&tw, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &vtd, sizeof(vtd), NULL, 0).handle;

    struct kmtl_sampler_desc sd = {.max_anisotropy = 1u, .normalized_coordinates = 1u};
    uint64_t samp = rpc_ok(&tw, KMTL_OP_CREATE_SAMPLER, cid, 0, 0, 0, &sd, sizeof(sd), NULL, 0).handle;
    struct kmtl_resp_hdr r_ks = create_fn_raw(&tw, cid, lib, "k_sample");
    assert(r_ks.status == KMTL_OK && r_ks.arg0 == KMTL_FN_TYPE_KERNEL);
    uint64_t cpso_s =
        rpc_ok(&tw, KMTL_OP_CREATE_COMPUTE_PIPELINE, cid, r_ks.handle, 0, 0, NULL, 0, NULL, 0).handle;
    struct kmtl_resp_hdr bout = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 4096, 0, NULL, 0, NULL, 0);

    cmd_stream_t ccs = {0};
    cs_hdr(&ccs, KMTL_CMD_BEGIN_COMPUTE, 0);
    struct kmtl_cmd_set_pipeline csp = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(csp)}, cpso_s};
    cs_push(&ccs, &csp, sizeof(csp));
    struct kmtl_cmd_set_buffer csb = {{KMTL_CMD_SET_BUFFER, 0, sizeof(csb)}, 0, 0, bout.handle, 0};
    cs_push(&ccs, &csb, sizeof(csb));
    struct kmtl_cmd_set_texture cst = {{KMTL_CMD_SET_COMPUTE_TEXTURE, 0, sizeof(cst)}, 0, 0, view_tex};
    cs_push(&ccs, &cst, sizeof(cst));
    struct kmtl_cmd_set_sampler css = {{KMTL_CMD_SET_COMPUTE_SAMPLER, 0, sizeof(css)}, 0, 0, samp, 0.0f, 0.0f};
    cs_push(&ccs, &css, sizeof(css));
    struct kmtl_cmd_dispatch cdp = {{KMTL_CMD_DISPATCH_THREADS, 0, sizeof(cdp)}, 1, 1, 1, 1, 1, 1};
    cs_push(&ccs, &cdp, sizeof(cdp));
    cs_hdr(&ccs, KMTL_CMD_END_ENCODER, 0);
    rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, ccs.buf,
           (uint32_t)ccs.len, NULL, 0);
    free(ccs.buf);

    float *po = (float *)(tw.shm + bout.arg0);
    assert(fabsf(po[0] - 0.0f) < 1e-3f && fabsf(po[1] - 0.0f) < 1e-3f &&
           fabsf(po[2] - 1.0f) < 1e-3f && fabsf(po[3] - 1.0f) < 1e-3f);

    /* R8Unorm -> A8Unorm texture view must apply A8 (0,0,0,R) format swizzle. */
    uint64_t r8_tex = create_tex_2d(&tw, cid, 10u /* R8Unorm */, 4u, 4u, 1u, 0x11u /* read | pixelFormatView */);
    uint8_t r8_data[16];
    memset(r8_data, 0x80, sizeof(r8_data));
    struct kmtl_tex_region_req r8_rr = {
        .x = 0, .y = 0, .z = 0, .width = 4, .height = 4, .depth = 1,
        .mipmap_level = 0, .slice = 0, .bytes_per_row = 4,
        .bytes_per_image = 16, .data_len = 16,
    };
    uint8_t r8_pay[sizeof(r8_rr) + sizeof(r8_data)];
    memcpy(r8_pay, &r8_rr, sizeof(r8_rr));
    memcpy(r8_pay + sizeof(r8_rr), r8_data, sizeof(r8_data));
    rpc_ok(&tw, KMTL_OP_TEXTURE_REPLACE_REGION, cid, r8_tex, 0, 0, r8_pay, (uint32_t)sizeof(r8_pay), NULL, 0);

    struct kmtl_texture_desc a8_vtd = {0};
    a8_vtd.texture_type = 2u;
    a8_vtd.pixel_format = 1u; /* A8Unorm */
    a8_vtd.parent_handle = r8_tex;
    a8_vtd.base_level = 0u;
    a8_vtd.level_count = 1u;
    a8_vtd.base_slice = 0u;
    a8_vtd.slice_count = 1u;
    a8_vtd.flags = KMTL_TEX_DESC_FLAG_VIEW;
    uint64_t a8_view =
        rpc_ok(&tw, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &a8_vtd, sizeof(a8_vtd), NULL, 0).handle;

    cmd_stream_t a8_cs = {0};
    cs_hdr(&a8_cs, KMTL_CMD_BEGIN_COMPUTE, 0);
    struct kmtl_cmd_set_pipeline a8_sp = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(a8_sp)}, cpso_s};
    cs_push(&a8_cs, &a8_sp, sizeof(a8_sp));
    struct kmtl_cmd_set_buffer a8_sb = {{KMTL_CMD_SET_BUFFER, 0, sizeof(a8_sb)}, 0, 0, bout.handle, 0};
    cs_push(&a8_cs, &a8_sb, sizeof(a8_sb));
    struct kmtl_cmd_set_texture a8_st = {{KMTL_CMD_SET_COMPUTE_TEXTURE, 0, sizeof(a8_st)}, 0, 0, a8_view};
    cs_push(&a8_cs, &a8_st, sizeof(a8_st));
    struct kmtl_cmd_set_sampler a8_ss = {{KMTL_CMD_SET_COMPUTE_SAMPLER, 0, sizeof(a8_ss)}, 0, 0, samp, 0.0f, 0.0f};
    cs_push(&a8_cs, &a8_ss, sizeof(a8_ss));
    struct kmtl_cmd_dispatch a8_dp = {{KMTL_CMD_DISPATCH_THREADS, 0, sizeof(a8_dp)}, 1, 1, 1, 1, 1, 1};
    cs_push(&a8_cs, &a8_dp, sizeof(a8_dp));
    cs_hdr(&a8_cs, KMTL_CMD_END_ENCODER, 0);
    rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, a8_cs.buf,
           (uint32_t)a8_cs.len, NULL, 0);
    free(a8_cs.buf);
    assert(fabsf(po[0] - 0.0f) < 1e-3f && fabsf(po[1] - 0.0f) < 1e-3f &&
           fabsf(po[2] - 0.0f) < 1e-3f && fabsf(po[3] - (128.0f / 255.0f)) < 1e-2f);
    printf("vk_graphics_test: Test F (MSAA 4x resolve + swizzle view + A8 view + compute texture sample) OK\n");
  }

  /* --- Deferred texture zero-clear, memoryless transient MSAA, narrow barriers & state caching --- */
  {
    /* 1. Freshly created texture read via getBytes must return deterministic zeroes. */
    uint64_t fresh_rd = create_tex_2d(&tw, cid, 70u, 4u, 4u, 1u, 0x5u);
    uint8_t zbuf[4 * 4 * 4];
    memset(zbuf, 0xA5, sizeof(zbuf));
    tex_get_rgba8(&tw, cid, fresh_rd, 0, 4u, 4u, zbuf);
    for (size_t i = 0; i < sizeof(zbuf); i++) assert(zbuf[i] == 0u);

    /* 2. Partial replaceRegion on untouched texture must lazily zero-clear unwritten pixels. */
    uint64_t fresh_part = create_tex_2d(&tw, cid, 70u, 4u, 4u, 1u, 0x5u);
    struct {
      struct kmtl_tex_region_req rr;
      uint8_t px[2 * 2 * 4];
    } part_up;
    memset(&part_up, 0, sizeof(part_up));
    part_up.rr.width = 2u;
    part_up.rr.height = 2u;
    part_up.rr.depth = 1u;
    part_up.rr.bytes_per_row = 8u;
    part_up.rr.bytes_per_image = 16u;
    part_up.rr.data_len = 16u;
    for (int i = 0; i < 4; i++) {
      part_up.px[i * 4 + 0] = 0u;
      part_up.px[i * 4 + 1] = 255u;
      part_up.px[i * 4 + 2] = 0u;
      part_up.px[i * 4 + 3] = 255u;
    }
    rpc_ok(&tw, KMTL_OP_TEXTURE_REPLACE_REGION, cid, fresh_part, 0, 0, &part_up, sizeof(part_up), NULL, 0);
    tex_get_rgba8(&tw, cid, fresh_part, 0, 4u, 4u, zbuf);
    assert_pixel_near(zbuf, 4, 0, 0, 0, 255, 0, 255, 0, "deferred-clear-partial-written");
    assert_pixel_near(zbuf, 4, 3, 3, 0, 0, 0, 0, 0, "deferred-clear-partial-untouched");

    /* 3. Memoryless transient 4x MSAA attachment resolve + rejection of illegal sampling. */
    struct kmtl_texture_desc ml_td = {0};
    ml_td.texture_type = 4u;
    ml_td.pixel_format = 70u;
    ml_td.width = 16u;
    ml_td.height = 16u;
    ml_td.depth = 1u;
    ml_td.mipmap_level_count = 1u;
    ml_td.sample_count = 4u;
    ml_td.array_length = 1u;
    ml_td.storage_mode = KMTL_STORAGE_MODE_MEMORYLESS;
    ml_td.usage = 0x4u;
    uint64_t ml_msaa =
        rpc_ok(&tw, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &ml_td, sizeof(ml_td), NULL, 0).handle;
    uint64_t ml_res = create_tex_2d(&tw, cid, 70u, 16u, 16u, 1u, 0x5u);

    struct kmtl_render_pipeline_desc rpd_ml = {0};
    rpd_ml.vertex_fn_handle = r_vs_full.handle;
    rpd_ml.fragment_fn_handle = r_fs_col.handle;
    rpd_ml.raster_sample_count = 4u;
    rpd_ml.flags = KMTL_RPSO_FLAG_RASTER_ENABLED;
    rpd_ml.color_attachments[0].pixel_format = 70u;
    rpd_ml.color_attachments[0].write_mask = 0xFu;
    uint64_t rpso_ml =
        rpc_ok(&tw, KMTL_OP_CREATE_RENDER_PIPELINE, cid, 0, 0, 0, &rpd_ml, sizeof(rpd_ml), NULL, 0).handle;

    cmd_stream_t cs = {0};
    struct {
      struct kmtl_cmd_begin_render_pass rp;
      struct kmtl_rp_color_attach ca;
    } brp;
    memset(&brp, 0, sizeof(brp));
    brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
    brp.rp.hdr.size = sizeof(brp);
    brp.rp.color_count = 1u;
    brp.ca.tex_handle = ml_msaa;
    brp.ca.resolve_tex_handle = ml_res;
    brp.ca.load_action = 2u;  /* Clear */
    brp.ca.store_action = 2u; /* MultisampleResolve */
    cs_push(&cs, &brp, sizeof(brp));
    struct kmtl_cmd_set_state sp = {{KMTL_CMD_SET_RENDER_PIPELINE, 0, sizeof(sp)}, rpso_ml};
    cs_push(&cs, &sp, sizeof(sp));
    struct {
      struct kmtl_cmd_set_bytes sb;
      float data[6];
    } vb = {{{KMTL_CMD_SET_VERTEX_BYTES, 0, sizeof(vb)}, 0u, sizeof(tri_params)},
            {0.0f, 1.0f, 0.0f, 1.0f, 0.5f, 1.0f}};
    cs_push(&cs, &vb, sizeof(vb));
    struct kmtl_cmd_draw_primitives dr = {{KMTL_CMD_DRAW_PRIMITIVES, 0, sizeof(dr)}, 3u, 0, 0, 3, 1, 0};
    cs_push(&cs, &dr, sizeof(dr));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
    rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, cs.buf,
           (uint32_t)cs.len, NULL, 0);
    free(cs.buf);

    uint8_t img16[16 * 16 * 4];
    tex_get_rgba8(&tw, cid, ml_res, 0, 16u, 16u, img16);
    assert_pixel_near(img16, 16, 8, 8, 0, 255, 0, 255, 0, "memoryless-msaa-resolve-green");

    /* Illegal binding of memoryless texture as sampled fragment texture must be rejected. */
    cmd_stream_t bad_cs = {0};
    memset(&brp, 0, sizeof(brp));
    brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
    brp.rp.hdr.size = sizeof(brp);
    brp.rp.color_count = 1u;
    brp.ca.tex_handle = ml_res;
    brp.ca.load_action = 2u;
    brp.ca.store_action = 1u;
    cs_push(&bad_cs, &brp, sizeof(brp));
    struct kmtl_cmd_set_texture bad_st = {{KMTL_CMD_SET_FRAGMENT_TEXTURE, 0, sizeof(bad_st)}, 0, 0, ml_msaa};
    cs_push(&bad_cs, &bad_st, sizeof(bad_st));
    cs_hdr(&bad_cs, KMTL_CMD_END_ENCODER, 0);
    assert(rpc_call(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
                    bad_cs.buf, (uint32_t)bad_cs.len, NULL, 0).status == KMTL_ERR_INVAL);
    free(bad_cs.buf);

    /* 4. Multi-pass ping-pong + multi-draw dirty-state & LOAD_OP_LOAD on untouched texture. */
    uint64_t fresh_load = create_tex_2d(&tw, cid, 70u, 16u, 16u, 1u, 0x5u);
    struct kmtl_render_pipeline_desc rpd_full = {0};
    rpd_full.vertex_fn_handle = r_vs_full.handle;
    rpd_full.fragment_fn_handle = r_fs_col.handle;
    rpd_full.raster_sample_count = 1u;
    rpd_full.flags = KMTL_RPSO_FLAG_RASTER_ENABLED;
    rpd_full.color_attachments[0].pixel_format = 70u;
    rpd_full.color_attachments[0].write_mask = 0xFu;
    uint64_t rpso_full =
        rpc_ok(&tw, KMTL_OP_CREATE_RENDER_PIPELINE, cid, 0, 0, 0, &rpd_full, sizeof(rpd_full), NULL, 0).handle;

    cmd_stream_t mcs = {0};
    /* Pass 1: LOAD_OP_LOAD on untouched texture with multiple scissor/state draws. */
    memset(&brp, 0, sizeof(brp));
    brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
    brp.rp.hdr.size = sizeof(brp);
    brp.rp.color_count = 1u;
    brp.ca.tex_handle = fresh_load;
    brp.ca.load_action = 1u;  /* Load -> triggers inline deferred zero-clear */
    brp.ca.store_action = 1u; /* Store */
    cs_push(&mcs, &brp, sizeof(brp));
    struct kmtl_cmd_set_state spf = {{KMTL_CMD_SET_RENDER_PIPELINE, 0, sizeof(spf)}, rpso_full};
    cs_push(&mcs, &spf, sizeof(spf));
    struct kmtl_cmd_set_scissor sc1 = {{KMTL_CMD_SET_SCISSOR_RECT, 0, sizeof(sc1)}, {0, 0, 4, 4}};
    cs_push(&mcs, &sc1, sizeof(sc1));
    struct {
      struct kmtl_cmd_set_bytes sb;
      float data[6];
    } vb_red = {{{KMTL_CMD_SET_VERTEX_BYTES, 0, sizeof(vb_red)}, 0u, sizeof(tri_params)},
                {1.0f, 0.0f, 0.0f, 1.0f, 0.5f, 1.0f}};
    cs_push(&mcs, &vb_red, sizeof(vb_red));
    /* Back-to-back identical-state draws exercise dirty bitmask skip path. */
    for (int d = 0; d < 4; d++) cs_push(&mcs, &dr, sizeof(dr));
    /* Change only scissor + vertex bytes and draw blue in (4..8, 0..4). */
    struct kmtl_cmd_set_scissor sc2 = {{KMTL_CMD_SET_SCISSOR_RECT, 0, sizeof(sc2)}, {4, 0, 4, 4}};
    cs_push(&mcs, &sc2, sizeof(sc2));
    struct {
      struct kmtl_cmd_set_bytes sb;
      float data[6];
    } vb_blue = {{{KMTL_CMD_SET_VERTEX_BYTES, 0, sizeof(vb_blue)}, 0u, sizeof(tri_params)},
                 {0.0f, 0.0f, 1.0f, 1.0f, 0.5f, 1.0f}};
    cs_push(&mcs, &vb_blue, sizeof(vb_blue));
    cs_push(&mcs, &dr, sizeof(dr));
    cs_hdr(&mcs, KMTL_CMD_END_ENCODER, 0);
    rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, mcs.buf,
           (uint32_t)mcs.len, NULL, 0);
    free(mcs.buf);

    tex_get_rgba8(&tw, cid, fresh_load, 0, 16u, 16u, img16);
    assert_pixel_near(img16, 16, 1, 1, 255, 0, 0, 255, 0, "state-cache-red-scissor");
    assert_pixel_near(img16, 16, 5, 1, 0, 0, 255, 255, 0, "state-cache-blue-scissor");
    assert_pixel_near(img16, 16, 12, 12, 0, 0, 0, 0, 0, "deferred-clear-load-op-untouched");
    printf("vk_graphics_test: Test F2 (deferred zero-clear + memoryless MSAA + narrow barriers + state cache) OK\n");
  }

  /* Test F3: Cross-client zero-copy IOSurface export/import, CPU replaceRegion visibility, and lifetime. */
  {
    const uint32_t cid2 = 99u;
    rpc_ok(&tw, KMTL_OP_CLIENT_OPEN, cid2, 0, 0, 0, NULL, 0, NULL, 0);

    uint64_t shared_a = create_tex_2d(&tw, cid, 70u, 8u, 8u, 1u, 0x5u);
    uint8_t green[8 * 8 * 4];
    for (size_t i = 0; i < sizeof(green); i += 4) {
      green[i + 0] = 10; green[i + 1] = 220; green[i + 2] = 30; green[i + 3] = 255;
    }
    tex_put_rgba8(&tw, cid, shared_a, 0u, 8u, 8u, green);

    struct kmtl_iosurface_info exp_info = {0};
    struct kmtl_resp_hdr eresp = rpc_ok(&tw, KMTL_OP_EXPORT_IOSURFACE, cid, shared_a, 0, 0,
                                        NULL, 0, &exp_info, sizeof(exp_info));
    assert(eresp.extra_len == sizeof(exp_info));
    assert(exp_info.width == 8u && exp_info.height == 8u && exp_info.pixel_format == 70u);

    /* Forged token must fail closed with KMTL_ERR_INVALID_HANDLE. */
    struct kmtl_iosurface_import_req bad_ir = {0};
    memcpy(bad_ir.token, exp_info.token, KMTL_IOSURFACE_TOKEN_LEN);
    bad_ir.token[0] ^= 0x01u;
    assert(rpc_call(&tw, KMTL_OP_IMPORT_IOSURFACE, cid2, 0, 0, 0,
                    &bad_ir, sizeof(bad_ir), NULL, 0).status == KMTL_ERR_INVALID_HANDLE);

    /* Client 2 imports the exact same backing via token. */
    struct kmtl_iosurface_import_req ok_ir = {0};
    memcpy(ok_ir.token, exp_info.token, KMTL_IOSURFACE_TOKEN_LEN);
    struct kmtl_iosurface_info imp_info = {0};
    struct kmtl_resp_hdr iresp = rpc_ok(&tw, KMTL_OP_IMPORT_IOSURFACE, cid2, 0, 0, 0,
                                        &ok_ir, sizeof(ok_ir), &imp_info, sizeof(imp_info));
    uint64_t shared_b = iresp.handle;
    assert(shared_b != 0u && shared_b != shared_a);
    assert(memcmp(imp_info.token, exp_info.token, KMTL_IOSURFACE_TOKEN_LEN) == 0);

    uint8_t got_b[8 * 8 * 4];
    tex_get_rgba8(&tw, cid2, shared_b, 0, 8u, 8u, got_b);
    assert_pixel_near(got_b, 8, 3, 3, 10, 220, 30, 255, 0, "iosurface-import-green");

    /* Client 1 replaces pixels -> Client 2 sees them immediately with zero re-import. */
    uint8_t cyan[8 * 8 * 4];
    for (size_t i = 0; i < sizeof(cyan); i += 4) {
      cyan[i + 0] = 0; cyan[i + 1] = 240; cyan[i + 2] = 250; cyan[i + 3] = 255;
    }
    tex_put_rgba8(&tw, cid, shared_a, 0u, 8u, 8u, cyan);
    tex_get_rgba8(&tw, cid2, shared_b, 0, 8u, 8u, got_b);
    assert_pixel_near(got_b, 8, 4, 4, 0, 240, 250, 255, 0, "iosurface-shared-replaceRegion");

    /* Client 1 destroys its handle while Client 2 keeps using the shared backing. */
    rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, shared_a, 0, 0, NULL, 0, NULL, 0);
    tex_get_rgba8(&tw, cid2, shared_b, 0, 8u, 8u, got_b);
    assert_pixel_near(got_b, 8, 5, 5, 0, 240, 250, 255, 0, "iosurface-survives-exporter-destroy");

    rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid2, 0, 0, 0, NULL, 0, NULL, 0);
    /* Token must be gone after all holders are released. */
    assert(rpc_call(&tw, KMTL_OP_IMPORT_IOSURFACE, cid, 0, 0, 0,
                    &ok_ir, sizeof(ok_ir), NULL, 0).status == KMTL_ERR_INVALID_HANDLE);
    printf("vk_graphics_test: Test F3 (zero-copy cross-client IOSurface export/import + lifetime) OK\n");
  }

  /* Clean client teardown must release all remaining resources without Vulkan leaks. */
  rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
  shutdown_worker_check_validation(&tw, "graphics-lavapipe");
}

static void test_e2e_compute_only_gating(void) {
  test_worker_t tw;
  spawn_worker(&tw, true);

  struct kmtl_device_info dinfo = {0};
  rpc_ok(&tw, KMTL_OP_GET_DEVICE_INFO, 0, 0, 0, 0, NULL, 0, &dinfo, sizeof(dinfo));
  assert((dinfo.flags & KMTL_FEAT_GRAPHICS) == 0);
  assert((dinfo.flags & KMTL_FEAT_IOSURFACE) == 0);
  assert((dinfo.flags & KMTL_FEAT_DISPLAY) == 0);

  const uint32_t cid = 2u;
  rpc_ok(&tw, KMTL_OP_CLIENT_OPEN, cid, 0, 0, 0, NULL, 0, NULL, 0);
  uint64_t q = rpc_ok(&tw, KMTL_OP_CREATE_QUEUE, cid, 0, 0, 0, NULL, 0, NULL, 0).handle;

  /* All graphics resource opcodes must return KMTL_ERR_UNSUPP (-95). */
  struct kmtl_texture_desc td = {.texture_type = 2, .pixel_format = 70, .width = 8, .height = 8,
                                 .depth = 1, .mipmap_level_count = 1, .sample_count = 1, .array_length = 1};
  assert(rpc_call(&tw, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &td, sizeof(td), NULL, 0).status ==
         KMTL_ERR_UNSUPP);
  struct kmtl_sampler_desc sd = {.max_anisotropy = 1, .normalized_coordinates = 1};
  assert(rpc_call(&tw, KMTL_OP_CREATE_SAMPLER, cid, 0, 0, 0, &sd, sizeof(sd), NULL, 0).status ==
         KMTL_ERR_UNSUPP);
  struct kmtl_depth_stencil_desc dsd = {0};
  assert(rpc_call(&tw, KMTL_OP_CREATE_DEPTH_STENCIL, cid, 0, 0, 0, &dsd, sizeof(dsd), NULL, 0).status ==
         KMTL_ERR_UNSUPP);
  struct kmtl_render_pipeline_desc rpd = {0};
  assert(rpc_call(&tw, KMTL_OP_CREATE_RENDER_PIPELINE, cid, 0, 0, 0, &rpd, sizeof(rpd), NULL, 0).status ==
         KMTL_ERR_UNSUPP);
  assert(rpc_call(&tw, KMTL_OP_EXPORT_IOSURFACE, cid, 1u, 0, 0, NULL, 0, NULL, 0).status ==
         KMTL_ERR_UNSUPP);
  struct kmtl_iosurface_import_req comp_ir = {0};
  assert(rpc_call(&tw, KMTL_OP_IMPORT_IOSURFACE, cid, 0, 0, 0, &comp_ir, sizeof(comp_ir), NULL, 0).status ==
         KMTL_ERR_UNSUPP);

  /* Render pass command in commit stream must return KMTL_ERR_UNSUPP. */
  cmd_stream_t cs = {0};
  struct kmtl_cmd_begin_render_pass brp = {0};
  brp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
  brp.hdr.size = sizeof(brp);
  cs_push(&cs, &brp, sizeof(brp));
  cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
  assert(rpc_call(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, cs.buf,
                  (uint32_t)cs.len, NULL, 0).status == KMTL_ERR_UNSUPP);
  free(cs.buf);

  /* Compute shaders still work in compute-only mode, while vertex shaders are rejected. */
  const char *msl =
      "#include <metal_stdlib>\n"
      "using namespace metal;\n"
      "vertex float4 vs_nope(uint vid [[vertex_id]]) { return float4(0.0f); }\n"
      "kernel void k_ok(device float *o [[buffer(0)]], uint tid [[thread_position_in_grid]]) {\n"
      "  o[tid] = float(tid) + 42.0f;\n"
      "}\n";
  uint64_t lib = create_lib_src(&tw, cid, msl);
  assert(create_fn_raw(&tw, cid, lib, "vs_nope").status != KMTL_OK);
  struct kmtl_resp_hdr rk = create_fn_raw(&tw, cid, lib, "k_ok");
  if ((dinfo.flags & KMTL_FEAT_NATIVE_METALLIB) == 0) {
    assert(rk.status == KMTL_ERR_UNSUPP);
    printf("vk_graphics_test: SKIP compute-only MSL dispatch (libair2 unavailable)\n");
    rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
    shutdown_worker_check_validation(&tw, "compute-only-gating-no-air2");
    return;
  }
  assert(rk.status == KMTL_OK && rk.arg0 == KMTL_FN_TYPE_KERNEL);

  uint64_t cpso = rpc_ok(&tw, KMTL_OP_CREATE_COMPUTE_PIPELINE, cid, rk.handle, 0, 0, NULL, 0, NULL, 0).handle;
  struct kmtl_resp_hdr bo = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 4096, 0, NULL, 0, NULL, 0);
  cmd_stream_t ccs = {0};
  cs_hdr(&ccs, KMTL_CMD_BEGIN_COMPUTE, 0);
  struct kmtl_cmd_set_pipeline sp = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(sp)}, cpso};
  cs_push(&ccs, &sp, sizeof(sp));
  struct kmtl_cmd_set_buffer sb = {{KMTL_CMD_SET_BUFFER, 0, sizeof(sb)}, 0, 0, bo.handle, 0};
  cs_push(&ccs, &sb, sizeof(sb));
  struct kmtl_cmd_dispatch dp = {{KMTL_CMD_DISPATCH_THREADS, 0, sizeof(dp)}, 16, 1, 1, 8, 1, 1};
  cs_push(&ccs, &dp, sizeof(dp));
  cs_hdr(&ccs, KMTL_CMD_END_ENCODER, 0);
  rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, ccs.buf,
         (uint32_t)ccs.len, NULL, 0);
  free(ccs.buf);

  float *po = (float *)(tw.shm + bo.arg0);
  for (int i = 0; i < 16; i++) assert(fabsf(po[i] - ((float)i + 42.0f)) < 1e-5f);

  rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
  shutdown_worker_check_validation(&tw, "compute-only-gating");
}

static struct kmtl_resp_hdr vmm_frame_call(test_worker_t *tw,
                                           uint8_t frame_kind,
                                           uint64_t arg0,
                                           uint64_t arg1,
                                           const void *in_data,
                                           uint32_t in_len,
                                           uint8_t **out_blob,
                                           uint32_t *out_len) {
  struct kmtl_req_hdr req = {0};
  req.magic = KMTL_MAGIC;
  req.version = KMTL_PROTO_VERSION;
  req.arg0 = arg0;
  req.arg1 = arg1;
  uint32_t out_cap = 16u << 20;

  uint8_t frame[1 + sizeof(req) + 8];
  frame[0] = frame_kind;
  memcpy(frame + 1, &req, sizeof(req));
  memcpy(frame + 1 + sizeof(req), &in_len, 4);
  memcpy(frame + 1 + sizeof(req) + 4, &out_cap, 4);
  assert(write_all(tw->sock_fd, frame, sizeof(frame)));
  if (in_len > 0) assert(write_all(tw->sock_fd, in_data, in_len));

  struct kmtl_resp_hdr resp = {0};
  assert(read_all(tw->sock_fd, &resp, sizeof(resp)));
  if (out_blob) *out_blob = NULL;
  if (out_len) *out_len = 0;
  if (resp.extra_len > 0) {
    uint8_t *buf = malloc(resp.extra_len + 1u);
    assert(buf && read_all(tw->sock_fd, buf, resp.extra_len));
    buf[resp.extra_len] = 0;
    if (out_blob) {
      *out_blob = buf;
      if (out_len) *out_len = resp.extra_len;
    } else {
      free(buf);
    }
  }
  return resp;
}

static void test_e2e_checkpoint_restore(void) {
  printf("[Test G] Live GPU checkpoint & restore across fresh kido-vk-worker...\n");
  static const char *k_test_hmac_hex =
      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  assert(setenv("KIDO_KMST_HMAC_KEY", k_test_hmac_hex, 1) == 0);
  test_worker_t w1;
  spawn_worker(&w1, false);
  unsetenv("KIDO_KMST_HMAC_KEY");

  struct kmtl_device_info dinfo = {0};
  rpc_ok(&w1, KMTL_OP_GET_DEVICE_INFO, 0, 0, 0, 0, NULL, 0, &dinfo, sizeof(dinfo));

  const uint32_t cid = 11u;
  rpc_ok(&w1, KMTL_OP_CLIENT_OPEN, cid, 0, 0, 0, NULL, 0, NULL, 0);
  struct kmtl_resp_hdr cp = rpc_ok(&w1, KMTL_OP_GET_COMPLETION_PAGE, cid, 0, 0, 0, NULL, 0, NULL, 0);
  uint64_t comp_off = cp.arg0;
  struct kmtl_resp_hdr qr = rpc_ok(&w1, KMTL_OP_CREATE_QUEUE, cid, 0, 0, 0, NULL, 0, NULL, 0);
  uint64_t q = qr.handle;
  uint32_t q_slot = (uint32_t)qr.arg0;
  assert(q_slot >= 1u);

  const char *msl =
      "#include <metal_stdlib>\n"
      "using namespace metal;\n"
      "kernel void add_const(device float *buf [[buffer(0)]],\n"
      "                      constant float &delta [[buffer(1)]],\n"
      "                      uint id [[thread_position_in_grid]]) {\n"
      "  buf[id] = buf[id] + delta;\n"
      "}\n"
      "struct VOut { float4 pos [[position]]; float2 uv; };\n"
      "vertex VOut vs_quad(uint vid [[vertex_id]]) {\n"
      "  float2 p[3] = { float2(-1,-1), float2(3,-1), float2(-1,3) };\n"
      "  VOut o; o.pos = float4(p[vid], 0, 1); o.uv = (p[vid] + 1.0f) * 0.5f; return o;\n"
      "}\n"
      "fragment float4 fs_sample(VOut in [[stage_in]], texture2d<float> t [[texture(0)]],\n"
      "                          sampler s [[sampler(0)]]) {\n"
      "  return t.sample(s, float2(0.5f, 0.5f));\n"
      "}\n";
  uint64_t lib = create_lib_src(&w1, cid, msl);
  struct kmtl_resp_hdr r_add = create_fn_raw(&w1, cid, lib, "add_const");
  if ((dinfo.flags & KMTL_FEAT_NATIVE_METALLIB) == 0) {
    assert(r_add.status == KMTL_ERR_UNSUPP);
    printf("  [Test G] SKIP MSL checkpoint/restore tests (libair2 unavailable)\n");
    rpc_ok(&w1, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
    shutdown_worker_check_validation(&w1, "checkpoint-parent-no-air2");
    return;
  }
  assert(r_add.status == KMTL_OK);
  uint64_t fn_add = r_add.handle;
  uint64_t fn_vs = create_fn_raw(&w1, cid, lib, "vs_quad").handle;
  uint64_t fn_fs = create_fn_raw(&w1, cid, lib, "fs_sample").handle;
  uint64_t cpso = rpc_ok(&w1, KMTL_OP_CREATE_COMPUTE_PIPELINE, cid, fn_add, 0, 0, NULL, 0, NULL, 0).handle;

  struct kmtl_render_pipeline_desc rpd = {0};
  rpd.vertex_fn_handle = fn_vs;
  rpd.fragment_fn_handle = fn_fs;
  rpd.raster_sample_count = 1;
  rpd.flags = KMTL_RPSO_FLAG_RASTER_ENABLED;
  rpd.color_attachments[0].pixel_format = 70; /* RGBA8Unorm */
  rpd.color_attachments[0].write_mask = 0xF;
  uint64_t rpso = rpc_ok(&w1, KMTL_OP_CREATE_RENDER_PIPELINE, cid, 0, 0, 0, &rpd, sizeof(rpd), NULL, 0).handle;

  /* Destroy library and functions immediately (MLX pattern): PSOs must still survive! */
  rpc_ok(&w1, KMTL_OP_DESTROY_FUNCTION, cid, fn_add, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&w1, KMTL_OP_DESTROY_FUNCTION, cid, fn_vs, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&w1, KMTL_OP_DESTROY_FUNCTION, cid, fn_fs, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&w1, KMTL_OP_DESTROY_LIBRARY, cid, lib, 0, 0, NULL, 0, NULL, 0);

  struct kmtl_resp_hdr b_data = rpc_ok(&w1, KMTL_OP_CREATE_BUFFER, cid, 0, 65536, 0, NULL, 0, NULL, 0);
  float *host_f1 = (float *)(w1.shm + b_data.arg0);
  for (int i = 0; i < 64; i++) host_f1[i] = (float)(10 + i);

  /* Create 4x4 RGBA8 source texture, upload solid purple (200, 40, 180, 255), create view, destroy parent! */
  struct kmtl_texture_desc td = {
      .texture_type = 2, .pixel_format = 70, .width = 4, .height = 4, .depth = 1,
      .mipmap_level_count = 1, .sample_count = 1, .array_length = 1, .storage_mode = 0, .usage = 0x15,
  };
  uint64_t src_tex = rpc_ok(&w1, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &td, sizeof(td), NULL, 0).handle;
  uint8_t px_in[4 * 4 * 4];
  for (int i = 0; i < 16; i++) {
    px_in[i * 4 + 0] = 200; px_in[i * 4 + 1] = 40; px_in[i * 4 + 2] = 180; px_in[i * 4 + 3] = 255;
  }
  uint8_t up_buf[sizeof(struct kmtl_tex_region_req) + sizeof(px_in)];
  struct kmtl_tex_region_req rr = {
      .width = 4, .height = 4, .depth = 1, .bytes_per_row = 16, .bytes_per_image = 64, .data_len = sizeof(px_in),
  };
  memcpy(up_buf, &rr, sizeof(rr));
  memcpy(up_buf + sizeof(rr), px_in, sizeof(px_in));
  rpc_ok(&w1, KMTL_OP_TEXTURE_REPLACE_REGION, cid, src_tex, 0, 0, up_buf, (uint32_t)sizeof(up_buf), NULL, 0);

  struct kmtl_texture_desc vtd = {
      .texture_type = 2, .pixel_format = 70, .flags = KMTL_TEX_DESC_FLAG_VIEW,
      .parent_handle = src_tex, .base_level = 0, .level_count = 1, .base_slice = 0, .slice_count = 1,
  };
  uint64_t src_view = rpc_ok(&w1, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &vtd, sizeof(vtd), NULL, 0).handle;
  rpc_ok(&w1, KMTL_OP_DESTROY_TEXTURE, cid, src_tex, 0, 0, NULL, 0, NULL, 0);

  uint64_t dst_tex = rpc_ok(&w1, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &td, sizeof(td), NULL, 0).handle;
  struct kmtl_sampler_desc sd = {.max_anisotropy = 1, .normalized_coordinates = 1};
  uint64_t samp = rpc_ok(&w1, KMTL_OP_CREATE_SAMPLER, cid, 0, 0, 0, &sd, sizeof(sd), NULL, 0).handle;

  /* Dispatch #1 on worker 1: +100.0 */
  {
    cmd_stream_t cs = {0};
    cs_hdr(&cs, KMTL_CMD_BEGIN_COMPUTE, 0);
    struct kmtl_cmd_set_pipeline sp = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(sp)}, cpso};
    cs_push(&cs, &sp, sizeof(sp));
    struct kmtl_cmd_set_buffer sb = {{KMTL_CMD_SET_BUFFER, 0, sizeof(sb)}, 0, 0, b_data.handle, 0};
    cs_push(&cs, &sb, sizeof(sb));
    float d1 = 100.0f;
    struct { struct kmtl_cmd_set_bytes hdr; float val; uint32_t pad; } sby = {
        {{KMTL_CMD_SET_BYTES, 0, (uint32_t)sizeof(sby)}, 1, sizeof(float)}, d1, 0u
    };
    cs_push(&cs, &sby, sizeof(sby));
    struct kmtl_cmd_dispatch dp = {{KMTL_CMD_DISPATCH_THREADS, 0, sizeof(dp)}, 64, 1, 1, 32, 1, 1};
    cs_push(&cs, &dp, sizeof(dp));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
    rpc_ok(&w1, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, cs.buf,
           (uint32_t)cs.len, NULL, 0);
    free(cs.buf);
  }
  assert(fabsf(host_f1[0] - 110.0f) < 1e-4f && fabsf(host_f1[63] - 173.0f) < 1e-4f);

  /* Checkpoint worker 1 (KMTL_FRAME_VMM_CHECKPOINT = 3). */
  uint8_t *kmst_blob = NULL;
  uint32_t kmst_len = 0;
  struct kmtl_resp_hdr ck = vmm_frame_call(&w1, 3u, 0u, (1ULL << 32) | 2ULL, NULL, 0, &kmst_blob, &kmst_len);
  assert(ck.status == KMTL_OK && kmst_blob != NULL && kmst_len >= 64u);

  /* Fork BAR4 SHM snapshot into fresh worker 2 BEFORE spawn (matches real kido-vmm restore order)
     and restore (KMTL_FRAME_VMM_RESTORE = 4). */
  assert(setenv("KIDO_KMST_HMAC_KEY", k_test_hmac_hex, 1) == 0);
  test_worker_t w2;
  spawn_worker_with_shm(&w2, false, w1.shm, w1.shm_size);
  unsetenv("KIDO_KMST_HMAC_KEY");
  struct kmtl_resp_hdr rs = vmm_frame_call(&w2, 4u, 0u, 0u, kmst_blob, kmst_len, NULL, NULL);
  const char *custom_worker = getenv("KIDO_TEST_WORKER");
  bool check_spv_cache_hits = (!custom_worker || custom_worker[0] == '\0');
  assert(rs.status == KMTL_OK && rs.arg0 > 0 && (!check_spv_cache_hits || rs.arg1 >= 3u));
  printf("  restored objs=%llu spv_cache_hits=%llu kmst=%u B\n",
         (unsigned long long)rs.arg0, (unsigned long long)rs.arg1, kmst_len);

  /* Also verify an unkeyed fresh worker ignores foreign unauthenticated SPIR-V cache
     and recompiles safely from verified library blobs. */
  test_worker_t w3;
  spawn_worker_with_shm(&w3, false, w1.shm, w1.shm_size);
  struct kmtl_resp_hdr rs3 = vmm_frame_call(&w3, 4u, 0u, 0u, kmst_blob, kmst_len, NULL, NULL);
  assert(rs3.status == KMTL_OK && rs3.arg0 == rs.arg0 && rs3.arg1 == 0u);
  rpc_ok(&w3, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
  shutdown_worker_check_validation(&w3, "checkpoint-unkeyed-recompile");
  free(kmst_blob);

  /* Mutate parent (+1) vs child (+1000) independently on restored handles + render from detached-parent view! */
  {
    cmd_stream_t cs = {0};
    cs_hdr(&cs, KMTL_CMD_BEGIN_COMPUTE, 0);
    struct kmtl_cmd_set_pipeline sp = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(sp)}, cpso};
    cs_push(&cs, &sp, sizeof(sp));
    struct kmtl_cmd_set_buffer sb = {{KMTL_CMD_SET_BUFFER, 0, sizeof(sb)}, 0, 0, b_data.handle, 0};
    cs_push(&cs, &sb, sizeof(sb));
    float dp_parent = 1.0f;
    struct { struct kmtl_cmd_set_bytes hdr; float val; uint32_t pad; } sby = {
        {{KMTL_CMD_SET_BYTES, 0, (uint32_t)sizeof(sby)}, 1, sizeof(float)}, dp_parent, 0u
    };
    cs_push(&cs, &sby, sizeof(sby));
    struct kmtl_cmd_dispatch dp = {{KMTL_CMD_DISPATCH_THREADS, 0, sizeof(dp)}, 64, 1, 1, 32, 1, 1};
    cs_push(&cs, &dp, sizeof(dp));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
    rpc_ok(&w1, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, cs.buf,
           (uint32_t)cs.len, NULL, 0);
    free(cs.buf);
  }
  {
    cmd_stream_t cs = {0};
    cs_hdr(&cs, KMTL_CMD_BEGIN_COMPUTE, 0);
    struct kmtl_cmd_set_pipeline sp = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(sp)}, cpso};
    cs_push(&cs, &sp, sizeof(sp));
    struct kmtl_cmd_set_buffer sb = {{KMTL_CMD_SET_BUFFER, 0, sizeof(sb)}, 0, 0, b_data.handle, 0};
    cs_push(&cs, &sb, sizeof(sb));
    float dp_child = 1000.0f;
    struct { struct kmtl_cmd_set_bytes hdr; float val; uint32_t pad; } sby = {
        {{KMTL_CMD_SET_BYTES, 0, (uint32_t)sizeof(sby)}, 1, sizeof(float)}, dp_child, 0u
    };
    cs_push(&cs, &sby, sizeof(sby));
    struct kmtl_cmd_dispatch dp = {{KMTL_CMD_DISPATCH_THREADS, 0, sizeof(dp)}, 64, 1, 1, 32, 1, 1};
    cs_push(&cs, &dp, sizeof(dp));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);

    /* Render fullscreen triangle on worker 2 sampling restored detached-parent view into dst_tex! */
    struct {
      struct kmtl_cmd_begin_render_pass rp;
      struct kmtl_rp_color_attach ca;
    } brp;
    memset(&brp, 0, sizeof(brp));
    brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
    brp.rp.hdr.size = sizeof(brp);
    brp.rp.color_count = 1u;
    brp.ca.tex_handle = dst_tex;
    brp.ca.load_action = 2u;  /* Clear */
    brp.ca.store_action = 1u; /* Store */
    cs_push(&cs, &brp, sizeof(brp));
    struct kmtl_cmd_set_state srp = {{KMTL_CMD_SET_RENDER_PIPELINE, 0, sizeof(srp)}, rpso};
    cs_push(&cs, &srp, sizeof(srp));
    struct kmtl_cmd_set_viewport vp = {
        {KMTL_CMD_SET_VIEWPORT, 0, sizeof(vp)}, {0.0, 0.0, 4.0, 4.0, 0.0, 1.0}};
    cs_push(&cs, &vp, sizeof(vp));
    struct kmtl_cmd_set_texture st = {{KMTL_CMD_SET_FRAGMENT_TEXTURE, 0, sizeof(st)}, 0, 0, src_view};
    cs_push(&cs, &st, sizeof(st));
    struct kmtl_cmd_set_sampler ss = {{KMTL_CMD_SET_FRAGMENT_SAMPLER, 0, sizeof(ss)}, 0, 0, samp, 0.0f, 1000.0f};
    cs_push(&cs, &ss, sizeof(ss));
    struct kmtl_cmd_draw_primitives dr = {
        {KMTL_CMD_DRAW_PRIMITIVES, 0, sizeof(dr)}, 3u, 0, 0, 3, 1, 0};
    cs_push(&cs, &dr, sizeof(dr));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
    rpc_ok(&w2, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, cs.buf,
           (uint32_t)cs.len, NULL, 0);
    free(cs.buf);
  }

  float *host_f2 = (float *)(w2.shm + b_data.arg0);
  assert(fabsf(host_f1[0] - 111.0f) < 1e-4f && fabsf(host_f1[63] - 174.0f) < 1e-4f);
  assert(fabsf(host_f2[0] - 1110.0f) < 1e-4f && fabsf(host_f2[63] - 1173.0f) < 1e-4f);

  /* Verify completion page advanced from seq 1 -> 2 on both parent and child independently! */
  struct kmtl_queue_completion *cs1 = ((struct kmtl_queue_completion *)(w1.shm + comp_off)) + (q_slot - 1u);
  struct kmtl_queue_completion *cs2 = ((struct kmtl_queue_completion *)(w2.shm + comp_off)) + (q_slot - 1u);
  assert(cs1->completed_seq == 2ULL && cs2->completed_seq == 2ULL);

  /* Verify child rendered exact purple (200, 40, 180, 255) from restored detached-parent texture view! */
  uint8_t px_out[4 * 4 * 4] = {0};
  rpc_ok(&w2, KMTL_OP_TEXTURE_GET_BYTES, cid, dst_tex, 0, 0, &rr, sizeof(rr), px_out, sizeof(px_out));
  assert(px_out[0] == 200 && px_out[1] == 40 && px_out[2] == 180 && px_out[3] == 255);

  rpc_ok(&w1, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&w2, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
  shutdown_worker_check_validation(&w1, "checkpoint-parent");
  shutdown_worker_check_validation(&w2, "checkpoint-child");
  printf("  [Test G] PASS (compute + detached-parent texture view + render PSO + completion page isolated)\n");
}

static bool kmst_find_section(const uint8_t *blob,
                              uint32_t len,
                              uint32_t want_type,
                              uint32_t *out_count,
                              const uint8_t **out_data,
                              uint64_t *out_plen) {
  if (!blob || len < sizeof(kmst_header_t)) return false;
  kmst_header_t hdr;
  memcpy(&hdr, blob, sizeof(hdr));
  if (hdr.magic != KMST_MAGIC || hdr.version != KMST_VERSION) return false;
  size_t pos = sizeof(hdr);
  for (uint32_t i = 0u; i < hdr.section_count; i++) {
    if (pos + sizeof(kmst_sec_hdr_t) > len) return false;
    kmst_sec_hdr_t sh;
    memcpy(&sh, blob + pos, sizeof(sh));
    pos += sizeof(sh);
    if (sh.payload_bytes > len - pos) return false;
    if (sh.type == want_type) {
      if (out_count) *out_count = sh.count;
      if (out_data) *out_data = blob + pos;
      if (out_plen) *out_plen = sh.payload_bytes;
      return true;
    }
    pos += (size_t)sh.payload_bytes;
  }
  return false;
}

static void test_e2e_checkpoint_surfaces_events_display_iosurface(void) {
  printf("[Test G2] KMST sections 14..17 (surfaces, events, display rebind, IOSurface)...\n");

  /* Spawn parent worker with headless display enabled via KDMB mailbox so surfaces work. */
  test_worker_t w1;
  memset(&w1, 0, sizeof(w1));
  const uint32_t dw = 128u, dh = 128u;
  int sv[2], err_pipe[2], shm_fd = -1, disp_fd = -1;
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  assert(pipe(err_pipe) == 0);
  assert(fcntl(sv[0], F_SETFD, FD_CLOEXEC) == 0);
  assert(fcntl(err_pipe[0], F_SETFD, FD_CLOEXEC) == 0);
  shm_fd = memfd_create("kido-ckpt-g2-shm", 0);
  assert(shm_fd >= 0);
  w1.shm_size = 64u * 1024u * 1024u;
  assert(ftruncate(shm_fd, (off_t)w1.shm_size) == 0);
  w1.shm = mmap(NULL, w1.shm_size, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
  assert(w1.shm != MAP_FAILED);

  size_t slot_bytes = (size_t)dw * (size_t)dh * 4u;
  size_t mb_size = KIDO_DISP_MAILBOX_HDR_LEN + 2u * (KIDO_DISP_SLOT_HDR_LEN + slot_bytes);
  disp_fd = memfd_create("kido-ckpt-g2-disp", 0);
  assert(disp_fd >= 0 && ftruncate(disp_fd, (off_t)mb_size) == 0);
  kido_disp_mailbox_hdr_t *mb =
      mmap(NULL, mb_size, PROT_READ | PROT_WRITE, MAP_SHARED, disp_fd, 0);
  assert(mb != MAP_FAILED);
  memset(mb, 0, mb_size);
  mb->magic = KIDO_DISP_MAILBOX_MAGIC;
  mb->version = KIDO_DISP_MAILBOX_VERSION;
  mb->max_slot_bytes = (uint32_t)slot_bytes;
  mb->default_width = dw;
  mb->default_height = dh;
  mb->slot_offsets[0] = KIDO_DISP_MAILBOX_HDR_LEN;
  mb->slot_offsets[1] = KIDO_DISP_MAILBOX_HDR_LEN + KIDO_DISP_SLOT_HDR_LEN + slot_bytes;

  pid_t pid = fork();
  assert(pid >= 0);
  if (pid == 0) {
    close(sv[0]);
    close(err_pipe[0]);
    dup2(err_pipe[1], STDERR_FILENO);
    close(err_pipe[1]);
    char sock_s[32], shm_s[32], shm_bytes_s[32], disp_s[32], size_s[32];
    snprintf(sock_s, sizeof(sock_s), "%d", sv[1]);
    snprintf(shm_s, sizeof(shm_s), "%d", shm_fd);
    snprintf(shm_bytes_s, sizeof(shm_bytes_s), "%zu", w1.shm_size);
    snprintf(disp_s, sizeof(disp_s), "%d", disp_fd);
    snprintf(size_s, sizeof(size_s), "%ux%u", dw, dh);
    execl("./kido-vk-worker", "kido-vk-worker", "--sock-fd", sock_s, "--shm-fd", shm_s,
          "--shm-bytes", shm_bytes_s, "--headless-display",
          "--display-frame-fd", disp_s, "--display-size", size_s, (char *)NULL);
    _exit(127);
  }
  close(sv[1]);
  close(err_pipe[1]);
  close(shm_fd);
  close(disp_fd);
  w1.pid = pid;
  w1.sock_fd = sv[0];
  w1.err_fd = err_pipe[0];

  const uint32_t cid1 = 1u, cid2 = 2u, cid3 = 3u;
  rpc_ok(&w1, KMTL_OP_CLIENT_OPEN, cid1, 0, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&w1, KMTL_OP_CLIENT_OPEN, cid2, 0, 0, 0, NULL, 0, NULL, 0);

  /* 1. Create display surface, acquire drawable, upload distinctive pixel pattern. */
  struct kmtl_surface_desc sdesc = {
      .width = dw, .height = dh, .pixel_format = MTL_FMT_BGRA8_UNORM, .drawable_count = 2u,
  };
  uint64_t surf = rpc_ok(&w1, KMTL_OP_CREATE_SURFACE, cid1, 0, 0, 0, &sdesc, sizeof(sdesc), NULL, 0).handle;
  struct kmtl_drawable_info drw = {0};
  rpc_ok(&w1, KMTL_OP_ACQUIRE_DRAWABLE, cid1, surf, 0, 0, NULL, 0, &drw, sizeof(drw));

  uint8_t surf_px[4 * 4 * 4];
  for (int i = 0; i < 16; i++) {
    surf_px[i * 4 + 0] = 0x11; surf_px[i * 4 + 1] = 0x22;
    surf_px[i * 4 + 2] = 0x33; surf_px[i * 4 + 3] = 0xff;
  }
  struct kmtl_tex_region_req srr = {
      .width = 4, .height = 4, .depth = 1, .bytes_per_row = 16, .bytes_per_image = 64, .data_len = sizeof(surf_px),
  };
  uint8_t surf_up[sizeof(srr) + sizeof(surf_px)];
  memcpy(surf_up, &srr, sizeof(srr));
  memcpy(surf_up + sizeof(srr), surf_px, sizeof(surf_px));
  rpc_ok(&w1, KMTL_OP_TEXTURE_REPLACE_REGION, cid1, drw.texture_handle, 0, 0, surf_up, (uint32_t)sizeof(surf_up), NULL, 0);

  /* 2. Create texture on client 1, export as 128-bit IOSurface, import into client 2. */
  struct kmtl_texture_desc itd = {
      .texture_type = 2, .pixel_format = 70, .width = 4, .height = 4, .depth = 1,
      .mipmap_level_count = 1, .sample_count = 1, .array_length = 1, .storage_mode = 0, .usage = 0x15,
  };
  uint64_t tex_c1 = rpc_ok(&w1, KMTL_OP_CREATE_TEXTURE, cid1, 0, 0, 0, &itd, sizeof(itd), NULL, 0).handle;
  uint8_t ios_px[4 * 4 * 4];
  for (int i = 0; i < 16; i++) {
    ios_px[i * 4 + 0] = 10; ios_px[i * 4 + 1] = 200; ios_px[i * 4 + 2] = 90; ios_px[i * 4 + 3] = 255;
  }
  uint8_t ios_up[sizeof(srr) + sizeof(ios_px)];
  memcpy(ios_up, &srr, sizeof(srr));
  memcpy(ios_up + sizeof(srr), ios_px, sizeof(ios_px));
  rpc_ok(&w1, KMTL_OP_TEXTURE_REPLACE_REGION, cid1, tex_c1, 0, 0, ios_up, (uint32_t)sizeof(ios_up), NULL, 0);

  struct kmtl_iosurface_info isinfo = {0};
  rpc_ok(&w1, KMTL_OP_EXPORT_IOSURFACE, cid1, tex_c1, 0x7u, 0, NULL, 0, &isinfo, sizeof(isinfo));
  struct kmtl_iosurface_import_req imp_req = {0};
  memcpy(imp_req.token, isinfo.token, KMTL_IOSURFACE_TOKEN_LEN);
  struct kmtl_iosurface_info imp_out = {0};
  uint64_t tex_c2 = rpc_ok(&w1, KMTL_OP_IMPORT_IOSURFACE, cid2, 0, 0, 0, &imp_req, sizeof(imp_req),
                           &imp_out, sizeof(imp_out)).handle;

  /* 3. Checkpoint worker 1 and verify KMST sections 14, 15, 16, 17 are present. */
  uint8_t *kmst_blob = NULL;
  uint32_t kmst_len = 0u;
  struct kmtl_resp_hdr ck = vmm_frame_call(&w1, 3u, 0u, (1ULL << 32) | 2ULL, NULL, 0, &kmst_blob, &kmst_len);
  assert(ck.status == KMTL_OK && kmst_blob != NULL && kmst_len >= sizeof(kmst_header_t));
  uint32_t s_cnt = 0u, e_cnt = 0u, d_cnt = 0u, i_cnt = 0u;
  assert(kmst_find_section(kmst_blob, kmst_len, KMST_SEC_SURFACES, &s_cnt, NULL, NULL) && s_cnt == 1u);
  assert(kmst_find_section(kmst_blob, kmst_len, KMST_SEC_EVENTS, &e_cnt, NULL, NULL) && e_cnt == 0u);
  assert(kmst_find_section(kmst_blob, kmst_len, KMST_SEC_DISPLAY, &d_cnt, NULL, NULL) && d_cnt == 1u);
  assert(kmst_find_section(kmst_blob, kmst_len, KMST_SEC_IOSURFACES, &i_cnt, NULL, NULL) && i_cnt == 1u);

  /* 4. Append a synthetic KMST_SEC_EVENTS (15) record (handle=9001, cid=1, signaled=77) to verify
   *    timeline event restore & re-checkpoint parity with macOS metal_checkpoint.m. */
  const uint64_t ev_handle = 9001ULL, ev_val = 77ULL;
  size_t aug_len = kmst_len + sizeof(kmst_sec_hdr_t) + 20u;
  uint8_t *aug_blob = malloc(aug_len);
  assert(aug_blob != NULL);
  memcpy(aug_blob, kmst_blob, kmst_len);
  kmst_header_t ahdr;
  memcpy(&ahdr, aug_blob, sizeof(ahdr));
  ahdr.section_count += 1u;
  memcpy(aug_blob, &ahdr, sizeof(ahdr));
  kmst_sec_hdr_t esh = {.type = KMST_SEC_EVENTS, .count = 1u, .payload_bytes = 20u};
  memcpy(aug_blob + kmst_len, &esh, sizeof(esh));
  uint8_t *ep = aug_blob + kmst_len + sizeof(esh);
  memcpy(ep, &ev_handle, 8u);
  memcpy(ep + 8u, &cid1, 4u);
  memcpy(ep + 12u, &ev_val, 8u);
  free(kmst_blob);

  /* 5. Restore into a fresh headless (Black-Hole) worker 2 (NO display mailbox attached!). */
  test_worker_t w2;
  spawn_worker_with_shm(&w2, false, w1.shm, w1.shm_size);
  struct kmtl_resp_hdr rs = vmm_frame_call(&w2, 4u, 0u, 0u, aug_blob, (uint32_t)aug_len, NULL, NULL);
  assert(rs.status == KMTL_OK && rs.arg0 > 0);
  free(aug_blob);

  /* 6. Verify acquired swapchain drawable pixels survived and Black-Hole present succeeds! */
  uint8_t got_surf[sizeof(surf_px)] = {0};
  rpc_ok(&w2, KMTL_OP_TEXTURE_GET_BYTES, cid1, drw.texture_handle, 0, 0, &srr, sizeof(srr), got_surf, sizeof(got_surf));
  assert(memcmp(got_surf, surf_px, sizeof(surf_px)) == 0);
  struct kmtl_present_req pr = {.drawable_id = drw.drawable_id, .flags = 0u};
  rpc_ok(&w2, KMTL_OP_PRESENT_DRAWABLE, cid1, surf, 0, 0, &pr, sizeof(pr), NULL, 0);

  /* 7. Verify IOSurface shared backing survived: write via client 1, read via client 2 alias AND
   *    re-import original 128-bit token from client 3! */
  uint8_t ios_mut[4 * 4 * 4];
  for (int i = 0; i < 16; i++) {
    ios_mut[i * 4 + 0] = 240; ios_mut[i * 4 + 1] = 12; ios_mut[i * 4 + 2] = 210; ios_mut[i * 4 + 3] = 255;
  }
  memcpy(ios_up + sizeof(srr), ios_mut, sizeof(ios_mut));
  rpc_ok(&w2, KMTL_OP_TEXTURE_REPLACE_REGION, cid1, tex_c1, 0, 0, ios_up, (uint32_t)sizeof(ios_up), NULL, 0);

  uint8_t got_c2[sizeof(ios_mut)] = {0};
  rpc_ok(&w2, KMTL_OP_TEXTURE_GET_BYTES, cid2, tex_c2, 0, 0, &srr, sizeof(srr), got_c2, sizeof(got_c2));
  assert(memcmp(got_c2, ios_mut, sizeof(ios_mut)) == 0);

  rpc_ok(&w2, KMTL_OP_CLIENT_OPEN, cid3, 0, 0, 0, NULL, 0, NULL, 0);
  uint64_t tex_c3 = rpc_ok(&w2, KMTL_OP_IMPORT_IOSURFACE, cid3, 0, 0, 0, &imp_req, sizeof(imp_req),
                           &imp_out, sizeof(imp_out)).handle;
  uint8_t got_c3[sizeof(ios_mut)] = {0};
  rpc_ok(&w2, KMTL_OP_TEXTURE_GET_BYTES, cid3, tex_c3, 0, 0, &srr, sizeof(srr), got_c3, sizeof(got_c3));
  assert(memcmp(got_c3, ios_mut, sizeof(ios_mut)) == 0);

  /* 8. Re-checkpoint w2 and confirm KMST_SEC_EVENTS and display geometry were preserved. */
  uint8_t *kmst2 = NULL;
  uint32_t kmst2_len = 0u;
  struct kmtl_resp_hdr ck2 = vmm_frame_call(&w2, 3u, 0u, (1ULL << 32) | 2ULL, NULL, 0, &kmst2, &kmst2_len);
  assert(ck2.status == KMTL_OK && kmst2 != NULL);
  const uint8_t *disp_sec = NULL;
  uint64_t disp_plen = 0ULL;
  uint32_t disp_cnt = 0u;
  assert(kmst_find_section(kmst2, kmst2_len, KMST_SEC_DISPLAY, &disp_cnt, &disp_sec, &disp_plen) &&
         disp_cnt == 1u && disp_plen == 32u);
  uint32_t got_has_disp = 0u, got_bw = 0u, got_bh = 0u;
  memcpy(&got_has_disp, disp_sec, 4u);
  memcpy(&got_bw, disp_sec + 4u, 4u);
  memcpy(&got_bh, disp_sec + 8u, 4u);
  assert(got_has_disp == 1u && got_bw == dw && got_bh == dh);
  const uint8_t *ev_sec = NULL;
  uint64_t ev_plen = 0ULL;
  uint32_t ev_cnt = 0u;
  assert(kmst_find_section(kmst2, kmst2_len, KMST_SEC_EVENTS, &ev_cnt, &ev_sec, &ev_plen) &&
         ev_cnt == 1u && ev_plen == 20u);
  uint64_t got_eh = 0ULL, got_ev = 0ULL;
  uint32_t got_ecid = 0u;
  memcpy(&got_eh, ev_sec, 8u);
  memcpy(&got_ecid, ev_sec + 8u, 4u);
  memcpy(&got_ev, ev_sec + 12u, 8u);
  assert(got_eh == ev_handle && got_ecid == cid1 && got_ev == ev_val);
  free(kmst2);

  rpc_ok(&w1, KMTL_OP_CLIENT_CLOSE, cid1, 0, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&w1, KMTL_OP_CLIENT_CLOSE, cid2, 0, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&w2, KMTL_OP_CLIENT_CLOSE, cid1, 0, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&w2, KMTL_OP_CLIENT_CLOSE, cid2, 0, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&w2, KMTL_OP_CLIENT_CLOSE, cid3, 0, 0, 0, NULL, 0, NULL, 0);
  shutdown_worker_check_validation(&w1, "checkpoint-g2-parent");
  shutdown_worker_check_validation(&w2, "checkpoint-g2-child");
  munmap(mb, mb_size);
  printf("  [Test G2] PASS (KMST surfaces + events + Black-Hole display rebind + cross-client IOSurface)\n");
}

/* --- Test H: End-to-End BC1..BC7 GPU Sampling, Blit, Mips, Views, Checkpoint & HW-vs-SW Diff --- */

static void bc_test_bw_put(uint8_t blk[16], uint32_t bit_pos, uint32_t val, uint32_t count) {
  for (uint32_t i = 0u; i < count; i++) {
    uint32_t bp = bit_pos + i;
    if ((val >> i) & 1u) blk[bp >> 3] |= (uint8_t)(1u << (bp & 7u));
    else blk[bp >> 3] &= (uint8_t)~(1u << (bp & 7u));
  }
}

static void bc_test_build_bc7_mode6(uint8_t blk[16],
                                    uint8_t r0, uint8_t g0, uint8_t b0, uint8_t a0,
                                    uint8_t r1, uint8_t g1, uint8_t b1, uint8_t a1,
                                    uint32_t idx_non0) {
  memset(blk, 0, 16u);
  uint32_t p = 0u;
  bc_test_bw_put(blk, p, 1u << 6, 7u); p += 7u;
  bc_test_bw_put(blk, p, r0 >> 1, 7u); p += 7u;
  bc_test_bw_put(blk, p, r1 >> 1, 7u); p += 7u;
  bc_test_bw_put(blk, p, g0 >> 1, 7u); p += 7u;
  bc_test_bw_put(blk, p, g1 >> 1, 7u); p += 7u;
  bc_test_bw_put(blk, p, b0 >> 1, 7u); p += 7u;
  bc_test_bw_put(blk, p, b1 >> 1, 7u); p += 7u;
  bc_test_bw_put(blk, p, a0 >> 1, 7u); p += 7u;
  bc_test_bw_put(blk, p, a1 >> 1, 7u); p += 7u;
  bc_test_bw_put(blk, p, r0 & 1u, 1u); p += 1u;
  bc_test_bw_put(blk, p, r1 & 1u, 1u); p += 1u;
  bc_test_bw_put(blk, p, 0u, 3u); p += 3u;
  for (uint32_t i = 1u; i < 16u; i++) {
    bc_test_bw_put(blk, p, idx_non0 & 15u, 4u); p += 4u;
  }
  assert(p == 128u);
}

static void bc_test_sample_to_f32(test_worker_t *tw,
                                  uint32_t cid,
                                  uint64_t q,
                                  uint64_t rpso_f32,
                                  uint64_t samp,
                                  uint64_t tex_handle,
                                  uint32_t w,
                                  uint32_t h,
                                  float *out_rgba_f32) {
  uint64_t rt = create_tex_2d(tw, cid, 125u /* RGBA32Float */, w, h, 1u, 0x5u);
  cmd_stream_t cs = {0};
  struct {
    struct kmtl_cmd_begin_render_pass rp;
    struct kmtl_rp_color_attach ca;
  } brp;
  memset(&brp, 0, sizeof(brp));
  brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
  brp.rp.hdr.size = sizeof(brp);
  brp.rp.color_count = 1u;
  brp.ca.tex_handle = rt;
  brp.ca.load_action = 2u;
  brp.ca.store_action = 1u;
  cs_push(&cs, &brp, sizeof(brp));
  struct kmtl_cmd_set_state sp = {{KMTL_CMD_SET_RENDER_PIPELINE, 0, sizeof(sp)}, rpso_f32};
  cs_push(&cs, &sp, sizeof(sp));
  struct kmtl_cmd_set_viewport vp = {
      {KMTL_CMD_SET_VIEWPORT, 0, sizeof(vp)}, {0.0, 0.0, (double)w, (double)h, 0.0, 1.0}};
  cs_push(&cs, &vp, sizeof(vp));
  struct { struct kmtl_cmd_set_bytes sb; float inv_w, inv_h; } dims = {
      {{KMTL_CMD_SET_FRAGMENT_BYTES, 0, (uint32_t)sizeof(dims)}, 0u, 8u},
      1.0f / (float)w, 1.0f / (float)h
  };
  cs_push(&cs, &dims, sizeof(dims));
  struct kmtl_cmd_set_texture st = {{KMTL_CMD_SET_FRAGMENT_TEXTURE, 0, sizeof(st)}, 0u, 0u, tex_handle};
  cs_push(&cs, &st, sizeof(st));
  struct kmtl_cmd_set_sampler ss = {{KMTL_CMD_SET_FRAGMENT_SAMPLER, 0, sizeof(ss)}, 0u, 0u, samp, 0.0f, 1000.0f};
  cs_push(&cs, &ss, sizeof(ss));
  struct kmtl_cmd_draw_primitives dr = {
      {KMTL_CMD_DRAW_PRIMITIVES, 0, sizeof(dr)}, 3u, 0u, 0u, 3u, 1u, 0u};
  cs_push(&cs, &dr, sizeof(dr));
  cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
  rpc_ok(tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
         cs.buf, (uint32_t)cs.len, NULL, 0);
  free(cs.buf);

  uint32_t row_b = w * 16u;
  uint32_t tot_b = row_b * h;
  struct kmtl_tex_region_req rr = {
      .width = w, .height = h, .depth = 1u,
      .bytes_per_row = row_b, .bytes_per_image = tot_b, .data_len = tot_b,
  };
  rpc_ok(tw, KMTL_OP_TEXTURE_GET_BYTES, cid, rt, 0, 0, &rr, sizeof(rr), out_rgba_f32, tot_b);
  rpc_ok(tw, KMTL_OP_DESTROY_TEXTURE, cid, rt, 0, 0, NULL, 0, NULL, 0);
}

static void bc_test_upload_replace(test_worker_t *tw,
                                   uint32_t cid,
                                   uint64_t tex_handle,
                                   uint32_t mip,
                                   uint32_t slice,
                                   uint32_t w,
                                   uint32_t h,
                                   uint64_t bpr,
                                   const void *data,
                                   uint32_t data_len) {
  size_t tot = sizeof(struct kmtl_tex_region_req) + data_len;
  uint8_t *buf = malloc(tot);
  assert(buf != NULL);
  struct kmtl_tex_region_req rr = {
      .width = w, .height = h, .depth = 1u,
      .mipmap_level = mip, .slice = slice,
      .bytes_per_row = bpr, .bytes_per_image = data_len, .data_len = data_len,
  };
  memcpy(buf, &rr, sizeof(rr));
  memcpy(buf + sizeof(rr), data, data_len);
  rpc_ok(tw, KMTL_OP_TEXTURE_REPLACE_REGION, cid, tex_handle, 0, 0, buf, (uint32_t)tot, NULL, 0);
  free(buf);
}

static void bc_test_upload_blit(test_worker_t *tw,
                                uint32_t cid,
                                uint64_t q,
                                uint64_t tex_handle,
                                uint32_t mip,
                                uint32_t slice,
                                uint32_t w,
                                uint32_t h,
                                uint64_t bpr,
                                const void *data,
                                uint32_t data_len) {
  struct kmtl_resp_hdr b = rpc_ok(tw, KMTL_OP_CREATE_BUFFER, cid, 0,
                                  data_len < 4096u ? 4096u : data_len, 0, NULL, 0, NULL, 0);
  memcpy(tw->shm + b.arg0, data, data_len);
  cmd_stream_t cs = {0};
  cs_hdr(&cs, KMTL_CMD_BEGIN_BLIT, 0);
  struct kmtl_cmd_blit_buf_tex bt = {
      .hdr = {KMTL_CMD_BLIT_COPY_BUFFER_TO_TEXTURE, 0, sizeof(bt)},
      .buf_handle = b.handle,
      .tex_handle = tex_handle,
      .buf_offset = 0u,
      .bytes_per_row = bpr,
      .bytes_per_image = data_len,
      .slice = slice,
      .level = mip,
      .ox = 0u, .oy = 0u, .oz = 0u,
      .w = w, .h = h, .d = 1u,
      .options = 0u,
  };
  cs_push(&cs, &bt, sizeof(bt));
  cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
  rpc_ok(tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
         cs.buf, (uint32_t)cs.len, NULL, 0);
  free(cs.buf);
  rpc_ok(tw, KMTL_OP_DESTROY_BUFFER, cid, b.handle, 0, 0, NULL, 0, NULL, 0);
}

static void test_e2e_bc_textures(void) {
  printf("vk_graphics_test: starting Test H (end-to-end BC1..BC7 GPU sampling, blit, mips, views, kmst, diff)...\n");

  const char *msl =
      "#include <metal_stdlib>\n"
      "using namespace metal;\n"
      "struct VsOut { float4 pos [[position]]; };\n"
      "struct Dims { float inv_w; float inv_h; };\n"
      "vertex VsOut vs_full(uint vid [[vertex_id]]) {\n"
      "  VsOut o;\n"
      "  float2 p = (vid == 0u) ? float2(-1.0f, 3.0f)\n"
      "           : (vid == 1u) ? float2(3.0f, -1.0f) : float2(-1.0f, -1.0f);\n"
      "  o.pos = float4(p, 0.0f, 1.0f);\n"
      "  return o;\n"
      "}\n"
      "fragment float4 fs_sample(VsOut in [[stage_in]],\n"
      "                          constant Dims &d [[buffer(0)]],\n"
      "                          texture2d<float> t [[texture(0)]],\n"
      "                          sampler s [[sampler(0)]]) {\n"
      "  float2 uv = float2(in.pos.x * d.inv_w, in.pos.y * d.inv_h);\n"
      "  return t.sample(s, uv);\n"
      "}\n";

  /* Spawn worker with default GPU BC capability (auto-SW on V3D, HW on Mali/Lavapipe). */
  test_worker_t tw;
  spawn_worker(&tw, false);
  struct kmtl_device_info dinfo;
  memset(&dinfo, 0, sizeof(dinfo));
  rpc_ok(&tw, KMTL_OP_GET_DEVICE_INFO, 0, 0, 0, 0, NULL, 0, &dinfo, sizeof(dinfo));
  if ((dinfo.flags & KMTL_FEAT_GRAPHICS) == 0 || (dinfo.flags & KMTL_FEAT_NATIVE_METALLIB) == 0) {
    printf("  [Test H] SKIP (graphics or libair2 unavailable)\n");
    shutdown_worker_check_validation(&tw, "bc-skip");
    return;
  }

  uint32_t cid = 301u;
  rpc_ok(&tw, KMTL_OP_CLIENT_OPEN, cid, 0, 0, 0, NULL, 0, NULL, 0);
  uint64_t q = rpc_ok(&tw, KMTL_OP_CREATE_QUEUE, cid, 0, 0, 0, NULL, 0, NULL, 0).handle;
  uint64_t lib = create_lib_src(&tw, cid, msl);
  uint64_t fn_vs = create_fn_raw(&tw, cid, lib, "vs_full").handle;
  uint64_t fn_fs = create_fn_raw(&tw, cid, lib, "fs_sample").handle;
  struct kmtl_render_pipeline_desc rpd = {0};
  rpd.vertex_fn_handle = fn_vs;
  rpd.fragment_fn_handle = fn_fs;
  rpd.raster_sample_count = 1u;
  rpd.flags = KMTL_RPSO_FLAG_RASTER_ENABLED;
  rpd.color_attachments[0].pixel_format = 125u; /* RGBA32Float */
  rpd.color_attachments[0].write_mask = 0xFu;
  uint64_t rpso = rpc_ok(&tw, KMTL_OP_CREATE_RENDER_PIPELINE, cid, 0, 0, 0, &rpd, sizeof(rpd), NULL, 0).handle;
  struct kmtl_sampler_desc sd = {.max_anisotropy = 1u, .normalized_coordinates = 1u};
  uint64_t samp = rpc_ok(&tw, KMTL_OP_CREATE_SAMPLER, cid, 0, 0, 0, &sd, sizeof(sd), NULL, 0).handle;

  float px[64 * 4];

  /* 1. BC1_RGBA (130) via REPLACE_REGION (3-color + transparent black) + BC1_RGBA_sRGB (131) view! */
  {
    /* c0 = 0x001F (blue), c1 = 0xF800 (red), c0 <= c1: px0=blue, px1=red, px2=(127,0,127,255), px3=(0,0,0,0). */
    uint8_t blk[8] = {0x1Fu, 0x00u, 0x00u, 0xF8u, 0xE4u, 0xE4u, 0xE4u, 0xE4u};
    uint64_t t_bc1 = create_tex_2d(&tw, cid, 130u, 4u, 4u, 1u, 0x11u /* ShaderRead | PixelFormatView */);
    bc_test_upload_replace(&tw, cid, t_bc1, 0u, 0u, 4u, 4u, 8u, blk, sizeof(blk));
    bc_test_sample_to_f32(&tw, cid, q, rpso, samp, t_bc1, 4u, 4u, px);
    assert(fabsf(px[0] - 0.0f) < 0.01f && fabsf(px[2] - 1.0f) < 0.01f && fabsf(px[3] - 1.0f) < 0.01f);
    assert(fabsf(px[4] - 1.0f) < 0.01f && fabsf(px[6] - 0.0f) < 0.01f && fabsf(px[7] - 1.0f) < 0.01f);
    assert(fabsf(px[8] - 0.5f) < 0.02f && fabsf(px[10] - 0.5f) < 0.02f && fabsf(px[11] - 1.0f) < 0.01f);
    assert(fabsf(px[12]) < 0.01f && fabsf(px[13]) < 0.01f && fabsf(px[14]) < 0.01f && fabsf(px[15]) < 0.01f);

    /* sRGB textureView on BC1_RGBA: mid-grey ~0.5 sRGB converts to ~0.214 linear! */
    struct kmtl_texture_desc vtd = {
        .texture_type = 2u, .pixel_format = 131u, .flags = KMTL_TEX_DESC_FLAG_VIEW,
        .parent_handle = t_bc1, .base_level = 0u, .level_count = 1u, .base_slice = 0u, .slice_count = 1u,
    };
    uint64_t v_srgb = rpc_ok(&tw, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &vtd, sizeof(vtd), NULL, 0).handle;
    bc_test_sample_to_f32(&tw, cid, q, rpso, samp, v_srgb, 4u, 4u, px);
    assert(px[8] > 0.18f && px[8] < 0.25f && px[10] > 0.18f && px[10] < 0.25f);
    rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, v_srgb, 0, 0, NULL, 0, NULL, 0);
    rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, t_bc1, 0, 0, NULL, 0, NULL, 0);
  }

  /* 2. BC2_RGBA (132) via BLIT_COPY_BUFFER_TO_TEXTURE with padded bytes_per_row (32B instead of 16B). */
  {
    uint8_t blk_pad[32] = {0};
    uint8_t bc2[16] = {
        0x10u, 0x32u, 0x54u, 0x76u, 0x98u, 0xBAu, 0xDCu, 0xFEu,
        0x1Fu, 0x00u, 0x00u, 0xF8u, 0xE4u, 0xE4u, 0xE4u, 0xE4u,
    };
    memcpy(blk_pad, bc2, 16u);
    uint64_t t_bc2 = create_tex_2d(&tw, cid, 132u, 4u, 4u, 1u, 0x1u);
    bc_test_upload_blit(&tw, cid, q, t_bc2, 0u, 0u, 4u, 4u, 32u, blk_pad, sizeof(blk_pad));
    bc_test_sample_to_f32(&tw, cid, q, rpso, samp, t_bc2, 4u, 4u, px);
    /* px3: RGB=(170/255, 0, 85/255), A=51/255=0.2 (4-color mode even though c0 < c1!) */
    assert(fabsf(px[12] - 170.0f / 255.0f) < 0.02f);
    assert(fabsf(px[14] - 85.0f / 255.0f) < 0.02f);
    assert(fabsf(px[15] - 51.0f / 255.0f) < 0.01f);
    rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, t_bc2, 0, 0, NULL, 0, NULL, 0);
  }

  /* 3. BC3_RGBA (134) with mipmap chain 8x8 -> 4x4 -> 2x2 -> 1x1 (non-multiple-of-4 mips!). */
  {
    uint64_t t_bc3 = create_tex_2d(&tw, cid, 134u, 8u, 8u, 4u, 0x1u);
    /* Mip 2 (2x2): solid green (0x07E0) with alpha = 128. */
    uint8_t m2[16] = {128u, 128u, 0, 0, 0, 0, 0, 0, 0xE0u, 0x07u, 0x00u, 0x00u, 0, 0, 0, 0};
    bc_test_upload_replace(&tw, cid, t_bc3, 2u, 0u, 2u, 2u, 16u, m2, sizeof(m2));
    /* Mip 3 (1x1): solid red (0xF800) with alpha = 64. */
    uint8_t m3[16] = {64u, 64u, 0, 0, 0, 0, 0, 0, 0x00u, 0xF8u, 0x00u, 0x00u, 0, 0, 0, 0};
    bc_test_upload_replace(&tw, cid, t_bc3, 3u, 0u, 1u, 1u, 16u, m3, sizeof(m3));

    struct kmtl_texture_desc vm2 = {
        .texture_type = 2u, .pixel_format = 134u, .flags = KMTL_TEX_DESC_FLAG_VIEW,
        .parent_handle = t_bc3, .base_level = 2u, .level_count = 1u, .base_slice = 0u, .slice_count = 1u,
    };
    uint64_t v2 = rpc_ok(&tw, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &vm2, sizeof(vm2), NULL, 0).handle;
    bc_test_sample_to_f32(&tw, cid, q, rpso, samp, v2, 2u, 2u, px);
    assert(fabsf(px[0]) < 0.01f && fabsf(px[1] - 1.0f) < 0.01f && fabsf(px[3] - 128.0f / 255.0f) < 0.01f);

    struct kmtl_texture_desc vm3 = vm2;
    vm3.base_level = 3u;
    uint64_t v3 = rpc_ok(&tw, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &vm3, sizeof(vm3), NULL, 0).handle;
    bc_test_sample_to_f32(&tw, cid, q, rpso, samp, v3, 1u, 1u, px);
    assert(fabsf(px[0] - 1.0f) < 0.01f && fabsf(px[1]) < 0.01f && fabsf(px[3] - 64.0f / 255.0f) < 0.01f);

    rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, v2, 0, 0, NULL, 0, NULL, 0);
    rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, v3, 0, 0, NULL, 0, NULL, 0);
    rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, t_bc3, 0, 0, NULL, 0, NULL, 0);
  }

  /* 4. BC4_RUnorm (140) & BC4_RSnorm (141) via REPLACE_REGION. */
  {
    uint8_t b4u[8] = {200u, 100u, 0x08u, 0u, 0u, 0u, 0u, 0u}; /* px0=idx0(200), px1=idx1(100) */
    uint64_t t4u = create_tex_2d(&tw, cid, 140u, 4u, 4u, 1u, 0x1u);
    bc_test_upload_replace(&tw, cid, t4u, 0u, 0u, 4u, 4u, 8u, b4u, sizeof(b4u));
    bc_test_sample_to_f32(&tw, cid, q, rpso, samp, t4u, 4u, 4u, px);
    assert(fabsf(px[0] - 200.0f / 255.0f) < 0.01f && fabsf(px[4] - 100.0f / 255.0f) < 0.01f);
    rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, t4u, 0, 0, NULL, 0, NULL, 0);

    uint8_t b4s[8] = {(uint8_t)(int8_t)-128, 64u, 0x08u, 0u, 0u, 0u, 0u, 0u}; /* px0=-1.0, px1=64/127 */
    uint64_t t4s = create_tex_2d(&tw, cid, 141u, 4u, 4u, 1u, 0x1u);
    bc_test_upload_replace(&tw, cid, t4s, 0u, 0u, 4u, 4u, 8u, b4s, sizeof(b4s));
    bc_test_sample_to_f32(&tw, cid, q, rpso, samp, t4s, 4u, 4u, px);
    assert(fabsf(px[0] - (-1.0f)) < 0.015f && fabsf(px[4] - 64.0f / 127.0f) < 0.015f);
    rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, t4s, 0, 0, NULL, 0, NULL, 0);
  }

  /* 5. BC5_RGUnorm (142) & BC5_RGSnorm (143) via BLIT_COPY_BUFFER_TO_TEXTURE. */
  {
    uint8_t b5u[16] = {180u, 60u, 0x08u, 0, 0, 0, 0, 0, 40u, 220u, 0x08u, 0, 0, 0, 0, 0};
    uint64_t t5u = create_tex_2d(&tw, cid, 142u, 4u, 4u, 1u, 0x1u);
    bc_test_upload_blit(&tw, cid, q, t5u, 0u, 0u, 4u, 4u, 16u, b5u, sizeof(b5u));
    bc_test_sample_to_f32(&tw, cid, q, rpso, samp, t5u, 4u, 4u, px);
    assert(fabsf(px[0] - 180.0f / 255.0f) < 0.01f && fabsf(px[1] - 40.0f / 255.0f) < 0.01f);
    assert(fabsf(px[4] - 60.0f / 255.0f) < 0.01f && fabsf(px[5] - 220.0f / 255.0f) < 0.01f);
    rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, t5u, 0, 0, NULL, 0, NULL, 0);

    uint8_t b5s[16] = {(uint8_t)(int8_t)-64, 127u, 0x08u, 0, 0, 0, 0, 0,
                       127u, (uint8_t)(int8_t)-128, 0x08u, 0, 0, 0, 0, 0};
    uint64_t t5s = create_tex_2d(&tw, cid, 143u, 4u, 4u, 1u, 0x1u);
    bc_test_upload_blit(&tw, cid, q, t5s, 0u, 0u, 4u, 4u, 16u, b5s, sizeof(b5s));
    bc_test_sample_to_f32(&tw, cid, q, rpso, samp, t5s, 4u, 4u, px);
    assert(fabsf(px[0] - (-64.0f / 127.0f)) < 0.015f && fabsf(px[1] - 1.0f) < 0.015f);
    assert(fabsf(px[4] - 1.0f) < 0.015f && fabsf(px[5] - (-1.0f)) < 0.015f);
    rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, t5s, 0, 0, NULL, 0, NULL, 0);
  }

  /* 6. BC6H_RGBUfloat (151) & BC6H_RGBFloat (150) via REPLACE_REGION (HDR > 1.0 & negative signed). */
  uint8_t bc6_u_blk[16];
  memset(bc6_u_blk, 0, sizeof(bc6_u_blk));
  bc_test_bw_put(bc6_u_blk, 0u, 3u, 5u);     /* Mode 3 direct 10-bit */
  bc_test_bw_put(bc6_u_blk, 5u, 512u, 10u);  /* R0 -> ~1.5..2.0 HDR */
  bc_test_bw_put(bc6_u_blk, 15u, 496u, 10u); /* G0 */
  bc_test_bw_put(bc6_u_blk, 25u, 0u, 10u);   /* B0 = 0.0 */
  bc_test_bw_put(bc6_u_blk, 35u, 544u, 10u); /* R1 */
  bc_test_bw_put(bc6_u_blk, 45u, 0u, 10u);   /* G1 */
  bc_test_bw_put(bc6_u_blk, 55u, 496u, 10u); /* B1 */
  bc_test_bw_put(bc6_u_blk, 65u, 0u, 3u);    /* px0 = ep0 */
  bc_test_bw_put(bc6_u_blk, 68u, 15u, 4u);   /* px1 = ep1 */
  uint64_t t6u = create_tex_2d(&tw, cid, 151u, 4u, 4u, 1u, 0x1u);
  bc_test_upload_replace(&tw, cid, t6u, 0u, 0u, 4u, 4u, 16u, bc6_u_blk, sizeof(bc6_u_blk));
  bc_test_sample_to_f32(&tw, cid, q, rpso, samp, t6u, 4u, 4u, px);
  assert(px[0] > 1.0f && px[0] < 10.0f && fabsf(px[2]) < 1e-4f && fabsf(px[3] - 1.0f) < 1e-4f);

  /* Signed BC6H: negative endpoint (-256 in 10-bit two's comp = 0x300). */
  uint8_t bc6_s_blk[16];
  memset(bc6_s_blk, 0, sizeof(bc6_s_blk));
  bc_test_bw_put(bc6_s_blk, 0u, 3u, 5u);
  bc_test_bw_put(bc6_s_blk, 5u, 0x300u, 10u); /* R0 = -256 -> negative float */
  bc_test_bw_put(bc6_s_blk, 15u, 256u, 10u);  /* G0 = +256 -> positive float */
  bc_test_bw_put(bc6_s_blk, 25u, 0u, 10u);    /* B0 = 0 */
  uint64_t t6s = create_tex_2d(&tw, cid, 150u, 4u, 4u, 1u, 0x1u);
  bc_test_upload_replace(&tw, cid, t6s, 0u, 0u, 4u, 4u, 16u, bc6_s_blk, sizeof(bc6_s_blk));
  bc_test_sample_to_f32(&tw, cid, q, rpso, samp, t6s, 4u, 4u, px);
  assert(px[0] < -1.0f && px[1] > 1.0f && fabsf(px[0] + px[1]) < 1e-3f && fabsf(px[3] - 1.0f) < 1e-4f);

  /* 7. BC7_RGBAUnorm (152) non-multiple-of-4 5x3 texture via BLIT_COPY_BUFFER_TO_TEXTURE (2x1 blocks). */
  uint8_t bc7_5x3[32];
  bc_test_build_bc7_mode6(bc7_5x3 + 0, 200u, 40u, 180u, 254u, 200u, 40u, 180u, 254u, 0u);
  bc_test_build_bc7_mode6(bc7_5x3 + 16, 20u, 220u, 60u, 128u, 20u, 220u, 60u, 128u, 0u);
  uint64_t t7 = create_tex_2d(&tw, cid, 152u, 5u, 3u, 1u, 0x1u);
  bc_test_upload_blit(&tw, cid, q, t7, 0u, 0u, 5u, 3u, 32u, bc7_5x3, sizeof(bc7_5x3));
  bc_test_sample_to_f32(&tw, cid, q, rpso, samp, t7, 5u, 3u, px);
  /* Pixel (0,0) in block 0 -> (200,40,180,254)/255; Pixel (4,2) in block 1 -> (20,220,60,128)/255. */
  assert(fabsf(px[0] - 200.0f / 255.0f) < 0.01f && fabsf(px[1] - 40.0f / 255.0f) < 0.01f &&
         fabsf(px[2] - 180.0f / 255.0f) < 0.01f && fabsf(px[3] - 254.0f / 255.0f) < 0.01f);
  size_t idx_4_2 = (2u * 5u + 4u) * 4u;
  assert(fabsf(px[idx_4_2 + 0] - 20.0f / 255.0f) < 0.01f &&
         fabsf(px[idx_4_2 + 1] - 220.0f / 255.0f) < 0.01f &&
         fabsf(px[idx_4_2 + 2] - 60.0f / 255.0f) < 0.01f &&
         fabsf(px[idx_4_2 + 3] - 128.0f / 255.0f) < 0.01f);

  /* 8. 2D Array BC1 texture (2 slices) + slice-1 textureView + KMST Checkpoint/Restore! */
  struct kmtl_texture_desc atd = {
      .texture_type = 3u /* 2DArray */, .pixel_format = 130u, .width = 4u, .height = 4u, .depth = 1u,
      .mipmap_level_count = 1u, .sample_count = 1u, .array_length = 2u, .storage_mode = 0u, .usage = 0x11u,
  };
  uint64_t t_arr = rpc_ok(&tw, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &atd, sizeof(atd), NULL, 0).handle;
  uint8_t s0_red[8] = {0x00u, 0xF8u, 0x00u, 0x00u, 0, 0, 0, 0};
  uint8_t s1_grn[8] = {0xE0u, 0x07u, 0x00u, 0x00u, 0, 0, 0, 0};
  bc_test_upload_replace(&tw, cid, t_arr, 0u, 0u, 4u, 4u, 8u, s0_red, sizeof(s0_red));
  bc_test_upload_replace(&tw, cid, t_arr, 0u, 1u, 4u, 4u, 8u, s1_grn, sizeof(s1_grn));
  struct kmtl_texture_desc sv1 = {
      .texture_type = 2u, .pixel_format = 130u, .flags = KMTL_TEX_DESC_FLAG_VIEW,
      .parent_handle = t_arr, .base_level = 0u, .level_count = 1u, .base_slice = 1u, .slice_count = 1u,
  };
  uint64_t v_slice1 = rpc_ok(&tw, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &sv1, sizeof(sv1), NULL, 0).handle;
  /* Destroy parent so v_slice1 tests detached-parent BC checkpoint/restore too! */
  rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, t_arr, 0, 0, NULL, 0, NULL, 0);

  /* Checkpoint worker with live BC6H (t6u, t6s), BC7 5x3 (t7), and detached BC1 slice-1 view (v_slice1). */
  uint8_t *kmst_blob = NULL;
  uint32_t kmst_len = 0u;
  struct kmtl_resp_hdr ck = vmm_frame_call(&tw, 3u, 0u, 0u, NULL, 0, &kmst_blob, &kmst_len);
  assert(ck.status == KMTL_OK && kmst_blob != NULL && kmst_len >= 64u);

  /* Restore into a fresh worker with KIDO_VK_FORCE_SW_BC=1 (exercises BOTH SW->SW and HW->SW restore!). */
  assert(setenv("KIDO_VK_FORCE_SW_BC", "1", 1) == 0);
  test_worker_t tw_rst;
  spawn_worker_with_shm(&tw_rst, false, tw.shm, tw.shm_size);
  unsetenv("KIDO_VK_FORCE_SW_BC");
  struct kmtl_resp_hdr rs = vmm_frame_call(&tw_rst, 4u, 0u, 0u, kmst_blob, kmst_len, NULL, NULL);
  assert(rs.status == KMTL_OK && rs.arg0 > 0);
  free(kmst_blob);

  /* Sample restored BC1 detached slice-1 view, BC7 5x3, and BC6H signed on restored SW-BC worker! */
  bc_test_sample_to_f32(&tw_rst, cid, q, rpso, samp, v_slice1, 4u, 4u, px);
  assert(fabsf(px[0]) < 0.01f && fabsf(px[1] - 1.0f) < 0.01f && fabsf(px[2]) < 0.01f);
  bc_test_sample_to_f32(&tw_rst, cid, q, rpso, samp, t7, 5u, 3u, px);
  assert(fabsf(px[idx_4_2 + 0] - 20.0f / 255.0f) < 0.01f &&
         fabsf(px[idx_4_2 + 1] - 220.0f / 255.0f) < 0.01f);
  bc_test_sample_to_f32(&tw_rst, cid, q, rpso, samp, t6s, 4u, 4u, px);
  assert(px[0] < -1.0f && px[1] > 1.0f && fabsf(px[3] - 1.0f) < 1e-4f);

  rpc_ok(&tw_rst, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
  shutdown_worker_check_validation(&tw_rst, "bc-restore-sw");

  /* 9. Differential HW-BC vs KIDO_VK_FORCE_SW_BC=1 test across BC1..BC7 (all 8 BC7 modes + all 14 BC6H modes)! */
  assert(setenv("KIDO_VK_FORCE_SW_BC", "1", 1) == 0);
  test_worker_t tw_sw;
  spawn_worker(&tw_sw, false);
  unsetenv("KIDO_VK_FORCE_SW_BC");
  rpc_ok(&tw_sw, KMTL_OP_CLIENT_OPEN, cid, 0, 0, 0, NULL, 0, NULL, 0);
  uint64_t q_sw = rpc_ok(&tw_sw, KMTL_OP_CREATE_QUEUE, cid, 0, 0, 0, NULL, 0, NULL, 0).handle;
  uint64_t lib_sw = create_lib_src(&tw_sw, cid, msl);
  uint64_t fn_vs_sw = create_fn_raw(&tw_sw, cid, lib_sw, "vs_full").handle;
  uint64_t fn_fs_sw = create_fn_raw(&tw_sw, cid, lib_sw, "fs_sample").handle;
  struct kmtl_render_pipeline_desc rpd_sw = rpd;
  rpd_sw.vertex_fn_handle = fn_vs_sw;
  rpd_sw.fragment_fn_handle = fn_fs_sw;
  uint64_t rpso_sw = rpc_ok(&tw_sw, KMTL_OP_CREATE_RENDER_PIPELINE, cid, 0, 0, 0, &rpd_sw, sizeof(rpd_sw), NULL, 0).handle;
  uint64_t samp_sw = rpc_ok(&tw_sw, KMTL_OP_CREATE_SAMPLER, cid, 0, 0, 0, &sd, sizeof(sd), NULL, 0).handle;

  const uint32_t diff_fmts[] = {130u, 131u, 132u, 134u, 140u, 141u, 142u, 143u, 150u, 151u, 152u, 153u};
  const char *diff_names[] = {"BC1U", "BC1s", "BC2U", "BC3U", "BC4U", "BC4S", "BC5U", "BC5S",
                              "BC6Hs", "BC6Hu", "BC7U", "BC7s"};
  const uint8_t bc6_modes[14] = {0, 1, 2, 6, 10, 14, 18, 22, 26, 30, 3, 7, 11, 15};
  uint32_t rng = 0x51A7BEEFu;
  float global_max_rel = 0.0f;

  for (size_t fi = 0; fi < sizeof(diff_fmts) / sizeof(diff_fmts[0]); fi++) {
    uint32_t fmt = diff_fmts[fi];
    uint32_t blk_b = (fmt == 130u || fmt == 131u || fmt == 140u || fmt == 141u) ? 8u : 16u;
    uint32_t nblk_x = (fmt == 150u || fmt == 151u) ? 14u : 8u; /* 14 blocks for BC6H (all 14 modes), 8 for others */
    uint32_t tw_w = nblk_x * 4u, tw_h = 4u;
    uint32_t data_len = nblk_x * blk_b;
    uint8_t *blocks = calloc(1u, data_len);
    assert(blocks != NULL);
    for (uint32_t bi = 0u; bi < nblk_x; bi++) {
      uint8_t *blk = blocks + bi * blk_b;
      for (uint32_t k = 0u; k < blk_b; k++) {
        rng = rng * 1664525u + 1013904223u;
        blk[k] = (uint8_t)(rng >> 24);
      }
      if (fmt == 141u || fmt == 143u) {
        /* Avoid undefined (-127, -128) SNORM pair per Khronos Spec Section 19.2 caveat. */
        if ((int8_t)blk[0] == -127 && (int8_t)blk[1] == -128) blk[1] = (uint8_t)(int8_t)-126;
        if (blk_b == 16u && (int8_t)blk[8] == -127 && (int8_t)blk[9] == -128) blk[9] = (uint8_t)(int8_t)-126;
      } else if (fmt == 150u || fmt == 151u) {
        uint8_t m = bc6_modes[bi];
        if (m < 2u) blk[0] = (uint8_t)((blk[0] & ~0x03u) | m);
        else blk[0] = (uint8_t)((blk[0] & ~0x1Fu) | m);
        /* Avoid accidental -32768 signed mode 15 edge case where spec allows -Inf vs -65504. */
        if (fmt == 150u && m == 15u) blk[4] &= 0x7Fu;
      } else if (fmt == 152u || fmt == 153u) {
        bc_test_bw_put(blk, 0u, 1u << bi, bi + 1u); /* Exercise all 8 BC7 modes 0..7! */
      }
    }

    uint64_t ta = create_tex_2d(&tw, cid, fmt, tw_w, tw_h, 1u, 0x1u);
    uint64_t tb = create_tex_2d(&tw_sw, cid, fmt, tw_w, tw_h, 1u, 0x1u);
    bc_test_upload_replace(&tw, cid, ta, 0u, 0u, tw_w, tw_h, data_len, blocks, data_len);
    bc_test_upload_replace(&tw_sw, cid, tb, 0u, 0u, tw_w, tw_h, data_len, blocks, data_len);

    float *pa = calloc((size_t)tw_w * tw_h * 4u, sizeof(float));
    float *pb = calloc((size_t)tw_w * tw_h * 4u, sizeof(float));
    assert(pa != NULL && pb != NULL);
    bc_test_sample_to_f32(&tw, cid, q, rpso, samp, ta, tw_w, tw_h, pa);
    bc_test_sample_to_f32(&tw_sw, cid, q_sw, rpso_sw, samp_sw, tb, tw_w, tw_h, pb);

    float max_abs = 0.0f, max_rel = 0.0f;
    for (uint32_t i = 0u; i < tw_w * tw_h * 4u; i++) {
      float diff = fabsf(pa[i] - pb[i]);
      if (diff > max_abs) max_abs = diff;
      float denom = fmaxf(1.0f, fmaxf(fabsf(pa[i]), fabsf(pb[i])));
      float rel = diff / denom;
      if (rel > max_rel) max_rel = rel;
    }
    if (max_rel > global_max_rel) global_max_rel = max_rel;
    /* Hardware vs software tolerance: <= 2/255 (~0.008) for 8-bit UNORM/SNORM/sRGB, <= 0.002 rel for BC6H FP16. */
    float tol = (fmt == 150u || fmt == 151u) ? 0.005f : 0.012f;
    if (max_rel > tol) {
      fprintf(stderr, "BC diff FAIL fmt=%s (%u): max_abs=%.6f max_rel=%.6f > tol=%.6f\n",
              diff_names[fi], fmt, max_abs, max_rel, tol);
      assert(max_rel <= tol);
    }
    printf("  [BC diff] %-5s (%ux%u): max_abs=%.6f max_rel=%.6f PASS\n",
           diff_names[fi], tw_w, tw_h, max_abs, max_rel);

    free(pa);
    free(pb);
    free(blocks);
    rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, ta, 0, 0, NULL, 0, NULL, 0);
    rpc_ok(&tw_sw, KMTL_OP_DESTROY_TEXTURE, cid, tb, 0, 0, NULL, 0, NULL, 0);
  }

  rpc_ok(&tw_sw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
  shutdown_worker_check_validation(&tw_sw, "bc-diff-sw");
  rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
  shutdown_worker_check_validation(&tw, "bc-diff-default");
  printf("  [Test H] PASS (BC1..BC7 GPU sampling, blit, mips, views, kmst restore, diff max_rel=%.6f)\n",
         global_max_rel);
}

/* --- Test I: macOS Compositor Metal Parity (XR10, YCbCr 2P, Swizzle, Occlusion, FB Fetch, Layer, Clip, Stencil, MSAA) --- */

static void test_compositor_util_unit(void) {
  kido_vk_pixfmt_t pf;
  /* XR10 format mapping */
  assert(kido_vk_map_pixel_format(MTL_FMT_BGRA10_XR, false, &pf));
  assert(pf.is_xr10 && !pf.is_srgb && pf.block_bytes == 8u && pf.vk_format == VK_FORMAT_R16G16B16A16_SFLOAT);
  assert(kido_vk_map_pixel_format(MTL_FMT_BGRA10_XR_SRGB, false, &pf));
  assert(pf.is_xr10 && pf.is_srgb && pf.block_bytes == 8u && pf.vk_format == VK_FORMAT_R16G16B16A16_SFLOAT);
  assert(kido_vk_map_pixel_format(MTL_FMT_BGR10_XR, false, &pf));
  assert(pf.is_xr10 && !pf.is_srgb && pf.block_bytes == 4u && pf.vk_format == VK_FORMAT_R16G16B16A16_SFLOAT);
  assert(kido_vk_map_pixel_format(MTL_FMT_BGR10_XR_SRGB, false, &pf));
  assert(pf.is_xr10 && pf.is_srgb && pf.block_bytes == 4u && pf.vk_format == VK_FORMAT_R16G16B16A16_SFLOAT);

  /* 2-plane YCbCr format mapping */
  assert(kido_vk_map_pixel_format(MTL_FMT_YCBCR8_420_2P, false, &pf));
  assert(pf.is_ycbcr_2p && pf.vk_format == VK_FORMAT_R8_UNORM && pf.plane1_vk_format == VK_FORMAT_R8G8_UNORM);
  assert(kido_vk_map_pixel_format(MTL_FMT_YCBCR10_420_2P, false, &pf));
  assert(pf.is_ycbcr_2p && pf.vk_format == VK_FORMAT_R16_UNORM && pf.plane1_vk_format == VK_FORMAT_R16G16_UNORM);

  /* Exact XR10 extended-range (-0.5, 0.0, 0.5, 1.2) round-trip matching Apple Metal bit layout */
  const uint16_t raw_bgra_in[4] = {
      (uint16_t)(639u << 6), /* B = +0.5 */
      (uint16_t)(384u << 6), /* G =  0.0 */
      (uint16_t)(129u << 6), /* R = -0.5 */
      (uint16_t)(996u << 6), /* A = +1.2 */
  };
  uint16_t f16_px[4] = {0};
  uint16_t raw_bgra_out[4] = {0};
  kido_vk_xr10_to_rgba16f(MTL_FMT_BGRA10_XR, (const uint8_t *)raw_bgra_in, f16_px, 1u);
  kido_vk_rgba16f_to_xr10(MTL_FMT_BGRA10_XR, f16_px, (uint8_t *)raw_bgra_out, 1u);
  assert(raw_bgra_out[0] == raw_bgra_in[0]);
  assert(raw_bgra_out[1] == raw_bgra_in[1]);
  assert(raw_bgra_out[2] == raw_bgra_in[2]);
  assert(raw_bgra_out[3] == raw_bgra_in[3]);

  /* BGR10_XR_sRGB: linear R=-0.5, G=0.0, B=+0.5 encodes to R=9, G=384, B=759 */
  const uint32_t bgr_srgb_in = (759u & 0x3FFu) | ((384u & 0x3FFu) << 10) | ((9u & 0x3FFu) << 20) | (0x3u << 30);
  uint32_t bgr_srgb_out = 0u;
  kido_vk_xr10_to_rgba16f(MTL_FMT_BGR10_XR_SRGB, (const uint8_t *)&bgr_srgb_in, f16_px, 1u);
  kido_vk_rgba16f_to_xr10(MTL_FMT_BGR10_XR_SRGB, f16_px, (uint8_t *)&bgr_srgb_out, 1u);
  assert((bgr_srgb_out & 0x3FFu) == 759u);
  assert(((bgr_srgb_out >> 10) & 0x3FFu) == 384u);
  assert(((bgr_srgb_out >> 20) & 0x3FFu) == 9u);

  /* Swizzle composition & identity check */
  VkComponentMapping bgra_one = {
      VK_COMPONENT_SWIZZLE_B, VK_COMPONENT_SWIZZLE_G, VK_COMPONENT_SWIZZLE_R, VK_COMPONENT_SWIZZLE_ONE};
  VkComponentMapping child = {
      VK_COMPONENT_SWIZZLE_A, VK_COMPONENT_SWIZZLE_R, VK_COMPONENT_SWIZZLE_G, VK_COMPONENT_SWIZZLE_ZERO};
  VkComponentMapping comp = kido_vk_compose_swizzle(bgra_one, child);
  assert(comp.r == VK_COMPONENT_SWIZZLE_ONE);
  assert(comp.g == VK_COMPONENT_SWIZZLE_B);
  assert(comp.b == VK_COMPONENT_SWIZZLE_G);
  assert(comp.a == VK_COMPONENT_SWIZZLE_ZERO);
  assert(!kido_vk_swizzle_is_identity(bgra_one));
  VkComponentMapping ident = {
      VK_COMPONENT_SWIZZLE_IDENTITY, VK_COMPONENT_SWIZZLE_G, VK_COMPONENT_SWIZZLE_B, VK_COMPONENT_SWIZZLE_IDENTITY};
  assert(kido_vk_swizzle_is_identity(ident));

  /* Depth/stencil resolve mode mapping */
  assert(kido_vk_map_depth_resolve_mode(1u, VK_RESOLVE_MODE_SAMPLE_ZERO_BIT | VK_RESOLVE_MODE_MIN_BIT) ==
         VK_RESOLVE_MODE_MIN_BIT);
  assert(kido_vk_map_depth_resolve_mode(2u, VK_RESOLVE_MODE_SAMPLE_ZERO_BIT) ==
         VK_RESOLVE_MODE_SAMPLE_ZERO_BIT);
  assert(kido_vk_map_stencil_resolve_mode(1u, VK_RESOLVE_MODE_MIN_BIT,
                                          VK_RESOLVE_MODE_SAMPLE_ZERO_BIT | VK_RESOLVE_MODE_MIN_BIT,
                                          true) == VK_RESOLVE_MODE_MIN_BIT);
}

static uint64_t create_lib_data_file(test_worker_t *tw, uint32_t cid, const char *path) {
  FILE *f = fopen(path, "rb");
  assert(f != NULL);
  assert(fseek(f, 0, SEEK_END) == 0);
  long sz = ftell(f);
  assert(sz > 0 && sz < 16 * 1024 * 1024);
  rewind(f);
  uint8_t *buf = malloc((size_t)sz);
  assert(buf != NULL);
  assert(fread(buf, 1u, (size_t)sz, f) == (size_t)sz);
  fclose(f);
  struct kmtl_resp_hdr r =
      rpc_ok(tw, KMTL_OP_CREATE_LIBRARY_DATA, cid, 0, 0, 0, buf, (uint32_t)sz, NULL, 0);
  free(buf);
  return r.handle;
}

typedef struct {
  test_worker_t *tw;
  uint32_t cid;
  uint64_t q;
  uint64_t lib;
  uint64_t fn_quad_vs;
  uint64_t fn_fb0_fs;
  uint64_t fn_fbdual_fs;
  uint64_t fn_lay_vs;
  uint64_t fn_lay_fs;
  uint64_t fn_clip_vs;
  uint64_t fn_white_fs;
  uint64_t fn_sample_fs;
  const char *tag;
} comp_suite_ctx_t;

static void comp_test_fbfetch(const comp_suite_ctx_t *ctx) {
  /* 1. Framebuffer Fetch [[color(0)]]: clear (0.2, 0.6, 0.8, 1.0) -> invert -> (0.8, 0.4, 0.2, 1.0) */
  {
    uint64_t rt = create_tex_2d(ctx->tw, ctx->cid, MTL_FMT_RGBA8_UNORM, 4u, 4u, 1u, 0x5u);
    struct kmtl_render_pipeline_desc rpd;
    memset(&rpd, 0, sizeof(rpd));
    rpd.vertex_fn_handle = ctx->fn_quad_vs;
    rpd.fragment_fn_handle = ctx->fn_fb0_fs;
    rpd.raster_sample_count = 1u;
    rpd.flags = KMTL_RPSO_FLAG_RASTER_ENABLED;
    rpd.color_attachments[0].pixel_format = MTL_FMT_RGBA8_UNORM;
    rpd.color_attachments[0].write_mask = 0xFu;
    uint64_t rpso = rpc_ok(ctx->tw, KMTL_OP_CREATE_RENDER_PIPELINE, ctx->cid, 0, 0, 0,
                           &rpd, sizeof(rpd), NULL, 0).handle;

    cmd_stream_t cs = {0};
    struct {
      struct kmtl_cmd_begin_render_pass rp;
      struct kmtl_rp_color_attach ca;
    } brp;
    memset(&brp, 0, sizeof(brp));
    brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
    brp.rp.hdr.size = sizeof(brp);
    brp.rp.color_count = 1u;
    brp.ca.tex_handle = rt;
    brp.ca.load_action = 2u; /* Clear */
    brp.ca.store_action = 1u; /* Store */
    brp.ca.clear_r = 0.2;
    brp.ca.clear_g = 0.6;
    brp.ca.clear_b = 0.8;
    brp.ca.clear_a = 1.0;
    cs_push(&cs, &brp, sizeof(brp));
    struct kmtl_cmd_set_state srp = {{KMTL_CMD_SET_RENDER_PIPELINE, 0, sizeof(srp)}, rpso};
    cs_push(&cs, &srp, sizeof(srp));
    struct kmtl_cmd_draw_primitives dr = {{KMTL_CMD_DRAW_PRIMITIVES, 0, sizeof(dr)}, 3u, 0, 0, 3, 1, 0};
    cs_push(&cs, &dr, sizeof(dr));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
    rpc_ok(ctx->tw, KMTL_OP_COMMIT_COMMAND_BUFFER, ctx->cid, ctx->q, KMTL_COMMIT_WAIT_COMPLETED, 0,
           cs.buf, (uint32_t)cs.len, NULL, 0);
    free(cs.buf);

    uint8_t px[4 * 4 * 4] = {0};
    struct kmtl_tex_region_req rr = {
        .width = 4u, .height = 4u, .depth = 1u, .bytes_per_row = 16u, .bytes_per_image = 64u, .data_len = 64u};
    rpc_ok(ctx->tw, KMTL_OP_TEXTURE_GET_BYTES, ctx->cid, rt, 0, 0, &rr, sizeof(rr), px, sizeof(px));
    assert(abs((int)px[0] - 204) <= 2 && abs((int)px[1] - 102) <= 2 &&
           abs((int)px[2] - 51) <= 2 && px[3] == 255);
    printf("  [Compositor %s] fbfetch [[color(0)]] PASS (%u,%u,%u,%u)\n", ctx->tag, px[0], px[1], px[2], px[3]);
  }

  /* 2. Multi-RT Framebuffer Fetch [[color(0)]], [[color(1)]] */
  {
    uint64_t rt0 = create_tex_2d(ctx->tw, ctx->cid, MTL_FMT_RGBA8_UNORM, 4u, 4u, 1u, 0x5u);
    uint64_t rt1 = create_tex_2d(ctx->tw, ctx->cid, MTL_FMT_RGBA8_UNORM, 4u, 4u, 1u, 0x5u);
    struct kmtl_render_pipeline_desc rpd;
    memset(&rpd, 0, sizeof(rpd));
    rpd.vertex_fn_handle = ctx->fn_quad_vs;
    rpd.fragment_fn_handle = ctx->fn_fbdual_fs;
    rpd.raster_sample_count = 1u;
    rpd.flags = KMTL_RPSO_FLAG_RASTER_ENABLED;
    rpd.color_attachments[0].pixel_format = MTL_FMT_RGBA8_UNORM;
    rpd.color_attachments[0].write_mask = 0xFu;
    rpd.color_attachments[1].pixel_format = MTL_FMT_RGBA8_UNORM;
    rpd.color_attachments[1].write_mask = 0xFu;
    uint64_t rpso = rpc_ok(ctx->tw, KMTL_OP_CREATE_RENDER_PIPELINE, ctx->cid, 0, 0, 0,
                           &rpd, sizeof(rpd), NULL, 0).handle;

    cmd_stream_t cs = {0};
    struct {
      struct kmtl_cmd_begin_render_pass rp;
      struct kmtl_rp_color_attach ca[2];
    } brp;
    memset(&brp, 0, sizeof(brp));
    brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
    brp.rp.hdr.size = sizeof(brp);
    brp.rp.color_count = 2u;
    brp.ca[0].tex_handle = rt0;
    brp.ca[0].load_action = 2u;
    brp.ca[0].store_action = 1u;
    brp.ca[0].clear_r = 1.0;
    brp.ca[0].clear_a = 1.0;
    brp.ca[1].tex_handle = rt1;
    brp.ca[1].load_action = 2u;
    brp.ca[1].store_action = 1u;
    brp.ca[1].clear_g = 1.0;
    brp.ca[1].clear_a = 1.0;
    cs_push(&cs, &brp, sizeof(brp));
    struct kmtl_cmd_set_state srp = {{KMTL_CMD_SET_RENDER_PIPELINE, 0, sizeof(srp)}, rpso};
    cs_push(&cs, &srp, sizeof(srp));
    struct kmtl_cmd_draw_primitives dr = {{KMTL_CMD_DRAW_PRIMITIVES, 0, sizeof(dr)}, 3u, 0, 0, 3, 1, 0};
    cs_push(&cs, &dr, sizeof(dr));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
    rpc_ok(ctx->tw, KMTL_OP_COMMIT_COMMAND_BUFFER, ctx->cid, ctx->q, KMTL_COMMIT_WAIT_COMPLETED, 0,
           cs.buf, (uint32_t)cs.len, NULL, 0);
    free(cs.buf);

    uint8_t p0[64] = {0}, p1[64] = {0};
    struct kmtl_tex_region_req rr = {
        .width = 4u, .height = 4u, .depth = 1u, .bytes_per_row = 16u, .bytes_per_image = 64u, .data_len = 64u};
    rpc_ok(ctx->tw, KMTL_OP_TEXTURE_GET_BYTES, ctx->cid, rt0, 0, 0, &rr, sizeof(rr), p0, sizeof(p0));
    rpc_ok(ctx->tw, KMTL_OP_TEXTURE_GET_BYTES, ctx->cid, rt1, 0, 0, &rr, sizeof(rr), p1, sizeof(p1));
    assert(abs((int)p0[0] - 128) <= 2 && abs((int)p0[1] - 128) <= 2 && p0[2] <= 2 && p0[3] == 255);
    assert(abs((int)p1[0] - 191) <= 2 && abs((int)p1[1] - 64) <= 2 && p1[2] <= 2 && p1[3] == 255);
    printf("  [Compositor %s] multi-RT fbfetch [[color(0,1)]] PASS\n", ctx->tag);
  }
}

static void comp_test_layered_and_clip(const comp_suite_ctx_t *ctx) {
  /* 3. Layered Rendering [[render_target_array_index]] into 2-layer 2DArray texture */
  struct kmtl_texture_desc td;
  memset(&td, 0, sizeof(td));
  td.texture_type = 3u; /* 2DArray */
  td.pixel_format = MTL_FMT_RGBA8_UNORM;
  td.width = 4u;
  td.height = 4u;
  td.depth = 1u;
  td.mipmap_level_count = 1u;
  td.sample_count = 1u;
  td.array_length = 2u;
  td.usage = 0x5u;
  uint64_t arr_rt = rpc_ok(ctx->tw, KMTL_OP_CREATE_TEXTURE, ctx->cid, 0, 0, 0, &td, sizeof(td), NULL, 0).handle;

  struct kmtl_render_pipeline_desc rpd;
  memset(&rpd, 0, sizeof(rpd));
  rpd.vertex_fn_handle = ctx->fn_lay_vs;
  rpd.fragment_fn_handle = ctx->fn_lay_fs;
  rpd.raster_sample_count = 1u;
  rpd.flags = KMTL_RPSO_FLAG_RASTER_ENABLED;
  rpd.color_attachments[0].pixel_format = MTL_FMT_RGBA8_UNORM;
  rpd.color_attachments[0].write_mask = 0xFu;
  struct kmtl_resp_hdr lay_r =
      rpc_call(ctx->tw, KMTL_OP_CREATE_RENDER_PIPELINE, ctx->cid, 0, 0, 0, &rpd, sizeof(rpd), NULL, 0);
  if (lay_r.status == KMTL_OK) {
    cmd_stream_t cs = {0};
    struct {
      struct kmtl_cmd_begin_render_pass rp;
      struct kmtl_rp_color_attach ca;
    } brp;
    memset(&brp, 0, sizeof(brp));
    brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
    brp.rp.hdr.size = sizeof(brp);
    brp.rp.color_count = 1u;
    brp.rp.rt_array_length = 2u;
    brp.ca.tex_handle = arr_rt;
    brp.ca.load_action = 2u;
    brp.ca.store_action = 1u;
    cs_push(&cs, &brp, sizeof(brp));
    struct kmtl_cmd_set_state srp = {{KMTL_CMD_SET_RENDER_PIPELINE, 0, sizeof(srp)}, lay_r.handle};
    cs_push(&cs, &srp, sizeof(srp));
    struct kmtl_cmd_draw_primitives dr = {{KMTL_CMD_DRAW_PRIMITIVES, 0, sizeof(dr)}, 3u, 0, 0, 3, 2, 0};
    cs_push(&cs, &dr, sizeof(dr));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
    rpc_ok(ctx->tw, KMTL_OP_COMMIT_COMMAND_BUFFER, ctx->cid, ctx->q, KMTL_COMMIT_WAIT_COMPLETED, 0,
           cs.buf, (uint32_t)cs.len, NULL, 0);
    free(cs.buf);

    uint8_t l0[64] = {0}, l1[64] = {0};
    struct kmtl_tex_region_req rr0 = {
        .width = 4u, .height = 4u, .depth = 1u, .slice = 0u, .bytes_per_row = 16u, .bytes_per_image = 64u, .data_len = 64u};
    struct kmtl_tex_region_req rr1 = rr0;
    rr1.slice = 1u;
    rpc_ok(ctx->tw, KMTL_OP_TEXTURE_GET_BYTES, ctx->cid, arr_rt, 0, 0, &rr0, sizeof(rr0), l0, sizeof(l0));
    rpc_ok(ctx->tw, KMTL_OP_TEXTURE_GET_BYTES, ctx->cid, arr_rt, 0, 0, &rr1, sizeof(rr1), l1, sizeof(l1));
    assert(l0[0] == 255 && l0[1] == 0 && l0[2] == 0 && l0[3] == 255);
    assert(l1[0] == 0 && l1[1] == 255 && l1[2] == 0 && l1[3] == 255);
    printf("  [Compositor %s] layered [[render_target_array_index]] PASS (layer0=red, layer1=green)\n", ctx->tag);
  } else {
    printf("  [Compositor %s] layered SKIP (shaderOutputLayer unsupported, fail-closed status=%d)\n",
           ctx->tag, lay_r.status);
  }

  /* 4. [[clip_distance]] half-plane clip */
  uint64_t crt = create_tex_2d(ctx->tw, ctx->cid, MTL_FMT_RGBA8_UNORM, 8u, 4u, 1u, 0x5u);
  memset(&rpd, 0, sizeof(rpd));
  rpd.vertex_fn_handle = ctx->fn_clip_vs;
  rpd.fragment_fn_handle = ctx->fn_white_fs;
  rpd.raster_sample_count = 1u;
  rpd.flags = KMTL_RPSO_FLAG_RASTER_ENABLED;
  rpd.color_attachments[0].pixel_format = MTL_FMT_RGBA8_UNORM;
  rpd.color_attachments[0].write_mask = 0xFu;
  struct kmtl_resp_hdr clip_r =
      rpc_call(ctx->tw, KMTL_OP_CREATE_RENDER_PIPELINE, ctx->cid, 0, 0, 0, &rpd, sizeof(rpd), NULL, 0);
  if (clip_r.status == KMTL_OK) {
    cmd_stream_t cs = {0};
    struct {
      struct kmtl_cmd_begin_render_pass rp;
      struct kmtl_rp_color_attach ca;
    } brp;
    memset(&brp, 0, sizeof(brp));
    brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
    brp.rp.hdr.size = sizeof(brp);
    brp.rp.color_count = 1u;
    brp.ca.tex_handle = crt;
    brp.ca.load_action = 2u;
    brp.ca.store_action = 1u;
    brp.ca.clear_b = 1.0;
    brp.ca.clear_a = 1.0;
    cs_push(&cs, &brp, sizeof(brp));
    struct kmtl_cmd_set_state srp = {{KMTL_CMD_SET_RENDER_PIPELINE, 0, sizeof(srp)}, clip_r.handle};
    cs_push(&cs, &srp, sizeof(srp));
    struct kmtl_cmd_draw_primitives dr = {{KMTL_CMD_DRAW_PRIMITIVES, 0, sizeof(dr)}, 3u, 0, 0, 3, 1, 0};
    cs_push(&cs, &dr, sizeof(dr));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
    rpc_ok(ctx->tw, KMTL_OP_COMMIT_COMMAND_BUFFER, ctx->cid, ctx->q, KMTL_COMMIT_WAIT_COMPLETED, 0,
           cs.buf, (uint32_t)cs.len, NULL, 0);
    free(cs.buf);

    uint8_t cpx[8 * 4 * 4] = {0};
    struct kmtl_tex_region_req crr = {
        .width = 8u, .height = 4u, .depth = 1u, .bytes_per_row = 32u, .bytes_per_image = 128u, .data_len = 128u};
    rpc_ok(ctx->tw, KMTL_OP_TEXTURE_GET_BYTES, ctx->cid, crt, 0, 0, &crr, sizeof(crr), cpx, sizeof(cpx));
    assert(cpx[1 * 4 + 0] == 0 && cpx[1 * 4 + 1] == 0 && cpx[1 * 4 + 2] == 255);
    assert(cpx[6 * 4 + 0] == 255 && cpx[6 * 4 + 1] == 255 && cpx[6 * 4 + 2] == 255);
    printf("  [Compositor %s] [[clip_distance]] half-plane clip PASS\n", ctx->tag);
  } else {
    printf("  [Compositor %s] [[clip_distance]] SKIP (unsupported, fail-closed status=%d)\n",
           ctx->tag, clip_r.status);
  }
}

static void comp_sample_tex_to_f32(const comp_suite_ctx_t *ctx,
                                   uint64_t f32_rt,
                                   uint64_t srpso,
                                   uint64_t samp,
                                   uint64_t src_tex,
                                   float out_px[64]) {
  cmd_stream_t cs = {0};
  struct {
    struct kmtl_cmd_begin_render_pass rp;
    struct kmtl_rp_color_attach ca;
  } brp;
  memset(&brp, 0, sizeof(brp));
  brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
  brp.rp.hdr.size = sizeof(brp);
  brp.rp.color_count = 1u;
  brp.ca.tex_handle = f32_rt;
  brp.ca.load_action = 2u;
  brp.ca.store_action = 1u;
  cs_push(&cs, &brp, sizeof(brp));
  struct kmtl_cmd_set_state srp = {{KMTL_CMD_SET_RENDER_PIPELINE, 0, sizeof(srp)}, srpso};
  cs_push(&cs, &srp, sizeof(srp));
  struct kmtl_cmd_set_texture st = {{KMTL_CMD_SET_FRAGMENT_TEXTURE, 0, sizeof(st)}, 0, 0, src_tex};
  cs_push(&cs, &st, sizeof(st));
  struct kmtl_cmd_set_sampler ss = {{KMTL_CMD_SET_FRAGMENT_SAMPLER, 0, sizeof(ss)}, 0, 0, samp, 0.0f, 1000.0f};
  cs_push(&cs, &ss, sizeof(ss));
  struct kmtl_cmd_draw_primitives dr = {{KMTL_CMD_DRAW_PRIMITIVES, 0, sizeof(dr)}, 3u, 0, 0, 3, 1, 0};
  cs_push(&cs, &dr, sizeof(dr));
  cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
  rpc_ok(ctx->tw, KMTL_OP_COMMIT_COMMAND_BUFFER, ctx->cid, ctx->q, KMTL_COMMIT_WAIT_COMPLETED, 0,
         cs.buf, (uint32_t)cs.len, NULL, 0);
  free(cs.buf);

  struct kmtl_tex_region_req frr = {
      .width = 4u, .height = 4u, .depth = 1u, .bytes_per_row = 64u, .bytes_per_image = 256u, .data_len = 256u};
  rpc_ok(ctx->tw, KMTL_OP_TEXTURE_GET_BYTES, ctx->cid, f32_rt, 0, 0, &frr, sizeof(frr), out_px, 256u);
}

static void comp_test_xr10_swizzle_and_ycbcr(const comp_suite_ctx_t *ctx) {
  uint64_t f32_rt = create_tex_2d(ctx->tw, ctx->cid, MTL_FMT_RGBA32_FLOAT, 4u, 4u, 1u, 0x5u);
  struct kmtl_sampler_desc sd;
  memset(&sd, 0, sizeof(sd));
  sd.max_anisotropy = 1u;
  sd.normalized_coordinates = 1u;
  sd.lod_max_clamp = 1000.0f;
  uint64_t samp = rpc_ok(ctx->tw, KMTL_OP_CREATE_SAMPLER, ctx->cid, 0, 0, 0, &sd, sizeof(sd), NULL, 0).handle;

  struct kmtl_render_pipeline_desc rpd;
  memset(&rpd, 0, sizeof(rpd));
  rpd.vertex_fn_handle = ctx->fn_quad_vs;
  rpd.fragment_fn_handle = ctx->fn_sample_fs;
  rpd.raster_sample_count = 1u;
  rpd.flags = KMTL_RPSO_FLAG_RASTER_ENABLED;
  rpd.color_attachments[0].pixel_format = MTL_FMT_RGBA32_FLOAT;
  rpd.color_attachments[0].write_mask = 0xFu;
  uint64_t srpso = rpc_ok(ctx->tw, KMTL_OP_CREATE_RENDER_PIPELINE, ctx->cid, 0, 0, 0,
                          &rpd, sizeof(rpd), NULL, 0).handle;

  /* 5. XR10 extended-range GPU round-trip + sampling into RGBA32F */
  uint64_t xr_tex = create_tex_2d(ctx->tw, ctx->cid, MTL_FMT_BGRA10_XR, 4u, 4u, 1u, 0x5u);
  uint16_t xr_in[4 * 4 * 4];
  for (uint32_t i = 0u; i < 16u; i++) {
    xr_in[i * 4u + 0u] = (uint16_t)(639u << 6); /* B = +0.5 */
    xr_in[i * 4u + 1u] = (uint16_t)(384u << 6); /* G =  0.0 */
    xr_in[i * 4u + 2u] = (uint16_t)(129u << 6); /* R = -0.5 */
    xr_in[i * 4u + 3u] = (uint16_t)(996u << 6); /* A = +1.2 */
  }
  struct {
    struct kmtl_tex_region_req rr;
    uint16_t data[4 * 4 * 4];
  } up;
  memset(&up, 0, sizeof(up));
  up.rr.width = 4u;
  up.rr.height = 4u;
  up.rr.depth = 1u;
  up.rr.bytes_per_row = 32u;
  up.rr.bytes_per_image = 128u;
  up.rr.data_len = sizeof(up.data);
  memcpy(up.data, xr_in, sizeof(up.data));
  rpc_ok(ctx->tw, KMTL_OP_TEXTURE_REPLACE_REGION, ctx->cid, xr_tex, 0, 0, &up, sizeof(up), NULL, 0);

  uint16_t xr_back[4 * 4 * 4] = {0};
  rpc_ok(ctx->tw, KMTL_OP_TEXTURE_GET_BYTES, ctx->cid, xr_tex, 0, 0, &up.rr, sizeof(up.rr), xr_back, sizeof(xr_back));
  assert(memcmp(xr_back, xr_in, sizeof(xr_in)) == 0);

  float fpx[4 * 4 * 4] = {0};
  comp_sample_tex_to_f32(ctx, f32_rt, srpso, samp, xr_tex, fpx);
  assert(fabsf(fpx[0] - (-0.5f)) < 0.005f && fabsf(fpx[1] - 0.0f) < 0.005f &&
         fabsf(fpx[2] - 0.5f) < 0.005f && fabsf(fpx[3] - 1.2f) < 0.005f);
  printf("  [Compositor %s] XR10 (-0.5, 0.0, 0.5, 1.2) GPU round-trip PASS (%.3f,%.3f,%.3f,%.3f)\n",
         ctx->tag, fpx[0], fpx[1], fpx[2], fpx[3]);

  /* 6. Swizzle View (RGBA -> BGRA, .one alpha) + swizzled view as RT attachment */
  uint64_t base_tex = create_tex_2d(ctx->tw, ctx->cid, MTL_FMT_RGBA8_UNORM, 4u, 4u, 1u, 0x15u);
  struct {
    struct kmtl_tex_region_req rr;
    uint8_t data[64];
  } sup;
  memset(&sup, 0, sizeof(sup));
  sup.rr.width = 4u;
  sup.rr.height = 4u;
  sup.rr.depth = 1u;
  sup.rr.bytes_per_row = 16u;
  sup.rr.bytes_per_image = 64u;
  sup.rr.data_len = 64u;
  for (uint32_t i = 0u; i < 16u; i++) {
    sup.data[i * 4u + 0u] = 51u;  /* R = 0.2 */
    sup.data[i * 4u + 1u] = 102u; /* G = 0.4 */
    sup.data[i * 4u + 2u] = 204u; /* B = 0.8 */
    sup.data[i * 4u + 3u] = 25u;  /* A = 0.1 */
  }
  rpc_ok(ctx->tw, KMTL_OP_TEXTURE_REPLACE_REGION, ctx->cid, base_tex, 0, 0, &sup, sizeof(sup), NULL, 0);

  struct kmtl_texture_desc vtd;
  memset(&vtd, 0, sizeof(vtd));
  vtd.texture_type = 2u;
  vtd.pixel_format = MTL_FMT_RGBA8_UNORM;
  vtd.parent_handle = base_tex;
  vtd.base_level = 0u;
  vtd.level_count = 1u;
  vtd.base_slice = 0u;
  vtd.slice_count = 1u;
  vtd.swizzle[0] = 4u; /* B */
  vtd.swizzle[1] = 3u; /* G */
  vtd.swizzle[2] = 2u; /* R */
  vtd.swizzle[3] = 1u; /* ONE */
  vtd.flags = KMTL_TEX_DESC_FLAG_VIEW | KMTL_TEX_DESC_FLAG_SWIZZLE;
  uint64_t sw_view = rpc_ok(ctx->tw, KMTL_OP_CREATE_TEXTURE, ctx->cid, 0, 0, 0, &vtd, sizeof(vtd), NULL, 0).handle;

  comp_sample_tex_to_f32(ctx, f32_rt, srpso, samp, sw_view, fpx);
  assert(fabsf(fpx[0] - 0.8f) < 0.01f && fabsf(fpx[1] - 0.4f) < 0.01f &&
         fabsf(fpx[2] - 0.2f) < 0.01f && fabsf(fpx[3] - 1.0f) < 0.01f);

  cmd_stream_t cs = {0};
  struct {
    struct kmtl_cmd_begin_render_pass rp;
    struct kmtl_rp_color_attach ca;
  } brp;
  memset(&brp, 0, sizeof(brp));
  brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
  brp.rp.hdr.size = sizeof(brp);
  brp.rp.color_count = 1u;
  brp.ca.tex_handle = sw_view;
  brp.ca.load_action = 2u;
  brp.ca.store_action = 1u;
  brp.ca.clear_g = 1.0;
  brp.ca.clear_a = 1.0;
  cs_push(&cs, &brp, sizeof(brp));
  cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
  rpc_ok(ctx->tw, KMTL_OP_COMMIT_COMMAND_BUFFER, ctx->cid, ctx->q, KMTL_COMMIT_WAIT_COMPLETED, 0,
         cs.buf, (uint32_t)cs.len, NULL, 0);
  free(cs.buf);
  printf("  [Compositor %s] MTLTextureSwizzleChannels (BGRA+.one + RT identity view) PASS\n", ctx->tag);

  /* 7. 2-Plane YCbCr NV12 per-plane upload, readback, and GPU plane-view sampling */
  uint64_t nv12 = create_tex_2d(ctx->tw, ctx->cid, MTL_FMT_YCBCR8_420_2P, 8u, 8u, 1u, 0x1u);
  struct {
    struct kmtl_tex_region_req rr;
    uint8_t data[64];
  } y_up;
  memset(&y_up, 0, sizeof(y_up));
  y_up.rr.width = 8u;
  y_up.rr.height = 8u;
  y_up.rr.depth = 1u;
  y_up.rr.slice = 0u;
  y_up.rr.bytes_per_row = 8u;
  y_up.rr.bytes_per_image = 64u;
  y_up.rr.data_len = 64u;
  memset(y_up.data, 180u, sizeof(y_up.data));
  rpc_ok(ctx->tw, KMTL_OP_TEXTURE_REPLACE_REGION, ctx->cid, nv12, 0, 0, &y_up, sizeof(y_up), NULL, 0);

  struct {
    struct kmtl_tex_region_req rr;
    uint8_t data[32];
  } uv_up;
  memset(&uv_up, 0, sizeof(uv_up));
  uv_up.rr.width = 4u;
  uv_up.rr.height = 4u;
  uv_up.rr.depth = 1u;
  uv_up.rr.slice = 1u;
  uv_up.rr.bytes_per_row = 8u;
  uv_up.rr.bytes_per_image = 32u;
  uv_up.rr.data_len = 32u;
  for (uint32_t i = 0u; i < 16u; i++) {
    uv_up.data[i * 2u + 0u] = 90u;
    uv_up.data[i * 2u + 1u] = 210u;
  }
  rpc_ok(ctx->tw, KMTL_OP_TEXTURE_REPLACE_REGION, ctx->cid, nv12, 0, 0, &uv_up, sizeof(uv_up), NULL, 0);

  uint8_t uv_back[32] = {0};
  rpc_ok(ctx->tw, KMTL_OP_TEXTURE_GET_BYTES, ctx->cid, nv12, 0, 0, &uv_up.rr, sizeof(uv_up.rr), uv_back, sizeof(uv_back));
  assert(memcmp(uv_back, uv_up.data, sizeof(uv_back)) == 0);

  struct kmtl_texture_desc p1v;
  memset(&p1v, 0, sizeof(p1v));
  p1v.texture_type = 2u;
  p1v.pixel_format = MTL_FMT_RG8_UNORM;
  p1v.parent_handle = nv12;
  p1v.base_level = 0u;
  p1v.level_count = 1u;
  p1v.base_slice = 1u;
  p1v.slice_count = 1u;
  p1v.flags = KMTL_TEX_DESC_FLAG_VIEW;
  uint64_t uv_view = rpc_ok(ctx->tw, KMTL_OP_CREATE_TEXTURE, ctx->cid, 0, 0, 0, &p1v, sizeof(p1v), NULL, 0).handle;

  comp_sample_tex_to_f32(ctx, f32_rt, srpso, samp, uv_view, fpx);
  assert(fabsf(fpx[0] - (90.0f / 255.0f)) < 0.01f && fabsf(fpx[1] - (210.0f / 255.0f)) < 0.01f);
  printf("  [Compositor %s] 2-plane YCbCr NV12 plane views PASS\n", ctx->tag);
}

static void comp_test_occlusion_stencil_and_msaa(const comp_suite_ctx_t *ctx) {
  struct kmtl_cmd_draw_primitives dr = {{KMTL_CMD_DRAW_PRIMITIVES, 0, sizeof(dr)}, 3u, 0, 0, 3, 1, 0};

  /* 8. Occlusion Query (KMTL_CMD_SET_VISIBILITY_RESULT_MODE) */
  {
    struct kmtl_resp_hdr vbuf = rpc_ok(ctx->tw, KMTL_OP_CREATE_BUFFER, ctx->cid, 0, 256u, 0, NULL, 0, NULL, 0);
    uint64_t *vis = (uint64_t *)(ctx->tw->shm + vbuf.arg0);
    vis[0] = 0xDEADBEEFULL;
    vis[1] = 0xDEADBEEFULL;

    uint64_t ort = create_tex_2d(ctx->tw, ctx->cid, MTL_FMT_RGBA8_UNORM, 4u, 4u, 1u, 0x5u);
    uint64_t odt = create_tex_2d(ctx->tw, ctx->cid, MTL_FMT_DEPTH32_FLOAT, 4u, 4u, 1u, 0x4u);
    struct kmtl_depth_stencil_desc dsd;
    memset(&dsd, 0, sizeof(dsd));
    dsd.depth_compare_function = 1u; /* Less */
    dsd.depth_write_enabled = 0u;
    uint64_t dss = rpc_ok(ctx->tw, KMTL_OP_CREATE_DEPTH_STENCIL, ctx->cid, 0, 0, 0,
                          &dsd, sizeof(dsd), NULL, 0).handle;

    struct kmtl_render_pipeline_desc rpd;
    memset(&rpd, 0, sizeof(rpd));
    rpd.vertex_fn_handle = ctx->fn_quad_vs;
    rpd.fragment_fn_handle = ctx->fn_white_fs;
    rpd.raster_sample_count = 1u;
    rpd.depth_pixel_format = MTL_FMT_DEPTH32_FLOAT;
    rpd.flags = KMTL_RPSO_FLAG_RASTER_ENABLED;
    rpd.color_attachments[0].pixel_format = MTL_FMT_RGBA8_UNORM;
    rpd.color_attachments[0].write_mask = 0xFu;
    uint64_t orpso = rpc_ok(ctx->tw, KMTL_OP_CREATE_RENDER_PIPELINE, ctx->cid, 0, 0, 0,
                            &rpd, sizeof(rpd), NULL, 0).handle;

    cmd_stream_t ocs = {0};
    struct {
      struct kmtl_cmd_begin_render_pass rp;
      struct kmtl_rp_color_attach ca;
    } obrp;
    memset(&obrp, 0, sizeof(obrp));
    obrp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
    obrp.rp.hdr.size = sizeof(obrp);
    obrp.rp.color_count = 1u;
    obrp.rp.depth.tex_handle = odt;
    obrp.rp.depth.load_action = 2u;
    obrp.rp.depth.store_action = 0u;
    obrp.rp.depth.clear_depth = 1.0;
    obrp.ca.tex_handle = ort;
    obrp.ca.load_action = 2u;
    obrp.ca.store_action = 1u;
    cs_push(&ocs, &obrp, sizeof(obrp));
    struct kmtl_cmd_set_state osrp = {{KMTL_CMD_SET_RENDER_PIPELINE, 0, sizeof(osrp)}, orpso};
    cs_push(&ocs, &osrp, sizeof(osrp));
    struct kmtl_cmd_set_state odss = {{KMTL_CMD_SET_DEPTH_STENCIL_STATE, 0, sizeof(odss)}, dss};
    cs_push(&ocs, &odss, sizeof(odss));
    struct kmtl_cmd_set_visibility_mode vm1 = {
        {KMTL_CMD_SET_VISIBILITY_RESULT_MODE, 0, sizeof(vm1)}, KMTL_VISIBILITY_MODE_COUNTING, 0u, vbuf.handle, 0u};
    cs_push(&ocs, &vm1, sizeof(vm1));
    cs_push(&ocs, &dr, sizeof(dr));
    struct kmtl_cmd_set_visibility_mode vm_off = {
        {KMTL_CMD_SET_VISIBILITY_RESULT_MODE, 0, sizeof(vm_off)}, KMTL_VISIBILITY_MODE_DISABLED, 0u, 0u, 0u};
    cs_push(&ocs, &vm_off, sizeof(vm_off));
    cs_hdr(&ocs, KMTL_CMD_END_ENCODER, 0);

    obrp.rp.depth.clear_depth = 0.0;
    cs_push(&ocs, &obrp, sizeof(obrp));
    cs_push(&ocs, &osrp, sizeof(osrp));
    cs_push(&ocs, &odss, sizeof(odss));
    struct kmtl_cmd_set_visibility_mode vm2 = {
        {KMTL_CMD_SET_VISIBILITY_RESULT_MODE, 0, sizeof(vm2)}, KMTL_VISIBILITY_MODE_BOOLEAN, 0u, vbuf.handle, 8u};
    cs_push(&ocs, &vm2, sizeof(vm2));
    cs_push(&ocs, &dr, sizeof(dr));
    cs_push(&ocs, &vm_off, sizeof(vm_off));
    cs_hdr(&ocs, KMTL_CMD_END_ENCODER, 0);

    rpc_ok(ctx->tw, KMTL_OP_COMMIT_COMMAND_BUFFER, ctx->cid, ctx->q, KMTL_COMMIT_WAIT_COMPLETED, 0,
           ocs.buf, (uint32_t)ocs.len, NULL, 0);
    free(ocs.buf);
    assert(vis[0] == 16ULL && vis[1] == 0ULL);
    printf("  [Compositor %s] occlusion queries PASS (visible=%llu, occluded=%llu)\n",
           ctx->tag, (unsigned long long)vis[0], (unsigned long long)vis[1]);
  }

  /* 9. Fragment [[stencil]] export (capability-gated) */
  {
    struct kmtl_resp_hdr st_fn = create_fn_raw(ctx->tw, ctx->cid, ctx->lib, "stencil_export_fs");
    if (st_fn.status == KMTL_OK) {
      uint64_t srt = create_tex_2d(ctx->tw, ctx->cid, MTL_FMT_RGBA8_UNORM, 4u, 4u, 1u, 0x5u);
      uint64_t sds = create_tex_2d(ctx->tw, ctx->cid, MTL_FMT_DEPTH32_STENCIL8, 4u, 4u, 1u, 0x5u);
      struct kmtl_depth_stencil_desc sdsd;
      memset(&sdsd, 0, sizeof(sdsd));
      sdsd.depth_compare_function = 7u; /* Always */
      sdsd.has_front_stencil = 1u;
      sdsd.front_stencil.stencil_compare_function = 7u;
      sdsd.front_stencil.stencil_failure_operation = 2u;
      sdsd.front_stencil.depth_failure_operation = 2u;
      sdsd.front_stencil.depth_stencil_pass_operation = 2u; /* Replace with exported stencil */
      sdsd.front_stencil.read_mask = 0xFFu;
      sdsd.front_stencil.write_mask = 0xFFu;
      sdsd.has_back_stencil = 1u;
      sdsd.back_stencil = sdsd.front_stencil;
      uint64_t sdss = rpc_ok(ctx->tw, KMTL_OP_CREATE_DEPTH_STENCIL, ctx->cid, 0, 0, 0,
                             &sdsd, sizeof(sdsd), NULL, 0).handle;

      struct kmtl_render_pipeline_desc rpd;
      memset(&rpd, 0, sizeof(rpd));
      rpd.vertex_fn_handle = ctx->fn_quad_vs;
      rpd.fragment_fn_handle = st_fn.handle;
      rpd.raster_sample_count = 1u;
      rpd.depth_pixel_format = MTL_FMT_DEPTH32_STENCIL8;
      rpd.stencil_pixel_format = MTL_FMT_DEPTH32_STENCIL8;
      rpd.flags = KMTL_RPSO_FLAG_RASTER_ENABLED;
      rpd.color_attachments[0].pixel_format = MTL_FMT_RGBA8_UNORM;
      rpd.color_attachments[0].write_mask = 0xFu;
      struct kmtl_resp_hdr sp_r =
          rpc_call(ctx->tw, KMTL_OP_CREATE_RENDER_PIPELINE, ctx->cid, 0, 0, 0, &rpd, sizeof(rpd), NULL, 0);
      if (sp_r.status == KMTL_OK) {
        cmd_stream_t scs = {0};
        struct {
          struct kmtl_cmd_begin_render_pass rp;
          struct kmtl_rp_color_attach ca;
        } sbrp;
        memset(&sbrp, 0, sizeof(sbrp));
        sbrp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
        sbrp.rp.hdr.size = sizeof(sbrp);
        sbrp.rp.color_count = 1u;
        sbrp.rp.depth.tex_handle = sds;
        sbrp.rp.depth.load_action = 2u;
        sbrp.rp.depth.store_action = 1u;
        sbrp.rp.depth.clear_depth = 1.0;
        sbrp.rp.stencil.tex_handle = sds;
        sbrp.rp.stencil.load_action = 2u;
        sbrp.rp.stencil.store_action = 1u;
        sbrp.rp.stencil.clear_stencil = 0u;
        sbrp.ca.tex_handle = srt;
        sbrp.ca.load_action = 2u;
        sbrp.ca.store_action = 1u;
        cs_push(&scs, &sbrp, sizeof(sbrp));
        struct kmtl_cmd_set_state ssrp = {{KMTL_CMD_SET_RENDER_PIPELINE, 0, sizeof(ssrp)}, sp_r.handle};
        cs_push(&scs, &ssrp, sizeof(ssrp));
        struct kmtl_cmd_set_state ssdss = {{KMTL_CMD_SET_DEPTH_STENCIL_STATE, 0, sizeof(ssdss)}, sdss};
        cs_push(&scs, &ssdss, sizeof(ssdss));
        cs_push(&scs, &dr, sizeof(dr));
        cs_hdr(&scs, KMTL_CMD_END_ENCODER, 0);
        rpc_ok(ctx->tw, KMTL_OP_COMMIT_COMMAND_BUFFER, ctx->cid, ctx->q, KMTL_COMMIT_WAIT_COMPLETED, 0,
               scs.buf, (uint32_t)scs.len, NULL, 0);
        free(scs.buf);

        uint8_t st_out[16] = {0};
        struct kmtl_tex_region_req srr = {
            .width = 4u, .height = 4u, .depth = 1u, .bytes_per_row = 4u, .bytes_per_image = 16u, .data_len = 16u, .flags = 2u};
        rpc_ok(ctx->tw, KMTL_OP_TEXTURE_GET_BYTES, ctx->cid, sds, 0, 0, &srr, sizeof(srr), st_out, sizeof(st_out));
        assert(st_out[0] == 13u && st_out[3] == 77u);
        printf("  [Compositor %s] fragment [[stencil]] export PASS (left=%u, right=%u)\n",
               ctx->tag, st_out[0], st_out[3]);
      }
    } else {
      printf("  [Compositor %s] fragment [[stencil]] SKIP (VK_EXT_shader_stencil_export unavailable, fail-closed)\n",
             ctx->tag);
    }
  }

  /* 10. MSAA 4x [[sample_id]] + Depth/Stencil Resolve */
  {
    struct kmtl_resp_hdr sid_fn = create_fn_raw(ctx->tw, ctx->cid, ctx->lib, "sample_id_fs");
    if (sid_fn.status == KMTL_OK) {
      struct kmtl_texture_desc mtd;
      memset(&mtd, 0, sizeof(mtd));
      mtd.texture_type = 4u; /* 2DMultisample */
      mtd.pixel_format = MTL_FMT_RGBA8_UNORM;
      mtd.width = 4u;
      mtd.height = 4u;
      mtd.depth = 1u;
      mtd.mipmap_level_count = 1u;
      mtd.sample_count = 4u;
      mtd.array_length = 1u;
      mtd.storage_mode = KMTL_STORAGE_MODE_PRIVATE;
      mtd.usage = 0x4u;
      struct kmtl_resp_hdr ms_r =
          rpc_call(ctx->tw, KMTL_OP_CREATE_TEXTURE, ctx->cid, 0, 0, 0, &mtd, sizeof(mtd), NULL, 0);
      if (ms_r.status == KMTL_OK) {
        uint64_t res_c = create_tex_2d(ctx->tw, ctx->cid, MTL_FMT_RGBA8_UNORM, 4u, 4u, 1u, 0x5u);
        mtd.pixel_format = MTL_FMT_DEPTH32_FLOAT;
        uint64_t ms_d = rpc_ok(ctx->tw, KMTL_OP_CREATE_TEXTURE, ctx->cid, 0, 0, 0, &mtd, sizeof(mtd), NULL, 0).handle;
        uint64_t res_d = create_tex_2d(ctx->tw, ctx->cid, MTL_FMT_DEPTH32_FLOAT, 4u, 4u, 1u, 0x5u);
        struct kmtl_render_pipeline_desc rpd;
        memset(&rpd, 0, sizeof(rpd));
        rpd.vertex_fn_handle = ctx->fn_quad_vs;
        rpd.fragment_fn_handle = sid_fn.handle;
        rpd.raster_sample_count = 4u;
        rpd.depth_pixel_format = MTL_FMT_DEPTH32_FLOAT;
        rpd.flags = KMTL_RPSO_FLAG_RASTER_ENABLED;
        rpd.color_attachments[0].pixel_format = MTL_FMT_RGBA8_UNORM;
        rpd.color_attachments[0].write_mask = 0xFu;
        struct kmtl_resp_hdr mrp =
            rpc_call(ctx->tw, KMTL_OP_CREATE_RENDER_PIPELINE, ctx->cid, 0, 0, 0, &rpd, sizeof(rpd), NULL, 0);
        if (mrp.status == KMTL_OK) {
          cmd_stream_t mcs = {0};
          struct {
            struct kmtl_cmd_begin_render_pass rp;
            struct kmtl_rp_color_attach ca;
          } mbrp;
          memset(&mbrp, 0, sizeof(mbrp));
          mbrp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
          mbrp.rp.hdr.size = sizeof(mbrp);
          mbrp.rp.color_count = 1u;
          mbrp.rp.depth.tex_handle = ms_d;
          mbrp.rp.depth.resolve_tex_handle = res_d;
          mbrp.rp.depth.load_action = 2u;
          mbrp.rp.depth.store_action = 2u; /* MultisampleResolve */
          mbrp.rp.depth.resolve_filter = 1u; /* Min */
          mbrp.rp.depth.clear_depth = 0.75;
          mbrp.ca.tex_handle = ms_r.handle;
          mbrp.ca.resolve_tex_handle = res_c;
          mbrp.ca.load_action = 2u;
          mbrp.ca.store_action = 2u;
          cs_push(&mcs, &mbrp, sizeof(mbrp));
          struct kmtl_cmd_set_state msrp = {{KMTL_CMD_SET_RENDER_PIPELINE, 0, sizeof(msrp)}, mrp.handle};
          cs_push(&mcs, &msrp, sizeof(msrp));
          cs_push(&mcs, &dr, sizeof(dr));
          cs_hdr(&mcs, KMTL_CMD_END_ENCODER, 0);
          rpc_ok(ctx->tw, KMTL_OP_COMMIT_COMMAND_BUFFER, ctx->cid, ctx->q, KMTL_COMMIT_WAIT_COMPLETED, 0,
                 mcs.buf, (uint32_t)mcs.len, NULL, 0);
          free(mcs.buf);

          uint8_t mpx[64] = {0};
          struct kmtl_tex_region_req mrr = {
              .width = 4u, .height = 4u, .depth = 1u, .bytes_per_row = 16u, .bytes_per_image = 64u, .data_len = 64u};
          rpc_ok(ctx->tw, KMTL_OP_TEXTURE_GET_BYTES, ctx->cid, res_c, 0, 0, &mrr, sizeof(mrr), mpx, sizeof(mpx));
          assert(abs((int)mpx[0] - 128) <= 3 && abs((int)mpx[1] - 64) <= 2 && abs((int)mpx[2] - 128) <= 2);
          float dpx[16] = {0};
          rpc_ok(ctx->tw, KMTL_OP_TEXTURE_GET_BYTES, ctx->cid, res_d, 0, 0, &mrr, sizeof(mrr), dpx, sizeof(dpx));
          assert(fabsf(dpx[0] - 0.75f) < 0.01f);
          printf("  [Compositor %s] MSAA 4x [[sample_id]] + depth resolve PASS (R=%u, depth=%.2f)\n",
                 ctx->tag, mpx[0], dpx[0]);
        }
      }
    }
  }
}

static void run_compositor_metallib_suite(const char *mlib_path, bool disable_local_read, const char *tag) {
  if (disable_local_read) {
    assert(setenv("KIDO_VK_NO_LOCAL_READ", "1", 1) == 0);
  } else {
    unsetenv("KIDO_VK_NO_LOCAL_READ");
  }
  test_worker_t tw;
  spawn_worker(&tw, false);
  unsetenv("KIDO_VK_NO_LOCAL_READ");

  uint32_t cid = 77u;
  rpc_ok(&tw, KMTL_OP_CLIENT_OPEN, cid, 0, 0, 0, NULL, 0, NULL, 0);
  struct kmtl_device_info dinfo;
  rpc_ok(&tw, KMTL_OP_GET_DEVICE_INFO, cid, 0, 0, 0, NULL, 0, &dinfo, sizeof(dinfo));
  if (!(dinfo.flags & KMTL_FEAT_NATIVE_METALLIB)) {
    printf("  [Compositor %s] SKIP (libair2 unavailable)\n", tag);
    rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
    shutdown_worker_check_validation(&tw, tag);
    return;
  }

  uint64_t lib = create_lib_data_file(&tw, cid, mlib_path);
  comp_suite_ctx_t ctx = {
      .tw = &tw,
      .cid = cid,
      .q = rpc_ok(&tw, KMTL_OP_CREATE_QUEUE, cid, 0, 0, 0, NULL, 0, NULL, 0).handle,
      .lib = lib,
      .fn_quad_vs = create_fn_raw(&tw, cid, lib, "fs_quad_vs").handle,
      .fn_fb0_fs = create_fn_raw(&tw, cid, lib, "fbfetch_invert_fs").handle,
      .fn_fbdual_fs = create_fn_raw(&tw, cid, lib, "fbfetch_dual_fs").handle,
      .fn_lay_vs = create_fn_raw(&tw, cid, lib, "layered_vs").handle,
      .fn_lay_fs = create_fn_raw(&tw, cid, lib, "layered_fs").handle,
      .fn_clip_vs = create_fn_raw(&tw, cid, lib, "clip_halfplane_vs").handle,
      .fn_white_fs = create_fn_raw(&tw, cid, lib, "solid_white_fs").handle,
      .fn_sample_fs = create_fn_raw(&tw, cid, lib, "sample_tex2d_fs").handle,
      .tag = tag,
  };

  comp_test_fbfetch(&ctx);
  if (!disable_local_read) {
    comp_test_layered_and_clip(&ctx);
    comp_test_xr10_swizzle_and_ycbcr(&ctx);
    comp_test_occlusion_stencil_and_msaa(&ctx);
  }

  rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
  shutdown_worker_check_validation(&tw, tag);
}

static void test_e2e_compositor_parity(void) {
  const char *mlib_path = getenv("KIDO_TEST_COMPOSITOR_METALLIB");
  if (!mlib_path || mlib_path[0] == '\0') {
    printf("  [Test I] unit-only PASS (set KIDO_TEST_COMPOSITOR_METALLIB to run full metallib GPU suite)\n");
    return;
  }
  run_compositor_metallib_suite(mlib_path, false, "local-read");
  run_compositor_metallib_suite(mlib_path, true, "renderpass-fallback");
  printf("  [Test I] PASS (macOS Compositor Metal Parity verified on both local-read & renderpass fallback)\n");
}

static void test_e2e_present_validation_and_lifetime(void) {
  const uint32_t w = 64u, h = 64u;
  const uint32_t max_slot_bytes = 256u * 1024u;
  const size_t mb_size =
      KIDO_DISP_MAILBOX_HDR_LEN + 2u * (KIDO_DISP_SLOT_HDR_LEN + max_slot_bytes);
  int mb_fd = memfd_create("kido-test-kdmb", 0);
  assert(mb_fd >= 0);
  assert(ftruncate(mb_fd, (off_t)mb_size) == 0);
  uint8_t *mb_map = mmap(NULL, mb_size, PROT_READ | PROT_WRITE, MAP_SHARED, mb_fd, 0);
  assert(mb_map != MAP_FAILED);
  memset(mb_map, 0, mb_size);
  kido_disp_mailbox_hdr_t *mb_hdr = (kido_disp_mailbox_hdr_t *)mb_map;
  mb_hdr->magic = KIDO_DISP_MAILBOX_MAGIC;
  mb_hdr->version = KIDO_DISP_MAILBOX_VERSION;
  mb_hdr->max_slot_bytes = max_slot_bytes;
  mb_hdr->default_width = w;
  mb_hdr->default_height = h;
  mb_hdr->flags = KIDO_DISP_MB_FLAG_DEMAND_AWARE;
  mb_hdr->slot_offsets[0] = KIDO_DISP_MAILBOX_HDR_LEN;
  mb_hdr->slot_offsets[1] = KIDO_DISP_MAILBOX_HDR_LEN + KIDO_DISP_SLOT_HDR_LEN + max_slot_bytes;
  atomic_store(&mb_hdr->video_viewers, 1u);

  int notify_pipe[2] = {-1, -1};
  assert(pipe(notify_pipe) == 0);

  test_worker_t tw;
  memset(&tw, 0, sizeof(tw));
  tw.shm_size = 64u * 1024u * 1024u;
  tw.shm_fd = memfd_create("kido-test-disp-shm", 0);
  assert(tw.shm_fd >= 0);
  assert(ftruncate(tw.shm_fd, (off_t)tw.shm_size) == 0);
  tw.shm = mmap(NULL, tw.shm_size, PROT_READ | PROT_WRITE, MAP_SHARED, tw.shm_fd, 0);
  assert(tw.shm != MAP_FAILED);

  int sv[2] = {-1, -1}, err_pipe[2] = {-1, -1};
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  assert(pipe(err_pipe) == 0);

  pid_t pid = fork();
  assert(pid >= 0);
  if (pid == 0) {
    close(sv[0]);
    close(err_pipe[0]);
    close(notify_pipe[0]);
    dup2(err_pipe[1], STDERR_FILENO);
    close(err_pipe[1]);
    unsetenv("KIDO_VK_COMPUTE_ONLY");
    setenv("VK_INSTANCE_LAYERS", "VK_LAYER_KHRONOS_validation", 1);
    char sfd[32], mfd[32], msz[32], ffd[32], nfd[32], dsz[32];
    snprintf(sfd, sizeof(sfd), "%d", sv[1]);
    snprintf(mfd, sizeof(mfd), "%d", tw.shm_fd);
    snprintf(msz, sizeof(msz), "%zu", tw.shm_size);
    snprintf(ffd, sizeof(ffd), "%d", mb_fd);
    snprintf(nfd, sizeof(nfd), "%d", notify_pipe[1]);
    snprintf(dsz, sizeof(dsz), "%ux%u", w, h);
    const char *worker_bin = getenv("KIDO_TEST_WORKER");
    if (!worker_bin || worker_bin[0] == '\0') worker_bin = "./kido-vk-worker";
    char *argv[] = {(char *)worker_bin,
                    "--sock-fd", sfd,
                    "--shm-fd", mfd,
                    "--shm-bytes", msz,
                    "--headless-display",
                    "--display-size", dsz,
                    "--display-frame-fd", ffd,
                    "--display-notify-fd", nfd,
                    NULL};
    execv(worker_bin, argv);
    perror("execv worker");
    _exit(127);
  }
  close(sv[1]);
  close(err_pipe[1]);
  close(notify_pipe[1]);
  tw.pid = pid;
  tw.sock_fd = sv[0];
  tw.err_fd = err_pipe[0];

  const uint32_t cid = 1u;
  rpc_ok(&tw, KMTL_OP_CLIENT_OPEN, cid, 0, 0, 0, NULL, 0, NULL, 0);
  uint64_t q = rpc_ok(&tw, KMTL_OP_CREATE_QUEUE, cid, 0, 0, 0, NULL, 0, NULL, 0).handle;

  struct kmtl_surface_desc sdesc = {
      .width = w,
      .height = h,
      .pixel_format = MTL_FMT_BGRA8_UNORM,
      .drawable_count = 2u,
  };
  uint64_t surf = rpc_ok(&tw, KMTL_OP_CREATE_SURFACE, cid, 0, 0, 0, &sdesc, sizeof(sdesc), NULL, 0).handle;

  struct kmtl_drawable_info d1 = {0}, d2 = {0};
  rpc_ok(&tw, KMTL_OP_ACQUIRE_DRAWABLE, cid, surf, 0, 0, NULL, 0, &d1, sizeof(d1));
  rpc_ok(&tw, KMTL_OP_ACQUIRE_DRAWABLE, cid, surf, 0, 0, NULL, 0, &d2, sizeof(d2));

  /* 1. Reject KMTL_CMD_PRESENT_DRAWABLE inside active render, compute, and blit encoders. */
  {
    cmd_stream_t cs = {0};
    struct {
      struct kmtl_cmd_begin_render_pass rp;
      struct kmtl_rp_color_attach ca;
    } brp;
    memset(&brp, 0, sizeof(brp));
    brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
    brp.rp.hdr.size = sizeof(brp);
    brp.rp.color_count = 1u;
    brp.rp.rt_width = w;
    brp.rp.rt_height = h;
    brp.rp.rt_array_length = 1u;
    brp.rp.default_sample_count = 1u;
    brp.ca.tex_handle = d1.texture_handle;
    brp.ca.load_action = 2u;
    brp.ca.store_action = 1u;
    brp.ca.clear_a = 1.0;
    cs_push(&cs, &brp, sizeof(brp));
    struct kmtl_cmd_present_drawable pc = {
        .hdr = {.op = KMTL_CMD_PRESENT_DRAWABLE, .size = sizeof(pc)},
        .surface_handle = surf,
        .drawable_id = d1.drawable_id,
    };
    cs_push(&cs, &pc, sizeof(pc));
    assert(rpc_call(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
                    cs.buf, (uint32_t)cs.len, NULL, 0).status == KMTL_ERR_INVAL);
    free(cs.buf);
  }
  {
    cmd_stream_t cs = {0};
    cs_hdr(&cs, KMTL_CMD_BEGIN_COMPUTE, 0);
    struct kmtl_cmd_present_drawable pc = {
        .hdr = {.op = KMTL_CMD_PRESENT_DRAWABLE, .size = sizeof(pc)},
        .surface_handle = surf,
        .drawable_id = d1.drawable_id,
    };
    cs_push(&cs, &pc, sizeof(pc));
    assert(rpc_call(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
                    cs.buf, (uint32_t)cs.len, NULL, 0).status == KMTL_ERR_INVAL);
    free(cs.buf);
  }
  {
    cmd_stream_t cs = {0};
    cs_hdr(&cs, KMTL_CMD_BEGIN_BLIT, 0);
    struct kmtl_cmd_present_drawable pc = {
        .hdr = {.op = KMTL_CMD_PRESENT_DRAWABLE, .size = sizeof(pc)},
        .surface_handle = surf,
        .drawable_id = d1.drawable_id,
    };
    cs_push(&cs, &pc, sizeof(pc));
    assert(rpc_call(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
                    cs.buf, (uint32_t)cs.len, NULL, 0).status == KMTL_ERR_INVAL);
    free(cs.buf);
  }

  /* 2. Reject two KMTL_CMD_PRESENT_DRAWABLE commands in a single CB without leaking slots. */
  {
    cmd_stream_t cs = {0};
    struct kmtl_cmd_present_drawable pc1 = {
        .hdr = {.op = KMTL_CMD_PRESENT_DRAWABLE, .size = sizeof(pc1)},
        .surface_handle = surf,
        .drawable_id = d1.drawable_id,
    };
    struct kmtl_cmd_present_drawable pc2 = {
        .hdr = {.op = KMTL_CMD_PRESENT_DRAWABLE, .size = sizeof(pc2)},
        .surface_handle = surf,
        .drawable_id = d2.drawable_id,
    };
    cs_push(&cs, &pc1, sizeof(pc1));
    cs_push(&cs, &pc2, sizeof(pc2));
    assert(rpc_call(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
                    cs.buf, (uint32_t)cs.len, NULL, 0).status == KMTL_ERR_INVAL);
    free(cs.buf);
  }

  /* Present d1 and d2 in separate valid CBs and re-acquire both to confirm zero slot leak. */
  struct kmtl_drawable_info dlist[2] = {d1, d2};
  for (int i = 0; i < 2; i++) {
    cmd_stream_t cs = {0};
    struct {
      struct kmtl_cmd_begin_render_pass rp;
      struct kmtl_rp_color_attach ca;
    } brp;
    memset(&brp, 0, sizeof(brp));
    brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
    brp.rp.hdr.size = sizeof(brp);
    brp.rp.color_count = 1u;
    brp.rp.rt_width = w;
    brp.rp.rt_height = h;
    brp.rp.rt_array_length = 1u;
    brp.rp.default_sample_count = 1u;
    brp.ca.tex_handle = dlist[i].texture_handle;
    brp.ca.load_action = 2u;
    brp.ca.store_action = 1u;
    brp.ca.clear_r = 0.25;
    brp.ca.clear_g = 0.5;
    brp.ca.clear_b = 0.75;
    brp.ca.clear_a = 1.0;
    cs_push(&cs, &brp, sizeof(brp));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
    struct kmtl_cmd_present_drawable pc = {
        .hdr = {.op = KMTL_CMD_PRESENT_DRAWABLE, .size = sizeof(pc)},
        .surface_handle = surf,
        .drawable_id = dlist[i].drawable_id,
    };
    cs_push(&cs, &pc, sizeof(pc));
    rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
           cs.buf, (uint32_t)cs.len, NULL, 0);
    free(cs.buf);
    if (i == 0) {
      /* Verify published mailbox pixel format and BGRA/RGBA channel ordering for clear (0.25, 0.5, 0.75, 1.0). */
      uint64_t pub_seq = atomic_load_explicit(&mb_hdr->latest_seq, memory_order_acquire);
      assert(pub_seq >= 1u);
      const uint8_t *slot_p = mb_map + mb_hdr->slot_offsets[pub_seq & 1u];
      const kido_disp_slot_hdr_t *sh = (const kido_disp_slot_hdr_t *)slot_p;
      assert(sh->width == w && sh->height == h);
      assert(sh->mtl_pixel_format == MTL_FMT_BGRA8_UNORM ||
             sh->mtl_pixel_format == MTL_FMT_RGBA8_UNORM);
      assert(sh->data_len >= (size_t)w * (size_t)h * 4u);
      const uint8_t *px = slot_p + KIDO_DISP_SLOT_HDR_LEN + ((size_t)(h / 2u) * sh->bytes_per_row) +
                          (size_t)(w / 2u) * 4u;
      uint8_t r = (sh->mtl_pixel_format == MTL_FMT_BGRA8_UNORM) ? px[2] : px[0];
      uint8_t g = px[1];
      uint8_t b = (sh->mtl_pixel_format == MTL_FMT_BGRA8_UNORM) ? px[0] : px[2];
      uint8_t a = px[3];
      assert(r >= 60u && r <= 68u);
      assert(g >= 124u && g <= 132u);
      assert(b >= 187u && b <= 195u);
      assert(a == 255u);
    }
  }
  rpc_ok(&tw, KMTL_OP_ACQUIRE_DRAWABLE, cid, surf, 0, 0, NULL, 0, &d1, sizeof(d1));
  rpc_ok(&tw, KMTL_OP_ACQUIRE_DRAWABLE, cid, surf, 0, 0, NULL, 0, &d2, sizeof(d2));
  struct kmtl_present_req disc = {.drawable_id = d1.drawable_id, .flags = KMTL_PRESENT_FLAG_DISCARD};
  rpc_ok(&tw, KMTL_OP_PRESENT_DRAWABLE, cid, surf, 0, 0, &disc, sizeof(disc), NULL, 0);
  disc.drawable_id = d2.drawable_id;
  rpc_ok(&tw, KMTL_OP_PRESENT_DRAWABLE, cid, surf, 0, 0, &disc, sizeof(disc), NULL, 0);

  /* 3. Reject invalid direct present targets (depth, integer, MSAA). */
  struct kmtl_texture_desc bad_descs[3] = {
      {.texture_type = 2u, .pixel_format = MTL_FMT_DEPTH32_FLOAT, .width = w, .height = h,
       .depth = 1u, .mipmap_level_count = 1u, .sample_count = 1u, .array_length = 1u, .usage = 0x5u},
      {.texture_type = 2u, .pixel_format = MTL_FMT_RGBA8_UINT, .width = w, .height = h,
       .depth = 1u, .mipmap_level_count = 1u, .sample_count = 1u, .array_length = 1u, .usage = 0x5u},
      {.texture_type = 4u, .pixel_format = MTL_FMT_RGBA8_UNORM, .width = w, .height = h,
       .depth = 1u, .mipmap_level_count = 1u, .sample_count = 4u, .array_length = 1u, .usage = 0x4u},
  };
  for (int i = 0; i < 3; i++) {
    uint64_t th = rpc_ok(&tw, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0,
                         &bad_descs[i], sizeof(bad_descs[i]), NULL, 0).handle;
    struct kmtl_present_req pr = {.drawable_id = 0u, .flags = 0u};
    assert(rpc_call(&tw, KMTL_OP_PRESENT_DRAWABLE, cid, surf, th, 0,
                    &pr, sizeof(pr), NULL, 0).status == KMTL_ERR_INVAL);
    rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, th, 0, 0, NULL, 0, NULL, 0);
  }

  /* 4. Immediately destroy/resize presented textures while async display readback is in flight. */
  for (uint32_t iter = 0u; iter < 8u; iter++) {
    uint32_t tw_w = (iter & 1u) ? 96u : 64u;
    uint32_t tw_h = (iter & 1u) ? 48u : 64u;
    struct kmtl_texture_desc td = {
        .texture_type = 2u,
        .pixel_format = (iter & 2u) ? MTL_FMT_RGBA8_UNORM : MTL_FMT_BGRA8_UNORM,
        .width = tw_w,
        .height = tw_h,
        .depth = 1u,
        .mipmap_level_count = 1u,
        .sample_count = 1u,
        .array_length = 1u,
        .usage = 0x5u,
    };
    uint64_t th = rpc_ok(&tw, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &td, sizeof(td), NULL, 0).handle;
    struct kmtl_present_req pr = {.drawable_id = 0u, .flags = 0u};
    rpc_ok(&tw, KMTL_OP_PRESENT_DRAWABLE, cid, surf, th, 0, &pr, sizeof(pr), NULL, 0);
    /* Destroy immediately without draining so in-flight backing ref must keep VkImage alive. */
    rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, th, 0, 0, NULL, 0, NULL, 0);
  }

  rpc_ok(&tw, KMTL_OP_DESTROY_SURFACE, cid, surf, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
  shutdown_worker_check_validation(&tw, "present-validation-and-lifetime");
  assert(atomic_load(&mb_hdr->latest_seq) >= 1u);

  close(notify_pipe[0]);
  munmap(mb_map, mb_size);
  close(mb_fd);
  printf("  [Present Validation & Lifetime] PASS\n");
}

static void test_e2e_deferred_clear_safety(void) {
  test_worker_t tw;
  spawn_worker(&tw, false);

  const uint32_t cid = 1u;
  rpc_ok(&tw, KMTL_OP_CLIENT_OPEN, cid, 0, 0, 0, NULL, 0, NULL, 0);
  uint64_t q = rpc_ok(&tw, KMTL_OP_CREATE_QUEUE, cid, 0, 0, 0, NULL, 0, NULL, 0).handle;

  /* 1. LOAD_OP_DONT_CARE on newly created color & depth textures must promote to zero-clear. */
  const uint32_t w = 16u, h = 16u;
  struct kmtl_texture_desc ctd = {
      .texture_type = 2u,
      .pixel_format = MTL_FMT_RGBA8_UNORM,
      .width = w,
      .height = h,
      .depth = 1u,
      .mipmap_level_count = 1u,
      .sample_count = 1u,
      .array_length = 1u,
      .usage = 0x5u,
  };
  /* Poison and free a texture of the same size first to exercise VRAM reuse. */
  uint64_t t_poison = rpc_ok(&tw, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &ctd, sizeof(ctd), NULL, 0).handle;
  {
    cmd_stream_t cs = {0};
    struct {
      struct kmtl_cmd_begin_render_pass rp;
      struct kmtl_rp_color_attach ca;
    } brp;
    memset(&brp, 0, sizeof(brp));
    brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
    brp.rp.hdr.size = sizeof(brp);
    brp.rp.color_count = 1u;
    brp.rp.rt_width = w;
    brp.rp.rt_height = h;
    brp.rp.rt_array_length = 1u;
    brp.rp.default_sample_count = 1u;
    brp.ca.tex_handle = t_poison;
    brp.ca.load_action = 2u; /* Clear */
    brp.ca.store_action = 1u; /* Store */
    brp.ca.clear_r = 1.0;
    brp.ca.clear_g = 0.5;
    brp.ca.clear_b = 0.25;
    brp.ca.clear_a = 1.0;
    cs_push(&cs, &brp, sizeof(brp));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
    rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
           cs.buf, (uint32_t)cs.len, NULL, 0);
    free(cs.buf);
  }
  rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, t_poison, 0, 0, NULL, 0, NULL, 0);

  uint64_t t_dc = rpc_ok(&tw, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &ctd, sizeof(ctd), NULL, 0).handle;
  struct kmtl_texture_desc dtd = {
      .texture_type = 2u,
      .pixel_format = MTL_FMT_DEPTH32_FLOAT,
      .width = w,
      .height = h,
      .depth = 1u,
      .mipmap_level_count = 1u,
      .sample_count = 1u,
      .array_length = 1u,
      .usage = 0x5u,
  };
  uint64_t d_dc = rpc_ok(&tw, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &dtd, sizeof(dtd), NULL, 0).handle;

  /* Render pass with DontCare load + Store and deliberately non-zero clear values in descriptor. */
  {
    cmd_stream_t cs = {0};
    struct {
      struct kmtl_cmd_begin_render_pass rp;
      struct kmtl_rp_color_attach ca;
    } brp;
    memset(&brp, 0, sizeof(brp));
    brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
    brp.rp.hdr.size = sizeof(brp);
    brp.rp.color_count = 1u;
    brp.rp.rt_width = w;
    brp.rp.rt_height = h;
    brp.rp.rt_array_length = 1u;
    brp.rp.default_sample_count = 1u;
    brp.ca.tex_handle = t_dc;
    brp.ca.load_action = 0u; /* MTLLoadActionDontCare */
    brp.ca.store_action = 1u; /* MTLStoreActionStore */
    brp.ca.clear_r = 0.9;
    brp.ca.clear_g = 0.8;
    brp.ca.clear_b = 0.7;
    brp.ca.clear_a = 0.6;
    brp.rp.depth.tex_handle = d_dc;
    brp.rp.depth.load_action = 0u; /* MTLLoadActionDontCare */
    brp.rp.depth.store_action = 1u; /* MTLStoreActionStore */
    brp.rp.depth.clear_depth = 0.875;
    cs_push(&cs, &brp, sizeof(brp));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
    rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
           cs.buf, (uint32_t)cs.len, NULL, 0);
    free(cs.buf);
  }

  uint8_t cpx[16u * 16u * 4u];
  memset(cpx, 0xCC, sizeof(cpx));
  struct kmtl_tex_region_req rreq = {
      .width = w,
      .height = h,
      .depth = 1u,
      .bytes_per_row = w * 4u,
      .bytes_per_image = w * h * 4u,
      .data_len = sizeof(cpx),
  };
  rpc_ok(&tw, KMTL_OP_TEXTURE_GET_BYTES, cid, t_dc, 0, 0, &rreq, sizeof(rreq), cpx, sizeof(cpx));
  for (size_t i = 0; i < sizeof(cpx); i++) {
    assert(cpx[i] == 0u);
  }

  float dpx[16u * 16u];
  for (size_t i = 0; i < 256u; i++) dpx[i] = 9.0f;
  rpc_ok(&tw, KMTL_OP_TEXTURE_GET_BYTES, cid, d_dc, 0, 0, &rreq, sizeof(rreq), dpx, sizeof(dpx));
  for (size_t i = 0; i < 256u; i++) {
    assert(dpx[i] == 0.0f);
  }

  /* 2. Mid-recording compressed deferred clear must not bump sync_epoch or lose RAW hazards. */
  struct kmtl_texture_desc bcd = {
      .texture_type = 2u,
      .pixel_format = 130u, /* MTLPixelFormatBC1_RGBA */
      .width = 8u,
      .height = 8u,
      .depth = 1u,
      .mipmap_level_count = 1u,
      .sample_count = 1u,
      .array_length = 1u,
      .usage = 0x1u,
  };
  uint64_t t_bc = rpc_ok(&tw, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &bcd, sizeof(bcd), NULL, 0).handle;

  struct kmtl_resp_hdr r_src = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 256u, 0, NULL, 0, NULL, 0);
  struct kmtl_resp_hdr r_mid = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 256u, 0, NULL, 0, NULL, 0);
  struct kmtl_resp_hdr r_dst = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 256u, 0, NULL, 0, NULL, 0);
  struct kmtl_resp_hdr r_bco = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 256u, 0, NULL, 0, NULL, 0);

  uint8_t *p_src = tw.shm + r_src.arg0;
  uint8_t *p_mid = tw.shm + r_mid.arg0;
  uint8_t *p_dst = tw.shm + r_dst.arg0;
  uint8_t *p_bco = tw.shm + r_bco.arg0;
  for (uint32_t i = 0; i < 256u; i++) {
    p_src[i] = (uint8_t)(0xA5u ^ i);
    p_mid[i] = 0x11u;
    p_dst[i] = 0x22u;
    p_bco[i] = 0xEEu;
  }

  /* Queue is idle (slots_in_flight == 0). Record:
     copy src -> mid (sets mid write hazard),
     copy uninitialized BC1 tex -> bco (triggers aux deferred clear mid-recording),
     copy mid -> dst (must emit TRANSFER_WRITE -> TRANSFER_READ barrier on mid!). */
  {
    cmd_stream_t cs = {0};
    cs_hdr(&cs, KMTL_CMD_BEGIN_BLIT, 0);
    struct kmtl_cmd_blit_copy c1 = {
        .hdr = {.op = KMTL_CMD_BLIT_COPY_BUFFER, .size = sizeof(c1)},
        .src_handle = r_src.handle,
        .src_offset = 0u,
        .dst_handle = r_mid.handle,
        .dst_offset = 0u,
        .size = 256u,
    };
    cs_push(&cs, &c1, sizeof(c1));

    struct kmtl_cmd_blit_buf_tex bc_t2b = {
        .hdr = {.op = KMTL_CMD_BLIT_COPY_TEXTURE_TO_BUFFER, .size = sizeof(bc_t2b)},
        .buf_handle = r_bco.handle,
        .tex_handle = t_bc,
        .buf_offset = 0u,
        .bytes_per_row = 16u, /* 2 blocks * 8 bytes */
        .bytes_per_image = 32u,
        .w = 8u,
        .h = 8u,
        .d = 1u,
    };
    cs_push(&cs, &bc_t2b, sizeof(bc_t2b));

    struct kmtl_cmd_blit_copy c2 = {
        .hdr = {.op = KMTL_CMD_BLIT_COPY_BUFFER, .size = sizeof(c2)},
        .src_handle = r_mid.handle,
        .src_offset = 0u,
        .dst_handle = r_dst.handle,
        .dst_offset = 0u,
        .size = 256u,
    };
    cs_push(&cs, &c2, sizeof(c2));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);

    rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
           cs.buf, (uint32_t)cs.len, NULL, 0);
    free(cs.buf);
  }

  for (uint32_t i = 0; i < 256u; i++) {
    assert(p_dst[i] == (uint8_t)(0xA5u ^ i));
  }
  for (uint32_t i = 0; i < 32u; i++) {
    assert(p_bco[i] == 0u);
  }

  /* 3. Tile-GPU LOAD_OP_CLEAR + STORE_OP_DONT_CARE on recycled pooled VRAM must NOT clear
   * needs_zero_clear, so a subsequent GPU blit readback still observes all zeros. */
  {
    uint64_t t_p2 =
        rpc_ok(&tw, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &ctd, sizeof(ctd), NULL, 0).handle;
    uint8_t poison_px[16u * 16u * 4u];
    memset(poison_px, 0xEE, sizeof(poison_px));
    struct kmtl_tex_region_req wreq = {
        .width = w,
        .height = h,
        .depth = 1u,
        .bytes_per_row = w * 4u,
        .bytes_per_image = w * h * 4u,
        .data_len = sizeof(poison_px),
    };
    uint8_t *wpay = (uint8_t *)malloc(sizeof(wreq) + sizeof(poison_px));
    assert(wpay != NULL);
    memcpy(wpay, &wreq, sizeof(wreq));
    memcpy(wpay + sizeof(wreq), poison_px, sizeof(poison_px));
    rpc_ok(&tw, KMTL_OP_TEXTURE_REPLACE_REGION, cid, t_p2, 0, 0, wpay,
           (uint32_t)(sizeof(wreq) + sizeof(poison_px)), NULL, 0);
    free(wpay);
    rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, t_p2, 0, 0, NULL, 0, NULL, 0);

    uint64_t t_disc =
        rpc_ok(&tw, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &ctd, sizeof(ctd), NULL, 0).handle;
    struct kmtl_resp_hdr r_disc_out =
        rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, sizeof(cpx), 0, NULL, 0, NULL, 0);
    uint8_t *p_disc_out = tw.shm + r_disc_out.arg0;
    memset(p_disc_out, 0xAA, sizeof(cpx));

    cmd_stream_t cs = {0};
    struct {
      struct kmtl_cmd_begin_render_pass rp;
      struct kmtl_rp_color_attach ca;
    } brp;
    memset(&brp, 0, sizeof(brp));
    brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
    brp.rp.hdr.size = sizeof(brp);
    brp.rp.color_count = 1u;
    brp.rp.rt_width = w;
    brp.rp.rt_height = h;
    brp.rp.rt_array_length = 1u;
    brp.rp.default_sample_count = 1u;
    brp.ca.tex_handle = t_disc;
    brp.ca.load_action = 2u;  /* MTLLoadActionClear */
    brp.ca.store_action = 0u; /* MTLStoreActionDontCare */
    brp.ca.clear_r = 1.0;
    brp.ca.clear_g = 0.0;
    brp.ca.clear_b = 0.5;
    brp.ca.clear_a = 1.0;
    cs_push(&cs, &brp, sizeof(brp));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
    cs_hdr(&cs, KMTL_CMD_BEGIN_BLIT, 0);
    struct kmtl_cmd_blit_buf_tex t2b = {
        .hdr = {.op = KMTL_CMD_BLIT_COPY_TEXTURE_TO_BUFFER, .size = sizeof(t2b)},
        .buf_handle = r_disc_out.handle,
        .tex_handle = t_disc,
        .buf_offset = 0u,
        .bytes_per_row = w * 4u,
        .bytes_per_image = w * h * 4u,
        .w = w,
        .h = h,
        .d = 1u,
    };
    cs_push(&cs, &t2b, sizeof(t2b));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
    rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
           cs.buf, (uint32_t)cs.len, NULL, 0);
    free(cs.buf);

    for (size_t i = 0; i < sizeof(cpx); i += 4u) {
      bool is_zero = (p_disc_out[i + 0u] == 0u && p_disc_out[i + 1u] == 0u &&
                      p_disc_out[i + 2u] == 0u && p_disc_out[i + 3u] == 0u);
      bool is_clear = (p_disc_out[i + 0u] == 255u && p_disc_out[i + 1u] == 0u &&
                       p_disc_out[i + 2u] >= 127u && p_disc_out[i + 2u] <= 128u &&
                       p_disc_out[i + 3u] == 255u);
      /* Neither worker may ever expose the poisoned 0xEE bytes from recycled VRAM. */
      assert(is_zero || is_clear);
    }
    rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, t_disc, 0, 0, NULL, 0, NULL, 0);
    rpc_ok(&tw, KMTL_OP_DESTROY_BUFFER, cid, r_disc_out.handle, 0, 0, NULL, 0, NULL, 0);
  }

  /* 4. Failed mid-CB submission must roll back deferred-clear state on both private buffers
   * and textures so subsequent GPU reads of recycled pooled VRAM still observe zeros. */
  {
    const uint64_t priv_opts =
        ((uint64_t)KMTL_STORAGE_MODE_PRIVATE << KMTL_RESOURCE_STORAGE_MODE_SHIFT);
    uint64_t b_poison =
        rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 4096u, priv_opts, NULL, 0, NULL, 0).handle;
    uint64_t t_p3 =
        rpc_ok(&tw, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &ctd, sizeof(ctd), NULL, 0).handle;
    {
      cmd_stream_t cs = {0};
      cs_hdr(&cs, KMTL_CMD_BEGIN_BLIT, 0);
      struct kmtl_cmd_blit_fill pf = {
          .hdr = {.op = KMTL_CMD_BLIT_FILL_BUFFER, .size = sizeof(pf)},
          .dst_handle = b_poison,
          .offset = 0u,
          .size = 4096u,
          .value = 0xCCu,
      };
      cs_push(&cs, &pf, sizeof(pf));
      cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
      struct {
        struct kmtl_cmd_begin_render_pass rp;
        struct kmtl_rp_color_attach ca;
      } brp;
      memset(&brp, 0, sizeof(brp));
      brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
      brp.rp.hdr.size = sizeof(brp);
      brp.rp.color_count = 1u;
      brp.rp.rt_width = w;
      brp.rp.rt_height = h;
      brp.rp.rt_array_length = 1u;
      brp.rp.default_sample_count = 1u;
      brp.ca.tex_handle = t_p3;
      brp.ca.load_action = 2u;
      brp.ca.store_action = 1u;
      brp.ca.clear_r = 0.8;
      brp.ca.clear_g = 0.6;
      brp.ca.clear_b = 0.4;
      brp.ca.clear_a = 1.0;
      cs_push(&cs, &brp, sizeof(brp));
      cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
      rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
             cs.buf, (uint32_t)cs.len, NULL, 0);
      free(cs.buf);
    }
    rpc_ok(&tw, KMTL_OP_DESTROY_BUFFER, cid, b_poison, 0, 0, NULL, 0, NULL, 0);
    rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, t_p3, 0, 0, NULL, 0, NULL, 0);

    uint64_t b_rb =
        rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 4096u, priv_opts, NULL, 0, NULL, 0).handle;
    uint64_t t_rb =
        rpc_ok(&tw, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &ctd, sizeof(ctd), NULL, 0).handle;

    /* First mark b_rb and t_rb overwritten, then trigger a backend failure (color->depth copy)
     * inside the same CB so slot rollback state must restore needs_zero_clear. */
    {
      cmd_stream_t cs = {0};
      cs_hdr(&cs, KMTL_CMD_BEGIN_BLIT, 0);
      struct kmtl_cmd_blit_fill pf = {
          .hdr = {.op = KMTL_CMD_BLIT_FILL_BUFFER, .size = sizeof(pf)},
          .dst_handle = b_rb,
          .offset = 0u,
          .size = 4096u,
          .value = 0x55u,
      };
      cs_push(&cs, &pf, sizeof(pf));
      cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);

      struct {
        struct kmtl_cmd_begin_render_pass rp;
        struct kmtl_rp_color_attach ca;
      } brp;
      memset(&brp, 0, sizeof(brp));
      brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
      brp.rp.hdr.size = sizeof(brp);
      brp.rp.color_count = 1u;
      brp.rp.rt_width = w;
      brp.rp.rt_height = h;
      brp.rp.rt_array_length = 1u;
      brp.rp.default_sample_count = 1u;
      brp.ca.tex_handle = t_rb;
      brp.ca.load_action = 2u;
      brp.ca.store_action = 1u;
      brp.ca.clear_r = 0.9;
      brp.ca.clear_g = 0.1;
      brp.ca.clear_b = 0.2;
      brp.ca.clear_a = 1.0;
      cs_push(&cs, &brp, sizeof(brp));
      cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);

      cs_hdr(&cs, KMTL_CMD_BEGIN_BLIT, 0);
      struct kmtl_cmd_blit_tex_tex bad_copy = {
          .hdr = {.op = KMTL_CMD_BLIT_COPY_TEXTURE_TO_TEXTURE, .size = sizeof(bad_copy)},
          .src_handle = t_rb,
          .dst_handle = d_dc, /* color -> depth aspect mismatch fails inside backend */
          .w = w,
          .h = h,
          .d = 1u,
      };
      cs_push(&cs, &bad_copy, sizeof(bad_copy));
      cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);

      struct kmtl_resp_hdr fail_r = rpc_call(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q,
                                             KMTL_COMMIT_WAIT_COMPLETED, 0, cs.buf,
                                             (uint32_t)cs.len, NULL, 0);
      assert(fail_r.status != KMTL_OK);
      free(cs.buf);
    }

    struct kmtl_resp_hdr r_rb_buf =
        rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 4096u, 0, NULL, 0, NULL, 0);
    struct kmtl_resp_hdr r_rb_tex =
        rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, sizeof(cpx), 0, NULL, 0, NULL, 0);
    uint8_t *p_rb_buf = tw.shm + r_rb_buf.arg0;
    uint8_t *p_rb_tex = tw.shm + r_rb_tex.arg0;
    memset(p_rb_buf, 0x99, 4096u);
    memset(p_rb_tex, 0x99, sizeof(cpx));

    cmd_stream_t cs = {0};
    cs_hdr(&cs, KMTL_CMD_BEGIN_BLIT, 0);
    struct kmtl_cmd_blit_copy bc_rb = {
        .hdr = {.op = KMTL_CMD_BLIT_COPY_BUFFER, .size = sizeof(bc_rb)},
        .src_handle = b_rb,
        .src_offset = 0u,
        .dst_handle = r_rb_buf.handle,
        .dst_offset = 0u,
        .size = 4096u,
    };
    cs_push(&cs, &bc_rb, sizeof(bc_rb));
    struct kmtl_cmd_blit_buf_tex tc_rb = {
        .hdr = {.op = KMTL_CMD_BLIT_COPY_TEXTURE_TO_BUFFER, .size = sizeof(tc_rb)},
        .buf_handle = r_rb_tex.handle,
        .tex_handle = t_rb,
        .buf_offset = 0u,
        .bytes_per_row = w * 4u,
        .bytes_per_image = w * h * 4u,
        .w = w,
        .h = h,
        .d = 1u,
    };
    cs_push(&cs, &tc_rb, sizeof(tc_rb));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
    rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
           cs.buf, (uint32_t)cs.len, NULL, 0);
    free(cs.buf);

    for (size_t i = 0; i < 4096u; i++) {
      assert(p_rb_buf[i] == 0u);
    }
    for (size_t i = 0; i < sizeof(cpx); i++) {
      assert(p_rb_tex[i] == 0u);
    }
    rpc_ok(&tw, KMTL_OP_DESTROY_BUFFER, cid, b_rb, 0, 0, NULL, 0, NULL, 0);
    rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, t_rb, 0, 0, NULL, 0, NULL, 0);
    rpc_ok(&tw, KMTL_OP_DESTROY_BUFFER, cid, r_rb_buf.handle, 0, 0, NULL, 0, NULL, 0);
    rpc_ok(&tw, KMTL_OP_DESTROY_BUFFER, cid, r_rb_tex.handle, 0, 0, NULL, 0, NULL, 0);
  }

  rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, t_bc, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, t_dc, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, d_dc, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
  shutdown_worker_check_validation(&tw, "deferred-clear-safety");
  printf("  [Deferred Clear Safety] PASS (DONT_CARE zero-clear + Clear/DontCare recycle + CB rollback SyncVal clean)\n");
}

static void test_e2e_async_rpso_deferred_drain(void) {
  test_worker_t tw;
  spawn_worker(&tw, false);

  const uint32_t cid = 1u;
  struct kmtl_device_info dinfo;
  memset(&dinfo, 0, sizeof(dinfo));
  rpc_ok(&tw, KMTL_OP_GET_DEVICE_INFO, 0, 0, 0, 0, NULL, 0, &dinfo, sizeof(dinfo));
  rpc_ok(&tw, KMTL_OP_CLIENT_OPEN, cid, 0, 0, 0, NULL, 0, NULL, 0);
  /* Map completion page before creating queue so async commits use the deferred path. */
  rpc_ok(&tw, KMTL_OP_GET_COMPLETION_PAGE, cid, 0, 0, 0, NULL, 0, NULL, 0);
  uint64_t q = rpc_ok(&tw, KMTL_OP_CREATE_QUEUE, cid, 0, 0, 0, NULL, 0, NULL, 0).handle;

  /* 1. Async RPSO compile + immediate destroy + texture getBytes without explicit wait. */
  if ((dinfo.flags & KMTL_FEAT_NATIVE_METALLIB) != 0) {
    static const char *msl =
        "#include <metal_stdlib>\n"
        "using namespace metal;\n"
        "struct VOut { float4 pos [[position]]; };\n"
        "vertex VOut vs_solid(uint vid [[vertex_id]]) {\n"
        "  float2 p[3] = { float2(-1.0, -1.0), float2(3.0, -1.0), float2(-1.0, 3.0) };\n"
        "  VOut o; o.pos = float4(p[vid], 0.0, 1.0); return o;\n"
        "}\n"
        "fragment float4 fs_solid(VOut in [[stage_in]]) {\n"
        "  return float4(0.0, 1.0, 0.0, 1.0);\n"
        "}\n";
    uint64_t lib = create_lib_src(&tw, cid, msl);
    struct kmtl_resp_hdr r_vs = create_fn_raw(&tw, cid, lib, "vs_solid");
    struct kmtl_resp_hdr r_fs = create_fn_raw(&tw, cid, lib, "fs_solid");
    assert(r_vs.status == KMTL_OK && r_fs.status == KMTL_OK);

    uint64_t rt = create_tex_2d(&tw, cid, MTL_FMT_RGBA8_UNORM, 16u, 16u, 1u, 0x5u);
    struct kmtl_render_pipeline_desc rpd = {0};
    rpd.vertex_fn_handle = r_vs.handle;
    rpd.fragment_fn_handle = r_fs.handle;
    rpd.raster_sample_count = 1u;
    rpd.flags = KMTL_RPSO_FLAG_RASTER_ENABLED;
    rpd.color_attachments[0].pixel_format = MTL_FMT_RGBA8_UNORM;
    rpd.color_attachments[0].write_mask = 0xFu;
    uint64_t rpso =
        rpc_ok(&tw, KMTL_OP_CREATE_RENDER_PIPELINE, cid, 0, 0, 0, &rpd, sizeof(rpd), NULL, 0).handle;

    cmd_stream_t cs = {0};
    struct {
      struct kmtl_cmd_begin_render_pass rp;
      struct kmtl_rp_color_attach ca;
    } brp;
    memset(&brp, 0, sizeof(brp));
    brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
    brp.rp.hdr.size = sizeof(brp);
    brp.rp.color_count = 1u;
    brp.ca.tex_handle = rt;
    brp.ca.load_action = 2u;
    brp.ca.store_action = 1u;
    brp.ca.clear_r = 1.0;
    brp.ca.clear_a = 1.0;
    cs_push(&cs, &brp, sizeof(brp));
    struct kmtl_cmd_set_state sp = {{KMTL_CMD_SET_RENDER_PIPELINE, 0, sizeof(sp)}, rpso};
    cs_push(&cs, &sp, sizeof(sp));
    struct kmtl_cmd_draw_primitives dr = {
        {KMTL_CMD_DRAW_PRIMITIVES, 0, sizeof(dr)}, 3u, 0, 0, 3, 1, 0};
    cs_push(&cs, &dr, sizeof(dr));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);

    /* Commit async (flags == 0) and immediately destroy compiling RPSO. */
    rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, 0u, 0, cs.buf, (uint32_t)cs.len, NULL, 0);
    free(cs.buf);
    rpc_ok(&tw, KMTL_OP_DESTROY_RENDER_PIPELINE, cid, rpso, 0, 0, NULL, 0, NULL, 0);

    /* Enqueue > 8 chained async buffer copies immediately behind the compiling RPSO
       to exercise deferred-drain ring growth, re-entry guard, and write-ref coherency. */
    const uint32_t n_chain = 12u;
    uint64_t bufs[13];
    uint64_t offs[13];
    for (uint32_t i = 0; i <= n_chain; i++) {
      struct kmtl_resp_hdr rb = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 256u, 0, NULL, 0, NULL, 0);
      bufs[i] = rb.handle;
      offs[i] = rb.arg0;
      memset(tw.shm + offs[i], (i == 0u) ? 0x5Au : 0x00u, 256u);
    }
    uint64_t last_seq = 0u;
    for (uint32_t i = 0; i < n_chain; i++) {
      cmd_stream_t bcs = {0};
      cs_hdr(&bcs, KMTL_CMD_BEGIN_BLIT, 0);
      struct kmtl_cmd_blit_copy cp = {
          .hdr = {.op = KMTL_CMD_BLIT_COPY_BUFFER, .size = sizeof(cp)},
          .src_handle = bufs[i],
          .src_offset = 0u,
          .dst_handle = bufs[i + 1u],
          .dst_offset = 0u,
          .size = 256u,
      };
      cs_push(&bcs, &cp, sizeof(cp));
      cs_hdr(&bcs, KMTL_CMD_END_ENCODER, 0);
      last_seq = rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, 0u, 0,
                        bcs.buf, (uint32_t)bcs.len, NULL, 0).arg0;
      free(bcs.buf);
    }

    /* Call texture getBytes directly without explicit WAIT_QUEUE to verify deferred drain. */
    uint8_t img[16 * 16 * 4];
    memset(img, 0, sizeof(img));
    tex_get_rgba8(&tw, cid, rt, 0, 16u, 16u, img);
    assert_pixel_near(img, 16u, 8u, 8u, 0, 255, 0, 255, 0, "async-rpso-destroy-readback");

    rpc_ok(&tw, KMTL_OP_WAIT_QUEUE, cid, q, last_seq, 0, NULL, 0, NULL, 0);
    const uint8_t *dst_ptr = tw.shm + offs[n_chain];
    for (uint32_t j = 0; j < 256u; j++) {
      assert(dst_ptr[j] == 0x5Au);
    }
    for (uint32_t i = 0; i <= n_chain; i++) {
      rpc_ok(&tw, KMTL_OP_DESTROY_BUFFER, cid, bufs[i], 0, 0, NULL, 0, NULL, 0);
    }

    rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, rt, 0, 0, NULL, 0, NULL, 0);
    rpc_ok(&tw, KMTL_OP_DESTROY_FUNCTION, cid, r_vs.handle, 0, 0, NULL, 0, NULL, 0);
    rpc_ok(&tw, KMTL_OP_DESTROY_FUNCTION, cid, r_fs.handle, 0, 0, NULL, 0, NULL, 0);
    rpc_ok(&tw, KMTL_OP_DESTROY_LIBRARY, cid, lib, 0, 0, NULL, 0, NULL, 0);
  } else {
    const uint32_t n_chain = 12u;
    uint64_t bufs[13];
    uint64_t offs[13];
    for (uint32_t i = 0; i <= n_chain; i++) {
      struct kmtl_resp_hdr rb = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 256u, 0, NULL, 0, NULL, 0);
      bufs[i] = rb.handle;
      offs[i] = rb.arg0;
      memset(tw.shm + offs[i], (i == 0u) ? 0x5Au : 0x00u, 256u);
    }
    uint64_t last_seq = 0u;
    for (uint32_t i = 0; i < n_chain; i++) {
      cmd_stream_t bcs = {0};
      cs_hdr(&bcs, KMTL_CMD_BEGIN_BLIT, 0);
      struct kmtl_cmd_blit_copy cp = {
          .hdr = {.op = KMTL_CMD_BLIT_COPY_BUFFER, .size = sizeof(cp)},
          .src_handle = bufs[i],
          .src_offset = 0u,
          .dst_handle = bufs[i + 1u],
          .dst_offset = 0u,
          .size = 256u,
      };
      cs_push(&bcs, &cp, sizeof(cp));
      cs_hdr(&bcs, KMTL_CMD_END_ENCODER, 0);
      last_seq = rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, 0u, 0,
                        bcs.buf, (uint32_t)bcs.len, NULL, 0).arg0;
      free(bcs.buf);
    }
    rpc_ok(&tw, KMTL_OP_WAIT_QUEUE, cid, q, last_seq, 0, NULL, 0, NULL, 0);
    const uint8_t *dst_ptr = tw.shm + offs[n_chain];
    for (uint32_t j = 0; j < 256u; j++) {
      assert(dst_ptr[j] == 0x5Au);
    }
    for (uint32_t i = 0; i <= n_chain; i++) {
      rpc_ok(&tw, KMTL_OP_DESTROY_BUFFER, cid, bufs[i], 0, 0, NULL, 0, NULL, 0);
    }
  }

  rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
  shutdown_worker_check_validation(&tw, "async-rpso-deferred-drain");
  printf("  [Async RPSO Deferred Drain] PASS (destroy-while-compiling + getBytes + >8 ring burst)\n");
}

static void astc_test_put_bits(uint8_t blk[16], uint32_t pos, uint32_t val, uint32_t count) {
  for (uint32_t i = 0u; i < count; i++) {
    uint32_t p = pos + i;
    if (p >= 128u) break;
    if ((val >> i) & 1u) blk[p >> 3] |= (uint8_t)(1u << (p & 7u));
    else blk[p >> 3] &= (uint8_t)~(1u << (p & 7u));
  }
}

static void astc_test_put_wbits(uint8_t blk[16], uint32_t spos, uint32_t val, uint32_t count) {
  for (uint32_t i = 0u; i < count; i++) {
    uint32_t bp = 127u - (spos + i);
    if ((val >> i) & 1u) blk[bp >> 3] |= (uint8_t)(1u << (bp & 7u));
    else blk[bp >> 3] &= (uint8_t)~(1u << (bp & 7u));
  }
}

static void astc_test_make_void_extent(uint8_t blk[16], uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
  memset(blk, 0, 16u);
  blk[0] = 0xFCu;
  blk[1] = 0xFDu;
  blk[2] = 0xFFu;
  blk[3] = 0xFFu;
  blk[4] = 0xFFu;
  blk[5] = 0xFFu;
  blk[6] = 0xFFu;
  blk[7] = 0xFFu;
  blk[8] = r;  blk[9] = r;
  blk[10] = g; blk[11] = g;
  blk[12] = b; blk[13] = b;
  blk[14] = a; blk[15] = a;
}

static void astc_test_make_cem12_horiz_grad(uint8_t blk[16],
                                            uint8_t r0, uint8_t g0, uint8_t b0, uint8_t a0,
                                            uint8_t r1, uint8_t g1, uint8_t b1, uint8_t a1) {
  /* 1-partition CEM 12 (RGBA Direct), 4x4 weight grid, 2-bit weights (0..3 across x=0..3). */
  memset(blk, 0, 16u);
  astc_test_put_bits(blk, 0u, 0x42u, 11u);  /* ww=4, wh=4, wrange=2 (2-bit), dp=0 */
  astc_test_put_bits(blk, 11u, 0u, 2u);     /* 1 partition */
  astc_test_put_bits(blk, 13u, 12u, 4u);    /* CEM 12 = LDR RGBA Direct (8x 8-bit endpoints) */
  uint8_t ep[8] = {r0, r1, g0, g1, b0, b1, a0, a1};
  for (uint32_t i = 0u; i < 8u; i++) {
    astc_test_put_bits(blk, 17u + i * 8u, ep[i], 8u);
  }
  for (uint32_t y = 0u; y < 4u; y++) {
    for (uint32_t x = 0u; x < 4u; x++) {
      astc_test_put_wbits(blk, (y * 4u + x) * 2u, x, 2u);
    }
  }
}

static void astc_test_upload_subrect(test_worker_t *tw,
                                     uint32_t cid,
                                     uint64_t tex_handle,
                                     uint32_t mip,
                                     uint32_t slice,
                                     uint32_t x,
                                     uint32_t y,
                                     uint32_t w,
                                     uint32_t h,
                                     uint64_t bpr,
                                     const void *data,
                                     uint32_t data_len) {
  size_t tot = sizeof(struct kmtl_tex_region_req) + data_len;
  uint8_t *buf = malloc(tot);
  assert(buf != NULL);
  struct kmtl_tex_region_req rr = {
      .x = x, .y = y, .z = 0u,
      .width = w, .height = h, .depth = 1u,
      .mipmap_level = mip, .slice = slice,
      .bytes_per_row = bpr, .bytes_per_image = data_len, .data_len = data_len,
  };
  memcpy(buf, &rr, sizeof(rr));
  memcpy(buf + sizeof(rr), data, data_len);
  rpc_ok(tw, KMTL_OP_TEXTURE_REPLACE_REGION, cid, tex_handle, 0, 0, buf, (uint32_t)tot, NULL, 0);
  free(buf);
}

static void test_e2e_astc_textures(void) {
  printf("vk_graphics_test: starting ASTC 2D LDR/sRGB fallback end-to-end test...\n");

  const char *msl =
      "#include <metal_stdlib>\n"
      "using namespace metal;\n"
      "struct VsOut { float4 pos [[position]]; };\n"
      "struct Dims { float inv_w; float inv_h; };\n"
      "vertex VsOut vs_full(uint vid [[vertex_id]]) {\n"
      "  VsOut o;\n"
      "  float2 p = (vid == 0u) ? float2(-1.0f, 3.0f)\n"
      "           : (vid == 1u) ? float2(3.0f, -1.0f) : float2(-1.0f, -1.0f);\n"
      "  o.pos = float4(p, 0.0f, 1.0f);\n"
      "  return o;\n"
      "}\n"
      "fragment float4 fs_sample(VsOut in [[stage_in]],\n"
      "                          constant Dims &d [[buffer(0)]],\n"
      "                          texture2d<float> t [[texture(0)]],\n"
      "                          sampler s [[sampler(0)]]) {\n"
      "  float2 uv = float2(in.pos.x * d.inv_w, in.pos.y * d.inv_h);\n"
      "  return t.sample(s, uv);\n"
      "}\n";

  const struct { uint32_t srgb, ldr, bw, bh; } astc_fmts[14] = {
      {186u, 204u, 4u, 4u},   {187u, 205u, 5u, 4u},   {188u, 206u, 5u, 5u},
      {189u, 207u, 6u, 5u},   {190u, 208u, 6u, 6u},   {192u, 210u, 8u, 5u},
      {193u, 211u, 8u, 6u},   {194u, 212u, 8u, 8u},   {195u, 213u, 10u, 5u},
      {196u, 214u, 10u, 6u},  {197u, 215u, 10u, 8u},  {198u, 216u, 10u, 10u},
      {199u, 217u, 12u, 10u}, {200u, 218u, 12u, 12u},
  };

  /* Exercise both exact RGBA8 backing and BC7 transcode backing (plus auto cross-backing). */
  const char *modes[2] = {"rgba8", "bc7"};
  for (int mi = 0; mi < 2; mi++) {
    assert(setenv("KIDO_VK_FORCE_SW_ASTC", "1", 1) == 0);
    assert(setenv("KIDO_VK_ASTC_BACKING", modes[mi], 1) == 0);
    test_worker_t tw;
    spawn_worker(&tw, false);
    unsetenv("KIDO_VK_FORCE_SW_ASTC");
    unsetenv("KIDO_VK_ASTC_BACKING");

    struct kmtl_device_info dinfo;
    memset(&dinfo, 0, sizeof(dinfo));
    rpc_ok(&tw, KMTL_OP_GET_DEVICE_INFO, 0, 0, 0, 0, NULL, 0, &dinfo, sizeof(dinfo));
    if ((dinfo.flags & KMTL_FEAT_GRAPHICS) == 0 || (dinfo.flags & KMTL_FEAT_NATIVE_METALLIB) == 0) {
      printf("  [ASTC %s] SKIP (graphics or libair2 unavailable)\n", modes[mi]);
      shutdown_worker_check_validation(&tw, "astc-skip");
      return;
    }

    uint32_t cid = 401u + (uint32_t)mi;
    rpc_ok(&tw, KMTL_OP_CLIENT_OPEN, cid, 0, 0, 0, NULL, 0, NULL, 0);
    uint64_t q = rpc_ok(&tw, KMTL_OP_CREATE_QUEUE, cid, 0, 0, 0, NULL, 0, NULL, 0).handle;
    uint64_t lib = create_lib_src(&tw, cid, msl);
    uint64_t fn_vs = create_fn_raw(&tw, cid, lib, "vs_full").handle;
    uint64_t fn_fs = create_fn_raw(&tw, cid, lib, "fs_sample").handle;
    struct kmtl_render_pipeline_desc rpd = {0};
    rpd.vertex_fn_handle = fn_vs;
    rpd.fragment_fn_handle = fn_fs;
    rpd.raster_sample_count = 1u;
    rpd.flags = KMTL_RPSO_FLAG_RASTER_ENABLED;
    rpd.color_attachments[0].pixel_format = 125u; /* RGBA32Float */
    rpd.color_attachments[0].write_mask = 0xFu;
    uint64_t rpso = rpc_ok(&tw, KMTL_OP_CREATE_RENDER_PIPELINE, cid, 0, 0, 0, &rpd, sizeof(rpd), NULL, 0).handle;
    struct kmtl_sampler_desc sd = {.max_anisotropy = 1u, .normalized_coordinates = 1u};
    uint64_t samp = rpc_ok(&tw, KMTL_OP_CREATE_SAMPLER, cid, 0, 0, 0, &sd, sizeof(sd), NULL, 0).handle;

    /* 1. All 14 ASTC footprints in both LDR and sRGB (28 formats total). */
    for (size_t fi = 0; fi < 14u; fi++) {
      uint32_t bw = astc_fmts[fi].bw;
      uint32_t bh = astc_fmts[fi].bh;
      uint8_t r = (uint8_t)(40u + fi * 13u);
      uint8_t g = (uint8_t)(220u - fi * 11u);
      uint8_t b = 128u;
      uint8_t a = (uint8_t)(200u + (fi % 5u) * 10u);
      uint8_t blk[16];
      astc_test_make_void_extent(blk, r, g, b, a);

      /* Linear LDR format */
      uint64_t t_ldr = create_tex_2d(&tw, cid, astc_fmts[fi].ldr, bw, bh, 1u, 0x11u);
      bc_test_upload_replace(&tw, cid, t_ldr, 0u, 0u, bw, bh, 16u, blk, 16u);
      float *px = calloc((size_t)bw * bh * 4u, sizeof(float));
      assert(px != NULL);
      bc_test_sample_to_f32(&tw, cid, q, rpso, samp, t_ldr, bw, bh, px);
      assert(fabsf(px[0] - (float)r / 255.0f) < 0.01f);
      assert(fabsf(px[1] - (float)g / 255.0f) < 0.01f);
      assert(fabsf(px[2] - (float)b / 255.0f) < 0.01f);
      assert(fabsf(px[3] - (float)a / 255.0f) < 0.01f);

      /* Exact compressed GET_BYTES readback from shadow store. */
      uint8_t rb[16] = {0};
      struct kmtl_tex_region_req gr = {
          .width = bw, .height = bh, .depth = 1u,
          .bytes_per_row = 16u, .bytes_per_image = 16u, .data_len = 16u,
      };
      rpc_ok(&tw, KMTL_OP_TEXTURE_GET_BYTES, cid, t_ldr, 0, 0, &gr, sizeof(gr), rb, 16u);
      assert(memcmp(rb, blk, 16u) == 0);

      /* sRGB textureView on linear LDR ASTC texture: mid-blue 128/255 (~0.502) -> ~0.216 linear. */
      struct kmtl_texture_desc vtd = {
          .texture_type = 2u, .pixel_format = astc_fmts[fi].srgb, .flags = KMTL_TEX_DESC_FLAG_VIEW,
          .parent_handle = t_ldr, .base_level = 0u, .level_count = 1u, .base_slice = 0u, .slice_count = 1u,
      };
      uint64_t v_srgb = rpc_ok(&tw, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &vtd, sizeof(vtd), NULL, 0).handle;
      bc_test_sample_to_f32(&tw, cid, q, rpso, samp, v_srgb, bw, bh, px);
      assert(px[2] > 0.19f && px[2] < 0.24f);
      assert(fabsf(px[3] - (float)a / 255.0f) < 0.01f);
      rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, v_srgb, 0, 0, NULL, 0, NULL, 0);
      rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, t_ldr, 0, 0, NULL, 0, NULL, 0);

      /* Direct sRGB format creation */
      uint64_t t_srgb = create_tex_2d(&tw, cid, astc_fmts[fi].srgb, bw, bh, 1u, 0x1u);
      bc_test_upload_replace(&tw, cid, t_srgb, 0u, 0u, bw, bh, 16u, blk, 16u);
      bc_test_sample_to_f32(&tw, cid, q, rpso, samp, t_srgb, bw, bh, px);
      assert(px[2] > 0.19f && px[2] < 0.24f);
      assert(fabsf(px[3] - (float)a / 255.0f) < 0.01f);
      free(px);
      rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, t_srgb, 0, 0, NULL, 0, NULL, 0);
    }

    /* 1b. Non-void-extent CEM 12 (RGBA Direct) horizontal gradient block on GPU. */
    {
      uint8_t grad_blk[16];
      astc_test_make_cem12_horiz_grad(grad_blk, 20u, 40u, 220u, 255u, 240u, 180u, 40u, 128u);
      uint64_t t_grad = create_tex_2d(&tw, cid, 204u /* ASTC_4x4_LDR */, 4u, 4u, 1u, 0x1u);
      bc_test_upload_replace(&tw, cid, t_grad, 0u, 0u, 4u, 4u, 16u, grad_blk, 16u);
      float gpx[16 * 4];
      bc_test_sample_to_f32(&tw, cid, q, rpso, samp, t_grad, 4u, 4u, gpx);
      /* x=0 -> (20,40,220,255)/255, x=3 -> (240,180,40,128)/255 */
      assert(fabsf(gpx[0] - 20.0f / 255.0f) < 0.03f && fabsf(gpx[2] - 220.0f / 255.0f) < 0.03f);
      assert(fabsf(gpx[12] - 240.0f / 255.0f) < 0.03f && fabsf(gpx[15] - 128.0f / 255.0f) < 0.03f);
      rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, t_grad, 0, 0, NULL, 0, NULL, 0);
    }

    /* 2. Non-multiple-of-block-size mipmap chain down to 1x1: 13x11 ASTC_5x5_LDR (4 mips). */
    {
      uint64_t t_mip = create_tex_2d(&tw, cid, 206u /* ASTC_5x5_LDR */, 13u, 11u, 4u, 0x1u);
      uint8_t m0[9 * 16], m1[2 * 16], m2[16], m3[16];
      uint8_t c0[16], c1[16], c2[16], c3[16];
      astc_test_make_void_extent(c0, 240u, 20u, 20u, 255u);
      astc_test_make_void_extent(c1, 20u, 240u, 20u, 255u);
      astc_test_make_void_extent(c2, 20u, 20u, 240u, 255u);
      astc_test_make_void_extent(c3, 240u, 240u, 20u, 128u);
      for (int i = 0; i < 9; i++) memcpy(m0 + i * 16, c0, 16u);
      for (int i = 0; i < 2; i++) memcpy(m1 + i * 16, c1, 16u);
      memcpy(m2, c2, 16u);
      memcpy(m3, c3, 16u);
      bc_test_upload_replace(&tw, cid, t_mip, 0u, 0u, 13u, 11u, 3u * 16u, m0, sizeof(m0));
      bc_test_upload_replace(&tw, cid, t_mip, 1u, 0u, 6u, 5u, 2u * 16u, m1, sizeof(m1));
      bc_test_upload_replace(&tw, cid, t_mip, 2u, 0u, 3u, 2u, 16u, m2, sizeof(m2));
      bc_test_upload_replace(&tw, cid, t_mip, 3u, 0u, 1u, 1u, 16u, m3, sizeof(m3));

      const uint32_t mw[4] = {13u, 6u, 3u, 1u};
      const uint32_t mh[4] = {11u, 5u, 2u, 1u};
      const uint8_t exp_rgb[4][4] = {
          {240u, 20u, 20u, 255u}, {20u, 240u, 20u, 255u},
          {20u, 20u, 240u, 255u}, {240u, 240u, 20u, 128u},
      };
      for (uint32_t lv = 0u; lv < 4u; lv++) {
        struct kmtl_texture_desc vtd = {
            .texture_type = 2u, .pixel_format = 206u, .flags = KMTL_TEX_DESC_FLAG_VIEW,
            .parent_handle = t_mip, .base_level = lv, .level_count = 1u, .base_slice = 0u, .slice_count = 1u,
        };
        uint64_t vm = rpc_ok(&tw, KMTL_OP_CREATE_TEXTURE, cid, 0, 0, 0, &vtd, sizeof(vtd), NULL, 0).handle;
        float *px = calloc((size_t)mw[lv] * mh[lv] * 4u, sizeof(float));
        assert(px != NULL);
        bc_test_sample_to_f32(&tw, cid, q, rpso, samp, vm, mw[lv], mh[lv], px);
        size_t last = ((size_t)mw[lv] * mh[lv] - 1u) * 4u;
        assert(fabsf(px[last + 0] - (float)exp_rgb[lv][0] / 255.0f) < 0.01f);
        assert(fabsf(px[last + 1] - (float)exp_rgb[lv][1] / 255.0f) < 0.01f);
        assert(fabsf(px[last + 2] - (float)exp_rgb[lv][2] / 255.0f) < 0.01f);
        assert(fabsf(px[last + 3] - (float)exp_rgb[lv][3] / 255.0f) < 0.01f);
        free(px);
        rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, vm, 0, 0, NULL, 0, NULL, 0);
      }
      rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, t_mip, 0, 0, NULL, 0, NULL, 0);
    }

    /* 3. Partial non-4x4 ASTC update at (5,5) in 10x10 ASTC_5x5_LDR (crosses 4x4 BC7 block boundary). */
    {
      uint64_t t_sub = create_tex_2d(&tw, cid, 206u /* ASTC_5x5_LDR */, 10u, 10u, 1u, 0x1u);
      uint8_t red[16], grn[16], init4[64];
      astc_test_make_void_extent(red, 230u, 20u, 20u, 255u);
      astc_test_make_void_extent(grn, 20u, 230u, 20u, 255u);
      for (int i = 0; i < 4; i++) memcpy(init4 + i * 16, red, 16u);
      bc_test_upload_replace(&tw, cid, t_sub, 0u, 0u, 10u, 10u, 32u, init4, sizeof(init4));
      astc_test_upload_subrect(&tw, cid, t_sub, 0u, 0u, 5u, 5u, 5u, 5u, 16u, grn, 16u);

      float px10[10 * 10 * 4];
      bc_test_sample_to_f32(&tw, cid, q, rpso, samp, t_sub, 10u, 10u, px10);
      size_t idx44 = (4u * 10u + 4u) * 4u;
      size_t idx55 = (5u * 10u + 5u) * 4u;
      size_t idx99 = (9u * 10u + 9u) * 4u;
      assert(px10[idx44 + 0] > 0.85f && px10[idx44 + 1] < 0.15f);
      assert(px10[idx55 + 0] < 0.15f && px10[idx55 + 1] > 0.85f);
      assert(px10[idx99 + 0] < 0.15f && px10[idx99 + 1] > 0.85f);

      uint8_t rb[16] = {0};
      struct kmtl_tex_region_req gr = {
          .x = 5u, .y = 5u, .width = 5u, .height = 5u, .depth = 1u,
          .bytes_per_row = 16u, .bytes_per_image = 16u, .data_len = 16u,
      };
      rpc_ok(&tw, KMTL_OP_TEXTURE_GET_BYTES, cid, t_sub, 0, 0, &gr, sizeof(gr), rb, 16u);
      assert(memcmp(rb, grn, 16u) == 0);
      rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, t_sub, 0, 0, NULL, 0, NULL, 0);
    }

    /* 4. BLIT B2T (padded bytes_per_row=64) + T2B exact ASTC readback. */
    {
      uint8_t src_pad[64 * 2];
      memset(src_pad, 0xCC, sizeof(src_pad));
      uint8_t c0[16], c1[16], c2[16], c3[16];
      astc_test_make_void_extent(c0, 10u, 20u, 240u, 255u);
      astc_test_make_void_extent(c1, 240u, 10u, 20u, 255u);
      astc_test_make_void_extent(c2, 20u, 240u, 10u, 255u);
      astc_test_make_void_extent(c3, 240u, 240u, 240u, 180u);
      memcpy(src_pad + 0, c0, 16u);
      memcpy(src_pad + 16, c1, 16u);
      memcpy(src_pad + 64, c2, 16u);
      memcpy(src_pad + 80, c3, 16u);
      uint64_t t_blit = create_tex_2d(&tw, cid, 211u /* ASTC_8x6_LDR */, 16u, 12u, 1u, 0x1u);
      bc_test_upload_blit(&tw, cid, q, t_blit, 0u, 0u, 16u, 12u, 64u, src_pad, sizeof(src_pad));

      struct kmtl_resp_hdr rb_buf = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 4096u, 0, NULL, 0, NULL, 0);
      memset(tw.shm + rb_buf.arg0, 0, 4096u);
      cmd_stream_t cs = {0};
      cs_hdr(&cs, KMTL_CMD_BEGIN_BLIT, 0);
      struct kmtl_cmd_blit_buf_tex tb = {
          .hdr = {KMTL_CMD_BLIT_COPY_TEXTURE_TO_BUFFER, 0, sizeof(tb)},
          .buf_handle = rb_buf.handle,
          .tex_handle = t_blit,
          .buf_offset = 0u,
          .bytes_per_row = 32u,
          .bytes_per_image = 64u,
          .w = 16u, .h = 12u, .d = 1u,
      };
      cs_push(&cs, &tb, sizeof(tb));
      cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
      rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
             cs.buf, (uint32_t)cs.len, NULL, 0);
      free(cs.buf);
      assert(memcmp(tw.shm + rb_buf.arg0 + 0, c0, 16u) == 0);
      assert(memcmp(tw.shm + rb_buf.arg0 + 16, c1, 16u) == 0);
      assert(memcmp(tw.shm + rb_buf.arg0 + 32, c2, 16u) == 0);
      assert(memcmp(tw.shm + rb_buf.arg0 + 48, c3, 16u) == 0);
      rpc_ok(&tw, KMTL_OP_DESTROY_BUFFER, cid, rb_buf.handle, 0, 0, NULL, 0, NULL, 0);
      rpc_ok(&tw, KMTL_OP_DESTROY_TEXTURE, cid, t_blit, 0, 0, NULL, 0, NULL, 0);
    }

    rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
    shutdown_worker_check_validation(&tw, mi == 0 ? "astc-rgba8" : "astc-bc7");
    printf("  [ASTC %s] PASS (all 28 formats, CEM12 gradient, non-aligned mips to 1x1, partial 5x5 subrect, B2T/T2B/GET_BYTES)\n",
           modes[mi]);
  }

  /* 5. Cross-backing T2T (32x32 RGBA8 -> 64x64 BC7 under auto) + compact KMST checkpoint & lazy restore. */
  assert(setenv("KIDO_VK_FORCE_SW_ASTC", "1", 1) == 0);
  assert(setenv("KIDO_VK_ASTC_BACKING", "auto", 1) == 0);
  test_worker_t tw_auto;
  spawn_worker(&tw_auto, false);
  unsetenv("KIDO_VK_FORCE_SW_ASTC");
  unsetenv("KIDO_VK_ASTC_BACKING");

  uint32_t cid = 403u;
  rpc_ok(&tw_auto, KMTL_OP_CLIENT_OPEN, cid, 0, 0, 0, NULL, 0, NULL, 0);
  uint64_t q = rpc_ok(&tw_auto, KMTL_OP_CREATE_QUEUE, cid, 0, 0, 0, NULL, 0, NULL, 0).handle;
  uint64_t lib = create_lib_src(&tw_auto, cid, msl);
  uint64_t fn_vs = create_fn_raw(&tw_auto, cid, lib, "vs_full").handle;
  uint64_t fn_fs = create_fn_raw(&tw_auto, cid, lib, "fs_sample").handle;
  struct kmtl_render_pipeline_desc rpd = {0};
  rpd.vertex_fn_handle = fn_vs;
  rpd.fragment_fn_handle = fn_fs;
  rpd.raster_sample_count = 1u;
  rpd.flags = KMTL_RPSO_FLAG_RASTER_ENABLED;
  rpd.color_attachments[0].pixel_format = 125u;
  rpd.color_attachments[0].write_mask = 0xFu;
  uint64_t rpso = rpc_ok(&tw_auto, KMTL_OP_CREATE_RENDER_PIPELINE, cid, 0, 0, 0, &rpd, sizeof(rpd), NULL, 0).handle;
  struct kmtl_sampler_desc sd = {.max_anisotropy = 1u, .normalized_coordinates = 1u};
  uint64_t samp = rpc_ok(&tw_auto, KMTL_OP_CREATE_SAMPLER, cid, 0, 0, 0, &sd, sizeof(sd), NULL, 0).handle;

  /* 32x32 (< 4096 px -> RGBA8) copied into 64x64 (>= 4096 px -> BC7) via BLIT T2T. */
  uint64_t t_small = create_tex_2d(&tw_auto, cid, 204u /* ASTC_4x4_LDR */, 32u, 32u, 1u, 0x1u);
  uint64_t t_large = create_tex_2d(&tw_auto, cid, 186u /* ASTC_4x4_sRGB */, 64u, 64u, 1u, 0x1u);
  uint8_t blk_small[64 * 16];
  uint8_t c_mid[16];
  astc_test_make_void_extent(c_mid, 128u, 200u, 64u, 255u);
  for (int i = 0; i < 64; i++) memcpy(blk_small + i * 16, c_mid, 16u);
  bc_test_upload_replace(&tw_auto, cid, t_small, 0u, 0u, 32u, 32u, 8u * 16u, blk_small, sizeof(blk_small));
  {
    cmd_stream_t cs = {0};
    cs_hdr(&cs, KMTL_CMD_BEGIN_BLIT, 0);
    struct kmtl_cmd_blit_tex_tex tt = {
        .hdr = {KMTL_CMD_BLIT_COPY_TEXTURE_TO_TEXTURE, 0, sizeof(tt)},
        .src_handle = t_small, .dst_handle = t_large,
        .w = 32u, .h = 32u, .d = 1u,
    };
    cs_push(&cs, &tt, sizeof(tt));
    cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
    rpc_ok(&tw_auto, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0,
           cs.buf, (uint32_t)cs.len, NULL, 0);
    free(cs.buf);
  }
  float *px64 = calloc(64u * 64u * 4u, sizeof(float));
  assert(px64 != NULL);
  bc_test_sample_to_f32(&tw_auto, cid, q, rpso, samp, t_large, 64u, 64u, px64);
  assert(px64[0] > 0.19f && px64[0] < 0.24f && px64[3] > 0.99f);
  free(px64);
  rpc_ok(&tw_auto, KMTL_OP_DESTROY_TEXTURE, cid, t_small, 0, 0, NULL, 0, NULL, 0);
  rpc_ok(&tw_auto, KMTL_OP_DESTROY_TEXTURE, cid, t_large, 0, 0, NULL, 0, NULL, 0);

  /* Compact 128x128 ASTC_8x8_LDR (4 KB compressed vs 64 KB RGBA8) + KMST lazy restore. */
  uint64_t t_ckpt = create_tex_2d(&tw_auto, cid, 212u /* ASTC_8x8_LDR */, 128u, 128u, 1u, 0x1u);
  uint8_t blk_128[256 * 16];
  uint8_t c_ckpt[16];
  astc_test_make_void_extent(c_ckpt, 90u, 180u, 220u, 255u);
  for (int i = 0; i < 256; i++) memcpy(blk_128 + i * 16, c_ckpt, 16u);
  bc_test_upload_replace(&tw_auto, cid, t_ckpt, 0u, 0u, 128u, 128u, 16u * 16u, blk_128, sizeof(blk_128));

  uint8_t *kmst_blob = NULL;
  uint32_t kmst_len = 0u;
  struct kmtl_resp_hdr ck = vmm_frame_call(&tw_auto, 3u, 0u, 0u, NULL, 0, &kmst_blob, &kmst_len);
  assert(ck.status == KMTL_OK && kmst_blob != NULL && kmst_len >= 64u);
  assert(kmst_len < 32768u);

  assert(setenv("KIDO_VK_FORCE_SW_ASTC", "1", 1) == 0);
  assert(setenv("KIDO_VK_ASTC_BACKING", "bc7", 1) == 0);
  test_worker_t tw_rst;
  spawn_worker_with_shm(&tw_rst, false, tw_auto.shm, tw_auto.shm_size);
  unsetenv("KIDO_VK_FORCE_SW_ASTC");
  unsetenv("KIDO_VK_ASTC_BACKING");
  struct kmtl_resp_hdr rs = vmm_frame_call(&tw_rst, 4u, 0u, 0u, kmst_blob, kmst_len, NULL, NULL);
  assert(rs.status == KMTL_OK && rs.arg0 > 0);
  free(kmst_blob);

  /* Immediate GET_BYTES before any GPU draw returns exact compressed ASTC blocks from lazy shadow. */
  uint8_t rb_128[256 * 16];
  memset(rb_128, 0, sizeof(rb_128));
  struct kmtl_tex_region_req gr128 = {
      .width = 128u, .height = 128u, .depth = 1u,
      .bytes_per_row = 16u * 16u, .bytes_per_image = sizeof(rb_128), .data_len = sizeof(rb_128),
  };
  rpc_ok(&tw_rst, KMTL_OP_TEXTURE_GET_BYTES, cid, t_ckpt, 0, 0, &gr128, sizeof(gr128), rb_128, sizeof(rb_128));
  assert(memcmp(rb_128, blk_128, sizeof(blk_128)) == 0);

  /* GPU sample triggers lazy ASTC->BC7 materialization and renders exact color. */
  float *px128 = calloc(128u * 128u * 4u, sizeof(float));
  assert(px128 != NULL);
  bc_test_sample_to_f32(&tw_rst, cid, q, rpso, samp, t_ckpt, 128u, 128u, px128);
  assert(fabsf(px128[0] - 90.0f / 255.0f) < 0.01f);
  assert(fabsf(px128[1] - 180.0f / 255.0f) < 0.01f);
  assert(fabsf(px128[2] - 220.0f / 255.0f) < 0.01f);
  assert(fabsf(px128[3] - 1.0f) < 0.01f);
  free(px128);

  rpc_ok(&tw_rst, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
  shutdown_worker_check_validation(&tw_rst, "astc-lazy-restore");
  rpc_ok(&tw_auto, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
  shutdown_worker_check_validation(&tw_auto, "astc-auto");
  printf("  [ASTC auto+kmst] PASS (cross-backing T2T RGBA8->BC7, compact %u B KMST, lazy restore)\n",
         kmst_len);
}

static void test_e2e_a8_gpu_blit(void) {
  test_worker_t tw;
  spawn_worker(&tw, false);
  const uint32_t cid = 1u;
  rpc_ok(&tw, KMTL_OP_CLIENT_OPEN, cid, 0, 0, 0, NULL, 0, NULL, 0);
  uint64_t q = rpc_ok(&tw, KMTL_OP_CREATE_QUEUE, cid, 0, 0, 0, NULL, 0, NULL, 0).handle;

  /* Async GPU A8Unorm buffer-to-texture blit from both shared and private VRAM buffers
   * using non-4-byte-aligned buffer offset (5), odd width (13x7), and padded stride (23). */
  const uint32_t tw_w = 32u, tw_h = 16u;
  const uint32_t rw = 13u, rh = 7u, bpr = 23u, boff = 5u;
  uint64_t a8_tex = create_tex_2d(&tw, cid, 1u /* A8Unorm */, tw_w, tw_h, 1u, 0x3u);
  struct kmtl_resp_hdr b_sh =
      rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 4096u, 0u /* shared */, NULL, 0, NULL, 0);
  struct kmtl_resp_hdr b_pr_stg =
      rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 4096u, 0u /* shared */, NULL, 0, NULL, 0);
  struct kmtl_resp_hdr b_pr =
      rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 4096u, (2u << 4) /* private */, NULL, 0, NULL, 0);

  uint8_t sh_src[256];
  uint8_t pr_src[256];
  memset(sh_src, 0xAA, sizeof(sh_src));
  memset(pr_src, 0x55, sizeof(pr_src));
  for (uint32_t y = 0u; y < rh; y++) {
    for (uint32_t x = 0u; x < rw; x++) {
      sh_src[boff + y * bpr + x] = (uint8_t)((17u + y * 29u + x * 7u) & 0xFFu);
      pr_src[boff + y * bpr + x] = (uint8_t)((203u - y * 19u + x * 11u) & 0xFFu);
    }
  }
  memcpy(tw.shm + b_sh.arg0, sh_src, sizeof(sh_src));
  memcpy(tw.shm + b_pr_stg.arg0, pr_src, sizeof(pr_src));

  cmd_stream_t cs = {0};
  cs_hdr(&cs, KMTL_CMD_BEGIN_BLIT, 0);
  struct kmtl_cmd_blit_copy bcopy = {
      .hdr = {KMTL_CMD_BLIT_COPY_BUFFER, 0, sizeof(bcopy)},
      .src_handle = b_pr_stg.handle,
      .src_offset = 0u,
      .dst_handle = b_pr.handle,
      .dst_offset = 0u,
      .size = (uint64_t)sizeof(pr_src),
  };
  cs_push(&cs, &bcopy, sizeof(bcopy));
  struct kmtl_cmd_blit_buf_tex bt1 = {
      .hdr = {KMTL_CMD_BLIT_COPY_BUFFER_TO_TEXTURE, 0, sizeof(bt1)},
      .buf_handle = b_sh.handle,
      .buf_offset = boff,
      .bytes_per_row = bpr,
      .bytes_per_image = bpr * rh,
      .tex_handle = a8_tex,
      .slice = 0u,
      .level = 0u,
      .ox = 2u,
      .oy = 3u,
      .oz = 0u,
      .w = rw,
      .h = rh,
      .d = 1u,
  };
  struct kmtl_cmd_blit_buf_tex bt2 = bt1;
  bt2.buf_handle = b_pr.handle;
  bt2.ox = 17u;
  bt2.oy = 5u;
  cs_push(&cs, &bt1, sizeof(bt1));
  cs_push(&cs, &bt2, sizeof(bt2));
  cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);
  rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, cs.buf,
         (uint32_t)cs.len, NULL, 0);
  free(cs.buf);

  uint8_t got_a8[32 * 16];
  memset(got_a8, 0xCC, sizeof(got_a8));
  struct kmtl_tex_region_req rr = {
      .x = 0, .y = 0, .z = 0, .width = tw_w, .height = tw_h, .depth = 1,
      .mipmap_level = 0, .slice = 0, .bytes_per_row = tw_w,
      .bytes_per_image = tw_w * tw_h, .data_len = tw_w * tw_h,
  };
  rpc_ok(&tw, KMTL_OP_TEXTURE_GET_BYTES, cid, a8_tex, 0, 0, &rr, sizeof(rr), got_a8, sizeof(got_a8));
  for (uint32_t y = 0u; y < tw_h; y++) {
    for (uint32_t x = 0u; x < tw_w; x++) {
      uint8_t exp = 0u;
      if (x >= 2u && x < 2u + rw && y >= 3u && y < 3u + rh) {
        exp = sh_src[boff + (y - 3u) * bpr + (x - 2u)];
      } else if (x >= 17u && x < 17u + rw && y >= 5u && y < 5u + rh) {
        exp = pr_src[boff + (y - 5u) * bpr + (x - 17u)];
      }
      if (got_a8[y * tw_w + x] != exp) {
        fprintf(stderr, "A8Unorm GPU blit mismatch at (%u,%u): got 0x%02x expected 0x%02x\n",
                x, y, got_a8[y * tw_w + x], exp);
        assert(0);
      }
    }
  }

  rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
  shutdown_worker_check_validation(&tw, "a8-gpu-blit");
  printf("vk_graphics_test: A8Unorm async GPU buffer-to-texture blit OK\n");
}

static void test_e2e_compute_bind_cache_and_storage_pingpong(void) {
  test_worker_t tw;
  spawn_worker(&tw, false);
  const uint32_t cid = 1u;
  rpc_ok(&tw, KMTL_OP_CLIENT_OPEN, cid, 0, 0, 0, NULL, 0, NULL, 0);
  struct kmtl_device_info dinfo;
  memset(&dinfo, 0, sizeof(dinfo));
  rpc_ok(&tw, KMTL_OP_GET_DEVICE_INFO, cid, 0, 0, 0, NULL, 0, &dinfo, sizeof(dinfo));
  if ((dinfo.flags & KMTL_FEAT_NATIVE_METALLIB) == 0u) {
    rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
    shutdown_worker_check_validation(&tw, "compute-bind-cache-skip");
    printf("vk_graphics_test: SKIP compute bind-cache/storage ping-pong (libair2 unavailable)\n");
    return;
  }

  uint64_t q = rpc_ok(&tw, KMTL_OP_CREATE_QUEUE, cid, 0, 0, 0, NULL, 0, NULL, 0).handle;
  const char *msl =
      "#include <metal_stdlib>\n"
      "using namespace metal;\n"
      "kernel void k_fill_tex(device const float *v [[buffer(0)]],\n"
      "                       texture2d<float, access::write> out_t [[texture(0)]],\n"
      "                       uint2 gid [[thread_position_in_grid]]) {\n"
      "  out_t.write(float4(v[0], 0.25f, 0.5f, 1.0f), gid);\n"
      "}\n"
      "kernel void k_read_tex(device float4 *out_b [[buffer(0)]],\n"
      "                       texture2d<float, access::sample> in_t [[texture(0)]],\n"
      "                       sampler smp [[sampler(0)]],\n"
      "                       uint gid [[thread_position_in_grid]]) {\n"
      "  if (gid == 0) out_b[0] = in_t.sample(smp, float2(0.5f, 0.5f));\n"
      "}\n";
  uint64_t lib = create_lib_src(&tw, cid, msl);
  struct kmtl_resp_hdr r_kf = create_fn_raw(&tw, cid, lib, "k_fill_tex");
  struct kmtl_resp_hdr r_kr = create_fn_raw(&tw, cid, lib, "k_read_tex");
  assert(r_kf.status == KMTL_OK && r_kr.status == KMTL_OK);
  uint64_t pso_f =
      rpc_ok(&tw, KMTL_OP_CREATE_COMPUTE_PIPELINE, cid, r_kf.handle, 0, 0, NULL, 0, NULL, 0).handle;
  uint64_t pso_r =
      rpc_ok(&tw, KMTL_OP_CREATE_COMPUTE_PIPELINE, cid, r_kr.handle, 0, 0, NULL, 0, NULL, 0).handle;
  uint64_t rw_tex = create_tex_2d(&tw, cid, MTL_FMT_RGBA8_UNORM, 4u, 4u, 1u, 0x3u);
  struct kmtl_sampler_desc sd = {.max_anisotropy = 1u, .normalized_coordinates = 1u};
  uint64_t smp = rpc_ok(&tw, KMTL_OP_CREATE_SAMPLER, cid, 0, 0, 0, &sd, sizeof(sd), NULL, 0).handle;
  struct kmtl_resp_hdr b_v1 = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 4096u, 0u, NULL, 0, NULL, 0);
  struct kmtl_resp_hdr b_v2 = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 4096u, 0u, NULL, 0, NULL, 0);
  struct kmtl_resp_hdr b_o1 = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 4096u, 0u, NULL, 0, NULL, 0);
  struct kmtl_resp_hdr b_o2 = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 4096u, 0u, NULL, 0, NULL, 0);
  *(float *)(tw.shm + b_v1.arg0) = 0.75f;
  *(float *)(tw.shm + b_v2.arg0) = 0.25f;

  cmd_stream_t ccs = {0};
  struct kmtl_cmd_set_pipeline sp1 = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(sp1)}, pso_f};
  struct kmtl_cmd_set_buffer sb1 = {{KMTL_CMD_SET_BUFFER, 0, sizeof(sb1)}, 0, 0, b_v1.handle, 0};
  struct kmtl_cmd_set_texture st1 = {{KMTL_CMD_SET_COMPUTE_TEXTURE, 0, sizeof(st1)}, 0, 0, rw_tex};
  struct kmtl_cmd_dispatch dp4 = {{KMTL_CMD_DISPATCH_THREADS, 0, sizeof(dp4)}, 4, 4, 1, 4, 4, 1};
  cs_hdr(&ccs, KMTL_CMD_BEGIN_COMPUTE, 0);
  cs_push(&ccs, &sp1, sizeof(sp1));
  cs_push(&ccs, &sb1, sizeof(sb1));
  cs_push(&ccs, &st1, sizeof(st1));
  cs_push(&ccs, &dp4, sizeof(dp4));
  cs_hdr(&ccs, KMTL_CMD_END_ENCODER, 0);

  struct kmtl_cmd_set_pipeline sp2 = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(sp2)}, pso_r};
  struct kmtl_cmd_set_buffer sb2 = {{KMTL_CMD_SET_BUFFER, 0, sizeof(sb2)}, 0, 0, b_o1.handle, 0};
  struct kmtl_cmd_set_sampler ss2 = {{KMTL_CMD_SET_COMPUTE_SAMPLER, 0, sizeof(ss2)}, 0, 0, smp, 0.0f, 0.0f};
  struct kmtl_cmd_dispatch dp1 = {{KMTL_CMD_DISPATCH_THREADS, 0, sizeof(dp1)}, 1, 1, 1, 1, 1, 1};
  for (int rep = 0; rep < 2; rep++) {
    cs_hdr(&ccs, KMTL_CMD_BEGIN_COMPUTE, 0);
    cs_push(&ccs, &sp2, sizeof(sp2));
    cs_push(&ccs, &sb2, sizeof(sb2));
    cs_push(&ccs, &st1, sizeof(st1));
    cs_push(&ccs, &ss2, sizeof(ss2));
    cs_push(&ccs, &dp1, sizeof(dp1));
    cs_hdr(&ccs, KMTL_CMD_END_ENCODER, 0);
  }

  cs_hdr(&ccs, KMTL_CMD_BEGIN_COMPUTE, 0);
  struct kmtl_cmd_set_buffer sb4 = {{KMTL_CMD_SET_BUFFER, 0, sizeof(sb4)}, 0, 0, b_v2.handle, 0};
  cs_push(&ccs, &sp1, sizeof(sp1));
  cs_push(&ccs, &sb4, sizeof(sb4));
  cs_push(&ccs, &st1, sizeof(st1));
  cs_push(&ccs, &dp4, sizeof(dp4));
  cs_hdr(&ccs, KMTL_CMD_END_ENCODER, 0);

  cs_hdr(&ccs, KMTL_CMD_BEGIN_COMPUTE, 0);
  struct kmtl_cmd_set_buffer sb5 = {{KMTL_CMD_SET_BUFFER, 0, sizeof(sb5)}, 0, 0, b_o2.handle, 0};
  cs_push(&ccs, &sp2, sizeof(sp2));
  cs_push(&ccs, &sb5, sizeof(sb5));
  cs_push(&ccs, &st1, sizeof(st1));
  cs_push(&ccs, &ss2, sizeof(ss2));
  cs_push(&ccs, &dp1, sizeof(dp1));
  cs_hdr(&ccs, KMTL_CMD_END_ENCODER, 0);

  rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, ccs.buf,
         (uint32_t)ccs.len, NULL, 0);
  free(ccs.buf);

  const float *o1 = (const float *)(tw.shm + b_o1.arg0);
  const float *o2 = (const float *)(tw.shm + b_o2.arg0);
  assert(fabsf(o1[0] - 0.75f) < 0.02f && fabsf(o1[1] - 0.25f) < 0.02f &&
         fabsf(o1[2] - 0.50f) < 0.02f && fabsf(o1[3] - 1.00f) < 0.02f);
  assert(fabsf(o2[0] - 0.25f) < 0.02f && fabsf(o2[1] - 0.25f) < 0.02f &&
         fabsf(o2[2] - 0.50f) < 0.02f && fabsf(o2[3] - 1.00f) < 0.02f);

  rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
  shutdown_worker_check_validation(&tw, "compute-bind-cache");
  printf("vk_graphics_test: compute bind-cache and GENERAL storage texture ping-pong OK\n");
}

static void test_e2e_setbytes_ro_const_and_promotion(void) {
  test_worker_t tw;
  spawn_worker(&tw, false);
  const uint32_t cid = 1u;
  rpc_ok(&tw, KMTL_OP_CLIENT_OPEN, cid, 0, 0, 0, NULL, 0, NULL, 0);
  struct kmtl_device_info dinfo;
  memset(&dinfo, 0, sizeof(dinfo));
  rpc_ok(&tw, KMTL_OP_GET_DEVICE_INFO, cid, 0, 0, 0, NULL, 0, &dinfo, sizeof(dinfo));
  if ((dinfo.flags & KMTL_FEAT_NATIVE_METALLIB) == 0u) {
    rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
    shutdown_worker_check_validation(&tw, "setbytes-ro-const-skip");
    printf("vk_graphics_test: SKIP setBytes ro_const/promotion (libair2 unavailable)\n");
    return;
  }

  uint64_t q = rpc_ok(&tw, KMTL_OP_CREATE_QUEUE, cid, 0, 0, 0, NULL, 0, NULL, 0).handle;
  const char *sb_msl =
      "#include <metal_stdlib>\n"
      "using namespace metal;\n"
      "kernel void k_ro_read(device const uint *in_b [[buffer(0)]],\n"
      "                      device uint *out_b [[buffer(1)]],\n"
      "                      uint gid [[thread_position_in_grid]]) {\n"
      "  if (gid == 0) out_b[0] = in_b[0];\n"
      "}\n"
      "kernel void k_rw_mut(device uint *io_b [[buffer(0)]],\n"
      "                     uint gid [[thread_position_in_grid]]) {\n"
      "  if (gid == 0) io_b[0] = 0xDEADBEEFu;\n"
      "}\n";
  uint64_t sb_lib = create_lib_src(&tw, cid, sb_msl);
  struct kmtl_resp_hdr r_ro = create_fn_raw(&tw, cid, sb_lib, "k_ro_read");
  struct kmtl_resp_hdr r_rw = create_fn_raw(&tw, cid, sb_lib, "k_rw_mut");
  assert(r_ro.status == KMTL_OK && r_rw.status == KMTL_OK);
  uint64_t pso_ro =
      rpc_ok(&tw, KMTL_OP_CREATE_COMPUTE_PIPELINE, cid, r_ro.handle, 0, 0, NULL, 0, NULL, 0).handle;
  uint64_t pso_rw =
      rpc_ok(&tw, KMTL_OP_CREATE_COMPUTE_PIPELINE, cid, r_rw.handle, 0, 0, NULL, 0, NULL, 0).handle;
  struct kmtl_resp_hdr b_r1 = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 4096u, 0u, NULL, 0, NULL, 0);
  struct kmtl_resp_hdr b_r2 = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 4096u, 0u, NULL, 0, NULL, 0);
  struct kmtl_resp_hdr b_r3 = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 4096u, 0u, NULL, 0, NULL, 0);
  const uint32_t magic_val[4] = {0x11223344u, 0x55667788u, 0x99AABBu, 0xCCDDEEFFu};

  cmd_stream_t scs = {0};
  struct {
    struct kmtl_cmd_set_bytes hdr;
    uint32_t payload[4];
  } sb_rec;
  sb_rec.hdr.hdr = (struct kmtl_cmd_hdr){KMTL_CMD_SET_BYTES, 0, sizeof(sb_rec)};
  sb_rec.hdr.index = 0u;
  sb_rec.hdr.length = sizeof(magic_val);
  memcpy(sb_rec.payload, magic_val, sizeof(magic_val));
  struct kmtl_cmd_set_pipeline sp_ro = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(sp_ro)}, pso_ro};
  struct kmtl_cmd_set_pipeline sp_rw = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(sp_rw)}, pso_rw};
  struct kmtl_cmd_set_buffer so1 = {{KMTL_CMD_SET_BUFFER, 0, sizeof(so1)}, 1, 0, b_r1.handle, 0};
  struct kmtl_cmd_set_buffer so2 = {{KMTL_CMD_SET_BUFFER, 0, sizeof(so2)}, 1, 0, b_r2.handle, 0};
  struct kmtl_cmd_set_buffer so3 = {{KMTL_CMD_SET_BUFFER, 0, sizeof(so3)}, 1, 0, b_r3.handle, 0};
  struct kmtl_cmd_dispatch dp1 = {{KMTL_CMD_DISPATCH_THREADS, 0, sizeof(dp1)}, 1, 1, 1, 1, 1, 1};

  cs_hdr(&scs, KMTL_CMD_BEGIN_COMPUTE, 0);
  cs_push(&scs, &sp_ro, sizeof(sp_ro));
  cs_push(&scs, &sb_rec, sizeof(sb_rec));
  cs_push(&scs, &so1, sizeof(so1));
  cs_push(&scs, &dp1, sizeof(dp1));
  cs_hdr(&scs, KMTL_CMD_END_ENCODER, 0);

  cs_hdr(&scs, KMTL_CMD_BEGIN_COMPUTE, 0);
  cs_push(&scs, &sp_ro, sizeof(sp_ro));
  cs_push(&scs, &sb_rec, sizeof(sb_rec));
  cs_push(&scs, &so2, sizeof(so2));
  cs_push(&scs, &dp1, sizeof(dp1));
  cs_push(&scs, &sp_rw, sizeof(sp_rw));
  cs_push(&scs, &dp1, sizeof(dp1));
  cs_hdr(&scs, KMTL_CMD_END_ENCODER, 0);

  cs_hdr(&scs, KMTL_CMD_BEGIN_COMPUTE, 0);
  cs_push(&scs, &sp_ro, sizeof(sp_ro));
  cs_push(&scs, &sb_rec, sizeof(sb_rec));
  cs_push(&scs, &so3, sizeof(so3));
  cs_push(&scs, &dp1, sizeof(dp1));
  cs_hdr(&scs, KMTL_CMD_END_ENCODER, 0);

  rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, scs.buf,
         (uint32_t)scs.len, NULL, 0);
  free(scs.buf);

  assert(*(const uint32_t *)(tw.shm + b_r1.arg0) == 0x11223344u);
  assert(*(const uint32_t *)(tw.shm + b_r2.arg0) == 0x11223344u);
  assert(*(const uint32_t *)(tw.shm + b_r3.arg0) == 0x11223344u);

  *(uint32_t *)(tw.shm + b_r1.arg0) = 0u;
  cmd_stream_t scs2 = {0};
  cs_hdr(&scs2, KMTL_CMD_BEGIN_COMPUTE, 0);
  cs_push(&scs2, &sp_ro, sizeof(sp_ro));
  cs_push(&scs2, &sb_rec, sizeof(sb_rec));
  cs_push(&scs2, &so1, sizeof(so1));
  cs_push(&scs2, &dp1, sizeof(dp1));
  cs_hdr(&scs2, KMTL_CMD_END_ENCODER, 0);
  rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, scs2.buf,
         (uint32_t)scs2.len, NULL, 0);
  free(scs2.buf);
  assert(*(const uint32_t *)(tw.shm + b_r1.arg0) == 0x11223344u);

  rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
  shutdown_worker_check_validation(&tw, "setbytes-ro-const");
  printf("vk_graphics_test: setBytes ro_const cache and writable promotion isolation OK\n");
}

static void test_e2e_compute_push_constants_across_render_pass(void) {
  test_worker_t tw;
  spawn_worker(&tw, false);
  const uint32_t cid = 1u;
  rpc_ok(&tw, KMTL_OP_CLIENT_OPEN, cid, 0, 0, 0, NULL, 0, NULL, 0);
  struct kmtl_device_info dinfo;
  memset(&dinfo, 0, sizeof(dinfo));
  rpc_ok(&tw, KMTL_OP_GET_DEVICE_INFO, cid, 0, 0, 0, NULL, 0, &dinfo, sizeof(dinfo));
  if ((dinfo.flags & KMTL_FEAT_GRAPHICS) == 0u ||
      (dinfo.flags & KMTL_FEAT_NATIVE_METALLIB) == 0u) {
    rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
    shutdown_worker_check_validation(&tw, "comp-pc-render-skip");
    printf("vk_graphics_test: SKIP compute push-constant invalidation across render pass\n");
    return;
  }

  uint64_t q = rpc_ok(&tw, KMTL_OP_CREATE_QUEUE, cid, 0, 0, 0, NULL, 0, NULL, 0).handle;
  const char *msl =
      "#include <metal_stdlib>\n"
      "using namespace metal;\n"
      "struct CompCfg { uint a; uint b; uint c; uint d; };\n"
      "kernel void k_pc(device uint *out_b [[buffer(0)]],\n"
      "                 constant CompCfg &cfg [[buffer(1)]],\n"
      "                 uint gid [[thread_position_in_grid]]) {\n"
      "  if (gid == 0) {\n"
      "    out_b[0] = cfg.a; out_b[1] = cfg.b; out_b[2] = cfg.c; out_b[3] = cfg.d;\n"
      "  }\n"
      "}\n"
      "struct VSOut { float4 pos [[position]]; float4 col; };\n"
      "struct DrawCfg { float4 col; };\n"
      "vertex VSOut vs_pc(uint vid [[vertex_id]], constant DrawCfg &dc [[buffer(0)]]) {\n"
      "  float2 p[3] = { float2(-1,-1), float2(3,-1), float2(-1,3) };\n"
      "  VSOut o; o.pos = float4(p[vid], 0.0f, 1.0f); o.col = dc.col; return o;\n"
      "}\n"
      "fragment float4 fs_pc(VSOut in [[stage_in]]) { return in.col; }\n";
  uint64_t lib = create_lib_src(&tw, cid, msl);
  struct kmtl_resp_hdr r_k = create_fn_raw(&tw, cid, lib, "k_pc");
  struct kmtl_resp_hdr r_v = create_fn_raw(&tw, cid, lib, "vs_pc");
  struct kmtl_resp_hdr r_f = create_fn_raw(&tw, cid, lib, "fs_pc");
  assert(r_k.status == KMTL_OK && r_v.status == KMTL_OK && r_f.status == KMTL_OK);
  uint64_t pso =
      rpc_ok(&tw, KMTL_OP_CREATE_COMPUTE_PIPELINE, cid, r_k.handle, 0, 0, NULL, 0, NULL, 0).handle;
  struct kmtl_render_pipeline_desc rpd = {0};
  rpd.vertex_fn_handle = r_v.handle;
  rpd.fragment_fn_handle = r_f.handle;
  rpd.raster_sample_count = 1u;
  rpd.flags = KMTL_RPSO_FLAG_RASTER_ENABLED;
  rpd.color_attachments[0].pixel_format = MTL_FMT_RGBA8_UNORM;
  rpd.color_attachments[0].write_mask = 0xFu;
  uint64_t rpso =
      rpc_ok(&tw, KMTL_OP_CREATE_RENDER_PIPELINE, cid, 0, 0, 0, &rpd, sizeof(rpd), NULL, 0).handle;

  uint64_t rt = create_tex_2d(&tw, cid, MTL_FMT_RGBA8_UNORM, 16u, 16u, 1u, 0x4u);
  struct kmtl_resp_hdr b_o1 = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 4096u, 0u, NULL, 0, NULL, 0);
  struct kmtl_resp_hdr b_o2 = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 4096u, 0u, NULL, 0, NULL, 0);
  memset(tw.shm + b_o1.arg0, 0, 64u);
  memset(tw.shm + b_o2.arg0, 0, 64u);

  const uint32_t exp_pc[4] = {0x13579BDFu, 0x2468ACE0u, 0xCAFEBABEu, 0x0F1E2D3Cu};
  struct {
    struct kmtl_cmd_set_bytes hdr;
    uint32_t vals[4];
  } c_sb;
  c_sb.hdr.hdr = (struct kmtl_cmd_hdr){KMTL_CMD_SET_BYTES, 0, sizeof(c_sb)};
  c_sb.hdr.index = 1u;
  c_sb.hdr.length = sizeof(exp_pc);
  memcpy(c_sb.vals, exp_pc, sizeof(exp_pc));

  struct {
    struct kmtl_cmd_set_bytes hdr;
    float col[4];
  } v_sb = {
      {{KMTL_CMD_SET_VERTEX_BYTES, 0, sizeof(v_sb)}, 0u, 16u},
      {0.0f, 1.0f, 0.0f, 1.0f},
  };

  struct kmtl_cmd_set_pipeline sp_c = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(sp_c)}, pso};
  struct kmtl_cmd_set_buffer sb_o1 = {{KMTL_CMD_SET_BUFFER, 0, sizeof(sb_o1)}, 0, 0, b_o1.handle, 0};
  struct kmtl_cmd_set_buffer sb_o2 = {{KMTL_CMD_SET_BUFFER, 0, sizeof(sb_o2)}, 0, 0, b_o2.handle, 0};
  struct kmtl_cmd_dispatch dp1 = {{KMTL_CMD_DISPATCH_THREADS, 0, sizeof(dp1)}, 1, 1, 1, 1, 1, 1};

  cmd_stream_t cs = {0};
  /* Encoder 1: compute dispatch populates push-constant cache. */
  cs_hdr(&cs, KMTL_CMD_BEGIN_COMPUTE, 0);
  cs_push(&cs, &sp_c, sizeof(sp_c));
  cs_push(&cs, &sb_o1, sizeof(sb_o1));
  cs_push(&cs, &c_sb, sizeof(c_sb));
  cs_push(&cs, &dp1, sizeof(dp1));
  cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);

  /* Encoder 2: render pass overwrites CB-global push constants with graphics values. */
  struct {
    struct kmtl_cmd_begin_render_pass rp;
    struct kmtl_rp_color_attach ca;
  } brp;
  memset(&brp, 0, sizeof(brp));
  brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
  brp.rp.hdr.size = sizeof(brp);
  brp.rp.color_count = 1u;
  brp.ca.tex_handle = rt;
  brp.ca.load_action = 2u;
  brp.ca.store_action = 1u;
  cs_push(&cs, &brp, sizeof(brp));
  struct kmtl_cmd_set_state sp_r = {{KMTL_CMD_SET_RENDER_PIPELINE, 0, sizeof(sp_r)}, rpso};
  cs_push(&cs, &sp_r, sizeof(sp_r));
  cs_push(&cs, &v_sb, sizeof(v_sb));
  struct kmtl_cmd_draw_primitives dr = {{KMTL_CMD_DRAW_PRIMITIVES, 0, sizeof(dr)}, 3u, 0, 0, 3, 1, 0};
  cs_push(&cs, &dr, sizeof(dr));
  cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);

  /* Encoder 3: same compute PSO with identical push-constant bytes must re-emit push constants. */
  cs_hdr(&cs, KMTL_CMD_BEGIN_COMPUTE, 0);
  cs_push(&cs, &sp_c, sizeof(sp_c));
  cs_push(&cs, &sb_o2, sizeof(sb_o2));
  cs_push(&cs, &c_sb, sizeof(c_sb));
  cs_push(&cs, &dp1, sizeof(dp1));
  cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);

  rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, cs.buf,
         (uint32_t)cs.len, NULL, 0);
  free(cs.buf);

  assert(memcmp(tw.shm + b_o1.arg0, exp_pc, sizeof(exp_pc)) == 0);
  assert(memcmp(tw.shm + b_o2.arg0, exp_pc, sizeof(exp_pc)) == 0);

  rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
  shutdown_worker_check_validation(&tw, "comp-pc-render");
  printf("vk_graphics_test: compute push-constant invalidation across render pass OK\n");
}

static void test_e2e_combined_depth_stencil_mixed_store(void) {
  test_worker_t tw;
  spawn_worker(&tw, false);
  const uint32_t cid = 1u;
  rpc_ok(&tw, KMTL_OP_CLIENT_OPEN, cid, 0, 0, 0, NULL, 0, NULL, 0);
  struct kmtl_device_info dinfo;
  memset(&dinfo, 0, sizeof(dinfo));
  rpc_ok(&tw, KMTL_OP_GET_DEVICE_INFO, cid, 0, 0, 0, NULL, 0, &dinfo, sizeof(dinfo));
  if ((dinfo.flags & KMTL_FEAT_GRAPHICS) == 0u ||
      (dinfo.flags & KMTL_FEAT_NATIVE_METALLIB) == 0u) {
    rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
    shutdown_worker_check_validation(&tw, "ds-mixed-store-skip");
    printf("vk_graphics_test: SKIP combined depth/stencil mixed store clear preservation\n");
    return;
  }

  uint64_t q = rpc_ok(&tw, KMTL_OP_CREATE_QUEUE, cid, 0, 0, 0, NULL, 0, NULL, 0).handle;
  const char *msl =
      "#include <metal_stdlib>\n"
      "using namespace metal;\n"
      "struct VSOut { float4 pos [[position]]; float4 col; };\n"
      "struct QuadCfg { float4 col; float z; float pad0; float pad1; float pad2; };\n"
      "vertex VSOut vs_quad(uint vid [[vertex_id]], constant QuadCfg &qc [[buffer(0)]]) {\n"
      "  float2 p[3] = { float2(-1,-1), float2(3,-1), float2(-1,3) };\n"
      "  VSOut o; o.pos = float4(p[vid], qc.z, 1.0f); o.col = qc.col; return o;\n"
      "}\n"
      "fragment float4 fs_quad(VSOut in [[stage_in]]) { return in.col; }\n";
  uint64_t lib = create_lib_src(&tw, cid, msl);
  struct kmtl_resp_hdr r_v = create_fn_raw(&tw, cid, lib, "vs_quad");
  struct kmtl_resp_hdr r_f = create_fn_raw(&tw, cid, lib, "fs_quad");
  assert(r_v.status == KMTL_OK && r_f.status == KMTL_OK);

  const uint32_t kFmtD32S8 = 260u;
  struct kmtl_render_pipeline_desc rpd = {0};
  rpd.vertex_fn_handle = r_v.handle;
  rpd.fragment_fn_handle = r_f.handle;
  rpd.raster_sample_count = 1u;
  rpd.depth_pixel_format = kFmtD32S8;
  rpd.stencil_pixel_format = kFmtD32S8;
  rpd.flags = KMTL_RPSO_FLAG_RASTER_ENABLED;
  rpd.color_attachments[0].pixel_format = MTL_FMT_RGBA8_UNORM;
  rpd.color_attachments[0].write_mask = 0xFu;
  uint64_t rpso =
      rpc_ok(&tw, KMTL_OP_CREATE_RENDER_PIPELINE, cid, 0, 0, 0, &rpd, sizeof(rpd), NULL, 0).handle;

  /* 1. Depth Clear+Store with Stencil DontCare+DontCare: stored depth 0.5 must survive Load. */
  uint64_t col1 = create_tex_2d(&tw, cid, MTL_FMT_RGBA8_UNORM, 32u, 32u, 1u, 0x4u);
  uint64_t ds1 = create_tex_2d(&tw, cid, kFmtD32S8, 32u, 32u, 1u, 0x4u);
  struct kmtl_depth_stencil_desc dsd_less = {0};
  dsd_less.depth_compare_function = 1u; /* MTLCompareFunctionLess */
  dsd_less.depth_write_enabled = 1u;
  uint64_t dss_less =
      rpc_ok(&tw, KMTL_OP_CREATE_DEPTH_STENCIL, cid, 0, 0, 0, &dsd_less, sizeof(dsd_less), NULL, 0)
          .handle;

  cmd_stream_t cs = {0};
  struct {
    struct kmtl_cmd_begin_render_pass rp;
    struct kmtl_rp_color_attach ca;
  } brp;
  memset(&brp, 0, sizeof(brp));
  brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
  brp.rp.hdr.size = sizeof(brp);
  brp.rp.color_count = 1u;
  brp.ca.tex_handle = col1;
  brp.ca.load_action = 2u;  /* Clear */
  brp.ca.store_action = 1u; /* Store */
  brp.rp.depth.tex_handle = ds1;
  brp.rp.depth.load_action = 2u;  /* Clear */
  brp.rp.depth.store_action = 1u; /* Store */
  brp.rp.depth.clear_depth = 1.0;
  brp.rp.stencil.tex_handle = ds1;
  brp.rp.stencil.load_action = 0u;  /* DontCare */
  brp.rp.stencil.store_action = 0u; /* DontCare */
  cs_push(&cs, &brp, sizeof(brp));
  struct kmtl_cmd_set_state sp = {{KMTL_CMD_SET_RENDER_PIPELINE, 0, sizeof(sp)}, rpso};
  struct kmtl_cmd_set_state sds = {{KMTL_CMD_SET_DEPTH_STENCIL_STATE, 0, sizeof(sds)}, dss_less};
  struct {
    struct kmtl_cmd_set_bytes hdr;
    float data[8];
  } q_mid = {{{KMTL_CMD_SET_VERTEX_BYTES, 0, sizeof(q_mid)}, 0u, 32u},
             {0.0f, 0.0f, 0.0f, 1.0f, 0.5f, 0.0f, 0.0f, 0.0f}};
  struct kmtl_cmd_draw_primitives dr = {{KMTL_CMD_DRAW_PRIMITIVES, 0, sizeof(dr)}, 3u, 0, 0, 3, 1, 0};
  cs_push(&cs, &sp, sizeof(sp));
  cs_push(&cs, &sds, sizeof(sds));
  cs_push(&cs, &q_mid, sizeof(q_mid));
  cs_push(&cs, &dr, sizeof(dr));
  cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);

  /* Pass 2 loads stored depth (0.5): GREEN at z=0.25 must pass; RED at z=0.75 must fail. */
  brp.rp.depth.load_action = 1u; /* Load */
  cs_push(&cs, &brp, sizeof(brp));
  cs_push(&cs, &sp, sizeof(sp));
  cs_push(&cs, &sds, sizeof(sds));
  struct {
    struct kmtl_cmd_set_bytes hdr;
    float data[8];
  } q_near = {{{KMTL_CMD_SET_VERTEX_BYTES, 0, sizeof(q_near)}, 0u, 32u},
              {0.0f, 1.0f, 0.0f, 1.0f, 0.25f, 0.0f, 0.0f, 0.0f}};
  struct {
    struct kmtl_cmd_set_bytes hdr;
    float data[8];
  } q_far = {{{KMTL_CMD_SET_VERTEX_BYTES, 0, sizeof(q_far)}, 0u, 32u},
             {1.0f, 0.0f, 0.0f, 1.0f, 0.75f, 0.0f, 0.0f, 0.0f}};
  cs_push(&cs, &q_near, sizeof(q_near));
  cs_push(&cs, &dr, sizeof(dr));
  cs_push(&cs, &q_far, sizeof(q_far));
  cs_push(&cs, &dr, sizeof(dr));
  cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);

  rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, cs.buf,
         (uint32_t)cs.len, NULL, 0);
  free(cs.buf);

  uint8_t img1[32 * 32 * 4];
  tex_get_rgba8(&tw, cid, col1, 0, 32, 32, img1);
  assert_pixel_near(img1, 32, 16, 16, 0, 255, 0, 255, 0, "ds-mixed-depth-preserved");

  /* 2. Symmetric case: Stencil Clear(7)+Store with Depth DontCare+DontCare must survive Load. */
  uint64_t col2 = create_tex_2d(&tw, cid, MTL_FMT_RGBA8_UNORM, 32u, 32u, 1u, 0x4u);
  uint64_t ds2 = create_tex_2d(&tw, cid, kFmtD32S8, 32u, 32u, 1u, 0x4u);
  struct kmtl_depth_stencil_desc dsd_st_eq = {0};
  dsd_st_eq.depth_compare_function = 7u; /* MTLCompareFunctionAlways */
  dsd_st_eq.depth_write_enabled = 0u;
  dsd_st_eq.has_front_stencil = 1u;
  dsd_st_eq.has_back_stencil = 1u;
  dsd_st_eq.front_stencil.stencil_compare_function = 2u; /* MTLCompareFunctionEqual */
  dsd_st_eq.front_stencil.read_mask = 0xFFu;
  dsd_st_eq.front_stencil.write_mask = 0u;
  dsd_st_eq.back_stencil = dsd_st_eq.front_stencil;
  uint64_t dss_st_eq =
      rpc_ok(&tw, KMTL_OP_CREATE_DEPTH_STENCIL, cid, 0, 0, 0, &dsd_st_eq, sizeof(dsd_st_eq), NULL, 0)
          .handle;

  cmd_stream_t cs2 = {0};
  memset(&brp, 0, sizeof(brp));
  brp.rp.hdr.op = KMTL_CMD_BEGIN_RENDER_PASS;
  brp.rp.hdr.size = sizeof(brp);
  brp.rp.color_count = 1u;
  brp.ca.tex_handle = col2;
  brp.ca.load_action = 2u;
  brp.ca.store_action = 1u;
  brp.rp.depth.tex_handle = ds2;
  brp.rp.depth.load_action = 0u;  /* DontCare */
  brp.rp.depth.store_action = 0u; /* DontCare */
  brp.rp.stencil.tex_handle = ds2;
  brp.rp.stencil.load_action = 2u;  /* Clear */
  brp.rp.stencil.store_action = 1u; /* Store */
  brp.rp.stencil.clear_stencil = 7u;
  cs_push(&cs2, &brp, sizeof(brp));
  cs_hdr(&cs2, KMTL_CMD_END_ENCODER, 0);

  brp.rp.stencil.load_action = 1u; /* Load */
  cs_push(&cs2, &brp, sizeof(brp));
  cs_push(&cs2, &sp, sizeof(sp));
  struct kmtl_cmd_set_state sds2 = {{KMTL_CMD_SET_DEPTH_STENCIL_STATE, 0, sizeof(sds2)}, dss_st_eq};
  cs_push(&cs2, &sds2, sizeof(sds2));
  struct kmtl_cmd_set_u32 sref = {{KMTL_CMD_SET_STENCIL_REF, 1u, sizeof(sref)}, 7u, 7u};
  cs_push(&cs2, &sref, sizeof(sref));
  struct {
    struct kmtl_cmd_set_bytes hdr;
    float data[8];
  } q_blue = {{{KMTL_CMD_SET_VERTEX_BYTES, 0, sizeof(q_blue)}, 0u, 32u},
              {0.0f, 0.0f, 1.0f, 1.0f, 0.5f, 0.0f, 0.0f, 0.0f}};
  cs_push(&cs2, &q_blue, sizeof(q_blue));
  cs_push(&cs2, &dr, sizeof(dr));
  cs_hdr(&cs2, KMTL_CMD_END_ENCODER, 0);

  rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, cs2.buf,
         (uint32_t)cs2.len, NULL, 0);
  free(cs2.buf);

  uint8_t img2[32 * 32 * 4];
  tex_get_rgba8(&tw, cid, col2, 0, 32, 32, img2);
  assert_pixel_near(img2, 32, 16, 16, 0, 0, 255, 255, 0, "ds-mixed-stencil-preserved");

  rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
  shutdown_worker_check_validation(&tw, "ds-mixed-store");
  printf("vk_graphics_test: combined depth/stencil mixed store clear preservation OK\n");
}

static void test_e2e_indirect_and_ssbo_same_buffer(void) {
  test_worker_t tw;
  spawn_worker(&tw, false);
  const uint32_t cid = 1u;
  rpc_ok(&tw, KMTL_OP_CLIENT_OPEN, cid, 0, 0, 0, NULL, 0, NULL, 0);
  struct kmtl_device_info dinfo;
  memset(&dinfo, 0, sizeof(dinfo));
  rpc_ok(&tw, KMTL_OP_GET_DEVICE_INFO, cid, 0, 0, 0, NULL, 0, &dinfo, sizeof(dinfo));
  if ((dinfo.flags & KMTL_FEAT_NATIVE_METALLIB) == 0u) {
    rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
    shutdown_worker_check_validation(&tw, "indirect-ssbo-same-buf-skip");
    printf("vk_graphics_test: SKIP indirect + SSBO shared buffer sync (libair2 unavailable)\n");
    return;
  }

  uint64_t q = rpc_ok(&tw, KMTL_OP_CREATE_QUEUE, cid, 0, 0, 0, NULL, 0, NULL, 0).handle;
  const char *msl =
      "#include <metal_stdlib>\n"
      "using namespace metal;\n"
      "kernel void k_write_args(device uint *buf [[buffer(0)]],\n"
      "                         uint gid [[thread_position_in_grid]]) {\n"
      "  if (gid == 0) {\n"
      "    buf[0] = 1u; buf[1] = 1u; buf[2] = 1u; buf[3] = 0u;\n"
      "    buf[4] = 0xA55A1234u;\n"
      "  }\n"
      "}\n"
      "kernel void k_read_payload(device const uint *in_b [[buffer(0)]],\n"
      "                           device uint *out_b [[buffer(1)]],\n"
      "                           uint gid [[thread_position_in_grid]]) {\n"
      "  if (gid == 0) out_b[0] = in_b[4];\n"
      "}\n";
  uint64_t lib = create_lib_src(&tw, cid, msl);
  struct kmtl_resp_hdr r_w = create_fn_raw(&tw, cid, lib, "k_write_args");
  struct kmtl_resp_hdr r_r = create_fn_raw(&tw, cid, lib, "k_read_payload");
  assert(r_w.status == KMTL_OK && r_r.status == KMTL_OK);
  uint64_t pso_w =
      rpc_ok(&tw, KMTL_OP_CREATE_COMPUTE_PIPELINE, cid, r_w.handle, 0, 0, NULL, 0, NULL, 0).handle;
  uint64_t pso_r =
      rpc_ok(&tw, KMTL_OP_CREATE_COMPUTE_PIPELINE, cid, r_r.handle, 0, 0, NULL, 0, NULL, 0).handle;
  struct kmtl_resp_hdr b_arg = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 4096u, 0u, NULL, 0, NULL, 0);
  struct kmtl_resp_hdr b_out = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 4096u, 0u, NULL, 0, NULL, 0);
  memset(tw.shm + b_arg.arg0, 0, 64u);
  memset(tw.shm + b_out.arg0, 0, 64u);

  cmd_stream_t cs = {0};
  cs_hdr(&cs, KMTL_CMD_BEGIN_COMPUTE, 0);
  struct kmtl_cmd_set_pipeline sp_w = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(sp_w)}, pso_w};
  struct kmtl_cmd_set_buffer sb_arg = {{KMTL_CMD_SET_BUFFER, 0, sizeof(sb_arg)}, 0, 0, b_arg.handle, 0};
  struct kmtl_cmd_dispatch dp1 = {{KMTL_CMD_DISPATCH_THREADS, 0, sizeof(dp1)}, 1, 1, 1, 1, 1, 1};
  cs_push(&cs, &sp_w, sizeof(sp_w));
  cs_push(&cs, &sb_arg, sizeof(sb_arg));
  cs_push(&cs, &dp1, sizeof(dp1));
  cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);

  cs_hdr(&cs, KMTL_CMD_BEGIN_COMPUTE, 0);
  struct kmtl_cmd_set_pipeline sp_r = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(sp_r)}, pso_r};
  struct kmtl_cmd_set_buffer sb_out = {{KMTL_CMD_SET_BUFFER, 0, sizeof(sb_out)}, 1, 0, b_out.handle, 0};
  struct kmtl_cmd_dispatch_indirect dpi = {
      {KMTL_CMD_DISPATCH_INDIRECT, 0, sizeof(dpi)}, b_arg.handle, 0u, 1u, 1u, 1u};
  cs_push(&cs, &sp_r, sizeof(sp_r));
  cs_push(&cs, &sb_arg, sizeof(sb_arg));
  cs_push(&cs, &sb_out, sizeof(sb_out));
  cs_push(&cs, &dpi, sizeof(dpi));
  cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);

  rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, cs.buf,
         (uint32_t)cs.len, NULL, 0);
  free(cs.buf);
  assert(*(const uint32_t *)(tw.shm + b_out.arg0) == 0xA55A1234u);

  rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
  shutdown_worker_check_validation(&tw, "indirect-ssbo-same-buf");
  printf("vk_graphics_test: indirect dispatch + SSBO same-buffer merged barrier OK\n");
}

static void test_e2e_compute_setbytes_ssbo_then_ubo(void) {
  test_worker_t tw;
  spawn_worker(&tw, false);
  const uint32_t cid = 1u;
  rpc_ok(&tw, KMTL_OP_CLIENT_OPEN, cid, 0, 0, 0, NULL, 0, NULL, 0);
  struct kmtl_device_info dinfo;
  memset(&dinfo, 0, sizeof(dinfo));
  rpc_ok(&tw, KMTL_OP_GET_DEVICE_INFO, cid, 0, 0, 0, NULL, 0, &dinfo, sizeof(dinfo));
  if ((dinfo.flags & KMTL_FEAT_NATIVE_METALLIB) == 0u) {
    rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
    shutdown_worker_check_validation(&tw, "setbytes-ssbo-ubo-skip");
    printf("vk_graphics_test: SKIP compute setBytes SSBO-then-UBO alignment (libair2 unavailable)\n");
    return;
  }

  uint64_t q = rpc_ok(&tw, KMTL_OP_CREATE_QUEUE, cid, 0, 0, 0, NULL, 0, NULL, 0).handle;
  const char *msl =
      "#include <metal_stdlib>\n"
      "using namespace metal;\n"
      "struct BigConst { uint v[64]; };\n"
      "kernel void k_bump(device uint *scratch [[buffer(1)]],\n"
      "                   uint gid [[thread_position_in_grid]]) {\n"
      "  if (gid == 0) scratch[0] += 1u;\n"
      "}\n"
      "kernel void k_ssbo(device uint *in_b [[buffer(0)]],\n"
      "                   device uint *out_b [[buffer(2)]],\n"
      "                   uint gid [[thread_position_in_grid]]) {\n"
      "  if (gid == 0) out_b[0] = in_b[0] + in_b[63];\n"
      "}\n"
      "kernel void k_ubo(constant BigConst &in_u [[buffer(0)]],\n"
      "                  device uint *out_b [[buffer(2)]],\n"
      "                  uint gid [[thread_position_in_grid]]) {\n"
      "  if (gid == 0) out_b[1] = in_u.v[0] + in_u.v[63];\n"
      "}\n";
  uint64_t lib = create_lib_src(&tw, cid, msl);
  struct kmtl_resp_hdr r_b = create_fn_raw(&tw, cid, lib, "k_bump");
  struct kmtl_resp_hdr r_s = create_fn_raw(&tw, cid, lib, "k_ssbo");
  struct kmtl_resp_hdr r_u = create_fn_raw(&tw, cid, lib, "k_ubo");
  assert(r_b.status == KMTL_OK && r_s.status == KMTL_OK && r_u.status == KMTL_OK);
  uint64_t pso_b =
      rpc_ok(&tw, KMTL_OP_CREATE_COMPUTE_PIPELINE, cid, r_b.handle, 0, 0, NULL, 0, NULL, 0).handle;
  uint64_t pso_s =
      rpc_ok(&tw, KMTL_OP_CREATE_COMPUTE_PIPELINE, cid, r_s.handle, 0, 0, NULL, 0, NULL, 0).handle;
  uint64_t pso_u =
      rpc_ok(&tw, KMTL_OP_CREATE_COMPUTE_PIPELINE, cid, r_u.handle, 0, 0, NULL, 0, NULL, 0).handle;
  struct kmtl_resp_hdr b_out = rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, 4096u, 0u, NULL, 0, NULL, 0);
  memset(tw.shm + b_out.arg0, 0, 64u);

  struct {
    struct kmtl_cmd_set_bytes hdr;
    uint32_t data[4];
  } sb_bump = {{{KMTL_CMD_SET_BYTES, 0, sizeof(sb_bump)}, 1u, 16u}, {1u, 2u, 3u, 4u}};

  struct {
    struct kmtl_cmd_set_bytes hdr;
    uint32_t data[64];
  } sb_big;
  memset(&sb_big, 0, sizeof(sb_big));
  sb_big.hdr.hdr = (struct kmtl_cmd_hdr){KMTL_CMD_SET_BYTES, 0, sizeof(sb_big)};
  sb_big.hdr.index = 0u;
  sb_big.hdr.length = sizeof(sb_big.data);
  sb_big.data[0] = 0x10002000u;
  sb_big.data[63] = 0x00000345u;

  cmd_stream_t cs = {0};
  cs_hdr(&cs, KMTL_CMD_BEGIN_COMPUTE, 0);
  struct kmtl_cmd_set_pipeline sp_b = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(sp_b)}, pso_b};
  struct kmtl_cmd_set_pipeline sp_s = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(sp_s)}, pso_s};
  struct kmtl_cmd_set_pipeline sp_u = {{KMTL_CMD_SET_PIPELINE, 0, sizeof(sp_u)}, pso_u};
  struct kmtl_cmd_set_buffer sb_out = {{KMTL_CMD_SET_BUFFER, 0, sizeof(sb_out)}, 2, 0, b_out.handle, 0};
  struct kmtl_cmd_dispatch dp1 = {{KMTL_CMD_DISPATCH_THREADS, 0, sizeof(dp1)}, 1, 1, 1, 1, 1, 1};
  /* Advance staging cursor by 16 B with a writable SSBO setBytes first. */
  cs_push(&cs, &sp_b, sizeof(sp_b));
  cs_push(&cs, &sb_bump, sizeof(sb_bump));
  cs_push(&cs, &dp1, sizeof(dp1));
  /* Bind slot 0 once; dispatch SSBO PSO first, then UBO PSO reusing the exact same staged slice. */
  cs_push(&cs, &sb_big, sizeof(sb_big));
  cs_push(&cs, &sb_out, sizeof(sb_out));
  cs_push(&cs, &sp_s, sizeof(sp_s));
  cs_push(&cs, &dp1, sizeof(dp1));
  cs_push(&cs, &sp_u, sizeof(sp_u));
  cs_push(&cs, &dp1, sizeof(dp1));
  cs_hdr(&cs, KMTL_CMD_END_ENCODER, 0);

  rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, KMTL_COMMIT_WAIT_COMPLETED, 0, cs.buf,
         (uint32_t)cs.len, NULL, 0);
  free(cs.buf);

  const uint32_t *res = (const uint32_t *)(tw.shm + b_out.arg0);
  assert(res[0] == 0x10002345u);
  assert(res[1] == 0x10002345u);

  rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
  shutdown_worker_check_validation(&tw, "setbytes-ssbo-ubo");
  printf("vk_graphics_test: compute setBytes SSBO-then-UBO alignment OK\n");
}

static void test_e2e_overflow_readonly_first_use_clear_readback(void) {
  test_worker_t tw;
  spawn_worker(&tw, false);
  const uint32_t cid = 1u;
  rpc_ok(&tw, KMTL_OP_CLIENT_OPEN, cid, KMTL_CLIENT_CAP_SHARED_OVERFLOW, 0, 0, NULL, 0, NULL, 0);
  uint64_t q = rpc_ok(&tw, KMTL_OP_CREATE_QUEUE, cid, 0, 0, 0, NULL, 0, NULL, 0).handle;

  /* Occupy 56 MiB of the 64 MiB BAR4 SHM window so subsequent 16 MiB shared buffers
   * spill into off-BAR4 PRIVATE_VRAM (directly host-mapped on UMA/ReBAR). */
  const uint64_t fill_shm_len = 56ULL << 20;
  const uint64_t ov_len = 16ULL << 20;
  const uint64_t copy_len = 65536ULL;
  struct kmtl_resp_hdr shm_fill =
      rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, fill_shm_len, 0u, NULL, 0, NULL, 0);
  assert(shm_fill.arg0 != KMTL_SHM_OFFSET_NONE);
  struct kmtl_resp_hdr dst_r =
      rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, copy_len, 0u, NULL, 0, NULL, 0);
  struct kmtl_resp_hdr dst_d =
      rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, copy_len, 0u, NULL, 0, NULL, 0);
  assert(dst_r.arg0 != KMTL_SHM_OFFSET_NONE && dst_d.arg0 != KMTL_SHM_OFFSET_NONE);
  memset(tw.shm + dst_r.arg0, 0xA5, (size_t)copy_len);
  memset(tw.shm + dst_d.arg0, 0x5A, (size_t)copy_len);

  struct kmtl_resp_hdr ov_read =
      rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, ov_len, 0u, NULL, 0, NULL, 0);
  struct kmtl_resp_hdr ov_diff =
      rpc_ok(&tw, KMTL_OP_CREATE_BUFFER, cid, 0, ov_len, 0u, NULL, 0, NULL, 0);
  assert(ov_read.arg0 == KMTL_SHM_OFFSET_NONE && ov_diff.arg0 == KMTL_SHM_OFFSET_NONE);

  /* 1. Async read-only first use of untouched ov_read followed immediately by READ_BUFFER. */
  cmd_stream_t cs_r = {0};
  cs_hdr(&cs_r, KMTL_CMD_BEGIN_BLIT, 0);
  struct kmtl_cmd_blit_copy cp_r = {
      .hdr = {KMTL_CMD_BLIT_COPY_BUFFER, 0, sizeof(cp_r)},
      .src_handle = ov_read.handle,
      .dst_handle = dst_r.handle,
      .src_offset = 0ULL,
      .dst_offset = 0ULL,
      .size = copy_len,
  };
  cs_push(&cs_r, &cp_r, sizeof(cp_r));
  cs_hdr(&cs_r, KMTL_CMD_END_ENCODER, 0);
  uint64_t seq_r = rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, 0u, 0u, cs_r.buf,
                          (uint32_t)cs_r.len, NULL, 0).arg0;
  free(cs_r.buf);

  uint8_t *rb = (uint8_t *)malloc((size_t)copy_len);
  assert(rb != NULL);
  memset(rb, 0xEE, (size_t)copy_len);
  rpc_ok(&tw, KMTL_OP_READ_BUFFER, cid, ov_read.handle, 0ULL, copy_len, NULL, 0, rb, (uint32_t)copy_len);
  for (size_t i = 0u; i < (size_t)copy_len; i++) assert(rb[i] == 0u);
  free(rb);

  /* 2. Async read-only first use of untouched ov_diff followed immediately by DIFF_BUFFER. */
  cmd_stream_t cs_d = {0};
  cs_hdr(&cs_d, KMTL_CMD_BEGIN_BLIT, 0);
  struct kmtl_cmd_blit_copy cp_d = {
      .hdr = {KMTL_CMD_BLIT_COPY_BUFFER, 0, sizeof(cp_d)},
      .src_handle = ov_diff.handle,
      .dst_handle = dst_d.handle,
      .src_offset = 0ULL,
      .dst_offset = 0ULL,
      .size = copy_len,
  };
  cs_push(&cs_d, &cp_d, sizeof(cp_d));
  cs_hdr(&cs_d, KMTL_CMD_END_ENCODER, 0);
  uint64_t seq_d = rpc_ok(&tw, KMTL_OP_COMMIT_COMMAND_BUFFER, cid, q, 0u, 0u, cs_d.buf,
                          (uint32_t)cs_d.len, NULL, 0).arg0;
  free(cs_d.buf);

  const uint32_t nchunks = (uint32_t)(ov_len / KMTL_BUF_HASH_CHUNK_BYTES);
  const uint32_t bm_bytes = (nchunks + 7u) / 8u;
  size_t diff_in_len = sizeof(struct kmtl_buf_diff_req) + (size_t)nchunks * sizeof(uint64_t);
  uint8_t *diff_in = (uint8_t *)malloc(diff_in_len);
  uint8_t *bm = (uint8_t *)malloc(bm_bytes);
  assert(diff_in != NULL && bm != NULL);
  struct kmtl_buf_diff_req dreq = {0ULL, ov_len, KMTL_BUF_HASH_CHUNK_BYTES, nchunks, 1ULL};
  memcpy(diff_in, &dreq, sizeof(dreq));
  uint64_t z64 = vk_zero_chunk_hash64(KMTL_BUF_HASH_CHUNK_BYTES);
  uint64_t *hashes = (uint64_t *)(diff_in + sizeof(dreq));
  for (uint32_t i = 0u; i < nchunks; i++) hashes[i] = z64;
  memset(bm, 0xFF, bm_bytes);
  struct kmtl_resp_hdr dr = rpc_ok(&tw, KMTL_OP_DIFF_BUFFER, cid, ov_diff.handle, 0u, 0u,
                                   diff_in, (uint32_t)diff_in_len, bm, bm_bytes);
  assert(dr.arg0 == 0ULL && dr.arg1 >= 2ULL && dr.extra_len == 0u);
  free(diff_in);
  free(bm);

  rpc_ok(&tw, KMTL_OP_WAIT_QUEUE, cid, q, seq_d > seq_r ? seq_d : seq_r, 0u, NULL, 0, NULL, 0);
  for (size_t i = 0u; i < (size_t)copy_len; i++) {
    assert(tw.shm[dst_r.arg0 + i] == 0u);
    assert(tw.shm[dst_d.arg0 + i] == 0u);
  }

  rpc_ok(&tw, KMTL_OP_CLIENT_CLOSE, cid, 0, 0, 0, NULL, 0, NULL, 0);
  shutdown_worker_check_validation(&tw, "overflow-ro-first-use-clear");
  printf("vk_graphics_test: overflow read-only first-use clear + host read/diff sync OK\n");
}

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  test_vk_gfx_util_tables();
  test_compositor_util_unit();
  test_e2e_lavapipe_graphics();
  test_e2e_compute_only_gating();
  test_e2e_checkpoint_restore();
  test_e2e_checkpoint_surfaces_events_display_iosurface();
  test_e2e_bc_textures();
  test_e2e_astc_textures();
  test_e2e_present_validation_and_lifetime();
  test_e2e_deferred_clear_safety();
  test_e2e_async_rpso_deferred_drain();
  test_e2e_compositor_parity();
  test_e2e_a8_gpu_blit();
  test_e2e_compute_bind_cache_and_storage_pingpong();
  test_e2e_setbytes_ro_const_and_promotion();
  test_e2e_compute_push_constants_across_render_pass();
  test_e2e_combined_depth_stencil_mixed_store();
  test_e2e_indirect_and_ssbo_same_buffer();
  test_e2e_compute_setbytes_ssbo_then_ubo();
  test_e2e_overflow_readonly_first_use_clear_readback();
  printf("vk_graphics_test: ALL TESTS PASSED\n");
  return 0;
}
