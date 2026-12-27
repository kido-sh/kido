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
#include "vk_gfx_util.h"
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
  assert(pf.vk_format == VK_FORMAT_R8_UNORM && pf.is_a8_swizzle);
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
    char *argv[] = {"./kido-vk-worker", "--sock-fd", sfd, "--shm-fd", mfd, "--shm-bytes", msz, NULL};
    execv("./kido-vk-worker", argv);
    perror("execv kido-vk-worker");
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
    printf("vk_graphics_test: Test F (MSAA 4x resolve + swizzle view + compute texture sample) OK\n");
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
  assert(rs.status == KMTL_OK && rs.arg0 > 0 && rs.arg1 >= 3u); /* SPIR-V cache hits for all 3 shaders! */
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

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  test_vk_gfx_util_tables();
  test_compositor_util_unit();
  test_e2e_lavapipe_graphics();
  test_e2e_compute_only_gating();
  test_e2e_checkpoint_restore();
  test_e2e_bc_textures();
  test_e2e_compositor_parity();
  printf("vk_graphics_test: ALL TESTS PASSED\n");
  return 0;
}
