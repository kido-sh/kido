/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <stdint.h>

#define KMTL_VIRTIO_DEVICE_ID 0x50u
#define KMTL_PCI_VENDOR_ID 0x1af4u
#define KMTL_PCI_DEVICE_ID (0x1040u + KMTL_VIRTIO_DEVICE_ID)
#define KMTL_PCI_CLASS_ID 0x03u
#define KMTL_PCI_SUBCLASS_ID 0x02u

#define KMTL_MAGIC 0x4B4D544Cu
#define KMTL_PROTO_VERSION 1u
#define KMTL_SHM_REGION_ID 0u

#define KMTL_MAX_IN_PAYLOAD (256u * 1024u * 1024u)
#define KMTL_MAX_CMD_PAYLOAD (16u * 1024u * 1024u)
#define KMTL_MAX_OUT_PAYLOAD (8u * 1024u * 1024u)
#define KMTL_MAX_SET_BYTES 4096u
#define KMTL_MAX_BUFFER_SLOTS 31u
#define KMTL_MAX_TEXTURE_SLOTS 128u
#define KMTL_MAX_SAMPLER_SLOTS 16u
#define KMTL_MAX_COLOR_ATTACHMENTS 8u
#define KMTL_MAX_VERTEX_ATTRS 31u
#define KMTL_MAX_VERTEX_LAYOUTS 31u
#define KMTL_MAX_VIEWPORTS 16u
#define KMTL_MAX_SCISSORS 16u

#define KMTL_MAX_BUFFERS_PER_CLIENT 32768u
#define KMTL_MAX_LIBS_PER_CLIENT 256u
#define KMTL_MAX_FNS_PER_CLIENT 16384u
#define KMTL_MAX_PSOS_PER_CLIENT 16384u
#define KMTL_MAX_QUEUES_PER_CLIENT 64u
#define KMTL_MAX_TEXTURES_PER_CLIENT 16384u
#define KMTL_MAX_SAMPLERS_PER_CLIENT 1024u
#define KMTL_MAX_DEPTH_STENCILS_PER_CLIENT 1024u
#define KMTL_MAX_RENDER_PSOS_PER_CLIENT 4096u
#define KMTL_MAX_SURFACES_PER_CLIENT 16u
#define KMTL_MAX_SWAPCHAIN_DRAWABLES 4u
#define KMTL_IOSURFACE_TOKEN_LEN 16u
#define KMTL_MAX_IOSURF_CLIENT 1024u
#define KMTL_MAX_IOSURF_GLOBAL 4096u
#define KMTL_MAX_INPUT_BATCH 256u
#define KMTL_MAX_ACCEL_STRUCTS_PER_CLIENT 1024u
#define KMTL_MAX_AS_GEOMETRIES 64u
#define KMTL_MAX_AS_INSTANCES 1048576u
#define KMTL_MAX_AS_BLAS_REFS 1024u

#define KMTL_FEAT_UNIFIED_MEMORY (1u << 0)
#define KMTL_FEAT_NATIVE_METALLIB (1u << 1)
#define KMTL_FEAT_BFLOAT16 (1u << 2)
#define KMTL_FEAT_SIMDGROUP_MATRIX (1u << 3)
#define KMTL_FEAT_DMA_COHERENT (1u << 4)
#define KMTL_FEAT_MULTI_DEVICE (1u << 5)
#define KMTL_FEAT_GRAPHICS (1u << 6)
#define KMTL_FEAT_COMPLETION_PAGE (1u << 7)
#define KMTL_FEAT_DISPLAY (1u << 8)
#define KMTL_FEAT_IOSURFACE (1u << 9)
#define KMTL_FEAT_INPUT (1u << 10)
#define KMTL_FEAT_RAYTRACING (1u << 11)
#define KMTL_FEAT_GUEST_DMABUF (1u << 12)
#define KMTL_FEAT_SHARED_OVERFLOW (1u << 13)
#define KMTL_FEAT_GPU_ADDRESS (1u << 14)

/* Client capability bits passed in KMTL_OP_CLIENT_OPEN req.handle (legacy v1 passes 0). */
#define KMTL_CLIENT_CAP_SHARED_OVERFLOW (1ULL << 0)
#define KMTL_CLIENT_CAP_GUEST_DMABUF (1ULL << 1)
#define KMTL_CLIENT_CAP_GPU_ADDRESS (1ULL << 2)

/* Sentinel shm_offset indicating zero-BAR4 buffer allocation (Private, Shared overflow, or guest-pages). */
#define KMTL_SHM_OFFSET_NONE UINT64_MAX

/* Metal MTLResourceOptions storage mode bits carried in CREATE_BUFFER arg1. */
#define KMTL_RESOURCE_STORAGE_MODE_SHIFT 4u
#define KMTL_RESOURCE_STORAGE_MODE_MASK (0xfULL << KMTL_RESOURCE_STORAGE_MODE_SHIFT)
#define KMTL_STORAGE_MODE_SHARED 0u
#define KMTL_STORAGE_MODE_MANAGED 1u
#define KMTL_STORAGE_MODE_PRIVATE 2u
#define KMTL_STORAGE_MODE_MEMORYLESS 3u

/* Hard minimum attach lease floor at protocol level (5 ms). */
#define KMTL_MIN_LEASE_NS (5ULL * 1000ULL * 1000ULL)

/* Per-slot flags reported by KMTL_OP_LIST_DEVICES. */
#define KMTL_SLOT_FLAG_REMOVABLE (1u << 0)
#define KMTL_SLOT_FLAG_REMOTE (1u << 1)

/* Legacy 64-byte config size vs extended 80-byte config size with topology_epoch. */
#define KMTL_DEV_CFG_V1_LEN 64u
#define KMTL_DEV_CFG_LEN 80u

#define KMTL_COMMIT_WAIT_COMPLETED (1ULL << 0)
#define KMTL_COMMIT_WAIT_SCHEDULED (1ULL << 1)

/* GPU family bitmask matching Apple MTLGPUFamily enum slots */
#define KMTL_FAM_APPLE1 (1ULL << 0)
#define KMTL_FAM_APPLE2 (1ULL << 1)
#define KMTL_FAM_APPLE3 (1ULL << 2)
#define KMTL_FAM_APPLE4 (1ULL << 3)
#define KMTL_FAM_APPLE5 (1ULL << 4)
#define KMTL_FAM_APPLE6 (1ULL << 5)
#define KMTL_FAM_APPLE7 (1ULL << 6)
#define KMTL_FAM_APPLE8 (1ULL << 7)
#define KMTL_FAM_APPLE9 (1ULL << 8)
#define KMTL_FAM_APPLE10 (1ULL << 9)
#define KMTL_FAM_COMMON1 (1ULL << 16)
#define KMTL_FAM_COMMON2 (1ULL << 17)
#define KMTL_FAM_COMMON3 (1ULL << 18)
#define KMTL_FAM_MAC2 (1ULL << 20)
#define KMTL_FAM_METAL3 (1ULL << 24)
#define KMTL_FAM_METAL4 (1ULL << 25)

enum kmtl_opcode {
  KMTL_OP_GET_DEVICE_INFO = 1,
  KMTL_OP_CLIENT_OPEN = 2,
  KMTL_OP_CLIENT_CLOSE = 3,
  KMTL_OP_LIST_DEVICES = 4,
  KMTL_OP_GET_COMPLETION_PAGE = 5,

  /*
   * KMTL_OP_WRITE_BUFFER:
   *   req.handle = buffer_handle, req.arg0 = byte_offset, req.arg1 = byte_length.
   *   in_buf = byte_length bytes (<= KMTL_MAX_IN_PAYLOAD), out_buf empty.
   * KMTL_OP_READ_BUFFER:
   *   req.handle = buffer_handle, req.arg0 = byte_offset, req.arg1 = byte_length.
   *   in_buf empty, out_buf receives resp.extra_len >= byte_length bytes (<= KMTL_MAX_OUT_PAYLOAD).
   * KMTL_OP_DIFF_BUFFER:
   *   req.handle = buffer_handle, in_buf = struct kmtl_buf_diff_req + chunk hashes (see below).
   */
  KMTL_OP_CREATE_BUFFER = 10,
  KMTL_OP_DESTROY_BUFFER = 11,
  KMTL_OP_WRITE_BUFFER = 12,
  KMTL_OP_READ_BUFFER = 13,
  KMTL_OP_DIFF_BUFFER = 14,
  KMTL_OP_CREATE_BUFFER_GUEST_PAGES = 15,

  KMTL_OP_CREATE_LIBRARY_SOURCE = 20,
  KMTL_OP_CREATE_LIBRARY_DATA = 21,
  KMTL_OP_DESTROY_LIBRARY = 22,
  KMTL_OP_CREATE_FUNCTION = 23,
  KMTL_OP_DESTROY_FUNCTION = 24,
  KMTL_OP_CREATE_COMPUTE_PIPELINE = 25,
  KMTL_OP_DESTROY_PIPELINE = 26,

  KMTL_OP_CREATE_QUEUE = 30,
  KMTL_OP_DESTROY_QUEUE = 31,

  KMTL_OP_COMMIT_COMMAND_BUFFER = 40,
  KMTL_OP_WAIT_QUEUE = 41,

  /* Graphics opcodes (append-only, gated by KMTL_FEAT_GRAPHICS). */
  KMTL_OP_CREATE_TEXTURE = 50,
  KMTL_OP_DESTROY_TEXTURE = 51,
  KMTL_OP_TEXTURE_REPLACE_REGION = 52,
  KMTL_OP_TEXTURE_GET_BYTES = 53,
  KMTL_OP_CREATE_SAMPLER = 54,
  KMTL_OP_DESTROY_SAMPLER = 55,
  KMTL_OP_CREATE_DEPTH_STENCIL = 56,
  KMTL_OP_DESTROY_DEPTH_STENCIL = 57,
  KMTL_OP_CREATE_RENDER_PIPELINE = 58,
  KMTL_OP_DESTROY_RENDER_PIPELINE = 59,

  /* Display presentation opcodes (append-only, gated by KMTL_FEAT_DISPLAY). */
  KMTL_OP_CREATE_SURFACE = 60,
  KMTL_OP_DESTROY_SURFACE = 61,
  KMTL_OP_CONFIGURE_SURFACE = 62,
  KMTL_OP_ACQUIRE_DRAWABLE = 63,
  KMTL_OP_PRESENT_DRAWABLE = 64,

  /* Cross-process IOSurface and raw input opcodes (append-only). */
  KMTL_OP_EXPORT_IOSURFACE = 81,
  KMTL_OP_IMPORT_IOSURFACE = 82,
  KMTL_OP_POLL_INPUT = 83,

  /* Hardware raytracing acceleration structure opcodes (gated by KMTL_FEAT_RAYTRACING). */
  KMTL_OP_GET_ACCEL_BUILD_SIZES = 90,
  KMTL_OP_CREATE_ACCEL_STRUCT = 91,
  KMTL_OP_DESTROY_ACCEL_STRUCT = 92,
};

#define KMTL_OP_WRITE_BUFFER KMTL_OP_WRITE_BUFFER
#define KMTL_OP_READ_BUFFER KMTL_OP_READ_BUFFER
#define KMTL_OP_DIFF_BUFFER KMTL_OP_DIFF_BUFFER
#define KMTL_OP_CREATE_BUFFER_GUEST_PAGES KMTL_OP_CREATE_BUFFER_GUEST_PAGES
#define KMTL_CMD_EXPORT_IOSURFACE KMTL_OP_EXPORT_IOSURFACE
#define KMTL_CMD_IMPORT_IOSURFACE KMTL_OP_IMPORT_IOSURFACE
#define KMTL_CMD_POLL_INPUT KMTL_OP_POLL_INPUT

enum kmtl_status {
  KMTL_OK = 0,
  KMTL_ERR_INVAL = -22,
  KMTL_ERR_NOMEM = -12,
  KMTL_ERR_NOENT = -2,
  KMTL_ERR_PERM = -1,
  KMTL_ERR_BUSY = -16,
  KMTL_ERR_NOSPC = -28,
  KMTL_ERR_IO = -5,
  KMTL_ERR_COMPILE = -100,
  KMTL_ERR_GPU = -101,
  KMTL_ERR_DEV_REMOVED = -102,
  KMTL_ERR_INVALID_HANDLE = -103,
  KMTL_ERR_UNSUPP = -95,
};

enum kmtl_slot_state {
  KMTL_SLOT_STATE_OFFLINE = 0,
  KMTL_SLOT_STATE_ONLINE = 1,
  KMTL_SLOT_STATE_REMOVAL_REQUESTED = 2,
  KMTL_SLOT_STATE_REMOVED = 3,
};

enum kmtl_cmd_op {
  KMTL_CMD_BEGIN_COMPUTE = 1,
  KMTL_CMD_END_ENCODER = 2,
  KMTL_CMD_SET_PIPELINE = 3,
  KMTL_CMD_SET_BUFFER = 4,
  KMTL_CMD_SET_BUFFER_OFFSET = 5,
  KMTL_CMD_SET_BYTES = 6,
  KMTL_CMD_SET_TG_MEM = 7,
  KMTL_CMD_DISPATCH_THREADGROUPS = 8,
  KMTL_CMD_DISPATCH_THREADS = 9,
  KMTL_CMD_DISPATCH_INDIRECT = 10,
  KMTL_CMD_MEMORY_BARRIER = 11,
  KMTL_CMD_SET_COMPUTE_TEXTURE = 12,
  KMTL_CMD_SET_COMPUTE_SAMPLER = 13,

  KMTL_CMD_BEGIN_BLIT = 20,
  KMTL_CMD_BLIT_COPY_BUFFER = 21,
  KMTL_CMD_BLIT_FILL_BUFFER = 22,
  KMTL_CMD_BLIT_COPY_BUFFER_TO_TEXTURE = 23,
  KMTL_CMD_BLIT_COPY_TEXTURE_TO_BUFFER = 24,
  KMTL_CMD_BLIT_COPY_TEXTURE_TO_TEXTURE = 25,
  KMTL_CMD_BLIT_GENERATE_MIPMAPS = 26,

  /* Render pass, state, resource binding, and draw commands. */
  KMTL_CMD_BEGIN_RENDER_PASS = 40,
  KMTL_CMD_SET_RENDER_PIPELINE = 41,
  KMTL_CMD_SET_VIEWPORT = 42,
  KMTL_CMD_SET_VIEWPORTS = 43,
  KMTL_CMD_SET_SCISSOR_RECT = 44,
  KMTL_CMD_SET_SCISSOR_RECTS = 45,
  KMTL_CMD_SET_CULL_MODE = 46,
  KMTL_CMD_SET_FRONT_FACING_WINDING = 47,
  KMTL_CMD_SET_TRIANGLE_FILL_MODE = 48,
  KMTL_CMD_SET_DEPTH_STENCIL_STATE = 49,
  KMTL_CMD_SET_DEPTH_BIAS = 50,
  KMTL_CMD_SET_DEPTH_CLIP_MODE = 51,
  KMTL_CMD_SET_STENCIL_REF = 52,
  KMTL_CMD_SET_BLEND_COLOR = 53,
  KMTL_CMD_SET_VISIBILITY_RESULT_MODE = 54,

  KMTL_CMD_SET_VERTEX_BUFFER = 60,
  KMTL_CMD_SET_VERTEX_BUFFER_OFFSET = 61,
  KMTL_CMD_SET_VERTEX_BYTES = 62,
  KMTL_CMD_SET_VERTEX_TEXTURE = 63,
  KMTL_CMD_SET_VERTEX_SAMPLER = 64,
  KMTL_CMD_SET_FRAGMENT_BUFFER = 65,
  KMTL_CMD_SET_FRAGMENT_BUFFER_OFFSET = 66,
  KMTL_CMD_SET_FRAGMENT_BYTES = 67,
  KMTL_CMD_SET_FRAGMENT_TEXTURE = 68,
  KMTL_CMD_SET_FRAGMENT_SAMPLER = 69,

  KMTL_CMD_DRAW_PRIMITIVES = 70,
  KMTL_CMD_DRAW_INDEXED_PRIMITIVES = 71,
  KMTL_CMD_DRAW_PRIMITIVES_INDIRECT = 72,
  KMTL_CMD_DRAW_INDEXED_PRIMITIVES_INDIRECT = 73,

  /* Display presentation command (gated by KMTL_FEAT_DISPLAY). */
  KMTL_CMD_PRESENT_DRAWABLE = 80,

  /* Acceleration structure build and raytracing binding commands (gated by KMTL_FEAT_RAYTRACING). */
  KMTL_CMD_BEGIN_ACCEL_STRUCT = 90,
  KMTL_CMD_BUILD_ACCEL_STRUCT = 91,
  KMTL_CMD_SET_COMPUTE_ACCEL_STRUCT = 92,

  /* Explicit resource residency declarations for indirect argument buffers (gated by KMTL_FEAT_GPU_ADDRESS). */
  KMTL_CMD_USE_RESOURCE = 100,
  KMTL_CMD_USE_HEAP = 101,
};

/* VirtIO device-specific PCI configuration space (80 bytes; first 64 bytes v1 compatible). */
struct kmtl_device_config {
  uint32_t magic;
  uint32_t version;
  uint32_t host_page_size;
  uint32_t flags;
  uint64_t max_buffer_length;
  uint64_t recommended_max_working_set_size;
  uint64_t shm_aperture_bytes;
  uint32_t max_threads_per_threadgroup[3];
  uint32_t max_threadgroup_memory_length;
  uint64_t registry_id;
  /* Multi-device hotplug fields (offsets 64..80). */
  uint64_t topology_epoch;
  uint32_t active_devices;
  uint32_t max_slots;
};

/* Request header placed at the start of every VQ0 readable chain (40 bytes). */
struct kmtl_req_hdr {
  uint32_t magic;
  uint32_t version;
  uint32_t opcode;
  uint32_t client_id;
  uint64_t handle;
  uint64_t arg0;
  uint64_t arg1;
};

/* Response header placed at the start of every VQ0 writable chain (32 bytes). */
struct kmtl_resp_hdr {
  int32_t status;
  uint32_t extra_len;
  uint64_t handle;
  uint64_t arg0;
  uint64_t arg1;
};

/* Returned as extra payload for KMTL_OP_GET_DEVICE_INFO (256 bytes). */
struct kmtl_device_info {
  char name[128];
  uint64_t registry_id;
  uint64_t max_buffer_length;
  uint64_t recommended_max_working_set_size;
  uint64_t shm_aperture_bytes;
  uint64_t gpu_family_mask;
  uint32_t max_threads_per_threadgroup[3];
  uint32_t max_threadgroup_memory_length;
  uint32_t host_page_size;
  uint32_t flags;
  uint32_t dmabuf_guard_bytes;
  uint32_t reserved[15];
};

/* Header placed at the start of KMTL_OP_LIST_DEVICES extra payload (16 bytes). */
struct kmtl_list_devices_hdr {
  uint64_t topology_epoch;
  uint32_t count;
  uint32_t total_count;
};

/* Per-slot descriptor returned after kmtl_list_devices_hdr (304 bytes). */
struct kmtl_device_slot_info {
  uint32_t slot_id;
  uint32_t generation;
  uint32_t state;
  uint32_t flags;
  uint64_t bar4_offset;
  uint64_t bar4_size;
  uint64_t private_vram_bytes;
  uint64_t lease_min_ns;
  struct kmtl_device_info info;
};

/* Compile options prefix for KMTL_OP_CREATE_LIBRARY_SOURCE (24 bytes). */
struct kmtl_compile_opts {
  uint32_t fast_math;
  uint32_t language_version;
  uint32_t source_len;
  uint32_t num_macros;
  uint32_t reserved[2];
};

/* Macro entry after source bytes in KMTL_OP_CREATE_LIBRARY_SOURCE: key_len, val_len, key, val. */
struct kmtl_macro_hdr {
  uint32_t key_len;
  uint32_t val_len;
};

/* Header for KMTL_OP_CREATE_FUNCTION payload (16 bytes). */
struct kmtl_function_req {
  uint32_t name_len;
  uint32_t num_constants;
  uint32_t reserved[2];
};

/* Serialized MTLFunctionConstantValues entry (16 bytes + value_len bytes padded to 8B). */
struct kmtl_func_const {
  uint32_t index;
  uint32_t data_type;
  uint32_t value_len;
  uint32_t reserved;
};

/* Every command inside KMTL_OP_COMMIT_COMMAND_BUFFER starts with this 8-byte header. */
struct kmtl_cmd_hdr {
  uint16_t op;
  uint16_t flags;
  uint32_t size;
};

struct kmtl_cmd_set_pipeline {
  struct kmtl_cmd_hdr hdr;
  uint64_t pso_handle;
};

struct kmtl_cmd_set_buffer {
  struct kmtl_cmd_hdr hdr;
  uint32_t index;
  uint32_t reserved;
  uint64_t buf_handle;
  uint64_t offset;
};

struct kmtl_cmd_set_buffer_offset {
  struct kmtl_cmd_hdr hdr;
  uint32_t index;
  uint32_t reserved;
  uint64_t offset;
};

struct kmtl_cmd_set_bytes {
  struct kmtl_cmd_hdr hdr;
  uint32_t index;
  uint32_t length;
};

struct kmtl_cmd_set_tg_mem {
  struct kmtl_cmd_hdr hdr;
  uint32_t index;
  uint32_t length;
};

struct kmtl_cmd_dispatch {
  struct kmtl_cmd_hdr hdr;
  uint64_t gx, gy, gz;
  uint64_t tx, ty, tz;
};

struct kmtl_cmd_dispatch_indirect {
  struct kmtl_cmd_hdr hdr;
  uint64_t buf_handle;
  uint64_t offset;
  uint64_t tx, ty, tz;
};

struct kmtl_cmd_barrier {
  struct kmtl_cmd_hdr hdr;
  uint32_t scope;
  uint32_t reserved;
};

struct kmtl_cmd_blit_copy {
  struct kmtl_cmd_hdr hdr;
  uint64_t src_handle;
  uint64_t src_offset;
  uint64_t dst_handle;
  uint64_t dst_offset;
  uint64_t size;
};

struct kmtl_cmd_blit_fill {
  struct kmtl_cmd_hdr hdr;
  uint64_t dst_handle;
  uint64_t offset;
  uint64_t size;
  uint8_t value;
  uint8_t pad[7];
};

/* --- Graphics Descriptor & Command Stream Structs (all 8-byte aligned) --- */

#define KMTL_TEX_DESC_FLAG_SWIZZLE (1u << 0)
#define KMTL_TEX_DESC_FLAG_VIEW (1u << 1)

/* Payload for KMTL_OP_CREATE_TEXTURE (80 bytes). */
struct kmtl_texture_desc {
  uint32_t texture_type;
  uint32_t pixel_format;
  uint32_t width;
  uint32_t height;
  uint32_t depth;
  uint32_t mipmap_level_count;
  uint32_t sample_count;
  uint32_t array_length;
  uint32_t resource_options;
  uint32_t storage_mode;
  uint32_t usage;
  uint32_t allow_gpu_optimized;
  uint64_t parent_handle;
  uint32_t base_level;
  uint32_t level_count;
  uint32_t base_slice;
  uint32_t slice_count;
  uint8_t swizzle[4];
  uint32_t flags;
};

/* Header for KMTL_OP_TEXTURE_REPLACE_REGION and KMTL_OP_TEXTURE_GET_BYTES (64 bytes). */
struct kmtl_tex_region_req {
  uint32_t x;
  uint32_t y;
  uint32_t z;
  uint32_t width;
  uint32_t height;
  uint32_t depth;
  uint32_t mipmap_level;
  uint32_t slice;
  uint64_t bytes_per_row;
  uint64_t bytes_per_image;
  uint64_t data_len;
  uint32_t flags;
  uint32_t reserved;
};

/* Payload for KMTL_OP_CREATE_SAMPLER (64 bytes). */
struct kmtl_sampler_desc {
  uint32_t min_filter;
  uint32_t mag_filter;
  uint32_t mip_filter;
  uint32_t max_anisotropy;
  uint32_t s_address_mode;
  uint32_t t_address_mode;
  uint32_t r_address_mode;
  uint32_t border_color;
  uint32_t normalized_coordinates;
  uint32_t compare_function;
  float lod_min_clamp;
  float lod_max_clamp;
  uint32_t lod_average;
  uint32_t support_argument_buffers;
  uint32_t reserved[2];
};

/* Stencil descriptor embedded in kmtl_depth_stencil_desc (24 bytes). */
struct kmtl_stencil_desc {
  uint32_t stencil_compare_function;
  uint32_t stencil_failure_operation;
  uint32_t depth_failure_operation;
  uint32_t depth_stencil_pass_operation;
  uint32_t read_mask;
  uint32_t write_mask;
};

/* Payload for KMTL_OP_CREATE_DEPTH_STENCIL (64 bytes). */
struct kmtl_depth_stencil_desc {
  uint32_t depth_compare_function;
  uint32_t depth_write_enabled;
  uint32_t has_front_stencil;
  uint32_t has_back_stencil;
  struct kmtl_stencil_desc front_stencil;
  struct kmtl_stencil_desc back_stencil;
};

#define KMTL_RPSO_FLAG_ALPHA_TO_COVERAGE (1u << 0)
#define KMTL_RPSO_FLAG_ALPHA_TO_ONE (1u << 1)
#define KMTL_RPSO_FLAG_RASTER_ENABLED (1u << 2)
#define KMTL_VERTEX_STRIDE_DYNAMIC UINT32_MAX

/* Per-color-attachment descriptor inside kmtl_render_pipeline_desc (16 bytes). */
struct kmtl_render_color_attach_desc {
  uint32_t pixel_format;
  uint32_t write_mask;
  uint8_t blending_enabled;
  uint8_t rgb_blend_op;
  uint8_t alpha_blend_op;
  uint8_t src_rgb_blend;
  uint8_t dst_rgb_blend;
  uint8_t src_alpha_blend;
  uint8_t dst_alpha_blend;
  uint8_t pad;
};

/* Vertex attribute descriptor trailing kmtl_render_pipeline_desc (16 bytes). */
struct kmtl_vertex_attr_desc {
  uint32_t attr_index;
  uint32_t format;
  uint32_t offset;
  uint32_t buffer_index;
};

/* Vertex buffer layout descriptor trailing kmtl_render_pipeline_desc (16 bytes). */
struct kmtl_vertex_layout_desc {
  uint32_t layout_index;
  uint32_t stride;
  uint32_t step_function;
  uint32_t step_rate;
};

/* Header for KMTL_OP_CREATE_RENDER_PIPELINE (192 bytes + attrs + layouts + optional label). */
struct kmtl_render_pipeline_desc {
  uint64_t vertex_fn_handle;
  uint64_t fragment_fn_handle;
  uint32_t raster_sample_count;
  uint32_t depth_pixel_format;
  uint32_t stencil_pixel_format;
  uint32_t input_primitive_topology;
  uint32_t flags;
  uint32_t num_vertex_attrs;
  uint32_t num_vertex_layouts;
  uint32_t label_len;
  uint32_t reserved[4];
  struct kmtl_render_color_attach_desc color_attachments[KMTL_MAX_COLOR_ATTACHMENTS];
};

#define KMTL_CMD_SAMPLER_FLAG_LOD_CLAMP (1u << 0)

struct kmtl_cmd_set_texture {
  struct kmtl_cmd_hdr hdr;
  uint32_t index;
  uint32_t reserved;
  uint64_t tex_handle;
};

struct kmtl_cmd_set_sampler {
  struct kmtl_cmd_hdr hdr;
  uint32_t index;
  uint32_t flags;
  uint64_t sampler_handle;
  float lod_min;
  float lod_max;
};

struct kmtl_cmd_set_state {
  struct kmtl_cmd_hdr hdr;
  uint64_t state_handle;
};

struct kmtl_viewport_data {
  double origin_x;
  double origin_y;
  double width;
  double height;
  double znear;
  double zfar;
};

struct kmtl_scissor_data {
  uint64_t x;
  uint64_t y;
  uint64_t width;
  uint64_t height;
};

struct kmtl_cmd_set_viewport {
  struct kmtl_cmd_hdr hdr;
  struct kmtl_viewport_data vp;
};

struct kmtl_cmd_set_viewports {
  struct kmtl_cmd_hdr hdr;
  uint32_t count;
  uint32_t reserved;
};

struct kmtl_cmd_set_scissor {
  struct kmtl_cmd_hdr hdr;
  struct kmtl_scissor_data rect;
};

struct kmtl_cmd_set_scissors {
  struct kmtl_cmd_hdr hdr;
  uint32_t count;
  uint32_t reserved;
};

struct kmtl_cmd_set_u32 {
  struct kmtl_cmd_hdr hdr;
  uint32_t value;
  uint32_t aux;
};

struct kmtl_cmd_set_depth_bias {
  struct kmtl_cmd_hdr hdr;
  float depth_bias;
  float slope_scale;
  float clamp;
  uint32_t reserved;
};

struct kmtl_cmd_set_blend_color {
  struct kmtl_cmd_hdr hdr;
  float r;
  float g;
  float b;
  float a;
};

/* Visibility result modes matching Apple MTLVisibilityResultMode. */
#define KMTL_VISIBILITY_MODE_DISABLED 0u
#define KMTL_VISIBILITY_MODE_BOOLEAN  1u
#define KMTL_VISIBILITY_MODE_COUNTING 2u

struct kmtl_cmd_set_visibility_mode {
  struct kmtl_cmd_hdr hdr;
  uint32_t mode;
  uint32_t reserved;
  uint64_t buf_handle;
  uint64_t offset;
};

struct kmtl_cmd_draw_primitives {
  struct kmtl_cmd_hdr hdr;
  uint32_t primitive_type;
  uint32_t reserved;
  uint64_t vertex_start;
  uint64_t vertex_count;
  uint64_t instance_count;
  uint64_t base_instance;
};

struct kmtl_cmd_draw_indexed {
  struct kmtl_cmd_hdr hdr;
  uint32_t primitive_type;
  uint32_t index_type;
  uint64_t index_count;
  uint64_t index_buf_handle;
  uint64_t index_buf_offset;
  uint64_t instance_count;
  int64_t base_vertex;
  uint64_t base_instance;
};

struct kmtl_cmd_draw_indirect {
  struct kmtl_cmd_hdr hdr;
  uint32_t primitive_type;
  uint32_t reserved;
  uint64_t buf_handle;
  uint64_t buf_offset;
};

struct kmtl_cmd_draw_indexed_indirect {
  struct kmtl_cmd_hdr hdr;
  uint32_t primitive_type;
  uint32_t index_type;
  uint64_t index_buf_handle;
  uint64_t index_buf_offset;
  uint64_t indirect_buf_handle;
  uint64_t indirect_buf_offset;
};

/* Render pass attachment structs (80B color, 56B depth, 56B stencil). */
struct kmtl_rp_color_attach {
  uint64_t tex_handle;
  uint64_t resolve_tex_handle;
  uint32_t level;
  uint32_t slice;
  uint32_t depth_plane;
  uint32_t resolve_level;
  uint32_t resolve_slice;
  uint32_t resolve_depth_plane;
  uint16_t load_action;
  uint16_t store_action;
  uint32_t store_action_options;
  double clear_r;
  double clear_g;
  double clear_b;
  double clear_a;
};

struct kmtl_rp_depth_attach {
  uint64_t tex_handle;
  uint64_t resolve_tex_handle;
  uint32_t level;
  uint32_t slice;
  uint32_t depth_plane;
  uint32_t resolve_level;
  uint32_t resolve_slice;
  uint32_t resolve_depth_plane;
  uint16_t load_action;
  uint16_t store_action;
  uint32_t resolve_filter;
  double clear_depth;
};

struct kmtl_rp_stencil_attach {
  uint64_t tex_handle;
  uint64_t resolve_tex_handle;
  uint32_t level;
  uint32_t slice;
  uint32_t depth_plane;
  uint32_t resolve_level;
  uint32_t resolve_slice;
  uint32_t resolve_depth_plane;
  uint16_t load_action;
  uint16_t store_action;
  uint32_t resolve_filter;
  uint32_t clear_stencil;
  uint32_t reserved;
};

/* Followed by color_count (0..8) entries of struct kmtl_rp_color_attach (144B header). */
struct kmtl_cmd_begin_render_pass {
  struct kmtl_cmd_hdr hdr;
  uint32_t color_count;
  uint32_t flags;
  uint32_t rt_width;
  uint32_t rt_height;
  uint32_t rt_array_length;
  uint32_t default_sample_count;
  struct kmtl_rp_depth_attach depth;
  struct kmtl_rp_stencil_attach stencil;
};

/* Blit buffer<->texture command (88 bytes). */
struct kmtl_cmd_blit_buf_tex {
  struct kmtl_cmd_hdr hdr;
  uint64_t buf_handle;
  uint64_t buf_offset;
  uint64_t bytes_per_row;
  uint64_t bytes_per_image;
  uint64_t tex_handle;
  uint32_t slice;
  uint32_t level;
  uint32_t ox;
  uint32_t oy;
  uint32_t oz;
  uint32_t w;
  uint32_t h;
  uint32_t d;
  uint32_t options;
  uint32_t reserved;
};

/* Blit texture->texture command (80 bytes). */
struct kmtl_cmd_blit_tex_tex {
  struct kmtl_cmd_hdr hdr;
  uint64_t src_handle;
  uint64_t dst_handle;
  uint32_t src_slice;
  uint32_t src_level;
  uint32_t src_x;
  uint32_t src_y;
  uint32_t src_z;
  uint32_t w;
  uint32_t h;
  uint32_t d;
  uint32_t dst_slice;
  uint32_t dst_level;
  uint32_t dst_x;
  uint32_t dst_y;
  uint32_t dst_z;
  uint32_t reserved;
};

/* Blit generate mipmaps command (16 bytes). */
struct kmtl_cmd_blit_gen_mipmaps {
  struct kmtl_cmd_hdr hdr;
  uint64_t tex_handle;
};

/* --- Display Surface & Present Structs (all 8-byte aligned) --- */

#define KMTL_SURFACE_FLAG_FRAMEBUFFER_ONLY (1u << 0)
#define KMTL_SURFACE_FLAG_DISPLAY_SYNC     (1u << 1)
#define KMTL_SURFACE_FLAG_QUERY_ONLY       (1u << 2)
#define KMTL_SURFACE_FLAG_ALLOW_TIMEOUT    (1u << 3)

#define KMTL_SURFACE_STATE_CLOSED          (1u << 0)
#define KMTL_SURFACE_STATE_RESIZED         (1u << 1)
#define KMTL_SURFACE_STATE_HIDDEN          (1u << 2)

#define KMTL_PRESENT_FLAG_AT_TIME          (1u << 0)
#define KMTL_PRESENT_FLAG_AFTER_MIN_DUR    (1u << 1)
#define KMTL_PRESENT_FLAG_DISCARD          (1u << 2)

/* Payload for KMTL_OP_CREATE_SURFACE and KMTL_OP_CONFIGURE_SURFACE (32 bytes). */
struct kmtl_surface_desc {
  uint32_t width;
  uint32_t height;
  uint32_t pixel_format;
  uint32_t drawable_count;
  uint32_t flags;
  uint32_t reserved[3];
};

/* Returned as extra payload for KMTL_OP_CREATE_SURFACE and KMTL_OP_CONFIGURE_SURFACE (32 bytes). */
struct kmtl_surface_info {
  uint32_t width;
  uint32_t height;
  uint32_t window_width;
  uint32_t window_height;
  uint32_t scale_milli;
  uint32_t pixel_format;
  uint32_t drawable_count;
  uint32_t state_flags;
};

/* Returned as extra payload for KMTL_OP_ACQUIRE_DRAWABLE (32 bytes). */
struct kmtl_drawable_info {
  uint64_t drawable_id;
  uint64_t texture_handle;
  uint32_t width;
  uint32_t height;
  uint32_t pixel_format;
  uint32_t state_flags;
};

/* Payload for standalone KMTL_OP_PRESENT_DRAWABLE (32 bytes). */
struct kmtl_present_req {
  uint64_t drawable_id;
  uint32_t flags;
  uint32_t reserved;
  uint64_t target_time_ns;
  uint64_t min_duration_ns;
};

/* Command inside KMTL_OP_COMMIT_COMMAND_BUFFER for presentDrawable (48 bytes). */
struct kmtl_cmd_present_drawable {
  struct kmtl_cmd_hdr hdr;
  uint64_t surface_handle;
  uint64_t drawable_id;
  uint32_t flags;
  uint32_t reserved;
  uint64_t target_time_ns;
  uint64_t min_duration_ns;
};

/*
 * Per-queue lockless completion slot in a client's read-only BAR4 completion page (64 bytes).
 * Host writes timing and error fields before release-storing completed_seq directly on the
 * Metal completion callback thread. Guest reads completed_seq with acquire semantics for
 * zero-VM-exit status queries and completion waits.
 */
#define KMTL_COMPLETION_SLOT_SIZE 64u
#define KMTL_MAX_COMPLETION_SLOTS KMTL_MAX_QUEUES_PER_CLIENT

struct kmtl_queue_completion {
  uint64_t completed_seq;
  uint64_t scheduled_seq;
  int32_t last_error;
  uint32_t generation;
  uint64_t gpu_start_ns;
  uint64_t gpu_end_ns;
  uint64_t error_seq;
  uint64_t reserved[2];
};

/* IOUserClient open types and externalMethod selectors. */
#define KMTL_UC_TYPE_DEFAULT 0u
#define KMTL_UC_TYPE_SLOT_DEFERRED 1u
#define KMTL_UC_TYPE_GL_SURFACE 0x20u
#define KMTL_UC_TYPE_CONTROL 0x4B4D544Cu

#define KMTL_UC_SELECTOR_RPC 0u
#define KMTL_UC_SELECTOR_MAP_BUFFER 1u
#define KMTL_UC_SELECTOR_UNMAP_BUFFER 2u
#define KMTL_UC_SELECTOR_OPEN_SLOT 3u
#define KMTL_UC_SELECTOR_WAIT_TOPOLOGY 4u
#define KMTL_UC_SELECTOR_MAP_COMPLETION 5u
#define KMTL_UC_SELECTOR_MARK_IOSURFACE_DIRTY 6u
#define KMTL_UC_SELECTOR_GET_PAGEOFF_STATS 7u
/* IOAccelerator message-filter allowlisted selector aliases for sandboxed GPU processes. */
#define KMTL_UC_SELECTOR_MAP_BUFFER_FILTERED 8u
#define KMTL_UC_SELECTOR_OPEN_SLOT_FILTERED 9u
#define KMTL_UC_SELECTOR_WAIT_TOPOLOGY_FILTERED 10u
/* Legacy OpenGL-on-Metal drawable <-> IOAccelSurface backing surface bridge. */
#define KMTL_UC_SELECTOR_GL_SURFACE_OP 14u
/* Guest-pages zero-copy buffer creation (pinned IOMemoryDescriptor -> host udmabuf). */
#define KMTL_UC_SELECTOR_CREATE_GUEST_BUFFER 15u

#define KMTL_MAX_GUEST_DMABUF_EXTENTS 65536u

struct kmtl_gpa_extent {
  uint64_t gpa;
  uint64_t len;
};

struct kmtl_create_buffer_guest_pages_req {
  uint64_t length;       /* logical Metal buffer byte length */
  uint64_t options;      /* MTLResourceOptions */
  uint32_t page_size;    /* guest page size (4096 or 16384) */
  uint32_t extent_count; /* number of following kmtl_gpa_extent entries */
  uint32_t page_offset;  /* sub-page byte offset into first extent (< page_size) */
  uint32_t reserved;     /* must be 0 */
};

/* Input for KMTL_UC_SELECTOR_CREATE_GUEST_BUFFER (32 bytes). */
struct kmtl_uc_create_guest_buf_req {
  uint64_t user_addr;
  uint64_t length;
  uint64_t options;
  uint32_t flags;
  uint32_t reserved;
};

#define KMTL_GL_SURF_OP_QUERY 0u
#define KMTL_GL_SURF_OP_BIND_IOSURFACE 1u
#define KMTL_GL_SURF_OP_CLEAR 2u
#define KMTL_GL_SURF_MAX_BUFFERS 4u

struct kmtl_uc_call {
  struct kmtl_req_hdr req;
  uint64_t in_ptr;
  uint32_t in_len;
  uint32_t out_cap;
  uint64_t out_ptr;
};

/* --- Cross-Process IOSurface Sharing Structs (8-byte aligned) --- */

/* Returned by KMTL_OP_EXPORT_IOSURFACE and KMTL_OP_IMPORT_IOSURFACE (48 bytes). */
struct kmtl_iosurface_info {
  uint8_t token[KMTL_IOSURFACE_TOKEN_LEN];
  uint32_t width;
  uint32_t height;
  uint32_t pixel_format;
  uint32_t bytes_per_row;
  uint32_t texture_type;
  uint32_t storage_mode;
  uint32_t usage;
  uint32_t flags;
};

/* Payload for KMTL_OP_IMPORT_IOSURFACE (24 bytes). */
struct kmtl_iosurface_import_req {
  uint8_t token[KMTL_IOSURFACE_TOKEN_LEN];
  uint32_t usage_override;
  uint32_t flags;
};

/* Input for KMTL_UC_SELECTOR_MARK_IOSURFACE_DIRTY (48 bytes). */
struct kmtl_iosurface_dirty_req {
  uint32_t surface_id;
  uint32_t plane;
  uint32_t pixel_format;
  uint32_t width;
  uint32_t height;
  uint32_t bytes_per_row;
  uint32_t bytes_per_element;
  uint32_t flags;
  uint8_t token[KMTL_IOSURFACE_TOKEN_LEN];
};

/* Output for KMTL_UC_SELECTOR_GET_PAGEOFF_STATS (64 bytes). */
struct kmtl_pageoff_stats {
  uint32_t enabled;
  uint32_t active_dirty;
  uint32_t active_entries;
  uint32_t max_entries;
  uint64_t registrations;
  uint64_t pageoff_hits;
  uint64_t pageoff_bytes;
  uint64_t pageoff_errors;
  uint64_t orphan_drops;
  uint64_t lru_evictions;
};

/* --- Host->Guest Event-Driven Raw Input Structs (8-byte aligned) --- */

/* Explicit input source fidelity tiers (never hardcode Hz on wire). */
enum kmtl_input_tier {
  KMTL_INPUT_TIER_RAW_HID = 0,       /* Uncapped evdev / IOHIDManager */
  KMTL_INPUT_TIER_OS_SUBFRAME = 1,   /* OS subframe NSView / CGEventTap / Wayland */
  KMTL_INPUT_TIER_WEB_COALESCED = 2, /* Browser pointerrawupdate / getCoalescedEvents */
  KMTL_INPUT_TIER_FRAME_SYNC = 3,    /* Display-synced / Safari / headless fallback */
};

enum kmtl_input_ev_type {
  KMTL_IN_EV_NONE = 0,
  KMTL_IN_EV_KEY_DOWN = 1,
  KMTL_IN_EV_KEY_UP = 2,
  KMTL_IN_EV_MODIFIERS = 3,
  KMTL_IN_EV_PTR_MOVE = 4,
  KMTL_IN_EV_BTN_DOWN = 5,
  KMTL_IN_EV_BTN_UP = 6,
  KMTL_IN_EV_SCROLL = 7,
  KMTL_IN_EV_MAGNIFY = 8,
  KMTL_IN_EV_TOUCH_DOWN = 9,
  KMTL_IN_EV_TOUCH_MOVE = 10,
  KMTL_IN_EV_TOUCH_UP = 11,
  KMTL_IN_EV_FOCUS = 12,
};

#define KMTL_INPUT_FLAG_RAW (1u << 0)
#define KMTL_INPUT_FLAG_COALESCED (1u << 1)
#define KMTL_INPUT_FLAG_SYNTHETIC (1u << 2)
#define KMTL_INPUT_FLAG_REPEAT (1u << 3)
#define KMTL_INPUT_FLAG_PRECISE (1u << 4)

#define KMTL_INPUT_MOD_SHIFT (1u << 16)
#define KMTL_INPUT_MOD_CTRL (1u << 17)
#define KMTL_INPUT_MOD_ALT (1u << 18)
#define KMTL_INPUT_MOD_META (1u << 19)
#define KMTL_INPUT_MOD_CAPS (1u << 20)

#define KMTL_INPUT_CAP_REL_PTR (1u << 0)
#define KMTL_INPUT_CAP_ABS_PTR (1u << 1)
#define KMTL_INPUT_CAP_SCROLL (1u << 2)
#define KMTL_INPUT_CAP_GESTURE (1u << 3)
#define KMTL_INPUT_CAP_TOUCH (1u << 4)

/* Compact fixed-size event record (32 bytes, monotonic nanosecond timestamp). */
typedef struct kmtl_input_event {
  uint64_t timestamp_ns;
  uint16_t type;
  uint16_t code;
  uint32_t flags;
  int32_t x_q16;
  int32_t y_q16;
  int32_t dx_q16;
  int32_t dy_q16;
} kmtl_input_event_t;

/* Explicit input source capability metadata (24 bytes). */
typedef struct kmtl_input_caps {
  uint32_t tier;          /* enum kmtl_input_tier (0..3) */
  uint32_t source_max_hz; /* 0 = event-driven / uncapped */
  uint32_t ring_capacity;
  uint32_t cap_flags;     /* KMTL_INPUT_CAP_* */
  uint32_t reserved[2];
} kmtl_input_caps_t;

/* Header returned by KMTL_OP_POLL_INPUT followed by count events (48 bytes). */
typedef struct kmtl_input_poll_resp {
  kmtl_input_caps_t caps;
  uint32_t count;
  uint32_t pending;
  uint64_t coalesced_count;
  uint64_t dropped_count;
} kmtl_input_poll_resp_t;

/* --- Hardware Raytracing Acceleration Structure Structs (8-byte aligned) --- */

#define KMTL_AS_KIND_BOTTOM  0u
#define KMTL_AS_KIND_TOP     1u
#define KMTL_AS_KIND_GENERIC 2u

#define KMTL_AS_USAGE_REFIT             (1u << 0)
#define KMTL_AS_USAGE_PREFER_FAST_BUILD (1u << 1)
#define KMTL_AS_USAGE_PREFER_FAST_TRACE (1u << 4)
#define KMTL_AS_USAGE_MINIMIZE_MEMORY   (1u << 5)

#define KMTL_AS_GEOM_FLAG_OPAQUE               (1u << 0)
#define KMTL_AS_GEOM_FLAG_NO_DUPLICATE_ANY_HIT (1u << 1)

#define KMTL_AS_INST_DESC_DEFAULT 0u
#define KMTL_AS_INST_DESC_USER_ID 1u

#define KMTL_AS_INST_OPT_DISABLE_CULL (1u << 0)
#define KMTL_AS_INST_OPT_FRONT_CCW    (1u << 1)
#define KMTL_AS_INST_OPT_OPAQUE       (1u << 2)
#define KMTL_AS_INST_OPT_NON_OPAQUE   (1u << 3)

/* Triangle geometry descriptor for BLAS size queries and builds (72 bytes). */
struct kmtl_accel_tri_geom {
  uint64_t vertex_buf_handle;
  uint64_t vertex_buf_offset;
  uint32_t vertex_stride;
  uint32_t vertex_format;
  uint32_t triangle_count;
  uint32_t index_type;
  uint64_t index_buf_handle;
  uint64_t index_buf_offset;
  uint64_t transform_buf_handle;
  uint64_t transform_buf_offset;
  uint32_t geom_flags;
  uint32_t vertex_count;
};

/*
 * Payload for KMTL_OP_GET_ACCEL_BUILD_SIZES (48 bytes header).
 * For KMTL_AS_KIND_BOTTOM: followed by geometry_count entries of struct kmtl_accel_tri_geom.
 * For KMTL_AS_KIND_TOP: uses instance_count.
 */
struct kmtl_accel_build_desc {
  uint32_t kind;
  uint32_t usage_flags;
  uint32_t geometry_count;
  uint32_t instance_count;
  uint64_t instance_buf_handle;
  uint64_t instance_buf_offset;
  uint32_t instance_stride;
  uint32_t instance_desc_type;
  uint32_t blas_count;
  uint32_t reserved;
};

/* Returned as extra payload for KMTL_OP_GET_ACCEL_BUILD_SIZES (32 bytes). */
struct kmtl_accel_sizes {
  uint64_t acceleration_structure_size;
  uint64_t build_scratch_size;
  uint64_t refit_scratch_size;
  uint64_t reserved;
};

/*
 * Command inside KMTL_OP_COMMIT_COMMAND_BUFFER for BLAS/TLAS builds (80 bytes header).
 * For KMTL_AS_KIND_BOTTOM: followed by desc.geometry_count entries of struct kmtl_accel_tri_geom.
 * For KMTL_AS_KIND_TOP: followed by desc.blas_count uint64_t BLAS handles.
 */
struct kmtl_cmd_build_accel_struct {
  struct kmtl_cmd_hdr hdr;
  uint64_t dst_as_handle;
  uint64_t scratch_buf_handle;
  uint64_t scratch_buf_offset;
  struct kmtl_accel_build_desc desc;
};

/* Command binding an acceleration structure to compute [[buffer(index)]] (24 bytes). */
struct kmtl_cmd_set_accel_struct {
  struct kmtl_cmd_hdr hdr;
  uint32_t index;
  uint32_t reserved;
  uint64_t as_handle;
};

/* Chunked buffer diff constants and request payload for KMTL_OP_DIFF_BUFFER (32 bytes). */
#define KMTL_BUF_HASH_CHUNK_BYTES (64u * 1024u)
#define KMTL_BUF_DIFF_MAX_CHUNKS  (1024u * 1024u)

/*
 * Input payload for KMTL_OP_DIFF_BUFFER:
 *   struct kmtl_buf_diff_req header followed by chunk_count little-endian uint64_t guest chunk digests.
 * Chunk digest format (64-bit dual-CRC32, little-endian):
 *   low  32 bits [31:0]  = reflected Castagnoli CRC32C (poly 0x82F63B78, init ~0u, final XOR ~0u)
 *   high 32 bits [63:32] = reflected IEEE 802.3 CRC32  (poly 0xEDB88320, init ~0u, final XOR ~0u)
 *   Known-answer vectors:
 *     "" (0 bytes)           -> 0x0000000000000000ULL
 *     "123456789" (9 bytes)  -> 0xCBF43926E3069283ULL (IEEE 0xCBF43926, CRC32C 0xE3069283)
 *     65536 zero bytes       -> 0xD7978EEB72C0C4A4ULL (IEEE 0xD7978EEB, CRC32C 0x72C0C4A4)
 * Output payload:
 *   ceil(chunk_count / 8) dirty-chunk bitmap bytes (bit (i & 7) of byte (i >> 3)) when resp.arg0 > 0,
 *   else 0 bytes.
 * Response:
 *   resp.arg0 = dirty_chunk_count (0 when range matches guest hashes or known_write_gen)
 *   resp.arg1 = monotonic non-zero host GPU-write generation for this buffer.
 */
struct kmtl_buf_diff_req {
  uint64_t offset;
  uint64_t length;
  uint32_t chunk_bytes;
  uint32_t chunk_count;
  uint64_t known_write_gen;
};

/* --- Host-Authoritative GPU Address & Indirect Residency (gated by KMTL_FEAT_GPU_ADDRESS) --- */

#define KMTL_RES_KIND_BUFFER       1u
#define KMTL_RES_KIND_TEXTURE      2u
#define KMTL_RES_KIND_ACCEL_STRUCT 3u
#define KMTL_RES_KIND_HEAP         4u

#define KMTL_RES_USAGE_READ        (1u << 0)
#define KMTL_RES_USAGE_WRITE       (1u << 1)
#define KMTL_RES_USAGE_SAMPLE      (1u << 2)

#define KMTL_RES_STAGE_VERTEX      (1u << 0)
#define KMTL_RES_STAGE_FRAGMENT    (1u << 1)
#define KMTL_RES_STAGE_COMPUTE     (1u << 2)

#define KMTL_MAX_USE_RESOURCES_PER_ENC 1024u
#define KMTL_MAX_USE_RESOURCES_PER_CB  65536u

/*
 * Optional 16-byte extra response for KMTL_OP_CREATE_BUFFER / KMTL_OP_CREATE_BUFFER_GUEST_PAGES
 * / KMTL_OP_CREATE_ACCEL_STRUCT when client advertises KMTL_CLIENT_CAP_GPU_ADDRESS.
 */
struct kmtl_gpu_address_resp {
  uint64_t guest_va;
  uint64_t reserved;
};

/*
 * Explicit residency command for KMTL_CMD_USE_RESOURCE (100) and KMTL_CMD_USE_HEAP (101) (32 bytes).
 * hdr.flags and reserved MUST be 0.
 */
struct kmtl_cmd_use_resource {
  struct kmtl_cmd_hdr hdr;
  uint64_t handle;
  uint32_t kind;
  uint32_t usage;
  uint32_t stages;
  uint32_t reserved;
};
