#ifndef KIDO_VK_WORKER_INTERNAL_H
#define KIDO_VK_WORKER_INTERNAL_H

/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "kmtl_proto.h"
#ifndef KMTL_OP_WRITE_BUFFER
#define KMTL_OP_WRITE_BUFFER 12u
#endif
#ifndef KMTL_OP_READ_BUFFER
#define KMTL_OP_READ_BUFFER 13u
#endif
#ifndef KMTL_OP_DIFF_BUFFER
#define KMTL_OP_DIFF_BUFFER 14u
#define KMTL_BUF_HASH_CHUNK_BYTES (64u * 1024u)
#define KMTL_BUF_DIFF_MAX_CHUNKS (1024u * 1024u)
struct kmtl_buf_diff_req {
  uint64_t offset;
  uint64_t length;
  uint32_t chunk_bytes;
  uint32_t chunk_count;
  uint64_t known_write_gen;
};
#endif
#include "kmtl_shm.h"
#include "kmtl_surface.h"
#include "air2_bridge.h"
#include "vk_astc_decode.h"
#include "vk_bc_decode.h"
#include "vk_cache.h"
#include "vk_seamless.h"
#include "vk_display.h"
#include "vk_dmabuf_sync.h"
#include "vk_gfx_align.h"
#include "vk_gfx_util.h"
#include "vk_gpu_profile.h"
#include "vk_iosurface.h"
#include "vk_kms.h"
#include "vk_kmst.h"
#include "../gpu-worker/core/kmtl_core_capture.h"
#include "vk_raytracing.h"
#include "vk_readback_sync.h"
#include "vk_sb_lib_cache.h"
#include "vk_tlas_ref_journal.h"
#include "vk_spec_const.h"
#include "vk_spv_link.h"
#include "vk_spv_storage_fmt.h"
#include "vk_tg_spec.h"

#include <errno.h>
#include <fcntl.h>
#include <float.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/dma-buf.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/udmabuf.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#ifdef __linux__
#include <sched.h>
#endif
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <vulkan/vulkan.h>

#ifndef VK_KHR_DYNAMIC_RENDERING_LOCAL_READ_EXTENSION_NAME
#define VK_KHR_DYNAMIC_RENDERING_LOCAL_READ_EXTENSION_NAME "VK_KHR_dynamic_rendering_local_read"
#define VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DYNAMIC_RENDERING_LOCAL_READ_FEATURES_KHR \
  ((VkStructureType)1000232000)
#define VK_IMAGE_LAYOUT_RENDERING_LOCAL_READ_KHR ((VkImageLayout)1000232000)
typedef struct VkPhysicalDeviceDynamicRenderingLocalReadFeaturesKHR {
  VkStructureType sType;
  void *pNext;
  VkBool32 dynamicRenderingLocalRead;
} VkPhysicalDeviceDynamicRenderingLocalReadFeaturesKHR;
#endif
#ifndef VK_EXT_SHADER_STENCIL_EXPORT_EXTENSION_NAME
#define VK_EXT_SHADER_STENCIL_EXPORT_EXTENSION_NAME "VK_EXT_shader_stencil_export"
#endif
#ifndef VK_EXT_RASTERIZATION_ORDER_ATTACHMENT_ACCESS_EXTENSION_NAME
#define VK_EXT_RASTERIZATION_ORDER_ATTACHMENT_ACCESS_EXTENSION_NAME \
  "VK_EXT_rasterization_order_attachment_access"
#define VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_RASTERIZATION_ORDER_ATTACHMENT_ACCESS_FEATURES_EXT \
  ((VkStructureType)1000342000)
#define VK_SUBPASS_DESCRIPTION_RASTERIZATION_ORDER_ATTACHMENT_COLOR_ACCESS_BIT_EXT \
  ((VkSubpassDescriptionFlagBits)0x00000010)
#define VK_PIPELINE_COLOR_BLEND_STATE_CREATE_RASTERIZATION_ORDER_ATTACHMENT_ACCESS_BIT_EXT \
  ((VkPipelineColorBlendStateCreateFlagBits)0x00000001)
typedef struct VkPhysicalDeviceRasterizationOrderAttachmentAccessFeaturesEXT {
  VkStructureType sType;
  void *pNext;
  VkBool32 rasterizationOrderColorAttachmentAccess;
  VkBool32 rasterizationOrderDepthAttachmentAccess;
  VkBool32 rasterizationOrderStencilAttachmentAccess;
} VkPhysicalDeviceRasterizationOrderAttachmentAccessFeaturesEXT;
#endif
#ifndef VK_ARM_RASTERIZATION_ORDER_ATTACHMENT_ACCESS_EXTENSION_NAME
#define VK_ARM_RASTERIZATION_ORDER_ATTACHMENT_ACCESS_EXTENSION_NAME \
  "VK_ARM_rasterization_order_attachment_access"
#endif
#ifndef VK_EXT_ATTACHMENT_FEEDBACK_LOOP_LAYOUT_EXTENSION_NAME
#define VK_EXT_ATTACHMENT_FEEDBACK_LOOP_LAYOUT_EXTENSION_NAME \
  "VK_EXT_attachment_feedback_loop_layout"
#define VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ATTACHMENT_FEEDBACK_LOOP_LAYOUT_FEATURES_EXT \
  ((VkStructureType)1000339000)
#define VK_PIPELINE_CREATE_COLOR_ATTACHMENT_FEEDBACK_LOOP_BIT_EXT \
  ((VkPipelineCreateFlagBits)0x02000000)
#define VK_IMAGE_USAGE_ATTACHMENT_FEEDBACK_LOOP_BIT_EXT ((VkImageUsageFlagBits)0x00080000)
typedef struct VkPhysicalDeviceAttachmentFeedbackLoopLayoutFeaturesEXT {
  VkStructureType sType;
  void *pNext;
  VkBool32 attachmentFeedbackLoopLayout;
} VkPhysicalDeviceAttachmentFeedbackLoopLayoutFeaturesEXT;
#endif
#ifndef VK_KHR_PUSH_DESCRIPTOR_EXTENSION_NAME
#define VK_KHR_PUSH_DESCRIPTOR_EXTENSION_NAME "VK_KHR_push_descriptor"
#define VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PUSH_DESCRIPTOR_PROPERTIES_KHR \
  ((VkStructureType)1000080000)
#define VK_DESCRIPTOR_SET_LAYOUT_CREATE_PUSH_DESCRIPTOR_BIT_KHR \
  ((VkDescriptorSetLayoutCreateFlagBits)0x00000001)
typedef struct VkPhysicalDevicePushDescriptorPropertiesKHR {
  VkStructureType sType;
  void *pNext;
  uint32_t maxPushDescriptors;
} VkPhysicalDevicePushDescriptorPropertiesKHR;
typedef void(VKAPI_PTR *PFN_vkCmdPushDescriptorSetKHR)(
    VkCommandBuffer commandBuffer,
    VkPipelineBindPoint pipelineBindPoint,
    VkPipelineLayout layout,
    uint32_t set,
    uint32_t descriptorWriteCount,
    const VkWriteDescriptorSet *pDescriptorWrites);
#endif

#define KMTL_OCC_QUERY_CAP 256u

extern char **environ;

#define KMTL_FRAME_GUEST_RPC 0u
#define KMTL_FRAME_VMM_RESET 1u
#define KMTL_FRAME_GUEST_RPC_PREFLUSHED 2u
#define KMTL_FRAME_CHECKPOINT 3u
#define KMTL_FRAME_RESTORE 4u
#define KMTL_FRAME_CHECKPOINT_FD 5u
#define KMTL_FRAME_RESTORE_FD 6u
#define KMTL_FRAME_GUEST_RPC_FD 7u
#define KMTL_FRAME_VMM_QUIESCE 8u
#define KMTL_BLIT_FILL_FLAG_VRAM_ZEROIZE (1u << 0)
#define KMTL_FLUSH_MAX_HELPERS 32u
#define KMTL_FLUSH_PAR_MIN_BYTES (1u << 20)
#define KMTL_INIT_CMD_SLOTS 8u
#define KMTL_CHUNK_MAX_DISP_SM 64u
#define KMTL_CHUNK_MAX_WG_SM 32768ULL
#define KMTL_INDIRECT_WG_ESTIMATE 1024ULL
#define KMTL_STAGING_BYTES (4u * 1024u * 1024u)
#define KMTL_STAGING_FALLBACK_BYTES (1u * 1024u * 1024u)
#define KMTL_DARWIN_PAGE_SIZE 16384u
#define KMTL_MAX_LIB_SOURCE_BYTES (4u * 1024u * 1024u)
#define KMTL_MAX_TOTAL_LIB_SOURCE_BYTES (32u * 1024u * 1024u)
#define KMTL_MAX_TOTAL_LIB_BINARY_BYTES (512u * 1024u * 1024u)
#define KMTL_MAX_TOTAL_FN_SPIRV_BYTES (256u * 1024u * 1024u)
#define KMTL_MAX_FN_NAME_LEN 512u
#define KMTL_MAX_SHM_BYTES (16ULL << 40)
#define KMTL_DEF_MAX_SHM_BYTES (2ULL << 30)
#define KMTL_DEF_MAX_VRAM_BYTES (2ULL << 30)
#define KMTL_CAP_MAX_VRAM_BYTES (1ULL << 40)
#define KMTL_DEF_MAX_RPC_BYTES KMTL_MAX_IN_PAYLOAD
#define KMTL_DEF_MAX_INFLIGHT_CMDS 64u
#define KMTL_CAP_MAX_INFLIGHT_CMDS 4096u
#define KMTL_DEF_MAX_CLIENTS 512u
#define KMTL_CAP_MAX_CLIENTS 65536u
#define KMTL_DEF_MAX_BUFFERS_PER_CLIENT 4096u
#define KMTL_DEF_MAX_LIBS_PER_CLIENT 256u
#define KMTL_DEF_MAX_FNS_PER_CLIENT 1024u
#define KMTL_DEF_MAX_PSOS_PER_CLIENT 1024u
#define KMTL_DEF_MAX_QUEUES_PER_CLIENT 128u
#define KMTL_DEF_MAX_TEXTURES_PER_CLIENT 2048u
#define KMTL_DEF_MAX_SAMPLERS_PER_CLIENT 512u
#define KMTL_DEF_MAX_DS_PER_CLIENT 256u
#define KMTL_DEF_MAX_RPSOS_PER_CLIENT 512u
#define KMTL_CAP_MAX_OBJS_PER_CLIENT 1048576u
#define KMTL_DEF_MAX_PSO_SPECS 512u
#define KMTL_CAP_MAX_PSO_SPECS 4096u
#define KMTL_DEF_MAX_RPSO_VARIANTS 64u
#define KMTL_DEF_MAX_RPSO_SPEC_VARIANTS 128u
#define KMTL_DEF_DRAIN_MS 30000ULL
#define KMTL_DEF_FENCE_MS 10000ULL
#define KMTL_DEF_COMPILE_MS 15000ULL
#define KMTL_CAP_TIMEOUT_MS 3600000ULL
#define KMTL_RPC_INIT_READ_CAP 65536u
#define KMTL_PTR_TAG_BYTES 0x80000000u
#define KMTL_VALID_BUF_SLOT_MASK ((1u << KMTL_MAX_BUFFER_SLOTS) - 1u)
#define KMTL_SAVED_CLEAR_TRANSIENT_INIT_BIT (1u << 31)
#define VK_POOL_SSBO_CAP 8192u
#define VK_POOL_UBO_CAP 1024u
#define VK_POOL_TEX_CAP 4096u
#define VK_POOL_IMG_CAP 1024u
#define VK_POOL_SAMP_CAP 4096u
#define VK_POOL_COMB_CAP 1024u
#define VK_POOL_MAX_SETS 2048u

typedef enum {
  KMTL_BUF_TIER_STAGING = 0,
  KMTL_BUF_TIER_DMABUF = 1,
  KMTL_BUF_TIER_HOST_PTR = 2,
} kmtl_buf_tier_t;

#define KMTL_RO_CONST_BYTES      (1024u * 1024u)
#define KMTL_RO_CONST_HALF_BYTES (KMTL_RO_CONST_BYTES / 2u)
#define KMTL_RO_CONST_CACHE_CAP  512u
#define KMTL_RO_CONST_CACHE_MASK (KMTL_RO_CONST_CACHE_CAP - 1u)
#define KMTL_RO_CONST_MAX_ITEM   4096u

typedef struct {
  uint64_t hash;
  uint32_t off;
  uint32_t len;
  uint32_t gen;
} vk_ro_const_ent_t;

typedef struct {
  VkBuffer buf;
  VkDeviceMemory mem;
  uint8_t *ptr;
  uint64_t size;
  uint64_t alloc_bytes;
  uint64_t cursor;
  uint32_t gen;
  uint32_t active_half;
  uint32_t half_inflight[2];
  bool init_failed;
  vk_ro_const_ent_t *ent;
} vk_ro_const_t;

typedef struct {
  bool active;
  uint32_t client_id;
  uint64_t client_caps;
  uint64_t comp_shm_off;
  uint64_t comp_len;
  uint32_t comp_slot_count;
  uint64_t comp_used_mask;
  uint32_t comp_slot_gen[KMTL_MAX_COMPLETION_SLOTS];
  vk_ro_const_t ro_const;
} vk_client_t;

typedef struct {
  uint32_t ref_count;
  uint32_t kind; /* KMST_LIB_SOURCE or KMST_LIB_DATA */
  uint8_t sha256[KMST_SHA256_LEN];
  uint8_t *payload;
  size_t payload_len;
  kido_air2_fn_table_t fn_table;
  bool has_fn_table;
  uint8_t air_cache_digest[32];
  bool has_air_cache_digest;
  uint64_t sb_lib_id;
  uint32_t sb_cached_client_id;
  uint64_t sb_cached_slot_gen;
} vk_lib_blob_t;

typedef struct {
  uint32_t ref_count;
  uint8_t sha256[KMST_SHA256_LEN];
  vk_lib_blob_t *lib_blob;
  char name[KMTL_MAX_FN_NAME_LEN + 1u];
  uint8_t *payload;
  size_t payload_len;
  uint32_t fn_type;
  bool is_binary;
  uint32_t binding_mask;
  uint32_t readonly_mask;
  uint32_t immediate_slot;
  uint32_t immediate_size;
  uint32_t *spirv;
  size_t spirv_bytes;
  kido_vk_varying_list_t *varyings;
  bool varyings_parsed;
} vk_fn_spec_t;

typedef struct {
  uint64_t epoch;
  uint64_t write_enc_id;
  uint64_t read_enc_id;
  VkPipelineStageFlags2 write_stage;
  VkAccessFlags2 write_access;
  VkPipelineStageFlags2 prev_write_stage;
  VkAccessFlags2 prev_write_access;
  VkPipelineStageFlags2 synced_read_stages;
  VkAccessFlags2 synced_read_access;
  VkPipelineStageFlags2 prev_synced_read_stages;
  VkAccessFlags2 prev_synced_read_access;
  VkPipelineStageFlags2 pending_read_stages;
  VkPipelineStageFlags2 prev_read_stages;
} vk_sync_state_t;

#define KMTL_BARRIER_BATCH_CAP 32u

typedef struct {
  VkImageMemoryBarrier2 img[KMTL_BARRIER_BATCH_CAP];
  uint32_t n_img;
  VkBufferMemoryBarrier2 buf[KMTL_BARRIER_BATCH_CAP];
  uint32_t n_buf;
  uint32_t flush_count;
} vk_barrier_batch_t;

static inline void vk_barrier_batch_init(vk_barrier_batch_t *b) {
  b->n_img = 0u;
  b->n_buf = 0u;
  b->flush_count = 0u;
}

typedef enum {
  KMTL_BACKING_BAR4 = 0,
  KMTL_BACKING_PRIVATE_VRAM = 1,
  KMTL_BACKING_GUEST_DMABUF = 2,
} kmtl_buf_backing_t;

typedef struct {
  bool active;
  bool pending_destroy;
  uint64_t handle;
  uint32_t client_id;
  uint64_t resource_options;
  kmtl_buf_backing_t backing;
  uint32_t guest_page_offset;
  uint64_t guest_mapped_bytes;
  uint64_t shm_offset;
  uint64_t shm_len;
  uint64_t vram_bytes;
  uint64_t aligned_len;
  uint64_t requested_len;
  bool is_private;
  bool needs_clear;
  bool is_dmabuf;
  bool is_host_ptr;
  bool flush_deferred;
  bool gpu_dirty;
  kido_vk_dmabuf_sync_state_t dmabuf_sync_st;
  int dmabuf_fd;
  uint32_t inflight_refs;
  uint32_t inflight_write_refs;
  uint32_t deferred_refs;
  uint32_t deferred_write_refs;
  uint64_t last_touch_gen;
  size_t last_touch_pos;
  uint64_t gpu_write_gen;
  vk_sync_state_t sync;
  VkBuffer buffer;
  VkDeviceMemory memory;
  void *mapped;
  bool mapped_is_cached;
} vk_buffer_t;

static inline bool vk_buf_has_bar4(const vk_buffer_t *b) {
  return b && b->backing == KMTL_BACKING_BAR4;
}

static inline bool vk_buf_is_vram(const vk_buffer_t *b) {
  return b && b->backing == KMTL_BACKING_PRIVATE_VRAM;
}

static inline bool vk_buf_is_guest_dmabuf(const vk_buffer_t *b) {
  return b && b->backing == KMTL_BACKING_GUEST_DMABUF;
}

static inline bool vk_buf_needs_staging_host_access(const vk_buffer_t *b) {
  return b && b->backing != KMTL_BACKING_BAR4;
}

static inline uint32_t vk_buf_gpu_inflight_refs(const vk_buffer_t *b) {
  if (!b || b->inflight_refs <= b->deferred_refs) return 0u;
  return b->inflight_refs - b->deferred_refs;
}

static inline void vk_buf_bump_write_gen(vk_buffer_t *b) {
  if (!b) return;
  b->gpu_write_gen++;
  if (b->gpu_write_gen < 2ULL) b->gpu_write_gen = 2ULL;
}

typedef struct {
  bool active;
  uint64_t handle;
  uint32_t client_id;
  bool is_binary;
  char *source;
  size_t source_len;
  uint8_t *binary;
  size_t binary_len;
  air2_msl_macro_t *macros;
  char **macro_keys;
  char **macro_vals;
  size_t num_macros;
  size_t macro_bytes;
  vk_lib_blob_t *blob;
} vk_library_t;

typedef struct {
  uint32_t index;
  uint32_t data_type;
  uint32_t value_len;
  uint8_t value[64];
} vk_func_const_t;

typedef struct {
  bool active;
  uint64_t handle;
  uint32_t client_id;
  uint32_t fn_type; /* KMTL_FN_TYPE_{VERTEX,FRAGMENT,KERNEL} */
  char name[KMTL_MAX_FN_NAME_LEN + 1u];
  uint32_t *spirv;
  size_t spirv_bytes;
  uint32_t binding_mask;
  uint32_t readonly_mask;
  uint32_t immediate_slot;
  uint32_t immediate_size;
  kido_spv_info_t spv_info;
  vk_func_const_t *consts;
  uint32_t num_consts;
  bool is_binary;
  vk_fn_spec_t *spec;
} vk_function_t;

typedef enum {
  VK_PIPE_STATE_READY = 0,
  VK_PIPE_STATE_PENDING = 1,
  VK_PIPE_STATE_FAILED = 2,
} vk_pipe_state_t;

typedef struct {
  uint32_t tx, ty, tz;
  VkFormat storage_fmts[KMTL_VK_MAX_GFX_TEXTURES];
  bool has_tg_spec;
  uint32_t tg_mem_bytes[KMTL_MAX_TG_MEM_SLOTS];
  VkShaderModule spec_shader;
  uint64_t last_used;
  vk_pipe_state_t state;
  VkPipeline pipeline;
} vk_pso_spec_t;

typedef struct {
  bool active;
  bool pending_destroy;
  bool needs_storage_fmt_spec;
  bool ds_is_push;
  bool has_tg_spec;
  kido_vk_tg_spec_plan_t tg_plan;
  uint64_t handle;
  uint64_t internal_id;
  uint32_t client_id;
  uint32_t inflight_refs;
  uint32_t async_compile_refs;
  VkShaderModule shader;
  VkDescriptorSetLayout ds_layout;
  VkPipelineLayout pipe_layout;
  uint32_t binding_mask;
  uint32_t readonly_mask;
  uint32_t immediate_slot;
  uint32_t immediate_size;
  uint32_t spv_writable_buf_mask;
  uint32_t spv_ubo_buf_mask;
  bool has_push_constants;
  kido_spv_info_t spv_info;
  uint32_t max_tg;
  uint64_t pso_flags;
  bool is_binary;
  vk_func_const_t *consts;
  uint32_t num_consts;
  vk_pso_spec_t *specs;
  size_t num_specs;
  size_t specs_cap;
  size_t last_spec_idx;
  uint64_t spec_use_clock;
  uint64_t last_touch_gen;
  vk_fn_spec_t *fn_spec;
} vk_pipeline_t;

typedef enum {
  KIDO_VK_ASTC_BACKING_AUTO = 0,
  KIDO_VK_ASTC_BACKING_BC7 = 1,
  KIDO_VK_ASTC_BACKING_RGBA8 = 2,
} kido_vk_astc_backing_mode_t;

typedef struct vk_image_backing {
  uint32_t ref_count;
  uint32_t inflight_refs;
  VkImage image;
  VkDeviceMemory memory;
  VkFormat vk_format;
  VkImageType img_type;
  VkImageUsageFlags vk_usage;
  VkImageAspectFlags aspect_mask;
  kido_vk_pixfmt_t pixfmt;
  uint32_t width;
  uint32_t height;
  uint32_t depth;
  uint32_t mip_levels;
  uint32_t array_layers;
  uint32_t sample_count;
  VkImageLayout mip_layouts[16];
  vk_sync_state_t mip_sync[16];
  uint32_t needs_clear_mip_mask;
  bool is_transient;
  bool transient_needs_init;
  bool is_lazily_allocated;
  uint64_t allocated_bytes;
  bool is_cube_compatible;
  bool is_mutable_format;
  uint32_t sw_bc_mtl_fmt;
  uint32_t sw_astc_mtl_fmt;
  bool sw_astc_is_bc7;
  kido_astc_shadow_t *astc_shadow;
  struct vk_image_backing *plane1_backing;
  struct kmtl_texture_desc create_desc;
} vk_image_backing_t;

typedef struct {
  bool active;
  bool pending_destroy;
  uint64_t handle;
  uint32_t client_id;
  uint32_t inflight_refs;
  vk_image_backing_t *backing;
  VkImageView sample_view;
  VkImageView attach_view;
  VkImageView storage_view;
  uint32_t mtl_texture_type;
  uint32_t mtl_pixel_format;
  uint32_t sw_bc_mtl_fmt;
  uint32_t sw_astc_mtl_fmt;
  kido_vk_pixfmt_t pixfmt;
  uint32_t width;
  uint32_t height;
  uint32_t depth;
  uint32_t mip_levels;
  uint32_t array_length;
  uint32_t total_slices;
  uint32_t sample_count;
  uint32_t storage_mode;
  uint32_t usage;
  uint32_t base_level;
  uint32_t base_slice;
  VkImageViewType view_type;
  VkComponentMapping swizzle;
  VkComponentMapping user_swizzle;
  bool is_view;
  bool a8_over_r8_view;
  bool is_iosurface;
  bool can_linear_blit;
  uint64_t last_touch_gen;
  struct kmtl_texture_desc desc;
} vk_texture_t;

typedef struct {
  bool active;
  uint64_t handle;
  uint32_t client_id;
  uint64_t signaled_value;
} vk_shared_event_t;

typedef struct {
  bool active;
  bool pending_destroy;
  uint64_t handle;
  uint32_t client_id;
  uint32_t inflight_refs;
  uint64_t last_touch_gen;
  VkSampler sampler;
  struct kmtl_sampler_desc desc;
} vk_sampler_t;

typedef struct {
  bool active;
  bool pending_destroy;
  uint64_t handle;
  uint32_t client_id;
  uint32_t inflight_refs;
  uint64_t last_touch_gen;
  VkCompareOp depth_compare;
  bool depth_write;
  bool depth_test;
  bool stencil_test;
  VkStencilOpState front;
  VkStencilOpState back;
  struct kmtl_depth_stencil_desc desc;
} vk_depth_stencil_t;

typedef struct {
  uint32_t topo_class;
  uint32_t fill_mode;
  uint32_t depth_clamp;
  bool uses_legacy_rp;
  bool is_header_spec;
  bool has_storage_fmt_spec;
  uint32_t spec_vals[KIDO_VK_SPEC_MAX_WORDS];
  VkFormat storage_fmts[2][KMTL_VK_MAX_GFX_TEXTURES];
  VkShaderModule vtx_spec_shader;
  VkShaderModule frag_spec_shader;
  uint64_t last_used;
  vk_pipe_state_t state;
  VkPipeline pipeline;
} vk_rpso_variant_t;

typedef struct {
  bool active;
  bool pending_destroy;
  bool has_header_spec;
  bool vtx_needs_storage_fmt_spec;
  bool frag_needs_storage_fmt_spec;
  uint64_t handle;
  uint64_t internal_id;
  uint32_t client_id;
  uint32_t inflight_refs;
  uint32_t async_compile_refs;
  vk_pipe_state_t init_state;
  VkShaderModule vtx_shader;
  VkShaderModule frag_shader;
  VkShaderModule spec_frag_shader;
  uint32_t *linked_frag_spirv;
  size_t linked_frag_spirv_bytes;
  kido_vk_header_spec_plan_t header_spec;
  uint64_t variant_use_clock;
  char vtx_entry[128];
  char frag_entry[128];
  vk_func_const_t *vtx_consts;
  uint32_t vtx_num_consts;
  vk_func_const_t *frag_consts;
  uint32_t frag_num_consts;
  kido_spv_info_t vtx_spv;
  kido_spv_info_t frag_spv;
  bool has_frag;
  bool vtx_is_binary;
  bool frag_is_binary;
  VkDescriptorSetLayout ds_layouts[2];
  bool ds_is_push[2];
  VkPipelineLayout pipe_layout;
  VkRenderPass compat_render_pass;
  bool has_push_constants;
  uint32_t vtx_immediate_slot;
  uint32_t vtx_immediate_size;

  uint32_t sample_count;
  uint32_t color_count;
  VkFormat color_formats[KMTL_MAX_COLOR_ATTACHMENTS];
  VkPipelineColorBlendAttachmentState color_blends[KMTL_MAX_COLOR_ATTACHMENTS];
  VkFormat depth_format;
  VkFormat stencil_format;
  bool alpha_to_coverage;
  bool alpha_to_one;
  bool raster_enabled;
  uint32_t default_topo_class;
  uint32_t num_vtx_attrs;
  struct kmtl_vertex_attr_desc vtx_attrs[KMTL_MAX_VERTEX_ATTRS];
  uint32_t num_vtx_layouts;
  struct kmtl_vertex_layout_desc vtx_layouts[KMTL_MAX_VERTEX_LAYOUTS];
  uint32_t vtx_input_buf_mask;

  vk_rpso_variant_t *variants;
  size_t num_variants;
  size_t variants_cap;
  uint64_t last_touch_gen;
  vk_fn_spec_t *vtx_spec;
  vk_fn_spec_t *frag_spec;
  uint8_t *desc_payload;
  size_t desc_len;
} vk_render_pipeline_t;

#define KMTL_SLOT_ALIAS_SCRATCH_CAP 32u

typedef struct {
  VkImage image;
  VkDeviceMemory memory;
  uint64_t alloc_bytes;
} vk_deferred_img_t;

typedef struct {
  VkBuffer buffer;
  VkDeviceMemory memory;
} vk_deferred_buf_t;

typedef struct {
  VkImage image;
  VkDeviceMemory memory;
  VkImageView view;
  VkFormat vk_format;
  VkFormat view_format;
  VkImageType img_type;
  VkImageViewType view_type;
  VkImageCreateFlags create_flags;
  VkImageAspectFlags aspect_mask;
  VkImageAspectFlags sample_aspect;
  VkComponentMapping swizzle;
  uint64_t cb_gen;
  uint64_t cached_enc_id;
  const vk_image_backing_t *cached_bk;
  uint32_t cached_base_level;
  uint32_t cached_base_slice;
  uint32_t width;
  uint32_t height;
  uint32_t depth;
  uint32_t mip_levels;
  uint32_t array_layers;
  uint64_t alloc_bytes;
  uint64_t last_use_gen;
} vk_alias_scratch_t;

typedef struct {
  VkDescriptorPool pool;
  uint32_t sets_used;
} vk_desc_pool_chunk_t;

typedef struct {
  VkBuffer buf;
  VkDeviceMemory mem;
  uint8_t *ptr;
  uint64_t cap;
  uint64_t map_len;
  int memfd;
  int dmabuf_fd;
  bool is_dmabuf;
} vk_readback_buf_t;

static inline void vk_readback_buf_init(vk_readback_buf_t *rb) {
  memset(rb, 0, sizeof(*rb));
  rb->memfd = -1;
  rb->dmabuf_fd = -1;
}

typedef struct {
  VkCommandBuffer cmd_buf;
  VkFence fence;
  int sync_fd;
  bool sync_fd_signaled;
  bool sync_fd_error;
  vk_desc_pool_chunk_t *desc_pools;
  size_t n_desc_pools;
  size_t cap_desc_pools;
  size_t cur_desc_pool;
  VkQueryPool query_pool;
  VkQueryPool occ_query_pool;
  VkBuffer staging_buf;
  VkDeviceMemory staging_mem;
  uint8_t *staging_ptr;
  uint64_t staging_hwm;
  uint32_t staging_owner_cid;

  bool in_flight;
  bool is_chunk_part;
  bool has_gpu_cmd;
  bool had_timestamps;
  uint8_t ro_const_half_mask;
  uint64_t queue_handle;
  uint32_t client_id;
  uint64_t queue_seq;
  uint64_t submit_ns;

  size_t *touched_idx;
  bool *touched_written;
  size_t n_touched;
  size_t cap_touched;

  size_t *used_pso_idx;
  size_t n_used_psos;
  size_t cap_used_psos;

  size_t *used_tex_idx;
  size_t n_used_texs;
  size_t cap_used_texs;

  size_t *used_samp_idx;
  size_t n_used_samps;
  size_t cap_used_samps;

  size_t *used_ds_idx;
  size_t n_used_ds;
  size_t cap_used_ds;

  size_t *used_rpso_idx;
  size_t n_used_rpsos;
  size_t cap_used_rpsos;

  size_t *used_as_idx;
  size_t n_used_as;
  size_t cap_used_as;

  VkPipeline *deferred_pipes;
  size_t n_deferred_pipes;
  size_t cap_deferred_pipes;

  VkShaderModule *deferred_shaders;
  size_t n_deferred_shaders;
  size_t cap_deferred_shaders;

  VkImageView *deferred_views;
  size_t n_deferred_views;
  size_t cap_deferred_views;

  VkRenderPass *deferred_rps;
  size_t n_deferred_rps;
  size_t cap_deferred_rps;

  VkFramebuffer *deferred_fbs;
  size_t n_deferred_fbs;
  size_t cap_deferred_fbs;

  vk_deferred_img_t *deferred_imgs;
  size_t n_deferred_imgs;
  size_t cap_deferred_imgs;

  vk_deferred_buf_t *deferred_bufs;
  size_t n_deferred_bufs;
  size_t cap_deferred_bufs;

  VkAccelerationStructureKHR *deferred_as;
  size_t n_deferred_as;
  size_t cap_deferred_as;

  kido_vk_tlas_ref_journal_t tlas_ref_journal;

  vk_alias_scratch_t alias_scratch[KMTL_SLOT_ALIAS_SCRATCH_CAP];
  uint32_t n_alias_scratch;
  uint64_t alias_scratch_gen;

  VkImageLayout (*saved_tex_layouts)[16];
  vk_sync_state_t (*saved_tex_sync)[16];
  uint32_t *saved_tex_clear_masks;
  uint8_t *saved_tex_mip_counts;
  size_t n_saved_tex_layouts;
  size_t cap_saved_tex_layouts;
  vk_sync_state_t *saved_buf_sync;
  size_t n_saved_buf_sync;
  size_t cap_saved_buf_sync;

  vk_readback_buf_t present_rb;
  bool has_present;
  uint64_t present_surface_handle;
  uint64_t present_tex_handle;
  uint32_t present_slot_idx;
  uint32_t present_slot_gen;
  uint32_t present_width;
  uint32_t present_height;
  uint32_t present_mtl_pf;
  uint32_t present_bpr;
  uint32_t present_data_len;
  kido_vk_align_cache_t align_cache;
} vk_cmd_slot_t;

typedef struct {
  uint64_t seq;
  uint64_t gpu_start_ns;
  uint64_t gpu_end_ns;
} vk_seq_timing_t;

typedef struct {
  bool active;
  uint64_t handle;
  uint32_t client_id;
  uint64_t submitted_seq;
  uint64_t completed_seq;
  uint64_t published_seq;
  uint64_t last_start_ns;
  uint64_t last_end_ns;
  uint32_t comp_slot_idx;
  uint32_t comp_gen;
  int32_t last_error;
  vk_seq_timing_t timings[64];
} vk_queue_t;

#if defined(__aarch64__)
typedef struct {
  pthread_mutex_t mu;
  pthread_cond_t cv_start;
  pthread_cond_t cv_done;
  pthread_t *threads;
  uint32_t n_threads;
  bool initialized;
  bool init_failed;
  bool stop;
  uint64_t gen;
  uint32_t done;
  uintptr_t start_addr;
  size_t total_lines;
  uint64_t line_size;
  bool invalidate;
} flush_pool_t;
#endif

#define KMTL_MAX_DEFERRED_CBS 256u

typedef struct {
  VkShaderModule vtx_shader;
  VkShaderModule frag_shader;
  char vtx_entry[128];
  char frag_entry[128];
  vk_func_const_t *vtx_consts;
  uint32_t vtx_num_consts;
  vk_func_const_t *frag_consts;
  uint32_t frag_num_consts;
  bool has_frag;
  bool frag_has_input_att;
  VkPipelineLayout pipe_layout;
  VkRenderPass legacy_rp;
  uint32_t sample_count;
  uint32_t color_count;
  VkFormat color_formats[KMTL_MAX_COLOR_ATTACHMENTS];
  VkPipelineColorBlendAttachmentState color_blends[KMTL_MAX_COLOR_ATTACHMENTS];
  VkFormat depth_format;
  VkFormat stencil_format;
  bool alpha_to_coverage;
  bool alpha_to_one;
  bool raster_enabled;
  uint32_t num_vtx_attrs;
  struct kmtl_vertex_attr_desc vtx_attrs[KMTL_MAX_VERTEX_ATTRS];
  uint32_t num_vtx_layouts;
  struct kmtl_vertex_layout_desc vtx_layouts[KMTL_MAX_VERTEX_LAYOUTS];
  uint32_t topo_class;
  uint32_t fill_mode;
  uint32_t depth_clamp;
  bool uses_legacy_rp;
  bool is_header_spec;
  uint32_t header_spec_count;
  uint32_t header_spec_ids[KIDO_VK_SPEC_MAX_WORDS];
  uint32_t header_spec_vals[KIDO_VK_SPEC_MAX_WORDS];
} vk_rpso_compile_desc_t;

typedef struct {
  VkShaderModule base_shader;
  VkPipelineLayout pipe_layout;
  char entry_name[128];
  vk_func_const_t *consts;
  uint32_t num_consts;
  uint32_t tx, ty, tz;
  bool needs_storage_fmt_spec;
  VkFormat storage_fmts[KMTL_VK_MAX_GFX_TEXTURES];
  bool use_tg_spec;
  bool needs_tg_growth;
  kido_vk_tg_spec_plan_t tg_plan;
  uint32_t tg_mem_bytes[KMTL_MAX_TG_MEM_SLOTS];
  uint32_t *spirv_copy;
  size_t spirv_bytes;
} vk_pso_compile_desc_t;

typedef enum {
  VK_ASYNC_JOB_RENDER = 0,
  VK_ASYNC_JOB_COMPUTE = 1,
} vk_async_job_kind_t;

typedef struct vk_async_compile_job {
  struct vk_async_compile_job *next;
  vk_async_job_kind_t kind;
  uint64_t rpso_internal_id;
  uint64_t pso_internal_id;
  bool is_init_variant;
  vk_rpso_compile_desc_t desc;
  vk_pso_compile_desc_t comp_desc;
  VkPipeline result_pipe;
  VkShaderModule result_spec_shader;
  bool result_ok;
} vk_async_compile_job_t;

typedef struct {
  pthread_mutex_t mu;
  pthread_cond_t cv_work;
  pthread_cond_t cv_done;
  pthread_t thread;
  bool initialized;
  bool stop;
  bool enabled;
  int notify_fd;
  vk_async_compile_job_t *pending_head;
  vk_async_compile_job_t *pending_tail;
  vk_async_compile_job_t *done_head;
  vk_async_compile_job_t *done_tail;
  uint32_t in_flight_count;
} vk_async_compiler_t;

typedef struct vk_deferred_cb {
  struct vk_deferred_cb *next;
  struct kmtl_req_hdr req;
  uint8_t *stream;
  uint32_t stream_len;
  bool host_preflushed;
  uint64_t queue_handle;
  uint64_t seq;
  size_t *touched_idx;
  bool *touched_written;
  size_t n_touched;
  size_t *used_pso_idx;
  size_t n_used_psos;
  size_t *used_tex_idx;
  size_t n_used_texs;
  size_t *used_samp_idx;
  size_t n_used_samps;
  size_t *used_ds_idx;
  size_t n_used_ds;
  size_t *used_rpso_idx;
  size_t n_used_rpsos;
  size_t *used_as_idx;
  size_t n_used_as;
} vk_deferred_cb_t;

typedef struct {
  uint32_t binding_count;
  uint32_t pcr_size;
  bool ds_is_push;
  uint64_t hash;
  VkDescriptorSetLayoutBinding bindings[KMTL_VK_MAX_SPV_BINDINGS];
  VkDescriptorSetLayout ds_layout;
  VkPipelineLayout pipe_layout;
  uint32_t ref_count;
} vk_comp_layout_entry_t;

typedef struct {
  uint64_t compute_dispatches;
  uint64_t compute_barriers;
  uint64_t compute_push_desc_hits;
  uint64_t compute_desc_cache_skips;
  uint64_t compute_pipe_bind_skips;
  uint64_t compute_tg_spec_hits;
  uint64_t compute_tg_spec_misses;
  uint64_t queue_submits;
  uint64_t chunk_flushes;
  uint64_t alias_pass_splits;
  uint64_t staging_copy_bytes;
  uint64_t air2_naga_compiles;
  uint64_t air2_llvm_compiles;
  uint64_t air2_fallback_compiles;
} vk_worker_stats_t;

typedef struct {
  int fd;
  pid_t pid;
  uint32_t client_id;
  uint64_t last_use_seq;
  uint64_t gen;
} vk_air_sb_slot_t;

typedef struct {
  int sock_fd;
  int shm_fd;
  int udmabuf_fd;
  uint8_t *shm_base;
  uint64_t shm_size;
  uint32_t host_page_size;
  kmtl_shm_alloc_t shm_alloc;
  uint64_t used_bytes;
  uint64_t private_buf_vram_bytes;
  uint64_t tex_vram_bytes;
  uint64_t staging_vram_bytes;
  size_t total_lib_source_bytes;
  size_t total_lib_blob_source_bytes;
  size_t total_lib_binary_bytes;
  size_t total_fn_spirv_bytes;
  uint64_t next_handle;
  uint64_t next_buf_handle;
  uint64_t next_pso_internal_id;
  uint64_t next_rpso_internal_id;
  uint64_t next_sb_lib_id;
  bool handles_wrapped;
  uint64_t commit_gen;
  uint64_t sync_epoch;
  uint64_t cb_record_gen;
  uint64_t alias_pass_split_count;
  bool stats_enabled;
  vk_worker_stats_t stats;
  bool recording_cb;
  bool recording_deferred_cb;
  bool executing_deferred_cb;
  vk_async_compiler_t async_compiler;
  vk_deferred_cb_t *deferred_cb_head;
  vk_deferred_cb_t *deferred_cb_tail;
  size_t deferred_cb_len;
  char self_exe[4096];
  char glslang_path[4096];
  vk_air_sb_slot_t air_sb_pool[KIDO_AIR_SB_POOL_CAP];
  uint64_t air_sb_use_clock;
  uint64_t air_sb_gen_clock;
  uint32_t cur_rpc_client_id;
  uint8_t kmst_hmac_key[KMST_SHA256_LEN];
  bool kmst_hmac_key_external;
  bool unsafe_trust_unkeyed_kmst_spirv;
  kido_air2_session_t air_sess;
#if defined(__aarch64__)
  flush_pool_t flush_pool;
#endif
#ifdef __linux__
  cpu_set_t orig_cpu_mask;
  bool has_orig_cpu_mask;
#endif

  /* Control-plane configurable quotas (safe non-zero defaults) & timeouts. */
  uint32_t max_inflight_cmds;
  uint32_t max_clients;
  uint32_t max_buffers_per_client;
  uint32_t max_libs_per_client;
  uint32_t max_fns_per_client;
  uint32_t max_psos_per_client;
  uint32_t max_queues_per_client;
  uint32_t max_textures_per_client;
  uint32_t max_samplers_per_client;
  uint32_t max_ds_per_client;
  uint32_t max_rpsos_per_client;
  uint32_t max_pso_specs;
  uint32_t max_rpc_bytes;
  uint32_t cfg_chunk_dispatches;
  uint64_t cfg_chunk_workgroups;
  uint64_t max_shm_bytes;
  uint64_t max_vram_bytes;
  bool max_vram_explicit;
  uint64_t max_mem_alloc_size;
  uint64_t drain_timeout_ms;
  bool drain_timeout_explicit;
  uint64_t fence_timeout_ms;
  uint64_t compile_timeout_ms;
  bool unsafe_allow_no_robust_buffer_access;
  bool aux_gpu_fault;

  VkInstance instance;
  VkPhysicalDevice phys_dev;
  VkDevice device;
  uint32_t queue_family;
  VkQueue queue;
  VkCommandPool cmd_pool;
  kido_vk_cache_t pipe_cache;
  kmtl_core_air_cache_t air_cache;
  char air_cache_dir_arg[4096];
  char air_cache_mode_arg[32];

  vk_cmd_slot_t **all_slots;
  size_t all_slots_len;
  size_t all_slots_cap;
  vk_cmd_slot_t **free_slots;
  size_t free_slots_len;
  size_t free_slots_cap;
  vk_cmd_slot_t **inflight;
  size_t inflight_cap;
  size_t slot_head;
  size_t slot_tail;
  size_t slots_in_flight;

  uint32_t deferred_flush_count;
  uint32_t gpu_dirty_count;
  uint64_t last_submit_ns;
  uint64_t last_rpc_ns;

  VkCommandBuffer aux_cmd_buf;
  VkFence aux_fence;
  VkBuffer xfer_staging_buf;
  VkDeviceMemory xfer_staging_mem;
  uint8_t *xfer_staging_ptr;
  VkSampler dummy_sampler;
  VkBuffer dummy_buf;
  VkDeviceMemory dummy_buf_mem;
  VkImage dummy_img_2d;
  VkDeviceMemory dummy_img_2d_mem;
  VkImageView dummy_view_2d;
  VkImage dummy_img_3d;
  VkDeviceMemory dummy_img_3d_mem;
  VkImageView dummy_view_3d;
  uint64_t slot_staging_bytes;
  uint64_t staging_align;

  VkPhysicalDeviceProperties props;
  VkPhysicalDeviceMemoryProperties mem_props;
  VkDriverId driver_id;
  kmtl_gpu_profile_t profile;
  bool enable_header_spec;
  bool logged_header_spec_bind_kind;
  uint32_t subgroup_size;
  uint32_t min_subgroup_size;
  uint32_t max_subgroup_size;
  uint32_t max_compute_workgroup_subgroups;
  VkShaderStageFlags required_subgroup_size_stages;
  uint32_t subgroup_ops;
  bool has_subgroup_extended_types;
  bool has_subgroup_size_control;
  uint32_t max_chunk_dispatches;
  uint64_t max_chunk_workgroups;
  uint64_t buf_extra_pad;
  uint64_t host_ptr_align;
  bool has_dmabuf_ext;
  bool has_drm_mod_ext;
  bool has_queue_family_foreign;
  bool has_ext_sem_fd;
  bool has_ext_fence_fd;
  bool has_host_ptr_ext;
  bool has_pci_bus_info;
  uint32_t pci_domain;
  uint32_t pci_bus;
  uint32_t pci_device;
  uint32_t pci_function;
  bool has_drm_props;
  int64_t drm_primary_major;
  int64_t drm_primary_minor;
  int64_t drm_render_major;
  int64_t drm_render_minor;
  bool has_timestamps;
  bool has_host_query_reset;
  PFN_vkResetQueryPool pfn_reset_query_pool;
  double timestamp_period_ns;
  uint64_t timestamp_mask;
  kmtl_buf_tier_t buf_tier;
  VkMemoryPropertyFlags last_import_mem_flags;
  bool has_fp16;
  bool has_bf16;
  bool has_int16;
  bool has_int8;
  bool has_storage_16bit;
  bool has_storage_8bit;
  bool has_int64;
  bool has_coop_matrix_fp16_8x8;
  bool has_coop_matrix_fp32_8x8;
  bool has_raytracing;
  vk_rt_funcs_t rt_fn;
  vk_rt_limits_t rt_limits;
  uint32_t max_immediate_bytes;
  bool has_graphics;
  bool queue_has_graphics;
  bool has_dynamic_rendering;
  bool has_dynamic_rendering_local_read;
  bool has_raster_order_color_access;
  bool has_att_feedback_loop;
  bool has_push_descriptors;
  uint32_t max_push_descriptors;
  bool has_sync2;
  bool has_ext_dyn_state;
  bool has_mirror_clamp;
  bool has_anisotropy;
  bool has_fill_mode_non_solid;
  bool has_depth_clamp;
  bool has_depth_bias_clamp;
  bool has_independent_blend;
  bool has_multi_viewport;
  bool has_dual_src_blend;
  bool has_image_cube_array;
  bool has_shader_output_layer;
  bool has_shader_clip_distance;
  bool has_vertex_stores_and_atomics;
  bool has_shader_draw_parameters;
  bool has_sample_rate_shading;
  bool has_stencil_export;
  uint64_t air2_quirk_flags;
  bool has_occlusion_query_precise;
  VkResolveModeFlags supported_depth_resolve_modes;
  VkResolveModeFlags supported_stencil_resolve_modes;
  bool independent_ds_resolve;
  bool independent_ds_resolve_none;
  bool has_texture_compression_bc;
  bool force_sw_bc;
  bool has_texture_compression_astc_ldr;
  bool force_sw_astc;
  kido_vk_astc_backing_mode_t astc_backing_mode;
  bool has_robust_buffer_access;
  bool has_robust_buffer_access2;
  bool has_robust_image_access;
  bool has_robust_image_access2;
  bool has_storage_image_read_without_format;
  bool has_storage_image_write_without_format;
  bool has_storage_image_extended_formats;
  bool fallback_d32s8;
  bool fallback_d24s8;
  bool fallback_s8_to_d24s8;
  bool logged_d24s8_fallback;
  bool logged_buf_mode;
  bool logged_priv_buf_mode;
  bool logged_overflow_buf_mode;
  bool logged_dmabuf_fallback;
  PFN_vkGetMemoryFdPropertiesKHR pfn_get_mem_fd_props;
  PFN_vkGetMemoryFdKHR pfn_get_mem_fd;
  PFN_vkGetSemaphoreFdKHR pfn_get_sem_fd;
  PFN_vkGetFenceFdKHR pfn_get_fence_fd;
  PFN_vkGetMemoryHostPointerPropertiesEXT pfn_get_mem_host_ptr_props;
  PFN_vkCmdBeginRendering pfn_cmd_begin_rendering;
  PFN_vkCmdEndRendering pfn_cmd_end_rendering;
  PFN_vkCmdPipelineBarrier2 pfn_cmd_pipeline_barrier2;
  PFN_vkCmdSetViewportWithCount pfn_cmd_set_viewport_with_count;
  PFN_vkCmdSetScissorWithCount pfn_cmd_set_scissor_with_count;
  PFN_vkCmdSetCullMode pfn_cmd_set_cull_mode;
  PFN_vkCmdSetFrontFace pfn_cmd_set_front_face;
  PFN_vkCmdSetPrimitiveTopology pfn_cmd_set_primitive_topology;
  PFN_vkCmdSetDepthTestEnable pfn_cmd_set_depth_test_enable;
  PFN_vkCmdSetDepthWriteEnable pfn_cmd_set_depth_write_enable;
  PFN_vkCmdSetDepthCompareOp pfn_cmd_set_depth_compare_op;
  PFN_vkCmdSetStencilTestEnable pfn_cmd_set_stencil_test_enable;
  PFN_vkCmdSetStencilOp pfn_cmd_set_stencil_op;
  PFN_vkCmdSetDepthBiasEnable pfn_cmd_set_depth_bias_enable;
  PFN_vkCmdSetPrimitiveRestartEnable pfn_cmd_set_primitive_restart_enable;
  PFN_vkCmdBindVertexBuffers2 pfn_cmd_bind_vertex_buffers2;
  PFN_vkCmdPushDescriptorSetKHR pfn_cmd_push_descriptor_set;

  vk_client_t *clients;
  size_t clients_cap;
  size_t active_clients;
  vk_buffer_t *buffers;
  size_t buffers_cap;
  vk_library_t *libraries;
  size_t libraries_cap;
  vk_function_t *functions;
  size_t functions_cap;
  vk_pipeline_t *pipelines;
  size_t pipelines_cap;
  vk_queue_t *queues;
  size_t queues_cap;
  vk_texture_t *textures;
  size_t textures_cap;
  vk_sampler_t *samplers;
  size_t samplers_cap;
  vk_depth_stencil_t *depth_stencils;
  size_t depth_stencils_cap;
  vk_render_pipeline_t *render_pipelines;
  size_t render_pipelines_cap;
  vk_accel_struct_t *accel_structs;
  size_t accel_structs_cap;
  vk_shared_event_t *events;
  size_t events_cap;
  /* 2-way associative handle->(idx+1) hint caches (validated against active/handle/cid on hit). */
  uint32_t buf_idx_cache[1024][2];
  uint32_t pso_idx_cache[512][2];
  uint32_t tex_idx_cache[1024][2];
  uint32_t samp_idx_cache[256][2];
  uint32_t rpso_idx_cache[512][2];
  uint32_t queue_idx_cache[64][2];
  kido_vk_display_t display;
  kido_vk_kms_t kms;
  char kms_spec[160];
  kido_vk_seamless_t seamless;
  char seamless_sock_path[KIDO_SEAMLESS_SOCK_PATH_MAX];
  VkImage web_blit_img;
  VkDeviceMemory web_blit_mem;
  VkImageLayout web_blit_layout;
  uint32_t web_blit_w;
  uint32_t web_blit_h;
  bool web_blit_checked;
  bool web_blit_supported;
  struct {
    VkCommandBuffer cmd_buf;
    VkFence fence;
    vk_readback_buf_t rb;
    vk_image_backing_t *src_backing;
    bool pending;
    uint32_t width;
    uint32_t height;
    uint32_t mtl_pf;
    uint32_t bpr;
    uint32_t data_len;
    uint64_t timestamp_us;
  } web_rb[2];
  uint32_t web_rb_next;
  kmtl_surface_table_t surfaces;
  bool surfaces_init;
  kido_vk_iosurf_table_t iosurfaces;
  kmtl_capture_writer_t kmtl_capture;
  bool kmtl_capture_enabled;
  vk_comp_layout_entry_t *comp_layouts;
  size_t comp_layouts_len;
  size_t comp_layouts_cap;
  VkDescriptorSetLayout a8_b2t_dsl;
  VkPipelineLayout a8_b2t_pl;
  VkPipeline a8_b2t_pipe;
  bool a8_b2t_is_push;
  bool a8_b2t_init_tried;
  uint8_t *rpc_in_buf;
  size_t rpc_in_cap;
} worker_t;

static inline uint32_t kido_handle_cache_bucket(uint64_t h, uint32_t cid, uint32_t mask) {
  uint64_t x = h ^ ((uint64_t)cid * 0x9e3779b97f4a7c15ULL);
  x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
  return (uint32_t)(x >> 32) & mask;
}

static inline uint32_t worker_fmt_flags(const worker_t *w) {
  uint32_t f = 0u;
  if (!w) return 0u;
  if (w->fallback_d32s8) f |= KIDO_VK_FMT_FALLBACK_D32S8;
  if (w->fallback_d24s8) f |= KIDO_VK_FMT_FALLBACK_D24S8;
  if (w->fallback_s8_to_d24s8) f |= KIDO_VK_FMT_FALLBACK_S8_TO_D24S8;
  return f;
}

static inline bool stage_needs_storage_fmt_spec(const worker_t *w,
                                                const kido_spv_info_t *info,
                                                uint32_t set) {
  if (!w || !info || set >= 2u || info->storage_tex_mask[set] == 0u) return false;
  return !w->has_storage_image_write_without_format ||
         !w->has_storage_image_read_without_format;
}

static inline bool slot_has_deferred_shared_objects(const vk_cmd_slot_t *s) {
  if (!s) return false;
  return s->n_deferred_pipes > 0u || s->n_deferred_shaders > 0u ||
         s->n_deferred_views > 0u || s->n_deferred_imgs > 0u ||
         s->n_deferred_bufs > 0u || s->n_deferred_as > 0u;
}

static inline uint32_t vk_pack_backing_clear_state(const vk_image_backing_t *bk) {
  if (!bk) return 0u;
  return (bk->needs_clear_mip_mask & 0xFFFFu) |
         (bk->transient_needs_init ? KMTL_SAVED_CLEAR_TRANSIENT_INIT_BIT : 0u);
}

static inline void vk_unpack_backing_clear_state(vk_image_backing_t *bk, uint32_t packed) {
  if (!bk) return;
  bk->needs_clear_mip_mask = packed & 0xFFFFu;
  bk->transient_needs_init = (packed & KMTL_SAVED_CLEAR_TRANSIENT_INIT_BIT) != 0u;
}

static inline uint64_t monotonic_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline uint64_t align_up(uint64_t v, uint64_t align) {
  if (align <= 1) return v;
  uint64_t r = v % align;
  if (r == 0) return v;
  if (v > UINT64_MAX - (align - r)) return 0;
  return v + (align - r);
}

static inline uint64_t vram_budget_remaining(const worker_t *w) {
  if (!w || w->max_vram_bytes == 0ULL) return UINT64_MAX;
  uint64_t cur = w->used_bytes;
  if (cur > UINT64_MAX - w->private_buf_vram_bytes) return 0ULL;
  cur += w->private_buf_vram_bytes;
  if (cur > UINT64_MAX - w->tex_vram_bytes) return 0ULL;
  cur += w->tex_vram_bytes;
  if (cur > UINT64_MAX - w->staging_vram_bytes) return 0ULL;
  cur += w->staging_vram_bytes;
  return (cur < w->max_vram_bytes) ? (w->max_vram_bytes - cur) : 0ULL;
}

static inline bool vram_budget_allows(const worker_t *w, uint64_t add_bytes) {
  if (!w || w->max_vram_bytes == 0ULL) return true;
  return add_bytes <= vram_budget_remaining(w);
}

static inline uint64_t worker_fence_timeout_ns(const worker_t *w) {
  uint64_t ms = (w && w->fence_timeout_ms > 0ULL) ? w->fence_timeout_ms : KMTL_DEF_FENCE_MS;
  if (ms > UINT64_MAX / 1000000ULL) return UINT64_MAX;
  return ms * 1000000ULL;
}

static inline void slot_note_staging_write(vk_cmd_slot_t *s, uint64_t end) {
  if (s && end > s->staging_hwm) s->staging_hwm = end;
}

static inline void slot_scrub_staging(const worker_t *w, vk_cmd_slot_t *s) {
  if (!s) return;
  kido_vk_align_cache_reset(&s->align_cache);
  s->staging_owner_cid = 0u;
  if (!s->staging_ptr || s->staging_hwm == 0ULL) return;
  uint64_t n = s->staging_hwm;
  if (w && n > w->slot_staging_bytes) n = w->slot_staging_bytes;
  memset(s->staging_ptr, 0, (size_t)n);
  s->staging_hwm = 0ULL;
}

static inline void slot_prepare_staging_for_client(const worker_t *w, vk_cmd_slot_t *s, uint32_t cid) {
  if (!s) return;
  kido_vk_align_cache_reset(&s->align_cache);
  if (s->staging_owner_cid != 0u && s->staging_owner_cid != cid) {
    slot_scrub_staging(w, s);
  }
  s->staging_owner_cid = cid;
}

/* Core worker helpers (kido-vk-worker.c) */
bool read_full(int fd, void *buf, size_t n);
bool read_full_incremental(int fd, size_t total_len, uint64_t timeout_ms, uint8_t **out_buf);
bool pread_full(int fd, void *buf, size_t n, uint64_t off);
void *safe_grow_array(void *ptr, size_t cur_cap, size_t init_cap, size_t elem_sz,
                      size_t *out_ncap, bool zero_tail);
bool handle_in_use(const worker_t *w, uint64_t h);
bool alloc_handle(worker_t *w, bool require_buf_tag_safe, uint64_t *out_handle);
bool write_full(int fd, const void *buf, size_t n);
bool pwrite_full(int fd, const void *buf, size_t n, uint64_t off);
bool ftruncate_retry(int fd, off_t len);
bool send_resp(int fd, struct kmtl_resp_hdr resp, const void *extra, uint32_t extra_len, uint32_t out_cap);
bool send_vmm_blob_resp(int fd, struct kmtl_resp_hdr resp, const void *extra, uint32_t extra_len,
                        uint32_t out_cap);
bool send_err(int fd, int32_t status, const char *msg, uint32_t out_cap);
vk_client_t *alloc_client_slot(worker_t *w, uint32_t cid, bool *out_quota_hit);
vk_client_t *find_client(worker_t *w, uint32_t cid);
bool has_client(worker_t *w, uint32_t cid);
struct kmtl_queue_completion *queue_comp_slot(worker_t *w, const vk_queue_t *q);
void publish_queue_scheduled(worker_t *w, vk_queue_t *q, uint64_t seq);
void publish_queue_completed(worker_t *w, vk_queue_t *q);
void publish_queue_error(worker_t *w, vk_queue_t *q, uint64_t seq, int32_t err_status);
void publish_all_pending_completions(worker_t *w);
bool reset_all(worker_t *w);
ptrdiff_t find_render_pipeline_idx(worker_t *w, uint64_t h, uint32_t cid);
vk_render_pipeline_t *find_render_pipeline(worker_t *w, uint64_t h, uint32_t cid);
vk_library_t *find_library(worker_t *w, uint64_t h, uint32_t cid);
vk_function_t *find_function(worker_t *w, uint64_t h, uint32_t cid);
ptrdiff_t find_pipeline_idx(worker_t *w, uint64_t h, uint32_t cid);
vk_pipeline_t *find_pipeline(worker_t *w, uint64_t h, uint32_t cid);
vk_queue_t *find_queue(worker_t *w, uint64_t h, uint32_t cid);
size_t count_client_libraries(worker_t *w, uint32_t cid);
size_t count_client_functions(worker_t *w, uint32_t cid);
size_t count_client_pipelines(worker_t *w, uint32_t cid);
size_t count_client_queues(worker_t *w, uint32_t cid);
size_t count_client_render_pipelines(worker_t *w, uint32_t cid);
ptrdiff_t find_accel_struct_idx(const worker_t *w, uint64_t handle, uint32_t client_id);
size_t count_client_accel_structs(const worker_t *w, uint32_t client_id);
void release_tlas_blas_refs(worker_t *w, vk_accel_struct_t *tlas);
void destroy_accel_struct_slot_now(worker_t *w, vk_accel_struct_t *as);
void destroy_accel_struct_slot(worker_t *w, vk_accel_struct_t *as);
uint8_t *mmap_aligned_shm(int fd, uint64_t bytes, uint64_t align);
void init_worker_default_quotas(worker_t *w);
size_t kido_select_fast_cpus(const uint32_t *cpu_ids,
                             const uint64_t *caps,
                             size_t n,
                             uint32_t *out_fast,
                             size_t out_cap);

/* Device initialization & teardown (vk_device.c) */
bool vk_init(worker_t *w);
void vk_destroy_device_objects(worker_t *w);
bool worker_ensure_a8_b2t_pipeline(worker_t *w);

/* Buffer, memory, zero-copy & cache coherency subsystem (vk_buffer.c) */
int find_memory_type(const VkPhysicalDeviceMemoryProperties *mp, uint32_t type_bits, VkMemoryPropertyFlags req);
int select_host_ptr_memory_type(const VkPhysicalDeviceMemoryProperties *mp,
                                uint32_t valid_bits,
                                bool allow_host_cached_fallback);
uint64_t vk_max_private_buffer_length(const worker_t *w);
bool alloc_staging_vk_buffer(worker_t *w,
                             uint64_t bytes,
                             VkBuffer *out_buf,
                             VkDeviceMemory *out_mem,
                             uint8_t **out_ptr);
void destroy_buffer_slot_now(worker_t *w, vk_buffer_t *b);
void destroy_buffer_slot(worker_t *w, vk_buffer_t *b);
ptrdiff_t find_buffer_idx(worker_t *w, uint64_t h, uint32_t cid);
vk_buffer_t *find_buffer(worker_t *w, uint64_t h, uint32_t cid);
size_t count_client_buffers(worker_t *w, uint32_t cid);
int dmabuf_sync(int fd, uint64_t flags);
bool try_alloc_dmabuf_vk_buffer(worker_t *w,
                                uint64_t shm_offset,
                                uint64_t buf_len,
                                uint64_t shm_len,
                                VkBuffer *out_buf,
                                VkDeviceMemory *out_mem,
                                int *out_dmabuf_fd,
                                uint64_t *out_need_shm_len);
bool try_alloc_host_ptr_vk_buffer(worker_t *w,
                                  uint64_t shm_offset,
                                  uint64_t buf_len,
                                  uint64_t shm_len,
                                  VkBuffer *out_buf,
                                  VkDeviceMemory *out_mem);
bool probe_gpu_dma_coherency(worker_t *w);
bool alloc_host_visible_vk_buffer(worker_t *w,
                                  uint64_t aligned_len,
                                  VkBuffer *out_buf,
                                  VkDeviceMemory *out_mem,
                                  void **out_mapped);
bool alloc_cached_readback_vk_buffer(worker_t *w,
                                     uint64_t aligned_len,
                                     vk_readback_buf_t *rb);
void free_cached_readback_vk_buffer(worker_t *w, vk_readback_buf_t *rb);
bool sync_cached_readback_for_cpu(worker_t *w, const vk_readback_buf_t *rb, size_t len);
bool finish_cached_readback_cpu(worker_t *w, const vk_readback_buf_t *rb);
bool alloc_private_vk_buffer(worker_t *w,
                             uint64_t aligned_len,
                             VkBuffer *out_buf,
                             VkDeviceMemory *out_mem,
                             uint64_t *out_vram_bytes,
                             bool *out_is_device_local);
bool vk_aux_xfer_buffer(worker_t *w,
                        VkBuffer dev_buf,
                        uint64_t dev_off,
                        VkBuffer stg_buf,
                        uint64_t size,
                        bool to_device,
                        bool *out_gpu_fatal);
bool vk_aux_readback_buffer_slice(worker_t *w,
                                  VkBuffer dev_buf,
                                  uint64_t dev_off,
                                  void *dst,
                                  uint64_t size,
                                  bool *out_gpu_fatal);
bool vk_aux_fill_buffer_zero(worker_t *w,
                             VkBuffer dev_buf,
                             uint64_t dev_off,
                             uint64_t size,
                             bool *out_gpu_fatal);
#if defined(__aarch64__)
void arm64_clean_dcache_poc(const void *ptr, size_t len);
void arm64_clean_inv_dcache_poc(const void *ptr, size_t len);
void flush_pool_destroy(worker_t *w);
void arm64_flush_poc_parallel(worker_t *w, const void *ptr, size_t len, bool invalidate);
#endif
bool flush_gpu_dirty_buffers(worker_t *w, uint32_t cid);
bool handle_create_buffer(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap);
bool handle_create_buffer_guest_pages(worker_t *w,
                                      const struct kmtl_req_hdr *req,
                                      const uint8_t *in_payload,
                                      uint32_t in_len,
                                      uint32_t out_cap,
                                      int *passed_fd);
bool handle_destroy_buffer(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap);
bool handle_write_buffer(worker_t *w,
                         const struct kmtl_req_hdr *req,
                         const uint8_t *in_payload,
                         uint32_t in_len,
                         uint32_t out_cap);
bool handle_read_buffer(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap);
bool handle_diff_buffer(worker_t *w,
                        const struct kmtl_req_hdr *req,
                        const uint8_t *in_payload,
                        uint32_t in_len,
                        uint32_t out_cap);

/* Command slot & in-flight retirement subsystem (vk_cmd_slot.c) */
bool slot_ensure_staging(worker_t *w, vk_cmd_slot_t *s);
void slot_reset_desc_pools(worker_t *w, vk_cmd_slot_t *s);
bool slot_alloc_desc_set(worker_t *w,
                         vk_cmd_slot_t *s,
                         VkDescriptorSetLayout ds_layout,
                         VkDescriptorSet *out_set);
bool slot_push_touched_buf(vk_cmd_slot_t *s, size_t bidx, bool written, size_t *out_pos);
bool slot_push_size(size_t **arr, size_t *len, size_t *cap, size_t val);
bool slot_push_deferred_pipe(vk_cmd_slot_t *s, VkPipeline pipe);
bool slot_push_deferred_shader(vk_cmd_slot_t *s, VkShaderModule shader);
bool slot_push_deferred_view(vk_cmd_slot_t *s, VkImageView view);
bool slot_push_deferred_rp(vk_cmd_slot_t *s, VkRenderPass rp);
bool slot_push_deferred_fb(vk_cmd_slot_t *s, VkFramebuffer fb);
bool slot_push_deferred_img(vk_cmd_slot_t *s, VkImage image, VkDeviceMemory memory, uint64_t alloc_bytes);
bool slot_push_deferred_buf(vk_cmd_slot_t *s, VkBuffer buffer, VkDeviceMemory memory);
bool slot_push_deferred_as(vk_cmd_slot_t *s, VkAccelerationStructureKHR vk_as);
bool slot_push_tlas_blas_undo(vk_cmd_slot_t *s,
                              size_t tlas_idx,
                              size_t *old_blas_idx,
                              uint32_t old_blas_cnt);
void slot_release_deferred_tlas_blas_refs(worker_t *w, vk_cmd_slot_t *s);
void slot_restore_tlas_blas_refs(worker_t *w, vk_cmd_slot_t *s);
void slot_clear_tracking(vk_cmd_slot_t *s);
void slot_close_sync_fd(vk_cmd_slot_t *s);
void slot_export_sync_fd(worker_t *w, vk_cmd_slot_t *s);
void slot_note_sync_fd_revents(vk_cmd_slot_t *s, short revents);
void vk_sync_state_record_transfer_write(worker_t *w, vk_buffer_t *buf);
bool slot_snapshot_tex_layouts(const worker_t *w, vk_cmd_slot_t *s);
void slot_restore_tex_layouts(worker_t *w, const vk_cmd_slot_t *s);
void slot_destroy_deferred(worker_t *w, vk_cmd_slot_t *s);
void cmd_slot_destroy(worker_t *w, vk_cmd_slot_t *s);
bool inflight_reserve(worker_t *w, size_t need);
vk_cmd_slot_t *cmd_slot_create(worker_t *w, bool disable_ts_on_fail);
void cmd_slot_release_idle(worker_t *w, vk_cmd_slot_t *s);
void client_destroy_ro_const(worker_t *w, vk_client_t *c);
bool client_ro_const_stage(worker_t *w,
                           vk_cmd_slot_t *slot,
                           uint32_t client_id,
                           const uint8_t *src,
                           uint32_t len,
                           uint64_t align,
                           VkBuffer *out_buf,
                           uint64_t *out_off);

static inline uint64_t kido_vk_bytes_hash(const uint8_t *src, uint32_t len) {
  uint64_t h = 0x9e3779b97f4a7c15ULL ^ ((uint64_t)len * 0xbf58476d1ce4e5b9ULL);
  if (len == 4u) {
    uint32_t v = 0u;
    memcpy(&v, src, 4u);
    h ^= (uint64_t)v;
  } else if (len == 8u) {
    uint64_t v = 0ULL;
    memcpy(&v, src, 8u);
    h ^= v;
  } else if (len == 16u) {
    uint64_t v0 = 0ULL, v1 = 0ULL;
    memcpy(&v0, src, 8u);
    memcpy(&v1, src + 8u, 8u);
    h = (h ^ v0) * 0xbf58476d1ce4e5b9ULL;
    h ^= v1;
  } else {
    uint32_t i = 0u;
    for (; i + 8u <= len; i += 8u) {
      uint64_t v = 0ULL;
      memcpy(&v, src + i, 8u);
      h = (h ^ v) * 0xbf58476d1ce4e5b9ULL;
    }
    if (i < len) {
      uint64_t tail = 0ULL;
      memcpy(&tail, src + i, (size_t)(len - i));
      h = (h ^ tail) * 0xbf58476d1ce4e5b9ULL;
    }
  }
  h = (h ^ (h >> 30)) * 0xbf58476d1ce4e5b9ULL;
  h = (h ^ (h >> 27)) * 0x94d049bb133111ebULL;
  return h ^ (h >> 31);
}
static inline uint32_t kido_spv_compute_writable_buf_mask(const kido_spv_info_t *spv) {
  uint32_t mask = 0u;
  if (!spv) return 0u;
  for (uint32_t bi = 0u; bi < spv->num_bindings; bi++) {
    const kido_spv_binding_t *bd = &spv->bindings[bi];
    if (bd->set == 0u && bd->binding < KMTL_MAX_BUFFER_SLOTS &&
        (bd->desc_type == VK_DESCRIPTOR_TYPE_STORAGE_BUFFER ||
         bd->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER) &&
        !bd->readonly) {
      mask |= (1u << bd->binding);
    }
  }
  return mask;
}

static inline uint32_t kido_spv_compute_ubo_buf_mask(const kido_spv_info_t *spv) {
  uint32_t mask = 0u;
  if (!spv) return 0u;
  for (uint32_t bi = 0u; bi < spv->num_bindings; bi++) {
    const kido_spv_binding_t *bd = &spv->bindings[bi];
    if (bd->set == 0u && bd->binding < KMTL_MAX_BUFFER_SLOTS &&
        bd->desc_type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER) {
      mask |= (1u << bd->binding);
    }
  }
  return mask;
}

vk_cmd_slot_t *cmd_slot_acquire(worker_t *w);
vk_cmd_slot_t *cmd_slot_acquire_for_client(worker_t *w, uint32_t client_id);
void inflight_push(worker_t *w, vk_cmd_slot_t *s);
vk_cmd_slot_t *inflight_pop(worker_t *w);
void cmd_slot_trim_idle(worker_t *w, size_t keep_max);
void worker_bump_sync_epoch(worker_t *w);
bool retire_oldest_slot(worker_t *w, bool *out_had_deferred_flush);
bool poll_retire_completed(worker_t *w);
bool drain_all_inflight_timeout(worker_t *w, uint64_t timeout_ms, bool *out_timed_out);
bool drain_all_inflight(worker_t *w);
bool drain_inflight_for_buf(worker_t *w, size_t bidx);
bool drain_inflight_for_buf_any(worker_t *w, size_t bidx);
bool drain_inflight_for_backing(worker_t *w, const vk_image_backing_t *bk);
bool drain_client_inflight(worker_t *w, uint32_t cid);
bool retire_up_to_queue_seq(worker_t *w, vk_queue_t *q, uint64_t target_seq);
bool submit_oneshot_sync_cmd(worker_t *w, VkCommandBuffer cb, VkFence fence);

/* Checkpoint save & restore subsystem (vk_checkpoint_save.c, vk_checkpoint_restore.c) */
bool handle_vmm_checkpoint(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap);
bool handle_vmm_checkpoint_fd(worker_t *w,
                              const struct kmtl_req_hdr *req,
                              uint32_t out_cap,
                              int *passed_fd);
bool handle_vmm_restore(worker_t *w,
                        const struct kmtl_req_hdr *req,
                        const uint8_t *in_payload,
                        uint32_t in_len,
                        uint32_t out_cap);
bool handle_vmm_restore_fd(worker_t *w,
                           const struct kmtl_req_hdr *req,
                           uint32_t out_cap,
                           int *passed_fd);

/* Self-test & probe diagnostics (vk_selftest.c) */
int run_selftest(void);
int run_probe(void);

/* Pipeline & shader compiler subsystem (vk_pipeline.c) */
vk_lib_blob_t *lib_blob_create(worker_t *w, uint32_t kind, const uint8_t *payload, size_t payload_len);
vk_lib_blob_t *lib_blob_retain(vk_lib_blob_t *b);
void lib_blob_release(worker_t *w, vk_lib_blob_t *b);
bool fn_spec_charge_bytes(worker_t *w, size_t extra);
void fn_spec_uncharge_bytes(worker_t *w, size_t amt);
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
                                    size_t spirv_bytes);
vk_fn_spec_t *fn_spec_retain(vk_fn_spec_t *s);
void fn_spec_release(worker_t *w, vk_fn_spec_t *s);
bool worker_normalize_spv_draw_params(const worker_t *w,
                                      uint32_t **io_words,
                                      size_t *io_bytes,
                                      int32_t *out_err_code,
                                      const char **out_err_msg);
bool vk_rpso_link_frag_spirv(worker_t *w,
                             vk_fn_spec_t *vtx_spec,
                             vk_fn_spec_t *frag_spec,
                             uint32_t **out_words,
                             size_t *out_bytes);
bool pso_push_spec_lru(vk_pipeline_t *p,
                              uint32_t tx,
                              uint32_t ty,
                              uint32_t tz,
                              VkPipeline pipe,
                              size_t max_specs,
                              vk_cmd_slot_t *slot);
bool pso_push_spec(vk_pipeline_t *p, uint32_t tx, uint32_t ty, uint32_t tz, VkPipeline pipe);
bool rpso_push_variant(vk_render_pipeline_t *rp,
                              uint32_t topo_class,
                              uint32_t fill_mode,
                              uint32_t depth_clamp,
                              bool uses_legacy_rp,
                              VkPipeline pipe);
bool rpso_push_variant_state(vk_render_pipeline_t *rp,
                                    uint32_t topo_class,
                                    uint32_t fill_mode,
                                    uint32_t depth_clamp,
                                    bool uses_legacy_rp,
                                    vk_pipe_state_t state,
                                    VkPipeline pipe);
bool async_compiler_init(worker_t *w);
void async_compiler_destroy(worker_t *w);
bool async_compiler_has_pending(worker_t *w);
bool async_compiler_reap(worker_t *w);
bool async_compiler_wait_one(worker_t *w, bool has_deadline, uint64_t deadline_ns, bool *out_timed_out);
bool async_compiler_drain(worker_t *w, uint64_t timeout_ms, bool *out_timed_out);
bool async_compiler_enqueue_rpso(worker_t *w,
                                 vk_render_pipeline_t *rp,
                                 uint32_t topo_class,
                                 uint32_t fill_mode,
                                 uint32_t depth_clamp,
                                 bool uses_legacy_rp,
                                 bool is_init_variant);
bool deferred_cb_drain_ready(worker_t *w);
bool deferred_cb_drain_all(worker_t *w, bool has_deadline, uint64_t deadline_ns, bool *out_timed_out);
void deferred_cb_drop_all(worker_t *w);
void destroy_library_slot(worker_t *w, vk_library_t *l);
void destroy_function_slot(worker_t *w, vk_function_t *f);
void destroy_pipeline_slot_now(worker_t *w, vk_pipeline_t *p);
void destroy_pipeline_slot(worker_t *w, vk_pipeline_t *p);
void destroy_render_pipeline_slot_now(worker_t *w, vk_render_pipeline_t *rp);
void destroy_render_pipeline_slot(worker_t *w, vk_render_pipeline_t *rp);
void resolve_executable_in_path(const char *name, char *out, size_t out_cap);
void resolve_self_exe(char *out, size_t out_cap);
void air_sandbox_init_pool(worker_t *w);
void air_sandbox_kill_client(worker_t *w, uint32_t cid);
void air_sandbox_kill(worker_t *w);
void air_sandbox_unload_lib(worker_t *w, vk_lib_blob_t *blob);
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
                                      size_t err_cap);
bool inspect_metallib_names_sandboxed(worker_t *w,
                                             const uint8_t *mlib,
                                             size_t mlib_len,
                                             bool include_graphics,
                                             char **out_names,
                                             size_t *out_names_len,
                                             size_t max_names_bytes,
                                             char *err_buf,
                                             size_t err_cap);
bool inspect_msl_names_sandboxed(worker_t *w,
                                        const char *src,
                                        size_t src_len,
                                        bool include_graphics,
                                        char **out_names,
                                        size_t *out_names_len,
                                        size_t max_names_bytes,
                                        char *err_buf,
                                        size_t err_cap);
bool find_metallib_fn_type_sandboxed(worker_t *w,
                                            const uint8_t *mlib,
                                            size_t mlib_len,
                                            const char *fn_name,
                                            uint32_t *out_mtl_fn_type,
                                            char *err_buf,
                                            size_t err_cap);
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
                                       size_t err_cap);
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
                                             size_t err_cap);
bool compile_metallib_sandboxed_with_fc(worker_t *w,
                                        const uint8_t *mlib,
                                        size_t mlib_len,
                                        const char *fn_name,
                                        const air2_func_const_t *fc,
                                        size_t num_fc,
                                        const air2_target_caps_t *caps,
                                        kido_air2_spirv_t *out,
                                        char *err_buf,
                                        size_t err_cap);
bool compile_metallib_sandboxed(worker_t *w,
                                       const uint8_t *mlib,
                                       size_t mlib_len,
                                       const char *fn_name,
                                       const air2_target_caps_t *caps,
                                       kido_air2_spirv_t *out,
                                       char *err_buf,
                                       size_t err_cap);
bool compile_metallib_wgsl_sandboxed(worker_t *w,
                                     const uint8_t *mlib,
                                     size_t mlib_len,
                                     const char *fn_name,
                                     const air2_target_caps_t *caps,
                                     char **out_wgsl,
                                     size_t *out_len,
                                     char *err_buf,
                                     size_t err_cap);
bool lib_blob_resolve_fn_type(worker_t *w,
                              vk_lib_blob_t *blob,
                              const char *fn_name,
                              uint32_t *out_mtl_fn_type,
                              char *err_buf,
                              size_t err_cap);
bool compile_metallib_cached_and_reflect_blob(worker_t *w,
                                              vk_lib_blob_t *blob,
                                              const uint8_t *mlib,
                                              size_t mlib_len,
                                              const char *fn_name,
                                              uint32_t hint_fn_type,
                                              const vk_func_const_t *consts,
                                              uint32_t num_consts,
                                              const air2_target_caps_t *caps,
                                              kido_air2_spirv_t *out_ar,
                                              kido_spv_info_t *out_spv_info,
                                              bool *out_cache_hit,
                                              char *err_buf,
                                              size_t err_cap);
bool compile_metallib_cached_and_reflect(worker_t *w,
                                         const uint8_t *mlib,
                                         size_t mlib_len,
                                         const char *fn_name,
                                         uint32_t hint_fn_type,
                                         const vk_func_const_t *consts,
                                         uint32_t num_consts,
                                         const air2_target_caps_t *caps,
                                         kido_air2_spirv_t *out_ar,
                                         kido_spv_info_t *out_spv_info,
                                         bool *out_cache_hit,
                                         char *err_buf,
                                         size_t err_cap);
int run_air_sandbox(int fd);
bool build_worker_air2_caps_for_stage(const worker_t *w,
                                             uint32_t fn_type,
                                             air2_target_caps_t *out_caps);
bool build_worker_air2_caps(const worker_t *w, air2_target_caps_t *out_caps);
bool compile_glsl_to_spirv(const char *glslang_path,
                                  const char *glsl,
                                  size_t glsl_len,
                                  uint32_t fn_type,
                                  uint64_t compile_timeout_ms,
                                  uint32_t **out_words,
                                  size_t *out_bytes,
                                  char *err_buf,
                                  size_t err_cap);
bool pso_ensure_spec_async(worker_t *w,
                           vk_pipeline_t *p,
                           uint32_t tx,
                           uint32_t ty,
                           uint32_t tz,
                           const ptrdiff_t *comp_tex_idx,
                           const uint32_t *comp_tg_bytes,
                           bool *out_pending);
VkPipeline get_or_create_vk_pipeline(worker_t *w,
                                            vk_cmd_slot_t *slot,
                                            vk_pipeline_t *p,
                                            uint32_t tx,
                                            uint32_t ty,
                                            uint32_t tz,
                                            const ptrdiff_t *comp_tex_idx,
                                            const uint32_t *comp_tg_bytes);
void worker_note_air2_compile(worker_t *w,
                              bool is_binary,
                              const uint32_t *spirv,
                              size_t spirv_bytes);
bool worker_acquire_comp_layout(worker_t *w,
                                uint32_t binding_mask,
                                const kido_spv_info_t *spv,
                                uint32_t pcr_size,
                                VkDescriptorSetLayout *out_dsl,
                                VkPipelineLayout *out_pl,
                                bool *out_is_push);
void worker_release_comp_layout(worker_t *w,
                                VkDescriptorSetLayout dsl,
                                VkPipelineLayout pl);
void worker_destroy_comp_layouts(worker_t *w);
bool build_fn_spec_info(const vk_func_const_t *consts,
                               uint32_t num_consts,
                               VkSpecializationMapEntry **out_entries,
                               uint8_t **out_data,
                               VkSpecializationInfo *out_info);
VkPipeline create_vk_render_pipeline_variant(worker_t *w,
                                                    const vk_render_pipeline_t *rp,
                                                    uint32_t topo_class,
                                                    uint32_t fill_mode,
                                                    uint32_t depth_clamp,
                                                    VkRenderPass legacy_rp);
VkPipeline get_or_create_render_variant(worker_t *w,
                                               vk_render_pipeline_t *rp,
                                               uint32_t topo_class,
                                               uint32_t fill_mode,
                                               uint32_t depth_clamp,
                                               bool uses_legacy_rp);
VkPipeline get_or_create_render_spec_variant(worker_t *w,
                                             vk_cmd_slot_t *slot,
                                             vk_render_pipeline_t *rp,
                                             uint32_t topo_class,
                                             uint32_t fill_mode,
                                             uint32_t depth_clamp,
                                             bool uses_legacy_rp,
                                             const uint32_t spec_vals[KIDO_VK_SPEC_MAX_WORDS]);
VkPipeline get_or_create_render_storage_fmt_variant(worker_t *w,
                                                    vk_cmd_slot_t *slot,
                                                    vk_render_pipeline_t *rp,
                                                    uint32_t topo_class,
                                                    uint32_t fill_mode,
                                                    uint32_t depth_clamp,
                                                    bool uses_legacy_rp,
                                                    const ptrdiff_t *vtx_tex_idx,
                                                    const ptrdiff_t *frag_tex_idx);
bool rpso_ensure_header_spec_async(worker_t *w,
                                   vk_render_pipeline_t *rp,
                                   uint32_t topo_class,
                                   uint32_t fill_mode,
                                   uint32_t depth_clamp,
                                   bool uses_legacy_rp,
                                   const uint32_t spec_vals[KIDO_VK_SPEC_MAX_WORDS],
                                   bool *out_pending);
bool extract_draw_header_spec_vals(worker_t *w,
                                   const vk_render_pipeline_t *rp,
                                   const vk_cmd_slot_t *slot,
                                   const ptrdiff_t *buf_idx,
                                   const uint64_t *buf_off,
                                   const bool *is_bytes,
                                   const uint8_t *const *bytes_src,
                                   const uint32_t *bytes_len,
                                   uint32_t out_vals[KIDO_VK_SPEC_MAX_WORDS]);
bool validate_tg_dims(const worker_t *w, const vk_pipeline_t *pso, uint64_t tx, uint64_t ty, uint64_t tz);
bool create_stage_dsl(worker_t *w,
                             const kido_spv_info_t *spv,
                             uint32_t target_set,
                             VkShaderStageFlags stage_flags,
                             bool allow_push,
                             VkDescriptorSetLayout *out_dsl,
                             bool *out_is_push);
bool handle_create_render_pipeline(worker_t *w,
                                          const struct kmtl_req_hdr *req,
                                          const uint8_t *in_payload,
                                          uint32_t in_len,
                                          uint32_t out_cap);
bool handle_destroy_render_pipeline(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap);
bool handle_create_library_source(worker_t *w, const struct kmtl_req_hdr *req,
                                  const uint8_t *in_payload, uint32_t in_len, uint32_t out_cap);
bool handle_create_library_data(worker_t *w, const struct kmtl_req_hdr *req,
                                const uint8_t *in_payload, uint32_t in_len, uint32_t out_cap);
bool handle_destroy_library(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap);
bool handle_create_function(worker_t *w, const struct kmtl_req_hdr *req,
                            const uint8_t *in_payload, uint32_t in_len, uint32_t out_cap);
bool handle_destroy_function(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap);
bool handle_create_compute_pipeline(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap);
bool handle_destroy_pipeline(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap);

/* Texture, sampler, depth-stencil & swapchain subsystem (vk_texture.c) */
void surface_drop_tex_cb(uint64_t tex_handle, void *ctx);
ptrdiff_t find_texture_idx(worker_t *w, uint64_t h, uint32_t cid);
vk_texture_t *find_texture(worker_t *w, uint64_t h, uint32_t cid);
ptrdiff_t find_sampler_idx(worker_t *w, uint64_t h, uint32_t cid);
vk_sampler_t *find_sampler(worker_t *w, uint64_t h, uint32_t cid);
ptrdiff_t find_depth_stencil_idx(worker_t *w, uint64_t h, uint32_t cid);
vk_depth_stencil_t *find_depth_stencil(worker_t *w, uint64_t h, uint32_t cid);
size_t count_client_textures(worker_t *w, uint32_t cid);
size_t count_client_samplers(worker_t *w, uint32_t cid);
size_t count_client_depth_stencils(worker_t *w, uint32_t cid);
void backing_release(worker_t *w, vk_image_backing_t *bk);
void iosurf_drop_backing_cb(void *backing, void *ctx);
bool handle_export_iosurface(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap);
bool handle_import_iosurface(worker_t *w,
                             const struct kmtl_req_hdr *req,
                             const uint8_t *in_payload,
                             uint32_t in_len,
                             uint32_t out_cap);
void destroy_texture_slot_now(worker_t *w, vk_texture_t *t);
void destroy_texture_slot(worker_t *w, vk_texture_t *t);
void destroy_sampler_slot_now(worker_t *w, vk_sampler_t *s);
void destroy_sampler_slot(worker_t *w, vk_sampler_t *s);
void destroy_depth_stencil_slot_now(vk_depth_stencil_t *d);
void destroy_depth_stencil_slot(vk_depth_stencil_t *d);
void vk_barrier_batch_flush(const worker_t *w, VkCommandBuffer cb, vk_barrier_batch_t *b);
void vk_barrier_buf_access(worker_t *w,
                           VkCommandBuffer cb,
                           vk_barrier_batch_t *b,
                           vk_buffer_t *buf,
                           VkPipelineStageFlags2 dst_stage,
                           VkAccessFlags2 dst_access,
                           bool is_write,
                           uint64_t enc_id,
                           bool skip_same_enc);
void vk_barrier_image_access(worker_t *w,
                             VkCommandBuffer cb,
                             vk_barrier_batch_t *b,
                             vk_image_backing_t *bk,
                             uint32_t base_mip,
                             uint32_t mip_count,
                             VkImageLayout new_layout,
                             VkPipelineStageFlags2 dst_stage,
                             VkAccessFlags2 dst_access,
                             bool is_write,
                             uint64_t enc_id,
                             bool skip_same_enc);
void layout_stage_access(VkImageLayout layout,
                                VkPipelineStageFlags2 *out_stage,
                                VkAccessFlags2 *out_access);
void cmd_transition_image(worker_t *w,
                                 VkCommandBuffer cb,
                                 vk_image_backing_t *bk,
                                 uint32_t base_mip,
                                 uint32_t mip_count,
                                 VkImageLayout new_layout);
VkImageView get_or_create_attachment_view(worker_t *w,
                                                 const vk_texture_t *tex,
                                                 uint32_t level,
                                                 uint32_t slice,
                                                 uint32_t depth_plane,
                                                 uint32_t layer_count,
                                                 VkImageAspectFlags aspect,
                                                 vk_cmd_slot_t *slot);
bool worker_resolve_tex_pixfmt(const worker_t *w,
                                      uint32_t mtl_pixel_format,
                                      bool force_sw_bc,
                                      kido_vk_pixfmt_t *out_vk_pf,
                                      uint32_t *out_sw_bc_mtl_fmt);
bool worker_resolve_tex_pixfmt_ext(const worker_t *w,
                                   uint32_t mtl_pixel_format,
                                   uint32_t mtl_texture_type,
                                   uint32_t width,
                                   uint32_t height,
                                   bool force_sw_bc,
                                   bool force_sw_astc,
                                   int astc_bc7_override,
                                   kido_vk_pixfmt_t *out_vk_pf,
                                   uint32_t *out_sw_bc_mtl_fmt,
                                   uint32_t *out_sw_astc_mtl_fmt,
                                   bool *out_sw_astc_is_bc7);
bool vk_tex_sync_astc_subrect(worker_t *w,
                              vk_image_backing_t *bk,
                              uint32_t abs_slice,
                              uint32_t abs_mip,
                              uint32_t ox,
                              uint32_t oy,
                              uint32_t oz,
                              uint32_t rw,
                              uint32_t rh,
                              uint32_t rd,
                              bool *out_gpu_fatal);
bool vk_tex_materialize_slot_astc(worker_t *w, const vk_cmd_slot_t *slot, bool *out_gpu_fatal);

static inline void slot_pin_tex_backing(worker_t *w, size_t tidx) {
  if (!w || tidx >= w->textures_cap) return;
  vk_texture_t *tx = &w->textures[tidx];
  tx->inflight_refs++;
  if (tx->backing) {
    tx->backing->inflight_refs++;
    if (tx->backing->plane1_backing) tx->backing->plane1_backing->inflight_refs++;
  }
}

static inline void slot_unpin_tex_backing(worker_t *w, size_t tidx) {
  if (!w || tidx >= w->textures_cap) return;
  vk_texture_t *tx = &w->textures[tidx];
  if (tx->backing) {
    if (tx->backing->plane1_backing && tx->backing->plane1_backing->inflight_refs > 0u) {
      tx->backing->plane1_backing->inflight_refs--;
    }
    if (tx->backing->inflight_refs > 0u) tx->backing->inflight_refs--;
  }
  if (tx->inflight_refs > 0u) tx->inflight_refs--;
}

static inline void slot_sync_tex_layout_snapshot(const worker_t *w, vk_cmd_slot_t *s, size_t tidx) {
  if (!w || !s || tidx >= w->textures_cap || !w->textures[tidx].active || !w->textures[tidx].backing) {
    return;
  }
  const vk_image_backing_t *bk = w->textures[tidx].backing;
  uint32_t mips = bk->mip_levels;
  if (mips > 16u) mips = 16u;
  for (size_t i = 0u; i < s->n_saved_tex_layouts && i < s->n_used_texs; i++) {
    if (s->used_tex_idx[i] == tidx) {
      if (mips > 0u) {
        memcpy(s->saved_tex_layouts[i], bk->mip_layouts, (size_t)mips * sizeof(VkImageLayout));
        memcpy(s->saved_tex_sync[i], bk->mip_sync, (size_t)mips * sizeof(vk_sync_state_t));
      }
      if (s->saved_tex_mip_counts) s->saved_tex_mip_counts[i] = (uint8_t)mips;
      s->saved_tex_clear_masks[i] = vk_pack_backing_clear_state(bk);
      break;
    }
  }
}

static inline uint64_t vk_astc_shadow_budget_cap(const worker_t *w, const kido_astc_shadow_t *sh) {
  uint64_t max_sh = KIDO_ASTC_MAX_SHADOW_BYTES;
  if (w && w->max_vram_bytes > 0ULL) {
    uint64_t sh_cur = kido_astc_shadow_allocated_bytes(sh);
    uint64_t rem = vram_budget_remaining(w);
    uint64_t lim = (rem > UINT64_MAX - sh_cur) ? UINT64_MAX : (sh_cur + rem);
    if (lim < max_sh) max_sh = lim;
  }
  return max_sh;
}
bool validate_blit_buf_tex_cmd(const vk_buffer_t *buf,
                                      const vk_texture_t *tex,
                                      const struct kmtl_cmd_blit_buf_tex *c,
                                      uint32_t *out_row_len,
                                      uint32_t *out_img_height);
uint32_t max_mip_levels_for_extent(uint32_t w, uint32_t h, uint32_t d);
bool zero_clear_image_backing(worker_t *w,
                                     vk_image_backing_t *bk,
                                     const kido_vk_pixfmt_t *pf,
                                     VkImageType img_type,
                                     VkImageUsageFlags vk_usage);
bool zero_clear_image_backing_mips(worker_t *w,
                                          vk_image_backing_t *bk,
                                          uint32_t mip_mask);
bool backing_region_covers_full_mip(const vk_image_backing_t *bk,
                                           uint32_t mip,
                                           uint32_t x,
                                           uint32_t y,
                                           uint32_t z,
                                           uint32_t rw,
                                           uint32_t rh,
                                           uint32_t rd,
                                           uint32_t base_layer,
                                           uint32_t layer_count,
                                           VkImageAspectFlags covered_aspects);
bool cmd_ensure_backing_cleared(worker_t *w,
                                       VkCommandBuffer cb,
                                       vk_image_backing_t *bk,
                                       uint32_t base_mip,
                                       uint32_t mip_count,
                                       vk_cmd_slot_t *slot);
bool ensure_backing_cleared_aux(worker_t *w,
                                       vk_image_backing_t *bk,
                                       uint32_t base_mip,
                                       uint32_t mip_count);
bool ensure_transient_backing_storable(worker_t *w,
                                       vk_cmd_slot_t *slot,
                                       vk_image_backing_t *bk);
void vk_aux_mem_barrier(const worker_t *w,
                        VkCommandBuffer cb,
                        VkPipelineStageFlags2 src_stage2,
                        VkAccessFlags2 src_access2,
                        VkPipelineStageFlags2 dst_stage2,
                        VkAccessFlags2 dst_access2,
                        VkPipelineStageFlags src_stage1,
                        VkAccessFlags src_access1,
                        VkPipelineStageFlags dst_stage1,
                        VkAccessFlags dst_access1);
void slot_destroy_alias_scratches(worker_t *w, vk_cmd_slot_t *s);
void worker_evict_idle_alias_scratches(worker_t *w);
typedef struct {
  vk_image_backing_t *backing;
  kido_vk_pixfmt_t pixfmt;
  VkImageViewType view_type;
  uint32_t mtl_texture_type;
  uint32_t mtl_pixel_format;
  uint32_t sw_bc_mtl_fmt;
  uint32_t sw_astc_mtl_fmt;
  uint32_t width;
  uint32_t height;
  uint32_t depth;
  uint32_t mip_levels;
  uint32_t array_length;
  uint32_t total_slices;
  uint32_t sample_count;
  uint32_t storage_mode;
  uint32_t usage;
  uint32_t base_level;
  uint32_t base_slice;
  VkComponentMapping parent_user_swizzle;
  bool is_view;
  bool is_iosurface;
  bool a8_over_r8_view;
  bool can_linear_blit;
  struct kmtl_texture_desc desc;
} vk_tex_resolved_t;

typedef struct {
  vk_image_backing_t *backing;
  kido_vk_pixfmt_t pixfmt;
  uint32_t mtl_texture_type;
  uint32_t mtl_pixel_format;
  uint32_t sw_bc_mtl_fmt;
  uint32_t sw_astc_mtl_fmt;
  uint32_t width;
  uint32_t height;
  uint32_t depth;
  uint32_t mip_levels;
  uint32_t total_slices;
  uint32_t sample_count;
  uint32_t storage_mode;
  uint32_t usage;
  uint32_t base_level;
  uint32_t base_slice;
  VkComponentMapping user_swizzle;
  bool can_linear_blit;
} vk_tex_parent_info_t;

static inline VkComponentMapping vk_tex_user_swizzle_from_desc(const struct kmtl_texture_desc *td) {
  VkComponentMapping sw = {
      .r = VK_COMPONENT_SWIZZLE_IDENTITY,
      .g = VK_COMPONENT_SWIZZLE_IDENTITY,
      .b = VK_COMPONENT_SWIZZLE_IDENTITY,
      .a = VK_COMPONENT_SWIZZLE_IDENTITY,
  };
  if (td && (td->flags & KMTL_TEX_DESC_FLAG_SWIZZLE) != 0u) {
    sw.r = kido_vk_map_swizzle(td->swizzle[0]);
    sw.g = kido_vk_map_swizzle(td->swizzle[1]);
    sw.b = kido_vk_map_swizzle(td->swizzle[2]);
    sw.a = kido_vk_map_swizzle(td->swizzle[3]);
  }
  return sw;
}

static inline uint8_t vk_swizzle_channel_to_mtl(VkComponentSwizzle sw, uint8_t default_ch) {
  switch (sw) {
  case VK_COMPONENT_SWIZZLE_ZERO: return 0u;
  case VK_COMPONENT_SWIZZLE_ONE:  return 1u;
  case VK_COMPONENT_SWIZZLE_R:    return 2u;
  case VK_COMPONENT_SWIZZLE_G:    return 3u;
  case VK_COMPONENT_SWIZZLE_B:    return 4u;
  case VK_COMPONENT_SWIZZLE_A:    return 5u;
  default:                        return default_ch;
  }
}

static inline void vk_tex_encode_user_swizzle(VkComponentMapping sw,
                                              uint32_t *flags_io,
                                              uint8_t out_sw[4]) {
  if (kido_vk_swizzle_is_identity(sw)) {
    *flags_io &= ~KMTL_TEX_DESC_FLAG_SWIZZLE;
    out_sw[0] = 2u;
    out_sw[1] = 3u;
    out_sw[2] = 4u;
    out_sw[3] = 5u;
  } else {
    *flags_io |= KMTL_TEX_DESC_FLAG_SWIZZLE;
    out_sw[0] = vk_swizzle_channel_to_mtl(sw.r, 2u);
    out_sw[1] = vk_swizzle_channel_to_mtl(sw.g, 3u);
    out_sw[2] = vk_swizzle_channel_to_mtl(sw.b, 4u);
    out_sw[3] = vk_swizzle_channel_to_mtl(sw.a, 5u);
  }
}

static inline void vk_tex_parent_info_from_tex(const vk_texture_t *t, vk_tex_parent_info_t *out) {
  memset(out, 0, sizeof(*out));
  if (!t) return;
  out->backing = t->backing;
  out->pixfmt = t->pixfmt;
  out->mtl_texture_type = t->mtl_texture_type;
  out->mtl_pixel_format = t->mtl_pixel_format;
  out->sw_bc_mtl_fmt = t->sw_bc_mtl_fmt;
  out->sw_astc_mtl_fmt = t->sw_astc_mtl_fmt;
  out->width = t->width;
  out->height = t->height;
  out->depth = t->depth;
  out->mip_levels = t->mip_levels;
  out->total_slices = t->total_slices;
  out->sample_count = t->sample_count;
  out->storage_mode = t->storage_mode;
  out->usage = t->usage;
  out->base_level = t->base_level;
  out->base_slice = t->base_slice;
  out->user_swizzle = t->user_swizzle;
  out->can_linear_blit = t->can_linear_blit;
}

bool create_ycbcr_plane1_backing(worker_t *w,
                                        vk_image_backing_t *plane0_bk,
                                        const kido_vk_pixfmt_t *pf,
                                        uint32_t width,
                                        uint32_t height,
                                        int32_t *err_code_out,
                                        const char **err_msg_out,
                                        bool *fatal_out);
bool vk_tex_create_root_backing(worker_t *w,
                                const struct kmtl_texture_desc *td,
                                bool force_sw_bc,
                                bool drain_on_vram_oom,
                                vk_tex_resolved_t *out,
                                int32_t *err_code_out,
                                const char **err_msg_out,
                                bool *fatal_out);
bool vk_tex_resolve_view_desc(worker_t *w,
                              const vk_tex_parent_info_t *par,
                              const struct kmtl_texture_desc *td,
                              bool allow_zero_counts,
                              vk_tex_resolved_t *out,
                              int32_t *err_code_out,
                              const char **err_msg_out);
bool vk_tex_create_views_and_slot(worker_t *w,
                                  uint32_t client_id,
                                  uint64_t exact_handle,
                                  const vk_tex_resolved_t *res,
                                  vk_texture_t **out_tex,
                                  int32_t *err_code_out,
                                  const char **err_msg_out);
bool handle_create_texture(worker_t *w,
                                  const struct kmtl_req_hdr *req,
                                  const uint8_t *in_payload,
                                  uint32_t in_len,
                                  uint32_t out_cap);
bool handle_destroy_texture(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap);
bool handle_texture_transfer(worker_t *w,
                                    const struct kmtl_req_hdr *req,
                                    const uint8_t *in_payload,
                                    uint32_t in_len,
                                    uint32_t out_cap,
                                    bool is_upload);
bool vk_create_sampler_with_handle(worker_t *w,
                                   uint32_t client_id,
                                   uint64_t exact_handle,
                                   const struct kmtl_sampler_desc *sd,
                                   uint64_t *out_handle,
                                   int32_t *err_code_out,
                                   const char **err_msg_out);
bool handle_create_sampler(worker_t *w,
                                  const struct kmtl_req_hdr *req,
                                  const uint8_t *in_payload,
                                  uint32_t in_len,
                                  uint32_t out_cap);
bool handle_destroy_sampler(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap);
bool map_stencil_desc(const struct kmtl_stencil_desc *in, VkStencilOpState *out);
bool vk_create_depth_stencil_with_handle(worker_t *w,
                                         uint32_t client_id,
                                         uint64_t exact_handle,
                                         const struct kmtl_depth_stencil_desc *dsd,
                                         uint64_t *out_handle,
                                         int32_t *err_code_out,
                                         const char **err_msg_out);
bool handle_create_depth_stencil(worker_t *w,
                                        const struct kmtl_req_hdr *req,
                                        const uint8_t *in_payload,
                                        uint32_t in_len,
                                        uint32_t out_cap);
bool handle_destroy_depth_stencil(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap);
bool texture_owned_by_surface(const worker_t *w, uint64_t tex_handle);
bool alloc_swapchain_texture_with_handle(worker_t *w,
                                         uint32_t client_id,
                                         uint64_t exact_handle,
                                         uint32_t width,
                                         uint32_t height,
                                         uint32_t mtl_pf,
                                         bool framebuffer_only,
                                         uint64_t *out_handle,
                                         vk_texture_t **out_tex);
bool alloc_swapchain_texture(worker_t *w,
                                    uint32_t client_id,
                                    uint32_t width,
                                    uint32_t height,
                                    uint32_t mtl_pf,
                                    bool framebuffer_only,
                                    uint64_t *out_handle);
bool alloc_swapchain_textures(worker_t *w,
                                     uint32_t client_id,
                                     uint32_t width,
                                     uint32_t height,
                                     uint32_t mtl_pf,
                                     uint32_t count,
                                     bool framebuffer_only,
                                     uint64_t *handles_out);
void fill_surface_info(const worker_t *w, const kmtl_surface_t *s, struct kmtl_surface_info *out);
bool handle_display_rpc(worker_t *w,
                               const struct kmtl_req_hdr *req,
                               const uint8_t *in_payload,
                               uint32_t in_len,
                               uint32_t out_cap);
#define KIDO_PRESENT_KMS (1u << 0)
#define KIDO_PRESENT_WEB (1u << 1)

bool texture_is_presentable(const vk_texture_t *tx);
bool present_texture(worker_t *w,
                     vk_texture_t *tx,
                     VkCommandBuffer cb,
                     vk_cmd_slot_t *slot,
                     uint64_t enc_id,
                     uint32_t flags,
                     bool *out_any_gpu_cmd);
bool worker_web_blit_prepare(worker_t *w, uint32_t width, uint32_t height, VkFormat src_fmt);
void worker_web_rb_harvest(worker_t *w, bool wait_all);
void worker_web_rb_destroy(worker_t *w);

/* Render pass & command buffer execution subsystem (vk_cmd_render.c, vk_commit.c) */
VkRenderPass create_fbfetch_render_pass(worker_t *w,
                                        uint32_t color_count,
                                        const VkFormat *color_formats,
                                        const VkAttachmentLoadOp *color_loads,
                                        const VkAttachmentStoreOp *color_stores,
                                        VkFormat depth_format,
                                        VkAttachmentLoadOp depth_load,
                                        VkAttachmentStoreOp depth_store,
                                        VkFormat stencil_format,
                                        VkAttachmentLoadOp stencil_load,
                                        VkAttachmentStoreOp stencil_store,
                                        uint32_t sample_count);
bool vk_commit_record_priv_clears(worker_t *w, VkCommandBuffer cmd_buf, vk_cmd_slot_t *slot);
uint32_t vk_commit_collect_host_read_barriers(const worker_t *w,
                                              const vk_cmd_slot_t *slot,
                                              size_t *io_cursor,
                                              vk_barrier_batch_t *b);
bool handle_commit(worker_t *w,
                   const struct kmtl_req_hdr *req,
                   const uint8_t *stream,
                   uint32_t stream_len,
                   uint32_t out_cap,
                   bool host_preflushed);

/* Opt-in zero-copy Seamless DMA-BUF blit server (vk_seamless.c) */
bool kido_vk_seamless_init(worker_t *w, const char *sock_path);
bool kido_vk_seamless_stop_requested(void);
bool kido_vk_seamless_has_inflight_backing(const worker_t *w, const vk_image_backing_t *bk);
bool kido_vk_seamless_drain_backing(worker_t *w, const vk_image_backing_t *bk);
void kido_vk_seamless_poll_retire(worker_t *w);
void kido_vk_seamless_service_nonblock(worker_t *w);
nfds_t kido_vk_seamless_fill_pollfds(const worker_t *w, struct pollfd *pfds, nfds_t cap);
bool kido_vk_seamless_wait_until_rpc_ready(worker_t *w);
bool kido_vk_seamless_drain_timeout(worker_t *w, uint64_t timeout_ms, bool *out_timed_out);
bool kido_vk_seamless_drain(worker_t *w);
void kido_vk_seamless_record_display_present(worker_t *w, const vk_texture_t *tx);
void kido_vk_seamless_clear_display_present(worker_t *w);
void kido_vk_seamless_destroy(worker_t *w, bool clean_vk);

#endif /* KIDO_VK_WORKER_INTERNAL_H */
