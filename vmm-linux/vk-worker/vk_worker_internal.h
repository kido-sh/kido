#ifndef KIDO_VK_WORKER_INTERNAL_H
#define KIDO_VK_WORKER_INTERNAL_H

/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "kmtl_proto.h"
#include "kmtl_shm.h"
#include "kmtl_surface.h"
#include "air2_bridge.h"
#include "vk_bc_decode.h"
#include "vk_cache.h"
#include "vk_display.h"
#include "vk_gfx_align.h"
#include "vk_gfx_util.h"
#include "vk_iosurface.h"
#include "vk_kms.h"
#include "vk_kmst.h"
#include "vk_raytracing.h"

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
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

#define KMTL_OCC_QUERY_CAP 64u

extern char **environ;

#define KMTL_FRAME_GUEST_RPC 0u
#define KMTL_FRAME_VMM_RESET 1u
#define KMTL_FRAME_GUEST_RPC_PREFLUSHED 2u
#define KMTL_FRAME_CHECKPOINT 3u
#define KMTL_FRAME_RESTORE 4u
#define KMTL_FRAME_CHECKPOINT_FD 5u
#define KMTL_FRAME_RESTORE_FD 6u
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
#define KMTL_DEF_MAX_RPC_BYTES (64u * 1024u * 1024u)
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
#define KMTL_DEF_DRAIN_MS 30000ULL
#define KMTL_DEF_FENCE_MS 10000ULL
#define KMTL_DEF_COMPILE_MS 15000ULL
#define KMTL_CAP_TIMEOUT_MS 3600000ULL
#define KMTL_RPC_INIT_READ_CAP 65536u
#define KMTL_PTR_TAG_BYTES 0x80000000u
#define PCI_VID_BROADCOM 0x14e4u
#define PCI_VID_APPLE 0x106bu
#define KMTL_DESKTOP_VRAM_BYTES (4ULL << 30)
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

typedef struct {
  bool active;
  uint32_t client_id;
  uint64_t comp_shm_off;
  uint64_t comp_len;
  uint32_t comp_slot_count;
  uint64_t comp_used_mask;
  uint32_t comp_slot_gen[KMTL_MAX_COMPLETION_SLOTS];
} vk_client_t;

typedef struct {
  uint32_t ref_count;
  uint32_t kind; /* KMST_LIB_SOURCE or KMST_LIB_DATA */
  uint8_t sha256[KMST_SHA256_LEN];
  uint8_t *payload;
  size_t payload_len;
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
} vk_fn_spec_t;

typedef struct {
  uint64_t epoch;
  uint64_t write_enc_id;
  uint64_t read_enc_id;
  VkPipelineStageFlags2 write_stage;
  VkAccessFlags2 write_access;
  VkPipelineStageFlags2 synced_read_stages;
  VkAccessFlags2 synced_read_access;
  VkPipelineStageFlags2 pending_read_stages;
} vk_sync_state_t;

#define KMTL_BARRIER_BATCH_CAP 32u

typedef struct {
  VkImageMemoryBarrier2 img[KMTL_BARRIER_BATCH_CAP];
  uint32_t n_img;
  VkBufferMemoryBarrier2 buf[KMTL_BARRIER_BATCH_CAP];
  uint32_t n_buf;
} vk_barrier_batch_t;

static inline void vk_barrier_batch_init(vk_barrier_batch_t *b) {
  b->n_img = 0u;
  b->n_buf = 0u;
}

typedef struct {
  bool active;
  bool pending_destroy;
  uint64_t handle;
  uint32_t client_id;
  uint64_t resource_options;
  uint64_t shm_offset;
  uint64_t shm_len;
  uint64_t aligned_len;
  uint64_t requested_len;
  bool is_dmabuf;
  bool is_host_ptr;
  bool flush_deferred;
  bool gpu_dirty;
  int dmabuf_fd;
  uint32_t inflight_refs;
  uint32_t inflight_write_refs;
  uint64_t last_touch_gen;
  size_t last_touch_pos;
  vk_sync_state_t sync;
  VkBuffer buffer;
  VkDeviceMemory memory;
  void *mapped;
} vk_buffer_t;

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

typedef struct {
  uint32_t tx, ty, tz;
  uint64_t last_used;
  VkPipeline pipeline;
} vk_pso_spec_t;

typedef struct {
  bool active;
  bool pending_destroy;
  uint64_t handle;
  uint32_t client_id;
  uint32_t inflight_refs;
  VkShaderModule shader;
  VkDescriptorSetLayout ds_layout;
  VkPipelineLayout pipe_layout;
  uint32_t binding_mask;
  uint32_t readonly_mask;
  uint32_t immediate_slot;
  uint32_t immediate_size;
  kido_spv_info_t spv_info;
  uint32_t max_tg;
  uint64_t pso_flags;
  bool is_binary;
  vk_func_const_t *consts;
  uint32_t num_consts;
  vk_pso_spec_t *specs;
  size_t num_specs;
  size_t specs_cap;
  uint64_t spec_use_clock;
  uint64_t last_touch_gen;
  vk_fn_spec_t *fn_spec;
} vk_pipeline_t;

typedef struct vk_image_backing {
  uint32_t ref_count;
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
  uint64_t allocated_bytes;
  bool is_cube_compatible;
  uint32_t sw_bc_mtl_fmt;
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
  uint32_t mtl_texture_type;
  uint32_t mtl_pixel_format;
  uint32_t sw_bc_mtl_fmt;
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
  bool is_view;
  bool is_iosurface;
  bool can_linear_blit;
  uint64_t last_touch_gen;
  struct kmtl_texture_desc desc;
} vk_texture_t;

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
  uint64_t handle;
  uint32_t client_id;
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
  VkPipeline pipeline;
} vk_rpso_variant_t;

typedef struct {
  bool active;
  bool pending_destroy;
  uint64_t handle;
  uint32_t client_id;
  uint32_t inflight_refs;
  VkShaderModule vtx_shader;
  VkShaderModule frag_shader;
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

typedef struct {
  VkDescriptorPool pool;
  uint32_t sets_used;
} vk_desc_pool_chunk_t;

typedef struct {
  VkCommandBuffer cmd_buf;
  VkFence fence;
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

  bool in_flight;
  bool has_gpu_cmd;
  bool had_timestamps;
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

  size_t *used_rpso_idx;
  size_t n_used_rpsos;
  size_t cap_used_rpsos;

  size_t *used_as_idx;
  size_t n_used_as;
  size_t cap_used_as;

  VkPipeline *deferred_pipes;
  size_t n_deferred_pipes;
  size_t cap_deferred_pipes;

  VkImageView *deferred_views;
  size_t n_deferred_views;
  size_t cap_deferred_views;

  VkRenderPass *deferred_rps;
  size_t n_deferred_rps;
  size_t cap_deferred_rps;

  VkFramebuffer *deferred_fbs;
  size_t n_deferred_fbs;
  size_t cap_deferred_fbs;

  VkImageLayout (*saved_tex_layouts)[16];
  vk_sync_state_t (*saved_tex_sync)[16];
  uint32_t *saved_tex_clear_masks;
  size_t n_saved_tex_layouts;
  size_t cap_saved_tex_layouts;
  vk_sync_state_t *saved_buf_sync;
  size_t n_saved_buf_sync;
  size_t cap_saved_buf_sync;

  VkBuffer present_buf;
  VkDeviceMemory present_mem;
  uint8_t *present_ptr;
  uint64_t present_cap;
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

typedef struct {
  int sock_fd;
  int shm_fd;
  int udmabuf_fd;
  uint8_t *shm_base;
  uint64_t shm_size;
  uint32_t host_page_size;
  kmtl_shm_alloc_t shm_alloc;
  uint64_t used_bytes;
  uint64_t tex_vram_bytes;
  uint64_t staging_vram_bytes;
  size_t total_lib_source_bytes;
  size_t total_lib_blob_source_bytes;
  size_t total_lib_binary_bytes;
  size_t total_fn_spirv_bytes;
  uint64_t next_handle;
  uint64_t next_buf_handle;
  bool handles_wrapped;
  uint64_t commit_gen;
  uint64_t sync_epoch;
  char self_exe[4096];
  char glslang_path[4096];
  int air_sb_fd;
  pid_t air_sb_pid;
  uint32_t air_sb_client_id;
  uint32_t cur_rpc_client_id;
  uint8_t kmst_hmac_key[KMST_SHA256_LEN];
  bool kmst_hmac_key_external;
  bool unsafe_trust_unkeyed_kmst_spirv;
  kido_air2_session_t air_sess;
#if defined(__aarch64__)
  flush_pool_t flush_pool;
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
  uint32_t subgroup_size;
  uint32_t min_subgroup_size;
  uint32_t max_subgroup_size;
  uint32_t max_compute_workgroup_subgroups;
  VkShaderStageFlags required_subgroup_size_stages;
  uint32_t subgroup_ops;
  bool has_subgroup_extended_types;
  bool has_subgroup_size_control;
  bool small_gpu;
  uint32_t max_chunk_dispatches;
  uint64_t max_chunk_workgroups;
  uint64_t buf_extra_pad;
  uint64_t host_ptr_align;
  bool has_dmabuf_ext;
  bool has_drm_mod_ext;
  bool has_ext_sem_fd;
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
  double timestamp_period_ns;
  uint64_t timestamp_mask;
  kmtl_buf_tier_t buf_tier;
  VkMemoryPropertyFlags last_import_mem_flags;
  bool dma_coherent;
  bool vmm_dma_coherent;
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
  bool has_sample_rate_shading;
  bool has_stencil_export;
  bool has_occlusion_query_precise;
  VkResolveModeFlags supported_depth_resolve_modes;
  VkResolveModeFlags supported_stencil_resolve_modes;
  bool independent_ds_resolve;
  bool independent_ds_resolve_none;
  bool has_texture_compression_bc;
  bool force_sw_bc;
  bool has_robust_buffer_access;
  bool has_robust_buffer_access2;
  bool has_robust_image_access;
  bool has_robust_image_access2;
  bool fallback_d32s8;
  bool logged_buf_mode;
  bool logged_dmabuf_fallback;
  PFN_vkGetMemoryFdPropertiesKHR pfn_get_mem_fd_props;
  PFN_vkGetMemoryFdKHR pfn_get_mem_fd;
  PFN_vkGetSemaphoreFdKHR pfn_get_sem_fd;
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
  kido_vk_display_t display;
  kido_vk_kms_t kms;
  char kms_spec[160];
  kmtl_surface_table_t surfaces;
  bool surfaces_init;
  kido_vk_iosurf_table_t iosurfaces;
} worker_t;

typedef enum {
  FW_DMA_COH_UNKNOWN = 0,
  FW_DMA_COH_NO = 1,
  FW_DMA_COH_YES = 2,
} fw_dma_coh_t;


#define KMTL_DIRTY_PIPELINE      (1u << 0)
#define KMTL_DIRTY_VIEWPORT      (1u << 1)
#define KMTL_DIRTY_SCISSOR       (1u << 2)
#define KMTL_DIRTY_CULL          (1u << 3)
#define KMTL_DIRTY_FRONT_FACE    (1u << 4)
#define KMTL_DIRTY_DEPTH_STENCIL (1u << 5)
#define KMTL_DIRTY_STENCIL_REF   (1u << 6)
#define KMTL_DIRTY_DEPTH_BIAS    (1u << 7)
#define KMTL_DIRTY_BLEND_COLOR   (1u << 8)
#define KMTL_DIRTY_VTX_BUFS      (1u << 9)
#define KMTL_DIRTY_VTX_DESC      (1u << 10)
#define KMTL_DIRTY_FRAG_DESC     (1u << 11)
#define KMTL_DIRTY_PUSH_CONST    (1u << 12)
#define KMTL_DIRTY_ALL           0x1FFFu

typedef struct {
  bool active;
  ptrdiff_t cur_rpso_idx;
  uint32_t rt_w;
  uint32_t rt_h;
  uint32_t eff_color_count;
  uint32_t layer_count;
  bool has_depth;
  bool has_stencil;
  bool using_legacy_rp;
  VkImageView color_att_views[KMTL_MAX_COLOR_ATTACHMENTS];
  VkImageLayout color_att_layouts[KMTL_MAX_COLOR_ATTACHMENTS];

  uint32_t dirty_mask;
  VkPipeline bound_pipe;
  VkPipelineLayout bound_pipe_layout;
  uint32_t bound_topo_class;
  VkPrimitiveTopology bound_topo;
  int32_t bound_prim_restart;
  uint32_t bound_vp_sc_cnt;
  uint32_t bound_vb_mask;
  VkBuffer bound_vb_buf[KMTL_MAX_BUFFER_SLOTS];
  VkDeviceSize bound_vb_off[KMTL_MAX_BUFFER_SLOTS];
  VkDeviceSize bound_vb_size[KMTL_MAX_BUFFER_SLOTS];
  VkBuffer bound_idx_buf;
  VkDeviceSize bound_idx_off;
  VkIndexType bound_idx_type;

  bool occ_active;
  uint32_t occ_cur_query;
  uint32_t occ_next_query;
  uint32_t occ_rec_count;
  uint32_t occ_rec_qidx[KMTL_OCC_QUERY_CAP];
  ptrdiff_t occ_rec_buf[KMTL_OCC_QUERY_CAP];
  uint64_t occ_rec_off[KMTL_OCC_QUERY_CAP];

  struct kmtl_viewport_data viewports[KMTL_MAX_VIEWPORTS];
  uint32_t num_viewports;
  struct kmtl_scissor_data scissors[KMTL_MAX_SCISSORS];
  uint32_t num_scissors;
  uint32_t cull_mode;
  uint32_t front_winding;
  uint32_t fill_mode;
  uint32_t depth_clip_mode;
  float depth_bias;
  float depth_bias_slope;
  float depth_bias_clamp;
  uint32_t stencil_ref_front;
  uint32_t stencil_ref_back;
  float blend_color[4];
  vk_depth_stencil_t ds;

  /* Index 0 = vertex stage, 1 = fragment stage. */
  ptrdiff_t buf_idx[2][KMTL_MAX_BUFFER_SLOTS];
  uint64_t buf_off[2][KMTL_MAX_BUFFER_SLOTS];
  bool is_bytes[2][KMTL_MAX_BUFFER_SLOTS];
  const uint8_t *bytes_src[2][KMTL_MAX_BUFFER_SLOTS];
  uint64_t bytes_off[2][KMTL_MAX_BUFFER_SLOTS];
  uint32_t bytes_len[2][KMTL_MAX_BUFFER_SLOTS];
  ptrdiff_t tex_idx[2][KMTL_VK_MAX_GFX_TEXTURES];
  ptrdiff_t samp_idx[2][KMTL_VK_MAX_GFX_SAMPLERS];
} vk_render_enc_state_t;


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

static inline bool vram_budget_allows(const worker_t *w, uint64_t add_bytes) {
  if (!w || w->max_vram_bytes == 0ULL) return true;
  if (w->used_bytes > UINT64_MAX - w->tex_vram_bytes) return false;
  uint64_t cur = w->used_bytes + w->tex_vram_bytes;
  if (cur > UINT64_MAX - w->staging_vram_bytes) return false;
  cur += w->staging_vram_bytes;
  return cur <= w->max_vram_bytes && add_bytes <= w->max_vram_bytes - cur;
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
  if (!s->staging_ptr || s->staging_hwm == 0ULL) return;
  uint64_t n = s->staging_hwm;
  if (w && n > w->slot_staging_bytes) n = w->slot_staging_bytes;
  memset(s->staging_ptr, 0, (size_t)n);
  s->staging_hwm = 0ULL;
}

static inline bool is_graphics_cmd_op(uint16_t op) {
  return (op == KMTL_CMD_SET_COMPUTE_TEXTURE || op == KMTL_CMD_SET_COMPUTE_SAMPLER ||
          (op >= KMTL_CMD_BLIT_COPY_BUFFER_TO_TEXTURE && op <= KMTL_CMD_BLIT_GENERATE_MIPMAPS) ||
          (op >= KMTL_CMD_BEGIN_RENDER_PASS && op <= KMTL_CMD_SET_BLEND_COLOR) ||
          (op >= KMTL_CMD_SET_VERTEX_BUFFER && op <= KMTL_CMD_SET_FRAGMENT_SAMPLER) ||
          (op >= KMTL_CMD_DRAW_PRIMITIVES && op <= KMTL_CMD_DRAW_INDEXED_PRIMITIVES_INDIRECT));
}

static inline uint64_t gfx_bytes_align(const worker_t *w) {
  uint64_t a = w->staging_align;
  if (w->props.limits.minUniformBufferOffsetAlignment > a) {
    a = w->props.limits.minUniformBufferOffsetAlignment;
  }
  return a ? a : 16u;
}

static inline const uint8_t *buf_cpu_read_ptr(const worker_t *w, const vk_buffer_t *b) {
  if (!b || !b->active) return NULL;
  if (b->mapped) return (const uint8_t *)b->mapped;
  if (w && w->shm_base && (b->is_dmabuf || b->is_host_ptr) && b->shm_len >= b->aligned_len) {
    return w->shm_base + b->shm_offset;
  }
  return NULL;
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
int find_memory_type(const VkPhysicalDeviceMemoryProperties *mp, uint32_t type_bits, VkMemoryPropertyFlags req);
bool alloc_staging_vk_buffer(worker_t *w,
                                    uint64_t bytes,
                                    VkBuffer *out_buf,
                                    VkDeviceMemory *out_mem,
                                    uint8_t **out_ptr);
bool slot_ensure_staging(worker_t *w, vk_cmd_slot_t *s);
void slot_reset_desc_pools(worker_t *w, vk_cmd_slot_t *s);
bool slot_alloc_desc_set(worker_t *w,
                                vk_cmd_slot_t *s,
                                VkDescriptorSetLayout ds_layout,
                                VkDescriptorSet *out_set);
bool slot_push_touched_buf(vk_cmd_slot_t *s, size_t bidx, bool written, size_t *out_pos);
bool slot_push_size(size_t **arr, size_t *len, size_t *cap, size_t val);
bool slot_push_deferred_pipe(vk_cmd_slot_t *s, VkPipeline pipe);
bool slot_push_deferred_view(vk_cmd_slot_t *s, VkImageView view);
bool slot_push_deferred_rp(vk_cmd_slot_t *s, VkRenderPass rp);
bool slot_push_deferred_fb(vk_cmd_slot_t *s, VkFramebuffer fb);
void slot_clear_tracking(vk_cmd_slot_t *s);
bool slot_snapshot_tex_layouts(const worker_t *w, vk_cmd_slot_t *s);
void slot_restore_tex_layouts(worker_t *w, const vk_cmd_slot_t *s);
void slot_destroy_deferred(worker_t *w, vk_cmd_slot_t *s);
bool inflight_reserve(worker_t *w, size_t need);
void cmd_slot_release_idle(worker_t *w, vk_cmd_slot_t *s);
vk_cmd_slot_t *cmd_slot_acquire(worker_t *w);
void inflight_push(worker_t *w, vk_cmd_slot_t *s);
vk_client_t *find_client(worker_t *w, uint32_t cid);
bool has_client(worker_t *w, uint32_t cid);
struct kmtl_queue_completion *queue_comp_slot(worker_t *w, const vk_queue_t *q);
void surface_drop_tex_cb(uint64_t tex_handle, void *ctx);
void publish_queue_scheduled(worker_t *w, vk_queue_t *q, uint64_t seq);
void publish_queue_completed(worker_t *w, vk_queue_t *q);
void publish_queue_error(worker_t *w, vk_queue_t *q, uint64_t seq, int32_t err_status);
ptrdiff_t find_texture_idx(worker_t *w, uint64_t h, uint32_t cid);
vk_texture_t *find_texture(worker_t *w, uint64_t h, uint32_t cid);
ptrdiff_t find_sampler_idx(worker_t *w, uint64_t h, uint32_t cid);
vk_sampler_t *find_sampler(worker_t *w, uint64_t h, uint32_t cid);
vk_depth_stencil_t *find_depth_stencil(worker_t *w, uint64_t h, uint32_t cid);
ptrdiff_t find_render_pipeline_idx(worker_t *w, uint64_t h, uint32_t cid);
vk_render_pipeline_t *find_render_pipeline(worker_t *w, uint64_t h, uint32_t cid);
ptrdiff_t find_buffer_idx(worker_t *w, uint64_t h, uint32_t cid);
vk_buffer_t *find_buffer(worker_t *w, uint64_t h, uint32_t cid);
vk_library_t *find_library(worker_t *w, uint64_t h, uint32_t cid);
vk_function_t *find_function(worker_t *w, uint64_t h, uint32_t cid);
ptrdiff_t find_pipeline_idx(worker_t *w, uint64_t h, uint32_t cid);
vk_pipeline_t *find_pipeline(worker_t *w, uint64_t h, uint32_t cid);
vk_queue_t *find_queue(worker_t *w, uint64_t h, uint32_t cid);
#if !defined(__aarch64__)
void dmabuf_sync(int fd, uint64_t flags);
#endif
bool alloc_host_visible_vk_buffer(worker_t *w,
                                         uint64_t aligned_len,
                                         VkBuffer *out_buf,
                                         VkDeviceMemory *out_mem,
                                         void **out_mapped);
void worker_bump_sync_epoch(worker_t *w);
#if defined(__aarch64__)
void arm64_clean_dcache_poc(const void *ptr, size_t len);
#endif
#if defined(__aarch64__)
void arm64_clean_inv_dcache_poc(const void *ptr, size_t len);
#endif
#if defined(__aarch64__)
void arm64_flush_poc_parallel(worker_t *w, const void *ptr, size_t len, bool invalidate);
#endif
size_t count_client_buffers(worker_t *w, uint32_t cid);
size_t count_client_libraries(worker_t *w, uint32_t cid);
size_t count_client_functions(worker_t *w, uint32_t cid);
size_t count_client_pipelines(worker_t *w, uint32_t cid);
size_t count_client_queues(worker_t *w, uint32_t cid);
size_t count_client_textures(worker_t *w, uint32_t cid);
size_t count_client_samplers(worker_t *w, uint32_t cid);
size_t count_client_depth_stencils(worker_t *w, uint32_t cid);
size_t count_client_render_pipelines(worker_t *w, uint32_t cid);
bool retire_oldest_slot(worker_t *w, bool *out_had_deferred_flush);
bool poll_retire_completed(worker_t *w);
bool drain_all_inflight_timeout(worker_t *w, uint64_t timeout_ms, bool *out_timed_out);
bool drain_all_inflight(worker_t *w);
bool drain_client_inflight(worker_t *w, uint32_t cid);
bool retire_up_to_queue_seq(worker_t *w, vk_queue_t *q, uint64_t target_seq);
bool flush_gpu_dirty_buffers(worker_t *w, uint32_t cid);
ptrdiff_t find_accel_struct_idx(const worker_t *w, uint64_t handle, uint32_t client_id);
size_t count_client_accel_structs(const worker_t *w, uint32_t client_id);
bool submit_oneshot_sync_cmd(worker_t *w, VkCommandBuffer cb, VkFence fence);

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
void destroy_library_slot(worker_t *w, vk_library_t *l);
void destroy_function_slot(worker_t *w, vk_function_t *f);
void destroy_pipeline_slot_now(worker_t *w, vk_pipeline_t *p);
void destroy_pipeline_slot(worker_t *w, vk_pipeline_t *p);
void destroy_render_pipeline_slot_now(worker_t *w, vk_render_pipeline_t *rp);
void destroy_render_pipeline_slot(worker_t *w, vk_render_pipeline_t *rp);
void resolve_executable_in_path(const char *name, char *out, size_t out_cap);
void resolve_self_exe(char *out, size_t out_cap);
void air_sandbox_kill(worker_t *w);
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
bool compile_metallib_sandboxed(worker_t *w,
                                       const uint8_t *mlib,
                                       size_t mlib_len,
                                       const char *fn_name,
                                       const air2_target_caps_t *caps,
                                       kido_air2_spirv_t *out,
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
VkPipeline get_or_create_vk_pipeline(worker_t *w,
                                            vk_cmd_slot_t *slot,
                                            vk_pipeline_t *p,
                                            uint32_t tx,
                                            uint32_t ty,
                                            uint32_t tz);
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
bool create_ycbcr_plane1_backing(worker_t *w,
                                        vk_image_backing_t *plane0_bk,
                                        const kido_vk_pixfmt_t *pf,
                                        uint32_t width,
                                        uint32_t height,
                                        int32_t *err_code_out,
                                        const char **err_msg_out,
                                        bool *fatal_out);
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
bool handle_create_sampler(worker_t *w,
                                  const struct kmtl_req_hdr *req,
                                  const uint8_t *in_payload,
                                  uint32_t in_len,
                                  uint32_t out_cap);
bool handle_destroy_sampler(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap);
bool map_stencil_desc(const struct kmtl_stencil_desc *in, VkStencilOpState *out);
bool handle_create_depth_stencil(worker_t *w,
                                        const struct kmtl_req_hdr *req,
                                        const uint8_t *in_payload,
                                        uint32_t in_len,
                                        uint32_t out_cap);
bool handle_destroy_depth_stencil(worker_t *w, const struct kmtl_req_hdr *req, uint32_t out_cap);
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

/* Render pass & command buffer execution subsystem (vk_render_pass.c) */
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
bool begin_fbfetch_legacy_render_pass(worker_t *w,
                                             vk_cmd_slot_t *slot,
                                             VkCommandBuffer cmd_buf,
                                             uint32_t color_count,
                                             const VkFormat *color_fmts,
                                             const VkAttachmentLoadOp *color_loads,
                                             const VkAttachmentStoreOp *color_stores,
                                             VkFormat depth_fmt,
                                             VkAttachmentLoadOp depth_load,
                                             VkAttachmentStoreOp depth_store,
                                             VkFormat stencil_fmt,
                                             VkAttachmentLoadOp stencil_load,
                                             VkAttachmentStoreOp stencil_store,
                                             uint32_t sample_count,
                                             uint32_t fb_att_count,
                                             const VkImageView *fb_views,
                                             const VkClearValue *clears,
                                             uint32_t width,
                                             uint32_t height,
                                             uint32_t layer_count,
                                             const char **err_out);
bool repack_active_set_bytes(worker_t *w,
                                    vk_cmd_slot_t *slot,
                                    const bool *bound_is_bytes,
                                    const uint8_t **bound_bytes_src,
                                    uint64_t *bound_bytes_off,
                                    const uint32_t *bound_bytes_len,
                                    uint64_t *staging_cursor);
void render_enc_set_default_ds(vk_depth_stencil_t *ds);
void render_enc_reset(vk_render_enc_state_t *rs,
                             uint32_t rt_w,
                             uint32_t rt_h,
                             uint32_t eff_color_count,
                             bool has_depth,
                             bool has_stencil);
bool stage_has_bindings(const kido_spv_info_t *spv, uint32_t target_set, uint32_t extra_buf_mask);
bool bind_stage_descriptor_set(worker_t *w,
                                      vk_cmd_slot_t *slot,
                                      VkPipelineBindPoint bind_point,
                                      VkPipelineLayout pipe_layout,
                                      VkDescriptorSetLayout ds_layout,
                                      bool use_push_desc,
                                      uint32_t target_set,
                                      const kido_spv_info_t *spv,
                                      uint32_t extra_ssbo_mask,
                                      bool is_binary,
                                      bool has_immediate,
                                      uint64_t *io_staging_cursor,
                                      const ptrdiff_t *buf_idx,
                                      const uint64_t *buf_off,
                                      const bool *is_bytes,
                                      const uint64_t *bytes_off,
                                      const uint32_t *bytes_len,
                                      const ptrdiff_t *tex_idx,
                                      const ptrdiff_t *samp_idx,
                                      const ptrdiff_t *accel_idx,
                                      const VkImageView *input_att_views,
                                      const VkImageLayout *input_att_layouts);
bool prepare_draw_call(worker_t *w,
                              vk_cmd_slot_t *slot,
                              vk_render_enc_state_t *rs,
                              uint64_t *io_staging_cursor,
                              uint32_t primitive_type,
                              const char **out_err);
bool flush_commit_chunk(worker_t *w,
                               vk_cmd_slot_t *slot,
                               bool *bound_is_bytes,
                               const uint8_t **bound_bytes_src,
                               uint64_t *bound_bytes_off,
                               const uint32_t *bound_bytes_len,
                               uint64_t *staging_cursor,
                               uint32_t *chunk_dispatches,
                               uint64_t *chunk_workgroups,
                               bool *any_gpu_cmd,
                               bool *did_intermediate_flush,
                               uint64_t *first_submit_ns,
                               bool *use_ts,
                               bool *submitted_pending);
void fail_early_replied_queue(worker_t *w, vk_queue_t *q, uint64_t seq,
                                     int32_t err_code, bool can_drain);
bool handle_commit(worker_t *w,
                          const struct kmtl_req_hdr *req,
                          const uint8_t *stream,
                          uint32_t stream_len,
                          uint32_t out_cap,
                          bool host_preflushed);

#endif /* KIDO_VK_WORKER_INTERNAL_H */
